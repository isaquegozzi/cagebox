use crate::cas::open_regular_nofollow_nonblock;
use crate::error::SnapshotError;
use crate::paths::{
    MAX_WALK_DEPTH, ensure_dir_private, reject_if_symlink, remove_dir_all_force,
    remove_supervisor_pid_marker, set_fd_mode_if_unix, set_mode_if_unix,
    write_supervisor_pid_marker,
};
use crate::snapshot::sanitized_mode;
use cagebox_policy::schema::{expand_and_check_path, resolve_path_best_effort};
use cagebox_policy::{Policy, PolicyError, path_eq_ci, paths_overlap_ci};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Maximum allowed size of a `.git` worktree/submodule pointer file, `commondir`, or `HEAD` file (`CRIT-M2-02`).
const MAX_GIT_POINTER_FILE_BYTES: u64 = 64 * 1024;

/// Strict top-level regular file allowlist for isolated Git worktree/submodule `gitdir` (`CRIT-M2-02`).
const ALLOWED_GITDIR_TOP_FILES: &[&str] = &[
    "HEAD",
    "config",
    "config.worktree",
    "packed-refs",
    "index",
    "MERGE_HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_START",
    "COMMIT_EDITMSG",
    "description",
    "shallow",
];

/// Strict top-level regular file allowlist materialized from a worktree's `commondir` (`CRIT-M2-02`).
const ALLOWED_COMMONDIR_TOP_FILES: &[&str] = &[
    "config",
    "config.worktree",
    "packed-refs",
    "description",
    "shallow",
];

/// Strict top-level directory allowlist for isolated Git worktree/submodule metadata (`CRIT-M2-02`).
const ALLOWED_GIT_METADATA_TOP_DIRS: &[&str] = &["refs", "objects", "info", "logs"];

/// Metadata about a created CoW/isolated staged workspace.
#[derive(Debug, Clone)]
pub struct StagedWorkspace {
    pub staging_dir: PathBuf,
    pub pid_marker_path: PathBuf,
    pub files_copied: usize,
    pub files_cow_cloned: usize,
    pub omitted_secret_paths: Vec<String>,
    pub omitted_symlink_paths: Vec<String>,
    pub redacted_git_urls: usize,
    pub isolated_git_worktree: bool,
}

impl StagedWorkspace {
    /// Returns the deduplicated, sorted union of all paths intentionally omitted during staging
    /// (both secret files and unsafe symlinks).
    pub fn all_omitted_paths(&self) -> Vec<String> {
        let mut set: BTreeSet<String> = self.omitted_secret_paths.iter().cloned().collect();
        set.extend(self.omitted_symlink_paths.iter().cloned());
        set.into_iter().collect()
    }
}

/// Compiles case-insensitive, Unicode NFC-normalized `deny_workspace_globs` and
/// `allow_workspace_globs` matchers (`MED-M2-02`, `MED-M2-03`).
pub struct WorkspaceSecretMatcher {
    deny_full: GlobSet,
    deny_basename: GlobSet,
    allow_full: GlobSet,
    allow_basename: GlobSet,
}

impl WorkspaceSecretMatcher {
    pub fn from_policy(policy: &Policy) -> Result<Self, SnapshotError> {
        let mut deny_full_b = GlobSetBuilder::new();
        let mut deny_base_b = GlobSetBuilder::new();
        for raw_pat in &policy.filesystem.deny_workspace_globs {
            let pat = normalize_glob_pattern(raw_pat);
            let g = GlobBuilder::new(&pat)
                .case_insensitive(true)
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: raw_pat.clone(),
                    reason: e.to_string(),
                })?;
            deny_full_b.add(g.clone());
            // For bare patterns without '/', also match basenames in nested subdirectories (e.g. `id_rsa`).
            if !pat.contains('/') {
                deny_base_b.add(g);
            }
        }

        let mut allow_full_b = GlobSetBuilder::new();
        let mut allow_base_b = GlobSetBuilder::new();
        for raw_pat in &policy.filesystem.allow_workspace_globs {
            let pat = normalize_glob_pattern(raw_pat);
            let g = GlobBuilder::new(&pat)
                .case_insensitive(true)
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: raw_pat.clone(),
                    reason: e.to_string(),
                })?;
            allow_full_b.add(g.clone());
            // Align with `cagebox-handoff` classifier: bare allow names (e.g. `.env.template`)
            // also match basenames in nested subdirectories (`MED-M2-02`).
            if !pat.contains('/') {
                allow_base_b.add(g);
            }
        }

        Ok(Self {
            deny_full: deny_full_b
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: "<deny_workspace_globs>".into(),
                    reason: e.to_string(),
                })?,
            deny_basename: deny_base_b
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: "<deny_workspace_globs_basename>".into(),
                    reason: e.to_string(),
                })?,
            allow_full: allow_full_b
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: "<allow_workspace_globs>".into(),
                    reason: e.to_string(),
                })?,
            allow_basename: allow_base_b
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: "<allow_workspace_globs_basename>".into(),
                    reason: e.to_string(),
                })?,
        })
    }

    /// Returns `true` if `rel_path` (normalized with `/` and Unicode NFC) must be physically
    /// omitted from staging.
    pub fn is_denied(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_for_matching(rel_path);
        if norm.is_empty() {
            return false;
        }
        if self.allow_full.is_match(&norm) {
            return false;
        }
        if let Some(base) = norm.rsplit('/').next()
            && self.allow_basename.is_match(base)
        {
            return false;
        }
        if self.deny_full.is_match(&norm) {
            return true;
        }
        if let Some(base) = norm.rsplit('/').next()
            && self.deny_basename.is_match(base)
        {
            return true;
        }
        false
    }
}

fn normalize_glob_pattern(pat: &str) -> String {
    let forward = pat.replace('\\', "/");
    let mut trimmed = forward.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.nfc().collect()
}

fn normalize_rel_for_matching(rel_path: &str) -> String {
    let forward = rel_path.replace('\\', "/");
    let mut trimmed = forward.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.trim_matches('/').nfc().collect()
}

/// Creates an isolated staged workspace clone outside the host repository:
/// - Writes a `.supervisor.pid` marker in parent staging metadata.
/// - Clones files using zero-copy CoW when `policy.snapshot.prefer_cow` is enabled
///   (Linux `FICLONE` ioctl `0x40049409` / macOS `clonefile(2)`), falling back transparently
///   to buffered copy across devices or non-CoW filesystems.
/// - Physically OMITS files matching `deny_workspace_globs` except `allow_workspace_globs` (`EXP-002`).
/// - Redacts inline URL credentials in staged `.git/config` (keeping host untouched) (`EXP-030`).
/// - Isolates git worktrees (`.git` file with `gitdir:`) into a standalone disposable `.git/`
///   directory inside `staging_dir` so mutations NEVER touch the parent repository's `gitdir` (`EXP-030`).
/// - Rejects FIFOs/sockets/devices via `lstat`, strips SUID/SGID/sticky bits (`& 0o0777`),
///   and enforces `max_files` / `max_file_size_bytes`.
pub fn create_staged_workspace(
    host_workspace: &Path,
    staging_dir: &Path,
    policy: &Policy,
) -> Result<StagedWorkspace, SnapshotError> {
    let host_meta = fs::symlink_metadata(host_workspace)?;
    if host_meta.file_type().is_symlink() || !host_meta.is_dir() {
        return Err(SnapshotError::InvalidState(format!(
            "host workspace '{}' must be a real directory",
            host_workspace.display()
        )));
    }

    let host_canon = resolve_path_best_effort(host_workspace)?;
    let staging_canon = resolve_path_best_effort(staging_dir)?;
    if paths_overlap_ci(&staging_canon, &host_canon) {
        return Err(SnapshotError::InvalidState(format!(
            "staging_dir '{}' must never overlap host_workspace '{}'",
            staging_dir.display(),
            host_workspace.display()
        )));
    }

    let home_dir = detect_canonical_home_dir();
    let hard_deny_paths = resolve_hard_deny_paths(policy, home_dir.as_deref())?;
    check_not_hard_denied(&staging_canon, &hard_deny_paths)?;

    ensure_empty_or_new_private_dir(staging_dir)?;
    let pid_marker_path = write_supervisor_pid_marker(staging_dir)?;

    let secret_matcher = WorkspaceSecretMatcher::from_policy(policy)?;
    let mut ctx = StagingContext {
        host_root: &host_canon,
        home_dir: home_dir.as_deref(),
        hard_deny_paths: &hard_deny_paths,
        secret_matcher: &secret_matcher,
        prefer_cow: policy.snapshot.prefer_cow,
        redact_git_creds: policy.workspace.redact_git_remote_credentials,
        max_files: policy.snapshot.max_files,
        max_file_size_bytes: policy.snapshot.max_file_size_bytes,
        files_copied: 0,
        files_cow_cloned: 0,
        files_seen: 0,
        omitted_secret_paths: Vec::new(),
        omitted_symlink_paths: Vec::new(),
        redacted_git_urls: 0,
        isolated_git_worktree: false,
    };

    if let Err(e) = clone_workspace_dir(host_workspace, staging_dir, "", false, 0, &mut ctx) {
        let _ = remove_dir_all_force(staging_dir);
        let _ = remove_supervisor_pid_marker(staging_dir);
        return Err(e);
    }

    Ok(StagedWorkspace {
        staging_dir: staging_dir.to_path_buf(),
        pid_marker_path,
        files_copied: ctx.files_copied,
        files_cow_cloned: ctx.files_cow_cloned,
        omitted_secret_paths: ctx.omitted_secret_paths,
        omitted_symlink_paths: ctx.omitted_symlink_paths,
        redacted_git_urls: ctx.redacted_git_urls,
        isolated_git_worktree: ctx.isolated_git_worktree,
    })
}

struct StagingContext<'a> {
    host_root: &'a Path,
    home_dir: Option<&'a Path>,
    hard_deny_paths: &'a [PathBuf],
    secret_matcher: &'a WorkspaceSecretMatcher,
    prefer_cow: bool,
    redact_git_creds: bool,
    max_files: usize,
    max_file_size_bytes: u64,
    files_copied: usize,
    files_cow_cloned: usize,
    files_seen: usize,
    omitted_secret_paths: Vec<String>,
    omitted_symlink_paths: Vec<String>,
    redacted_git_urls: usize,
    isolated_git_worktree: bool,
}

fn clone_workspace_dir(
    root_src_dir: &Path,
    root_dst_dir: &Path,
    root_rel_prefix: &str,
    root_inside_git_dir: bool,
    root_depth: usize,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    enum CloneWork {
        Enter {
            src_dir: PathBuf,
            dst_dir: PathBuf,
            rel_prefix: String,
            inside_git_dir: bool,
            depth: usize,
        },
        SetDirMode {
            dst_path: PathBuf,
            mode: u32,
        },
    }

    let mut stack = vec![CloneWork::Enter {
        src_dir: root_src_dir.to_path_buf(),
        dst_dir: root_dst_dir.to_path_buf(),
        rel_prefix: root_rel_prefix.to_string(),
        inside_git_dir: root_inside_git_dir,
        depth: root_depth,
    }];

    while let Some(work) = stack.pop() {
        match work {
            CloneWork::SetDirMode { dst_path, mode } => {
                set_mode_if_unix(&dst_path, mode)?;
            }
            CloneWork::Enter {
                src_dir,
                dst_dir,
                rel_prefix,
                inside_git_dir,
                depth,
            } => {
                if depth > MAX_WALK_DEPTH {
                    return Err(SnapshotError::LimitExceeded(format!(
                        "staged workspace walk depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH}) at '{}'",
                        src_dir.display()
                    )));
                }

                let mut entries = Vec::new();
                for entry in fs::read_dir(&src_dir)? {
                    let entry = entry?;
                    let name = entry.file_name();
                    entries.push((name, entry.path()));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));

                let mut pending_subdirs: Vec<(CloneWork, CloneWork)> = Vec::new();

                for (name_os, src_path) in entries {
                    let Some(name) = name_os.to_str() else {
                        return Err(SnapshotError::InvalidState(format!(
                            "non-UTF-8 filename rejected fail-closed during staging: '{}'",
                            src_path.display()
                        )));
                    };
                    let rel = if rel_prefix.is_empty() {
                        name.to_string()
                    } else {
                        format!("{rel_prefix}/{name}")
                    };
                    let dst_path = dst_dir.join(&name_os);

                    let meta = fs::symlink_metadata(&src_path)?;
                    let ftype = meta.file_type();

                    // Special handling for root `.git` AND nested submodule `.git` entries (`CRIT-M2-02`).
                    if !inside_git_dir && name.eq_ignore_ascii_case(".git") {
                        if ftype.is_file() {
                            isolate_git_worktree(&src_path, &dst_path, &src_dir, ctx)?;
                            ctx.isolated_git_worktree = true;
                            continue;
                        } else if ftype.is_symlink() {
                            // Never propagate a `.git` symlink pointing outside the staging workspace.
                            return Err(SnapshotError::SymlinkEscape(src_path));
                        }
                    }

                    if ftype.is_symlink() {
                        if inside_git_dir {
                            ctx.omitted_symlink_paths.push(rel.clone());
                            ctx.omitted_secret_paths.push(rel);
                            continue;
                        }
                        handle_staged_symlink(&src_path, &dst_path, &rel, ctx)?;
                        continue;
                    }

                    if ftype.is_dir() {
                        count_staged_file(ctx)?;
                        let child_inside_git = inside_git_dir || name.eq_ignore_ascii_case(".git");
                        ensure_dir_private(&dst_path)?;
                        let dir_mode = sanitized_mode(&meta, true) | 0o700;
                        pending_subdirs.push((
                            CloneWork::SetDirMode {
                                dst_path: dst_path.clone(),
                                mode: dir_mode,
                            },
                            CloneWork::Enter {
                                src_dir: src_path,
                                dst_dir: dst_path,
                                rel_prefix: rel,
                                inside_git_dir: child_inside_git,
                                depth: depth + 1,
                            },
                        ));
                        continue;
                    }

                    if !ftype.is_file() {
                        return Err(SnapshotError::SpecialFile(src_path));
                    }

                    // Physically omit workspace secrets matching `deny_workspace_globs` (except `allow_workspace_globs`).
                    if !inside_git_dir && ctx.secret_matcher.is_denied(&rel) {
                        ctx.omitted_secret_paths.push(rel);
                        continue;
                    }

                    count_staged_file(ctx)?;
                    check_size_cap(&src_path, meta.len(), ctx.max_file_size_bytes)?;
                    let mode = sanitized_mode(&meta, false);

                    if ctx.redact_git_creds && is_git_config_rel_path(&rel) {
                        write_redacted_git_config(&src_path, &dst_path, mode, ctx)?;
                    } else {
                        clone_regular_file(&src_path, &dst_path, mode, ctx)?;
                    }
                }

                for (post_mode, enter) in pending_subdirs.into_iter().rev() {
                    stack.push(post_mode);
                    stack.push(enter);
                }
            }
        }
    }

    Ok(())
}

fn handle_staged_symlink(
    src_path: &Path,
    dst_path: &Path,
    rel: &str,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    if ctx.secret_matcher.is_denied(rel) {
        ctx.omitted_symlink_paths.push(rel.to_string());
        ctx.omitted_secret_paths.push(rel.to_string());
        return Ok(());
    }

    let target = fs::read_link(src_path)?;
    // Absolute symlinks would point directly into the host filesystem — omit them safely.
    if target.is_absolute() {
        ctx.omitted_symlink_paths.push(rel.to_string());
        ctx.omitted_secret_paths.push(rel.to_string());
        return Ok(());
    }

    // Resolve target lexically relative to `src_path.parent()` and check it stays inside `host_root`
    // and does not resolve to a denied secret path.
    let parent = src_path.parent().unwrap_or(ctx.host_root);
    let candidate = parent.join(&target);
    let resolved = match resolve_path_best_effort(&candidate) {
        Ok(r) => r,
        Err(_) => {
            ctx.omitted_symlink_paths.push(rel.to_string());
            ctx.omitted_secret_paths.push(rel.to_string());
            return Ok(());
        }
    };

    if !resolved.starts_with(ctx.host_root) {
        ctx.omitted_symlink_paths.push(rel.to_string());
        ctx.omitted_secret_paths.push(rel.to_string());
        return Ok(());
    }

    if let Ok(target_rel) = resolved.strip_prefix(ctx.host_root) {
        let target_rel_str = path_to_slash_string(target_rel);
        if ctx.secret_matcher.is_denied(&target_rel_str) {
            ctx.omitted_symlink_paths.push(rel.to_string());
            ctx.omitted_secret_paths.push(rel.to_string());
            return Ok(());
        }
    }

    count_staged_file(ctx)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&target, dst_path)?;
    }
    #[cfg(windows)]
    {
        let is_dir = resolved.is_dir();
        if is_dir {
            std::os::windows::fs::symlink_dir(&target, dst_path)?;
        } else {
            std::os::windows::fs::symlink_file(&target, dst_path)?;
        }
    }
    Ok(())
}

/// Materializes an isolated disposable `.git/` directory inside `staging_dir` for a Git worktree
/// or submodule (where `.git` is a regular file containing `gitdir: <path>`), ensuring:
/// - `.git` and `commondir` reads are bounded to 64 KiB and reject symlinks/special files (`CRIT-M2-02`).
/// - Both `gitdir` and `commondir` are canonicalized and validated against `hard_deny_paths` via
///   Unicode NFC case-insensitive `paths_overlap_ci`, rejecting `/`, `$HOME`, and non-Git dirs (`CRIT-M2-02`, `CRIT-M2-05`).
/// - Only a strict allowlist of Git metadata files/dirs is copied (never hooks, back-pointers, or
///   arbitrary host files), with inline credential redaction applied (`EXP-030`, `EXP-044`).
fn isolate_git_worktree(
    src_git_file: &Path,
    dst_git_dir: &Path,
    git_file_parent_dir: &Path,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    let raw = read_bounded_regular_text(src_git_file, MAX_GIT_POINTER_FILE_BYTES)?;

    let gitdir_raw = raw
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SnapshotError::InvalidState(format!(
                "malformed git worktree file '{}': missing 'gitdir:' directive",
                src_git_file.display()
            ))
        })?;

    let gitdir_canon = resolve_and_validate_git_target(gitdir_raw, git_file_parent_dir, ctx, true)?;

    // Validate `commondir` strictly before materializing any files into `dst_git_dir`.
    let commondir_file = gitdir_canon.join("commondir");
    let validated_commondir = match fs::symlink_metadata(&commondir_file) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(SnapshotError::SymlinkEscape(commondir_file));
            }
            if !m.file_type().is_file() {
                return Err(SnapshotError::SpecialFile(commondir_file));
            }
            let common_raw =
                read_bounded_regular_text(&commondir_file, MAX_GIT_POINTER_FILE_BYTES)?;
            let trimmed = common_raw.trim();
            if trimmed.is_empty() {
                return Err(SnapshotError::InvalidState(format!(
                    "empty git commondir file '{}'",
                    commondir_file.display()
                )));
            }
            let common_canon = resolve_and_validate_git_target(trimmed, &gitdir_canon, ctx, false)?;
            Some(common_canon)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(SnapshotError::Io(e)),
    };

    ensure_dir_private(dst_git_dir)?;

    // Track relative paths already copied from the worktree gitdir so commondir never overwrites
    // worktree-specific `HEAD` / `index` / `logs`.
    let mut copied_rel = BTreeSet::new();

    // 1. Copy ONLY strict Git metadata allowlist from `gitdir` (never `commondir`, `gitdir`,
    //    `hooks`, or arbitrary non-Git files).
    copy_allowlisted_git_dir_entries(
        &gitdir_canon,
        dst_git_dir,
        ALLOWED_GITDIR_TOP_FILES,
        ALLOWED_GIT_METADATA_TOP_DIRS,
        &mut copied_rel,
        ctx,
    )?;

    // 2. Materialize strict Git metadata allowlist from validated `commondir` without writing
    //    any `commondir` pointer file back to the host repo.
    if let Some(common_path) = validated_commondir {
        copy_allowlisted_git_dir_entries(
            &common_path,
            dst_git_dir,
            ALLOWED_COMMONDIR_TOP_FILES,
            ALLOWED_GIT_METADATA_TOP_DIRS,
            &mut copied_rel,
            ctx,
        )?;
    }

    Ok(())
}

fn resolve_and_validate_git_target(
    raw_target: &str,
    base_dir: &Path,
    ctx: &StagingContext<'_>,
    require_head: bool,
) -> Result<PathBuf, SnapshotError> {
    if raw_target.contains('\0') || raw_target.contains('\r') || raw_target.contains('\n') {
        return Err(SnapshotError::InvalidState(format!(
            "git metadata target '{raw_target}' contains forbidden control characters"
        )));
    }

    // Git never uses shell tilde expansion in `.git` / `commondir`; if a malicious `.git` file
    // specifies `gitdir: ~/.ssh`, expand against home to surface `HardDenyViolation` explicitly
    // and fail closed unconditionally (`CRIT-M2-02`).
    if raw_target.starts_with('~') {
        if let Some(home) = ctx.home_dir
            && let Ok(expanded) = expand_and_check_path(raw_target, home)
        {
            let resolved = resolve_path_best_effort(&expanded)?;
            check_not_hard_denied(&expanded, ctx.hard_deny_paths)?;
            check_not_hard_denied(&resolved, ctx.hard_deny_paths)?;
            if path_eq_ci(&resolved, home) || path_eq_ci(&expanded, home) {
                return Err(SnapshotError::InvalidState(format!(
                    "git metadata target '{raw_target}' resolves to $HOME"
                )));
            }
        }
        return Err(SnapshotError::InvalidState(format!(
            "git metadata target '{raw_target}' uses forbidden '~' path"
        )));
    }

    let p = PathBuf::from(raw_target);
    let joined = if p.is_absolute() { p } else { base_dir.join(p) };
    let resolved = resolve_path_best_effort(&joined)?;

    validate_git_dir_security(&joined, &resolved, ctx, require_head)?;
    Ok(resolved)
}

fn validate_git_dir_security(
    logical_path: &Path,
    resolved_path: &Path,
    ctx: &StagingContext<'_>,
    require_head: bool,
) -> Result<(), SnapshotError> {
    for candidate in [logical_path, resolved_path] {
        if is_filesystem_root(candidate) {
            return Err(SnapshotError::InvalidState(format!(
                "git metadata directory '{}' cannot be filesystem root",
                candidate.display()
            )));
        }
        if let Some(home) = ctx.home_dir
            && path_eq_ci(candidate, home)
        {
            return Err(SnapshotError::InvalidState(format!(
                "git metadata directory '{}' cannot be $HOME",
                candidate.display()
            )));
        }
        check_not_hard_denied(candidate, ctx.hard_deny_paths)?;
    }

    let gd_meta = fs::symlink_metadata(resolved_path)?;
    if gd_meta.file_type().is_symlink() {
        return Err(SnapshotError::SymlinkEscape(resolved_path.to_path_buf()));
    }
    if !gd_meta.is_dir() {
        return Err(SnapshotError::InvalidState(format!(
            "git metadata target '{}' is not a directory",
            resolved_path.display()
        )));
    }

    // Also canonicalize the existing directory via OS to catch mount aliases / disk casing (`CRIT-M2-02`, `CRIT-M2-05`).
    if let Ok(disk_canon) = fs::canonicalize(resolved_path) {
        if is_filesystem_root(&disk_canon) {
            return Err(SnapshotError::InvalidState(format!(
                "git metadata directory '{}' canonicalizes to root",
                disk_canon.display()
            )));
        }
        if let Some(home) = ctx.home_dir
            && path_eq_ci(&disk_canon, home)
        {
            return Err(SnapshotError::InvalidState(format!(
                "git metadata directory '{}' canonicalizes to $HOME",
                disk_canon.display()
            )));
        }
        check_not_hard_denied(&disk_canon, ctx.hard_deny_paths)?;
    }

    // Verify genuine Git metadata directory structure (`CRIT-M2-02`):
    // - `gitdir` MUST contain a valid regular non-symlink `HEAD` file.
    // - `commondir` MUST contain either a valid regular `HEAD` file OR an `objects/` directory
    //   alongside `refs/` (or `packed-refs`).
    if require_head {
        validate_git_head_file(&resolved_path.join("HEAD"))?;
    } else {
        let has_valid_head = validate_git_head_file(&resolved_path.join("HEAD")).is_ok();
        let has_objects = fs::symlink_metadata(resolved_path.join("objects"))
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        let has_refs_or_packed = fs::symlink_metadata(resolved_path.join("refs"))
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false)
            || fs::symlink_metadata(resolved_path.join("packed-refs"))
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                .unwrap_or(false);
        if !has_valid_head && !(has_objects && has_refs_or_packed) {
            return Err(SnapshotError::InvalidState(format!(
                "git commondir '{}' does not have a valid Git metadata structure (missing HEAD or objects/refs)",
                resolved_path.display()
            )));
        }
    }

    Ok(())
}

fn validate_git_head_file(head_path: &Path) -> Result<(), SnapshotError> {
    let raw =
        read_bounded_regular_text(head_path, MAX_GIT_POINTER_FILE_BYTES).map_err(|e| match e {
            SnapshotError::SymlinkEscape(p) => SnapshotError::SymlinkEscape(p),
            SnapshotError::SpecialFile(p) => SnapshotError::SpecialFile(p),
            SnapshotError::LimitExceeded(m) => SnapshotError::LimitExceeded(m),
            _ => SnapshotError::InvalidState(format!(
                "git metadata directory is missing a valid regular HEAD file at '{}'",
                head_path.display()
            )),
        })?;
    let trimmed = raw.trim();
    let is_symref = trimmed
        .strip_prefix("ref:")
        .map(|r| !r.trim().is_empty())
        .unwrap_or(false);
    let is_oid = matches!(trimmed.len(), 40 | 64) && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_symref && !is_oid {
        return Err(SnapshotError::InvalidState(format!(
            "invalid Git HEAD contents in '{}'",
            head_path.display()
        )));
    }
    Ok(())
}

fn copy_allowlisted_git_dir_entries(
    src_git_root: &Path,
    dst_git_dir: &Path,
    allowed_files: &[&str],
    allowed_dirs: &[&str],
    copied_rel: &mut BTreeSet<String>,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    for &file_name in allowed_files {
        let src_item = src_git_root.join(file_name);
        let meta = match fs::symlink_metadata(&src_item) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_item));
        }
        if !copied_rel.insert(file_name.to_string()) {
            continue;
        }

        count_staged_file(ctx)?;
        check_size_cap(&src_item, meta.len(), ctx.max_file_size_bytes)?;
        let dst_item = dst_git_dir.join(file_name);
        let mode = sanitized_mode(&meta, false);
        let git_rel = format!(".git/{file_name}");
        if ctx.redact_git_creds && is_git_config_rel_path(&git_rel) {
            write_redacted_git_config(&src_item, &dst_item, mode, ctx)?;
        } else {
            clone_regular_file(&src_item, &dst_item, mode, ctx)?;
        }
    }

    for &dir_name in allowed_dirs {
        let src_item = src_git_root.join(dir_name);
        let meta = match fs::symlink_metadata(&src_item) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if !meta.is_dir() {
            return Err(SnapshotError::SpecialFile(src_item));
        }
        count_staged_file(ctx)?;
        let dst_item = dst_git_dir.join(dir_name);
        ensure_dir_private(&dst_item)?;
        copy_git_metadata_tree(&src_item, &dst_item, dir_name, 1, copied_rel, ctx)?;
    }

    Ok(())
}

fn copy_git_metadata_tree(
    root_src_dir: &Path,
    root_dst_dir: &Path,
    root_rel_prefix: &str,
    root_depth: usize,
    copied_rel: &mut BTreeSet<String>,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    let mut stack = vec![(
        root_src_dir.to_path_buf(),
        root_dst_dir.to_path_buf(),
        root_rel_prefix.to_string(),
        root_depth,
    )];

    while let Some((src_dir, dst_dir, rel_prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(SnapshotError::LimitExceeded(format!(
                "git metadata walk depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH}) at '{}'",
                src_dir.display()
            )));
        }

        let mut entries = Vec::new();
        for entry in fs::read_dir(&src_dir)? {
            let entry = entry?;
            entries.push((entry.file_name(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs = Vec::new();
        for (name_os, src_path) in entries {
            let Some(name) = name_os.to_str() else {
                return Err(SnapshotError::InvalidState(format!(
                    "non-UTF-8 filename rejected fail-closed in git metadata: '{}'",
                    src_path.display()
                )));
            };
            let rel = if rel_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let dst_path = dst_dir.join(&name_os);

            let meta = fs::symlink_metadata(&src_path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                count_staged_file(ctx)?;
                ensure_dir_private(&dst_path)?;
                subdirs.push((src_path, dst_path, rel, depth + 1));
                continue;
            }
            if !meta.is_file() {
                return Err(SnapshotError::SpecialFile(src_path));
            }
            let git_rel = format!(".git/{rel}");
            if ctx.secret_matcher.is_denied(&git_rel) {
                ctx.omitted_secret_paths.push(git_rel);
                continue;
            }
            if !copied_rel.insert(rel.clone()) {
                continue;
            }

            count_staged_file(ctx)?;
            check_size_cap(&src_path, meta.len(), ctx.max_file_size_bytes)?;
            let mode = sanitized_mode(&meta, false);
            if ctx.redact_git_creds && is_git_config_rel_path(&git_rel) {
                write_redacted_git_config(&src_path, &dst_path, mode, ctx)?;
            } else {
                clone_regular_file(&src_path, &dst_path, mode, ctx)?;
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(())
}

fn read_bounded_regular_text(path: &Path, max_bytes: u64) -> Result<String, SnapshotError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SnapshotError::SymlinkEscape(path.to_path_buf()));
    }
    if !meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path.to_path_buf()));
    }
    if meta.len() > max_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "file '{}' size {} bytes exceeds cap of {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    let f = open_regular_nofollow_nonblock(path)?;
    let fd_meta = f.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path.to_path_buf()));
    }
    if fd_meta.len() > max_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "file '{}' size {} bytes exceeds cap of {} bytes",
            path.display(),
            fd_meta.len(),
            max_bytes
        )));
    }
    let mut bytes = Vec::with_capacity((fd_meta.len().min(max_bytes) as usize).saturating_add(1));
    f.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "file '{}' exceeded cap of {} bytes while reading",
            path.display(),
            max_bytes
        )));
    }
    String::from_utf8(bytes).map_err(|_| {
        SnapshotError::InvalidState(format!("file '{}' is not valid UTF-8 text", path.display()))
    })
}

fn is_git_config_rel_path(rel: &str) -> bool {
    let forward = rel.replace('\\', "/");
    let segments: Vec<&str> = forward.split('/').filter(|s| !s.is_empty()).collect();
    let Some(git_idx) = segments
        .iter()
        .rposition(|seg| seg.eq_ignore_ascii_case(".git"))
    else {
        return false;
    };
    let under_git = &segments[git_idx + 1..];
    if under_git.is_empty() {
        return false;
    }
    if matches!(
        under_git[0].to_ascii_lowercase().as_str(),
        "objects" | "refs" | "logs" | "hooks"
    ) {
        return false;
    }
    let file_lower = under_git[under_git.len() - 1].to_ascii_lowercase();
    file_lower == "config" || file_lower.starts_with("config.")
}

fn write_redacted_git_config(
    src_path: &Path,
    dst_path: &Path,
    mode: u32,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    let src = open_regular_nofollow_nonblock(src_path)?;
    let fd_meta = src.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
    }
    check_size_cap(src_path, fd_meta.len(), ctx.max_file_size_bytes)?;
    let mut bytes = Vec::with_capacity(fd_meta.len().min(64 * 1024) as usize);
    src.take(ctx.max_file_size_bytes + 1)
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > ctx.max_file_size_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "git config '{}' exceeded max_file_size_bytes {} while reading",
            src_path.display(),
            ctx.max_file_size_bytes
        )));
    }

    let out_bytes = match std::str::from_utf8(&bytes) {
        Ok(text) => {
            let (redacted, count) = redact_git_config_credentials(text);
            ctx.redacted_git_urls += count;
            redacted.into_bytes()
        }
        Err(_) => bytes,
    };

    let mut dst = create_staged_file(dst_path, mode | 0o200)?;
    if let Err(e) = dst.write_all(&out_bytes).and_then(|()| dst.flush()) {
        drop(dst);
        let _ = fs::remove_file(dst_path);
        return Err(SnapshotError::Io(e));
    }
    set_fd_mode_if_unix(&dst, mode)?;
    drop(dst);
    ctx.files_copied += 1;
    Ok(())
}

/// Redacts inline URL credentials AND sensitive `http*.extraHeader` authentication headers in a
/// Git config string (`EXP-030`, `EXP-056`), returning `(redacted_text, redacted_count)`.
///
/// Hardening (`MED-M2-01`):
/// - Unfolds backslash (`\`) line continuations on non-comment lines before redacting.
/// - Handles passwords containing `]` or `)` without terminating authority parsing early.
/// - Redacts `http.extraHeader` / `http.<url>.extraHeader` authorization/bearer/basic/token/cookie headers.
/// - Preserves SCP-style SSH URLs (`git@github.com:org/repo.git`), plain URLs without userinfo,
///   email addresses, and `@` characters occurring in the URL path component.
pub fn redact_git_config_credentials(content: &str) -> (String, usize) {
    let unfolded = unfold_git_ini_continuations(content);
    let has_trailing_nl = unfolded.ends_with('\n');
    let mut out = String::with_capacity(unfolded.len());
    let mut count = 0usize;
    let mut current_section = String::new();

    let lines: Vec<&str> = if has_trailing_nl {
        unfolded[..unfolded.len() - 1].split('\n').collect()
    } else if unfolded.is_empty() {
        Vec::new()
    } else {
        unfolded.split('\n').collect()
    };

    for (idx, raw_line) in lines.iter().enumerate() {
        let (line_out, line_count) = redact_git_config_line(raw_line, &mut current_section);
        out.push_str(&line_out);
        count += line_count;
        if idx + 1 < lines.len() || has_trailing_nl {
            out.push('\n');
        }
    }

    (out, count)
}

fn unfold_git_ini_continuations(content: &str) -> String {
    if !content.contains('\\') {
        return content.to_string();
    }

    let mut out = String::with_capacity(content.len());
    let mut in_quotes = false;
    let mut continuing = false;
    let mut cursor = 0usize;
    let bytes = content.as_bytes();

    while cursor < bytes.len() {
        let line_start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b'\n' {
            cursor += 1;
        }
        let has_nl = cursor < bytes.len() && bytes[cursor] == b'\n';
        let raw_line = &content[line_start..cursor];
        let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if has_nl {
            cursor += 1;
        }

        if !continuing {
            in_quotes = false;
        }

        let mut in_comment = false;
        let mut pending_escape = false;
        for ch in line_no_cr.chars() {
            if in_comment {
                break;
            }
            if pending_escape {
                pending_escape = false;
                continue;
            }
            match ch {
                '\\' => pending_escape = true,
                '"' => in_quotes = !in_quotes,
                '#' | ';' if !in_quotes => in_comment = true,
                _ => {}
            }
        }

        if pending_escape && !in_comment && has_nl {
            // Unescaped trailing `\` outside a comment continues onto the next physical line.
            out.push_str(&line_no_cr[..line_no_cr.len() - 1]);
            continuing = true;
        } else {
            out.push_str(raw_line);
            if has_nl {
                out.push('\n');
            }
            continuing = false;
            in_quotes = false;
        }
    }

    out
}

fn redact_git_config_line(line: &str, current_section: &mut String) -> (String, usize) {
    let trimmed_start = line.trim_start();
    let leading_len = line.len() - trimmed_start.len();

    if trimmed_start.starts_with('[')
        && let Some(close_rel) = find_section_close_bracket(trimmed_start)
    {
        let header_end = leading_len + close_rel + 1;
        let header_slice = &line[..header_end];
        let inner = &trimmed_start[1..close_rel];
        let sec_name = inner
            .split(|c: char| c.is_ascii_whitespace() || c == '"' || c == '.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        *current_section = sec_name;

        let (redacted_header, header_count) = redact_urls_in_slice(header_slice, true);
        let remainder = &line[header_end..];
        if remainder.trim().is_empty() {
            let mut out = redacted_header;
            out.push_str(remainder);
            return (out, header_count);
        }
        let (redacted_rem, rem_count) = redact_git_kv_fragment(remainder, current_section);
        let mut out = redacted_header;
        out.push_str(&redacted_rem);
        return (out, header_count + rem_count);
    }

    redact_git_kv_fragment(line, current_section)
}

fn find_section_close_bracket(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch == ']' && !in_quotes {
            return Some(idx);
        }
    }
    None
}

fn redact_git_kv_fragment(fragment: &str, current_section: &str) -> (String, usize) {
    let trimmed = fragment.trim_start();
    if trimmed.starts_with('#') || trimmed.starts_with(';') {
        return redact_urls_in_slice(fragment, false);
    }

    if current_section == "http"
        && let Some(eq_pos) = fragment.find('=')
    {
        let key = fragment[..eq_pos].trim();
        if key.eq_ignore_ascii_case("extraheader") {
            let val_raw = &fragment[eq_pos + 1..];
            let val_trimmed = val_raw.trim().trim_matches('"').trim();
            if is_sensitive_http_extra_header(val_trimmed)
                && !val_trimmed.eq_ignore_ascii_case("REDACTED")
            {
                let leading_ws_len = val_raw.len() - val_raw.trim_start().len();
                let mut out = String::with_capacity(eq_pos + 1 + leading_ws_len + 8);
                out.push_str(&fragment[..eq_pos + 1]);
                out.push_str(&val_raw[..leading_ws_len]);
                out.push_str("REDACTED");
                return (out, 1);
            }
        }
    }

    redact_urls_in_slice(fragment, false)
}

fn is_sensitive_http_extra_header(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("bearer ")
        || lower.contains("basic ")
        || lower.contains("token")
        || lower.contains("cookie:")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("x-auth")
        || lower.contains("private-token")
        || lower.contains("secret")
        || lower.contains("password")
}

fn redact_urls_in_slice(content: &str, in_section_header: bool) -> (String, usize) {
    let mut out = String::with_capacity(content.len());
    let mut count = 0usize;
    let mut cursor = 0usize;

    while let Some(rel_sep) = content[cursor..].find("://") {
        let sep_idx = cursor + rel_sep;
        // Identify the scheme immediately before `://`.
        let scheme_start = content[cursor..sep_idx]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map(|pos| cursor + pos + 1)
            .unwrap_or(cursor);
        let scheme = &content[scheme_start..sep_idx];
        let scheme_lower = scheme.to_ascii_lowercase();

        // Check whether this URL begins inside double quotes so `]` inside a quoted subsection
        // header URL password does not prematurely terminate authority scanning.
        let inside_quotes = in_section_header
            && content[..scheme_start]
                .chars()
                .filter(|&c| c == '"')
                .count()
                % 2
                == 1;

        let auth_start = sep_idx + 3;
        let auth_end = content[auth_start..]
            .find(|c: char| {
                if matches!(c, '/' | '?' | '#' | '"' | '\'' | '\r' | '\n' | ' ' | '\t') {
                    return true;
                }
                in_section_header && !inside_quotes && c == ']'
            })
            .map(|pos| auth_start + pos)
            .unwrap_or(content.len());

        let authority = &content[auth_start..auth_end];
        let should_redact_scheme = matches!(
            scheme_lower.as_str(),
            "http" | "https" | "git" | "ftp" | "ftps" | "ssh"
        );

        if should_redact_scheme
            && let Some(at_pos) = authority.rfind('@')
            && at_pos > 0
        {
            let userinfo = &authority[..at_pos];
            let needs_redact = if scheme_lower == "ssh" {
                userinfo.contains(':') && userinfo != "REDACTED"
            } else {
                userinfo != "REDACTED"
            };
            if needs_redact {
                out.push_str(&content[cursor..auth_start]);
                out.push_str("REDACTED");
                out.push_str(&authority[at_pos..]);
                count += 1;
                cursor = auth_end;
                continue;
            }
        }

        out.push_str(&content[cursor..auth_end]);
        cursor = auth_end;
    }

    out.push_str(&content[cursor..]);
    (out, count)
}

fn clone_regular_file(
    src_path: &Path,
    dst_path: &Path,
    mode: u32,
    ctx: &mut StagingContext<'_>,
) -> Result<(), SnapshotError> {
    if ctx.prefer_cow {
        match try_cow_clone_file(src_path, dst_path, mode, ctx.max_file_size_bytes)? {
            CowOutcome::Cloned => {
                ctx.files_cow_cloned += 1;
                return Ok(());
            }
            CowOutcome::Fallback => {}
        }
    }

    copy_regular_file_buffered(src_path, dst_path, mode, ctx.max_file_size_bytes)?;
    ctx.files_copied += 1;
    Ok(())
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
enum CowOutcome {
    Cloned,
    Fallback,
}

fn try_cow_clone_file(
    src_path: &Path,
    dst_path: &Path,
    mode: u32,
    max_file_size_bytes: u64,
) -> Result<CowOutcome, SnapshotError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;

        // Linux `FICLONE` ioctl number: `_IOW(0x94, 9, int)` == `0x40049409`.
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;

        let src = open_regular_nofollow_nonblock(src_path)?;
        let fd_meta = src.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
        }
        check_size_cap(src_path, fd_meta.len(), max_file_size_bytes)?;

        let dst = create_staged_file(dst_path, mode | 0o200)?;
        let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
        if rc == 0 {
            let dst_meta = dst.metadata()?;
            if dst_meta.len() > max_file_size_bytes {
                drop(dst);
                let _ = fs::remove_file(dst_path);
                return Err(SnapshotError::LimitExceeded(format!(
                    "cloned file '{}' size {} bytes exceeds max_file_size_bytes {}",
                    src_path.display(),
                    dst_meta.len(),
                    max_file_size_bytes
                )));
            }
            set_fd_mode_if_unix(&dst, mode)?;
            return Ok(CowOutcome::Cloned);
        }
        drop(dst);
        let _ = fs::remove_file(dst_path);
        Ok(CowOutcome::Fallback)
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        const CLONE_NOFOLLOW: u32 = 0x0001;
        unsafe extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }

        // Pre-validate source fd (`O_NOFOLLOW | O_NONBLOCK`), size cap, and BSD `st_flags`
        // (fall back to buffered copy if immutable/append-only flags are set so cleanup never hangs).
        let src = open_regular_nofollow_nonblock(src_path)?;
        let fd_meta = src.metadata()?;
        if !fd_meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
        }
        check_size_cap(src_path, fd_meta.len(), max_file_size_bytes)?;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src.as_raw_fd(), &mut st) } != 0 || st.st_flags != 0 {
            return Ok(CowOutcome::Fallback);
        }

        let Ok(src_c) = CString::new(src_path.as_os_str().as_bytes()) else {
            return Ok(CowOutcome::Fallback);
        };
        let Ok(dst_c) = CString::new(dst_path.as_os_str().as_bytes()) else {
            return Ok(CowOutcome::Fallback);
        };
        let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            let dst = open_regular_nofollow_nonblock(dst_path)?;
            let dst_meta = dst.metadata()?;
            if !dst_meta.file_type().is_file() || dst_meta.len() > max_file_size_bytes {
                drop(dst);
                let _ = fs::remove_file(dst_path);
                if dst_meta.len() > max_file_size_bytes {
                    return Err(SnapshotError::LimitExceeded(format!(
                        "cloned file '{}' size {} bytes exceeds max_file_size_bytes {}",
                        src_path.display(),
                        dst_meta.len(),
                        max_file_size_bytes
                    )));
                }
                return Ok(CowOutcome::Fallback);
            }
            // Strip any SUID/SGID/sticky bits via `fchmod` on the open fd (`MED-M2-03`).
            set_fd_mode_if_unix(&dst, mode)?;
            return Ok(CowOutcome::Cloned);
        }
        let _ = fs::remove_file(dst_path);
        Ok(CowOutcome::Fallback)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (src_path, dst_path, mode, max_file_size_bytes);
        Ok(CowOutcome::Fallback)
    }
}

fn copy_regular_file_buffered(
    src_path: &Path,
    dst_path: &Path,
    mode: u32,
    max_file_size_bytes: u64,
) -> Result<(), SnapshotError> {
    let mut src = open_regular_nofollow_nonblock(src_path)?;
    let fd_meta = src.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(src_path.to_path_buf()));
    }
    check_size_cap(src_path, fd_meta.len(), max_file_size_bytes)?;

    let mut dst = create_staged_file(dst_path, mode | 0o200)?;
    let mut buf = [0u8; 64 * 1024];
    let mut written: u64 = 0;

    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(dst);
                let _ = fs::remove_file(dst_path);
                return Err(SnapshotError::Io(e));
            }
        };
        written = written.saturating_add(n as u64);
        if written > max_file_size_bytes {
            drop(dst);
            let _ = fs::remove_file(dst_path);
            return Err(SnapshotError::LimitExceeded(format!(
                "file '{}' exceeded max_file_size_bytes {} during staging copy",
                src_path.display(),
                max_file_size_bytes
            )));
        }
        if let Err(e) = dst.write_all(&buf[..n]) {
            drop(dst);
            let _ = fs::remove_file(dst_path);
            return Err(SnapshotError::Io(e));
        }
    }

    dst.flush()?;
    set_fd_mode_if_unix(&dst, mode)?;
    drop(dst);
    Ok(())
}

fn create_staged_file(dst_path: &Path, mode: u32) -> Result<File, SnapshotError> {
    reject_if_symlink(dst_path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode & 0o0777).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(opts.open(dst_path)?)
}

fn count_staged_file(ctx: &mut StagingContext<'_>) -> Result<(), SnapshotError> {
    ctx.files_seen += 1;
    if ctx.files_seen > ctx.max_files {
        return Err(SnapshotError::LimitExceeded(format!(
            "staged workspace file count exceeded policy.snapshot.max_files ({})",
            ctx.max_files
        )));
    }
    Ok(())
}

fn check_size_cap(path: &Path, size: u64, max_bytes: u64) -> Result<(), SnapshotError> {
    if size > max_bytes {
        return Err(SnapshotError::LimitExceeded(format!(
            "file '{}' size {} bytes exceeds max_file_size_bytes {}",
            path.display(),
            size,
            max_bytes
        )));
    }
    Ok(())
}

fn path_to_slash_string(p: &Path) -> String {
    let mut parts = Vec::new();
    for comp in p.components() {
        if let Component::Normal(s) = comp {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

/// Creates an isolated per-session Ephemeral Agent-State Overlay (`0700`) and seeds ONLY existing
/// files listed in `policy.agent_state.seed_ro_paths` after verifying `hard_deny_paths` safety
/// and opening with `O_NOFOLLOW` (`CRIT-01`, `EXP-025`).
///
/// The sandboxed agent can read/write inside `overlay_dir` without ever modifying real `$HOME`
/// agent configs (`~/.claude/settings.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, etc.).
pub fn create_ephemeral_agent_overlay(
    home_dir: &Path,
    overlay_dir: &Path,
    policy: &Policy,
) -> Result<PathBuf, SnapshotError> {
    let canonical_home = resolve_path_best_effort(home_dir)?;
    let overlay_canon = resolve_path_best_effort(overlay_dir)?;
    if path_eq_ci(&overlay_canon, &canonical_home) {
        return Err(SnapshotError::InvalidState(
            "ephemeral agent overlay_dir must not equal host home_dir".into(),
        ));
    }

    let hard_denies = resolve_hard_deny_paths(policy, Some(&canonical_home))?;
    check_not_hard_denied(&overlay_canon, &hard_denies)?;

    ensure_empty_or_new_private_dir(overlay_dir)?;
    let _ = write_supervisor_pid_marker(overlay_dir)?;

    let seed_result = seed_overlay_contents(&canonical_home, overlay_dir, &hard_denies, policy);
    if let Err(e) = seed_result {
        let _ = remove_dir_all_force(overlay_dir);
        let _ = remove_supervisor_pid_marker(overlay_dir);
        return Err(e);
    }

    Ok(overlay_dir.to_path_buf())
}

fn seed_overlay_contents(
    canonical_home: &Path,
    overlay_dir: &Path,
    hard_denies: &[PathBuf],
    policy: &Policy,
) -> Result<(), SnapshotError> {
    // Pre-create redirect subdirectories referenced by `policy.agent_state.env_redirect`.
    for template in policy.agent_state.env_redirect.values() {
        if let Some(sub) = extract_overlay_redirect_subdir(template) {
            let dir = overlay_dir.join(sub);
            ensure_dir_private(&dir)?;
        }
    }

    let xdg_config_sub = policy
        .agent_state
        .env_redirect
        .get("XDG_CONFIG_HOME")
        .and_then(|t| extract_overlay_redirect_subdir(t));
    let xdg_data_sub = policy
        .agent_state
        .env_redirect
        .get("XDG_DATA_HOME")
        .and_then(|t| extract_overlay_redirect_subdir(t));
    let xdg_cache_sub = policy
        .agent_state
        .env_redirect
        .get("XDG_CACHE_HOME")
        .and_then(|t| extract_overlay_redirect_subdir(t));

    for raw_seed in &policy.agent_state.seed_ro_paths {
        let expanded = expand_and_check_path(raw_seed, canonical_home)?;
        let resolved = resolve_path_best_effort(&expanded)?;

        // Fail-closed: never seed any path overlapping `hard_deny_paths` (NFC + case-insensitive
        // via `paths_overlap_ci` to defeat macOS APFS / Windows NTFS case-folding, `CRIT-M2-05`).
        check_not_hard_denied(&resolved, hard_denies)?;
        check_not_hard_denied(&expanded, hard_denies)?;
        if let Ok(disk_canon) = fs::canonicalize(&expanded) {
            check_not_hard_denied(&disk_canon, hard_denies)?;
        }

        // Fail-closed: reject intermediate directory symlinks (e.g. `~/.claude -> /etc`)
        // or relative traversal components between `canonical_home` and the seeded leaf file.
        // On macOS, tolerate ONLY the OS root symlink alias (`/var` -> `/private/var`,
        // `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`) for absolute seed paths.
        let allowed_macos_private_alias = cfg!(target_os = "macos")
            && !raw_seed.starts_with('~')
            && expanded
                .strip_prefix("/")
                .ok()
                .is_some_and(|rest| resolved == Path::new("/private").join(rest));
        if resolved != expanded && !allowed_macos_private_alias {
            return Err(SnapshotError::SymlinkEscape(expanded));
        }

        let meta = match fs::symlink_metadata(&expanded) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };

        // Fail-closed against planted symlinks or special files at seed locations (`O_NOFOLLOW`).
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(expanded));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(expanded));
        }
        check_size_cap(&expanded, meta.len(), policy.snapshot.max_file_size_bytes)?;

        let mapped_rel = map_seed_relative_path(
            &expanded,
            canonical_home,
            xdg_config_sub.as_deref(),
            xdg_data_sub.as_deref(),
            xdg_cache_sub.as_deref(),
        )?;
        let dst_path = overlay_dir.join(&mapped_rel);
        if let Some(parent) = dst_path.parent() {
            ensure_dir_private(parent)?;
        }

        copy_regular_file_buffered(
            &expanded,
            &dst_path,
            0o600,
            policy.snapshot.max_file_size_bytes,
        )?;
    }

    Ok(())
}

fn detect_canonical_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    let raw = std::env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let raw = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty());
    #[cfg(not(any(unix, windows)))]
    let raw: Option<std::ffi::OsString> = None;

    raw.map(PathBuf::from)
        .and_then(|p| resolve_path_best_effort(&p).ok().or(Some(p)))
}

fn resolve_hard_deny_paths(
    policy: &Policy,
    home_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, SnapshotError> {
    let mut hard_denies = Vec::new();
    for raw in &policy.filesystem.hard_deny_paths {
        let expanded = if let Some(home) = home_dir {
            expand_and_check_path(raw, home)?
        } else if raw.starts_with('~') {
            continue;
        } else {
            let p = PathBuf::from(raw);
            if !p.is_absolute() {
                continue;
            }
            p
        };
        let resolved = resolve_path_best_effort(&expanded)?;
        hard_denies.push(resolved);
        if hard_denies.last() != Some(&expanded) {
            hard_denies.push(expanded);
        }
    }
    Ok(hard_denies)
}

fn check_not_hard_denied(candidate: &Path, hard_denies: &[PathBuf]) -> Result<(), SnapshotError> {
    for denied in hard_denies {
        if paths_overlap_ci(candidate, denied) {
            return Err(SnapshotError::Policy(PolicyError::HardDenyViolation {
                allowed: candidate.to_path_buf(),
                denied: denied.clone(),
            }));
        }
    }
    Ok(())
}

fn is_filesystem_root(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let mut has_normal = false;
    for comp in path.components() {
        if matches!(comp, Component::Normal(_)) {
            has_normal = true;
            break;
        }
    }
    !has_normal
}

fn ensure_empty_or_new_private_dir(dir: &Path) -> Result<(), SnapshotError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SnapshotError::SymlinkEscape(dir.to_path_buf()));
            }
            if !meta.is_dir() {
                return Err(SnapshotError::InvalidState(format!(
                    "expected directory at '{}', found non-directory",
                    dir.display()
                )));
            }
            if fs::read_dir(dir)?.next().is_some() {
                return Err(SnapshotError::InvalidState(format!(
                    "target staging/overlay directory '{}' must be empty before creation",
                    dir.display()
                )));
            }
            set_mode_if_unix(dir, 0o700)?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => ensure_dir_private(dir),
        Err(e) => Err(SnapshotError::Io(e)),
    }
}

fn extract_overlay_redirect_subdir(template: &str) -> Option<PathBuf> {
    let rest = template.strip_prefix("$CAGEBOX_AGENT_HOME/")?;
    let rel = Path::new(rest);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    Some(rel.to_path_buf())
}

fn map_seed_relative_path(
    expanded: &Path,
    canonical_home: &Path,
    xdg_config_sub: Option<&Path>,
    xdg_data_sub: Option<&Path>,
    xdg_cache_sub: Option<&Path>,
) -> Result<PathBuf, SnapshotError> {
    if let Ok(rel) = expanded.strip_prefix(canonical_home) {
        if let Some(cfg_sub) = xdg_config_sub
            && let Ok(rest) = rel.strip_prefix(".config")
        {
            return Ok(cfg_sub.join(rest));
        }
        if let Some(data_sub) = xdg_data_sub
            && let Ok(rest) = rel.strip_prefix(Path::new(".local").join("share"))
        {
            return Ok(data_sub.join(rest));
        }
        if let Some(cache_sub) = xdg_cache_sub
            && let Ok(rest) = rel.strip_prefix(".cache")
        {
            return Ok(cache_sub.join(rest));
        }
        return Ok(rel.to_path_buf());
    }

    let file_name = expanded.file_name().ok_or_else(|| {
        SnapshotError::InvalidState(format!(
            "seed_ro_path '{}' has no file name",
            expanded.display()
        ))
    })?;
    // Include a deterministic 12-hex hash prefix of the full path so two external seeds with the
    // same basename (e.g. `/etc/a/config.json` and `/opt/b/config.json`) never collide (`LOW-M2-01`).
    let path_hash = blake3::hash(expanded.as_os_str().as_encoded_bytes()).to_hex();
    Ok(Path::new("seeded").join(&path_hash[..12]).join(file_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_inline_git_credentials_without_breaking_safe_urls() {
        let cfg = r#"
[user]
    email = dev@example.com
[remote "origin"]
    url = https://ghp_secret123@github.com/org/repo.git
    pushurl = https://alice:s3cr3t!@gitlab.com:443/org/repo.git
[remote "ssh_safe"]
    url = git@github.com:org/repo.git
[remote "ssh_pass"]
    url = ssh://user:pass@git.internal/repo.git
[remote "public"]
    url = https://github.com/org/repo@v2
[url "https://tok_xyz@github.com/"]
    insteadOf = git://github.com/
"#;
        let (redacted, count) = redact_git_config_credentials(cfg);
        assert_eq!(count, 4);
        assert!(!redacted.contains("ghp_secret123"));
        assert!(!redacted.contains("s3cr3t!"));
        assert!(!redacted.contains("user:pass"));
        assert!(!redacted.contains("tok_xyz"));
        assert!(redacted.contains("https://REDACTED@github.com/org/repo.git"));
        assert!(redacted.contains("https://REDACTED@gitlab.com:443/org/repo.git"));
        assert!(redacted.contains("ssh://REDACTED@git.internal/repo.git"));
        assert!(redacted.contains("[url \"https://REDACTED@github.com/\"]"));
        // Safe fields untouched
        assert!(redacted.contains("email = dev@example.com"));
        assert!(redacted.contains("url = git@github.com:org/repo.git"));
        assert!(redacted.contains("url = https://github.com/org/repo@v2"));
    }
}
