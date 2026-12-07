use crate::cas::{
    CasStore, has_sqlite_extension, has_sqlite_magic, is_sqlite_companion_name, is_sqlite_file,
    open_regular_nofollow_nonblock,
};
use crate::error::SnapshotError;
use crate::paths::{
    MAX_WALK_DEPTH, ensure_dir_private, is_symlink_or_reparse, reject_if_symlink,
    set_fd_mode_if_unix,
};
use cagebox_policy::Policy;
use chrono::{SecondsFormat, Utc};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Filesystem entry type recorded in a [`SnapshotManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Symlink,
    Dir,
}

/// Deterministic metadata for one workspace entry in a [`SnapshotManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub size: u64,
    /// Sanitized Unix mode (`mode & 0o0777` — SUID/SGID/sticky always stripped).
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub is_sqlite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sqlite_companions: Vec<String>,
}

/// Full-state workspace snapshot manifest persisted as `step-<n>.manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub schema_version: u32,
    pub session_id: String,
    pub step_num: i64,
    pub label: String,
    pub created_at: String,
    pub entries: BTreeMap<String, ManifestEntry>,
    pub manifest_hash: String,
}

/// Differences between two [`SnapshotManifest`]s (`old` -> `new`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

impl ManifestDiff {
    pub fn files_changed(&self) -> usize {
        self.added.len() + self.modified.len() + self.removed.len()
    }
}

/// Computes the deterministic BLAKE3 digest of a manifest's canonical contents.
pub fn compute_manifest_hash(manifest: &SnapshotManifest) -> Result<String, SnapshotError> {
    #[derive(Serialize)]
    struct CanonicalManifest<'a> {
        schema_version: u32,
        session_id: &'a str,
        step_num: i64,
        label: &'a str,
        created_at: &'a str,
        entries: &'a BTreeMap<String, ManifestEntry>,
    }

    let canonical = CanonicalManifest {
        schema_version: manifest.schema_version,
        session_id: &manifest.session_id,
        step_num: manifest.step_num,
        label: &manifest.label,
        created_at: &manifest.created_at,
        entries: &manifest.entries,
    };
    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cagebox.manifest.v1\0");
    hasher.update(&bytes);
    Ok(hasher.finalize().to_hex().to_string())
}

/// Returns `manifest_dir/step-<step_num>.manifest.json`.
pub fn manifest_path(manifest_dir: &Path, step_num: i64) -> PathBuf {
    manifest_dir.join(format!("step-{step_num}.manifest.json"))
}

/// Loads and integrity-checks a persisted snapshot manifest (`O_NOFOLLOW | O_NONBLOCK` on Unix).
pub fn load_manifest(
    manifest_dir: &Path,
    step_num: i64,
) -> Result<SnapshotManifest, SnapshotError> {
    let path = manifest_path(manifest_dir, step_num);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(SnapshotError::SnapshotNotFound(format!(
                "step {step_num} ({})",
                path.display()
            )));
        }
        Err(e) => return Err(SnapshotError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(SnapshotError::SymlinkEscape(path));
    }
    if !meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path));
    }
    let mut f = open_regular_nofollow_nonblock(&path)?;
    let fd_meta = f.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(SnapshotError::SpecialFile(path));
    }
    let mut raw = Vec::with_capacity(fd_meta.len().min(64 * 1024 * 1024) as usize);
    f.read_to_end(&mut raw)?;
    let manifest: SnapshotManifest = serde_json::from_slice(&raw)?;
    let recomputed = compute_manifest_hash(&manifest)?;
    if recomputed != manifest.manifest_hash {
        return Err(SnapshotError::InvalidState(format!(
            "manifest hash mismatch in '{}': expected {}, computed {}",
            path.display(),
            manifest.manifest_hash,
            recomputed
        )));
    }
    Ok(manifest)
}

/// Computes the diff between an earlier manifest `before` and a later manifest `after`.
pub fn diff_manifests(before: &SnapshotManifest, after: &SnapshotManifest) -> ManifestDiff {
    let mut diff = ManifestDiff::default();
    for (path, after_entry) in &after.entries {
        match before.entries.get(path) {
            None => diff.added.push(path.clone()),
            Some(before_entry) if before_entry != after_entry => diff.modified.push(path.clone()),
            Some(_) => {}
        }
    }
    for path in before.entries.keys() {
        if !after.entries.contains_key(path) {
            diff.removed.push(path.clone());
        }
    }
    diff
}

/// Captures a full-state snapshot of `workspace` into `cas` and atomically writes
/// `step-<step_num>.manifest.json` inside `manifest_dir`.
///
/// Security invariants:
/// - Uses `lstat` (`symlink_metadata`) + `O_NOFOLLOW | O_NONBLOCK`; rejects FIFOs/sockets/devices.
/// - Enforces `policy.snapshot.max_files` and `policy.snapshot.max_file_size_bytes`.
/// - Strips SUID/SGID/sticky bits (`mode & 0o0777`).
/// - Captures local SQLite databases via the SQLite Online Backup API (WAL-free consistent image)
///   while recording companion `-wal`/`-shm`/`-journal` presence in `sqlite_companions`.
/// - Respects `policy.snapshot.exclude_globs` while **NEVER** excluding `*.db`, `*.sqlite*`, or
///   `__pycache__` (preventing `.pyc` backdoors or DB drift from surviving `rewind`).
pub fn take_snapshot(
    workspace: &Path,
    cas: &CasStore,
    manifest_dir: &Path,
    session_id: &str,
    step_num: i64,
    label: &str,
    policy: &Policy,
) -> Result<SnapshotManifest, SnapshotError> {
    let ws_meta = fs::symlink_metadata(workspace)?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err(SnapshotError::InvalidState(format!(
            "snapshot workspace '{}' must be a real directory",
            workspace.display()
        )));
    }

    ensure_dir_private(manifest_dir)?;

    let exclude_matcher = SnapshotExcludeMatcher::compile(&policy.snapshot.exclude_globs)?;
    let mut entries = BTreeMap::new();
    let mut files_seen: usize = 0;

    walk_snapshot_dir(
        workspace,
        "",
        cas,
        &exclude_matcher,
        policy.snapshot.max_files,
        policy.snapshot.max_file_size_bytes,
        false,
        0,
        &mut files_seen,
        &mut entries,
    )?;

    let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut manifest = SnapshotManifest {
        schema_version: 1,
        session_id: session_id.to_string(),
        step_num,
        label: label.to_string(),
        created_at,
        entries,
        manifest_hash: String::new(),
    };
    manifest.manifest_hash = compute_manifest_hash(&manifest)?;

    write_manifest_atomic(manifest_dir, &manifest)?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn walk_snapshot_dir(
    root_dir: &Path,
    root_rel_prefix: &str,
    cas: &CasStore,
    excludes: &SnapshotExcludeMatcher,
    max_files: usize,
    max_file_size_bytes: u64,
    root_inside_excluded_dir: bool,
    root_depth: usize,
    files_seen: &mut usize,
    entries: &mut BTreeMap<String, ManifestEntry>,
) -> Result<(), SnapshotError> {
    struct WalkFrame {
        dir: PathBuf,
        rel_prefix: String,
        inside_excluded_dir: bool,
        depth: usize,
    }

    let mut stack = vec![WalkFrame {
        dir: root_dir.to_path_buf(),
        rel_prefix: root_rel_prefix.to_string(),
        inside_excluded_dir: root_inside_excluded_dir,
        depth: root_depth,
    }];

    while let Some(frame) = stack.pop() {
        let dir = &frame.dir;
        let rel_prefix = frame.rel_prefix.as_str();
        let inside_excluded_dir = frame.inside_excluded_dir;
        let depth = frame.depth;

        if depth > MAX_WALK_DEPTH {
            return Err(SnapshotError::LimitExceeded(format!(
                "snapshot walk depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH}) at '{}'",
                dir.display()
            )));
        }

        let mut raw_children = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                return Err(SnapshotError::InvalidState(format!(
                    "non-UTF-8 filename rejected fail-closed in snapshot walk: '{}'",
                    path.display()
                )));
            };
            raw_children.push((name, path));
        }
        raw_children.sort_by(|a, b| a.0.cmp(&b.0));

        // Pre-validate `symlink_metadata` for EVERY child before opening any SQLite database so a
        // FIFO/socket/device companion (e.g. `app.db-journal`) is rejected immediately (`HIGH-M2-01`).
        let mut children = Vec::with_capacity(raw_children.len());
        for (name, path) in raw_children {
            let meta = fs::symlink_metadata(&path)?;
            let ftype = meta.file_type();
            if !ftype.is_file() && !ftype.is_dir() && !ftype.is_symlink() {
                return Err(SnapshotError::SpecialFile(path));
            }
            children.push((name, path, meta));
        }

        // Process non-companion files first so we know which SQLite databases were successfully
        // captured via Online Backup API (their WAL/SHM/journal companions are folded into the backup).
        let mut deferred_companions: Vec<(String, PathBuf, String)> = Vec::new();
        let mut backed_up_sqlite_bases: BTreeSet<String> = BTreeSet::new();
        let mut all_sqlite_bases: BTreeSet<String> = BTreeSet::new();
        let mut child_dirs: Vec<WalkFrame> = Vec::new();

        for (name, path, meta) in children {
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let ftype = meta.file_type();

            if ftype.is_symlink() {
                let protected = is_pycache_path(&rel) || is_protected_sqlite_rel_path(&rel);
                if !protected && (inside_excluded_dir || excludes.should_exclude_file(&rel)) {
                    increment_files_seen(files_seen, max_files)?;
                    continue;
                }
                increment_files_seen(files_seen, max_files)?;
                let raw_target = fs::read_link(&path)?;
                let Some(target) = raw_target.to_str().map(String::from) else {
                    return Err(SnapshotError::InvalidState(format!(
                        "non-UTF-8 symlink target rejected fail-closed at '{}'",
                        path.display()
                    )));
                };
                entries.insert(
                    rel,
                    ManifestEntry {
                        kind: EntryKind::Symlink,
                        blake3: None,
                        size: 0,
                        mode: sanitized_mode(&meta, false),
                        symlink_target: Some(target),
                        is_sqlite: false,
                        sqlite_companions: Vec::new(),
                    },
                );
                continue;
            }

            if ftype.is_dir() {
                // Count every directory against `max_files` to prevent empty-directory DoS (`HIGH-M2-05`).
                increment_files_seen(files_seen, max_files)?;
                // Security invariant (`HIGH-M2-05`): NEVER prune `__pycache__`, and always descend into
                // excluded directories (`target/`, `node_modules/`, `.venv/`) in scan mode so nested
                // `*.db` / `*.sqlite*` / magic-byte SQLite DBs and `__pycache__/**` are never invisible!
                let child_excluded = if is_pycache_path(&rel) {
                    false
                } else {
                    inside_excluded_dir || excludes.should_exclude_dir(&rel)
                };
                if !child_excluded {
                    entries.insert(
                        rel.clone(),
                        ManifestEntry {
                            kind: EntryKind::Dir,
                            blake3: None,
                            size: 0,
                            mode: sanitized_mode(&meta, true),
                            symlink_target: None,
                            is_sqlite: false,
                            sqlite_companions: Vec::new(),
                        },
                    );
                }
                child_dirs.push(WalkFrame {
                    dir: path,
                    rel_prefix: rel,
                    inside_excluded_dir: child_excluded,
                    depth: depth + 1,
                });
                continue;
            }

            if is_sqlite_companion_name(&name) {
                deferred_companions.push((name, path, rel));
                continue;
            }

            increment_files_seen(files_seen, max_files)?;
            let by_ext_sqlite = is_protected_sqlite_rel_path(&rel);
            let excluded_by_glob = if is_pycache_path(&rel) || by_ext_sqlite {
                false
            } else {
                inside_excluded_dir || excludes.should_exclude_file(&rel)
            };

            let is_sqlite = if by_ext_sqlite {
                true
            } else if excluded_by_glob {
                // Even under `exclude_globs`, inspect magic bytes so extensionless SQLite DBs are
                // never skipped (`HIGH-M2-05`).
                if !has_sqlite_magic(&path)? {
                    continue;
                }
                true
            } else {
                is_sqlite_file(&path)?
            };

            let mode = sanitized_mode(&meta, false);
            if is_sqlite {
                let companions = detect_sqlite_companions(&path)?;
                let stored = cas.put_sqlite_file(&path, max_file_size_bytes)?;
                all_sqlite_bases.insert(rel.clone());
                if stored.used_sqlite_backup {
                    backed_up_sqlite_bases.insert(rel.clone());
                }
                entries.insert(
                    rel,
                    ManifestEntry {
                        kind: EntryKind::File,
                        blake3: Some(stored.blake3),
                        size: stored.size,
                        mode,
                        symlink_target: None,
                        is_sqlite: true,
                        sqlite_companions: companions,
                    },
                );
            } else {
                let stored = cas.put_file(&path, max_file_size_bytes)?;
                entries.insert(
                    rel,
                    ManifestEntry {
                        kind: EntryKind::File,
                        blake3: Some(stored.blake3),
                        size: stored.size,
                        mode,
                        symlink_target: None,
                        is_sqlite: false,
                        sqlite_companions: Vec::new(),
                    },
                );
            }
        }

        for (_name, path, rel) in deferred_companions {
            let base_rel = strip_sqlite_companion_suffix(&rel);
            if let Some(base) = base_rel
                && backed_up_sqlite_bases.contains(base)
            {
                // Already folded cleanly into the WAL-free Online Backup image of `base`.
                continue;
            }
            let protected = is_pycache_path(&rel)
                || is_protected_sqlite_rel_path(&rel)
                || base_rel.is_some_and(|b| all_sqlite_bases.contains(b));
            if !protected && (inside_excluded_dir || excludes.should_exclude_file(&rel)) {
                increment_files_seen(files_seen, max_files)?;
                continue;
            }
            increment_files_seen(files_seen, max_files)?;
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(SnapshotError::SymlinkEscape(path));
            }
            if !meta.file_type().is_file() {
                return Err(SnapshotError::SpecialFile(path));
            }
            let stored = cas.put_file(&path, max_file_size_bytes)?;
            entries.insert(
                rel,
                ManifestEntry {
                    kind: EntryKind::File,
                    blake3: Some(stored.blake3),
                    size: stored.size,
                    mode: sanitized_mode(&meta, false),
                    symlink_target: None,
                    is_sqlite: false,
                    sqlite_companions: Vec::new(),
                },
            );
        }

        for sub in child_dirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    Ok(())
}

fn increment_files_seen(files_seen: &mut usize, max_files: usize) -> Result<(), SnapshotError> {
    *files_seen += 1;
    if *files_seen > max_files {
        return Err(SnapshotError::LimitExceeded(format!(
            "snapshot entry count exceeded policy.snapshot.max_files ({max_files})"
        )));
    }
    Ok(())
}

fn detect_sqlite_companions(db_path: &Path) -> Result<Vec<String>, SnapshotError> {
    let mut found = Vec::new();
    let base_os = db_path.as_os_str();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = base_os.to_os_string();
        p.push(suffix);
        let companion = PathBuf::from(p);
        let meta = match fs::symlink_metadata(&companion) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(companion));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(companion));
        }
        found.push(suffix.to_string());
    }
    Ok(found)
}

pub(crate) fn strip_sqlite_companion_suffix(rel: &str) -> Option<&str> {
    let lower = rel.to_ascii_lowercase();
    for suffix in ["-wal", "-shm", "-journal"] {
        if lower.ends_with(suffix) {
            return Some(&rel[..rel.len() - suffix.len()]);
        }
    }
    None
}

fn write_manifest_atomic(
    manifest_dir: &Path,
    manifest: &SnapshotManifest,
) -> Result<(), SnapshotError> {
    let dest = manifest_path(manifest_dir, manifest.step_num);
    reject_if_symlink(&dest)?;
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).map_err(|e| {
        SnapshotError::InvalidState(format!("CSPRNG failure writing manifest: {e}"))
    })?;
    let suffix = blake3::hash(&rand_bytes).to_hex()[..12].to_string();
    let tmp = manifest_dir.join(format!(
        ".step-{}.manifest.tmp.{}.{suffix}",
        manifest.step_num,
        std::process::id()
    ));

    let bytes = serde_json::to_vec_pretty(manifest)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp)?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| f.flush()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(e));
    }
    set_fd_mode_if_unix(&f, 0o600)?;
    drop(f);

    if let Err(e) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(SnapshotError::Io(e));
    }
    Ok(())
}

pub(crate) fn sanitized_mode(meta: &fs::Metadata, is_dir: bool) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = is_dir;
        meta.permissions().mode() & 0o0777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        if is_dir { 0o755 } else { 0o644 }
    }
}

pub(crate) struct SnapshotExcludeMatcher {
    set: GlobSet,
}

impl SnapshotExcludeMatcher {
    pub(crate) fn compile(patterns: &[String]) -> Result<Self, SnapshotError> {
        let mut builder = GlobSetBuilder::new();
        for raw_pat in patterns {
            let pat: String = raw_pat.nfc().collect();
            let glob = GlobBuilder::new(&pat)
                .case_insensitive(true)
                .build()
                .map_err(|e| SnapshotError::InvalidGlob {
                    pattern: raw_pat.clone(),
                    reason: e.to_string(),
                })?;
            builder.add(glob);

            // Also add the directory stem for patterns like `target/**` so we mark the directory
            // excluded while still scanning inside it for protected SQLite/`__pycache__` files.
            if let Some(stem) = pat.strip_suffix("/**")
                && !stem.is_empty()
            {
                let stem_glob = GlobBuilder::new(stem)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| SnapshotError::InvalidGlob {
                        pattern: raw_pat.clone(),
                        reason: e.to_string(),
                    })?;
                builder.add(stem_glob);
            }
        }
        let set = builder.build().map_err(|e| SnapshotError::InvalidGlob {
            pattern: "<exclude_globs>".into(),
            reason: e.to_string(),
        })?;
        Ok(Self { set })
    }

    pub(crate) fn should_exclude_dir(&self, rel: &str) -> bool {
        // Security invariant: NEVER exclude `__pycache__` (prevents `.pyc` backdoors surviving rewind).
        if is_pycache_path(rel) {
            return false;
        }
        let nfc_rel: String = rel.nfc().collect();
        self.set.is_match(nfc_rel)
    }

    pub(crate) fn should_exclude_file(&self, rel: &str) -> bool {
        // Security invariant: NEVER exclude `__pycache__/**` or SQLite DB files (`*.db`, `*.sqlite*`).
        if is_pycache_path(rel) || is_protected_sqlite_rel_path(rel) {
            return false;
        }
        let nfc_rel: String = rel.nfc().collect();
        self.set.is_match(nfc_rel)
    }
}

pub(crate) fn is_pycache_path(rel: &str) -> bool {
    rel.split('/')
        .any(|seg| seg.eq_ignore_ascii_case("__pycache__"))
}

pub(crate) fn is_protected_sqlite_rel_path(rel: &str) -> bool {
    if has_sqlite_extension(Path::new(rel)) {
        return true;
    }
    if let Some(base) = strip_sqlite_companion_suffix(rel) {
        return has_sqlite_extension(Path::new(base));
    }
    false
}

/// Scans session manifest directories under `manifests_root` (`step-*.manifest.json`) and prunes
/// the oldest non-`pre-session` manifests first (falling back to oldest `pre-session` manifests
/// only if total manifests still exceed `max_snapshots`), always retaining the newest
/// `max_snapshots` manifests safely without ever following symlinks (`LOW-M3-02`).
///
/// Returns the number of manifest files removed.
pub fn prune_old_snapshots(
    manifests_root: &Path,
    max_snapshots: usize,
) -> Result<usize, SnapshotError> {
    if max_snapshots == 0 {
        return Ok(0);
    }

    let root_meta = match fs::symlink_metadata(manifests_root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(SnapshotError::Io(e)),
    };
    if is_symlink_or_reparse(&root_meta) {
        return Err(SnapshotError::SymlinkEscape(manifests_root.to_path_buf()));
    }
    if !root_meta.is_dir() {
        return Err(SnapshotError::InvalidState(format!(
            "manifests root '{}' is not a directory",
            manifests_root.display()
        )));
    }

    struct ManifestCandidate {
        subdir_name: Option<String>,
        file_name: String,
        path: PathBuf,
        is_pre_session: bool,
        sort_ts_nanos: i128,
        step_num: i64,
    }

    let mut candidates: Vec<ManifestCandidate> = Vec::new();
    let mut dirs_to_scan: Vec<(Option<String>, PathBuf)> =
        vec![(None, manifests_root.to_path_buf())];

    for entry in fs::read_dir(manifests_root)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_symlink_or_reparse(&meta) {
            // Never descend into symlinked session directories.
            continue;
        }
        if meta.is_dir()
            && let Some(sub_name) = entry.file_name().to_str().map(String::from)
        {
            dirs_to_scan.push((Some(sub_name), path));
        }
    }

    for (subdir_name, dir_path) in dirs_to_scan {
        for entry in fs::read_dir(&dir_path)? {
            let entry = entry?;
            let Some(file_name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            let Some(step_num) = parse_manifest_step_filename(&file_name) else {
                continue;
            };
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_symlink_or_reparse(&meta) {
                return Err(SnapshotError::SymlinkEscape(path));
            }
            if !meta.file_type().is_file() {
                continue;
            }

            let fallback_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0);

            let (is_pre_session, sort_ts_nanos) = read_manifest_prune_meta(&path, fallback_nanos);

            candidates.push(ManifestCandidate {
                subdir_name: subdir_name.clone(),
                file_name,
                path,
                is_pre_session,
                sort_ts_nanos,
                step_num,
            });
        }
    }

    if candidates.len() <= max_snapshots {
        return Ok(0);
    }

    let excess = candidates.len() - max_snapshots;
    // Eviction priority: oldest non-`pre-session` first, then oldest `pre-session` if still over cap.
    candidates.sort_by(|a, b| {
        a.is_pre_session
            .cmp(&b.is_pre_session)
            .then_with(|| a.sort_ts_nanos.cmp(&b.sort_ts_nanos))
            .then_with(|| a.step_num.cmp(&b.step_num))
            .then_with(|| a.path.cmp(&b.path))
    });

    let mut pruned = 0usize;
    let mut touched_subdirs: BTreeSet<String> = BTreeSet::new();
    for item in candidates.into_iter().take(excess) {
        if unlink_manifest_nofollow(
            manifests_root,
            item.subdir_name.as_deref(),
            &item.file_name,
            &item.path,
        )? {
            pruned += 1;
            if let Some(sub) = item.subdir_name {
                touched_subdirs.insert(sub);
            }
        }
    }

    // Best-effort cleanup of empty session directories after pruning all their manifests.
    for sub in touched_subdirs {
        let _ = remove_empty_subdir_nofollow(manifests_root, &sub);
    }

    Ok(pruned)
}

fn parse_manifest_step_filename(name: &str) -> Option<i64> {
    let rest = name.strip_prefix("step-")?;
    let num_str = rest.strip_suffix(".manifest.json")?;
    num_str.parse::<i64>().ok()
}

fn read_manifest_prune_meta(path: &Path, fallback_nanos: i128) -> (bool, i128) {
    const MAX_PRUNE_READ_BYTES: u64 = 64 * 1024 * 1024;
    let Ok(f) = open_regular_nofollow_nonblock(path) else {
        return (false, fallback_nanos);
    };
    let Ok(fd_meta) = f.metadata() else {
        return (false, fallback_nanos);
    };
    if !fd_meta.file_type().is_file() || fd_meta.len() > MAX_PRUNE_READ_BYTES {
        return (false, fallback_nanos);
    }
    let mut raw = Vec::with_capacity(fd_meta.len().min(MAX_PRUNE_READ_BYTES) as usize);
    if f.take(MAX_PRUNE_READ_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || (raw.len() as u64) > MAX_PRUNE_READ_BYTES
    {
        return (false, fallback_nanos);
    }

    #[derive(Deserialize)]
    struct MinimalManifestMeta {
        #[serde(default)]
        label: String,
        #[serde(default)]
        created_at: String,
    }

    let Ok(parsed) = serde_json::from_slice::<MinimalManifestMeta>(&raw) else {
        return (false, fallback_nanos);
    };
    let ts_nanos = chrono::DateTime::parse_from_rfc3339(&parsed.created_at)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt().map(i128::from))
        .unwrap_or(fallback_nanos);
    (parsed.label == "pre-session", ts_nanos)
}

fn unlink_manifest_nofollow(
    manifests_root: &Path,
    subdir_name: Option<&str>,
    file_name: &str,
    full_path: &Path,
) -> Result<bool, SnapshotError> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let c_root = CString::new(manifests_root.as_os_str().as_bytes()).map_err(|_| {
            SnapshotError::InvalidState(format!(
                "path contains NUL: '{}'",
                manifests_root.display()
            ))
        })?;
        let root_raw = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(SnapshotError::SymlinkEscape(manifests_root.to_path_buf()));
            }
            return Err(SnapshotError::Io(err));
        }
        let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        let parent_fd = if let Some(sub) = subdir_name {
            let c_sub = CString::new(sub.as_bytes()).map_err(|_| {
                SnapshotError::InvalidState(format!("subdir name contains NUL: '{sub}'"))
            })?;
            let sub_raw = unsafe {
                libc::openat(
                    root_fd.as_raw_fd(),
                    c_sub.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sub_raw < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Ok(false);
                }
                if err.raw_os_error() == Some(libc::ELOOP) {
                    return Err(SnapshotError::SymlinkEscape(manifests_root.join(sub)));
                }
                return Err(SnapshotError::Io(err));
            }
            unsafe { OwnedFd::from_raw_fd(sub_raw) }
        } else {
            root_fd
        };

        let c_leaf = CString::new(file_name.as_bytes()).map_err(|_| {
            SnapshotError::InvalidState(format!("manifest filename contains NUL: '{file_name}'"))
        })?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let st_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if st_rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(SnapshotError::Io(err));
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(SnapshotError::SymlinkEscape(full_path.to_path_buf()));
        }
        if ftype != libc::S_IFREG {
            return Ok(false);
        }

        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(SnapshotError::Io(err));
        }
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        let _ = (manifests_root, subdir_name, file_name);
        let meta = match fs::symlink_metadata(full_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if is_symlink_or_reparse(&meta) {
            return Err(SnapshotError::SymlinkEscape(full_path.to_path_buf()));
        }
        if !meta.file_type().is_file() {
            return Ok(false);
        }
        match fs::remove_file(full_path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }
}

fn remove_empty_subdir_nofollow(manifests_root: &Path, sub: &str) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let c_root = CString::new(manifests_root.as_os_str().as_bytes()).map_err(|_| {
            SnapshotError::InvalidState(format!(
                "path contains NUL: '{}'",
                manifests_root.display()
            ))
        })?;
        let root_raw = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return Ok(());
        }
        let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
        let Ok(c_sub) = CString::new(sub.as_bytes()) else {
            return Ok(());
        };
        let _ = unsafe { libc::unlinkat(root_fd.as_raw_fd(), c_sub.as_ptr(), libc::AT_REMOVEDIR) };
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let sub_path = manifests_root.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&sub_path)
            && !is_symlink_or_reparse(&meta)
            && meta.is_dir()
        {
            let _ = fs::remove_dir(&sub_path);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn snapshot_never_excludes_pycache_or_sqlite_even_when_listed_in_exclude_globs() {
        let tmp = tempdir().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("__pycache__")).unwrap();
        fs::create_dir_all(ws.join("target")).unwrap();
        fs::write(ws.join("__pycache__/mod.cpython-312.pyc"), b"pyc-data").unwrap();
        fs::write(ws.join("target/build.o"), b"ignored").unwrap();
        fs::write(ws.join("local.sqlite"), b"dummy-db").unwrap();
        fs::write(ws.join("src.rs"), b"fn main() {}").unwrap();

        let cas = CasStore::open(&tmp.path().join("cas")).unwrap();
        let mdir = tmp.path().join("manifests");

        let mut policy = Policy::default();
        policy.snapshot.exclude_globs.push("__pycache__/**".into());
        policy.snapshot.exclude_globs.push("*.sqlite".into());

        let manifest =
            take_snapshot(&ws, &cas, &mdir, "sess-1", 0, "pre-session", &policy).unwrap();
        assert!(manifest.entries.contains_key("src.rs"));
        assert!(
            manifest
                .entries
                .contains_key("__pycache__/mod.cpython-312.pyc")
        );
        assert!(manifest.entries.contains_key("local.sqlite"));
        assert!(!manifest.entries.contains_key("target/build.o"));

        let loaded = load_manifest(&mdir, 0).unwrap();
        assert_eq!(loaded, manifest);
    }

    #[test]
    fn exp_077_prune_old_snapshots_preserves_pre_session_and_newest_within_cap() {
        let tmp = tempdir().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), b"v0").unwrap();

        let cas = CasStore::open(&tmp.path().join("cas")).unwrap();
        let snapshots_root = tmp.path().join("snapshots");
        let policy = Policy::default();

        // Helper to write a manifest with deterministic `created_at` so ordering is exact.
        let write_timed = |sess: &str, step: i64, label: &str, created_at: &str| {
            let dir = snapshots_root.join(sess);
            let mut m = take_snapshot(&ws, &cas, &dir, sess, step, label, &policy).unwrap();
            m.created_at = created_at.to_string();
            m.manifest_hash = compute_manifest_hash(&m).unwrap();
            write_manifest_atomic(&dir, &m).unwrap();
        };

        // Session 1: pre-session + 2 periodic checkpoints + post-session (4 manifests)
        write_timed("sess-1", 0, "pre-session", "2026-12-06T10:00:00.000Z");
        write_timed("sess-1", 1, "periodic", "2026-12-06T10:01:00.000Z");
        write_timed("sess-1", 2, "periodic", "2026-12-06T10:02:00.000Z");
        write_timed("sess-1", 3, "post-session", "2026-12-06T10:03:00.000Z");
        // Session 2: pre-session + post-session (2 manifests)
        write_timed("sess-2", 0, "pre-session", "2026-12-06T11:00:00.000Z");
        write_timed("sess-2", 1, "post-session", "2026-12-06T11:01:00.000Z");

        // Total = 6 manifests. Prune to max_snapshots = 3 -> should prune 3 oldest non-pre-session
        // (`sess-1/step-1`, `sess-1/step-2`, `sess-1/step-3`), preserving BOTH `pre-session`
        // baselines AND the newest `sess-2/step-1`!
        let pruned = prune_old_snapshots(&snapshots_root, 3).unwrap();
        assert_eq!(pruned, 3);
        assert!(manifest_path(&snapshots_root.join("sess-1"), 0).exists());
        assert!(!manifest_path(&snapshots_root.join("sess-1"), 1).exists());
        assert!(!manifest_path(&snapshots_root.join("sess-1"), 2).exists());
        assert!(!manifest_path(&snapshots_root.join("sess-1"), 3).exists());
        assert!(manifest_path(&snapshots_root.join("sess-2"), 0).exists());
        assert!(manifest_path(&snapshots_root.join("sess-2"), 1).exists());

        // Prune again to max_snapshots = 1 -> prunes remaining non-pre-session (`sess-2/step-1`)
        // AND oldest `pre-session` (`sess-1/step-0`), keeping ONLY latest `pre-session` (`sess-2/step-0`)!
        let pruned2 = prune_old_snapshots(&snapshots_root, 1).unwrap();
        assert_eq!(pruned2, 2);
        assert!(!manifest_path(&snapshots_root.join("sess-1"), 0).exists());
        assert!(manifest_path(&snapshots_root.join("sess-2"), 0).exists());
        assert!(!manifest_path(&snapshots_root.join("sess-2"), 1).exists());

        // Already at cap -> no-op.
        assert_eq!(prune_old_snapshots(&snapshots_root, 1).unwrap(), 0);

        // Symlinked manifest fails closed (`SymlinkEscape`).
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.json");
            fs::write(&outside, b"{}").unwrap();
            std::os::unix::fs::symlink(&outside, manifest_path(&snapshots_root.join("sess-2"), 99))
                .unwrap();
            let err = prune_old_snapshots(&snapshots_root, 1).unwrap_err();
            assert!(matches!(err, SnapshotError::SymlinkEscape(_)));
            assert!(outside.exists());
        }
    }
}
