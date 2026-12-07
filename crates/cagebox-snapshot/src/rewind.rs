use crate::cas::{CasStore, has_sqlite_extension, is_sqlite_companion_name};
use crate::error::SnapshotError;
use crate::paths::{MAX_WALK_DEPTH, ProjectStatePaths, is_symlink_or_reparse, validate_session_id};
use crate::recorder::{FlightRecorder, event_kind};
use crate::snapshot::{
    EntryKind, ManifestEntry, SnapshotExcludeMatcher, SnapshotManifest, compute_manifest_hash,
    diff_manifests, is_protected_sqlite_rel_path, is_pycache_path, load_manifest,
    strip_sqlite_companion_suffix, take_snapshot,
};
use cagebox_policy::Policy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};
use unicode_normalization::UnicodeNormalization;

/// Individual filesystem mutation planned or executed during [`rewind_workspace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewindActionKind {
    RestoreFile,
    RestoreSymlink,
    CreateDir,
    RemoveFile,
    RemoveDir,
    CleanSqliteCompanion,
    CleanExcluded,
}

/// Deterministic record of one action planned or executed during [`rewind_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindAction {
    pub kind: RewindActionKind,
    pub rel_path: String,
}

/// Options governing [`rewind_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindOptions {
    /// If `true`, validates everything and computes the action plan without modifying the workspace
    /// or creating a `pre-rewind` snapshot.
    pub dry_run: bool,
    /// If `true`, also deletes untracked files/directories matched by `policy.snapshot.exclude_globs`.
    pub clean_excluded: bool,
    /// If `true` (default) and `!dry_run`, captures a reversible `pre-rewind` snapshot before
    /// modifying the workspace.
    pub create_pre_rewind_snapshot: bool,
}

impl Default for RewindOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            clean_excluded: false,
            create_pre_rewind_snapshot: true,
        }
    }
}

/// Summary report returned by [`rewind_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindReport {
    pub target_session_id: String,
    pub target_step: i64,
    pub pre_rewind_step: Option<i64>,
    pub files_restored: usize,
    pub symlinks_restored: usize,
    pub files_removed: usize,
    pub dirs_created: usize,
    pub dirs_removed: usize,
    pub sqlite_companions_cleaned: usize,
    pub excluded_cleaned: usize,
    pub dry_run: bool,
    pub planned_actions: Vec<RewindAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostEntryKind {
    File,
    Symlink,
    Dir,
    Special,
}

#[derive(Debug, Clone)]
struct HostEntry {
    kind: HostEntryKind,
    size: u64,
    #[cfg(unix)]
    mode: u32,
    symlink_target: Option<String>,
    inside_excluded_dir: bool,
}

/// Atomically rewinds `workspace_root` to the exact full-state snapshot recorded at
/// `(target_session_id, target_step)`.
///
/// Security invariants (fail-closed):
/// - Acquires `ProjectLock` before reading/writing workspace state.
/// - Validates `target_session_id`, manifest hash integrity, all manifest relative paths,
///   CAS object integrity (`cas.get_bytes`), and symlink lexical containment BEFORE touching host.
/// - Scans the host workspace using a heap-iterative walker (`MAX_WALK_DEPTH`) and aborts with
///   [`SnapshotError::SymlinkEscape`] if any parent directory along a target path (or any target
///   directory entry) has been replaced by a symlink (`EXP-022`).
/// - Uses anchored `dirfd` / `openat(O_DIRECTORY | O_NOFOLLOW)` / `fstatat(AT_SYMLINK_NOFOLLOW)` /
///   `unlinkat` / `renameat` / `mkdirat` / `symlinkat` / `fchmod` on Unix (and reparse-point checks
///   on Windows) so leaf symlinks are NEVER followed and parent symlink TOCTOU races fail closed.
/// - Removes orphan SQLite `-wal`/`-shm`/`-journal` companions BEFORE restoring SQLite Online Backup
///   images (`EXP-021`).
/// - Handles read-only (`0444`/`0555`) files and directories cleanly while stripping SUID/SGID/sticky
///   bits (`mode & 0o0777`).
#[allow(clippy::too_many_arguments)]
pub fn rewind_workspace(
    workspace_root: &Path,
    state_paths: &ProjectStatePaths,
    cas: &CasStore,
    policy: &Policy,
    recorder: Option<&FlightRecorder>,
    target_session_id: &str,
    target_step: i64,
    opts: &RewindOptions,
) -> Result<RewindReport, SnapshotError> {
    validate_workspace_root(workspace_root)?;
    let _project_lock = state_paths.acquire_project_lock()?;
    validate_session_id(target_session_id)?;

    let manifests_dir = state_paths.session_snapshots_dir(target_session_id)?;
    let manifest = load_manifest(&manifests_dir, target_step)?;
    validate_manifest(
        &manifest,
        workspace_root,
        cas,
        target_session_id,
        target_step,
    )?;

    let excludes = SnapshotExcludeMatcher::compile(&policy.snapshot.exclude_globs)?;

    // Track directories whose permissions were temporarily relaxed to owner-writable/readable so
    // we can recover `0000`/`0555` trees cleanly and restore original/manifest modes deepest-first.
    let mut relaxed_dir_modes: BTreeMap<String, u32> = BTreeMap::new();

    // Scan current workspace state heap-iteratively (never following symlinks).
    // When `!opts.dry_run`, temporarily relaxes `0000` dirs via nofollow `fchmodat2`/`fchmodat`
    // so destructive T4 agents cannot brick recovery (`HIGH-M3-07`).
    let current_entries = match platform_ops::scan_workspace(
        workspace_root,
        &excludes,
        !opts.dry_run,
        &mut relaxed_dir_modes,
    ) {
        Ok(entries) => entries,
        Err(err) => {
            restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
            return Err(err);
        }
    };

    // Collect all explicit and implicit directories required by the target manifest.
    let required_dirs = collect_required_dirs(&manifest);

    // Pre-rewind symlink-planting guard (`EXP-022`):
    // Abort fail-closed BEFORE any mutation or pre-rewind snapshot if any parent/target directory
    // on the current host is a symlink (or Windows reparse point).
    for dir_rel in &required_dirs {
        if let Some(host_entry) = current_entries.get(dir_rel)
            && host_entry.kind == HostEntryKind::Symlink
        {
            restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
            return Err(SnapshotError::SymlinkEscape(workspace_root.join(dir_rel)));
        }
    }
    if let Err(err) =
        platform_ops::verify_required_dirs_not_symlinks(workspace_root, &required_dirs)
    {
        restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
        return Err(err);
    }

    // Identify all SQLite database base paths (from manifest OR current workspace).
    let sqlite_bases = match collect_sqlite_base_paths(workspace_root, &manifest, &current_entries)
    {
        Ok(bases) => bases,
        Err(err) => {
            restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
            return Err(err);
        }
    };

    // Collect paths where the manifest requires a File/Symlink (cannot keep a host directory there).
    let manifest_non_dirs: BTreeSet<String> = manifest
        .entries
        .iter()
        .filter(|(_, e)| e.kind != EntryKind::Dir)
        .map(|(p, _)| p.clone())
        .collect();

    // Classify every host entry NOT matching the target manifest.
    let mut sqlite_companions_to_clean: Vec<String> = Vec::new();
    let mut files_to_remove: Vec<String> = Vec::new();
    let mut excluded_files_to_clean: Vec<String> = Vec::new();
    let mut dirs_to_remove: Vec<String> = Vec::new();
    let mut excluded_dirs_to_clean: Vec<String> = Vec::new();
    let mut kept_excluded_paths: BTreeSet<String> = BTreeSet::new();

    for (rel_path, host_entry) in &current_entries {
        if let Some(target_entry) = manifest.entries.get(rel_path) {
            // Type conflict: host has a regular or special file where manifest needs a directory.
            if target_entry.kind == EntryKind::Dir
                && matches!(
                    host_entry.kind,
                    HostEntryKind::File | HostEntryKind::Special
                )
            {
                files_to_remove.push(rel_path.clone());
            }
            // Type conflict: host has a directory where manifest needs a file or symlink.
            if target_entry.kind != EntryKind::Dir && host_entry.kind == HostEntryKind::Dir {
                dirs_to_remove.push(rel_path.clone());
            }
            continue;
        }

        // Also handle implicit parent directory conflict (host has regular/special file where manifest has child).
        if required_dirs.contains(rel_path) {
            if matches!(
                host_entry.kind,
                HostEntryKind::File | HostEntryKind::Special
            ) {
                files_to_remove.push(rel_path.clone());
            }
            continue;
        }

        // Orphan SQLite companion (-wal / -shm / -journal) NOT in the target manifest (`EXP-021`).
        if host_entry.kind != HostEntryKind::Dir
            && is_orphan_sqlite_companion(rel_path, &sqlite_bases, &manifest)
        {
            sqlite_companions_to_clean.push(rel_path.clone());
            continue;
        }

        // Check if this entry sits under a path where the manifest requires a non-directory entry
        // (must be cleared even if excluded, so the target file/symlink can be restored).
        let under_manifest_non_dir = has_ancestor_in(rel_path, &manifest_non_dirs);

        let excluded = match is_host_entry_excluded(
            workspace_root,
            rel_path,
            host_entry,
            &excludes,
            &sqlite_bases,
        ) {
            Ok(v) => v,
            Err(err) => {
                restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                return Err(err);
            }
        };

        match host_entry.kind {
            HostEntryKind::File | HostEntryKind::Symlink | HostEntryKind::Special => {
                if excluded && !opts.clean_excluded && !under_manifest_non_dir {
                    kept_excluded_paths.insert(rel_path.clone());
                } else if excluded {
                    excluded_files_to_clean.push(rel_path.clone());
                } else {
                    files_to_remove.push(rel_path.clone());
                }
            }
            HostEntryKind::Dir => {
                if excluded && !opts.clean_excluded && !under_manifest_non_dir {
                    kept_excluded_paths.insert(rel_path.clone());
                } else if excluded {
                    excluded_dirs_to_clean.push(rel_path.clone());
                } else {
                    dirs_to_remove.push(rel_path.clone());
                }
            }
        }
    }

    // Reject manifest symlinks that chain through kept excluded host symlinks (case/NFC-folded, `HIGH-M3-07`).
    if let Err(err) = validate_manifest_symlinks_with_kept_host(
        &manifest,
        workspace_root,
        &kept_excluded_paths,
        &current_entries,
    ) {
        restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
        return Err(err);
    }

    // Preserve any ancestor directory of a kept excluded path so we never fail or delete kept files.
    let kept_ancestors = collect_ancestors(&kept_excluded_paths);
    dirs_to_remove.retain(|d| !kept_ancestors.contains(d));
    excluded_dirs_to_clean.retain(|d| !kept_ancestors.contains(d));

    // Also catch any orphan SQLite companions directly alongside manifest SQLite entries in case
    // they were inside a directory excluded or missed (belt-and-suspenders).
    let companion_set: BTreeSet<String> = sqlite_companions_to_clean.iter().cloned().collect();
    for base in &sqlite_bases {
        for suffix in ["-wal", "-shm", "-journal"] {
            let candidate = format!("{base}{suffix}");
            if manifest.entries.contains_key(&candidate)
                || companion_set.contains(&candidate)
                || current_entries
                    .get(&candidate)
                    .is_some_and(|e| e.kind == HostEntryKind::Dir)
            {
                continue;
            }
            match platform_ops::non_dir_exists_nofollow(workspace_root, &candidate) {
                Ok(true) => sqlite_companions_to_clean.push(candidate),
                Ok(false) => {}
                Err(err) => {
                    restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                    return Err(err);
                }
            }
        }
    }
    sqlite_companions_to_clean.sort();
    sqlite_companions_to_clean.dedup();

    // Sort removal lists deterministically: files lexicographically, dirs deepest-first.
    files_to_remove.sort();
    excluded_files_to_clean.sort();
    sort_dirs_deepest_first(&mut dirs_to_remove);
    sort_dirs_deepest_first(&mut excluded_dirs_to_clean);

    // Determine directories to create (shallowest-first).
    let mut dirs_to_create: Vec<String> = required_dirs
        .iter()
        .filter(|d| {
            current_entries
                .get(*d)
                .is_none_or(|e| e.kind != HostEntryKind::Dir)
        })
        .cloned()
        .collect();
    sort_dirs_shallowest_first(&mut dirs_to_create);

    // Track which SQLite bases had companions cleaned so we unconditionally re-materialize them.
    let cleaned_sqlite_bases: BTreeSet<String> = sqlite_companions_to_clean
        .iter()
        .filter_map(|p| strip_sqlite_companion_suffix(p).map(String::from))
        .collect();

    // Determine files and symlinks to restore.
    let mut files_to_restore: Vec<(String, ManifestEntry)> = Vec::new();
    let mut symlinks_to_restore: Vec<(String, ManifestEntry)> = Vec::new();
    let mut dirs_to_chmod: Vec<(String, u32)> = Vec::new();

    for (rel_path, entry) in &manifest.entries {
        match entry.kind {
            EntryKind::Dir => {
                dirs_to_chmod.push((rel_path.clone(), entry.mode & 0o0777));
            }
            EntryKind::File => {
                let needs_restore = match file_needs_restore(
                    workspace_root,
                    rel_path,
                    entry,
                    current_entries.get(rel_path),
                    cleaned_sqlite_bases.contains(rel_path),
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                        return Err(err);
                    }
                };
                if needs_restore {
                    files_to_restore.push((rel_path.clone(), entry.clone()));
                }
            }
            EntryKind::Symlink => {
                let needs_restore = match current_entries.get(rel_path) {
                    Some(host) if host.kind == HostEntryKind::Symlink => {
                        host.symlink_target != entry.symlink_target
                    }
                    _ => true,
                };
                if needs_restore {
                    symlinks_to_restore.push((rel_path.clone(), entry.clone()));
                }
            }
        }
    }

    // Build deterministic planned_actions list.
    let mut planned_actions = Vec::new();
    for p in &sqlite_companions_to_clean {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::CleanSqliteCompanion,
            rel_path: p.clone(),
        });
    }
    for p in &files_to_remove {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::RemoveFile,
            rel_path: p.clone(),
        });
    }
    for p in &excluded_files_to_clean {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::CleanExcluded,
            rel_path: p.clone(),
        });
    }
    for p in &dirs_to_remove {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::RemoveDir,
            rel_path: p.clone(),
        });
    }
    for p in &excluded_dirs_to_clean {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::CleanExcluded,
            rel_path: p.clone(),
        });
    }
    for p in &dirs_to_create {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::CreateDir,
            rel_path: p.clone(),
        });
    }
    for (p, _) in &files_to_restore {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::RestoreFile,
            rel_path: p.clone(),
        });
    }
    for (p, _) in &symlinks_to_restore {
        planned_actions.push(RewindAction {
            kind: RewindActionKind::RestoreSymlink,
            rel_path: p.clone(),
        });
    }

    let mut report = RewindReport {
        target_session_id: target_session_id.to_string(),
        target_step,
        pre_rewind_step: None,
        files_restored: files_to_restore.len(),
        symlinks_restored: symlinks_to_restore.len(),
        files_removed: files_to_remove.len(),
        dirs_created: dirs_to_create.len(),
        dirs_removed: dirs_to_remove.len(),
        sqlite_companions_cleaned: sqlite_companions_to_clean.len(),
        excluded_cleaned: excluded_files_to_clean.len() + excluded_dirs_to_clean.len(),
        dry_run: opts.dry_run,
        planned_actions,
    };

    if opts.dry_run {
        return Ok(report);
    }

    // Fail-closed: if a FlightRecorder with this session exists, verify its unkeyed hash chain
    // BEFORE modifying workspace or persisting pre-rewind checkpoints (`HIGH-M3-08`).
    let has_recorder_session = match recorder {
        Some(rec) if rec.get_session(target_session_id)?.is_some() => {
            if let Err(err) = rec.verify_unkeyed_chain(target_session_id) {
                restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                return Err(err);
            }
            true
        }
        _ => false,
    };

    // Create automatic `pre-rewind` safety snapshot BEFORE modifying a single byte in workspace.
    if opts.create_pre_rewind_snapshot {
        let pre_step =
            match next_free_manifest_step(&manifests_dir, recorder, target_session_id, target_step)
            {
                Ok(step) => step,
                Err(err) => {
                    restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                    return Err(err);
                }
            };
        let pre_manifest = match take_snapshot(
            workspace_root,
            cas,
            &manifests_dir,
            target_session_id,
            pre_step,
            "pre-rewind",
            policy,
        ) {
            Ok(m) => m,
            Err(err) => {
                restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                return Err(err);
            }
        };
        if has_recorder_session && let Some(rec) = recorder {
            let diff = diff_manifests(&manifest, &pre_manifest);
            if let Err(err) = rec.record_checkpoint(
                target_session_id,
                pre_step,
                "pre-rewind",
                &pre_manifest.manifest_hash,
                diff.files_changed() as i64,
            ) {
                restore_relaxed_modes_best_effort(workspace_root, &relaxed_dir_modes);
                return Err(err);
            }
        }
        report.pre_rewind_step = Some(pre_step);
    }

    // Phase A: Remove orphan SQLite companions (-wal, -shm, -journal) BEFORE restoring DBs (`EXP-021`).
    for rel_path in &sqlite_companions_to_clean {
        platform_ops::unlink_non_dir_safe(workspace_root, rel_path, &mut relaxed_dir_modes)?;
    }

    // Phase B: Remove untracked & excluded files/symlinks.
    for rel_path in files_to_remove.iter().chain(excluded_files_to_clean.iter()) {
        platform_ops::unlink_non_dir_safe(workspace_root, rel_path, &mut relaxed_dir_modes)?;
    }

    // Phase C: Remove untracked & excluded directories (deepest-first).
    let mut all_dirs_to_remove: Vec<String> = dirs_to_remove
        .iter()
        .chain(excluded_dirs_to_clean.iter())
        .cloned()
        .collect();
    sort_dirs_deepest_first(&mut all_dirs_to_remove);
    for rel_path in &all_dirs_to_remove {
        platform_ops::remove_dir_safe(workspace_root, rel_path, &mut relaxed_dir_modes)?;
    }

    // Phase D: Create missing directories (shallowest-first).
    for rel_path in &dirs_to_create {
        platform_ops::create_dir_safe(workspace_root, rel_path, &mut relaxed_dir_modes)?;
    }

    // Phase E: Restore regular files from CAS atomically (handling 0444/0555 & leaf symlinks).
    for (rel_path, entry) in &files_to_restore {
        let hash = entry.blake3.as_deref().ok_or_else(|| {
            SnapshotError::InvalidState(format!(
                "manifest file entry '{rel_path}' missing blake3 hash"
            ))
        })?;
        let bytes = cas.get_bytes(hash)?;
        let mode = entry.mode & 0o0777;
        platform_ops::atomic_write_file_safe(
            workspace_root,
            rel_path,
            &bytes,
            mode,
            &mut relaxed_dir_modes,
        )?;
    }

    // Phase F: Restore symlinks (lexically validated, never following existing leaf).
    for (rel_path, entry) in &symlinks_to_restore {
        let target = entry.symlink_target.as_deref().ok_or_else(|| {
            SnapshotError::InvalidState(format!(
                "manifest symlink entry '{rel_path}' missing target"
            ))
        })?;
        let target_is_dir = manifest_symlink_points_to_dir(&manifest, rel_path, target);
        platform_ops::create_symlink_safe(
            workspace_root,
            rel_path,
            target,
            target_is_dir,
            &mut relaxed_dir_modes,
        )?;
    }

    // Phase G: Restore directory permissions deepest-first so nested 0555 dirs remain reachable
    // while setting child directory modes!
    let mut final_dir_modes: BTreeMap<String, u32> = relaxed_dir_modes;
    for (rel_path, mode) in dirs_to_chmod {
        final_dir_modes.insert(rel_path, mode & 0o0777);
    }
    let mut final_dir_list: Vec<(String, u32)> = final_dir_modes.into_iter().collect();
    final_dir_list.sort_by(|a, b| {
        path_depth(&b.0)
            .cmp(&path_depth(&a.0))
            .then_with(|| b.0.cmp(&a.0))
    });
    for (rel_path, mode) in final_dir_list {
        if rel_path.is_empty() {
            platform_ops::set_root_dir_mode_safe(workspace_root, mode)?;
        } else if platform_ops::dir_exists_nofollow(workspace_root, &rel_path)? {
            platform_ops::set_dir_mode_safe(workspace_root, &rel_path, mode)?;
        }
    }

    // Phase H: Record post-session `event_kind::REWIND` audit event in FlightRecorder (`HIGH-M3-08`).
    if has_recorder_session && let Some(rec) = recorder {
        let payload = serde_json::json!({
            "target_session_id": report.target_session_id,
            "target_step": report.target_step,
            "pre_rewind_step": report.pre_rewind_step,
            "files_restored": report.files_restored,
            "symlinks_restored": report.symlinks_restored,
            "files_removed": report.files_removed,
            "dirs_created": report.dirs_created,
            "dirs_removed": report.dirs_removed,
            "sqlite_companions_cleaned": report.sqlite_companions_cleaned,
            "excluded_cleaned": report.excluded_cleaned,
        });
        rec.record_post_session_event(target_session_id, event_kind::REWIND, &payload)?;
    }

    Ok(report)
}

fn restore_relaxed_modes_best_effort(
    workspace_root: &Path,
    relaxed_dir_modes: &BTreeMap<String, u32>,
) {
    if relaxed_dir_modes.is_empty() {
        return;
    }
    let mut list: Vec<(&String, &u32)> = relaxed_dir_modes.iter().collect();
    list.sort_by(|a, b| {
        path_depth(b.0)
            .cmp(&path_depth(a.0))
            .then_with(|| b.0.cmp(a.0))
    });
    for (rel_path, &mode) in list {
        if rel_path.is_empty() {
            let _ = platform_ops::set_root_dir_mode_safe(workspace_root, mode);
        } else if platform_ops::dir_exists_nofollow(workspace_root, rel_path).unwrap_or(false) {
            let _ = platform_ops::set_dir_mode_safe(workspace_root, rel_path, mode);
        }
    }
}

fn validate_workspace_root(workspace_root: &Path) -> Result<(), SnapshotError> {
    let meta = fs::symlink_metadata(workspace_root)?;
    if is_symlink_or_reparse(&meta) {
        return Err(SnapshotError::SymlinkEscape(workspace_root.to_path_buf()));
    }
    if !meta.is_dir() {
        return Err(SnapshotError::InvalidState(format!(
            "rewind workspace '{}' must be a real directory",
            workspace_root.display()
        )));
    }
    Ok(())
}

fn validate_manifest(
    manifest: &SnapshotManifest,
    workspace_root: &Path,
    cas: &CasStore,
    expected_session_id: &str,
    expected_step: i64,
) -> Result<(), SnapshotError> {
    if manifest.schema_version != 1 {
        return Err(SnapshotError::InvalidState(format!(
            "unsupported manifest schema_version {}",
            manifest.schema_version
        )));
    }
    if manifest.session_id != expected_session_id {
        return Err(SnapshotError::InvalidState(format!(
            "manifest session_id '{}' does not match requested '{}'",
            manifest.session_id, expected_session_id
        )));
    }
    if manifest.step_num != expected_step {
        return Err(SnapshotError::InvalidState(format!(
            "manifest step_num {} does not match requested {}",
            manifest.step_num, expected_step
        )));
    }
    let recomputed = compute_manifest_hash(manifest)?;
    if recomputed != manifest.manifest_hash {
        return Err(SnapshotError::InvalidState(format!(
            "manifest hash mismatch: expected {}, computed {}",
            manifest.manifest_hash, recomputed
        )));
    }

    let mut non_dir_paths = BTreeSet::new();
    let mut verified_hashes = BTreeSet::new();

    for (rel_path, entry) in &manifest.entries {
        validate_manifest_rel_path(rel_path)?;
        if entry.kind != EntryKind::Dir {
            non_dir_paths.insert(rel_path.clone());
        }
    }

    // Ensure no manifest entry sits underneath a File or Symlink entry in the same manifest.
    for rel_path in manifest.entries.keys() {
        if has_ancestor_in(rel_path, &non_dir_paths) {
            return Err(SnapshotError::InvalidState(format!(
                "manifest path '{rel_path}' conflicts with a non-directory ancestor entry"
            )));
        }
    }

    // Build a Unicode-NFC + case-folded index of manifest symlinks for multi-hop chain checks (`HIGH-M3-07`).
    let symlink_index = build_manifest_symlink_index(manifest);

    // Verify all CAS blobs (via `cas.get_bytes`) and all symlink targets BEFORE mutating host.
    for (rel_path, entry) in &manifest.entries {
        match entry.kind {
            EntryKind::File => {
                let hash = entry.blake3.as_deref().ok_or_else(|| {
                    SnapshotError::InvalidState(format!(
                        "manifest file entry '{rel_path}' missing blake3 digest"
                    ))
                })?;
                if verified_hashes.insert(hash.to_string()) {
                    let _ = cas.get_bytes(hash)?;
                }
            }
            EntryKind::Symlink => {
                let target = entry.symlink_target.as_deref().ok_or_else(|| {
                    SnapshotError::InvalidState(format!(
                        "manifest symlink entry '{rel_path}' missing symlink_target"
                    ))
                })?;
                if symlink_target_escapes_workspace(rel_path, target)
                    || symlink_chain_escapes_with_index(&symlink_index, rel_path, target)
                {
                    return Err(SnapshotError::SymlinkEscape(workspace_root.join(rel_path)));
                }
            }
            EntryKind::Dir => {}
        }
    }

    Ok(())
}

fn validate_manifest_rel_path(rel_path: &str) -> Result<(), SnapshotError> {
    if rel_path.is_empty() {
        return Err(SnapshotError::InvalidState(
            "manifest entry rel_path must not be empty".into(),
        ));
    }
    if rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
        || rel_path.chars().any(char::is_control)
    {
        return Err(SnapshotError::InvalidState(format!(
            "manifest entry rel_path '{rel_path}' contains forbidden path characters"
        )));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(SnapshotError::InvalidState(format!(
            "manifest entry rel_path '{rel_path}' must be relative"
        )));
    }
    let mut depth = 0usize;
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SnapshotError::InvalidState(format!(
                "manifest entry rel_path '{rel_path}' contains invalid segment '{seg}'"
            )));
        }
        let seg_bytes = seg.as_bytes();
        if seg_bytes.len() >= 2 && seg_bytes[0].is_ascii_alphabetic() && seg_bytes[1] == b':' {
            return Err(SnapshotError::InvalidState(format!(
                "manifest entry rel_path '{rel_path}' contains forbidden Windows drive prefix"
            )));
        }
        if seg.contains(':') {
            return Err(SnapshotError::InvalidState(format!(
                "manifest entry rel_path '{rel_path}' contains forbidden ':' / NTFS ADS character"
            )));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(SnapshotError::InvalidState(format!(
                "manifest entry rel_path '{rel_path}' contains forbidden trailing dot or space segment"
            )));
        }
        depth += 1;
        if depth > MAX_WALK_DEPTH {
            return Err(SnapshotError::LimitExceeded(format!(
                "manifest entry '{rel_path}' depth exceeds MAX_WALK_DEPTH ({MAX_WALK_DEPTH})"
            )));
        }
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(SnapshotError::InvalidState(format!(
                "manifest entry rel_path '{rel_path}' contains non-normal path component"
            )));
        }
    }
    Ok(())
}

type SymlinkIndex = BTreeMap<String, Vec<(String, Option<String>)>>;

fn fold_rel_path_key(rel_path: &str) -> String {
    rel_path.nfc().collect::<String>().to_lowercase()
}

fn build_manifest_symlink_index(manifest: &SnapshotManifest) -> SymlinkIndex {
    let mut index: SymlinkIndex = BTreeMap::new();
    for (rel_path, entry) in &manifest.entries {
        if entry.kind == EntryKind::Symlink {
            let key = fold_rel_path_key(rel_path);
            index
                .entry(key)
                .or_default()
                .push((rel_path.clone(), entry.symlink_target.clone()));
        }
    }
    index
}

fn validate_manifest_symlinks_with_kept_host(
    manifest: &SnapshotManifest,
    workspace_root: &Path,
    kept_excluded_paths: &BTreeSet<String>,
    current_entries: &BTreeMap<String, HostEntry>,
) -> Result<(), SnapshotError> {
    let mut has_manifest_symlinks = false;
    for entry in manifest.entries.values() {
        if entry.kind == EntryKind::Symlink {
            has_manifest_symlinks = true;
            break;
        }
    }
    if !has_manifest_symlinks {
        return Ok(());
    }

    let mut index = build_manifest_symlink_index(manifest);
    for rel_path in kept_excluded_paths {
        if let Some(host_entry) = current_entries.get(rel_path)
            && host_entry.kind == HostEntryKind::Symlink
        {
            let key = fold_rel_path_key(rel_path);
            index
                .entry(key)
                .or_default()
                .push((rel_path.clone(), host_entry.symlink_target.clone()));
        }
    }

    for (rel_path, entry) in &manifest.entries {
        if entry.kind == EntryKind::Symlink {
            let target = entry.symlink_target.as_deref().ok_or_else(|| {
                SnapshotError::InvalidState(format!(
                    "manifest symlink entry '{rel_path}' missing symlink_target"
                ))
            })?;
            if symlink_chain_escapes_with_index(&index, rel_path, target) {
                return Err(SnapshotError::SymlinkEscape(workspace_root.join(rel_path)));
            }
        }
    }
    Ok(())
}

fn symlink_target_escapes_workspace(rel_path: &str, target: &str) -> bool {
    if target.is_empty() || target.bytes().any(|b| b == 0) {
        return true;
    }
    if target.starts_with('/') || target.starts_with('\\') || Path::new(target).is_absolute() {
        return true;
    }
    // Reject Windows drive-letter prefixes (e.g. `C:foo`, `C:\foo`) even when checked on Unix.
    let bytes = target.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }

    let mut stack: Vec<String> = rel_path.split('/').map(String::from).collect();
    stack.pop(); // remove leaf symlink name to start from its parent directory

    let normalized = target.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return true;
            }
        } else {
            stack.push(seg.to_string());
        }
    }
    false
}

/// Checks chained symlinks against a Unicode-NFC + case-folded symlink index covering BOTH
/// manifest symlinks AND kept excluded host symlinks (up to 40 hops) so no multi-hop chain can
/// escape `workspace_root` on case-insensitive/NFD filesystems (`HIGH-M3-07`).
fn symlink_chain_escapes_with_index(
    index: &SymlinkIndex,
    rel_path: &str,
    initial_target: &str,
) -> bool {
    const MAX_HOPS: usize = 40;
    const MAX_STATES: usize = 256;

    let mut start_stack: Vec<String> = rel_path.split('/').map(String::from).collect();
    start_stack.pop();

    let start_queue: std::collections::VecDeque<String> = initial_target
        .replace('\\', "/")
        .split('/')
        .map(String::from)
        .collect();

    let mut work: Vec<(Vec<String>, std::collections::VecDeque<String>, usize)> =
        vec![(start_stack, start_queue, 0)];
    let mut states_visited = 0usize;

    while let Some((mut stack, mut queue, hops)) = work.pop() {
        states_visited += 1;
        if states_visited > MAX_STATES {
            return true;
        }

        while let Some(seg) = queue.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if stack.pop().is_none() {
                    return true;
                }
                continue;
            }
            stack.push(seg);
            let candidate = stack.join("/");
            let folded = fold_rel_path_key(&candidate);
            if let Some(matches) = index.get(&folded) {
                let next_hops = hops + 1;
                if next_hops > MAX_HOPS {
                    return true;
                }
                stack.pop();
                for (link_rel, opt_target) in matches {
                    let Some(next_target) = opt_target.as_deref() else {
                        return true;
                    };
                    if symlink_target_escapes_workspace(link_rel, next_target) {
                        return true;
                    }
                    let mut branch_queue = queue.clone();
                    let mut next_parts: Vec<String> = next_target
                        .replace('\\', "/")
                        .split('/')
                        .map(String::from)
                        .collect();
                    while let Some(part) = next_parts.pop() {
                        branch_queue.push_front(part);
                    }
                    work.push((stack.clone(), branch_queue, next_hops));
                }
                break;
            }
        }
    }
    false
}

fn manifest_symlink_points_to_dir(
    manifest: &SnapshotManifest,
    rel_path: &str,
    target: &str,
) -> bool {
    let mut stack: Vec<String> = rel_path.split('/').map(String::from).collect();
    stack.pop();
    for seg in target.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return false;
            }
        } else {
            stack.push(seg.to_string());
        }
    }
    let resolved = stack.join("/");
    manifest
        .entries
        .get(&resolved)
        .is_some_and(|e| e.kind == EntryKind::Dir)
}

fn collect_required_dirs(manifest: &SnapshotManifest) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for (rel_path, entry) in &manifest.entries {
        if entry.kind == EntryKind::Dir {
            dirs.insert(rel_path.clone());
        }
        insert_ancestors(rel_path, &mut dirs);
    }
    dirs
}

fn insert_ancestors(rel_path: &str, out: &mut BTreeSet<String>) {
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        if !out.insert(parent.to_string()) {
            break;
        }
        cur = parent;
    }
}

fn collect_ancestors(paths: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in paths {
        insert_ancestors(p, &mut out);
    }
    out
}

fn has_ancestor_in(rel_path: &str, set: &BTreeSet<String>) -> bool {
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if set.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn collect_sqlite_base_paths(
    workspace_root: &Path,
    manifest: &SnapshotManifest,
    current_entries: &BTreeMap<String, HostEntry>,
) -> Result<BTreeSet<String>, SnapshotError> {
    let mut bases = BTreeSet::new();
    for (rel_path, entry) in &manifest.entries {
        if entry.kind == EntryKind::File
            && (entry.is_sqlite || has_sqlite_extension(Path::new(rel_path)))
        {
            bases.insert(rel_path.clone());
        }
    }
    for (rel_path, host_entry) in current_entries {
        if host_entry.kind == HostEntryKind::File
            && (has_sqlite_extension(Path::new(rel_path))
                || (host_entry.size >= 16
                    && !is_sqlite_companion_name(rel_path)
                    && has_any_companion_in_map(rel_path, current_entries)
                    && match platform_ops::is_sqlite_magic_safe(workspace_root, rel_path) {
                        Ok(is_sql) => is_sql,
                        Err(SnapshotError::Io(ref e))
                            if e.kind() == std::io::ErrorKind::PermissionDenied =>
                        {
                            false
                        }
                        Err(e) => return Err(e),
                    }))
        {
            bases.insert(rel_path.clone());
        }
    }
    Ok(bases)
}

fn has_any_companion_in_map(base: &str, entries: &BTreeMap<String, HostEntry>) -> bool {
    for suffix in ["-wal", "-shm", "-journal"] {
        if entries.contains_key(&format!("{base}{suffix}")) {
            return true;
        }
    }
    false
}

fn is_orphan_sqlite_companion(
    rel_path: &str,
    sqlite_bases: &BTreeSet<String>,
    manifest: &SnapshotManifest,
) -> bool {
    if manifest.entries.contains_key(rel_path) {
        return false;
    }
    let Some(base) = strip_sqlite_companion_suffix(rel_path) else {
        return false;
    };
    sqlite_bases.contains(base) || has_sqlite_extension(Path::new(base))
}

fn is_host_entry_excluded(
    workspace_root: &Path,
    rel_path: &str,
    host_entry: &HostEntry,
    excludes: &SnapshotExcludeMatcher,
    sqlite_bases: &BTreeSet<String>,
) -> Result<bool, SnapshotError> {
    if is_pycache_path(rel_path)
        || is_protected_sqlite_rel_path(rel_path)
        || sqlite_bases.contains(rel_path)
    {
        return Ok(false);
    }
    let excluded_by_glob = match host_entry.kind {
        HostEntryKind::Dir => {
            host_entry.inside_excluded_dir || excludes.should_exclude_dir(rel_path)
        }
        HostEntryKind::File | HostEntryKind::Symlink | HostEntryKind::Special => {
            host_entry.inside_excluded_dir || excludes.should_exclude_file(rel_path)
        }
    };
    if !excluded_by_glob {
        return Ok(false);
    }
    // Consistent with `snapshot.rs`: extensionless SQLite files inside excluded dirs are NEVER excluded.
    if host_entry.kind == HostEntryKind::File
        && host_entry.size >= 16
        && match platform_ops::is_sqlite_magic_safe(workspace_root, rel_path) {
            Ok(is_sql) => is_sql,
            Err(SnapshotError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                false
            }
            Err(e) => return Err(e),
        }
    {
        return Ok(false);
    }
    Ok(true)
}

fn file_needs_restore(
    workspace_root: &Path,
    rel_path: &str,
    entry: &ManifestEntry,
    current: Option<&HostEntry>,
    companion_was_cleaned: bool,
) -> Result<bool, SnapshotError> {
    if companion_was_cleaned {
        return Ok(true);
    }
    let Some(host) = current else {
        return Ok(true);
    };
    if host.kind != HostEntryKind::File {
        return Ok(true);
    }
    if host.size != entry.size {
        return Ok(true);
    }
    #[cfg(unix)]
    if (host.mode & 0o0777) != (entry.mode & 0o0777) {
        return Ok(true);
    }
    let expected_hash = entry.blake3.as_deref().ok_or_else(|| {
        SnapshotError::InvalidState(format!(
            "manifest file entry '{rel_path}' missing blake3 digest"
        ))
    })?;
    match platform_ops::hash_regular_file_safe(workspace_root, rel_path) {
        Ok(actual_hash) => Ok(actual_hash != expected_hash),
        Err(SnapshotError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Unreadable regular file (e.g., mode 0000 matching manifest mode): force atomic
            // re-materialization from CAS so recovery never bricks (`HIGH-M3-07`).
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

fn next_free_manifest_step(
    manifests_dir: &Path,
    recorder: Option<&FlightRecorder>,
    session_id: &str,
    target_step: i64,
) -> Result<i64, SnapshotError> {
    let mut max_step = target_step;
    if manifests_dir.is_dir() {
        for entry in fs::read_dir(manifests_dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if let Some(rest) = name.strip_prefix("step-")
                && let Some(num_str) = rest.strip_suffix(".manifest.json")
                && let Ok(step) = num_str.parse::<i64>()
            {
                max_step = max_step.max(step);
            }
        }
    }
    if let Some(rec) = recorder
        && let Ok(next_rec) = rec.next_checkpoint_step(session_id)
        && next_rec > 0
    {
        max_step = max_step.max(next_rec - 1);
    }
    max_step
        .checked_add(1)
        .ok_or_else(|| SnapshotError::LimitExceeded("manifest step number overflow".into()))
}

fn path_depth(rel_path: &str) -> usize {
    if rel_path.is_empty() {
        0
    } else {
        rel_path.split('/').count()
    }
}

fn sort_dirs_deepest_first(dirs: &mut [String]) {
    dirs.sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
}

fn sort_dirs_shallowest_first(dirs: &mut [String]) {
    dirs.sort_by(|a, b| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));
}

#[cfg(any(not(unix), test))]
fn join_rel(root: &Path, rel_path: &str) -> std::path::PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel_path.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

#[cfg(any(windows, test))]
fn normalize_windows_symlink_target(target: &str) -> String {
    target.replace('/', "\\")
}

#[cfg(unix)]
mod platform_ops {
    use super::{HostEntry, HostEntryKind, MAX_WALK_DEPTH};
    use crate::cas::SQLITE_MAGIC;
    use crate::error::SnapshotError;
    use crate::snapshot::{SnapshotExcludeMatcher, is_pycache_path};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static REWIND_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct DirGuard(*mut libc::DIR);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    fn path_to_cstring(path: &Path) -> Result<CString, SnapshotError> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SnapshotError::InvalidState(format!(
                "path contains interior NUL byte: '{}'",
                path.display()
            ))
        })
    }

    fn seg_to_cstring(seg: &str) -> Result<CString, SnapshotError> {
        CString::new(seg.as_bytes()).map_err(|_| {
            SnapshotError::InvalidState(format!("path segment contains interior NUL: '{seg}'"))
        })
    }

    fn open_root_dirfd(root: &Path) -> Result<OwnedFd, SnapshotError> {
        let c_root = path_to_cstring(root)?;
        let fd = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP)
                || (err.raw_os_error() == Some(libc::ENOTDIR)
                    && fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()))
            {
                return Err(SnapshotError::SymlinkEscape(root.to_path_buf()));
            }
            return Err(SnapshotError::Io(err));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn fstatat_leaf(parent_fd: &OwnedFd, leaf: &str) -> Result<Option<libc::stat>, SnapshotError> {
        let c_leaf = seg_to_cstring(leaf)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(Some(st));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(SnapshotError::Io(err))
        }
    }

    fn fstat_fd(fd: &OwnedFd) -> Result<libc::stat, SnapshotError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(SnapshotError::Io(io::Error::last_os_error()));
        }
        Ok(st)
    }

    #[allow(clippy::unnecessary_cast)]
    fn perm_bits_u32(st_mode: libc::mode_t) -> u32 {
        (st_mode as u32) & 0o0777
    }

    #[allow(clippy::unnecessary_cast)]
    fn to_libc_mode(mode: u32) -> libc::mode_t {
        (mode & 0o0777) as libc::mode_t
    }

    fn ensure_dirfd_writable(
        dir_fd: &OwnedFd,
        rel_dir: &str,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let st = fstat_fd(dir_fd)?;
        let cur_mode = perm_bits_u32(st.st_mode);
        if (cur_mode & 0o700) != 0o700 {
            relaxed_modes.entry(rel_dir.to_string()).or_insert(cur_mode);
            let new_mode = to_libc_mode(cur_mode | 0o700);
            if unsafe { libc::fchmod(dir_fd.as_raw_fd(), new_mode) } != 0 {
                return Err(SnapshotError::Io(io::Error::last_os_error()));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    const fn linux_sys_fchmodat2() -> libc::c_long {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            libc::SYS_fchmodat2
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            // Unified Linux asm-generic __NR_fchmodat2 (aarch64, riscv64, arm, powerpc, s390x, loongarch64).
            452
        }
    }

    /// Changes permissions on `parent_fd/c_seg` WITHOUT ever following symlinks (`HIGH-M3-07`).
    ///
    /// On Linux, uses `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` directly and fails closed with
    /// `EACCES` on older kernels returning `ENOSYS` (NEVER falling back to symlink-following
    /// `fchmodat(..., 0)`!).
    fn fchmodat_nofollow(
        parent_fd: &OwnedFd,
        c_seg: &CStr,
        new_mode: libc::mode_t,
    ) -> Result<(), io::Error> {
        #[cfg(target_os = "linux")]
        {
            #[allow(clippy::unnecessary_cast)]
            let mode_arg = new_mode as libc::c_uint;
            let rc = unsafe {
                libc::syscall(
                    linux_sys_fchmodat2(),
                    parent_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    mode_arg,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOSYS) {
                    Err(io::Error::from_raw_os_error(libc::EACCES))
                } else {
                    Err(err)
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let rc = unsafe {
                libc::fchmodat(
                    parent_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    new_mode,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn clear_errno() {
        unsafe {
            *libc::__errno_location() = 0;
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    fn clear_errno() {
        unsafe {
            *libc::__error() = 0;
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    fn clear_errno() {}

    fn open_child_dirfd(
        parent_fd: &OwnedFd,
        display_path: &Path,
        seg: &str,
        relax_on_eacces: bool,
        rel_child: &str,
        relaxed_modes: Option<&mut BTreeMap<String, u32>>,
    ) -> Result<OwnedFd, SnapshotError> {
        let c_seg = seg_to_cstring(seg)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EACCES)
                && relax_on_eacces
                && let Some(st) = fstatat_leaf(parent_fd, seg)?
            {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(SnapshotError::SymlinkEscape(display_path.to_path_buf()));
                }
                if ftype == libc::S_IFDIR {
                    let old_mode = perm_bits_u32(st.st_mode);
                    let new_mode = to_libc_mode(old_mode | 0o700);
                    if let Err(chmod_err) = fchmodat_nofollow(parent_fd, &c_seg, new_mode) {
                        if matches!(
                            chmod_err.raw_os_error(),
                            Some(libc::ELOOP) | Some(libc::EOPNOTSUPP)
                        ) && fstatat_leaf(parent_fd, seg)?
                            .is_some_and(|s| (s.st_mode & libc::S_IFMT) == libc::S_IFLNK)
                        {
                            return Err(SnapshotError::SymlinkEscape(display_path.to_path_buf()));
                        }
                        return Err(SnapshotError::Io(chmod_err));
                    }
                    if let Some(map) = relaxed_modes {
                        map.entry(rel_child.to_string()).or_insert(old_mode);
                    }
                    fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
                }
            }
            if fd < 0 {
                let err2 = io::Error::last_os_error();
                return map_open_dir_error(parent_fd, display_path, seg, err2);
            }
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn map_open_dir_error(
        parent_fd: &OwnedFd,
        display_path: &Path,
        seg: &str,
        err: io::Error,
    ) -> Result<OwnedFd, SnapshotError> {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SnapshotError::SymlinkEscape(display_path.to_path_buf()));
        }
        if err.raw_os_error() == Some(libc::ENOTDIR)
            && let Ok(Some(st)) = fstatat_leaf(parent_fd, seg)
            && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            return Err(SnapshotError::SymlinkEscape(display_path.to_path_buf()));
        }
        Err(SnapshotError::Io(err))
    }

    fn open_parent_dirfd(
        root: &Path,
        rel_path: &str,
        make_writable: bool,
        mut relaxed_modes: Option<&mut BTreeMap<String, u32>>,
    ) -> Result<(OwnedFd, String, String), SnapshotError> {
        let segments: Vec<&str> = rel_path.split('/').collect();
        let mut cur_fd = open_root_dirfd(root)?;
        let mut cur_display = root.to_path_buf();
        let mut cur_rel = String::new();

        for seg in &segments[..segments.len() - 1] {
            cur_display.push(seg);
            if !cur_rel.is_empty() {
                cur_rel.push('/');
            }
            cur_rel.push_str(seg);
            cur_fd = open_child_dirfd(
                &cur_fd,
                &cur_display,
                seg,
                make_writable,
                &cur_rel,
                relaxed_modes.as_deref_mut(),
            )?;
        }

        if make_writable && let Some(map) = relaxed_modes {
            ensure_dirfd_writable(&cur_fd, &cur_rel, map)?;
        }

        let leaf = segments.last().copied().unwrap_or("").to_string();
        Ok((cur_fd, leaf, cur_rel))
    }

    fn readlink_at_dirfd(parent_fd: &OwnedFd, leaf: &str) -> Result<String, SnapshotError> {
        let c_leaf = seg_to_cstring(leaf)?;
        let mut buf = vec![0u8; 4096];
        loop {
            let n = unsafe {
                libc::readlinkat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(SnapshotError::Io(io::Error::last_os_error()));
            }
            let len = usize::try_from(n).unwrap_or(0);
            if len < buf.len() || buf.len() >= 65_536 {
                let os = OsStr::from_bytes(&buf[..len]);
                let Some(s) = os.to_str() else {
                    return Err(SnapshotError::InvalidState(format!(
                        "non-UTF-8 symlink target at '{leaf}'"
                    )));
                };
                return Ok(s.to_string());
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    fn read_dir_names(dir_fd: &OwnedFd) -> Result<Vec<String>, SnapshotError> {
        let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(SnapshotError::Io(io::Error::last_os_error()));
        }
        let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
        if dir_ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(dup_fd);
            }
            return Err(SnapshotError::Io(err));
        }
        let guard = DirGuard(dir_ptr);
        let mut names = Vec::new();
        loop {
            clear_errno();
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(SnapshotError::Io(err));
                }
                break;
            }
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            let Ok(name) = std::str::from_utf8(bytes) else {
                return Err(SnapshotError::InvalidState(
                    "non-UTF-8 filename rejected fail-closed during rewind scan".into(),
                ));
            };
            names.push(name.to_string());
        }
        names.sort();
        Ok(names)
    }

    /// Heap-iterative anchored `dirfd` scanner (enforces `MAX_WALK_DEPTH`, NEVER follows symlinks).
    pub(super) fn scan_workspace(
        root: &Path,
        excludes: &SnapshotExcludeMatcher,
        relax_on_eacces: bool,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<BTreeMap<String, HostEntry>, SnapshotError> {
        struct ScanFrame {
            dir_fd: OwnedFd,
            display: PathBuf,
            rel_prefix: String,
            inside_excluded_dir: bool,
            depth: usize,
        }

        let root_fd = open_root_dirfd(root)?;
        let mut stack = vec![ScanFrame {
            dir_fd: root_fd,
            display: root.to_path_buf(),
            rel_prefix: String::new(),
            inside_excluded_dir: false,
            depth: 0,
        }];
        let mut out = BTreeMap::new();

        while let Some(frame) = stack.pop() {
            if frame.depth > MAX_WALK_DEPTH {
                return Err(SnapshotError::LimitExceeded(format!(
                    "rewind workspace scan depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH}) at '{}'",
                    frame.display.display()
                )));
            }

            let names = read_dir_names(&frame.dir_fd)?;
            let mut sub_frames = Vec::new();

            for name in names {
                let rel = if frame.rel_prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", frame.rel_prefix)
                };
                let child_display = frame.display.join(&name);

                let Some(st) = fstatat_leaf(&frame.dir_fd, &name)? else {
                    continue;
                };
                let ftype = st.st_mode & libc::S_IFMT;
                let mode = perm_bits_u32(st.st_mode);

                match ftype {
                    libc::S_IFLNK => {
                        let target = readlink_at_dirfd(&frame.dir_fd, &name)?;
                        out.insert(
                            rel,
                            HostEntry {
                                kind: HostEntryKind::Symlink,
                                size: 0,
                                mode,
                                symlink_target: Some(target),
                                inside_excluded_dir: frame.inside_excluded_dir,
                            },
                        );
                    }
                    libc::S_IFREG => {
                        let size = u64::try_from(st.st_size).unwrap_or(0);
                        out.insert(
                            rel,
                            HostEntry {
                                kind: HostEntryKind::File,
                                size,
                                mode,
                                symlink_target: None,
                                inside_excluded_dir: frame.inside_excluded_dir,
                            },
                        );
                    }
                    libc::S_IFDIR => {
                        let child_excluded = if is_pycache_path(&rel) {
                            false
                        } else {
                            frame.inside_excluded_dir || excludes.should_exclude_dir(&rel)
                        };
                        out.insert(
                            rel.clone(),
                            HostEntry {
                                kind: HostEntryKind::Dir,
                                size: 0,
                                mode,
                                symlink_target: None,
                                inside_excluded_dir: child_excluded,
                            },
                        );
                        let child_fd = open_child_dirfd(
                            &frame.dir_fd,
                            &child_display,
                            &name,
                            relax_on_eacces,
                            &rel,
                            if relax_on_eacces {
                                Some(relaxed_modes)
                            } else {
                                None
                            },
                        )?;
                        sub_frames.push(ScanFrame {
                            dir_fd: child_fd,
                            display: child_display,
                            rel_prefix: rel,
                            inside_excluded_dir: child_excluded,
                            depth: frame.depth + 1,
                        });
                    }
                    _ => {
                        // Record untracked special files (FIFOs/sockets/devices) without opening
                        // them so rewind can unlink them safely via `unlinkat` (`HIGH-M3-07`).
                        out.insert(
                            rel,
                            HostEntry {
                                kind: HostEntryKind::Special,
                                size: 0,
                                mode,
                                symlink_target: None,
                                inside_excluded_dir: frame.inside_excluded_dir,
                            },
                        );
                    }
                }
            }

            for sub in sub_frames.into_iter().rev() {
                stack.push(sub);
            }
        }

        Ok(out)
    }

    /// Walks each required directory path via `openat(O_DIRECTORY | O_NOFOLLOW)` to guarantee NO
    /// parent or target directory has been replaced with a symlink (`EXP-022`).
    pub(super) fn verify_required_dirs_not_symlinks(
        root: &Path,
        required_dirs: &BTreeSet<String>,
    ) -> Result<(), SnapshotError> {
        let root_fd = open_root_dirfd(root)?;
        for dir_rel in required_dirs {
            let mut cur_fd_owned: Option<OwnedFd> = None;
            let mut cur_display = root.to_path_buf();
            for seg in dir_rel.split('/') {
                let parent_ref = cur_fd_owned.as_ref().unwrap_or(&root_fd);
                cur_display.push(seg);
                let Some(st) = fstatat_leaf(parent_ref, seg)? else {
                    break;
                };
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(SnapshotError::SymlinkEscape(cur_display));
                }
                if ftype != libc::S_IFDIR {
                    // Non-directory (regular or special file) will be unlinked via `unlinkat`
                    // without opening before creating the required directory.
                    break;
                }
                let next_fd = open_child_dirfd(parent_ref, &cur_display, seg, false, "", None)?;
                cur_fd_owned = Some(next_fd);
            }
        }
        Ok(())
    }

    pub(super) fn non_dir_exists_nofollow(
        root: &Path,
        rel_path: &str,
    ) -> Result<bool, SnapshotError> {
        let (parent_fd, leaf, _) = match open_parent_dirfd(root, rel_path, false, None) {
            Ok(v) => v,
            Err(SnapshotError::Io(e))
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        Ok(fstatat_leaf(&parent_fd, &leaf)?
            .is_some_and(|st| (st.st_mode & libc::S_IFMT) != libc::S_IFDIR))
    }

    pub(super) fn dir_exists_nofollow(root: &Path, rel_path: &str) -> Result<bool, SnapshotError> {
        let (parent_fd, leaf, _) = match open_parent_dirfd(root, rel_path, false, None) {
            Ok(v) => v,
            Err(SnapshotError::Io(e))
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        Ok(fstatat_leaf(&parent_fd, &leaf)?
            .is_some_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFDIR))
    }

    pub(super) fn is_sqlite_magic_safe(root: &Path, rel_path: &str) -> Result<bool, SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, false, None)?;
        let c_leaf = seg_to_cstring(&leaf)?;
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(SnapshotError::SymlinkEscape(root.join(rel_path)));
            }
            return Err(SnapshotError::Io(err));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(root.join(rel_path)));
        }
        if meta.len() < SQLITE_MAGIC.len() as u64 {
            return Ok(false);
        }
        let mut header = [0u8; 16];
        let mut off = 0usize;
        while off < header.len() {
            match f.read(&mut header[off..]) {
                Ok(0) => break,
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        }
        Ok(off == 16 && &header == SQLITE_MAGIC)
    }

    pub(super) fn hash_regular_file_safe(
        root: &Path,
        rel_path: &str,
    ) -> Result<String, SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, false, None)?;
        let c_leaf = seg_to_cstring(&leaf)?;
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(SnapshotError::SymlinkEscape(root.join(rel_path)));
            }
            return Err(SnapshotError::Io(err));
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(root.join(rel_path)));
        }
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub(super) fn unlink_non_dir_safe(
        root: &Path,
        rel_path: &str,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) =
            match open_parent_dirfd(root, rel_path, true, Some(relaxed_modes)) {
                Ok(v) => v,
                Err(SnapshotError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
        let c_leaf = seg_to_cstring(&leaf)?;
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(SnapshotError::Io(err));
            }
        }
        Ok(())
    }

    pub(super) fn remove_dir_safe(
        root: &Path,
        rel_path: &str,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) =
            match open_parent_dirfd(root, rel_path, true, Some(relaxed_modes)) {
                Ok(v) => v,
                Err(SnapshotError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
        let c_leaf = seg_to_cstring(&leaf)?;
        let rc =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(SnapshotError::Io(err));
            }
        }
        relaxed_modes.remove(rel_path);
        Ok(())
    }

    pub(super) fn create_dir_safe(
        root: &Path,
        rel_path: &str,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, true, Some(relaxed_modes))?;
        if let Some(st) = fstatat_leaf(&parent_fd, &leaf)? {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(SnapshotError::SymlinkEscape(root.join(rel_path)));
            }
            if ftype == libc::S_IFDIR {
                return Ok(());
            }
            return Err(SnapshotError::InvalidState(format!(
                "cannot create directory '{}': conflicting non-directory exists",
                root.join(rel_path).display()
            )));
        }
        let c_leaf = seg_to_cstring(&leaf)?;
        let rc =
            unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), to_libc_mode(0o755)) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(SnapshotError::Io(err));
            }
            // Re-verify existing entry is genuinely a real directory (not a symlink, regular file,
            // or FIFO raced into place, `HIGH-M3-07`).
            match fstatat_leaf(&parent_fd, &leaf)? {
                Some(st) => {
                    let ftype = st.st_mode & libc::S_IFMT;
                    if ftype == libc::S_IFLNK {
                        return Err(SnapshotError::SymlinkEscape(root.join(rel_path)));
                    }
                    if ftype != libc::S_IFDIR {
                        return Err(SnapshotError::InvalidState(format!(
                            "cannot create directory '{}': conflicting non-directory exists",
                            root.join(rel_path).display()
                        )));
                    }
                }
                None => {
                    return Err(SnapshotError::InvalidState(format!(
                        "directory '{}' disappeared after EEXIST",
                        root.join(rel_path).display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Atomically restores a regular file via anchored `parent_fd`:
    /// - `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)`
    /// - write + `sync_data()` + `fchmod(mode & 0o0777)`
    /// - `renameat(parent_fd, tmp, parent_fd, leaf)` (atomically replaces regular files AND leaf
    ///   symlinks without EVER following a leaf symlink!).
    pub(super) fn atomic_write_file_safe(
        root: &Path,
        rel_path: &str,
        bytes: &[u8],
        mode: u32,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, true, Some(relaxed_modes))?;
        if let Some(st) = fstatat_leaf(&parent_fd, &leaf)? {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFDIR {
                return Err(SnapshotError::InvalidState(format!(
                    "cannot restore regular file '{}': directory still exists at destination",
                    root.join(rel_path).display()
                )));
            }
        }

        let stripped_mode = mode & 0o0777;
        let pid = std::process::id();
        let (mut file, tmp_cstr) = loop {
            let ctr = REWIND_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".cagebox-rewind-{pid}-{ctr}");
            let c_tmp = seg_to_cstring(&tmp_name)?;
            let fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(SnapshotError::Io(err));
            }
            break (unsafe { File::from_raw_fd(fd) }, c_tmp);
        };

        let c_leaf = seg_to_cstring(&leaf)?;
        let res: Result<(), SnapshotError> = (|| {
            file.write_all(bytes)?;
            file.sync_data()?;
            file.set_permissions(fs::Permissions::from_mode(stripped_mode))?;
            drop(file);

            // If destination is a leaf symlink, explicitly unlink it via `unlinkat` (no follow) or
            // let `renameat` atomically replace it. Calling `renameat` atomically swaps the dir
            // entry without following a symlink and leaves zero window where the file is missing.
            let rc = unsafe {
                libc::renameat(
                    parent_fd.as_raw_fd(),
                    tmp_cstr.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(SnapshotError::Io(io::Error::last_os_error()));
            }
            Ok(())
        })();

        if let Err(err) = res {
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err);
        }

        Ok(())
    }

    pub(super) fn create_symlink_safe(
        root: &Path,
        rel_path: &str,
        target: &str,
        _target_is_dir: bool,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, true, Some(relaxed_modes))?;
        let c_leaf = seg_to_cstring(&leaf)?;
        let c_target = seg_to_cstring(target)?;

        if let Some(st) = fstatat_leaf(&parent_fd, &leaf)? {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFDIR {
                return Err(SnapshotError::InvalidState(format!(
                    "cannot restore symlink '{}': directory exists at destination",
                    root.join(rel_path).display()
                )));
            }
            let urc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
            if urc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(SnapshotError::Io(err));
                }
            }
        }

        let rc =
            unsafe { libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), c_leaf.as_ptr()) };
        if rc != 0 {
            return Err(SnapshotError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn set_dir_mode_safe(
        root: &Path,
        rel_path: &str,
        mode: u32,
    ) -> Result<(), SnapshotError> {
        let (parent_fd, leaf, _) = open_parent_dirfd(root, rel_path, false, None)?;
        let display = root.join(rel_path);
        let dir_fd = open_child_dirfd(&parent_fd, &display, &leaf, false, rel_path, None)?;
        let stripped = to_libc_mode(mode);
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), stripped) } != 0 {
            return Err(SnapshotError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(super) fn set_root_dir_mode_safe(root: &Path, mode: u32) -> Result<(), SnapshotError> {
        let root_fd = open_root_dirfd(root)?;
        let stripped = to_libc_mode(mode);
        if unsafe { libc::fchmod(root_fd.as_raw_fd(), stripped) } != 0 {
            return Err(SnapshotError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod platform_ops {
    use super::{HostEntry, HostEntryKind, MAX_WALK_DEPTH, is_symlink_or_reparse, join_rel};
    use crate::cas::{has_sqlite_magic, hash_file_streaming};
    use crate::error::SnapshotError;
    use crate::snapshot::{SnapshotExcludeMatcher, is_pycache_path};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static REWIND_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[allow(clippy::permissions_set_readonly_false)]
    fn clear_readonly_if_needed(path: &Path) -> Result<(), SnapshotError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if is_symlink_or_reparse(&meta) {
            return Ok(());
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    fn verify_parents_not_symlinks(root: &Path, rel_path: &str) -> Result<(), SnapshotError> {
        let mut cur = root.to_path_buf();
        let segments: Vec<&str> = rel_path.split('/').collect();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(SnapshotError::SymlinkEscape(cur));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        }
        Ok(())
    }

    pub(super) fn scan_workspace(
        root: &Path,
        excludes: &SnapshotExcludeMatcher,
        _relax_on_eacces: bool,
        _relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<BTreeMap<String, HostEntry>, SnapshotError> {
        struct ScanFrame {
            dir: PathBuf,
            rel_prefix: String,
            inside_excluded_dir: bool,
            depth: usize,
        }

        let mut stack = vec![ScanFrame {
            dir: root.to_path_buf(),
            rel_prefix: String::new(),
            inside_excluded_dir: false,
            depth: 0,
        }];
        let mut out = BTreeMap::new();

        while let Some(frame) = stack.pop() {
            if frame.depth > MAX_WALK_DEPTH {
                return Err(SnapshotError::LimitExceeded(format!(
                    "rewind workspace scan depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH}) at '{}'",
                    frame.dir.display()
                )));
            }

            let mut children = Vec::new();
            for entry in fs::read_dir(&frame.dir)? {
                let entry = entry?;
                let path = entry.path();
                let Some(name) = entry.file_name().to_str().map(String::from) else {
                    return Err(SnapshotError::InvalidState(format!(
                        "non-UTF-8 filename rejected fail-closed during rewind scan: '{}'",
                        path.display()
                    )));
                };
                children.push((name, path));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));

            let mut sub_frames = Vec::new();
            for (name, path) in children {
                let rel = if frame.rel_prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", frame.rel_prefix)
                };
                let meta = fs::symlink_metadata(&path)?;
                if is_symlink_or_reparse(&meta) {
                    let target = fs::read_link(&path)
                        .ok()
                        .and_then(|p| p.to_str().map(String::from));
                    out.insert(
                        rel,
                        HostEntry {
                            kind: HostEntryKind::Symlink,
                            size: 0,
                            symlink_target: target,
                            inside_excluded_dir: frame.inside_excluded_dir,
                        },
                    );
                } else if meta.is_dir() {
                    let child_excluded = if is_pycache_path(&rel) {
                        false
                    } else {
                        frame.inside_excluded_dir || excludes.should_exclude_dir(&rel)
                    };
                    out.insert(
                        rel.clone(),
                        HostEntry {
                            kind: HostEntryKind::Dir,
                            size: 0,
                            symlink_target: None,
                            inside_excluded_dir: child_excluded,
                        },
                    );
                    sub_frames.push(ScanFrame {
                        dir: path,
                        rel_prefix: rel,
                        inside_excluded_dir: child_excluded,
                        depth: frame.depth + 1,
                    });
                } else if meta.file_type().is_file() {
                    out.insert(
                        rel,
                        HostEntry {
                            kind: HostEntryKind::File,
                            size: meta.len(),
                            symlink_target: None,
                            inside_excluded_dir: frame.inside_excluded_dir,
                        },
                    );
                } else {
                    out.insert(
                        rel,
                        HostEntry {
                            kind: HostEntryKind::Special,
                            size: 0,
                            symlink_target: None,
                            inside_excluded_dir: frame.inside_excluded_dir,
                        },
                    );
                }
            }

            for sub in sub_frames.into_iter().rev() {
                stack.push(sub);
            }
        }
        Ok(out)
    }

    pub(super) fn verify_required_dirs_not_symlinks(
        root: &Path,
        required_dirs: &BTreeSet<String>,
    ) -> Result<(), SnapshotError> {
        for dir_rel in required_dirs {
            let mut cur = root.to_path_buf();
            for seg in dir_rel.split('/') {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            return Err(SnapshotError::SymlinkEscape(cur));
                        }
                        if !meta.is_dir() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(SnapshotError::Io(e)),
                }
            }
        }
        Ok(())
    }

    pub(super) fn non_dir_exists_nofollow(
        root: &Path,
        rel_path: &str,
    ) -> Result<bool, SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        match fs::symlink_metadata(join_rel(root, rel_path)) {
            Ok(meta) => Ok(is_symlink_or_reparse(&meta) || !meta.is_dir()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn dir_exists_nofollow(root: &Path, rel_path: &str) -> Result<bool, SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        match fs::symlink_metadata(join_rel(root, rel_path)) {
            Ok(meta) => Ok(!is_symlink_or_reparse(&meta) && meta.is_dir()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn is_sqlite_magic_safe(root: &Path, rel_path: &str) -> Result<bool, SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        has_sqlite_magic(&join_rel(root, rel_path))
    }

    pub(super) fn hash_regular_file_safe(
        root: &Path,
        rel_path: &str,
    ) -> Result<String, SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        let (hash, _) = hash_file_streaming(&join_rel(root, rel_path))?;
        Ok(hash)
    }

    pub(super) fn unlink_non_dir_safe(
        root: &Path,
        rel_path: &str,
        _relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        let full = join_rel(root, rel_path);
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        #[cfg(windows)]
        if is_symlink_or_reparse(&meta) {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
            if (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                fs::remove_dir(&full)?;
            } else {
                fs::remove_file(&full)?;
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        let _ = meta;
        clear_readonly_if_needed(&full)?;
        match fs::remove_file(&full) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn remove_dir_safe(
        root: &Path,
        rel_path: &str,
        _relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        let full = join_rel(root, rel_path);
        clear_readonly_if_needed(&full)?;
        match fs::remove_dir(&full) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn create_dir_safe(
        root: &Path,
        rel_path: &str,
        _relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        let full = join_rel(root, rel_path);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if is_symlink_or_reparse(&meta) {
                return Err(SnapshotError::SymlinkEscape(full));
            }
            if meta.is_dir() {
                return Ok(());
            }
            return Err(SnapshotError::InvalidState(format!(
                "cannot create directory '{}': conflicting non-directory exists",
                full.display()
            )));
        }
        match fs::create_dir(&full) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&full)?;
                if is_symlink_or_reparse(&meta) {
                    return Err(SnapshotError::SymlinkEscape(full));
                }
                if !meta.is_dir() {
                    return Err(SnapshotError::InvalidState(format!(
                        "cannot create directory '{}': conflicting non-directory exists",
                        full.display()
                    )));
                }
                Ok(())
            }
            Err(e) => Err(SnapshotError::Io(e)),
        }
    }

    pub(super) fn atomic_write_file_safe(
        root: &Path,
        rel_path: &str,
        bytes: &[u8],
        mode: u32,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        let dest = join_rel(root, rel_path);
        let parent = dest.parent().unwrap_or(root);
        let pid = std::process::id();
        let (mut file, tmp_path) = loop {
            let ctr = REWIND_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".cagebox-rewind-{pid}-{ctr}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => break (f, candidate),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SnapshotError::Io(e)),
            }
        };

        let res: Result<(), SnapshotError> = (|| {
            file.write_all(bytes)?;
            file.sync_data()?;
            // Apply readonly attribute directly via open handle BEFORE rename to eliminate
            // post-rename symlink TOCTOU (`LOW-M3-03`).
            if (mode & 0o200) == 0 {
                let mut perms = file.metadata()?.permissions();
                perms.set_readonly(true);
                file.set_permissions(perms)?;
            }
            drop(file);

            // Remove existing leaf symlink or clear readonly on existing regular file before rename.
            if let Ok(meta) = fs::symlink_metadata(&dest) {
                if is_symlink_or_reparse(&meta) {
                    unlink_non_dir_safe(root, rel_path, relaxed_modes)?;
                } else {
                    clear_readonly_if_needed(&dest)?;
                }
            }
            fs::rename(&tmp_path, &dest)?;
            Ok(())
        })();

        if let Err(err) = res {
            let _ = clear_readonly_if_needed(&tmp_path);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn create_symlink_safe(
        root: &Path,
        rel_path: &str,
        target: &str,
        target_is_dir: bool,
        relaxed_modes: &mut BTreeMap<String, u32>,
    ) -> Result<(), SnapshotError> {
        verify_parents_not_symlinks(root, rel_path)?;
        unlink_non_dir_safe(root, rel_path, relaxed_modes)?;
        let dest = join_rel(root, rel_path);
        #[cfg(windows)]
        {
            let win_target = super::normalize_windows_symlink_target(target);
            if target_is_dir {
                std::os::windows::fs::symlink_dir(&win_target, &dest)?;
            } else {
                std::os::windows::fs::symlink_file(&win_target, &dest)?;
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (dest, target, target_is_dir);
            Err(SnapshotError::InvalidState(
                "symlink restoration unsupported on this platform".into(),
            ))
        }
    }

    pub(super) fn set_dir_mode_safe(
        _root: &Path,
        _rel_path: &str,
        _mode: u32,
    ) -> Result<(), SnapshotError> {
        Ok(())
    }

    pub(super) fn set_root_dir_mode_safe(_root: &Path, _mode: u32) -> Result<(), SnapshotError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EXP-078 (rewind parts): Windows symlink target backslash normalization and
    /// verbatim-safe segment joining (`join_rel`).
    #[test]
    fn exp_078_rewind_windows_symlink_target_and_join_rel_helpers() {
        assert_eq!(
            normalize_windows_symlink_target("src/nested/main.rs"),
            "src\\nested\\main.rs"
        );
        assert_eq!(
            normalize_windows_symlink_target("../shared/lib.rs"),
            "..\\shared\\lib.rs"
        );

        let root = Path::new("/workspace");
        let joined = join_rel(root, "src/nested/lib.rs");
        let expected = Path::new("/workspace")
            .join("src")
            .join("nested")
            .join("lib.rs");
        assert_eq!(joined, expected);
    }

    #[test]
    fn exp_069_validate_manifest_rel_path_rejects_ntfs_tricks_and_control_chars() {
        for bad in [
            "",
            "/etc/passwd",
            "src/",
            "../escape",
            "a/../b",
            "a\\b",
            "C:foo",
            "C:/foo",
            "foo::$DATA",
            "dir/file:stream",
            "cagebox.toml.",
            "Makefile ",
            "dir./file.txt",
            "dir /file.txt",
            "a\x00b",
            "a\x1fb",
            "a\u{0085}b",
        ] {
            assert!(
                validate_manifest_rel_path(bad).is_err(),
                "validate_manifest_rel_path must reject '{bad}'"
            );
        }
        for good in [
            "src/main.rs",
            ".gitignore",
            ".vscode/tasks.json",
            ".git/HEAD",
            "a/b/c.txt",
        ] {
            assert!(
                validate_manifest_rel_path(good).is_ok(),
                "validate_manifest_rel_path must accept '{good}'"
            );
        }
    }

    #[test]
    fn exp_069_create_dir_safe_rejects_existing_regular_file_and_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("conflict_file"), b"not-a-dir").unwrap();

        let mut relaxed = BTreeMap::new();
        let err = platform_ops::create_dir_safe(&ws, "conflict_file", &mut relaxed).unwrap_err();
        assert!(
            matches!(err, SnapshotError::InvalidState(_)),
            "create_dir_safe must reject existing regular file with InvalidState, got: {err:?}"
        );

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let fifo = ws.join("conflict_fifo");
            let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            let fifo_err =
                platform_ops::create_dir_safe(&ws, "conflict_fifo", &mut relaxed).unwrap_err();
            assert!(
                matches!(fifo_err, SnapshotError::InvalidState(_)),
                "create_dir_safe must reject existing FIFO with InvalidState, got: {fifo_err:?}"
            );
        }
    }
}
