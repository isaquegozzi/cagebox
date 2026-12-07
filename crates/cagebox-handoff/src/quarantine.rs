use crate::classifier::{
    Classification, MutationContext, MutationKind, Severity, VectorKind, classify_mutation,
    is_protected_host_secret,
};
use crate::error::HandoffError;
#[cfg(not(unix))]
use crate::walk::safe_read_regular_file;
use crate::walk::{
    EntryKind, SafeFileRead, WalkEntry, WalkOptions, WorkspaceManifest,
    check_symlink_escapes_with_roots, is_symlink_or_reparse, strip_special_mode_bits,
    validate_quarantine_rel_path, validate_rel_path, walk_workspace,
};
use cagebox_policy::Policy;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
#[cfg(not(unix))]
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicU64;
#[cfg(not(unix))]
use std::sync::atomic::Ordering;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum file size read when re-verifying `host_baseline_hash` inside `QuarantineStore::approve`.
const APPROVE_DRIFT_READ_LIMIT_BYTES: u64 = 104_857_600;

/// Decision status of a quarantined item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QuarantineStatus {
    Pending,
    Approved,
    Rejected,
}

impl QuarantineStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Persisted quarantine item metadata stored as `<item-id>/meta.json` alongside `<item-id>/blob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub session_id: String,
    pub rel_path: String,
    pub mutation_kind: MutationKind,
    pub entry_kind: EntryKind,
    pub vector_kind: VectorKind,
    pub severity: Severity,
    pub reason: String,
    /// `BLAKE3(metadata || bytes)` verified before any host write in `approve()`.
    pub blob_hash: String,
    pub host_baseline_hash: Option<String>,
    /// Unix permission bits stripped to `mode & 0o0777` (NEVER SUID/SGID/sticky).
    pub mode: u32,
    pub symlink_target: Option<String>,
    pub status: QuarantineStatus,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

/// Input parameters for freezing a mutation in [`QuarantineStore`].
#[derive(Debug, Clone)]
pub struct QuarantineHoldRequest {
    pub rel_path: String,
    pub mutation_kind: MutationKind,
    pub entry_kind: EntryKind,
    pub vector_kind: VectorKind,
    pub severity: Severity,
    pub reason: String,
    pub host_baseline_hash: Option<String>,
    pub mode: u32,
    pub symlink_target: Option<String>,
    pub blob_bytes: Vec<u8>,
}

/// File rejected by the safe walker (FIFO, socket, device, sparse/oversized file) and never synced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedFile {
    pub rel_path: String,
    pub reason: String,
}

/// Full outcome of [`evaluate_and_sync`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub applied_safe: Vec<String>,
    pub quarantined: Vec<QuarantineItem>,
    pub ignored_ephemeral: Vec<String>,
    pub ignored_git: Vec<String>,
    pub rejected: Vec<RejectedFile>,
}

impl SyncReport {
    /// Returns true if any items were held in quarantine (including host drift conflicts).
    pub fn has_quarantined(&self) -> bool {
        !self.quarantined.is_empty()
    }

    /// Suggested process exit code for `--non-interactive` sessions (`42` if quarantined items exist).
    pub fn non_interactive_exit_code(&self) -> i32 {
        if self.quarantined.is_empty() {
            0
        } else {
            crate::error::EXIT_CODE_QUARANTINE_PENDING
        }
    }

    /// Iterates over quarantined items caused by 3-way host drift conflicts.
    pub fn drift_conflicts(&self) -> impl Iterator<Item = &QuarantineItem> {
        self.quarantined
            .iter()
            .filter(|item| item.vector_kind == VectorKind::HostDriftConflict)
    }
}

/// Outcome of [`evaluate_live_and_quarantine`] for post-session `--mode live` quarantine gating
/// (`CRIT-M3-02`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveQuarantineReport {
    pub quarantined: Vec<QuarantineItem>,
    pub safe_changed_paths: Vec<String>,
    pub paths_to_revert_to_baseline: Vec<String>,
    pub paths_to_remove_newly_created: Vec<String>,
    pub rejected_files: Vec<RejectedFile>,
}

impl LiveQuarantineReport {
    /// Returns true if any live-mode mutations were held in quarantine.
    pub fn has_quarantined(&self) -> bool {
        !self.quarantined.is_empty()
    }

    /// Suggested process exit code for `--non-interactive` sessions (`42` if quarantined items exist).
    pub fn non_interactive_exit_code(&self) -> i32 {
        if self.quarantined.is_empty() {
            0
        } else {
            crate::error::EXIT_CODE_QUARANTINE_PENDING
        }
    }
}

/// Computes canonical `BLAKE3(metadata || bytes)` for zero-TOCTOU quarantine integrity verification.
pub fn compute_quarantine_hash(
    rel_path: &str,
    mutation_kind: MutationKind,
    entry_kind: EntryKind,
    mode: u32,
    symlink_target: Option<&str>,
    bytes: &[u8],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cagebox-quarantine-v1\0");
    update_len_prefixed(&mut hasher, rel_path.as_bytes());
    update_len_prefixed(&mut hasher, mutation_kind.as_str().as_bytes());
    update_len_prefixed(&mut hasher, entry_kind.as_str().as_bytes());
    hasher.update(&strip_special_mode_bits(mode).to_le_bytes());
    match symlink_target {
        Some(target) => {
            hasher.update(&[1u8]);
            update_len_prefixed(&mut hasher, target.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    update_len_prefixed(&mut hasher, bytes);
    hasher.finalize().to_hex().to_string()
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    let len = data.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(data);
}

/// Manages `$XDG_STATE_HOME/cagebox/projects/<id>/quarantine/<session-id>/` with `0700` dirs
/// and non-executable `0600` blob files, enforcing zero-TOCTOU `BLAKE3` verification on approval.
#[derive(Debug, Clone)]
pub struct QuarantineStore {
    root_dir: PathBuf,
    session_id: String,
}

impl QuarantineStore {
    /// Opens or creates a session quarantine store with `0700` permissions on Unix.
    pub fn open(
        session_quarantine_dir: impl Into<PathBuf>,
        session_id: impl Into<String>,
    ) -> Result<Self, HandoffError> {
        let root_dir = session_quarantine_dir.into();
        ensure_private_dir(&root_dir)?;
        Ok(Self {
            root_dir,
            session_id: session_id.into(),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    fn store_lock_path(&self) -> PathBuf {
        self.root_dir.join(".quarantine.lock")
    }

    /// Freezes a mutation in the quarantine store (`0700` item dir, `0600` blob and `meta.json`).
    pub fn hold(&self, req: QuarantineHoldRequest) -> Result<QuarantineItem, HandoffError> {
        self.hold_for_session(req, &self.session_id)
    }

    fn hold_for_session(
        &self,
        req: QuarantineHoldRequest,
        session_id: &str,
    ) -> Result<QuarantineItem, HandoffError> {
        let rel_path = validate_quarantine_rel_path(&req.rel_path)?;
        let stripped_mode = strip_special_mode_bits(req.mode);
        let blob_hash = compute_quarantine_hash(
            &rel_path,
            req.mutation_kind,
            req.entry_kind,
            stripped_mode,
            req.symlink_target.as_deref(),
            &req.blob_bytes,
        );

        let existing_count = count_item_dirs(&self.root_dir)?;
        let short_hash = &blob_hash[..blob_hash.len().min(12)];
        let mut seq = existing_count + 1;
        let (id, item_dir) = loop {
            let candidate = format!("q-{seq:04}-{short_hash}");
            let dir = self.root_dir.join(&candidate);
            match create_private_dir_exclusive(&dir) {
                Ok(()) => break (candidate, dir),
                Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    seq += 1;
                }
                Err(err) => return Err(err),
            }
        };

        let effective_session_id = if session_id.is_empty() {
            self.session_id.clone()
        } else {
            session_id.to_string()
        };

        let item = QuarantineItem {
            id: id.clone(),
            session_id: effective_session_id,
            rel_path,
            mutation_kind: req.mutation_kind,
            entry_kind: req.entry_kind,
            vector_kind: req.vector_kind,
            severity: req.severity,
            reason: req.reason,
            blob_hash,
            host_baseline_hash: req.host_baseline_hash,
            mode: stripped_mode,
            symlink_target: req.symlink_target,
            status: QuarantineStatus::Pending,
            created_at: Utc::now(),
            decided_at: None,
        };

        // Write blob strictly as 0600 (NEVER executable!).
        atomic_write_file(&item_dir.join("blob"), &req.blob_bytes, 0o600)?;

        // Write meta.json atomically as 0600.
        let meta_json = serde_json::to_vec_pretty(&item)?;
        atomic_write_file(&item_dir.join("meta.json"), &meta_json, 0o600)?;

        Ok(item)
    }

    /// Lists all quarantine items in deterministic ID order.
    pub fn list(&self) -> Result<Vec<QuarantineItem>, HandoffError> {
        match fs::symlink_metadata(&self.root_dir) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HandoffError::SymlinkDestinationBlocked {
                        path: self.root_dir.clone(),
                    });
                }
                if !meta.file_type().is_dir() {
                    return Ok(Vec::new());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(HandoffError::Io(e)),
        }

        let mut items = Vec::new();
        for entry_res in fs::read_dir(&self.root_dir)? {
            let entry = entry_res?;
            let meta = fs::symlink_metadata(entry.path())?;
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_dir() {
                continue;
            }
            let meta_path = entry.path().join("meta.json");
            let bytes = match read_store_file_nofollow(&meta_path) {
                Ok(b) => b,
                Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let item: QuarantineItem = serde_json::from_slice(&bytes)?;
            items.push(item);
        }
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    /// Lists only `PENDING` quarantine items.
    pub fn list_pending(&self) -> Result<Vec<QuarantineItem>, HandoffError> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|i| i.status == QuarantineStatus::Pending)
            .collect())
    }

    /// Loads a single quarantine item by ID without masking dangling symlinks as `ItemNotFound`.
    pub fn get(&self, item_id: &str) -> Result<QuarantineItem, HandoffError> {
        validate_item_id(item_id)?;
        let item_dir = self.root_dir.join(item_id);
        check_store_item_dir(&item_dir, item_id)?;
        let meta_path = item_dir.join("meta.json");
        let bytes = match read_store_file_nofollow(&meta_path) {
            Ok(b) => b,
            Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(HandoffError::ItemNotFound(item_id.to_string()));
            }
            Err(err) => return Err(err),
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Reads the frozen blob bytes directly from the quarantine store (never from staging),
    /// without masking dangling symlinks as `ItemNotFound`.
    pub fn read_blob(&self, item_id: &str) -> Result<Vec<u8>, HandoffError> {
        validate_item_id(item_id)?;
        let item_dir = self.root_dir.join(item_id);
        check_store_item_dir(&item_dir, item_id)?;
        let blob_path = item_dir.join("blob");
        match read_store_file_nofollow(&blob_path) {
            Ok(b) => Ok(b),
            Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(HandoffError::ItemNotFound(item_id.to_string()))
            }
            Err(err) => Err(err),
        }
    }

    /// Zero-TOCTOU approval (`EXP-018`, `EXP-051`):
    ///
    /// 1. Acquires an exclusive lock on the quarantine store (`flock` on Unix, `LockFileEx` on Windows).
    /// 2. Re-reads `meta.json` and `blob` directly from `quarantine_dir` (never from staging).
    /// 3. Recomputes `BLAKE3(metadata || bytes)` and verifies `== item.blob_hash` (fails closed
    ///    with `IntegrityMismatch` on ANY 1-byte tamper, writing zero bytes to host).
    /// 4. Anchors parent directories via `dirfd`/`openat(O_DIRECTORY|O_NOFOLLOW)` on Unix (and
    ///    strict `lstat` chain check on Windows), rejecting symlinks anywhere along the path.
    /// 5. Re-verifies `item.host_baseline_hash` (and absence of concurrent host creation for
    ///    `Created`), failing closed with `HostDriftConflict` if the host drifted concurrently.
    /// 6. Applies atomically via `openat(O_EXCL|O_NOFOLLOW)` + `fchmod(mode & 0o0777)` + `renameat`
    ///    (NEVER calling `fs::remove_dir_all`).
    pub fn approve(
        &self,
        item_id: &str,
        host_workspace: &Path,
    ) -> Result<QuarantineItem, HandoffError> {
        self.approve_inner(item_id, host_workspace, false)
    }

    /// Approves a quarantined item even if the host file drifted concurrently from
    /// `item.host_baseline_hash` (e.g. explicit developer resolution of a `HostDriftConflict`),
    /// while still strictly enforcing exclusive locking, `BLAKE3` integrity verification,
    /// `dirfd`/`O_NOFOLLOW` symlink defense, and non-recursive directory removal.
    pub fn approve_allowing_drift(
        &self,
        item_id: &str,
        host_workspace: &Path,
    ) -> Result<QuarantineItem, HandoffError> {
        self.approve_inner(item_id, host_workspace, true)
    }

    fn approve_inner(
        &self,
        item_id: &str,
        host_workspace: &Path,
        allow_drift_overwrite: bool,
    ) -> Result<QuarantineItem, HandoffError> {
        validate_item_id(item_id)?;
        let _store_lock = ProjectLock::acquire(&self.store_lock_path())?;

        let mut item = self.get(item_id)?;
        if item.status != QuarantineStatus::Pending {
            return Err(HandoffError::AlreadyDecided {
                item_id: item.id,
                status: item.status.as_str().to_string(),
            });
        }

        let rel_path = validate_rel_path(&item.rel_path)?;
        let blob_bytes = self.read_blob(item_id)?;

        // Zero-TOCTOU cryptographic re-verification before touching host!
        let actual_hash = compute_quarantine_hash(
            &rel_path,
            item.mutation_kind,
            item.entry_kind,
            strip_special_mode_bits(item.mode),
            item.symlink_target.as_deref(),
            &blob_bytes,
        );
        if actual_hash != item.blob_hash {
            return Err(HandoffError::IntegrityMismatch {
                item_id: item.id,
                expected: item.blob_hash,
                actual: actual_hash,
            });
        }

        let allow_leaf_symlink = item.mutation_kind == MutationKind::Deleted
            || (item.entry_kind == EntryKind::Symlink
                && item.mutation_kind == MutationKind::Modified);

        // Verify ZERO symlinks along host destination before checking drift or writing!
        verify_no_symlinks_in_destination(host_workspace, &rel_path, allow_leaf_symlink)?;

        // Re-verify `host_baseline_hash` (fail-closed on concurrent host drift unless overridden).
        if !allow_drift_overwrite {
            verify_host_baseline_for_approve(host_workspace, &rel_path, &item, allow_leaf_symlink)?;
        }

        // Apply approved mutation atomically via anchored dirfd (Unix) or safe non-recursive ops (Windows).
        let safe_mode = strip_special_mode_bits(item.mode);
        apply_single_host_mutation(
            host_workspace,
            &rel_path,
            item.mutation_kind,
            item.entry_kind,
            safe_mode,
            item.symlink_target.as_deref(),
            &blob_bytes,
            allow_leaf_symlink,
        )?;

        item.status = QuarantineStatus::Approved;
        item.decided_at = Some(Utc::now());
        let meta_json = serde_json::to_vec_pretty(&item)?;
        atomic_write_file(
            &self.root_dir.join(&item.id).join("meta.json"),
            &meta_json,
            0o600,
        )?;
        Ok(item)
    }

    /// Marks a pending quarantine item as `REJECTED` without modifying `host_workspace`.
    pub fn reject(&self, item_id: &str) -> Result<QuarantineItem, HandoffError> {
        validate_item_id(item_id)?;
        let _store_lock = ProjectLock::acquire(&self.store_lock_path())?;

        let mut item = self.get(item_id)?;
        if item.status != QuarantineStatus::Pending {
            return Err(HandoffError::AlreadyDecided {
                item_id: item.id,
                status: item.status.as_str().to_string(),
            });
        }
        item.status = QuarantineStatus::Rejected;
        item.decided_at = Some(Utc::now());
        let meta_json = serde_json::to_vec_pretty(&item)?;
        atomic_write_file(
            &self.root_dir.join(&item.id).join("meta.json"),
            &meta_json,
            0o600,
        )?;
        Ok(item)
    }
}

/// Exclusive per-project advisory file lock (`flock` with `EINTR` retry on Unix,
/// `LockFileEx`/`UnlockFileEx` on Windows).
pub struct ProjectLock {
    _file: File,
}

impl ProjectLock {
    pub fn acquire(lock_path: &Path) -> Result<Self, HandoffError> {
        match Self::acquire_inner(lock_path, true)? {
            Some(lock) => Ok(lock),
            None => Err(HandoffError::LockFailed {
                path: lock_path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "blocking project lock acquisition unexpectedly returned WouldBlock",
                ),
            }),
        }
    }

    /// Attempts to acquire an exclusive per-project lock without blocking; returns `Ok(None)`
    /// if the lock is currently held by another process or handle.
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, HandoffError> {
        Self::acquire_inner(lock_path, false)
    }

    fn acquire_inner(lock_path: &Path, blocking: bool) -> Result<Option<Self>, HandoffError> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }

        if let Ok(meta) = fs::symlink_metadata(lock_path)
            && is_symlink_or_reparse(&meta)
        {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: lock_path.to_path_buf(),
            });
        }

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(lock_path)
            .map_err(|source| HandoffError::LockFailed {
                path: lock_path.to_path_buf(),
                source,
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            let flags = if blocking {
                libc::LOCK_EX
            } else {
                libc::LOCK_EX | libc::LOCK_NB
            };
            loop {
                // SAFETY: `fd` is a valid open file descriptor owned by `file`, and `flags` are valid flock flags.
                let rc = unsafe { libc::flock(fd, flags) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if !blocking
                    && (err.kind() == std::io::ErrorKind::WouldBlock
                        || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                        || err.raw_os_error() == Some(libc::EAGAIN))
                {
                    return Ok(None);
                }
                return Err(HandoffError::LockFailed {
                    path: lock_path.to_path_buf(),
                    source: err,
                });
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
            use windows_sys::Win32::Storage::FileSystem::{
                LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;

            let handle: HANDLE = file.as_raw_handle();
            let flags = if blocking {
                LOCKFILE_EXCLUSIVE_LOCK
            } else {
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
            };
            // SAFETY: `OVERLAPPED` is a plain C struct; zeroing selects byte offset 0 with no event handle.
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            // SAFETY: `handle` is a valid open file handle owned by `file` and `overlapped` points to valid stack storage.
            let ok = unsafe { LockFileEx(handle, flags, 0, u32::MAX, u32::MAX, &mut overlapped) };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if !blocking && err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
                    return Ok(None);
                }
                return Err(HandoffError::LockFailed {
                    path: lock_path.to_path_buf(),
                    source: err,
                });
            }
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = blocking;
        }

        Ok(Some(Self { _file: file }))
    }
}

#[cfg(windows)]
impl Drop for ProjectLock {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let handle: HANDLE = self._file.as_raw_handle();
        // SAFETY: `OVERLAPPED` is a plain C struct; zeroing matches offset 0 locked in `acquire`.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        // SAFETY: `handle` remains open until `self._file` is dropped after this `Drop::drop` returns.
        unsafe {
            UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped);
        }
    }
}

/// 3-Way Trust-Handoff Sync Engine (`EXP-014`–`EXP-019`, `EXP-026`–`EXP-028`, `EXP-030`,
/// `EXP-034`, `EXP-043`–`EXP-057`).
///
/// 1. Acquires exclusive per-project lock on `lock_path`.
/// 2. Safely walks `staged_dir` (`lstat`, bounded depth & count, rejects FIFOs/devices/sparse files,
///    strips SUID/SGID).
/// 3. Computes mutations between `baseline` and `staged_dir` (Create, Modify, Delete, TypeSwap),
///    preserving omitted pre-existing escaping/secret symlinks on host.
/// 4. Classifies each mutation via [`classify_mutation`]:
///    - `IgnoreEphemeral` / `IgnoreGitDir` -> skipped, host untouched.
///    - `Quarantine` -> frozen in `quarantine_store` (`Pending`), host untouched.
///    - `Safe`:
///      - Any `Dir -> File/Symlink` `TypeSwapped` is ALWAYS quarantined (never recursively deletes!).
///      - Runs 3-way check against current `host_workspace` (anchored dirfd, zero symlink oracle) ->
///        held as `HostDriftConflict` if host drifted concurrently.
///      - Otherwise applied atomically via anchored `dirfd`/`openat(O_NOFOLLOW)` with `mode & 0o0777`
///        and strictly non-recursive empty directory removal.
pub fn evaluate_and_sync(
    baseline: &WorkspaceManifest,
    staged_dir: &Path,
    host_workspace: &Path,
    quarantine_store: &QuarantineStore,
    lock_path: &Path,
    policy: &Policy,
) -> Result<SyncReport, HandoffError> {
    let _lock = ProjectLock::acquire(lock_path)?;
    evaluate_and_sync_inner(
        baseline,
        staged_dir,
        host_workspace,
        quarantine_store,
        policy,
    )
}

/// Runs the 3-way Trust-Handoff Sync Engine under a caller-held per-project `ProjectLock`
/// (`MED-M3-02`), avoiding any unlock/re-lock race window around handoff sync.
///
/// Callers MUST hold the exclusive project `handoff.lock` for the full duration of this call.
pub fn evaluate_and_sync_with_held_lock(
    baseline: &WorkspaceManifest,
    staged_dir: &Path,
    host_workspace: &Path,
    quarantine_store: &QuarantineStore,
    policy: &Policy,
) -> Result<SyncReport, HandoffError> {
    evaluate_and_sync_inner(
        baseline,
        staged_dir,
        host_workspace,
        quarantine_store,
        policy,
    )
}

fn evaluate_and_sync_inner(
    baseline: &WorkspaceManifest,
    staged_dir: &Path,
    host_workspace: &Path,
    quarantine_store: &QuarantineStore,
    policy: &Policy,
) -> Result<SyncReport, HandoffError> {
    let walk_opts = WalkOptions {
        max_file_size_bytes: policy.snapshot.max_file_size_bytes,
        max_files: policy.snapshot.max_files,
        fail_on_rejected: false,
        skip_git_dir: !policy.handoff.sync_git_dir,
        skip_ephemeral_globs: policy.handoff.ignore_ephemeral_dirs.clone(),
        cache_manifest_bytes: false,
    };

    let staged_walk = walk_workspace(staged_dir, &walk_opts)?;

    let mut report = SyncReport {
        ignored_ephemeral: staged_walk.skipped_ephemeral,
        ignored_git: staged_walk.skipped_git,
        rejected: staged_walk
            .rejected
            .into_iter()
            .map(|r| RejectedFile {
                rel_path: r.rel_path,
                reason: r.reason,
            })
            .collect(),
        ..SyncReport::default()
    };

    // Track paths rejected by walker so we don't misinterpret an omitted rejected file as deleted.
    let rejected_paths: BTreeSet<String> =
        report.rejected.iter().map(|r| r.rel_path.clone()).collect();

    // Track pre-existing host entries intentionally omitted from staging (e.g. escaping/secret symlinks).
    let mut preserved_host_paths: BTreeSet<String> = BTreeSet::new();

    // Union of baseline and staged relative paths (sorted lexicographically -> parents before children).
    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(baseline.entries.keys().cloned());
    all_paths.extend(staged_walk.manifest.entries.keys().cloned());

    // Precompute which staged directories have at least one child entry in staged,
    // so non-TypeSwapped newly created container dirs (e.g. `.vscode` holding `.vscode/tasks.json`,
    // or `.git` holding `.git/config`) don't create duplicate container-dir quarantine entries
    // or mask their children's exact semantic classifications.
    let mut staged_dirs_with_children: BTreeSet<String> = BTreeSet::new();
    for path in staged_walk.manifest.entries.keys() {
        let mut cur = path.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !staged_dirs_with_children.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }

    let mut quarantined_paths: BTreeSet<String> = BTreeSet::new();
    let mut pending_safe_ops: Vec<PendingSafeOp> = Vec::new();

    for rel_path in all_paths {
        if rejected_paths.contains(&rel_path) {
            continue;
        }

        let base = baseline.entries.get(&rel_path);
        let staged = staged_walk.manifest.entries.get(&rel_path);

        // MED-M2-02: Never delete pre-existing symlinks on host that staging intentionally omitted
        // (e.g. absolute symlinks, external symlinks, or symlinks targeting `.env`/`.git`/secrets).
        if let Some(b) = base
            && staged.is_none()
            && b.kind == EntryKind::Symlink
        {
            let omitted_symlink = b.symlink_escapes
                || b.symlink_target.as_deref().is_some_and(|t| {
                    check_symlink_escapes_with_roots(
                        host_workspace,
                        None,
                        &rel_path,
                        Path::new(t),
                        Some(policy),
                    )
                });
            if omitted_symlink {
                preserved_host_paths.insert(rel_path);
                continue;
            }
        }

        let Some(mutation_kind) = determine_mutation_kind(&rel_path, base, staged, policy) else {
            continue;
        };

        // Skip newly created non-TypeSwapped container directories that have children in staged
        // UNLESS the directory itself triggers inviolable self-protection or protected host secrets
        // (e.g. `.env/benign.txt` must quarantine `.env` too — `HIGH-M2-08`).
        if mutation_kind == MutationKind::Created
            && staged.is_some_and(|s| s.kind == EntryKind::Dir)
            && staged_dirs_with_children.contains(&rel_path)
            && !is_cagebox_self_protected_path(&rel_path)
            && !is_protected_host_secret(&rel_path, policy)
        {
            continue;
        }

        // Read before_bytes (from baseline cache or anchored host read) for semantic parsers.
        let before_bytes_owned = load_before_bytes(
            &rel_path,
            base,
            host_workspace,
            policy.snapshot.max_file_size_bytes,
        );

        // Read after_bytes from staged using anchored dirfd and re-verify against walked hash/inode
        // to eliminate double-read TOCTOU (`MED-M2-03`).
        let staged_file_read = if let Some(s) = staged
            && s.kind == EntryKind::File
        {
            match safe_read_regular_in_root(
                staged_dir,
                &rel_path,
                policy.snapshot.max_file_size_bytes,
            ) {
                Ok(read) => {
                    let inode_changed =
                        (s.dev != 0 || s.ino != 0) && (read.dev != s.dev || read.ino != s.ino);
                    if s.hash.as_deref() != Some(read.blake3_hash.as_str()) || inode_changed {
                        report.rejected.push(RejectedFile {
                            rel_path: rel_path.clone(),
                            reason: "staged file mutated concurrently during handoff sync (TOCTOU guard)".into(),
                        });
                        continue;
                    }
                    Some(read)
                }
                Err(err) => {
                    report.rejected.push(RejectedFile {
                        rel_path: rel_path.clone(),
                        reason: err.to_string(),
                    });
                    continue;
                }
            }
        } else {
            None
        };

        let effective_mode = staged_file_read
            .as_ref()
            .map(|r| r.mode)
            .or_else(|| staged.map(|s| strip_special_mode_bits(s.mode)))
            .or_else(|| base.map(|b| strip_special_mode_bits(b.mode)))
            .unwrap_or(0o644);
        let effective_nlink = staged_file_read
            .as_ref()
            .map(|r| r.nlink)
            .or_else(|| staged.map(|s| s.nlink))
            .unwrap_or(1);
        let effective_hardlink = staged.is_some_and(|s| s.is_cross_boundary_hardlink)
            || (staged.is_some_and(|s| s.kind == EntryKind::File) && effective_nlink > 1);

        let after_bytes_owned = staged_file_read.map(|r| r.bytes);

        let symlink_target_path = staged
            .and_then(|s| s.symlink_target.as_deref())
            .map(Path::new);
        let effective_symlink_escapes = if let Some(s) = staged
            && s.kind == EntryKind::Symlink
        {
            s.symlink_escapes
                || symlink_target_path.is_some_and(|t| {
                    check_symlink_escapes_with_roots(
                        staged_dir,
                        Some(host_workspace),
                        &rel_path,
                        t,
                        Some(policy),
                    )
                })
        } else {
            false
        };

        let mut ctx = MutationContext::new(&rel_path, mutation_kind)
            .with_modes(base.map(|b| b.mode), staged.map(|_| effective_mode))
            .with_is_dir(staged.is_some_and(|s| s.kind == EntryKind::Dir));

        if let Some(ref b) = before_bytes_owned {
            ctx = ctx.with_before_bytes(b);
        }
        if let Some(ref a) = after_bytes_owned {
            ctx = ctx.with_after_bytes(a);
        }
        if let Some(s) = staged {
            if s.kind == EntryKind::Symlink
                && let Some(t) = symlink_target_path
            {
                ctx = ctx.with_symlink(t, effective_symlink_escapes);
            }
            if s.kind == EntryKind::File {
                ctx = ctx.with_hardlink(effective_nlink, effective_hardlink);
            }
        }

        match classify_mutation(&ctx, policy) {
            Classification::IgnoreEphemeral => {
                report.ignored_ephemeral.push(rel_path);
            }
            Classification::IgnoreGitDir => {
                report.ignored_git.push(rel_path);
            }
            Classification::Quarantine {
                vector_kind,
                severity,
                reason,
            } => {
                let item = hold_entry(
                    quarantine_store,
                    &rel_path,
                    mutation_kind,
                    staged,
                    base,
                    effective_mode,
                    vector_kind,
                    severity,
                    reason,
                    after_bytes_owned.unwrap_or_default(),
                )?;
                quarantined_paths.insert(rel_path);
                report.quarantined.push(item);
            }
            Classification::Safe => {
                // CRIT-M2-01 / HIGH-M2-04: NEVER recursively delete host directories or blindly
                // replace pre-existing host symlinks automatically! Any `Dir -> File/Symlink` or
                // `Symlink -> Dir/File` TypeSwap MUST be quarantined (even when `handoff.enabled == false`).
                if mutation_kind == MutationKind::TypeSwapped
                    && base.is_some_and(|b| matches!(b.kind, EntryKind::Dir | EntryKind::Symlink))
                {
                    let base_kind = base.map(|b| b.kind.as_str()).unwrap_or("unknown");
                    let target_kind = staged.map(|s| s.kind.as_str()).unwrap_or("unknown");
                    let item = hold_entry(
                        quarantine_store,
                        &rel_path,
                        mutation_kind,
                        staged,
                        base,
                        effective_mode,
                        VectorKind::HostDriftConflict,
                        Severity::High,
                        format!(
                            "{base_kind}-to-{target_kind} type swap at '{}' requires explicit review (automatic recursive directory deletion and symlink replacement are forbidden)",
                            rel_path
                        ),
                        after_bytes_owned.unwrap_or_default(),
                    )?;
                    quarantined_paths.insert(rel_path);
                    report.quarantined.push(item);
                    continue;
                }

                // Never apply a child under an already-quarantined ancestor (e.g. type-swapped dir).
                if has_ancestor_in(&rel_path, &quarantined_paths) {
                    let item = hold_entry(
                        quarantine_store,
                        &rel_path,
                        mutation_kind,
                        staged,
                        base,
                        effective_mode,
                        VectorKind::HostDriftConflict,
                        Severity::High,
                        format!(
                            "path '{}' resides under a quarantined ancestor path",
                            rel_path
                        ),
                        after_bytes_owned.unwrap_or_default(),
                    )?;
                    quarantined_paths.insert(rel_path);
                    report.quarantined.push(item);
                    continue;
                }

                // 3-Way Host Drift Check before scheduling safe apply!
                if let Some(drift_reason) = check_host_drift(
                    &rel_path,
                    mutation_kind,
                    base,
                    staged,
                    baseline,
                    host_workspace,
                    policy.snapshot.max_file_size_bytes,
                )? {
                    let item = hold_entry(
                        quarantine_store,
                        &rel_path,
                        mutation_kind,
                        staged,
                        base,
                        effective_mode,
                        VectorKind::HostDriftConflict,
                        Severity::High,
                        drift_reason,
                        after_bytes_owned.unwrap_or_default(),
                    )?;
                    quarantined_paths.insert(rel_path);
                    report.quarantined.push(item);
                } else {
                    pending_safe_ops.push(PendingSafeOp {
                        rel_path,
                        mutation_kind,
                        entry_kind: staged
                            .map(|s| s.kind)
                            .or_else(|| base.map(|b| b.kind))
                            .unwrap_or(EntryKind::File),
                        mode: effective_mode,
                        symlink_target: staged.and_then(|s| s.symlink_target.clone()),
                        bytes: after_bytes_owned.unwrap_or_default(),
                    });
                }
            }
        }
    }

    // CRIT-M2-01: Drop any safe directory deletion that still has quarantined, secret/ephemeral,
    // `.git`, rejected, or preserved host descendants so those directories stay untouched on host.
    let mut blocked_descendants: BTreeSet<String> = BTreeSet::new();
    blocked_descendants.extend(quarantined_paths.iter().cloned());
    blocked_descendants.extend(report.ignored_ephemeral.iter().cloned());
    blocked_descendants.extend(report.ignored_git.iter().cloned());
    blocked_descendants.extend(rejected_paths.iter().cloned());
    blocked_descendants.extend(preserved_host_paths.iter().cloned());

    let filtered_safe_ops: Vec<PendingSafeOp> = pending_safe_ops
        .into_iter()
        .filter(|op| {
            if op.mutation_kind == MutationKind::Deleted && op.entry_kind == EntryKind::Dir {
                !has_descendant_in(&op.rel_path, &blocked_descendants)
            } else {
                true
            }
        })
        .collect();

    // Apply safe operations in deterministic, parent-safe order without ever calling remove_dir_all.
    apply_safe_operations(filtered_safe_ops, host_workspace, &mut report)?;

    Ok(report)
}

/// Post-session Trust-Handoff Quarantine Gate for `--mode live` (`CRIT-M3-02`, `EXP-060`).
///
/// Unlike [`evaluate_and_sync`] (which diffs a separate `staged_dir` before touching the host),
/// in `--mode live` the agent mutated `host_root` directly. This function:
///
/// 1. Safely walks current `host_root` (`lstat`, bounded depth/count, rejects FIFOs/devices/sparse
///    files, strips SUID/SGID) WITHOUT skipping `.git/**` (because live-mode mutations can alter
///    host `.git/hooks/*` and `.git/config` directly).
/// 2. Diffs current `host_root` against `host_baseline` across `Created`, `Modified`, `Deleted`,
///    `TypeSwapped`, permission changes, and newly introduced hardlinks/symlinks.
/// 3. Classifies every mutation with the same inviolable self-protection (`**/cagebox.toml`),
///    protected host secrets (`.env*`, `*.pem`, etc. — including live deletions!), `.git/**`
///    (ALWAYS `GitVector`/`CRITICAL` when `quarantine_git_vectors` is enabled OR
///    `sync_git_dir == false`), IDE/agent configs, semantic `package.json`/`Cargo.toml` diffs,
///    build/CI/shell files, executables, and escaping symlinks rules.
/// 4. Freezes EVERY quarantined mutation in `store` (`QuarantineStore::hold`) with
///    `host_baseline_hash` set to the pre-session baseline hash so that after `cagebox-cli`
///    reverts the host file to baseline (or removes newly created files), explicit operator
///    `cagebox handoff approve <id>` passes zero-TOCTOU drift verification cleanly.
/// 5. Records quarantined paths in `paths_to_revert_to_baseline` (if present in `host_baseline`,
///    ordered shallowest-first) or `paths_to_remove_newly_created` (if newly created, ordered
///    deepest-first), while leaving benign edits in `safe_changed_paths` untouched on host.
pub fn evaluate_live_and_quarantine(
    host_root: &Path,
    host_baseline: &WorkspaceManifest,
    policy: &Policy,
    session_id: &str,
    store: &QuarantineStore,
) -> Result<LiveQuarantineReport, HandoffError> {
    let walk_opts = WalkOptions {
        max_file_size_bytes: policy.snapshot.max_file_size_bytes,
        max_files: policy.snapshot.max_files,
        fail_on_rejected: false,
        // CRITICAL (`CRIT-M3-02`): Never skip `.git` in live mode — host `.git/**` can be mutated directly!
        skip_git_dir: false,
        skip_ephemeral_globs: policy.handoff.ignore_ephemeral_dirs.clone(),
        cache_manifest_bytes: false,
    };

    let current_walk = walk_workspace(host_root, &walk_opts)?;

    let mut report = LiveQuarantineReport {
        rejected_files: current_walk
            .rejected
            .into_iter()
            .map(|r| RejectedFile {
                rel_path: r.rel_path,
                reason: r.reason,
            })
            .collect(),
        ..LiveQuarantineReport::default()
    };

    // Track paths rejected by walker or skipped under ephemeral globs so we never misinterpret
    // them as deleted when `host_baseline` was captured without ephemeral pruning.
    let rejected_paths: BTreeSet<String> = report
        .rejected_files
        .iter()
        .map(|r| r.rel_path.clone())
        .collect();
    let skipped_ephemeral_paths: BTreeSet<String> =
        current_walk.skipped_ephemeral.into_iter().collect();

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(host_baseline.entries.keys().cloned());
    all_paths.extend(current_walk.manifest.entries.keys().cloned());

    // Precompute container dirs with children in `current_walk` so newly created non-TypeSwapped
    // container dirs (e.g. `.vscode` holding `.vscode/tasks.json`, or `.git/hooks` holding
    // `.git/hooks/pre-commit`) don't mask their children's exact semantic classifications.
    let mut current_dirs_with_children: BTreeSet<String> = BTreeSet::new();
    for path in current_walk.manifest.entries.keys() {
        let mut cur = path.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if !current_dirs_with_children.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }

    let mut quarantined_paths: BTreeSet<String> = BTreeSet::new();

    for rel_path in all_paths {
        if rejected_paths.contains(&rel_path) {
            continue;
        }

        let base = host_baseline.entries.get(&rel_path);
        let current = current_walk.manifest.entries.get(&rel_path);

        // If `current` was intentionally skipped by `skip_ephemeral_globs`, do not report a
        // baseline entry inside that ephemeral tree as deleted.
        if current.is_none()
            && (skipped_ephemeral_paths.contains(&rel_path)
                || has_ancestor_in(&rel_path, &skipped_ephemeral_paths))
        {
            continue;
        }

        let Some(mutation_kind) = determine_live_mutation_kind(base, current) else {
            continue;
        };

        if mutation_kind == MutationKind::Created
            && current.is_some_and(|c| c.kind == EntryKind::Dir)
            && current_dirs_with_children.contains(&rel_path)
            && !is_cagebox_self_protected_path(&rel_path)
            && !is_protected_host_secret(&rel_path, policy)
        {
            continue;
        }

        // CRITICAL: In live mode, `host_root` ALREADY contains the mutated post-session bytes.
        // `before_bytes` MUST come ONLY from `host_baseline`'s cached pre-session bytes (NEVER
        // read from `host_root`, which would make `before == after` and hide manifest diffs!).
        let before_bytes_ref = base.and_then(|b| {
            if b.kind == EntryKind::File {
                b.cached_bytes.as_deref()
            } else {
                None
            }
        });

        let current_file_read = if let Some(c) = current
            && c.kind == EntryKind::File
        {
            match safe_read_regular_in_root(
                host_root,
                &rel_path,
                policy.snapshot.max_file_size_bytes,
            ) {
                Ok(read) => {
                    let inode_changed =
                        (c.dev != 0 || c.ino != 0) && (read.dev != c.dev || read.ino != c.ino);
                    if c.hash.as_deref() != Some(read.blake3_hash.as_str()) || inode_changed {
                        report.rejected_files.push(RejectedFile {
                            rel_path: rel_path.clone(),
                            reason: "host file mutated concurrently during live quarantine scan (TOCTOU guard)".into(),
                        });
                        continue;
                    }
                    Some(read)
                }
                Err(err) => {
                    report.rejected_files.push(RejectedFile {
                        rel_path: rel_path.clone(),
                        reason: err.to_string(),
                    });
                    continue;
                }
            }
        } else {
            None
        };

        let effective_mode = current_file_read
            .as_ref()
            .map(|r| r.mode)
            .or_else(|| current.map(|c| strip_special_mode_bits(c.mode)))
            .or_else(|| base.map(|b| strip_special_mode_bits(b.mode)))
            .unwrap_or(0o644);
        let effective_nlink = current_file_read
            .as_ref()
            .map(|r| r.nlink)
            .or_else(|| current.map(|c| c.nlink))
            .unwrap_or(1);
        let effective_hardlink = current.is_some_and(|c| c.is_cross_boundary_hardlink)
            || (current.is_some_and(|c| c.kind == EntryKind::File) && effective_nlink > 1);

        let after_bytes_owned = current_file_read.map(|r| r.bytes);

        let symlink_target_path = current
            .and_then(|c| c.symlink_target.as_deref())
            .map(Path::new);
        let effective_symlink_escapes = if let Some(c) = current
            && c.kind == EntryKind::Symlink
        {
            c.symlink_escapes
                || symlink_target_path.is_some_and(|t| {
                    check_symlink_escapes_with_roots(host_root, None, &rel_path, t, Some(policy))
                })
        } else {
            false
        };

        let mut ctx = MutationContext::new(&rel_path, mutation_kind)
            .with_modes(base.map(|b| b.mode), current.map(|_| effective_mode))
            .with_is_dir(current.is_some_and(|c| c.kind == EntryKind::Dir));

        if let Some(b) = before_bytes_ref {
            ctx = ctx.with_before_bytes(b);
        }
        if let Some(ref a) = after_bytes_owned {
            ctx = ctx.with_after_bytes(a);
        }
        if let Some(c) = current {
            if c.kind == EntryKind::Symlink
                && let Some(t) = symlink_target_path
            {
                ctx = ctx.with_symlink(t, effective_symlink_escapes);
            }
            if c.kind == EntryKind::File {
                ctx = ctx.with_hardlink(effective_nlink, effective_hardlink);
            }
        }

        match classify_live_mutation(&ctx, policy) {
            Classification::IgnoreEphemeral | Classification::IgnoreGitDir => {}
            Classification::Quarantine {
                vector_kind,
                severity,
                reason,
            } => {
                let item = hold_entry_for_session(
                    store,
                    session_id,
                    &rel_path,
                    mutation_kind,
                    current,
                    base,
                    effective_mode,
                    vector_kind,
                    severity,
                    reason,
                    after_bytes_owned.unwrap_or_default(),
                )?;
                if base.is_some() {
                    report.paths_to_revert_to_baseline.push(rel_path.clone());
                } else {
                    report.paths_to_remove_newly_created.push(rel_path.clone());
                }
                quarantined_paths.insert(rel_path);
                report.quarantined.push(item);
            }
            Classification::Safe => {
                if mutation_kind == MutationKind::TypeSwapped
                    && base.is_some_and(|b| matches!(b.kind, EntryKind::Dir | EntryKind::Symlink))
                {
                    let base_kind = base.map(|b| b.kind.as_str()).unwrap_or("unknown");
                    let target_kind = current.map(|c| c.kind.as_str()).unwrap_or("unknown");
                    let item = hold_entry_for_session(
                        store,
                        session_id,
                        &rel_path,
                        mutation_kind,
                        current,
                        base,
                        effective_mode,
                        VectorKind::HostDriftConflict,
                        Severity::High,
                        format!(
                            "{base_kind}-to-{target_kind} type swap at '{}' requires explicit review in live mode",
                            rel_path
                        ),
                        after_bytes_owned.unwrap_or_default(),
                    )?;
                    report.paths_to_revert_to_baseline.push(rel_path.clone());
                    quarantined_paths.insert(rel_path);
                    report.quarantined.push(item);
                    continue;
                }

                if has_ancestor_in(&rel_path, &quarantined_paths) {
                    let item = hold_entry_for_session(
                        store,
                        session_id,
                        &rel_path,
                        mutation_kind,
                        current,
                        base,
                        effective_mode,
                        VectorKind::HostDriftConflict,
                        Severity::High,
                        format!(
                            "path '{}' resides under a quarantined ancestor path",
                            rel_path
                        ),
                        after_bytes_owned.unwrap_or_default(),
                    )?;
                    if base.is_some() {
                        report.paths_to_revert_to_baseline.push(rel_path.clone());
                    } else {
                        report.paths_to_remove_newly_created.push(rel_path.clone());
                    }
                    quarantined_paths.insert(rel_path);
                    report.quarantined.push(item);
                    continue;
                }

                report.safe_changed_paths.push(rel_path);
            }
        }
    }

    // Shallowest-first so replaced parent dirs are restored before their children.
    report.paths_to_revert_to_baseline.sort_by(|a, b| {
        a.matches('/')
            .count()
            .cmp(&b.matches('/').count())
            .then_with(|| a.cmp(b))
    });
    // Deepest-first so newly created children are removed before any newly created parent dirs.
    report.paths_to_remove_newly_created.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| a.cmp(b))
    });

    Ok(report)
}

fn determine_live_mutation_kind(
    base: Option<&WalkEntry>,
    current: Option<&WalkEntry>,
) -> Option<MutationKind> {
    match (base, current) {
        (None, None) => None,
        (None, Some(_)) => Some(MutationKind::Created),
        (Some(_), None) => Some(MutationKind::Deleted),
        (Some(b), Some(c)) => {
            if b.kind != c.kind {
                return Some(MutationKind::TypeSwapped);
            }
            match c.kind {
                EntryKind::Dir => {
                    if b.mode != c.mode || (c.had_special_bits && !b.had_special_bits) {
                        Some(MutationKind::Modified)
                    } else {
                        None
                    }
                }
                EntryKind::Symlink => {
                    if b.symlink_target != c.symlink_target {
                        Some(MutationKind::Modified)
                    } else {
                        None
                    }
                }
                EntryKind::File => {
                    let hardlink_introduced = (c.is_cross_boundary_hardlink || c.nlink > 1)
                        && (b.nlink != c.nlink || b.ino != c.ino || b.dev != c.dev);
                    if b.hash != c.hash
                        || b.mode != c.mode
                        || (c.had_special_bits && !b.had_special_bits)
                        || hardlink_introduced
                    {
                        Some(MutationKind::Modified)
                    } else {
                        None
                    }
                }
            }
        }
    }
}

fn classify_live_mutation(ctx: &MutationContext<'_>, policy: &Policy) -> Classification {
    let norm_path = crate::classifier::normalize_path_for_matching(ctx.rel_path);
    let segments: Vec<&str> = norm_path.split('/').collect();
    let file_name = segments.last().copied().unwrap_or("");

    // In live mode, protected host secrets are NOT omitted from the workspace, so deleting one
    // directly destroys the host secret and MUST be quarantined!
    if !norm_path.is_empty()
        && !segments
            .iter()
            .any(|&s| s == "cagebox.toml" || s == ".cagebox.toml")
        && is_protected_host_secret(&norm_path, policy)
        && ctx.mutation_kind == MutationKind::Deleted
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::HostSecretProtected,
            severity: Severity::Critical,
            reason: format!(
                "[HOST SECRET PROTECTED — WILL NOT OVERWRITE] '{}' ({}) deleted protected host secret in live mode",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    let verdict = classify_mutation(ctx, policy);

    // In live mode, `.git/**` mutations occur directly on host (no discarded staging tree), so ANY
    // `.git/**` mutation MUST be quarantined as `GitVector` / `CRITICAL` when
    // `quarantine_git_vectors` is enabled OR `sync_git_dir == false`.
    if segments.contains(&".git")
        && (!policy.handoff.sync_git_dir || policy.handoff.quarantine_git_vectors)
    {
        match verdict {
            Classification::IgnoreGitDir | Classification::Safe => {
                let reason = crate::classifier::build_git_dir_quarantine_reason(ctx, file_name);
                return Classification::Quarantine {
                    vector_kind: VectorKind::GitVector,
                    severity: Severity::Critical,
                    reason,
                };
            }
            other => return other,
        }
    }

    verdict
}

struct PendingSafeOp {
    rel_path: String,
    mutation_kind: MutationKind,
    entry_kind: EntryKind,
    mode: u32,
    symlink_target: Option<String>,
    bytes: Vec<u8>,
}

fn determine_mutation_kind(
    rel_path: &str,
    base: Option<&WalkEntry>,
    staged: Option<&WalkEntry>,
    policy: &Policy,
) -> Option<MutationKind> {
    match (base, staged) {
        (None, None) => None,
        (None, Some(_)) => Some(MutationKind::Created),
        (Some(_), None) => Some(MutationKind::Deleted),
        (Some(b), Some(s)) => {
            if b.kind != s.kind {
                return Some(MutationKind::TypeSwapped);
            }
            // Protected host secrets are omitted from staging; ANY staged copy is treated as a mutation.
            if is_protected_host_secret(rel_path, policy) {
                return Some(MutationKind::Modified);
            }
            match s.kind {
                EntryKind::Dir => None,
                EntryKind::Symlink => {
                    if b.symlink_target != s.symlink_target {
                        Some(MutationKind::Modified)
                    } else {
                        None
                    }
                }
                EntryKind::File => {
                    if b.hash != s.hash
                        || b.mode != s.mode
                        || s.is_cross_boundary_hardlink
                        || s.nlink > 1
                    {
                        Some(MutationKind::Modified)
                    } else {
                        None
                    }
                }
            }
        }
    }
}

fn load_before_bytes(
    rel_path: &str,
    base: Option<&WalkEntry>,
    host_workspace: &Path,
    max_file_size_bytes: u64,
) -> Option<Vec<u8>> {
    let base_entry = base?;
    if base_entry.kind != EntryKind::File {
        return None;
    }
    if let Some(ref cached) = base_entry.cached_bytes {
        return Some(cached.clone());
    }
    // Fallback: only read from host for files that need semantic diff (`package.json`, `Cargo.toml`).
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if !matches!(fname, "package.json" | "cargo.toml") {
        return None;
    }
    safe_read_regular_in_root(host_workspace, rel_path, max_file_size_bytes)
        .ok()
        .map(|r| r.bytes)
}

#[allow(clippy::too_many_arguments)]
fn hold_entry(
    store: &QuarantineStore,
    rel_path: &str,
    mutation_kind: MutationKind,
    staged: Option<&WalkEntry>,
    base: Option<&WalkEntry>,
    effective_mode: u32,
    vector_kind: VectorKind,
    severity: Severity,
    reason: String,
    blob_bytes: Vec<u8>,
) -> Result<QuarantineItem, HandoffError> {
    hold_entry_for_session(
        store,
        store.session_id(),
        rel_path,
        mutation_kind,
        staged,
        base,
        effective_mode,
        vector_kind,
        severity,
        reason,
        blob_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn hold_entry_for_session(
    store: &QuarantineStore,
    session_id: &str,
    rel_path: &str,
    mutation_kind: MutationKind,
    staged: Option<&WalkEntry>,
    base: Option<&WalkEntry>,
    effective_mode: u32,
    vector_kind: VectorKind,
    severity: Severity,
    reason: String,
    blob_bytes: Vec<u8>,
) -> Result<QuarantineItem, HandoffError> {
    let entry_kind = staged
        .map(|s| s.kind)
        .or_else(|| base.map(|b| b.kind))
        .unwrap_or(EntryKind::File);
    let mode = strip_special_mode_bits(effective_mode);
    let symlink_target = staged.and_then(|s| s.symlink_target.clone());
    let host_baseline_hash = base.and_then(|b| b.hash.clone());

    store.hold_for_session(
        QuarantineHoldRequest {
            rel_path: rel_path.to_string(),
            mutation_kind,
            entry_kind,
            vector_kind,
            severity,
            reason,
            host_baseline_hash,
            mode,
            symlink_target,
            blob_bytes,
        },
        session_id,
    )
}

fn is_cagebox_self_protected_path(rel_path: &str) -> bool {
    let norm = crate::classifier::normalize_path_for_matching(rel_path);
    norm.split('/')
        .any(|s| s == "cagebox.toml" || s == ".cagebox.toml")
}

fn has_ancestor_in(rel_path: &str, set: &BTreeSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if set.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn has_descendant_in(dir_rel_path: &str, set: &BTreeSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    let prefix = format!("{dir_rel_path}/");
    set.range(prefix.clone()..)
        .next()
        .is_some_and(|candidate| candidate.starts_with(&prefix))
}

#[derive(Debug)]
enum HostEntrySnapshot {
    Missing,
    RegularFile(SafeFileRead),
    Symlink { target: String },
    Dir { child_names: Vec<String> },
    Special,
    OversizedOrUnreadable(String),
}

/// Inspects `host_workspace / rel_path` without ever traversing a symlink parent directory
/// (eliminating the host file-existence oracle in `MED-M2-03`).
fn inspect_host_entry_anchored(
    host_workspace: &Path,
    rel_path: &str,
    max_file_size_bytes: u64,
    read_dir_children: bool,
) -> Result<HostEntrySnapshot, HandoffError> {
    #[cfg(unix)]
    {
        let (parent_fd, leaf) = match unix_dirfd::open_parent_dirfd(host_workspace, rel_path, false)
        {
            Ok(pair) => pair,
            Err(HandoffError::Io(e))
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::NotADirectory =>
            {
                return Ok(HostEntrySnapshot::Missing);
            }
            Err(err) => return Err(err),
        };

        let display_path = host_workspace.join(rel_path);
        let Some(st) = unix_dirfd::fstatat_leaf(&parent_fd, &leaf)? else {
            return Ok(HostEntrySnapshot::Missing);
        };
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            let target = unix_dirfd::readlink_at_dirfd(&parent_fd, &leaf)?;
            return Ok(HostEntrySnapshot::Symlink { target });
        }
        if ftype == libc::S_IFDIR {
            let child_names = if read_dir_children {
                let child_fd = unix_dirfd::open_child_dirfd(&parent_fd, &display_path, &leaf)?;
                unix_dirfd::read_dir_names_at_dirfd(&child_fd)?
            } else {
                Vec::new()
            };
            return Ok(HostEntrySnapshot::Dir { child_names });
        }
        if ftype == libc::S_IFREG {
            return match unix_dirfd::safe_read_regular_at_dirfd(
                &parent_fd,
                &display_path,
                &leaf,
                max_file_size_bytes,
            ) {
                Ok(read) => Ok(HostEntrySnapshot::RegularFile(read)),
                Err(
                    err @ (HandoffError::FileSizeLimitExceeded { .. }
                    | HandoffError::SpecialFileRejected { .. }),
                ) => Ok(HostEntrySnapshot::OversizedOrUnreadable(err.to_string())),
                Err(err) => Err(err),
            };
        }
        Ok(HostEntrySnapshot::Special)
    }

    #[cfg(not(unix))]
    {
        // Verify parent components contain ZERO symlinks before touching the leaf!
        verify_no_symlinks_in_destination(host_workspace, rel_path, true)?;
        let host_path = host_workspace.join(rel_path);
        let meta = match fs::symlink_metadata(&host_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(HostEntrySnapshot::Missing);
            }
            Err(e) => return Err(HandoffError::Io(e)),
        };
        let ft = meta.file_type();
        if is_symlink_or_reparse(&meta) {
            let target = fs::read_link(&host_path)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<reparse-point>".to_string());
            return Ok(HostEntrySnapshot::Symlink { target });
        }
        if ft.is_dir() {
            let mut child_names = Vec::new();
            if read_dir_children {
                for entry_res in fs::read_dir(&host_path)? {
                    let entry = entry_res?;
                    child_names.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
            return Ok(HostEntrySnapshot::Dir { child_names });
        }
        if ft.is_file() {
            return match safe_read_regular_file(&host_path, max_file_size_bytes) {
                Ok(read) => Ok(HostEntrySnapshot::RegularFile(read)),
                Err(
                    err @ (HandoffError::FileSizeLimitExceeded { .. }
                    | HandoffError::SpecialFileRejected { .. }),
                ) => Ok(HostEntrySnapshot::OversizedOrUnreadable(err.to_string())),
                Err(err) => Err(err),
            };
        }
        Ok(HostEntrySnapshot::Special)
    }
}

/// Performs 3-way comparison of current `host_workspace / rel_path` against `baseline`.
/// Returns `Ok(Some(conflict_reason))` if the host drifted concurrently during the session.
#[allow(clippy::too_many_arguments)]
fn check_host_drift(
    rel_path: &str,
    mutation_kind: MutationKind,
    base: Option<&WalkEntry>,
    staged: Option<&WalkEntry>,
    baseline: &WorkspaceManifest,
    host_workspace: &Path,
    max_file_size_bytes: u64,
) -> Result<Option<String>, HandoffError> {
    let inspect_dir_children = matches!(
        mutation_kind,
        MutationKind::Deleted | MutationKind::TypeSwapped
    ) && base.is_some_and(|b| b.kind == EntryKind::Dir);

    let snapshot = match inspect_host_entry_anchored(
        host_workspace,
        rel_path,
        max_file_size_bytes,
        inspect_dir_children,
    ) {
        Ok(snap) => snap,
        Err(HandoffError::SymlinkDestinationBlocked { path }) => {
            return Ok(Some(format!(
                "host drift conflict: symlink blocks parent component '{}' along '{}'",
                path.display(),
                rel_path
            )));
        }
        Err(err) => return Err(err),
    };

    match mutation_kind {
        MutationKind::Created => match snapshot {
            HostEntrySnapshot::Missing => Ok(None),
            HostEntrySnapshot::Dir { .. } if staged.is_some_and(|s| s.kind == EntryKind::Dir) => {
                Ok(None)
            }
            HostEntrySnapshot::Symlink { .. } => Ok(Some(format!(
                "host drift conflict: symlink exists at '{}' on host while agent created it in staging",
                rel_path
            ))),
            _ => Ok(Some(format!(
                "host drift conflict: '{}' was concurrently created on host during the session",
                rel_path
            ))),
        },
        MutationKind::Modified | MutationKind::Deleted | MutationKind::TypeSwapped => {
            let Some(base_entry) = base else {
                return Ok(None);
            };

            match snapshot {
                HostEntrySnapshot::Missing => {
                    if mutation_kind == MutationKind::Deleted {
                        Ok(None)
                    } else {
                        Ok(Some(format!(
                            "host drift conflict: '{}' was deleted on host while agent {} it in staging",
                            rel_path, mutation_kind
                        )))
                    }
                }
                HostEntrySnapshot::OversizedOrUnreadable(msg) => Ok(Some(format!(
                    "host drift conflict: host file '{}' changed and cannot be verified safely ({msg})",
                    rel_path
                ))),
                HostEntrySnapshot::Special => Ok(Some(format!(
                    "host drift conflict: '{}' changed to a special file on host",
                    rel_path
                ))),
                HostEntrySnapshot::Dir { child_names } => {
                    if base_entry.kind != EntryKind::Dir {
                        return Ok(Some(format!(
                            "host drift conflict: '{}' changed type on host ({} -> dir) during session",
                            rel_path,
                            base_entry.kind.as_str()
                        )));
                    }
                    // CRIT-M2-01: 3-way directory check — detect untracked host-added children!
                    for child in child_names {
                        let child_rel = format!("{rel_path}/{child}");
                        if !baseline.entries.contains_key(&child_rel) {
                            return Ok(Some(format!(
                                "host drift conflict: directory '{}' contains untracked host entry '{}'",
                                rel_path, child_rel
                            )));
                        }
                    }
                    Ok(None)
                }
                HostEntrySnapshot::Symlink { target } => {
                    if base_entry.kind != EntryKind::Symlink {
                        return Ok(Some(format!(
                            "host drift conflict: '{}' changed type on host ({} -> symlink) during session",
                            rel_path,
                            base_entry.kind.as_str()
                        )));
                    }
                    if base_entry.symlink_target.as_deref() != Some(target.as_str()) {
                        return Ok(Some(format!(
                            "host drift conflict: symlink '{}' target changed on host during session",
                            rel_path
                        )));
                    }
                    Ok(None)
                }
                HostEntrySnapshot::RegularFile(cur_read) => {
                    if base_entry.kind != EntryKind::File {
                        return Ok(Some(format!(
                            "host drift conflict: '{}' changed type on host ({} -> file) during session",
                            rel_path,
                            base_entry.kind.as_str()
                        )));
                    }
                    if base_entry.hash.as_deref() != Some(cur_read.blake3_hash.as_str()) {
                        return Ok(Some(format!(
                            "host drift conflict: '{}' was modified concurrently on host (baseline {:?}, current {})",
                            rel_path,
                            base_entry.hash.as_deref().map(|h| &h[..h.len().min(12)]),
                            &cur_read.blake3_hash[..cur_read.blake3_hash.len().min(12)]
                        )));
                    }
                    // LOW-M2-01: Detect concurrent permission-only drift on host!
                    if base_entry.mode != cur_read.mode {
                        return Ok(Some(format!(
                            "host drift conflict: permissions on '{}' changed concurrently on host ({:04o} -> {:04o})",
                            rel_path, base_entry.mode, cur_read.mode
                        )));
                    }
                    Ok(None)
                }
            }
        }
    }
}

/// Re-verifies `item.host_baseline_hash` (and concurrent host creation for `Created`) inside
/// `QuarantineStore::approve()` so approving a stale quarantine item can never silently overwrite
/// concurrent developer edits (`HIGH-M2-04`).
fn verify_host_baseline_for_approve(
    host_workspace: &Path,
    rel_path: &str,
    item: &QuarantineItem,
    allow_leaf_symlink: bool,
) -> Result<(), HandoffError> {
    let snapshot = inspect_host_entry_anchored(
        host_workspace,
        rel_path,
        APPROVE_DRIFT_READ_LIMIT_BYTES,
        false,
    )?;

    match item.mutation_kind {
        MutationKind::Created => match snapshot {
            HostEntrySnapshot::Missing => Ok(()),
            HostEntrySnapshot::Dir { .. } if item.entry_kind == EntryKind::Dir => Ok(()),
            HostEntrySnapshot::Symlink { .. } if !allow_leaf_symlink => {
                Err(HandoffError::SymlinkDestinationBlocked {
                    path: host_workspace.join(rel_path),
                })
            }
            _ => Err(HandoffError::HostDriftConflict {
                rel_path: rel_path.to_string(),
            }),
        },
        MutationKind::Modified | MutationKind::Deleted | MutationKind::TypeSwapped => {
            let Some(expected_hash) = item.host_baseline_hash.as_deref() else {
                return Ok(());
            };
            match snapshot {
                HostEntrySnapshot::Missing => {
                    if item.mutation_kind == MutationKind::Deleted {
                        Ok(())
                    } else {
                        Err(HandoffError::HostDriftConflict {
                            rel_path: rel_path.to_string(),
                        })
                    }
                }
                HostEntrySnapshot::RegularFile(cur_read) => {
                    if cur_read.blake3_hash != expected_hash {
                        return Err(HandoffError::HostDriftConflict {
                            rel_path: rel_path.to_string(),
                        });
                    }
                    Ok(())
                }
                HostEntrySnapshot::Symlink { target } => {
                    if !allow_leaf_symlink {
                        return Err(HandoffError::SymlinkDestinationBlocked {
                            path: host_workspace.join(rel_path),
                        });
                    }
                    let cur_hash = blake3::hash(target.as_bytes()).to_hex().to_string();
                    if cur_hash != expected_hash {
                        return Err(HandoffError::HostDriftConflict {
                            rel_path: rel_path.to_string(),
                        });
                    }
                    Ok(())
                }
                HostEntrySnapshot::Dir { .. }
                | HostEntrySnapshot::Special
                | HostEntrySnapshot::OversizedOrUnreadable(_) => {
                    Err(HandoffError::HostDriftConflict {
                        rel_path: rel_path.to_string(),
                    })
                }
            }
        }
    }
}

fn apply_safe_operations(
    ops: Vec<PendingSafeOp>,
    host_workspace: &Path,
    report: &mut SyncReport,
) -> Result<(), HandoffError> {
    let mut dir_creates = Vec::new();
    let mut updates = Vec::new();
    let mut file_deletes = Vec::new();
    let mut dir_deletes = Vec::new();

    for op in ops {
        match (op.mutation_kind, op.entry_kind) {
            (MutationKind::Created, EntryKind::Dir) => dir_creates.push(op),
            (MutationKind::Deleted, EntryKind::Dir) => dir_deletes.push(op),
            (MutationKind::Deleted, _) => file_deletes.push(op),
            _ => updates.push(op),
        }
    }

    dir_creates.sort_by_key(|o| o.rel_path.matches('/').count());
    updates.sort_by_key(|o| o.rel_path.matches('/').count());
    dir_deletes.sort_by(|a, b| {
        b.rel_path
            .matches('/')
            .count()
            .cmp(&a.rel_path.matches('/').count())
    });

    // 1. Delete obsolete files/symlinks first (before empty directory removals).
    for op in file_deletes {
        verify_no_symlinks_in_destination(host_workspace, &op.rel_path, true)?;
        apply_single_host_mutation(
            host_workspace,
            &op.rel_path,
            MutationKind::Deleted,
            op.entry_kind,
            op.mode,
            None,
            &[],
            true,
        )?;
        report.applied_safe.push(op.rel_path);
    }

    // 2. Delete obsolete strictly-empty directories (deepest first; NEVER recursive!).
    for op in dir_deletes {
        verify_no_symlinks_in_destination(host_workspace, &op.rel_path, true)?;
        if try_remove_empty_host_dir(host_workspace, &op.rel_path)? {
            report.applied_safe.push(op.rel_path);
        }
    }

    // 3. Create new directories (shallowest first).
    for op in dir_creates {
        verify_no_symlinks_in_destination(host_workspace, &op.rel_path, false)?;
        if create_host_dir_if_missing(host_workspace, &op.rel_path, op.mode)? {
            report.applied_safe.push(op.rel_path);
        }
    }

    // 4. Apply creates/modifies/safe-type-swaps (shallowest first so File -> Dir precedes children).
    for op in updates {
        let allow_leaf_symlink =
            op.entry_kind == EntryKind::Symlink && op.mutation_kind == MutationKind::Modified;
        verify_no_symlinks_in_destination(host_workspace, &op.rel_path, allow_leaf_symlink)?;
        apply_single_host_mutation(
            host_workspace,
            &op.rel_path,
            op.mutation_kind,
            op.entry_kind,
            op.mode,
            op.symlink_target.as_deref(),
            &op.bytes,
            allow_leaf_symlink,
        )?;
        report.applied_safe.push(op.rel_path);
    }

    Ok(())
}

/// Applies a single host mutation atomically without parent-dir symlink TOCTOU and NEVER calling
/// `fs::remove_dir_all`.
#[allow(clippy::too_many_arguments)]
fn apply_single_host_mutation(
    host_workspace: &Path,
    rel_path: &str,
    mutation_kind: MutationKind,
    entry_kind: EntryKind,
    mode: u32,
    symlink_target: Option<&str>,
    bytes: &[u8],
    allow_leaf_symlink: bool,
) -> Result<(), HandoffError> {
    let safe_mode = strip_special_mode_bits(mode);

    #[cfg(unix)]
    {
        let display_dest = host_workspace.join(rel_path);
        match mutation_kind {
            MutationKind::Deleted => {
                let (parent_fd, leaf) =
                    match unix_dirfd::open_parent_dirfd(host_workspace, rel_path, false) {
                        Ok(pair) => pair,
                        Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    };
                unix_dirfd::unlink_non_recursive_at_dirfd(&parent_fd, &display_dest, &leaf)?;
                Ok(())
            }
            MutationKind::Created | MutationKind::Modified | MutationKind::TypeSwapped => {
                let (parent_fd, leaf) =
                    unix_dirfd::open_parent_dirfd(host_workspace, rel_path, true)?;
                match entry_kind {
                    EntryKind::File => {
                        if mutation_kind == MutationKind::TypeSwapped
                            && let Some(st) = unix_dirfd::fstatat_leaf(&parent_fd, &leaf)?
                        {
                            let ftype = st.st_mode & libc::S_IFMT;
                            if ftype == libc::S_IFLNK {
                                return Err(HandoffError::SymlinkDestinationBlocked {
                                    path: display_dest,
                                });
                            }
                            if ftype == libc::S_IFDIR {
                                // Strictly non-recursive: refuses to remove non-empty dir!
                                unix_dirfd::unlink_dir_only_at_dirfd(
                                    &parent_fd,
                                    &display_dest,
                                    &leaf,
                                )?;
                            }
                        }
                        unix_dirfd::atomic_write_at_dirfd(
                            &parent_fd,
                            &display_dest,
                            &leaf,
                            bytes,
                            safe_mode,
                            false,
                        )
                    }
                    EntryKind::Dir => {
                        if mutation_kind == MutationKind::TypeSwapped
                            && let Some(st) = unix_dirfd::fstatat_leaf(&parent_fd, &leaf)?
                        {
                            let ftype = st.st_mode & libc::S_IFMT;
                            if ftype == libc::S_IFLNK {
                                return Err(HandoffError::SymlinkDestinationBlocked {
                                    path: display_dest,
                                });
                            }
                            if ftype == libc::S_IFREG {
                                unix_dirfd::unlink_file_only_at_dirfd(
                                    &parent_fd,
                                    &display_dest,
                                    &leaf,
                                )?;
                            }
                        }
                        unix_dirfd::create_or_chmod_dir_at_dirfd(
                            &parent_fd,
                            &display_dest,
                            &leaf,
                            safe_mode,
                        )?;
                        Ok(())
                    }
                    EntryKind::Symlink => {
                        let target =
                            symlink_target.ok_or_else(|| HandoffError::InvalidRelativePath {
                                path: rel_path.to_string(),
                                reason: "symlink mutation missing target".into(),
                            })?;
                        if let Some(st) = unix_dirfd::fstatat_leaf(&parent_fd, &leaf)? {
                            let ftype = st.st_mode & libc::S_IFMT;
                            if ftype == libc::S_IFDIR {
                                // Strictly non-recursive: refuses to remove non-empty dir!
                                unix_dirfd::unlink_dir_only_at_dirfd(
                                    &parent_fd,
                                    &display_dest,
                                    &leaf,
                                )?;
                            } else if ftype == libc::S_IFLNK && !allow_leaf_symlink {
                                return Err(HandoffError::SymlinkDestinationBlocked {
                                    path: display_dest,
                                });
                            }
                        }
                        unix_dirfd::atomic_symlink_at_dirfd(
                            &parent_fd,
                            &display_dest,
                            &leaf,
                            target,
                            allow_leaf_symlink,
                        )
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = safe_mode;
        let dest = host_workspace.join(rel_path);
        match mutation_kind {
            MutationKind::Deleted => safe_remove_host_entry_non_recursive(&dest),
            MutationKind::Created | MutationKind::Modified | MutationKind::TypeSwapped => {
                ensure_host_parent_dirs_no_symlinks(host_workspace, rel_path)?;
                match entry_kind {
                    EntryKind::File => {
                        if let Ok(meta) = fs::symlink_metadata(&dest) {
                            if is_symlink_or_reparse(&meta) {
                                return Err(HandoffError::SymlinkDestinationBlocked { path: dest });
                            }
                            if meta.file_type().is_dir() {
                                // Strictly non-recursive: fails with DirectoryNotEmpty if non-empty!
                                fs::remove_dir(&dest)?;
                            }
                        }
                        atomic_write_file(&dest, bytes, mode)
                    }
                    EntryKind::Dir => {
                        if let Ok(meta) = fs::symlink_metadata(&dest) {
                            if is_symlink_or_reparse(&meta) {
                                return Err(HandoffError::SymlinkDestinationBlocked { path: dest });
                            }
                            if meta.file_type().is_file() {
                                fs::remove_file(&dest)?;
                            } else if meta.file_type().is_dir() {
                                return Ok(());
                            }
                        }
                        fs::create_dir(&dest)?;
                        Ok(())
                    }
                    EntryKind::Symlink => {
                        let target =
                            symlink_target.ok_or_else(|| HandoffError::InvalidRelativePath {
                                path: rel_path.to_string(),
                                reason: "symlink mutation missing target".into(),
                            })?;
                        if let Ok(meta) = fs::symlink_metadata(&dest) {
                            if is_symlink_or_reparse(&meta) && !allow_leaf_symlink {
                                return Err(HandoffError::SymlinkDestinationBlocked { path: dest });
                            }
                            safe_remove_host_entry_non_recursive(&dest)?;
                        }
                        create_symlink_platform(Path::new(target), &dest)
                    }
                }
            }
        }
    }
}

fn try_remove_empty_host_dir(host_workspace: &Path, rel_path: &str) -> Result<bool, HandoffError> {
    #[cfg(unix)]
    {
        let (parent_fd, leaf) = match unix_dirfd::open_parent_dirfd(host_workspace, rel_path, false)
        {
            Ok(pair) => pair,
            Err(HandoffError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        let Some(st) = unix_dirfd::fstatat_leaf(&parent_fd, &leaf)? else {
            return Ok(false);
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok(false);
        }
        let display_dest = host_workspace.join(rel_path);
        match unix_dirfd::unlink_dir_only_at_dirfd(&parent_fd, &display_dest, &leaf) {
            Ok(()) => Ok(true),
            Err(HandoffError::Io(e))
                if e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                    || e.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    #[cfg(not(unix))]
    {
        let dest = host_workspace.join(rel_path);
        match fs::symlink_metadata(&dest) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.file_type().is_dir() => {
                match fs::remove_dir(&dest) {
                    Ok(()) => Ok(true),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                            || e.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok(false)
                    }
                    Err(e) => Err(HandoffError::Io(e)),
                }
            }
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(HandoffError::Io(e)),
        }
    }
}

fn create_host_dir_if_missing(
    host_workspace: &Path,
    rel_path: &str,
    mode: u32,
) -> Result<bool, HandoffError> {
    #[cfg(unix)]
    {
        let (parent_fd, leaf) = unix_dirfd::open_parent_dirfd(host_workspace, rel_path, true)?;
        let display_dest = host_workspace.join(rel_path);
        unix_dirfd::create_or_chmod_dir_at_dirfd(
            &parent_fd,
            &display_dest,
            &leaf,
            strip_special_mode_bits(mode),
        )
    }

    #[cfg(not(unix))]
    {
        let _ = mode;
        ensure_host_parent_dirs_no_symlinks(host_workspace, rel_path)?;
        let dest = host_workspace.join(rel_path);
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HandoffError::SymlinkDestinationBlocked { path: dest });
                }
                Ok(false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&dest)?;
                Ok(true)
            }
            Err(e) => Err(HandoffError::Io(e)),
        }
    }
}

fn safe_read_regular_in_root(
    root: &Path,
    rel_path: &str,
    max_file_size_bytes: u64,
) -> Result<SafeFileRead, HandoffError> {
    #[cfg(unix)]
    {
        let (parent_fd, leaf) = unix_dirfd::open_parent_dirfd(root, rel_path, false)?;
        let display_path = root.join(rel_path);
        unix_dirfd::safe_read_regular_at_dirfd(
            &parent_fd,
            &display_path,
            &leaf,
            max_file_size_bytes,
        )
    }

    #[cfg(not(unix))]
    {
        verify_no_symlinks_in_destination(root, rel_path, false)?;
        safe_read_regular_file(&root.join(rel_path), max_file_size_bytes)
    }
}

/// Validates that NO component of `host_workspace / rel_path` is a symlink.
/// When `allow_leaf_symlink` is true, permits a symlink leaf itself (e.g. deleting a symlink or
/// atomically updating a verified intra-workspace symlink) while still forbidding symlinks in
/// every parent directory component.
pub fn verify_no_symlinks_in_destination(
    host_workspace: &Path,
    rel_path: &str,
    allow_leaf_symlink: bool,
) -> Result<(), HandoffError> {
    let clean = validate_rel_path(rel_path)?;
    let segments: Vec<&str> = clean.split('/').collect();
    let mut cur = host_workspace.to_path_buf();

    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_leaf = idx + 1 == segments.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) && !(is_leaf && allow_leaf_symlink) {
                    return Err(HandoffError::SymlinkDestinationBlocked { path: cur });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components don't exist yet -> cannot be symlinks.
                break;
            }
            Err(e) => return Err(HandoffError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_host_parent_dirs_no_symlinks(
    host_workspace: &Path,
    rel_path: &str,
) -> Result<(), HandoffError> {
    let clean = validate_rel_path(rel_path)?;
    let segments: Vec<&str> = clean.split('/').collect();
    if segments.len() <= 1 {
        return Ok(());
    }
    let mut cur = host_workspace.to_path_buf();
    for seg in &segments[..segments.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(HandoffError::SymlinkDestinationBlocked { path: cur });
                }
                if !meta.file_type().is_dir() {
                    return Err(HandoffError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("parent component '{}' is not a directory", cur.display()),
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(e) => return Err(HandoffError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn safe_remove_host_entry_non_recursive(dest: &Path) -> Result<(), HandoffError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                // Strictly non-recursive: NEVER calls `fs::remove_dir_all`!
                fs::remove_dir(dest)?;
            } else {
                fs::remove_file(dest)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HandoffError::Io(e)),
    }
}

/// Atomically writes `bytes` to `dest` via a `0600` temp file (`O_EXCL | O_NOFOLLOW`),
/// applies `mode & 0o0777` (stripping SUID/SGID/sticky, zero xattrs), and renames into place.
/// On Unix, anchors the parent directory as a `dirfd` and uses `openat`/`fchmod`/`fstatat`/`renameat`.
/// On Windows, checks `FILE_ATTRIBUTE_REPARSE_POINT` on `dest` before and after temp write.
pub fn atomic_write_file(dest: &Path, bytes: &[u8], mode: u32) -> Result<(), HandoffError> {
    let parent = dest.parent().ok_or_else(|| {
        HandoffError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination path has no parent directory",
        ))
    })?;
    let leaf_os = dest.file_name().ok_or_else(|| {
        HandoffError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination path has no filename",
        ))
    })?;
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };

    #[cfg(unix)]
    {
        let leaf = leaf_os
            .to_str()
            .ok_or_else(|| HandoffError::InvalidRelativePath {
                path: dest.display().to_string(),
                reason: "destination filename is not valid UTF-8".into(),
            })?;
        let parent_fd = unix_dirfd::open_root_dirfd(parent_dir)?;
        unix_dirfd::atomic_write_at_dirfd(
            &parent_fd,
            dest,
            leaf,
            bytes,
            strip_special_mode_bits(mode),
            false,
        )
    }

    #[cfg(not(unix))]
    {
        let _ = (leaf_os, mode);
        atomic_write_file_non_unix(parent_dir, dest, bytes, None, false)
    }
}

/// Anti-parent-symlink atomic file writer (`MED-M3-03`, `EXP-074`).
///
/// Rejects symlinks AND Windows `FILE_ATTRIBUTE_REPARSE_POINT` on `dest` AND on every
/// intermediate parent directory component:
/// - When `anchor_root` is `Some(root)`: verifies `root` itself is not a symlink/reparse point
///   (allowing only macOS system `/tmp`/`/var`/`/etc` aliases), verifies `dest` lies strictly
///   inside `root` with no `..` traversal, walks every intermediate parent component using
///   `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` on Unix (or `symlink_metadata` +
///   `FILE_ATTRIBUTE_REPARSE_POINT` per component on Windows), and writes atomically via temp file
///   (`O_CREAT | O_EXCL | O_NOFOLLOW`) + `fchmod(mode & 0o0777)` + `renameat`.
/// - When `anchor_root` is `None`: for relative paths without `..`, anchors at `.` and checks
///   every relative parent component; for explicit absolute paths, opens the immediate parent
///   directory with `O_NOFOLLOW` on Unix (tolerating ONLY macOS `/tmp`/`/var`/`/etc` OS aliases,
///   still rejecting symlink immediate parents like `/tmp/evil_link/out.json`) or reparse checks
///   on Windows.
pub fn atomic_write_file_checked(
    dest: &Path,
    data: &[u8],
    mode: u32,
    anchor_root: Option<&Path>,
) -> Result<(), HandoffError> {
    #[cfg(unix)]
    {
        if let Some(root) = anchor_root {
            let anchor_fd = unix_dirfd::open_dir_nofollow_with_macos_os_aliases(root)?;
            let rel_path = resolve_anchored_rel_path(dest, root)?;
            let (parent_fd, leaf) =
                unix_dirfd::open_parent_dirfd_from_fd(anchor_fd, root, &rel_path, false)?;
            let display_dest = root.join(&rel_path);
            return unix_dirfd::atomic_write_at_dirfd(
                &parent_fd,
                &display_dest,
                &leaf,
                data,
                strip_special_mode_bits(mode),
                false,
            );
        }

        if dest.is_relative()
            && let Ok(rel_path) = validate_rel_path_from_components(dest, dest)
        {
            let cur_dir = Path::new(".");
            let anchor_fd = unix_dirfd::open_dir_nofollow_with_macos_os_aliases(cur_dir)?;
            let (parent_fd, leaf) =
                unix_dirfd::open_parent_dirfd_from_fd(anchor_fd, cur_dir, &rel_path, false)?;
            return unix_dirfd::atomic_write_at_dirfd(
                &parent_fd,
                dest,
                &leaf,
                data,
                strip_special_mode_bits(mode),
                false,
            );
        }

        let parent = dest.parent().ok_or_else(|| {
            HandoffError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination path has no parent directory",
            ))
        })?;
        let leaf_os = dest.file_name().ok_or_else(|| {
            HandoffError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination path has no filename",
            ))
        })?;
        let leaf = leaf_os
            .to_str()
            .ok_or_else(|| HandoffError::InvalidRelativePath {
                path: dest.display().to_string(),
                reason: "destination filename is not valid UTF-8".into(),
            })?;
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let parent_fd = unix_dirfd::open_dir_nofollow_with_macos_os_aliases(parent_dir)?;
        unix_dirfd::atomic_write_at_dirfd(
            &parent_fd,
            dest,
            leaf,
            data,
            strip_special_mode_bits(mode),
            false,
        )
    }

    #[cfg(not(unix))]
    {
        let _ = mode;
        if let Some(root) = anchor_root {
            check_dir_not_reparse(root)?;
            let rel_path = resolve_anchored_rel_path(dest, root)?;
            let segments: Vec<&str> = rel_path.split('/').collect();
            let parent_segs = &segments[..segments.len() - 1];
            let leaf = segments[segments.len() - 1];
            let parent_dir = verify_anchored_parents_non_unix(root, parent_segs)?;
            let final_dest = parent_dir.join(leaf);
            return atomic_write_file_non_unix(
                &parent_dir,
                &final_dest,
                data,
                Some((root, parent_segs)),
                true,
            );
        }

        if dest.is_relative()
            && let Ok(rel_path) = validate_rel_path_from_components(dest, dest)
        {
            let cur_dir = Path::new(".");
            let segments: Vec<&str> = rel_path.split('/').collect();
            let parent_segs = &segments[..segments.len() - 1];
            let leaf = segments[segments.len() - 1];
            let parent_dir = verify_anchored_parents_non_unix(cur_dir, parent_segs)?;
            let final_dest = parent_dir.join(leaf);
            return atomic_write_file_non_unix(
                &parent_dir,
                &final_dest,
                data,
                Some((cur_dir, parent_segs)),
                true,
            );
        }

        let parent = dest.parent().ok_or_else(|| {
            HandoffError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination path has no parent directory",
            ))
        })?;
        let _leaf_os = dest.file_name().ok_or_else(|| {
            HandoffError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "destination path has no filename",
            ))
        })?;
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        atomic_write_file_non_unix(parent_dir, dest, data, None, true)
    }
}

fn validate_rel_path_from_components(
    rel: &Path,
    original_display: &Path,
) -> Result<String, HandoffError> {
    let mut parts: Vec<&str> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| HandoffError::InvalidRelativePath {
                        path: original_display.display().to_string(),
                        reason: "destination path contains non-UTF-8 segment".into(),
                    })?;
                if s.is_empty() {
                    continue;
                }
                if s.contains('\\') || s.contains('/') {
                    return Err(HandoffError::InvalidRelativePath {
                        path: original_display.display().to_string(),
                        reason: "destination segment contains forbidden path separator".into(),
                    });
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(HandoffError::InvalidRelativePath {
                    path: original_display.display().to_string(),
                    reason: "path traversal '..' is forbidden".into(),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(HandoffError::InvalidRelativePath {
                    path: original_display.display().to_string(),
                    reason: "absolute or prefixed path is forbidden inside anchored path".into(),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(HandoffError::InvalidRelativePath {
            path: original_display.display().to_string(),
            reason: "destination path resolves to anchor root directory".into(),
        });
    }
    validate_rel_path(&parts.join("/"))
}

#[cfg(windows)]
fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn resolve_anchored_rel_path(dest: &Path, anchor_root: &Path) -> Result<String, HandoffError> {
    if dest.is_relative() {
        return validate_rel_path_from_components(dest, dest);
    }

    if let Ok(rel) = dest.strip_prefix(anchor_root) {
        return validate_rel_path_from_components(rel, dest);
    }

    #[cfg(windows)]
    {
        let norm_dest = strip_windows_verbatim(dest);
        let norm_anchor = strip_windows_verbatim(anchor_root);
        if let Ok(rel) = norm_dest.strip_prefix(&norm_anchor) {
            return validate_rel_path_from_components(rel, dest);
        }
    }

    // Only reached after caller verified `anchor_root`'s leaf is NOT a symlink/reparse point
    // (allowing OS-level ancestor aliases like macOS `/var` -> `/private/var`).
    if let Ok(canon_anchor) = fs::canonicalize(anchor_root) {
        if let Ok(rel) = dest.strip_prefix(&canon_anchor) {
            return validate_rel_path_from_components(rel, dest);
        }
        #[cfg(windows)]
        {
            let norm_dest = strip_windows_verbatim(dest);
            let norm_canon = strip_windows_verbatim(&canon_anchor);
            if let Ok(rel) = norm_dest.strip_prefix(&norm_canon) {
                return validate_rel_path_from_components(rel, dest);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(s) = dest.to_str()
            && (s.starts_with("/var/") || s.starts_with("/tmp/") || s.starts_with("/etc/"))
        {
            let priv_dest = PathBuf::from(format!("/private{s}"));
            if let Ok(rel) = priv_dest.strip_prefix(anchor_root) {
                return validate_rel_path_from_components(rel, dest);
            }
            if let Ok(canon_anchor) = fs::canonicalize(anchor_root)
                && let Ok(rel) = priv_dest.strip_prefix(&canon_anchor)
            {
                return validate_rel_path_from_components(rel, dest);
            }
        }
    }

    Err(HandoffError::InvalidRelativePath {
        path: dest.display().to_string(),
        reason: format!(
            "destination path is outside anchor root '{}'",
            anchor_root.display()
        ),
    })
}

#[cfg(not(unix))]
fn check_dir_not_reparse(dir: &Path) -> Result<(), HandoffError> {
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse(&meta) {
        return Err(HandoffError::SymlinkDestinationBlocked {
            path: dir.to_path_buf(),
        });
    }
    if !meta.file_type().is_dir() {
        return Err(HandoffError::Io(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            format!("parent path '{}' is not a directory", dir.display()),
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_anchored_parents_non_unix(
    anchor_root: &Path,
    parent_segments: &[&str],
) -> Result<PathBuf, HandoffError> {
    check_dir_not_reparse(anchor_root)?;
    let mut cur = anchor_root.to_path_buf();
    for seg in parent_segments {
        cur.push(seg);
        check_dir_not_reparse(&cur)?;
    }
    Ok(cur)
}

#[cfg(not(unix))]
fn check_dest_leaf_not_reparse_or_dir(dest: &Path) -> Result<(), HandoffError> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if is_symlink_or_reparse(&meta) {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: dest.to_path_buf(),
            });
        }
        if meta.file_type().is_dir() {
            return Err(HandoffError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("cannot overwrite directory '{}' with file", dest.display()),
            )));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn atomic_write_file_non_unix(
    parent_dir: &Path,
    dest: &Path,
    bytes: &[u8],
    recheck_anchor: Option<(&Path, &[&str])>,
    check_parent_reparse: bool,
) -> Result<(), HandoffError> {
    if let Some((anchor, segs)) = recheck_anchor {
        let _ = verify_anchored_parents_non_unix(anchor, segs)?;
    } else if check_parent_reparse {
        check_dir_not_reparse(parent_dir)?;
    }
    check_dest_leaf_not_reparse_or_dir(dest)?;

    let pid = std::process::id();
    let (mut file, tmp_path) = loop {
        let ctr = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".cagebox-tmp-{pid}-{ctr}");
        let candidate = parent_dir.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(HandoffError::Io(e)),
        }
    };

    let write_res: Result<(), HandoffError> = (|| {
        file.write_all(bytes)?;
        file.sync_data()?;
        drop(file);
        if let Some((anchor, segs)) = recheck_anchor {
            let _ = verify_anchored_parents_non_unix(anchor, segs)?;
        } else if check_parent_reparse {
            check_dir_not_reparse(parent_dir)?;
        }
        check_dest_leaf_not_reparse_or_dir(dest)?;
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn count_item_dirs(root_dir: &Path) -> Result<usize, HandoffError> {
    match fs::symlink_metadata(root_dir) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: root_dir.to_path_buf(),
            });
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(HandoffError::Io(e)),
    }
    let mut count = 0usize;
    for entry_res in fs::read_dir(root_dir)? {
        let entry = entry_res?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !is_symlink_or_reparse(&meta) && meta.file_type().is_dir() {
            count += 1;
        }
    }
    Ok(count)
}

fn create_private_dir_exclusive(dir: &Path) -> Result<(), HandoffError> {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir)?;
        unix_dirfd::fchmod_dir_nofollow(dir, 0o700)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(dir)?;
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<(), HandoffError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: dir.to_path_buf(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(HandoffError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("expected directory at '{}'", dir.display()),
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(dir)?;
        }
        Err(e) => return Err(HandoffError::Io(e)),
    }

    #[cfg(unix)]
    unix_dirfd::fchmod_dir_nofollow(dir, 0o700)?;
    Ok(())
}

fn check_store_item_dir(item_dir: &Path, item_id: &str) -> Result<(), HandoffError> {
    match fs::symlink_metadata(item_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: item_dir.to_path_buf(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(HandoffError::ItemNotFound(item_id.to_string()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(HandoffError::ItemNotFound(item_id.to_string()))
        }
        Err(e) => Err(HandoffError::Io(e)),
    }
}

fn read_store_file_nofollow(path: &Path) -> Result<Vec<u8>, HandoffError> {
    // Check `symlink_metadata` FIRST so dangling symlinks ALWAYS return `SymlinkDestinationBlocked`
    // (on Unix AND Windows) instead of being masked as `NotFound` (`LOW-M2-01`).
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: path.to_path_buf(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(HandoffError::Io(e));
        }
        Err(e) => return Err(HandoffError::Io(e)),
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = match opts.open(path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: path.to_path_buf(),
                });
            }
            return Err(HandoffError::Io(e));
        }
    };
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut f, &mut buf)?;
    Ok(buf)
}

fn validate_item_id(item_id: &str) -> Result<(), HandoffError> {
    if item_id.is_empty()
        || item_id.len() > 128
        || !item_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HandoffError::InvalidItemId(item_id.to_string()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_symlink_platform(target: &Path, link: &Path) -> Result<(), HandoffError> {
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (target, link);
        Err(HandoffError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks unsupported on this platform",
        )))
    }
}

/// Anchored Unix `dirfd` / `openat(O_DIRECTORY | O_NOFOLLOW)` filesystem primitives (`HIGH-M2-04`).
/// Eliminates parent-directory symlink TOCTOU across `approve`, `apply_safe_operations`,
/// `atomic_write_file`, and `check_host_drift`.
#[cfg(unix)]
mod unix_dirfd {
    use super::{TEMP_FILE_COUNTER, validate_quarantine_rel_path};
    use crate::error::HandoffError;
    use crate::walk::{SafeFileRead, strip_special_mode_bits};
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::sync::atomic::Ordering;

    fn path_to_cstring(path: &Path) -> Result<CString, HandoffError> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| HandoffError::InvalidRelativePath {
            path: path.display().to_string(),
            reason: "path contains interior NUL byte".into(),
        })
    }

    fn seg_to_cstring(seg: &str) -> Result<CString, HandoffError> {
        CString::new(seg.as_bytes()).map_err(|_| HandoffError::InvalidRelativePath {
            path: seg.to_string(),
            reason: "path segment contains interior NUL byte".into(),
        })
    }

    pub(super) fn open_root_dirfd(root: &Path) -> Result<OwnedFd, HandoffError> {
        let c_root = path_to_cstring(root)?;
        // SAFETY: `c_root` is a valid NUL-terminated path string; flags open a directory read-only with CLOEXEC.
        let fd = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(HandoffError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a newly opened valid file descriptor owned exclusively by the returned `OwnedFd`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub(super) fn fchmod_dir_nofollow(dir: &Path, mode: u32) -> Result<(), HandoffError> {
        let c_dir = path_to_cstring(dir)?;
        // SAFETY: `c_dir` is a valid NUL-terminated path string; `O_NOFOLLOW | O_DIRECTORY` refuses symlinks.
        let fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP)
                || (err.raw_os_error() == Some(libc::ENOTDIR)
                    && fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()))
            {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: dir.to_path_buf(),
                });
            }
            return Err(HandoffError::Io(err));
        }
        // SAFETY: `fd` is a freshly opened valid descriptor owned by `owned`.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: `owned` is a valid directory descriptor and `mode` is masked to valid permission bits.
        let rc = unsafe {
            libc::fchmod(
                owned.as_raw_fd(),
                strip_special_mode_bits(mode) as libc::mode_t,
            )
        };
        if rc != 0 {
            return Err(HandoffError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn strip_trailing_slashes(path: &Path) -> &Path {
        let bytes = path.as_os_str().as_bytes();
        let mut end = bytes.len();
        while end > 1 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        Path::new(OsStr::from_bytes(&bytes[..end]))
    }

    #[cfg(target_os = "macos")]
    fn macos_system_dir_alias_target(dir: &Path) -> Option<&'static Path> {
        let (expected_link, real_path) = match dir.to_str()? {
            "/tmp" => ("private/tmp", "/private/tmp"),
            "/var" => ("private/var", "/private/var"),
            "/etc" => ("private/etc", "/private/etc"),
            _ => return None,
        };
        if fs::read_link(dir).is_ok_and(|target| target == Path::new(expected_link)) {
            Some(Path::new(real_path))
        } else {
            None
        }
    }

    pub(super) fn open_dir_nofollow_with_macos_os_aliases(
        dir: &Path,
    ) -> Result<OwnedFd, HandoffError> {
        let trimmed = strip_trailing_slashes(dir);
        let c_dir = path_to_cstring(trimmed)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c_dir` is a valid NUL-terminated path string; `O_DIRECTORY | O_NOFOLLOW` refuses symlinks.
        let fd = unsafe { libc::open(c_dir.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `fd` is a newly opened valid directory descriptor owned exclusively by `OwnedFd`.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = std::io::Error::last_os_error();
        let is_symlink_err = err.raw_os_error() == Some(libc::ELOOP)
            || (err.raw_os_error() == Some(libc::ENOTDIR)
                && fs::symlink_metadata(trimmed).is_ok_and(|m| m.file_type().is_symlink()));
        if is_symlink_err {
            #[cfg(target_os = "macos")]
            if let Some(real_dir) = macos_system_dir_alias_target(trimmed) {
                let c_real = path_to_cstring(real_dir)?;
                // SAFETY: `c_real` is a verified macOS OS alias target (`/private/{tmp,var,etc}`).
                let real_fd = unsafe { libc::open(c_real.as_ptr(), flags) };
                if real_fd >= 0 {
                    // SAFETY: `real_fd` is a valid newly opened directory descriptor.
                    return Ok(unsafe { OwnedFd::from_raw_fd(real_fd) });
                }
                return Err(HandoffError::Io(std::io::Error::last_os_error()));
            }
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: trimmed.to_path_buf(),
            });
        }
        Err(HandoffError::Io(err))
    }

    /// Walks every parent component of `rel_path` inside `root` using `openat(O_DIRECTORY | O_NOFOLLOW)`,
    /// returning the anchored parent `OwnedFd` and the leaf filename.
    pub(super) fn open_parent_dirfd(
        root: &Path,
        rel_path: &str,
        create_missing: bool,
    ) -> Result<(OwnedFd, String), HandoffError> {
        let root_fd = open_root_dirfd(root)?;
        open_parent_dirfd_from_fd(root_fd, root, rel_path, create_missing)
    }

    /// Walks every parent component of `rel_path` starting from an already-opened `anchor_fd`
    /// using `openat(O_DIRECTORY | O_NOFOLLOW)`, returning the anchored parent `OwnedFd` and leaf.
    pub(super) fn open_parent_dirfd_from_fd(
        anchor_fd: OwnedFd,
        anchor_display: &Path,
        rel_path: &str,
        create_missing: bool,
    ) -> Result<(OwnedFd, String), HandoffError> {
        let clean = validate_quarantine_rel_path(rel_path)?;
        let segments: Vec<&str> = clean.split('/').collect();
        let mut cur_fd = anchor_fd;
        let mut cur_display = anchor_display.to_path_buf();

        for seg in &segments[..segments.len() - 1] {
            cur_display.push(seg);
            cur_fd = open_or_create_child_dirfd(&cur_fd, &cur_display, seg, create_missing)?;
        }

        let leaf = segments.last().copied().unwrap_or("").to_string();
        Ok((cur_fd, leaf))
    }

    pub(super) fn open_child_dirfd(
        parent_fd: &OwnedFd,
        display_path: &Path,
        seg: &str,
    ) -> Result<OwnedFd, HandoffError> {
        open_or_create_child_dirfd(parent_fd, display_path, seg, false)
    }

    fn open_or_create_child_dirfd(
        parent_fd: &OwnedFd,
        display_path: &Path,
        seg: &str,
        create_missing: bool,
    ) -> Result<OwnedFd, HandoffError> {
        let c_seg = seg_to_cstring(seg)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `parent_fd` is a valid directory fd and `c_seg` is a NUL-terminated single segment.
        let mut fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound && create_missing {
                // SAFETY: `parent_fd` is a valid directory fd and `c_seg` is a NUL-terminated segment.
                let mk_rc = unsafe {
                    libc::mkdirat(parent_fd.as_raw_fd(), c_seg.as_ptr(), 0o755 as libc::mode_t)
                };
                if mk_rc != 0 {
                    let mk_err = std::io::Error::last_os_error();
                    if mk_err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(HandoffError::Io(mk_err));
                    }
                }
                // SAFETY: Re-open the just-created directory with `O_DIRECTORY | O_NOFOLLOW`.
                fd = unsafe { libc::openat(parent_fd.as_raw_fd(), c_seg.as_ptr(), flags) };
                if fd < 0 {
                    return map_open_dir_error(
                        parent_fd,
                        display_path,
                        seg,
                        std::io::Error::last_os_error(),
                    );
                }
            } else {
                return map_open_dir_error(parent_fd, display_path, seg, err);
            }
        }
        // SAFETY: `fd` is a valid newly opened directory descriptor owned exclusively by the returned `OwnedFd`.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn map_open_dir_error(
        parent_fd: &OwnedFd,
        display_path: &Path,
        seg: &str,
        err: std::io::Error,
    ) -> Result<OwnedFd, HandoffError> {
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: display_path.to_path_buf(),
            });
        }
        // On macOS, `O_DIRECTORY | O_NOFOLLOW` on a symlink can report `ENOTDIR` before `ELOOP`;
        // disambiguate with `fstatat(AT_SYMLINK_NOFOLLOW)`.
        if err.raw_os_error() == Some(libc::ENOTDIR)
            && let Ok(Some(st)) = fstatat_leaf(parent_fd, seg)
            && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: display_path.to_path_buf(),
            });
        }
        Err(HandoffError::Io(err))
    }

    pub(super) fn fstatat_leaf(
        parent_fd: &OwnedFd,
        leaf: &str,
    ) -> Result<Option<libc::stat>, HandoffError> {
        let c_leaf = seg_to_cstring(leaf)?;
        // SAFETY: `libc::stat` is a plain C struct safe to zero-initialize before `fstatat` populates it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent_fd` is a valid directory fd, `c_leaf` is NUL-terminated, and `st` is valid writable memory.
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
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(HandoffError::Io(err))
        }
    }

    pub(super) fn readlink_at_dirfd(
        parent_fd: &OwnedFd,
        leaf: &str,
    ) -> Result<String, HandoffError> {
        let c_leaf = seg_to_cstring(leaf)?;
        let mut buf = vec![0u8; 4096];
        loop {
            // SAFETY: `parent_fd` is a valid directory fd, `c_leaf` is NUL-terminated, and `buf` has capacity `buf.len()`.
            let n = unsafe {
                libc::readlinkat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(HandoffError::Io(std::io::Error::last_os_error()));
            }
            let len = usize::try_from(n).unwrap_or(0);
            if len < buf.len() || buf.len() >= 65_536 {
                let os = OsStr::from_bytes(&buf[..len]);
                return Ok(os.to_string_lossy().into_owned());
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    struct DirGuard(*mut libc::DIR);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened by `fdopendir` and has not been closed yet.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
    }

    pub(super) fn read_dir_names_at_dirfd(dir_fd: &OwnedFd) -> Result<Vec<String>, HandoffError> {
        // Duplicate fd so `fdopendir` takes ownership of the duplicate without closing `dir_fd`.
        // SAFETY: `dir_fd` is a valid open directory descriptor.
        let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(HandoffError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `dup_fd` is a valid newly duplicated directory descriptor handed off to `fdopendir`.
        let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
        if dir_ptr.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so we still own `dup_fd` and must close it.
            unsafe {
                libc::close(dup_fd);
            }
            return Err(HandoffError::Io(err));
        }
        let guard = DirGuard(dir_ptr);
        let mut names = Vec::new();
        loop {
            // SAFETY: `guard.0` is a valid non-null `DIR*` handle.
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                break;
            }
            // SAFETY: `entry` is non-null and `d_name` is a NUL-terminated C string inside `dirent`.
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = c_name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(OsStr::from_bytes(bytes).to_string_lossy().into_owned());
        }
        Ok(names)
    }

    pub(super) fn safe_read_regular_at_dirfd(
        parent_fd: &OwnedFd,
        display_path: &Path,
        leaf: &str,
        max_file_size_bytes: u64,
    ) -> Result<SafeFileRead, HandoffError> {
        let Some(st) = fstatat_leaf(parent_fd, leaf)? else {
            return Err(HandoffError::Io(std::io::Error::from(
                std::io::ErrorKind::NotFound,
            )));
        };
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(HandoffError::SymlinkDestinationBlocked {
                path: display_path.to_path_buf(),
            });
        }
        if ftype != libc::S_IFREG {
            let kind = match ftype {
                libc::S_IFIFO => "fifo",
                libc::S_IFSOCK => "socket",
                libc::S_IFCHR => "char_device",
                libc::S_IFBLK => "block_device",
                libc::S_IFDIR => "directory",
                _ => "non-regular",
            };
            return Err(HandoffError::SpecialFileRejected {
                path: display_path.to_path_buf(),
                kind: kind.to_string(),
            });
        }
        let lsize = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        if lsize > max_file_size_bytes {
            return Err(HandoffError::FileSizeLimitExceeded {
                path: display_path.to_path_buf(),
                size: lsize,
                limit: max_file_size_bytes,
            });
        }

        let c_leaf = seg_to_cstring(leaf)?;
        // SAFETY: `parent_fd` is a valid directory fd, `c_leaf` is NUL-terminated; `O_NOFOLLOW | O_NONBLOCK` prevents symlink follow and FIFO hang.
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: display_path.to_path_buf(),
                });
            }
            return Err(HandoffError::Io(err));
        }
        // SAFETY: `fd` is a valid newly opened descriptor owned exclusively by `file`.
        let file = unsafe { File::from_raw_fd(fd) };
        let fstat = file.metadata()?;
        if !fstat.file_type().is_file() {
            return Err(HandoffError::SpecialFileRejected {
                path: display_path.to_path_buf(),
                kind: "non-regular".into(),
            });
        }
        let fsize = fstat.len();
        if fsize > max_file_size_bytes {
            return Err(HandoffError::FileSizeLimitExceeded {
                path: display_path.to_path_buf(),
                size: fsize,
                limit: max_file_size_bytes,
            });
        }

        let (raw_mode, nlink, dev, ino) = (fstat.mode(), fstat.nlink(), fstat.dev(), fstat.ino());
        let initial_cap = usize::try_from(fsize.min(1024 * 1024)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(initial_cap);
        let read_cap = max_file_size_bytes.saturating_add(1);
        file.take(read_cap).read_to_end(&mut bytes)?;
        if (bytes.len() as u64) > max_file_size_bytes {
            return Err(HandoffError::FileSizeLimitExceeded {
                path: display_path.to_path_buf(),
                size: bytes.len() as u64,
                limit: max_file_size_bytes,
            });
        }
        let blake3_hash = blake3::hash(&bytes).to_hex().to_string();

        Ok(SafeFileRead {
            size: bytes.len() as u64,
            bytes,
            blake3_hash,
            mode: strip_special_mode_bits(raw_mode),
            raw_mode,
            nlink,
            dev,
            ino,
        })
    }

    pub(super) fn atomic_write_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
        bytes: &[u8],
        mode: u32,
        allow_replace_symlink: bool,
    ) -> Result<(), HandoffError> {
        if let Some(st) = fstatat_leaf(parent_fd, leaf)? {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK && !allow_replace_symlink {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: display_dest.to_path_buf(),
                });
            }
            if ftype == libc::S_IFDIR {
                return Err(HandoffError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "cannot overwrite directory '{}' with file",
                        display_dest.display()
                    ),
                )));
            }
        }

        let stripped = strip_special_mode_bits(mode);
        let pid = std::process::id();
        let (mut file, tmp_cstr) = loop {
            let ctr = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".cagebox-tmp-{pid}-{ctr}");
            let c_tmp = seg_to_cstring(&tmp_name)?;
            // SAFETY: `parent_fd` is a valid directory fd, `c_tmp` is NUL-terminated, and variadic mode is passed as `libc::c_uint` (portable across Linux & macOS aarch64).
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
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(HandoffError::Io(err));
            }
            // SAFETY: `fd` is a newly created exclusive descriptor owned by `File`.
            break (unsafe { File::from_raw_fd(fd) }, c_tmp);
        };

        let c_leaf = seg_to_cstring(leaf)?;
        let write_res: Result<(), HandoffError> = (|| {
            file.write_all(bytes)?;
            file.sync_data()?;
            // `File::set_permissions` uses `fchmod` directly on the open file descriptor.
            file.set_permissions(fs::Permissions::from_mode(stripped))?;
            drop(file);

            // Re-verify leaf right before `renameat`!
            if let Some(st) = fstatat_leaf(parent_fd, leaf)? {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK && !allow_replace_symlink {
                    return Err(HandoffError::SymlinkDestinationBlocked {
                        path: display_dest.to_path_buf(),
                    });
                }
                if ftype == libc::S_IFDIR {
                    return Err(HandoffError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "destination '{}' became a directory before rename",
                            display_dest.display()
                        ),
                    )));
                }
            }

            // SAFETY: `parent_fd` is a valid directory fd and both names are NUL-terminated single segments.
            let rc = unsafe {
                libc::renameat(
                    parent_fd.as_raw_fd(),
                    tmp_cstr.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(HandoffError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        })();

        if let Err(err) = write_res {
            // SAFETY: Best-effort cleanup of our temp file in `parent_fd`.
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err);
        }

        Ok(())
    }

    pub(super) fn create_or_chmod_dir_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
        mode: u32,
    ) -> Result<bool, HandoffError> {
        let dir_mode = strip_special_mode_bits(mode) | 0o700;
        let c_leaf = seg_to_cstring(leaf)?;
        let created = match fstatat_leaf(parent_fd, leaf)? {
            Some(st) => {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(HandoffError::SymlinkDestinationBlocked {
                        path: display_dest.to_path_buf(),
                    });
                }
                if ftype != libc::S_IFDIR {
                    return Err(HandoffError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "destination '{}' exists and is not a directory",
                            display_dest.display()
                        ),
                    )));
                }
                false
            }
            None => {
                // SAFETY: `parent_fd` is a valid directory fd and `c_leaf` is NUL-terminated.
                let rc = unsafe {
                    libc::mkdirat(
                        parent_fd.as_raw_fd(),
                        c_leaf.as_ptr(),
                        dir_mode as libc::mode_t,
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(HandoffError::Io(err));
                    }
                    false
                } else {
                    true
                }
            }
        };

        let child_fd = open_child_dirfd(parent_fd, display_dest, leaf)?;
        // SAFETY: `child_fd` is a valid directory fd opened with `O_DIRECTORY | O_NOFOLLOW`.
        let rc = unsafe { libc::fchmod(child_fd.as_raw_fd(), dir_mode as libc::mode_t) };
        if rc != 0 {
            return Err(HandoffError::Io(std::io::Error::last_os_error()));
        }
        Ok(created)
    }

    pub(super) fn unlink_file_only_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
    ) -> Result<(), HandoffError> {
        let _ = display_dest;
        let c_leaf = seg_to_cstring(leaf)?;
        // SAFETY: `parent_fd` is a valid directory fd and `c_leaf` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(HandoffError::Io(err));
            }
        }
        Ok(())
    }

    pub(super) fn unlink_dir_only_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
    ) -> Result<(), HandoffError> {
        let _ = display_dest;
        let c_leaf = seg_to_cstring(leaf)?;
        // Strictly non-recursive (`AT_REMOVEDIR` fails with ENOTEMPTY if any descendant remains!).
        // SAFETY: `parent_fd` is a valid directory fd and `c_leaf` is NUL-terminated.
        let rc =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(HandoffError::Io(err));
            }
        }
        Ok(())
    }

    pub(super) fn unlink_non_recursive_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
    ) -> Result<(), HandoffError> {
        let Some(st) = fstatat_leaf(parent_fd, leaf)? else {
            return Ok(());
        };
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            unlink_dir_only_at_dirfd(parent_fd, display_dest, leaf)
        } else {
            unlink_file_only_at_dirfd(parent_fd, display_dest, leaf)
        }
    }

    pub(super) fn atomic_symlink_at_dirfd(
        parent_fd: &OwnedFd,
        display_dest: &Path,
        leaf: &str,
        target: &str,
        allow_replace_symlink: bool,
    ) -> Result<(), HandoffError> {
        if let Some(st) = fstatat_leaf(parent_fd, leaf)? {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK && !allow_replace_symlink {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: display_dest.to_path_buf(),
                });
            }
            if ftype == libc::S_IFDIR {
                return Err(HandoffError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to replace directory '{}' with symlink",
                        display_dest.display()
                    ),
                )));
            }
        }

        let c_target =
            CString::new(target.as_bytes()).map_err(|_| HandoffError::InvalidRelativePath {
                path: target.to_string(),
                reason: "symlink target contains interior NUL byte".into(),
            })?;
        let c_leaf = seg_to_cstring(leaf)?;
        let pid = std::process::id();

        let tmp_cstr = loop {
            let ctr = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".cagebox-sym-{pid}-{ctr}");
            let c_tmp = seg_to_cstring(&tmp_name)?;
            // SAFETY: `c_target` and `c_tmp` are valid NUL-terminated strings and `parent_fd` is a valid directory fd.
            let rc = unsafe {
                libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), c_tmp.as_ptr())
            };
            if rc == 0 {
                break c_tmp;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(HandoffError::Io(err));
        };

        // SAFETY: `parent_fd` is a valid directory fd; atomically replaces leaf file/symlink with new symlink.
        let rc = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                tmp_cstr.as_ptr(),
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Best-effort cleanup of temp symlink on failure.
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(HandoffError::Io(err));
        }

        Ok(())
    }
}
