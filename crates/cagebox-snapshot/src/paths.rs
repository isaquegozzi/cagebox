use crate::cas::open_regular_nofollow_nonblock;
use crate::error::SnapshotError;
use cagebox_policy::schema::resolve_path_best_effort;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Maximum recursion depth enforced across every filesystem walker in `cagebox-snapshot` (`HIGH-M2-05`).
pub const MAX_WALK_DEPTH: usize = 128;

/// Suffix used for supervisor PID marker files stored alongside staging and agent-home dirs.
pub const SUPERVISOR_PID_SUFFIX: &str = ".supervisor.pid";

/// Legacy/inner marker filename also checked by [`sweep_orphan_stagings`].
pub const SUPERVISOR_PID_FILENAME: &str = ".supervisor.pid";

/// Maximum size in bytes allowed when reading a `.supervisor.pid` marker file (`MED-M2-03`).
const MAX_PID_FILE_BYTES: u64 = 64;

/// CageBox state directory layout stored strictly OUTSIDE the workspace (`$XDG_STATE_HOME/cagebox/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectStatePaths {
    pub base_state_dir: PathBuf,
    pub canonical_workspace: PathBuf,
    pub project_id: String,
    pub project_dir: PathBuf,
    pub handoff_lock_path: PathBuf,
    pub recorder_db_path: PathBuf,
    pub cas_dir: PathBuf,
    pub snapshots_root: PathBuf,
    pub quarantine_root: PathBuf,
    pub agent_home_root: PathBuf,
    pub staging_root: PathBuf,
}

impl ProjectStatePaths {
    /// Resolves the OS default CageBox base state directory:
    /// - Unix: `$XDG_STATE_HOME/cagebox` (fallback `~/.local/state/cagebox`)
    /// - Windows: `%LOCALAPPDATA%\cagebox` (fallback `%USERPROFILE%\AppData\Local\cagebox`)
    pub fn default_base_state_dir() -> Result<PathBuf, SnapshotError> {
        #[cfg(unix)]
        {
            if let Some(xdg) = std::env::var_os("XDG_STATE_HOME")
                && !xdg.is_empty()
            {
                let p = PathBuf::from(xdg);
                if p.is_absolute() {
                    return Ok(p.join("cagebox"));
                }
            }
            if let Some(home) = std::env::var_os("HOME")
                && !home.is_empty()
            {
                return Ok(PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("cagebox"));
            }
            Err(SnapshotError::InvalidState(
                "cannot determine state dir: neither XDG_STATE_HOME nor HOME is set".into(),
            ))
        }

        #[cfg(windows)]
        {
            if let Some(local) = std::env::var_os("LOCALAPPDATA")
                && !local.is_empty()
            {
                return Ok(PathBuf::from(local).join("cagebox"));
            }
            if let Some(profile) = std::env::var_os("USERPROFILE")
                && !profile.is_empty()
            {
                return Ok(PathBuf::from(profile)
                    .join("AppData")
                    .join("Local")
                    .join("cagebox"));
            }
            Err(SnapshotError::InvalidState(
                "cannot determine state dir: neither LOCALAPPDATA nor USERPROFILE is set".into(),
            ))
        }

        #[cfg(not(any(unix, windows)))]
        {
            Err(SnapshotError::InvalidState(
                "unsupported platform for default state dir".into(),
            ))
        }
    }

    /// Computes project state paths under the OS default state directory.
    pub fn for_workspace(workspace_dir: &Path) -> Result<Self, SnapshotError> {
        let base = Self::default_base_state_dir()?;
        Self::for_workspace_in(&base, workspace_dir)
    }

    /// Computes project state paths under an explicit `base_state_dir` (ideal for deterministic tests).
    pub fn for_workspace_in(
        base_state_dir: &Path,
        workspace_dir: &Path,
    ) -> Result<Self, SnapshotError> {
        let canonical_workspace = resolve_path_best_effort(workspace_dir)?;
        let hash = blake3::hash(canonical_workspace.as_os_str().as_encoded_bytes());
        let project_id = hash.to_hex()[..32].to_string();

        let base_state_dir = base_state_dir.to_path_buf();
        let project_dir = base_state_dir.join("projects").join(&project_id);
        let handoff_lock_path = project_dir.join("handoff.lock");
        let recorder_db_path = project_dir.join("recorder.db");
        let cas_dir = project_dir.join("cas");
        let snapshots_root = project_dir.join("snapshots");
        let quarantine_root = project_dir.join("quarantine");
        let agent_home_root = base_state_dir.join("agent-home");
        let staging_root = base_state_dir.join("staging");

        Ok(Self {
            base_state_dir,
            canonical_workspace,
            project_id,
            project_dir,
            handoff_lock_path,
            recorder_db_path,
            cas_dir,
            snapshots_root,
            quarantine_root,
            agent_home_root,
            staging_root,
        })
    }

    /// Creates the project state directory hierarchy with strict `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> Result<(), SnapshotError> {
        ensure_dir_private(&self.base_state_dir)?;
        ensure_dir_private(&self.base_state_dir.join("projects"))?;
        ensure_dir_private(&self.project_dir)?;
        ensure_dir_private(&self.cas_dir)?;
        ensure_dir_private(&self.snapshots_root)?;
        ensure_dir_private(&self.quarantine_root)?;
        ensure_dir_private(&self.agent_home_root)?;
        ensure_dir_private(&self.staging_root)?;
        Ok(())
    }

    /// Returns `$STATE/projects/<project-id>/snapshots/<session-id>`.
    pub fn session_snapshots_dir(&self, session_id: &str) -> Result<PathBuf, SnapshotError> {
        validate_session_id(session_id)?;
        Ok(self.snapshots_root.join(session_id))
    }

    /// Returns `$STATE/projects/<project-id>/quarantine/<session-id>`.
    pub fn session_quarantine_dir(&self, session_id: &str) -> Result<PathBuf, SnapshotError> {
        validate_session_id(session_id)?;
        Ok(self.quarantine_root.join(session_id))
    }

    /// Returns `$STATE/agent-home/<session-id>`.
    pub fn session_agent_home_dir(&self, session_id: &str) -> Result<PathBuf, SnapshotError> {
        validate_session_id(session_id)?;
        Ok(self.agent_home_root.join(session_id))
    }

    /// Returns `$STATE/staging/<session-id>`.
    pub fn session_staging_dir(&self, session_id: &str) -> Result<PathBuf, SnapshotError> {
        validate_session_id(session_id)?;
        Ok(self.staging_root.join(session_id))
    }

    /// Acquires an exclusive per-project advisory lock on `handoff.lock`.
    pub fn acquire_project_lock(&self) -> Result<ProjectLock, SnapshotError> {
        ensure_dir_private(&self.project_dir)?;
        ProjectLock::acquire(&self.handoff_lock_path)
    }
}

/// Validates a `session_id` to prevent directory traversal when constructing state paths.
pub fn validate_session_id(session_id: &str) -> Result<(), SnapshotError> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err(SnapshotError::InvalidState(format!(
            "invalid session_id length: '{}'",
            session_id
        )));
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SnapshotError::InvalidState(format!(
            "session_id '{}' contains forbidden characters (allowed: [A-Za-z0-9_-])",
            session_id
        )));
    }
    Ok(())
}

/// Exclusive per-project lock backed by `handoff.lock` (`flock` on Unix, `LockFileEx` on Windows).
pub struct ProjectLock {
    _file: File,
    path: PathBuf,
}

impl ProjectLock {
    /// Acquires an exclusive blocking lock on `lock_path`.
    pub fn acquire(lock_path: &Path) -> Result<Self, SnapshotError> {
        let (file, _) = open_and_lock_file(lock_path, true)?;
        Ok(Self {
            _file: file,
            path: lock_path.to_path_buf(),
        })
    }

    /// Attempts to acquire an exclusive lock without blocking; returns `Ok(None)` if already held.
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, SnapshotError> {
        let (file, acquired) = open_and_lock_file(lock_path, false)?;
        if acquired {
            Ok(Some(Self {
                _file: file,
                path: lock_path.to_path_buf(),
            }))
        } else {
            Ok(None)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(windows)]
impl Drop for ProjectLock {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let _ = unsafe { UnlockFileEx(self._file.as_raw_handle(), 0, 1, 0, &mut overlapped) };
    }
}

fn open_and_lock_file(lock_path: &Path, blocking: bool) -> Result<(File, bool), SnapshotError> {
    if let Some(parent) = lock_path.parent() {
        ensure_dir_private(parent)?;
    }
    reject_if_symlink(lock_path)?;

    let file = open_private_rw_file(lock_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let flags = if blocking {
            libc::LOCK_EX
        } else {
            libc::LOCK_EX | libc::LOCK_NB
        };
        loop {
            let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
            if rc == 0 {
                return Ok((file, true));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if !blocking && err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok((file, false));
            }
            return Err(SnapshotError::Io(err));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
        use windows_sys::Win32::Storage::FileSystem::{
            LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
        };
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let flags = if blocking {
            LOCKFILE_EXCLUSIVE_LOCK
        } else {
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY
        };
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut overlapped) };
        if ok != 0 {
            return Ok((file, true));
        }
        let err = std::io::Error::last_os_error();
        if !blocking && err.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
            return Ok((file, false));
        }
        Err(SnapshotError::Io(err))
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = blocking;
        Ok((file, true))
    }
}

/// Outcome of [`sweep_orphan_stagings`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub removed_stagings: Vec<PathBuf>,
    pub removed_agent_homes: Vec<PathBuf>,
    pub removed_stale_markers: Vec<PathBuf>,
    pub skipped_live: Vec<PathBuf>,
}

/// Writes a `.supervisor.pid` sibling marker file in `dir`'s parent metadata directory
/// containing the current process ID (`0600` on Unix).
pub fn write_supervisor_pid_marker(dir: &Path) -> Result<PathBuf, SnapshotError> {
    write_supervisor_pid_marker_with_pid(dir, std::process::id())
}

/// Writes a `.supervisor.pid` sibling marker file with an explicit PID.
pub fn write_supervisor_pid_marker_with_pid(
    dir: &Path,
    pid: u32,
) -> Result<PathBuf, SnapshotError> {
    let marker_path = sibling_pid_marker_path(dir)?;
    if let Some(parent) = marker_path.parent() {
        ensure_dir_private(parent)?;
    }
    reject_if_symlink(&marker_path)?;
    let mut f = open_private_truncate_file(&marker_path)?;
    writeln!(f, "{pid}")?;
    f.flush()?;
    Ok(marker_path)
}

/// Removes the sibling `.supervisor.pid` marker for `dir` if it exists (without following symlinks).
pub fn remove_supervisor_pid_marker(dir: &Path) -> Result<(), SnapshotError> {
    let marker_path = sibling_pid_marker_path(dir)?;
    match fs::remove_file(&marker_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SnapshotError::Io(e)),
    }
}

/// Computes the sibling PID marker path `<parent>/<name>.supervisor.pid` for a staging/overlay dir.
pub fn sibling_pid_marker_path(dir: &Path) -> Result<PathBuf, SnapshotError> {
    let parent = dir.parent().ok_or_else(|| {
        SnapshotError::InvalidState(format!(
            "directory '{}' has no parent for supervisor PID marker",
            dir.display()
        ))
    })?;
    let name = dir.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        SnapshotError::InvalidState(format!(
            "directory '{}' has invalid UTF-8 file name",
            dir.display()
        ))
    })?;
    Ok(parent.join(format!("{name}{SUPERVISOR_PID_SUFFIX}")))
}

/// Sweeps orphaned `staging/*` and `agent-home/*` directories whose `.supervisor.pid`
/// belongs to a supervisor process that is no longer alive.
///
/// Handles read-only (`0444`/`0555`) files/directories cleanly (`LOW-01`/`LOW-02`) without
/// ever following symlinks.
pub fn sweep_orphan_stagings(base_state_dir: &Path) -> Result<SweepReport, SnapshotError> {
    let mut report = SweepReport::default();

    let staging_root = base_state_dir.join("staging");
    if staging_root.is_dir() {
        sweep_category_dir(&staging_root, true, &mut report)?;
    }

    let agent_home_root = base_state_dir.join("agent-home");
    if agent_home_root.is_dir() {
        sweep_category_dir(&agent_home_root, false, &mut report)?;
    }

    Ok(report)
}

fn sweep_category_dir(
    root: &Path,
    is_staging: bool,
    report: &mut SweepReport,
) -> Result<(), SnapshotError> {
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Ok(());
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(root)? {
        entries.push(entry?.path());
    }
    entries.sort();

    // First pass: check directories (both sibling `<name>.supervisor.pid` and inner `<name>/.supervisor.pid`).
    for path in &entries {
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }

        let sibling_marker = sibling_pid_marker_path(path).ok();
        let inner_marker = path.join(SUPERVISOR_PID_FILENAME);

        let marker_to_use = if let Some(ref sm) = sibling_marker
            && fs::symlink_metadata(sm)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        {
            Some((sm.clone(), true))
        } else if fs::symlink_metadata(&inner_marker)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            Some((inner_marker, false))
        } else {
            None
        };

        let Some((marker_path, is_sibling)) = marker_to_use else {
            continue;
        };

        let Some(pid) = read_pid_file(&marker_path) else {
            // Corrupt/unparseable PID file — leave untouched (fail-safe).
            report.skipped_live.push(path.clone());
            continue;
        };

        if is_pid_alive(pid) {
            report.skipped_live.push(path.clone());
            continue;
        }

        remove_dir_all_force(path)?;
        if is_sibling && fs::symlink_metadata(&marker_path).is_ok() {
            let _ = fs::remove_file(&marker_path);
        }
        if is_staging {
            report.removed_stagings.push(path.clone());
        } else {
            report.removed_agent_homes.push(path.clone());
        }
    }

    // Second pass: remove dangling sibling `.supervisor.pid` markers whose target directory is already gone.
    for path in &entries {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(stem) = name.strip_suffix(SUPERVISOR_PID_SUFFIX) else {
            continue;
        };
        if stem.is_empty() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let target_dir = root.join(stem);
        if fs::symlink_metadata(&target_dir).is_ok() {
            continue;
        }
        if let Some(pid) = read_pid_file(path)
            && !is_pid_alive(pid)
        {
            let _ = fs::remove_file(path);
            report.removed_stale_markers.push(path.clone());
        }
    }

    Ok(())
}

fn read_pid_file(path: &Path) -> Option<u32> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_PID_FILE_BYTES
    {
        return None;
    }
    let f = open_regular_nofollow_nonblock(path).ok()?;
    let fd_meta = f.metadata().ok()?;
    if !fd_meta.file_type().is_file() || fd_meta.len() > MAX_PID_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity((MAX_PID_FILE_BYTES as usize) + 1);
    f.take(MAX_PID_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_PID_FILE_BYTES {
        return None;
    }
    let raw = std::str::from_utf8(&bytes).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<u32>().ok().filter(|&pid| pid > 0)
}

/// Checks whether a process with `pid` is currently alive (fail-safe: `EPERM` /
/// `ERROR_ACCESS_DENIED` counts as alive).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        if pid > i32::MAX as u32 {
            return false;
        }
        // On Linux, treat zombie processes as dead so crashed un-reaped children don't leak forever.
        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status"))
                && status.lines().any(|line| {
                    line.starts_with("State:") && line.contains('\t') && line.contains('Z')
                })
            {
                return false;
            }
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        matches!(err.raw_os_error(), Some(libc::EPERM))
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        if pid == std::process::id() {
            return true;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            return err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32);
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        let _ = unsafe { CloseHandle(handle) };
        if ok == 0 {
            // Fail-safe: treat unreadable live handle as alive rather than deleting active staging.
            return true;
        }
        exit_code == STILL_ACTIVE as u32
    }

    #[cfg(not(any(unix, windows)))]
    {
        pid == std::process::id()
    }
}

/// Recursively removes a directory tree even if it contains `0444`/`0555` files or subdirectories
/// (e.g. `.git/objects/pack/*` or read-only agent configs), NEVER following symlinks (`HIGH-M2-04`)
/// and strictly enforcing [`MAX_WALK_DEPTH`] (`HIGH-M2-05`).
pub fn remove_dir_all_force(path: &Path) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        remove_dir_all_force_unix(path)
    }

    #[cfg(not(unix))]
    {
        remove_dir_all_force_non_unix(path, 0)
    }
}

#[cfg(unix)]
fn remove_dir_all_force_unix(path: &Path) -> Result<(), SnapshotError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SnapshotError::Io(e)),
    }

    let Some(file_name) = path.file_name() else {
        return Err(SnapshotError::InvalidState(format!(
            "refusing to remove path without final component: '{}'",
            path.display()
        )));
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let c_parent = CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        SnapshotError::InvalidState(format!(
            "path contains interior NUL: '{}'",
            parent.display()
        ))
    })?;
    let c_name = CString::new(file_name.as_bytes()).map_err(|_| {
        SnapshotError::InvalidState(format!("path contains interior NUL: '{}'", path.display()))
    })?;

    let parent_raw = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if parent_raw < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(SnapshotError::Io(err));
    }
    let parent_fd = OwnedUnixFd(parent_raw);
    remove_entry_at_unix(parent_fd.0, &c_name, 0)
}

#[cfg(unix)]
struct OwnedUnixFd(libc::c_int);

#[cfg(unix)]
impl OwnedUnixFd {
    fn into_raw(self) -> libc::c_int {
        let fd = self.0;
        std::mem::forget(self);
        fd
    }
}

#[cfg(unix)]
impl Drop for OwnedUnixFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

#[cfg(unix)]
struct OwnedUnixDir(*mut libc::DIR);

#[cfg(unix)]
impl Drop for OwnedUnixDir {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.0);
        }
    }
}

#[cfg(unix)]
fn remove_entry_at_unix(
    parent_fd: libc::c_int,
    name: &std::ffi::CStr,
    depth: usize,
) -> Result<(), SnapshotError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SnapshotError::LimitExceeded(format!(
            "directory removal depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH})"
        )));
    }

    let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let mut child_raw = unsafe { libc::openat(parent_fd, name.as_ptr(), open_flags) };

    if child_raw < 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOENT) => return Ok(()),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                // Symlink or non-directory file: unlink directly via dirfd (zero chmod / zero follow).
                let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) };
                if rc != 0 {
                    let uerr = std::io::Error::last_os_error();
                    if uerr.raw_os_error() != Some(libc::ENOENT) {
                        return Err(SnapshotError::Io(uerr));
                    }
                }
                return Ok(());
            }
            Some(libc::EACCES) => {
                // Could be a 0000/0111 directory; verify via lstat-equivalent fstatat(AT_SYMLINK_NOFOLLOW).
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let st_rc = unsafe {
                    libc::fstatat(parent_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                };
                if st_rc != 0 {
                    let serr = std::io::Error::last_os_error();
                    if serr.raw_os_error() == Some(libc::ENOENT) {
                        return Ok(());
                    }
                    return Err(SnapshotError::Io(serr));
                }
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) };
                    if rc != 0 {
                        let uerr = std::io::Error::last_os_error();
                        if uerr.raw_os_error() != Some(libc::ENOENT) {
                            return Err(SnapshotError::Io(uerr));
                        }
                    }
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                let chmod_flags = libc::AT_SYMLINK_NOFOLLOW;
                #[cfg(not(target_os = "macos"))]
                let chmod_flags = 0;
                let _ = unsafe { libc::fchmodat(parent_fd, name.as_ptr(), 0o700, chmod_flags) };

                child_raw = unsafe { libc::openat(parent_fd, name.as_ptr(), open_flags) };
                if child_raw < 0 {
                    let retry_err = std::io::Error::last_os_error();
                    match retry_err.raw_os_error() {
                        Some(libc::ENOENT) => return Ok(()),
                        Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                            let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) };
                            if rc != 0 {
                                let uerr = std::io::Error::last_os_error();
                                if uerr.raw_os_error() != Some(libc::ENOENT) {
                                    return Err(SnapshotError::Io(uerr));
                                }
                            }
                            return Ok(());
                        }
                        _ => return Err(SnapshotError::Io(retry_err)),
                    }
                }
            }
            _ => return Err(SnapshotError::Io(err)),
        }
    }

    let child_fd = OwnedUnixFd(child_raw);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(child_fd.0, &mut st) } != 0 {
        return Err(SnapshotError::Io(std::io::Error::last_os_error()));
    }
    let perm_bits = (st.st_mode & 0o777) as u32;
    if (perm_bits & 0o700) != 0o700 {
        let new_mode = (perm_bits | 0o700) as libc::mode_t;
        if unsafe { libc::fchmod(child_fd.0, new_mode) } != 0 {
            return Err(SnapshotError::Io(std::io::Error::last_os_error()));
        }
    }

    remove_dir_contents_fd_unix(child_fd, depth + 1)?;

    let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(SnapshotError::Io(err));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn remove_dir_contents_fd_unix(dir_fd: OwnedUnixFd, depth: usize) -> Result<(), SnapshotError> {
    if depth > MAX_WALK_DEPTH {
        return Err(SnapshotError::LimitExceeded(format!(
            "directory removal depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH})"
        )));
    }

    let raw = dir_fd.into_raw();
    let dir_ptr = unsafe { libc::fdopendir(raw) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(raw);
        }
        return Err(SnapshotError::Io(err));
    }
    let dir = OwnedUnixDir(dir_ptr);

    let mut child_names = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(dir.0) };
        if entry.is_null() {
            break;
        }
        let c_name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = c_name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        child_names.push(c_name.to_owned());
    }

    let fd = unsafe { libc::dirfd(dir.0) };
    for child_name in &child_names {
        remove_entry_at_unix(fd, child_name, depth)?;
    }

    Ok(())
}

#[cfg(not(unix))]
fn remove_dir_all_force_non_unix(root: &Path, start_depth: usize) -> Result<(), SnapshotError> {
    enum RmWork {
        Visit(PathBuf, usize),
        RemoveDir(PathBuf),
    }

    let mut stack = vec![RmWork::Visit(root.to_path_buf(), start_depth)];
    while let Some(work) = stack.pop() {
        match work {
            RmWork::RemoveDir(dir) => {
                fs::remove_dir(&dir)?;
            }
            RmWork::Visit(path, depth) => {
                if depth > MAX_WALK_DEPTH {
                    return Err(SnapshotError::LimitExceeded(format!(
                        "directory removal depth exceeded MAX_WALK_DEPTH ({MAX_WALK_DEPTH})"
                    )));
                }

                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(SnapshotError::Io(e)),
                };

                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    use windows_sys::Win32::Storage::FileSystem::{
                        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
                    };

                    let attrs = meta.file_attributes();
                    if meta.file_type().is_symlink() || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    {
                        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                            fs::remove_dir(&path)?;
                        } else {
                            fs::remove_file(&path)?;
                        }
                        continue;
                    }
                }

                #[cfg(not(windows))]
                {
                    if meta.file_type().is_symlink() {
                        fs::remove_file(&path)?;
                        continue;
                    }
                }

                if !meta.is_dir() {
                    make_owner_writable_non_unix(&path, &meta)?;
                    fs::remove_file(&path)?;
                    continue;
                }

                make_owner_writable_non_unix(&path, &meta)?;
                let mut children = Vec::new();
                for entry in fs::read_dir(&path)? {
                    let entry = entry?;
                    children.push(entry.path());
                }
                stack.push(RmWork::RemoveDir(path));
                for child in children.into_iter().rev() {
                    stack.push(RmWork::Visit(child, depth + 1));
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)] // Windows-only: clears DOS FILE_ATTRIBUTE_READONLY so deletion succeeds
fn make_owner_writable_non_unix(path: &Path, meta: &fs::Metadata) -> Result<(), SnapshotError> {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

/// Ensures `dir` exists and has `0700` permissions on Unix.
pub fn ensure_dir_private(dir: &Path) -> Result<(), SnapshotError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(dir.to_path_buf()));
        }
        if !meta.is_dir() {
            return Err(SnapshotError::InvalidState(format!(
                "expected directory at '{}', found non-directory",
                dir.display()
            )));
        }
        set_mode_if_unix(dir, 0o700)?;
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        set_mode_if_unix(dir, 0o700)?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }

    Ok(())
}

/// Rejects `path` if it exists and is a symbolic link (or Windows reparse point).
pub fn reject_if_symlink(path: &Path) -> Result<(), SnapshotError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && is_symlink_or_reparse(&meta)
    {
        return Err(SnapshotError::SymlinkEscape(path.to_path_buf()));
    }
    Ok(())
}

/// Returns `true` if `meta` represents a symlink (Unix/Windows) or a Windows NTFS reparse point
/// (such as a directory junction / mount point).
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) fn open_private_rw_file(path: &Path) -> Result<File, SnapshotError> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    set_fd_mode_if_unix(&f, 0o600)?;
    Ok(f)
}

pub(crate) fn open_private_truncate_file(path: &Path) -> Result<File, SnapshotError> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts.open(path)?;
    set_fd_mode_if_unix(&f, 0o600)?;
    Ok(f)
}

pub(crate) fn set_fd_mode_if_unix(file: &File, mode: u32) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, mode);
    }
    Ok(())
}

pub(crate) fn set_mode_if_unix(path: &Path, mode: u32) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn project_state_paths_are_deterministic_and_isolated() {
        let tmp = tempdir().unwrap();
        let state = tmp.path().join("state");
        let ws = tmp.path().join("my-repo");
        fs::create_dir_all(&ws).unwrap();

        let p1 = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
        let p2 = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.project_id.len(), 32);
        assert!(!p1.project_dir.starts_with(&ws));
        assert!(!p1.staging_root.starts_with(&ws));

        p1.ensure_dirs().unwrap();
        assert!(p1.cas_dir.is_dir());
        assert!(p1.snapshots_root.is_dir());
        assert!(p1.quarantine_root.is_dir());
        assert!(p1.agent_home_root.is_dir());
        assert!(p1.staging_root.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p1.project_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Session ID validation rejects traversal
        assert!(p1.session_staging_dir("../escape").is_err());
        assert!(p1.session_staging_dir("a/b").is_err());
        assert!(p1.session_staging_dir("").is_err());
        assert!(p1.session_staging_dir("sess_2026-01").is_ok());
    }

    #[test]
    fn remove_dir_all_force_handles_readonly_pack_files_and_does_not_follow_symlinks() {
        let tmp = tempdir().unwrap();
        let victim = tmp.path().join("outside.txt");
        fs::write(&victim, b"precious").unwrap();

        let target = tmp.path().join("staged");
        let pack_dir = target.join(".git/objects/pack");
        fs::create_dir_all(&pack_dir).unwrap();
        let pack_file = pack_dir.join("pack-123.idx");
        fs::write(&pack_file, b"readonly-pack").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::os::unix::fs::symlink(&victim, target.join("escape_link")).unwrap();
            fs::set_permissions(&pack_file, fs::Permissions::from_mode(0o444)).unwrap();
            fs::set_permissions(&pack_dir, fs::Permissions::from_mode(0o555)).unwrap();
        }

        remove_dir_all_force(&target).unwrap();
        assert!(!target.exists());
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }
}
