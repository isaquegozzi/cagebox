use crate::error::LinuxSandboxError;
use crate::probe::last_errno;
use cagebox_policy::{ChildControlHandle, SandboxSpec};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Failure stage tags reported back from child processes over the `O_CLOEXEC` status pipe.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStage {
    Unshare = 1,
    UidGidMap = 2,
    MountSetup = 3,
    LoopbackUp = 4,
    ProxySocket = 5,
    ScmRights = 6,
    ForkPid1 = 7,
    MountProc = 8,
    PtyAttach = 9,
    Chdir = 10,
    Landlock = 11,
    Seccomp = 12,
    Execve = 13,
    Subreaper = 14,
}

const PROXY_ENV_KEYS: [&[u8]; 6] = [
    b"HTTP_PROXY",
    b"HTTPS_PROXY",
    b"http_proxy",
    b"https_proxy",
    b"ALL_PROXY",
    b"all_proxy",
];

/// Pre-allocated child `execve` command, argv, and working directory (zero heap allocations post-`fork`).
pub struct PreparedCommand {
    pub exec_path_buf: PathBuf,
    pub exec_path: CString,
    pub _argv_storage: Vec<CString>,
    pub argv_ptrs: Vec<*const libc::c_char>,
    pub working_dir: CString,
}

impl PreparedCommand {
    pub fn prepare(spec: &SandboxSpec) -> Result<Self, LinuxSandboxError> {
        let exec_path_buf = resolve_executable(&spec.command, &spec.env)?;
        let exec_path = path_to_cstring(&exec_path_buf)?;

        let mut argv_storage = Vec::with_capacity(1 + spec.args.len());
        argv_storage.push(
            CString::new(spec.command.as_bytes()).map_err(|_| {
                LinuxSandboxError::ExecFailed("command name contains NUL byte".into())
            })?,
        );
        for arg in &spec.args {
            argv_storage.push(CString::new(arg.as_bytes()).map_err(|_| {
                LinuxSandboxError::ExecFailed("command argument contains NUL byte".into())
            })?);
        }

        let mut argv_ptrs = Vec::with_capacity(argv_storage.len() + 1);
        for a in &argv_storage {
            argv_ptrs.push(a.as_ptr());
        }
        argv_ptrs.push(std::ptr::null());

        let working_dir = path_to_cstring(&spec.working_dir)?;

        Ok(Self {
            exec_path_buf,
            exec_path,
            _argv_storage: argv_storage,
            argv_ptrs,
            working_dir,
        })
    }
}

/// Pre-allocated `envp` table with in-place mutable proxy URL slots so Tier 1 can stamp the
/// ephemeral `SCM_RIGHTS` proxy port AFTER `fork()` with ZERO heap allocations.
pub struct PreparedEnv {
    fixed_vars: Vec<CString>,
    proxy_bufs: [[u8; 64]; 6],
    ptrs: Vec<*const libc::c_char>,
}

impl PreparedEnv {
    pub fn prepare(env: &BTreeMap<String, String>) -> Result<Self, LinuxSandboxError> {
        let mut fixed_vars = Vec::with_capacity(env.len() + 2);
        for (k, v) in env {
            let upper = k.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            ) {
                continue;
            }
            let entry = format!("{k}={v}");
            let cstr = CString::new(entry.as_bytes()).map_err(|_| {
                LinuxSandboxError::ExecFailed(format!(
                    "environment variable '{k}' contains NUL byte"
                ))
            })?;
            fixed_vars.push(cstr);
        }

        fixed_vars.push(
            CString::new("NO_PROXY=127.0.0.1,localhost")
                .map_err(|_| LinuxSandboxError::ExecFailed("invalid NO_PROXY".into()))?,
        );
        fixed_vars.push(
            CString::new("no_proxy=127.0.0.1,localhost")
                .map_err(|_| LinuxSandboxError::ExecFailed("invalid no_proxy".into()))?,
        );

        let ptrs = vec![std::ptr::null(); fixed_vars.len() + PROXY_ENV_KEYS.len() + 1];
        let mut prepared = Self {
            fixed_vars,
            proxy_bufs: [[0u8; 64]; 6],
            ptrs,
        };
        prepared.rebuild_ptrs_noalloc(0);
        Ok(prepared)
    }

    /// Writes `HTTP_PROXY=http://127.0.0.1:<port>` (and lowercase/`HTTPS`/`ALL` variants) into
    /// pre-allocated buffers and updates `envp` pointers in-place.
    ///
    /// Strictly async-signal-safe: performs ZERO heap allocations.
    pub fn set_proxy_port_noalloc(&mut self, port: u16) {
        self.rebuild_ptrs_noalloc(port);
    }

    pub fn envp_ptr(&self) -> *const *const libc::c_char {
        self.ptrs.as_ptr()
    }

    fn rebuild_ptrs_noalloc(&mut self, port: u16) {
        let mut idx = 0usize;
        for var in &self.fixed_vars {
            self.ptrs[idx] = var.as_ptr();
            idx += 1;
        }

        if port > 0 {
            let mut digits = [0u8; 5];
            let digit_len = format_u16_decimal(port, &mut digits);
            const PREFIX: &[u8] = b"=http://127.0.0.1:";

            for (slot, key) in self.proxy_bufs.iter_mut().zip(PROXY_ENV_KEYS.iter()) {
                let mut pos = 0usize;
                slot[pos..pos + key.len()].copy_from_slice(key);
                pos += key.len();
                slot[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
                pos += PREFIX.len();
                slot[pos..pos + digit_len].copy_from_slice(&digits[..digit_len]);
                pos += digit_len;
                slot[pos] = 0;
                self.ptrs[idx] = slot.as_ptr().cast::<libc::c_char>();
                idx += 1;
            }
        }

        self.ptrs[idx] = std::ptr::null();
    }
}

/// Formats `val` in base-10 into `out` and returns the byte count (1..=5). Zero allocations.
pub fn format_u16_decimal(mut val: u16, out: &mut [u8; 5]) -> usize {
    if val == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 5];
    let mut len = 0usize;
    while val > 0 {
        tmp[len] = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    for i in 0..len {
        out[i] = tmp[len - 1 - i];
    }
    len
}

pub fn path_to_cstring(path: &Path) -> Result<CString, LinuxSandboxError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        LinuxSandboxError::ExecFailed(format!("path contains interior NUL: {}", path.display()))
    })
}

/// Resolves `command` against `env["PATH"]` (or directly if it contains `/`) BEFORE `fork()`.
pub fn resolve_executable(
    command: &str,
    env: &BTreeMap<String, String>,
) -> Result<PathBuf, LinuxSandboxError> {
    if command.is_empty() {
        return Err(LinuxSandboxError::ExecFailed("empty command".into()));
    }

    if command.contains('/') {
        let p = PathBuf::from(command);
        if is_executable_file(&p) {
            return Ok(p);
        }
        return Err(LinuxSandboxError::ExecFailed(format!(
            "command '{}' does not exist or is not executable",
            p.display()
        )));
    }

    let path_var = env
        .get("PATH")
        .map(String::as_str)
        .unwrap_or("/usr/local/bin:/usr/bin:/bin");

    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(command);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }

    Err(LinuxSandboxError::ExecFailed(format!(
        "command '{command}' not found in sanitized PATH ({path_var})"
    )))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path.
    unsafe { libc::access(cpath.as_ptr(), libc::X_OK) == 0 }
}

/// Moves `fd` to an unused descriptor `>= 3` with `FD_CLOEXEC` if `fd < 3`.
///
/// Prevents `dup2(..., 0/1/2)` during PTY attachment from clobbering status pipes or PTY FDs.
/// Strictly async-signal-safe.
pub fn ensure_fd_ge_3(fd: i32) -> Result<i32, i32> {
    if fd >= 3 {
        return Ok(fd);
    }
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates `fd` onto the lowest available fd >= 3 with FD_CLOEXEC.
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if new_fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `fd` has been duplicated onto `new_fd`.
    unsafe {
        libc::close(fd);
    }
    Ok(new_fd)
}

/// Creates a `pipe2(O_CLOEXEC)` pair `(read_fd, write_fd)` ensuring `write_fd >= 3`.
pub fn create_cloexec_pipe() -> Result<(i32, i32), LinuxSandboxError> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(LinuxSandboxError::Io(std::io::Error::last_os_error()));
    }
    let wr = match ensure_fd_ge_3(fds[1]) {
        Ok(fd) => fd,
        Err(errno) => {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err(LinuxSandboxError::Io(std::io::Error::from_raw_os_error(
                errno,
            )));
        }
    };
    Ok((fds[0], wr))
}

/// Writes an 8-byte `(stage, errno)` record to the child status pipe (async-signal-safe).
pub fn write_stage_error(fd: i32, stage: ChildStage, errno: i32) {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&(stage as u32).to_ne_bytes());
    buf[4..8].copy_from_slice(&errno.to_ne_bytes());
    let _ = write_all_fd(fd, &buf);
}

/// Reads an optional 8-byte `(stage, errno)` failure payload from the child status pipe.
/// Returns `None` on clean EOF (meaning `execve` succeeded and closed the `O_CLOEXEC` pipe).
pub fn read_stage_error(fd: i32) -> Option<(u32, i32)> {
    let mut buf = [0u8; 8];
    let mut total = 0usize;
    while total < buf.len() {
        // SAFETY: `buf` slice is valid for the remaining bytes.
        let n = unsafe {
            libc::read(
                fd,
                buf[total..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - total,
            )
        };
        if n < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    if total == 8 {
        let stage = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let errno = i32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some((stage, errno))
    } else {
        None
    }
}

/// Converts a child `(stage, errno)` into the appropriate `LinuxSandboxError`.
pub fn stage_error_to_sandbox_error(stage: u32, errno: i32) -> LinuxSandboxError {
    let os_err = std::io::Error::from_raw_os_error(errno);
    match stage {
        1 => LinuxSandboxError::NamespaceSetupFailed(format!("unshare failed: {os_err}")),
        2 => LinuxSandboxError::NamespaceSetupFailed(format!(
            "uid_map/gid_map setup failed: {os_err}"
        )),
        3 => LinuxSandboxError::NamespaceSetupFailed(format!(
            "mount namespace setup failed: {os_err}"
        )),
        4 => {
            LinuxSandboxError::NamespaceSetupFailed(format!("bring up private lo failed: {os_err}"))
        }
        5 => LinuxSandboxError::ScmRightsFailed(format!(
            "create netns proxy listener failed: {os_err}"
        )),
        6 => LinuxSandboxError::ScmRightsFailed(format!("SCM_RIGHTS handoff failed: {os_err}")),
        7 => LinuxSandboxError::NamespaceSetupFailed(format!("fork PID 1 child failed: {os_err}")),
        8 => {
            LinuxSandboxError::NamespaceSetupFailed(format!("mount private /proc failed: {os_err}"))
        }
        9 => LinuxSandboxError::PtyFailed(format!("attach PTY slave failed: {os_err}")),
        10 => LinuxSandboxError::ExecFailed(format!("chdir working_dir failed: {os_err}")),
        11 => LinuxSandboxError::NamespaceSetupFailed(format!(
            "Landlock restrict_self failed: {os_err}"
        )),
        12 => LinuxSandboxError::SeccompFailed(format!("seccomp-bpf install failed: {os_err}")),
        13 => LinuxSandboxError::ExecFailed(format!("execve failed: {os_err}")),
        14 => LinuxSandboxError::NamespaceSetupFailed(format!(
            "PR_SET_CHILD_SUBREAPER failed: {os_err}"
        )),
        _ => LinuxSandboxError::ExecFailed(format!("child failed at stage {stage}: {os_err}")),
    }
}

/// Closes every file descriptor >= 3 except `keep_fd` (which should have `O_CLOEXEC` set).
///
/// Strictly async-signal-safe: uses `close_range(2)` with a bounded fallback loop.
pub fn close_stray_fds(keep_fd: i32) {
    let mut ok = true;
    if keep_fd > 3 {
        // SAFETY: `SYS_close_range` closes `[first, last]` atomically in kernel.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, 3u32, (keep_fd - 1) as u32, 0u32) };
        if rc != 0 {
            ok = false;
        }
    }
    let start_hi = if keep_fd >= 3 {
        (keep_fd as u32).saturating_add(1)
    } else {
        3u32
    };
    if ok {
        // SAFETY: `SYS_close_range` closes `[start_hi, u32::MAX]`.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, start_hi, u32::MAX, 0u32) };
        if rc == 0 {
            return;
        }
    }

    // Fallback when `close_range` is unavailable (cap at 65_536 rather than truncating to 4096).
    // SAFETY: `sysconf(_SC_OPEN_MAX)` is async-signal-safe.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let max_fd = if limit <= 3 {
        4096
    } else if limit > 65_536 {
        65_536
    } else {
        limit as i32
    };
    for fd in 3..max_fd {
        if fd != keep_fd {
            // SAFETY: closing unused descriptors is safe; EBADF is ignored.
            unsafe {
                libc::close(fd);
            }
        }
    }
}

/// Async-signal-safe `write_all` loop handling `EINTR`.
pub fn write_all_fd(fd: i32, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        // SAFETY: `data` is valid for `data.len()` bytes.
        let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(libc::EIO);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// RAII guard guaranteeing [`ChildControlHandle::mark_exited`] is always invoked on normal exit,
/// error return, or panic so subsequent control signals never target recycled PIDs.
pub struct ControlExitGuard<'a> {
    control: Option<&'a ChildControlHandle>,
}

impl<'a> ControlExitGuard<'a> {
    pub fn new(control: Option<&'a ChildControlHandle>) -> Self {
        Self { control }
    }

    pub fn mark_exited_now(&mut self) {
        if let Some(ctrl) = self.control.take() {
            ctrl.mark_exited();
        }
    }
}

impl Drop for ControlExitGuard<'_> {
    fn drop(&mut self) {
        self.mark_exited_now();
    }
}

/// Registers a sandboxed child PID and its dedicated process group ID on `control`.
///
/// Guarantees that the host supervisor's own PGID is NEVER passed to `register_unix_process`
/// (passing `0` as `pgid` if `child_pid` somehow matched `getpgrp()`), so `kill(-pgid, ...)`
/// can never signal the supervisor process itself.
pub fn register_unix_child_safely(control: Option<&ChildControlHandle>, child_pid: libc::pid_t) {
    let Some(ctrl) = control else {
        return;
    };
    if child_pid <= 1 {
        return;
    }
    // SAFETY: `getpgrp` takes no pointers and is always safe.
    let supervisor_pgid = unsafe { libc::getpgrp() };
    let safe_pgid = if child_pid != supervisor_pgid {
        child_pid as u32
    } else {
        0
    };
    ctrl.register_unix_process(child_pid as u32, safe_pgid);
}

/// Reads a 4-byte native-endian `libc::pid_t` sent over a status pipe (retrying on `EINTR`).
pub fn read_pid_from_pipe(fd: i32) -> Option<libc::pid_t> {
    let mut buf = [0u8; std::mem::size_of::<libc::pid_t>()];
    let mut total = 0usize;
    while total < buf.len() {
        // SAFETY: `buf` slice is valid for the remaining bytes.
        let n = unsafe {
            libc::read(
                fd,
                buf[total..].as_mut_ptr().cast::<libc::c_void>(),
                buf.len() - total,
            )
        };
        if n < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    if total == buf.len() {
        let pid = libc::pid_t::from_ne_bytes(buf);
        if pid > 1 { Some(pid) } else { None }
    } else {
        None
    }
}

/// Waits for `pid` retrying on `EINTR` and extracts a normalized Unix exit code.
pub fn wait_for_child_exit_code(pid: libc::pid_t) -> Result<i32, LinuxSandboxError> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our child and `status` is a valid out-pointer.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(LinuxSandboxError::Io(std::io::Error::from_raw_os_error(
                err,
            )));
        }
        break;
    }
    Ok(status_to_exit_code(status))
}

pub fn status_to_exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// Collects regular files under `workspace_dir` that match `deny_globs` and NOT `allow_globs`
/// (used in Linux Tier 1 `live` mode to bind-mount read-only `/dev/null` over workspace secrets).
pub fn collect_live_masked_files(
    workspace_dir: &Path,
    deny_globs: &[String],
    allow_globs: &[String],
) -> Result<Vec<CString>, LinuxSandboxError> {
    let mut masked = Vec::new();
    let mut stack = vec![workspace_dir.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            let Ok(rel) = path.strip_prefix(workspace_dir) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if ft.is_dir() {
                // Skip `.git`, `node_modules`, and `target` at ANY nesting depth (`MED-07`).
                let fname = entry.file_name();
                if fname == ".git" || fname == "node_modules" || fname == "target" {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                let denied = deny_globs
                    .iter()
                    .any(|pat| glob_matches_rel_path(pat, &rel_str));
                let allowed = allow_globs
                    .iter()
                    .any(|pat| glob_matches_rel_path(pat, &rel_str));
                if denied && !allowed {
                    masked.push(path_to_cstring(&path)?);
                }
            }
        }
    }

    masked.sort();
    Ok(masked)
}

/// Case-insensitive glob matcher supporting `*`, `?`, and `**/` over normalized `/` relative paths.
pub fn glob_matches_rel_path(pattern: &str, rel_path: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let path = rel_path.to_ascii_lowercase();

    // If pattern contains no `/`, match against either the full path or the basename
    // (matches `*.pem`, `id_rsa`, `.env`, `.env.*` safely across subdirectories too).
    if !pat.contains('/') {
        let basename = path.rsplit('/').next().unwrap_or(&path);
        return wildcard_match_segment(pat.as_bytes(), path.as_bytes())
            || wildcard_match_segment(pat.as_bytes(), basename.as_bytes());
    }

    let pat_parts: Vec<&str> = pat.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    match_segments(&pat_parts, &path_parts)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            // `**` matches zero or more path segments.
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(p), Some(s)) => {
            wildcard_match_segment(p.as_bytes(), s.as_bytes())
                && match_segments(&pat[1..], &path[1..])
        }
        _ => false,
    }
}

fn wildcard_match_segment(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_u16_decimal_handles_bounds() {
        let mut buf = [0u8; 5];
        for v in [0u16, 1, 9, 10, 80, 443, 8080, 65535] {
            let n = format_u16_decimal(v, &mut buf);
            assert_eq!(std::str::from_utf8(&buf[..n]).expect("utf8"), v.to_string());
        }
    }

    #[test]
    fn glob_matches_env_and_secret_patterns_case_insensitively() {
        assert!(glob_matches_rel_path(".env", ".env"));
        assert!(glob_matches_rel_path(".env", ".ENV"));
        assert!(glob_matches_rel_path("**/.env", "sub/dir/.env"));
        assert!(glob_matches_rel_path("**/.env.*", "sub/.env.local"));
        assert!(glob_matches_rel_path(".env.*", ".env.production"));
        assert!(glob_matches_rel_path(".env.example", ".env.example"));
        assert!(glob_matches_rel_path("*.pem", "certs/server.pem"));
        assert!(!glob_matches_rel_path(".env.example", ".env.local"));
        assert!(!glob_matches_rel_path(".env", "src/main.rs"));
    }

    #[test]
    fn prepared_env_updates_proxy_port_in_place() {
        let mut map = BTreeMap::new();
        map.insert("PATH".into(), "/usr/bin:/bin".into());
        map.insert("HTTP_PROXY".into(), "http://evil:9999".into());
        let mut prep = PreparedEnv::prepare(&map).expect("prepare env");
        prep.set_proxy_port_noalloc(41234);

        let mut collected = Vec::new();
        for &ptr in &prep.ptrs {
            if ptr.is_null() {
                break;
            }
            // SAFETY: pointer belongs to `prep` storage.
            let s = unsafe { std::ffi::CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned();
            collected.push(s);
        }
        assert!(
            collected
                .iter()
                .any(|s| s == "HTTPS_PROXY=http://127.0.0.1:41234")
        );
        assert!(
            collected
                .iter()
                .any(|s| s == "http_proxy=http://127.0.0.1:41234")
        );
        assert!(
            collected
                .iter()
                .any(|s| s == "ALL_PROXY=http://127.0.0.1:41234")
        );
        assert!(
            collected
                .iter()
                .any(|s| s == "NO_PROXY=127.0.0.1,localhost")
        );
        assert!(!collected.iter().any(|s| s.contains("evil")));
    }
}
