use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Magic number for Btrfs filesystems (`linux/magic.h`: `BTRFS_SUPER_MAGIC`).
const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// Runtime-detected Linux kernel sandboxing capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxCapabilities {
    pub kernel_release: String,
    pub landlock_abi: Option<u32>,
    pub userns_available: bool,
    pub userns_error: Option<String>,
    pub seccomp_available: bool,
}

/// Probes real Linux kernel capabilities dynamically at runtime (never trusts `uname -r` for ABI).
pub fn probe_capabilities() -> LinuxCapabilities {
    let kernel_release = probe_kernel_release();
    let landlock_abi = probe_landlock_abi();
    let seccomp_available = probe_seccomp_available();
    let (userns_available, userns_error) = probe_userns();

    LinuxCapabilities {
        kernel_release,
        landlock_abi,
        userns_available,
        userns_error,
        seccomp_available,
    }
}

/// Queries the running kernel's Landlock ABI version via `LANDLOCK_CREATE_RULESET_VERSION`.
pub fn probe_landlock_abi() -> Option<u32> {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` is a read-only
    // kernel capability query defined by the Linux Landlock UAPI.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret >= 1 {
        u32::try_from(ret).ok()
    } else {
        None
    }
}

/// Returns `true` if `path` resides on a Btrfs filesystem (`statfs` `f_type == 0x9123683e`).
pub fn is_btrfs(path: &Path) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `libc::statfs` is plain-old-data and zero-initialization is valid.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `st` is a valid out-pointer.
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return false;
    }
    (st.f_type as u64) == BTRFS_SUPER_MAGIC
}

fn probe_kernel_release() -> String {
    // SAFETY: `libc::utsname` is plain-old-data and zero-initialization is valid.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a valid writable `utsname` buffer.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return "unknown".to_string();
    }
    // SAFETY: `uname` NUL-terminates `uts.release`.
    let cstr = unsafe { CStr::from_ptr(uts.release.as_ptr()) };
    cstr.to_string_lossy().into_owned()
}

fn probe_seccomp_available() -> bool {
    // SAFETY: `PR_GET_SECCOMP` takes no pointer arguments and queries current seccomp support.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) != -1 }
}

/// Safely tests full Tier 1 unprivileged namespace setup (`CLONE_NEWUSER | CLONE_NEWNET |
/// CLONE_NEWNS | CLONE_NEWPID` + `setgroups=deny` + `uid_map`/`gid_map` + `MS_PRIVATE`)
/// inside a short-lived forked child process.
///
/// Accurately detects Ubuntu 24.04 `kernel.apparmor_restrict_unprivileged_userns=1` and
/// container/sysctl restrictions without mutating the parent process namespaces.
fn probe_userns() -> (bool, Option<String>) {
    // Pre-format uid/gid map payloads BEFORE fork so the probe child does zero heap allocations.
    // SAFETY: `geteuid` and `getegid` are always safe.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is always safe.
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");

    let mut pipe_fds = [-1i32; 2];
    // SAFETY: `pipe_fds` is a valid 2-element array.
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return (
            false,
            Some(format!("pipe2 failed: {}", std::io::Error::last_os_error())),
        );
    }

    // SAFETY: The child executes only async-signal-safe syscalls and exits via `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        return (false, Some(format!("fork probe child failed: {err}")));
    }

    if pid == 0 {
        // Child probe: strictly async-signal-safe syscalls only!
        unsafe {
            libc::close(pipe_fds[0]);
            // Ensure /proc/self/{setgroups,uid_map,gid_map} are owned by our UID even if
            // the parent supervisor already set PR_SET_DUMPABLE=0 earlier in this process.
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
        }

        let flags =
            libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
        // SAFETY: `unshare` with namespace flags is async-signal-safe.
        if unsafe { libc::unshare(flags) } != 0 {
            report_probe_err(pipe_fds[1], 1, last_errno());
            unsafe { libc::_exit(1) };
        }

        if let Err(err) = write_proc_bytes(c"/proc/self/setgroups", b"deny")
            && err != libc::ENOENT
        {
            report_probe_err(pipe_fds[1], 2, err);
            unsafe { libc::_exit(2) };
        }

        if let Err(err) = write_proc_bytes(c"/proc/self/uid_map", uid_map.as_bytes()) {
            report_probe_err(pipe_fds[1], 3, err);
            unsafe { libc::_exit(3) };
        }

        if let Err(err) = write_proc_bytes(c"/proc/self/gid_map", gid_map.as_bytes()) {
            report_probe_err(pipe_fds[1], 4, err);
            unsafe { libc::_exit(4) };
        }

        // Verify mount namespace privileges (catches Ubuntu 24.04 AppArmor userns confinement
        // AND restrictive container runtimes where mounting tmpfs or private /proc is blocked!).
        // SAFETY: Valid NUL-terminated path and mount flags.
        let rc = unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            report_probe_err(pipe_fds[1], 5, last_errno());
            unsafe { libc::_exit(5) };
        }

        // Verify tmpfs mount on `/tmp` succeeds inside the private mount namespace.
        // SAFETY: Valid NUL-terminated C strings.
        let rc = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                c"/tmp".as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                c"mode=0755,size=1m".as_ptr().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            report_probe_err(pipe_fds[1], 6, last_errno());
            unsafe { libc::_exit(6) };
        }

        // Fork a grandchild into `CLONE_NEWPID` as PID 1 and verify mounting private `/proc`
        // succeeds (detects Docker/container masked `/proc/*` overmounts where Tier 1 fails).
        // SAFETY: Grandchild calls only async-signal-safe syscalls and exits via `_exit`.
        let gpid = unsafe { libc::fork() };
        if gpid < 0 {
            report_probe_err(pipe_fds[1], 7, last_errno());
            unsafe { libc::_exit(7) };
        }
        if gpid == 0 {
            // SAFETY: Valid NUL-terminated C strings.
            let rc = unsafe {
                libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                report_probe_err(pipe_fds[1], 8, last_errno());
                unsafe { libc::_exit(8) };
            }
            unsafe {
                libc::close(pipe_fds[1]);
                libc::_exit(0);
            }
        }

        unsafe {
            libc::close(pipe_fds[1]);
        }
        let mut gstatus: libc::c_int = 0;
        loop {
            // SAFETY: `gpid` is our direct child.
            let wrc = unsafe { libc::waitpid(gpid, &mut gstatus, 0) };
            if wrc < 0 && last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        let exit_code = if libc::WIFEXITED(gstatus) {
            libc::WEXITSTATUS(gstatus)
        } else {
            8
        };
        unsafe { libc::_exit(exit_code) };
    }

    // Parent
    unsafe {
        libc::close(pipe_fds[1]);
    }

    let mut err_buf = [0u8; 8];
    let mut read_total = 0usize;
    while read_total < err_buf.len() {
        // SAFETY: `err_buf` slice is valid for the requested length.
        let n = unsafe {
            libc::read(
                pipe_fds[0],
                err_buf[read_total..].as_mut_ptr().cast::<libc::c_void>(),
                err_buf.len() - read_total,
            )
        };
        if n < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        read_total += n as usize;
    }
    unsafe {
        libc::close(pipe_fds[0]);
    }

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid` is our direct child and `status` is a valid out-pointer.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 && last_errno() == libc::EINTR {
            continue;
        }
        break;
    }

    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return (true, None);
    }

    if read_total == 8 {
        let step = u32::from_ne_bytes([err_buf[0], err_buf[1], err_buf[2], err_buf[3]]);
        let errno = i32::from_ne_bytes([err_buf[4], err_buf[5], err_buf[6], err_buf[7]]);
        let step_name = match step {
            1 => "unshare(CLONE_NEWUSER|NEWNET|NEWNS|NEWPID)",
            2 => "write /proc/self/setgroups",
            3 => "write /proc/self/uid_map",
            4 => "write /proc/self/gid_map",
            5 => "mount(MS_REC|MS_PRIVATE)",
            6 => "mount(tmpfs, /tmp)",
            7 => "fork(CLONE_NEWPID probe)",
            8 => "mount(proc, /proc)",
            _ => "unknown probe step",
        };
        let os_err = std::io::Error::from_raw_os_error(errno);
        (false, Some(format!("{step_name} failed: {os_err}")))
    } else {
        (
            false,
            Some(format!("userns probe exited abnormally (status={status})")),
        )
    }
}

fn write_proc_bytes(path: &CStr, data: &[u8]) -> Result<(), i32> {
    // SAFETY: `path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `data` pointer is valid for `data.len()` bytes.
    let written = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
    let err = if written < 0 { last_errno() } else { 0 };
    unsafe {
        libc::close(fd);
    }
    if written < 0 {
        Err(err)
    } else if (written as usize) != data.len() {
        Err(libc::EIO)
    } else {
        Ok(())
    }
}

fn report_probe_err(fd: libc::c_int, step: u32, errno: i32) {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&step.to_ne_bytes());
    buf[4..8].copy_from_slice(&errno.to_ne_bytes());
    // SAFETY: `buf` is a valid 8-byte stack buffer.
    let _ = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
}

pub(crate) fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local errno pointer on Linux.
    unsafe { *libc::__errno_location() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_returns_kernel_release_and_seccomp() {
        let caps = probe_capabilities();
        assert!(!caps.kernel_release.is_empty());
        assert_ne!(caps.kernel_release, "unknown");
        assert!(caps.seccomp_available);
    }

    #[test]
    fn is_btrfs_handles_invalid_and_proc_paths() {
        assert!(!is_btrfs(Path::new("/proc")));
        assert!(!is_btrfs(Path::new("/nonexistent-cagebox-path-xyz")));
    }
}
