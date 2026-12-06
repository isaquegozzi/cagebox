//! Dedicated macOS PTY proxy (`openpty` + `setsid` + `TIOCSCTTY`) isolating interactive
//! sandboxed children from the host controlling TTY (`EXP-010`, `EXP-036`, neutralizes `TIOCSTI`).
#![cfg(target_os = "macos")]

use crate::error::MacosSandboxError;
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

/// RAII wrapper around an allocated macOS PTY master/slave pair with `FD_CLOEXEC`
/// and the exact kernel-assigned slave device path (e.g. `/dev/ttys012`).
pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
    slave_path: PathBuf,
}

impl PtyPair {
    /// Allocates a new PTY master/slave pair via `openpty(3)`, marks both FDs `FD_CLOEXEC`,
    /// and resolves the exact slave TTY path via `ttyname_r(3)` (`CRIT-01`).
    pub fn open(initial_winsize: Option<libc::winsize>) -> Result<Self, MacosSandboxError> {
        let mut master_raw: libc::c_int = -1;
        let mut slave_raw: libc::c_int = -1;
        let mut ws = initial_winsize.unwrap_or(libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });

        let rc = unsafe {
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut ws,
            )
        };
        if rc != 0 {
            return Err(MacosSandboxError::PtyFailed(format!(
                "openpty failed: {}",
                io::Error::last_os_error()
            )));
        }

        // Immediately wrap raw FDs in OwnedFd so any subsequent error cannot leak descriptors.
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        set_cloexec(master.as_raw_fd())?;
        set_cloexec(slave.as_raw_fd())?;

        let slave_path = resolve_tty_path(slave.as_raw_fd())?;

        Ok(Self {
            master,
            slave,
            slave_path,
        })
    }

    /// Returns the exact kernel device path of the allocated PTY slave (e.g. `/dev/ttys012`).
    pub fn slave_path(&self) -> &Path {
        &self.slave_path
    }

    /// Consumes `self`, returning `(master, slave, slave_path)` so callers can drop `slave`
    /// in the parent immediately after spawning the child.
    pub fn into_parts(self) -> (OwnedFd, OwnedFd, PathBuf) {
        (self.master, self.slave, self.slave_path)
    }

    /// Configures `cmd` so its stdin/stdout attach to this PTY's slave end, and registers a
    /// `pre_exec` hook that calls `setsid()` + `ioctl(TIOCSCTTY)` so the child runs in a fresh
    /// session/process group with ONLY this isolated slave PTY as its controlling terminal.
    pub fn configure_command(&self, cmd: &mut Command) -> Result<(), MacosSandboxError> {
        let slave_in = self
            .slave
            .try_clone()
            .map_err(|e| MacosSandboxError::PtyFailed(format!("dup PTY slave for stdin: {e}")))?;
        let slave_out = self
            .slave
            .try_clone()
            .map_err(|e| MacosSandboxError::PtyFailed(format!("dup PTY slave for stdout: {e}")))?;

        cmd.stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out));

        // SAFETY: `setsid`, `ioctl(TIOCSCTTY)`, `getpid`, and `tcsetpgrp` are async-signal-safe.
        let pre_exec_hook = || {
            let pid = unsafe { libc::setsid() };
            if pid == -1 {
                return Err(io::Error::last_os_error());
            }
            let tiocsctty_arg: libc::c_int = 0;
            if unsafe {
                libc::ioctl(
                    libc::STDIN_FILENO,
                    libc::c_ulong::from(libc::TIOCSCTTY),
                    tiocsctty_arg,
                )
            } == -1
            {
                return Err(io::Error::last_os_error());
            }
            // Make child foreground process group of its isolated PTY so ECHO/TIOCSTI never SIGTTOU-stops it.
            let _ = unsafe { libc::tcsetpgrp(libc::STDIN_FILENO, pid) };
            Ok(())
        };
        unsafe {
            cmd.pre_exec(pre_exec_hook);
        }

        Ok(())
    }
}

fn resolve_tty_path(slave_fd: RawFd) -> Result<PathBuf, MacosSandboxError> {
    let mut name_buf = [0 as libc::c_char; 256];
    let rc = unsafe { libc::ttyname_r(slave_fd, name_buf.as_mut_ptr(), name_buf.len()) };
    if rc != 0 {
        return Err(MacosSandboxError::PtyFailed(format!(
            "ttyname_r failed on PTY slave: {}",
            io::Error::from_raw_os_error(rc)
        )));
    }
    let name = unsafe { CStr::from_ptr(name_buf.as_ptr()) }
        .to_str()
        .map_err(|_| MacosSandboxError::PtyFailed("PTY slave path is not valid UTF-8".into()))?;
    if !name.starts_with("/dev/ttys") {
        return Err(MacosSandboxError::PtyFailed(format!(
            "unexpected macOS PTY slave path '{name}' (expected /dev/ttysNNN)"
        )));
    }
    Ok(PathBuf::from(name))
}

/// Restores the host terminal's original `termios` attributes on drop.
pub struct RawModeGuard {
    fd: RawFd,
    orig: libc::termios,
}

impl RawModeGuard {
    /// Switches `fd` into raw terminal mode, returning a guard that restores `termios` on drop.
    pub fn enter(fd: RawFd) -> Result<Self, MacosSandboxError> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(MacosSandboxError::PtyFailed(format!(
                "tcgetattr failed: {}",
                io::Error::last_os_error()
            )));
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(MacosSandboxError::PtyFailed(format!(
                "tcsetattr(raw) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig) };
    }
}

/// Queries the current terminal window size of `fd`, returning `None` if unavailable.
pub fn query_winsize(fd: RawFd) -> Option<libc::winsize> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        Some(ws)
    } else {
        None
    }
}

/// Spawns a background `poll(2)` I/O relay between host `STDIN`/`STDOUT` and `master`.
///
/// The relay drains all remaining PTY output before terminating when the slave closes or
/// `stop` is signaled, and keeps `TIOCSWINSZ` synchronized with host terminal resizes.
pub fn spawn_stdio_relay(
    master: OwnedFd,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, MacosSandboxError> {
    thread::Builder::new()
        .name("cagebox-macos-pty-relay".into())
        .spawn(move || {
            relay_loop(master, stop);
        })
        .map_err(|e| MacosSandboxError::PtyFailed(format!("spawn PTY relay thread: {e}")))
}

fn relay_loop(master: OwnedFd, stop: Arc<AtomicBool>) {
    let master_raw = master.as_raw_fd();
    let mut last_ws = query_winsize(libc::STDIN_FILENO);
    let mut buf = [0u8; 4096];
    let mut stdin_open = true;

    loop {
        if let Some(ws) = query_winsize(libc::STDIN_FILENO)
            && last_ws.is_none_or(|prev| prev.ws_row != ws.ws_row || prev.ws_col != ws.ws_col)
        {
            let _ = unsafe { libc::ioctl(master_raw, libc::TIOCSWINSZ, &ws) };
            last_ws = Some(ws);
        }

        let mut fds = [
            libc::pollfd {
                fd: master_raw,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if stdin_open { libc::STDIN_FILENO } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 25) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            continue;
        }

        // Drain child PTY master -> host STDOUT first so buffered output is never lost on HUP.
        if (fds[0].revents & libc::POLLIN) != 0 {
            let n = unsafe { libc::read(master_raw, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                let _ = write_all_fd(libc::STDOUT_FILENO, &buf[..n as usize]);
            } else {
                break;
            }
        } else if (fds[0].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }

        // Forward host STDIN -> child PTY master.
        if stdin_open && (fds[1].revents & libc::POLLIN) != 0 {
            let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                if write_all_fd(master_raw, &buf[..n as usize]).is_err() {
                    break;
                }
            } else {
                stdin_open = false;
            }
        } else if stdin_open && (fds[1].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            stdin_open = false;
        }
    }
}

fn set_cloexec(fd: RawFd) -> Result<(), MacosSandboxError> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(MacosSandboxError::PtyFailed(format!(
            "fcntl(F_GETFD) failed: {}",
            io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(MacosSandboxError::PtyFailed(format!(
            "fcntl(F_SETFD, FD_CLOEXEC) failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if written < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "zero-byte write to fd",
            ));
        }
        data = &data[written as usize..];
    }
    Ok(())
}
