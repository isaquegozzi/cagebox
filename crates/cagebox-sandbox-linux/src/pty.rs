use crate::child_util::ensure_fd_ge_3;
use crate::error::LinuxSandboxError;
use crate::probe::last_errno;
use std::ffi::{CStr, OsString};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

/// Isolated POSIX PTY pair allocated on the host before `fork()`.
pub struct PtyPair {
    master_fd: i32,
    slave_fd: i32,
    slave_path: PathBuf,
    stdin_is_tty: bool,
}

impl PtyPair {
    /// Opens a fresh PTY master/slave pair with `O_CLOEXEC` and captures the exact slave path
    /// (e.g. `/dev/pts/7`) so Landlock grants access ONLY to this session's PTY slave.
    pub fn open(stdin_is_tty: bool) -> Result<Self, LinuxSandboxError> {
        // SAFETY: `posix_openpt` opens a fresh PTY master with the requested flags.
        let raw_master =
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if raw_master < 0 {
            return Err(LinuxSandboxError::PtyFailed(format!(
                "posix_openpt failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let master_fd = ensure_fd_ge_3(raw_master).map_err(|errno| {
            LinuxSandboxError::PtyFailed(format!(
                "move PTY master fd >= 3 failed: {}",
                std::io::Error::from_raw_os_error(errno)
            ))
        })?;

        let setup_res = (|| -> Result<(i32, PathBuf), LinuxSandboxError> {
            // SAFETY: `master_fd` is a valid open PTY master descriptor.
            if unsafe { libc::grantpt(master_fd) } != 0 {
                return Err(LinuxSandboxError::PtyFailed(format!(
                    "grantpt failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `master_fd` is a valid open PTY master descriptor.
            if unsafe { libc::unlockpt(master_fd) } != 0 {
                return Err(LinuxSandboxError::PtyFailed(format!(
                    "unlockpt failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let mut name_buf = [0 as libc::c_char; 256];
            // SAFETY: `name_buf` is a writable buffer of length 256.
            if unsafe { libc::ptsname_r(master_fd, name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
                return Err(LinuxSandboxError::PtyFailed(format!(
                    "ptsname_r failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            // SAFETY: `ptsname_r` NUL-terminates `name_buf`.
            let slave_cstr = unsafe { CStr::from_ptr(name_buf.as_ptr()) };
            let slave_path = PathBuf::from(OsString::from_vec(slave_cstr.to_bytes().to_vec()));

            // SAFETY: `slave_cstr` is a valid NUL-terminated path.
            let raw_slave = unsafe {
                libc::open(
                    slave_cstr.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            if raw_slave < 0 {
                return Err(LinuxSandboxError::PtyFailed(format!(
                    "open PTY slave failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let slave_fd = ensure_fd_ge_3(raw_slave).map_err(|errno| {
                LinuxSandboxError::PtyFailed(format!(
                    "move PTY slave fd >= 3 failed: {}",
                    std::io::Error::from_raw_os_error(errno)
                ))
            })?;

            // Propagate initial host window size if stdin is an interactive TTY.
            if stdin_is_tty {
                let _ = sync_winsize(libc::STDIN_FILENO, master_fd, None);
            }

            Ok((slave_fd, slave_path))
        })();

        match setup_res {
            Ok((slave_fd, slave_path)) => Ok(Self {
                master_fd,
                slave_fd,
                slave_path,
                stdin_is_tty,
            }),
            Err(e) => {
                // SAFETY: `master_fd` is owned and open here.
                unsafe {
                    libc::close(master_fd);
                }
                Err(e)
            }
        }
    }

    pub fn master_fd(&self) -> i32 {
        self.master_fd
    }

    pub fn slave_fd(&self) -> i32 {
        self.slave_fd
    }

    /// Exact path of this session's isolated PTY slave (e.g. `/dev/pts/7`).
    pub fn slave_path(&self) -> &Path {
        &self.slave_path
    }

    /// Closes the parent's copy of `slave_fd` after `fork()` and consumes `self` into a running
    /// host-side PTY relay.
    pub fn start_relay(mut self) -> Result<PtyRelay, LinuxSandboxError> {
        if self.slave_fd >= 0 {
            // SAFETY: Parent closes its copy of slave_fd so master_fd sees EOF/EIO when child exits.
            unsafe {
                libc::close(self.slave_fd);
            }
            self.slave_fd = -1;
        }

        let master_fd = self.master_fd;
        self.master_fd = -1;
        let stdin_is_tty = self.stdin_is_tty;

        let termios_guard = if stdin_is_tty {
            TermiosGuard::enter_raw_mode(libc::STDIN_FILENO)
        } else {
            None
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let handle = match thread::Builder::new()
            .name("cagebox-pty-relay".into())
            .spawn(move || {
                relay_loop(master_fd, stdin_is_tty, &stop_clone);
                // SAFETY: `master_fd` is owned exclusively by this relay thread.
                unsafe {
                    libc::close(master_fd);
                }
            }) {
            Ok(h) => h,
            Err(e) => {
                // Close `master_fd` on thread-spawn failure to avoid leaking it (`LOW-02`).
                // SAFETY: `master_fd` was moved out of `self` and not transferred to any thread.
                unsafe {
                    libc::close(master_fd);
                }
                return Err(LinuxSandboxError::PtyFailed(format!(
                    "spawn PTY relay thread: {e}"
                )));
            }
        };

        Ok(PtyRelay {
            stop,
            handle: Some(handle),
            _termios_guard: termios_guard,
        })
    }
}

impl Drop for PtyPair {
    fn drop(&mut self) {
        if self.slave_fd >= 0 {
            // SAFETY: owned descriptor.
            unsafe {
                libc::close(self.slave_fd);
            }
        }
        if self.master_fd >= 0 {
            // SAFETY: owned descriptor.
            unsafe {
                libc::close(self.master_fd);
            }
        }
    }
}

/// Active host-side PTY relay thread + RAII terminal mode restorer.
pub struct PtyRelay {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    _termios_guard: Option<TermiosGuard>,
}

impl PtyRelay {
    pub fn finish(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PtyRelay {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct HostTermiosState {
    active_count: usize,
    saved: Option<libc::termios>,
}

fn host_termios_lock() -> &'static Mutex<HostTermiosState> {
    static STATE: OnceLock<Mutex<HostTermiosState>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(HostTermiosState {
            active_count: 0,
            saved: None,
        })
    })
}

struct TermiosGuard {
    fd: i32,
}

impl TermiosGuard {
    fn enter_raw_mode(fd: i32) -> Option<Self> {
        let mut state = host_termios_lock().lock().ok()?;
        if state.active_count == 0 {
            // SAFETY: `libc::termios` is plain-old-data.
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `tcgetattr` populates `saved`.
            if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
                return None;
            }
            let mut raw = saved;
            // SAFETY: `cfmakeraw` operates solely on `raw`.
            unsafe {
                libc::cfmakeraw(&mut raw);
            }
            // SAFETY: `tcsetattr` applies `raw` to `fd`.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return None;
            }
            state.saved = Some(saved);
        }
        state.active_count += 1;
        Some(Self { fd })
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = host_termios_lock().lock() {
            state.active_count = state.active_count.saturating_sub(1);
            if state.active_count == 0
                && let Some(saved) = state.saved.take()
            {
                // SAFETY: restores the original pre-raw `termios` attributes.
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &saved);
                }
            }
        }
    }
}

/// Attaches the isolated PTY slave as the child's controlling terminal and stdio (`0/1/2`).
///
/// Strictly async-signal-safe: zero allocations.
pub fn attach_pty_slave_in_child(slave_fd: i32) -> Result<(), i32> {
    // Detach from any host controlling terminal & start a new session.
    // SAFETY: `setsid` is async-signal-safe.
    if unsafe { libc::setsid() } < 0 {
        return Err(last_errno());
    }
    // Set isolated PTY slave as the new controlling terminal.
    // SAFETY: `TIOCSCTTY` with arg 0 takes no pointer.
    if unsafe { libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0 as libc::c_int) } != 0 {
        return Err(last_errno());
    }
    for target_fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `dup2` is async-signal-safe and clears `FD_CLOEXEC` on the target descriptor.
        if unsafe { libc::dup2(slave_fd, target_fd) } < 0 {
            return Err(last_errno());
        }
    }
    if slave_fd > libc::STDERR_FILENO {
        // SAFETY: `slave_fd` has been duplicated onto 0/1/2.
        unsafe {
            libc::close(slave_fd);
        }
    }
    Ok(())
}

/// Returns `true` if host stdin is attached to a TTY.
pub fn stdin_is_tty() -> bool {
    // SAFETY: `isatty` is always safe.
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn sync_winsize(
    src_tty_fd: i32,
    dst_master_fd: i32,
    last: Option<(u16, u16, u16, u16)>,
) -> Option<(u16, u16, u16, u16)> {
    // SAFETY: `libc::winsize` is plain-old-data.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `TIOCGWINSZ` writes into `ws`.
    if unsafe { libc::ioctl(src_tty_fd, libc::TIOCGWINSZ, &mut ws) } != 0 {
        return last;
    }
    let current = (ws.ws_row, ws.ws_col, ws.ws_xpixel, ws.ws_ypixel);
    if last != Some(current) {
        // SAFETY: `TIOCSWINSZ` reads from `ws`.
        let _ = unsafe { libc::ioctl(dst_master_fd, libc::TIOCSWINSZ, &ws) };
    }
    Some(current)
}

fn relay_loop(master_fd: i32, relay_stdin: bool, stop: &AtomicBool) {
    let mut buf = [0u8; 4096];
    let mut stdin_open = relay_stdin;
    let mut last_ws = if relay_stdin {
        sync_winsize(libc::STDIN_FILENO, master_fd, None)
    } else {
        None
    };

    loop {
        let mut fds = [
            libc::pollfd {
                fd: master_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if stdin_open { libc::STDIN_FILENO } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds = if stdin_open { 2 } else { 1 };
        // SAFETY: `fds` has length >= `nfds`.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), nfds, 25) };
        if rc < 0 {
            if last_errno() == libc::EINTR {
                if stdin_open {
                    last_ws = sync_winsize(libc::STDIN_FILENO, master_fd, last_ws);
                }
                continue;
            }
            break;
        }
        if rc == 0 {
            if stdin_open {
                // Propagate live terminal resizes (`TIOCSWINSZ`) without clobbering host SIGWINCH.
                last_ws = sync_winsize(libc::STDIN_FILENO, master_fd, last_ws);
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            continue;
        }

        if (fds[0].revents & libc::POLLIN) != 0 {
            // SAFETY: `buf` is a valid stack buffer.
            let n = unsafe {
                libc::read(
                    master_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            let _ = write_all_raw(libc::STDOUT_FILENO, &buf[..n as usize]);
        } else if (fds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }

        if stdin_open {
            if (fds[1].revents & libc::POLLIN) != 0 {
                // SAFETY: `buf` is a valid stack buffer.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n <= 0 {
                    stdin_open = false;
                } else if write_all_raw(master_fd, &buf[..n as usize]).is_err() {
                    break;
                }
            } else if (fds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                stdin_open = false;
            }
        }
    }
}

fn write_all_raw(fd: i32, mut data: &[u8]) -> Result<(), i32> {
    while !data.is_empty() {
        // SAFETY: `data` slice is valid for `data.len()` bytes.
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
