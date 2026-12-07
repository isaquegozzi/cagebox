use crate::child_util::{
    ChildStage, ControlExitGuard, PreparedCommand, PreparedEnv, close_stray_fds,
    create_cloexec_pipe, ensure_fd_ge_3, read_pid_from_pipe, read_stage_error,
    register_unix_child_safely, stage_error_to_sandbox_error, status_to_exit_code,
    wait_for_child_exit_code, write_all_fd, write_stage_error,
};
use crate::error::LinuxSandboxError;
use crate::landlock_rules::{PreparedLandlockPlan, apply_landlock_in_child, prepare_landlock_plan};
use crate::probe::last_errno;
use crate::pty::{PtyPair, attach_pty_slave_in_child};
use crate::seccomp::{CompiledSeccompFilter, SeccompConfig, compile_seccomp_filter};
use cagebox_policy::{
    ChildControlHandle, DnsResolver, EgressProxy, EnforcementTier, IsolationMode, ProxyEventSink,
    SandboxSpec,
};
use std::sync::Arc;

/// Runs `spec` in Linux Tier 2 fallback (Landlock ABI >= v4 FS/TCP + hardened seccomp-bpf +
/// `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG(SIGKILL)` + PGID/descendant reap + optional PTY proxy).
pub fn run_tier2(
    spec: &SandboxSpec,
    landlock_abi: u32,
    pty: Option<PtyPair>,
    resolver: Arc<dyn DnsResolver>,
    proxy_sink: Option<ProxyEventSink>,
    control: Option<&ChildControlHandle>,
) -> Result<(i32, u16), LinuxSandboxError> {
    let mut control_guard = ControlExitGuard::new(control);

    // 1. Fail-closed Tier 2 policy gates BEFORE starting proxy or forking!
    if spec.policy.linux.strict_netns {
        return Err(LinuxSandboxError::UsernsUnavailable(
            "policy sets linux.strict_netns = true, refusing Tier 2 fallback without network namespaces"
                .into(),
        ));
    }
    if spec.policy.workspace.isolation == IsolationMode::Live && !spec.allow_degraded_live {
        return Err(LinuxSandboxError::LiveModeRequiresMountNs);
    }
    if landlock_abi < 4 && !spec.allow_no_net_enforce {
        return Err(LinuxSandboxError::Tier2RequiresLandlockV4 {
            detected: landlock_abi,
        });
    }

    // 2. Validate & prepare command before starting proxy.
    let cmd = PreparedCommand::prepare(spec)?;

    // 3. Start host Egress Proxy on IPv4 loopback `127.0.0.1:0`.
    let mut proxy =
        EgressProxy::bind_loopback_with_resolver(&spec.policy.network, resolver, proxy_sink)?;
    let proxy_port = proxy.port();

    // 4. Pre-allocate ALL child state BEFORE `fork()` (zero heap allocations post-fork!).
    let mut env = PreparedEnv::prepare(&spec.env)?;
    env.set_proxy_port_noalloc(proxy_port);

    let pty_slave_path = pty.as_ref().map(|p| p.slave_path().to_path_buf());
    let landlock_plan = prepare_landlock_plan(
        spec,
        EnforcementTier::LinuxTier2,
        landlock_abi,
        Some(proxy_port),
        &cmd.exec_path_buf,
        pty_slave_path.as_deref(),
    )?;

    let seccomp_filter: Option<CompiledSeccompFilter> = if spec.policy.linux.enable_seccomp {
        Some(compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier2,
            landlock_abi,
            strict_unix_sockets_tier2: spec.policy.linux.strict_unix_sockets_tier2,
        })?)
    } else {
        None
    };

    let (err_rd, err_wr) = create_cloexec_pipe()?;
    let (pid_rd, pid_wr) = match create_cloexec_pipe() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(err_rd);
                libc::close(err_wr);
            }
            proxy.stop();
            return Err(e);
        }
    };
    // SAFETY: `getpid` is always safe.
    let supervisor_pid = unsafe { libc::getpid() };
    let pty_slave_fd = pty.as_ref().map_or(-1, PtyPair::slave_fd);
    let pty_master_fd = pty.as_ref().map_or(-1, PtyPair::master_fd);

    // 5. Fork Subreaper Monitor process.
    // SAFETY: Monitor and Agent perform strictly async-signal-safe syscalls after `fork`.
    let monitor_pid = unsafe { libc::fork() };
    if monitor_pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(err_rd);
            libc::close(err_wr);
            libc::close(pid_rd);
            libc::close(pid_wr);
        }
        proxy.stop();
        return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
            "fork Tier 2 subreaper monitor failed: {err}"
        )));
    }

    if monitor_pid == 0 {
        // Subreaper Monitor: NEVER returns; exits via `_exit`.
        unsafe {
            libc::close(err_rd);
            libc::close(pid_rd);
            if pty_master_fd >= 0 {
                libc::close(pty_master_fd);
            }
        }
        tier2_subreaper_monitor(
            supervisor_pid,
            err_wr,
            pid_wr,
            pty_slave_fd,
            spec.policy.workspace.isolate_pty,
            &cmd,
            &env,
            &landlock_plan,
            seccomp_filter.as_ref(),
        );
    }

    // Parent: close child-side pipe write ends immediately.
    unsafe {
        libc::close(err_wr);
        libc::close(pid_wr);
    }

    // Receive the sandboxed Agent's PID (which has its own PGID via `setsid()` or `setpgid(0, 0)`,
    // NEVER the supervisor's PGID!) before waiting for `execve` / exit.
    let agent_pid = read_pid_from_pipe(pid_rd);
    unsafe {
        libc::close(pid_rd);
    }

    // Start PTY relay (closes parent's copy of slave_fd).
    let relay = match pty {
        Some(pair) => match pair.start_relay() {
            Ok(r) => Some(r),
            Err(e) => {
                unsafe {
                    libc::close(err_rd);
                    if let Some(apid) = agent_pid {
                        let _ = libc::kill(apid, libc::SIGKILL);
                    }
                }
                proxy.stop();
                let _ = wait_for_child_exit_code(monitor_pid);
                return Err(e);
            }
        },
        None => None,
    };

    // Check `err_rd` for monitor / agent pre-exec error (clean EOF = `execve` succeeded,
    // meaning Agent has already executed `setsid()` / `setpgid(0, 0)` so PGID == `agent_pid`!).
    let pre_exec_err = read_stage_error(err_rd);
    unsafe {
        libc::close(err_rd);
    }
    if let Some((stage, errno)) = pre_exec_err {
        if let Some(r) = relay {
            r.finish();
        }
        proxy.stop();
        let _ = wait_for_child_exit_code(monitor_pid);
        return Err(stage_error_to_sandbox_error(stage, errno));
    }

    // Register the sandboxed Agent PID + dedicated PGID for live pause/resume/abort
    // (`CRIT-M3-01`) and `McpObserver` polling (`HIGH-M3-01`).
    if let Some(apid) = agent_pid {
        register_unix_child_safely(control, apid);
    }

    // Wait for Subreaper Monitor (which does not exit until Agent AND every reparented orphan
    // descendant has been killed & reaped!).
    let exit_code = wait_for_child_exit_code(monitor_pid);

    // Immediately unregister the PID/PGID once reaped so subsequent signals never touch recycled PIDs.
    control_guard.mark_exited_now();

    if let Some(r) = relay {
        r.finish();
    }
    proxy.stop();

    exit_code.map(|code| (code, proxy_port))
}

#[allow(clippy::too_many_arguments)]
fn tier2_subreaper_monitor(
    supervisor_pid: libc::pid_t,
    err_fd: i32,
    pid_fd: i32,
    pty_slave_fd: i32,
    isolate_pty: bool,
    cmd: &PreparedCommand,
    env: &PreparedEnv,
    landlock_plan: &PreparedLandlockPlan,
    seccomp_filter: Option<&CompiledSeccompFilter>,
) -> ! {
    // 1. Die immediately if supervisor crashes (and close the fork->prctl race).
    unsafe {
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        if libc::getppid() != supervisor_pid {
            libc::_exit(1);
        }
    }

    // 2. Become a subreaper so double-forked + `setsid()` orphans reparent here instead of PID 1!
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        let err = last_errno();
        unsafe {
            libc::close(pid_fd);
        }
        write_stage_error(err_fd, ChildStage::Subreaper, err);
        unsafe { libc::_exit(126) };
    }

    // SAFETY: `getpid` and `getpgrp` are async-signal-safe.
    let monitor_pid = unsafe { libc::getpid() };
    let monitor_pgid = unsafe { libc::getpgrp() };

    // 3. Fork the actual sandboxed Agent process.
    // SAFETY: Agent performs strictly async-signal-safe syscalls before `execve`.
    let agent_pid = unsafe { libc::fork() };
    if agent_pid < 0 {
        let err = last_errno();
        unsafe {
            libc::close(pid_fd);
        }
        write_stage_error(err_fd, ChildStage::ForkPid1, err);
        unsafe { libc::_exit(126) };
    }

    if agent_pid == 0 {
        // Sandboxed Agent process: close PID-reporting pipe immediately.
        unsafe {
            libc::close(pid_fd);
        }
        unsafe {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            if libc::getppid() != monitor_pid {
                libc::_exit(1);
            }
        }

        // Guarantee `err_fd >= 3` before PTY `dup2(..., 0/1/2)` (`HIGH-07`).
        let err_fd = match ensure_fd_ge_3(err_fd) {
            Ok(fd) => fd,
            Err(_) => unsafe { libc::_exit(126) },
        };

        if pty_slave_fd >= 0 {
            if let Err(err) = attach_pty_slave_in_child(pty_slave_fd) {
                write_stage_error(err_fd, ChildStage::PtyAttach, err);
                unsafe { libc::_exit(126) };
            }
        } else if isolate_pty {
            // Detach from any inherited host controlling terminal `/dev/tty` and start a new PGID (`HIGH-10`).
            unsafe {
                let _ = libc::setsid();
            }
        } else {
            // Put agent in its own process group for deterministic PGID reap.
            unsafe {
                let _ = libc::setpgid(0, 0);
            }
        }

        // SAFETY: `cmd.working_dir` is a valid NUL-terminated path.
        if unsafe { libc::chdir(cmd.working_dir.as_ptr()) } != 0 {
            write_stage_error(err_fd, ChildStage::Chdir, last_errno());
            unsafe { libc::_exit(126) };
        }

        // Close all stray FDs except 0, 1, 2 and our `O_CLOEXEC` error pipe.
        close_stray_fds(err_fd);

        // Apply Landlock ruleset (opens `/proc/self` inside this exact child PID!).
        if let Err(err) = apply_landlock_in_child(landlock_plan) {
            write_stage_error(err_fd, ChildStage::Landlock, err);
            unsafe { libc::_exit(126) };
        }

        // Apply hardened Tier 2 seccomp-bpf filter as the final lock before `execve`.
        if let Some(filter) = seccomp_filter
            && let Err(err) = filter.apply_in_child()
        {
            write_stage_error(err_fd, ChildStage::Seccomp, err);
            unsafe { libc::_exit(126) };
        }

        // SAFETY: `exec_path`, `argv_ptrs`, and `envp_ptr` are valid NUL-terminated arrays.
        unsafe {
            libc::execve(
                cmd.exec_path.as_ptr(),
                cmd.argv_ptrs.as_ptr(),
                env.envp_ptr(),
            );
        }
        write_stage_error(err_fd, ChildStage::Execve, last_errno());
        unsafe { libc::_exit(127) };
    }

    // Monitor: report `agent_pid` back to the host supervisor, then close `pid_fd`, `err_fd`,
    // and `pty_slave_fd` immediately so parent sees EOF on `execve` and PTY master sees EOF/EIO
    // when the agent tree exits.
    let _ = write_all_fd(pid_fd, &agent_pid.to_ne_bytes());
    unsafe {
        libc::close(pid_fd);
        libc::close(err_fd);
        if pty_slave_fd >= 0 {
            libc::close(pty_slave_fd);
        }
    }

    // Wait until the main Agent process exits (reaping any reparented grandchildren that exit early).
    let mut agent_exit_code = 1i32;
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid(-1, ...)` waits for any direct or reparented child.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if pid == agent_pid {
            agent_exit_code = status_to_exit_code(status);
            break;
        }
    }

    // Reap ALL surviving descendants (PGID members AND double-forked + `setsid()` orphans
    // reparented to us by `PR_SET_CHILD_SUBREAPER`) until `waitpid(-1)` returns `ECHILD`!
    reap_all_descendants(monitor_pid, monitor_pgid, agent_pid);

    unsafe { libc::_exit(agent_exit_code) };
}

/// Kills and reaps every surviving descendant reparented to `monitor_pid` (plus their live PGIDs)
/// using strictly async-signal-safe syscalls and fixed stack buffers (zero heap allocations).
fn reap_all_descendants(
    monitor_pid: libc::pid_t,
    monitor_pgid: libc::pid_t,
    agent_pid: libc::pid_t,
) {
    let sleep_ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 5_000_000, // 5ms
    };

    // Single immediate PGID kill on exit (never hammered 500x after `agent_pid` is reaped, `MED-03`).
    if agent_pid > 0 && agent_pid != monitor_pgid {
        unsafe {
            let _ = libc::kill(-agent_pid, libc::SIGKILL);
        }
    }

    for _attempt in 0..500 {
        // 1. Kill every live direct / reparented child and its live PGID reported by `/proc`.
        if !kill_children_via_task_children(monitor_pid, monitor_pgid) {
            kill_children_via_proc_scan(monitor_pid, monitor_pgid);
        }

        // 2. Reap every terminated child; exit loop as soon as kernel confirms ECHILD (0 children).
        loop {
            let mut st: libc::c_int = 0;
            // SAFETY: non-blocking wait for any child.
            let pid = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if pid > 0 {
                continue;
            }
            if pid < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                if err == libc::ECHILD {
                    return;
                }
            }
            // pid == 0: at least one child is still alive/dying; yield briefly and re-kill.
            break;
        }

        // SAFETY: `sleep_ts` is a valid `timespec`.
        unsafe {
            let _ = libc::nanosleep(&sleep_ts, std::ptr::null_mut());
        }
    }
}

fn kill_live_child_and_pgid(pid: libc::pid_t, monitor_pid: libc::pid_t, monitor_pgid: libc::pid_t) {
    if pid <= 0 || pid == monitor_pid {
        return;
    }
    // SAFETY: `getpgid` and `kill` are async-signal-safe.
    unsafe {
        let child_pgid = libc::getpgid(pid);
        let _ = libc::kill(pid, libc::SIGKILL);
        if child_pgid > 0 && child_pgid != monitor_pgid {
            let _ = libc::kill(-child_pgid, libc::SIGKILL);
        }
    }
}

/// Reads `/proc/self/task/<monitor_pid>/children` (space-separated child PIDs) into a stack buffer
/// and sends `SIGKILL` to each live PID and its live PGID. Returns `true` if the proc file existed.
fn kill_children_via_task_children(monitor_pid: libc::pid_t, monitor_pgid: libc::pid_t) -> bool {
    let mut path_buf = [0u8; 64];
    let Some(path_len) = format_task_children_path(monitor_pid, &mut path_buf) else {
        return false;
    };
    let _ = path_len;

    // SAFETY: `path_buf` is NUL-terminated.
    let fd = unsafe {
        libc::open(
            path_buf.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }

    let mut content = [0u8; 4096];
    let mut total = 0usize;
    loop {
        if total >= content.len() {
            break;
        }
        // SAFETY: slice is within `content`.
        let n = unsafe {
            libc::read(
                fd,
                content[total..].as_mut_ptr().cast::<libc::c_void>(),
                content.len() - total,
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
        total += n as usize;
    }
    unsafe {
        libc::close(fd);
    }

    let mut idx = 0usize;
    while idx < total {
        while idx < total && content[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let start = idx;
        while idx < total && content[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx > start
            && let Some(pid) = parse_positive_pid(&content[start..idx])
            && pid != monitor_pid
        {
            kill_live_child_and_pgid(pid, monitor_pid, monitor_pgid);
        }
        while idx < total && !content[idx].is_ascii_whitespace() {
            idx += 1;
        }
    }
    true
}

/// Async-signal-safe fallback when `CONFIG_PROC_CHILDREN` is unavailable: iterates `/proc` using
/// `SYS_getdents64` on a stack buffer and checks `PPid:` in `/proc/<pid>/status`.
fn kill_children_via_proc_scan(monitor_pid: libc::pid_t, monitor_pgid: libc::pid_t) {
    // SAFETY: valid C string.
    let dir_fd = unsafe {
        libc::open(
            c"/proc".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return;
    }

    let mut dents = [0u8; 8192];
    loop {
        // SAFETY: `SYS_getdents64` fills `dents` with `linux_dirent64` records.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir_fd,
                dents.as_mut_ptr(),
                dents.len(),
            )
        };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 19 < n {
            // `struct linux_dirent64`: u64 d_ino (0..8), i64 d_off (8..16), u16 d_reclen (16..18), u8 d_type (18), char d_name[] (19..)
            let reclen = u16::from_ne_bytes([dents[off + 16], dents[off + 17]]) as usize;
            if reclen == 0 || off + reclen > n {
                break;
            }
            let name_start = off + 19;
            let name_end = dents[name_start..off + reclen]
                .iter()
                .position(|&b| b == 0)
                .map_or(off + reclen, |p| name_start + p);
            let name = &dents[name_start..name_end];

            if let Some(pid) = parse_positive_pid(name)
                && pid != monitor_pid
                && proc_status_ppid(pid) == Some(monitor_pid)
            {
                kill_live_child_and_pgid(pid, monitor_pid, monitor_pgid);
            }
            off += reclen;
        }
    }

    unsafe {
        libc::close(dir_fd);
    }
}

fn proc_status_ppid(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut path_buf = [0u8; 64];
    format_proc_status_path(pid, &mut path_buf)?;
    // SAFETY: `path_buf` is NUL-terminated.
    let fd = unsafe {
        libc::open(
            path_buf.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1024];
    // SAFETY: `buf` is valid for 1024 bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    unsafe {
        libc::close(fd);
    }
    if n <= 0 {
        return None;
    }
    let slice = &buf[..n as usize];
    // Find line starting with `PPid:`
    for line in slice.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"PPid:") {
            let trimmed = trim_ascii_ws(rest);
            return parse_positive_pid(trimmed);
        }
    }
    None
}

fn format_task_children_path(pid: libc::pid_t, out: &mut [u8; 64]) -> Option<usize> {
    if pid <= 0 {
        return None;
    }
    let mut digits = [0u8; 16];
    let dlen = format_i32_decimal(pid, &mut digits);
    const PREFIX: &[u8] = b"/proc/self/task/";
    const SUFFIX: &[u8] = b"/children\0";
    let total = PREFIX.len() + dlen + SUFFIX.len();
    if total > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
    pos += PREFIX.len();
    out[pos..pos + dlen].copy_from_slice(&digits[..dlen]);
    pos += dlen;
    out[pos..pos + SUFFIX.len()].copy_from_slice(SUFFIX);
    Some(total - 1)
}

fn format_proc_status_path(pid: libc::pid_t, out: &mut [u8; 64]) -> Option<usize> {
    if pid <= 0 {
        return None;
    }
    let mut digits = [0u8; 16];
    let dlen = format_i32_decimal(pid, &mut digits);
    const PREFIX: &[u8] = b"/proc/";
    const SUFFIX: &[u8] = b"/status\0";
    let total = PREFIX.len() + dlen + SUFFIX.len();
    if total > out.len() {
        return None;
    }
    let mut pos = 0;
    out[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
    pos += PREFIX.len();
    out[pos..pos + dlen].copy_from_slice(&digits[..dlen]);
    pos += dlen;
    out[pos..pos + SUFFIX.len()].copy_from_slice(SUFFIX);
    Some(total - 1)
}

fn format_i32_decimal(mut val: i32, out: &mut [u8; 16]) -> usize {
    if val <= 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 16];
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

fn parse_positive_pid(bytes: &[u8]) -> Option<libc::pid_t> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: i32 = 0;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
    }
    if acc > 0 { Some(acc) } else { None }
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}
