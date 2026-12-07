use crate::child_util::{
    ChildStage, ControlExitGuard, PreparedCommand, PreparedEnv, close_stray_fds,
    collect_live_masked_files, create_cloexec_pipe, ensure_fd_ge_3, path_to_cstring,
    read_stage_error, register_unix_child_safely, stage_error_to_sandbox_error,
    wait_for_child_exit_code, write_stage_error,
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
use std::ffi::{CStr, CString};
use std::net::TcpListener;
use std::os::fd::FromRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

const TMPFS_TMP_OPTS: &CStr = c"mode=0755,size=64m";
const TMPFS_RUN_OPTS: &CStr = c"mode=0755,size=16m";
const SCRATCH_TMP_MNT: &CStr = c"/dev/shm/.cb_tmp";

/// A single spec path residing under `/tmp/` that must be bind-mounted back into the fresh
/// private `tmpfs` `/tmp` (so e.g. `tempfile::tempdir()` workspaces under `/tmp` remain reachable
/// while all host `/tmp/tmux-*`, `/tmp/ssh-*`, `/tmp/.X11-unix`, etc. disappear completely).
struct TmpPreservedMount {
    src: CString,
    mkdir_chain: Vec<CString>,
    dst: CString,
    is_dir: bool,
    read_only: bool,
}

/// Runs `spec` in Linux Tier 1 (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID` +
/// `SCM_RIGHTS` listener-FD bridge + Landlock + seccomp-bpf + optional PTY proxy).
pub fn run_tier1(
    spec: &SandboxSpec,
    landlock_abi: u32,
    pty: Option<PtyPair>,
    resolver: Arc<dyn DnsResolver>,
    proxy_sink: Option<ProxyEventSink>,
    control: Option<&ChildControlHandle>,
) -> Result<i32, LinuxSandboxError> {
    let mut control_guard = ControlExitGuard::new(control);

    // 1. Pre-allocate ALL child data BEFORE `fork()` (zero heap allocations post-fork!).
    let cmd = PreparedCommand::prepare(spec)?;
    let mut env = PreparedEnv::prepare(&spec.env)?;
    let pty_slave_path = pty.as_ref().map(|p| p.slave_path().to_path_buf());
    let landlock_plan = prepare_landlock_plan(
        spec,
        EnforcementTier::LinuxTier1,
        landlock_abi,
        None,
        &cmd.exec_path_buf,
        pty_slave_path.as_deref(),
    )?;
    let seccomp_filter: Option<CompiledSeccompFilter> = if spec.policy.linux.enable_seccomp {
        Some(compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier1,
            landlock_abi,
            strict_unix_sockets_tier2: false,
        })?)
    } else {
        None
    };

    let tmp_preserved = collect_tmp_preserved_mounts(spec, &cmd.exec_path_buf)?;
    let live_masked_files = if spec.policy.workspace.isolation == IsolationMode::Live {
        collect_live_masked_files(
            &spec.working_dir,
            &spec.policy.filesystem.deny_workspace_globs,
            &spec.policy.filesystem.allow_workspace_globs,
        )?
    } else {
        Vec::new()
    };

    // SAFETY: `geteuid` and `getegid` are always safe.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` is always safe.
    let gid = unsafe { libc::getegid() };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");

    // 2. Create `SCM_RIGHTS` SEQPACKET socketpair + `O_CLOEXEC` error status pipe.
    let mut sv = [-1i32; 2];
    // SAFETY: `sv` is a valid 2-element array.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(LinuxSandboxError::ScmRightsFailed(format!(
            "socketpair failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let (err_rd, err_wr) = match create_cloexec_pipe() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(sv[0]);
                libc::close(sv[1]);
            }
            return Err(e);
        }
    };

    let pty_slave_fd = pty.as_ref().map_or(-1, PtyPair::slave_fd);
    let pty_master_fd = pty.as_ref().map_or(-1, PtyPair::master_fd);

    // 3. Fork Child 1 (namespace bootstrapper).
    // SAFETY: Child 1 executes strictly async-signal-safe syscalls and exits via `_exit`.
    let child1_pid = unsafe { libc::fork() };
    if child1_pid < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
            libc::close(err_rd);
            libc::close(err_wr);
        }
        return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
            "fork namespace bootstrapper failed: {err}"
        )));
    }

    if child1_pid == 0 {
        // Child 1: NEVER returns; exits via `_exit`.
        unsafe {
            libc::close(sv[0]);
            libc::close(err_rd);
            if pty_master_fd >= 0 {
                libc::close(pty_master_fd);
            }
        }
        tier1_bootstrap_child(
            sv[1],
            err_wr,
            pty_slave_fd,
            uid_map.as_bytes(),
            gid_map.as_bytes(),
            &tmp_preserved,
            &live_masked_files,
            &cmd,
            &mut env,
            &landlock_plan,
            seccomp_filter.as_ref(),
        );
    }

    // Parent: close child-side descriptors immediately.
    unsafe {
        libc::close(sv[1]);
        libc::close(err_wr);
    }

    // 4. Receive netns listener FD + ephemeral port from Child 1 via `SCM_RIGHTS`.
    let (listener_fd, proxy_port) = match recv_listener_fd(sv[0]) {
        Ok(pair) => pair,
        Err(scm_err) => {
            unsafe {
                libc::close(sv[0]);
            }
            let stage_err = read_stage_error(err_rd);
            unsafe {
                libc::close(err_rd);
            }
            let _ = wait_for_child_exit_code(child1_pid);
            if let Some((stage, errno)) = stage_err {
                return Err(stage_error_to_sandbox_error(stage, errno));
            }
            return Err(scm_err);
        }
    };

    // Helper to abort Child 1 cleanly on any pre-ACK parent error (zero zombie / FD leaks, `HIGH-07`).
    let abort_child1 = |sv_fd: i32, err_rd_fd: i32, child_pid: libc::pid_t| {
        let fail_ack = *b"E";
        // SAFETY: 1-byte stack buffer.
        let _ = unsafe { libc::send(sv_fd, fail_ack.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
        unsafe {
            libc::close(sv_fd);
            libc::close(err_rd_fd);
        }
        let _ = wait_for_child_exit_code(child_pid);
    };

    // Wrap the received netns listener FD into a Rust `TcpListener`.
    // SAFETY: `listener_fd` is a freshly received, owned TCP listening socket descriptor.
    let listener = unsafe { TcpListener::from_raw_fd(listener_fd) };
    let actual_port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => {
            drop(listener);
            abort_child1(sv[0], err_rd, child1_pid);
            return Err(LinuxSandboxError::ScmRightsFailed(format!(
                "listener local_addr: {e}"
            )));
        }
    };
    if actual_port != proxy_port {
        drop(listener);
        abort_child1(sv[0], err_rd, child1_pid);
        return Err(LinuxSandboxError::ScmRightsFailed(format!(
            "SCM_RIGHTS port mismatch: payload={proxy_port}, getsockname={actual_port}"
        )));
    }

    // 5. Start host Egress Proxy directly accepting on the netns listener FD!
    let mut proxy = match EgressProxy::from_listener_with_resolver(
        listener,
        &spec.policy.network,
        resolver,
        proxy_sink,
    ) {
        Ok(p) => p,
        Err(e) => {
            abort_child1(sv[0], err_rd, child1_pid);
            return Err(LinuxSandboxError::ProxyError(e));
        }
    };

    // 6. Send 1-byte "K" ACK to Child 1 confirming the host proxy is now accepting, then receive
    //    the host PID of Child 2 (PID 1 inside `CLONE_NEWPID`) so `ChildControlHandle` targets
    //    the actual PID-namespace init and its dedicated PGID (NEVER the supervisor's PGID).
    let ok_ack = *b"K";
    // SAFETY: 1-byte stack buffer.
    let sent = unsafe { libc::send(sv[0], ok_ack.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
    if sent != 1 {
        unsafe {
            libc::close(sv[0]);
            libc::close(err_rd);
        }
        proxy.stop();
        let _ = wait_for_child_exit_code(child1_pid);
        return Err(LinuxSandboxError::ScmRightsFailed(
            "failed to send proxy-ready ACK to Tier 1 bootstrap child".into(),
        ));
    }

    let pid1_child = match recv_pid_from_socket(sv[0]) {
        Ok(pid) => {
            unsafe {
                libc::close(sv[0]);
            }
            pid
        }
        Err(pid_err) => {
            unsafe {
                libc::close(sv[0]);
            }
            let stage_err = read_stage_error(err_rd);
            unsafe {
                libc::close(err_rd);
            }
            proxy.stop();
            let _ = wait_for_child_exit_code(child1_pid);
            if let Some((stage, errno)) = stage_err {
                return Err(stage_error_to_sandbox_error(stage, errno));
            }
            return Err(pid_err);
        }
    };

    // 7. Start PTY relay (closes parent's copy of slave_fd) BEFORE waiting for child 2 execve/exit.
    let relay = match pty {
        Some(pair) => match pair.start_relay() {
            Ok(r) => Some(r),
            Err(e) => {
                unsafe {
                    libc::close(err_rd);
                    let _ = libc::kill(pid1_child, libc::SIGKILL);
                }
                proxy.stop();
                let _ = wait_for_child_exit_code(child1_pid);
                return Err(e);
            }
        },
        None => None,
    };

    // 8. Check `err_rd` for child 1 / child 2 pre-exec failure (clean EOF = `execve` succeeded,
    //    meaning Child 2 has already called `setsid()` so its host PGID == `pid1_child`!).
    let pre_exec_err = read_stage_error(err_rd);
    unsafe {
        libc::close(err_rd);
    }
    if let Some((stage, errno)) = pre_exec_err {
        if let Some(r) = relay {
            r.finish();
        }
        proxy.stop();
        let _ = wait_for_child_exit_code(child1_pid);
        return Err(stage_error_to_sandbox_error(stage, errno));
    }

    // Register Child 2 (host PID of PID-namespace init + its own `setsid()` PGID) for live
    // pause/resume/abort (`CRIT-M3-01`) and `McpObserver` polling (`HIGH-M3-01`).
    register_unix_child_safely(control, pid1_child);

    // 9. Wait for Child 1 (which waits for PID 1 Child 2; kernel atomically SIGKILLs all
    //    descendants in the PID namespace when PID 1 exits!).
    let exit_code = wait_for_child_exit_code(child1_pid);

    // Immediately unregister the PID/PGID once reaped so subsequent signals never touch recycled PIDs.
    control_guard.mark_exited_now();

    if let Some(r) = relay {
        r.finish();
    }
    proxy.stop();

    exit_code
}

#[allow(clippy::too_many_arguments)]
fn tier1_bootstrap_child(
    sv_fd: i32,
    err_fd: i32,
    pty_slave_fd: i32,
    uid_map: &[u8],
    gid_map: &[u8],
    tmp_preserved: &[TmpPreservedMount],
    live_masked_files: &[CString],
    cmd: &PreparedCommand,
    env: &mut PreparedEnv,
    landlock_plan: &PreparedLandlockPlan,
    seccomp_filter: Option<&CompiledSeccompFilter>,
) -> ! {
    // Allow writing `/proc/self/{setgroups,uid_map,gid_map}` even though host supervisor set
    // `PR_SET_DUMPABLE=0`. Host supervisor remains `dumpable=0` permanently!
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
    }

    // 1. Enter unprivileged user + net + mount + pid namespaces.
    let ns_flags =
        libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
    // SAFETY: `unshare` is async-signal-safe.
    if unsafe { libc::unshare(ns_flags) } != 0 {
        write_stage_error(err_fd, ChildStage::Unshare, last_errno());
        unsafe { libc::_exit(126) };
    }

    // 2. Write setgroups="deny", uid_map, gid_map.
    if let Err(err) = write_proc_file(c"/proc/self/setgroups", b"deny")
        && err != libc::ENOENT
    {
        write_stage_error(err_fd, ChildStage::UidGidMap, err);
        unsafe { libc::_exit(126) };
    }
    if let Err(err) = write_proc_file(c"/proc/self/uid_map", uid_map) {
        write_stage_error(err_fd, ChildStage::UidGidMap, err);
        unsafe { libc::_exit(126) };
    }
    if let Err(err) = write_proc_file(c"/proc/self/gid_map", gid_map) {
        write_stage_error(err_fd, ChildStage::UidGidMap, err);
        unsafe { libc::_exit(126) };
    }

    // 3. Make mount propagation private and mask `/tmp`, `/run`, `/dev/shm` with empty tmpfs.
    if let Err(err) = setup_private_mounts(tmp_preserved, live_masked_files) {
        write_stage_error(err_fd, ChildStage::MountSetup, err);
        unsafe { libc::_exit(126) };
    }

    // 4. Bring up private loopback `lo` inside `CLONE_NEWNET`.
    if let Err(err) = bring_up_loopback() {
        write_stage_error(err_fd, ChildStage::LoopbackUp, err);
        unsafe { libc::_exit(126) };
    }

    // 5. Bind `127.0.0.1:0` listener inside private `netns`, transfer FD + port to host via SCM_RIGHTS.
    let (listener_fd, proxy_port) = match create_loopback_listener() {
        Ok(pair) => pair,
        Err(err) => {
            write_stage_error(err_fd, ChildStage::ProxySocket, err);
            unsafe { libc::_exit(126) };
        }
    };

    let send_res = send_listener_fd(sv_fd, listener_fd, proxy_port);
    // Close our copy of the listener FD IMMEDIATELY after sending!
    unsafe {
        libc::close(listener_fd);
    }
    if let Err(err) = send_res {
        write_stage_error(err_fd, ChildStage::ScmRights, err);
        unsafe { libc::_exit(126) };
    }

    // Wait for host supervisor's 1-byte ACK confirming `EgressProxy` is accepting.
    let mut ack = [0u8; 1];
    loop {
        // SAFETY: 1-byte stack buffer.
        let n = unsafe { libc::recv(sv_fd, ack.as_mut_ptr().cast(), 1, 0) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            write_stage_error(err_fd, ChildStage::ScmRights, err);
            unsafe { libc::_exit(126) };
        }
        if n != 1 || ack[0] != b'K' {
            write_stage_error(err_fd, ChildStage::ScmRights, libc::ECONNABORTED);
            unsafe { libc::_exit(126) };
        }
        break;
    }
    // 6. Stamp ephemeral proxy port into pre-allocated `envp` buffers (zero allocations!).
    env.set_proxy_port_noalloc(proxy_port);

    // 7. Fork Child 2 so it becomes PID 1 inside `CLONE_NEWPID`.
    // SAFETY: Child 2 performs strictly async-signal-safe syscalls before `execve`.
    let pid1_child = unsafe { libc::fork() };
    if pid1_child < 0 {
        let err = last_errno();
        unsafe {
            libc::close(sv_fd);
        }
        write_stage_error(err_fd, ChildStage::ForkPid1, err);
        unsafe { libc::_exit(126) };
    }

    if pid1_child == 0 {
        // Child 2 (PID 1 inside `CLONE_NEWPID`): close bootstrap socket immediately.
        unsafe {
            libc::close(sv_fd);
        }
        // Guarantee `err_fd >= 3` before PTY `dup2(..., 0/1/2)` (`HIGH-07`).
        let err_fd = match ensure_fd_ge_3(err_fd) {
            Ok(fd) => fd,
            Err(_) => unsafe { libc::_exit(126) },
        };

        // Mount private `/proc` (`MS_NOSUID | MS_NOEXEC | MS_NODEV`).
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
            write_stage_error(err_fd, ChildStage::MountProc, last_errno());
            unsafe { libc::_exit(126) };
        }

        // Attach isolated PTY slave (or start a fresh session so no host TTY is accessible).
        if pty_slave_fd >= 0 {
            if let Err(err) = attach_pty_slave_in_child(pty_slave_fd) {
                write_stage_error(err_fd, ChildStage::PtyAttach, err);
                unsafe { libc::_exit(126) };
            }
        } else {
            unsafe {
                let _ = libc::setsid();
            }
        }

        // Change into workspace directory.
        // SAFETY: `cmd.working_dir` is a valid NUL-terminated path.
        if unsafe { libc::chdir(cmd.working_dir.as_ptr()) } != 0 {
            write_stage_error(err_fd, ChildStage::Chdir, last_errno());
            unsafe { libc::_exit(126) };
        }

        // Close all stray FDs except 0, 1, 2 and our `O_CLOEXEC` error pipe.
        close_stray_fds(err_fd);

        // Apply Landlock ruleset (opens paths with O_PATH|O_CLOEXEC inside private mount-ns).
        if let Err(err) = apply_landlock_in_child(landlock_plan) {
            write_stage_error(err_fd, ChildStage::Landlock, err);
            unsafe { libc::_exit(126) };
        }

        // Apply hardened seccomp-bpf filter as the final lock before `execve`.
        if let Some(filter) = seccomp_filter
            && let Err(err) = filter.apply_in_child()
        {
            write_stage_error(err_fd, ChildStage::Seccomp, err);
            unsafe { libc::_exit(126) };
        }

        // SAFETY: `exec_path`, `argv_ptrs`, and `envp_ptr` are valid, NUL-terminated arrays.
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

    // Child 1: report Child 2's host PID back to the host supervisor, then close `sv_fd`,
    // `err_fd`, `pty_slave_fd`, and all stray FDs `>= 3` immediately so parent sees EOF on
    // `execve`, PTY master sees EOF/EIO on Child 2 exit, and zero stray FDs linger (`HIGH-07`).
    let _ = send_pid_to_socket(sv_fd, pid1_child);
    unsafe {
        libc::close(sv_fd);
        libc::close(err_fd);
        if pty_slave_fd >= 0 {
            libc::close(pty_slave_fd);
        }
    }
    close_stray_fds(-1);

    // Wait for PID 1 Child 2 and forward its exit code.
    // Because Child 2 is PID 1 of `CLONE_NEWPID`, the kernel atomically SIGKILLs all descendants
    // (including double-forked + `setsid()` orphans!) when Child 2 exits.
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `pid1_child` is our direct child.
        let rc = unsafe { libc::waitpid(pid1_child, &mut status, 0) };
        if rc < 0 && last_errno() == libc::EINTR {
            continue;
        }
        break;
    }

    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    };
    unsafe { libc::_exit(code) };
}

fn setup_private_mounts(
    tmp_preserved: &[TmpPreservedMount],
    live_masked_files: &[CString],
) -> Result<(), i32> {
    // Make mount tree private so nothing propagates to the host.
    // SAFETY: valid C string and flags.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(last_errno());
    }

    // Mount empty private `tmpfs` over `/dev/shm` (if it exists).
    let has_dev_shm = path_is_dir_raw(c"/dev/shm");
    if has_dev_shm {
        mount_tmpfs(c"/dev/shm", TMPFS_TMP_OPTS)?;
    }

    // Mask `/tmp` with a fresh empty `tmpfs`. If any allowed spec path resides under `/tmp/`
    // (common in tests using `tempfile::tempdir()`), build the new `/tmp` under `/dev/shm/.cb_tmp`,
    // bind-mount ONLY those exact allowed subpaths into it (remounting RO paths strictly read-only!),
    // and `MS_MOVE` it atomically onto `/tmp`. Fail closed if `/dev/shm` is unavailable (`HIGH-07`).
    if tmp_preserved.is_empty() {
        mount_tmpfs(c"/tmp", TMPFS_TMP_OPTS)?;
    } else {
        if !has_dev_shm {
            return Err(libc::ENOENT);
        }
        if unsafe { libc::mkdir(SCRATCH_TMP_MNT.as_ptr(), 0o755) } != 0 {
            let err = last_errno();
            if err != libc::EEXIST {
                return Err(err);
            }
        }
        mount_tmpfs(SCRATCH_TMP_MNT, TMPFS_TMP_OPTS)?;

        for item in tmp_preserved {
            for dir_cstr in &item.mkdir_chain {
                if unsafe { libc::mkdir(dir_cstr.as_ptr(), 0o755) } != 0 {
                    let err = last_errno();
                    if err != libc::EEXIST {
                        return Err(err);
                    }
                }
            }
            if !item.is_dir {
                // Create empty regular file target for single-file bind-mount.
                let fd = unsafe {
                    libc::open(
                        item.dst.as_ptr(),
                        libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                        0o600 as libc::c_uint,
                    )
                };
                if fd < 0 {
                    return Err(last_errno());
                }
                unsafe {
                    libc::close(fd);
                }
            }
            // Bind-mount the specific allowed subpath into our fresh tmpfs.
            if unsafe {
                libc::mount(
                    item.src.as_ptr(),
                    item.dst.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(last_errno());
            }
            // Enforce strict read-only mount for `read_only_paths` & executables under `/tmp` (`CRIT-02`).
            if item.read_only {
                remount_bind_ro(&item.dst)?;
            }
        }

        // Atomically move the new tmpfs (with ONLY preserved subpaths) over `/tmp`.
        if unsafe {
            libc::mount(
                SCRATCH_TMP_MNT.as_ptr(),
                c"/tmp".as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(last_errno());
        }
        // Remove the empty scratch directory so `/dev/shm` is 100% empty!
        let _ = unsafe { libc::rmdir(SCRATCH_TMP_MNT.as_ptr()) };
    }

    // Mask `/run` (and `/var/run` if it is a real directory rather than symlink to `/run`)
    // with empty `tmpfs` — eliminates `/run/user/$UID/bus`, `docker.sock`, `podman.sock`, Wayland!
    if path_is_dir_raw(c"/run") {
        mount_tmpfs(c"/run", TMPFS_RUN_OPTS)?;
    }
    if path_is_non_symlink_dir_raw(c"/var/run") {
        mount_tmpfs(c"/var/run", TMPFS_RUN_OPTS)?;
    }

    // In `live` mode, bind-mount read-only `/dev/null` over every workspace secret file (`.env*`).
    for target in live_masked_files {
        bind_mount_dev_null_ro(target)?;
    }

    Ok(())
}

fn mount_tmpfs(target: &CStr, opts: &CStr) -> Result<(), i32> {
    // SAFETY: valid NUL-terminated C strings.
    let rc = unsafe {
        libc::mount(
            c"tmpfs".as_ptr(),
            target.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 { Err(last_errno()) } else { Ok(()) }
}

fn bind_mount_dev_null_ro(target: &CStr) -> Result<(), i32> {
    // 1. Bind-mount `/dev/null` onto `target`.
    // SAFETY: valid NUL-terminated C strings.
    if unsafe {
        libc::mount(
            c"/dev/null".as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(last_errno());
    }

    // 2. Remount read-only using async-signal-safe `libc::statfs` (`HIGH-07`).
    remount_bind_ro(target)
}

/// Linux `struct statfs` with `f_flags` exposed (`libc::statfs` folds `f_flags` into `f_spare[0]`).
/// Calling `statfs(2)` directly is a raw async-signal-safe syscall (unlike glibc `statvfs`, which
/// opens `/proc/mounts` and allocates!).
#[repr(C)]
struct KernelStatfs {
    f_type: libc::__fsword_t,
    f_bsize: libc::__fsword_t,
    f_blocks: libc::fsblkcnt_t,
    f_bfree: libc::fsblkcnt_t,
    f_bavail: libc::fsblkcnt_t,
    f_files: libc::fsfilcnt_t,
    f_ffree: libc::fsfilcnt_t,
    f_fsid: libc::fsid_t,
    f_namelen: libc::__fsword_t,
    f_frsize: libc::__fsword_t,
    f_flags: libc::__fsword_t,
    f_spare: [libc::__fsword_t; 4],
}

const _: () = assert!(std::mem::size_of::<KernelStatfs>() == std::mem::size_of::<libc::statfs>());

/// Remounts an existing bind-mount strictly read-only (`MS_BIND | MS_REMOUNT | MS_RDONLY`),
/// preserving existing locked mount flags queried via async-signal-safe `libc::statfs(2)`.
fn remount_bind_ro(target: &CStr) -> Result<(), i32> {
    const ST_NOSYMFOLLOW: libc::c_ulong = 0x2000;
    const MS_NOSYMFOLLOW: libc::c_ulong = 256;

    // SAFETY: `KernelStatfs` is plain-old-data with identical layout/size to Linux `struct statfs`.
    let mut sf: KernelStatfs = unsafe { std::mem::zeroed() };
    let mut remount_flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
    // SAFETY: `target` is NUL-terminated and `sf` is a valid `struct statfs` buffer.
    if unsafe {
        libc::statfs(
            target.as_ptr(),
            (&mut sf as *mut KernelStatfs).cast::<libc::statfs>(),
        )
    } == 0
    {
        let f = sf.f_flags as libc::c_ulong;
        if (f & libc::ST_NOSUID) != 0 {
            remount_flags |= libc::MS_NOSUID;
        }
        if (f & libc::ST_NODEV) != 0 {
            remount_flags |= libc::MS_NODEV;
        }
        if (f & libc::ST_NOEXEC) != 0 {
            remount_flags |= libc::MS_NOEXEC;
        }
        if (f & libc::ST_NOATIME) != 0 {
            remount_flags |= libc::MS_NOATIME;
        }
        if (f & libc::ST_NODIRATIME) != 0 {
            remount_flags |= libc::MS_NODIRATIME;
        }
        if (f & libc::ST_RELATIME) != 0 {
            remount_flags |= libc::MS_RELATIME;
        }
        if (f & ST_NOSYMFOLLOW) != 0 {
            remount_flags |= MS_NOSYMFOLLOW;
        }
    }

    // SAFETY: valid NUL-terminated C string and mount flags.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            remount_flags,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(())
}

fn path_is_dir_raw(path: &CStr) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe {
        libc::stat(path.as_ptr(), &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
    }
}

fn path_is_non_symlink_dir_raw(path: &CStr) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe {
        libc::lstat(path.as_ptr(), &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
    }
}

fn write_proc_file(path: &CStr, data: &[u8]) -> Result<(), i32> {
    // SAFETY: `path` is NUL-terminated.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: `data` is valid for `data.len()` bytes.
    let n = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
    let err = if n < 0 { last_errno() } else { 0 };
    unsafe {
        libc::close(fd);
    }
    if n < 0 {
        Err(err)
    } else if (n as usize) != data.len() {
        Err(libc::EIO)
    } else {
        Ok(())
    }
}

fn bring_up_loopback() -> Result<(), i32> {
    // SAFETY: socket creation is async-signal-safe.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_errno());
    }

    // SAFETY: `libc::ifreq` is plain-old-data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    ifr.ifr_name[0] = b'l' as libc::c_char;
    ifr.ifr_name[1] = b'o' as libc::c_char;
    ifr.ifr_name[2] = 0;

    // SAFETY: `SIOCGIFFLAGS` / `SIOCSIFFLAGS` read/write `ifr`.
    let res = unsafe {
        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
            Err(last_errno())
        } else {
            ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut ifr) != 0 {
                Err(last_errno())
            } else {
                Ok(())
            }
        }
    };
    unsafe {
        libc::close(fd);
    }
    res
}

fn create_loopback_listener() -> Result<(i32, u16), i32> {
    // SAFETY: `socket` is async-signal-safe.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(last_errno());
    }

    let res = (|| -> Result<u16, i32> {
        // SAFETY: `sockaddr_in` is plain-old-data.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0; // kernel picks ephemeral port
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };

        // SAFETY: `addr` is properly initialized `sockaddr_in`.
        if unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(last_errno());
        }

        // SAFETY: `fd` is bound.
        if unsafe { libc::listen(fd, 128) } != 0 {
            return Err(last_errno());
        }

        let mut bound_addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `bound_addr` and `len` are valid out-parameters.
        if unsafe {
            libc::getsockname(
                fd,
                (&mut bound_addr as *mut libc::sockaddr_in).cast::<libc::sockaddr>(),
                &mut len,
            )
        } != 0
        {
            return Err(last_errno());
        }

        Ok(u16::from_be(bound_addr.sin_port))
    })();

    match res {
        Ok(port) => Ok((fd, port)),
        Err(err) => {
            unsafe {
                libc::close(fd);
            }
            Err(err)
        }
    }
}

/// Transfers `listener_fd` and its 2-byte big-endian `port` to the parent via `SCM_RIGHTS`.
/// Strictly async-signal-safe.
fn send_listener_fd(sock_fd: i32, listener_fd: i32, port: u16) -> Result<(), i32> {
    let mut payload = port.to_be_bytes();
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };

    #[repr(C, align(8))]
    struct CmsgStorage([u8; 64]);
    let mut cmsg_buf = CmsgStorage([0u8; 64]);

    // SAFETY: `CMSG_SPACE` computes control message size for 1 `c_int`.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) };
    if cmsg_space > cmsg_buf.0.len() {
        return Err(libc::EINVAL);
    }

    // SAFETY: `libc::msghdr` is plain-old-data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: `CMSG_FIRSTHDR` returns aligned pointer inside `cmsg_buf`.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(libc::EINVAL);
    }
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        let data_ptr = libc::CMSG_DATA(cmsg);
        std::ptr::copy_nonoverlapping(
            (&listener_fd as *const libc::c_int).cast::<u8>(),
            data_ptr,
            std::mem::size_of::<libc::c_int>(),
        );
    }

    loop {
        // SAFETY: `msg` and its buffers remain valid for the duration of `sendmsg`.
        let n = unsafe { libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n != 2 {
            return Err(libc::EIO);
        }
        return Ok(());
    }
}

/// Receives the netns listener FD and 2-byte big-endian port from Child 1 via `SCM_RIGHTS`.
///
/// Sets a bounded `SO_RCVTIMEO` (10s), checks `MSG_CTRUNC`, and validates `cmsg_len` (`HIGH-07`).
fn recv_listener_fd(sock_fd: i32) -> Result<(i32, u16), LinuxSandboxError> {
    let timeout = libc::timeval {
        tv_sec: 10,
        tv_usec: 0,
    };
    // SAFETY: `timeout` is a valid `timeval`.
    let _ = unsafe {
        libc::setsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };

    let mut payload = [0u8; 2];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };

    #[repr(C, align(8))]
    struct CmsgStorage([u8; 64]);
    let mut cmsg_buf = CmsgStorage([0u8; 64]);

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let n = loop {
        // SAFETY: `msg` points to valid stack buffers; `MSG_CMSG_CLOEXEC` sets O_CLOEXEC atomically.
        let r = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if r < 0 && last_errno() == libc::EINTR {
            continue;
        }
        break r;
    };

    if n < 0 {
        return Err(LinuxSandboxError::ScmRightsFailed(format!(
            "recvmsg failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        // Close any partially-received FDs before returning fail-closed error (`HIGH-07`).
        let min_cmsg_len =
            unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { &*cmsg };
            if hdr.cmsg_level == libc::SOL_SOCKET
                && hdr.cmsg_type == libc::SCM_RIGHTS
                && (hdr.cmsg_len as usize) >= min_cmsg_len
            {
                let mut fd: libc::c_int = -1;
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        (&mut fd as *mut libc::c_int).cast::<u8>(),
                        std::mem::size_of::<libc::c_int>(),
                    );
                    if fd >= 0 {
                        libc::close(fd);
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }
        return Err(LinuxSandboxError::ScmRightsFailed(
            "SCM_RIGHTS control message truncated (MSG_CTRUNC)".into(),
        ));
    }
    if n != 2 {
        return Err(LinuxSandboxError::ScmRightsFailed(format!(
            "expected 2-byte port payload, got {n} bytes (child may have aborted)"
        )));
    }

    let port = u16::from_be_bytes(payload);
    // SAFETY: `CMSG_LEN` computes the minimum required length for one `c_int` FD.
    let min_cmsg_len =
        unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) } as usize;

    // SAFETY: `msg` was populated by `recvmsg`.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: `cmsg` is within `msg.msg_control`.
        let hdr = unsafe { &*cmsg };
        if hdr.cmsg_level == libc::SOL_SOCKET
            && hdr.cmsg_type == libc::SCM_RIGHTS
            && (hdr.cmsg_len as usize) >= min_cmsg_len
        {
            let mut fd: libc::c_int = -1;
            // SAFETY: verified `hdr.cmsg_len >= CMSG_LEN(sizeof(c_int))`.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&mut fd as *mut libc::c_int).cast::<u8>(),
                    std::mem::size_of::<libc::c_int>(),
                );
            }
            if fd >= 0 {
                return Ok((fd, port));
            }
        }
        // SAFETY: advances to next control header in `msg`.
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    Err(LinuxSandboxError::ScmRightsFailed(
        "recvmsg returned payload without valid SCM_RIGHTS file descriptor".into(),
    ))
}

/// Sends Child 2's host PID (`libc::pid_t`) back to the host supervisor over `SOCK_SEQPACKET`.
/// Strictly async-signal-safe.
fn send_pid_to_socket(sock_fd: i32, pid: libc::pid_t) -> Result<(), i32> {
    let buf = pid.to_ne_bytes();
    loop {
        // SAFETY: stack buffer valid for `buf.len()` bytes.
        let n = unsafe {
            libc::send(
                sock_fd,
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if n as usize != buf.len() {
            return Err(libc::EIO);
        }
        return Ok(());
    }
}

/// Receives Child 2's host PID (`libc::pid_t`) over `SOCK_SEQPACKET` (reusing `SO_RCVTIMEO`).
fn recv_pid_from_socket(sock_fd: i32) -> Result<libc::pid_t, LinuxSandboxError> {
    let mut buf = [0u8; std::mem::size_of::<libc::pid_t>()];
    loop {
        // SAFETY: stack buffer valid for `buf.len()` bytes.
        let n = unsafe {
            libc::recv(
                sock_fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
                "recv PID 1 child pid failed: {}",
                std::io::Error::from_raw_os_error(err)
            )));
        }
        if n as usize != buf.len() {
            return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
                "expected {}-byte PID 1 child pid, got {n} bytes (child may have aborted)",
                buf.len()
            )));
        }
        let pid = libc::pid_t::from_ne_bytes(buf);
        if pid <= 1 {
            return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
                "invalid PID 1 child pid received: {pid}"
            )));
        }
        return Ok(pid);
    }
}

/// Collects ONLY the explicitly allowed spec paths that reside under `/tmp/` so they can be
/// bind-mounted back into the fresh private `tmpfs` `/tmp` without exposing any host `/tmp/*` entries.
///
/// Marks `read_only_paths` and executables outside RW dirs as `read_only = true` (`CRIT-02`).
fn collect_tmp_preserved_mounts(
    spec: &SandboxSpec,
    resolved_exec: &Path,
) -> Result<Vec<TmpPreservedMount>, LinuxSandboxError> {
    #[derive(Clone)]
    struct Candidate {
        path: PathBuf,
        read_only: bool,
        is_exec: bool,
    }

    let mut raw_candidates: Vec<Candidate> = vec![
        Candidate {
            path: spec.working_dir.clone(),
            read_only: false,
            is_exec: false,
        },
        Candidate {
            path: spec.session_tmpdir.clone(),
            read_only: false,
            is_exec: false,
        },
    ];
    if let Some(ref agent_home) = spec.agent_home_dir {
        raw_candidates.push(Candidate {
            path: agent_home.clone(),
            read_only: false,
            is_exec: false,
        });
    }
    for rw in &spec.resolved_paths.read_write_paths {
        raw_candidates.push(Candidate {
            path: rw.clone(),
            read_only: false,
            is_exec: false,
        });
    }
    for ro in &spec.resolved_paths.read_only_paths {
        raw_candidates.push(Candidate {
            path: ro.clone(),
            read_only: true,
            is_exec: false,
        });
    }
    raw_candidates.push(Candidate {
        path: resolved_exec.to_path_buf(),
        read_only: true,
        is_exec: true,
    });

    let mut under_tmp: Vec<Candidate> = Vec::new();
    for c in raw_candidates {
        let canon = std::fs::canonicalize(&c.path).unwrap_or(c.path);
        if canon == Path::new("/tmp") {
            continue;
        }
        if canon.starts_with("/tmp") && canon.exists() {
            under_tmp.push(Candidate {
                path: canon,
                read_only: c.read_only,
                is_exec: c.is_exec,
            });
        }
    }

    // Sort shortest paths first (parents before children), RW before RO at equal depth.
    under_tmp.sort_by_key(|c| (c.path.components().count(), c.read_only));
    let mut deduped: Vec<Candidate> = Vec::new();
    for c in under_tmp {
        // Exact same path already present -> skip (RW takes precedence if both listed, else RO).
        if deduped.iter().any(|e| e.path == c.path) {
            continue;
        }
        // Covered by an ancestor with matching read_only mode -> skip.
        if deduped
            .iter()
            .any(|e| e.read_only == c.read_only && c.path.starts_with(&e.path))
        {
            continue;
        }
        // Executable sitting inside an already-preserved RW dir (e.g. working_dir) needs no separate RO bind.
        if c.is_exec
            && deduped
                .iter()
                .any(|e| !e.read_only && c.path.starts_with(&e.path))
        {
            continue;
        }
        deduped.push(c);
    }

    let scratch_root = Path::new("/dev/shm/.cb_tmp");
    let mut out = Vec::with_capacity(deduped.len());
    for c in deduped {
        let Ok(rel) = c.path.strip_prefix("/tmp") else {
            continue;
        };
        let is_dir = c.path.is_dir();

        let mut mkdir_chain = Vec::new();
        let mut acc = scratch_root.to_path_buf();
        let comps: Vec<_> = rel
            .components()
            .filter_map(|comp| match comp {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        for (i, comp) in comps.iter().enumerate() {
            acc.push(comp);
            let is_last = i + 1 == comps.len();
            if is_dir || !is_last {
                mkdir_chain.push(path_to_cstring(&acc)?);
            }
        }

        let dst = path_to_cstring(&acc)?;
        let src = path_to_cstring(&c.path)?;
        out.push(TmpPreservedMount {
            src,
            mkdir_chain,
            dst,
            is_dir,
            read_only: c.read_only,
        });
    }

    Ok(out)
}
