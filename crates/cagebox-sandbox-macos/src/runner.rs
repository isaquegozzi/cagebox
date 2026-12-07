use crate::error::MacosSandboxError;
use cagebox_policy::{ChildControlHandle, ProxyEventSink, SandboxOutcome, SandboxSpec};
use std::path::{Path, PathBuf};

/// Probed macOS Seatbelt runtime capabilities (used by `cagebox doctor` and pre-flight checks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosCapabilities {
    /// True when executing on macOS (`cfg!(target_os = "macos")`).
    pub is_macos: bool,
    /// Path to `/usr/bin/sandbox-exec` if found and executable.
    pub sandbox_exec_path: Option<PathBuf>,
    /// True if `/usr/bin/sandbox-exec` is available and executable.
    pub sandbox_exec_available: bool,
    /// True if this process is already confined by an outer Seatbelt sandbox
    /// (`forbidden-sandbox-reinit` / `sandbox_apply: Operation not permitted`).
    pub nested_sandbox_detected: bool,
    /// Host OS/kernel version string.
    pub kernel_info: String,
    /// Honest operational warnings (Apple deprecation notice, nested sandbox, non-macOS host).
    pub warnings: Vec<String>,
}

/// Probes macOS Seatbelt availability and nested-sandbox state.
#[cfg(not(target_os = "macos"))]
pub fn probe_capabilities() -> MacosCapabilities {
    MacosCapabilities {
        is_macos: false,
        sandbox_exec_path: None,
        sandbox_exec_available: false,
        nested_sandbox_detected: false,
        kernel_info: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        warnings: vec!["macOS Seatbelt sandbox is only available on macOS hosts.".into()],
    }
}

/// Executes a command under macOS Seatbelt (`sandbox-exec -f`).
///
/// On non-macOS hosts, always fails closed with [`MacosSandboxError::UnsupportedOs`].
#[cfg(not(target_os = "macos"))]
pub fn run_sandboxed(
    spec: &SandboxSpec,
    state_dir: Option<&Path>,
    proxy_sink: Option<ProxyEventSink>,
) -> Result<SandboxOutcome, MacosSandboxError> {
    run_sandboxed_with_control(spec, state_dir, proxy_sink, None)
}

/// Executes a command under macOS Seatbelt (`sandbox-exec -f`) with an optional live
/// [`ChildControlHandle`] for supervisor pause/abort (`on_spiral`) and MCP observation.
///
/// On non-macOS hosts, always fails closed with [`MacosSandboxError::UnsupportedOs`].
#[cfg(not(target_os = "macos"))]
pub fn run_sandboxed_with_control(
    _spec: &SandboxSpec,
    _state_dir: Option<&Path>,
    _proxy_sink: Option<ProxyEventSink>,
    _control: Option<ChildControlHandle>,
) -> Result<SandboxOutcome, MacosSandboxError> {
    Err(MacosSandboxError::UnsupportedOs)
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use crate::filter::{StderrFilterResult, filter_stderr_reader, is_nested_sandbox_stderr};
    use crate::pty::{PtyPair, RawModeGuard, query_winsize, spawn_stdio_relay};
    use crate::sbpl::{
        CompiledProfile, canonicalize_macos_path, compile_sbpl_profile_with_options,
    };
    use cagebox_policy::{
        AgentStateMode, EgressProxy, EnforcementReport, EnforcementTier, IsolationMode,
    };
    use std::ffi::CStr;
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const SANDBOX_EXEC_BIN: &str = "/usr/bin/sandbox-exec";
    const DEPRECATION_WARNING: &str = "Apple marks /usr/bin/sandbox-exec as deprecated; CageBox monitors availability and fails closed if Seatbelt initialization fails.";

    static PROFILE_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub fn probe_capabilities() -> MacosCapabilities {
        let kernel_info = macos_kernel_info();
        let bin_path = PathBuf::from(SANDBOX_EXEC_BIN);
        let available = is_executable_file(&bin_path);
        let mut warnings = vec![DEPRECATION_WARNING.to_string()];

        if !available {
            warnings.push("/usr/bin/sandbox-exec was not found or is not executable.".into());
            return MacosCapabilities {
                is_macos: true,
                sandbox_exec_path: None,
                sandbox_exec_available: false,
                nested_sandbox_detected: false,
                kernel_info,
                warnings,
            };
        }

        let nested = probe_nested_sandbox();
        if nested {
            warnings.push(
                "Process is already inside an outer Seatbelt sandbox (forbidden-sandbox-reinit); CageBox will refuse to run unsandboxed."
                    .into(),
            );
        }

        MacosCapabilities {
            is_macos: true,
            sandbox_exec_path: Some(bin_path),
            sandbox_exec_available: true,
            nested_sandbox_detected: nested,
            kernel_info,
            warnings,
        }
    }

    pub fn run_sandboxed(
        spec: &SandboxSpec,
        state_dir: Option<&Path>,
        proxy_sink: Option<ProxyEventSink>,
    ) -> Result<SandboxOutcome, MacosSandboxError> {
        run_sandboxed_with_control(spec, state_dir, proxy_sink, None)
    }

    pub fn run_sandboxed_with_control(
        spec: &SandboxSpec,
        state_dir: Option<&Path>,
        proxy_sink: Option<ProxyEventSink>,
        control: Option<ChildControlHandle>,
    ) -> Result<SandboxOutcome, MacosSandboxError> {
        let mut control_guard = ControlExitGuard::new(control.as_ref());

        if spec.command.is_empty() {
            return Err(MacosSandboxError::ExecFailed(
                "command must not be empty".into(),
            ));
        }

        if !is_executable_file(Path::new(SANDBOX_EXEC_BIN)) {
            return Err(MacosSandboxError::SandboxExecNotFound);
        }

        // Pre-flight nested Seatbelt detection (`EXP-012`): fail closed BEFORE launching the agent.
        if spec.policy.macos.fail_on_nested_sandbox && probe_nested_sandbox() {
            return Err(MacosSandboxError::NestedSandboxDetected);
        }

        // Bind a loopback EgressProxy when caller passed proxy_port == 0.
        let mut effective_spec = spec.clone();
        let mut owned_proxy: Option<EgressProxy> = None;
        if effective_spec.proxy_port == 0 {
            let proxy = EgressProxy::bind_loopback(&effective_spec.policy.network, proxy_sink)?;
            let port = proxy.port();
            effective_spec.proxy_port = port;
            inject_proxy_env(&mut effective_spec.env, port);
            owned_proxy = Some(proxy);
        }

        // Determine TTY isolation mode BEFORE compiling SBPL so we grant ONLY the single
        // allocated PTY slave literal when `use_pty_proxy` is true (`CRIT-01`, `EXP-036`),
        // and ZERO `/dev/ttys*` devices otherwise.
        let stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
        let stdout_is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
        let stderr_is_tty = unsafe { libc::isatty(libc::STDERR_FILENO) } == 1;
        let pty_isolated = effective_spec.policy.workspace.isolate_pty;
        let use_pty_proxy = pty_isolated && stdin_is_tty && stdout_is_tty;
        let partial_tty =
            pty_isolated && !use_pty_proxy && (stdin_is_tty || stdout_is_tty || stderr_is_tty);

        let allocated_pty = if use_pty_proxy {
            let ws = query_winsize(libc::STDIN_FILENO);
            Some(PtyPair::open(ws)?)
        } else {
            None
        };

        let compiled = compile_sbpl_profile_with_options(
            &effective_spec,
            state_dir,
            allocated_pty.as_ref().map(PtyPair::slave_path),
        )?;

        // Write compiled SBPL to a `0600` temp file strictly OUTSIDE the sandbox (never `-p`).
        let profile_file = TempProfileFile::create(
            &compiled,
            &effective_spec.resolved_paths.read_write_paths,
            state_dir,
        )?;

        let mut cmd = Command::new(SANDBOX_EXEC_BIN);
        cmd.arg("-f")
            .arg(profile_file.path())
            .arg("--")
            .arg(&effective_spec.command)
            .args(&effective_spec.args)
            .current_dir(&compiled.canonical_working_dir)
            .env_clear()
            .envs(&effective_spec.env)
            .stderr(Stdio::piped());

        let mut raw_mode_guard: Option<RawModeGuard> = None;
        let mut pty_stop: Option<Arc<AtomicBool>> = None;
        let mut pty_relay_handle: Option<thread::JoinHandle<()>> = None;

        let (mut child, mut pgid_guard) = if let Some(pty) = allocated_pty {
            pty.configure_command(&mut cmd)?;
            raw_mode_guard = Some(RawModeGuard::enter(libc::STDIN_FILENO)?);
            let spawned = cmd.spawn().map_err(|e| {
                MacosSandboxError::ExecFailed(format!("spawn sandbox-exec (PTY): {e}"))
            })?;
            let guard = ProcessGroupGuard::new(spawned.id() as libc::pid_t);
            // Parent must drop slave FD immediately so EOF/POLLHUP fires when child exits.
            let (master, slave, _slave_path) = pty.into_parts();
            drop(slave);
            let stop = Arc::new(AtomicBool::new(false));
            pty_relay_handle = Some(spawn_stdio_relay(master, Arc::clone(&stop))?);
            pty_stop = Some(stop);
            (spawned, guard)
        } else {
            cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit());
            if pty_isolated {
                // Non-TTY and partial-TTY runs with `isolate_pty = true` (`MED-06`): `setsid()`
                // detaches any inherited controlling TTY (making `/dev/tty` and `TIOCSTI`
                // unreachable) and starts a dedicated process group (`pgid == child_pid`).
                let setsid_hook = || {
                    if unsafe { libc::setsid() } == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                };
                unsafe {
                    cmd.pre_exec(setsid_hook);
                }
            } else {
                // Still place the child in its own process group so `killpg` reaps cleanly.
                let setpgid_hook = || {
                    if unsafe { libc::setpgid(0, 0) } == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                };
                unsafe {
                    cmd.pre_exec(setpgid_hook);
                }
            }
            let spawned = cmd
                .spawn()
                .map_err(|e| MacosSandboxError::ExecFailed(format!("spawn sandbox-exec: {e}")))?;
            let guard = ProcessGroupGuard::new(spawned.id() as libc::pid_t);
            (spawned, guard)
        };

        // Register the spawned `/usr/bin/sandbox-exec` PID and its dedicated PGID (`setsid()` or
        // `setpgid(0, 0)` already executed in `pre_exec`) for live pause/abort & MCP observation.
        if let Some(ctrl) = &control {
            let child_pid = child.id();
            // SAFETY: `getpgrp` takes no pointers and is always safe.
            let supervisor_pgid = unsafe { libc::getpgrp() };
            let safe_pgid =
                if child_pid > 1 && i32::try_from(child_pid).is_ok_and(|p| p != supervisor_pgid) {
                    child_pid
                } else {
                    0
                };
            ctrl.register_unix_process(child_pid, safe_pgid);
        }

        // Stream & filter child stderr on a dedicated thread so pipe buffers never deadlock.
        let stderr_handle = child.stderr.take().map(|child_stderr| {
            thread::Builder::new()
                .name("cagebox-macos-stderr-filter".into())
                .spawn(move || {
                    let mut host_stderr = io::stderr();
                    filter_stderr_reader(child_stderr, &mut host_stderr).unwrap_or_default()
                })
        });

        let wait_result = child.wait();

        // Immediately unregister the reaped child PID/PGID so recycled PIDs are never signaled.
        control_guard.mark_exited_now();

        // Reap any surviving descendants in the child's process group (SIGTERM -> grace -> SIGKILL).
        pgid_guard.reap();

        if let Some(stop) = pty_stop {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = pty_relay_handle {
            let _ = handle.join();
        }
        drop(raw_mode_guard);

        let stderr_result: StderrFilterResult = match stderr_handle {
            Some(Ok(handle)) => handle.join().unwrap_or_default(),
            _ => StderrFilterResult::default(),
        };

        // Explicitly shut down proxy & remove temp SBPL profile file.
        if let Some(mut proxy) = owned_proxy {
            proxy.stop();
        }
        drop(profile_file);

        let status = wait_result?;

        // HIGH-10: Only report NestedSandboxDetected when the process actually failed non-zero
        // (prevents a sandboxed child printing `forbidden-sandbox-reinit` and exiting 0 from
        // spoofing a nested-sandbox failure).
        if !status.success()
            && stderr_result.nested_sandbox_detected
            && effective_spec.policy.macos.fail_on_nested_sandbox
        {
            return Err(MacosSandboxError::NestedSandboxDetected);
        }

        let exit_code = status
            .code()
            .unwrap_or_else(|| status.signal().map(|sig| 128 + sig).unwrap_or(1));

        let enforcement =
            build_enforcement_report(&effective_spec, &compiled, pty_isolated, partial_tty);

        Ok(SandboxOutcome {
            exit_code,
            enforcement,
            observed_mcp: Vec::new(),
        })
    }

    fn build_enforcement_report(
        spec: &SandboxSpec,
        compiled: &CompiledProfile,
        pty_isolated: bool,
        partial_tty: bool,
    ) -> EnforcementReport {
        let mut guarantees = vec![
            "macOS Seatbelt (sandbox-exec -f, 0600 temp file outside sandbox) with (deny default)"
                .into(),
            "APFS firmlink /System/Volumes/Data explicitly denied (only /System/Library, /System/Cryptexes, and /System/Volumes/Preboot/Cryptexes allowed RO)"
                .into(),
            "Canonical /private path normalization with mirrored hard_deny_paths and state_dir denies"
                .into(),
            format!(
                "Outbound network locked in kernel to CageBox loopback proxy port {}",
                compiled.proxy_port
            ),
            "Minimal Mach XPC allowlist (cfprefsd, SecurityServer, pasteboard, launchservicesd, networkd denied)"
                .into(),
            "Irrevocable Seatbelt inheritance across all child and MCP subprocesses".into(),
        ];

        if !compiled.local_dns_allowed {
            guarantees
                .push("Local mDNSResponder / dnssd DNS covert channel blocked in kernel".into());
        }
        if compiled.live_secret_regexes_emitted {
            guarantees.push(
                "Live-mode workspace secrets (.env*, *.pem, *.key, and custom deny_workspace_globs) blocked via case-insensitive anchored POSIX ERE"
                    .into(),
            );
        }
        if pty_isolated {
            if let Some(ref slave) = compiled.pty_slave_path {
                guarantees.push(format!(
                    "Controlling TTY isolated via PTY proxy restricted strictly to '{}' (neutralizes TIOCSTI and cross-TTY hijacking)",
                    slave.display()
                ));
            } else {
                guarantees.push(
                    "Controlling TTY detached via setsid() with zero /dev/ttys* device access (neutralizes TIOCSTI and cross-TTY hijacking)"
                        .into(),
                );
            }
        }

        let gaps = vec![
            "macOS Seatbelt does not provide a Linux-style PID namespace: double-fork setsid() daemons can escape PGID reaping (though they remain irrevocably confined by Seatbelt)."
                .into(),
            "Allowing Mach service 'com.apple.trustd.agent' for TLS certificate validation may allow Apple's trust daemon to perform out-of-band OCSP/CRL fetches outside the CageBox proxy (low-bandwidth side-channel)."
                .into(),
            "Apple deprecates /usr/bin/sandbox-exec; future macOS versions could modify or remove it."
                .into(),
        ];

        let mut warnings = vec![DEPRECATION_WARNING.to_string()];
        if spec.policy.workspace.isolation == IsolationMode::Live {
            warnings.push(
                "Workspace running in 'live' mode: concurrent host processes may observe mutations before post-session Quarantine Gate."
                    .into(),
            );
        }
        if spec.policy.workspace.agent_state_mode == AgentStateMode::HostRw {
            warnings.push(
                "agent_state_mode = 'host_rw': agent has direct write access to host agent config paths."
                    .into(),
            );
        }
        if spec.policy.macos.allow_local_dns {
            warnings.push(
                "macos.allow_local_dns = true: local mDNSResponder DNS queries are permitted."
                    .into(),
            );
        }
        if !pty_isolated {
            warnings.push(
                "workspace.isolate_pty = false: controlling TTY is not isolated (TIOCSTI risk if attached to a TTY)."
                    .into(),
            );
        } else if partial_tty {
            warnings.push(
                "Partial TTY stdio detected (only a subset of stdin/stdout/stderr is a TTY): detached controlling TTY via setsid() with zero /dev/ttys* rules instead of full PTY relay."
                    .into(),
            );
        }

        EnforcementReport {
            tier: EnforcementTier::MacosSeatbelt,
            os: "macos".into(),
            kernel_info: macos_kernel_info(),
            landlock_abi: None,
            seccomp_active: false,
            userns_active: false,
            netns_active: false,
            pidns_active: false,
            pty_isolated,
            guarantees,
            gaps,
            warnings,
        }
    }

    fn inject_proxy_env(env: &mut std::collections::BTreeMap<String, String>, port: u16) {
        let proxy_url = format!("http://127.0.0.1:{port}");
        env.insert("HTTP_PROXY".into(), proxy_url.clone());
        env.insert("HTTPS_PROXY".into(), proxy_url.clone());
        env.insert("http_proxy".into(), proxy_url.clone());
        env.insert("https_proxy".into(), proxy_url.clone());
        env.insert("ALL_PROXY".into(), proxy_url.clone());
        env.insert("all_proxy".into(), proxy_url);
        env.insert("NO_PROXY".into(), "127.0.0.1,localhost".into());
        env.insert("no_proxy".into(), "127.0.0.1,localhost".into());
    }

    fn is_executable_file(path: &Path) -> bool {
        match fs::metadata(path) {
            Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
            Err(_) => false,
        }
    }

    fn probe_nested_sandbox() -> bool {
        let output = Command::new(SANDBOX_EXEC_BIN)
            .args(["-p", "(version 1)(allow default)", "--", "/usr/bin/true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();

        match output {
            Ok(out) if !out.status.success() => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                is_nested_sandbox_stderr(&stderr)
            }
            _ => false,
        }
    }

    fn macos_kernel_info() -> String {
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return format!("macos-{}", std::env::consts::ARCH);
        }
        let sysname = unsafe { CStr::from_ptr(uts.sysname.as_ptr()) }.to_string_lossy();
        let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy();
        let machine = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }.to_string_lossy();
        format!("{sysname} {release} {machine}")
    }

    /// RAII temporary `0600` SBPL profile file written strictly OUTSIDE the sandbox.
    struct TempProfileFile {
        path: PathBuf,
    }

    impl TempProfileFile {
        fn create(
            compiled: &CompiledProfile,
            extra_rw_paths: &[PathBuf],
            state_dir: Option<&Path>,
        ) -> Result<Self, MacosSandboxError> {
            let target_dir = choose_profile_dir(compiled, extra_rw_paths, state_dir)?;
            let pid = std::process::id();
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);

            for _ in 0..16 {
                let seq = PROFILE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let candidate = target_dir.join(format!("cagebox-sbpl-{pid}-{nanos}-{seq}.sb"));
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&candidate)
                {
                    Ok(mut file) => {
                        file.write_all(compiled.sbpl.as_bytes())
                            .and_then(|()| file.flush())
                            .map_err(|e| {
                                let _ = fs::remove_file(&candidate);
                                MacosSandboxError::ProfileWriteFailed(e)
                            })?;
                        return Ok(Self { path: candidate });
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(MacosSandboxError::ProfileWriteFailed(e)),
                }
            }

            Err(MacosSandboxError::ProfileWriteFailed(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate unique temporary SBPL profile filename",
            )))
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempProfileFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn choose_profile_dir(
        compiled: &CompiledProfile,
        extra_rw_paths: &[PathBuf],
        state_dir: Option<&Path>,
    ) -> Result<PathBuf, MacosSandboxError> {
        let canon_rw: Vec<PathBuf> = extra_rw_paths
            .iter()
            .map(PathBuf::as_path)
            .map(canonicalize_macos_path)
            .collect();

        if let Some(dir) = state_dir {
            let canon = canonicalize_macos_path(dir);
            if !canon.exists() {
                fs::create_dir_all(&canon).map_err(MacosSandboxError::ProfileWriteFailed)?;
                let _ = fs::set_permissions(&canon, fs::Permissions::from_mode(0o700));
            }
            if is_outside_sandbox(&canon, compiled, &canon_rw) {
                return Ok(canon);
            }
        }

        let sys_tmp = canonicalize_macos_path(&std::env::temp_dir());
        if sys_tmp.is_dir() && is_outside_sandbox(&sys_tmp, compiled, &canon_rw) {
            return Ok(sys_tmp);
        }

        let fallback = PathBuf::from("/private/tmp");
        if fallback.is_dir() && is_outside_sandbox(&fallback, compiled, &canon_rw) {
            return Ok(fallback);
        }

        Err(MacosSandboxError::ProfileWriteFailed(io::Error::other(
            "no writable host directory outside sandbox for temporary SBPL profile",
        )))
    }

    fn is_outside_sandbox(
        candidate: &Path,
        compiled: &CompiledProfile,
        extra_rw_paths: &[PathBuf],
    ) -> bool {
        if candidate.starts_with(&compiled.canonical_working_dir) {
            return false;
        }
        if candidate.starts_with(&compiled.canonical_tmpdir) {
            return false;
        }
        if let Some(ref home) = compiled.canonical_agent_home
            && candidate.starts_with(home)
        {
            return false;
        }
        !extra_rw_paths.iter().any(|rw| candidate.starts_with(rw))
    }

    /// RAII guard guaranteeing [`ChildControlHandle::mark_exited`] is called on every exit
    /// path (normal return, error, or panic) so recycled PIDs are never signaled.
    struct ControlExitGuard<'a> {
        control: Option<&'a ChildControlHandle>,
    }

    impl<'a> ControlExitGuard<'a> {
        fn new(control: Option<&'a ChildControlHandle>) -> Self {
            Self { control }
        }

        fn mark_exited_now(&mut self) {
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

    /// Reaps the child process group (`SIGTERM` -> short grace -> `SIGKILL`) on exit or drop.
    struct ProcessGroupGuard {
        pgid: Option<libc::pid_t>,
    }

    impl ProcessGroupGuard {
        fn new(pgid: libc::pid_t) -> Self {
            Self {
                pgid: if pgid > 1 { Some(pgid) } else { None },
            }
        }

        fn reap(&mut self) {
            let Some(pgid) = self.pgid.take() else {
                return;
            };
            if pgid <= 1 {
                return;
            }
            if unsafe { libc::killpg(pgid, libc::SIGTERM) } != 0 {
                // ESRCH means all processes in the group have already exited.
                return;
            }
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(20));
                if unsafe { libc::killpg(pgid, 0) } != 0 {
                    return;
                }
            }
            let _ = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }

    impl Drop for ProcessGroupGuard {
        fn drop(&mut self) {
            self.reap();
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{probe_capabilities, run_sandboxed, run_sandboxed_with_control};
