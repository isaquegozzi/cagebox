use crate::error::CliError;
use cagebox_policy::{
    AgentStateMode, ChildControlHandle, EnforcementReport, EnforcementTier, IsolationMode, Policy,
    ProxyEventSink, SandboxOutcome, SandboxSpec,
};
use std::collections::BTreeMap;

/// Fail-closed opt-in gate for the Windows v0.1 honest Audit + Proxy + Win32 Job Object backend
/// (`EXP-024`).
///
/// Compiled on all operating systems so unit and Exploit-TDD tests verify the gate on Linux,
/// macOS, and Windows alike.
pub fn check_windows_audit_opt_in(
    policy: &Policy,
    cli_allow_audit_only: bool,
) -> Result<EnforcementReport, CliError> {
    if !policy.windows.allow_audit_only_mode && !cli_allow_audit_only {
        return Err(CliError::AuditOnlyOptInRequired);
    }

    let mut guarantees = vec![
        "CageBox HTTP CONNECT egress proxy enforces domain allowlist and anti-SSRF for proxy-aware clients via HTTP_PROXY/HTTPS_PROXY.".into(),
        "Win32 Job Object (CREATE_SUSPENDED + AssignProcessToJobObject + JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) atomically assigns children before execution and reaps descendants on exit.".into(),
        "EnvSanitizer rebuilds child environment from scratch and strips sensitive host variables.".into(),
    ];
    if policy.workspace.isolation == IsolationMode::Staged {
        guarantees.push(
            "Staged workspace physically omits denied workspace secrets (.env*, *.pem, *.key) from the agent working tree.".into(),
        );
    }

    let gaps = vec![
        "NO kernel-level filesystem deny enforcement on Windows v0.1.".into(),
        "NO kernel-level raw-socket or firewall network deny enforcement on Windows v0.1 (processes ignoring HTTP_PROXY/HTTPS_PROXY can connect directly).".into(),
        "NO controlling-TTY / ConPTY keystroke-injection isolation on Windows v0.1.".into(),
    ];

    let mut warnings = vec![
        "Windows v0.1 runs in Audit + Proxy + Win32 Job Object mode: NO kernel-level filesystem or raw-socket deny enforcement.".into(),
        "Staged workspace physically omits workspace secrets, and Win32 Job Object (KILL_ON_JOB_CLOSE) reaps child/MCP processes on exit.".into(),
    ];

    if policy.workspace.isolation == IsolationMode::Live {
        warnings.push(
            "Workspace running in 'live' mode: concurrent host processes may observe mutations before post-session Quarantine Gate, and workspace secrets are NOT physically omitted.".into(),
        );
    }
    if policy.workspace.agent_state_mode == AgentStateMode::HostRw {
        warnings.push(
            "agent_state_mode = 'host_rw': agent has direct write access to host agent config paths.".into(),
        );
    }
    if cli_allow_audit_only && !policy.windows.allow_audit_only_mode {
        warnings.push("Audit-only mode opted in via CLI flag --allow-audit-only.".into());
    }

    Ok(EnforcementReport {
        tier: EnforcementTier::WindowsAudit,
        os: "windows".into(),
        kernel_info: format!("windows-{}", std::env::consts::ARCH),
        landlock_abi: None,
        seccomp_active: false,
        userns_active: false,
        netns_active: false,
        pidns_active: false,
        pty_isolated: false,
        guarantees,
        gaps,
        warnings,
    })
}

/// Quotes a single Windows command-line argument according to Microsoft CRT / `CommandLineToArgvW`
/// escaping rules.
pub fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs_quotes {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a NUL-terminated UTF-16 `lpCommandLine` buffer for Win32 `CreateProcessW`.
pub fn build_windows_command_line(program: &str, args: &[String]) -> Result<Vec<u16>, CliError> {
    if program.is_empty() {
        return Err(CliError::InvalidArgument(
            "command must not be empty".into(),
        ));
    }
    if program.contains('\0') {
        return Err(CliError::InvalidArgument(
            "command must not contain NUL byte".into(),
        ));
    }
    let mut joined = quote_windows_arg(program);
    for arg in args {
        if arg.contains('\0') {
            return Err(CliError::InvalidArgument(
                "command argument must not contain NUL byte".into(),
            ));
        }
        joined.push(' ');
        joined.push_str(&quote_windows_arg(arg));
    }
    let mut wide: Vec<u16> = joined.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Builds a case-insensitively sorted, double-NUL-terminated UTF-16 `CREATE_UNICODE_ENVIRONMENT`
/// block for Win32 `CreateProcessW`.
pub fn build_windows_env_block(vars: &BTreeMap<String, String>) -> Result<Vec<u16>, CliError> {
    let mut entries: Vec<(&str, &str, Vec<u16>)> = Vec::with_capacity(vars.len());
    for (k, v) in vars {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(CliError::InvalidArgument(
                "environment variable contains invalid NUL or '=' character".into(),
            ));
        }
        let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
        entries.push((k.as_str(), v.as_str(), sort_key));
    }
    entries.sort_by(|a, b| a.2.cmp(&b.2));

    let mut block: Vec<u16> = Vec::new();
    for (k, v, _) in entries {
        block.extend(k.encode_utf16());
        block.push('=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Executes a command under the honest Windows Audit + Proxy + Win32 Job Object backend.
///
/// Backwards-compatible wrapper delegating to [`run_windows_audit_sandbox_with_control`].
pub fn run_windows_audit_sandbox(
    spec: &SandboxSpec,
    cli_allow_audit_only: bool,
    proxy_sink: Option<ProxyEventSink>,
) -> Result<SandboxOutcome, CliError> {
    run_windows_audit_sandbox_with_control(spec, cli_allow_audit_only, proxy_sink, None)
}

/// Executes a command under the honest Windows Audit + Proxy + Win32 Job Object backend with an
/// optional live [`ChildControlHandle`] (`CRIT-M3-01`, `CRIT-M3-03`, `HIGH-M3-01`).
///
/// On Windows:
/// 1. Enforces [`check_windows_audit_opt_in`] fail-closed (`EXP-024`).
/// 2. Binds an [`EgressProxy`] on `127.0.0.1:0` and sanitizes child environment via `EnvSanitizer`.
/// 3. Spawns the child via Win32 `CreateProcessW` with `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT`.
/// 4. Atomically assigns `pi.hProcess` to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object BEFORE
///    a single user-mode instruction executes (terminating fail-closed on assignment failure).
/// 5. Registers a lock-guarded `TerminateJobObject` abort hook on `control`, calls `ResumeThread`,
///    polls `WaitForSingleObject` in 100ms intervals while inspecting active Job Object processes for
///    MCP children, marks `control` exited before closing handles, and drops the Job Object to
///    atomically reap any surviving descendants.
///
/// On non-Windows hosts, returns [`CliError::InvalidArgument`].
#[cfg(windows)]
pub fn run_windows_audit_sandbox_with_control(
    spec: &SandboxSpec,
    cli_allow_audit_only: bool,
    proxy_sink: Option<ProxyEventSink>,
    control: Option<ChildControlHandle>,
) -> Result<SandboxOutcome, CliError> {
    win_impl::run_windows_audit_sandbox_with_control(
        spec,
        cli_allow_audit_only,
        proxy_sink,
        control,
    )
}

/// Non-Windows stub for [`run_windows_audit_sandbox_with_control`].
#[cfg(not(windows))]
pub fn run_windows_audit_sandbox_with_control(
    spec: &SandboxSpec,
    cli_allow_audit_only: bool,
    proxy_sink: Option<ProxyEventSink>,
    control: Option<ChildControlHandle>,
) -> Result<SandboxOutcome, CliError> {
    let _ = (spec, cli_allow_audit_only, proxy_sink, control);
    Err(CliError::InvalidArgument(
        "windows-audit backend is only supported on Windows".into(),
    ))
}

#[cfg(windows)]
mod win_impl {
    use super::{build_windows_command_line, build_windows_env_block, check_windows_audit_opt_in};
    use crate::error::CliError;
    use cagebox_policy::{
        ChildControlHandle, EgressProxy, EnvSanitizer, IsolationMode, ObservedMcpProcess,
        ProxyEventSink, SandboxOutcome, SandboxSpec,
    };
    use cagebox_snapshot::is_mcp_server_argv;
    use chrono::{SecondsFormat, Utc};
    use std::collections::HashSet;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::{Arc, Mutex};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_MORE_DATA, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetExitCodeProcess,
        OpenProcess, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW, ResumeThread, STARTUPINFOW, TerminateProcess,
        WaitForSingleObject,
    };

    /// Wraps a Win32 `HANDLE` for cross-thread sharing guarded by a `Mutex<Option<SendHandle>>`
    /// that is cleared strictly before `CloseHandle` (preserving pointer provenance and ensuring
    /// zero use-after-close).
    struct SendHandle(HANDLE);

    // SAFETY: Win32 Job Object handles are kernel-wide process-table objects safe to signal from
    // another thread while synchronized against `CloseHandle` via the enclosing `Mutex`.
    unsafe impl Send for SendHandle {}

    struct Win32JobObject {
        shared_handle: Arc<Mutex<Option<SendHandle>>>,
    }

    impl Win32JobObject {
        fn new_kill_on_close() -> Result<Self, CliError> {
            // SAFETY: NULL security attributes and NULL name create a non-inheritable anonymous
            // Job Object owned by the current process.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(CliError::Io(std::io::Error::last_os_error()));
            }

            let job = Self {
                shared_handle: Arc::new(Mutex::new(Some(SendHandle(handle)))),
            };
            // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a C POD struct valid when zeroed.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `handle` is valid and owned by `job`; `info` matches its exact byte size.
            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(CliError::Io(std::io::Error::last_os_error()));
            }

            Ok(job)
        }

        fn assign_process(&self, process_handle: HANDLE) -> Result<(), std::io::Error> {
            let guard = self.shared_handle.lock().unwrap_or_else(|e| e.into_inner());
            let Some(SendHandle(job_handle)) = *guard else {
                return Err(std::io::Error::other("Win32 Job Object handle closed"));
            };
            // SAFETY: Both handles are valid Win32 handles while `guard` is held.
            let ok = unsafe { AssignProcessToJobObject(job_handle, process_handle) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }

        fn shared_handle_clone(&self) -> Arc<Mutex<Option<SendHandle>>> {
            Arc::clone(&self.shared_handle)
        }

        fn query_process_ids(&self) -> Vec<u32> {
            let guard = self.shared_handle.lock().unwrap_or_else(|e| e.into_inner());
            let Some(SendHandle(job_handle)) = *guard else {
                return Vec::new();
            };
            query_job_process_ids(job_handle)
        }
    }

    impl Drop for Win32JobObject {
        fn drop(&mut self) {
            let taken = {
                let mut guard = self.shared_handle.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(SendHandle(h)) = taken
                && !h.is_null()
            {
                // SAFETY: `h` was removed from `shared_handle` under lock strictly BEFORE closing,
                // guaranteeing any concurrent abort hook either completed `TerminateJobObject`
                // before this point or observes `None`. With `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
                // closing `h` atomically terminates all remaining processes in the job.
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    struct ProcessHandleGuard {
        process: HANDLE,
        thread: HANDLE,
    }

    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if !self.thread.is_null() {
                // SAFETY: `self.thread` is uniquely owned by `self`.
                unsafe {
                    let _ = CloseHandle(self.thread);
                }
                self.thread = std::ptr::null_mut();
            }
            if !self.process.is_null() {
                // SAFETY: `self.process` is uniquely owned by `self`.
                unsafe {
                    let _ = CloseHandle(self.process);
                }
                self.process = std::ptr::null_mut();
            }
        }
    }

    struct WindowsControlGuard<'a> {
        control: Option<&'a ChildControlHandle>,
    }

    impl<'a> WindowsControlGuard<'a> {
        fn new(control: Option<&'a ChildControlHandle>) -> Self {
            Self { control }
        }
    }

    impl Drop for WindowsControlGuard<'_> {
        fn drop(&mut self) {
            if let Some(ctrl) = self.control {
                ctrl.mark_exited();
            }
        }
    }

    fn encode_wide_nul(os_str: &OsStr) -> Result<Vec<u16>, CliError> {
        let mut wide: Vec<u16> = os_str.encode_wide().collect();
        if wide.contains(&0) {
            return Err(CliError::InvalidArgument(
                "working directory path contains NUL byte".into(),
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    pub(super) fn run_windows_audit_sandbox_with_control(
        spec: &SandboxSpec,
        cli_allow_audit_only: bool,
        proxy_sink: Option<ProxyEventSink>,
        control: Option<ChildControlHandle>,
    ) -> Result<SandboxOutcome, CliError> {
        let enforcement = check_windows_audit_opt_in(&spec.policy, cli_allow_audit_only)?;
        if spec.command.is_empty() {
            return Err(CliError::InvalidArgument(
                "command must not be empty".into(),
            ));
        }

        let mut proxy = EgressProxy::bind_loopback(&spec.policy.network, proxy_sink)?;
        let proxy_port = proxy.port();

        let staged_dir = if spec.policy.workspace.isolation == IsolationMode::Staged {
            Some(spec.working_dir.as_path())
        } else {
            None
        };

        let mut sanitized = if spec.env.is_empty() {
            EnvSanitizer::sanitize(
                std::env::vars(),
                &spec.policy,
                proxy_port,
                &spec.session_id,
                &spec.session_tmpdir,
                spec.agent_home_dir.as_deref(),
                &spec.resolved_paths.workspace_root,
                staged_dir,
            )?
        } else {
            EnvSanitizer::sanitize(
                spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                &spec.policy,
                proxy_port,
                &spec.session_id,
                &spec.session_tmpdir,
                spec.agent_home_dir.as_deref(),
                &spec.resolved_paths.workspace_root,
                staged_dir,
            )?
        };

        // Preserve essential non-secret Windows OS runtime variables so Winsock2, cmd.exe,
        // powershell.exe, and core Windows DLLs initialize cleanly under sanitized env.
        for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"] {
            if !sanitized.vars.keys().any(|k| k.eq_ignore_ascii_case(key))
                && let Ok(val) = std::env::var(key)
            {
                sanitized.vars.insert(key.into(), val);
            }
        }

        let mut cmd_line = build_windows_command_line(&spec.command, &spec.args)?;
        let env_block = build_windows_env_block(&sanitized.vars)?;
        let cwd_wide = encode_wide_nul(spec.working_dir.as_os_str())?;

        let job = Win32JobObject::new_kill_on_close()?;

        // SAFETY: `STARTUPINFOW` and `PROCESS_INFORMATION` are C POD structs valid when zeroed.
        let mut startup_info: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup_info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        // Zero-race spawn (`CRIT-M3-03`, `EXP-061`): create process SUSPENDED so ZERO user-mode
        // instructions run before `AssignProcessToJobObject` succeeds.
        // SAFETY: All UTF-16 buffers are valid and NUL-terminated for the duration of the call.
        let created = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // bInheritHandles = TRUE so inherited console/redirected stdio pipes work
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &startup_info,
                &mut proc_info,
            )
        };
        if created == 0 {
            let err = std::io::Error::last_os_error();
            drop(job);
            proxy.stop();
            return Err(CliError::Io(err));
        }

        let process_handles = ProcessHandleGuard {
            process: proc_info.hProcess,
            thread: proc_info.hThread,
        };
        let root_pid = proc_info.dwProcessId;

        if let Err(assign_err) = job.assign_process(process_handles.process) {
            // Fail closed: kill the suspended child before closing handles/job.
            // SAFETY: `process_handles.process` is a valid process handle owned by `process_handles`.
            unsafe {
                let _ = TerminateProcess(process_handles.process, 1);
            }
            drop(process_handles);
            drop(job);
            proxy.stop();
            return Err(CliError::Io(assign_err));
        }

        let control_guard = WindowsControlGuard::new(control.as_ref());
        if let Some(ref ctrl) = control {
            let abort_job_ref = job.shared_handle_clone();
            ctrl.register_process_with_abort_hook(
                root_pid,
                Arc::new(move || {
                    let guard = abort_job_ref.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(SendHandle(job_handle)) = *guard
                        && !job_handle.is_null()
                    {
                        // SAFETY: `job_handle` is guaranteed open while `guard` is held because
                        // `Win32JobObject::drop` takes this mutex and clears `None` before
                        // calling `CloseHandle`.
                        unsafe {
                            let _ = TerminateJobObject(job_handle, 1);
                        }
                    }
                }),
            );
        }

        // Only AFTER Job Object assignment and abort-hook registration succeed, resume execution.
        // SAFETY: `process_handles.thread` is a valid suspended thread handle.
        let resume_rc = unsafe { ResumeThread(process_handles.thread) };
        if resume_rc == u32::MAX {
            let err = std::io::Error::last_os_error();
            unsafe {
                let _ = TerminateProcess(process_handles.process, 1);
            }
            drop(control_guard);
            drop(process_handles);
            drop(job);
            proxy.stop();
            return Err(CliError::Io(err));
        }

        // Poll child exit in 100ms intervals while inspecting Job Object member PIDs for MCP
        // children (`HIGH-M3-01`).
        let mut observed_mcp: Vec<ObservedMcpProcess> = Vec::new();
        let mut seen_mcp_pids: HashSet<u32> = HashSet::new();

        loop {
            for proc_mcp in scan_windows_job_mcp_processes(&job, root_pid) {
                if seen_mcp_pids.insert(proc_mcp.pid) {
                    observed_mcp.push(proc_mcp);
                }
            }

            // SAFETY: `process_handles.process` is a valid process handle.
            let wait_rc = unsafe { WaitForSingleObject(process_handles.process, 100) };
            if wait_rc == WAIT_OBJECT_0 {
                break;
            }
            if wait_rc == WAIT_TIMEOUT {
                continue;
            }
            let err = std::io::Error::last_os_error();
            drop(control_guard);
            drop(process_handles);
            drop(job);
            proxy.stop();
            return Err(CliError::Io(err));
        }

        let mut raw_exit_code: u32 = 1;
        // SAFETY: `process_handles.process` has terminated (`WAIT_OBJECT_0`).
        let got_exit = unsafe { GetExitCodeProcess(process_handles.process, &mut raw_exit_code) };
        let exit_code = if got_exit != 0 {
            raw_exit_code as i32
        } else {
            1
        };

        // Mark control handle exited BEFORE closing handles/job so no recycled PID is signaled.
        drop(control_guard);
        drop(process_handles);
        // Closing the Job Object handle atomically terminates any surviving MCP/child processes.
        drop(job);
        proxy.stop();

        Ok(SandboxOutcome {
            exit_code,
            enforcement,
            observed_mcp,
        })
    }

    fn query_job_process_ids(job_handle: HANDLE) -> Vec<u32> {
        let mut cap_pids: usize = 64;
        let header_size = std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        let word_size = std::mem::size_of::<usize>();
        let list_offset = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);

        loop {
            let needed_bytes = header_size + word_size.saturating_mul(cap_pids);
            let words = needed_bytes.div_ceil(word_size);
            let mut buf = vec![0usize; words];
            let byte_len = (buf.len() * word_size) as u32;
            let mut ret_len: u32 = 0;

            // SAFETY: `buf` is aligned to `usize` (>= `JOBOBJECT_BASIC_PROCESS_ID_LIST` alignment)
            // and has capacity `byte_len` bytes.
            let ok = unsafe {
                QueryInformationJobObject(
                    job_handle,
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast(),
                    byte_len,
                    &mut ret_len,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_MORE_DATA as i32) && cap_pids < 4096 {
                    cap_pids *= 2;
                    continue;
                }
                return Vec::new();
            }

            let list_ptr = buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
            let max_fit = ((buf.len() * word_size).saturating_sub(list_offset)) / word_size;
            // SAFETY: `QueryInformationJobObject` populated `JOBOBJECT_BASIC_PROCESS_ID_LIST`
            // within `buf`, and `count` is clamped strictly to `max_fit`.
            let count = unsafe { ((*list_ptr).NumberOfProcessIdsInList as usize).min(max_fit) };
            let pids_base = unsafe { (&raw const (*list_ptr).ProcessIdList).cast::<usize>() };
            let mut pids = Vec::with_capacity(count);
            for idx in 0..count {
                // SAFETY: `idx < count <= max_fit`, so `pids_base.add(idx)` is in-bounds of `buf`.
                let raw_pid = unsafe { *pids_base.add(idx) };
                if let Ok(pid) = u32::try_from(raw_pid)
                    && pid > 0
                {
                    pids.push(pid);
                }
            }
            return pids;
        }
    }

    fn query_process_image_path(pid: u32) -> Option<String> {
        // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `handle` is valid and `buf` holds `len` UTF-16 code units.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        // SAFETY: `handle` was opened above and is closed unconditionally.
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        let actual = (len as usize).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..actual]))
    }

    fn scan_windows_job_mcp_processes(
        job: &Win32JobObject,
        root_pid: u32,
    ) -> Vec<ObservedMcpProcess> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut found = Vec::new();
        for pid in job.query_process_ids() {
            let Some(image_path) = query_process_image_path(pid) else {
                continue;
            };
            let argv = vec![image_path.clone()];
            if is_mcp_server_argv(&argv) {
                let name = image_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&image_path)
                    .to_string();
                found.push(ObservedMcpProcess {
                    pid,
                    ppid: root_pid,
                    name,
                    argv,
                    observed_at: now.clone(),
                });
            }
        }
        found
    }
}
