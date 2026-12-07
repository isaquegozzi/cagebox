use crate::schema::Policy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Workspace isolation strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    /// Default fail-closed zero-TOCTOU mode: agent executes inside an isolated CoW clone.
    #[default]
    Staged,
    /// Opt-in live workspace mode (requires Linux mount-ns or macOS Seatbelt; discloses live race window).
    Live,
}

impl std::fmt::Display for IsolationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Staged => write!(f, "staged"),
            Self::Live => write!(f, "live"),
        }
    }
}

/// Strategy for handling host coding-agent configuration directories (`~/.claude`, `~/.codex`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentStateMode {
    /// Default fail-closed mode: seeds minimal config into an ephemeral per-session overlay.
    #[default]
    EphemeralOverlay,
    /// Explicit opt-in mode allowing direct RW access to host agent config dirs (flagged in Receipt).
    HostRw,
}

/// Effective OS enforcement tier — always reported honestly in banners and Receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementTier {
    LinuxTier1,
    LinuxTier2,
    MacosSeatbelt,
    WindowsAudit,
}

impl std::fmt::Display for EnforcementTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LinuxTier1 => write!(f, "linux-tier1"),
            Self::LinuxTier2 => write!(f, "linux-tier2"),
            Self::MacosSeatbelt => write!(f, "macos-seatbelt"),
            Self::WindowsAudit => write!(f, "windows-audit"),
        }
    }
}

/// Honest runtime enforcement report persisted in Flight Recorder and Proof-of-Execution Receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementReport {
    pub tier: EnforcementTier,
    pub os: String,
    pub kernel_info: String,
    pub landlock_abi: Option<u32>,
    pub seccomp_active: bool,
    pub userns_active: bool,
    pub netns_active: bool,
    pub pidns_active: bool,
    pub pty_isolated: bool,
    pub guarantees: Vec<String>,
    pub gaps: Vec<String>,
    pub warnings: Vec<String>,
}

/// Canonicalized paths resolved and validated against `hard_deny_paths`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    pub workspace_root: PathBuf,
    pub hard_deny_paths: Vec<PathBuf>,
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    pub seed_ro_paths: Vec<PathBuf>,
}

/// Full execution specification handed to an OS sandbox backend.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub session_id: String,
    pub command: String,
    pub args: Vec<String>,
    /// Working directory inside the sandbox (staged dir in `staged` mode, host workspace in `live` mode).
    pub working_dir: PathBuf,
    /// Ephemeral session TMPDIR.
    pub session_tmpdir: PathBuf,
    /// Ephemeral per-session agent-state overlay directory (if `EphemeralOverlay`).
    pub agent_home_dir: Option<PathBuf>,
    /// Fully sanitized child environment variables.
    pub env: BTreeMap<String, String>,
    /// Canonicalized & hard-deny-validated paths.
    pub resolved_paths: ResolvedPaths,
    /// Host-side proxy port (`0` when Linux Tier 1 creates its own netns listener via `SCM_RIGHTS`).
    pub proxy_port: u16,
    /// Effective merged policy.
    pub policy: Policy,
    /// Allow live mode degradation when explicitly opted in via CLI flag.
    pub allow_degraded_live: bool,
    /// Allow Linux Tier 2 without Landlock ABI >= 4 TCP enforcement when explicitly opted in.
    pub allow_no_net_enforce: bool,
}

/// Metadata recorded when CageBox observes a child MCP server process in the session tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedMcpProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub argv: Vec<String>,
    pub observed_at: String,
}

/// Outcome returned by an OS sandbox backend after the process tree terminates and is reaped.
#[derive(Debug, Clone)]
pub struct SandboxOutcome {
    pub exit_code: i32,
    pub enforcement: EnforcementReport,
    pub observed_mcp: Vec<ObservedMcpProcess>,
}

type AbortHook = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct ChildControlState {
    pid: Option<u32>,
    pgid: Option<u32>,
    exited: bool,
    pending_pause: bool,
    pending_abort: bool,
    abort_hook: Option<AbortHook>,
}

/// Thread-safe control handle linking a running sandboxed process tree to the supervisor's
/// `SpiralWatcher` (`on_spiral = pause | abort`, `CRIT-M3-01`) and `McpObserver` (`HIGH-M3-01`).
///
/// Clearing the registered PID via [`Self::mark_exited`] before/after reaping prevents signaling
/// recycled PIDs.
#[derive(Clone, Default)]
pub struct ChildControlHandle {
    state: Arc<Mutex<ChildControlState>>,
    paused: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl std::fmt::Debug for ChildControlHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildControlHandle")
            .field("pid", &self.pid())
            .field("paused", &self.is_paused())
            .field("aborted", &self.is_aborted())
            .finish()
    }
}

impl ChildControlHandle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a spawned Unix child PID and process group ID (PGID).
    /// If `request_abort` or `request_pause` arrived before registration, applies it immediately.
    pub fn register_unix_process(&self, pid: u32, pgid: u32) {
        let (do_abort, do_pause) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.exited {
                return;
            }
            guard.pid = Some(pid);
            guard.pgid = Some(pgid);
            let do_abort = guard.pending_abort;
            let do_pause = !do_abort && guard.pending_pause;
            guard.pending_abort = false;
            guard.pending_pause = false;
            (do_abort, do_pause)
        };
        if do_abort {
            #[cfg(unix)]
            send_unix_signal(pid, Some(pgid), libc::SIGKILL);
        } else if do_pause {
            #[cfg(unix)]
            send_unix_signal(pid, Some(pgid), libc::SIGSTOP);
        }
    }

    /// Registers a spawned process PID plus an OS-specific abort hook (e.g. Win32 `TerminateJobObject`).
    pub fn register_process_with_abort_hook(&self, pid: u32, abort_hook: AbortHook) {
        let do_abort = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.exited {
                return;
            }
            guard.pid = Some(pid);
            guard.abort_hook = Some(abort_hook.clone());
            let do_abort = guard.pending_abort;
            guard.pending_abort = false;
            do_abort
        };
        if do_abort {
            abort_hook();
        }
    }

    /// Marks the child tree as exited so subsequent control signals never touch recycled PIDs.
    pub fn mark_exited(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.exited = true;
        guard.pid = None;
        guard.pgid = None;
        guard.abort_hook = None;
    }

    pub fn pid(&self) -> Option<u32> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).pid
    }

    pub fn pgid(&self) -> Option<u32> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).pgid
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::SeqCst)
    }

    /// Sends `SIGSTOP` to the child process group on Unix (`on_spiral = "pause"`).
    /// Returns `Ok(true)` if signaled/queued on Unix, or `Ok(false)` on platforms without POSIX
    /// job-suspension (allowing the caller to escalate honestly to `request_abort`).
    pub fn request_pause(&self) -> Result<bool, String> {
        self.paused.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let target = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.exited {
                    return Ok(false);
                }
                match guard.pid {
                    Some(pid) => Some((pid, guard.pgid)),
                    None => {
                        guard.pending_pause = true;
                        None
                    }
                }
            };
            if let Some((pid, pgid)) = target {
                send_unix_signal(pid, pgid, libc::SIGSTOP);
            }
            Ok(true)
        }
        #[cfg(not(unix))]
        {
            Ok(false)
        }
    }

    /// Sends `SIGCONT` to resume a paused Unix child tree.
    pub fn request_resume(&self) -> Result<(), String> {
        self.paused.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let target = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.pending_pause = false;
                if guard.exited {
                    None
                } else {
                    guard.pid.map(|pid| (pid, guard.pgid))
                }
            };
            if let Some((pid, pgid)) = target {
                send_unix_signal(pid, pgid, libc::SIGCONT);
            }
        }
        Ok(())
    }

    /// Terminates the entire sandboxed process tree (`SIGKILL` to PGID/PID on Unix, or the
    /// registered Win32 `TerminateJobObject` hook on Windows) for `on_spiral = "abort"`.
    pub fn request_abort(&self) -> Result<(), String> {
        self.aborted.store(true, Ordering::SeqCst);
        let (unix_target, hook) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.exited {
                return Ok(());
            }
            guard.pending_pause = false;
            if guard.pid.is_none() && guard.abort_hook.is_none() {
                guard.pending_abort = true;
                (None, None)
            } else {
                (guard.pid.map(|p| (p, guard.pgid)), guard.abort_hook.clone())
            }
        };
        if let Some(abort_fn) = hook {
            abort_fn();
        }
        #[cfg(unix)]
        if let Some((pid, pgid)) = unix_target {
            send_unix_signal(pid, pgid, libc::SIGKILL);
        }
        #[cfg(not(unix))]
        let _ = unix_target;
        Ok(())
    }
}

#[cfg(unix)]
fn send_unix_signal(pid: u32, pgid: Option<u32>, sig: libc::c_int) {
    if let Some(pg) = pgid
        && let Ok(pg_i32) = i32::try_from(pg)
        && pg_i32 > 1
    {
        unsafe {
            libc::kill(-pg_i32, sig);
        }
    }
    if let Ok(pid_i32) = i32::try_from(pid)
        && pid_i32 > 1
    {
        unsafe {
            libc::kill(pid_i32, sig);
        }
    }
}
