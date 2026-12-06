use crate::schema::Policy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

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
