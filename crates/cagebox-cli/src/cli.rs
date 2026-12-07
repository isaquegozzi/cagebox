use cagebox_policy::IsolationMode;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// CageBox single-binary CLI (`docs/ARCHITECTURE.md` §5).
#[derive(Debug, Parser)]
#[command(
    name = "cagebox",
    version,
    about = "Zero-Docker fail-closed security sandbox, Trust-Handoff quarantine gate, and time-travel supervisor for coding agents"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a coding agent or command inside the CageBox sandbox with egress proxy, snapshots, and quarantine handoff.
    Run(RunArgs),

    /// Generate a default `cagebox.toml` policy in the current workspace.
    Init(InitArgs),

    /// Audit host kernel capabilities (Landlock ABI, userns/AppArmor, Seatbelt, Btrfs/APFS), orphan stagings, and `cagebox.toml`.
    Doctor(DoctorArgs),

    /// Show latest/active session status, enforcement tier, pending quarantine count, and latest checkpoint.
    Status(StatusArgs),

    /// Inspect built-in agent presets (`claude`, `codex`, `opencode`, `cursor`, `agy`).
    Preset(PresetArgs),

    /// Review, inspect, approve, or reject quarantined deferred-execution mutations.
    Handoff(HandoffArgs),

    /// List snapshot checkpoints and diff between snapshot steps.
    Snapshots(SnapshotsArgs),

    /// Atomically rewind the workspace to a recorded snapshot step.
    Rewind(RewindArgs),

    /// Query events from the tamper-evident SQLite Flight Recorder.
    Log(LogArgs),

    /// Export or verify a Proof-of-Execution Receipt (Markdown or JSON).
    Receipt(ReceiptArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliIsolationMode {
    Staged,
    Live,
}

impl From<CliIsolationMode> for IsolationMode {
    fn from(value: CliIsolationMode) -> Self {
        match value {
            CliIsolationMode::Staged => Self::Staged,
            CliIsolationMode::Live => Self::Live,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReceiptFormat {
    Markdown,
    Json,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Built-in agent preset to merge before project `cagebox.toml`.
    #[arg(long)]
    pub preset: Option<String>,

    /// Explicit path to a policy TOML file (defaults to `./cagebox.toml` if present).
    #[arg(long)]
    pub policy: Option<PathBuf>,

    /// Override workspace isolation mode (`staged` or `live`).
    #[arg(long, value_enum)]
    pub mode: Option<CliIsolationMode>,

    /// Fail closed on Linux if unprivileged user/net namespaces (Tier 1) are unavailable.
    #[arg(long)]
    pub strict_netns: bool,

    /// Explicitly acknowledge Windows v0.1 Audit + Proxy + Job Object mode (no kernel FS/network deny).
    #[arg(long)]
    pub allow_audit_only: bool,

    /// Explicitly opt into degraded `live` mode on Linux Tier 2 (no mount-ns `.env*` bind-masking).
    #[arg(long)]
    pub allow_degraded_live: bool,

    /// Explicitly opt into Linux Tier 2 without Landlock ABI >= 4 TCP enforcement.
    #[arg(long)]
    pub allow_no_net_enforce: bool,

    /// Do not prompt interactively for quarantine items (exits with code 42 if items remain pending).
    #[arg(long)]
    pub non_interactive: bool,

    /// Command and arguments to execute inside the sandbox (pass after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Base preset to configure in `[cagebox].preset` (`claude`, `codex`, `opencode`, `cursor`, `agy`).
    #[arg(long)]
    pub preset: Option<String>,

    /// Overwrite an existing `cagebox.toml` file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Remove orphaned staging and ephemeral agent-home directories left by dead supervisors.
    #[arg(long)]
    pub sweep: bool,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Inspect a specific session ID instead of the latest session.
    #[arg(long)]
    pub session: Option<String>,
}

#[derive(Debug, Args)]
pub struct PresetArgs {
    #[command(subcommand)]
    pub action: PresetCommand,
}

#[derive(Debug, Subcommand)]
pub enum PresetCommand {
    /// List all embedded agent presets.
    List,

    /// Show the embedded TOML policy for a named preset.
    Show {
        /// Preset name (`claude`, `codex`, `opencode`, `cursor`, `agy`).
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct HandoffArgs {
    /// Session ID to inspect (defaults to latest session for this workspace).
    #[arg(long, global = true)]
    pub session: Option<String>,

    /// Allow `approve` to overwrite a host file that drifted concurrently since session start.
    #[arg(long, global = true)]
    pub allow_drift: bool,

    #[command(subcommand)]
    pub action: Option<HandoffCommand>,
}

#[derive(Debug, Subcommand)]
pub enum HandoffCommand {
    /// List quarantined items in the session.
    List,

    /// Render a colored unified diff for a specific quarantine item.
    Show {
        /// Quarantine item ID (e.g. `q-0001-abcdef123456`).
        id: String,
    },

    /// Verify BLAKE3 integrity and atomically apply a quarantined mutation to the host workspace.
    Approve {
        /// Quarantine item ID.
        id: String,
    },

    /// Reject a quarantined mutation without modifying the host workspace.
    Reject {
        /// Quarantine item ID.
        id: String,
    },
}

#[derive(Debug, Args)]
pub struct SnapshotsArgs {
    /// Session ID to inspect (defaults to latest session for this workspace).
    #[arg(long, global = true)]
    pub session: Option<String>,

    #[command(subcommand)]
    pub action: Option<SnapshotsCommand>,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotsCommand {
    /// List snapshot checkpoints for the session.
    List,

    /// Show added, modified, and removed files between two snapshot steps.
    Diff {
        /// Earlier snapshot step number.
        step_a: i64,
        /// Later snapshot step number.
        step_b: i64,
    },
}

#[derive(Debug, Args)]
pub struct RewindArgs {
    /// Target snapshot step number to restore.
    pub step: i64,

    /// Session ID containing the snapshot (defaults to latest session).
    #[arg(long)]
    pub session: Option<String>,

    /// Show planned restore actions without modifying the workspace.
    #[arg(long)]
    pub dry_run: bool,

    /// Also clean excluded cache directories (`target/`, `node_modules/`, `.venv/`) during live rewind.
    #[arg(long)]
    pub clean_excluded: bool,

    /// Skip taking a pre-rewind safety snapshot (emergency recovery when workspace contains unreadable, special, or oversized files).
    #[arg(long)]
    pub no_pre_rewind: bool,
}

#[derive(Debug, Args)]
pub struct LogArgs {
    /// Session ID to query (defaults to latest session).
    #[arg(long)]
    pub session: Option<String>,

    /// Filter events by kind (e.g. `net_deny`, `net_allow`, `spiral_alert`, `quarantine_hold`).
    #[arg(long)]
    pub kind: Option<String>,

    /// Maximum number of most recent matching events to display.
    #[arg(long)]
    pub limit: Option<usize>,

    /// Emit raw JSON array of event records.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ReceiptArgs {
    #[command(subcommand)]
    pub action: Option<ReceiptCommand>,

    /// Session ID to export (defaults to latest session).
    pub session_id: Option<String>,

    /// Output format (`markdown` or `json`).
    #[arg(long, value_enum)]
    pub format: Option<ReceiptFormat>,

    /// Write the rendered receipt safely to a file instead of stdout (atomic, rejects symlinks).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum ReceiptCommand {
    /// Verify the structural and cryptographic integrity of a JSON Proof-of-Execution Receipt.
    Verify {
        /// Path to the JSON receipt file.
        path: PathBuf,

        /// Verify only the receipt schema and cryptographic `receipt_hash` without checking `recorder.db`.
        #[arg(long)]
        offline: bool,
    },
}
