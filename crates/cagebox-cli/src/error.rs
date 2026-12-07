use thiserror::Error;

/// Fail-closed CLI error type for `cagebox`.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("policy error: {0}")]
    Policy(#[from] cagebox_policy::PolicyError),

    #[error("handoff error: {0}")]
    Handoff(#[from] cagebox_handoff::HandoffError),

    #[error("snapshot/recorder error: {0}")]
    Snapshot(#[from] cagebox_snapshot::SnapshotError),

    #[error("Linux sandbox error: {0}")]
    LinuxSandbox(#[from] cagebox_sandbox_linux::LinuxSandboxError),

    #[error("macOS sandbox error: {0}")]
    MacosSandbox(#[from] cagebox_sandbox_macos::MacosSandboxError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(
        "fail-closed: Windows v0.1 runs in Audit + Proxy + Win32 Job Object mode with NO kernel-level filesystem or raw-socket deny enforcement. Opt in explicitly via `[windows].allow_audit_only_mode = true` in cagebox.toml or pass `--allow-audit-only`."
    )]
    AuditOnlyOptInRequired,

    #[error(
        "{count} quarantine item(s) remain PENDING review (run `cagebox handoff list` to inspect and approve/reject)"
    )]
    QuarantinePending { count: usize },

    #[error("sandboxed command exited with status {0}")]
    CommandFailed(i32),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("not found: {0}")]
    NotFound(String),
}

impl CliError {
    /// Returns the deterministic process exit code associated with this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::QuarantinePending { .. } => cagebox_handoff::EXIT_CODE_QUARANTINE_PENDING,
            Self::CommandFailed(code) => {
                if *code == 0 {
                    1
                } else {
                    *code
                }
            }
            Self::InvalidArgument(_) => 2,
            _ => 1,
        }
    }
}
