use std::io;
use thiserror::Error;

/// Fail-closed errors returned by the macOS Seatbelt sandbox backend.
#[derive(Debug, Error)]
pub enum MacosSandboxError {
    #[error("macOS Seatbelt sandbox is only supported on macOS")]
    UnsupportedOs,

    #[error("fail-closed: /usr/bin/sandbox-exec was not found or is not executable")]
    SandboxExecNotFound,

    #[error(
        "fail-closed: nested macOS Seatbelt sandbox detected (forbidden-sandbox-reinit); refusing to run unsandboxed"
    )]
    NestedSandboxDetected,

    #[error("invalid path for macOS Seatbelt profile: {0}")]
    InvalidPath(String),

    #[error("SBPL injection rejected: {0}")]
    SbplInjectionRejected(String),

    #[error("failed to write temporary SBPL profile: {0}")]
    ProfileWriteFailed(#[source] io::Error),

    #[error("PTY proxy error: {0}")]
    PtyFailed(String),

    #[error("failed to execute sandboxed process: {0}")]
    ExecFailed(String),

    #[error("egress proxy error: {0}")]
    ProxyError(#[from] cagebox_policy::PolicyError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}
