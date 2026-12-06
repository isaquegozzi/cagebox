use thiserror::Error;

/// Fail-closed error type for the Linux sandbox backend.
#[derive(Debug, Error)]
pub enum LinuxSandboxError {
    #[error("Linux sandbox backend is only supported on Linux")]
    UnsupportedOs,

    #[error("Landlock LSM is unavailable on this kernel: {0}")]
    LandlockUnavailable(String),

    #[error("Landlock ABI v{detected} is below policy minimum ABI v{required}")]
    LandlockAbiTooLow { detected: u32, required: u32 },

    #[error("unprivileged user namespaces unavailable: {0}")]
    UsernsUnavailable(String),

    #[error(
        "live workspace isolation requires Linux mount namespaces (Tier 1); pass --allow-degraded-live to explicitly opt in"
    )]
    LiveModeRequiresMountNs,

    #[error(
        "Linux Tier 2 requires Landlock ABI >= 4 for TCP port filtering (detected ABI v{detected}); pass --allow-no-net-enforce to explicitly opt in"
    )]
    Tier2RequiresLandlockV4 { detected: u32 },

    #[error("seccomp-bpf setup failed: {0}")]
    SeccompFailed(String),

    #[error("Linux namespace setup failed: {0}")]
    NamespaceSetupFailed(String),

    #[error("SCM_RIGHTS listener handoff failed: {0}")]
    ScmRightsFailed(String),

    #[error("PTY isolation failed: {0}")]
    PtyFailed(String),

    #[error("failed to execute sandboxed command: {0}")]
    ExecFailed(String),

    #[error("egress proxy error: {0}")]
    ProxyError(#[from] cagebox_policy::PolicyError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
