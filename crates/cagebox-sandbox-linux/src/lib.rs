//! Linux kernel containment backend for CageBox.
//!
//! Provides:
//! - Dynamic runtime capability probing (Landlock ABI v1..v10+, unprivileged userns/AppArmor, seccomp, Btrfs)
//! - **Tier 1**: `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID` + `SCM_RIGHTS` listener-FD
//!   proxy bridge + `/tmp`/`/run`/`/dev/shm` tmpfs masking + private `/proc` + Landlock + seccomp-bpf + PTY proxy
//! - **Tier 2** (fallback when userns is unavailable): Landlock ABI >= v4 FS/TCP + hardened seccomp-bpf
//!   + `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG` orphan reaping + PTY proxy
//! - Clean non-Linux stubs so the Cargo workspace builds cleanly on macOS and Windows.

pub mod error;

#[cfg(target_os = "linux")]
mod child_util;
#[cfg(target_os = "linux")]
pub mod landlock_rules;
#[cfg(target_os = "linux")]
pub mod probe;
#[cfg(target_os = "linux")]
pub mod pty;
#[cfg(target_os = "linux")]
pub mod runner;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod tier1;
#[cfg(target_os = "linux")]
pub mod tier2;

pub use error::LinuxSandboxError;

#[cfg(target_os = "linux")]
pub use probe::{LinuxCapabilities, is_btrfs, probe_capabilities};
#[cfg(target_os = "linux")]
pub use runner::run_sandboxed;

use cagebox_policy::{ChildControlHandle, DnsResolver, EnforcementTier};
use std::sync::Arc;

/// Optional overrides controlling Linux sandbox execution (primarily for CI & Exploit-TDD tests).
#[derive(Clone, Default)]
pub struct LinuxSandboxOptions {
    /// Explicitly force `EnforcementTier::LinuxTier1` or `EnforcementTier::LinuxTier2` so tests
    /// and CI can verify both tiers deterministically on any capable Linux host.
    pub force_tier: Option<EnforcementTier>,
    /// Override the detected Landlock ABI downward (for testing ABI-gated fail-closed behavior).
    pub override_landlock_abi: Option<u32>,
    /// Allocate an isolated PTY even when stdin is not a TTY (for non-interactive PTY/TIOCSTI tests).
    pub force_pty: bool,
    /// Optional custom DNS resolver for the host Egress Proxy (defaults to `SystemDnsResolver`).
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// Optional live process-tree control handle (`SpiralWatcher` pause/abort & `McpObserver`).
    pub control: Option<ChildControlHandle>,
}

impl std::fmt::Debug for LinuxSandboxOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxSandboxOptions")
            .field("force_tier", &self.force_tier)
            .field("override_landlock_abi", &self.override_landlock_abi)
            .field("force_pty", &self.force_pty)
            .field(
                "dns_resolver",
                &self.dns_resolver.as_ref().map(|_| "<custom>"),
            )
            .field("control", &self.control)
            .finish()
    }
}

#[cfg(not(target_os = "linux"))]
/// Non-Linux stub of runtime Linux capability probe results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxCapabilities {
    pub kernel_release: String,
    pub landlock_abi: Option<u32>,
    pub userns_available: bool,
    pub userns_error: Option<String>,
    pub seccomp_available: bool,
}

#[cfg(not(target_os = "linux"))]
pub fn probe_capabilities() -> LinuxCapabilities {
    LinuxCapabilities {
        kernel_release: "non-linux".to_string(),
        landlock_abi: None,
        userns_available: false,
        userns_error: Some("Linux sandbox backend is only supported on Linux".to_string()),
        seccomp_available: false,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn is_btrfs(_path: &std::path::Path) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub fn run_sandboxed(
    _spec: &cagebox_policy::SandboxSpec,
    _options: LinuxSandboxOptions,
    _proxy_sink: Option<cagebox_policy::ProxyEventSink>,
) -> Result<cagebox_policy::SandboxOutcome, LinuxSandboxError> {
    Err(LinuxSandboxError::UnsupportedOs)
}
