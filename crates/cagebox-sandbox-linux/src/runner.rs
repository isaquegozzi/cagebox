use crate::child_util::ControlExitGuard;
use crate::error::LinuxSandboxError;
use crate::probe::{LinuxCapabilities, probe_capabilities};
use crate::pty::{PtyPair, stdin_is_tty};
use crate::{LinuxSandboxOptions, tier1, tier2};
use cagebox_policy::{
    AgentStateMode, EnforcementReport, EnforcementTier, IsolationMode, ProxyEventSink,
    SandboxOutcome, SandboxSpec, SystemDnsResolver,
};
use std::sync::Arc;

/// Executes `spec` inside Linux kernel containment (Tier 1 or Tier 2 fallback) and returns
/// the exit code plus a brutally honest `EnforcementReport`.
pub fn run_sandboxed(
    spec: &SandboxSpec,
    options: LinuxSandboxOptions,
    proxy_sink: Option<ProxyEventSink>,
) -> Result<SandboxOutcome, LinuxSandboxError> {
    // Guarantee `mark_exited()` even if pre-flight checks or PTY setup return early.
    let _control_guard = ControlExitGuard::new(options.control.as_ref());

    // Hardening: prevent same-UID sandboxed processes (or children) from reading
    // `/proc/<supervisor>/mem` or `/proc/<supervisor>/environ` or attaching `ptrace`.
    // SAFETY: `PR_SET_DUMPABLE` takes integer arguments only.
    let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };

    let caps = probe_capabilities();

    // Determine effective Landlock ABI (never trust `uname -r`; always fail-closed).
    let detected_abi = caps.landlock_abi.ok_or_else(|| {
        LinuxSandboxError::LandlockUnavailable(
            "kernel does not support Landlock LSM (SYS_landlock_create_ruleset failed)".into(),
        )
    })?;
    let effective_abi = match options.override_landlock_abi {
        Some(0) => {
            return Err(LinuxSandboxError::LandlockUnavailable(
                "Landlock ABI overridden to 0 (unavailable)".into(),
            ));
        }
        Some(forced) => forced.min(detected_abi),
        None => detected_abi,
    };

    if effective_abi < spec.policy.linux.min_landlock_abi {
        return Err(LinuxSandboxError::LandlockAbiTooLow {
            detected: effective_abi,
            required: spec.policy.linux.min_landlock_abi,
        });
    }

    if spec.policy.linux.enable_seccomp && !caps.seccomp_available {
        return Err(LinuxSandboxError::SeccompFailed(
            "seccomp-bpf is not available on this kernel".into(),
        ));
    }

    // Select Tier 1 vs Tier 2 fail-closed.
    let selected_tier = match options.force_tier {
        Some(EnforcementTier::LinuxTier1) => {
            if !caps.userns_available {
                return Err(LinuxSandboxError::UsernsUnavailable(
                    caps.userns_error
                        .clone()
                        .unwrap_or_else(|| "unprivileged user namespaces unavailable".into()),
                ));
            }
            EnforcementTier::LinuxTier1
        }
        Some(EnforcementTier::LinuxTier2) => EnforcementTier::LinuxTier2,
        Some(_) => return Err(LinuxSandboxError::UnsupportedOs),
        None => {
            if caps.userns_available {
                EnforcementTier::LinuxTier1
            } else {
                EnforcementTier::LinuxTier2
            }
        }
    };

    // Pre-check Tier 2 fail-closed gates BEFORE allocating PTY or touching OS resources.
    if selected_tier == EnforcementTier::LinuxTier2 {
        if spec.policy.linux.strict_netns {
            return Err(LinuxSandboxError::UsernsUnavailable(
                caps.userns_error.clone().unwrap_or_else(|| {
                    "linux.strict_netns = true forbids Tier 2 fallback without network namespaces"
                        .into()
                }),
            ));
        }
        if spec.policy.workspace.isolation == IsolationMode::Live && !spec.allow_degraded_live {
            return Err(LinuxSandboxError::LiveModeRequiresMountNs);
        }
        if effective_abi < 4 && !spec.allow_no_net_enforce {
            return Err(LinuxSandboxError::Tier2RequiresLandlockV4 {
                detected: effective_abi,
            });
        }
    }

    let resolver = options
        .dns_resolver
        .unwrap_or_else(|| Arc::new(SystemDnsResolver));

    // Allocate isolated PTY pair when `isolate_pty` is enabled and stdin is a TTY (or forced).
    let is_tty = stdin_is_tty();
    let pty = if spec.policy.workspace.isolate_pty && (is_tty || options.force_pty) {
        Some(PtyPair::open(is_tty)?)
    } else {
        None
    };
    let pty_isolated = pty.is_some();

    let (exit_code, tier2_proxy_port) = match selected_tier {
        EnforcementTier::LinuxTier1 => {
            let code = tier1::run_tier1(
                spec,
                effective_abi,
                pty,
                resolver,
                proxy_sink,
                options.control.as_ref(),
            )?;
            (code, None)
        }
        EnforcementTier::LinuxTier2 => {
            let (code, port) = tier2::run_tier2(
                spec,
                effective_abi,
                pty,
                resolver,
                proxy_sink,
                options.control.as_ref(),
            )?;
            (code, Some(port))
        }
        _ => return Err(LinuxSandboxError::UnsupportedOs),
    };

    let enforcement = build_enforcement_report(
        spec,
        &caps,
        selected_tier,
        effective_abi,
        pty_isolated,
        tier2_proxy_port,
    );

    Ok(SandboxOutcome {
        exit_code,
        enforcement,
        observed_mcp: Vec::new(),
    })
}

fn build_enforcement_report(
    spec: &SandboxSpec,
    caps: &LinuxCapabilities,
    tier: EnforcementTier,
    abi: u32,
    pty_isolated: bool,
    tier2_proxy_port: Option<u16>,
) -> EnforcementReport {
    let seccomp_active = spec.policy.linux.enable_seccomp;
    let mut guarantees = Vec::new();
    let mut gaps = Vec::new();
    let mut warnings = Vec::new();

    match tier {
        EnforcementTier::LinuxTier1 => {
            guarantees.push(format!(
                "Landlock ABI v{abi} filesystem allowlist ($HOME excluded; REFER restricted to RW dirs)"
            ));
            guarantees.push(
                "CLONE_NEWNET isolated loopback + SCM_RIGHTS listener-FD bridge to host Egress Proxy (direct IP/TCP/UDP/raw blocked with ENETUNREACH)".into(),
            );
            guarantees.push(
                "CLONE_NEWNS (MS_REC|MS_PRIVATE) masks /tmp, /run, and /dev/shm with private empty tmpfs".into(),
            );
            guarantees.push(
                "CLONE_NEWPID private /proc + atomic kernel SIGKILL reap of entire process tree (incl. MCP children and setsid orphans)".into(),
            );
            if spec.policy.workspace.isolation == IsolationMode::Live {
                guarantees.push(
                    "Live mode: bind-mounted read-only /dev/null over workspace secret globs (.env*)".into(),
                );
                warnings.push(
                    "Live workspace mode exposes an external host race window before post-session Quarantine Gate".into(),
                );
            }
            if abi < 3 {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v3) lacks FS_TRUNCATE mediation (mitigated by seccomp blocking truncate(2))"
                ));
            }
            if abi >= 6 {
                guarantees.push(
                    "Landlock ABI >= v6 scopes enabled (ABSTRACT_UNIX_SOCKET, SIGNAL)".into(),
                );
            }
            if abi >= 9 {
                guarantees.push(
                    "Landlock ABI >= v9 RESOLVE_UNIX enabled for pathname Unix domain sockets"
                        .into(),
                );
            }
        }
        EnforcementTier::LinuxTier2 => {
            warnings.push(
                "Running in Linux Tier 2 fallback (without unprivileged user namespaces); configure userns / AppArmor profile for Tier 1 isolation".into(),
            );
            guarantees.push(format!(
                "Landlock ABI v{abi} filesystem allowlist ($HOME excluded; /proc root excluded — safe global /proc entries + /proc/self only)"
            ));
            guarantees.push(
                "PR_SET_CHILD_SUBREAPER + PR_SET_PDEATHSIG(SIGKILL) + PGID/descendant reap".into(),
            );
            gaps.push(
                "/proc root is excluded for security (blocking /proc/<pid>/environ and /proc/<pid>/mem); the /proc/self Landlock rule scopes only to the initial agent PID".into(),
            );

            if abi >= 4 {
                if let Some(port) = tier2_proxy_port {
                    guarantees.push(format!(
                        "Landlock ABI >= v4 restricts outbound CONNECT_TCP to ephemeral proxy port {port}"
                    ));
                }
                if !spec.policy.network.allow_loopback_bind_tier2 {
                    guarantees.push(
                        "Landlock ABI >= v4 denies BIND_TCP on all ports (allow_loopback_bind_tier2 = false)".into(),
                    );
                } else {
                    gaps.push(
                        "allow_loopback_bind_tier2 = true disables Landlock BIND_TCP enforcement (may allow binding 0.0.0.0)".into(),
                    );
                    warnings.push("allow_loopback_bind_tier2 = true enabled".into());
                }
                gaps.push(
                    "Landlock ABI v4 filters CONNECT_TCP by port only (not destination IP); an external server listening on the ephemeral HTTPS_PROXY port could bypass proxy IP confinement".into(),
                );
            } else {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v4) cannot enforce TCP connect/bind rules (--allow-no-net-enforce opt-in active)"
                ));
                warnings.push("--allow-no-net-enforce enabled on Landlock ABI < 4".into());
            }

            if abi >= 9 {
                guarantees.push(
                    "Landlock ABI >= v9 (LANDLOCK_ACCESS_FS_RESOLVE_UNIX) mediates and blocks host pathname Unix domain sockets".into(),
                );
            } else if spec.policy.linux.strict_unix_sockets_tier2 && seccomp_active {
                guarantees.push(
                    "linux.strict_unix_sockets_tier2 = true blocks socket(AF_UNIX, ...) via seccomp-bpf".into(),
                );
            } else {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v9) does not mediate connect() to pathname Unix domain sockets (/run/user/$UID/bus, docker.sock, /tmp sockets); enable userns (Tier 1) or set linux.strict_unix_sockets_tier2 = true"
                ));
            }

            if abi >= 6 {
                guarantees.push(
                    "Landlock ABI >= v6 scopes enabled (ABSTRACT_UNIX_SOCKET, SIGNAL)".into(),
                );
            } else {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v6) does not scope abstract Unix domain sockets or cross-process signals"
                ));
            }

            if abi < 3 {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v3) lacks FS_TRUNCATE mediation (mitigated by seccomp blocking truncate(2))"
                ));
            }

            if spec.policy.workspace.isolation == IsolationMode::Live {
                gaps.push(
                    "Degraded live mode without CLONE_NEWNS cannot bind-mount /dev/null over workspace .env* files".into(),
                );
                warnings.push("--allow-degraded-live active in Tier 2".into());
            }
        }
        _ => {}
    }

    guarantees.push(
        "Supervisor PR_SET_DUMPABLE=0, child PR_SET_NO_NEW_PRIVS, and close_range FD hygiene"
            .into(),
    );

    if seccomp_active {
        if tier == EnforcementTier::LinuxTier2 {
            guarantees.push(
                "seccomp-bpf enforces native AUDIT_ARCH/no-x32, 32-bit masked TIOCSTI/TIOCLINUX block, strict socket/socketpair allowlist (AF_INET/AF_INET6 TCP SOCK_STREAM + optional AF_UNIX only; blocks UDP/raw/netlink/tipc/smc/packet/vsock/bluetooth/alg/xdp), and blocks io_uring/ptrace/process_vm/userfaultfd/keyctl/add_key/request_key/bpf/unshare/setns/mount/open_by_handle_at/perf_event_open/kexec/*_module".into(),
            );
        } else {
            guarantees.push(
                "seccomp-bpf enforces native AUDIT_ARCH/no-x32, 32-bit masked TIOCSTI/TIOCLINUX block, and blocks io_uring/ptrace/process_vm/userfaultfd/keyctl/add_key/request_key/bpf/unshare/setns/mount/open_by_handle_at/perf_event_open/kexec/*_module".into(),
            );
        }
    } else {
        gaps.push("seccomp-bpf disabled by policy (linux.enable_seccomp = false)".into());
        warnings.push("linux.enable_seccomp = false weakens syscall and TIOCSTI protection".into());
    }

    if pty_isolated {
        guarantees.push("Isolated PTY proxy active (no direct access to host TTY)".into());
    }

    if spec.policy.workspace.agent_state_mode == AgentStateMode::HostRw {
        warnings.push(
            "workspace.agent_state_mode = \"host_rw\" grants direct write access to host agent config directories".into(),
        );
    }

    EnforcementReport {
        tier,
        os: "linux".to_string(),
        kernel_info: caps.kernel_release.clone(),
        landlock_abi: Some(abi),
        seccomp_active,
        userns_active: tier == EnforcementTier::LinuxTier1,
        netns_active: tier == EnforcementTier::LinuxTier1,
        pidns_active: tier == EnforcementTier::LinuxTier1,
        pty_isolated,
        guarantees,
        gaps,
        warnings,
    }
}
