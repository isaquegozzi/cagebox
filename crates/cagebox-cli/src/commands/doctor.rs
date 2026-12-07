use crate::cli::DoctorArgs;
use crate::context::{
    DEFAULT_POLICY_FILENAME, current_workspace_root, load_effective_policy, resolve_home_dir,
    short_hash, state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header, write_kv, write_ok, write_warn};
use cagebox_handoff::{safe_read_regular_file, sanitize_terminal_text};
use cagebox_snapshot::{
    SUPERVISOR_PID_FILENAME, is_pid_alive, sibling_pid_marker_path, sweep_orphan_stagings,
};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::ui::format_tier_badge_with_color;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use cagebox_policy::EnforcementTier;

const MAX_PID_MARKER_BYTES: u64 = 64;

/// Executes `cagebox doctor` for the current workspace.
pub fn run_doctor(args: &DoctorArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let home = resolve_home_dir()?;
    let mut stdout = io::stdout();
    run_doctor_in(&ws, &home, None, args.sweep, colors_enabled(), &mut stdout)
}

/// Runs the cross-OS host capability, orphan-state, and policy audit into `writer`.
pub fn run_doctor_in<W: Write>(
    workspace_root: &Path,
    home_dir: &Path,
    state_dir_override: Option<&Path>,
    sweep: bool,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    write_header(
        writer,
        "CageBox Doctor — Host Capability & Policy Audit",
        color,
    )?;
    write_kv(
        writer,
        "os/arch",
        &format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        color,
    )?;
    write_kv(
        writer,
        "workspace",
        &sanitize_terminal_text(&workspace_root.display().to_string()),
        color,
    )?;

    writeln!(writer)?;
    write_header(writer, "1. OS Sandbox Backend Capabilities", color)?;
    audit_os_backend(workspace_root, color, writer)?;

    writeln!(writer)?;
    write_header(writer, "2. State Directory & Orphan Stagings", color)?;
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;
    write_kv(
        writer,
        "state_dir",
        &sanitize_terminal_text(&paths.base_state_dir.display().to_string()),
        color,
    )?;
    write_kv(writer, "project_id", &paths.project_id, color)?;

    if sweep {
        if paths.base_state_dir.is_dir() {
            let report = sweep_orphan_stagings(&paths.base_state_dir)?;
            let removed_total = report.removed_stagings.len()
                + report.removed_agent_homes.len()
                + report.removed_stale_markers.len();
            write_ok(
                writer,
                &format!(
                    "Swept {removed_total} orphan item(s) (stagings: {}, agent-homes: {}, stale markers: {}; active skipped: {})",
                    report.removed_stagings.len(),
                    report.removed_agent_homes.len(),
                    report.removed_stale_markers.len(),
                    report.skipped_live.len()
                ),
                color,
            )?;
        } else {
            write_ok(
                writer,
                "State directory does not exist yet (0 orphan directories)",
                color,
            )?;
        }
    } else {
        let counts = count_orphan_state_dirs(&paths.base_state_dir)?;
        write_kv(
            writer,
            "orphan_stagings",
            &counts.orphan_stagings.to_string(),
            color,
        )?;
        write_kv(
            writer,
            "orphan_agent_homes",
            &counts.orphan_agent_homes.to_string(),
            color,
        )?;
        write_kv(
            writer,
            "active_sessions",
            &counts.active_dirs.to_string(),
            color,
        )?;
        let total_orphans = counts.orphan_stagings + counts.orphan_agent_homes;
        if total_orphans > 0 {
            write_warn(
                writer,
                &format!(
                    "Found {total_orphans} orphan staging/overlay directory(ies) from dead supervisors; run `cagebox doctor --sweep` to clean."
                ),
                color,
            )?;
        } else {
            write_ok(
                writer,
                "No orphan staging or overlay directories found",
                color,
            )?;
        }
    }

    writeln!(writer)?;
    write_header(writer, "3. Project Policy (cagebox.toml)", color)?;
    let project_toml = workspace_root.join(DEFAULT_POLICY_FILENAME);
    if fs::symlink_metadata(&project_toml).is_ok() {
        match load_effective_policy(workspace_root, None, Some(&project_toml)) {
            Ok(loaded) => match loaded.policy.validate(home_dir, workspace_root) {
                Ok(_) => {
                    write_ok(
                        writer,
                        &format!(
                            "{DEFAULT_POLICY_FILENAME} is valid (preset: {}, isolation: {}, blake3: {})",
                            loaded.policy.cagebox.preset.as_deref().unwrap_or("none"),
                            loaded.policy.workspace.isolation,
                            short_hash(&loaded.policy_hash)
                        ),
                        color,
                    )?;
                }
                Err(err) => {
                    write_warn(
                        writer,
                        &format!(
                            "{DEFAULT_POLICY_FILENAME} failed validation: {}",
                            sanitize_terminal_text(&err.to_string())
                        ),
                        color,
                    )?;
                }
            },
            Err(err) => {
                write_warn(
                    writer,
                    &format!(
                        "Failed to load {DEFAULT_POLICY_FILENAME}: {}",
                        sanitize_terminal_text(&err.to_string())
                    ),
                    color,
                )?;
            }
        }
    } else {
        write_ok(
            writer,
            "No ./cagebox.toml found (built-in fail-closed defaults active; run `cagebox init` to create one)",
            color,
        )?;
    }

    Ok(())
}

fn audit_os_backend<W: Write>(
    workspace_root: &Path,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    #[cfg(target_os = "linux")]
    {
        let caps = cagebox_sandbox_linux::probe_capabilities();
        let btrfs = cagebox_sandbox_linux::is_btrfs(workspace_root);

        write_kv(writer, "kernel_release", &caps.kernel_release, color)?;
        write_kv(
            writer,
            "landlock_abi",
            &caps
                .landlock_abi
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "unavailable".into()),
            color,
        )?;
        write_kv(
            writer,
            "unprivileged_userns",
            if caps.userns_available {
                "available"
            } else {
                "restricted/unavailable"
            },
            color,
        )?;
        if let Some(ref err) = caps.userns_error {
            write_kv(writer, "userns_detail", &sanitize_terminal_text(err), color)?;
        }
        write_kv(
            writer,
            "seccomp_bpf",
            if caps.seccomp_available {
                "available"
            } else {
                "unavailable"
            },
            color,
        )?;
        write_kv(
            writer,
            "btrfs_cow",
            if btrfs {
                "yes (FICLONE O(1) CoW available)"
            } else {
                "no (using safe copy/CAS fallback)"
            },
            color,
        )?;

        match (caps.landlock_abi, caps.userns_available) {
            (Some(abi), true) => {
                let badge = format_tier_badge_with_color(EnforcementTier::LinuxTier1, color);
                write_ok(
                    writer,
                    &format!(
                        "Effective tier: {badge} (Landlock ABI v{abi} + userns/netns/mountns/pidns + SCM_RIGHTS proxy + seccomp)"
                    ),
                    color,
                )?;
            }
            (Some(abi), false) if abi >= 4 => {
                let badge = format_tier_badge_with_color(EnforcementTier::LinuxTier2, color);
                write_warn(
                    writer,
                    &format!(
                        "Effective tier: {badge} (userns restricted; Landlock ABI v{abi} FS/TCP + seccomp + subreaper fallback)"
                    ),
                    color,
                )?;
            }
            (Some(abi), false) => {
                let badge = format_tier_badge_with_color(EnforcementTier::LinuxTier2, color);
                write_warn(
                    writer,
                    &format!(
                        "Effective tier: {badge} degraded (Landlock ABI v{abi} < 4 and userns restricted; requires --allow-no-net-enforce)"
                    ),
                    color,
                )?;
            }
            (None, _) => {
                write_warn(
                    writer,
                    "Landlock LSM unavailable on running kernel — CageBox will fail closed.",
                    color,
                )?;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = workspace_root;
        let caps = cagebox_sandbox_macos::probe_capabilities();
        let badge = format_tier_badge_with_color(EnforcementTier::MacosSeatbelt, color);

        write_kv(writer, "kernel_info", &caps.kernel_info, color)?;
        write_kv(
            writer,
            "sandbox_exec",
            if caps.sandbox_exec_available {
                caps.sandbox_exec_path
                    .as_deref()
                    .and_then(|p| p.to_str())
                    .unwrap_or("/usr/bin/sandbox-exec")
            } else {
                "missing or not executable"
            },
            color,
        )?;
        write_kv(
            writer,
            "nested_sandbox",
            if caps.nested_sandbox_detected {
                "DETECTED (fail-closed)"
            } else {
                "none"
            },
            color,
        )?;

        if caps.sandbox_exec_available && !caps.nested_sandbox_detected {
            write_ok(
                writer,
                &format!("Effective tier: {badge} (Seatbelt -f + APFS firmlink guard + PTY proxy)"),
                color,
            )?;
        } else {
            write_warn(
                writer,
                &format!("Effective tier: {badge} unavailable — CageBox will fail closed."),
                color,
            )?;
        }
        for warn in &caps.warnings {
            write_warn(writer, &sanitize_terminal_text(warn), color)?;
        }
    }

    #[cfg(windows)]
    {
        let _ = workspace_root;
        let badge = format_tier_badge_with_color(EnforcementTier::WindowsAudit, color);
        write_kv(writer, "effective_tier", &badge, color)?;
        write_kv(
            writer,
            "containment",
            "Audit + HTTP CONNECT Proxy + Win32 Job Object (KILL_ON_JOB_CLOSE) + Staged Workspace",
            color,
        )?;
        write_warn(
            writer,
            "Windows v0.1 provides Audit + Proxy + Win32 Job Object mode: NO kernel-level filesystem or raw-socket deny enforcement.",
            color,
        )?;
        write_warn(
            writer,
            "Running on Windows requires explicit opt-in: `[windows].allow_audit_only_mode = true` or `--allow-audit-only`.",
            color,
        )?;
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = workspace_root;
        write_warn(
            writer,
            "Unsupported operating system for native CageBox sandbox backend.",
            color,
        )?;
    }

    Ok(())
}

#[derive(Debug, Default)]
pub(crate) struct OrphanCounts {
    pub(crate) orphan_stagings: usize,
    pub(crate) orphan_agent_homes: usize,
    pub(crate) active_dirs: usize,
}

pub(crate) fn count_orphan_state_dirs(base_state_dir: &Path) -> Result<OrphanCounts, CliError> {
    let mut counts = OrphanCounts::default();
    inspect_category_dir(
        &base_state_dir.join("staging"),
        &mut counts.orphan_stagings,
        &mut counts.active_dirs,
    )?;
    inspect_category_dir(
        &base_state_dir.join("agent-home"),
        &mut counts.orphan_agent_homes,
        &mut counts.active_dirs,
    )?;
    Ok(counts)
}

fn inspect_category_dir(
    root: &Path,
    orphan_count: &mut usize,
    active_count: &mut usize,
) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(());
    }

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() || !entry_meta.is_dir() {
            continue;
        }

        let sibling = sibling_pid_marker_path(&path).ok();
        let inner = path.join(SUPERVISOR_PID_FILENAME);
        let marker = sibling
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
            })
            .or_else(|| {
                fs::symlink_metadata(&inner)
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                    .then_some(inner)
            });

        let Some(marker_path) = marker else {
            continue;
        };
        let Some(pid) = read_pid_marker(&marker_path) else {
            *active_count += 1;
            continue;
        };
        if is_pid_alive(pid) {
            *active_count += 1;
        } else {
            *orphan_count += 1;
        }
    }

    Ok(())
}

fn read_pid_marker(path: &Path) -> Option<u32> {
    let safe = safe_read_regular_file(path, MAX_PID_MARKER_BYTES).ok()?;
    let text = std::str::from_utf8(&safe.bytes).ok()?;
    text.trim().parse::<u32>().ok().filter(|&pid| pid > 0)
}
