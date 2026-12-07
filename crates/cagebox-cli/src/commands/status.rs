use crate::cli::StatusArgs;
use crate::commands::doctor::count_orphan_state_dirs;
use crate::commands::snapshots::discover_manifest_steps;
use crate::context::{
    DEFAULT_POLICY_FILENAME, current_workspace_root, load_effective_policy, short_hash,
    state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{
    colors_enabled, format_tier_badge_with_color, write_header, write_kv, write_ok, write_warn,
};
use cagebox_handoff::{QuarantineStatus, QuarantineStore, sanitize_terminal_text};
use cagebox_policy::EnforcementTier;
use cagebox_snapshot::{FlightRecorder, load_manifest, validate_session_id};
use owo_colors::OwoColorize;
use std::io::{self, Write};
use std::path::Path;

/// Executes `cagebox status [--session <id>]`.
pub fn run_status(args: &StatusArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_status_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox status` against an explicit workspace and optional state root.
pub fn run_status_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &StatusArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;

    write_header(writer, "CageBox Status", color)?;
    write_kv(
        writer,
        "workspace",
        &sanitize_terminal_text(&workspace_root.display().to_string()),
        color,
    )?;
    write_kv(
        writer,
        "state_dir",
        &sanitize_terminal_text(&paths.base_state_dir.display().to_string()),
        color,
    )?;
    write_kv(writer, "project_id", &paths.project_id, color)?;

    writeln!(writer)?;
    write_header(writer, "Effective Policy", color)?;
    match load_effective_policy(workspace_root, None, None) {
        Ok(loaded) => {
            let source = loaded
                .policy_path
                .as_deref()
                .map(|p| sanitize_terminal_text(&p.display().to_string()))
                .unwrap_or_else(|| format!("built-in defaults (no ./{DEFAULT_POLICY_FILENAME})"));
            write_kv(writer, "source", &source, color)?;
            write_kv(
                writer,
                "preset",
                loaded.policy.cagebox.preset.as_deref().unwrap_or("none"),
                color,
            )?;
            write_kv(
                writer,
                "isolation",
                &loaded.policy.workspace.isolation.to_string(),
                color,
            )?;
            write_kv(
                writer,
                "policy_hash",
                &format!("blake3:{}", short_hash(&loaded.policy_hash)),
                color,
            )?;
        }
        Err(err) => {
            write_warn(
                writer,
                &format!(
                    "Failed to load effective policy: {}",
                    sanitize_terminal_text(&err.to_string())
                ),
                color,
            )?;
        }
    }

    writeln!(writer)?;
    write_header(writer, "Session & Quarantine", color)?;
    if !paths.recorder_db_path.is_file() {
        if let Some(explicit) = args.session.as_deref() {
            validate_session_id(explicit)?;
            return Err(CliError::NotFound(format!(
                "session '{explicit}' not found (no Flight Recorder database yet)"
            )));
        }
        writeln!(writer, "  No sessions recorded for this workspace yet.")?;
    } else {
        let recorder = FlightRecorder::open(&paths.recorder_db_path)?;
        let session = match args.session.as_deref() {
            Some(explicit) => {
                validate_session_id(explicit)?;
                match recorder.get_session(explicit)? {
                    Some(s) => Some(s),
                    None => {
                        return Err(CliError::NotFound(format!(
                            "session '{explicit}' not found in Flight Recorder"
                        )));
                    }
                }
            }
            None => recorder.latest_session()?,
        };

        match session {
            None => {
                writeln!(writer, "  No sessions recorded for this workspace yet.")?;
            }
            Some(sess) => {
                let safe_id = sanitize_terminal_text(&sess.id);
                let backend_display = match parse_enforcement_tier(&sess.os_backend) {
                    Some(tier) => format_tier_badge_with_color(tier, color),
                    None => sanitize_terminal_text(&sess.os_backend),
                };

                write_kv(writer, "session_id", &safe_id, color)?;
                write_kv(writer, "os_backend", &backend_display, color)?;
                write_kv(
                    writer,
                    "isolation_mode",
                    &sanitize_terminal_text(&sess.isolation_mode),
                    color,
                )?;
                write_kv(
                    writer,
                    "started_at",
                    &sanitize_terminal_text(&sess.started_at),
                    color,
                )?;
                write_kv(
                    writer,
                    "ended_at",
                    &sess
                        .ended_at
                        .as_deref()
                        .map(sanitize_terminal_text)
                        .unwrap_or_else(|| "running / unfinalized".into()),
                    color,
                )?;
                write_kv(
                    writer,
                    "exit_code",
                    &sess
                        .exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "in progress".into()),
                    color,
                )?;
                write_kv(
                    writer,
                    "session_policy_hash",
                    &format!(
                        "blake3:{}",
                        sanitize_terminal_text(short_hash(&sess.policy_hash))
                    ),
                    color,
                )?;

                match recorder.verify_unkeyed_chain(&sess.id) {
                    Ok(chain) => {
                        let status = if chain.matches_recorded_head {
                            if color {
                                format!("{}", "VALID".green().bold())
                            } else {
                                "VALID".to_string()
                            }
                        } else if color {
                            format!("{}", "UNFINALIZED".yellow().bold())
                        } else {
                            "UNFINALIZED".to_string()
                        };
                        write_kv(
                            writer,
                            "event_chain",
                            &format!(
                                "{status} ({} event(s), head:{})",
                                chain.event_count,
                                sanitize_terminal_text(short_hash(&chain.chain_head_hash))
                            ),
                            color,
                        )?;
                    }
                    Err(err) => {
                        write_warn(
                            writer,
                            &format!(
                                "Event chain integrity check FAILED: {}",
                                sanitize_terminal_text(&err.to_string())
                            ),
                            color,
                        )?;
                    }
                }

                // Latest checkpoint step (merge recorder.db + on-disk manifests)
                let latest_cp = find_latest_checkpoint(&paths, &recorder, &sess.id)?;
                write_kv(
                    writer,
                    "latest_checkpoint",
                    &latest_cp.unwrap_or_else(|| "none".into()),
                    color,
                )?;

                // Pending / decided quarantine counts
                let (pending, approved, rejected) =
                    count_quarantine_items(&paths, &recorder, &sess.id)?;
                let total_q = pending + approved + rejected;
                write_kv(
                    writer,
                    "quarantine_items",
                    &format!(
                        "{total_q} total ({pending} pending, {approved} approved, {rejected} rejected)"
                    ),
                    color,
                )?;
                if pending > 0 {
                    write_warn(
                        writer,
                        &format!(
                            "{pending} quarantine item(s) await review; run `cagebox handoff list --session {safe_id}`."
                        ),
                        color,
                    )?;
                }
            }
        }
    }

    writeln!(writer)?;
    write_header(writer, "Staging & Overlay Hygiene", color)?;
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
                "Found {total_orphans} orphan staging/overlay directory(ies); run `cagebox doctor --sweep` to clean."
            ),
            color,
        )?;
    } else {
        write_ok(writer, "No orphan staging or overlay directories.", color)?;
    }

    Ok(())
}

fn parse_enforcement_tier(raw: &str) -> Option<EnforcementTier> {
    match raw {
        "linux-tier1" => Some(EnforcementTier::LinuxTier1),
        "linux-tier2" => Some(EnforcementTier::LinuxTier2),
        "macos-seatbelt" => Some(EnforcementTier::MacosSeatbelt),
        "windows-audit" => Some(EnforcementTier::WindowsAudit),
        _ => None,
    }
}

fn find_latest_checkpoint(
    paths: &cagebox_snapshot::ProjectStatePaths,
    recorder: &FlightRecorder,
    session_id: &str,
) -> Result<Option<String>, CliError> {
    let mut best: Option<(i64, String, String)> = None;

    for cp in recorder.list_checkpoints(session_id)? {
        if best
            .as_ref()
            .is_none_or(|(step, _, _)| cp.step_num >= *step)
        {
            best = Some((cp.step_num, cp.label, cp.created_at));
        }
    }

    let manifest_dir = paths.session_snapshots_dir(session_id)?;
    if manifest_dir.is_dir() {
        for step_num in discover_manifest_steps(&manifest_dir)? {
            if let Ok(manifest) = load_manifest(&manifest_dir, step_num)
                && best
                    .as_ref()
                    .is_none_or(|(step, _, _)| manifest.step_num > *step)
            {
                best = Some((manifest.step_num, manifest.label, manifest.created_at));
            }
        }
    }

    Ok(best.map(|(step, label, ts)| {
        format!(
            "step {step} ({}, {})",
            sanitize_terminal_text(&label),
            sanitize_terminal_text(&ts)
        )
    }))
}

fn count_quarantine_items(
    paths: &cagebox_snapshot::ProjectStatePaths,
    recorder: &FlightRecorder,
    session_id: &str,
) -> Result<(usize, usize, usize), CliError> {
    let qdir = paths.session_quarantine_dir(session_id)?;
    if qdir.is_dir() {
        let store = QuarantineStore::open(&qdir, session_id)?;
        let items = store.list()?;
        let pending = items
            .iter()
            .filter(|i| i.status == QuarantineStatus::Pending)
            .count();
        let approved = items
            .iter()
            .filter(|i| i.status == QuarantineStatus::Approved)
            .count();
        let rejected = items
            .iter()
            .filter(|i| i.status == QuarantineStatus::Rejected)
            .count();
        return Ok((pending, approved, rejected));
    }

    let rows = recorder.list_quarantine_items(session_id, None)?;
    let pending = rows.iter().filter(|r| r.status == "PENDING").count();
    let approved = rows.iter().filter(|r| r.status == "APPROVED").count();
    let rejected = rows.iter().filter(|r| r.status == "REJECTED").count();
    Ok((pending, approved, rejected))
}
