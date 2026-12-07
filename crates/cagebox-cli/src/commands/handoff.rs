use crate::cli::{HandoffArgs, HandoffCommand};
use crate::context::{
    current_workspace_root, resolve_session_id, short_hash, state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{colors_enabled, format_severity_badge_with_color, write_header, write_ok};
use cagebox_handoff::{
    EntryKind, MutationKind, QuarantineItem, QuarantineStatus, QuarantineStore,
    render_quarantine_diff, safe_read_regular_file, sanitize_terminal_text, validate_rel_path,
    verify_no_symlinks_in_destination,
};
use cagebox_snapshot::FlightRecorder;
use owo_colors::OwoColorize;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Maximum host file size read when rendering a unified diff preview in `handoff show`.
const MAX_DIFF_PREVIEW_BYTES: u64 = 16 * 1024 * 1024;

/// Executes `cagebox handoff [list | show <id> | approve <id> | reject <id>]`.
pub fn run_handoff(args: &HandoffArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_handoff_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox handoff` against an explicit workspace and optional state root.
pub fn run_handoff_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &HandoffArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;
    let action = args.action.as_ref().unwrap_or(&HandoffCommand::List);

    let session_id = match resolve_session_id(
        &paths,
        args.session.as_deref(),
        Some(&paths.quarantine_root),
    )? {
        Some(id) => id,
        None => {
            if matches!(action, HandoffCommand::List) {
                writeln!(
                    writer,
                    "No sessions or quarantine items found for this workspace."
                )?;
                return Ok(());
            }
            return Err(CliError::NotFound(
                "no sessions found for this workspace".into(),
            ));
        }
    };

    let qdir = paths.session_quarantine_dir(&session_id)?;
    match fs::symlink_metadata(&qdir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if matches!(action, HandoffCommand::List) {
                writeln!(
                    writer,
                    "No quarantined items in session {}.",
                    sanitize_terminal_text(&session_id)
                )?;
                return Ok(());
            }
            return Err(CliError::NotFound(format!(
                "no quarantine store found for session '{session_id}'"
            )));
        }
        Err(e) => return Err(CliError::Io(e)),
    }

    let store = QuarantineStore::open(&qdir, &session_id)?;

    match action {
        HandoffCommand::List => {
            let items = store.list()?;
            if items.is_empty() {
                writeln!(
                    writer,
                    "No quarantined items in session {}.",
                    sanitize_terminal_text(&session_id)
                )?;
                return Ok(());
            }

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

            write_header(
                writer,
                &format!(
                    "Quarantine Queue — session {} ({} total: {} pending, {} approved, {} rejected)",
                    sanitize_terminal_text(&session_id),
                    items.len(),
                    pending,
                    approved,
                    rejected
                ),
                color,
            )?;

            for item in &items {
                let sev_badge = format_severity_badge_with_color(item.severity, color);
                let status_badge = format_status_badge(item.status, color);
                let safe_id = sanitize_terminal_text(&item.id);
                let safe_path = sanitize_terminal_text(&item.rel_path);
                let safe_reason = sanitize_terminal_text(&item.reason);
                let hash_short = sanitize_terminal_text(short_hash(&item.blob_hash));

                writeln!(
                    writer,
                    "  {status_badge} {sev_badge} {safe_id}  {safe_path} ({}, {}, blake3:{hash_short})",
                    item.mutation_kind, item.vector_kind
                )?;
                writeln!(writer, "      reason: {safe_reason}")?;
            }
            Ok(())
        }
        HandoffCommand::Show { id } => {
            let item = store.get(id)?;
            let blob = store.read_blob(id)?;
            let before_bytes = read_host_preview_bytes(workspace_root, &item);
            let after_bytes = if item.mutation_kind == MutationKind::Deleted {
                None
            } else {
                Some(blob.as_slice())
            };
            let diff = render_quarantine_diff(&item, before_bytes.as_deref(), after_bytes, color);
            write!(writer, "{diff}")?;
            Ok(())
        }
        HandoffCommand::Approve { id } => {
            let _lock = paths.acquire_project_lock()?;
            let decided = if args.allow_drift {
                store.approve_allowing_drift(id, workspace_root)?
            } else {
                store.approve(id, workspace_root)?
            };

            sync_quarantine_decision_to_recorder(&paths.recorder_db_path, &decided)?;

            write_ok(
                writer,
                &format!(
                    "Approved quarantine item {} -> {} (blake3:{})",
                    sanitize_terminal_text(&decided.id),
                    sanitize_terminal_text(&decided.rel_path),
                    sanitize_terminal_text(short_hash(&decided.blob_hash))
                ),
                color,
            )?;
            Ok(())
        }
        HandoffCommand::Reject { id } => {
            let _lock = paths.acquire_project_lock()?;
            let decided = store.reject(id)?;

            sync_quarantine_decision_to_recorder(&paths.recorder_db_path, &decided)?;

            write_ok(
                writer,
                &format!(
                    "Rejected quarantine item {} ({}) — host workspace untouched",
                    sanitize_terminal_text(&decided.id),
                    sanitize_terminal_text(&decided.rel_path)
                ),
                color,
            )?;
            Ok(())
        }
    }
}

fn format_status_badge(status: QuarantineStatus, color: bool) -> String {
    let label = format!("[{}]", status.as_str());
    if !color {
        return label;
    }
    match status {
        QuarantineStatus::Pending => format!("{}", label.yellow().bold()),
        QuarantineStatus::Approved => format!("{}", label.green().bold()),
        QuarantineStatus::Rejected => format!("{}", label.red().bold()),
    }
}

pub(crate) fn read_host_preview_bytes(
    workspace_root: &Path,
    item: &QuarantineItem,
) -> Option<Vec<u8>> {
    if item.entry_kind != EntryKind::File {
        return None;
    }
    let rel_path = validate_rel_path(&item.rel_path).ok()?;
    verify_no_symlinks_in_destination(workspace_root, &rel_path, false).ok()?;
    let host_path = workspace_root.join(&rel_path);
    safe_read_regular_file(&host_path, MAX_DIFF_PREVIEW_BYTES)
        .ok()
        .map(|r| r.bytes)
}

fn sync_quarantine_decision_to_recorder(
    recorder_db_path: &Path,
    item: &QuarantineItem,
) -> Result<(), CliError> {
    if !recorder_db_path.is_file() {
        return Ok(());
    }
    let recorder = FlightRecorder::open(recorder_db_path)?;
    let decided_at = item.decided_at.map(|ts| ts.to_rfc3339());
    let _ =
        recorder.update_quarantine_status(&item.id, item.status.as_str(), decided_at.as_deref())?;
    Ok(())
}
