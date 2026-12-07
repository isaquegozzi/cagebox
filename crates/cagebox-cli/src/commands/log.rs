use crate::cli::LogArgs;
use crate::context::{current_workspace_root, state_paths_for_workspace};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header};
use cagebox_handoff::sanitize_terminal_text;
use cagebox_snapshot::{FlightRecorder, validate_session_id};
use owo_colors::OwoColorize;
use std::io::{self, Write};
use std::path::Path;

/// Executes `cagebox log [--session <id>] [--kind <kind>] [--limit <n>] [--json]`.
pub fn run_log(args: &LogArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_log_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox log` against an explicit workspace and optional state root.
pub fn run_log_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &LogArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;

    if !paths.recorder_db_path.is_file() {
        if args.json {
            writeln!(writer, "[]")?;
        } else {
            writeln!(
                writer,
                "No Flight Recorder database found for this workspace yet."
            )?;
        }
        return Ok(());
    }

    let recorder = FlightRecorder::open(&paths.recorder_db_path)?;

    let session_id = match args.session.as_deref() {
        Some(explicit) => {
            validate_session_id(explicit)?;
            if recorder.get_session(explicit)?.is_none() {
                return Err(CliError::NotFound(format!(
                    "session '{explicit}' not found in Flight Recorder"
                )));
            }
            explicit.to_string()
        }
        None => match recorder.latest_session()? {
            Some(session) => session.id,
            None => {
                if args.json {
                    writeln!(writer, "[]")?;
                } else {
                    writeln!(writer, "No sessions recorded in Flight Recorder yet.")?;
                }
                return Ok(());
            }
        },
    };

    let mut events = recorder.query_events(&session_id, args.kind.as_deref())?;
    if let Some(limit) = args.limit {
        if limit == 0 {
            events.clear();
        } else if events.len() > limit {
            events = events.split_off(events.len() - limit);
        }
    }

    if args.json {
        let json = serde_json::to_string_pretty(&events)?;
        writeln!(writer, "{json}")?;
        return Ok(());
    }

    let kind_suffix = args
        .kind
        .as_deref()
        .map(|k| format!(", kind={}", sanitize_terminal_text(k)))
        .unwrap_or_default();
    write_header(
        writer,
        &format!(
            "Flight Recorder Log — session {} ({} event(s){kind_suffix})",
            sanitize_terminal_text(&session_id),
            events.len()
        ),
        color,
    )?;

    if events.is_empty() {
        writeln!(writer, "  (no matching events)")?;
        return Ok(());
    }

    for ev in &events {
        let safe_ts = sanitize_terminal_text(&ev.ts);
        let kind_badge = format_event_kind_badge(&ev.kind, color);
        let safe_payload = sanitize_terminal_text(&ev.payload_json);
        if color {
            writeln!(
                writer,
                "  #{:<4} {}  {}  {}",
                ev.session_seq,
                safe_ts.dimmed(),
                kind_badge,
                safe_payload
            )?;
        } else {
            writeln!(
                writer,
                "  #{:<4} {}  {}  {}",
                ev.session_seq, safe_ts, kind_badge, safe_payload
            )?;
        }
    }

    Ok(())
}

fn format_event_kind_badge(kind: &str, color: bool) -> String {
    let safe_kind = sanitize_terminal_text(kind);
    let label = format!("[{safe_kind}]");
    if !color {
        return label;
    }
    match kind {
        "net_deny" | "spiral_alert" => format!("{}", label.red().bold()),
        "quarantine_hold" | "quarantine_reject" | "rewind" => {
            format!("{}", label.yellow().bold())
        }
        "net_allow" | "quarantine_approve" | "session_start" | "session_end" => {
            format!("{}", label.green().bold())
        }
        _ => format!("{}", label.cyan().bold()),
    }
}
