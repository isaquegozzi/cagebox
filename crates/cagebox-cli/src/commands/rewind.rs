use crate::cli::RewindArgs;
use crate::context::{
    current_workspace_root, load_effective_policy, resolve_session_id, state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header, write_kv, write_ok, write_warn};
use cagebox_handoff::sanitize_terminal_text;
use cagebox_policy::Policy;
use cagebox_snapshot::{
    CasStore, FlightRecorder, RewindActionKind, RewindOptions, rewind_workspace,
};
use owo_colors::OwoColorize;
use std::io::{self, Write};
use std::path::Path;

/// Executes `cagebox rewind <step> [--session <id>] [--dry-run] [--clean-excluded] [--no-pre-rewind]`.
pub fn run_rewind(args: &RewindArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_rewind_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox rewind` against an explicit workspace and optional state root.
pub fn run_rewind_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &RewindArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    if args.step < 0 {
        return Err(CliError::InvalidArgument(format!(
            "snapshot step must be >= 0 (got {})",
            args.step
        )));
    }

    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;

    // Recovery-friendly policy load: if `./cagebox.toml` was damaged during a run, warn honestly
    // and fall back to built-in fail-closed defaults so rewind can still restore the workspace.
    let policy = match load_effective_policy(workspace_root, None, None) {
        Ok(loaded) => loaded.policy,
        Err(err) => {
            write_warn(
                writer,
                &format!(
                    "Could not load project cagebox.toml ({}); using built-in defaults for rewind.",
                    sanitize_terminal_text(&err.to_string())
                ),
                color,
            )?;
            Policy::default()
        }
    };

    let session_id =
        match resolve_session_id(&paths, args.session.as_deref(), Some(&paths.snapshots_root))? {
            Some(id) => id,
            None => {
                return Err(CliError::NotFound(
                    "no sessions or snapshots found for this workspace".into(),
                ));
            }
        };

    let cas = CasStore::open(&paths.cas_dir)?;
    let recorder = if paths.recorder_db_path.is_file() {
        Some(FlightRecorder::open(&paths.recorder_db_path)?)
    } else {
        None
    };

    let opts = RewindOptions {
        dry_run: args.dry_run,
        clean_excluded: args.clean_excluded,
        create_pre_rewind_snapshot: !args.no_pre_rewind,
    };

    // Note: `rewind_workspace` acquires `ProjectLock` internally on `paths.handoff_lock_path`.
    let report = rewind_workspace(
        workspace_root,
        &paths,
        &cas,
        &policy,
        recorder.as_ref(),
        &session_id,
        args.step,
        &opts,
    )?;

    let safe_session = sanitize_terminal_text(&report.target_session_id);
    if report.dry_run {
        write_header(
            writer,
            &format!(
                "Rewind Dry-Run Plan — session {safe_session} -> step {}",
                report.target_step
            ),
            color,
        )?;
    } else {
        write_header(
            writer,
            &format!(
                "Workspace Rewound — session {safe_session} -> step {}",
                report.target_step
            ),
            color,
        )?;
    }

    if let Some(pre_step) = report.pre_rewind_step {
        write_ok(
            writer,
            &format!(
                "Created pre-rewind safety snapshot at step {pre_step} (undo with `cagebox rewind {pre_step} --session {safe_session}`)"
            ),
            color,
        )?;
    }

    write_kv(
        writer,
        "files_restored",
        &report.files_restored.to_string(),
        color,
    )?;
    write_kv(
        writer,
        "symlinks_restored",
        &report.symlinks_restored.to_string(),
        color,
    )?;
    write_kv(
        writer,
        "files_removed",
        &report.files_removed.to_string(),
        color,
    )?;
    write_kv(
        writer,
        "dirs_created",
        &report.dirs_created.to_string(),
        color,
    )?;
    write_kv(
        writer,
        "dirs_removed",
        &report.dirs_removed.to_string(),
        color,
    )?;
    write_kv(
        writer,
        "sqlite_companions_cleaned",
        &format!("{} (-wal/-shm/-journal)", report.sqlite_companions_cleaned),
        color,
    )?;
    if report.excluded_cleaned > 0 || args.clean_excluded {
        write_kv(
            writer,
            "excluded_cleaned",
            &report.excluded_cleaned.to_string(),
            color,
        )?;
    }

    if report.dry_run {
        writeln!(writer)?;
        if report.planned_actions.is_empty() {
            write_ok(
                writer,
                "Workspace already matches target snapshot (0 planned actions).",
                color,
            )?;
        } else {
            write_header(
                writer,
                &format!("Planned Actions ({})", report.planned_actions.len()),
                color,
            )?;
            for action in &report.planned_actions {
                let badge = format_action_badge(action.kind, color);
                let safe_path = sanitize_terminal_text(&action.rel_path);
                writeln!(writer, "  {badge} {safe_path}")?;
            }
        }
    } else {
        write_ok(
            writer,
            &format!(
                "Rewind to step {} completed cleanly ({} action(s) applied).",
                report.target_step,
                report.planned_actions.len()
            ),
            color,
        )?;
    }

    Ok(())
}

fn format_action_badge(kind: RewindActionKind, color: bool) -> String {
    let label = match kind {
        RewindActionKind::RestoreFile => "[restore_file]",
        RewindActionKind::RestoreSymlink => "[restore_symlink]",
        RewindActionKind::CreateDir => "[create_dir]",
        RewindActionKind::RemoveFile => "[remove_file]",
        RewindActionKind::RemoveDir => "[remove_dir]",
        RewindActionKind::CleanSqliteCompanion => "[clean_sqlite_companion]",
        RewindActionKind::CleanExcluded => "[clean_excluded]",
    };
    if !color {
        return label.to_string();
    }
    match kind {
        RewindActionKind::RestoreFile
        | RewindActionKind::RestoreSymlink
        | RewindActionKind::CreateDir => format!("{}", label.green().bold()),
        RewindActionKind::RemoveFile
        | RewindActionKind::RemoveDir
        | RewindActionKind::CleanExcluded => format!("{}", label.red().bold()),
        RewindActionKind::CleanSqliteCompanion => format!("{}", label.yellow().bold()),
    }
}
