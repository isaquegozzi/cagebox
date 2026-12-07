use crate::cli::{SnapshotsArgs, SnapshotsCommand};
use crate::context::{
    current_workspace_root, resolve_session_id, short_hash, state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header};
use cagebox_handoff::sanitize_terminal_text;
use cagebox_snapshot::{FlightRecorder, diff_manifests, load_manifest};
use owo_colors::OwoColorize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Clone)]
struct SnapshotSummary {
    step_num: i64,
    label: String,
    files_changed: Option<i64>,
    entry_count: Option<usize>,
    manifest_hash: String,
    created_at: String,
}

/// Executes `cagebox snapshots [list | diff <step-a> <step-b>]`.
pub fn run_snapshots(args: &SnapshotsArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_snapshots_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox snapshots` against an explicit workspace and optional state root.
pub fn run_snapshots_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &SnapshotsArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;
    let action = args.action.as_ref().unwrap_or(&SnapshotsCommand::List);

    let session_id =
        match resolve_session_id(&paths, args.session.as_deref(), Some(&paths.snapshots_root))? {
            Some(id) => id,
            None => {
                if matches!(action, SnapshotsCommand::List) {
                    writeln!(writer, "No sessions or snapshots found for this workspace.")?;
                    return Ok(());
                }
                return Err(CliError::NotFound(
                    "no sessions found for this workspace".into(),
                ));
            }
        };

    let manifest_dir = paths.session_snapshots_dir(&session_id)?;

    match action {
        SnapshotsCommand::List => {
            let mut summaries: BTreeMap<i64, SnapshotSummary> = BTreeMap::new();

            if paths.recorder_db_path.is_file() {
                let recorder = FlightRecorder::open(&paths.recorder_db_path)?;
                for cp in recorder.list_checkpoints(&session_id)? {
                    summaries.insert(
                        cp.step_num,
                        SnapshotSummary {
                            step_num: cp.step_num,
                            label: cp.label,
                            files_changed: Some(cp.files_changed),
                            entry_count: None,
                            manifest_hash: cp.manifest_hash,
                            created_at: cp.created_at,
                        },
                    );
                }
            }

            if manifest_dir.is_dir() {
                for step_num in discover_manifest_steps(&manifest_dir)? {
                    if let Ok(manifest) = load_manifest(&manifest_dir, step_num) {
                        summaries
                            .entry(step_num)
                            .and_modify(|s| {
                                s.entry_count = Some(manifest.entries.len());
                            })
                            .or_insert_with(|| SnapshotSummary {
                                step_num: manifest.step_num,
                                label: manifest.label,
                                files_changed: None,
                                entry_count: Some(manifest.entries.len()),
                                manifest_hash: manifest.manifest_hash,
                                created_at: manifest.created_at,
                            });
                    }
                }
            }

            if summaries.is_empty() {
                writeln!(
                    writer,
                    "No snapshot checkpoints found for session {}.",
                    sanitize_terminal_text(&session_id)
                )?;
                return Ok(());
            }

            write_header(
                writer,
                &format!(
                    "Snapshots — session {} ({} checkpoint(s))",
                    sanitize_terminal_text(&session_id),
                    summaries.len()
                ),
                color,
            )?;

            for item in summaries.values() {
                let safe_label = sanitize_terminal_text(&item.label);
                let safe_ts = sanitize_terminal_text(&item.created_at);
                let safe_hash = sanitize_terminal_text(short_hash(&item.manifest_hash));
                let detail = match (item.files_changed, item.entry_count) {
                    (Some(changed), Some(entries)) => {
                        format!("{changed} changed, {entries} entries")
                    }
                    (Some(changed), None) => format!("{changed} changed"),
                    (None, Some(entries)) => format!("{entries} entries"),
                    (None, None) => "recorded".into(),
                };
                if color {
                    writeln!(
                        writer,
                        "  step {:<4} {:<14} ({})  blake3:{}  {}",
                        item.step_num.to_string().bold().cyan(),
                        safe_label,
                        detail,
                        safe_hash,
                        safe_ts.dimmed()
                    )?;
                } else {
                    writeln!(
                        writer,
                        "  step {:<4} {:<14} ({})  blake3:{}  {}",
                        item.step_num, safe_label, detail, safe_hash, safe_ts
                    )?;
                }
            }

            Ok(())
        }
        SnapshotsCommand::Diff { step_a, step_b } => {
            let manifest_a = load_manifest(&manifest_dir, *step_a)?;
            let manifest_b = load_manifest(&manifest_dir, *step_b)?;
            let diff = diff_manifests(&manifest_a, &manifest_b);

            write_header(
                writer,
                &format!(
                    "Snapshot Diff — session {}: step {} ({}) -> step {} ({})",
                    sanitize_terminal_text(&session_id),
                    step_a,
                    sanitize_terminal_text(&manifest_a.label),
                    step_b,
                    sanitize_terminal_text(&manifest_b.label),
                ),
                color,
            )?;

            writeln!(
                writer,
                "  Summary: +{} added, ~{} modified, -{} removed ({} total)",
                diff.added.len(),
                diff.modified.len(),
                diff.removed.len(),
                diff.files_changed()
            )?;

            if diff.files_changed() == 0 {
                writeln!(writer, "  No differences.")?;
                return Ok(());
            }

            for path in &diff.added {
                let line = format!("+ {}", sanitize_terminal_text(path));
                if color {
                    writeln!(writer, "  {}", line.green())?;
                } else {
                    writeln!(writer, "  {line}")?;
                }
            }
            for path in &diff.modified {
                let line = format!("~ {}", sanitize_terminal_text(path));
                if color {
                    writeln!(writer, "  {}", line.yellow())?;
                } else {
                    writeln!(writer, "  {line}")?;
                }
            }
            for path in &diff.removed {
                let line = format!("- {}", sanitize_terminal_text(path));
                if color {
                    writeln!(writer, "  {}", line.red())?;
                } else {
                    writeln!(writer, "  {line}")?;
                }
            }

            Ok(())
        }
    }
}

pub(crate) fn discover_manifest_steps(manifest_dir: &Path) -> Result<Vec<i64>, CliError> {
    let mut steps = Vec::new();
    for entry in fs::read_dir(manifest_dir)? {
        let entry = entry?;
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        if let Some(rest) = name.strip_prefix("step-")
            && let Some(num_str) = rest.strip_suffix(".manifest.json")
            && let Ok(step) = num_str.parse::<i64>()
        {
            steps.push(step);
        }
    }
    steps.sort_unstable();
    Ok(steps)
}
