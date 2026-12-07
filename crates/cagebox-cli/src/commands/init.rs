use crate::cli::InitArgs;
use crate::context::{DEFAULT_POLICY_FILENAME, current_workspace_root, is_symlink_or_reparse};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_kv, write_ok};
use cagebox_handoff::{atomic_write_file, sanitize_terminal_text};
use cagebox_policy::{Policy, default_policy_toml, load_preset_toml};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Executes `cagebox init` in the current working directory.
pub fn run_init(args: &InitArgs) -> Result<PathBuf, CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_init_in(
        &ws,
        args.preset.as_deref(),
        args.force,
        colors_enabled(),
        &mut stdout,
    )
}

/// Renders the `cagebox.toml` template with the validated preset applied.
pub fn render_init_toml(preset: Option<&str>) -> Result<(String, String), CliError> {
    let normalized = match preset {
        Some(name) => {
            let _ = load_preset_toml(name)?;
            name.trim().to_ascii_lowercase()
        }
        None => "claude".to_string(),
    };

    let template = default_policy_toml();
    let replacement = format!("preset = \"{normalized}\"");
    let rendered = template.replacen("preset = \"claude\"", &replacement, 1);

    // Fail-closed self-check: ensure the generated policy always parses cleanly.
    let _ = Policy::load_effective(None, Some(&rendered))?;

    Ok((normalized, rendered))
}

/// Writes `cagebox.toml` into `workspace_root`, rejecting overwrite unless `force` is true
/// and always refusing to write through symlinks.
pub fn run_init_in<W: Write>(
    workspace_root: &Path,
    preset: Option<&str>,
    force: bool,
    color: bool,
    writer: &mut W,
) -> Result<PathBuf, CliError> {
    let (normalized_preset, content) = render_init_toml(preset)?;
    let target = workspace_root.join(DEFAULT_POLICY_FILENAME);

    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(CliError::InvalidArgument(format!(
                    "refusing to overwrite symlink at '{}'",
                    target.display()
                )));
            }
            if meta.file_type().is_dir() {
                return Err(CliError::InvalidArgument(format!(
                    "cannot write policy: '{}' is a directory",
                    target.display()
                )));
            }
            if !force {
                return Err(CliError::InvalidArgument(format!(
                    "'{}' already exists (pass --force to overwrite)",
                    target.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::Io(e)),
    }

    if force {
        atomic_write_file(&target, content.as_bytes(), 0o644)?;
    } else {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
        }
        let mut file = match opts.open(&target) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CliError::InvalidArgument(format!(
                    "'{}' already exists (pass --force to overwrite)",
                    target.display()
                )));
            }
            Err(e) => return Err(CliError::Io(e)),
        };
        file.write_all(content.as_bytes())?;
        file.flush()?;
    }

    write_ok(
        writer,
        &format!(
            "Initialized CageBox policy at {}",
            sanitize_terminal_text(&target.display().to_string())
        ),
        color,
    )?;
    write_kv(writer, "preset", &normalized_preset, color)?;
    write_kv(writer, "isolation", "staged (default fail-closed)", color)?;
    write_kv(
        writer,
        "agent_state",
        "ephemeral_overlay (default fail-closed)",
        color,
    )?;

    Ok(target)
}
