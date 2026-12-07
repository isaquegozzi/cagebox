use crate::cli::{PresetArgs, PresetCommand};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header};
use cagebox_policy::{list_presets, load_preset_toml};
use owo_colors::OwoColorize;
use std::io::{self, Write};

/// Executes `cagebox preset list | show <name>`.
pub fn run_preset(args: &PresetArgs) -> Result<(), CliError> {
    let mut stdout = io::stdout();
    run_preset_to(&args.action, colors_enabled(), &mut stdout)
}

/// Writes `cagebox preset list | show <name>` output to an injectable writer.
pub fn run_preset_to<W: Write>(
    action: &PresetCommand,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    match action {
        PresetCommand::List => {
            write_header(writer, "Built-in CageBox Presets", color)?;
            for preset in list_presets() {
                if color {
                    writeln!(
                        writer,
                        "  {:<10} {:<14} {}",
                        preset.name.bold().green(),
                        format!("({})", preset.command_hint).dimmed(),
                        preset.description
                    )?;
                } else {
                    writeln!(
                        writer,
                        "  {:<10} {:<14} {}",
                        preset.name,
                        format!("({})", preset.command_hint),
                        preset.description
                    )?;
                }
            }
            Ok(())
        }
        PresetCommand::Show { name } => {
            let toml = load_preset_toml(name)?;
            write!(writer, "{toml}")?;
            if !toml.ends_with('\n') {
                writeln!(writer)?;
            }
            Ok(())
        }
    }
}
