//! CageBox CLI library, subcommands, UI helpers, and honest Windows Audit + Job Object backend.

pub mod cli;
pub mod commands;
pub mod context;
pub mod error;
pub mod ui;
pub mod windows_sandbox;

use crate::cli::{Cli, Commands};
use crate::error::CliError;

/// Dispatches a parsed [`Cli`] command to its implementation.
pub fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Init(args) => {
            commands::init::run_init(&args)?;
            Ok(())
        }
        Commands::Preset(args) => commands::preset::run_preset(&args),
        Commands::Doctor(args) => commands::doctor::run_doctor(&args),
        Commands::Handoff(args) => commands::handoff::run_handoff(&args),
        Commands::Log(args) => commands::log::run_log(&args),
        Commands::Snapshots(args) => commands::snapshots::run_snapshots(&args),
        Commands::Run(args) => commands::run::run_run(&args),
        Commands::Status(args) => commands::status::run_status(&args),
        Commands::Rewind(args) => commands::rewind::run_rewind(&args),
        Commands::Receipt(args) => commands::receipt::run_receipt(&args),
    }
}
