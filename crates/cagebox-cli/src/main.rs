use cagebox_cli::cli::Cli;
use cagebox_cli::error::CliError;
use cagebox_cli::{dispatch, ui};
use clap::Parser;

fn main() {
    let cli = Cli::parse();
    if let Err(err) = dispatch(cli) {
        if !matches!(err, CliError::CommandFailed(_)) {
            ui::print_err(&err.to_string());
        }
        std::process::exit(err.exit_code());
    }
}
