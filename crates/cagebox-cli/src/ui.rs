use cagebox_handoff::{Severity, sanitize_terminal_text};
use cagebox_policy::EnforcementTier;
use owo_colors::OwoColorize;
use std::io::{self, BufRead, IsTerminal, Write};

/// Interactive decision returned by the quarantine review prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptDecision {
    Approve,
    Reject,
    Defer,
    Quit,
}

/// Returns `true` if colored terminal output should be used.
///
/// Honors the `NO_COLOR` standard (<https://no-color.org/>): any non-empty `NO_COLOR`
/// environment variable unconditionally disables ANSI color sequences. Otherwise honors
/// `CLICOLOR_FORCE` (non-empty and not `"0"`) or falls back to `stdout().is_terminal()`.
pub fn colors_enabled() -> bool {
    let no_color = std::env::var_os("NO_COLOR").map(|v| !v.is_empty());
    let force = std::env::var_os("CLICOLOR_FORCE").map(|v| !v.is_empty() && v != "0");
    colors_enabled_with(no_color, force, io::stdout().is_terminal())
}

/// Pure helper for deterministic color-detection testing.
pub fn colors_enabled_with(
    no_color_non_empty: Option<bool>,
    clicolor_force: Option<bool>,
    is_tty: bool,
) -> bool {
    if no_color_non_empty == Some(true) {
        return false;
    }
    if clicolor_force == Some(true) {
        return true;
    }
    is_tty
}

/// Prints a section header banner to stdout.
pub fn print_header(title: &str) {
    let mut out = io::stdout();
    let _ = write_header(&mut out, title, colors_enabled());
}

/// Writes a section header banner to an arbitrary writer.
pub fn write_header<W: Write>(writer: &mut W, title: &str, color: bool) -> io::Result<()> {
    if color {
        writeln!(writer, "{}", title.bold().cyan())
    } else {
        writeln!(writer, "{title}")
    }
}

/// Prints a success status line to stdout.
pub fn print_ok(msg: &str) {
    let mut out = io::stdout();
    let _ = write_ok(&mut out, msg, colors_enabled());
}

/// Writes a success status line to an arbitrary writer.
pub fn write_ok<W: Write>(writer: &mut W, msg: &str, color: bool) -> io::Result<()> {
    if color {
        writeln!(writer, "{} {msg}", "[OK]".green().bold())
    } else {
        writeln!(writer, "[OK] {msg}")
    }
}

/// Prints a warning status line to stdout.
pub fn print_warn(msg: &str) {
    let mut out = io::stdout();
    let _ = write_warn(&mut out, msg, colors_enabled());
}

/// Writes a warning status line to an arbitrary writer.
pub fn write_warn<W: Write>(writer: &mut W, msg: &str, color: bool) -> io::Result<()> {
    if color {
        writeln!(writer, "{} {msg}", "[WARN]".yellow().bold())
    } else {
        writeln!(writer, "[WARN] {msg}")
    }
}

/// Prints an error status line to stderr.
pub fn print_err(msg: &str) {
    let mut err = io::stderr();
    let use_color = {
        let no_color = std::env::var_os("NO_COLOR").map(|v| !v.is_empty());
        let force = std::env::var_os("CLICOLOR_FORCE").map(|v| !v.is_empty() && v != "0");
        colors_enabled_with(no_color, force, io::stderr().is_terminal())
    };
    let _ = write_err(&mut err, msg, use_color);
}

/// Writes an error status line to an arbitrary writer, stripping terminal control/BiDi escapes.
pub fn write_err<W: Write>(writer: &mut W, msg: &str, color: bool) -> io::Result<()> {
    let safe = sanitize_terminal_text(msg);
    if color {
        writeln!(writer, "{} {safe}", "[ERROR]".red().bold())
    } else {
        writeln!(writer, "[ERROR] {safe}")
    }
}

/// Prints a key/value line to stdout.
pub fn print_kv(key: &str, value: &str) {
    let mut out = io::stdout();
    let _ = write_kv(&mut out, key, value, colors_enabled());
}

/// Writes a key/value line to an arbitrary writer.
pub fn write_kv<W: Write>(writer: &mut W, key: &str, value: &str, color: bool) -> io::Result<()> {
    if color {
        writeln!(writer, "  {}: {value}", key.dimmed())
    } else {
        writeln!(writer, "  {key}: {value}")
    }
}

/// Formats an OS enforcement tier badge using [`colors_enabled`].
pub fn format_tier_badge(tier: EnforcementTier) -> String {
    format_tier_badge_with_color(tier, colors_enabled())
}

/// Formats an OS enforcement tier badge with explicit color toggle.
pub fn format_tier_badge_with_color(tier: EnforcementTier, color: bool) -> String {
    let label = match tier {
        EnforcementTier::LinuxTier1 => "[LINUX-TIER1]",
        EnforcementTier::LinuxTier2 => "[LINUX-TIER2]",
        EnforcementTier::MacosSeatbelt => "[MACOS-SEATBELT]",
        EnforcementTier::WindowsAudit => "[WINDOWS-AUDIT]",
    };
    if !color {
        return label.to_string();
    }
    match tier {
        EnforcementTier::LinuxTier1 | EnforcementTier::MacosSeatbelt => {
            format!("{}", label.green().bold())
        }
        EnforcementTier::LinuxTier2 | EnforcementTier::WindowsAudit => {
            format!("{}", label.yellow().bold())
        }
    }
}

/// Formats a quarantine severity badge using [`colors_enabled`].
pub fn format_severity_badge(sev: Severity) -> String {
    format_severity_badge_with_color(sev, colors_enabled())
}

/// Formats a quarantine severity badge with explicit color toggle.
pub fn format_severity_badge_with_color(sev: Severity, color: bool) -> String {
    let label = format!("[{}]", sev.as_str());
    if !color {
        return label;
    }
    match sev {
        Severity::Critical => format!("{}", label.red().bold()),
        Severity::High => format!("{}", label.yellow().bold()),
        Severity::Medium => format!("{}", label.cyan().bold()),
    }
}

/// Prompts interactively for a quarantine item decision using an injectable reader/writer.
///
/// Accepts:
/// - `a` / `approve` / `aprovar` -> [`PromptDecision::Approve`]
/// - `r` / `reject` / `rejeitar` -> [`PromptDecision::Reject`]
/// - `d` / `defer` / `deferir` -> [`PromptDecision::Defer`]
/// - `q` / `quit` / `sair` / EOF -> [`PromptDecision::Quit`]
pub fn prompt_quarantine_decision<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<PromptDecision> {
    let mut line = String::new();
    loop {
        write!(writer, "[a]provar / [r]ejeitar / [d]eferir / [q]uit > ")?;
        writer.flush()?;

        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(PromptDecision::Quit);
        }

        match line.trim().to_ascii_lowercase().as_str() {
            "a" | "approve" | "aprovar" => return Ok(PromptDecision::Approve),
            "r" | "reject" | "rejeitar" => return Ok(PromptDecision::Reject),
            "d" | "defer" | "deferir" => return Ok(PromptDecision::Defer),
            "q" | "quit" | "sair" => return Ok(PromptDecision::Quit),
            _ => {
                writeln!(
                    writer,
                    "Invalid option. Enter [a]provar, [r]ejeitar, [d]eferir, or [q]uit."
                )?;
            }
        }
    }
}
