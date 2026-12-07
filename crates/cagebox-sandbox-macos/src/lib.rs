//! macOS Seatbelt (`sandbox-exec -f`) profile compiler, APFS firmlink/Mach hardening,
//! PTY proxy, and fail-closed runner for CageBox.
//!
//! The SBPL compiler (`sbpl`) and stderr deprecation/nested-sandbox filters (`filter`) compile
//! and execute their unit and Exploit-TDD compiler suites on **all** operating systems. Live
//! execution via `/usr/bin/sandbox-exec` and the PTY proxy (`pty`, `runner`) are enabled on
//! `#[cfg(target_os = "macos")]` and fail closed with [`MacosSandboxError::UnsupportedOs`] on
//! non-macOS hosts.

pub mod error;
pub mod filter;
#[cfg(target_os = "macos")]
pub mod pty;
pub mod runner;
pub mod sbpl;

pub use error::MacosSandboxError;
pub use filter::{
    StderrFilterResult, filter_stderr_reader, is_nested_sandbox_stderr,
    is_sandbox_exec_deprecation_line,
};
pub use runner::{
    MacosCapabilities, probe_capabilities, run_sandboxed, run_sandboxed_with_control,
};
pub use sbpl::{
    CompiledProfile, canonicalize_macos_path, compile_sbpl_profile,
    compile_sbpl_profile_with_options, escape_sbpl_regex_literal, escape_sbpl_string,
};
