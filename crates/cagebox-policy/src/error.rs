use std::path::PathBuf;
use thiserror::Error;

/// Fail-closed policy, validation, and egress proxy errors.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to parse TOML policy: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("unsupported schema_version {0}; expected 1")]
    UnsupportedSchemaVersion(u32),

    #[error("unknown preset '{0}'; valid presets: claude, codex, opencode, cursor, agy")]
    UnknownPreset(String),

    #[error("invalid domain rule '{rule}': {reason}")]
    InvalidDomain { rule: String, reason: String },

    #[error("invalid network port {0}: must be 1..=65535")]
    InvalidPort(u16),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error(
        "fail-closed violation: allowed path '{allowed}' resolves inside hard-denied path '{denied}'"
    )]
    HardDenyViolation { allowed: PathBuf, denied: PathBuf },

    #[error("invalid glob pattern '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },

    #[error("configuration conflict: {0}")]
    ConfigConflict(String),

    #[error("egress proxy error: {0}")]
    Proxy(String),
}
