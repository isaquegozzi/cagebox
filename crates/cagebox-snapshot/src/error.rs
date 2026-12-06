use std::path::PathBuf;
use thiserror::Error;

/// Fail-closed error type for `cagebox-snapshot` (snapshots, CAS, staging, Flight Recorder).
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("policy error: {0}")]
    Policy(#[from] cagebox_policy::PolicyError),

    #[error("flight recorder tamper detected for session '{session_id}' at seq {seq}: {reason}")]
    TamperDetected {
        session_id: String,
        seq: i64,
        reason: String,
    },

    #[error("snapshot not found: {0}")]
    SnapshotNotFound(String),

    #[error("safety limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("symlink escape or forbidden traversal detected: {0}")]
    SymlinkEscape(PathBuf),

    #[error("invalid snapshot/recorder state: {0}")]
    InvalidState(String),

    #[error("forbidden special file encountered (FIFO/socket/device): {0}")]
    SpecialFile(PathBuf),

    #[error("invalid glob pattern '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },
}
