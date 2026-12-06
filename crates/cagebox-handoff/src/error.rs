use std::path::PathBuf;
use thiserror::Error;

/// Exit code returned in `--non-interactive` mode when quarantine items remain `PENDING`.
pub const EXIT_CODE_QUARANTINE_PENDING: i32 = 42;

/// Fail-closed error types for the Trust-Handoff Quarantine Gate.
#[derive(Debug, Error)]
pub enum HandoffError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("policy error: {0}")]
    Policy(#[from] cagebox_policy::PolicyError),

    #[error(
        "quarantine integrity mismatch for item '{item_id}': expected BLAKE3 {expected}, got {actual} (possible TOCTOU tamper; host untouched)"
    )]
    IntegrityMismatch {
        item_id: String,
        expected: String,
        actual: String,
    },

    #[error("refusing to traverse or overwrite symlink destination '{path}' (O_NOFOLLOW enforced)")]
    SymlinkDestinationBlocked { path: PathBuf },

    #[error("quarantine item '{0}' not found")]
    ItemNotFound(String),

    #[error("quarantine item '{item_id}' was already decided with status '{status}'")]
    AlreadyDecided { item_id: String, status: String },

    #[error("failed to acquire project handoff lock at '{path}': {source}")]
    LockFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("refusing special file '{path}' of kind '{kind}'")]
    SpecialFileRejected { path: PathBuf, kind: String },

    #[error("file '{path}' size ({size} bytes) exceeds limit ({limit} bytes)")]
    FileSizeLimitExceeded {
        path: PathBuf,
        size: u64,
        limit: u64,
    },

    #[error("workspace file count exceeded limit ({limit})")]
    MaxFilesExceeded { limit: usize },

    #[error("workspace directory depth exceeded limit ({limit}) at '{path}'")]
    MaxWalkDepthExceeded { path: PathBuf, limit: usize },

    #[error("host drift conflict detected for '{rel_path}'")]
    HostDriftConflict { rel_path: String },

    #[error("invalid relative path '{path}': {reason}")]
    InvalidRelativePath { path: String, reason: String },

    #[error("invalid quarantine item id '{0}'")]
    InvalidItemId(String),

    #[error("invalid glob pattern '{pattern}': {reason}")]
    InvalidGlob { pattern: String, reason: String },

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
}
