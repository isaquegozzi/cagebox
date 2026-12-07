//! Full-State CoW/CAS Snapshots, SQLite WAL-Safe Rewind, Staged Workspace Isolation,
//! Ephemeral Agent-State Overlay, MCP Child Process Observer, Real-Time Revert-Spiral Detector,
//! Proof-of-Execution Receipts, and Tamper-Evident SQLite Flight Recorder for CageBox.

pub mod cas;
pub mod error;
pub mod mcp_observer;
pub mod paths;
pub mod receipt;
pub mod recorder;
pub mod rewind;
pub mod snapshot;
pub mod spiral;
pub mod staging;

pub use cas::{CasStore, SQLITE_MAGIC, StoredObject, has_sqlite_extension, is_sqlite_file};
pub use error::SnapshotError;
pub use mcp_observer::{McpObserver, is_mcp_server_argv, parse_proc_stat_ppid, scan_mcp_children};
pub use paths::{
    MAX_WALK_DEPTH, ProjectLock, ProjectStatePaths, SUPERVISOR_PID_FILENAME, SUPERVISOR_PID_SUFFIX,
    SweepReport, is_pid_alive, remove_dir_all_force, remove_supervisor_pid_marker,
    sibling_pid_marker_path, sweep_orphan_stagings, validate_session_id,
    write_supervisor_pid_marker, write_supervisor_pid_marker_with_pid,
};
pub use receipt::{
    ExecutionReceipt, NetworkSummary, RECEIPT_SCHEMA_VERSION, ReceiptVerification,
    compute_receipt_hash, generate_receipt, render_receipt_markdown, verify_receipt,
};
pub use recorder::{
    ChainVerification, CheckpointRecord, EventRecord, FlightRecorder, GENESIS_HASH,
    NewQuarantineItem, NewSessionSpec, QuarantineRecord, SessionRecord, SessionRecorder,
    SessionTranscript, compute_event_hash, compute_ram_mac_step, event_kind,
};
pub use rewind::{RewindAction, RewindActionKind, RewindOptions, RewindReport, rewind_workspace};
pub use snapshot::{
    EntryKind, ManifestDiff, ManifestEntry, SnapshotManifest, compute_manifest_hash,
    diff_manifests, load_manifest, manifest_path, prune_old_snapshots, take_snapshot,
};
pub use spiral::{
    MAX_STORED_ALERTS, SpiralAlert, SpiralAlertCallback, SpiralKind, SpiralTracker, SpiralWatcher,
};
pub use staging::{
    StagedWorkspace, WorkspaceSecretMatcher, create_ephemeral_agent_overlay,
    create_staged_workspace, redact_git_config_credentials,
};
