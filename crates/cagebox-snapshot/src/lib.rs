//! Full-State CoW/CAS Snapshots, Staged Workspace Isolation, Ephemeral Agent-State Overlay,
//! MCP Child Process Observer, and Tamper-Evident SQLite Flight Recorder for CageBox.

pub mod cas;
pub mod error;
pub mod mcp_observer;
pub mod paths;
pub mod recorder;
pub mod snapshot;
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
pub use recorder::{
    ChainVerification, CheckpointRecord, EventRecord, FlightRecorder, GENESIS_HASH,
    NewQuarantineItem, NewSessionSpec, QuarantineRecord, SessionRecord, SessionRecorder,
    SessionTranscript, compute_event_hash, compute_ram_mac_step, event_kind,
};
pub use snapshot::{
    EntryKind, ManifestDiff, ManifestEntry, SnapshotManifest, compute_manifest_hash,
    diff_manifests, load_manifest, manifest_path, take_snapshot,
};
pub use staging::{
    StagedWorkspace, WorkspaceSecretMatcher, create_ephemeral_agent_overlay,
    create_staged_workspace, redact_git_config_credentials,
};
