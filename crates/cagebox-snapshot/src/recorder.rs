use crate::error::SnapshotError;
use crate::paths::{ensure_dir_private, open_private_rw_file, validate_session_id};
use cagebox_policy::{
    EnforcementReport, EnforcementTier, IsolationMode, ObservedMcpProcess, ProxyDecision,
    ProxyEvent,
};
use chrono::{SecondsFormat, Utc};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Initial `prev_hash` value for the first event (`session_seq = 1`) in a session chain.
pub const GENESIS_HASH: &str = "GENESIS";

/// Standard event kinds recorded in the Flight Recorder (`docs/ARCHITECTURE.md` §4.3.C).
pub mod event_kind {
    pub const SESSION_START: &str = "session_start";
    pub const PROC_SPAWN: &str = "proc_spawn";
    pub const MCP_DETECTED: &str = "mcp_detected";
    pub const NET_ALLOW: &str = "net_allow";
    pub const NET_DENY: &str = "net_deny";
    pub const FILE_CHANGE: &str = "file_change";
    pub const SPIRAL_ALERT: &str = "spiral_alert";
    pub const QUARANTINE_HOLD: &str = "quarantine_hold";
    pub const QUARANTINE_APPROVE: &str = "quarantine_approve";
    pub const QUARANTINE_REJECT: &str = "quarantine_reject";
    pub const REWIND: &str = "rewind";
    pub const SESSION_ENFORCEMENT: &str = "session_enforcement";
    pub const SESSION_END: &str = "session_end";
}

/// Threshold below which every `record_event` performs a full in-transaction chain + keyed MAC
/// replay (above this threshold, tail + count are verified on every append, full replay every 64
/// events, and full replay unconditionally on `verify_integrity()` and `finalize()`).
const FULL_REPLAY_EVERY_APPEND_LIMIT: i64 = 512;
const FULL_REPLAY_STRIDE: i64 = 64;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id               TEXT PRIMARY KEY,
    workspace_path   TEXT NOT NULL,
    command_json     TEXT NOT NULL,
    preset           TEXT,
    policy_hash      TEXT NOT NULL,
    os_backend       TEXT NOT NULL,
    enforcement_json TEXT NOT NULL,
    isolation_mode   TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    ended_at         TEXT,
    exit_code        INTEGER,
    chain_head_hash  TEXT
);

CREATE TABLE IF NOT EXISTS checkpoints (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    step_num         INTEGER NOT NULL,
    label            TEXT NOT NULL,
    manifest_hash    TEXT NOT NULL,
    files_changed    INTEGER NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE(session_id, step_num)
);

CREATE TABLE IF NOT EXISTS events (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    session_seq      INTEGER NOT NULL,
    ts               TEXT NOT NULL,
    kind             TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    prev_hash        TEXT NOT NULL,
    event_hash       TEXT NOT NULL,
    UNIQUE(session_id, session_seq)
);

CREATE TABLE IF NOT EXISTS quarantine_items (
    id               TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    rel_path         TEXT NOT NULL,
    vector_kind      TEXT NOT NULL,
    severity         TEXT NOT NULL,
    reason           TEXT NOT NULL,
    blob_hash        TEXT NOT NULL,
    status           TEXT NOT NULL,
    decided_at       TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_session_kind ON events(session_id, kind);
CREATE INDEX IF NOT EXISTS idx_checkpoints_session ON checkpoints(session_id, step_num);
CREATE INDEX IF NOT EXISTS idx_quarantine_session_status ON quarantine_items(session_id, status);
"#;

/// Input metadata for opening a new Flight Recorder session row.
#[derive(Debug, Clone)]
pub struct NewSessionSpec {
    pub id: String,
    pub workspace_path: PathBuf,
    pub command: Vec<String>,
    pub preset: Option<String>,
    pub policy_hash: String,
    pub enforcement: EnforcementReport,
    pub isolation_mode: IsolationMode,
}

/// Persisted row from the `sessions` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub workspace_path: String,
    pub command_json: String,
    pub preset: Option<String>,
    pub policy_hash: String,
    pub os_backend: String,
    pub enforcement_json: String,
    pub isolation_mode: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub exit_code: Option<i32>,
    pub chain_head_hash: Option<String>,
}

/// Persisted row from the `checkpoints` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub id: i64,
    pub session_id: String,
    pub step_num: i64,
    pub label: String,
    pub manifest_hash: String,
    pub files_changed: i64,
    pub created_at: String,
}

/// Persisted row from the `events` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub session_id: String,
    pub session_seq: i64,
    pub ts: String,
    pub kind: String,
    pub payload_json: String,
    pub prev_hash: String,
    pub event_hash: String,
}

/// Input specification for inserting or updating a row in `quarantine_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewQuarantineItem {
    pub id: String,
    pub session_id: String,
    pub rel_path: String,
    pub vector_kind: String,
    pub severity: String,
    pub reason: String,
    pub blob_hash: String,
    pub status: String,
    pub decided_at: Option<String>,
}

/// Persisted row from the `quarantine_items` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub session_id: String,
    pub rel_path: String,
    pub vector_kind: String,
    pub severity: String,
    pub reason: String,
    pub blob_hash: String,
    pub status: String,
    pub decided_at: Option<String>,
}

/// Verification transcript returned by [`SessionRecorder::finalize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTranscript {
    pub session_id: String,
    pub event_count: i64,
    pub chain_head_hash: String,
    pub ram_mac: String,
    pub ended_at: String,
    pub exit_code: i32,
}

/// Result of offline unkeyed chain verification (`cagebox receipt verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerification {
    pub session_id: String,
    pub event_count: i64,
    pub chain_head_hash: String,
    pub matches_recorded_head: bool,
}

/// Computes the deterministic unkeyed BLAKE3 chain hash for an event row.
///
/// Uses length-prefixed domain-separated framing so field boundaries can never collide.
pub fn compute_event_hash(
    session_seq: i64,
    session_id: &str,
    ts: &str,
    kind: &str,
    payload_json: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cagebox.event.v1\0");
    update_len_prefixed(&mut hasher, &session_seq.to_le_bytes());
    update_len_prefixed(&mut hasher, session_id.as_bytes());
    update_len_prefixed(&mut hasher, ts.as_bytes());
    update_len_prefixed(&mut hasher, kind.as_bytes());
    update_len_prefixed(&mut hasher, payload_json.as_bytes());
    update_len_prefixed(&mut hasher, prev_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Computes one step of the supervisor-only in-RAM keyed BLAKE3 MAC chain (`HIGH-04`, `EXP-036`).
pub fn compute_ram_mac_step(
    session_key: &[u8; 32],
    prev_ram_mac: &str,
    session_seq: i64,
    event_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new_keyed(session_key);
    hasher.update(b"cagebox.ram_mac.v1\0");
    update_len_prefixed(&mut hasher, prev_ram_mac.as_bytes());
    update_len_prefixed(&mut hasher, &session_seq.to_le_bytes());
    update_len_prefixed(&mut hasher, event_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_opt_len_prefixed(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        None => {
            hasher.update(&[0u8]);
        }
        Some(s) => {
            hasher.update(&[1u8]);
            update_len_prefixed(hasher, s.as_bytes());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_session_meta_hash(
    id: &str,
    workspace_path: &str,
    command_json: &str,
    preset: Option<&str>,
    policy_hash: &str,
    os_backend: &str,
    enforcement_json: &str,
    isolation_mode: &str,
    started_at: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cagebox.session_meta.v1\0");
    update_len_prefixed(&mut hasher, id.as_bytes());
    update_len_prefixed(&mut hasher, workspace_path.as_bytes());
    update_len_prefixed(&mut hasher, command_json.as_bytes());
    update_opt_len_prefixed(&mut hasher, preset);
    update_len_prefixed(&mut hasher, policy_hash.as_bytes());
    update_len_prefixed(&mut hasher, os_backend.as_bytes());
    update_len_prefixed(&mut hasher, enforcement_json.as_bytes());
    update_len_prefixed(&mut hasher, isolation_mode.as_bytes());
    update_len_prefixed(&mut hasher, started_at.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_session_meta_hash_from_record(rec: &SessionRecord) -> String {
    compute_session_meta_hash(
        &rec.id,
        &rec.workspace_path,
        &rec.command_json,
        rec.preset.as_deref(),
        &rec.policy_hash,
        &rec.os_backend,
        &rec.enforcement_json,
        &rec.isolation_mode,
        &rec.started_at,
    )
}

fn compute_checkpoint_mac(session_key: &[u8; 32], cp: &CheckpointRecord) -> String {
    let mut hasher = blake3::Hasher::new_keyed(session_key);
    hasher.update(b"cagebox.checkpoint.v1\0");
    update_len_prefixed(&mut hasher, &cp.id.to_le_bytes());
    update_len_prefixed(&mut hasher, cp.session_id.as_bytes());
    update_len_prefixed(&mut hasher, &cp.step_num.to_le_bytes());
    update_len_prefixed(&mut hasher, cp.label.as_bytes());
    update_len_prefixed(&mut hasher, cp.manifest_hash.as_bytes());
    update_len_prefixed(&mut hasher, &cp.files_changed.to_le_bytes());
    update_len_prefixed(&mut hasher, cp.created_at.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_quarantine_mac(session_key: &[u8; 32], q: &QuarantineRecord) -> String {
    let mut hasher = blake3::Hasher::new_keyed(session_key);
    hasher.update(b"cagebox.quarantine.v1\0");
    update_len_prefixed(&mut hasher, q.id.as_bytes());
    update_len_prefixed(&mut hasher, q.session_id.as_bytes());
    update_len_prefixed(&mut hasher, q.rel_path.as_bytes());
    update_len_prefixed(&mut hasher, q.vector_kind.as_bytes());
    update_len_prefixed(&mut hasher, q.severity.as_bytes());
    update_len_prefixed(&mut hasher, q.reason.as_bytes());
    update_len_prefixed(&mut hasher, q.blob_hash.as_bytes());
    update_len_prefixed(&mut hasher, q.status.as_bytes());
    update_opt_len_prefixed(&mut hasher, q.decided_at.as_deref());
    hasher.finalize().to_hex().to_string()
}

fn now_utc_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn recorder_sidecar_paths(db_path: &Path) -> [PathBuf; 4] {
    let base = db_path.as_os_str();
    let mut wal = base.to_os_string();
    wal.push("-wal");
    let mut shm = base.to_os_string();
    shm.push("-shm");
    let mut journal = base.to_os_string();
    journal.push("-journal");
    [
        db_path.to_path_buf(),
        PathBuf::from(wal),
        PathBuf::from(shm),
        PathBuf::from(journal),
    ]
}

fn validate_recorder_paths(db_path: &Path) -> Result<(), SnapshotError> {
    for candidate in recorder_sidecar_paths(db_path) {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SnapshotError::SymlinkEscape(candidate));
                }
                if !meta.file_type().is_file() {
                    return Err(SnapshotError::SpecialFile(candidate));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(SnapshotError::Io(e)),
        }
    }
    Ok(())
}

fn harden_recorder_permissions(db_path: &Path) -> Result<(), SnapshotError> {
    for candidate in recorder_sidecar_paths(db_path) {
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SnapshotError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::SymlinkEscape(candidate));
        }
        if !meta.file_type().is_file() {
            return Err(SnapshotError::SpecialFile(candidate));
        }
        #[cfg(unix)]
        {
            use crate::cas::open_regular_nofollow_nonblock;
            use crate::paths::set_fd_mode_if_unix;
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o777) != 0o600 {
                let f = open_regular_nofollow_nonblock(&candidate)?;
                set_fd_mode_if_unix(&f, 0o600)?;
            }
        }
    }
    Ok(())
}

fn canonicalize_parent_keep_leaf(path: &Path) -> Result<PathBuf, SnapshotError> {
    let Some(file_name) = path.file_name() else {
        return Ok(path.to_path_buf());
    };
    let Some(parent) = path.parent() else {
        return Ok(path.to_path_buf());
    };
    if parent.as_os_str().is_empty() {
        return Ok(path.to_path_buf());
    }
    let canon_parent = fs::canonicalize(parent)?;
    Ok(canon_parent.join(file_name))
}

fn open_configured_connection(db_path: &Path) -> Result<Connection, SnapshotError> {
    if let Some(parent) = db_path.parent() {
        ensure_dir_private(parent)?;
    }
    let open_path = canonicalize_parent_keep_leaf(db_path)?;
    validate_recorder_paths(&open_path)?;

    // Pre-create with strict 0600 permissions before SQLite opens it (no world-readable window).
    {
        let _ = open_private_rw_file(&open_path)?;
    }

    let conn = Connection::open_with_flags(
        &open_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    conn.execute_batch(SCHEMA_SQL)?;

    // Harden DB and companion WAL/SHM permissions on Unix without following symlinks (`HIGH-M2-07`).
    harden_recorder_permissions(&open_path)?;

    Ok(conn)
}

/// Administrative / read-query handle for a project's SQLite Flight Recorder (`recorder.db`).
pub struct FlightRecorder {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl FlightRecorder {
    /// Opens (and initializes if needed) `recorder.db` in WAL mode with `0600` permissions.
    pub fn open(db_path: &Path) -> Result<Self, SnapshotError> {
        let conn = open_configured_connection(db_path)?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Starts a new active session with a fresh 32-byte CSPRNG in-RAM ephemeral key.
    pub fn start_session(&self, spec: NewSessionSpec) -> Result<SessionRecorder, SnapshotError> {
        SessionRecorder::start(&self.db_path, spec)
    }

    /// Lists all sessions ordered newest-first (`started_at DESC`).
    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_list_sessions(&conn)
    }

    /// Fetches a single session by ID.
    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_get_session(&conn, session_id)
    }

    /// Returns the most recently started session in this project's `recorder.db`.
    pub fn latest_session(&self) -> Result<Option<SessionRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        conn.query_row(
            "SELECT id, workspace_path, command_json, preset, policy_hash,
                    os_backend, enforcement_json, isolation_mode,
                    started_at, ended_at, exit_code, chain_head_hash
             FROM sessions
             ORDER BY started_at DESC, id DESC
             LIMIT 1",
            [],
            map_session_row,
        )
        .optional()
        .map_err(SnapshotError::from)
    }

    /// Queries events for `session_id` ordered by `session_seq ASC`, with optional `kind` filter.
    pub fn query_events(
        &self,
        session_id: &str,
        kind_filter: Option<&str>,
    ) -> Result<Vec<EventRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_session_events(&conn, session_id, kind_filter)
    }

    /// Records a checkpoint row for `session_id` (useful for post-session `pre-rewind` snapshots).
    pub fn record_checkpoint(
        &self,
        session_id: &str,
        step_num: i64,
        label: &str,
        manifest_hash: &str,
        files_changed: i64,
    ) -> Result<CheckpointRecord, SnapshotError> {
        let mut conn = lock_conn(&self.conn)?;
        let record = exec_insert_checkpoint(
            &mut conn,
            session_id,
            step_num,
            label,
            manifest_hash,
            files_changed,
        )?;
        harden_recorder_permissions(&self.db_path)?;
        Ok(record)
    }

    /// Appends a post-session audit event (such as `event_kind::REWIND`) to `session_id` inside
    /// a `BEGIN IMMEDIATE` transaction (`HIGH-M3-08`).
    ///
    /// Fail-closed invariants:
    /// - Validates `session_id` and verifies the existing unkeyed hash chain before appending.
    /// - Appends the new event at `next_session_seq` chained to the current `chain_head_hash`.
    /// - Atomically updates `sessions.chain_head_hash` if the session was finalized so
    ///   `verify_unkeyed_chain`, `generate_receipt`, and `verify_receipt` stay consistent.
    pub fn record_post_session_event(
        &self,
        session_id: &str,
        kind: &str,
        payload: &serde_json::Value,
    ) -> Result<EventRecord, SnapshotError> {
        validate_session_id(session_id)?;
        let payload_json = serde_json::to_string(payload)?;
        let mut conn = lock_conn(&self.conn)?;

        let record = {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (chain, session) = verify_unkeyed_chain_in_tx(&tx, session_id)?;

            let next_seq = chain.event_count + 1;
            let prev_hash = chain.chain_head_hash;
            let ts = now_utc_rfc3339();
            let event_hash =
                compute_event_hash(next_seq, session_id, &ts, kind, &payload_json, &prev_hash);

            tx.execute(
                "INSERT INTO events (
                    session_id, session_seq, ts, kind, payload_json, prev_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session_id,
                    next_seq,
                    &ts,
                    kind,
                    &payload_json,
                    &prev_hash,
                    &event_hash,
                ],
            )?;
            let global_seq = tx.last_insert_rowid();

            if session.ended_at.is_some() || session.chain_head_hash.is_some() {
                let updated = tx.execute(
                    "UPDATE sessions SET chain_head_hash = ?1 WHERE id = ?2",
                    params![&event_hash, session_id],
                )?;
                if updated != 1 {
                    return Err(SnapshotError::TamperDetected {
                        session_id: session_id.to_string(),
                        seq: next_seq,
                        reason: "session row missing while updating post-session chain_head_hash"
                            .into(),
                    });
                }
            }

            tx.commit()?;

            EventRecord {
                seq: global_seq,
                session_id: session_id.to_string(),
                session_seq: next_seq,
                ts,
                kind: kind.to_string(),
                payload_json,
                prev_hash,
                event_hash,
            }
        };
        harden_recorder_permissions(&self.db_path)?;
        Ok(record)
    }

    /// Computes the next unused `step_num` for `session_id` (`0` if none exist yet).
    pub fn next_checkpoint_step(&self, session_id: &str) -> Result<i64, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        let max_step: Option<i64> = conn.query_row(
            "SELECT MAX(step_num) FROM checkpoints WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )?;
        Ok(max_step.map(|s| s + 1).unwrap_or(0))
    }

    /// Lists checkpoints for `session_id` ordered by `step_num ASC`.
    pub fn list_checkpoints(
        &self,
        session_id: &str,
    ) -> Result<Vec<CheckpointRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_list_checkpoints(&conn, session_id)
    }

    /// Fetches a specific checkpoint by `(session_id, step_num)`.
    pub fn get_checkpoint(
        &self,
        session_id: &str,
        step_num: i64,
    ) -> Result<Option<CheckpointRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_get_checkpoint(&conn, session_id, step_num)
    }

    /// Inserts or updates a quarantine item row.
    pub fn upsert_quarantine_item(&self, item: &NewQuarantineItem) -> Result<(), SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        exec_upsert_quarantine_item(&conn, item)
    }

    /// Updates a quarantine item's status (`PENDING | APPROVED | REJECTED`) and `decided_at`.
    pub fn update_quarantine_status(
        &self,
        item_id: &str,
        status: &str,
        decided_at: Option<&str>,
    ) -> Result<bool, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        exec_update_quarantine_status(&conn, item_id, status, decided_at)
    }

    /// Lists quarantine items for `session_id`, optionally filtered by `status`.
    pub fn list_quarantine_items(
        &self,
        session_id: &str,
        status_filter: Option<&str>,
    ) -> Result<Vec<QuarantineRecord>, SnapshotError> {
        let conn = lock_conn(&self.conn)?;
        query_list_quarantine_items(&conn, session_id, status_filter)
    }

    /// Offline deterministic verification of the unkeyed BLAKE3 event chain for `session_id`
    /// (`EXP-024` / `cagebox receipt verify`).
    pub fn verify_unkeyed_chain(
        &self,
        session_id: &str,
    ) -> Result<ChainVerification, SnapshotError> {
        let mut conn = lock_conn(&self.conn)?;
        verify_unkeyed_chain_on_conn(&mut conn, session_id)
    }

    /// Verifies both the unkeyed event chain AND a session's keyed BLAKE3 MAC transcript.
    pub fn verify_session_chain(
        &self,
        session_id: &str,
        session_key: &[u8; 32],
        expected_ram_mac: &str,
    ) -> Result<ChainVerification, SnapshotError> {
        let mut conn = lock_conn(&self.conn)?;
        verify_keyed_chain_on_conn(&mut conn, session_id, session_key, expected_ram_mac)
    }
}

struct SessionInner {
    conn: Connection,
    /// Ephemeral 32-byte CSPRNG key kept EXCLUSIVELY in supervisor RAM (never written to SQLite).
    session_key: [u8; 32],
    /// BLAKE3 digest of all immutable `sessions` metadata columns, bound into `ram_mac` (`HIGH-M2-07`).
    session_meta_hash: String,
    next_session_seq: i64,
    last_event_hash: String,
    ram_mac: String,
    /// Keyed MACs of recorded `checkpoints` rows held in supervisor RAM (`HIGH-M2-07`).
    checkpoints_macs: BTreeMap<i64, String>,
    /// Keyed MACs of recorded `quarantine_items` rows held in supervisor RAM (`HIGH-M2-07`).
    quarantine_macs: BTreeMap<String, String>,
    finalized: bool,
}

/// Active supervisor-side Flight Recorder handle for a single session.
///
/// Internally synchronized (`Send + Sync`), so `Arc<SessionRecorder>` can be shared across the
/// supervisor thread, Egress Proxy threads, and Spiral Watcher threads.
///
/// Enforces dual-invariant tamper detection (`HIGH-04`, `EXP-036`):
/// 1. Public unkeyed BLAKE3 event hash chain in `events.event_hash` (enables offline
///    `cagebox receipt verify` after session exit).
/// 2. Supervisor-only in-RAM keyed BLAKE3 MAC (`session_key` via `getrandom::fill`) +
///    `(next_session_seq, last_event_hash)` verified inside `BEGIN IMMEDIATE` transactions,
///    catching external row deletion, modification, or full-chain recomputation immediately.
pub struct SessionRecorder {
    session_id: String,
    db_path: PathBuf,
    inner: Mutex<SessionInner>,
}

impl SessionRecorder {
    /// Creates a new session row in `recorder.db` and initializes its ephemeral in-RAM key.
    pub fn start(db_path: &Path, spec: NewSessionSpec) -> Result<Self, SnapshotError> {
        validate_session_id(&spec.id)?;
        let mut session_key = [0u8; 32];
        getrandom::fill(&mut session_key).map_err(|e| {
            SnapshotError::InvalidState(format!("CSPRNG failure generating session key: {e}"))
        })?;

        let mut conn = open_configured_connection(db_path)?;
        let command_json = serde_json::to_string(&spec.command)?;
        let enforcement_json = serde_json::to_string(&spec.enforcement)?;
        let os_backend = spec.enforcement.tier.to_string();
        let isolation_mode = spec.isolation_mode.to_string();
        let started_at = now_utc_rfc3339();
        let ws_str = spec.workspace_path.to_string_lossy().into_owned();

        let session_meta_hash = compute_session_meta_hash(
            &spec.id,
            &ws_str,
            &command_json,
            spec.preset.as_deref(),
            &spec.policy_hash,
            &os_backend,
            &enforcement_json,
            &isolation_mode,
            &started_at,
        );
        // Bind `session_meta_hash` at step 0 into the keyed RAM MAC chain (`HIGH-M2-07`).
        let initial_ram_mac =
            compute_ram_mac_step(&session_key, GENESIS_HASH, 0, &session_meta_hash);

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO sessions (
                id, workspace_path, command_json, preset, policy_hash,
                os_backend, enforcement_json, isolation_mode, started_at,
                ended_at, exit_code, chain_head_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL)",
            params![
                &spec.id,
                &ws_str,
                &command_json,
                &spec.preset,
                &spec.policy_hash,
                &os_backend,
                &enforcement_json,
                &isolation_mode,
                &started_at,
            ],
        )?;
        tx.commit()?;
        harden_recorder_permissions(db_path)?;

        Ok(Self {
            session_id: spec.id,
            db_path: db_path.to_path_buf(),
            inner: Mutex::new(SessionInner {
                conn,
                session_key,
                session_meta_hash,
                next_session_seq: 1,
                last_event_hash: GENESIS_HASH.to_string(),
                ram_mac: initial_ram_mac,
                checkpoints_macs: BTreeMap::new(),
                quarantine_macs: BTreeMap::new(),
                finalized: false,
            }),
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Atomically updates the active session's `sessions.enforcement_json` (and `os_backend` if
    /// `enforcement_json` specifies a valid [`EnforcementTier`] `"tier"` field) with the confirmed
    /// runtime backend enforcement report (`HIGH-M3-04`).
    ///
    /// Security invariants (fail-closed):
    /// - Rejected if the session is already finalized.
    /// - Inside a `BEGIN IMMEDIATE` transaction, verifies existing `sessions` metadata, full keyed
    ///   event chain + RAM MAC, `checkpoints`, and `quarantine_items` before modifying anything.
    /// - Appends an authenticated `event_kind::SESSION_ENFORCEMENT` event chained to the event log.
    /// - Recomputes `session_meta_hash` and re-folds the supervisor's keyed RAM MAC over all
    ///   verified events so `verify_integrity`, `finalize`, `verify_session_chain`,
    ///   `verify_unkeyed_chain`, `generate_receipt`, and `verify_receipt` remain 100% consistent.
    pub fn update_enforcement(&self, enforcement_json: &str) -> Result<(), SnapshotError> {
        let parsed: serde_json::Value = serde_json::from_str(enforcement_json)?;
        let parsed_tier: Option<EnforcementTier> = parsed
            .get("tier")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());

        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "cannot update enforcement on finalized session '{}'",
                self.session_id
            )));
        }

        let expected_last_seq = inner.next_session_seq - 1;
        let expected_last_hash = inner.last_event_hash.clone();
        let expected_ram_mac = inner.ram_mac.clone();
        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let next_seq = inner.next_session_seq;

        let ts = now_utc_rfc3339();
        let prev_hash = expected_last_hash.clone();
        let event_hash = compute_event_hash(
            next_seq,
            &self.session_id,
            &ts,
            event_kind::SESSION_ENFORCEMENT,
            enforcement_json,
            &prev_hash,
        );

        let (new_meta_hash, new_ram_mac) = {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;

            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_full_keyed_replay_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_meta_hash,
                expected_last_seq,
                &expected_last_hash,
                &expected_ram_mac,
            )?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;

            let mut sess = query_get_session(&tx, &self.session_id)?.ok_or_else(|| {
                SnapshotError::TamperDetected {
                    session_id: self.session_id.clone(),
                    seq: expected_last_seq,
                    reason: "session row missing during update_enforcement".into(),
                }
            })?;

            let new_os_backend = parsed_tier
                .map(|t| t.to_string())
                .unwrap_or_else(|| sess.os_backend.clone());

            let updated = tx.execute(
                "UPDATE sessions
                 SET enforcement_json = ?1, os_backend = ?2
                 WHERE id = ?3",
                params![enforcement_json, &new_os_backend, &self.session_id],
            )?;
            if updated != 1 {
                return Err(SnapshotError::TamperDetected {
                    session_id: self.session_id.clone(),
                    seq: expected_last_seq,
                    reason: "session row update affected unexpected row count".into(),
                });
            }

            tx.execute(
                "INSERT INTO events (
                    session_id, session_seq, ts, kind, payload_json, prev_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &self.session_id,
                    next_seq,
                    &ts,
                    event_kind::SESSION_ENFORCEMENT,
                    enforcement_json,
                    &prev_hash,
                    &event_hash,
                ],
            )?;

            sess.enforcement_json = enforcement_json.to_string();
            sess.os_backend = new_os_backend;
            let computed_meta_hash = compute_session_meta_hash_from_record(&sess);

            // Re-fold the keyed RAM MAC starting from `computed_meta_hash` over all verified
            // events `1..=next_seq` so `verify_integrity`, `finalize`, and `verify_session_chain`
            // remain cryptographically consistent.
            let mut cur_mac =
                compute_ram_mac_step(&session_key, GENESIS_HASH, 0, &computed_meta_hash);
            {
                let mut stmt = tx.prepare(
                    "SELECT session_seq, event_hash
                     FROM events
                     WHERE session_id = ?1
                     ORDER BY session_seq ASC",
                )?;
                let mut rows = stmt.query(params![&self.session_id])?;
                while let Some(row) = rows.next()? {
                    let seq: i64 = row.get(0)?;
                    let hash: String = row.get(1)?;
                    cur_mac = compute_ram_mac_step(&session_key, &cur_mac, seq, &hash);
                }
            }

            tx.commit()?;
            (computed_meta_hash, cur_mac)
        };
        harden_recorder_permissions(&self.db_path)?;

        // Advance supervisor RAM state ONLY after SQLite commit succeeds.
        inner.session_meta_hash = new_meta_hash;
        inner.next_session_seq = next_seq + 1;
        inner.last_event_hash = event_hash;
        inner.ram_mac = new_ram_mac;

        Ok(())
    }

    /// Appends an event inside a `BEGIN IMMEDIATE` transaction, verifying live DB integrity
    /// against supervisor RAM state before inserting (`HIGH-04`, `EXP-036`).
    pub fn record_event<T: Serialize>(
        &self,
        kind: &str,
        payload: &T,
    ) -> Result<EventRecord, SnapshotError> {
        let payload_json = serde_json::to_string(payload)?;
        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "cannot record event '{}' on finalized session '{}'",
                kind, self.session_id
            )));
        }

        let expected_last_seq = inner.next_session_seq - 1;
        let expected_last_hash = inner.last_event_hash.clone();
        let expected_ram_mac = inner.ram_mac.clone();
        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let next_seq = inner.next_session_seq;

        let ts = now_utc_rfc3339();
        let prev_hash = expected_last_hash.clone();
        let event_hash = compute_event_hash(
            next_seq,
            &self.session_id,
            &ts,
            kind,
            &payload_json,
            &prev_hash,
        );
        let new_ram_mac =
            compute_ram_mac_step(&session_key, &expected_ram_mac, next_seq, &event_hash);

        let global_seq = {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;

            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_tail_and_count(
                &tx,
                &self.session_id,
                expected_last_seq,
                &expected_last_hash,
            )?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;

            if expected_last_seq > 0
                && (expected_last_seq <= FULL_REPLAY_EVERY_APPEND_LIMIT
                    || expected_last_seq % FULL_REPLAY_STRIDE == 0)
            {
                verify_full_keyed_replay_in_tx(
                    &tx,
                    &self.session_id,
                    &session_key,
                    &expected_meta_hash,
                    expected_last_seq,
                    &expected_last_hash,
                    &expected_ram_mac,
                )?;
            }

            tx.execute(
                "INSERT INTO events (
                    session_id, session_seq, ts, kind, payload_json, prev_hash, event_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &self.session_id,
                    next_seq,
                    &ts,
                    kind,
                    &payload_json,
                    &prev_hash,
                    &event_hash,
                ],
            )?;
            let row_id = tx.last_insert_rowid();
            tx.commit()?;
            row_id
        };
        harden_recorder_permissions(&self.db_path)?;

        // Only advance supervisor RAM state AFTER SQLite commit succeeds.
        inner.next_session_seq += 1;
        inner.last_event_hash = event_hash.clone();
        inner.ram_mac = new_ram_mac;

        Ok(EventRecord {
            seq: global_seq,
            session_id: self.session_id.clone(),
            session_seq: next_seq,
            ts,
            kind: kind.to_string(),
            payload_json,
            prev_hash,
            event_hash,
        })
    }

    /// Records an Egress Proxy `ALLOW`/`DENY` decision as `net_allow` or `net_deny`.
    pub fn record_proxy_event(&self, event: &ProxyEvent) -> Result<EventRecord, SnapshotError> {
        let kind = match event.decision {
            ProxyDecision::Allow => event_kind::NET_ALLOW,
            ProxyDecision::Deny => event_kind::NET_DENY,
        };
        self.record_event(kind, event)
    }

    /// Records an observed child MCP server process as `mcp_detected`.
    pub fn record_mcp_process(
        &self,
        proc_info: &ObservedMcpProcess,
    ) -> Result<EventRecord, SnapshotError> {
        self.record_event(event_kind::MCP_DETECTED, proc_info)
    }

    /// Records a snapshot checkpoint row in the `checkpoints` table (rejected after `finalize`).
    pub fn record_checkpoint(
        &self,
        step_num: i64,
        label: &str,
        manifest_hash: &str,
        files_changed: i64,
    ) -> Result<CheckpointRecord, SnapshotError> {
        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "cannot record checkpoint on finalized session '{}'",
                self.session_id
            )));
        }

        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let created_at = now_utc_rfc3339();

        let record = {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;

            tx.execute(
                "INSERT INTO checkpoints (
                    session_id, step_num, label, manifest_hash, files_changed, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &self.session_id,
                    step_num,
                    label,
                    manifest_hash,
                    files_changed,
                    &created_at,
                ],
            )?;
            let id = tx.last_insert_rowid();
            tx.commit()?;

            CheckpointRecord {
                id,
                session_id: self.session_id.clone(),
                step_num,
                label: label.to_string(),
                manifest_hash: manifest_hash.to_string(),
                files_changed,
                created_at,
            }
        };
        harden_recorder_permissions(&self.db_path)?;

        let mac = compute_checkpoint_mac(&session_key, &record);
        inner.checkpoints_macs.insert(record.step_num, mac);
        Ok(record)
    }

    /// Inserts or updates a quarantine item row in `quarantine_items` (rejected after `finalize`).
    pub fn upsert_quarantine_item(&self, item: &NewQuarantineItem) -> Result<(), SnapshotError> {
        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "cannot upsert quarantine item '{}' on finalized session '{}'",
                item.id, self.session_id
            )));
        }
        if item.session_id != self.session_id {
            return Err(SnapshotError::InvalidState(format!(
                "quarantine item '{}' session_id '{}' does not match active session '{}'",
                item.id, item.session_id, self.session_id
            )));
        }

        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;

        {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;
            exec_upsert_quarantine_item(&tx, item)?;
            tx.commit()?;
        }
        harden_recorder_permissions(&self.db_path)?;

        let rec = QuarantineRecord {
            id: item.id.clone(),
            session_id: item.session_id.clone(),
            rel_path: item.rel_path.clone(),
            vector_kind: item.vector_kind.clone(),
            severity: item.severity.clone(),
            reason: item.reason.clone(),
            blob_hash: item.blob_hash.clone(),
            status: item.status.clone(),
            decided_at: item.decided_at.clone(),
        };
        let mac = compute_quarantine_mac(&session_key, &rec);
        inner.quarantine_macs.insert(rec.id, mac);
        Ok(())
    }

    /// Updates the decision status of a quarantine item (rejected after `finalize`).
    pub fn update_quarantine_status(
        &self,
        item_id: &str,
        status: &str,
        decided_at: Option<&str>,
    ) -> Result<bool, SnapshotError> {
        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "cannot update quarantine item '{}' on finalized session '{}'",
                item_id, self.session_id
            )));
        }

        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let decided = decided_at.map(String::from).unwrap_or_else(now_utc_rfc3339);

        let updated_rec = {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;

            let rows = tx.execute(
                "UPDATE quarantine_items SET status = ?1, decided_at = ?2 WHERE id = ?3 AND session_id = ?4",
                params![status, &decided, item_id, &self.session_id],
            )?;
            let fetched = if rows > 0 {
                tx.query_row(
                    "SELECT id, session_id, rel_path, vector_kind, severity, reason, blob_hash, status, decided_at
                     FROM quarantine_items
                     WHERE id = ?1 AND session_id = ?2",
                    params![item_id, &self.session_id],
                    map_quarantine_row,
                )
                .optional()?
            } else {
                None
            };
            tx.commit()?;
            fetched
        };
        harden_recorder_permissions(&self.db_path)?;

        if let Some(rec) = updated_rec {
            let mac = compute_quarantine_mac(&session_key, &rec);
            inner.quarantine_macs.insert(rec.id, mac);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Explicitly verifies the entire session state (`sessions` metadata, `events` chain + keyed
    /// RAM MAC, `checkpoints`, and `quarantine_items`) inside a consistent `Deferred` transaction
    /// (`EXP-036`, `EXP-053`).
    pub fn verify_integrity(&self) -> Result<(), SnapshotError> {
        let mut inner = self.lock_inner()?;
        let expected_last_seq = inner.next_session_seq - 1;
        let expected_last_hash = inner.last_event_hash.clone();
        let expected_ram_mac = inner.ram_mac.clone();
        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let finalized = inner.finalized;

        let tx = inner
            .conn
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        verify_session_row_state(
            &tx,
            &self.session_id,
            &expected_meta_hash,
            finalized,
            &expected_last_hash,
        )?;
        verify_full_keyed_replay_in_tx(
            &tx,
            &self.session_id,
            &session_key,
            &expected_meta_hash,
            expected_last_seq,
            &expected_last_hash,
            &expected_ram_mac,
        )?;
        verify_checkpoints_and_quarantine_in_tx(
            &tx,
            &self.session_id,
            &session_key,
            &expected_checkpoints,
            &expected_quarantine,
        )?;
        Ok(())
    }

    /// Finalizes the session after verifying the entire event chain + in-RAM keyed MAC +
    /// `sessions`/`checkpoints`/`quarantine_items` integrity, persisting `ended_at`, `exit_code`,
    /// and `chain_head_hash` in `sessions`.
    pub fn finalize(&self, exit_code: i32) -> Result<SessionTranscript, SnapshotError> {
        let mut inner = self.lock_inner()?;
        if inner.finalized {
            return Err(SnapshotError::InvalidState(format!(
                "session '{}' is already finalized",
                self.session_id
            )));
        }

        let expected_last_seq = inner.next_session_seq - 1;
        let expected_last_hash = inner.last_event_hash.clone();
        let expected_ram_mac = inner.ram_mac.clone();
        let expected_meta_hash = inner.session_meta_hash.clone();
        let expected_checkpoints = inner.checkpoints_macs.clone();
        let expected_quarantine = inner.quarantine_macs.clone();
        let session_key = inner.session_key;
        let ended_at = now_utc_rfc3339();

        {
            let tx = inner
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            verify_session_row_active(&tx, &self.session_id, &expected_meta_hash)?;
            verify_full_keyed_replay_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_meta_hash,
                expected_last_seq,
                &expected_last_hash,
                &expected_ram_mac,
            )?;
            verify_checkpoints_and_quarantine_in_tx(
                &tx,
                &self.session_id,
                &session_key,
                &expected_checkpoints,
                &expected_quarantine,
            )?;

            let updated = tx.execute(
                "UPDATE sessions
                 SET ended_at = ?1, exit_code = ?2, chain_head_hash = ?3
                 WHERE id = ?4",
                params![&ended_at, exit_code, &expected_last_hash, &self.session_id],
            )?;
            if updated != 1 {
                return Err(SnapshotError::TamperDetected {
                    session_id: self.session_id.clone(),
                    seq: expected_last_seq,
                    reason: "session row missing during finalize".into(),
                });
            }
            tx.commit()?;
        }
        harden_recorder_permissions(&self.db_path)?;

        inner.finalized = true;

        Ok(SessionTranscript {
            session_id: self.session_id.clone(),
            event_count: expected_last_seq,
            chain_head_hash: expected_last_hash,
            ram_mac: expected_ram_mac,
            ended_at,
            exit_code,
        })
    }

    /// Queries events belonging to this session, optionally filtered by `kind`.
    pub fn query_events(
        &self,
        kind_filter: Option<&str>,
    ) -> Result<Vec<EventRecord>, SnapshotError> {
        let inner = self.lock_inner()?;
        query_session_events(&inner.conn, &self.session_id, kind_filter)
    }

    /// Lists all sessions recorded in the same `recorder.db`.
    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, SnapshotError> {
        let inner = self.lock_inner()?;
        query_list_sessions(&inner.conn)
    }

    /// Fetches a session by ID from `recorder.db`.
    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, SnapshotError> {
        let inner = self.lock_inner()?;
        query_get_session(&inner.conn, session_id)
    }

    /// Offline unkeyed verification of `session_id` in `recorder.db`.
    pub fn verify_unkeyed_chain(
        &self,
        session_id: &str,
    ) -> Result<ChainVerification, SnapshotError> {
        let mut inner = self.lock_inner()?;
        verify_unkeyed_chain_on_conn(&mut inner.conn, session_id)
    }

    fn lock_inner(&self) -> Result<std::sync::MutexGuard<'_, SessionInner>, SnapshotError> {
        self.inner
            .lock()
            .map_err(|_| SnapshotError::InvalidState("session recorder mutex poisoned".into()))
    }
}

fn lock_conn(
    conn: &Mutex<Connection>,
) -> Result<std::sync::MutexGuard<'_, Connection>, SnapshotError> {
    conn.lock()
        .map_err(|_| SnapshotError::InvalidState("flight recorder mutex poisoned".into()))
}

fn verify_session_row_active(
    tx: &Transaction<'_>,
    session_id: &str,
    expected_meta_hash: &str,
) -> Result<(), SnapshotError> {
    verify_session_row_state(tx, session_id, expected_meta_hash, false, GENESIS_HASH)
}

fn verify_session_row_state(
    tx: &Transaction<'_>,
    session_id: &str,
    expected_meta_hash: &str,
    finalized: bool,
    expected_last_hash: &str,
) -> Result<(), SnapshotError> {
    let rec = query_get_session(tx, session_id)?.ok_or_else(|| SnapshotError::TamperDetected {
        session_id: session_id.to_string(),
        seq: 0,
        reason: "session row deleted externally from recorder.db".into(),
    })?;

    let actual_meta_hash = compute_session_meta_hash_from_record(&rec);
    if actual_meta_hash != expected_meta_hash {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: 0,
            reason: "sessions metadata row was modified externally".into(),
        });
    }

    if !finalized {
        if rec.ended_at.is_some() || rec.exit_code.is_some() || rec.chain_head_hash.is_some() {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: 0,
                reason: "session row was externally marked ended/modified while still active"
                    .into(),
            });
        }
    } else if rec.ended_at.is_none() || rec.chain_head_hash.as_deref() != Some(expected_last_hash) {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: 0,
            reason: "finalized session row end state or chain_head_hash tampered externally".into(),
        });
    }

    Ok(())
}

fn verify_checkpoints_and_quarantine_in_tx(
    tx: &Transaction<'_>,
    session_id: &str,
    session_key: &[u8; 32],
    expected_checkpoints: &BTreeMap<i64, String>,
    expected_quarantine: &BTreeMap<String, String>,
) -> Result<(), SnapshotError> {
    let db_checkpoints = query_list_checkpoints(tx, session_id)?;
    let mut actual_checkpoints = BTreeMap::new();
    for cp in &db_checkpoints {
        let mac = compute_checkpoint_mac(session_key, cp);
        actual_checkpoints.insert(cp.step_num, mac);
    }
    if &actual_checkpoints != expected_checkpoints {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: 0,
            reason: "checkpoints table modified or deleted externally".into(),
        });
    }

    let db_quarantine = query_list_quarantine_items(tx, session_id, None)?;
    let mut actual_quarantine = BTreeMap::new();
    for q in &db_quarantine {
        let mac = compute_quarantine_mac(session_key, q);
        actual_quarantine.insert(q.id.clone(), mac);
    }
    if &actual_quarantine != expected_quarantine {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: 0,
            reason: "quarantine_items table modified or deleted externally".into(),
        });
    }

    Ok(())
}

fn verify_tail_and_count(
    tx: &Transaction<'_>,
    session_id: &str,
    expected_last_seq: i64,
    expected_last_hash: &str,
) -> Result<(), SnapshotError> {
    let count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM events WHERE session_id = ?1",
        params![session_id],
        |r| r.get(0),
    )?;
    if count != expected_last_seq {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: expected_last_seq,
            reason: format!(
                "event count mismatch: expected {expected_last_seq} rows in DB, found {count}"
            ),
        });
    }

    if expected_last_seq == 0 {
        return Ok(());
    }

    let latest: Option<(i64, String)> = tx
        .query_row(
            "SELECT session_seq, event_hash FROM events
             WHERE session_id = ?1
             ORDER BY session_seq DESC
             LIMIT 1",
            params![session_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    match latest {
        None => Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: expected_last_seq,
            reason: "latest event row missing from DB".into(),
        }),
        Some((db_seq, db_hash)) => {
            if db_seq != expected_last_seq {
                return Err(SnapshotError::TamperDetected {
                    session_id: session_id.to_string(),
                    seq: db_seq,
                    reason: format!(
                        "latest session_seq mismatch: expected {expected_last_seq}, found {db_seq}"
                    ),
                });
            }
            if db_hash != expected_last_hash {
                return Err(SnapshotError::TamperDetected {
                    session_id: session_id.to_string(),
                    seq: db_seq,
                    reason: format!(
                        "latest event_hash mismatch: expected {expected_last_hash}, found {db_hash}"
                    ),
                });
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_full_keyed_replay_in_tx(
    tx: &Transaction<'_>,
    session_id: &str,
    session_key: &[u8; 32],
    expected_meta_hash: &str,
    expected_count: i64,
    expected_head_hash: &str,
    expected_ram_mac: &str,
) -> Result<(), SnapshotError> {
    let mut stmt = tx.prepare(
        "SELECT session_seq, ts, kind, payload_json, prev_hash, event_hash
         FROM events
         WHERE session_id = ?1
         ORDER BY session_seq ASC",
    )?;
    let mut rows = stmt.query(params![session_id])?;

    let mut cur_seq: i64 = 0;
    let mut cur_prev_hash = GENESIS_HASH.to_string();
    let mut cur_ram_mac = compute_ram_mac_step(session_key, GENESIS_HASH, 0, expected_meta_hash);

    while let Some(row) = rows.next()? {
        cur_seq += 1;
        let db_seq: i64 = row.get(0)?;
        let ts: String = row.get(1)?;
        let kind: String = row.get(2)?;
        let payload_json: String = row.get(3)?;
        let db_prev_hash: String = row.get(4)?;
        let db_event_hash: String = row.get(5)?;

        if db_seq != cur_seq {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!("non-contiguous session_seq: expected {cur_seq}, found {db_seq}"),
            });
        }
        if db_prev_hash != cur_prev_hash {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!(
                    "broken prev_hash link at seq {db_seq}: expected {cur_prev_hash}, found {db_prev_hash}"
                ),
            });
        }
        let recomputed =
            compute_event_hash(db_seq, session_id, &ts, &kind, &payload_json, &db_prev_hash);
        if recomputed != db_event_hash {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!(
                    "event_hash mismatch at seq {db_seq}: row content modified externally"
                ),
            });
        }

        cur_ram_mac = compute_ram_mac_step(session_key, &cur_ram_mac, db_seq, &db_event_hash);
        cur_prev_hash = db_event_hash;
    }

    if cur_seq != expected_count {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: cur_seq,
            reason: format!(
                "event row count mismatch during replay: expected {expected_count}, found {cur_seq}"
            ),
        });
    }
    if cur_prev_hash != expected_head_hash {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: cur_seq,
            reason: "replayed chain_head_hash does not match supervisor RAM head".into(),
        });
    }
    if cur_ram_mac != expected_ram_mac {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: cur_seq,
            reason: "keyed BLAKE3 RAM MAC mismatch (in-session tampering / chain rewrite detected)"
                .into(),
        });
    }

    Ok(())
}

fn verify_unkeyed_chain_on_conn(
    conn: &mut Connection,
    session_id: &str,
) -> Result<ChainVerification, SnapshotError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let (verification, _) = verify_unkeyed_chain_in_tx(&tx, session_id)?;
    Ok(verification)
}

fn verify_unkeyed_chain_in_tx(
    tx: &Transaction<'_>,
    session_id: &str,
) -> Result<(ChainVerification, SessionRecord), SnapshotError> {
    let session = query_get_session(tx, session_id)?.ok_or_else(|| {
        SnapshotError::InvalidState(format!("session '{session_id}' not found in recorder.db"))
    })?;

    let mut stmt = tx.prepare(
        "SELECT session_seq, ts, kind, payload_json, prev_hash, event_hash
         FROM events
         WHERE session_id = ?1
         ORDER BY session_seq ASC",
    )?;
    let mut rows = stmt.query(params![session_id])?;

    let mut cur_seq: i64 = 0;
    let mut cur_prev_hash = GENESIS_HASH.to_string();

    while let Some(row) = rows.next()? {
        cur_seq += 1;
        let db_seq: i64 = row.get(0)?;
        let ts: String = row.get(1)?;
        let kind: String = row.get(2)?;
        let payload_json: String = row.get(3)?;
        let db_prev_hash: String = row.get(4)?;
        let db_event_hash: String = row.get(5)?;

        if db_seq != cur_seq {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!("non-contiguous session_seq: expected {cur_seq}, found {db_seq}"),
            });
        }
        if db_prev_hash != cur_prev_hash {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!(
                    "broken prev_hash link at seq {db_seq}: expected {cur_prev_hash}, found {db_prev_hash}"
                ),
            });
        }
        let recomputed =
            compute_event_hash(db_seq, session_id, &ts, &kind, &payload_json, &db_prev_hash);
        if recomputed != db_event_hash {
            return Err(SnapshotError::TamperDetected {
                session_id: session_id.to_string(),
                seq: db_seq,
                reason: format!("event_hash mismatch at seq {db_seq}"),
            });
        }
        cur_prev_hash = db_event_hash;
    }

    let matches_recorded_head = match session.chain_head_hash.as_deref() {
        Some(recorded) => {
            if recorded != cur_prev_hash {
                return Err(SnapshotError::TamperDetected {
                    session_id: session_id.to_string(),
                    seq: cur_seq,
                    reason: format!(
                        "recorded sessions.chain_head_hash '{recorded}' != replayed head '{cur_prev_hash}'"
                    ),
                });
            }
            true
        }
        None => {
            if session.ended_at.is_some() {
                return Err(SnapshotError::TamperDetected {
                    session_id: session_id.to_string(),
                    seq: cur_seq,
                    reason: "finalized session is missing recorded sessions.chain_head_hash".into(),
                });
            }
            false
        }
    };

    Ok((
        ChainVerification {
            session_id: session_id.to_string(),
            event_count: cur_seq,
            chain_head_hash: cur_prev_hash,
            matches_recorded_head,
        },
        session,
    ))
}

fn verify_keyed_chain_on_conn(
    conn: &mut Connection,
    session_id: &str,
    session_key: &[u8; 32],
    expected_ram_mac: &str,
) -> Result<ChainVerification, SnapshotError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let (base, session) = verify_unkeyed_chain_in_tx(&tx, session_id)?;
    let meta_hash = compute_session_meta_hash_from_record(&session);

    let mut stmt = tx.prepare(
        "SELECT session_seq, event_hash FROM events WHERE session_id = ?1 ORDER BY session_seq ASC",
    )?;
    let mut rows = stmt.query(params![session_id])?;
    let mut cur_mac = compute_ram_mac_step(session_key, GENESIS_HASH, 0, &meta_hash);
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let hash: String = row.get(1)?;
        cur_mac = compute_ram_mac_step(session_key, &cur_mac, seq, &hash);
    }
    if cur_mac != expected_ram_mac {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: base.event_count,
            reason: "keyed BLAKE3 MAC verification failed".into(),
        });
    }
    Ok(base)
}

fn query_list_sessions(conn: &Connection) -> Result<Vec<SessionRecord>, SnapshotError> {
    let mut stmt = conn.prepare(
        "SELECT id, workspace_path, command_json, preset, policy_hash,
                os_backend, enforcement_json, isolation_mode,
                started_at, ended_at, exit_code, chain_head_hash
         FROM sessions
         ORDER BY started_at DESC, id DESC",
    )?;
    let mapped = stmt.query_map([], map_session_row)?;
    let mut out = Vec::new();
    for row in mapped {
        out.push(row?);
    }
    Ok(out)
}

fn query_get_session(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionRecord>, SnapshotError> {
    conn.query_row(
        "SELECT id, workspace_path, command_json, preset, policy_hash,
                os_backend, enforcement_json, isolation_mode,
                started_at, ended_at, exit_code, chain_head_hash
         FROM sessions
         WHERE id = ?1",
        params![session_id],
        map_session_row,
    )
    .optional()
    .map_err(SnapshotError::from)
}

fn map_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        id: row.get(0)?,
        workspace_path: row.get(1)?,
        command_json: row.get(2)?,
        preset: row.get(3)?,
        policy_hash: row.get(4)?,
        os_backend: row.get(5)?,
        enforcement_json: row.get(6)?,
        isolation_mode: row.get(7)?,
        started_at: row.get(8)?,
        ended_at: row.get(9)?,
        exit_code: row.get(10)?,
        chain_head_hash: row.get(11)?,
    })
}

fn query_session_events(
    conn: &Connection,
    session_id: &str,
    kind_filter: Option<&str>,
) -> Result<Vec<EventRecord>, SnapshotError> {
    let mut out = Vec::new();
    if let Some(kind) = kind_filter {
        let mut stmt = conn.prepare(
            "SELECT seq, session_id, session_seq, ts, kind, payload_json, prev_hash, event_hash
             FROM events
             WHERE session_id = ?1 AND kind = ?2
             ORDER BY session_seq ASC",
        )?;
        let mapped = stmt.query_map(params![session_id, kind], map_event_row)?;
        for row in mapped {
            out.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, session_id, session_seq, ts, kind, payload_json, prev_hash, event_hash
             FROM events
             WHERE session_id = ?1
             ORDER BY session_seq ASC",
        )?;
        let mapped = stmt.query_map(params![session_id], map_event_row)?;
        for row in mapped {
            out.push(row?);
        }
    }
    Ok(out)
}

fn map_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    Ok(EventRecord {
        seq: row.get(0)?,
        session_id: row.get(1)?,
        session_seq: row.get(2)?,
        ts: row.get(3)?,
        kind: row.get(4)?,
        payload_json: row.get(5)?,
        prev_hash: row.get(6)?,
        event_hash: row.get(7)?,
    })
}

fn exec_insert_checkpoint(
    conn: &mut Connection,
    session_id: &str,
    step_num: i64,
    label: &str,
    manifest_hash: &str,
    files_changed: i64,
) -> Result<CheckpointRecord, SnapshotError> {
    let created_at = now_utc_rfc3339();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO checkpoints (
            session_id, step_num, label, manifest_hash, files_changed, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            session_id,
            step_num,
            label,
            manifest_hash,
            files_changed,
            &created_at,
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;

    Ok(CheckpointRecord {
        id,
        session_id: session_id.to_string(),
        step_num,
        label: label.to_string(),
        manifest_hash: manifest_hash.to_string(),
        files_changed,
        created_at,
    })
}

fn query_list_checkpoints(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<CheckpointRecord>, SnapshotError> {
    let mut stmt = conn.prepare(
        "SELECT id, session_id, step_num, label, manifest_hash, files_changed, created_at
         FROM checkpoints
         WHERE session_id = ?1
         ORDER BY step_num ASC",
    )?;
    let mapped = stmt.query_map(params![session_id], map_checkpoint_row)?;
    let mut out = Vec::new();
    for row in mapped {
        out.push(row?);
    }
    Ok(out)
}

fn query_get_checkpoint(
    conn: &Connection,
    session_id: &str,
    step_num: i64,
) -> Result<Option<CheckpointRecord>, SnapshotError> {
    conn.query_row(
        "SELECT id, session_id, step_num, label, manifest_hash, files_changed, created_at
         FROM checkpoints
         WHERE session_id = ?1 AND step_num = ?2",
        params![session_id, step_num],
        map_checkpoint_row,
    )
    .optional()
    .map_err(SnapshotError::from)
}

fn map_checkpoint_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CheckpointRecord> {
    Ok(CheckpointRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        step_num: row.get(2)?,
        label: row.get(3)?,
        manifest_hash: row.get(4)?,
        files_changed: row.get(5)?,
        created_at: row.get(6)?,
    })
}

fn exec_upsert_quarantine_item(
    conn: &Connection,
    item: &NewQuarantineItem,
) -> Result<(), SnapshotError> {
    conn.execute(
        "INSERT INTO quarantine_items (
            id, session_id, rel_path, vector_kind, severity, reason, blob_hash, status, decided_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(id) DO UPDATE SET
            rel_path = excluded.rel_path,
            vector_kind = excluded.vector_kind,
            severity = excluded.severity,
            reason = excluded.reason,
            blob_hash = excluded.blob_hash,
            status = excluded.status,
            decided_at = excluded.decided_at",
        params![
            &item.id,
            &item.session_id,
            &item.rel_path,
            &item.vector_kind,
            &item.severity,
            &item.reason,
            &item.blob_hash,
            &item.status,
            &item.decided_at,
        ],
    )?;
    Ok(())
}

fn exec_update_quarantine_status(
    conn: &Connection,
    item_id: &str,
    status: &str,
    decided_at: Option<&str>,
) -> Result<bool, SnapshotError> {
    let decided = decided_at.map(String::from).unwrap_or_else(now_utc_rfc3339);
    let rows = conn.execute(
        "UPDATE quarantine_items SET status = ?1, decided_at = ?2 WHERE id = ?3",
        params![status, &decided, item_id],
    )?;
    Ok(rows > 0)
}

fn query_list_quarantine_items(
    conn: &Connection,
    session_id: &str,
    status_filter: Option<&str>,
) -> Result<Vec<QuarantineRecord>, SnapshotError> {
    let mut out = Vec::new();
    if let Some(status) = status_filter {
        let mut stmt = conn.prepare(
            "SELECT id, session_id, rel_path, vector_kind, severity, reason, blob_hash, status, decided_at
             FROM quarantine_items
             WHERE session_id = ?1 AND status = ?2
             ORDER BY id ASC",
        )?;
        let mapped = stmt.query_map(params![session_id, status], map_quarantine_row)?;
        for row in mapped {
            out.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, session_id, rel_path, vector_kind, severity, reason, blob_hash, status, decided_at
             FROM quarantine_items
             WHERE session_id = ?1
             ORDER BY id ASC",
        )?;
        let mapped = stmt.query_map(params![session_id], map_quarantine_row)?;
        for row in mapped {
            out.push(row?);
        }
    }
    Ok(out)
}

fn map_quarantine_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineRecord> {
    Ok(QuarantineRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        rel_path: row.get(2)?,
        vector_kind: row.get(3)?,
        severity: row.get(4)?,
        reason: row.get(5)?,
        blob_hash: row.get(6)?,
        status: row.get(7)?,
        decided_at: row.get(8)?,
    })
}
