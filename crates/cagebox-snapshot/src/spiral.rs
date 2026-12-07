#[cfg(not(unix))]
use crate::cas::open_regular_nofollow_nonblock;
use crate::error::SnapshotError;
use crate::paths::{MAX_WALK_DEPTH, is_symlink_or_reparse};
use crate::snapshot::{
    EntryKind, SnapshotExcludeMatcher, SnapshotManifest, is_protected_sqlite_rel_path,
    is_pycache_path,
};
use cagebox_policy::{Policy, SpiralAction, SpiralSection};
use chrono::{SecondsFormat, Utc};
use notify::event::{CreateKind, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use unicode_normalization::UnicodeNormalization;

/// Maximum number of distinct files tracked simultaneously by [`SpiralTracker`] (anti-DoS bound).
const MAX_TRACKED_FILES: usize = 10_000;

/// Maximum number of hash observations retained per file in [`SpiralTracker`] (anti-DoS bound).
const MAX_HISTORY_PER_FILE: usize = 256;

/// Maximum number of alerts stored in memory by [`SpiralWatcher`] (anti-DoS bound, `HIGH-M3-06`).
pub const MAX_STORED_ALERTS: usize = 512;

/// Maximum number of recent hashes included in each emitted [`SpiralAlert`] (`HIGH-M3-06`).
const MAX_ALERT_RECENT_HASHES: usize = 16;

/// Maximum number of debounced paths held simultaneously in [`SpiralWatcher`] (`HIGH-M3-06`).
const MAX_PENDING_PATHS: usize = 4096;

/// Bounded capacity of the watcher event channel (`HIGH-M3-06`).
const WATCHER_CHANNEL_CAPACITY: usize = 4096;

/// Default quiet debounce window for in-place write filesystem events in [`SpiralWatcher`].
const DEFAULT_DEBOUNCE_MS: u64 = 150;

/// Maximum debounce delay from first-seen event before a path MUST be flushed (`HIGH-M3-05`).
const MAX_DEBOUNCE_DELAY_MS: u64 = 250;

/// Upper bound on per-`(rel_path, kind_tag)` alert cooldown seconds (`HIGH-M3-06`).
const MAX_ALERT_COOLDOWN_SECS: u64 = 10;

/// Classification of a detected agent revert-spiral pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpiralKind {
    /// File content oscillated back to a previously observed BLAKE3 hash (e.g. `A -> B -> A`).
    Oscillation {
        repeated_hash: String,
        occurrences: usize,
    },
    /// File underwent excessive distinct content edits within `window_secs`.
    ExcessiveChurn {
        edits_in_window: usize,
        window_secs: u64,
    },
}

/// Structured alert emitted when [`SpiralTracker`] or [`SpiralWatcher`] detects a revert spiral.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpiralAlert {
    pub rel_path: String,
    pub kind: SpiralKind,
    pub action: SpiralAction,
    pub detected_at: String,
    pub suggested_rewind_step: i64,
    pub recent_hashes: Vec<String>,
}

/// Callback invoked whenever [`SpiralWatcher`] emits a [`SpiralAlert`].
pub type SpiralAlertCallback = Arc<dyn Fn(SpiralAlert) + Send + Sync>;

/// Deterministic, bounded state machine for detecting file revert-spirals (oscillation & churn).
#[derive(Debug, Clone)]
pub struct SpiralTracker {
    config: SpiralSection,
    suggested_rewind_step: i64,
    case_insensitive: bool,
    history: BTreeMap<String, VecDeque<(u64, String)>>,
    last_alert_at: BTreeMap<(String, &'static str), u64>,
}

impl SpiralTracker {
    /// Creates a new [`SpiralTracker`] from `policy.spiral` and a suggested safe rewind step.
    ///
    /// Tracker keys are always Unicode NFC-normalized, and additionally case-folded on
    /// case-insensitive platforms (macOS / Windows) to prevent case-alternating evasion (`HIGH-M3-05`).
    pub fn new(config: SpiralSection, suggested_rewind_step: i64) -> Self {
        Self {
            config,
            suggested_rewind_step,
            case_insensitive: cfg!(any(target_os = "macos", windows)),
            history: BTreeMap::new(),
            last_alert_at: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &SpiralSection {
        &self.config
    }

    pub fn suggested_rewind_step(&self) -> i64 {
        self.suggested_rewind_step
    }

    pub fn set_suggested_rewind_step(&mut self, step: i64) {
        self.suggested_rewind_step = step;
    }

    /// Overrides whether tracker keys are case-folded (defaults to `true` on macOS/Windows).
    pub fn set_case_insensitive(&mut self, case_insensitive: bool) {
        self.case_insensitive = case_insensitive;
    }

    fn normalize_key(&self, rel_path: &str) -> (String, String) {
        let display = normalize_rel_path(rel_path);
        let key = if self.case_insensitive {
            display.to_lowercase()
        } else {
            display.clone()
        };
        (display, key)
    }

    /// Seeds a baseline hash for `rel_path` without emitting an alert (e.g., from step 0 manifest).
    pub fn seed_hash(&mut self, rel_path: &str, blake3_hash: &str, now_secs: u64) {
        if !self.config.enabled {
            return;
        }
        let (_display, key) = self.normalize_key(rel_path);
        if key.is_empty() || blake3_hash.is_empty() {
            return;
        }
        self.ensure_capacity(&key, now_secs);
        let entry = self.history.entry(key).or_default();
        if entry.is_empty() {
            entry.push_back((now_secs, blake3_hash.to_string()));
        }
    }

    /// Observes a file's BLAKE3 content hash at `now_secs` (Unix seconds) and returns a
    /// [`SpiralAlert`] if oscillation (`A -> B -> A`) or excessive churn is detected.
    pub fn observe_hash(
        &mut self,
        rel_path: &str,
        blake3_hash: &str,
        now_secs: u64,
    ) -> Option<SpiralAlert> {
        if !self.config.enabled {
            return None;
        }
        let (display, key) = self.normalize_key(rel_path);
        if key.is_empty() || blake3_hash.is_empty() {
            return None;
        }

        self.ensure_capacity(&key, now_secs);

        let window_secs = self.config.window_secs;
        let entry = self.history.entry(key.clone()).or_default();

        // Prune observations older than `window_secs`.
        while let Some((ts, _)) = entry.front() {
            if now_secs.saturating_sub(*ts) > window_secs {
                entry.pop_front();
            } else {
                break;
            }
        }

        // Ignore consecutive identical hashes (file touched/re-saved without changing content).
        if entry
            .back()
            .is_some_and(|(_, last_h)| last_h == blake3_hash)
        {
            return None;
        }

        entry.push_back((now_secs, blake3_hash.to_string()));
        while entry.len() > MAX_HISTORY_PER_FILE {
            entry.pop_front();
        }

        let occurrences = entry.iter().filter(|(_, h)| h == blake3_hash).count();
        let edits_in_window = entry.len();

        let oscillation_threshold = self.config.oscillation_threshold.max(2);
        let max_edits = self.config.max_edits_per_file.max(1);

        let kind = if occurrences >= oscillation_threshold {
            Some(SpiralKind::Oscillation {
                repeated_hash: blake3_hash.to_string(),
                occurrences,
            })
        } else if edits_in_window >= max_edits {
            Some(SpiralKind::ExcessiveChurn {
                edits_in_window,
                window_secs,
            })
        } else {
            None
        }?;

        let kind_tag: &'static str = match kind {
            SpiralKind::Oscillation { .. } => "oscillation",
            SpiralKind::ExcessiveChurn { .. } => "excessive_churn",
        };

        // Per-`(rel_path_key, kind_tag)` alert cooldown so alternating `A -> B -> A -> B` at the
        // `MAX_HISTORY_PER_FILE` cap cannot spam infinite alerts (`HIGH-M3-06`).
        let cooldown_secs = self.config.window_secs.clamp(1, MAX_ALERT_COOLDOWN_SECS);
        let cooldown_key = (key, kind_tag);
        if let Some(&last_ts) = self.last_alert_at.get(&cooldown_key)
            && now_secs.saturating_sub(last_ts) < cooldown_secs
        {
            return None;
        }
        self.last_alert_at.insert(cooldown_key, now_secs);

        // Truncate alert `recent_hashes` to at most the last 16 entries (`HIGH-M3-06`).
        let skip = entry.len().saturating_sub(MAX_ALERT_RECENT_HASHES);
        let recent_hashes: Vec<String> = entry.iter().skip(skip).map(|(_, h)| h.clone()).collect();

        Some(SpiralAlert {
            rel_path: display,
            kind,
            action: self.config.on_spiral,
            detected_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            suggested_rewind_step: self.suggested_rewind_step,
            recent_hashes,
        })
    }

    /// Feeds changes between two consecutive [`SnapshotManifest`] checkpoints into the tracker.
    pub fn observe_checkpoint_diff(
        &mut self,
        prev: &SnapshotManifest,
        next: &SnapshotManifest,
        now_secs: u64,
    ) -> Vec<SpiralAlert> {
        if !self.config.enabled {
            return Vec::new();
        }
        let mut alerts = Vec::new();
        for (rel_path, next_entry) in &next.entries {
            if next_entry.kind != EntryKind::File {
                continue;
            }
            let Some(next_hash) = next_entry.blake3.as_deref() else {
                continue;
            };
            match prev.entries.get(rel_path) {
                Some(prev_entry)
                    if prev_entry.kind == EntryKind::File
                        && prev_entry.blake3.as_deref() == Some(next_hash) =>
                {
                    // Unchanged between checkpoints.
                    continue;
                }
                Some(prev_entry) if prev_entry.kind == EntryKind::File => {
                    if let Some(prev_hash) = prev_entry.blake3.as_deref() {
                        // Seed baseline from `prev` if this file was never seen before so
                        // `A -> B` (cp1) followed by `B -> A` (cp2) catches oscillation!
                        self.seed_hash(rel_path, prev_hash, now_secs.saturating_sub(1));
                    }
                }
                _ => {}
            }
            if let Some(alert) = self.observe_hash(rel_path, next_hash, now_secs) {
                alerts.push(alert);
            }
        }
        alerts
    }

    fn ensure_capacity(&mut self, incoming_rel: &str, now_secs: u64) {
        if self.history.contains_key(incoming_rel) || self.history.len() < MAX_TRACKED_FILES {
            return;
        }

        // First prune completely expired files outside `window_secs`.
        let window_secs = self.config.window_secs;
        let expired_keys: Vec<String> = self
            .history
            .iter()
            .filter_map(|(k, v)| {
                let latest = v.back().map(|(ts, _)| *ts).unwrap_or(0);
                if now_secs.saturating_sub(latest) > window_secs {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        for k in expired_keys {
            self.history.remove(&k);
            self.last_alert_at.remove(&(k.clone(), "oscillation"));
            self.last_alert_at.remove(&(k, "excessive_churn"));
        }

        // If still at cap, evict the least-recently-updated file.
        if self.history.len() >= MAX_TRACKED_FILES
            && let Some(oldest_key) = self
                .history
                .iter()
                .min_by_key(|(_, v)| v.back().map(|(ts, _)| *ts).unwrap_or(0))
                .map(|(k, _)| k.clone())
        {
            self.history.remove(&oldest_key);
            self.last_alert_at
                .remove(&(oldest_key.clone(), "oscillation"));
            self.last_alert_at.remove(&(oldest_key, "excessive_churn"));
        }
    }
}

enum WatcherMsg {
    FsEvent(notify::Result<Event>),
    Shutdown,
}

#[derive(Debug, Clone, Copy)]
struct PendingEntry {
    first_seen: Instant,
    last_seen: Instant,
    deadline: Instant,
}

/// Real-time background filesystem watcher feeding [`SpiralTracker`] across Linux, macOS, and Windows.
///
/// Captures in-place writes (`Modify(Data)`) with bounded anti-starvation debounce
/// (`150ms` quiet / `250ms` max delay), hardlink/file creations (`Create(File)`), and atomic
/// temp+rename editor saves (`Modify(Name(_))` / `MOVED_TO`, `EXP-023`, `EXP-067`, `EXP-068`).
pub struct SpiralWatcher {
    alerts: Arc<Mutex<Vec<SpiralAlert>>>,
    shutdown_flag: Arc<AtomicBool>,
    dropped_events: Arc<AtomicU64>,
    msg_tx: Option<mpsc::SyncSender<WatcherMsg>>,
    worker: Option<JoinHandle<()>>,
    _watcher: Option<RecommendedWatcher>,
}

impl SpiralWatcher {
    /// Starts watching `workspace_root` recursively according to `policy.spiral` and
    /// `policy.snapshot`.
    pub fn start(
        workspace_root: &Path,
        policy: &Policy,
        suggested_rewind_step: i64,
        callback: Option<SpiralAlertCallback>,
    ) -> Result<Self, SnapshotError> {
        Self::start_with_initial_manifest(
            workspace_root,
            policy,
            suggested_rewind_step,
            None,
            callback,
        )
    }

    /// Starts watching `workspace_root` and optionally pre-seeds file baseline hashes from
    /// `initial_manifest` (e.g., the step-0 `pre-session` snapshot).
    pub fn start_with_initial_manifest(
        workspace_root: &Path,
        policy: &Policy,
        suggested_rewind_step: i64,
        initial_manifest: Option<&SnapshotManifest>,
        callback: Option<SpiralAlertCallback>,
    ) -> Result<Self, SnapshotError> {
        let ws_meta = fs::symlink_metadata(workspace_root)?;
        if is_symlink_or_reparse(&ws_meta) {
            return Err(SnapshotError::SymlinkEscape(workspace_root.to_path_buf()));
        }
        if !ws_meta.is_dir() {
            return Err(SnapshotError::InvalidState(format!(
                "spiral watcher workspace '{}' must be a real directory",
                workspace_root.display()
            )));
        }

        let alerts = Arc::new(Mutex::new(Vec::new()));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let dropped_events = Arc::new(AtomicU64::new(0));
        if !policy.spiral.enabled {
            return Ok(Self {
                alerts,
                shutdown_flag,
                dropped_events,
                msg_tx: None,
                worker: None,
                _watcher: None,
            });
        }

        let canon_root = fs::canonicalize(workspace_root)?;
        let excludes = SnapshotExcludeMatcher::compile(&policy.snapshot.exclude_globs)?;
        let max_file_size_bytes = policy.snapshot.max_file_size_bytes;

        let mut tracker = SpiralTracker::new(policy.spiral.clone(), suggested_rewind_step);
        if let Some(manifest) = initial_manifest {
            let now = unix_now_secs();
            for (rel_path, entry) in &manifest.entries {
                if entry.kind == EntryKind::File
                    && let Some(hash) = entry.blake3.as_deref()
                {
                    tracker.seed_hash(rel_path, hash, now);
                }
            }
        }

        let (tx, rx) = mpsc::sync_channel::<WatcherMsg>(WATCHER_CHANNEL_CAPACITY);
        let event_tx = tx.clone();
        let dropped_for_cb = Arc::clone(&dropped_events);
        let shutdown_for_cb = Arc::clone(&shutdown_flag);

        let mut watcher = notify::recommended_watcher(move |res| {
            if shutdown_for_cb.load(Ordering::Relaxed) {
                return;
            }
            if event_tx.try_send(WatcherMsg::FsEvent(res)).is_err() {
                dropped_for_cb.fetch_add(1, Ordering::Relaxed);
            }
        })
        .map_err(|e| {
            SnapshotError::InvalidState(format!("failed to create notify watcher: {e}"))
        })?;

        watcher
            .watch(&canon_root, RecursiveMode::Recursive)
            .map_err(|e| {
                SnapshotError::InvalidState(format!(
                    "failed to watch workspace '{}': {e}",
                    canon_root.display()
                ))
            })?;

        let alerts_for_worker = Arc::clone(&alerts);
        let shutdown_for_worker = Arc::clone(&shutdown_flag);
        let dropped_for_worker = Arc::clone(&dropped_events);
        let worker = thread::Builder::new()
            .name("cagebox-spiral-watcher".into())
            .spawn(move || {
                run_watcher_loop(
                    rx,
                    canon_root,
                    excludes,
                    max_file_size_bytes,
                    tracker,
                    alerts_for_worker,
                    callback,
                    shutdown_for_worker,
                    dropped_for_worker,
                    Duration::from_millis(DEFAULT_DEBOUNCE_MS),
                    Duration::from_millis(MAX_DEBOUNCE_DELAY_MS),
                );
            })?;

        Ok(Self {
            alerts,
            shutdown_flag,
            dropped_events,
            msg_tx: Some(tx),
            worker: Some(worker),
            _watcher: Some(watcher),
        })
    }

    /// Returns a snapshot of all [`SpiralAlert`]s emitted so far.
    pub fn alerts(&self) -> Vec<SpiralAlert> {
        self.alerts
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns the number of filesystem events dropped due to bounded backpressure caps.
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Cleanly and promptly stops the watcher, joins the worker thread without hashing stale
    /// flood backlogs, and returns all collected [`SpiralAlert`]s.
    pub fn stop(mut self) -> Vec<SpiralAlert> {
        self.shutdown_inner();
        self.alerts()
    }

    fn shutdown_inner(&mut self) {
        // Signal immediate exit BEFORE dropping watcher or waking the worker (`HIGH-M3-06`).
        self.shutdown_flag.store(true, Ordering::Release);
        // Drop OS watcher first so no new FS events enter the channel.
        drop(self._watcher.take());
        if let Some(tx) = self.msg_tx.take() {
            // Best-effort wakeup if worker is blocked in `recv`/`recv_timeout`; never blocks
            // when the bounded channel is full.
            let _ = tx.try_send(WatcherMsg::Shutdown);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SpiralWatcher {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_watcher_loop(
    rx: mpsc::Receiver<WatcherMsg>,
    canon_root: PathBuf,
    excludes: SnapshotExcludeMatcher,
    max_file_size_bytes: u64,
    mut tracker: SpiralTracker,
    alerts: Arc<Mutex<Vec<SpiralAlert>>>,
    callback: Option<SpiralAlertCallback>,
    shutdown_flag: Arc<AtomicBool>,
    dropped_events: Arc<AtomicU64>,
    debounce: Duration,
    max_debounce_delay: Duration,
) {
    let mut pending: HashMap<PathBuf, PendingEntry> = HashMap::new();
    let mut due_heap: BinaryHeap<Reverse<(Instant, PathBuf)>> = BinaryHeap::new();

    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }

        // Discard stale heap entries whose path was removed or updated to a later deadline.
        while let Some(Reverse((due, path))) = due_heap.peek() {
            match pending.get(path) {
                Some(entry) if entry.deadline == *due => break,
                _ => {
                    due_heap.pop();
                }
            }
        }

        let msg = if pending.is_empty() {
            match rx.recv() {
                Ok(m) => Some(m),
                Err(_) => break,
            }
        } else {
            let now = Instant::now();
            let next_due = due_heap.peek().map(|Reverse((due, _))| *due).unwrap_or(now);
            let wait = next_due.saturating_duration_since(now);
            match rx.recv_timeout(wait) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };

        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }

        if let Some(msg) = msg {
            match msg {
                WatcherMsg::Shutdown => break,
                WatcherMsg::FsEvent(Ok(event)) => {
                    handle_notify_event(
                        event,
                        &canon_root,
                        &excludes,
                        max_file_size_bytes,
                        &mut tracker,
                        &alerts,
                        callback.as_ref(),
                        &shutdown_flag,
                        &dropped_events,
                        debounce,
                        max_debounce_delay,
                        &mut pending,
                        &mut due_heap,
                    );
                }
                WatcherMsg::FsEvent(Err(_)) => {
                    // Best-effort resilience against transient OS watcher queue errors.
                }
            }
        }

        // Flush due entries in O(K log N) where K is only the expired subset (`HIGH-M3-05`/`06`).
        let now = Instant::now();
        while let Some(Reverse((due, _))) = due_heap.peek() {
            if shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            if *due > now {
                break;
            }
            let Some(Reverse((due_ts, path))) = due_heap.pop() else {
                break;
            };
            let should_flush = matches!(
                pending.get(&path),
                Some(entry)
                    if entry.deadline == due_ts
                        && (now.saturating_duration_since(entry.last_seen) >= debounce
                            || now.saturating_duration_since(entry.first_seen)
                                >= max_debounce_delay)
            );
            if should_flush {
                pending.remove(&path);
                process_candidate_path(
                    &canon_root,
                    &path,
                    &excludes,
                    max_file_size_bytes,
                    &mut tracker,
                    &alerts,
                    callback.as_ref(),
                    &shutdown_flag,
                );
            }
        }

        // Periodically compact lazy-deleted entries from `due_heap` to keep heap memory bounded.
        if due_heap.len() > MAX_PENDING_PATHS.saturating_mul(4) {
            due_heap.clear();
            for (path, entry) in &pending {
                due_heap.push(Reverse((entry.deadline, path.clone())));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_notify_event(
    event: Event,
    canon_root: &Path,
    excludes: &SnapshotExcludeMatcher,
    max_file_size_bytes: u64,
    tracker: &mut SpiralTracker,
    alerts: &Arc<Mutex<Vec<SpiralAlert>>>,
    callback: Option<&SpiralAlertCallback>,
    shutdown_flag: &AtomicBool,
    dropped_events: &AtomicU64,
    debounce: Duration,
    max_debounce_delay: Duration,
    pending: &mut HashMap<PathBuf, PendingEntry>,
    due_heap: &mut BinaryHeap<Reverse<(Instant, PathBuf)>>,
) {
    let (paths_to_check, immediate): (Vec<PathBuf>, bool) = match event.kind {
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => return,
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            // Per `notify` contract, `RenameMode::Both` provides `[from, to]`.
            match event.paths.into_iter().last() {
                Some(to_path) => (vec![to_path], true),
                None => return,
            }
        }
        EventKind::Modify(ModifyKind::Name(
            RenameMode::To | RenameMode::Any | RenameMode::Other,
        ))
        | EventKind::Create(CreateKind::File | CreateKind::Any) => (event.paths, true),
        EventKind::Create(CreateKind::Other)
        | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any | ModifyKind::Other)
        | EventKind::Any => (event.paths, false),
        _ => return,
    };

    let now = Instant::now();
    for path in paths_to_check {
        if shutdown_flag.load(Ordering::Acquire) {
            return;
        }
        if immediate {
            // Atomic rename targets and newly created/hardlinked files are hashed immediately so
            // rapid rename or `unlink`+`hard_link` loops cannot starve debounce (`HIGH-M3-05`).
            pending.remove(&path);
            process_candidate_path(
                canon_root,
                &path,
                excludes,
                max_file_size_bytes,
                tracker,
                alerts,
                callback,
                shutdown_flag,
            );
        } else if let Some(entry) = pending.get_mut(&path) {
            entry.last_seen = now;
            let quiet_due = now.checked_add(debounce).unwrap_or(now);
            let max_due = entry
                .first_seen
                .checked_add(max_debounce_delay)
                .unwrap_or(now);
            let new_deadline = quiet_due.min(max_due);
            if new_deadline != entry.deadline {
                entry.deadline = new_deadline;
                due_heap.push(Reverse((new_deadline, path)));
            }
        } else if pending.len() < MAX_PENDING_PATHS {
            let effective_delay = debounce.min(max_debounce_delay);
            let deadline = now.checked_add(effective_delay).unwrap_or(now);
            pending.insert(
                path.clone(),
                PendingEntry {
                    first_seen: now,
                    last_seen: now,
                    deadline,
                },
            );
            due_heap.push(Reverse((deadline, path)));
        } else {
            dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_candidate_path(
    canon_root: &Path,
    path: &Path,
    excludes: &SnapshotExcludeMatcher,
    max_file_size_bytes: u64,
    tracker: &mut SpiralTracker,
    alerts: &Arc<Mutex<Vec<SpiralAlert>>>,
    callback: Option<&SpiralAlertCallback>,
    shutdown_flag: &AtomicBool,
) {
    if shutdown_flag.load(Ordering::Acquire) {
        return;
    }
    let Some(rel_path) = relative_workspace_path(canon_root, path) else {
        return;
    };
    if should_ignore_watched_path(&rel_path, excludes) {
        return;
    }
    let Some(hash) =
        safe_hash_workspace_file(canon_root, &rel_path, max_file_size_bytes, shutdown_flag)
    else {
        return;
    };
    let now_secs = unix_now_secs();
    if let Some(alert) = tracker.observe_hash(&rel_path, &hash, now_secs) {
        if let Ok(mut guard) = alerts.lock()
            && guard.len() < MAX_STORED_ALERTS
        {
            guard.push(alert.clone());
        }
        if let Some(cb) = callback {
            cb(alert);
        }
    }
}

fn strip_windows_verbatim_prefix(path_str: &str) -> (String, bool) {
    if path_str.len() >= 8 && path_str.as_bytes()[..8].eq_ignore_ascii_case(b"\\\\?\\UNC\\") {
        (format!("\\\\{}", &path_str[8..]), true)
    } else if let Some(rest) = path_str.strip_prefix("\\\\?\\") {
        (rest.to_string(), true)
    } else {
        (path_str.to_string(), false)
    }
}

fn looks_like_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || s.starts_with("\\\\")
        || s.starts_with("//")
}

fn relative_workspace_path(canon_root: &Path, event_path: &Path) -> Option<String> {
    if let Ok(stripped) = event_path.strip_prefix(canon_root) {
        let mut segments = Vec::new();
        for comp in stripped.components() {
            match comp {
                std::path::Component::Normal(os) => {
                    let s = os.to_str()?;
                    if s.is_empty() || s.contains('/') || s.contains('\\') || s.contains('\0') {
                        return None;
                    }
                    segments.push(s);
                }
                _ => return None,
            }
        }
        return if segments.is_empty() {
            None
        } else {
            Some(segments.join("/"))
        };
    }

    // Cross-OS / Windows verbatim (`\\?\`, `\\?\UNC\`) and case-insensitive prefix fallback.
    let root_raw = canon_root.to_str()?;
    let event_raw = event_path.to_str()?;
    let (root_stripped, root_verbatim) = strip_windows_verbatim_prefix(root_raw);
    let (event_stripped, event_verbatim) = strip_windows_verbatim_prefix(event_raw);

    let win_style = cfg!(windows)
        || root_verbatim
        || event_verbatim
        || looks_like_windows_path(&root_stripped)
        || looks_like_windows_path(&event_stripped);
    let case_insensitive = cfg!(any(target_os = "macos", windows)) || win_style;

    let root_norm = if win_style {
        root_stripped.replace('\\', "/")
    } else {
        root_stripped
    };
    let event_norm = if win_style {
        event_stripped.replace('\\', "/")
    } else {
        event_stripped
    };

    let root_segs: Vec<&str> = root_norm.split('/').filter(|s| !s.is_empty()).collect();
    let event_segs: Vec<&str> = event_norm.split('/').filter(|s| !s.is_empty()).collect();
    if root_segs.is_empty() || event_segs.len() <= root_segs.len() {
        return None;
    }

    // Preserve UNC vs local distinction (`//server/share` vs `/server/share`).
    if root_norm.starts_with("//") != event_norm.starts_with("//") {
        return None;
    }

    for (r, e) in root_segs.iter().zip(event_segs.iter()) {
        let r_nfc: String = r.nfc().collect();
        let e_nfc: String = e.nfc().collect();
        let matches = if case_insensitive {
            r_nfc.to_lowercase() == e_nfc.to_lowercase()
        } else {
            r_nfc == e_nfc
        };
        if !matches {
            return None;
        }
    }

    let mut rel_segs = Vec::with_capacity(event_segs.len() - root_segs.len());
    for seg in &event_segs[root_segs.len()..] {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains('/')
            || seg.contains('\\')
            || seg.contains('\0')
        {
            return None;
        }
        rel_segs.push(*seg);
    }

    if rel_segs.is_empty() {
        None
    } else {
        Some(rel_segs.join("/"))
    }
}

fn should_ignore_watched_path(rel_path: &str, excludes: &SnapshotExcludeMatcher) -> bool {
    // Always ignore `.git/**` internal git object/index churn.
    if rel_path
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(".git"))
    {
        return true;
    }

    // Never ignore `__pycache__/**` or protected SQLite extensions (consistent with `snapshot.rs`).
    if is_pycache_path(rel_path) || is_protected_sqlite_rel_path(rel_path) {
        return false;
    }

    if excludes.should_exclude_file(rel_path) {
        return true;
    }

    // Check ancestor directories against `exclude_globs`.
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if excludes.should_exclude_dir(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

/// Safely hashes `canon_root/<rel_path>` without ever following parent or leaf symlinks
/// (anchored `dirfd`/`openat(O_DIRECTORY | O_NOFOLLOW)` on Unix, `HIGH-M3-05`) or blocking on FIFOs.
fn safe_hash_workspace_file(
    canon_root: &Path,
    rel_path: &str,
    max_file_size_bytes: u64,
    shutdown_flag: &AtomicBool,
) -> Option<String> {
    let mut f = open_workspace_file_anchored(canon_root, rel_path, max_file_size_bytes)?;
    let fd_meta = f.metadata().ok()?;
    if !fd_meta.file_type().is_file() || fd_meta.len() > max_file_size_bytes {
        return None;
    }

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        if shutdown_flag.load(Ordering::Relaxed) {
            return None;
        }
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_file_size_bytes {
                    return None;
                }
                hasher.update(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(hasher.finalize().to_hex().to_string())
}

#[cfg(unix)]
fn open_workspace_file_anchored(
    canon_root: &Path,
    rel_path: &str,
    max_file_size_bytes: u64,
) -> Option<fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.is_empty() || segments.len() > MAX_WALK_DEPTH {
        return None;
    }
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.contains('\0') {
            return None;
        }
    }

    let c_root = CString::new(canon_root.as_os_str().as_bytes()).ok()?;
    let root_raw = unsafe {
        libc::open(
            c_root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return None;
    }
    let mut cur_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    for seg in &segments[..segments.len() - 1] {
        let c_seg = CString::new(seg.as_bytes()).ok()?;
        let next_raw = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            return None;
        }
        cur_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
    }

    let c_leaf = CString::new(segments[segments.len() - 1].as_bytes()).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let st_rc = unsafe {
        libc::fstatat(
            cur_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if st_rc != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    let st_size = u64::try_from(st.st_size).ok()?;
    if st_size > max_file_size_bytes {
        return None;
    }

    let leaf_raw = unsafe {
        libc::openat(
            cur_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if leaf_raw < 0 {
        return None;
    }
    Some(unsafe { fs::File::from_raw_fd(leaf_raw) })
}

#[cfg(not(unix))]
fn open_workspace_file_anchored(
    canon_root: &Path,
    rel_path: &str,
    max_file_size_bytes: u64,
) -> Option<fs::File> {
    let mut cur = canon_root.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments.is_empty() || segments.len() > MAX_WALK_DEPTH {
        return None;
    }

    // Reject if any parent directory component is a symlink / Windows reparse point.
    for seg in &segments[..segments.len() - 1] {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return None;
        }
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return None;
        }
    }

    let leaf = segments[segments.len() - 1];
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return None;
    }
    cur.push(leaf);
    let leaf_meta = fs::symlink_metadata(&cur).ok()?;
    if is_symlink_or_reparse(&leaf_meta)
        || !leaf_meta.file_type().is_file()
        || leaf_meta.len() > max_file_size_bytes
    {
        return None;
    }

    open_regular_nofollow_nonblock(&cur).ok()
}

fn normalize_rel_path(rel_path: &str) -> String {
    let forward = rel_path.replace('\\', "/");
    let mut trimmed = forward.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed.trim_matches('/').nfc().collect()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_evicts_cleanly_at_capacity_and_respects_disabled() {
        let mut cfg = SpiralSection {
            enabled: false,
            oscillation_threshold: 2,
            max_edits_per_file: 3,
            window_secs: 60,
            on_spiral: SpiralAction::Pause,
        };
        let mut disabled = SpiralTracker::new(cfg.clone(), 0);
        assert!(disabled.observe_hash("a.rs", "h1", 10).is_none());
        assert!(disabled.observe_hash("a.rs", "h2", 11).is_none());
        assert!(disabled.observe_hash("a.rs", "h1", 12).is_none());

        cfg.enabled = true;
        let mut active = SpiralTracker::new(cfg, 4);
        assert!(active.observe_hash("a.rs", "h1", 10).is_none());
        // No-op touch with same hash ignored
        assert!(active.observe_hash("a.rs", "h1", 11).is_none());
        assert!(active.observe_hash("a.rs", "h2", 12).is_none());
        let alert = active.observe_hash("a.rs", "h1", 13).unwrap();
        assert_eq!(alert.suggested_rewind_step, 4);
        assert_eq!(alert.action, SpiralAction::Pause);
        assert_eq!(
            alert.kind,
            SpiralKind::Oscillation {
                repeated_hash: "h1".into(),
                occurrences: 2,
            }
        );
    }

    #[test]
    fn exp_067_relative_workspace_path_handles_windows_verbatim_and_rejects_escapes() {
        assert_eq!(
            relative_workspace_path(
                Path::new(r"\\?\C:\Users\Dev\repo"),
                Path::new(r"C:\Users\Dev\repo\src\main.rs"),
            ),
            Some("src/main.rs".to_string())
        );
        assert_eq!(
            relative_workspace_path(
                Path::new(r"\\?\C:\Users\Dev\repo"),
                Path::new(r"c:\users\dev\repo\Src\App.rs"),
            ),
            Some("Src/App.rs".to_string())
        );
        assert_eq!(
            relative_workspace_path(
                Path::new(r"\\?\UNC\filesrv\share\repo"),
                Path::new(r"\\filesrv\share\repo\nested\file.txt"),
            ),
            Some("nested/file.txt".to_string())
        );
        // Must NOT match sibling directory with shared prefix!
        assert_eq!(
            relative_workspace_path(
                Path::new(r"\\?\C:\Users\Dev\repo"),
                Path::new(r"C:\Users\Dev\repo2\src\main.rs"),
            ),
            None
        );
        // Must reject traversal components.
        assert_eq!(
            relative_workspace_path(
                Path::new(r"\\?\C:\Users\Dev\repo"),
                Path::new(r"C:\Users\Dev\repo\..\secret.txt"),
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn exp_067_safe_hash_workspace_file_rejects_parent_and_leaf_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("ws");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(ws.join("real")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(ws.join("real/ok.txt"), b"inside").unwrap();
        fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("sub_link")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), ws.join("leaf_link.txt")).unwrap();

        let canon_ws = fs::canonicalize(&ws).unwrap();
        let flag = AtomicBool::new(false);
        assert!(safe_hash_workspace_file(&canon_ws, "real/ok.txt", 1024 * 1024, &flag).is_some());
        assert_eq!(
            safe_hash_workspace_file(&canon_ws, "sub_link/secret.txt", 1024 * 1024, &flag),
            None,
            "parent directory symlink must be rejected atomically via dirfd O_NOFOLLOW"
        );
        assert_eq!(
            safe_hash_workspace_file(&canon_ws, "leaf_link.txt", 1024 * 1024, &flag),
            None,
            "leaf symlink must be rejected via O_NOFOLLOW"
        );
    }
}
