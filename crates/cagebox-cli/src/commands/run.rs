use crate::cli::RunArgs;
use crate::commands::handoff::read_host_preview_bytes;
#[cfg(not(unix))]
use crate::context::is_symlink_or_reparse;
use crate::context::{
    current_workspace_root, format_policy_hash, load_effective_policy, resolve_home_dir,
    short_hash, state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{
    PromptDecision, colors_enabled, format_severity_badge_with_color, format_tier_badge_with_color,
    prompt_quarantine_decision, write_header, write_kv, write_ok, write_warn,
};
use cagebox_handoff::{
    EntryKind as HandoffEntryKind, LiveQuarantineReport, MutationKind, QuarantineItem,
    QuarantineStore, SyncReport, WalkOptions, WorkspaceManifest, atomic_write_file_checked,
    evaluate_and_sync_with_held_lock, evaluate_live_and_quarantine, render_quarantine_diff,
    sanitize_terminal_text, strip_special_mode_bits, validate_rel_path, walk_workspace,
};
use cagebox_policy::{
    AgentStateMode, ChildControlHandle, EnforcementReport, EnvSanitizer, IsolationMode, Policy,
    ProxyDecision, ProxyEvent, ProxyEventSink, SandboxOutcome, SandboxSpec, SpiralAction,
};
use cagebox_snapshot::{
    CasStore, FlightRecorder, McpObserver, NewQuarantineItem, NewSessionSpec, SessionRecorder,
    SnapshotError, SnapshotManifest, SpiralAlert, SpiralAlertCallback, SpiralKind, SpiralWatcher,
    WorkspaceSecretMatcher, create_ephemeral_agent_overlay, create_staged_workspace,
    diff_manifests, event_kind, prune_old_snapshots, remove_dir_all_force,
    remove_supervisor_pid_marker, sweep_orphan_stagings, take_snapshot, validate_session_id,
    write_supervisor_pid_marker,
};
use chrono::Utc;
use owo_colors::OwoColorize;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Polling cadence for the live supervisor background thread (`McpObserver` + periodic checkpoints).
const SUPERVISOR_BG_TICK_MS: u64 = 80;

/// Executes `cagebox run ... -- <cmd> [args...]` in the current workspace.
pub fn run_run(args: &RunArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let home = resolve_home_dir()?;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    run_session_in(
        &ws,
        &home,
        None,
        args,
        colors_enabled(),
        &mut reader,
        &mut stdout,
    )
}

/// Generates a collision-resistant, lexicographically UTC-sorted session ID passing
/// [`validate_session_id`].
pub fn generate_session_id() -> Result<String, CliError> {
    let mut rnd = [0u8; 4];
    getrandom::fill(&mut rnd).map_err(|e| {
        CliError::Io(io::Error::other(format!(
            "CSPRNG failure generating session ID: {e}"
        )))
    })?;
    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
    let id = format!(
        "sess-{ts}-{:02x}{:02x}{:02x}{:02x}",
        rnd[0], rnd[1], rnd[2], rnd[3]
    );
    validate_session_id(&id)?;
    Ok(id)
}

/// RAII guard guaranteeing removal of per-session staging, ephemeral agent-state overlay, and
/// private session `TMPDIR` (plus their `.supervisor.pid` markers) on both normal exit and errors.
struct SessionCleanupGuard {
    staging_dir: Option<PathBuf>,
    overlay_dir: Option<PathBuf>,
    tmpdir: Option<PathBuf>,
}

impl SessionCleanupGuard {
    fn new() -> Self {
        Self {
            staging_dir: None,
            overlay_dir: None,
            tmpdir: None,
        }
    }

    fn cleanup(&mut self) {
        if let Some(dir) = self.staging_dir.take() {
            let _ = remove_dir_all_force(&dir);
            let _ = remove_supervisor_pid_marker(&dir);
        }
        if let Some(dir) = self.overlay_dir.take() {
            let _ = remove_dir_all_force(&dir);
            let _ = remove_supervisor_pid_marker(&dir);
        }
        if let Some(dir) = self.tmpdir.take() {
            let _ = remove_dir_all_force(&dir);
            let _ = remove_supervisor_pid_marker(&dir);
        }
    }
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Deterministic fail-closed exit-code contract for Step 12 of `cagebox run` (`MED-M3-02`,
/// `CRIT-M3-01`, `CRIT-M3-02`).
pub fn evaluate_session_exit_contract(
    non_interactive: bool,
    pending_count: usize,
    aborted_by_spiral: bool,
    child_exit_code: i32,
    bg_audit_err: Option<&str>,
) -> Result<(), CliError> {
    if let Some(bg_msg) = bg_audit_err {
        return Err(CliError::Snapshot(SnapshotError::InvalidState(format!(
            "fail-closed: Flight Recorder lost background audit event(s): {bg_msg}"
        ))));
    }
    if aborted_by_spiral {
        let code = if child_exit_code != 0 {
            child_exit_code
        } else {
            1
        };
        return Err(CliError::CommandFailed(code));
    }
    if non_interactive && pending_count > 0 {
        return Err(CliError::QuarantinePending {
            count: pending_count,
        });
    }
    if child_exit_code != 0 {
        return Err(CliError::CommandFailed(child_exit_code));
    }
    Ok(())
}

/// Summary of post-sandbox handoff/quarantine/snapshot operations (Steps 8–10).
#[derive(Default)]
struct PostSandboxSummary {
    sync_report: Option<SyncReport>,
    live_report: Option<LiveQuarantineReport>,
    approved_count: usize,
    rejected_count: usize,
    pending_count: usize,
}

/// Configuration for periodic `"auto"` checkpoints during long sessions (`LOW-M3-02`).
struct PeriodicCheckpointCtx {
    working_dir: PathBuf,
    cas: CasStore,
    manifests_dir: PathBuf,
    session_id: String,
    policy: Policy,
    interval: Duration,
    next_step: Arc<AtomicI64>,
    last_manifest: Option<SnapshotManifest>,
}

/// Executes the full fail-closed CageBox session lifecycle against an injectable workspace, home
/// directory, optional state root, and interactive reader/writer.
#[allow(clippy::too_many_arguments)]
pub fn run_session_in<R: BufRead, W: Write>(
    workspace_root: &Path,
    home_dir: &Path,
    state_dir_override: Option<&Path>,
    args: &RunArgs,
    color: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), CliError> {
    if args.command.is_empty() || args.command[0].is_empty() {
        return Err(CliError::InvalidArgument(
            "command must not be empty (pass `-- <cmd> [args...]`)".into(),
        ));
    }

    // Step 1: Harden Linux supervisor early against same-UID ptrace and `/proc/<pid>/{mem,environ}`
    // inspection (protects SessionRecorder's ephemeral 32-byte in-RAM session key).
    // Note: `cagebox-sandbox-linux` Tier 1 bootstrap children temporarily restore `PR_SET_DUMPABLE=1`
    // in the child only before writing `/proc/self/{setgroups,uid_map,gid_map}`.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_DUMPABLE` takes integer arguments only.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }

    // Step 2: Load effective policy, apply explicit CLI overrides, validate fail-closed, and run
    // pre-flight OS backend checks BEFORE touching state dirs, snapshots, or staging!
    let mut loaded = load_effective_policy(
        workspace_root,
        args.preset.as_deref(),
        args.policy.as_deref(),
    )?;
    if let Some(mode) = args.mode {
        loaded.policy.workspace.isolation = mode.into();
    }
    if args.strict_netns {
        loaded.policy.linux.strict_netns = true;
    }
    if args.allow_audit_only {
        loaded.policy.windows.allow_audit_only_mode = true;
    }
    let policy = loaded.policy;
    let policy_hash = format_policy_hash(&policy)?;
    let resolved_paths = policy.validate(home_dir, workspace_root)?;
    let preflight_enforcement = preflight_os_enforcement(&policy, args)?;

    // Use the canonical validated workspace root consistently across snapshots, staging, and sync.
    let ws_root = resolved_paths.workspace_root.clone();

    // Step 3: Resolve state layout, sweep dead-supervisor orphan stagings, acquire project lock
    // continuously from Step 3 through Step 11 (`MED-M3-02` — never drop & re-acquire!).
    let paths = state_paths_for_workspace(&ws_root, state_dir_override)?;
    paths.ensure_dirs()?;
    let _ = sweep_orphan_stagings(&paths.base_state_dir);
    let project_lock = paths.acquire_project_lock()?;

    // Step 4: Generate unique session ID and open CAS + Flight Recorder.
    let session_id = generate_session_id()?;
    let cas = CasStore::open(&paths.cas_dir)?;
    let recorder = FlightRecorder::open(&paths.recorder_db_path)?;

    // Step 5: Capture pre-session snapshot (`step 0`) and host baseline manifest (in BOTH
    // `staged` AND `live` modes, `CRIT-M3-02`!).
    let manifests_dir = paths.session_snapshots_dir(&session_id)?;
    let pre_manifest = if policy.snapshot.enabled {
        Some(take_snapshot(
            &ws_root,
            &cas,
            &manifests_dir,
            &session_id,
            0,
            "pre-session",
            &policy,
        )?)
    } else {
        None
    };

    let baseline_opts = WalkOptions {
        max_file_size_bytes: policy.snapshot.max_file_size_bytes,
        max_files: policy.snapshot.max_files,
        fail_on_rejected: false,
        // CRITICAL (`CRIT-M3-02`): In `live` mode NEVER skip `.git/**` so host `.git/hooks/*` and
        // `.git/config` mutations are detected and quarantined post-session.
        skip_git_dir: policy.workspace.isolation == IsolationMode::Staged
            && !policy.handoff.sync_git_dir,
        skip_ephemeral_globs: policy.handoff.ignore_ephemeral_dirs.clone(),
        cache_manifest_bytes: true,
    };
    let host_baseline = walk_workspace(&ws_root, &baseline_opts)?.manifest;

    // If running in `live` mode with `snapshot.enabled = false`, still seed baseline regular files
    // into CAS so quarantined mutations can always be reverted to exact pre-session bytes.
    if policy.workspace.isolation == IsolationMode::Live && pre_manifest.is_none() {
        backup_live_baseline_to_cas(&ws_root, &host_baseline, &cas, &policy)?;
    }

    // Step 6: Prepare workspace, ephemeral agent-state overlay, and private session TMPDIR,
    // all protected by an RAII cleanup guard (`LOW-M3-03`: register tmpdir IMMEDIATELY after
    // creation, before writing its PID marker!).
    let mut cleanup_guard = SessionCleanupGuard::new();

    let session_tmpdir = paths.staging_root.join(format!("{session_id}-tmp"));
    create_private_session_dir(&session_tmpdir)?;
    cleanup_guard.tmpdir = Some(session_tmpdir.clone());
    let _ = write_supervisor_pid_marker(&session_tmpdir)?;

    let staged_ws = if policy.workspace.isolation == IsolationMode::Staged {
        let staging_dir = paths.session_staging_dir(&session_id)?;
        let staged = create_staged_workspace(&ws_root, &staging_dir, &policy)?;
        cleanup_guard.staging_dir = Some(staged.staging_dir.clone());
        Some(staged)
    } else {
        None
    };

    let working_dir = match staged_ws.as_ref() {
        Some(staged) => staged.staging_dir.clone(),
        None => ws_root.clone(),
    };

    let agent_home_dir = if policy.workspace.agent_state_mode == AgentStateMode::EphemeralOverlay {
        let overlay_dir = paths.session_agent_home_dir(&session_id)?;
        let created = create_ephemeral_agent_overlay(home_dir, &overlay_dir, &policy)?;
        cleanup_guard.overlay_dir = Some(created.clone());
        Some(created)
    } else {
        None
    };

    // Build sanitized child environment (`proxy_port = 0`; OS sandbox backend binds ephemeral
    // loopback proxy and stamps HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY).
    let staged_dir_opt = staged_ws.as_ref().map(|s| s.staging_dir.as_path());
    let sanitized_env = EnvSanitizer::sanitize(
        std::env::vars(),
        &policy,
        0,
        &session_id,
        &session_tmpdir,
        agent_home_dir.as_deref(),
        &ws_root,
        staged_dir_opt,
    )?;

    // Step 7: Start SessionRecorder (`SESSION_START` + `step 0` checkpoint), ChildControlHandle,
    // SpiralWatcher, live McpObserver + periodic checkpoint background thread, real-time
    // ProxyEventSink, and run the OS-native sandbox.
    let session_rec = Arc::new(recorder.start_session(NewSessionSpec {
        id: session_id.clone(),
        workspace_path: ws_root.clone(),
        command: args.command.clone(),
        preset: policy.cagebox.preset.clone(),
        policy_hash: policy_hash.clone(),
        enforcement: preflight_enforcement.clone(),
        isolation_mode: policy.workspace.isolation,
    })?);

    session_rec.record_event(
        event_kind::SESSION_START,
        &serde_json::json!({
            "workspace": ws_root.to_string_lossy(),
            "command": args.command,
            "preset": policy.cagebox.preset,
            "isolation": policy.workspace.isolation.to_string(),
            "os_backend": preflight_enforcement.tier.to_string(),
            "policy_hash": policy_hash,
            "omitted_secrets": staged_ws.as_ref().map_or(0, |s| s.omitted_secret_paths.len()),
            "redacted_git_urls": staged_ws.as_ref().map_or(0, |s| s.redacted_git_urls),
        }),
    )?;

    if let Some(ref m0) = pre_manifest {
        session_rec.record_checkpoint(0, "pre-session", &m0.manifest_hash, 0)?;
    }

    let child_control = ChildControlHandle::new();
    let aborted_by_spiral = Arc::new(AtomicBool::new(false));
    let paused_by_spiral = Arc::new(AtomicBool::new(false));
    let next_step = Arc::new(AtomicI64::new(1));

    let net_allow_count = Arc::new(AtomicUsize::new(0));
    let net_deny_count = Arc::new(AtomicUsize::new(0));
    let observed_mcp_count = Arc::new(AtomicUsize::new(0));
    let recorded_mcp_pids: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
    let recorder_bg_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let proxy_sink: ProxyEventSink = {
        let rec = Arc::clone(&session_rec);
        let allow_ctr = Arc::clone(&net_allow_count);
        let deny_ctr = Arc::clone(&net_deny_count);
        let bg_err = Arc::clone(&recorder_bg_err);
        Arc::new(move |ev: ProxyEvent| {
            match ev.decision {
                ProxyDecision::Allow => {
                    allow_ctr.fetch_add(1, Ordering::Relaxed);
                }
                ProxyDecision::Deny => {
                    deny_ctr.fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Err(err) = rec.record_proxy_event(&ev) {
                record_first_bg_error(&bg_err, err.to_string());
            }
        })
    };

    // `LOW-M3-01`: In `staged` mode, filter out omitted/secret paths from the manifest used to
    // seed `SpiralWatcher` so omitted host secrets (`.env`, `*.pem`, `*.key`) can NEVER act as a
    // BLAKE3 confirmation oracle when the agent writes candidate guesses into staging!
    let spiral_seed_manifest =
        build_spiral_seed_manifest(pre_manifest.as_ref(), staged_ws.as_ref(), &policy)?;

    let spiral_recorded_count = Arc::new(AtomicUsize::new(0));
    let spiral_watcher = if policy.spiral.enabled {
        let rec = Arc::clone(&session_rec);
        let spiral_ctr = Arc::clone(&spiral_recorded_count);
        let bg_err = Arc::clone(&recorder_bg_err);
        let sid_for_cb = session_id.clone();
        let ctrl_for_cb = child_control.clone();
        let abort_flag = Arc::clone(&aborted_by_spiral);
        let pause_flag = Arc::clone(&paused_by_spiral);
        let non_interactive = args.non_interactive;

        let cb: SpiralAlertCallback = Arc::new(move |alert: SpiralAlert| {
            print_spiral_alert_banner(&alert, &sid_for_cb, color);
            spiral_ctr.fetch_add(1, Ordering::Relaxed);
            if let Err(err) = rec.record_event(event_kind::SPIRAL_ALERT, &alert) {
                record_first_bg_error(&bg_err, err.to_string());
            }

            // `CRIT-M3-01`: Enforce `on_spiral = warn | pause | abort` deterministically.
            match alert.action {
                SpiralAction::Warn => {}
                SpiralAction::Pause => match ctrl_for_cb.request_pause() {
                    Ok(true) => {
                        if non_interactive {
                            let mut err = io::stderr();
                            let _ = writeln!(
                                err,
                                "[SPIRAL PAUSE -> ABORT] Non-interactive session cannot wait for operator resume; escalating fail-closed to immediate process-tree termination."
                            );
                            abort_flag.store(true, Ordering::SeqCst);
                            let _ = ctrl_for_cb.request_abort();
                        } else if !pause_flag.swap(true, Ordering::SeqCst) {
                            let pgid_desc = ctrl_for_cb
                                .pgid()
                                .or_else(|| ctrl_for_cb.pid())
                                .map(|id| id.to_string())
                                .unwrap_or_else(|| "<pid>".into());
                            let mut err = io::stderr();
                            let _ = writeln!(
                                err,
                                "[SPIRAL PAUSED] Process group {pgid_desc} suspended via SIGSTOP. Inspect workspace or run `kill -CONT -{pgid_desc}` to resume / `kill -KILL -{pgid_desc}` (or Ctrl+C) to abort. Recover with: cagebox rewind {} --session {}",
                                alert.suggested_rewind_step,
                                sanitize_terminal_text(&sid_for_cb),
                            );
                        }
                    }
                    Ok(false) => {
                        if !ctrl_for_cb.is_aborted() {
                            let mut err = io::stderr();
                            let _ = writeln!(
                                err,
                                "[SPIRAL PAUSE -> ABORT] OS backend does not support POSIX SIGSTOP job suspension; escalating fail-closed to process-tree termination."
                            );
                            abort_flag.store(true, Ordering::SeqCst);
                            let _ = ctrl_for_cb.request_abort();
                        }
                    }
                    Err(pause_err) => {
                        let mut err = io::stderr();
                        let _ = writeln!(
                            err,
                            "[SPIRAL PAUSE -> ABORT] Failed to pause child tree ({}); escalating fail-closed to process-tree termination.",
                            sanitize_terminal_text(&pause_err)
                        );
                        abort_flag.store(true, Ordering::SeqCst);
                        let _ = ctrl_for_cb.request_abort();
                    }
                },
                SpiralAction::Abort => {
                    if !abort_flag.swap(true, Ordering::SeqCst) {
                        let mut err = io::stderr();
                        let _ = writeln!(
                            err,
                            "[SPIRAL ABORT] Terminating sandboxed process tree immediately due to revert-spiral on '{}' (capturing 'spiral-abort' checkpoint).",
                            sanitize_terminal_text(&alert.rel_path)
                        );
                    }
                    let _ = ctrl_for_cb.request_abort();
                }
            }
        });
        match SpiralWatcher::start_with_initial_manifest(
            &working_dir,
            &policy,
            0,
            spiral_seed_manifest.as_ref(),
            Some(cb),
        ) {
            Ok(watcher) => Some(watcher),
            Err(err) => {
                write_warn(
                    writer,
                    &format!(
                        "Revert-Spiral watcher could not start ({}); continuing without live FS alerts.",
                        sanitize_terminal_text(&err.to_string())
                    ),
                    color,
                )?;
                None
            }
        }
    } else {
        None
    };

    // Start background supervisor observer thread (`HIGH-M3-01` live `McpObserver` polling +
    // `LOW-M3-02` periodic `"auto"` checkpoints when `checkpoint_interval_secs > 0`).
    let bg_stop = Arc::new(AtomicBool::new(false));
    let periodic_ctx = if policy.snapshot.enabled && policy.snapshot.checkpoint_interval_secs > 0 {
        Some(PeriodicCheckpointCtx {
            working_dir: working_dir.clone(),
            cas: CasStore::open(&paths.cas_dir)?,
            manifests_dir: manifests_dir.clone(),
            session_id: session_id.clone(),
            policy: policy.clone(),
            interval: Duration::from_secs(policy.snapshot.checkpoint_interval_secs),
            next_step: Arc::clone(&next_step),
            last_manifest: pre_manifest.clone(),
        })
    } else {
        None
    };
    let supervisor_bg_handle = spawn_supervisor_bg_thread(
        Arc::clone(&bg_stop),
        child_control.clone(),
        Arc::clone(&session_rec),
        Arc::clone(&recorded_mcp_pids),
        Arc::clone(&observed_mcp_count),
        Arc::clone(&recorder_bg_err),
        periodic_ctx,
    );

    let spec = SandboxSpec {
        session_id: session_id.clone(),
        command: args.command[0].clone(),
        args: args.command[1..].to_vec(),
        working_dir: working_dir.clone(),
        session_tmpdir: session_tmpdir.clone(),
        agent_home_dir: agent_home_dir.clone(),
        env: sanitized_env.vars,
        resolved_paths,
        proxy_port: 0,
        policy: policy.clone(),
        allow_degraded_live: args.allow_degraded_live,
        allow_no_net_enforce: args.allow_no_net_enforce,
    };

    let sandbox_result = execute_sandbox_backend(
        &spec,
        args,
        &paths.base_state_dir,
        proxy_sink,
        &child_control,
    );

    // Stop background supervisor observer thread and SpiralWatcher immediately after sandbox exits
    // so handoff/revert/cleanup never trigger spurious alerts or background DB writes.
    bg_stop.store(true, Ordering::SeqCst);
    let _ = supervisor_bg_handle.join();

    let spiral_alerts = match spiral_watcher {
        Some(watcher) => watcher.stop(),
        None => Vec::new(),
    };
    let spiral_count = spiral_alerts
        .len()
        .max(spiral_recorded_count.load(Ordering::Relaxed));

    let outcome = match sandbox_result {
        Ok(out) => out,
        Err(err) => {
            cleanup_guard.cleanup();
            let _ = session_rec.record_event(
                event_kind::SESSION_END,
                &serde_json::json!({
                    "exit_code": 1,
                    "sandbox_error": err.to_string(),
                }),
            );
            let _ = session_rec.finalize(1);
            drop(project_lock);
            return Err(err);
        }
    };

    let was_aborted_by_spiral = aborted_by_spiral.load(Ordering::SeqCst);
    let effective_exit_code = if was_aborted_by_spiral && outcome.exit_code == 0 {
        1
    } else {
        outcome.exit_code
    };

    // Wrap Steps 8–10 so ANY post-sandbox error STILL logs `SESSION_END` and calls
    // `session_rec.finalize(...)` cleanly (`MED-M3-02` — never leave unfinalized sessions!).
    let post_result: Result<PostSandboxSummary, CliError> = (|| {
        // `HIGH-M3-04`: Persist the real runtime `outcome.enforcement` returned by the OS sandbox
        // backend into `recorder.db` (replacing preflight approximation & logging
        // `SESSION_ENFORCEMENT`).
        let real_enforcement_json = serde_json::to_string(&outcome.enforcement)?;
        session_rec.update_enforcement(&real_enforcement_json)?;

        // Record any backend-observed MCP child processes (e.g. Windows Job Object polling)
        // deduplicated against live `McpObserver` recordings (`HIGH-M3-01`).
        for mcp in &outcome.observed_mcp {
            let is_new = {
                let mut seen = recorded_mcp_pids.lock().unwrap_or_else(|e| e.into_inner());
                seen.insert(mcp.pid)
            };
            if is_new {
                session_rec.record_mcp_process(mcp)?;
                observed_mcp_count.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut summary = PostSandboxSummary::default();

        // If aborted by Revert-Spiral Detector (`CRIT-M3-01`), capture an automatic `"spiral-abort"`
        // checkpoint of the aborted working tree BEFORE cleanup!
        if was_aborted_by_spiral && policy.snapshot.enabled {
            let abort_step = next_step.fetch_add(1, Ordering::SeqCst);
            let abort_manifest = take_snapshot(
                &working_dir,
                &cas,
                &manifests_dir,
                &session_id,
                abort_step,
                "spiral-abort",
                &policy,
            )?;
            let files_changed = pre_manifest
                .as_ref()
                .map(|m0| diff_manifests(m0, &abort_manifest).files_changed() as i64)
                .unwrap_or(0);
            session_rec.record_checkpoint(
                abort_step,
                "spiral-abort",
                &abort_manifest.manifest_hash,
                files_changed,
            )?;
        }

        // Step 8: Trust-Handoff Quarantine Gate (in BOTH `staged` AND `live` modes!).
        if let Some(staged) = staged_ws.as_ref() {
            if !was_aborted_by_spiral {
                let qdir = paths.session_quarantine_dir(&session_id)?;
                let qstore = QuarantineStore::open(&qdir, &session_id)?;

                // `MED-M3-02`: Hold `project_lock` continuously across handoff sync!
                let report = evaluate_and_sync_with_held_lock(
                    &host_baseline,
                    &staged.staging_dir,
                    &ws_root,
                    &qstore,
                    &policy,
                )?;

                record_quarantined_items_in_recorder(
                    &session_rec,
                    &session_id,
                    &report.quarantined,
                )?;

                let (approved, rejected, pending) = handle_quarantine_review(
                    &ws_root,
                    &qstore,
                    &session_rec,
                    &session_id,
                    &report.quarantined,
                    args.non_interactive,
                    color,
                    reader,
                    writer,
                )?;
                summary.approved_count = approved;
                summary.rejected_count = rejected;
                summary.pending_count = pending;
                summary.sync_report = Some(report);
            }
        } else {
            // `CRIT-M3-02`: Post-session Trust-Handoff Quarantine Gate for `--mode live`!
            // Always run even after spiral-abort so unapproved deferred-execution payloads
            // (`cagebox.toml`, `.vscode/*`, `package.json` postinstall, `.git/hooks/*`,
            // executables) NEVER remain live on host!
            let qdir = paths.session_quarantine_dir(&session_id)?;
            let qstore = QuarantineStore::open(&qdir, &session_id)?;
            let live_report = evaluate_live_and_quarantine(
                &ws_root,
                &host_baseline,
                &policy,
                &session_id,
                &qstore,
            )?;

            // Revert/remove all quarantined mutations on host BEFORE interactive review or exit 42!
            revert_live_quarantined_mutations(
                &ws_root,
                &live_report,
                &host_baseline,
                pre_manifest.as_ref(),
                &cas,
            )?;

            record_quarantined_items_in_recorder(
                &session_rec,
                &session_id,
                &live_report.quarantined,
            )?;

            let (approved, rejected, pending) = handle_quarantine_review(
                &ws_root,
                &qstore,
                &session_rec,
                &session_id,
                &live_report.quarantined,
                args.non_interactive,
                color,
                reader,
                writer,
            )?;
            summary.approved_count = approved;
            summary.rejected_count = rejected;
            summary.pending_count = pending;
            summary.live_report = Some(live_report);
        }

        // Step 9: Clean up ephemeral staging, overlay, and session TMPDIR immediately.
        cleanup_guard.cleanup();

        // Step 10: Capture post-session snapshot (when not already captured as `spiral-abort`)
        // and prune old manifests according to `policy.snapshot.max_snapshots` (`LOW-M3-02`).
        if policy.snapshot.enabled {
            if !was_aborted_by_spiral {
                let post_step = next_step.fetch_add(1, Ordering::SeqCst);
                let post_manifest = take_snapshot(
                    &ws_root,
                    &cas,
                    &manifests_dir,
                    &session_id,
                    post_step,
                    "post-session",
                    &policy,
                )?;
                let files_changed = pre_manifest
                    .as_ref()
                    .map(|m0| diff_manifests(m0, &post_manifest).files_changed() as i64)
                    .unwrap_or(0);
                session_rec.record_checkpoint(
                    post_step,
                    "post-session",
                    &post_manifest.manifest_hash,
                    files_changed,
                )?;
            }

            if policy.snapshot.max_snapshots > 0 {
                let _ = prune_old_snapshots(&paths.snapshots_root, policy.snapshot.max_snapshots)?;
            }
        }

        Ok(summary)
    })();

    let allow_count = net_allow_count.load(Ordering::Relaxed);
    let deny_count = net_deny_count.load(Ordering::Relaxed);
    let mcp_count = observed_mcp_count.load(Ordering::Relaxed);
    let bg_err_msg = recorder_bg_err.lock().ok().and_then(|guard| guard.clone());

    let post_summary = match post_result {
        Ok(s) => s,
        Err(post_err) => {
            cleanup_guard.cleanup();
            let _ = session_rec.record_event(
                event_kind::SESSION_END,
                &serde_json::json!({
                    "exit_code": effective_exit_code,
                    "net_allow": allow_count,
                    "net_deny": deny_count,
                    "mcp_observed": mcp_count,
                    "spiral_alerts": spiral_count,
                    "aborted_by_spiral": was_aborted_by_spiral,
                    "post_session_error": post_err.to_string(),
                    "background_audit_error": bg_err_msg,
                }),
            );
            let _ = session_rec.finalize(effective_exit_code);
            drop(project_lock);
            return Err(post_err);
        }
    };

    // Step 11: Finalize Flight Recorder (runs full keyed-BLAKE3 replay verification!) and print summary.
    let safe_synced_count = post_summary
        .sync_report
        .as_ref()
        .map(|r| r.applied_safe.len())
        .or_else(|| {
            post_summary
                .live_report
                .as_ref()
                .map(|r| r.safe_changed_paths.len())
        })
        .unwrap_or(0);
    let quarantine_total = post_summary
        .sync_report
        .as_ref()
        .map(|r| r.quarantined.len())
        .or_else(|| {
            post_summary
                .live_report
                .as_ref()
                .map(|r| r.quarantined.len())
        })
        .unwrap_or(0);
    let rejected_walker_count = post_summary
        .sync_report
        .as_ref()
        .map(|r| r.rejected.len())
        .or_else(|| {
            post_summary
                .live_report
                .as_ref()
                .map(|r| r.rejected_files.len())
        })
        .unwrap_or(0);

    session_rec.record_event(
        event_kind::SESSION_END,
        &serde_json::json!({
            "exit_code": effective_exit_code,
            "net_allow": allow_count,
            "net_deny": deny_count,
            "mcp_observed": mcp_count,
            "safe_files_synced": safe_synced_count,
            "quarantine_total": quarantine_total,
            "quarantine_approved": post_summary.approved_count,
            "quarantine_rejected": post_summary.rejected_count,
            "quarantine_pending": post_summary.pending_count,
            "spiral_alerts": spiral_count,
            "aborted_by_spiral": was_aborted_by_spiral,
            "background_audit_error": bg_err_msg,
        }),
    )?;
    let transcript = session_rec.finalize(effective_exit_code)?;
    drop(project_lock);

    if let Some(ref bg_msg) = bg_err_msg {
        write_warn(
            writer,
            &format!(
                "FAIL-CLOSED: Flight Recorder background event loss detected: {}",
                sanitize_terminal_text(bg_msg)
            ),
            color,
        )?;
    }

    writeln!(writer)?;
    write_header(writer, "CageBox Session Summary", color)?;
    let safe_sid = sanitize_terminal_text(&session_id);
    let tier_badge = format_tier_badge_with_color(outcome.enforcement.tier, color);
    write_kv(writer, "session_id", &safe_sid, color)?;
    write_kv(
        writer,
        "backend",
        &format!(
            "{tier_badge} ({})",
            sanitize_terminal_text(&outcome.enforcement.kernel_info)
        ),
        color,
    )?;
    write_kv(
        writer,
        "isolation",
        &policy.workspace.isolation.to_string(),
        color,
    )?;
    write_kv(writer, "exit_code", &effective_exit_code.to_string(), color)?;
    write_kv(
        writer,
        "network",
        &format!("{allow_count} allowed / {deny_count} denied"),
        color,
    )?;
    if mcp_count > 0 {
        write_kv(
            writer,
            "mcp_children",
            &format!(
                "{mcp_count} observed (inspect with `cagebox log --session {safe_sid} --kind mcp_detected`)"
            ),
            color,
        )?;
    }
    if post_summary.sync_report.is_some() {
        write_kv(
            writer,
            "sync",
            &format!(
                "{safe_synced_count} safe synced, {quarantine_total} quarantined ({} approved, {} rejected, {} pending)",
                post_summary.approved_count,
                post_summary.rejected_count,
                post_summary.pending_count,
            ),
            color,
        )?;
    } else if post_summary.live_report.is_some() {
        write_kv(
            writer,
            "sync",
            &format!(
                "live mode ({safe_synced_count} safe direct, {quarantine_total} quarantined ({} approved, {} rejected, {} pending))",
                post_summary.approved_count,
                post_summary.rejected_count,
                post_summary.pending_count,
            ),
            color,
        )?;
    } else if was_aborted_by_spiral {
        write_kv(
            writer,
            "sync",
            "aborted by revert-spiral (host untouched)",
            color,
        )?;
    } else {
        write_kv(writer, "sync", "live mode (direct workspace)", color)?;
    }
    if rejected_walker_count > 0 {
        write_warn(
            writer,
            &format!(
                "{rejected_walker_count} file(s) rejected by safe walker (special/oversized/TOCTOU) and not synced."
            ),
            color,
        )?;
    }
    if was_aborted_by_spiral {
        write_warn(
            writer,
            &format!(
                "Session aborted by Revert-Spiral Detector; inspect with `cagebox snapshots list --session {safe_sid}` and `cagebox log --session {safe_sid} --kind spiral_alert`."
            ),
            color,
        )?;
    } else if spiral_count > 0 {
        write_warn(
            writer,
            &format!(
                "{spiral_count} revert-spiral alert(s) triggered during session; inspect with `cagebox log --session {safe_sid} --kind spiral_alert`."
            ),
            color,
        )?;
    }
    for warn in &outcome.enforcement.warnings {
        write_warn(writer, &sanitize_terminal_text(warn), color)?;
    }
    write_kv(
        writer,
        "chain_head",
        &format!(
            "blake3:{} ({} event(s))",
            sanitize_terminal_text(short_hash(&transcript.chain_head_hash)),
            transcript.event_count
        ),
        color,
    )?;
    if policy.snapshot.enabled {
        write_kv(
            writer,
            "rewind_hint",
            &format!("cagebox rewind 0 --session {safe_sid}"),
            color,
        )?;
    }
    write_kv(
        writer,
        "receipt_hint",
        &format!("cagebox receipt {safe_sid} --format markdown"),
        color,
    )?;
    if post_summary.pending_count > 0 {
        write_kv(
            writer,
            "handoff_hint",
            &format!("cagebox handoff list --session {safe_sid}"),
            color,
        )?;
    }

    // Step 12: Deterministic fail-closed exit code contract.
    evaluate_session_exit_contract(
        args.non_interactive,
        post_summary.pending_count,
        was_aborted_by_spiral,
        effective_exit_code,
        bg_err_msg.as_deref(),
    )
}

fn record_first_bg_error(slot: &Arc<Mutex<Option<String>>>, msg: String) {
    if let Ok(mut guard) = slot.lock()
        && guard.is_none()
    {
        *guard = Some(msg);
    }
}

fn build_spiral_seed_manifest(
    pre_manifest: Option<&SnapshotManifest>,
    staged_ws: Option<&cagebox_snapshot::StagedWorkspace>,
    policy: &Policy,
) -> Result<Option<SnapshotManifest>, CliError> {
    let Some(m0) = pre_manifest else {
        return Ok(None);
    };
    let Some(staged) = staged_ws else {
        return Ok(Some(m0.clone()));
    };

    let secret_matcher = WorkspaceSecretMatcher::from_policy(policy)?;
    let omitted: BTreeSet<String> = staged.all_omitted_paths().into_iter().collect();
    let mut filtered = m0.clone();
    filtered
        .entries
        .retain(|rel_path, _| !omitted.contains(rel_path) && !secret_matcher.is_denied(rel_path));
    Ok(Some(filtered))
}

fn spawn_supervisor_bg_thread(
    stop_flag: Arc<AtomicBool>,
    control: ChildControlHandle,
    session_rec: Arc<SessionRecorder>,
    recorded_mcp_pids: Arc<Mutex<HashSet<u32>>>,
    observed_mcp_count: Arc<AtomicUsize>,
    recorder_bg_err: Arc<Mutex<Option<String>>>,
    mut periodic_ctx: Option<PeriodicCheckpointCtx>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut mcp_observer = McpObserver::new();
        let mut last_checkpoint_at = Instant::now();
        let tick = Duration::from_millis(SUPERVISOR_BG_TICK_MS);

        while !stop_flag.load(Ordering::Acquire) {
            if let Some(root_pid) = control.pid() {
                for mcp in mcp_observer.poll(root_pid) {
                    let is_new = {
                        let mut seen = recorded_mcp_pids.lock().unwrap_or_else(|e| e.into_inner());
                        seen.insert(mcp.pid)
                    };
                    if is_new {
                        if let Err(err) = session_rec.record_mcp_process(&mcp) {
                            record_first_bg_error(&recorder_bg_err, err.to_string());
                        } else {
                            observed_mcp_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }

            if let Some(ref mut pctx) = periodic_ctx
                && !control.is_aborted()
                && last_checkpoint_at.elapsed() >= pctx.interval
            {
                last_checkpoint_at = Instant::now();
                let step = pctx.next_step.fetch_add(1, Ordering::SeqCst);
                if let Ok(manifest) = take_snapshot(
                    &pctx.working_dir,
                    &pctx.cas,
                    &pctx.manifests_dir,
                    &pctx.session_id,
                    step,
                    "auto",
                    &pctx.policy,
                ) {
                    let files_changed = pctx
                        .last_manifest
                        .as_ref()
                        .map(|prev| diff_manifests(prev, &manifest).files_changed() as i64)
                        .unwrap_or(0);
                    if let Err(err) = session_rec.record_checkpoint(
                        step,
                        "auto",
                        &manifest.manifest_hash,
                        files_changed,
                    ) {
                        record_first_bg_error(&recorder_bg_err, err.to_string());
                    }
                    pctx.last_manifest = Some(manifest);
                }
            }

            thread::sleep(tick);
        }
    })
}

fn record_quarantined_items_in_recorder(
    session_rec: &SessionRecorder,
    session_id: &str,
    items: &[QuarantineItem],
) -> Result<(), CliError> {
    for item in items {
        session_rec.upsert_quarantine_item(&NewQuarantineItem {
            id: item.id.clone(),
            session_id: session_id.to_string(),
            rel_path: item.rel_path.clone(),
            vector_kind: item.vector_kind.as_str().to_string(),
            severity: item.severity.as_str().to_string(),
            reason: item.reason.clone(),
            blob_hash: item.blob_hash.clone(),
            status: item.status.as_str().to_string(),
            decided_at: item.decided_at.map(|ts| ts.to_rfc3339()),
        })?;
        session_rec.record_event(
            event_kind::QUARANTINE_HOLD,
            &serde_json::json!({
                "id": item.id,
                "rel_path": item.rel_path,
                "mutation_kind": item.mutation_kind.as_str(),
                "vector_kind": item.vector_kind.as_str(),
                "severity": item.severity.as_str(),
                "reason": item.reason,
                "blob_hash": item.blob_hash,
            }),
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_quarantine_review<R: BufRead, W: Write>(
    ws_root: &Path,
    qstore: &QuarantineStore,
    session_rec: &SessionRecorder,
    session_id: &str,
    items: &[QuarantineItem],
    non_interactive: bool,
    color: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(usize, usize, usize), CliError> {
    if items.is_empty() {
        return Ok((0, 0, 0));
    }
    if non_interactive {
        render_non_interactive_quarantine_notice(session_id, items, color, writer)?;
        return Ok((0, 0, items.len()));
    }
    let (approved, rejected) =
        review_quarantine_interactive(ws_root, qstore, session_rec, items, color, reader, writer)?;
    let pending = items.len().saturating_sub(approved + rejected);
    Ok((approved, rejected, pending))
}

fn backup_live_baseline_to_cas(
    ws_root: &Path,
    host_baseline: &WorkspaceManifest,
    cas: &CasStore,
    policy: &Policy,
) -> Result<(), CliError> {
    for (rel_path, entry) in &host_baseline.entries {
        if entry.kind != HandoffEntryKind::File {
            continue;
        }
        if let Some(hash) = entry.hash.as_deref()
            && cas.contains(hash)?
        {
            continue;
        }
        let full_path = join_rel_os(ws_root, rel_path);
        let _ = cas.put_file(&full_path, policy.snapshot.max_file_size_bytes);
    }
    Ok(())
}

/// Safely removes newly created quarantined entries and restores baseline quarantined entries
/// on the host workspace after `--mode live` execution (`CRIT-M3-02`, `EXP-060`).
///
/// Security invariants:
/// - NEVER calls `fs::remove_dir_all` on untrusted host trees.
/// - On Unix, anchors every path traversal to `ws_root` via `openat(O_DIRECTORY | O_NOFOLLOW)`
///   and uses `unlinkat` / `mkdirat` / `symlinkat` + `atomic_write_file_checked`.
/// - On Windows, validates every parent segment against symlinks and `FILE_ATTRIBUTE_REPARSE_POINT`
///   before removing or restoring via `atomic_write_file_checked`.
fn revert_live_quarantined_mutations(
    ws_root: &Path,
    live_report: &LiveQuarantineReport,
    host_baseline: &WorkspaceManifest,
    pre_manifest: Option<&SnapshotManifest>,
    cas: &CasStore,
) -> Result<(), CliError> {
    // 1. Remove newly created quarantined paths (deepest-first), pruning newly created empty
    //    parent directories that were absent from `host_baseline`.
    for raw_rel in &live_report.paths_to_remove_newly_created {
        let rel = validate_rel_path(raw_rel)?;
        safe_remove_entry_in_root(ws_root, &rel)?;

        let mut anc = rel.as_str();
        while let Some((parent, _)) = anc.rsplit_once('/') {
            if host_baseline.entries.contains_key(parent) {
                break;
            }
            if !safe_rmdir_if_empty_in_root(ws_root, parent)? {
                break;
            }
            anc = parent;
        }
    }

    // 2. Revert mutated/deleted/type-swapped baseline entries (shallowest-first).
    for raw_rel in &live_report.paths_to_revert_to_baseline {
        let rel = validate_rel_path(raw_rel)?;
        let Some(base_entry) = host_baseline.entries.get(&rel) else {
            continue;
        };
        let snap_entry = pre_manifest.and_then(|m| m.entries.get(&rel));

        match base_entry.kind {
            HandoffEntryKind::Dir => {
                safe_ensure_dir_in_root(ws_root, &rel, strip_special_mode_bits(base_entry.mode))?;
            }
            HandoffEntryKind::File => {
                // Ensure every parent directory exists cleanly without following symlinks.
                if let Some((parent_rel, _)) = rel.rsplit_once('/') {
                    ensure_parent_dirs_safe(ws_root, parent_rel)?;
                }
                // If agent type-swapped the baseline regular file into a symlink/dir, remove safely.
                safe_remove_non_regular_in_root(ws_root, &rel)?;

                let bytes = load_baseline_file_bytes(&rel, base_entry, snap_entry, cas)?;
                let mode =
                    strip_special_mode_bits(snap_entry.map(|e| e.mode).unwrap_or(base_entry.mode));
                let dest = join_rel_os(ws_root, &rel);
                atomic_write_file_checked(&dest, &bytes, mode, Some(ws_root))?;
            }
            HandoffEntryKind::Symlink => {
                if let Some((parent_rel, _)) = rel.rsplit_once('/') {
                    ensure_parent_dirs_safe(ws_root, parent_rel)?;
                }
                safe_remove_entry_in_root(ws_root, &rel)?;
                let target = snap_entry
                    .and_then(|e| e.symlink_target.as_deref())
                    .or(base_entry.symlink_target.as_deref())
                    .ok_or_else(|| {
                        CliError::Snapshot(SnapshotError::InvalidState(format!(
                            "missing baseline symlink target for '{rel}'"
                        )))
                    })?;
                safe_create_symlink_in_root(ws_root, &rel, target)?;
            }
        }
    }

    Ok(())
}

fn load_baseline_file_bytes(
    rel_path: &str,
    base_entry: &cagebox_handoff::WalkEntry,
    snap_entry: Option<&cagebox_snapshot::ManifestEntry>,
    cas: &CasStore,
) -> Result<Vec<u8>, CliError> {
    if let Some(hash) = snap_entry.and_then(|e| e.blake3.as_deref())
        && cas.contains(hash)?
    {
        return Ok(cas.get_bytes(hash)?);
    }
    if let Some(hash) = base_entry.hash.as_deref()
        && cas.contains(hash)?
    {
        return Ok(cas.get_bytes(hash)?);
    }
    if let Some(cached) = base_entry.cached_bytes.as_ref() {
        return Ok(cached.clone());
    }
    Err(CliError::Snapshot(SnapshotError::InvalidState(format!(
        "cannot revert quarantined live-mode file '{rel_path}': baseline bytes not found in CAS or baseline cache"
    ))))
}

fn join_rel_os(root: &Path, rel_path: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel_path.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

fn ensure_parent_dirs_safe(ws_root: &Path, parent_rel: &str) -> Result<(), CliError> {
    let mut prefix = String::new();
    for seg in parent_rel.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        safe_ensure_dir_in_root(ws_root, &prefix, 0o755)?;
    }
    Ok(())
}

#[cfg(unix)]
mod unix_anchored {
    use crate::error::CliError;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    #[allow(clippy::unnecessary_cast)]
    fn to_libc_mode(mode: u32) -> libc::mode_t {
        (mode & 0o0777) as libc::mode_t
    }

    fn open_root_dirfd(root: &Path) -> Result<OwnedFd, CliError> {
        let root_c = CString::new(root.as_os_str().as_bytes()).map_err(|_| {
            CliError::InvalidArgument(format!("root path '{}' contains NUL", root.display()))
        })?;
        // SAFETY: `root_c` is a valid NUL-terminated path.
        let fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(CliError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a newly opened valid descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn open_parent_dirfd(
        root: &Path,
        rel_path: &str,
        create_missing: bool,
    ) -> Result<Option<(OwnedFd, CString)>, CliError> {
        let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        let Some((leaf, parents)) = segs.split_last() else {
            return Err(CliError::InvalidArgument(format!(
                "empty relative path '{rel_path}'"
            )));
        };

        let mut dir_fd = open_root_dirfd(root)?;
        for seg in parents {
            let c_seg = CString::new(*seg).map_err(|_| {
                CliError::InvalidArgument(format!("path segment in '{rel_path}' contains NUL"))
            })?;
            // SAFETY: `dir_fd` is valid and `c_seg` is NUL-terminated.
            let mut next_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    if !create_missing {
                        return Ok(None);
                    }
                    // SAFETY: `dir_fd` is a verified anchored directory fd.
                    let mk = unsafe {
                        libc::mkdirat(dir_fd.as_raw_fd(), c_seg.as_ptr(), to_libc_mode(0o755))
                    };
                    if mk != 0 {
                        let mk_err = io::Error::last_os_error();
                        if mk_err.raw_os_error() != Some(libc::EEXIST) {
                            return Err(CliError::Io(mk_err));
                        }
                    }
                    next_fd = unsafe {
                        libc::openat(
                            dir_fd.as_raw_fd(),
                            c_seg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if next_fd < 0 {
                        return Err(CliError::Io(io::Error::last_os_error()));
                    }
                } else {
                    return Err(CliError::Io(err));
                }
            }
            // SAFETY: `next_fd` is a newly opened valid descriptor.
            dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
        }

        let c_leaf = CString::new(*leaf).map_err(|_| {
            CliError::InvalidArgument(format!("leaf segment in '{rel_path}' contains NUL"))
        })?;
        Ok(Some((dir_fd, c_leaf)))
    }

    fn fstatat_leaf(parent_fd: &OwnedFd, leaf: &CString) -> Result<Option<libc::stat>, CliError> {
        // SAFETY: `libc::stat` is POD and valid when zeroed.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                leaf.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(CliError::Io(err));
        }
        Ok(Some(st))
    }

    pub(super) fn safe_remove_entry_in_root(
        ws_root: &Path,
        rel_path: &str,
    ) -> Result<(), CliError> {
        let Some((parent_fd, leaf)) = open_parent_dirfd(ws_root, rel_path, false)? else {
            return Ok(());
        };
        let Some(st) = fstatat_leaf(&parent_fd, &leaf)? else {
            return Ok(());
        };
        let flags = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // SAFETY: `parent_fd` is a verified anchored dirfd and `leaf` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), flags) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENOENT) | Some(libc::ENOTEMPTY) | Some(libc::EEXIST)
            ) {
                return Err(CliError::Io(err));
            }
        }
        Ok(())
    }

    pub(super) fn safe_remove_non_regular_in_root(
        ws_root: &Path,
        rel_path: &str,
    ) -> Result<(), CliError> {
        let Some((parent_fd, leaf)) = open_parent_dirfd(ws_root, rel_path, false)? else {
            return Ok(());
        };
        let Some(st) = fstatat_leaf(&parent_fd, &leaf)? else {
            return Ok(());
        };
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFREG {
            return Ok(());
        }
        let flags = if ftype == libc::S_IFDIR {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), flags) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(CliError::Io(err));
            }
        }
        Ok(())
    }

    pub(super) fn safe_rmdir_if_empty_in_root(
        ws_root: &Path,
        rel_path: &str,
    ) -> Result<bool, CliError> {
        let Some((parent_fd, leaf)) = open_parent_dirfd(ws_root, rel_path, false)? else {
            return Ok(false);
        };
        let Some(st) = fstatat_leaf(&parent_fd, &leaf)? else {
            return Ok(false);
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok(false);
        }
        let rc =
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTEMPTY) | Some(libc::EEXIST) | Some(libc::ENOENT)
        ) {
            return Ok(false);
        }
        Err(CliError::Io(err))
    }

    pub(super) fn safe_ensure_dir_in_root(
        ws_root: &Path,
        rel_path: &str,
        mode: u32,
    ) -> Result<(), CliError> {
        let Some((parent_fd, leaf)) = open_parent_dirfd(ws_root, rel_path, true)? else {
            return Ok(());
        };
        if let Some(st) = fstatat_leaf(&parent_fd, &leaf)? {
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                return Ok(());
            }
            // Replace conflicting file/symlink safely via `unlinkat`.
            let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf.as_ptr(), 0) };
            if rc != 0 {
                return Err(CliError::Io(io::Error::last_os_error()));
            }
        }
        let effective_mode = if mode == 0 { 0o755 } else { mode };
        let rc = unsafe {
            libc::mkdirat(
                parent_fd.as_raw_fd(),
                leaf.as_ptr(),
                to_libc_mode(effective_mode),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(CliError::Io(err));
            }
            let st = fstatat_leaf(&parent_fd, &leaf)?.ok_or_else(|| CliError::Io(err))?;
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return Err(CliError::InvalidArgument(format!(
                    "expected directory at '{rel_path}' during live revert"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn safe_create_symlink_in_root(
        ws_root: &Path,
        rel_path: &str,
        target: &str,
    ) -> Result<(), CliError> {
        let Some((parent_fd, leaf)) = open_parent_dirfd(ws_root, rel_path, true)? else {
            return Ok(());
        };
        let c_target = CString::new(target).map_err(|_| {
            CliError::InvalidArgument(format!("symlink target for '{rel_path}' contains NUL"))
        })?;
        // SAFETY: `parent_fd` is a verified anchored directory fd and strings are NUL-terminated.
        let rc =
            unsafe { libc::symlinkat(c_target.as_ptr(), parent_fd.as_raw_fd(), leaf.as_ptr()) };
        if rc != 0 {
            return Err(CliError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(unix)]
use unix_anchored::{
    safe_create_symlink_in_root, safe_ensure_dir_in_root, safe_remove_entry_in_root,
    safe_remove_non_regular_in_root, safe_rmdir_if_empty_in_root,
};

#[cfg(not(unix))]
fn verify_non_unix_parents(ws_root: &Path, rel_path: &str) -> Result<Option<PathBuf>, CliError> {
    let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    let Some((leaf, parents)) = segs.split_last() else {
        return Err(CliError::InvalidArgument(format!(
            "empty relative path '{rel_path}'"
        )));
    };
    let mut cur = ws_root.to_path_buf();
    for seg in parents {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CliError::Io(e)),
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err(CliError::InvalidArgument(format!(
                "refusing to traverse symlink/reparse parent '{}'",
                cur.display()
            )));
        }
    }
    cur.push(leaf);
    Ok(Some(cur))
}

#[cfg(not(unix))]
fn safe_remove_entry_in_root(ws_root: &Path, rel_path: &str) -> Result<(), CliError> {
    let Some(dest) = verify_non_unix_parents(ws_root, rel_path)? else {
        return Ok(());
    };
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::Io(e)),
    };
    if is_symlink_or_reparse(&meta) {
        if meta.is_dir() {
            let _ = fs::remove_dir(&dest);
        } else {
            let _ = fs::remove_file(&dest);
        }
        return Ok(());
    }
    if meta.is_dir() {
        let _ = fs::remove_dir(&dest);
        return Ok(());
    }
    if meta.permissions().readonly() {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(&dest, perms);
    }
    match fs::remove_file(&dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::Io(e)),
    }
}

#[cfg(not(unix))]
fn safe_remove_non_regular_in_root(ws_root: &Path, rel_path: &str) -> Result<(), CliError> {
    let Some(dest) = verify_non_unix_parents(ws_root, rel_path)? else {
        return Ok(());
    };
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::Io(e)),
    };
    if !is_symlink_or_reparse(&meta) && meta.file_type().is_file() {
        return Ok(());
    }
    safe_remove_entry_in_root(ws_root, rel_path)
}

#[cfg(not(unix))]
fn safe_rmdir_if_empty_in_root(ws_root: &Path, rel_path: &str) -> Result<bool, CliError> {
    let Some(dest) = verify_non_unix_parents(ws_root, rel_path)? else {
        return Ok(false);
    };
    let meta = match fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(CliError::Io(e)),
    };
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Ok(false);
    }
    match fs::remove_dir(&dest) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(not(unix))]
fn safe_ensure_dir_in_root(ws_root: &Path, rel_path: &str, _mode: u32) -> Result<(), CliError> {
    let segs: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
    let Some((leaf, parents)) = segs.split_last() else {
        return Ok(());
    };
    let mut cur = ws_root.to_path_buf();
    for seg in parents {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(CliError::InvalidArgument(format!(
                        "refusing to traverse symlink/reparse parent '{}'",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
            }
            Err(e) => return Err(CliError::Io(e)),
        }
    }
    cur.push(leaf);
    match fs::symlink_metadata(&cur) {
        Ok(meta) => {
            if !is_symlink_or_reparse(&meta) && meta.is_dir() {
                return Ok(());
            }
            safe_remove_entry_in_root(ws_root, rel_path)?;
            fs::create_dir(&cur)?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&cur)?;
            Ok(())
        }
        Err(e) => Err(CliError::Io(e)),
    }
}

#[cfg(not(unix))]
fn safe_create_symlink_in_root(
    ws_root: &Path,
    rel_path: &str,
    target: &str,
) -> Result<(), CliError> {
    if let Some((parent_rel, _)) = rel_path.rsplit_once('/') {
        ensure_parent_dirs_safe(ws_root, parent_rel)?;
    }
    let Some(dest) = verify_non_unix_parents(ws_root, rel_path)? else {
        return Err(CliError::InvalidArgument(format!(
            "parent missing for symlink '{rel_path}'"
        )));
    };
    #[cfg(windows)]
    {
        let win_target = target.replace('/', "\\");
        let target_is_dir = dest
            .parent()
            .map(|p| p.join(&win_target).is_dir())
            .unwrap_or(false);
        if target_is_dir {
            std::os::windows::fs::symlink_dir(&win_target, &dest)?;
        } else {
            std::os::windows::fs::symlink_file(&win_target, &dest)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (dest, target);
        Err(CliError::InvalidArgument(
            "symlinks are not supported on this platform".into(),
        ))
    }
}

fn preflight_os_enforcement(
    policy: &Policy,
    args: &RunArgs,
) -> Result<EnforcementReport, CliError> {
    #[cfg(target_os = "linux")]
    {
        use cagebox_policy::EnforcementTier;
        use cagebox_sandbox_linux::{LinuxSandboxError, probe_capabilities};
        use std::io::IsTerminal;

        let caps = probe_capabilities();
        let abi = caps.landlock_abi.ok_or_else(|| {
            CliError::LinuxSandbox(LinuxSandboxError::LandlockUnavailable(
                "kernel does not support Landlock LSM (SYS_landlock_create_ruleset failed)".into(),
            ))
        })?;
        if abi < policy.linux.min_landlock_abi {
            return Err(CliError::LinuxSandbox(
                LinuxSandboxError::LandlockAbiTooLow {
                    detected: abi,
                    required: policy.linux.min_landlock_abi,
                },
            ));
        }
        if policy.linux.enable_seccomp && !caps.seccomp_available {
            return Err(CliError::LinuxSandbox(LinuxSandboxError::SeccompFailed(
                "seccomp-bpf is not available on this kernel".into(),
            )));
        }

        let tier = if caps.userns_available {
            EnforcementTier::LinuxTier1
        } else {
            EnforcementTier::LinuxTier2
        };

        if tier == EnforcementTier::LinuxTier2 {
            if policy.linux.strict_netns {
                return Err(CliError::LinuxSandbox(
                    LinuxSandboxError::UsernsUnavailable(caps.userns_error.clone().unwrap_or_else(
                        || {
                            "linux.strict_netns = true forbids Tier 2 fallback without network namespaces"
                                .into()
                        },
                    )),
                ));
            }
            if policy.workspace.isolation == IsolationMode::Live && !args.allow_degraded_live {
                return Err(CliError::LinuxSandbox(
                    LinuxSandboxError::LiveModeRequiresMountNs,
                ));
            }
            if abi < 4 && !args.allow_no_net_enforce {
                return Err(CliError::LinuxSandbox(
                    LinuxSandboxError::Tier2RequiresLandlockV4 { detected: abi },
                ));
            }
        }

        let seccomp_active = policy.linux.enable_seccomp;
        let pty_isolated = policy.workspace.isolate_pty && io::stdin().is_terminal();
        let mut guarantees = vec![format!("Landlock ABI v{abi} filesystem allowlist")];
        let mut gaps = Vec::new();
        let mut warnings = Vec::new();

        if tier == EnforcementTier::LinuxTier1 {
            guarantees.push(
                "CLONE_NEWUSER + CLONE_NEWNET (SCM_RIGHTS proxy bridge) + CLONE_NEWNS + CLONE_NEWPID"
                    .into(),
            );
        } else {
            warnings.push(
                "Running in Linux Tier 2 fallback (without unprivileged user namespaces).".into(),
            );
            if abi >= 4 {
                guarantees
                    .push("Landlock ABI >= v4 TCP connect/bind restriction + subreaper".into());
                if policy.network.allow_loopback_bind_tier2 {
                    gaps.push(
                        "allow_loopback_bind_tier2 = true disables Landlock BIND_TCP enforcement"
                            .into(),
                    );
                    warnings.push("allow_loopback_bind_tier2 = true enabled".into());
                }
            } else {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v4) cannot enforce TCP rules (--allow-no-net-enforce)"
                ));
                warnings.push("--allow-no-net-enforce enabled on Landlock ABI < 4".into());
            }
            if abi < 9 && !(policy.linux.strict_unix_sockets_tier2 && seccomp_active) {
                gaps.push(format!(
                    "Landlock ABI v{abi} (< v9) does not mediate pathname Unix domain sockets"
                ));
            }
        }
        if policy.workspace.isolation == IsolationMode::Live {
            warnings.push(
                "Workspace running in 'live' mode: concurrent host processes may observe mutations before post-session Quarantine Gate."
                    .into(),
            );
        }
        if policy.workspace.agent_state_mode == AgentStateMode::HostRw {
            warnings.push(
                "agent_state_mode = 'host_rw': agent has direct write access to host agent config paths."
                    .into(),
            );
        }

        Ok(EnforcementReport {
            tier,
            os: "linux".into(),
            kernel_info: caps.kernel_release,
            landlock_abi: Some(abi),
            seccomp_active,
            userns_active: tier == EnforcementTier::LinuxTier1,
            netns_active: tier == EnforcementTier::LinuxTier1,
            pidns_active: tier == EnforcementTier::LinuxTier1,
            pty_isolated,
            guarantees,
            gaps,
            warnings,
        })
    }

    #[cfg(target_os = "macos")]
    {
        use cagebox_policy::EnforcementTier;
        use cagebox_sandbox_macos::{MacosSandboxError, probe_capabilities};

        let _ = args;
        let caps = probe_capabilities();
        if !caps.sandbox_exec_available {
            return Err(CliError::MacosSandbox(
                MacosSandboxError::SandboxExecNotFound,
            ));
        }
        if policy.macos.fail_on_nested_sandbox && caps.nested_sandbox_detected {
            return Err(CliError::MacosSandbox(
                MacosSandboxError::NestedSandboxDetected,
            ));
        }

        let mut warnings = caps.warnings;
        if policy.workspace.isolation == IsolationMode::Live {
            warnings.push(
                "Workspace running in 'live' mode: concurrent host processes may observe mutations before post-session Quarantine Gate."
                    .into(),
            );
        }
        if policy.workspace.agent_state_mode == AgentStateMode::HostRw {
            warnings.push(
                "agent_state_mode = 'host_rw': agent has direct write access to host agent config paths."
                    .into(),
            );
        }

        Ok(EnforcementReport {
            tier: EnforcementTier::MacosSeatbelt,
            os: "macos".into(),
            kernel_info: caps.kernel_info,
            landlock_abi: None,
            seccomp_active: false,
            userns_active: false,
            netns_active: false,
            pidns_active: false,
            pty_isolated: policy.workspace.isolate_pty,
            guarantees: vec![
                "macOS Seatbelt (sandbox-exec -f) with (deny default), APFS firmlink guard, and loopback proxy confinement"
                    .into(),
            ],
            gaps: vec![
                "Apple deprecates /usr/bin/sandbox-exec; double-fork setsid daemons can escape PGID reap (while remaining Seatbelt-confined)."
                    .into(),
            ],
            warnings,
        })
    }

    #[cfg(windows)]
    {
        crate::windows_sandbox::check_windows_audit_opt_in(policy, args.allow_audit_only)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (policy, args);
        Err(CliError::InvalidArgument(
            "unsupported operating system for native CageBox sandbox backend".into(),
        ))
    }
}

fn execute_sandbox_backend(
    spec: &SandboxSpec,
    args: &RunArgs,
    base_state_dir: &Path,
    proxy_sink: ProxyEventSink,
    control: &ChildControlHandle,
) -> Result<SandboxOutcome, CliError> {
    #[cfg(target_os = "linux")]
    {
        let _ = (args, base_state_dir);
        cagebox_sandbox_linux::run_sandboxed(
            spec,
            cagebox_sandbox_linux::LinuxSandboxOptions {
                control: Some(control.clone()),
                ..Default::default()
            },
            Some(proxy_sink),
        )
        .map_err(CliError::from)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = args;
        // Pass ONLY `<base_state_dir>/projects` as the Seatbelt denied state_dir (protecting
        // recorder.db, cas/, snapshots/, quarantine/, and handoff.lock for every project).
        // Under `(deny default)`, sibling sessions in `staging/` and `agent-home/` are ALREADY
        // denied, whereas denying `base_state_dir` itself would override the explicit allow rules
        // for this session's `staging/<sid>`, `staging/<sid>-tmp`, and `agent-home/<sid>`.
        let projects_state_dir = base_state_dir.join("projects");
        cagebox_sandbox_macos::run_sandboxed_with_control(
            spec,
            Some(&projects_state_dir),
            Some(proxy_sink),
            Some(control.clone()),
        )
        .map_err(CliError::from)
    }

    #[cfg(windows)]
    {
        let _ = base_state_dir;
        crate::windows_sandbox::run_windows_audit_sandbox_with_control(
            spec,
            args.allow_audit_only,
            Some(proxy_sink),
            Some(control.clone()),
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (spec, args, base_state_dir, proxy_sink, control);
        Err(CliError::InvalidArgument(
            "unsupported operating system for native CageBox sandbox backend".into(),
        ))
    }
}

fn create_private_session_dir(dir: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CliError::InvalidArgument(format!(
                "session temp directory '{}' is not a real directory",
                dir.display()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        fs::create_dir(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err(CliError::InvalidArgument(format!(
                "session temp directory '{}' is not a real directory",
                dir.display()
            )));
        }
        Ok(())
    }
}

fn print_spiral_alert_banner(alert: &SpiralAlert, session_id: &str, color: bool) {
    let mut err = io::stderr();
    let detail = match &alert.kind {
        SpiralKind::Oscillation { occurrences, .. } => {
            format!("oscillation detected ({occurrences} repeats)")
        }
        SpiralKind::ExcessiveChurn {
            edits_in_window,
            window_secs,
        } => format!("excessive churn ({edits_in_window} edits in {window_secs}s)"),
    };
    let action_badge = match alert.action {
        SpiralAction::Warn => "[WARN]",
        SpiralAction::Pause => "[PAUSE]",
        SpiralAction::Abort => "[ABORT]",
    };
    let safe_path = sanitize_terminal_text(&alert.rel_path);
    let safe_sid = sanitize_terminal_text(session_id);
    if color {
        let _ = writeln!(
            err,
            "{} {} Revert-spiral on '{}' ({detail}). Recover safely with: cagebox rewind {} --session {safe_sid}",
            "[SPIRAL ALERT]".red().bold(),
            action_badge.yellow().bold(),
            safe_path.bold(),
            alert.suggested_rewind_step
        );
    } else {
        let _ = writeln!(
            err,
            "[SPIRAL ALERT] {action_badge} Revert-spiral on '{safe_path}' ({detail}). Recover safely with: cagebox rewind {} --session {safe_sid}",
            alert.suggested_rewind_step
        );
    }
}

fn render_non_interactive_quarantine_notice<W: Write>(
    session_id: &str,
    items: &[QuarantineItem],
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    writeln!(writer)?;
    write_warn(
        writer,
        &format!(
            "Trust-Handoff Quarantine Gate held {} item(s) in PENDING state (--non-interactive):",
            items.len()
        ),
        color,
    )?;
    for item in items {
        let sev = format_severity_badge_with_color(item.severity, color);
        let safe_id = sanitize_terminal_text(&item.id);
        let safe_path = sanitize_terminal_text(&item.rel_path);
        let safe_reason = sanitize_terminal_text(&item.reason);
        writeln!(
            writer,
            "  {sev} {safe_id}  {safe_path} ({}, {}) — {safe_reason}",
            item.mutation_kind, item.vector_kind
        )?;
    }
    writeln!(
        writer,
        "  Run `cagebox handoff list --session {}` to inspect diffs and approve/reject.",
        sanitize_terminal_text(session_id)
    )?;
    Ok(())
}

fn review_quarantine_interactive<R: BufRead, W: Write>(
    workspace_root: &Path,
    qstore: &QuarantineStore,
    session_rec: &SessionRecorder,
    items: &[QuarantineItem],
    color: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(usize, usize), CliError> {
    writeln!(writer)?;
    write_header(
        writer,
        &format!(
            "Trust-Handoff Quarantine Review — {} item(s) require explicit decision",
            items.len()
        ),
        color,
    )?;

    let mut approved = 0usize;
    let mut rejected = 0usize;

    for (idx, item) in items.iter().enumerate() {
        writeln!(
            writer,
            "\nItem {}/{} — {} ({})",
            idx + 1,
            items.len(),
            sanitize_terminal_text(&item.rel_path),
            sanitize_terminal_text(&item.id)
        )?;

        let blob = qstore.read_blob(&item.id)?;
        let before_bytes = read_host_preview_bytes(workspace_root, item);
        let after_bytes = if item.mutation_kind == MutationKind::Deleted {
            None
        } else {
            Some(blob.as_slice())
        };
        let diff = render_quarantine_diff(item, before_bytes.as_deref(), after_bytes, color);
        write!(writer, "{diff}")?;

        match prompt_quarantine_decision(reader, writer)? {
            PromptDecision::Approve => match qstore.approve(&item.id, workspace_root) {
                Ok(decided) => {
                    let decided_at = decided.decided_at.map(|ts| ts.to_rfc3339());
                    let _ = session_rec.update_quarantine_status(
                        &decided.id,
                        decided.status.as_str(),
                        decided_at.as_deref(),
                    )?;
                    session_rec.record_event(
                        event_kind::QUARANTINE_APPROVE,
                        &serde_json::json!({
                            "id": decided.id,
                            "rel_path": decided.rel_path,
                            "blob_hash": decided.blob_hash,
                        }),
                    )?;
                    write_ok(
                        writer,
                        &format!(
                            "Approved {} -> {} (blake3:{})",
                            sanitize_terminal_text(&decided.id),
                            sanitize_terminal_text(&decided.rel_path),
                            sanitize_terminal_text(short_hash(&decided.blob_hash))
                        ),
                        color,
                    )?;
                    approved += 1;
                }
                Err(err) => {
                    write_warn(
                        writer,
                        &format!(
                            "Could not approve {} ({}); leaving PENDING (use `cagebox handoff approve {} --allow-drift` if intentional).",
                            sanitize_terminal_text(&item.id),
                            sanitize_terminal_text(&err.to_string()),
                            sanitize_terminal_text(&item.id)
                        ),
                        color,
                    )?;
                }
            },
            PromptDecision::Reject => {
                let decided = qstore.reject(&item.id)?;
                let decided_at = decided.decided_at.map(|ts| ts.to_rfc3339());
                let _ = session_rec.update_quarantine_status(
                    &decided.id,
                    decided.status.as_str(),
                    decided_at.as_deref(),
                )?;
                session_rec.record_event(
                    event_kind::QUARANTINE_REJECT,
                    &serde_json::json!({
                        "id": decided.id,
                        "rel_path": decided.rel_path,
                        "blob_hash": decided.blob_hash,
                    }),
                )?;
                write_ok(
                    writer,
                    &format!(
                        "Rejected {} ({}) — host untouched",
                        sanitize_terminal_text(&decided.id),
                        sanitize_terminal_text(&decided.rel_path)
                    ),
                    color,
                )?;
                rejected += 1;
            }
            PromptDecision::Defer => {
                writeln!(
                    writer,
                    "  Deferred {} (remains PENDING).",
                    sanitize_terminal_text(&item.id)
                )?;
            }
            PromptDecision::Quit => {
                writeln!(
                    writer,
                    "  Stopped interactive review; remaining item(s) remain PENDING."
                )?;
                break;
            }
        }
    }

    Ok((approved, rejected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cagebox_snapshot::sibling_pid_marker_path;
    use tempfile::tempdir;

    /// `EXP-078` (`LOW-M3-03`): Registering `cleanup_guard.tmpdir` immediately after
    /// `create_private_session_dir` ensures partial init failure (e.g., failing
    /// `write_supervisor_pid_marker`) NEVER leaks `staging/<session>-tmp`.
    #[test]
    fn exp_078_session_cleanup_guard_removes_tmpdir_on_pid_marker_failure() {
        let dir = tempdir().unwrap();
        let tmpdir = dir.path().join("sess-partial-tmp");
        let blocker_marker = sibling_pid_marker_path(&tmpdir).unwrap();

        // Plant a directory at the sibling `.supervisor.pid` marker path so
        // `write_supervisor_pid_marker(&tmpdir)` deterministically fails.
        fs::create_dir_all(&blocker_marker).unwrap();

        let init_result: Result<(), CliError> = (|| {
            let mut guard = SessionCleanupGuard::new();
            create_private_session_dir(&tmpdir)?;
            guard.tmpdir = Some(tmpdir.clone());
            assert!(tmpdir.is_dir(), "session tmpdir should exist before error");
            let _ = write_supervisor_pid_marker(&tmpdir)?;
            Ok(())
        })();

        assert!(
            init_result.is_err(),
            "write_supervisor_pid_marker must fail when marker path is a directory"
        );
        assert!(
            !tmpdir.exists(),
            "EXP-078: SessionCleanupGuard must remove session tmpdir even if PID marker write fails"
        );
    }
}
