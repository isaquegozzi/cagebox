use cagebox_cli::cli::{
    Cli, Commands, HandoffArgs, HandoffCommand, LogArgs, PresetCommand, ReceiptCommand,
    ReceiptFormat, SnapshotsArgs, SnapshotsCommand,
};
use cagebox_cli::commands::doctor::run_doctor_in;
use cagebox_cli::commands::handoff::run_handoff_in;
use cagebox_cli::commands::init::run_init_in;
use cagebox_cli::commands::log::run_log_in;
use cagebox_cli::commands::preset::run_preset_to;
use cagebox_cli::commands::run::evaluate_session_exit_contract;
use cagebox_cli::commands::snapshots::run_snapshots_in;
use cagebox_cli::context::load_effective_policy;
use cagebox_cli::error::CliError;
use cagebox_cli::ui::{
    PromptDecision, colors_enabled_with, format_severity_badge_with_color,
    format_tier_badge_with_color, prompt_quarantine_decision, write_err,
};
use cagebox_cli::windows_sandbox::{
    build_windows_command_line, build_windows_env_block, check_windows_audit_opt_in,
    quote_windows_arg, run_windows_audit_sandbox,
};
use cagebox_handoff::{
    EXIT_CODE_QUARANTINE_PENDING, EntryKind, HandoffError, MutationKind, QuarantineHoldRequest,
    QuarantineStore, Severity, VectorKind, WalkOptions, evaluate_and_sync_with_held_lock,
    walk_workspace,
};
use cagebox_policy::{
    AgentStateMode, EnforcementReport, EnforcementTier, IsolationMode, Policy, ResolvedPaths,
    SandboxSpec,
};
use cagebox_snapshot::{
    CasStore, EventRecord, FlightRecorder, NewQuarantineItem, NewSessionSpec, ProjectStatePaths,
    event_kind, take_snapshot, write_supervisor_pid_marker_with_pid,
};
use clap::Parser;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn sample_enforcement_report() -> EnforcementReport {
    EnforcementReport {
        tier: EnforcementTier::LinuxTier1,
        os: std::env::consts::OS.to_string(),
        kernel_info: "test-kernel".to_string(),
        landlock_abi: Some(5),
        seccomp_active: true,
        userns_active: true,
        netns_active: true,
        pidns_active: true,
        pty_isolated: true,
        guarantees: vec!["test".into()],
        gaps: vec![],
        warnings: vec![],
    }
}

fn sample_sandbox_spec(ws: &std::path::Path, tmp: &std::path::Path, policy: Policy) -> SandboxSpec {
    SandboxSpec {
        session_id: "sess-win-test".into(),
        command: "cmd.exe".into(),
        args: vec!["/C".into(), "exit".into(), "0".into()],
        working_dir: ws.to_path_buf(),
        session_tmpdir: tmp.to_path_buf(),
        agent_home_dir: None,
        env: BTreeMap::new(),
        resolved_paths: ResolvedPaths {
            workspace_root: ws.to_path_buf(),
            hard_deny_paths: vec![],
            read_only_paths: vec![],
            read_write_paths: vec![],
            seed_ro_paths: vec![],
        },
        proxy_port: 0,
        policy,
        allow_degraded_live: false,
        allow_no_net_enforce: false,
    }
}

// ============================================================================
// EXP-024: Windows Audit-Only Fail-Closed Opt-In Gate & Honest Disclosure
// ============================================================================

#[test]
fn exp_024_windows_audit_opt_in_fails_closed_by_default() {
    let policy = Policy::default();
    assert!(!policy.windows.allow_audit_only_mode);

    let err = check_windows_audit_opt_in(&policy, false)
        .expect_err("default policy without --allow-audit-only must fail closed");
    assert!(matches!(err, CliError::AuditOnlyOptInRequired));
    let msg = err.to_string();
    assert!(msg.contains("Audit + Proxy + Win32 Job Object"));
    assert!(msg.contains("allow_audit_only_mode"));
    assert!(msg.contains("--allow-audit-only"));
    assert_eq!(err.exit_code(), 1);
}

#[test]
fn exp_024_windows_audit_opt_in_accepts_policy_or_cli_flag_with_honest_warnings() {
    // 1. Policy opt-in
    let mut policy = Policy::default();
    policy.windows.allow_audit_only_mode = true;
    let report = check_windows_audit_opt_in(&policy, false).unwrap();
    assert_eq!(report.tier, EnforcementTier::WindowsAudit);
    assert_eq!(report.os, "windows");
    assert!(!report.seccomp_active);
    assert!(!report.userns_active);
    assert!(!report.netns_active);
    assert!(!report.pidns_active);
    assert!(!report.pty_isolated);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("NO kernel-level filesystem or raw-socket deny enforcement"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("KILL_ON_JOB_CLOSE"))
    );

    // 2. CLI flag opt-in with live + host_rw extra honest warnings
    let mut policy_cli = Policy::default();
    policy_cli.workspace.isolation = IsolationMode::Live;
    policy_cli.workspace.agent_state_mode = AgentStateMode::HostRw;
    policy_cli.workspace.allow_host_agent_config_write = true;
    let report_cli = check_windows_audit_opt_in(&policy_cli, true).unwrap();
    assert_eq!(report_cli.tier, EnforcementTier::WindowsAudit);
    assert!(report_cli.warnings.iter().any(|w| w.contains("'live'")));
    assert!(report_cli.warnings.iter().any(|w| w.contains("'host_rw'")));
    assert!(
        report_cli
            .warnings
            .iter()
            .any(|w| w.contains("--allow-audit-only"))
    );
}

#[cfg(not(windows))]
#[test]
fn exp_024_run_windows_audit_sandbox_rejects_non_windows_host() {
    let dir = tempdir().unwrap();
    let mut policy = Policy::default();
    policy.windows.allow_audit_only_mode = true;
    let spec = sample_sandbox_spec(dir.path(), dir.path(), policy);

    let err = run_windows_audit_sandbox(&spec, true, None).unwrap_err();
    assert!(matches!(err, CliError::InvalidArgument(_)));
    assert!(err.to_string().contains("only supported on Windows"));
}

#[cfg(windows)]
#[test]
fn exp_024_windows_job_object_executes_and_reaps_grandchild_process() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let tmp = dir.path().join("tmp");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&tmp).unwrap();

    // Fail-closed check through run_windows_audit_sandbox
    let blocked_spec = sample_sandbox_spec(&ws, &tmp, Policy::default());
    let blocked_err = run_windows_audit_sandbox(&blocked_spec, false, None).unwrap_err();
    assert!(matches!(blocked_err, CliError::AuditOnlyOptInRequired));

    // Real Win32 Job Object execution: spawn a grandchild sleeper via CreateProcess
    // (`UseShellExecute = $false`), record its PID, and exit parent immediately.
    let pid_file = ws.join("grandchild.pid");
    let escaped_pid_path = pid_file.display().to_string().replace('\'', "''");
    let script = format!(
        "$psi = New-Object System.Diagnostics.ProcessStartInfo; \
         $psi.FileName = 'powershell.exe'; \
         $psi.Arguments = '-NoProfile -Command \"Start-Sleep -Seconds 30\"'; \
         $psi.UseShellExecute = $false; \
         $p = [System.Diagnostics.Process]::Start($psi); \
         Set-Content -Path '{escaped_pid_path}' -Value $p.Id -NoNewline; \
         exit 0"
    );
    let mut policy = Policy::default();
    policy.windows.allow_audit_only_mode = true;
    let mut spec = sample_sandbox_spec(&ws, &tmp, policy);
    spec.command = "powershell.exe".into();
    spec.args = vec!["-NoProfile".into(), "-Command".into(), script];

    let outcome = run_windows_audit_sandbox(&spec, false, None).unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.enforcement.tier, EnforcementTier::WindowsAudit);

    let raw_pid = fs::read_to_string(&pid_file).expect("grandchild pid file written");
    let grandchild_pid: u32 = raw_pid.trim().parse().expect("valid u32 pid");

    // Allow kernel a brief window to finalize process termination after Job Object close.
    let mut reaped = false;
    for _ in 0..20 {
        if !cagebox_snapshot::is_pid_alive(grandchild_pid) {
            reaped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        reaped,
        "Win32 Job Object (KILL_ON_JOB_CLOSE) must reap background grandchild PID {grandchild_pid}"
    );
}

// ============================================================================
// Error Exit Codes & UI Helpers
// ============================================================================

#[test]
fn cli_error_exit_codes_match_contract() {
    assert_eq!(
        CliError::QuarantinePending { count: 2 }.exit_code(),
        EXIT_CODE_QUARANTINE_PENDING
    );
    assert_eq!(CliError::QuarantinePending { count: 1 }.exit_code(), 42);
    assert_eq!(CliError::CommandFailed(130).exit_code(), 130);
    assert_eq!(CliError::CommandFailed(0).exit_code(), 1);
    assert_eq!(CliError::InvalidArgument("bad".into()).exit_code(), 2);
    assert_eq!(CliError::NotFound("missing".into()).exit_code(), 1);
    assert_eq!(CliError::AuditOnlyOptInRequired.exit_code(), 1);
}

#[test]
fn ui_colors_badges_and_interactive_prompt_parser() {
    assert!(!colors_enabled_with(Some(true), Some(true), true));
    assert!(colors_enabled_with(Some(false), Some(true), false));
    assert!(colors_enabled_with(None, None, true));
    assert!(!colors_enabled_with(None, None, false));

    assert_eq!(
        format_tier_badge_with_color(EnforcementTier::LinuxTier1, false),
        "[LINUX-TIER1]"
    );
    assert_eq!(
        format_tier_badge_with_color(EnforcementTier::WindowsAudit, false),
        "[WINDOWS-AUDIT]"
    );
    assert!(format_tier_badge_with_color(EnforcementTier::MacosSeatbelt, true).contains("\x1b["));

    assert_eq!(
        format_severity_badge_with_color(Severity::Critical, false),
        "[CRITICAL]"
    );
    assert_eq!(
        format_severity_badge_with_color(Severity::High, false),
        "[HIGH]"
    );
    assert!(format_severity_badge_with_color(Severity::Medium, true).contains("\x1b["));

    let cases: &[(&str, PromptDecision)] = &[
        ("a\n", PromptDecision::Approve),
        ("APPROVE\n", PromptDecision::Approve),
        ("  aprovar \n", PromptDecision::Approve),
        ("r\n", PromptDecision::Reject),
        ("reject\n", PromptDecision::Reject),
        ("Rejeitar\n", PromptDecision::Reject),
        ("d\n", PromptDecision::Defer),
        ("defer\n", PromptDecision::Defer),
        ("deferir\n", PromptDecision::Defer),
        ("q\n", PromptDecision::Quit),
        ("quit\n", PromptDecision::Quit),
        ("", PromptDecision::Quit), // EOF -> Quit
    ];

    for (input, expected) in cases {
        let mut reader = Cursor::new(input.as_bytes());
        let mut writer = Vec::new();
        let got = prompt_quarantine_decision(&mut reader, &mut writer).unwrap();
        assert_eq!(got, *expected, "input={input:?}");
    }

    // Invalid input followed by valid input re-prompts cleanly
    let mut reader = Cursor::new(b"invalid\n?\na\n");
    let mut writer = Vec::new();
    let got = prompt_quarantine_decision(&mut reader, &mut writer).unwrap();
    assert_eq!(got, PromptDecision::Approve);
    let prompt_out = String::from_utf8(writer).unwrap();
    assert!(prompt_out.contains("Invalid option"));
}

// ============================================================================
// Clap CLI Parsing Coverage (Section 5 Spec)
// ============================================================================

#[test]
fn clap_parses_all_section_5_subcommands() {
    let cli = Cli::try_parse_from([
        "cagebox",
        "run",
        "--preset",
        "claude",
        "--mode",
        "staged",
        "--strict-netns",
        "--allow-audit-only",
        "--non-interactive",
        "--",
        "claude",
        "--version",
    ])
    .unwrap();
    match cli.command {
        Commands::Run(args) => {
            assert_eq!(args.preset.as_deref(), Some("claude"));
            assert!(args.strict_netns);
            assert!(args.allow_audit_only);
            assert!(args.non_interactive);
            assert_eq!(args.command, vec!["claude", "--version"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli =
        Cli::try_parse_from(["cagebox", "handoff", "approve", "q-0001", "--allow-drift"]).unwrap();
    match cli.command {
        Commands::Handoff(args) => {
            assert!(args.allow_drift);
            assert!(matches!(
                args.action,
                Some(HandoffCommand::Approve { ref id }) if id == "q-0001"
            ));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli =
        Cli::try_parse_from(["cagebox", "snapshots", "diff", "0", "2", "--session", "s1"]).unwrap();
    match cli.command {
        Commands::Snapshots(args) => {
            assert_eq!(args.session.as_deref(), Some("s1"));
            assert!(matches!(
                args.action,
                Some(SnapshotsCommand::Diff {
                    step_a: 0,
                    step_b: 2
                })
            ));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli = Cli::try_parse_from([
        "cagebox", "receipt", "sess-9", "--format", "json", "--out", "out.json",
    ])
    .unwrap();
    match cli.command {
        Commands::Receipt(args) => {
            assert!(args.action.is_none());
            assert_eq!(args.session_id.as_deref(), Some("sess-9"));
            assert_eq!(args.format, Some(ReceiptFormat::Json));
            assert_eq!(args.out, Some(PathBuf::from("out.json")));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli =
        Cli::try_parse_from(["cagebox", "receipt", "verify", "proof.json", "--offline"]).unwrap();
    match cli.command {
        Commands::Receipt(args) => {
            assert!(matches!(
                args.action,
                Some(ReceiptCommand::Verify { ref path, offline: true }) if path == &PathBuf::from("proof.json")
            ));
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

// ============================================================================
// Subcommand Tests: init, preset, doctor, handoff, log, snapshots
// ============================================================================

#[test]
fn init_writes_valid_policy_refuses_overwrite_without_force_and_validates_preset() {
    let dir = tempdir().unwrap();
    let mut out = Vec::new();

    // Unknown preset fails closed
    let bad = run_init_in(
        dir.path(),
        Some("nonexistent-agent"),
        false,
        false,
        &mut out,
    );
    assert!(matches!(bad, Err(CliError::Policy(_))));
    assert!(!dir.path().join("cagebox.toml").exists());

    // Valid preset writes cagebox.toml
    let written = run_init_in(dir.path(), Some("codex"), false, false, &mut out).unwrap();
    assert_eq!(written, dir.path().join("cagebox.toml"));
    let loaded = load_effective_policy(dir.path(), None, None).unwrap();
    assert_eq!(loaded.policy.cagebox.preset.as_deref(), Some("codex"));

    // Overwrite rejected without --force
    let dup = run_init_in(dir.path(), Some("agy"), false, false, &mut out);
    assert!(matches!(dup, Err(CliError::InvalidArgument(_))));

    // Overwrite succeeds with --force
    out.clear();
    run_init_in(dir.path(), Some("agy"), true, false, &mut out).unwrap();
    let loaded2 = load_effective_policy(dir.path(), None, None).unwrap();
    assert_eq!(loaded2.policy.cagebox.preset.as_deref(), Some("agy"));
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Initialized CageBox policy"));
    assert!(text.contains("agy"));
}

#[cfg(unix)]
#[test]
fn init_refuses_to_overwrite_symlink_even_with_force() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let outside = dir.path().join("outside.toml");
    fs::write(&outside, "secret").unwrap();
    symlink(&outside, dir.path().join("cagebox.toml")).unwrap();

    let mut out = Vec::new();
    let err = run_init_in(dir.path(), Some("claude"), true, false, &mut out).unwrap_err();
    assert!(matches!(err, CliError::InvalidArgument(_)));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "secret");
}

#[test]
fn preset_list_and_show_render_embedded_presets() {
    let mut list_out = Vec::new();
    run_preset_to(&PresetCommand::List, false, &mut list_out).unwrap();
    let list_text = String::from_utf8(list_out).unwrap();
    for expected in ["claude", "codex", "opencode", "cursor", "agy"] {
        assert!(list_text.contains(expected), "missing preset {expected}");
    }

    let mut show_out = Vec::new();
    run_preset_to(
        &PresetCommand::Show {
            name: "claude".into(),
        },
        false,
        &mut show_out,
    )
    .unwrap();
    let show_text = String::from_utf8(show_out).unwrap();
    assert!(show_text.contains("api.anthropic.com"));

    let mut err_out = Vec::new();
    let err = run_preset_to(
        &PresetCommand::Show {
            name: "nope".into(),
        },
        false,
        &mut err_out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::Policy(_)));
}

#[test]
fn doctor_audits_host_detects_and_sweeps_orphan_stagings_and_checks_policy() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Generate valid project policy
    let mut init_out = Vec::new();
    run_init_in(&ws, Some("claude"), false, false, &mut init_out).unwrap();

    // Create one orphan staging (dead PID) and one active staging (current PID)
    let dead_staging = state.join("staging").join("sess-dead");
    let live_staging = state.join("staging").join("sess-live");
    fs::create_dir_all(&dead_staging).unwrap();
    fs::create_dir_all(&live_staging).unwrap();
    // PID 999_999_999 is not a running process on test hosts (u32::MAX / 2 - 1 safe across Unix/Win)
    write_supervisor_pid_marker_with_pid(&dead_staging, 419_430_000).unwrap();
    write_supervisor_pid_marker_with_pid(&live_staging, std::process::id()).unwrap();

    // Read-only audit detects the orphan without deleting it
    let mut out = Vec::new();
    run_doctor_in(&ws, &home, Some(&state), false, false, &mut out).unwrap();
    let report = String::from_utf8(out).unwrap();
    assert!(report.contains("CageBox Doctor"));
    assert!(report.contains("orphan_stagings: 1"));
    assert!(report.contains("active_sessions: 1"));
    assert!(report.contains("cagebox.toml is valid"));
    assert!(dead_staging.exists());
    assert!(live_staging.exists());

    // Sweep mode removes dead staging and preserves live staging
    let mut sweep_out = Vec::new();
    run_doctor_in(&ws, &home, Some(&state), true, false, &mut sweep_out).unwrap();
    let sweep_report = String::from_utf8(sweep_out).unwrap();
    assert!(sweep_report.contains("Swept"));
    assert!(!dead_staging.exists());
    assert!(live_staging.exists());
}

#[test]
fn handoff_list_show_approve_reject_and_drift_sync_with_recorder() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("Makefile"), "all:\n\techo old\n").unwrap();

    let paths = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
    paths.ensure_dirs().unwrap();
    let session_id = "sess-handoff-1";

    // Start a Flight Recorder session and register two quarantine items
    let recorder = FlightRecorder::open(&paths.recorder_db_path).unwrap();
    let session = recorder
        .start_session(NewSessionSpec {
            id: session_id.into(),
            workspace_path: ws.clone(),
            command: vec!["claude".into()],
            preset: Some("claude".into()),
            policy_hash: "deadbeef".into(),
            enforcement: sample_enforcement_report(),
            isolation_mode: IsolationMode::Staged,
        })
        .unwrap();
    session.finalize(0).unwrap();

    let qdir = paths.session_quarantine_dir(session_id).unwrap();
    let store = QuarantineStore::open(&qdir, session_id).unwrap();

    let old_makefile_hash = blake3::hash(b"all:\n\techo old\n").to_hex().to_string();
    let item_make = store
        .hold(QuarantineHoldRequest {
            rel_path: "Makefile".into(),
            mutation_kind: MutationKind::Modified,
            entry_kind: EntryKind::File,
            vector_kind: VectorKind::BuildOrCiFile,
            severity: Severity::High,
            reason: "build file modified".into(),
            host_baseline_hash: Some(old_makefile_hash),
            mode: 0o644,
            symlink_target: None,
            blob_bytes: b"all:\n\techo approved\n".to_vec(),
        })
        .unwrap();

    let item_hook = store
        .hold(QuarantineHoldRequest {
            rel_path: ".githooks/pre-commit".into(),
            mutation_kind: MutationKind::Created,
            entry_kind: EntryKind::File,
            vector_kind: VectorKind::GitVector,
            severity: Severity::Critical,
            reason: "git hook planted".into(),
            host_baseline_hash: None,
            mode: 0o755,
            symlink_target: None,
            blob_bytes: b"#!/bin/sh\necho evil\n".to_vec(),
        })
        .unwrap();

    for item in [&item_make, &item_hook] {
        recorder
            .upsert_quarantine_item(&NewQuarantineItem {
                id: item.id.clone(),
                session_id: session_id.into(),
                rel_path: item.rel_path.clone(),
                vector_kind: item.vector_kind.as_str().into(),
                severity: item.severity.as_str().into(),
                reason: item.reason.clone(),
                blob_hash: item.blob_hash.clone(),
                status: item.status.as_str().into(),
                decided_at: None,
            })
            .unwrap();
    }

    // 1. list
    let mut out = Vec::new();
    run_handoff_in(
        &ws,
        Some(&state),
        &HandoffArgs {
            session: None,
            allow_drift: false,
            action: Some(HandoffCommand::List),
        },
        false,
        &mut out,
    )
    .unwrap();
    let list_text = String::from_utf8(out).unwrap();
    assert!(list_text.contains("2 pending"));
    assert!(list_text.contains(&item_make.id));
    assert!(list_text.contains(&item_hook.id));

    // 2. show
    let mut show_out = Vec::new();
    run_handoff_in(
        &ws,
        Some(&state),
        &HandoffArgs {
            session: Some(session_id.into()),
            allow_drift: false,
            action: Some(HandoffCommand::Show {
                id: item_make.id.clone(),
            }),
        },
        false,
        &mut show_out,
    )
    .unwrap();
    let diff_text = String::from_utf8(show_out).unwrap();
    assert!(diff_text.contains("-\techo old"));
    assert!(diff_text.contains("+\techo approved"));

    // 3. host drift blocks normal approve, succeeds with --allow-drift
    fs::write(ws.join("Makefile"), "all:\n\techo developer-edited\n").unwrap();
    let mut drift_out = Vec::new();
    let drift_err = run_handoff_in(
        &ws,
        Some(&state),
        &HandoffArgs {
            session: Some(session_id.into()),
            allow_drift: false,
            action: Some(HandoffCommand::Approve {
                id: item_make.id.clone(),
            }),
        },
        false,
        &mut drift_out,
    )
    .unwrap_err();
    assert!(matches!(
        drift_err,
        CliError::Handoff(HandoffError::HostDriftConflict { .. })
    ));

    run_handoff_in(
        &ws,
        Some(&state),
        &HandoffArgs {
            session: Some(session_id.into()),
            allow_drift: true,
            action: Some(HandoffCommand::Approve {
                id: item_make.id.clone(),
            }),
        },
        false,
        &mut drift_out,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("Makefile")).unwrap(),
        "all:\n\techo approved\n"
    );

    // 4. reject leaves host untouched and syncs to Flight Recorder
    let mut reject_out = Vec::new();
    run_handoff_in(
        &ws,
        Some(&state),
        &HandoffArgs {
            session: Some(session_id.into()),
            allow_drift: false,
            action: Some(HandoffCommand::Reject {
                id: item_hook.id.clone(),
            }),
        },
        false,
        &mut reject_out,
    )
    .unwrap();
    assert!(!ws.join(".githooks/pre-commit").exists());

    // Verify Flight Recorder DB reflects both decisions
    let approved_rows = recorder
        .list_quarantine_items(session_id, Some("APPROVED"))
        .unwrap();
    let rejected_rows = recorder
        .list_quarantine_items(session_id, Some("REJECTED"))
        .unwrap();
    assert_eq!(approved_rows.len(), 1);
    assert_eq!(approved_rows[0].id, item_make.id);
    assert_eq!(rejected_rows.len(), 1);
    assert_eq!(rejected_rows[0].id, item_hook.id);
}

#[test]
fn log_queries_filters_limits_and_emits_json() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();

    let paths = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
    paths.ensure_dirs().unwrap();
    let recorder = FlightRecorder::open(&paths.recorder_db_path).unwrap();
    let session = recorder
        .start_session(NewSessionSpec {
            id: "sess-log-1".into(),
            workspace_path: ws.clone(),
            command: vec!["claude".into()],
            preset: Some("claude".into()),
            policy_hash: "cafebabe".into(),
            enforcement: sample_enforcement_report(),
            isolation_mode: IsolationMode::Staged,
        })
        .unwrap();

    session
        .record_event(
            event_kind::SESSION_START,
            &serde_json::json!({"mode": "staged"}),
        )
        .unwrap();
    session
        .record_event(
            event_kind::NET_ALLOW,
            &serde_json::json!({"host": "api.anthropic.com", "port": 443}),
        )
        .unwrap();
    session
        .record_event(
            event_kind::NET_DENY,
            &serde_json::json!({"host": "evil.example", "port": 443}),
        )
        .unwrap();
    session
        .record_event(
            event_kind::NET_DENY,
            &serde_json::json!({"host": "exfil.example", "port": 443}),
        )
        .unwrap();
    session.finalize(0).unwrap();

    // Plain output with kind filter
    let mut plain_out = Vec::new();
    run_log_in(
        &ws,
        Some(&state),
        &LogArgs {
            session: None,
            kind: Some("net_deny".into()),
            limit: None,
            json: false,
        },
        false,
        &mut plain_out,
    )
    .unwrap();
    let plain_text = String::from_utf8(plain_out).unwrap();
    assert!(plain_text.contains("2 event(s)"));
    assert!(plain_text.contains("evil.example"));
    assert!(plain_text.contains("exfil.example"));
    assert!(!plain_text.contains("api.anthropic.com"));

    // JSON output with limit=1 returns most recent matching event
    let mut json_out = Vec::new();
    run_log_in(
        &ws,
        Some(&state),
        &LogArgs {
            session: Some("sess-log-1".into()),
            kind: Some("net_deny".into()),
            limit: Some(1),
            json: true,
        },
        false,
        &mut json_out,
    )
    .unwrap();
    let parsed: Vec<EventRecord> = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].payload_json.contains("exfil.example"));
}

#[test]
fn snapshots_list_and_diff_display_checkpoints_and_changes() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("keep.txt"), "same\n").unwrap();
    fs::write(ws.join("modify.txt"), "v1\n").unwrap();
    fs::write(ws.join("remove.txt"), "bye\n").unwrap();

    let paths = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
    paths.ensure_dirs().unwrap();
    let cas = CasStore::open(&paths.cas_dir).unwrap();
    let session_id = "sess-snap-1";
    let mdir = paths.session_snapshots_dir(session_id).unwrap();
    let policy = Policy::default();

    let recorder = FlightRecorder::open(&paths.recorder_db_path).unwrap();
    let session = recorder
        .start_session(NewSessionSpec {
            id: session_id.into(),
            workspace_path: ws.clone(),
            command: vec!["claude".into()],
            preset: None,
            policy_hash: "123456".into(),
            enforcement: sample_enforcement_report(),
            isolation_mode: IsolationMode::Staged,
        })
        .unwrap();

    let m0 = take_snapshot(&ws, &cas, &mdir, session_id, 0, "pre-session", &policy).unwrap();
    session
        .record_checkpoint(0, "pre-session", &m0.manifest_hash, 0)
        .unwrap();

    fs::write(ws.join("modify.txt"), "v2\n").unwrap();
    fs::remove_file(ws.join("remove.txt")).unwrap();
    fs::write(ws.join("added.txt"), "hello\n").unwrap();

    let m1 = take_snapshot(&ws, &cas, &mdir, session_id, 1, "post-session", &policy).unwrap();
    session
        .record_checkpoint(1, "post-session", &m1.manifest_hash, 3)
        .unwrap();
    session.finalize(0).unwrap();

    // list
    let mut list_out = Vec::new();
    run_snapshots_in(
        &ws,
        Some(&state),
        &SnapshotsArgs {
            session: None,
            action: Some(SnapshotsCommand::List),
        },
        false,
        &mut list_out,
    )
    .unwrap();
    let list_text = String::from_utf8(list_out).unwrap();
    assert!(list_text.contains("step 0"));
    assert!(list_text.contains("pre-session"));
    assert!(list_text.contains("step 1"));
    assert!(list_text.contains("post-session"));

    // diff 0 1
    let mut diff_out = Vec::new();
    run_snapshots_in(
        &ws,
        Some(&state),
        &SnapshotsArgs {
            session: Some(session_id.into()),
            action: Some(SnapshotsCommand::Diff {
                step_a: 0,
                step_b: 1,
            }),
        },
        false,
        &mut diff_out,
    )
    .unwrap();
    let diff_text = String::from_utf8(diff_out).unwrap();
    assert!(diff_text.contains("+1 added, ~1 modified, -1 removed"));
    assert!(diff_text.contains("+ added.txt"));
    assert!(diff_text.contains("~ modify.txt"));
    assert!(diff_text.contains("- remove.txt"));
}

// ============================================================================
// Binary Smoke Tests (`CARGO_BIN_EXE_cagebox`)
// ============================================================================

#[test]
fn binary_smoke_init_preset_and_doctor() {
    let bin = env!("CARGO_BIN_EXE_cagebox");
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();

    // `cagebox preset list`
    let preset_list = Command::new(bin)
        .args(["preset", "list"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(preset_list.status.success());
    let stdout = String::from_utf8_lossy(&preset_list.stdout);
    assert!(stdout.contains("claude"));
    assert!(stdout.contains("opencode"));

    // `cagebox preset show claude`
    let preset_show = Command::new(bin)
        .args(["preset", "show", "claude"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(preset_show.status.success());
    assert!(String::from_utf8_lossy(&preset_show.stdout).contains("api.anthropic.com"));

    // `cagebox init --preset codex`
    let init_out = Command::new(bin)
        .args(["init", "--preset", "codex"])
        .current_dir(&ws)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(init_out.status.success());
    assert!(ws.join("cagebox.toml").is_file());

    // `cagebox doctor`
    let doctor_out = Command::new(bin)
        .args(["doctor"])
        .current_dir(&ws)
        .env("NO_COLOR", "1")
        .env("XDG_STATE_HOME", &state)
        .env("LOCALAPPDATA", &state)
        .output()
        .unwrap();
    assert!(
        doctor_out.status.success(),
        "doctor stderr: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(doc_stdout.contains("CageBox Doctor"));
    assert!(doc_stdout.contains("cagebox.toml is valid"));
}

// ============================================================================
// M3 Red-Team Exploit-TDD Regression Tests (EXP-061, EXP-062, EXP-069, EXP-072, EXP-073)
// ============================================================================

#[test]
fn exp_061_windows_command_line_and_env_block_escaping() {
    assert_eq!(quote_windows_arg("cmd.exe"), "cmd.exe");
    assert_eq!(quote_windows_arg(""), "\"\"");
    assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
    assert_eq!(
        quote_windows_arg(r#"a "quoted" arg\"#),
        r#""a \"quoted\" arg\\""#
    );

    let wide_cmd = build_windows_command_line(
        "powershell.exe",
        &[
            "-NoProfile".into(),
            "-Command".into(),
            "Write-Host \"hi there\"".into(),
        ],
    )
    .unwrap();
    assert_eq!(wide_cmd.last(), Some(&0));
    let decoded = String::from_utf16(&wide_cmd[..wide_cmd.len() - 1]).unwrap();
    assert_eq!(
        decoded,
        r#"powershell.exe -NoProfile -Command "Write-Host \"hi there\"""#
    );

    assert!(build_windows_command_line("cmd\0.exe", &[]).is_err());
    assert!(build_windows_command_line("cmd.exe", &["bad\0arg".into()]).is_err());

    let mut vars = BTreeMap::new();
    vars.insert("z_var".into(), "last".into());
    vars.insert("ALPHA".into(), "first".into());
    vars.insert("beta".into(), "second".into());
    let env_block = build_windows_env_block(&vars).unwrap();
    assert!(env_block.ends_with(&[0, 0]));
    let env_str = String::from_utf16(&env_block[..env_block.len() - 2]).unwrap();
    let entries: Vec<&str> = env_str.split('\0').collect();
    assert_eq!(entries, vec!["ALPHA=first", "beta=second", "z_var=last"]);

    let mut bad_vars = BTreeMap::new();
    bad_vars.insert("A=B".into(), "1".into());
    assert!(build_windows_env_block(&bad_vars).is_err());
}

#[cfg(windows)]
#[test]
fn exp_061_windows_suspended_createprocess_reaps_rapid_grandchild() {
    use cagebox_cli::windows_sandbox::run_windows_audit_sandbox_with_control;
    use cagebox_policy::ChildControlHandle;

    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let tmp = dir.path().join("tmp");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&tmp).unwrap();

    // Run 3 rapid iterations spawning a detached sleeper grandchild and exiting immediately
    // to prove `CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread` leaves zero race.
    for iter in 0..3 {
        let pid_file = ws.join(format!("rapid_grandchild_{iter}.pid"));
        let escaped_pid_path = pid_file.display().to_string().replace('\'', "''");
        let script = format!(
            "$psi = New-Object System.Diagnostics.ProcessStartInfo; \
             $psi.FileName = 'powershell.exe'; \
             $psi.Arguments = '-NoProfile -Command \"Start-Sleep -Seconds 30\"'; \
             $psi.UseShellExecute = $false; \
             $p = [System.Diagnostics.Process]::Start($psi); \
             [System.IO.File]::WriteAllText('{escaped_pid_path}', [string]$p.Id); \
             exit 0"
        );
        let mut policy = Policy::default();
        policy.windows.allow_audit_only_mode = true;
        let mut spec = sample_sandbox_spec(&ws, &tmp, policy);
        spec.command = "powershell.exe".into();
        spec.args = vec!["-NoProfile".into(), "-Command".into(), script];

        let ctrl = ChildControlHandle::new();
        let outcome =
            run_windows_audit_sandbox_with_control(&spec, false, None, Some(ctrl.clone())).unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(
            ctrl.pid().is_none(),
            "control handle must clear PID after exit"
        );

        let raw_pid = fs::read_to_string(&pid_file).expect("grandchild pid file written");
        let grandchild_pid: u32 = raw_pid.trim().parse().expect("valid u32 pid");

        let mut reaped = false;
        for _ in 0..25 {
            if !cagebox_snapshot::is_pid_alive(grandchild_pid) {
                reaped = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            reaped,
            "EXP-061 iter {iter}: rapid grandchild PID {grandchild_pid} escaped KILL_ON_JOB_CLOSE"
        );
    }
}

#[test]
fn exp_062_policy_rejects_oversized_sparse_file() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let huge = ws.join("cagebox.toml");
    let f = fs::File::create(&huge).unwrap();
    f.set_len(2 * 1024 * 1024).unwrap(); // 2 MiB sparse (> 1 MiB MAX_POLICY_BYTES)

    let err = load_effective_policy(&ws, None, None)
        .expect_err("EXP-062: oversized/sparse cagebox.toml must be rejected");
    assert!(
        err.to_string().contains("exceeds maximum allowed"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[test]
fn exp_062_policy_rejects_symlink_parent_symlink_and_fifo_without_secret_leak() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    // 1. Symlink `cagebox.toml -> secret_file` must be rejected without quoting secret lines!
    let secret_file = dir.path().join("host_secret.txt");
    let secret_marker = "SUPER_SECRET_AWS_KEY_DO_NOT_LEAK_12345";
    fs::write(&secret_file, format!("{secret_marker} = !!!invalid_toml\n")).unwrap();
    symlink(&secret_file, ws.join("cagebox.toml")).unwrap();

    let err = load_effective_policy(&ws, None, None)
        .expect_err("EXP-062: symlink cagebox.toml must be rejected");
    let err_str = err.to_string();
    assert!(
        !err_str.contains(secret_marker),
        "EXP-062: secret content leaked in error: {err_str}"
    );

    // Verify `cagebox doctor` reports the error cleanly without leaking secret lines!
    let mut doc_out = Vec::new();
    run_doctor_in(&ws, &home, Some(&state), false, false, &mut doc_out).unwrap();
    let doc_text = String::from_utf8(doc_out).unwrap();
    assert!(doc_text.contains("Failed to load cagebox.toml"));
    assert!(
        !doc_text.contains(secret_marker),
        "EXP-062: secret content leaked in doctor output: {doc_text}"
    );

    // 2. Relative `--policy` traversing a symlink parent dir must also be rejected!
    fs::remove_file(ws.join("cagebox.toml")).unwrap();
    let ext_dir = dir.path().join("ext_cfg");
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(ext_dir.join("alt.toml"), "[cagebox]\nschema_version = 1\n").unwrap();
    symlink(&ext_dir, ws.join("linked_cfg")).unwrap();

    let parent_err =
        load_effective_policy(&ws, None, Some(std::path::Path::new("linked_cfg/alt.toml")))
            .expect_err("EXP-062: symlink parent for relative --policy must be rejected");
    assert!(
        parent_err.to_string().contains("symlink"),
        "unexpected error: {parent_err}"
    );

    // 3. Unix FIFO at `cagebox.toml` must fail immediately without hanging!
    let fifo_path = ws.join("cagebox.toml");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");

    let start = std::time::Instant::now();
    let fifo_err = load_effective_policy(&ws, None, None)
        .expect_err("EXP-062: FIFO cagebox.toml must be rejected immediately");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "EXP-062: FIFO policy load hung!"
    );
    assert!(
        fifo_err.to_string().contains("regular file"),
        "unexpected FIFO error: {fifo_err}"
    );
}

#[test]
fn exp_069_clap_parses_rewind_no_pre_rewind_flag() {
    let cli = Cli::try_parse_from(["cagebox", "rewind", "0", "--no-pre-rewind"]).unwrap();
    match cli.command {
        Commands::Rewind(args) => {
            assert_eq!(args.step, 0);
            assert!(args.no_pre_rewind);
            assert!(!args.dry_run);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli_default = Cli::try_parse_from(["cagebox", "rewind", "0"]).unwrap();
    match cli_default.command {
        Commands::Rewind(args) => {
            assert!(!args.no_pre_rewind);
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn exp_072_terminal_escape_and_bidi_sanitized_in_doctor_init_and_write_err() {
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    // 1. Malformed `cagebox.toml` containing OSC 0, CSI color, and BiDi RLO (`\u{202E}`)
    fs::write(
        ws.join("cagebox.toml"),
        "preset = \"\x1b]0;pwn\x07\x1b[31m\u{202E}evil\"\n[bad_section\n",
    )
    .unwrap();

    let mut doc_out = Vec::new();
    run_doctor_in(&ws, &home, Some(&state), false, false, &mut doc_out).unwrap();
    let doc_text = String::from_utf8(doc_out).unwrap();
    assert!(doc_text.contains("Failed to load cagebox.toml"));
    assert!(
        !doc_text.contains('\x1b') && !doc_text.contains('\x07') && !doc_text.contains('\u{202E}'),
        "EXP-072: unsanitized terminal escape/BiDi leaked in doctor output: {doc_text:?}"
    );

    // 2. `ui::write_err` centrally strips ANSI/OSC/BiDi escapes from CliError strings
    let mut err_buf = Vec::new();
    let hostile_err = CliError::InvalidArgument("\x1b]52;c;ZXZpbA==\x07\x1b[31m\u{202E}bad".into());
    write_err(&mut err_buf, &hostile_err.to_string(), false).unwrap();
    let err_text = String::from_utf8(err_buf).unwrap();
    assert!(
        !err_text.contains('\x1b') && !err_text.contains('\x07') && !err_text.contains('\u{202E}'),
        "EXP-072: unsanitized escape leaked in write_err: {err_text:?}"
    );

    // 3. `run_init_in` sanitizes crafted workspace directory names (BiDi on all OSes, ESC on Unix)
    #[cfg(unix)]
    let crafted_name = "repo-\x1b[31m-\u{202E}bidi";
    #[cfg(not(unix))]
    let crafted_name = "repo-\u{202E}bidi";

    let crafted_ws = dir.path().join(crafted_name);
    fs::create_dir_all(&crafted_ws).unwrap();
    let mut init_out = Vec::new();
    run_init_in(&crafted_ws, Some("claude"), false, false, &mut init_out).unwrap();
    let init_text = String::from_utf8(init_out).unwrap();
    assert!(
        !init_text.contains('\x1b') && !init_text.contains('\u{202E}'),
        "EXP-072: unsanitized escape/BiDi leaked in init output: {init_text:?}"
    );
}

#[test]
fn exp_073_continuous_project_lock_and_fail_closed_bg_audit_loss() {
    // 1. Background recorder loss MUST fail closed (never return Ok(()))
    let bg_err = evaluate_session_exit_contract(false, 0, false, 0, Some("SQLITE_BUSY timeout"))
        .expect_err("EXP-073: background audit loss must fail closed");
    assert!(
        bg_err.to_string().contains("lost background audit"),
        "unexpected error: {bg_err}"
    );
    assert_ne!(bg_err.exit_code(), 0);

    // 2. Continuous `ProjectLock` held across `evaluate_and_sync_with_held_lock` blocks concurrent
    //    `ProjectLock::try_acquire` without self-deadlocking.
    let dir = tempdir().unwrap();
    let ws = dir.path().join("ws");
    let staging = dir.path().join("staging");
    let state = dir.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&staging).unwrap();
    fs::write(ws.join("ok.txt"), "v1\n").unwrap();
    fs::write(staging.join("ok.txt"), "v2\n").unwrap();

    let paths = ProjectStatePaths::for_workspace_in(&state, &ws).unwrap();
    paths.ensure_dirs().unwrap();
    let policy = Policy::default();
    let baseline = walk_workspace(&ws, &WalkOptions::default())
        .unwrap()
        .manifest;
    let qdir = paths.session_quarantine_dir("sess-exp073").unwrap();
    let qstore = QuarantineStore::open(&qdir, "sess-exp073").unwrap();

    let held_lock = paths.acquire_project_lock().unwrap();
    assert!(
        cagebox_snapshot::ProjectLock::try_acquire(&paths.handoff_lock_path)
            .unwrap()
            .is_none(),
        "EXP-073: concurrent lock acquisition must be blocked while held"
    );

    let report =
        evaluate_and_sync_with_held_lock(&baseline, &staging, &ws, &qstore, &policy).unwrap();
    assert_eq!(report.applied_safe, vec!["ok.txt"]);
    assert_eq!(fs::read_to_string(ws.join("ok.txt")).unwrap(), "v2\n");

    // Lock is STILL continuously held after sync!
    assert!(
        cagebox_snapshot::ProjectLock::try_acquire(&paths.handoff_lock_path)
            .unwrap()
            .is_none(),
        "EXP-073: lock must remain continuously held after evaluate_and_sync_with_held_lock"
    );
    drop(held_lock);
}
