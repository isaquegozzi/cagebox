use crate::error::SnapshotError;
use crate::paths::validate_session_id;
use crate::recorder::{
    CheckpointRecord, EventRecord, FlightRecorder, QuarantineRecord, event_kind,
};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Current receipt schema version.
pub const RECEIPT_SCHEMA_VERSION: u32 = 1;

/// Aggregated network allow/deny counts and byte totals recorded by the Egress Proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub allowed_domains: BTreeMap<String, usize>,
    pub denied_domains: BTreeMap<String, usize>,
    pub total_bytes_tx: u64,
    pub total_bytes_rx: u64,
}

/// Cryptographically hashed Proof-of-Execution Receipt generated from a Flight Recorder session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub schema_version: u32,
    pub session_id: String,
    pub generated_at: String,
    pub workspace_path: String,
    pub command: Vec<String>,
    pub preset: Option<String>,
    pub policy_hash: String,
    pub os_backend: String,
    pub isolation_mode: String,
    pub enforcement: Value,
    pub honest_security_notice: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub exit_code: Option<i32>,
    pub network_summary: NetworkSummary,
    pub mcp_children: Vec<Value>,
    pub checkpoints: Vec<CheckpointRecord>,
    pub quarantine_decisions: Vec<QuarantineRecord>,
    pub spiral_alerts: Vec<Value>,
    pub rewinds: Vec<Value>,
    pub event_count: i64,
    pub chain_head_hash: String,
    pub receipt_hash: String,
}

/// Result of offline and/or Flight-Recorder-backed [`verify_receipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptVerification {
    pub session_id: String,
    pub receipt_hash_valid: bool,
    pub recorder_checked: bool,
    pub recorder_chain_valid: Option<bool>,
    pub mismatches: Vec<String>,
}

impl ReceiptVerification {
    /// Returns `true` iff `receipt_hash` is valid, the Flight Recorder chain (if checked) is valid,
    /// and zero field/table mismatches were detected.
    pub fn is_valid(&self) -> bool {
        self.receipt_hash_valid
            && self.recorder_chain_valid.unwrap_or(true)
            && self.mismatches.is_empty()
    }
}

/// Computes the deterministic BLAKE3 digest of `receipt` over its canonical JSON representation
/// (with `receipt_hash = ""`) under domain `"cagebox.receipt.v1\0"`.
pub fn compute_receipt_hash(receipt: &ExecutionReceipt) -> Result<String, SnapshotError> {
    let mut canonical = receipt.clone();
    canonical.receipt_hash = String::new();
    canonical.enforcement = canonicalize_json_value(&canonical.enforcement);
    canonical.mcp_children = canonical
        .mcp_children
        .iter()
        .map(canonicalize_json_value)
        .collect();
    canonical.spiral_alerts = canonical
        .spiral_alerts
        .iter()
        .map(canonicalize_json_value)
        .collect();
    canonical.rewinds = canonical
        .rewinds
        .iter()
        .map(canonicalize_json_value)
        .collect();

    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cagebox.receipt.v1\0");
    hasher.update(&bytes);
    Ok(hasher.finalize().to_hex().to_string())
}

/// Generates an integrity-hashed [`ExecutionReceipt`] from `recorder` for `session_id`.
///
/// Fails closed if `session_id` is invalid, missing, or if the unkeyed Flight Recorder event
/// hash chain fails verification (`SnapshotError::TamperDetected`).
pub fn generate_receipt(
    recorder: &FlightRecorder,
    session_id: &str,
) -> Result<ExecutionReceipt, SnapshotError> {
    validate_session_id(session_id)?;

    // Fail-closed: verify the Flight Recorder chain before trusting any rows.
    let chain = recorder.verify_unkeyed_chain(session_id)?;
    let session = recorder.get_session(session_id)?.ok_or_else(|| {
        SnapshotError::InvalidState(format!("session '{session_id}' not found in recorder.db"))
    })?;

    let command: Vec<String> = serde_json::from_str(&session.command_json)?;
    let enforcement: Value =
        canonicalize_json_value(&serde_json::from_str::<Value>(&session.enforcement_json)?);
    let events = recorder.query_events(session_id, None)?;
    if (events.len() as i64) != chain.event_count {
        return Err(SnapshotError::TamperDetected {
            session_id: session_id.to_string(),
            seq: chain.event_count,
            reason: format!(
                "event count changed between chain verification ({}) and query ({})",
                chain.event_count,
                events.len()
            ),
        });
    }

    let checkpoints = recorder.list_checkpoints(session_id)?;
    let quarantine_decisions = recorder.list_quarantine_items(session_id, None)?;
    let aggregated = aggregate_session_events(&events)?;

    let honest_security_notice =
        build_honest_security_notice(&session.os_backend, &session.isolation_mode, &enforcement);

    let mut receipt = ExecutionReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        session_id: session.id,
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        workspace_path: session.workspace_path,
        command,
        preset: session.preset,
        policy_hash: session.policy_hash,
        os_backend: session.os_backend,
        isolation_mode: session.isolation_mode,
        enforcement,
        honest_security_notice,
        started_at: session.started_at,
        ended_at: session.ended_at,
        exit_code: session.exit_code,
        network_summary: aggregated.network_summary,
        mcp_children: aggregated.mcp_children,
        checkpoints,
        quarantine_decisions,
        spiral_alerts: aggregated.spiral_alerts,
        rewinds: aggregated.rewinds,
        event_count: chain.event_count,
        chain_head_hash: chain.chain_head_hash,
        receipt_hash: String::new(),
    };
    receipt.receipt_hash = compute_receipt_hash(&receipt)?;
    Ok(receipt)
}

/// Verifies `receipt`'s schema version and cryptographic `receipt_hash`, and—when `recorder` is
/// provided—cross-checks the Flight Recorder hash chain and all session metadata, checkpoints,
/// quarantine decisions, and aggregated event summaries against `recorder.db`.
pub fn verify_receipt(
    receipt: &ExecutionReceipt,
    recorder: Option<&FlightRecorder>,
) -> Result<ReceiptVerification, SnapshotError> {
    let mut mismatches = Vec::new();

    if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        mismatches.push(format!(
            "unsupported schema_version: expected {}, found {}",
            RECEIPT_SCHEMA_VERSION, receipt.schema_version
        ));
    }

    if let Err(e) = validate_session_id(&receipt.session_id) {
        mismatches.push(format!("invalid session_id: {e}"));
    }

    if let Err(e) = chrono::DateTime::parse_from_rfc3339(&receipt.generated_at) {
        mismatches.push(format!(
            "invalid generated_at RFC3339 timestamp '{}': {e}",
            receipt.generated_at
        ));
    }

    let canonical_receipt_enf = canonicalize_json_value(&receipt.enforcement);
    let expected_offline_notice = build_honest_security_notice(
        &receipt.os_backend,
        &receipt.isolation_mode,
        &canonical_receipt_enf,
    );
    if receipt.honest_security_notice != expected_offline_notice {
        mismatches.push(
            "honest_security_notice mismatch: does not match receipt os_backend, isolation_mode, and enforcement"
                .into(),
        );
    }

    let expected_hash = compute_receipt_hash(receipt)?;
    let receipt_hash_valid = expected_hash == receipt.receipt_hash;
    if !receipt_hash_valid {
        mismatches.push(format!(
            "receipt_hash mismatch: expected {expected_hash}, found {}",
            receipt.receipt_hash
        ));
    }

    let mut recorder_checked = false;
    let mut recorder_chain_valid = None;

    if let Some(rec) = recorder {
        recorder_checked = true;
        match rec.verify_unkeyed_chain(&receipt.session_id) {
            Err(e) => {
                recorder_chain_valid = Some(false);
                mismatches.push(format!("recorder chain verification failed: {e}"));
            }
            Ok(chain) => {
                recorder_chain_valid = Some(true);
                if chain.chain_head_hash != receipt.chain_head_hash {
                    mismatches.push(format!(
                        "chain_head_hash mismatch: receipt has '{}', recorder has '{}'",
                        receipt.chain_head_hash, chain.chain_head_hash
                    ));
                }
                if chain.event_count != receipt.event_count {
                    mismatches.push(format!(
                        "event_count mismatch: receipt has {}, recorder has {}",
                        receipt.event_count, chain.event_count
                    ));
                }

                match rec.get_session(&receipt.session_id)? {
                    None => {
                        mismatches.push(format!(
                            "session '{}' missing from recorder.db",
                            receipt.session_id
                        ));
                    }
                    Some(sess) => {
                        if sess.policy_hash != receipt.policy_hash {
                            mismatches.push(format!(
                                "policy_hash mismatch: receipt has '{}', recorder has '{}'",
                                receipt.policy_hash, sess.policy_hash
                            ));
                        }
                        if sess.os_backend != receipt.os_backend {
                            mismatches.push(format!(
                                "os_backend mismatch: receipt has '{}', recorder has '{}'",
                                receipt.os_backend, sess.os_backend
                            ));
                        }
                        if sess.isolation_mode != receipt.isolation_mode {
                            mismatches.push(format!(
                                "isolation_mode mismatch: receipt has '{}', recorder has '{}'",
                                receipt.isolation_mode, sess.isolation_mode
                            ));
                        }
                        if sess.workspace_path != receipt.workspace_path {
                            mismatches.push(format!(
                                "workspace_path mismatch: receipt has '{}', recorder has '{}'",
                                receipt.workspace_path, sess.workspace_path
                            ));
                        }
                        if sess.preset != receipt.preset {
                            mismatches.push(format!(
                                "preset mismatch: receipt has {:?}, recorder has {:?}",
                                receipt.preset, sess.preset
                            ));
                        }
                        if sess.started_at != receipt.started_at {
                            mismatches.push(format!(
                                "started_at mismatch: receipt has '{}', recorder has '{}'",
                                receipt.started_at, sess.started_at
                            ));
                        }
                        if sess.ended_at != receipt.ended_at {
                            mismatches.push(format!(
                                "ended_at mismatch: receipt has {:?}, recorder has {:?}",
                                receipt.ended_at, sess.ended_at
                            ));
                        }
                        if sess.exit_code != receipt.exit_code {
                            mismatches.push(format!(
                                "exit_code mismatch: receipt has {:?}, recorder has {:?}",
                                receipt.exit_code, sess.exit_code
                            ));
                        }
                        match serde_json::from_str::<Vec<String>>(&sess.command_json) {
                            Ok(db_cmd) if db_cmd != receipt.command => {
                                mismatches.push("command mismatch against recorder.db".into());
                            }
                            Err(e) => {
                                mismatches
                                    .push(format!("failed to parse recorder command_json: {e}"));
                            }
                            _ => {}
                        }
                        match serde_json::from_str::<Value>(&sess.enforcement_json) {
                            Ok(db_enf) => {
                                let canonical_db_enf = canonicalize_json_value(&db_enf);
                                if canonical_db_enf != canonical_receipt_enf {
                                    mismatches.push(
                                        "enforcement report mismatch against recorder.db".into(),
                                    );
                                }
                                let expected_db_notice = build_honest_security_notice(
                                    &sess.os_backend,
                                    &sess.isolation_mode,
                                    &canonical_db_enf,
                                );
                                if receipt.honest_security_notice != expected_db_notice {
                                    mismatches.push(
                                        "honest_security_notice mismatch against recorder.db session metadata"
                                            .into(),
                                    );
                                }
                            }
                            Err(e) => {
                                mismatches.push(format!(
                                    "failed to parse recorder enforcement_json: {e}"
                                ));
                            }
                        }
                    }
                }

                let db_checkpoints = rec.list_checkpoints(&receipt.session_id)?;
                if db_checkpoints != receipt.checkpoints {
                    mismatches.push(format!(
                        "checkpoints mismatch: receipt has {} entries, recorder has {} entries",
                        receipt.checkpoints.len(),
                        db_checkpoints.len()
                    ));
                }

                let db_quarantine = rec.list_quarantine_items(&receipt.session_id, None)?;
                if db_quarantine != receipt.quarantine_decisions {
                    mismatches.push(format!(
                        "quarantine_decisions mismatch: receipt has {} entries, recorder has {} entries",
                        receipt.quarantine_decisions.len(),
                        db_quarantine.len()
                    ));
                }

                let db_events = rec.query_events(&receipt.session_id, None)?;
                let db_agg = aggregate_session_events(&db_events)?;
                if db_agg.network_summary != receipt.network_summary {
                    mismatches.push("network_summary mismatch against recorder.db events".into());
                }
                let receipt_mcp: Vec<Value> = receipt
                    .mcp_children
                    .iter()
                    .map(canonicalize_json_value)
                    .collect();
                if db_agg.mcp_children != receipt_mcp {
                    mismatches.push("mcp_children mismatch against recorder.db events".into());
                }
                let receipt_spirals: Vec<Value> = receipt
                    .spiral_alerts
                    .iter()
                    .map(canonicalize_json_value)
                    .collect();
                if db_agg.spiral_alerts != receipt_spirals {
                    mismatches.push("spiral_alerts mismatch against recorder.db events".into());
                }
                let receipt_rewinds: Vec<Value> = receipt
                    .rewinds
                    .iter()
                    .map(canonicalize_json_value)
                    .collect();
                if db_agg.rewinds != receipt_rewinds {
                    mismatches.push("rewinds mismatch against recorder.db events".into());
                }
            }
        }
    }

    Ok(ReceiptVerification {
        session_id: receipt.session_id.clone(),
        receipt_hash_valid,
        recorder_checked,
        recorder_chain_valid,
        mismatches,
    })
}

/// Renders an [`ExecutionReceipt`] as sanitized, PR-ready Markdown with tables, status badges,
/// and an explicit honest threat-model disclaimer.
///
/// All untrusted strings (workspace paths, commands, domains, MCP args, quarantine paths/reasons,
/// labels, spiral alerts) are escaped to block HTML/XSS, Markdown table/link injection, ANSI
/// terminal escape sequences, control characters, and Unicode bidi overrides (`EXP-024`).
pub fn render_receipt_markdown(receipt: &ExecutionReceipt) -> String {
    let mut md = String::new();

    let exit_badge = match receipt.exit_code {
        Some(0) => "EXIT 0 (OK)".to_string(),
        Some(code) => format!("EXIT {code}"),
        None => "RUNNING / UNFINALIZED".to_string(),
    };
    let denied_total: usize = receipt.network_summary.denied_domains.values().sum();
    let allowed_total: usize = receipt.network_summary.allowed_domains.values().sum();

    let _ = writeln!(md, "# CageBox Proof-of-Execution Receipt\n");
    let _ = writeln!(
        md,
        "**Backend:** `{}` | **Isolation:** `{}` | **Status:** `{}` | **Events:** `{}` | **Network:** `{} allowed / {} denied` | **Quarantine:** `{}` | **Spiral Alerts:** `{}`\n",
        sanitize_code_span(&receipt.os_backend),
        sanitize_code_span(&receipt.isolation_mode),
        sanitize_code_span(&exit_badge),
        receipt.event_count,
        allowed_total,
        denied_total,
        receipt.quarantine_decisions.len(),
        receipt.spiral_alerts.len(),
    );

    let _ = writeln!(
        md,
        "> **Honest Security & Threat-Model Notice:** {}\n",
        sanitize_markdown_cell(&receipt.honest_security_notice)
    );

    // Session metadata table
    let _ = writeln!(md, "## Session Summary\n");
    let _ = writeln!(md, "| Field | Value |");
    let _ = writeln!(md, "| :--- | :--- |");
    let _ = writeln!(
        md,
        "| Session ID | `{}` |",
        sanitize_code_span(&receipt.session_id)
    );
    let _ = writeln!(
        md,
        "| Generated At | `{}` |",
        sanitize_code_span(&receipt.generated_at)
    );
    let _ = writeln!(
        md,
        "| Workspace | {} |",
        sanitize_markdown_cell(&receipt.workspace_path)
    );
    let cmd_joined = receipt
        .command
        .iter()
        .map(|a| sanitize_markdown_cell(a))
        .collect::<Vec<_>>()
        .join(" ");
    let _ = writeln!(md, "| Command | {} |", cmd_joined);
    let preset_str = receipt
        .preset
        .as_deref()
        .map(sanitize_markdown_cell)
        .unwrap_or_else(|| "_none_".to_string());
    let _ = writeln!(md, "| Preset | {preset_str} |");
    let _ = writeln!(
        md,
        "| Policy Hash | `{}` |",
        sanitize_code_span(&receipt.policy_hash)
    );
    let _ = writeln!(
        md,
        "| Started At | `{}` |",
        sanitize_code_span(&receipt.started_at)
    );
    let ended_str = receipt
        .ended_at
        .as_deref()
        .map(|s| format!("`{}`", sanitize_code_span(s)))
        .unwrap_or_else(|| "_in progress_".to_string());
    let _ = writeln!(md, "| Ended At | {ended_str} |");
    let _ = writeln!(
        md,
        "| Chain Head Hash | `{}` |",
        sanitize_code_span(&receipt.chain_head_hash)
    );
    let _ = writeln!(
        md,
        "| Receipt Hash | `{}` |\n",
        sanitize_code_span(&receipt.receipt_hash)
    );

    // Enforcement highlights (guarantees / gaps / warnings if present)
    render_enforcement_section(&mut md, &receipt.enforcement);

    // Network summary
    let _ = writeln!(md, "## Network Egress Summary\n");
    let _ = writeln!(
        md,
        "- **Total TX Bytes:** `{}`\n- **Total RX Bytes:** `{}`\n",
        receipt.network_summary.total_bytes_tx, receipt.network_summary.total_bytes_rx
    );

    if receipt.network_summary.allowed_domains.is_empty() {
        let _ = writeln!(md, "_No allowed network egress recorded._\n");
    } else {
        let _ = writeln!(md, "### Allowed Domains\n");
        let _ = writeln!(md, "| Domain | Requests |");
        let _ = writeln!(md, "| :--- | ---: |");
        for (domain, count) in &receipt.network_summary.allowed_domains {
            let _ = writeln!(md, "| {} | {} |", sanitize_markdown_cell(domain), count);
        }
        let _ = writeln!(md);
    }

    if receipt.network_summary.denied_domains.is_empty() {
        let _ = writeln!(md, "_No denied network egress recorded._\n");
    } else {
        let _ = writeln!(md, "### Denied Domains\n");
        let _ = writeln!(md, "| Domain | Blocked Requests |");
        let _ = writeln!(md, "| :--- | ---: |");
        for (domain, count) in &receipt.network_summary.denied_domains {
            let _ = writeln!(md, "| {} | {} |", sanitize_markdown_cell(domain), count);
        }
        let _ = writeln!(md);
    }

    // MCP children
    let _ = writeln!(md, "## Observed MCP Child Processes\n");
    if receipt.mcp_children.is_empty() {
        let _ = writeln!(md, "_No MCP server child processes observed._\n");
    } else {
        let _ = writeln!(md, "| PID | PPID | Name | Argv |");
        let _ = writeln!(md, "| ---: | ---: | :--- | :--- |");
        for item in &receipt.mcp_children {
            let pid = item
                .get("pid")
                .and_then(Value::as_u64)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into());
            let ppid = item
                .get("ppid")
                .and_then(Value::as_u64)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".into());
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .map(sanitize_markdown_cell)
                .unwrap_or_else(|| "-".into());
            let argv = item
                .get("argv")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(sanitize_markdown_cell)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(md, "| {pid} | {ppid} | {name} | {argv} |");
        }
        let _ = writeln!(md);
    }

    // Checkpoints
    let _ = writeln!(md, "## Snapshot Checkpoints\n");
    if receipt.checkpoints.is_empty() {
        let _ = writeln!(md, "_No checkpoints recorded._\n");
    } else {
        let _ = writeln!(
            md,
            "| Step | Label | Files Changed | Manifest Hash | Created At |"
        );
        let _ = writeln!(md, "| ---: | :--- | ---: | :--- | :--- |");
        for cp in &receipt.checkpoints {
            let _ = writeln!(
                md,
                "| {} | {} | {} | `{}` | `{}` |",
                cp.step_num,
                sanitize_markdown_cell(&cp.label),
                cp.files_changed,
                sanitize_code_span(&cp.manifest_hash),
                sanitize_code_span(&cp.created_at),
            );
        }
        let _ = writeln!(md);
    }

    // Quarantine decisions
    let _ = writeln!(md, "## Handoff Quarantine Decisions\n");
    if receipt.quarantine_decisions.is_empty() {
        let _ = writeln!(md, "_No files were quarantined._\n");
    } else {
        let _ = writeln!(md, "| ID | Path | Vector | Severity | Status | Reason |");
        let _ = writeln!(md, "| :--- | :--- | :--- | :--- | :--- | :--- |");
        for q in &receipt.quarantine_decisions {
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} | {} |",
                sanitize_markdown_cell(&q.id),
                sanitize_markdown_cell(&q.rel_path),
                sanitize_markdown_cell(&q.vector_kind),
                sanitize_markdown_cell(&q.severity),
                sanitize_markdown_cell(&q.status),
                sanitize_markdown_cell(&q.reason),
            );
        }
        let _ = writeln!(md);
    }

    // Spiral alerts
    if !receipt.spiral_alerts.is_empty() {
        let _ = writeln!(md, "## Revert-Spiral Alerts\n");
        let _ = writeln!(md, "| File | Kind | Action | Suggested Rewind Step |");
        let _ = writeln!(md, "| :--- | :--- | :--- | ---: |");
        for alert in &receipt.spiral_alerts {
            let path = alert
                .get("rel_path")
                .and_then(Value::as_str)
                .map(sanitize_markdown_cell)
                .unwrap_or_else(|| "-".into());
            let kind = alert
                .get("kind")
                .map(|v| sanitize_markdown_cell(&v.to_string()))
                .unwrap_or_else(|| "-".into());
            let action = alert
                .get("action")
                .and_then(Value::as_str)
                .map(sanitize_markdown_cell)
                .unwrap_or_else(|| "-".into());
            let step = alert
                .get("suggested_rewind_step")
                .and_then(Value::as_i64)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(md, "| {path} | {kind} | {action} | {step} |");
        }
        let _ = writeln!(md);
    }

    // Rewinds
    if !receipt.rewinds.is_empty() {
        let _ = writeln!(md, "## Rewinds Executed\n");
        for rw in &receipt.rewinds {
            let _ = writeln!(md, "- {}", sanitize_markdown_cell(&rw.to_string()));
        }
        let _ = writeln!(md);
    }

    md
}

fn render_enforcement_section(md: &mut String, enforcement: &Value) {
    let guarantees = extract_str_array(enforcement, "guarantees");
    let gaps = extract_str_array(enforcement, "gaps");
    let warnings = extract_str_array(enforcement, "warnings");
    if guarantees.is_empty() && gaps.is_empty() && warnings.is_empty() {
        return;
    }

    let _ = writeln!(md, "## Enforcement Posture\n");
    if !guarantees.is_empty() {
        let _ = writeln!(md, "**Guarantees:**");
        for g in guarantees {
            let _ = writeln!(md, "- {}", sanitize_markdown_cell(g));
        }
        let _ = writeln!(md);
    }
    if !gaps.is_empty() {
        let _ = writeln!(md, "**Known Gaps:**");
        for g in gaps {
            let _ = writeln!(md, "- {}", sanitize_markdown_cell(g));
        }
        let _ = writeln!(md);
    }
    if !warnings.is_empty() {
        let _ = writeln!(md, "**Warnings:**");
        for w in warnings {
            let _ = writeln!(md, "- {}", sanitize_markdown_cell(w));
        }
        let _ = writeln!(md);
    }
}

fn extract_str_array<'a>(obj: &'a Value, key: &str) -> Vec<&'a str> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

struct AggregatedEvents {
    network_summary: NetworkSummary,
    mcp_children: Vec<Value>,
    spiral_alerts: Vec<Value>,
    rewinds: Vec<Value>,
}

fn aggregate_session_events(events: &[EventRecord]) -> Result<AggregatedEvents, SnapshotError> {
    let mut network_summary = NetworkSummary::default();
    let mut mcp_children = Vec::new();
    let mut spiral_alerts = Vec::new();
    let mut rewinds = Vec::new();

    for ev in events {
        match ev.kind.as_str() {
            event_kind::NET_ALLOW => {
                let val: Value = serde_json::from_str(&ev.payload_json)?;
                let host = val
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>")
                    .to_string();
                *network_summary.allowed_domains.entry(host).or_insert(0) += 1;
                let tx = val.get("bytes_tx").and_then(Value::as_u64).unwrap_or(0);
                let rx = val.get("bytes_rx").and_then(Value::as_u64).unwrap_or(0);
                network_summary.total_bytes_tx = network_summary.total_bytes_tx.saturating_add(tx);
                network_summary.total_bytes_rx = network_summary.total_bytes_rx.saturating_add(rx);
            }
            event_kind::NET_DENY => {
                let val: Value = serde_json::from_str(&ev.payload_json)?;
                let host = val
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>")
                    .to_string();
                *network_summary.denied_domains.entry(host).or_insert(0) += 1;
                let tx = val.get("bytes_tx").and_then(Value::as_u64).unwrap_or(0);
                let rx = val.get("bytes_rx").and_then(Value::as_u64).unwrap_or(0);
                network_summary.total_bytes_tx = network_summary.total_bytes_tx.saturating_add(tx);
                network_summary.total_bytes_rx = network_summary.total_bytes_rx.saturating_add(rx);
            }
            event_kind::MCP_DETECTED => {
                let val: Value = serde_json::from_str(&ev.payload_json)?;
                mcp_children.push(canonicalize_json_value(&val));
            }
            event_kind::SPIRAL_ALERT => {
                let val: Value = serde_json::from_str(&ev.payload_json)?;
                spiral_alerts.push(canonicalize_json_value(&val));
            }
            event_kind::REWIND => {
                let val: Value = serde_json::from_str(&ev.payload_json)?;
                rewinds.push(canonicalize_json_value(&val));
            }
            _ => {}
        }
    }

    Ok(AggregatedEvents {
        network_summary,
        mcp_children,
        spiral_alerts,
        rewinds,
    })
}

fn build_honest_security_notice(
    os_backend: &str,
    isolation_mode: &str,
    enforcement: &Value,
) -> String {
    let mut parts = Vec::new();

    match os_backend {
        "linux-tier1" => {
            parts.push(
                "Linux Tier 1 kernel isolation (User/Mount/PID/Net namespaces + Landlock + seccomp). Enforces kernel filesystem and network namespace boundaries; does not defend against Linux kernel zero-days."
                    .to_string(),
            );
        }
        "linux-tier2" => {
            parts.push(
                "Linux Tier 2 degraded isolation (no-userns: Landlock + seccomp + egress proxy env without user/network namespaces). Without netns, direct TCP egress depends on Landlock ABI >= 4 or kernel policy."
                    .to_string(),
            );
        }
        "macos-seatbelt" => {
            parts.push(
                "macOS Seatbelt (sandbox-exec) best-effort isolation with local egress proxy. Seatbelt is deprecated by Apple and does not provide hard Linux-equivalent namespace isolation."
                    .to_string(),
            );
        }
        "windows-audit" => {
            parts.push(
                "WARNING: Windows Audit-Only Mode (windows-audit) — NO kernel filesystem or network sandbox enforcement was active (Job Object cleanup + staged workspace + egress proxy env only). Do not treat this run as a hard security boundary."
                    .to_string(),
            );
        }
        other => {
            parts.push(format!(
                "Unknown OS enforcement backend '{other}'; treat isolation guarantees conservatively."
            ));
        }
    }

    if isolation_mode.eq_ignore_ascii_case("live") {
        parts.push(
            "Isolation mode was 'live': the sandboxed process accessed the host workspace directly (live TOCTOU window; no staged quarantine handoff)."
                .to_string(),
        );
    } else if isolation_mode.eq_ignore_ascii_case("staged") {
        parts.push(
            "Isolation mode was 'staged': edits ran in an isolated copy and were gated through host handoff quarantine."
                .to_string(),
        );
    }

    if enforcement.get("userns_active").and_then(Value::as_bool) == Some(false)
        && os_backend.starts_with("linux")
    {
        parts.push("no-userns active: unprivileged user namespaces were unavailable.".to_string());
    }

    let gaps = extract_str_array(enforcement, "gaps");
    if !gaps.is_empty() {
        parts.push(format!("Enforcement gaps: {}.", gaps.join("; ")));
    }

    let warnings = extract_str_array(enforcement, "warnings");
    if !warnings.is_empty() {
        parts.push(format!("Enforcement warnings: {}.", warnings.join("; ")));
    }

    parts.push(
        "Audit integrity note: offline receipt verification checks the unkeyed BLAKE3 chain in recorder.db; live tamper resistance during execution relied on the supervisor's ephemeral in-RAM keyed BLAKE3 MAC."
            .to_string(),
    );

    parts.join(" ")
}

/// Recursively rebuilds JSON objects with sorted keys (`BTreeMap`) so canonical serialization is
/// deterministic regardless of feature flags or map insertion order.
fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Strips ANSI escape sequences, control characters, and Unicode bidi overrides (Trojan Source),
/// normalizing newlines/tabs/line-separators to spaces.
fn strip_dangerous_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        // Strip 7-bit ANSI escape sequences:
        // - CSI: `ESC [ ... final_byte`
        // - OSC: `ESC ] ... (BEL | ESC \ | U+009C)`
        // - DCS (`ESC P`), APC (`ESC _`), PM (`ESC ^`), SOS (`ESC X`): `... (ESC \ | U+009C)`
        // - Other 2-byte `ESC <byte>` sequences.
        if ch == '\x1b' {
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                } else if next == ']' {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' || c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                } else if matches!(next, 'P' | '_' | '^' | 'X') {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{009C}' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                } else {
                    chars.next();
                }
            }
            continue;
        }

        // Strip 8-bit C1 CSI (`U+009B`) and ST-terminated strings (`DCS`/`SOS`/`OSC`/`PM`/`APC`).
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
        ) {
            let allow_bel = ch == '\u{009D}';
            while let Some(c) = chars.next() {
                if c == '\u{009C}' || (allow_bel && c == '\x07') {
                    break;
                }
                if c == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }

        // Drop Unicode bidirectional override/isolate characters and BOM.
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{FEFF}'
        ) {
            continue;
        }

        if ch == '\r' || ch == '\n' || ch == '\t' || ch == '\u{2028}' || ch == '\u{2029}' {
            out.push(' ');
            continue;
        }

        if ch.is_control() {
            continue;
        }

        out.push(ch);
    }
    out
}

/// Neutralizes GitHub Flavored Markdown (GFM) extended autolinks (`://`, `www.`, `mailto:`)
/// using HTML numeric character references so untrusted strings never render as clickable links.
fn neutralize_gfm_autolinks(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"://") {
            out.push_str("&#58;//");
            i += 3;
            continue;
        }
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(b"www.") {
            // `rest[..3]` is pure ASCII ("www" in original casing), so UTF-8 slice is always valid.
            out.push_str(&input[i..i + 3]);
            out.push_str("&#46;");
            i += 4;
            continue;
        }
        if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"mailto:") {
            out.push_str(&input[i..i + 6]);
            out.push_str("&#58;");
            i += 7;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Escapes untrusted text for safe inclusion inside Markdown prose and table cells.
fn sanitize_markdown_cell(input: &str) -> String {
    let cleaned = strip_dangerous_control_chars(input);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '`' => out.push_str("&#96;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '!' => out.push_str("\\!"),
            '#' => out.push_str("\\#"),
            '*' => out.push_str("\\*"),
            '_' => out.push_str("\\_"),
            '~' => out.push_str("\\~"),
            other => out.push(other),
        }
    }
    neutralize_gfm_autolinks(&out)
}

/// Sanitizes values placed inside inline backtick code spans so they can never break out of
/// `` `...` `` or inject table delimiters / control sequences. Returns `"-"` if the sanitized
/// result is empty so inline `` `` `` never breaks CommonMark backtick pairing.
fn sanitize_code_span(input: &str) -> String {
    let cleaned = strip_dangerous_control_chars(input);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '`' | '|' | '<' | '>' => out.push('?'),
            other => out.push(other),
        }
    }
    if out.is_empty() { "-".to_string() } else { out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_sanitizer_neutralizes_xss_links_tables_ansi_and_bidi() {
        let evil = "<script>alert(1)</script> | [click](javascript:evil) | \x1b[31mRED\x1b[0m\n| fake | row |\u{202E}txt.exe`code`";
        let safe = sanitize_markdown_cell(evil);
        assert!(!safe.contains("<script>"));
        assert!(!safe.contains('\n'));
        assert!(!safe.contains('\x1b'));
        assert!(!safe.contains('\u{202E}'));
        assert!(!safe.contains('`'));
        assert!(safe.contains("&lt;script&gt;"));
        assert!(safe.contains("\\|"));
        assert!(safe.contains("\\[click\\]\\(javascript:evil\\)"));
    }
}
