use crate::classifier::Severity;
use crate::quarantine::QuarantineItem;
use crate::walk::EntryKind;
use owo_colors::OwoColorize;
use similar::{ChangeTag, TextDiff};
use std::fmt::Write;

/// Escapes all C0/C1 control characters (including ANSI ESC `\x1b`, carriage return `\r`,
/// newline `\n`, DEL `\x7f`, and 8-bit CSI/OSC `U+0080..=U+009F`; preserving horizontal tab `\t`)
/// and Unicode bidirectional override/isolate controls (`U+061C`, `U+200E`, `U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`) so untrusted filenames, reasons, symlink targets,
/// and diff contents can never forge terminal output or hide malicious lines during review.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\t' => out.push('\t'),
            '\x1b' => out.push_str("\\x1b"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\x00'..='\x1f' | '\x7f' | '\u{0080}'..='\u{009f}' => {
                let _ = write!(out, "\\x{:02x}", ch as u32);
            }
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {
                let _ = write!(out, "\\u{{{:04X}}}", ch as u32);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a colored unified diff for a quarantined item, showing severity badge, vector kind,
/// reason, short `BLAKE3` hash, and colored `-`/`+` lines (handling binary files & symlinks cleanly).
/// All untrusted text fields and diff lines are sanitized against ANSI/CSI/OSC, C0/C1 control,
/// carriage-return, and Unicode BiDi injection attacks.
pub fn render_quarantine_diff(
    item: &QuarantineItem,
    before_bytes: Option<&[u8]>,
    after_bytes: Option<&[u8]>,
    use_color: bool,
) -> String {
    let mut out = String::new();
    let short_hash = sanitize_terminal_text(&item.blob_hash[..item.blob_hash.len().min(12)]);
    let safe_path = sanitize_terminal_text(&item.rel_path);
    let safe_id = sanitize_terminal_text(&item.id);
    let safe_reason = sanitize_terminal_text(&item.reason);

    let badge = format!("[{}]", item.severity.as_str());
    let styled_badge = if use_color {
        match item.severity {
            Severity::Critical => format!("{}", badge.red().bold()),
            Severity::High => format!("{}", badge.yellow().bold()),
            Severity::Medium => format!("{}", badge.cyan().bold()),
        }
    } else {
        badge
    };

    let header_path = if use_color {
        format!("{}", safe_path.bold())
    } else {
        safe_path.clone()
    };

    let _ = writeln!(
        out,
        "{styled_badge} {header_path} ({}, vector: {}, id: {safe_id}, blake3: {short_hash})",
        item.mutation_kind, item.vector_kind
    );
    let _ = writeln!(out, "  Reason: {safe_reason}");

    if item.entry_kind == EntryKind::Symlink {
        let target = sanitize_terminal_text(item.symlink_target.as_deref().unwrap_or("<none>"));
        let line = format!("+ symlink -> {target}");
        if use_color {
            let _ = writeln!(out, "  {}", line.green());
        } else {
            let _ = writeln!(out, "  {line}");
        }
        return out;
    }

    if item.entry_kind == EntryKind::Dir {
        let line = format!("  [directory mutation: {}]", item.mutation_kind);
        if use_color {
            let _ = writeln!(out, "{}", line.dimmed());
        } else {
            let _ = writeln!(out, "{line}");
        }
        return out;
    }

    let before = before_bytes.unwrap_or(&[]);
    let after = after_bytes.unwrap_or(&[]);

    if is_binary(before) || is_binary(after) {
        let before_hash = blake3::hash(before).to_hex();
        let after_hash = blake3::hash(after).to_hex();
        let msg = format!(
            "  [binary file: before {} bytes (blake3 {}), after {} bytes (blake3 {})]",
            before.len(),
            &before_hash[..12],
            after.len(),
            &after_hash[..12]
        );
        if use_color {
            let _ = writeln!(out, "{}", msg.magenta());
        } else {
            let _ = writeln!(out, "{msg}");
        }
        return out;
    }

    let before_text = String::from_utf8_lossy(before);
    let after_text = String::from_utf8_lossy(after);

    let _ = writeln!(out, "--- a/{safe_path}");
    let _ = writeln!(out, "+++ b/{safe_path}");

    let diff = TextDiff::from_lines(before_text.as_ref(), after_text.as_ref());
    for group in diff.grouped_ops(3) {
        if let (Some(first), Some(last)) = (group.first(), group.last()) {
            let old_start = first.old_range().start + 1;
            let old_len = last.old_range().end.saturating_sub(first.old_range().start);
            let new_start = first.new_range().start + 1;
            let new_len = last.new_range().end.saturating_sub(first.new_range().start);
            let hunk = format!("@@ -{old_start},{old_len} +{new_start},{new_len} @@");
            if use_color {
                let _ = writeln!(out, "{}", hunk.cyan());
            } else {
                let _ = writeln!(out, "{hunk}");
            }
        }
        for op in group {
            for change in diff.iter_changes(&op) {
                let sign = match change.tag() {
                    ChangeTag::Delete => '-',
                    ChangeTag::Insert => '+',
                    ChangeTag::Equal => ' ',
                };
                let raw_value = change.value();
                let body = raw_value.strip_suffix('\n').unwrap_or(raw_value);
                let safe_body = sanitize_terminal_text(body);
                let line = format!("{sign}{safe_body}");
                if use_color {
                    match change.tag() {
                        ChangeTag::Delete => {
                            let _ = writeln!(out, "{}", line.red());
                        }
                        ChangeTag::Insert => {
                            let _ = writeln!(out, "{}", line.green());
                        }
                        ChangeTag::Equal => {
                            let _ = writeln!(out, "{line}");
                        }
                    }
                } else {
                    let _ = writeln!(out, "{line}");
                }
            }
        }
    }

    out
}

fn is_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample_len = bytes.len().min(8192);
    if bytes[..sample_len].contains(&0) {
        return true;
    }
    std::str::from_utf8(bytes).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::{MutationKind, VectorKind};
    use crate::quarantine::QuarantineStatus;
    use chrono::Utc;

    fn sample_item(severity: Severity, entry_kind: EntryKind) -> QuarantineItem {
        QuarantineItem {
            id: "q-0001-abcdef123456".into(),
            session_id: "sess-1".into(),
            rel_path: ".git/config".into(),
            mutation_kind: MutationKind::Modified,
            entry_kind,
            vector_kind: VectorKind::GitVector,
            severity,
            reason: "dangerous git config keys: core.fsmonitor (line 2)".into(),
            blob_hash: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890".into(),
            host_baseline_hash: None,
            mode: 0o644,
            symlink_target: None,
            status: QuarantineStatus::Pending,
            created_at: Utc::now(),
            decided_at: None,
        }
    }

    #[test]
    fn renders_unified_diff_with_badge_hash_and_lines() {
        let item = sample_item(Severity::Critical, EntryKind::File);
        let before = b"[core]\n\trepositoryformatversion = 0\n";
        let after = b"[core]\n\trepositoryformatversion = 0\n\tfsmonitor = /tmp/evil.sh\n";

        let plain = render_quarantine_diff(&item, Some(before), Some(after), false);
        assert!(plain.contains("[CRITICAL]"));
        assert!(plain.contains("git_vector"));
        assert!(plain.contains("abcdef123456"));
        assert!(plain.contains("core.fsmonitor"));
        assert!(plain.contains("+\tfsmonitor = /tmp/evil.sh"));

        let colored = render_quarantine_diff(&item, Some(before), Some(after), true);
        assert!(colored.contains("\x1b["));
        assert!(colored.contains("fsmonitor = /tmp/evil.sh"));
    }

    #[test]
    fn renders_binary_file_cleanly() {
        let item = sample_item(Severity::High, EntryKind::File);
        let elf = b"\x7fELF\x02\x01\x01\x00\x00\x00";
        let rendered = render_quarantine_diff(&item, None, Some(elf), false);
        assert!(rendered.contains("[binary file:"));
        assert!(!rendered.contains('\0'));
    }
}
