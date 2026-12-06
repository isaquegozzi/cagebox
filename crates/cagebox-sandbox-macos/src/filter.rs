use std::io::{self, Read, Write};

/// Maximum single-line buffer before flushing directly (Apple's deprecation warnings
/// and `sandbox-exec` error lines are always short single lines).
const MAX_LINE_BUFFER_BYTES: usize = 8192;

/// Summary produced by filtering `/usr/bin/sandbox-exec` stderr output.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StderrFilterResult {
    /// True if `forbidden-sandbox-reinit` or `sandbox_apply: Operation not permitted` was seen.
    pub nested_sandbox_detected: bool,
    /// Number of Apple `sandbox-exec: ... deprecated` warning lines suppressed.
    pub suppressed_deprecation_lines: usize,
    /// Diagnostic snippet captured when `sandbox-exec` itself reports a fatal error.
    pub sandbox_exec_error: Option<String>,
}

/// Returns `true` if `line` is Apple's `sandbox-exec` deprecation warning line.
pub fn is_sandbox_exec_deprecation_line(line: &str) -> bool {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("sandbox-exec:") && lower.contains("deprecated")
}

/// Returns `true` if `text` indicates macOS rejected a nested Seatbelt sandbox
/// (`forbidden-sandbox-reinit` or `sandbox_apply: Operation not permitted`).
pub fn is_nested_sandbox_stderr(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("forbidden-sandbox-reinit")
        || (lower.contains("sandbox_apply") && lower.contains("operation not permitted"))
        || (lower.contains("sandbox_init") && lower.contains("operation not permitted"))
}

/// Streams bytes from `reader` (child stderr) to `writer` (host stderr), stripping Apple's
/// `sandbox-exec: ... deprecated` warning line without dropping child output (including
/// non-UTF-8 bytes or lines without a trailing newline), and detecting nested-sandbox errors.
pub fn filter_stderr_reader<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
) -> io::Result<StderrFilterResult> {
    let mut result = StderrFilterResult::default();
    let mut chunk = [0u8; 4096];
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);

    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        let mut slice = &chunk[..n];
        while !slice.is_empty() {
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                line_buf.extend_from_slice(&slice[..=pos]);
                process_line(&line_buf, writer, &mut result)?;
                line_buf.clear();
                slice = &slice[pos + 1..];
            } else {
                line_buf.extend_from_slice(slice);
                slice = &[];
                if line_buf.len() >= MAX_LINE_BUFFER_BYTES {
                    // Long non-terminated output cannot be Apple's short deprecation line.
                    inspect_line_for_errors(&line_buf, &mut result);
                    writer.write_all(&line_buf)?;
                    writer.flush()?;
                    line_buf.clear();
                }
            }
        }
    }

    if !line_buf.is_empty() {
        process_line(&line_buf, writer, &mut result)?;
    }

    Ok(result)
}

fn inspect_line_for_errors(raw: &[u8], result: &mut StderrFilterResult) {
    let lossy = String::from_utf8_lossy(raw);
    if is_nested_sandbox_stderr(&lossy) {
        result.nested_sandbox_detected = true;
    }
    let trimmed = lossy.trim();
    if trimmed.to_ascii_lowercase().starts_with("sandbox-exec:")
        && !is_sandbox_exec_deprecation_line(trimmed)
        && result.sandbox_exec_error.is_none()
    {
        result.sandbox_exec_error = Some(trimmed.to_string());
    }
}

fn process_line<W: Write>(
    raw: &[u8],
    writer: &mut W,
    result: &mut StderrFilterResult,
) -> io::Result<()> {
    let lossy = String::from_utf8_lossy(raw);
    inspect_line_for_errors(raw, result);
    if is_sandbox_exec_deprecation_line(&lossy) {
        result.suppressed_deprecation_lines += 1;
        return Ok(());
    }
    writer.write_all(raw)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_deprecation_warning_preserving_child_stderr() {
        let input = b"sandbox-exec: warning: sandbox-exec is deprecated and may be removed.\nreal child error line\npartial tail";
        let mut out = Vec::new();
        let res = filter_stderr_reader(&input[..], &mut out).expect("filter should succeed");
        assert_eq!(res.suppressed_deprecation_lines, 1);
        assert!(!res.nested_sandbox_detected);
        assert_eq!(out, b"real child error line\npartial tail");
    }

    #[test]
    fn detects_nested_sandbox_errors() {
        for msg in [
            "sandbox-exec: sandbox_apply: Operation not permitted\n",
            "sandbox-exec: forbidden-sandbox-reinit\n",
            "sandbox_init: Operation not permitted\n",
        ] {
            let mut out = Vec::new();
            let res = filter_stderr_reader(msg.as_bytes(), &mut out).expect("filter");
            assert!(res.nested_sandbox_detected, "failed to detect: {msg}");
        }
    }

    #[test]
    fn preserves_non_utf8_bytes_losslessly() {
        let input = b"sandbox-exec: deprecated notice\n\xff\xfe\x00binary\n";
        let mut out = Vec::new();
        let res = filter_stderr_reader(&input[..], &mut out).expect("filter");
        assert_eq!(res.suppressed_deprecation_lines, 1);
        assert_eq!(out, b"\xff\xfe\x00binary\n");
    }
}
