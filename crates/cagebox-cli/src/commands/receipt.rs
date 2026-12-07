use crate::cli::{ReceiptArgs, ReceiptCommand, ReceiptFormat};
use crate::context::{
    current_workspace_root, is_macos_system_alias, is_symlink_or_reparse, short_hash,
    state_paths_for_workspace,
};
use crate::error::CliError;
use crate::ui::{colors_enabled, write_header, write_kv, write_ok, write_warn};
use cagebox_handoff::{atomic_write_file_checked, safe_read_regular_file, sanitize_terminal_text};
use cagebox_snapshot::{
    ExecutionReceipt, FlightRecorder, generate_receipt, render_receipt_markdown,
    validate_session_id, verify_receipt,
};
use owo_colors::OwoColorize;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// Upper bound on JSON receipt files accepted by `cagebox receipt verify` (16 MiB anti-DoS cap).
const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;

/// Executes `cagebox receipt [<session-id>] [--format markdown|json] [--out <path>]`
/// or `cagebox receipt verify <receipt.json> [--offline]`.
pub fn run_receipt(args: &ReceiptArgs) -> Result<(), CliError> {
    let ws = current_workspace_root()?;
    let mut stdout = io::stdout();
    run_receipt_in(&ws, None, args, colors_enabled(), &mut stdout)
}

/// Executes `cagebox receipt` against an explicit workspace and optional state root.
pub fn run_receipt_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &ReceiptArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    match &args.action {
        Some(ReceiptCommand::Verify { path, offline }) => run_receipt_verify_in(
            workspace_root,
            state_dir_override,
            path,
            *offline,
            color,
            writer,
        ),
        None => run_receipt_export_in(workspace_root, state_dir_override, args, color, writer),
    }
}

fn run_receipt_export_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    args: &ReceiptArgs,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;
    if !paths.recorder_db_path.is_file() {
        return Err(CliError::NotFound(
            "no Flight Recorder database found for this workspace yet".into(),
        ));
    }

    let recorder = FlightRecorder::open(&paths.recorder_db_path)?;
    let session_id = match args.session_id.as_deref() {
        Some(explicit) => {
            validate_session_id(explicit)?;
            if recorder.get_session(explicit)?.is_none() {
                return Err(CliError::NotFound(format!(
                    "session '{explicit}' not found in Flight Recorder"
                )));
            }
            explicit.to_string()
        }
        None => {
            recorder
                .latest_session()?
                .ok_or_else(|| {
                    CliError::NotFound("no sessions recorded in Flight Recorder yet".into())
                })?
                .id
        }
    };

    let receipt = generate_receipt(&recorder, &session_id)?;
    let format = args.format.unwrap_or(ReceiptFormat::Markdown);
    let rendered = match format {
        ReceiptFormat::Markdown => render_receipt_markdown(&receipt),
        ReceiptFormat::Json => {
            let mut json = serde_json::to_string_pretty(&receipt)?;
            json.push('\n');
            json
        }
    };

    if let Some(out_path) = &args.out {
        let (dest, anchor_root) = if out_path.is_absolute() {
            (out_path.to_path_buf(), None)
        } else {
            (workspace_root.join(out_path), Some(workspace_root))
        };
        validate_safe_output_path(&dest)?;
        atomic_write_file_checked(&dest, rendered.as_bytes(), 0o600, anchor_root)?;
        let format_name = match format {
            ReceiptFormat::Markdown => "markdown",
            ReceiptFormat::Json => "json",
        };
        write_ok(
            writer,
            &format!(
                "Wrote {format_name} receipt for session {} (blake3:{}) to {}",
                sanitize_terminal_text(&receipt.session_id),
                sanitize_terminal_text(short_hash(&receipt.receipt_hash)),
                sanitize_terminal_text(&dest.display().to_string())
            ),
            color,
        )?;
    } else {
        writer.write_all(rendered.as_bytes())?;
    }

    Ok(())
}

fn run_receipt_verify_in<W: Write>(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
    path: &Path,
    offline: bool,
    color: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    let target_path = resolve_path(workspace_root, path);

    // Reject parent-directory symlinks and Windows NTFS reparse points before touching the leaf
    // (`MED-M3-03`, `EXP-074`).
    validate_safe_verify_parents(workspace_root, path, &target_path)?;

    let receipt_bytes = read_receipt_bytes_safe(workspace_root, path, &target_path)?;
    let receipt: ExecutionReceipt = serde_json::from_slice(&receipt_bytes)?;

    let paths = state_paths_for_workspace(workspace_root, state_dir_override)?;
    let recorder = if offline {
        write_warn(
            writer,
            "Offline verification (--offline): checking schema & receipt_hash only; Flight Recorder (recorder.db) cross-check skipped.",
            color,
        )?;
        None
    } else if paths.recorder_db_path.is_file() {
        Some(FlightRecorder::open(&paths.recorder_db_path)?)
    } else {
        // Fail closed (`HIGH-M3-03`, `EXP-065`): never silently downgrade to unkeyed offline check.
        return Err(CliError::NotFound(
            "no local recorder.db found for this workspace; refusing to downgrade to offline verification (pass --offline to check receipt_hash only)".into(),
        ));
    };

    let verification = verify_receipt(&receipt, recorder.as_ref())?;

    write_header(writer, "Proof-of-Execution Receipt Verification", color)?;
    write_kv(
        writer,
        "file",
        &sanitize_terminal_text(&target_path.display().to_string()),
        color,
    )?;
    write_kv(
        writer,
        "session_id",
        &sanitize_terminal_text(&verification.session_id),
        color,
    )?;
    write_kv(
        writer,
        "receipt_hash",
        &format!(
            "{} (blake3:{})",
            pass_fail_label(verification.receipt_hash_valid, color),
            sanitize_terminal_text(short_hash(&receipt.receipt_hash))
        ),
        color,
    )?;
    let recorder_summary = if verification.recorder_checked {
        let chain_ok = verification.recorder_chain_valid.unwrap_or(false);
        format!(
            "checked (event chain: {})",
            pass_fail_label(chain_ok, color)
        )
    } else {
        "not checked (offline)".to_string()
    };
    write_kv(writer, "recorder_db", &recorder_summary, color)?;
    write_kv(
        writer,
        "mismatches",
        &verification.mismatches.len().to_string(),
        color,
    )?;

    for mismatch in &verification.mismatches {
        write_warn(writer, &sanitize_terminal_text(mismatch), color)?;
    }

    if verification.is_valid() {
        write_ok(writer, "Receipt integrity verified.", color)?;
        Ok(())
    } else {
        Err(CliError::InvalidArgument(format!(
            "receipt verification failed for '{}' ({} mismatch(es))",
            target_path.display(),
            verification.mismatches.len()
        )))
    }
}

fn resolve_path(workspace_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace_root.join(path)
    }
}

fn validate_safe_output_path(dest: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(CliError::InvalidArgument(format!(
                    "refusing to overwrite symlink or reparse point at '{}'",
                    dest.display()
                )));
            }
            if meta.file_type().is_dir() {
                return Err(CliError::InvalidArgument(format!(
                    "cannot write receipt: '{}' is a directory",
                    dest.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::Io(e)),
    }
    Ok(())
}

fn validate_safe_verify_parents(
    workspace_root: &Path,
    raw_path: &Path,
    target_path: &Path,
) -> Result<(), CliError> {
    if raw_path.is_relative() {
        return validate_relative_verify_parents(workspace_root, raw_path, target_path);
    }

    if let Ok(rel) = target_path.strip_prefix(workspace_root) {
        validate_relative_verify_parents(workspace_root, rel, target_path)?;
    }

    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
        && !is_macos_system_alias(parent)
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(CliError::InvalidArgument(format!(
                        "refusing to verify receipt through symlink or reparse parent directory '{}'",
                        parent.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CliError::NotFound(format!(
                    "receipt file not found: {}",
                    target_path.display()
                )));
            }
            Err(e) => return Err(CliError::Io(e)),
        }
    }

    Ok(())
}

fn validate_relative_verify_parents(
    workspace_root: &Path,
    rel: &Path,
    target_path: &Path,
) -> Result<(), CliError> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = workspace_root.to_path_buf();
    for comp in parent.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = match fs::symlink_metadata(&cur) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(CliError::NotFound(format!(
                            "receipt file not found: {}",
                            target_path.display()
                        )));
                    }
                    Err(e) => return Err(CliError::Io(e)),
                };
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(CliError::InvalidArgument(format!(
                        "refusing to verify receipt through symlink or reparse parent directory '{}'",
                        cur.display()
                    )));
                }
            }
            Component::ParentDir => {
                cur.push("..");
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && is_symlink_or_reparse(&meta)
                {
                    return Err(CliError::InvalidArgument(format!(
                        "refusing to verify receipt through symlink or reparse parent directory '{}'",
                        cur.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(())
}

fn read_receipt_bytes_safe(
    workspace_root: &Path,
    raw_path: &Path,
    target_path: &Path,
) -> Result<Vec<u8>, CliError> {
    #[cfg(unix)]
    if raw_path.is_relative()
        && !raw_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return read_relative_receipt_unix_dirfd(workspace_root, raw_path, target_path);
    }

    #[cfg(not(unix))]
    let _ = (workspace_root, raw_path);

    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(CliError::InvalidArgument(format!(
                    "refusing to verify symlink or reparse receipt at '{}'",
                    target_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CliError::InvalidArgument(format!(
                    "receipt path '{}' is not a regular file",
                    target_path.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CliError::NotFound(format!(
                "receipt file not found: {}",
                target_path.display()
            )));
        }
        Err(e) => return Err(CliError::Io(e)),
    }

    let safe_read = safe_read_regular_file(target_path, MAX_RECEIPT_BYTES)?;
    Ok(safe_read.bytes)
}

#[cfg(unix)]
fn read_relative_receipt_unix_dirfd(
    workspace_root: &Path,
    rel_path: &Path,
    target_path: &Path,
) -> Result<Vec<u8>, CliError> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let mut segments: Vec<CString> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                let c = CString::new(seg.as_bytes()).map_err(|_| {
                    CliError::InvalidArgument(format!(
                        "receipt path '{}' contains NUL byte",
                        target_path.display()
                    ))
                })?;
                segments.push(c);
            }
            _ => {
                return Err(CliError::InvalidArgument(format!(
                    "invalid relative receipt path '{}'",
                    rel_path.display()
                )));
            }
        }
    }
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(CliError::InvalidArgument(format!(
            "receipt path '{}' has no filename",
            target_path.display()
        )));
    };

    let root_c = CString::new(workspace_root.as_os_str().as_bytes()).map_err(|_| {
        CliError::InvalidArgument(format!(
            "workspace path '{}' contains NUL byte",
            workspace_root.display()
        ))
    })?;
    // SAFETY: `root_c` is a valid NUL-terminated path string.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(CliError::InvalidArgument(format!(
                "refusing to verify receipt under symlink workspace '{}'",
                workspace_root.display()
            )));
        }
        return Err(CliError::Io(err));
    }
    // SAFETY: `root_fd` is a newly opened valid file descriptor.
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for seg in parents {
        // SAFETY: `dir_fd` is a valid directory fd and `seg` is a NUL-terminated segment.
        let next_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => CliError::InvalidArgument(format!(
                    "refusing to verify receipt through symlink or non-directory parent for '{}'",
                    target_path.display()
                )),
                Some(libc::ENOENT) => {
                    CliError::NotFound(format!("receipt file not found: {}", target_path.display()))
                }
                _ => CliError::Io(err),
            });
        }
        // SAFETY: `next_fd` is a newly opened valid file descriptor.
        dir_fd = unsafe { OwnedFd::from_raw_fd(next_fd) };
    }

    // SAFETY: `dir_fd` is a verified anchored directory fd and `leaf` is a NUL-terminated name.
    let file_fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        let err = io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ELOOP) => CliError::InvalidArgument(format!(
                "refusing to verify symlink receipt at '{}'",
                target_path.display()
            )),
            Some(libc::ENOENT) => {
                CliError::NotFound(format!("receipt file not found: {}", target_path.display()))
            }
            _ => CliError::Io(err),
        });
    }
    // SAFETY: `file_fd` is a newly opened valid file descriptor.
    let file = unsafe { fs::File::from_raw_fd(file_fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(CliError::InvalidArgument(format!(
            "receipt path '{}' is not a regular file",
            target_path.display()
        )));
    }
    if meta.len() > MAX_RECEIPT_BYTES {
        return Err(CliError::InvalidArgument(format!(
            "receipt file '{}' exceeds maximum allowed {} bytes",
            target_path.display(),
            MAX_RECEIPT_BYTES
        )));
    }

    let mut bytes = Vec::with_capacity((meta.len().min(64 * 1024)) as usize);
    file.take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_RECEIPT_BYTES {
        return Err(CliError::InvalidArgument(format!(
            "receipt file '{}' exceeded maximum allowed {} bytes",
            target_path.display(),
            MAX_RECEIPT_BYTES
        )));
    }
    Ok(bytes)
}

fn pass_fail_label(ok: bool, color: bool) -> String {
    match (ok, color) {
        (true, true) => format!("{}", "PASS".green().bold()),
        (true, false) => "PASS".to_string(),
        (false, true) => format!("{}", "FAIL".red().bold()),
        (false, false) => "FAIL".to_string(),
    }
}
