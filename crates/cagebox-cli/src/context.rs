use crate::error::CliError;
use cagebox_policy::schema::MAX_POLICY_BYTES;
use cagebox_policy::{Policy, PolicyError};
use cagebox_snapshot::{FlightRecorder, ProjectStatePaths, validate_session_id};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Returns `true` if `meta` is a Unix symlink or a Windows symlink/NTFS reparse point (junction).
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Returns `true` if `path` is one of macOS's built-in root system aliases (`/tmp`, `/var`, `/etc`).
#[cfg(target_os = "macos")]
pub(crate) fn is_macos_system_alias(path: &Path) -> bool {
    matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
}

/// Returns `false` on non-macOS operating systems.
#[cfg(not(target_os = "macos"))]
pub(crate) fn is_macos_system_alias(_path: &Path) -> bool {
    false
}

/// Default project policy file name searched in the workspace root.
pub const DEFAULT_POLICY_FILENAME: &str = "cagebox.toml";

/// Loaded effective policy together with its source path (if any) and deterministic `BLAKE3` hash.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub policy: Policy,
    pub policy_path: Option<PathBuf>,
    pub policy_hash: String,
}

/// Returns the current working directory as the workspace root.
pub fn current_workspace_root() -> Result<PathBuf, CliError> {
    Ok(std::env::current_dir()?)
}

/// Resolves the current user's home directory across Linux, macOS, and Windows.
pub fn resolve_home_dir() -> Result<PathBuf, CliError> {
    #[cfg(unix)]
    {
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home));
        }
        Err(CliError::InvalidArgument(
            "HOME environment variable is not set".into(),
        ))
    }

    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return Ok(PathBuf::from(profile));
        }
        if let (Some(drive), Some(path)) =
            (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
            && !drive.is_empty()
            && !path.is_empty()
        {
            let mut combined = drive;
            combined.push(path);
            return Ok(PathBuf::from(combined));
        }
        Err(CliError::InvalidArgument(
            "USERPROFILE environment variable is not set".into(),
        ))
    }

    #[cfg(not(any(unix, windows)))]
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home));
        }
        Err(CliError::InvalidArgument(
            "unable to determine user home directory".into(),
        ))
    }
}

/// Resolves [`ProjectStatePaths`] for `workspace_root`, optionally anchored under a custom
/// `state_dir_override` (useful for isolated tests).
pub fn state_paths_for_workspace(
    workspace_root: &Path,
    state_dir_override: Option<&Path>,
) -> Result<ProjectStatePaths, CliError> {
    match state_dir_override {
        Some(base) => Ok(ProjectStatePaths::for_workspace_in(base, workspace_root)?),
        None => Ok(ProjectStatePaths::for_workspace(workspace_root)?),
    }
}

/// Loads the effective merged [`Policy`] for `workspace_root`.
///
/// Precedence:
/// 1. Built-in fail-closed defaults
/// 2. Preset (`cli_preset` overrides `[cagebox].preset` in project policy)
/// 3. Project policy (`explicit_policy_path`, or `<workspace_root>/cagebox.toml` if present)
///
/// Security invariants (`CRIT-M3-04`, `EXP-062`):
/// - Rejects symlink / Windows reparse-point parent components and policy targets BEFORE reading.
/// - Rejects non-regular files (FIFOs/sockets/devices/dirs) and files exceeding `MAX_POLICY_BYTES`.
/// - Delegates final read to `Policy::load_from_path`, which enforces `O_NOFOLLOW | O_NONBLOCK`.
pub fn load_effective_policy(
    workspace_root: &Path,
    cli_preset: Option<&str>,
    explicit_policy_path: Option<&Path>,
) -> Result<LoadedPolicy, CliError> {
    let policy_path = match explicit_policy_path {
        Some(p) => {
            let resolved = if p.is_absolute() {
                validate_absolute_policy_parent(workspace_root, p)?;
                p.to_path_buf()
            } else {
                validate_relative_policy_parents(workspace_root, p)?;
                workspace_root.join(p)
            };
            match fs::symlink_metadata(&resolved) {
                Ok(meta) => {
                    validate_policy_file_metadata(&resolved, &meta)?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(CliError::NotFound(format!(
                        "policy file not found: {}",
                        resolved.display()
                    )));
                }
                Err(e) => return Err(CliError::Io(e)),
            }
            Some(resolved)
        }
        None => {
            let candidate = workspace_root.join(DEFAULT_POLICY_FILENAME);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    validate_policy_file_metadata(&candidate, &meta)?;
                    Some(candidate)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(CliError::Io(e)),
            }
        }
    };

    let policy = Policy::load_from_path(cli_preset, policy_path.as_deref())?;
    let policy_hash = format_policy_hash(&policy)?;

    Ok(LoadedPolicy {
        policy,
        policy_path,
        policy_hash,
    })
}

fn validate_policy_file_metadata(path: &Path, meta: &fs::Metadata) -> Result<(), CliError> {
    if is_symlink_or_reparse(meta) {
        return Err(CliError::Policy(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: "policy file must not be a symlink or reparse point".into(),
        }));
    }
    if !meta.file_type().is_file() {
        return Err(CliError::Policy(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: "policy file must be a regular file (FIFOs/dirs/devices are rejected)".into(),
        }));
    }
    if meta.len() > MAX_POLICY_BYTES {
        return Err(CliError::Policy(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "policy file size {} bytes exceeds maximum allowed {} bytes",
                meta.len(),
                MAX_POLICY_BYTES
            ),
        }));
    }
    Ok(())
}

fn validate_relative_policy_parents(workspace_root: &Path, rel: &Path) -> Result<(), CliError> {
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
                            "policy file not found: {}",
                            workspace_root.join(rel).display()
                        )));
                    }
                    Err(e) => return Err(CliError::Io(e)),
                };
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(CliError::Policy(PolicyError::InvalidPath {
                        path: cur.display().to_string(),
                        reason: "policy parent directory must not be a symlink or reparse point"
                            .into(),
                    }));
                }
            }
            Component::ParentDir => {
                cur.push("..");
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && is_symlink_or_reparse(&meta)
                {
                    return Err(CliError::Policy(PolicyError::InvalidPath {
                        path: cur.display().to_string(),
                        reason: "policy parent directory must not be a symlink or reparse point"
                            .into(),
                    }));
                }
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(())
}

fn validate_absolute_policy_parent(workspace_root: &Path, abs_path: &Path) -> Result<(), CliError> {
    // If the absolute path lies inside `workspace_root`, validate every intermediate component
    // between `workspace_root` and the policy leaf.
    if let Ok(rel) = abs_path.strip_prefix(workspace_root) {
        return validate_relative_policy_parents(workspace_root, rel);
    }
    if let Some(parent) = abs_path.parent()
        && !parent.as_os_str().is_empty()
        && !is_macos_system_alias(parent)
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(CliError::Policy(PolicyError::InvalidPath {
                        path: parent.display().to_string(),
                        reason: "policy parent directory must not be a symlink or reparse point"
                            .into(),
                    }));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::Io(e)),
        }
    }
    Ok(())
}

/// Computes the deterministic `BLAKE3` hex digest of `policy`.
pub fn format_policy_hash(policy: &Policy) -> Result<String, CliError> {
    Ok(policy.policy_hash()?)
}

/// Returns a short display prefix (12 hex chars) of a `BLAKE3` digest.
pub fn short_hash(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

/// Resolves a session ID from an explicit `--session` argument, the Flight Recorder's latest
/// session, or a fallback state subdirectory scan (`quarantine/` or `snapshots/`).
pub fn resolve_session_id(
    paths: &ProjectStatePaths,
    explicit_session: Option<&str>,
    fallback_dir: Option<&Path>,
) -> Result<Option<String>, CliError> {
    if let Some(id) = explicit_session {
        validate_session_id(id)?;
        return Ok(Some(id.to_string()));
    }

    if paths.recorder_db_path.is_file() {
        let recorder = FlightRecorder::open(&paths.recorder_db_path)?;
        if let Some(latest) = recorder.latest_session()? {
            return Ok(Some(latest.id));
        }
    }

    if let Some(dir) = fallback_dir
        && dir.is_dir()
    {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let meta = fs::symlink_metadata(entry.path())?;
            if !meta.file_type().is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && validate_session_id(name).is_ok()
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        if let Some(last) = names.pop() {
            return Ok(Some(last));
        }
    }

    Ok(None)
}
