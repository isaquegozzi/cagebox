use crate::error::HandoffError;
use cagebox_policy::Policy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_SYMLINK_BRANCHES: usize = 64;

/// Maximum directory nesting depth allowed during workspace walking (`HIGH-M2-05`).
pub const MAX_WALK_DEPTH: usize = 128;

/// Strips SUID (`0o4000`), SGID (`0o2000`), sticky (`0o1000`), and file-type bits.
pub const fn strip_special_mode_bits(mode: u32) -> u32 {
    mode & 0o0777
}

/// Filesystem entry type tracked by the safe walker and baseline manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

impl EntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
        }
    }
}

/// Result of safely opening and reading a regular file (`lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat`).
#[derive(Debug, Clone)]
pub struct SafeFileRead {
    pub bytes: Vec<u8>,
    pub blake3_hash: String,
    /// Permission mode stripped to `mode & 0o0777`.
    pub mode: u32,
    /// Original raw Unix mode before stripping.
    pub raw_mode: u32,
    pub size: u64,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
}

/// Single walked entry in a workspace tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkEntry {
    pub rel_path: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Permission mode stripped to `mode & 0o0777`.
    pub mode: u32,
    /// True if the source entry carried SUID, SGID, or sticky bits (which were stripped).
    pub had_special_bits: bool,
    /// `BLAKE3` hex digest for regular files (or target string digest for symlinks).
    pub hash: Option<String>,
    /// Raw symlink target string if `kind == EntryKind::Symlink`.
    pub symlink_target: Option<String>,
    /// True if a symlink resolves outside workspace root or into `.git/`.
    pub symlink_escapes: bool,
    pub nlink: u64,
    pub dev: u64,
    pub ino: u64,
    /// True if `nlink > 1` crosses workspace boundary or links multiple workspace entries.
    pub is_cross_boundary_hardlink: bool,
    /// Optional cached bytes for small semantic manifest files (`package.json`, `Cargo.toml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_bytes: Option<Vec<u8>>,
}

/// A file or special node rejected during safe directory walking without hanging or OOMing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalkRejection {
    pub rel_path: String,
    pub reason: String,
}

/// Pre-session baseline snapshot manifest for 3-way drift detection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub entries: BTreeMap<String, WalkEntry>,
}

/// Options controlling `walk_workspace`.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_file_size_bytes: u64,
    pub max_files: usize,
    /// If true, returns an immediate `Err(HandoffError)` on special files or oversized/sparse files.
    /// If false, records them in `WalkOutput::rejected` and omits them from `entries`.
    pub fail_on_rejected: bool,
    /// Optional list of normalized directory names/prefixes to skip descending into (e.g. `.git` when `!sync_git_dir`).
    pub skip_git_dir: bool,
    /// Optional ephemeral dir globs (e.g. `node_modules/**`, `target/**`) to skip descending into.
    pub skip_ephemeral_globs: Vec<String>,
    /// Whether to cache raw bytes for semantic manifests (`package.json`, `Cargo.toml`).
    pub cache_manifest_bytes: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_file_size_bytes: 104_857_600,
            max_files: 100_000,
            fail_on_rejected: false,
            skip_git_dir: false,
            skip_ephemeral_globs: Vec::new(),
            cache_manifest_bytes: true,
        }
    }
}

/// Complete output of `walk_workspace`.
#[derive(Debug, Clone, Default)]
pub struct WalkOutput {
    pub manifest: WorkspaceManifest,
    pub rejected: Vec<WalkRejection>,
    pub skipped_ephemeral: Vec<String>,
    pub skipped_git: Vec<String>,
}

/// Validates and normalizes a workspace-relative path to forward slashes.
/// Rejects empty paths, leading `/`, `..`, `\`, `:`, control chars (including NUL),
/// Windows drive prefixes, NTFS ADS (`:$DATA`), and NTFS trailing dots/spaces.
pub fn validate_rel_path(rel_path: &str) -> Result<String, HandoffError> {
    validate_rel_path_inner(rel_path, true)
}

/// Structural path validation for freezing suspicious paths in `QuarantineStore::hold`:
/// strictly rejects empty paths, NUL/control characters, `\`, leading `/`, `..`, and Windows
/// drive prefixes, while still permitting NTFS-trick filenames (like `cagebox.toml.`,
/// `Makefile `, or `cagebox.toml::$DATA`) to be recorded in quarantine for review.
/// Writing to host (`approve` / `apply_safe_operations`) ALWAYS enforces strict [`validate_rel_path`].
pub(crate) fn validate_quarantine_rel_path(rel_path: &str) -> Result<String, HandoffError> {
    validate_rel_path_inner(rel_path, false)
}

fn validate_rel_path_inner(
    rel_path: &str,
    reject_ntfs_tricks: bool,
) -> Result<String, HandoffError> {
    if rel_path.is_empty() {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "path cannot be empty".into(),
        });
    }
    if rel_path.contains('\0') {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "path contains NUL byte".into(),
        });
    }
    if rel_path.chars().any(char::is_control) {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "path contains control character".into(),
        });
    }
    if rel_path.contains('\\') {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "backslash path separator is forbidden".into(),
        });
    }
    if rel_path.starts_with('/') {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "path must be relative, not absolute".into(),
        });
    }
    let path = Path::new(rel_path);
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| HandoffError::InvalidRelativePath {
                        path: rel_path.to_string(),
                        reason: "path contains non-UTF-8 segment".into(),
                    })?;
                if s.is_empty() {
                    continue;
                }
                if is_windows_drive_prefix(s) {
                    return Err(HandoffError::InvalidRelativePath {
                        path: rel_path.to_string(),
                        reason: "Windows drive prefix is forbidden".into(),
                    });
                }
                if reject_ntfs_tricks {
                    if s.contains(':') {
                        return Err(HandoffError::InvalidRelativePath {
                            path: rel_path.to_string(),
                            reason: "colon / NTFS alternate data stream is forbidden".into(),
                        });
                    }
                    if s.ends_with('.') || s.ends_with(' ') {
                        return Err(HandoffError::InvalidRelativePath {
                            path: rel_path.to_string(),
                            reason: "trailing dot or space segment is forbidden".into(),
                        });
                    }
                }
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(HandoffError::InvalidRelativePath {
                    path: rel_path.to_string(),
                    reason: "path traversal '..' is forbidden".into(),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(HandoffError::InvalidRelativePath {
                    path: rel_path.to_string(),
                    reason: "absolute or prefixed path is forbidden".into(),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(HandoffError::InvalidRelativePath {
            path: rel_path.to_string(),
            reason: "path resolves to empty relative path".into(),
        });
    }
    Ok(parts.join("/"))
}

fn is_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns true if `meta` refers to a symlink or (on Windows) an NTFS reparse point / junction.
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

/// Safely reads a regular file without ever hanging on FIFOs/devices or OOMing on sparse files.
///
/// Sequence:
/// 1. `symlink_metadata` (`lstat`) FIRST: rejects symlinks, FIFOs, sockets, char/block devices, dirs.
/// 2. Rejects `lstat.len() > max_file_size_bytes` BEFORE opening (sparse-file DoS guard).
/// 3. Opens on Unix with `O_NOFOLLOW | O_NONBLOCK`.
/// 4. Calls `fstat` on the opened FD verifying `S_ISREG` and `st_size <= max_file_size_bytes`.
/// 5. Reads capped at `max_file_size_bytes + 1` bytes and strips SUID/SGID/sticky (`mode & 0o0777`).
pub fn safe_read_regular_file(
    path: &Path,
    max_file_size_bytes: u64,
) -> Result<SafeFileRead, HandoffError> {
    let lstat = fs::symlink_metadata(path)?;
    let ft = lstat.file_type();

    if is_symlink_or_reparse(&lstat) {
        return Err(HandoffError::SymlinkDestinationBlocked {
            path: path.to_path_buf(),
        });
    }
    if let Some(kind) = special_file_kind(&ft) {
        return Err(HandoffError::SpecialFileRejected {
            path: path.to_path_buf(),
            kind: kind.to_string(),
        });
    }
    if ft.is_dir() {
        return Err(HandoffError::SpecialFileRejected {
            path: path.to_path_buf(),
            kind: "directory".into(),
        });
    }
    if !ft.is_file() {
        return Err(HandoffError::SpecialFileRejected {
            path: path.to_path_buf(),
            kind: "unknown".into(),
        });
    }

    // Sparse-file protection BEFORE opening or allocating memory:
    if lstat.len() > max_file_size_bytes {
        return Err(HandoffError::FileSizeLimitExceeded {
            path: path.to_path_buf(),
            size: lstat.len(),
            limit: max_file_size_bytes,
        });
    }

    let file = open_regular_nofollow_nonblock(path)?;
    let fstat = file.metadata()?;
    let ftype = fstat.file_type();

    if let Some(kind) = special_file_kind(&ftype) {
        return Err(HandoffError::SpecialFileRejected {
            path: path.to_path_buf(),
            kind: kind.to_string(),
        });
    }
    if !ftype.is_file() {
        return Err(HandoffError::SpecialFileRejected {
            path: path.to_path_buf(),
            kind: "non-regular".into(),
        });
    }

    let fsize = fstat.len();
    if fsize > max_file_size_bytes {
        return Err(HandoffError::FileSizeLimitExceeded {
            path: path.to_path_buf(),
            size: fsize,
            limit: max_file_size_bytes,
        });
    }

    #[cfg(unix)]
    let (raw_mode, nlink, dev, ino) = (fstat.mode(), fstat.nlink(), fstat.dev(), fstat.ino());
    #[cfg(not(unix))]
    let (raw_mode, nlink, dev, ino) = (0o644u32, 1u64, 0u64, 0u64);

    // Conservative initial allocation cap (1 MiB) so a bogus size never spikes RAM prematurely.
    let initial_cap = usize::try_from(fsize.min(1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(initial_cap);
    let read_cap = max_file_size_bytes.saturating_add(1);
    file.take(read_cap).read_to_end(&mut bytes)?;

    if (bytes.len() as u64) > max_file_size_bytes {
        return Err(HandoffError::FileSizeLimitExceeded {
            path: path.to_path_buf(),
            size: bytes.len() as u64,
            limit: max_file_size_bytes,
        });
    }

    let blake3_hash = blake3::hash(&bytes).to_hex().to_string();

    Ok(SafeFileRead {
        size: bytes.len() as u64,
        bytes,
        blake3_hash,
        mode: strip_special_mode_bits(raw_mode),
        raw_mode,
        nlink,
        dev,
        ino,
    })
}

fn open_regular_nofollow_nonblock(path: &Path) -> Result<File, HandoffError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match opts.open(path) {
        Ok(f) => Ok(f),
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err(HandoffError::SymlinkDestinationBlocked {
                    path: path.to_path_buf(),
                });
            }
            Err(HandoffError::Io(e))
        }
    }
}

pub(crate) fn special_file_kind(ft: &fs::FileType) -> Option<&'static str> {
    #[cfg(unix)]
    {
        if ft.is_fifo() {
            return Some("fifo");
        }
        if ft.is_socket() {
            return Some("socket");
        }
        if ft.is_char_device() {
            return Some("char_device");
        }
        if ft.is_block_device() {
            return Some("block_device");
        }
    }
    #[cfg(not(unix))]
    let _ = ft;
    None
}

/// Captures a baseline `WorkspaceManifest` from `root` safely.
pub fn capture_manifest(
    root: &Path,
    max_file_size_bytes: u64,
    max_files: usize,
) -> Result<WorkspaceManifest, HandoffError> {
    let opts = WalkOptions {
        max_file_size_bytes,
        max_files,
        fail_on_rejected: false,
        skip_git_dir: false,
        skip_ephemeral_globs: Vec::new(),
        cache_manifest_bytes: true,
    };
    Ok(walk_workspace(root, &opts)?.manifest)
}

/// Walks `root` safely using `symlink_metadata` (`lstat`) first, never following symlinks
/// during traversal, rejecting/skipping FIFOs/sockets/devices and oversized/sparse files,
/// stripping SUID/SGID/sticky bits, and detecting escaping symlinks and cross-boundary hardlinks.
pub fn walk_workspace(root: &Path, options: &WalkOptions) -> Result<WalkOutput, HandoffError> {
    let mut output = WalkOutput::default();
    let mut total_count = 0usize;
    let mut raw_entries_seen = 0usize;
    let max_raw_entries = options.max_files.saturating_mul(4).max(4096);
    let ephemeral_matcher = EphemeralMatcher::compile(&options.skip_ephemeral_globs);

    walk_dir_recursive(
        root,
        root,
        "",
        0,
        options,
        &ephemeral_matcher,
        &mut total_count,
        &mut raw_entries_seen,
        max_raw_entries,
        &mut output,
    )?;

    // Post-pass: flag every regular file with `nlink > 1` fail-closed so staging can never
    // smuggle cross-boundary or multi-link hardlinks into host_workspace.
    for entry in output.manifest.entries.values_mut() {
        if entry.kind == EntryKind::File && entry.nlink > 1 {
            entry.is_cross_boundary_hardlink = true;
        }
    }

    Ok(output)
}

/// Unified ephemeral directory matcher shared identically between `walk.rs` and `classifier.rs`
/// so directory pruning during staging walks and path classification during 3-way sync never
/// diverge (`MED-M2-02`).
pub(crate) struct EphemeralMatcher {
    bare_dir_names: Vec<String>,
    anchored_prefixes: Vec<String>,
    any_depth_subpaths: Vec<String>,
    globs: Vec<globset::GlobMatcher>,
}

impl EphemeralMatcher {
    pub(crate) fn compile(patterns: &[String]) -> Self {
        let mut bare_dir_names = Vec::new();
        let mut anchored_prefixes = Vec::new();
        let mut any_depth_subpaths = Vec::new();
        let mut globs = Vec::new();

        for raw in patterns {
            let norm = normalize_unicode_lower(&raw.replace('\\', "/"));
            let trimmed = norm.trim_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let had_leading_globstar = trimmed.starts_with("**/");
            let without_prefix = trimmed.strip_prefix("**/").unwrap_or(trimmed);
            let bare = without_prefix.strip_suffix("/**").unwrap_or(without_prefix);

            if !bare.is_empty() && !bare.contains('*') && !bare.contains('?') {
                if !bare.contains('/') {
                    bare_dir_names.push(bare.to_string());
                } else if had_leading_globstar {
                    any_depth_subpaths.push(bare.to_string());
                } else {
                    anchored_prefixes.push(bare.to_string());
                }
                continue;
            }

            if let Ok(g) = globset::GlobBuilder::new(trimmed)
                .case_insensitive(true)
                .build()
            {
                globs.push(g.compile_matcher());
            }
            if let Some(prefix) = trimmed.strip_suffix("/**") {
                if !prefix.is_empty()
                    && let Ok(g) = globset::GlobBuilder::new(prefix)
                        .case_insensitive(true)
                        .build()
                {
                    globs.push(g.compile_matcher());
                }
            } else {
                let with_descendants = format!("{trimmed}/**");
                if let Ok(g) = globset::GlobBuilder::new(&with_descendants)
                    .case_insensitive(true)
                    .build()
                {
                    globs.push(g.compile_matcher());
                }
            }
        }

        Self {
            bare_dir_names,
            anchored_prefixes,
            any_depth_subpaths,
            globs,
        }
    }

    pub(crate) fn matches(&self, rel_path: &str) -> bool {
        if self.bare_dir_names.is_empty()
            && self.anchored_prefixes.is_empty()
            && self.any_depth_subpaths.is_empty()
            && self.globs.is_empty()
        {
            return false;
        }
        let forward = rel_path.replace('\\', "/");
        let mut trimmed = forward.as_str();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        let norm = normalize_unicode_lower(trimmed.trim_matches('/'));
        if norm.is_empty() {
            return false;
        }
        for pat in &self.bare_dir_names {
            if norm.split('/').any(|seg| seg == pat) {
                return true;
            }
        }
        for prefix in &self.anchored_prefixes {
            if norm == *prefix || norm.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
        for sub in &self.any_depth_subpaths {
            if norm == *sub
                || norm.starts_with(&format!("{sub}/"))
                || norm.ends_with(&format!("/{sub}"))
                || norm.contains(&format!("/{sub}/"))
            {
                return true;
            }
        }
        let path = Path::new(&norm);
        self.globs.iter().any(|g| g.is_match(path))
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_recursive(
    root: &Path,
    current_dir: &Path,
    rel_prefix: &str,
    depth: usize,
    options: &WalkOptions,
    ephemeral_matcher: &EphemeralMatcher,
    total_count: &mut usize,
    raw_entries_seen: &mut usize,
    max_raw_entries: usize,
    output: &mut WalkOutput,
) -> Result<(), HandoffError> {
    let read_dir = fs::read_dir(current_dir)?;
    let mut children: Vec<fs::DirEntry> = Vec::new();
    for entry_res in read_dir {
        *raw_entries_seen += 1;
        if *raw_entries_seen > max_raw_entries {
            return Err(HandoffError::MaxFilesExceeded {
                limit: options.max_files,
            });
        }
        children.push(entry_res?);
    }
    children.sort_by_key(|e| e.file_name());

    for child in children {
        let name_os = child.file_name();
        let Some(name_str) = name_os.to_str() else {
            *total_count += 1;
            if *total_count > options.max_files {
                return Err(HandoffError::MaxFilesExceeded {
                    limit: options.max_files,
                });
            }
            let lossy = name_os.to_string_lossy().into_owned();
            let rel = join_rel(rel_prefix, &lossy);
            if options.fail_on_rejected {
                return Err(HandoffError::InvalidRelativePath {
                    path: rel,
                    reason: "non-UTF-8 filename".into(),
                });
            }
            output.rejected.push(WalkRejection {
                rel_path: rel,
                reason: "non-UTF-8 filename rejected".into(),
            });
            continue;
        };

        let rel_path = join_rel(rel_prefix, name_str);

        // Reject names containing backslashes, NUL/control chars, `..`, or Windows drive prefixes
        // immediately during walk so they can never cause late sync failures (`LOW-M2-01`).
        if name_str.contains('\\')
            || name_str.contains('/')
            || name_str.contains('\0')
            || name_str.chars().any(char::is_control)
            || name_str == "."
            || name_str == ".."
            || is_windows_drive_prefix(name_str)
        {
            *total_count += 1;
            if *total_count > options.max_files {
                return Err(HandoffError::MaxFilesExceeded {
                    limit: options.max_files,
                });
            }
            if options.fail_on_rejected {
                return Err(HandoffError::InvalidRelativePath {
                    path: rel_path,
                    reason: "invalid filename character or drive prefix".into(),
                });
            }
            output.rejected.push(WalkRejection {
                rel_path,
                reason: "filename containing forbidden separator, control char, or drive prefix rejected".into(),
            });
            continue;
        }

        let full_path = child.path();
        let meta = fs::symlink_metadata(&full_path)?;
        let ft = meta.file_type();

        // Check `.git` skip BEFORE reading or counting files.
        let norm_name = normalize_unicode_lower(name_str);
        if options.skip_git_dir && norm_name == ".git" {
            output.skipped_git.push(rel_path);
            continue;
        }

        // Check ephemeral dirs skip BEFORE descending or opening files.
        if ephemeral_matcher.matches(&rel_path) {
            output.skipped_ephemeral.push(rel_path);
            continue;
        }

        *total_count += 1;
        if *total_count > options.max_files {
            return Err(HandoffError::MaxFilesExceeded {
                limit: options.max_files,
            });
        }

        // Check special files (FIFO, socket, char/block device) via lstat BEFORE open!
        if let Some(kind) = special_file_kind(&ft) {
            if options.fail_on_rejected {
                return Err(HandoffError::SpecialFileRejected {
                    path: full_path,
                    kind: kind.to_string(),
                });
            }
            output.rejected.push(WalkRejection {
                rel_path,
                reason: format!("special file of kind '{kind}' rejected without opening"),
            });
            continue;
        }

        if is_symlink_or_reparse(&meta) {
            let (target_str, escapes) = match fs::read_link(&full_path) {
                Ok(target) => {
                    let escapes = check_symlink_escapes_in_root(root, &rel_path, &target);
                    (target.to_string_lossy().into_owned(), escapes)
                }
                Err(_) => ("<unreadable-reparse-point>".to_string(), true),
            };
            let hash = blake3::hash(target_str.as_bytes()).to_hex().to_string();
            output.manifest.entries.insert(
                rel_path.clone(),
                WalkEntry {
                    rel_path,
                    kind: EntryKind::Symlink,
                    size: target_str.len() as u64,
                    mode: 0o777,
                    had_special_bits: false,
                    hash: Some(hash),
                    symlink_target: Some(target_str),
                    symlink_escapes: escapes,
                    nlink: 1,
                    dev: 0,
                    ino: 0,
                    is_cross_boundary_hardlink: false,
                    cached_bytes: None,
                },
            );
            continue;
        }

        if ft.is_dir() {
            if depth >= MAX_WALK_DEPTH {
                return Err(HandoffError::MaxWalkDepthExceeded {
                    path: full_path,
                    limit: MAX_WALK_DEPTH,
                });
            }

            #[cfg(unix)]
            let raw_mode = meta.mode();
            #[cfg(not(unix))]
            let raw_mode = 0o755u32;

            output.manifest.entries.insert(
                rel_path.clone(),
                WalkEntry {
                    rel_path: rel_path.clone(),
                    kind: EntryKind::Dir,
                    size: 0,
                    mode: strip_special_mode_bits(raw_mode),
                    had_special_bits: (raw_mode & 0o7000) != 0,
                    hash: None,
                    symlink_target: None,
                    symlink_escapes: false,
                    nlink: 1,
                    dev: 0,
                    ino: 0,
                    is_cross_boundary_hardlink: false,
                    cached_bytes: None,
                },
            );

            walk_dir_recursive(
                root,
                &full_path,
                &rel_path,
                depth + 1,
                options,
                ephemeral_matcher,
                total_count,
                raw_entries_seen,
                max_raw_entries,
                output,
            )?;
            continue;
        }

        if ft.is_file() {
            match safe_read_regular_file(&full_path, options.max_file_size_bytes) {
                Ok(read) => {
                    let cached_bytes =
                        if options.cache_manifest_bytes && should_cache_semantic_bytes(&rel_path) {
                            Some(read.bytes)
                        } else {
                            None
                        };
                    output.manifest.entries.insert(
                        rel_path.clone(),
                        WalkEntry {
                            rel_path,
                            kind: EntryKind::File,
                            size: read.size,
                            mode: read.mode,
                            had_special_bits: (read.raw_mode & 0o7000) != 0,
                            hash: Some(read.blake3_hash),
                            symlink_target: None,
                            symlink_escapes: false,
                            nlink: read.nlink,
                            dev: read.dev,
                            ino: read.ino,
                            is_cross_boundary_hardlink: false,
                            cached_bytes,
                        },
                    );
                }
                Err(err @ HandoffError::FileSizeLimitExceeded { .. })
                | Err(err @ HandoffError::SpecialFileRejected { .. }) => {
                    if options.fail_on_rejected {
                        return Err(err);
                    }
                    output.rejected.push(WalkRejection {
                        rel_path,
                        reason: err.to_string(),
                    });
                }
                Err(err) => return Err(err),
            }
        }
    }

    Ok(())
}

fn should_cache_semantic_bytes(rel_path: &str) -> bool {
    let norm = normalize_unicode_lower(rel_path);
    let fname = norm.rsplit('/').next().unwrap_or(&norm);
    matches!(fname, "package.json" | "cargo.toml")
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Normalizes a string to canonical Unicode NFC + lowercase (matching macOS APFS & Windows NTFS).
pub fn normalize_unicode_lower(input: &str) -> String {
    input
        .nfc()
        .collect::<String>()
        .to_lowercase()
        .nfc()
        .collect::<String>()
}

/// Pure lexical check determining whether a symlink at `rel_path` pointing to `target`
/// escapes the workspace root, resolves to workspace root `.`, or targets protected host
/// secrets (`.env`, `*.pem`, etc.), `.git/`, `cagebox.toml`, or sensitive execution dirs.
pub fn symlink_target_escapes_lexically(rel_path: &str, target: &Path) -> bool {
    symlink_target_escapes_lexically_with_policy(rel_path, target, None)
}

pub(crate) fn symlink_target_escapes_lexically_with_policy(
    rel_path: &str,
    target: &Path,
    policy: Option<&Policy>,
) -> bool {
    let Some(target_parts) = parse_relative_symlink_components(target) else {
        return true;
    };

    let mut stack: Vec<String> = rel_path
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .collect();
    // Pop the symlink filename itself to start from its parent directory.
    stack.pop();

    for part in target_parts {
        if part == ".." {
            if stack.pop().is_none() {
                // Escaped above workspace root!
                return true;
            }
        } else {
            stack.push(part);
            let joined = stack.join("/");
            if is_sensitive_symlink_path(&joined, policy) {
                return true;
            }
        }
    }

    // Resolving to workspace root `.` exposes `.git`, `.env`, `cagebox.toml` and creates loops.
    if stack.is_empty() {
        return true;
    }

    is_sensitive_symlink_path(&stack.join("/"), policy)
}

/// Resolves chained symlinks inside `root` (up to `MAX_SYMLINK_HOPS`) component-by-component
/// using POSIX `VecDeque` semantics without leaving `root`.
pub fn check_symlink_escapes_in_root(root: &Path, rel_path: &str, initial_target: &Path) -> bool {
    check_symlink_escapes_with_roots(root, None, rel_path, initial_target, None)
}

/// POSIX component-by-component `VecDeque` symlink escape & sensitivity resolver (`CRIT-M2-03`).
///
/// At EVERY normal path component, inspects BOTH `primary_root` (e.g. `staged_dir`) AND optional
/// `secondary_root` (e.g. `host_workspace` for omitted pre-existing symlinks) via `symlink_metadata`
/// BEFORE processing any subsequent `..`, preserving all remaining queue components when expanding
/// an intermediate symlink.
///
/// Returns `true` (fail-closed) if the symlink:
/// - escapes above workspace root or resolves to workspace root `.`
/// - traverses `..` after an intermediate symlink
/// - exceeds `MAX_SYMLINK_HOPS` (symlink loop) or `MAX_SYMLINK_BRANCHES`
/// - targets or traverses `.git`, `cagebox.toml`, `.cagebox.toml`, protected host secrets (`.env`,
///   `*.pem`, etc.), or sensitive deferred-execution directories/files.
pub fn check_symlink_escapes_with_roots(
    primary_root: &Path,
    secondary_root: Option<&Path>,
    rel_path: &str,
    initial_target: &Path,
    policy: Option<&Policy>,
) -> bool {
    if symlink_target_escapes_lexically_with_policy(rel_path, initial_target, policy) {
        return true;
    }
    let Some(target_parts) = parse_relative_symlink_components(initial_target) else {
        return true;
    };

    let mut parent_parts: Vec<String> = rel_path
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .collect();
    parent_parts.pop();

    let mut queue: VecDeque<String> =
        VecDeque::with_capacity(parent_parts.len() + target_parts.len());
    for p in parent_parts {
        queue.push_back(p);
    }
    for t in target_parts {
        queue.push_back(t);
    }

    let mut branch_budget = MAX_SYMLINK_BRANCHES;
    resolve_symlink_posix_dfs(
        primary_root,
        secondary_root,
        Vec::new(),
        queue,
        0,
        policy,
        &mut branch_budget,
    )
}

fn resolve_symlink_posix_dfs(
    primary_root: &Path,
    secondary_root: Option<&Path>,
    mut stack: Vec<String>,
    mut queue: VecDeque<String>,
    hops: usize,
    policy: Option<&Policy>,
    branch_budget: &mut usize,
) -> bool {
    while let Some(part) = queue.pop_front() {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.pop().is_none() {
                return true;
            }
            continue;
        }

        stack.push(part);
        let rel_so_far = stack.join("/");
        if is_sensitive_symlink_path(&rel_so_far, policy) {
            return true;
        }

        // Check BOTH `primary_root` (staging) and `secondary_root` (host) for an intermediate
        // symlink at `rel_so_far` BEFORE applying any subsequent `..` components in `queue`!
        let mut hop_targets: Vec<PathBuf> = Vec::new();
        for maybe_root in [Some(primary_root), secondary_root] {
            let Some(root) = maybe_root else {
                continue;
            };
            let candidate = root.join(&rel_so_far);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if is_symlink_or_reparse(&meta) => match fs::read_link(&candidate) {
                    Ok(t) => {
                        if !hop_targets.contains(&t) {
                            hop_targets.push(t);
                        }
                    }
                    Err(_) => return true, // fail-closed on unreadable symlink
                },
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.kind() == std::io::ErrorKind::NotADirectory => {}
                Err(_) => return true, // fail-closed on unexpected I/O error
            }
        }

        if !hop_targets.is_empty() {
            // Forbid `..` traversing across an intermediate symlink (`CRIT-M2-03`).
            if queue.iter().any(|rem| rem == "..") {
                return true;
            }
            if hops >= MAX_SYMLINK_HOPS {
                return true;
            }
            // Pop the symlink name itself; hop target resolves relative to its parent dir.
            stack.pop();

            for hop_target in hop_targets {
                if *branch_budget == 0 {
                    return true;
                }
                *branch_budget -= 1;

                let Some(hop_parts) = parse_relative_symlink_components(&hop_target) else {
                    return true;
                };
                // Preserve ALL remaining components in `queue` after the expanded symlink target!
                let mut next_queue = VecDeque::with_capacity(hop_parts.len() + queue.len());
                for hp in hop_parts {
                    next_queue.push_back(hp);
                }
                for rem in &queue {
                    next_queue.push_back(rem.clone());
                }
                if resolve_symlink_posix_dfs(
                    primary_root,
                    secondary_root,
                    stack.clone(),
                    next_queue,
                    hops + 1,
                    policy,
                    branch_budget,
                ) {
                    return true;
                }
            }
            return false;
        }
    }

    // Resolving to workspace root `.` is forbidden fail-closed.
    if stack.is_empty() {
        return true;
    }

    is_sensitive_symlink_path(&stack.join("/"), policy)
}

fn parse_relative_symlink_components(target: &Path) -> Option<Vec<String>> {
    let raw = target.to_str()?;
    if raw.is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return None;
    }
    if target.is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return None;
    }
    let forward = raw.replace('\\', "/");
    if forward.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in forward.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if is_windows_drive_prefix(seg) || seg.contains(':') {
            return None;
        }
        parts.push(seg.to_string());
    }
    Some(parts)
}

fn is_sensitive_symlink_path(rel_path: &str, policy: Option<&Policy>) -> bool {
    let norm = crate::classifier::normalize_path_for_matching(rel_path);
    if norm.is_empty() {
        return true;
    }
    let segments: Vec<&str> = norm.split('/').collect();
    for &seg in &segments {
        if matches!(
            seg,
            ".git"
                | "cagebox.toml"
                | ".cagebox.toml"
                | ".vscode"
                | ".claude"
                | ".cursor"
                | ".githooks"
                | ".husky"
                | ".cargo"
                | ".idea"
                | ".opencode"
                | ".gemini"
                | ".codex"
                | ".windsurf"
                | ".direnv"
                | ".devcontainer"
                | ".yarn"
                | ".circleci"
        ) {
            return true;
        }
    }
    if segments.len() >= 2 {
        for pair in segments.windows(2) {
            if pair[0] == ".github" && (pair[1] == "workflows" || pair[1] == "actions") {
                return true;
            }
        }
    }
    if let Some(&file_name) = segments.last()
        && matches!(
            file_name,
            ".mcp.json"
                | "opencode.json"
                | ".gitmodules"
                | ".gitattributes"
                | ".envrc"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | ".bashrc"
                | ".zshrc"
                | ".zshenv"
                | ".profile"
                | ".bash_profile"
                | ".zprofile"
        )
    {
        return true;
    }
    match policy {
        Some(pol) => crate::classifier::is_protected_host_secret(&norm, pol),
        None => crate::classifier::is_default_protected_host_secret(&norm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_special_mode_bits_clears_suid_sgid_sticky() {
        assert_eq!(strip_special_mode_bits(0o4755), 0o0755);
        assert_eq!(strip_special_mode_bits(0o2755), 0o0755);
        assert_eq!(strip_special_mode_bits(0o1777), 0o0777);
        assert_eq!(strip_special_mode_bits(0o104644), 0o0644);
    }

    #[test]
    fn symlink_escape_lexical_checks() {
        assert!(symlink_target_escapes_lexically(
            "evil",
            Path::new("/etc/hosts")
        ));
        assert!(symlink_target_escapes_lexically(
            "sub/rel",
            Path::new("../../../.bashrc")
        ));
        assert!(symlink_target_escapes_lexically(
            "g",
            Path::new(".git/hooks/pre-commit")
        ));
        assert!(symlink_target_escapes_lexically(
            "sub/g",
            Path::new("../.GIT/config")
        ));
        assert!(symlink_target_escapes_lexically(
            "cfg",
            Path::new("cagebox.toml")
        ));
        assert!(!symlink_target_escapes_lexically(
            "docs/latest.md",
            Path::new("v2.md")
        ));
        assert!(!symlink_target_escapes_lexically(
            "a/b/link",
            Path::new("../c.txt")
        ));
    }

    #[test]
    fn validate_rel_path_rejects_traversal_and_absolute() {
        assert!(validate_rel_path("../secret").is_err());
        assert!(validate_rel_path("/etc/passwd").is_err());
        assert!(validate_rel_path("a/\0b").is_err());
        assert!(validate_rel_path("").is_err());
        assert_eq!(
            validate_rel_path("./src/lib.rs").ok().as_deref(),
            Some("src/lib.rs")
        );
    }
}
