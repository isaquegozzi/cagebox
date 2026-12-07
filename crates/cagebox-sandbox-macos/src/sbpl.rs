use crate::error::MacosSandboxError;
use cagebox_policy::{IsolationMode, SandboxSpec};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

const APFS_DATA_VOLUME_PREFIX: &str = "/System/Volumes/Data";
const MAX_SYMLINK_DEPTH: usize = 40;

/// Compiled macOS Seatbelt (SBPL) profile and canonicalized metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledProfile {
    /// Complete deterministic SBPL profile text ready to be written to a `0600` temp file (`-f`).
    pub sbpl: String,
    /// Canonicalized workspace working directory used in the profile.
    pub canonical_working_dir: PathBuf,
    /// Canonicalized session temporary directory.
    pub canonical_tmpdir: PathBuf,
    /// Canonicalized ephemeral agent-home overlay directory, if present.
    pub canonical_agent_home: Option<PathBuf>,
    /// Canonicalized CageBox state directory explicitly denied in the profile, if provided.
    pub canonical_state_dir: Option<PathBuf>,
    /// Exact single PTY slave device path allowed (e.g. `/dev/ttys012`), if a PTY proxy is active.
    pub pty_slave_path: Option<PathBuf>,
    /// Effective loopback proxy port allowed for outbound TCP (`0` means fully offline).
    pub proxy_port: u16,
    /// Whether live-mode workspace `.env*` / secret regex denies were emitted.
    pub live_secret_regexes_emitted: bool,
    /// Whether local `mDNSResponder` DNS was explicitly permitted (`macos.allow_local_dns`).
    pub local_dns_allowed: bool,
}

/// Validates and escapes a string for safe inclusion inside an SBPL double-quoted string literal.
///
/// Rejects fail-closed (`SbplInjectionRejected`):
/// - empty strings (`""`),
/// - bare root paths (`"/"`, `"///"`),
/// - ANY NUL (`\0`), LF (`\n`), CR (`\r`), or ASCII/Unicode control characters.
///
/// Escapes `\` -> `\\` and `"` -> `\"` cleanly. Never translates user paths or globs into
/// unescaped SBPL regexes (`EXP-011`).
pub fn escape_sbpl_string(s: &str) -> Result<String, MacosSandboxError> {
    validate_no_sbpl_control_or_root(s)?;

    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Validates and escapes a literal path prefix for safe inclusion inside an SBPL POSIX Extended
/// Regular Expression (ERE).
///
/// Escapes all POSIX ERE metacharacters (`. ^ $ * + ? ( ) [ ] { } | \`) so malicious directory
/// names like `repo[a-z].*+` or `repo") (allow default) (` can never over-match sibling paths.
/// Note: double-quote (`"`) quoting for SBPL is handled by `format_sbpl_regex_token` because
/// Apple TinyScheme's verbatim `#"..."` regex literal does NOT unescape `\"`!
pub fn escape_sbpl_regex_literal(s: &str) -> Result<String, MacosSandboxError> {
    validate_no_sbpl_control_or_root(s)?;

    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Formats an already-validated POSIX ERE pattern as a valid Apple SBPL `(regex ...)` argument.
///
/// Uses clean verbatim `#"..."` when the pattern contains no `"`. When the pattern DOES contain
/// `"` (e.g. hostile directory name `repo") (allow default) (` in `EXP-011`), Apple TinyScheme's
/// verbatim `#"..."` cannot escape `\"`, so we emit a standard Scheme double-quoted string `"..."`
/// with every `\` and `"` properly escaped (`\\` / `\"`).
fn format_sbpl_regex_token(ere_pattern: &str) -> Result<String, MacosSandboxError> {
    if !ere_pattern.contains('"') {
        Ok(format!("#\"{ere_pattern}\""))
    } else {
        let escaped = escape_sbpl_string(ere_pattern)?;
        Ok(format!("\"{escaped}\""))
    }
}

fn validate_no_sbpl_control_or_root(s: &str) -> Result<(), MacosSandboxError> {
    if s.is_empty() {
        return Err(MacosSandboxError::SbplInjectionRejected(
            "empty SBPL string literal is forbidden".into(),
        ));
    }
    if s.bytes().all(|b| b == b'/') {
        return Err(MacosSandboxError::SbplInjectionRejected(
            "bare root path '/' is forbidden in SBPL rules".into(),
        ));
    }
    for ch in s.chars() {
        if ch == '\0' {
            return Err(MacosSandboxError::SbplInjectionRejected(
                "NUL byte (\\0) is forbidden in SBPL literal".into(),
            ));
        }
        if ch == '\n' || ch == '\r' {
            return Err(MacosSandboxError::SbplInjectionRejected(
                "newline (CR/LF) is forbidden in SBPL literal".into(),
            ));
        }
        if ch.is_ascii_control() || ch.is_control() {
            return Err(MacosSandboxError::SbplInjectionRejected(format!(
                "control character U+{:04X} is forbidden in SBPL literal",
                ch as u32
            )));
        }
    }
    Ok(())
}

enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn to_owned_components(path: &Path) -> Vec<OwnedComponent> {
    path.components()
        .map(|c| match c {
            Component::Prefix(p) => OwnedComponent::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => OwnedComponent::RootDir,
            Component::CurDir => OwnedComponent::CurDir,
            Component::ParentDir => OwnedComponent::ParentDir,
            Component::Normal(s) => OwnedComponent::Normal(s.to_os_string()),
        })
        .collect()
}

/// POSIX component-by-component symlink-following path resolver (`CRIT-05`).
///
/// Walks from root resolving every existing or dangling symlink via `symlink_metadata` +
/// `read_link` (bounded to `MAX_SYMLINK_DEPTH = 40`) BEFORE applying subsequent `..` components,
/// closing both `<symlink>/<nonexistent>/..` and dangling-symlink bypasses.
fn resolve_components_impl(
    path: &Path,
    follow_symlinks: bool,
) -> Result<PathBuf, MacosSandboxError> {
    let mut pending: VecDeque<OwnedComponent> = to_owned_components(path).into();
    let mut resolved = PathBuf::new();
    let mut symlink_hops = 0usize;

    while let Some(comp) = pending.pop_front() {
        match comp {
            OwnedComponent::Prefix(p) => resolved.push(p),
            OwnedComponent::RootDir => {
                resolved.push(Path::new("/"));
            }
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                // Only pop if we have a normal component above RootDir; keep leading `..` if relative.
                if resolved.file_name().is_some() {
                    resolved.pop();
                } else if !resolved.has_root() {
                    resolved.push(Component::ParentDir);
                }
            }
            OwnedComponent::Normal(seg) => {
                resolved.push(&seg);
                if follow_symlinks
                    && let Ok(meta) = std::fs::symlink_metadata(&resolved)
                    && meta.file_type().is_symlink()
                {
                    symlink_hops += 1;
                    if symlink_hops > MAX_SYMLINK_DEPTH {
                        return Err(MacosSandboxError::InvalidPath(format!(
                            "symlink resolution exceeded max depth ({MAX_SYMLINK_DEPTH}) for '{}'",
                            path.display()
                        )));
                    }
                    let target = std::fs::read_link(&resolved).map_err(|e| {
                        MacosSandboxError::InvalidPath(format!(
                            "failed to read symlink '{}': {e}",
                            resolved.display()
                        ))
                    })?;
                    if target.is_absolute() {
                        resolved.clear();
                    } else {
                        resolved.pop();
                    }
                    for tc in to_owned_components(&target).into_iter().rev() {
                        pending.push_front(tc);
                    }
                }
            }
        }
    }

    Ok(map_macos_private_prefix(&resolved))
}

/// Canonicalizes a path for macOS Seatbelt (SBPL) vnode matching consistently across platforms.
///
/// - On macOS (`cfg(target_os = "macos")`), walks component-by-component resolving symlinks
///   (including dangling symlinks and `<symlink>/<nonexistent>/..`) before applying `..`.
/// - On ALL platforms, lexically normalizes `.`/`..` and trailing slashes, and maps macOS
///   root firmlink/symlink directories (`/var/...` -> `/private/var/...`, `/tmp/...` ->
///   `/private/tmp/...`, `/etc/...` -> `/private/etc/...`) using component boundaries so sibling
///   names like `/tmp2` or `/varfoo` are never corrupted.
pub fn canonicalize_macos_path(path: &Path) -> PathBuf {
    let follow = cfg!(target_os = "macos");
    resolve_components_impl(path, follow)
        .unwrap_or_else(|_| map_macos_private_prefix(&lexical_clean(path)))
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.file_name().is_some() {
                    out.pop();
                } else if !out.has_root() {
                    out.push(Component::ParentDir);
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn map_macos_private_prefix(path: &Path) -> PathBuf {
    for (alias, private_target) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return if rest.as_os_str().is_empty() {
                PathBuf::from(private_target)
            } else {
                Path::new(private_target).join(rest)
            };
        }
    }
    path.to_path_buf()
}

/// Validates and canonicalizes a path for an SBPL rule (fail-closed on symlink loops).
fn prepare_sbpl_path(path: &Path, label: &str) -> Result<(PathBuf, String), MacosSandboxError> {
    let raw_str = path
        .to_str()
        .ok_or_else(|| MacosSandboxError::InvalidPath(format!("{label}: non-UTF-8 path")))?;

    // Check for control chars / NUL / CR / LF / empty / bare '/' BEFORE path normalization
    // so injection payloads always report `SbplInjectionRejected`.
    validate_no_sbpl_control_or_root(raw_str)?;

    if !path.is_absolute() {
        return Err(MacosSandboxError::InvalidPath(format!(
            "{label}: path must be absolute: '{raw_str}'"
        )));
    }

    let canonical = resolve_components_impl(path, cfg!(target_os = "macos"))?;
    let canon_str = canonical.to_str().ok_or_else(|| {
        MacosSandboxError::InvalidPath(format!("{label}: canonicalized path is non-UTF-8"))
    })?;

    // Re-validate post-canonicalization (e.g. catches `/foo/..` collapsing to `/`).
    let escaped = escape_sbpl_string(canon_str)?;
    Ok((canonical, escaped))
}

/// Rejects overly broad allowlist roots, `$HOME`, and any bidirectional overlap with
/// `hard_deny_paths` (`CRIT-05`, `EXP-039`).
fn reject_dangerous_allow_root(
    canonical: &Path,
    label: &str,
    canonical_home: Option<&Path>,
    canonical_hard_denies: &[PathBuf],
) -> Result<(), MacosSandboxError> {
    let forbidden = [
        Path::new("/"),
        Path::new("/System"),
        Path::new("/System/Volumes"),
        Path::new(APFS_DATA_VOLUME_PREFIX),
        Path::new("/Users"),
        Path::new("/private"),
        Path::new("/private/tmp"),
        Path::new("/private/var"),
        Path::new("/private/etc"),
        Path::new("/Library"),
    ];
    if forbidden.contains(&canonical) {
        return Err(MacosSandboxError::InvalidPath(format!(
            "{label}: allowing broad root '{}' is forbidden",
            canonical.display()
        )));
    }

    if let Some(home) = canonical_home
        && (canonical == home || home.starts_with(canonical))
    {
        return Err(MacosSandboxError::InvalidPath(format!(
            "{label}: allowing '$HOME' or a parent of '$HOME' ('{}') is forbidden",
            canonical.display()
        )));
    }

    for denied in canonical_hard_denies {
        if canonical.starts_with(denied) {
            return Err(MacosSandboxError::InvalidPath(format!(
                "{label}: allowed path '{}' resolves inside hard-denied path '{}'",
                canonical.display(),
                denied.display()
            )));
        }
        if denied.starts_with(canonical) {
            return Err(MacosSandboxError::InvalidPath(format!(
                "{label}: allowed path '{}' is an ancestor of hard-denied path '{}'",
                canonical.display(),
                denied.display()
            )));
        }
    }

    Ok(())
}

/// Validates a macOS PTY slave device path (`CRIT-01`, `EXP-036`).
///
/// Only accepts an exact `/dev/ttys<digits>` literal (never wildcards, traversal, or other files).
fn prepare_pty_slave_path(slave: &Path) -> Result<(PathBuf, String), MacosSandboxError> {
    let (canonical, escaped) = prepare_sbpl_path(slave, "pty_slave_path")?;
    let canon_str = canonical.to_str().ok_or_else(|| {
        MacosSandboxError::InvalidPath("pty_slave_path: non-UTF-8 canonical path".into())
    })?;

    let suffix = canon_str.strip_prefix("/dev/ttys").ok_or_else(|| {
        MacosSandboxError::InvalidPath(format!(
            "pty_slave_path must be a concrete '/dev/ttys<digits>' device, got '{canon_str}'"
        ))
    })?;
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MacosSandboxError::InvalidPath(format!(
            "pty_slave_path must end in ASCII digits '/dev/ttys<digits>', got '{canon_str}'"
        )));
    }

    Ok((canonical, escaped))
}

/// Validates whether a resolved path is an allowed Apple developer toolchain directory
/// (`CRIT-04`): strictly `/Applications/Xcode*.app/Contents/Developer` or
/// `/Library/Developer/CommandLineTools` — NEVER `/Applications` as a whole.
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn is_valid_macos_developer_dir(canonical: &Path) -> bool {
    if canonical == Path::new("/Library/Developer/CommandLineTools") {
        return true;
    }

    let comps: Vec<Component<'_>> = canonical.components().collect();
    if comps.len() != 5 {
        return false;
    }
    if comps[0] != Component::RootDir {
        return false;
    }
    let Component::Normal(c1) = comps[1] else {
        return false;
    };
    let Component::Normal(app) = comps[2] else {
        return false;
    };
    let Component::Normal(c3) = comps[3] else {
        return false;
    };
    let Component::Normal(c4) = comps[4] else {
        return false;
    };

    if c1 != "Applications" || c3 != "Contents" || c4 != "Developer" {
        return false;
    }

    let Some(app_str) = app.to_str() else {
        return false;
    };
    app_str.starts_with("Xcode") && app_str.ends_with(".app")
}

/// Resolves the active Xcode developer directory on macOS 15+ so `/usr/bin/python3` shims
/// and `xcrun` work without ever opening `/Applications` as a whole (`CRIT-04`).
#[cfg(target_os = "macos")]
fn resolve_active_macos_developer_dir() -> Option<PathBuf> {
    let candidates = [
        Path::new("/private/var/db/xcode_select_link"),
        Path::new("/Applications/Xcode.app/Contents/Developer"),
        Path::new("/Library/Developer/CommandLineTools"),
    ];
    for candidate in candidates {
        let Ok(resolved) = resolve_components_impl(candidate, true) else {
            continue;
        };
        if resolved.is_dir() && is_valid_macos_developer_dir(&resolved) {
            return Some(resolved);
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn resolve_active_macos_developer_dir() -> Option<PathBuf> {
    None
}

/// Returns the APFS `/System/Volumes/Data<canon>` mirror path unless already prefixed.
fn firmlink_mirror(canonical: &Path) -> Option<PathBuf> {
    let s = canonical.to_str()?;
    if canonical == Path::new(APFS_DATA_VOLUME_PREFIX)
        || canonical.starts_with(APFS_DATA_VOLUME_PREFIX)
    {
        return None;
    }
    if !s.starts_with('/') {
        return None;
    }
    Some(PathBuf::from(format!("{APFS_DATA_VOLUME_PREFIX}{s}")))
}

/// Builds a case-insensitive POSIX ERE literal for a validated filename or relative path
/// (e.g. `.env.example` -> `\.[eE][nN][vV]\.[eE][xX][aA][mM][pP][lL][eE]`).
fn case_insensitive_ere_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for ch in s.chars() {
        push_case_insensitive_ere_char(&mut out, ch);
    }
    out
}

fn push_case_insensitive_ere_char(out: &mut String, ch: char) {
    if ch.is_ascii_alphabetic() {
        out.push('[');
        out.push(ch.to_ascii_lowercase());
        out.push(ch.to_ascii_uppercase());
        out.push(']');
    } else {
        match ch {
            '\\' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
            | '"' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
}

/// Strict, fail-closed glob-to-POSIX-ERE translator for `deny_workspace_globs` (`HIGH-09`, `EXP-042`).
///
/// Supported safe constructs:
/// - Literals (case-insensitive ASCII `[aA]`, all POSIX ERE metacharacters + `"` escaped)
/// - `*` -> `[^/]*`
/// - `?` -> `[^/]`
/// - Leading `**/` or interior `/**/` -> `(/.+)?/`
/// - Trailing `/**` -> `(/.+)?`
/// - Single-segment patterns with no `/` (e.g. `secrets.json`, `*.kdbx`, `.env.*`) match both at
///   the workspace root and inside any subdirectory (`^<root_re>(/.+)?/<pattern>$`).
///
/// Rejects fail-closed:
/// - Control chars / NUL / CR / LF / empty / bare `/` (`SbplInjectionRejected`)
/// - Leading `/`, `\`, `..`, negation `!`, character classes `[...]`, brace expansions `{...}`,
///   malformed `**` (like `foo**bar`), and catch-all wildcards (`*`, `**`, `**/*`) (`InvalidPath`).
fn translate_deny_workspace_glob(glob: &str) -> Result<String, MacosSandboxError> {
    validate_no_sbpl_control_or_root(glob)?;

    if glob.starts_with('/') {
        return Err(MacosSandboxError::InvalidPath(format!(
            "deny_workspace_globs entry '{glob}' must be workspace-relative (no leading '/')"
        )));
    }
    if glob.starts_with('!') {
        return Err(MacosSandboxError::InvalidPath(format!(
            "unsupported negated glob '{glob}' in deny_workspace_globs"
        )));
    }
    if glob.contains('\\') {
        return Err(MacosSandboxError::InvalidPath(format!(
            "unsupported backslash in deny_workspace_globs entry '{glob}'"
        )));
    }
    if glob.chars().any(|c| matches!(c, '[' | ']' | '{' | '}')) {
        return Err(MacosSandboxError::InvalidPath(format!(
            "unsupported complex glob syntax ('[]'/'{{}}') in deny_workspace_globs entry '{glob}'"
        )));
    }

    let trimmed = glob.trim_end_matches('/');
    if matches!(trimmed, "" | "*" | "**" | "**/*") {
        return Err(MacosSandboxError::InvalidPath(format!(
            "overbroad or empty glob '{glob}' in deny_workspace_globs"
        )));
    }

    let segments: Vec<&str> = glob.split('/').collect();
    if segments.iter().all(|s| *s == "**" || *s == "*") {
        return Err(MacosSandboxError::InvalidPath(format!(
            "overbroad wildcard-only glob '{glob}' in deny_workspace_globs"
        )));
    }
    for seg in &segments {
        if *seg == ".." || seg.is_empty() {
            return Err(MacosSandboxError::InvalidPath(format!(
                "invalid path segment in deny_workspace_globs entry '{glob}'"
            )));
        }
        if seg.contains("**") && *seg != "**" {
            return Err(MacosSandboxError::InvalidPath(format!(
                "unsupported partial '**' segment '{seg}' in deny_workspace_globs entry '{glob}'"
            )));
        }
    }

    // Single filename pattern (no '/'): match at root AND inside any subdirectory.
    if segments.len() == 1 {
        let seg_re = translate_glob_segment(segments[0]);
        return Ok(format!("(/.+)?/{seg_re}"));
    }

    // Multi-segment pattern (including leading `**/` or interior `/**/`).
    let mut out = String::with_capacity(glob.len() * 4);
    let mut i = 0usize;
    while i < segments.len() {
        let seg = segments[i];
        if seg == "**" {
            if i + 1 == segments.len() {
                // Trailing `/**`: match directory and anything beneath it.
                out.push_str("(/.+)?");
                i += 1;
            } else {
                // Leading `**/` or interior `/**/`: zero or more directory levels.
                out.push_str("(/.+)?/");
                i += 1;
                // Consume the next non-`**` segment directly after the slash.
                while i < segments.len() && segments[i] == "**" {
                    i += 1;
                }
                if i < segments.len() {
                    out.push_str(&translate_glob_segment(segments[i]));
                    i += 1;
                }
            }
        } else {
            out.push('/');
            out.push_str(&translate_glob_segment(seg));
            i += 1;
        }
    }

    Ok(out)
}

fn translate_glob_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len() * 4);
    for ch in seg.chars() {
        match ch {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            other => push_case_insensitive_ere_char(&mut out, other),
        }
    }
    out
}

/// Parses an entry from `allow_workspace_globs` into a safe, non-wildcard exception rule.
///
/// We strictly NEVER translate untrusted wildcard globs into raw SBPL regexes; only exact
/// relative filenames (optionally prefixed with `**/`, e.g. `.env.example`, `**/.env.sample`,
/// `.env.template`) are emitted as anchored case-insensitive POSIX ERE read-only exceptions.
enum SafeWorkspaceException {
    RootRelative(String),
    RecursiveFilename(String),
}

fn parse_safe_workspace_exception(
    glob: &str,
) -> Result<Option<SafeWorkspaceException>, MacosSandboxError> {
    validate_no_sbpl_control_or_root(glob)?;

    let (recursive, target) = match glob.strip_prefix("**/") {
        Some(rest) => (true, rest),
        None => (false, glob),
    };

    // Never turn arbitrary wildcard patterns or traversal components into SBPL regexes.
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\\')
        || target.contains("..")
        || target
            .chars()
            .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
    {
        return Ok(None);
    }

    if recursive && target.contains('/') {
        return Ok(None);
    }

    // Fail-closed invariant: never re-allow bare `.env` itself.
    let file_name = target.rsplit('/').next().unwrap_or(target);
    if file_name.eq_ignore_ascii_case(".env") {
        return Ok(None);
    }

    if recursive {
        Ok(Some(SafeWorkspaceException::RecursiveFilename(
            target.to_string(),
        )))
    } else {
        Ok(Some(SafeWorkspaceException::RootRelative(
            target.to_string(),
        )))
    }
}

/// Compiles a deterministic, fail-closed macOS Seatbelt (SBPL) profile from `SandboxSpec`
/// with no `/dev/ttys*` device rules.
///
/// Use [`compile_sbpl_profile_with_options`] when an isolated PTY proxy has been allocated and
/// its exact single slave device path (e.g. `/dev/ttys012`) must be granted.
pub fn compile_sbpl_profile(
    spec: &SandboxSpec,
    state_dir: Option<&Path>,
) -> Result<CompiledProfile, MacosSandboxError> {
    compile_sbpl_profile_with_options(spec, state_dir, None)
}

/// Compiles a deterministic, fail-closed macOS Seatbelt (SBPL) profile from `SandboxSpec`
/// with an optional exact PTY slave device literal (`CRIT-01`).
///
/// Rule order strictly respects Apple Seatbelt's **last-match-wins** semantics:
/// 1. `(version 1)` and `(deny default)`
/// 2. Basic process/signal/metadata operations
/// 3. Minimal system read-only paths (never root `/System`, includes macOS 15 Preboot/dyld/active
///    developer dir) and minimal `/dev` devices (ONLY the single `pty_slave_path` literal when
///    provided — never wildcard `/dev/ttys*`)
/// 4. Explicit workspace, session tmpdir, ephemeral agent-home overlay, and policy RO/RW allows
/// 5. **After all allows:** `/System/Volumes/Data` firmlink deny, mirrored `hard_deny_paths` &
///    `state_dir` denies, and (in `live` mode) built-in + custom `deny_workspace_globs`
///    case-insensitive anchored POSIX ERE denies followed by safe template read-only exceptions
/// 6. Network lockdown (`(deny network*)`, single loopback proxy port, optional loopback bind,
///    and default `mDNSResponder` block)
/// 7. Minimal Mach XPC allowlist + explicit confused-deputy Mach service denies.
pub fn compile_sbpl_profile_with_options(
    spec: &SandboxSpec,
    state_dir: Option<&Path>,
    pty_slave_path: Option<&Path>,
) -> Result<CompiledProfile, MacosSandboxError> {
    // Resolve optional `$HOME` from spec.env so dangerous-root checks reject `$HOME` (`CRIT-05`).
    let canonical_home: Option<PathBuf> = match spec.env.get("HOME") {
        Some(raw_home) if !raw_home.is_empty() => {
            let home_path = Path::new(raw_home);
            if home_path.is_absolute() {
                let (canon, _) = prepare_sbpl_path(home_path, "env.HOME")?;
                Some(canon)
            } else {
                None
            }
        }
        _ => None,
    };

    // Canonicalize and deduplicate hard-deny paths FIRST so all allowed paths can be checked
    // bidirectionally against them (`CRIT-05`, `EXP-039`).
    let mut hard_deny_canonical: Vec<PathBuf> = Vec::new();
    let mut hard_deny_entries: BTreeSet<String> = BTreeSet::new();
    for p in &spec.resolved_paths.hard_deny_paths {
        let (canon, esc) = prepare_sbpl_path(p, "hard_deny_paths")?;
        hard_deny_canonical.push(canon.clone());
        hard_deny_entries.insert(esc);
        if let Some(mirror) = firmlink_mirror(&canon) {
            let (mirror_canon, mirror_esc) =
                prepare_sbpl_path(&mirror, "hard_deny_paths firmlink mirror")?;
            hard_deny_canonical.push(mirror_canon);
            hard_deny_entries.insert(mirror_esc);
        }
    }

    let (canonical_working_dir, escaped_ws) = prepare_sbpl_path(&spec.working_dir, "working_dir")?;
    reject_dangerous_allow_root(
        &canonical_working_dir,
        "working_dir",
        canonical_home.as_deref(),
        &hard_deny_canonical,
    )?;

    let (canonical_tmpdir, escaped_tmpdir) =
        prepare_sbpl_path(&spec.session_tmpdir, "session_tmpdir")?;
    reject_dangerous_allow_root(
        &canonical_tmpdir,
        "session_tmpdir",
        canonical_home.as_deref(),
        &hard_deny_canonical,
    )?;

    let (canonical_agent_home, escaped_agent_home) = match &spec.agent_home_dir {
        Some(p) => {
            let (canon, esc) = prepare_sbpl_path(p, "agent_home_dir")?;
            reject_dangerous_allow_root(
                &canon,
                "agent_home_dir",
                canonical_home.as_deref(),
                &hard_deny_canonical,
            )?;
            (Some(canon), Some(esc))
        }
        None => (None, None),
    };

    let (canonical_state_dir, escaped_state_dir) = match state_dir {
        Some(p) => {
            let (canon, esc) = prepare_sbpl_path(p, "state_dir")?;
            if canonical_working_dir.starts_with(&canon)
                || canonical_tmpdir.starts_with(&canon)
                || canonical_agent_home
                    .as_ref()
                    .is_some_and(|ah| ah.starts_with(&canon))
            {
                return Err(MacosSandboxError::InvalidPath(format!(
                    "state_dir '{}' must not contain working_dir/session_tmpdir/agent_home_dir (pass the projects state dir, not a parent of staging)",
                    canon.display()
                )));
            }
            (Some(canon), Some(esc))
        }
        None => (None, None),
    };

    let (validated_pty_slave, escaped_pty_slave) = match pty_slave_path {
        Some(p) => {
            let (canon, esc) = prepare_pty_slave_path(p)?;
            (Some(canon), Some(esc))
        }
        None => (None, None),
    };

    let mut ro_entries: BTreeSet<String> = BTreeSet::new();
    for p in &spec.resolved_paths.read_only_paths {
        let (canon, esc) = prepare_sbpl_path(p, "read_only_paths")?;
        reject_dangerous_allow_root(
            &canon,
            "read_only_paths",
            canonical_home.as_deref(),
            &hard_deny_canonical,
        )?;
        ro_entries.insert(esc);
    }

    let mut rw_entries: BTreeSet<String> = BTreeSet::new();
    for p in &spec.resolved_paths.read_write_paths {
        let (canon, esc) = prepare_sbpl_path(p, "read_write_paths")?;
        reject_dangerous_allow_root(
            &canon,
            "read_write_paths",
            canonical_home.as_deref(),
            &hard_deny_canonical,
        )?;
        rw_entries.insert(esc);
    }

    let mut state_deny_entries: BTreeSet<String> = BTreeSet::new();
    if let (Some(canon_state), Some(esc_state)) = (&canonical_state_dir, &escaped_state_dir) {
        state_deny_entries.insert(esc_state.clone());
        if let Some(mirror) = firmlink_mirror(canon_state) {
            let (_, mirror_esc) = prepare_sbpl_path(&mirror, "state_dir firmlink mirror")?;
            state_deny_entries.insert(mirror_esc);
        }
    }

    // Active Xcode toolchain path on macOS 15+ (only if distinct from `/Library/Developer`).
    let extra_dev_dir_escaped: Option<String> = resolve_active_macos_developer_dir()
        .filter(|p| !p.starts_with("/Library/Developer"))
        .and_then(|p| p.to_str().map(str::to_owned))
        .map(|s| escape_sbpl_string(&s))
        .transpose()?;

    let mut sbpl = String::with_capacity(4096);

    // 1. Header
    sbpl.push_str(";; CageBox macOS Seatbelt Profile (auto-generated, fail-closed)\n");
    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(deny default)\n\n");

    // 2. Basic process & system ops (macOS 15 Sequoia dyld/libSystem prerequisites)
    sbpl.push_str(";; 2. Basic process, signal, and metadata operations\n");
    sbpl.push_str("(allow process-exec*)\n");
    sbpl.push_str("(allow process-fork)\n");
    sbpl.push_str("(allow sysctl-read)\n");
    sbpl.push_str("(allow file-read-metadata)\n");
    sbpl.push_str("(allow file-map-executable)\n");
    sbpl.push_str("(deny signal (target others))\n");
    sbpl.push_str("(allow signal (target self))\n");
    sbpl.push_str("(allow signal (target same-sandbox))\n");
    sbpl.push_str("(allow process-info* (target self))\n");
    sbpl.push_str("(allow process-info* (target same-sandbox))\n");
    sbpl.push_str(
        "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))\n\n",
    );

    // 3. System RO paths (NEVER root /System — would expose /System/Volumes/Data firmlink!)
    sbpl.push_str(";; 3. Minimal system read-only paths and /dev devices\n");
    sbpl.push_str(
        "(allow file-read*\n  \
         (literal \"/\")\n  \
         (subpath \"/System/Library\")\n  \
         (subpath \"/System/Cryptexes\")\n  \
         (subpath \"/System/Volumes/Preboot\")\n  \
         (subpath \"/usr/lib\")\n  \
         (subpath \"/usr/bin\")\n  \
         (subpath \"/usr/sbin\")\n  \
         (subpath \"/usr/share\")\n  \
         (subpath \"/bin\")\n  \
         (subpath \"/sbin\")\n  \
         (subpath \"/Library/Frameworks\")\n  \
         (subpath \"/Library/Apple\")\n  \
         (subpath \"/Library/Developer\")\n  \
         (subpath \"/opt/homebrew\")\n  \
         (subpath \"/usr/local\")\n  \
         (subpath \"/private/etc/ssl\")\n  \
         (subpath \"/private/etc/hosts\")\n  \
         (subpath \"/private/etc/protocols\")\n  \
         (subpath \"/private/etc/services\")\n  \
         (literal \"/private/etc/localtime\")\n  \
         (subpath \"/private/var/db/timezone\")\n  \
         (subpath \"/private/var/db/dyld\")\n  \
         (subpath \"/private/var/select\")\n  \
         (literal \"/private/var/db/xcode_select_link\")\n  \
         (literal \"/Library/Preferences/com.apple.dt.Xcode.plist\"))\n",
    );
    if let Some(ref dev_dir) = extra_dev_dir_escaped {
        let _ = writeln!(sbpl, "(allow file-read* (subpath \"{dev_dir}\"))");
        // Xcode 16+/26+ shims invoke xcodebuild which reads SharedFrameworks & SystemFrameworks
        // from `/Applications/Xcode*.app/Contents` (still strictly scoped to that Xcode bundle).
        if let Some(contents_dir) = Path::new(dev_dir.as_str()).parent()
            && contents_dir.file_name().and_then(|n| n.to_str()) == Some("Contents")
            && let Some(contents_str) = contents_dir.to_str()
        {
            let contents_esc = escape_sbpl_string(contents_str)?;
            let _ = writeln!(sbpl, "(allow file-read* (subpath \"{contents_esc}\"))");
        }
    }
    sbpl.push_str(
        "(allow file-read* file-write*\n  \
         (literal \"/dev/null\")\n  \
         (literal \"/dev/zero\")\n  \
         (literal \"/dev/tty\")\n  \
         (literal \"/dev/dtracehelper\"))\n",
    );
    sbpl.push_str(
        "(allow file-read*\n  \
         (literal \"/dev/random\")\n  \
         (literal \"/dev/urandom\")\n  \
         (subpath \"/dev/fd\"))\n",
    );
    sbpl.push_str("(allow file-ioctl (literal \"/dev/tty\"))\n");
    if let Some(ref slave_esc) = escaped_pty_slave {
        // CRIT-01: Grant ONLY the single dedicated PTY slave device literal — never wildcard ttys!
        let _ = writeln!(
            sbpl,
            "(allow file-read* file-write* file-ioctl (literal \"{slave_esc}\"))"
        );
    }
    sbpl.push('\n');

    // 4. Explicit workspace, session, and policy path allows
    sbpl.push_str(";; 4. Explicit workspace, session, and policy allows\n");
    let _ = writeln!(
        sbpl,
        "(allow file-read* file-write* (subpath \"{escaped_ws}\"))"
    );
    let _ = writeln!(
        sbpl,
        "(allow file-map-executable (subpath \"{escaped_ws}\"))"
    );
    let _ = writeln!(
        sbpl,
        "(allow file-read* file-write* (subpath \"{escaped_tmpdir}\"))"
    );
    let _ = writeln!(
        sbpl,
        "(allow file-map-executable (subpath \"{escaped_tmpdir}\"))"
    );
    if let Some(ref esc_home) = escaped_agent_home {
        let _ = writeln!(
            sbpl,
            "(allow file-read* file-write* (subpath \"{esc_home}\"))"
        );
        let _ = writeln!(sbpl, "(allow file-map-executable (subpath \"{esc_home}\"))");
    }
    for ro in &ro_entries {
        let _ = writeln!(sbpl, "(allow file-read* (subpath \"{ro}\"))");
        let _ = writeln!(sbpl, "(allow file-map-executable (subpath \"{ro}\"))");
    }
    for rw in &rw_entries {
        let _ = writeln!(sbpl, "(allow file-read* file-write* (subpath \"{rw}\"))");
        let _ = writeln!(sbpl, "(allow file-map-executable (subpath \"{rw}\"))");
    }
    sbpl.push('\n');

    // 5. Hard denies & APFS firmlink defenses (MUST be emitted AFTER all allows — last-match wins,
    //    and explicitly deny at all operation specificities: file*, file-read*, file-read-data,
    //    file-write*, file-write-data so Seatbelt specificity can never let an earlier allow win!)
    sbpl.push_str(";; 5. Hard denies and APFS firmlink defenses (last-match wins)\n");
    let _ = writeln!(
        sbpl,
        "(deny file* file-read* file-read-data file-write* file-write-data (subpath \"{APFS_DATA_VOLUME_PREFIX}\"))"
    );
    for denied in &hard_deny_entries {
        let _ = writeln!(
            sbpl,
            "(deny file* file-read* file-read-data file-write* file-write-data (subpath \"{denied}\"))"
        );
    }
    for denied_state in &state_deny_entries {
        let _ = writeln!(
            sbpl,
            "(deny file* file-read* file-read-data file-write* file-write-data (subpath \"{denied_state}\"))"
        );
    }

    // Live-mode workspace secret regex denies + custom deny_workspace_globs + safe template exceptions
    let live_secret_regexes_emitted = spec.policy.workspace.isolation == IsolationMode::Live;
    if live_secret_regexes_emitted {
        sbpl.push_str(";; 5b. Live-mode workspace secret denies (case-insensitive POSIX ERE)\n");
        let ws_canon_str = canonical_working_dir
            .to_str()
            .ok_or_else(|| MacosSandboxError::InvalidPath("working_dir is non-UTF-8".into()))?;
        let ws_re = escape_sbpl_regex_literal(ws_canon_str)?;

        let mut regex_roots = vec![ws_re.clone()];
        if let Some(mirror) = firmlink_mirror(&canonical_working_dir)
            && let Some(mirror_str) = mirror.to_str()
        {
            regex_roots.push(escape_sbpl_regex_literal(mirror_str)?);
        }

        // Minimum floor: always deny .env / .env.*, *.pem, *.key, *.p12, *.pfx, id_rsa, id_ed25519
        // under BOTH workspace and /System/Volumes/Data mirror, PLUS all custom `deny_workspace_globs`
        // compiled strictly via `translate_deny_workspace_glob` (`HIGH-09`, `EXP-042`).
        const BUILTIN_SECRET_SUFFIXES: &[&str] = &[
            r"(/.+)?/\.[eE][nN][vV](\.[^/]+)?",
            r"(/.+)?/[^/]+\.[pP][eE][mM]",
            r"(/.+)?/[^/]+\.[kK][eE][yY]",
            r"(/.+)?/[^/]+\.[pP]12",
            r"(/.+)?/[^/]+\.[pP][fF][xX]",
            r"(/.+)?/[iI][dD]_[rR][sS][aA]",
            r"(/.+)?/[iI][dD]_[eE][dD]25519",
        ];

        let mut deny_suffixes: BTreeSet<String> = BUILTIN_SECRET_SUFFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for glob in &spec.policy.filesystem.deny_workspace_globs {
            let translated = translate_deny_workspace_glob(glob)?;
            deny_suffixes.insert(translated);
        }

        // Expand `(/.+)?/` into explicit direct-child (`^<root>/...$`) AND nested (`^<root>/.+/...$`)
        // rules so XNU's Seatbelt NFA regex engine matches root-level AND nested secrets reliably.
        let mut expanded_patterns: BTreeSet<String> = BTreeSet::new();
        for root_re in &regex_roots {
            for suffix in &deny_suffixes {
                if let Some(rest) = suffix.strip_prefix("(/.+)?/") {
                    expanded_patterns.insert(format!("^{root_re}/{rest}$"));
                    expanded_patterns.insert(format!("^{root_re}/.+/({rest})$"));
                } else {
                    expanded_patterns.insert(format!("^{root_re}{suffix}$"));
                }
            }
        }
        for pat in &expanded_patterns {
            let tok = format_sbpl_regex_token(pat)?;
            let _ = writeln!(
                sbpl,
                "(deny file* file-read* file-read-data file-write* file-write-data (regex {tok}))"
            );
        }

        // Safe template exceptions (read-only) strictly on the canonical workspace (NEVER under
        // /System/Volumes/Data), emitted AFTER all secret denies at `file-read-data` specificity.
        let mut emitted_exceptions: BTreeSet<String> = BTreeSet::new();
        for glob in &spec.policy.filesystem.allow_workspace_globs {
            if let Some(exc) = parse_safe_workspace_exception(glob)? {
                let pats: Vec<String> = match exc {
                    SafeWorkspaceException::RootRelative(rel) => {
                        let rel_re = case_insensitive_ere_literal(&rel);
                        vec![format!("^{ws_re}/{rel_re}$")]
                    }
                    SafeWorkspaceException::RecursiveFilename(name) => {
                        let name_re = case_insensitive_ere_literal(&name);
                        vec![
                            format!("^{ws_re}/{name_re}$"),
                            format!("^{ws_re}/.+/{name_re}$"),
                        ]
                    }
                };
                for pat in pats {
                    let tok = format_sbpl_regex_token(&pat)?;
                    emitted_exceptions
                        .insert(format!("(allow file-read* file-read-data (regex {tok}))"));
                }
            }
        }
        for rule in emitted_exceptions {
            sbpl.push_str(&rule);
            sbpl.push('\n');
        }
    }
    sbpl.push('\n');

    // 6. Network & DNS lockdown
    sbpl.push_str(";; 6. Network & DNS isolation\n");
    sbpl.push_str("(deny network*)\n");
    if spec.proxy_port > 0 {
        // Apple's SBPL network parser accepts only `"localhost"` or `"*"` as the host token
        // (literal IP addresses like `"127.0.0.1"` fail to compile with `host must be * or localhost`);
        // in XNU, `"localhost:<port>"` matches loopback (127.0.0.1 / ::1) strictly on `<port>`.
        let _ = writeln!(
            sbpl,
            "(allow network-outbound (remote tcp \"localhost:{}\"))",
            spec.proxy_port
        );
    }
    if spec.policy.network.allow_loopback_bind {
        sbpl.push_str("(allow network-bind (local ip \"localhost:*\"))\n");
        sbpl.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
    }

    let local_dns_allowed = spec.policy.macos.allow_local_dns;
    if local_dns_allowed {
        sbpl.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
        sbpl.push_str("(allow mach-lookup (global-name \"com.apple.mDNSResponder\"))\n");
    } else {
        sbpl.push_str("(deny network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
        sbpl.push_str(
            "(deny mach-lookup\n  \
             (global-name \"com.apple.mDNSResponder\")\n  \
             (global-name \"com.apple.dnssd.service\")\n  \
             (global-name \"com.apple.mDNSResponderHelper\"))\n",
        );
    }
    sbpl.push('\n');

    // 7. Minimal Mach XPC allowlist & explicit confused-deputy denies
    sbpl.push_str(";; 7. Minimal Mach XPC allowlist and confused-deputy denies\n");
    sbpl.push_str(
        "(allow mach-lookup\n  \
         (global-name \"com.apple.system.logger\")\n  \
         (global-name \"com.apple.system.notification_center\")\n  \
         (global-name \"com.apple.system.opendirectoryd.libinfo\")\n  \
         (global-name \"com.apple.dyld.closured\")\n  \
         (global-name \"com.apple.trustd.agent\")\n  \
         (global-name \"com.apple.bsd.dirhelper\"))\n",
    );
    sbpl.push_str(
        "(deny mach-lookup\n  \
         (global-name \"com.apple.cfprefsd.daemon\")\n  \
         (global-name \"com.apple.cfprefsd.agent\")\n  \
         (global-name \"com.apple.SecurityServer\")\n  \
         (global-name \"com.apple.pasteboard.1\")\n  \
         (global-name \"com.apple.pboard\")\n  \
         (global-name-prefix \"com.apple.pasteboard.\")\n  \
         (global-name \"com.apple.coreservices.launchservicesd\")\n  \
         (global-name-prefix \"com.apple.lsd.\")\n  \
         (global-name \"com.apple.networkd\")\n  \
         (global-name \"com.apple.SystemConfiguration.DNSConfiguration\"))\n",
    );

    Ok(CompiledProfile {
        sbpl,
        canonical_working_dir,
        canonical_tmpdir,
        canonical_agent_home,
        canonical_state_dir,
        pty_slave_path: validated_pty_slave,
        proxy_port: spec.proxy_port,
        live_secret_regexes_emitted,
        local_dns_allowed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn canonicalize_maps_var_tmp_etc_and_preserves_siblings() {
        assert_eq!(
            canonicalize_macos_path(Path::new("/tmp/workspace/")),
            PathBuf::from("/private/tmp/workspace")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/var/folders/ab/cd/T")),
            PathBuf::from("/private/var/folders/ab/cd/T")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/etc/ssl/cert.pem")),
            PathBuf::from("/private/etc/ssl/cert.pem")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/tmp")),
            PathBuf::from("/private/tmp")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/tmp2/workspace")),
            PathBuf::from("/tmp2/workspace")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/varfoo/bar")),
            PathBuf::from("/varfoo/bar")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/etcetera/hosts")),
            PathBuf::from("/etcetera/hosts")
        );
        assert_eq!(
            canonicalize_macos_path(Path::new("/private/tmp/workspace")),
            PathBuf::from("/private/tmp/workspace")
        );
    }

    #[test]
    fn escape_sbpl_string_rejects_injection_vectors() {
        assert!(matches!(
            escape_sbpl_string(""),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("/"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("///"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("repo\n(allow default)"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("repo\r(allow default)"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("repo\0x"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
        assert!(matches!(
            escape_sbpl_string("repo\x1b[31m"),
            Err(MacosSandboxError::SbplInjectionRejected(_))
        ));
    }

    #[test]
    fn escape_sbpl_string_escapes_quotes_and_backslashes() {
        let escaped = escape_sbpl_string(r#"/tmp/repo") (allow default) ("#).expect("escape");
        assert_eq!(escaped, r#"/tmp/repo\") (allow default) ("#);

        let trailing_bs = escape_sbpl_string(r#"/tmp/repo\" (allow default)"#).expect("escape");
        assert_eq!(trailing_bs, r#"/tmp/repo\\\" (allow default)"#);
    }

    #[test]
    fn escape_sbpl_regex_literal_escapes_ere_metacharacters() {
        let escaped = escape_sbpl_regex_literal(r#"/private/tmp/repo[a-z].*+?(foo)|$1""#)
            .expect("regex escape");
        assert_eq!(escaped, r#"/private/tmp/repo\[a-z\]\.\*\+\?\(foo\)\|\$1""#);
        let tok = format_sbpl_regex_token(&escaped).expect("token");
        assert!(tok.starts_with('"') && tok.ends_with('"') && !tok.starts_with("#\""));
        assert!(tok.contains(r#"\"#));
    }

    #[test]
    fn case_insensitive_ere_literal_for_env_example() {
        assert_eq!(
            case_insensitive_ere_literal(".env.example"),
            r"\.[eE][nN][vV]\.[eE][xX][aA][mM][pP][lL][eE]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn validates_macos_developer_dir_strictly() {
        assert!(is_valid_macos_developer_dir(Path::new(
            "/Applications/Xcode.app/Contents/Developer"
        )));
        assert!(is_valid_macos_developer_dir(Path::new(
            "/Applications/Xcode_16.2.app/Contents/Developer"
        )));
        assert!(is_valid_macos_developer_dir(Path::new(
            "/Library/Developer/CommandLineTools"
        )));

        for bad in [
            "/Applications",
            "/Applications/Safari.app/Contents/Developer",
            "/Applications/Xcode.app",
            "/Applications/Xcode.app/Contents/Developer/extra",
            "/Users/alice/Xcode.app/Contents/Developer",
        ] {
            assert!(
                !is_valid_macos_developer_dir(Path::new(bad)),
                "must reject non-Xcode developer dir: {bad}"
            );
        }
    }

    #[test]
    fn componentwise_symlink_resolver_closes_nonexistent_parent_and_dangling_and_loops() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir = tempfile::tempdir().expect("tempdir");
            let base = dir.path();

            let real_target = base.join("deep/secret_dir");
            std::fs::create_dir_all(&real_target).expect("mkdir");

            // Symlink pointing into deep/secret_dir; traverse <link>/<nonexistent>/..
            let link = base.join("shortcut");
            symlink(&real_target, &link).expect("symlink");
            let tricky = link.join("does-not-exist").join("..");
            let resolved = resolve_components_impl(&tricky, true).expect("resolve tricky");
            let expected = resolve_components_impl(&real_target, true).expect("resolve target");
            assert_eq!(
                resolved, expected,
                "symlink must be dereferenced BEFORE applying '..' over nonexistent child"
            );

            // Dangling symlink pointing to non-existent sensitive path
            let dangling = base.join("dangling_ssh");
            let missing_target = base.join("fake_home/.ssh/id_rsa");
            symlink(&missing_target, &dangling).expect("dangling symlink");
            let resolved_dangling = resolve_components_impl(&dangling, true).expect("resolve");
            let expected_dangling =
                resolve_components_impl(&missing_target, true).expect("expected");
            assert_eq!(resolved_dangling, expected_dangling);

            // Symlink loop must fail closed instead of recursing forever
            let loop_a = base.join("loop_a");
            let loop_b = base.join("loop_b");
            symlink(&loop_b, &loop_a).expect("loop a");
            symlink(&loop_a, &loop_b).expect("loop b");
            let err =
                resolve_components_impl(&loop_a, true).expect_err("symlink loop must fail closed");
            assert!(matches!(err, MacosSandboxError::InvalidPath(_)));
        }
    }

    #[test]
    fn translate_deny_workspace_glob_handles_valid_and_rejects_complex_globs() {
        assert_eq!(
            translate_deny_workspace_glob("secrets.json").expect("secrets.json"),
            r"(/.+)?/[sS][eE][cC][rR][eE][tT][sS]\.[jJ][sS][oO][nN]"
        );
        assert_eq!(
            translate_deny_workspace_glob("*.kdbx").expect("*.kdbx"),
            r"(/.+)?/[^/]*\.[kK][dD][bB][xX]"
        );
        assert_eq!(
            translate_deny_workspace_glob("config/prod_?.yaml").expect("config/prod_?.yaml"),
            r"/[cC][oO][nN][fF][iI][gG]/[pP][rR][oO][dD]_[^/]\.[yY][aA][mM][lL]"
        );
        assert_eq!(
            translate_deny_workspace_glob("**/vault/*.key").expect("**/vault/*.key"),
            r"(/.+)?/[vV][aA][uU][lL][tT]/[^/]*\.[kK][eE][yY]"
        );

        for invalid in [
            "secret[0-9].json",
            "{a,b}.env",
            "!keep.env",
            "*",
            "**",
            "**/*",
            "foo**bar",
            "../escape.env",
            "/etc/passwd",
            r"a\b.env",
        ] {
            assert!(
                matches!(
                    translate_deny_workspace_glob(invalid),
                    Err(MacosSandboxError::InvalidPath(_))
                ),
                "expected InvalidPath for unsupported glob: {invalid}"
            );
        }
    }
}
