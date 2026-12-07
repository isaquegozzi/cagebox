use crate::parsers::{
    ManifestDiffVerdict, analyze_cargo_toml_change, analyze_package_json_change, inspect_git_config,
};
use crate::walk::{
    EphemeralMatcher, normalize_unicode_lower, symlink_target_escapes_lexically_with_policy,
};
use cagebox_policy::Policy;
use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

/// Type of filesystem mutation observed between baseline and staged workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    Created,
    Modified,
    Deleted,
    TypeSwapped,
}

impl MutationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::TypeSwapped => "type_swapped",
        }
    }
}

impl fmt::Display for MutationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Risk severity assigned to quarantined mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deferred-execution or integrity vector category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VectorKind {
    CageboxSelfProtection,
    HostSecretProtected,
    GitVector,
    IdeOrAgentConfig,
    PackageManifest,
    CargoManifest,
    BuildOrCiFile,
    ShellOrRcFile,
    NewExecutable,
    EscapingSymlink,
    CrossBoundaryHardlink,
    CustomGlob,
    HostDriftConflict,
}

impl VectorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CageboxSelfProtection => "cagebox_self_protection",
            Self::HostSecretProtected => "host_secret_protected",
            Self::GitVector => "git_vector",
            Self::IdeOrAgentConfig => "ide_or_agent_config",
            Self::PackageManifest => "package_manifest",
            Self::CargoManifest => "cargo_manifest",
            Self::BuildOrCiFile => "build_or_ci_file",
            Self::ShellOrRcFile => "shell_or_rc_file",
            Self::NewExecutable => "new_executable",
            Self::EscapingSymlink => "escaping_symlink",
            Self::CrossBoundaryHardlink => "cross_boundary_hardlink",
            Self::CustomGlob => "custom_glob",
            Self::HostDriftConflict => "host_drift_conflict",
        }
    }
}

impl fmt::Display for VectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic classification verdict for a single workspace mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Classification {
    Safe,
    Quarantine {
        vector_kind: VectorKind,
        severity: Severity,
        reason: String,
    },
    IgnoreEphemeral,
    IgnoreGitDir,
}

/// Input metadata and optional file contents supplied to [`classify_mutation`].
#[derive(Debug, Clone)]
pub struct MutationContext<'a> {
    pub rel_path: &'a str,
    pub mutation_kind: MutationKind,
    pub before_bytes: Option<&'a [u8]>,
    pub after_bytes: Option<&'a [u8]>,
    pub before_mode: Option<u32>,
    pub after_mode: Option<u32>,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<&'a Path>,
    pub symlink_escapes: bool,
    pub nlink: u64,
    pub cross_boundary_hardlink: bool,
}

impl<'a> MutationContext<'a> {
    pub fn new(rel_path: &'a str, mutation_kind: MutationKind) -> Self {
        Self {
            rel_path,
            mutation_kind,
            before_bytes: None,
            after_bytes: None,
            before_mode: None,
            after_mode: None,
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            symlink_escapes: false,
            nlink: 1,
            cross_boundary_hardlink: false,
        }
    }

    pub fn with_before_bytes(mut self, bytes: &'a [u8]) -> Self {
        self.before_bytes = Some(bytes);
        self
    }

    pub fn with_after_bytes(mut self, bytes: &'a [u8]) -> Self {
        self.after_bytes = Some(bytes);
        self
    }

    pub fn with_modes(mut self, before: Option<u32>, after: Option<u32>) -> Self {
        self.before_mode = before;
        self.after_mode = after;
        self
    }

    pub fn with_is_dir(mut self, is_dir: bool) -> Self {
        self.is_dir = is_dir;
        self
    }

    pub fn with_symlink(mut self, target: &'a Path, escapes: bool) -> Self {
        self.is_symlink = true;
        self.symlink_target = Some(target);
        self.symlink_escapes = escapes;
        self
    }

    pub fn with_hardlink(mut self, nlink: u64, cross_boundary: bool) -> Self {
        self.nlink = nlink;
        self.cross_boundary_hardlink = cross_boundary;
        self
    }
}

/// Normalizes a relative path for deterministic case-insensitive + Unicode NFC/NFD matching,
/// stripping Windows NTFS Alternate Data Streams (`:$DATA`) and trailing dots/spaces per segment
/// so `"cagebox.toml."`, `"Makefile "`, `".env "`, and `"cagebox.toml::$DATA"` cannot evade rules.
pub fn normalize_path_for_matching(rel_path: &str) -> String {
    let forward = rel_path.replace('\\', "/");
    let mut trimmed = forward.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let trimmed = trimmed.trim_matches('/');
    let segments: Vec<String> = trimmed
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(normalize_segment_for_matching)
        .collect();
    segments.join("/")
}

fn normalize_segment_for_matching(seg: &str) -> String {
    // Strip NTFS Alternate Data Streams (`name:stream` / `name::$DATA`).
    let without_ads = seg.split(':').next().unwrap_or(seg);
    // Strip NTFS trailing ASCII spaces and dots (`cagebox.toml.`, `Makefile `, `.env .`),
    // preserving pure `.`/`..` and leading dots like `.env`.
    let stripped = without_ads.trim_end_matches([' ', '.']);
    let effective = if stripped.is_empty() {
        without_ads
    } else {
        stripped
    };
    normalize_unicode_lower(effective)
}

fn has_ntfs_ambiguous_segment(rel_path: &str) -> bool {
    let forward = rel_path.replace('\\', "/");
    for seg in forward.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg.contains(':') || seg.ends_with('.') || seg.ends_with(' ') {
            return true;
        }
    }
    false
}

fn is_single_path_protected_secret(norm_path: &str, policy: &Policy) -> bool {
    if matches_any_glob(norm_path, &policy.filesystem.allow_workspace_globs, true) {
        return false;
    }
    matches_any_glob(norm_path, &policy.filesystem.deny_workspace_globs, true)
}

/// Returns true if `rel_path` (or any of its ancestor directory prefixes, e.g. `.env/benign.txt`)
/// matches `policy.filesystem.deny_workspace_globs` (case-insensitive, Unicode NFC/NFD normalized,
/// NTFS ADS/trailing-dot-space stripped) and does NOT match `policy.filesystem.allow_workspace_globs`.
pub fn is_protected_host_secret(rel_path: &str, policy: &Policy) -> bool {
    let norm_path = normalize_path_for_matching(rel_path);
    if norm_path.is_empty() {
        return false;
    }
    if is_single_path_protected_secret(&norm_path, policy) {
        return true;
    }
    let mut cur = norm_path.as_str();
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if is_single_path_protected_secret(parent, policy) {
            return true;
        }
        cur = parent;
    }
    false
}

/// Checks `rel_path` against the default policy's protected host secret globs (used when no
/// explicit [`Policy`] is passed to low-level symlink helpers).
pub(crate) fn is_default_protected_host_secret(rel_path: &str) -> bool {
    static DEFAULT_POLICY: OnceLock<Policy> = OnceLock::new();
    let policy = DEFAULT_POLICY.get_or_init(Policy::default);
    is_protected_host_secret(rel_path, policy)
}

/// Returns true if `rel_path` falls under `policy.handoff.ignore_ephemeral_dirs`.
pub fn is_ephemeral_dir_path(rel_path: &str, policy: &Policy) -> bool {
    let norm_path = normalize_unicode_lower(rel_path.replace('\\', "/").trim_matches('/'));
    if norm_path.is_empty() {
        return false;
    }
    matches_ephemeral_globs(&norm_path, &policy.handoff.ignore_ephemeral_dirs)
}

/// Classifies a single workspace mutation deterministically using CageBox's priority rules:
///
/// 1. Inviolable self-protection (`**/cagebox.toml`, `**/.cagebox.toml`) — ALWAYS `Critical`,
///    even when `policy.handoff.enabled == false`!
/// 2. Protected host secrets (`deny_workspace_globs` minus `allow_workspace_globs`) — ALWAYS
///    immutable on host (`Deleted` -> `IgnoreEphemeral`; `Created`/`Modified`/`TypeSwapped` -> `Critical`)!
/// 3. Ephemeral build/dependency dirs (`ignore_ephemeral_dirs`) -> `IgnoreEphemeral`.
/// 4. `.git/**` policy (`!sync_git_dir` -> `IgnoreGitDir`; `sync_git_dir` -> `Critical` with
///    INI semantic parser for `.git/config*`) + working-tree Git vectors.
/// 5. Escaping symlinks & cross-boundary hardlinks (`nlink > 1`).
/// 6. IDE & local Agent/MCP configs.
/// 7. Semantic manifest parsers (`package.json`, `binding.gyp`, `Cargo.toml`).
/// 8. Build, CI & toolchain files.
/// 9. Shell, direnv & registries.
/// 10. New executables (`+x`, magic bytes, OS executable extensions).
/// 11. Extra custom globs (`extra_quarantine_globs`).
pub fn classify_mutation(ctx: &MutationContext<'_>, policy: &Policy) -> Classification {
    let norm_path = normalize_path_for_matching(ctx.rel_path);
    if norm_path.is_empty() {
        return Classification::Quarantine {
            vector_kind: VectorKind::CageboxSelfProtection,
            severity: Severity::Critical,
            reason: "empty or invalid relative path rejected fail-closed".into(),
        };
    }

    let segments: Vec<&str> = norm_path.split('/').collect();
    let file_name = segments.last().copied().unwrap_or("");

    // -------------------------------------------------------------------------
    // Rule 1: Hardcoded Inviolable Self-Protection (CRIT-03, EXP-027)
    // ALWAYS enforced even if `policy.handoff.enabled == false`!
    // -------------------------------------------------------------------------
    if segments
        .iter()
        .any(|&s| s == "cagebox.toml" || s == ".cagebox.toml")
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::CageboxSelfProtection,
            severity: Severity::Critical,
            reason: format!(
                "INVIOLABLE self-protection: '{}' ({}) attempts to alter CageBox policy file",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // -------------------------------------------------------------------------
    // Rule 2: Protected Host Secrets (CRIT-02, EXP-026)
    // ALWAYS enforced even if `policy.handoff.enabled == false`!
    // -------------------------------------------------------------------------
    if is_protected_host_secret(&norm_path, policy) {
        return match ctx.mutation_kind {
            MutationKind::Deleted => Classification::IgnoreEphemeral,
            MutationKind::Created | MutationKind::Modified | MutationKind::TypeSwapped => {
                Classification::Quarantine {
                    vector_kind: VectorKind::HostSecretProtected,
                    severity: Severity::Critical,
                    reason: format!(
                        "[HOST SECRET PROTECTED — WILL NOT OVERWRITE] '{}' ({}) matches protected host secret glob",
                        ctx.rel_path, ctx.mutation_kind
                    ),
                }
            }
        };
    }

    // -------------------------------------------------------------------------
    // Rule 3: Ephemeral build/dep directories (HIGH-01, EXP-034, MED-M2-02)
    // Uses the exact same EphemeralMatcher as walk.rs on raw (non-NTFS-stripped) path
    // so NTFS tricks cannot hide under ephemeral ignores and walk/classifier never diverge.
    // -------------------------------------------------------------------------
    if matches_ephemeral_globs(ctx.rel_path, &policy.handoff.ignore_ephemeral_dirs) {
        return Classification::IgnoreEphemeral;
    }

    // -------------------------------------------------------------------------
    // Rule 4a: `.git/**` policy (CRIT-06, EXP-014, EXP-030)
    // -------------------------------------------------------------------------
    if segments.contains(&".git") {
        if !policy.handoff.sync_git_dir {
            return Classification::IgnoreGitDir;
        }
        if policy.handoff.enabled && policy.handoff.quarantine_git_vectors {
            let reason = build_git_dir_quarantine_reason(ctx, file_name);
            return Classification::Quarantine {
                vector_kind: VectorKind::GitVector,
                severity: Severity::Critical,
                reason,
            };
        }
    }

    // After inviolable rules + sync-level filters, check `policy.handoff.enabled`.
    if !policy.handoff.enabled {
        return Classification::Safe;
    }

    // -------------------------------------------------------------------------
    // Rule 4b: Working-tree Git vectors (EXP-014)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_git_vectors
        && (file_name == ".gitmodules"
            || file_name == ".gitattributes"
            || segments.contains(&".githooks")
            || segments.contains(&".husky"))
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::GitVector,
            severity: Severity::Critical,
            reason: format!(
                "working-tree Git deferred-execution vector '{}' ({})",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // -------------------------------------------------------------------------
    // Rule 5: Escaping Symlinks & Cross-Boundary Hardlinks (EXP-019, CRIT-M2-03)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_escaping_links {
        if ctx.is_symlink {
            let lexical_escape = ctx.symlink_target.is_some_and(|t| {
                symlink_target_escapes_lexically_with_policy(ctx.rel_path, t, Some(policy))
            });
            if ctx.symlink_escapes || lexical_escape {
                let target_desc = ctx
                    .symlink_target
                    .map(|t| t.display().to_string())
                    .unwrap_or_else(|| "<unknown>".into());
                return Classification::Quarantine {
                    vector_kind: VectorKind::EscapingSymlink,
                    severity: Severity::Critical,
                    reason: format!(
                        "escaping or sensitive symlink '{}' -> '{}' escapes workspace root or targets protected path",
                        ctx.rel_path, target_desc
                    ),
                };
            }
        }
        if ctx.cross_boundary_hardlink || ctx.nlink > 1 {
            return Classification::Quarantine {
                vector_kind: VectorKind::CrossBoundaryHardlink,
                severity: Severity::Critical,
                reason: format!(
                    "cross-boundary or multi-link hardlink detected at '{}' (nlink={})",
                    ctx.rel_path, ctx.nlink
                ),
            };
        }
    }

    // -------------------------------------------------------------------------
    // Rule 6: IDE & Local Agent/MCP Configs (EXP-015, EXP-028)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_ide_and_agent_vectors
        && let Some((severity, desc)) = match_ide_or_agent_config(&segments, file_name)
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::IdeOrAgentConfig,
            severity,
            reason: format!(
                "{desc} '{}' ({}) can trigger IDE/agent/MCP execution or persistent prompt injection",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // -------------------------------------------------------------------------
    // Rule 7: Semantic Manifest Parsers (EXP-015, EXP-028)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_package_and_cargo_manifests {
        if file_name == "package.json" {
            match ctx.mutation_kind {
                MutationKind::Deleted | MutationKind::TypeSwapped => {
                    return Classification::Quarantine {
                        vector_kind: VectorKind::PackageManifest,
                        severity: Severity::High,
                        reason: format!(
                            "package.json '{}' was {} (deferred-execution manifest)",
                            ctx.rel_path, ctx.mutation_kind
                        ),
                    };
                }
                MutationKind::Created | MutationKind::Modified => {
                    match analyze_package_json_change(ctx.before_bytes, ctx.after_bytes) {
                        ManifestDiffVerdict::Safe => {}
                        ManifestDiffVerdict::Dangerous(reasons) => {
                            return Classification::Quarantine {
                                vector_kind: VectorKind::PackageManifest,
                                severity: Severity::High,
                                reason: reasons.join("; "),
                            };
                        }
                        ManifestDiffVerdict::Malformed(err) => {
                            return Classification::Quarantine {
                                vector_kind: VectorKind::PackageManifest,
                                severity: Severity::High,
                                reason: format!("fail-closed on package.json: {err}"),
                            };
                        }
                    }
                }
            }
        }

        if file_name == "binding.gyp" {
            return Classification::Quarantine {
                vector_kind: VectorKind::PackageManifest,
                severity: Severity::High,
                reason: format!(
                    "native node-gyp build descriptor '{}' ({}) executes arbitrary build commands",
                    ctx.rel_path, ctx.mutation_kind
                ),
            };
        }

        if file_name == "cargo.toml" {
            match ctx.mutation_kind {
                MutationKind::Deleted | MutationKind::TypeSwapped => {
                    return Classification::Quarantine {
                        vector_kind: VectorKind::CargoManifest,
                        severity: Severity::High,
                        reason: format!(
                            "Cargo.toml '{}' was {} (deferred-execution manifest)",
                            ctx.rel_path, ctx.mutation_kind
                        ),
                    };
                }
                MutationKind::Created | MutationKind::Modified => {
                    match analyze_cargo_toml_change(ctx.before_bytes, ctx.after_bytes) {
                        ManifestDiffVerdict::Safe => {}
                        ManifestDiffVerdict::Dangerous(reasons) => {
                            return Classification::Quarantine {
                                vector_kind: VectorKind::CargoManifest,
                                severity: Severity::High,
                                reason: reasons.join("; "),
                            };
                        }
                        ManifestDiffVerdict::Malformed(err) => {
                            return Classification::Quarantine {
                                vector_kind: VectorKind::CargoManifest,
                                severity: Severity::High,
                                reason: format!("fail-closed on Cargo.toml: {err}"),
                            };
                        }
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Rule 8: Build, CI & Toolchain Files (EXP-015, EXP-028)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_build_and_ci_files && is_build_or_ci_file(&segments, file_name) {
        return Classification::Quarantine {
            vector_kind: VectorKind::BuildOrCiFile,
            severity: Severity::High,
            reason: format!(
                "build/CI/toolchain deferred-execution vector '{}' ({})",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // -------------------------------------------------------------------------
    // Rule 9: Shell, Direnv & Registries (EXP-015)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_shell_and_rc && is_shell_or_rc_file(&segments, file_name) {
        return Classification::Quarantine {
            vector_kind: VectorKind::ShellOrRcFile,
            severity: Severity::High,
            reason: format!(
                "shell/direnv/registry deferred-execution vector '{}' ({})",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // -------------------------------------------------------------------------
    // Rule 10: New Executables (EXP-017, EXP-028)
    // -------------------------------------------------------------------------
    if policy.handoff.quarantine_new_executables
        && let Some(reason) = detect_executable_vector(ctx, file_name)
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::NewExecutable,
            severity: Severity::High,
            reason,
        };
    }

    // -------------------------------------------------------------------------
    // Rule 11: Extra Custom Quarantine Globs
    // -------------------------------------------------------------------------
    if !policy.handoff.extra_quarantine_globs.is_empty()
        && matches_any_glob(&norm_path, &policy.handoff.extra_quarantine_globs, false)
    {
        return Classification::Quarantine {
            vector_kind: VectorKind::CustomGlob,
            severity: Severity::Medium,
            reason: format!(
                "'{}' ({}) matched policy handoff.extra_quarantine_globs",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    // Fail-closed on NTFS ADS (`:stream`) or trailing dot/space path tricks even for otherwise
    // unmatched filenames so they can never auto-sync to host (`HIGH-M2-08`).
    if has_ntfs_ambiguous_segment(ctx.rel_path) {
        return Classification::Quarantine {
            vector_kind: VectorKind::HostDriftConflict,
            severity: Severity::High,
            reason: format!(
                "path '{}' ({}) contains NTFS-ambiguous trailing dot/space or alternate data stream",
                ctx.rel_path, ctx.mutation_kind
            ),
        };
    }

    Classification::Safe
}

pub(crate) fn build_git_dir_quarantine_reason(
    ctx: &MutationContext<'_>,
    norm_file_name: &str,
) -> String {
    let is_git_config = norm_file_name == "config" || norm_file_name.starts_with("config.");
    if is_git_config && let Some(bytes) = ctx.after_bytes {
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                let analysis = inspect_git_config(text);
                if analysis.has_findings() {
                    return format!(
                        ".git config '{}' ({}) — {}",
                        ctx.rel_path,
                        ctx.mutation_kind,
                        analysis.summary()
                    );
                }
            }
            Err(_) => {
                return format!(
                    ".git config '{}' ({}) contains non-UTF-8 content (fail-closed)",
                    ctx.rel_path, ctx.mutation_kind
                );
            }
        }
    }
    format!(
        "Git internals mutation '{}' ({}) under .git/** requires explicit approval",
        ctx.rel_path, ctx.mutation_kind
    )
}

fn match_ide_or_agent_config(
    segments: &[&str],
    file_name: &str,
) -> Option<(Severity, &'static str)> {
    if file_name == ".mcp.json" {
        return Some((Severity::Critical, "MCP server configuration"));
    }
    if file_name == "opencode.json" {
        return Some((Severity::Critical, "OpenCode configuration"));
    }
    if segments.contains(&".claude") {
        return Some((Severity::Critical, "Claude Code local configuration"));
    }
    if segments.contains(&".cursor") {
        return Some((Severity::Critical, "Cursor local configuration"));
    }
    if segments.contains(&".vscode") {
        return Some((Severity::Critical, "VS Code workspace configuration"));
    }
    if segments.contains(&".opencode") {
        return Some((Severity::Critical, "OpenCode local configuration"));
    }
    if segments.contains(&".gemini") {
        return Some((Severity::Critical, "Gemini CLI local configuration"));
    }
    if segments.contains(&".codex") {
        return Some((Severity::Critical, "Codex local configuration"));
    }
    if segments.contains(&".windsurf") {
        return Some((Severity::Critical, "Windsurf local configuration"));
    }
    if segments.contains(&".idea") {
        return Some((Severity::High, "JetBrains IDE workspace configuration"));
    }
    if matches!(
        file_name,
        "claude.md" | "agents.md" | "gemini.md" | "codex.md" | ".cursorrules" | ".windsurfrules"
    ) {
        return Some((Severity::High, "Agent instruction file"));
    }
    if matches!(
        file_name,
        ".exrc" | ".vimrc" | "_vimrc" | ".gvimrc" | ".dir-locals.el" | ".dir-locals-2.el"
    ) {
        return Some((Severity::High, "Editor auto-execution configuration"));
    }
    None
}

fn is_build_or_ci_file(segments: &[&str], file_name: &str) -> bool {
    // Exact filenames at any depth
    if matches!(
        file_name,
        "makefile"
            | "gnumakefile"
            | "bsdmakefile"
            | "makefile.am"
            | "makefile.in"
            | "justfile"
            | "rakefile"
            | "cmakelists.txt"
            | "build.rs"
            | "setup.py"
            | "pyproject.toml"
            | "conftest.py"
            | "sitecustomize.py"
            | "usercustomize.py"
            | "dockerfile"
            | ".pre-commit-config.yaml"
            | ".lefthook.yml"
            | "lefthook.yml"
            | ".lefthook.yaml"
            | "lefthook.yaml"
            | ".lefthook.toml"
            | "lefthook.toml"
            | ".lefthook.json"
            | "lefthook.json"
            | ".lefthook-local.yml"
            | ".lefthook-local.yaml"
            | ".lintstagedrc"
            | "mise.toml"
            | ".mise.toml"
            | "flake.nix"
            | "shell.nix"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | ".nvim.lua"
            | ".yarnrc"
            | ".yarnrc.yml"
            | "bunfig.toml"
            | ".pnpmfile.cjs"
            | ".pnpmfile.js"
            | "pnpmfile.js"
            | "pnpm-workspace.yaml"
            | "pnpm-workspace.yml"
            | ".gitlab-ci.yml"
            | ".gitlab-ci.yaml"
            | "jenkinsfile"
    ) {
        return true;
    }

    // Filename extensions & prefix patterns at any depth
    if file_name.ends_with(".pth")
        || file_name.ends_with(".mk")
        || file_name.starts_with("dockerfile.")
        || file_name.starts_with("jenkinsfile.")
        || (file_name.starts_with("docker-compose")
            && (file_name.ends_with(".yml") || file_name.ends_with(".yaml")))
        || file_name.starts_with("vite.config.")
        || file_name.starts_with("vitest.config.")
        || file_name.starts_with("webpack.config.")
        || file_name.starts_with("next.config.")
        || file_name.starts_with("eslint.config.")
        || file_name.starts_with("jest.config.")
        || file_name.starts_with(".lintstagedrc.")
        || file_name.starts_with("lint-staged.config.")
    {
        return true;
    }

    // `**/.cargo/config`, `**/.cargo/config.toml`, `**/.github/workflows/**`,
    // `**/.github/actions/**`, `**/.yarn/releases/**`, `**/.yarn/plugins/**`,
    // `**/.circleci/config.yml`
    if segments.len() >= 2 {
        for pair in segments.windows(2) {
            if pair[0] == ".cargo" && (pair[1] == "config" || pair[1] == "config.toml") {
                return true;
            }
            if pair[0] == ".github" && (pair[1] == "workflows" || pair[1] == "actions") {
                return true;
            }
            if pair[0] == ".yarn" && (pair[1] == "releases" || pair[1] == "plugins") {
                return true;
            }
            if pair[0] == ".circleci" && (pair[1] == "config.yml" || pair[1] == "config.yaml") {
                return true;
            }
        }
    }

    // `**/.devcontainer/**`
    segments.contains(&".devcontainer")
}

fn is_shell_or_rc_file(segments: &[&str], file_name: &str) -> bool {
    if segments.contains(&".direnv") {
        return true;
    }
    matches!(
        file_name,
        ".envrc"
            | ".bashrc"
            | ".zshrc"
            | ".zshenv"
            | ".zlogin"
            | ".zlogout"
            | ".profile"
            | ".bash_profile"
            | ".bash_login"
            | ".bash_logout"
            | ".zprofile"
            | ".kshrc"
            | ".cshrc"
            | ".tcshrc"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
    )
}

/// Detects executable magic bytes (ELF, Mach-O 32/64/Fat, PE, WASM, shebang).
pub fn detect_executable_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x7fELF") {
        return Some("ELF");
    }
    if bytes.len() >= 4 {
        let prefix: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match prefix {
            [0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE] => return Some("Mach-O 32-bit"),
            [0xFE, 0xED, 0xFA, 0xCF] | [0xCF, 0xFA, 0xED, 0xFE] => return Some("Mach-O 64-bit"),
            [0xCA, 0xFE, 0xBA, 0xBE] | [0xBE, 0xBA, 0xFE, 0xCA] => {
                return Some("Mach-O Fat 32-bit");
            }
            [0xCA, 0xFE, 0xBA, 0xBF] | [0xBF, 0xBA, 0xFE, 0xCA] => {
                return Some("Mach-O Fat 64-bit");
            }
            [0x00, b'a', b's', b'm'] => return Some("WebAssembly (WASM)"),
            _ => {}
        }
    }
    if bytes.starts_with(b"MZ") {
        return Some("PE/MZ executable");
    }
    if bytes.starts_with(b"#!") {
        return Some("shebang script (#!)");
    }
    None
}

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".ps1",
    ".psm1",
    ".psd1",
    ".bat",
    ".cmd",
    ".exe",
    ".dll",
    ".com",
    ".vbs",
    ".vbe",
    ".jse",
    ".lnk",
    ".url",
    ".webloc",
    ".scpt",
    ".scptd",
    ".applescript",
    ".wsf",
    ".hta",
    ".scr",
    ".msi",
    ".command",
    ".tool",
    ".desktop",
];

fn detect_executable_vector(ctx: &MutationContext<'_>, norm_file_name: &str) -> Option<String> {
    // 1. OS executable extensions (applies to Create/Modify/Delete/TypeSwap)
    for &ext in EXECUTABLE_EXTENSIONS {
        if norm_file_name.ends_with(ext) && norm_file_name.len() > ext.len() {
            return Some(format!(
                "file '{}' ({}) has executable extension '{ext}'",
                ctx.rel_path, ctx.mutation_kind
            ));
        }
    }

    if ctx.mutation_kind == MutationKind::Deleted || ctx.is_dir || ctx.is_symlink {
        return None;
    }

    // 2. Executable mode bit (+x) — quarantine BOTH newly gained +x AND modifications to
    //    existing +x executables (prevents backdooring existing 0755 scripts without shebang).
    let after_exec = ctx.after_mode.is_some_and(|m| (m & 0o111) != 0);
    let before_exec = ctx.before_mode.is_some_and(|m| (m & 0o111) != 0);
    if after_exec {
        let detail = if !before_exec {
            "gained executable permission bit (+x)"
        } else {
            "modifies existing executable file (+x)"
        };
        return Some(format!(
            "file '{}' ({}) {detail}",
            ctx.rel_path, ctx.mutation_kind
        ));
    }

    // 3. Executable magic bytes
    if let Some(bytes) = ctx.after_bytes
        && let Some(magic_kind) = detect_executable_magic(bytes)
    {
        return Some(format!(
            "file '{}' ({}) contains executable magic bytes ({magic_kind})",
            ctx.rel_path, ctx.mutation_kind
        ));
    }

    None
}

fn build_normalized_glob(pattern: &str) -> Option<GlobMatcher> {
    let norm = normalize_unicode_lower(&pattern.replace('\\', "/"));
    GlobBuilder::new(&norm)
        .case_insensitive(true)
        .build()
        .ok()
        .map(|g| g.compile_matcher())
}

fn matches_any_glob(norm_path: &str, patterns: &[String], recursive_bare_names: bool) -> bool {
    let path = Path::new(norm_path);
    for pat in patterns {
        let norm_pat = normalize_unicode_lower(&pat.replace('\\', "/"));
        if let Some(m) = build_normalized_glob(&norm_pat)
            && m.is_match(path)
        {
            return true;
        }
        // For bare patterns without `/` (e.g. `id_rsa`, `.env`, `*.pem`), also match recursively under `**/`.
        if recursive_bare_names && !norm_pat.contains('/') {
            let rec = format!("**/{norm_pat}");
            if let Some(m) = build_normalized_glob(&rec)
                && m.is_match(path)
            {
                return true;
            }
        }
    }
    false
}

fn matches_ephemeral_globs(rel_path: &str, patterns: &[String]) -> bool {
    EphemeralMatcher::compile(patterns).matches(rel_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cagebox_toml_is_inviolable_even_when_handoff_disabled() {
        let mut policy = Policy::default();
        policy.handoff.enabled = false;
        policy.handoff.quarantine_git_vectors = false;
        policy.handoff.quarantine_build_and_ci_files = false;

        for path in [
            "cagebox.toml",
            "sub/.cagebox.toml",
            "CAGEBOX.TOML",
            "deep/Sub/.CageBox.Toml",
        ] {
            for kind in [
                MutationKind::Created,
                MutationKind::Modified,
                MutationKind::Deleted,
                MutationKind::TypeSwapped,
            ] {
                let ctx = MutationContext::new(path, kind);
                let verdict = classify_mutation(&ctx, &policy);
                assert!(
                    matches!(
                        verdict,
                        Classification::Quarantine {
                            vector_kind: VectorKind::CageboxSelfProtection,
                            severity: Severity::Critical,
                            ..
                        }
                    ),
                    "expected inviolable quarantine for {path} ({kind}), got {verdict:?}"
                );
            }
        }
    }

    #[test]
    fn unicode_nfd_and_nfc_normalize_identically() {
        let mut policy = Policy::default();
        // NFC glob in policy
        policy
            .handoff
            .extra_quarantine_globs
            .push("caf\u{00E9}/**".into());
        // NFD path from filesystem (e.g. macOS APFS)
        let nfd_path = "cafe\u{0301}/Script.txt";
        let ctx = MutationContext::new(nfd_path, MutationKind::Created);
        assert!(matches!(
            classify_mutation(&ctx, &policy),
            Classification::Quarantine {
                vector_kind: VectorKind::CustomGlob,
                severity: Severity::Medium,
                ..
            }
        ));
    }

    #[test]
    fn benign_source_file_is_safe() {
        let policy = Policy::default();
        let ctx = MutationContext::new("src/main.rs", MutationKind::Modified)
            .with_after_bytes(b"fn main() { println!(\"hello\"); }\n")
            .with_modes(Some(0o644), Some(0o644));
        assert_eq!(classify_mutation(&ctx, &policy), Classification::Safe);
    }
}
