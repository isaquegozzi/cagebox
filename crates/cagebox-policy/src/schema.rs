use crate::domain::{DomainRule, parse_domain_allowlist_with_options};
use crate::env::ALLOWED_AGENT_ENV_REDIRECTS;
use crate::error::PolicyError;
use crate::presets::load_preset_toml;
use crate::sandbox::{AgentStateMode, IsolationMode, ResolvedPaths};
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAction {
    #[default]
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentMode {
    #[default]
    Allowlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SpiralAction {
    #[default]
    Warn,
    Pause,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CageboxSection {
    pub schema_version: u32,
    pub preset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSection {
    pub isolation: IsolationMode,
    pub agent_state_mode: AgentStateMode,
    pub allow_host_agent_config_write: bool,
    pub redact_git_remote_credentials: bool,
    pub isolate_pty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AgentStateSection {
    pub seed_ro_paths: Vec<String>,
    pub env_redirect: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemSection {
    pub hard_deny_paths: Vec<String>,
    pub deny_workspace_globs: Vec<String>,
    pub allow_workspace_globs: Vec<String>,
    pub read_only_paths: Vec<String>,
    pub read_write_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSection {
    pub default_action: NetworkAction,
    pub allow_domains: Vec<String>,
    pub allow_ports: Vec<u16>,
    pub allow_plain_http: bool,
    pub allow_ip_literals: bool,
    pub block_private_ips: bool,
    pub allow_loopback_bind: bool,
    pub allow_loopback_bind_tier2: bool,
    pub max_connections: usize,
    pub max_header_bytes: usize,
    pub header_timeout_secs: u64,
    pub connect_timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSection {
    pub mode: EnvironmentMode,
    pub allow_vars: Vec<String>,
    pub deny_vars: Vec<String>,
    pub domain_bound_vars: BTreeMap<String, String>,
    pub allow_ssh_auth_sock: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffSection {
    pub enabled: bool,
    pub sync_git_dir: bool,
    pub quarantine_git_vectors: bool,
    pub quarantine_ide_and_agent_vectors: bool,
    pub quarantine_package_and_cargo_manifests: bool,
    pub quarantine_build_and_ci_files: bool,
    pub quarantine_shell_and_rc: bool,
    pub quarantine_new_executables: bool,
    pub quarantine_escaping_links: bool,
    pub ignore_ephemeral_dirs: Vec<String>,
    pub extra_quarantine_globs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSection {
    pub enabled: bool,
    pub checkpoint_interval_secs: u64,
    pub exclude_globs: Vec<String>,
    pub max_file_size_bytes: u64,
    pub max_files: usize,
    pub max_snapshots: usize,
    pub prefer_cow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpiralSection {
    pub enabled: bool,
    pub oscillation_threshold: usize,
    pub max_edits_per_file: usize,
    pub window_secs: u64,
    pub on_spiral: SpiralAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSection {
    pub min_landlock_abi: u32,
    pub strict_netns: bool,
    pub enable_seccomp: bool,
    pub strict_unix_sockets_tier2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSection {
    pub allow_local_dns: bool,
    pub fail_on_nested_sandbox: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsSection {
    pub allow_audit_only_mode: bool,
}

/// Effective, fully-merged fail-closed CageBox policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub cagebox: CageboxSection,
    pub workspace: WorkspaceSection,
    pub agent_state: AgentStateSection,
    pub filesystem: FilesystemSection,
    pub network: NetworkSection,
    pub environment: EnvironmentSection,
    pub handoff: HandoffSection,
    pub snapshot: SnapshotSection,
    pub spiral: SpiralSection,
    pub linux: LinuxSection,
    pub macos: MacosSection,
    pub windows: WindowsSection,
}

/// Partial TOML policy representation used for strict merge semantics (`preset` + `cagebox.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPolicy {
    pub cagebox: Option<RawCageboxSection>,
    pub preset: Option<RawPresetMeta>,
    pub workspace: Option<RawWorkspaceSection>,
    pub agent_state: Option<RawAgentStateSection>,
    pub filesystem: Option<RawFilesystemSection>,
    pub network: Option<RawNetworkSection>,
    pub environment: Option<RawEnvironmentSection>,
    pub handoff: Option<RawHandoffSection>,
    pub snapshot: Option<RawSnapshotSection>,
    pub spiral: Option<RawSpiralSection>,
    pub linux: Option<RawLinuxSection>,
    pub macos: Option<RawMacosSection>,
    pub windows: Option<RawWindowsSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPresetMeta {
    pub name: Option<String>,
    pub description: Option<String>,
    pub command_hint: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCageboxSection {
    pub schema_version: Option<u32>,
    pub preset: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawWorkspaceSection {
    pub isolation: Option<IsolationMode>,
    pub agent_state_mode: Option<AgentStateMode>,
    pub allow_host_agent_config_write: Option<bool>,
    pub redact_git_remote_credentials: Option<bool>,
    pub isolate_pty: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAgentStateSection {
    pub seed_ro_paths: Option<Vec<String>>,
    pub env_redirect: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFilesystemSection {
    pub hard_deny_paths: Option<Vec<String>>,
    pub deny_workspace_globs: Option<Vec<String>>,
    pub allow_workspace_globs: Option<Vec<String>>,
    pub read_only_paths: Option<Vec<String>>,
    pub read_write_paths: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawNetworkSection {
    pub default_action: Option<NetworkAction>,
    pub allow_domains: Option<Vec<String>>,
    pub allow_ports: Option<Vec<u16>>,
    pub allow_plain_http: Option<bool>,
    pub allow_ip_literals: Option<bool>,
    pub block_private_ips: Option<bool>,
    pub allow_loopback_bind: Option<bool>,
    pub allow_loopback_bind_tier2: Option<bool>,
    pub max_connections: Option<usize>,
    pub max_header_bytes: Option<usize>,
    pub header_timeout_secs: Option<u64>,
    pub connect_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEnvironmentSection {
    pub mode: Option<EnvironmentMode>,
    pub allow_vars: Option<Vec<String>>,
    pub deny_vars: Option<Vec<String>>,
    pub domain_bound_vars: Option<BTreeMap<String, String>>,
    pub allow_ssh_auth_sock: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHandoffSection {
    pub enabled: Option<bool>,
    pub sync_git_dir: Option<bool>,
    pub quarantine_git_vectors: Option<bool>,
    pub quarantine_ide_and_agent_vectors: Option<bool>,
    pub quarantine_package_and_cargo_manifests: Option<bool>,
    pub quarantine_build_and_ci_files: Option<bool>,
    pub quarantine_shell_and_rc: Option<bool>,
    pub quarantine_new_executables: Option<bool>,
    pub quarantine_escaping_links: Option<bool>,
    pub ignore_ephemeral_dirs: Option<Vec<String>>,
    pub extra_quarantine_globs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSnapshotSection {
    pub enabled: Option<bool>,
    pub checkpoint_interval_secs: Option<u64>,
    pub exclude_globs: Option<Vec<String>>,
    pub max_file_size_bytes: Option<u64>,
    pub max_files: Option<usize>,
    pub max_snapshots: Option<usize>,
    pub prefer_cow: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSpiralSection {
    pub enabled: Option<bool>,
    pub oscillation_threshold: Option<usize>,
    pub max_edits_per_file: Option<usize>,
    pub window_secs: Option<u64>,
    pub on_spiral: Option<SpiralAction>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawLinuxSection {
    pub min_landlock_abi: Option<u32>,
    pub strict_netns: Option<bool>,
    pub enable_seccomp: Option<bool>,
    pub strict_unix_sockets_tier2: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMacosSection {
    pub allow_local_dns: Option<bool>,
    pub fail_on_nested_sandbox: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawWindowsSection {
    pub allow_audit_only_mode: Option<bool>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            cagebox: CageboxSection {
                schema_version: 1,
                preset: None,
            },
            workspace: WorkspaceSection {
                isolation: IsolationMode::Staged,
                agent_state_mode: AgentStateMode::EphemeralOverlay,
                allow_host_agent_config_write: false,
                redact_git_remote_credentials: true,
                isolate_pty: true,
            },
            agent_state: AgentStateSection::default(),
            filesystem: FilesystemSection {
                hard_deny_paths: vec![
                    "~/.ssh",
                    "~/.aws",
                    "~/.config/gh",
                    "~/.gnupg",
                    "~/.kube",
                    "~/.docker",
                    "~/.netrc",
                    "~/.npmrc",
                    "~/.pypirc",
                    "~/.git-credentials",
                    "~/.config/gcloud",
                    "~/.azure",
                    "~/.cargo/credentials",
                    "~/.cargo/credentials.toml",
                    "~/.gem/credentials",
                    "~/.composer/auth.json",
                    "~/.pgpass",
                    "~/.my.cnf",
                    "~/.terraform.d",
                    "~/.vault-token",
                    "~/.password-store",
                    "~/.local/share/keyrings",
                    "~/Library/Keychains",
                    "~/Library/LaunchAgents",
                    "~/Library/Group Containers",
                    "~/Library/Cookies",
                    "~/Library/Application Support/1Password",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                deny_workspace_globs: vec![
                    ".env",
                    ".env.*",
                    "**/.env",
                    "**/.env.*",
                    "*.pem",
                    "*.key",
                    "*.p12",
                    "*.pfx",
                    "id_rsa",
                    "id_ed25519",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                allow_workspace_globs: vec![
                    ".env.example",
                    ".env.sample",
                    ".env.template",
                    "**/.env.example",
                    "**/.env.sample",
                    "**/.env.template",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                read_only_paths: vec![],
                read_write_paths: vec![],
            },
            network: NetworkSection {
                default_action: NetworkAction::Deny,
                allow_domains: vec![],
                allow_ports: vec![443],
                allow_plain_http: false,
                allow_ip_literals: false,
                block_private_ips: true,
                allow_loopback_bind: true,
                allow_loopback_bind_tier2: false,
                max_connections: 128,
                max_header_bytes: 8192,
                header_timeout_secs: 10,
                connect_timeout_secs: 10,
            },
            environment: EnvironmentSection {
                mode: EnvironmentMode::Allowlist,
                allow_vars: vec![
                    "TERM",
                    "COLORTERM",
                    "LANG",
                    "LC_ALL",
                    "USER",
                    "LOGNAME",
                    "HOME",
                    "NO_COLOR",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                deny_vars: vec![],
                domain_bound_vars: BTreeMap::new(),
                allow_ssh_auth_sock: false,
            },
            handoff: HandoffSection {
                enabled: true,
                sync_git_dir: false,
                quarantine_git_vectors: true,
                quarantine_ide_and_agent_vectors: true,
                quarantine_package_and_cargo_manifests: true,
                quarantine_build_and_ci_files: true,
                quarantine_shell_and_rc: true,
                quarantine_new_executables: true,
                quarantine_escaping_links: true,
                ignore_ephemeral_dirs: vec![
                    "target/**",
                    "node_modules/**",
                    ".venv/**",
                    "__pycache__/**",
                ]
                .into_iter()
                .map(String::from)
                .collect(),
                extra_quarantine_globs: vec![],
            },
            snapshot: SnapshotSection {
                enabled: true,
                checkpoint_interval_secs: 60,
                exclude_globs: vec!["target/**", "node_modules/**", ".venv/**"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                max_file_size_bytes: 104_857_600,
                max_files: 100_000,
                max_snapshots: 50,
                prefer_cow: true,
            },
            spiral: SpiralSection {
                enabled: true,
                oscillation_threshold: 2,
                max_edits_per_file: 6,
                window_secs: 300,
                on_spiral: SpiralAction::Warn,
            },
            linux: LinuxSection {
                min_landlock_abi: 1,
                strict_netns: false,
                enable_seccomp: true,
                strict_unix_sockets_tier2: false,
            },
            macos: MacosSection {
                allow_local_dns: false,
                fail_on_nested_sandbox: true,
            },
            windows: WindowsSection {
                allow_audit_only_mode: false,
            },
        }
    }
}

impl Policy {
    /// Loads effective policy applying strict precedence:
    /// 1. Built-in fail-closed defaults
    /// 2. Selected preset (`cli_preset` overrides `project_policy.cagebox.preset`)
    /// 3. Project `cagebox.toml` (if provided)
    pub fn load_effective(
        cli_preset: Option<&str>,
        project_toml_content: Option<&str>,
    ) -> Result<Self, PolicyError> {
        let project_raw: Option<RawPolicy> = match project_toml_content {
            Some(content) => Some(toml::from_str(content)?),
            None => None,
        };

        let effective_preset = cli_preset.map(String::from).or_else(|| {
            project_raw
                .as_ref()
                .and_then(|r| r.cagebox.as_ref())
                .and_then(|c| c.preset.clone())
        });

        let mut policy = Self::default();

        if let Some(ref preset_name) = effective_preset {
            let preset_toml = load_preset_toml(preset_name)?;
            let preset_raw: RawPolicy = toml::from_str(preset_toml)?;
            policy.apply_raw(preset_raw);
            policy.cagebox.preset = Some(preset_name.to_ascii_lowercase());
        }

        if let Some(proj) = project_raw {
            policy.apply_raw(proj);
            if let Some(ref preset_name) = effective_preset {
                policy.cagebox.preset = Some(preset_name.to_ascii_lowercase());
            }
        }

        Ok(policy)
    }

    /// Loads effective policy from an optional project file path on disk.
    ///
    /// Security invariants (`CRIT-M3-04`, `EXP-062`):
    /// - Rejects symlinks, Windows reparse points, and non-regular files (FIFOs/sockets/devices)
    ///   BEFORE reading, preventing secret-file disclosure via TOML parse errors or FIFO hangs.
    /// - Opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on Unix and enforces a strict 1 MiB
    ///   size cap (`MAX_POLICY_BYTES`) against sparse-file memory exhaustion.
    pub fn load_from_path(
        cli_preset: Option<&str>,
        project_path: Option<&Path>,
    ) -> Result<Self, PolicyError> {
        let content = match project_path {
            Some(p) => Some(read_bounded_regular_policy_file(p)?),
            None => None,
        };
        Self::load_effective(cli_preset, content.as_deref())
    }

    /// Applies a `RawPolicy` layer using CageBox's formal merge semantics:
    /// - Omitted keys inherit.
    /// - Defined arrays replace base arrays.
    /// - `hard_deny_paths`, `deny_vars`, and `extra_quarantine_globs` are ALWAYS additive unions.
    pub fn apply_raw(&mut self, raw: RawPolicy) {
        if let Some(c) = raw.cagebox {
            if let Some(v) = c.schema_version {
                self.cagebox.schema_version = v;
            }
            if let Some(p) = c.preset {
                self.cagebox.preset = Some(p);
            }
        }

        if let Some(w) = raw.workspace {
            if let Some(v) = w.isolation {
                self.workspace.isolation = v;
            }
            if let Some(v) = w.agent_state_mode {
                self.workspace.agent_state_mode = v;
            }
            if let Some(v) = w.allow_host_agent_config_write {
                self.workspace.allow_host_agent_config_write = v;
            }
            if let Some(v) = w.redact_git_remote_credentials {
                self.workspace.redact_git_remote_credentials = v;
            }
            if let Some(v) = w.isolate_pty {
                self.workspace.isolate_pty = v;
            }
        }

        if let Some(a) = raw.agent_state {
            if let Some(v) = a.seed_ro_paths {
                self.agent_state.seed_ro_paths = v;
            }
            if let Some(v) = a.env_redirect {
                self.agent_state.env_redirect = v;
            }
        }

        if let Some(f) = raw.filesystem {
            // ALWAYS additive union for hard_deny_paths (fail-closed invariant).
            if let Some(extra_denies) = f.hard_deny_paths {
                merge_unique_vec(&mut self.filesystem.hard_deny_paths, extra_denies);
            }
            if let Some(v) = f.deny_workspace_globs {
                self.filesystem.deny_workspace_globs = v;
            }
            if let Some(v) = f.allow_workspace_globs {
                self.filesystem.allow_workspace_globs = v;
            }
            if let Some(v) = f.read_only_paths {
                self.filesystem.read_only_paths = v;
            }
            if let Some(v) = f.read_write_paths {
                self.filesystem.read_write_paths = v;
            }
        }

        if let Some(n) = raw.network {
            if let Some(v) = n.default_action {
                self.network.default_action = v;
            }
            if let Some(v) = n.allow_domains {
                self.network.allow_domains = v;
            }
            if let Some(v) = n.allow_ports {
                self.network.allow_ports = v;
            }
            if let Some(v) = n.allow_plain_http {
                self.network.allow_plain_http = v;
            }
            if let Some(v) = n.allow_ip_literals {
                self.network.allow_ip_literals = v;
            }
            if let Some(v) = n.block_private_ips {
                self.network.block_private_ips = v;
            }
            if let Some(v) = n.allow_loopback_bind {
                self.network.allow_loopback_bind = v;
            }
            if let Some(v) = n.allow_loopback_bind_tier2 {
                self.network.allow_loopback_bind_tier2 = v;
            }
            if let Some(v) = n.max_connections {
                self.network.max_connections = v;
            }
            if let Some(v) = n.max_header_bytes {
                self.network.max_header_bytes = v;
            }
            if let Some(v) = n.header_timeout_secs {
                self.network.header_timeout_secs = v;
            }
            if let Some(v) = n.connect_timeout_secs {
                self.network.connect_timeout_secs = v;
            }
        }

        if let Some(e) = raw.environment {
            if let Some(v) = e.mode {
                self.environment.mode = v;
            }
            if let Some(v) = e.allow_vars {
                self.environment.allow_vars = v;
            }
            // ALWAYS additive union for deny_vars (fail-closed invariant).
            if let Some(extra_denies) = e.deny_vars {
                merge_unique_vec(&mut self.environment.deny_vars, extra_denies);
            }
            // ALWAYS additive merge for domain_bound_vars (prevents losing preset provider bindings).
            if let Some(v) = e.domain_bound_vars {
                self.environment.domain_bound_vars.extend(v);
            }
            if let Some(v) = e.allow_ssh_auth_sock {
                self.environment.allow_ssh_auth_sock = v;
            }
        }

        if let Some(h) = raw.handoff {
            if let Some(v) = h.enabled {
                self.handoff.enabled = v;
            }
            if let Some(v) = h.sync_git_dir {
                self.handoff.sync_git_dir = v;
            }
            if let Some(v) = h.quarantine_git_vectors {
                self.handoff.quarantine_git_vectors = v;
            }
            if let Some(v) = h.quarantine_ide_and_agent_vectors {
                self.handoff.quarantine_ide_and_agent_vectors = v;
            }
            if let Some(v) = h.quarantine_package_and_cargo_manifests {
                self.handoff.quarantine_package_and_cargo_manifests = v;
            }
            if let Some(v) = h.quarantine_build_and_ci_files {
                self.handoff.quarantine_build_and_ci_files = v;
            }
            if let Some(v) = h.quarantine_shell_and_rc {
                self.handoff.quarantine_shell_and_rc = v;
            }
            if let Some(v) = h.quarantine_new_executables {
                self.handoff.quarantine_new_executables = v;
            }
            if let Some(v) = h.quarantine_escaping_links {
                self.handoff.quarantine_escaping_links = v;
            }
            if let Some(v) = h.ignore_ephemeral_dirs {
                self.handoff.ignore_ephemeral_dirs = v;
            }
            // ALWAYS additive union for extra_quarantine_globs.
            if let Some(extra) = h.extra_quarantine_globs {
                merge_unique_vec(&mut self.handoff.extra_quarantine_globs, extra);
            }
        }

        if let Some(s) = raw.snapshot {
            if let Some(v) = s.enabled {
                self.snapshot.enabled = v;
            }
            if let Some(v) = s.checkpoint_interval_secs {
                self.snapshot.checkpoint_interval_secs = v;
            }
            if let Some(v) = s.exclude_globs {
                self.snapshot.exclude_globs = v;
            }
            if let Some(v) = s.max_file_size_bytes {
                self.snapshot.max_file_size_bytes = v;
            }
            if let Some(v) = s.max_files {
                self.snapshot.max_files = v;
            }
            if let Some(v) = s.max_snapshots {
                self.snapshot.max_snapshots = v;
            }
            if let Some(v) = s.prefer_cow {
                self.snapshot.prefer_cow = v;
            }
        }

        if let Some(sp) = raw.spiral {
            if let Some(v) = sp.enabled {
                self.spiral.enabled = v;
            }
            if let Some(v) = sp.oscillation_threshold {
                self.spiral.oscillation_threshold = v;
            }
            if let Some(v) = sp.max_edits_per_file {
                self.spiral.max_edits_per_file = v;
            }
            if let Some(v) = sp.window_secs {
                self.spiral.window_secs = v;
            }
            if let Some(v) = sp.on_spiral {
                self.spiral.on_spiral = v;
            }
        }

        if let Some(l) = raw.linux {
            if let Some(v) = l.min_landlock_abi {
                self.linux.min_landlock_abi = v;
            }
            if let Some(v) = l.strict_netns {
                self.linux.strict_netns = v;
            }
            if let Some(v) = l.enable_seccomp {
                self.linux.enable_seccomp = v;
            }
            if let Some(v) = l.strict_unix_sockets_tier2 {
                self.linux.strict_unix_sockets_tier2 = v;
            }
        }

        if let Some(m) = raw.macos {
            if let Some(v) = m.allow_local_dns {
                self.macos.allow_local_dns = v;
            }
            if let Some(v) = m.fail_on_nested_sandbox {
                self.macos.fail_on_nested_sandbox = v;
            }
        }

        if let Some(w) = raw.windows
            && let Some(v) = w.allow_audit_only_mode
        {
            self.windows.allow_audit_only_mode = v;
        }
    }

    /// Computes a deterministic `BLAKE3` hex digest of the effective merged policy.
    pub fn policy_hash(&self) -> Result<String, PolicyError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| PolicyError::ConfigConflict(format!("serialize policy: {e}")))?;
        Ok(blake3::hash(&json).to_hex().to_string())
    }

    /// Compiles and validates the domain allowlist rules.
    pub fn compiled_domain_rules(&self) -> Result<Vec<DomainRule>, PolicyError> {
        parse_domain_allowlist_with_options(
            &self.network.allow_domains,
            self.network.allow_ip_literals,
        )
    }

    /// Strictly validates the entire policy fail-closed and resolves canonical filesystem paths.
    pub fn validate(
        &self,
        home_dir: &Path,
        workspace_dir: &Path,
    ) -> Result<ResolvedPaths, PolicyError> {
        if self.cagebox.schema_version != 1 {
            return Err(PolicyError::UnsupportedSchemaVersion(
                self.cagebox.schema_version,
            ));
        }

        if self.workspace.agent_state_mode == AgentStateMode::HostRw
            && !self.workspace.allow_host_agent_config_write
        {
            return Err(PolicyError::ConfigConflict(
                "workspace.agent_state_mode = \"host_rw\" requires explicit opt-in workspace.allow_host_agent_config_write = true".into(),
            ));
        }

        // Validate network rules and ports
        self.compiled_domain_rules()?;
        for &port in &self.network.allow_ports {
            if port == 0 {
                return Err(PolicyError::InvalidPort(port));
            }
        }
        if self.network.max_connections == 0 || self.network.max_header_bytes < 256 {
            return Err(PolicyError::ConfigConflict(
                "network.max_connections must be >= 1 and max_header_bytes >= 256".into(),
            ));
        }

        // Validate agent_state.env_redirect keys against explicit safe config-redirect allowlist (HIGH-04)
        for env_key in self.agent_state.env_redirect.keys() {
            let upper = env_key.to_ascii_uppercase();
            if !ALLOWED_AGENT_ENV_REDIRECTS.contains(&upper.as_str()) {
                return Err(PolicyError::ConfigConflict(format!(
                    "agent_state.env_redirect key '{env_key}' is not in the allowed agent config-dir redirect allowlist"
                )));
            }
        }

        // Validate all globs fail-closed
        for pattern in self
            .filesystem
            .deny_workspace_globs
            .iter()
            .chain(self.filesystem.allow_workspace_globs.iter())
            .chain(self.handoff.ignore_ephemeral_dirs.iter())
            .chain(self.handoff.extra_quarantine_globs.iter())
            .chain(self.snapshot.exclude_globs.iter())
        {
            Glob::new(pattern).map_err(|e| PolicyError::InvalidGlob {
                pattern: pattern.clone(),
                reason: e.to_string(),
            })?;
        }

        // Resolve canonical home & workspace
        let canonical_home = resolve_path_best_effort(home_dir)?;
        let workspace_root = resolve_path_best_effort(workspace_dir)?;
        reject_root_or_home(&workspace_root, &canonical_home, "workspace")?;

        // Resolve hard_deny_paths (both expanded logical and canonical forms to catch symlinks!)
        let mut hard_deny_paths = Vec::new();
        for raw in &self.filesystem.hard_deny_paths {
            let expanded = expand_and_check_path(raw, &canonical_home)?;
            let resolved = resolve_path_best_effort(&expanded)?;
            hard_deny_paths.push(resolved);
            if expanded != *hard_deny_paths.last().unwrap_or(&expanded) {
                hard_deny_paths.push(expanded);
            }
        }

        // Workspace itself must not reside inside OR contain a hard-denied path (HIGH-05 / CRIT-M2-05)
        ensure_not_hard_denied(&workspace_root, &hard_deny_paths)?;
        for denied in &hard_deny_paths {
            if paths_overlap_ci(&workspace_root, denied) {
                return Err(PolicyError::HardDenyViolation {
                    allowed: workspace_root,
                    denied: denied.clone(),
                });
            }
        }

        // Resolve and verify read_only_paths, read_write_paths, seed_ro_paths
        let read_only_paths = resolve_checked_list(
            &self.filesystem.read_only_paths,
            &canonical_home,
            &hard_deny_paths,
        )?;
        let read_write_paths = resolve_checked_list(
            &self.filesystem.read_write_paths,
            &canonical_home,
            &hard_deny_paths,
        )?;
        let seed_ro_paths = resolve_checked_list(
            &self.agent_state.seed_ro_paths,
            &canonical_home,
            &hard_deny_paths,
        )?;

        Ok(ResolvedPaths {
            workspace_root,
            hard_deny_paths,
            read_only_paths,
            read_write_paths,
            seed_ro_paths,
        })
    }
}

/// Maximum permitted size of a `cagebox.toml` policy file (1 MiB, `CRIT-M3-04`).
pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// Safely reads a policy file without following symlinks/reparse points, without blocking on
/// FIFOs/special files, and enforcing a strict `MAX_POLICY_BYTES` cap (`CRIT-M3-04`, `EXP-062`).
pub fn read_bounded_regular_policy_file(path: &Path) -> Result<String, PolicyError> {
    use std::io::Read;

    let meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: "policy file must not be a symlink or reparse point".into(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: "policy file must be a regular file (FIFOs/dirs/devices are rejected)".into(),
        });
    }
    if meta.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "policy file size {} bytes exceeds maximum allowed {} bytes",
                meta.len(),
                MAX_POLICY_BYTES
            ),
        });
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return PolicyError::InvalidPath {
                path: path.display().to_string(),
                reason: "policy file is a symlink (O_NOFOLLOW rejected)".into(),
            };
        }
        PolicyError::Io(e)
    })?;

    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: "opened policy descriptor is not a regular file".into(),
        });
    }
    if fd_meta.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "policy file size {} bytes exceeds maximum allowed {} bytes",
                fd_meta.len(),
                MAX_POLICY_BYTES
            ),
        });
    }

    let mut buf = Vec::with_capacity((fd_meta.len().min(64 * 1024)) as usize);
    file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_POLICY_BYTES {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!(
                "policy file exceeded maximum allowed {} bytes",
                MAX_POLICY_BYTES
            ),
        });
    }

    String::from_utf8(buf).map_err(|_| PolicyError::InvalidPath {
        path: path.display().to_string(),
        reason: "policy file is not valid UTF-8".into(),
    })
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

fn merge_unique_vec(target: &mut Vec<String>, extra: Vec<String>) {
    let mut seen: BTreeSet<String> = target.iter().cloned().collect();
    for item in extra {
        if seen.insert(item.clone()) {
            target.push(item);
        }
    }
}

/// Validates raw path syntax (rejecting empty, NUL, CR/LF, `~otheruser`, relative paths, bare `/`) and expands `~/`.
pub fn expand_and_check_path(raw: &str, home_dir: &Path) -> Result<PathBuf, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::InvalidPath {
            path: raw.to_string(),
            reason: "empty path".into(),
        });
    }
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(PolicyError::InvalidPath {
            path: raw.to_string(),
            reason: "path contains forbidden control character (NUL/CR/LF)".into(),
        });
    }
    if raw.starts_with('~') && raw != "~" && !raw.starts_with("~/") {
        return Err(PolicyError::InvalidPath {
            path: raw.to_string(),
            reason: "'~user' tilde expansion is forbidden; use '~/' or an absolute path".into(),
        });
    }
    let expanded = if raw == "~" {
        home_dir.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else {
        let p = PathBuf::from(raw);
        if !p.is_absolute() {
            return Err(PolicyError::InvalidPath {
                path: raw.to_string(),
                reason: "policy filesystem paths must be absolute or start with '~/'".into(),
            });
        }
        p
    };
    if expanded == Path::new("/") {
        return Err(PolicyError::InvalidPath {
            path: raw.to_string(),
            reason: "root path '/' is forbidden".into(),
        });
    }
    Ok(expanded)
}

/// POSIX component-by-component symlink-resolving canonicalizer (`CRIT-05`).
///
/// Walks from root resolving every existing or dangling symlink via `symlink_metadata` + `read_link`
/// BEFORE applying subsequent `..` components — closing both `<symlink>/<nonexistent>/..` and
/// dangling-symlink bypasses against `hard_deny_paths` and `$HOME`.
enum OwnedComponent {
    Prefix(std::ffi::OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(std::ffi::OsString),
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

pub fn resolve_path_best_effort(path: &Path) -> Result<PathBuf, PolicyError> {
    const MAX_SYMLINK_DEPTH: usize = 40;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut pending: std::collections::VecDeque<OwnedComponent> = to_owned_components(&abs).into();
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
                resolved.pop();
            }
            OwnedComponent::Normal(seg) => {
                resolved.push(&seg);
                if let Ok(meta) = std::fs::symlink_metadata(&resolved)
                    && meta.file_type().is_symlink()
                {
                    symlink_hops += 1;
                    if symlink_hops > MAX_SYMLINK_DEPTH {
                        return Err(PolicyError::InvalidPath {
                            path: path.display().to_string(),
                            reason: "symlink resolution exceeded max depth (possible loop)".into(),
                        });
                    }
                    let target = std::fs::read_link(&resolved)?;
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

    if resolved.as_os_str().is_empty() {
        resolved.push(Path::new("/"));
    }
    Ok(resolved)
}

fn normalize_component_ci(comp: Component<'_>) -> String {
    match comp {
        Component::Prefix(p) => p
            .as_os_str()
            .to_string_lossy()
            .nfc()
            .collect::<String>()
            .to_lowercase(),
        Component::RootDir => "/".to_string(),
        Component::CurDir => ".".to_string(),
        Component::ParentDir => "..".to_string(),
        Component::Normal(s) => s.to_string_lossy().nfc().collect::<String>().to_lowercase(),
    }
}

/// Returns `true` if `path` equals or is a descendant of `prefix` under Unicode NFC
/// case-insensitive component comparison (`CRIT-M2-05`).
pub fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let p_comps: Vec<String> = path.components().map(normalize_component_ci).collect();
    let pre_comps: Vec<String> = prefix.components().map(normalize_component_ci).collect();
    if pre_comps.is_empty() || p_comps.len() < pre_comps.len() {
        return false;
    }
    p_comps[..pre_comps.len()] == pre_comps[..]
}

/// Returns `true` if `a` and `b` represent the same path under Unicode NFC case-insensitive
/// component comparison.
pub fn path_eq_ci(a: &Path, b: &Path) -> bool {
    let a_comps: Vec<String> = a.components().map(normalize_component_ci).collect();
    let b_comps: Vec<String> = b.components().map(normalize_component_ci).collect();
    a_comps == b_comps
}

/// Returns `true` if `a` and `b` are equal or one is an ancestor of the other under Unicode NFC
/// case-insensitive component comparison (`CRIT-M2-05`).
pub fn paths_overlap_ci(a: &Path, b: &Path) -> bool {
    path_starts_with_ci(a, b) || path_starts_with_ci(b, a)
}

fn reject_root_or_home(path: &Path, home_dir: &Path, label: &str) -> Result<(), PolicyError> {
    if path == Path::new("/") || path.as_os_str().is_empty() {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!("{label} cannot be root '/' or empty"),
        });
    }
    if path_eq_ci(path, home_dir) {
        return Err(PolicyError::InvalidPath {
            path: path.display().to_string(),
            reason: format!("{label} cannot be '$HOME' itself (would expose ~/.ssh, ~/.aws, etc.)"),
        });
    }
    Ok(())
}

fn ensure_not_hard_denied(candidate: &Path, hard_denies: &[PathBuf]) -> Result<(), PolicyError> {
    for denied in hard_denies {
        if path_starts_with_ci(candidate, denied) {
            return Err(PolicyError::HardDenyViolation {
                allowed: candidate.to_path_buf(),
                denied: denied.clone(),
            });
        }
    }
    Ok(())
}

fn resolve_checked_list(
    raw_list: &[String],
    home_dir: &Path,
    hard_denies: &[PathBuf],
) -> Result<Vec<PathBuf>, PolicyError> {
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let expanded = expand_and_check_path(raw, home_dir)?;
        let resolved = resolve_path_best_effort(&expanded)?;
        reject_root_or_home(&resolved, home_dir, "allowed path")?;
        ensure_not_hard_denied(&resolved, hard_denies)?;
        // Also reject allowing a parent directory that CONTAINS a hard-denied path (e.g. ~/.config or ~/.CONFIG!)
        for denied in hard_denies {
            if paths_overlap_ci(&resolved, denied) {
                return Err(PolicyError::HardDenyViolation {
                    allowed: resolved,
                    denied: denied.clone(),
                });
            }
        }
        out.push(resolved);
    }
    Ok(out)
}
