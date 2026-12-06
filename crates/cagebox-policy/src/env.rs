use crate::domain::parse_domain_allowlist_with_options;
use crate::error::PolicyError;
use crate::sandbox::AgentStateMode;
use crate::schema::{Policy, resolve_path_best_effort};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Strict allowlist of agent config-directory variables permitted in `[agent_state].env_redirect` (`HIGH-04`).
pub const ALLOWED_AGENT_ENV_REDIRECTS: &[&str] = &[
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "OPENCODE_CONFIG",
    "CURSOR_CONFIG_DIR",
    "GEMINI_CLI_HOME",
    "ANTIGRAVITY_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
];

/// Exact environment variable names ALWAYS stripped case-insensitively before `execve`.
const HARD_STRIP_EXACT: &[&str] = &[
    // Dynamic linkers & glibc / OpenSSL
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_ORIGIN_PATH",
    "LD_PROFILE",
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "HOSTALIASES",
    "LOCPATH",
    "NLSPATH",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    // Shell & interpreter startup hooks
    "IFS",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "CDPATH",
    "GLOBIGNORE",
    "PROMPT_COMMAND",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONBREAKPOINT",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "PERL5DB_CMD",
    "LUA_INIT",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "PS4",
    "RES_OPTIONS",
    "LOCALDOMAIN",
    "CURL_HOME",
    "WGETRC",
    "LESSOPEN",
    "LESSCLOSE",
    "SSH_ASKPASS_REQUIRE",
    "SUDO_ASKPASS",
    // Compilers, Rust & Go toolchains
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_HOME",
    "CARGO_REGISTRY_TOKEN",
    "CC",
    "CXX",
    "CGO_CFLAGS",
    "CGO_LDFLAGS",
    "GOFLAGS",
    "GOENV",
    "GOPROXY",
    "GOPATH",
    "GOBIN",
    // Temp vars (always overwritten by CageBox)
    "TMPDIR",
    "TEMP",
    "TMP",
    // TLS / CA override
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    // Git & SSH
    "SSH_ASKPASS",
    "PAGER",
    "EDITOR",
    "VISUAL",
    // Cloud, VCS & secret tokens
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "DATABASE_URL",
    "PGPASSWORD",
    "PGPASSFILE",
    "VAULT_TOKEN",
    "KUBECONFIG",
    "GOOGLE_APPLICATION_CREDENTIALS",
    // Host IPC / desktop / terminal muxer sockets
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "SWAYSOCK",
    "I3SOCK",
    "TMUX",
    "TMUX_PANE",
    "STY",
    // Agent config redirects from host (CageBox sets its own overlay redirects)
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "OPENCODE_CONFIG",
    "CURSOR_CONFIG_DIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    // Proxy vars (always overwritten by CageBox)
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
];

/// Case-insensitive prefixes ALWAYS stripped before `execve`.
const HARD_STRIP_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "OPENSSL_",
    "GIT_",
    "AWS_",
    "AZURE_",
    "NPM_CONFIG_",
    "YARN_",
    "PIP_",
    "UV_",
    "CARGO_",
    "DOCKER_",
    "BASH_FUNC_",
];

/// Result of environment sanitization including audit notes of stripped/withheld keys.
#[derive(Debug, Clone)]
pub struct SanitizedEnv {
    pub vars: BTreeMap<String, String>,
    pub stripped_keys: Vec<String>,
    pub domain_withheld_keys: Vec<String>,
}

/// Fail-closed environment variable sanitizer (`EXP-007`, `EXP-035`).
pub struct EnvSanitizer;

impl EnvSanitizer {
    /// Returns true if `key` is unconditionally stripped (case-insensitive).
    pub fn is_hard_stripped(key: &str) -> bool {
        let upper = key.to_ascii_uppercase();
        if HARD_STRIP_EXACT.contains(&upper.as_str()) {
            return true;
        }
        HARD_STRIP_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
    }

    /// Constructs a clean child environment from scratch (allowlist mode).
    #[allow(clippy::too_many_arguments)]
    pub fn sanitize<I, K, V>(
        host_env: I,
        policy: &Policy,
        proxy_port: u16,
        session_id: &str,
        session_tmpdir: &Path,
        agent_home_dir: Option<&Path>,
        workspace_dir: &Path,
        staged_dir: Option<&Path>,
    ) -> Result<SanitizedEnv, PolicyError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let domain_rules = parse_domain_allowlist_with_options(
            &policy.network.allow_domains,
            policy.network.allow_ip_literals,
        )?;
        let allow_set: BTreeSet<String> = policy
            .environment
            .allow_vars
            .iter()
            .map(|s| s.to_ascii_uppercase())
            .collect();
        let deny_set: BTreeSet<String> = policy
            .environment
            .deny_vars
            .iter()
            .map(|s| s.to_ascii_uppercase())
            .collect();
        let domain_bound: BTreeMap<String, String> = policy
            .environment
            .domain_bound_vars
            .iter()
            .map(|(k, v)| (k.to_ascii_uppercase(), v.to_ascii_lowercase()))
            .collect();

        let mut vars = BTreeMap::new();
        let mut seen_upper = BTreeSet::new();
        let mut stripped_keys = Vec::new();
        let mut domain_withheld_keys = Vec::new();
        let mut raw_path: Option<String> = None;

        for (raw_k, raw_v) in host_env {
            let k = raw_k.into();
            let v = raw_v.into();
            let upper = k.to_ascii_uppercase();

            if upper == "PATH" {
                raw_path = Some(v);
                continue;
            }

            if upper == "SSH_AUTH_SOCK" {
                if policy.environment.allow_ssh_auth_sock {
                    if seen_upper.insert(upper) {
                        vars.insert(k, v);
                    }
                } else {
                    stripped_keys.push(k);
                }
                continue;
            }

            if Self::is_hard_stripped(&k) || deny_set.contains(&upper) {
                stripped_keys.push(k);
                continue;
            }

            if !allow_set.contains(&upper) {
                continue;
            }

            // Multi-provider API key gating (`EXP-035`): only forward key if its bound domain is allowed.
            if let Some(required_domain) = domain_bound.get(&upper) {
                let allowed = domain_rules.iter().any(|r| r.matches(required_domain));
                if !allowed {
                    domain_withheld_keys.push(k);
                    continue;
                }
            }

            if seen_upper.insert(upper) {
                vars.insert(k, v);
            }
        }

        // Sanitize PATH: drop empty, '.', relative paths, workspace/staged/tmp paths.
        let safe_path = sanitize_path(
            raw_path.as_deref(),
            workspace_dir,
            staged_dir,
            session_tmpdir,
            agent_home_dir,
        );
        vars.insert("PATH".into(), safe_path);

        // Session temp directory
        let tmp_str = session_tmpdir.to_string_lossy().into_owned();
        vars.insert("TMPDIR".into(), tmp_str.clone());
        vars.insert("TEMP".into(), tmp_str.clone());
        vars.insert("TMP".into(), tmp_str);

        // CageBox session metadata
        vars.insert("CAGEBOX_SESSION_ID".into(), session_id.to_string());

        // Proxy variables (always controlled by CageBox)
        if proxy_port > 0 {
            let proxy_url = format!("http://127.0.0.1:{proxy_port}");
            vars.insert("HTTP_PROXY".into(), proxy_url.clone());
            vars.insert("HTTPS_PROXY".into(), proxy_url.clone());
            vars.insert("http_proxy".into(), proxy_url.clone());
            vars.insert("https_proxy".into(), proxy_url.clone());
            vars.insert("ALL_PROXY".into(), proxy_url.clone());
            vars.insert("all_proxy".into(), proxy_url);
            vars.insert("NO_PROXY".into(), "127.0.0.1,localhost".into());
            vars.insert("no_proxy".into(), "127.0.0.1,localhost".into());
        }

        // Ephemeral agent-state overlay redirects (`CRIT-01`, `HIGH-04`: strict allowlist only!)
        if policy.workspace.agent_state_mode == AgentStateMode::EphemeralOverlay
            && let Some(agent_home) = agent_home_dir
        {
            for (env_key, template) in &policy.agent_state.env_redirect {
                let upper = env_key.to_ascii_uppercase();
                if !ALLOWED_AGENT_ENV_REDIRECTS.contains(&upper.as_str()) {
                    return Err(PolicyError::ConfigConflict(format!(
                        "env_redirect key '{env_key}' is forbidden"
                    )));
                }
                let resolved = if let Some(rel) = template.strip_prefix("$CAGEBOX_AGENT_HOME/") {
                    let mut p = agent_home.to_path_buf();
                    for seg in rel.split('/') {
                        if !seg.is_empty() {
                            p.push(seg);
                        }
                    }
                    p.to_string_lossy().into_owned()
                } else {
                    let agent_home_str = agent_home.to_string_lossy();
                    template.replace("$CAGEBOX_AGENT_HOME", &agent_home_str)
                };
                vars.insert(env_key.clone(), resolved);
            }
        }

        Ok(SanitizedEnv {
            vars,
            stripped_keys,
            domain_withheld_keys,
        })
    }
}

fn sanitize_path(
    raw_path: Option<&str>,
    workspace_dir: &Path,
    staged_dir: Option<&Path>,
    session_tmpdir: &Path,
    agent_home_dir: Option<&Path>,
) -> String {
    let ws_canon =
        resolve_path_best_effort(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let staged_canon =
        staged_dir.map(|s| resolve_path_best_effort(s).unwrap_or_else(|_| s.to_path_buf()));
    let tmp_canon =
        resolve_path_best_effort(session_tmpdir).unwrap_or_else(|_| session_tmpdir.to_path_buf());
    let agent_canon =
        agent_home_dir.map(|a| resolve_path_best_effort(a).unwrap_or_else(|_| a.to_path_buf()));

    let mut kept = Vec::new();
    if let Some(raw) = raw_path {
        for entry in std::env::split_paths(raw) {
            if entry.as_os_str().is_empty() || !entry.is_absolute() {
                continue;
            }
            let Ok(resolved) = resolve_path_best_effort(&entry) else {
                continue;
            };
            if is_unsafe_path_entry(
                &resolved,
                &ws_canon,
                staged_canon.as_deref(),
                &tmp_canon,
                agent_canon.as_deref(),
            ) || is_unsafe_path_entry(
                &entry,
                workspace_dir,
                staged_dir,
                session_tmpdir,
                agent_home_dir,
            ) {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&resolved)
                    && (meta.permissions().mode() & 0o002) != 0
                {
                    continue;
                }
            }
            kept.push(resolved);
        }
    }

    if kept.is_empty() {
        #[cfg(unix)]
        return "/usr/local/bin:/usr/bin:/bin".into();
        #[cfg(windows)]
        return r"C:\Windows\System32;C:\Windows".into();
    }

    std::env::join_paths(kept)
        .map(|os| os.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
}

fn is_unsafe_path_entry(
    entry: &Path,
    workspace_dir: &Path,
    staged_dir: Option<&Path>,
    session_tmpdir: &Path,
    agent_home_dir: Option<&Path>,
) -> bool {
    entry.starts_with(Path::new("/tmp"))
        || entry.starts_with(Path::new("/var/tmp"))
        || entry.starts_with(Path::new("/private/tmp"))
        || entry.starts_with(Path::new("/dev/shm"))
        || entry.starts_with(workspace_dir)
        || entry.starts_with(session_tmpdir)
        || staged_dir.is_some_and(|s| entry.starts_with(s))
        || agent_home_dir.is_some_and(|a| entry.starts_with(a))
}
