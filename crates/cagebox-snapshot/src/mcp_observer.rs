use cagebox_policy::ObservedMcpProcess;
use std::collections::{HashSet, VecDeque};

/// Maximum number of deduplicated `(pid, argv)` tuples retained in memory by [`McpObserver`].
const MAX_OBSERVED_MCP_ENTRIES: usize = 4096;

const RUNTIME_LAUNCHERS: &[&str] = &[
    "npx", "uvx", "pnpx", "bunx", "node", "nodejs", "python", "python3", "uv", "deno", "bun",
    "tsx", "ruby", "go",
];

/// Returns `true` if `argv` looks like a Model Context Protocol (MCP) server invocation.
pub fn is_mcp_server_argv(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }

    let first_base = basename_lower(&argv[0]);
    let is_launcher = RUNTIME_LAUNCHERS.contains(&first_base.as_str());

    for (idx, raw_arg) in argv.iter().enumerate() {
        let lower = raw_arg.to_ascii_lowercase();

        // High-confidence MCP markers anywhere in argv.
        if lower.contains("mcp-server")
            || lower.contains("mcp_server")
            || lower.contains("@modelcontextprotocol")
            || lower.contains("modelcontextprotocol")
            || lower.contains("fastmcp")
            || lower.contains("mcp-proxy")
        {
            return true;
        }

        // Token-level check on path/package components (`mcp`, `mcp-*`, `*-mcp`, `*_mcp`).
        if has_mcp_token(&lower) {
            if idx == 0 || is_launcher {
                return true;
            }
            // Also recognize explicit standalone `mcp` subcommand / module arg (e.g. `python -m mcp`).
            if lower == "mcp" {
                return true;
            }
        }
    }

    false
}

fn basename_lower(arg: &str) -> String {
    let trimmed = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
    let lower = trimmed.to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat"] {
        if let Some(stem) = lower.strip_suffix(suffix)
            && !stem.is_empty()
        {
            return stem.to_string();
        }
    }
    lower
}

fn has_mcp_token(lower_arg: &str) -> bool {
    for part in lower_arg.split(['/', '\\', ':', '@', '=']) {
        if part.is_empty() {
            continue;
        }
        if part == "mcp"
            || part.starts_with("mcp-")
            || part.ends_with("-mcp")
            || part.starts_with("mcp_")
            || part.ends_with("_mcp")
        {
            return true;
        }
    }
    false
}

/// Parses `(comm, ppid)` from a Linux `/proc/<pid>/stat` line, safely handling process names
/// containing spaces or nested parentheses.
pub fn parse_proc_stat_ppid(stat_content: &str) -> Option<(String, u32)> {
    let open = stat_content.find('(')?;
    let close = stat_content.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat_content[open + 1..close].to_string();
    let rest = stat_content.get(close + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((comm, ppid))
}

/// Passively scans descendant processes of `root_pid` and returns any recognized MCP server
/// child processes.
///
/// On Linux this inspects `/proc`; on macOS this queries `/bin/ps -axo pid=,ppid=,args=`;
/// on other platforms (e.g. Windows, handled via Job Objects in `cagebox-cli`) it safely returns
/// an empty list.
pub fn scan_mcp_children(root_pid: u32) -> Vec<ObservedMcpProcess> {
    #[cfg(target_os = "linux")]
    {
        scan_mcp_children_linux(root_pid)
    }

    #[cfg(target_os = "macos")]
    {
        scan_mcp_children_macos(root_pid)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = root_pid;
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn scan_mcp_children_linux(root_pid: u32) -> Vec<ObservedMcpProcess> {
    use chrono::{SecondsFormat, Utc};
    use std::collections::HashMap;
    use std::fs;

    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };

    let mut children_by_ppid: HashMap<u32, Vec<(u32, String)>> = HashMap::new();

    for entry in entries.flatten() {
        let Some(name_str) = entry.file_name().to_str().map(String::from) else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let stat_path = entry.path().join("stat");
        let Ok(stat_raw) = fs::read_to_string(stat_path) else {
            continue;
        };
        if let Some((comm, ppid)) = parse_proc_stat_ppid(&stat_raw) {
            children_by_ppid.entry(ppid).or_default().push((pid, comm));
        }
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);

    let mut observed = Vec::new();
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);

    while let Some(current_pid) = queue.pop_front() {
        let Some(kids) = children_by_ppid.get(&current_pid) else {
            continue;
        };
        for (child_pid, comm) in kids {
            if !visited.insert(*child_pid) {
                continue;
            }
            queue.push_back(*child_pid);

            let cmdline_path = format!("/proc/{child_pid}/cmdline");
            let Ok(cmdline_bytes) = fs::read(&cmdline_path) else {
                continue;
            };
            let argv: Vec<String> = cmdline_bytes
                .split(|&b| b == 0)
                .filter(|slice| !slice.is_empty())
                .map(|slice| String::from_utf8_lossy(slice).into_owned())
                .collect();

            if is_mcp_server_argv(&argv) {
                observed.push(ObservedMcpProcess {
                    pid: *child_pid,
                    ppid: current_pid,
                    name: comm.clone(),
                    argv,
                    observed_at: now.clone(),
                });
            }
        }
    }

    observed.sort_by_key(|p| p.pid);
    observed
}

#[cfg(target_os = "macos")]
fn scan_mcp_children_macos(root_pid: u32) -> Vec<ObservedMcpProcess> {
    use chrono::{SecondsFormat, Utc};
    use std::process::Command;

    let Ok(output) = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,args="])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    collect_mcp_descendants_from_ps(root_pid, &stdout, &now)
}

#[cfg(any(target_os = "macos", test))]
fn parse_ps_axo_line(line: &str) -> Option<(u32, u32, String, Vec<String>)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let (pid_str, rest) = trimmed.split_once(char::is_whitespace)?;
    let pid = pid_str.parse::<u32>().ok()?;
    let rest = rest.trim_start();
    let (ppid_str, args_raw) = rest.split_once(char::is_whitespace)?;
    let ppid = ppid_str.parse::<u32>().ok()?;
    let argv: Vec<String> = args_raw.split_whitespace().map(String::from).collect();
    if argv.is_empty() {
        return None;
    }
    let name = argv[0].rsplit('/').next().unwrap_or(&argv[0]).to_string();
    Some((pid, ppid, name, argv))
}

#[cfg(any(target_os = "macos", test))]
fn collect_mcp_descendants_from_ps(
    root_pid: u32,
    ps_stdout: &str,
    observed_at: &str,
) -> Vec<ObservedMcpProcess> {
    use std::collections::HashMap;

    let mut children_by_ppid: HashMap<u32, Vec<(u32, String, Vec<String>)>> = HashMap::new();
    for line in ps_stdout.lines() {
        if let Some((pid, ppid, name, argv)) = parse_ps_axo_line(line) {
            children_by_ppid
                .entry(ppid)
                .or_default()
                .push((pid, name, argv));
        }
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);

    let mut observed = Vec::new();
    while let Some(current_pid) = queue.pop_front() {
        let Some(kids) = children_by_ppid.get(&current_pid) else {
            continue;
        };
        for (child_pid, name, argv) in kids {
            if !visited.insert(*child_pid) {
                continue;
            }
            queue.push_back(*child_pid);
            if is_mcp_server_argv(argv) {
                observed.push(ObservedMcpProcess {
                    pid: *child_pid,
                    ppid: current_pid,
                    name: name.clone(),
                    argv: argv.clone(),
                    observed_at: observed_at.to_string(),
                });
            }
        }
    }

    observed.sort_by_key(|p| p.pid);
    observed
}

/// Stateful passive observer that deduplicates `(pid, argv)` pairs across repeated polls
/// with a bounded memory cap (`MAX_OBSERVED_MCP_ENTRIES`).
#[derive(Debug, Default)]
pub struct McpObserver {
    seen: HashSet<(u32, Vec<String>)>,
    order: VecDeque<(u32, Vec<String>)>,
}

impl McpObserver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans descendant processes of `root_pid` and returns only newly observed MCP processes.
    pub fn poll(&mut self, root_pid: u32) -> Vec<ObservedMcpProcess> {
        let mut newly_seen = Vec::new();
        for proc_info in scan_mcp_children(root_pid) {
            if self.record_seen(proc_info.pid, proc_info.argv.clone()) {
                newly_seen.push(proc_info);
            }
        }
        newly_seen
    }

    fn record_seen(&mut self, pid: u32, argv: Vec<String>) -> bool {
        let key = (pid, argv);
        if self.seen.contains(&key) {
            return false;
        }
        if self.seen.len() >= MAX_OBSERVED_MCP_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.seen.insert(key);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn recognizes_common_mcp_server_invocations() {
        assert!(is_mcp_server_argv(&s(&[
            "npx",
            "-y",
            "@modelcontextprotocol/server-filesystem",
            "/workspace"
        ])));
        assert!(is_mcp_server_argv(&s(&["uvx", "mcp-server-fetch"])));
        assert!(is_mcp_server_argv(&s(&["uvx", "fastmcp", "run", "srv.py"])));
        assert!(is_mcp_server_argv(&s(&["python3", "-m", "mcp", "serve"])));
        assert!(is_mcp_server_argv(&s(&[
            "node",
            "/opt/tools/github-mcp/index.js"
        ])));
        assert!(is_mcp_server_argv(&s(&["/usr/local/bin/mcp-server-git"])));
        assert!(is_mcp_server_argv(&s(&["npx", "my-org-mcp"])));
    }

    #[test]
    fn ignores_non_mcp_commands() {
        assert!(!is_mcp_server_argv(&s(&[])));
        assert!(!is_mcp_server_argv(&s(&["cargo", "test", "--workspace"])));
        assert!(!is_mcp_server_argv(&s(&["git", "status"])));
        assert!(!is_mcp_server_argv(&s(&["/bin/sh", "-c", "ls -la"])));
        assert!(!is_mcp_server_argv(&s(&["rustc", "--version"])));
    }

    #[test]
    fn parses_proc_stat_with_spaces_and_parentheses() {
        let line = "4242 (my (weird) proc) S 1337 4242 100 0 -1 4194304";
        let (comm, ppid) = parse_proc_stat_ppid(line).unwrap();
        assert_eq!(comm, "my (weird) proc");
        assert_eq!(ppid, 1337);
    }

    #[test]
    fn macos_ps_axo_parser_traverses_descendants_and_filters_mcp() {
        let ps_output = "\
    1     0 /sbin/launchd
  100     1 /bin/sh -c agent
  101   100 /usr/bin/git status
  102   100 /usr/local/bin/npx -y @modelcontextprotocol/server-filesystem /workspace
  103   102 /usr/local/bin/node /opt/mcp-server/index.js --stdio
  999     1 /usr/local/bin/uvx mcp-server-unrelated
";
        let found = collect_mcp_descendants_from_ps(100, ps_output, "2026-12-06T00:00:00.000Z");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].pid, 102);
        assert_eq!(found[0].ppid, 100);
        assert_eq!(found[0].name, "npx");
        assert_eq!(found[1].pid, 103);
        assert_eq!(found[1].ppid, 102);
        assert_eq!(found[1].name, "node");
    }
}
