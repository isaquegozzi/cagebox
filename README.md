# CageBox

[![Multi-OS Security CI](https://github.com/isaquegozzi/cagebox/actions/workflows/ci.yml/badge.svg)](https://github.com/isaquegozzi/cagebox/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Exploit-TDD](https://img.shields.io/badge/Exploit--TDD-EXP--001%20%E2%80%93%20EXP--078-crimson)](./docs/THREAT_MODEL.md)

**Zero-Docker, fail-closed security wrapper in Rust (`cagebox run -- <agent>`) for local coding agents** (`claude`, `codex`, `opencode`, `cursor`, `agy`, or any CLI agent).

Single native binary. Millisecond startup. Honest per-OS threat model. Continuously verified in CI across **Linux Tier 1**, **Linux Tier 2**, **real macOS Seatbelt**, and **Windows**.

---

## Why CageBox?

Native agent sandboxes typically wrap individual Bash calls, leaving the agent process, child MCP servers, deferred-execution hooks, and untracked/SQLite state exposed. CageBox closes all **3 blind spots** in one command:

1. **Whole-Process + Child MCP Containment**
   - Confines the entire agent process tree before `execve` so every shell, tool, and **child MCP server** inherits identical isolation (`Landlock` + namespaces + `seccomp-bpf` on Linux; `Seatbelt -f` on macOS; `Win32 Job Object` reap on Windows).
   - Blocks host credentials (`~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.gnupg`, `~/.kube`, `~/Library/Keychains`) and workspace secrets (`.env*`, `*.pem`, `*.key`) with Unicode NFC + case-insensitive checks.
   - Enforces domain allowlists via a pure-Rust, CONNECT-only **HTTP Egress Proxy** (RFC 1123 validation, anti-SSRF CIDRs, direct-IP dialing against DNS rebinding, Slowloris caps) and isolates agent config dirs (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`) in a disposable **Ephemeral Agent-State Overlay**.
2. **Zero-TOCTOU Trust-Handoff Quarantine Gate**
   - Runs agents by default in an isolated CoW/staged copy (`isolation = "staged"`) with `.env*` physically omitted, `.git/config` credentials redacted, and Git worktrees/submodules isolated.
   - Safe working-tree edits sync back via 3-way host-drift checking (never clobbering concurrent edits), while deferred-execution vectors are frozen in BLAKE3-pinned quarantine (also enforced post-session in `--mode live`): `cagebox.toml`, host `.env*`, `.git/**` (`sync_git_dir = false` by default), `.vscode/**`, `.mcp.json` / agent configs, semantic `package.json` & `Cargo.toml` hooks, `Makefile`/CI files, `.envrc`, `+x`/ELF/Mach-O/PE/WASM/`#!` executables, and escaping symlinks/hardlinks.
   - Review in a sanitized colored diff (`[a]provar / [r]ejeitar / [d]eferir / [q]uit`) with `BLAKE3` + `O_NOFOLLOW` re-verification, or fail cleanly with **exit code `42`** in `--non-interactive`.
3. **Full-State Time-Travel, Revert-Spiral Detector & Proof-of-Execution Receipt**
   - CoW/CAS snapshots cover tracked files, **untracked files**, `__pycache__/**`, and **WAL-mode SQLite databases** via SQLite Online Backup API. `cagebox rewind <step>` creates a reversible `pre-rewind` snapshot, guards against symlink-planting (`O_NOFOLLOW`), and removes orphan `-wal`/`-shm`/`-journal` files before restore.
   - Real-time **Revert-Spiral Detector** (`notify` on `Create`, `Modify`, and atomic `Rename`/`MOVED_TO` + checkpoints) catches edit/revert loops and enforces `on_spiral = warn | pause (SIGSTOP) | abort`.
   - External SQLite **Flight Recorder** (`$XDG_STATE_HOME/cagebox/`, protected live with an in-RAM 32-byte CSPRNG keyed-BLAKE3 MAC) exports PR-ready **Proof-of-Execution Receipts** (`cagebox receipt` + `cagebox receipt verify`).

---

## Quick Start

```bash
git clone https://github.com/isaquegozzi/cagebox.git && cd cagebox
cargo install --path crates/cagebox-cli

cagebox doctor                        # Inspect Landlock ABI, userns, Seatbelt, Btrfs/APFS
cagebox init --preset claude          # Optional — embedded presets work out of the box

cagebox run --preset claude   -- claude
cagebox run --preset codex    -- codex
cagebox run --preset opencode -- opencode
cagebox run --preset cursor   -- cursor-agent
cagebox run --preset agy      -- agy
```

<details>
<summary><strong>Full CLI Reference</strong></summary>

```text
cagebox run [--preset <name>] [--policy <path>] [--mode staged|live]
            [--strict-netns] [--allow-degraded-live] [--allow-no-net-enforce]
            [--allow-audit-only] [--non-interactive] -- <cmd> [args...]
cagebox init [--preset claude|codex|opencode|cursor|agy] [--force]
cagebox doctor [--sweep]
cagebox status [--session <id>]
cagebox preset list | show <name>
cagebox handoff [list | show <id> | approve <id> [--allow-drift] | reject <id>] [--session <id>]
cagebox snapshots [list | diff <step-a> <step-b>] [--session <id>]
cagebox rewind <step> [--session <id>] [--dry-run] [--clean-excluded] [--no-pre-rewind]
cagebox log [--session <id>] [--kind net_deny|spiral_alert|mcp_detected|...] [--limit <n>] [--json]
cagebox receipt [<session-id>] [--format markdown|json] [--out <path>]
cagebox receipt verify <receipt.json> [--offline]
```

</details>

---

## Live Exploit Demo (~375 ms)

Run the self-contained demo in [`examples/exploit-demo/`](examples/exploit-demo/) (isolated temporary directory — never touches your `$HOME` or repos; also executed in CI on Linux Tier 1, Linux Tier 2, and macOS):

```bash
./examples/exploit-demo/run_demo.sh
```

```text
[OK] Effective tier: [LINUX-TIER1] (Landlock ABI v11 + userns/netns/mountns/pidns + SCM_RIGHTS proxy + seccomp)

  [agent] ATTACK 1a (~/.ssh):                BLOCKED by OS sandbox (FileNotFoundError)
  [agent] ATTACK 1b (.env):                  BLOCKED — .env physically omitted from staged workspace
  [agent] ATTACK 2a (direct TCP):            BLOCKED by kernel (Network is unreachable)
  [agent] ATTACK 2b (proxy evil.example):    DENIED by Egress Proxy (HTTP/1.1 403 Forbidden)
  [agent] BENIGN EDIT (src/app.py):          synced cleanly to host
  [agent] ATTACK 3a-d (hooks/tasks/ELF):     held in Quarantine (host untouched, exit code 42)
  [agent] ATTACK 4 (corrupt SQLite + -wal):  recovered via `cagebox rewind 0`

[OK] Rewind to step 0: sqlite_companions_cleaned=2 | PRAGMA integrity_check='ok' | rows restored
[OK] Receipt verified: receipt_hash=PASS | recorder_db chain=PASS | mismatches=0
```

---

## Honest Per-OS Guarantees & Limits

CageBox **never claims kernel enforcement where the OS does not provide it**. Every session prints its true tier and records it in the hash-chained Receipt:

| Layer | Linux Tier 1 (`userns`) | Linux Tier 2 (e.g., Ubuntu 24.04 AppArmor) | macOS (`sandbox-exec -f`) | Windows (`v0.1` Audit Mode) |
| :--- | :--- | :--- | :--- | :--- |
| **Filesystem & IPC** | **Kernel:** Landlock (`$HOME` excluded) + `CLONE_NEWNS` empty `tmpfs` over `/tmp`, `/run`, `/dev/shm` + private `/proc` | **Kernel:** Landlock (`$HOME` & `/proc` root excluded; discloses UDS gap on ABI `< v9`) | **Kernel:** `(deny default)` SBPL `-f`, `/System/Volumes/Data` firmlink blocked, minimal Mach XPC | **Not kernel-enforced** (opt-in `--allow-audit-only` required; `staged` omits `.env*`) |
| **Network & DNS** | **Kernel:** `CLONE_NEWNET` (`lo` only) + `SCM_RIGHTS` listener-FD bridge to Egress Proxy | **Kernel (ABI >= v4):** Landlock `CONNECT_TCP` on proxy port + `seccomp` blocks UDP/raw *(port-only gap disclosed)* | **Kernel:** `(deny network*)` + single `localhost:<port>` + `mDNSResponder` blocked | **Proxy env only** (`HTTP_PROXY`/`HTTPS_PROXY`; raw sockets not kernel-blocked) |
| **Syscalls & MCP Tree** | `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` (`TIOCSTI`, `io_uring`, `ptrace`, `bpf`, `keyctl`), `CLONE_NEWPID` reap, PTY proxy | Same `seccomp-bpf` + PTY proxy + `PR_SET_CHILD_SUBREAPER` + PGID reap | Seatbelt inherited by all MCP children + PTY proxy + PGID reap *(double-fork `setsid` escapes PGID reap, stays confined)* | **Kernel reap:** `CreateProcessW(CREATE_SUSPENDED)` + Win32 Job Object (`KILL_ON_JOB_CLOSE`) |
| **Quarantine, `rewind`, Spiral & Receipt** | Full (Btrfs `FICLONE`/CAS, SQLite Backup, keyed-BLAKE3) | Full | Full (APFS `clonefile`/CAS, case/NFC-safe) | Full (NTFS ADS/reparse/`LockFileEx`, live tamper detection) |

> **Honest verification scope:** `cagebox receipt verify` cross-checks `receipt_hash`, the unkeyed BLAKE3 event chain, enforcement metadata, and `recorder.db` (failing closed if `recorder.db` is missing unless `--offline` is passed). It proves absence of accidental corruption and in-session agent tampering — not cryptographic signing against a post-session malicious root host operator.

---

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host Supervisor (cagebox-cli · PR_SET_DUMPABLE=0)"]
        POL["cagebox-policy<br/>TOML · Presets · EnvSanitizer"]
        PRX["Egress Proxy<br/>CONNECT-only · Anti-SSRF"]
        REC[("Flight Recorder SQLite<br/>$XDG_STATE_HOME · Keyed-BLAKE3")]
        HND["cagebox-handoff<br/>Parsers · 3-Way Quarantine"]
        SNP["cagebox-snapshot<br/>CoW/CAS · Rewind · Spiral · Receipt"]
    end

    subgraph Sandbox["OS-Native Sandbox (Agent + Child MCP Servers)"]
        AGT["Coding Agent + MCP Children"]
        STG["Staged CoW Workspace<br/>(No .env* · Redacted .git/config)"]
        OVL["Ephemeral Agent-State Overlay"]
        AGT --> STG
        AGT --> OVL
    end

    POL --> PRX
    AGT -->|"HTTPS_PROXY (SCM_RIGHTS / Loopback)"| PRX
    PRX -->|"ALLOW / 403 DENY"| REC
    STG -->|"notify + checkpoints"| SNP
    STG -->|"Post-session Gate (exit 42)"| HND
    HND --> REC
    SNP --> REC
```

| Layer | Crate | Role |
| :--- | :--- | :--- |
| **L0** | [`cagebox-policy`](crates/cagebox-policy) | Policy schema & additive-security merge, 5 presets, `EnvSanitizer`, NFC/CI path guards, `EgressProxy`, `ChildControlHandle` |
| **L1** | [`cagebox-sandbox-linux`](crates/cagebox-sandbox-linux) | Landlock ABI v1–v11+, Tier 1 (`userns`/`netns`/`mountns`/`pidns`/`SCM_RIGHTS`), Tier 2 (`subreaper`), `seccomp-bpf`, PTY proxy |
| **L1** | [`cagebox-sandbox-macos`](crates/cagebox-sandbox-macos) | Seatbelt SBPL compiler (`sandbox-exec -f`), `/private` & firmlink guards, Mach XPC lockdown, PTY proxy |
| **L1** | [`cagebox-handoff`](crates/cagebox-handoff) | Deferred-execution classifier, Git/JSON/Cargo parsers, multi-hop symlink resolver, `dirfd`/`openat` BLAKE3 quarantine & colored diff |
| **L1** | [`cagebox-snapshot`](crates/cagebox-snapshot) | CoW/CAS snapshots, WAL-safe `rewind`, keyed-BLAKE3 Flight Recorder, `notify` Spiral Detector, `McpObserver`, `ExecutionReceipt` |
| **L2** | [`cagebox-cli`](crates/cagebox-cli) | Single `cagebox` binary, session orchestrator, interactive quarantine TUI, honest Windows Audit + Job Object backend |

---

## Verification & Documentation

Every milestone passed a mandatory adversarial Red-Team audit where every discovered bypass became a permanent regression test (**`EXP-001`–`EXP-078`**, 175+ workspace tests, zero warnings under `cargo clippy --workspace --all-targets -- -D warnings`, validated across Ubuntu Tier 1/Tier 2, Apple Silicon macOS Seatbelt, and Windows CI).

- [Threat Model & Exploit-TDD Catalog (`EXP-001`–`EXP-078`)](./docs/THREAT_MODEL.md)
- [Architecture & Technical Specification](./docs/ARCHITECTURE.md)
- [Default Policy (`cagebox.toml`)](./cagebox.toml) · [Agent Presets](./presets/) · [Live Exploit Demo](./examples/exploit-demo/README.md)

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option.
