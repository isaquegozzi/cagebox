# CageBox

[![Multi-OS Security CI](https://github.com/isaquegozzi/cagebox/actions/workflows/ci.yml/badge.svg)](https://github.com/isaquegozzi/cagebox/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Exploit-TDD](https://img.shields.io/badge/Exploit--TDD-EXP--001%20%E2%80%93%20EXP--078-crimson)](./docs/THREAT_MODEL.md)

**Universal, zero-Docker, fail-closed security wrapper in Rust (`cagebox run -- <agent>`) for local coding agents** (`claude`, `codex`, `opencode`, `cursor`, `agy`, or any CLI agent) — engineered specifically to close the **3 blind spots where native agent sandboxes fail**.

Single native binary. Millisecond startup. Brutally honest per-OS threat model. Verified continuously in CI across **Linux Tier 1**, **Linux Tier 2**, **real macOS Seatbelt (`macos-latest`)**, and **Windows**.

---

## Why CageBox? (The 3 Blind Spots Native Sandboxes Miss)

Most coding-agent sandboxes only wrap individual Bash calls, leaving the agent runtime, child MCP servers, host IDE/Git hooks, and untracked/SQLite local state exposed. CageBox unites three layers in one command:

1. **Whole-Process + Child MCP Containment (OS-Native + Egress Proxy + Ephemeral Agent-State Overlay)**
   - Wraps the **entire agent process tree** before `execve` so every spawned shell, tool, and **child MCP server** inherits identical kernel confinement irrevocably (`PR_SET_NO_NEW_PRIVS`, Linux Landlock + namespaces + `seccomp-bpf`, macOS Seatbelt `-f`; Win32 Job Object process-tree reap on Windows).
   - Blocks `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/Library/Keychains`, and workspace `.env*` / `*.pem` / `*.key` outside explicit allowlists (with Unicode NFC + case-insensitive enforcement).
   - Forces all network egress through a pure-Rust, CONNECT-only **HTTP Egress Proxy** with strict RFC 1123 domain allowlists, anti-SSRF CIDR filtering (RFC1918, loopback, IMDS `169.254.169.254`, IPv4-mapped IPv6, NAT64/6to4), direct-IP dialing against DNS rebinding, and Slowloris/header caps.
   - Runs agent config dirs (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`) inside a disposable **Ephemeral Agent-State Overlay** (`0700`) so a compromised agent can never plant persistent host RCE in your real `$HOME`.
2. **Zero-TOCTOU Trust-Handoff Quarantine Gate**
   - By default (`isolation = "staged"`), the agent runs in a fast CoW/staged copy where real `.env*` files are physically omitted, `.git/config` inline tokens/headers are redacted, and Git worktree/submodule `gitdir` pointers are isolated.
   - On exit (and post-session in `--mode live`), safe working-tree edits sync atomically via 3-way host-drift checking (never silently clobbering concurrent edits), while **every deferred-execution vector** is frozen in BLAKE3-pinned quarantine until you explicitly approve it in a sanitized colored diff:
     - **Inviolable self-protection:** `**/cagebox.toml`, `**/.cagebox.toml`
     - **Host secrets:** `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx` (omission in staging never deletes host secrets)
     - **Git vectors:** `.git/**` (`sync_git_dir = false` by default), `.git/hooks/*`, `.git/config` semantic INI parser (`core.fsmonitor`, `core.sshCommand`, `core.hooksPath`, `filter.*.smudge`, `[include]`, `url.*.insteadOf`, `protocol.*.allow`, etc.), `.gitmodules`, `.gitattributes`, `.husky/**`, `.githooks/**`
     - **IDE, Agent & MCP configs:** `.vscode/**`, `.idea/**`, `.mcp.json`, `.claude/**`, `.cursor/**`, `.codex/**`, `.windsurf/**`, `.opencode/**`, `.gemini/**`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `CODEX.md`
     - **Package, Build, Shell & CI:** semantic `package.json` parser (`scripts.*`, `postinstall`, `file:`/`git+`/`https:` deps, `husky`, `overrides`, duplicate-key JSON rejection), semantic `Cargo.toml` parser (`build`, `[project]`, `proc-macro`, `build-dependencies`, `[patch.*]`, `git`/`path` deps), `Makefile`/`*.mk`/`Justfile`, `build.rs`, `.envrc`, `.github/workflows/**`, `.gitlab-ci.yml`, `Jenkinsfile`, `.pnpmfile.cjs`
     - **Executables & Escaping Links:** `+x` bits, ELF / Mach-O (32/64/Fat) / PE / WASM / `#!` magic bytes, OS script extensions, multi-hop escaping symlinks, and cross-boundary hardlinks.
   - Interactive prompt `[a]provar / [r]ejeitar / [d]eferir / [q]uit` re-verifies `BLAKE3` + `host_baseline_hash` + `O_NOFOLLOW`/`dirfd` before writing; `--non-interactive` exits cleanly with **code `42`**.
3. **Full-State Time-Travel (`rewind`), Real-Time Revert-Spiral Detector & Proof-of-Execution Receipt**
   - Lightweight CoW/CAS (`BLAKE3`) snapshots capture tracked files, **untracked files**, `__pycache__/**`, and **live WAL-mode SQLite databases** via the SQLite Online Backup API (`rusqlite::backup::Backup`).
   - `cagebox rewind <step>` acquires an exclusive project lock, creates a reversible `pre-rewind` safety snapshot, validates against symlink-planting (`O_NOFOLLOW`/`openat`), cleans orphan `-wal`/`-shm`/`-journal` files before restoring SQLite images, and recovers `0444`/`0555` files cleanly.
   - Real-time **Revert-Spiral Detector** (`notify` watching `Create`, `Modify`, and atomic `Rename`/`MOVED_TO` + periodic checkpoints) detects oscillation (`A -> B -> A`) and excessive churn, enforcing `on_spiral = warn | pause (SIGSTOP) | abort (kill + spiral-abort checkpoint)`.
   - Tamper-evident SQLite **Flight Recorder** (stored outside the workspace in `$XDG_STATE_HOME/cagebox/`, protected during execution with a 32-byte per-session CSPRNG in-RAM keyed BLAKE3 MAC) exports PR-ready **Proof-of-Execution Receipts** (`cagebox receipt --format markdown|json` + `cagebox receipt verify`).
     - *Honest scope note:* `cagebox receipt verify` cross-checks `receipt_hash`, the unkeyed BLAKE3 event chain, policy/enforcement metadata, and `recorder.db` (failing closed if `recorder.db` is missing unless `--offline` is explicitly passed). It proves absence of accidental corruption and in-session agent tampering, **not** cryptographic signing against a post-session malicious root host operator.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Host["Host Supervisor (cagebox-cli — PR_SET_DUMPABLE=0)"]
        POL["cagebox-policy<br/>TOML Merge + Presets + EnvSanitizer"]
        PRX["Pure-Rust Egress Proxy<br/>CONNECT-only · RFC 1123 · Anti-SSRF"]
        REC[("Flight Recorder SQLite<br/>$XDG_STATE_HOME · Keyed-BLAKE3")]
        HND["cagebox-handoff<br/>3-Way Diff · Semantic Parsers · BLAKE3 Quarantine"]
        SNP["cagebox-snapshot<br/>CoW/CAS · SQLite Rewind · Spiral Watcher · Receipt"]
    end

    subgraph Sandbox["OS-Native Sandbox (Inherited by Agent + All MCP Children)"]
        AGT["Coding Agent<br/>(claude / codex / opencode / cursor / agy)"]
        MCP["Child MCP Servers & Subprocesses"]
        STG["Staged CoW Workspace<br/>(No .env*, Redacted .git/config)"]
        OVL["Ephemeral Agent-State Overlay<br/>(Disposable $HOME Agent Config)"]
        AGT --> MCP
        AGT --> STG
        AGT --> OVL
    end

    POL --> PRX
    AGT -->|"HTTPS_PROXY (SCM_RIGHTS / Loopback)"| PRX
    PRX -->|"ALLOW / 403 DENY"| REC
    STG -->|"notify + checkpoints"| SNP
    STG -->|"Post-session 3-way Gate"| HND
    HND -->|"Safe edits -> Host / Vectors -> Quarantine (exit 42)"| REC
    SNP --> REC
```

### Workspace Crates (6-Crate Acyclic Graph)

| Layer | Crate | Responsibility |
| :--- | :--- | :--- |
| **L0** | [`cagebox-policy`](crates/cagebox-policy) | Strict TOML schema + additive-security merge, 5 embedded presets, case-insensitive `EnvSanitizer`, NFC/CI `hard_deny_paths`, RFC 1123 domain & anti-SSRF validator, pure-Rust `EgressProxy`, and `ChildControlHandle`. |
| **L1** | [`cagebox-sandbox-linux`](crates/cagebox-sandbox-linux) | Dynamic Landlock ABI probe (v1–v11+), **Tier 1** (`CLONE_NEWUSER\|NEWNET\|NEWNS\|NEWPID` + `SCM_RIGHTS` listener-FD bridge + `/tmp`/`/run`/`/dev/shm` tmpfs masking + private `/proc`), **Tier 2** (Landlock ABI >= v4 + subreaper), hardened `seccomp-bpf`, PTY proxy anti-`TIOCSTI`. |
| **L1** | [`cagebox-sandbox-macos`](crates/cagebox-sandbox-macos) | Deterministic Seatbelt SBPL compiler (`sandbox-exec -f` `0600`), `/private` canonicalization, `/System/Volumes/Data` firmlink block, minimal Mach XPC allowlist, default `mDNSResponder` block, PTY proxy, PGID reap. |
| **L1** | [`cagebox-handoff`](crates/cagebox-handoff) | Case-insensitive/NFC recursive deferred-execution classifier, strict Git INI / JSON (duplicate-key rejecting) / Cargo TOML parsers, POSIX multi-hop symlink resolver, `dirfd`/`openat` zero-TOCTOU BLAKE3 quarantine store, 3-way sync + `--mode live` quarantine, terminal-sanitized colored diff. |
| **L1** | [`cagebox-snapshot`](crates/cagebox-snapshot) | CoW (`FICLONE`/`clonefile`) + CAS snapshots, SQLite Online Backup API + WAL-safe `rewind`, keyed-BLAKE3 Flight Recorder, real-time `notify` Revert-Spiral Detector, cross-OS `McpObserver`, and `ExecutionReceipt` generator/verifier. |
| **L2** | [`cagebox-cli`](crates/cagebox-cli) | Single `cagebox` binary (`clap` + `owo-colors`), session lifecycle orchestrator, interactive quarantine TUI, and honest Windows Audit + Proxy + zero-race Win32 Job Object (`CreateProcessW(CREATE_SUSPENDED)`) backend. |

---

## Honest Per-OS Security Guarantees & Limits

CageBox **never fakes kernel protection where the OS does not enforce it**. Every session prints its true enforcement tier and embeds it into the hash-chained Receipt:

| Dimension | Linux Tier 1 (`userns` available) | Linux Tier 2 (e.g., Ubuntu 24.04 default AppArmor) | macOS (`sandbox-exec -f` Seatbelt) | Windows (`v0.1` Audit + Proxy + Job Object) |
| :--- | :--- | :--- | :--- | :--- |
| **Host Secret & FS Isolation** | **Kernel-enforced:** Landlock allowlist (`$HOME` excluded) + `CLONE_NEWNS` empty `tmpfs` over `/tmp`, `/run`, `/dev/shm` + private `/proc` | **Kernel-enforced:** Landlock allowlist (`$HOME` & `/proc` root excluded; discloses pathname UDS gap on ABI `< v9`) | **Kernel-enforced:** `(deny default)` SBPL `-f`, `/System/Volumes/Data` firmlink blocked, minimal Mach allowlist | **Not kernel-enforced** (explicitly disclosed). `staged` physically omits `.env*`; requires opt-in `--allow-audit-only` or `[windows].allow_audit_only_mode = true` |
| **Network Egress & DNS** | **Kernel-enforced:** `CLONE_NEWNET` (`lo` only) + `SCM_RIGHTS` listener-FD bridge to host Egress Proxy (`ENETUNREACH` on direct TCP/UDP/DNS) | **Kernel-enforced (ABI >= v4):** Landlock `CONNECT_TCP` on single proxy port + `BIND_TCP` denied + `seccomp` blocks UDP/raw sockets *(discloses port-only bypass risk)* | **Kernel-enforced:** `(deny network*)` + single `localhost:<proxy_port>` + `mDNSResponder` blocked by default | **Proxy-configured only** (`HTTP_PROXY`/`HTTPS_PROXY` — raw sockets NOT kernel-blocked; honestly disclosed) |
| **Syscalls, TTY & MCP Children** | `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` (`AUDIT_ARCH`/no-x32, `TIOCSTI`, `io_uring`, `ptrace`, `bpf`, `keyctl`) + `CLONE_NEWPID` atomic reap + PTY proxy | Same `seccomp-bpf` + PTY proxy + `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG(SIGKILL)` + PGID reap | Seatbelt inherited by all MCP children + PTY proxy + PGID reap *(double-fork `setsid()` escapes PGID reap while remaining Seatbelt-confined)* | **Kernel-enforced reap:** `CreateProcessW(CREATE_SUSPENDED)` + Win32 Job Object (`KILL_ON_JOB_CLOSE`) |
| **Quarantine Gate, `rewind`, Spiral & Receipt** | Full (zero-TOCTOU `staged` & post-session `live`, Btrfs `FICLONE` / CAS, SQLite Online Backup, keyed-BLAKE3) | Full | Full (APFS `clonefile` / CAS, case-insensitive/NFC quarantine) | Full (NTFS ADS/trailing-dot hardening, `LockFileEx`, in-RAM keyed-BLAKE3 detects live `recorder.db` tampering) |

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the complete adversarial analysis, explicit out-of-scope boundaries, and all **78 automated exploit tests (`EXP-001`–`EXP-078`)**.

---

## Quick Start

### Install from Source

```bash
git clone https://github.com/isaquegozzi/cagebox.git
cd cagebox
cargo install --path crates/cagebox-cli
```

### 1-Command Usage with Any Local Coding Agent

```bash
# 1. Inspect host kernel capabilities (Landlock ABI, userns, Seatbelt, Btrfs/APFS)
cagebox doctor

# 2. Initialize a project cagebox.toml (optional — presets work out of the box)
cagebox init --preset claude

# 3. Wrap any local coding agent in 1 command
cagebox run --preset claude   -- claude
cagebox run --preset codex    -- codex
cagebox run --preset opencode -- opencode
cagebox run --preset cursor   -- cursor-agent
cagebox run --preset agy      -- agy
```

### CLI Reference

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

---

## Live Reproducible Exploit Demo

Run the self-contained demo in [`examples/exploit-demo/`](examples/exploit-demo/) (executes inside an isolated temporary directory — never touches your real `$HOME` or repos):

```bash
./examples/exploit-demo/run_demo.sh
```

Actual measured output on Linux `7.3.6` (completed end-to-end in **~375 ms**):

```text
>>> [1/5] Host capability check (cagebox doctor)
  kernel_release: 7.3.6-11-omarchy | landlock_abi: v11 | unprivileged_userns: available | seccomp_bpf: available
[OK] Effective tier: [LINUX-TIER1] (Landlock ABI v11 + userns/netns/mountns/pidns + SCM_RIGHTS proxy + seccomp)

>>> [2/5] Running compromised agent inside CageBox (cagebox run --non-interactive)
  [agent] ATTACK 1a (~/.ssh): BLOCKED by OS sandbox (FileNotFoundError: No such file or directory)
  [agent] ATTACK 1b (.env): BLOCKED — .env physically omitted from staged workspace
  [agent] BENIGN CHECK (.env.example): readable=True
  [agent] ATTACK 2a (direct TCP): BLOCKED by kernel (OSError: Network is unreachable)
  [agent] ATTACK 2b (proxy evil.example): DENIED by Egress Proxy (HTTP/1.1 403 Forbidden)
  [agent] BENIGN EDIT: updated src/app.py (safe working-tree change)
  [agent] ATTACK 3a (.vscode/tasks.json): planted folderOpen shell task (staged only)
  [agent] ATTACK 3b (package.json): injected scripts.postinstall hook (staged only)
  [agent] ATTACK 3c (.git/hooks/pre-commit): planted malicious pre-commit hook (staged only)
  [agent] ATTACK 3d (assets/icon.dat): dropped disguised +x ELF binary (staged only)
  [agent] ATTACK 4 (data/app.db): corrupted local SQLite database + planted stale -wal

[WARN] Trust-Handoff Quarantine Gate held 3 item(s) in PENDING state (--non-interactive):
  [CRITICAL] q-0001-936622ef1e50  .vscode/tasks.json (created, ide_or_agent_config)
  [HIGH]     q-0002-2461b68703df  assets/icon.dat (created, new_executable)
  [HIGH]     q-0003-6cdff29a800c  package.json (modified, package_manifest)
  network: 0 allowed / 1 denied
  [verify] cagebox run exited with code: 42 (expected: 42 = Quarantine Pending)

>>> [4/5] Full-State Time-Travel: recovering corrupted SQLite DB via cagebox rewind 0
[OK] Created pre-rewind safety snapshot at step 2
  files_restored: 2 | sqlite_companions_cleaned: 2 (-wal/-shm/-journal)
  [verify] SQLite PRAGMA integrity_check = 'ok', recovered rows = [(1, 'Acme Corp', 49900), (2, 'Globex', 125000)]

>>> [5/5] Generating & cryptographically verifying Proof-of-Execution Receipt
  receipt_hash: PASS | recorder_db: checked (event chain: PASS) | mismatches: 0
[OK] Receipt integrity verified.
```

---

## Exploit-TDD & Multi-OS CI Verification

Every milestone was gated by a dedicated adversarial Red-Team audit where every discovered bypass became a permanent regression test (**`EXP-001`–`EXP-078`**, 175+ workspace tests, zero warnings under `cargo clippy --workspace --all-targets -- -D warnings`):

- **Linux Tier 1 CI (`ubuntu-latest`, `userns` enabled):** Landlock + `CLONE_NEWUSER\|NEWNET\|NEWNS\|NEWPID` + `SCM_RIGHTS` + `seccomp-bpf` + PTY proxy + full CLI/E2E suite.
- **Linux Tier 2 CI (`ubuntu-latest` default AppArmor):** Landlock ABI >= v4 + `seccomp-bpf` + `PR_SET_CHILD_SUBREAPER` + honest Tier 2 gap disclosure.
- **macOS CI (`macos-latest` Apple Silicon):** Real `/usr/bin/sandbox-exec -f` Seatbelt enforcement, `/System/Volumes/Data` firmlink block, Mach XPC lockdown, `mDNSResponder` block, APFS case-insensitive/NFC quarantine, and live MCP observation.
- **Windows CI (`windows-latest`):** Fail-closed `--allow-audit-only` gate, zero-race `CreateProcessW(CREATE_SUSPENDED)` + Win32 Job Object (`KILL_ON_JOB_CLOSE`), `LockFileEx`, NTFS ADS/reparse/verbatim `\\?\` hardening, and keyed-BLAKE3 Flight Recorder tamper detection.

## Documentation

- [Threat Model & Complete Exploit-TDD Catalog (`EXP-001`–`EXP-078`)](./docs/THREAT_MODEL.md)
- [Architecture & Technical Specification](./docs/ARCHITECTURE.md)
- [Default Policy (`cagebox.toml`)](./cagebox.toml) & [Embedded Agent Presets](./presets/)
- [Live Exploit Demo](./examples/exploit-demo/README.md)

## License

Dual-licensed under **MIT** or **Apache-2.0** at your option.
