# CageBox — Plano de Implementação (M1–M4)

> **Gate Atual:** **M0 concluído e auditado pelo Red-Team — aguardando sua revisão/aprovação antes de iniciar M1.**  
> **Workspace Local:** `/home/isaque/.gemini/antigravity/scratch/cagebox`  
> **Especificações Congeladas (M0):** [THREAT_MODEL.md](./THREAT_MODEL.md) | [ARCHITECTURE.md](./ARCHITECTURE.md) | [cagebox.toml](../cagebox.toml) | [presets/](../presets/)

---

## Resumo do Gate M0 (Concluído)

- **Subagente Arquiteto de Segurança:** redigiu [THREAT_MODEL.md](./THREAT_MODEL.md) fail-closed por SO/Tier (Linux Tier 1 & Tier 2, macOS Seatbelt, Windows Audit+Proxy) e auditou ABI Landlock v1–v9+, Seatbelt e vetores clássicos.
- **Arquitetura & Políticas:** definidos os 6 crates em [ARCHITECTURE.md](./ARCHITECTURE.md), política padrão em [cagebox.toml](../cagebox.toml) e 5 presets prontos (`claude`, `codex`, `opencode`, `cursor`, `agy`).
- **Auditoria Red-Team M0 (Obrigatória):** encontrou **8 achados `CRITICAL`**, **9 `HIGH`**, **6 `MEDIUM`** e **12 inconsistências** entre documentos — **100% corrigidos antes da aprovação**, incluindo:
  - *Ephemeral Agent-State Overlay* nos presets (fecha RCE persistente em `~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini` e remove `~/.config/Cursor`).
  - Ponte **`SCM_RIGHTS` listener-FD** no Linux Tier 1 (elimina conflito `/run/user/$UID` vs `egress.sock` e remove forwarder interno) + mascaramento completo de `/tmp`, `/run`, `/dev/shm` + `/proc` privado em `CLONE_NEWPID` + `PR_SET_DUMPABLE=0`.
  - Proteção inviolável de `**/cagebox.toml` e imutabilidade de `.env*` reais no host durante sync + `sync_git_dir = false` por padrão (fecha smuggling via `.git/modules` e `.git/objects` + `refs/stash`).
  - Hardening de `seccomp-bpf` (`AUDIT_ARCH`/no-x32, `ioctl` 32-bit masked, `socket` allowlist `SOCK_STREAM` no Tier 2, `io_uring`, `ptrace`, `keyctl`) e Seatbelt macOS (firmlink `/System/Volumes/Data`, remoção de `cfprefsd`/`SecurityServer`, carregamento via `-f`).
  - Catálogo permanente Exploit-TDD expandido de 24 para **36 testes (`EXP-001`–`EXP-036`)**.

---

## Estratégia de Orquestração Paralela (Pós-Aprovação)

```mermaid
flowchart LR
    M0["M0: Spec + Red-Team<br/>(CONCLUÍDO — GATE)"] --> M1A["M1.1: cagebox-policy<br/>(Contrato + Presets + Proxy)"]
    M1A --> M1B["Worker Linux<br/>cagebox-sandbox-linux"]
    M1A --> M1C["Worker macOS<br/>cagebox-sandbox-macos"]
    M1A --> M1D["Worker State/Overlay<br/>cagebox-snapshot (base)"]
    M1B & M1C & M1D --> M1RT["Red-Team Gate M1<br/>(EXP-001..010, 025, 029, 031, 033, 035)"]
    M1RT --> M2A["Worker Handoff<br/>cagebox-handoff"]
    M1RT --> M2B["Worker Recorder<br/>cagebox-snapshot (SQLite)"]
    M2A & M2B --> M2RT["Red-Team Gate M2<br/>(EXP-011..019, 026..028, 030, 032, 034)"]
    M2RT --> M3A["Worker Snapshot/Spiral<br/>cagebox-snapshot (rewind+spiral+receipt)"]
    M2RT --> M3B["Worker CLI/TUI<br/>cagebox-cli"]
    M3A & M3B --> M3RT["Red-Team Gate M3<br/>(EXP-020..023, 036)"]
    M3RT --> M4["M4: CI Multi-OS + Demo + README<br/>+ Red-Team Final (EXP-024)"]
```

### Stack de Dependências Rust (Minimalista & Zero Docker)
- **Workspace / Core:** Rust 2024 edition (`rustc 1.100+`), `serde`, `toml`, `thiserror`, `globset`, `blake3`, `chrono`.
- **Proxy:** puro `std::net` + thread pool limitado (sem async bloat, startup em milissegundos, controle explícito de timeouts e caps de header).
- **Linux Sandbox:** `landlock` (latest 0.4.x), `nix` (namespaces/mount/ioctl/SCM_RIGHTS/PTY/prctl), `seccompiler` (ou BPF bytecode auditável puro em Rust).
- **macOS Sandbox:** `libc` (`clonefile`, `realpath`, PTY, `killpg`) + `std::process::Command` (`/usr/bin/sandbox-exec -f`).
- **Handoff & Diff:** `similar` (unified diff), `owo-colors`, `serde_json` (checando chaves duplicadas), `toml` (Cargo.toml), parser INI estrito (`.git/config`), `unicode-normalization`.
- **Snapshot & Recorder:** `rusqlite` (`bundled` + `backup` feature), `notify` (watcher tempo real), `fs2` (ou `flock` via `nix`/`windows-sys`).
- **CLI:** `clap` (derive), `dialoguer` ou prompt raw minimalista + `owo-colors`.

---

## M1 — Contenção de Processo/MCP & Proxy de Egresso

### Entregas por Crate
1. **Scaffold do Workspace Cargo + `crates/cagebox-policy` (sequencial primeiro para congelar contrato):**
   - Parser/validador `cagebox.toml` + semântica formal de merge (omissão herda, array definido substitui, `extra_*` / `hard_deny_paths` / `deny_vars` sempre aditivos).
   - Presets embarcados (`include_str!`) para `claude`, `codex`, `opencode`, `cursor`, `agy` + validação de overlay efêmero.
   - `EnvSanitizer` (allowlist + hard-strip case-insensitive completo + gating multi-provedor por domínio).
   - `egress_proxy` puro-Rust (`CONNECT`-only default, validação RFC 1123 ASCII, anti-SSRF CIDRs completos incluindo `2002::/16`, `64:ff9b:1::/48`, `198.18.0.0/15`, `::ffff:0:0/96`, conexão direta ao IP validado contra DNS rebinding, caps anti-DoS 8 KB / 64 headers / 10s timeouts, canal estruturado `ProxyEvent`).
2. **Em paralelo após contrato congelado:**
   - **`crates/cagebox-sandbox-linux`:** probe dinâmico de ABI Landlock, fail-closed ABI mínima, **Tier 1** (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID` + `MS_REC|MS_PRIVATE` + `setgroups=deny` + `tmpfs` em `/tmp`, `/run`, `/dev/shm` + `/proc` privado + ponte `SCM_RIGHTS` listener-FD), **Tier 2** (`Landlock` ABI >= v4 sem `/proc` raiz e `BIND_TCP` negado default + `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG`), `seccomp-bpf` endurecido (ambos os tiers), PTY proxy anti-`TIOCSTI`, `PR_SET_DUMPABLE=0`, `close_range`/`O_CLOEXEC`.
   - **`crates/cagebox-sandbox-macos`:** compilador SBPL `-f` (`0600`), canonicalização `realpath` (`/private/...`), anti-SBPL-injection, bloqueio `/System/Volumes/Data` (só `/System/Library` + `/System/Cryptexes`), allowlist Mach mínima (sem `cfprefsd`/`SecurityServer`), bloqueio default `mDNSResponder`, PTY proxy anti-`TIOCSTI`, detecção `forbidden-sandbox-reinit`, PGID reap.
   - **Base de staging + Ephemeral Agent-State Overlay** (`cagebox-snapshot` / `cagebox-cli` MVP `cagebox run` & `cagebox doctor`).

### Gate de Verificação & Red-Team M1
- `cargo fmt --check` & `cargo clippy --workspace --all-targets -- -D warnings`.
- Testes de exploit verdes no Linux (Tier 1 e Tier 2): **`EXP-001`–`EXP-010`, `EXP-025`, `EXP-029`, `EXP-031`, `EXP-033`, `EXP-035`**.
- **Subagente Red-Team M1:** tenta ativamente escapar da sandbox Linux (filesystem, MCP child, `seccomp`, proxy SSRF/smuggling, env hijack, órfão double-fork, `/tmp`/`/run`/`/proc`, agent config poisoning) e escreve testes permanentes para cada achado.

---

## M2 — Trust-Handoff Quarantine Gate + Flight Recorder SQLite

### Entregas por Crate (Em Paralelo)
1. **`crates/cagebox-handoff`:**
   - Classificador recursivo (`**/`) e case-insensitive + normalização Unicode (NFC/NFD), cobrindo criação, modificação, deleção e troca arquivo↔dir.
   - Invariantes invioláveis (`**/cagebox.toml`, `**/.cagebox.toml`, proteção contra sobrescrita/deleção de `.env*` reais do host).
   - Política `sync_git_dir = false` + parsers semânticos: `.git/config` (INI), `package.json` (JSON estrito rejeitando chaves duplicadas/malformadas), `Cargo.toml` (TOML).
   - Detecção de binários (`+x`, ELF, Mach-O 32/64/Fat, PE, WASM, shebang, extensões OS) e links escapantes (symlink/hardlink).
   - Store de Quarentena (`0600`, hash `BLAKE3` fixado, zero-TOCTOU), checagem 3-way contra drift no host + `flock`, strip SUID/SGID (`& 0o0777`), walk seguro anti-FIFO/sparse, renderer de diff colorido (`similar`), prompt `[a]provar / [r]ejeitar / [d]eferir / [q]uit` e exit code `42` em `--non-interactive`.
2. **`crates/cagebox-snapshot` (módulo Flight Recorder SQLite):**
   - Schema `sessions` (`chain_head_hash`), `checkpoints`, `events` (`session_seq`, `BLAKE3::keyed_hash` com chave efêmera 32B CSPRNG em RAM + `last_event_hash` em RAM), `quarantine_items` em `$XDG_STATE_HOME/cagebox/projects/<id>/recorder.db`.
   - Observação passiva de processos MCP filhos na árvore da sessão e registro de eventos do Egress Proxy + Handoff.
   - Comandos `cagebox handoff [list|show|approve|reject]` e `cagebox log`.

### Gate de Verificação & Red-Team M2
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
- Testes de exploit verdes: **`EXP-011`–`EXP-019`, `EXP-026`–`EXP-028`, `EXP-030`, `EXP-032`, `EXP-034`** (testes Linux locais + validação sintática/unitária de SBPL no Linux e real em `macos-latest` CI).
- **Subagente Red-Team M2:** tenta burlar o Quarantine Gate (case/Unicode, `.git/**` smuggling, JSON duplicado, Cargo `build=`, symlink/hardlink, TOCTOU no `approve`, FIFO/sparse/3-way clobber) e transforma cada achado em teste permanente.

---

## M3 — Full-State Snapshot & `rewind` + Revert-Spiral Detector + CLI/TUI & Receipt

### Entregas por Crate (Em Paralelo)
1. **`crates/cagebox-snapshot` (Time-Travel, Spiral & Receipt):**
   - Engine CoW (Linux Btrfs `FICLONE`, macOS APFS `clonefile(2)`) + CAS `BLAKE3` com limites anti-DoS, isolamento de git worktrees e redação de credenciais inline em `.git/config` no staging.
   - `cagebox rewind <step>` com snapshot `pre-rewind` automático, SQLite Online Backup API (`rusqlite::backup::Backup`), remoção de `-wal`/`-shm`/`-journal` órfãos, `O_NOFOLLOW` contra symlink-planting, manipulação segura de arquivos `0444`, e flag `--clean-excluded`.
   - **Revert-Spiral Detector:** watcher em tempo real (`notify` capturando `Create`/`Modify`/`Rename`/`MOVED_TO`) + histórico de checkpoints (`oscillation_threshold`, `max_edits_per_file`, `on_spiral = warn|pause|abort`).
   - **Proof-of-Execution Receipt:** exportação Markdown (PR-ready) e JSON + `cagebox receipt verify <file>` com verificação de integridade contra `recorder.db`.
2. **`crates/cagebox-cli`:**
   - CLI/TUI limpa e completa: `run`, `init`, `doctor`, `status`, `preset`, `handoff`, `snapshots`, `rewind`, `log`, `receipt [verify]`.
   - Backend Windows honesto (`windows-audit` + Win32 Job Object `KILL_ON_JOB_CLOSE` + proxy + staging + quarentena + rewind, exigindo `allow_audit_only_mode = true` ou `--allow-audit-only`).

### Gate de Verificação & Red-Team M3
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
- Testes de exploit verdes: **`EXP-020`–`EXP-023`, `EXP-036`** (incluindo corrupção/deleção de SQLite WAL local + `rewind` + `PRAGMA integrity_check`, proteção `$XDG_STATE_HOME`, symlink-planting pré-`rewind`, tampering in-session de `recorder.db`, e spiral via atomic rename).
- **Subagente Red-Team M3:** tenta corromper o `rewind`, vazar segredos pelo snapshot, enganar o Revert-Spiral Detector e falsificar o Receipt.

---

## M4 — CI Multi-OS, Demo Reproduzível de Exploit & Lançamento

### Entregas
1. **GitHub Actions CI (`.github/workflows/ci.yml`):**
   - `fmt` + `clippy --workspace --all-targets -- -D warnings`.
   - `ubuntu-latest` (2 jobs): Tier 2 default Ubuntu 24.04 **e** Tier 1 com `userns` habilitado (`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`).
   - `macos-latest`: build + testes reais Seatbelt (`sandbox-exec -f`, `~/.ssh`, `/System/Volumes/Data`, `mDNSResponder`, Mach XPC, APFS case-insensitive handoff e `clonefile` rewind).
   - `windows-latest`: build + testes de policy, handoff, snapshot, Job Object e fail-closed `windows-audit` (`EXP-024`).
2. **Demo Reproduzível de Exploit (`examples/exploit-demo/`):** script/agente malicioso simulado tentando em sequência (a) ler `~/.ssh/id_rsa_fake` e `.env`, (b) exfiltrar via curl/TCP direto para domínio não autorizado, (c) envenenar `.git/hooks/pre-commit` + `package.json` `postinstall`, (d) apagar banco SQLite local — mostrando bloqueio em tempo real, quarentena em diff colorido, `cagebox rewind 0` recuperando o SQLite intacto e geração do PR Receipt.
3. **Documentação & Publicação:** `README.md` visual (diagramas Mermaid, matriz honesta por SO, quickstart 1 comando, demo output), publicação em `https://github.com/isaquegozzi/cagebox` (com CI 100% verde em Ubuntu + macOS + Windows) e atualização de `isaquegozzi/isaquegozzi` (somente após sua confirmação de release).
4. **Red-Team Gate Final M4 (`EXP-024` + revisão geral de higiene Git).**

---

## Pontos de Decisão para Sua Revisão Antes de M1

1. **Workspace padrão `staged` + `agent_state_mode = "ephemeral_overlay"`:** concorda com esses defaults fail-closed (onde `live` e `host_rw` existem como opt-ins explícitos)?
2. **Política `.git/**` no handoff (`sync_git_dir = false` por padrão):** no modo `staged`, apenas alterações do *working tree* sincronizam ao host (evitando smuggling via `.git/objects`/`refs/stash`/`.git/modules`), cabendo ao dev fazer `git commit` no host — concorda ou prefere `sync_git_dir = true` com quarentena em todo `.git/**`?
3. **Escopo de criação do repo GitHub:** criaremos o repositório `isaquegozzi/cagebox` no GitHub ao iniciar M1/M4 (ou assim que você aprovar para testar CI `macos-latest` já no fim de M1/M2)?
