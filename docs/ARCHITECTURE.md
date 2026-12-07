# CageBox — Arquitetura & Especificação Técnica (v0.1)

> **Status:** v0.1 Implementado & Verificado (6 crates, CI Multi-OS Linux/macOS/Windows)  
> **Repositório:** `https://github.com/isaquegozzi/cagebox`  
> **Documentos Complementares:** [THREAT_MODEL.md](./THREAT_MODEL.md) | [cagebox.toml](../cagebox.toml)

---

## 1. Visão Geral e Princípios de Design

O **CageBox** é um wrapper universal de segurança em **Rust** (`cagebox run -- <agente> [args...]`) entregue como um **único binário nativo**, com startup em milissegundos e **zero dependência de Docker ou VMs**. Ele fecha simultaneamente os três pontos cegos onde sandboxes nativos de agentes de código (`claude`, `codex`, `opencode`, `cursor`, `agy`) falham:

1. **Contenção do Processo Inteiro + Filhos MCP:** isolamento aplicado antes do `execve` do agente e herdado irrevogavelmente por toda a árvore de processos (incluindo servidores MCP filhos, shells e subferramentas), combinando confinamento de filesystem/IPC/TTY no kernel + proxy de egresso HTTP `CONNECT` com allowlist de domínios e proteção anti-SSRF + overlay efêmero de estado do agente (impedindo RCE persistente em `~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`) + higienização estrita de variáveis de ambiente.
2. **Trust-Handoff Quarantine Gate (Zero-TOCTOU):** no modo padrão (`isolation = "staged"`), o agente executa sobre um clone isolado CoW do workspace — nunca escrevendo diretamente em vetores de execução diferida do host nem sobrescrevendo `.env*` reais. Na saída (ou checkpoint), alterações normais do *working tree* passam por checagem 3-way (evitando clobbering de edições concorrentes do desenvolvedor) enquanto qualquer criação, modificação, deleção ou troca de tipo em vetores de execução diferida (incluindo `cagebox.toml`, `.git/**`, configs locais de agentes/MCP, `package.json`, `Cargo.toml`, `.vscode/*`, `Makefile`, CI/CD, `.env*`, binários executáveis e links escapantes) fica retida na quarentena com hash criptográfico `BLAKE3` fixado até aprovação explícita em diff colorido.
3. **Full-State Time-Travel + Revert-Spiral Detector + Proof-of-Execution Receipt:** snapshots completos (incluindo arquivos *untracked* e bancos SQLite locais via Online Backup API com limpeza de `-wal`/`-shm`/`-journal` no `rewind`), Flight Recorder em SQLite com `BLAKE3` chaveado por sessão (chave efêmera em RAM) fora do alcance do agente, detector em tempo real (`notify` + checkpoints) de loops destrutivos de edição/reversão e recibo verificável em Markdown/JSON para PRs.

---

## 2. Topologia do Workspace Cargo (6 Crates)

O projeto é estruturado em um workspace Cargo com **exatamente 6 crates** com fronteiras limpas e grafo de dependências acíclico em 3 camadas — permitindo desenvolvimento paralelo dos 4 crates de domínio assim que o contrato de `cagebox-policy` estiver congelado:

```mermaid
flowchart TD
    CLI["cagebox-cli<br/>(Binário único, CLI/TUI, orquestrador, backend Windows)"]
    LIN["cagebox-sandbox-linux<br/>(Landlock ABI v1-v11+, userns/netns/mountns/pidns, SCM_RIGHTS, seccomp-bpf, PTY)"]
    MAC["cagebox-sandbox-macos<br/>(Seatbelt SBPL compiler -f, /private + firmlink guard, PTY proxy, PGID reap)"]
    HND["cagebox-handoff<br/>(Detector recursivo case-insensitive, parsers Git/JSON/TOML, Quarentena BLAKE3, diff 3-way)"]
    SNP["cagebox-snapshot<br/>(CoW/CAS Snapshot, rewind SQLite Backup API, Flight Recorder keyed-BLAKE3, Spiral watcher, Receipt)"]
    POL["cagebox-policy<br/>(Parser TOML + merge estrito, presets overlay, EnvSanitizer, Egress Proxy CONNECT + contratos)"]

    CLI --> LIN
    CLI --> MAC
    CLI --> HND
    CLI --> SNP
    CLI --> POL
    LIN --> POL
    MAC --> POL
    HND --> POL
    SNP --> POL
```

### Responsabilidade de Cada Crate

| Camada | Crate | Responsabilidade Principal |
| :--- | :--- | :--- |
| **L0 (Contrato)** | `cagebox-policy` | Schema `cagebox.toml` + semântica formal de merge, presets embarcados (`claude`, `codex`, `opencode`, `cursor`, `agy`) com definição de overlay efêmero, validador RFC 1123 de domínios e CIDRs anti-SSRF, sanitizador case-insensitive de ambiente (`EnvSanitizer`), tipos compartilhados (`SandboxSpec`, `EnforcementTier`, `EnforcementReport`, `ProxyEvent`) e motor puro-Rust do **Egress Proxy** (`std::net` + pool limitado de threads, CONNECT-only por padrão, timeouts e limites rígidos anti-DoS). |
| **L1 (Linux)** | `cagebox-sandbox-linux` | Probe de ABI Landlock em runtime, política fail-closed de ABI mínima, backend **Tier 1** (`CLONE_NEWUSER \| CLONE_NEWNET \| CLONE_NEWNS \| CLONE_NEWPID` + `MS_REC\|MS_PRIVATE` + `setgroups=deny` + `tmpfs` vazio sobre `/tmp`, `/run` e `/dev/shm` + `/proc` privado + ponte **`SCM_RIGHTS` listener-FD**), **Tier 2** (`Landlock` ABI >= v4 FS/TCP sem `/proc` raiz e sem `BIND_TCP` por padrão + `seccomp-bpf` + `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG`), filtro `seccomp-bpf` endurecido (em **ambos** os tiers: `AUDIT_ARCH`/no-x32, `ioctl` mascarado 32-bit, `io_uring_*`, `ptrace`, `process_vm_*`, `userfaultfd`, `keyctl`, `bpf`, `kexec_load*`), PTY proxy anti-`TIOCSTI`, `PR_SET_DUMPABLE=0`, `close_range`/`O_CLOEXEC` e `PR_SET_NO_NEW_PRIVS`. |
| **L1 (macOS)** | `cagebox-sandbox-macos` | Compilador determinístico de perfis Seatbelt gravados via `-f` (`0600` fora da sandbox), canonicalização `realpath` (`/private/...`), bloqueio explícito do firmlink `/System/Volumes/Data` (permitindo apenas `/System/Library` e `/System/Cryptexes`), allowlist Mach mínima (sem `cfprefsd`, `SecurityServer`, `pasteboard`, `launchservicesd`), bloqueio default de `mDNSResponder`, anti-SBPL-injection, PTY proxy anti-`TIOCSTI`, captura isolada de deprecation warnings do `sandbox-exec`, detecção fail-closed de `forbidden-sandbox-reinit` e limpeza PGID. |
| **L1 (Handoff)** | `cagebox-handoff` | Classificador determinístico recursivo (`**/`) e case-insensitive (APFS/NTFS) cobrindo criação, modificação, **deleção** e **troca arquivo↔diretório**, proteção absoluta de `**/cagebox.toml` e `.env*` reais do host, política default `sync_git_dir = false`, parsers semânticos para `.git/config`, `package.json` e `Cargo.toml`, detecção de binários (`+x`, ELF, Mach-O 32/64/Fat, PE, WASM, shebang, extensões executáveis), store de quarentena `BLAKE3` (zero-TOCTOU), checagem 3-way contra drift no host + `flock`, strip de SUID/SGID (`& 0o0777`) e renderer de diff colorido (`similar`). |
| **L1 (State)** | `cagebox-snapshot` | Engine de snapshot CoW (Btrfs `FICLONE`, APFS `clonefile(2)`, fallback CAS `BLAKE3` com limites anti-sparse/FIFO/DoS), clonagem `staged` (omitindo `.env*`, redigindo credenciais inline de `.git/config`, isolando git worktrees), `rewind` atômico com SQLite Online Backup API + limpeza de `-wal`/`-shm`/`-journal` + validação `O_NOFOLLOW`, Flight Recorder SQLite (`session_seq` + `BLAKE3::keyed_hash` com chave efêmera em RAM), Revert-Spiral Detector em tempo real (`notify` + checkpoints), sweep de stagings órfãos e gerador/verificador de **Proof-of-Execution Receipt** (JSON + Markdown). |
| **L2 (App)** | `cagebox-cli` | Binário único `cagebox` (`clap`), TUI/saída colorida limpa, backend Windows honesto (**Audit + Proxy + Win32 Job Object** exigindo opt-in `[windows].allow_audit_only_mode = true` ou `--allow-audit-only`), coordenação de ciclo de vida, overlay efêmero de estado de agentes e subcomandos (`run`, `init`, `doctor`, `status`, `preset`, `handoff`, `snapshots`, `rewind`, `log`, `receipt`). |

---

## 3. Ciclo de Vida de uma Sessão (`cagebox run -- <agente>`)

```mermaid
sequenceDiagram
    actor Dev as Desenvolvedor
    participant CLI as cagebox-cli (Supervisor Host)
    participant SNP as cagebox-snapshot & Recorder
    participant PRX as Egress Proxy (Host)
    participant SBX as Sandbox (Linux/macOS/Win)
    participant AGT as Agente + Filhos MCP
    participant HND as cagebox-handoff (Quarantine)

    Dev->>CLI: cagebox run --preset claude -- claude
    CLI->>CLI: 1. Carrega defaults + preset + cagebox.toml (merge estrito, Fail-Closed) + PR_SET_DUMPABLE(0)
    CLI->>SNP: 2. Adquire flock do projeto + Snapshot pré-sessão (step 0, SQLite Backup API)
    CLI->>SNP: 3. Cria Staged Workspace (CoW SEM .env*, .git/config redigido, worktree isolado) + Ephemeral Agent-State Overlay
    CLI->>SBX: 4. Configura isolamento (Linux Tier 1 SCM_RIGHTS / Tier 2 / Seatbelt -f / Win JobObj) + PTY proxy + limpa ENV
    SBX-->>PRX: (Linux Tier 1) Transfere listener-FD 127.0.0.1:P do netns via SCM_RIGHTS
    PRX->>PRX: 5. Inicia Egress Proxy (CONNECT-only, allowlist RFC 1123, anti-SSRF, keyed-BLAKE3 log)
    SBX->>AGT: 6. execve(agente) no Staged Workspace + Overlay (herdado por 100% dos MCP filhos)
    loop Durante Execução
        AGT->>PRX: CONNECT api.anthropic.com:443
        PRX-->>SNP: Registra evento proxy (ALLOW/DENY, domínio, bytes) com session_seq + keyed-BLAKE3
        PRX-->>AGT: Túnel permitido ou 403 Blocked by CageBox
        AGT->>AGT: Edita arquivos / executa MCP / tenta plantar .git/hooks ou editar cagebox.toml (só no staging!)
        SNP-->>CLI: Watcher em tempo real (notify) + Checkpoints -> Revert-Spiral check
    end
    AGT-->>CLI: Processo encerra (ou Ctrl+C)
    CLI->>SBX: 7. Reap atômico de toda a árvore (PID-ns / PGID / JobObject)
    CLI->>HND: 8. Diff 3-way (step 0 vs Staged vs Host atual; .git/** e efêmeros não sincronizados por padrão)
    HND->>HND: Protege .env* reais, congela vetores diferidos e conflitos em Quarentena (BLAKE3)
    HND->>Dev: Aplica alterações seguras atomicamente (O_NOFOLLOW, mode & 0o0777)
    alt Há itens em Quarentena
        HND->>Dev: Exibe diff colorido + severidade + motivo
        Dev->>HND: [a]provar / [r]ejeitar / [d]eferir / [q]uit
        HND->>HND: Re-valida hash BLAKE3 + O_NOFOLLOW antes de gravar no host (Zero-TOCTOU)
    end
    CLI->>SNP: 9. Limpa staging & overlay + snapshot pós-sessão + finaliza chain_head_hash + gera Receipt
    CLI-->>Dev: Resumo (Tier, domínios, quarentena, rewind ID, receipt; exit 42 se --non-interactive com pendentes)
```

---

## 4. Detalhamento Técnico dos 3 Pilares

### 4.1 Pilar 1 — Contenção do Processo Inteiro + Filhos MCP, Overlay Efêmero & Egress Proxy

#### A. Modos de Isolamento de Workspace (`[workspace].isolation`)
1. **`staged` (Padrão, Fail-Closed):**
   - Antes de iniciar o agente, `cagebox-snapshot` cria um clone CoW do workspace fora da árvore do repositório, preferencialmente no mesmo filesystem/mountpoint para garantir `FICLONE` (Btrfs/XFS) / `clonefile` (APFS) em O(1) — com fallback para `$XDG_STATE_HOME/cagebox/staging/<session-id>/` (`chmod 0700`). Um sweep automático remove stagings órfãos de supervisores mortos.
   - **Exclusão física de `.env*` + Proteção contra Sobrescrita/Deleção:** arquivos que casam com `filesystem.deny_workspace_globs` (exceto `allow_workspace_globs`) **não são copiados** para o staging. No handoff, esses caminhos são **estritamente imutáveis no host**: sua ausência no staging jamais deleta o arquivo real no host, e qualquer criação/modificação desses caminhos pelo agente no staging cai obrigatoriamente na Quarentena como `CRITICAL` (`[HOST SECRET PROTECTED]`).
   - **Redação de Credenciais em `.git/config` & Isolamento de Git Worktrees:** se `.git/config` contiver credenciais inline em URLs (`https://token@host/...`), a cópia de staging recebe URL redigida (host intocado). Se `.git` for um arquivo `gitdir:` (git worktree), `cagebox-snapshot` materializa uma cópia isolada descartável dentro do staging e **nunca** concede RW ao `gitdir` do repositório pai.
   - **Isolamento do Estado do CageBox:** `recorder.db`, `cas/`, `snapshots/` e `quarantine/` residem em `$XDG_STATE_HOME/cagebox/projects/<project-id>/` (`0700`), fora da árvore do workspace e fora da allowlist da sandbox.
2. **`live` (Opt-in para hot-reload de IDE):**
   - Linux Tier 1: bind-mount `/dev/null` RO sobre cada `.env*` via `CLONE_NEWNS`. Linux Tier 2: **recusado por padrão** (requer `--allow-degraded-live`).
   - macOS: regras `(deny file-read* ...)` com regex ERE case-insensitive ancorada para `.env*` após allows.
   - Divulgação honesta (cf. [THREAT_MODEL.md](./THREAT_MODEL.md)): em `live`, processos externos no host podem observar arquivos antes do Quarantine Gate pós-sessão.

#### B. Ephemeral Agent-State Overlay (`[workspace].agent_state_mode`)
Para eliminar RCE persistente via escrita em `~/.claude/settings.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `~/.config/opencode/plugins/` ou `~/.gemini/settings.json` (`CRIT-01`):
- **`ephemeral_overlay` (Padrão):** o CageBox cria um diretório temporário `0700` por sessão em `$XDG_STATE_HOME/cagebox/agent-home/<session-id>/`, copia apenas os arquivos mínimos de sessão/credenciais declarados pelo preset (nunca montando `~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/Cursor`, `~/.config/opencode` ou `~/.gemini` como RW direto no host!), e injeta `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME` apontando para esse overlay isolado. Ao fim da sessão, o overlay é descartado — deixando os arquivos de configuração do `$HOME` real 100% intocados.
- **`host_rw` (Opt-in explícito: `allow_host_agent_config_write = true`):** permite escrita direta nas paths do agente no `$HOME` real (registrado explicitamente como aviso de risco no `EnforcementReport` e no Receipt). Mesmo neste modo, `~/.config/Cursor` (IDE GUI) nunca é incluído no preset padrão.

#### C. Matriz de Contenção de Kernel por SO e Tier

| Aspecto | Linux Tier 1 (`userns + mount-ns + netns + pidns + landlock + seccomp`) | Linux Tier 2 (Sem `userns`, ex. Ubuntu 24.04 AppArmor) | macOS (`Seatbelt` via `sandbox-exec -f`) | Windows (`v0.1`: Audit + Proxy + Job Object) |
| :--- | :--- | :--- | :--- | :--- |
| **Filesystem & IPC Local** | Landlock allowlist (sem `$HOME`, `REFER` só em RW) + `CLONE_NEWNS` (`MS_REC\|MS_PRIVATE`) montando `tmpfs` vazio sobre **todo `/tmp`, `/run` (incl. `/var/run`, `/run/user/$UID`, `docker.sock`, `dbus`) e `/dev/shm`** + `/proc` privado em `CLONE_NEWPID` | Landlock allowlist (ABI >= v4; sem `$HOME` e sem `/proc` raiz — apenas arquivos globais seguros) + `staged` omite `.env*` + `truncate(2)` via seccomp se ABI < v3 *(divulga gap de pathname Unix sockets em ABI < v9)* | SBPL `(deny default)` em arquivo `-f` (`0600`) + `realpath` (`/private/...`) + só `/System/Library` e `/System/Cryptexes` + `(deny file* (subpath "/System/Volumes/Data"))` + allowlist Mach mínima (sem `cfprefsd`/`SecurityServer`) | `staged` omite `.env*` + aviso explícito de modo Auditoria (sem negação de FS no kernel) |
| **Egresso de Rede** | `CLONE_NEWNET` (só `lo` privado) + **transferência `SCM_RIGHTS` do listener-FD `127.0.0.1:P`** para o Egress Proxy no host (zero UDS, zero forwarder interno) | Landlock ABI >= v4 `CONNECT_TCP` na porta efêmera `P` (`127.0.0.1:0` apenas) + `BIND_TCP` negado por padrão (`allow_loopback_bind_tier2 = false`) + `seccomp-bpf` allowlist `SOCK_STREAM` (bloqueia UDP/raw/packet) *(divulga risco de porta `P` conhecida)* | `(deny network*)` + `(allow network-outbound (remote ip "127.0.0.1:<port>"))` + `(allow network-bind (local ip "localhost:*"))` (se habilitado) + `mDNSResponder` negado por padrão | `HTTP_PROXY`/`HTTPS_PROXY` apontando ao proxy local (sem bloqueio de raw sockets no kernel) |
| **Syscalls, TTY & MCP Filhos** | `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` completo (`AUDIT_ARCH`/no-x32, `TIOCSTI`/`TIOCLINUX` 32-bit masked, `io_uring_*`, `ptrace`, `process_vm_*`, `userfaultfd`, `keyctl`, `bpf`, `kexec_load*`) + `CLONE_NEWPID` reap + PTY proxy + `PR_SET_DUMPABLE=0` + `close_range` | Mesmas proteções `seccomp-bpf` + PTY proxy + `PR_SET_DUMPABLE=0` + `close_range` + `PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG(SIGKILL)` + PGID reap | Seatbelt herdado irrevogavelmente por toda a árvore MCP + PTY proxy (`TIOCSTI` fechado) + PGID reap (`SIGTERM` -> `SIGKILL`) | Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) |
| **Política Fail-Closed** | Padrão se `userns` disponível (`min_landlock_abi = 1`) | Fallback com alerta; recusado se `strict_netns = true` ou Landlock ABI < 4 (salvo `--allow-no-net-enforce`) | Aborta se `sandbox-exec` ausente ou `forbidden-sandbox-reinit` | Aborta sem `[windows].allow_audit_only_mode = true` ou `--allow-audit-only` |

#### D. Ponte de Rede Linux Tier 1 via `SCM_RIGHTS` (Zero Root / Zero `slirp4netns` / Zero UDS)

```mermaid
flowchart LR
    subgraph Host["Host Namespace (Supervisor CageBox — PR_SET_DUMPABLE=0)"]
        PRX["CageBox HTTP CONNECT Proxy<br/>(accept() direto no Listener-FD herdado via SCM_RIGHTS)<br/>Allowlist RFC 1123 + Anti-SSRF + DNS no Host"]
        DB[("SQLite Flight Recorder<br/>($XDG_STATE_HOME — keyed-BLAKE3)")]
        PRX --> DB
    end
    subgraph NS["Sandbox (CLONE_NEWUSER + CLONE_NEWNET + CLONE_NEWNS + CLONE_NEWPID + Landlock + seccomp)"]
        LO["Loopback Privado (lo)<br/>127.0.0.1:&lt;P&gt; (socket listener no kernel)"]
        AGT["Agente (claude/codex/...)"]
        MCP["Servidores MCP Filhos"]
        AGT -->|"HTTPS_PROXY=http://127.0.0.1:P"| LO
        MCP -->|"herda netns + Landlock + seccomp"| LO
        AGT -.->|"connect(evil.com:443) / UDP:53"| BLK["ENETUNREACH (Kernel)"]
    end
    LO -.->|"kernel accept() no netns da sandbox"| PRX
```

**Sequência exata de bootstrap do Linux Tier 1 (sem condições de corrida):**
1. Supervisor host cria um `socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC)` temporário e chama `prctl(PR_SET_DUMPABLE, 0)`.
2. Filho executa `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID)`, escreve `"deny"` em `/proc/self/setgroups`, configura `uid_map`/`gid_map` (mapeando UID/GID atual), marca mounts `MS_REC | MS_PRIVATE`, monta `tmpfs` vazio sobre `/tmp`, `/run` e `/dev/shm`.
3. Filho sobe a interface `lo` no `netns` privado (via netlink/ioctl), abre `TcpListener::bind("127.0.0.1:0")` nesse `netns`, envia o FD do listener + porta `P` ao supervisor host via `sendmsg(SCM_RIGHTS)`, e **fecha imediatamente** o listener local e o `socketpair`.
4. Filho faz `fork()` para entrar no `CLONE_NEWPID` como PID 1 (montando `/proc` privado com `MS_NOSUID | MS_NOEXEC | MS_NODEV`), aplica `close_range`, `PR_SET_NO_NEW_PRIVS`, Landlock, `seccomp-bpf` e `execve(agente)` atrás do PTY proxy.
5. Supervisor host executa o **Egress Proxy** chamando `accept()` diretamente sobre o listener-FD recebido via `SCM_RIGHTS` (que aceita conexões da loopback privada do agente) e abrindo conexões upstream no `netns` do host!

#### E. Hardening do Egress Proxy (`cagebox-policy::proxy`)
- **CONNECT-only por padrão (`allow_plain_http = false`):** rejeita requisições HTTP plain (`GET http://...`) a menos que explicitamente habilitado (e quando habilitado, aplica `allow_ports`, força `Connection: close` sem keep-alive, remove `Proxy-Authorization`/`Proxy-Connection`/`Upgrade` e nunca segue redirects).
- **Validação Estrita de Hostname & Anti-SSRF:** aceita apenas hostnames RFC 1123 ASCII (rejeita bytes `> 0x7F`, `%`, `@`, octal/integer IPv4 como `0177.0.0.1`/`2130706433`, TLD puramente numérico, wildcards abertos `*` e public suffixes). Resolve DNS no host, valida **todos** os IPs retornados bloqueando `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, `::1`, `::/96`, `100::/64`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `fc00::/7`, `fe80::/10` e IPv4-mapped IPv6 (`::ffff:0:0/96`), e conecta **diretamente ao IP validado** (fechando DNS rebinding).
- **Proteção Anti-DoS:** limite rígido de 8 KB para cabeçalhos HTTP, máximo de 64 headers, timeout de leitura de cabeçalho de `10s`, timeout de conexão upstream de `10s`, rejeição imediata (`503`) acima de `max_connections` (padrão `128`).
- **Transparência v0.1:** túnel `CONNECT` na porta `443` não faz MITM TLS; verificação passiva de SNI no `ClientHello` está planejada para v0.2 (documentado em [THREAT_MODEL.md](./THREAT_MODEL.md)).

#### F. Higienização de Ambiente (`EnvSanitizer`)
Reconstrói o ambiente do filho a partir do zero (`mode = "allowlist"`), aplicando hard-strip **case-insensitive** da denylist canônica documentada na Seção 5.4 de [THREAT_MODEL.md](./THREAT_MODEL.md) (`LD_*`, `DYLD_*`, `OPENSSL_*`, `GLIBC_TUNABLES`, `GCONV_PATH`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHONSTARTUP`, `PYTHONPATH`, `GIT_*`, `CARGO_*`, `RUSTFLAGS`, `CC`/`CXX`, `npm_config_*`, `PIP_*`, `SSL_CERT_FILE`, `AWS_*`, `GH_TOKEN`, `SSH_AUTH_SOCK`, `DISPLAY`, `WAYLAND_DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `HYPRLAND_INSTANCE_SIGNATURE`, `TMUX`, `DOCKER_HOST`, `KUBECONFIG`, `DATABASE_URL`, `VAULT_TOKEN`, etc.). Além disso, chaves de API em presets multi-provedor (como `opencode`) só são injetadas se o domínio correspondente do provedor permanecer em `network.allow_domains`.

---

### 4.2 Pilar 2 — Trust-Handoff Quarantine Gate (Zero-TOCTOU & 3-Way Safe)

#### Regras de Classificação Determinística
Todas as regras aplicam normalização de caminho, matching recursivo (`**/`) e **case-insensitive** (fechando bypasses em APFS/NTFS), cobrindo **criação, modificação, deleção e troca arquivo↔diretório**:

| Categoria | Alvos / Regras | Severidade & Análise |
| :--- | :--- | :--- |
| **Auto-Proteção CageBox** | `**/cagebox.toml`, `**/.cagebox.toml` | **`CRITICAL` INVIOLÁVEL** (hardcoded, não desabilitável por política — bloqueia auto-desarmamento via edição ou deleção). |
| **Segredos Protegidos do Host** | Qualquer caminho casando com `deny_workspace_globs` fora de `allow_workspace_globs` (`.env`, `.env.*`, `*.pem`, `*.key`, etc.) | **`CRITICAL`**: ausência no staging nunca deleta arquivo real do host; criação/modificação no staging é sempre retida na Quarentena. |
| **Git & Internals** | Por padrão `sync_git_dir = false` (mutações em `.git/**` **não** são sincronizadas ao host — fecha `.git/modules/*/hooks`, `.git/info/attributes`, `.git/config.worktree`, smuggling via `.git/objects` + `refs/stash`). Se `sync_git_dir = true`, 100% de `.git/**` vai à Quarentena (parser INI semântico para `.git/config*`). Sempre quarentenados no working tree: `.gitmodules`, `.gitattributes`, `.githooks/**`, `.husky/**`. | **`CRITICAL`** |
| **Configs Locais de Agentes & MCP** | `**/.mcp.json`, `**/.claude/**`, `**/.cursor/**`, `**/.vscode/**`, `**/.idea/**`, `**/opencode.json`, `**/.opencode/**`, `**/.gemini/**`, `**/CLAUDE.md`, `**/AGENTS.md` | **`CRITICAL` / `HIGH`** (previne RCE imediato em IDEs/agentes e prompt injection persistente). |
| **Node / Rust / Python / Build / CI** | `**/package.json` (parser JSON semântico: **qualquer** alteração em `scripts.*`, `bin`, `directories.bin`, `gypfile`, `overrides`, `resolutions`, `patchedDependencies`, `packageManager`, falhando para quarentena se JSON malformado/chaves duplicadas), `**/binding.gyp`, `**/Cargo.toml` (parser TOML semântico: `package.build`, `lib.proc-macro`, `[patch.*]`, `[replace]`, path/git deps), `**/build.rs`, `**/.cargo/config*`, `**/Makefile`, `**/GNUmakefile`, `**/Justfile`, `**/Rakefile`, `**/CMakeLists.txt`, `**/setup.py`, `**/pyproject.toml`, `**/conftest.py`, `**/sitecustomize.py`, `**/usercustomize.py`, `**/*.pth`, `**/.github/workflows/**`, `**/.devcontainer/**`, `**/Dockerfile*`, `**/docker-compose*.yml`, `**/.pre-commit-config.yaml`, `**/mise.toml`, `**/.mise.toml`, `**/.yarnrc.yml`, `**/bunfig.toml`, `**/vite.config.*`, `**/vitest.config.*`, `**/webpack.config.*`, `**/next.config.*`, `**/eslint.config.*`, `**/jest.config.*`, `**/flake.nix`, `**/shell.nix`, `**/rust-toolchain.toml`, `**/.nvim.lua` | **`HIGH`** |
| **Shell, Direnv & Registries** | `**/.envrc`, `**/.direnv/**`, `**/.bashrc`, `**/.zshrc`, `**/.profile`, `**/.bash_profile`, `**/.zprofile`, `**/.npmrc`, `**/.pypirc`, `**/.netrc` | **`HIGH`** |
| **Novos Executáveis** | Qualquer arquivo que ganhe bit `+x` (`mode & 0o111 != 0`) **OU** magic bytes executáveis (ELF `\x7fELF`, Mach-O `FEEDFACE`/`FEEDFACF`/`CEFAEDFE`/`CFFAEDFE`/`CAFEBABE`/`BEBAFECA`/`CAFEBABF`/`BFBAFECA`, PE `MZ`, WASM `\0asm`, shebang `#!`) **OU** extensões executáveis (`.sh`, `.ps1`, `.bat`, `.cmd`, `.lnk`, `.wsf`, `.hta`, `.scr`, `.msi`, `.command`, `.tool`, `.desktop`) | **`HIGH`** |
| **Links Perigosos & Efêmeros** | Qualquer symlink resolvendo fora da raiz do workspace ou apontando para `.git/`; qualquer hardlink (`nlink > 1`) cross-boundary; mutações sob diretórios efêmeros (`node_modules/**`, `target/**`, `.venv/**`, `__pycache__/**`) **nunca** são sincronizadas do staging para o host (`ignore_ephemeral_dirs`). | **`CRITICAL`** (links) / **Ignorado no sync** (efêmeros) |

#### Protocolo Zero-TOCTOU & Checagem 3-Way
1. A árvore de processos do agente é terminada e confirmada morta; o lock `flock` do projeto garante exclusividade entre sessões simultâneas.
2. Walk seguro usa `lstat` (`symlink_metadata`), rejeita FIFOs/sockets/devices e abre arquivos regulares com `O_NOFOLLOW | O_NONBLOCK`.
3. Para alterações seguras no working tree, o CageBox realiza **checagem 3-way**: compara `hash(host_atual)` com `hash(step_0)`. Se o desenvolvedor editou o arquivo no host durante a sessão, o arquivo é retido em conflito/quarentena — **nunca sobrescrevendo silenciosamente trabalho do desenvolvedor**.
4. Permissões escritas no host recebem strip obrigatório de bits especiais (`mode & 0o0777` — nunca SUID/SGID/sticky) e xattrs não são copiados.
5. Itens quarentenados são gravados em `$XDG_STATE_HOME/cagebox/projects/<id>/quarantine/<session-id>/<item-id>/blob` (`0600`) com `blob_hash = BLAKE3(metadata || bytes)` e estado `PENDING`.
6. Prompt interativo exibe diff colorido + risco com ações unificadas: **`[a]provar / [r]ejeitar / [d]eferir / [q]uit`**. Em `--non-interactive`, itens permanecem `PENDING` e o processo sai com **exit code `42`**.
7. Em `approve`, o CageBox re-verifica `BLAKE3 == blob_hash`, valida cada componente do destino com `O_NOFOLLOW`, e grava atomicamente via temp-file + `rename`.

---

### 4.3 Pilar 3 — Full-State Time-Travel, Flight Recorder SQLite & Revert-Spiral Detector

#### A. Layout de Estado Fora do Workspace (`$XDG_STATE_HOME/cagebox/`)
```text
~/.local/state/cagebox/                  # mode 0700 — fora da allowlist da sandbox
├── projects/<sha256(canonical_ws)>/
│   ├── handoff.lock                     # flock de exclusão mútua por projeto
│   ├── recorder.db                      # SQLite Flight Recorder (WAL, keyed-BLAKE3)
│   ├── cas/ab/cd/<blake3>               # Content-Addressed Store (com caps anti-DoS)
│   ├── snapshots/<session-id>/step-<n>.manifest.json
│   └── quarantine/<session-id>/<item-id>/blob
├── agent-home/<session-id>/             # Ephemeral Agent-State Overlay (removido pós-sessão)
└── staging/<session-id>/                # Clone CoW temporário (removido pós-handoff; sweep de órfãos)
```

#### B. Engine de Snapshot & `cagebox rewind <step>` (Untracked + SQLite WAL-Safe)
- **Limites Anti-DoS:** `max_file_size_bytes = 104_857_600` (100 MiB), `max_files = 100_000`, rejeição de arquivos esparsos abusivos e FIFOs/devices/sockets. `__pycache__/**` **não** fica em `exclude_globs` (evitando backdoors em `.pyc` sobreviverem ao `rewind`).
- **Consistência de Bancos SQLite Locais:** ao detectar cabeçalho `"SQLite format 3\0"` ou extensão `.db`/`.sqlite`/`.sqlite3`, o engine usa a **SQLite Online Backup API** (`rusqlite::backup::Backup`) para capturar uma imagem consistente livre de páginas rasgadas sob escrita concorrente (com fallback seguro caso banco criptografado/travado).
- **Restore Seguro (`cagebox rewind <step>`):**
  1. Adquire `flock` e cria automaticamente um snapshot de segurança `pre-rewind` (tornando o próprio `rewind` reversível!).
  2. Valida ausência de symlinks escapantes em toda a árvore alvo (`O_NOFOLLOW`) — fecha ataque de symlink-planting pré-rewind (`EXP-022`).
  3. **Remove arquivos companheiros órfãos** (`-wal`, `-shm`, `-journal`) não presentes no manifesto alvo antes de restaurar arquivos SQLite (`EXP-021`).
  4. Ajusta temporariamente permissão de arquivos `0444`/`0555` (como `.git/objects/pack/*`) quando necessário para restauração/remoção limpa, e oferece `--clean-excluded` para limpar também caches excluídos em modo `live`.

#### C. Flight Recorder Imutável em SQLite (`recorder.db`)
Cada sessão gera uma **chave efêmera de 32 bytes (CSPRNG) mantida exclusivamente na RAM do supervisor host** (nunca gravada em disco durante a sessão) e mantém `last_event_hash` em RAM. Cada evento usa `BLAKE3::keyed_hash(session_key, ...)` dentro de transação `BEGIN IMMEDIATE` com contador por sessão `session_seq`: assim, mesmo no Windows v0.1 (sem isolamento de FS no kernel), qualquer adulteração in-session de `recorder.db` é detectada imediatamente no evento seguinte (`EXP-036`).

```sql
CREATE TABLE sessions (
    id               TEXT PRIMARY KEY,
    workspace_path   TEXT NOT NULL,
    command_json     TEXT NOT NULL,
    preset           TEXT,
    policy_hash      TEXT NOT NULL,
    os_backend       TEXT NOT NULL,       -- linux-tier1 | linux-tier2 | macos-seatbelt | windows-audit
    enforcement_json TEXT NOT NULL,       -- ABI Landlock, flags, warnings (ex.: host_rw, no-userns)
    isolation_mode   TEXT NOT NULL,       -- staged | live
    started_at       TEXT NOT NULL,
    ended_at         TEXT,
    exit_code        INTEGER,
    chain_head_hash  TEXT
);

CREATE TABLE checkpoints (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    step_num         INTEGER NOT NULL,
    label            TEXT NOT NULL,       -- pre-session | auto | manual | post-session | pre-rewind
    manifest_hash    TEXT NOT NULL,
    files_changed    INTEGER NOT NULL,
    created_at       TEXT NOT NULL,
    UNIQUE(session_id, step_num)
);

CREATE TABLE events (
    seq              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    session_seq      INTEGER NOT NULL,
    ts               TEXT NOT NULL,
    kind             TEXT NOT NULL,       -- session_start | proc_spawn | mcp_detected | net_allow | net_deny | file_change | spiral_alert | quarantine_hold | quarantine_approve | quarantine_reject | rewind | session_end
    payload_json     TEXT NOT NULL,
    prev_hash        TEXT NOT NULL,       -- 'GENESIS' para session_seq = 1
    event_hash       TEXT NOT NULL,       -- BLAKE3_keyed(session_key, session_seq || session_id || ts || kind || payload_json || prev_hash)
    UNIQUE(session_id, session_seq)
);

CREATE TABLE quarantine_items (
    id               TEXT PRIMARY KEY,
    session_id       TEXT NOT NULL REFERENCES sessions(id),
    rel_path         TEXT NOT NULL,
    vector_kind      TEXT NOT NULL,
    severity         TEXT NOT NULL,       -- CRITICAL | HIGH | MEDIUM
    reason           TEXT NOT NULL,
    blob_hash        TEXT NOT NULL,
    status           TEXT NOT NULL,       -- PENDING | APPROVED | REJECTED
    decided_at       TEXT
);
```

#### D. Revert-Spiral Detector (Tempo Real + Checkpoints)
Um watcher leve (`notify` sobre `inotify`/`FSEvents`/`ReadDirectoryChangesW` com debounce de ~250ms, capturando explicitamente `Create`, `Modify` e `Rename`/`MOVED_TO` usados por salvamentos atômicos) alimenta o histórico de hashes `BLAKE3` por arquivo em tempo real — complementado pelos checkpoints periódicos:
1. **Oscilação (`A -> B -> A` / `A -> B -> C -> A`):** dispara `spiral_alert` (`HIGH`) quando o arquivo retorna a um hash já visto `>= oscillation_threshold` vezes (padrão `2`).
2. **Churn Excessivo:** dispara `spiral_alert` quando o mesmo arquivo sofre `>= max_edits_per_file` (padrão `6`) mutações em `window_secs` (`300s`).
3. **Ação (`on_spiral`):** `warn` (banner com `cagebox rewind <step>` pronto), `pause` (`SIGSTOP`), ou `abort` (encerra + checkpoint).

#### E. Proof-of-Execution Receipt (`cagebox receipt`)
- `cagebox receipt [<session-id>] --format markdown|json` exporta resumo verificável (política, tier efetivo e avisos honestos, domínios `ALLOW`/`DENY`, arquivos modificados, filhos MCP observados, decisões de quarentena com hashes `BLAKE3`, alertas spiral/rewinds, `chain_head_hash` e `receipt_hash`).
- `cagebox receipt verify <receipt.json>` valida integridade estrutural e correspondência criptográfica contra o `recorder.db` local (com honestidade documentada: comprova ausência de corrupção/adulteração pelo agente, não protegendo contra um operador malicioso com root no host).

---

## 5. Interface CLI (`cagebox`)

```text
cagebox run [--preset <name>] [--policy <path>] [--mode staged|live] [--strict-netns] [--allow-degraded-live] [--allow-no-net-enforce] [--allow-audit-only] [--non-interactive] -- <cmd> [args...]
cagebox init [--preset claude|codex|opencode|cursor|agy] [--force] # Gera cagebox.toml no projeto
cagebox doctor [--sweep]                                           # Audita kernel, Landlock ABI, userns/AppArmor, Btrfs/APFS, Seatbelt, stagings órfãos
cagebox status [--session <id>]                                    # Mostra última/especificada sessão, tier, quarentena pendente e último checkpoint
cagebox preset list | show <name>                                  # Inspeciona presets embarcados
cagebox handoff [list | show <id> | approve <id> [--allow-drift] | reject <id>] [--session <id>]
cagebox snapshots [list | diff <step-a> <step-b>] [--session <id>] # Lista checkpoints e diferenças
cagebox rewind <step> [--session <id>] [--dry-run] [--clean-excluded] [--no-pre-rewind]
cagebox log [--session <id>] [--kind net_deny|spiral_alert|mcp_detected|...] [--limit <n>] [--json]
cagebox receipt [<session-id>] [--format markdown|json] [--out <path>]
cagebox receipt verify <receipt.json> [--offline]                  # Verifica integridade do Receipt (fail-closed sem recorder.db)
```

---

## 6. Política Declarativa (`cagebox.toml`), Presets e Regras de Merge

Precedência estrita e sem ambiguidade:
1. **Defaults embutidos** (fail-closed).
2. **Preset do agente** (`presets/<agent>.toml`, embutido via `include_str!`).
3. **Política do projeto** (`./cagebox.toml`).
4. **Flags explícitas de CLI**.

**Semântica Formal de Merge (`preset` + `cagebox.toml`):**
- **Chave omitida** em `cagebox.toml` -> **herda** do preset/default.
- **Array definido** em `cagebox.toml` (ex.: `network.allow_domains = ["api.anthropic.com"]`) -> **substitui** o array do preset (permitindo podar domínios e variáveis).
- **Campos `extra_*`** (ex.: `extra_quarantine_globs`) -> **união aditiva** sobre o preset/default.
- **Invariantes Fail-Closed (`hard_deny_paths`, `deny_vars`, proteção de `**/cagebox.toml`)** -> **sempre união aditiva**; um `cagebox.toml` de projeto **nunca** pode remover negações de segurança fundamentais!

Arquivos de referência: [cagebox.toml](../cagebox.toml), [presets/claude.toml](../presets/claude.toml), [presets/codex.toml](../presets/codex.toml), [presets/opencode.toml](../presets/opencode.toml), [presets/cursor.toml](../presets/cursor.toml), [presets/agy.toml](../presets/agy.toml).

---

## 7. Convenções de Engenharia, Qualidade e CI

- **Gates Obrigatórios por Marco:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- **Exploit-TDD (`EXP-001`–`EXP-078`):** cada crate possui testes unitários + suítes dedicadas `tests/exploit_*.rs` / `tests/e2e_session_lifecycle.rs` cobrindo os **78 vetores** catalogados em [THREAT_MODEL.md](./THREAT_MODEL.md) (incluindo todas as regressões permanentes descobertas nas auditorias Red-Team M0–M3).
- **CI Multi-OS (GitHub Actions):**
  - `ubuntu-latest`: testa **ambos** os modos — default Ubuntu 24.04 (Tier 2: Landlock + seccomp) **e** job com `userns` habilitado (Tier 1: `userns + mount-ns + netns + pidns + SCM_RIGHTS + Landlock + seccomp`).
  - `macos-latest`: valida `cagebox-sandbox-macos` real com `sandbox-exec -f`, bloqueio de `~/.ssh`, firmlink `/System/Volumes/Data`, Mach XPC, `mDNSResponder`, proxy allowlist, Quarentena case-insensitive em APFS e `rewind` APFS.
  - `windows-latest`: valida build, `cagebox-policy`, `cagebox-handoff`, `cagebox-snapshot` e modo honesto `windows-audit` + Job Object.
- **Higiene de Git:** zero arquivos de sessão de agentes, transcrições, chaves ou diretórios `.cagebox` versionados.
