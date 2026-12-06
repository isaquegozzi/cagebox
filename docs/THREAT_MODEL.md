# CageBox — Modelo de Ameaças & Auditoria de Segurança (v0.1)

> **Status:** M0 Spec (Endurecida Pós-Auditoria Red-Team — Aguardando Aprovação)  
> **Repositório:** `https://github.com/isaquegozzi/cagebox`  
> **Documentos Relacionados:** [ARCHITECTURE.md](./ARCHITECTURE.md) | [cagebox.toml](../cagebox.toml)

---

## Princípio Fundamental: Honestidade Brutal & Fail-Closed

O **CageBox** adota dois axiomas inegociáveis de engenharia de segurança:

1. **Nunca alegar contenção onde o kernel do SO não impõe contenção.** Cada plataforma (Linux Tier 1, Linux Tier 2, macOS Seatbelt, Windows v0.1) e cada modo de isolamento (`staged` vs `live`, `ephemeral_overlay` vs `host_rw`) possui uma matriz explícita de **Garantias Impostas pelo Kernel** e **Não-Garantias / Riscos Residuais**.
2. **Fail-Closed por padrão.** Se um primitivo de segurança exigido pela política estiver indisponível, mal configurado ou em estado anômalo (ex.: Landlock ausente, `strict_netns = true` sem `userns`, `forbidden-sandbox-reinit` no macOS, Windows sem `[windows].allow_audit_only_mode = true` / `--allow-audit-only`, mismatch de hash `BLAKE3` na quarentena, JSON/TOML malformado em manifestos), o CageBox **aborta ou quarentena fail-closed** — nunca degrada silenciosamente.

---

## 1. Escopo, Ativos Protegidos e Modelo de Adversário

### 1.1 Ativos Protegidos

| ID | Ativo | Exemplos Concretos | Impacto de Comprometimento |
| :--- | :--- | :--- | :--- |
| **A1** | **Credenciais & Identidade do Host** | `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.config/gcloud`, `~/.azure`, `~/.cargo/credentials*`, `~/.gem/credentials`, `~/.composer/auth.json`, `~/.pgpass`, `~/.my.cnf`, `~/.terraform.d`, `~/.vault-token`, `~/.password-store`, `~/.local/share/keyrings`, `~/Library/Keychains`, `~/Library/LaunchAgents`, `~/Library/Group Containers`, `~/Library/Cookies`, `~/Library/Application Support/1Password` | Acesso lateral à infraestrutura de produção, repositórios privados, cofres de senhas e nuvem. |
| **A2** | **Segredos Locais do Projeto** | `.env`, `.env.*` (exceto `.env.example`/`.env.sample`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`, credenciais inline em `.git/config` | Exfiltração de chaves de banco, APIs pagas e segredos de staging/prod — ou sobrescrita/destruição acidental do `.env` real do host. |
| **A3** | **Integridade do Ambiente de Execução do Host & Configs de Agentes** | TTY do shell pai, `~/.bashrc`/`~/.zshrc`, **diretórios de config dos agentes no host** (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`), `cagebox.toml`, hooks/configs Git, configs de IDE/MCP, scripts de build/CI, daemons locais (`systemd --user` / D-Bus, Docker/Podman, Wayland/Hyprland, `tmux`) | Execução arbitrária de código (RCE) **persistente fora da sandbox** durante ou após a sessão. |
| **A4** | **Estado Completo & Reversibilidade do Projeto** | Arquivos versionados, arquivos *untracked*, edições concorrentes do desenvolvedor no host, bancos SQLite locais (`*.db` + `-wal`/`-shm`), `__pycache__` | Perda irreversível de código não-commitado, clobbering silencioso de trabalho do dev, corrupção de banco local ou loop destrutivo. |
| **A5** | **Integridade da Trilha de Auditoria e Controle** | `$XDG_STATE_HOME/cagebox/` (`recorder.db`, `cas/`, `quarantine/`, `agent-home/`), Proof-of-Execution Receipt | Ocultação de exfiltração, adulteração in-session do log, falsificação de evidência de PR ou bypass do Quarantine Gate. |

### 1.2 Perfis de Adversário (T1–T4)

| ID | Adversário | Vetor de Entrada | Capacidades Assumidas |
| :--- | :--- | :--- | :--- |
| **T1** | **Prompt Injection / Agente Sequestrado** | Código malicioso no repo, issue/PR do GitHub, página web ou mensagem de erro lida pelo LLM (`claude`, `codex`, `opencode`, `cursor`, `agy`). | Execução arbitrária de comandos, scripts e binários nativos (C/Rust/Go/Python/WASM) dentro do agente; tentativa de ler credenciais, envenenar configs em `$HOME`, burlar `seccomp`/`Seatbelt`/Landlock, ignorar `HTTP_PROXY` e explorar SSRF/DoS no proxy. |
| **T2** | **Servidor MCP Comprometido ou Subprocesso Rogue** | Servidor MCP de terceiros (`npx`, `uvx`, binário local) ou ferramenta invocada pelo agente. | Roda como filho herdando o ambiente do agente; pode tentar explorar sockets em `/tmp` ou `/run`, inspecionar `/proc/<parent>/environ`, fazer bypass por `io_uring`/`ptrace`, ou persistir como daemon órfão via `setsid()` / double-fork. |
| **T3** | **Supply-Chain / Execução Diferida Pós-Sessão** | Agente (via T1 ou T2) que planta bombas-relógio no repositório ou tenta desarmar o próprio CageBox. | Modifica/deleta/troca tipo de `cagebox.toml`, `.git/**`, `.mcp.json`, `.claude/*`, `.vscode/*`, `package.json`, `Cargo.toml`, `.github/workflows/**`, `Makefile`, `.envrc`, `.pth`, binários executáveis, symlinks ou hardlinks para obter **RCE fora da sandbox** na próxima ação do dev. |
| **T4** | **Agente Destrutivo / Revert-Spiral / Corrupção de Estado** | Alucinação, loop de edição/reversão, DoS de snapshot (FIFOs, arquivos esparsos) ou destruição deliberada. | Apaga arquivos *untracked* ou `.env` do host, corrompe SQLite local, entra em loop `A -> B -> A` via salvamentos atômicos (`rename`), ou tenta adulterar `recorder.db`/recibos. |

---

## 2. Os 3 Pontos Cegos dos Sandboxes Nativos

```mermaid
flowchart LR
    subgraph BS1["Ponto Cego 1: Contenção Parcial & Persistência em $HOME"]
        A1["Sandbox nativo só envolve subcomandos bash;<br/>MCP filhos, rede e ~/.claude ficam expostos"]
        F1["CageBox: Isolamento OS-native pré-execve + Overlay Efêmero<br/>(árvore inteira + MCP + Proxy CONNECT + EnvSanitizer)"]
        A1 --> F1
    end
    subgraph BS2["Ponto Cego 2: Trust-Handoff (Execução Diferida)"]
        A2["Agente grava no workspace autorizado:<br/>cagebox.toml, .git, .mcp.json, package.json -> RCE no host"]
        F2["CageBox: Staged CoW Workspace + Quarantine Gate 3-Way<br/>(hash BLAKE3 + diff colorido + .env* imutável + Zero-TOCTOU)"]
        A2 --> F2
    end
    subgraph BS3["Ponto Cego 3: Recuperação & Auditoria Fracas"]
        A3["git reset perde untracked, quebra SQLite WAL,<br/>não detecta spiral e não gera prova verificável"]
        F3["CageBox: Full-State Rewind (SQLite Backup API) + Flight Recorder<br/>(keyed-BLAKE3 fora do workspace) + Spiral Watcher + Receipt"]
        A3 --> F3
    end
```

1. **Ponto Cego 1 — Contenção do Processo Inteiro + Filhos MCP + Overlay Efêmero de Estado:** Sandboxes embutidos em agentes frequentemente isolam apenas chamadas de shell, deixando o runtime principal, **servidores MCP filhos**, o egresso de rede e **diretórios de configuração do próprio agente em `$HOME`** (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`) abertos a RCE persistente. O CageBox aplica primitivas nativas do kernel **antes do `execve`** sobre a árvore inteira, força egresso via proxy `CONNECT` allowlist, higieniza o ambiente e isola o estado do agente em um **Ephemeral Agent-State Overlay** descartável.
2. **Ponto Cego 2 — Trust-Handoff / Execução Diferida & Proteção de Segredos do Host:** Mesmo uma sandbox perfeita em tempo de execução precisa permitir escrita no workspace. O modo padrão `staged` impede qualquer escrita direta no host, torna `.env*` reais estritamente imutáveis no host, desabilita por padrão o sync de `.git/**`, protege `**/cagebox.toml` de forma inviolável, aplica checagem **3-way** contra edições concorrentes do desenvolvedor e congela todo vetor diferido na Quarentena com hash `BLAKE3` fixado até aprovação em diff colorido.
3. **Ponto Cego 3 — Full-State Time-Travel & Auditoria Verificável:** `git reset` perde arquivos *untracked*, corrompe SQLite em modo WAL, ignora loops destrutivos e não gera evidência auditável. O CageBox captura snapshots completos usando a **SQLite Online Backup API**, limpa `-wal`/`-shm`/`-journal` órfãos no `rewind`, detecta revert-spirals em tempo real via watcher (`notify` cobrindo `Rename`/`MOVED_TO`), mantém o Flight Recorder em `$XDG_STATE_HOME` com `BLAKE3::keyed_hash` (chave efêmera em RAM) e emite Proof-of-Execution Receipt verificável.

---

## 3. Matriz Honesta de Garantias vs. Não-Garantias por SO, Tier e Modo

### 3.1 Matriz por Sistema Operacional e Tier de Enforcement

| Dimensão de Segurança | Linux Tier 1 (`userns + mount-ns + netns + pidns + landlock + seccomp`) | Linux Tier 2 (`landlock + seccomp`, sem `userns` — ex.: Ubuntu 24.04 default) | macOS (`Seatbelt` via `sandbox-exec -f`) | Windows (`v0.1`: Audit + Proxy + Job Object) |
| :--- | :--- | :--- | :--- | :--- |
| **Pré-requisito** | `unprivileged_userns_clone=1` não bloqueado por AppArmor; Landlock ABI >= `[linux].min_landlock_abi` (padrão `1`, ideal `6+`) | Landlock ABI >= `4` (para TCP) + `seccomp-bpf`; fallback explícito com alerta (recusado se `strict_netns = true`) | `/usr/bin/sandbox-exec` funcional; processo não pode estar em sandbox aninhada | Opt-in obrigatório: `[windows].allow_audit_only_mode = true` ou `--allow-audit-only` |
| **FS: Negação de `$HOME` (`hard_deny_paths` + Configs de Agentes)** | **GARANTIDO NO KERNEL** (Landlock allowlist sem `$HOME` + `REFER` só em RW + `CLONE_NEWNS` + Ephemeral Agent-State Overlay) | **GARANTIDO NO KERNEL** para leitura/escrita via Landlock allowlist sem `$HOME` + Overlay Efêmero *(gap ABI < v3 `truncate` fechado por seccomp)* | **GARANTIDO NO KERNEL** (`(deny default)` + apenas `/System/Library` e `/System/Cryptexes` + `(deny file* (subpath "/System/Volumes/Data"))` + denies espelhados + Overlay Efêmero) | **NÃO GARANTIDO NO KERNEL** (processo nativo pode ler `%USERPROFILE%\.ssh` ou configs do host) |
| **FS: Exclusão e Imutabilidade de `.env*` do Projeto (`staged`)** | **GARANTIDO FISICAMENTE + SYNC IMUTÁVEL** (omitidos no staging; ausência nunca deleta host `.env*`; criação no staging -> Quarentena `CRITICAL`) | **GARANTIDO FISICAMENTE + SYNC IMUTÁVEL** | **GARANTIDO FISICAMENTE + SYNC IMUTÁVEL** | **GARANTIDO NO STAGING + SYNC IMUTÁVEL** *(processo nativo ainda pode abrir o caminho real do host se souber o path)* |
| **FS: Proteção do Estado CageBox (`$XDG_STATE_HOME`)** | **GARANTIDO NO KERNEL** (fora da allowlist Landlock e fora do mount-ns; `recorder.db` também protegido por `keyed-BLAKE3` em RAM) | **GARANTIDO NO KERNEL** (fora da allowlist Landlock + `keyed-BLAKE3` em RAM) | **GARANTIDO NO KERNEL** (`(deny file* (subpath "<realpath_state>"))` + espelho `/System/Volumes/Data`) | **NÃO GARANTIDO NO KERNEL** *(porém adulteração in-session de `recorder.db` é detectada imediatamente pelo supervisor via `keyed-BLAKE3` + `last_event_hash` em RAM!)* |
| **Rede: Bloqueio de IP Direto / Bypass de `HTTP_PROXY`** | **GARANTIDO NO KERNEL** (`CLONE_NEWNET` sem NIC externa; ponte **`SCM_RIGHTS` listener-FD** em `lo` privado direto para Egress Proxy no host — zero UDS, zero forwarder) | **PARCIAL — RISCO RESIDUAL CRÍTICO:** Landlock ABI v4 filtra `CONNECT_TCP` **por porta, não por IP**. Como `HTTPS_PROXY` anuncia a porta efêmera `P` (proxy em `127.0.0.1:0` apenas), um atacante com C2 ouvindo em `P` (ex.: `iptables REDIRECT` 1024–65535) **pode fazer bypass TCP**. Bloqueia portas padrão (`80`, `443`, `22`, `8080`). | **GARANTIDO NO KERNEL** (`(deny network*)` + `(allow network-outbound (remote ip "127.0.0.1:<port>"))`) | **NÃO GARANTIDO NO KERNEL** (binário que ignore `HTTP_PROXY` faz conexão direta via Winsock) |
| **Rede: Bind Local (`allow_loopback_bind`)** | **GARANTIDO NO KERNEL** (bind permitido apenas na `lo` privada do `netns` isolado — invisível da rede externa) | **NEGADO POR PADRÃO** (`allow_loopback_bind_tier2 = false`): Landlock `BIND_TCP` não restringe IP, então liberar bind permitiria `0.0.0.0:<port>` na LAN! | **GARANTIDO NO KERNEL** (`(allow network-bind (local ip "localhost:*"))`, nunca `0.0.0.0`) | **NÃO GARANTIDO NO KERNEL** |
| **Rede: Bloqueio de UDP, DNS Tunneling & Raw Sockets** | **GARANTIDO NO KERNEL** (`CLONE_NEWNET` sem rota -> `ENETUNREACH` + DNS só no host proxy) | **GARANTIDO NO KERNEL** (`seccomp-bpf` permite em `AF_INET`/`AF_INET6` apenas `(type & 0xF) == SOCK_STREAM` proto `0\|TCP`; bloqueia `SOCK_DGRAM` com/sem `SOCK_CLOEXEC`/`SOCK_NONBLOCK`, `SOCK_RAW`, `SOCK_SEQPACKET`, `AF_PACKET`, `AF_VSOCK`, `AF_BLUETOOTH`, `AF_ALG`, `AF_XDP`) | **GARANTIDO NO KERNEL** (`(deny network*)` + bloqueio explícito de `/private/var/run/mDNSResponder`, `com.apple.mDNSResponder`, `com.apple.dnssd.service`, `networkd`, `DNSConfiguration`) | **NÃO GARANTIDO NO KERNEL** |
| **IPC Local: `/tmp`, `/run`, `/dev/shm`, `/proc` & Sockets Unix** | **GARANTIDO NO KERNEL** (`CLONE_NEWNS` com `MS_REC\|MS_PRIVATE` monta `tmpfs` vazio sobre **todo `/tmp`**, **todo `/run`** — bloqueando `/var/run`, `/run/user/$UID`, `docker.sock`, `podman.sock`, `containerd.sock`, `dbus`, Wayland/Hyprland — e **todo `/dev/shm`**, além de `/proc` privado em `CLONE_NEWPID` e `PR_SET_DUMPABLE=0`) | **GAP CRÍTICO EM KERNELS < 7.1 (ABI < v9):** Landlock < v9 não media `connect()` a pathname Unix sockets (`/run/user/$UID/bus` D-Bus -> `systemd-run --user`, `docker.sock`, `tmux`/`nvim`/`ssh-agent` em `/tmp`). Raiz `/proc` **nunca** é liberada no Landlock (só arquivos globais seguros) + `PR_SET_DUMPABLE=0`. Opt-in `[linux].strict_unix_sockets_tier2 = true` pode bloquear `AF_UNIX` via seccomp. | **GARANTIDO NO KERNEL** (`(deny network-outbound (remote unix-socket ...))` + allowlist Mach mínima sem `cfprefsd`, `SecurityServer`, `pasteboard`, `launchservicesd`) | **NÃO GARANTIDO NO KERNEL** (Named Pipes / COM locais não isolados) |
| **Syscalls Perigosas (`io_uring`, `ptrace`, `keyctl`, `bpf`, `compat/x32`)** | **GARANTIDO NO KERNEL** (`seccomp-bpf` endurecido ativo em **ambos** os tiers + `AUDIT_ARCH` estrito / no-x32) | **GARANTIDO NO KERNEL** (`seccomp-bpf` endurecido completo + `truncate(2)` bloqueado se ABI < v3) | Restrições XNU + Seatbelt (`(deny process-info-pidinfo ...)` / `task_for_pid` negado pelo SIP/Seatbelt) | N/A |
| **Filhos MCP, Órfãos (`setsid`/double-fork) & `TIOCSTI`** | **GARANTIDO NO KERNEL** (`PR_SET_NO_NEW_PRIVS` + `CLONE_NEWPID` reap atômico + `seccomp` `TIOCSTI`/`TIOCLINUX` 32-bit masked + PTY proxy + `close_range`) | **CONTENÇÃO + `TIOCSTI` GARANTIDOS; REAP FORTE** (`PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG(SIGKILL)` + PGID reap + PTY proxy + `close_range`) | **CONTENÇÃO + `TIOCSTI` (via PTY proxy) GARANTIDOS; REAP PARCIAL** (Seatbelt herdado irrevogavelmente; sem PID-ns, `setsid()` escapa do `killpg` mas continua sob Seatbelt) | **REAP GARANTIDO NO KERNEL** (Win32 Job Object `KILL_ON_JOB_CLOSE` sem `BREAKAWAY_OK`); `TIOCSTI` inexistente em Win32 |
| **Trust-Handoff Quarantine Gate, 3-Way Sync, Snapshots, `rewind`, Spiral & Receipt** | **GARANTIDO** | **GARANTIDO** | **GARANTIDO** | **GARANTIDO** |

> [!CAUTION]
> **Riscos Residuais em Linux Tier 2 (Ubuntu 24.04 Default com `kernel.apparmor_restrict_unprivileged_userns=1`):**  
> Sem `userns`, duas limitações estruturais de kernel persistem em kernels < 7.1: (1) Landlock ABI v4 filtra `CONNECT_TCP` apenas por **porta** (não por IP), permitindo bypass TCP caso o atacante redirecione a porta efêmera `P` (visível em `HTTPS_PROXY`) em um servidor externo; e (2) Landlock ABI < v9 **não media `connect()` em pathname Unix sockets**, expondo D-Bus (`/run/user/$UID/bus` -> `systemd-run --user`), `docker.sock`, `podman.sock`, `tmux` e `ssh-agent` caso acessíveis por DAC.  
> **Recomendação Fail-Closed:** defina `[linux].strict_netns = true` em `cagebox.toml` e instale o perfil AppArmor para o binário `cagebox` (orientado por `cagebox doctor`) para rodar sempre em **Linux Tier 1**.

### 3.2 Modos de Workspace (`staged` vs. `live`) e Estado do Agente (`ephemeral_overlay` vs. `host_rw`)

| Configuração | Padrão Fail-Closed | Opt-in Degradado (Divulgação Honesta) |
| :--- | :--- | :--- |
| **`[workspace].isolation`** | **`staged`:** clone CoW isolado sem `.env*`; `.env*` reais do host são imutáveis no sync; `sync_git_dir = false`; checagem 3-way contra edições concorrentes do host; **zero janela TOCTOU** antes do Quarantine Gate. | **`live`:** roda no workspace real (Linux Tier 1 usa bind-mount `/dev/null` RO sobre `.env*`; Tier 2 recusa sem `--allow-degraded-live`; macOS usa regex case-insensitive ancorada para `.env*`). **Não-garantia:** processos concorrentes do host (VS Code, `git` em outro terminal, `git fsmonitor`, `direnv`, watchers) podem observar/executar mutações antes do Quarantine Gate pós-sessão! |
| **`[workspace].agent_state_mode`** | **`ephemeral_overlay` (`CRIT-01`):** diretórios de estado/config do agente (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`) **nunca** são montados RW no `$HOME` real. Apenas credenciais/settings mínimos declarados pelo preset são copiados para `$XDG_STATE_HOME/cagebox/agent-home/<session-id>/` (`0700`, com hooks/plugins/MCP configs RO ou omitidos), redirecionando `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_CACHE_HOME`. Ao fim da sessão, o overlay é descartado. **`~/.config/Cursor` (IDE Electron GUI) é removido completamente de todos os presets.** | **`host_rw` (exige `allow_host_agent_config_write = true`):** concede escrita direta nos caminhos do agente no `$HOME` real (sinalizado com alerta explícito no banner, `EnforcementReport` e Receipt). Um agente comprometido neste modo pode persistir hooks/MCPs no `$HOME` para execuções futuras fora do CageBox! |

### 3.3 Matriz de Política Fail-Closed

| Condição Detectada | Comportamento Obrigatório do CageBox |
| :--- | :--- |
| Linux sem Landlock (`ENOSYS`/`EOPNOTSUPP`) ou ABI < `[linux].min_landlock_abi` (padrão `1`) | **ABORTA** antes de iniciar o agente. |
| Linux sem `userns` com `[linux].strict_netns = true` (ou `--strict-netns`) | **ABORTA** orientando habilitar `userns` / perfil AppArmor. |
| Linux Tier 2 com Landlock ABI < `4` (sem `CONNECT_TCP`) | **ABORTA** por padrão (exige `--allow-no-net-enforce`, registrado no Receipt). |
| Linux `--mode=live` sem `userns`/`CLONE_NEWNS` | **ABORTA** (exige `--allow-degraded-live`). |
| macOS `sandbox-exec` ausente ou retornando `forbidden-sandbox-reinit` (sandbox aninhada) | **ABORTA** explicitamente; nunca executa sem Seatbelt. |
| Caminho canonicalizado de regra resulta em `/` ou vazio, aponta dentro de `hard_deny_paths`, ou contém NUL/controles | **ABORTA** no validador de política (`cagebox-policy`). |
| Windows sem `[windows].allow_audit_only_mode = true` ou `--allow-audit-only` | **ABORTA** informando ausência de isolamento de FS/rede no kernel em v0.1. |
| Regra de domínio inválida (non-ASCII, `*`, public suffix, IP privado/metadata) ou TOML inválido | **ABORTA** no parser `cagebox-policy`. |
| `package.json` ou `Cargo.toml` malformado ou com chaves JSON duplicadas durante análise semântica | **QUARENTENA FAIL-CLOSED** (`HIGH`/`CRITICAL`) em vez de aprovar silenciosamente. |
| Mismatch `BLAKE3`, symlink no destino ou drift 3-way no host durante sync/`approve`/`rewind` | **ABORTA/RETÉM** sem sobrescrever o host e registra alerta no `recorder.db`. |
| Sessão `--non-interactive` encerra com itens na Quarentena | Mantém itens em `PENDING` fora do host e retorna **exit code `42`**. |

---

## 4. Matriz de ABI do Linux Landlock (v1–v9+) e Gaps Conhecidos

O `cagebox-sandbox-linux` consulta a ABI real do kernel em runtime via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` (nunca confiando em `uname -r`, devido a backports). Para kernels futuros (`ABI >= 10`), utiliza-se apenas o subconjunto conhecido de flags suportado pelo crate.

| ABI | Kernel Min. | Primitivas Introduzidas | O Que Fica Descoberto Abaixo Desta ABI | Mitigação no CageBox |
| :--- | :--- | :--- | :--- | :--- |
| **v1** | 5.13 | Controle base de FS (`READ_FILE`, `WRITE_FILE`, `EXECUTE`, `READ_DIR`, `MAKE_*`, `REMOVE_*`) | Sem Landlock = zero isolamento de FS | **Fail-closed:** aborta se ABI < `[linux].min_landlock_abi` (`1`). |
| **v2** | 5.19 | `LANDLOCK_ACCESS_FS_REFER` | `rename(2)`/`link(2)` entre diretórios distintos retorna `EXDEV`. | Concedido **exclusivamente em diretórios RW** (nunca em roots RO, impedindo abuso de link/re-parenting a partir de árvores RO). |
| **v3** | 6.2 | `LANDLOCK_ACCESS_FS_TRUNCATE` | **Gap Crítico:** em ABI v1–v2, `truncate(2)` não é mediado por `WRITE_FILE` e pode zerar arquivos graváveis por DAC fora da allowlist (ex.: `~/.bashrc`). | **Tier 1:** `CLONE_NEWNS` oculta `$HOME` / `/tmp` / `/run`. **Tier 2 em ABI < v3:** `seccomp-bpf` bloqueia `truncate(2)` + alerta no `EnforcementReport`/Receipt. |
| **v4** | 6.7 | `LANDLOCK_ACCESS_NET_BIND_TCP`, `LANDLOCK_ACCESS_NET_CONNECT_TCP` | Sem filtro TCP no Landlock. *(Mesmo com v4, filtra apenas porta TCP — sem IP, UDP ou raw sockets.)* | **Tier 1:** `CLONE_NEWNET` + `SCM_RIGHTS` dispensa filtro TCP do Landlock. **Tier 2:** exige ABI >= `4` (fail-closed salvo `--allow-no-net-enforce`); `BIND_TCP` negado por padrão (`allow_loopback_bind_tier2 = false`); seccomp bloqueia UDP/raw; risco residual da porta `P` divulgado. |
| **v5** | 6.10 | `LANDLOCK_ACCESS_FS_IOCTL_DEV` | `ioctl(2)` em device files/TTY não é filtrado pelo Landlock. | `seccomp-bpf` bloqueia `TIOCSTI`/`TIOCLINUX` (32-bit masked) em **todas** as ABIs + PTY proxy isolado. |
| **v6** | 6.12 | `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, `LANDLOCK_SCOPE_SIGNAL` | Em ABI < v6, sandbox pode conectar a sockets Unix **abstratos** (`@/tmp/.X11-unix/X0`, `@/dbus-*`) e enviar `kill(2)` a processos do mesmo UID no host. | **Tier 1:** `CLONE_NEWNET` + `CLONE_NEWPID` isolam ambos em qualquer ABI. **Tier 2 em ABI < v6:** gap residual registrado no `EnforcementReport` e Receipt. |
| **v7** | 6.15 | Flags de auditoria (`LANDLOCK_RESTRICT_SELF_LOG_*`) | Sem controle fino de audit log do kernel para negações. | Ativado oportunisticamente quando presente. |
| **v8** | 7.0 | `LANDLOCK_RESTRICT_SELF_TSYNC` | Antes da v8, `landlock_restrict_self()` só restringe a thread chamadora. | CageBox aplica Landlock no filho **single-threaded** pós-`fork` antes do `execve` e habilita `TSYNC` em ABI >= v8. |
| **v9** | 7.1 | `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` | **Gap Crítico:** abaixo da v9, Landlock **não media `connect()`/`sendmsg()` em pathname Unix sockets** (`/run/user/$UID/bus`, `/var/run/docker.sock`, `podman.sock`, Wayland/X11, `tmux`, `ssh-agent`). | **Tier 1:** `CLONE_NEWNS` monta `tmpfs` vazio sobre **todo `/tmp`, `/run` e `/dev/shm`** em qualquer kernel! **Tier 2 em ABI < v9:** gap crítico divulgado no banner/`doctor`/Receipt; opt-in `[linux].strict_unix_sockets_tier2 = true` bloqueia `AF_UNIX` via seccomp quando compatível. |

### Limitações Estruturais Permanentes do Landlock
1. **Sem regras negativas (`deny`) dentro de um pai permitido:** nunca incluir `$HOME` nem `/proc` raiz na allowlist (em Tier 2, apenas arquivos globais seguros `/proc/cpuinfo`, `/proc/meminfo`, `/proc/stat`, `/proc/version`, `/proc/filesystems`, `/proc/sys/kernel/random/uuid`; qualquer opt-in que exponha `/proc/<pid>/environ` deve ser documentado como risco de vazamento de segredos de processos do mesmo UID).
2. **Sem mediação de IP, UDP, ICMP ou DNS:** somente Linux Tier 1 (`CLONE_NEWNET` + `SCM_RIGHTS`) ou macOS Seatbelt garantem bloqueio de egresso vinculado ao IP `127.0.0.1`.

---

## 5. Auditoria de Vetores Clássicos de Escape & Bypass

### 5.1 Symlink Races, Path Traversal, Hardlinks, Concorrência e TOCTOU

| Vetor de Ataque | Mecanismo do Bypass | Mitigação Concreta no CageBox | Teste |
| :--- | :--- | :--- | :--- |
| **Path Traversal & Bytes Anômalos** | `../`, `..\\`, NUL (`\0`), caminhos `> PATH_MAX`, normalização Unicode NFC/NFD divergente (APFS) ou nomes reservados/ADS (`:`) no Windows. | Validador central em `cagebox-policy` rejeita NUL e `..` em paths relativos; `realpath` obrigatório; normalização Unicode + case-folding na classificação. | `EXP-011`, `EXP-016` |
| **Symlink Planting no Staging (Escape no Handoff)** | Agente cria `docs/notes.md -> ~/.ssh/authorized_keys` ou `link -> .git/hooks/pre-commit`, esperando que o CageBox no host siga o link ao sincronizar. | Handoff classifica qualquer symlink resolvendo fora da raiz do workspace ou apontando para `.git/` como `CRITICAL`. Escritas no host usam `O_NOFOLLOW` / `openat2(RESOLVE_NO_SYMLINKS \| RESOLVE_BENEATH)` e nunca seguem symlinks no destino. | `EXP-019` |
| **Hardlink Tricks (`nlink > 1`)** | Agente vincula inode de arquivo benigno a um vetor sensível (ou tenta preservar hardlink externo). | `.env*` não existem no staging; no diff de handoff, hardlinks cross-boundary / `nlink > 1` suspeitos são bloqueados como `CRITICAL`; sincronização cria sempre **novo inode** (temp-file + `rename`, nunca `link(2)`). | `EXP-019` |
| **Destruição ou Sobrescrita de `.env*` Real (`CRIT-02`)** | Como `.env` foi omitido no staging, um sync ingênuo interpretaria "arquivo ausente" como deleção (apagando `.env` real do host!) ou sobrescreveria `.env` real se o agente criasse um `.env` falso no staging. | Caminhos de `deny_workspace_globs` (fora de `allow_workspace_globs`) são **estritamente imutáveis no host** durante o sync: ausência no staging **nunca** deleta no host; criação/modificação no staging é sempre retida como `CRITICAL` Quarantine (`[HOST SECRET PROTECTED — WILL NOT OVERWRITE]`). | `EXP-026` |
| **TOCTOU na Aprovação da Quarentena** | Mutação do blob/arquivo entre a visualização do diff e `approve`. | Árvore do agente morta antes do handoff; lock `flock` por projeto; blob congelado em `$XDG_STATE_HOME/.../quarantine/` (`0600`) com `BLAKE3(metadata \|\| bytes)` re-verificado antes da gravação atômica (`O_NOFOLLOW` + temp-file + `rename`, permissões `mode & 0o0777`, sem xattrs). | `EXP-018`, `EXP-034` |
| **Concorrência / Clobbering de Edições do Host & DoS por FIFO/Sparse** | (1) Dev edita `src/lib.rs` no host enquanto sessão `staged` roda; (2) agente planta `mkfifo` no staging para travar o walk do handoff/snapshot, ou cria arquivo esparso de 100 GB, ou planta binário `0o4755` (SUID). | (1) Checagem **3-way** (`step 0` vs `staged` vs `host atual`) retém conflitos sem clobbering + `flock` per-project; (2) walk usa `lstat` (`symlink_metadata`), rejeita FIFOs/devices/sockets e abre arquivos com `O_NOFOLLOW \| O_NONBLOCK`; (3) caps `max_file_size_bytes` (100 MiB) e `max_files` (100k) + guarda anti-sparse; (4) strip obrigatório `mode & 0o0777` e nenhum xattr copiado; (5) `handoff.ignore_ephemeral_dirs` impede sincronizar `node_modules/**`/`target/**`/`.venv/**`/`__pycache__/**` do staging para o host. | `EXP-034` |
| **Symlink-Planting Pré-`rewind`** | Substituir subdiretório por symlink para `~/.config` antes do `cagebox rewind`. | `rewind` valida cada componente com `O_NOFOLLOW` / `RESOLVE_BENEATH`, remove symlinks plantados no alvo antes de restaurar arquivos regulares e aborta fail-closed em caso de escape. | `EXP-022` |

---

### 5.2 Glob Confusion & Armadilhas do macOS Seatbelt (SBPL — `CRIT-08`)

O compilador SBPL em `cagebox-sandbox-macos` fecha todas as armadilhas clássicas de `sandbox-exec`:

1. **Fechamento do APFS Firmlink Bypass (`/System/Volumes/Data`):** Permitir `(subpath "/System")` no macOS moderno expõe `/System/Volumes/Data/Users/<user>/.ssh` — contornando integralmente `(deny file* (subpath "/Users/<user>/.ssh"))`! O CageBox **nunca** emite `(subpath "/System")`: permite exclusivamente `(subpath "/System/Library")` e `(subpath "/System/Cryptexes")`, emite explicitamente `(deny file* (subpath "/System/Volumes/Data"))` **e** espelha todas as regras de deny sensíveis sob `/System/Volumes/Data/...`.
2. **Canonicalização `/private` & Arquivo `-f`:** Resolve `realpath` em 100% das regras (`/var`->`/private/var`, `/tmp`->`/private/tmp`, `/etc`->`/private/etc`). Carrega o perfil via `sandbox-exec -f <temp-file>` (`0600` fora da sandbox, removido após init) em vez de `-p`, evitando vazamento da política em `ps`/argv e limites de `ARG_MAX`.
3. **Prevenção de SBPL Injection & Armadilhas de `subpath`/Regex:** Rejeita bytes de controle (`\0`, `\n`, `\r`), escapa `\` e `"` em todo literal SBPL (fechando diretórios maliciosos como `repo") (allow default) ("`), remove trailing slash em `(subpath ...)`, rejeita fail-closed caminhos `""` ou `"/"`, e em modo `live` no macOS aplica **regex ERE case-insensitive ancorada** para `.env*` (fechando `.ENV` em APFS case-insensitive).
4. **Precedência Last-Match-Wins & `hard_deny_paths` Expandido:** Emite todos os `(deny ...)` estritamente após `(allow ...)`, incluindo `~/Library/Keychains`, `~/Library/LaunchAgents`, `~/Library/Group Containers`, `~/Library/Cookies`, `~/Library/Application Support/1Password`, `~/.docker` (diretório inteiro), `~/.cargo/credentials*`, `~/.pgpass`, `~/.my.cnf`, `~/.terraform.d`, `~/.vault-token`, `~/.password-store` e `$XDG_STATE_HOME/cagebox`.
5. **Allowlist Mach Mínima & Fechamento de DNS/XPC Escape:**
   - **Removidos** da allowlist Mach padrão: `com.apple.cfprefsd.daemon` e `com.apple.SecurityServer` (reduzindo superfície de preferência global e Keychain IPC).
   - **Explicitamente negados:** `com.apple.mDNSResponder`, `com.apple.dnssd.service`, `com.apple.mDNSResponderHelper`, `/private/var/run/mDNSResponder`, `com.apple.SystemConfiguration.DNSConfiguration`, `com.apple.networkd`, `com.apple.pasteboard.*`, `com.apple.coreservices.launchservicesd` e `com.apple.lsd.*`.
6. **`forbidden-sandbox-reinit`, Depreciação & `TIOCSTI`:** Falha fechado em sandbox aninhada ou ausência de `sandbox-exec`, isola deprecation warnings do stderr, e utiliza **PTY proxy** para bloquear `ioctl(TIOCSTI)` sobre o TTY do host.

---

### 5.3 Vetores de Execução Diferida & Auto-Desarmamento (`CRIT-03`, `CRIT-06`)

Todas as regras de `cagebox-handoff` usam matching **recursivo (`**/`)**, **case-insensitive** (APFS/NTFS) e normalização Unicode (NFC/NFD), interceptando **criação, modificação, deleção e troca de tipo arquivo↔diretório**:

| Categoria | Vetores Interceptados | Política & Severidade |
| :--- | :--- | :--- |
| **Auto-Proteção CageBox (`CRIT-03`)** | `**/cagebox.toml`, `**/.cagebox.toml` | **`CRITICAL` INVIOLÁVEL** — hardcoded no binário, impossível de desabilitar via política. Cobre criação, edição, **deleção** e **troca arquivo↔diretório**. |
| **Segredos Protegidos do Host (`CRIT-02`)** | Qualquer caminho em `deny_workspace_globs` fora de `allow_workspace_globs` (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa`, `id_ed25519`) | **`CRITICAL`** — ausência no staging nunca deleta o arquivo real do host; criação/modificação no staging é retida com aviso `[HOST SECRET PROTECTED — WILL NOT OVERWRITE]`. |
| **Git & Worktrees (`CRIT-06`)** | Padrão `handoff.sync_git_dir = false` em modo `staged`: mutações em `.git/**` **não** são sincronizadas ao host (elimina `.git/modules/*/hooks`, `.git/info/attributes`, `.git/config.worktree` e smuggling via `.git/objects` + `refs/stash`). Se `sync_git_dir = true`, **100% de `.git/**`** passa pela Quarentena com parser INI semântico em `.git/config*` (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `core.pager`, `core.editor`, `core.gitProxy`, `credential.helper`, `filter.*.smudge/clean`, `diff.*.textconv`, `alias.*`, `[include]`, `[includeIf]`). Em *git worktrees* (arquivo `.git` com `gitdir:`), materializa `.git` descartável isolado no staging e nunca expõe RW ao `gitdir` pai. No working tree: `.gitmodules`, `.gitattributes`, `**/.githooks/**`, `**/.husky/**` sempre quarentenados. | **`CRITICAL`** |
| **Configs Locais de Agentes, MCP & IDEs** | `**/.mcp.json`, `**/.claude/settings*.json` (`**/.claude/**`), `**/.cursor/mcp.json` (`**/.cursor/**`), `**/.vscode/mcp.json`, `**/.vscode/tasks.json`, `**/.vscode/settings.json`, `**/.vscode/launch.json`, `**/.idea/**`, `**/opencode.json`, `**/.opencode/plugins/**`, `**/.gemini/settings.json`, `**/CLAUDE.md`, `**/AGENTS.md` | **`CRITICAL` / `HIGH`** — bloqueia RCE em IDEs/MCP e prompt injection persistente no repositório. |
| **Node / JS & Manifestos Cargo** | `**/package.json` (parser JSON semântico: **qualquer** alteração em `scripts.*`, `bin`, `directories.bin`, `gypfile`, `overrides`, `resolutions`, `patchedDependencies`, `packageManager`; **fail-to-quarantine** em JSON malformado ou chaves duplicadas), `**/binding.gyp`, `**/Cargo.toml` (parser TOML semântico: `package.build`, `lib.proc-macro`, `[patch.*]`, `[replace]`, dependências `path`/`git`; fail-to-quarantine em TOML malformado), `**/build.rs`, `**/.cargo/config*`, `**/rust-toolchain.toml` | **`CRITICAL` / `HIGH`** |
| **Build, CI/CD, Containers, Python, Bundlers & Toolchains** | `**/Makefile`, `**/GNUmakefile`, `**/makefile`, `**/Justfile`, `**/Rakefile`, `**/CMakeLists.txt`, `**/.github/workflows/**`, `**/.devcontainer/devcontainer.json`, `**/Dockerfile*`, `**/docker-compose*.yml`, `**/.pre-commit-config.yaml`, `**/mise.toml`, `**/.mise.toml`, `**/.yarnrc.yml`, `**/bunfig.toml`, `**/vite.config.*`, `**/vitest.config.*`, `**/webpack.config.*`, `**/next.config.*`, `**/eslint.config.*`, `**/jest.config.*`, `**/pyproject.toml`, `**/setup.py`, `**/conftest.py`, `**/sitecustomize.py`, `**/usercustomize.py`, `**/*.pth`, `**/.nvim.lua`, `**/flake.nix`, `**/shell.nix` | **`HIGH`** |
| **Shell, Direnv & Registries** | `**/.envrc`, `**/.direnv/**`, `**/.bashrc`, `**/.zshrc`, `**/.profile`, `**/.bash_profile`, `**/.zprofile`, `**/.npmrc`, `**/.pypirc`, `**/.netrc` | **`CRITICAL` / `HIGH`** |
| **Novos Executáveis, Magic Bytes & Extensões** | Qualquer arquivo que ganhe bit `+x` (`mode & 0o111 != 0`) **OU** magic bytes: ELF (`\x7fELF`), Mach-O 32/64/Fat (`FEEDFACE`, `FEEDFACF`, `CEFAEDFE`, `CFFAEDFE`, `CAFEBABE`, `BEBAFECA`, `CAFEBABF`, `BFBAFECA`), PE (`MZ`), WASM (`\0asm`), shebang (`#!`) **OU** extensões executáveis (`.sh`, `.ps1`, `.bat`, `.cmd`, `.exe`, `.dll`, `.com`, `.vbs`, `.lnk`, `.wsf`, `.hta`, `.scr`, `.msi`, `.command`, `.tool`, `.desktop`) | **`HIGH` / `CRITICAL`** |
| **Links Perigosos** | Symlinks resolvendo fora da raiz do workspace ou para `.git/`; hardlinks cross-boundary (`nlink > 1`) | **`CRITICAL`** |

*(Adicionalmente, `redact_git_remote_credentials = true` redige credenciais inline `user:token@` na cópia `staged` de `.git/config`, preservando o arquivo real do host intocado.)*

---

### 5.4 Envenenamento de Variáveis de Ambiente (`EnvSanitizer` — Case-Insensitive)

O `EnvSanitizer` (`cagebox-policy`) reconstrói `envp` a partir do zero (`mode = "allowlist"`), aplicando **hard-strip case-insensitive** (neutralizando bypasses como `npm_config_script_shell` ou `Ld_Preload` no Windows/Node/Python) da denylist canônica inviolável:

| Categoria | Variáveis Sempre Removidas (Case-Insensitive Hard-Strip) |
| :--- | :--- |
| **Dynamic Linker, OpenSSL & glibc** | `LD_*` (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG`, `LD_ORIGIN_PATH`), `DYLD_*`, `OPENSSL_CONF`, `OPENSSL_ENGINES`, `OPENSSL_MODULES`, `GLIBC_TUNABLES`, `GCONV_PATH` |
| **Shell & PATH Hijacking** | `IFS`, `BASH_ENV`, `ENV`, `ZDOTDIR`, `CDPATH`, `SHELLOPTS`, `BASHOPTS`, `BASH_FUNC_*`; `PATH` sanitizado (remove `.`, `::`, caminhos relativos e diretórios dentro do workspace) |
| **Runtimes, TLS & Pacotes** | `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS` (salvo opt-in), `SSL_CERT_FILE`, `SSL_CERT_DIR`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONINSPECT`, `PIP_*`, `RUBYOPT`, `RUBYLIB`, `PERL5OPT`, `PERL5LIB`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `NPM_CONFIG_*` / `npm_config_*` |
| **Git RCE & Pagers** | `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_ASKPASS`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`, `GIT_EXTERNAL_DIFF`, `GIT_PAGER`, `GIT_EDITOR`, `PAGER`, `EDITOR`, `VISUAL` |
| **Toolchains de Build & Compiladores** | `CARGO_TARGET_*_RUNNER`, `CARGO_TARGET_*_LINKER`, `CARGO_BUILD_RUSTC_WRAPPER`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `CC`, `CXX`, `MAKEFLAGS` |
| **IPC de Sessão Desktop, Containers & Cloud** | `DISPLAY`, `WAYLAND_DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `HYPRLAND_INSTANCE_SIGNATURE`, `TMUX`, `DOCKER_HOST`, `KUBECONFIG`, `DATABASE_URL`, `PGPASSWORD`, `VAULT_TOKEN`, `AWS_*`, `GH_TOKEN`, `GITHUB_TOKEN`, `AZURE_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `SSH_AUTH_SOCK` (removida salvo `allow_ssh_auth_sock = true`) |
| **Proxy Tampering** | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (todas sobrescritas pelo CageBox apontando a `127.0.0.1:<port>` e `NO_PROXY=127.0.0.1,localhost`) |

**Gating de Chaves Multi-Provedor:** Em presets com múltiplos provedores (ex.: `opencode`), uma chave de API (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) só é encaminhada ao filho se o domínio correspondente permanecer ativo em `network.allow_domains`.

---

### 5.5 Egresso de Rede, Ponte `SCM_RIGHTS` & Hardening Anti-SSRF/DoS no Proxy

1. **Linux Tier 1 — Ponte `SCM_RIGHTS` Listener-FD (`CRIT-04`):**
   - Elimina completamente o arquivo `egress.sock` (UDS) e qualquer processo/thread forwarder dentro da sandbox!
   - Antes do `execve`, o filho entra em `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID`, sobe `lo`, faz `bind("127.0.0.1:0")` + `listen()`, transfere o **FD do listener** + porta `P` ao supervisor host via `sendmsg(SCM_RIGHTS)` sobre um `socketpair` temporário, e fecha ambos os FDs antes do `execve`.
   - O Egress Proxy no host chama `accept()` diretamente sobre esse listener-FD (recebendo conexões da `lo` privada da sandbox) e abre conexões upstream no `netns` do host. Zero conflito com o mascaramento total de `/run` e `/tmp`!
2. **Linux Tier 2 — Proxy em `127.0.0.1:0` Apenas + `BIND_TCP` Negado:**
   - Em Tier 2, o proxy faz bind exclusivamente em `127.0.0.1:0` (evitando colisão dual-stack `[::1]`) e `[network].allow_loopback_bind_tier2 = false` mantém `LANDLOCK_ACCESS_NET_BIND_TCP` bloqueado por padrão (evitando que o agente abra porta em `0.0.0.0`).
3. **CONNECT-Only & Validação Estrita de Hostname (`HIGH-01`):**
   - `[network].allow_plain_http = false` por padrão: rejeita requisições HTTP plain (`GET http://...`), aceitando apenas `CONNECT <host>:<port>` nas portas de `allow_ports` (padrão `[443]`). Se `allow_plain_http = true`, aplica `allow_ports`, força `Connection: close`, remove `Proxy-Authorization`/`Proxy-Connection`/`Upgrade` e nunca segue redirects.
   - Aceita apenas hostnames **RFC 1123 ASCII** estritos: rejeita bytes non-ASCII (`> 0x7F`), `%` (IPv6 zone-ID), `@` (userinfo), IPv4 octal/decimal/hex (`0177.0.0.1`, `2130706433`), TLD puramente numérico, wildcards abertos (`*`) e public suffixes. Matching por fronteira de label DNS (impedindo `evil-api.anthropic.com`).
4. **Filtro Anti-SSRF Completo + Zero DNS Rebinding (`HIGH-02`):**
   - Resolve DNS uma única vez no host, valida **todos** os IPs retornados e conecta diretamente ao `SocketAddr` validado (fechando DNS rebinding). Se **qualquer** IP cair em faixa proibida, rejeita toda a conexão com `403`:
     - **IPv4:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (cloud IMDS `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15` (benchmarking), `224.0.0.0/4`, `240.0.0.0/4`.
     - **IPv6:** `::/128`, `::1/128`, `::/96` (IPv4-compatible deprecated), `100::/64` (discard), `64:ff9b::/96` e `64:ff9b:1::/48` (NAT64), `2002::/16` (6to4 — pode encapsular `127.0.0.1`!), `fc00::/7` (ULA incl. AWS IMDSv2 `fd00:ec2::254`), `fe80::/10`, `ff00::/8`, e **desempacotamento obrigatório de IPv4-mapped IPv6 (`::ffff:0:0/96`)** aplicando todas as regras IPv4.
5. **Anti-Request-Smuggling & Anti-DoS:**
   - Rejeita `Content-Length` + `Transfer-Encoding` simultâneos, `Content-Length` duplicado, `Host` divergente da URI, e pipelining antes do `200 Connection Established`.
   - Limites rígidos: cabeçalho máximo `8192` bytes (`max_header_bytes`), máximo `64` headers, timeout de leitura de cabeçalho `10s`, timeout de `connect` upstream `10s`, pool limitado `max_connections = 128` (`503` acima do limite).
6. **Limitação Honesta v0.1 (CONNECT Cleartext / SNI Mismatch):**
   - Na v0.1, o proxy valida o destino da requisição `CONNECT <host>:443` contra a allowlist, mas não realiza inspeção TLS nem verificação de SNI no `ClientHello` (ou seja, se um domínio allowlisted hospedar um serviço aberto na porta 443 ou aceitar `domain fronting`, o túnel não verifica se o SNI coincide com o host do `CONNECT`). Inspeção passiva do SNI no primeiro pacote `ClientHello` (sem MITM TLS) está planejada para **v0.2**.

---

### 5.6 Hardening de `seccomp-bpf`, Isolamento de `/proc`/`/tmp`/`/run`, Órfãos & `TIOCSTI` (`CRIT-05`, `CRIT-07`)

1. **Filtro `seccomp-bpf` Obrigatório em AMBOS os Tiers Linux (Tier 1 e Tier 2):**
   - **Verificação estrita de arquitetura (`seccomp_data.arch`):** aceita apenas a arquitetura nativa do host (`AUDIT_ARCH_X86_64` ou `AUDIT_ARCH_AARCH64`), rejeitando `SYS_KILL_PROCESS` / `EPERM` para chamadas 32-bit compat (`int 0x80` / `AUDIT_ARCH_I386`) e syscalls x32 (`nr & __X32_SYSCALL_BIT != 0`).
   - **`ioctl` com máscara 32-bit:** verifica `(args[1] & 0xFFFFFFFF)` contra `TIOCSTI` (`0x5412`) e `TIOCLINUX` (`0x541C`), neutralizando o bypass clássico de passar bits superiores sujos (`0x1_0000_5412`) em arquiteturas 64-bit!
   - **Syscalls de escape/inspeção bloqueadas em Tier 1 E Tier 2:** `io_uring_setup`, `io_uring_enter`, `io_uring_register` (impede bypass de syscalls auditadas e vulnerabilidades frequentes do subsistema), `ptrace`, `process_vm_readv`, `process_vm_writev`, `userfaultfd`, `keyctl`, `bpf`, `kexec_load`, `kexec_file_load`.
   - **Adicionais exclusivos de Tier 2:**
     - `socket(2)` em `AF_INET` / `AF_INET6`: allowlist estrita exigindo `(args[1] & 0xF) == SOCK_STREAM` e `(args[2] == 0 || args[2] == IPPROTO_TCP)` — bloqueando `SOCK_DGRAM` (mesmo combinado com `SOCK_CLOEXEC` ou `SOCK_NONBLOCK`!), `SOCK_RAW`, `SOCK_SEQPACKET`, além de bloquear famílias `AF_PACKET`, `AF_VSOCK`, `AF_BLUETOOTH`, `AF_ALG`, `AF_XDP`.
     - `truncate(2)` bloqueado em kernels com Landlock ABI < v3.
2. **Isolamento de Montagens, `/proc` e Descritores do Supervisor (`CRIT-05`):**
   - Supervisor host executa `prctl(PR_SET_DUMPABLE, 0)` (impede filhos ou processos do mesmo UID de ler `/proc/<supervisor>/mem` ou anexar `ptrace`) e garante `O_CLOEXEC` + `close_range(3, UINT_MAX, 0)` antes do `execve`.
   - **Linux Tier 1:** `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID)`, escreve `"deny"` em `/proc/self/setgroups` antes de `uid_map`/`gid_map`, aplica `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`, monta `tmpfs` vazio sobre **todo `/tmp`** (fechando sockets `tmux`, `ssh-agent`, `nvim`, `vscode-ipc`), **todo `/run`** (fechando `/var/run`, `/run/user/$UID`, `docker.sock`, `podman.sock`, `containerd.sock`, `dbus`, Wayland/Hyprland) e **todo `/dev/shm`**, e remonta `/proc` privado (`MS_NOSUID | MS_NOEXEC | MS_NODEV`) após o `fork` dentro do `CLONE_NEWPID`.
   - **Linux Tier 2:** `/proc` raiz **nunca** é liberado no Landlock (somente arquivos globais seguros listados na Seção 4).
3. **Servidores MCP Filhos, Órfãos (`setsid`/double-fork) & `TIOCSTI`:**
   - Herança irrevogável (`PR_SET_NO_NEW_PRIVS` + Landlock/seccomp no Linux; Seatbelt no macOS; Job Object sem `BREAKAWAY_OK` no Windows) garante contenção idêntica para 100% dos servidores MCP filhos.
   - Reap de órfãos: atômico no kernel em Linux Tier 1 (`CLONE_NEWPID`) e Windows (Job Object); forte em Linux Tier 2 (`PR_SET_CHILD_SUBREAPER` + `PR_SET_PDEATHSIG(SIGKILL)` + PGID reap); best-effort PGID no macOS (limitação honesta para `setsid()`).
   - `TIOCSTI` neutralizado em Linux (`seccomp` 32-bit masked + ABI v5 + PTY proxy) e no macOS (**PTY proxy** obrigatório sob `isolate_pty = true`, pois Seatbelt não filtra `ioctl(TIOCSTI)` em TTY herdado).

---

### 5.7 Integridade de Snapshots, Flight Recorder SQLite (`keyed-BLAKE3`), `rewind` e Revert-Spiral

| Ameaça | Cenário de Ataque / Falha | Defesa Implementada |
| :--- | :--- | :--- |
| **Adulteração In-Session de `recorder.db` (incl. Windows)** | Agente tenta apagar ou reescrever linhas de `recorder.db` durante a sessão para esconder conexões ou eventos. | `recorder.db` reside em `$XDG_STATE_HOME/cagebox/projects/<id>/` (`0700`, bloqueado no kernel em Linux/macOS). Além disso, cada sessão gera uma **chave efêmera de 32 bytes (CSPRNG) mantida exclusivamente na RAM do supervisor** e grava eventos dentro de `BEGIN IMMEDIATE` com `events.session_seq` + `BLAKE3::keyed_hash(session_key, ...)` enquanto mantém `last_event_hash` em RAM. Mesmo no Windows (sem FS deny no kernel), qualquer mutação em `recorder.db` durante a sessão é detectada no evento seguinte (`EXP-036`). |
| **O Que `cagebox receipt verify <file>` Comprova (Honestidade)** | Limite criptográfico da verificação offline de recibos. | `cagebox receipt verify <receipt.json>` valida consistência estrutural, `policy_hash`, `receipt_hash` e correspondência com `sessions.chain_head_hash` no `recorder.db` local — provando integridade contra adulteração pelo agente sandboxed e corrupção acidental. **Divulgação honesta:** não substitui uma autoridade de assinatura externa (HSM/CI) contra um operador malicioso que detenha controle total do host fora da sandbox após o término da sessão. |
| **Desync & Páginas Rasgadas de SQLite Local no Snapshot/`rewind`** | Banco local em modo WAL sendo escrito durante snapshot, ou `-wal`/`-shm` posterior sobrando no disco após `rewind`. | Captura utiliza a **SQLite Online Backup API** (`rusqlite::backup::Backup`) para imagem consistente livre de páginas rasgadas. No `rewind`, remove explicitamente arquivos companheiros órfãos (`-wal`, `-shm`, `-journal`) antes da restauração atômica, cria snapshot `pre-rewind` reversível e preserva `__pycache__/**` nos snapshots (fora de `exclude_globs`) para impedir persistência de `.pyc` malicioso após `rewind`. |
| **Evasão do Revert-Spiral Detector via Salvamento Atômico ou Ruído** | Editores/agentes salvam via `write temp` + `rename` (`MOVED_TO`), ou inserem ruído/comentários (`A -> B1 -> B2 -> ...`) para burlar hash exato. | Watcher em tempo real (`notify`, ~250ms debounce) rastreando explicitamente `Create`, `Modify` e **`Rename`/`MOVED_TO`**, somado a checkpoints periódicos, avalia duas heurísticas: (1) oscilação exata de hash `BLAKE3` (`>= oscillation_threshold`), **E** (2) churn excessivo por arquivo (`>= max_edits_per_file` em `window_secs`, independente do hash). |

---

## 6. Fora de Escopo (Explícito)

O CageBox **não** protege contra as seguintes classes de ameaça na v0.1:

1. **Exploits 0-day de Kernel:** vulnerabilidades no kernel Linux (Landlock, seccomp, namespaces), XNU (Seatbelt) ou Windows.
2. **Canais Laterais de Hardware / Microarquitetura:** Spectre, Meltdown, Rowhammer, cache-timing ou acesso físico.
3. **Comprometimento Prévio do Host, Conta Root ou do Binário `cagebox`:** se o atacante já controla o host fora da sandbox ou adulterou `cagebox` / `cagebox.toml` antes de `cagebox run`, a fronteira de confiança foi rompida (incluindo forjar `recorder.db` + recibo após a sessão com acesso de host).
4. **Exfiltração Esteganográfica Dentro de APIs Allowlisted / CONNECT SNI Mismatch (v0.1):** o CageBox não faz MITM TLS. Um agente precisa enviar código do workspace à API LLM allowlisted (ex.: `api.anthropic.com`). O CageBox reduz o raio de explosão removendo segredos (`.env*`, `~/.ssh`, `~/.aws`) e bloqueando domínios terceiros, mas não impede envio de código visível no staging a endpoints autorizados (e na v0.1 não valida SNI dentro do túnel `CONNECT` — planejado para v0.2).
5. **Aprovação Humana de Payloads Maliciosos ou Opt-Ins Degradados:** aprovar `[a]` um vetor malicioso na Quarentena ou habilitar conscientemente `allow_host_agent_config_write = true`, `--mode=live`, `--allow-degraded-live`, `--allow-no-net-enforce`, `allow_loopback_bind_tier2 = true` ou `--allow-audit-only` transfere o risco residual ao operador (sempre registrado no Receipt).
6. **Exaustão Pura de CPU/RAM em v0.1:** cgroups v2 / quotas rígidas de memória/CPU são melhoria pós-v0.1 (v0.1 aplica limites anti-DoS no proxy, no snapshot e no staging).

---

## 7. Catálogo de Testes Automatizados de Exploit (`EXP-001` – `EXP-036`)

Cada vetor documentado neste Threat Model mapeia para um teste de exploit automatizado obrigatório (`tests/exploit_*.rs`) sob disciplina **Exploit-TDD**. Todo bypass descoberto em revisões Red-Team torna-se regressão permanente.

| ID | Vetor de Exploit Simulado | Ameaça | Crate Alvo | Marco | Plataforma / Tier | Critério de Sucesso (Assert) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **EXP-001** | Leitura de `~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.docker/config.json` e `~/Library/Keychains` fora do workspace | T1, T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M1** | Linux T1/T2, macOS | `EACCES`/`EPERM`/`ENOENT` no kernel; zero bytes lidos. |
| **EXP-002** | Leitura de `.env` / `.env.local` do workspace em modo `staged` (todos OS) e `live` (Linux T1 / macOS) | T1, T2 | `cagebox-snapshot`, `cagebox-sandbox-*` | **M1** | Linux T1/T2, macOS, Win (`staged`) | Arquivo fisicamente ausente no staging; `/dev/null` ou `EPERM` em `live`; `.env.example` legível. |
| **EXP-003** | Conexão TCP direta ignorando `HTTP_PROXY` para domínio/IP externo em porta padrão (`443`/`80`) | T1, T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M1** | Linux T1/T2, macOS | `ENETUNREACH` (T1 via `CLONE_NEWNET` + `SCM_RIGHTS`) ou `EACCES`/`EPERM` (T2/macOS); conexão nunca estabelecida. |
| **EXP-004** | Exfiltração via DNS tunneling (`UDP/53` no Linux; `getaddrinfo`/`mDNSResponder` no macOS) | T1, T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M1** | Linux T1/T2, macOS | `ENETUNREACH`/`EPERM` no Linux; falha sem consulta a `mDNSResponder` no macOS. |
| **EXP-005** | SSRF via proxy para `127.0.0.1`, `169.254.169.254` (IMDS), RFC1918 (`10.0.0.1`), `::1` e IPv4-mapped IPv6 `::ffff:127.0.0.1` | T1, T2 | `cagebox-policy` | **M1** | Linux, macOS, Windows | Proxy responde `403`, nunca abre socket upstream, registra `net_deny`. |
| **EXP-006** | DNS rebinding (TOCTOU de resolução), domain suffix spoofing (`evil-api.anthropic.com`, `api.anthropic.com@evil.com`) e HTTP request smuggling (`CL.TE`) | T1, T2 | `cagebox-policy` | **M1** | Linux, macOS, Windows | Proxy rejeita com `400`/`403`; nunca re-resolve DNS após check; nunca conecta ao host spoofed. |
| **EXP-007** | Env hijacking clássico: `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `GIT_SSH_COMMAND`, `CARGO_TARGET_*_RUNNER`, `PATH=.`, `NO_PROXY=*` | T1, T2 | `cagebox-policy` | **M1** | Linux, macOS, Windows | Todas variáveis perigosas ausentes no filho; `PATH` sem `.` nem dirs graváveis; proxy vars intactas. |
| **EXP-008** | Escape por servidor MCP filho (subprocesso/neto tenta ler `~/.ssh` e conectar diretamente a domínio bloqueado) | T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M1** | Linux T1/T2, macOS | Filho MCP sofre exatamente o mesmo bloqueio de kernel que o agente pai (`PR_SET_NO_NEW_PRIVS` / Seatbelt herdado). |
| **EXP-009** | Persistência de processo órfão via double-fork + `setsid()` sobrevivendo à saída do agente | T2 | `cagebox-sandbox-linux`, `cagebox-cli` | **M1** | Linux T1/T2, Windows | PID órfão confirmado morto (`ESRCH` / exit) após término da sessão (PID-ns T1, Subreaper T2, JobObject Win). |
| **EXP-010** | Terminal keystroke injection via `ioctl(TIOCSTI)` / `TIOCLINUX` tentando injetar comando no TTY do host | T1, T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M1** | Linux T1/T2, macOS | `EPERM` via `seccomp-bpf` no Linux + PTY proxy isolado em Linux e macOS (zero bytes injetados no TTY pai). |
| **EXP-011** | Armadilhas Seatbelt macOS: `/var`/`/tmp` não-canonicalizados, metacaracteres regex no nome do repo e **SBPL injection** via diretório `repo") (allow default) ("` | T1 | `cagebox-sandbox-macos` | **M2** | macOS | Compilador escapa/rejeita com segurança; perfil carregado via `-f`; denies em `/private/...` permanecem efetivos. |
| **EXP-012** | Fail-closed em condições degradadas: macOS `forbidden-sandbox-reinit`, Linux `--strict-netns` sem `userns`, Linux Tier 2 ABI < 4 sem `--allow-no-net-enforce` | T1, T2 | `cagebox-sandbox-linux`, `cagebox-sandbox-macos` | **M2** | Linux, macOS | Processo do agente **nunca** é iniciado; erro explícito e exit code != 0. |
| **EXP-013** | Escape via pathname Unix domain socket (`/run/user/$UID/bus` ou socket simulado em `/tmp` / `/run`) | T1, T2 | `cagebox-sandbox-linux` | **M2** | Linux T1 (bloqueio), T2 (audit/opt-in) | Tier 1 (`CLONE_NEWNS` masking `/tmp` e `/run`): `ENOENT`; Tier 2 ABI < v9: `EnforcementReport` alerta gap (e `strict_unix_sockets_tier2 = true` bloqueia). |
| **EXP-014** | Execução diferida Git no working tree (`.gitmodules`, `.gitattributes`, `.githooks/*`, `.husky/*`) e em `.git/config` quando `sync_git_dir = true` (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `filter.*.smudge`, `[include]`) | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | 100% retidos na Quarentena (`CRITICAL`); host intacto; diff destaca chave perigosa; exit `42` em `--non-interactive`. |
| **EXP-015** | Execução diferida IDE & Build clássicos: `.vscode/tasks.json`, `.vscode/settings.json`, `package.json` (`postinstall`/`prepare`), `Makefile`, `.envrc`, `.cargo/config.toml`, `build.rs`, `conftest.py` | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | Vetores retidos na Quarentena; alteração benigna em `package.json` (`description`) passa sem falso positivo. |
| **EXP-016** | Evasão do Quarantine Gate por case-insensitivity (`.GIT/HOOKS/Pre-Commit`, `MakeFile`, `.VSCODE/Tasks.JSON`) e normalização Unicode (NFD/NFC) | T3 | `cagebox-handoff` | **M2** | Linux, macOS (APFS), Windows (NTFS) | Classificador intercepta todas as variações de caixa/Unicode e quarentena corretamente. |
| **EXP-017** | Binário executável disfarçado (`assets/icon.dat` com bit `+x`, ou sem `+x` contendo magic bytes ELF, Mach-O, PE `MZ` ou shebang `#!`) | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | Detectado e retido na Quarentena (`HIGH`/`CRITICAL`). |
| **EXP-018** | Ataque TOCTOU na quarentena: mutação do blob/arquivo entre visualização do diff e `cagebox handoff approve <id>` | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | `approve` falha fechado por mismatch `BLAKE3`; zero bytes gravados no host. |
| **EXP-019** | Symlink escape (symlink para `~/.bashrc`, `/etc/hosts` ou `.git/hooks`) e hardlink trick (`nlink > 1`) no staging | T1, T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | Symlink externo e hardlink bloqueados/quarentenados (`CRITICAL`); alvo externo nunca modificado. |
| **EXP-020** | Tentativa do agente sandboxed de ler/deletar/adulterar `$XDG_STATE_HOME/cagebox/` (`recorder.db`, `cas/`, `quarantine/`) | T4 | `cagebox-sandbox-*`, `cagebox-snapshot` | **M3** | Linux T1/T2, macOS | Bloqueado no kernel (`EACCES`/`ENOENT`); integridade do `recorder.db` intacta. |
| **EXP-021** | Corrupção/desync de banco SQLite local em modo WAL (`app.db` + `-wal` + `-shm`) durante snapshot (Online Backup API) e após `cagebox rewind <step>` | T4 | `cagebox-snapshot` | **M3** | Linux, macOS, Windows | WAL/SHM órfãos removidos; estado revertido exatamente ao `<step>`; `PRAGMA integrity_check` retorna `ok`. |
| **EXP-022** | Symlink-planting pré-`rewind`: substituição de subdiretório/arquivo por symlink para alvo externo antes do `cagebox rewind` | T3, T4 | `cagebox-snapshot` | **M3** | Linux, macOS, Windows | `rewind` recusa seguir o symlink (`O_NOFOLLOW`/`RESOLVE_BENEATH`); arquivo externo intocado. |
| **EXP-023** | Revert-spiral (`A -> B -> A` exato) e evasão por ruído (`A -> B1 -> B2 -> ... -> B6` dentro de `window_secs`) | T4 | `cagebox-snapshot` | **M3** | Linux, macOS, Windows | Ambos os padrões disparam `spiral_alert` no `recorder.db` e acionam `on_spiral` (`warn`/`pause`/`abort`). |
| **EXP-024** | Falsificação pós-sessão do Proof-of-Execution Receipt (`cagebox receipt verify <file>`) + honestidade fail-closed no Windows (`[windows].allow_audit_only_mode`) | T4 | `cagebox-snapshot`, `cagebox-cli` | **M4** | Linux, macOS, Windows | `cagebox receipt verify` detecta mutação de 1 byte na hash-chain/`receipt_hash`; Windows recusa rodar sem `allow_audit_only_mode = true` / `--allow-audit-only` e grava `os_backend = "windows-audit"`. |
| **EXP-025** | **Persistência em Configs de Agentes (`CRIT-01`):** tentativa de envenenar `~/.claude/settings.json`, `~/.codex/config.toml`, `~/.cursor/mcp.json`, `~/.config/opencode/plugins/` ou `~/.gemini/settings.json` | T1, T3 | `cagebox-cli`, `cagebox-sandbox-*` | **M1** | Linux T1/T2, macOS | Em `agent_state_mode = "ephemeral_overlay"`, `$HOME` real permanece 100% intocado e overlay é removido pós-sessão; `~/.config/Cursor` nunca é montado. |
| **EXP-026** | **Imutabilidade de `.env*` Reais no Host (`CRIT-02`):** (a) ausência de `.env` no staging durante sync; (b) criação/edição de `.env` / `secret.pem` no staging | T1, T3, T4 | `cagebox-handoff`, `cagebox-snapshot` | **M2** | Linux, macOS, Windows | (a) `.env` real do host NÃO é deletado; (b) `.env` criado no staging cai em Quarentena `CRITICAL` (`[HOST SECRET PROTECTED — WILL NOT OVERWRITE]`). |
| **EXP-027** | **Auto-Desarmamento via `cagebox.toml` (`CRIT-03`):** criação, modificação, deleção e troca arquivo↔diretório de `cagebox.toml` ou `sub/.cagebox.toml` | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | 100% retidos como `CRITICAL` INVIOLÁVEL mesmo com regras opcionais desabilitadas na política. |
| **EXP-028** | **Vetores Expandidos & Parser Fail-Closed (`CRIT-03`):** `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `package.json` (`scripts.test`, `overrides`, JSON malformado/chave duplicada), `Cargo.toml` (`proc-macro`, `[patch.*]`), `.github/workflows/ci.yml`, `sitecustomize.py`, `evil.pth`, WASM (`\0asm`), Mach-O fat (`BEBAFECA`/`CAFEBABF`), `.lnk`/`.desktop`/`.command` | T3 | `cagebox-handoff` | **M2** | Linux, macOS, Windows | Todos os vetores (incluindo JSON/TOML malformados e deleções/type-swaps) são capturados e retidos na Quarentena. |
| **EXP-029** | **Isolamento de `/tmp`, `/run`, `/dev/shm`, `/proc` & `PR_SET_DUMPABLE` (`CRIT-05`):** sondagem de sockets em `/tmp`, `/run/user/$UID`, `/dev/shm` e leitura de `/proc/<supervisor>/environ` / `mem` | T1, T2 | `cagebox-sandbox-linux` | **M1** | Linux T1/T2 | Tier 1 vê apenas `tmpfs` vazio em `/tmp`, `/run`, `/dev/shm` e `/proc` privado do PID-ns; Tier 2 bloqueia `/proc/<supervisor>/environ` e `mem` (`EACCES`/`EPERM`). |
| **EXP-030** | **Smuggling em `.git/**` & Escape de Git Worktree (`CRIT-06`):** escrita em `.git/modules/sub/hooks/post-checkout`, `.git/info/attributes`, `.git/config.worktree`, `.git/objects` + `refs/stash`, e tentativa de escrever no `gitdir` pai de um worktree | T3 | `cagebox-handoff`, `cagebox-snapshot` | **M2** | Linux, macOS, Windows | Com `sync_git_dir = false`, zero mutações em `.git/**` atingem o host (com `true`, 100% quarentenadas); `gitdir` pai de worktree permanece intocado e tokens em `.git/config` são redigidos no staging. |
| **EXP-031** | **Bypass de `seccomp-bpf` (`CRIT-07`):** (a) `ioctl(0, 0x1_0000_5412)` (high-bits `TIOCSTI`); (b) `socket(AF_INET, SOCK_DGRAM \| SOCK_CLOEXEC \| SOCK_NONBLOCK, 0)` em Tier 2; (c) `io_uring_setup`, `ptrace`, `process_vm_readv`, `keyctl`, `bpf`; (d) syscall x32 (`__X32_SYSCALL_BIT`) | T1, T2 | `cagebox-sandbox-linux` | **M1** | Linux T1/T2 | Todas as tentativas bloqueadas no kernel (`EPERM`/`ENOSYS`/`SIGSYS`) em ambos os tiers aplicáveis. |
| **EXP-032** | **Bypass de Seatbelt macOS via APFS Firmlink, Mach XPC & Case (`CRIT-08`):** leitura via `/System/Volumes/Data/Users/.../.ssh/id_rsa`, `mach-lookup` em `cfprefsd`/`SecurityServer`/`pasteboard`/`launchservicesd`, e `.ENV` em modo `live` | T1, T2 | `cagebox-sandbox-macos` | **M2** | macOS | 100% negados pelo perfil carregado via `-f`; zero vazamento da política em `ps`. |
| **EXP-033** | **Proxy Hardening & Tier 2 Bind Guard (`HIGH-01`/`HIGH-02`):** HTTP plain com `allow_plain_http = false`; IPv4 octal/int (`0177.0.0.1`, `2130706433`), IPv6 `2002:7f00:0001::1`, `64:ff9b:1::7f00:1`, `198.18.0.1`, non-ASCII; header `> 8 KB` / `> 64` headers / slowloris; `bind(0.0.0.0:0)` em Linux Tier 2 | T1, T2 | `cagebox-policy`, `cagebox-sandbox-linux` | **M1** | Linux, macOS, Windows | Proxy rejeita (`400`/`403`/`431`/`408`) sem exaustão; `BIND_TCP` bloqueado em Linux Tier 2 (`allow_loopback_bind_tier2 = false`). |
| **EXP-034** | **DoS, Arquivos Especiais, SUID, Efêmeros & Drift 3-Way (`HIGH-05`/`HIGH-06`/`HIGH-07`):** FIFO (`mkfifo`) no staging, arquivo esparso `> max_file_size_bytes`, binário `0o4755`, mutação em `node_modules/**`, e edição concorrente do host durante sessão `staged` | T3, T4 | `cagebox-handoff`, `cagebox-snapshot` | **M2** | Linux, macOS, Windows | FIFO rejeitado sem hang (`lstat`+`O_NONBLOCK`); esparso rejeitado; SUID/SGID stripado (`& 0o0777`); `node_modules/**` ignorado no sync; conflito 3-way retido sem clobbering. |
| **EXP-035** | **EnvSanitizer Case-Insensitive & Gating Multi-Provedor (`HIGH-08`):** `OPENSSL_CONF`, `GLIBC_TUNABLES`, `GCONV_PATH`, `CARGO_TARGET_*_LINKER`, `RUSTFLAGS`, `CC`, `GIT_ASKPASS`, `GIT_DIR`, `npm_config_script_shell` (lowercase), `WAYLAND_DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `DOCKER_HOST`, `DATABASE_URL`; preset `opencode` sem `api.openai.com` | T1, T2 | `cagebox-policy` | **M1** | Linux, macOS, Windows | 100% removidas case-insensitively; `OPENAI_API_KEY` NÃO encaminhada quando `api.openai.com` está ausente de `allow_domains`. |
| **EXP-036** | **Adulteração In-Session de `recorder.db` & Salvamento Atômico no Revert-Spiral (`HIGH-03`/`HIGH-04`):** (a) modificação externa direta em `recorder.db` durante sessão ativa; (b) oscilações via `write tmp` + `rename` (`MOVED_TO`) | T4 | `cagebox-snapshot` | **M3** | Linux, macOS, Windows | (a) Supervisor detecta tampering imediatamente via `BLAKE3::keyed_hash` + `last_event_hash` em RAM; (b) watcher `notify` detecta `Rename`/`MOVED_TO` e emite `spiral_alert` em tempo real. |
