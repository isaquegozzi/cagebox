use crate::error::LinuxSandboxError;
use crate::probe::last_errno;
use cagebox_policy::{EnforcementTier, SandboxSpec};
use landlock::{ABI, Access, AccessFs, AccessNet, Scope};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

// Landlock UAPI constants (`linux/landlock.h`).
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const LANDLOCK_RESTRICT_SELF_TSYNC: u32 = 1 << 3;

// Filesystem access rights derived from `landlock::AccessFs` (ABI v1..v10).
const FS_EXECUTE: u64 = AccessFs::Execute as u64;
const FS_WRITE_FILE: u64 = AccessFs::WriteFile as u64;
const FS_READ_FILE: u64 = AccessFs::ReadFile as u64;
const FS_READ_DIR: u64 = AccessFs::ReadDir as u64;
const FS_REMOVE_DIR: u64 = AccessFs::RemoveDir as u64;
const FS_REMOVE_FILE: u64 = AccessFs::RemoveFile as u64;
const FS_MAKE_DIR: u64 = AccessFs::MakeDir as u64;
const FS_MAKE_REG: u64 = AccessFs::MakeReg as u64;
const FS_MAKE_SOCK: u64 = AccessFs::MakeSock as u64;
const FS_MAKE_FIFO: u64 = AccessFs::MakeFifo as u64;
const FS_MAKE_SYM: u64 = AccessFs::MakeSym as u64;
const FS_REFER: u64 = AccessFs::Refer as u64;
const FS_TRUNCATE: u64 = AccessFs::Truncate as u64;
const FS_IOCTL_DEV: u64 = AccessFs::IoctlDev as u64;
const FS_RESOLVE_UNIX: u64 = AccessFs::ResolveUnix as u64;

// Rights valid on regular files / non-directory inodes.
const FS_FILE_ONLY_MASK: u64 =
    FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV | FS_RESOLVE_UNIX;

// Network access rights derived from `landlock::AccessNet` (ABI v4, v10).
const NET_BIND_TCP: u64 = AccessNet::BindTcp as u64;
const NET_CONNECT_TCP: u64 = AccessNet::ConnectTcp as u64;
const NET_BIND_UDP: u64 = AccessNet::BindUdp as u64;
const NET_CONNECT_SEND_UDP: u64 = AccessNet::ConnectSendUdp as u64;

fn abi_from_u32(abi: u32) -> ABI {
    ABI::from(i32::try_from(abi).unwrap_or(i32::MAX))
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Access profile granted to a single Landlock path rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAccessKind {
    /// Read + execute only. NEVER grants `REFER` or any write/truncate/ioctl right.
    ReadOnly,
    /// Full read/write workspace/temp access (including `REFER` on dirs and `TRUNCATE`, never `MAKE_CHAR`/`MAKE_BLOCK`/`IOCTL_DEV`/`RESOLVE_UNIX`).
    ReadWrite,
    /// Character data devices (`/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`).
    DeviceReadWrite,
    /// Terminal devices (`/dev/tty`, `/dev/pts`, `/dev/ptmx`) needing `IOCTL_DEV` (while seccomp blocks `TIOCSTI`/`TIOCLINUX`).
    TtyDevice,
}

/// Pre-allocated Landlock path rule safe to apply after `fork()` without heap allocations.
#[derive(Debug, Clone)]
pub struct PreparedPathRule {
    pub path: CString,
    pub kind: PathAccessKind,
    pub required: bool,
}

/// Complete, pre-allocated Landlock enforcement plan built BEFORE `fork()`.
#[derive(Debug, Clone)]
pub struct PreparedLandlockPlan {
    pub abi: u32,
    pub tier: EnforcementTier,
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
    pub path_rules: Vec<PreparedPathRule>,
    pub allow_proc_self: bool,
    pub connect_tcp_port: Option<u16>,
}

/// Standard read-only system paths (never includes `$HOME` or `/etc` root).
const SYSTEM_RO_PATHS: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/alternatives",
];

const DEVICE_RW_PATHS: &[&str] = &["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"];

/// Only `/dev/tty` is allowed by default; `/dev/pts` and `/dev/ptmx` are NEVER allowed
/// globally to prevent cross-TTY hijacking (`CRIT-01`). When an isolated PTY is active, ONLY
/// that single session's exact slave path (e.g. `/dev/pts/7`) is added dynamically.
const TTY_DEVICE_PATHS: &[&str] = &["/dev/tty"];

/// Safe global `/proc` files allowed read-only in Tier 2 (NEVER `/proc` root!).
const TIER2_SAFE_PROC_PATHS: &[&str] = &[
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/version",
    "/proc/filesystems",
    "/proc/sys/kernel/random/uuid",
];

/// Builds a pre-allocated Landlock plan BEFORE `fork()`.
///
/// Validates fail-closed that neither `/` nor `$HOME` nor any `hard_deny_paths` entry is ever
/// added to the allowlist.
pub fn prepare_landlock_plan(
    spec: &SandboxSpec,
    tier: EnforcementTier,
    abi: u32,
    proxy_port: Option<u16>,
    resolved_exec_path: &Path,
    pty_slave_path: Option<&Path>,
) -> Result<PreparedLandlockPlan, LinuxSandboxError> {
    if abi == 0 {
        return Err(LinuxSandboxError::LandlockUnavailable(
            "detected Landlock ABI 0".into(),
        ));
    }

    let handled_access_fs = handled_fs_for_abi(abi);
    let handled_access_net = match tier {
        EnforcementTier::LinuxTier2 if abi >= 4 => {
            let mut net = NET_CONNECT_TCP;
            if !spec.policy.network.allow_loopback_bind_tier2 {
                net |= NET_BIND_TCP;
            }
            if abi >= 10 {
                net |= NET_BIND_UDP | NET_CONNECT_SEND_UDP;
            }
            net
        }
        _ => 0,
    };
    let scoped = Scope::from_all(abi_from_u32(abi)).bits();

    // Derive forbidden `$HOME` roots from `spec.env["HOME"]` AND host `HOME` (plus any parent
    // inferred from `hard_deny_paths`) so neither can ever be allowed (`LOW-03`).
    let mut forbidden_homes: Vec<PathBuf> = Vec::new();
    if let Some(spec_home) = spec.env.get("HOME").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(spec_home);
        if let Ok(canon) = std::fs::canonicalize(&p) {
            forbidden_homes.push(canon);
        }
        forbidden_homes.push(p);
    }
    if let Some(host_home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(host_home);
        if let Ok(canon) = std::fs::canonicalize(&p) {
            forbidden_homes.push(canon);
        }
        forbidden_homes.push(p);
    }
    forbidden_homes.sort();
    forbidden_homes.dedup();

    let mut path_rules = Vec::with_capacity(64);
    let mut seen: BTreeSet<(PathBuf, u8)> = BTreeSet::new();

    // 1. System read-only roots (added if they exist on this host).
    for &p in SYSTEM_RO_PATHS {
        let path = Path::new(p);
        if path.exists() {
            push_rule(
                &mut path_rules,
                &mut seen,
                path,
                PathAccessKind::ReadOnly,
                false,
            )?;
        }
    }

    // 2. Safe device nodes + `/dev/tty` + ONLY this session's exact isolated PTY slave (`CRIT-01`).
    for &p in DEVICE_RW_PATHS {
        let path = Path::new(p);
        if path.exists() {
            push_rule(
                &mut path_rules,
                &mut seen,
                path,
                PathAccessKind::DeviceReadWrite,
                false,
            )?;
        }
    }
    for &p in TTY_DEVICE_PATHS {
        let path = Path::new(p);
        if path.exists() {
            push_rule(
                &mut path_rules,
                &mut seen,
                path,
                PathAccessKind::TtyDevice,
                false,
            )?;
        }
    }
    if let Some(slave_path) = pty_slave_path {
        push_rule(
            &mut path_rules,
            &mut seen,
            slave_path,
            PathAccessKind::TtyDevice,
            true,
        )?;
    }

    // 3. Tier-specific `/proc`, `/tmp`, `/dev/shm` rules.
    let allow_proc_self = match tier {
        EnforcementTier::LinuxTier1 => {
            // Tier 1 mounts private `/proc` (CLONE_NEWPID) and empty tmpfs on `/tmp` & `/dev/shm`.
            push_rule(
                &mut path_rules,
                &mut seen,
                Path::new("/proc"),
                PathAccessKind::ReadOnly,
                true,
            )?;
            push_rule(
                &mut path_rules,
                &mut seen,
                Path::new("/tmp"),
                PathAccessKind::ReadWrite,
                true,
            )?;
            if Path::new("/dev/shm").exists() {
                push_rule(
                    &mut path_rules,
                    &mut seen,
                    Path::new("/dev/shm"),
                    PathAccessKind::ReadWrite,
                    false,
                )?;
            }
            false
        }
        EnforcementTier::LinuxTier2 => {
            // Tier 2 NEVER grants `/proc` root! Allow only safe global entries + `/proc/self` (post-fork).
            for &p in TIER2_SAFE_PROC_PATHS {
                let path = Path::new(p);
                if path.exists() {
                    push_rule(
                        &mut path_rules,
                        &mut seen,
                        path,
                        PathAccessKind::ReadOnly,
                        false,
                    )?;
                }
            }
            true
        }
        _ => {
            return Err(LinuxSandboxError::UnsupportedOs);
        }
    };

    // 4. Spec workspace, session tmpdir, optional agent_home_dir, and policy RO/RW paths.
    //    Re-validate fail-closed against `/`, `$HOME`, and `hard_deny_paths`.
    for (path, kind, required) in [
        (spec.working_dir.as_path(), PathAccessKind::ReadWrite, true),
        (
            spec.session_tmpdir.as_path(),
            PathAccessKind::ReadWrite,
            true,
        ),
    ] {
        validate_allowed_path(path, &forbidden_homes, &spec.resolved_paths.hard_deny_paths)?;
        push_rule(&mut path_rules, &mut seen, path, kind, required)?;
    }

    if let Some(ref agent_home) = spec.agent_home_dir {
        validate_allowed_path(
            agent_home,
            &forbidden_homes,
            &spec.resolved_paths.hard_deny_paths,
        )?;
        push_rule(
            &mut path_rules,
            &mut seen,
            agent_home,
            PathAccessKind::ReadWrite,
            true,
        )?;
    }

    for ro in &spec.resolved_paths.read_only_paths {
        validate_allowed_path(ro, &forbidden_homes, &spec.resolved_paths.hard_deny_paths)?;
        if ro.exists() {
            push_rule(
                &mut path_rules,
                &mut seen,
                ro,
                PathAccessKind::ReadOnly,
                false,
            )?;
        }
    }

    for rw in &spec.resolved_paths.read_write_paths {
        validate_allowed_path(rw, &forbidden_homes, &spec.resolved_paths.hard_deny_paths)?;
        if rw.exists() {
            push_rule(
                &mut path_rules,
                &mut seen,
                rw,
                PathAccessKind::ReadWrite,
                false,
            )?;
        }
    }

    // 5. Allow ONLY the exact executed binary file RO/EXEC if it sits outside standard system roots
    //    (e.g. Cargo test binaries or `~/.cargo/bin/tool`), never exposing its parent directory!
    let exec_canon = std::fs::canonicalize(resolved_exec_path)
        .unwrap_or_else(|_| resolved_exec_path.to_path_buf());
    if !is_under_standard_system_root(&exec_canon) {
        validate_allowed_path(
            &exec_canon,
            &forbidden_homes,
            &spec.resolved_paths.hard_deny_paths,
        )?;
        push_rule(
            &mut path_rules,
            &mut seen,
            &exec_canon,
            PathAccessKind::ReadOnly,
            true,
        )?;
    }

    let connect_tcp_port = if tier == EnforcementTier::LinuxTier2 && abi >= 4 {
        proxy_port.filter(|&p| p > 0)
    } else {
        None
    };

    Ok(PreparedLandlockPlan {
        abi,
        tier,
        handled_access_fs,
        handled_access_net,
        scoped,
        path_rules,
        allow_proc_self,
        connect_tcp_port,
    })
}

/// Applies the prepared Landlock plan inside the single-threaded child process after `fork()`
/// and after any `CLONE_NEWNS` mounts.
///
/// Strictly async-signal-safe: performs ZERO heap allocations and closes every temporary FD
/// immediately before returning.
pub fn apply_landlock_in_child(plan: &PreparedLandlockPlan) -> Result<(), i32> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: plan.handled_access_fs,
        handled_access_net: plan.handled_access_net,
        scoped: plan.scoped,
    };

    // Match the exact struct size known to this kernel ABI so older kernels (5.13..6.11) never
    // reject trailing zero fields with E2BIG/EINVAL.
    let attr_size = if plan.abi >= 6 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else if plan.abi >= 4 {
        std::mem::size_of::<u64>() * 2
    } else {
        std::mem::size_of::<u64>()
    };

    // SAFETY: `attr` is initialized and `attr_size <= size_of::<LandlockRulesetAttr>()`.
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(last_errno());
    }
    let ruleset_fd = ruleset_fd as i32;

    let res = (|| -> Result<(), i32> {
        for rule in &plan.path_rules {
            add_path_rule_raw(
                ruleset_fd,
                rule.path.as_ptr(),
                rule.kind,
                plan.handled_access_fs,
                rule.required,
            )?;
        }

        if plan.allow_proc_self {
            // Opened INSIDE the child so `/proc/self` resolves strictly to `/proc/<child_pid>`.
            add_path_rule_raw(
                ruleset_fd,
                c"/proc/self".as_ptr(),
                PathAccessKind::ReadOnly,
                plan.handled_access_fs,
                false,
            )?;
        }

        if let Some(port) = plan.connect_tcp_port
            && (plan.handled_access_net & NET_CONNECT_TCP) != 0
        {
            let net_attr = LandlockNetPortAttr {
                allowed_access: NET_CONNECT_TCP,
                port: u64::from(port),
            };
            // SAFETY: `ruleset_fd` is valid and `net_attr` is a valid `landlock_net_port_attr`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &net_attr as *const LandlockNetPortAttr,
                    0u32,
                )
            };
            if rc != 0 {
                return Err(last_errno());
            }
        }

        // `PR_SET_NO_NEW_PRIVS` is required for unprivileged `landlock_restrict_self`.
        // SAFETY: integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(last_errno());
        }

        let restrict_flags = if plan.abi >= 8 {
            LANDLOCK_RESTRICT_SELF_TSYNC
        } else {
            0u32
        };
        // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor.
        let rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, restrict_flags) };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok(())
    })();

    // SAFETY: `ruleset_fd` is an open file descriptor owned by this function.
    unsafe {
        libc::close(ruleset_fd);
    }
    res
}

fn add_path_rule_raw(
    ruleset_fd: i32,
    cpath: *const libc::c_char,
    kind: PathAccessKind,
    handled_fs: u64,
    required: bool,
) -> Result<(), i32> {
    // SAFETY: `cpath` is a valid NUL-terminated path pointer.
    let parent_fd = unsafe { libc::open(cpath, libc::O_PATH | libc::O_CLOEXEC) };
    if parent_fd < 0 {
        let err = last_errno();
        if !required && (err == libc::ENOENT || err == libc::ENOTDIR || err == libc::EACCES) {
            return Ok(());
        }
        return Err(err);
    }

    let result = (|| -> Result<(), i32> {
        // SAFETY: `libc::stat` is plain-old-data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent_fd` is a valid open descriptor and `st` is a valid out-pointer.
        if unsafe { libc::fstat(parent_fd, &mut st) } != 0 {
            return Err(last_errno());
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = access_mask_for(kind, is_dir, handled_fs);
        if allowed_access == 0 {
            return Ok(());
        }

        let path_attr = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd,
        };
        // SAFETY: `ruleset_fd` and `parent_fd` are valid descriptors; `path_attr` is packed per UAPI.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &path_attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok(())
    })();

    // SAFETY: `parent_fd` is an open file descriptor owned by this function.
    unsafe {
        libc::close(parent_fd);
    }
    result
}

pub(crate) fn handled_fs_for_abi(abi: u32) -> u64 {
    AccessFs::from_all(abi_from_u32(abi)).bits()
}

fn access_mask_for(kind: PathAccessKind, is_dir: bool, handled_fs: u64) -> u64 {
    let raw = match kind {
        // NEVER grants REFER on read-only paths!
        PathAccessKind::ReadOnly => FS_READ_FILE | FS_EXECUTE | FS_READ_DIR,
        // RW grants REFER on directories (when ABI >= 2) and TRUNCATE (when ABI >= 3).
        // Deliberately omits MAKE_CHAR, MAKE_BLOCK, IOCTL_DEV, and RESOLVE_UNIX.
        PathAccessKind::ReadWrite => {
            FS_EXECUTE
                | FS_WRITE_FILE
                | FS_READ_FILE
                | FS_READ_DIR
                | FS_REMOVE_DIR
                | FS_REMOVE_FILE
                | FS_MAKE_DIR
                | FS_MAKE_REG
                | FS_MAKE_SOCK
                | FS_MAKE_FIFO
                | FS_MAKE_SYM
                | FS_REFER
                | FS_TRUNCATE
        }
        PathAccessKind::DeviceReadWrite => FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE,
        PathAccessKind::TtyDevice => FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | FS_IOCTL_DEV,
    };

    let masked = if is_dir { raw } else { raw & FS_FILE_ONLY_MASK };
    masked & handled_fs
}

fn push_rule(
    rules: &mut Vec<PreparedPathRule>,
    seen: &mut BTreeSet<(PathBuf, u8)>,
    path: &Path,
    kind: PathAccessKind,
    required: bool,
) -> Result<(), LinuxSandboxError> {
    let kind_id = match kind {
        PathAccessKind::ReadOnly => 0,
        PathAccessKind::ReadWrite => 1,
        PathAccessKind::DeviceReadWrite => 2,
        PathAccessKind::TtyDevice => 3,
    };
    if !seen.insert((path.to_path_buf(), kind_id)) {
        return Ok(());
    }
    let cstr = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        LinuxSandboxError::NamespaceSetupFailed(format!(
            "path contains interior NUL byte: {}",
            path.display()
        ))
    })?;
    rules.push(PreparedPathRule {
        path: cstr,
        kind,
        required,
    });
    Ok(())
}

fn validate_allowed_path(
    path: &Path,
    forbidden_homes: &[PathBuf],
    hard_deny_paths: &[PathBuf],
) -> Result<(), LinuxSandboxError> {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if resolved == Path::new("/") || resolved.as_os_str().is_empty() {
        return Err(LinuxSandboxError::NamespaceSetupFailed(
            "refusing to add root '/' or empty path to Landlock allowlist".into(),
        ));
    }
    for home in forbidden_homes {
        if resolved == *home || path == home.as_path() {
            return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
                "refusing to add $HOME ({}) to Landlock allowlist",
                home.display()
            )));
        }
    }
    for denied in hard_deny_paths {
        for candidate in [path, resolved.as_path()] {
            if candidate == denied.as_path()
                || candidate.starts_with(denied)
                || denied.starts_with(candidate)
            {
                return Err(LinuxSandboxError::NamespaceSetupFailed(format!(
                    "refusing to allow path '{}' conflicting with hard-denied path '{}'",
                    candidate.display(),
                    denied.display()
                )));
            }
        }
    }
    Ok(())
}

fn is_under_standard_system_root(path: &Path) -> bool {
    const ROOTS: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];
    ROOTS.iter().any(|r| path.starts_with(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_never_grants_refer_or_write() {
        let handled = handled_fs_for_abi(9);
        let ro_dir = access_mask_for(PathAccessKind::ReadOnly, true, handled);
        assert_eq!(ro_dir & FS_REFER, 0, "RO dir must NEVER grant REFER");
        assert_eq!(ro_dir & FS_WRITE_FILE, 0);
        assert_eq!(ro_dir & FS_TRUNCATE, 0);
        assert_eq!(ro_dir & FS_RESOLVE_UNIX, 0);
        assert_ne!(ro_dir & FS_READ_FILE, 0);
        assert_ne!(ro_dir & FS_READ_DIR, 0);

        let ro_file = access_mask_for(PathAccessKind::ReadOnly, false, handled);
        assert_eq!(ro_file & FS_READ_DIR, 0, "file mask must exclude READ_DIR");
    }

    #[test]
    fn readwrite_grants_refer_only_on_dirs_and_never_resolve_unix() {
        let handled = handled_fs_for_abi(9);
        let rw_dir = access_mask_for(PathAccessKind::ReadWrite, true, handled);
        assert_ne!(rw_dir & FS_REFER, 0);
        assert_ne!(rw_dir & FS_TRUNCATE, 0);
        assert_eq!(rw_dir & FS_RESOLVE_UNIX, 0);
        assert_eq!(rw_dir & FS_IOCTL_DEV, 0);
        assert_eq!(rw_dir & (AccessFs::MakeChar as u64), 0);

        let rw_file = access_mask_for(PathAccessKind::ReadWrite, false, handled);
        assert_eq!(rw_file & FS_REFER, 0);
        assert_eq!(rw_file & FS_READ_DIR, 0);
        assert_ne!(rw_file & FS_WRITE_FILE, 0);
        assert_ne!(rw_file & FS_TRUNCATE, 0);
    }

    #[test]
    fn handled_fs_scales_by_abi() {
        let v1 = handled_fs_for_abi(1);
        assert_eq!(v1 & FS_REFER, 0);
        assert_eq!(v1 & FS_TRUNCATE, 0);

        let v2 = handled_fs_for_abi(2);
        assert_ne!(v2 & FS_REFER, 0);
        assert_eq!(v2 & FS_TRUNCATE, 0);

        let v3 = handled_fs_for_abi(3);
        assert_ne!(v3 & FS_TRUNCATE, 0);
        assert_eq!(v3 & FS_IOCTL_DEV, 0);

        let v5 = handled_fs_for_abi(5);
        assert_ne!(v5 & FS_IOCTL_DEV, 0);
        assert_eq!(v5 & FS_RESOLVE_UNIX, 0);

        let v9 = handled_fs_for_abi(9);
        assert_ne!(v9 & FS_RESOLVE_UNIX, 0);
    }
}
