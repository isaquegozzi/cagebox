use crate::error::LinuxSandboxError;
use crate::probe::last_errno;
use cagebox_policy::EnforcementTier;
use seccompiler::{BpfProgram, sock_filter};
use std::collections::HashMap;

// cBPF instruction classes & flags (`linux/filter.h`).
const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_AND: u16 = 0x50;
const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;

// Seccomp return values (`linux/seccomp.h`).
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

// `struct seccomp_data` offsets.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARGS: u32 = 16;

// Linux audit architecture constants (`linux/audit.h`).
#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

// x32 ABI syscall marker bit on x86_64 (`__X32_SYSCALL_BIT`).
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Terminal injection ioctl request codes (32-bit unsigned int).
const TIOCSTI_CMD: u32 = 0x5412;
const TIOCLINUX_CMD: u32 = 0x541C;

// Socket type mask (`SOCK_TYPE_MASK` in Linux `net/socket.c`).
const SOCK_TYPE_MASK: u32 = 0x0000_000F;

// Allowed address families in Tier 2 strict allowlist (`CRIT-03`).
const AF_UNIX_U32: u32 = libc::AF_UNIX as u32;
const AF_INET_U32: u32 = libc::AF_INET as u32;
const AF_INET6_U32: u32 = libc::AF_INET6 as u32;

const SOCK_STREAM_U32: u32 = libc::SOCK_STREAM as u32;
const IPPROTO_TCP_U32: u32 = libc::IPPROTO_TCP as u32;

/// Configuration inputs used to pre-compile the seccomp-bpf program before `fork()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompConfig {
    pub tier: EnforcementTier,
    pub landlock_abi: u32,
    pub strict_unix_sockets_tier2: bool,
}

/// Pre-compiled, auditable seccomp-bpf filter ready to install post-`fork()` with zero allocations.
#[derive(Debug, Clone)]
pub struct CompiledSeccompFilter {
    instructions: BpfProgram,
}

impl CompiledSeccompFilter {
    /// Returns the compiled BPF instructions for inspection/testing.
    pub fn instructions(&self) -> &[sock_filter] {
        &self.instructions
    }

    /// Installs `PR_SET_NO_NEW_PRIVS` and the compiled seccomp-bpf filter in the current thread.
    ///
    /// Strictly async-signal-safe: performs zero heap allocations.
    pub fn apply_in_child(&self) -> Result<(), i32> {
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(last_errno());
        }

        let Ok(len) = u16::try_from(self.instructions.len()) else {
            return Err(libc::EINVAL);
        };
        let prog = libc::sock_fprog {
            len,
            // `seccompiler::sock_filter` is `#[repr(C)]` layout-identical to `libc::sock_filter`.
            filter: self.instructions.as_ptr().cast::<libc::sock_filter>()
                as *mut libc::sock_filter,
        };
        // SAFETY: `prog` points to our valid, immutable BPF instruction slice for the duration
        // of the syscall (kernel copies the BPF program immediately).
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog,
            )
        };
        if rc != 0 {
            return Err(last_errno());
        }
        Ok(())
    }
}

/// Offset of the low 32-bit word of `seccomp_data.args[idx]`.
///
/// Linux `ioctl(int, unsigned int cmd, ...)` and `socket(int domain, int type, int proto)` read
/// 32-bit integer arguments; loading the low 32-bit word defeats 64-bit upper-bits bypasses such
/// as `ioctl(0, 0x1_0000_5412)` (`EXP-031`).
const fn arg_lo_offset(idx: u32) -> u32 {
    #[cfg(target_endian = "little")]
    {
        OFFSET_ARGS + idx * 8
    }
    #[cfg(target_endian = "big")]
    {
        OFFSET_ARGS + idx * 8 + 4
    }
}

/// Compiles the hardened CageBox seccomp-bpf filter before `fork()`.
pub fn compile_seccomp_filter(
    cfg: &SeccompConfig,
) -> Result<CompiledSeccompFilter, LinuxSandboxError> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cfg;
        return Err(LinuxSandboxError::SeccompFailed(
            "unsupported CPU architecture for seccomp-bpf audit arch validation".into(),
        ));
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut b = BpfBuilder::new();

        // 1. Validate `seccomp_data.arch` strictly equals the native 64-bit architecture.
        //    Blocks 32-bit compat syscalls (`int 0x80` / `AUDIT_ARCH_I386`) with EPERM.
        b.ld_abs_w(OFFSET_ARCH);
        b.jne_k(NATIVE_AUDIT_ARCH, "ret_eperm");

        // 2. Load `seccomp_data.nr` and reject x32 syscalls (`nr & 0x40000000 != 0`) on x86_64.
        b.ld_abs_w(OFFSET_NR);
        #[cfg(target_arch = "x86_64")]
        b.jset_k(X32_SYSCALL_BIT, "ret_eperm");

        // 3. Block dangerous escape / inspection / io_uring / namespace / keyring / module syscalls
        //    in BOTH Tier 1 & Tier 2 (`CRIT-03`).
        let blocked_syscalls: &[i64] = &[
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_bpf,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_open_by_handle_at,
            libc::SYS_perf_event_open,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
        ];
        for &nr in blocked_syscalls {
            let nr_u32 = u32::try_from(nr).map_err(|_| {
                LinuxSandboxError::SeccompFailed(format!("syscall number out of range: {nr}"))
            })?;
            b.jeq_k(nr_u32, "ret_eperm");
        }

        // 4. ABI < 3 gap closure in BOTH Tier 1 & Tier 2: block `truncate(2)` because Landlock
        //    ABI v1-v2 lacks `LANDLOCK_ACCESS_FS_TRUNCATE` (`CRIT-03`).
        if cfg.landlock_abi < 3 {
            let nr_u32 = u32::try_from(libc::SYS_truncate).map_err(|_| {
                LinuxSandboxError::SeccompFailed("SYS_truncate out of range".into())
            })?;
            b.jeq_k(nr_u32, "ret_eperm");
        }

        // 5. Dispatch `ioctl(2)` to 32-bit masked TIOCSTI / TIOCLINUX check (both tiers).
        let ioctl_nr = u32::try_from(libc::SYS_ioctl)
            .map_err(|_| LinuxSandboxError::SeccompFailed("SYS_ioctl out of range".into()))?;
        b.jeq_k(ioctl_nr, "check_ioctl");

        // 6. Tier 2: dispatch `socket(2)` and `socketpair(2)` to strict address-family allowlists.
        if cfg.tier == EnforcementTier::LinuxTier2 {
            let socket_nr = u32::try_from(libc::SYS_socket)
                .map_err(|_| LinuxSandboxError::SeccompFailed("SYS_socket out of range".into()))?;
            b.jeq_k(socket_nr, "check_socket");

            let socketpair_nr = u32::try_from(libc::SYS_socketpair).map_err(|_| {
                LinuxSandboxError::SeccompFailed("SYS_socketpair out of range".into())
            })?;
            b.jeq_k(socketpair_nr, "check_socketpair");
        }

        // Default allow for all other native syscalls (confined by Landlock & namespaces).
        b.jmp("ret_allow");

        // `ioctl(fd, cmd, arg)` — check lower 32 bits of `args[1]`.
        b.label("check_ioctl");
        b.ld_abs_w(arg_lo_offset(1));
        b.jeq_k(TIOCSTI_CMD, "ret_eperm");
        b.jeq_k(TIOCLINUX_CMD, "ret_eperm");
        b.jmp("ret_allow");

        // Tier 2 STRICT ALLOWLIST for `socket(domain, type, protocol)` and `socketpair(...)` (`CRIT-03`).
        // Blocks AF_NETLINK, AF_TIPC, AF_SMC, AF_PACKET, AF_VSOCK, AF_BLUETOOTH, AF_ALG, AF_XDP, AF_CAN, etc.
        if cfg.tier == EnforcementTier::LinuxTier2 {
            b.label("check_socket");
            b.ld_abs_w(arg_lo_offset(0));
            b.jeq_k(AF_INET_U32, "check_inet_socket");
            b.jeq_k(AF_INET6_U32, "check_inet_socket");
            if !cfg.strict_unix_sockets_tier2 {
                b.jeq_k(AF_UNIX_U32, "ret_allow");
            }
            b.jmp("ret_eperm");

            // Allow ONLY `(args[1] & 0xF) == SOCK_STREAM` AND `(args[2] == 0 || args[2] == IPPROTO_TCP)`.
            b.label("check_inet_socket");
            b.ld_abs_w(arg_lo_offset(1));
            b.and_k(SOCK_TYPE_MASK);
            b.jne_k(SOCK_STREAM_U32, "ret_eperm");
            b.ld_abs_w(arg_lo_offset(2));
            b.jeq_k(0, "ret_allow");
            b.jeq_k(IPPROTO_TCP_U32, "ret_allow");
            b.jmp("ret_eperm");

            // `socketpair(domain, type, protocol, sv)` — allow ONLY `AF_UNIX` when `!strict_unix_sockets_tier2`.
            b.label("check_socketpair");
            if !cfg.strict_unix_sockets_tier2 {
                b.ld_abs_w(arg_lo_offset(0));
                b.jeq_k(AF_UNIX_U32, "ret_allow");
            }
            b.jmp("ret_eperm");
        }

        b.label("ret_eperm");
        b.ret_k(SECCOMP_RET_ERRNO | ((libc::EPERM as u32) & 0xFFFF));

        b.label("ret_allow");
        b.ret_k(SECCOMP_RET_ALLOW);

        let instructions = b.finish()?;
        Ok(CompiledSeccompFilter { instructions })
    }
}

/// Minimal label-resolving cBPF assembler (eliminates manual jump-offset mistakes).
enum PendingInsn {
    Raw(sock_filter),
    Jeq { k: u32, target: &'static str },
    Jne { k: u32, target: &'static str },
    Jset { k: u32, target: &'static str },
    Ja { target: &'static str },
}

struct BpfBuilder {
    insns: Vec<PendingInsn>,
    labels: HashMap<&'static str, usize>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(64),
            labels: HashMap::new(),
        }
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.insns.len());
    }

    fn ld_abs_w(&mut self, offset: u32) {
        self.insns.push(PendingInsn::Raw(sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: offset,
        }));
    }

    fn and_k(&mut self, mask: u32) {
        self.insns.push(PendingInsn::Raw(sock_filter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: mask,
        }));
    }

    fn ret_k(&mut self, value: u32) {
        self.insns.push(PendingInsn::Raw(sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: value,
        }));
    }

    fn jeq_k(&mut self, k: u32, target: &'static str) {
        self.insns.push(PendingInsn::Jeq { k, target });
    }

    fn jne_k(&mut self, k: u32, target: &'static str) {
        self.insns.push(PendingInsn::Jne { k, target });
    }

    fn jset_k(&mut self, k: u32, target: &'static str) {
        self.insns.push(PendingInsn::Jset { k, target });
    }

    fn jmp(&mut self, target: &'static str) {
        self.insns.push(PendingInsn::Ja { target });
    }

    fn resolve_rel(&self, idx: usize, target: &'static str) -> Result<usize, LinuxSandboxError> {
        let dst = *self.labels.get(target).ok_or_else(|| {
            LinuxSandboxError::SeccompFailed(format!("undefined BPF label '{target}'"))
        })?;
        let next = idx + 1;
        if dst < next {
            return Err(LinuxSandboxError::SeccompFailed(format!(
                "backward BPF jump to '{target}' is forbidden"
            )));
        }
        Ok(dst - next)
    }

    fn finish(self) -> Result<BpfProgram, LinuxSandboxError> {
        let mut out = Vec::with_capacity(self.insns.len());
        for (idx, insn) in self.insns.iter().enumerate() {
            match insn {
                PendingInsn::Raw(sf) => out.push(sf.clone()),
                &PendingInsn::Jeq { k, target } => {
                    let rel = self.resolve_rel(idx, target)?;
                    let jt = u8::try_from(rel).map_err(|_| {
                        LinuxSandboxError::SeccompFailed(format!(
                            "BPF conditional jump offset overflow for '{target}': {rel}"
                        ))
                    })?;
                    out.push(sock_filter {
                        code: BPF_JMP | BPF_JEQ | BPF_K,
                        jt,
                        jf: 0,
                        k,
                    });
                }
                &PendingInsn::Jne { k, target } => {
                    let rel = self.resolve_rel(idx, target)?;
                    let jf = u8::try_from(rel).map_err(|_| {
                        LinuxSandboxError::SeccompFailed(format!(
                            "BPF conditional jump offset overflow for '{target}': {rel}"
                        ))
                    })?;
                    out.push(sock_filter {
                        code: BPF_JMP | BPF_JEQ | BPF_K,
                        jt: 0,
                        jf,
                        k,
                    });
                }
                &PendingInsn::Jset { k, target } => {
                    let rel = self.resolve_rel(idx, target)?;
                    let jt = u8::try_from(rel).map_err(|_| {
                        LinuxSandboxError::SeccompFailed(format!(
                            "BPF JSET jump offset overflow for '{target}': {rel}"
                        ))
                    })?;
                    out.push(sock_filter {
                        code: BPF_JMP | BPF_JSET | BPF_K,
                        jt,
                        jf: 0,
                        k,
                    });
                }
                &PendingInsn::Ja { target } => {
                    let rel = self.resolve_rel(idx, target)?;
                    let k = u32::try_from(rel).map_err(|_| {
                        LinuxSandboxError::SeccompFailed(format!(
                            "BPF JA jump offset overflow for '{target}': {rel}"
                        ))
                    })?;
                    out.push(sock_filter {
                        code: BPF_JMP | BPF_JA,
                        jt: 0,
                        jf: 0,
                        k,
                    });
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny in-process cBPF interpreter so we can deterministically verify every branch
    /// (including 32-bit compat arch, x32 bit, 64-bit upper-bits ioctl, and Tier 2 socket flags).
    fn eval_bpf(prog: &[sock_filter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_ne_bytes());
        data[4..8].copy_from_slice(&arch.to_ne_bytes());
        for (i, &arg) in args.iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&arg.to_ne_bytes());
        }

        let mut acc = 0u32;
        let mut pc = 0usize;
        while pc < prog.len() {
            let insn = &prog[pc];
            pc += 1;
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    let off = insn.k as usize;
                    acc = u32::from_ne_bytes([
                        data[off],
                        data[off + 1],
                        data[off + 2],
                        data[off + 3],
                    ]);
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                    acc &= insn.k;
                }
                c if c == (BPF_JMP | BPF_JA) => {
                    pc += insn.k as usize;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += if acc == insn.k {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    pc += if (acc & insn.k) != 0 {
                        insn.jt as usize
                    } else {
                        insn.jf as usize
                    };
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode 0x{other:x}"),
            }
        }
        panic!("BPF program fell off the end");
    }

    const EPERM_RET: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    #[test]
    fn seccomp_blocks_compat_arch_x32_ioctl_high_bits_and_dangerous_syscalls() {
        let filter = compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier1,
            landlock_abi: 6,
            strict_unix_sockets_tier2: false,
        })
        .expect("compile tier1 filter");
        let prog = filter.instructions();

        // Wrong arch (i386 = 0x40000003) -> EPERM
        assert_eq!(eval_bpf(prog, 0x4000_0003, 1, [0; 6]), EPERM_RET);

        // x32 syscall on x86_64 -> EPERM
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                (libc::SYS_getpid as u32) | X32_SYSCALL_BIT,
                [0; 6]
            ),
            EPERM_RET
        );

        // Normal syscall -> ALLOW
        assert_eq!(
            eval_bpf(prog, NATIVE_AUDIT_ARCH, libc::SYS_getpid as u32, [0; 6]),
            SECCOMP_RET_ALLOW
        );

        // High-bits TIOCSTI bypass (`EXP-031`) -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_ioctl as u32,
                [0, 0x1_0000_5412, 0, 0, 0, 0]
            ),
            EPERM_RET
        );
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_ioctl as u32,
                [0, 0xFFFF_FFFF_0000_541C, 0, 0, 0, 0]
            ),
            EPERM_RET
        );
        // Safe ioctl (TCGETS = 0x5401) -> ALLOW
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_ioctl as u32,
                [0, 0x5401, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );

        // Dangerous syscalls -> EPERM (both Tier 1 and Tier 2)
        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_bpf,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_open_by_handle_at,
            libc::SYS_perf_event_open,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
        ] {
            assert_eq!(
                eval_bpf(prog, NATIVE_AUDIT_ARCH, nr as u32, [0; 6]),
                EPERM_RET,
                "syscall {nr} must be blocked"
            );
        }

        // Tier 1 with ABI < 3 ALSO blocks `truncate(2)` (`CRIT-03`).
        let t1_abi2 = compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier1,
            landlock_abi: 2,
            strict_unix_sockets_tier2: false,
        })
        .expect("compile tier1 abi2 filter");
        assert_eq!(
            eval_bpf(
                t1_abi2.instructions(),
                NATIVE_AUDIT_ARCH,
                libc::SYS_truncate as u32,
                [0; 6]
            ),
            EPERM_RET
        );
    }

    #[test]
    fn seccomp_tier2_socket_and_truncate_rules() {
        let filter = compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier2,
            landlock_abi: 2, // < 3 -> truncate(2) blocked
            strict_unix_sockets_tier2: true,
        })
        .expect("compile tier2 filter");
        let prog = filter.instructions();

        // TCP SOCK_STREAM with SOCK_CLOEXEC|SOCK_NONBLOCK + proto 0 or IPPROTO_TCP -> ALLOW
        let stream_flags = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64;
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socket as u32,
                [libc::AF_INET as u64, stream_flags, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socket as u32,
                [
                    libc::AF_INET6 as u64,
                    stream_flags,
                    libc::IPPROTO_TCP as u64,
                    0,
                    0,
                    0
                ]
            ),
            SECCOMP_RET_ALLOW
        );

        // UDP SOCK_DGRAM with SOCK_CLOEXEC|SOCK_NONBLOCK -> EPERM (`EXP-031`)
        let dgram_flags = (libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64;
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socket as u32,
                [libc::AF_INET as u64, dgram_flags, 0, 0, 0, 0]
            ),
            EPERM_RET
        );
        // SOCK_RAW -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socket as u32,
                [libc::AF_INET as u64, libc::SOCK_RAW as u64, 1, 0, 0, 0]
            ),
            EPERM_RET
        );
        // SOCK_STREAM with non-TCP protocol (e.g. SCTP=132) -> EPERM
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socket as u32,
                [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 132, 0, 0, 0]
            ),
            EPERM_RET
        );
        // Strict allowlist blocks AF_NETLINK (16), AF_PACKET (17), AF_CAN (29), AF_TIPC (30),
        // AF_BLUETOOTH (31), AF_ALG (38), AF_VSOCK (40), AF_SMC (43), AF_XDP (44), and AF_UNIX (strict)
        for fam in [16u32, 17, 29, 30, 31, 38, 40, 43, 44, AF_UNIX_U32] {
            assert_eq!(
                eval_bpf(
                    prog,
                    NATIVE_AUDIT_ARCH,
                    libc::SYS_socket as u32,
                    [fam as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
                ),
                EPERM_RET,
                "family {fam} must be blocked"
            );
        }
        // socketpair blocked when strict_unix_sockets_tier2 = true
        assert_eq!(
            eval_bpf(
                prog,
                NATIVE_AUDIT_ARCH,
                libc::SYS_socketpair as u32,
                [AF_UNIX_U32 as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
            ),
            EPERM_RET
        );

        // With strict_unix_sockets_tier2 = false, socketpair(AF_UNIX) allowed, socketpair(AF_INET) denied!
        let relaxed = compile_seccomp_filter(&SeccompConfig {
            tier: EnforcementTier::LinuxTier2,
            landlock_abi: 6,
            strict_unix_sockets_tier2: false,
        })
        .expect("compile relaxed tier2");
        assert_eq!(
            eval_bpf(
                relaxed.instructions(),
                NATIVE_AUDIT_ARCH,
                libc::SYS_socketpair as u32,
                [AF_UNIX_U32 as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                relaxed.instructions(),
                NATIVE_AUDIT_ARCH,
                libc::SYS_socketpair as u32,
                [AF_INET_U32 as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
            ),
            EPERM_RET
        );

        // truncate(2) blocked when ABI < 3
        assert_eq!(
            eval_bpf(prog, NATIVE_AUDIT_ARCH, libc::SYS_truncate as u32, [0; 6]),
            EPERM_RET
        );
    }
}
