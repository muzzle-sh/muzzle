//! LNX pure logic, on every host: the seccomp program (evaluated with a classic-BPF interpreter
//! for both architectures), Landlock rights, address classification, and the feature/layer
//! decision. Kernel behavior is tested in `lnx_enforce` on Linux.

use std::net::{IpAddr, SocketAddr};

use sandbox_linux::addr::{Class, classify, connect_target, unmap};
use sandbox_linux::detect::{Features, LandlockMissing, REQUIREMENT, check};
use sandbox_linux::landlock::*;
use sandbox_linux::seccomp::*;

// ---------------------------------------------------------------------------------------------
// A classic-BPF interpreter over `struct seccomp_data`.

fn eval(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        data[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes());
    }
    let (mut a, mut x) = (0u32, 0u32);
    let mut mem = [0u32; 16];
    let mut pc = 0usize;
    for _ in 0..100_000 {
        let i = prog
            .get(pc)
            .copied()
            .unwrap_or_else(|| panic!("fell off the program at {pc}"));
        pc += 1;
        let k = i.k;
        match i.code {
            0x20 => {
                // ld [k]
                let o = k as usize;
                assert!(o.is_multiple_of(4) && o + 4 <= 64, "bad load offset {o}");
                a = u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
            }
            0x00 => a = k,               // ld #k
            0x01 => x = k,               // ldx #k
            0x60 => a = mem[k as usize], // ld M[k]
            0x61 => x = mem[k as usize], // ldx M[k]
            0x02 => mem[k as usize] = a, // st
            0x03 => mem[k as usize] = x, // stx
            0x04 => a = a.wrapping_add(k),
            0x14 => a = a.wrapping_sub(k),
            0x54 => a &= k,
            0x44 => a |= k,
            0x74 => a >>= k,
            0x64 => a <<= k,
            0x5c => a &= x,
            0x4c => a |= x,
            0x07 => x = a, // tax
            0x87 => a = x, // txa
            0x05 => pc += k as usize,
            0x15 | 0x25 | 0x35 | 0x45 | 0x1d | 0x2d | 0x3d | 0x4d => {
                let rhs = if i.code & 0x08 != 0 { x } else { k };
                let t = match i.code & 0xf0 {
                    0x10 => a == rhs,
                    0x20 => a > rhs,
                    0x30 => a >= rhs,
                    0x40 => a & rhs != 0,
                    _ => unreachable!(),
                };
                pc += if t { i.jt as usize } else { i.jf as usize };
            }
            0x06 => return k,
            0x16 => return a,
            c => panic!("unsupported BPF opcode {c:#x} at {}", pc - 1),
        }
    }
    panic!("no return")
}

const ALLOW: u32 = RET_ALLOW;
const NOTIF: u32 = RET_USER_NOTIF;
const KILL: u32 = RET_KILL_PROCESS;
fn errno(e: i32) -> u32 {
    RET_ERRNO | e as u32
}
const EPERM: i32 = 1;
const ENOSYS: i32 = 38;

struct F {
    arch: Arch,
    prog: Vec<SockFilter>,
}

impl F {
    fn new(arch: Arch, abi: u32) -> F {
        F {
            arch,
            prog: build(&FilterOptions {
                arch,
                landlock_abi: abi,
                notify: true,
            }),
        }
    }
    fn call(&self, nr: Nr, args: &[u64]) -> u32 {
        let mut a = [0u64; 6];
        a[..args.len()].copy_from_slice(args);
        eval(
            &self.prog,
            self.arch.audit(),
            nr.on(self.arch).expect("syscall exists"),
            a,
        )
    }
    fn has(&self, nr: Nr) -> bool {
        nr.on(self.arch).is_some()
    }
}

fn each(abis: &[u32], f: impl Fn(&F)) {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for abi in abis {
            f(&F::new(arch, *abi));
        }
    }
}

const ALL_ABIS: &[u32] = &[0, 1, 2, 3, 4, 5, 6];
/// High bits the kernel ignores for 32-bit arguments.
const HI: u64 = 0xdead_beef_0000_0000;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const AF_NETLINK: u64 = 16;
const AF_PACKET: u64 = 17;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x80000;

// @spec LNX-SC-001
#[test]
fn sc_001_architecture_check() {
    let x = F::new(Arch::X86_64, 4);
    let nr = sys::OPENAT.x86_64.unwrap();
    assert_eq!(
        eval(&x.prog, AUDIT_ARCH_I386, nr, [0; 6]),
        KILL,
        "i386 via int 0x80"
    );
    assert_eq!(eval(&x.prog, AUDIT_ARCH_AARCH64, nr, [0; 6]), KILL);
    assert_eq!(
        eval(&x.prog, AUDIT_ARCH_X86_64, nr | X32_SYSCALL_BIT, [0; 6]),
        errno(EPERM),
        "x32"
    );
    assert_eq!(
        eval(&x.prog, AUDIT_ARCH_X86_64, 1 | X32_SYSCALL_BIT, [0; 6]),
        errno(EPERM),
        "x32 write"
    );
    assert_eq!(eval(&x.prog, AUDIT_ARCH_X86_64, nr, [0; 6]), ALLOW);
    let a = F::new(Arch::Aarch64, 4);
    let nr = sys::OPENAT.aarch64.unwrap();
    assert_eq!(
        eval(&a.prog, AUDIT_ARCH_ARM, nr, [0; 6]),
        KILL,
        "arm compat"
    );
    assert_eq!(eval(&a.prog, AUDIT_ARCH_X86_64, nr, [0; 6]), KILL);
    assert_eq!(eval(&a.prog, AUDIT_ARCH_AARCH64, nr, [0; 6]), ALLOW);
}

// @spec LNX-SC-002, LNX-SC-003
#[test]
fn sc_003_socket_allowlist_low_32_bits() {
    each(ALL_ABIS, |f| {
        let allowed = [
            (AF_UNIX, SOCK_STREAM, 0),
            (AF_UNIX, SOCK_SEQPACKET, 0),
            (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0),
            (AF_INET, SOCK_STREAM, 0),
            (AF_INET, SOCK_STREAM, 6),
            (AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 6),
            (AF_NETLINK, SOCK_RAW, 0),
            (AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, 0),
        ];
        for (d, t, p) in allowed {
            assert_eq!(
                f.call(sys::SOCKET, &[d, t, p]),
                ALLOW,
                "{:?} socket({d},{t:#x},{p})",
                f.arch
            );
            assert_eq!(
                f.call(sys::SOCKET, &[d | HI, t | HI, p | HI]),
                ALLOW,
                "high bits ignored: socket({d},{t:#x},{p})"
            );
        }
        let denied = [
            (AF_UNIX, SOCK_DGRAM, 0),
            (AF_INET, SOCK_DGRAM, 0),
            (AF_INET, SOCK_DGRAM, 17),
            (AF_INET, SOCK_RAW, 1),
            (AF_INET, SOCK_STREAM, 132), // SCTP
            (AF_INET6, SOCK_SEQPACKET, 132),
            (AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0),
            (AF_PACKET, SOCK_RAW, 0),
            (AF_NETLINK, SOCK_RAW, 9), // NETLINK_AUDIT
            (AF_NETLINK, SOCK_RAW, 16),
            (38, SOCK_SEQPACKET, 0), // AF_ALG
            (40, SOCK_STREAM, 0),    // AF_VSOCK
        ];
        for (d, t, p) in denied {
            assert_eq!(
                f.call(sys::SOCKET, &[d, t, p]),
                errno(EPERM),
                "{:?} socket({d},{t:#x},{p})",
                f.arch
            );
            // A rule comparing 64 bits could be slipped past with high bits; the kernel
            // truncates, so the low 32 bits decide.
            assert_eq!(
                f.call(sys::SOCKET, &[d | HI, t | HI, p | HI]),
                errno(EPERM),
                "high bits: socket({d},{t:#x},{p})"
            );
        }
    });
}

// @spec LNX-SC-004
#[test]
fn sc_004_msg_fastopen_denied() {
    each(ALL_ABIS, |f| {
        let mf = MSG_FASTOPEN as u64;
        assert_eq!(f.call(sys::SENDTO, &[3, 0, 0, mf, 0, 0]), errno(EPERM));
        assert_eq!(
            f.call(sys::SENDTO, &[3, 0, 0, mf | 0x40 | HI, 0, 0]),
            errno(EPERM)
        );
        assert_eq!(f.call(sys::SENDTO, &[3, 0, 0, 0x40, 0, 0]), ALLOW);
        assert_eq!(f.call(sys::SENDMSG, &[3, 0, mf]), errno(EPERM));
        assert_eq!(f.call(sys::SENDMSG, &[3, 0, 0]), ALLOW);
        assert_eq!(f.call(sys::SENDMMSG, &[3, 0, 1, mf]), errno(EPERM));
        assert_eq!(f.call(sys::SENDMMSG, &[3, 0, 1, 0]), ALLOW);
    });
}

// @spec LNX-SC-005
#[test]
fn sc_005_denied_outright() {
    each(ALL_ABIS, |f| {
        for nr in DENIED {
            if f.has(*nr) {
                assert_eq!(
                    f.call(*nr, &[]),
                    errno(EPERM),
                    "{:?} nr {:?}",
                    f.arch,
                    nr.on(f.arch)
                );
            }
        }
    });
    assert_eq!(
        DENIED.len(),
        36,
        "the spec's lists (LNX-SC-005, LNX-SC-017)"
    );
}

// @spec LNX-SC-017
#[test]
fn sc_017_new_mount_api_denied() {
    for nr in [
        sys::FSOPEN,
        sys::FSCONFIG,
        sys::FSMOUNT,
        sys::FSPICK,
        sys::MOVE_MOUNT,
        sys::OPEN_TREE,
        sys::MOUNT_SETATTR,
    ] {
        assert!(
            DENIED
                .iter()
                .any(|d| d.on(Arch::X86_64) == nr.on(Arch::X86_64)),
            "{nr:?}"
        );
    }
    assert_eq!(
        [
            sys::OPEN_TREE,
            sys::MOVE_MOUNT,
            sys::FSOPEN,
            sys::MOUNT_SETATTR
        ]
        .map(|n| n.on(Arch::X86_64)),
        [Some(428), Some(429), Some(430), Some(442)]
    );
}

// @spec LNX-SC-002, LNX-SC-006
#[test]
fn sc_006_clone_namespaces_denied() {
    each(ALL_ABIS, |f| {
        let sigchld = 17u64;
        assert_eq!(f.call(sys::CLONE, &[sigchld]), ALLOW, "fork via clone");
        assert_eq!(
            f.call(sys::CLONE, &[0x003d_0f00]),
            ALLOW,
            "pthread_create flags"
        );
        for flag in [
            0x20000u64,
            0x0200_0000,
            0x0400_0000,
            0x0800_0000,
            0x1000_0000,
            0x2000_0000,
            0x4000_0000,
            0x80,
        ] {
            assert_eq!(
                f.call(sys::CLONE, &[flag | sigchld]),
                errno(EPERM),
                "CLONE_NEW flag {flag:#x}"
            );
        }
    });
}

// @spec LNX-SC-007
#[test]
fn sc_007_enosys_for_clone3_and_pidfd() {
    each(ALL_ABIS, |f| {
        for nr in [
            sys::CLONE3,
            sys::PIDFD_OPEN,
            sys::PIDFD_SEND_SIGNAL,
            sys::PIDFD_GETFD,
        ] {
            assert_eq!(f.call(nr, &[]), errno(ENOSYS));
        }
    });
}

// @spec LNX-SC-002, LNX-SC-008
#[test]
fn sc_008_no_stacked_listener() {
    each(ALL_ABIS, |f| {
        let nl = SECCOMP_FILTER_FLAG_NEW_LISTENER as u64;
        let m = SECCOMP_SET_MODE_FILTER as u64;
        assert_eq!(f.call(sys::SECCOMP, &[m, nl, 0]), errno(EPERM));
        assert_eq!(f.call(sys::SECCOMP, &[m, nl | 1, 0]), errno(EPERM));
        assert_eq!(
            f.call(sys::SECCOMP, &[m | HI, nl | HI, 0]),
            errno(EPERM),
            "high bits"
        );
        assert_eq!(
            f.call(sys::SECCOMP, &[m, 0, 0]),
            ALLOW,
            "ordinary nested filters stay allowed"
        );
        assert_eq!(f.call(sys::SECCOMP, &[m, 1, 0]), ALLOW, "TSYNC");
        assert_eq!(
            f.call(sys::SECCOMP, &[0, 0, 0]),
            ALLOW,
            "SECCOMP_SET_MODE_STRICT"
        );
    });
}

// @spec LNX-SC-009
#[test]
fn sc_009_path_truncate_denied_at_every_abi() {
    each(ALL_ABIS, |f| {
        assert_eq!(f.call(sys::TRUNCATE, &[0, 0]), errno(EPERM))
    });
}

// @spec LNX-SC-002, LNX-SC-010
#[test]
fn sc_010_o_trunc_read_only_below_abi_3() {
    let rdonly_trunc = O_TRUNC as u64;
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for abi in [0u32, 1, 2] {
            let f = F::new(arch, abi);
            assert_eq!(
                f.call(sys::OPENAT, &[0, 0, rdonly_trunc]),
                errno(EPERM),
                "{arch:?} abi {abi}"
            );
            assert_eq!(
                f.call(sys::OPENAT, &[0, 0, rdonly_trunc | 0o2000000 | HI]),
                errno(EPERM),
                "with O_CLOEXEC and high bits"
            );
            assert_eq!(
                f.call(sys::OPENAT, &[0, 0, rdonly_trunc | 1]),
                ALLOW,
                "O_WRONLY|O_TRUNC is Landlock-checked"
            );
            assert_eq!(f.call(sys::OPENAT, &[0, 0, 0]), ALLOW);
            assert_eq!(f.call(sys::OPENAT2, &[0, 0, 0, 0]), errno(ENOSYS));
            if f.has(sys::OPEN) {
                assert_eq!(f.call(sys::OPEN, &[0, rdonly_trunc]), errno(EPERM));
                assert_eq!(f.call(sys::OPEN, &[0, 0]), ALLOW);
            }
        }
        for abi in [3u32, 4, 5, 6] {
            let f = F::new(arch, abi);
            assert_eq!(
                f.call(sys::OPENAT, &[0, 0, rdonly_trunc]),
                ALLOW,
                "Landlock mediates truncation at ABI {abi}"
            );
            assert_eq!(f.call(sys::OPENAT2, &[0, 0, 0, 0]), ALLOW);
        }
    }
}

// @spec LNX-SC-002, LNX-SC-011, LNX-SC-012
#[test]
fn sc_011_012_ioctl_and_fcntl() {
    each(ALL_ABIS, |f| {
        for cmd in [TIOCSTI, TIOCLINUX] {
            assert_eq!(f.call(sys::IOCTL, &[0, cmd as u64]), errno(EPERM));
            assert_eq!(
                f.call(sys::IOCTL, &[0, cmd as u64 | HI]),
                errno(EPERM),
                "high bits"
            );
        }
        assert_eq!(f.call(sys::IOCTL, &[0, 0x5413]), ALLOW, "TIOCGWINSZ");
    });
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for abi in [0u32, 1, 4, 5] {
            let f = F::new(arch, abi);
            for cmd in [FIOSETOWN, SIOCSPGRP] {
                assert_eq!(
                    f.call(sys::IOCTL, &[0, cmd as u64 | HI]),
                    errno(EPERM),
                    "abi {abi}"
                );
            }
            for cmd in [F_SETOWN, F_SETOWN_EX] {
                assert_eq!(
                    f.call(sys::FCNTL, &[0, cmd as u64]),
                    errno(EPERM),
                    "abi {abi}"
                );
                assert_eq!(f.call(sys::FCNTL, &[0, cmd as u64 | HI]), errno(EPERM));
            }
            assert_eq!(f.call(sys::FCNTL, &[0, 1]), ALLOW, "F_GETFD");
        }
        let f = F::new(arch, 6);
        assert_eq!(
            f.call(sys::IOCTL, &[0, FIOSETOWN as u64]),
            ALLOW,
            "ABI 6 scoping covers SIGIO"
        );
        assert_eq!(f.call(sys::FCNTL, &[0, F_SETOWN as u64]), ALLOW);
    }
}

// @spec LNX-SC-002, LNX-SC-013
#[test]
fn sc_013_resource_calls_on_others() {
    each(ALL_ABIS, |f| {
        for nr in [
            sys::PRLIMIT64,
            sys::SCHED_SETAFFINITY,
            sys::SCHED_SETSCHEDULER,
            sys::SCHED_SETPARAM,
            sys::SCHED_SETATTR,
        ] {
            assert_eq!(f.call(nr, &[0]), ALLOW, "self");
            assert_eq!(
                f.call(nr, &[HI]),
                ALLOW,
                "high bits of 0 are still 0 (self)"
            );
            assert_eq!(f.call(nr, &[1234]), errno(EPERM), "another pid");
            assert_eq!(f.call(nr, &[1234 | HI]), errno(EPERM));
        }
        for nr in [sys::SETPRIORITY, sys::IOPRIO_SET] {
            assert_eq!(f.call(nr, &[0, 0, 5]), ALLOW);
            assert_eq!(f.call(nr, &[0, 99, 5]), errno(EPERM), "who != 0");
            assert_eq!(f.call(nr, &[0, 99 | HI, 5]), errno(EPERM));
        }
    });
}

// @spec LNX-SC-014
#[test]
fn sc_014_trapped_calls() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for abi in ALL_ABIS {
            let f = F::new(arch, *abi);
            for nr in [sys::CONNECT, sys::BIND, sys::LISTEN] {
                assert_eq!(f.call(nr, &[3, 0, 16]), NOTIF, "{arch:?} abi {abi}");
            }
            for nr in [
                sys::KILL,
                sys::TKILL,
                sys::TGKILL,
                sys::RT_SIGQUEUEINFO,
                sys::RT_TGSIGQUEUEINFO,
            ] {
                let want = if *abi < 6 { NOTIF } else { ALLOW };
                assert_eq!(f.call(nr, &[1, 15, 0]), want, "{arch:?} abi {abi}");
            }
        }
    }
    // Without user notification the traps become allows (advisory egress, LNX-UNSAFE).
    let f = F {
        arch: Arch::Aarch64,
        prog: build(&FilterOptions {
            arch: Arch::Aarch64,
            landlock_abi: 1,
            notify: false,
        }),
    };
    assert_eq!(f.call(sys::CONNECT, &[3, 0, 16]), ALLOW);
    assert_eq!(
        f.call(sys::UNSHARE, &[0]),
        errno(EPERM),
        "static denials still apply"
    );
}

#[test]
fn sc_everything_else_allowed() {
    each(ALL_ABIS, |f| {
        let write = match f.arch {
            Arch::X86_64 => 1,
            Arch::Aarch64 => 64,
        };
        assert_eq!(
            eval(&f.prog, f.arch.audit(), write, [1, 0, 0, 0, 0, 0]),
            ALLOW
        );
    });
}

/// The tables match the kernel headers for the architecture this test runs on.
#[cfg(target_os = "linux")]
#[test]
fn sc_syscall_tables_match_libc() {
    let a = Arch::native();
    let pairs: &[(Nr, libc::c_long)] = &[
        (sys::SOCKET, libc::SYS_socket),
        (sys::CONNECT, libc::SYS_connect),
        (sys::BIND, libc::SYS_bind),
        (sys::LISTEN, libc::SYS_listen),
        (sys::SENDTO, libc::SYS_sendto),
        (sys::SENDMSG, libc::SYS_sendmsg),
        (sys::SENDMMSG, libc::SYS_sendmmsg),
        (sys::IO_URING_SETUP, libc::SYS_io_uring_setup),
        (sys::PTRACE, libc::SYS_ptrace),
        (sys::PROCESS_VM_READV, libc::SYS_process_vm_readv),
        (sys::KCMP, libc::SYS_kcmp),
        (sys::UNSHARE, libc::SYS_unshare),
        (sys::SETNS, libc::SYS_setns),
        (sys::KEYCTL, libc::SYS_keyctl),
        (sys::BPF, libc::SYS_bpf),
        (sys::PERF_EVENT_OPEN, libc::SYS_perf_event_open),
        (sys::USERFAULTFD, libc::SYS_userfaultfd),
        (sys::OPEN_BY_HANDLE_AT, libc::SYS_open_by_handle_at),
        (sys::FANOTIFY_INIT, libc::SYS_fanotify_init),
        (sys::MOUNT, libc::SYS_mount),
        (sys::UMOUNT2, libc::SYS_umount2),
        (sys::PIVOT_ROOT, libc::SYS_pivot_root),
        (sys::CHROOT, libc::SYS_chroot),
        (sys::REBOOT, libc::SYS_reboot),
        (sys::KEXEC_LOAD, libc::SYS_kexec_load),
        (sys::INIT_MODULE, libc::SYS_init_module),
        (sys::FINIT_MODULE, libc::SYS_finit_module),
        (sys::DELETE_MODULE, libc::SYS_delete_module),
        (sys::CLONE, libc::SYS_clone),
        (sys::CLONE3, libc::SYS_clone3),
        (sys::PIDFD_OPEN, libc::SYS_pidfd_open),
        (sys::PIDFD_SEND_SIGNAL, libc::SYS_pidfd_send_signal),
        (sys::PIDFD_GETFD, libc::SYS_pidfd_getfd),
        (sys::SECCOMP, libc::SYS_seccomp),
        (sys::TRUNCATE, libc::SYS_truncate),
        (sys::OPENAT, libc::SYS_openat),
        (sys::OPENAT2, libc::SYS_openat2),
        (sys::IOCTL, libc::SYS_ioctl),
        (sys::FCNTL, libc::SYS_fcntl),
        (sys::PRLIMIT64, libc::SYS_prlimit64),
        (sys::SETPRIORITY, libc::SYS_setpriority),
        (sys::SCHED_SETAFFINITY, libc::SYS_sched_setaffinity),
        (sys::SCHED_SETSCHEDULER, libc::SYS_sched_setscheduler),
        (sys::SCHED_SETPARAM, libc::SYS_sched_setparam),
        (sys::SCHED_SETATTR, libc::SYS_sched_setattr),
        (sys::IOPRIO_SET, libc::SYS_ioprio_set),
        (sys::KILL, libc::SYS_kill),
        (sys::TKILL, libc::SYS_tkill),
        (sys::TGKILL, libc::SYS_tgkill),
        (sys::RT_SIGQUEUEINFO, libc::SYS_rt_sigqueueinfo),
        (sys::RT_TGSIGQUEUEINFO, libc::SYS_rt_tgsigqueueinfo),
        (sys::SWAPON, libc::SYS_swapon),
        (sys::SWAPOFF, libc::SYS_swapoff),
        (sys::KEXEC_FILE_LOAD, libc::SYS_kexec_file_load),
        (sys::PROCESS_VM_WRITEV, libc::SYS_process_vm_writev),
        (sys::ADD_KEY, libc::SYS_add_key),
        (sys::REQUEST_KEY, libc::SYS_request_key),
        (sys::IO_URING_ENTER, libc::SYS_io_uring_enter),
        (sys::IO_URING_REGISTER, libc::SYS_io_uring_register),
    ];
    for (nr, want) in pairs {
        assert_eq!(nr.on(a), Some(*want as u32), "libc {want}");
    }
}

// ---------------------------------------------------------------------------------------------
// Landlock rights

// @spec LNX-FS-001
#[test]
fn fs_001_handled_rights_per_abi() {
    let base = (1u64 << 13) - 1;
    assert_eq!(handled_fs(1), base);
    assert_eq!(handled_fs(2), base | REFER);
    assert_eq!(handled_fs(3), base | REFER | TRUNCATE);
    assert_eq!(handled_fs(4), base | REFER | TRUNCATE);
    assert_eq!(handled_fs(5), base | REFER | TRUNCATE | IOCTL_DEV);
    assert_eq!(handled_fs(6), base | REFER | TRUNCATE | IOCTL_DEV);
    assert_eq!(
        handled_fs(9),
        handled_fs(6),
        "rights from newer ABIs are not guessed"
    );
}

// @spec LNX-FS-002
#[test]
fn fs_002_rights_per_mode() {
    assert_eq!(read_rights(), EXECUTE | READ_FILE | READ_DIR);
    for abi in 1..=6 {
        assert_eq!(write_rights(abi), handled_fs(abi));
    }
}

// @spec LNX-SC-016
#[test]
fn sc_016_scoping_from_abi_6() {
    for abi in 1..=5 {
        assert_eq!(scoped(abi), 0);
    }
    assert_eq!(scoped(6), SCOPE_SIGNAL | SCOPE_ABSTRACT_UNIX_SOCKET);
}

// ---------------------------------------------------------------------------------------------
// Address classification

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

// @spec LNX-ADDR-001
#[test]
fn addr_001_mapped_addresses_unmapped() {
    assert_eq!(unmap(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
    assert_eq!(unmap(ip("::ffff:8.8.8.8")), ip("8.8.8.8"));
    assert_eq!(unmap(ip("::1")), ip("::1"));
    assert_eq!(classify(ip("::ffff:127.0.0.5")), Class::Loopback);
    assert_eq!(classify(ip("::ffff:10.0.0.1")), Class::Other);
    assert_eq!(classify(ip("::ffff:0.0.0.0")), Class::Unspecified);
}

// @spec LNX-ADDR-002
#[test]
fn addr_002_loopback_is_127_8_and_v6_1() {
    for a in ["127.0.0.1", "127.255.255.254", "127.1.2.3", "::1"] {
        assert_eq!(classify(ip(a)), Class::Loopback, "{a}");
    }
    for a in ["0.0.0.0", "::"] {
        assert_eq!(classify(ip(a)), Class::Unspecified, "{a}");
    }
    for a in [
        "128.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "fe80::1",
        "::2",
        "::127.0.0.1",
        "64:ff9b::7f00:1",
        "1.1.1.1",
    ] {
        assert_eq!(classify(ip(a)), Class::Other, "{a}");
    }
}

// @spec LNX-ADDR-003
#[test]
fn addr_003_unspecified_connect_goes_to_loopback() {
    let s = |a: &str| a.parse::<SocketAddr>().unwrap();
    assert_eq!(connect_target(s("0.0.0.0:8080")), s("127.0.0.1:8080"));
    assert_eq!(connect_target(s("[::]:8080")), s("[::1]:8080"));
    assert_eq!(connect_target(s("10.0.0.1:80")), s("10.0.0.1:80"));
    assert_eq!(connect_target(s("[::ffff:0.0.0.0]:9")), s("127.0.0.1:9"));
}

// ---------------------------------------------------------------------------------------------
// Feature detection decision

fn full() -> Features {
    Features {
        kernel: "6.8.0-147-generic".into(),
        landlock: Ok(4),
        seccomp_notify: true,
        pidfd_open: true,
        pidfd_getfd: true,
        openat2: true,
        ptrace_scope: Some(1),
        wait_killable_recv: true,
        pidfd_thread: false,
    }
}

// @spec LNX-DET-002
#[test]
fn det_002_missing_required_feature_aborts() {
    assert!(check(&full(), false).is_ok());
    type Case = (Box<dyn Fn(&mut Features)>, &'static str);
    let cases: Vec<Case> = vec![
        (
            Box::new(|f| f.landlock = Err(LandlockMissing::NotCompiled)),
            "Landlock",
        ),
        (
            Box::new(|f| f.landlock = Err(LandlockMissing::NotEnabled)),
            "Landlock",
        ),
        (
            Box::new(|f| f.seccomp_notify = false),
            "seccomp user notification",
        ),
        (Box::new(|f| f.pidfd_open = false), "pidfd_open"),
        (Box::new(|f| f.pidfd_getfd = false), "pidfd_getfd"),
        (Box::new(|f| f.openat2 = false), "openat2"),
        (Box::new(|f| f.ptrace_scope = Some(2)), "ptrace_scope"),
        (Box::new(|f| f.ptrace_scope = Some(3)), "ptrace_scope"),
    ];
    for (mutate, name) in cases {
        let mut f = full();
        mutate(&mut f);
        let e = check(&f, false).unwrap_err();
        assert_eq!(e.spec, "LNX-DET-002");
        for want in [
            name,
            "6.8.0-147-generic",
            REQUIREMENT,
            "--unsafe-no-kernel-sandbox",
        ] {
            assert!(
                e.message.contains(want),
                "{want:?} missing from: {}",
                e.message
            );
        }
    }
    // Every missing feature is named.
    let mut f = full();
    f.seccomp_notify = false;
    f.openat2 = false;
    let e = check(&f, false).unwrap_err();
    assert!(e.message.contains("seccomp user notification") && e.message.contains("openat2"));
    // Yama absent, or scope 0/1, is fine.
    for s in [None, Some(0), Some(1)] {
        let mut f = full();
        f.ptrace_scope = s;
        assert!(check(&f, false).is_ok());
    }
}

// @spec LNX-DET-003
#[test]
fn det_003_abi_1_exdev_warning() {
    let mut f = full();
    f.landlock = Ok(1);
    f.kernel = "5.15.0-203-generic".into();
    let l = check(&f, false).unwrap();
    assert_eq!(l.landlock_abi, Some(1));
    assert!(
        l.warnings.iter().any(|w| w.contains("EXDEV")),
        "{:?}",
        l.warnings
    );
    assert_eq!(l.stderr.len(), 1);
    assert!(l.stderr[0].contains("EXDEV") && l.stderr[0].to_lowercase().contains("rename"));
    for abi in [2, 3, 4, 6] {
        f.landlock = Ok(abi);
        let l = check(&f, false).unwrap();
        assert!(
            l.warnings.iter().all(|w| !w.contains("EXDEV")) && l.stderr.is_empty(),
            "abi {abi}"
        );
    }
}

// @spec LNX-UNSAFE-001, LNX-UNSAFE-002
#[test]
fn unsafe_applies_what_is_available_and_reports_losses() {
    let mut f = full();
    f.landlock = Err(LandlockMissing::NotEnabled);
    let l = check(&f, true).unwrap();
    assert_eq!(l.landlock_abi, None);
    assert!(l.seccomp && l.notify, "the other layers still apply");
    assert!(
        l.lost
            .iter()
            .any(|x| x.to_lowercase().contains("filesystem")),
        "{:?}",
        l.lost
    );
    let mut f = full();
    f.seccomp_notify = false;
    let l = check(&f, true).unwrap();
    assert_eq!(l.landlock_abi, Some(4));
    assert!(l.seccomp && !l.notify);
    assert!(
        l.lost.iter().any(|x| x.contains("egress is advisory only")),
        "{:?}",
        l.lost
    );
    let l = check(&full(), true).unwrap();
    assert!(
        l.lost.is_empty(),
        "nothing lost when everything is available"
    );
    assert_eq!(l.landlock_abi, Some(4));
}

// ---------------------------------------------------------------------------------------------
// Session-listened ports

// @spec LNX-NET-009
#[test]
fn net_009_listen_inodes_from_proc_net_tcp() {
    let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F40 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 5555 1 0000000000000000 20 4 30 10 -1
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 77 1 0000000000000000 100 0 0 10 0
";
    assert_eq!(
        sandbox_linux::addr::listen_inodes(tcp, 8000),
        vec![4242],
        "LISTEN only"
    );
    assert_eq!(sandbox_linux::addr::listen_inodes(tcp, 22), vec![77]);
    assert!(sandbox_linux::addr::listen_inodes(tcp, 9000).is_empty());
    let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F40 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 9001 1 0000000000000000 100 0 0 10 0
";
    assert_eq!(sandbox_linux::addr::listen_inodes(tcp6, 8000), vec![9001]);
}
