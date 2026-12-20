//! The seccomp-bpf filter (LNX-SC). Pure: builds the program for either architecture.

/// One classic-BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const RET_ALLOW: u32 = 0x7fff_0000;

pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
pub const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn native() -> Arch {
        if cfg!(target_arch = "aarch64") {
            Arch::Aarch64
        } else {
            Arch::X86_64
        }
    }
    pub fn audit(self) -> u32 {
        match self {
            Arch::X86_64 => AUDIT_ARCH_X86_64,
            Arch::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }
}

/// Syscall numbers the filter names. `None`: the syscall doesn't exist on that architecture.
#[derive(Debug, Clone, Copy)]
pub struct Nr {
    pub x86_64: Option<u32>,
    pub aarch64: Option<u32>,
}

impl Nr {
    pub fn on(self, a: Arch) -> Option<u32> {
        match a {
            Arch::X86_64 => self.x86_64,
            Arch::Aarch64 => self.aarch64,
        }
    }
}

const fn both(x: u32, a: u32) -> Nr {
    Nr {
        x86_64: Some(x),
        aarch64: Some(a),
    }
}
const fn x86(x: u32) -> Nr {
    Nr {
        x86_64: Some(x),
        aarch64: None,
    }
}

pub mod sys {
    use super::{Nr, both, x86};
    pub const SOCKET: Nr = both(41, 198);
    pub const CONNECT: Nr = both(42, 203);
    pub const BIND: Nr = both(49, 200);
    pub const LISTEN: Nr = both(50, 201);
    pub const SENDTO: Nr = both(44, 206);
    pub const SENDMSG: Nr = both(46, 211);
    pub const SENDMMSG: Nr = both(307, 269);
    pub const IO_URING_SETUP: Nr = both(425, 425);
    pub const IO_URING_ENTER: Nr = both(426, 426);
    pub const IO_URING_REGISTER: Nr = both(427, 427);
    pub const PTRACE: Nr = both(101, 117);
    pub const PROCESS_VM_READV: Nr = both(310, 270);
    pub const PROCESS_VM_WRITEV: Nr = both(311, 271);
    pub const KCMP: Nr = both(312, 272);
    pub const UNSHARE: Nr = both(272, 97);
    pub const SETNS: Nr = both(308, 268);
    pub const KEYCTL: Nr = both(250, 219);
    pub const ADD_KEY: Nr = both(248, 217);
    pub const REQUEST_KEY: Nr = both(249, 218);
    pub const BPF: Nr = both(321, 280);
    pub const PERF_EVENT_OPEN: Nr = both(298, 241);
    pub const USERFAULTFD: Nr = both(323, 282);
    pub const OPEN_BY_HANDLE_AT: Nr = both(304, 265);
    pub const FANOTIFY_INIT: Nr = both(300, 262);
    pub const MOUNT: Nr = both(165, 40);
    pub const UMOUNT2: Nr = both(166, 39);
    pub const PIVOT_ROOT: Nr = both(155, 41);
    pub const CHROOT: Nr = both(161, 51);
    pub const SWAPON: Nr = both(167, 224);
    pub const SWAPOFF: Nr = both(168, 225);
    pub const REBOOT: Nr = both(169, 142);
    pub const KEXEC_LOAD: Nr = both(246, 104);
    pub const KEXEC_FILE_LOAD: Nr = both(320, 294);
    pub const INIT_MODULE: Nr = both(175, 105);
    pub const FINIT_MODULE: Nr = both(313, 273);
    pub const DELETE_MODULE: Nr = both(176, 106);
    pub const OPEN_TREE: Nr = both(428, 428);
    pub const MOVE_MOUNT: Nr = both(429, 429);
    pub const FSOPEN: Nr = both(430, 430);
    pub const FSCONFIG: Nr = both(431, 431);
    pub const FSMOUNT: Nr = both(432, 432);
    pub const FSPICK: Nr = both(433, 433);
    pub const MOUNT_SETATTR: Nr = both(442, 442);
    pub const CLONE: Nr = both(56, 220);
    pub const CLONE3: Nr = both(435, 435);
    pub const PIDFD_OPEN: Nr = both(434, 434);
    pub const PIDFD_SEND_SIGNAL: Nr = both(424, 424);
    pub const PIDFD_GETFD: Nr = both(438, 438);
    pub const SECCOMP: Nr = both(317, 277);
    pub const TRUNCATE: Nr = both(76, 45);
    pub const OPEN: Nr = x86(2);
    pub const OPENAT: Nr = both(257, 56);
    pub const CREAT: Nr = x86(85);
    pub const OPENAT2: Nr = both(437, 437);
    pub const IOCTL: Nr = both(16, 29);
    pub const FCNTL: Nr = both(72, 25);
    pub const PRLIMIT64: Nr = both(302, 261);
    pub const SETPRIORITY: Nr = both(141, 140);
    pub const SCHED_SETAFFINITY: Nr = both(203, 122);
    pub const SCHED_SETSCHEDULER: Nr = both(144, 119);
    pub const SCHED_SETPARAM: Nr = both(142, 118);
    pub const SCHED_SETATTR: Nr = both(314, 274);
    pub const IOPRIO_SET: Nr = both(251, 30);
    pub const KILL: Nr = both(62, 129);
    pub const TKILL: Nr = both(200, 130);
    pub const TGKILL: Nr = both(234, 131);
    pub const RT_SIGQUEUEINFO: Nr = both(129, 138);
    pub const RT_TGSIGQUEUEINFO: Nr = both(297, 240);
}

/// The syscalls denied outright (LNX-SC-005, LNX-SC-017).
pub const DENIED: &[Nr] = &[
    sys::IO_URING_SETUP,
    sys::IO_URING_ENTER,
    sys::IO_URING_REGISTER,
    sys::PTRACE,
    sys::PROCESS_VM_READV,
    sys::PROCESS_VM_WRITEV,
    sys::KCMP,
    sys::UNSHARE,
    sys::SETNS,
    sys::KEYCTL,
    sys::ADD_KEY,
    sys::REQUEST_KEY,
    sys::BPF,
    sys::PERF_EVENT_OPEN,
    sys::USERFAULTFD,
    sys::OPEN_BY_HANDLE_AT,
    sys::FANOTIFY_INIT,
    sys::MOUNT,
    sys::UMOUNT2,
    sys::PIVOT_ROOT,
    sys::CHROOT,
    sys::SWAPON,
    sys::SWAPOFF,
    sys::REBOOT,
    sys::KEXEC_LOAD,
    sys::KEXEC_FILE_LOAD,
    sys::INIT_MODULE,
    sys::FINIT_MODULE,
    sys::DELETE_MODULE,
    // The new mount API (LNX-SC-017): the private /tmp runs in a user namespace.
    sys::OPEN_TREE,
    sys::MOVE_MOUNT,
    sys::FSOPEN,
    sys::FSCONFIG,
    sys::FSMOUNT,
    sys::FSPICK,
    sys::MOUNT_SETATTR,
];

/// Every `CLONE_NEW*` flag (LNX-SC-006).
pub const CLONE_NEW_MASK: u32 = 0x7e02_0080;
pub const MSG_FASTOPEN: u32 = 0x2000_0000;
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
pub const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;
pub const O_TRUNC: u32 = 0o1000;
pub const O_ACCMODE: u32 = 3;
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541c;
pub const FIOSETOWN: u32 = 0x8901;
pub const SIOCSPGRP: u32 = 0x8902;
pub const F_SETOWN: u32 = 8;
pub const F_SETOWN_EX: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterOptions {
    pub arch: Arch,
    /// Landlock ABI in effect (0 when Landlock is skipped).
    pub landlock_abi: u32,
    /// Trap to the supervisor (false only when user notification is unavailable).
    pub notify: bool,
}

// --- a small forward-only assembler -----------------------------------------------------------

#[derive(Clone, Copy)]
enum Tgt {
    Next,
    L(usize),
}

enum Ins {
    Stmt(u16, u32),
    Jmp(u16, u32, Tgt, Tgt),
    Label(usize),
}

const LD_ABS: u16 = 0x20;
const RET_K: u16 = 0x06;
const AND_K: u16 = 0x54;
const JEQ_K: u16 = 0x15;
const JSET_K: u16 = 0x45;

/// Offsets into `struct seccomp_data`. Both supported architectures are little-endian, so an
/// argument's low 32 bits are its first word (LNX-SC-002).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn arg(i: u32) -> u32 {
    16 + 8 * i
}

const EPERM: u32 = 1;
const ENOSYS: u32 = 38;
const AF_UNIX: u32 = 1;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const AF_NETLINK: u32 = 16;
const SOCK_STREAM: u32 = 1;
const SOCK_SEQPACKET: u32 = 5;
const SOCK_FLAGS: u32 = 0o4000 | 0o2000000; // SOCK_NONBLOCK | SOCK_CLOEXEC
const IPPROTO_TCP: u32 = 6;
const NETLINK_ROUTE: u32 = 0;

struct Asm {
    ins: Vec<Ins>,
    labels: usize,
}

impl Asm {
    fn label(&mut self) -> usize {
        self.labels += 1;
        self.labels
    }
    fn place(&mut self, l: usize) {
        self.ins.push(Ins::Label(l));
    }
    fn ld(&mut self, off: u32) {
        self.ins.push(Ins::Stmt(LD_ABS, off));
    }
    fn and(&mut self, k: u32) {
        self.ins.push(Ins::Stmt(AND_K, k));
    }
    fn ret(&mut self, k: u32) {
        self.ins.push(Ins::Stmt(RET_K, k));
    }
    fn jeq(&mut self, k: u32, t: Tgt, f: Tgt) {
        self.ins.push(Ins::Jmp(JEQ_K, k, t, f));
    }
    fn jset(&mut self, k: u32, t: Tgt, f: Tgt) {
        self.ins.push(Ins::Jmp(JSET_K, k, t, f));
    }
    fn finish(self) -> Vec<SockFilter> {
        let mut pos = std::collections::HashMap::new();
        let mut n = 0usize;
        for i in &self.ins {
            match i {
                Ins::Label(l) => {
                    pos.insert(*l, n);
                }
                _ => n += 1,
            }
        }
        let mut out = Vec::with_capacity(n);
        for i in &self.ins {
            let here = out.len();
            let off = |t: Tgt| -> u8 {
                match t {
                    Tgt::Next => 0,
                    Tgt::L(l) => {
                        let d = pos[&l] - here - 1;
                        u8::try_from(d).expect("BPF jump out of range")
                    }
                }
            };
            match i {
                Ins::Label(_) => {}
                Ins::Stmt(code, k) => out.push(SockFilter {
                    code: *code,
                    jt: 0,
                    jf: 0,
                    k: *k,
                }),
                Ins::Jmp(code, k, t, f) => out.push(SockFilter {
                    code: *code,
                    jt: off(*t),
                    jf: off(*f),
                    k: *k,
                }),
            }
        }
        out
    }
}

/// Build the filter program.
// @spec LNX-SC-001, LNX-SC-002, LNX-SC-003, LNX-SC-004, LNX-SC-005, LNX-SC-006, LNX-SC-007, LNX-SC-008, LNX-SC-009, LNX-SC-010, LNX-SC-011, LNX-SC-012, LNX-SC-013, LNX-SC-014
pub fn build(opts: &FilterOptions) -> Vec<SockFilter> {
    let arch = opts.arch;
    let deny = RET_ERRNO | EPERM;
    let trap = if opts.notify {
        RET_USER_NOTIF
    } else {
        RET_ALLOW
    };
    let mut a = Asm {
        ins: vec![],
        labels: 0,
    };

    // Architecture (LNX-SC-001).
    a.ld(OFF_ARCH);
    let arch_ok = a.label();
    a.jeq(arch.audit(), Tgt::L(arch_ok), Tgt::Next);
    a.ret(RET_KILL_PROCESS);
    a.place(arch_ok);
    a.ld(OFF_NR);
    if arch == Arch::X86_64 {
        let native = a.label();
        a.jset(X32_SYSCALL_BIT, Tgt::Next, Tgt::L(native));
        a.ret(deny);
        a.place(native);
    }

    // Each rule: `jeq nr` into a block that always returns; A still holds nr otherwise.
    let rule = |a: &mut Asm, nr: Nr, block: &dyn Fn(&mut Asm)| {
        let Some(n) = nr.on(arch) else { return };
        let skip = a.label();
        a.jeq(n, Tgt::Next, Tgt::L(skip));
        block(a);
        a.place(skip);
    };
    let ret = |k: u32| move |a: &mut Asm| a.ret(k);
    // Deny when the low 32 bits of `arg` have any bit of `mask`.
    let deny_if_set = |i: u32, mask: u32| {
        move |a: &mut Asm| {
            a.ld(arg(i));
            let ok = a.label();
            a.jset(mask, Tgt::Next, Tgt::L(ok));
            a.ret(deny);
            a.place(ok);
            a.ret(RET_ALLOW);
        }
    };
    // Allow only when `arg` is 0.
    let only_zero = |i: u32| {
        move |a: &mut Asm| {
            a.ld(arg(i));
            let ok = a.label();
            a.jeq(0, Tgt::L(ok), Tgt::Next);
            a.ret(deny);
            a.place(ok);
            a.ret(RET_ALLOW);
        }
    };
    // Deny when `arg` equals any of `vals`.
    let deny_eq = |i: u32, vals: Vec<u32>| {
        move |a: &mut Asm| {
            a.ld(arg(i));
            let bad = a.label();
            for v in &vals {
                a.jeq(*v, Tgt::L(bad), Tgt::Next);
            }
            a.ret(RET_ALLOW);
            a.place(bad);
            a.ret(deny);
        }
    };

    // LNX-SC-005, LNX-SC-007.
    for nr in DENIED {
        rule(&mut a, *nr, &ret(deny));
    }
    for nr in [
        sys::CLONE3,
        sys::PIDFD_OPEN,
        sys::PIDFD_SEND_SIGNAL,
        sys::PIDFD_GETFD,
    ] {
        rule(&mut a, nr, &ret(RET_ERRNO | ENOSYS));
    }

    // LNX-SC-003.
    rule(&mut a, sys::SOCKET, &|a: &mut Asm| {
        let (unix, inet, nl, no, yes) = (a.label(), a.label(), a.label(), a.label(), a.label());
        a.ld(arg(0));
        a.jeq(AF_UNIX, Tgt::L(unix), Tgt::Next);
        a.jeq(AF_INET, Tgt::L(inet), Tgt::Next);
        a.jeq(AF_INET6, Tgt::L(inet), Tgt::Next);
        a.jeq(AF_NETLINK, Tgt::L(nl), Tgt::L(no));
        a.place(unix);
        a.ld(arg(1));
        a.and(!SOCK_FLAGS);
        a.jeq(SOCK_STREAM, Tgt::L(yes), Tgt::Next);
        a.jeq(SOCK_SEQPACKET, Tgt::L(yes), Tgt::L(no));
        a.place(inet);
        a.ld(arg(1));
        a.and(!SOCK_FLAGS);
        a.jeq(SOCK_STREAM, Tgt::Next, Tgt::L(no));
        a.ld(arg(2));
        a.jeq(0, Tgt::L(yes), Tgt::Next);
        a.jeq(IPPROTO_TCP, Tgt::L(yes), Tgt::L(no));
        a.place(nl);
        a.ld(arg(2));
        a.jeq(NETLINK_ROUTE, Tgt::L(yes), Tgt::L(no));
        a.place(no);
        a.ret(deny);
        a.place(yes);
        a.ret(RET_ALLOW);
    });

    // LNX-SC-004.
    rule(&mut a, sys::SENDTO, &deny_if_set(3, MSG_FASTOPEN));
    rule(&mut a, sys::SENDMSG, &deny_if_set(2, MSG_FASTOPEN));
    rule(&mut a, sys::SENDMMSG, &deny_if_set(3, MSG_FASTOPEN));
    // LNX-SC-006: clone's flags are the first argument on both architectures.
    rule(&mut a, sys::CLONE, &deny_if_set(0, CLONE_NEW_MASK));
    // LNX-SC-008.
    rule(&mut a, sys::SECCOMP, &|a: &mut Asm| {
        let ok = a.label();
        a.ld(arg(0));
        a.jeq(SECCOMP_SET_MODE_FILTER, Tgt::Next, Tgt::L(ok));
        a.ld(arg(1));
        a.jset(SECCOMP_FILTER_FLAG_NEW_LISTENER, Tgt::Next, Tgt::L(ok));
        a.ret(deny);
        a.place(ok);
        a.ret(RET_ALLOW);
    });
    // LNX-SC-009.
    rule(&mut a, sys::TRUNCATE, &ret(deny));
    // LNX-SC-010: below ABI 3 Landlock can't mediate truncation on open. `creat` always opens
    // write-only, so Landlock checks it.
    if opts.landlock_abi < 3 {
        let rdonly_trunc = |i: u32| {
            move |a: &mut Asm| {
                let ok = a.label();
                a.ld(arg(i));
                a.and(O_TRUNC | O_ACCMODE);
                a.jeq(O_TRUNC, Tgt::Next, Tgt::L(ok));
                a.ret(deny);
                a.place(ok);
                a.ret(RET_ALLOW);
            }
        };
        rule(&mut a, sys::OPEN, &rdonly_trunc(1));
        rule(&mut a, sys::OPENAT, &rdonly_trunc(2));
        rule(&mut a, sys::OPENAT2, &ret(RET_ERRNO | ENOSYS));
    }
    // LNX-SC-011, LNX-SC-012.
    let mut ioctls = vec![TIOCSTI, TIOCLINUX];
    if opts.landlock_abi < 6 {
        ioctls.extend([FIOSETOWN, SIOCSPGRP]);
        rule(&mut a, sys::FCNTL, &deny_eq(1, vec![F_SETOWN, F_SETOWN_EX]));
    }
    rule(&mut a, sys::IOCTL, &deny_eq(1, ioctls));
    // LNX-SC-013.
    for nr in [
        sys::PRLIMIT64,
        sys::SCHED_SETAFFINITY,
        sys::SCHED_SETSCHEDULER,
        sys::SCHED_SETPARAM,
        sys::SCHED_SETATTR,
    ] {
        rule(&mut a, nr, &only_zero(0));
    }
    for nr in [sys::SETPRIORITY, sys::IOPRIO_SET] {
        rule(&mut a, nr, &only_zero(1));
    }
    // LNX-SC-014.
    for nr in [sys::CONNECT, sys::BIND, sys::LISTEN] {
        rule(&mut a, nr, &ret(trap));
    }
    if opts.landlock_abi < 6 {
        for nr in [
            sys::KILL,
            sys::TKILL,
            sys::TGKILL,
            sys::RT_SIGQUEUEINFO,
            sys::RT_TGSIGQUEUEINFO,
        ] {
            rule(&mut a, nr, &ret(trap));
        }
    }
    a.ret(RET_ALLOW);
    a.finish()
}
