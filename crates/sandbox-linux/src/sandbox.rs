//! The Linux [`ChildSandbox`]: `NO_NEW_PRIVS`, Landlock, seccomp with a listener passed to the
//! supervisor, then `exec` on the supervisor's go (LNX-SC-015, LNX-FS).

use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sandbox_core::proc::Pid;
use sandbox_core::proc::spawn::{ChildSandbox, REPORT_LEN, decode_report};
use sandbox_core::spec::{Applied, SandboxError, SandboxSpec};

use crate::detect::Layers;
use crate::landlock;
use crate::notify::{AuditFn, NotifyConfig, ProxyPortFn, Supervisor};
use crate::seccomp::{
    self, Arch, FilterOptions, SECCOMP_FILTER_FLAG_NEW_LISTENER,
    SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, SECCOMP_SET_MODE_FILTER, SockFilter,
};

/// The Linux base read grants (LNX-FS-004).
pub const BASE_READ: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/sys/fs/cgroup",
    "/sys/devices/system/cpu",
];
/// The `/etc` entries granted for reading (LNX-FS-004).
pub const BASE_ETC: &[&str] = &[
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "localtime",
    "passwd",
    "group",
    "nsswitch.conf",
    "hosts",
    "resolv.conf",
    "host.conf",
    "gai.conf",
    "ssl",
    "ca-certificates",
    "pki",
    "alternatives",
    "os-release",
    // OS identification: pip's `distro` opens the release files it finds.
    "lsb-release",
    "debian_version",
    "redhat-release",
    "system-release",
    "alpine-release",
    "mime.types",
    // git fails, not just warns, when the system config exists but can't be read.
    "gitconfig",
];
/// The JDK config dirs among `/etc`'s entry names: `java` and `java-*`. Packaged JDKs link
/// `conf/security/java.security` there, and the JVM won't start without it (LNX-FS-004).
pub fn etc_java(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = names
        .filter(|n| n == "java" || n.starts_with("java-"))
        .collect();
    v.sort();
    v
}

/// The base write grants besides `{tmp}` (LNX-FS-004).
pub const BASE_WRITE: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
];
/// `/proc` is granted for reading as a tree, so every descendant can read its own `/proc/self`
/// (LNX-FS-006). Landlock's ptrace scoping keeps other processes' `environ`, `mem`, `maps` and fd
/// targets closed (LNX-FS-011).
pub const PROC_READ: &[&str] = &["/proc"];

/// Runtime hooks for the supervisor.
#[derive(Clone, Default)]
pub struct Hooks {
    pub audit: Option<AuditFn>,
    pub on_proxy_connect: Option<ProxyPortFn>,
    /// Shared with the proxy's loopback check (EGR-REQ-010).
    pub bound: Option<std::sync::Arc<crate::notify::BoundSockets>>,
}

/// Rights Landlock accepts on a non-directory.
const FILE_RIGHTS: u64 = landlock::EXECUTE
    | landlock::WRITE_FILE
    | landlock::READ_FILE
    | landlock::TRUNCATE
    | landlock::IOCTL_DEV;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
/// Marks the handshake message that carries the listener (a child report starts with a stage
/// byte, 1–3).
const LISTENER_TAG: u8 = b'L';

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

struct Grant {
    path: CString,
    rights: u64,
}

pub struct LinuxSandbox {
    grants: Vec<Grant>,
    landlock_abi: Option<u32>,
    bpf: Vec<SockFilter>,
    notify: bool,
    wait_killable_recv: bool,
    tmp: PathBuf,
    /// The private `/tmp` the child sets up (LNX-TMP-002).
    private_tmp: Option<crate::privtmp::Plan>,
    cfg: NotifyConfig,
    supervisor: Option<Supervisor>,
}

impl LinuxSandbox {
    /// Prepare every artifact the child needs (paths as C strings, the BPF program).
    // @spec LNX-FS-002, LNX-FS-003, LNX-FS-004, LNX-FS-005, LNX-FS-006, LNX-FS-007, LNX-FS-009, LNX-FS-010, LNX-FS-011, LNX-UNSAFE-001
    pub fn prepare(
        spec: &SandboxSpec,
        layers: &Layers,
        hooks: Hooks,
    ) -> Result<(LinuxSandbox, Applied), SandboxError> {
        let abi = layers.landlock_abi;
        let mut skipped = spec.skipped.clone();
        let mut grants = vec![];
        let read = landlock::read_rights();
        let write = landlock::write_rights(abi.unwrap_or(0));
        let mut add = |p: &Path, rights: u64| {
            if !p.exists() {
                skipped.push(p.to_path_buf());
                return;
            }
            if let Ok(c) = CString::new(p.as_os_str().as_bytes()) {
                grants.push(Grant { path: c, rights });
            }
        };
        for p in &spec.read {
            add(p, read);
        }
        for p in BASE_READ {
            add(Path::new(p), read);
        }
        for e in BASE_ETC {
            add(&Path::new("/etc").join(e), read);
        }
        let etc_names = std::fs::read_dir("/etc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok());
        for e in etc_java(etc_names) {
            add(&Path::new("/etc").join(e), read);
        }
        for p in PROC_READ {
            add(Path::new(p), read);
        }
        for p in &spec.write {
            add(p, write);
        }
        for p in BASE_WRITE {
            add(Path::new(p), write);
        }
        add(&spec.tmp_dir, write);
        // @spec LNX-TMP-002
        let mut warnings = layers.warnings.clone();
        let private_tmp = if spec.private_tmp {
            match crate::privtmp::Plan::new(&spec.tmp_dir) {
                Ok(p) => {
                    // Opened in the child after the mounts: the private /tmp.
                    add(Path::new("/tmp"), write);
                    Some(p)
                }
                Err(e) => {
                    warnings.push(format!("private /tmp not set up: {e}"));
                    None
                }
            }
        } else {
            None
        };
        if let Some(pty) = &spec.pty_slave {
            add(pty, write);
        }
        if spec.posix_shm {
            add(Path::new("/dev/shm"), write);
        }
        if spec.new_ptys {
            add(Path::new("/dev/pts"), write);
        }

        let bpf = seccomp::build(&FilterOptions {
            arch: Arch::native(),
            landlock_abi: abi.unwrap_or(0),
            notify: layers.notify,
        });
        let mut write_grants = spec.write.clone();
        write_grants.push(spec.tmp_dir.clone());
        let cfg = NotifyConfig {
            proxy_port: spec.proxy_port,
            loopback_ports: spec.loopback_ports.clone(),
            unix_sockets: spec.unix_sockets.clone(),
            deny_connect: spec.deny_connect.clone(),
            write_grants,
            provenance: spec.provenance.clone(),
            signals: abi.unwrap_or(0) < 6,
            pidfd_thread: layers.pidfd_thread,
            audit: hooks.audit,
            on_proxy_connect: hooks.on_proxy_connect,
            bound: hooks.bound.unwrap_or_default(),
        };
        let mut mechanisms = vec![];
        if let Some(a) = abi {
            mechanisms.push(format!("landlock (ABI {a})"));
        }
        mechanisms.push("seccomp".to_string());
        if layers.notify {
            mechanisms.push("seccomp user notification".to_string());
        }
        if private_tmp.is_some() {
            mechanisms.push("private /tmp (user namespace)".to_string());
        }
        let applied = Applied {
            mechanisms,
            skipped,
            warnings,
            lost: layers.lost.clone(),
        };
        let sb = LinuxSandbox {
            grants,
            landlock_abi: abi,
            bpf,
            notify: layers.notify,
            wait_killable_recv: layers.wait_killable_recv,
            tmp: spec.tmp_dir.clone(),
            private_tmp,
            cfg,
            supervisor: None,
        };
        Ok((sb, applied))
    }
    /// Environment contributions: `TMPDIR` (LNX-FS-008).
    // @spec LNX-FS-008
    pub fn env(&self) -> Vec<(String, String)> {
        vec![("TMPDIR".into(), self.tmp.display().to_string())]
    }
    /// The running notification supervisor, after spawn.
    pub fn supervisor(&mut self) -> Option<&mut Supervisor> {
        self.supervisor.as_mut()
    }
}

fn errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

/// Child side: add one path-beneath rule. Async-signal-safe.
unsafe fn add_rule(ruleset: i32, path: *const libc::c_char, rights: u64) -> Result<(), i32> {
    let fd = unsafe { libc::open(path, libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        // Removed since prepare: the grant is simply absent.
        return Ok(());
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let is_dir =
        unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let pb = PathBeneath {
        allowed_access: if is_dir { rights } else { rights & FILE_RIGHTS },
        parent_fd: fd,
    };
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            LANDLOCK_RULE_PATH_BENEATH,
            &pb as *const PathBeneath,
            0u32,
        )
    };
    let e = errno();
    unsafe { libc::close(fd) };
    if r < 0 { Err(e) } else { Ok(()) }
}

/// Child side: send the listener over the handshake. Async-signal-safe.
unsafe fn send_fd(sock: RawFd, fd: i32) -> Result<(), i32> {
    let mut tag = [LISTENER_TAG];
    let mut iov = libc::iovec {
        iov_base: tag.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(), fd);
        if libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) != 1 {
            return Err(errno());
        }
    }
    Ok(())
}

/// Parent side: receive the listener, or the child's failure report.
fn recv_listener(sock: RawFd) -> std::io::Result<OwnedFd> {
    let mut buf = [0u8; REPORT_LEN];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
    let n = loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        break n;
    };
    if n == 1 && buf[0] == LISTENER_TAG {
        let c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if !c.is_null() && unsafe { (*c).cmsg_type } == libc::SCM_RIGHTS {
            let fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>()) };
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    if n == 1 {
        // A failure report: read its remaining bytes.
        let mut got = 1;
        while got < REPORT_LEN {
            let r = unsafe { libc::read(sock, buf[got..].as_mut_ptr().cast(), REPORT_LEN - got) };
            if r <= 0 {
                break;
            }
            got += r as usize;
        }
        if let Some(rep) = decode_report(&buf[..got]) {
            return Err(std::io::Error::other(rep));
        }
    }
    Err(std::io::Error::other(
        "the child exited before handing over the seccomp listener",
    ))
}

impl ChildSandbox for LinuxSandbox {
    // @spec LNX-SC-015, LNX-FS-001, LNX-SC-016, LNX-TMP-002
    fn apply_in_child(&self, handshake: RawFd) -> Result<(), i32> {
        unsafe {
            if let Some(p) = &self.private_tmp {
                p.apply()?;
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(errno());
            }
            if let Some(abi) = self.landlock_abi {
                let attr = RulesetAttr {
                    handled_access_fs: landlock::handled_fs(abi),
                    handled_access_net: 0,
                    scoped: landlock::scoped(abi),
                };
                // Pass only the fields this ABI knows.
                let size: usize = if abi >= 6 {
                    24
                } else if abi >= 4 {
                    16
                } else {
                    8
                };
                let rs = libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &attr as *const RulesetAttr,
                    size,
                    0u32,
                );
                if rs < 0 {
                    return Err(errno());
                }
                let rs = rs as i32;
                for g in &self.grants {
                    add_rule(rs, g.path.as_ptr(), g.rights)?;
                }
                if libc::syscall(libc::SYS_landlock_restrict_self, rs, 0u32) != 0 {
                    return Err(errno());
                }
                libc::close(rs);
            }
            let prog = SockFprog {
                len: self.bpf.len() as u16,
                filter: self.bpf.as_ptr(),
            };
            let mut flags = 0u32;
            if self.notify {
                flags |= SECCOMP_FILTER_FLAG_NEW_LISTENER;
                if self.wait_killable_recv {
                    flags |= SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
                }
            }
            let r = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const SockFprog,
            );
            if r < 0 {
                return Err(errno());
            }
            if self.notify {
                let fd = r as i32;
                let sent = send_fd(handshake, fd);
                // The agent must never hold its own listener.
                libc::close(fd);
                sent?;
            }
        }
        Ok(())
    }
    fn after_fork(&mut self, handshake: RawFd, child: Pid) -> std::io::Result<()> {
        if !self.notify {
            return Ok(());
        }
        let listener = recv_listener(handshake)?;
        self.supervisor = Some(Supervisor::start(listener, child, self.cfg.clone())?);
        Ok(())
    }
}
