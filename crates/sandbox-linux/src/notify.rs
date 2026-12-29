//! The user-notification supervisor (LNX-NOTIF, LNX-NET, LNX-BIND, LNX-SIG, LNX-FAIL): a pool of
//! 8 threads, each blocked in `SECCOMP_IOCTL_NOTIF_RECV`. The kernel hands each notification to
//! exactly one waiting thread, which handles it to completion: denials and binds without
//! blocking, allowed connects by performing them. No notification is handed between threads,
//! and a slow connect occupies only the thread performing it.
//!
//! Every decision is made from the supervisor's private copy of the arguments, and every
//! allowed operation is performed by the supervisor on a duplicate of the agent's socket
//! (`pidfd_getfd`). The kernel never re-reads agent memory for an allowed call; the only
//! `CONTINUE` replies are for thread-directed self-signals, whose arguments are registers.

use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{Map, Value, json};

use sandbox_core::audit::{Event, EventType};
use sandbox_core::proc::Pid;

use crate::addr::{Class, classify, connect_target, unmap};
use crate::seccomp::{Arch, Nr, sys};
use crate::track::{is_session_member, pidfd_open, pidfd_send_signal, stat};

/// Notification threads (LNX-NOTIF-004).
pub const WORKERS: usize = 8;
/// Allowed-connect timeout (LNX-NOTIF-005).
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Called with each audit event the supervisor produces.
pub type AuditFn = Arc<dyn Fn(Event) + Send + Sync>;
/// Called with the local port of each socket connected to the proxy (LNX-NET-001).
pub type ProxyPortFn = Arc<dyn Fn(u16) + Send + Sync>;

/// Sockets that sandboxed processes bound, by inode (LNX-BIND-001), shared with the proxy's
/// loopback check (EGR-REQ-010).
#[derive(Default)]
pub struct BoundSockets(Mutex<std::collections::HashSet<u64>>);

impl BoundSockets {
    pub fn record(&self, inode: u64) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(inode);
    }
    /// Whether a socket a sandboxed process bound is listening on loopback `port` now
    /// (LNX-NET-009).
    // @spec LNX-NET-009
    pub fn listening(&self, port: u16) -> bool {
        let mut inodes = vec![];
        for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(t) = std::fs::read_to_string(f) {
                inodes.extend(crate::addr::listen_inodes(&t, port));
            }
        }
        if inodes.is_empty() {
            return false;
        }
        let set = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inodes.iter().any(|i| set.contains(i))
    }
}

#[derive(Clone)]
pub struct NotifyConfig {
    pub proxy_port: u16,
    pub loopback_ports: Vec<u16>,
    pub unix_sockets: Vec<PathBuf>,
    /// Never connectable (DASH-SEC-001).
    pub deny_connect: Vec<PathBuf>,
    pub write_grants: Vec<PathBuf>,
    /// Rule provenance (see `SandboxSpec::provenance`).
    pub provenance: std::collections::BTreeMap<String, String>,
    /// Trap and mediate `kill`-family calls (Landlock ABI < 6).
    pub signals: bool,
    pub pidfd_thread: bool,
    pub audit: Option<AuditFn>,
    pub on_proxy_connect: Option<ProxyPortFn>,
    pub bound: Arc<BoundSockets>,
}

// --- kernel interface -----------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SeccompData {
    nr: i32,
    arch: u32,
    ip: u64,
    args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct Resp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const IOCTL_NOTIF_RECV: u64 = 0xc050_2100;
const IOCTL_NOTIF_SEND: u64 = 0xc018_2101;
const IOCTL_NOTIF_ID_VALID: u64 = 0x4008_2102;
const FLAG_CONTINUE: u32 = 1;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// `sizeof(struct sockaddr_storage)`.
const ADDR_MAX: usize = 128;

fn errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn reply(fd: RawFd, id: u64, error: i32, flags: u32) {
    let mut r = Resp {
        id,
        val: 0,
        error: if error == 0 { 0 } else { -error },
        flags,
    };
    // ENOENT: the caller died or was interrupted; nothing to answer.
    unsafe { libc::ioctl(fd, IOCTL_NOTIF_SEND as _, &mut r) };
}

fn still_valid(fd: RawFd, id: u64) -> bool {
    let mut id = id;
    unsafe { libc::ioctl(fd, IOCTL_NOTIF_ID_VALID as _, &mut id) == 0 }
}

/// The caller's thread-group id and a pidfd for it (LNX-NOTIF-001 steps 1–2).
fn resolve_caller(tid: Pid) -> Option<(Pid, OwnedFd)> {
    if let Some(fd) = pidfd_open(tid) {
        return Some((tid, fd));
    }
    // Not a thread-group leader: map through /proc/<tid>/status.
    let s = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let tgid: Pid = s
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()?;
    Some((tgid, pidfd_open(tgid)?))
}

/// Copy `len` bytes of the caller's memory once (LNX-NOTIF-001 step 3).
fn read_mem(pid: Pid, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    if len == 0 {
        return Some(buf);
    }
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    (n == len as isize).then_some(buf)
}

fn getfd(pidfd: &OwnedFd, fd: i32) -> Option<OwnedFd> {
    let r = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0u32) };
    (r >= 0).then(|| unsafe { OwnedFd::from_raw_fd(r as i32) })
}

fn sockopt_int(fd: RawFd, level: i32, name: i32) -> Option<i32> {
    let mut v: i32 = 0;
    let mut l = 4 as libc::socklen_t;
    (unsafe { libc::getsockopt(fd, level, name, (&mut v as *mut i32).cast(), &mut l) } == 0)
        .then_some(v)
}

fn family(buf: &[u8]) -> i32 {
    u16::from_ne_bytes([buf[0], buf[1]]) as i32
}

fn parse_inet(buf: &[u8]) -> Option<SocketAddr> {
    match family(buf) {
        libc::AF_INET if buf.len() >= 16 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
                port,
            )))
        }
        libc::AF_INET6 if buf.len() >= 28 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let flow = u32::from_be_bytes(buf[4..8].try_into().unwrap());
            let ip: [u8; 16] = buf[8..24].try_into().unwrap();
            let scope = u32::from_ne_bytes(buf[24..28].try_into().unwrap());
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                flow,
                scope,
            )))
        }
        _ => None,
    }
}

/// Encode `sa` for a socket of `domain`: IPv4 destinations become IPv4-mapped on IPv6 sockets.
fn encode_inet(sa: SocketAddr, domain: i32) -> Vec<u8> {
    let v6 = |ip: Ipv6Addr, port: u16, flow: u32, scope: u32| {
        let mut s: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        s.sin6_family = libc::AF_INET6 as u16;
        s.sin6_port = port.to_be();
        s.sin6_flowinfo = flow.to_be();
        s.sin6_addr.s6_addr = ip.octets();
        s.sin6_scope_id = scope;
        unsafe {
            std::slice::from_raw_parts(
                (&s as *const libc::sockaddr_in6).cast::<u8>(),
                std::mem::size_of_val(&s),
            )
        }
        .to_vec()
    };
    match (sa, domain) {
        (SocketAddr::V4(a), libc::AF_INET6) => v6(a.ip().to_ipv6_mapped(), a.port(), 0, 0),
        (SocketAddr::V4(a), _) => {
            let mut s: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            s.sin_family = libc::AF_INET as u16;
            s.sin_port = a.port().to_be();
            s.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            unsafe {
                std::slice::from_raw_parts(
                    (&s as *const libc::sockaddr_in).cast::<u8>(),
                    std::mem::size_of_val(&s),
                )
            }
            .to_vec()
        }
        (SocketAddr::V6(a), _) => v6(*a.ip(), a.port(), a.flowinfo(), a.scope_id()),
    }
}

fn sock_name(fd: RawFd, peer: bool) -> Option<SocketAddr> {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut l = std::mem::size_of_val(&ss) as libc::socklen_t;
    let p = (&mut ss as *mut libc::sockaddr_storage).cast();
    let r = unsafe {
        if peer {
            libc::getpeername(fd, p, &mut l)
        } else {
            libc::getsockname(fd, p, &mut l)
        }
    };
    if r != 0 {
        return None;
    }
    let b = unsafe {
        std::slice::from_raw_parts(
            (&ss as *const libc::sockaddr_storage).cast::<u8>(),
            l as usize,
        )
    };
    parse_inet(b)
}

fn unix_addr(path: &[u8]) -> Option<Vec<u8>> {
    let mut s: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.len() >= s.sun_path.len() {
        return None;
    }
    s.sun_family = libc::AF_UNIX as u16;
    for (d, c) in s.sun_path.iter_mut().zip(path) {
        *d = *c as libc::c_char;
    }
    let len = 2 + path.len() + 1;
    Some(
        unsafe { std::slice::from_raw_parts((&s as *const libc::sockaddr_un).cast::<u8>(), len) }
            .to_vec(),
    )
}

fn sys_connect(fd: RawFd, addr: &[u8]) -> i32 {
    let r = unsafe { libc::connect(fd, addr.as_ptr().cast(), addr.len() as libc::socklen_t) };
    if r == 0 { 0 } else { errno() }
}

fn sys_bind(fd: RawFd, addr: &[u8]) -> i32 {
    let r = unsafe { libc::bind(fd, addr.as_ptr().cast(), addr.len() as libc::socklen_t) };
    if r == 0 { 0 } else { errno() }
}

/// Resolve `path` once, relative to the caller's cwd when relative, refusing magic links.
/// Returns the `O_PATH` handle and its canonical path.
fn resolve_once(tgid: Pid, path: &[u8], extra_flags: u64) -> Result<(OwnedFd, PathBuf), i32> {
    let p = std::ffi::CString::new(path).map_err(|_| libc::EINVAL)?;
    let cwd;
    let dirfd = if path.first() == Some(&b'/') {
        libc::AT_FDCWD
    } else {
        let c = std::ffi::CString::new(format!("/proc/{tgid}/cwd")).unwrap();
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(errno());
        }
        cwd = unsafe { OwnedFd::from_raw_fd(fd) };
        cwd.as_raw_fd()
    };
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64 | extra_flags,
        mode: 0,
        resolve: RESOLVE_NO_MAGICLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            p.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let canon = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
    Ok((fd, canon))
}

// --- supervisor -----------------------------------------------------------------------------

struct Shared {
    cfg: NotifyConfig,
    agent: Pid,
    degraded: AtomicBool,
    denying: AtomicBool,
    stop: AtomicBool,
    bound: Mutex<Vec<u16>>,
}

impl Shared {
    fn audit(
        &self,
        pid: Pid,
        dest: String,
        decision: &str,
        rule: Option<String>,
        reason: Option<&str>,
    ) {
        let Some(a) = &self.cfg.audit else { return };
        let mut d = Map::new();
        d.insert("pid".into(), json!(pid));
        d.insert("dest".into(), Value::String(dest));
        d.insert("decision".into(), Value::String(decision.into()));
        if let Some(r) = rule {
            d.insert("rule".into(), Value::String(r));
        }
        if let Some(r) = reason {
            d.insert("reason".into(), Value::String(r.into()));
        }
        a(Event {
            ev_ns: sandbox_core::audit::time::now_ns(),
            ty: EventType::NetConnect,
            data: d,
        });
    }
    fn rule(&self, key: String, label: String) -> String {
        match self.cfg.provenance.get(&key) {
            Some(p) => format!("{label} ({p})"),
            None => label,
        }
    }
    /// The write grant containing `p`, if any.
    fn write_grant(&self, p: &Path) -> Option<&PathBuf> {
        self.cfg.write_grants.iter().find(|g| p.starts_with(g))
    }
    fn record_bound(&self, fd: RawFd) {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } == 0 {
            self.cfg.bound.record(st.st_ino as u64);
        }
        if let Some(sa) = sock_name(fd, false) {
            let mut b = self.bound.lock().unwrap();
            if !b.contains(&sa.port()) {
                b.push(sa.port());
            }
        }
    }
}

/// An allowed connect.
struct Connect {
    sock: OwnedFd,
    addr: Vec<u8>,
    publish: bool,
    /// The requested IP peer, to recognize a restarted call on a connected socket.
    peer: Option<SocketAddr>,
    /// Keeps a resolved unix-socket handle open until the connect is done.
    _keep: Option<OwnedFd>,
}

/// A running supervisor.
pub struct Supervisor {
    listener: Option<Arc<OwnedFd>>,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

/// Interrupts a thread blocked in `NOTIF_RECV` at shutdown. Delivered only thread-directed,
/// and unblocked only on the supervisor's own threads.
fn wake_signal() -> i32 {
    libc::SIGRTMIN() + 6
}

extern "C" fn on_wake_signal(_: libc::c_int) {}

fn install_wake_handler() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_wake_signal as *const () as usize;
        // No SA_RESTART: the blocked ioctl must return EINTR.
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(wake_signal(), &sa, std::ptr::null_mut());
    });
}

impl Supervisor {
    /// Start the receiver thread and worker pool on `listener` for the session rooted at `agent`.
    // @spec LNX-NOTIF-001, LNX-NOTIF-002, LNX-NOTIF-003, LNX-NOTIF-004, LNX-NOTIF-005, LNX-NOTIF-006, LNX-NOTIF-007, LNX-NET-001, LNX-NET-002, LNX-NET-003, LNX-NET-004, LNX-NET-005, LNX-NET-006, LNX-NET-008
    // @spec LNX-BIND-001, LNX-BIND-002, LNX-BIND-003, LNX-BIND-004, LNX-BIND-005, LNX-BIND-006, LNX-BIND-007, LNX-SIG-001, LNX-SIG-002, LNX-FAIL-002
    pub fn start(listener: OwnedFd, agent: Pid, cfg: NotifyConfig) -> std::io::Result<Supervisor> {
        install_wake_handler();
        let shared = Arc::new(Shared {
            cfg,
            agent,
            degraded: AtomicBool::new(false),
            denying: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            bound: Mutex::new(vec![]),
        });
        let listener = Arc::new(listener);
        let mut threads = vec![];
        for i in 0..WORKERS {
            let (l, sh) = (listener.clone(), shared.clone());
            threads.push(
                std::thread::Builder::new()
                    .name(format!("muzzle-notify-{i}"))
                    .spawn(move || serve(&l, &sh))?,
            );
        }
        Ok(Supervisor {
            listener: Some(listener),
            shared,
            threads,
        })
    }
    /// Degraded audit: deny every connect except `AF_UNSPEC` (LNX-NET-007).
    // @spec LNX-NET-007
    pub fn set_degraded(&self, on: bool) {
        self.shared.degraded.store(on, Ordering::SeqCst);
    }
    /// Shutdown: deny new connects (PROC-STOP-002).
    pub fn deny_new_connects(&self) {
        self.shared.denying.store(true, Ordering::SeqCst);
    }
    /// Ports bound by the session (LNX-BIND-001).
    pub fn session_bound_ports(&self) -> Vec<u16> {
        self.shared.bound.lock().unwrap().clone()
    }
    /// Close the listener: every pending and later trapped call fails (LNX-FAIL-001,
    /// PROC-STOP-010).
    // @spec LNX-FAIL-001
    pub fn close(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Interrupt every thread until all have seen `stop` (a signal that lands just before a
        // thread blocks is retried). An in-flight connect is interrupted too.
        use std::os::unix::thread::JoinHandleExt;
        while self.threads.iter().any(|t| !t.is_finished()) {
            for t in self.threads.iter().filter(|t| !t.is_finished()) {
                // std's handle is an integer; the libc crate's musl `pthread_t` is a pointer.
                #[allow(clippy::unnecessary_cast)]
                let th = t.as_pthread_t() as libc::pthread_t;
                unsafe { libc::pthread_kill(th, wake_signal()) };
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        self.listener = None;
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.close();
    }
}

/// Connect the duplicate, bounded by [`CONNECT_TIMEOUT`] for blocking sockets.
fn perform_connect(job: &Connect, sh: &Shared) -> i32 {
    let fd = job.sock.as_raw_fd();
    let nonblocking = unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK != 0;
    // The duplicate shares the agent's socket: its timeout option is the agent's. Bound the
    // connect by ours (or the agent's, if shorter) and put the agent's back afterwards.
    let mut saved: libc::timeval = unsafe { std::mem::zeroed() };
    let mut ours_fired = false;
    if !nonblocking {
        let mut l = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&mut saved as *mut libc::timeval).cast(),
                &mut l,
            )
        };
        let agent_us = saved.tv_sec as u128 * 1_000_000 + saved.tv_usec as u128;
        if agent_us == 0 || agent_us > CONNECT_TIMEOUT.as_micros() {
            ours_fired = true;
            let t = libc::timeval {
                tv_sec: CONNECT_TIMEOUT.as_secs() as _,
                tv_usec: 0,
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDTIMEO,
                    (&t as *const libc::timeval).cast(),
                    l,
                )
            };
        }
    }
    let mut err = sys_connect(fd, &job.addr);
    while err == libc::EINTR && !sh.stop.load(Ordering::SeqCst) {
        err = sys_connect(fd, &job.addr);
        if err == libc::EALREADY {
            err = libc::EINPROGRESS;
        }
    }
    if !nonblocking {
        if ours_fired {
            let l = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDTIMEO,
                    (&saved as *const libc::timeval).cast(),
                    l,
                )
            };
        }
        if err == libc::EINPROGRESS && ours_fired {
            // Our timeout fired: abandon the attempt (LNX-NOTIF-005).
            let unspec = [
                libc::AF_UNSPEC as u8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            sys_connect(fd, &unspec);
            err = libc::ETIMEDOUT;
        }
    }
    // Already connected to this peer: a restarted call (LNX-NOTIF-006).
    if err == libc::EISCONN
        && let (Some(want), Some(peer)) = (job.peer, sock_name(fd, true))
        && SocketAddr::new(unmap(peer.ip()), peer.port()) == want
    {
        err = 0;
    }
    if job.publish
        && (err == 0 || err == libc::EINPROGRESS)
        && let (Some(cb), Some(local)) = (&sh.cfg.on_proxy_connect, sock_name(fd, false))
    {
        cb(local.port());
    }
    err
}

fn serve(listener: &OwnedFd, sh: &Shared) {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, wake_signal());
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
    let lfd = listener.as_raw_fd();
    while !sh.stop.load(Ordering::SeqCst) {
        let mut n = Notif::default();
        if unsafe { libc::ioctl(lfd, IOCTL_NOTIF_RECV as _, &mut n) } != 0 {
            match errno() {
                // Interrupted (shutdown), or the caller went away before we received it.
                libc::EINTR | libc::ENOENT => continue,
                _ => return,
            }
        }
        handle(lfd, sh, &n);
    }
}

fn is(nr: u32, n: Nr) -> bool {
    n.on(Arch::native()) == Some(nr)
}

fn handle(lfd: RawFd, sh: &Shared, n: &Notif) {
    let nr = n.data.nr as u32;
    if is(nr, sys::CONNECT) {
        on_connect(lfd, sh, n);
    } else if is(nr, sys::BIND) {
        on_bind(lfd, sh, n);
    } else if is(nr, sys::LISTEN) {
        on_listen(lfd, sh, n);
    } else if sh.cfg.signals {
        on_signal(lfd, sh, n);
    } else {
        reply(lfd, n.id, libc::EPERM, 0);
    }
}

/// The caller, its pidfd, and its copied address argument (LNX-NOTIF-001).
struct Call {
    tgid: Pid,
    pidfd: OwnedFd,
    addr: Vec<u8>,
}

fn inspect(lfd: RawFd, n: &Notif) -> Result<Option<Call>, ()> {
    let Some((tgid, pidfd)) = resolve_caller(n.pid as Pid) else {
        return Err(());
    };
    let len = (n.data.args[2] as u32 as usize).min(ADDR_MAX);
    let Some(addr) = read_mem(tgid, n.data.args[1], len) else {
        return Err(());
    };
    if !still_valid(lfd, n.id) {
        return Ok(None);
    }
    Ok(Some(Call { tgid, pidfd, addr }))
}

fn describe(addr: &[u8]) -> String {
    if addr.len() < 2 {
        return "invalid".into();
    }
    match family(addr) {
        libc::AF_INET | libc::AF_INET6 => parse_inet(addr).map_or("invalid".into(), |sa| {
            let sa = SocketAddr::new(unmap(sa.ip()), sa.port());
            sa.to_string()
        }),
        libc::AF_UNIX => {
            let p = &addr[2..];
            match p.first() {
                Some(0) => format!("abstract:{}", String::from_utf8_lossy(&p[1..])),
                Some(_) => {
                    String::from_utf8_lossy(p.split(|c| *c == 0).next().unwrap()).into_owned()
                }
                None => "unnamed".into(),
            }
        }
        f => format!("family {f}"),
    }
}

fn on_connect(lfd: RawFd, sh: &Shared, n: &Notif) {
    let caller = n.pid as Pid;
    let call = match inspect(lfd, n) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(()) => {
            reply(lfd, n.id, libc::EACCES, 0);
            sh.audit(
                caller,
                "unknown".into(),
                "deny",
                None,
                Some("supervisor_cannot_inspect"),
            );
            return;
        }
    };
    let addr = &call.addr;
    if addr.len() < 2 {
        reply(lfd, n.id, libc::EINVAL, 0);
        return;
    }
    let fam = family(addr);
    let sockfd = n.data.args[0] as u32 as i32;
    let dup = || getfd(&call.pidfd, sockfd);
    let cannot_inspect = |dest: String| {
        reply(lfd, n.id, libc::EACCES, 0);
        sh.audit(
            call.tgid,
            dest,
            "deny",
            None,
            Some("supervisor_cannot_inspect"),
        );
    };

    // AF_UNSPEC dissolves an association: performed, never audited (LNX-NET-006).
    if fam == libc::AF_UNSPEC {
        match dup() {
            Some(s) => reply(lfd, n.id, sys_connect(s.as_raw_fd(), addr), 0),
            None => cannot_inspect("unspec".into()),
        }
        return;
    }
    let dest = describe(addr);
    let deny = |reason: &str, rule: Option<String>| {
        reply(lfd, n.id, libc::EACCES, 0);
        sh.audit(
            call.tgid,
            dest.clone(),
            &format!("deny: {reason}"),
            rule,
            Some(reason),
        );
    };
    if sh.degraded.load(Ordering::SeqCst) {
        return deny("audit_degraded", None);
    }
    if sh.denying.load(Ordering::SeqCst) {
        return deny("session_ending", None);
    }
    match fam {
        libc::AF_INET | libc::AF_INET6 => {
            let Some(sa) = parse_inet(addr) else {
                reply(lfd, n.id, libc::EINVAL, 0);
                return;
            };
            let target = connect_target(SocketAddr::new(unmap(sa.ip()), sa.port()));
            let dest = target.to_string();
            let deny = |reason: &str| {
                reply(lfd, n.id, libc::EACCES, 0);
                sh.audit(
                    call.tgid,
                    dest.clone(),
                    &format!("deny: {reason}"),
                    None,
                    Some(reason),
                );
            };
            if classify(target.ip()) != Class::Loopback {
                return deny("non_loopback_destination");
            }
            let p = target.port();
            let mut recheck = false;
            let (rule, publish) = if p == sh.cfg.proxy_port {
                ("proxy".to_string(), true)
            } else if sh.cfg.loopback_ports.contains(&p) {
                (
                    sh.rule(
                        format!("loopback_ports:{p}"),
                        format!("network.loopback_ports {p}"),
                    ),
                    false,
                )
            } else if sh.cfg.bound.listening(p) {
                recheck = true;
                (format!("session listener {p}"), false)
            } else {
                return deny("loopback_port_not_listed");
            };
            let Some(sock) = dup() else {
                return cannot_inspect(dest);
            };
            let domain =
                sockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_DOMAIN).unwrap_or(-1);
            if domain != fam {
                reply(lfd, n.id, libc::EINVAL, 0);
                return;
            }
            sh.audit(call.tgid, dest, "allow", Some(rule), None);
            let addr = encode_inet(target, domain);
            let c = Connect {
                sock,
                addr,
                publish,
                peer: Some(target),
                _keep: None,
            };
            let r = perform_connect(&c, sh);
            // A host process may have taken the port during the connect (LNX-NET-009).
            if recheck && (r == 0 || r == libc::EINPROGRESS) && !sh.cfg.bound.listening(p) {
                unsafe { libc::shutdown(c.sock.as_raw_fd(), libc::SHUT_RDWR) };
                sh.audit(
                    call.tgid,
                    target.to_string(),
                    "deny: listener_changed",
                    None,
                    Some("listener_changed"),
                );
                reply(lfd, n.id, libc::ECONNREFUSED, 0);
                return;
            }
            reply(lfd, n.id, r, 0);
        }
        libc::AF_UNIX => {
            let path = &addr[2..];
            let path = path.split(|c| *c == 0).next().unwrap_or(&[]);
            if addr.len() <= 2 || (addr.len() > 2 && addr[2] == 0) {
                // Abstract names are never reachable (LNX-NET-005).
                if addr.len() > 2 {
                    return deny("abstract_unix_socket", None);
                }
                reply(lfd, n.id, libc::EINVAL, 0);
                return;
            }
            let (handle, canon) = match resolve_once(call.tgid, path, 0) {
                Ok(x) => x,
                Err(e) => {
                    reply(lfd, n.id, e, 0);
                    sh.audit(
                        call.tgid,
                        dest,
                        "deny: unresolvable",
                        None,
                        Some("unresolvable"),
                    );
                    return;
                }
            };
            let cdest = canon.display().to_string();
            // @spec DASH-SEC-001
            let rule = if sh.cfg.deny_connect.iter().any(|d| canon.starts_with(d)) {
                reply(lfd, n.id, libc::EACCES, 0);
                sh.audit(
                    call.tgid,
                    cdest,
                    "deny: unix_socket_not_granted",
                    None,
                    Some("unix_socket_not_granted"),
                );
                return;
            } else if sh.cfg.unix_sockets.contains(&canon) {
                sh.rule(
                    format!("unix_sockets:{}", canon.display()),
                    format!("network.unix_sockets {}", canon.display()),
                )
            } else if let Some(g) = sh.write_grant(&canon) {
                sh.rule(
                    format!("write:{}", g.display()),
                    format!("filesystem.write {}", g.display()),
                )
            } else {
                reply(lfd, n.id, libc::EACCES, 0);
                sh.audit(
                    call.tgid,
                    cdest,
                    "deny: unix_socket_not_granted",
                    None,
                    Some("unix_socket_not_granted"),
                );
                return;
            };
            let Some(sock) = dup() else {
                return cannot_inspect(cdest);
            };
            if sockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_DOMAIN)
                != Some(libc::AF_UNIX)
            {
                reply(lfd, n.id, libc::EINVAL, 0);
                return;
            }
            let via = format!("/proc/self/fd/{}", handle.as_raw_fd());
            let Some(addr) = unix_addr(via.as_bytes()) else {
                reply(lfd, n.id, libc::ENAMETOOLONG, 0);
                return;
            };
            sh.audit(call.tgid, cdest, "allow", Some(rule), None);
            let c = Connect {
                sock,
                addr,
                publish: false,
                peer: None,
                _keep: Some(handle),
            };
            reply(lfd, n.id, perform_connect(&c, sh), 0);
        }
        _ => {
            // Netlink (the only other family the filter lets exist): perform as asked.
            match dup() {
                Some(s) => reply(lfd, n.id, sys_connect(s.as_raw_fd(), addr), 0),
                None => cannot_inspect(dest),
            }
        }
    }
}

fn on_bind(lfd: RawFd, sh: &Shared, n: &Notif) {
    let call = match inspect(lfd, n) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(()) => return reply(lfd, n.id, libc::EACCES, 0),
    };
    let addr = &call.addr;
    if addr.len() < 2 {
        return reply(lfd, n.id, libc::EINVAL, 0);
    }
    let Some(sock) = getfd(&call.pidfd, n.data.args[0] as u32 as i32) else {
        return reply(lfd, n.id, libc::EACCES, 0);
    };
    let fd = sock.as_raw_fd();
    let fam = family(addr);
    match fam {
        libc::AF_INET | libc::AF_INET6 => {
            let Some(sa) = parse_inet(addr) else {
                return reply(lfd, n.id, libc::EINVAL, 0);
            };
            let domain = sockopt_int(fd, libc::SOL_SOCKET, libc::SO_DOMAIN).unwrap_or(-1);
            if domain != fam {
                return reply(lfd, n.id, libc::EINVAL, 0);
            }
            let ip = unmap(sa.ip());
            let bind_ip = match (classify(ip), sa.ip()) {
                (Class::Loopback, given) => given,
                (Class::Unspecified, IpAddr::V4(_)) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                (Class::Unspecified, IpAddr::V6(v6)) => {
                    let v6only = sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY) == Some(1);
                    if v6.is_unspecified() && v6only {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    } else {
                        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())
                    }
                }
                (Class::Other, _) => return reply(lfd, n.id, libc::EADDRNOTAVAIL, 0),
            };
            let target = match sa {
                SocketAddr::V6(s) => SocketAddr::V6(SocketAddrV6::new(
                    match bind_ip {
                        IpAddr::V6(x) => x,
                        IpAddr::V4(x) => x.to_ipv6_mapped(),
                    },
                    s.port(),
                    s.flowinfo(),
                    s.scope_id(),
                )),
                SocketAddr::V4(s) => SocketAddr::new(bind_ip, s.port()),
            };
            let err = sys_bind(fd, &encode_inet(target, domain));
            if err == 0 {
                sh.record_bound(fd);
            }
            reply(lfd, n.id, err, 0);
        }
        libc::AF_UNIX => {
            if addr.len() <= 2 || addr[2] == 0 {
                // Autobind and abstract names (LNX-NET-005).
                return reply(lfd, n.id, libc::EACCES, 0);
            }
            let path = addr[2..].split(|c| *c == 0).next().unwrap_or(&[]);
            let p = Path::new(OsStr::from_bytes(path));
            let Some(name) = p.file_name() else {
                return reply(lfd, n.id, libc::EINVAL, 0);
            };
            if path.ends_with(b"/") {
                return reply(lfd, n.id, libc::EINVAL, 0);
            }
            let parent = match p.parent() {
                Some(x) if !x.as_os_str().is_empty() => x.as_os_str().as_bytes().to_vec(),
                _ => b".".to_vec(),
            };
            let (dir, canon) = match resolve_once(call.tgid, &parent, libc::O_DIRECTORY as u64) {
                Ok(x) => x,
                Err(e) => return reply(lfd, n.id, e, 0),
            };
            if sh.write_grant(&canon).is_none() {
                return reply(lfd, n.id, libc::EACCES, 0);
            }
            let mut via = format!("/proc/self/fd/{}/", dir.as_raw_fd()).into_bytes();
            via.extend_from_slice(name.as_bytes());
            let Some(a) = unix_addr(&via) else {
                return reply(lfd, n.id, libc::ENAMETOOLONG, 0);
            };
            reply(lfd, n.id, sys_bind(fd, &a), 0);
        }
        _ => reply(lfd, n.id, sys_bind(fd, addr), 0),
    }
}

fn on_listen(lfd: RawFd, sh: &Shared, n: &Notif) {
    let Some((_tgid, pidfd)) = resolve_caller(n.pid as Pid) else {
        return reply(lfd, n.id, libc::EACCES, 0);
    };
    if !still_valid(lfd, n.id) {
        return;
    }
    let Some(sock) = getfd(&pidfd, n.data.args[0] as u32 as i32) else {
        return reply(lfd, n.id, libc::EACCES, 0);
    };
    let fd = sock.as_raw_fd();
    let backlog = n.data.args[1] as u32 as i32;
    let domain = sockopt_int(fd, libc::SOL_SOCKET, libc::SO_DOMAIN).unwrap_or(-1);
    if domain == libc::AF_INET || domain == libc::AF_INET6 {
        match sock_name(fd, false) {
            // Not yet bound: bind loopback first (LNX-BIND-006).
            Some(local) if local.port() == 0 => {
                let lo = if domain == libc::AF_INET {
                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                } else {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                };
                let err = sys_bind(fd, &encode_inet(SocketAddr::new(lo, 0), domain));
                if err != 0 {
                    return reply(lfd, n.id, err, 0);
                }
            }
            Some(local) if classify(local.ip()) == Class::Loopback => {}
            _ => return reply(lfd, n.id, libc::EACCES, 0),
        }
    }
    let r = unsafe { libc::listen(fd, backlog) };
    let err = if r == 0 { 0 } else { errno() };
    if err == 0 && (domain == libc::AF_INET || domain == libc::AF_INET6) {
        sh.record_bound(fd);
    }
    reply(lfd, n.id, err, 0)
}

/// The thread-group id of thread `tid`.
fn tgid_of(tid: Pid) -> Option<Pid> {
    let s = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

/// Deliver `sig` to process `pid` if it is a session member.
fn signal_process(sh: &Shared, pid: Pid, sig: i32) -> i32 {
    let Some(fd) = pidfd_open(pid) else {
        return libc::ESRCH;
    };
    if !is_session_member(pid, sh.agent) {
        return libc::EPERM;
    }
    match pidfd_send_signal(&fd, sig) {
        Ok(()) => 0,
        Err(e) => e.raw_os_error().unwrap_or(libc::EPERM),
    }
}

/// Deliver `sig` to every member of process group `pgid`, only if all are session members.
fn signal_group(sh: &Shared, pgid: Pid, sig: i32) -> i32 {
    let members: Vec<(Pid, OwnedFd)> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<Pid>().ok())
        .filter(|p| stat(*p).is_some_and(|s| s.2 == pgid && s.0 != 'Z'))
        .filter_map(|p| Some((p, pidfd_open(p)?)))
        .collect();
    if members.is_empty() {
        return libc::ESRCH;
    }
    if members
        .iter()
        .any(|(p, _)| !is_session_member(*p, sh.agent))
    {
        return libc::EPERM;
    }
    for (_, fd) in &members {
        let _ = pidfd_send_signal(fd, sig);
    }
    0
}

// @spec LNX-SIG-001, LNX-SIG-002
fn on_signal(lfd: RawFd, sh: &Shared, n: &Notif) {
    let Some((caller, _pidfd)) = resolve_caller(n.pid as Pid) else {
        return reply(lfd, n.id, libc::EPERM, 0);
    };
    if !still_valid(lfd, n.id) {
        return;
    }
    let nr = n.data.nr as u32;
    let a = |i: usize| n.data.args[i] as u32 as i32;
    let cont = || reply(lfd, n.id, 0, FLAG_CONTINUE);
    // (target, signal): a pid, 0 for the caller's group, or -pgid.
    let (target, sig) = if is(nr, sys::KILL) || is(nr, sys::RT_SIGQUEUEINFO) {
        (a(0), a(1))
    } else if is(nr, sys::TKILL) {
        // Thread-directed at the caller's own process: let it reach that thread.
        match tgid_of(a(0)) {
            Some(t) if t == caller => return cont(),
            Some(t) => (t, a(1)),
            None => return reply(lfd, n.id, libc::ESRCH, 0),
        }
    } else if is(nr, sys::TGKILL) || is(nr, sys::RT_TGSIGQUEUEINFO) {
        if a(0) == caller {
            return cont();
        }
        let sig = a(2);
        if a(0) <= 0 {
            return reply(lfd, n.id, libc::EINVAL, 0);
        }
        (a(0), sig)
    } else {
        return reply(lfd, n.id, libc::EPERM, 0);
    };
    let err = match target {
        -1 => libc::EPERM,
        0 => match stat(caller) {
            Some((_, _, pgrp, _)) => signal_group(sh, pgrp, sig),
            None => libc::ESRCH,
        },
        t if t < -1 => signal_group(sh, -t, sig),
        t => signal_process(sh, t, sig),
    };
    reply(lfd, n.id, err, 0)
}
