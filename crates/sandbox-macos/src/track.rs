//! macOS process tracking (PROC-TRACK-003…006) and shutdown verification and sweep
//! (PROC-STOP-006, PROC-STOP-007).
//!
//! Tracking is by lineage: kqueue `EVFILT_PROC` on every tracked process, and on `NOTE_FORK` an
//! enumeration of tracked processes' children. Each registered process's unique id is kept, so
//! a child re-parented to launchd is still recognized through its parent's unique id
//! (`p_puniqueid`), as long as that parent was seen alive. Anything that slips past is found by
//! the slot-marker sweep at shutdown. This is best-effort by design (LLD § Invariants).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CString, c_char, c_int};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sandbox_core::proc::Pid;
use sandbox_core::proc::lifecycle::{CleanupReport, Escaped, Phase, Signalled, Tracker};

/// A listening TCP port held by a tracked process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub port: u16,
    pub pid: Pid,
    /// Process start time, µs since the epoch.
    pub start_us: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Processes registered by enumerations that `NOTE_FORK` triggered.
    pub forks_seen: u64,
    /// Enumeration passes run.
    pub enumerations: u64,
}

/// How often the listener ledger is sampled without fork or exec activity.
const LEDGER_INTERVAL: Duration = Duration::from_secs(1);
/// Sweep: wait between `SIGTERM` and `SIGKILL`.
const SWEEP_GRACE: Duration = Duration::from_millis(500);

// --- proc_info ------------------------------------------------------------------------------

const PROC_PIDT_BSDINFOWITHUNIQID: c_int = 18;
const PROC_PIDFDSOCKETINFO: c_int = 3;
const SOCKINFO_TCP: i32 = 2;
const TSI_S_LISTEN: i32 = 1;
// Offsets into `struct socket_fdinfo` (public SDK, <sys/proc_info.h>).
const SOCKET_FDINFO_SIZE: usize = 792;
const OFF_SOI_KIND: usize = 256;
const OFF_TCP_STATE: usize = 344;
const OFF_LPORT: usize = 268;
/// `insi_fport`, just before `insi_lport` in `in_sockinfo`.
const OFF_FPORT: usize = 264;

#[repr(C)]
#[derive(Clone, Copy)]
struct UniqIdentifierInfo {
    uuid: [u8; 16],
    uniqueid: u64,
    puniqueid: u64,
    idversion: i32,
    orig_ppidversion: i32,
    reserve2: u64,
    reserve3: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BsdInfoWithUniqId {
    bsd: libc::proc_bsdinfo,
    uniq: UniqIdentifierInfo,
}

#[derive(Debug, Clone)]
struct ProcInfo {
    pid: Pid,
    ppid: Pid,
    uniqueid: u64,
    puniqueid: u64,
    start_us: u64,
    name: String,
}

fn cstr_field(b: &[c_char]) -> String {
    let bytes: Vec<u8> = b
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn info(pid: Pid) -> Option<ProcInfo> {
    let mut i: BsdInfoWithUniqId = unsafe { std::mem::zeroed() };
    let sz = std::mem::size_of::<BsdInfoWithUniqId>() as c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDT_BSDINFOWITHUNIQID,
            0,
            (&mut i as *mut BsdInfoWithUniqId).cast(),
            sz,
        )
    };
    if n != sz {
        return None;
    }
    let name = {
        let n = cstr_field(&i.bsd.pbi_name);
        if n.is_empty() {
            cstr_field(&i.bsd.pbi_comm)
        } else {
            n
        }
    };
    Some(ProcInfo {
        pid,
        ppid: i.bsd.pbi_ppid as Pid,
        uniqueid: i.uniq.uniqueid,
        puniqueid: i.uniq.puniqueid,
        start_us: i.bsd.pbi_start_tvsec * 1_000_000 + i.bsd.pbi_start_tvusec,
        name,
    })
}

fn all_pids() -> Vec<Pid> {
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return vec![];
    }
    let mut v: Vec<Pid> = vec![0; n as usize + 64];
    let got = unsafe { libc::proc_listallpids(v.as_mut_ptr().cast(), (v.len() * 4) as c_int) };
    v.truncate(got.max(0) as usize);
    v.retain(|p| *p > 0);
    v
}

fn child_pids(pid: Pid) -> Vec<Pid> {
    let mut v: Vec<Pid> = vec![0; 256];
    loop {
        let got =
            unsafe { libc::proc_listchildpids(pid, v.as_mut_ptr().cast(), (v.len() * 4) as c_int) };
        if got < 0 {
            return vec![];
        }
        let got = got as usize;
        if got < v.len() {
            v.truncate(got);
            v.retain(|p| *p > 0);
            return v;
        }
        let len = v.len() * 2;
        v.resize(len, 0);
    }
}

/// TCP ports `pid` is listening on.
fn listening_ports(pid: Pid) -> Vec<u16> {
    tcp_sockets(pid)
        .into_iter()
        .filter(|s| s.state == TSI_S_LISTEN)
        .map(|s| s.lport)
        .collect()
}

/// A TCP socket `pid` holds: its state and ports (host order).
struct TcpSock {
    state: i32,
    lport: u16,
    fport: u16,
}

/// The TCP sockets `pid` holds, read now.
fn tcp_sockets(pid: Pid) -> Vec<TcpSock> {
    let sz = std::mem::size_of::<libc::proc_fdinfo>();
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if n <= 0 {
        return vec![];
    }
    let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; n as usize / sz + 16];
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            (fds.len() * sz) as c_int,
        )
    };
    if got <= 0 {
        return vec![];
    }
    fds.truncate(got as usize / sz);
    let mut socks = vec![];
    let mut buf = vec![0u8; SOCKET_FDINFO_SIZE];
    for f in fds
        .iter()
        .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
    {
        let r = unsafe {
            libc::proc_pidfdinfo(
                pid,
                f.proc_fd,
                PROC_PIDFDSOCKETINFO,
                buf.as_mut_ptr().cast(),
                SOCKET_FDINFO_SIZE as c_int,
            )
        };
        if r as usize != SOCKET_FDINFO_SIZE {
            continue;
        }
        let rd = |off: usize| i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
        if rd(OFF_SOI_KIND) == SOCKINFO_TCP {
            socks.push(TcpSock {
                state: rd(OFF_TCP_STATE),
                lport: u16::from_be(rd(OFF_LPORT) as u16),
                fport: u16::from_be(rd(OFF_FPORT) as u16),
            });
        }
    }
    socks
}

/// `pid` is inside this slot's sandbox and started at or after `since_us`: not a survivor of
/// an earlier session in the same slot, which the slot marker can't tell apart.
fn in_session(pid: Pid, marker: &Path, since_us: u64) -> bool {
    info(pid).is_some_and(|i| i.start_us >= since_us) && slot_marked(pid, marker)
}

/// `hit` for the tracked processes first, then for every other process.
fn any_pid(hint: &[Pid], hit: impl Fn(Pid) -> bool) -> bool {
    hint.iter().any(|p| hit(*p))
        || all_pids()
            .into_iter()
            .filter(|p| !hint.contains(p))
            .any(hit)
}

// --- sandbox_check --------------------------------------------------------------------------

const SANDBOX_FILTER_NONE: c_int = 0;
const SANDBOX_FILTER_PATH: c_int = 1;
const SANDBOX_CHECK_NO_REPORT: c_int = 0x4000_0000;

unsafe extern "C" {
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, ty: c_int, ...) -> c_int;
}

fn may_read(pid: Pid, path: &CString) -> bool {
    unsafe {
        sandbox_check(
            pid,
            c"file-read-data".as_ptr(),
            SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
            path.as_ptr(),
        ) == 0
    }
}

/// Whether `pid`'s sandbox allows reading `marker` (`sandbox_check`). Unsandboxed processes,
/// and sandboxes that also allow reading the slot's control file, are not marked.
pub fn slot_marked(pid: Pid, marker: &Path) -> bool {
    let sandboxed = unsafe {
        sandbox_check(
            pid,
            std::ptr::null(),
            SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
        )
    } != 0;
    if !sandboxed {
        return false;
    }
    let Ok(m) = CString::new(marker.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    let Ok(control) = CString::new(
        crate::slots::control_path(marker)
            .into_os_string()
            .into_encoded_bytes(),
    ) else {
        return false;
    };
    may_read(pid, &m) && !may_read(pid, &control)
}

/// Whether a process inside the slot's sandbox, started at or after `since_us` (µs since the
/// epoch), is listening on TCP `port` now (MAC-NET-006). `hint` (the tracked processes) is
/// scanned first; all processes after, so a server forked a moment ago is not missed.
/// Membership is `sandbox_check`'s answer, not the hint's.
// @spec MAC-NET-006
pub fn session_listens(port: u16, hint: &[Pid], marker: &Path, since_us: u64) -> bool {
    any_pid(hint, |pid| {
        listening_ports(pid).contains(&port) && in_session(pid, marker, since_us)
    })
}

/// Whether a process inside the slot's sandbox, started at or after `since_us`, holds a TCP
/// socket from local port `peer_port` to foreign port `proxy_port` now: the client end of a
/// proxy connection (MAC-NET-008). Tracked processes (`hint`) first, then all.
// @spec MAC-NET-008
pub fn session_connected(
    peer_port: u16,
    proxy_port: u16,
    hint: &[Pid],
    marker: &Path,
    since_us: u64,
) -> bool {
    any_pid(hint, |pid| {
        tcp_sockets(pid)
            .iter()
            .any(|s| s.lport == peer_port && s.fport == proxy_port)
            && in_session(pid, marker, since_us)
    })
}

/// µs since the epoch, the unit of process start times here.
pub fn epoch_us(t: SystemTime) -> u64 {
    us_since_epoch(t)
}

/// A process's start time, µs since the epoch (`PROC_PIDTBSDINFO`).
pub fn start_time_us(pid: Pid) -> Option<u64> {
    info(pid).map(|i| i.start_us)
}

/// Whether `pid` may be signalled now: its start time matches `recorded_start_us`, or it is
/// slot-marked (PROC-STOP-006).
// @spec PROC-STOP-006
pub fn verify_for_signal(pid: Pid, recorded_start_us: Option<u64>, marker: &Path) -> bool {
    if let Some(r) = recorded_start_us
        && start_time_us(pid) == Some(r)
    {
        return true;
    }
    slot_marked(pid, marker)
}

// --- tracker --------------------------------------------------------------------------------

pub struct MacTracker {
    kq: OwnedFd,
    agent: Pid,
    marker: PathBuf,
    session_start_us: u64,
    /// Live tracked processes: pid → (unique id, start time).
    tracked: BTreeMap<Pid, (u64, u64)>,
    /// Unique ids of every process ever tracked (to recognize re-parented children).
    known: HashSet<u64>,
    names: HashMap<Pid, String>,
    ledger: Vec<Listener>,
    stats: Stats,
    last_sample: Instant,
    /// A tracked process exited since the last enumeration: its children may be orphans.
    orphans_possible: bool,
    agent_status: Option<i32>,
}

fn us_since_epoch(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

impl MacTracker {
    /// Track `agent` and its descendants. `marker` is the slot marker path; `session_start`
    /// bounds the escape search.
    // @spec PROC-TRACK-003, PROC-TRACK-004
    pub fn new(
        agent: Pid,
        marker: PathBuf,
        session_start: SystemTime,
    ) -> std::io::Result<MacTracker> {
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC) };
        let mut t = MacTracker {
            kq: unsafe { OwnedFd::from_raw_fd(kq) },
            agent,
            marker,
            // Start times have µs resolution, the clock read before spawn may round up.
            session_start_us: us_since_epoch(session_start).saturating_sub(1_000),
            tracked: BTreeMap::new(),
            known: HashSet::new(),
            names: HashMap::new(),
            ledger: vec![],
            stats: Stats::default(),
            last_sample: Instant::now(),
            orphans_possible: false,
            agent_status: None,
        };
        // An agent that already exited (a zombie can't be registered) is treated as exited
        // (PROC-TRACK-004): the run loop's reap collects its status.
        if t.track(agent) {
            t.enumerate();
        }
        t.sample_ledger();
        Ok(t)
    }

    fn register(&mut self, i: &ProcInfo) -> bool {
        let ev = libc::kevent {
            ident: i.pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: libc::NOTE_FORK | libc::NOTE_EXEC | libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let r = unsafe {
            libc::kevent(
                self.kq.as_raw_fd(),
                &ev,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if r < 0 {
            // ESRCH: already exited (PROC-TRACK-004).
            return false;
        }
        self.tracked.insert(i.pid, (i.uniqueid, i.start_us));
        self.known.insert(i.uniqueid);
        self.names.insert(i.pid, i.name.clone());
        true
    }

    /// Start tracking `pid`; returns `false` if it has already exited (ESRCH).
    // @spec PROC-TRACK-004
    pub fn track(&mut self, pid: Pid) -> bool {
        if self.tracked.contains_key(&pid) {
            return true;
        }
        match info(pid) {
            Some(i) => self.register(&i),
            None => false,
        }
    }

    /// Register untracked children of tracked processes, recursively, and orphans whose parent
    /// was tracked. Returns how many were added.
    fn enumerate(&mut self) -> u64 {
        self.stats.enumerations += 1;
        let mut added = 0;
        let mut queue: Vec<Pid> = self.tracked.keys().copied().collect();
        while let Some(p) = queue.pop() {
            for c in child_pids(p) {
                if self.tracked.contains_key(&c) {
                    continue;
                }
                if let Some(i) = info(c)
                    && self.register(&i)
                {
                    added += 1;
                    queue.push(c);
                }
            }
        }
        if self.orphans_possible {
            self.orphans_possible = false;
            for c in child_pids(1) {
                if self.tracked.contains_key(&c) {
                    continue;
                }
                let Some(i) = info(c) else { continue };
                if i.start_us >= self.session_start_us
                    && self.known.contains(&i.puniqueid)
                    && self.register(&i)
                {
                    added += 1;
                    for g in child_pids(c) {
                        if let Some(gi) = info(g) {
                            added += self.register(&gi) as u64;
                        }
                    }
                }
            }
        }
        added
    }

    fn sample_ledger(&mut self) {
        self.last_sample = Instant::now();
        let pids: Vec<(Pid, u64)> = self.tracked.iter().map(|(p, (_, s))| (*p, *s)).collect();
        for (pid, start_us) in pids {
            for port in listening_ports(pid) {
                if !self.ledger.iter().any(|l| l.port == port && l.pid == pid) {
                    self.ledger.push(Listener {
                        port,
                        pid,
                        start_us,
                    });
                }
            }
        }
    }

    /// Process pending kqueue events (forks, execs, exits), waiting at most `timeout`, and take
    /// a ledger sample when due.
    // @spec PROC-TRACK-003, PROC-TRACK-004, PROC-TRACK-005, PROC-TRACK-006
    pub fn poll(&mut self, timeout: std::time::Duration) -> std::io::Result<()> {
        let mut evs: [libc::kevent; 64] = unsafe { std::mem::zeroed() };
        let mut wait = Some(libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as libc::c_long,
        });
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let (mut forked, mut execed) = (false, false);
        // Drain everything pending: forks seen in this iteration share one enumeration.
        loop {
            let ts = wait.take().unwrap_or(zero);
            let n = unsafe {
                libc::kevent(
                    self.kq.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    evs.as_mut_ptr(),
                    evs.len() as c_int,
                    &ts,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    break;
                }
                return Err(e);
            }
            for ev in &evs[..n as usize] {
                let pid = ev.ident as Pid;
                if ev.fflags & libc::NOTE_FORK != 0 {
                    forked = true;
                }
                if ev.fflags & libc::NOTE_EXEC != 0 {
                    execed = true;
                    if let Some(i) = info(pid) {
                        self.names.insert(pid, i.name);
                    }
                }
                if ev.fflags & libc::NOTE_EXIT != 0 {
                    self.tracked.remove(&pid);
                    self.orphans_possible = true;
                }
            }
            if (n as usize) < evs.len() {
                break;
            }
        }
        if forked {
            self.stats.forks_seen += self.enumerate();
        } else if self.orphans_possible {
            self.enumerate();
        }
        if forked || execed || self.last_sample.elapsed() >= LEDGER_INTERVAL {
            self.sample_ledger();
        }
        Ok(())
    }
    /// Time left until [`MacTracker::poll`] takes the next periodic ledger sample.
    pub fn until_sample(&self) -> std::time::Duration {
        LEDGER_INTERVAL.saturating_sub(self.last_sample.elapsed())
    }
    /// Tracked, live pids.
    pub fn tracked(&self) -> Vec<Pid> {
        self.tracked
            .keys()
            .copied()
            .filter(|p| info(*p).is_some())
            .collect()
    }
    /// The listener ledger (PROC-TRACK-006).
    pub fn ledger(&self) -> Vec<Listener> {
        self.ledger.clone()
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    /// The kqueue descriptor, for the CLI's run loop.
    pub fn fd(&self) -> RawFd {
        self.kq.as_raw_fd()
    }
    /// The agent's exit status once reaped.
    pub fn agent_status(&self) -> Option<i32> {
        self.agent_status
    }
    pub fn agent(&self) -> Pid {
        self.agent
    }

    fn signal(&self, pid: Pid, sig: i32, recorded: Option<u64>) -> bool {
        verify_for_signal(pid, recorded, &self.marker) && unsafe { libc::kill(pid, sig) } == 0
    }
}

impl Tracker for MacTracker {
    fn descendants(&mut self) -> Vec<Pid> {
        self.orphans_possible = true;
        self.enumerate();
        let live: Vec<Pid> = self
            .tracked
            .keys()
            .copied()
            .filter(|p| info(*p).is_some())
            .collect();
        self.tracked.retain(|p, _| live.contains(p));
        live
    }
    // @spec PROC-STOP-006, PROC-STOP-008
    fn signal_verified(&mut self, pid: Pid, sig: i32) -> bool {
        let recorded = self.tracked.get(&pid).map(|t| t.1);
        self.signal(pid, sig, recorded)
    }
    fn signal_group(&mut self, sig: i32) -> bool {
        unsafe { libc::killpg(self.agent, sig) == 0 }
    }
    fn reap(&mut self) {
        if self.agent_status.is_some() {
            return;
        }
        let mut st = 0;
        if unsafe { libc::waitpid(self.agent, &mut st, libc::WNOHANG) } == self.agent {
            self.agent_status = Some(st);
            self.tracked.remove(&self.agent);
        }
    }
    fn agent_reaped(&self) -> bool {
        self.agent_status.is_some()
    }
    fn name(&self, pid: Pid) -> String {
        self.names
            .get(&pid)
            .cloned()
            .or_else(|| info(pid).map(|i| i.name))
            .unwrap_or_default()
    }
    // @spec PROC-STOP-007
    fn sweep(&mut self, report: &mut CleanupReport) {
        let ledger_ports: HashSet<u16> = self.ledger.iter().map(|l| l.port).collect();
        let mut found: Vec<(ProcInfo, &'static str)> = vec![];
        for pid in all_pids() {
            if pid == unsafe { libc::getpid() } {
                continue;
            }
            let Some(i) = info(pid) else { continue };
            // Every slot-marked process descends from this session's agent, so it started after
            // the session did: the start-time filter only skips work.
            if i.start_us < self.session_start_us {
                continue;
            }
            let reason = if i.ppid == 1 {
                "reparented_to_launchd"
            } else if !ledger_ports.is_empty()
                && listening_ports(pid)
                    .iter()
                    .any(|p| ledger_ports.contains(p))
            {
                "holds_ledger_port"
            } else {
                continue;
            };
            if slot_marked(pid, &self.marker) {
                found.push((i, reason));
            }
        }
        for (i, reason) in &found {
            report.escaped.push(Escaped {
                pid: i.pid,
                name: i.name.clone(),
                reason: (*reason).into(),
            });
            if self.signal(i.pid, libc::SIGTERM, None) {
                report.signalled.push(Signalled {
                    pid: i.pid,
                    name: i.name.clone(),
                    signal: libc::SIGTERM,
                    phase: Phase::Sweep,
                });
            }
        }
        let deadline = Instant::now() + SWEEP_GRACE;
        while Instant::now() < deadline
            && found
                .iter()
                .any(|(i, _)| info(i.pid).is_some_and(|n| n.uniqueid == i.uniqueid))
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        for (i, _) in &found {
            if info(i.pid).is_some_and(|n| n.uniqueid == i.uniqueid)
                && self.signal(i.pid, libc::SIGKILL, None)
            {
                report.signalled.push(Signalled {
                    pid: i.pid,
                    name: i.name.clone(),
                    signal: libc::SIGKILL,
                    phase: Phase::Sweep,
                });
            }
        }
    }
}
