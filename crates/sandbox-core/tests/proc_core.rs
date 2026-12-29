//! PROC: spawn contract, environment, pty relay, signals, shutdown sequence and exit status.
//! Platform tracking (PROC-TRACK, PROC-STOP-005/006/007) is tested in the platform crates.
//!
//! Runs on the main thread, one test at a time (custom harness): `spawn` must fork from the main
//! thread. Agents are this binary re-executed as a probe (see `muzzle-testkit`).

use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use muzzle_testkit::{Trial, probe_argv, read_results};
use sandbox_core::audit::EventType;
use sandbox_core::proc::Pid;
use sandbox_core::proc::env::{EnvSource, build_agent_env, scrub_initial_environ};
use sandbox_core::proc::exit::{AgentOutcome, exit_with, plan_exit};
use sandbox_core::proc::lifecycle::*;
use sandbox_core::proc::limits::raise_nofile;
use sandbox_core::proc::pty::*;
use sandbox_core::proc::signals::*;
use sandbox_core::proc::spawn::*;
use sandbox_core::proc::vt::{DecModes, VtParser};

// ---------------------------------------------------------------------------------------------
// An allocator that aborts if the forked child allocates before `exec` (PROC-SPAWN-003).

struct ChildAllocGuard;
static PARENT: AtomicI32 = AtomicI32::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);

unsafe impl std::alloc::GlobalAlloc for ChildAllocGuard {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        check_child_alloc();
        unsafe { std::alloc::System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        check_child_alloc();
        unsafe { std::alloc::System.dealloc(p, l) }
    }
}

fn check_child_alloc() {
    if ARMED.load(Ordering::Relaxed) && unsafe { libc::getpid() } != PARENT.load(Ordering::Relaxed)
    {
        unsafe {
            let m = b"child allocated before exec\n";
            libc::write(2, m.as_ptr().cast(), m.len());
            libc::abort();
        }
    }
}

#[global_allocator]
static GLOBAL: ChildAllocGuard = ChildAllocGuard;

// ---------------------------------------------------------------------------------------------
// Helpers

fn c(s: impl AsRef<[u8]>) -> CString {
    CString::new(s.as_ref().to_vec()).unwrap()
}

struct Out {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn out() -> Out {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("probe.out");
    Out { _dir: d, path }
}

fn probe_cmd(script: &str, out: &Path) -> Command {
    let argv = probe_argv(script);
    Command {
        program: argv[0].clone(),
        argv,
        env: vec![
            c("MUZZLE_PROBE=1"),
            c(format!("MUZZLE_PROBE_OUT={}", out.display())),
        ],
        cwd: None,
    }
}

fn wait(pid: Pid) -> i32 {
    let mut st = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r == pid {
            return st;
        }
        assert!(
            r >= 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR),
            "waitpid failed"
        );
    }
}

fn exited(st: i32) -> Option<i32> {
    libc::WIFEXITED(st).then(|| libc::WEXITSTATUS(st))
}

/// Spawn a probe with no sandbox and wait for it.
fn run(script: &str) -> (i32, Vec<String>) {
    let o = out();
    let s = spawn(
        &probe_cmd(script, &o.path),
        SpawnOptions::default(),
        &mut NoSandbox,
    )
    .expect("spawn");
    let st = wait(s.pid);
    (st, read_results(&o.path))
}

/// Run `f` in a forked child; returns the raw wait status.
fn in_fork(f: impl FnOnce() -> i32) -> i32 {
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(101);
        unsafe { libc::_exit(code) };
    }
    wait(pid)
}

fn ok_value(line: &str) -> &str {
    line.strip_prefix("ok ")
        .or(line.strip_prefix("ok"))
        .unwrap_or_else(|| panic!("not ok: {line}"))
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0; 2];
    assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

fn write_all(fd: RawFd, b: &[u8]) {
    let mut off = 0;
    while off < b.len() {
        let n = unsafe { libc::write(fd, b[off..].as_ptr().cast(), b.len() - off) };
        assert!(n > 0, "write failed: {}", std::io::Error::last_os_error());
        off += n as usize;
    }
}

/// Read whatever arrives on `fd` within `wait`.
fn read_for(fd: RawFd, wait: Duration) -> Vec<u8> {
    let mut v = vec![];
    let end = Instant::now() + wait;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return v;
        }
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut p, 1, left.as_millis().max(1) as i32) } <= 0 {
            continue;
        }
        let mut b = [0u8; 65536];
        let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) };
        if n <= 0 {
            return v;
        }
        v.extend_from_slice(&b[..n as usize]);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A developer terminal stand-in: a pty pair whose slave plays the developer's tty.
struct DevTerm {
    master: OwnedFd,
    slave: OwnedFd,
}

fn dev_term() -> DevTerm {
    let p = open_pty(None).expect("open_pty");
    DevTerm {
        master: p.master,
        slave: p.slave,
    }
}

fn set_winsize(fd: RawFd, rows: u16, cols: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) }, 0);
}

fn winsize(fd: RawFd) -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) }, 0);
    (ws.ws_row, ws.ws_col)
}

fn termios(fd: RawFd) -> libc::termios {
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
    t
}

/// Local modes without `PENDIN`, which BSD kernels set on their own when canonical mode is
/// re-entered (it marks input to reprocess, and is not part of the saved settings).
fn lflag(fd: RawFd) -> libc::tcflag_t {
    termios(fd).c_lflag & !libc::PENDIN
}

fn is_raw(t: &libc::termios) -> bool {
    t.c_lflag & (libc::ICANON | libc::ECHO | libc::ISIG) == 0
}

/// A scripted tracker for the platform-neutral shutdown sequence.
#[derive(Default)]
struct FakeTracker {
    /// pid → remaining SIGTERMs it ignores before exiting (`u32::MAX`: ignores SIGTERM).
    procs: std::collections::BTreeMap<Pid, u32>,
    /// pids that fail verification at signal time.
    unverifiable: Vec<Pid>,
    /// New descendants appear on each `descendants` call while this is > 0.
    respawn: u32,
    next_pid: Pid,
    log: Vec<String>,
    agent_alive: bool,
    group_alive: bool,
}

impl FakeTracker {
    fn new(procs: &[(Pid, u32)]) -> FakeTracker {
        FakeTracker {
            procs: procs.iter().copied().collect(),
            next_pid: 10_000,
            agent_alive: true,
            group_alive: true,
            ..Default::default()
        }
    }
}

impl Tracker for FakeTracker {
    fn descendants(&mut self) -> Vec<Pid> {
        if self.respawn > 0 {
            self.respawn -= 1;
            self.next_pid += 1;
            self.procs.insert(self.next_pid, u32::MAX);
        }
        self.log.push("enumerate".into());
        self.procs.keys().copied().collect()
    }
    fn signal_verified(&mut self, pid: Pid, sig: i32) -> bool {
        if self.unverifiable.contains(&pid) || !self.procs.contains_key(&pid) {
            self.log.push(format!("refused {pid}"));
            return false;
        }
        self.log.push(format!("signal {pid} {sig}"));
        match sig {
            libc::SIGKILL => {
                self.procs.remove(&pid);
            }
            libc::SIGTERM => {
                let n = self.procs.get_mut(&pid).unwrap();
                if *n == 0 {
                    self.procs.remove(&pid);
                } else if *n != u32::MAX {
                    *n -= 1;
                }
            }
            _ => {}
        }
        true
    }
    fn signal_group(&mut self, sig: i32) -> bool {
        self.log.push(format!("group {sig}"));
        if self.group_alive && (sig == libc::SIGTERM || sig == libc::SIGKILL) {
            self.agent_alive = false;
            self.group_alive = false;
        }
        true
    }
    fn reap(&mut self) {
        self.log.push("reap".into());
    }
    fn agent_reaped(&self) -> bool {
        !self.agent_alive
    }
    fn name(&self, pid: Pid) -> String {
        format!("p{pid}")
    }
}

#[derive(Default)]
struct Hooks {
    log: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl ShutdownHooks for Hooks {
    fn stop_new_work(&mut self) {
        self.log.borrow_mut().push("stop_new_work".into());
    }
    fn close_listener(&mut self) {
        self.log.borrow_mut().push("close_listener".into());
    }
    fn restore_terminal(&mut self) {
        self.log.borrow_mut().push("restore_terminal".into());
    }
}

fn cfg(grace_ms: u64) -> ShutdownConfig {
    ShutdownConfig {
        grace: Duration::from_millis(grace_ms),
        max_rounds: 50,
        poll: Duration::from_millis(5),
    }
}

// ---------------------------------------------------------------------------------------------
// Spawn

// @spec PROC-SPAWN-001, PROC-SIG-003
fn spawn_001_signals_blocked_before_threads_and_inherited() {
    let st = in_fork(|| {
        block_supervisor_signals().unwrap();
        let t = std::thread::spawn(|| {
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut set) };
            SUPERVISOR_SIGNALS
                .iter()
                .all(|s| unsafe { libc::sigismember(&set, *s) } == 1)
        });
        if !t.join().unwrap() {
            return 1;
        }
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) };
        if old.sa_sigaction != libc::SIG_IGN {
            return 2;
        }
        // Blocked signals arrive through the waiter instead of killing the process.
        let mut w = SignalWaiter::new().unwrap();
        unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
        match w.next(Duration::from_secs(2)) {
            Ok(Some(s)) if s == libc::SIGTERM => 0,
            _ => 3,
        }
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// ---------------------------------------------------------------------------------------------
// Open-file limit (PROC-SPAWN-012, PROC-SPAWN-013)

fn getnofile() -> (u64, u64) {
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) }, 0);
    (r.rlim_cur, r.rlim_max)
}

fn setnofile(soft: u64, hard: u64) -> bool {
    let r = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &r) == 0 }
}

/// What the soft limit should become for a hard limit: the hard limit, and on macOS no more
/// than `kern.maxfilesperproc`, read here with `sysctl(8)` rather than the code's own call.
fn expected_soft(hard: u64) -> u64 {
    if cfg!(target_os = "macos") {
        let o = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.maxfilesperproc"])
            .output()
            .unwrap();
        let max: u64 = String::from_utf8(o.stdout).unwrap().trim().parse().unwrap();
        hard.min(max)
    } else {
        hard
    }
}

/// A hard limit this process can keep while testing: the current one, at most 4096 (lowering
/// the hard limit is always allowed; it is never raised back).
fn test_hard() -> u64 {
    getnofile().1.min(4096)
}

// From a low soft limit, the supervisor's soft limit becomes the hard limit; the hard limit is
// untouched and the original soft limit is reported.
// @spec PROC-SPAWN-012
fn spawn_012_soft_limit_raised_to_hard() {
    let st = in_fork(|| {
        let hard = test_hard();
        if !setnofile(256, hard) {
            return 10;
        }
        let r = raise_nofile();
        if r.original != 256 {
            eprintln!("original {}", r.original);
            return 11;
        }
        let (soft, h) = getnofile();
        if h != hard {
            eprintln!("hard changed: {h} != {hard}");
            return 12;
        }
        if soft != expected_soft(hard) || r.now != soft {
            eprintln!(
                "soft {soft}, reported {}, want {}",
                r.now,
                expected_soft(hard)
            );
            return 13;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// An unlimited hard limit (macOS's default): Linux takes it as is; macOS caps the soft limit at
// kern.maxfilesperproc, since setrlimit refuses more there. Skipped when the hard limit isn't
// unlimited on this host: an unprivileged process can't raise it to test.
// @spec PROC-SPAWN-012
fn spawn_012_unlimited_hard_limit() {
    if getnofile().1 != libc::RLIM_INFINITY {
        eprintln!("skipped: hard limit not unlimited here");
        return;
    }
    let st = in_fork(|| {
        if !setnofile(256, libc::RLIM_INFINITY) {
            return 10;
        }
        let r = raise_nofile();
        let (soft, hard) = getnofile();
        if hard != libc::RLIM_INFINITY {
            return 11;
        }
        let want = expected_soft(libc::RLIM_INFINITY);
        if soft != want || r.original != 256 || r.now != want {
            eprintln!("soft {soft} want {want}, {r:?}");
            return 12;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// Already at the hard limit: nothing changes and nothing fails.
// @spec PROC-SPAWN-012
fn spawn_012_already_at_hard_limit() {
    let st = in_fork(|| {
        let hard = expected_soft(test_hard());
        if !setnofile(hard, hard) {
            return 10;
        }
        let r = raise_nofile();
        let now = getnofile();
        if now != (hard, hard) || r.original != hard || r.now != hard {
            eprintln!("{now:?}, {r:?}");
            return 11;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// The agent gets the soft limit the supervisor started with, and the same hard limit; the
// supervisor keeps its raised limit.
// @spec PROC-SPAWN-013
fn spawn_013_agent_gets_the_original_soft_limit() {
    let st = in_fork(|| {
        let hard = test_hard();
        if !setnofile(300, hard) {
            return 10;
        }
        raise_nofile();
        let (code, lines) = run("nofile");
        if exited(code) != Some(0) {
            return 11;
        }
        if lines != [format!("ok 300 {hard}")] {
            eprintln!("agent: {lines:?}, want 300 {hard}");
            return 12;
        }
        if getnofile().0 != expected_soft(hard) {
            return 13;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// Raising twice keeps the first original: the agent gets the developer's limit, not the raised
// one the second call started from.
// @spec PROC-SPAWN-012, PROC-SPAWN-013
fn spawn_012_raise_twice_keeps_the_first_original() {
    let st = in_fork(|| {
        let hard = test_hard();
        if !setnofile(256, hard) {
            return 10;
        }
        raise_nofile();
        let r = raise_nofile();
        if r.original != 256 || r.now != expected_soft(hard) {
            eprintln!("{r:?}");
            return 11;
        }
        let (code, lines) = run("nofile");
        if exited(code) != Some(0) || lines != [format!("ok 256 {hard}")] {
            eprintln!("{lines:?}");
            return 12;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// The restore between fork and exec allocates nothing (PROC-SPAWN-003 still holds with it).
// @spec PROC-SPAWN-013, PROC-SPAWN-003
fn spawn_013_restore_does_not_allocate_in_the_child() {
    let st = in_fork(|| {
        let hard = test_hard();
        if !setnofile(256, hard) {
            return 10;
        }
        raise_nofile();
        let o = out();
        let cmd = probe_cmd("nofile", &o.path);
        PARENT.store(unsafe { libc::getpid() }, Ordering::SeqCst);
        ARMED.store(true, Ordering::SeqCst);
        let r = spawn(&cmd, SpawnOptions::default(), &mut NoSandbox);
        ARMED.store(false, Ordering::SeqCst);
        let Ok(s) = r else { return 11 };
        let code = wait(s.pid);
        if exited(code) != Some(0) {
            eprintln!("child status {code}: it allocated between fork and exec");
            return 12;
        }
        if read_results(&o.path) != [format!("ok 256 {hard}")] {
            return 13;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// Without a raise (a library caller that never called it), the child's limit is left as is.
// @spec PROC-SPAWN-013
fn spawn_013_no_raise_leaves_child_limit_alone() {
    let st = in_fork(|| {
        let hard = test_hard();
        if !setnofile(700, hard) {
            return 10;
        }
        let (code, lines) = run("nofile");
        if exited(code) != Some(0) || lines != [format!("ok 700 {hard}")] {
            eprintln!("{lines:?}");
            return 11;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// @spec PROC-SPAWN-002
fn spawn_002_refuses_off_main_thread() {
    assert!(on_main_thread());
    let o = out();
    let cmd = probe_cmd("print hi", &o.path);
    let r = std::thread::spawn(move || {
        assert!(!on_main_thread());
        matches!(
            spawn(&cmd, SpawnOptions::default(), &mut NoSandbox),
            Err(SpawnError::NotMainThread)
        )
    })
    .join()
    .unwrap();
    assert!(r, "spawn off the main thread must fail with NotMainThread");
}

/// A sandbox whose child half does nothing but whose parent half records the order of events.
struct Recorder {
    marker: PathBuf,
    delay: Duration,
}

impl ChildSandbox for Recorder {
    fn apply_in_child(&self, _handshake: RawFd) -> Result<(), i32> {
        Ok(())
    }
    fn after_fork(&mut self, _handshake: RawFd, _child: Pid) -> std::io::Result<()> {
        std::thread::sleep(self.delay);
        std::fs::write(&self.marker, b"ready")
    }
}

// @spec PROC-SPAWN-003
fn spawn_003_child_does_not_allocate_before_exec() {
    let o = out();
    let cmd = probe_cmd("print exec-ok", &o.path);
    struct Disarm;
    impl Drop for Disarm {
        fn drop(&mut self) {
            ARMED.store(false, Ordering::SeqCst);
        }
    }
    PARENT.store(unsafe { libc::getpid() }, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let r = {
        let _d = Disarm;
        spawn(&cmd, SpawnOptions::default(), &mut NoSandbox)
    };
    let st = wait(r.expect("spawn").pid);
    assert_eq!(
        exited(st),
        Some(0),
        "the child aborted: it allocated between fork and exec (status {st})"
    );
    assert_eq!(read_results(&o.path), vec!["ok exec-ok"]);
}

// @spec PROC-SPAWN-004
fn spawn_004_child_gets_empty_mask_and_default_dispositions() {
    let st = in_fork(|| {
        block_supervisor_signals().unwrap();
        unsafe {
            libc::signal(libc::SIGUSR1, libc::SIG_IGN);
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
        }
        let (code, lines) = run("sigmask; sigign");
        if exited(code) != Some(0) {
            return 10;
        }
        // The probe is a Rust program: before main the runtime ignores SIGPIPE and installs
        // stack-overflow handlers for SIGSEGV and SIGBUS.
        let runtime = [libc::SIGPIPE, libc::SIGSEGV, libc::SIGBUS].map(|s| s.to_string());
        let ign: Vec<&str> = ok_value(&lines[1])
            .split(',')
            .filter(|s| !s.is_empty() && !runtime.iter().any(|r| r == s))
            .collect();
        if !ok_value(&lines[0]).is_empty() {
            eprintln!("blocked in agent: {}", lines[0]);
            return 1;
        }
        if !ign.is_empty() {
            eprintln!("non-default dispositions in agent: {ign:?}");
            return 2;
        }
        0
    });
    assert_eq!(exited(st), Some(0), "status {st}");
}

// @spec PROC-SPAWN-005
fn spawn_005_child_is_session_leader() {
    let (st, lines) = run("ids");
    assert_eq!(exited(st), Some(0));
    let ids: Vec<i32> = ok_value(&lines[0])
        .split(',')
        .map(|x| x.parse().unwrap())
        .collect();
    assert_eq!(ids[0], ids[2], "pgid == pid");
    assert_eq!(ids[0], ids[3], "sid == pid");
}

// @spec PROC-SPAWN-005
fn spawn_005_pty_slave_is_controlling_terminal_and_stdio() {
    let pty = open_pty(None).unwrap();
    let o = out();
    let s = spawn(
        &probe_cmd("tty; ids", &o.path),
        SpawnOptions {
            pty_slave: Some(pty.slave),
        },
        &mut NoSandbox,
    )
    .unwrap();
    let _drain = read_for(pty.master.as_raw_fd(), Duration::from_millis(300));
    assert_eq!(exited(wait(s.pid)), Some(0));
    let lines = read_results(&o.path);
    assert_eq!(
        lines[0], "ok 1,1,1,1",
        "stdin/stdout/stderr on the pty, agent in its foreground group"
    );
}

// @spec PROC-SPAWN-006
fn spawn_006_inherited_descriptors_are_closed() {
    let (keep_r, keep_w) = pipe();
    // Clear CLOEXEC: only the child's own cleanup can close these.
    for fd in [keep_r.as_raw_fd(), keep_w.as_raw_fd()] {
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    }
    let (st, lines) = run("fds");
    assert_eq!(exited(st), Some(0));
    assert_eq!(
        ok_value(&lines[0]),
        "0,1,2",
        "only stdio may survive into the agent"
    );
}

// @spec PROC-SPAWN-007
fn spawn_007_linux_pdeathsig_kills_agent_with_supervisor() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let (r, w) = pipe();
    let sup = unsafe { libc::fork() };
    if sup == 0 {
        // Never return into the test runner from a forked child.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(r);
            let o = out();
            let s = spawn(
                &probe_cmd("sleep 5000", &o.path),
                SpawnOptions::default(),
                &mut NoSandbox,
            )
            .unwrap();
            write_all(w.as_raw_fd(), &s.pid.to_ne_bytes());
            std::mem::forget(o);
        }));
        unsafe { libc::_exit(0) };
    }
    drop(w);
    let mut b = [0u8; 4];
    assert_eq!(
        unsafe { libc::read(r.as_raw_fd(), b.as_mut_ptr().cast(), 4) },
        4
    );
    let agent = i32::from_ne_bytes(b);
    wait(sup);
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        // Reaped by us as subreaper, or gone.
        let mut st = 0;
        let r = unsafe { libc::waitpid(agent, &mut st, libc::WNOHANG) };
        if r == agent && libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGKILL {
            return;
        }
        if unsafe { libc::kill(agent, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    unsafe { libc::kill(agent, libc::SIGKILL) };
    panic!("agent survived its supervisor");
}

// @spec PROC-SPAWN-008
fn spawn_008_exec_waits_for_readiness() {
    let d = tempfile::tempdir().unwrap();
    let marker = d.path().join("ready");
    let o = out();
    let mut sb = Recorder {
        marker: marker.clone(),
        delay: Duration::from_millis(150),
    };
    let s = spawn(
        &probe_cmd(&format!("read {}", marker.display()), &o.path),
        SpawnOptions::default(),
        &mut sb,
    )
    .unwrap();
    assert_eq!(exited(wait(s.pid)), Some(0));
    assert_eq!(
        read_results(&o.path),
        vec!["ok"],
        "the agent ran before the supervisor was ready"
    );
}

// @spec PROC-SPAWN-008
fn spawn_008_exec_failure_reported_over_handshake() {
    let cmd = Command {
        program: c("/nonexistent/agent"),
        argv: vec![c("agent")],
        env: vec![],
        cwd: None,
    };
    match spawn(&cmd, SpawnOptions::default(), &mut NoSandbox) {
        Err(SpawnError::Child {
            stage: ChildStage::Exec,
            errno,
        }) => assert_eq!(errno, libc::ENOENT),
        other => panic!("expected an exec failure, got {other:?}"),
    }
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("plain");
    std::fs::write(&f, b"not a program").unwrap();
    let cmd = Command {
        program: c(f.as_os_str().as_bytes()),
        argv: vec![c("plain")],
        env: vec![],
        cwd: None,
    };
    match spawn(&cmd, SpawnOptions::default(), &mut NoSandbox) {
        Err(SpawnError::Child {
            stage: ChildStage::Exec,
            errno,
        }) => assert_eq!(errno, libc::EACCES),
        other => panic!("expected EACCES, got {other:?}"),
    }
}

/// The child half fails: the error comes back with the sandbox stage.
struct FailingSandbox;
impl ChildSandbox for FailingSandbox {
    fn apply_in_child(&self, _h: RawFd) -> Result<(), i32> {
        Err(libc::EPERM)
    }
    fn after_fork(&mut self, _h: RawFd, _c: Pid) -> std::io::Result<()> {
        Ok(())
    }
}

// @spec PROC-SPAWN-008
fn spawn_008_sandbox_failure_reported() {
    let o = out();
    match spawn(
        &probe_cmd("print never", &o.path),
        SpawnOptions::default(),
        &mut FailingSandbox,
    ) {
        Err(SpawnError::Child {
            stage: ChildStage::Sandbox,
            errno,
        }) => assert_eq!(errno, libc::EPERM),
        other => panic!("expected a sandbox failure, got {other:?}"),
    }
    assert!(
        read_results(&o.path).is_empty(),
        "the agent must not run when the sandbox failed"
    );
}

fn osv(v: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    v.iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect()
}

// @spec PROC-SPAWN-009
fn spawn_009_agent_environment_composition() {
    let inherited = osv(&[
        ("PATH", "/usr/bin"),
        ("HOME", "/h"),
        ("GITHUB_TOKEN", "ghp_x"),
        ("TMPDIR", "/tmp/old"),
        ("LANG", "C"),
    ]);
    let strip = |k: &OsStr| k == "GITHUB_TOKEN";
    let contrib = vec![
        (
            EnvSource::Cli,
            "MUZZLE_SESSION".to_string(),
            "01J".to_string(),
        ),
        (
            EnvSource::Proxy,
            "HTTPS_PROXY".to_string(),
            "http://u:t@127.0.0.1:1".to_string(),
        ),
        (
            EnvSource::Credentials,
            "GITHUB_TOKEN".to_string(),
            "muzzle-ph-1".to_string(),
        ),
        (
            EnvSource::Platform,
            "TMPDIR".to_string(),
            "/s/tmp".to_string(),
        ),
    ];
    let env = build_agent_env(&inherited, &strip, &contrib);
    let get = |k: &str| {
        env.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.to_str().unwrap().to_string())
    };
    assert_eq!(get("PATH").as_deref(), Some("/usr/bin"));
    assert_eq!(
        get("GITHUB_TOKEN").as_deref(),
        Some("muzzle-ph-1"),
        "stripped, then the broker's placeholder"
    );
    assert_eq!(
        get("TMPDIR").as_deref(),
        Some("/s/tmp"),
        "the platform contribution overrides the inherited value"
    );
    assert_eq!(
        get("HTTPS_PROXY").as_deref(),
        Some("http://u:t@127.0.0.1:1")
    );
    assert_eq!(get("MUZZLE_SESSION").as_deref(), Some("01J"));
    assert_eq!(
        env.iter().filter(|(k, _)| k == "TMPDIR").count(),
        1,
        "no duplicate names"
    );
    assert!(
        !env.iter().any(|(_, v)| v == "ghp_x"),
        "the stripped value must not appear"
    );
    // Order: inherited order first, then new names in contribution order (proxy, credentials, platform, CLI).
    let names: Vec<_> = env.iter().map(|(k, _)| k.to_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "HTTPS_PROXY",
            "GITHUB_TOKEN",
            "MUZZLE_SESSION"
        ]
    );
}

// @spec PROC-SPAWN-009
fn spawn_009_later_sources_override_earlier() {
    let contrib = vec![
        (EnvSource::Cli, "X".to_string(), "cli".to_string()),
        (EnvSource::Proxy, "X".to_string(), "proxy".to_string()),
    ];
    let env = build_agent_env(&osv(&[("X", "inherited")]), &|_| false, &contrib);
    assert_eq!(env, osv(&[("X", "cli")]));
}

/// The environment other same-uid processes see for `pid`.
fn visible_environment(pid: Pid) -> Vec<u8> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{pid}/environ")).unwrap()
    }
    #[cfg(target_os = "macos")]
    {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut buf = vec![0u8; 1 << 20];
        let mut len = buf.len();
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(r, 0, "KERN_PROCARGS2: {}", std::io::Error::last_os_error());
        buf.truncate(len);
        buf
    }
}

// @spec PROC-SPAWN-010
fn spawn_010_supervisor_overwrites_its_initial_environment() {
    let secret = "s3cr3t-value-for-scrub-test";
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .env("PROC_CORE_MODE", "scrub")
        .env("SCRUB_TEST_TOKEN", secret)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.as_mut().unwrap()),
        &mut line,
    )
    .unwrap();
    assert_eq!(line.trim(), "scrubbed");
    let seen = visible_environment(child.id() as Pid);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        !contains(&seen, secret.as_bytes()),
        "the secret is still visible in the supervisor's environment"
    );
    assert!(
        !contains(&seen, b"SCRUB_TEST_TOKEN="),
        "variable names are overwritten too"
    );
}

// @spec PROC-SPAWN-011
fn spawn_011_linux_subreaper_adopts_orphans() {
    if !cfg!(target_os = "linux") {
        return;
    }
    let (st, lines) = run("daemon_sleep 3000");
    assert_eq!(exited(st), Some(0));
    let g: Pid = ok_value(&lines[0]).parse().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let stat = std::fs::read_to_string(format!("/proc/{g}/stat")).unwrap();
    let ppid: Pid = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    unsafe { libc::kill(g, libc::SIGKILL) };
    wait(g);
    assert_eq!(
        ppid,
        unsafe { libc::getpid() },
        "the orphaned grandchild must be re-parented to the supervisor"
    );
}

// ---------------------------------------------------------------------------------------------
// Pty relay

// @spec PROC-PTY-001, PROC-PTY-002
fn pty_001_002_pty_only_when_interactive_and_foreground() {
    assert!(use_pty(true, true));
    assert!(!use_pty(true, false), "background process group: no relay");
    assert!(!use_pty(false, true));
    assert!(!use_pty(false, false));
}

// @spec PROC-PTY-001
fn pty_001_relays_both_directions_and_window_size() {
    let dev = dev_term();
    set_winsize(dev.slave.as_raw_fd(), 33, 121);
    let pty = open_pty(Some(dev.slave.as_raw_fd())).unwrap();
    assert_eq!(
        winsize(pty.slave.as_raw_fd()),
        (33, 121),
        "the slave starts with the developer's window size"
    );
    let o = out();
    let s = spawn(
        &probe_cmd("read_stdin 5; write_tty \\e[1mAGENT-OUT\\e[0m\\n", &o.path),
        SpawnOptions {
            pty_slave: Some(pty.slave),
        },
        &mut NoSandbox,
    )
    .unwrap();
    let _g = TerminalGuard::enter_raw(dev.slave.as_raw_fd()).unwrap();
    let mut relay = Relay::new(dev.slave.as_raw_fd(), dev.slave.as_raw_fd(), pty.master);
    // The agent's pty starts in the developer's (cooked) mode: input is delivered per line.
    write_all(dev.master.as_raw_fd(), b"hello\n");
    let end = Instant::now() + Duration::from_secs(3);
    let mut seen = vec![];
    while Instant::now() < end && !contains(&seen, b"AGENT-OUT") {
        relay.pump(Duration::from_millis(20)).unwrap();
        seen.extend(read_for(dev.master.as_raw_fd(), Duration::from_millis(5)));
    }
    assert!(
        contains(&seen, b"\x1b[1mAGENT-OUT\x1b[0m"),
        "agent output reaches the developer unchanged: {seen:?}"
    );
    set_winsize(dev.slave.as_raw_fd(), 50, 200);
    relay.propagate_winsize(dev.slave.as_raw_fd()).unwrap();
    assert_eq!(winsize(relay.master()), (50, 200));
    wait(s.pid);
    assert_eq!(
        read_results(&o.path)[0],
        "ok hello",
        "developer input reaches the agent"
    );
}

/// A pty whose slave the test writes to, standing in for the agent.
struct FakeAgent {
    slave: OwnedFd,
    relay: Relay,
    dev: DevTerm,
}

fn fake_agent() -> FakeAgent {
    let dev = dev_term();
    let p = open_pty(None).unwrap();
    // Raw slave: bytes pass unmodified.
    let mut t = termios(p.slave.as_raw_fd());
    unsafe { libc::cfmakeraw(&mut t) };
    unsafe { libc::tcsetattr(p.slave.as_raw_fd(), libc::TCSANOW, &t) };
    let mut td = termios(dev.slave.as_raw_fd());
    unsafe { libc::cfmakeraw(&mut td) };
    unsafe { libc::tcsetattr(dev.slave.as_raw_fd(), libc::TCSANOW, &td) };
    let relay = Relay::new(dev.slave.as_raw_fd(), dev.slave.as_raw_fd(), p.master);
    FakeAgent {
        slave: p.slave,
        relay,
        dev,
    }
}

fn pump_for(relay: &mut Relay, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end {
        relay.pump(Duration::from_millis(5)).unwrap();
    }
}

// @spec PROC-PTY-003
fn pty_003_pause_at_ground_state_buffers_then_resume_flushes() {
    let mut a = fake_agent();
    write_all(a.slave.as_raw_fd(), b"before\x1b[1m");
    pump_for(&mut a.relay, Duration::from_millis(50));
    assert!(contains(
        &read_for(a.dev.master.as_raw_fd(), Duration::from_millis(30)),
        b"before\x1b[1m"
    ));
    let p = a.relay.pause_output().unwrap();
    assert!(!p.cancelled, "already at a ground-state boundary");
    write_all(a.slave.as_raw_fd(), b"during");
    pump_for(&mut a.relay, Duration::from_millis(50));
    assert!(
        read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50)).is_empty(),
        "paused output must not reach the developer"
    );
    assert_eq!(a.relay.buffered(), 6);
    a.relay.overlay_write(b"[muzzle prompt]").unwrap();
    assert_eq!(
        read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50)),
        b"[muzzle prompt]"
    );
    write_all(a.dev.master.as_raw_fd(), b"y");
    let mut b = [0u8; 8];
    let n = a
        .relay
        .overlay_read(&mut b, Duration::from_millis(500))
        .unwrap();
    assert_eq!(&b[..n], b"y", "developer input goes to the overlay");
    a.relay.resume().unwrap();
    pump_for(&mut a.relay, Duration::from_millis(50));
    assert_eq!(
        read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50)),
        b"during"
    );
    assert_eq!(
        read_for(a.slave.as_raw_fd(), Duration::from_millis(30)),
        b"",
        "the overlay's input never reached the agent"
    );
}

// @spec PROC-PTY-003
fn pty_003_pause_waits_for_sequence_end() {
    let mut a = fake_agent();
    write_all(a.slave.as_raw_fd(), b"x\x1b[3");
    // Pump until the open sequence has reached the developer's terminal, however slow the host.
    let mut head = vec![];
    let deadline = Instant::now() + Duration::from_secs(5);
    while head.len() < 4 && Instant::now() < deadline {
        pump_for(&mut a.relay, Duration::from_millis(30));
        head.extend(read_for(
            a.dev.master.as_raw_fd(),
            Duration::from_millis(10),
        ));
    }
    assert_eq!(head, b"x\x1b[3", "the relay is mid-sequence");
    let slave = a.slave.as_raw_fd();
    // The rest of the sequence is already waiting when the pause starts, so no scheduler delay
    // can push it past the 100 ms window: the pause must still read on to the sequence's end,
    // emit only up to that boundary and hold back what follows.
    write_all(slave, b"1mtail");
    let p = a.relay.pause_output().unwrap();
    assert!(!p.cancelled, "a boundary came within 100 ms");
    pump_for(&mut a.relay, Duration::from_millis(30));
    let seen = read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50));
    assert_eq!(
        seen, b"1m",
        "forward up to the end of the sequence, then pause"
    );
    assert_eq!(a.relay.buffered(), 4, "`tail` is buffered");
}

// @spec PROC-PTY-003
fn pty_003_pause_writes_can_when_no_boundary_within_100ms() {
    let mut a = fake_agent();
    write_all(a.slave.as_raw_fd(), b"x\x1b]0;title-without-end");
    pump_for(&mut a.relay, Duration::from_millis(30));
    let t0 = Instant::now();
    let p = a.relay.pause_output().unwrap();
    let el = t0.elapsed();
    assert!(p.cancelled);
    assert!(
        el >= Duration::from_millis(90) && el < Duration::from_millis(400),
        "waited {el:?}"
    );
    let seen = read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50));
    assert_eq!(
        seen.last(),
        Some(&0x18u8),
        "CAN aborts the open sequence on the developer's terminal"
    );
}

// @spec PROC-PTY-003
fn pty_003_pause_buffer_capped_at_1_mib_and_stops_reading() {
    let mut a = fake_agent();
    a.relay.pause_output().unwrap();
    let slave = a.slave.as_raw_fd();
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let d2 = done.clone();
    let total = 3 << 20;
    let t = std::thread::spawn(move || {
        write_all(slave, &vec![b'z'; total]);
        d2.store(true, Ordering::SeqCst);
    });
    pump_for(&mut a.relay, Duration::from_millis(500));
    assert!(
        a.relay.buffered() <= PAUSE_BUFFER,
        "buffered {}",
        a.relay.buffered()
    );
    assert!(
        !done.load(Ordering::SeqCst),
        "the agent's writes must block while the buffer is full"
    );
    // The developer's terminal drains concurrently, as a real terminal does.
    let dm = a.dev.master.as_raw_fd();
    let reader = std::thread::spawn(move || {
        let mut got = 0;
        let end = Instant::now() + Duration::from_secs(10);
        while got < total && Instant::now() < end {
            got += read_for(dm, Duration::from_millis(20)).len();
        }
        got
    });
    a.relay.resume().unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while !reader.is_finished() && Instant::now() < end {
        a.relay.pump(Duration::from_millis(5)).unwrap();
    }
    let got = reader.join().unwrap();
    t.join().unwrap();
    assert_eq!(got, total, "every byte is delivered after resume");
}

// @spec PROC-PTY-004
fn pty_004_master_eof_is_hangup() {
    let mut a = fake_agent();
    write_all(a.slave.as_raw_fd(), b"last words");
    // macOS discards unread pty output when the last slave descriptor closes: relay it first.
    let mut seen = vec![];
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end && !contains(&seen, b"last words") {
        a.relay.pump(Duration::from_millis(20)).unwrap();
        seen.extend(read_for(a.dev.master.as_raw_fd(), Duration::from_millis(5)));
    }
    drop(a.slave);
    let end = Instant::now() + Duration::from_secs(2);
    let mut ev = RelayEvent::Progress;
    while Instant::now() < end && ev != RelayEvent::Hangup {
        ev = a
            .relay
            .pump(Duration::from_millis(20))
            .expect("EIO on the master must not be an error");
    }
    assert_eq!(ev, RelayEvent::Hangup);
    assert!(contains(&seen, b"last words"));
}

// @spec PROC-PTY-005
fn pty_005_drain_after_reap_is_bounded() {
    let mut a = fake_agent();
    // A descendant still holds the slave open: no hang-up arrives.
    write_all(a.slave.as_raw_fd(), b"tail-output");
    let t0 = Instant::now();
    a.relay.drain_after_reap().unwrap();
    let el = t0.elapsed();
    assert!(
        el >= Duration::from_millis(150) && el < Duration::from_millis(500),
        "drained for {el:?}"
    );
    assert!(contains(
        &read_for(a.dev.master.as_raw_fd(), Duration::from_millis(50)),
        b"tail-output"
    ));
    // With hang-up, draining returns early.
    let mut b = fake_agent();
    write_all(b.slave.as_raw_fd(), b"bye");
    drop(b.slave);
    let t0 = Instant::now();
    b.relay.drain_after_reap().unwrap();
    assert!(t0.elapsed() < Duration::from_millis(150));
}

// @spec PROC-PTY-006
fn pty_006_terminal_restored_on_drop_panic_and_signal_path() {
    let dev = dev_term();
    let fd = dev.slave.as_raw_fd();
    let before = termios(fd);
    assert!(!is_raw(&before));
    {
        let _g = TerminalGuard::enter_raw(fd).unwrap();
        assert!(is_raw(&termios(fd)));
    }
    assert_eq!(
        lflag(fd),
        before.c_lflag & !libc::PENDIN,
        "restored on drop"
    );

    let r = std::panic::catch_unwind(|| {
        let _g = TerminalGuard::enter_raw(fd).unwrap();
        panic!("boom");
    });
    assert!(r.is_err());
    assert_eq!(
        lflag(fd),
        before.c_lflag & !libc::PENDIN,
        "restored on panic"
    );

    let g = TerminalGuard::enter_raw(fd).unwrap();
    std::mem::forget(g);
    // The shutdown-signal paths call this; it must work without the guard.
    restore_terminal_now();
    assert_eq!(
        lflag(fd),
        before.c_lflag & !libc::PENDIN,
        "restored from the signal path"
    );
}

// @spec PROC-PTY-007
fn pty_007_suspend_restores_forwards_and_stops() {
    let dev = dev_term();
    let fd = dev.slave.as_raw_fd();
    let before = termios(fd);
    let (r, w) = pipe();
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pty_007_child(r, w, fd)));
        unsafe { libc::_exit(101) };
    }
    fn pty_007_child(r: OwnedFd, w: OwnedFd, fd: RawFd) {
        drop(r);
        let g = TerminalGuard::enter_raw(fd).unwrap();
        let mut t = FakeTracker::new(&[]);
        suspend(Some(&g), &mut t);
        let mut ws = FakeTracker::new(&[]);
        resume(Some(&g), None, fd, &mut ws);
        let raw = is_raw(&termios(fd));
        let msg = format!("{}|{}|{}\n", t.log.join(","), ws.log.join(","), raw);
        write_all(w.as_raw_fd(), msg.as_bytes());
        unsafe { libc::_exit(0) };
    }
    drop(w);
    let mut st = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut st, libc::WUNTRACED) }, pid);
    assert!(libc::WIFSTOPPED(st), "muzzle must stop itself");
    assert_eq!(
        lflag(fd),
        before.c_lflag & !libc::PENDIN,
        "the terminal is restored while stopped"
    );
    unsafe { libc::kill(pid, libc::SIGCONT) };
    assert_eq!(exited(wait(pid)), Some(0));
    let got = String::from_utf8(read_for(r.as_raw_fd(), Duration::from_secs(1))).unwrap();
    let parts: Vec<&str> = got.trim().split('|').collect();
    assert_eq!(
        parts[0],
        format!("group {}", libc::SIGTSTP),
        "SIGTSTP forwarded to the agent's group"
    );
    assert_eq!(
        parts[1],
        format!("group {}", libc::SIGCONT),
        "SIGCONT forwarded"
    );
    assert_eq!(parts[2], "true", "raw mode re-entered on continue");
}

// @spec PROC-PTY-007, PROC-SIG-001, PROC-SIG-002
fn sig_decision_table() {
    for i in [true, false] {
        for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            assert_eq!(
                signal_action(s, i),
                SignalAction::ForwardAndShutdown,
                "signal {s} interactive={i}"
            );
        }
        assert_eq!(signal_action(libc::SIGCHLD, i), SignalAction::Reap);
    }
    assert_eq!(signal_action(libc::SIGINT, false), SignalAction::Forward);
    assert_eq!(signal_action(libc::SIGTSTP, true), SignalAction::Suspend);
    assert_eq!(signal_action(libc::SIGCONT, true), SignalAction::Resume);
    assert_eq!(
        signal_action(libc::SIGTSTP, false),
        SignalAction::ForwardAndStop
    );
    assert_eq!(signal_action(libc::SIGCONT, false), SignalAction::Forward);
    assert_eq!(signal_action(libc::SIGWINCH, true), SignalAction::Resize);
}

// @spec PROC-PTY-008
fn pty_008_vt_parser_tracks_dec_modes() {
    let mut p = VtParser::new();
    assert_eq!(p.modes(), DecModes::default());
    assert!(p.modes().cursor_visible);
    p.feed(b"\x1b[?1049h\x1b[?1000;1006h\x1b[?2004h\x1b[?1h\x1b[?25l");
    let m = p.modes();
    assert!(
        m.alt_screen
            && m.mouse_1000
            && m.mouse_1006
            && m.bracketed_paste
            && m.app_cursor
            && !m.cursor_visible
    );
    assert!(!m.mouse_1002 && !m.mouse_1003);
    // Split across reads.
    p.feed(b"\x1b[?10");
    p.feed(b"02h");
    assert!(p.modes().mouse_1002);
    p.feed(b"\x1b[?1049l\x1b[?2004l\x1b[?25h\x1b[?1003h");
    let m = p.modes();
    assert!(!m.alt_screen && !m.bracketed_paste && m.cursor_visible && m.mouse_1003);
    // Non-private CSI and OSC payloads don't change modes.
    p.feed(b"\x1b[1049l\x1b]0;\x1b[?2004h\x07");
    assert!(!p.modes().bracketed_paste && !p.modes().alt_screen);
}

// @spec PROC-PTY-003, PROC-PTY-008
fn pty_vt_ground_state() {
    let mut p = VtParser::new();
    assert!(p.in_ground());
    for (bytes, ground) in [
        (&b"plain"[..], true),
        (b"\x1b", false),
        (b"[3", false),
        (b"1m", true),
        (b"\x1b]0;title", false),
        (b"\x1b\\", true),
        (b"\x1bP1;2|data", false),
        (b"\x1b\\", true),
        (b"\x1b]8;;http://x\x07", true),
        ("é".as_bytes(), true),
    ] {
        p.feed(bytes);
        assert_eq!(p.in_ground(), ground, "after {bytes:?}");
    }
    let q = VtParser::new();
    assert_eq!(q.ground_boundary(b"ab\x1b[1mcd\x1b[2"), Some(8));
    assert_eq!(q.ground_boundary(b"\x1b]0;x"), None);
    let mut r = VtParser::new();
    r.feed(b"\x1b[");
    assert_eq!(r.ground_boundary(b"0mrest"), Some(6));
    assert!(!r.in_ground(), "ground_boundary does not change state");
}

// @spec PROC-PTY-008
fn pty_008_relay_reports_agent_modes() {
    let mut a = fake_agent();
    write_all(a.slave.as_raw_fd(), b"\x1b[?1049h\x1b[?2004h");
    pump_for(&mut a.relay, Duration::from_millis(50));
    let m = a.relay.modes();
    assert!(m.alt_screen && m.bracketed_paste);
}

// ---------------------------------------------------------------------------------------------
// Shutdown

// @spec PROC-STOP-001
fn stop_001_triggers() {
    assert_eq!(
        shutdown_trigger(true, None, false),
        Some(Trigger::AgentExited)
    );
    for s in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        assert_eq!(
            shutdown_trigger(false, Some(s), false),
            Some(Trigger::Signal(s))
        );
    }
    assert_eq!(shutdown_trigger(false, None, true), Some(Trigger::InputEof));
    assert_eq!(shutdown_trigger(false, Some(libc::SIGINT), false), None);
    assert_eq!(shutdown_trigger(false, Some(libc::SIGWINCH), false), None);
    assert_eq!(shutdown_trigger(false, None, false), None);
}

// @spec PROC-STOP-002, PROC-STOP-010, PROC-STOP-011
fn stop_order_of_operations() {
    let hooks_log = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
    let mut h = Hooks {
        log: hooks_log.clone(),
    };
    let mut t = FakeTracker::new(&[(101, u32::MAX)]);
    let _ = shutdown(&mut t, &mut h, cfg(20));
    assert_eq!(
        *hooks_log.borrow(),
        vec!["stop_new_work", "close_listener", "restore_terminal"]
    );
    // stop_new_work happened before any signal: the tracker only saw signals after it.
    assert!(
        t.log.iter().any(|l| l.starts_with("signal 101 9")),
        "forced phase ran: {:?}",
        t.log
    );
}

// @spec PROC-STOP-003
fn stop_003_graceful_phase_terms_group_and_descendants_then_waits() {
    assert_eq!(grace_period(None), Duration::from_secs(2));
    assert_eq!(grace_period(Some(0)), Duration::ZERO);
    assert_eq!(grace_period(Some(7)), Duration::from_secs(7));
    assert_eq!(grace_period(Some(45)), Duration::from_secs(30));
    // Everyone exits on SIGTERM: no SIGKILL, and shutdown returns well before the grace ends.
    let mut t = FakeTracker::new(&[(101, 0), (102, 0)]);
    let t0 = Instant::now();
    let r = shutdown(&mut t, &mut Hooks::default(), cfg(2000));
    assert!(
        t0.elapsed() < Duration::from_millis(1000),
        "returned after {:?}",
        t0.elapsed()
    );
    assert_eq!(
        t.log
            .iter()
            .find(|l| l.starts_with("group"))
            .map(String::as_str),
        Some(&*format!("group {}", libc::SIGTERM))
    );
    assert!(
        r.signalled
            .iter()
            .all(|s| s.signal == libc::SIGTERM && s.phase == Phase::Graceful),
        "{:?}",
        r.signalled
    );
    assert_eq!(
        r.signalled.iter().map(|s| s.pid).collect::<Vec<_>>(),
        vec![101, 102]
    );
    assert!(t.log.iter().any(|l| l == "reap"), "reaps while waiting");
}

// @spec PROC-STOP-003, PROC-STOP-004
fn stop_004_forced_phase_after_grace() {
    let mut t = FakeTracker::new(&[(101, u32::MAX), (102, 0)]);
    let t0 = Instant::now();
    let r = shutdown(&mut t, &mut Hooks::default(), cfg(150));
    assert!(
        t0.elapsed() >= Duration::from_millis(140),
        "the grace period was not waited out"
    );
    let kills: Vec<_> = r
        .signalled
        .iter()
        .filter(|s| s.signal == libc::SIGKILL)
        .collect();
    assert_eq!(kills.len(), 1);
    assert_eq!((kills[0].pid, kills[0].phase), (101, Phase::Forced));
    assert!(r.survivors.is_empty());
}

// @spec PROC-STOP-004
fn stop_004_forced_phase_repeats_up_to_50_rounds() {
    let mut t = FakeTracker::new(&[(101, u32::MAX)]);
    t.respawn = 3;
    let r = shutdown(&mut t, &mut Hooks::default(), cfg(0));
    assert!(
        r.survivors.is_empty(),
        "re-enumerate until none remain: {:?}",
        r.survivors
    );
    let mut t = FakeTracker::new(&[(101, u32::MAX)]);
    t.respawn = 1000;
    let t0 = Instant::now();
    let r = shutdown(&mut t, &mut Hooks::default(), cfg(0));
    // A killed process needs a moment to finish exiting: rounds are a poll interval apart, not
    // back to back, or a slow exit reads as a survivor.
    assert!(
        t0.elapsed() >= Duration::from_millis(5 * 49),
        "rounds wait a poll interval: {:?}",
        t0.elapsed()
    );
    let rounds = t.log.iter().filter(|l| *l == "enumerate").count();
    assert!(rounds <= 52, "bounded rounds, got {rounds}");
    assert!(
        !r.survivors.is_empty(),
        "survivors after 50 rounds are reported"
    );
}

// @spec PROC-STOP-008
fn stop_008_unverified_processes_are_not_reported_as_signalled() {
    let mut t = FakeTracker::new(&[(101, u32::MAX), (102, u32::MAX)]);
    t.unverifiable = vec![102];
    let r = shutdown(&mut t, &mut Hooks::default(), cfg(0));
    assert!(
        r.signalled.iter().all(|s| s.pid != 102),
        "{:?}",
        r.signalled
    );
    assert!(
        t.log.iter().all(|l| !l.starts_with("signal 102")),
        "only verified signalling is used"
    );
}

// @spec PROC-STOP-009
fn stop_009_cleanup_event() {
    let r = CleanupReport {
        signalled: vec![
            Signalled {
                pid: 7,
                name: "node".into(),
                signal: libc::SIGTERM,
                phase: Phase::Graceful,
            },
            Signalled {
                pid: 8,
                name: "esbuild".into(),
                signal: libc::SIGKILL,
                phase: Phase::Forced,
            },
        ],
        escaped: vec![Escaped {
            pid: 9,
            name: "vite".into(),
            reason: "reparented_to_launchd".into(),
        }],
        survivors: vec![],
    };
    let e = r.event(42);
    assert_eq!(e.ty, EventType::ProcCleanup);
    assert_eq!(e.ev_ns, 42);
    let v = serde_json::Value::Object(e.data);
    assert_eq!(v["signalled"][0]["pid"], 7);
    assert_eq!(v["signalled"][0]["name"], "node");
    assert_eq!(v["signalled"][0]["signal"], "SIGTERM");
    assert_eq!(v["signalled"][0]["phase"], "graceful");
    assert_eq!(v["signalled"][1]["signal"], "SIGKILL");
    assert_eq!(v["escaped"][0]["pid"], 9);
    assert_eq!(v["escaped"][0]["reason"], "reparented_to_launchd");
}

// ---------------------------------------------------------------------------------------------
// Exit status

// @spec PROC-EXIT-001
fn exit_001_code_passthrough() {
    for n in [0, 1, 3, 125, 255] {
        let p = plan_exit(&AgentOutcome::Exited(n));
        assert_eq!((p.code, p.raise), (n, None));
    }
}

// @spec PROC-EXIT-002
fn exit_002_signal_death_is_reraised() {
    let st = in_fork(|| exit_with(&plan_exit(&AgentOutcome::Signaled(libc::SIGTERM))));
    assert!(
        libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGTERM,
        "status {st}"
    );
    // Even when muzzle had the signal ignored or blocked.
    let st = in_fork(|| {
        block_supervisor_signals().unwrap();
        unsafe { libc::signal(libc::SIGQUIT, libc::SIG_IGN) };
        exit_with(&plan_exit(&AgentOutcome::Signaled(libc::SIGQUIT)))
    });
    assert!(
        libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGQUIT,
        "status {st}"
    );
    // A signal whose default action is to ignore: muzzle survives the raise, exits 128 + s.
    let st = in_fork(|| exit_with(&plan_exit(&AgentOutcome::Signaled(libc::SIGWINCH))));
    assert_eq!(exited(st), Some(128 + libc::SIGWINCH), "status {st}");
}

// @spec PROC-EXIT-003
fn exit_003_enoent_is_127() {
    let p = plan_exit(&AgentOutcome::ExecFailed {
        errno: libc::ENOENT,
        path: "/x/claud".into(),
        in_read_grant: true,
    });
    assert_eq!(p.code, 127);
    assert!(p.message.unwrap().contains("command not found"));
}

// @spec PROC-EXIT-004
fn exit_004_policy_denied_exec_is_126_with_audit() {
    for errno in [libc::EACCES, libc::EPERM] {
        let p = plan_exit(&AgentOutcome::ExecFailed {
            errno,
            path: "/opt/tools/agent".into(),
            in_read_grant: false,
        });
        assert_eq!(p.code, 126);
        assert_eq!(
            p.message.as_deref(),
            Some("denied by policy: /opt/tools/agent is not in any read grant")
        );
        assert!(p.audit_policy_denial);
    }
}

// @spec PROC-EXIT-005
fn exit_005_other_exec_failures_are_126() {
    let p = plan_exit(&AgentOutcome::ExecFailed {
        errno: libc::EACCES,
        path: "/x/agent".into(),
        in_read_grant: true,
    });
    assert_eq!(p.code, 126);
    assert!(!p.audit_policy_denial);
    assert!(p.message.as_deref().unwrap().contains("/x/agent"));
    let p = plan_exit(&AgentOutcome::ExecFailed {
        errno: libc::ENOEXEC,
        path: "/x/agent".into(),
        in_read_grant: true,
    });
    assert_eq!(p.code, 126);
    assert!(
        p.message.unwrap().to_lowercase().contains("exec format"),
        "reports the error"
    );
}

// ---------------------------------------------------------------------------------------------
// Performance

// @spec PROC-PERF-001
fn perf_001_pty_fork_handshake_within_budget() {
    let truebin = if Path::new("/usr/bin/true").exists() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    let cmd = Command {
        program: c(truebin),
        argv: vec![c("true")],
        env: vec![],
        cwd: None,
    };
    let mut samples = vec![];
    for _ in 0..300 {
        let t0 = Instant::now();
        let pty = open_pty(None).unwrap();
        let s = spawn(
            &cmd,
            SpawnOptions {
                pty_slave: Some(pty.slave),
            },
            &mut NoSandbox,
        )
        .unwrap();
        samples.push(t0.elapsed());
        wait(s.pid);
    }
    samples.sort();
    let p50 = samples[samples.len() / 2];
    // Linux 150 µs; macOS 400 µs, where a bare fork+exec alone costs about 290 µs.
    let budget = relax(Duration::from_micros(if cfg!(target_os = "macos") {
        400
    } else {
        150
    }));
    eprintln!("pty + fork + handshake p50 = {p50:?} (budget {budget:?})");
    assert!(p50 <= budget, "p50 {p50:?}");
}

// ---------------------------------------------------------------------------------------------

fn t(name: &str, f: fn()) -> Trial {
    Trial::test(name, move || {
        f();
        Ok(())
    })
}

fn main() {
    if std::env::var_os("PROC_CORE_MODE").as_deref() == Some(OsStr::new("scrub")) {
        unsafe { scrub_initial_environ() };
        println!("scrubbed");
        std::thread::sleep(Duration::from_secs(10));
        std::process::exit(0);
    }
    muzzle_testkit::main(vec![
        t(
            "spawn_001_signals_blocked_before_threads_and_inherited",
            spawn_001_signals_blocked_before_threads_and_inherited,
        ),
        t(
            "spawn_002_refuses_off_main_thread",
            spawn_002_refuses_off_main_thread,
        ),
        t(
            "spawn_003_child_does_not_allocate_before_exec",
            spawn_003_child_does_not_allocate_before_exec,
        ),
        t(
            "spawn_012_soft_limit_raised_to_hard",
            spawn_012_soft_limit_raised_to_hard,
        ),
        t(
            "spawn_012_unlimited_hard_limit",
            spawn_012_unlimited_hard_limit,
        ),
        t(
            "spawn_012_already_at_hard_limit",
            spawn_012_already_at_hard_limit,
        ),
        t(
            "spawn_013_agent_gets_the_original_soft_limit",
            spawn_013_agent_gets_the_original_soft_limit,
        ),
        t(
            "spawn_012_raise_twice_keeps_the_first_original",
            spawn_012_raise_twice_keeps_the_first_original,
        ),
        t(
            "spawn_013_restore_does_not_allocate_in_the_child",
            spawn_013_restore_does_not_allocate_in_the_child,
        ),
        t(
            "spawn_013_no_raise_leaves_child_limit_alone",
            spawn_013_no_raise_leaves_child_limit_alone,
        ),
        t(
            "spawn_004_child_gets_empty_mask_and_default_dispositions",
            spawn_004_child_gets_empty_mask_and_default_dispositions,
        ),
        t(
            "spawn_005_child_is_session_leader",
            spawn_005_child_is_session_leader,
        ),
        t(
            "spawn_005_pty_slave_is_controlling_terminal_and_stdio",
            spawn_005_pty_slave_is_controlling_terminal_and_stdio,
        ),
        t(
            "spawn_006_inherited_descriptors_are_closed",
            spawn_006_inherited_descriptors_are_closed,
        ),
        t(
            "spawn_007_linux_pdeathsig_kills_agent_with_supervisor",
            spawn_007_linux_pdeathsig_kills_agent_with_supervisor,
        ),
        t(
            "spawn_008_exec_waits_for_readiness",
            spawn_008_exec_waits_for_readiness,
        ),
        t(
            "spawn_008_exec_failure_reported_over_handshake",
            spawn_008_exec_failure_reported_over_handshake,
        ),
        t(
            "spawn_008_sandbox_failure_reported",
            spawn_008_sandbox_failure_reported,
        ),
        t(
            "spawn_009_agent_environment_composition",
            spawn_009_agent_environment_composition,
        ),
        t(
            "spawn_009_later_sources_override_earlier",
            spawn_009_later_sources_override_earlier,
        ),
        t(
            "spawn_010_supervisor_overwrites_its_initial_environment",
            spawn_010_supervisor_overwrites_its_initial_environment,
        ),
        t(
            "spawn_011_linux_subreaper_adopts_orphans",
            spawn_011_linux_subreaper_adopts_orphans,
        ),
        t(
            "pty_001_002_pty_only_when_interactive_and_foreground",
            pty_001_002_pty_only_when_interactive_and_foreground,
        ),
        t(
            "pty_001_relays_both_directions_and_window_size",
            pty_001_relays_both_directions_and_window_size,
        ),
        t(
            "pty_003_pause_at_ground_state_buffers_then_resume_flushes",
            pty_003_pause_at_ground_state_buffers_then_resume_flushes,
        ),
        t(
            "pty_003_pause_waits_for_sequence_end",
            pty_003_pause_waits_for_sequence_end,
        ),
        t(
            "pty_003_pause_writes_can_when_no_boundary_within_100ms",
            pty_003_pause_writes_can_when_no_boundary_within_100ms,
        ),
        t(
            "pty_003_pause_buffer_capped_at_1_mib_and_stops_reading",
            pty_003_pause_buffer_capped_at_1_mib_and_stops_reading,
        ),
        t("pty_004_master_eof_is_hangup", pty_004_master_eof_is_hangup),
        t(
            "pty_005_drain_after_reap_is_bounded",
            pty_005_drain_after_reap_is_bounded,
        ),
        t(
            "pty_006_terminal_restored_on_drop_panic_and_signal_path",
            pty_006_terminal_restored_on_drop_panic_and_signal_path,
        ),
        t(
            "pty_007_suspend_restores_forwards_and_stops",
            pty_007_suspend_restores_forwards_and_stops,
        ),
        t("sig_decision_table", sig_decision_table),
        t(
            "pty_008_vt_parser_tracks_dec_modes",
            pty_008_vt_parser_tracks_dec_modes,
        ),
        t("pty_vt_ground_state", pty_vt_ground_state),
        t(
            "pty_008_relay_reports_agent_modes",
            pty_008_relay_reports_agent_modes,
        ),
        t("stop_001_triggers", stop_001_triggers),
        t("stop_order_of_operations", stop_order_of_operations),
        t(
            "stop_003_graceful_phase_terms_group_and_descendants_then_waits",
            stop_003_graceful_phase_terms_group_and_descendants_then_waits,
        ),
        t(
            "stop_004_forced_phase_after_grace",
            stop_004_forced_phase_after_grace,
        ),
        t(
            "stop_004_forced_phase_repeats_up_to_50_rounds",
            stop_004_forced_phase_repeats_up_to_50_rounds,
        ),
        t(
            "stop_008_unverified_processes_are_not_reported_as_signalled",
            stop_008_unverified_processes_are_not_reported_as_signalled,
        ),
        t("stop_009_cleanup_event", stop_009_cleanup_event),
        t("exit_001_code_passthrough", exit_001_code_passthrough),
        t(
            "exit_002_signal_death_is_reraised",
            exit_002_signal_death_is_reraised,
        ),
        t("exit_003_enoent_is_127", exit_003_enoent_is_127),
        t(
            "exit_004_policy_denied_exec_is_126_with_audit",
            exit_004_policy_denied_exec_is_126_with_audit,
        ),
        t(
            "exit_005_other_exec_failures_are_126",
            exit_005_other_exec_failures_are_126,
        ),
        t(
            "perf_001_pty_fork_handshake_within_budget",
            perf_001_pty_fork_handshake_within_budget,
        )
        .with_ignored_flag(true),
    ])
}

/// CI's hosted runners aren't the reference hardware: `MUZZLE_PERF_RELAX=N` multiplies the
/// budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax(d: Duration) -> Duration {
    d * std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u32)
}
