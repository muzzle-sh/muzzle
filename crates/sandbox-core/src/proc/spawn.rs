//! The spawn sequence (PROC-SPAWN): fork from the main thread, an async-signal-safe child that
//! only applies prepared artifacts, and a handshake that gates `exec` on supervisor readiness.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use super::Pid;

/// Everything the child needs, built before `fork`.
#[derive(Debug, Clone)]
pub struct Command {
    /// The executable, as passed to `execve`.
    pub program: CString,
    pub argv: Vec<CString>,
    /// `NAME=value` entries.
    pub env: Vec<CString>,
    pub cwd: Option<CString>,
}

/// A platform sandbox applied in the child between fd cleanup and `exec`.
pub trait ChildSandbox {
    /// Runs in the forked child. Must be async-signal-safe: no allocation, no locks. May use
    /// `handshake` to pass descriptors to the supervisor. Returns an errno on failure.
    fn apply_in_child(&self, handshake: RawFd) -> Result<(), i32>;
    /// Runs in the supervisor after `fork` and before the child is released to `exec`.
    fn after_fork(&mut self, handshake: RawFd, child: Pid) -> io::Result<()>;
}

/// No sandbox (tests, and `--unsafe-no-kernel-sandbox` with nothing available).
pub struct NoSandbox;

impl ChildSandbox for NoSandbox {
    fn apply_in_child(&self, _handshake: RawFd) -> Result<(), i32> {
        Ok(())
    }
    fn after_fork(&mut self, _handshake: RawFd, _child: Pid) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct SpawnOptions {
    /// Interactive sessions: the pty slave, made the child's controlling terminal and stdio.
    pub pty_slave: Option<OwnedFd>,
}

/// Where the child failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStage {
    Setup,
    Sandbox,
    Exec,
}

#[derive(Debug)]
pub enum SpawnError {
    /// `spawn` was called off the main thread (PROC-SPAWN-002).
    NotMainThread,
    Io(io::Error),
    /// The child reported a failure over the handshake.
    Child {
        stage: ChildStage,
        errno: i32,
    },
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::NotMainThread => {
                write!(f, "the agent must be spawned from the main thread")
            }
            SpawnError::Io(e) => write!(f, "{e}"),
            SpawnError::Child { stage, errno } => {
                write!(
                    f,
                    "{stage:?} failed in the child: {}",
                    io::Error::from_raw_os_error(*errno)
                )
            }
        }
    }
}

impl std::error::Error for SpawnError {}

/// The running agent. Its process group id equals its pid (`setsid`).
#[derive(Debug)]
pub struct Spawned {
    pub pid: Pid,
}

/// A failure the child reported over the handshake. [`ChildSandbox::after_fork`]
/// implementations that read the handshake return this (wrapped in `io::Error`) when they find
/// a report instead of their own message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildReport {
    pub stage: ChildStage,
    pub errno: i32,
}

impl std::fmt::Display for ChildReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} failed in the child (errno {})",
            self.stage, self.errno
        )
    }
}

impl std::error::Error for ChildReport {}

/// Length of a child report: stage byte plus a native-endian errno.
pub const REPORT_LEN: usize = 5;
const STAGE_SETUP: u8 = 1;
const STAGE_SANDBOX: u8 = 2;
const STAGE_EXEC: u8 = 3;

/// Decode a child report.
pub fn decode_report(b: &[u8]) -> Option<ChildReport> {
    if b.len() != REPORT_LEN {
        return None;
    }
    let stage = match b[0] {
        STAGE_SETUP => ChildStage::Setup,
        STAGE_SANDBOX => ChildStage::Sandbox,
        STAGE_EXEC => ChildStage::Exec,
        _ => return None,
    };
    Some(ChildReport {
        stage,
        errno: i32::from_ne_bytes([b[1], b[2], b[3], b[4]]),
    })
}

/// In the child: report and exit. Async-signal-safe.
unsafe fn child_fail(fd: RawFd, stage: u8, errno: i32) -> ! {
    let e = errno.to_ne_bytes();
    let msg = [stage, e[0], e[1], e[2], e[3]];
    unsafe {
        libc::write(fd, msg.as_ptr().cast(), REPORT_LEN);
        libc::_exit(127)
    }
}

fn errno() -> i32 {
    unsafe {
        #[cfg(target_os = "linux")]
        {
            *libc::__errno_location()
        }
        #[cfg(target_os = "macos")]
        {
            *libc::__error()
        }
    }
}

/// Close every descriptor ≥ 3 except `keep`. Async-signal-safe, no allocation.
unsafe fn close_inherited(keep: RawFd) {
    #[cfg(target_os = "linux")]
    unsafe {
        if keep > 3 {
            libc::syscall(libc::SYS_close_range, 3u32, (keep - 1) as u32, 0u32);
        }
        libc::syscall(
            libc::SYS_close_range,
            (keep + 1).max(3) as u32,
            u32::MAX,
            0u32,
        );
    }
    #[cfg(target_os = "macos")]
    unsafe {
        const N: usize = 4096;
        let mut fds: [libc::proc_fdinfo; N] = std::mem::zeroed();
        let sz = std::mem::size_of::<libc::proc_fdinfo>();
        let got = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            (N * sz) as i32,
        );
        if got > 0 && (got as usize) < N * sz {
            for f in &fds[..got as usize / sz] {
                if f.proc_fd >= 3 && f.proc_fd != keep {
                    libc::close(f.proc_fd);
                }
            }
        } else {
            let max = libc::getdtablesize();
            for fd in 3..max {
                if fd != keep {
                    libc::close(fd);
                }
            }
        }
    }
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Fork and exec the agent (PROC-SPAWN-002…008, PROC-SPAWN-011).
// @spec PROC-SPAWN-013, PROC-SPAWN-002, PROC-SPAWN-003, PROC-SPAWN-004, PROC-SPAWN-005, PROC-SPAWN-006, PROC-SPAWN-007, PROC-SPAWN-008, PROC-SPAWN-011
pub fn spawn(
    cmd: &Command,
    opts: SpawnOptions,
    sandbox: &mut dyn ChildSandbox,
) -> Result<Spawned, SpawnError> {
    if !on_main_thread() {
        return Err(SpawnError::NotMainThread);
    }
    #[cfg(target_os = "linux")]
    cvt(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) })
        .map_err(SpawnError::Io)?;

    // Everything the child touches is built here, before fork.
    let mut argv: Vec<*const libc::c_char> = cmd.argv.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = cmd.env.iter().map(|a| a.as_ptr()).collect();
    envp.push(std::ptr::null());
    let program = cmd.program.as_ptr();
    let cwd = cmd.cwd.as_ref().map(|c| c.as_ptr());
    let slave = opts.pty_slave.as_ref().map(|f| f.as_raw_fd());
    let supervisor = unsafe { libc::getpid() };
    let dfl: libc::sigaction = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "linux")]
    const NSIG: libc::c_int = 65;
    #[cfg(target_os = "macos")]
    const NSIG: libc::c_int = 32;

    let mut sv = [0; 2];
    cvt(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) })
        .map_err(SpawnError::Io)?;
    let parent = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child = unsafe { OwnedFd::from_raw_fd(sv[1]) };
    for fd in sv {
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            sv[0],
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            4,
        );
    }
    let cfd = child.as_raw_fd();
    let sandbox_ref: &dyn ChildSandbox = sandbox;
    // The agent's open-file limit: the soft limit muzzle started with, the hard limit as is
    // (PROC-SPAWN-013). Built before fork; the child makes one setrlimit call.
    let nofile = super::limits::original_soft().map(|soft| {
        let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) };
        r.rlim_cur = soft.min(r.rlim_max);
        r
    });

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SpawnError::Io(io::Error::last_os_error()));
    }
    if pid == 0 {
        // Child: async-signal-safe calls only, no allocation, no locks, never return.
        unsafe {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            for s in 1..NSIG {
                if s != libc::SIGKILL && s != libc::SIGSTOP {
                    libc::sigaction(s, &dfl, std::ptr::null_mut());
                }
            }
            if let Some(r) = &nofile {
                libc::setrlimit(libc::RLIMIT_NOFILE, r);
            }
            if libc::setsid() < 0 {
                child_fail(cfd, STAGE_SETUP, errno());
            }
            if let Some(sl) = slave {
                if libc::ioctl(sl, libc::TIOCSCTTY as _, 0) < 0 {
                    child_fail(cfd, STAGE_SETUP, errno());
                }
                for t in 0..3 {
                    if libc::dup2(sl, t) < 0 {
                        child_fail(cfd, STAGE_SETUP, errno());
                    }
                }
            }
            close_inherited(cfd);
            #[cfg(target_os = "linux")]
            {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                if libc::getppid() != supervisor {
                    libc::_exit(1);
                }
            }
            #[cfg(target_os = "macos")]
            let _ = supervisor;
            if let Some(d) = cwd
                && libc::chdir(d) < 0
            {
                child_fail(cfd, STAGE_SETUP, errno());
            }
            if let Err(e) = sandbox_ref.apply_in_child(cfd) {
                child_fail(cfd, STAGE_SANDBOX, e);
            }
            let mut go = 0u8;
            if libc::read(cfd, (&mut go as *mut u8).cast(), 1) != 1 {
                libc::_exit(1);
            }
            libc::execve(program, argv.as_ptr(), envp.as_ptr());
            child_fail(cfd, STAGE_EXEC, errno());
        }
    }

    drop(child);
    drop(opts);
    let pfd = parent.as_raw_fd();
    let reap = || {
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
    };
    if let Err(e) = sandbox.after_fork(pfd, pid) {
        let report = e
            .get_ref()
            .and_then(|i| i.downcast_ref::<ChildReport>())
            .copied();
        unsafe { libc::kill(pid, libc::SIGKILL) };
        reap();
        return Err(match report {
            Some(r) => SpawnError::Child {
                stage: r.stage,
                errno: r.errno,
            },
            None => SpawnError::Io(e),
        });
    }
    // Release the child to exec. A child that already failed has closed its end.
    let go = [1u8];
    #[cfg(target_os = "linux")]
    unsafe {
        libc::send(pfd, go.as_ptr().cast(), 1, libc::MSG_NOSIGNAL)
    };
    #[cfg(target_os = "macos")]
    unsafe {
        libc::write(pfd, go.as_ptr().cast(), 1)
    };
    // EOF means exec succeeded (the child's end is close-on-exec).
    let mut b = [0u8; REPORT_LEN];
    let mut got = 0;
    while got < REPORT_LEN {
        let n = unsafe { libc::read(pfd, b[got..].as_mut_ptr().cast(), REPORT_LEN - got) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 {
            break;
        }
        got += n as usize;
    }
    if got == 0 {
        return Ok(Spawned { pid });
    }
    reap();
    match decode_report(&b[..got]) {
        Some(r) => Err(SpawnError::Child {
            stage: r.stage,
            errno: r.errno,
        }),
        None => Err(SpawnError::Io(io::Error::other("malformed child report"))),
    }
}

/// Whether the calling thread is the process's main thread.
pub fn on_main_thread() -> bool {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::gettid() == libc::getpid() }
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { libc::pthread_main_np() != 0 }
    }
}
