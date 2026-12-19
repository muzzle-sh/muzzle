//! `muzzle run`: session orchestration (CLI-RUN).

use std::io::Write;
use std::path::PathBuf;

use sandbox_core::policy::EnvSnapshot;

use crate::args::RunArgs;
use crate::interactive::Terminal;

/// The start-up steps, in the order CLI-RUN-001 fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    ParseArgs,
    NestedCheck,
    BlockSignals,
    EnvSnapshot,
    Detect,
    Locations,
    OpenSinks,
    PresetHint,
    LoadPolicy,
    Seed,
    Resolve,
    Credentials,
    WriterStart,
    SandboxPrepare,
    ProxyStart,
    Guard,
    StartupLine,
    Spawn,
    /// Background trust rebuild, git-config conflict scan, ancestor-environment scan.
    Deferred,
}

impl Step {
    /// Whether threads may exist while this step runs (CLI-RUN-002).
    pub fn threads_allowed(self) -> bool {
        let pos = |s: Step| ORDER.iter().position(|x| *x == s).unwrap_or(0);
        pos(self) > pos(Step::Credentials)
    }
}

pub const ORDER: &[Step] = &[
    Step::ParseArgs,
    Step::NestedCheck,
    Step::BlockSignals,
    Step::EnvSnapshot,
    Step::Detect,
    Step::Locations,
    Step::OpenSinks,
    Step::PresetHint,
    Step::LoadPolicy,
    Step::Seed,
    Step::Resolve,
    Step::Credentials,
    Step::WriterStart,
    Step::SandboxPrepare,
    Step::ProxyStart,
    Step::Guard,
    Step::StartupLine,
    Step::Spawn,
    Step::Deferred,
];

/// The deferred work, run after the agent has been executed (CLI-RUN-003).
pub const DEFERRED: &[&str] = &[
    "trust_rebuild",
    "git_config_conflict_scan",
    "ancestor_env_scan",
];

/// A pre-spawn failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abort {
    /// `session.abort` reason code (e.g. `policy_invalid`, `user_cancelled`).
    pub reason: String,
    /// The one-line message naming the fix.
    pub message: String,
}

/// One step's work.
pub trait Steps {
    fn step(&mut self, s: Step) -> Result<(), Abort>;
}

/// Run `ORDER` until a step aborts.
// @spec CLI-RUN-001
pub fn run_steps(s: &mut dyn Steps) -> Result<(), Abort> {
    for step in ORDER {
        s.step(*step)?;
    }
    Ok(())
}

/// The stderr line for an abort.
// @spec CLI-RUN-004
pub fn abort_line(a: &Abort) -> String {
    let one: String = a
        .message
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    format!("muzzle: {one}\n")
}

/// What a session needs from its surroundings. `main` builds it from the password database
/// home, the process environment and the real terminal; tests inject their own.
pub struct SessionEnv {
    pub home: PathBuf,
    /// The inherited environment, copied once (CLI-RUN-005).
    pub env: EnvSnapshot,
    pub cwd: PathBuf,
    pub terminal: Box<dyn Terminal>,
    pub stderr: Box<dyn Write + Send>,
}

/// Run a session; returns muzzle's exit code (the agent's, or 125/126/127).
// @spec CLI-RUN-001, CLI-RUN-002, CLI-RUN-003, CLI-RUN-004, CLI-RUN-005, CLI-RUN-006, CLI-NEST-001
pub fn session(args: RunArgs, env: SessionEnv) -> i32 {
    crate::session::run(args, env)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// Bytes are available on the terminal.
    Input,
    /// Ctrl-C byte, `SIGINT`, `SIGTERM` or `SIGHUP`: `user_cancelled`.
    Cancelled,
}

thread_local! {
    static PUSHBACK: std::cell::Cell<Option<(std::os::fd::RawFd, u8)>> = const { std::cell::Cell::new(None) };
}

const CANCEL_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Consume one pending cancel signal, if any (they are blocked, so they stay pending).
fn take_cancel_signal() -> bool {
    // SAFETY: plain signal-set queries on local values.
    unsafe {
        let mut pending: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut pending);
        libc::sigpending(&mut pending);
        for s in CANCEL_SIGNALS {
            if libc::sigismember(&pending, s) == 1 {
                let mut one: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut one);
                libc::sigaddset(&mut one, s);
                let mut got = 0;
                libc::sigwait(&one, &mut got);
                return true;
            }
        }
    }
    false
}

/// Wait on terminal input (`fd`) and the blocked signals together. Consumes a Ctrl-C byte;
/// any other byte is kept for [`read_byte`].
// @spec CLI-RUN-007
pub fn wait_input(fd: std::os::fd::RawFd) -> std::io::Result<Wait> {
    if PUSHBACK.with(|p| p.get()).is_some_and(|(f, _)| f == fd) {
        return Ok(Wait::Input);
    }
    loop {
        if take_cancel_signal() {
            return Ok(Wait::Cancelled);
        }
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, 50) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            continue;
        }
        let mut b = [0u8; 1];
        // SAFETY: one-byte buffer.
        let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), 1) };
        if n <= 0 {
            // End of input counts as cancellation: nobody can answer.
            return Ok(Wait::Cancelled);
        }
        if b[0] == 0x03 {
            return Ok(Wait::Cancelled);
        }
        PUSHBACK.with(|p| p.set(Some((fd, b[0]))));
        return Ok(Wait::Input);
    }
}

/// The next input byte after [`wait_input`] reported input; `None` on cancellation.
pub fn read_byte(fd: std::os::fd::RawFd) -> Option<u8> {
    let take = || {
        PUSHBACK.with(|p| match p.get() {
            Some((f, b)) if f == fd => {
                p.set(None);
                Some(b)
            }
            _ => None,
        })
    };
    if let Some(b) = take() {
        return Some(b);
    }
    match wait_input(fd) {
        Ok(Wait::Input) => take(),
        _ => None,
    }
}
