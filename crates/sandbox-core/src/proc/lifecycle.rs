//! Session shutdown (PROC-STOP): the platform-neutral sequence over a platform [`Tracker`].

use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use super::Pid;
use crate::audit::{Event, EventType};

/// The conventional name of a signal number (`"SIGTERM"`), or its number as text.
pub fn signal_name(sig: i32) -> String {
    let n = match sig {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGKILL => "SIGKILL",
        libc::SIGTERM => "SIGTERM",
        libc::SIGSTOP => "SIGSTOP",
        libc::SIGTSTP => "SIGTSTP",
        libc::SIGCONT => "SIGCONT",
        libc::SIGCHLD => "SIGCHLD",
        libc::SIGWINCH => "SIGWINCH",
        libc::SIGUSR1 => "SIGUSR1",
        libc::SIGUSR2 => "SIGUSR2",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGABRT => "SIGABRT",
        libc::SIGSEGV => "SIGSEGV",
        _ => return sig.to_string(),
    };
    n.to_string()
}

/// Shutdown phases, as recorded in `proc.cleanup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Graceful,
    Forced,
    Sweep,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Graceful => "graceful",
            Phase::Forced => "forced",
            Phase::Sweep => "sweep",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signalled {
    pub pid: Pid,
    pub name: String,
    pub signal: i32,
    pub phase: Phase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escaped {
    pub pid: Pid,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub signalled: Vec<Signalled>,
    pub escaped: Vec<Escaped>,
    /// Descendants still present after the last forced round (Linux: should be empty).
    pub survivors: Vec<Pid>,
}

impl CleanupReport {
    /// The `proc.cleanup` audit record.
    // @spec PROC-STOP-009
    pub fn event(&self, ev_ns: u64) -> Event {
        let mut data = Map::new();
        let signalled: Vec<Value> = self
            .signalled
            .iter()
            .map(|s| json!({"pid": s.pid, "name": s.name, "signal": signal_name(s.signal), "phase": s.phase.as_str()}))
            .collect();
        let escaped: Vec<Value> = self
            .escaped
            .iter()
            .map(|e| json!({"pid": e.pid, "name": e.name, "reason": e.reason}))
            .collect();
        data.insert("signalled".into(), Value::Array(signalled));
        data.insert("escaped".into(), Value::Array(escaped));
        data.insert("survivors".into(), json!(self.survivors));
        Event {
            ev_ns,
            ty: EventType::ProcCleanup,
            data,
        }
    }
}

/// A platform's view of the session's processes.
pub trait Tracker {
    /// Session descendants currently alive (re-enumerated), excluding processes already reaped.
    fn descendants(&mut self) -> Vec<Pid>;
    /// Send `sig` to `pid` only if it is verified, at this moment, as part of the session.
    /// Returns whether the signal was sent.
    fn signal_verified(&mut self, pid: Pid, sig: i32) -> bool;
    /// Send `sig` to the agent's process group, if the group still exists.
    fn signal_group(&mut self, sig: i32) -> bool;
    /// Reap exited children without blocking.
    fn reap(&mut self);
    /// Whether the agent has been reaped.
    fn agent_reaped(&self) -> bool;
    /// A short process name for reports.
    fn name(&self, pid: Pid) -> String;
    /// Platform sweep after the forced phase (macOS, PROC-STOP-007). Default: nothing.
    fn sweep(&mut self, report: &mut CleanupReport) {
        let _ = report;
    }
}

/// Components the shutdown sequence stops or closes.
pub trait ShutdownHooks {
    /// The proxy stops accepting, the connect supervisor denies new connects, the relay stops
    /// forwarding output (PROC-STOP-002).
    fn stop_new_work(&mut self);
    /// Linux: close the seccomp notification listener (PROC-STOP-010).
    fn close_listener(&mut self);
    /// Restore the developer's terminal (PROC-STOP-011).
    fn restore_terminal(&mut self);
}

#[derive(Debug, Clone, Copy)]
pub struct ShutdownConfig {
    pub grace: Duration,
    /// Forced-phase re-enumeration rounds (Linux: 50).
    pub max_rounds: u32,
    /// How often the graceful phase re-checks while waiting.
    pub poll: Duration,
}

/// Grace period from `[session] shutdown_grace`: default 2 s, clamped to 0–30 s.
// @spec PROC-STOP-003
pub fn grace_period(configured: Option<u32>) -> Duration {
    Duration::from_secs(configured.map_or(2, |s| s.min(30)) as u64)
}

/// Why shutdown began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    AgentExited,
    Signal(i32),
    InputEof,
}

/// Whether an event begins shutdown.
// @spec PROC-STOP-001
pub fn shutdown_trigger(
    agent_exited: bool,
    signal: Option<i32>,
    interactive_input_eof: bool,
) -> Option<Trigger> {
    if agent_exited {
        return Some(Trigger::AgentExited);
    }
    if let Some(s @ (libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT)) = signal {
        return Some(Trigger::Signal(s));
    }
    interactive_input_eof.then_some(Trigger::InputEof)
}

/// Run the shutdown sequence: stop new work, graceful phase, forced phase, platform sweep,
/// close the listener, restore the terminal.
// @spec PROC-STOP-002, PROC-STOP-003, PROC-STOP-004, PROC-STOP-008, PROC-STOP-010, PROC-STOP-011
pub fn shutdown(
    tracker: &mut dyn Tracker,
    hooks: &mut dyn ShutdownHooks,
    cfg: ShutdownConfig,
) -> CleanupReport {
    let mut report = CleanupReport::default();
    hooks.stop_new_work();

    // Graceful: SIGTERM to the group and every verified descendant, then wait out the grace
    // period or until nothing is left.
    let deadline = Instant::now() + cfg.grace;
    tracker.signal_group(libc::SIGTERM);
    for pid in tracker.descendants() {
        if tracker.signal_verified(pid, libc::SIGTERM) {
            let name = tracker.name(pid);
            report.signalled.push(Signalled {
                pid,
                name,
                signal: libc::SIGTERM,
                phase: Phase::Graceful,
            });
        }
    }
    while Instant::now() < deadline {
        tracker.reap();
        if tracker.agent_reaped() && tracker.descendants().is_empty() {
            break;
        }
        std::thread::sleep(
            cfg.poll
                .min(deadline.saturating_duration_since(Instant::now())),
        );
    }

    // Forced: SIGKILL, re-enumerating until none remain or the rounds run out.
    tracker.signal_group(libc::SIGKILL);
    let mut clear = false;
    for _ in 0..cfg.max_rounds {
        tracker.reap();
        let left = tracker.descendants();
        if left.is_empty() {
            clear = true;
            break;
        }
        for pid in left {
            let name = tracker.name(pid);
            if tracker.signal_verified(pid, libc::SIGKILL) {
                report.signalled.push(Signalled {
                    pid,
                    name,
                    signal: libc::SIGKILL,
                    phase: Phase::Forced,
                });
            }
        }
        // A killed process takes a moment to finish exiting (longer on a loaded machine); without
        // this wait the rounds run out in microseconds and a dying process reads as a survivor.
        std::thread::sleep(cfg.poll);
    }
    tracker.reap();
    if !clear {
        report.survivors = tracker.descendants();
    }

    tracker.sweep(&mut report);
    hooks.close_listener();
    hooks.restore_terminal();
    report
}

/// muzzle received `SIGTSTP` while interactive: restore the terminal, forward `SIGTSTP` to the
/// agent's process group, and stop muzzle. Returns after muzzle is continued.
// @spec PROC-PTY-007
pub fn suspend(terminal: Option<&super::pty::TerminalGuard>, tracker: &mut dyn Tracker) {
    if let Some(t) = terminal {
        t.restore();
    }
    tracker.signal_group(libc::SIGTSTP);
    // SIGSTOP can't be blocked or caught: muzzle stops here until continued.
    unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
}

/// muzzle received `SIGCONT`: re-enter raw mode, reapply the window size, forward `SIGCONT`.
// @spec PROC-PTY-007
pub fn resume(
    terminal: Option<&super::pty::TerminalGuard>,
    relay: Option<&mut super::pty::Relay>,
    dev_terminal: std::os::fd::RawFd,
    tracker: &mut dyn Tracker,
) {
    if let Some(t) = terminal {
        let _ = t.reenter_raw();
    }
    if let Some(r) = relay {
        let _ = r.propagate_winsize(dev_terminal);
    }
    tracker.signal_group(libc::SIGCONT);
}
