//! Process supervision (PROC): the spawn contract, the pty relay and its GATE hook, signal
//! handling, the shutdown sequence and the exit-status contract. Platform tracking back-ends
//! (descendant enumeration, verified signalling, the macOS sweep) implement [`lifecycle::Tracker`]
//! in `sandbox-linux` and `sandbox-macos`.

pub mod env;
pub mod exit;
pub mod lifecycle;
pub mod limits;
pub mod pty;
pub mod signals;
pub mod spawn;
pub mod vt;

/// A process id.
pub type Pid = libc::pid_t;
