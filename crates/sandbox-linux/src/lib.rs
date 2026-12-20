//! Linux containment (LNX): Landlock filesystem rules, a seccomp-bpf filter, and the
//! user-notification supervisor that performs `connect`, `bind`, `listen` and (below Landlock
//! ABI 6) `kill`-family calls for the agent. Also the Linux process-tracking back-end
//! (PROC-TRACK-001/002, PROC-STOP-005).
//!
//! [`seccomp`], [`landlock`], [`addr`] and [`detect::check`] are pure and build everywhere;
//! the rest is Linux-only.

pub mod addr;
pub mod detect;
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod notify;
#[cfg(target_os = "linux")]
pub mod privtmp;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod seccomp;
pub mod secret_service;
#[cfg(target_os = "linux")]
pub mod selfprot;
#[cfg(target_os = "linux")]
pub mod track;
