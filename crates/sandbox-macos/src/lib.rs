//! macOS containment (MAC): Seatbelt profiles generated from a [`SandboxSpec`], session slots,
//! the compiled-profile cache, and the macOS process-tracking back-end (PROC-TRACK-003…006,
//! PROC-STOP-006/007). Everything but the profile generator is macOS-only.
//!
//! [`SandboxSpec`]: sandbox_core::spec::SandboxSpec

#[cfg(target_os = "macos")]
pub mod cache;
#[cfg(target_os = "macos")]
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod loopback;
#[cfg(target_os = "macos")]
pub mod platform;
#[cfg(target_os = "macos")]
pub mod power;
pub mod profile;
#[cfg(target_os = "macos")]
pub mod sandbox;
#[cfg(target_os = "macos")]
pub mod slots;
#[cfg(target_os = "macos")]
pub mod tmp;
#[cfg(target_os = "macos")]
pub mod track;
