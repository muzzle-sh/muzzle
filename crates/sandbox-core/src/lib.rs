//! `sandbox-core`: the policy model (POL) and audit chain (AUD) shared by every muzzle
//! component, plus the two enterprise extension seams, [`policy::PolicyProvider`] and
//! [`audit::AuditSink`].
//!
//! # Stability
//!
//! This crate's Rust API, the extension traits included, is unstable before 1.0: minor releases
//! may change it. It is versioned independently of the policy file format (`version` in
//! `muzzle.toml`) and the audit record format (`v` in each record), which have their own
//! compatibility rules (REL-VER-002).

pub mod audit;
pub mod cred;
pub mod dash;
pub mod fsclean;
pub mod gate;
pub mod http;
pub mod policy;
pub mod proc;
pub mod spec;
pub(crate) mod sys;
