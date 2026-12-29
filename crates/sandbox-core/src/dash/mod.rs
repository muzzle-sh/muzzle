//! `muzzle dash`: the session side's platform-neutral parts (DASH): the control-socket protocol,
//! session names, the status tracker, the run dir, the dash token and the peer check.
//! Docs: `docs/llds/dash.md`, `docs/specs/dash-specs.md`.

pub mod names;
pub mod peer;
pub mod proto;
pub mod registry;
pub mod screen;
pub mod status;
pub mod token;
