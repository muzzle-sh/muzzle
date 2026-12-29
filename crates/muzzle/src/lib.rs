//! muzzle's command-line interface: the command surface, session orchestration, terminal
//! output, presets' seeds, `init`, `secret` and the read-only commands (CLI).
//!
//! Every command is a thin call into `sandbox-core` or a component crate; this crate holds no
//! enforcement or decision logic.

pub mod advertobs;
pub mod args;
pub mod cmds;
pub mod control;
pub mod dash;
pub mod dashlink;
pub mod detach;
mod dispatch;
pub mod exit;
mod ghnodes;
pub mod hint;
pub mod init;
pub mod interactive;
pub mod nest;
pub mod ostore;
pub mod output;
pub mod proctree;
pub mod pushobs;
pub mod random;
pub mod run;
pub mod secret;
pub mod seed;
pub mod session;
pub mod settings;
pub mod setup;
pub mod toolchains;
pub mod trust;
pub mod version;

/// Entry point used by `main`: parse `argv` (without the program name), run the command, and
/// return the exit code. `env` is the process environment, read once by `main`.
pub fn main_entry(
    argv: Vec<std::ffi::OsString>,
    env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> i32 {
    dispatch::main_entry(argv, env)
}
