//! Nested sessions (CLI-NEST).

use std::ffi::OsString;
use std::path::Path;

use sandbox_core::policy::EnvSnapshot;

pub const VAR: &str = "MUZZLE_SESSION";

pub const NOT_SANDBOXED: &str = "MUZZLE_SESSION is set, but this process is not inside a muzzle sandbox; unset it to start a new session";

/// The outer session's id, when `MUZZLE_SESSION` is set.
pub fn session_id(env: &EnvSnapshot) -> Option<String> {
    env.get(VAR).map(|v| v.to_string_lossy().into_owned())
}

// @spec CLI-NEST-002
pub fn notice(id: &str) -> String {
    format!(
        "muzzle: already inside session {id}; running under its sandbox and policy, this run's own policy and flags are ignored\n"
    )
}

/// Whether this process is inside a muzzle sandbox: muzzle's state dir refuses to open with
/// a permission error, and the OS reports the process confined.
// @spec CLI-NEST-003
pub fn inside_sandbox(state_dir: &Path) -> bool {
    let denied = match std::fs::File::open(state_dir) {
        Ok(_) => false,
        Err(e) => matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)),
    };
    denied && os_confined()
}

#[cfg(target_os = "macos")]
fn os_confined() -> bool {
    unsafe extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            ty: libc::c_int,
            ...
        ) -> libc::c_int;
    }
    const SANDBOX_FILTER_NONE: libc::c_int = 0;
    const SANDBOX_CHECK_NO_REPORT: libc::c_int = 0x4000_0000;
    unsafe {
        sandbox_check(
            libc::getpid(),
            std::ptr::null(),
            SANDBOX_FILTER_NONE | SANDBOX_CHECK_NO_REPORT,
        ) != 0
    }
}

#[cfg(target_os = "linux")]
fn os_confined() -> bool {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let field = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.trim().to_string())
    };
    field("NoNewPrivs:").as_deref() == Some("1") && field("Seccomp:").as_deref() == Some("2")
}

/// Exec `command` in place of muzzle. Returns only on failure: 127 when not found, else 126.
// @spec CLI-NEST-002
pub fn exec(command: &[OsString], eprint: &mut dyn FnMut(&str)) -> i32 {
    use std::os::unix::process::CommandExt;
    let e = std::process::Command::new(&command[0])
        .args(&command[1..])
        .exec();
    eprint(&format!(
        "muzzle: cannot run {}: {e}\n",
        command[0].to_string_lossy()
    ));
    if e.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}
