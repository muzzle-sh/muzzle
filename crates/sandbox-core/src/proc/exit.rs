//! The exit-status contract (PROC-EXIT).

use std::path::PathBuf;

/// How the agent ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentOutcome {
    Exited(i32),
    Signaled(i32),
    /// `exec` failed in the child.
    ExecFailed {
        errno: i32,
        path: PathBuf,
        /// Whether the executable's path lies under any read or write grant.
        in_read_grant: bool,
    },
}

/// What muzzle does on exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPlan {
    pub code: i32,
    /// Signal to re-raise against muzzle before falling back to `code`.
    pub raise: Option<i32>,
    /// Message for stderr.
    pub message: Option<String>,
    /// Record a policy-denial audit event (PROC-EXIT-004).
    pub audit_policy_denial: bool,
}

// @spec PROC-EXIT-001, PROC-EXIT-003, PROC-EXIT-004, PROC-EXIT-005
pub fn plan_exit(outcome: &AgentOutcome) -> ExitPlan {
    let plan = |code, raise, message: Option<String>, audit| ExitPlan {
        code,
        raise,
        message,
        audit_policy_denial: audit,
    };
    match outcome {
        AgentOutcome::Exited(n) => plan(*n, None, None, false),
        AgentOutcome::Signaled(s) => plan(128 + s, Some(*s), None, false),
        AgentOutcome::ExecFailed {
            errno,
            path,
            in_read_grant,
        } => {
            let p = path.display();
            if *errno == libc::ENOENT {
                plan(127, None, Some(format!("{p}: command not found")), false)
            } else if (*errno == libc::EACCES || *errno == libc::EPERM) && !in_read_grant {
                plan(
                    126,
                    None,
                    Some(format!("denied by policy: {p} is not in any read grant")),
                    true,
                )
            } else {
                let e = std::io::Error::from_raw_os_error(*errno);
                let msg = e.to_string();
                let msg = msg.split(" (os error").next().unwrap_or(&msg).to_string();
                plan(
                    126,
                    None,
                    Some(format!("{p}: cannot execute: {msg}")),
                    false,
                )
            }
        }
    }
}

/// Carry out `plan`: reset and raise its signal (the caller restores the terminal first),
/// then exit with its code.
// @spec PROC-EXIT-002
pub fn exit_with(plan: &ExitPlan) -> ! {
    if let Some(m) = &plan.message {
        eprintln!("muzzle: {m}");
    }
    if let Some(s) = plan.raise {
        unsafe {
            libc::signal(s, libc::SIG_DFL);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, s);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            libc::raise(s);
        }
    }
    std::process::exit(plan.code)
}
