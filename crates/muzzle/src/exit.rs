//! muzzle's own exit codes (CLI-EXIT).

/// muzzle failed before the agent started (CLI-RUN-004).
pub const PRESPAWN: i32 = 125;
/// A usage error, any command.
pub const USAGE: i32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdError {
    Usage(String),
    Failure(String),
}

/// The exit code of a command other than `run` and `verify`.
// @spec CLI-EXIT-003
pub fn command_code(r: &Result<(), CmdError>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(CmdError::Failure(_)) => 1,
        Err(CmdError::Usage(_)) => USAGE,
    }
}

/// After the agent ran: the exit code to use and the line for the summary when muzzle's audit
/// or seal failed.
// @spec CLI-EXIT-001, CLI-EXIT-002
pub fn after_agent(
    agent: &sandbox_core::proc::exit::AgentOutcome,
    audit_failure: Option<&str>,
) -> (sandbox_core::proc::exit::ExitPlan, Option<String>) {
    let plan = sandbox_core::proc::exit::plan_exit(agent);
    let line = audit_failure.map(|f| format!("muzzle: audit failure ({f}); the agent's exit code is kept; check with muzzle verify last"));
    (plan, line)
}
