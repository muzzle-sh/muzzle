//! The definition of an interactive session (CLI-INT-001, D8).

/// The terminal facts at start.
pub trait Terminal {
    fn stdin_tty(&self) -> bool;
    fn stdout_tty(&self) -> bool;
    /// `tcgetpgrp(0) == getpgrp()`.
    fn foreground(&self) -> bool;
}

/// The real terminal.
pub struct Real;

impl Terminal for Real {
    fn stdin_tty(&self) -> bool {
        // SAFETY: isatty only inspects the descriptor.
        unsafe { libc::isatty(0) == 1 }
    }
    fn stdout_tty(&self) -> bool {
        // SAFETY: as above.
        unsafe { libc::isatty(1) == 1 }
    }
    fn foreground(&self) -> bool {
        // SAFETY: both calls only query process-group state.
        unsafe {
            let fg = libc::tcgetpgrp(0);
            fg >= 0 && fg == libc::getpgrp()
        }
    }
}

// @spec CLI-INT-001
pub fn interactive(t: &dyn Terminal, non_interactive_flag: bool) -> bool {
    !non_interactive_flag && t.stdin_tty() && t.stdout_tty() && t.foreground()
}
