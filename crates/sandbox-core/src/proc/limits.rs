//! The supervisor's open-file limit (PROC-SPAWN-012, PROC-SPAWN-013).
//!
//! The supervisor raises its soft `RLIMIT_NOFILE` to the hard limit: a guard holds about one
//! descriptor per worktree entry, and macOS starts processes at 256. The agent gets the
//! original soft limit back before `exec` ([`original_soft`], read by `spawn`), because
//! `select()`-based programs break on descriptors above 1024.

use std::sync::atomic::{AtomicU64, Ordering};

/// The soft limit before and after [`raise_nofile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileRaise {
    pub original: u64,
    pub now: u64,
}

const UNSET: u64 = u64::MAX;
/// The soft limit the process had before its first raise; `UNSET` until then.
static ORIGINAL: AtomicU64 = AtomicU64::new(UNSET);

fn get() -> Option<libc::rlimit> {
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: r is a valid out-pointer.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) } == 0).then_some(r)
}

/// macOS refuses a soft limit above `kern.maxfilesperproc`.
#[cfg(target_os = "macos")]
fn cap(hard: libc::rlim_t) -> libc::rlim_t {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and v/len describe a c_int.
    let ok = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    if ok && v > 0 {
        hard.min(v as libc::rlim_t)
    } else {
        // OPEN_MAX: what setrlimit accepts whatever the sysctl says.
        hard.min(10240)
    }
}

#[cfg(target_os = "linux")]
fn cap(hard: libc::rlim_t) -> libc::rlim_t {
    hard
}

/// Raise the soft open-file limit to the hard limit (macOS: no higher than
/// `kern.maxfilesperproc`). Call before any thread exists. A failure keeps the limit as it is.
/// The first call's original soft limit is kept for the agent, however often this is called.
// @spec PROC-SPAWN-012
pub fn raise_nofile() -> NofileRaise {
    let Some(mut r) = get() else {
        return NofileRaise {
            original: 0,
            now: 0,
        };
    };
    let _ = ORIGINAL.compare_exchange(UNSET, r.rlim_cur, Ordering::SeqCst, Ordering::SeqCst);
    let want = cap(r.rlim_max);
    if want > r.rlim_cur {
        let old = r.rlim_cur;
        r.rlim_cur = want;
        // SAFETY: r is a valid rlimit.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &r) } != 0 {
            r.rlim_cur = old;
        }
    }
    NofileRaise {
        original: ORIGINAL.load(Ordering::SeqCst),
        now: r.rlim_cur,
    }
}

/// The soft limit to give the agent: the one before the first [`raise_nofile`], or `None`
/// when the limit was never raised.
pub fn original_soft() -> Option<u64> {
    let v = ORIGINAL.load(Ordering::SeqCst);
    (v != UNSET).then_some(v)
}
