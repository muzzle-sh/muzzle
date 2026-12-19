//! Kernel feature detection (LNX-DET) and the layer decision under `--unsafe-no-kernel-sandbox`
//! (LNX-UNSAFE).

use sandbox_core::spec::SandboxError;

/// Why Landlock can't be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockMissing {
    /// `ENOSYS`: not compiled in.
    NotCompiled,
    /// `EOPNOTSUPP`: compiled in but not in the active LSM list.
    NotEnabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Features {
    /// `uname -r`.
    pub kernel: String,
    pub landlock: Result<u32, LandlockMissing>,
    pub seccomp_notify: bool,
    pub pidfd_open: bool,
    pub pidfd_getfd: bool,
    pub openat2: bool,
    /// Yama `ptrace_scope`, `None` without Yama.
    pub ptrace_scope: Option<u32>,
    pub wait_killable_recv: bool,
    pub pidfd_thread: bool,
}

/// Probe the running kernel.
// @spec LNX-DET-001
#[cfg(target_os = "linux")]
pub fn detect() -> Features {
    use std::ffi::CStr;
    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut u) };
    let kernel = unsafe { CStr::from_ptr(u.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    let landlock = if v >= 0 {
        Ok(v as u32)
    } else if errno() == libc::EOPNOTSUPP {
        Err(LandlockMissing::NotEnabled)
    } else {
        Err(LandlockMissing::NotCompiled)
    };

    const SECCOMP_GET_ACTION_AVAIL: u32 = 2;
    let action = crate::seccomp::RET_USER_NOTIF;
    let seccomp_notify = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0u32,
            &action as *const u32,
        )
    } == 0;

    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0u32) };
    let pidfd_open = fd >= 0;
    if pidfd_open {
        unsafe { libc::close(fd as i32) };
    }
    // Invalid arguments: the call exists unless the kernel answers ENOSYS.
    let exists = |r: libc::c_long, e: i32| r >= 0 || e != libc::ENOSYS;
    let r = unsafe { libc::syscall(libc::SYS_pidfd_getfd, -1i32, -1i32, 0u32) };
    let pidfd_getfd = exists(r, errno());
    let r = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            -1i32,
            std::ptr::null::<u8>(),
            std::ptr::null::<u8>(),
            0usize,
        )
    };
    let openat2 = exists(r, errno());

    let ptrace_scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let (maj, min) = kernel_version(&kernel);
    Features {
        kernel,
        landlock,
        seccomp_notify,
        pidfd_open,
        pidfd_getfd,
        openat2,
        ptrace_scope,
        // SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: 5.19; PIDFD_THREAD: 6.9.
        wait_killable_recv: (maj, min) >= (5, 19),
        pidfd_thread: (maj, min) >= (6, 9),
    }
}

/// `(major, minor)` from a release string such as `6.8.0-147-generic`.
pub fn kernel_version(release: &str) -> (u32, u32) {
    let mut it = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// The layers a session applies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layers {
    /// Landlock ABI in use, `None` when skipped.
    pub landlock_abi: Option<u32>,
    /// The static seccomp filter.
    pub seccomp: bool,
    /// Connect/bind/listen (and signal) supervision through user notification.
    pub notify: bool,
    pub wait_killable_recv: bool,
    pub pidfd_thread: bool,
    /// Protections lost under `--unsafe-no-kernel-sandbox` (LNX-UNSAFE-002).
    pub lost: Vec<String>,
    /// `sandbox.applied` warnings (LNX-DET-003).
    pub warnings: Vec<String>,
    /// Lines for stderr at startup.
    pub stderr: Vec<String>,
}

/// The requirement named in the abort message.
pub const REQUIREMENT: &str = "Linux ≥ 5.13 with Landlock enabled; Yama ptrace_scope ≤ 1";

/// Decide which layers apply, or abort.
// @spec LNX-DET-002, LNX-DET-003, LNX-UNSAFE-001, LNX-UNSAFE-002
pub fn check(f: &Features, unsafe_no_kernel_sandbox: bool) -> Result<Layers, SandboxError> {
    let mut missing: Vec<String> = vec![];
    match f.landlock {
        Ok(_) => {}
        Err(LandlockMissing::NotCompiled) => {
            missing.push("Landlock (not compiled into this kernel)".into())
        }
        Err(LandlockMissing::NotEnabled) => {
            missing.push("Landlock (compiled in but not in the active LSM list)".into())
        }
    }
    if !f.seccomp_notify {
        missing.push("seccomp user notification".into());
    }
    for (ok, name) in [
        (f.pidfd_open, "pidfd_open"),
        (f.pidfd_getfd, "pidfd_getfd"),
        (f.openat2, "openat2"),
    ] {
        if !ok {
            missing.push(name.into());
        }
    }
    let ptrace_ok = f.ptrace_scope.is_none_or(|s| s <= 1);
    if let Some(s) = f.ptrace_scope.filter(|_| !ptrace_ok) {
        missing.push(format!("Yama ptrace_scope ≤ 1 (it is {s})"));
    }
    if !missing.is_empty() && !unsafe_no_kernel_sandbox {
        return Err(SandboxError {
            spec: "LNX-DET-002",
            message: format!(
                "this kernel ({}) lacks: {}. muzzle requires {REQUIREMENT}. To run with only the layers available, pass --unsafe-no-kernel-sandbox",
                f.kernel,
                missing.join(", ")
            ),
        });
    }
    let mut l = Layers {
        seccomp: true,
        wait_killable_recv: f.wait_killable_recv,
        pidfd_thread: f.pidfd_thread,
        ..Default::default()
    };
    l.landlock_abi = f.landlock.ok();
    if l.landlock_abi.is_none() {
        l.lost
            .push("filesystem confinement (Landlock unavailable)".into());
    }
    // Supervision needs user notification, pidfds to reach the caller's sockets, openat2 for
    // unix paths, and ptrace access for pidfd_getfd.
    l.notify = f.seccomp_notify && f.pidfd_open && f.pidfd_getfd && f.openat2 && ptrace_ok;
    if !l.notify {
        l.lost
            .push("connect/bind/listen supervision: egress is advisory only".into());
        if l.landlock_abi.is_none_or(|a| a < 6) {
            l.lost.push("signal isolation".into());
        }
    }
    if l.landlock_abi == Some(1) {
        let w = "Landlock ABI 1: on this kernel, a rename or hard link across directories fails with EXDEV";
        l.warnings.push(w.into());
        l.stderr.push(format!("muzzle: warning: {w}"));
    }
    Ok(l)
}
