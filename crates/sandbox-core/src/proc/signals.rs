//! Supervisor signal state (PROC-SPAWN-001, PROC-SIG) and the signal decision table.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

/// Signals the supervisor blocks before creating any thread and receives synchronously.
pub const SUPERVISOR_SIGNALS: [libc::c_int; 8] = [
    libc::SIGCHLD,
    libc::SIGTERM,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGTSTP,
    libc::SIGCONT,
    libc::SIGWINCH,
];

fn sigset() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in SUPERVISOR_SIGNALS {
            libc::sigaddset(&mut set, s);
        }
        set
    }
}

/// Block [`SUPERVISOR_SIGNALS`] in the calling thread's mask and ignore `SIGPIPE`. Must run
/// before any thread exists, so every thread inherits the mask.
// @spec PROC-SPAWN-001, PROC-SIG-003
pub fn block_supervisor_signals() -> io::Result<()> {
    let set = sigset();
    let r = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives the blocked supervisor signals synchronously (`signalfd` on Linux, `kqueue`
/// `EVFILT_SIGNAL` on macOS). It also wakes on its [`Waker`] and, on macOS, on descriptors
/// added with [`SignalWaiter::watch_fd`], so a supervise loop can block until something happens.
pub struct SignalWaiter {
    fd: OwnedFd,
    wake_r: OwnedFd,
    wake_w: Arc<OwnedFd>,
}

/// Wakes a [`SignalWaiter`] from another thread: its next (or current) wait returns at once.
#[derive(Clone)]
pub struct Waker(Arc<OwnedFd>);

impl Waker {
    pub fn wake(&self) {
        // A full pipe already holds a pending wake-up.
        let _ = unsafe { libc::write(self.0.as_raw_fd(), b"w".as_ptr().cast(), 1) };
    }
}

fn wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut p = [0; 2];
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in p {
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        }
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

impl SignalWaiter {
    pub fn new() -> io::Result<SignalWaiter> {
        #[cfg(target_os = "linux")]
        {
            let set = sigset();
            let fd = unsafe { libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let (wake_r, wake_w) = wake_pipe()?;
            Ok(SignalWaiter {
                fd,
                wake_r,
                wake_w: Arc::new(wake_w),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let kq = unsafe { libc::kqueue() };
            if kq < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(kq) };
            unsafe { libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC) };
            let (wake_r, wake_w) = wake_pipe()?;
            let mut changes: Vec<libc::kevent> = SUPERVISOR_SIGNALS
                .iter()
                .map(|s| libc::kevent {
                    ident: *s as usize,
                    filter: libc::EVFILT_SIGNAL,
                    flags: libc::EV_ADD,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                })
                .collect();
            changes.push(read_filter(wake_r.as_raw_fd()));
            let r = unsafe {
                libc::kevent(
                    kq,
                    changes.as_ptr(),
                    changes.len() as i32,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(SignalWaiter {
                fd,
                wake_r,
                wake_w: Arc::new(wake_w),
            })
        }
    }
    /// A handle other threads use to cut the current or next wait short.
    pub fn waker(&self) -> Waker {
        Waker(self.wake_w.clone())
    }
    /// Also wake when `fd` turns readable (macOS: another kqueue, such as the tracker's).
    #[cfg(target_os = "macos")]
    pub fn watch_fd(&self, fd: RawFd) -> io::Result<()> {
        let ch = read_filter(fd);
        let r =
            unsafe { libc::kevent(self.fd(), &ch, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn drain_wake(&self) {
        let mut b = [0u8; 64];
        while unsafe { libc::read(self.wake_r.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) } > 0 {}
    }
    /// The signal descriptor (macOS: the kqueue, which also reports wake-ups and watched
    /// descriptors), to poll for readability.
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    /// Every descriptor that ends a wait: poll these alongside others to wait for either.
    pub fn poll_fds(&self) -> Vec<RawFd> {
        #[cfg(target_os = "linux")]
        return vec![self.fd(), self.wake_r.as_raw_fd()];
        #[cfg(target_os = "macos")]
        return vec![self.fd()];
    }
    /// The next pending supervisor signal, waiting at most `timeout`. Returns `None` on timeout
    /// and also, early, when woken ([`Waker`]) or when a watched descriptor turns readable.
    pub fn next(&mut self, timeout: Duration) -> io::Result<Option<libc::c_int>> {
        #[cfg(target_os = "linux")]
        {
            let mut p = [
                libc::pollfd {
                    fd: self.fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake_r.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let r = unsafe {
                libc::poll(
                    p.as_mut_ptr(),
                    2,
                    timeout.as_millis().min(i32::MAX as u128) as i32,
                )
            };
            if r < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::Interrupted {
                    Ok(None)
                } else {
                    Err(e)
                };
            }
            if r == 0 {
                return Ok(None);
            }
            if p[1].revents != 0 {
                self.drain_wake();
            }
            if p[0].revents == 0 {
                return Ok(None);
            }
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let n = unsafe {
                libc::read(
                    self.fd(),
                    (&mut info as *mut libc::signalfd_siginfo).cast(),
                    std::mem::size_of_val(&info),
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::WouldBlock {
                    Ok(None)
                } else {
                    Err(e)
                };
            }
            Ok(Some(info.ssi_signo as libc::c_int))
        }
        #[cfg(target_os = "macos")]
        {
            let ts = libc::timespec {
                tv_sec: timeout.as_secs() as libc::time_t,
                tv_nsec: timeout.subsec_nanos() as libc::c_long,
            };
            let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::kevent(self.fd(), std::ptr::null(), 0, &mut ev, 1, &ts) };
            if r < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::Interrupted {
                    Ok(None)
                } else {
                    Err(e)
                };
            }
            if r == 0 {
                return Ok(None);
            }
            if ev.filter != libc::EVFILT_SIGNAL {
                if ev.ident as RawFd == self.wake_r.as_raw_fd() {
                    self.drain_wake();
                }
                return Ok(None);
            }
            let sig = ev.ident as libc::c_int;
            // The signal stays pending while blocked; consume it so it isn't delivered later.
            unsafe {
                let mut pending: libc::sigset_t = std::mem::zeroed();
                libc::sigpending(&mut pending);
                if libc::sigismember(&pending, sig) == 1 {
                    let mut one: libc::sigset_t = std::mem::zeroed();
                    libc::sigemptyset(&mut one);
                    libc::sigaddset(&mut one, sig);
                    let mut got = 0;
                    libc::sigwait(&one, &mut got);
                }
            }
            Ok(Some(sig))
        }
    }
}

#[cfg(target_os = "macos")]
fn read_filter(fd: RawFd) -> libc::kevent {
    libc::kevent {
        ident: fd as usize,
        filter: libc::EVFILT_READ,
        flags: libc::EV_ADD,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}

/// What the supervisor does with a signal it receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalAction {
    /// Forward to the agent's process group.
    Forward,
    /// Forward to the agent's process group and begin shutdown.
    ForwardAndShutdown,
    /// Restore the terminal, forward `SIGTSTP` to the group, stop muzzle (interactive).
    Suspend,
    /// Re-enter raw mode, reapply the window size, forward `SIGCONT` (interactive).
    Resume,
    /// Forward and stop muzzle alongside (non-interactive `SIGTSTP`).
    ForwardAndStop,
    /// Propagate the window size to the pty.
    Resize,
    /// Reap children.
    Reap,
    /// Nothing.
    Ignore,
}

/// The decision table for signals delivered to muzzle.
// @spec PROC-SIG-001, PROC-SIG-002, PROC-PTY-007
pub fn signal_action(sig: libc::c_int, interactive: bool) -> SignalAction {
    match sig {
        libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT => SignalAction::ForwardAndShutdown,
        libc::SIGINT => SignalAction::Forward,
        libc::SIGCHLD => SignalAction::Reap,
        libc::SIGTSTP if interactive => SignalAction::Suspend,
        libc::SIGTSTP => SignalAction::ForwardAndStop,
        libc::SIGCONT if interactive => SignalAction::Resume,
        libc::SIGCONT => SignalAction::Forward,
        libc::SIGWINCH if interactive => SignalAction::Resize,
        _ => SignalAction::Ignore,
    }
}
