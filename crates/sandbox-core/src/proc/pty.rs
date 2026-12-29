//! The pty relay (PROC-PTY): a supervisor-owned pty, raw-mode relay, window-size propagation,
//! terminal restoration on every exit path, and the pause/overlay/resume hook GATE uses.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use super::vt::{DecModes, VtParser};

/// Maximum agent output buffered while paused.
pub const PAUSE_BUFFER: usize = 1 << 20;
/// How long pause waits for a VT ground-state boundary before writing `CAN`.
pub const PAUSE_BOUNDARY_WAIT: Duration = Duration::from_millis(100);
/// How long output is drained after the agent is reaped.
pub const DRAIN_AFTER_REAP: Duration = Duration::from_millis(200);

pub struct Pty {
    pub master: OwnedFd,
    pub slave: OwnedFd,
    pub slave_path: PathBuf,
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cloexec(fd: RawFd) {
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
}

/// Open a pty. With `terminal`, copy its termios and window size to the slave.
pub fn open_pty(terminal: Option<RawFd>) -> io::Result<Pty> {
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let (tp, wp) = match terminal {
        Some(fd) => {
            cvt(unsafe { libc::tcgetattr(fd, &mut t) })?;
            cvt(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) })?;
            (&t as *const libc::termios, &ws as *const libc::winsize)
        }
        None => (std::ptr::null(), std::ptr::null()),
    };
    let (mut m, mut s) = (0, 0);
    // openpty writes the slave's name; buffers of this size are what every libc expects.
    let mut name = [0 as libc::c_char; 128];
    cvt(unsafe {
        libc::openpty(
            &mut m,
            &mut s,
            name.as_mut_ptr(),
            tp as *mut _,
            wp as *mut _,
        )
    })?;
    cloexec(m);
    cloexec(s);
    let master = unsafe { OwnedFd::from_raw_fd(m) };
    let slave = unsafe { OwnedFd::from_raw_fd(s) };
    let slave_path = PathBuf::from(
        unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    );
    Ok(Pty {
        master,
        slave,
        slave_path,
    })
}

/// Whether the calling process is in `fd`'s terminal foreground process group.
pub fn in_foreground(fd: RawFd) -> bool {
    let fg = unsafe { libc::tcgetpgrp(fd) };
    fg >= 0 && fg == unsafe { libc::getpgrp() }
}

/// Whether to run the agent on a pty: interactive and in the foreground at start.
// @spec PROC-PTY-001, PROC-PTY-002
pub fn use_pty(interactive: bool, foreground: bool) -> bool {
    interactive && foreground
}

// The registered terminal for async-signal-safe restoration.
static SAVED_FD: AtomicI32 = AtomicI32::new(-1);
static SAVED_VALID: AtomicBool = AtomicBool::new(false);
static mut SAVED: std::mem::MaybeUninit<libc::termios> = std::mem::MaybeUninit::uninit();

/// Saved terminal attributes, restored on drop, on panic, and (through
/// [`restore_terminal_now`]) from the shutdown-signal paths.
pub struct TerminalGuard {
    fd: RawFd,
    saved: libc::termios,
    raw: libc::termios,
}

impl TerminalGuard {
    /// Save `fd`'s attributes, register them for restoration, and enter raw mode.
    // @spec PROC-PTY-006
    pub fn enter_raw(fd: RawFd) -> io::Result<TerminalGuard> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        cvt(unsafe { libc::tcgetattr(fd, &mut saved) })?;
        let mut raw = saved;
        unsafe { libc::cfmakeraw(&mut raw) };
        SAVED_VALID.store(false, Ordering::SeqCst);
        unsafe { (*std::ptr::addr_of_mut!(SAVED)).write(saved) };
        SAVED_FD.store(fd, Ordering::SeqCst);
        SAVED_VALID.store(true, Ordering::SeqCst);
        cvt(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) })?;
        Ok(TerminalGuard { fd, saved, raw })
    }
    /// Restore the saved attributes (raw mode can be re-entered with [`Self::reenter_raw`]).
    pub fn restore(&self) {
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
    }
    pub fn reenter_raw(&self) -> io::Result<()> {
        cvt(unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.raw) }).map(|_| ())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
        if SAVED_FD.load(Ordering::SeqCst) == self.fd {
            SAVED_VALID.store(false, Ordering::SeqCst);
            SAVED_FD.store(-1, Ordering::SeqCst);
        }
    }
}

/// Restore the registered terminal attributes. Async-signal-safe.
pub fn restore_terminal_now() {
    let fd = SAVED_FD.load(Ordering::SeqCst);
    if fd >= 0 && SAVED_VALID.load(Ordering::SeqCst) {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, (*std::ptr::addr_of!(SAVED)).as_ptr()) };
    }
}

/// What one relay iteration observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayEvent {
    /// Data was moved, or nothing happened before the timeout.
    Progress,
    /// The developer's input reached end-of-file.
    InputEof,
    /// Reading the master returned `EIO` or end-of-file.
    Hangup,
}

/// Result of [`Relay::pause_output`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paused {
    /// `CAN` was written because no ground-state boundary came within 100 ms.
    pub cancelled: bool,
}

pub struct Relay {
    input: RawFd,
    output: RawFd,
    master: OwnedFd,
    parser: VtParser,
    paused: bool,
    buf: Vec<u8>,
    forwarding: bool,
    hung_up: bool,
}

fn write_all(fd: RawFd, mut b: &[u8]) -> io::Result<()> {
    while !b.is_empty() {
        let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        b = &b[n as usize..];
    }
    Ok(())
}

enum Read {
    Data(usize),
    Eof,
    WouldBlock,
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<Read> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n > 0 {
        return Ok(Read::Data(n as usize));
    }
    if n == 0 {
        return Ok(Read::Eof);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EIO) => Ok(Read::Eof),
        Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(Read::WouldBlock),
        _ => Err(e),
    }
}

/// Poll `fds` for readability; returns which are readable (or hung up).
fn poll_in(fds: &[RawFd], timeout: Duration) -> io::Result<Vec<bool>> {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let r = unsafe {
        libc::poll(
            p.as_mut_ptr(),
            p.len() as libc::nfds_t,
            timeout.as_millis().min(i32::MAX as u128) as i32,
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(vec![false; fds.len()]);
        }
        return Err(e);
    }
    Ok(p.iter()
        .map(|x| x.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
        .collect())
}

const CHUNK: usize = 64 * 1024;

impl Relay {
    /// Relay between the developer's terminal (`input`, `output`) and the pty `master`.
    pub fn new(input: RawFd, output: RawFd, master: OwnedFd) -> Relay {
        Relay {
            input,
            output,
            master,
            parser: VtParser::new(),
            paused: false,
            buf: vec![],
            forwarding: true,
            hung_up: false,
        }
    }
    /// The master descriptor.
    pub fn master(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    fn emit(&mut self, b: &[u8]) -> io::Result<()> {
        self.parser.feed(b);
        if self.forwarding {
            write_all(self.output, b)
        } else {
            Ok(())
        }
    }

    /// Wait up to `timeout` and move whatever data is ready in both directions.
    // @spec PROC-PTY-004
    pub fn pump(&mut self, timeout: Duration) -> io::Result<RelayEvent> {
        self.pump_with(timeout, &[])
    }

    /// [`Relay::pump`] that also returns as soon as any of `extra` turns readable, without
    /// reading it, so the caller can wait on its own event sources alongside the relay.
    pub fn pump_with(&mut self, timeout: Duration, extra: &[RawFd]) -> io::Result<RelayEvent> {
        if self.hung_up {
            return Ok(RelayEvent::Hangup);
        }
        let read_master = !self.paused || self.buf.len() < PAUSE_BUFFER;
        let read_input = !self.paused;
        let mut fds = vec![];
        if read_master {
            fds.push(self.master());
        }
        if read_input {
            fds.push(self.input);
        }
        if fds.is_empty() && extra.is_empty() {
            std::thread::sleep(timeout);
            return Ok(RelayEvent::Progress);
        }
        fds.extend_from_slice(extra);
        let ready = poll_in(&fds, timeout)?;
        let mut i = 0;
        if read_master {
            if ready[i] {
                let mut b = vec![0u8; CHUNK];
                let cap = if self.paused {
                    (PAUSE_BUFFER - self.buf.len()).min(CHUNK)
                } else {
                    CHUNK
                };
                match read_fd(self.master(), &mut b[..cap])? {
                    Read::Data(n) => {
                        if self.paused {
                            self.buf.extend_from_slice(&b[..n]);
                        } else {
                            self.emit(&b[..n])?;
                        }
                    }
                    Read::Eof => {
                        self.hung_up = true;
                        return Ok(RelayEvent::Hangup);
                    }
                    Read::WouldBlock => {}
                }
            }
            i += 1;
        }
        if read_input && ready[i] {
            let mut b = [0u8; 4096];
            match read_fd(self.input, &mut b)? {
                Read::Data(n) => write_all(self.master(), &b[..n])?,
                Read::Eof => return Ok(RelayEvent::InputEof),
                Read::WouldBlock => {}
            }
        }
        Ok(RelayEvent::Progress)
    }

    /// Copy the window size of `from` (the developer's terminal) to the pty.
    pub fn propagate_winsize(&mut self, from: RawFd) -> io::Result<()> {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        cvt(unsafe { libc::ioctl(from, libc::TIOCGWINSZ, &mut ws) })?;
        cvt(unsafe { libc::ioctl(self.master(), libc::TIOCSWINSZ, &ws) })?;
        Ok(())
    }

    // @spec PROC-PTY-003
    pub fn pause_output(&mut self) -> io::Result<Paused> {
        if self.paused {
            return Ok(Paused { cancelled: false });
        }
        let deadline = Instant::now() + PAUSE_BOUNDARY_WAIT;
        while !self.parser.in_ground() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // Abort the open sequence on the developer's terminal.
                self.emit(&[0x18])?;
                self.paused = true;
                return Ok(Paused { cancelled: true });
            }
            if !poll_in(&[self.master()], left)?[0] {
                continue;
            }
            let mut b = vec![0u8; CHUNK];
            match read_fd(self.master(), &mut b)? {
                Read::Data(n) => {
                    let chunk = &b[..n];
                    match self.parser.first_boundary(chunk) {
                        Some(k) => {
                            let (head, tail) = chunk.split_at(k);
                            self.emit(head)?;
                            self.buf.extend_from_slice(tail);
                        }
                        None => self.emit(chunk)?,
                    }
                }
                Read::Eof => {
                    self.hung_up = true;
                    break;
                }
                Read::WouldBlock => {}
            }
        }
        self.paused = true;
        Ok(Paused { cancelled: false })
    }
    /// While paused: read developer input meant for the overlay.
    pub fn overlay_read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if !poll_in(&[self.input], timeout)?[0] {
            return Ok(0);
        }
        match read_fd(self.input, buf)? {
            Read::Data(n) => Ok(n),
            _ => Ok(0),
        }
    }
    /// While paused: write overlay output to the developer's terminal.
    pub fn overlay_write(&mut self, bytes: &[u8]) -> io::Result<()> {
        write_all(self.output, bytes)
    }
    pub fn resume(&mut self) -> io::Result<()> {
        let b = std::mem::take(&mut self.buf);
        self.paused = false;
        self.emit(&b)
    }
    /// Bytes buffered while paused.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
    // @spec PROC-PTY-008
    pub fn modes(&self) -> DecModes {
        self.parser.modes()
    }
    /// After the agent is reaped: keep relaying until hang-up or [`DRAIN_AFTER_REAP`].
    // @spec PROC-PTY-005
    pub fn drain_after_reap(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + DRAIN_AFTER_REAP;
        if self.paused {
            self.resume()?;
        }
        while !self.hung_up {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if !poll_in(&[self.master()], left)?[0] {
                continue;
            }
            let mut b = vec![0u8; CHUNK];
            match read_fd(self.master(), &mut b)? {
                Read::Data(n) => self.emit(&b[..n])?,
                Read::Eof => self.hung_up = true,
                Read::WouldBlock => {}
            }
        }
        Ok(())
    }
    /// Stop forwarding agent output to the developer (shutdown); output is discarded.
    pub fn stop_forwarding(&mut self) {
        self.forwarding = false;
    }
}
