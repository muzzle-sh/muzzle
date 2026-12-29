//! `muzzle run --detach` (DASH-DET-001..003, CLI-CMD-008, PROC-PTY-009..011): the calling
//! process's launch of the supervisor and its wait for the report, the supervisor's report, and
//! the supervisor-owned pty that attaches reach (its screen model, input, and the gate's
//! overlay on the attached terminal).
//!
//! The report is one pipe from the supervisor to the caller: a first line `ok\t<id>\t<name>` or
//! `fail\t<code>`, then the text the caller prints to its stderr (the startup line, notices,
//! an abort's reason), then EOF.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sandbox_core::dash::proto::{HistRange, History};
use sandbox_core::dash::screen::Screen;
use sandbox_core::gate::engine::{Gate, Overlay};
use sandbox_core::policy::EnvSnapshot;

use crate::args::RunArgs;
use crate::control::{AttachPort, Fed};
use crate::dashlink::DashLink;

/// How long the caller waits for the supervisor's report (DASH-DET-002).
pub const REPORT_TIMEOUT: Duration = Duration::from_secs(30);
/// The pty's size without a calling terminal (PROC-PTY-009).
pub const DEFAULT_SIZE: (u16, u16) = (120, 40);
/// Agent output held while the gate's overlay is up; past it the master isn't read until the
/// overlay closes.
const HOLD_MAX: usize = 1 << 20;

/// Whether `fd` is open for writing (CLI-CMD-008).
pub fn writable_fd(fd: i32) -> bool {
    // SAFETY: F_GETFL only inspects the descriptor.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    fl >= 0 && matches!(fl & libc::O_ACCMODE, libc::O_WRONLY | libc::O_RDWR)
}

/// The calling terminal's size, if any of stdin, stdout, stderr is one.
pub fn caller_size() -> Option<(u16, u16)> {
    for fd in 0..3 {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: TIOCGWINSZ fills `ws`.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return Some((ws.ws_col, ws.ws_row));
        }
    }
    None
}

/// The supervisor's arguments: the same options, `--trust-policy` pinned to the accepted
/// project policy, and the report fd and size (DASH-DET-001).
pub fn supervisor_args(args: &RunArgs, pin: Option<[u8; 32]>, fd: i32) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["run".into(), "--detach".into()];
    a.push(format!("--supervisor-fd={fd}").into());
    if let Some((c, r)) = args.pty_size.or_else(caller_size) {
        a.push(format!("--pty-size={c}x{r}").into());
    }
    if args.unsafe_no_kernel_sandbox {
        a.push("--unsafe-no-kernel-sandbox".into());
    }
    if let Some(p) = &args.preset {
        a.push("--preset".into());
        a.push(p.into());
    }
    if let Some(h) = pin {
        a.push("--trust-policy".into());
        a.push(hex::encode(h).into());
    }
    if args.quiet {
        a.push("--quiet".into());
    }
    if let Some(n) = &args.name {
        a.push("--name".into());
        a.push(n.into());
    }
    if let Some(d) = &args.desc {
        a.push("--desc".into());
        a.push(d.into());
    }
    a.push("--".into());
    a.extend(args.command.iter().cloned());
    a
}

/// The calling process's part after its pre-spawn checks passed: start the supervisor, wait
/// for its report, print it, and return the exit code (DASH-DET-001, -002, CLI-EXIT-004).
// @spec DASH-DET-001, DASH-DET-002, CLI-EXIT-004, CLI-CMD-008
pub fn launch(
    args: &RunArgs,
    pin: Option<[u8; 32]>,
    env: &EnvSnapshot,
    cwd: &Path,
    eprint: &dyn Fn(&str),
) -> i32 {
    let mut p = [0i32; 2];
    // SAFETY: pipe fills two descriptors.
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        eprint(&format!(
            "muzzle: cannot start the detached session: {}\n",
            std::io::Error::last_os_error()
        ));
        return crate::exit::PRESPAWN;
    }
    // SAFETY: both were just created.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
    // Both ends close on exec: only the copy made at fd 3 reaches the supervisor, so the
    // caller sees EOF once the supervisor has reported.
    // SAFETY: F_SETFD on our own descriptors.
    unsafe {
        libc::fcntl(r.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(w.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    // The report fd is the caller's alone: a supervisor holding it would keep its reader from
    // seeing EOF.
    if let Some(fd) = args.report_fd {
        // SAFETY: as above.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    const FD: RawFd = 3;
    let wfd = w.as_raw_fd();
    let exe = std::env::current_exe().unwrap_or_else(|_| "muzzle".into());
    let mut cmd = std::process::Command::new(exe);
    cmd.args(supervisor_args(args, pin, FD))
        .env_clear()
        .envs(env.0.iter())
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: async-signal-safe calls only, between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if wfd == FD {
                libc::fcntl(FD, libc::F_SETFD, 0);
            } else if libc::dup2(wfd, FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Nothing else the caller holds outlives it in the supervisor: a reader of one of
            // its pipes would otherwise wait for the session to end.
            let top = libc::getdtablesize().clamp(4, 4096);
            for fd in FD + 1..top {
                libc::close(fd);
            }
            Ok(())
        });
    }
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprint(&format!("muzzle: cannot start the detached session: {e}\n"));
            return crate::exit::PRESPAWN;
        }
    };
    drop(w);
    let pid = child.id() as i32;
    // The supervisor is never waited for: it outlives this process.
    std::mem::forget(child);
    let report = read_report(r, REPORT_TIMEOUT);
    let Some((head, text)) = report else {
        // SAFETY: the supervisor leads its own process group.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        eprint(
            "muzzle: the detached session didn't start: its supervisor exited or sent no report within 30 s\n",
        );
        return crate::exit::PRESPAWN;
    };
    eprint(&text);
    let parts: Vec<&str> = head.splitn(3, '\t').collect();
    match parts.as_slice() {
        ["ok", id, name] => {
            eprint(&format!("attach: muzzle attach {name}\n"));
            if let Some(fd) = args.report_fd {
                // SAFETY: checked open for writing at the start; ours to close now.
                let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
                let _ = f.write_all(format!("{id}\n").as_bytes());
            }
            0
        }
        ["fail", code, ..] => code.parse().unwrap_or(crate::exit::PRESPAWN),
        _ => {
            // SAFETY: as above.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            eprint("muzzle: the detached session's supervisor sent a report muzzle can't read\n");
            crate::exit::PRESPAWN
        }
    }
}

/// The first line and the rest, or `None` on EOF before a line or after `limit`.
fn read_report(r: OwnedFd, limit: Duration) -> Option<(String, String)> {
    let deadline = Instant::now() + limit;
    let mut f = std::fs::File::from(r);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let mut pfd = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd.
        let n = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(1000) as i32) };
        if n == 0 {
            continue;
        }
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, rest) = text.split_once('\n')?;
    Some((head.to_string(), rest.to_string()))
}

/// The supervisor's side of the report, once per process.
struct Reporter {
    fd: Mutex<Option<std::fs::File>>,
    /// What the session wrote to stderr before the report: sent with it, then discarded.
    text: Arc<Mutex<Option<Vec<u8>>>>,
}

static REPORTER: OnceLock<Reporter> = OnceLock::new();

/// The supervisor's stderr: kept for the report until it is sent, then dropped (DASH-DET-003).
pub struct Capture(Arc<Mutex<Option<Vec<u8>>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if let Some(t) = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            t.extend_from_slice(b);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Become the supervisor: take the report fd (close-on-exec from here) and return the stderr
/// to use.
pub fn supervise(fd: i32) -> Capture {
    // SAFETY: F_SETFD on the inherited descriptor.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    let file = writable_fd(fd).then(|| unsafe { std::fs::File::from_raw_fd(fd) });
    let text = Arc::new(Mutex::new(Some(Vec::new())));
    let _ = REPORTER.set(Reporter {
        fd: Mutex::new(file),
        text: text.clone(),
    });
    Capture(text)
}

fn send(head: &str) {
    let Some(r) = REPORTER.get() else { return };
    let Some(mut f) = r.fd.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    let text = r
        .text
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_default();
    let mut b = format!("{head}\n").into_bytes();
    b.extend(text);
    let _ = f.write_all(&b);
}

/// The agent has spawned (DASH-DET-002).
pub fn report_spawned(id: &str, name: &str) {
    let name = name.replace(['\t', '\n'], " ");
    send(&format!("ok\t{id}\t{name}"));
}

/// The session returned without spawning: an abort or an exec failure.
pub fn report_end(code: i32) {
    send(&format!("fail\t{code}"));
}

/// What a gate overlay call needs from the detached pty.
#[derive(Default)]
struct Held {
    /// The overlay is up: agent output waits here.
    open: bool,
    bytes: Vec<u8>,
}

/// A detached session's pty as attaches and the gate reach it (DASH-ATT-001..006,
/// PROC-PTY-009..011).
pub struct DetachedPty {
    master: OwnedFd,
    screen: Mutex<Screen>,
    dash: Arc<DashLink>,
    gate: OnceLock<Arc<Gate>>,
    input: Mutex<Sender<Vec<u8>>>,
    held: Mutex<Held>,
    keys_tx: Mutex<Sender<Vec<u8>>>,
    keys_rx: Mutex<Receiver<Vec<u8>>>,
}

fn set_size(fd: RawFd, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads `ws`; the kernel signals the slave's foreground group.
    unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
}

impl DetachedPty {
    /// `master` is the pty's master, already sized `size`.
    // The output thread reads until the last slave fd closes, through shutdown too.
    // @spec PROC-PTY-009, PROC-PTY-010, PROC-PTY-011, PROC-STOP-012
    pub fn start(master: OwnedFd, size: (u16, u16), dash: Arc<DashLink>) -> Arc<DetachedPty> {
        set_size(master.as_raw_fd(), size.0, size.1);
        let (tx, rx) = channel::<Vec<u8>>();
        let (ktx, krx) = channel::<Vec<u8>>();
        let p = Arc::new(DetachedPty {
            master,
            screen: Mutex::new(Screen::new(size.0, size.1)),
            dash,
            gate: OnceLock::new(),
            input: Mutex::new(tx),
            held: Mutex::new(Held::default()),
            keys_tx: Mutex::new(ktx),
            keys_rx: Mutex::new(krx),
        });
        // Input goes to the master on its own thread: a full pty never blocks a connection.
        if let Ok(fd) = dup(p.master.as_raw_fd()) {
            std::thread::Builder::new()
                .name("muzzle-pty-in".into())
                .spawn(move || {
                    let mut f = std::fs::File::from(fd);
                    while let Ok(b) = rx.recv() {
                        if f.write_all(&b).is_err() {
                            break;
                        }
                    }
                })
                .ok();
        }
        if let Ok(fd) = dup(p.master.as_raw_fd()) {
            let w = Arc::downgrade(&p);
            std::thread::Builder::new()
                .name("muzzle-pty-out".into())
                .spawn(move || {
                    let mut f = std::fs::File::from(fd);
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let Some(p) = w.upgrade() else { break };
                        if p.held_full() {
                            drop(p);
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        drop(p);
                        match f.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => match w.upgrade() {
                                Some(p) => p.agent_output(&buf[..n]),
                                None => break,
                            },
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                            // EIO once every slave fd is closed: the agent's tree is gone.
                            Err(_) => break,
                        }
                    }
                })
                .ok();
        }
        p
    }

    pub fn set_gate(&self, g: Arc<Gate>) {
        let _ = self.gate.set(g);
    }

    fn screen(&self) -> std::sync::MutexGuard<'_, Screen> {
        self.screen.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn held_full(&self) -> bool {
        let h = self.held.lock().unwrap_or_else(|e| e.into_inner());
        h.open && h.bytes.len() >= HOLD_MAX
    }

    /// Bytes the agent wrote: the screen model and the attached terminal, in one order
    /// (DASH-ATT-006); held while the overlay is up.
    fn agent_output(&self, b: &[u8]) {
        // Held across the relay, so the overlay can't open between the check and the write.
        let mut h = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if h.open {
            h.bytes.extend_from_slice(b);
            return;
        }
        self.dash.output_fed(b, |b| fed(&mut self.screen(), b));
    }
}

/// Feed `b` to the screen model and say what it made of it, in stream order (DASH-ATT-020): the
/// bytes are cut after each `CSI 3 J` (parameter 3, leading zeros allowed), so the lines kept
/// before an erase go out before it and the ones after after it. The history is taken with
/// the bytes, attached or not, so it never queues up (DASH-ATT-018).
// @spec DASH-ATT-020
fn fed(s: &mut Screen, b: &[u8]) -> Vec<Fed> {
    let whole = s.complete(b);
    let b = whole.as_slice();
    let mut out = Vec::new();
    let mut start = 0;
    while start < b.len() {
        // A piece ends after an erase, and the erases right after it (one feed for a flood).
        let (end, erase) = match next_erase(&b[start..]) {
            Some((at, len)) => {
                let mut end = start + at + len;
                while let Some((0, n)) = next_erase(&b[end..]) {
                    end += n;
                }
                (end, end - start - at)
            }
            None => (b.len(), 0),
        };
        let piece = &b[start..end];
        s.feed(piece);
        let mut ev = s.take_history();
        // The screen model erased at the cut: the erases are the `CSI 3 J`s that end the piece.
        let erased = erase > 0 && matches!(ev.last(), Some(History::Cleared));
        while matches!(ev.last(), Some(History::Cleared)) && erased {
            ev.pop();
        }
        out.extend(ev.into_iter().map(Fed::History));
        let keep = if erased {
            piece.len() - erase
        } else {
            piece.len()
        };
        if keep > 0 {
            out.push(Fed::Out(piece[..keep].to_vec()));
        }
        if erased {
            out.push(Fed::Erase(piece[keep..].to_vec()));
        }
        start = end;
    }
    out
}

/// The first `ESC [ 0* 3 J` in `b`: where it starts and its length.
fn next_erase(b: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 4 <= b.len() {
        if b[i] == 0x1b && b[i + 1] == b'[' {
            let mut j = i + 2;
            while j < b.len() && b[j] == b'0' {
                j += 1;
            }
            if b.get(j) == Some(&b'3') && b.get(j + 1) == Some(&b'J') {
                return Some((i, j + 2 - i));
            }
        }
        i += 1;
    }
    None
}

pub fn dup(fd: RawFd) -> std::io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor or -1.
    let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: just created.
        Ok(unsafe { OwnedFd::from_raw_fd(n) })
    }
}

impl AttachPort for DetachedPty {
    fn input(&self, bytes: &[u8]) {
        // While the overlay is up, keys answer the prompt and never reach the agent.
        if self.held.lock().unwrap_or_else(|e| e.into_inner()).open {
            let _ = self
                .keys_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(bytes.to_vec());
            return;
        }
        let _ = self
            .input
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(bytes.to_vec());
    }
    fn resize(&self, cols: u16, rows: u16) {
        self.screen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resize(cols, rows);
        set_size(self.master.as_raw_fd(), cols, rows);
    }
    fn take_history(&self) -> Vec<History> {
        self.screen().take_history()
    }
    fn history_range(&self) -> HistRange {
        self.screen().history_range()
    }
    fn history_since(&self, from: u64) -> (u64, Vec<Vec<u8>>) {
        self.screen().history_since(from)
    }
    fn last_clear(&self) -> Option<u64> {
        self.screen().last_clear()
    }
    // @spec DASH-ATT-001, GATE-UI-011
    fn repaint(&self) -> Vec<u8> {
        let b = self
            .screen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .repaint();
        // A prompt that is up is drawn again over it, with a fresh guard.
        if let Some(g) = self.gate.get() {
            g.redraw();
        }
        b
    }
}

/// The gate's overlay on the attached terminal (GATE-Q-012, GATE-UI-011).
pub struct DetachedOverlay(pub Arc<DetachedPty>);

impl Overlay for DetachedOverlay {
    fn open(&self) {
        self.0.held.lock().unwrap_or_else(|e| e.into_inner()).open = true;
        // Discard keys typed before the prompt was drawn.
        let rx = self.0.keys_rx.lock().unwrap_or_else(|e| e.into_inner());
        while rx.try_recv().is_ok() {}
    }
    fn write(&self, bytes: &[u8]) {
        self.0.dash.output(bytes);
    }
    fn read(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.0
            .keys_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recv_timeout(timeout)
            .ok()
    }
    fn close(&self) {
        // What was under the box comes back from the model; then what the agent wrote meanwhile.
        let paint = self
            .0
            .screen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .repaint();
        self.0.dash.output(&paint);
        let held = {
            let mut h = self.0.held.lock().unwrap_or_else(|e| e.into_inner());
            h.open = false;
            std::mem::take(&mut h.bytes)
        };
        if !held.is_empty() {
            self.0.agent_output(&held);
        }
    }
    fn nudge(&self) {}
    fn full_screen(&self) -> bool {
        true
    }
}
