//! `muzzle dash` (DASH-UI): the terminal client over every live session's control socket.

pub mod attach;
pub mod client;
pub mod discover;
pub mod model;
pub mod render;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use sandbox_core::dash::proto::{self, ClientMsg, ServerMsg};
use sandbox_core::dash::registry;

use discover::{RESCAN, Retry};
use model::{Input, Model, Out};
use render::TerminalGuard;

/// The one-line refusal inside a session (DASH-UI-001).
pub const INSIDE: &str =
    "muzzle: dash can't run inside a muzzle session; start it from an ordinary terminal";

/// Redraw at least this often, for ages and countdowns.
const TICK: Duration = Duration::from_secs(1);

enum Ev {
    Bytes(Option<Vec<u8>>),
    /// A message on the attach connection of attach number `.0`; `None` when it closed.
    Att(u64, Option<Box<ServerMsg>>),
    Msg(String, u64, Box<ServerMsg>),
    Closed(String, u64),
    Signal,
    Resize,
}

/// Run the dash in this terminal; the exit code.
// @spec DASH-UI-001, DASH-UI-008
pub fn main(state_dir: &Path, config_dir: &Path, inside_session: bool) -> i32 {
    if inside_session {
        eprintln!("{INSIDE}");
        return 2;
    }
    let token = match sandbox_core::dash::token::create_or_read(state_dir) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("muzzle: dash: can't read the dash token: {e}");
            return 1;
        }
    };
    // Entries a crashed session left behind (DASH-REG-006).
    for d in registry::run_dirs_for_dash(state_dir) {
        registry::sweep_stale(&d);
    }
    let (tx, rx) = mpsc::channel::<Ev>();
    let raw = match RawMode::enter() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("muzzle: dash needs a terminal: {e}");
            return 1;
        }
    };
    signals(tx.clone());
    let pause = std::sync::Arc::new(client::Pause::default());
    let t = tx.clone();
    client::stdin_bytes(pause.clone(), move |b| t.send(Ev::Bytes(b)).is_ok());
    let code = {
        let guard = TerminalGuard::enter(std::io::stdout());
        let ctx = Ctx {
            state_dir,
            token: &token,
            key: client::detach_key(config_dir),
            pause,
            raw: &raw,
        };
        run(&ctx, tx, rx, guard)
    };
    drop(raw);
    code
}

/// What the loop needs besides its state.
struct Ctx<'a> {
    state_dir: &'a Path,
    token: &'a [u8],
    key: (attach::DetachKey, Option<String>),
    pause: std::sync::Arc<client::Pause>,
    raw: &'a RawMode,
}

/// Leave the alternate screen for another program or an attach.
const LEAVE: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";
const ENTER: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[2J";

/// Run `muzzle run --detach --report-fd 3 …` on this terminal (DASH-DET-005): the session ID
/// it reported, or its exit code.
// @spec DASH-DET-005
fn start_session(ctx: &Ctx, req: &model::StartReq) -> Result<String, i32> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    let mut p = [0i32; 2];
    // SAFETY: pipe fills two descriptors.
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return Err(crate::exit::PRESPAWN);
    }
    // SAFETY: both just created; close-on-exec so only fd 3 reaches the child.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
    unsafe {
        libc::fcntl(r.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(w.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "muzzle".into());
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["run", "--detach", "--report-fd", "3"]);
    if let Some(n) = &req.name {
        cmd.args(["--name", n]);
    }
    if let Some(d) = &req.desc {
        cmd.args(["--desc", d]);
    }
    cmd.arg("--").args(&req.words).current_dir(&req.dir);
    let wfd = w.as_raw_fd();
    // SAFETY: dup2 only, between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(wfd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let _ = std::io::stdout().write_all(LEAVE);
    let _ = std::io::stdout().flush();
    ctx.pause.hold();
    ctx.raw.suspend();
    let status = cmd.status();
    drop(w);
    ctx.raw.resume();
    ctx.pause.release();
    let _ = std::io::stdout().write_all(ENTER);
    let _ = std::io::stdout().flush();
    let code = match status {
        Ok(s) => s
            .code()
            .unwrap_or(128 + std::os::unix::process::ExitStatusExt::signal(&s).unwrap_or(0)),
        Err(_) => return Err(crate::exit::PRESPAWN),
    };
    if code != 0 {
        return Err(code);
    }
    let mut id = String::new();
    let _ = std::fs::File::from(r).read_to_string(&mut id);
    let id = id.trim().to_string();
    if id.is_empty() { Err(code) } else { Ok(id) }
}

/// One open connection.
struct Conn {
    stream: UnixStream,
    epoch: u64,
}

fn run(
    ctx: &Ctx,
    tx: Sender<Ev>,
    rx: Receiver<Ev>,
    mut guard: TerminalGuard<std::io::Stdout>,
) -> i32 {
    let (state_dir, token) = (ctx.state_dir, ctx.token);
    let mut m = Model::new();
    m.notice = ctx.key.1.clone();
    m.cwd = std::env::current_dir().unwrap_or_default();
    // The attach in progress (DASH-ATT-016), its number, and its raw mode.
    let mut att: Option<(client::Attachment, u64, client::Raw)> = None;
    let mut att_n = 0u64;
    // Per session ID, the history line to ask from next (DASH-ATT-023), and the session whose
    // history lines the terminal got last.
    let mut hist_next: HashMap<String, u64> = HashMap::new();
    let mut hist_last: Option<String> = None;
    let mut conns: HashMap<String, Conn> = HashMap::new();
    let mut dirs: HashMap<String, std::path::PathBuf> = HashMap::new();
    let mut retry = Retry::default();
    let mut epoch = 0u64;
    let mut last_frame: Vec<String> = vec![];
    let mut last_draw = Instant::now() - TICK;
    let mut next_scan = Instant::now();
    let mut dirty = true;
    loop {
        let now = Instant::now();
        if now >= next_scan || retry.soonest().is_some_and(|t| now >= t) {
            let found = discover::scan(state_dir);
            retry.keep_only(&found);
            for f in found {
                dirs.insert(f.id.clone(), f.dir.clone());
                if conns.contains_key(&f.id) || !retry.due(&f.id, now) {
                    continue;
                }
                epoch += 1;
                match connect(&f.dir, &f.id, token, epoch, tx.clone()) {
                    Ok(stream) => {
                        retry.connected(&f.id);
                        conns.insert(f.id.clone(), Conn { stream, epoch });
                    }
                    Err(_) => retry.failed(&f.id, now),
                }
            }
            if now >= next_scan {
                next_scan = now + RESCAN;
            }
        }
        let wake = [Some(next_scan), retry.soonest(), Some(last_draw + TICK)]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + TICK);
        let ev = match rx.recv_timeout(wake.saturating_duration_since(Instant::now())) {
            Ok(e) => Some(e),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => return 1,
        };
        let now = Instant::now();
        let mut quit = false;
        // Take every waiting event before drawing once.
        let mut evs: Vec<Ev> = ev.into_iter().collect();
        while let Ok(e) = rx.try_recv() {
            evs.push(e);
        }
        let mut outs: std::collections::VecDeque<Out> = Default::default();
        let mut att_done: Option<client::Finish> = None;
        let mut started_now = false;
        for e in evs {
            dirty = true;
            match e {
                // @spec DASH-ATT-016
                Ev::Bytes(Some(b)) if att.is_some() && att_done.is_none() => {
                    if let Some((a, _, _)) = att.as_mut()
                        && a.keys(&b)
                        && att_done.is_none()
                    {
                        att_done = Some(client::Finish::Detached("client".into(), None));
                    }
                }
                Ev::Bytes(Some(b)) => {
                    for k in keys(&b) {
                        outs.extend(m.input(k, now));
                    }
                }
                Ev::Bytes(None) => quit = true,
                Ev::Att(n, msg) => {
                    if let Some((a, an, _)) = att.as_mut()
                        && *an == n
                        && att_done.is_none()
                    {
                        att_done = a.message(msg.map(|m| *m));
                    }
                }
                Ev::Msg(id, g, msg) => {
                    if conns.get(&id).is_some_and(|c| c.epoch == g) {
                        m.message(&id, *msg, now);
                    }
                }
                Ev::Closed(id, g) => {
                    if conns.get(&id).is_some_and(|c| c.epoch == g) {
                        conns.remove(&id);
                        let live = dirs.get(&id).is_some_and(|d| registry::is_live(d, &id));
                        m.disconnected(&id, live, now);
                        if live {
                            retry.failed(&id, now);
                        } else {
                            retry.forget(&id);
                            dirs.remove(&id);
                        }
                    }
                }
                // While a started `muzzle run` had the terminal, its Ctrl-C reached the dash
                // too: not a request to quit.
                Ev::Signal if started_now => {}
                Ev::Signal => quit = true,
                Ev::Resize => {
                    last_frame.clear();
                    if let Some((a, _, _)) = att.as_mut() {
                        let (c, r) = term_size();
                        a.resize(c, r);
                    }
                }
            }
            while let Some(o) = outs.pop_front() {
                match o {
                    Out::Quit => quit = true,
                    Out::Send { session, msg } => {
                        if let Some(c) = conns.get_mut(&session) {
                            let _ = c.stream.write_all(&proto::encode_client(&msg));
                        }
                    }
                    Out::Start(req) => {
                        let r = start_session(ctx, &req);
                        started_now = true;
                        last_frame.clear();
                        next_scan = Instant::now();
                        outs.extend(m.start_finished(r));
                    }
                    // @spec DASH-ATT-016
                    Out::Attach(id) => {
                        if att.is_some() {
                            continue;
                        }
                        let dir = dirs.get(&id).cloned().or_else(|| {
                            discover::scan(state_dir)
                                .into_iter()
                                .find(|f| f.id == id)
                                .map(|f| f.dir)
                        });
                        let Some(dir) = dir else {
                            m.notice = Some("the session is gone".into());
                            continue;
                        };
                        let Some(f) = registry::read_facts(&dir, &id) else {
                            m.notice = Some("the session is gone".into());
                            continue;
                        };
                        att_n += 1;
                        let (t, n) = (tx.clone(), att_n);
                        let stream = match client::open(
                            &dir.join(format!("{id}.sock")),
                            token,
                            proto::Role::Dash,
                            move |msg| t.send(Ev::Att(n, msg.map(Box::new))).is_ok(),
                        ) {
                            Ok(s) => s,
                            Err(e) => {
                                m.notice = Some(format!("can't attach to {}: {e}", f.name));
                                continue;
                            }
                        };
                        // Off the dash's alternate screen first, so history goes into the
                        // terminal's scrollback (DASH-ATT-022).
                        let _ = guard.out.write_all(LEAVE);
                        let _ = guard.out.flush();
                        let raw = match client::Raw::enter() {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        // @spec DASH-ATT-022, DASH-ATT-023
                        let sep = (hist_last.as_deref() != Some(id.as_str()))
                            .then(|| format!("── {}·{} ──", f.name, f.sigil));
                        let a = client::Attachment::start(
                            stream,
                            (&id, &f.name, &f.sigil),
                            ctx.key.0,
                            term_size(),
                            hist_next.get(&id).copied().unwrap_or(0),
                            sep,
                        );
                        att = Some((a, att_n, raw));
                    }
                }
            }
        }
        // The attach is over: back to the list with its session selected (DASH-ATT-016).
        if let Some(fin) = att_done
            && let Some((a, _, raw)) = att.take()
        {
            hist_next.insert(a.id.clone(), a.history_next());
            if a.wrote_lines {
                hist_last = Some(a.id.clone());
            }
            let _ = guard.out.write_all(client::RESET);
            a.close();
            drop(raw);
            let _ = guard.out.write_all(ENTER);
            let _ = guard.out.flush();
            m.attach_ended(&a.id);
            match fin {
                client::Finish::Refused(msg) => {
                    m.notice = Some(format!("{} refused the attach: {msg}", a.name));
                }
                client::Finish::Gone => m.notice = Some(format!("{} is gone", a.name)),
                _ => {}
            }
            last_frame.clear();
        }
        if quit {
            if let Some((a, _, raw)) = att.take() {
                let _ = guard.out.write_all(client::RESET);
                a.close();
                drop(raw);
            }
            for c in conns.values() {
                let _ = c.stream.shutdown(std::net::Shutdown::Both);
            }
            return 0;
        }
        if let Some((a, _, _)) = att.as_mut() {
            let (w, _) = term_size();
            let status = attach::status_line(
                &a.name,
                &a.sigil,
                &m.waiting_elsewhere(&a.id),
                a.key,
                w as usize,
            );
            let _ = guard.out.write_all(&a.frame(&status));
            let _ = guard.out.flush();
            last_draw = now;
            dirty = false;
            continue;
        }
        if dirty || now >= last_draw + TICK {
            let (w, h) = term_size();
            let frame = render::lines(&m, w, h, now);
            if frame != last_frame {
                paint(&mut guard.out, &frame, &last_frame);
                last_frame = frame;
            }
            last_draw = now;
            dirty = false;
        }
    }
}

/// Paint only the lines that changed.
fn paint(out: &mut impl Write, frame: &[String], prev: &[String]) {
    let mut buf = Vec::new();
    for (i, l) in frame.iter().enumerate() {
        if prev.get(i) == Some(l) && prev.len() == frame.len() {
            continue;
        }
        let _ = write!(buf, "\x1b[{};1H{l}\x1b[0m\x1b[K", i + 1);
    }
    let _ = out.write_all(&buf);
    let _ = out.flush();
}

/// Connect, say hello and start reading (DASH-UI-002).
fn connect(
    dir: &Path,
    id: &str,
    token: &[u8],
    epoch: u64,
    tx: Sender<Ev>,
) -> std::io::Result<UnixStream> {
    let mut s = UnixStream::connect(dir.join(format!("{id}.sock")))?;
    s.write_all(&proto::encode_client(&ClientMsg::Hello {
        version: proto::VERSION,
        token: token.to_vec(),
        role: proto::Role::Dash,
    }))?;
    let r = s.try_clone()?;
    let id = id.to_string();
    std::thread::spawn(move || {
        let mut rd = BufReader::new(r.take(u64::MAX));
        let mut line = Vec::new();
        loop {
            line.clear();
            match rd
                .by_ref()
                .take(proto::MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if line.last() != Some(&b'\n') {
                break;
            }
            if let Ok(msg) = proto::parse_server(&line)
                && tx.send(Ev::Msg(id.clone(), epoch, Box::new(msg))).is_err()
            {
                return;
            }
        }
        let _ = tx.send(Ev::Closed(id, epoch));
    });
    Ok(s)
}

fn term_size() -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ fills a winsize.
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col, ws.ws_row)
    } else {
        (80, 24)
    }
}

/// Raw input mode on stdin, restored on drop (DASH-UI-008).
struct RawMode {
    saved: libc::termios,
}

impl RawMode {
    /// Cooked mode for another program on this terminal.
    fn suspend(&self) {
        // SAFETY: restores what enter saved.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.saved) };
    }
    /// The dash's mode again.
    fn resume(&self) {
        let mut t = self.saved;
        Self::make_raw(&mut t);
        // SAFETY: as above.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &t) };
    }
    fn make_raw(t: &mut libc::termios) {
        t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::IEXTEN);
        t.c_iflag &= !(libc::ICRNL | libc::IXON);
        t.c_cc[libc::VMIN] = 1;
        t.c_cc[libc::VTIME] = 0;
    }
    fn enter() -> std::io::Result<Self> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr fills a termios for fd 0.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let saved = t;
        // Keys arrive one at a time and unechoed; signals still work (Ctrl-C restores).
        t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::IEXTEN);
        t.c_iflag &= !(libc::ICRNL | libc::IXON);
        t.c_cc[libc::VMIN] = 1;
        t.c_cc[libc::VTIME] = 0;
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(RawMode { saved })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: restores what enter saved.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.saved) };
    }
}

static SIG_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(sig: libc::c_int) {
    let fd = SIG_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = sig as u8;
        // SAFETY: write(2) is async-signal-safe.
        unsafe { libc::write(fd, &b as *const u8 as *const libc::c_void, 1) };
    }
}

/// SIGINT, SIGTERM and SIGHUP end the dash through its normal exit path, so the terminal is
/// restored (DASH-UI-008); SIGWINCH redraws.
fn signals(tx: Sender<Ev>) {
    on_signals(move |sig| {
        let ev = if sig == libc::SIGWINCH {
            Ev::Resize
        } else {
            Ev::Signal
        };
        tx.send(ev).is_ok()
    });
}

/// Deliver SIGINT, SIGTERM, SIGHUP and SIGWINCH to `f` on a thread, through a self-pipe.
pub fn on_signals(f: impl Fn(i32) -> bool + Send + 'static) {
    let mut fds = [0i32; 2];
    // SAFETY: pipe fills two fds.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return;
    }
    for fd in fds {
        // SAFETY: fd is ours.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    SIG_FD.store(fds[1], Ordering::Relaxed);
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGWINCH] {
        // SAFETY: installs a handler that only calls write(2).
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    let rfd = fds[0];
    std::thread::spawn(move || {
        let mut b = [0u8; 1];
        loop {
            // SAFETY: reads one byte into b.
            let n = unsafe { libc::read(rfd, b.as_mut_ptr() as *mut libc::c_void, 1) };
            if n == 1 {
                if !f(b[0] as i32) {
                    return;
                }
            } else if n < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            } else {
                return;
            }
        }
    });
}

/// Decode one read's bytes into keys; a lone ESC is Esc, `ESC [ A/B` the arrows.
pub fn keys(b: &[u8]) -> Vec<Input> {
    let mut out = vec![];
    let s = String::from_utf8_lossy(b);
    let cs: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        i += 1;
        match c {
            '\x1b' => {
                if cs.get(i) == Some(&'[') || cs.get(i) == Some(&'O') {
                    let mut j = i + 1;
                    while j < cs.len() && !cs[j].is_ascii_alphabetic() && cs[j] != '~' {
                        j += 1;
                    }
                    match cs.get(j) {
                        Some('A') => out.push(Input::Up),
                        Some('B') => out.push(Input::Down),
                        Some('C') => out.push(Input::Right),
                        Some('D') => out.push(Input::Left),
                        Some('Z') => out.push(Input::BackTab),
                        _ => {}
                    }
                    i = j + 1;
                } else {
                    out.push(Input::Esc);
                }
            }
            '\t' => out.push(Input::Tab),
            '\r' | '\n' => out.push(Input::Enter),
            '\x7f' | '\x08' => out.push(Input::Backspace),
            c if c.is_control() => {}
            c => out.push(Input::Char(c)),
        }
    }
    out
}
