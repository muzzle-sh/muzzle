//! The attaching client (DASH-ATT-010..016), shared by `muzzle attach` and the dash: one attach
//! connection drawn through a [`View`], and the terminal modes it needs.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;

use sandbox_core::dash::proto::{self, ClientMsg, Role, ServerMsg};

use super::attach::{DetachKey, KeyFilter, View};

/// What undoes the modes an agent may have set on the real terminal, at detach (DASH-ATT-012).
pub const RESET: &[u8] =
    b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?2004l\x1b[?1l\x1b>\x1b[0m\x1b[?25h";

/// Open a connection, say hello, and deliver each message (then `None` at the end) to `on`.
pub fn open(
    sock: &Path,
    token: &[u8],
    role: Role,
    on: impl Fn(Option<ServerMsg>) -> bool + Send + 'static,
) -> std::io::Result<UnixStream> {
    let mut s = UnixStream::connect(sock)?;
    s.write_all(&proto::encode_client(&ClientMsg::Hello {
        version: proto::VERSION,
        token: token.to_vec(),
        role,
    }))?;
    let r = s.try_clone()?;
    std::thread::spawn(move || {
        let mut rd = BufReader::new(r);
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
            if let Ok(m) = proto::parse_server(&line)
                && !on(Some(m))
            {
                return;
            }
        }
        on(None);
    });
    Ok(s)
}

/// How an attach finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finish {
    /// `detached` with its reason, and the agent's outcome when the session ended.
    Detached(String, Option<i32>),
    /// The connection dropped without `detached`.
    Gone,
    /// The session refused the attach.
    Refused(String),
}

/// One attach, drawn on the terminal below.
pub struct Attachment {
    stream: UnixStream,
    pub id: String,
    pub name: String,
    pub sigil: String,
    pub key: DetachKey,
    view: View,
    filter: KeyFilter,
    /// The history line number asked for (DASH-ATT-019).
    from: u64,
    /// Written before the first history lines, if any come (DASH-ATT-023's separator).
    separator: Option<String>,
    /// History lines were written into the terminal.
    pub wrote_lines: bool,
}

impl Attachment {
    /// Ask to attach on `stream` (hello already sent) for a terminal of `cols` × `rows`, with
    /// the history from line `history_from` on; `separator` is written before the first
    /// history line, if one comes.
    // @spec DASH-ATT-010, DASH-ATT-019, DASH-ATT-024
    pub fn start(
        mut stream: UnixStream,
        (id, name, sigil): (&str, &str, &str),
        key: DetachKey,
        (cols, rows): (u16, u16),
        history_from: u64,
        separator: Option<String>,
    ) -> Attachment {
        let mut view = View::new(cols, rows);
        view.expect_history(history_from);
        let (pc, pr) = view.pty_size();
        let _ = stream.write_all(&proto::encode_client(&ClientMsg::Attach {
            cols: pc,
            rows: pr,
            history_from: Some(history_from),
        }));
        Attachment {
            stream,
            id: id.into(),
            name: name.into(),
            sigil: sigil.into(),
            key,
            view,
            filter: KeyFilter::new(key),
            from: history_from,
            separator,
            wrote_lines: false,
        }
    }
    /// The number of the next history line not yet written: where to ask from next time
    /// (DASH-ATT-023).
    pub fn history_next(&self) -> u64 {
        self.view.history_next()
    }
    /// Keys from the terminal; true when the detach key was among them (DASH-ATT-013).
    // @spec DASH-ATT-013
    pub fn keys(&mut self, b: &[u8]) -> bool {
        let (fwd, detach) = self.filter.feed(b);
        if !fwd.is_empty() {
            let _ = self
                .stream
                .write_all(&proto::encode_client(&ClientMsg::In(fwd)));
        }
        if detach {
            let _ = self
                .stream
                .write_all(&proto::encode_client(&ClientMsg::Detach));
        }
        detach
    }
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let (pc, pr) = self.view.resize(cols, rows);
        let _ = self
            .stream
            .write_all(&proto::encode_client(&ClientMsg::Resize {
                cols: pc,
                rows: pr,
            }));
    }
    /// A message on the attach connection; `Some` when the attach is over.
    pub fn message(&mut self, m: Option<ServerMsg>) -> Option<Finish> {
        match m {
            None => Some(Finish::Gone),
            Some(ServerMsg::Out(b)) => {
                self.view.out(&b);
                None
            }
            // An `attached` without `history` is a session from before 1.1: no history comes
            // (DASH-ATT-024). One with a number below what was asked sends all it keeps.
            Some(ServerMsg::Attached {
                history: Some(h), ..
            }) => {
                if self.from > h.next {
                    self.view.expect_history(0);
                }
                None
            }
            // @spec DASH-ATT-021, DASH-ATT-023
            Some(ServerMsg::History(h)) => {
                if let proto::History::Lines { lines, .. } = &h
                    && !lines.is_empty()
                {
                    if let Some(sep) = self.separator.take() {
                        self.view.note(&sep);
                    }
                    self.wrote_lines = true;
                }
                self.view.history(&h);
                None
            }
            Some(ServerMsg::Detached { reason, exit }) => Some(Finish::Detached(reason, exit)),
            Some(ServerMsg::Error { message, .. }) => Some(Finish::Refused(message)),
            Some(_) => None,
        }
    }
    pub fn frame(&mut self, status: &str) -> Vec<u8> {
        self.view.frame(status)
    }
    pub fn close(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// Terminal attributes saved at the first change, restored on drop and by the panic hook.
static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);

/// The terminal's modes: the attach's full raw mode, or put back as found.
pub struct Raw;

impl Raw {
    /// Full raw mode: every key, Ctrl-C included, goes to the agent (DASH-ATT-010).
    pub fn enter() -> std::io::Result<Raw> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr fills a termios for fd 0.
        if unsafe { libc::tcgetattr(0, &mut t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        {
            let mut s = SAVED.lock().unwrap_or_else(|e| e.into_inner());
            if s.is_none() {
                *s = Some(t);
                let prev = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |i| {
                    restore();
                    let _ = std::io::stdout().write_all(RESET);
                    prev(i);
                }));
            }
        }
        // SAFETY: cfmakeraw edits `t`; tcsetattr applies it.
        unsafe {
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(0, libc::TCSAFLUSH, &t);
        }
        Ok(Raw)
    }
}

/// Put the terminal back as it was before the first [`Raw::enter`].
pub fn restore() {
    if let Some(t) = *SAVED.lock().unwrap_or_else(|e| e.into_inner()) {
        // SAFETY: restores saved attributes.
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &t) };
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        restore();
    }
}

/// `[dash] detach_key` from the user config (DASH-ATT-013), and the notice for a bad one.
pub fn detach_key(config_dir: &Path) -> (DetachKey, Option<String>) {
    let text = std::fs::read_to_string(config_dir.join("config.toml")).unwrap_or_default();
    let v = text
        .parse::<toml::Table>()
        .ok()
        .and_then(|t| t.get("dash").cloned())
        .and_then(|d| d.get("detach_key").cloned());
    match v {
        None => DetachKey::from_config(None),
        Some(toml::Value::String(s)) => DetachKey::from_config(Some(&s)),
        Some(_) => DetachKey::from_config(Some("")),
    }
}

/// The terminal's size, or 80 × 24.
pub fn term_size() -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ fills a winsize.
    let ok = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) } == 0
        || unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col, ws.ws_row)
    } else {
        (80, 24)
    }
}

/// Stops a stdin reader from taking keys while another process owns the terminal.
pub struct Pause {
    pub want: std::sync::atomic::AtomicBool,
    pub parked: std::sync::atomic::AtomicBool,
    /// Wakes the reader when `want` changes, so it waits on stdin without polling.
    wake: Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
}

impl Default for Pause {
    fn default() -> Pause {
        use std::os::fd::FromRawFd;
        let mut p = [0i32; 2];
        // SAFETY: pipe fills two fds, which become ours.
        let wake = (unsafe { libc::pipe(p.as_mut_ptr()) } == 0).then(|| {
            for fd in p {
                // SAFETY: fd is ours.
                unsafe {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
                }
            }
            // SAFETY: both fds were just created and are owned by nothing else.
            unsafe {
                (
                    std::os::fd::OwnedFd::from_raw_fd(p[0]),
                    std::os::fd::OwnedFd::from_raw_fd(p[1]),
                )
            }
        });
        Pause {
            want: Default::default(),
            parked: Default::default(),
            wake,
        }
    }
}

impl Pause {
    /// Ask the reader to stop and wait until it has.
    pub fn hold(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        self.want.store(true, SeqCst);
        self.poke();
        let t0 = std::time::Instant::now();
        while !self.parked.load(SeqCst) && t0.elapsed() < std::time::Duration::from_secs(1) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    pub fn release(&self) {
        self.want.store(false, std::sync::atomic::Ordering::SeqCst);
        self.poke();
    }
    fn poke(&self) {
        use std::os::fd::AsRawFd;
        if let Some((_, w)) = &self.wake {
            // SAFETY: writes one byte; a full pipe already holds a wake-up.
            unsafe { libc::write(w.as_raw_fd(), b"w".as_ptr().cast(), 1) };
        }
    }
    /// Wait until `fd` (if any) is readable or `want` may have changed; returns whether `fd` is.
    fn wait(&self, fd: Option<i32>, fallback_ms: i32) -> bool {
        use std::os::fd::AsRawFd;
        let wake = self.wake.as_ref().map(|(r, _)| r.as_raw_fd());
        let mut p: Vec<libc::pollfd> = fd
            .into_iter()
            .chain(wake)
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let timeout = if wake.is_some() { -1 } else { fallback_ms };
        // SAFETY: p holds p.len() pollfds.
        let n = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, timeout) };
        if n <= 0 {
            return false;
        }
        if let Some(w) = wake
            && p.last().is_some_and(|x| x.revents != 0)
        {
            let mut b = [0u8; 64];
            // SAFETY: reads into b from our nonblocking pipe.
            while unsafe { libc::read(w, b.as_mut_ptr().cast(), b.len()) } > 0 {}
        }
        fd.is_some() && p[0].revents != 0
    }
}

/// Read stdin on a thread: each read's bytes, then `None` at EOF. Never reads while paused.
pub fn stdin_bytes(
    pause: std::sync::Arc<Pause>,
    on: impl Fn(Option<Vec<u8>>) -> bool + Send + 'static,
) {
    use std::sync::atomic::Ordering::SeqCst;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if pause.want.load(SeqCst) {
                pause.parked.store(true, SeqCst);
                pause.wait(None, 10);
                continue;
            }
            pause.parked.store(false, SeqCst);
            if !pause.wait(Some(0), 50) || pause.want.load(SeqCst) {
                continue;
            }
            // SAFETY: reads into buf.
            let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                if !on(Some(buf[..n as usize].to_vec())) {
                    return;
                }
            } else if n == 0
                || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                on(None);
                return;
            }
        }
    });
}

enum E {
    Key(Option<Vec<u8>>),
    Att(Option<ServerMsg>),
    Watch(String, Option<ServerMsg>),
    Sig(i32),
}

/// `muzzle attach <target>` (DASH-ATT-014, -015); the exit code.
// @spec DASH-ATT-014, DASH-ATT-015
pub fn main(state_dir: &Path, config_dir: &Path, target: &str, inside_session: bool) -> i32 {
    use super::attach::{Target, resolve};
    use sandbox_core::dash::registry;
    if inside_session {
        eprintln!(
            "muzzle: attach can't run inside a muzzle session: it would hand this sandbox another session's terminal"
        );
        return 2;
    }
    let token = match sandbox_core::dash::token::create_or_read(state_dir) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("muzzle: attach: can't read the dash token: {e}");
            return 1;
        }
    };
    let found = super::discover::scan(state_dir);
    let live: Vec<_> = found
        .iter()
        .filter(|f| registry::is_live(&f.dir, &f.id))
        .filter_map(|f| registry::read_facts(&f.dir, &f.id).map(|x| (f.dir.clone(), x)))
        .collect();
    let facts: Vec<_> = live.iter().map(|(_, f)| f.clone()).collect();
    let me = match resolve(target, &facts) {
        Target::None => {
            eprintln!("muzzle: no live session matches {target:?}");
            return 1;
        }
        Target::Many(m) => {
            eprintln!("muzzle: {target:?} matches more than one session:");
            for f in m {
                eprintln!("  {}  {}  {}", f.name, f.sigil, f.session);
            }
            return 2;
        }
        Target::One(f) => f,
    };
    if !me.detached {
        eprintln!(
            "muzzle: {} wasn't started with --detach: it runs in its own terminal, attach from there",
            me.name
        );
        return 1;
    }
    let dir = live
        .iter()
        .find(|(_, f)| f.session == me.session)
        .map(|(d, _)| d.clone())
        .expect("found above");
    let (key, notice) = detach_key(config_dir);
    let (tx, rx) = std::sync::mpsc::channel::<E>();
    let t = tx.clone();
    let stream = match open(
        &dir.join(format!("{}.sock", me.session)),
        &token,
        Role::Watch,
        move |m| t.send(E::Att(m)).is_ok(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("muzzle: {} is gone: {e}", me.name);
            return 1;
        }
    };
    // Watch connections, the target's included, keep the status line and the summary current.
    let mut watches: Vec<UnixStream> = vec![];
    for (d, f) in &live {
        let (t, id) = (tx.clone(), f.session.clone());
        if let Ok(s) = open(
            &d.join(format!("{id}.sock")),
            &token,
            Role::Watch,
            move |m| t.send(E::Watch(id.clone(), m)).is_ok(),
        ) {
            watches.push(s);
        }
    }
    let t = tx.clone();
    super::on_signals(move |s| t.send(E::Sig(s)).is_ok());
    let t = tx.clone();
    stdin_bytes(std::sync::Arc::new(Pause::default()), move |b| {
        t.send(E::Key(b)).is_ok()
    });
    if let Some(n) = &notice {
        eprintln!("muzzle: {n}");
    }
    let raw = match Raw::enter() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("muzzle: attach needs a terminal: {e}");
            return 1;
        }
    };
    let mut out = std::io::stdout();
    // The terminal stays on its main screen, so history goes into its scrollback (DASH-ATT-022);
    // all of it, with no separator (DASH-ATT-023).
    // @spec DASH-ATT-022, DASH-ATT-023
    let mut att = Attachment::start(
        stream,
        (&me.session, &me.name, &me.sigil),
        key,
        term_size(),
        0,
        None,
    );
    let mut model = super::model::Model::new();
    let status = |m: &super::model::Model| {
        super::attach::status_line(
            &me.name,
            &me.sigil,
            &m.waiting_elsewhere(&me.session),
            key,
            term_size().0 as usize,
        )
    };
    let mut known: std::collections::HashSet<String> =
        live.iter().map(|(_, f)| f.session.clone()).collect();
    let mut next_scan = std::time::Instant::now() + super::discover::RESCAN;
    let finish = loop {
        // Sessions started since: watched too, for the status line (DASH-ATT-011).
        if std::time::Instant::now() >= next_scan {
            next_scan = std::time::Instant::now() + super::discover::RESCAN;
            for f in super::discover::scan(state_dir) {
                if known.contains(&f.id) || !registry::is_live(&f.dir, &f.id) {
                    continue;
                }
                known.insert(f.id.clone());
                let (t, id) = (tx.clone(), f.id.clone());
                if let Ok(s) = open(
                    &f.dir.join(format!("{id}.sock")),
                    &token,
                    Role::Watch,
                    move |m| t.send(E::Watch(id.clone(), m)).is_ok(),
                ) {
                    watches.push(s);
                }
            }
        }
        let ev =
            match rx.recv_timeout(next_scan.saturating_duration_since(std::time::Instant::now())) {
                Ok(e) => e,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break Finish::Gone,
            };
        let mut evs = vec![ev];
        while let Ok(e) = rx.try_recv() {
            evs.push(e);
        }
        let mut done = None;
        for e in evs {
            match e {
                E::Key(Some(b)) => {
                    if att.keys(&b) {
                        done = Some(Finish::Detached("client".into(), None));
                    }
                }
                E::Key(None) => {}
                E::Att(m) => {
                    if done.is_none() {
                        done = att.message(m);
                    }
                }
                E::Watch(id, Some(m)) => model.message(&id, m, std::time::Instant::now()),
                E::Watch(id, None) => model.disconnected(&id, false, std::time::Instant::now()),
                E::Sig(s) if s == libc::SIGWINCH => {
                    let (c, r) = term_size();
                    att.resize(c, r);
                }
                E::Sig(s) => done = Some(Finish::Detached(format!("signal {s}"), None)),
            }
        }
        let _ = out.write_all(&att.frame(&status(&model)));
        let _ = out.flush();
        if let Some(f) = done {
            break f;
        }
    };
    let _ = out.write_all(RESET);
    let _ = out.flush();
    drop(raw);
    att.close();
    match finish {
        Finish::Detached(r, _) if r == "client" => 0,
        Finish::Detached(r, _) if r.starts_with("signal ") => {
            let s: i32 = r[7..].parse().unwrap_or(1);
            128 + s
        }
        Finish::Detached(r, exit) if r == "ended" => {
            let exit = exit.unwrap_or(1);
            // `ended` reaches the watch connection right after `detached`.
            let t0 = std::time::Instant::now();
            let mut summary = None;
            while summary.is_none() && t0.elapsed() < std::time::Duration::from_secs(1) {
                if let Some((_, s)) = model.session(&me.session).and_then(|s| s.ended.clone()) {
                    summary = Some(s);
                    break;
                }
                if let Ok(E::Watch(id, Some(m))) =
                    rx.recv_timeout(std::time::Duration::from_millis(50))
                {
                    model.message(&id, m, std::time::Instant::now());
                }
            }
            match summary {
                Some(s) => {
                    eprintln!(
                        "muzzle: {} ended: {}",
                        me.name,
                        super::model::summary_text(exit, &s)
                    );
                    // @spec GATE-GRD-026
                    if let Some(g) = s.guard {
                        eprintln!(
                            "muzzle: the guard quarantined {} and reverted {}: muzzle guard review {}",
                            g.quarantined, g.reverted, me.session
                        );
                    }
                }
                None => eprintln!("muzzle: {} ended: exit {exit}", me.name),
            }
            exit
        }
        Finish::Detached(r, _) if r == "taken_over" => {
            eprintln!("muzzle: another client attached to {}", me.name);
            0
        }
        Finish::Detached(..) => 0,
        Finish::Gone => {
            eprintln!("muzzle: {} is gone", me.name);
            1
        }
        Finish::Refused(m) => {
            eprintln!("muzzle: {} refused the attach: {m}", me.name);
            1
        }
    }
}
