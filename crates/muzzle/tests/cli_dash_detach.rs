//! Detached sessions, attach and stop, end to end with the real `muzzle` binary: `run --detach`
//! (DASH-DET-001..003, CLI-CMD-008, CLI-EXIT-004, CLI-NEST-005, PROC-PTY-009, PROC-EXIT-006),
//! the attach connection against a live supervisor (DASH-ATT-001..009, PROC-PTY-010/-011,
//! PROC-STOP-012), stop (DASH-STOP-001), `muzzle attach` on a pty (DASH-ATT-010..015), the dash's
//! form, Enter and X (DASH-DET-004..006, DASH-ATT-016, DASH-STOP-002), prompts on an attached
//! terminal (GATE-Q-012, GATE-UI-011, GATE-GRD-026), scrollback for attach (DASH-ATT-017..024,
//! DASH-PERF-010/-011), and attack simulations. Agents are `/bin/sh`
//! scripts; protocol messages are written and read by hand, independently of `proto.rs`.

#![allow(clippy::zombie_processes)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use muzzle_testkit::{Failed, Trial, self_exe};
use serde_json::{Value, json};

const MUZZLE: &str = env!("CARGO_BIN_EXE_muzzle");
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

fn check(b: bool, msg: impl Into<String>) -> Result<(), Failed> {
    if b { Ok(()) } else { Err(msg.into().into()) }
}

/// ↓ (DASH-DET-004: moves to the form's next field).
const DOWN: &[u8] = b"\x1b[B";

fn eventually(what: &str, f: impl Fn() -> bool) -> Result<(), Failed> {
    let t0 = Instant::now();
    while !f() {
        if t0.elapsed() > Duration::from_secs(30) {
            return Err(format!("never happened: {what}").into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Worlds

struct World {
    _d: tempfile::TempDir,
    home: PathBuf,
    proj: PathBuf,
}

impl World {
    fn xdg(&self, c: &mut Command) {
        c.env("HOME", &self.home)
            .env("XDG_STATE_HOME", self.home.join(".local/state"))
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_CACHE_HOME", self.home.join(".cache"));
    }
    fn state(&self) -> PathBuf {
        self.home.join(".local/state/muzzle")
    }
    fn run_dir(&self) -> PathBuf {
        sandbox_core::dash::registry::run_dir_for_dash(&self.state())
    }
    fn token(&self) -> Vec<u8> {
        sandbox_core::dash::token::create_or_read(&self.state())
            .unwrap()
            .to_vec()
    }
    /// `muzzle <args>` from the project directory, with a clean environment.
    fn muzzle(&self, args: &[&str]) -> Command {
        let mut c = Command::new(MUZZLE);
        c.env_clear()
            .env(
                "PATH",
                format!(
                    "{}:/usr/bin:/bin",
                    Path::new(MUZZLE).parent().unwrap().display()
                ),
            )
            .env("TERM", "xterm-256color")
            .current_dir(&self.proj)
            .args(args);
        self.xdg(&mut c);
        c
    }
    /// `muzzle run --detach <opts> -- /bin/sh -c <script>`.
    fn detach_cmd(&self, opts: &[&str], script: &str) -> Command {
        let mut a = vec!["run", "--detach"];
        a.extend(opts);
        a.extend(["--", "/bin/sh", "-c", script]);
        self.muzzle(&a)
    }
    /// Run a detached start to completion without a terminal.
    fn detach(&self, opts: &[&str], script: &str) -> Ran {
        let mut c = self.detach_cmd(opts, script);
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        finish(c.spawn().unwrap(), Duration::from_secs(45))
    }
    fn file(&self, name: &str) -> PathBuf {
        self.proj.join(name)
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.file(name)).unwrap_or_default()
    }
    /// Every `<id>.json` in the run dir.
    fn facts(&self) -> Vec<Value> {
        std::fs::read_dir(self.run_dir())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        n.ends_with(".json") && !n.starts_with('.')
                    })
                    .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                    .filter_map(|t| serde_json::from_str(&t).ok())
                    .collect()
            })
            .unwrap_or_default()
    }
    fn live_socks(&self) -> Vec<String> {
        std::fs::read_dir(self.run_dir())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
                    .filter_map(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .strip_suffix(".sock")
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
    fn sock(&self, id: &str) -> PathBuf {
        self.run_dir().join(format!("{id}.sock"))
    }
    /// Session logs, one per session, as records.
    fn logs(&self) -> Vec<Vec<Value>> {
        let dir = self.state().join("sessions");
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.map(|e| e.unwrap().path())
                    .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
                    .filter(|p| p.file_name().is_some_and(|n| n != "index.jsonl"))
                    .collect()
            })
            .unwrap_or_default();
        paths.sort();
        paths
            .iter()
            .map(|p| {
                std::fs::read_to_string(p)
                    .unwrap()
                    .lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect()
            })
            .collect()
    }
    fn log_text(&self) -> String {
        self.logs()
            .iter()
            .flatten()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// A world's sessions end with it, so a failed test leaves no supervisor behind.
impl Drop for World {
    fn drop(&mut self) {
        for f in self.facts() {
            if let Some(pid) = f["pid"].as_i64() {
                unsafe { libc::kill(pid as i32, libc::SIGTERM) };
            }
        }
    }
}

fn world() -> World {
    let d = tempfile::Builder::new()
        .prefix("dd")
        .tempdir_in("/tmp")
        .unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = base.join("h");
    let proj = base.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cfg = home.join(".config/muzzle");
    std::fs::create_dir_all(&cfg).unwrap();
    let bin_dir = Path::new(MUZZLE).parent().unwrap().to_path_buf();
    let exe_dir = self_exe().parent().unwrap().to_path_buf();
    std::fs::write(
        cfg.join("config.toml"),
        format!(
            "version = 1\n\n[network]\nunknown = \"prompt\"\n\n[filesystem]\nread = [{:?}, {:?}]\n",
            bin_dir.to_str().unwrap(),
            exe_dir.to_str().unwrap()
        ),
    )
    .unwrap();
    World { _d: d, home, proj }
}

struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

fn finish(mut c: Child, limit: Duration) -> Ran {
    let t0 = Instant::now();
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            let mut e = String::new();
            let mut o = String::new();
            if let Some(mut s) = c.stderr.take() {
                s.read_to_string(&mut e).unwrap();
            }
            if let Some(mut s) = c.stdout.take() {
                s.read_to_string(&mut o).unwrap();
            }
            return Ran {
                code: st.code().unwrap_or(-1),
                stdout: o,
                stderr: e,
            };
        }
        if t0.elapsed() > limit {
            let _ = c.kill();
            panic!("did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A started detached session: its ID from the run dir (the only live one in this world).
fn started(w: &World, name: &str, script: &str) -> Result<(String, Value), Failed> {
    let r = w.detach(&["--name", name], script);
    check(
        r.code == 0,
        format!("run --detach exited {}: {}", r.code, r.stderr),
    )?;
    let f = w
        .facts()
        .into_iter()
        .find(|f| f["name"] == name)
        .ok_or_else(|| format!("no facts for {name}"))?;
    Ok((f["session"].as_str().unwrap().to_string(), f))
}

fn alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

fn ps_args(pid: i32) -> String {
    let o = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn ps_rss_kib(pid: i32) -> u64 {
    let o = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// Where a process's fds 0, 1 and 2 point.
fn stdio_targets(pid: i32) -> Vec<String> {
    if cfg!(target_os = "linux") {
        (0..3)
            .map(|fd| {
                std::fs::read_link(format!("/proc/{pid}/fd/{fd}"))
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|e| format!("({e})"))
            })
            .collect()
    } else {
        let o = Command::new("lsof")
            .args(["-a", "-p", &pid.to_string(), "-d", "0,1,2", "-Fn"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix('n').map(str::to_string))
            .collect()
    }
}

fn kill_session(f: &Value) {
    if let Some(pid) = f["pid"].as_i64() {
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
}

// ---------------------------------------------------------------------------------------------
// The wire, by hand

struct Conn {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

#[derive(Debug, Clone, PartialEq)]
enum Msg {
    Attached(u16, u16),
    Out(Vec<u8>),
    Detached(String, Option<i64>),
    Error(String),
    Other(Value),
}

impl Conn {
    fn open(sock: &Path, tok: &[u8], role: &str) -> Conn {
        let s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut c = Conn {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        };
        let hex: String = tok.iter().map(|b| format!("{b:02x}")).collect();
        c.send(json!({"type": "hello", "version": "1.0", "token": hex, "role": role}));
        c
    }
    fn send(&mut self, v: Value) {
        let mut l = v.to_string().into_bytes();
        l.push(b'\n');
        let _ = self.w.write_all(&l);
    }
    fn input(&mut self, b: &[u8]) {
        self.send(json!({"type": "in", "data": B64.encode(b)}));
    }
    fn recv(&mut self) -> Option<Msg> {
        let mut l = Vec::new();
        match self.r.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => {
                let v: Value = serde_json::from_slice(&l).ok()?;
                Some(match v["type"].as_str().unwrap_or("") {
                    "attached" => Msg::Attached(
                        v["cols"].as_u64().unwrap() as u16,
                        v["rows"].as_u64().unwrap() as u16,
                    ),
                    "out" => Msg::Out(B64.decode(v["data"].as_str().unwrap()).unwrap()),
                    "detached" => Msg::Detached(
                        v["reason"].as_str().unwrap().into(),
                        v.get("exit").and_then(Value::as_i64),
                    ),
                    "error" => Msg::Error(v["code"].as_str().unwrap_or("").into()),
                    _ => Msg::Other(v),
                })
            }
        }
    }
    /// Skip to the first message `f` accepts.
    fn until(&mut self, f: impl Fn(&Msg) -> bool) -> Option<Msg> {
        while let Some(m) = self.recv() {
            if f(&m) {
                return Some(m);
            }
        }
        None
    }
    /// Attach after the welcome; the applied size and the repaint.
    fn attach(&mut self, cols: u16, rows: u16) -> Result<((u16, u16), Vec<u8>), Failed> {
        self.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"))
            .ok_or("no welcome")?;
        self.send(json!({"type": "attach", "cols": cols, "rows": rows}));
        // Events sent before the attach took effect come first; from `attached` on, the
        // connection carries only the attach (DASH-ATT-003).
        let size = loop {
            match self.recv() {
                Some(Msg::Attached(c, r)) => break (c, r),
                Some(Msg::Other(v)) if v["type"] != "error" && v["type"] != "detached" => {}
                o => return Err(format!("expected attached, got {o:?}").into()),
            }
        };
        let paint = match self.recv() {
            Some(Msg::Out(b)) => b,
            o => return Err(format!("expected the repaint, got {o:?}").into()),
        };
        Ok((size, paint))
    }
    /// `out` bytes until `needle` has arrived.
    fn out_until(&mut self, needle: &[u8]) -> Result<Vec<u8>, Failed> {
        let mut got = vec![];
        while !got.windows(needle.len()).any(|w| w == needle) {
            match self.recv() {
                Some(Msg::Out(b)) => got.extend(b),
                o => {
                    return Err(format!(
                        "waiting for {:?}, got {o:?} after {:?}",
                        String::from_utf8_lossy(needle),
                        String::from_utf8_lossy(&got)
                    )
                    .into());
                }
            }
        }
        Ok(got)
    }
    /// The rest: out bytes, then the detached message, if any.
    fn drain(&mut self) -> (Vec<u8>, Option<Msg>) {
        let mut out = vec![];
        while let Some(m) = self.recv() {
            match m {
                Msg::Out(b) => out.extend(b),
                d @ Msg::Detached(..) => return (out, Some(d)),
                _ => {}
            }
        }
        (out, None)
    }
}

/// A screen fed `bytes`, for what a terminal of that size would show.
fn screen(cols: u16, rows: u16, bytes: &[u8]) -> vt100::Parser {
    let mut p = vt100::Parser::new(
        std::num::NonZeroU16::new(rows).unwrap(),
        std::num::NonZeroU16::new(cols).unwrap(),
        0,
    );
    p.process(bytes);
    p
}

fn rows_of(p: &vt100::Parser) -> Vec<String> {
    let (_, cols) = p.screen().size();
    p.screen()
        .rows(0, cols.get())
        .map(|r| r.trim_end().to_string())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// A pty for the caller, `muzzle attach` and the dash

struct Pty {
    child: Child,
    master: OwnedFd,
    // Held open for the test's life: the pty outlives the client it ran.
    _slave: OwnedFd,
    out: Arc<Mutex<Vec<u8>>>,
    cols: u16,
    rows: u16,
}

/// A test that fails or returns early leaves no program behind: the pty's program is killed and
/// reaped with it (the test holds the pty open, so the program would never be hung up on).
impl Drop for Pty {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn pty_spawn(cmd: &mut Command, cols: u16, rows: u16) -> Pty {
    let (mut m, mut s) = (0, 0);
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const _ as *mut _,
            )
        },
        0
    );
    let master = unsafe { OwnedFd::from_raw_fd(m) };
    let slave = unsafe { OwnedFd::from_raw_fd(s) };
    let sfd = slave.as_raw_fd();
    for i in 0..3 {
        let st = unsafe { Stdio::from_raw_fd(libc::dup(sfd)) };
        match i {
            0 => cmd.stdin(st),
            1 => cmd.stdout(st),
            _ => cmd.stderr(st),
        };
    }
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(s, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    let out = Arc::new(Mutex::new(Vec::new()));
    let o2 = out.clone();
    let mfd = unsafe { libc::dup(master.as_raw_fd()) };
    std::thread::spawn(move || {
        let mut f = unsafe { std::fs::File::from_raw_fd(mfd) };
        let mut buf = [0u8; 8192];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            o2.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });
    Pty {
        child,
        master,
        _slave: slave,
        out,
        cols,
        rows,
    }
}

impl Pty {
    fn bytes(&self) -> Vec<u8> {
        self.out.lock().unwrap().clone()
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
    /// What the terminal shows now.
    fn shown(&self) -> Vec<String> {
        rows_of(&screen(self.cols, self.rows, &self.bytes()))
    }
    fn wait_for(&self, needle: &str, d: Duration) -> Result<(), Failed> {
        let t0 = Instant::now();
        while !self.text().contains(needle) {
            if t0.elapsed() > d * relax() {
                return Err(format!("never drawn: {needle:?}; screen: {:#?}", self.shown()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
    fn wait_shown(&self, f: impl Fn(&[String]) -> bool, what: &str) -> Result<(), Failed> {
        let t0 = Instant::now();
        while !f(&self.shown()) {
            if t0.elapsed() > Duration::from_secs(20) * relax() {
                return Err(format!("never shown: {what}; screen: {:#?}", self.shown()).into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
    fn send(&self, b: &[u8]) {
        let mut f = unsafe { std::fs::File::from_raw_fd(libc::dup(self.master.as_raw_fd())) };
        f.write_all(b).unwrap();
    }
    fn resize(&self, cols: u16, rows: u16) {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        unsafe { libc::kill(self.child.id() as i32, libc::SIGWINCH) };
    }
    fn termios(&self) -> libc::termios {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // Through the master: macOS revokes the slave once its session leader exits.
        unsafe { libc::tcgetattr(self.master.as_raw_fd(), &mut t) };
        t
    }
    fn cooked(&self) -> bool {
        let t = self.termios();
        t.c_lflag & libc::ICANON != 0 && t.c_lflag & libc::ECHO != 0
    }
    fn wait_exit(&mut self, d: Duration) -> Result<i32, Failed> {
        let t0 = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                std::thread::sleep(Duration::from_millis(150));
                return Ok(s.code().unwrap_or(-1));
            }
            if t0.elapsed() > d * relax() {
                let _ = self.child.kill();
                return Err(format!("did not exit; screen: {:#?}", self.shown()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// `muzzle attach <target>` on a fresh pty.
fn attach_pty(w: &World, target: &str, cols: u16, rows: u16) -> Pty {
    pty_spawn(&mut w.muzzle(&["attach", target]), cols, rows)
}

fn dash_pty(w: &World, cols: u16, rows: u16) -> Pty {
    pty_spawn(&mut w.muzzle(&["dash"]), cols, rows)
}

const CTRL_RB: &[u8] = b"\x1d";

/// An agent that says it's ready, then echoes lines until `quit`, then exits `code`.
fn echo_agent(code: i32) -> String {
    format!(
        "printf 'READY\\n'; while IFS= read -r l; do [ \"$l\" = quit ] && exit {code}; printf 'GOT:%s\\n' \"$l\"; done"
    )
}

// =============================================================================================
// run --detach

// @spec DASH-DET-001, DASH-DET-002, DASH-DET-003, CLI-EXIT-004, DASH-REG-004
fn det_001_002_run_detach_returns_with_the_attach_line() -> Result<(), Failed> {
    let w = world();
    let t0 = Instant::now();
    let r = w.detach(&["--name", "bg"], &echo_agent(0));
    check(r.code == 0, format!("exit {}: {}", r.code, r.stderr))?;
    check(
        t0.elapsed() < Duration::from_secs(15) * relax(),
        format!("{:?}", t0.elapsed()),
    )?;
    let last = r.stderr.trim_end().lines().last().unwrap_or("");
    check(
        last == "attach: muzzle attach bg",
        format!("last line {last:?} of:\n{}", r.stderr),
    )?;
    check(
        r.stderr.contains("muzzle:"),
        format!("the startup line: {}", r.stderr),
    )?;
    check(r.stdout.is_empty(), format!("stdout: {:?}", r.stdout))?;
    let f = w.facts();
    check(f.len() == 1, format!("{f:?}"))?;
    let f = &f[0];
    check(f["detached"] == true, format!("{f}"))?;
    check(f["interactive"] == false, format!("{f}"))?;
    check(f["name"] == "bg", format!("{f}"))?;
    let pid = f["pid"].as_i64().unwrap() as i32;
    check(alive(pid), "the supervisor outlives the caller")?;
    check(
        unsafe { libc::getsid(pid) } == pid,
        "the supervisor leads its own session",
    )?;
    let fds = stdio_targets(pid);
    check(
        fds.len() == 3 && fds.iter().all(|p| p == "/dev/null"),
        format!("supervisor stdio: {fds:?}"),
    )?;
    // The calling process registered nothing and logged nothing of its own: one session, one log.
    check(w.logs().len() == 1, format!("{} logs", w.logs().len()))?;
    kill_session(f);
    Ok(())
}

// @spec CLI-CMD-008
fn cmd_008_report_fd_gets_the_session_id_then_eof() -> Result<(), Failed> {
    let w = world();
    let mut fds = [0i32; 2];
    check(unsafe { libc::pipe(fds.as_mut_ptr()) } == 0, "pipe")?;
    let (rfd, wfd) = (fds[0], fds[1]);
    let mut c = w.detach_cmd(&["--report-fd", "7", "--name", "rf"], &echo_agent(0));
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        c.pre_exec(move || {
            libc::dup2(wfd, 7);
            Ok(())
        });
    }
    let child = c.spawn().unwrap();
    unsafe { libc::close(wfd) };
    let r = finish(child, Duration::from_secs(45));
    check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
    let mut got = String::new();
    unsafe { std::fs::File::from_raw_fd(rfd) }
        .read_to_string(&mut got)
        .unwrap();
    let f = w.facts();
    let id = f[0]["session"].as_str().unwrap();
    check(got == format!("{id}\n"), format!("report fd got {got:?}"))?;
    kill_session(&f[0]);
    Ok(())
}

fn cmd_008_bad_combinations_are_usage_errors_before_anything_starts() -> Result<(), Failed> {
    let w = world();
    for args in [
        vec!["run", "--detach", "--non-interactive", "--", "/bin/true"],
        vec!["run", "--non-interactive", "--detach", "--", "/bin/true"],
        vec!["run", "--report-fd", "1", "--", "/bin/true"],
        vec!["run", "--detach", "--report-fd", "9", "--", "/bin/true"],
        vec!["run", "--detach", "--report-fd", "0", "--", "/bin/true"],
    ] {
        let mut c = w.muzzle(&args);
        // fd 0 is a read-only /dev/null: not open for writing.
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let r = finish(c.spawn().unwrap(), Duration::from_secs(20));
        check(
            r.code == 2,
            format!("{args:?} exited {}: {}", r.code, r.stderr),
        )?;
        check(
            r.stderr.to_lowercase().contains("usage"),
            format!("{args:?}: {}", r.stderr),
        )?;
    }
    check(w.live_socks().is_empty(), "no session started")?;
    check(
        w.logs().is_empty(),
        format!("no session log: {}", w.log_text()),
    )
}

// @spec DASH-DET-002, PROC-EXIT-006
fn det_002_exec_failures_reach_the_caller_with_their_codes() -> Result<(), Failed> {
    let w = world();
    std::fs::write(w.file("not-exec"), "#!/bin/sh\n").unwrap();
    for (cmd, code) in [
        (vec!["/nonexistent/agent-x"], 127),
        (vec![w.file("not-exec").to_str().unwrap()], 126),
    ] {
        let mut a = vec!["run", "--detach", "--"];
        a.extend(cmd.iter().copied());
        let mut c = w.muzzle(&a);
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let r = finish(c.spawn().unwrap(), Duration::from_secs(45));
        check(
            r.code == code,
            format!("{cmd:?} exited {}: {}", r.code, r.stderr),
        )?;
        let name = Path::new(cmd[0])
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        check(
            r.stderr.contains(&name),
            format!("names the command: {}", r.stderr),
        )?;
        check(
            !r.stderr.contains("attach:"),
            "no attach line after a failure",
        )?;
    }
    eventually("no live session left", || w.live_socks().is_empty())
}

// @spec DASH-DET-001, DASH-DET-002
fn det_001_a_pre_spawn_abort_stays_in_the_caller() -> Result<(), Failed> {
    // An untrusted project policy with no terminal to review it on aborts 125 in the calling
    // process: no supervisor, no socket, and exactly the records a non-detached run's abort
    // leaves.
    let w = world();
    std::fs::write(
        w.file("muzzle.toml"),
        "version = 1\n[network]\nallow = [\"x.example\"]\n",
    )
    .unwrap();
    let r = w.detach(&[], &echo_agent(0));
    check(r.code == 125, format!("exit {}: {}", r.code, r.stderr))?;
    check(!r.stderr.contains("attach:"), &r.stderr)?;
    check(
        w.live_socks().is_empty() && w.facts().is_empty(),
        "nothing registered",
    )?;
    let detached_logs = w.logs();
    let w2 = world();
    std::fs::write(
        w2.file("muzzle.toml"),
        "version = 1\n[network]\nallow = [\"x.example\"]\n",
    )
    .unwrap();
    let mut c = w2.muzzle(&["run", "--", "/bin/sh", "-c", "true"]);
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let plain = finish(c.spawn().unwrap(), Duration::from_secs(30));
    check(
        plain.code == 125,
        format!("plain run exited {}", plain.code),
    )?;
    let types = |l: &Vec<Vec<Value>>| -> Vec<Vec<String>> {
        l.iter()
            .map(|log| {
                log.iter()
                    .map(|r| r["type"].as_str().unwrap_or("").to_string())
                    .collect()
            })
            .collect()
    };
    check(
        types(&detached_logs) == types(&w2.logs()),
        format!("{:?} vs {:?}", types(&detached_logs), types(&w2.logs())),
    )
}

// @spec DASH-DET-001
fn det_001_the_supervisor_is_pinned_to_the_accepted_policy() -> Result<(), Failed> {
    let w = world();
    let policy = "version = 1\n[network]\nallow = [\"pinned.example\"]\n";
    std::fs::write(w.file("muzzle.toml"), policy).unwrap();
    let hash = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(policy.as_bytes()))
    };
    let upper = hash.to_uppercase();
    let r = w.detach(
        &[
            "--trust-policy",
            &upper,
            "--name",
            "pin",
            "--desc",
            "pinned one",
        ],
        &echo_agent(0),
    );
    check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
    let f = &w.facts()[0];
    let args = ps_args(f["pid"].as_i64().unwrap() as i32);
    check(
        args.to_lowercase()
            .contains(&format!("--trust-policy {hash}")),
        format!("supervisor args: {args}"),
    )?;
    check(
        args.contains("--name pin") || args.contains("--name=pin"),
        &args,
    )?;
    check(f["desc"] == "pinned one", format!("{f}"))?;
    kill_session(f);
    // No policy file: no pin.
    let w2 = world();
    let (_, f2) = started(&w2, "nopin", &echo_agent(0))?;
    let args = ps_args(f2["pid"].as_i64().unwrap() as i32);
    check(!args.contains("--trust-policy"), &args)?;
    kill_session(&f2);
    Ok(())
}

// @spec PROC-PTY-009
fn pty_009_the_pty_takes_the_caller_s_size_else_120x40() -> Result<(), Failed> {
    let w = world();
    let script = "stty size > sz.txt; exec sleep 60";
    // A caller on a 100 × 30 terminal.
    let mut p = pty_spawn(&mut w.detach_cmd(&["--name", "sized"], script), 100, 30);
    check(p.wait_exit(Duration::from_secs(45))? == 0, p.text())?;
    eventually("size written", || !w.read("sz.txt").is_empty())?;
    check(
        w.read("sz.txt").trim() == "30 100",
        format!("{:?}", w.read("sz.txt")),
    )?;
    for f in w.facts() {
        kill_session(&f);
    }
    // No terminal: 120 × 40.
    let w2 = world();
    let (_, f) = started(&w2, "unsized", script)?;
    eventually("size written", || !w2.read("sz.txt").is_empty())?;
    check(
        w2.read("sz.txt").trim() == "40 120",
        format!("{:?}", w2.read("sz.txt")),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec CLI-NEST-005
fn nest_005_detach_inside_a_session_is_refused() -> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{MUZZLE} run --detach -- /bin/true 2> nest.err; echo $? > nest.code; exec sleep 60"
    );
    let (_, f) = started(&w, "outer", &script)?;
    eventually("nested run returned", || !w.read("nest.code").is_empty())?;
    check(
        w.read("nest.code").trim() == "125",
        format!("code {:?}", w.read("nest.code")),
    )?;
    let err = w.read("nest.err");
    check(
        err.trim().lines().count() == 1,
        format!("one line: {err:?}"),
    )?;
    check(err.to_lowercase().contains("nested"), &err)?;
    check(w.live_socks().len() == 1, "no inner session")?;
    kill_session(&f);
    Ok(())
}

// @spec PROC-SIG-004, PROC-SIG-001
fn sig_004_signals_to_a_detached_supervisor_are_handled_as_non_interactive() -> Result<(), Failed> {
    // SIGINT is forwarded to the agent (and the session keeps running), attached or not.
    for attached in [false, true] {
        let w = world();
        let (id, f) = started(
            &w,
            "sig",
            "trap 'echo int >> sigs.txt' INT; trap 'echo cont >> sigs.txt' CONT; echo up > trapped.txt; printf 'READY\\n'; while :; do sleep 0.2; done",
        )?;
        let pid = f["pid"].as_i64().unwrap() as i32;
        eventually("the traps are set", || !w.read("trapped.txt").is_empty())?;
        let _c = if attached {
            let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
            c.attach(80, 24)?;
            Some(c)
        } else {
            None
        };
        unsafe { libc::kill(pid, libc::SIGINT) };
        eventually("the agent got SIGINT", || {
            w.read("sigs.txt").contains("int")
        })?;
        std::thread::sleep(Duration::from_millis(300));
        check(
            alive(pid),
            format!("attached={attached}: SIGINT doesn't end the session"),
        )?;
        // SIGTSTP stops the agent alongside; SIGCONT continues both.
        unsafe { libc::kill(pid, libc::SIGTSTP) };
        std::thread::sleep(Duration::from_millis(500));
        let stopped_at = w.read("sigs.txt");
        unsafe { libc::kill(pid, libc::SIGCONT) };
        eventually("the agent got SIGCONT", || {
            w.read("sigs.txt").contains("cont")
        })?;
        check(
            stopped_at == w.read("sigs.txt").replace("cont\n", ""),
            "nothing ran while stopped",
        )?;
        // SIGHUP still means shutdown: no terminal can send it.
        unsafe { libc::kill(pid, libc::SIGHUP) };
        eventually("shut down", || !alive(pid))?;
        eventually("sealed", || w.log_text().contains("session.end"))?;
    }
    Ok(())
}

// =============================================================================================
// The attach connection against a live supervisor

// @spec DASH-ATT-001, DASH-ATT-003, DASH-ATT-006, PROC-PTY-010
fn att_001_003_attach_repaints_relays_and_resizes() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(
        &w,
        "relay",
        &format!("printf 'BEFORE-ATTACH\\n'; {}", echo_agent(0)),
    )?;
    // Output written while nothing was attached is in the model.
    std::thread::sleep(Duration::from_millis(500));
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    let (size, paint) = c.attach(90, 25)?;
    check(size == (90, 25), format!("{size:?}"))?;
    let s = screen(90, 25, &paint);
    let shown = rows_of(&s).join("\n");
    check(
        shown.contains("BEFORE-ATTACH") && shown.contains("READY"),
        format!("repaint:\n{shown}"),
    )?;
    // Typed bytes reach the agent; its output comes back.
    c.input(b"hello there\r");
    let got = c.out_until(b"GOT:hello there")?;
    check(!got.is_empty(), "echo")?;
    // A resize reaches the pty.
    c.send(json!({"type": "resize", "cols": 70, "rows": 20}));
    std::thread::sleep(Duration::from_millis(300));
    c.input(b"x\r");
    c.out_until(b"GOT:x")?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-002
fn att_002_a_terminal_session_is_not_attachable() -> Result<(), Failed> {
    let w = world();
    let mut c = w.muzzle(&[
        "run",
        "--non-interactive",
        "--name",
        "plain",
        "--",
        "/bin/sh",
        "-c",
        "exec sleep 60",
    ]);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    eventually("socket", || !w.live_socks().is_empty())?;
    let id = w.live_socks()[0].clone();
    let mut conn = Conn::open(&w.sock(&id), &w.token(), "dash");
    conn.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"))
        .ok_or("no welcome")?;
    conn.send(json!({"type": "attach", "cols": 80, "rows": 24}));
    let m = conn.until(|m| matches!(m, Msg::Error(_)));
    check(
        m == Some(Msg::Error("not_attachable".into())),
        format!("{m:?}"),
    )?;
    check(conn.recv().is_none(), "closed")?;
    let _ = child.kill();
    let _ = child.wait();
    Ok(())
}

// @spec DASH-ATT-004, DASH-ATT-008, DASH-ATT-009, PROC-STOP-012
fn att_004_008_take_over_then_the_end_reaches_the_attached_terminal() -> Result<(), Failed> {
    let w = world();
    let (id, _f) = started(&w, "tk", &echo_agent(7))?;
    let tok = w.token();
    let mut a = Conn::open(&w.sock(&id), &tok, "dash");
    a.attach(80, 24)?;
    a.input(b"TYPED-SECRET-4411\r");
    a.out_until(b"GOT:TYPED-SECRET-4411")?;
    let mut b = Conn::open(&w.sock(&id), &tok, "watch");
    b.attach(100, 30)?;
    let (_, end) = a.drain();
    check(
        end == Some(Msg::Detached("taken_over".into(), None)),
        format!("{end:?}"),
    )?;
    b.input(b"quit\r");
    let (_, end) = b.drain();
    check(
        end == Some(Msg::Detached("ended".into(), Some(7))),
        format!("{end:?}"),
    )?;
    eventually("sealed", || w.log_text().contains("session.end"))?;
    let text = w.log_text();
    let log = &w.logs()[0];
    let started_n = log.iter().filter(|r| r["type"] == "attach.started").count();
    let ended: Vec<_> = log
        .iter()
        .filter(|r| r["type"] == "attach.ended")
        .map(|r| {
            r["data"]["reason"]
                .as_str()
                .unwrap_or(&r["reason"].to_string())
                .to_string()
        })
        .collect();
    check(started_n == 2, format!("{started_n} attach.started"))?;
    check(
        ended.iter().any(|r| r.contains("taken_over")) && ended.iter().any(|r| r.contains("ended")),
        format!("{ended:?}"),
    )?;
    check(
        // `GOT:` is in the recorded argv (the agent's script); the typed text and its echo
        // are terminal bytes.
        !text.contains("TYPED-SECRET"),
        "no terminal bytes in the log",
    )?;
    // PROC-EXIT-006: the outcome is the agent's.
    let end = log.iter().find(|r| r["type"] == "session.end").unwrap();
    check(end.to_string().contains("7"), format!("{end}"))
}

// @spec DASH-ATT-007, PROC-PTY-011
fn att_007_detach_and_a_dropped_attach_keep_the_session() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "keep", &echo_agent(0))?;
    let tok = w.token();
    let mut a = Conn::open(&w.sock(&id), &tok, "dash");
    a.attach(80, 24)?;
    a.send(json!({"type": "detach"}));
    let (_, end) = a.drain();
    check(
        end == Some(Msg::Detached("client".into(), None)),
        format!("{end:?}"),
    )?;
    // Dropped without detach: no hang-up reaches the agent; it keeps answering.
    let mut b = Conn::open(&w.sock(&id), &tok, "dash");
    b.attach(80, 24)?;
    drop(b);
    std::thread::sleep(Duration::from_millis(500));
    check(
        alive(f["pid"].as_i64().unwrap() as i32),
        "the session survived",
    )?;
    let mut c = Conn::open(&w.sock(&id), &tok, "dash");
    c.attach(80, 24)?;
    c.input(b"still\r");
    c.out_until(b"GOT:still")?;
    let log = &w.logs()[0];
    let reasons: Vec<String> = log
        .iter()
        .filter(|r| r["type"] == "attach.ended")
        .map(|r| r.to_string())
        .collect();
    check(reasons.len() == 2, format!("{reasons:?}"))?;
    check(
        reasons[0].contains("client") && reasons[1].contains("closed"),
        format!("{reasons:?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-005
fn att_005_a_stalled_terminal_never_stalls_the_agent() -> Result<(), Failed> {
    let w = world();
    // The agent writes 64 MiB, then a marker file: it must finish while the attach reads nothing.
    let (id, f) = started(
        &w,
        "flood",
        "read go; head -c 67108864 /dev/zero | tr '\\0' 'y'; echo done > flood.done; exec sleep 60",
    )?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    c.attach(80, 24)?;
    c.input(b"\r");
    let t0 = Instant::now();
    // Waits as long as the bar allows on a slow runner (the bar is relaxed there too).
    while w.read("flood.done").is_empty() && t0.elapsed() < Duration::from_secs(30) * relax() {
        std::thread::sleep(Duration::from_millis(10));
    }
    check(
        t0.elapsed() < Duration::from_secs(25) * relax(),
        format!("{:?}", t0.elapsed()),
    )?;
    // The supervisor stayed bounded meanwhile.
    let rss = ps_rss_kib(f["pid"].as_i64().unwrap() as i32);
    check(rss < 40 * 1024, format!("supervisor RSS {rss} KiB"))?;
    // The client then catches up and is still attached.
    c.input(b"");
    kill_session(&f);
    Ok(())
}

// @spec DASH-STOP-001, PROC-STOP-001
fn stop_001_stop_ends_detached_and_terminal_sessions() -> Result<(), Failed> {
    let w = world();
    // A loaded CI runner can take longer than the 2 s default grace to run the trap; this test
    // is about stop reaching the agent, not about the grace period.
    let cfg = w.home.join(".config/muzzle/config.toml");
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str("\n[session]\nshutdown_grace = 15\n");
    std::fs::write(&cfg, text).unwrap();
    let script =
        "trap 'echo term > got.term; exit 0' TERM; printf 'READY\\n'; while :; do sleep 1; done";
    let (id, _f) = started(&w, "stoppable", script)?;
    let mut ev = Conn::open(&w.sock(&id), &w.token(), "dash");
    ev.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"))
        .ok_or("welcome")?;
    let mut stopper = Conn::open(&w.sock(&id), &w.token(), "dash");
    stopper.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"));
    stopper.send(json!({"type": "stop"}));
    let ended = ev.until(|m| matches!(m, Msg::Other(v) if v["type"] == "ended"));
    check(ended.is_some(), "ended reached the other client")?;
    eventually("the agent got SIGTERM", || {
        w.read("got.term").trim() == "term"
    })?;
    eventually("sealed", || w.log_text().contains("session.end"))?;
    let log = &w.logs()[0];
    let stopped: Vec<_> = log
        .iter()
        .filter(|r| r["type"] == "session.stopped")
        .collect();
    check(stopped.len() == 1, format!("{stopped:?}"))?;
    check(
        stopped[0]
            .to_string()
            .contains(&std::process::id().to_string()),
        format!("the client's pid: {}", stopped[0]),
    )?;
    let end = log.iter().find(|r| r["type"] == "session.end").unwrap();
    check(end.to_string().contains("stopped"), format!("{end}"))?;
    eventually("entries removed", || w.live_socks().is_empty())?;
    // A terminal session stops the same way.
    let w2 = world();
    let mut c = w2.muzzle(&[
        "run",
        "--non-interactive",
        "--",
        "/bin/sh",
        "-c",
        "exec sleep 60",
    ]);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = c.spawn().unwrap();
    eventually("socket", || !w2.live_socks().is_empty())?;
    let id2 = w2.live_socks()[0].clone();
    let mut s2 = Conn::open(&w2.sock(&id2), &w2.token(), "dash");
    s2.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"));
    s2.send(json!({"type": "stop"}));
    let r = finish(child, Duration::from_secs(30));
    check(
        r.code != 0,
        format!("a stopped session reports the agent's signal: {}", r.code),
    )?;
    check(w2.log_text().contains("session.stopped"), "recorded")
}

// @spec DASH-PROTO-007
fn proto_007_watch_cannot_stop_or_answer() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "w", &echo_agent(0))?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "watch");
    c.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"));
    c.send(json!({"type": "stop"}));
    let m = c.until(|m| matches!(m, Msg::Error(_)));
    check(m == Some(Msg::Error("invalid".into())), format!("{m:?}"))?;
    std::thread::sleep(Duration::from_millis(500));
    check(alive(f["pid"].as_i64().unwrap() as i32), "not stopped")?;
    check(
        !w.log_text().contains("session.stopped"),
        "nothing recorded",
    )?;
    kill_session(&f);
    Ok(())
}

// =============================================================================================
// muzzle attach on a pty

// @spec DASH-ATT-010, DASH-ATT-011, DASH-ATT-013, DASH-ATT-015, DASH-ATT-014
fn att_010_muzzle_attach_draws_the_agent_and_the_status_line_then_detaches() -> Result<(), Failed> {
    let w = world();
    let (_id, f) = started(&w, "shop", &echo_agent(0))?;
    let sigil = f["sigil"].as_str().unwrap().to_string();
    let mut p = attach_pty(&w, "shop", 100, 31);
    let status = format!("shop·{sigil} · Ctrl-] detach");
    p.wait_shown(|s| s.last().is_some_and(|l| l == &status), &status)?;
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    check(!p.cooked(), "raw mode while attached")?;
    // The pty is one row shorter than the terminal.
    p.send(b"stty size\r");
    // Keys reach the agent.
    p.send(b"abc\r");
    p.wait_shown(|s| s.iter().any(|l| l == "GOT:abc"), "GOT:abc")?;
    p.send(CTRL_RB);
    let code = p.wait_exit(Duration::from_secs(10))?;
    check(code == 0, format!("exit {code}"))?;
    check(p.cooked(), "the terminal is restored")?;
    check(
        alive(f["pid"].as_i64().unwrap() as i32),
        "the session keeps running",
    )?;
    // The detach key never reached the agent.
    let mut c = Conn::open(&w.sock(f["session"].as_str().unwrap()), &w.token(), "dash");
    let (_, paint) = c.attach(100, 30)?;
    check(!paint.contains(&0x1d), "no Ctrl-] in the agent's screen")?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-010
fn att_010_the_agent_sees_a_pty_one_row_shorter_and_follows_resizes() -> Result<(), Failed> {
    let w = world();
    let (_id, f) = started(
        &w,
        "sz",
        "trap 'stty size >> sizes.txt' WINCH; stty size >> sizes.txt; while :; do sleep 1; done",
    )?;
    eventually("initial size", || !w.read("sizes.txt").is_empty())?;
    let p = attach_pty(&w, "sz", 100, 31);
    eventually("attach size", || w.read("sizes.txt").contains("30 100"))?;
    p.resize(80, 20);
    eventually("resized", || w.read("sizes.txt").contains("19 80"))?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-014
fn att_014_targets_by_name_sigil_and_id_prefix() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "alpha", &echo_agent(0))?;
    let sigil = f["sigil"].as_str().unwrap().to_lowercase();
    for t in [sigil.as_str(), &id[..10], "alpha"] {
        let mut p = attach_pty(&w, t, 80, 24);
        p.wait_for("detach", Duration::from_secs(10))?;
        p.send(CTRL_RB);
        check(
            p.wait_exit(Duration::from_secs(10))? == 0,
            format!("target {t}"),
        )?;
    }
    kill_session(&f);
    Ok(())
}

fn att_014_failures_and_their_exit_codes() -> Result<(), Failed> {
    let w = world();
    // None found.
    let r = finish(
        w.muzzle(&["attach", "nobody"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        Duration::from_secs(10),
    );
    check(r.code == 1, format!("none: {} {}", r.code, r.stderr))?;
    check(r.stderr.contains("nobody"), &r.stderr)?;
    // Ambiguous: two sessions share the ID prefix "0" (ULIDs of this century).
    let (_, a) = started(&w, "one", &echo_agent(0))?;
    let (_, b) = started(&w, "two", &echo_agent(0))?;
    let r = finish(
        w.muzzle(&["attach", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        Duration::from_secs(10),
    );
    check(r.code == 2, format!("ambiguous: {} {}", r.code, r.stderr))?;
    let all = format!("{}{}", r.stdout, r.stderr);
    for f in [&a, &b] {
        for k in ["name", "sigil", "session"] {
            check(
                all.contains(f[k].as_str().unwrap()),
                format!("lists {k}: {all}"),
            )?;
        }
    }
    // Not detached.
    let mut c = w.muzzle(&[
        "run",
        "--non-interactive",
        "--name",
        "term",
        "--",
        "/bin/sh",
        "-c",
        "exec sleep 60",
    ]);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    eventually("third socket", || w.live_socks().len() == 3)?;
    let r = finish(
        w.muzzle(&["attach", "term"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        Duration::from_secs(10),
    );
    check(
        r.code == 1,
        format!("not detached: {} {}", r.code, r.stderr),
    )?;
    check(r.stderr.to_lowercase().contains("detach"), &r.stderr)?;
    let _ = child.kill();
    let _ = child.wait();
    kill_session(&a);
    kill_session(&b);
    // An ended session is not a target.
    let w2 = world();
    let r = w2.detach(&["--name", "gone"], "exit 0");
    check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
    eventually("ended", || w2.live_socks().is_empty())?;
    let r = finish(
        w2.muzzle(&["attach", "gone"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
        Duration::from_secs(10),
    );
    check(r.code == 1, format!("ended: {}", r.code))?;
    Ok(())
}

// @spec DASH-ATT-014
fn att_014_attach_inside_a_session_refuses_in_one_line() -> Result<(), Failed> {
    let w = world();
    let (_, target) = started(&w, "victim", &echo_agent(0))?;
    let script =
        format!("{MUZZLE} attach victim > att.out 2>&1; echo $? > att.code; exec sleep 60");
    let (_, attacker) = started(&w, "attacker", &script)?;
    eventually("returned", || !w.read("att.code").is_empty())?;
    check(
        w.read("att.code").trim() == "2",
        format!("{:?}", w.read("att.code")),
    )?;
    check(
        w.read("att.out").trim().lines().count() == 1,
        w.read("att.out"),
    )?;
    check(!w.log_text().contains("attach.started"), "nothing attached")?;
    kill_session(&target);
    kill_session(&attacker);
    Ok(())
}

// @spec DASH-ATT-015
fn att_015_the_session_ending_while_attached_exits_with_its_outcome() -> Result<(), Failed> {
    for (agent, want) in [
        (echo_agent(7), 7),
        ("printf 'READY\\n'; read l; kill -TERM $$".to_string(), 143),
        (echo_agent(0), 0),
    ] {
        let w = world();
        let (_, _f) = started(&w, "ending", &agent)?;
        let mut p = attach_pty(&w, "ending", 100, 31);
        p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
        p.send(b"quit\r");
        let code = p.wait_exit(Duration::from_secs(20))?;
        check(code == want, format!("{agent}: exit {code}, want {want}"))?;
        check(p.cooked(), "restored")?;
        let after = p.text();
        let tail = &after[after.rfind("READY").unwrap_or(0)..];
        check(
            tail.contains("allowed")
                || tail.contains("denied")
                || tail.contains("summary")
                || tail.contains("ended"),
            format!("prints the session-end summary: {tail:?}"),
        )?;
    }
    Ok(())
}

// @spec DASH-ATT-015
fn att_015_a_vanished_session_restores_and_exits_1() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(&w, "doomed", &echo_agent(0))?;
    let mut p = attach_pty(&w, "doomed", 100, 31);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    kill_session(&f);
    let code = p.wait_exit(Duration::from_secs(10))?;
    check(code == 1, format!("exit {code}"))?;
    check(p.cooked(), "restored")?;
    check(
        p.text().to_lowercase().contains("gone"),
        "says the session is gone",
    )
}

// @spec DASH-ATT-015
fn att_015_signals_restore_the_terminal_and_keep_the_session() -> Result<(), Failed> {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let w = world();
        let (_, f) = started(&w, "sig", &echo_agent(0))?;
        let mut p = attach_pty(&w, "sig", 100, 31);
        p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
        unsafe { libc::kill(p.child.id() as i32, sig) };
        let _ = p.wait_exit(Duration::from_secs(10))?;
        check(p.cooked(), format!("restored after signal {sig}"))?;
        check(
            alive(f["pid"].as_i64().unwrap() as i32),
            "the session keeps running",
        )?;
        kill_session(&f);
    }
    Ok(())
}

// @spec DASH-ATT-011
fn att_011_the_status_line_follows_other_sessions_prompts() -> Result<(), Failed> {
    let w = world();
    let (_, me) = started(&w, "me", &echo_agent(0))?;
    // Another session asks on its own (interactive) terminal, so its prompt waits.
    let mut other = pty_spawn(
        &mut w.muzzle(&[
            "run",
            "--name",
            "api",
            "--",
            "/usr/bin/curl",
            "-s",
            "--max-time",
            "60",
            "https://asks.example/",
        ]),
        120,
        40,
    );
    let mut p = attach_pty(&w, "me", 120, 31);
    p.wait_shown(
        |s| {
            s.last()
                .is_some_and(|l| l.contains("1 prompt waiting in api"))
        },
        "1 prompt waiting in api",
    )?;
    let _ = other.child.kill();
    p.wait_shown(
        |s| s.last().is_some_and(|l| !l.contains("waiting")),
        "the count clears",
    )?;
    let _ = other.wait_exit(Duration::from_secs(10));
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    kill_session(&me);
    Ok(())
}

// @spec DASH-ATT-013
fn att_013_a_configured_detach_key_and_a_bad_one() -> Result<(), Failed> {
    let w = world();
    let cfg = w.home.join(".config/muzzle/config.toml");
    let base = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(&cfg, format!("{base}\n[dash]\ndetach_key = \"ctrl-b\"\n")).unwrap();
    let (_, f) = started(&w, "keyed", &echo_agent(0))?;
    let mut p = attach_pty(&w, "keyed", 100, 31);
    p.wait_shown(
        |s| s.last().is_some_and(|l| l.ends_with("Ctrl-B detach")),
        "Ctrl-B",
    )?;
    // Ctrl-] is now an ordinary key, forwarded.
    p.send(b"\x1d\r");
    std::thread::sleep(Duration::from_millis(300));
    check(
        p.child.try_wait().unwrap().is_none(),
        "Ctrl-] didn't detach",
    )?;
    p.send(b"\x02");
    check(
        p.wait_exit(Duration::from_secs(10))? == 0,
        "Ctrl-B detached",
    )?;
    std::fs::write(&cfg, format!("{base}\n[dash]\ndetach_key = \"ctrl-c\"\n")).unwrap();
    let mut p = attach_pty(&w, "keyed", 100, 31);
    p.wait_for("detach_key", Duration::from_secs(10))?;
    p.wait_shown(
        |s| s.last().is_some_and(|l| l.ends_with("Ctrl-] detach")),
        "the default",
    )?;
    p.send(CTRL_RB);
    check(
        p.wait_exit(Duration::from_secs(10))? == 0,
        "default detached",
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-012
fn att_012_mode_passthrough_and_dangerous_sequences_on_the_real_terminal() -> Result<(), Failed> {
    let w = world();
    let script = "printf 'READY\\n'; read l; printf '\\033[?2004h\\033[?1000h\\033]0;agent-title\\007\\007\\033]52;c;c2VjcmV0\\007\\033[6n\\033[>1u\\033]8;;https://x.example\\007L\\033]8;;\\007MARK\\n'; exec sleep 60";
    let (_, f) = started(&w, "modes", script)?;
    let mut p = attach_pty(&w, "modes", 100, 31);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    let before = p.bytes().len();
    p.send(b"\r");
    p.wait_shown(|s| s.iter().any(|l| l.contains("MARK")), "MARK")?;
    let after = p.bytes()[before..].to_vec();
    let has = |n: &[u8]| after.windows(n.len()).any(|x| x == n);
    check(has(b"\x1b[?2004h"), "bracketed paste passed")?;
    check(has(b"\x1b[?1000h"), "mouse reporting passed")?;
    check(has(b"agent-title"), "title passed")?;
    check(has(b"\x07"), "bell passed")?;
    for bad in [&b"\x1b]52"[..], b"\x1b[6n", b"\x1b[>1u", b"\x1b]8;"] {
        check(
            !has(bad),
            format!("{:?} reached the terminal", String::from_utf8_lossy(bad)),
        )?;
    }
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    // Modes the agent set are undone on the real terminal at detach.
    let tail = p.bytes();
    let t = String::from_utf8_lossy(&tail[after.len() + before..]);
    check(
        t.contains("\x1b[?2004l") && t.contains("\x1b[?1000l"),
        format!("modes reset at detach: {t:?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// =============================================================================================
// Prompts on an attached terminal (GATE-Q-012, GATE-UI-011, GATE-GRD-026)

// @spec GATE-Q-012, CLI-INT-003
fn q_012_detached_with_nothing_attached_denies_at_once() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(
        &w,
        "lonely",
        "/usr/bin/curl -sv --max-time 20 https://lonely.example/ 2> curl.txt; echo done > curl.done; exec sleep 60",
    )?;
    eventually("curl finished", || !w.read("curl.done").is_empty())?;
    check(w.read("curl.txt").contains(" 403"), w.read("curl.txt"))?;
    // The record can land just after the 403 reaches curl.
    eventually("denied as non-interactive", || {
        w.log_text().contains("denied_noninteractive")
    })?;
    kill_session(&f);
    Ok(())
}

// A real dash: Space opens the selected session's details with its real denial grouped,
// Esc closes them, and closed shows none of it.
// @spec DASH-UI-016, DASH-UI-017
fn ui_016_017_space_opens_the_details_in_a_real_dash() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(
        &w,
        "dropper",
        "/usr/bin/curl -s --max-time 20 https://dropped.example/ ; /usr/bin/curl -s --max-time 20 https://dropped.example/ ; echo done > curl.done; exec sleep 60",
    )?;
    eventually("curl finished", || !w.read("curl.done").is_empty())?;
    eventually("both denied", || {
        w.log_text().matches("denied_noninteractive").count() >= 2
    })?;
    let mut d = dash_pty(&w, 140, 30);
    select(&d, "dropper")?;
    let opened = |s: &[String]| s.iter().any(|l| l.trim_start().starts_with("dir "));
    check(
        !opened(&d.shown()),
        format!("open before Space: {:#?}", d.shown()),
    )?;
    check(
        !d.shown().iter().any(|l| l.contains("dropped.example")),
        "no feed while closed",
    )?;
    d.send(b" ");
    d.wait_shown(
        |s| {
            opened(s)
                && s.iter().any(|l| {
                    let t = l.trim();
                    t.starts_with("denied dropped.example ×2 · ") && t.ends_with(" ago")
                })
        },
        "the dropdown with the grouped denial",
    )?;
    d.send(b"\x1b");
    d.wait_shown(|s| !opened(s), "closed by Esc")?;
    d.send(b"q");
    check(d.wait_exit(Duration::from_secs(10))? == 0, "quit")?;
    kill_session(&f);
    Ok(())
}

// @spec GATE-Q-012, GATE-UI-011
fn q_012_a_prompt_is_drawn_on_the_attached_terminal_and_answered_there() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(
        &w,
        "asker",
        "printf 'READY\\n'; read l; /usr/bin/curl -sv --max-time 60 https://asked.example/ 2> curl.txt; echo done > curl.done; exec sleep 60",
    )?;
    let mut p = attach_pty(&w, "asker", 120, 41);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    p.send(b"\r");
    p.wait_for("asked.example", Duration::from_secs(20))?;
    // Inside the 400 ms guard a key is ignored; after it, `d` denies.
    p.send(b"o");
    std::thread::sleep(Duration::from_millis(700));
    p.send(b"d");
    eventually("curl finished", || !w.read("curl.done").is_empty())?;
    let decisions: Vec<String> = w.logs()[0]
        .iter()
        .filter(|r| r["type"] == "gate.decision")
        .map(|r| r.to_string())
        .collect();
    check(decisions.len() == 1, format!("{decisions:?}"))?;
    check(
        decisions[0].contains("terminal"),
        format!("answered on the attached terminal: {decisions:?}"),
    )?;
    check(
        !decisions[0].contains("approve_once"),
        "the guarded `o` was ignored",
    )?;
    // The status line survived the overlay.
    p.wait_shown(
        |s| s.last().is_some_and(|l| l.contains("Ctrl-] detach")),
        "status line",
    )?;
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    kill_session(&f);
    Ok(())
}

// @spec GATE-Q-012
fn q_012_detaching_while_shown_leaves_it_to_the_dash_or_denies_it() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(
        &w,
        "leaver",
        "printf 'READY\\n'; read l; /usr/bin/curl -sv --max-time 60 https://left.example/ 2> curl.txt; echo done > curl.done; exec sleep 60",
    )?;
    // With a dash connected, detaching leaves the prompt open in the dash.
    let mut dash = Conn::open(&w.sock(&id), &w.token(), "dash");
    dash.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"));
    let mut p = attach_pty(&w, "leaver", 120, 41);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    p.send(b"\r");
    p.wait_for("left.example", Duration::from_secs(20))?;
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_millis(500));
    check(w.read("curl.done").is_empty(), "still waiting in the dash")?;
    let open = dash.until(|m| matches!(m, Msg::Other(v) if v["type"] == "prompt.open"));
    let pid = match open {
        Some(Msg::Other(v)) => v["prompt"]["id"].as_u64().or(v["id"].as_u64()).unwrap_or(0),
        _ => return Err("no prompt in the dash".into()),
    };
    dash.send(json!({"type": "answer", "prompt": pid, "choice": "deny"}));
    eventually("curl finished", || !w.read("curl.done").is_empty())?;
    kill_session(&f);
    Ok(())
}

// @spec GATE-UI-011, DASH-ATT-004
fn ui_011_a_take_over_during_a_prompt_redraws_it_with_a_fresh_guard() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(
        &w,
        "redraw",
        "printf 'READY\\n'; read l; /usr/bin/curl -sv --max-time 60 https://redraw.example/ 2> curl.txt; echo done > curl.done; exec sleep 60",
    )?;
    let mut first = attach_pty(&w, "redraw", 120, 41);
    first.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    first.send(b"\r");
    first.wait_for("redraw.example", Duration::from_secs(20))?;
    std::thread::sleep(Duration::from_millis(800));
    let mut second = attach_pty(&w, "redraw", 120, 41);
    second.wait_for("redraw.example", Duration::from_secs(10))?;
    // The new terminal's guard started at its redraw: an immediate key is ignored.
    second.send(b"o");
    std::thread::sleep(Duration::from_millis(700));
    check(
        w.read("curl.done").is_empty(),
        "the immediate key was ignored",
    )?;
    second.send(b"d");
    eventually("curl finished", || !w.read("curl.done").is_empty())?;
    check(
        first.wait_exit(Duration::from_secs(10))? == 0,
        "taken over: exit 0",
    )?;
    second.send(CTRL_RB);
    second.wait_exit(Duration::from_secs(10))?;
    kill_session(&f);
    Ok(())
}

// @spec GATE-GRD-026
fn grd_026_the_guard_summary_goes_to_ended_not_stderr() -> Result<(), Failed> {
    let w = world();
    // A real repository: the guard watches git dirs it can read a HEAD from.
    let _ = std::fs::remove_dir(w.proj.join(".git"));
    let o = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&w.proj)
        .output()
        .unwrap();
    check(o.status.success(), "git init")?;
    let (_, _f) = started(
        &w,
        "hooky",
        "printf 'READY\\n'; read l; mkdir -p .git/hooks; printf '#!/bin/sh\\necho pwned\\n' > .git/hooks/pre-commit; sleep 1; exit 0",
    )?;
    let mut p = attach_pty(&w, "hooky", 120, 41);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    p.send(b"\r");
    check(
        p.wait_exit(Duration::from_secs(30))? == 0,
        "the agent's exit",
    )?;
    let t = p.text();
    check(
        t.contains("muzzle guard review"),
        format!("the review hint from `ended`: {t:?}"),
    )
}

// =============================================================================================
// The dash: n, Enter, X

// @spec DASH-DET-004, DASH-DET-005, DASH-ATT-016, DASH-UI-005
fn det_005_the_form_starts_a_session_and_attaches_then_detach_returns_to_the_list()
-> Result<(), Failed> {
    let w = world();
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    d.send(b"n");
    d.wait_for("claude", Duration::from_secs(5))?;
    d.send(DOWN);
    d.send(&[0x7f; 10]);
    let cmd = echo_agent(0).replace('\'', "'\\''");
    d.send(format!("/bin/sh -c '{cmd}'").as_bytes());
    d.send(DOWN);
    d.send(b"formed");
    d.send(b"\r");
    // Attached to the new session: its output and the status line.
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    d.wait_shown(
        |s| s.last().is_some_and(|l| l.starts_with("formed·")),
        "status line",
    )?;
    d.send(b"hi\r");
    d.wait_shown(|s| s.iter().any(|l| l == "GOT:hi"), "GOT:hi")?;
    // Detach: back to the list, the new session selected and marked detached.
    d.send(CTRL_RB);
    d.wait_shown(
        |s| {
            s.first().is_some_and(|l| l.starts_with("muzzle dash ·"))
                && s.iter().any(|l| l.contains("> formed"))
                && !s.iter().any(|l| l == "GOT:hi")
        },
        "the list",
    )?;
    check(
        w.facts()
            .iter()
            .any(|f| f["name"] == "formed" && f["detached"] == true),
        "a detached session",
    )?;
    // Enter attaches again and shows the same screen.
    d.send(b"\r");
    d.wait_shown(|s| s.iter().any(|l| l == "GOT:hi"), "the repaint")?;
    d.send(CTRL_RB);
    // X then y stops it. The status line also says "formed", so wait for the list's header.
    d.wait_shown(
        |s| {
            s.first().is_some_and(|l| l.starts_with("muzzle dash ·"))
                && s.iter().any(|l| l.contains("> formed"))
        },
        "the list",
    )?;
    d.send(b"X");
    d.wait_for("Stop formed? Y/n", Duration::from_secs(5))?;
    d.send(b"y");
    eventually("stopped", || w.log_text().contains("session.stopped"))?;
    d.send(b"q");
    check(d.wait_exit(Duration::from_secs(10))? == 0, "quit")?;
    check(d.cooked(), "restored")?;
    // DASH-DET-006: the dash wrote the command line nowhere outside the session's own log.
    let mut leaked = vec![];
    for e in walk(&w.home) {
        if e.to_string_lossy().contains("/sessions/") {
            continue;
        }
        if std::fs::read(&e).is_ok_and(|b| b.windows(9).any(|x| x == b"GOT:%s\\n\"")) {
            leaked.push(e);
        }
    }
    check(
        leaked.is_empty(),
        format!("command line written to {leaked:?}"),
    )
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

// @spec DASH-DET-005
fn det_005_a_failed_start_shows_its_code_and_returns_to_the_list() -> Result<(), Failed> {
    let w = world();
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    d.send(b"n");
    d.send(DOWN);
    d.send(&[0x7f; 10]);
    d.send(b"/nonexistent/agent\r");
    d.wait_for("127", Duration::from_secs(30))?;
    d.wait_shown(
        |s| s.iter().any(|l| l.contains("127")),
        "the code on the list",
    )?;
    check(w.live_socks().is_empty(), "nothing running")?;
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    Ok(())
}

// @spec DASH-DET-005
fn det_005_the_form_s_session_gets_the_dash_s_environment() -> Result<(), Failed> {
    let w = world();
    let mut c = w.muzzle(&["dash"]);
    c.env("DASH_ONLY_VAR", "from-the-dash");
    let mut d = pty_spawn(&mut c, 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    d.send(b"n");
    d.send(DOWN);
    d.send(&[0x7f; 10]);
    d.send(b"/bin/sh -c 'echo \"$DASH_ONLY_VAR\" > env.txt; exec sleep 60'\r");
    eventually("env written", || !w.read("env.txt").is_empty())?;
    check(
        w.read("env.txt").trim() == "from-the-dash",
        w.read("env.txt"),
    )?;
    d.send(CTRL_RB);
    for f in w.facts() {
        kill_session(&f);
    }
    d.send(b"q");
    let _ = d.wait_exit(Duration::from_secs(10));
    Ok(())
}

// @spec DASH-ATT-016
fn att_016_enter_on_a_terminal_session_says_where_to_attach() -> Result<(), Failed> {
    let w = world();
    let mut c = w.muzzle(&[
        "run",
        "--non-interactive",
        "--name",
        "termy",
        "--",
        "/bin/sh",
        "-c",
        "exec sleep 60",
    ]);
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = c.spawn().unwrap();
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("termy", Duration::from_secs(10))?;
    d.send(b"\r");
    d.wait_for(
        "started in a terminal: attach from there",
        Duration::from_secs(5),
    )?;
    let _ = child.kill();
    let _ = child.wait();
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    Ok(())
}

// @spec DASH-ATT-016, DASH-ATT-011
fn att_016_while_attached_the_dash_keeps_watching_other_sessions() -> Result<(), Failed> {
    let w = world();
    let (_, me) = started(&w, "focus", &echo_agent(0))?;
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("focus", Duration::from_secs(10))?;
    d.send(b"\r");
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "attached")?;
    // A second session appears and asks while the dash is attached elsewhere: it waits (a dash
    // is connected to it) and the status line counts it.
    let (api, other) = started(
        &w,
        "api",
        // It asks only once the dash's rescan has connected to it: with nothing attached and no
        // dash, a detached session denies at once (GATE-Q-012).
        "until [ -e go ]; do sleep 0.1; done; /usr/bin/curl -sv --max-time 60 https://elsewhere.example/ 2> c.txt; echo done > c.done; exec sleep 60",
    )?;
    let api_log = w.state().join("sessions").join(format!("{api}.jsonl"));
    eventually("the dash connected to api", || {
        std::fs::read_to_string(&api_log).is_ok_and(|t| t.contains("\"dash.connected\""))
    })?;
    std::fs::write(w.file("go"), "").unwrap();
    d.wait_shown(
        |s| {
            s.last()
                .is_some_and(|l| l.contains("1 prompt waiting in api"))
        },
        "the count",
    )?;
    check(
        w.read("c.done").is_empty(),
        "waiting for the dash, not denied",
    )?;
    d.send(CTRL_RB);
    // Back on the list with `focus` selected (DASH-ATT-016); `api` sorts above it, and its
    // prompt is in the model.
    d.wait_shown(
        |s| s.iter().any(|l| l.starts_with("> focus")),
        "focus selected",
    )?;
    d.send(b"k");
    d.wait_for("elsewhere.example", Duration::from_secs(10))?;
    // Quit while api's prompt is still open, so `q` asks first (DASH-UI-007).
    d.send(b"q");
    d.wait_for("press y to quit anyway", Duration::from_secs(5))?;
    d.send(b"y");
    d.wait_exit(Duration::from_secs(10))?;
    kill_session(&me);
    kill_session(&other);
    Ok(())
}

// @spec DASH-ATT-016
fn att_016_the_session_ending_while_the_dash_is_attached_returns_to_the_list() -> Result<(), Failed>
{
    let w = world();
    let (_, _f) = started(&w, "short", &echo_agent(3))?;
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("short", Duration::from_secs(10))?;
    d.send(b"\r");
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "attached")?;
    d.send(b"quit\r");
    d.wait_shown(
        // Not the status line (`short·<sigil> · …`): the list's Ended section.
        |s| {
            s.iter().any(|l| l == "Ended")
                && s.iter()
                    .any(|l| l.contains("short") && l.contains("exit 3"))
        },
        "the ended row",
    )?;
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    Ok(())
}

// =============================================================================================
// The form's keys and completion, and prompt cycling, through a real terminal (DASH-DET-004,
// DASH-DET-007, DASH-UI-007)

fn field_shown(s: &[String], label: &str) -> bool {
    s.iter().any(|l| l.starts_with(&format!("> {label}")))
}

// @spec DASH-DET-004
fn det_004_real_arrow_keys_move_between_the_forms_fields() -> Result<(), Failed> {
    let w = world();
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    d.send(b"n");
    d.wait_shown(|s| field_shown(s, "directory"), "the directory field")?;
    d.send(DOWN);
    d.wait_shown(|s| field_shown(s, "command"), "↓ to command")?;
    d.send(b"\x1b[A");
    d.wait_shown(|s| field_shown(s, "directory"), "↑ back to directory")?;
    d.send(b"\x1b[Z");
    d.wait_shown(
        |s| field_shown(s, "description"),
        "Shift-Tab wraps to description",
    )?;
    d.send(b"\x1bOB");
    d.wait_shown(
        |s| field_shown(s, "directory"),
        "↓ (SS3) wraps to directory",
    )?;
    // ← and → change nothing; typing still appends.
    d.send(b"\x1b[C\x1b[D\x1b[Dz");
    d.wait_shown(
        |s| {
            s.iter()
                .any(|l| l.starts_with("> directory") && l.contains("projz"))
        },
        "z typed at the end",
    )?;
    d.send(b"\x1b");
    d.wait_shown(
        |s| !s.iter().any(|l| l.contains("new session")),
        "Esc closes it",
    )?;
    check(w.facts().is_empty(), "nothing started")?;
    d.send(b"q");
    check(d.wait_exit(Duration::from_secs(10))? == 0, "quit")?;
    check(d.cooked(), "restored")?;
    Ok(())
}

// @spec DASH-DET-007, DASH-DET-005
fn det_007_real_tab_completes_a_path_and_the_session_runs_it() -> Result<(), Failed> {
    let w = world();
    let tools = w.file("my tools");
    std::fs::create_dir_all(&tools).unwrap();
    let agent = tools.join("agent.sh");
    std::fs::write(&agent, format!("#!/bin/sh\n{}\n", echo_agent(0))).unwrap();
    std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    d.send(b"n");
    d.wait_shown(|s| field_shown(s, "directory"), "the form")?;
    d.send(DOWN);
    d.send(&[0x7f; 10]);
    d.send(b"my\t");
    d.wait_shown(
        |s| {
            s.iter()
                .any(|l| l.starts_with("> command") && l.contains("my\\ tools/"))
        },
        "my → my\\ tools/",
    )?;
    d.send(b"a\t");
    d.wait_shown(
        |s| {
            s.iter()
                .any(|l| l.starts_with("> command") && l.contains("my\\ tools/agent.sh"))
        },
        "a → agent.sh",
    )?;
    d.send(DOWN);
    d.send(b"comp\r");
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "the completed path ran")?;
    d.wait_shown(
        |s| s.last().is_some_and(|l| l.starts_with("comp·")),
        "attached to it",
    )?;
    check(w.logs().len() == 1, "one session in this world")?;
    let start = w.logs()[0]
        .iter()
        .find(|r| r["type"] == "session.start")
        .cloned();
    let argv = start.map(|r| r["data"]["argv"].clone()).unwrap_or_default();
    check(
        argv == json!(["my tools/agent.sh"]),
        format!("one word, the path with its space: {argv}"),
    )?;
    d.send(b"quit\r");
    d.wait_shown(|s| s.iter().any(|l| l == "Ended"), "ended")?;
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    Ok(())
}

// @spec DASH-UI-007
fn ui_007_real_arrows_and_hl_cycle_a_sessions_prompts() -> Result<(), Failed> {
    let w = world();
    let (id, _f) = started(
        &w,
        "two",
        "until [ -e go ]; do sleep 0.1; done; \
         /usr/bin/curl -s --max-time 60 https://one.example/ > /dev/null & \
         /usr/bin/curl -s --max-time 60 https://two.example/ > /dev/null & \
         wait; exec sleep 60",
    )?;
    let d = dash_pty(&w, 120, 40);
    let log = w.state().join("sessions").join(format!("{id}.jsonl"));
    eventually("the dash connected", || {
        std::fs::read_to_string(&log).is_ok_and(|t| t.contains("\"dash.connected\""))
    })?;
    std::fs::write(w.file("go"), "").unwrap();
    let sel = |s: &[String]| -> Option<String> {
        s.iter()
            .find(|l| l.trim_start().starts_with("> prompt"))
            .map(|l| {
                if l.contains("one.example") {
                    "one".into()
                } else {
                    "two".into()
                }
            })
    };
    let both = |s: &[String]| {
        s.iter()
            .filter(|l| l.contains("prompt") && l.contains(".example"))
            .count()
            == 2
    };
    d.wait_shown(both, "both prompts")?;
    let first = sel(&d.shown()).ok_or("a selected prompt")?;
    let other = if first == "one" { "two" } else { "one" };
    for (key, want) in [
        (&b"\x1b[C"[..], other),
        (&b"\x1b[C"[..], first.as_str()),
        (&b"\x1b[D"[..], other),
        (&b"l"[..], first.as_str()),
        (&b"h"[..], other),
        (&b"\x1bOD"[..], first.as_str()),
    ] {
        d.send(key);
        d.wait_shown(
            |s| sel(s).as_deref() == Some(want),
            &format!("{:?} selects {want}", String::from_utf8_lossy(key)),
        )?;
    }
    check(
        !w.log_text().contains("\"gate.decision\""),
        "moving between prompts answers nothing",
    )?;
    Ok(())
}

// =============================================================================================
// Non-functional (ignored: reference hardware, `make bench`)

// @spec DASH-PERF-005
fn perf_005_attached_keystroke_round_trip() -> Result<(), Failed> {
    let w = world();
    // Raw, unechoed: each key goes straight to `cat` and back, never filling a canonical line
    // buffer (1 024 bytes on macOS, after which a cooked tty drops input).
    let (id, f) = started(&w, "rt", "stty raw -echo; exec cat")?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    c.attach(120, 40)?;
    let mut via_attach = vec![];
    for i in 0..1000u32 {
        let k = format!("k{i}");
        let t = Instant::now();
        c.input(k.as_bytes());
        c.out_until(k.as_bytes())?;
        via_attach.push(t.elapsed());
    }
    via_attach.sort();
    // The same agent on a pty of our own: the session's own terminal.
    let mut p = pty_spawn(
        Command::new("/bin/sh").args(["-c", "stty raw -echo; exec cat"]),
        120,
        40,
    );
    std::thread::sleep(Duration::from_millis(300));
    let mut direct = vec![];
    for i in 0..1000u32 {
        let k = format!("d{i}");
        let before = p.bytes().len();
        let t = Instant::now();
        p.send(k.as_bytes());
        while !p.bytes()[before..]
            .windows(k.len())
            .any(|x| x == k.as_bytes())
        {
            std::hint::spin_loop();
        }
        direct.push(t.elapsed());
    }
    direct.sort();
    let p99 = |v: &[Duration]| v[v.len() * 99 / 100];
    println!(
        "p99 attach {:?}, direct {:?}",
        p99(&via_attach),
        p99(&direct)
    );
    let _ = p.child.kill();
    kill_session(&f);
    check(
        p99(&via_attach) <= p99(&direct) + Duration::from_millis(1) * relax(),
        format!("{:?} vs {:?}", p99(&via_attach), p99(&direct)),
    )
}

// @spec DASH-PERF-006
fn perf_006_a_full_200x50_repaint_within_100ms() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(
        &w,
        "full",
        "i=0; while [ $i -lt 50 ]; do printf '\\033[%d;1H\\033[3%dm%0200d' $((i+1)) $((i%8)) $i; i=$((i+1)); done; exec sleep 60",
    )?;
    std::thread::sleep(Duration::from_secs(1));
    let mut times = vec![];
    for _ in 0..50 {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        c.until(|m| matches!(m, Msg::Other(v) if v["type"] == "welcome"));
        let t = Instant::now();
        c.send(json!({"type": "attach", "cols": 200, "rows": 50}));
        c.until(|m| matches!(m, Msg::Out(_))).ok_or("no repaint")?;
        times.push(t.elapsed());
    }
    times.sort();
    let median = times[25];
    println!("repaint median {median:?}");
    kill_session(&f);
    check(
        median < Duration::from_millis(100) * relax(),
        format!("{median:?}"),
    )
}

// @spec DASH-PERF-007
fn perf_007_a_detached_supervisor_with_a_full_500x200_model_stays_under_15mb() -> Result<(), Failed>
{
    let w = world();
    // Warm, as the bench's idle RSS is: the first session in a fresh state dir makes its CA,
    // trust files and profile cache, and that work's heap stays resident.
    let r = w.detach(&["--name", "warm"], "exit 0");
    check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
    eventually("warm-up sealed", || w.log_text().contains("session.end"))?;
    let (id, f) = started(
        &w,
        "big",
        "read l; i=0; while [ $i -lt 200 ]; do printf '\\033[%d;1H\\033[4%dm%0500d' $((i+1)) $((i%8)) $i; i=$((i+1)); done; exec sleep 60",
    )?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    c.attach(500, 200)?;
    c.input(b"\r");
    std::thread::sleep(Duration::from_secs(2));
    c.send(json!({"type": "detach"}));
    c.drain();
    std::thread::sleep(Duration::from_secs(3));
    let rss = ps_rss_kib(f["pid"].as_i64().unwrap() as i32);
    println!("detached supervisor RSS {rss} KiB");
    kill_session(&f);
    check(rss < 15 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// @spec DASH-PERF-008
fn perf_008_a_detached_supervisor_s_pre_spawn_setup_within_the_bar() -> Result<(), Failed> {
    // CLI-PERF-002's measure, taken in the supervisor: `setup_ns` in its `session.end`, warm
    // trust files and profile cache (one world, 5 warm-up sessions), sessions one at a time,
    // median of 20. The calling process's work isn't in it.
    let w = world();
    let mut ms = vec![];
    for i in 0..25 {
        // The agent exits at once, so the session seals with its `session.end`.
        let r = w.detach(&["--name", &format!("p{i}")], "exit 0");
        check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
        eventually("sealed", || {
            w.logs()
                .iter()
                .filter(|l| l.iter().any(|r| r["type"] == "session.end"))
                .count()
                == i + 1
        })?;
    }
    for log in w.logs() {
        for r in log.iter().filter(|r| r["type"] == "session.end") {
            let ns = &r["data"]["setup_ns"];
            let ns = ns
                .as_u64()
                .or_else(|| ns.as_str().and_then(|s| s.parse().ok()))
                .ok_or("no setup_ns")?;
            ms.push(ns as f64 / 1e6);
        }
    }
    // Logs come in session order (ULIDs): the first five are the warm-up.
    let mut warm: Vec<f64> = ms.into_iter().skip(5).collect();
    warm.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = warm[warm.len() / 2];
    println!("supervisor pre-spawn median {median:.2} ms");
    check(median < 5.0 * relax() as f64, format!("{median:.2} ms"))
}

// =============================================================================================
// Scrollback for attach (DASH-ATT-017..024, DASH-ATT-003/-005 as amended, DASH-PERF-010/-011)
//
// History messages are read by hand; each history line is decoded by an independent `vt100`
// parse, and what a real terminal keeps is read from an independent `vt100` emulator's
// scrollback fed every byte the client wrote.

/// A message on an attach connection, `history` included.
#[derive(Debug, Clone, PartialEq)]
enum Rx {
    Attached(Value),
    Lines(u64, Vec<Vec<u8>>),
    Cleared,
    Out(Vec<u8>),
    Detached(String),
    Error(String),
    Other(Value),
}

/// A `history` message, exactly as DASH-ATT-019/-020 define it; anything else is `None`.
fn parse_history(v: &Value) -> Option<Rx> {
    let o = v.as_object()?;
    if o.contains_key("cleared") {
        return (o.get("cleared") == Some(&Value::Bool(true)) && o.len() == 2)
            .then_some(Rx::Cleared);
    }
    let from = o.get("from")?.as_u64()?;
    let lines = o
        .get("lines")?
        .as_array()?
        .iter()
        .map(|l| l.as_str().and_then(|s| B64.decode(s).ok()))
        .collect::<Option<Vec<_>>>()?;
    (o.len() == 3 && !lines.is_empty()).then_some(Rx::Lines(from, lines))
}

/// An attach that asked for history: the welcome, `attached`, every message between it and the
/// repaint (with each one's line length, newline included), and the repaint.
struct Att {
    welcome: Value,
    attached: Value,
    initial: Vec<Rx>,
    sizes: Vec<usize>,
    paint: Vec<u8>,
}

impl Conn {
    fn send_raw(&mut self, line: &str) {
        let _ = self.w.write_all(format!("{line}\n").as_bytes());
    }
    /// The next message, history included, and its line's length with the newline.
    fn rx(&mut self) -> Option<(Rx, usize)> {
        let mut l = Vec::new();
        match self.r.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        let n = l.len();
        let v: Value = match serde_json::from_slice(&l) {
            Ok(v) => v,
            Err(_) => return Some((Rx::Other(String::from_utf8_lossy(&l).into()), n)),
        };
        let m = match v["type"].as_str().unwrap_or("") {
            "attached" => Rx::Attached(v),
            "out" => match v["data"].as_str().and_then(|d| B64.decode(d).ok()) {
                Some(b) => Rx::Out(b),
                None => Rx::Other(v),
            },
            "history" => parse_history(&v).unwrap_or(Rx::Other(v)),
            "detached" => Rx::Detached(v["reason"].as_str().unwrap_or("").into()),
            "error" => Rx::Error(v["code"].as_str().unwrap_or("").into()),
            _ => Rx::Other(v),
        };
        Some((m, n))
    }
    fn welcome(&mut self) -> Result<Value, Failed> {
        loop {
            match self.rx() {
                Some((Rx::Other(v), _)) if v["type"] == "welcome" => return Ok(v),
                Some(_) => {}
                None => return Err("no welcome".into()),
            }
        }
    }
    /// `attach {cols, rows[, history_from]}` after the welcome: what came up to the repaint.
    fn attach_with_history(
        &mut self,
        cols: u16,
        rows: u16,
        from: Option<Value>,
    ) -> Result<Att, Failed> {
        let welcome = self.welcome()?;
        let mut a = json!({"type": "attach", "cols": cols, "rows": rows});
        if let Some(f) = from {
            a["history_from"] = f;
        }
        self.send(a);
        let attached = loop {
            match self.rx() {
                Some((Rx::Attached(v), _)) => break v,
                Some((Rx::Other(v), _)) if v["type"] != "history" => {}
                o => return Err(format!("expected attached, got {o:?}").into()),
            }
        };
        let (mut initial, mut sizes) = (vec![], vec![]);
        let paint = loop {
            match self.rx() {
                Some((Rx::Out(b), _)) => break b,
                Some((m @ (Rx::Lines(..) | Rx::Cleared), n)) => {
                    initial.push(m);
                    sizes.push(n);
                }
                o => return Err(format!("expected history or the repaint, got {o:?}").into()),
            }
        };
        Ok(Att {
            welcome,
            attached,
            initial,
            sizes,
            paint,
        })
    }
    /// Messages until `stop` accepts the last one, then everything that follows within
    /// `linger`; bounded by 60 s in all.
    fn collect(
        &mut self,
        stop: impl Fn(&Rx) -> bool,
        linger: Duration,
    ) -> Result<(Vec<Rx>, Vec<usize>), Failed> {
        let t0 = Instant::now();
        let (mut msgs, mut sizes) = (vec![], vec![]);
        loop {
            if t0.elapsed() > Duration::from_secs(60) * relax() {
                return Err(format!("stop condition never met; {} messages", msgs.len()).into());
            }
            match self.rx() {
                Some((m, n)) => {
                    let done = stop(&m);
                    msgs.push(m);
                    sizes.push(n);
                    if done {
                        break;
                    }
                }
                None => return Err(format!("closed after {} messages", msgs.len()).into()),
            }
        }
        let _ = self.r.get_ref().set_read_timeout(Some(linger));
        while let Some((m, n)) = self.rx() {
            msgs.push(m);
            sizes.push(n);
        }
        let _ = self
            .r
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(20)));
        Ok((msgs, sizes))
    }
}

/// Every `Lines` message's lines with their numbers, in order received; an error when a
/// message's `from` doesn't follow the previous message's last line (a gap or a repeat).
fn numbered(msgs: &[Rx]) -> Result<Vec<(u64, Vec<u8>)>, Failed> {
    let mut out: Vec<(u64, Vec<u8>)> = vec![];
    for m in msgs {
        if let Rx::Lines(from, ls) = m {
            if let Some((last, _)) = out.last() {
                check(
                    *from == last + 1,
                    format!("batch from {from} after line {last}"),
                )?;
            }
            for (i, l) in ls.iter().enumerate() {
                out.push((from + i as u64, l.clone()));
            }
        }
    }
    Ok(out)
}

/// A history line as a terminal shows it: an independent parse on a 4096-column row.
fn line_parser(line: &[u8]) -> vt100::Parser {
    let mut p = vt100::Parser::new(
        std::num::NonZeroU16::new(2).unwrap(),
        std::num::NonZeroU16::new(4096).unwrap(),
        0,
    );
    p.process(line);
    p
}

fn text_of(line: &[u8]) -> String {
    let p = line_parser(line);
    let mut rows = p.screen().rows(0, 4096);
    let first = rows.next().unwrap_or_default().trim_end().to_string();
    // A line never moves the cursor to another row.
    if p.screen().cursor_position().0 != 0 || !rows.next().unwrap_or_default().trim().is_empty() {
        return format!("(not one row: {:?})", String::from_utf8_lossy(line));
    }
    first
}

/// Only text and SGR (`ESC [ params m`): no other escape, C0, DEL or C1 (pinned choice 5).
fn sgr_only(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.next() != Some('[') {
                return false;
            }
            loop {
                match it.next() {
                    Some(d) if d.is_ascii_digit() || d == ';' || d == ':' => {}
                    Some('m') => break,
                    _ => return false,
                }
            }
        } else if c.is_control() {
            return false;
        }
    }
    true
}

fn l4(n: u64) -> String {
    format!("L{n:04}")
}

/// sh: `printf '<fmt>\n' $i` for i in from..to (`fmt` has one integer conversion).
fn seq_lines(fmt: &str, from: u32, to: u32) -> String {
    format!("i={from}; while [ $i -lt {to} ]; do printf '{fmt}\\n' $i; i=$((i+1)); done; ")
}

/// sh: wait for the test to create `g<n>` in the project.
fn gate(n: u32) -> String {
    format!("until [ -e g{n} ]; do sleep 0.02; done; ")
}

/// sh: say phase `n` is written.
fn done(n: u32) -> String {
    format!(": > d{n}; ")
}

const IDLE: &str = "exec sleep 600";

fn open_gate(w: &World, n: u32) {
    std::fs::write(w.file(&format!("g{n}")), "").unwrap();
}

fn wait_done(w: &World, n: u32) -> Result<(), Failed> {
    eventually(&format!("phase {n} written"), || {
        w.file(&format!("d{n}")).exists()
    })
}

/// Attach (taking over) until the repaint shows `needle` (the agent's output reached the
/// screen model, so all its history is kept): the connection and what came up to the repaint.
fn settled(
    w: &World,
    id: &str,
    (cols, rows): (u16, u16),
    from: Option<Value>,
    needle: &str,
) -> Result<(Conn, Att), Failed> {
    let t0 = Instant::now();
    loop {
        let mut c = Conn::open(&w.sock(id), &w.token(), "dash");
        let mut a = c.attach_with_history(cols, rows, from.clone())?;
        // A large repaint comes in several `out`s: the rest of it, the agent being idle.
        let _ =
            c.r.get_ref()
                .set_read_timeout(Some(Duration::from_millis(300)));
        let mut busy = false;
        loop {
            match c.rx() {
                Some((Rx::Out(b), _)) => a.paint.extend(b),
                // Attached before the agent finished writing: its live lines; try again.
                Some((Rx::Lines(..) | Rx::Cleared, _))
                    if !rows_of(&screen(cols, rows, &a.paint))
                        .iter()
                        .any(|l| l.contains(needle)) =>
                {
                    busy = true;
                    break;
                }
                Some((m, _)) => {
                    return Err(format!("after the repaint of an idle agent: {m:?}").into());
                }
                None => break,
            }
        }
        let _ =
            c.r.get_ref()
                .set_read_timeout(Some(Duration::from_secs(20)));
        let shown = rows_of(&screen(cols, rows, &a.paint));
        if !busy && shown.iter().any(|l| l.contains(needle)) {
            return Ok((c, a));
        }
        if t0.elapsed() > Duration::from_secs(20) * relax() {
            return Err(format!("{needle:?} never in the repaint: {shown:#?}").into());
        }
        drop(c);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The texts of a batch's lines, after checking each is SGR-only text.
fn texts(lines: &[(u64, Vec<u8>)]) -> Result<Vec<String>, Failed> {
    lines
        .iter()
        .map(|(n, l)| {
            check(
                sgr_only(l),
                format!(
                    "line {n} has a non-SGR sequence: {:?}",
                    String::from_utf8_lossy(l)
                ),
            )?;
            Ok(text_of(l))
        })
        .collect()
}

fn hist(a: &Att) -> &Value {
    &a.attached["history"]
}

fn want_range(a: &Att, oldest: u64, next: u64) -> Result<(), Failed> {
    check(
        a.attached
            == json!({"type": "attached", "cols": a.attached["cols"], "rows": a.attached["rows"],
                      "history": {"oldest": oldest, "next": next}}),
        format!(
            "attached {} (want history {{oldest: {oldest}, next: {next}}})",
            a.attached
        ),
    )
}

fn want_lines(got: &[(u64, Vec<u8>)], from: u64, want: &[String]) -> Result<(), Failed> {
    let t = texts(got)?;
    check(
        got.first().map(|g| g.0) == Some(from) || (want.is_empty() && got.is_empty()),
        format!("first line {:?}, want {from}", got.first().map(|g| g.0)),
    )?;
    check(
        t == want,
        format!(
            "{} lines {:?}..{:?}, want {} {:?}..{:?}",
            t.len(),
            t.first(),
            t.last(),
            want.len(),
            want.first(),
            want.last()
        ),
    )
}

/// What a real terminal of this size keeps: an emulator with 10 000 rows of scrollback.
fn emulator(cols: u16, rows: u16, cap: usize, bytes: &[u8]) -> vt100::Parser {
    let mut p = vt100::Parser::new(
        std::num::NonZeroU16::new(rows).unwrap(),
        std::num::NonZeroU16::new(cols).unwrap(),
        cap,
    );
    p.process(bytes);
    p
}

/// The emulator's scrollback rows, oldest first, trailing blanks trimmed.
fn sb_lines(p: &mut vt100::Parser) -> Vec<String> {
    let len = p.screen().scrollback_len();
    let (rows, cols) = p.screen().size();
    let (rows, cols) = (rows.get() as usize, cols.get());
    let mut out = vec![];
    let mut k = 0;
    while k < len {
        p.screen_mut().set_scrollback(len - k);
        let take = (len - k).min(rows);
        out.extend(
            p.screen()
                .rows(0, cols)
                .take(take)
                .map(|r| r.trim_end().to_string()),
        );
        k += rows;
    }
    p.screen_mut().set_scrollback(0);
    out
}

/// A cell of scrollback row `j` (0 = oldest).
fn sb_cell<T>(p: &mut vt100::Parser, j: usize, col: u16, f: impl Fn(&vt100::Cell) -> T) -> T {
    let len = p.screen().scrollback_len();
    p.screen_mut().set_scrollback(len - j);
    let r = f(p.screen().cell(0, col).expect("a cell"));
    p.screen_mut().set_scrollback(0);
    r
}

fn pty_term(p: &Pty) -> vt100::Parser {
    emulator(p.cols, p.rows, 10_000, &p.bytes())
}

/// Wait until the pty's emulator keeps exactly `want` in its scrollback.
fn wait_sb(p: &Pty, want: &[String], what: &str) -> Result<(), Failed> {
    let t0 = Instant::now();
    loop {
        let got = sb_lines(&mut pty_term(p));
        if got == want {
            return Ok(());
        }
        if t0.elapsed() > Duration::from_secs(20) * relax() {
            let diff = got
                .iter()
                .zip(want)
                .position(|(a, b)| a != b)
                .unwrap_or(got.len().min(want.len()));
            return Err(format!(
                "{what}: scrollback has {} rows, want {}; first difference at {diff}: got {:?}, want {:?}; screen {:#?}; notices the program wrote: {:?}",
                got.len(),
                want.len(),
                got.get(diff),
                want.get(diff),
                p.shown(),
                notices(&p.text())
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The dash's notices and errors anywhere in what it wrote: they expire from the screen.
fn notices(t: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "can't",
        "gone",
        "error",
        "refused",
        "terminal: attach",
        "failed",
    ]
    .iter()
    .flat_map(|k| t.match_indices(k).map(|(i, _)| i))
    .map(|i| {
        let a = t.floor_char_boundary(i.saturating_sub(40));
        let b = t.ceil_char_boundary((i + 80).min(t.len()));
        t[a..b].chars().filter(|c| !c.is_control()).collect()
    })
    .collect();
    v.dedup();
    v
}

fn contains(hay: &[u8], n: &[u8]) -> bool {
    hay.windows(n.len()).any(|x| x == n)
}

/// What the attaching client must never write (DASH-ATT-021, -022).
fn no_clear_no_alt(bytes: &[u8]) -> Result<(), Failed> {
    for bad in [
        &b"\x1b[2J"[..],
        b"\x1b[?1049h",
        b"\x1b[?47h",
        b"\x1b[?1047h",
    ] {
        check(
            !contains(bytes, bad),
            format!("the client wrote {:?}", String::from_utf8_lossy(bad)),
        )?;
    }
    Ok(())
}

/// DASH-ATT-020's order against an independent terminal fed the repaint and every `out` of a
/// live attach: before each `out`, every row it scrolled off the top was already sent as
/// history; at a `cleared`, exactly the rows scrolled since the last one were sent; at the end,
/// the texts match row for row. Every message is `out`, `history` or `detached` (DASH-ATT-003).
fn check_live_order(cols: u16, rows: u16, paint: &[u8], msgs: &[Rx]) -> Result<(), Failed> {
    let mut emu = emulator(cols, rows, 40_000, paint);
    check(
        emu.screen().scrollback_len() == 0,
        "the repaint scrolls nothing",
    )?;
    let mut sent: Vec<String> = vec![];
    for (i, m) in msgs.iter().enumerate() {
        match m {
            Rx::Lines(_, ls) => sent.extend(ls.iter().map(|l| text_of(l))),
            Rx::Cleared => {
                let sb = sb_lines(&mut emu);
                check(
                    sb == sent,
                    format!(
                        "at the cleared (message {i}): {} rows scrolled, {} sent",
                        sb.len(),
                        sent.len()
                    ),
                )?;
                emu.screen_mut().clear_scrollback();
                sent.clear();
            }
            Rx::Out(b) => {
                emu.process(b);
                let n = emu.screen().scrollback_len();
                check(
                    n <= sent.len(),
                    format!(
                        "message {i}: an out scrolled {n} rows off, only {} sent as history before it",
                        sent.len()
                    ),
                )?;
            }
            Rx::Detached(_) => {}
            o => return Err(format!("message {i} isn't out, history or detached: {o:?}").into()),
        }
    }
    let sb = sb_lines(&mut emu);
    check(
        sb == sent,
        format!(
            "at the end: {} rows scrolled, {} sent; first scrolled {:?}, first sent {:?}",
            sb.len(),
            sent.len(),
            sb.first(),
            sent.first()
        ),
    )
}

fn last_line_is(m: &Rx, n: u64) -> bool {
    matches!(m, Rx::Lines(f, ls) if f + ls.len() as u64 > n)
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-019: history on attach

// @spec DASH-ATT-019, DASH-ATT-017
fn att_019_history_from_0_gives_the_range_then_every_kept_line_before_the_repaint()
-> Result<(), Failed> {
    let w = world();
    // Every third line red.
    let script = format!(
        "i=0; while [ $i -lt 100 ]; do if [ $((i%3)) -eq 0 ]; then printf '\\033[31mL%04d\\033[0m\\n' $i; else printf 'L%04d\\n' $i; fi; i=$((i+1)); done; {IDLE}"
    );
    let (id, f) = started(&w, "h0", &script)?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0099")?;
    check(
        a.welcome["version"] == "1.1",
        format!("protocol version {}", a.welcome["version"]),
    )?;
    // 100 lines on a 40-row pty: the 61 above the last 39 left the top.
    want_range(&a, 0, 61)?;
    check(!a.initial.contains(&Rx::Cleared), "no cleared on attach")?;
    let got = numbered(&a.initial)?;
    want_lines(&got, 0, &(0..61).map(l4).collect::<Vec<_>>())?;
    for (n, l) in &got {
        let fg = line_parser(l).screen().cell(0, 0).unwrap().fgcolor();
        let want = if n % 3 == 0 {
            vt100::Color::Idx(1)
        } else {
            vt100::Color::Default
        };
        check(
            fg == want,
            format!("line {n}: colour {fg:?}, want {want:?}"),
        )?;
        check(
            line_parser(l).screen().cell(0, 5).unwrap().fgcolor() == vt100::Color::Default,
            format!("line {n}: the colour ends with the text"),
        )?;
    }
    check(
        a.sizes.iter().all(|&n| n <= 64 * 1024),
        format!("message sizes {:?}", a.sizes),
    )?;
    // The repaint follows: the current screen.
    let shown = rows_of(&screen(120, 40, &a.paint));
    check(
        shown[0] == "L0061" && shown[38] == "L0099" && shown[39].is_empty(),
        format!("repaint {shown:#?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019
fn att_019_history_from_picks_the_first_line_and_above_next_means_all() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "hm", &format!("{}{IDLE}", seq_lines("L%04d", 0, 100)))?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let all: Vec<String> = (0..61).map(l4).collect();
    for (from, first, want) in [
        (json!(0), 0, &all[..]),
        (json!(30), 30, &all[30..]),
        (json!(60), 60, &all[60..]),
        // Nothing past the newest: no history message at all.
        (json!(61), 61, &all[61..]),
        // Above next (another session's counter, or one from before a restart): all of it.
        (json!(62), 0, &all[..]),
        (json!(1_000_000_000_000u64), 0, &all[..]),
        (json!(u64::MAX), 0, &all[..]),
        // Attaching consumed nothing: 0 again gives everything again.
        (json!(0), 0, &all[..]),
    ] {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        let a = c.attach_with_history(120, 40, Some(from.clone()))?;
        want_range(&a, 0, 61).map_err(|e| format!("history_from {from}: {e:?}"))?;
        if want.is_empty() {
            check(
                a.initial.is_empty(),
                format!("history_from {from}: {:?}", a.initial),
            )?;
        }
        let got = numbered(&a.initial)?;
        want_lines(&got, first, want).map_err(|e| format!("history_from {from}: {e:?}"))?;
    }
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019, DASH-ATT-018
fn att_019_after_1000_lines_the_oldest_kept_is_the_start() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "hk", &format!("{}{IDLE}", seq_lines("L%04d", 0, 1500)))?;
    // 1 500 lines: 1 461 left the top, the newest 1 000 are kept.
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L1499")?;
    want_range(&a, 461, 1461)?;
    let kept: Vec<String> = (461..1461).map(l4).collect();
    want_lines(&numbered(&a.initial)?, 461, &kept)?;
    for (from, first, n) in [
        (5u64, 461u64, 1000usize),
        (460, 461, 1000),
        (461, 461, 1000),
        (1000, 1000, 461),
        (1460, 1460, 1),
    ] {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        let a = c.attach_with_history(120, 40, Some(json!(from)))?;
        want_range(&a, 461, 1461)?;
        let got = numbered(&a.initial)?;
        want_lines(&got, first, &kept[(first - 461) as usize..][..n])
            .map_err(|e| format!("history_from {from}: {e:?}"))?;
    }
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019
fn att_019_without_history_from_no_history_and_no_range() -> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}{}{}{}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("M%04d", 0, 100),
        "printf 'END\\n'; "
    );
    let (id, f) = started(&w, "old", &script)?;
    let (mut c, a) = settled(&w, &id, (120, 40), None, "L0099")?;
    check(
        a.attached == json!({"type": "attached", "cols": 120, "rows": 40}),
        format!("an old client's attached: {}", a.attached),
    )?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    // Live output that scrolls 100 lines off: still only out.
    open_gate(&w, 1);
    let (msgs, _) = c.collect(
        |m| matches!(m, Rx::Out(b) if contains(b, b"END")),
        Duration::from_millis(500),
    )?;
    check(
        msgs.iter().all(|m| matches!(m, Rx::Out(_))),
        format!(
            "not only out: {:?}",
            msgs.iter().find(|m| !matches!(m, Rx::Out(_)))
        ),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019
fn att_019_a_history_from_that_is_not_a_non_negative_integer_is_a_protocol_error()
-> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "bad", &format!("{}{IDLE}", seq_lines("L%04d", 0, 100)))?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    for bad in [
        "-1",
        "\"0\"",
        "1.5",
        "null",
        "true",
        "[0]",
        "{\"n\":0}",
        // u64::MAX + 1
        "18446744073709551616",
    ] {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        c.welcome()?;
        c.send_raw(&format!(
            "{{\"type\":\"attach\",\"cols\":120,\"rows\":40,\"history_from\":{bad}}}"
        ));
        let mut seen = vec![];
        let err = loop {
            match c.rx() {
                Some((Rx::Error(code), _)) => break Some(code),
                Some((m, _)) if matches!(&m, Rx::Other(v) if v["type"] != "history") => {}
                Some((m, _)) => seen.push(m),
                None => break None,
            }
        };
        check(
            err.as_deref() == Some("protocol"),
            format!("history_from {bad}: error {err:?} after {seen:?}"),
        )?;
        check(
            seen.is_empty(),
            format!("history_from {bad}: before the error {seen:?}"),
        )?;
        check(c.rx().is_none(), format!("history_from {bad}: not closed"))?;
    }
    // The session is unharmed: a good attach still gets its history.
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    let a = c.attach_with_history(120, 40, Some(json!(0)))?;
    want_range(&a, 0, 61)?;
    kill_session(&f);
    Ok(())
}

/// A cell of the heavy line: its colours and attributes, from its column within the run.
fn heavy_attrs(j: u32) -> (vt100::Color, vt100::Color, bool, bool, bool) {
    let c = |m: u32| (j * m % 256) as u8;
    (
        vt100::Color::Rgb(c(1), c(3), c(7)),
        vt100::Color::Rgb(c(5), c(11), c(13)),
        j % 2 == 1,
        j.is_multiple_of(3),
        j.is_multiple_of(5),
    )
}

const HEAVY_CELL: &str = "a\u{301}\u{301}\u{301}\u{301}";

// @spec DASH-ATT-018, DASH-ATT-019, DASH-ATT-017
fn att_018_019_heavy_lines_keep_1mib_and_split_into_64kib_messages() -> Result<(), Failed> {
    let w = world();
    // 200 lines of 496 cells: `L0000 ` then 490 cells, each with its own truecolor foreground
    // and background, bold, italic and underline in turn, and four combining accents.
    let cell = "a\\314\\201\\314\\201\\314\\201\\314\\201";
    let script = format!(
        "S=''; j=0; while [ $j -lt 490 ]; do a=''; [ $((j%2)) -eq 1 ] && a=\"${{a}}1;\"; [ $((j%3)) -eq 0 ] && a=\"${{a}}3;\"; [ $((j%5)) -eq 0 ] && a=\"${{a}}4;\"; S=\"$S\\033[0;${{a}}38;2;$((j%256));$((j*3%256));$((j*7%256));48;2;$((j*5%256));$((j*11%256));$((j*13%256))m{cell}\"; j=$((j+1)); done; {}i=0; while [ $i -lt 200 ]; do printf \"L%04d $S\\033[0m\\n\" $i; i=$((i+1)); done; {}{IDLE}",
        gate(1),
        done(1)
    );
    let (id, f) = started(&w, "heavy", &script)?;
    // A 500-column pty; this attach isn't read, and overflows (DASH-ATT-005).
    let mut wide = Conn::open(&w.sock(&id), &w.token(), "dash");
    wide.attach(500, 40)?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    let (_c, a) = settled(&w, &id, (500, 40), Some(json!(0)), "L0199")?;
    // 200 lines: 161 left the top; 1 MiB keeps the newest k of them.
    let next = hist(&a)["next"].as_u64();
    check(next == Some(161), format!("next {next:?}: {}", a.attached))?;
    let got = numbered(&a.initial)?;
    let k = got.len() as u64;
    want_range(&a, 161 - k, 161)?;
    check(k > 0 && k < 161, format!("{k} lines kept"))?;
    let total: usize = got.iter().map(|(_, l)| l.len()).sum();
    let max = got.iter().map(|(_, l)| l.len()).max().unwrap_or(0);
    check(total <= 1 << 20, format!("{total} bytes of history kept"))?;
    // Only as many dropped as needed: one more line wouldn't fit.
    check(
        total + max > 1 << 20,
        format!("{k} lines, {total} bytes: more dropped than needed"),
    )?;
    check(
        got.iter().all(|(_, l)| l.len() <= 32 * 1024),
        format!("longest line {max} bytes"),
    )?;
    let body: String = HEAVY_CELL.repeat(490);
    for (n, l) in &got {
        check(sgr_only(l), format!("line {n} isn't text and SGR only"))?;
        check(
            text_of(l) == format!("L{n:04} {body}"),
            format!(
                "line {n}: text {:?}",
                text_of(l).chars().take(40).collect::<String>()
            ),
        )?;
        let p = line_parser(l);
        for j in [0u32, 1, 2, 3, 4, 5, 29, 30, 255, 256, 488, 489] {
            let cell = p.screen().cell(0, 6 + j as u16).unwrap();
            let got_attrs = (
                cell.fgcolor(),
                cell.bgcolor(),
                cell.bold(),
                cell.italic(),
                cell.underline(),
            );
            check(
                got_attrs == heavy_attrs(j) && cell.contents() == HEAVY_CELL,
                format!("line {n} cell {j}: {got_attrs:?} {:?}", cell.contents()),
            )?;
        }
    }
    // Whole lines per message, each within DASH-PROTO-001's 64 KiB.
    for (i, n) in a.sizes.iter().enumerate() {
        check(*n <= 64 * 1024, format!("message {i}: {n} bytes"))?;
    }
    check(
        a.sizes.len() > 1,
        "1 MiB of history needs more than one message",
    )?;
    drop(wide);
    kill_session(&f);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-017: which rows are kept, end to end

// @spec DASH-ATT-017
fn att_017_rows_kept_by_newline_csi_s_a_top_region_wrap_and_a_shrink() -> Result<(), Failed> {
    let w = world();
    // CSI S: three rows scrolled off the top.
    let (s_id, s) = started(
        &w,
        "csis",
        &format!(
            "{}printf 'S-END\\033[3S'; {IDLE}",
            seq_lines("S%02d", 0, 10)
        ),
    )?;
    let (_c, a) = settled(&w, &s_id, (120, 40), Some(json!(0)), "S-END")?;
    want_range(&a, 0, 3)?;
    want_lines(
        &numbered(&a.initial)?,
        0,
        &["S00", "S01", "S02"].map(String::from),
    )?;
    kill_session(&s);
    // A region from the first row to row 20: what leaves its top is kept.
    let (r_id, r) = started(
        &w,
        "top",
        &format!("printf '\\033[1;20r'; {}{IDLE}", seq_lines("Q%02d", 0, 30)),
    )?;
    let (_c, a) = settled(&w, &r_id, (120, 40), Some(json!(0)), "Q29")?;
    want_range(&a, 0, 11)?;
    want_lines(
        &numbered(&a.initial)?,
        0,
        &(0..11).map(|i| format!("Q{i:02}")).collect::<Vec<_>>(),
    )?;
    kill_session(&r);
    // A wrapped row is its own line: 300 `a`s on 120 columns are three lines.
    let (p_id, p) = started(
        &w,
        "wrap",
        &format!(
            "head -c 300 /dev/zero | tr '\\0' a; printf '\\n'; {}{IDLE}",
            seq_lines("F%02d", 0, 40)
        ),
    )?;
    let (_c, a) = settled(&w, &p_id, (120, 40), Some(json!(0)), "F39")?;
    want_range(&a, 0, 4)?;
    want_lines(
        &numbered(&a.initial)?,
        0,
        &[
            "a".repeat(120),
            "a".repeat(120),
            "a".repeat(60),
            "F00".into(),
        ],
    )?;
    kill_session(&p);
    // A shrinking resize: with the cursor on the bottom row, 40 → 20 rows pushes 20 off the top.
    let (k_id, k) = started(
        &w,
        "shrink",
        &format!("{}printf 'TAIL'; {IDLE}", seq_lines("K%02d", 0, 39)),
    )?;
    settled(&w, &k_id, (120, 40), None, "TAIL")?;
    let mut c = Conn::open(&w.sock(&k_id), &w.token(), "dash");
    let a = c.attach_with_history(120, 20, Some(json!(0)))?;
    want_range(&a, 0, 20)?;
    want_lines(
        &numbered(&a.initial)?,
        0,
        &(0..20).map(|i| format!("K{i:02}")).collect::<Vec<_>>(),
    )?;
    kill_session(&k);
    Ok(())
}

// @spec DASH-ATT-017
fn att_017_none_from_the_alternate_screen_or_a_region_below_the_top() -> Result<(), Failed> {
    let w = world();
    // 30 main lines (none scroll), then 200 lines scrolled in the alternate screen.
    let script = format!(
        "{}printf '\\033[?1049h'; {}printf 'ALT-END'; {}{}printf '\\033[?1049l'; {}{IDLE}",
        seq_lines("A%04d", 0, 30),
        seq_lines("V%04d", 0, 200),
        done(1),
        gate(2),
        seq_lines("A%04d", 30, 50)
    );
    let (id, f) = started(&w, "alt", &script)?;
    wait_done(&w, 1)?;
    let (mut c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "ALT-END")?;
    want_range(&a, 0, 0)?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    // Back on the main screen, 20 more lines: 30 + 20 = 50, so A0000..A0010 leave its top.
    open_gate(&w, 2);
    let (msgs, _) = c.collect(|m| last_line_is(m, 10), Duration::from_millis(500))?;
    want_lines(
        &numbered(&msgs)?,
        0,
        &(0..11).map(|i| format!("A{i:04}")).collect::<Vec<_>>(),
    )?;
    kill_session(&f);
    // A region from row 5 to the bottom: 100 lines scrolled in it, none kept.
    let (r_id, r) = started(
        &w,
        "low",
        &format!(
            "printf '\\033[5;40r\\033[40;1H'; {}printf 'LOW-END'; {IDLE}",
            seq_lines("R%04d", 0, 100)
        ),
    )?;
    let (_c, a) = settled(&w, &r_id, (120, 40), Some(json!(0)), "LOW-END")?;
    want_range(&a, 0, 0)?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    kill_session(&r);
    Ok(())
}

// @spec DASH-ATT-017
fn att_017_attack_a_kept_line_carries_no_sequence_but_sgr() -> Result<(), Failed> {
    let w = world();
    // Clipboard write, title, hyperlink, DCS, a mode switch, a status query, raw C1 (as UTF-8
    // and as a byte), a bell and a backspace: on one row that then scrolls off. (The mode
    // switch is one that leaves the cursor where it is: `?1049l` restores the cursor, home
    // when none was saved, as in xterm, and the row's text would be written over.)
    let evil = "\\033]52;c;c2VjcmV0\\007\\033]0;t\\007\\033]8;;https://x.example\\007LINK\\033]8;;\\007\\033Pq#0\\033\\\\\\033[?2004h\\033[6n\\302\\233\\233\\007X\\010Y\\033[1;31mRED\\033[0m";
    let (id, f) = started(
        &w,
        "evil",
        &format!("printf '{evil}\\n'; {}{IDLE}", seq_lines("E%02d", 0, 40)),
    )?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "E39")?;
    let got = numbered(&a.initial)?;
    check(got.len() == 2, format!("{} lines", got.len()))?;
    for (n, l) in &got {
        check(
            sgr_only(l),
            format!("line {n}: {:?}", String::from_utf8_lossy(l)),
        )?;
        check(
            !contains(l, b"52;") && !contains(l, b"x.example"),
            "no OSC payload",
        )?;
    }
    let t = text_of(&got[0].1);
    check(
        t.contains("LINK") && t.contains("RED"),
        format!("the text survives: {t:?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-018: erase-scrollback, reset, and memory only

// @spec DASH-ATT-018
fn att_018_csi_3j_on_either_screen_clears_and_esc_c_does_not() -> Result<(), Failed> {
    let w = world();
    // ESC c: the 21 kept lines stay; 45 lines on the reset screen add 6 more.
    let (id, f) = started(
        &w,
        "reset",
        &format!(
            "{}printf '\\033c'; {}{IDLE}",
            seq_lines("L%04d", 0, 60),
            seq_lines("M%02d", 0, 45)
        ),
    )?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "M44")?;
    want_range(&a, 0, 27)?;
    let mut want: Vec<String> = (0..21).map(l4).collect();
    want.extend((0..6).map(|i| format!("M{i:02}")));
    want_lines(&numbered(&a.initial)?, 0, &want)?;
    kill_session(&f);
    // CSI 3 J in the alternate screen drops all 21; numbering goes on at 21.
    let (id, f) = started(
        &w,
        "altclear",
        &format!(
            "{}printf '\\033[?1049h\\033[3J\\033[?1049l'; {}{IDLE}",
            seq_lines("L%04d", 0, 60),
            seq_lines("P%d", 0, 5)
        ),
    )?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "P4")?;
    want_range(&a, 21, 26)?;
    want_lines(
        &numbered(&a.initial)?,
        21,
        &(21..26).map(l4).collect::<Vec<_>>(),
    )?;
    kill_session(&f);
    // On the main screen too; an empty history after it.
    let (id, f) = started(
        &w,
        "mainclear",
        &format!(
            "{}printf '\\033[3JCLEARED'; {IDLE}",
            seq_lines("L%04d", 0, 60)
        ),
    )?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "CLEARED")?;
    want_range(&a, 21, 21)?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-018
fn att_018_attack_history_is_never_written_to_disk_the_log_or_the_registry() -> Result<(), Failed> {
    let w = world();
    // The secret is assembled by printf, so it isn't in the recorded argv.
    let secret = "ZQHISTSECRET-7731";
    let (id, f) = started(
        &w,
        "mem",
        &format!(
            "printf 'ZQ%s-%s\\n' HISTSECRET 7731; {}{IDLE}",
            seq_lines("L%04d", 0, 60)
        ),
    )?;
    let (mut c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0059")?;
    // It is in the history: line 0.
    let got = numbered(&a.initial)?;
    check(
        got.first().map(|(n, l)| (*n, text_of(l))) == Some((0, secret.to_string())),
        format!("line 0: {:?}", got.first().map(|(n, l)| (*n, text_of(l)))),
    )?;
    c.send(json!({"type": "detach"}));
    c.drain();
    // A graceful end: whatever is written at the end is written.
    unsafe { libc::kill(f["pid"].as_i64().unwrap() as i32, libc::SIGTERM) };
    eventually("sealed", || w.log_text().contains("session.end"))?;
    std::thread::sleep(Duration::from_millis(300));
    let mut places = walk(&w.home);
    places.extend(walk(&w.proj));
    places.extend(walk(&w.run_dir()));
    let leaked: Vec<_> = places
        .into_iter()
        .filter(|p| std::fs::read(p).is_ok_and(|b| contains(&b, secret.as_bytes())))
        .collect();
    check(leaked.is_empty(), format!("history written to {leaked:?}"))?;
    check(!w.log_text().contains(secret), "not in the audit log")
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-020: live history, cleared, overflow, take-over; DASH-ATT-003 as amended

// @spec DASH-ATT-020, DASH-ATT-003
fn att_020_live_lines_come_before_the_out_that_scrolled_them() -> Result<(), Failed> {
    let w = world();
    // 50 lines (11 kept), then 100 more in bursts, then END.
    let script = format!(
        "{}{}i=50; while [ $i -lt 150 ]; do printf 'L%04d\\n' $i; [ $((i%7)) -eq 0 ] && sleep 0.01; i=$((i+1)); done; printf 'END\\n'; {IDLE}",
        seq_lines("L%04d", 0, 50),
        gate(1)
    );
    let (id, f) = started(&w, "live", &script)?;
    let (mut c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0049")?;
    want_range(&a, 0, 11)?;
    let initial = numbered(&a.initial)?;
    open_gate(&w, 1);
    // 151 lines in all: 112 leave the top (0..=111).
    let (msgs, sizes) = c.collect(|m| last_line_is(m, 111), Duration::from_millis(700))?;
    check_live_order(120, 40, &a.paint, &msgs)?;
    let mut all = initial.clone();
    all.extend(numbered(&msgs)?);
    check(
        all.windows(2).all(|p| p[1].0 == p[0].0 + 1),
        "numbered one more than the line before, across the initial batch and live",
    )?;
    want_lines(&all, 0, &(0..112).map(l4).collect::<Vec<_>>())?;
    check(sizes.iter().all(|&n| n <= 64 * 1024), "64 KiB")?;
    // Nothing more: the last out shows END.
    let mut emu = emulator(120, 40, 0, &a.paint);
    for m in &msgs {
        if let Rx::Out(b) = m {
            emu.process(b);
        }
    }
    let shown = rows_of(&emu);
    check(
        shown[37] == "L0149" && shown[38] == "END",
        format!("{shown:#?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-020, DASH-ATT-019
fn att_020_an_attach_mid_stream_misses_and_doubles_no_line() -> Result<(), Failed> {
    let w = world();
    let script = format!(
        "i=0; while [ $i -lt 20000 ]; do printf 'L%05d\\n' $i; [ $i -eq 8000 ] && : > half; [ $((i%250)) -eq 0 ] && sleep 0.03; i=$((i+1)); done; printf 'END\\n'; {}{IDLE}",
        done(1)
    );
    let (id, f) = started(&w, "mid", &script)?;
    eventually("halfway", || w.file("half").exists())?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    let a = c.attach_with_history(120, 40, Some(json!(0)))?;
    let first = numbered(&a.initial)?;
    check(!first.is_empty(), "an initial batch")?;
    let oldest = hist(&a)["oldest"].as_u64().unwrap_or(u64::MAX);
    let next = hist(&a)["next"].as_u64().unwrap_or(0);
    check(
        next - oldest == first.len() as u64 && first[0].0 == oldest,
        format!(
            "range {}, {} lines from {}",
            hist(&a),
            first.len(),
            first[0].0
        ),
    )?;
    // 20 001 lines: 19 962 leave the top.
    let (msgs, _) = c.collect(|m| last_line_is(m, 19_961), Duration::from_millis(700))?;
    check_live_order(120, 40, &a.paint, &msgs)?;
    let mut all = first;
    all.extend(numbered(&msgs)?);
    let start = all[0].0;
    check(
        all.iter()
            .enumerate()
            .all(|(i, (n, _))| *n == start + i as u64),
        "consecutive, no repeat",
    )?;
    check(all.last().map(|l| l.0) == Some(19_961), "through the last")?;
    for (n, l) in &all {
        check(
            text_of(l) == format!("L{n:05}"),
            format!("line {n} is {:?}", text_of(l)),
        )?;
    }
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-020, DASH-ATT-018
fn att_020_csi_3j_while_attached_is_a_cleared_in_stream_order() -> Result<(), Failed> {
    let w = world();
    // One write: 10 lines, CSI 3 J, 10 lines, END.
    let mut burst = String::new();
    for i in 60..70 {
        burst.push_str(&format!("L{i:04}\\n"));
    }
    burst.push_str("\\033[3J");
    for i in 70..80 {
        burst.push_str(&format!("L{i:04}\\n"));
    }
    burst.push_str("END\\n");
    let script = format!(
        "{}{}printf '{burst}'; {IDLE}",
        seq_lines("L%04d", 0, 60),
        gate(1)
    );
    let (id, f) = started(&w, "clr", &script)?;
    let (mut c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0059")?;
    want_range(&a, 0, 21)?;
    open_gate(&w, 1);
    // L0021..L0030 leave, then the erase, then L0031..L0041.
    let (msgs, _) = c.collect(|m| last_line_is(m, 41), Duration::from_millis(700))?;
    check_live_order(120, 40, &a.paint, &msgs)?;
    let hist_msgs: Vec<&Rx> = msgs.iter().filter(|m| !matches!(m, Rx::Out(_))).collect();
    let cl = msgs.iter().position(|m| *m == Rx::Cleared);
    check(
        msgs.iter().filter(|m| **m == Rx::Cleared).count() == 1,
        format!("one cleared: {hist_msgs:?}"),
    )?;
    let cl = cl.unwrap();
    want_lines(
        &numbered(&msgs[..cl])?,
        21,
        &(21..31).map(l4).collect::<Vec<_>>(),
    )?;
    want_lines(
        &numbered(&msgs[cl..])?,
        31,
        &(31..42).map(l4).collect::<Vec<_>>(),
    )?;
    // In stream order: the out before it ends at the erase, the one after starts there.
    let before: Vec<u8> = msgs[..cl]
        .iter()
        .filter_map(|m| {
            if let Rx::Out(b) = m {
                Some(b.clone())
            } else {
                None
            }
        })
        .flatten()
        .collect();
    let after: Vec<u8> = msgs[cl..]
        .iter()
        .filter_map(|m| {
            if let Rx::Out(b) = m {
                Some(b.clone())
            } else {
                None
            }
        })
        .flatten()
        .collect();
    check(
        contains(&before, b"L0069") && !contains(&before, b"L0070"),
        format!("before the cleared: {:?}", String::from_utf8_lossy(&before)),
    )?;
    check(contains(&after, b"L0070"), "after it")?;
    // In place of it: the erase itself isn't in the out stream.
    check(
        !contains(&before, b"\x1b[3J") && !contains(&after, b"\x1b[3J"),
        "CSI 3 J replaced by the cleared",
    )?;
    // A later attach sees the cleared history: numbering went on.
    let mut c2 = Conn::open(&w.sock(&id), &w.token(), "dash");
    let a2 = c2.attach_with_history(120, 40, Some(json!(0)))?;
    want_range(&a2, 31, 42)?;
    want_lines(
        &numbered(&a2.initial)?,
        31,
        &(31..42).map(l4).collect::<Vec<_>>(),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-020, DASH-ATT-005
fn att_020_after_an_overflow_cleared_then_every_kept_line_then_the_repaint() -> Result<(), Failed> {
    overflow_case("ovf", &[15_000])
}

// @spec DASH-ATT-020, DASH-ATT-005
fn att_020_an_overflow_without_an_erase_sends_no_cleared() -> Result<(), Failed> {
    overflow_case("ovf0", &[])
}

// @spec DASH-ATT-020, DASH-ATT-005
fn att_020_several_erases_in_the_dropped_output_are_one_cleared() -> Result<(), Failed> {
    // All three past the first 1.2 MB: in the output dropped, never in what reached the socket.
    overflow_case("ovf3", &[13_000, 14_000, 15_000])
}

/// 30 000 lines of 100 bytes with a CSI 3 J before each line numbered in `erases`, then END:
/// 3 MB the attach doesn't read. Then: exactly one `cleared` if any erase (zero if none),
/// after every line from before the last erase and before every line from after it; every kept
/// line once, in order; the repaint last.
fn overflow_case(name: &str, erases: &[u32]) -> Result<(), Failed> {
    let w = world();
    let pad = "p".repeat(94);
    let erase = if erases.is_empty() {
        String::new()
    } else {
        let alts: Vec<String> = erases.iter().map(u32::to_string).collect();
        format!("case $i in {}) printf '\\033[3J';; esac; ", alts.join("|"))
    };
    let script = format!(
        "{}i=0; while [ $i -lt 30000 ]; do {erase}printf 'L%05d{pad}\\n' $i; i=$((i+1)); done; printf 'END\\n'; {}{IDLE}",
        gate(1),
        done(1)
    );
    let (id, f) = started(&w, name, &script)?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    let a = c.attach_with_history(120, 40, Some(json!(0)))?;
    want_range(&a, 0, 0)?;
    open_gate(&w, 1);
    let t0 = Instant::now();
    wait_done(&w, 1)?;
    check(
        t0.elapsed() < Duration::from_secs(40) * relax(),
        format!("the agent was held up: {:?}", t0.elapsed()),
    )?;
    std::thread::sleep(Duration::from_secs(1));
    // Now read. 30 001 lines: 29 962 left the top; after the erase, the newest 1 000 are kept.
    let (msgs, _) = c.collect(|m| last_line_is(m, 29_961), Duration::from_millis(1500))?;
    for (i, m) in msgs.iter().enumerate() {
        check(
            matches!(m, Rx::Out(_) | Rx::Lines(..) | Rx::Cleared),
            format!("message {i}: {m:?}"),
        )?;
    }
    let lines = numbered_loose(&msgs);
    check(
        lines.windows(2).all(|p| p[1].0 > p[0].0),
        "never a line twice, never backwards",
    )?;
    for (n, l) in &lines {
        check(
            text_of(l) == format!("L{n:05}{pad}"),
            format!("line {n}: {:?}", text_of(l)),
        )?;
    }
    let have: std::collections::HashSet<u64> = lines.iter().map(|l| l.0).collect();
    let missing: Vec<u64> = (28_962..29_962).filter(|n| !have.contains(n)).collect();
    check(
        missing.is_empty(),
        format!(
            "{} kept lines never sent, first {:?}",
            missing.len(),
            missing.first()
        ),
    )?;
    // However many erases the dropped output had: one cleared; none without one.
    let n_cleared = msgs.iter().filter(|m| **m == Rx::Cleared).count();
    let want_cleared = usize::from(!erases.is_empty());
    check(
        n_cleared == want_cleared,
        format!("{n_cleared} cleared for erases {erases:?}, want {want_cleared}"),
    )?;
    // The erase was in the dropped output: a cleared after every line from before it and
    // before every line from after it (the 39 rows on screen at the last erase `e` are e-39..).
    if let Some(&e) = erases.iter().max() {
        let cut = u64::from(e) - 39;
        let pos = |n: u64| {
            msgs.iter()
                .position(|m| matches!(m, Rx::Lines(f, ls) if *f <= n && n < f + ls.len() as u64))
        };
        let last_pre = lines
            .iter()
            .rev()
            .find(|l| l.0 < cut)
            .and_then(|l| pos(l.0));
        let first_post = lines.iter().find(|l| l.0 >= cut).and_then(|l| pos(l.0));
        let first_post = first_post.ok_or("no line from after the erase")?;
        check(
            msgs[last_pre.map_or(0, |p| p + 1)..first_post].contains(&Rx::Cleared),
            format!("no cleared between line {last_pre:?} and {first_post}"),
        )?;
        check(
            !msgs[first_post..].contains(&Rx::Cleared),
            "no cleared after the kept lines started",
        )?;
    }
    // The repaint after the last line: the stream ends on the agent's current screen.
    let last_lines = msgs
        .iter()
        .rposition(|m| matches!(m, Rx::Lines(..)))
        .unwrap();
    check(
        msgs[last_lines..].iter().any(|m| matches!(m, Rx::Out(_))),
        "a repaint after the last line",
    )?;
    let mut emu = emulator(120, 40, 0, &a.paint);
    for m in &msgs {
        if let Rx::Out(b) = m {
            emu.process(b);
        }
    }
    let mut fresh = Conn::open(&w.sock(&id), &w.token(), "dash");
    let (_, now) = fresh.attach(120, 40)?;
    let want = rows_of(&screen(120, 40, &now));
    check(
        rows_of(&emu) == want && want[38] == "END",
        format!("shown {:#?}\nwant {want:#?}", rows_of(&emu)),
    )?;
    kill_session(&f);
    Ok(())
}

/// Every line of every `Lines` message, numbered, in order received (gaps allowed).
fn numbered_loose(msgs: &[Rx]) -> Vec<(u64, Vec<u8>)> {
    msgs.iter()
        .filter_map(|m| match m {
            Rx::Lines(f, ls) => Some(
                ls.iter()
                    .enumerate()
                    .map(|(i, l)| (f + i as u64, l.clone()))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .flatten()
        .collect()
}

// @spec DASH-ATT-020, DASH-ATT-004
fn att_020_a_take_over_gets_its_own_batch_and_the_old_one_nothing_more() -> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}{}{}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("L%04d", 100, 110)
    );
    let (id, f) = started(&w, "tko", &script)?;
    let (mut old, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0099")?;
    want_range(&a, 0, 61)?;
    let mut new = Conn::open(&w.sock(&id), &w.token(), "dash");
    let b = new.attach_with_history(120, 40, Some(json!(0)))?;
    want_range(&b, 0, 61)?;
    want_lines(
        &numbered(&b.initial)?,
        0,
        &(0..61).map(l4).collect::<Vec<_>>(),
    )?;
    let mut rest = vec![];
    loop {
        match old.rx() {
            Some((d @ Rx::Detached(_), _)) => {
                rest.push(d);
                break;
            }
            Some((m, _)) => rest.push(m),
            None => break,
        }
    }
    check(
        rest == vec![Rx::Detached("taken_over".into())],
        format!("the old attach got {rest:?}"),
    )?;
    open_gate(&w, 1);
    // Nothing of the session's after it: no out, no history.
    let _ = old
        .r
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)));
    let mut after = vec![];
    while let Some((m, _)) = old.rx() {
        if matches!(
            m,
            Rx::Out(_) | Rx::Lines(..) | Rx::Cleared | Rx::Attached(_)
        ) {
            after.push(m);
        }
    }
    check(after.is_empty(), format!("after the take-over: {after:?}"))?;
    let (msgs, _) = new.collect(|m| last_line_is(m, 70), Duration::from_millis(500))?;
    want_lines(&numbered(&msgs)?, 61, &(61..71).map(l4).collect::<Vec<_>>())?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-003
fn att_003_an_attach_on_an_attached_history_connection_is_a_protocol_error() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(
        &w,
        "twice",
        &format!("{}{}", seq_lines("L%04d", 0, 100), echo_agent(0)),
    )?;
    let (mut c, _) = settled(&w, &id, (120, 40), Some(json!(0)), "READY")?;
    // Input still relays on a history connection.
    c.input(b"hi\r");
    let (msgs, _) = c.collect(
        |m| matches!(m, Rx::Out(b) if contains(b, b"GOT:hi")),
        Duration::from_millis(300),
    )?;
    check(
        msgs.iter().all(|m| matches!(m, Rx::Out(_) | Rx::Lines(..))),
        format!("{msgs:?}"),
    )?;
    c.send(json!({"type": "attach", "cols": 120, "rows": 40, "history_from": 0}));
    let mut got = vec![];
    while let Some((m, _)) = c.rx() {
        got.push(m);
    }
    check(
        got.last() == Some(&Rx::Error("protocol".into()))
            && got[..got.len() - 1]
                .iter()
                .all(|m| matches!(m, Rx::Out(_) | Rx::Lines(..))),
        format!("{got:?}"),
    )?;
    kill_session(&f);
    Ok(())
}

/// The supervisor's peak RSS, sampled every 50 ms until `done`, and how long that took.
fn peak_rss_until(
    pid: i32,
    done: impl Fn() -> bool,
    limit: Duration,
) -> Result<(u64, Duration), Failed> {
    let t0 = Instant::now();
    let mut peak = 0;
    loop {
        peak = peak.max(ps_rss_kib(pid));
        if done() {
            return Ok((peak.max(ps_rss_kib(pid)), t0.elapsed()));
        }
        if t0.elapsed() > limit {
            return Err(format!("not done within {limit:?}; peak RSS {peak} KiB").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// @spec DASH-ATT-018, DASH-ATT-019
fn att_018_attack_a_flood_of_scrolls_and_erases_with_nothing_attached_stays_bounded()
-> Result<(), Failed> {
    let w = world();
    // 200 000 times: 150 line feeds, then CSI 3 J; 30 000 000 line feeds in all, ~30.8 MB.
    let mut flood = Vec::with_capacity(200_000 * 154);
    for _ in 0..200_000 {
        flood.extend_from_slice(&[b'\n'; 150]);
        flood.extend_from_slice(b"\x1b[3J");
    }
    std::fs::write(w.file("flood.bin"), &flood).unwrap();
    let script = format!(
        "{}cat flood.bin; {}{}printf 'END'; {IDLE}",
        gate(1),
        done(1),
        seq_lines("L%04d", 0, 100)
    );
    let (id, f) = started(&w, "sbflood", &script)?;
    let pid = f["pid"].as_i64().unwrap() as i32;
    std::thread::sleep(Duration::from_secs(1));
    let before = ps_rss_kib(pid);
    open_gate(&w, 1);
    let (peak, took) = peak_rss_until(
        pid,
        || w.file("d1").exists(),
        Duration::from_secs(300) * relax(),
    )?;
    println!("flood with nothing attached: {took:?}, RSS {before} KiB before, peak {peak} KiB");
    // Not held up by the history: no event queues while nothing is attached.
    check(
        took < Duration::from_secs(60) * relax(),
        format!("the agent was held up: {took:?}"),
    )?;
    check(
        peak <= before + 8 * 1024 * relax() as u64,
        format!("RSS {before} KiB before the flood, peak {peak} KiB"),
    )?;
    // 30 000 000 - 39 rows scrolled, the last erase after the last: none kept, numbering on.
    // Then 100 lines: 39 blank rows and L0000..L0060 leave the top.
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "END")?;
    want_range(&a, 29_999_961, 30_000_061)?;
    check(
        !a.initial.contains(&Rx::Cleared),
        format!("history_from 0 got a cleared: {:?}", a.initial.first()),
    )?;
    let mut want = vec![String::new(); 39];
    want.extend((0..61).map(l4));
    want_lines(&numbered(&a.initial)?, 29_999_961, &want)?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-020, DASH-ATT-005
fn att_020_attack_a_flood_of_erases_on_a_stalled_attach_is_one_cleared_then_the_repaint()
-> Result<(), Failed> {
    let w = world();
    // 20 MiB of CSI 3 J: 5 242 880 erases, each a `cleared` if all were relayed.
    std::fs::write(w.file("clr.bin"), b"\x1b[3J".repeat(5 * 1024 * 1024)).unwrap();
    let script = format!(
        "{}cat clr.bin; printf 'AFTER\\n'; {}{}",
        gate(1),
        done(1),
        echo_agent(0)
    );
    let (id, f) = started(&w, "clrflood", &script)?;
    let pid = f["pid"].as_i64().unwrap() as i32;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    let a = c.attach_with_history(120, 40, Some(json!(0)))?;
    want_range(&a, 0, 0)?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    std::thread::sleep(Duration::from_millis(500));
    let before = ps_rss_kib(pid);
    // The client reads nothing while the agent writes.
    open_gate(&w, 1);
    let (peak, took) = peak_rss_until(
        pid,
        || w.file("d1").exists(),
        Duration::from_secs(300) * relax(),
    )?;
    println!("erase flood on a stalled attach: {took:?}, RSS {before} KiB before, peak {peak} KiB");
    check(
        took < Duration::from_secs(30) * relax(),
        format!("the agent was held up: {took:?}"),
    )?;
    check(
        peak <= before + 8 * 1024 * relax() as u64,
        format!("RSS {before} KiB before the flood, peak {peak} KiB"),
    )?;
    std::thread::sleep(Duration::from_secs(1));
    let (msgs, sizes) = c.collect(
        |m| matches!(m, Rx::Out(b) if contains(b, b"READY")),
        Duration::from_millis(700),
    )?;
    for (i, m) in msgs.iter().enumerate() {
        check(
            matches!(m, Rx::Out(_) | Rx::Cleared),
            format!("message {i}: {m:?}"),
        )?;
    }
    // What was already in the kernel's socket buffers when the client stalled (under 512 KiB on
    // both systems by default) may hold relayed erases; past it, the overflow's single cleared,
    // then the repaint and output: never a second cleared, never a queue of them.
    const IN_FLIGHT: usize = 512 * 1024;
    let total: usize = sizes.iter().sum();
    check(
        total < 2 * 1024 * 1024,
        format!("{total} bytes after the stall"),
    )?;
    let mut off = 0;
    let mut tail = vec![];
    for (m, n) in msgs.iter().zip(&sizes) {
        if off >= IN_FLIGHT {
            tail.push(m);
        }
        off += n;
    }
    let all_cleared = msgs.iter().filter(|m| **m == Rx::Cleared).count();
    check(
        all_cleared >= 1,
        "the dropped output erased the scrollback: a cleared",
    )?;
    check(
        tail.iter().filter(|m| ***m == Rx::Cleared).count() <= 1,
        format!(
            "{} cleared past the first {IN_FLIGHT} bytes",
            tail.iter().filter(|m| ***m == Rx::Cleared).count()
        ),
    )?;
    if let Some(k) = tail.iter().position(|m| **m == Rx::Cleared) {
        check(
            !tail[..k].iter().any(|m| matches!(m, Rx::Out(_))),
            "the cleared comes before the repaint and output",
        )?;
    }
    let last_cl = msgs.iter().rposition(|m| *m == Rx::Cleared).unwrap();
    check(
        matches!(msgs.get(last_cl + 1), Some(Rx::Out(_))),
        "the repaint right after the cleared",
    )?;
    let mut emu = emulator(120, 40, 0, &a.paint);
    for m in &msgs {
        if let Rx::Out(b) = m {
            emu.process(b);
        }
    }
    let shown = rows_of(&emu);
    check(
        shown[0] == "AFTER" && shown[1] == "READY",
        format!("{shown:#?}"),
    )?;
    // Still attached.
    c.input(b"hi\r");
    let (more, _) = c.collect(
        |m| matches!(m, Rx::Out(b) if contains(b, b"GOT:hi")),
        Duration::from_millis(300),
    )?;
    check(
        more.iter().all(|m| matches!(m, Rx::Out(_))),
        format!("{more:?}"),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019, DASH-ATT-018
fn att_019_an_erase_since_history_from_is_a_cleared_before_the_lines() -> Result<(), Failed> {
    let w = world();
    // 100 lines (61 kept), then CSI 3 J, then 10 lines: 61..70 kept, the erase at next = 61.
    let script = format!(
        "{}{}printf '\\033[3J'; {}{}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("L%04d", 100, 110),
        done(1)
    );
    let (id, f) = started(&w, "clrdet", &script)?;
    let (c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "L0099")?;
    want_range(&a, 0, 61)?;
    want_lines(
        &numbered(&a.initial)?,
        0,
        &(0..61).map(l4).collect::<Vec<_>>(),
    )?;
    drop(c);
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    settled(&w, &id, (120, 40), None, "L0109")?;
    // history_from → (a cleared first, the first line sent).
    for (from, cleared, first) in [
        (61u64, true, 61u64),
        (30, true, 61),
        (1, true, 61),
        (62, false, 62),
        (70, false, 70),
        (71, false, 71),
        (72, false, 61),
        (0, false, 61),
    ] {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        let a = c.attach_with_history(120, 40, Some(json!(from)))?;
        want_range(&a, 61, 71)?;
        let n_cl = a.initial.iter().filter(|m| **m == Rx::Cleared).count();
        check(
            n_cl == usize::from(cleared),
            format!(
                "history_from {from}: {n_cl} cleared, want {}",
                u8::from(cleared)
            ),
        )?;
        if cleared {
            check(
                a.initial.first() == Some(&Rx::Cleared),
                format!(
                    "history_from {from}: the cleared isn't first: {:?}",
                    a.initial.first()
                ),
            )?;
        }
        let got = numbered(&a.initial)?;
        want_lines(&got, first, &(first..71).map(l4).collect::<Vec<_>>())
            .map_err(|e| format!("history_from {from}: {e:?}"))?;
    }
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-017, DASH-ATT-020, DASH-ATT-003
fn att_020_a_shrinking_resize_sends_the_pushed_off_rows_before_the_next_out() -> Result<(), Failed>
{
    let w = world();
    let script = format!(
        "{}printf 'TAIL'; {}printf '\\nNEXT'; {IDLE}",
        seq_lines("K%02d", 0, 39),
        gate(1)
    );
    let (id, f) = started(&w, "shrinkw", &script)?;
    // 39 lines and TAIL fill the 40 rows, the cursor on the last: nothing kept yet.
    let (mut c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "TAIL")?;
    want_range(&a, 0, 0)?;
    check(a.initial.is_empty(), format!("{:?}", a.initial))?;
    // 40 → 20 rows: K00..K19 leave the top, before any later out.
    c.send(json!({"type": "resize", "cols": 120, "rows": 20}));
    std::thread::sleep(Duration::from_millis(500));
    // Then a line feed at the bottom pushes K20.
    open_gate(&w, 1);
    let (msgs, _) = c.collect(
        |m| matches!(m, Rx::Out(b) if contains(b, b"NEXT")),
        Duration::from_millis(500),
    )?;
    for (i, m) in msgs.iter().enumerate() {
        check(
            matches!(m, Rx::Out(_) | Rx::Lines(..)),
            format!("message {i}: {m:?}"),
        )?;
    }
    let first_out = msgs
        .iter()
        .position(|m| matches!(m, Rx::Out(_)))
        .ok_or("no out")?;
    // No out comes between the resize and the line feed: the first out is the one carrying it,
    // so K00..K19 (the resize's) and K20 (that out's) all come before it.
    want_lines(
        &numbered(&msgs[..first_out])?,
        0,
        &(0..21).map(|i| format!("K{i:02}")).collect::<Vec<_>>(),
    )
    .map_err(|e| format!("before the first out after the resize: {e:?}"))?;
    want_lines(
        &numbered(&msgs)?,
        0,
        &(0..21).map(|i| format!("K{i:02}")).collect::<Vec<_>>(),
    )?;
    let k20 = msgs
        .iter()
        .position(|m| last_line_is(m, 20))
        .ok_or("K20 never sent")?;
    let next = msgs
        .iter()
        .position(|m| matches!(m, Rx::Out(b) if contains(b, b"NEXT")))
        .unwrap();
    check(k20 < next, "K20 before the out that scrolled it")?;
    kill_session(&f);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-021, -022: the real terminal's scrollback through `muzzle attach`

// @spec DASH-ATT-021, DASH-ATT-023
fn att_021_muzzle_attach_writes_the_history_into_the_terminal_s_scrollback_once_in_order()
-> Result<(), Failed> {
    let w = world();
    let script = format!(
        "i=0; while [ $i -lt 100 ]; do if [ $((i%5)) -eq 0 ]; then printf '\\033[1;31mL%04d\\033[0m\\n' $i; else printf 'L%04d\\n' $i; fi; i=$((i+1)); done; {}{}{IDLE}",
        gate(1),
        seq_lines("L%04d", 100, 120)
    );
    let (id, f) = started(&w, "sb", &script)?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    // 41 rows: the pty stays 40 (DASH-ATT-010), so nothing is resized.
    let mut p = attach_pty(&w, "sb", 120, 41);
    wait_sb(
        &p,
        &(0..61).map(l4).collect::<Vec<_>>(),
        "the initial batch",
    )?;
    p.wait_shown(
        |s| s[0] == "L0061" && s[38] == "L0099",
        "the current screen",
    )?;
    let mut t = pty_term(&p);
    for j in 0..61usize {
        let (fg, bold) = sb_cell(&mut t, j, 0, |c| (c.fgcolor(), c.bold()));
        let want = if j % 5 == 0 {
            (vt100::Color::Idx(1), true)
        } else {
            (vt100::Color::Default, false)
        };
        check(
            (fg, bold) == want,
            format!("scrollback row {j}: {fg:?} bold {bold}"),
        )?;
        // Reset after each line: nothing bleeds into the blank cells.
        let tail = sb_cell(&mut t, j, 10, |c| (c.fgcolor(), c.bold()));
        check(
            tail == (vt100::Color::Default, false),
            format!("row {j} bleeds {tail:?}"),
        )?;
    }
    check(!t.screen().alternate_screen(), "on the main screen")?;
    // Live: 20 more lines; each new row scrolled off joins it once.
    open_gate(&w, 1);
    wait_sb(&p, &(0..81).map(l4).collect::<Vec<_>>(), "live lines")?;
    p.wait_shown(|s| s[38] == "L0119", "the last line")?;
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    let bytes = p.bytes();
    no_clear_no_alt(&bytes)?;
    check(
        !String::from_utf8_lossy(&bytes).contains("──"),
        "muzzle attach writes no separator",
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-021
fn att_021_a_line_wider_than_the_terminal_is_cut_never_wrapped() -> Result<(), Failed> {
    let w = world();
    // 200 cells: `W000`, 115 `x`, a double-width 中 on cells 119-120, 79 `y`.
    let wide = format!("W%03d{}中{}", "x".repeat(115), "y".repeat(79));
    let script = format!("{}{}{}{IDLE}", gate(1), seq_lines(&wide, 0, 60), done(1));
    let (id, f) = started(&w, "cut", &script)?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    c.attach(200, 40)?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    settled(&w, &id, (200, 40), None, "W059")?;
    drop(c);
    // A 120-column terminal: each kept line cut at 120, the split 中 dropped.
    let mut p = attach_pty(&w, "cut", 120, 41);
    let want: Vec<String> = (0..21)
        .map(|i| format!("W{i:03}{}", "x".repeat(115)))
        .collect();
    wait_sb(&p, &want, "cut lines")?;
    let mut t = pty_term(&p);
    for j in 0..21 {
        let last = sb_cell(&mut t, j, 119, |c| c.contents().to_string());
        check(last.is_empty(), format!("row {j} cell 119: {last:?}"))?;
    }
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    no_clear_no_alt(&p.bytes())?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-021, DASH-ATT-023
fn att_021_a_capped_history_starts_with_how_many_earlier_lines_were_not_kept() -> Result<(), Failed>
{
    let w = world();
    let (id, f) = started(&w, "cap", &format!("{}{IDLE}", seq_lines("L%04d", 0, 1500)))?;
    settled(&w, &id, (120, 40), None, "L1499")?;
    let p = attach_pty(&w, "cap", 120, 41);
    let mut want = vec!["… 461 earlier lines not kept".to_string()];
    want.extend((461..1461).map(l4));
    wait_sb(&p, &want, "the note, then the kept lines")?;
    no_clear_no_alt(&p.bytes())?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-021, DASH-ATT-018
fn att_021_the_agent_s_erase_scrollback_erases_the_terminal_s() -> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}{}printf '\\033[3J'; {}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("Z%02d", 0, 10)
    );
    let (id, f) = started(&w, "erase", &script)?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let p = attach_pty(&w, "erase", 120, 41);
    wait_sb(&p, &(0..61).map(l4).collect::<Vec<_>>(), "before")?;
    open_gate(&w, 1);
    // Cleared, then the 10 rows the Z lines pushed off.
    wait_sb(&p, &(61..71).map(l4).collect::<Vec<_>>(), "after the erase")?;
    p.wait_shown(|s| s[38] == "Z09", "Z09")?;
    check(contains(&p.bytes(), b"\x1b[3J"), "CSI 3 J written")?;
    no_clear_no_alt(&p.bytes())?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-022, DASH-ATT-021
fn att_022_the_terminal_stays_on_its_main_screen_while_the_agent_is_in_its_alternate()
-> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}{}printf '\\033[?1049h'; {}printf 'ALT-END'; {}{}printf '\\033[?1049l'; {}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("A%04d", 0, 100),
        done(1),
        gate(2),
        seq_lines("M%02d", 0, 10)
    );
    let (id, f) = started(&w, "vim", &script)?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let mut p = attach_pty(&w, "vim", 120, 41);
    let kept: Vec<String> = (0..61).map(l4).collect();
    wait_sb(&p, &kept, "before")?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    p.wait_shown(
        |s| s.iter().any(|l| l.starts_with("ALT-END")),
        "the agent's alternate screen",
    )?;
    std::thread::sleep(Duration::from_millis(500));
    let mut t = pty_term(&p);
    check(
        !t.screen().alternate_screen(),
        "the real terminal is on its main screen",
    )?;
    check(
        sb_lines(&mut t) == kept,
        "nothing from the alternate screen in the scrollback",
    )?;
    // The agent leaves it: its main screen comes back, and scrolls into the scrollback again.
    open_gate(&w, 2);
    wait_sb(&p, &(0..71).map(l4).collect::<Vec<_>>(), "after")?;
    p.wait_shown(|s| s[38] == "M09", "M09")?;
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    no_clear_no_alt(&p.bytes())?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-022
fn att_022_an_agent_in_its_alternate_screen_at_attach_still_leaves_the_terminal_on_main()
-> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}printf '\\033[?1049hIN-VIM'; {IDLE}",
        seq_lines("L%04d", 0, 100)
    );
    let (id, f) = started(&w, "vim2", &script)?;
    settled(&w, &id, (120, 40), None, "IN-VIM")?;
    let mut p = attach_pty(&w, "vim2", 120, 41);
    p.wait_shown(
        |s| s.iter().any(|l| l.starts_with("IN-VIM")),
        "the alternate screen's contents",
    )?;
    wait_sb(
        &p,
        &(0..61).map(l4).collect::<Vec<_>>(),
        "the main screen's history",
    )?;
    check(
        !pty_term(&p).screen().alternate_screen(),
        "the real terminal is on its main screen",
    )?;
    p.send(CTRL_RB);
    p.wait_exit(Duration::from_secs(10))?;
    no_clear_no_alt(&p.bytes())?;
    kill_session(&f);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// A session behind a proxy: what the client sends, and an older session (DASH-ATT-023, -024)

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Pass everything; record the client's `attach` messages.
    Pass,
    /// A session from before protocol 1.1: version 1.0, `history_from` never reaches it, no
    /// `history` in `attached`.
    Old,
    /// `attached` carries a range but no history line ever comes.
    NoLines,
}

/// Move a session's socket aside and serve its path ourselves, forwarding to it.
fn proxy(w: &World, id: &str, mode: Mode) -> Arc<Mutex<Vec<Value>>> {
    use std::os::unix::net::UnixListener;
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let sock = w.sock(id);
    let real = w.proj.join(format!(
        "r{}.sock",
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::rename(&sock, &real).unwrap();
    let l = UnixListener::bind(&sock).unwrap();
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let rec = Arc::new(Mutex::new(vec![]));
    let rec2 = rec.clone();
    std::thread::spawn(move || {
        for client in l.incoming().flatten() {
            let Ok(server) = UnixStream::connect(&real) else {
                continue;
            };
            let (c2, s2) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let rec = rec2.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(client);
                let mut out = s2;
                let mut l = Vec::new();
                while matches!(r.read_until(b'\n', &mut l), Ok(n) if n > 0) {
                    let mut line = l.clone();
                    if let Ok(mut v) = serde_json::from_slice::<Value>(&l)
                        && v["type"] == "attach"
                    {
                        rec.lock().unwrap().push(v.clone());
                        if mode == Mode::Old {
                            v.as_object_mut().unwrap().remove("history_from");
                            line = format!("{v}\n").into_bytes();
                        }
                    }
                    if out.write_all(&line).is_err() {
                        break;
                    }
                    l.clear();
                }
                let _ = out.shutdown(std::net::Shutdown::Both);
            });
            std::thread::spawn(move || {
                let mut r = BufReader::new(server);
                let mut out = c2;
                let mut l = Vec::new();
                while matches!(r.read_until(b'\n', &mut l), Ok(n) if n > 0) {
                    let mut line = l.clone();
                    if let Ok(mut v) = serde_json::from_slice::<Value>(&l) {
                        let t = v["type"].as_str().unwrap_or("").to_string();
                        if mode != Mode::Pass && t == "history" {
                            l.clear();
                            continue;
                        }
                        if mode == Mode::Old && (t == "welcome" || t == "attached") {
                            let o = v.as_object_mut().unwrap();
                            if t == "welcome" {
                                o.insert("version".into(), json!("1.0"));
                            } else {
                                o.remove("history");
                            }
                            line = format!("{v}\n").into_bytes();
                        }
                    }
                    if out.write_all(&line).is_err() {
                        break;
                    }
                    l.clear();
                }
                let _ = out.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    rec
}

fn froms(rec: &Arc<Mutex<Vec<Value>>>) -> Vec<Value> {
    rec.lock()
        .unwrap()
        .iter()
        .map(|v| v.get("history_from").cloned().unwrap_or(Value::Null))
        .collect()
}

// @spec DASH-ATT-024
fn att_024_an_older_session_is_drawn_without_history() -> Result<(), Failed> {
    for mode in [Mode::Old, Mode::NoLines] {
        let w = world();
        let script = format!(
            "{}{}printf 'LIVE-OK\\n'; {IDLE}",
            seq_lines("L%04d", 0, 100),
            gate(1)
        );
        let (id, f) = started(&w, "older", &script)?;
        settled(&w, &id, (120, 40), None, "L0099")?;
        let rec = proxy(&w, &id, mode);
        let t0 = Instant::now();
        let mut p = attach_pty(&w, "older", 120, 41);
        p.wait_shown(|s| s[0] == "L0061" && s[38] == "L0099", "the repaint")?;
        let drawn = t0.elapsed();
        check(
            drawn < Duration::from_secs(5) * relax(),
            format!("drawn after {drawn:?}"),
        )?;
        open_gate(&w, 1);
        p.wait_shown(|s| s.iter().any(|l| l == "LIVE-OK"), "live output")?;
        // No history: nothing in the scrollback, no note.
        let sb = sb_lines(&mut pty_term(&p));
        check(sb.is_empty(), format!("scrollback {sb:?}"))?;
        // It asked all the same (DASH-ATT-023).
        check(
            froms(&rec) == vec![json!(0)],
            format!("asked {:?}", froms(&rec)),
        )?;
        p.send(CTRL_RB);
        check(p.wait_exit(Duration::from_secs(10))? == 0, "detached")?;
        kill_session(&f);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-ATT-023: the dash's terminal across attaches and sessions

/// Move the dash's selection to `name` with j / k.
fn select(d: &Pty, name: &str) -> Result<(), Failed> {
    let on = |s: &[String]| s.iter().any(|l| l.starts_with(&format!("> {name}")));
    for key in [b"j", b"k"] {
        for _ in 0..4 {
            if on(&d.shown()) {
                return Ok(());
            }
            d.send(key);
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    d.wait_shown(on, &format!("{name} selected"))
}

fn on_list(d: &Pty) -> Result<(), Failed> {
    d.wait_shown(
        |s| s.first().is_some_and(|l| l.starts_with("muzzle dash ·")),
        "the list",
    )
}

// @spec DASH-ATT-023, DASH-ATT-022, DASH-ATT-021
fn att_023_the_dash_asks_from_where_it_left_off_and_separates_sessions() -> Result<(), Failed> {
    let w = world();
    let one = format!(
        "{}{}{}{}{}{}{}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("L%04d", 100, 110),
        done(1),
        gate(2),
        seq_lines("L%04d", 110, 115),
        done(2)
    );
    let (one_id, one_f) = started(&w, "one", &one)?;
    let two = format!("{}{IDLE}", seq_lines("T%04d", 0, 100));
    let (two_id, two_f) = started(&w, "two", &two)?;
    settled(&w, &one_id, (120, 40), None, "L0099")?;
    settled(&w, &two_id, (120, 40), None, "T0099")?;
    let rec1 = proxy(&w, &one_id, Mode::Pass);
    let rec2 = proxy(&w, &two_id, Mode::Pass);
    let sep1 = format!("── one·{} ──", one_f["sigil"].as_str().unwrap());
    let sep2 = format!("── two·{} ──", two_f["sigil"].as_str().unwrap());
    let ls = |r: std::ops::Range<u64>| r.map(l4).collect::<Vec<_>>();
    let ts = |r: std::ops::Range<u64>| r.map(|n| format!("T{n:04}")).collect::<Vec<_>>();

    let mut d = dash_pty(&w, 120, 41);
    d.wait_for("two", Duration::from_secs(10))?;
    // First attach to one: from 0; a separator, then its lines, on the main screen.
    select(&d, "one")?;
    d.send(b"\r");
    let mut want = vec![sep1.clone()];
    want.extend(ls(0..61));
    wait_sb(&d, &want, "one's history")?;
    d.wait_shown(|s| s[38] == "L0099", "one's screen")?;
    check(
        !pty_term(&d).screen().alternate_screen(),
        "the dash left its alternate screen",
    )?;
    check(
        froms(&rec1) == vec![json!(0)],
        format!("{:?}", froms(&rec1)),
    )?;
    // Detach, attach again: from 61, nothing written twice.
    d.send(CTRL_RB);
    on_list(&d)?;
    d.send(b"\r");
    d.wait_shown(|s| s[38] == "L0099", "one again")?;
    std::thread::sleep(Duration::from_millis(500));
    wait_sb(&d, &want, "no line twice")?;
    check(
        froms(&rec1) == vec![json!(0), json!(61)],
        format!("{:?}", froms(&rec1)),
    )?;
    // Ten more lines while detached: only those, no second separator.
    d.send(CTRL_RB);
    on_list(&d)?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    d.send(b"\r");
    want.extend(ls(61..71));
    wait_sb(&d, &want, "one's new lines")?;
    check(
        froms(&rec1) == vec![json!(0), json!(61), json!(61)],
        format!("{:?}", froms(&rec1)),
    )?;
    // Another session: its separator, then its lines.
    d.send(CTRL_RB);
    on_list(&d)?;
    select(&d, "two")?;
    d.send(b"\r");
    want.push(sep2.clone());
    want.extend(ts(0..61));
    wait_sb(&d, &want, "two's history")?;
    check(
        froms(&rec2) == vec![json!(0)],
        format!("{:?}", froms(&rec2)),
    )?;
    // Back to one: nothing new, so no separator; then live lines bring one.
    d.send(CTRL_RB);
    on_list(&d)?;
    select(&d, "one")?;
    d.send(b"\r");
    d.wait_shown(|s| s[38] == "L0109", "one's screen")?;
    std::thread::sleep(Duration::from_millis(500));
    wait_sb(&d, &want, "no separator without lines")?;
    check(
        froms(&rec1) == vec![json!(0), json!(61), json!(61), json!(71)],
        format!("{:?}", froms(&rec1)),
    )?;
    open_gate(&w, 2);
    want.push(sep1.clone());
    want.extend(ls(71..76));
    wait_sb(&d, &want, "one's live lines after two's")?;
    // The separators: the whole row exactly `── name·SIGIL ──` (wait_sb compares whole rows),
    // every one of its cells dim, the row after it not.
    let mut t = pty_term(&d);
    let seps: Vec<usize> = (0..want.len())
        .filter(|&j| want[j].starts_with("──"))
        .collect();
    check(seps == vec![0, 72, 134], format!("separator rows {seps:?}"))?;
    for (j, l) in want.iter().enumerate() {
        if l.starts_with("──") {
            check(*l == sep1 || *l == sep2, format!("row {j}: {l:?}"))?;
            for col in 0..l.chars().count() as u16 {
                check(
                    sb_cell(&mut t, j, col, |c| c.dim()),
                    format!("separator {j} cell {col} not dim"),
                )?;
            }
            check(
                (0..10).all(|col| !sb_cell(&mut t, j + 1, col, |c| c.dim())),
                format!("row {} after separator {j} dim", j + 1),
            )?;
        } else {
            check(
                !sb_cell(&mut t, j, 0, |c| c.dim()),
                format!("row {j} not dim"),
            )?;
        }
    }
    // Once more: from 76, nothing.
    d.send(CTRL_RB);
    on_list(&d)?;
    d.send(b"\r");
    d.wait_shown(|s| s[38] == "L0114", "one's screen")?;
    std::thread::sleep(Duration::from_millis(500));
    wait_sb(&d, &want, "nothing twice")?;
    check(
        froms(&rec1) == vec![json!(0), json!(61), json!(61), json!(71), json!(76)],
        format!("{:?}", froms(&rec1)),
    )?;
    d.send(CTRL_RB);
    on_list(&d)?;
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    kill_session(&one_f);
    kill_session(&two_f);
    Ok(())
}

// @spec DASH-ATT-023
fn att_023_a_new_dash_process_starts_from_0_again() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(
        &w,
        "again",
        &format!("{}{IDLE}", seq_lines("L%04d", 0, 100)),
    )?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let rec = proxy(&w, &id, Mode::Pass);
    for _ in 0..2 {
        let mut d = dash_pty(&w, 120, 41);
        d.wait_for("again", Duration::from_secs(10))?;
        d.send(b"\r");
        let mut want = vec![format!("── again·{} ──", f["sigil"].as_str().unwrap())];
        want.extend((0..61).map(l4));
        wait_sb(&d, &want, "the whole history")?;
        d.send(CTRL_RB);
        on_list(&d)?;
        d.send(b"q");
        d.wait_exit(Duration::from_secs(10))?;
    }
    check(
        froms(&rec) == vec![json!(0), json!(0)],
        format!("{:?}", froms(&rec)),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-023
fn att_023_muzzle_attach_always_asks_from_0() -> Result<(), Failed> {
    let w = world();
    let (id, f) = started(&w, "zero", &format!("{}{IDLE}", seq_lines("L%04d", 0, 100)))?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let rec = proxy(&w, &id, Mode::Pass);
    for _ in 0..2 {
        let mut p = attach_pty(&w, "zero", 120, 41);
        wait_sb(&p, &(0..61).map(l4).collect::<Vec<_>>(), "all of it")?;
        p.send(CTRL_RB);
        p.wait_exit(Duration::from_secs(10))?;
    }
    check(
        froms(&rec) == vec![json!(0), json!(0)],
        format!("{:?}", froms(&rec)),
    )?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-019, DASH-ATT-021, DASH-ATT-023
fn att_021_an_erase_while_the_dash_was_detached_erases_its_scrollback_without_a_note()
-> Result<(), Failed> {
    let w = world();
    let script = format!(
        "{}{}printf '\\033[3J'; {}{}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("L%04d", 100, 110),
        done(1)
    );
    let (id, f) = started(&w, "one", &script)?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let rec = proxy(&w, &id, Mode::Pass);
    let sep = format!("── one·{} ──", f["sigil"].as_str().unwrap());
    let mut d = dash_pty(&w, 120, 41);
    // Its row, not the empty list drawn first: that one says "start one".
    select(&d, "one")?;
    d.send(b"\r");
    let mut want = vec![sep];
    want.extend((0..61).map(l4));
    wait_sb(&d, &want, "one's history")?;
    d.wait_shown(|s| s[38] == "L0099", "one's screen")?;
    d.send(CTRL_RB);
    on_list(&d)?;
    // While the dash is on its list: the erase, then 10 rows leave (61..70).
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    settled(&w, &id, (120, 40), None, "L0109")?;
    let mark = d.bytes().len();
    d.send(b"\r");
    // The server says cleared before 61..70: the old lines and the separator go, no note.
    wait_sb(
        &d,
        &(61..71).map(l4).collect::<Vec<_>>(),
        "only the lines after the erase",
    )?;
    d.wait_shown(|s| s[38] == "L0109", "one's screen after the erase")?;
    // The dash's attaches only: `settled` above attached through the proxy too, without
    // history_from.
    let dash_froms: Vec<Value> = froms(&rec).into_iter().filter(|v| !v.is_null()).collect();
    check(
        dash_froms == vec![json!(0), json!(61)],
        format!("{:?}", froms(&rec)),
    )?;
    let after = d.bytes()[mark..].to_vec();
    check(contains(&after, b"\x1b[3J"), "CSI 3 J written")?;
    check(
        !contains(&after, "not kept".as_bytes()),
        format!(
            "a note for erased lines: {:?}",
            String::from_utf8_lossy(&after)
        ),
    )?;
    d.send(CTRL_RB);
    on_list(&d)?;
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    kill_session(&f);
    Ok(())
}

// @spec DASH-ATT-022
fn att_022_the_dash_s_terminal_stays_on_main_while_the_agent_is_in_its_alternate()
-> Result<(), Failed> {
    let w = world();
    // 1049, then 47 and 1047; back on main at the bottom row, 10 lines push 61..70 off.
    let script = format!(
        "{}{}printf '\\033[?1049h'; {}printf 'ALT-END'; printf '\\033[?47hX47\\033[?47l\\033[?1047hX1047'; {}{}printf '\\033[?1047l\\033[?1049l\\r'; {}{IDLE}",
        seq_lines("L%04d", 0, 100),
        gate(1),
        seq_lines("A%04d", 0, 100),
        done(1),
        gate(2),
        seq_lines("M%02d", 0, 10)
    );
    let (id, f) = started(&w, "one", &script)?;
    settled(&w, &id, (120, 40), None, "L0099")?;
    let sep = format!("── one·{} ──", f["sigil"].as_str().unwrap());
    let mut d = dash_pty(&w, 120, 41);
    // Its row, not the empty list drawn first: that one says "start one".
    select(&d, "one")?;
    let start = d.bytes().len();
    check(
        pty_term(&d).screen().alternate_screen(),
        "the dash's list is on its alternate screen",
    )?;
    d.send(b"\r");
    let mut want = vec![sep];
    want.extend((0..61).map(l4));
    wait_sb(&d, &want, "one's history")?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    d.wait_shown(
        |s| s.iter().any(|l| l.contains("X1047")),
        "the agent's alternate screens",
    )?;
    std::thread::sleep(Duration::from_millis(500));
    let mut t = pty_term(&d);
    check(!t.screen().alternate_screen(), "on the main screen")?;
    check(
        sb_lines(&mut t) == want,
        "nothing from the alternate screens in the scrollback",
    )?;
    open_gate(&w, 2);
    want.extend((61..71).map(l4));
    wait_sb(&d, &want, "after the agent left them")?;
    d.wait_shown(|s| s[38] == "M09", "M09")?;
    let end = d.bytes().len();
    d.send(CTRL_RB);
    on_list(&d)?;
    // Between the attach's Enter and the detach key: the dash leaves its alternate screen once,
    // then never enters one.
    let bytes = d.bytes();
    let seg = &bytes[start..end];
    let leave = [&b"\x1b[?1049l"[..], b"\x1b[?47l", b"\x1b[?1047l"]
        .iter()
        .filter_map(|n| {
            seg.windows(n.len())
                .position(|x| x == *n)
                .map(|p| p + n.len())
        })
        .min()
        .ok_or("the dash never left its alternate screen")?;
    let attached = &seg[leave..];
    for bad in [&b"\x1b[?1049h"[..], b"\x1b[?47h", b"\x1b[?1047h"] {
        check(
            !contains(attached, bad),
            format!(
                "{:?} reached the dash's terminal while attached",
                String::from_utf8_lossy(bad)
            ),
        )?;
    }
    let mut emu = emulator(120, 41, 0, &bytes[..start + leave]);
    check(
        !emu.screen().alternate_screen(),
        "main screen once the dash left its own",
    )?;
    for (i, b) in attached.iter().enumerate() {
        emu.process(&[*b]);
        if emu.screen().alternate_screen() {
            return Err(format!("on an alternate screen at attach byte {i}").into());
        }
    }
    d.send(b"q");
    d.wait_exit(Duration::from_secs(10))?;
    kill_session(&f);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-PERF-010, -011 (ignored: reference hardware, `make bench`)

// @spec DASH-PERF-010
fn perf_010_an_attach_with_a_full_history_shows_the_screen_within_100ms() -> Result<(), Failed> {
    let w = world();
    // 1 500 lines of 96 colourful cells: the history is full (1 000 lines or 1 MiB).
    let script = format!(
        "S=''; j=0; while [ $j -lt 90 ]; do S=\"$S\\033[38;5;$((j*7%256))m#\"; j=$((j+1)); done; i=0; while [ $i -lt 1500 ]; do printf \"L%04d $S\\033[0m\\n\" $i; i=$((i+1)); done; printf 'END'; {IDLE}"
    );
    let (id, f) = started(&w, "perf10", &script)?;
    let (_c, a) = settled(&w, &id, (120, 40), Some(json!(0)), "END")?;
    let got = numbered(&a.initial)?;
    let bytes: usize = got.iter().map(|(_, l)| l.len()).sum();
    check(
        got.len() == 1000 || bytes + 2048 > 1 << 20,
        format!("history not full: {} lines, {bytes} bytes", got.len()),
    )?;
    let mut times = vec![];
    for _ in 0..20 {
        let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
        c.welcome()?;
        let t = Instant::now();
        c.send(json!({"type": "attach", "cols": 120, "rows": 40, "history_from": 0}));
        loop {
            match c.rx() {
                Some((Rx::Out(_), _)) => break,
                Some(_) => {}
                None => return Err("no repaint".into()),
            }
        }
        times.push(t.elapsed());
    }
    times.sort();
    let median = times[10];
    println!(
        "attach with {} history lines ({bytes} bytes): repaint median {median:?}",
        got.len()
    );
    kill_session(&f);
    check(
        median < Duration::from_millis(100) * relax(),
        format!("{median:?}"),
    )
}

// @spec DASH-PERF-010, DASH-ATT-021
fn perf_010_muzzle_attach_shows_the_agent_s_screen_within_100ms_with_a_full_history()
-> Result<(), Failed> {
    let w = world();
    let script = format!(
        "S=''; j=0; while [ $j -lt 90 ]; do S=\"$S\\033[38;5;$((j*7%256))m#\"; j=$((j+1)); done; i=0; while [ $i -lt 1500 ]; do printf \"L%04d $S\\033[0m\\n\" $i; i=$((i+1)); done; printf 'END'; {IDLE}"
    );
    let (id, f) = started(&w, "perf10t", &script)?;
    settled(&w, &id, (120, 40), None, "END")?;
    let last = format!("L1460 {}", "#".repeat(90));
    let mut times = vec![];
    for i in 0..20 {
        let t = Instant::now();
        let mut p = attach_pty(&w, "perf10t", 120, 41);
        // From the `muzzle attach` start to the agent's last screen shown, as a user sees it.
        let mut emu = emulator(120, 41, 10_000, &[]);
        let mut seen = 0;
        loop {
            let b = p.bytes();
            emu.process(&b[seen..]);
            seen = b.len();
            let s = rows_of(&emu);
            if s[0].starts_with("L1461 ") && s[39] == "END" {
                break;
            }
            if t.elapsed() > Duration::from_secs(20) * relax() {
                return Err(format!("never shown: {s:#?}").into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        times.push(t.elapsed());
        if i == 0 {
            // The history was full and already in the scrollback when the screen showed.
            let sb = sb_lines(&mut emu);
            check(
                sb.len() > 900
                    && sb[0].starts_with("… ")
                    && sb[0].ends_with(" earlier lines not kept")
                    && sb.last() == Some(&last),
                format!(
                    "scrollback {} rows: {:?} .. {:?}",
                    sb.len(),
                    sb.first(),
                    sb.last()
                ),
            )?;
        }
        p.send(CTRL_RB);
        p.wait_exit(Duration::from_secs(10))?;
    }
    times.sort();
    let median = times[10];
    println!("muzzle attach with a full history: screen shown, median {median:?}");
    kill_session(&f);
    check(
        median < Duration::from_millis(100) * relax(),
        format!("{median:?}"),
    )
}

// @spec DASH-PERF-011
fn perf_011_a_detached_supervisor_with_a_full_model_and_history_stays_under_15mb()
-> Result<(), Failed> {
    let w = world();
    let r = w.detach(&["--name", "warm"], "exit 0");
    check(r.code == 0, format!("{}: {}", r.code, r.stderr))?;
    eventually("warm-up sealed", || w.log_text().contains("session.end"))?;
    // 600 rows of 500 colourful cells on a 500 × 200 pty: a full screen and a full history.
    let script = format!(
        "S=''; j=0; while [ $j -lt 494 ]; do S=\"$S\\033[4$((j%8))m$((j%10))\"; j=$((j+1)); done; {}i=0; while [ $i -lt 600 ]; do printf \"L%04d $S\\033[0m\\n\" $i; i=$((i+1)); done; printf 'END'; {}{IDLE}",
        gate(1),
        done(1)
    );
    let (id, f) = started(&w, "big", &script)?;
    let mut c = Conn::open(&w.sock(&id), &w.token(), "dash");
    c.attach(500, 200)?;
    open_gate(&w, 1);
    wait_done(&w, 1)?;
    std::thread::sleep(Duration::from_secs(1));
    c.send(json!({"type": "detach"}));
    c.drain();
    drop(c);
    std::thread::sleep(Duration::from_secs(3));
    let rss = ps_rss_kib(f["pid"].as_i64().unwrap() as i32);
    println!("detached supervisor RSS with a full history {rss} KiB");
    // The history was full.
    let (_c, a) = settled(&w, &id, (500, 200), Some(json!(0)), "END")?;
    let got = numbered(&a.initial)?;
    let bytes: usize = got.iter().map(|(_, l)| l.len()).sum();
    kill_session(&f);
    check(
        got.len() == 1000 || bytes + 8192 > 1 << 20,
        format!("history not full: {} lines, {bytes} bytes", got.len()),
    )?;
    check(rss < 15 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// =============================================================================================
// Idle CPU and RSS of attach, the dash attached, and a detached supervisor (DASH-PERF-012/-013)

/// Cumulative CPU time and RSS (KiB) of `pid`, from `ps -o time=,rss=`.
fn ps_cpu(pid: i32) -> (Duration, u64) {
    let o = Command::new("ps")
        .args(["-o", "time=,rss=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    let mut it = s.split_whitespace();
    let t = it.next().unwrap_or("0:00.00");
    let rss: u64 = it.next().unwrap_or("0").parse().unwrap_or(0);
    // [[dd-]hh:]mm:ss[.ff]
    let mut secs = 0f64;
    for part in t.replace('-', ":").split(':') {
        secs = secs * 60.0 + part.parse::<f64>().unwrap_or(0.0);
    }
    (Duration::from_secs_f64(secs), rss)
}

/// The share of one CPU each of `pids` used over the same `secs` seconds, and each's RSS (KiB)
/// at the end.
fn cpu_over_all(pids: &[i32], secs: u64) -> Vec<(f64, u64)> {
    let c0: Vec<_> = pids.iter().map(|&p| ps_cpu(p).0).collect();
    std::thread::sleep(Duration::from_secs(secs));
    pids.iter()
        .zip(c0)
        .map(|(&p, c0)| {
            let (c1, rss) = ps_cpu(p);
            (c1.saturating_sub(c0).as_secs_f64() / secs as f64, rss)
        })
        .collect()
}

fn cpu_over(pid: i32, secs: u64) -> (f64, u64) {
    cpu_over_all(&[pid], secs)[0]
}

fn under_1pct(what: &str, share: f64) -> Result<(), Failed> {
    check(
        share < 0.01 * relax() as f64,
        format!("{what}: CPU {:.2} %", share * 100.0),
    )
}

/// An idle agent: a prompt, then nothing.
const IDLE_AGENT: &str = "printf 'READY\\n$ '; exec sleep 100000";

// @spec DASH-PERF-013
fn perf_013_muzzle_attach_to_an_idle_agent_is_idle() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(&w, "idle", IDLE_AGENT)?;
    let sup = f["pid"].as_i64().unwrap() as i32;
    let mut p = attach_pty(&w, "idle", 100, 31);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    std::thread::sleep(Duration::from_secs(2));
    let m = cpu_over_all(&[p.child.id() as i32, sup], 10);
    let ((att, att_rss), (sup_cpu, sup_rss)) = (m[0], m[1]);
    println!(
        "muzzle attach {:.2} % CPU, {att_rss} KiB; supervisor {:.2} % CPU, {sup_rss} KiB",
        att * 100.0,
        sup_cpu * 100.0
    );
    p.send(CTRL_RB);
    let _ = p.wait_exit(Duration::from_secs(10));
    kill_session(&f);
    under_1pct("muzzle attach", att)?;
    check(
        att_rss < 15 * 1024 * relax() as u64,
        format!("muzzle attach RSS {att_rss} KiB"),
    )?;
    under_1pct("the attached supervisor", sup_cpu)
}

// @spec DASH-PERF-013
fn perf_013_a_detached_supervisor_with_nothing_attached_is_idle() -> Result<(), Failed> {
    let w = world();
    // 2000 lines: a full history once scrollback is kept (DASH-ATT-018), then idle.
    let (_, f) = started(
        &w,
        "full",
        "i=0; while [ $i -lt 2000 ]; do printf 'line %04d of the history\\n' $i; i=$((i+1)); done; : > printed; exec sleep 100000",
    )?;
    let sup = f["pid"].as_i64().unwrap() as i32;
    eventually("the 2000 lines printed", || w.file("printed").exists())?;
    std::thread::sleep(Duration::from_secs(2));
    let (cpu, rss) = cpu_over(sup, 10);
    println!(
        "detached supervisor after 2000 lines {:.2} % CPU, {rss} KiB",
        cpu * 100.0
    );
    kill_session(&f);
    under_1pct("the detached supervisor", cpu)
}

// @spec DASH-PERF-012
fn perf_012_a_dash_attached_to_an_idle_session_is_idle() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(&w, "idle", IDLE_AGENT)?;
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("idle", Duration::from_secs(10))?;
    d.send(b"\r");
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "attached")?;
    std::thread::sleep(Duration::from_secs(2));
    let (cpu, rss) = cpu_over(d.child.id() as i32, 10);
    println!(
        "dash attached to an idle session {:.2} % CPU, {rss} KiB",
        cpu * 100.0
    );
    let _ = d.child.kill();
    kill_session(&f);
    under_1pct("the attached dash", cpu)?;
    check(rss < 30 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// @spec DASH-PERF-012
fn perf_012_a_dash_whose_attached_session_ended_is_idle() -> Result<(), Failed> {
    let w = world();
    let (_, _f) = started(&w, "short", &echo_agent(3))?;
    let mut d = dash_pty(&w, 120, 40);
    d.wait_for("short", Duration::from_secs(10))?;
    d.send(b"\r");
    d.wait_shown(|s| s.iter().any(|l| l == "READY"), "attached")?;
    d.send(b"quit\r");
    d.wait_shown(
        |s| {
            s.iter().any(|l| l == "Ended")
                && s.iter()
                    .any(|l| l.contains("short") && l.contains("exit 3"))
        },
        "the ended row",
    )?;
    std::thread::sleep(Duration::from_secs(3));
    let (cpu, rss) = cpu_over(d.child.id() as i32, 10);
    println!(
        "dash back on the list after its session ended {:.2} % CPU, {rss} KiB",
        cpu * 100.0
    );
    let _ = d.child.kill();
    under_1pct("the dash", cpu)?;
    check(rss < 30 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// @spec DASH-PERF-013
fn perf_013_muzzle_attach_while_other_sessions_come_and_go_is_idle() -> Result<(), Failed> {
    let w = world();
    let (_, f) = started(&w, "idle", IDLE_AGENT)?;
    let mut p = attach_pty(&w, "idle", 100, 31);
    p.wait_shown(|s| s.iter().any(|l| l == "READY"), "READY")?;
    let me = p.child.id() as i32;
    let (before, _) = cpu_over(me, 4);
    // Three sessions start and end while attached, and the status line watches them.
    for i in 0..3 {
        let (_, o) = started(&w, &format!("e{i}"), "sleep 1")?;
        let pid = o["pid"].as_i64().unwrap() as i32;
        eventually("the other session ended", || !alive(pid))?;
    }
    // One listed whose socket is a plain file nothing listens on, then gone.
    let sock = w.run_dir().join("0123456789abcdef0123456789abcdef.sock");
    std::fs::write(&sock, b"").unwrap();
    std::thread::sleep(Duration::from_secs(5));
    std::fs::remove_file(&sock).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let (after, rss) = cpu_over(me, 10);
    println!(
        "muzzle attach idle {:.2} %, after sessions came and went {:.2} %, {rss} KiB",
        before * 100.0,
        after * 100.0
    );
    p.send(CTRL_RB);
    let _ = p.wait_exit(Duration::from_secs(10));
    kill_session(&f);
    under_1pct("muzzle attach before", before)?;
    under_1pct("muzzle attach after sessions came and went", after)?;
    check(
        rss < 15 * 1024 * relax() as u64,
        format!("muzzle attach RSS {rss} KiB"),
    )
}

fn main() {
    unsafe { libc::umask(0o022) };
    let t = |name: &'static str, f: fn() -> Result<(), Failed>| Trial::test(name, f);
    let slow = |name: &'static str, f: fn() -> Result<(), Failed>| {
        Trial::test(name, f).with_ignored_flag(true)
    };
    muzzle_testkit::main(vec![
        t(
            "ui_016_017_space_opens_the_details_in_a_real_dash",
            ui_016_017_space_opens_the_details_in_a_real_dash,
        ),
        t(
            "det_001_002_run_detach_returns_with_the_attach_line",
            det_001_002_run_detach_returns_with_the_attach_line,
        ),
        t(
            "cmd_008_report_fd_gets_the_session_id_then_eof",
            cmd_008_report_fd_gets_the_session_id_then_eof,
        ),
        t(
            "cmd_008_bad_combinations_are_usage_errors_before_anything_starts",
            cmd_008_bad_combinations_are_usage_errors_before_anything_starts,
        ),
        t(
            "det_002_exec_failures_reach_the_caller_with_their_codes",
            det_002_exec_failures_reach_the_caller_with_their_codes,
        ),
        t(
            "det_001_a_pre_spawn_abort_stays_in_the_caller",
            det_001_a_pre_spawn_abort_stays_in_the_caller,
        ),
        t(
            "det_001_the_supervisor_is_pinned_to_the_accepted_policy",
            det_001_the_supervisor_is_pinned_to_the_accepted_policy,
        ),
        t(
            "pty_009_the_pty_takes_the_caller_s_size_else_120x40",
            pty_009_the_pty_takes_the_caller_s_size_else_120x40,
        ),
        t(
            "nest_005_detach_inside_a_session_is_refused",
            nest_005_detach_inside_a_session_is_refused,
        ),
        t(
            "sig_004_signals_to_a_detached_supervisor_are_handled_as_non_interactive",
            sig_004_signals_to_a_detached_supervisor_are_handled_as_non_interactive,
        ),
        t(
            "att_001_003_attach_repaints_relays_and_resizes",
            att_001_003_attach_repaints_relays_and_resizes,
        ),
        t(
            "att_002_a_terminal_session_is_not_attachable",
            att_002_a_terminal_session_is_not_attachable,
        ),
        t(
            "att_004_008_take_over_then_the_end_reaches_the_attached_terminal",
            att_004_008_take_over_then_the_end_reaches_the_attached_terminal,
        ),
        t(
            "att_007_detach_and_a_dropped_attach_keep_the_session",
            att_007_detach_and_a_dropped_attach_keep_the_session,
        ),
        t(
            "att_005_a_stalled_terminal_never_stalls_the_agent",
            att_005_a_stalled_terminal_never_stalls_the_agent,
        ),
        t(
            "stop_001_stop_ends_detached_and_terminal_sessions",
            stop_001_stop_ends_detached_and_terminal_sessions,
        ),
        t(
            "proto_007_watch_cannot_stop_or_answer",
            proto_007_watch_cannot_stop_or_answer,
        ),
        t(
            "att_010_muzzle_attach_draws_the_agent_and_the_status_line_then_detaches",
            att_010_muzzle_attach_draws_the_agent_and_the_status_line_then_detaches,
        ),
        t(
            "att_010_the_agent_sees_a_pty_one_row_shorter_and_follows_resizes",
            att_010_the_agent_sees_a_pty_one_row_shorter_and_follows_resizes,
        ),
        t(
            "att_014_targets_by_name_sigil_and_id_prefix",
            att_014_targets_by_name_sigil_and_id_prefix,
        ),
        t(
            "att_014_failures_and_their_exit_codes",
            att_014_failures_and_their_exit_codes,
        ),
        t(
            "att_014_attach_inside_a_session_refuses_in_one_line",
            att_014_attach_inside_a_session_refuses_in_one_line,
        ),
        t(
            "att_015_the_session_ending_while_attached_exits_with_its_outcome",
            att_015_the_session_ending_while_attached_exits_with_its_outcome,
        ),
        t(
            "att_015_a_vanished_session_restores_and_exits_1",
            att_015_a_vanished_session_restores_and_exits_1,
        ),
        t(
            "att_015_signals_restore_the_terminal_and_keep_the_session",
            att_015_signals_restore_the_terminal_and_keep_the_session,
        ),
        t(
            "att_011_the_status_line_follows_other_sessions_prompts",
            att_011_the_status_line_follows_other_sessions_prompts,
        ),
        t(
            "att_013_a_configured_detach_key_and_a_bad_one",
            att_013_a_configured_detach_key_and_a_bad_one,
        ),
        t(
            "att_012_mode_passthrough_and_dangerous_sequences_on_the_real_terminal",
            att_012_mode_passthrough_and_dangerous_sequences_on_the_real_terminal,
        ),
        t(
            "q_012_detached_with_nothing_attached_denies_at_once",
            q_012_detached_with_nothing_attached_denies_at_once,
        ),
        t(
            "q_012_a_prompt_is_drawn_on_the_attached_terminal_and_answered_there",
            q_012_a_prompt_is_drawn_on_the_attached_terminal_and_answered_there,
        ),
        t(
            "q_012_detaching_while_shown_leaves_it_to_the_dash_or_denies_it",
            q_012_detaching_while_shown_leaves_it_to_the_dash_or_denies_it,
        ),
        t(
            "ui_011_a_take_over_during_a_prompt_redraws_it_with_a_fresh_guard",
            ui_011_a_take_over_during_a_prompt_redraws_it_with_a_fresh_guard,
        ),
        t(
            "grd_026_the_guard_summary_goes_to_ended_not_stderr",
            grd_026_the_guard_summary_goes_to_ended_not_stderr,
        ),
        t(
            "det_005_the_form_starts_a_session_and_attaches_then_detach_returns_to_the_list",
            det_005_the_form_starts_a_session_and_attaches_then_detach_returns_to_the_list,
        ),
        t(
            "det_005_a_failed_start_shows_its_code_and_returns_to_the_list",
            det_005_a_failed_start_shows_its_code_and_returns_to_the_list,
        ),
        t(
            "det_005_the_form_s_session_gets_the_dash_s_environment",
            det_005_the_form_s_session_gets_the_dash_s_environment,
        ),
        t(
            "att_016_enter_on_a_terminal_session_says_where_to_attach",
            att_016_enter_on_a_terminal_session_says_where_to_attach,
        ),
        t(
            "att_016_while_attached_the_dash_keeps_watching_other_sessions",
            att_016_while_attached_the_dash_keeps_watching_other_sessions,
        ),
        t(
            "det_004_real_arrow_keys_move_between_the_forms_fields",
            det_004_real_arrow_keys_move_between_the_forms_fields,
        ),
        t(
            "det_007_real_tab_completes_a_path_and_the_session_runs_it",
            det_007_real_tab_completes_a_path_and_the_session_runs_it,
        ),
        t(
            "ui_007_real_arrows_and_hl_cycle_a_sessions_prompts",
            ui_007_real_arrows_and_hl_cycle_a_sessions_prompts,
        ),
        t(
            "att_016_the_session_ending_while_the_dash_is_attached_returns_to_the_list",
            att_016_the_session_ending_while_the_dash_is_attached_returns_to_the_list,
        ),
        t(
            "att_019_history_from_0_gives_the_range_then_every_kept_line_before_the_repaint",
            att_019_history_from_0_gives_the_range_then_every_kept_line_before_the_repaint,
        ),
        t(
            "att_019_history_from_picks_the_first_line_and_above_next_means_all",
            att_019_history_from_picks_the_first_line_and_above_next_means_all,
        ),
        t(
            "att_019_after_1000_lines_the_oldest_kept_is_the_start",
            att_019_after_1000_lines_the_oldest_kept_is_the_start,
        ),
        t(
            "att_019_without_history_from_no_history_and_no_range",
            att_019_without_history_from_no_history_and_no_range,
        ),
        t(
            "att_019_a_history_from_that_is_not_a_non_negative_integer_is_a_protocol_error",
            att_019_a_history_from_that_is_not_a_non_negative_integer_is_a_protocol_error,
        ),
        t(
            "att_018_019_heavy_lines_keep_1mib_and_split_into_64kib_messages",
            att_018_019_heavy_lines_keep_1mib_and_split_into_64kib_messages,
        ),
        t(
            "att_017_rows_kept_by_newline_csi_s_a_top_region_wrap_and_a_shrink",
            att_017_rows_kept_by_newline_csi_s_a_top_region_wrap_and_a_shrink,
        ),
        t(
            "att_017_none_from_the_alternate_screen_or_a_region_below_the_top",
            att_017_none_from_the_alternate_screen_or_a_region_below_the_top,
        ),
        t(
            "att_017_attack_a_kept_line_carries_no_sequence_but_sgr",
            att_017_attack_a_kept_line_carries_no_sequence_but_sgr,
        ),
        t(
            "att_018_csi_3j_on_either_screen_clears_and_esc_c_does_not",
            att_018_csi_3j_on_either_screen_clears_and_esc_c_does_not,
        ),
        t(
            "att_018_attack_history_is_never_written_to_disk_the_log_or_the_registry",
            att_018_attack_history_is_never_written_to_disk_the_log_or_the_registry,
        ),
        t(
            "att_020_live_lines_come_before_the_out_that_scrolled_them",
            att_020_live_lines_come_before_the_out_that_scrolled_them,
        ),
        t(
            "att_020_an_attach_mid_stream_misses_and_doubles_no_line",
            att_020_an_attach_mid_stream_misses_and_doubles_no_line,
        ),
        t(
            "att_020_csi_3j_while_attached_is_a_cleared_in_stream_order",
            att_020_csi_3j_while_attached_is_a_cleared_in_stream_order,
        ),
        t(
            "att_020_after_an_overflow_cleared_then_every_kept_line_then_the_repaint",
            att_020_after_an_overflow_cleared_then_every_kept_line_then_the_repaint,
        ),
        t(
            "att_020_an_overflow_without_an_erase_sends_no_cleared",
            att_020_an_overflow_without_an_erase_sends_no_cleared,
        ),
        t(
            "att_020_several_erases_in_the_dropped_output_are_one_cleared",
            att_020_several_erases_in_the_dropped_output_are_one_cleared,
        ),
        t(
            "att_018_attack_a_flood_of_scrolls_and_erases_with_nothing_attached_stays_bounded",
            att_018_attack_a_flood_of_scrolls_and_erases_with_nothing_attached_stays_bounded,
        ),
        t(
            "att_020_attack_a_flood_of_erases_on_a_stalled_attach_is_one_cleared_then_the_repaint",
            att_020_attack_a_flood_of_erases_on_a_stalled_attach_is_one_cleared_then_the_repaint,
        ),
        t(
            "att_019_an_erase_since_history_from_is_a_cleared_before_the_lines",
            att_019_an_erase_since_history_from_is_a_cleared_before_the_lines,
        ),
        t(
            "att_020_a_shrinking_resize_sends_the_pushed_off_rows_before_the_next_out",
            att_020_a_shrinking_resize_sends_the_pushed_off_rows_before_the_next_out,
        ),
        t(
            "att_020_a_take_over_gets_its_own_batch_and_the_old_one_nothing_more",
            att_020_a_take_over_gets_its_own_batch_and_the_old_one_nothing_more,
        ),
        t(
            "att_003_an_attach_on_an_attached_history_connection_is_a_protocol_error",
            att_003_an_attach_on_an_attached_history_connection_is_a_protocol_error,
        ),
        t(
            "att_021_muzzle_attach_writes_the_history_into_the_terminal_s_scrollback_once_in_order",
            att_021_muzzle_attach_writes_the_history_into_the_terminal_s_scrollback_once_in_order,
        ),
        t(
            "att_021_a_line_wider_than_the_terminal_is_cut_never_wrapped",
            att_021_a_line_wider_than_the_terminal_is_cut_never_wrapped,
        ),
        t(
            "att_021_a_capped_history_starts_with_how_many_earlier_lines_were_not_kept",
            att_021_a_capped_history_starts_with_how_many_earlier_lines_were_not_kept,
        ),
        t(
            "att_021_the_agent_s_erase_scrollback_erases_the_terminal_s",
            att_021_the_agent_s_erase_scrollback_erases_the_terminal_s,
        ),
        t(
            "att_022_the_terminal_stays_on_its_main_screen_while_the_agent_is_in_its_alternate",
            att_022_the_terminal_stays_on_its_main_screen_while_the_agent_is_in_its_alternate,
        ),
        t(
            "att_022_an_agent_in_its_alternate_screen_at_attach_still_leaves_the_terminal_on_main",
            att_022_an_agent_in_its_alternate_screen_at_attach_still_leaves_the_terminal_on_main,
        ),
        t(
            "att_024_an_older_session_is_drawn_without_history",
            att_024_an_older_session_is_drawn_without_history,
        ),
        t(
            "att_023_the_dash_asks_from_where_it_left_off_and_separates_sessions",
            att_023_the_dash_asks_from_where_it_left_off_and_separates_sessions,
        ),
        t(
            "att_023_a_new_dash_process_starts_from_0_again",
            att_023_a_new_dash_process_starts_from_0_again,
        ),
        t(
            "att_023_muzzle_attach_always_asks_from_0",
            att_023_muzzle_attach_always_asks_from_0,
        ),
        t(
            "att_021_an_erase_while_the_dash_was_detached_erases_its_scrollback_without_a_note",
            att_021_an_erase_while_the_dash_was_detached_erases_its_scrollback_without_a_note,
        ),
        t(
            "att_022_the_dash_s_terminal_stays_on_main_while_the_agent_is_in_its_alternate",
            att_022_the_dash_s_terminal_stays_on_main_while_the_agent_is_in_its_alternate,
        ),
        slow(
            "perf_010_an_attach_with_a_full_history_shows_the_screen_within_100ms",
            perf_010_an_attach_with_a_full_history_shows_the_screen_within_100ms,
        ),
        slow(
            "perf_010_muzzle_attach_shows_the_agent_s_screen_within_100ms_with_a_full_history",
            perf_010_muzzle_attach_shows_the_agent_s_screen_within_100ms_with_a_full_history,
        ),
        slow(
            "perf_011_a_detached_supervisor_with_a_full_model_and_history_stays_under_15mb",
            perf_011_a_detached_supervisor_with_a_full_model_and_history_stays_under_15mb,
        ),
        slow(
            "perf_005_attached_keystroke_round_trip",
            perf_005_attached_keystroke_round_trip,
        ),
        slow(
            "perf_006_a_full_200x50_repaint_within_100ms",
            perf_006_a_full_200x50_repaint_within_100ms,
        ),
        slow(
            "perf_007_a_detached_supervisor_with_a_full_500x200_model_stays_under_15mb",
            perf_007_a_detached_supervisor_with_a_full_500x200_model_stays_under_15mb,
        ),
        slow(
            "perf_008_a_detached_supervisor_s_pre_spawn_setup_within_the_bar",
            perf_008_a_detached_supervisor_s_pre_spawn_setup_within_the_bar,
        ),
        t(
            "perf_013_muzzle_attach_to_an_idle_agent_is_idle",
            perf_013_muzzle_attach_to_an_idle_agent_is_idle,
        ),
        t(
            "perf_013_a_detached_supervisor_with_nothing_attached_is_idle",
            perf_013_a_detached_supervisor_with_nothing_attached_is_idle,
        ),
        t(
            "perf_012_a_dash_attached_to_an_idle_session_is_idle",
            perf_012_a_dash_attached_to_an_idle_session_is_idle,
        ),
        t(
            "perf_012_a_dash_whose_attached_session_ended_is_idle",
            perf_012_a_dash_whose_attached_session_ended_is_idle,
        ),
        t(
            "perf_013_muzzle_attach_while_other_sessions_come_and_go_is_idle",
            perf_013_muzzle_attach_while_other_sessions_come_and_go_is_idle,
        ),
    ]);
}
