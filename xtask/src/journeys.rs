//! End-user journeys (REL-JOUR, REL LLD *End-User Journeys*): drive the installed `muzzle` from
//! a terminal as a brand-new OS user, inside a throwaway VM, and check what the user sees.
//!
//! A journey file (`journeys/*.toml`) holds `[[journey]]` tables:
//!
//! ```toml
//! [[journey]]
//! name = "quickstart: …"
//! platforms = ["macos", "linux"]      # default: both
//! env = { GITHUB_TOKEN = "…" }         # added to the user's login environment
//! setup = ["git clone … ~/my-project"] # run as the user, no terminal, must succeed
//! steps = [
//!   { run = "cd ~/my-project && muzzle run -- claude", cols = 100 },
//!   { expect = "Sign in now? [Y/n]" },
//!   { send = "\r" },
//!   { exit = 0 },
//!   { lacks = "sk-ant-oat01-" },
//!   { sh = "muzzle secret list", has = "claude-oauth" },
//!   { root = "…" },
//! ]
//! ```

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MARKER: &str = "/etc/muzzle-journey-vm";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct Journey {
    pub name: String,
    pub platforms: Vec<String>,
    pub env: Vec<(String, String)>,
    pub setup: Vec<String>,
    pub steps: Vec<Step>,
    /// Linux: run each command with a GNOME Keyring Secret Service, as on a desktop.
    pub keyring: bool,
    /// macOS: whether the first run asks about the certificate. By default the user already
    /// said no once (`gh` is installed in the VM, so every first run would otherwise ask).
    pub ca_question: bool,
}

/// Wrap a command for a desktop-like Linux session: its own D-Bus and an unlocked keyring.
/// `--unlock` returns before the keyring owns its bus name; a request in that gap would start a
/// second, locked keyring that prompts on a display there isn't, so wait for the name first.
fn with_keyring(keyring: bool, cmd: &str) -> String {
    if !keyring || cfg!(target_os = "macos") {
        return cmd.to_string();
    }
    format!(
        "exec dbus-run-session -- bash -lc {}",
        shell_quote(&format!(
            "printf journey | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; \
             for _ in $(seq 200); do dbus-send --session --print-reply --dest=org.freedesktop.DBus \
             /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets \
             2>/dev/null | grep -q 'boolean true' && break; sleep 0.05; done; {cmd}"
        ))
    )
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    Run {
        cmd: String,
        cols: u16,
        rows: u16,
    },
    Expect {
        text: String,
        timeout: Duration,
    },
    Send(String),
    Exit {
        code: i32,
        timeout: Duration,
    },
    Lacks(String),
    /// The terminal's visible screen, as a terminal of the step's size draws the output, shows
    /// `text` on one row (unlike `expect`, which reads the output stream, for programs that
    /// redraw by differences).
    Shows {
        text: String,
        timeout: Duration,
    },
    /// The terminal's scrollback (rows scrolled off its top, as a terminal keeps them) shows
    /// every `has` text in order, each on exactly one row, and no `lacks` text (DASH-ATT-021).
    Scrollback {
        has: Vec<String>,
        lacks: Vec<String>,
        timeout: Duration,
    },
    Sh {
        cmd: String,
        has: Vec<String>,
        lacks: Vec<String>,
        code: i32,
    },
    Root(String),
}

fn strs(v: Option<&toml::Value>) -> Vec<String> {
    match v {
        Some(toml::Value::String(s)) => vec![s.clone()],
        Some(toml::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

/// Parse a journey file.
// @spec REL-JOUR-003
pub fn parse(text: &str) -> Result<Vec<Journey>, String> {
    let v: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut out = vec![];
    for j in v
        .get("journey")
        .and_then(|x| x.as_array())
        .ok_or("no [[journey]] tables")?
    {
        let name = j
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or("a journey without a name")?
            .to_string();
        let mut platforms = strs(j.get("platforms"));
        if platforms.is_empty() {
            platforms = vec!["macos".into(), "linux".into()];
        }
        let env = j
            .get("env")
            .and_then(|x| x.as_table())
            .map(|t| {
                t.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut steps = vec![];
        for s in j
            .get("steps")
            .and_then(|x| x.as_array())
            .ok_or(format!("{name}: no steps"))?
        {
            let t = s
                .as_table()
                .ok_or(format!("{name}: a step is not a table"))?;
            let timeout = t
                .get("timeout")
                .and_then(|x| x.as_integer())
                .map_or(DEFAULT_TIMEOUT, |n| Duration::from_secs(n as u64));
            // `sh` first: its table may also carry `has` and `lacks`.
            let step = if let Some(x) = t.get("sh").and_then(|x| x.as_str()) {
                Step::Sh {
                    cmd: x.to_string(),
                    has: strs(t.get("has")),
                    lacks: strs(t.get("lacks")),
                    code: t.get("code").and_then(|x| x.as_integer()).unwrap_or(0) as i32,
                }
            } else if let Some(c) = t.get("run").and_then(|x| x.as_str()) {
                Step::Run {
                    cmd: c.to_string(),
                    cols: t.get("cols").and_then(|x| x.as_integer()).unwrap_or(100) as u16,
                    rows: t.get("rows").and_then(|x| x.as_integer()).unwrap_or(30) as u16,
                }
            } else if let Some(x) = t.get("expect").and_then(|x| x.as_str()) {
                Step::Expect {
                    text: x.to_string(),
                    timeout,
                }
            } else if let Some(x) = t.get("send").and_then(|x| x.as_str()) {
                Step::Send(x.to_string())
            } else if let Some(x) = t.get("exit").and_then(|x| x.as_integer()) {
                Step::Exit {
                    code: x as i32,
                    timeout,
                }
            } else if let Some(x) = t.get("lacks").and_then(|x| x.as_str()) {
                Step::Lacks(x.to_string())
            } else if let Some(x) = t.get("shows").and_then(|x| x.as_str()) {
                Step::Shows {
                    text: x.to_string(),
                    timeout,
                }
            } else if t.contains_key("scrollback") || t.contains_key("scrollback_lacks") {
                Step::Scrollback {
                    has: strs(t.get("scrollback")),
                    lacks: strs(t.get("scrollback_lacks")),
                    timeout,
                }
            } else if let Some(x) = t.get("root").and_then(|x| x.as_str()) {
                Step::Root(x.to_string())
            } else {
                return Err(format!("{name}: unknown step {t:?}"));
            };
            steps.push(step);
        }
        out.push(Journey {
            name,
            platforms,
            env,
            setup: strs(j.get("setup")),
            steps,
            keyring: j.get("keyring").and_then(|x| x.as_bool()).unwrap_or(false),
            ca_question: j
                .get("ca_question")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        });
    }
    Ok(out)
}

/// Remove escape sequences and carriage returns: the text a user reads.
pub fn screen_text(b: &[u8]) -> String {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            0x1b => {
                i += 1;
                match b.get(i) {
                    Some(b'[') => {
                        i += 1;
                        while i < b.len() && !(0x40..=0x7e).contains(&b[i]) {
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(b']') => {
                        while i < b.len() && b[i] != 0x07 {
                            if b[i] == 0x1b && b.get(i + 1) == Some(&b'\\') {
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        i += 1;
                    }
                    Some(_) => i += 1,
                    None => {}
                }
            }
            b'\r' => i += 1,
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A journey user.
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

fn sh_root(cmd: &str) -> Result<String, String> {
    let o = Command::new("/bin/bash")
        .args(["-c", cmd])
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    } else {
        Err(format!(
            "`{cmd}` failed: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ))
    }
}

fn id_of(name: &str, flag: &str) -> Result<u32, String> {
    sh_root(&format!("id {flag} {name}"))?
        .trim()
        .parse()
        .map_err(|e| format!("id {flag} {name}: {e}"))
}

/// Create a fresh OS user with an empty home (REL-JOUR-002).
// @spec REL-JOUR-002
pub fn create_user(name: &str) -> Result<User, String> {
    let _ = delete_user(name);
    let home = if cfg!(target_os = "macos") {
        sh_root(&format!(
            "sysadminctl -addUser {name} -fullName 'Journey {name}' -password journey -home /Users/{name} >/dev/null 2>&1; \
             createhomedir -c -u {name} >/dev/null 2>&1; test -d /Users/{name}"
        ))?;
        PathBuf::from(format!("/Users/{name}"))
    } else {
        sh_root(&format!("useradd -m -s /bin/bash {name}"))?;
        PathBuf::from(format!("/home/{name}"))
    };
    let u = User {
        name: name.to_string(),
        uid: id_of(name, "-u")?,
        gid: id_of(name, "-g")?,
        home,
    };
    if cfg!(target_os = "macos") {
        // A login keychain of its own, unlocked, as a fresh login session has.
        run_as(
            &u,
            &[],
            "mkdir -p ~/Library/Keychains && \
             security create-keychain -p journey ~/Library/Keychains/login.keychain-db && \
             security list-keychains -d user -s ~/Library/Keychains/login.keychain-db && \
             security default-keychain -d user -s ~/Library/Keychains/login.keychain-db && \
             security unlock-keychain -p journey ~/Library/Keychains/login.keychain-db && \
             security set-keychain-settings ~/Library/Keychains/login.keychain-db",
        )
        .and_then(|(code, out)| {
            if code == 0 {
                Ok(())
            } else {
                Err(format!("keychain setup failed: {out}"))
            }
        })?;
    }
    Ok(u)
}

pub fn delete_user(name: &str) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        sh_root(&format!(
            "pkill -9 -u {name} 2>/dev/null; sysadminctl -deleteUser {name} >/dev/null 2>&1; rm -rf /Users/{name}; true"
        ))
        .map(|_| ())
    } else {
        sh_root(&format!(
            "pkill -9 -u {name} 2>/dev/null; userdel -r -f {name} >/dev/null 2>&1; rm -rf /home/{name}; true"
        ))
        .map(|_| ())
    }
}

/// The user's login environment.
fn user_env(u: &User, extra: &[(String, String)]) -> Vec<(String, String)> {
    let h = u.home.to_string_lossy().into_owned();
    let mut path = format!("{h}/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    if cfg!(target_os = "macos") {
        path = format!(
            "{h}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        );
    }
    let mut v = vec![
        ("HOME".to_string(), h),
        ("USER".into(), u.name.clone()),
        ("LOGNAME".into(), u.name.clone()),
        ("SHELL".into(), "/bin/bash".into()),
        ("PATH".into(), path),
        ("TERM".into(), "xterm-256color".into()),
        ("LANG".into(), "en_US.UTF-8".into()),
    ];
    // Where the system trust store can't take the stand-in GitHub's CA (macOS, headless), the
    // user's environment names it, as on a machine behind a corporate TLS proxy.
    if Path::new("/var/muzzle-journeys/ca-env").exists() {
        for k in ["SSL_CERT_FILE", "GIT_SSL_CAINFO"] {
            v.push((k.to_string(), "/var/muzzle-journeys/ca.pem".to_string()));
        }
    }
    v.extend(extra.iter().cloned());
    v
}

fn as_user(cmd: &mut Command, u: &User, env: &[(String, String)]) {
    cmd.env_clear().current_dir(&u.home);
    for (k, v) in user_env(u, env) {
        cmd.env(k, v);
    }
    let (uid, gid) = (u.uid, u.gid);
    // The umask many Linux systems give users (user private groups): muzzle's own files must
    // still pass its integrity checks (POL-LOC-007).
    // SAFETY: umask is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o002);
            Ok(())
        });
    }
    // Already that user (the driver's own tests): nothing to switch.
    if uid == unsafe { libc::geteuid() } {
        return;
    }
    let name = CString::new(u.name.clone()).unwrap_or_default();
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "macos")]
            let r = libc::initgroups(name.as_ptr(), gid as i32);
            #[cfg(not(target_os = "macos"))]
            let r = libc::initgroups(name.as_ptr(), gid);
            if r != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Run a shell command as the user, without a terminal. Returns the exit code and output.
pub fn run_as(u: &User, env: &[(String, String)], cmd: &str) -> Result<(i32, String), String> {
    let mut c = Command::new("/bin/bash");
    c.args(["-lc", cmd]).stdin(Stdio::null());
    as_user(&mut c, u, env);
    let o = c.output().map_err(|e| e.to_string())?;
    Ok((
        o.status.code().unwrap_or(128),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    ))
}

/// A command on a pseudo-terminal (REL-JOUR-003).
pub struct Term {
    master: std::fs::File,
    child: std::process::Child,
    pub raw: Vec<u8>,
    cols: u16,
    rows: u16,
    /// Bytes of `screen_text(raw)` already matched by `expect`.
    matched: usize,
    pub status: Option<i32>,
    /// Why output ended, when it did.
    pub ended: Option<String>,
}

/// An exit status as a shell reports it: the code, or 128 + the signal.
fn code_of(st: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
}

impl Term {
    pub fn spawn(
        u: &User,
        env: &[(String, String)],
        cmd: &str,
        cols: u16,
        rows: u16,
    ) -> Result<Term, String> {
        let (mut m, mut s) = (0, 0);
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid out-pointers; the terminal settings default.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const _ as *mut _,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let master = unsafe { OwnedFd::from_raw_fd(m) };
        let slave = unsafe { OwnedFd::from_raw_fd(s) };
        unsafe { libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC) };
        let mut c = Command::new("/bin/bash");
        c.args(["-lc", cmd]);
        let dup = |fd: &OwnedFd| -> Result<Stdio, String> {
            fd.try_clone().map(Stdio::from).map_err(|e| e.to_string())
        };
        c.stdin(dup(&slave)?)
            .stdout(dup(&slave)?)
            .stderr(dup(&slave)?);
        as_user(&mut c, u, env);
        // SAFETY: async-signal-safe calls only.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[allow(clippy::useless_conversion)]
                if libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // A terminal's shell starts with the default signal actions; a harness run as
                // a background job inherits SIGINT and SIGQUIT ignored, and Ctrl-C would do
                // nothing.
                for s in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
                    libc::signal(s, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        let child = c.spawn().map_err(|e| e.to_string())?;
        drop(slave);
        Ok(Term {
            cols,
            rows,
            master: std::fs::File::from(master),
            child,
            raw: vec![],
            matched: 0,
            status: None,
            ended: None,
        })
    }

    /// Read whatever is ready within `wait`. False at end of output.
    fn pump(&mut self, wait: Duration) -> bool {
        let mut p = libc::pollfd {
            fd: self.master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut p, 1, wait.as_millis() as i32) };
        if n <= 0 {
            return true;
        }
        let mut b = [0u8; 8192];
        match self.master.read(&mut b) {
            Ok(0) => {
                self.ended.get_or_insert("end of output".into());
                false
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => true,
            Err(e) => {
                // EIO: every process holding the terminal has closed it.
                self.ended.get_or_insert(format!("terminal closed ({e})"));
                false
            }
            Ok(k) => {
                self.raw.extend_from_slice(&b[..k]);
                true
            }
        }
    }

    pub fn screen(&self) -> String {
        screen_text(&self.raw)
    }

    /// The rows a terminal of this size shows now for this output.
    pub fn visible(&self) -> Vec<String> {
        let nz = |n: u16| std::num::NonZeroU16::new(n.max(1)).expect("at least 1");
        let mut p = vt100::Parser::new(nz(self.rows), nz(self.cols), 0);
        p.process(&self.raw);
        p.screen()
            .rows(0, self.cols.max(1))
            .map(|r| r.trim_end().to_string())
            .collect()
    }

    /// The rows a terminal of this size would have scrolled off its top for this output,
    /// oldest first (DASH-ATT-021).
    pub fn scrollback(&self) -> Vec<String> {
        let nz = |n: u16| std::num::NonZeroU16::new(n.max(1)).expect("at least 1");
        let mut p = vt100::Parser::new(nz(self.rows), nz(self.cols), 100_000);
        p.process(&self.raw);
        let n = {
            p.screen_mut().set_scrollback(usize::MAX);
            p.screen().scrollback()
        };
        let mut out = Vec::with_capacity(n);
        for off in (1..=n).rev() {
            p.screen_mut().set_scrollback(off);
            let first = p
                .screen()
                .rows(0, self.cols.max(1))
                .next()
                .unwrap_or_default();
            out.push(first.trim_end().to_string());
        }
        out
    }

    /// Wait until `text` appears after the last match.
    pub fn expect(&mut self, text: &str, timeout: Duration) -> Result<(), String> {
        let end = Instant::now() + timeout;
        loop {
            let s = self.screen();
            if let Some(i) = s.get(self.matched..).and_then(|t| t.find(text)) {
                self.matched += i + text.len();
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(format!("timed out after {timeout:?} waiting for {text:?}"));
            }
            if !self.pump(Duration::from_millis(100)) {
                // The program ended; one last look.
                let s = self.screen();
                if let Some(i) = s.get(self.matched..).and_then(|t| t.find(text)) {
                    self.matched += i + text.len();
                    return Ok(());
                }
                let why = self.ended.clone().unwrap_or_default();
                let st = match self.child.try_wait() {
                    Ok(Some(st)) => format!(", exit {}", code_of(st)),
                    _ => ", still running".into(),
                };
                return Err(format!("output ended ({why}{st}) without {text:?}"));
            }
        }
    }

    pub fn send(&mut self, text: &str) -> Result<(), String> {
        // A person reads before typing. muzzle also ignores keys for 400 ms after drawing an
        // approval prompt (GATE-UI-006), so typing sooner would be lost by design.
        let end = Instant::now() + Duration::from_millis(600);
        while Instant::now() < end {
            if !self.pump(Duration::from_millis(50)) {
                break;
            }
        }
        self.master
            .write_all(text.as_bytes())
            .map_err(|e| e.to_string())
    }

    /// Wait for the program to end; its exit code.
    pub fn wait(&mut self, timeout: Duration) -> Result<i32, String> {
        if let Some(s) = self.status {
            return Ok(s);
        }
        let end = Instant::now() + timeout;
        loop {
            let more = self.pump(Duration::from_millis(100));
            if let Ok(Some(st)) = self.child.try_wait() {
                while self.pump(Duration::from_millis(50)) {}
                let code = code_of(st);
                self.status = Some(code);
                return Ok(code);
            }
            if !more {
                std::thread::sleep(Duration::from_millis(20));
            }
            if Instant::now() >= end {
                let _ = self.child.kill();
                return Err(format!("still running after {timeout:?}"));
            }
        }
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        if self.status.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The result of one journey.
pub struct Outcome {
    pub name: String,
    pub failure: Option<String>,
    pub secs: f64,
}

/// A failed step as the runner prints it: the step and the screen as the user saw it.
// @spec REL-JOUR-005
/// Whether `rows` show `has` in order (each text on its own row, later ones below earlier
/// ones), each text exactly as many times as `has` lists it, and none of `lacks`.
pub fn scrollback_check(rows: &[String], has: &[String], lacks: &[String]) -> Result<(), String> {
    let mut at = 0;
    for h in has {
        match (at..rows.len()).find(|i| rows[*i].contains(h.as_str())) {
            Some(i) => at = i + 1,
            None if rows.iter().any(|r| r.contains(h.as_str())) => {
                return Err(format!("{h:?} is out of order in the scrollback"));
            }
            None => return Err(format!("the scrollback lacks {h:?}")),
        }
    }
    for h in has {
        let want = has.iter().filter(|x| *x == h).count();
        let got = rows.iter().filter(|r| r.contains(h.as_str())).count();
        if got != want {
            return Err(format!(
                "{h:?} is in the scrollback {got} times, not {want}"
            ));
        }
    }
    if let Some(l) = lacks
        .iter()
        .find(|l| rows.iter().any(|r| r.contains(l.as_str())))
    {
        return Err(format!("the scrollback shows {l:?}"));
    }
    Ok(())
}

pub fn failure_text(n: usize, step: &Step, why: &str, screen: &str) -> String {
    format!(
        "step {n} ({}): {why}\n----- screen -----\n{}\n------------------",
        step_desc(step),
        screen.trim_end()
    )
}

fn step_desc(s: &Step) -> String {
    match s {
        Step::Run { cmd, .. } => format!("run `{cmd}`"),
        Step::Expect { text, .. } => format!("expect {text:?}"),
        Step::Send(t) => format!("send {t:?}"),
        Step::Exit { code, .. } => format!("exit {code}"),
        Step::Lacks(t) => format!("lacks {t:?}"),
        Step::Sh { cmd, .. } => format!("sh `{cmd}`"),
        Step::Root(c) => format!("root `{c}`"),
        Step::Shows { text, .. } => format!("shows {text:?}"),
        Step::Scrollback { has, lacks, .. } => format!("scrollback {has:?}, lacks {lacks:?}"),
    }
}

/// Run one journey as user `name`.
// @spec REL-JOUR-003, REL-JOUR-005
pub fn run_one(j: &Journey, name: &str, before_each: &str) -> Outcome {
    let t0 = Instant::now();
    let r = (|| -> Result<(), String> {
        if !before_each.is_empty() {
            sh_root(before_each)?;
        }
        let u = create_user(name)?;
        let _cleanup = Cleanup(name.to_string());
        // The agent CLIs, where their native installers put them.
        let (code, out) = run_as(
            &u,
            &[],
            "mkdir -p ~/.local/bin && cp /usr/local/share/muzzle-journeys/agents/* ~/.local/bin/ && chmod +x ~/.local/bin/*",
        )?;
        if code != 0 {
            return Err(format!("installing the agent scripts failed: {out}"));
        }
        if cfg!(target_os = "macos") && !j.ca_question {
            run_as(
                &u,
                &[],
                "mkdir -p ~/.local/state/muzzle && chmod 700 ~/.local/state ~/.local/state/muzzle && touch ~/.local/state/muzzle/setup-declined-ca",
            )?;
        }
        for s in &j.setup {
            let (code, out) = run_as(&u, &j.env, &with_keyring(j.keyring, s))?;
            if code != 0 {
                return Err(format!("setup `{s}` exited {code}:\n{out}"));
            }
        }
        let mut term: Option<Term> = None;
        for (i, s) in j.steps.iter().enumerate() {
            let fail = |why: String, term: &Option<Term>| -> String {
                let screen = term.as_ref().map(Term::screen).unwrap_or_default();
                failure_text(i + 1, s, &why, &screen)
            };
            match s {
                Step::Run { cmd, cols, rows } => {
                    if let Some(t) = term.as_mut() {
                        t.wait(DEFAULT_TIMEOUT).map_err(|e| fail(e, &term))?;
                    }
                    term = Some(
                        Term::spawn(&u, &j.env, &with_keyring(j.keyring, cmd), *cols, *rows)
                            .map_err(|e| fail(e, &None))?,
                    );
                }
                Step::Expect { text, timeout } => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    if let Err(e) = t.expect(text, *timeout) {
                        return Err(fail(e, &term));
                    }
                }
                Step::Send(text) => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    if let Err(e) = t.send(text) {
                        return Err(fail(e, &term));
                    }
                }
                Step::Exit { code, timeout } => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    match t.wait(*timeout) {
                        Ok(c) if c == *code => {}
                        Ok(c) => return Err(fail(format!("exited {c}, expected {code}"), &term)),
                        Err(e) => return Err(fail(e, &term)),
                    }
                }
                Step::Shows { text, timeout } => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    let end = Instant::now() + *timeout;
                    while !t.visible().iter().any(|r| r.contains(text.as_str())) {
                        if Instant::now() >= end {
                            return Err(fail(
                                format!(
                                    "timed out after {timeout:?}: the screen doesn't show {text:?} (it shows {:?})",
                                    t.visible()
                                ),
                                &term,
                            ));
                        }
                        t.pump(Duration::from_millis(100));
                    }
                }
                Step::Scrollback {
                    has,
                    lacks,
                    timeout,
                } => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    let end = Instant::now() + *timeout;
                    loop {
                        let rows = t.scrollback();
                        match scrollback_check(&rows, has, lacks) {
                            Ok(()) => break,
                            Err(e) if Instant::now() >= end => {
                                let tail: Vec<&String> = rows.iter().rev().take(12).collect();
                                return Err(fail(
                                    format!("{e} (last scrollback rows: {tail:?})"),
                                    &term,
                                ));
                            }
                            Err(_) => {
                                t.pump(Duration::from_millis(100));
                            }
                        }
                    }
                }
                Step::Lacks(text) => {
                    let t = term
                        .as_mut()
                        .ok_or_else(|| fail("no program running".into(), &None))?;
                    let _ = t.wait(DEFAULT_TIMEOUT);
                    if t.screen().contains(text.as_str()) {
                        return Err(fail(format!("the screen shows {text:?}"), &term));
                    }
                }
                Step::Sh {
                    cmd,
                    has,
                    lacks,
                    code,
                } => {
                    if let Some(t) = term.as_mut() {
                        let _ = t.wait(DEFAULT_TIMEOUT);
                    }
                    let (c, out) = run_as(&u, &j.env, &with_keyring(j.keyring, cmd))
                        .map_err(|e| fail(e, &term))?;
                    let why = if c != *code {
                        Some(format!("exited {c}, expected {code}"))
                    } else if let Some(h) = has.iter().find(|h| !out.contains(h.as_str())) {
                        Some(format!("output lacks {h:?}"))
                    } else {
                        lacks
                            .iter()
                            .find(|l| out.contains(l.as_str()))
                            .map(|l| format!("output has {l:?}"))
                    };
                    if let Some(w) = why {
                        return Err(format!(
                            "step {} ({}): {w}\n----- output -----\n{}\n------------------",
                            i + 1,
                            step_desc(s),
                            out.trim_end()
                        ));
                    }
                }
                Step::Root(cmd) => {
                    let cmd = cmd
                        .replace("{user}", &u.name)
                        .replace("{home}", &u.home.to_string_lossy());
                    sh_root(&cmd).map_err(|e| fail(e, &term))?;
                }
            }
        }
        if let Some(t) = term.as_mut() {
            t.wait(DEFAULT_TIMEOUT)
                .map(|_| ())
                .map_err(|e| format!("at the end: {e}"))?;
        }
        Ok(())
    })();
    Outcome {
        name: j.name.clone(),
        failure: r.err(),
        secs: t0.elapsed().as_secs_f64(),
    }
}

struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        if std::env::var_os("JOURNEY_KEEP_USER").is_none() {
            let _ = delete_user(&self.0);
        }
    }
}

/// `cargo xtask journeys [--only <text>]` (REL-JOUR-001).
// @spec REL-JOUR-001
pub fn run_suite(repo: &Path, only: Option<&str>) -> i32 {
    if !Path::new(MARKER).exists() {
        eprintln!(
            "journeys: {MARKER} is missing. Journeys create OS users and change system trust, so they run only in a \
             throwaway VM set up by journeys/vm.sh, never on a developer's machine."
        );
        return 2;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("journeys: run as root inside the journey VM");
        return 2;
    }
    let platform = if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let mut all = vec![];
    let dir = repo.join("journeys");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    for f in files {
        match std::fs::read_to_string(&f)
            .map_err(|e| e.to_string())
            .and_then(|t| parse(&t))
        {
            Ok(js) => all.extend(js),
            Err(e) => {
                eprintln!("{}: {e}", f.display());
                return 1;
            }
        }
    }
    let before_each = format!(
        "install -m 0755 /usr/local/libexec/muzzle-release /usr/local/bin/muzzle && \
         install -d -m 0755 /usr/local/share/muzzle-journeys && \
         cp -R {}/agents /usr/local/share/muzzle-journeys/ && chmod -R a+rX /usr/local/share/muzzle-journeys",
        dir.display()
    );
    let mut failed = 0;
    let mut ran = 0;
    for (n, j) in all.iter().enumerate() {
        if !j.platforms.iter().any(|p| p == platform) {
            continue;
        }
        if only.is_some_and(|o| !j.name.contains(o)) {
            continue;
        }
        ran += 1;
        // Each journey gets the stand-in GitHub's repositories as new, made the one way the
        // stand-in makes them (hooks included, REL-JOUR-008).
        let root = Path::new("/var/muzzle-journeys/git");
        let reset = crate::ghserver::make_repo(root, "journey", "demo")
            .and_then(|()| {
                crate::ghserver::make_repo_kind(
                    root,
                    "journey",
                    "scoped",
                    crate::ghserver::RepoKind::Scoped,
                )
            })
            .and_then(|()| {
                crate::ghserver::make_repo_kind(
                    root,
                    "journey",
                    "empty",
                    crate::ghserver::RepoKind::Empty,
                )
            });
        if let Err(e) = reset {
            failed += 1;
            println!("FAIL {}: resetting the stand-in repository: {e}\n", j.name);
            continue;
        }
        let o = run_one(j, &format!("aj{}", n + 1), &before_each);
        match &o.failure {
            None => println!("pass {} ({:.1} s)", o.name, o.secs),
            Some(f) => {
                failed += 1;
                println!("FAIL {} ({:.1} s)\n{f}\n", o.name, o.secs);
            }
        }
    }
    println!("{ran} journeys, {failed} failed");
    (failed > 0) as i32
}
