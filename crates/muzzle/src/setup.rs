//! The first run and `muzzle setup` (CLI-SETUP): Claude sign-in and certificate trust, each
//! asked once at the point it would otherwise fail.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::secret::{Outcome, SecretEnv, SecretInput};

pub const CLAUDE_QUESTION: &str = "Claude Code isn't signed in for muzzle yet. Sign in now?";
pub const CLAUDE_REREAD_QUESTION: &str = "Claude Code's sign-in for muzzle can't be read by this muzzle build (reinstalled?). Sign in again now?";

/// The sign-in question for these facts (CLI-SETUP-001).
pub fn claude_question(f: &Facts) -> &'static str {
    if f.anthropic_unreadable {
        CLAUDE_REREAD_QUESTION
    } else {
        CLAUDE_QUESTION
    }
}
pub const CA_QUESTION: &str = "Install muzzle's certificate so gh and go work through muzzle? macOS will ask for your password.";
pub const NOT_SIGNED_IN: &str =
    "muzzle: Claude Code isn't signed in for muzzle: run muzzle setup once at a terminal\n";
const CA_DECLINED: &str = "setup-declined-ca";
const CLAUDE_DECLINED: &str = "setup-declined-claude";
const TOKEN_PREFIX: &str = "sk-ant-oat01-";
/// Shorter tails are cut-off or placeholder text, not a token.
const MIN_TAIL: usize = 40;
/// The pty width for `claude setup-token`, so the token is never wrapped.
pub const WIDE: u16 = 1000;

/// What the first run knows before it asks anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub interactive: bool,
    /// The agent command is Claude Code.
    pub claude_hint: bool,
    /// An `anthropic`, `anthropic-auth` or `claude-oauth` credential would be usable: active,
    /// and readable by this build when it lives in the OS secret store.
    pub has_anthropic: bool,
    /// One is bound to the OS secret store but this build can't read it (a reinstall).
    pub anthropic_unreadable: bool,
    pub claude_declined: bool,
    /// The OS secret store can keep a token (no Secret Service on a headless Linux box).
    pub store_ok: bool,
    pub macos: bool,
    pub gh_or_go: bool,
    pub ca_installed: bool,
    pub ca_declined: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub ask_claude: bool,
    /// The question to ask for it (CLI-SETUP-001).
    pub claude_question: &'static str,
    pub ask_ca: bool,
    pub notice_claude: bool,
}

/// The terminal side of setup; tests script it.
pub trait SetupIo {
    /// A `[Y/n]` question; true unless the answer is no.
    fn ask(&mut self, question: &str) -> bool;
    fn say(&mut self, text: &str);
    /// Run `claude setup-token` on a wide pty relayed to the terminal; its output.
    fn setup_token(&mut self) -> std::io::Result<Vec<u8>>;
    /// Read a pasted token with echo off.
    fn paste(&mut self, prompt: &str) -> std::io::Result<Vec<u8>>;
    /// `muzzle trust install`; the message either way.
    fn install_ca(&mut self) -> Result<String, String>;
}

/// What a run asks for, from the facts (CLI-SETUP-001, -003, -004).
// @spec CLI-SETUP-001, CLI-SETUP-003, CLI-SETUP-004
pub fn plan(f: &Facts) -> Plan {
    let claude_needed = f.claude_hint && !f.has_anthropic && !f.claude_declined && f.store_ok;
    Plan {
        ask_claude: f.interactive && claude_needed,
        claude_question: claude_question(f),
        ask_ca: f.interactive && f.macos && f.gh_or_go && !f.ca_installed && !f.ca_declined,
        notice_claude: !f.interactive && claude_needed,
    }
}

pub fn ca_declined(state_dir: &Path) -> bool {
    state_dir.join(CA_DECLINED).exists()
}
pub fn claude_declined(state_dir: &Path) -> bool {
    state_dir.join(CLAUDE_DECLINED).exists()
}
fn record_decline(state_dir: &Path, marker: &str) {
    let _ = std::fs::write(state_dir.join(marker), b"");
}

/// Ask what the plan calls for, before the session starts.
pub fn first_run(p: &Plan, io: &mut dyn SetupIo, env: &SecretEnv) {
    if p.ask_claude {
        if io.ask(p.claude_question) {
            claude_signin(io, env);
        } else {
            record_decline(&env.state_dir, CLAUDE_DECLINED);
            io.say("muzzle: not now; run muzzle setup when you want Claude signed in.\n");
        }
    }
    if p.ask_ca {
        if io.ask(CA_QUESTION) {
            ca(io);
        } else {
            record_decline(&env.state_dir, CA_DECLINED);
            io.say("muzzle: not now; run muzzle setup when you want it.\n");
        }
    }
}

fn ca(io: &mut dyn SetupIo) -> bool {
    match io.install_ca() {
        Ok(m) => {
            io.say(&format!("{}\n", m.trim_end()));
            true
        }
        Err(m) => {
            io.say(&format!("{}\n", m.trim_end()));
            false
        }
    }
}

/// `muzzle setup` (CLI-SETUP-005).
// @spec CLI-SETUP-005
pub fn setup_command(f: &Facts, io: &mut dyn SetupIo, env: &SecretEnv) -> Outcome {
    if !f.interactive {
        return Outcome {
            code: 1,
            output: "muzzle: setup asks questions; run it at a terminal\n".into(),
        };
    }
    let mut o = String::new();
    if !f.claude_hint {
        o.push_str("Claude Code: not on PATH, nothing to do\n");
    } else if f.has_anthropic {
        o.push_str("Claude Code: signed in\n");
    } else if !f.store_ok {
        o.push_str(
            "Claude Code: this machine has no secret store for muzzle to keep a token in \
             (no Secret Service), so sign in inside Claude with /login as usual. \
             Claude then keeps its login in ~/.claude/.credentials.json, which the agent can read.\n",
        );
    } else if io.ask(claude_question(f)) {
        if claude_signin(io, env) {
            let _ = std::fs::remove_file(env.state_dir.join(CLAUDE_DECLINED));
            o.push_str("Claude Code: signed in\n");
        } else {
            o.push_str("Claude Code: not signed in\n");
        }
    } else {
        o.push_str("Claude Code: skipped\n");
    }
    if f.macos {
        if f.ca_installed {
            o.push_str("certificate: installed\n");
        } else if io.ask(CA_QUESTION) {
            if ca(io) {
                let _ = std::fs::remove_file(env.state_dir.join(CA_DECLINED));
                o.push_str("certificate: installed\n");
            } else {
                o.push_str("certificate: not installed\n");
            }
        } else {
            o.push_str("certificate: skipped\n");
        }
    }
    Outcome { code: 0, output: o }
}

/// A value already in hand, given to `secret set`.
struct Given(Vec<u8>);
impl SecretInput for Given {
    fn read_hidden(&mut self, _: &str) -> std::io::Result<Vec<u8>> {
        Ok(std::mem::take(&mut self.0))
    }
    fn read_stdin(&mut self) -> std::io::Result<Vec<u8>> {
        Ok(std::mem::take(&mut self.0))
    }
}

/// Sign Claude in: capture the token from `claude setup-token`, else ask for a paste, and
/// store it as `secret set claude-oauth` does. True when stored.
// @spec CLI-SETUP-002
pub fn claude_signin(io: &mut dyn SetupIo, env: &SecretEnv) -> bool {
    io.say("muzzle: running claude setup-token; sign in in your browser when it opens.\n");
    let captured = match io.setup_token() {
        Ok(out) => extract_token(&out),
        Err(e) => {
            io.say(&format!("muzzle: cannot run claude setup-token: {e}\n"));
            None
        }
    };
    let value = match captured {
        Some(t) => t.into_bytes(),
        None => io
            .paste("Paste the token claude setup-token printed (sk-ant-oat01-…): ")
            .unwrap_or_default(),
    };
    if value.iter().all(u8::is_ascii_whitespace) {
        io.say("muzzle: no token, so nothing was stored; run muzzle setup to try again.\n");
        return false;
    }
    let o = crate::secret::set("claude-oauth", false, &mut Given(value), env);
    io.say(&o.output);
    o.code == 0
}

/// Remove escape sequences: CSI, OSC and two-byte escapes.
fn strip_escapes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != 0x1b {
            out.push(b[i]);
            i += 1;
            continue;
        }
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
                i += 1;
                while i < b.len() {
                    if b[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if b[i] == 0x1b && b.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            Some(_) => i += 1,
            None => {}
        }
    }
    out
}

/// The one distinct `sk-ant-oat01-` token in `output`, or `None` (CLI-SETUP-002).
pub fn extract_token(output: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&strip_escapes(output)).into_owned();
    let mut found: Vec<String> = vec![];
    let mut rest = text.as_str();
    while let Some(i) = rest.find(TOKEN_PREFIX) {
        let tail: String = rest[i + TOKEN_PREFIX.len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if tail.len() >= MIN_TAIL {
            let t = format!("{TOKEN_PREFIX}{tail}");
            if !found.contains(&t) {
                found.push(t);
            }
        }
        rest = &rest[i + TOKEN_PREFIX.len() + tail.len()..];
    }
    (found.len() == 1).then(|| found.remove(0))
}

/// Run `argv` on a pty `cols` wide, relaying it to this terminal (when stdin is one) and
/// returning everything it printed.
pub fn capture_on_pty(argv: &[&OsStr], cols: u16) -> std::io::Result<Vec<u8>> {
    let tty = unsafe { libc::isatty(0) } == 1;
    let pty = sandbox_core::proc::pty::open_pty(tty.then_some(0))?;
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if tty {
        unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) };
    }
    if ws.ws_row == 0 {
        ws.ws_row = 24;
    }
    ws.ws_col = cols;
    // SAFETY: a valid descriptor and winsize.
    unsafe { libc::ioctl(pty.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
    let slave = pty.slave.as_raw_fd();
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..]);
    let dup = |fd: RawFd| -> std::io::Result<Stdio> {
        let d = unsafe { libc::dup(fd) };
        if d < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Stdio::from(unsafe { OwnedFd::from_raw_fd(d) }))
    };
    cmd.stdin(dup(slave)?)
        .stdout(dup(slave)?)
        .stderr(dup(slave)?);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[allow(clippy::useless_conversion)]
            if libc::ioctl(0, libc::TIOCSCTTY.into(), 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop(pty.slave);
    let raw = if tty {
        sandbox_core::proc::pty::TerminalGuard::enter_raw(0).ok()
    } else {
        None
    };
    let master = pty.master;
    let mut captured = vec![];
    let mut input_open = tty;
    let mut stdout = std::io::stdout();
    let mut m = std::fs::File::from(master.try_clone()?);
    loop {
        let mut fds = vec![libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        if input_open {
            fds.push(libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 200) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents != 0 {
            let mut b = [0u8; 8192];
            match m.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(k) => {
                    captured.extend_from_slice(&b[..k]);
                    let _ = stdout.write_all(&b[..k]);
                    let _ = stdout.flush();
                }
            }
        }
        if input_open && fds.len() > 1 && fds[1].revents != 0 {
            let mut b = [0u8; 4096];
            let k = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
            if k <= 0 {
                input_open = false;
            } else {
                let _ = m.write_all(&b[..k as usize]);
            }
        }
        if let Ok(Some(_)) = child.try_wait() {
            // Drain what is left, then stop.
            std::thread::sleep(Duration::from_millis(50));
            let mut b = [0u8; 8192];
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
            while let Ok(k) = m.read(&mut b) {
                if k == 0 {
                    break;
                }
                captured.extend_from_slice(&b[..k]);
                let _ = stdout.write_all(&b[..k]);
            }
            break;
        }
    }
    drop(raw);
    let _ = child.wait();
    let _ = stdout.write_all(b"\r\n");
    let _ = stdout.flush();
    Ok(captured)
}

/// The real terminal.
pub struct TermIo {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub user: String,
    pub host: String,
}

impl SetupIo for TermIo {
    fn ask(&mut self, question: &str) -> bool {
        eprint!("{question} [Y/n] ");
        let _ = std::io::stderr().flush();
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s).is_err() {
            return false;
        }
        !matches!(s.trim(), "n" | "N" | "no" | "No" | "NO")
    }
    fn say(&mut self, text: &str) {
        eprint!("{text}");
    }
    fn setup_token(&mut self) -> std::io::Result<Vec<u8>> {
        capture_on_pty(&["claude".as_ref(), "setup-token".as_ref()], WIDE)
    }
    fn paste(&mut self, prompt: &str) -> std::io::Result<Vec<u8>> {
        eprint!("{prompt}");
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: plain termios calls on fd 0; restored below.
        let had = unsafe { libc::tcgetattr(0, &mut t) } == 0;
        if had {
            let mut quiet = t;
            quiet.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &quiet) };
        }
        let mut s = String::new();
        let r = std::io::stdin().read_line(&mut s);
        if had {
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        }
        eprintln!();
        r.map(|_| s.into_bytes())
    }
    fn install_ca(&mut self) -> Result<String, String> {
        trust_install(&self.state_dir, &self.cache_dir, &self.user, &self.host)
    }
}

/// `muzzle trust install` (EGR-CMD-001).
pub fn trust_install(
    state_dir: &Path,
    cache_dir: &Path,
    user: &str,
    host: &str,
) -> Result<String, String> {
    let ca_file = write_ca(state_dir, cache_dir, user, host)?;
    egress::trust_cmd::install(&ca_file, &crate::trust::SystemKeychain)
}

/// Write muzzle's CA to `<cache>/trust/muzzle-ca.pem`, making the CA and the directories on a
/// machine that has never run a session (EGR-CMD-001, POL-LOC-007).
// @spec EGR-CMD-001, POL-LOC-007
pub fn write_ca(
    state_dir: &Path,
    cache_dir: &Path,
    user: &str,
    host: &str,
) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let trust_dir = cache_dir.join("trust");
    let ca = egress::ca::Ca::load_or_create(state_dir, user, host)
        .map_err(|e| format!("muzzle: {}: {e}", state_dir.display()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&trust_dir)
        .map_err(|e| format!("muzzle: {}: {e}", trust_dir.display()))?;
    let pem = egress::trust::pem_encode(&ca.cert_der());
    egress::trust::write_atomic(&trust_dir, egress::trust::CA_FILE, pem.as_bytes())
        .map_err(|e| format!("muzzle: {}: {e}", trust_dir.display()))?;
    Ok(trust_dir.join(egress::trust::CA_FILE))
}

const CA_OK: &str = "setup-ca-ok";

/// Whether muzzle's CA is in the login keychain (always true off macOS). A positive answer is
/// cached in the state dir against the CA's hash, so later runs don't spawn `security`.
pub fn ca_installed(state_dir: &Path) -> bool {
    if !cfg!(target_os = "macos") {
        return true;
    }
    let Ok(der) = std::fs::read(state_dir.join("ca/ca.der")) else {
        return false;
    };
    use sha2::Digest;
    let tag = hex::encode(sha2::Sha256::digest(&der));
    if std::fs::read_to_string(state_dir.join(CA_OK)).is_ok_and(|t| t == tag) {
        return true;
    }
    let yes = egress::trust_cmd::installed(&der, &crate::trust::SystemKeychain);
    if yes {
        let _ = std::fs::write(state_dir.join(CA_OK), tag);
    }
    yes
}

/// The facts for this machine. `run` is true at `muzzle run`, false for `muzzle setup`.
pub fn gather(
    interactive: bool,
    claude_hint: bool,
    loc: &sandbox_core::policy::Locations,
    env: &sandbox_core::policy::EnvSnapshot,
    path_dirs: &[PathBuf],
    run: bool,
    store: &dyn crate::secret::SecretStore,
) -> Facts {
    let platform = sandbox_core::policy::Platform::host();
    let anthropic: Vec<_> = crate::init::active_credentials(loc, platform, env)
        .into_iter()
        .filter(|c| {
            matches!(
                c.name.as_str(),
                "anthropic" | "anthropic-auth" | "claude-oauth"
            )
        })
        .collect();
    // @spec CLI-SETUP-001
    // An OS-store credential counts only if this build can read it (probed only for Claude).
    let os_item = |source: &str| {
        source
            .strip_prefix("os-store:")
            .and_then(|r| r.strip_prefix(crate::secret::SERVICE))
            .and_then(|r| r.strip_prefix('/'))
            .map(str::to_string)
    };
    let mut anthropic_unreadable = false;
    let has_anthropic = anthropic.iter().any(|c| match os_item(&c.source) {
        Some(item) if claude_hint => match store.probe(&item) {
            crate::secret::SecretState::Readable => true,
            crate::secret::SecretState::Unreadable => {
                anthropic_unreadable = true;
                false
            }
            crate::secret::SecretState::Missing => false,
        },
        _ => true,
    });
    let macos = cfg!(target_os = "macos");
    let claude_declined = claude_declined(&loc.state_dir);
    // Only ask the store when the answer matters.
    let store_ok =
        claude_hint && !has_anthropic && (!claude_declined || !run) && store.available().is_ok();
    let gh_or_go = crate::init::on_path(path_dirs, "gh") || crate::init::on_path(path_dirs, "go");
    let ca_declined = ca_declined(&loc.state_dir);
    // Only spawn the keychain check when the answer could lead to a question.
    let ca_installed = if macos && interactive && (gh_or_go || !run) && (!ca_declined || !run) {
        ca_installed(&loc.state_dir)
    } else {
        !macos
    };
    Facts {
        interactive,
        claude_hint,
        has_anthropic,
        anthropic_unreadable,
        claude_declined,
        store_ok,
        macos,
        gh_or_go,
        ca_installed,
        ca_declined,
    }
}
