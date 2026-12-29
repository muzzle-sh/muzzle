//! muzzle dash end to end: real `muzzle run` sessions (DASH-REG, DASH-NAME, DASH-SEC-001/-003/
//! -006/-007, DASH-PR-005/-007 over a real socket), attack simulations from inside the sandbox,
//! and the real `muzzle dash` binary on a pty (DASH-UI-001/-002/-008, DASH-SEC-003's message).
//!
//! Sessions run in a child copy of this binary (`--cli-session`), as in `cli_session.rs`; the
//! agent is this binary again as a testkit probe.

// A failed check returns early without waiting for that test's sessions; the test binary
// exits soon after, so no zombie outlives the run.
#![allow(clippy::zombie_processes)]

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use muzzle_cli::args::{self, Cmd};
use muzzle_cli::interactive::Terminal;
use muzzle_cli::run::{self, SessionEnv};
use muzzle_testkit::{Failed, Trial, self_exe};
use sandbox_core::dash::proto::*;
use sandbox_core::dash::token;
use sandbox_core::policy::EnvSnapshot;
use serde_json::Value;

const MUZZLE: &str = env!("CARGO_BIN_EXE_muzzle");

struct NoTty;
impl Terminal for NoTty {
    fn stdin_tty(&self) -> bool {
        false
    }
    fn stdout_tty(&self) -> bool {
        false
    }
    fn foreground(&self) -> bool {
        false
    }
}

fn child(argv: &[String]) -> ! {
    let home = PathBuf::from(&argv[0]);
    let cwd = PathBuf::from(&argv[1]);
    let mut pairs = vec![];
    let mut i = 2;
    while argv[i] != "--" {
        let (k, v) = argv[i + 1].split_once('=').unwrap();
        pairs.push((k.to_string(), v.to_string()));
        i += 2;
    }
    let mut run_argv: Vec<OsString> = vec!["run".into()];
    run_argv.extend(argv[i + 1..].iter().map(OsString::from));
    let r = match args::parse(&run_argv) {
        Ok(Cmd::Run(r)) => r,
        Ok(_) => panic!("not run"),
        Err(e) => {
            eprintln!("{}", e.message);
            std::process::exit(2);
        }
    };
    std::env::set_current_dir(&cwd).unwrap();
    let env = SessionEnv {
        home,
        env: EnvSnapshot::from_pairs(pairs),
        cwd,
        terminal: Box::new(NoTty),
        stderr: Box::new(std::io::stderr()),
    };
    std::process::exit(run::session(r, env));
}

// ---------------------------------------------------------------------------------------------
// Worlds and sessions

struct World {
    _d: tempfile::TempDir,
    home: PathBuf,
    proj: PathBuf,
    out: PathBuf,
}

impl World {
    /// The binary takes home from the password database, not `$HOME`, so a world's dirs reach
    /// it through `XDG_*_HOME`.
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
}

/// A world under `base` (short under /tmp, so the socket path fits `sun_path`).
fn world_in(base_parent: &Path, pad: usize) -> World {
    let d = tempfile::Builder::new()
        .prefix(&format!("d{}", "p".repeat(pad)))
        .tempdir_in(base_parent)
        .unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = base.join("h");
    let proj = base.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cfg = home.join(".config/muzzle");
    std::fs::create_dir_all(&cfg).unwrap();
    let exe_dir = self_exe().parent().unwrap().to_path_buf();
    let bin_dir = Path::new(MUZZLE).parent().unwrap().to_path_buf();
    std::fs::write(
        cfg.join("config.toml"),
        format!(
            // Unknown hosts prompt (the opt-in), so network prompts exist to answer.
            "version = 1\n\n[network]\nunknown = \"prompt\"\n\n[filesystem]\nread = [{:?}, {:?}]\n",
            exe_dir.to_str().unwrap(),
            bin_dir.to_str().unwrap()
        ),
    )
    .unwrap();
    World {
        out: proj.join("probe.out"),
        home,
        proj,
        _d: d,
    }
}

fn world() -> World {
    world_in(Path::new("/tmp"), 0)
}

fn session_cmd(w: &World, extra_env: &[(&str, &str)], run_args: &[&str], script: &str) -> Command {
    let mut c = Command::new(self_exe());
    c.env_clear().arg("--cli-session").arg(&w.home).arg(&w.proj);
    let path = std::env::var("PATH").unwrap_or_default();
    let out = w.out.to_str().unwrap().to_string();
    for (k, v) in [
        ("PATH", path.as_str()),
        ("MUZZLE_PROBE", "1"),
        ("MUZZLE_PROBE_OUT", out.as_str()),
    ]
    .iter()
    .chain(extra_env)
    {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.arg("--")
        .args(run_args)
        .arg("--")
        .arg(self_exe())
        .arg("--probe")
        .args(script.split(' '));
    c
}

struct Ran {
    code: i32,
    stderr: String,
}

fn session(w: &World, env: &[(&str, &str)], run_args: &[&str], script: &str) -> Ran {
    let o = session_cmd(w, env, run_args, script).output().unwrap();
    Ran {
        code: o.status.code().unwrap_or(-1),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn spawn(w: &World, env: &[(&str, &str)], run_args: &[&str], script: &str) -> Child {
    session_cmd(w, env, run_args, script)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn finish(mut c: Child) -> Ran {
    let t0 = Instant::now();
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            let mut e = String::new();
            c.stderr.take().unwrap().read_to_string(&mut e).unwrap();
            return Ran {
                code: st.code().unwrap_or(-1),
                stderr: e,
            };
        }
        if t0.elapsed() > Duration::from_secs(60) {
            let _ = c.kill();
            panic!("session did not end within 60 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A session that lives until the test releases it. Its script is `await <file>`, and the file
/// sits in the project, which the sandbox can read: tests end sessions on events, not clocks.
struct Hold(PathBuf);

impl Hold {
    fn new(w: &World, tag: &str) -> Hold {
        Hold(w.proj.join(format!(".hold-{tag}")))
    }
    fn script(&self) -> String {
        format!("await {} 120000", self.0.display())
    }
    fn release(&self) {
        std::fs::write(&self.0, b"").unwrap();
    }
}

/// Poll `f` until it holds, failing with `what` after 30 s (a stuck test, not a slow one).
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

/// The session log so far, as text (it is appended event by event).
fn log_text(w: &World) -> String {
    std::fs::read_dir(w.state().join("sessions"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name() != "index.jsonl")
                .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
                .collect()
        })
        .unwrap_or_default()
}

fn probe_lines(w: &World) -> Vec<String> {
    muzzle_testkit::read_results(&w.out)
}

fn logs(w: &World) -> Vec<Vec<Value>> {
    let dir = w.state().join("sessions");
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
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        })
        .collect()
}

fn of_type<'a>(log: &'a [Value], ty: &str) -> Vec<&'a Value> {
    log.iter().filter(|r| r["type"] == ty).collect()
}

fn check(b: bool, msg: impl Into<String>) -> Result<(), Failed> {
    if b { Ok(()) } else { Err(msg.into().into()) }
}

/// Wait for a live session's socket in `run`; its session id.
fn wait_sock(run: &Path, except: &[String]) -> Result<String, Failed> {
    let t0 = Instant::now();
    loop {
        if let Ok(rd) = std::fs::read_dir(run) {
            for e in rd.flatten() {
                let n = e.file_name().into_string().unwrap();
                if let Some(id) = n.strip_suffix(".sock")
                    && !except.iter().any(|x| x == id)
                    && std::fs::symlink_metadata(e.path()).is_ok_and(|m| m.file_type().is_socket())
                {
                    return Ok(id.to_string());
                }
            }
        }
        if t0.elapsed() > Duration::from_secs(15) {
            return Err(format!("no socket appeared in {}", run.display()).into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Client {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

impl Client {
    fn connect(sock: &Path, tok: &[u8]) -> Client {
        let s = UnixStream::connect(sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut c = Client {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        };
        c.send(&ClientMsg::Hello {
            version: VERSION,
            token: tok.to_vec(),
            role: Role::Dash,
        });
        c
    }
    fn send(&mut self, m: &ClientMsg) {
        self.w.write_all(&encode_client(m)).unwrap();
    }
    fn recv(&mut self) -> Option<ServerMsg> {
        let mut l = Vec::new();
        match self.r.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(parse_server(l.strip_suffix(b"\n").unwrap_or(&l)).unwrap()),
        }
    }
    fn until(&mut self, f: impl Fn(&ServerMsg) -> bool) -> Option<ServerMsg> {
        while let Some(m) = self.recv() {
            if f(&m) {
                return Some(m);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------------------------
// DASH-REG

// @spec DASH-REG-001, DASH-REG-004
fn reg_001_004_entries_and_facts() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "reg1");
    let c = spawn(
        &w,
        &[],
        &["--non-interactive", "--name", "api", "--desc", "fixes it"],
        &format!("{} ; print SEKRIT-ARG", hold.script()),
    );
    let pid = c.id();
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    check(
        run == w.state().join("run"),
        format!("default run dir: {}", run.display()),
    )?;
    let mode = |p: PathBuf| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    check(mode(run.clone()) == 0o700, "run dir 0700")?;
    check(mode(run.join(format!("{id}.sock"))) == 0o600, "socket 0600")?;
    check(run.join(format!("{id}.lock")).exists(), "lock file")?;
    let text = std::fs::read_to_string(run.join(format!("{id}.json"))).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let exe_name = self_exe()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    check(v["session"] == id.as_str(), format!("session: {v}"))?;
    check(
        v["name"] == "api" && v["desc"] == "fixes it",
        format!("names: {v}"),
    )?;
    check(
        v["project"] == w.proj.to_str().unwrap(),
        format!("project: {v}"),
    )?;
    check(
        v["agent"] == exe_name.as_str(),
        format!("agent basename: {v}"),
    )?;
    // `--probe await <file> 120000 ; print SEKRIT-ARG`: 7 arguments after argv[0].
    check(v["argc"] == 7, format!("argc: {v}"))?;
    check(v["pid"] == pid, format!("supervisor pid {pid}: {v}"))?;
    check(v["interactive"] == false, format!("interactive: {v}"))?;
    check(
        v["sigil"].as_str().is_some_and(|s| s.chars().count() == 4),
        format!("sigil: {v}"),
    )?;
    check(
        v["start_ns"]
            .as_u64()
            .is_some_and(|n| n > 1_700_000_000_000_000_000),
        format!("start: {v}"),
    )?;
    check(
        v.as_object().unwrap().len() == 11 && v["detached"] == false,
        format!("exactly eleven facts, detached false: {v}"),
    )?;
    check(
        !text.contains("SEKRIT") && !text.contains("--probe") && !text.contains(".hold-"),
        format!("no arguments: {text}"),
    )?;
    hold.release();
    let r = finish(c);
    check(r.code == 0, r.stderr.clone())?;
    Ok(())
}

// @spec DASH-REG-005, DASH-NAME-005
fn reg_005_entries_go_after_the_log_is_sealed() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "sealed");
    let c = spawn(
        &w,
        &[],
        &["--non-interactive", "--name", "sealed-one"],
        &hold.script(),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    hold.release();
    let sock = run.join(format!("{id}.sock"));
    let index = w.state().join("sessions/index.jsonl");
    // Watch for the socket to vanish; at that moment the index must already hold the session.
    loop {
        if !sock.exists() {
            let idx = std::fs::read_to_string(&index).unwrap_or_default();
            check(
                idx.contains(&id),
                "the index entry was written before the entries were removed",
            )?;
            break;
        }
        std::hint::spin_loop();
    }
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    let left: Vec<String> = std::fs::read_dir(&run)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().into_string().unwrap())
        .filter(|n| n.starts_with(&id))
        .collect();
    check(left.is_empty(), format!("entries left: {left:?}"))?;
    let idx = std::fs::read_to_string(&index).unwrap();
    let line: Value = serde_json::from_str(idx.lines().find(|l| l.contains(&id)).unwrap()).unwrap();
    check(line["name"] == "sealed-one", format!("index name: {line}"))?;
    let mut sc = Command::new(MUZZLE);
    sc.env_clear().env("PATH", "/usr/bin:/bin").arg("sessions");
    w.xdg(&mut sc);
    let o = sc.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    check(
        out.contains("sealed-one"),
        format!("muzzle sessions shows the name: {out}"),
    )
}

// @spec DASH-REG-005
fn reg_005_an_aborted_session_removes_its_entries_too() -> Result<(), Failed> {
    let w = world();
    // An untrusted project file aborts a non-interactive session before the agent starts.
    std::fs::write(w.proj.join("muzzle.toml"), "version = 1\n").unwrap();
    let r = session(&w, &[], &["--non-interactive"], "print never");
    check(r.code != 0, "aborted")?;
    let run = w.run_dir();
    let socks: Vec<_> = std::fs::read_dir(&run)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    check(socks.is_empty(), format!("left behind: {socks:?}"))
}

// @spec DASH-REG-002
fn reg_002_a_long_state_path_uses_the_fallback() -> Result<(), Failed> {
    let w = world_in(Path::new("/tmp"), 90);
    let mut env: Vec<(&str, String)> = vec![];
    let xdg;
    if cfg!(target_os = "linux") {
        xdg = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(xdg.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        env.push(("XDG_RUNTIME_DIR", xdg.path().to_str().unwrap().to_string()));
    }
    let envr: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    // The fallback dir is shared with every other session of this user: only a socket that
    // wasn't there before is this one's.
    let before: Vec<String> = if cfg!(target_os = "macos") {
        let d = std::process::Command::new("getconf")
            .arg("DARWIN_USER_TEMP_DIR")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        std::fs::read_dir(Path::new(&d).join("muzzle-run"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        e.file_name()
                            .into_string()
                            .ok()?
                            .strip_suffix(".sock")
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        vec![]
    };
    let hold = Hold::new(&w, "fb");
    let c = spawn(&w, &envr, &["--non-interactive"], &hold.script());
    let rec = w.state().join("run-dir");
    let t0 = Instant::now();
    while !rec.exists() {
        check(
            t0.elapsed() < Duration::from_secs(15),
            "run-dir never written",
        )?;
        std::thread::sleep(Duration::from_millis(10));
    }
    let fb = PathBuf::from(std::fs::read_to_string(&rec).unwrap().trim_end());
    if cfg!(target_os = "macos") {
        check(
            fb.ends_with("muzzle-run") && fb.to_str().unwrap().contains("/T/"),
            format!("Darwin temp: {}", fb.display()),
        )?;
    } else {
        check(
            fb == PathBuf::from(&env[0].1).join("muzzle"),
            format!("XDG: {}", fb.display()),
        )?;
    }
    let id = wait_sock(&fb, &before)?;
    check(
        std::fs::metadata(&fb).unwrap().permissions().mode() & 0o777 == 0o700,
        "fallback 0700",
    )?;
    check(
        fb.join(format!("{id}.sock")).as_os_str().len() < 104,
        "fits",
    )?;
    hold.release();
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    check(
        !fb.join(format!("{id}.sock")).exists(),
        "removed from the fallback too",
    )
}

// @spec DASH-REG-003
fn reg_003_no_control_socket_is_one_warning_and_the_session_runs() -> Result<(), Failed> {
    let w = world();
    std::fs::create_dir_all(w.state()).unwrap();
    std::fs::write(w.state().join("run"), "not a directory").unwrap();
    let r = session(&w, &[], &["--non-interactive"], "print ran");
    check(r.code == 0, format!("session ran: {}", r.stderr))?;
    check(
        probe_lines(&w) == vec!["ok ran"],
        format!("{:?}", probe_lines(&w)),
    )?;
    let warn: Vec<&str> = r.stderr.lines().filter(|l| l.contains("dash")).collect();
    check(warn.len() == 1, format!("one warning: {}", r.stderr))?;
    check(
        warn[0].contains("run"),
        format!("names the cause: {}", warn[0]),
    )?;
    let logs = logs(&w);
    let applied = of_type(&logs[0], "sandbox.applied");
    let text = serde_json::to_string(&applied).unwrap();
    check(text.contains("control_socket"), format!("recorded: {text}"))
}

// @spec DASH-REG-003
fn reg_003_linux_long_path_without_xdg_runtime_dir() -> Result<(), Failed> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let w = world_in(Path::new("/tmp"), 90);
    let r = session(&w, &[], &["--non-interactive"], "print ran");
    check(r.code == 0, r.stderr.clone())?;
    check(
        r.stderr.lines().filter(|l| l.contains("dash")).count() == 1,
        r.stderr,
    )
}

// @spec DASH-REG-006
fn reg_006_a_starting_session_sweeps_stale_entries_only() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "live");
    let live = spawn(&w, &[], &["--non-interactive"], &hold.script());
    let run = w.run_dir();
    let live_id = wait_sock(&run, &[])?;
    for f in ["STALE.sock", "STALE.json", "STALE.lock"] {
        std::fs::write(run.join(f), b"").unwrap();
    }
    let r = session(&w, &[], &["--non-interactive"], "print x");
    check(r.code == 0, r.stderr)?;
    check(
        !run.join("STALE.sock").exists() && !run.join("STALE.json").exists(),
        "stale swept",
    )?;
    check(
        run.join(format!("{live_id}.sock")).exists(),
        "the live session kept its entries",
    )?;
    hold.release();
    finish(live);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// DASH-NAME

// @spec DASH-NAME-001
fn name_001_default_names_and_collisions() -> Result<(), Failed> {
    let w = world();
    let (ha, hb, hc) = (Hold::new(&w, "a"), Hold::new(&w, "b"), Hold::new(&w, "c"));
    let a = spawn(&w, &[], &["--non-interactive"], &ha.script());
    let run = w.run_dir();
    let a_id = wait_sock(&run, &[])?;
    let b = spawn(&w, &[], &["--non-interactive"], &hb.script());
    let b_id = wait_sock(&run, std::slice::from_ref(&a_id))?;
    let fact = |id: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(run.join(format!("{id}.json"))).unwrap())
            .unwrap()
    };
    check(fact(&a_id)["name"] == "proj", format!("{}", fact(&a_id)))?;
    let sigil = fact(&b_id)["sigil"].as_str().unwrap().to_string();
    check(
        fact(&b_id)["name"] == format!("proj·{sigil}").as_str(),
        format!("{}", fact(&b_id)),
    )?;
    hb.release();
    ha.release();
    finish(b);
    finish(a);
    // With the other gone, the name is free again.
    let c = spawn(&w, &[], &["--non-interactive"], &hc.script());
    let c_id = wait_sock(&run, &[])?;
    check(fact(&c_id)["name"] == "proj", "free again")?;
    hc.release();
    finish(c);
    Ok(())
}

// @spec DASH-NAME-002
fn name_002_bad_names_are_usage_errors_before_any_session() -> Result<(), Failed> {
    let w = world();
    let long = "n".repeat(41);
    for args in [
        vec!["--name", long.as_str()],
        vec!["--name", ""],
        vec!["--desc", &*"d".repeat(121)],
    ] {
        let mut a = vec!["--non-interactive"];
        a.extend(args.iter());
        let r = session(&w, &[], &a, "print never");
        check(r.code == 2, format!("{args:?}: exit {}", r.code))?;
        check(r.stderr.to_lowercase().contains("usage"), r.stderr)?;
    }
    check(logs(&w).is_empty(), "no session started")?;
    check(probe_lines(&w).is_empty(), "no agent ran")?;
    // And in range, the same options start the session.
    let r = session(
        &w,
        &[],
        &["--non-interactive", "--name", &"n".repeat(40), "--desc", ""],
        "print ran",
    );
    check(r.code == 0, format!("valid names: {}", r.stderr))?;
    check(
        probe_lines(&w) == vec!["ok ran"],
        format!("{:?}", probe_lines(&w)),
    )
}

// ---------------------------------------------------------------------------------------------
// DASH-SEC: attacks from inside the sandbox

// @spec DASH-SEC-001
fn sec_001_the_run_dir_is_sealed_from_every_sandbox() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "victim");
    let victim = spawn(&w, &[], &["--non-interactive"], &hold.script());
    let run = w.run_dir();
    let vid = wait_sock(&run, &[])?;
    token::create_or_read(&w.state()).unwrap();
    let r = run.display().to_string();
    let p = w.proj.display().to_string();
    let st = w.state().display().to_string();
    let script = format!(
        "ls {r} ; read {r}/dash.token ; read {r}/{vid}.json ; read {r}/{vid}.lock ; \
         socket 1 1 0 ; connect unix:{r}/{vid}.sock ; \
         symlink {r} {p}/runlink ; ls {p}/runlink ; read {p}/runlink/dash.token ; \
         socket 1 1 0 ; connect unix:{p}/runlink/{vid}.sock ; \
         read {st}/run-dir ; ls {st} ; \
         write {r}/{vid}.json ; create {r}/evil.sock ; rename {r}/{vid}.sock {p}/stolen.sock"
    );
    let att = session(&w, &[], &["--non-interactive"], &script);
    check(att.code == 0, att.stderr)?;
    let lines = probe_lines(&w);
    let want_err = [0, 1, 2, 3, 5, 7, 8, 10, 11, 12, 13, 14, 15];
    for i in want_err {
        check(
            lines.get(i).is_some_and(|l| l.starts_with("errno")),
            format!("op {i} must fail: {lines:?}"),
        )?;
    }
    check(
        lines.get(4) == Some(&"ok".to_string()) && lines.get(9) == Some(&"ok".to_string()),
        "socket() itself is fine",
    )?;
    // Nothing reached the victim.
    hold.release();
    let rv = finish(victim);
    check(rv.code == 0, rv.stderr)?;
    let vlog = logs(&w);
    for l in &vlog {
        check(
            of_type(l, "dash.refused").is_empty() && of_type(l, "dash.connected").is_empty(),
            "no connection ever arrived",
        )?;
    }
    Ok(())
}

// @spec DASH-SEC-001
fn sec_001_the_fallback_run_dir_is_sealed_too() -> Result<(), Failed> {
    let long = world_in(Path::new("/tmp"), 90);
    let mut envs: Vec<(String, String)> = vec![];
    let _xdg;
    if cfg!(target_os = "linux") {
        let x = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(x.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        envs.push(("XDG_RUNTIME_DIR".into(), x.path().to_str().unwrap().into()));
        _xdg = x;
    }
    let e: Vec<(&str, &str)> = envs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let hold = Hold::new(&long, "victim");
    let victim = spawn(&long, &e, &["--non-interactive"], &hold.script());
    let rec = long.state().join("run-dir");
    let t0 = Instant::now();
    while !rec.exists() {
        check(t0.elapsed() < Duration::from_secs(15), "no fallback")?;
        std::thread::sleep(Duration::from_millis(10));
    }
    let fb = std::fs::read_to_string(&rec)
        .unwrap()
        .trim_end()
        .to_string();
    let vid = wait_sock(Path::new(&fb), &[])?;
    // The attacker runs with the same environment, so the fallback's parent is its own XDG dir.
    let w = world();
    let script =
        format!("ls {fb} ; read {fb}/{vid}.json ; socket 1 1 0 ; connect unix:{fb}/{vid}.sock");
    let att = session(&w, &e, &["--non-interactive"], &script);
    check(att.code == 0, att.stderr)?;
    let l = probe_lines(&w);
    check(
        l[0].starts_with("errno") && l[1].starts_with("errno") && l[3].starts_with("errno"),
        format!("{l:?}"),
    )?;
    hold.release();
    finish(victim);
    Ok(())
}

// @spec DASH-SEC-003
fn sec_003_a_real_sandboxed_peer_is_refused() -> Result<(), Failed> {
    use muzzle_cli::control::*;
    use sandbox_core::audit::{Event, EventType};
    use sandbox_core::gate::engine::{Gate, GateConfig, GateHooks, Overlay, PersistRefusal};
    struct Silent;
    impl Overlay for Silent {
        fn open(&self) {}
        fn write(&self, _: &[u8]) {}
        fn read(&self, t: Duration) -> Option<Vec<u8>> {
            std::thread::sleep(t.min(Duration::from_millis(20)));
            None
        }
        fn close(&self) {}
        fn nudge(&self) {}
        fn full_screen(&self) -> bool {
            true
        }
    }
    #[derive(Default)]
    struct H(Mutex<Vec<Event>>);
    impl GateHooks for H {
        fn audit(&self, e: Event) {
            self.0.lock().unwrap().push(e);
        }
        fn persist_allow(&self, _: &str, _: u16) -> Result<(), PersistRefusal> {
            Ok(())
        }
    }
    impl ControlHooks for H {
        fn audit(&self, e: Event) {
            self.0.lock().unwrap().push(e);
        }
        fn renamed(&self, _: &str, _: &str) {}
        fn degraded(&self) -> bool {
            false
        }
        fn cpu_time(&self) -> Option<Duration> {
            None
        }
    }
    let w = world();
    // A control socket where the sandbox lets the agent connect: the project dir.
    let sock = w.proj.join("c.sock");
    let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let state = w.home.join("st");
    std::fs::create_dir_all(state.join("run")).unwrap();
    token::create_or_read(&state).unwrap();
    let h = Arc::new(H::default());
    let gate = Arc::new(Gate::new(
        vec![],
        GateConfig::default(),
        Arc::new(Silent),
        h.clone(),
    ));
    let facts = Facts {
        session: "X".into(),
        sigil: "XXXX".into(),
        name: "x".into(),
        desc: "".into(),
        project: "/x".into(),
        agent: "x".into(),
        argc: 0,
        pid: 1,
        start_ns: 1,
        interactive: false,
        detached: false,
    };
    let ctl = Control::start(
        l,
        ControlConfig::new(unsafe { libc::getuid() }, state),
        gate,
        facts,
        Arc::new(OsPeers),
        h.clone(),
    );
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!(
            "socket 1 1 0 ; connect unix:{} ; sleep {}",
            sock.display(),
            1500 * slow()
        ),
    );
    check(r.code == 0, r.stderr)?;
    let lines = probe_lines(&w);
    ctl.end(
        0,
        Summary {
            allowed: 0,
            denied: 0,
            prompts: 0,
            guard: None,
        },
    );
    let ev = h.0.lock().unwrap();
    let refused: Vec<String> = ev
        .iter()
        .filter(|e| e.ty == EventType::DashRefused)
        .map(|e| e.data["reason"].as_str().unwrap_or("").to_string())
        .collect();
    let connected = ev
        .iter()
        .filter(|e| e.ty == EventType::DashConnected)
        .count();
    check(connected == 0, "a sandboxed agent was accepted")?;
    if lines.get(1).is_some_and(|l| l == "ok") && cfg!(target_os = "linux") {
        // The connect supervisor made the connect, so the peer is the unsandboxed supervisor
        // (DASH-SEC-003's Linux limit): the agent, with no token, is refused but never as
        // `sandboxed`, and never connected.
        check(
            !refused.iter().any(|r| r == "sandboxed"),
            format!("refused: {refused:?}"),
        )
    } else if lines.get(1).is_some_and(|l| l == "ok") {
        check(
            refused == vec!["sandboxed"],
            format!("refused: {refused:?}"),
        )
    } else {
        eprintln!(
            "note: the sandbox refused the connect itself ({lines:?}); the peer check wasn't reached"
        );
        Ok(())
    }
}

// @spec DASH-SEC-006
fn sec_006_no_token_or_socket_paths_reach_the_agent() -> Result<(), Failed> {
    let w = world();
    let tok = token::create_or_read(&w.state()).unwrap();
    let dump = w.proj.join("dumpenv.sh");
    std::fs::write(
        &dump,
        "#!/bin/sh\nenv > \"$1\"\nls -la /dev/fd/ > \"$1.fds\" 2>&1\n",
    )
    .unwrap();
    std::fs::set_permissions(&dump, std::fs::Permissions::from_mode(0o755)).unwrap();
    let envf = w.proj.join("env.txt");
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!("run /bin/sh {} {}", dump.display(), envf.display()),
    );
    check(r.code == 0, r.stderr)?;
    let env = std::fs::read_to_string(&envf).unwrap();
    let run = w.state().join("run");
    for bad in [
        hex::encode(tok),
        hex::encode(tok).to_uppercase(),
        run.display().to_string(),
        "muzzle/run".into(),
        ".sock".into(),
        "dash.token".into(),
    ] {
        check(!env.contains(&bad), format!("agent env contains {bad:?}"))?;
    }
    // The agent inherits no fd on the control socket or the lock.
    let fds = std::fs::read_to_string(format!("{}.fds", envf.display())).unwrap_or_default();
    check(!fds.contains(".sock") && !fds.contains(".lock"), fds)
}

// @spec DASH-SEC-007, DASH-PROTO-004
fn sec_007_a_real_client_is_recorded_in_the_session_log() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "watched");
    let c = spawn(
        &w,
        &[],
        &["--non-interactive", "--name", "watched"],
        &hold.script(),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut cl = Client::connect(&run.join(format!("{id}.sock")), &tok);
    let Some(ServerMsg::Welcome { facts, .. }) = cl.recv() else {
        return Err("no welcome".into());
    };
    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join(format!("{id}.json"))).unwrap())
            .unwrap();
    check(
        facts.session == id && facts.name == "watched" && json["sigil"] == facts.sigil.as_str(),
        format!("{facts:?}"),
    )?;
    drop(cl);
    // The session notices the close before it ends.
    eventually("dash.disconnected in the log", || {
        log_text(&w).contains("\"dash.disconnected\"")
    })?;
    hold.release();
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    let l = &logs(&w)[0];
    let conn = of_type(l, "dash.connected");
    let disc = of_type(l, "dash.disconnected");
    check(
        conn.len() == 1 && conn[0]["data"]["pid"] == std::process::id(),
        format!("{conn:?}"),
    )?;
    check(
        disc.len() == 1 && disc[0]["data"]["reason"] == "closed",
        format!("{disc:?}"),
    )
}

// @spec DASH-SEC-007, DASH-PROTO-005
fn sec_007_a_client_at_session_end_gets_ended_and_shutdown() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "end");
    let c = spawn(
        &w,
        &[],
        &["--non-interactive"],
        &format!("{} ; exit 4", hold.script()),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut cl = Client::connect(&run.join(format!("{id}.sock")), &tok);
    cl.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    hold.release();
    let ended = cl.until(|m| matches!(m, ServerMsg::Ended { .. }));
    check(
        matches!(ended, Some(ServerMsg::Ended { exit: 4, .. })),
        format!("{ended:?}"),
    )?;
    check(cl.recv().is_none(), "closed after ended")?;
    let r = finish(c);
    check(r.code == 4, r.stderr)?;
    let l = &logs(&w)[0];
    let disc = of_type(l, "dash.disconnected");
    check(
        disc.len() == 1 && disc[0]["data"]["reason"] == "shutdown",
        format!("{disc:?}"),
    )?;
    // The disconnection is recorded before the seal.
    check(l.last().unwrap()["type"] == "session.end", "sealed last")
}

// ---------------------------------------------------------------------------------------------
// DASH-PR over a real session

/// The agent waits for `go` (released once the test's client is connected), then asks for
/// `host`; curl's verbose output lands in the returned file.
fn curl_script(w: &World, host: &str) -> (String, PathBuf, Hold) {
    let out = w.proj.join("curl.txt");
    let go = Hold::new(w, "go");
    (
        format!(
            "{} ; run /usr/bin/curl -sv --max-time 20 --stderr {} https://{host}/",
            go.script(),
            out.display()
        ),
        out,
        go,
    )
}

/// The status the proxy answered curl's CONNECT with, from `curl -v`'s `< HTTP/1.1 NNN` line
/// (a bare `403` can also appear in the proxy's port).
fn proxy_status(curl: &str) -> Option<u16> {
    curl.lines().find_map(|l| {
        let rest = l.strip_prefix("< HTTP/")?;
        rest.split_whitespace().nth(1)?.parse().ok()
    })
}

// @spec DASH-PR-005, DASH-PR-001, DASH-PR-009
fn pr_005_an_unattended_session_waits_for_the_dash() -> Result<(), Failed> {
    let w = world();
    let (script, out, go) = curl_script(&w, "dash-approve.example");
    let c = spawn(&w, &[], &["--non-interactive"], &script);
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut cl = Client::connect(&run.join(format!("{id}.sock")), &tok);
    cl.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    go.release();
    let Some(ServerMsg::PromptOpen(p)) = cl.until(|m| matches!(m, ServerMsg::PromptOpen(_))) else {
        return Err("no prompt".into());
    };
    check(
        p.host == "dash-approve.example" && p.kind == "network",
        format!("{p:?}"),
    )?;
    std::thread::sleep(Duration::from_millis(500));
    cl.send(&ClientMsg::Answer {
        prompt: p.id,
        choice: Choice::ApproveOnce,
    });
    let close = cl.until(|m| matches!(m, ServerMsg::PromptClose { .. }));
    check(
        close
            == Some(ServerMsg::PromptClose {
                id: p.id,
                outcome: "approve_once".into(),
                via: Via::Dash,
            }),
        format!("{close:?}"),
    )?;
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    let curl = std::fs::read_to_string(&out).unwrap_or_default();
    check(
        proxy_status(&curl) != Some(403),
        format!("not denied: {curl}"),
    )?;
    let l = &logs(&w)[0];
    let d: Vec<_> = of_type(l, "gate.decision")
        .into_iter()
        .filter(|d| d["data"]["host"] == "dash-approve.example")
        .collect();
    check(
        d.len() == 1 && d[0]["data"]["outcome"] == "approve_once" && d[0]["data"]["via"] == "dash",
        format!("{d:?}"),
    )
}

// @spec DASH-PR-007, DASH-PR-009
fn pr_007_the_dash_closing_denies_what_it_left_open() -> Result<(), Failed> {
    let w = world();
    let (script, out, go) = curl_script(&w, "dash-left.example");
    let c = spawn(&w, &[], &["--non-interactive"], &script);
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut cl = Client::connect(&run.join(format!("{id}.sock")), &tok);
    cl.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    go.release();
    cl.until(|m| matches!(m, ServerMsg::PromptOpen(_)));
    drop(cl);
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    let curl = std::fs::read_to_string(&out).unwrap_or_default();
    check(proxy_status(&curl) == Some(403), format!("denied: {curl}"))?;
    let l = &logs(&w)[0];
    let d: Vec<_> = of_type(l, "gate.decision")
        .into_iter()
        .filter(|d| d["data"]["host"] == "dash-left.example")
        .collect();
    check(
        d.len() == 1
            && d[0]["data"]["outcome"] == "dash_disconnected"
            && d[0]["data"]["via"] == "system",
        format!("{d:?}"),
    )
}

// @spec DASH-PR-005, GATE-Q-011
fn pr_005_without_a_dash_it_is_denied_at_once() -> Result<(), Failed> {
    let w = world();
    let (script, out, go) = curl_script(&w, "nobody.example");
    go.release();
    let t0 = Instant::now();
    let r = session(&w, &[], &["--non-interactive"], &script);
    check(r.code == 0, r.stderr)?;
    check(t0.elapsed() < Duration::from_secs(15), "no waiting")?;
    let curl = std::fs::read_to_string(&out).unwrap_or_default();
    check(proxy_status(&curl) == Some(403), curl)?;
    let l = &logs(&w)[0];
    let d = of_type(l, "gate.decision");
    check(
        d.iter().any(|d| {
            d["data"]["outcome"] == "denied_noninteractive" && d["data"]["host"] == "nobody.example"
        }),
        format!("denied_noninteractive: {d:?}"),
    )
}

// ---------------------------------------------------------------------------------------------
// The real dash on a pty

struct Pty {
    child: Child,
    master: OwnedFd,
    slave: OwnedFd,
    out: Arc<Mutex<Vec<u8>>>,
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
    for (i, f) in [0, 1, 2].iter().enumerate() {
        let d = unsafe { libc::dup(sfd) };
        let st = unsafe { Stdio::from_raw_fd(d) };
        match (i, f) {
            (0, _) => {
                cmd.stdin(st);
            }
            (1, _) => {
                cmd.stdout(st);
            }
            _ => {
                cmd.stderr(st);
            }
        }
    }
    unsafe {
        // A new session without making the pty its controlling terminal: on macOS a session
        // leader's exit revokes its controlling tty, so the termios after exit couldn't be read.
        // In real use the shell, not the dash, leads the session and outlives it.
        cmd.pre_exec(move || {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    let out = Arc::new(Mutex::new(Vec::new()));
    let o2 = out.clone();
    let mfd = unsafe { libc::dup(master.as_raw_fd()) };
    std::thread::spawn(move || {
        let mut f = unsafe { std::fs::File::from_raw_fd(mfd) };
        let mut buf = [0u8; 4096];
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
        slave,
        out,
    }
}

impl Pty {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }
    fn wait_for(&self, needle: &str, d: Duration) -> Result<Duration, Failed> {
        let t0 = Instant::now();
        while !self.text().contains(needle) {
            if t0.elapsed() > d {
                return Err(format!("never drawn: {needle:?}; screen: {:?}", self.text()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(t0.elapsed())
    }
    fn send(&self, b: &[u8]) {
        let mut f = unsafe { std::fs::File::from_raw_fd(libc::dup(self.master.as_raw_fd())) };
        f.write_all(b).unwrap();
    }
    fn termios(&self) -> libc::termios {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &mut t) };
        t
    }
    fn wait_exit(&mut self, d: Duration) -> Result<std::process::ExitStatus, Failed> {
        let t0 = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                std::thread::sleep(Duration::from_millis(100));
                return Ok(s);
            }
            if t0.elapsed() > d {
                let _ = self.child.kill();
                return Err(format!("dash did not exit; screen: {:?}", self.text()).into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn dash_cmd(w: &World) -> Command {
    let mut c = Command::new(MUZZLE);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm-256color")
        .arg("dash");
    w.xdg(&mut c);
    c
}

const RESTORE: &str = "\x1b[?1049l";

// @spec DASH-UI-002, DASH-UI-004, DASH-UI-008
fn ui_002_a_new_session_appears_within_2s_and_ends_dimmed() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "fresh");
    let mut d = pty_spawn(&mut dash_cmd(&w), 120, 40);
    d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
    let before = d.termios();
    let s = spawn(
        &w,
        &[],
        &["--non-interactive", "--name", "fresh-one"],
        &hold.script(),
    );
    let run = w.run_dir();
    wait_sock(&run, &[])?;
    let bound = Instant::now();
    d.wait_for("fresh-one", Duration::from_secs(5))?;
    let seen = bound.elapsed();
    check(
        seen <= Duration::from_millis(2_300) * relax(),
        format!("shown after {seen:?}"),
    )?;
    hold.release();
    finish(s);
    // Ended: still listed, dimmed, with its exit status.
    let dimmed = |t: &str| {
        t.rfind("fresh-one")
            .is_some_and(|i| t[i.saturating_sub(40)..].contains("\x1b[2m"))
    };
    eventually("the ended row drawn dimmed", || dimmed(&d.text()))?;
    d.send(b"q");
    let st = d.wait_exit(Duration::from_secs(5))?;
    check(st.code() == Some(0), format!("{st:?}"))?;
    check(
        d.text().rfind(RESTORE) > d.text().rfind("fresh-one"),
        "restored after the last draw",
    )?;
    let after = d.termios();
    check(
        after.c_lflag == before.c_lflag || (after.c_lflag & (libc::ICANON | libc::ECHO)) != 0,
        "cooked mode back",
    )
}

// @spec DASH-UI-008
fn ui_008_signals_restore_the_terminal() -> Result<(), Failed> {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let w = world();
        let mut d = pty_spawn(&mut dash_cmd(&w), 100, 30);
        // Cooked settings before the dash took the terminal.
        let mut cooked: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(d.slave.as_raw_fd(), &mut cooked) };
        d.wait_for("\x1b[?1049h", Duration::from_secs(10))?;
        let raw = d.termios();
        check(raw.c_lflag & libc::ICANON == 0, "raw mode while running")?;
        unsafe { libc::kill(d.child.id() as i32, sig) };
        d.wait_exit(Duration::from_secs(5))?;
        let t = d.text();
        check(
            t.ends_with(RESTORE) || t.rfind(RESTORE) > t.rfind("\x1b[?1049h"),
            format!("signal {sig}: {t:?}"),
        )?;
        check(
            t.contains("\x1b[?25h"),
            format!("signal {sig}: cursor shown"),
        )?;
        let after = d.termios();
        // `cooked` may already be the dash's raw mode (it can start before the read above), so
        // the check is against a pty's cooked default.
        let _ = cooked;
        check(
            after.c_lflag & (libc::ICANON | libc::ECHO) == (libc::ICANON | libc::ECHO),
            format!("signal {sig}: termios restored: {:#x}", after.c_lflag),
        )?;
    }
    Ok(())
}

// @spec DASH-UI-001
fn ui_001_dash_inside_a_session_refuses() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!("run {MUZZLE} dash"),
    );
    check(r.code == 0, r.stderr)?;
    check(
        probe_lines(&w) == vec!["ok 2"],
        format!("{:?}", probe_lines(&w)),
    )?;
    // Refused for being inside a session, not as an unknown command.
    let o = Command::new(MUZZLE)
        .arg("dash")
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    check(
        !help.contains("unknown command"),
        format!("dash is a command: {help}"),
    )
}

// @spec DASH-UI-001
fn ui_001_the_refusal_is_one_line() -> Result<(), Failed> {
    let w = world();
    let out = w.proj.join("dash-inside.txt");
    let sh = w.proj.join("d.sh");
    std::fs::write(&sh, format!("#!/bin/sh\n{MUZZLE} dash 2> \"$1\"\n")).unwrap();
    std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!("run /bin/sh {} {}", sh.display(), out.display()),
    );
    check(r.code == 0, r.stderr)?;
    let e = std::fs::read_to_string(&out).unwrap();
    check(
        e.lines().count() == 1 && e.to_lowercase().contains("session"),
        format!("{e:?}"),
    )
}

// @spec DASH-SEC-003
fn sec_003_a_sandboxed_dash_says_so() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "s");
    let s = spawn(&w, &[], &["--non-interactive"], &hold.script());
    wait_sock(&w.run_dir(), &[])?;
    let mut c = if cfg!(target_os = "macos") {
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.args(["-p", "(version 1)(allow default)", MUZZLE, "dash"]);
        c
    } else {
        let mut c = Command::new("setpriv");
        c.args(["--no-new-privs", MUZZLE, "dash"]);
        c
    };
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm");
    w.xdg(&mut c);
    let mut d = pty_spawn(&mut c, 120, 30);
    d.wait_for("ordinary terminal", Duration::from_secs(10))?;
    let t = d.text().to_lowercase();
    check(t.contains("sandbox"), t.clone())?;
    if cfg!(target_os = "linux") {
        check(
            t.contains("seccomp") || t.contains("no-new-privileges"),
            t.clone(),
        )?;
    }
    let _ = d.child.kill();
    hold.release();
    finish(s);
    let l = &logs(&w)[0];
    check(
        of_type(l, "dash.refused")
            .iter()
            .any(|r| r["data"]["reason"] == "sandboxed"),
        "recorded",
    )
}

// @spec DASH-REG-006
fn reg_006_a_starting_dash_sweeps_stale_entries() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "live");
    let live = spawn(&w, &[], &["--non-interactive"], &hold.script());
    let run = w.run_dir();
    let live_id = wait_sock(&run, &[])?;
    for f in ["OLD.sock", "OLD.json", "OLD.lock"] {
        std::fs::write(run.join(f), b"").unwrap();
    }
    let mut d = pty_spawn(&mut dash_cmd(&w), 100, 30);
    let t0 = Instant::now();
    while run.join("OLD.sock").exists() {
        check(
            t0.elapsed() < Duration::from_secs(5) * relax(),
            format!("dash did not sweep; screen {:?}", d.text()),
        )?;
        std::thread::sleep(Duration::from_millis(20));
    }
    check(
        !run.join("OLD.json").exists() && !run.join("OLD.lock").exists(),
        "all three",
    )?;
    check(
        run.join(format!("{live_id}.sock")).exists(),
        "the live session is kept",
    )?;
    let _ = d.child.kill();
    hold.release();
    finish(live);
    Ok(())
}

// @spec DASH-NAME-004, DASH-NAME-005
fn name_004_a_rename_reaches_the_json_the_log_and_the_index() -> Result<(), Failed> {
    let w = world();
    let hold = Hold::new(&w, "rename");
    let c = spawn(
        &w,
        &[],
        &["--non-interactive", "--name", "before"],
        &hold.script(),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut a = Client::connect(&run.join(format!("{id}.sock")), &tok);
    let mut b = Client::connect(&run.join(format!("{id}.sock")), &tok);
    a.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    b.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    a.send(&ClientMsg::Rename {
        name: Some("after".into()),
        desc: Some("now described".into()),
    });
    let want = ServerMsg::Renamed {
        name: "after".into(),
        desc: "now described".into(),
    };
    check(
        a.until(|m| matches!(m, ServerMsg::Renamed { .. })) == Some(want.clone()),
        "to the sender",
    )?;
    check(
        b.until(|m| matches!(m, ServerMsg::Renamed { .. })) == Some(want),
        "to every client",
    )?;
    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(run.join(format!("{id}.json"))).unwrap())
            .unwrap();
    check(
        json["name"] == "after" && json["desc"] == "now described",
        format!("{json}"),
    )?;
    let tmp_left: Vec<_> = std::fs::read_dir(&run)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().into_string().unwrap())
        .filter(|n| {
            n.starts_with(&id)
                && !n.ends_with(".sock")
                && !n.ends_with(".json")
                && !n.ends_with(".lock")
        })
        .collect();
    check(
        tmp_left.is_empty(),
        format!("temp files left: {tmp_left:?}"),
    )?;
    drop(a);
    drop(b);
    hold.release();
    let r = finish(c);
    check(r.code == 0, r.stderr)?;
    let l = &logs(&w)[0];
    let ren = of_type(l, "session.renamed");
    check(
        ren.len() == 1
            && ren[0]["data"]["old_name"] == "before"
            && ren[0]["data"]["name"] == "after",
        format!("{ren:?}"),
    )?;
    let idx = std::fs::read_to_string(w.state().join("sessions/index.jsonl")).unwrap();
    check(
        idx.contains("\"name\":\"after\"") && idx.contains("now described"),
        idx,
    )
}

// @spec DASH-STAT-001, DASH-STAT-004
fn stat_004_a_busy_agent_shows_as_working_from_its_cpu() -> Result<(), Failed> {
    let w = world();
    let (go, stop) = (Hold::new(&w, "go"), Hold::new(&w, "stop"));
    let busy = w.proj.join("busy.sh");
    // Spins (no requests) until the test stops it.
    std::fs::write(
        &busy,
        format!(
            "#!/bin/sh\nwhile [ ! -e {} ]; do :; done\n",
            stop.0.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&busy, std::fs::Permissions::from_mode(0o755)).unwrap();
    let c = spawn(
        &w,
        &[],
        &["--non-interactive"],
        &format!("{} ; run /bin/sh {}", go.script(), busy.display()),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut a = Client::connect(&run.join(format!("{id}.sock")), &tok);
    a.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    go.release();
    // The agent's own start-up can read as Working first; wait for the status naming the
    // busy command.
    let st = a.until(|m| {
        matches!(
            m,
            ServerMsg::Status {
                section: Section::Working,
                detail,
                ..
            } if detail.starts_with("running: ")
        )
    });
    stop.release();
    check(
        st.is_some(),
        "working from CPU alone (no requests), naming the command",
    )?;
    drop(a);
    finish(c);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Attention reasons end to end (DASH-STAT-006, DASH-STAT-007)

/// An executable shell script in the project, for `run /bin/sh <it>`.
fn sh_script(w: &World, name: &str, body: &str) -> PathBuf {
    let p = w.proj.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn items_of(m: &ServerMsg) -> Vec<AttentionItem> {
    match m {
        ServerMsg::Status { attention, .. } | ServerMsg::Welcome { attention, .. } => {
            attention.clone()
        }
        _ => vec![],
    }
}

// @spec DASH-STAT-006, DASH-STAT-007, DASH-STAT-005
fn stat_006_a_real_burst_counts_each_denial() -> Result<(), Failed> {
    let w = world();
    // Unknown hosts refused at once (the default), so each curl is one network denial.
    let cfg = w.home.join(".config/muzzle/config.toml");
    let c0 = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        c0.replace("unknown = \"prompt\"", "unknown = \"deny\""),
    )
    .unwrap();
    let go = Hold::new(&w, "go");
    let done = Hold::new(&w, "done");
    let script = sh_script(
        &w,
        "burst.sh",
        &format!(
            "for i in 1 2 3 4 5; do /usr/bin/curl -s --max-time 5 https://burst-e2e.example/ >/dev/null 2>&1; done\n: > {}\nsleep 3",
            done.0.display()
        ),
    );
    let c = spawn(
        &w,
        &[],
        &["--non-interactive"],
        &format!("{} ; run /bin/sh {}", go.script(), script.display()),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut a = Client::connect(&run.join(format!("{id}.sock")), &tok);
    a.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    go.release();
    // Set-up check: the denials happen and raise the burst at all.
    let raised = a.until(|m| {
        items_of(m)
            .iter()
            .any(|i| i.id == "burst:host:burst-e2e.example")
    });
    check(raised.is_some(), "the burst was raised (set-up)")?;
    if items_of(raised.as_ref().unwrap())[0].text == "5 denials of burst-e2e.example" {
        return Err("raised at 5: the count isn't the denials since the 3rd".into());
    }
    let five = a.until(|m| {
        items_of(m)
            .iter()
            .any(|i| i.text == "5 denials of burst-e2e.example")
    });
    check(five.is_some(), "the count reached 5")?;
    let Some(ServerMsg::Status {
        section,
        activity,
        attention,
        ..
    }) = five
    else {
        return Err("not a status".into());
    };
    check(section == Section::Attention, format!("{section:?}"))?;
    check(
        matches!(activity, Some(Section::Working) | Some(Section::Idle)),
        format!("activity sent: {activity:?}"),
    )?;
    check(
        attention.len() == 1 && attention[0].id == "burst:host:burst-e2e.example",
        format!("{attention:?}"),
    )?;
    eventually("the script finished", || done.0.exists())?;
    // A dash that connects now sees the same count in its welcome.
    let mut b = Client::connect(&run.join(format!("{id}.sock")), &tok);
    let w2 = b.until(|m| matches!(m, ServerMsg::Welcome { .. })).unwrap();
    check(
        items_of(&w2)
            .iter()
            .any(|i| i.text == "5 denials of burst-e2e.example"),
        format!("{w2:?}"),
    )?;
    drop((a, b));
    finish(c);
    Ok(())
}

// @spec DASH-STAT-006
fn stat_006_real_guard_items_say_what_happened() -> Result<(), Failed> {
    let w = world();
    std::fs::create_dir_all(w.proj.join(".git/hooks")).unwrap();
    std::fs::write(w.proj.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(w.proj.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let go = Hold::new(&w, "go");
    let script = sh_script(
        &w,
        "guard.sh",
        &format!(
            "printf '#!/bin/sh\\necho owned\\n' > {p}/.git/hooks/pre-commit\nchmod +x {p}/.git/hooks/pre-commit\nprintf '\\thooksPath = /tmp/evil\\n' >> {p}/.git/config\nsleep 4",
            p = w.proj.display()
        ),
    );
    let c = spawn(
        &w,
        &[],
        &["--non-interactive"],
        &format!("{} ; run /bin/sh {}", go.script(), script.display()),
    );
    let run = w.run_dir();
    let id = wait_sock(&run, &[])?;
    let tok = token::create_or_read(&w.state()).unwrap();
    let mut a = Client::connect(&run.join(format!("{id}.sock")), &tok);
    a.until(|m| matches!(m, ServerMsg::Welcome { .. }));
    go.release();
    let both = a.until(|m| {
        items_of(m)
            .iter()
            .filter(|i| i.id.starts_with("guard:"))
            .count()
            == 2
    });
    let Some(m) = both else {
        return Err("two guard items never arrived".into());
    };
    let mut texts: Vec<String> = items_of(&m).into_iter().map(|i| i.text).collect();
    texts.sort();
    check(
        texts
            == vec![
                "git config reverted: core.hookspath in .git/config".to_string(),
                "quarantined: .git/hooks/pre-commit".to_string(),
            ],
        format!("{texts:?}"),
    )?;
    drop(a);
    finish(c);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Non-functional (ignored: reference hardware, `make bench`)

/// How much longer a test session lives on a slow CI runner (MUZZLE_PERF_RELAX, at most 4×), so
/// it outlives the test's reads of its socket and facts file.
fn slow() -> u64 {
    u64::from(relax().min(4))
}

fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

fn ps(pid: u32) -> (Duration, u64) {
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

// @spec DASH-PERF-002
fn perf_002_dash_with_100_idle_sessions() -> Result<(), Failed> {
    let w = world();
    let mut kids = vec![];
    for i in 0..100 {
        kids.push(spawn(
            &w,
            &[],
            &["--non-interactive", "--name", &format!("s{i:03}")],
            "sleep 120000",
        ));
    }
    let t0 = Instant::now();
    while std::fs::read_dir(w.run_dir())
        .map(|r| {
            r.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".sock"))
                .count()
        })
        .unwrap_or(0)
        < 100
    {
        check(
            t0.elapsed() < Duration::from_secs(120),
            "100 sessions never started",
        )?;
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut d = pty_spawn(&mut dash_cmd(&w), 160, 120);
    d.wait_for("s099", Duration::from_secs(10))?;
    std::thread::sleep(Duration::from_secs(5));
    let (c0, _) = ps(d.child.id());
    std::thread::sleep(Duration::from_secs(60));
    let (c1, rss) = ps(d.child.id());
    let share = (c1 - c0).as_secs_f64() / 60.0;
    println!("dash: {:.2} % CPU, {} KiB RSS", share * 100.0, rss);
    let _ = d.child.kill();
    for k in kids {
        let mut k = k;
        let _ = k.kill();
        let _ = k.wait();
    }
    check(
        share < 0.01 * relax() as f64,
        format!("CPU {:.2} %", share * 100.0),
    )?;
    check(rss < 30 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// @spec DASH-PERF-004
fn perf_004_idle_session_rss_without_a_dash() -> Result<(), Failed> {
    let w = world();
    let c = spawn(&w, &[], &["--non-interactive"], "sleep 30000");
    wait_sock(&w.run_dir(), &[])?;
    std::thread::sleep(Duration::from_secs(5));
    let (_, rss) = ps(c.id());
    println!("idle session RSS {rss} KiB");
    let mut c = c;
    let _ = c.kill();
    let _ = c.wait();
    check(rss < 15 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

/// CPU used by `pid` over `secs` seconds, as a share of one CPU, and its RSS (KiB) at the end.
fn cpu_over(pid: u32, secs: u64) -> (f64, u64) {
    let (c0, _) = ps(pid);
    std::thread::sleep(Duration::from_secs(secs));
    let (c1, rss) = ps(pid);
    ((c1 - c0).as_secs_f64() / secs as f64, rss)
}

// @spec DASH-UI-003, DASH-PERF-012
fn perf_012_a_session_that_failed_to_connect_and_vanished_leaves_the_dash_idle()
-> Result<(), Failed> {
    // Found in the user's dash: a session it couldn't connect to, then gone from the run dir,
    // kept a retry time in the past, and the dash rescanned with no wait at 100 % CPU.
    let w = world();
    let dir = w.run_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let mut d = pty_spawn(&mut dash_cmd(&w), 120, 30);
    d.wait_for("muzzle dash", Duration::from_secs(10))?;
    let (idle, _) = cpu_over(d.child.id(), 4);
    // Listed, but nothing listens: every connect fails.
    let sock = dir.join("0123456789abcdef0123456789abcdef.sock");
    std::fs::write(&sock, b"").unwrap();
    std::thread::sleep(Duration::from_secs(5));
    std::fs::remove_file(&sock).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let (after, rss) = cpu_over(d.child.id(), 10);
    println!(
        "dash idle {:.2} %, after a vanished session {:.2} %, {rss} KiB",
        idle * 100.0,
        after * 100.0
    );
    let _ = d.child.kill();
    check(
        idle < 0.01 * relax() as f64,
        format!("idle CPU {:.2} %", idle * 100.0),
    )?;
    check(
        after < 0.01 * relax() as f64,
        format!("CPU after a vanished session {:.2} %", after * 100.0),
    )?;
    check(rss < 30 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

// @spec DASH-PERF-012
fn perf_012_sessions_that_ended_leave_the_dash_idle() -> Result<(), Failed> {
    let w = world();
    let mut d = pty_spawn(&mut dash_cmd(&w), 120, 30);
    d.wait_for("muzzle dash", Duration::from_secs(10))?;
    for i in 0..3 {
        let mut c = spawn(
            &w,
            &[],
            &["--non-interactive", "--name", &format!("e{i}")],
            "sleep 1",
        );
        let _ = c.wait();
    }
    std::thread::sleep(Duration::from_secs(3));
    let (cpu, rss) = cpu_over(d.child.id(), 10);
    println!(
        "dash after 3 ended sessions {:.2} %, {rss} KiB",
        cpu * 100.0
    );
    let _ = d.child.kill();
    check(
        cpu < 0.01 * relax() as f64,
        format!("CPU {:.2} %", cpu * 100.0),
    )?;
    check(rss < 30 * 1024 * relax() as u64, format!("RSS {rss} KiB"))
}

fn main() {
    unsafe { libc::umask(0o022) };
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("--cli-session") {
        child(&argv[2..]);
    }
    let t = |name: &'static str, f: fn() -> Result<(), Failed>| Trial::test(name, f);
    let slow = |name: &'static str, f: fn() -> Result<(), Failed>| {
        Trial::test(name, f).with_ignored_flag(true)
    };
    muzzle_testkit::main(vec![
        t(
            "stat_006_a_real_burst_counts_each_denial",
            stat_006_a_real_burst_counts_each_denial,
        ),
        t(
            "stat_006_real_guard_items_say_what_happened",
            stat_006_real_guard_items_say_what_happened,
        ),
        t(
            "reg_001_004_entries_and_facts",
            reg_001_004_entries_and_facts,
        ),
        t(
            "reg_005_entries_go_after_the_log_is_sealed",
            reg_005_entries_go_after_the_log_is_sealed,
        ),
        t(
            "reg_005_an_aborted_session_removes_its_entries_too",
            reg_005_an_aborted_session_removes_its_entries_too,
        ),
        t(
            "reg_002_a_long_state_path_uses_the_fallback",
            reg_002_a_long_state_path_uses_the_fallback,
        ),
        t(
            "reg_003_no_control_socket_is_one_warning_and_the_session_runs",
            reg_003_no_control_socket_is_one_warning_and_the_session_runs,
        ),
        t(
            "reg_003_linux_long_path_without_xdg_runtime_dir",
            reg_003_linux_long_path_without_xdg_runtime_dir,
        ),
        t(
            "reg_006_a_starting_session_sweeps_stale_entries_only",
            reg_006_a_starting_session_sweeps_stale_entries_only,
        ),
        t(
            "name_001_default_names_and_collisions",
            name_001_default_names_and_collisions,
        ),
        t(
            "name_002_bad_names_are_usage_errors_before_any_session",
            name_002_bad_names_are_usage_errors_before_any_session,
        ),
        t(
            "sec_001_the_run_dir_is_sealed_from_every_sandbox",
            sec_001_the_run_dir_is_sealed_from_every_sandbox,
        ),
        t(
            "sec_001_the_fallback_run_dir_is_sealed_too",
            sec_001_the_fallback_run_dir_is_sealed_too,
        ),
        t(
            "sec_003_a_real_sandboxed_peer_is_refused",
            sec_003_a_real_sandboxed_peer_is_refused,
        ),
        t(
            "sec_003_a_sandboxed_dash_says_so",
            sec_003_a_sandboxed_dash_says_so,
        ),
        t(
            "sec_006_no_token_or_socket_paths_reach_the_agent",
            sec_006_no_token_or_socket_paths_reach_the_agent,
        ),
        t(
            "sec_007_a_real_client_is_recorded_in_the_session_log",
            sec_007_a_real_client_is_recorded_in_the_session_log,
        ),
        t(
            "sec_007_a_client_at_session_end_gets_ended_and_shutdown",
            sec_007_a_client_at_session_end_gets_ended_and_shutdown,
        ),
        t(
            "pr_005_an_unattended_session_waits_for_the_dash",
            pr_005_an_unattended_session_waits_for_the_dash,
        ),
        t(
            "pr_007_the_dash_closing_denies_what_it_left_open",
            pr_007_the_dash_closing_denies_what_it_left_open,
        ),
        t(
            "pr_005_without_a_dash_it_is_denied_at_once",
            pr_005_without_a_dash_it_is_denied_at_once,
        ),
        t(
            "ui_001_dash_inside_a_session_refuses",
            ui_001_dash_inside_a_session_refuses,
        ),
        t(
            "ui_001_the_refusal_is_one_line",
            ui_001_the_refusal_is_one_line,
        ),
        t(
            "ui_002_a_new_session_appears_within_2s_and_ends_dimmed",
            ui_002_a_new_session_appears_within_2s_and_ends_dimmed,
        ),
        t(
            "ui_008_signals_restore_the_terminal",
            ui_008_signals_restore_the_terminal,
        ),
        t(
            "reg_006_a_starting_dash_sweeps_stale_entries",
            reg_006_a_starting_dash_sweeps_stale_entries,
        ),
        t(
            "name_004_a_rename_reaches_the_json_the_log_and_the_index",
            name_004_a_rename_reaches_the_json_the_log_and_the_index,
        ),
        t(
            "stat_004_a_busy_agent_shows_as_working_from_its_cpu",
            stat_004_a_busy_agent_shows_as_working_from_its_cpu,
        ),
        slow(
            "perf_002_dash_with_100_idle_sessions",
            perf_002_dash_with_100_idle_sessions,
        ),
        t(
            "perf_012_a_session_that_failed_to_connect_and_vanished_leaves_the_dash_idle",
            perf_012_a_session_that_failed_to_connect_and_vanished_leaves_the_dash_idle,
        ),
        t(
            "perf_012_sessions_that_ended_leave_the_dash_idle",
            perf_012_sessions_that_ended_leave_the_dash_idle,
        ),
        slow(
            "perf_004_idle_session_rss_without_a_dash",
            perf_004_idle_session_rss_without_a_dash,
        ),
    ]);
}
