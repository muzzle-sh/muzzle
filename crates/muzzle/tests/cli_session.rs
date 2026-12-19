//! CLI: end-to-end `muzzle run` sessions: start-up records, aborts, nesting, exit codes,
//! terminal output, and the pre-spawn input wait.
//!
//! Each session runs in a child copy of this binary (`--cli-session`), on its main thread, with
//! temp-dir home and an explicit environment snapshot; the agent is this binary again as a
//! testkit probe. The production binary reads no test configuration (CLI-CMD-006).

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

use muzzle_cli::args::{self, Cmd};
use muzzle_cli::interactive::Terminal;
use muzzle_cli::run::{self, SessionEnv, Wait};
use muzzle_testkit::{Failed, Trial, self_exe};
use sandbox_core::policy::EnvSnapshot;
use serde_json::Value;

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

/// Child mode: `--cli-session HOME CWD [--env K=V]… -- RUN-ARGS…`.
fn child(argv: &[String]) -> ! {
    let home = PathBuf::from(&argv[0]);
    let cwd = PathBuf::from(&argv[1]);
    let mut pairs = vec![];
    let mut i = 2;
    while argv[i] != "--" {
        assert_eq!(argv[i], "--env");
        let (k, v) = argv[i + 1].split_once('=').unwrap();
        pairs.push((k.to_string(), v.to_string()));
        i += 2;
    }
    let mut run_argv: Vec<OsString> = vec!["run".into()];
    run_argv.extend(argv[i + 1..].iter().map(OsString::from));
    let Cmd::Run(r) = args::parse(&run_argv).expect("run args") else {
        panic!("not run")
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

struct World {
    _d: tempfile::TempDir,
    home: PathBuf,
    proj: PathBuf,
    out: PathBuf,
}

fn world() -> World {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = base.join("home");
    let proj = base.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let cfg = home.join(".config/muzzle");
    std::fs::create_dir_all(&cfg).unwrap();
    // The probe agent is this test binary: grant read on its directory in the trusted user layer.
    let exe_dir = self_exe().parent().unwrap().to_path_buf();
    std::fs::write(
        cfg.join("config.toml"),
        format!(
            "version = 1\n\n[filesystem]\nread = [{:?}]\n",
            exe_dir.to_str().unwrap()
        ),
    )
    .unwrap();
    let out = proj.join("probe.out");
    World {
        home,
        proj,
        out,
        _d: d,
    }
}

struct Ran {
    code: i32,
    stderr: String,
}

fn session(w: &World, extra_env: &[(&str, &str)], run_args: &[&str], script: &str) -> Ran {
    let mut c = Command::new(self_exe());
    c.env_clear().arg("--cli-session").arg(&w.home).arg(&w.proj);
    let path = std::env::var("PATH").unwrap_or_default();
    let probe_out = w.out.to_str().unwrap().to_string();
    let base = [
        ("PATH", path.as_str()),
        ("MUZZLE_PROBE", "1"),
        ("MUZZLE_PROBE_OUT", probe_out.as_str()),
    ];
    for (k, v) in base.iter().chain(extra_env) {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.arg("--")
        .args(run_args)
        .arg("--")
        .arg(self_exe())
        .arg("--probe")
        .args(script.split(' '));
    let o = c.output().unwrap();
    Ran {
        code: o.status.code().unwrap_or(-1),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn probe_lines(w: &World) -> Vec<String> {
    muzzle_testkit::read_results(&w.out)
}

fn logs(w: &World) -> Vec<Vec<Value>> {
    let dir = w.home.join(".local/state/muzzle/sessions");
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

fn ty(r: &Value) -> &str {
    r["type"].as_str().unwrap_or("")
}

fn check(b: bool, msg: impl Into<String>) -> Result<(), Failed> {
    if b { Ok(()) } else { Err(msg.into().into()) }
}

// @spec CLI-NEST-001, CLI-EXIT-001
fn nest_001_session_var_and_exit() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        "env MUZZLE_SESSION ; exit 7",
    );
    check(
        r.code == 7,
        format!("agent's exit code: {} {}", r.code, r.stderr),
    )?;
    let lines = probe_lines(&w);
    let logs = logs(&w);
    check(logs.len() == 1, format!("one log: {}", logs.len()))?;
    let id = logs[0][0]["data"]["session_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    check(
        lines.first().map(String::as_str) == Some(&format!("ok {id}")),
        format!("{lines:?} vs {id}"),
    )
}

// The agent gets a private gh config dir, and the real one stays unreadable.
// @spec CLI-BASE-002
fn base_002_gh_config_dir_in_session() -> Result<(), Failed> {
    let w = world();
    let gh = w.home.join(".config/gh");
    std::fs::create_dir_all(&gh).unwrap();
    std::fs::write(gh.join("config.yml"), "git_protocol: https\n").unwrap();
    std::fs::write(
        gh.join("hosts.yml"),
        "github.com:\n    oauth_token: gho_REAL\n",
    )
    .unwrap();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!(
            "env GH_CONFIG_DIR ; read {}",
            gh.join("config.yml").display()
        ),
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    check(
        lines
            .first()
            .is_some_and(|l| l.starts_with("ok /") && l.ends_with("/gh")),
        format!("GH_CONFIG_DIR: {lines:?}"),
    )?;
    check(
        lines.get(1).is_some_and(|l| l.starts_with("errno")),
        format!("~/.config/gh stays protected: {lines:?}"),
    )
}

// uv's tool dirs are session-private, even when the developer set them.
// @spec CLI-BASE-003
fn base_003_uv_tool_dirs_in_session() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[("UV_TOOL_DIR", "/elsewhere/tools")],
        &["--non-interactive"],
        "env UV_TOOL_DIR ; env UV_TOOL_BIN_DIR",
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    check(
        lines
            .first()
            .is_some_and(|l| l.starts_with("ok /") && l.ends_with("/uv/tools")),
        format!("UV_TOOL_DIR: {lines:?}"),
    )?;
    check(
        lines
            .get(1)
            .is_some_and(|l| l.starts_with("ok /") && l.ends_with("/uv/bin")),
        format!("UV_TOOL_BIN_DIR: {lines:?}"),
    )
}

// Without a toolchain preset, caches and zsh's heredoc files go to the session, overriding the
// developer's values; with the python preset, uv's real cache stays (and XDG_CACHE_HOME with it).
// @spec CLI-BASE-004, CLI-BASE-005, CLI-BASE-006
fn base_004_005_006_caches_in_session() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[
            ("npm_config_cache", "/elsewhere/npm"),
            ("TMPPREFIX", "/tmp/zsh"),
        ],
        &["--non-interactive"],
        "env TMPPREFIX ; env npm_config_cache ; env UV_CACHE_DIR ; env XDG_CACHE_HOME",
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    for (i, end) in ["/zsh", "/cache/npm", "/cache/uv", "/cache/xdg"]
        .iter()
        .enumerate()
    {
        check(
            lines.get(i).is_some_and(|l| {
                l.starts_with("ok /")
                    && !l.contains("/elsewhere")
                    && !l.starts_with("ok /tmp/zsh")
                    && l.ends_with(end)
            }),
            format!("line {i} should end with {end}: {lines:?}"),
        )?;
    }

    let w = world();
    std::fs::create_dir_all(w.home.join(".cache/uv")).unwrap();
    std::fs::create_dir_all(w.home.join(".cache/pip")).unwrap();
    let r = session(
        &w,
        &[],
        &["--non-interactive", "--preset", "python"],
        "env UV_CACHE_DIR ; env XDG_CACHE_HOME ; env npm_config_cache",
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    check(
        lines.first().is_some_and(|l| l == "errno 0"),
        format!("UV_CACHE_DIR untouched with the python preset: {lines:?}"),
    )?;
    check(
        lines.get(1).is_some_and(|l| l == "errno 0"),
        format!("XDG_CACHE_HOME untouched with a grant inside it: {lines:?}"),
    )?;
    check(
        lines.get(2).is_some_and(|l| l.ends_with("/cache/npm")),
        format!("npm still moves: {lines:?}"),
    )
}

// The claude-code preset points Claude Code's temp dir at the session's, overriding the
// developer's value, and turns off its background traffic.
// @spec CLI-PRE-008
fn pre_008_claude_env_in_session() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[
            ("CLAUDE_CODE_TMPDIR", "/tmp"),
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "0"),
        ],
        &["--non-interactive", "--preset", "claude-code"],
        "env CLAUDE_CODE_TMPDIR ; env TMPDIR ; env CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    );
    check(r.code == 0, r.stderr.clone())?;
    let l = probe_lines(&w);
    check(
        l.len() == 3 && l[0] == l[1] && l[0] != "ok /tmp" && l[2] == "ok 1",
        format!("{l:?}"),
    )
}

// A session leaves its slot's temp dir empty (gh's and uv's dirs included), so the next
// session's start has nothing to remove (macOS; on Linux the dir itself is removed).
// @spec MAC-SLOT-006
fn slot_006_tmp_empty_after_session() -> Result<(), Failed> {
    let w = world();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 0, r.stderr.clone())?;
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let tmp = w.home.join(".local/state/muzzle/slots/0/tmp");
    let left: Vec<_> = std::fs::read_dir(&tmp)
        .map_err(|e| Failed::from(format!("{}: {e}", tmp.display())))?
        .map(|e| e.unwrap().file_name())
        .collect();
    check(
        left.is_empty(),
        format!("left in {}: {left:?}", tmp.display()),
    )
}

// @spec CLI-RUN-006
fn run_006_start_and_end() -> Result<(), Failed> {
    let w = world();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 0, r.stderr.clone())?;
    let l = &logs(&w)[0];
    check(ty(&l[0]) == "session.start", format!("{:?}", l[0]))?;
    let d = &l[0]["data"];
    check(d.get("policy_hash").is_some(), format!("policy_hash: {d}"))?;
    check(
        d.get("kernel_features").is_some() || d.get("features").is_some(),
        format!("kernel features: {d}"),
    )?;
    check(
        ty(l.last().unwrap()) == "session.end",
        "ends with session.end",
    )
}

// @spec CLI-RUN-004, CLI-RUN-006
fn run_004_006_abort() -> Result<(), Failed> {
    let w = world();
    std::fs::write(
        w.home.join(".config/muzzle/config.toml"),
        "version = 1\n\n[netwrk]\n",
    )
    .unwrap();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 125, format!("{} {}", r.code, r.stderr))?;
    let err_lines: Vec<&str> = r
        .stderr
        .lines()
        .filter(|l| l.starts_with("muzzle: "))
        .collect();
    // One line for the abort. A slow disk (a container on a busy runner) can add the audit seal's
    // own timeout line, which is about the disk, not the abort.
    check(
        err_lines.len() == 1
            || (err_lines.len() == 2 && err_lines[1].contains("failed to seal the audit log")),
        format!("one muzzle: line: {}", r.stderr),
    )?;
    check(!w.out.exists(), "agent not spawned")?;
    let l = &logs(&w)[0];
    check(
        ty(&l[0]) == "session.start" && l[0]["data"].get("policy_hash").is_none(),
        format!("{:?}", l[0]),
    )?;
    let last = l.last().unwrap();
    check(
        ty(last) == "session.abort" && last["data"]["reason"] == "policy_invalid",
        format!("{last}"),
    )
}

// @spec CLI-RUN-004
fn run_004_untrusted_noninteractive() -> Result<(), Failed> {
    let w = world();
    std::fs::write(w.proj.join("muzzle.toml"), "version = 1\n").unwrap();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 125, format!("{} {}", r.code, r.stderr))?;
    check(r.stderr.contains("muzzle policy trust"), r.stderr.clone())?;
    let l = &logs(&w)[0];
    check(
        l.last().unwrap()["data"]["reason"] == "policy_untrusted",
        format!("{:?}", l.last()),
    )
}

// @spec CLI-NEST-003
fn nest_003_stray_variable_refused() -> Result<(), Failed> {
    // This harness runs the session outside any sandbox, so the variable must not be trusted.
    let w = world();
    let r = session(
        &w,
        &[("MUZZLE_SESSION", "01JFX")],
        &["--non-interactive"],
        "exit 0",
    );
    check(r.code == 125, format!("{}", r.code))?;
    check(
        r.stderr.contains("not inside a muzzle sandbox; unset it"),
        r.stderr.clone(),
    )?;
    check(!w.out.exists(), "agent not spawned")
}

// @spec POL-TRUST-013
fn trust_013_pin_in_session() -> Result<(), Failed> {
    use sha2::{Digest, Sha256};
    let w = world();
    let body = "version = 1\n";
    std::fs::write(w.proj.join("muzzle.toml"), body).unwrap();
    let hash = hex::encode(Sha256::digest(body));
    let r = session(
        &w,
        &[],
        &["--non-interactive", "--trust-policy", &hash],
        "exit 0",
    );
    check(r.code == 0, format!("{} {}", r.code, r.stderr))?;
    check(w.out.exists(), "agent ran")?;
    std::fs::remove_file(&w.out).unwrap();
    let wrong = "00".repeat(32);
    let r = session(
        &w,
        &[],
        &["--non-interactive", "--trust-policy", &wrong],
        "exit 0",
    );
    check(r.code == 125, format!("{} {}", r.code, r.stderr))?;
    check(r.stderr.contains(&hash), r.stderr.clone())?;
    check(!w.out.exists(), "agent not spawned")
}

// @spec CLI-SETUP-004
fn setup_004_unattended_claude_notice() -> Result<(), Failed> {
    // The agent is this test binary under the name `claude`: the preset hint is claude-code.
    let w = world();
    let bin = w.proj.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(self_exe(), bin.join("claude")).unwrap();
    let mut c = Command::new(self_exe());
    c.env_clear().arg("--cli-session").arg(&w.home).arg(&w.proj);
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let probe_out = w.out.to_str().unwrap().to_string();
    for (k, v) in [
        ("PATH", path.as_str()),
        ("MUZZLE_PROBE", "1"),
        ("MUZZLE_PROBE_OUT", probe_out.as_str()),
    ] {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.arg("--")
        .arg("--non-interactive")
        .arg("--")
        .arg("claude")
        .arg("--probe")
        .arg("exit")
        .arg("0");
    let o = c.output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    // Only where muzzle can keep a token: the login keychain on macOS; on Linux a Secret
    // Service, which test machines don't run, so there the notice must not appear.
    use muzzle_cli::secret::SecretStore;
    let store_ok = muzzle_cli::ostore::System::new(&EnvSnapshot::from_pairs(std::env::vars()))
        .available()
        .is_ok();
    check(
        err.contains(
            "muzzle: Claude Code isn't signed in for muzzle: run muzzle setup once at a terminal",
        ) == store_ok,
        format!("store available: {store_ok}\n{err}"),
    )?;
    check(
        o.status.code() == Some(0),
        format!("the run continues: {err}"),
    )
}

// @spec CLI-OUT-001, CLI-INT-002, CLI-SUM-001
fn out_001_startup_and_summary() -> Result<(), Failed> {
    let w = world();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    let id = logs(&w)[0][0]["data"]["session_id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    check(
        r.stderr.contains(&format!("session {id}")),
        r.stderr.clone(),
    )?;
    check(r.stderr.contains("non-interactive"), r.stderr.clone())?;
    check(
        r.stderr.contains(&format!("muzzle replay {id}")),
        format!("summary: {}", r.stderr),
    )
}

// @spec CLI-RUN-007
fn run_007_wait_input() -> Result<(), Failed> {
    let pipe = || {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        fds
    };
    let p = pipe();
    unsafe { libc::write(p[1], b"y".as_ptr().cast(), 1) };
    check(run::wait_input(p[0])? == Wait::Input, "input")?;
    let p2 = pipe();
    unsafe { libc::write(p2[1], [3u8].as_ptr().cast(), 1) };
    check(run::wait_input(p2[0])? == Wait::Cancelled, "Ctrl-C byte")?;
    let mut buf = [0u8; 1];
    let n = unsafe {
        libc::fcntl(p2[0], libc::F_SETFL, libc::O_NONBLOCK);
        libc::read(p2[0], buf.as_mut_ptr().cast(), 1)
    };
    check(n <= 0, "the Ctrl-C byte was consumed")?;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let p3 = pipe();
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, sig);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            // Directed at this thread, where it is blocked. A process-directed `kill` can be
            // delivered to another thread of the test process and never become pending here.
            libc::pthread_kill(libc::pthread_self(), sig);
        }
        let got = run::wait_input(p3[0])?;
        check(got == Wait::Cancelled, format!("signal {sig}: {got:?}"))?;
    }
    Ok(())
}

/// muzzle's pre-spawn setup for a warm `run -- /usr/bin/true`, read from `setup_ns` in each
/// session's `session.end` (trust files and profile cache built by earlier runs). The 1.5 ms bar
/// is for release builds on the reference hardware (`make bench-check` enforces it there); a
/// debug build of this test checks only that the field is recorded and sane.
// @spec CLI-PERF-002
fn perf_002_added_startup() -> Result<(), Failed> {
    let w = world();
    let run = || {
        let mut c = Command::new(self_exe());
        c.env_clear()
            .arg("--cli-session")
            .arg(&w.home)
            .arg(&w.proj)
            .arg("--env")
            .arg("PATH=/usr/bin:/bin")
            .args(["--", "--non-interactive", "--quiet", "--", "/usr/bin/true"]);
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    for _ in 0..3 {
        run();
    }
    let warm_from = logs(&w).len();
    for _ in 0..30 {
        run();
    }
    let mut setup: Vec<u64> = logs(&w)[warm_from..]
        .iter()
        .map(|l| {
            let end = l.last().expect("a sealed log");
            assert_eq!(end["type"], "session.end");
            end["data"]["setup_ns"]
                .as_str()
                .and_then(|v| v.parse().ok())
                .expect("session.end carries setup_ns")
        })
        .collect();
    check(
        setup.len() == 30,
        format!("{} warm sessions logged", setup.len()),
    )?;
    setup.sort();
    let p50 = setup[setup.len() / 2];
    println!("pre-spawn setup p50: {:.3} ms", p50 as f64 / 1e6);
    let bar = if cfg!(debug_assertions) {
        15_000_000
    } else {
        1_500_000
    };
    check(
        p50 < bar * u64::from(relax()),
        format!("p50 {:.3} ms", p50 as f64 / 1e6),
    )
}

fn main() {
    // Fixtures are written with the usual 022 umask whatever the host's default (Ubuntu: 002):
    // muzzle's integrity check refuses group-writable config.
    unsafe { libc::umask(0o022) };
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("--cli-session") {
        child(&argv[2..]);
    }
    if argv.get(1).map(String::as_str) == Some("--cli-direct") {
        let s = Command::new(&argv[2]).status().unwrap();
        std::process::exit(s.code().unwrap_or(1));
    }
    let t = |name: &'static str, f: fn() -> Result<(), Failed>| Trial::test(name, f);
    muzzle_testkit::main(vec![
        t(
            "nest_001_session_var_and_exit",
            nest_001_session_var_and_exit,
        ),
        t("run_006_start_and_end", run_006_start_and_end),
        t(
            "slot_006_tmp_empty_after_session",
            slot_006_tmp_empty_after_session,
        ),
        t(
            "base_002_gh_config_dir_in_session",
            base_002_gh_config_dir_in_session,
        ),
        t(
            "base_003_uv_tool_dirs_in_session",
            base_003_uv_tool_dirs_in_session,
        ),
        t(
            "pre_008_claude_env_in_session",
            pre_008_claude_env_in_session,
        ),
        t(
            "base_004_005_006_caches_in_session",
            base_004_005_006_caches_in_session,
        ),
        t("run_004_006_abort", run_004_006_abort),
        t(
            "run_004_untrusted_noninteractive",
            run_004_untrusted_noninteractive,
        ),
        t(
            "nest_003_stray_variable_refused",
            nest_003_stray_variable_refused,
        ),
        t("trust_013_pin_in_session", trust_013_pin_in_session),
        t(
            "setup_004_unattended_claude_notice",
            setup_004_unattended_claude_notice,
        ),
        t("out_001_startup_and_summary", out_001_startup_and_summary),
        t("run_007_wait_input", run_007_wait_input),
        t("perf_002_added_startup", perf_002_added_startup),
    ]);
}

/// CI's hosted runners and kernel VMs aren't the reference hardware: `MUZZLE_PERF_RELAX=N`
/// multiplies the budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}
