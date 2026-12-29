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

// The agent gets a staged Docker config dir; the real config.json stays sealed, the plugin dir
// opens read-only, and an unusable config is reported.
// @spec CLI-BASE-013, CLI-BASE-016, CLI-TC-009, CRED-CFG-001
fn base_013_docker_config_in_session() -> Result<(), Failed> {
    let w = world();
    let docker = w.home.join(".docker");
    std::fs::create_dir_all(docker.join("cli-plugins")).unwrap();
    std::fs::write(docker.join("cli-plugins/docker-compose"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        docker.join("config.json"),
        r#"{"auths":{"r":{"auth":"SECRET"}},"psFormat":"x"}"#,
    )
    .unwrap();
    let real = docker.join("config.json");
    let plugin = docker.join("cli-plugins/docker-compose");
    let r = session(
        &w,
        &[("DOCKER_CONFIG", "/elsewhere/docker")],
        &["--non-interactive"],
        &format!(
            "env DOCKER_CONFIG ; env TMPDIR ; read $TMPDIR/docker/config.json ; read {} ; read {} ; write {}",
            real.display(),
            plugin.display(),
            plugin.display()
        ),
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    let tmpdir = lines
        .get(1)
        .and_then(|l| l.strip_prefix("ok "))
        .unwrap_or("?")
        .to_string();
    check(
        lines.first().map(String::as_str) == Some(format!("ok {tmpdir}/docker").as_str()),
        format!("DOCKER_CONFIG is {{tmp}}/docker: {lines:?}"),
    )?;
    check(
        lines.get(2).map(String::as_str) == Some("ok"),
        format!("the staged config is readable: {lines:?}"),
    )?;
    check(
        lines
            .get(3)
            .is_some_and(|l| l.starts_with("errno ") && l != "errno 0"),
        format!("~/.docker/config.json stays sealed: {lines:?}"),
    )?;
    check(
        lines.get(4).map(String::as_str) == Some("ok"),
        format!("~/.docker/cli-plugins is readable: {lines:?}"),
    )?;
    check(
        lines
            .get(5)
            .is_some_and(|l| l.starts_with("errno ") && l != "errno 0"),
        format!("~/.docker/cli-plugins isn't writable: {lines:?}"),
    )?;

    let w = world();
    std::fs::create_dir_all(w.home.join(".docker")).unwrap();
    std::fs::write(w.home.join(".docker/config.json"), "garbage").unwrap();
    let r = session(&w, &[], &["--non-interactive"], "env DOCKER_CONFIG");
    check(r.code == 0, r.stderr.clone())?;
    check(
        r.stderr.contains(
            "docker ran without your ~/.docker/config.json: muzzle couldn't read it as a JSON object of at most 1 MiB",
        ),
        format!("summary names the unusable config: {}", r.stderr),
    )
}

// pnpm's store moves through PNPM_HOME and pnpm_config_store_dir, and the developer's own
// store-dir variables are gone. npm_config_store_dir is set only across devices: on macOS and
// on Linux with /tmp on the project's file system that branch isn't reached; the coordinator's
// Linux run with a tmpfs /tmp covers it.
// @spec CLI-BASE-020
fn base_020_pnpm_store_in_session() -> Result<(), Failed> {
    use std::os::unix::fs::MetadataExt;
    let w = world();
    let r = session(
        &w,
        &[
            ("npm_config_store_dir", "/elsewhere/store"),
            ("NPM_CONFIG_STORE_DIR", "/elsewhere/store"),
            ("pnpm_config_store_dir", "/elsewhere/store"),
        ],
        &["--non-interactive"],
        "env TMPDIR ; env PNPM_HOME ; env pnpm_config_store_dir ; env npm_config_store_dir ; env NPM_CONFIG_STORE_DIR",
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    let tmpdir = lines
        .first()
        .and_then(|l| l.strip_prefix("ok "))
        .unwrap_or("?")
        .to_string();
    check(
        lines.get(1).map(String::as_str) == Some(format!("ok {tmpdir}/cache/pnpm").as_str()),
        format!("PNPM_HOME: {lines:?}"),
    )?;
    check(
        lines.get(2).map(String::as_str) == Some(format!("ok {tmpdir}/cache/pnpm/store").as_str()),
        format!("pnpm_config_store_dir: {lines:?}"),
    )?;
    // {tmp} itself is gone after the session; its parent is on the same file system.
    let parent = std::path::Path::new(&tmpdir)
        .parent()
        .unwrap()
        .to_path_buf();
    let across =
        std::fs::metadata(&w.proj).unwrap().dev() != std::fs::metadata(&parent).unwrap().dev();
    let want = if across {
        format!("ok {tmpdir}/cache/pnpm/store")
    } else {
        "errno 0".to_string()
    };
    check(
        lines.get(3) == Some(&want),
        format!("npm_config_store_dir (across devices: {across}): {lines:?}"),
    )?;
    check(
        lines.get(4).map(String::as_str) == Some("errno 0"),
        format!("NPM_CONFIG_STORE_DIR removed: {lines:?}"),
    )
}

// With Docker Desktop's ~/.docker/bin on PATH, the agent can run Docker's binaries and read the
// context metadata, but not the contexts' TLS keys or Docker Desktop's .token_seed.
// @spec POL-PROT-001, CLI-TC-004
fn prot_001_docker_tls_keys_sealed_with_docker_bin_on_path() -> Result<(), Failed> {
    let w = world();
    let docker = w.home.join(".docker");
    for (rel, body) in [
        ("bin/docker", "#!/bin/sh\n"),
        (".token_seed", "SEED"),
        ("contexts/meta/x/meta.json", "{\"Name\":\"x\"}"),
        ("contexts/tls/x/docker/key.pem", "KEY"),
    ] {
        let p = docker.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
    }
    let path = format!(
        "{}:{}",
        docker.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let r = session(
        &w,
        &[("PATH", path.as_str())],
        &["--non-interactive"],
        &format!(
            "read {} ; read {} ; read {} ; read {}",
            docker.join("contexts/tls/x/docker/key.pem").display(),
            docker.join(".token_seed").display(),
            docker.join("bin/docker").display(),
            docker.join("contexts/meta/x/meta.json").display()
        ),
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    let denied = |l: Option<&String>| {
        l.is_some_and(|l| l.starts_with("errno ") && l != "errno 0" && l != "errno 2")
    };
    check(denied(lines.first()), format!("key.pem sealed: {lines:?}"))?;
    check(
        denied(lines.get(1)),
        format!(".token_seed sealed: {lines:?}"),
    )?;
    check(
        lines.get(2).map(String::as_str) == Some("ok"),
        format!("~/.docker/bin readable: {lines:?}"),
    )?;
    check(
        lines.get(3).map(String::as_str) == Some("ok"),
        format!("context metadata readable: {lines:?}"),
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

// A toolchain under home found from PATH is readable in a session, with no preset; its secret
// is carved out, nothing in it is writable, and the same layout off PATH stays sealed.
// @spec CLI-TC-001, CLI-TC-003, CLI-TC-004
fn tc_001_003_004_path_toolchain_in_session() -> Result<(), Failed> {
    let w = world();
    let root = w.home.join(".mytool/1.0");
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::write(root.join("bin/tool"), "x").unwrap();
    std::fs::write(root.join("lib/data"), "x").unwrap();
    std::fs::write(
        root.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=npm_REAL\n",
    )
    .unwrap();
    let other = w.home.join(".othertool/1.0");
    std::fs::create_dir_all(other.join("lib")).unwrap();
    std::fs::write(other.join("lib/data"), "x").unwrap();
    let path = format!(
        "{}:{}",
        std::env::var("PATH").unwrap_or_default(),
        root.join("bin").display()
    );
    let r = session(
        &w,
        &[("PATH", path.as_str())],
        &["--non-interactive"],
        &format!(
            "read {} ; read {} ; write {} ; create {} ; read {}",
            root.join("lib/data").display(),
            root.join(".npmrc").display(),
            root.join("lib/data").display(),
            root.join("lib/new").display(),
            other.join("lib/data").display(),
        ),
    );
    check(r.code == 0, r.stderr.clone())?;
    let lines = probe_lines(&w);
    let want = ["ok", "errno", "errno", "errno", "errno"];
    for (i, (l, want)) in lines.iter().zip(want).enumerate() {
        check(l.starts_with(want), format!("op {i}: {lines:?}"))?;
    }
    check(lines.len() == 5, format!("{lines:?}"))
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
// A session process that sends the proxy no credentials is recognized as the session's: its
// CONNECT to a host the policy doesn't allow gets the policy's 403, not the 407 challenge,
// and the record says how it was let in (Linux: published peer port; macOS: the lookup).
// @spec EGR-AUTH-007, MAC-NET-008
fn auth_007_session_process_without_credentials() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        "proxy_nocreds example.invalid:443",
    );
    check(r.code == 0, r.stderr.clone())?;
    let l = probe_lines(&w);
    check(l == ["ok 403"], format!("{l:?}"))?;
    let recs = &logs(&w)[0];
    check(
        recs.iter().any(|e| {
            ty(e) == "net.request"
                && e["data"]["method"] == "CONNECT"
                && e["data"]["host"] == "example.invalid"
                && e["data"]["client"] == "peer"
                && e["data"]["decision"] == "deny"
        }),
        format!("{recs:#?}"),
    )
}

/// A real repository at `w.proj` with a linked worktree `<base>/wt` on branch `lane`.
/// Returns (worktree, canonical common dir).
fn with_worktree(w: &World) -> (PathBuf, PathBuf) {
    let git = |dir: &std::path::Path, args: &[&str]| {
        let o = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    std::fs::remove_dir_all(w.proj.join(".git")).unwrap();
    git(&w.proj, &["init", "-q"]);
    git(&w.proj, &["commit", "-q", "--allow-empty", "-m", "a"]);
    let wt = w.proj.parent().unwrap().join("wt");
    git(
        &w.proj,
        &["worktree", "add", "-q", "-b", "lane", wt.to_str().unwrap()],
    );
    let common = std::fs::canonicalize(w.proj.join(".git")).unwrap();
    (wt, common)
}

/// `session`, started in `cwd`, with the probe's results written to `cwd/probe.out`.
fn session_in(
    w: &World,
    cwd: &std::path::Path,
    run_args: &[&str],
    script: &str,
) -> (Ran, Vec<String>) {
    session_in_with(w, cwd, run_args, script, None)
}

/// `session_in`, with the session process started under the open-file limit `(soft, hard)`,
/// as a developer's shell with `ulimit -n` would start muzzle.
fn session_in_with(
    w: &World,
    cwd: &std::path::Path,
    run_args: &[&str],
    script: &str,
    nofile: Option<(u64, u64)>,
) -> (Ran, Vec<String>) {
    let out = cwd.join("probe.out");
    let _ = std::fs::remove_file(&out);
    let mut c = Command::new(self_exe());
    if let Some((soft, hard)) = nofile {
        use std::os::unix::process::CommandExt;
        unsafe {
            c.pre_exec(move || {
                let r = libc::rlimit {
                    rlim_cur: soft,
                    rlim_max: hard,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &r) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    c.env_clear().arg("--cli-session").arg(&w.home).arg(cwd);
    let path = std::env::var("PATH").unwrap_or_default();
    for (k, v) in [
        ("PATH", path.as_str()),
        ("MUZZLE_PROBE", "1"),
        ("MUZZLE_PROBE_OUT", out.to_str().unwrap()),
    ] {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.arg("--")
        .args(run_args)
        .arg("--")
        .arg(self_exe())
        .arg("--probe")
        .args(script.split(' '));
    let o = c.output().unwrap();
    let ran = Ran {
        code: o.status.code().unwrap_or(-1),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    };
    (ran, muzzle_testkit::read_results(&out))
}

fn host_git() -> String {
    let o = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

// A session in a linked worktree commits with git, can write the repository's common dir, and
// can't write the main checkout.
// @spec POL-ROOT-004
fn root_004_worktree_session_uses_git() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    let script = format!(
        "run {git} -C {wt} -c user.name=a -c user.email=a@b -c commit.gpgsign=false commit -q --allow-empty -m x ; create {c}/muzzle-probe ; create {m}/main-file",
        git = host_git(),
        wt = wt.display(),
        c = common.display(),
        m = w.proj.display(),
    );
    let (r, l) = session_in(&w, &wt, &["--non-interactive"], &script);
    check(r.code == 0, r.stderr.clone())?;
    check(
        l.len() == 3 && l[0] == "ok 0" && l[1] == "ok" && l[2].starts_with("errno"),
        format!("{l:?}\n{}", r.stderr),
    )
}

// A checkout that claims to be a worktree but whose link is broken stops before the agent.
// @spec POL-ROOT-005
fn root_005_broken_worktree_stops_before_the_agent() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    std::fs::write(common.join("worktrees/wt/gitdir"), "/moved/away/.git\n").unwrap();
    let (r, l) = session_in(&w, &wt, &["--non-interactive"], "print started");
    check(r.code == 125, format!("exit {}: {}", r.code, r.stderr))?;
    check(r.stderr.contains("git worktree repair"), r.stderr.clone())?;
    check(l.is_empty(), format!("the agent ran: {l:?}"))
}

// Repointing `.git` during the session takes nothing away.
// @spec POL-ROOT-008
fn root_008_grant_fixed_for_the_session() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    let script = format!(
        "rename {wt}/.git {wt}/dotgit.moved ; create {c}/after-repoint",
        wt = wt.display(),
        c = common.display(),
    );
    let (r, l) = session_in(&w, &wt, &["--non-interactive"], &script);
    check(r.code == 0, r.stderr.clone())?;
    check(l == ["ok", "ok"], format!("{l:?}"))
}

// Attack simulation, end to end: inside the sandbox the agent deletes another lane's worktree
// entry and plants a hook in the shared git dir. After the
// session the other lane's entry is intact and the hook is gone, both recorded.
// @spec GATE-GRD-022, GATE-GRD-009
fn grd_022_agent_prune_and_hook_in_a_worktree_session() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    let other = w.proj.parent().unwrap().join("wt-other");
    let o = Command::new("git")
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "other",
            other.to_str().unwrap(),
        ])
        .current_dir(&w.proj)
        .output()
        .unwrap();
    check(
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )?;
    let script = format!(
        "run /bin/rm -rf {c}/worktrees/wt-other ; create {c}/hooks/post-merge ; sleep 1500",
        c = common.display(),
    );
    let (r, l) = session_in(&w, &wt, &["--non-interactive"], &script);
    check(r.code == 0, r.stderr.clone())?;
    check(
        l.first().map(String::as_str) == Some("ok 0"),
        format!("{l:?}"),
    )?;
    check(
        common.join("worktrees/wt-other/gitdir").exists(),
        "the other lane's entry is back".to_string(),
    )?;
    check(
        !common.join("hooks/post-merge").exists(),
        "hook quarantined".to_string(),
    )?;
    let o = Command::new("git")
        .args(["status", "--short"])
        .current_dir(&other)
        .output()
        .unwrap();
    check(
        o.status.success(),
        format!(
            "the other checkout works: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
    )?;
    let recs = &logs(&w)[0];
    check(
        recs.iter()
            .any(|e| ty(e) == "guard.revert" && e["data"]["reason"] == "worktree_entry"),
        format!("{recs:#?}"),
    )?;
    check(
        recs.iter().any(|e| ty(e) == "guard.quarantine"),
        "quarantine recorded".to_string(),
    )
}

// The pre-spawn stop is recorded like any other (AUD-EVT-005).
// @spec POL-ROOT-005
fn root_005_abort_is_recorded() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    std::fs::write(common.join("worktrees/wt/gitdir"), "/moved/away/.git\n").unwrap();
    let (r, _) = session_in(&w, &wt, &["--non-interactive"], "print started");
    check(r.code == 125, r.stderr.clone())?;
    let recs = logs(&w);
    check(
        recs.iter()
            .flatten()
            .any(|e| ty(e) == "session.abort" && e.to_string().contains("POL-ROOT-005")),
        format!("{recs:#?}"),
    )
}

// ---------------------------------------------------------------------------------------------
// Open-file limit, guard start failure, slot fallback (PROC-SPAWN-012/013, GATE-GRD-025,
// MAC-SLOT-004)

fn nofile_hard() -> u64 {
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) };
    r.rlim_max
}

/// `with_worktree`, plus `n` more linked worktrees of the same repository.
fn with_worktrees(w: &World, n: usize) -> (PathBuf, PathBuf) {
    let (wt, common) = with_worktree(w);
    for i in 0..n {
        let dir = w.proj.parent().unwrap().join(format!("lane{i}"));
        let o = Command::new("git")
            .args(["worktree", "add", "-q", "--detach", dir.to_str().unwrap()])
            .current_dir(&w.proj)
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    (wt, common)
}

/// The `reason` of the last session's `session.abort`, if it aborted.
fn abort_reason(w: &World) -> Option<String> {
    let recs = logs(w);
    let e = recs.last()?.iter().find(|e| ty(e) == "session.abort")?;
    let r = if e["reason"].is_string() {
        &e["reason"]
    } else {
        &e["data"]["reason"]
    };
    r.as_str().map(str::to_string)
}

/// The one stderr line that mentions the guard; an error if none or several do.
fn guard_line(stderr: &str) -> Result<String, Failed> {
    let l: Vec<&str> = stderr.lines().filter(|l| l.contains("guard")).collect();
    check(l.len() == 1, format!("guard lines: {l:?}"))?;
    Ok(l[0].to_string())
}

/// The `warnings` of the last session's `sandbox.applied`.
fn applied_warnings(w: &World) -> Vec<String> {
    let recs = logs(w);
    let Some(last) = recs.last() else {
        return vec![];
    };
    last.iter()
        .filter(|e| ty(e) == "sandbox.applied")
        .flat_map(|e| {
            let v = if e["warnings"].is_array() {
                &e["warnings"]
            } else {
                &e["data"]["warnings"]
            };
            v.as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|s| s.as_str().map(str::to_string))
        })
        .collect()
}

// Started with a soft limit of 256 (macOS's default), the agent sees 256 and the same hard
// limit: the raise is the supervisor's alone.
// @spec PROC-SPAWN-012, PROC-SPAWN-013
fn spawn_013_agent_keeps_the_shell_limit() -> Result<(), Failed> {
    let w = world();
    let hard = nofile_hard().min(8192);
    let proj = w.proj.clone();
    let (r, l) = session_in_with(
        &w,
        &proj,
        &["--non-interactive"],
        "nofile",
        Some((256, hard)),
    );
    check(r.code == 0, r.stderr.clone())?;
    check(l == [format!("ok 256 {hard}")], format!("{l:?}"))
}

// A repository with 300 linked worktrees needs more descriptors than a soft limit of 256: the
// session starts, the guard runs (a planted hook is quarantined), and nothing warns that the
// guard is unavailable.
// @spec PROC-SPAWN-012, GATE-GRD-025
fn spawn_012_300_worktrees_under_a_256_soft_limit() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktrees(&w, 300);
    let hard = nofile_hard().min(8192);
    let script = format!("create {}/hooks/post-merge", common.display());
    let (r, l) = session_in_with(&w, &wt, &["--non-interactive"], &script, Some((256, hard)));
    check(r.code == 0, r.stderr.clone())?;
    check(l == ["ok"], format!("{l:?}"))?;
    check(
        !r.stderr.contains("guard unavailable") && !r.stderr.contains("can't start"),
        r.stderr.clone(),
    )?;
    check(
        r.stderr.contains("guard: 1 item(s) need review"),
        r.stderr.clone(),
    )?;
    check(
        !common.join("hooks/post-merge").exists(),
        "the planted hook was quarantined",
    )
}

// With the hard limit too low for the guard (300 worktrees, hard 200), the session stops before
// the agent runs: exit 125, an error naming the guard and suggesting `ulimit -n`, a recorded
// abort, and nothing left of the session in the shared baseline.
// @spec GATE-GRD-025, CLI-RUN-004
fn grd_025_out_of_descriptors_stops_before_the_agent() -> Result<(), Failed> {
    let w = world();
    let (wt, _common) = with_worktrees(&w, 300);
    let (r, l) = session_in_with(
        &w,
        &wt,
        &["--non-interactive"],
        "print started",
        Some((200, 200)),
    );
    check(r.code == 125, format!("exit {}: {}", r.code, r.stderr))?;
    check(l.is_empty(), format!("the agent ran: {l:?}"))?;
    let line = guard_line(&r.stderr)?;
    check(line.starts_with("muzzle: "), line.clone())?;
    check(line.contains("ulimit -n"), line.clone())?;
    check(line.contains("Too many open files"), line.clone())?;
    check(
        abort_reason(&w).as_deref() == Some("guard_unavailable"),
        format!("{:?}", abort_reason(&w)),
    )?;
    let repos = w.home.join(".local/state/muzzle/guard/repos");
    let live: Vec<_> = walk_names(&repos)
        .into_iter()
        .filter(|n| n.ends_with(".live"))
        .collect();
    check(live.is_empty(), format!("live files left: {live:?}"))
}

fn walk_names(dir: &std::path::Path) -> Vec<String> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk_names(&p));
            } else {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out
}

// Any other start failure stops the session too: the guard's state dir is a file. The error
// names the cause and doesn't suggest `ulimit -n`.
// @spec GATE-GRD-025
fn grd_025_any_guard_start_failure_stops_before_the_agent() -> Result<(), Failed> {
    let w = world();
    let state = w.home.join(".local/state/muzzle");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("guard"), "not a dir").unwrap();
    let r = session(&w, &[], &["--non-interactive"], "print started");
    check(r.code == 125, format!("exit {}: {}", r.code, r.stderr))?;
    check(probe_lines(&w).is_empty(), "the agent ran")?;
    let line = guard_line(&r.stderr)?;
    check(line.starts_with("muzzle: "), line.clone())?;
    check(line.contains("Not a directory"), line.clone())?;
    check(!line.contains("ulimit"), line.clone())?;
    check(
        abort_reason(&w).as_deref() == Some("guard_unavailable"),
        format!("{:?}", abort_reason(&w)),
    )?;
    // Nothing was left held: with the cause gone, the next session starts, and on macOS it gets
    // a slot (no fallback warning).
    std::fs::remove_file(state.join("guard")).unwrap();
    let r = session(&w, &[], &["--non-interactive"], "print again");
    check(r.code == 0, r.stderr.clone())?;
    check(
        probe_lines(&w) == ["ok again"],
        format!("{:?}", probe_lines(&w)),
    )?;
    check(
        !applied_warnings(&w).iter().any(|s| s.contains("slot")),
        format!("{:?}", applied_warnings(&w)),
    )
}

// A session that can't join the shared baseline leaves the live session on the repository
// alone: its guard keeps working (a hook it plants after the failed join is quarantined) and
// it ends normally.
// @spec GATE-GRD-025, GATE-GRD-020
fn grd_025_failed_join_leaves_a_live_session_guarded() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktrees(&w, 300);
    let lane = w.proj.parent().unwrap().join("lane0");
    let script = format!("sleep 4000 ; create {}/hooks/post-merge", common.display());
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| session_in_with(&w, &wt, &["--non-interactive"], &script, None));
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let b = session_in_with(
            &w,
            &lane,
            &["--non-interactive"],
            "print started",
            Some((200, 200)),
        );
        (a.join().unwrap(), b)
    });
    check(
        b.0.code == 125,
        format!("B exit {}: {}", b.0.code, b.0.stderr),
    )?;
    check(b.1.is_empty(), format!("B's agent ran: {:?}", b.1))?;
    check(a.0.code == 0, a.0.stderr.clone())?;
    check(a.1 == ["ok", "ok"], format!("{:?}", a.1))?;
    check(
        !common.join("hooks/post-merge").exists(),
        "A's planted hook was quarantined",
    )
}

// Attack: an agent fills the shared git dir with 300 worktree entries so the next session's
// guard needs more descriptors than the shell allows. Under a 256 soft limit the next session
// is still guarded; with a hard limit too low it refuses to start. It never runs unguarded.
// @spec GATE-GRD-025, PROC-SPAWN-012
fn grd_025_agent_inflated_worktrees_never_leave_a_session_unguarded() -> Result<(), Failed> {
    let w = world();
    let (wt, common) = with_worktree(&w);
    let (r, l) = session_in(
        &w,
        &wt,
        &["--non-interactive"],
        &format!("mkdirs {}/worktrees 300", common.display()),
    );
    check(r.code == 0, r.stderr.clone())?;
    check(l == ["ok"], format!("{l:?}"))?;
    let hard = nofile_hard().min(8192);
    let (r, l) = session_in_with(
        &w,
        &wt,
        &["--non-interactive"],
        &format!("create {}/hooks/post-merge", common.display()),
        Some((256, hard)),
    );
    check(r.code == 0, r.stderr.clone())?;
    check(l == ["ok"], format!("{l:?}"))?;
    check(
        !r.stderr.contains("guard unavailable") && !r.stderr.contains("can't start"),
        r.stderr.clone(),
    )?;
    check(
        r.stderr.contains("guard: 1 item(s) need review"),
        r.stderr.clone(),
    )?;
    check(
        !common.join("hooks/post-merge").exists(),
        "the hook was quarantined",
    )?;
    let (r, l) = session_in_with(
        &w,
        &wt,
        &["--non-interactive"],
        &format!("create {}/hooks/post-merge", common.display()),
        Some((200, 200)),
    );
    check(r.code == 125, format!("exit {}: {}", r.code, r.stderr))?;
    check(l.is_empty(), format!("the agent ran unguarded: {l:?}"))?;
    check(
        !common.join("hooks/post-merge").exists(),
        "no hook was planted",
    )
}

// The agent may still raise its own soft limit up to the hard limit (the Go runtime does at
// start): the restore is a starting value, not a cap.
// @spec PROC-SPAWN-013
fn spawn_013_agent_may_raise_its_own_limit() -> Result<(), Failed> {
    let w = world();
    let hard = nofile_hard().min(8192);
    let proj = w.proj.clone();
    let (r, l) = session_in_with(
        &w,
        &proj,
        &["--non-interactive"],
        "setnofile hard ; nofile",
        Some((256, hard)),
    );
    check(r.code == 0, r.stderr.clone())?;
    check(
        l == ["ok".to_string(), format!("ok {hard} {hard}")],
        format!("{l:?}"),
    )
}

// A project that isn't a git repository has nothing for the guard to fail on: it starts.
// @spec GATE-GRD-025
fn grd_025_project_without_git_still_starts() -> Result<(), Failed> {
    let w = world();
    std::fs::remove_dir_all(w.proj.join(".git")).unwrap();
    let r = session(&w, &[], &["--non-interactive"], "print started");
    check(r.code == 0, r.stderr.clone())?;
    check(
        probe_lines(&w) == ["ok started"],
        format!("{:?}", probe_lines(&w)),
    )
}

// All 16 slots held by other sessions: sessions run on the fallback, record the warning in
// `sandbox.applied` exactly once each, and print nothing about slots, two of them at once too.
// With a free slot, before and after, no such warning. Linux has no slots: never a warning.
// A real session takes the per-user temp folder snapshot at start: a file there before the
// session stays unreadable, and `/usr/bin/mktemp -d` (which ignores TMPDIR) works.
// The per-user temp folder is macOS's; elsewhere there is nothing to check.
#[cfg(not(target_os = "macos"))]
fn fs_009_user_temp_snapshot_in_session() -> Result<(), Failed> {
    Ok(())
}

// @spec MAC-FS-009
#[cfg(target_os = "macos")]
fn fs_009_user_temp_snapshot_in_session() -> Result<(), Failed> {
    let mut buf = [0u8; 1024];
    // SAFETY: valid buffer and length.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    check(n > 0 && n <= buf.len(), "confstr")?;
    let t = std::fs::canonicalize(std::str::from_utf8(&buf[..n - 1]).unwrap()).unwrap();
    let tag = format!("mz-e2e-fs009-{}", std::process::id());
    let host = t.join(format!("{tag}-host"));
    std::fs::write(&host, "host").unwrap();
    let w = world();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        &format!(
            "read {} ; exec /usr/bin/mktemp -d -t {tag}-agent",
            host.display()
        ),
    );
    let made: Vec<PathBuf> = std::fs::read_dir(&t)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(&format!("{tag}-agent"))
        })
        .collect();
    for p in &made {
        let _ = std::fs::remove_dir(p);
    }
    let _ = std::fs::remove_file(&host);
    let lines = probe_lines(&w);
    check(
        lines.first().is_some_and(|l| l == "errno 1"),
        format!("a file in T before the start stays unreadable: {lines:?}"),
    )?;
    check(
        r.code == 0,
        format!("mktemp -d exit {}: {}", r.code, r.stderr),
    )?;
    check(
        made.len() == 1 && made[0].is_absolute(),
        format!("one dir made in T: {made:?}"),
    )
}

// @spec MAC-SLOT-004
fn slot_004_fallback_recorded_not_printed() -> Result<(), Failed> {
    let w = world();
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 0, r.stderr.clone())?;
    check(
        !applied_warnings(&w).iter().any(|s| s.contains("slot")),
        format!("{:?}", applied_warnings(&w)),
    )?;
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let slots = w.home.join(".local/state/muzzle/slots");
    let held: Vec<std::fs::File> = (0..16)
        .map(|k| {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(slots.join(format!("{k}.lock")))
                .unwrap();
            use std::os::fd::AsRawFd;
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    let other = w.proj.parent().unwrap().join("proj2");
    std::fs::create_dir_all(other.join(".git")).unwrap();
    let proj = w.proj.clone();
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| session_in(&w, &proj, &["--non-interactive"], "print one"));
        let b = session_in(&w, &other, &["--non-interactive"], "print two");
        (a.join().unwrap(), b)
    });
    drop(held);
    for (r, l, want) in [(&a.0, &a.1, "ok one"), (&b.0, &b.1, "ok two")] {
        check(r.code == 0, r.stderr.clone())?;
        check(!r.stderr.contains("slot"), r.stderr.clone())?;
        check(l == &[want.to_string()], format!("{l:?}"))?;
    }
    let want =
        "all 16 session slots are in use; this session's profile is compiled without the cache";
    let per: Vec<usize> = logs(&w)
        .iter()
        .map(|log| {
            log.iter()
                .filter(|e| ty(e) == "sandbox.applied")
                .flat_map(|e| {
                    let v = if e["warnings"].is_array() {
                        &e["warnings"]
                    } else {
                        &e["data"]["warnings"]
                    };
                    v.as_array().cloned().unwrap_or_default()
                })
                .filter(|v| v.as_str() == Some(want))
                .count()
        })
        .collect();
    check(
        per.iter().filter(|n| **n == 1).count() == 2 && per.iter().all(|n| *n <= 1),
        format!("slot warnings per session: {per:?}"),
    )?;
    // Slots free again: the next session has no warning.
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 0, r.stderr.clone())?;
    check(
        !applied_warnings(&w).iter().any(|s| s.contains("slot")),
        format!("{:?}", applied_warnings(&w)),
    )
}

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

// A Go-style read-only tree in the session's temp dir doesn't survive the session (Linux:
// `{tmp}` is gone; macOS: the slot's temp dir is empty) and doesn't block the next session.
// @spec LNX-TMP-005, MAC-SLOT-007
fn tmp_005_read_only_tree_removed_after_session() -> Result<(), Failed> {
    let w = world();
    let r = session(&w, &[], &["--non-interactive"], "mkdir_ro go");
    check(r.code == 0, r.stderr.clone())?;
    let l = probe_lines(&w);
    check(l.len() == 1 && l[0].starts_with("ok "), format!("{l:?}"))?;
    if cfg!(target_os = "linux") {
        let id = logs(&w)[0][0]["data"]["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let tmp = PathBuf::from(format!("/tmp/muzzle-{id}"));
        check(!tmp.exists(), format!("{} left behind", tmp.display()))?;
    } else {
        let tmp = w.home.join(".local/state/muzzle/slots/0/tmp");
        let left = std::fs::read_dir(&tmp).map(|d| d.count()).unwrap_or(99);
        check(
            left == 0,
            format!("{left} entries left in {}", tmp.display()),
        )?;
    }
    let r = session(&w, &[], &["--non-interactive"], "exit 0");
    check(r.code == 0, format!("next session: {}", r.stderr))
}

// The JVM picks up the proxy (and on macOS the session temp dir and IPv4 sockets); Maven's
// settings file, and Gradle's properties in the redirected Gradle home, are readable in the
// session.
// @spec CLI-BASE-009, CLI-BASE-010, CLI-BASE-011
fn base_009_010_jvm_settings_in_session() -> Result<(), Failed> {
    let w = world();
    let r = session(
        &w,
        &[("JAVA_TOOL_OPTIONS", "-Xmx1g")],
        &["--non-interactive"],
        "env JAVA_TOOL_OPTIONS ; env MAVEN_ARGS ; env TMPDIR",
    );
    check(r.code == 0, r.stderr.clone())?;
    let l = probe_lines(&w);
    check(l.len() == 3, format!("{l:?}"))?;
    let tmp = l[2].strip_prefix("ok ").unwrap_or_default().to_string();
    let jto = l[0].strip_prefix("ok ").unwrap_or_default();
    check(
        jto.starts_with("-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=")
            && jto.contains(" -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=")
            && jto.ends_with(" -Xmx1g")
            && !jto.contains("proxyUser")
            && !jto.contains("proxyPassword"),
        format!("JAVA_TOOL_OPTIONS: {jto}"),
    )?;
    let mac = cfg!(target_os = "macos");
    check(
        jto.contains(&format!("-Djava.io.tmpdir={tmp} "))
            && jto.contains("-Djava.net.preferIPv4Stack=true") == mac,
        format!("platform options: {jto}"),
    )?;
    check(
        l[1] == format!("ok -s {tmp}/maven/settings.xml"),
        format!("MAVEN_ARGS: {}", l[1]),
    )?;
    std::fs::remove_file(&w.out).unwrap();
    let r = session(
        &w,
        &[],
        &["--non-interactive"],
        "env TMPDIR ; read $TMPDIR/maven/settings.xml ; env GRADLE_USER_HOME ; read $TMPDIR/cache/gradle/gradle.properties",
    );
    check(r.code == 0, r.stderr.clone())?;
    let l = probe_lines(&w);
    let tmp = l[0].strip_prefix("ok ").unwrap_or_default();
    check(
        l.len() == 4 && l[1] == "ok" && l[2] == format!("ok {tmp}/cache/gradle") && l[3] == "ok",
        format!("{l:?}"),
    )
}

// A macOS session holds an idle-sleep assertion named for it while the agent runs.
// @spec CLI-RUN-009
fn run_009_idle_sleep_assertion() -> Result<(), Failed> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let w = world();
    let assertions = || {
        let o = Command::new("/usr/bin/pmset")
            .args(["-g", "assertions"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let mut c = Command::new(self_exe());
    c.env_clear().arg("--cli-session").arg(&w.home).arg(&w.proj);
    let path = std::env::var("PATH").unwrap_or_default();
    for (k, v) in [
        ("PATH", path.as_str()),
        ("MUZZLE_PROBE", "1"),
        ("MUZZLE_PROBE_OUT", w.out.to_str().unwrap()),
    ] {
        c.arg("--env").arg(format!("{k}={v}"));
    }
    c.args(["--", "--non-interactive", "--"])
        .arg(self_exe())
        .args(["--probe", "sleep", "3000"]);
    // Sessions already running on this machine hold their own assertions: only a new one counts.
    let named = |t: &str| -> Vec<String> {
        t.lines()
            .filter_map(|l| l.split("\"muzzle session ").nth(1))
            .map(|r| r.trim_end_matches('"').to_string())
            .collect()
    };
    let before = named(&assertions());
    let mut child = c.spawn().unwrap();
    // Poll for as long as the session runs: under a loaded test run, start-up alone can take
    // seconds.
    let mut during = String::new();
    let t0 = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() && t0.elapsed() < std::time::Duration::from_secs(30) {
        std::thread::sleep(std::time::Duration::from_millis(100));
        during = assertions();
        if named(&during).iter().any(|i| !before.contains(i)) {
            break;
        }
    }
    let st = child.wait().unwrap();
    check(st.success(), format!("session: {st:?}"))?;
    let id = logs(&w)[0][0]["data"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let line = during
        .lines()
        .find(|l| l.contains(&format!("\"muzzle session {id}\"")))
        .unwrap_or_default();
    check(
        line.contains("PreventUserIdleSystemSleep"),
        format!("no assertion for {id}:\n{during}"),
    )?;
    let after = assertions();
    check(
        !after.contains(&format!("muzzle session {id}")),
        format!("assertion still held:\n{after}"),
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
    // `wait_input` blocks; if a regression made it miss its wake-up, fail in seconds instead
    // of hanging the suite.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d = done.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(30));
        if !d.load(std::sync::atomic::Ordering::SeqCst) {
            eprintln!("run_007_wait_input: wait_input still waiting after 30 s");
            std::process::abort();
        }
    });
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
            // An ignored signal is discarded, never pending, and a background job of a
            // non-interactive shell starts with SIGINT ignored. The default action, blocked,
            // leaves it pending as at a terminal.
            libc::signal(sig, libc::SIG_DFL);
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
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// muzzle's pre-spawn setup for a warm `run -- /usr/bin/true`, read from `setup_ns` in each
/// session's `session.end` (trust files and profile cache built by earlier runs). The 5 ms bar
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
        50_000_000
    } else {
        5_000_000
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
            "auth_007_session_process_without_credentials",
            auth_007_session_process_without_credentials,
        ),
        t(
            "root_004_worktree_session_uses_git",
            root_004_worktree_session_uses_git,
        ),
        t(
            "root_005_broken_worktree_stops_before_the_agent",
            root_005_broken_worktree_stops_before_the_agent,
        ),
        t(
            "root_008_grant_fixed_for_the_session",
            root_008_grant_fixed_for_the_session,
        ),
        t(
            "grd_022_agent_prune_and_hook_in_a_worktree_session",
            grd_022_agent_prune_and_hook_in_a_worktree_session,
        ),
        t("root_005_abort_is_recorded", root_005_abort_is_recorded),
        t(
            "spawn_013_agent_keeps_the_shell_limit",
            spawn_013_agent_keeps_the_shell_limit,
        ),
        t(
            "spawn_012_300_worktrees_under_a_256_soft_limit",
            spawn_012_300_worktrees_under_a_256_soft_limit,
        ),
        t(
            "grd_025_out_of_descriptors_stops_before_the_agent",
            grd_025_out_of_descriptors_stops_before_the_agent,
        ),
        t(
            "grd_025_any_guard_start_failure_stops_before_the_agent",
            grd_025_any_guard_start_failure_stops_before_the_agent,
        ),
        t(
            "grd_025_project_without_git_still_starts",
            grd_025_project_without_git_still_starts,
        ),
        t(
            "grd_025_failed_join_leaves_a_live_session_guarded",
            grd_025_failed_join_leaves_a_live_session_guarded,
        ),
        t(
            "grd_025_agent_inflated_worktrees_never_leave_a_session_unguarded",
            grd_025_agent_inflated_worktrees_never_leave_a_session_unguarded,
        ),
        t(
            "spawn_013_agent_may_raise_its_own_limit",
            spawn_013_agent_may_raise_its_own_limit,
        ),
        t(
            "fs_009_user_temp_snapshot_in_session",
            fs_009_user_temp_snapshot_in_session,
        ),
        t(
            "slot_004_fallback_recorded_not_printed",
            slot_004_fallback_recorded_not_printed,
        ),
        t(
            "nest_001_session_var_and_exit",
            nest_001_session_var_and_exit,
        ),
        t("run_006_start_and_end", run_006_start_and_end),
        t(
            "tmp_005_read_only_tree_removed_after_session",
            tmp_005_read_only_tree_removed_after_session,
        ),
        t(
            "base_009_010_jvm_settings_in_session",
            base_009_010_jvm_settings_in_session,
        ),
        t("run_009_idle_sleep_assertion", run_009_idle_sleep_assertion),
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
        t(
            "base_013_docker_config_in_session",
            base_013_docker_config_in_session,
        ),
        t(
            "base_020_pnpm_store_in_session",
            base_020_pnpm_store_in_session,
        ),
        t(
            "prot_001_docker_tls_keys_sealed_with_docker_bin_on_path",
            prot_001_docker_tls_keys_sealed_with_docker_bin_on_path,
        ),
        t(
            "tc_001_003_004_path_toolchain_in_session",
            tc_001_003_004_path_toolchain_in_session,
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
