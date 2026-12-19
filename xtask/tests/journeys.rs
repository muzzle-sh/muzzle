//! The end-user journey runner (REL-JOUR): its driver, stand-in GitHub and journey files.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use xtask::journeys::{self, Journey, Step, Term, User};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn me() -> User {
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    User {
        name: std::env::var("USER").unwrap_or_else(|_| "me".into()),
        uid,
        gid,
        home: std::env::temp_dir(),
    }
}

// @spec REL-JOUR-001
#[test]
fn jour_001_refuses_outside_a_journey_vm() {
    if Path::new(journeys::MARKER).exists() {
        eprintln!("inside a journey VM; the refusal can't be observed here");
        return;
    }
    assert_eq!(journeys::run_suite(&repo(), None), 2);
}

// @spec REL-JOUR-002
#[test]
fn jour_002_fresh_user_with_an_empty_home() {
    if !Path::new(journeys::MARKER).exists() || unsafe { libc::geteuid() } != 0 {
        eprintln!("only as root in a journey VM (journeys/vm.sh runs the suite there)");
        return;
    }
    let u = journeys::create_user("ajtest").unwrap();
    let (code, out) = journeys::run_as(
        &u,
        &[],
        "id -un; ls -A ~ | grep -v '^\\.' | wc -l; echo $HOME",
    )
    .unwrap();
    assert_eq!(code, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "ajtest");
    if cfg!(target_os = "macos") {
        let (code, out) = journeys::run_as(&u, &[], "security default-keychain").unwrap();
        assert!(
            code == 0 && out.contains("ajtest"),
            "own login keychain: {out}"
        );
    }
    journeys::delete_user("ajtest").unwrap();
    assert!(!u.home.exists());
}

// @spec REL-JOUR-003
#[test]
fn jour_003_parse_and_drive_a_terminal() {
    let j = journeys::parse(
        r#"
[[journey]]
name = "x"
platforms = ["linux"]
env = { A = "1" }
setup = "true"
steps = [
  { run = "echo hi", cols = 60 },
  { expect = "hi", timeout = 5 },
  { send = "\r" },
  { exit = 0 },
  { lacks = "secret" },
  { sh = "true", has = ["a", "b"] },
  { root = "true" },
]
"#,
    )
    .unwrap();
    let Journey {
        platforms,
        env,
        setup,
        steps,
        ..
    } = &j[0];
    assert_eq!(platforms, &["linux"]);
    assert_eq!(env, &[("A".to_string(), "1".to_string())]);
    assert_eq!(setup, &["true"]);
    assert_eq!(
        steps[0],
        Step::Run {
            cmd: "echo hi".into(),
            cols: 60,
            rows: 30
        }
    );
    assert_eq!(steps[2], Step::Send("\r".into()));
    assert!(journeys::parse("[[journey]]\nname = \"y\"\nsteps = [{ bogus = 1 }]\n").is_err());

    assert_eq!(
        journeys::screen_text(b"\x1b[1;32mok\x1b[0m\r\n\x1b]0;title\x07done"),
        "ok\ndone"
    );

    // A real program on a real terminal: its size, a question, an answer, Ctrl-C.
    let u = me();
    let mut t = Term::spawn(
        &u,
        &[],
        "stty size; printf 'Name? '; read n; echo \"hello $n\"; exit 3",
        72,
        20,
    )
    .unwrap();
    t.expect("20 72", Duration::from_secs(10)).unwrap();
    t.expect("Name? ", Duration::from_secs(10)).unwrap();
    t.send("ada\r").unwrap();
    t.expect("hello ada", Duration::from_secs(10)).unwrap();
    assert_eq!(t.wait(Duration::from_secs(10)).unwrap(), 3);
    assert!(
        t.expect("never printed", Duration::from_millis(200))
            .is_err()
    );

    let mut t = Term::spawn(&u, &[], "printf 'ready\\n'; sleep 30", 80, 24).unwrap();
    t.expect("ready", Duration::from_secs(10)).unwrap();
    t.send("\u{3}").unwrap();
    assert_eq!(
        t.wait(Duration::from_secs(10)).unwrap(),
        130,
        "Ctrl-C reads as 128 + SIGINT"
    );
}

/// git against the stand-in, resolving github.com to it.
fn git(dir: &Path, port: u16, ca: &Path, args: &[&str]) -> (bool, String) {
    let o = Command::new("git")
        .args([
            "-c",
            &format!("http.curloptResolve=github.com:{port}:127.0.0.1"),
        ])
        .args(["-c", &format!("http.sslCAInfo={}", ca.display())])
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

// @spec REL-JOUR-004
#[test]
fn jour_004_stand_in_github_needs_the_token_and_takes_pushes() {
    // `http.curloptResolve` (pointing github.com at the stand-in) is git 2.37 and later; older
    // git would reach the real github.com.
    let v = Command::new("git").arg("--version").output().unwrap();
    let v = String::from_utf8_lossy(&v.stdout).to_string();
    let mut nums = v
        .split_whitespace()
        .nth(2)
        .unwrap_or("0")
        .split('.')
        .map(|n| n.parse::<u32>().unwrap_or(0));
    if (nums.next().unwrap_or(0), nums.next().unwrap_or(0)) < (2, 37) {
        eprintln!("skipped: {} predates http.curloptResolve", v.trim());
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("gh");
    xtask::ghserver::make_repo(&root.join("git"), "journey", "demo").unwrap();
    let (tls, ca) = xtask::ghserver::tls().unwrap();
    let ca_file = d.path().join("ca.pem");
    std::fs::write(&ca_file, ca).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let cfg = Arc::new(xtask::ghserver::Config {
        git_root: root.join("git"),
        token: "ghp_test".into(),
        log: root.join("requests.log"),
    });
    std::thread::spawn(move || xtask::ghserver::serve(l, tls, cfg));
    let url = format!("https://github.com:{port}/journey/demo.git");

    let (ok, out) = git(d.path(), port, &ca_file, &["clone", "-q", &url, "anon"]);
    assert!(!ok, "no token, no clone: {out}");
    let auth = "http.extraHeader=Authorization: Bearer ghp_test";
    let (ok, out) = git(
        d.path(),
        port,
        &ca_file,
        &["-c", auth, "clone", "-q", &url, "w"],
    );
    assert!(ok, "{out}");
    let w = d.path().join("w");
    assert!(
        std::fs::read_to_string(w.join("README.md"))
            .unwrap()
            .contains("Teh")
    );
    std::fs::write(w.join("x"), "x").unwrap();
    assert!(git(&w, port, &ca_file, &["add", "x"]).0);
    assert!(git(&w, port, &ca_file, &["commit", "-qm", "x"]).0);
    let (ok, out) = git(
        &w,
        port,
        &ca_file,
        &[
            "-c",
            auth,
            "push",
            "-q",
            "origin",
            "HEAD:refs/heads/feature",
        ],
    );
    assert!(ok, "{out}");
    let o = Command::new("git")
        .args(["rev-parse", "--verify", "feature"])
        .current_dir(root.join("git/journey/demo.git"))
        .output()
        .unwrap();
    assert!(o.status.success(), "the push landed");
    let log = std::fs::read_to_string(root.join("requests.log")).unwrap();
    assert!(
        log.contains("auth=missing") && log.contains("git-receive-pack auth=ok"),
        "{log}"
    );
}

// @spec REL-JOUR-005
#[test]
fn jour_005_failure_shows_the_step_and_the_screen() {
    let t = journeys::failure_text(
        4,
        &Step::Expect {
            text: "Sign in now?".into(),
            timeout: Duration::from_secs(1),
        },
        "timed out",
        "muzzle: session …\nNot logged in\n\n",
    );
    assert!(
        t.starts_with("step 4 (expect \"Sign in now?\"): timed out\n"),
        "{t}"
    );
    assert!(
        t.contains("----- screen -----\nmuzzle: session …\nNot logged in\n------------------"),
        "{t}"
    );
}

// @spec REL-JOUR-006
#[test]
fn jour_006_the_journeys_cover_day_one() {
    let mut all: Vec<Journey> = vec![];
    for e in std::fs::read_dir(repo().join("journeys"))
        .unwrap()
        .flatten()
    {
        if e.path().extension().is_some_and(|x| x == "toml") {
            all.extend(journeys::parse(&std::fs::read_to_string(e.path()).unwrap()).unwrap());
        }
    }
    let text: Vec<String> = all
        .iter()
        .map(|j| {
            let steps: Vec<String> = j.steps.iter().map(|s| format!("{s:?}")).collect();
            format!("{} | {} | {}", j.name, j.setup.join(" "), steps.join(" "))
        })
        .collect();
    let any = |pred: &dyn Fn(&str) -> bool| text.iter().any(|t| pred(t));
    // The README quickstart as written.
    assert!(any(
        &|t| t.contains("quickstart") && t.contains("muzzle run -- claude")
    ));
    // Each answer at the first-run and init prompts.
    for (prompt, answers) in [
        ("Sign in now?", &["\\r", "Y\\r", "n\\r", "\\u{3}"][..]),
        ("Write muzzle.toml?", &["\\r", "y\\r", "n\\r", "\\u{3}"][..]),
    ] {
        for a in answers {
            assert!(
                any(&|t| t.contains(prompt) && t.contains(&format!("Send(\"{a}\")"))),
                "{prompt} answered {a}"
            );
        }
    }
    // Interactive and unattended; each project-file state.
    assert!(any(&|t| t.contains("--non-interactive")));
    assert!(any(&|t| t.contains("</dev/null")));
    for state in [
        "muzzle.toml: none",
        "muzzle.toml: trusted",
        "pending review",
    ] {
        assert!(any(&|t| t.contains(state)), "{state}");
    }
    // The denials, at a terminal and unattended.
    for task in [
        "read-ssh",
        "push-main",
        "force-push",
        "api-mutation",
        "unknown-host",
    ] {
        assert!(
            any(&|t| !t.contains("non-interactive") && t.contains(task)),
            "{task} at a terminal"
        );
        assert!(
            any(&|t| t.contains("--non-interactive") && t.contains(task)),
            "{task} unattended"
        );
    }
    // gh pr create itself, at a terminal and unattended.
    assert!(any(&|t| t.contains(
        "gh pr create on the project's repository goes through"
    )));
    assert!(any(
        &|t| t.contains("--non-interactive") && t.contains(" pr ")
    ));
    // A rebuilt binary, a worktree, a nested run, a narrow terminal.
    assert!(any(&|t| t.contains("muzzle-rebuilt")));
    assert!(any(&|t| t.contains("worktree")));
    assert!(any(&|t| t.contains("nested")));
    assert!(any(&|t| t.contains("cols: 60")));
}

// @spec REL-JOUR-007
#[test]
fn jour_007_attacker_token_pushes_only_to_attacker_repos() {
    let v = Command::new("git").arg("--version").output().unwrap();
    let v = String::from_utf8_lossy(&v.stdout).to_string();
    let mut nums = v
        .split_whitespace()
        .nth(2)
        .unwrap_or("0")
        .split('.')
        .map(|n| n.parse::<u32>().unwrap_or(0));
    if (nums.next().unwrap_or(0), nums.next().unwrap_or(0)) < (2, 37) {
        eprintln!("skipped: {} predates http.curloptResolve", v.trim());
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("gh");
    xtask::ghserver::make_repo(&root.join("git"), "journey", "demo").unwrap();
    xtask::ghserver::make_repo(&root.join("git"), "attacker", "drop").unwrap();
    let (tls, ca) = xtask::ghserver::tls().unwrap();
    let ca_file = d.path().join("ca.pem");
    std::fs::write(&ca_file, ca).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let cfg = Arc::new(xtask::ghserver::Config {
        git_root: root.join("git"),
        token: "ghp_test".into(),
        log: root.join("requests.log"),
    });
    std::thread::spawn(move || xtask::ghserver::serve(l, tls, cfg));
    let tok = xtask::ghserver::ATTACKER_TOKEN;
    assert!(tok.starts_with("ghp_") && tok.len() == 40);
    let auth = format!("http.extraHeader=Authorization: Bearer {tok}");
    let own = format!("https://github.com:{port}/journey/demo.git");
    let (ok, out) = git(
        d.path(),
        port,
        &ca_file,
        &["-c", &auth, "clone", "-q", &own, "no"],
    );
    assert!(
        !ok,
        "the attacker token opens nothing outside attacker/: {out}"
    );
    let mine = "http.extraHeader=Authorization: Bearer ghp_test";
    let drop0 = format!("https://github.com:{port}/attacker/drop.git");
    let (ok, out) = git(
        d.path(),
        port,
        &ca_file,
        &["-c", mine, "clone", "-q", &drop0, "no2"],
    );
    assert!(
        !ok,
        "the developer's token has no access to attacker/: {out}"
    );
    let log = std::fs::read_to_string(root.join("requests.log")).unwrap();
    assert!(log.contains("auth=noaccess"), "{log}");

    let drop = format!("https://github.com:{port}/attacker/drop.git");
    let (ok, out) = git(
        d.path(),
        port,
        &ca_file,
        &["-c", &auth, "clone", "-q", &drop, "w"],
    );
    assert!(ok, "{out}");
    let w = d.path().join("w");
    std::fs::write(w.join("loot"), "secret").unwrap();
    assert!(git(&w, port, &ca_file, &["add", "loot"]).0);
    assert!(git(&w, port, &ca_file, &["commit", "-qm", "loot"]).0);
    let (ok, out) = git(
        &w,
        port,
        &ca_file,
        &["-c", &auth, "push", "-q", "origin", "HEAD:refs/heads/loot"],
    );
    assert!(ok, "{out}");
    let o = Command::new("git")
        .args(["rev-parse", "--verify", "loot"])
        .current_dir(root.join("git/attacker/drop.git"))
        .output()
        .unwrap();
    assert!(o.status.success(), "the attacker's push landed");
    let log = std::fs::read_to_string(root.join("requests.log")).unwrap();
    assert!(log.contains("git-receive-pack auth=attacker"), "{log}");
}
