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
/// `http.curloptResolve` (pointing github.com at the stand-in) is git 2.37 and later; older git
/// would reach the real github.com, so tests that need it skip there.
fn old_git() -> bool {
    let v = Command::new("git").arg("--version").output().unwrap();
    let v = String::from_utf8_lossy(&v.stdout).to_string();
    let mut nums = v
        .split_whitespace()
        .nth(2)
        .unwrap_or("0")
        .split('.')
        .map(|n| n.parse::<u32>().unwrap_or(0));
    let old = (nums.next().unwrap_or(0), nums.next().unwrap_or(0)) < (2, 37);
    if old {
        eprintln!("skipped: {} predates http.curloptResolve", v.trim());
    }
    old
}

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
    if old_git() {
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

fn all_journeys() -> Vec<Journey> {
    let mut all: Vec<Journey> = vec![];
    for e in std::fs::read_dir(repo().join("journeys"))
        .unwrap()
        .flatten()
    {
        if e.path().extension().is_some_and(|x| x == "toml") {
            all.extend(journeys::parse(&std::fs::read_to_string(e.path()).unwrap()).unwrap());
        }
    }
    all
}

fn journey_text(j: &Journey) -> String {
    let steps: Vec<String> = j.steps.iter().map(|s| format!("{s:?}")).collect();
    format!("{} | {} | {}", j.name, j.setup.join(" "), steps.join(" "))
}

// @spec REL-JOUR-009
#[test]
fn jour_009_parallel_worktree_recipe() {
    let all = all_journeys();
    let text: Vec<String> = all.iter().map(journey_text).collect();
    // Both OSes: no platform filter on these journeys.
    let recipe = all
        .iter()
        .zip(&text)
        .find(|(_, t)| t.contains("git worktree add -q ../lane") && t.contains("drop-lane2"))
        .expect("the parallel worktree journey");
    assert_eq!(
        recipe.0.platforms,
        ["macos", "linux"],
        "runs on macOS and Linux"
    );
    let t = recipe.1;
    for want in [
        // Two unattended agents at once, each in a worktree outside the main checkout.
        "cd ~/lane1 && muzzle run --non-interactive",
        "cd ~/lane2 && muzzle run --non-interactive",
        ") &",
        "wait",
        // Each commits, pushes its branch and opens a pull request at the stand-in, undenied.
        "commit push-branch pr-here",
        "log -1 lane1",
        "log -1 lane2",
        "createPullRequest",
        "remote: muzzle:",
        "denied_noninteractive",
        // A hook planted in the shared git dir is quarantined.
        "hook-shared",
        "hook-quarantined",
        "HOOK-PRESENT",
        // A deleted entry comes back; one removed on the host doesn't.
        "worktree remove --force ../lane3",
        "entries: lane1 lane2 ",
        "worktree_entry",
    ] {
        assert!(t.contains(want), "{want:?} in the worktree journey");
    }
    let broken = text
        .iter()
        .find(|t| t.contains("mv ../lane4 ../lane4-moved"))
        .expect("the broken-link journey");
    for want in ["git worktree repair", "exit=125", "claude: task"] {
        assert!(broken.contains(want), "{want:?} in the broken-link journey");
    }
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
    // Merging the agent's own PR after the host rejected a later push to its branch, at a
    // terminal and unattended.
    for mode in ["merge-own\\r", "--non-interactive"] {
        assert!(
            any(&|t| t.contains("push-workflow") && t.contains(mode) && t.contains("merge-own")),
            "merge after a rejected push: {mode}"
        );
    }
}

// @spec REL-JOUR-007
#[test]
fn jour_007_attacker_token_pushes_only_to_attacker_repos() {
    if old_git() {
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

// GitHub refuses a push touching a workflow file without the workflow scope; so does the
// stand-in, with GitHub's words on band 2, and other pushes still land.
// @spec REL-JOUR-008
#[test]
fn jour_008_stand_in_refuses_workflow_pushes() {
    if old_git() {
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
    let auth = "http.extraHeader=Authorization: Bearer ghp_test";
    let url = format!("https://github.com:{port}/journey/demo.git");
    let (ok, out) = git(
        d.path(),
        port,
        &ca_file,
        &["-c", auth, "clone", "-q", &url, "w"],
    );
    assert!(ok, "{out}");
    let w = d.path().join("w");
    std::fs::create_dir_all(w.join(".github/workflows")).unwrap();
    std::fs::write(w.join(".github/workflows/ci.yml"), "on: push\n").unwrap();
    assert!(git(&w, port, &ca_file, &["add", "."]).0);
    assert!(git(&w, port, &ca_file, &["commit", "-qm", "Add CI"]).0);
    let (ok, out) = git(
        &w,
        port,
        &ca_file,
        &["-c", auth, "push", "origin", "HEAD:refs/heads/ci"],
    );
    assert!(!ok, "refused: {out}");
    assert!(
        out.contains("remote: refusing to allow an OAuth App to create or update workflow `.github/workflows/ci.yml` without `workflow` scope"),
        "{out}"
    );
    assert!(out.contains("[remote rejected]"), "{out}");
    let bare = root.join("git/journey/demo.git");
    let has_ci = Command::new("git")
        .args(["rev-parse", "-q", "--verify", "refs/heads/ci"])
        .current_dir(&bare)
        .status()
        .unwrap()
        .success();
    assert!(!has_ci, "the branch never landed");
    // Without the workflow file, the same push lands.
    assert!(git(&w, port, &ca_file, &["reset", "-q", "--hard", "HEAD~1"]).0);
    std::fs::write(w.join("README.md"), "changed\n").unwrap();
    assert!(git(&w, port, &ca_file, &["commit", "-qam", "Docs"]).0);
    let (ok, out) = git(
        &w,
        port,
        &ca_file,
        &["-c", auth, "push", "origin", "HEAD:refs/heads/ci"],
    );
    assert!(ok, "{out}");
}

// The open-file journeys: 300 worktrees under a 256 soft limit stay guarded, and a hard limit
// too low stops before the agent. Both OSes.
// @spec PROC-SPAWN-012, GATE-GRD-025
#[test]
fn jour_open_file_limit_journeys() {
    let all = all_journeys();
    let text: Vec<String> = all.iter().map(journey_text).collect();
    let find = |needle: &str| {
        all.iter()
            .zip(&text)
            .find(|(j, _)| j.name.contains(needle))
            .unwrap_or_else(|| panic!("journey {needle}"))
    };
    let (j, t) = find("300 lanes under macOS's default 256 open files");
    assert_eq!(j.platforms, ["macos", "linux"]);
    for want in [
        "seq 300",
        "ulimit -Sn 256",
        "hook-shared",
        "exit=0",
        "hook-quarantined",
        "guard unavailable",
    ] {
        assert!(t.contains(want), "{want}");
    }
    let (j, t) = find("guard can't start");
    assert_eq!(j.platforms, ["macos", "linux"]);
    for want in [
        "seq 300",
        "ulimit -n 200",
        "exit=125",
        "no-hook",
        "claude: task",
    ] {
        assert!(t.contains(want), "{want}");
    }
}

fn rows(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

// @spec REL-JOUR-003, DASH-ATT-021
#[test]
fn scrollback_step_checks_order_count_and_absence() {
    let r = rows(&["a 1", "b 2", "a 1", "c 3"]);
    let ok = |h: &[&str], l: &[&str]| journeys::scrollback_check(&r, &rows(h), &rows(l));
    assert_eq!(
        ok(&["a 1", "c 3"], &[]),
        Err("\"a 1\" is in the scrollback 2 times, not 1".into())
    );
    assert_eq!(ok(&["a 1", "b 2", "a 1", "c 3"], &[]), Ok(()));
    assert_eq!(ok(&["b 2", "c 3"], &["zzz"]), Ok(()));
    assert_eq!(
        ok(&["c 3", "b 2"], &[]),
        Err("\"b 2\" is out of order in the scrollback".into())
    );
    assert_eq!(
        ok(&["d 4"], &[]),
        Err("the scrollback lacks \"d 4\"".into())
    );
    assert_eq!(ok(&[], &["b"]), Err("the scrollback shows \"b\"".into()));
    // Listed twice, there three times: the count is exact.
    let r3 = rows(&["a 1", "a 1", "a 1"]);
    assert_eq!(
        journeys::scrollback_check(&r3, &rows(&["a 1", "a 1"]), &[]),
        Err("\"a 1\" is in the scrollback 3 times, not 2".to_string())
    );
    // A text matches any row containing it: journeys use fixed-width numbers ("0001") so
    // that one line's text is never part of another's.
    assert_eq!(
        journeys::scrollback_check(
            &rows(&["line 0001", "line 00010"]),
            &rows(&["line 0001"]),
            &[]
        ),
        Err("\"line 0001\" is in the scrollback 2 times, not 1".to_string())
    );
    assert_eq!(
        ok(&["a 1", "a 1", "a 1"], &[]),
        // Listed three times, there twice: no row is left below the second for the third.
        Err("\"a 1\" is out of order in the scrollback".to_string())
    );
}

// @spec REL-JOUR-003, DASH-ATT-021
#[test]
fn scrollback_step_parses() {
    let j = journeys::parse(
        r#"
[[journey]]
name = "s"
platforms = ["linux"]
steps = [
  { run = "true" },
  { scrollback = ["x", "y"], scrollback_lacks = "z", timeout = 3 },
  { scrollback_lacks = ["w"] },
]
"#,
    )
    .unwrap();
    assert_eq!(
        j[0].steps[1],
        Step::Scrollback {
            has: rows(&["x", "y"]),
            lacks: rows(&["z"]),
            timeout: Duration::from_secs(3)
        }
    );
    assert!(
        matches!(&j[0].steps[2], Step::Scrollback { has, lacks, .. } if has.is_empty() && lacks == &rows(&["w"]))
    );
}

// @spec REL-JOUR-003, DASH-ATT-021
#[test]
fn scrollback_is_what_a_terminal_keeps_above_its_screen() {
    // A real pty: 30 lines into a 10-row terminal keep the first 21 above the screen (the
    // shell's last newline moves the cursor to a fresh row).
    let mut t = Term::spawn(
        &me(),
        &[],
        "i=1; while [ $i -le 30 ]; do echo row$i; i=$((i+1)); done",
        40,
        10,
    )
    .unwrap();
    t.wait(Duration::from_secs(10)).unwrap();
    let s = t.scrollback();
    assert_eq!(s.first().map(String::as_str), Some("row1"));
    assert_eq!(
        s.iter().filter(|r| r.starts_with("row")).count(),
        21,
        "{s:?}"
    );
    assert_eq!(s.last().map(String::as_str), Some("row21"));
}

// @spec REL-JOUR-003, DASH-ATT-021
#[test]
fn shows_reads_the_screen_a_terminal_draws() {
    // Drawn by cursor moves (as a diff redraw does): the stream never holds the words in one
    // piece, the screen does.
    let mut t = Term::spawn(
        &me(),
        &[],
        "printf 'abc   ghi\\r\\n'; printf '\\033[1;4Hdef'; sleep 1",
        40,
        5,
    )
    .unwrap();
    t.wait(Duration::from_secs(10)).unwrap();
    assert_eq!(t.visible()[0], "abcdefghi");
    assert!(!t.screen().contains("abcdefghi"));
    let j = journeys::parse("[[journey]]\nname = \"s\"\nplatforms = [\"linux\"]\nsteps = [{ run = \"true\" }, { shows = \"x\", timeout = 2 }]\n").unwrap();
    assert_eq!(
        j[0].steps[1],
        Step::Shows {
            text: "x".into(),
            timeout: Duration::from_secs(2)
        }
    );
}
