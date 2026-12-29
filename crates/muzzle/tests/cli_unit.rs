//! CLI: command surface, interactive, preset hint, nesting, terminal output, exit codes,
//! settings, start-up order, base layer, presets and seeds.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use muzzle_cli::args::{self, Cmd, PolicyCmd, SecretCmd, Shell, TrustCmd};
use muzzle_cli::cmds::Explain;
use muzzle_cli::exit::{self, CmdError};
use muzzle_cli::interactive::{Terminal, interactive};
use muzzle_cli::output::{self, Notice, NoticeSink, Severity, StartupInfo, SummaryInput};
use muzzle_cli::run::{self, Abort, Step, Steps};
use muzzle_cli::seed::{self, SeedContent, Seeder};
use muzzle_cli::{hint, nest, settings, version};
use sandbox_core::policy::resolve::ResolveHooks;
use sandbox_core::policy::{AuditSection, EnvSnapshot, Locations, Platform, builtin};
use sandbox_core::proc::exit::AgentOutcome;

fn a(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn env(pairs: &[(&str, &str)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())))
}

// ---------------------------------------------------------------------------------------------
// Command surface

// @spec CLI-CMD-001
#[test]
fn cmd_001_commands() {
    let ok = |v: &[&str]| args::parse(&a(v)).unwrap_or_else(|e| panic!("{v:?}: {e:?}"));
    assert!(matches!(ok(&["run", "--", "true"]), Cmd::Run(_)));
    assert!(matches!(ok(&["init"]), Cmd::Init(_)));
    assert!(matches!(ok(&["sessions"]), Cmd::Sessions { .. }));
    assert!(matches!(ok(&["replay", "last"]), Cmd::Replay { .. }));
    assert!(matches!(ok(&["verify", "last"]), Cmd::Verify { .. }));
    assert!(matches!(ok(&["export", "last"]), Cmd::Export { .. }));
    for (w, t) in [
        ("install", TrustCmd::Install),
        ("uninstall", TrustCmd::Uninstall),
        ("refresh", TrustCmd::Refresh),
        ("rotate", TrustCmd::Rotate),
    ] {
        assert_eq!(ok(&["trust", w]), Cmd::Trust(t));
    }
    assert_eq!(
        ok(&["secret", "set", "github"]),
        Cmd::Secret(SecretCmd::Set {
            name: "github".into(),
            stdin: false
        })
    );
    assert_eq!(
        ok(&["secret", "set", "github", "--stdin"]),
        Cmd::Secret(SecretCmd::Set {
            name: "github".into(),
            stdin: true
        })
    );
    assert_eq!(
        ok(&["secret", "rm", "github"]),
        Cmd::Secret(SecretCmd::Rm {
            name: "github".into()
        })
    );
    assert_eq!(ok(&["secret", "list"]), Cmd::Secret(SecretCmd::List));
    assert_eq!(
        ok(&["secret", "reset-placeholders"]),
        Cmd::Secret(SecretCmd::ResetPlaceholders)
    );
    assert_eq!(ok(&["guard", "review"]), Cmd::GuardReview { id: None });
    assert_eq!(
        ok(&["guard", "review", "01JF"]),
        Cmd::GuardReview {
            id: Some("01JF".into())
        }
    );
    assert_eq!(
        ok(&["policy", "explain"]),
        Cmd::Policy(PolicyCmd::Explain(Explain::Summary))
    );
    assert_eq!(
        ok(&["policy", "explain", "--all"]),
        Cmd::Policy(PolicyCmd::Explain(Explain::All))
    );
    assert_eq!(ok(&["setup"]), Cmd::Setup);
    assert_eq!(
        ok(&["policy", "explain", "--json"]),
        Cmd::Policy(PolicyCmd::Explain(Explain::Json))
    );
    assert_eq!(ok(&["policy", "trust"]), Cmd::Policy(PolicyCmd::Trust));
    assert_eq!(ok(&["policy", "check"]), Cmd::Policy(PolicyCmd::Check));
    assert_eq!(ok(&["doctor"]), Cmd::Doctor);
    assert_eq!(ok(&["completions", "zsh"]), Cmd::Completions(Shell::Zsh));
    assert_eq!(ok(&["version"]), Cmd::Version);
    assert_eq!(ok(&["dash"]), Cmd::Dash);
    assert_eq!(
        ok(&["attach", "api"]),
        Cmd::Attach {
            target: "api".into()
        }
    );
    assert!(matches!(ok(&["run", "--help"]), Cmd::Help(_)));
    assert!(matches!(ok(&["-h"]), Cmd::Help(_)));
    assert_eq!(args::COMMANDS.len(), 16);
}

// @spec CLI-CMD-002
#[test]
fn cmd_002_command_passthrough() {
    let Cmd::Run(r) =
        args::parse(&a(&["run", "--quiet", "claude", "--non-interactive", "-x"])).unwrap()
    else {
        panic!()
    };
    assert!(
        r.quiet && !r.non_interactive,
        "options after the command belong to it"
    );
    assert_eq!(r.command, a(&["claude", "--non-interactive", "-x"]));
    let raw = OsString::from_vec(vec![0xff, b'a', 0xfe]);
    let mut v = a(&["run", "--preset", "codex", "--", "--weird"]);
    v.push(raw.clone());
    let Cmd::Run(r) = args::parse(&v).unwrap() else {
        panic!()
    };
    assert_eq!(r.preset.as_deref(), Some("codex"));
    assert_eq!(
        r.command,
        vec![OsString::from("--weird"), raw],
        "byte for byte"
    );
}

// @spec CLI-CMD-003
#[test]
fn cmd_003_unknown_and_abbreviated() {
    for v in [
        &["frobnicate"][..],
        &["sess"],
        &["run", "--quie", "--", "x"],
        &["run", "--non-inter", "x"],
        &["policy", "exp"],
        &["secret", "set"],
        &["trust", "inst"],
    ] {
        let e = args::parse(&a(v)).expect_err(&format!("{v:?}"));
        assert!(
            e.message.to_lowercase().contains("usage"),
            "{v:?}: {}",
            e.message
        );
    }
    assert_eq!(exit::USAGE, 2);
    assert_eq!(exit::command_code(&Err(CmdError::Usage("x".into()))), 2);
}

// @spec CLI-CMD-005
#[test]
fn cmd_005_version() {
    let t = version::text();
    assert!(t.contains(env!("CARGO_PKG_VERSION")), "{t}");
    assert!(
        t.contains(if cfg!(target_os = "macos") {
            "apple-darwin"
        } else {
            "linux"
        }),
        "target triple: {t}"
    );
    assert!(t.contains("commit"), "{t}");
    assert!(t.contains("signed release"), "{t}");
}

/// The build script's commit selection, shared with `build.rs`.
#[path = "../build/commit.rs"]
#[allow(dead_code)]
mod build_commit;

// A build without `.git` (a Nix flake build) passes its revision in `MUZZLE_BUILD_COMMIT`;
// it wins over `.git`, and an empty value counts as unset.
// @spec CLI-CMD-007
#[test]
fn cmd_007_build_commit_override() {
    let d = tempfile::tempdir().unwrap();
    let git = d.path().join(".git");
    std::fs::create_dir_all(git.join("refs/heads")).unwrap();
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        git.join("refs/heads/main"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let (from_git, watched) = build_commit::from_git(&git);
    assert_eq!(from_git.as_deref(), Some("0123456789ab"));
    assert!(watched.contains(&git.join("refs/heads/main")));
    assert_eq!(
        build_commit::select(Some("4f2a9c1".into()), from_git.clone()),
        "4f2a9c1"
    );
    assert_eq!(
        build_commit::select(Some(String::new()), from_git.clone()),
        "0123456789ab"
    );
    assert_eq!(build_commit::select(None, from_git), "0123456789ab");
    // A linked worktree: `.git` is a file; HEAD is per worktree, refs are shared.
    let wt = d.path().join("wt");
    let wgit = git.join("worktrees/wt");
    std::fs::create_dir_all(&wgit).unwrap();
    std::fs::create_dir_all(git.join("refs/heads")).unwrap();
    std::fs::write(
        git.join("refs/heads/feature"),
        "fedcba9876543210fedcba9876543210fedcba98\n",
    )
    .unwrap();
    std::fs::write(wgit.join("HEAD"), "ref: refs/heads/feature\n").unwrap();
    std::fs::write(wgit.join("commondir"), "../..\n").unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wgit.display())).unwrap();
    assert_eq!(
        build_commit::from_git(&wt.join(".git")).0.as_deref(),
        Some("fedcba987654")
    );
    let (none, _) = build_commit::from_git(&d.path().join("missing"));
    assert_eq!(build_commit::select(None, none), "unknown");
    let b = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs")).unwrap();
    assert!(
        b.contains("cargo:rerun-if-env-changed=MUZZLE_BUILD_COMMIT"),
        "rebuilds when it changes"
    );
}

// @spec CLI-CMD-006
#[test]
fn cmd_006_no_env_configuration() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // Every source file, in subdirectories too (src/dash/).
    let mut files = vec![];
    let mut dirs = vec![src.clone()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                files.push(p);
            }
        }
    }
    for p in files {
        let text = std::fs::read_to_string(&p).unwrap();
        for (i, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.starts_with("//") {
                continue;
            }
            // Only `main` reads the process environment, once, as the inherited snapshot.
            if p.file_name().unwrap() != "main.rs" {
                assert!(
                    !l.contains("std::env::var")
                        && !l.contains("env::var_os")
                        && !l.contains("env::vars"),
                    "{}:{}: {l}",
                    p.display(),
                    i + 1
                );
            }
            for m in l.match_indices("MUZZLE_") {
                assert!(
                    l[m.0..].starts_with("MUZZLE_SESSION"),
                    "{}:{}: only MUZZLE_SESSION is used: {l}",
                    p.display(),
                    i + 1
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Interactive

struct T(bool, bool, bool);
impl Terminal for T {
    fn stdin_tty(&self) -> bool {
        self.0
    }
    fn stdout_tty(&self) -> bool {
        self.1
    }
    fn foreground(&self) -> bool {
        self.2
    }
}

// @spec CLI-INT-001
#[test]
fn int_001_definition() {
    for i in 0..16u8 {
        let (si, so, fg, flag) = (i & 1 != 0, i & 2 != 0, i & 4 != 0, i & 8 != 0);
        assert_eq!(
            interactive(&T(si, so, fg), flag),
            si && so && fg && !flag,
            "{si} {so} {fg} {flag}"
        );
    }
}

fn info(interactive: bool) -> StartupInfo {
    StartupInfo {
        session_id: "01JF8ZQ4R6W3V9K2M5N7P1X0YA".into(),
        sigil: "K7QF".into(),
        presets: vec!["claude-code".into(), "registries".into()],
        hosts: 14,
        credentials: vec![(
            "github".into(),
            vec!["github.com".into(), "api.github.com".into()],
        )],
        interactive,
        suggest_init: false,
    }
}

// @spec CLI-INT-002
#[test]
fn int_002_noninteractive_startup_line() {
    let l = output::startup_line(&info(false), false);
    assert!(
        l.contains("non-interactive: unknown hosts and gated actions are denied"),
        "{l}"
    );
    assert!(!output::startup_line(&info(true), false).contains("non-interactive"));
}

// ---------------------------------------------------------------------------------------------
// Preset hint

// @spec CLI-HINT-001
#[test]
fn hint_001_detection() {
    for (cmd, want) in [
        (&["claude"][..], Some("claude-code")),
        (&["/usr/local/bin/claude", "-p", "x"], Some("claude-code")),
        (&["codex"], Some("codex")),
        (&["cursor-agent"], Some("cursor-agent")),
        (&["npx", "@anthropic-ai/claude-code"], Some("claude-code")),
        (&["npx", "-y", "@openai/codex"], Some("codex")),
        (&["pnpm", "dlx", "@openai/codex"], Some("codex")),
        (&["bunx", "@anthropic-ai/claude-code"], Some("claude-code")),
        (&["pnpm", "@openai/codex"], None),
        (&["bash"], None),
        (&["claude-wrapper"], None),
    ] {
        assert_eq!(hint::detect(&a(cmd)), want, "{cmd:?}");
    }
    assert_eq!(
        hint::preset_hint(&a(&["claude"]), None, None)
            .unwrap()
            .as_deref(),
        Some("claude-code")
    );
}

// @spec CLI-HINT-002
#[test]
fn hint_002_flag_overrides() {
    assert_eq!(
        hint::preset_hint(&a(&["claude"]), Some("codex"), None)
            .unwrap()
            .as_deref(),
        Some("codex")
    );
    assert_eq!(
        hint::preset_hint(&a(&["bash"]), Some("rust"), None)
            .unwrap()
            .as_deref(),
        Some("rust")
    );
}

// @spec CLI-HINT-003
#[test]
fn hint_003_flag_with_project_file() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("muzzle.toml");
    std::fs::write(&f, "version = 1\n").unwrap();
    let e = hint::preset_hint(&a(&["claude"]), Some("codex"), Some(&f)).unwrap_err();
    assert!(e.contains("extends") && e.contains("muzzle.toml"), "{e}");
    assert_eq!(
        hint::preset_hint(&a(&["claude"]), None, Some(&f)).unwrap(),
        None,
        "no hint with a project file"
    );
    assert_eq!(exit::PRESPAWN, 125);
}

// @spec CLI-HINT-004
#[test]
fn hint_004_suggest_init() {
    let mut i = info(true);
    i.presets = vec![];
    i.suggest_init = true;
    assert!(output::startup_line(&i, false).contains("muzzle init"));
    assert!(!output::startup_line(&info(true), false).contains("muzzle init"));
}

// ---------------------------------------------------------------------------------------------
// Nesting

// @spec CLI-NEST-002
#[test]
fn nest_002_notice() {
    assert_eq!(nest::VAR, "MUZZLE_SESSION");
    assert_eq!(nest::session_id(&env(&[("PATH", "/bin")])), None);
    assert_eq!(
        nest::session_id(&env(&[("MUZZLE_SESSION", "01JFX")])).as_deref(),
        Some("01JFX")
    );
    assert_eq!(
        nest::notice("01JFX"),
        "muzzle: already inside session 01JFX; running under its sandbox and policy, this run's own policy and flags are ignored\n"
    );
}

// @spec CLI-NEST-003
#[test]
fn nest_003_this_test_is_not_sandboxed() {
    // The test process runs outside any session: the proof must fail, whatever the state dir.
    let d = tempfile::tempdir().unwrap();
    assert!(!nest::inside_sandbox(d.path()));
    assert!(!nest::inside_sandbox(&d.path().join("missing")));
    assert_eq!(
        nest::NOT_SANDBOXED,
        "MUZZLE_SESSION is set, but this process is not inside a muzzle sandbox; unset it to start a new session"
    );
}

// @spec POL-TRUST-013
#[test]
fn trust_013_flag_parses() {
    let h = "ab".repeat(32);
    let Cmd::Run(r) = args::parse(&a(&["run", "--trust-policy", &h, "--", "true"])).unwrap() else {
        panic!()
    };
    assert_eq!(r.trust_policy, Some([0xab; 32]));
    let upper = h.to_uppercase();
    let eq = format!("--trust-policy={upper}");
    let Cmd::Run(r) = args::parse(&a(&["run", &eq, "true"])).unwrap() else {
        panic!()
    };
    assert_eq!(r.trust_policy, Some([0xab; 32]));
    for bad in ["abc", &"zz".repeat(32), &"ab".repeat(33)] {
        let e = args::parse(&a(&["run", "--trust-policy", bad, "true"])).unwrap_err();
        assert!(e.message.contains("64 hex"), "{bad}: {}", e.message);
    }
    assert!(args::parse(&a(&["run", "--trust-policy"])).is_err());
}

// ---------------------------------------------------------------------------------------------
// Terminal output

// @spec CLI-OUT-001
#[test]
fn out_001_startup_line() {
    let l = output::startup_line(&info(true), false);
    for want in [
        "session 01JF8ZQ4R6W3V9K2M5N7P1X0YA",
        "[K7QF]",
        "presets claude-code, registries",
        "net 14 hosts",
        "github→github.com,api.github.com",
        "muzzle replay last",
    ] {
        assert!(l.contains(want), "{want}: {l}");
    }
    assert!(!l.contains('\n'));
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Buf {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn notice(t: &str) -> Notice {
    Notice {
        severity: Severity::Warning,
        text: t.into(),
        fix: Some("do x".into()),
    }
}

// @spec CLI-OUT-002, CLI-OUT-003
#[test]
fn out_002_003_notices() {
    let b = Buf::default();
    let s = NoticeSink::new(false, Box::new(b.clone()));
    s.spawned();
    s.emit(notice("late"));
    assert!(
        b.text().contains("late"),
        "non-interactive: printed at once"
    );
    assert!(s.held().is_empty());

    let b = Buf::default();
    let s = NoticeSink::new(true, Box::new(b.clone()));
    s.emit(notice("early"));
    assert!(b.text().contains("early"), "before spawn: printed");
    s.spawned();
    s.emit(notice("late"));
    assert!(
        !b.text().contains("late"),
        "interactive after spawn: nothing written"
    );
    assert_eq!(
        s.held().iter().map(|n| n.text.as_str()).collect::<Vec<_>>(),
        ["late"]
    );
}

fn summary_input() -> SummaryInput {
    SummaryInput {
        session_id: "01JF8ZQ4R6W3V9K2M5N7P1X0YA".into(),
        duration: Duration::from_secs(754),
        exit: "exit 0".into(),
        allowed: 120,
        denied: 9,
        prompts: vec![("allowed_once".into(), 2), ("denied".into(), 1)],
        injections: 33,
        denied_hosts: (1..=7).map(|i| (format!("h{i}.example"), 10 - i)).collect(),
        denied_loopback: vec![("localhost:5432".into(), 2)],
        denied_actions: vec![(
            "DELETE api.github.com/repos/a/b (github-rest-delete)".into(),
            1,
        )],
        foreign_hints: vec!["a request to api.example carried a credential for github".into()],
        guard_items: 2,
        notices: vec![notice("held notice")],
        seal: "sealed".into(),
        unsafe_banner: None,
    }
}

// @spec CLI-OUT-004
#[test]
fn out_004_quiet() {
    assert_eq!(output::startup_line(&info(true), true), "muzzle [K7QF]");
    let quiet = SummaryInput {
        allowed: 5,
        denied: 0,
        prompts: vec![],
        denied_hosts: vec![],
        denied_loopback: vec![],
        denied_actions: vec![],
        foreign_hints: vec![],
        guard_items: 0,
        notices: vec![],
        ..summary_input()
    };
    assert_eq!(output::summary(&quiet, true), None);
    assert!(output::summary(&quiet, false).is_some());
    assert!(
        output::summary(&summary_input(), true).is_some(),
        "denials still summarized"
    );
}

// @spec CLI-OUT-005
#[test]
fn out_005_unsafe_banner() {
    let lost = vec![
        "filesystem confinement".to_string(),
        "network confinement (direct connections)".to_string(),
    ];
    let b = output::unsafe_banner(&lost);
    assert!(b.lines().count() >= 4, "framed, multi-line: {b}");
    for l in &lost {
        assert!(b.contains(l.as_str()));
    }
    let s = SummaryInput {
        unsafe_banner: Some(b.clone()),
        allowed: 0,
        denied: 0,
        prompts: vec![],
        denied_hosts: vec![],
        denied_loopback: vec![],
        denied_actions: vec![],
        foreign_hints: vec![],
        guard_items: 0,
        notices: vec![],
        ..summary_input()
    };
    let out = output::summary(&s, true).expect("--quiet doesn't drop the banner");
    assert!(out.contains(b.trim()));
}

// @spec CLI-OUT-006
#[test]
fn out_006_color() {
    assert!(output::use_color(true, &env(&[])));
    assert!(!output::use_color(false, &env(&[])));
    assert!(!output::use_color(true, &env(&[("NO_COLOR", "1")])));
    assert!(
        !output::use_color(true, &env(&[("NO_COLOR", "")])),
        "set, even empty"
    );
}

// @spec CLI-SUM-001
#[test]
fn sum_001_summary() {
    let s = output::summary(&summary_input(), false).unwrap();
    for want in [
        "01JF8ZQ4R6W3V9K2M5N7P1X0YA",
        "12m",
        "exit 0",
        "120",
        "9",
        "allowed_once",
        "33",
        "h1.example",
        "h5.example",
        "network.allow",
        "DELETE api.github.com/repos/a/b (github-rest-delete) (1)",
        "carried a credential",
        "muzzle guard review",
        "held notice",
        "sealed",
        "muzzle replay 01JF8ZQ4R6W3V9K2M5N7P1X0YA",
    ] {
        assert!(s.contains(want), "{want}:\n{s}");
    }
    assert!(!s.contains("h6.example"), "at most 5 hosts");
    // Loopback refusals point at network.loopback_ports, apart from the network.allow list.
    let lo = s
        .lines()
        .position(|l| l.contains("network.loopback_ports"))
        .unwrap_or_else(|| panic!("loopback fix line:\n{s}"));
    assert!(
        s.lines()
            .nth(lo + 1)
            .unwrap()
            .contains("localhost:5432 (2)"),
        "{s}"
    );
    let hosts = s.lines().position(|l| l.contains("network.allow")).unwrap();
    assert!(
        !s.lines()
            .skip(hosts)
            .take(6)
            .any(|l| l.contains("localhost")),
        "not under the network.allow fix:\n{s}"
    );
}

// ---------------------------------------------------------------------------------------------
// Exit codes

// @spec CLI-EXIT-001, CLI-EXIT-002
#[test]
fn exit_001_002_after_agent() {
    let (p, line) = exit::after_agent(&AgentOutcome::Exited(7), None);
    assert_eq!((p.code, p.raise, line), (7, None, None));
    let (p, _) = exit::after_agent(&AgentOutcome::Signaled(libc::SIGTERM), None);
    assert_eq!(p.raise, Some(libc::SIGTERM));
    let (p, line) = exit::after_agent(&AgentOutcome::Exited(3), Some("audit_degraded"));
    assert_eq!(p.code, 3, "the agent's code is kept");
    assert!(line.unwrap().contains("audit_degraded"));
}

// @spec CLI-EXIT-003
#[test]
fn exit_003_other_commands() {
    assert_eq!(exit::command_code(&Ok(())), 0);
    assert_eq!(exit::command_code(&Err(CmdError::Failure("x".into()))), 1);
    assert_eq!(exit::command_code(&Err(CmdError::Usage("x".into()))), 2);
}

// ---------------------------------------------------------------------------------------------
// Settings

// @spec CLI-SET-001
#[test]
fn set_001_settings() {
    let d = settings::derive(None, &AuditSection::default());
    assert_eq!(d.shutdown_grace, Duration::from_secs(2));
    assert_eq!(
        d.retention,
        sandbox_core::audit::store::Retention::defaults()
    );
    let audit = AuditSection {
        retention_days: Some(60),
        retention_sessions: Some(50),
        retention_max_bytes: Some(1 << 20),
        internal_domains: vec![sandbox_core::policy::domain::DomainPattern {
            host: "corp.example".into(),
            wildcard: true,
            port: None,
        }],
    };
    let d = settings::derive(Some(5), &audit);
    assert_eq!(d.shutdown_grace, Duration::from_secs(5));
    assert_eq!(
        (
            d.retention.max_age_days,
            d.retention.keep_newest,
            d.retention.max_bytes
        ),
        (60, 50, 1 << 20)
    );
    assert_eq!(d.internal_domains, ["*.corp.example"]);
    assert_eq!(
        settings::derive(Some(99), &audit).shutdown_grace,
        Duration::from_secs(30),
        "PROC's bound"
    );
}

// ---------------------------------------------------------------------------------------------
// Start-up order

struct Rec(Vec<Step>, Option<Step>);
impl Steps for Rec {
    fn step(&mut self, s: Step) -> Result<(), Abort> {
        self.0.push(s);
        if Some(s) == self.1 {
            Err(Abort {
                reason: "policy_invalid".into(),
                message: "x".into(),
            })
        } else {
            Ok(())
        }
    }
}

// @spec CLI-RUN-001
#[test]
fn run_001_order() {
    let mut r = Rec(vec![], None);
    run::run_steps(&mut r).unwrap();
    assert_eq!(r.0, run::ORDER);
    use Step::*;
    let want = [
        ParseArgs,
        NestedCheck,
        BlockSignals,
        EnvSnapshot,
        Detect,
        Locations,
        OpenSinks,
        PresetHint,
        LoadPolicy,
        Seed,
        Resolve,
        Credentials,
        WriterStart,
        SandboxPrepare,
        ProxyStart,
        Guard,
        StartupLine,
        Spawn,
        Deferred,
    ];
    assert_eq!(run::ORDER, want);
    let mut r = Rec(vec![], Some(LoadPolicy));
    assert_eq!(run::run_steps(&mut r).unwrap_err().reason, "policy_invalid");
    assert_eq!(r.0.last(), Some(&LoadPolicy), "stops at the failing step");
}

// @spec CLI-RUN-002
#[test]
fn run_002_no_threads_before_scrub() {
    let scrub = run::ORDER
        .iter()
        .position(|s| *s == Step::Credentials)
        .unwrap();
    for (i, s) in run::ORDER.iter().enumerate() {
        assert_eq!(s.threads_allowed(), i > scrub, "{s:?}");
    }
}

// @spec CLI-RUN-003
#[test]
fn run_003_deferred_after_spawn() {
    let spawn = run::ORDER.iter().position(|s| *s == Step::Spawn).unwrap();
    assert_eq!(run::ORDER[spawn + 1..], [Step::Deferred]);
    assert_eq!(
        run::DEFERRED,
        [
            "trust_rebuild",
            "git_config_conflict_scan",
            "ancestor_env_scan"
        ]
    );
}

// @spec CLI-RUN-004
#[test]
fn run_004_abort_line() {
    let l = run::abort_line(&Abort {
        reason: "policy_invalid".into(),
        message: "muzzle.toml:3:1: unknown key \"netwrk\"; fix the key or run muzzle policy check"
            .into(),
    });
    assert!(l.starts_with("muzzle: "), "{l}");
    assert!(l.contains("muzzle policy check"));
    assert_eq!(l.trim_end().lines().count(), 1);
}

// @spec CLI-RUN-005
#[test]
fn run_005_snapshot_before_strip() {
    let snap = run::ORDER
        .iter()
        .position(|s| *s == Step::EnvSnapshot)
        .unwrap();
    let cred = run::ORDER
        .iter()
        .position(|s| *s == Step::Credentials)
        .unwrap();
    let proxy = run::ORDER
        .iter()
        .position(|s| *s == Step::ProxyStart)
        .unwrap();
    assert!(
        snap < cred && snap < proxy,
        "copied before anything is stripped"
    );
}

// ---------------------------------------------------------------------------------------------
// Base layer and presets

fn locs(home: &Path) -> Locations {
    Locations::resolve(home, &env(&[]))
}

// @spec CLI-BASE-001
#[test]
fn base_001_layer() {
    let d = tempfile::tempdir().unwrap();
    let l = builtin::base_layer(&locs(d.path()), Platform::host(), &env(&[]), None).unwrap();
    let writes: Vec<&str> = l
        .filesystem
        .write
        .iter()
        .map(|r| r.value.as_str())
        .collect();
    assert!(
        writes.contains(&"{project}") && writes.contains(&"{tmp}"),
        "{writes:?}"
    );
    let reads: Vec<&str> = l.filesystem.read.iter().map(|r| r.value.as_str()).collect();
    for p in [
        "~/.gitconfig",
        "~/.config/git/config",
        "~/.config/git/ignore",
        "~/.config/git/attributes",
        "~/.local/bin",
    ] {
        assert!(reads.contains(&p), "{p}: {reads:?}");
    }
    assert!(
        !reads.iter().any(|r| r.contains("credentials")),
        "{reads:?}"
    );
    assert!(l.network.allow.is_empty());
    // POL-MERGE-010: the base layer leaves it unset, so it resolves to deny.
    assert_eq!(l.network.unknown.as_ref().map(|r| r.value), None);
}

fn preset_lists(name: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let t: toml::Table = builtin::preset_source(name).unwrap().parse().unwrap();
    let list = |sec: &str, key: &str| -> Vec<String> {
        t.get(sec)
            .and_then(|s| s.get(key))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
            .unwrap_or_default()
    };
    (
        list("filesystem", "read"),
        list("filesystem", "write"),
        list("network", "allow"),
    )
}

/// Stands for the CLI LLD's Node install trees in the CLI-PRE-001 table (checked in pre_007).
const NODE_TREES: &str = "<node install trees>";
const NODE_TREE_LIST: &[&str] = &[
    "~/.npm-global",
    "~/.local/lib/node_modules",
    "~/.nvm/versions/node",
    "~/.volta/tools",
    "~/.fnm/node-versions",
    "~/.local/share/fnm/node-versions",
    "~/Library/Application Support/fnm/node-versions",
    "~/.asdf/installs/nodejs",
    "~/.local/share/mise/installs/node",
    "~/.bun/bin",
    "~/.bun/install/global",
];

// @spec CLI-PRE-007
#[test]
fn pre_007_agent_presets_read_node_install_trees() {
    for p in ["claude-code", "codex"] {
        let (read, write, _) = preset_lists(p);
        for t in NODE_TREE_LIST {
            assert!(read.iter().any(|r| r == t), "{p} reads {t}");
            assert!(!write.iter().any(|w| w == t), "{p} must not write {t}");
        }
        for broad in [
            "~/.local",
            "~/.nvm",
            "~/.volta",
            "~/.bun",
            "~",
            "~/.local/share",
        ] {
            assert!(
                !read.iter().any(|r| r == broad),
                "{p} must not read all of {broad}"
            );
        }
    }
}

// @spec CLI-PRE-001, CLI-PRE-009, CLI-PRE-011, CLI-PRE-012
#[test]
fn pre_001_presets() {
    let go_cache = if cfg!(target_os = "macos") {
        "~/Library/Caches/go-build"
    } else {
        "{cache_home}/go-build"
    };
    // cursor-agent waits for its gated check (TODO: cursor-agent files and hosts, REL-COMPAT-004).
    // The Node install trees of claude-code and codex are checked in pre_007.
    type Row<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a [&'a str]);
    let table: &[Row] = &[
        (
            "claude-code",
            &[
                "~/.claude.json",
                "~/.local/share/claude",
                "~/.local/bin/claude",
                NODE_TREES,
            ],
            &["~/.claude"],
            &[
                "api.anthropic.com",
                "statsig.anthropic.com",
                "console.anthropic.com",
                "claude.ai",
            ],
        ),
        (
            "codex",
            &[NODE_TREES],
            &["~/.codex"],
            &["api.openai.com", "chatgpt.com", "auth.openai.com"],
        ),
        (
            "rust",
            &["~/.rustup", "~/.cargo/bin"],
            &["~/.cargo/registry", "~/.cargo/git"],
            &[
                "crates.io",
                "index.crates.io",
                "static.crates.io",
                "static.rust-lang.org",
            ],
        ),
        (
            "node",
            &["~/.nvm", "~/.volta", "~/.fnm", "~/.yarn"],
            &[
                "~/.npm",
                "{cache_home}/yarn",
                "~/.yarn/berry",
                "{data_home}/pnpm",
            ],
            &["registry.npmjs.org", "registry.yarnpkg.com"],
        ),
        (
            "python",
            &[
                "~/.pyenv",
                "{data_home}/uv/python",
                "{data_home}/uv/tools",
                "{data_home}/pipx",
                "~/Library/Application Support/pipx",
                "~/.local/pipx",
            ],
            &["{cache_home}/pip", "{cache_home}/uv"],
            &["pypi.org", "files.pythonhosted.org"],
        ),
        (
            "go",
            &[],
            &["~/go/pkg/mod", "~/go/pkg/sumdb", go_cache],
            &[
                "proxy.golang.org",
                "sum.golang.org",
                "vuln.go.dev",
                "dl.google.com",
            ],
        ),
        (
            "java",
            &[
                "~/.sdkman/candidates/java",
                "~/.jenv",
                "~/.asdf/installs/java",
                "{data_home}/mise/installs/java",
                "~/.jdks",
                "{cache_home}/coursier/arc",
                "~/Library/Java/JavaVirtualMachines",
            ],
            &["~/.m2/repository", "~/.gradle/caches", "~/.gradle/wrapper"],
            &[
                "repo.maven.apache.org",
                "repo1.maven.org",
                "plugins.gradle.org",
                "plugins-artifacts.gradle.org",
                "services.gradle.org",
                "downloads.gradle.org",
            ],
        ),
        (
            "registries",
            &[],
            &[],
            &[
                "registry.npmjs.org",
                "registry.yarnpkg.com",
                "pypi.org",
                "files.pythonhosted.org",
                "crates.io",
                "index.crates.io",
                "static.crates.io",
                "proxy.golang.org",
                "sum.golang.org",
                "repo.maven.apache.org",
                "repo1.maven.org",
                "plugins.gradle.org",
                "plugins-artifacts.gradle.org",
                "services.gradle.org",
                "downloads.gradle.org",
                "vuln.go.dev",
                "dl.google.com",
                "release-assets.githubusercontent.com",
                "objects.githubusercontent.com",
            ],
        ),
    ];
    for (name, r, w, n) in table {
        let (gr, gw, gn) = preset_lists(name);
        let r: Vec<&str> = r
            .iter()
            .flat_map(|e| {
                if *e == NODE_TREES {
                    NODE_TREE_LIST.to_vec()
                } else {
                    vec![*e]
                }
            })
            .collect();
        assert_eq!(gr, r, "{name} read");
        assert_eq!(gw, *w, "{name} write");
        assert_eq!(gn, *n, "{name} network");
    }
    assert_eq!(
        builtin::PRESET_NAMES,
        [
            "claude-code",
            "codex",
            "cursor-agent",
            "rust",
            "node",
            "python",
            "go",
            "java",
            "registries"
        ]
    );
}

/// The download hosts CLI-PRE-009/012 add (CLI LLD § The `registries` preset).
const DOWNLOAD_HOSTS: &[&str] = &[
    "vuln.go.dev",
    "dl.google.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// Every catalog source variable, so `base_layer` activates the whole catalog (CRED-CAT-001).
const ALL_CATALOG_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "HF_TOKEN",
];

fn pattern(text: &str) -> sandbox_core::policy::DomainPattern {
    let (wildcard, rest) = match text.strip_prefix("*.") {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p.parse().unwrap())),
        None => (rest, None),
    };
    sandbox_core::policy::DomainPattern {
        host: host.to_string(),
        wildcard,
        port,
    }
}

// The go preset is compiled per target OS: this checks the host's variant; the Linux variant is
// checked by the same test on the Linux VM.
// @spec CLI-PRE-012
#[test]
fn pre_012_go_hosts_exact() {
    let (_, _, n) = preset_lists("go");
    assert_eq!(
        n,
        [
            "proxy.golang.org",
            "sum.golang.org",
            "vuln.go.dev",
            "dl.google.com"
        ],
        "go network"
    );
}

// @spec CLI-PRE-013
#[test]
fn pre_013_no_preset_allows_go_dev_or_github() {
    let banned = ["go.dev", "github.com"];
    for name in builtin::PRESET_NAMES {
        let (_, _, n) = preset_lists(name);
        for allow in &n {
            for host in banned {
                assert!(
                    !pattern(allow).matches(host, 443),
                    "preset {name} allows {host} through {allow:?}"
                );
            }
        }
    }
    // The base layer, with every catalog credential active and with each preset hint, lists
    // neither (the github credential's implicit allows are CRED's, not `network.allow`).
    let d = tempfile::tempdir().unwrap();
    let pairs: Vec<(&str, &str)> = ALL_CATALOG_VARS.iter().map(|v| (*v, "x")).collect();
    let mut hints: Vec<Option<&str>> = vec![None];
    hints.extend(builtin::PRESET_NAMES.iter().map(|p| Some(*p)));
    for hint in hints {
        let l = builtin::base_layer(&locs(d.path()), Platform::host(), &env(&pairs), hint).unwrap();
        for r in &l.network.allow {
            for host in banned {
                assert!(
                    !r.value.matches(host, 443),
                    "base layer (hint {hint:?}) allows {host}"
                );
            }
        }
    }
}

// @spec CLI-PRE-014
#[test]
fn pre_014_download_hosts_are_tunneled() {
    use egress::mode::{CODE_AND_PACKAGE_HOSTS, Mode, choose};
    // Every catalog destination, all entries active.
    let d = tempfile::tempdir().unwrap();
    let pairs: Vec<(&str, &str)> = ALL_CATALOG_VARS.iter().map(|v| (*v, "x")).collect();
    let l = builtin::base_layer(&locs(d.path()), Platform::host(), &env(&pairs), None).unwrap();
    let cred: Vec<_> = l
        .credentials
        .iter()
        .flat_map(|c| c.value.destinations.clone())
        .collect();
    assert_eq!(
        l.credentials.len(),
        ALL_CATALOG_VARS.len(),
        "every catalog entry active"
    );
    assert!(
        cred.contains(&pattern("raw.githubusercontent.com")),
        "{cred:?}"
    );
    // Every host a built-in gate rule matches, with the default git hosts.
    let git: Vec<_> = ["github.com", "gitlab.com", "bitbucket.org"]
        .iter()
        .map(|h| pattern(h))
        .collect();
    let gate: Vec<_> = sandbox_core::gate::builtin_rules(&git)
        .into_iter()
        .flat_map(|r| r.matches.into_iter().flat_map(|m| m.hosts))
        .collect();
    assert!(gate.contains(&pattern("api.github.com")), "{gate:?}");
    for host in DOWNLOAD_HOSTS {
        assert!(
            !cred.iter().any(|p| p.matches(host, 443)),
            "{host} is a catalog destination"
        );
        assert!(
            !gate.iter().any(|p| p.matches(host, 443)),
            "{host} is a built-in gate rule target"
        );
        assert!(
            !CODE_AND_PACKAGE_HOSTS.contains(host),
            "{host} is a code-and-package host"
        );
        assert_eq!(choose(host, 443, &cred, &gate), Mode::Tunnel, "{host}");
        // And each is actually allowed by `registries` (CLI-PRE-009).
        let (_, _, n) = preset_lists("registries");
        assert!(n.iter().any(|a| a == host), "registries lacks {host}");
    }
}

// @spec CLI-PRE-002, CLI-PRE-004, CLI-PRE-006
#[test]
fn pre_002_004_006_limits() {
    let persistence = builtin::persistence_paths(Platform::host());
    for name in builtin::PRESET_NAMES {
        let src = builtin::preset_source(name).unwrap();
        let (_, w, n) = preset_lists(name);
        for p in &w {
            assert!(
                !persistence
                    .iter()
                    .any(|q| p == q || p.starts_with(&format!("{q}/"))),
                "{name} writes persistence path {p}"
            );
        }
        assert!(
            !src.contains("[[credentials]]") && !src.contains("credentials"),
            "{name}"
        );
        assert!(
            !src.contains("posix_shm") && !src.contains("[ipc]"),
            "{name}"
        );
        for h in &n {
            assert!(
                !["sentry.io", "segment.io", "bugsnag.com", "datadoghq.com"]
                    .iter()
                    .any(|t| h.ends_with(t)),
                "{name}: telemetry host {h}"
            );
        }
    }
    let (_, w, _) = preset_lists("claude-code");
    assert!(!w.iter().any(|p| p == "~/.claude.json"));
}

// @spec CLI-PRE-003
#[test]
fn pre_003_seeds() {
    let p = Platform::host();
    let e = env(&[]);
    let s = seed::seeds_for("claude-code", p, &e);
    assert_eq!(s.dirs, ["~/.claude"]);
    assert_eq!(s.files.len(), 1);
    assert_eq!(s.files[0].path, "~/.claude/.claude.json");
    assert_eq!(
        s.files[0].content,
        SeedContent::CopyOf {
            source: "~/.claude.json",
            fallback: b"{}"
        }
    );
    assert_eq!(seed::seeds_for("codex", p, &e).dirs, ["~/.codex"]);
    assert_eq!(seed::seeds_for("cursor-agent", p, &e).dirs, ["~/.cursor"]);
    assert_eq!(
        seed::seeds_for("rust", p, &e).dirs,
        ["~/.cargo/registry", "~/.cargo/git"]
    );
    assert_eq!(
        seed::seeds_for("node", p, &e).dirs,
        ["~/.npm", "~/.yarn/berry"]
    );
    assert_eq!(
        seed::seeds_for("python", p, &e).dirs,
        ["{cache_home}/pip", "{cache_home}/uv"]
    );
    let go_cache = if cfg!(target_os = "macos") {
        "~/Library/Caches/go-build"
    } else {
        "{cache_home}/go-build"
    };
    assert_eq!(
        seed::seeds_for("go", p, &e).dirs,
        ["~/go/pkg/mod", "~/go/pkg/sumdb", go_cache]
    );
    assert_eq!(
        seed::seeds_for("java", p, &e).dirs,
        ["~/.m2/repository", "~/.gradle/caches", "~/.gradle/wrapper"]
    );
    for n in builtin::PRESET_NAMES
        .iter()
        .filter(|n| **n != "claude-code")
    {
        assert!(seed::seeds_for(n, p, &e).files.is_empty(), "{n}");
    }
    assert_eq!(seed::seeds_for("nope", p, &e), seed::Seeds::default());
}

// @spec CLI-PRE-008
#[test]
fn pre_008_claude_tmpdir_and_traffic() {
    let tmp = Path::new("/state/slots/0/tmp");
    assert_eq!(
        seed::claude_env(tmp),
        vec![
            (
                "CLAUDE_CODE_TMPDIR".to_string(),
                "/state/slots/0/tmp".to_string()
            ),
            (
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
                "1".to_string()
            ),
        ]
    );
}

// @spec CLI-PRE-005
#[test]
fn pre_005_claude_config_dir() {
    let home = Path::new("/home/dev");
    let c = seed::claude_config(home, &env(&[]));
    assert_eq!(
        c.set_env,
        Some(("CLAUDE_CONFIG_DIR".into(), "/home/dev/.claude".into()))
    );
    assert_eq!(c.write_dir, home.join(".claude"));
    let e = env(&[("CLAUDE_CONFIG_DIR", "/home/dev/cc")]);
    let c = seed::claude_config(home, &e);
    assert_eq!(c.set_env, None);
    assert_eq!(c.write_dir, Path::new("/home/dev/cc"));
    assert_eq!(
        seed::seeds_for("claude-code", Platform::host(), &e),
        seed::Seeds::default(),
        "no seeds when set"
    );
}

// @spec CLI-PRE-011
#[test]
fn pre_011_java_keeps_build_secrets_sealed() {
    let (r, w, _) = preset_lists("java");
    for secret in [
        "~/.m2/settings.xml",
        "~/.gradle/gradle.properties",
        "~/.m2",
        "~/.gradle",
    ] {
        assert!(
            !r.iter().chain(w.iter()).any(|g| g == secret),
            "{secret} granted"
        );
    }
}

// @spec CLI-PRE-010
#[test]
fn pre_010_java_home() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    let jdk = home.join("hostedtoolcache/Java/21/x64");
    std::fs::create_dir_all(&jdk).unwrap();
    std::fs::create_dir_all(home.join(".ssh/jdk")).unwrap();
    let j = |v: &str| seed::java_home(&home, &env(&[("JAVA_HOME", v)]), Platform::host());
    assert_eq!(j(jdk.to_str().unwrap()), Some(jdk.clone()));
    assert_eq!(
        seed::java_home(&home, &env(&[]), Platform::host()),
        None,
        "unset"
    );
    assert_eq!(j("relative/jdk"), None, "relative");
    assert_eq!(j(home.join("missing").to_str().unwrap()), None, "missing");
    assert_eq!(j(home.to_str().unwrap()), None, "home itself");
    assert_eq!(
        j(home.join(".ssh/jdk").to_str().unwrap()),
        None,
        "inside a protected path"
    );
    assert_eq!(j(d.path().to_str().unwrap()), None, "an ancestor of home");
}

// @spec CLI-BASE-002
#[test]
fn base_002_gh_config_dir() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    let gh = home.join(".config/gh");
    std::fs::create_dir_all(&gh).unwrap();
    std::fs::write(gh.join("config.yml"), b"git_protocol: ssh\n").unwrap();
    std::fs::write(
        gh.join("hosts.yml"),
        b"github.com:\n    oauth_token: gho_REAL\n",
    )
    .unwrap();

    // Default source: ~/.config/gh. Only config.yml is copied.
    let tmp = d.path().join("tmp1");
    std::fs::create_dir_all(&tmp).unwrap();
    let (k, v) = seed::gh_config(&home, &env(&[]), &tmp);
    assert_eq!(k, "GH_CONFIG_DIR");
    assert_eq!(Path::new(&v), tmp.join("gh"));
    assert_eq!(
        std::fs::read(tmp.join("gh/config.yml")).unwrap(),
        b"git_protocol: ssh\n"
    );
    assert!(
        !tmp.join("gh/hosts.yml").exists(),
        "hosts.yml is never copied"
    );
    assert_eq!(
        std::fs::metadata(tmp.join("gh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // An inherited GH_CONFIG_DIR is the source instead.
    let other = d.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("config.yml"), b"editor: vim\n").unwrap();
    let tmp = d.path().join("tmp2");
    std::fs::create_dir_all(&tmp).unwrap();
    let e = env(&[("GH_CONFIG_DIR", other.to_str().unwrap())]);
    seed::gh_config(&home, &e, &tmp);
    assert_eq!(
        std::fs::read(tmp.join("gh/config.yml")).unwrap(),
        b"editor: vim\n"
    );

    // A symlinked or oversized config.yml isn't copied; the directory still exists.
    let link = d.path().join("link");
    std::fs::create_dir_all(&link).unwrap();
    std::os::unix::fs::symlink(gh.join("hosts.yml"), link.join("config.yml")).unwrap();
    let big = d.path().join("big");
    std::fs::create_dir_all(&big).unwrap();
    std::fs::write(big.join("config.yml"), vec![b'a'; (1 << 20) + 1]).unwrap();
    let none = d.path().join("none");
    for (i, src) in [&link, &big, &none].into_iter().enumerate() {
        let tmp = d.path().join(format!("tmp-x{i}"));
        std::fs::create_dir_all(&tmp).unwrap();
        let e = env(&[("GH_CONFIG_DIR", src.to_str().unwrap())]);
        seed::gh_config(&home, &e, &tmp);
        assert!(tmp.join("gh").is_dir(), "{src:?}");
        assert!(!tmp.join("gh/config.yml").exists(), "{src:?}");
    }
}

// The session makes them on a worker thread (pre-spawn setup, CLI-PERF-002): one call, gh's
// assignment first, then Docker's, then uv's, each directory made.
// @spec CLI-BASE-002, CLI-BASE-003, CLI-BASE-004, CLI-BASE-013
#[test]
fn base_002_003_tool_dirs_together() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir_all(home.join(".config/gh")).unwrap();
    std::fs::write(home.join(".config/gh/config.yml"), b"editor: vim\n").unwrap();
    let tmp = d.path().join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let dirs = seed::tool_dirs(home, env(&[]), tmp.clone());
    let keys: Vec<&str> = dirs.env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "GH_CONFIG_DIR",
            "DOCKER_CONFIG",
            "UV_TOOL_DIR",
            "UV_TOOL_BIN_DIR",
            "TMPPREFIX"
        ]
    );
    assert_eq!(
        dirs.notices,
        Vec::<String>::new(),
        "no Docker config, no notice"
    );
    assert!(tmp.join("cache").is_dir(), "the per-session cache dir");
    assert_eq!(
        std::fs::read(tmp.join("gh/config.yml")).unwrap(),
        b"editor: vim\n"
    );
    for sub in ["gh", "docker", "uv/tools", "uv/bin"] {
        assert!(tmp.join(sub).is_dir(), "{sub}");
    }
}

// ---------------------------------------------------------------------------------------------
// Docker's staged config dir (CLI-BASE-013 to CLI-BASE-019)

struct Dk {
    _d: tempfile::TempDir,
    base: std::path::PathBuf,
    home: std::path::PathBuf,
    src: std::path::PathBuf,
    tmp: std::path::PathBuf,
}

fn dk() -> Dk {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = base.join("home");
    let src = home.join(".docker");
    std::fs::create_dir_all(&src).unwrap();
    let tmp = base.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    Dk {
        _d: d,
        base,
        home,
        src,
        tmp,
    }
}

impl Dk {
    fn stage(&self, e: &EnvSnapshot) -> ((String, String), Option<String>) {
        seed::docker_config(&self.home, e, &self.tmp)
    }
    fn config(&self) -> serde_json::Value {
        let p = self.tmp.join("docker/config.json");
        let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
        serde_json::from_slice(&b).unwrap()
    }
    fn write_config(&self, body: &[u8]) {
        std::fs::write(self.src.join("config.json"), body).unwrap();
    }
    fn plugins(&self) -> String {
        self.src.join("cli-plugins").to_string_lossy().into_owned()
    }
    fn context(&self, id: &str, body: &[u8]) {
        let d = self.src.join("contexts/meta").join(id);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("meta.json"), body).unwrap();
    }
    fn staged_contexts(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.tmp.join("docker/contexts/meta"))
            .map(|rd| {
                rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
    fn staged_context(&self, id: &str) -> serde_json::Value {
        let p = self
            .tmp
            .join("docker/contexts/meta")
            .join(id)
            .join("meta.json");
        serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))).unwrap()
    }
}

fn mode_of(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Every regular file under `dir`, with its bytes.
fn files_under(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                let b = std::fs::read(&p).unwrap_or_default();
                out.push((p, b));
            }
        }
    }
    out.sort();
    out
}

// Every session points Docker at `{tmp}/docker` (0700), overriding an inherited value; the
// source is the inherited DOCKER_CONFIG when absolute, else ~/.docker.
// @spec CLI-BASE-013
#[test]
fn base_013_docker_config_dir() {
    let k = dk();
    k.write_config(br#"{"psFormat":"home"}"#);
    let (var, _) = k.stage(&env(&[]));
    assert_eq!(
        var,
        (
            "DOCKER_CONFIG".to_string(),
            k.tmp.join("docker").to_string_lossy().into_owned()
        )
    );
    assert_eq!(mode_of(&k.tmp.join("docker")), 0o700);
    assert_eq!(k.config()["psFormat"], "home");

    // An absolute inherited DOCKER_CONFIG is the source; the agent still gets the session's.
    let other = k.base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("config.json"), br#"{"psFormat":"other"}"#).unwrap();
    let tmp2 = k.base.join("tmp2");
    std::fs::create_dir_all(&tmp2).unwrap();
    let (var, _) = seed::docker_config(
        &k.home,
        &env(&[("DOCKER_CONFIG", other.to_str().unwrap())]),
        &tmp2,
    );
    assert_eq!(var.1, tmp2.join("docker").to_string_lossy());
    let c: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp2.join("docker/config.json")).unwrap()).unwrap();
    assert_eq!(c["psFormat"], "other");
    assert_eq!(
        c["cliPluginsExtraDirs"],
        serde_json::json!([other.join("cli-plugins").to_string_lossy()])
    );

    // A relative inherited value is ignored: the source is ~/.docker.
    let tmp3 = k.base.join("tmp3");
    std::fs::create_dir_all(&tmp3).unwrap();
    seed::docker_config(&k.home, &env(&[("DOCKER_CONFIG", "rel/docker")]), &tmp3);
    let c: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp3.join("docker/config.json")).unwrap()).unwrap();
    assert_eq!(c["psFormat"], "home");
}

// Only the allowlisted keys, with their expected types, are written; secret-bearing and
// unknown keys never are, and the file is rebuilt, not copied.
// @spec CLI-BASE-014
#[test]
fn base_014_config_allowlist() {
    let k = dk();
    k.write_config(
        br#"{
  "auths": {"https://index.docker.io/v1/": {"auth": "U0VDUkVUX0FVVEg="}},
  "credsStore": "desktop",
  "credHelpers": {"gcr.io": "gcloud"},
  "HttpHeaders": {"X-Auth": "SECRET_HEADER"},
  "proxies": {"default": {"httpProxy": "http://u:SECRET_PW@p:3128"}},
  "plugins": {"x": {"k": "SECRET_PLUGIN"}},
  "unknownKey": "SECRET_UNKNOWN",
  "currentContext": "default",
  "detachKeys": "ctrl-e,e",
  "experimental": "enabled",
  "features": {"buildkit": "true"},
  "aliases": {"builder": "buildx"},
  "cliPluginsExtraDirs": ["/opt/plugins"],
  "psFormat": "table {{.ID}}",
  "imagesFormat": "table {{.Repository}}"
}"#,
    );
    let (_, notice) = k.stage(&env(&[]));
    assert_eq!(notice, None);
    assert_eq!(
        k.config(),
        serde_json::json!({
            "currentContext": "default",
            "detachKeys": "ctrl-e,e",
            "experimental": "enabled",
            "features": {"buildkit": "true"},
            "aliases": {"builder": "buildx"},
            "cliPluginsExtraDirs": ["/opt/plugins", k.plugins()],
            "psFormat": "table {{.ID}}",
            "imagesFormat": "table {{.Repository}}"
        })
    );
    let raw = String::from_utf8(std::fs::read(k.tmp.join("docker/config.json")).unwrap()).unwrap();
    for secret in [
        "SECRET",
        "U0VDUkVU",
        "desktop",
        "gcloud",
        "auths",
        "credsStore",
    ] {
        assert!(!raw.contains(secret), "{secret} leaked: {raw}");
    }
    assert_eq!(mode_of(&k.tmp.join("docker/config.json")), 0o600);

    // Wrong types are dropped key by key.
    let k = dk();
    k.write_config(
        br#"{"currentContext": 5, "detachKeys": ["x"], "experimental": true,
            "features": {"a": 1}, "aliases": "builder", "cliPluginsExtraDirs": "/opt",
            "psFormat": {"a": "b"}, "notAFormatKeyx": "x", "imagesFormat": "ok"}"#,
    );
    k.stage(&env(&[]));
    assert_eq!(
        k.config(),
        serde_json::json!({"cliPluginsExtraDirs": [k.plugins()], "imagesFormat": "ok"})
    );

    // At exactly 1 MiB the file is still read.
    let k = dk();
    let mut body = br#"{"psFormat":"edge"}"#.to_vec();
    body.resize(1 << 20, b' ');
    k.write_config(&body);
    k.stage(&env(&[]));
    assert_eq!(k.config()["psFormat"], "edge");
}

// An unusable source contributes no keys; the staged file is still written with the plugin dir.
// @spec CLI-BASE-014, CLI-BASE-015
#[test]
fn base_014_015_unusable_sources_contribute_nothing() {
    type Setup = Box<dyn Fn(&Dk)>;
    let cases: Vec<(&str, Setup)> = vec![
        ("absent", Box::new(|_| {})),
        (
            "symlink",
            Box::new(|k| {
                std::fs::write(k.base.join("real.json"), br#"{"psFormat":"linked"}"#).unwrap();
                std::os::unix::fs::symlink(k.base.join("real.json"), k.src.join("config.json"))
                    .unwrap();
            }),
        ),
        (
            "over 1 MiB",
            Box::new(|k| {
                let mut b = br#"{"psFormat":"big"}"#.to_vec();
                b.resize((1 << 20) + 1, b' ');
                k.write_config(&b);
            }),
        ),
        (
            "array",
            Box::new(|k| k.write_config(br#"[{"psFormat":"x"}]"#)),
        ),
        ("not JSON", Box::new(|k| k.write_config(b"psFormat = 'x'"))),
    ];
    for (name, setup) in cases {
        let k = dk();
        setup(&k);
        k.stage(&env(&[]));
        assert_eq!(
            k.config(),
            serde_json::json!({"cliPluginsExtraDirs": [k.plugins()]}),
            "{name}"
        );
    }
}

// The plugin dir goes after the developer's extra dirs; a wrong-typed list is replaced.
// @spec CLI-BASE-015
#[test]
fn base_015_plugin_dir_appended() {
    let k = dk();
    k.write_config(br#"{"cliPluginsExtraDirs": ["/a", "/b"]}"#);
    k.stage(&env(&[]));
    assert_eq!(
        k.config()["cliPluginsExtraDirs"],
        serde_json::json!(["/a", "/b", k.plugins()])
    );
    let k = dk();
    k.write_config(br#"{"cliPluginsExtraDirs": ["/a", 3]}"#);
    k.stage(&env(&[]));
    assert_eq!(
        k.config()["cliPluginsExtraDirs"],
        serde_json::json!([k.plugins()])
    );
}

// The summary says why only for a file that's there but unusable; absent or linked is quiet.
// @spec CLI-BASE-016
#[test]
fn base_016_unusable_config_notice() {
    let want = "docker ran without your ~/.docker/config.json: muzzle couldn't read it as a JSON object of at most 1 MiB";
    for body in [&b"[1]"[..], b"garbage", b"\"str\"", b"null"] {
        let k = dk();
        k.write_config(body);
        assert_eq!(
            k.stage(&env(&[])).1.as_deref(),
            Some(want),
            "{:?}",
            String::from_utf8_lossy(body)
        );
    }
    let k = dk();
    let mut b = b"{}".to_vec();
    b.resize((1 << 20) + 1, b' ');
    k.write_config(&b);
    assert_eq!(k.stage(&env(&[])).1.as_deref(), Some(want), "oversized");

    let k = dk();
    assert_eq!(k.stage(&env(&[])).1, None, "absent");
    let k = dk();
    std::fs::write(k.base.join("x.json"), b"garbage").unwrap();
    std::os::unix::fs::symlink(k.base.join("x.json"), k.src.join("config.json")).unwrap();
    assert_eq!(k.stage(&env(&[])).1, None, "symlink");
    let k = dk();
    k.write_config(b"{}");
    assert_eq!(k.stage(&env(&[])).1, None, "usable");

    // A source outside home is named by its absolute path.
    let k = dk();
    let other = k.base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("config.json"), b"garbage").unwrap();
    assert_eq!(
        k.stage(&env(&[("DOCKER_CONFIG", other.to_str().unwrap())]))
            .1,
        Some(format!(
            "docker ran without your {}: muzzle couldn't read it as a JSON object of at most 1 MiB",
            other.join("config.json").display()
        ))
    );

    // tool_dirs hands the notice on.
    let k = dk();
    k.write_config(b"garbage");
    let dirs = seed::tool_dirs(k.home.clone(), env(&[]), k.tmp.clone());
    assert_eq!(dirs.notices, [want]);
}

// Context metadata is rebuilt from its allowlist; unusable or password-carrying contexts are
// skipped.
// @spec CLI-BASE-017
#[test]
fn base_017_contexts_rebuilt() {
    let k = dk();
    k.context(
        "aaa",
        br#"{"Name":"desktop-linux",
            "Metadata":{"Description":"Docker Desktop","AdditionalFields":{"s":"SECRET_AF"},"Other":"x"},
            "Endpoints":{"docker":{"Host":"unix:///h/.docker/run/docker.sock","SkipTLSVerify":false,"Extra":"y"},
                         "kubernetes":{"KubeconfigFile":"/k"}},
            "Top":"z"}"#,
    );
    k.context(
        "bbb",
        br#"{"Name":"remote","Endpoints":{"docker":{"Host":"tcp://u:pw@10.0.0.1:2376"}}}"#,
    );
    k.context(
        "bbc",
        br#"{"Name":"remote2","Metadata":{"Description":7},"Endpoints":{"docker":{"Host":"ssh://u@host","SkipTLSVerify":"no"}}}"#,
    );
    k.context("ccc", br#"{"Name":7}"#);
    k.context("ddd", b"garbage");
    k.context("ddx", br#"["Name"]"#);
    let eee = k.src.join("contexts/meta/eee");
    std::fs::create_dir_all(&eee).unwrap();
    std::os::unix::fs::symlink(
        k.src.join("contexts/meta/aaa/meta.json"),
        eee.join("meta.json"),
    )
    .unwrap();
    let mut big = br#"{"Name":"big"}"#.to_vec();
    big.resize((64 << 10) + 1, b' ');
    k.context("fff", &big);
    let mut edge = br#"{"Name":"edge"}"#.to_vec();
    edge.resize(64 << 10, b' ');
    k.context("ggg", &edge);
    k.stage(&env(&[]));

    assert_eq!(k.staged_contexts(), ["aaa", "bbc", "ggg"]);
    assert_eq!(
        k.staged_context("aaa"),
        serde_json::json!({
            "Name": "desktop-linux",
            "Metadata": {"Description": "Docker Desktop"},
            "Endpoints": {"docker": {"Host": "unix:///h/.docker/run/docker.sock", "SkipTLSVerify": false}}
        })
    );
    assert_eq!(
        k.staged_context("bbc"),
        serde_json::json!({"Name": "remote2", "Endpoints": {"docker": {"Host": "ssh://u@host"}}})
    );
    assert_eq!(k.staged_context("ggg"), serde_json::json!({"Name": "edge"}));
    assert_eq!(
        mode_of(&k.tmp.join("docker/contexts/meta/aaa/meta.json")),
        0o600
    );
}

// At most 64 contexts, the first in byte order of their directory names.
// @spec CLI-BASE-017
#[test]
fn base_017_contexts_capped() {
    let k = dk();
    for i in 0..65 {
        k.context(
            &format!("c{i:02}"),
            format!(r#"{{"Name":"n{i:02}"}}"#).as_bytes(),
        );
    }
    k.context("B", br#"{"Name":"upper"}"#);
    k.stage(&env(&[]));
    let mut want: Vec<String> = vec!["B".into()];
    want.extend((0..63).map(|i| format!("c{i:02}")));
    assert_eq!(k.staged_contexts(), want);
}

// contexts/tls is never read or copied, even when it can't be read at all.
// @spec CLI-BASE-018
#[test]
fn base_018_tls_never_copied() {
    let k = dk();
    k.context("aaa", br#"{"Name":"desktop-linux"}"#);
    let tls = k.src.join("contexts/tls/aaa/docker");
    std::fs::create_dir_all(&tls).unwrap();
    for f in ["ca.pem", "cert.pem", "key.pem"] {
        std::fs::write(tls.join(f), b"KEYMATERIAL").unwrap();
    }
    let tls_root = k.src.join("contexts/tls");
    std::fs::set_permissions(&tls_root, std::fs::Permissions::from_mode(0o000)).unwrap();
    k.stage(&env(&[]));
    std::fs::set_permissions(&tls_root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(k.staged_contexts(), ["aaa"]);
    let files = files_under(&k.tmp.join("docker"));
    assert!(!files.is_empty());
    for (p, b) in files {
        assert!(
            !p.components().any(|c| c.as_os_str() == "tls"),
            "{p:?} is a tls path"
        );
        assert!(
            !String::from_utf8_lossy(&b).contains("KEYMATERIAL"),
            "{p:?} holds key material"
        );
    }
}

// currentContext stays only when its context was staged (or is Docker's built-in default).
// @spec CLI-BASE-019
#[test]
fn base_019_current_context() {
    let cur = |current: &str, ctx: &[(&str, &[u8])]| -> serde_json::Value {
        let k = dk();
        k.write_config(format!(r#"{{"currentContext":"{current}"}}"#).as_bytes());
        for (id, body) in ctx {
            k.context(id, body);
        }
        k.stage(&env(&[]));
        k.config()["currentContext"].clone()
    };
    let dl: (&str, &[u8]) = ("aaa", br#"{"Name":"desktop-linux"}"#);
    assert_eq!(cur("desktop-linux", &[dl]), "desktop-linux");
    assert_eq!(
        cur(
            "remote",
            &[(
                "bbb",
                br#"{"Name":"remote","Endpoints":{"docker":{"Host":"tcp://u:pw@h:2376"}}}"#
            )]
        ),
        serde_json::Value::Null,
        "its context was skipped"
    );
    assert_eq!(
        cur("gone", &[dl]),
        serde_json::Value::Null,
        "no such context"
    );
    assert_eq!(cur("default", &[]), "default");
    // A context past the cap isn't staged, so it can't stay current.
    let k = dk();
    k.write_config(br#"{"currentContext":"n64"}"#);
    for i in 0..65 {
        k.context(
            &format!("c{i:02}"),
            format!(r#"{{"Name":"n{i:02}"}}"#).as_bytes(),
        );
    }
    k.stage(&env(&[]));
    assert_eq!(k.config()["currentContext"], serde_json::Value::Null);
}

// ---------------------------------------------------------------------------------------------
// Credential-bearing config files (CRED-CFG)

/// A home holding every secret-bearing file the stagers read beside.
fn dirty_home(base: &Path) -> std::path::PathBuf {
    let home = base.join("home");
    let gh = home.join(".config/gh");
    std::fs::create_dir_all(&gh).unwrap();
    std::fs::write(gh.join("config.yml"), b"editor: vim\n").unwrap();
    std::fs::write(
        gh.join("hosts.yml"),
        b"github.com:\n  oauth_token: SECRET_GH\n",
    )
    .unwrap();
    let cargo = home.join(".cargo");
    std::fs::create_dir_all(&cargo).unwrap();
    std::fs::write(cargo.join("config.toml"), b"[build]\njobs = 2\n").unwrap();
    std::fs::write(
        cargo.join("credentials.toml"),
        b"[registry]\ntoken = \"SECRET_CARGO\"\n",
    )
    .unwrap();
    std::fs::write(cargo.join("credentials"), b"SECRET_CARGO_OLD").unwrap();
    let docker = home.join(".docker");
    std::fs::create_dir_all(docker.join("contexts/meta/aaa")).unwrap();
    std::fs::create_dir_all(docker.join("contexts/tls/aaa/docker")).unwrap();
    std::fs::write(
        docker.join("config.json"),
        br#"{"auths":{"r":{"auth":"SECRET_DOCKER"}},"credsStore":"SECRET_STORE",
            "credHelpers":{"r":"SECRET_HELPER"},"HttpHeaders":{"h":"SECRET_HDR"},
            "proxies":{"default":{"httpProxy":"http://u:SECRET_PROXY@p"}},"psFormat":"x"}"#,
    )
    .unwrap();
    std::fs::write(
        docker.join("contexts/meta/aaa/meta.json"),
        br#"{"Name":"c","Metadata":{"AdditionalFields":{"k":"SECRET_AF"}}}"#,
    )
    .unwrap();
    std::fs::write(
        docker.join("contexts/tls/aaa/docker/key.pem"),
        b"SECRET_KEY",
    )
    .unwrap();
    home
}

// No staged session config holds a secret-bearing key or file.
// @spec CRED-CFG-002
#[test]
fn cred_cfg_002_no_secrets_in_staged_configs() {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = dirty_home(&base);
    let tmp = base.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let dirs = seed::tool_dirs(home.clone(), env(&[]), tmp.clone());
    assert!(
        dirs.env.iter().any(|(k, _)| k == "DOCKER_CONFIG"),
        "Docker is staged: {:?}",
        dirs.env
    );
    assert_eq!(
        seed::cargo_home(&home, &home.join(".cargo"), &tmp.join("cache/cargo")),
        None
    );
    let files = files_under(&tmp);
    let names: Vec<String> = files
        .iter()
        .map(|(p, _)| p.strip_prefix(&tmp).unwrap().display().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "cache/cargo/config.toml",
            "docker/config.json",
            "docker/contexts/meta/aaa/meta.json",
            "gh/config.yml"
        ]
    );
    for (p, b) in &files {
        let t = String::from_utf8_lossy(b);
        assert!(!t.contains("SECRET"), "{p:?}: {t}");
    }
    let c: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp.join("docker/config.json")).unwrap()).unwrap();
    for key in [
        "auths",
        "credsStore",
        "credHelpers",
        "HttpHeaders",
        "proxies",
    ] {
        assert!(c.get(key).is_none(), "{key}: {c}");
    }
}

// Staging reads the developer's files and writes only under {tmp}: the sources are unchanged.
// @spec CRED-CFG-001
#[test]
fn cred_cfg_001_sources_untouched_writes_under_tmp() {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = dirty_home(&base);
    let tmp = base.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let snapshot = |root: &Path| -> Vec<(std::path::PathBuf, Vec<u8>, u32, i64)> {
        files_under(root)
            .into_iter()
            .map(|(p, b)| {
                let m = std::fs::metadata(&p).unwrap();
                (p, b, m.permissions().mode(), m.mtime())
            })
            .collect()
    };
    let before = snapshot(&base);
    seed::tool_dirs(home.clone(), env(&[]), tmp.clone());
    seed::cargo_home(&home, &home.join(".cargo"), &tmp.join("cache/cargo"));
    let after = snapshot(&base);
    let (old, new): (Vec<_>, Vec<_>) = after.into_iter().partition(|f| !f.0.starts_with(&tmp));
    assert_eq!(old, before, "nothing outside {{tmp}} changed");
    assert!(
        new.iter().any(|f| f.0.ends_with("docker/config.json")),
        "Docker's copy is under {{tmp}}: {:?}",
        new.iter().map(|f| &f.0).collect::<Vec<_>>()
    );
}

// @spec CLI-BASE-003
#[test]
fn base_003_uv_tool_dirs() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let env = seed::uv_tool_dirs(d.path());
    assert_eq!(
        env,
        vec![
            (
                "UV_TOOL_DIR".to_string(),
                d.path().join("uv/tools").to_string_lossy().into_owned()
            ),
            (
                "UV_TOOL_BIN_DIR".to_string(),
                d.path().join("uv/bin").to_string_lossy().into_owned()
            ),
        ]
    );
    for sub in ["uv", "uv/tools", "uv/bin"] {
        let m = std::fs::metadata(d.path().join(sub)).unwrap();
        assert!(m.is_dir(), "{sub}");
        assert_eq!(m.permissions().mode() & 0o777, 0o700, "{sub}");
    }
}

// @spec CLI-RUN-008
#[test]
fn run_008_random_source_fails_loudly() {
    use muzzle_cli::random::{nonce_from, sigil_from};
    let broken = |_: &mut [u8]| Err("no entropy".to_string());
    assert!(sigil_from(broken).unwrap_err().contains("no entropy"));
    assert!(nonce_from(broken).unwrap_err().contains("no entropy"));
    let s = sigil_from(|b: &mut [u8]| {
        b.fill(7);
        Ok(())
    })
    .unwrap();
    assert_eq!(s.len(), 4);
    assert!(
        s.chars()
            .all(|c| "ABCDEFGHJKMNPQRSTVWXYZ23456789".contains(c))
    );
    let n = nonce_from(|b: &mut [u8]| {
        b.fill(0xab);
        Ok(())
    })
    .unwrap();
    assert_eq!(n, "ab".repeat(16));
}

// @spec CLI-SEED-001
#[test]
fn seed_001_create() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path();
    std::fs::write(home.join(".claude.json"), b"{\"a\":1}").unwrap();
    let seeds = seed::seeds_for("claude-code", Platform::host(), &env(&[]));
    let made = seed::create(&locs(home), &seeds, Platform::host()).unwrap();
    assert_eq!(
        made,
        [home.join(".claude"), home.join(".claude/.claude.json")]
    );
    assert_eq!(
        std::fs::metadata(home.join(".claude"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let f = home.join(".claude/.claude.json");
    assert_eq!(
        std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read(&f).unwrap(),
        b"{\"a\":1}",
        "a copy of ~/.claude.json"
    );
    // Existing files are never modified.
    std::fs::write(&f, b"changed").unwrap();
    let ino = std::fs::metadata(&f).unwrap().ino();
    assert!(
        seed::create(&locs(home), &seeds, Platform::host())
            .unwrap()
            .is_empty()
    );
    assert_eq!(std::fs::read(&f).unwrap(), b"changed");
    assert_eq!(std::fs::metadata(&f).unwrap().ino(), ino);

    // Fallback content; missing parents under home; no symlink following.
    let d = tempfile::tempdir().unwrap();
    let home = d.path();
    seed::create(&locs(home), &seeds, Platform::host()).unwrap();
    assert_eq!(
        std::fs::read(home.join(".claude/.claude.json")).unwrap(),
        b"{}"
    );
    let made = seed::create(
        &locs(home),
        &seed::seeds_for("python", Platform::host(), &env(&[])),
        Platform::host(),
    )
    .unwrap();
    assert!(
        made.contains(&home.join(".cache")) && made.contains(&home.join(".cache/pip")),
        "{made:?}"
    );
    assert_eq!(
        std::fs::metadata(home.join(".cache"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let d = tempfile::tempdir().unwrap();
    let home = d.path();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), home.join(".npm")).unwrap();
    let _ = seed::create(
        &locs(home),
        &seed::seeds_for("node", Platform::host(), &env(&[])),
        Platform::host(),
    );
    assert_eq!(
        std::fs::read_dir(elsewhere.path()).unwrap().count(),
        0,
        "nothing created through a symlink"
    );
    // A symlinked copy source is not followed.
    let d = tempfile::tempdir().unwrap();
    let home = d.path();
    let secret = elsewhere.path().join("secret");
    std::fs::write(&secret, b"TOKEN").unwrap();
    std::os::unix::fs::symlink(&secret, home.join(".claude.json")).unwrap();
    let _ = seed::create(&locs(home), &seeds, Platform::host());
    let copied = std::fs::read(home.join(".claude/.claude.json")).unwrap_or_default();
    assert_ne!(copied, b"TOKEN");
}

// @spec CLI-SEED-002
#[test]
fn seed_002_validate() {
    let home = Path::new("/home/dev");
    let p = Platform::host();
    assert_eq!(
        seed::validate("~/.codex", &locs(home), p).unwrap(),
        home.join(".codex")
    );
    for bad in [
        "/etc/x",
        "~/../x",
        "~/.ssh/x",
        "~/.cargo/bin",
        "~/.bashrc",
        "~/.config/muzzle/x",
        "relative",
        "{cache_home}",
        "{cache_home}/muzzle/x",
        "{bogus}/x",
    ] {
        assert!(seed::validate(bad, &locs(home), p).is_err(), "{bad}");
    }
    // The XDG cache and data homes, wherever they are.
    let l = Locations::resolve(
        home,
        &env(&[
            ("XDG_CACHE_HOME", "/xdg/cache"),
            ("XDG_DATA_HOME", "/xdg/data"),
        ]),
    );
    assert_eq!(
        seed::validate("{cache_home}/uv", &l, p).unwrap(),
        Path::new("/xdg/cache/uv")
    );
    assert_eq!(
        seed::validate("{data_home}/pnpm", &l, p).unwrap(),
        Path::new("/xdg/data/pnpm")
    );
    assert!(seed::validate("{cache_home}/muzzle", &l, p).is_err());
}

// Seeds under an XDG cache home outside home: created inside it when it exists, skipped when
// it doesn't (a grant on a missing path is inert anyway).
// @spec CLI-SEED-001, CLI-SEED-002
#[test]
fn seed_001_002_xdg_cache_home_outside_home() {
    let h = tempfile::tempdir().unwrap();
    let c = tempfile::tempdir().unwrap();
    let l = Locations::resolve(
        h.path(),
        &env(&[("XDG_CACHE_HOME", c.path().to_str().unwrap())]),
    );
    let seeds = seed::seeds_for("python", Platform::host(), &env(&[]));
    let made = seed::create(&l, &seeds, Platform::host()).unwrap();
    assert_eq!(made, [c.path().join("pip"), c.path().join("uv")]);
    assert_eq!(
        std::fs::metadata(c.path().join("uv"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!h.path().join(".cache").exists());
    let l = Locations::resolve(
        h.path(),
        &env(&[("XDG_CACHE_HOME", c.path().join("missing").to_str().unwrap())]),
    );
    assert!(
        seed::create(&l, &seeds, Platform::host())
            .unwrap()
            .is_empty()
    );
    assert!(!c.path().join("missing").exists());
}

// @spec CLI-SEED-003
#[test]
fn seed_003_only_applied_presets() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Seeder {
        home: d.path().to_path_buf(),
        platform: Platform::host(),
        env: env(&[]),
        created: vec![],
        errors: vec![],
    };
    s.seed(&["codex".to_string()]);
    assert!(d.path().join(".codex").is_dir());
    assert!(!d.path().join(".claude").exists() && !d.path().join(".npm").exists());
    assert_eq!(s.created, [d.path().join(".codex")]);
}

// ---------------------------------------------------------------------------------------------
// Performance

// @spec CLI-PERF-001
#[test]
fn perf_001_cli_share() {
    let argv = a(&["run", "--non-interactive", "--", "claude", "-p", "hi"]);
    let e = env(&[("PATH", "/usr/bin:/bin"), ("HOME", "/home/dev")]);
    let mut samples = Vec::with_capacity(2000);
    for _ in 0..2000 {
        let t = std::time::Instant::now();
        let Cmd::Run(r) = args::parse(&argv).unwrap() else {
            panic!()
        };
        assert!(nest::session_id(&e).is_none());
        let h = hint::preset_hint(&r.command, r.preset.as_deref(), None).unwrap();
        let mut i = info(false);
        i.presets = h.into_iter().collect();
        std::hint::black_box(output::startup_line(&i, r.quiet));
        samples.push(t.elapsed());
    }
    samples.sort();
    let p50 = samples[samples.len() / 2];
    println!("CLI share p50: {p50:?}");
    assert!(p50 <= Duration::from_micros(50) * relax(), "p50 {p50:?}");
}

/// CI's hosted runners and kernel VMs aren't the reference hardware: `MUZZLE_PERF_RELAX=N`
/// multiplies the budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

// zsh's heredoc files go to the session's temp dir.
// @spec CLI-BASE-004
#[test]
fn base_004_tmpprefix() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(
        seed::zsh_env(d.path()),
        (
            "TMPPREFIX".to_string(),
            d.path().join("zsh").to_string_lossy().into_owned()
        )
    );
}

// Each cache without a write grant on its real location goes to the session; XDG_CACHE_HOME
// only when nothing inside {cache_home} is granted.
// @spec CLI-BASE-005, CLI-BASE-006
#[test]
fn base_005_006_per_session_caches() {
    use std::path::PathBuf;
    let home = Path::new("/h");
    let cache = Path::new("/h/.cache");
    let data = Path::new("/h/.local/share");
    let tmp = Path::new("/t");
    let keys_env = |platform: Platform, write: &[&str], e: &EnvSnapshot| -> Vec<(String, String)> {
        let w: Vec<PathBuf> = write.iter().map(PathBuf::from).collect();
        seed::cache_env(platform, home, cache, data, tmp, &w, e, true)
    };
    let keys = |platform: Platform, write: &[&str]| keys_env(platform, write, &env(&[]));
    let names =
        |v: &[(String, String)]| -> Vec<String> { v.iter().map(|(k, _)| k.clone()).collect() };

    // Nothing granted: every cache moves.
    let all = keys(Platform::MacOs, &["/proj", "/t"]);
    assert_eq!(
        all,
        [
            ("UV_CACHE_DIR", "/t/cache/uv"),
            ("PIP_CACHE_DIR", "/t/cache/pip"),
            ("npm_config_cache", "/t/cache/npm"),
            ("YARN_GLOBAL_FOLDER", "/t/cache/yarn-berry"),
            ("YARN_CACHE_FOLDER", "/t/cache/yarn"),
            ("PNPM_HOME", "/t/cache/pnpm"),
            ("pnpm_config_store_dir", "/t/cache/pnpm/store"),
            ("BUN_INSTALL_CACHE_DIR", "/t/cache/bun"),
            ("DENO_DIR", "/t/cache/deno"),
            ("GOPATH", "/t/go"),
            ("GOMODCACHE", "/t/go/pkg/mod"),
            ("GOCACHE", "/t/cache/go-build"),
            ("GRADLE_USER_HOME", "/t/cache/gradle"),
            ("MAVEN_USER_HOME", "/t/cache/m2"),
            ("MAVEN_OPTS", "-Dmaven.repo.local=/t/cache/m2/repository"),
            ("CARGO_HOME", "/t/cache/cargo"),
            ("XDG_CACHE_HOME", "/t/cache/xdg"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
    );
    // Linux: Yarn 1 follows XDG, so it has no row of its own.
    let linux_all = [
        "UV_CACHE_DIR",
        "PIP_CACHE_DIR",
        "npm_config_cache",
        "YARN_GLOBAL_FOLDER",
        "PNPM_HOME",
        "pnpm_config_store_dir",
        "BUN_INSTALL_CACHE_DIR",
        "DENO_DIR",
        "GOPATH",
        "GOMODCACHE",
        "GOCACHE",
        "GRADLE_USER_HOME",
        "MAVEN_USER_HOME",
        "MAVEN_OPTS",
        "CARGO_HOME",
        "XDG_CACHE_HOME",
    ];
    assert_eq!(names(&keys(Platform::Linux, &[])), linux_all);
    let without = |drop: &[&str]| -> Vec<String> {
        linux_all
            .iter()
            .filter(|k| !drop.contains(k))
            .map(|k| k.to_string())
            .collect()
    };

    // The python preset on Linux: uv's and pip's real caches stay, and so does XDG_CACHE_HOME.
    assert_eq!(
        names(&keys(Platform::Linux, &["/h/.cache/uv", "/h/.cache/pip"])),
        without(&["UV_CACHE_DIR", "PIP_CACHE_DIR", "XDG_CACHE_HOME"])
    );
    // On macOS pip's real cache is ~/Library/Caches/pip, which that grant doesn't cover.
    assert!(
        names(&keys(Platform::MacOs, &["/h/.cache/uv", "/h/.cache/pip"]))
            .contains(&"PIP_CACHE_DIR".to_string())
    );
    assert!(
        names(&keys(Platform::MacOs, &["/h/Library/Caches/pip"]))
            .iter()
            .all(|k| k != "PIP_CACHE_DIR")
    );
    // The node preset.
    assert_eq!(
        names(&keys(
            Platform::Linux,
            &[
                "/h/.npm",
                "/h/.cache/yarn",
                "/h/.yarn/berry",
                "/h/.local/share/pnpm"
            ]
        )),
        without(&[
            "npm_config_cache",
            "YARN_GLOBAL_FOLDER",
            "PNPM_HOME",
            "pnpm_config_store_dir",
            "XDG_CACHE_HOME"
        ])
    );
    // macOS: pnpm's store is under ~/Library/pnpm, Yarn 1's and Deno's under ~/Library/Caches.
    let mac = names(&keys(
        Platform::MacOs,
        &[
            "/h/Library/pnpm",
            "/h/Library/Caches/Yarn",
            "/h/Library/Caches/deno",
        ],
    ));
    for k in [
        "PNPM_HOME",
        "pnpm_config_store_dir",
        "YARN_CACHE_FOLDER",
        "DENO_DIR",
    ] {
        assert!(!mac.contains(&k.to_string()), "{k}: {mac:?}");
    }
    // The go preset, on both platforms.
    assert_eq!(
        names(&keys(
            Platform::Linux,
            &["/h/go/pkg/mod", "/h/go/pkg/sumdb", "/h/.cache/go-build"]
        )),
        without(&["GOPATH", "GOMODCACHE", "GOCACHE", "XDG_CACHE_HOME"])
    );
    let mac = names(&keys(
        Platform::MacOs,
        &[
            "/h/go/pkg/mod",
            "/h/go/pkg/sumdb",
            "/h/Library/Caches/go-build",
        ],
    ));
    for k in ["GOPATH", "GOMODCACHE", "GOCACHE"] {
        assert!(!mac.contains(&k.to_string()), "{k}: {mac:?}");
    }
    // The java preset: Gradle and the Maven repository keep their real homes; the Maven
    // wrapper's home isn't granted, so it moves (CLI-BASE-012).
    assert_eq!(
        names(&keys(
            Platform::Linux,
            &[
                "/h/.m2/repository",
                "/h/.gradle/caches",
                "/h/.gradle/wrapper"
            ]
        )),
        without(&["GRADLE_USER_HOME", "MAVEN_OPTS"])
    );
    // The rust preset.
    assert_eq!(
        names(&keys(
            Platform::Linux,
            &["/h/.cargo/registry", "/h/.cargo/git"]
        )),
        without(&["CARGO_HOME"])
    );
    // Inherited homes decide the real locations.
    let e = env(&[
        ("GOPATH", "/g:/g2"),
        ("GRADLE_USER_HOME", "/gh"),
        ("CARGO_HOME", "/ch"),
    ]);
    assert_eq!(
        names(&keys_env(
            Platform::Linux,
            &["/g/pkg/mod", "/gh/caches", "/ch/registry"],
            &e
        )),
        without(&["GOPATH", "GOMODCACHE", "GRADLE_USER_HOME", "CARGO_HOME"])
    );
    // A ~/go grant doesn't cover a GOPATH elsewhere.
    assert!(names(&keys_env(Platform::Linux, &["/h/go/pkg/mod"], &e)).contains(&"GOPATH".into()));
    // GOMODCACHE, when inherited, is the module cache's real location.
    let e = env(&[("GOMODCACHE", "/mc")]);
    assert!(!names(&keys_env(Platform::Linux, &["/mc"], &e)).contains(&"GOMODCACHE".into()));
    // A grant on an ancestor covers everything.
    assert!(keys(Platform::Linux, &["/h"]).is_empty());
    // A sibling with a common prefix isn't a grant.
    assert_eq!(
        names(&keys(Platform::Linux, &["/h/.npmrc", "/h/.cache-old"])).len(),
        linux_all.len()
    );
}

// pnpm's store moves through PNPM_HOME and pnpm_config_store_dir; npm_config_store_dir (which
// npm warns about) is set only when {project} and {tmp} are on different devices.
// @spec CLI-BASE-020
#[test]
fn base_020_pnpm_store_without_npm_warning() {
    let pnpm = |platform: Platform, same: bool, write: &[&str]| -> Vec<(String, String)> {
        let w: Vec<std::path::PathBuf> = write.iter().map(std::path::PathBuf::from).collect();
        seed::cache_env(
            platform,
            Path::new("/h"),
            Path::new("/h/.cache"),
            Path::new("/h/.local/share"),
            Path::new("/t"),
            &w,
            &env(&[]),
            same,
        )
        .into_iter()
        .filter(|(k, _)| k.to_ascii_lowercase().contains("store_dir") || k == "PNPM_HOME")
        .collect()
    };
    let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
    for platform in [Platform::Linux, Platform::MacOs] {
        assert_eq!(
            pnpm(platform, true, &[]),
            [
                pair("PNPM_HOME", "/t/cache/pnpm"),
                pair("pnpm_config_store_dir", "/t/cache/pnpm/store")
            ],
            "{platform:?}, same device"
        );
        assert_eq!(
            pnpm(platform, false, &[]),
            [
                pair("PNPM_HOME", "/t/cache/pnpm"),
                pair("pnpm_config_store_dir", "/t/cache/pnpm/store"),
                pair("npm_config_store_dir", "/t/cache/pnpm/store")
            ],
            "{platform:?}, across devices"
        );
    }
    // A granted store isn't redirected, on either device layout.
    for same in [true, false] {
        assert_eq!(pnpm(Platform::Linux, same, &["/h/.local/share/pnpm"]), []);
        assert_eq!(pnpm(Platform::MacOs, same, &["/h/Library/pnpm/store"]), []);
    }
}

// The inherited store-dir variables, in any case, are removed when the store moves.
// @spec CLI-BASE-020
#[test]
fn base_020_inherited_store_dirs_removed() {
    let e = env(&[
        ("npm_config_store_dir", "/real/store"),
        ("NPM_CONFIG_STORE_DIR", "/real/store"),
        ("Pnpm_Config_Store_Dir", "/real/store"),
        ("pnpm_config_store_dir", "/real/store"),
        ("npm_config_cache", "/real/npm"),
        ("PNPM_HOME", "/real/pnpm"),
    ]);
    let strip = |caches: &[(&str, &str)]| -> Vec<String> {
        let c: Vec<(String, String)> = caches
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut v: Vec<String> = seed::store_dir_strip(&c, &e)
            .into_iter()
            .map(|k| k.into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let moved = [
        ("PNPM_HOME", "/t/cache/pnpm"),
        ("pnpm_config_store_dir", "/t/cache/pnpm/store"),
    ];
    // Same device: every variant goes except the one muzzle sets.
    assert_eq!(
        strip(&moved),
        [
            "NPM_CONFIG_STORE_DIR",
            "Pnpm_Config_Store_Dir",
            "npm_config_store_dir"
        ]
    );
    // Across devices muzzle sets npm_config_store_dir too, so only the other variants go.
    let mut across = moved.to_vec();
    across.push(("npm_config_store_dir", "/t/cache/pnpm/store"));
    assert_eq!(
        strip(&across),
        ["NPM_CONFIG_STORE_DIR", "Pnpm_Config_Store_Dir"]
    );
    // Not redirected (a granted store): nothing is removed.
    assert_eq!(
        strip(&[("npm_config_cache", "/t/cache/npm")]),
        Vec::<String>::new()
    );
}

// Devices are compared by st_dev.
// @spec CLI-BASE-020
#[test]
fn base_020_same_device() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b/c");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    assert!(seed::same_device(&a, &b));
    assert_ne!(
        std::fs::metadata("/dev").unwrap().dev(),
        std::fs::metadata(&a).unwrap().dev(),
        "fixture: /dev is its own file system"
    );
    assert!(!seed::same_device(&a, Path::new("/dev")));
}

// The pnpm store's real location follows an inherited absolute PNPM_HOME.
// @spec CLI-BASE-021
#[test]
fn base_021_pnpm_real_location() {
    let moved = |platform: Platform, write: &[&str], e: &[(&str, &str)]| -> bool {
        let w: Vec<std::path::PathBuf> = write.iter().map(std::path::PathBuf::from).collect();
        seed::cache_env(
            platform,
            Path::new("/h"),
            Path::new("/h/.cache"),
            Path::new("/h/.local/share"),
            Path::new("/t"),
            &w,
            &env(e),
            true,
        )
        .iter()
        .any(|(k, _)| k == "PNPM_HOME")
    };
    for p in [Platform::Linux, Platform::MacOs] {
        assert!(!moved(p, &["/ph/store"], &[("PNPM_HOME", "/ph")]), "{p:?}");
        assert!(!moved(p, &["/ph"], &[("PNPM_HOME", "/ph")]), "{p:?}");
        assert!(
            moved(
                p,
                &["/h/Library/pnpm", "/h/.local/share/pnpm"],
                &[("PNPM_HOME", "/ph")]
            ),
            "{p:?}: the default store isn't the real one"
        );
        assert!(moved(p, &["/ph/other"], &[("PNPM_HOME", "/ph")]), "{p:?}");
    }
    // A relative PNPM_HOME is ignored.
    assert!(!moved(
        Platform::Linux,
        &["/h/.local/share/pnpm/store"],
        &[("PNPM_HOME", "ph")]
    ));
    assert!(!moved(
        Platform::MacOs,
        &["/h/Library/pnpm/store"],
        &[("PNPM_HOME", "ph")]
    ));
}

// MAVEN_OPTS keeps the developer's options: the repository option is appended.
// @spec CLI-BASE-007
#[test]
fn base_007_maven_opts_appended() {
    let w: Vec<std::path::PathBuf> = vec![];
    let get = |e: &EnvSnapshot| -> Option<String> {
        seed::cache_env(
            Platform::Linux,
            Path::new("/h"),
            Path::new("/h/.cache"),
            Path::new("/h/.local/share"),
            Path::new("/t"),
            &w,
            e,
            true,
        )
        .into_iter()
        .find(|(k, _)| k == "MAVEN_OPTS")
        .map(|(_, v)| v)
    };
    assert_eq!(
        get(&env(&[("MAVEN_OPTS", "-Xmx2g -Dfoo=bar")])).as_deref(),
        Some("-Xmx2g -Dfoo=bar -Dmaven.repo.local=/t/cache/m2/repository")
    );
    assert_eq!(
        get(&env(&[])).as_deref(),
        Some("-Dmaven.repo.local=/t/cache/m2/repository")
    );
    assert_eq!(
        get(&env(&[("MAVEN_OPTS", "")])).as_deref(),
        Some("-Dmaven.repo.local=/t/cache/m2/repository")
    );
}

// The session's Cargo home gets the developer's config.toml unless it carries a registry token;
// credentials are never copied.
// @spec CLI-BASE-008
#[test]
fn base_008_cargo_config_copied_without_tokens() {
    let d = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(d.path()).unwrap();
    let real = home.join(".cargo");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(
        real.join("credentials.toml"),
        "[registry]\ntoken = \"secret\"\n",
    )
    .unwrap();
    let session = |n: &str| home.join(format!("s{n}"));

    // A plain config is copied.
    let cfg = "[build]\njobs = 4\n[target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n";
    std::fs::write(real.join("config.toml"), cfg).unwrap();
    assert_eq!(seed::cargo_home(&home, &real, &session("1")), None);
    assert_eq!(
        std::fs::read_to_string(session("1").join("config.toml")).unwrap(),
        cfg
    );
    assert!(!session("1").join("credentials.toml").exists());
    let mode = std::fs::metadata(session("1"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);

    // A token anywhere, or a credential provider: not copied, and the summary says why.
    for bad in [
        "[registries.corp]\nindex = \"sparse+https://x\"\ntoken = \"t\"\n",
        "[registry]\ntoken = \"t\"\n",
        "[registry]\ncredential-provider = \"cargo:token\"\n",
        "[registries]\ncorp = { index = \"x\", credential-provider = [\"a\"] }\n",
        "not = [valid toml\n",
    ] {
        std::fs::write(real.join("config.toml"), bad).unwrap();
        let s = session("2");
        let _ = std::fs::remove_dir_all(&s);
        assert_eq!(
            seed::cargo_home(&home, &real, &s).as_deref(),
            Some("cargo ran without your ~/.cargo/config.toml: it holds a registry token"),
            "{bad}"
        );
        assert!(!s.join("config.toml").exists(), "{bad}");
        assert!(s.is_dir());
    }

    // The legacy name `config` when there's no config.toml.
    std::fs::remove_file(real.join("config.toml")).unwrap();
    std::fs::write(real.join("config"), cfg).unwrap();
    assert_eq!(seed::cargo_home(&home, &real, &session("3")), None);
    assert_eq!(
        std::fs::read_to_string(session("3").join("config")).unwrap(),
        cfg
    );

    // A link or an oversized file is skipped quietly.
    std::fs::remove_file(real.join("config")).unwrap();
    std::fs::write(home.join("elsewhere.toml"), cfg).unwrap();
    std::os::unix::fs::symlink(home.join("elsewhere.toml"), real.join("config.toml")).unwrap();
    assert_eq!(seed::cargo_home(&home, &real, &session("4")), None);
    assert!(!session("4").join("config.toml").exists());
    std::fs::remove_file(real.join("config.toml")).unwrap();
    std::fs::write(real.join("config.toml"), vec![b'#'; (1 << 20) + 1]).unwrap();
    assert_eq!(seed::cargo_home(&home, &real, &session("5")), None);
    assert!(!session("5").join("config.toml").exists());

    // No config at all: an empty Cargo home.
    std::fs::remove_file(real.join("config.toml")).unwrap();
    assert_eq!(seed::cargo_home(&home, &real, &session("6")), None);
    assert_eq!(std::fs::read_dir(session("6")).unwrap().count(), 0);
}

// The AppArmor fix pastes as a working heredoc: the profile for the given path, ended by a
// flush-left EOF, then the reload.
// @spec CLI-DOC-007, LNX-TMP-004
#[cfg(target_os = "linux")]
#[test]
fn doc_007_private_tmp_fix() {
    let fix = muzzle_cli::cmds::private_tmp_fix(std::path::Path::new("/opt/x/muzzle"));
    let lines: Vec<&str> = fix.lines().collect();
    let start = lines
        .iter()
        .position(|l| *l == "sudo tee /etc/apparmor.d/muzzle >/dev/null <<'EOF'")
        .expect("heredoc");
    let end = lines
        .iter()
        .position(|l| *l == "EOF")
        .expect("flush-left EOF");
    let body = lines[start + 1..end].join("\n");
    assert!(
        body.contains("profile muzzle /opt/x/muzzle flags=(unconfined) {"),
        "{body}"
    );
    assert!(body.contains("  userns,"), "{body}");
    assert_eq!(
        lines[end + 1],
        "sudo apparmor_parser -r /etc/apparmor.d/muzzle"
    );
}

// @spec CLI-BASE-009, CLI-BASE-010
#[test]
fn base_009_010_jvm_environment() {
    let get = |p: Platform, e: &EnvSnapshot| -> Vec<(String, String)> {
        seed::java_env(p, Path::new("/t"), 50123, e)
    };
    let proxy = "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=50123 -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=50123";
    // Both get the session temp dir; macOS also IPv4 sockets.
    assert_eq!(
        get(Platform::MacOs, &env(&[])),
        vec![
            (
                "JAVA_TOOL_OPTIONS".to_string(),
                format!("{proxy} -Djava.io.tmpdir=/t -Djava.net.preferIPv4Stack=true")
            ),
            (
                "MAVEN_ARGS".to_string(),
                "-s /t/maven/settings.xml".to_string()
            ),
        ]
    );
    assert_eq!(
        get(Platform::Linux, &env(&[])),
        vec![
            (
                "JAVA_TOOL_OPTIONS".to_string(),
                format!("{proxy} -Djava.io.tmpdir=/t")
            ),
            (
                "MAVEN_ARGS".to_string(),
                "-s /t/maven/settings.xml".to_string()
            ),
        ]
    );
    // Inherited values go after muzzle's, so the developer's own settings win; empty ones add
    // nothing.
    let v = get(
        Platform::Linux,
        &env(&[
            ("JAVA_TOOL_OPTIONS", "-Xmx1g -Djava.io.tmpdir=/x"),
            ("MAVEN_ARGS", "-B -q"),
        ]),
    );
    assert_eq!(
        v[0].1,
        format!("{proxy} -Djava.io.tmpdir=/t -Xmx1g -Djava.io.tmpdir=/x")
    );
    assert_eq!(v[1].1, "-s /t/maven/settings.xml -B -q");
    let v = get(
        Platform::Linux,
        &env(&[("JAVA_TOOL_OPTIONS", ""), ("MAVEN_ARGS", "")]),
    );
    assert_eq!(
        (v[0].1.as_str(), v[1].1.as_str()),
        (
            format!("{proxy} -Djava.io.tmpdir=/t").as_str(),
            "-s /t/maven/settings.xml"
        )
    );
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

// The token goes only into the files, never into the environment value.
// @spec CLI-BASE-010
#[test]
fn base_010_maven_settings_file() {
    let d = tempfile::tempdir().unwrap();
    let p = seed::maven_settings(d.path(), 50123, "tok&<en>").unwrap();
    assert_eq!(p, d.path().join("maven/settings.xml"));
    assert_eq!(mode(&p), 0o600);
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "<settings>\n  <proxies>\n    <proxy>\n      <id>muzzle-http</id>\n      <active>true</active>\n      <protocol>http</protocol>\n      <host>127.0.0.1</host>\n      <port>50123</port>\n      <username>muzzle</username>\n      <password>tok&amp;&lt;en&gt;</password>\n    </proxy>\n    <proxy>\n      <id>muzzle-https</id>\n      <active>true</active>\n      <protocol>https</protocol>\n      <host>127.0.0.1</host>\n      <port>50123</port>\n      <username>muzzle</username>\n      <password>tok&amp;&lt;en&gt;</password>\n    </proxy>\n  </proxies>\n</settings>\n"
    );
    let v = seed::java_env(Platform::MacOs, d.path(), 50123, &env(&[]));
    assert!(v.iter().all(|(_, x)| !x.contains("tok")));
}

// @spec CLI-BASE-011
#[test]
fn base_011_gradle_properties_file() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("cache/gradle");
    std::fs::create_dir_all(&home).unwrap();
    seed::gradle_properties(&home, 50123, "t0k\\en").unwrap();
    let p = home.join("gradle.properties");
    assert_eq!(mode(&p), 0o600);
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "systemProp.http.proxyHost=127.0.0.1\nsystemProp.http.proxyPort=50123\nsystemProp.http.proxyUser=muzzle\nsystemProp.http.proxyPassword=t0k\\\\en\nsystemProp.https.proxyHost=127.0.0.1\nsystemProp.https.proxyPort=50123\nsystemProp.https.proxyUser=muzzle\nsystemProp.https.proxyPassword=t0k\\\\en\nsystemProp.jdk.http.auth.tunneling.disabledSchemes=\n"
    );
}

// The Maven wrapper's home and the Maven repository are covered separately.
// @spec CLI-BASE-012
#[test]
fn base_012_maven_wrapper_and_repository_decided_separately() {
    use std::path::PathBuf;
    let home = Path::new("/h");
    let maven = |write: &[&str], e: &[(&str, &str)]| -> Vec<(String, String)> {
        let w: Vec<PathBuf> = write.iter().map(PathBuf::from).collect();
        seed::cache_env(
            Platform::Linux,
            home,
            Path::new("/h/.cache"),
            Path::new("/h/.local/share"),
            Path::new("/t"),
            &w,
            &env(e),
            true,
        )
        .into_iter()
        .filter(|(k, _)| k == "MAVEN_USER_HOME" || k == "MAVEN_OPTS")
        .collect()
    };
    let user_home = || ("MAVEN_USER_HOME".to_string(), "/t/cache/m2".to_string());
    let repo_opt = || {
        (
            "MAVEN_OPTS".to_string(),
            "-Dmaven.repo.local=/t/cache/m2/repository".to_string(),
        )
    };
    // Neither granted: both move.
    assert_eq!(maven(&[], &[]), [user_home(), repo_opt()]);
    // The java preset (repository only): the wrapper moves, the repository stays.
    assert_eq!(maven(&["/h/.m2/repository"], &[]), [user_home()]);
    // The wrapper only: the repository moves.
    assert_eq!(maven(&["/h/.m2/wrapper"], &[]), [repo_opt()]);
    // Both, or all of ~/.m2: neither moves.
    assert_eq!(maven(&["/h/.m2/repository", "/h/.m2/wrapper"], &[]), []);
    assert_eq!(maven(&["/h/.m2"], &[]), []);
    // A grant elsewhere in ~/.m2 covers neither.
    assert_eq!(maven(&["/h/.m2/other"], &[]), [user_home(), repo_opt()]);
    // An inherited MAVEN_USER_HOME decides where both really are.
    assert_eq!(
        maven(&["/mh/wrapper"], &[("MAVEN_USER_HOME", "/mh")]),
        [repo_opt()]
    );
    assert_eq!(
        maven(&["/mh/repository"], &[("MAVEN_USER_HOME", "/mh")]),
        [user_home()]
    );
    assert_eq!(
        maven(&["/h/.m2/wrapper"], &[("MAVEN_USER_HOME", "/mh")]),
        [user_home(), repo_opt()],
        "the inherited home, not ~/.m2"
    );
}

// ---------------------------------------------------------------------------------------------
// macOS sandbox warnings: where each goes (MAC-SLOT-004, MAC-CACHE-004)

use muzzle_cli::session::{SandboxWarnings, sandbox_warnings};

const SLOT: &str =
    "all 16 session slots are in use; this session's profile is compiled without the cache";
const API: &str = "muzzle: the private sandbox API is unavailable; using sandbox_init";

// Neither: nothing printed, nothing recorded.
// @spec MAC-SLOT-004, MAC-CACHE-004
#[test]
fn mac_warnings_none() {
    assert_eq!(
        sandbox_warnings(None, &[]),
        SandboxWarnings {
            print: vec![],
            record: vec![]
        }
    );
}

// The slot fallback is recorded and never printed.
// @spec MAC-SLOT-004
#[test]
fn slot_004_warning_recorded_not_printed() {
    assert_eq!(
        sandbox_warnings(Some(SLOT), &[]),
        SandboxWarnings {
            print: vec![],
            record: vec![SLOT.to_string()]
        }
    );
}

// The public-API fallback is printed and recorded, without the `muzzle: ` prefix in either.
// @spec MAC-CACHE-004
#[test]
fn cache_004_warning_printed_and_recorded() {
    let w = sandbox_warnings(None, &[API.to_string()]);
    let plain = API.trim_start_matches("muzzle: ").to_string();
    assert_eq!(
        w,
        SandboxWarnings {
            print: vec![plain.clone()],
            record: vec![plain]
        }
    );
}

// Both: the slot warning first in the record, only the API warning printed.
// @spec MAC-SLOT-004, MAC-CACHE-004
#[test]
fn mac_warnings_both() {
    let w = sandbox_warnings(Some(SLOT), &[API.to_string()]);
    let plain = API.trim_start_matches("muzzle: ").to_string();
    assert_eq!(
        w,
        SandboxWarnings {
            print: vec![plain.clone()],
            record: vec![SLOT.to_string(), plain]
        }
    );
}

// Several prepare warnings keep their order; one without the prefix is kept as is.
// @spec MAC-CACHE-004
#[test]
fn cache_004_several_warnings_in_order() {
    let w = sandbox_warnings(None, &["muzzle: first".to_string(), "second".to_string()]);
    let want = vec!["first".to_string(), "second".to_string()];
    assert_eq!(
        w,
        SandboxWarnings {
            print: want.clone(),
            record: want
        }
    );
}

// ---------------------------------------------------------------------------------------------
// The guard's start-up error (GATE-GRD-025)

use muzzle_cli::session::guard_start_error;

// Out of descriptors, per process or system-wide: the cause, then the fix.
// @spec GATE-GRD-025
#[test]
fn grd_025_error_out_of_descriptors() {
    for (errno, text) in [
        (libc::EMFILE, "Too many open files (os error 24)"),
        (libc::ENFILE, "Too many open files in system (os error 23)"),
    ] {
        assert_eq!(
            guard_start_error(&std::io::Error::from_raw_os_error(errno)),
            format!(
                "the project guard can't start: {text}; raise the open-file limit (ulimit -n) and run again"
            )
        );
    }
}

// Any other cause: named, with no open-file advice; always one line.
// @spec GATE-GRD-025
#[test]
fn grd_025_error_other_causes() {
    for (e, text) in [
        (
            std::io::Error::from_raw_os_error(libc::ENOTDIR),
            "Not a directory (os error 20)",
        ),
        (
            std::io::Error::from_raw_os_error(libc::EACCES),
            "Permission denied (os error 13)",
        ),
        (
            std::io::Error::other("baseline unreadable\nsecond line"),
            "baseline unreadable second line",
        ),
    ] {
        let m = guard_start_error(&e);
        assert_eq!(m, format!("the project guard can't start: {text}"));
        assert!(!m.contains('\n'));
    }
}
