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
    assert!(matches!(ok(&["run", "--help"]), Cmd::Help(_)));
    assert!(matches!(ok(&["-h"]), Cmd::Help(_)));
    assert_eq!(args::COMMANDS.len(), 14);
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
    for e in std::fs::read_dir(&src).unwrap() {
        let p = e.unwrap().path();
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

// @spec CLI-PRE-001, CLI-PRE-009, CLI-PRE-011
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
            &["proxy.golang.org", "sum.golang.org"],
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

// The session makes both on a worker thread (pre-spawn setup, CLI-PERF-002): one call, gh's
// assignment first, then uv's, each directory made.
// @spec CLI-BASE-002, CLI-BASE-003, CLI-BASE-004
#[test]
fn base_002_003_tool_dirs_together() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir_all(home.join(".config/gh")).unwrap();
    std::fs::write(home.join(".config/gh/config.yml"), b"editor: vim\n").unwrap();
    let tmp = d.path().join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let env = seed::tool_dirs(home, env(&[]), tmp.clone());
    let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "GH_CONFIG_DIR",
            "UV_TOOL_DIR",
            "UV_TOOL_BIN_DIR",
            "TMPPREFIX"
        ]
    );
    assert!(tmp.join("cache").is_dir(), "the per-session cache dir");
    assert_eq!(
        std::fs::read(tmp.join("gh/config.yml")).unwrap(),
        b"editor: vim\n"
    );
    for sub in ["gh", "uv/tools", "uv/bin"] {
        assert!(tmp.join(sub).is_dir(), "{sub}");
    }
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
    let tmp = Path::new("/t");
    let keys = |platform: Platform, write: &[&str]| -> Vec<(String, String)> {
        let w: Vec<PathBuf> = write.iter().map(PathBuf::from).collect();
        seed::cache_env(platform, home, cache, tmp, &w)
    };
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
            ("XDG_CACHE_HOME", "/t/cache/xdg"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
    );

    // The python preset on Linux: uv's and pip's real caches stay, and so does XDG_CACHE_HOME.
    assert_eq!(
        names(&keys(Platform::Linux, &["/h/.cache/uv", "/h/.cache/pip"])),
        ["npm_config_cache", "YARN_GLOBAL_FOLDER"]
    );
    // On macOS pip's real cache is ~/Library/Caches/pip, which that grant doesn't cover.
    assert_eq!(
        names(&keys(Platform::MacOs, &["/h/.cache/uv", "/h/.cache/pip"])),
        ["PIP_CACHE_DIR", "npm_config_cache", "YARN_GLOBAL_FOLDER"]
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
        ["UV_CACHE_DIR", "PIP_CACHE_DIR"]
    );
    // A grant on an ancestor covers everything.
    assert!(keys(Platform::Linux, &["/h"]).is_empty());
    // A sibling with a common prefix isn't a grant.
    assert_eq!(
        names(&keys(Platform::Linux, &["/h/.npmrc", "/h/.cache-old"])).len(),
        5
    );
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
