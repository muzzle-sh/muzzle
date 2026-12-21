//! CLI: `muzzle init`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use muzzle_cli::args::InitArgs;
use muzzle_cli::init::{self, InitEnv, Prompter};
use sandbox_core::policy::trust::TrustStore;
use sandbox_core::policy::{EnvSnapshot, Platform};

struct Box_ {
    _d: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
}

fn setup() -> Box_ {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("proj");
    let home = d.path().join("home");
    let bin = d.path().join("bin");
    for p in [&root, &home, &bin] {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::create_dir(root.join(".git")).unwrap();
    Box_ {
        root,
        home,
        bin,
        _d: d,
    }
}

fn exe(dir: &Path, name: &str) {
    let p = dir.join(name);
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn ienv(b: &Box_, vars: &[(&str, &str)], interactive: bool) -> InitEnv {
    InitEnv {
        project_root: b.root.clone(),
        home: b.home.clone(),
        config_dir: b.home.join(".config/muzzle"),
        state_dir: b.home.join(".local/state/muzzle"),
        cache_dir: b.home.join(".cache/muzzle"),
        platform: Platform::host(),
        path_dirs: vec![b.bin.clone()],
        env: EnvSnapshot::from_pairs(vars.iter().map(|(k, v)| (k.to_string(), v.to_string()))),
        interactive,
    }
}

#[derive(Default)]
struct P {
    choice: Option<usize>,
    confirm: bool,
    asked: Vec<String>,
}

impl Prompter for P {
    fn choose(&mut self, q: &str, options: &[String]) -> Option<usize> {
        self.asked.push(format!("{q} {options:?}"));
        self.choice
    }
    fn confirm(&mut self, q: &str) -> bool {
        self.asked.push(q.to_string());
        self.confirm
    }
    fn show(&mut self, text: &str) {
        self.asked.push(format!("SHOW {text}"));
    }
}

fn args(preset: Option<&str>, yes: bool, force: bool) -> InitArgs {
    InitArgs {
        preset: preset.map(str::to_string),
        yes,
        force,
    }
}

fn file(b: &Box_) -> String {
    std::fs::read_to_string(b.root.join("muzzle.toml")).unwrap_or_default()
}

// @spec CLI-INIT-001
#[test]
fn init_001_existing_file() {
    let b = setup();
    std::fs::write(b.root.join("muzzle.toml"), "version = 1\n").unwrap();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 1);
    assert!(o.output.contains("muzzle policy explain"), "{}", o.output);
    assert_eq!(file(&b), "version = 1\n");
}

// @spec CLI-INIT-002
#[test]
fn init_002_force_needs_trusted_file() {
    let b = setup();
    std::fs::write(b.root.join("muzzle.toml"), "version = 1\n").unwrap();
    let o = init::run(
        &args(Some("codex"), true, true),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 1);
    assert!(o.output.contains("muzzle policy trust"), "{}", o.output);
    assert_eq!(file(&b), "version = 1\n");
    // Trusted: --force rewrites it.
    let e = ienv(&b, &[], false);
    let store = TrustStore::open(&e.state_dir).unwrap();
    store.set(&b.root, b"version = 1\n").unwrap();
    let o = init::run(&args(Some("codex"), true, true), &e, &mut P::default());
    assert_eq!(o.code, 0, "{}", o.output);
    assert!(file(&b).contains("codex"));
}

// @spec CLI-INIT-003
#[test]
fn init_003_agent_detection() {
    let b = setup();
    exe(&b.bin, "codex");
    std::fs::write(b.bin.join("claude"), "not executable").unwrap();
    assert_eq!(init::detect_agents(std::slice::from_ref(&b.bin)), ["codex"]);
    let o = init::run(
        &args(None, true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 0, "{}", o.output);
    assert!(file(&b).contains("\"codex\""));

    let b = setup();
    exe(&b.bin, "claude");
    exe(&b.bin, "cursor-agent");
    assert_eq!(
        init::detect_agents(std::slice::from_ref(&b.bin)),
        ["claude-code", "cursor-agent"]
    );
    let o = init::run(
        &args(None, true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 1);
    assert!(o.output.contains("--preset"), "{}", o.output);
    let mut p = P {
        choice: Some(1),
        confirm: true,
        ..P::default()
    };
    let o = init::run(&args(None, false, false), &ienv(&b, &[], true), &mut p);
    assert_eq!(o.code, 0, "{}", o.output);
    assert!(file(&b).contains("\"cursor-agent\""));
    assert!(p.asked[0].contains("claude-code") && p.asked[0].contains("cursor-agent"));
}

// @spec CLI-INIT-004
#[test]
fn init_004_toolchains() {
    let b = setup();
    for f in [
        "Cargo.toml",
        "package.json",
        "requirements-dev.txt",
        "go.mod",
        "pom.xml",
    ] {
        std::fs::write(b.root.join(f), "").unwrap();
    }
    assert_eq!(
        init::detect_toolchains(&b.root),
        ["rust", "node", "python", "go", "java"]
    );
    for f in [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ] {
        let b = setup();
        std::fs::write(b.root.join(f), "").unwrap();
        assert_eq!(init::detect_toolchains(&b.root), ["java"], "{f}");
    }
    for f in ["pyproject.toml", "uv.lock", "requirements.txt"] {
        let b = setup();
        std::fs::write(b.root.join(f), "").unwrap();
        assert_eq!(init::detect_toolchains(&b.root), ["python"], "{f}");
    }
    let b = setup();
    std::fs::write(b.root.join("Cargo.toml"), "").unwrap();
    let o = init::run(
        &args(Some("claude-code"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 0, "{}", o.output);
    let f = file(&b);
    let t: toml::Table = f.parse().unwrap();
    let ext: Vec<&str> = t["extends"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(ext, ["claude-code", "registries", "rust"], "{f}");
}

// @spec CLI-INIT-005
#[test]
fn init_005_leaves_out_missing_install_paths() {
    let b = setup();
    let o = init::run(
        &args(Some("claude-code"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(
        !o.output.contains("read ~/.nvm/versions/node"),
        "missing here: {}",
        o.output
    );
    assert!(!o.output.contains("Application Support"), "{}", o.output);
    assert!(o.output.contains("write ~/.claude"), "{}", o.output);
    assert!(
        o.output.contains("network api.anthropic.com"),
        "{}",
        o.output
    );
    assert!(
        o.output
            .contains("more read grants for install locations not on this machine"),
        "{}",
        o.output
    );
}

// @spec CLI-INIT-005
#[test]
fn init_005_shows_before_asking_once() {
    let b = setup();
    let mut p = P {
        confirm: false,
        ..P::default()
    };
    init::run(
        &args(Some("codex"), false, false),
        &ienv(&b, &[], true),
        &mut p,
    );
    let shown = p.asked.iter().position(|a| {
        a.starts_with("SHOW ") && a.contains("extends") && a.contains("api.openai.com")
    });
    let asked = p
        .asked
        .iter()
        .position(|a| a.starts_with("Write muzzle.toml"));
    assert!(
        shown.is_some() && asked.is_some() && shown < asked,
        "shown, then asked: {:?}",
        p.asked
    );
    assert_eq!(
        p.asked[asked.unwrap()],
        "Write muzzle.toml?",
        "the prompter adds [y/N] once"
    );
}

// @spec CLI-INIT-005
#[test]
fn init_005_confirmation() {
    let b = setup();
    let o = init::run(
        &args(Some("codex"), false, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(o.code, 1);
    assert!(!o.written && file(&b).is_empty());
    assert!(
        o.output.contains("extends") && o.output.contains("api.openai.com"),
        "proposal and its grants: {}",
        o.output
    );
    let mut p = P {
        confirm: false,
        ..P::default()
    };
    let o = init::run(
        &args(Some("codex"), false, false),
        &ienv(&b, &[], true),
        &mut p,
    );
    assert!(!o.written && file(&b).is_empty());
    let mut p = P {
        confirm: true,
        ..P::default()
    };
    let o = init::run(
        &args(Some("codex"), false, false),
        &ienv(&b, &[], true),
        &mut p,
    );
    assert!(o.written && o.code == 0);
}

// @spec CLI-INIT-006
#[test]
fn init_006_persist_records_trust() {
    let b = setup();
    let e = ienv(&b, &[], false);
    let o = init::run(&args(Some("codex"), true, false), &e, &mut P::default());
    assert_eq!(o.code, 0, "{}", o.output);
    let store = TrustStore::open(&e.state_dir).unwrap();
    let entry = store.get(&b.root).unwrap().expect("trust entry recorded");
    let _ = entry;
    assert_eq!(
        std::fs::metadata(b.root.join("muzzle.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o022,
        0,
        "not group/world writable"
    );
}

// @spec CLI-INIT-007
#[test]
fn init_007_no_network() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/init.rs")).unwrap();
    for banned in [
        "TcpStream",
        "UdpSocket",
        "egress::",
        "to_socket_addrs",
        "reqwest",
        "ureq",
    ] {
        assert!(!src.contains(banned), "init.rs uses {banned}");
    }
}

// @spec CLI-INIT-008
#[test]
fn init_008_credentials_listed() {
    let b = setup();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[("GITHUB_TOKEN", "ghp_x")], false),
        &mut P::default(),
    );
    assert!(
        o.output.contains("github") && o.output.contains("api.github.com"),
        "{}",
        o.output
    );
    assert!(!o.output.contains("ghp_x"), "never the value");
}

// @spec CLI-INIT-009, CLI-INIT-015
#[test]
fn init_009_015_claude_subscription() {
    let b = setup();
    let o = init::run(
        &args(Some("claude-code"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(
        o.output
            .contains("first `muzzle run -- claude` will offer to sign Claude in")
            && o.output.contains("muzzle setup"),
        "{}",
        o.output
    );
    assert!(
        o.output.contains("~/.claude/.claude.json") && o.output.contains("~/.claude.json"),
        "state split: {}",
        o.output
    );
    let o = init::run(
        &args(Some("claude-code"), true, true),
        &ienv(&b, &[("ANTHROPIC_API_KEY", "sk-ant-x")], false),
        &mut P::default(),
    );
    assert!(
        !o.output.contains("sign Claude in"),
        "a credential is active: {}",
        o.output
    );
}

// @spec CLI-INIT-010
#[test]
fn init_010_api_key_precedence() {
    let b = setup();
    let o = init::run(
        &args(Some("claude-code"), true, false),
        &ienv(&b, &[("ANTHROPIC_API_KEY", "sk-ant-x")], false),
        &mut P::default(),
    );
    assert!(
        o.output.contains("ANTHROPIC_API_KEY") && o.output.contains("takes precedence"),
        "{}",
        o.output
    );
}

// @spec CLI-INIT-011
#[test]
fn init_011_move_env_credentials() {
    let b = setup();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[("GITHUB_TOKEN", "ghp_x")], false),
        &mut P::default(),
    );
    if cfg!(target_os = "macos") {
        assert!(
            o.output.contains("muzzle secret set github"),
            "{}",
            o.output
        );
        assert!(
            o.output.contains("GITHUB_TOKEN") && o.output.contains("shell profile"),
            "{}",
            o.output
        );
    } else {
        assert!(
            !o.output.contains("muzzle secret set github"),
            "{}",
            o.output
        );
    }
}

// @spec CLI-INIT-012
#[test]
fn init_012_agent_credential_file() {
    let b = setup();
    std::fs::create_dir_all(b.home.join(".codex")).unwrap();
    std::fs::write(b.home.join(".codex/auth.json"), "{}").unwrap();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(o.output.contains(".codex/auth.json"), "{}", o.output);
}

// @spec CLI-INIT-013
#[test]
fn init_013_trust_install_hint() {
    let b = setup();
    exe(&b.bin, "gh");
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert_eq!(
        o.output.contains("muzzle trust install"),
        cfg!(target_os = "macos"),
        "{}",
        o.output
    );
    let b = setup();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(!o.output.contains("muzzle trust install"));
}

// @spec CLI-INIT-014
#[test]
fn init_014_python_shm() {
    let b = setup();
    std::fs::write(b.root.join("pyproject.toml"), "").unwrap();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(
        o.output.contains("multiprocessing") && o.output.contains("posix_shm = true"),
        "{}",
        o.output
    );
    let b = setup();
    let o = init::run(
        &args(Some("codex"), true, false),
        &ienv(&b, &[], false),
        &mut P::default(),
    );
    assert!(!o.output.contains("posix_shm"));
}

// @spec CLI-INIT-010
#[test]
fn init_010_commit_convention_line() {
    let b = setup();
    let e = ienv(&b, &[], false);
    let o = init::run(
        &args(Some("claude-code"), true, false),
        &e,
        &mut P::default(),
    );
    assert_eq!(o.code, 0, "{}", o.output);
    let user_cfg = e.config_dir.join("config.toml");
    let rel = user_cfg
        .strip_prefix(&e.home)
        .map(|r| format!("~/{}", r.display()))
        .unwrap_or_else(|_| user_cfg.display().to_string());
    let line = o
        .output
        .lines()
        .find(|l| l.contains("Commit muzzle.toml"))
        .unwrap_or_else(|| panic!("no convention line:\n{}", o.output));
    assert!(line.contains("no secrets") && line.contains(&rel), "{line}");
}
