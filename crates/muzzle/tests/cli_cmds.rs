//! CLI: `secret`, `policy`, `sessions`, `export`, `guard review`, `doctor` and session ids.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use muzzle_cli::cmds::{self, Ctx, GuardSession, GuardSessions};
use muzzle_cli::secret::{self, SecretEnv, SecretInput, SecretState, SecretStore};
use sandbox_core::audit::{AuditWriter, Event, EventType, WriterConfig};
use sandbox_core::policy::trust::{Reviewer, TrustStore};
use sandbox_core::policy::{EnvSnapshot, Locations, Platform};
use serde_json::{Value, json};

fn env(pairs: &[(&str, &str)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())))
}

// ---------------------------------------------------------------------------------------------
// secret

#[derive(Default)]
struct Store {
    unavailable: Option<String>,
    items: RefCell<Vec<(String, Vec<u8>)>>,
    /// Items stored by another build: present but unreadable without a dialog.
    locked: Vec<String>,
}

impl SecretStore for Store {
    fn available(&self) -> Result<(), String> {
        self.unavailable.clone().map_or(Ok(()), Err)
    }
    fn set(&self, name: &str, value: &[u8]) -> Result<(), String> {
        self.available()?;
        let mut i = self.items.borrow_mut();
        i.retain(|(n, _)| n != name);
        i.push((name.into(), value.into()));
        Ok(())
    }
    fn rm(&self, name: &str) -> Result<(), String> {
        self.items.borrow_mut().retain(|(n, _)| n != name);
        Ok(())
    }
    fn probe_item(&self, service: &str, account: &str) -> SecretState {
        if service == "muzzle" {
            self.probe(account)
        } else if self
            .locked
            .iter()
            .any(|n| *n == format!("{service}/{account}"))
        {
            SecretState::Unreadable
        } else {
            SecretState::Missing
        }
    }
    fn probe(&self, name: &str) -> SecretState {
        if self.locked.iter().any(|n| n == name) {
            SecretState::Unreadable
        } else if self.items.borrow().iter().any(|(n, _)| n == name) {
            SecretState::Readable
        } else {
            SecretState::Missing
        }
    }
}

struct In {
    hidden: Vec<u8>,
    stdin: Vec<u8>,
    used: Vec<&'static str>,
}

impl SecretInput for In {
    fn read_hidden(&mut self, _p: &str) -> std::io::Result<Vec<u8>> {
        self.used.push("hidden");
        Ok(self.hidden.clone())
    }
    fn read_stdin(&mut self) -> std::io::Result<Vec<u8>> {
        self.used.push("stdin");
        Ok(self.stdin.clone())
    }
}

fn input(v: &[u8]) -> In {
    In {
        hidden: v.to_vec(),
        stdin: v.to_vec(),
        used: vec![],
    }
}

struct SecBox {
    _d: tempfile::TempDir,
    config: PathBuf,
    state: PathBuf,
}

fn secbox() -> SecBox {
    let d = tempfile::tempdir().unwrap();
    let config = d.path().join("config");
    let state = d.path().join("state");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    SecBox {
        config,
        state,
        _d: d,
    }
}

fn senv<'a>(b: &SecBox, store: &'a Store) -> SecretEnv<'a> {
    SecretEnv {
        config_dir: b.config.clone(),
        state_dir: b.state.clone(),
        store,
    }
}

fn user_config(b: &SecBox) -> String {
    std::fs::read_to_string(b.config.join("config.toml")).unwrap_or_default()
}

// @spec CLI-SEC-009
#[test]
fn sec_009_blank_values_refused() {
    let b = secbox();
    for v in [
        &b""[..],
        b"\n",
        b"\r\n",
        b"        ",
        b"            \n",
        b" \t  \t   ",
    ] {
        let s = Store::default();
        let o = secret::set("github", true, &mut input(v), &senv(&b, &s));
        assert_eq!(o.code, 1, "{v:?}");
        assert_eq!(
            o.output, "muzzle: the value for github is empty; nothing was stored\n",
            "{v:?}"
        );
        assert!(s.items.borrow().is_empty(), "{v:?}");
        assert_eq!(user_config(&b), "", "not bound either");
    }
}

// @spec CLI-SEC-001
#[test]
fn sec_001_set_reads_and_validates() {
    let b = secbox();
    let s = Store::default();
    let mut i = input(b"ghp_0123456789");
    let o = secret::set("github", false, &mut i, &senv(&b, &s));
    assert_eq!(o.code, 0, "{}", o.output);
    assert_eq!(i.used, ["hidden"]);
    assert_eq!(
        *s.items.borrow(),
        [("github".to_string(), b"ghp_0123456789".to_vec())]
    );
    let mut i = input(b"ghp_abcdefghij");
    assert_eq!(secret::set("github", true, &mut i, &senv(&b, &s)).code, 0);
    assert_eq!(i.used, ["stdin"]);
    for bad in [&b"short"[..], b"has\nnewline-in-it"] {
        let s = Store::default();
        let o = secret::set("github", true, &mut input(bad), &senv(&b, &s));
        assert_eq!(o.code, 1, "{bad:?}");
        assert!(s.items.borrow().is_empty());
    }
}

// @spec CLI-SEC-002
#[test]
fn sec_002_keychain_item() {
    let k = secret::keychain_item("github", Path::new("/usr/local/bin/muzzle"));
    assert_eq!(
        (k.service.as_str(), k.account.as_str()),
        ("muzzle", "github")
    );
    assert_eq!(k.keychain, "login.keychain-db");
    assert_eq!(k.trusted_application, Path::new("/usr/local/bin/muzzle"));
    assert!(
        k.replace_existing,
        "an existing item is replaced so its access list is rebuilt"
    );
}

// @spec CLI-SEC-003
#[test]
fn sec_003_secret_service() {
    assert_eq!(
        secret::secret_service_attributes("github"),
        [
            ("service".to_string(), "muzzle".to_string()),
            ("account".to_string(), "github".to_string())
        ]
    );
    assert!(secret::no_secret_service().contains("Secret Service"));
    let b = secbox();
    let s = Store {
        unavailable: Some(secret::no_secret_service()),
        ..Store::default()
    };
    let o = secret::set("github", true, &mut input(b"ghp_0123456789"), &senv(&b, &s));
    assert_eq!(o.code, 1);
    assert!(o.output.contains("Secret Service"), "{}", o.output);
}

// @spec CLI-SEC-004
#[test]
fn sec_004_catalog_entry_written() {
    let b = secbox();
    std::fs::write(
        b.config.join("config.toml"),
        "# my settings\nversion = 1\n\n[network]\nallow = [\"example.com\"] # keep\n",
    )
    .unwrap();
    let s = Store::default();
    assert_eq!(
        secret::set("github", true, &mut input(b"ghp_0123456789"), &senv(&b, &s)).code,
        0
    );
    let c = user_config(&b);
    assert!(
        c.starts_with("# my settings\nversion = 1\n"),
        "formatting kept:\n{c}"
    );
    assert!(c.contains("allow = [\"example.com\"] # keep"), "{c}");
    assert!(
        c.contains("[[credentials]]")
            && c.contains("name = \"github\"")
            && c.contains("source = \"os-store:muzzle/github\""),
        "{c}"
    );
    assert!(c.contains("api.github.com"), "catalog fields: {c}");
    // Setting again updates, not duplicates.
    assert_eq!(
        secret::set("github", true, &mut input(b"ghp_abcdefghij"), &senv(&b, &s)).code,
        0
    );
    assert_eq!(user_config(&b).matches("[[credentials]]").count(), 1);
    // No stray temp files.
    let names: Vec<_> = std::fs::read_dir(&b.config)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["config.toml"]);
}

// @spec CLI-SEC-005
#[test]
fn sec_005_unknown_name() {
    let b = secbox();
    let s = Store::default();
    let o = secret::set("acme", true, &mut input(b"acme_0123456789"), &senv(&b, &s));
    assert_eq!(o.code, 1);
    assert!(
        o.output.contains("[[credentials]]") && o.output.contains("os-store:muzzle/acme"),
        "{}",
        o.output
    );
    assert!(s.items.borrow().is_empty(), "not stored");
    std::fs::write(b.config.join("config.toml"), "version = 1\n\n[[credentials]]\nname = \"acme\"\nsource = \"os-store:muzzle/acme\"\ndestinations = [\"api.acme.example\"]\n").unwrap();
    assert_eq!(
        secret::set("acme", true, &mut input(b"acme_0123456789"), &senv(&b, &s)).code,
        0
    );
    assert_eq!(s.items.borrow().len(), 1);
}

// @spec CLI-SEC-006
#[test]
fn sec_006_rm_keeps_entry() {
    let b = secbox();
    let s = Store::default();
    secret::set("github", true, &mut input(b"ghp_0123456789"), &senv(&b, &s));
    let before = user_config(&b);
    assert_eq!(secret::rm("github", &senv(&b, &s)).code, 0);
    assert!(s.items.borrow().is_empty());
    assert_eq!(user_config(&b), before);
}

// @spec CLI-SEC-007
#[test]
fn sec_007_list() {
    let b = secbox();
    let s = Store::default();
    secret::set("github", true, &mut input(b"ghp_0123456789"), &senv(&b, &s));
    let o = secret::list(&senv(&b, &s));
    assert_eq!(o.code, 0);
    assert!(
        o.output.contains("github") && o.output.contains("os-store:muzzle/github"),
        "{}",
        o.output
    );
    assert!(!o.output.contains("ghp_0123456789"));
}

// @spec CLI-SEC-008
#[test]
fn sec_008_reset_placeholders() {
    let b = secbox();
    let s = Store::default();
    let k1 = sandbox_core::cred::placeholder::PlaceholderKey::load_or_create(&b.state).unwrap();
    let o = secret::reset_placeholders(&senv(&b, &s));
    assert_eq!(o.code, 0);
    assert!(o.output.contains("ask again"), "{}", o.output);
    let k2 = sandbox_core::cred::placeholder::PlaceholderKey::load_or_create(&b.state).unwrap();
    assert_ne!(
        k1.placeholder("github", "ghp_"),
        k2.placeholder("github", "ghp_")
    );
}

// ---------------------------------------------------------------------------------------------
// policy

struct PBox {
    _d: tempfile::TempDir,
    root: PathBuf,
    ctx: Ctx,
}

fn pbox(project: Option<&str>) -> PBox {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let root = base.join("proj");
    let home = base.join("home");
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    if let Some(p) = project {
        std::fs::write(root.join("muzzle.toml"), p).unwrap();
    }
    let locations = Locations::resolve(&home, &env(&[]));
    let ctx = Ctx {
        cwd: root.clone(),
        locations,
        platform: Platform::host(),
        env: env(&[("GITHUB_TOKEN", "ghp_0123456789")]),
        interactive: false,
        path_dirs: vec![],
    };
    PBox { root, ctx, _d: d }
}

const PROJECT: &str =
    "version = 1\nextends = [\"codex\"]\n\n[network]\nallow = [\"pkg.example\"]\n";

fn trust(b: &PBox) {
    let s = TrustStore::open(&b.ctx.locations.state_dir).unwrap();
    s.set(&b.root, &std::fs::read(b.root.join("muzzle.toml")).unwrap())
        .unwrap();
}

// @spec CLI-POL-005
#[test]
fn pol_005_summary() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    let o = cmds::policy_explain(&b.ctx, cmds::Explain::Summary);
    assert_eq!(o.code, 0);
    let lines: Vec<&str> = o.output.lines().collect();
    assert!(lines.len() <= 12, "{} lines:\n{}", lines.len(), o.output);
    for want in [
        "muzzle.toml: trusted",
        "presets: codex",
        "Can write: this project",
        "pkg.example",
        "github",
        "placeholders",
        "~/.ssh",
        "Asks you first: force-push",
        "refuses create gists, rewriting or deleting main or other protected branches",
        "Unknown hosts:",
    ] {
        assert!(o.output.contains(want), "{want}:\n{}", o.output);
    }
    assert_eq!(
        *lines.last().unwrap(),
        "Every rule and where it comes from: muzzle policy explain --all"
    );
    assert!(
        !o.output.contains("[builtin"),
        "no provenance in the summary"
    );
}

// @spec CLI-POL-001
#[test]
fn pol_001_explain() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    let o = cmds::policy_explain(&b.ctx, cmds::Explain::All);
    assert_eq!(o.code, 0, "{}", o.output);
    for want in [
        "pkg.example",
        "muzzle.toml",
        "api.openai.com",
        "codex",
        "api.github.com",
        "github",
        "builtin",
        "~/.ssh",
        "~/.bashrc",
    ] {
        assert!(o.output.contains(want), "{want}:\n{}", o.output);
    }
    let o = cmds::policy_explain(&b.ctx, cmds::Explain::Json);
    let v: Value = serde_json::from_str(&o.output).expect("JSON");
    assert!(v.is_object());
    assert!(o.output.contains("pkg.example") && o.output.contains("coverage"));
}

// @spec CLI-POL-002
#[test]
fn pol_002_untrusted_pending() {
    let b = pbox(Some(PROJECT));
    let o = cmds::policy_explain(&b.ctx, cmds::Explain::All);
    assert!(o.output.contains("pending review"), "{}", o.output);
    assert!(
        o.output.contains("pkg.example"),
        "effective grants shown: {}",
        o.output
    );
    let v: Value =
        serde_json::from_str(&cmds::policy_explain(&b.ctx, cmds::Explain::Json).output).unwrap();
    assert!(v.to_string().contains("pending"), "{v}");
    assert!(
        TrustStore::open(&b.ctx.locations.state_dir)
            .unwrap()
            .get(&b.root)
            .unwrap()
            .is_none(),
        "nothing trusted"
    );
}

struct Approve(bool);
impl Reviewer for Approve {
    fn approve(&mut self, _p: &sandbox_core::policy::trust::ReviewRequest) -> bool {
        self.0
    }
    fn confirm_removal(&mut self, _p: &Path) -> bool {
        self.0
    }
}

// @spec CLI-POL-003
#[test]
fn pol_003_trust() {
    let b = pbox(Some(PROJECT));
    assert_eq!(
        cmds::policy_trust(&b.ctx, &mut Approve(true)).code,
        1,
        "non-interactive"
    );
    let mut b = pbox(Some(PROJECT));
    b.ctx.interactive = true;
    assert_eq!(cmds::policy_trust(&b.ctx, &mut Approve(true)).code, 0);
    assert!(
        TrustStore::open(&b.ctx.locations.state_dir)
            .unwrap()
            .get(&b.root)
            .unwrap()
            .is_some()
    );
    assert!(
        !b.ctx.locations.state_dir.join("sessions").exists()
            || std::fs::read_dir(b.ctx.locations.state_dir.join("sessions"))
                .unwrap()
                .count()
                == 0,
        "no session"
    );
}

// @spec CLI-POL-004
#[test]
fn pol_004_check() {
    let b = pbox(Some(PROJECT));
    assert_eq!(cmds::policy_check(&b.ctx).code, 0);
    assert!(
        TrustStore::open(&b.ctx.locations.state_dir)
            .unwrap()
            .get(&b.root)
            .unwrap()
            .is_none()
    );
    let b = pbox(Some("version = 1\n\n[netwrk]\nallow = []\n"));
    let o = cmds::policy_check(&b.ctx);
    assert_eq!(o.code, 1);
    assert!(
        o.output.contains("muzzle.toml:3:"),
        "file:line:col: {}",
        o.output
    );
}

// ---------------------------------------------------------------------------------------------
// Session ids, sessions, export

fn ev(ev_ns: u64, ty: EventType, data: Value) -> Event {
    let Value::Object(m) = data else { panic!() };
    Event { ev_ns, ty, data: m }
}

fn write_session(dir: &Path, id: &str, start_secs: u64, exit_code: i32) {
    let mut c = WriterConfig::new(
        id.into(),
        dir.to_path_buf(),
        SystemTime::UNIX_EPOCH + Duration::from_secs(start_secs),
        [3; 32],
    );
    c.watchdog = Duration::from_millis(200);
    let header = ev(
        0,
        EventType::SessionStart,
        json!({"session_id": id, "project_root": "/home/dev/proj", "argv": ["claude", "--token=sk-ant-SECRET0123456789"]}),
    );
    let (w, _h) = AuditWriter::start(c, vec![], header).unwrap();
    w.seal(ev(
        1_000_000_000,
        EventType::SessionEnd,
        json!({"exit_code": exit_code, "duration_ns": 1_000_000_000u64}),
    ));
}

fn sessions_dir() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let d = std::fs::canonicalize(t.path()).unwrap().join("sessions");
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    (t, d)
}

// @spec CLI-CMD-004
#[test]
fn cmd_004_ids() {
    let (_t, d) = sessions_dir();
    write_session(&d, "01JF0000000000000000000001", 1_700_000_000, 0);
    write_session(&d, "01JF0000000000000000000002", 1_700_000_100, 0);
    write_session(&d, "01JG0000000000000000000003", 1_700_000_200, 0);
    assert!(
        cmds::resolve_id(&d, "last")
            .unwrap()
            .ends_with("01JG0000000000000000000003.jsonl")
    );
    assert!(
        cmds::resolve_id(&d, "01jg")
            .unwrap()
            .ends_with("01JG0000000000000000000003.jsonl")
    );
    assert!(
        cmds::resolve_id(&d, "01JF0000000000000000000002")
            .unwrap()
            .ends_with("01JF0000000000000000000002.jsonl")
    );
    let e = cmds::resolve_id(&d, "01JF").unwrap_err();
    assert!(
        e.contains("01JF0000000000000000000001") && e.contains("01JF0000000000000000000002"),
        "ambiguous lists matches: {e}"
    );
    assert!(cmds::resolve_id(&d, "01JZ").is_err());
}

// @spec CLI-SES-001
#[test]
fn ses_001_sessions() {
    let (_t, d) = sessions_dir();
    write_session(&d, "01JF0000000000000000000001", 1_700_000_000, 0);
    write_session(&d, "01JF0000000000000000000002", 1_700_000_100, 3);
    let o = cmds::sessions(&d, None, false);
    assert_eq!(o.code, 0, "{}", o.output);
    for want in [
        "01JF0000000000000000000001",
        "01JF0000000000000000000002",
        "2023-11-14",
        "/home/dev/proj",
        "claude",
        "sealed",
    ] {
        assert!(o.output.contains(want), "{want}:\n{}", o.output);
    }
    assert!(
        !o.output.contains("sk-ant-SECRET0123456789"),
        "scrubbed command:\n{}",
        o.output
    );
    let o = cmds::sessions(&d, Some(1), true);
    let v: Value = serde_json::from_str(&o.output).unwrap();
    let a = v.as_array().unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(
        a[0]["session_id"], "01JF0000000000000000000002",
        "newest first"
    );
    assert_eq!(a[0]["exit_code"], 3);
}

// @spec CLI-SES-002
#[test]
fn ses_002_export_output() {
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("x.jsonl");
    let mut stdout = Vec::new();
    cmds::export_output(b"abc", Some(&out), &mut stdout).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"abc");
    assert!(stdout.is_empty());
    assert!(
        cmds::export_output(b"def", Some(&out), &mut stdout).is_err(),
        "exists"
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"abc");
    let link = d.path().join("link");
    std::os::unix::fs::symlink(d.path().join("target"), &link).unwrap();
    assert!(
        cmds::export_output(b"x", Some(&link), &mut stdout).is_err(),
        "no symlink following"
    );
    assert!(!d.path().join("target").exists());
    cmds::export_output(b"ghi", None, &mut stdout).unwrap();
    assert_eq!(stdout, b"ghi");
}

// ---------------------------------------------------------------------------------------------
// guard review

struct Guards {
    sessions: Vec<GuardSession>,
    reviewed: RefCell<Vec<String>>,
}

impl GuardSessions for Guards {
    fn list(&self) -> Vec<GuardSession> {
        self.sessions.clone()
    }
    fn review(&self, s: &GuardSession) -> Result<(), String> {
        self.reviewed.borrow_mut().push(s.session_id.clone());
        Ok(())
    }
}

fn gs(id: &str, project: &Path, unresolved: usize) -> GuardSession {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(project).unwrap();
    GuardSession {
        session_id: id.into(),
        project: project.into(),
        project_id: (m.dev(), m.ino()),
        unresolved,
    }
}

// @spec CLI-GRD-001
#[test]
fn grd_001_interactive_and_newest() {
    let d = tempfile::tempdir().unwrap();
    let g = Guards {
        sessions: vec![
            gs("01JA", d.path(), 1),
            gs("01JB", d.path(), 2),
            gs("01JC", d.path(), 0),
        ],
        reviewed: RefCell::new(vec![]),
    };
    assert_eq!(cmds::guard_review(None, false, &g).code, 1);
    assert!(g.reviewed.borrow().is_empty());
    assert_eq!(cmds::guard_review(None, true, &g).code, 0);
    assert_eq!(
        *g.reviewed.borrow(),
        ["01JB"],
        "newest with unresolved items"
    );
    assert_eq!(cmds::guard_review(Some("01JA"), true, &g).code, 0);
    assert_eq!(g.reviewed.borrow().last().unwrap(), "01JA");
}

// @spec CLI-GRD-002
#[test]
fn grd_002_project_identity() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("proj");
    std::fs::create_dir(&p).unwrap();
    let s = gs("01JA", &p, 1);
    // Move the original aside (not removed): a removed directory's inode can be reused at once.
    std::fs::rename(&p, d.path().join("old")).unwrap();
    std::fs::create_dir(d.path().join("other")).unwrap();
    std::fs::rename(d.path().join("other"), &p).unwrap();
    let g = Guards {
        sessions: vec![s],
        reviewed: RefCell::new(vec![]),
    };
    let o = cmds::guard_review(Some("01JA"), true, &g);
    assert_eq!(o.code, 1, "{}", o.output);
    assert!(g.reviewed.borrow().is_empty());
}

// @spec CLI-GRD-003
#[test]
fn grd_003_applies_review() {
    let d = tempfile::tempdir().unwrap();
    let g = Guards {
        sessions: vec![gs("01JA", d.path(), 1)],
        reviewed: RefCell::new(vec![]),
    };
    assert_eq!(cmds::guard_review(Some("01JA"), true, &g).code, 0);
    assert_eq!(*g.reviewed.borrow(), ["01JA"]);
}

/// The real store lists what GATE stored for a finished session.
// @spec CLI-GRD-001, CLI-GRD-003
#[test]
fn grd_store_lists_gate_sessions() {
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;
    struct H;
    impl sandbox_core::gate::guard::GuardHooks for H {
        fn audit(&self, _ev: Event) {}
        fn notice(&self, _t: &str) {}
    }
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let (project, state) = (root.join("p"), root.join("state"));
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&project)
            .status()
            .unwrap()
            .success()
    );
    let g = sandbox_core::gate::guard::Guard::start(
        &project,
        &state,
        "01JSESSION",
        &[],
        sandbox_core::gate::guard::WatchMode::Unavailable,
        Arc::new(H),
    )
    .unwrap();
    std::fs::write(project.join(".git/hooks/post-merge"), "agent").unwrap();
    g.final_sweep();
    g.stop();
    let m = std::fs::metadata(&project).unwrap();
    let store = cmds::StateGuardStore::new(state);
    assert_eq!(
        store.list(),
        [GuardSession {
            session_id: "01JSESSION".into(),
            project: project.clone(),
            project_id: (m.dev(), m.ino()),
            unresolved: 1,
        }]
    );
}

// ---------------------------------------------------------------------------------------------
// doctor

fn tree(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            out.push((e.path(), m.len()));
            if m.is_dir() {
                out.extend(tree(&e.path()));
            }
        }
    }
    out.sort();
    out
}

// doctor lists the toolchains a session would open from PATH, with carve-outs, scanning
// afresh and writing no scan cache.
// @spec CLI-DOC-008
#[test]
fn doc_008_doctor_lists_path_toolchains() {
    let mut b = pbox(Some(PROJECT));
    trust(&b);
    let home = b.ctx.locations.home.clone();
    std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
    std::fs::write(home.join(".cargo/bin/cargo"), "x").unwrap();
    std::fs::write(home.join(".cargo/credentials.toml"), "x").unwrap();
    b.ctx.env = env(&[(
        "PATH",
        &format!("/usr/bin:{}", home.join(".cargo/bin").display()),
    )]);
    let o = cmds::doctor(&b.ctx, &Store::default());
    assert!(
        o.output.contains("toolchains opened from PATH: 1\n"),
        "{}",
        o.output
    );
    assert!(
        o.output
            .contains("  ~/.cargo (from ~/.cargo/bin), without ~/.cargo/credentials.toml\n"),
        "{}",
        o.output
    );
    assert!(!b.ctx.locations.cache_dir.join("path-roots").exists());
}

// @spec CLI-DOC-001
#[test]
fn doc_001_report() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    let home = b.root.parent().unwrap().join("home");
    let before = tree(b.root.parent().unwrap());
    let o = cmds::doctor(&b.ctx, &Store::default());
    assert_eq!(tree(b.root.parent().unwrap()), before, "nothing modified");
    let _ = home;
    let platform = if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Landlock"
    };
    for want in [
        platform,
        b.ctx.locations.config_dir.to_str().unwrap(),
        b.ctx.locations.state_dir.to_str().unwrap(),
        b.ctx.locations.cache_dir.to_str().unwrap(),
        "git",
        "codex",
        "github",
        "GITHUB_TOKEN",
    ] {
        assert!(o.output.contains(want), "{want}:\n{}", o.output);
    }
    assert!(!o.output.contains("ghp_0123456789"));
    if cfg!(target_os = "macos") {
        assert!(o.output.contains("Keychain"), "{}", o.output);
    }
}

// @spec CLI-DOC-003
#[test]
fn doc_003_preset_line() {
    const MAP: &str = "(claude → claude-code, codex → codex, cursor-agent → cursor-agent)";
    let line = |o: &str| {
        o.lines()
            .find(|l| l.trim_start().starts_with("presets:"))
            .unwrap_or_else(|| panic!("no presets line:\n{o}"))
            .trim()
            .to_string()
    };
    // With a muzzle.toml, its extends decides.
    let b = pbox(Some(PROJECT));
    trust(&b);
    assert_eq!(
        line(&cmds::doctor(&b.ctx, &Store::default()).output),
        "presets: codex (from muzzle.toml extends)"
    );
    let b = pbox(Some("version = 1\n"));
    trust(&b);
    assert_eq!(
        line(&cmds::doctor(&b.ctx, &Store::default()).output),
        "presets: none (from muzzle.toml extends)"
    );
    // Without one, run picks from the agent command.
    let b = pbox(None);
    assert_eq!(
        line(&cmds::doctor(&b.ctx, &Store::default()).output),
        format!("presets: chosen from the agent command at muzzle run {MAP}")
    );
    // Presets from the user config come first.
    let cfg = &b.ctx.locations.config_dir;
    std::fs::create_dir_all(cfg).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        "version = 1\nextends = [\"python\"]\n",
    )
    .unwrap();
    assert_eq!(
        line(&cmds::doctor(&b.ctx, &Store::default()).output),
        format!("presets: python, plus one chosen from the agent command at muzzle run {MAP}")
    );
}

// @spec CLI-DOC-004
#[test]
fn doc_004_stored_secrets_readable() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    let cfg = &b.ctx.locations.config_dir;
    std::fs::create_dir_all(cfg).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        "version = 1\n\n[[credentials]]\nname = \"github\"\nplaceholder_env = [\"GITHUB_TOKEN\"]\ndestinations = [\"api.github.com\"]\nsource = \"os-store:muzzle/github\"\n\n[[credentials]]\nname = \"npm\"\nplaceholder_env = [\"NPM_TOKEN\"]\ndestinations = [\"registry.npmjs.org\"]\nsource = \"os-store:muzzle/npm\"\n",
    )
    .unwrap();
    let store = Store {
        locked: vec!["github".into()],
        ..Default::default()
    };
    let o = cmds::doctor(&b.ctx, &store).output;
    assert!(
        o.contains("github (os-store:muzzle/github): stored, but this muzzle build can't read it: run muzzle secret set github"),
        "{o}"
    );
    assert!(
        o.contains("npm (os-store:muzzle/npm): not stored: run muzzle secret set npm"),
        "{o}"
    );
    store.set("npm", b"npm_0123456789").unwrap();
    let o = cmds::doctor(&b.ctx, &store).output;
    assert!(
        o.contains("  npm (os-store:muzzle/npm)\n"),
        "readable: no note\n{o}"
    );

    // An item another program stored (airlock, before the rename).
    std::fs::write(
        cfg.join("config.toml"),
        "version = 1\n\n[[credentials]]\nname = \"github\"\nplaceholder_env = [\"GITHUB_TOKEN\"]\ndestinations = [\"api.github.com\"]\nsource = \"os-store:airlock/github\"\n",
    )
    .unwrap();
    let store = Store {
        locked: vec!["airlock/github".into()],
        ..Default::default()
    };
    let o = cmds::doctor(&b.ctx, &store).output;
    assert!(
        o.contains("github (os-store:airlock/github): stored by another program, so macOS asks for your password each session: run muzzle secret set github"),
        "{o}"
    );
}

// @spec CRED-SRC-011
#[test]
fn src_011_keychain_prompts_named_at_start() {
    use sandbox_core::cred::Source;
    let os = |s: &str, a: &str| Source::OsStore {
        service: s.into(),
        account: a.into(),
    };
    let (gh, npm, envy) = (
        os("airlock", "github"),
        os("muzzle", "npm"),
        Source::Env(vec!["ENVY".into()]),
    );
    let c = [("github", &gh), ("npm", &npm), ("envy", &envy)];
    let store = Store {
        locked: vec!["airlock/github".into(), "npm".into()],
        ..Default::default()
    };
    assert_eq!(secret::keychain_prompts(c, &store), ["github", "npm"]);
    assert_eq!(
        secret::keychain_prompt_notice("github"),
        "github: macOS will ask for your password to read it (stored by another program); run muzzle secret set github to stop the prompts"
    );
    let store = Store::default();
    assert!(
        secret::keychain_prompts(c, &store).is_empty(),
        "missing items don't prompt"
    );
}

// @spec CLI-DOC-006
#[test]
fn doc_006_unsupplied_secrets_in_the_verdict() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    let cfg = &b.ctx.locations.config_dir;
    // 0700 as muzzle makes it: under umask 002 a plain create_dir_all fails the integrity check.
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(cfg)
            .unwrap();
    }
    std::fs::write(
        cfg.join("config.toml"),
        "version = 1\n\n[[credentials]]\nname = \"github\"\nplaceholder_env = [\"GITHUB_TOKEN\"]\ndestinations = [\"api.github.com\"]\nsource = \"os-store:muzzle/github\"\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            cfg.join("config.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    let store = Store {
        locked: vec!["github".into()],
        ..Default::default()
    };
    let o = cmds::doctor(&b.ctx, &store);
    assert_eq!(o.code, 0, "a session can still start:\n{}", o.output);
    assert!(
        o.output.trim_end().ends_with(
            "A session can start here, but muzzle can't supply: github. Run muzzle secret set <name> for each."
        ),
        "{}",
        o.output
    );
    let store = Store::default();
    store.set("github", b"ghp_x").unwrap();
    let o = cmds::doctor(&b.ctx, &store).output;
    assert!(o.trim_end().ends_with("A session can start here."), "{o}");
}

// @spec CLI-DOC-005
#[test]
fn doc_005_home_folder_is_not_a_failure() {
    let b = pbox(None);
    let mut ctx = b.ctx.clone();
    ctx.cwd = ctx.locations.home.clone();
    let o = cmds::doctor(&ctx, &Store::default());
    assert_eq!(o.code, 1, "no session can start in the home folder");
    assert!(
        o.output
            .trim_end()
            .ends_with("muzzle is set up. cd into a project folder to start a session there."),
        "{}",
        o.output
    );
    assert!(!o.output.contains("fix the items above"), "{}", o.output);
}

// @spec CLI-DOC-002
#[test]
fn doc_002_exit() {
    let b = pbox(Some(PROJECT));
    trust(&b);
    assert_eq!(
        cmds::doctor(&b.ctx, &Store::default()).code,
        0,
        "{}",
        cmds::doctor(&b.ctx, &Store::default()).output
    );
    let b = pbox(Some("version = 1\n\n[netwrk]\n"));
    assert_eq!(cmds::doctor(&b.ctx, &Store::default()).code, 1);
}
