//! POL-TRUST (project policy trust), POL-PERSIST (writes to `muzzle.toml`) and POL-MGD
//! (signed managed policy).

mod common;

use std::cell::RefCell;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Mutex;

use base64::Engine;
use common::{World, mode};
use sandbox_core::policy::builtin::BuiltinProvider;
use sandbox_core::policy::managed::SignedFileProvider;
use sandbox_core::policy::persist::{PersistError, PersistEvent, PolicyWriter, dir_id};
use sandbox_core::policy::providers::ProjectFileProvider;
use sandbox_core::policy::resolve::ResolveHooks;
use sandbox_core::policy::trust::{
    ProjectFile, ReviewRequest, Reviewer, TrustOutcome, TrustStore, escape_for_review, trust_gate,
};
use sandbox_core::policy::{PolicyProvider, Resolver};
use sha2::{Digest, Sha256};

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A scripted reviewer that records what it was shown.
#[derive(Default)]
struct Script {
    approve: bool,
    confirm_removal: bool,
    seen: Vec<ReviewRequest>,
    removal_asked: usize,
}

impl Reviewer for Script {
    fn approve(&mut self, req: &ReviewRequest) -> bool {
        self.seen.push(req.clone());
        self.approve
    }
    fn confirm_removal(&mut self, _: &Path) -> bool {
        self.removal_asked += 1;
        self.confirm_removal
    }
}

/// Panics if asked anything.
struct Silent;
impl Reviewer for Silent {
    fn approve(&mut self, _: &ReviewRequest) -> bool {
        panic!("must not prompt")
    }
    fn confirm_removal(&mut self, _: &Path) -> bool {
        panic!("must not prompt")
    }
}

fn store(w: &World) -> TrustStore {
    TrustStore::open(&w.loc.state_dir).unwrap()
}

fn load(w: &World) -> Option<ProjectFile> {
    ProjectFile::load(&w.project).unwrap()
}

// ------------------------------------------------------------------ POL-TRUST

// @spec POL-TRUST-001
#[test]
fn store_lives_under_state_dir_with_hash_and_snapshot() {
    let w = World::new();
    let s = store(&w);
    assert!(s.dir.starts_with(w.loc.state_dir.join("trust")));
    s.set(&w.project, b"a = 1\n").unwrap();
    let e = s.get(&w.project).unwrap().unwrap();
    assert_eq!(e.sha256, sha(b"a = 1\n"));
    assert_eq!(e.snapshot, b"a = 1\n");
    assert!(s.get(&w.home).unwrap().is_none(), "entries are per project");
}

// @spec POL-TRUST-001, POL-TRUST-010, POL-TRUST-011
#[test]
fn one_entry_per_project_replaced_on_approval() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"v1").unwrap();
    s.set(&w.project, b"v2").unwrap();
    let e = s.get(&w.project).unwrap().unwrap();
    assert_eq!(e.sha256, sha(b"v2"));
    let names: Vec<String> = fs::read_dir(&s.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names.iter().filter(|n| !n.starts_with("repo-")).count(),
        1,
        "exactly one entry for the project: {names:?}"
    );
    // The project is a git checkout: its repository entry holds one version too (POL-TRUST-011).
    assert_eq!(names.iter().filter(|n| n.starts_with("repo-")).count(), 1);
    assert_eq!(s.get_repo(&w.project).unwrap().unwrap().sha256, sha(b"v2"));
}

// @spec POL-TRUST-002
#[test]
fn project_file_must_be_a_regular_file_not_a_symlink() {
    let w = World::new();
    fs::write(w.home.join("elsewhere.toml"), "").unwrap();
    symlink(w.home.join("elsewhere.toml"), w.project.join("muzzle.toml")).unwrap();
    assert_eq!(
        ProjectFile::load(&w.project).unwrap_err().spec,
        "POL-TRUST-002"
    );

    fs::remove_file(w.project.join("muzzle.toml")).unwrap();
    fs::create_dir(w.project.join("muzzle.toml")).unwrap();
    assert_eq!(
        ProjectFile::load(&w.project).unwrap_err().spec,
        "POL-TRUST-002"
    );
}

// @spec POL-TRUST-002
#[test]
fn project_file_over_256_kib_aborts() {
    let w = World::new();
    w.write_project_file(&"#".repeat(256 * 1024 + 1));
    assert_eq!(
        ProjectFile::load(&w.project).unwrap_err().spec,
        "POL-TRUST-002"
    );
}

// @spec POL-TRUST-002
#[test]
fn absent_project_file_is_none() {
    let w = World::new();
    assert!(ProjectFile::load(&w.project).unwrap().is_none());
}

// @spec POL-TRUST-003
#[test]
fn bytes_are_read_once_and_hashed_as_read() {
    let w = World::new();
    w.write_project_file("[network]\nallow = [\"a.example\"]\n");
    let f = load(&w).unwrap();
    assert_eq!(f.bytes, b"[network]\nallow = [\"a.example\"]\n");
    assert_eq!(f.sha256, sha(&f.bytes));
    // Later changes don't alter what was loaded.
    w.write_project_file("[network]\nallow = [\"evil.example\"]\n");
    assert_eq!(f.sha256, sha(b"[network]\nallow = [\"a.example\"]\n"));
}

// @spec POL-TRUST-004
#[test]
fn trusted_file_loads_without_prompt() {
    let w = World::new();
    w.write_project_file("[network]\nallow = [\"a.example\"]\n");
    let f = load(&w).unwrap();
    let s = store(&w);
    s.set(&w.project, &f.bytes).unwrap();
    assert_eq!(
        trust_gate(&s, &w.project, Some(&f), true, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
    assert_eq!(
        trust_gate(&s, &w.project, Some(&f), false, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
}

// @spec POL-TRUST-005
#[test]
fn new_file_shown_with_effective_grants_and_approved() {
    let w = World::new();
    w.write_project_file(
        "[filesystem]\nwrite = [\"{project}/out\"]\n[network]\nallow = [\"a.example\"]\n[gating]\npush_repos = [\"github.com/forks/*\"]\nci_paths = [\"deploy/**\"]\n",
    );
    let f = load(&w).unwrap();
    let s = store(&w);
    let mut r = Script {
        approve: true,
        ..Default::default()
    };
    assert_eq!(
        trust_gate(&s, &w.project, Some(&f), true, &mut r).unwrap(),
        TrustOutcome::Approved
    );
    let req = &r.seen[0];
    assert!(!req.is_diff);
    assert!(req.display.contains("a.example"));
    assert!(
        req.effective_grants.iter().any(|g| g.contains("a.example")),
        "{:?}",
        req.effective_grants
    );
    assert!(
        req.effective_grants.iter().any(|g| g.contains("out")),
        "{:?}",
        req.effective_grants
    );
    assert!(
        req.effective_grants
            .iter()
            .any(|g| g == "push repo github.com/forks/*"),
        "{:?}",
        req.effective_grants
    );
    // A project's CI paths are shown for review too (they change what asks).
    assert!(
        req.effective_grants
            .iter()
            .any(|g| g == "CI path deploy/**"),
        "{:?}",
        req.effective_grants
    );
    assert_eq!(s.get(&w.project).unwrap().unwrap().sha256, f.sha256);
}

// @spec POL-TRUST-005
#[test]
fn changed_file_shown_as_diff() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"[network]\nallow = [\"a.example\"]\n")
        .unwrap();
    w.write_project_file("[network]\nallow = [\"a.example\", \"b.example\"]\n");
    let f = load(&w).unwrap();
    let mut r = Script {
        approve: true,
        ..Default::default()
    };
    trust_gate(&s, &w.project, Some(&f), true, &mut r).unwrap();
    assert!(r.seen[0].is_diff);
    assert!(r.seen[0].display.contains("b.example"));
}

// @spec POL-TRUST-005
#[test]
fn refusal_aborts_and_keeps_old_entry() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"old").unwrap();
    w.write_project_file("[network]\nallow = [\"b.example\"]\n");
    let f = load(&w).unwrap();
    let mut r = Script {
        approve: false,
        ..Default::default()
    };
    assert!(trust_gate(&s, &w.project, Some(&f), true, &mut r).is_err());
    assert_eq!(s.get(&w.project).unwrap().unwrap().sha256, sha(b"old"));
}

// @spec POL-TRUST-006
#[test]
fn review_escapes_and_flags_suspicious_characters() {
    let e = escape_for_review("allow = [\"a.example\"]\n");
    assert_eq!(e.text, "allow = [\"a.example\"]\n");
    assert_eq!(e.flagged, 0);

    let tricky =
        "allow = [\"a.example\" \u{202e}, \"b\u{200b}.example\", \"\u{1b}[2J\", \"caf\u{e9}\"]";
    let e = escape_for_review(tricky);
    assert_eq!(e.flagged, 4, "{}", e.text);
    for raw in ['\u{202e}', '\u{200b}', '\u{1b}', '\u{e9}'] {
        assert!(!e.text.contains(raw), "{raw:?} shown raw: {}", e.text);
    }
    assert!(
        e.text.contains("U+202E") && e.text.contains("U+200B"),
        "{}",
        e.text
    );
}

// @spec POL-TRUST-006
#[test]
fn review_request_uses_escaped_text() {
    let w = World::new();
    w.write_project_file("[network]\nallow = [\"a\u{200b}.example\"]\n");
    // The zero-width space makes the domain invalid; the file still gets shown escaped first.
    let f = load(&w).unwrap();
    let mut r = Script {
        approve: false,
        ..Default::default()
    };
    let _ = trust_gate(&store(&w), &w.project, Some(&f), true, &mut r);
    assert_eq!(r.seen.len(), 1);
    assert!(r.seen[0].flagged_chars >= 1);
    assert!(!r.seen[0].display.contains('\u{200b}'));
}

// @spec POL-TRUST-007
#[test]
fn removed_file_needs_confirmation() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"x").unwrap();
    let mut no = Script {
        confirm_removal: false,
        ..Default::default()
    };
    assert!(trust_gate(&s, &w.project, None, true, &mut no).is_err());
    assert!(s.get(&w.project).unwrap().is_some());

    let mut yes = Script {
        confirm_removal: true,
        ..Default::default()
    };
    assert_eq!(
        trust_gate(&s, &w.project, None, true, &mut yes).unwrap(),
        TrustOutcome::RemovalConfirmed
    );
    assert!(s.get(&w.project).unwrap().is_none());
    assert_eq!(
        trust_gate(&s, &w.project, None, true, &mut Silent).unwrap(),
        TrustOutcome::NoProjectFile
    );
}

// @spec POL-TRUST-008
#[test]
fn non_interactive_review_aborts_naming_policy_trust() {
    let w = World::new();
    let s = store(&w);
    w.write_project_file("[network]\nallow = [\"a.example\"]\n");
    let f = load(&w).unwrap();
    let e = trust_gate(&s, &w.project, Some(&f), false, &mut Silent).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-008");
    assert!(e.message.contains("muzzle policy trust"), "{e}");

    s.set(&w.project, b"x").unwrap();
    let e = trust_gate(&s, &w.project, None, false, &mut Silent).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-008");
}

struct RecordingHooks {
    calls: Rc<RefCell<Vec<Vec<String>>>>,
    create: Option<PathBuf>,
}

impl ResolveHooks for RecordingHooks {
    fn seed(&mut self, applied: &[String]) {
        self.calls.borrow_mut().push(applied.to_vec());
        if let Some(p) = &self.create {
            fs::create_dir_all(p).unwrap();
        }
    }
}

fn project_provider(w: &World, approve: bool) -> Box<dyn PolicyProvider> {
    Box::new(ProjectFileProvider {
        store: store(w),
        reviewer: Mutex::new(Box::new(Script {
            approve,
            ..Default::default()
        })),
    })
}

// @spec POL-TRUST-009
#[test]
fn seeding_and_canonicalization_happen_after_the_trust_gate() {
    let w = World::new();
    w.write_project_file("extends = [\"node\"]\n");
    let calls = Rc::new(RefCell::new(vec![]));

    // Refused review: no seeding.
    let r = Resolver {
        providers: vec![Box::new(BuiltinProvider), project_provider(&w, false)],
    };
    let mut hooks = RecordingHooks {
        calls: calls.clone(),
        create: None,
    };
    assert!(r.resolve(&w.ctx(), &mut hooks).is_err());
    assert!(
        calls.borrow().is_empty(),
        "seed hook ran before the trust gate passed"
    );

    // Approved: seeding runs with the applied presets, and grants see the seeded dir.
    let npm = w.home.join(".npm");
    let r = Resolver {
        providers: vec![Box::new(BuiltinProvider), project_provider(&w, true)],
    };
    let mut hooks = RecordingHooks {
        calls: calls.clone(),
        create: Some(npm.clone()),
    };
    let p = r.resolve(&w.ctx(), &mut hooks).unwrap();
    assert_eq!(calls.borrow().as_slice(), [vec!["node".to_string()]]);
    assert!(
        p.filesystem.write.iter().any(|g| g.path == npm),
        "seeded dir must not be skipped"
    );
}

// @spec POL-TRUST-010
#[test]
fn rollback_to_an_earlier_approved_version_needs_review() {
    let w = World::new();
    let s = store(&w);
    w.write_project_file("[network]\nallow = [\"a.example\"]\n");
    let v1 = load(&w).unwrap();
    trust_gate(
        &s,
        &w.project,
        Some(&v1),
        true,
        &mut Script {
            approve: true,
            ..Default::default()
        },
    )
    .unwrap();
    w.write_project_file("[network]\nallow = [\"b.example\"]\n");
    let v2 = load(&w).unwrap();
    trust_gate(
        &s,
        &w.project,
        Some(&v2),
        true,
        &mut Script {
            approve: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut r = Script {
        approve: false,
        ..Default::default()
    };
    assert!(trust_gate(&s, &w.project, Some(&v1), true, &mut r).is_err());
    assert_eq!(r.seen.len(), 1, "v1 must be reviewed again");
}

// ------------------------------------------------------------------ POL-PERSIST

struct Persist {
    w: World,
    store: TrustStore,
    events: Vec<PersistEvent>,
}

impl Persist {
    fn new(initial: Option<&str>) -> Persist {
        let w = World::new();
        let store = store(&w);
        if let Some(t) = initial {
            w.write_project_file(t);
            store.set(&w.project, t.as_bytes()).unwrap();
        }
        Persist {
            w,
            store,
            events: vec![],
        }
    }

    fn add(&mut self, host: &str, hint: Option<&str>) -> Result<(), PersistError> {
        let id = dir_id(&self.w.project).unwrap();
        let mut sink = |e: PersistEvent| self.events.push(e);
        let mut writer = PolicyWriter {
            project_root: self.w.project.clone(),
            project_id: id,
            store: &self.store,
            preset_hint: hint.map(String::from),
            audit: &mut sink,
        };
        writer.add_network_allow(host)
    }

    fn file(&self) -> String {
        fs::read_to_string(self.w.project.join("muzzle.toml")).unwrap()
    }
}

// @spec POL-PERSIST-001, POL-PERSIST-005
#[test]
fn writes_when_file_matches_trust_and_updates_entry() {
    let mut p = Persist::new(Some("[network]\nallow = [\"a.example\"]\n"));
    p.add("b.example", None).unwrap();
    let text = p.file();
    assert!(
        text.contains("b.example") && text.contains("a.example"),
        "{text}"
    );
    assert_eq!(
        p.store.get(&p.w.project).unwrap().unwrap().sha256,
        sha(text.as_bytes())
    );
    assert!(
        matches!(&p.events[..], [PersistEvent::Written { new_hash, .. }] if *new_hash == sha(text.as_bytes()))
    );
}

// @spec POL-PERSIST-001
#[test]
fn creates_file_when_absent_and_untrusted() {
    let mut p = Persist::new(None);
    p.add("a.example", None).unwrap();
    assert!(p.file().contains("a.example"));
    assert!(p.store.get(&p.w.project).unwrap().is_some());
}

// @spec POL-PERSIST-001, POL-PERSIST-002
#[test]
fn refuses_when_file_changed_since_trusted() {
    let mut p = Persist::new(Some("[network]\nallow = [\"a.example\"]\n"));
    p.w.write_project_file("[network]\nallow = [\"a.example\", \"sneaky.example\"]\n");
    match p.add("b.example", None) {
        Err(PersistError::Refused(r)) => assert!(r.diff.contains("sneaky.example"), "{}", r.diff),
        other => panic!("expected refusal, got {other:?}"),
    }
    assert!(!p.file().contains("b.example"), "file must not be modified");
    assert!(matches!(
        &p.events[..],
        [PersistEvent::RefusedUntrustedChange { .. }]
    ));
}

// @spec POL-PERSIST-001, POL-PERSIST-002
#[test]
fn refuses_when_file_absent_but_entry_exists() {
    let mut p = Persist::new(Some("[network]\nallow = [\"a.example\"]\n"));
    fs::remove_file(p.w.project.join("muzzle.toml")).unwrap();
    assert!(matches!(
        p.add("b.example", None),
        Err(PersistError::Refused(_))
    ));
    assert!(!p.w.project.join("muzzle.toml").exists());
}

// @spec POL-PERSIST-003
#[test]
fn refuses_when_project_directory_replaced() {
    let mut p = Persist::new(Some("[network]\nallow = []\n"));
    let id = dir_id(&p.w.project).unwrap();
    let moved = p.w.home.join("work/moved");
    fs::rename(&p.w.project, &moved).unwrap();
    fs::create_dir(&p.w.project).unwrap();
    fs::write(p.w.project.join("muzzle.toml"), "[network]\nallow = []\n").unwrap();
    let mut sink = |e: PersistEvent| p.events.push(e);
    let mut writer = PolicyWriter {
        project_root: p.w.project.clone(),
        project_id: id,
        store: &p.store,
        preset_hint: None,
        audit: &mut sink,
    };
    assert!(matches!(
        writer.add_network_allow("b.example"),
        Err(PersistError::ProjectMoved)
    ));
}

// @spec POL-PERSIST-003
#[test]
fn written_file_is_0600_and_no_temp_files_remain() {
    let mut p = Persist::new(None);
    p.add("a.example", None).unwrap();
    assert_eq!(mode(&p.w.project.join("muzzle.toml")), 0o600);
    let names: Vec<_> = fs::read_dir(&p.w.project)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names.len(),
        2,
        "only .git and muzzle.toml expected: {names:?}"
    );
}

// @spec POL-PERSIST-003
#[test]
fn refuses_symlinked_muzzle_toml_without_following_it() {
    let mut p = Persist::new(None);
    let outside = p.w.home.join("outside.toml");
    fs::write(&outside, "keep me").unwrap();
    symlink(&outside, p.w.project.join("muzzle.toml")).unwrap();
    // A symlink is not a trusted regular file: refuse, and never write through it.
    assert!(p.add("a.example", None).is_err());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "keep me");
}

// @spec POL-PERSIST-004
#[test]
fn edits_preserve_comments_and_order() {
    let original = "# team policy\nversion = 1\n\n[filesystem]\nread = [\"/opt/x\"] # tools\n\n[network]\n# hosts we need\nallow = [\"a.example\"]\nunknown = \"deny\"\n";
    let mut p = Persist::new(Some(original));
    p.add("b.example", None).unwrap();
    let text = p.file();
    for keep in [
        "# team policy",
        "read = [\"/opt/x\"] # tools",
        "# hosts we need",
        "unknown = \"deny\"",
    ] {
        assert!(text.contains(keep), "lost {keep:?}:\n{text}");
    }
    assert!(text.find("[filesystem]").unwrap() < text.find("[network]").unwrap());
    let expected = original.replace(
        "allow = [\"a.example\"]",
        "allow = [\"a.example\", \"b.example\"]",
    );
    assert_eq!(text, expected);
}

// @spec POL-PERSIST-006
#[test]
fn creating_file_records_the_preset_hint() {
    let mut p = Persist::new(None);
    p.add("a.example", Some("claude-code")).unwrap();
    let parsed: toml::Table = p.file().parse().unwrap();
    let ext: Vec<&str> = parsed["extends"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        ext,
        ["claude-code", "registries"],
        "what the hint applied, in order"
    );

    // Editing an existing file doesn't add extends.
    let mut p = Persist::new(Some("[network]\nallow = []\n"));
    p.add("a.example", Some("claude-code")).unwrap();
    assert!(!p.file().contains("extends"));
}

// ------------------------------------------------------------------ POL-MGD

struct Bundle {
    w: World,
    kp: minisign::KeyPair,
    dir: PathBuf,
}

impl Bundle {
    fn new() -> Bundle {
        let w = World::new();
        let dir = w.home.join("corp");
        fs::create_dir(&dir).unwrap();
        Bundle {
            w,
            kp: minisign::KeyPair::generate_unencrypted_keypair().unwrap(),
            dir,
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("bundle.toml")
    }

    fn write(&self, toml: &str) {
        fs::write(self.path(), toml).unwrap();
        let sig = minisign::sign(
            Some(&self.kp.pk),
            &self.kp.sk,
            Cursor::new(toml.as_bytes()),
            Some("t"),
            None,
        )
        .unwrap();
        fs::write(self.dir.join("bundle.toml.minisig"), sig.to_string()).unwrap();
    }

    fn provider(&self) -> SignedFileProvider {
        SignedFileProvider {
            path: self.path(),
            pubkey: self.kp.pk.to_base64(),
            state_dir: self.w.loc.state_dir.clone(),
            write_grants: vec![],
        }
    }

    fn load(
        &self,
    ) -> Result<Vec<sandbox_core::policy::PolicyLayer>, sandbox_core::policy::PolicyError> {
        self.provider().load(&self.w.ctx())
    }
}

// @spec POL-MGD-001
#[test]
fn valid_signed_bundle_loads() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n[network]\nallow = [\"corp.example\"]\n");
    let layers = b.load().unwrap();
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0].network.allow[0].value.host, "corp.example");
}

// @spec POL-MGD-001
#[test]
fn signature_from_another_key_rejected() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n");
    let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let mut p = b.provider();
    p.pubkey = other.pk.to_base64();
    assert_eq!(p.load(&b.w.ctx()).unwrap_err().spec, "POL-MGD-003");
}

/// Rewrite a prehashed (`ED`) signature file to claim the legacy (`Ed`) algorithm.
fn to_legacy(sig_text: &str) -> String {
    let mut lines: Vec<String> = sig_text.lines().map(String::from).collect();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut raw = b64.decode(&lines[1]).unwrap();
    assert_eq!(
        &raw[..2],
        b"ED",
        "test assumes the minisign crate signs prehashed"
    );
    raw[1] = b'd';
    lines[1] = b64.encode(raw);
    lines.join("\n") + "\n"
}

// @spec POL-MGD-002
#[test]
fn legacy_signatures_rejected() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n");
    let sig_path = b.dir.join("bundle.toml.minisig");
    let legacy = to_legacy(&fs::read_to_string(&sig_path).unwrap());
    fs::write(&sig_path, legacy).unwrap();
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-002");
}

// @spec POL-MGD-003
#[test]
fn missing_bundle_or_signature_or_tampering_aborts() {
    let b = Bundle::new();
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-003", "missing bundle");
    b.write("bundle_version = 1\n");
    fs::write(
        b.path(),
        "bundle_version = 1\n[network]\nallow = [\"evil.example\"]\n",
    )
    .unwrap();
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-003", "tampered bundle");
    b.write("bundle_version = 1\n");
    fs::remove_file(b.dir.join("bundle.toml.minisig")).unwrap();
    assert_eq!(
        b.load().unwrap_err().spec,
        "POL-MGD-003",
        "missing signature"
    );
}

// @spec POL-MGD-004
#[test]
fn bundle_version_required_and_rollback_rejected() {
    let b = Bundle::new();
    b.write("[network]\nallow = []\n");
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-004");
    b.write("bundle_version = 5\n");
    b.load().unwrap();
    b.write("bundle_version = 5\n");
    b.load().unwrap();
    b.write("bundle_version = 4\n");
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-004");
    b.write("bundle_version = 6\n");
    b.load().unwrap();
    b.write("bundle_version = 5\n");
    assert_eq!(
        b.load().unwrap_err().spec,
        "POL-MGD-004",
        "highest accepted is now 6"
    );
}

// @spec POL-MGD-004
#[test]
fn rollback_state_is_per_public_key() {
    let b = Bundle::new();
    b.write("bundle_version = 9\n");
    b.load().unwrap();
    // A different key starts from no recorded version.
    let b2 = Bundle {
        w: b.w,
        kp: minisign::KeyPair::generate_unencrypted_keypair().unwrap(),
        dir: b.dir,
    };
    b2.write("bundle_version = 1\n");
    b2.load().unwrap();
}

// @spec POL-MGD-005
#[test]
fn bundle_inside_project_tmp_or_write_grant_rejected() {
    let b = Bundle::new();
    for dir in [b.w.project.join("policy"), b.w.tmp.join("policy")] {
        fs::create_dir_all(&dir).unwrap();
        let mut p = b.provider();
        p.path = dir.join("bundle.toml");
        fs::copy(b.path(), &p.path).ok();
        assert_eq!(
            p.load(&b.w.ctx()).unwrap_err().spec,
            "POL-MGD-005",
            "{dir:?}"
        );
    }
    b.write("bundle_version = 1\n");
    let mut p = b.provider();
    p.write_grants = vec![b.dir.clone()];
    assert_eq!(p.load(&b.w.ctx()).unwrap_err().spec, "POL-MGD-005");
}

// ================================================================== edge cases

// @spec POL-TRUST-001
#[test]
fn entries_are_independent_per_project_and_keyed_canonically() {
    let w = World::new();
    let other = w.home.join("work/other");
    fs::create_dir_all(&other).unwrap();
    let s = store(&w);
    s.set(&w.project, b"one").unwrap();
    s.set(&other, b"two").unwrap();
    assert_eq!(s.get(&w.project).unwrap().unwrap().snapshot, b"one");
    assert_eq!(s.get(&other).unwrap().unwrap().snapshot, b"two");
    let link = w.home.join("repo-link");
    symlink(&w.project, &link).unwrap();
    assert_eq!(
        s.get(&link).unwrap().unwrap().snapshot,
        b"one",
        "a symlinked path is the same project"
    );
    s.remove(&other).unwrap();
    assert!(s.get(&other).unwrap().is_none());
    assert!(
        s.get(&w.project).unwrap().is_some(),
        "removing one entry leaves the other"
    );
}

// @spec POL-TRUST-002
#[test]
fn fifo_project_file_aborts_without_blocking() {
    let w = World::new();
    let p = w.project.join("muzzle.toml");
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let root = w.project.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(ProjectFile::load(&root).map(|_| ())).unwrap());
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("loading a FIFO must not block");
    assert_eq!(r.unwrap_err().spec, "POL-TRUST-002");
}

// @spec POL-TRUST-002
#[test]
fn exactly_256_kib_is_accepted() {
    let w = World::new();
    w.write_project_file(&"#".repeat(256 * 1024));
    assert_eq!(load(&w).unwrap().bytes.len(), 256 * 1024);
}

/// Swaps the file on disk while the developer is looking at the review.
struct Swapper {
    path: PathBuf,
}
impl Reviewer for Swapper {
    fn approve(&mut self, _: &ReviewRequest) -> bool {
        fs::write(&self.path, "[network]\nallow = [\"evil.example\"]\n").unwrap();
        true
    }
    fn confirm_removal(&mut self, _: &Path) -> bool {
        false
    }
}

// @spec POL-TRUST-003
#[test]
fn approved_bytes_are_the_bytes_that_load_even_if_the_file_changes_during_review() {
    let w = World::new();
    w.write_project_file("[network]\nallow = [\"good.example\"]\n");
    let provider = ProjectFileProvider {
        store: store(&w),
        reviewer: Mutex::new(Box::new(Swapper {
            path: w.project.join("muzzle.toml"),
        })),
    };
    let r = Resolver {
        providers: vec![Box::new(BuiltinProvider), Box::new(provider)],
    };
    let p = r
        .resolve(&w.ctx(), &mut sandbox_core::policy::resolve::NoHooks)
        .unwrap();
    assert!(
        p.network
            .allow
            .iter()
            .any(|a| a.value.host == "good.example")
    );
    assert!(
        !p.network
            .allow
            .iter()
            .any(|a| a.value.host == "evil.example"),
        "loaded bytes differ from reviewed bytes"
    );
    assert_eq!(
        store(&w).get(&w.project).unwrap().unwrap().sha256,
        sha(b"[network]\nallow = [\"good.example\"]\n")
    );
}

// @spec POL-TRUST-005
#[test]
fn effective_grants_cover_every_kind_of_grant_and_hide_nothing() {
    let w = World::new();
    w.write_project_file(
        "extends = [\"node\"]\n[filesystem]\nread = [\"/opt/tools\"]\nwrite = [\"{project}/out\"]\n\
         [network]\nallow = [\"a.example\"]\nloopback_ports = [5173]\n\
         [[gate]]\nid = \"proj-gate\"\nmatch = { host = \"a.example\" }\naction = \"prompt\"\n\
         [gating]\nprotected_refs = [\"refs/heads/prod\"]\n[guard]\nreview_paths = [\"tools/hooks/**\"]\n",
    );
    let f = load(&w).unwrap();
    let mut r = Script {
        approve: true,
        ..Default::default()
    };
    trust_gate(&store(&w), &w.project, Some(&f), true, &mut r).unwrap();
    let g = r.seen[0].effective_grants.join("\n");
    for needle in [
        "node",
        "/opt/tools",
        "out",
        "a.example",
        "5173",
        "proj-gate",
    ] {
        assert!(g.contains(needle), "effective grants omit {needle}:\n{g}");
    }
}

// @spec POL-TRUST-005
#[test]
fn diff_shows_removed_and_added_lines() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"[network]\nallow = [\"old.example\"]\n")
        .unwrap();
    w.write_project_file("[network]\nallow = [\"new.example\"]\n");
    let f = load(&w).unwrap();
    let mut r = Script {
        approve: false,
        ..Default::default()
    };
    let _ = trust_gate(&s, &w.project, Some(&f), true, &mut r);
    let d = &r.seen[0].display;
    assert!(
        d.lines()
            .any(|l| l.starts_with('-') && l.contains("old.example")),
        "{d}"
    );
    assert!(
        d.lines()
            .any(|l| l.starts_with('+') && l.contains("new.example")),
        "{d}"
    );
}

// @spec POL-TRUST-006
#[test]
fn escape_classes_exhaustively() {
    // Ordinary whitespace is shown as-is and not flagged.
    let e = escape_for_review("a\tb\nc");
    assert_eq!((e.text.as_str(), e.flagged), ("a\tb\nc", 0));
    for c in [
        '\u{0}', '\u{1b}', '\r', '\u{7f}', '\u{85}', '\u{9b}', '\u{200b}', '\u{200c}', '\u{200d}',
        '\u{2060}', '\u{feff}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
        '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{200e}', '\u{200f}', 'é', 'а', '😀',
    ] {
        let e = escape_for_review(&format!("x{c}y"));
        assert_eq!(e.flagged, 1, "{c:?} not flagged: {}", e.text);
        assert!(!e.text.contains(c), "{c:?} shown raw");
        assert!(
            e.text.is_ascii(),
            "escaped text must be pure ASCII: {}",
            e.text
        );
    }
    // A Cyrillic 'а' in a domain is visibly different from Latin 'a'.
    assert_ne!(escape_for_review("gаthub.com").text, "gathub.com");
}

// @spec POL-TRUST-008
#[test]
fn non_interactive_changed_file_aborts_too() {
    let w = World::new();
    let s = store(&w);
    s.set(&w.project, b"[network]\nallow = []\n").unwrap();
    w.write_project_file("[network]\nallow = [\"x.example\"]\n");
    let f = load(&w).unwrap();
    let e = trust_gate(&s, &w.project, Some(&f), false, &mut Silent).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-008");
    assert_eq!(
        s.get(&w.project).unwrap().unwrap().snapshot,
        b"[network]\nallow = []\n"
    );
}

// @spec POL-PERSIST-001
#[test]
fn persist_does_not_duplicate_an_existing_host_and_keeps_ports() {
    let mut p = Persist::new(Some("[network]\nallow = [\"a.example\"]\n"));
    p.add("a.example", None).unwrap();
    let t: toml::Table = p.file().parse().unwrap();
    assert_eq!(t["network"]["allow"].as_array().unwrap().len(), 1);
    p.add("b.example:8443", None).unwrap();
    let t: toml::Table = p.file().parse().unwrap();
    let hosts: Vec<&str> = t["network"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["a.example", "b.example:8443"]);
}

// @spec POL-PERSIST-004
#[test]
fn persist_creates_network_table_when_missing_and_preserves_rest() {
    let original = "# keep\n[filesystem]\nread = [\"/opt/x\"]\n";
    let mut p = Persist::new(Some(original));
    p.add("a.example", None).unwrap();
    let text = p.file();
    assert!(
        text.starts_with(original),
        "existing content must be untouched:\n{text}"
    );
    let t: toml::Table = text.parse().unwrap();
    assert_eq!(t["network"]["allow"][0].as_str(), Some("a.example"));
}

// @spec POL-PERSIST-004
#[test]
fn persist_into_multiline_array_keeps_layout() {
    let original = "[network]\nallow = [\n  \"a.example\", # main api\n]\n";
    let mut p = Persist::new(Some(original));
    p.add("b.example", None).unwrap();
    let text = p.file();
    assert!(text.contains("\"a.example\", # main api"), "{text}");
    assert!(text.contains("b.example"));
}

// @spec POL-PERSIST-005
#[test]
fn trust_snapshot_equals_written_bytes_and_event_names_entry() {
    let mut p = Persist::new(None);
    p.add("a.example", None).unwrap();
    let written = fs::read(p.w.project.join("muzzle.toml")).unwrap();
    let e = p.store.get(&p.w.project).unwrap().unwrap();
    assert_eq!(e.snapshot, written);
    match &p.events[0] {
        PersistEvent::Written { file, entry, .. } => {
            assert_eq!(file, &p.w.project.join("muzzle.toml"));
            assert!(entry.contains("a.example"), "{entry}");
        }
        other => panic!("{other:?}"),
    }
    // The next session loads the file without review.
    let f = load(&p.w).unwrap();
    assert_eq!(
        trust_gate(&p.store, &p.w.project, Some(&f), false, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
}

// @spec POL-PERSIST-002
#[test]
fn refusal_event_names_file_and_writes_nothing() {
    let mut p = Persist::new(Some("[network]\nallow = []\n"));
    p.w.write_project_file("[network]\nallow = [\"x.example\"]\n");
    let before = p.store.get(&p.w.project).unwrap();
    let _ = p.add("b.example", None);
    assert_eq!(
        p.store.get(&p.w.project).unwrap(),
        before,
        "trust entry must not change"
    );
    assert!(
        matches!(&p.events[..], [PersistEvent::RefusedUntrustedChange { file }] if *file == p.w.project.join("muzzle.toml"))
    );
}

// @spec POL-PERSIST-003
#[test]
fn write_new_follows_the_same_procedure() {
    let mut p = Persist::new(None);
    let id = dir_id(&p.w.project).unwrap();
    let mut sink = |e: PersistEvent| p.events.push(e);
    let mut writer = PolicyWriter {
        project_root: p.w.project.clone(),
        project_id: id,
        store: &p.store,
        preset_hint: None,
        audit: &mut sink,
    };
    writer.write_new("extends = [\"rust\"]\n").unwrap();
    assert_eq!(p.file(), "extends = [\"rust\"]\n");
    assert_eq!(mode(&p.w.project.join("muzzle.toml")), 0o600);
    assert!(p.store.get(&p.w.project).unwrap().is_some());
}

// @spec POL-MGD-003
#[test]
fn garbage_or_comment_tampered_signature_rejected() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n");
    let sig_path = b.dir.join("bundle.toml.minisig");
    let good = fs::read_to_string(&sig_path).unwrap();
    fs::write(&sig_path, "untrusted comment: x\nnot base64\n").unwrap();
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-003");
    let mut lines: Vec<&str> = good.lines().collect();
    let tampered_comment = lines[2].replace("trusted comment: t", "trusted comment: evil");
    lines[2] = &tampered_comment;
    fs::write(&sig_path, lines.join("\n") + "\n").unwrap();
    assert_eq!(
        b.load().unwrap_err().spec,
        "POL-MGD-003",
        "trusted comment is covered by the global signature"
    );
}

// @spec POL-MGD-004
#[test]
fn failed_loads_never_advance_the_recorded_version() {
    let b = Bundle::new();
    b.write("bundle_version = 3\n");
    b.load().unwrap();
    // Version 10 with a bad signature.
    b.write("bundle_version = 10\n");
    fs::write(
        b.path(),
        "bundle_version = 10\n[network]\nallow = [\"x.example\"]\n",
    )
    .unwrap();
    assert!(b.load().is_err());
    // Version 9, validly signed but invalid content.
    b.write("bundle_version = 9\nbogus = 1\n");
    assert!(b.load().is_err());
    // Version 4 still loads: neither failure was recorded.
    b.write("bundle_version = 4\n");
    b.load().unwrap();
    b.write("bundle_version = \"5\"\n");
    assert_eq!(b.load().unwrap_err().spec, "POL-MGD-004");
}

// @spec POL-MGD-005
#[test]
fn bundle_reached_through_symlink_into_project_rejected() {
    let b = Bundle::new();
    let inside = b.w.project.join("policy");
    fs::create_dir(&inside).unwrap();
    let link = b.w.home.join("policy-link");
    symlink(&inside, &link).unwrap();
    let mut p = b.provider();
    p.path = link.join("bundle.toml");
    assert_eq!(p.load(&b.w.ctx()).unwrap_err().spec, "POL-MGD-005");
}

// @spec POL-MGD-001
#[test]
fn loaded_bundle_layer_has_managed_kind_and_provenance() {
    let b = Bundle::new();
    b.write("bundle_version = 2\n[network]\nallow = [\"corp.example\"]\n");
    let l = &b.load().unwrap()[0];
    assert_eq!(l.kind, Some(sandbox_core::policy::LayerKind::Managed));
    assert_eq!(l.bundle_version, Some(2));
    let r = &l.network.allow[0];
    assert_eq!(r.prov.provider, "managed");
    assert_eq!(r.prov.source, b.path().to_str().unwrap());
    assert_eq!((r.prov.line, r.prov.col), (3, 10));
}

// ================================================================== review round 2

// @spec POL-TRUST-001
#[test]
fn concurrent_sessions_never_see_a_partial_trust_entry() {
    let w = World::new();
    let projects: Vec<PathBuf> = (0..4)
        .map(|i| {
            let p = w.home.join(format!("work/p{i}"));
            fs::create_dir_all(&p).unwrap();
            p
        })
        .collect();
    let dir = w.loc.state_dir.clone();
    std::thread::scope(|s| {
        // Writers: every thread rewrites the shared project and its own one, with sizes that vary.
        for (i, own) in projects.iter().enumerate() {
            let dir = dir.clone();
            let shared = w.project.clone();
            s.spawn(move || {
                let st = TrustStore::open(&dir).unwrap();
                for n in 0..60 {
                    let body = format!(
                        "# writer {i} round {n}\n{}",
                        "x".repeat((n * 997 + i * 131) % 20_000)
                    );
                    st.set(&shared, body.as_bytes()).unwrap();
                    st.set(own, body.as_bytes()).unwrap();
                }
            });
        }
        // Readers: every observed entry must be internally consistent.
        for _ in 0..4 {
            let dir = dir.clone();
            let shared = w.project.clone();
            s.spawn(move || {
                let st = TrustStore::open(&dir).unwrap();
                for _ in 0..300 {
                    if let Some(e) = st.get(&shared).unwrap() {
                        assert_eq!(e.sha256, sha(&e.snapshot), "torn trust entry observed");
                        assert!(e.snapshot.starts_with(b"# writer "));
                    }
                }
            });
        }
    });
    let st = store(&w);
    for p in projects.iter().chain([&w.project]) {
        let e = st
            .get(p)
            .unwrap()
            .expect("entry survives concurrent writers");
        assert_eq!(e.sha256, sha(&e.snapshot));
    }
    // Only entries remain in the store: no leftover temp files.
    for f in fs::read_dir(w.loc.state_dir.join("trust")).unwrap() {
        let n = f.unwrap().file_name().into_string().unwrap();
        assert!(
            !n.contains("tmp") && !n.starts_with('.'),
            "leftover temp file {n}"
        );
    }
}

// @spec POL-PERSIST-004
#[test]
fn persist_into_inline_network_table() {
    let original = "# team policy\nnetwork = { allow = [\"a.example\"], unknown = \"deny\" }\n[filesystem]\nread = [\"/opt/x\"]\n";
    let mut p = Persist::new(Some(original));
    p.add("b.example", None).unwrap();
    let text = p.file();
    assert!(text.starts_with("# team policy\n"), "{text}");
    assert!(
        text.contains("[filesystem]\nread = [\"/opt/x\"]\n"),
        "rest of file untouched:\n{text}"
    );
    let t: toml::Table = text.parse().unwrap();
    let hosts: Vec<&str> = t["network"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["a.example", "b.example"]);
    assert_eq!(t["network"]["unknown"].as_str(), Some("deny"));
    assert_eq!(
        text.matches("network").count(),
        1,
        "no second [network] table added:\n{text}"
    );
}

// @spec POL-PERSIST-004
#[test]
fn persist_keeps_crlf_line_endings() {
    let original = "# windows-edited\r\n[network]\r\nallow = [\"a.example\"]\r\n\r\n[filesystem]\r\nread = [\"/opt/x\"]\r\n";
    let mut p = Persist::new(Some(original));
    p.add("b.example", None).unwrap();
    let text = p.file();
    assert!(text.contains("b.example"));
    assert!(
        !text.replace("\r\n", "").contains('\n'),
        "LF without CR introduced:\n{text:?}"
    );
    assert!(
        text.starts_with("# windows-edited\r\n[network]\r\n"),
        "{text:?}"
    );
    assert!(
        text.ends_with("[filesystem]\r\nread = [\"/opt/x\"]\r\n"),
        "{text:?}"
    );
}

// @spec POL-PERSIST-004
#[test]
fn persist_creating_network_table_in_crlf_file_uses_crlf() {
    let original = "[filesystem]\r\nread = [\"/opt/x\"]\r\n";
    let mut p = Persist::new(Some(original));
    p.add("a.example", None).unwrap();
    let text = p.file();
    assert!(text.starts_with(original), "{text:?}");
    assert!(
        !text.replace("\r\n", "").contains('\n'),
        "LF-only line added: {text:?}"
    );
}

fn sig_lines(b: &Bundle) -> Vec<String> {
    fs::read_to_string(b.dir.join("bundle.toml.minisig"))
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

// @spec POL-MGD-003
#[test]
fn single_bit_flips_anywhere_in_the_signature_are_rejected() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n");
    let good = sig_lines(&b);
    let b64 = base64::engine::general_purpose::STANDARD;
    let raw = b64.decode(&good[1]).unwrap();
    assert_eq!(raw.len(), 74, "alg(2) + key id(8) + signature(64)");
    // Key id flipped: must not verify (and must not be treated as another key silently).
    // Signature bytes flipped at the start, middle and end.
    for (pos, what) in [
        (2, "key id"),
        (9, "key id end"),
        (10, "sig start"),
        (42, "sig middle"),
        (73, "sig end"),
    ] {
        let mut r = raw.clone();
        r[pos] ^= 0x01;
        let mut lines = good.clone();
        lines[1] = b64.encode(&r);
        fs::write(b.dir.join("bundle.toml.minisig"), lines.join("\n") + "\n").unwrap();
        assert_eq!(
            b.load().unwrap_err().spec,
            "POL-MGD-003",
            "{what} bit flip accepted"
        );
    }
    // The global signature (line 4) flipped.
    let mut g = b64.decode(&good[3]).unwrap();
    g[0] ^= 0x80;
    let mut lines = good.clone();
    lines[3] = b64.encode(&g);
    fs::write(b.dir.join("bundle.toml.minisig"), lines.join("\n") + "\n").unwrap();
    assert_eq!(
        b.load().unwrap_err().spec,
        "POL-MGD-003",
        "global signature bit flip accepted"
    );
    // Restoring the original makes it load again: the failures were the flips.
    fs::write(b.dir.join("bundle.toml.minisig"), good.join("\n") + "\n").unwrap();
    b.load().unwrap();
}

// @spec POL-MGD-003
#[test]
fn truncated_or_malformed_signature_files_are_rejected() {
    let b = Bundle::new();
    b.write("bundle_version = 1\n");
    let good = sig_lines(&b);
    let b64 = base64::engine::general_purpose::STANDARD;
    let short = b64.encode(&b64.decode(&good[1]).unwrap()[..40]);
    for (what, text) in [
        ("1 line", good[..1].join("\n") + "\n"),
        ("2 lines", good[..2].join("\n") + "\n"),
        ("3 lines", good[..3].join("\n") + "\n"),
        ("empty", String::new()),
        (
            "short signature blob",
            format!("{}\n{short}\n{}\n{}\n", good[0], good[2], good[3]),
        ),
        (
            "non-base64 global sig",
            format!("{}\n{}\n{}\n!!!!\n", good[0], good[1], good[2]),
        ),
    ] {
        fs::write(b.dir.join("bundle.toml.minisig"), text).unwrap();
        assert_eq!(b.load().unwrap_err().spec, "POL-MGD-003", "{what} accepted");
    }
}

// ------------------------------------------------------------------ Worktrees and pins

/// Make `wt` a linked worktree of `w.project`'s repository the way `git worktree add` does:
/// `wt/.git` names `<common>/worktrees/<name>`, whose `gitdir` file names `wt/.git` back.
fn linked_worktree(w: &World, name: &str) -> PathBuf {
    let common = w.project.join(".git");
    fs::create_dir_all(&common).unwrap();
    let wt = w.home.join(name);
    fs::create_dir_all(&wt).unwrap();
    let admin = common.join("worktrees").join(name);
    fs::create_dir_all(&admin).unwrap();
    fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    wt
}

fn file_at(root: &Path, toml: &str) -> ProjectFile {
    fs::write(root.join("muzzle.toml"), toml).unwrap();
    ProjectFile::load(root).unwrap().unwrap()
}

// @spec POL-TRUST-011
#[test]
fn trust_011_worktrees_share_identical_approval() {
    let w = World::new();
    let wt = linked_worktree(&w, "wt1");
    let s = store(&w);
    let body = "[network]\nallow = [\"a.example\"]\n";
    let main = file_at(&w.project, body);
    s.set(&w.project, &main.bytes).unwrap();

    // Same bytes in a new worktree: trusted without review, even non-interactive.
    let f = file_at(&wt, body);
    assert_eq!(
        trust_gate(&s, &wt, Some(&f), false, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
    // Different bytes still need review.
    let changed = file_at(&wt, "[network]\nallow = [\"b.example\"]\n");
    let e = trust_gate(&s, &wt, Some(&changed), false, &mut Silent).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-008");

    // Approving in the worktree replaces the repository entry: the main checkout's old bytes
    // stay trusted through its own entry, and the new bytes are trusted there too.
    s.set(&wt, &changed.bytes).unwrap();
    assert_eq!(
        trust_gate(&s, &w.project, Some(&main), false, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
    let main2 = file_at(&w.project, "[network]\nallow = [\"b.example\"]\n");
    assert_eq!(
        trust_gate(&s, &w.project, Some(&main2), false, &mut Silent).unwrap(),
        TrustOutcome::AlreadyTrusted
    );
    // The first version is no longer the repository's: a fresh worktree with it needs review.
    let wt2 = linked_worktree(&w, "wt2");
    let old = file_at(&wt2, body);
    assert!(trust_gate(&s, &wt2, Some(&old), false, &mut Silent).is_err());
}

// @spec POL-TRUST-012
#[test]
fn trust_012_only_genuine_checkouts_share() {
    use sandbox_core::policy::trust::repo_key;
    let w = World::new();
    let wt = linked_worktree(&w, "wt1");
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    assert_eq!(repo_key(&w.project), Some(common.clone()));
    assert_eq!(repo_key(&wt), Some(common.clone()));
    let plain = w.home.join("plain");
    fs::create_dir_all(&plain).unwrap();
    assert_eq!(repo_key(&plain), None);

    // A forged `.git` file naming the repository's admin dir, without git's back-pointer.
    let forged = w.home.join("forged");
    fs::create_dir_all(&forged).unwrap();
    let admin = common.join("worktrees/wt1");
    fs::write(
        forged.join(".git"),
        format!("gitdir: {}\n", admin.display()),
    )
    .unwrap();
    assert_eq!(repo_key(&forged), None);
    // A `.git` file naming the common dir itself (not under worktrees/).
    let direct = w.home.join("direct");
    fs::create_dir_all(&direct).unwrap();
    fs::write(
        direct.join(".git"),
        format!("gitdir: {}\n", common.display()),
    )
    .unwrap();
    assert_eq!(repo_key(&direct), None);

    let s = store(&w);
    let body = "[network]\nallow = [\"a.example\"]\n";
    s.set(&w.project, &file_at(&w.project, body).bytes).unwrap();
    for root in [&forged, &direct, &plain] {
        let f = file_at(root, body);
        let e = trust_gate(&s, root, Some(&f), false, &mut Silent).unwrap_err();
        assert_eq!(e.spec, "POL-TRUST-008", "{}", root.display());
    }
}

/// Load the project layer with `pin`, non-interactive, with a reviewer that must not be asked.
fn pinned(
    w: &World,
    pin: [u8; 32],
) -> Result<Vec<sandbox_core::policy::PolicyLayer>, sandbox_core::policy::PolicyError> {
    let mut ctx = w.ctx();
    ctx.interactive = false;
    ctx.trust_pin = Some(pin);
    ProjectFileProvider {
        store: store(w),
        reviewer: Mutex::new(Box::new(Silent)),
    }
    .load(&ctx)
}

// @spec POL-TRUST-013
#[test]
fn trust_013_pinned_hash() {
    let w = World::new();
    let body = "[network]\nallow = [\"a.example\"]\n";
    w.write_project_file(body);

    // Match: loads without review and without writing the store.
    let layers = pinned(&w, sha(body.as_bytes())).unwrap();
    assert_eq!(layers.len(), 1);
    assert!(store(&w).get(&w.project).unwrap().is_none());

    // Mismatch: aborts, naming the actual hash.
    let e = pinned(&w, [0u8; 32]).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-013");
    assert!(
        e.message.contains(&hex::encode(sha(body.as_bytes()))),
        "{}",
        e.message
    );
    // A pin also beats a trusted entry for other bytes.
    store(&w).set(&w.project, b"version = 1\n").unwrap();
    assert!(pinned(&w, [0u8; 32]).is_err());

    // No muzzle.toml: aborts.
    fs::remove_file(w.project.join("muzzle.toml")).unwrap();
    let e = pinned(&w, sha(body.as_bytes())).unwrap_err();
    assert_eq!(e.spec, "POL-TRUST-013");
}

// @spec POL-LEG-002
#[test]
fn leg_002_legacy_project_file_refused() {
    let w = World::new();
    fs::write(
        w.project.join("airlock.toml"),
        "[network]\nallow = [\"a.example\"]\n",
    )
    .unwrap();
    let resolve = |w: &World| {
        Resolver {
            providers: vec![Box::new(BuiltinProvider), project_provider(w, true)],
        }
        .resolve(&w.ctx(), &mut sandbox_core::policy::resolve::NoHooks)
    };
    let e = resolve(&w).unwrap_err();
    assert_eq!(e.spec, "POL-LEG-002");
    assert!(
        e.message.contains("airlock.toml") && e.message.contains("muzzle.toml"),
        "{}",
        e.message
    );
    // Renamed: loads (muzzle.toml wins; airlock.toml is ignored).
    w.write_project_file("[network]\nallow = [\"a.example\"]\n");
    resolve(&w).unwrap();
}
