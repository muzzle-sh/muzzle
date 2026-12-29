//! EGR: the muzzle CA, leaf certificates, trust files and `muzzle trust` commands.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use egress::ca::{Ca, LeafCache};
use egress::host::normalize;
use egress::trust::{self, CacheKey, Startup};
use egress::trust_cmd::{self, Keychain};
use sandbox_core::policy::EnvSnapshot;
use x509_parser::prelude::*;

fn ca(dir: &Path) -> Ca {
    Ca::load_or_create(dir, "dev", "box.local").unwrap()
}

fn cert_pem(cn: &str) -> (String, Vec<u8>) {
    let c = rcgen::CertificateParams::new(vec![format!("{cn}.test")])
        .unwrap()
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    (c.pem(), c.der().to_vec())
}

// ---------------------------------------------------------------------------------------------
// CA

// @spec EGR-CA-001
#[test]
fn ca_001_generated() {
    let d = tempfile::tempdir().unwrap();
    let c = ca(d.path());
    let der = c.cert_der();
    let (_, x) = X509Certificate::from_der(&der).unwrap();
    assert_eq!(
        x.subject().to_string(),
        "CN=muzzle local interception CA (dev@box.local)"
    );
    let bc = x.basic_constraints().unwrap().unwrap().value;
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    let ku = x.key_usage().unwrap().unwrap().value;
    assert!(ku.key_cert_sign() && ku.crl_sign() && !ku.digital_signature());
    assert!(x.extensions().iter().any(|e| matches!(
        e.parsed_extension(),
        ParsedExtension::SubjectKeyIdentifier(_)
    )));
    assert_eq!(
        x.public_key().algorithm.algorithm,
        oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
    );
    let v = x.validity();
    let years = (v.not_after.timestamp() - v.not_before.timestamp()) / (365 * 86400);
    assert_eq!(years, 10);
    // Persistent.
    assert_eq!(ca(d.path()).fingerprint(), c.fingerprint());
    assert!(c.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
}

// @spec EGR-CA-002
#[test]
fn ca_002_key_storage() {
    let d = tempfile::tempdir().unwrap();
    let _ = ca(d.path());
    let key = d.path().join("ca/ca.key");
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let key_bytes = fs::read(&key).unwrap();
    // Nothing else under the state dir holds the key.
    for e in walk(d.path()) {
        if e != key {
            let b = fs::read(&e).unwrap();
            assert!(
                !b.windows(32)
                    .any(|w| key_bytes.windows(32).next() == Some(w)),
                "{}",
                e.display()
            );
        }
    }
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Leaves

// @spec EGR-TLS-001
#[test]
fn tls_001_leaf_shape() {
    let d = tempfile::tempdir().unwrap();
    let c = Arc::new(ca(d.path()));
    let cache = LeafCache::new(c.clone(), 1024);
    let now = SystemTime::now();
    for (host, ip) in [("api.example.com", false), ("93.184.216.34", true)] {
        let leaf = cache.leaf(&normalize(host).unwrap(), now);
        assert_eq!(leaf.chain_der.len(), 2);
        assert_eq!(leaf.chain_der[1], c.cert_der());
        let (_, x) = X509Certificate::from_der(&leaf.chain_der[0]).unwrap();
        let san = x.subject_alternative_name().unwrap().unwrap().value;
        if ip {
            assert!(
                matches!(san.general_names[0], GeneralName::IPAddress(b) if b == [93, 184, 216, 34])
            );
        } else {
            assert!(matches!(
                san.general_names[0],
                GeneralName::DNSName("api.example.com")
            ));
        }
        assert!(!x.basic_constraints().unwrap().unwrap().value.ca);
        let ku = x.key_usage().unwrap().unwrap().value;
        assert!(ku.digital_signature() && !ku.key_cert_sign());
        assert!(x.extended_key_usage().unwrap().unwrap().value.server_auth);
        let has = |f: fn(&ParsedExtension) -> bool| {
            x.extensions().iter().any(|e| f(e.parsed_extension()))
        };
        assert!(has(|e| matches!(
            e,
            ParsedExtension::SubjectKeyIdentifier(_)
        )));
        assert!(has(|e| matches!(
            e,
            ParsedExtension::AuthorityKeyIdentifier(_)
        )));
        assert_eq!(
            x.public_key().algorithm.algorithm,
            oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        );
        let t = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let nb = x.validity().not_before.timestamp();
        let na = x.validity().not_after.timestamp();
        assert!((nb - (t - 3600)).abs() <= 2, "1 h before");
        assert!((na - (t + 86400)).abs() <= 2, "24 h after");
    }
    // One key per session, shared by all leaves.
    let a = cache.leaf(&normalize("a.example").unwrap(), now);
    let b = cache.leaf(&normalize("b.example").unwrap(), now);
    assert_eq!(a.key_der, b.key_der);
    let other = LeafCache::new(c, 1024).leaf(&normalize("a.example").unwrap(), now);
    assert_ne!(a.key_der, other.key_der, "a new session, a new key");
}

// @spec EGR-TLS-002
#[test]
fn tls_002_leaf_cache() {
    let d = tempfile::tempdir().unwrap();
    let cache = LeafCache::new(Arc::new(ca(d.path())), 3);
    let now = SystemTime::now();
    let h = |s: &str| normalize(s).unwrap();
    let a1 = cache.leaf(&h("a.example"), now);
    let a2 = cache.leaf(&h("a.example"), now + Duration::from_secs(60));
    assert!(Arc::ptr_eq(&a1, &a2));
    assert_eq!(cache.minted(), 1);
    // Re-minted with less than 1 h left.
    let a3 = cache.leaf(&h("a.example"), now + Duration::from_secs(23 * 3600 + 60));
    assert!(!Arc::ptr_eq(&a1, &a3));
    assert_eq!(cache.minted(), 2);
    // LRU eviction at the cap.
    cache.leaf(&h("b.example"), now);
    cache.leaf(&h("c.example"), now);
    cache.leaf(&h("a.example"), now);
    cache.leaf(&h("d.example"), now);
    assert_eq!(cache.len(), 3);
    let m = cache.minted();
    cache.leaf(&h("a.example"), now);
    assert_eq!(cache.minted(), m, "a was recently used");
    cache.leaf(&h("b.example"), now);
    assert_eq!(cache.minted(), m + 1, "b was evicted");
    assert_eq!(egress::ca::LEAF_CACHE, 1024);
}

// ---------------------------------------------------------------------------------------------
// Trust files

fn env(pairs: &[(&str, &Path)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_os_str().to_owned())),
    )
}

// @spec EGR-TRUST-001, EGR-TRUST-005
#[test]
fn trust_001_005_files() {
    let (inh, inh_der) = cert_pem("inherited");
    let (plat, plat_der) = cert_pem("platform");
    let (_, ca_der) = cert_pem("muzzle");
    let (b, e, c) = trust::render(
        &[inh_der.clone(), plat_der.clone()],
        &[plat_der.clone(), inh_der.clone()],
        &ca_der,
    );
    let ders = |s: &str| trust::pem_certs(s.as_bytes());
    assert_eq!(
        ders(&b),
        [inh_der.clone(), plat_der.clone(), ca_der.clone()],
        "dedup, inherited, platform, CA"
    );
    assert_eq!(ders(&e), [inh_der.clone(), plat_der, ca_der.clone()]);
    assert_eq!(ders(&c), std::slice::from_ref(&ca_der));
    for t in [&b, &e, &c] {
        assert!(!t.contains("PRIVATE KEY"));
    }
    let _ = inh;
    let _ = plat;

    let d = tempfile::tempdir().unwrap();
    let key = CacheKey("k1".into());
    trust::rebuild(d.path(), &[inh_der], &[], &ca_der, &key).unwrap();
    for f in [trust::BUNDLE, trust::EXTRA, trust::CA_FILE] {
        assert!(d.path().join(f).is_file(), "{f}");
    }
}

// @spec EGR-TRUST-002
#[test]
fn trust_002_atomic_writes() {
    let d = tempfile::tempdir().unwrap();
    trust::write_atomic(d.path(), "bundle.pem", b"one").unwrap();
    let p = d.path().join("bundle.pem");
    assert_eq!(fs::read(&p).unwrap(), b"one");
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let ino = fs::metadata(&p).unwrap().ino();
    trust::write_atomic(d.path(), "bundle.pem", b"two").unwrap();
    assert_ne!(
        fs::metadata(&p).unwrap().ino(),
        ino,
        "renamed into place, not rewritten"
    );
    assert_eq!(
        fs::read_dir(d.path()).unwrap().count(),
        1,
        "no temp files left"
    );
    // A planted symlink at the final name is replaced, never followed.
    let victim = d.path().join("victim");
    fs::write(&victim, "v").unwrap();
    fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&victim, &p).unwrap();
    trust::write_atomic(d.path(), "bundle.pem", b"three").unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"v");
    assert!(!fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
}

// @spec EGR-TRUST-003
#[test]
fn trust_003_inherited() {
    let d = tempfile::tempdir().unwrap();
    let (a, a_der) = cert_pem("a");
    let (b, b_der) = cert_pem("b");
    let (c, c_der) = cert_pem("c");
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    fs::write(d.path().join("corp.pem"), format!("{a}{key}")).unwrap();
    let dir = d.path().join("certs");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("x.crt"), &b).unwrap();
    fs::write(dir.join("abcd1234.0"), &c).unwrap();
    fs::write(dir.join("readme.txt"), &c).unwrap();
    fs::write(d.path().join("huge.pem"), vec![b'a'; 4 * 1024 * 1024 + 1]).unwrap();
    let e = env(&[
        ("NODE_EXTRA_CA_CERTS", &d.path().join("corp.pem")),
        ("SSL_CERT_DIR", &dir),
        ("AWS_CA_BUNDLE", &d.path().join("huge.pem")),
        ("PIP_CERT", &d.path().join("missing.pem")),
        ("UNRELATED", &d.path().join("corp.pem")),
    ]);
    let src = trust::inherited_sources(&e);
    assert!(
        src.contains(&d.path().join("corp.pem"))
            && src.contains(&dir.join("x.crt"))
            && src.contains(&dir.join("abcd1234.0"))
    );
    assert!(!src.contains(&dir.join("readme.txt")));
    let mut notices = vec![];
    let certs = trust::collect_inherited(&src, &mut |n| notices.push(n));
    for want in [&a_der, &b_der, &c_der] {
        assert!(certs.contains(want));
    }
    assert_eq!(certs.len(), 3, "private key skipped; each cert once");
    assert_eq!(notices.len(), 2, "oversized and unreadable: {notices:?}");
    for v in trust::CA_FILE_VARS {
        let e = env(&[(v, &d.path().join("corp.pem"))]);
        assert_eq!(
            trust::inherited_sources(&e),
            [d.path().join("corp.pem")],
            "{v}"
        );
    }
}

// @spec EGR-TRUST-004
#[test]
fn trust_004_platform_roots() {
    let d = tempfile::tempdir().unwrap();
    let a = d.path().join("a.crt");
    let b = d.path().join("b.pem");
    fs::write(&b, "x").unwrap();
    assert_eq!(trust::linux_bundle(&[&a, &b]), Some(b.clone()));
    fs::write(&a, "x").unwrap();
    assert_eq!(trust::linux_bundle(&[&a, &b]), Some(a));
    assert_eq!(trust::linux_bundle(&[&d.path().join("none")]), None);
    assert_eq!(
        trust::LINUX_BUNDLES[0],
        "/etc/ssl/certs/ca-certificates.crt"
    );
    let roots = trust::platform_roots();
    assert!(roots.len() > 50, "the host's roots: {}", roots.len());
    for r in &roots {
        X509Certificate::from_der(r).unwrap();
    }
}

// @spec EGR-TRUST-006
#[test]
fn trust_006_cache_key() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("corp.pem");
    fs::write(&src, cert_pem("x").0).unwrap();
    let now = SystemTime::now();
    let k1 = CacheKey::compute(std::slice::from_ref(&src), None, "fp1", now);
    assert_eq!(
        k1,
        CacheKey::compute(std::slice::from_ref(&src), None, "fp1", now)
    );
    assert_ne!(
        k1,
        CacheKey::compute(std::slice::from_ref(&src), None, "fp2", now),
        "CA fingerprint"
    );
    fs::write(&src, format!("{}\n", cert_pem("x").0)).unwrap();
    assert_ne!(
        k1,
        CacheKey::compute(std::slice::from_ref(&src), None, "fp1", now),
        "size"
    );
    if cfg!(target_os = "macos") {
        let k = CacheKey::compute(&[], None, "fp1", now);
        assert_ne!(
            k,
            CacheKey::compute(&[], None, "fp1", now + Duration::from_secs(25 * 3600)),
            "24 h age limit"
        );
    }

    let t = d.path().join("trust");
    fs::create_dir(&t).unwrap();
    let key = CacheKey::compute(&[], None, "fp1", now);
    assert_eq!(
        trust::startup(&t, &key, "fp1"),
        Startup::RebuildNow,
        "no files"
    );
    trust::rebuild(&t, &[], &[], &cert_pem("ca").1, &key).unwrap();
    assert_eq!(trust::startup(&t, &key, "fp1"), Startup::UpToDate);
    let other = CacheKey("different".into());
    assert_eq!(
        trust::startup(&t, &other, "fp1"),
        Startup::RebuildInBackground
    );
    assert_eq!(
        trust::startup(&t, &other, "fp2"),
        Startup::RebuildNow,
        "CA changed"
    );
}

// @spec EGR-TRUST-007
#[test]
fn trust_007_refresh_rebuilds() {
    let d = tempfile::tempdir().unwrap();
    let key = CacheKey("k".into());
    let (_, first) = cert_pem("first");
    trust::rebuild(d.path(), &[first], &[], &cert_pem("ca").1, &key).unwrap();
    let (_, second) = cert_pem("second");
    trust::rebuild(
        d.path(),
        std::slice::from_ref(&second),
        &[],
        &cert_pem("ca").1,
        &key,
    )
    .unwrap();
    assert!(
        trust::pem_certs(&fs::read(d.path().join(trust::BUNDLE)).unwrap()).contains(&second),
        "rebuilt even with the same key"
    );
}

// ---------------------------------------------------------------------------------------------
// Commands

#[derive(Default)]
struct Kc {
    gui: bool,
    runs: Mutex<Vec<Vec<String>>>,
    /// SHA-1 (upper hex) of the CA in the keychain, set by `add-trusted-cert`.
    present: Mutex<Option<String>>,
}

/// SHA-1 of the first certificate in a PEM file, as `security -Z` prints it.
fn pem_sha1(path: &str) -> String {
    use base64::Engine;
    use sha1::Digest;
    let pem = fs::read_to_string(path).unwrap();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    hex::encode_upper(sha1::Sha1::digest(der))
}

impl Keychain for Kc {
    fn run(&self, argv: &[String]) -> std::io::Result<(i32, String)> {
        self.runs.lock().unwrap().push(argv.to_vec());
        let present = self.present.lock().unwrap().clone();
        Ok(match argv.get(1).map(String::as_str) {
            // Like the real tool with `-a`: exit 0 and empty output when nothing matches.
            Some("find-certificate") => (
                0,
                present.map_or(String::new(), |h| {
                    format!("SHA-1 hash: {h}\nkeychain: \"login\"\n")
                }),
            ),
            Some("add-trusted-cert") => {
                *self.present.lock().unwrap() = Some(pem_sha1(argv.last().unwrap()));
                (0, String::new())
            }
            Some("delete-certificate") => {
                *self.present.lock().unwrap() = None;
                (0, String::new())
            }
            _ => (0, String::new()),
        })
    }
    fn gui_session(&self) -> bool {
        self.gui
    }
}

// @spec EGR-CMD-001, EGR-CMD-002, EGR-CMD-003, EGR-CMD-004, CLI-DOC-001
#[test]
fn cmd_001_004_install_uninstall() {
    let d = tempfile::tempdir().unwrap();
    let c = ca(d.path());
    let pem = d.path().join("muzzle-ca.pem");
    fs::write(&pem, c.cert_pem()).unwrap();
    let kc = Kc {
        gui: true,
        ..Kc::default()
    };
    if cfg!(target_os = "macos") {
        trust_cmd::install(&pem, &kc).unwrap();
        let runs = kc.runs.lock().unwrap().clone();
        let add = runs
            .iter()
            .find(|r| r.get(1).map(String::as_str) == Some("add-trusted-cert"))
            .unwrap();
        assert_eq!(add[0], "/usr/bin/security");
        for w in ["-r", "trustRoot", "-p", "ssl", "-k"] {
            assert!(add.contains(&w.to_string()), "{w}: {add:?}");
        }
        assert!(
            add.iter()
                .any(|a| a.ends_with("Library/Keychains/login.keychain-db"))
        );
        assert!(!add.contains(&"-d".to_string()), "user domain, not admin");
        assert_eq!(add.last().unwrap(), &pem.display().to_string());
        assert!(trust_cmd::installed(&c.cert_der(), &kc));

        trust_cmd::uninstall(&c.cert_der(), &kc).unwrap();
        assert!(
            !trust_cmd::installed(&c.cert_der(), &kc),
            "empty listing: not installed"
        );
        *kc.present.lock().unwrap() = Some("0".repeat(40));
        assert!(
            !trust_cmd::installed(&c.cert_der(), &kc),
            "another certificate: not installed"
        );
        *kc.present.lock().unwrap() = None;
        let runs = kc.runs.lock().unwrap().clone();
        let del = runs
            .iter()
            .find(|r| r.get(1).map(String::as_str) == Some("delete-certificate"))
            .unwrap();
        // SHA-1 of the DER, hex, as `security -Z` expects.
        let sha1 = &del[del.iter().position(|a| a == "-Z").unwrap() + 1];
        assert_eq!(sha1.len(), 40);
        assert!(del.contains(&"-t".to_string()), "trust settings too");

        let headless = Kc::default();
        let e = trust_cmd::install(&pem, &headless).unwrap_err();
        assert!(e.contains("GUI"), "{e}");
        assert!(
            headless
                .runs
                .lock()
                .unwrap()
                .iter()
                .all(|r| r.get(1).map(String::as_str) != Some("add-trusted-cert"))
        );
    } else {
        let m = trust_cmd::install(&pem, &kc).unwrap();
        assert!(m.contains("no installation is needed"), "{m}");
        assert!(trust_cmd::uninstall(&c.cert_der(), &kc).is_ok());
        assert!(kc.runs.lock().unwrap().is_empty());
    }
}

// @spec EGR-CA-003
#[test]
fn ca_003_rotate() {
    let d = tempfile::tempdir().unwrap();
    let state = d.path().join("state");
    let t = d.path().join("trust");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&t).unwrap();
    let old = Ca::load_or_create(&state, "dev", "box").unwrap();
    let kc = Kc {
        gui: true,
        ..Kc::default()
    };
    // The old CA is the one in the keychain.
    *kc.present.lock().unwrap() = Some({
        use sha1::Digest;
        hex::encode_upper(sha1::Sha1::digest(old.cert_der()))
    });
    trust_cmd::rotate(&state, &t, "dev", "box", &kc).unwrap();
    let new = Ca::load_or_create(&state, "dev", "box").unwrap();
    assert_ne!(old.fingerprint(), new.fingerprint());
    assert_eq!(
        trust::pem_certs(&fs::read(t.join(trust::CA_FILE)).unwrap()),
        [new.cert_der()],
        "trust dir rebuilt"
    );
    if cfg!(target_os = "macos") {
        let runs: Vec<String> = kc
            .runs
            .lock()
            .unwrap()
            .iter()
            .map(|r| r[1].clone())
            .collect();
        assert!(
            runs.contains(&"delete-certificate".to_string())
                && runs.contains(&"add-trusted-cert".to_string()),
            "{runs:?}"
        );
        // Not installed before: not installed after.
        let kc2 = Kc {
            gui: true,
            ..Kc::default()
        };
        trust_cmd::rotate(&state, &t, "dev", "box", &kc2).unwrap();
        assert!(
            kc2.runs
                .lock()
                .unwrap()
                .iter()
                .all(|r| r[1] != "add-trusted-cert")
        );
    }
}

// Parallel agents on a fresh machine: every session uses the one CA on disk, and that CA's key.
// @spec EGR-CA-004
#[test]
fn ca_004_simultaneous_first_starts_share_one_ca() {
    for _round in 0..5 {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let n = 16;
        let gate = Arc::new(std::sync::Barrier::new(n));
        let fps: Vec<String> = (0..n)
            .map(|_| {
                let (dir, gate) = (dir.clone(), gate.clone());
                std::thread::spawn(move || {
                    gate.wait();
                    ca(&dir).fingerprint()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(fps.len(), n);
        let on_disk = fs::read(dir.join("ca/ca.der")).unwrap();
        let disk_fp = trust::sha256_hex(&on_disk);
        for fp in &fps {
            assert_eq!(fp, &disk_fp, "a session signs with a CA that isn't on disk");
        }
        // The key on disk is that certificate's key.
        let key =
            rcgen::KeyPair::from_pem(&fs::read_to_string(dir.join("ca/ca.key")).unwrap()).unwrap();
        let (_, x) = X509Certificate::from_der(&on_disk).unwrap();
        assert_eq!(
            key.public_key_raw(),
            x.public_key().subject_public_key.data.as_ref()
        );
    }
}
