//! REL-INST: `install.sh` behavior, run under `sh` against fake `curl`, `uname`, `minisign`,
//! `openssl`, `codesign`, `spctl` and `sudo`, with a temp `HOME`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    home: PathBuf,
    rel: PathBuf,
    log: PathBuf,
    script: PathBuf,
}

const LINUX_TARGET: &str = "x86_64-unknown-linux-musl";
const MAC_TARGET: &str = "universal2-apple-darwin";

fn tool(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(
        &p,
        format!("#!/bin/sh\necho \"{name} $*\" >> \"$FAKE_LOG\"\n{body}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256_hex(path: &Path) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(path).unwrap());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// A release dir with `muzzle-<target>.tar.gz`, `SHA256SUMS` and a placeholder signature.
fn setup(os: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(d.path()).unwrap();
    let (bin, home, rel) = (
        root.join("fakebin"),
        root.join("home"),
        root.join("release"),
    );
    for p in [&bin, &home, &rel] {
        std::fs::create_dir_all(p).unwrap();
    }
    let log = root.join("log");
    std::fs::write(&log, "").unwrap();
    let target = if os == "Darwin" {
        MAC_TARGET
    } else {
        LINUX_TARGET
    };
    let stage = root.join("stage");
    std::fs::create_dir(&stage).unwrap();
    std::fs::write(stage.join("muzzle"), "#!/bin/sh\necho muzzle-test-binary\n").unwrap();
    std::fs::set_permissions(stage.join("muzzle"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let archive = rel.join(format!("muzzle-{target}.tar.gz"));
    assert!(
        Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .arg("muzzle")
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        rel.join("SHA256SUMS"),
        format!("{}  muzzle-{target}.tar.gz\n", sha256_hex(&archive)),
    )
    .unwrap();
    std::fs::write(
        rel.join("SHA256SUMS.minisig"),
        "untrusted comment: fake\nRWQfake\n",
    )
    .unwrap();
    // curl -fsSL URL -o FILE: serve from the release dir by basename.
    tool(
        &bin,
        "curl",
        &format!(
            "out=''; url=''; while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; -*) ;; *) url=\"$1\";; esac; shift; done\nf=\"{}/$(basename \"$url\")\"; [ -f \"$f\" ] || exit 22; if [ -n \"$out\" ]; then cp \"$f\" \"$out\"; else cat \"$f\"; fi",
            rel.display()
        ),
    );
    let arch = "x86_64";
    tool(
        &bin,
        "uname",
        &format!("case \"$1\" in -s) echo {os};; -m) echo {arch};; *) echo {os};; esac"),
    );
    tool(&bin, "sudo", "exit 99");
    // Hide any real verifiers: openssl reports LibreSSL unless a test replaces it.
    tool(
        &bin,
        "openssl",
        "case \"$1\" in version) echo 'LibreSSL 3.3.6';; *) exit 1;; esac",
    );
    tool(&bin, "codesign", "exit 1");
    tool(&bin, "spctl", "exit 1");
    let script = root.join("install.sh");
    std::fs::copy(repo().join("install.sh"), &script).unwrap();
    Env {
        root,
        bin,
        home,
        rel,
        log,
        script,
        _d: d,
    }
}

fn run(e: &Env, args: &[&str]) -> (i32, String) {
    let o = Command::new("/bin/sh")
        .arg(&e.script)
        .args(args)
        .env_clear()
        .env("HOME", &e.home)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", e.bin.display()),
        )
        .env("FAKE_LOG", &e.log)
        .env("TMPDIR", &e.root)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

fn log(e: &Env) -> String {
    std::fs::read_to_string(&e.log).unwrap()
}

fn installed(e: &Env) -> bool {
    e.home.join(".local/bin/muzzle").exists()
}

fn minisign_ok(e: &Env) {
    tool(&e.bin, "minisign", "exit 0");
}

// @spec REL-INST-003
#[test]
fn inst_003_function_wrapped() {
    let s = std::fs::read_to_string(repo().join("install.sh")).unwrap();
    let last = s
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap()
        .trim();
    let fname = last.split_whitespace().next().unwrap();
    assert!(
        s.contains(&format!("{fname}() {{")),
        "last line {last:?} calls a function defined in the script"
    );
    // Outside function bodies: only comments, assignments and function definitions.
    let mut depth = 0i32;
    for l in s.lines() {
        let t = l.trim();
        if depth == 0
            && !t.is_empty()
            && !t.starts_with('#')
            && t != last
            && !t.ends_with("() {")
            && !t.contains('=')
            && t != "set -eu"
            && t != "}"
        {
            panic!("top-level statement outside a function: {t:?}");
        }
        depth += t.matches('{').count() as i32 - t.matches('}').count() as i32;
    }
    // A truncated download runs nothing.
    let e = setup("Linux");
    let half = &s[..s.len() / 2];
    std::fs::write(&e.script, half).unwrap();
    let _ = run(&e, &[]);
    assert!(!log(&e).contains("curl"), "{}", log(&e));
    assert!(!installed(&e));
}

// @spec REL-INST-004
#[test]
fn inst_004_verifies_before_writing() {
    let e = setup("Linux");
    minisign_ok(&e);
    let (code, out) = run(&e, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(installed(&e));
    let l = log(&e);
    assert!(
        l.contains("minisign -Vm") && l.contains("SHA256SUMS") && l.contains("-P RW"),
        "verified with the embedded key: {l}"
    );

    let e = setup("Linux");
    tool(&e.bin, "minisign", "exit 1");
    let (code, _) = run(&e, &[]);
    assert_ne!(code, 0);
    assert!(
        !installed(&e) && !e.home.join(".local").exists(),
        "nothing written"
    );

    let e = setup("Linux");
    minisign_ok(&e);
    std::fs::write(
        e.rel.join("SHA256SUMS"),
        format!("{}  muzzle-{LINUX_TARGET}.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    let (code, out) = run(&e, &[]);
    assert_ne!(code, 0, "{out}");
    assert!(!installed(&e));
}

// @spec REL-INST-004
#[test]
fn inst_004_libressl_not_a_verifier() {
    let e = setup("Linux");
    let (code, out) = run(&e, &[]);
    assert_ne!(code, 0);
    assert!(out.contains("minisign"), "{out}");
    assert!(!installed(&e));
    assert!(
        !log(&e).contains("openssl pkeyutl"),
        "LibreSSL is not used to verify"
    );
}

// OpenSSL 1.1.1's `pkeyutl` has no `-rawin`, so it can't verify Ed25519: it's treated like
// LibreSSL (no verifier on Linux; the codesign and notarization fallback on macOS).
// @spec REL-INST-004, REL-INST-007
#[test]
fn inst_004_openssl_111_not_a_verifier() {
    let v111 = "case \"$1\" in version) echo 'OpenSSL 1.1.1w  11 Sep 2023';; *) exit 1;; esac";
    let e = setup("Linux");
    tool(&e.bin, "openssl", v111);
    let (code, out) = run(&e, &[]);
    assert_ne!(code, 0);
    assert!(out.contains("minisign"), "{out}");
    assert!(!installed(&e));
    assert!(
        !log(&e).contains("openssl pkeyutl"),
        "1.1.1 is not used to verify"
    );
    assert!(
        !out.contains("not signed by the muzzle release key"),
        "{out}"
    );

    let e = setup("Darwin");
    tool(&e.bin, "openssl", v111);
    let (_, out) = run(&e, &[]);
    assert!(
        log(&e).contains("codesign --verify"),
        "macOS fallback: {out}"
    );
    assert!(
        !log(&e).contains("openssl pkeyutl"),
        "1.1.1 is not used to verify"
    );
}

/// Real minisign-format verification through OpenSSL ≥ 3.0, where one is installed.
// @spec REL-INST-004
#[test]
fn inst_004_openssl_real_signature() {
    let Some(openssl) = real_openssl() else {
        eprintln!("skipped: no OpenSSL >= 3.0 on this host");
        return;
    };
    let e = setup("Linux");
    std::fs::remove_file(e.bin.join("openssl")).unwrap();
    std::os::unix::fs::symlink(&openssl, e.bin.join("openssl")).unwrap();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    use ring::signature::KeyPair;
    let keynum = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut pk = b"Ed".to_vec();
    pk.extend_from_slice(&keynum);
    pk.extend_from_slice(kp.public_key().as_ref());
    let pubkey = B64.encode(&pk);
    let sums = std::fs::read(e.rel.join("SHA256SUMS")).unwrap();
    let sign = |data: &[u8]| -> String {
        let h = blake2b512(&openssl, data);
        let mut s = b"ED".to_vec();
        s.extend_from_slice(&keynum);
        s.extend_from_slice(kp.sign(&h).as_ref());
        let sig = s[10..].to_vec();
        let trusted = "timestamp:1765000000\tfile:SHA256SUMS";
        let mut g = sig.clone();
        g.extend_from_slice(trusted.as_bytes());
        format!(
            "untrusted comment: test\n{}\ntrusted comment: {trusted}\n{}\n",
            B64.encode(&s),
            B64.encode(kp.sign(&g).as_ref())
        )
    };
    let script = std::fs::read_to_string(&e.script).unwrap();
    let swapped: String = script
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("MUZZLE_PUBKEY=") {
                format!("MUZZLE_PUBKEY=\"{pubkey}\"")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&e.script, swapped).unwrap();
    std::fs::write(e.rel.join("SHA256SUMS.minisig"), sign(&sums)).unwrap();
    let (code, out) = run(&e, &[]);
    assert_eq!(code, 0, "{out}\n{}", log(&e));
    assert!(installed(&e));
    // A signature over different bytes is refused.
    let e2 = setup("Linux");
    std::fs::remove_file(e2.bin.join("openssl")).unwrap();
    std::os::unix::fs::symlink(&openssl, e2.bin.join("openssl")).unwrap();
    std::fs::write(&e2.script, std::fs::read(&e.script).unwrap()).unwrap();
    std::fs::write(e2.rel.join("SHA256SUMS.minisig"), sign(b"something else")).unwrap();
    let (code, _) = run(&e2, &[]);
    assert_ne!(code, 0);
    assert!(!installed(&e2));
}

fn real_openssl() -> Option<PathBuf> {
    for c in [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
    ] {
        let p = PathBuf::from(c);
        if let Ok(o) = Command::new(&p).arg("version").output() {
            let v = String::from_utf8_lossy(&o.stdout).to_string();
            if v.starts_with("OpenSSL 3") || v.starts_with("OpenSSL 4") {
                return Some(p);
            }
        }
    }
    None
}

fn blake2b512(openssl: &Path, data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut c = Command::new(openssl)
        .args(["dgst", "-blake2b512", "-binary"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(data).unwrap();
    let o = c.wait_with_output().unwrap();
    assert_eq!(o.stdout.len(), 64);
    o.stdout
}

// @spec REL-INST-005
#[test]
fn inst_005_insecure_skip() {
    let e = setup("Linux");
    let (code, out) = run(&e, &[]);
    assert_ne!(code, 0);
    assert!(
        out.contains("minisign") && out.contains("install"),
        "instructions: {out}"
    );
    let (code, out) = run(&e, &["--insecure-skip-signature"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.to_lowercase().contains("warning"), "{out}");
    assert!(installed(&e));
    let e = setup("Linux");
    std::fs::write(
        e.rel.join("SHA256SUMS"),
        format!("{}  muzzle-{LINUX_TARGET}.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    let (code, _) = run(&e, &["--insecure-skip-signature"]);
    assert_ne!(code, 0, "SHA-256 still checked");
    assert!(!installed(&e));
}

// @spec REL-INST-006
#[test]
fn inst_006_prefix_version_no_sudo() {
    let e = setup("Linux");
    minisign_ok(&e);
    let prefix = e.root.join("opt/bin");
    let (code, out) = run(
        &e,
        &["--prefix", prefix.to_str().unwrap(), "--version", "v0.1.0"],
    );
    assert_eq!(code, 0, "{out}");
    assert!(prefix.join("muzzle").exists() && !installed(&e));
    let l = log(&e);
    assert!(l.contains("/releases/download/v0.1.0/"), "{l}");
    assert!(!l.contains("sudo"), "{l}");
    assert!(out.contains("PATH"), "explains PATH: {out}");
    let e = setup("Linux");
    minisign_ok(&e);
    run(&e, &[]);
    assert!(installed(&e), "~/.local/bin by default");
    assert!(log(&e).contains("/releases/latest/download/"));
    let s = std::fs::read_to_string(repo().join("install.sh")).unwrap();
    assert!(
        !s.lines()
            .any(|l| !l.trim_start().starts_with('#') && l.split_whitespace().any(|w| w == "sudo")),
        "never invokes sudo"
    );
}

// @spec REL-INST-007
#[test]
fn inst_007_macos_fallback() {
    let e = setup("Darwin");
    tool(&e.bin, "codesign", "exit 0");
    tool(&e.bin, "spctl", "exit 0");
    let (code, out) = run(&e, &[]);
    assert_eq!(code, 0, "{out}\n{}", log(&e));
    assert!(installed(&e));
    let l = log(&e);
    assert!(
        l.contains("codesign --verify --strict") && l.contains("certificate leaf[subject.OU]"),
        "{l}"
    );
    // `--type execute` judges only app bundles and rejects every command-line binary, notarized
    // or not; a notarized CLI is accepted under the primary-signature context.
    assert!(
        l.contains("spctl --assess --type open --context context:primary-signature"),
        "{l}"
    );
    assert!(!l.contains("--type execute"), "{l}");

    for (codesign, spctl) in [("exit 1", "exit 0"), ("exit 0", "exit 1")] {
        let e = setup("Darwin");
        tool(&e.bin, "codesign", codesign);
        tool(&e.bin, "spctl", spctl);
        let (code, _) = run(&e, &[]);
        assert_ne!(code, 0);
        assert!(!installed(&e));
    }
    let e = setup("Darwin");
    tool(&e.bin, "codesign", "exit 0");
    tool(&e.bin, "spctl", "exit 0");
    std::fs::write(
        e.rel.join("SHA256SUMS"),
        format!("{}  muzzle-{MAC_TARGET}.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    assert_ne!(run(&e, &[]).0, 0, "SHA-256 still required");
    assert!(!installed(&e));
    // Linux has no fallback.
    let e = setup("Linux");
    tool(&e.bin, "codesign", "exit 0");
    tool(&e.bin, "spctl", "exit 0");
    assert_ne!(run(&e, &[]).0, 0);
    assert!(!installed(&e));
}
