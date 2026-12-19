//! The compat fixture server (REL-COMPAT-001; REL LLD *Fixture servers*).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use xtask::fixture;

/// GET `path` over TLS verified against the fixture CA, for the fixture's IP address.
fn get(f: &fixture::Fixture, path: &str) -> (u16, Vec<u8>) {
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read_to_string(&f.ca_file).unwrap();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    roots.add(der.into()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let ip: std::net::IpAddr = f.addr.rsplit_once(':').unwrap().0.parse().unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(cfg), ip.into()).unwrap();
    let mut t = rustls::StreamOwned::new(conn, TcpStream::connect(&f.addr).unwrap());
    write!(
        t,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        f.addr
    )
    .unwrap();
    let mut out = vec![];
    let _ = t.read_to_end(&mut out);
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&out[..split]).to_string();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, out[split + 4..].to_vec())
}

// @spec REL-COMPAT-001
#[test]
fn fixture_serves_static_content_over_verified_tls() {
    let d = tempfile::tempdir().unwrap();
    let f = match fixture::start(d.path()) {
        Ok(f) => f,
        // A host with no private address runs the fixture scenarios as skipped.
        Err(e) => return eprintln!("skipped: {e}"),
    };
    assert!(!f.addr.starts_with("127."), "{}", f.addr);
    let (st, body) = get(&f, "/hello.txt");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("muzzle fixture"));
    assert_eq!(get(&f, "/nope").0, 404);
    assert_eq!(
        get(&f, "/../fixture-ca.pem").0,
        404,
        "no path outside the site"
    );
    assert_eq!(get(&f, "/%2e%2e/fixture-ca.pem").0, 404);

    // The registry metadata points back at the fixture and matches its artifacts.
    let have = |t: &str| {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(t).is_file()))
    };
    if have("tar") {
        let (st, doc) = get(&f, "/npm/left-pad");
        assert_eq!(st, 200);
        let doc: serde_json::Value = serde_json::from_slice(&doc).unwrap();
        let tarball = doc["versions"]["1.3.0"]["dist"]["tarball"]
            .as_str()
            .unwrap();
        assert!(tarball.starts_with(&format!("https://{}/", f.addr)));
        assert_eq!(get(&f, &tarball[8 + f.addr.len()..]).0, 200);

        let (st, cfg) = get(&f, "/index/config.json");
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&cfg).contains(&f.addr));
        let (st, line) = get(&f, "/index/ti/ny/tinycrate");
        assert_eq!(st, 200);
        let line: serde_json::Value = serde_json::from_slice(&line).unwrap();
        let (st, krate) = get(&f, "/crates/tinycrate/0.1.0/download");
        assert_eq!(st, 200);
        use sha2::Digest;
        assert_eq!(line["cksum"], hex::encode(sha2::Sha256::digest(&krate)));
    }
    if have("python3") {
        let (st, page) = get(&f, "/simple/tinypkg/");
        assert_eq!(st, 200);
        let page = String::from_utf8_lossy(&page).to_string();
        let href = page
            .split("href=\"")
            .nth(1)
            .unwrap()
            .split('#')
            .next()
            .unwrap();
        assert_eq!(get(&f, href).0, 200);
    }
    if have("git") {
        assert_eq!(get(&f, "/repo.git/info/refs").0, 200);
    }
}

// git's first push request gets a smart-HTTP advertisement, so a push reaches muzzle's gate.
// @spec REL-COMPAT-008
#[test]
fn fixture_advertises_receive_pack() {
    let have_git = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("git").is_file()));
    if !have_git {
        return eprintln!("skipped: no git");
    }
    let d = tempfile::tempdir().unwrap();
    let f = match fixture::start(d.path()) {
        Ok(f) => f,
        Err(e) => return eprintln!("skipped: {e}"),
    };
    let (st, body) = get(&f, "/repo.git/info/refs?service=git-receive-pack");
    assert_eq!(st, 200);
    let body = String::from_utf8_lossy(&body).to_string();
    assert!(
        body.starts_with("001f# service=git-receive-pack\n0000"),
        "{body:?}"
    );
    assert!(
        body.contains(" refs/heads/main\0") && body.ends_with("0000"),
        "{body:?}"
    );
    // The dumb protocol is unchanged.
    assert!(!String::from_utf8_lossy(&get(&f, "/repo.git/info/refs").1).contains("service="));
}
