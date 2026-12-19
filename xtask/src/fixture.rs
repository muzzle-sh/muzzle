//! Local fixture servers for the per-PR compatibility suite (REL-COMPAT-001, REL LLD
//! *Compatibility Matrix → Fixture servers*).
//!
//! muzzle refuses loopback destinations (EGR-REQ-006), so the fixture listens on the machine's
//! primary private IPv4 address, which an exact `network.allow` entry may reach. Its TLS
//! certificate is issued by a throwaway CA that the runner passes to muzzle as the inherited
//! `SSL_CERT_FILE`; muzzle then trusts it upstream and adds it to the agent's trust bundle
//! (EGR-TRUST-001, EGR-TRUST-003). One HTTPS static-file server serves everything:
//!
//! - `/hello.txt`;
//! - `/repo.git`: a bare git repository for the dumb HTTP protocol (`git update-server-info`);
//! - `/npm/left-pad`: an npm packument and its tarball;
//! - `/simple/tinypkg/`: a PEP 503 index and a wheel;
//! - `/index/`, `/crates/`: a cargo sparse registry with one crate, `tinycrate`.
//!
//! A part whose generating tool is missing (git, tar, python3) is left out; its scenarios fail
//! their `requires` check first.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use base64::Engine;
use sha2::{Digest, Sha256, Sha512};

pub struct Fixture {
    /// `ip:port`, as used in URLs and in `network.allow`.
    pub addr: String,
    /// PEM file of the fixture CA.
    pub ca_file: PathBuf,
}

/// The machine's primary private IPv4 address: the source address of the default route.
pub fn private_ip() -> Result<IpAddr, String> {
    let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    // No packet is sent: connecting a UDP socket only selects the route.
    s.connect("192.0.2.1:9")
        .map_err(|e| format!("no default route: {e}"))?;
    let ip = s.local_addr().map_err(|e| e.to_string())?.ip();
    match ip {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified() => {
            Ok(ip)
        }
        _ => Err(format!("no usable non-loopback IPv4 address (got {ip})")),
    }
}

/// Generate the content under `root` and serve it until the process exits.
pub fn start(root: &Path) -> Result<Fixture, String> {
    let ip = private_ip()?;
    let l = TcpListener::bind(SocketAddr::new(ip, 0)).map_err(|e| e.to_string())?;
    let addr = l.local_addr().map_err(|e| e.to_string())?.to_string();
    let site = root.join("site");
    std::fs::create_dir_all(&site).map_err(|e| e.to_string())?;
    let (server, ca_pem) = tls(ip)?;
    let ca_file = root.join("fixture-ca.pem");
    std::fs::write(&ca_file, ca_pem).map_err(|e| e.to_string())?;
    content(&site, &root.join("work"), &addr)?;
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let (server, site) = (server.clone(), site.clone());
            std::thread::spawn(move || serve(c, server, &site));
        }
    });
    Ok(Fixture { addr, ca_file })
}

fn tls(ip: IpAddr) -> Result<(Arc<rustls::ServerConfig>, String), String> {
    let e = |x: rcgen::Error| x.to_string();
    let mut ca = rcgen::CertificateParams::new(vec![]).map_err(e)?;
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "muzzle compat fixture CA");
    let ca_key = rcgen::KeyPair::generate().map_err(e)?;
    let ca_cert = ca.self_signed(&ca_key).map_err(e)?;
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let mut leaf = rcgen::CertificateParams::new(vec![]).map_err(e)?;
    // npm's proxy agent leaves out the TLS server name for IP-literal URLs, and Node then
    // checks the certificate against `localhost`; the extra name keeps npm working.
    leaf.subject_alt_names = vec![
        rcgen::SanType::IpAddress(ip),
        rcgen::SanType::DnsName("localhost".try_into().map_err(e)?),
    ];
    let key = rcgen::KeyPair::generate().map_err(e)?;
    let cert = leaf.signed_by(&key, &issuer).map_err(e)?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|x| x.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .map_err(|x| x.to_string())?;
    let mut cfg = cfg;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(cfg), ca_cert.pem()))
}

#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// HTTP/1.1 GET and HEAD of static files, keep-alive.
fn serve(c: TcpStream, cfg: Arc<rustls::ServerConfig>, site: &Path) {
    let Ok(conn) = rustls::ServerConnection::new(cfg) else {
        return;
    };
    let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(30)));
    let mut t = rustls::StreamOwned::new(conn, c);
    let mut r = BufReader::new(Shared(&mut t as *mut _));
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut close = false;
        let mut length = 0usize;
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            if h == "\r\n" || h == "\n" {
                break;
            }
            let l = h.to_ascii_lowercase();
            if l.starts_with("connection:") && l.contains("close") {
                close = true;
            }
            if let Some(v) = l.strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
        }
        // A request body (a git push that got past the gate) is read and discarded.
        if length > 0
            && std::io::copy(&mut (&mut r).take(length as u64), &mut std::io::sink()).is_err()
        {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
        let path = target.split(['?', '#']).next().unwrap_or("/");
        let query = target.split_once('?').map_or("", |(_, q)| q);
        // Pushes (REL LLD *Fixture git pushes*): git's first request gets the smart-HTTP
        // advertisement; the push itself, if muzzle lets it through, is refused.
        let (status, ctype, body) = if path == "/repo.git/info/refs"
            && query.split('&').any(|p| p == "service=git-receive-pack")
        {
            (
                200,
                "application/x-git-receive-pack-advertisement",
                std::fs::read(site.join(RECEIVE_PACK_ADVERT)).unwrap_or_default(),
            )
        } else if path == "/repo.git/git-receive-pack" {
            (
                403,
                "text/plain",
                b"the fixture accepts no pushes\n".to_vec(),
            )
        } else {
            match lookup(site, path) {
                Some((f, ct)) => (200, ct, std::fs::read(f).unwrap_or_default()),
                None => (404, "text/plain", b"not found\n".to_vec()),
            }
        };
        let reason = match status {
            200 => "OK",
            403 => "Forbidden",
            _ => "Not Found",
        };
        let mut out = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{}\r\n",
            body.len(),
            if close { "Connection: close\r\n" } else { "" }
        )
        .into_bytes();
        if method != "HEAD" {
            out.extend_from_slice(&body);
        }
        if t.write_all(&out).and_then(|_| t.flush()).is_err() || close {
            return;
        }
    }
}

/// Lets a `BufReader` read from the stream that the loop also writes to (one thread).
struct Shared(*mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>);
impl Read for Shared {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: the stream outlives the reader, and reads and writes alternate on one thread.
        unsafe { (*self.0).read(b) }
    }
}

/// The file for a URL path: never outside `site`; a directory serves its `index.json` or
/// `index.html`.
fn lookup(site: &Path, path: &str) -> Option<(PathBuf, &'static str)> {
    let rel: PathBuf = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| if s == ".." || s == "." { None } else { Some(s) })
        .collect::<Option<_>>()?;
    let mut f = site.join(rel);
    if f.is_dir() {
        f = ["index.json", "index.html"]
            .iter()
            .map(|n| f.join(n))
            .find(|p| p.is_file())?;
    }
    if !f.is_file() {
        return None;
    }
    let ct = match f.extension().and_then(|e| e.to_str()) {
        Some("json") => "application/json",
        Some("html") => "text/html",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    };
    Some((f, ct))
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let o = cmd
        .env("COPYFILE_DISABLE", "1")
        .output()
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "{cmd:?}: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(())
}

fn have(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

fn write(p: &Path, b: impl AsRef<[u8]>) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    std::fs::write(p, b).map_err(|e| format!("{}: {e}", p.display()))
}

fn content(site: &Path, work: &Path, addr: &str) -> Result<(), String> {
    write(&site.join("hello.txt"), "hello from the muzzle fixture\n")?;
    if have("git") {
        git_repo(site, &work.join("git"))?;
    }
    if have("tar") {
        npm(site, &work.join("npm"), addr)?;
        cargo_registry(site, &work.join("cargo"), addr)?;
    }
    if have("python3") {
        pip_index(site, &work.join("pip"))?;
    }
    Ok(())
}

fn git_repo(site: &Path, work: &Path) -> Result<(), String> {
    let g = |dir: &Path| {
        let mut c = Command::new("git");
        c.current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
            ])
            .args(["-c", "init.defaultBranch=main"]);
        c
    };
    write(&work.join("README"), "fixture repository\n")?;
    run(g(work).args(["init", "-q"]))?;
    run(g(work).args(["add", "README"]))?;
    run(g(work).args(["commit", "-q", "-m", "initial"]))?;
    let bare = site.join("repo.git");
    run(g(work).args(["clone", "-q", "--bare", "."]).arg(&bare))?;
    run(g(&bare).args(["update-server-info"]))?;
    // The receive-pack advertisement of `main`, in pkt-lines.
    let head = Command::new("git")
        .current_dir(work)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| e.to_string())?;
    let sha = String::from_utf8_lossy(&head.stdout).trim().to_string();
    let pkt = |s: &str| format!("{:04x}{s}", s.len() + 4);
    write(
        &site.join(RECEIVE_PACK_ADVERT),
        format!(
            "{}0000{}0000",
            pkt("# service=git-receive-pack\n"),
            pkt(&format!(
                "{sha} refs/heads/main\0report-status delete-refs ofs-delta\n"
            ))
        ),
    )
}

/// The receive-pack advertisement, kept in the site root (it holds nothing secret).
const RECEIVE_PACK_ADVERT: &str = "receive-pack.advert";

/// A `.tgz` of `dir/<name>`.
fn tgz(dir: &Path, name: &str, out: &Path) -> Result<Vec<u8>, String> {
    run(Command::new("tar")
        .current_dir(dir)
        .args(["-czf"])
        .arg(out)
        .arg(name))?;
    std::fs::read(out).map_err(|e| e.to_string())
}

fn npm(site: &Path, work: &Path, addr: &str) -> Result<(), String> {
    write(
        &work.join("package/package.json"),
        r#"{"name":"left-pad","version":"1.3.0","main":"index.js","license":"MIT"}"#,
    )?;
    write(
        &work.join("package/index.js"),
        "module.exports = (s, n) => String(s).padStart(n);\n",
    )?;
    let dir = site.join("npm/left-pad");
    std::fs::create_dir_all(dir.join("-")).map_err(|e| e.to_string())?;
    let tarball = dir.join("-/left-pad-1.3.0.tgz");
    let bytes = tgz(work, "package", &tarball)?;
    let integrity = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&bytes))
    );
    let doc = serde_json::json!({
        "name": "left-pad",
        "dist-tags": {"latest": "1.3.0"},
        "versions": {"1.3.0": {
            "name": "left-pad",
            "version": "1.3.0",
            "main": "index.js",
            "dist": {
                "tarball": format!("https://{addr}/npm/left-pad/-/left-pad-1.3.0.tgz"),
                "integrity": integrity,
            },
        }},
    });
    write(&dir.join("index.json"), doc.to_string())
}

fn cargo_registry(site: &Path, work: &Path, addr: &str) -> Result<(), String> {
    let pkg = work.join("tinycrate-0.1.0");
    write(
        &pkg.join("Cargo.toml"),
        "[package]\nname = \"tinycrate\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlicense = \"MIT\"\n",
    )?;
    write(
        &pkg.join("src/lib.rs"),
        "pub fn answer() -> u32 {\n    42\n}\n",
    )?;
    let out = site.join("crates/tinycrate/0.1.0/download");
    std::fs::create_dir_all(out.parent().unwrap()).map_err(|e| e.to_string())?;
    let bytes = tgz(work, "tinycrate-0.1.0", &out)?;
    write(
        &site.join("index/config.json"),
        serde_json::json!({"dl": format!("https://{addr}/crates/{{crate}}/{{version}}/download"), "api": null})
            .to_string(),
    )?;
    let line = serde_json::json!({
        "name": "tinycrate", "vers": "0.1.0", "deps": [], "features": {},
        "cksum": hex::encode(Sha256::digest(&bytes)), "yanked": false,
    });
    write(&site.join("index/ti/ny/tinycrate"), format!("{line}\n"))
}

fn pip_index(site: &Path, work: &Path) -> Result<(), String> {
    let name = "tinypkg-1.0-py3-none-any.whl";
    let wheel = site.join("packages").join(name);
    std::fs::create_dir_all(wheel.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
    // A minimal valid wheel, RECORD hashes included.
    let script = r#"
import base64, hashlib, sys, zipfile
files = {
    "tinypkg/__init__.py": b"ANSWER = 42\n",
    "tinypkg-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: tinypkg\nVersion: 1.0\n",
    "tinypkg-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: muzzle-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
}
rec = []
for n, b in files.items():
    h = base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()
    rec.append(f"{n},sha256={h},{len(b)}")
rec.append("tinypkg-1.0.dist-info/RECORD,,")
files["tinypkg-1.0.dist-info/RECORD"] = ("\n".join(rec) + "\n").encode()
with zipfile.ZipFile(sys.argv[1], "w") as z:
    for n, b in files.items():
        z.writestr(n, b)
"#;
    run(Command::new("python3").args(["-c", script]).arg(&wheel))?;
    let sum = hex::encode(Sha256::digest(
        std::fs::read(&wheel).map_err(|e| e.to_string())?,
    ));
    write(
        &site.join("simple/tinypkg/index.html"),
        format!(
            "<!DOCTYPE html><html><body><a href=\"/packages/{name}#sha256={sum}\">{name}</a></body></html>\n"
        ),
    )?;
    write(
        &site.join("simple/index.html"),
        "<!DOCTYPE html><html><body><a href=\"/simple/tinypkg/\">tinypkg</a></body></html>\n",
    )
}
