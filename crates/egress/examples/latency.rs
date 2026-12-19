//! `make bench` per-request latency (REL-BENCH-002): the added latency of muzzle's proxy for
//! one keep-alive HTTPS request, against a local TLS fixture server.
//!
//! The proxy, its CA, CRED's substitution and response scrubber are the real code; only name
//! resolution and dialing are replaced, mapping a documentation address to the fixture, because
//! the proxy refuses loopback destinations (EGR-REQ-006).
//!
//! Usage: `latency <tunnel|intercept|intercept_scrub> [requests]`. Prints a JSON fragment:
//! `"<mode>": {"added_p50_ms": …, "added_p99_ms": …}`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use egress::auth::ProxyToken;
use egress::ca::Ca;
use egress::dns::{DnsConfig, Lookup};
use egress::proxy::{Dialer, Listen, Proxy, ProxyConfig, ProxyHooks, Scrubber};
use egress::upstream::Upstream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sandbox_core::audit::Event;
use sandbox_core::cred::broker::{Broker, BrokerHooks, GateSignal};
use sandbox_core::cred::placeholder::PlaceholderKey;
use sandbox_core::cred::scrub::StreamScrubber;
use sandbox_core::cred::source::{OsStore, Resolver, ResolverHooks};
use sandbox_core::cred::{Credential, Destination, HeaderScheme, Inject, Source};
use sandbox_core::gate::engine::{NetDescriptor, Verdict};
use sandbox_core::http::{Request, Transport};
use sandbox_core::policy::{DomainPattern, EnvSnapshot, Provenance};

const HOST: &str = "bench.example";
const IP: &str = "203.0.113.10";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SECRET: &str = "bench-real-secret-0123456789abcdef";
const WARMUP: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Tunnel,
    Intercept,
    Scrub,
}

struct Names;
impl Lookup for Names {
    fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        if host == HOST {
            Ok(vec![IP.parse().unwrap()])
        } else {
            Err(std::io::Error::other("NXDOMAIN"))
        }
    }
}

struct Dial(SocketAddr);
impl Dialer for Dial {
    fn dial(&self, a: SocketAddr) -> std::io::Result<TcpStream> {
        if a == SocketAddr::new(IP.parse().unwrap(), 443) {
            let s = TcpStream::connect(self.0)?;
            s.set_nodelay(true)?;
            Ok(s)
        } else {
            Err(std::io::ErrorKind::ConnectionRefused.into())
        }
    }
}

struct NoStore;
impl OsStore for NoStore {
    fn read(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Err("no store".into())
    }
}

struct Quiet;
impl BrokerHooks for Quiet {
    fn audit(&self, _: Event) {}
    fn gate(&self, _: GateSignal) {}
}
impl ResolverHooks for Quiet {
    fn withheld(&self, _: &str, _: &str) {}
    fn register(&self, _: &str, _: &[u8]) {}
}

/// The session's request path reduced to CRED: check, then substitute (scrub mode only).
struct Hooks {
    broker: Option<Broker>,
}
impl ProxyHooks for Hooks {
    fn audit(&self, _: Event) {}
    fn approved(&self, _: &str, _: u16) -> bool {
        false
    }
    fn network_access(&self, _: &NetDescriptor) -> Verdict {
        Verdict::Deny {
            reason: "not_allowlisted".into(),
            body: String::new(),
        }
    }
    fn request(&self, req: &mut Request, t: Transport) -> Verdict {
        if let Some(b) = &self.broker {
            let r = b.check(req, t).and_then(|_| b.substitute(req, t, false));
            if let Err(d) = r {
                return Verdict::Deny {
                    reason: d.reason,
                    body: d.body,
                };
            }
        }
        Verdict::Allow(None)
    }
    fn scrubber(&self, host: &str) -> Option<Scrubber> {
        let b = self.broker.as_ref()?;
        let plain: Vec<(Vec<u8>, String)> = b
            .scrub_values(host, 443)
            .iter()
            .map(|(v, n)| (v.expose().to_vec(), n.clone()))
            .collect();
        if plain.is_empty() {
            return None;
        }
        let mut sc = StreamScrubber::new(&plain);
        Some(Box::new(move |chunk: &[u8]| sc.push(chunk)))
    }
}

fn pattern(h: &str) -> DomainPattern {
    DomainPattern {
        host: h.into(),
        wildcard: false,
        port: None,
    }
}

/// The fixture: keep-alive HTTPS, answering every request with `body`.
fn fixture(cfg: Arc<rustls::ServerConfig>, body: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let _ = c.set_nodelay(true);
                let mut s =
                    rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), c);
                let mut head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                    .into_bytes();
                head.extend_from_slice(body);
                loop {
                    // Request heads only (GET, no body).
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") {
                        match s.read(&mut b) {
                            Ok(1) => buf.push(b[0]),
                            _ => return,
                        }
                    }
                    if s.write_all(&head).and_then(|_| s.flush()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Read one response (Content-Length or chunked); returns the body.
fn read_response(r: &mut impl BufRead) -> Vec<u8> {
    let mut len = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        assert!(r.read_line(&mut line).unwrap() > 0, "connection closed");
        let l = line.to_ascii_lowercase();
        if let Some(v) = l.strip_prefix("content-length:") {
            len = Some(v.trim().parse::<usize>().unwrap());
        }
        if l.starts_with("transfer-encoding:") && l.contains("chunked") {
            chunked = true;
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![];
    if chunked {
        loop {
            let mut size = String::new();
            r.read_line(&mut size).unwrap();
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap(), 16).unwrap();
            let mut chunk = vec![0; n + 2];
            r.read_exact(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
    } else {
        let mut b = vec![0; len.unwrap_or(0)];
        r.read_exact(&mut b).unwrap();
        body = b;
    }
    body
}

fn tls_client(
    roots: &[&[u8]],
    io: TcpStream,
) -> BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store.add(CertificateDer::from(r.to_vec())).unwrap();
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(store)
        .with_no_client_auth();
    let conn =
        rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from(HOST).unwrap()).unwrap();
    BufReader::new(rustls::StreamOwned::new(conn, io))
}

/// Per-request times for `n` keep-alive requests after a warm-up.
fn timings(
    c: &mut BufReader<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
    auth: &str,
    n: usize,
) -> Vec<Duration> {
    let req = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Bearer {auth}\r\n\r\n");
    let mut out = Vec::with_capacity(n);
    for i in 0..WARMUP + n {
        let t0 = Instant::now();
        c.get_mut().write_all(req.as_bytes()).unwrap();
        c.get_mut().flush().unwrap();
        let body = read_response(c);
        let t = t0.elapsed();
        assert!(
            !body.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()) || auth == SECRET,
            "the secret reached the client"
        );
        if i >= WARMUP {
            out.push(t);
        }
    }
    out.sort();
    out
}

fn quantile(v: &[Duration], q: f64) -> f64 {
    v[((v.len() as f64 * q) as usize).min(v.len() - 1)].as_secs_f64() * 1e3
}

#[allow(deprecated)]
fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    let (mode, name) = match args.get(1).map(String::as_str) {
        Some("tunnel") => (Mode::Tunnel, "tunnel"),
        Some("intercept") => (Mode::Intercept, "intercept"),
        Some("intercept_scrub") => (Mode::Scrub, "intercept_scrub"),
        _ => {
            eprintln!("usage: latency <tunnel|intercept|intercept_scrub> [requests]");
            std::process::exit(2);
        }
    };
    let n: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10_000);

    // Upstream CA and fixture certificate.
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let up_key = rcgen::KeyPair::generate().unwrap();
    let up_ca = p.self_signed(&up_key).unwrap();
    let issuer = rcgen::Issuer::new(p, up_key);
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![HOST.to_string()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone(), up_ca.der().clone()],
            PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    // Scrub mode: the response echoes the real secret, which the scrubber must replace.
    let body: &'static [u8] = if mode == Mode::Scrub {
        Box::leak(
            format!("{{\"token\":\"{SECRET}\",\"ok\":true}}")
                .into_bytes()
                .into_boxed_slice(),
        )
    } else {
        b"{\"ok\":true}"
    };
    let fx = fixture(Arc::new(server), body);

    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(dir.path(), "bench", "bench").unwrap());
    let (broker, placeholder) = if mode == Mode::Scrub {
        let cred = Credential {
            name: "bench".into(),
            source: Source::Env(vec!["BENCH_TOKEN".into()]),
            placeholder_env: vec!["BENCH_TOKEN".into()],
            prefix: String::new(),
            destinations: vec![Destination {
                host: pattern(HOST),
                inject: Some(Inject::Header {
                    name: "Authorization".into(),
                    scheme: HeaderScheme::Bearer,
                }),
                git_inject: None,
            }],
            prov: Provenance {
                provider: "bench".into(),
                source: "bench".into(),
                line: 1,
                col: 1,
            },
        };
        let key = PlaceholderKey::from_bytes([7; 32]);
        let placeholder = key.placeholder("bench", "");
        let launch = EnvSnapshot::from_pairs([("BENCH_TOKEN", SECRET)]);
        let creds = vec![cred];
        let resolver = Arc::new(Resolver::start(
            &creds,
            &launch,
            Arc::new(NoStore),
            Arc::new(Quiet),
        ));
        (
            Some(Broker::new(creds, &key, resolver, Arc::new(Quiet))),
            placeholder,
        )
    } else {
        (None, SECRET.to_string())
    };
    let proxy = Proxy::start(
        ProxyConfig {
            listen: Listen::Loopback,
            token: ProxyToken::from_value(TOKEN),
            allow: vec![pattern(HOST)],
            credential_hosts: if mode == Mode::Scrub {
                vec![pattern(HOST)]
            } else {
                vec![]
            },
            inspection_hosts: if mode == Mode::Intercept {
                vec![pattern(HOST)]
            } else {
                vec![]
            },
            upstream: Upstream::default(),
            ca: ca.clone(),
            extra_roots: vec![up_ca.der().to_vec()],
            lookup: Arc::new(Names),
            dns: DnsConfig::default(),
            dialer: Arc::new(Dial(fx)),
            peer_ports: None,
            loopback: None,
            peek_timeout: egress::mode::PEEK_TIMEOUT,
        },
        Arc::new(Hooks { broker }),
    )
    .unwrap();

    // Direct: straight to the fixture with the real credential.
    let direct_io = TcpStream::connect(fx).unwrap();
    direct_io.set_nodelay(true).unwrap();
    let mut direct = tls_client(&[up_ca.der()], direct_io);
    let direct_t = timings(&mut direct, SECRET, n);

    // Through the proxy: CONNECT, then TLS with what the agent would trust.
    let mut io = TcpStream::connect(proxy.addr()).unwrap();
    io.set_nodelay(true).unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("muzzle:{TOKEN}"));
    write!(
        io,
        "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        io.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    let status = String::from_utf8_lossy(&head).into_owned();
    assert!(status.starts_with("HTTP/1.1 200"), "CONNECT: {status}");
    let ca_der = ca.cert_der();
    let roots: Vec<&[u8]> = if mode == Mode::Tunnel {
        vec![up_ca.der()]
    } else {
        vec![&ca_der]
    };
    let mut via = tls_client(&roots, io);
    let via_t = timings(&mut via, &placeholder, n);

    let added = |q: f64| (quantile(&via_t, q) - quantile(&direct_t, q)).max(0.0);
    println!(
        "\"{name}\": {{\"added_p50_ms\": {:.3}, \"added_p99_ms\": {:.3}}}",
        added(0.5),
        added(0.99)
    );
}
