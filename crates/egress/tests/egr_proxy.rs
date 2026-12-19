//! EGR: the proxy end to end, against local upstream servers reached through a fake dialer.
//! Names resolve through a fake resolver to documentation addresses, which the dialer maps to
//! loopback test servers; the proxy itself never sees a loopback destination.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Wait until `f` holds, 10 s at most (loaded CI runners are slow).
fn until(what: &str, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "never happened: {what}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

use base64::Engine;
use egress::auth::{PeerPorts, ProxyToken};
use egress::ca::Ca;
use egress::dns::{DnsConfig, Lookup};
use egress::proxy::{Dialer, Listen, Loopback, Proxy, ProxyConfig, ProxyHooks};
use egress::upstream::Upstream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sandbox_core::audit::{Event, EventType};
use sandbox_core::gate::engine::{Grant, NetDescriptor, Verdict};
use sandbox_core::http::{Request, Transport};
use sandbox_core::policy::DomainPattern;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[allow(deprecated)]
fn provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

// ---------------------------------------------------------------------------------------------
// Upstream servers

/// A test CA for upstream servers, trusted through `extra_roots`.
struct UpCa {
    ca: rcgen::Certificate,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl UpCa {
    fn new() -> UpCa {
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "upstream test CA");
        let key = rcgen::KeyPair::generate().unwrap();
        let ca = p.self_signed(&key).unwrap();
        UpCa {
            ca,
            issuer: rcgen::Issuer::new(p, key),
        }
    }
    fn server(&self, names: &[&str], alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap()
                .signed_by(&key, &self.issuer)
                .unwrap();
        let mut cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone(), self.ca.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Arc::new(cfg)
    }
}

/// What an upstream server saw.
#[derive(Default)]
struct Seen {
    /// Raw request heads, in order.
    heads: Mutex<Vec<String>>,
    accepts: AtomicUsize,
    alpn: Mutex<Vec<Option<Vec<u8>>>>,
}

/// Read one HTTP/1.1 request (head + Content-Length body); `None` on EOF.
fn read_req(r: &mut impl BufRead) -> Option<(String, Vec<u8>)> {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).ok()? == 0 {
            return None;
        }
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let len = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some((head, body))
}

/// Serve requests with `reply` on a plain or TLS listener.
fn serve(tls: Option<Arc<rustls::ServerConfig>>, reply: &'static [u8]) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { return };
            s2.accepts.fetch_add(1, Ordering::SeqCst);
            let s3 = s2.clone();
            let tls = tls.clone();
            std::thread::spawn(move || {
                let mut io: Box<dyn ReadWrite> = match tls {
                    Some(cfg) => {
                        let mut conn = rustls::StreamOwned::new(
                            rustls::ServerConnection::new(cfg).unwrap(),
                            c,
                        );
                        if conn.conn.complete_io(&mut conn.sock).is_err() {
                            return;
                        }
                        s3.alpn
                            .lock()
                            .unwrap()
                            .push(conn.conn.alpn_protocol().map(|a| a.to_vec()));
                        Box::new(conn)
                    }
                    None => Box::new(c),
                };
                let mut r = BufReader::new(Rw(&mut *io as *mut dyn ReadWrite));
                while let Some((head, _)) = read_req(&mut r) {
                    s3.heads.lock().unwrap().push(head);
                    if io.write_all(reply).is_err() {
                        return;
                    }
                    let _ = io.flush();
                }
            });
        }
    });
    (addr, seen)
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

/// Shares one stream between a BufReader and writes on the same thread.
struct Rw(*mut dyn ReadWrite);
unsafe impl Send for Rw {}
impl Read for Rw {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        unsafe { (*self.0).read(b) }
    }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

// ---------------------------------------------------------------------------------------------
// Fakes

struct Dns(HashMap<String, Vec<IpAddr>>);

impl Lookup for Dns {
    fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.0
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::other("NXDOMAIN"))
    }
}

#[derive(Default)]
struct Dial {
    map: Mutex<HashMap<SocketAddr, SocketAddr>>,
    dialed: Mutex<Vec<SocketAddr>>,
}

impl Dialer for Dial {
    fn dial(&self, a: SocketAddr) -> std::io::Result<TcpStream> {
        self.dialed.lock().unwrap().push(a);
        match self.map.lock().unwrap().get(&a) {
            Some(to) => TcpStream::connect(to),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "unmapped",
            )),
        }
    }
}

struct Hooks {
    events: Mutex<Vec<Event>>,
    approved: Mutex<Vec<(String, u16)>>,
    allowlisted: Mutex<Vec<(String, u16)>>,
    net_verdict: Mutex<Verdict>,
    net_asked: Mutex<Vec<NetDescriptor>>,
    requests: Mutex<Vec<(Request, Transport)>>,
    req_verdict: Mutex<Verdict>,
}

impl Default for Hooks {
    fn default() -> Self {
        Hooks {
            events: Mutex::new(vec![]),
            approved: Mutex::new(vec![]),
            allowlisted: Mutex::new(vec![]),
            net_verdict: Mutex::new(Verdict::Deny {
                reason: "not_allowlisted".into(),
                body: "x".into(),
            }),
            net_asked: Mutex::new(vec![]),
            requests: Mutex::new(vec![]),
            req_verdict: Mutex::new(Verdict::Allow(None)),
        }
    }
}

impl ProxyHooks for Hooks {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn approved(&self, host: &str, port: u16) -> bool {
        self.approved
            .lock()
            .unwrap()
            .contains(&(host.to_string(), port))
    }
    fn allowlisted(&self, host: &str, port: u16) -> bool {
        self.allowlisted
            .lock()
            .unwrap()
            .contains(&(host.to_string(), port))
    }
    fn network_access(&self, d: &NetDescriptor) -> Verdict {
        self.net_asked.lock().unwrap().push(d.clone());
        self.net_verdict.lock().unwrap().clone()
    }
    fn request(&self, req: &mut Request, t: Transport) -> Verdict {
        self.requests.lock().unwrap().push((req.clone(), t));
        self.req_verdict.lock().unwrap().clone()
    }
}

impl Hooks {
    fn net_requests(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == EventType::NetRequest)
            .map(|e| e.data.clone())
            .collect()
    }
    /// Hosts the resolver was asked about (EGR-DNS-004 records every resolution).
    fn resolved(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == EventType::DnsResolve)
            .filter_map(|e| {
                e.data
                    .get("host")
                    .and_then(|h| h.as_str())
                    .map(String::from)
            })
            .collect()
    }
    fn has_reason(&self, reason: &str) -> bool {
        self.net_requests()
            .iter()
            .any(|d| format!("{d:?}").contains(reason))
    }
}

fn exact(h: &str, port: Option<u16>) -> DomainPattern {
    DomainPattern {
        host: h.into(),
        wildcard: false,
        port,
    }
}

/// The perf tests hold this exclusively, so the other tests' TLS work in this process doesn't
/// share their CPU; every other test holds it shared.
static QUIET: std::sync::RwLock<()> = std::sync::RwLock::new(());

fn shared() -> std::sync::RwLockReadGuard<'static, ()> {
    QUIET.read().unwrap_or_else(|e| e.into_inner())
}

fn exclusive() -> std::sync::RwLockWriteGuard<'static, ()> {
    QUIET.write().unwrap_or_else(|e| e.into_inner())
}

struct Env {
    _quiet: Option<std::sync::RwLockReadGuard<'static, ()>>,
    _d: tempfile::TempDir,
    proxy: Proxy,
    hooks: Arc<Hooks>,
    dial: Arc<Dial>,
    ca: Arc<Ca>,
    up_ca: UpCa,
}

struct Opts {
    allow: Vec<DomainPattern>,
    credential_hosts: Vec<DomainPattern>,
    inspection_hosts: Vec<DomainPattern>,
    upstream: Upstream,
    peer_ports: Option<Arc<dyn PeerPorts>>,
    loopback: Option<Arc<dyn Loopback>>,
    listen: Listen,
    trust_upstream: bool,
    peek_timeout: Duration,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            allow: vec![
                exact("api.example.com", None),
                exact("tunnel.example.com", None),
                exact("plain.example.com", Some(80)),
                exact("rebind.example.com", None),
                exact("lan.example.com", None),
                DomainPattern {
                    host: "wild.example".into(),
                    wildcard: true,
                    port: None,
                },
                exact("203.0.113.9", None),
            ],
            credential_hosts: vec![exact("api.example.com", None)],
            inspection_hosts: vec![],
            upstream: Upstream::default(),
            peer_ports: None,
            loopback: None,
            listen: Listen::Loopback,
            trust_upstream: true,
            peek_timeout: egress::mode::PEEK_TIMEOUT,
        }
    }
}

fn dns() -> Dns {
    let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
    Dns(HashMap::from([
        ("api.example.com".to_string(), ip("203.0.113.1")),
        ("tunnel.example.com".to_string(), ip("203.0.113.2")),
        ("plain.example.com".to_string(), ip("203.0.113.3")),
        ("other.example.com".to_string(), ip("203.0.113.4")),
        ("rebind.example.com".to_string(), ip("127.0.0.1")),
        ("lan.example.com".to_string(), ip("10.0.0.5")),
        ("x.wild.example".to_string(), ip("10.0.0.6")),
        ("intranet.example.com".to_string(), ip("10.0.0.7")),
        ("data.attacker.example".to_string(), ip("203.0.113.66")),
        ("github.com".to_string(), ip("203.0.113.5")),
        ("corp.example".to_string(), ip("203.0.113.50")),
    ]))
}

fn start(o: Opts) -> Env {
    let g = shared();
    let mut e = start_unlocked(o);
    e._quiet = Some(g);
    e
}

fn start_unlocked(o: Opts) -> Env {
    provider();
    let d = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(d.path(), "dev", "box").unwrap());
    let up_ca = UpCa::new();
    let hooks = Arc::new(Hooks::default());
    let dial = Arc::new(Dial::default());
    let proxy = Proxy::start(
        ProxyConfig {
            listen: o.listen,
            token: ProxyToken::from_value(TOKEN),
            allow: o.allow,
            credential_hosts: o.credential_hosts,
            inspection_hosts: o.inspection_hosts,
            upstream: o.upstream,
            ca: ca.clone(),
            extra_roots: if o.trust_upstream {
                vec![up_ca.ca.der().to_vec()]
            } else {
                vec![]
            },
            lookup: Arc::new(dns()),
            dns: DnsConfig::default(),
            dialer: dial.clone(),
            peer_ports: o.peer_ports,
            loopback: o.loopback,
            peek_timeout: o.peek_timeout,
        },
        hooks.clone(),
    )
    .unwrap();
    Env {
        _quiet: None,
        _d: d,
        proxy,
        hooks,
        dial,
        ca,
        up_ca,
    }
}

impl Env {
    /// Route `ip:port` to a local server.
    fn route(&self, ip: &str, port: u16, to: SocketAddr) {
        self.dial
            .map
            .lock()
            .unwrap()
            .insert(SocketAddr::new(ip.parse().unwrap(), port), to);
    }
    fn https_upstream(&self, ip: &str, names: &[&str], alpn: &[&[u8]]) -> Arc<Seen> {
        let (a, s) = serve(Some(self.up_ca.server(names, alpn)), OK);
        self.route(ip, 443, a);
        s
    }
    fn client(&self) -> TcpStream {
        let c = TcpStream::connect(self.proxy.addr()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c
    }
    /// Send a CONNECT and return the status and the stream.
    fn connect(&self, target: &str) -> (u16, TcpStream) {
        let mut c = self.client();
        write!(
            c,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {}\r\n\r\n",
            auth(TOKEN)
        )
        .unwrap();
        let (status, _) = read_status(&mut c);
        (status, c)
    }
    /// TLS through an established CONNECT, trusting the muzzle CA.
    fn tls(
        &self,
        c: TcpStream,
        sni: &str,
        alpn: &[&[u8]],
    ) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(self.ca.cert_der())).unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from(sni.to_string()).unwrap(),
        )
        .unwrap();
        rustls::StreamOwned::new(conn, c)
    }
}

fn auth(token: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("muzzle:{token}"))
    )
}

/// Read a response head; returns the status and the head text.
fn read_status(c: &mut impl Read) -> (u16, String) {
    let mut head = vec![];
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match c.read(&mut b) {
            Ok(1) => head.push(b[0]),
            _ => return (0, String::from_utf8_lossy(&head).into_owned()),
        }
    }
    let s = String::from_utf8_lossy(&head).into_owned();
    (
        s.split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0),
        s,
    )
}

/// Read a whole response with a Content-Length body.
fn read_response(c: &mut impl Read) -> (u16, String, Vec<u8>) {
    let (st, head) = read_status(c);
    let len = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    let _ = c.read_exact(&mut body);
    (st, head, body)
}

fn closed(c: &mut TcpStream) -> bool {
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut b = [0u8; 64];
    matches!(c.read(&mut b), Ok(0) | Err(_))
}

// ---------------------------------------------------------------------------------------------
// Listener

// @spec EGR-LSN-001
#[test]
#[cfg(target_os = "linux")]
fn lsn_001_loopback_ephemeral() {
    let e = start(Opts::default());
    let a = e.proxy.addr();
    assert_eq!(a.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    assert_ne!(a.port(), 0);
}

// @spec EGR-LSN-002
#[test]
fn lsn_002_adopt_prebound() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let e = start(Opts {
        listen: Listen::Adopt(l),
        ..Opts::default()
    });
    assert_eq!(e.proxy.addr(), a);
    let (st, _) = e.connect("tunnel.example.com:443");
    assert_ne!(st, 0, "served on the adopted socket");
}

// @spec EGR-LSN-003
#[test]
fn lsn_003_stop_accepting() {
    let e = start(Opts::default());
    let (st, mut open) = e.connect("api.example.com:443");
    let _ = st;
    e.proxy.stop_accepting();
    std::thread::sleep(Duration::from_millis(50));
    let refused = match TcpStream::connect_timeout(&e.proxy.addr(), Duration::from_millis(500)) {
        Err(_) => true,
        Ok(mut c) => closed(&mut c),
    };
    assert!(refused, "no new connections");
    open.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut b = [0u8; 1];
    assert!(
        matches!(open.read(&mut b), Err(ref x) if x.kind() == std::io::ErrorKind::WouldBlock || x.kind() == std::io::ErrorKind::TimedOut),
        "open connections stay"
    );
}

// ---------------------------------------------------------------------------------------------
// Authentication

// @spec EGR-AUTH-002
#[test]
fn auth_002_challenge_keeps_connection() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(
        c,
        "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\n\r\n"
    )
    .unwrap();
    let (st, head) = read_status(&mut c);
    assert_eq!(st, 407);
    assert!(
        head.contains("Proxy-Authenticate: Basic realm=\"muzzle\""),
        "{head}"
    );
    let up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_status(&mut c).0, 200, "retry on the same connection");
    let _ = up;
}

// @spec EGR-AUTH-003
#[test]
fn auth_003_bad_credentials() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth("wrong")).unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    assert!(closed(&mut c));
    assert!(e.hooks.has_reason("client_unauthenticated"));
    assert!(
        !format!("{:?}", e.hooks.events.lock().unwrap()).contains(TOKEN),
        "token never recorded"
    );
}

struct Published(Vec<u16>);
impl PeerPorts for Published {
    fn is_published(&self, p: u16) -> bool {
        self.0.contains(&p)
    }
}

// @spec EGR-AUTH-005
#[test]
fn auth_005_unpublished_peer_closed() {
    let e = start(Opts {
        peer_ports: Some(Arc::new(Published(vec![]))),
        ..Opts::default()
    });
    let (st, mut c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 0, "no response");
    assert!(closed(&mut c));
    assert!(e.hooks.has_reason("client_unauthenticated"));
}

/// Ports published while the test runs.
#[derive(Default)]
struct PortSet(Mutex<Vec<u16>>);
impl PeerPorts for PortSet {
    fn is_published(&self, p: u16) -> bool {
        self.0.lock().unwrap().contains(&p)
    }
}

/// muzzle's own lookup is an ordinary intercepted request: it passes the peer check once its
/// port is published, goes through the request hooks (gate and credential substitution), and
/// its answer comes back; an unpublished lookup gets nothing.
// @spec GATE-GQL-006
#[test]
fn gql_006_muzzles_own_lookup_goes_through_the_proxy() {
    use egress::selfreq::{SelfRequest, post};
    let ports = Arc::new(PortSet::default());
    let e = start(Opts {
        peer_ports: Some(ports.clone()),
        ..Opts::default()
    });
    let seen = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let req = SelfRequest {
        host: "api.example.com",
        path: "/graphql",
        headers: vec![("Content-Type".into(), b"application/json".to_vec())],
        body: br#"{"query":"query{nodes(ids:[\"R_1\"]){__typename}}"}"#.to_vec(),
    };
    let ca = e.ca.cert_der();
    let out = post(
        e.proxy.addr(),
        TOKEN,
        &ca,
        &req,
        Duration::from_secs(5),
        &|p| ports.0.lock().unwrap().push(p),
    )
    .unwrap();
    assert_eq!(out, (200, b"ok".to_vec()));
    let reqs = e.hooks.requests.lock().unwrap();
    assert!(
        reqs.iter().any(|(r, _)| r.host == "api.example.com"
            && r.target == "/graphql"
            && r.method == "POST"),
        "the lookup went through the request hooks"
    );
    drop(reqs);
    assert!(
        seen.heads
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.starts_with("POST /graphql "))
    );

    // Not published: the proxy closes the connection and the lookup fails.
    assert!(
        post(
            e.proxy.addr(),
            TOKEN,
            &ca,
            &req,
            Duration::from_secs(5),
            &|_| {}
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------------
// Requests

// @spec EGR-REQ-001, EGR-HTTP-001
#[test]
fn req_001_http_001_forms() {
    let e = start(Opts::default());
    for (raw, want) in [
        (
            format!(
                "GET /x HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n",
                auth(TOKEN)
            ),
            400,
        ),
        (
            format!(
                "GET ftp://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n",
                auth(TOKEN)
            ),
            400,
        ),
        (
            format!(
                "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nProxy-Authorization: {}\r\n\r\n",
                auth(TOKEN)
            ),
            400,
        ),
        (
            String::from_utf8(egress::http1::H2_PREFACE.to_vec()).unwrap(),
            400,
        ),
    ] {
        let mut c = e.client();
        c.write_all(raw.as_bytes()).unwrap();
        let (st, _) = read_status(&mut c);
        assert_eq!(st, want, "{raw:?}");
        assert!(closed(&mut c), "closed after a malformed request");
    }
    assert!(e.hooks.has_reason("malformed_request"));
}

// @spec EGR-REQ-002, EGR-HTTP-002, EGR-HTTP-005
#[test]
fn req_002_forward_http() {
    let e = start(Opts::default());
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "POST http://plain.example.com/p?q=1 HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop\r\nX-Hop: 1\r\nX-Keep: 2\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=y\r\nabc\r\n0\r\n\r\n", auth(TOKEN)).unwrap();
    let (st, _, body) = read_response(&mut c);
    assert_eq!((st, body.as_slice()), (200, &b"ok"[..]));
    let head = seen.heads.lock().unwrap()[0].clone();
    assert!(
        head.starts_with("POST /p?q=1 HTTP/1.1\r\n"),
        "origin-form upstream: {head}"
    );
    assert!(
        !head.contains("Proxy-") && !head.contains("X-Hop"),
        "{head}"
    );
    assert!(head.contains("X-Keep: 2"));
    let r = e.hooks.requests.lock().unwrap();
    assert_eq!(r.len(), 1, "GATE evaluated it");
    assert_eq!(
        r[0].1,
        Transport::Plaintext,
        "CRED never substitutes into plain HTTP"
    );
}

// @spec EGR-REQ-003
#[test]
fn req_003_forward_https_originates_tls() {
    let e = start(Opts::default());
    let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let mut c = e.client();
    write!(c, "GET https://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    let (st, _, body) = read_response(&mut c);
    assert_eq!((st, body.as_slice()), (200, &b"ok"[..]));
    assert!(up.heads.lock().unwrap()[0].starts_with("GET /v1 HTTP/1.1"));
    assert_eq!(
        e.hooks.requests.lock().unwrap()[0].1,
        Transport::VerifiedTls
    );
}

// @spec EGR-HTTP-003
#[test]
fn http_003_one_request_at_a_time() {
    let e = start(Opts::default());
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    let one = format!(
        "GET http://plain.example.com/1 HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n",
        auth(TOKEN)
    );
    let two = one.replace("/1 ", "/2 ");
    c.write_all(format!("{one}{two}").as_bytes()).unwrap();
    let (s1, _, _) = read_response(&mut c);
    let (s2, _, _) = read_response(&mut c);
    assert_eq!((s1, s2), (200, 200));
    let heads = seen.heads.lock().unwrap();
    assert_eq!(heads.len(), 2);
    assert!(heads[0].contains("/1 ") && heads[1].contains("/2 "));
}

// @spec EGR-HTTP-004
#[test]
fn http_004_no_cross_client_reuse() {
    let e = start(Opts::default());
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    for _ in 0..2 {
        let mut c = e.client();
        write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
        assert_eq!(read_response(&mut c).0, 200);
    }
    assert_eq!(
        seen.accepts.load(Ordering::SeqCst),
        2,
        "one upstream connection per client connection"
    );
}

// @spec EGR-HTTP-006
#[test]
fn http_006_intercepted_host_mismatch() {
    let e = start(Opts::default());
    let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[]);
    t.write_all(b"GET /x HTTP/1.1\r\nHost: other.example.com\r\n\r\n")
        .unwrap();
    let (st, _, _) = read_response(&mut t);
    assert_eq!(st, 421);
    assert!(up.heads.lock().unwrap().is_empty(), "never forwarded");
    assert!(e.hooks.has_reason("host_mismatch"));
}

// @spec EGR-HTTP-007
#[test]
fn http_007_forward_host_mismatch() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: other.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_status(&mut c).0, 400);
}

// @spec EGR-HTTP-008
#[test]
fn http_008_upstream_malformed() {
    let e = start(Opts::default());
    let (a, _) = serve(
        None,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nok",
    );
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_status(&mut c).0, 502);
    assert!(closed(&mut c));
    assert!(e.hooks.has_reason("upstream_malformed"));
}

// @spec EGR-REQ-006
#[test]
fn req_006_blocked_literal() {
    let e = start(Opts {
        allow: vec![exact("169.254.169.254", None)],
        ..Opts::default()
    });
    let (st, _) = e.connect("169.254.169.254:443");
    assert_eq!(st, 403);
    assert!(
        e.hooks.net_asked.lock().unwrap().is_empty(),
        "GATE not consulted"
    );
    assert!(e.hooks.has_reason("destination_address_blocked"));
}

/// Fake platform answers: `listed` ports, and `listened` ports with how many times the
/// session-listened check answers yes before it answers no (`usize::MAX` = always).
#[derive(Default)]
struct FakeLoopback {
    listed: Vec<u16>,
    listened: Mutex<HashMap<u16, usize>>,
    asked: AtomicUsize,
}

impl Loopback for FakeLoopback {
    fn listed(&self, port: u16) -> bool {
        self.listed.contains(&port)
    }
    fn session_listened(&self, port: u16) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match self.listened.lock().unwrap().get_mut(&port) {
            Some(n) if *n > 0 => {
                *n = n.saturating_sub(1);
                true
            }
            _ => false,
        }
    }
}

fn loopback_env(listed: &[u16], listened: &[(u16, usize)]) -> (Env, Arc<FakeLoopback>) {
    let lb = Arc::new(FakeLoopback {
        listed: listed.to_vec(),
        listened: Mutex::new(listened.iter().copied().collect()),
        ..FakeLoopback::default()
    });
    let e = start(Opts {
        loopback: Some(lb.clone() as Arc<dyn Loopback>),
        ..Opts::default()
    });
    (e, lb)
}

fn forward_get(e: &Env, host: &str) -> (u16, String, String) {
    let mut c = e.client();
    write!(
        c,
        "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: {}\r\n\r\n",
        auth(TOKEN)
    )
    .unwrap();
    let (st, head, body) = read_response(&mut c);
    (st, head, String::from_utf8_lossy(&body).into_owned())
}

// @spec EGR-REQ-010
#[test]
fn req_010_session_listener_reached_by_name_and_literal() {
    let (e, _) = loopback_env(&[], &[(8000, usize::MAX)]);
    let (a, _) = serve(None, OK);
    e.route("127.0.0.1", 8000, a);
    for host in ["localhost:8000", "127.0.0.1:8000"] {
        let (st, _, _) = forward_get(&e, host);
        assert_eq!(st, 200, "{host}");
    }
    let (st, _) = e.connect("localhost:8000");
    assert_eq!(st, 200, "CONNECT");
    assert!(
        e.hooks.net_asked.lock().unwrap().is_empty(),
        "GATE's network-access decision not consulted"
    );
}

// @spec EGR-REQ-010
#[test]
fn req_010_ipv6_loopback_literal() {
    let (e, _) = loopback_env(&[], &[(8000, usize::MAX)]);
    let (a, _) = serve(None, OK);
    e.route("::1", 8000, a);
    let (st, _) = e.connect("[::1]:8000");
    assert_eq!(st, 200);
}

// @spec EGR-REQ-010
#[test]
fn req_010_listed_port_reached_without_listener_check() {
    let (e, lb) = loopback_env(&[5432], &[]);
    let (a, _) = serve(None, OK);
    e.route("127.0.0.1", 5432, a);
    let (st, _) = e.connect("127.0.0.1:5432");
    assert_eq!(st, 200);
    assert_eq!(
        lb.asked.load(Ordering::SeqCst),
        0,
        "listed ports need no listener check"
    );
}

// @spec EGR-REQ-010
#[test]
fn req_010_unlisted_unlistened_refused_with_readable_reason() {
    let (e, _) = loopback_env(&[], &[]);
    let (a, _) = serve(None, OK);
    e.route("127.0.0.1", 9000, a);
    let (st, head, body) = forward_get(&e, "localhost:9000");
    assert_eq!(st, 403);
    assert!(head.contains("loopback_not_session_listener"), "{head}");
    assert!(
        body.contains("9000") && body.contains("network.loopback_ports"),
        "{body}"
    );
    assert!(e.dial.dialed.lock().unwrap().is_empty(), "never connected");
    assert!(e.hooks.net_asked.lock().unwrap().is_empty());
    // No hook at all: nothing on loopback is reachable.
    let e = start(Opts::default());
    let (st, _) = e.connect("127.0.0.1:8000");
    assert_eq!(st, 403);
    assert!(e.hooks.has_reason("loopback_not_session_listener"));
}

// @spec EGR-REQ-010
#[test]
fn req_010_listener_swapped_during_connect_refused() {
    // Yes before the connect, no after it: a host process took the port in between.
    let (e, _) = loopback_env(&[], &[(8000, 1)]);
    let (a, _) = serve(None, OK);
    e.route("127.0.0.1", 8000, a);
    let (st, _, _) = forward_get(&e, "localhost:8000");
    assert_eq!(st, 403);
    assert!(e.hooks.has_reason("loopback_not_session_listener"));
}

// @spec EGR-REQ-010
#[test]
fn req_010_other_names_resolving_to_loopback_still_blocked() {
    let (e, _) = loopback_env(&[], &[(443, usize::MAX)]);
    let (st, _) = e.connect("rebind.example.com:443");
    assert_eq!(st, 403);
    assert!(e.hooks.has_reason("destination_address_blocked"));
}

// @spec EGR-REQ-007, EGR-REQ-008
#[test]
fn req_007_008_unknown_host_goes_to_gate() {
    let e = start(Opts::default());
    let (st, mut c) = e.connect("other.example.com:443");
    assert_eq!(st, 403);
    let _ = &mut c;
    let asked = e.hooks.net_asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (asked[0].host.as_str(), asked[0].port),
        ("other.example.com", 443)
    );
    // The denial's header and body.
    let mut c = e.client();
    write!(c, "GET http://other.example.com/ HTTP/1.1\r\nHost: other.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    let (st, head, body) = read_response(&mut c);
    assert_eq!(st, 403);
    assert!(head.contains("X-Muzzle-Denied: not_allowlisted"), "{head}");
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.contains("other.example.com")
            && body.contains("network.allow")
            && body.trim_end().lines().count() == 1,
        "{body}"
    );
    // Private address descriptor, and approval lets it through.
    *e.hooks.net_verdict.lock().unwrap() = Verdict::Allow(Some(Grant::Once));
    let up = e.https_upstream("203.0.113.4", &["other.example.com"], &[]);
    let (st, _) = e.connect("other.example.com:443");
    assert_eq!(st, 200);
    let _ = up;
}

// @spec EGR-REQ-009
#[test]
fn req_009_recorded() {
    let e = start(Opts::default());
    let up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let (st, c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    drop(c);
    let _ = up;
    let (a, _) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    read_response(&mut c);
    until("both requests recorded", || {
        let modes: Vec<_> = e
            .hooks
            .net_requests()
            .iter()
            .filter_map(|d| d.get("mode").cloned())
            .collect();
        modes.contains(&"tunnel".into()) && modes.contains(&"forward".into())
    });
    let n = e.hooks.net_requests();
    let modes: Vec<String> = n
        .iter()
        .filter_map(|d| d.get("mode").and_then(|m| m.as_str()).map(String::from))
        .collect();
    assert!(
        modes.contains(&"tunnel".into()) && modes.contains(&"forward".into()),
        "{n:?}"
    );
    assert!(
        n.iter()
            .all(|d| d.contains_key("chained") && d.contains_key("decision")),
        "{n:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Destinations

// @spec EGR-DST-002, EGR-DST-004
#[test]
fn dst_002_004_rebinding_blocked() {
    let e = start(Opts::default());
    let (st, _) = e.connect("rebind.example.com:443");
    assert_eq!(st, 403);
    assert!(e.dial.dialed.lock().unwrap().is_empty(), "never dialed");
    assert!(e.hooks.has_reason("destination_address_blocked"));
}

// @spec EGR-DST-003
#[test]
fn dst_003_private_needs_exact() {
    let e = start(Opts::default());
    let (a, _) = serve(None, b"");
    e.route("10.0.0.5", 443, a);
    e.route("10.0.0.6", 443, a);
    let (st, _) = e.connect("lan.example.com:443");
    assert_eq!(st, 200, "exact allow entry");
    let (st, _) = e.connect("x.wild.example:443");
    assert_eq!(st, 403, "never through a wildcard");
}

// A refused name is never looked up, so DNS labels can't carry data to a nameserver; GATE is
// asked before any resolution and, for a hostname, learns no address.
// @spec EGR-DNS-005, EGR-REQ-007
#[test]
fn dns_005_refused_name_never_resolved() {
    let e = start(Opts::default());
    let (st, _) = e.connect("data.attacker.example:443");
    assert_eq!(st, 403);
    let mut c = e.client();
    write!(c, "GET http://data.attacker.example/ HTTP/1.1\r\nHost: data.attacker.example\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_response(&mut c).0, 403);
    let asked = e.hooks.net_asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|d| d.private_addr.is_none()), "{asked:?}");
    assert!(e.hooks.resolved().is_empty(), "{:?}", e.hooks.resolved());
    assert!(e.dial.dialed.lock().unwrap().is_empty());
    // Once GATE allows it, the name is resolved.
    *e.hooks.net_verdict.lock().unwrap() = Verdict::Allow(Some(Grant::Once));
    let up = e.https_upstream("203.0.113.66", &["data.attacker.example"], &[]);
    let (st, _) = e.connect("data.attacker.example:443");
    assert_eq!(st, 200);
    assert_eq!(
        e.hooks.resolved(),
        vec!["data.attacker.example".to_string()]
    );
    let _ = up;
}

// While chaining through a corporate proxy, a refused name isn't resolved either.
// @spec EGR-DNS-005
#[test]
fn dns_005_chained_refusal_not_resolved() {
    let (corp, seen) = corp_proxy("127.0.0.1:9".parse().unwrap(), "HTTP/1.1 200 OK\r\n\r\n");
    let e = start(Opts {
        upstream: Upstream {
            https: Some(egress::upstream::ProxyUrl {
                https: false,
                host: "corp.example".into(),
                port: 3128,
                auth: None,
            }),
            ..Upstream::default()
        },
        ..Opts::default()
    });
    e.route("203.0.113.50", 3128, corp);
    let (st, _) = e.connect("data.attacker.example:443");
    assert_eq!(st, 403);
    assert!(e.hooks.resolved().is_empty(), "{:?}", e.hooks.resolved());
    assert!(seen.heads.lock().unwrap().is_empty(), "never sent upstream");
}

// A hostname approved without its address being shown can't reach a private address; an exact
// allow entry, including an `a` allowlisting this session, can.
// @spec EGR-DST-003, EGR-DST-004
#[test]
fn dst_003_004_private_after_prompt_approval() {
    let e = start(Opts::default());
    let (a, _) = serve(None, b"");
    e.route("10.0.0.7", 443, a);
    for g in [Grant::Once, Grant::Session] {
        *e.hooks.net_verdict.lock().unwrap() = Verdict::Allow(Some(g));
        let mut c = e.client();
        write!(c, "CONNECT intranet.example.com:443 HTTP/1.1\r\nHost: intranet.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
        let (st, head, body) = read_response(&mut c);
        assert_eq!(st, 403, "{g:?}");
        assert!(
            head.contains("X-Muzzle-Denied: private_address_needs_allow"),
            "{head}"
        );
        let body = String::from_utf8(body).unwrap();
        assert!(
            body.contains("10.0.0.7")
                && body.contains("\"intranet.example.com\"")
                && body.contains("network.allow"),
            "{body}"
        );
    }
    // A session approval on the overlay is still not an allow entry.
    e.hooks
        .approved
        .lock()
        .unwrap()
        .push(("intranet.example.com".into(), 443));
    assert_eq!(e.connect("intranet.example.com:443").0, 403);
    // Allowlisting: from the prompt, and on later requests.
    *e.hooks.net_verdict.lock().unwrap() = Verdict::Allow(Some(Grant::Allowlist));
    e.hooks.approved.lock().unwrap().clear();
    assert_eq!(e.connect("intranet.example.com:443").0, 200);
    e.hooks
        .allowlisted
        .lock()
        .unwrap()
        .push(("intranet.example.com".into(), 443));
    e.hooks
        .approved
        .lock()
        .unwrap()
        .push(("intranet.example.com".into(), 443));
    assert_eq!(e.connect("intranet.example.com:443").0, 200);
    // A wildcard entry gets the same explanation.
    assert_eq!(e.connect("x.wild.example:443").0, 403);
    assert!(e.hooks.has_reason("private_address_needs_allow"));
}

// A private IP literal needs no lookup: GATE sees the address, and an approval reaches it.
// @spec EGR-REQ-007, EGR-DST-003
#[test]
fn dst_003_private_literal_approval() {
    let e = start(Opts::default());
    let (a, _) = serve(None, b"");
    e.route("10.0.0.8", 443, a);
    *e.hooks.net_verdict.lock().unwrap() = Verdict::Allow(Some(Grant::Once));
    assert_eq!(e.connect("10.0.0.8:443").0, 200);
    let asked = e.hooks.net_asked.lock().unwrap().clone();
    assert_eq!(asked[0].private_addr, Some("10.0.0.8".parse().unwrap()));
    assert!(e.hooks.resolved().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Corporate proxy

/// A corporate proxy that records CONNECT heads and splices to `to`.
fn corp_proxy(to: SocketAddr, reply: &'static str) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let s3 = s2.clone();
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let Some((head, _)) = read_req(&mut r) else {
                    return;
                };
                s3.heads.lock().unwrap().push(head);
                c.write_all(reply.as_bytes()).unwrap();
                if !reply.starts_with("HTTP/1.1 200") {
                    return;
                }
                let up = TcpStream::connect(to).unwrap();
                let (mut a, b) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                std::thread::spawn(move || std::io::copy(&mut a, &mut b.try_clone().unwrap()));
                let mut up2 = up;
                let _ = std::io::copy(&mut up2, &mut c);
            });
        }
    });
    (a, seen)
}

// @spec EGR-UP-002, EGR-UP-003, EGR-UP-005
#[test]
fn up_002_chaining() {
    let up_ca = UpCa::new();
    let (target, _) = serve(
        Some(up_ca.server(&["tunnel.example.com", "nx.example.com"], &[])),
        OK,
    );
    let (corp, seen) = corp_proxy(target, "HTTP/1.1 200 Connection established\r\n\r\n");
    let u = Upstream {
        https: Some(egress::upstream::ProxyUrl {
            https: false,
            host: "corp.example".into(),
            port: 3128,
            auth: Some(("u".into(), "p".into())),
        }),
        ..Upstream::default()
    };
    let e = start(Opts {
        upstream: u,
        allow: vec![
            exact("tunnel.example.com", None),
            exact("nx.example.com", None),
            exact("rebind.example.com", None),
        ],
        ..Opts::default()
    });
    // The corporate proxy's own name resolves through the fake resolver too.
    e.route("203.0.113.50", 3128, corp);
    let (st, _) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    let h = seen.heads.lock().unwrap()[0].clone();
    assert!(
        h.starts_with("CONNECT tunnel.example.com:443 HTTP/1.1"),
        "{h}"
    );
    assert!(h.contains(&format!(
        "Proxy-Authorization: Basic {}",
        base64::engine::general_purpose::STANDARD.encode("u:p")
    )));
    assert!(!h.contains(TOKEN));
    // Unresolvable locally: by hostname.
    let (st, _) = e.connect("nx.example.com:443");
    assert_eq!(st, 200);
    // Resolves locally to loopback: refused even when chaining.
    let (st, _) = e.connect("rebind.example.com:443");
    assert_eq!(st, 403);
    assert!(
        e.hooks
            .net_requests()
            .iter()
            .any(|d| d.get("chained") == Some(&serde_json::Value::Bool(true)))
    );
}

// @spec EGR-UP-006
#[test]
fn up_006_ntlm_proxy() {
    let (corp, _) = corp_proxy(
        "127.0.0.1:9".parse().unwrap(),
        "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
    );
    let u = Upstream {
        https: Some(egress::upstream::ProxyUrl {
            https: false,
            host: "corp.example".into(),
            port: 3128,
            auth: None,
        }),
        ..Upstream::default()
    };
    let e = start(Opts {
        upstream: u,
        ..Opts::default()
    });
    e.route("203.0.113.50", 3128, corp);
    let (st, _) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 502);
    assert!(e.hooks.has_reason("upstream_proxy_auth"));
}

// ---------------------------------------------------------------------------------------------
// Mode

// @spec EGR-MODE-002
#[test]
fn mode_002_peek_timeout() {
    // The session's 10 s value is checked in egr_units; here a short one keeps the suite fast.
    let e = start(Opts {
        peek_timeout: Duration::from_millis(300),
        ..Opts::default()
    });
    let (st, mut c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t0 = Instant::now();
    let mut b = [0u8; 1];
    assert!(matches!(c.read(&mut b), Ok(0) | Err(_)));
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_millis(280) && took < Duration::from_secs(4),
        "{took:?}"
    );
    assert!(e.hooks.has_reason("tls_peek_timeout"));
}

// @spec EGR-MODE-003
#[test]
fn mode_003_sni_mismatch() {
    let e = start(Opts::default());
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let (st, c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "evil.example.com", &[]);
    assert!(
        t.write_all(b"GET / HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
            .is_err()
            || t.read(&mut [0u8; 8]).is_err()
            || t.read(&mut [0u8; 8]).unwrap_or(0) == 0
    );
    assert!(e.hooks.has_reason("sni_mismatch"));
}

// @spec EGR-MODE-004, EGR-MODE-005
#[test]
fn mode_004_005_plaintext_after_connect() {
    let e = start(Opts::default());
    // Tunnel: any bytes are spliced.
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.2", 443, a);
    let (st, mut c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    c.write_all(b"GET /raw HTTP/1.1\r\nHost: whatever\r\nX-Weird:  spaces \r\n\r\n")
        .unwrap();
    let (st, _, body) = read_response(&mut c);
    assert_eq!((st, body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(
        seen.heads.lock().unwrap()[0],
        "GET /raw HTTP/1.1\r\nHost: whatever\r\nX-Weird:  spaces \r\n\r\n",
        "byte for byte"
    );
    // Intercept: TLS required.
    let (st, mut c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    c.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();
    assert!(closed(&mut c));
    assert!(e.hooks.has_reason("intercept_requires_tls"));
}

// ---------------------------------------------------------------------------------------------
// Interception

// @spec EGR-MODE-001, EGR-TLS-003
#[test]
fn tls_003_intercept_and_alpn() {
    let e = start(Opts::default());
    let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[b"http/1.1"]);
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"h2", b"http/1.1"]);
    t.write_all(b"GET /v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();
    let (st, _, body) = read_response(&mut t);
    assert_eq!((st, body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(
        t.conn.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "the upstream's choice"
    );
    assert_eq!(
        up.alpn.lock().unwrap()[0].as_deref(),
        Some(&b"http/1.1"[..])
    );
    let (_, x) =
        x509_parser::parse_x509_certificate(t.conn.peer_certificates().unwrap()[0].as_ref())
            .unwrap();
    assert!(
        x.issuer()
            .to_string()
            .contains("muzzle local interception CA"),
        "a muzzle leaf"
    );
    assert_eq!(
        e.hooks.requests.lock().unwrap()[0].1,
        Transport::VerifiedTls
    );
}

// @spec EGR-TLS-004, EGR-TLS-005
#[test]
fn tls_004_005_upstream_verification() {
    let e = start(Opts {
        trust_upstream: false,
        ..Opts::default()
    });
    let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[]);
    let _ = t.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
    let (st, _, _) = read_response(&mut t);
    assert_eq!(st, 502);
    assert!(up.heads.lock().unwrap().is_empty());
    assert!(e.hooks.has_reason("upstream_tls_invalid"));
    // Wrong hostname on a trusted chain also fails.
    let e = start(Opts::default());
    let _up = e.https_upstream("203.0.113.1", &["not-api.example.com"], &[]);
    let (_, c) = e.connect("api.example.com:443");
    let mut t = e.tls(c, "api.example.com", &[]);
    let _ = t.write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
    assert_eq!(read_response(&mut t).0, 502);
}

// @spec EGR-TLS-007
#[test]
fn tls_007_client_untrusted() {
    let e = start(Opts::default());
    let _up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let (_, c) = e.connect("api.example.com:443");
    // A client that doesn't trust the muzzle CA.
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(e.up_ca.ca.der().to_vec()))
        .unwrap();
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = rustls::ClientConnection::new(
        Arc::new(cfg),
        ServerName::try_from("api.example.com").unwrap(),
    )
    .unwrap();
    let mut t = rustls::StreamOwned::new(conn, c);
    assert!(
        t.write_all(b"GET / HTTP/1.1\r\n\r\n")
            .and_then(|_| t.flush())
            .is_err()
            || t.read(&mut [0u8; 1]).is_err()
    );
    until("client_tls_untrusted recorded", || {
        e.hooks.has_reason("client_tls_untrusted")
    });
}

// ---------------------------------------------------------------------------------------------
// Degraded and shutdown

// @spec EGR-FAIL-001, EGR-FAIL-002
#[test]
fn fail_001_002_degraded() {
    let e = start(Opts::default());
    let (a, _) = serve(None, b"");
    e.route("203.0.113.2", 443, a);
    let (st, mut tunnel) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    e.proxy.set_degraded();
    assert!(closed(&mut tunnel), "open tunnels closed");
    let (st, _) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 503);
    assert!(e.hooks.has_reason("audit_degraded"));
}

// @spec EGR-FAIL-003
#[test]
fn fail_003_close_all() {
    let e = start(Opts::default());
    let (a, _) = serve(None, b"");
    e.route("203.0.113.2", 443, a);
    let (_, mut c1) = e.connect("tunnel.example.com:443");
    let mut c2 = e.client();
    e.proxy.stop_accepting();
    until("the connections are open", || {
        e.proxy.open_connections() >= 1
    });
    e.proxy.close_all();
    assert!(closed(&mut c1) && closed(&mut c2));
    assert_eq!(e.proxy.open_connections(), 0);
    let _ = c2.shutdown(Shutdown::Both);
}

// ---------------------------------------------------------------------------------------------
// Performance

// @spec EGR-PERF-001
#[test]
fn perf_001_startup_share() {
    let _q = exclusive();
    provider();
    let d = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(d.path(), "dev", "box").unwrap());
    let trust = d.path().join("trust");
    std::fs::create_dir(&trust).unwrap();
    let key = egress::trust::CacheKey::compute(
        &[],
        None,
        &ca.fingerprint(),
        std::time::SystemTime::now(),
    );
    egress::trust::rebuild(&trust, &[], &[], &ca.cert_der(), &key).unwrap();
    // Up to three rounds: a parallel test run can load the machine for one of them.
    let mut best = Duration::MAX;
    for _round in 0..3 {
        let mut samples = vec![];
        for _ in 0..50 {
            let t0 = Instant::now();
            let ca = Arc::new(Ca::load_or_create(d.path(), "dev", "box").unwrap());
            let key = egress::trust::CacheKey::compute(
                &[],
                None,
                &ca.fingerprint(),
                std::time::SystemTime::now(),
            );
            assert_eq!(
                egress::trust::startup(&trust, &key, &ca.fingerprint()),
                egress::trust::Startup::UpToDate
            );
            let p = Proxy::start(
                ProxyConfig {
                    listen: Listen::Loopback,
                    token: ProxyToken::from_value(TOKEN),
                    allow: vec![],
                    credential_hosts: vec![],
                    inspection_hosts: vec![],
                    upstream: Upstream::default(),
                    ca,
                    extra_roots: vec![],
                    lookup: Arc::new(dns()),
                    dns: DnsConfig::default(),
                    dialer: Arc::new(Dial::default()),
                    peer_ports: None,
                    loopback: None,
                    peek_timeout: egress::mode::PEEK_TIMEOUT,
                },
                Arc::new(Hooks::default()),
            )
            .unwrap();
            samples.push(t0.elapsed());
            p.close_all();
        }
        samples.sort();
        best = best.min(samples[samples.len() / 2]);
        // Linux 150 µs; macOS 250 µs, where the file-system calls and the thread spawn cost more.
        if best
            <= relax(Duration::from_micros(if cfg!(target_os = "macos") {
                250
            } else {
                150
            }))
        {
            break;
        }
    }
    let median = best;
    let budget = relax(Duration::from_micros(if cfg!(target_os = "macos") {
        250
    } else {
        150
    }));
    eprintln!("proxy startup share p50 = {median:?} (budget {budget:?})");
    assert!(median <= budget, "median {median:?}");
}

// @spec EGR-PERF-002
#[test]
fn perf_002_added_latency() {
    let _q = exclusive();
    let e = start_unlocked(Opts::default());
    let (a, _) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let req = |c: &mut TcpStream, via: bool| {
        if via {
            write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
        } else {
            c.write_all(b"GET / HTTP/1.1\r\nHost: plain.example.com\r\n\r\n")
                .unwrap();
        }
        assert_eq!(read_response(c).0, 200);
    };
    let p99 = |via: bool| {
        let mut c = if via {
            e.client()
        } else {
            TcpStream::connect(a).unwrap()
        };
        c.set_nodelay(true).unwrap();
        for _ in 0..50 {
            req(&mut c, via);
        }
        let mut s: Vec<Duration> = (0..1000)
            .map(|_| {
                let t0 = Instant::now();
                req(&mut c, via);
                t0.elapsed()
            })
            .collect();
        s.sort();
        s[s.len() * 99 / 100]
    };
    // Best of three rounds: one round can land on a scheduling hiccup when the other test
    // binaries run in parallel on a small VM.
    let mut rounds = vec![];
    for _ in 0..3 {
        let direct = p99(false);
        let proxied = p99(true);
        if proxied.saturating_sub(direct) <= relax(Duration::from_millis(1)) {
            return;
        }
        rounds.push((direct, proxied));
    }
    panic!("added p99 over 1 ms in every round (direct, proxied): {rounds:?}");
}

/// CI's hosted runners aren't the reference hardware: `MUZZLE_PERF_RELAX=N` multiplies the
/// budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax(d: Duration) -> Duration {
    d * std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u32)
}
