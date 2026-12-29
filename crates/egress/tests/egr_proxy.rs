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
use egress::observe::{Ended, Flow, MAX_RUN, ResponseObserver};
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
    serve_idle(tls, reply, None)
}

/// Like `serve`, but a connection that sends no request for `idle` is closed, as servers close
/// idle keep-alive connections.
fn serve_idle(
    tls: Option<Arc<rustls::ServerConfig>>,
    reply: &'static [u8],
    idle: Option<Duration>,
) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { return };
            s2.accepts.fetch_add(1, Ordering::SeqCst);
            // The idle clock starts once the connection is ready, not during the handshake.
            let handle = c.try_clone().unwrap();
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
                handle.set_read_timeout(idle).unwrap();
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
    /// A handle on each socket handed to the proxy, to read its options.
    streams: Mutex<Vec<TcpStream>>,
}

impl Dialer for Dial {
    fn dial(&self, a: SocketAddr) -> std::io::Result<TcpStream> {
        self.dialed.lock().unwrap().push(a);
        let to = self.map.lock().unwrap().get(&a).copied();
        match to {
            Some(to) => {
                let s = TcpStream::connect(to)?;
                self.streams.lock().unwrap().push(s.try_clone()?);
                Ok(s)
            }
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
    /// How long a request decision takes (a prompt the developer answers late).
    req_delay: Mutex<Duration>,
    /// Offer a response observer with each request decision (EGR-RESP).
    observe: Mutex<Option<ObsCfg>>,
    /// CRED's scrubber for intercepted responses: replace `.0` with `.1`.
    scrub: Mutex<Option<(String, String)>>,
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
            req_delay: Mutex::new(Duration::ZERO),
            observe: Mutex::new(None),
            scrub: Mutex::new(None),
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
        let d = *self.req_delay.lock().unwrap();
        std::thread::sleep(d);
        self.req_verdict.lock().unwrap().clone()
    }
    fn request_observed(
        &self,
        req: &mut Request,
        t: Transport,
    ) -> (Verdict, Option<Box<dyn ResponseObserver>>) {
        let v = self.request(req, t);
        let o = self
            .observe
            .lock()
            .unwrap()
            .clone()
            .map(|cfg| Box::new(TestObs { cfg, bodies: 0 }) as Box<dyn ResponseObserver>);
        (v, o)
    }
    fn scrubber(&self, _: &str) -> Option<egress::proxy::Scrubber> {
        let (from, to) = self.scrub.lock().unwrap().clone()?;
        Some(Box::new(move |b: &[u8]| {
            String::from_utf8_lossy(b).replace(&from, &to).into_bytes()
        }))
    }
}

// ---------------------------------------------------------------------------------------------
// A response observer that logs what it is given (EGR-RESP).

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Head(u16, Vec<(String, Vec<u8>)>),
    Body(Vec<u8>),
    End(Ended),
}

#[derive(Clone)]
struct ObsCfg {
    log: Arc<Mutex<Vec<Call>>>,
    limit: usize,
    /// Say Done after this many body calls.
    done_after: Option<usize>,
    panic_on_body: bool,
    /// Block the first body call until released.
    hold: Option<Arc<(Mutex<bool>, std::sync::Condvar)>>,
}

impl ObsCfg {
    fn new(limit: usize) -> ObsCfg {
        ObsCfg {
            log: Arc::default(),
            limit,
            done_after: None,
            panic_on_body: false,
            hold: None,
        }
    }
    fn calls(&self) -> Vec<Call> {
        self.log.lock().unwrap().clone()
    }
    fn heads(&self) -> Vec<u16> {
        self.calls()
            .iter()
            .filter_map(|c| match c {
                Call::Head(s, _) => Some(*s),
                _ => None,
            })
            .collect()
    }
    fn runs(&self) -> Vec<Vec<u8>> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Body(b) => Some(b),
                _ => None,
            })
            .collect()
    }
    fn body(&self) -> Vec<u8> {
        self.runs().concat()
    }
    /// The ends seen, once there is one: the client can have the last bytes before the proxy
    /// reads the end of the upstream's framing and tells the observer.
    fn ended(&self) -> Vec<Ended> {
        let t0 = std::time::Instant::now();
        while self.ends().is_empty() && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.ends()
    }

    fn ends(&self) -> Vec<Ended> {
        self.calls()
            .iter()
            .filter_map(|c| match c {
                Call::End(e) => Some(*e),
                _ => None,
            })
            .collect()
    }
}

struct TestObs {
    cfg: ObsCfg,
    bodies: usize,
}

impl ResponseObserver for TestObs {
    fn limit(&self) -> usize {
        self.cfg.limit
    }
    fn head(&mut self, status: u16, headers: &[(String, Vec<u8>)]) -> Flow {
        self.cfg
            .log
            .lock()
            .unwrap()
            .push(Call::Head(status, headers.to_vec()));
        Flow::More
    }
    fn body(&mut self, decoded: &[u8]) -> Flow {
        if self.cfg.panic_on_body {
            panic!("observer bug");
        }
        if self.bodies == 0
            && let Some(h) = &self.cfg.hold
        {
            let (m, cv) = &**h;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }
        self.bodies += 1;
        self.cfg
            .log
            .lock()
            .unwrap()
            .push(Call::Body(decoded.to_vec()));
        if self.cfg.done_after.is_some_and(|n| self.bodies >= n) {
            Flow::Done
        } else {
            Flow::More
        }
    }
    fn end(&mut self, how: Ended) {
        self.cfg.log.lock().unwrap().push(Call::End(how));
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

// ---------------------------------------------------------------------------------------------
// Dead upstreams and held requests

/// (keepalive on, idle s, interval s, probes) of a socket.
fn keepalive(s: &TcpStream) -> (bool, i32, i32, i32) {
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    let get = |level: libc::c_int, name: libc::c_int| {
        let mut v: libc::c_int = 0;
        let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: v and l are valid for the call.
        let r = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut v as *mut _ as *mut libc::c_void,
                &mut l,
            )
        };
        assert_eq!(r, 0);
        v
    };
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(target_os = "linux")]
    let idle = libc::TCP_KEEPIDLE;
    (
        get(libc::SOL_SOCKET, libc::SO_KEEPALIVE) != 0,
        get(libc::IPPROTO_TCP, idle),
        get(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
        get(libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
    )
}

// @spec EGR-DST-007
#[test]
fn dst_007_upstream_sockets_have_keepalive() {
    let e = start(Opts::default());
    // Intercepted HTTPS.
    let _s = e.https_upstream("203.0.113.1", &["api.example.com"], &[b"http/1.1"]);
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    write!(t, "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    assert_eq!(read_response(&mut t).0, 200);
    // Plain forwarded HTTP.
    let (a, _) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_response(&mut c).0, 200);
    // A tunnel (no credential, not inspected): the client's TLS goes to the upstream as is.
    let _t = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[b"http/1.1"]);
    let (st, c) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "tunnel.example.com", &[b"http/1.1"]);
    let _ = write!(t, "GET / HTTP/1.1\r\nHost: tunnel.example.com\r\n\r\n");
    let _ = t.flush();
    until("three upstream sockets", || {
        e.dial.streams.lock().unwrap().len() >= 3
    });
    for s in e.dial.streams.lock().unwrap().iter() {
        assert_eq!(keepalive(s), (true, 30, 10, 3), "{:?}", s.peer_addr());
    }
}

/// An intercepted `GET` to api.example.com; returns the status and body.
fn intercepted_get(e: &Env) -> (u16, String, Vec<u8>) {
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(t, "GET /merge HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    read_response(&mut t)
}

// @spec EGR-DST-008
#[test]
fn dst_008_held_request_reconnects_once_when_upstream_closed() {
    let e = start(Opts::default());
    // The server drops a connection idle for 300 ms; the decision takes 1.5 s.
    let (a, seen) = serve_idle(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        OK,
        Some(Duration::from_millis(300)),
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.req_delay.lock().unwrap() = Duration::from_millis(1500);
    let (st, _, body) = intercepted_get(&e);
    assert_eq!((st, body.as_slice()), (200, b"ok".as_slice()));
    // One request, on a second connection.
    assert_eq!(seen.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(seen.heads.lock().unwrap().len(), 1);
    assert!(seen.heads.lock().unwrap()[0].starts_with("GET /merge "));
    // Same destination: both dials went to the checked address.
    let ip: IpAddr = "203.0.113.1".parse().unwrap();
    assert!(e.dial.dialed.lock().unwrap().iter().all(|d| d.ip() == ip));
}

// @spec EGR-DST-008
#[test]
fn dst_008_failed_reconnect_is_upstream_closed() {
    let e = start(Opts::default());
    let (a, seen) = serve_idle(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        OK,
        Some(Duration::from_millis(300)),
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.req_delay.lock().unwrap() = Duration::from_millis(1500);
    // The address stops answering while the request is held.
    let d = e.dial.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(800));
        d.map.lock().unwrap().clear();
    });
    let (st, head, _) = intercepted_get(&e);
    assert_eq!(st, 502);
    assert!(head.contains("X-Muzzle-Denied: upstream_closed"), "{head}");
    assert_eq!(seen.heads.lock().unwrap().len(), 0);
    // One reconnect attempt, not more.
    assert_eq!(e.dial.dialed.lock().unwrap().len(), 2);
}

// @spec EGR-DST-008
#[test]
fn dst_008_no_reconnect_without_a_hold_or_with_a_live_upstream() {
    // A held request whose upstream is still open uses it.
    let e = start(Opts::default());
    let s = e.https_upstream("203.0.113.1", &["api.example.com"], &[b"http/1.1"]);
    *e.hooks.req_delay.lock().unwrap() = Duration::from_millis(300);
    assert_eq!(intercepted_get(&e).0, 200);
    assert_eq!(s.accepts.load(Ordering::SeqCst), 1);
}

/// A plain upstream that runs `f` on each accepted connection.
fn serve_raw(f: fn(TcpStream)) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { return };
            s2.accepts.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || f(c));
        }
    });
    (addr, seen)
}

// @spec EGR-DST-009
#[test]
fn dst_009_http1_upstream_failure_reaches_the_client() {
    let e = start(Opts::default());
    // The upstream reads the request and dies without answering: 502, and no second attempt
    // (the request was sent).
    let (a, seen) = serve_raw(|c| {
        let mut r = BufReader::new(c.try_clone().unwrap());
        let _ = read_req(&mut r);
        let _ = c.shutdown(std::net::Shutdown::Both);
    });
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "POST http://plain.example.com/x HTTP/1.1\r\nHost: plain.example.com\r\nContent-Length: 2\r\nProxy-Authorization: {}\r\n\r\nhi", auth(TOKEN)).unwrap();
    let (st, head) = read_status(&mut c);
    assert_eq!(st, 502, "{head}");
    assert!(head.contains("X-Muzzle-Denied: upstream_closed"), "{head}");
    assert_eq!(seen.accepts.load(Ordering::SeqCst), 1);
    assert!(e.hooks.has_reason("upstream_closed"));

    // The upstream dies after the response head: the client connection is closed, not padded.
    let (a, _) = serve_raw(|mut c| {
        let mut r = BufReader::new(c.try_clone().unwrap());
        let _ = read_req(&mut r);
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc");
        let _ = c.shutdown(std::net::Shutdown::Both);
    });
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/y HTTP/1.1\r\nHost: plain.example.com\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    let (st, _) = read_status(&mut c);
    assert_eq!(st, 200);
    let mut rest = vec![];
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = c.read_to_end(&mut rest);
    assert_eq!(rest, b"abc", "the cut body, then EOF");
}

// ---------------------------------------------------------------------------------------------
// Response observers (EGR-RESP)

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn zlib(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn br(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        w.write_all(b).unwrap();
    }
    out
}

/// A response with `Content-Length`, optional `Content-Encoding`, and `body`.
fn reply(encoding: Option<&str>, body: &[u8]) -> &'static [u8] {
    let mut v = format!(
        "HTTP/1.1 200 OK\r\nX-Up: 1\r\nContent-Length: {}\r\n{}\r\n",
        body.len(),
        encoding
            .map(|e| format!("Content-Encoding: {e}\r\n"))
            .unwrap_or_default()
    )
    .into_bytes();
    v.extend_from_slice(body);
    Box::leak(v.into_boxed_slice())
}

/// Read a response framed by `Content-Length` or chunked; the body de-chunked.
fn read_any(c: &mut impl Read) -> (u16, String, Vec<u8>) {
    let (mut st, mut head) = read_status(c);
    // Interim responses reach the client; skip them.
    while (100..200).contains(&st) {
        (st, head) = read_status(c);
    }
    let lower = head.to_ascii_lowercase();
    if !lower.contains("transfer-encoding: chunked") {
        let len = lower
            .lines()
            .find_map(|l| {
                l.strip_prefix("content-length:")
                    .map(|v| v.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; len];
        c.read_exact(&mut body).unwrap();
        return (st, head, body);
    }
    let mut body = vec![];
    let mut byte = [0u8; 1];
    loop {
        let mut line = vec![];
        while !line.ends_with(b"\r\n") {
            c.read_exact(&mut byte).unwrap();
            line.push(byte[0]);
        }
        let n = usize::from_str_radix(
            String::from_utf8_lossy(&line)
                .trim()
                .split(';')
                .next()
                .unwrap(),
            16,
        )
        .unwrap();
        if n == 0 {
            let mut end = vec![];
            while !end.ends_with(b"\r\n") {
                c.read_exact(&mut byte).unwrap();
                end.push(byte[0]);
            }
            return (st, head, body);
        }
        let mut chunk = vec![0; n + 2];
        c.read_exact(&mut chunk).unwrap();
        body.extend_from_slice(&chunk[..n]);
    }
}

/// Serve `r` on api.example.com, offer an observer with `cfg`, GET through the proxy.
fn observed(e: &Env, r: &'static [u8], cfg: &ObsCfg) -> (u16, String, Vec<u8>) {
    let (a, _) = serve(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        r,
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(t, "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    let r = read_any(&mut t);
    // The client can have the last bytes before the proxy reads the end of the upstream's
    // framing and tells the observer: wait for that, unless the observer said Done or was
    // never given the response.
    if cfg.done_after.is_none() && !cfg.heads().is_empty() {
        let t0 = std::time::Instant::now();
        while cfg.ends().is_empty() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    r
}

// @spec EGR-RESP-001, EGR-RESP-002
#[test]
fn resp_001_identity_body_passed_in_order() {
    let e = start(Opts::default());
    let cfg = ObsCfg::new(1 << 20);
    let (st, _, body) = observed(&e, reply(None, b"hello world"), &cfg);
    assert_eq!((st, body.as_slice()), (200, b"hello world".as_slice()));
    let calls = cfg.calls();
    // The head first, once, with the upstream's headers.
    match &calls[0] {
        Call::Head(200, h) => assert!(
            h.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-up") && v == b"1"),
            "{h:?}"
        ),
        c => panic!("first call {c:?}"),
    }
    assert_eq!(cfg.heads(), [200]);
    assert_eq!(cfg.body(), b"hello world");
    assert_eq!(cfg.ended(), [Ended::Complete]);
    assert_eq!(
        calls.last(),
        Some(&Call::End(Ended::Complete)),
        "end is last"
    );
}

// @spec EGR-RESP-001
#[test]
fn resp_001_chunked_body_dechunked() {
    let e = start(Opts::default());
    let cfg = ObsCfg::new(1 << 20);
    let r: &'static [u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (st, _, body) = observed(&e, r, &cfg);
    assert_eq!((st, body.as_slice()), (200, b"hello world".as_slice()));
    assert_eq!(cfg.body(), b"hello world");
    assert_eq!(cfg.ended(), [Ended::Complete]);
}

// @spec EGR-RESP-001
#[test]
fn resp_001_decoded_for_the_observer_forwarded_as_sent() {
    let plain: Vec<u8> = (0..50_000u32)
        .flat_map(|i| format!("line {i}\n").into_bytes())
        .collect();
    for (name, enc) in [
        ("gzip", gzip(&plain)),
        ("deflate", zlib(&plain)),
        ("br", br(&plain)),
    ] {
        let e = start(Opts::default());
        let cfg = ObsCfg::new(1 << 22);
        let (st, head, body) = observed(&e, reply(Some(name), &enc), &cfg);
        assert_eq!(st, 200, "{name}");
        // The client gets exactly what the upstream sent (no scrubber here).
        assert_eq!(body, enc, "{name}: forwarded unchanged");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-encoding: {name}")),
            "{name}: {head}"
        );
        // The observer gets the decoded body.
        assert_eq!(cfg.body(), plain, "{name}: decoded for the observer");
        assert_eq!(cfg.ended(), [Ended::Complete], "{name}");
    }
}

// @spec EGR-RESP-001
#[test]
fn resp_001_observer_sees_bytes_before_the_scrubber() {
    let e = start(Opts::default());
    *e.hooks.scrub.lock().unwrap() = Some(("SECRET".into(), "******".into()));
    let cfg = ObsCfg::new(1 << 20);
    let (st, _, body) = observed(&e, reply(None, b"a SECRET b"), &cfg);
    assert_eq!(st, 200);
    assert_eq!(body, b"a ****** b", "the client gets the scrubbed body");
    assert_eq!(
        cfg.body(),
        b"a SECRET b",
        "the observer reads the host's answer"
    );
}

// @spec EGR-RESP-001
#[test]
fn resp_001_observed_before_the_client_gets_the_bytes() {
    let e = start(Opts::default());
    let hold = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let mut cfg = ObsCfg::new(1 << 20);
    cfg.hold = Some(hold.clone());
    let (a, _) = serve(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        reply(None, b"payload"),
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    write!(t, "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (st, head) = read_status(&mut t);
    assert_eq!(st, 200, "{head}");
    // The observer holds its first run: no body byte reaches the client meanwhile.
    t.sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut b = [0u8; 16];
    assert!(
        t.read(&mut b).is_err(),
        "no body before the observer has read it"
    );
    *hold.0.lock().unwrap() = true;
    hold.1.notify_all();
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut body = vec![0; 7];
    t.read_exact(&mut body).unwrap();
    assert_eq!(body, b"payload");
}

// @spec EGR-RESP-001
#[test]
fn resp_001_no_observer_calls_for_a_denied_request() {
    let e = start(Opts::default());
    *e.hooks.req_verdict.lock().unwrap() = Verdict::Deny {
        reason: "gate_rule".into(),
        body: "no".into(),
    };
    let cfg = ObsCfg::new(1 << 20);
    let (st, _, _) = observed(&e, reply(None, b"never"), &cfg);
    assert_eq!(st, 403);
    assert_eq!(
        cfg.calls(),
        [],
        "a request muzzle answered itself isn't observed"
    );
}

// @spec EGR-RESP-002
#[test]
fn resp_002_short_body_is_cut_off() {
    let e = start(Opts::default());
    let cfg = ObsCfg::new(1 << 20);
    let (a, _) = serve_tls_raw(&e, |mut io| {
        let mut r = BufReader::new(Rw(&mut *io as *mut dyn ReadWrite));
        let _ = read_req(&mut r);
        let _ = io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc");
        let _ = io.flush();
    });
    e.route("203.0.113.1", 443, a);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(t, "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    let (st, _) = read_status(&mut t);
    assert_eq!(st, 200);
    let mut rest = vec![];
    let _ = t.read_to_end(&mut rest);
    assert_eq!(rest, b"abc");
    until("the observer is told", || !cfg.ends().is_empty());
    assert_eq!(cfg.body(), b"abc");
    assert_eq!(cfg.ended(), [Ended::CutOff]);
}

/// A TLS upstream for api.example.com that runs `f` on each connection after the handshake.
fn serve_tls_raw(e: &Env, f: fn(Box<dyn ReadWrite>)) -> (SocketAddr, Arc<Seen>) {
    let cfg = e.up_ca.server(&["api.example.com"], &[b"http/1.1"]);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(c) = c else { return };
            s2.accepts.fetch_add(1, Ordering::SeqCst);
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let mut conn =
                    rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), c);
                if conn.conn.complete_io(&mut conn.sock).is_err() {
                    return;
                }
                f(Box::new(conn));
            });
        }
    });
    (addr, seen)
}

// @spec EGR-RESP-002
#[test]
fn resp_002_corrupt_encoding_cuts_off_the_observer_only() {
    let e = start(Opts::default());
    let cfg = ObsCfg::new(1 << 20);
    let junk = b"this is not gzip at all, not even close".to_vec();
    let (st, _, body) = observed(&e, reply(Some("gzip"), &junk), &cfg);
    assert_eq!(st, 200);
    assert_eq!(body, junk, "the response is forwarded as sent");
    assert_eq!(cfg.ended(), [Ended::CutOff]);
    assert!(
        cfg.calls()
            .iter()
            .rev()
            .skip(1)
            .all(|c| !matches!(c, Call::End(_)))
    );
}

// @spec EGR-RESP-002
#[test]
fn resp_002_panicking_observer_leaves_the_response_intact() {
    let e = start(Opts::default());
    let mut cfg = ObsCfg::new(1 << 20);
    cfg.panic_on_body = true;
    let (a, _) = serve(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        reply(None, b"still here"),
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // Two requests on the connection: the panic affects neither response.
    for _ in 0..2 {
        write!(t, "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
        let (st, _, body) = read_any(&mut t);
        assert_eq!((st, body.as_slice()), (200, b"still here".as_slice()));
    }
    assert_eq!(
        cfg.ends(),
        [],
        "nothing more is passed to an observer that panicked"
    );
}

// @spec EGR-RESP-003
#[test]
fn resp_003_interim_responses_not_passed() {
    let e = start(Opts::default());
    let cfg = ObsCfg::new(1 << 20);
    let r: &'static [u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (st, _, body) = observed(&e, r, &cfg);
    assert_eq!((st, body.as_slice()), (200, b"ok".as_slice()));
    assert_eq!(cfg.heads(), [200]);
}

// @spec EGR-RESP-003
#[test]
fn resp_003_redialed_request_observed_once() {
    let e = start(Opts::default());
    let (a, seen) = serve_idle(
        Some(e.up_ca.server(&["api.example.com"], &[b"http/1.1"])),
        OK,
        Some(Duration::from_millis(300)),
    );
    e.route("203.0.113.1", 443, a);
    *e.hooks.req_delay.lock().unwrap() = Duration::from_millis(1500);
    let cfg = ObsCfg::new(1 << 20);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, _, body) = intercepted_get(&e);
    assert_eq!((st, body.as_slice()), (200, b"ok".as_slice()));
    assert_eq!(
        seen.accepts.load(Ordering::SeqCst),
        2,
        "the request was redialed"
    );
    assert_eq!(cfg.heads(), [200]);
    assert_eq!(cfg.body(), b"ok");
    assert_eq!(cfg.ended(), [Ended::Complete]);
}

// @spec EGR-RESP-004
#[test]
fn resp_004_runs_are_bounded() {
    assert_eq!(MAX_RUN, 64 * 1024);
    let e = start(Opts::default());
    let plain: Vec<u8> = (0..2_000_000u32).map(|i| (i % 251) as u8).collect();
    let cfg = ObsCfg::new(1 << 22);
    let (st, _, body) = observed(&e, reply(None, &plain), &cfg);
    assert_eq!(st, 200);
    assert_eq!(body, plain);
    assert!(
        cfg.runs()
            .iter()
            .all(|r| !r.is_empty() && r.len() <= MAX_RUN)
    );
    assert_eq!(cfg.body(), plain);
    assert_eq!(cfg.ended(), [Ended::Complete]);
}

// @spec EGR-RESP-004
#[test]
fn resp_004_decompression_bomb_cut_off_at_the_limit() {
    let e = start(Opts::default());
    // 64 MiB of zeros: about 64 KiB compressed.
    let bomb = gzip(&vec![0u8; 64 << 20]);
    assert!(bomb.len() < 200 * 1024, "{}", bomb.len());
    let limit = 1 << 20;
    let cfg = ObsCfg::new(limit);
    let (st, _, body) = observed(&e, reply(Some("gzip"), &bomb), &cfg);
    assert_eq!(st, 200);
    assert_eq!(body, bomb, "forwarded as sent, whole");
    let runs = cfg.runs();
    assert!(
        runs.iter().all(|r| r.len() <= MAX_RUN),
        "every run at most 64 KiB"
    );
    assert!(
        cfg.body().len() <= limit,
        "never past the limit: {}",
        cfg.body().len()
    );
    assert_eq!(cfg.ended(), [Ended::CutOff]);
}

// @spec EGR-RESP-004
#[test]
fn resp_004_done_stops_the_feed() {
    let e = start(Opts::default());
    let plain: Vec<u8> = (0..600_000u32).map(|i| (i % 7) as u8).collect();
    for (enc, wire) in [(None, plain.clone()), (Some("gzip"), gzip(&plain))] {
        let mut cfg = ObsCfg::new(1 << 22);
        cfg.done_after = Some(1);
        let (st, _, body) = observed(&e, reply(enc, &wire), &cfg);
        assert_eq!(st, 200);
        assert_eq!(
            body, wire,
            "{enc:?}: the whole response still reaches the client"
        );
        assert_eq!(cfg.runs().len(), 1, "{enc:?}: nothing after Done");
        assert_eq!(cfg.ends(), [], "{enc:?}: no end after Done");
    }
}

// ---------------------------------------------------------------------------------------------
// Proxy credentials (EGR-AUTH-002, EGR-AUTH-006)

/// The proxy closed the connection: end of stream, not a read timeout.
fn eof(c: &mut TcpStream) -> bool {
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut b = [0u8; 64];
    match c.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

fn basic(user_pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(user_pass)
    )
}

// @spec EGR-AUTH-002
#[test]
fn auth_002_challenge_recorded_not_as_a_denial() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(
        c,
        "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\n\r\n"
    )
    .unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    until("the challenge is recorded", || {
        e.hooks.net_requests().iter().any(|d| {
            d.get("decision").and_then(|v| v.as_str()) == Some("challenge")
                && format!("{d:?}").contains("proxy_auth_required")
        })
    });
    assert!(
        e.hooks
            .net_requests()
            .iter()
            .all(|d| d.get("decision").and_then(|v| v.as_str()) != Some("deny")),
        "a challenge isn't a denial"
    );
}

// @spec EGR-AUTH-006
#[test]
fn auth_006_token_in_authorization_on_connect() {
    let e = start(Opts::default());
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(
        read_status(&mut c).0,
        200,
        "Maven 3.9.11's header is accepted"
    );
    // Proxy-Authorization wins when both are present.
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\nAuthorization: {}\r\n\r\n", auth(TOKEN), auth("wrong")).unwrap();
    assert_eq!(read_status(&mut c).0, 200);
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\nAuthorization: {}\r\n\r\n", auth("wrong"), auth(TOKEN)).unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    assert!(eof(&mut c));
}

// @spec EGR-AUTH-006, EGR-AUTH-003
#[test]
fn auth_006_wrong_token_in_authorization_is_a_failure() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: {}\r\n\r\n", auth("wrong")).unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    assert!(eof(&mut c), "closed, like a wrong Proxy-Authorization");
    assert!(e.hooks.has_reason("client_unauthenticated"));
    assert!(!format!("{:?}", e.hooks.events.lock().unwrap()).contains(TOKEN));
}

// @spec EGR-AUTH-006, EGR-AUTH-004
#[test]
fn auth_006_wrong_tokens_count_toward_the_failure_limit() {
    let e = start(Opts::default());
    let t0 = Instant::now();
    let mut statuses = vec![];
    for _ in 0..25 {
        let mut c = e.client();
        write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: {}\r\n\r\n", auth("guess")).unwrap();
        statuses.push(read_status(&mut c).0);
    }
    assert!(
        t0.elapsed() < Duration::from_millis(900),
        "within one second: {:?}",
        t0.elapsed()
    );
    assert_eq!(&statuses[..20], &[407; 20]);
    assert_eq!(
        &statuses[20..],
        &[0; 5],
        "past 20 failures: closed without a response"
    );
}

// @spec EGR-AUTH-006
#[test]
fn auth_006_other_authorization_values_are_challenged() {
    let e = start(Opts::default());
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    for v in [
        basic(&format!("someone:{TOKEN}")),
        basic("muzzle"),
        "Bearer abc".to_string(),
        "Basic !!!notbase64".to_string(),
        "Basic".to_string(),
    ] {
        let mut c = e.client();
        write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: {v}\r\n\r\n").unwrap();
        let (st, head) = read_status(&mut c);
        assert_eq!(st, 407, "{v}");
        assert!(
            head.contains("Proxy-Authenticate: Basic realm=\"muzzle\""),
            "{v}: {head}"
        );
        // Kept open: the retry with proxy credentials works on the same connection.
        write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
        assert_eq!(read_status(&mut c).0, 200, "{v}: retry");
    }
    assert!(
        !e.hooks.has_reason("client_unauthenticated"),
        "none of these is a guess"
    );
}

// @spec EGR-AUTH-006
#[test]
fn auth_006_forward_requests_authorization_is_the_origins() {
    let e = start(Opts::default());
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    write!(c, "GET http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\nAuthorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    let (st, head) = read_status(&mut c);
    assert_eq!(st, 407, "{head}");
    assert_eq!(seen.heads.lock().unwrap().len(), 0, "nothing forwarded");
}

// @spec EGR-RESP-002
#[test]
fn resp_002_client_gone_is_cut_off() {
    let e = start(Opts::default());
    // The upstream sends part of a long body, waits, then the rest.
    let (a, _) = serve_tls_raw(&e, |mut io| {
        let mut r = BufReader::new(Rw(&mut *io as *mut dyn ReadWrite));
        let _ = read_req(&mut r);
        let _ = io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\nfirst");
        let _ = io.flush();
        std::thread::sleep(Duration::from_millis(1500));
        let _ = io.write_all(&vec![b'x'; 199_995]);
        let _ = io.flush();
    });
    e.route("203.0.113.1", 443, a);
    let cfg = ObsCfg::new(1 << 20);
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[b"http/1.1"]);
    t.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(t, "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n").unwrap();
    assert_eq!(read_status(&mut t).0, 200);
    let mut b = [0u8; 5];
    t.read_exact(&mut b).unwrap();
    // The client goes away mid-body.
    let _ = t.sock.shutdown(Shutdown::Both);
    drop(t);
    until("the observer is told", || !cfg.ends().is_empty());
    assert_eq!(cfg.ended(), [Ended::CutOff]);
}

// ---------------------------------------------------------------------------------------------
// Peer attribution (EGR-AUTH-007, EGR-AUTH-008)

/// A platform that answers the peer question with `yes`, counting the questions.
struct PeerLoop {
    yes: bool,
    asked: Mutex<Vec<(SocketAddr, SocketAddr)>>,
}

impl PeerLoop {
    fn new(yes: bool) -> Arc<PeerLoop> {
        Arc::new(PeerLoop {
            yes,
            asked: Mutex::default(),
        })
    }
    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl Loopback for PeerLoop {
    fn listed(&self, _: u16) -> bool {
        false
    }
    fn session_listened(&self, _: u16) -> bool {
        false
    }
    fn peer_in_session(&self, peer: SocketAddr, proxy: SocketAddr) -> bool {
        self.asked.lock().unwrap().push((peer, proxy));
        self.yes
    }
}

fn peer_env(yes: bool) -> (Env, Arc<PeerLoop>) {
    let l = PeerLoop::new(yes);
    let e = start(Opts {
        loopback: Some(l.clone()),
        ..Opts::default()
    });
    (e, l)
}

fn decision(d: &serde_json::Map<String, serde_json::Value>) -> &str {
    d.get("decision").and_then(|v| v.as_str()).unwrap_or("")
}

fn field<'a>(d: &'a serde_json::Map<String, serde_json::Value>, k: &str) -> Option<&'a str> {
    d.get(k).and_then(|v| v.as_str())
}

const NOCREDS_CONNECT: &str =
    "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\n\r\n";

// A client sending no credentials whose connection the platform attributes to the session is
// served; the platform is asked with the client's address and the proxy's.
// @spec EGR-AUTH-007
#[test]
fn auth_007_attributed_peer_served_without_credentials() {
    let (e, l) = peer_env(true);
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let mut c = e.client();
    let me = c.local_addr().unwrap();
    write!(c, "{NOCREDS_CONNECT}").unwrap();
    assert_eq!(read_status(&mut c).0, 200);
    assert_eq!(
        *l.asked.lock().unwrap(),
        [(me, e.proxy.addr())],
        "asked once, about this connection"
    );
    until("the CONNECT is recorded", || {
        e.hooks
            .net_requests()
            .iter()
            .any(|d| field(d, "method") == Some("CONNECT") && decision(d) == "allow")
    });
    let r = e.hooks.net_requests();
    let rec = r
        .iter()
        .find(|d| field(d, "method") == Some("CONNECT") && decision(d) == "allow")
        .unwrap();
    assert_eq!(field(rec, "client"), Some("peer"), "{rec:?}");
    assert!(
        r.iter().all(|d| decision(d) != "challenge"),
        "no challenge: {r:?}"
    );
}

// The answer holds for the connection: later credential-less requests on it are served
// without asking again, and each record says so.
// @spec EGR-AUTH-007
#[test]
fn auth_007_answer_held_for_the_connection() {
    let (e, l) = peer_env(true);
    let (a, seen) = serve(None, OK);
    e.route("203.0.113.3", 80, a);
    let mut c = e.client();
    for i in 0..3 {
        write!(
            c,
            "GET http://plain.example.com/{i} HTTP/1.1\r\nHost: plain.example.com\r\n\r\n"
        )
        .unwrap();
        let (st, head) = read_status(&mut c);
        assert_eq!(st, 200, "request {i}: {head}");
        let mut b = [0u8; 2];
        c.read_exact(&mut b).unwrap();
    }
    assert_eq!(l.asked(), 1, "one lookup per connection");
    assert!(!seen.heads.lock().unwrap().is_empty());
    until("three forward requests recorded", || {
        e.hooks
            .net_requests()
            .iter()
            .filter(|d| field(d, "method") == Some("GET") && decision(d) == "allow")
            .count()
            == 3
    });
    for d in e
        .hooks
        .net_requests()
        .iter()
        .filter(|d| field(d, "method") == Some("GET"))
    {
        assert_eq!(field(d, "client"), Some("peer"), "{d:?}");
    }
}

// Not attributed: the challenge, recorded with the destination; the token on the same
// connection still works, and that request isn't marked as a peer's.
// @spec EGR-AUTH-007, EGR-AUTH-002
#[test]
fn auth_007_not_attributed_is_challenged_and_token_still_works() {
    let (e, l) = peer_env(false);
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let mut c = e.client();
    write!(c, "{NOCREDS_CONNECT}").unwrap();
    let (st, head) = read_status(&mut c);
    assert_eq!(st, 407);
    assert!(
        head.contains("Proxy-Authenticate: Basic realm=\"muzzle\""),
        "{head}"
    );
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth(TOKEN)).unwrap();
    assert_eq!(read_status(&mut c).0, 200, "retry with the token");
    assert_eq!(l.asked(), 1, "the token request isn't looked up");
    until("both recorded", || {
        e.hooks
            .net_requests()
            .iter()
            .any(|d| field(d, "method") == Some("CONNECT") && decision(d) == "allow")
    });
    let r = e.hooks.net_requests();
    let ok = r
        .iter()
        .find(|d| field(d, "method") == Some("CONNECT") && decision(d) == "allow")
        .unwrap();
    assert_eq!(
        field(ok, "client"),
        None,
        "authenticated by the token: {ok:?}"
    );
}

// Credentials present, valid or not, are never looked up; wrong ones still fail even when
// the platform would have said yes.
// @spec EGR-AUTH-007
#[test]
fn auth_007_present_credentials_are_never_looked_up() {
    let (e, l) = peer_env(true);
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let (st, _) = e.connect("tunnel.example.com:443");
    assert_eq!(st, 200);
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nProxy-Authorization: {}\r\n\r\n", auth("wrong")).unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    assert!(eof(&mut c), "a wrong token closes the connection");
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: {}\r\n\r\n", auth("wrong")).unwrap();
    assert_eq!(read_status(&mut c).0, 407, "Maven's header, wrong token");
    assert_eq!(l.asked(), 0);
    assert!(e.hooks.has_reason("client_unauthenticated"));
}

// Authorization holding someone else's credentials is no proxy credentials: looked up.
// @spec EGR-AUTH-007, EGR-AUTH-006
#[test]
fn auth_007_other_authorization_is_looked_up() {
    let (e, l) = peer_env(true);
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let mut c = e.client();
    write!(c, "CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\nAuthorization: Bearer abc\r\n\r\n").unwrap();
    assert_eq!(read_status(&mut c).0, 200);
    assert_eq!(l.asked(), 1);
}

/// Every port is published: the Linux connect supervisor let these connections through.
struct AllPublished;
impl PeerPorts for AllPublished {
    fn is_published(&self, _: u16) -> bool {
        true
    }
}

// Linux: a connection that passed the published-peer-port check is the session's; the
// platform lookup isn't asked.
// @spec EGR-AUTH-007, EGR-AUTH-005
#[test]
fn auth_007_linux_published_peer_is_the_sessions() {
    let l = PeerLoop::new(false);
    let e = start(Opts {
        peer_ports: Some(Arc::new(AllPublished)),
        loopback: Some(l.clone()),
        ..Opts::default()
    });
    let _up = e.https_upstream("203.0.113.2", &["tunnel.example.com"], &[]);
    let mut c = e.client();
    write!(c, "{NOCREDS_CONNECT}").unwrap();
    assert_eq!(read_status(&mut c).0, 200);
    assert_eq!(l.asked(), 0, "Linux doesn't ask the lookup");
    until("recorded as a peer's", || {
        e.hooks
            .net_requests()
            .iter()
            .any(|d| field(d, "method") == Some("CONNECT") && field(d, "client") == Some("peer"))
    });
}

// Lookups answering no count toward the failure limit; past it, credential-less connections
// are closed without a response and without a lookup.
// @spec EGR-AUTH-008, EGR-AUTH-004
#[test]
fn auth_008_failed_lookups_count_toward_the_limit() {
    let (e, l) = peer_env(false);
    let t0 = Instant::now();
    let mut statuses = vec![];
    for _ in 0..25 {
        let mut c = e.client();
        write!(c, "{NOCREDS_CONNECT}").unwrap();
        statuses.push(read_status(&mut c).0);
    }
    assert!(
        t0.elapsed() < Duration::from_millis(900),
        "within one second: {:?}",
        t0.elapsed()
    );
    assert_eq!(&statuses[..20], &[407; 20]);
    assert_eq!(
        &statuses[20..],
        &[0; 5],
        "past 20: closed without a response"
    );
    assert_eq!(l.asked(), 20, "no lookup once the limit is reached");
}

// A connection's no is reused for its later requests and counted once: many challenges on
// one connection don't trip the limit for the next one.
// @spec EGR-AUTH-008
#[test]
fn auth_008_reused_answer_is_not_counted_again() {
    let (e, l) = peer_env(false);
    let mut c = e.client();
    for i in 0..25 {
        write!(c, "{NOCREDS_CONNECT}").unwrap();
        assert_eq!(read_status(&mut c).0, 407, "challenge {i}");
    }
    assert_eq!(l.asked(), 1);
    let mut c2 = e.client();
    write!(c2, "{NOCREDS_CONNECT}").unwrap();
    assert_eq!(
        read_status(&mut c2).0,
        407,
        "still answered: the limit isn't reached"
    );
    assert_eq!(l.asked(), 2);
}

// The challenge record names where the request was going.
// @spec EGR-AUTH-002
#[test]
fn auth_002_challenge_record_carries_the_destination() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(c, "{NOCREDS_CONNECT}").unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    write!(
        c,
        "GET http://plain.example.com/x?q=1 HTTP/1.1\r\nHost: plain.example.com\r\n\r\n"
    )
    .unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    // A target that doesn't parse: the challenge, recorded without a destination.
    write!(c, "CONNECT nohostport HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(read_status(&mut c).0, 407);
    until("three challenges", || {
        e.hooks
            .net_requests()
            .iter()
            .filter(|d| decision(d) == "challenge")
            .count()
            == 3
    });
    let ch: Vec<_> = e
        .hooks
        .net_requests()
        .into_iter()
        .filter(|d| decision(d) == "challenge")
        .collect();
    assert_eq!(
        field(&ch[0], "dest"),
        Some("tunnel.example.com:443"),
        "{:?}",
        ch[0]
    );
    assert_eq!(
        field(&ch[0], "host"),
        Some("tunnel.example.com"),
        "{:?}",
        ch[0]
    );
    assert_eq!(
        field(&ch[1], "dest"),
        Some("plain.example.com:80"),
        "{:?}",
        ch[1]
    );
    assert_eq!(
        field(&ch[1], "host"),
        Some("plain.example.com"),
        "{:?}",
        ch[1]
    );
    assert_eq!(field(&ch[1], "path"), Some("/x"), "{:?}", ch[1]);
    assert_eq!(
        ch[1].get("query_keys"),
        Some(&serde_json::json!(["q"])),
        "keys only, never values: {:?}",
        ch[1]
    );
    assert_eq!(field(&ch[2], "dest"), None, "{:?}", ch[2]);
    for d in &ch {
        assert_eq!(field(d, "reason"), Some("proxy_auth_required"));
    }
}

// ---------------------------------------------------------------------------------------------
// EGR-REQ-011: the shape of a denial body

const LINE: &str = "muzzle: blocked: \"q\" here\n";

/// The JSON shape of a denial line: both fields, the line without its newline.
fn as_json(line: &str) -> serde_json::Value {
    let l = line.trim_end_matches('\n');
    serde_json::json!({"message": l, "error": l})
}

fn parse(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body:?}"))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// A forward request to `host` with an optional Accept header, refused because the host isn't
/// allowed: (status, Content-Type, X-Muzzle-Denied, body).
fn denied_forward(host: &str, accept: Option<&str>) -> (u16, String, String, String) {
    let e = start(Opts::default());
    let mut c = e.client();
    let accept = accept
        .map(|a| format!("Accept: {a}\r\n"))
        .unwrap_or_default();
    write!(
        c,
        "GET http://{host}/x HTTP/1.1\r\nHost: {host}\r\n{accept}Proxy-Authorization: {}\r\n\r\n",
        auth(TOKEN)
    )
    .unwrap();
    let (st, head, body) = read_response(&mut c);
    (
        st,
        header_value(&head, "content-type")
            .unwrap_or("")
            .to_string(),
        header_value(&head, "x-muzzle-denied")
            .unwrap_or("")
            .to_string(),
        String::from_utf8(body).unwrap(),
    )
}

// A client that asks for JSON gets GitHub's and npm's error shape; everyone else the line.
// @spec EGR-REQ-011, EGR-REQ-008
#[test]
fn req_011_json_when_accept_names_json() {
    let (st, ct, reason, line) = denied_forward("other.example.com", None);
    assert_eq!(
        (st, ct.as_str(), reason.as_str()),
        (403, "text/plain; charset=utf-8", "not_allowlisted")
    );
    assert!(
        line.starts_with("muzzle: ") && line.ends_with('\n') && line.matches('\n').count() == 1,
        "{line:?}"
    );
    let json = [
        "application/json",
        "application/json; charset=utf-8",
        "application/vnd.github+json",
        "application/vnd.github.merge-info-preview+json, application/vnd.github.nebula-preview",
        "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*",
        "text/json",
        "application/problem+json;q=0.5",
        "APPLICATION/JSON",
        "Application/Vnd.GitHub+JSON",
    ];
    for a in json {
        let (st, ct, reason, body) = denied_forward("other.example.com", Some(a));
        assert_eq!(
            (st, ct.as_str(), reason.as_str()),
            (403, "application/json; charset=utf-8", "not_allowlisted"),
            "Accept: {a}"
        );
        assert_eq!(parse(&body), as_json(&line), "Accept: {a}");
    }
    for a in [
        Some("*/*"),
        Some("text/html, */*;q=0.8"),
        Some("application/jsonx"),
        Some("application/x-ndjson-stream"),
        Some("text/plain"),
    ] {
        assert_eq!(
            denied_forward("other.example.com", a),
            (
                403,
                "text/plain; charset=utf-8".to_string(),
                "not_allowlisted".to_string(),
                line.clone()
            ),
            "Accept: {a:?}"
        );
    }
}

// GitHub's API hosts get JSON whatever the client accepts (gh api sends */*); github.com
// itself doesn't.
// @spec EGR-REQ-011
#[test]
fn req_011_json_for_github_api_hosts() {
    // These hosts get JSON whatever Accept says, so the line is checked inside it.
    for host in ["api.github.com", "uploads.github.com"] {
        for a in [None, Some("*/*"), Some("text/plain")] {
            let (st, ct, reason, body) = denied_forward(host, a);
            assert_eq!(
                (st, ct.as_str(), reason.as_str()),
                (403, "application/json; charset=utf-8", "not_allowlisted"),
                "{host} {a:?}"
            );
            let v = parse(&body);
            let line = v["message"].as_str().unwrap_or_default();
            assert!(
                line.starts_with("muzzle: ") && line.contains(host) && !line.contains('\n'),
                "{host} {a:?}: {body}"
            );
            assert_eq!(v, as_json(line), "{host} {a:?}");
        }
    }
    let (_, ct, _, body) = denied_forward("github.com", Some("*/*"));
    assert_eq!(ct, "text/plain; charset=utf-8");
    assert!(body.starts_with("muzzle: "), "{body}");
}

// A refused CONNECT keeps the text body, even when it names a GitHub API host or sends Accept.
// @spec EGR-REQ-011
#[test]
fn req_011_connect_keeps_text() {
    let e = start(Opts::default());
    let mut c = e.client();
    write!(
        c,
        "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nAccept: application/json\r\nProxy-Authorization: {}\r\n\r\n",
        auth(TOKEN)
    )
    .unwrap();
    let (st, head, body) = read_response(&mut c);
    assert_eq!(st, 403);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("text/plain; charset=utf-8"),
        "{head}"
    );
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.starts_with("muzzle: ") && body.ends_with('\n'),
        "{body:?}"
    );
}

// An intercepted request denied by a gate rule takes the same shapes.
// @spec EGR-REQ-011
#[test]
fn req_011_intercepted_denial() {
    for (accept, json) in [("application/json", true), ("*/*", false)] {
        let e = start(Opts::default());
        *e.hooks.req_verdict.lock().unwrap() = Verdict::Deny {
            reason: "gate_denied:del".into(),
            body: LINE.into(),
        };
        let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
        let (st, c) = e.connect("api.example.com:443");
        assert_eq!(st, 200);
        let mut t = e.tls(c, "api.example.com", &[]);
        write!(
            t,
            "DELETE /repos/o/r HTTP/1.1\r\nHost: api.example.com\r\nAccept: {accept}\r\n\r\n"
        )
        .unwrap();
        let (st, head, body) = read_response(&mut t);
        let body = String::from_utf8(body).unwrap();
        assert_eq!(st, 403, "{accept}");
        assert_eq!(
            header_value(&head, "x-muzzle-denied"),
            Some("gate_denied:del")
        );
        if json {
            assert_eq!(
                header_value(&head, "content-type"),
                Some("application/json; charset=utf-8"),
                "{head}"
            );
            assert_eq!(parse(&body), as_json(LINE));
        } else {
            assert_eq!(
                header_value(&head, "content-type"),
                Some("text/plain; charset=utf-8"),
                "{head}"
            );
            assert_eq!(body, LINE);
        }
        assert!(up.heads.lock().unwrap().is_empty(), "never forwarded");
    }
}

// 421 refusals carry the same shapes.
// @spec EGR-REQ-011
#[test]
fn req_011_misdirected_json() {
    let e = start(Opts::default());
    let up = e.https_upstream("203.0.113.1", &["api.example.com"], &[]);
    let (st, c) = e.connect("api.example.com:443");
    assert_eq!(st, 200);
    let mut t = e.tls(c, "api.example.com", &[]);
    t.write_all(b"GET /x HTTP/1.1\r\nHost: other.example.com\r\nAccept: application/json\r\n\r\n")
        .unwrap();
    let (st, head, body) = read_response(&mut t);
    assert_eq!(st, 421);
    assert_eq!(
        header_value(&head, "x-muzzle-denied"),
        Some("host_mismatch")
    );
    assert_eq!(
        header_value(&head, "content-type"),
        Some("application/json; charset=utf-8"),
        "{head}"
    );
    assert_eq!(
        parse(&String::from_utf8(body).unwrap()),
        as_json("muzzle: this connection is for api.example.com:443")
    );
    let _ = up;
}
