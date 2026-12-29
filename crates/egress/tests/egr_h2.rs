//! EGR: HTTP/2 on intercepted connections, end to end against local HTTP/2 upstreams reached
//! through a fake dialer (as in `egr_proxy`, the proxy never sees a loopback destination).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use egress::auth::ProxyToken;
use egress::ca::Ca;
use egress::dns::{DnsConfig, Lookup};
use egress::observe::{Ended, Flow, MAX_RUN, ResponseObserver};
use egress::proxy::{Dialer, Listen, Proxy, ProxyConfig, ProxyHooks, Scrubber};
use egress::upstream::Upstream;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sandbox_core::audit::{Event, EventType};
use sandbox_core::gate::engine::{NetDescriptor, Verdict};
use sandbox_core::http::{Request, Transport};
use sandbox_core::policy::DomainPattern;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HOST: &str = "api.example.com";
const UP_IP: &str = "203.0.113.1";

#[allow(deprecated)]
fn provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Upstream: an HTTP/2 (or HTTP/1.1) TLS server whose behaviour depends on the request path.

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
    fn server(&self, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![HOST.to_string()])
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

/// One request as the upstream saw it.
#[derive(Clone, Debug)]
struct UpReq {
    method: String,
    path: String,
    authority: String,
    headers: Vec<(String, String)>,
}

#[derive(Default)]
struct Up {
    accepts: AtomicUsize,
    alpn: Mutex<Vec<Option<Vec<u8>>>>,
    reqs: Mutex<Vec<UpReq>>,
    /// Whether `push_request` was refused (the proxy disabled push).
    push_refused: Mutex<Option<bool>>,
    /// Bytes of request body the upstream has read (for `/upload`, none until released).
    upload_read: AtomicUsize,
}

/// Paths: `/hold` never answers; `/reset` resets the stream; `/die` drops the connection;
/// `/upload` doesn't read its body; `/secret` answers a body holding SECRET, with trailers;
/// `/push` tries a server push; anything else answers `200 ok`.
fn h2_upstream(up_ca: &UpCa, alpn: &[&[u8]]) -> (SocketAddr, Arc<Up>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let up = Arc::new(Up::default());
    let acceptor = tokio_rustls::TlsAcceptor::from(up_ca.server(alpn));
    let u2 = up.clone();
    std::thread::spawn(move || {
        rt().block_on(async move {
            l.set_nonblocking(true).unwrap();
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                u2.accepts.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let u3 = u2.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
                    u3.alpn.lock().unwrap().push(alpn.clone());
                    if alpn.as_deref() != Some(b"h2") {
                        return;
                    }
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let die = Arc::new(tokio::sync::Notify::new());
                    loop {
                        tokio::select! {
                            _ = die.notified() => return,
                            r = conn.accept() => {
                                let Some(Ok((req, respond))) = r else { return };
                                tokio::spawn(handle(req, respond, u3.clone(), die.clone()));
                            }
                        }
                    }
                });
            }
        });
    });
    (addr, up)
}

async fn handle(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    up: Arc<Up>,
    die: Arc<tokio::sync::Notify>,
) {
    let (parts, mut body) = req.into_parts();
    let path = parts.uri.path().to_string();
    up.reqs.lock().unwrap().push(UpReq {
        method: parts.method.to_string(),
        path: path.clone(),
        authority: parts
            .uri
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_default(),
        headers: parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into()))
            .collect(),
    });
    match path.as_str() {
        "/hold" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }
        "/reset" => {
            respond.send_reset(h2::Reason::CANCEL);
            return;
        }
        "/die" => {
            die.notify_one();
            return;
        }
        "/upload" => {
            // Hold the body unread until the test has measured the client's capacity.
            tokio::time::sleep(Duration::from_secs(3)).await;
            while let Some(Ok(d)) = body.data().await {
                up.upload_read.fetch_add(d.len(), Ordering::SeqCst);
                let _ = body.flow_control().release_capacity(d.len());
            }
        }
        "/push" => {
            let pr = http::Request::get(format!("https://{HOST}/pushed"))
                .body(())
                .unwrap();
            *up.push_refused.lock().unwrap() = Some(respond.push_request(pr).is_err());
        }
        _ => {
            while let Some(Ok(d)) = body.data().await {
                let _ = body.flow_control().release_capacity(d.len());
            }
        }
    }
    if path == "/gzip" || path == "/big" || path == "/partial" {
        let resp = http::Response::builder().status(200);
        let resp = if path == "/gzip" {
            resp.header("content-encoding", "gzip")
        } else {
            resp
        };
        let Ok(mut s) = respond.send_response(resp.body(()).unwrap(), false) else {
            return;
        };
        match path.as_str() {
            "/gzip" => {
                let _ = s.send_data(Bytes::from(gzip(&h2_plain())), true);
            }
            "/big" => {
                let _ = s.send_data(Bytes::from(big()), true);
            }
            _ => {
                let _ = s.send_data(Bytes::from_static(b"abc"), false);
                tokio::time::sleep(Duration::from_millis(200)).await;
                s.send_reset(h2::Reason::INTERNAL_ERROR);
            }
        }
        return;
    }
    if path == "/secret" {
        let b = Bytes::from_static(b"value=SECRET-UPSTREAM-TOKEN;");
        let resp = http::Response::builder()
            .status(200)
            .header("content-length", b.len().to_string())
            .body(())
            .unwrap();
        let Ok(mut s) = respond.send_response(resp, false) else {
            return;
        };
        let _ = s.send_data(b, false);
        let mut tr = http::HeaderMap::new();
        tr.insert("x-trailer", "done".parse().unwrap());
        let _ = s.send_trailers(tr);
        return;
    }
    let resp = http::Response::builder().status(200).body(()).unwrap();
    if let Ok(mut s) = respond.send_response(resp, false) {
        let _ = s.send_data(Bytes::from_static(b"ok"), true);
    }
}

// ---------------------------------------------------------------------------------------------
// Proxy under test.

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
}
impl Dialer for Dial {
    fn dial(&self, a: SocketAddr) -> std::io::Result<TcpStream> {
        let to = self.map.lock().unwrap().get(&a).copied();
        match to {
            Some(t) => TcpStream::connect(t),
            None => Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        }
    }
}

#[derive(Default)]
struct Hooks {
    events: Mutex<Vec<Event>>,
    requests: Mutex<Vec<Request>>,
    /// Requests to `/slow` wait here until released.
    slow: (Mutex<bool>, Condvar),
    scrub: bool,
    /// Offer a response observer with each request decision (EGR-RESP).
    observe: Mutex<Option<ObsCfg>>,
}

impl ProxyHooks for Hooks {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn approved(&self, _: &str, _: u16) -> bool {
        false
    }
    fn network_access(&self, _: &NetDescriptor) -> Verdict {
        Verdict::Deny {
            reason: "not_allowlisted".into(),
            body: "x".into(),
        }
    }
    fn request(&self, req: &mut Request, _: Transport) -> Verdict {
        self.requests.lock().unwrap().push(req.clone());
        if req.target == "/slow" {
            let (m, cv) = &self.slow;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }
        if req.target == "/deny" {
            return Verdict::Deny {
                reason: "gate_rule".into(),
                body: "muzzle: denied".into(),
            };
        }
        Verdict::Allow(None)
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
    fn scrubber(&self, _: &str) -> Option<Scrubber> {
        if !self.scrub {
            return None;
        }
        Some(Box::new(|b: &[u8]| {
            String::from_utf8_lossy(b)
                .replace("SECRET-UPSTREAM-TOKEN", "PLACEHOLDER")
                .into_bytes()
        }))
    }
}

impl Hooks {
    fn release_slow(&self) {
        *self.slow.0.lock().unwrap() = true;
        self.slow.1.notify_all();
    }
    fn net_requests(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == EventType::NetRequest)
            .map(|e| e.data.clone())
            .collect()
    }
}

struct Env {
    _d: tempfile::TempDir,
    proxy: Proxy,
    hooks: Arc<Hooks>,
    dial: Arc<Dial>,
    ca: Arc<Ca>,
    up_ca: UpCa,
}

fn start(scrub: bool) -> Env {
    provider();
    let d = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(d.path(), "dev", "box").unwrap());
    let up_ca = UpCa::new();
    let hooks = Arc::new(Hooks {
        scrub,
        ..Hooks::default()
    });
    let dial = Arc::new(Dial::default());
    let host = DomainPattern {
        host: HOST.into(),
        wildcard: false,
        port: None,
    };
    let proxy = Proxy::start(
        ProxyConfig {
            listen: Listen::Loopback,
            token: ProxyToken::from_value(TOKEN),
            allow: vec![host.clone()],
            credential_hosts: if scrub { vec![host.clone()] } else { vec![] },
            inspection_hosts: vec![host],
            upstream: Upstream::default(),
            ca: ca.clone(),
            extra_roots: vec![up_ca.ca.der().to_vec()],
            lookup: Arc::new(Dns(HashMap::from([(
                HOST.to_string(),
                vec![UP_IP.parse().unwrap()],
            )]))),
            dns: DnsConfig::default(),
            dialer: dial.clone(),
            peer_ports: None,
            loopback: None,
            peek_timeout: egress::mode::PEEK_TIMEOUT,
        },
        hooks.clone(),
    )
    .unwrap();
    Env {
        _d: d,
        proxy,
        hooks,
        dial,
        ca,
        up_ca,
    }
}

impl Env {
    fn upstream(&self, alpn: &[&[u8]]) -> Arc<Up> {
        let (a, up) = h2_upstream(&self.up_ca, alpn);
        self.dial
            .map
            .lock()
            .unwrap()
            .insert(SocketAddr::new(UP_IP.parse().unwrap(), 443), a);
        up
    }
    /// A CONNECT through the proxy; the stream after `200`.
    fn connect(&self) -> TcpStream {
        let mut c = TcpStream::connect(self.proxy.addr()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let auth = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("muzzle:{TOKEN}"),
        );
        write!(
            c,
            "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(c.read(&mut b).unwrap(), 1, "CONNECT answered");
            head.push(b[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 200"), "{head:?}");
        c
    }
    fn client_tls(&self, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(self.ca.cert_der())).unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Arc::new(cfg)
    }
    /// An h2 client through the proxy (inside a runtime).
    async fn h2(&self) -> (h2::client::SendRequest<Bytes>, Option<Vec<u8>>) {
        let c = self.connect();
        c.set_nonblocking(true).unwrap();
        let c = tokio::net::TcpStream::from_std(c).unwrap();
        let tls = tokio_rustls::TlsConnector::from(self.client_tls(&[b"h2", b"http/1.1"]))
            .connect(ServerName::try_from(HOST).unwrap(), c)
            .await
            .unwrap();
        let alpn = tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
        let (send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        (send, alpn)
    }
    /// Raw HTTP/2 frames through the proxy (sync TLS).
    fn raw(&self) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let c = self.connect();
        let conn = rustls::ClientConnection::new(
            self.client_tls(&[b"h2"]),
            ServerName::try_from(HOST).unwrap(),
        )
        .unwrap();
        let mut t = rustls::StreamOwned::new(conn, c);
        t.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        t.write_all(&frame(4, 0, 0, &[])).unwrap();
        t
    }
}

fn get(path: &str) -> http::Request<()> {
    http::Request::get(format!("https://{HOST}{path}"))
        .body(())
        .unwrap()
}

/// Send `req` and read the whole response: (status, headers, body, trailers).
async fn fetch(
    send: &mut h2::client::SendRequest<Bytes>,
    req: http::Request<()>,
) -> Result<(u16, http::HeaderMap, Vec<u8>, Option<http::HeaderMap>), h2::Error> {
    let (resp, _) = send.clone().ready().await?.send_request(req, true)?;
    let resp = resp.await?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(d) = body.data().await {
        let d = d?;
        let _ = body.flow_control().release_capacity(d.len());
        out.extend_from_slice(&d);
    }
    let tr = body.trailers().await?;
    Ok((status, headers, out, tr))
}

// Raw frames ----------------------------------------------------------------------------------

fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut f = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, ty, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// HPACK literal fields without indexing, no Huffman (names and values < 127 bytes).
fn hpack(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (k, v) in fields {
        b.push(0);
        b.push(k.len() as u8);
        b.extend_from_slice(k.as_bytes());
        b.push(v.len() as u8);
        b.extend_from_slice(v.as_bytes());
    }
    b
}

/// How the proxy ended stream `id`: `Ok(first header-block byte)` or `Err(RST_STREAM code)`.
fn outcome(t: &mut impl Read, id: u32) -> Result<u8, u32> {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        let mut h = [0u8; 9];
        if t.read_exact(&mut h).is_err() {
            return Err(u32::MAX);
        }
        let n = (h[0] as usize) << 16 | (h[1] as usize) << 8 | h[2] as usize;
        let mut p = vec![0u8; n];
        t.read_exact(&mut p).unwrap();
        let sid = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
        match (h[3], sid == id) {
            (1, true) => {
                let pad = if h[4] & 0x8 != 0 {
                    1 + p[0] as usize
                } else {
                    0
                };
                let prio = if h[4] & 0x20 != 0 { 5 } else { 0 };
                return Ok(p[usize::from(pad > 0) + prio]);
            }
            (3, true) => return Err(u32::from_be_bytes([p[0], p[1], p[2], p[3]])),
            (7, _) => return Err(u32::from_be_bytes([p[4], p[5], p[6], p[7]])),
            _ => {}
        }
    }
    panic!("no answer on stream {id}");
}

const STATUS_400: u8 = 0x8c; // HPACK static index 12, `:status: 400`
const PROTOCOL_ERROR: u32 = 1;
const REFUSED_STREAM: u32 = 7;

// ---------------------------------------------------------------------------------------------
// Tests

// @spec EGR-TLS-003, EGR-H2-001
#[test]
fn tls_003_h2_001_h2_end_to_end_on_one_upstream_connection() {
    let e = start(false);
    let up = e.upstream(&[b"h2", b"http/1.1"]);
    rt().block_on(async {
        let (mut send, alpn) = e.h2().await;
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]), "the upstream's choice");
        let mut tasks = Vec::new();
        for i in 0..5 {
            let mut s = send.clone();
            tasks.push(tokio::spawn(async move {
                fetch(&mut s, get(&format!("/r{i}"))).await.unwrap()
            }));
        }
        for t in tasks {
            let (st, _, body, _) = t.await.unwrap();
            assert_eq!((st, body.as_slice()), (200, &b"ok"[..]));
        }
        let mut last = get("/last");
        last.headers_mut().insert("x-agent", "1".parse().unwrap());
        let _ = fetch(&mut send, last).await.unwrap();
    });
    assert_eq!(
        up.accepts.load(Ordering::SeqCst),
        1,
        "one upstream connection"
    );
    assert_eq!(up.alpn.lock().unwrap()[0].as_deref(), Some(&b"h2"[..]));
    let reqs = up.reqs.lock().unwrap();
    assert_eq!(reqs.len(), 6);
    assert!(
        reqs.iter()
            .all(|r| r.authority == HOST && r.method == "GET")
    );
    let last = reqs.iter().find(|r| r.path == "/last").unwrap();
    assert!(last.headers.iter().any(|(k, v)| k == "x-agent" && v == "1"));
}

// @spec EGR-TLS-003
#[test]
fn tls_003_no_protocol_when_upstream_selects_none() {
    let e = start(false);
    let up = e.upstream(&[]);
    let c = e.connect();
    let conn =
        rustls::ClientConnection::new(e.client_tls(&[b"h2"]), ServerName::try_from(HOST).unwrap())
            .unwrap();
    let mut t = rustls::StreamOwned::new(conn, c);
    while t.conn.is_handshaking() {
        t.conn.complete_io(&mut t.sock).unwrap();
    }
    assert_eq!(t.conn.alpn_protocol(), None);
    assert_eq!(up.alpn.lock().unwrap()[0], None);
}

// @spec EGR-H2-002
#[test]
fn h2_002_runtime_only_after_h2() {
    let e = start(false);
    let _up = e.upstream(&[b"http/1.1"]);
    // HTTP/1.1 interception: no runtime.
    let c = e.connect();
    let conn = rustls::ClientConnection::new(
        e.client_tls(&[b"h2", b"http/1.1"]),
        ServerName::try_from(HOST).unwrap(),
    )
    .unwrap();
    let mut t = rustls::StreamOwned::new(conn, c);
    while t.conn.is_handshaking() {
        t.conn.complete_io(&mut t.sock).unwrap();
    }
    assert_eq!(t.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(e.proxy.h2_runtimes(), 0);
    drop(t);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        fetch(&mut send, get("/")).await.unwrap();
    });
    assert_eq!(e.proxy.h2_runtimes(), 1);
}

// @spec EGR-H2-003, EGR-TLS-006
#[test]
fn h2_003_tls_006_malformed_heads_are_refused() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    let ok = [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", HOST),
    ];
    let with = |drop: &str, extra: &[(&'static str, &'static str)], front: bool| {
        let mut v: Vec<(&str, &str)> = ok.iter().filter(|(k, _)| *k != drop).copied().collect();
        if front {
            let mut x = extra.to_vec();
            x.extend(v);
            v = x;
        } else {
            v.extend_from_slice(extra);
        }
        v
    };
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("no :path", with(":path", &[], false)),
        ("no :method", with(":method", &[], false)),
        ("no :authority", with(":authority", &[], false)),
        (
            "scheme http",
            with(":scheme", &[(":scheme", "http")], false),
        ),
        ("relative path", with(":path", &[(":path", "x")], false)),
        ("duplicate :method", with("", &[(":method", "POST")], false)),
        ("unknown pseudo", with("", &[(":foo", "1")], false)),
        ("response pseudo", with("", &[(":status", "200")], false)),
        (
            "pseudo after field",
            with(":path", &[("accept", "*/*"), (":path", "/")], false),
        ),
        ("uppercase name", with("", &[("Accept", "*/*")], false)),
        (
            "connection field",
            with("", &[("connection", "close")], false),
        ),
        ("te gzip", with("", &[("te", "gzip")], false)),
        (
            "authority mismatch",
            with(":authority", &[(":authority", "evil.example.com")], false),
        ),
    ];
    for (name, fields) in cases {
        let mut t = e.raw();
        t.write_all(&frame(1, 0x5, 1, &hpack(&fields))).unwrap();
        match outcome(&mut t, 1) {
            Ok(b) => assert!(
                b == STATUS_400 || name == "authority mismatch",
                "{name}: answered with {b:#x}"
            ),
            Err(code) => assert_eq!(code, PROTOCOL_ERROR, "{name}"),
        }
    }
    assert!(up.reqs.lock().unwrap().is_empty(), "nothing forwarded");
}

// @spec EGR-H2-004
#[test]
fn h2_004_host_must_equal_authority() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let mut r = get("/");
        r.headers_mut()
            .insert("host", "evil.example.com".parse().unwrap());
        let (st, h, _, _) = fetch(&mut send, r).await.unwrap();
        assert_eq!(st, 400);
        assert_eq!(h["x-muzzle-denied"], "malformed_request");
        let mut r = get("/same");
        r.headers_mut().insert("host", HOST.parse().unwrap());
        assert_eq!(fetch(&mut send, r).await.unwrap().0, 200, "equal is fine");
    });
    let reqs = up.reqs.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, "/same");
}

// @spec EGR-H2-005
#[test]
fn h2_005_connect_refused_and_not_advertised() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        send = send.ready().await.unwrap();
        assert!(!send.is_extended_connect_protocol_enabled());
        let r = http::Request::builder()
            .method("CONNECT")
            .uri(format!("{HOST}:443"))
            .body(())
            .unwrap();
        let (st, h, _, _) = fetch(&mut send, r).await.unwrap();
        assert_eq!(st, 405);
        assert_eq!(h["x-muzzle-denied"], "h2_connect_unsupported");
    });
    assert!(up.reqs.lock().unwrap().is_empty());
}

// @spec EGR-H2-006
#[test]
fn h2_006_pending_decision_blocks_only_its_stream() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (send, _) = e.h2().await;
        let mut s1 = send.clone();
        let slow = tokio::spawn(async move { fetch(&mut s1, get("/slow")).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut s2 = send.clone();
        let fast = tokio::time::timeout(Duration::from_secs(5), fetch(&mut s2, get("/fast")))
            .await
            .expect("another stream proceeds while /slow waits")
            .unwrap();
        assert_eq!(fast.0, 200);
        assert!(!slow.is_finished());
        e.hooks.release_slow();
        assert_eq!(slow.await.unwrap().unwrap().0, 200);
    });
}

// @spec EGR-H2-007
#[test]
fn h2_007_denial_answers_its_stream_only() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (st, h, body, _) = fetch(&mut send, get("/deny")).await.unwrap();
        assert_eq!(st, 403);
        assert_eq!(h["x-muzzle-denied"], "gate_rule");
        assert_eq!(body, b"muzzle: denied");
        assert_eq!(fetch(&mut send, get("/after")).await.unwrap().0, 200);
    });
    let reqs = up.reqs.lock().unwrap();
    assert_eq!(
        reqs.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
        ["/after"]
    );
}

// @spec EGR-H2-008
#[test]
fn h2_008_client_settings_and_stream_limit() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        // The peer's limit is known once its SETTINGS have arrived.
        fetch(&mut send, get("/")).await.unwrap();
        assert_eq!(send.current_max_send_streams(), 100);
    });
    // 101 open streams: the last is refused.
    let mut t = e.raw();
    for i in 0..101u32 {
        let id = 1 + 2 * i;
        let f = hpack(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/hold"),
            (":authority", HOST),
        ]);
        t.write_all(&frame(1, 0x4, id, &f)).unwrap();
    }
    assert_eq!(outcome(&mut t, 201), Err(REFUSED_STREAM));
    // A header list over 64 KiB is refused, not forwarded.
    let mut t = e.raw();
    let big = "a".repeat(120);
    let mut f = hpack(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/big"),
        (":authority", HOST),
    ]);
    for i in 0..600 {
        f.extend(hpack(&[(&format!("x-h{i:04}"), &big)]));
    }
    // One HEADERS frame within the default 16 KiB frame size, then CONTINUATION frames.
    let chunks: Vec<&[u8]> = f.chunks(16_000).collect();
    for (i, c) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let flags = if i == 0 { 0x1 } else { 0 } | if last { 0x4 } else { 0 };
        let ty = if i == 0 { 1 } else { 9 };
        t.write_all(&frame(ty, flags, 1, c)).unwrap();
    }
    // h2 answers `431` (a literal `:status`) or resets; never a `200` (indexed 0x88).
    let o = outcome(&mut t, 1);
    assert_ne!(o, Ok(0x88), "{o:?}");
    assert!(
        e.hooks
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.target != "/big")
    );
}

// @spec EGR-H2-009
#[test]
fn h2_009_request_body_flow_control_is_end_to_end() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (send, _) = e.h2().await;
        let r = http::Request::post(format!("https://{HOST}/upload"))
            .body(())
            .unwrap();
        let (_resp, mut body) = send.ready().await.unwrap().send_request(r, false).unwrap();
        body.reserve_capacity(4 << 20);
        let mut granted = 0usize;
        let end = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < end {
            let got = tokio::time::timeout(
                Duration::from_millis(200),
                std::future::poll_fn(|cx| body.poll_capacity(cx)),
            )
            .await;
            if let Ok(Some(Ok(n))) = got {
                body.send_data(Bytes::from(vec![b'x'; n]), false).unwrap();
                granted += n;
                body.reserve_capacity(4 << 20);
            }
        }
        // While the upstream reads nothing, the proxy grants about two windows at most (its own
        // receive window plus the upstream's), never the 4 MiB asked for.
        assert!(granted < 512 * 1024, "granted {granted} bytes");
        assert_eq!(up.upload_read.load(Ordering::SeqCst), 0);
    });
}

// @spec EGR-H2-010
#[test]
fn h2_010_scrubbed_body_and_trailers() {
    let e = start(true);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (st, h, body, tr) = fetch(&mut send, get("/secret")).await.unwrap();
        assert_eq!(st, 200);
        assert_eq!(String::from_utf8_lossy(&body), "value=PLACEHOLDER;");
        assert!(
            h.get("content-length").is_none(),
            "the length changed: no stale Content-Length"
        );
        assert_eq!(tr.unwrap()["x-trailer"], "done");
    });
}

// @spec EGR-H2-011
#[test]
fn h2_011_upstream_reset_and_failure() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let err = fetch(&mut send, get("/reset")).await.unwrap_err();
        assert!(err.is_reset(), "{err:?}");
        // The connection fails while /hold has no response head: 502 on it.
        let mut s1 = send.clone();
        let held = tokio::spawn(async move { fetch(&mut s1, get("/hold")).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut s2 = send.clone();
        let _ = fetch(&mut s2, get("/die")).await;
        let (st, h, _, _) = tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .expect("answered after the upstream died")
            .unwrap()
            .unwrap();
        assert_eq!(st, 502);
        assert_eq!(h["x-muzzle-denied"], "upstream_closed");
    });
}

// @spec EGR-H2-012
#[test]
fn h2_012_one_net_request_per_stream() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        for p in ["/a", "/b", "/deny"] {
            let _ = fetch(&mut send, get(p)).await.unwrap();
        }
    });
    let recs: Vec<_> = e
        .hooks
        .net_requests()
        .into_iter()
        .filter(|d| d.get("method").and_then(|m| m.as_str()) == Some("GET"))
        .collect();
    assert_eq!(recs.len(), 3, "{recs:?}");
    assert!(recs.iter().all(|d| d["mode"] == "intercept"));
    let paths: Vec<&str> = recs.iter().map(|d| d["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["/a", "/b", "/deny"]);
    assert_eq!(recs[2]["decision"], "deny");
}

// @spec EGR-TLS-006
#[test]
fn tls_006_upstream_push_disabled() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (st, ..) = fetch(&mut send, get("/push")).await.unwrap();
        assert_eq!(st, 200);
    });
    assert_eq!(*up.push_refused.lock().unwrap(), Some(true));
}

// @spec EGR-DST-008, EGR-H2-011
#[test]
fn dst_008_held_h2_stream_reconnects_once_when_upstream_died() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (send, _) = e.h2().await;
        // /slow waits for a decision; meanwhile the upstream connection dies.
        let mut s1 = send.clone();
        let held = tokio::spawn(async move { fetch(&mut s1, get("/slow")).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut s2 = send.clone();
        let _ = fetch(&mut s2, get("/die")).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        e.hooks.release_slow();
        let (st, _, _, _) = tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .expect("answered")
            .unwrap()
            .unwrap();
        assert_eq!(st, 200);
    });
    // A second upstream connection carried /slow, which was sent once.
    assert_eq!(up.accepts.load(Ordering::SeqCst), 2);
    let paths: Vec<String> = up
        .reqs
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.path.clone())
        .collect();
    assert_eq!(
        paths.iter().filter(|p| *p == "/slow").count(),
        1,
        "{paths:?}"
    );
}

// @spec EGR-DST-008
#[test]
fn dst_008_held_h2_stream_502_when_reconnect_fails() {
    let e = start(false);
    let up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (send, _) = e.h2().await;
        let mut s1 = send.clone();
        let held = tokio::spawn(async move { fetch(&mut s1, get("/slow")).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut s2 = send.clone();
        let _ = fetch(&mut s2, get("/die")).await;
        e.dial.map.lock().unwrap().clear();
        tokio::time::sleep(Duration::from_millis(200)).await;
        e.hooks.release_slow();
        let (st, h, _, _) = tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .expect("answered")
            .unwrap()
            .unwrap();
        assert_eq!(st, 502);
        assert_eq!(h["x-muzzle-denied"], "upstream_closed");
    });
    assert_eq!(up.accepts.load(Ordering::SeqCst), 1);
    assert!(!up.reqs.lock().unwrap().iter().any(|r| r.path == "/slow"));
}

// ---------------------------------------------------------------------------------------------
// Response observers (EGR-RESP) over HTTP/2

fn h2_plain() -> Vec<u8> {
    (0..20_000u32)
        .flat_map(|i| format!("row {i}\n").into_bytes())
        .collect()
}

fn big() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 13) as u8).collect()
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Head(u16),
    Body(Vec<u8>),
    End(Ended),
}

#[derive(Clone, Default)]
struct ObsCfg {
    log: Arc<Mutex<Vec<Call>>>,
    done_after: Option<usize>,
}

impl ObsCfg {
    fn calls(&self) -> Vec<Call> {
        self.log.lock().unwrap().clone()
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
        1 << 22
    }
    fn head(&mut self, status: u16, _: &[(String, Vec<u8>)]) -> Flow {
        self.cfg.log.lock().unwrap().push(Call::Head(status));
        Flow::More
    }
    fn body(&mut self, decoded: &[u8]) -> Flow {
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

fn observe(e: &Env, cfg: &ObsCfg) {
    *e.hooks.observe.lock().unwrap() = Some(cfg.clone());
}

// @spec EGR-RESP-001, EGR-RESP-002
#[test]
fn resp_001_h2_body_passed_and_completed() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    let cfg = ObsCfg::default();
    observe(&e, &cfg);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (st, _, body, _) = fetch(&mut send, get("/")).await.unwrap();
        assert_eq!((st, body.as_slice()), (200, b"ok".as_slice()));
    });
    assert_eq!(
        cfg.calls(),
        [
            Call::Head(200),
            Call::Body(b"ok".to_vec()),
            Call::End(Ended::Complete)
        ]
    );
}

// @spec EGR-RESP-001
#[test]
fn resp_001_h2_gzip_decoded_for_the_observer_only() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    let cfg = ObsCfg::default();
    observe(&e, &cfg);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (st, h, body, _) = fetch(&mut send, get("/gzip")).await.unwrap();
        assert_eq!(st, 200);
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(body, gzip(&h2_plain()), "forwarded as sent");
    });
    assert_eq!(cfg.runs().concat(), h2_plain());
    assert_eq!(cfg.ends(), [Ended::Complete]);
}

// @spec EGR-RESP-002
#[test]
fn resp_002_h2_reset_mid_body_is_cut_off() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    let cfg = ObsCfg::default();
    observe(&e, &cfg);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        assert!(fetch(&mut send, get("/partial")).await.is_err());
    });
    let t0 = Instant::now();
    while cfg.ends().is_empty() && t0.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(cfg.runs().concat(), b"abc");
    assert_eq!(cfg.ends(), [Ended::CutOff]);
}

// @spec EGR-RESP-004
#[test]
fn resp_004_h2_runs_bounded_and_done_stops() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    let cfg = ObsCfg::default();
    observe(&e, &cfg);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (_, _, body, _) = fetch(&mut send, get("/big")).await.unwrap();
        assert_eq!(body, big());
    });
    assert!(
        cfg.runs()
            .iter()
            .all(|r| !r.is_empty() && r.len() <= MAX_RUN)
    );
    assert_eq!(cfg.runs().concat(), big());
    // Done after the first run: nothing more, the response still whole.
    let cfg = ObsCfg {
        done_after: Some(1),
        ..ObsCfg::default()
    };
    observe(&e, &cfg);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let (_, _, body, _) = fetch(&mut send, get("/big")).await.unwrap();
        assert_eq!(body, big());
    });
    assert_eq!(cfg.runs().len(), 1);
    assert_eq!(cfg.ends(), []);
}

// An HTTP/2 denial carries the body an HTTP/1.1 request would get, in the shape its Accept
// asks for (EGR-REQ-011).
// @spec EGR-H2-007, EGR-REQ-011
#[test]
fn h2_007_denial_body_shapes() {
    let e = start(false);
    let _up = e.upstream(&[b"h2"]);
    rt().block_on(async {
        let (mut send, _) = e.h2().await;
        let req = |accept: Option<&str>| {
            let mut b = http::Request::get(format!("https://{HOST}/deny"));
            if let Some(a) = accept {
                b = b.header("accept", a);
            }
            b.body(()).unwrap()
        };
        let (st, h, body, _) = fetch(&mut send, req(Some("application/vnd.github+json")))
            .await
            .unwrap();
        assert_eq!(st, 403);
        assert_eq!(h["x-muzzle-denied"], "gate_rule");
        assert_eq!(h["content-type"], "application/json; charset=utf-8");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"message": "muzzle: denied", "error": "muzzle: denied"})
        );
        for a in [None, Some("*/*")] {
            let (st, h, body, _) = fetch(&mut send, req(a)).await.unwrap();
            assert_eq!(st, 403, "{a:?}");
            assert_eq!(h["x-muzzle-denied"], "gate_rule");
            assert_eq!(h["content-type"], "text/plain; charset=utf-8", "{a:?}");
            assert_eq!(body, b"muzzle: denied", "{a:?}");
        }
    });
}
