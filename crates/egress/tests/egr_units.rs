//! EGR: pure pieces of the proxy: hosts, addresses, authentication, HTTP/1.1 parsing, DNS,
//! upstream connects, the corporate proxy, mode selection, the agent environment and git.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use egress::addr::{AddrClass, AllowedBy, classify, embedded_v4, literal_blocked, usable};
use egress::auth::{
    AuthResult, FailureLimiter, PUBLISH_WAIT, PeerPorts, ProxyToken, await_published,
};
use egress::connect::staggered;
use egress::dns::{DnsConfig, DnsError, Lookup, Resolver};
use egress::host::{Host, allowed_by, normalize};
use egress::http1::{
    ChunkDecoder, ChunkEvent, Framing, H2_PREFACE, Head, Malformed, Target, check_h2_request,
    chunk, host_matches_authority, host_matches_connect, hygiene, parse_request, parse_response,
    parse_target, serialize_request, upstream_h2_settings,
};
use egress::mode::{Mode, Peek, check, choose, peek};
use egress::upstream::{
    ConnectOutcome, auth_header, chained_addresses, connect_outcome, connect_request, from_env,
};
use sandbox_core::audit::{Event, EventType};
use sandbox_core::policy::{DomainPattern, EnvSnapshot};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn dom(host: &str, wildcard: bool, port: Option<u16>) -> DomainPattern {
    DomainPattern {
        host: host.into(),
        wildcard,
        port,
    }
}

// ---------------------------------------------------------------------------------------------
// Hosts

// @spec EGR-REQ-004
#[test]
fn req_004_normalize() {
    assert_eq!(
        normalize("API.Example.COM.").unwrap(),
        Host::Name("api.example.com".into())
    );
    assert_eq!(
        normalize("bücher.example").unwrap(),
        Host::Name("xn--bcher-kva.example".into())
    );
    assert_eq!(normalize("10.0.0.1").unwrap(), Host::Ip(ip("10.0.0.1")));
    assert_eq!(
        normalize("[2001:db8::1]").unwrap(),
        Host::Ip(ip("2001:db8::1"))
    );
    for bad in [
        "",
        "a..b",
        "exa mple.com",
        "-bad-.com",
        "a\u{0}b",
        "[::1",
        "xn--zz.example",
    ] {
        assert!(normalize(bad).is_err(), "{bad:?}");
    }
}

// @spec EGR-REQ-005
#[test]
fn req_005_ip_literals_match_ip_entries_only() {
    let name = dom("example.com", false, None);
    let lit = dom("93.184.216.34", false, None);
    assert!(allowed_by(&name, &normalize("example.com").unwrap(), 443));
    assert!(!allowed_by(
        &name,
        &normalize("93.184.216.34").unwrap(),
        443
    ));
    assert!(allowed_by(&lit, &normalize("93.184.216.34").unwrap(), 443));
    assert!(!allowed_by(&lit, &normalize("93.184.216.35").unwrap(), 443));
    assert!(
        !allowed_by(
            &dom("184.216.34", true, None),
            &normalize("93.184.216.34").unwrap(),
            443
        ),
        "a wildcard never covers an IP"
    );
}

// ---------------------------------------------------------------------------------------------
// Addresses

// @spec EGR-DST-001
#[test]
fn dst_001_embedded_v4() {
    let v6 = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap();
    assert_eq!(
        embedded_v4(v6("::ffff:127.0.0.1")),
        Some("127.0.0.1".parse().unwrap())
    );
    assert_eq!(
        embedded_v4(v6("64:ff9b::a9fe:a9fe")),
        Some("169.254.169.254".parse().unwrap())
    );
    assert_eq!(
        embedded_v4(v6("64:ff9b:1::a00:1")),
        Some("10.0.0.1".parse().unwrap())
    );
    assert_eq!(
        embedded_v4(v6("2002:7f00:1::")),
        Some("127.0.0.1".parse().unwrap())
    );
    assert_eq!(embedded_v4(v6("2001:db8::1")), None);
    assert_eq!(classify(ip("::ffff:127.0.0.1")), AddrClass::Blocked);
    assert_eq!(classify(ip("64:ff9b::a00:1")), AddrClass::Private);
    assert_eq!(classify(ip("2002:5db8:d822::")), AddrClass::Public);
}

// @spec EGR-DST-002, EGR-DST-003
#[test]
fn dst_002_003_classes() {
    for a in [
        "127.0.0.1",
        "127.9.9.9",
        "::1",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "169.254.1.1",
        "169.254.169.254",
        "fe80::1",
        "fd00:ec2::254",
        "100.100.100.200",
        "192.0.0.192",
        "224.0.0.1",
        "239.255.255.250",
        "ff02::1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert_eq!(classify(ip(a)), AddrClass::Blocked, "{a}");
    }
    for a in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "fc00::1",
        "fd12::1",
        "100.64.0.1",
        "100.127.255.255",
    ] {
        assert_eq!(classify(ip(a)), AddrClass::Private, "{a}");
    }
    for a in [
        "93.184.216.34",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700::1111",
        "8.8.8.8",
    ] {
        assert_eq!(classify(ip(a)), AddrClass::Public, "{a}");
    }
}

// @spec EGR-DST-004
#[test]
fn dst_004_usable() {
    let mixed = [ip("127.0.0.1"), ip("10.0.0.1"), ip("93.184.216.34")];
    assert_eq!(
        usable(&mixed, AllowedBy::Exact).unwrap(),
        [ip("10.0.0.1"), ip("93.184.216.34")]
    );
    assert_eq!(
        usable(&mixed, AllowedBy::Wildcard).unwrap(),
        [ip("93.184.216.34")]
    );
    assert!(usable(&[ip("10.0.0.1")], AllowedBy::Wildcard).is_err());
    assert!(usable(&[ip("169.254.169.254"), ip("::1")], AllowedBy::Exact).is_err());
}

// @spec EGR-REQ-006
#[test]
fn req_006_blocked_literals() {
    for a in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "0.0.0.0",
        "::",
        "fd00:ec2::254",
        "100.100.100.200",
        "::ffff:127.0.0.1",
    ] {
        assert!(literal_blocked(ip(a)), "{a}");
    }
    for a in ["10.0.0.1", "93.184.216.34", "224.0.0.1"] {
        assert!(!literal_blocked(ip(a)), "{a}");
    }
}

// ---------------------------------------------------------------------------------------------
// Authentication

fn basic(user: &str, pass: &str) -> Vec<u8> {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
    .into_bytes()
}

// @spec EGR-AUTH-001
#[test]
fn auth_001_token() {
    let seen = Mutex::new(vec![]);
    let t = ProxyToken::generate(&|v| seen.lock().unwrap().push(v.to_string()));
    assert_eq!(t.value().len(), 64, "256 bits, hex");
    assert!(t.value().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        *seen.lock().unwrap(),
        [t.value().to_string()],
        "registered with the scrubber"
    );
    let u = ProxyToken::generate(&|_| {});
    assert_ne!(t.value(), u.value());
}

// @spec EGR-AUTH-002, EGR-AUTH-003
#[test]
fn auth_002_003_check() {
    let t = ProxyToken::from_value("abc123");
    assert_eq!(t.check(None), AuthResult::Missing);
    assert_eq!(t.check(Some(&basic("muzzle", "abc123"))), AuthResult::Ok);
    assert_eq!(
        t.check(Some(b"basic bXV6emxlOmFiYzEyMw==")),
        AuthResult::Ok,
        "scheme is case-insensitive"
    );
    for bad in [
        basic("muzzle", "abc124"),
        basic("other", "abc123"),
        basic("muzzle", "abc1234"),
        b"Bearer abc123".to_vec(),
        b"Basic !!!".to_vec(),
        b"".to_vec(),
    ] {
        assert_eq!(
            t.check(Some(&bad)),
            AuthResult::Bad,
            "{}",
            String::from_utf8_lossy(&bad)
        );
    }
}

// @spec EGR-AUTH-004
#[test]
fn auth_004_failure_limit() {
    let mut l = FailureLimiter::default();
    let t0 = Instant::now();
    for i in 0..20 {
        assert!(
            l.fail(t0 + Duration::from_millis(i)),
            "failure {i} still answered"
        );
    }
    assert!(
        !l.fail(t0 + Duration::from_millis(30)),
        "the 21st within the second: silent"
    );
    assert!(!l.fail(t0 + Duration::from_millis(900)));
    assert!(l.fail(t0 + Duration::from_millis(1100)), "a new second");
}

struct Ports(Mutex<Vec<u16>>);
impl PeerPorts for Ports {
    fn is_published(&self, port: u16) -> bool {
        self.0.lock().unwrap().contains(&port)
    }
}

// @spec EGR-AUTH-005
#[test]
fn auth_005_published_ports() {
    let p = Arc::new(Ports(Mutex::new(vec![5000])));
    assert!(await_published(&*p, 5000));
    let t0 = Instant::now();
    assert!(!await_published(&*p, 5001));
    let e = t0.elapsed();
    assert!(e >= PUBLISH_WAIT && e < PUBLISH_WAIT * 3, "{e:?}");
    let p2 = p.clone();
    std::thread::spawn(move || {
        // Well inside the 100 ms wait, for slow CI schedulers.
        std::thread::sleep(Duration::from_millis(5));
        p2.0.lock().unwrap().push(5002);
    });
    assert!(await_published(&*p, 5002), "published during the wait");
}

// ---------------------------------------------------------------------------------------------
// HTTP/1.1

fn ok(raw: &str) -> (Head, Framing, usize) {
    parse_request(raw.as_bytes())
        .unwrap()
        .unwrap_or_else(|| panic!("incomplete: {raw:?}"))
}

// @spec EGR-HTTP-001
#[test]
fn http_001_strict_parsing() {
    let (h, f, n) =
        ok("POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\nhello");
    assert_eq!(
        (h.method.as_str(), h.target.as_str(), h.version.as_str()),
        ("POST", "http://a.example/x", "HTTP/1.1")
    );
    assert_eq!(f, Framing::Length(5));
    assert_eq!(
        n,
        "POST http://a.example/x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n\r\n".len()
    );
    assert_eq!(ok("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n").1, Framing::Chunked);
    assert_eq!(
        ok("GET http://a.example/ HTTP/1.0\r\n\r\n").1,
        Framing::None,
        "HTTP/1.0 without Host"
    );
    assert_eq!(
        parse_request(b"GET http://a.example/ HTTP/1.1\r\nHost: a"),
        Ok(None)
    );

    let many: String = (0..101).map(|i| format!("X-{i}: v\r\n")).collect();
    let big = format!("X-Big: {}\r\n", "a".repeat(64 * 1024));
    let cases: Vec<(String, &str)> = vec![
        ("GET  http://a/ HTTP/1.1\r\nHost: a\r\n\r\n".into(), "extra space"),
        ("GET http://a/ HTTP/1.1\nHost: a\r\n\r\n".into(), "bare LF"),
        ("GET http://a/ HTTP/2.0\r\nHost: a\r\n\r\n".into(), "version"),
        ("G(T http://a/ HTTP/1.1\r\nHost: a\r\n\r\n".into(), "method token"),
        ("GET http://a/ HTTP/1.1\r\nHost : a\r\n\r\n".into(), "space before colon"),
        ("GET http://a/ HTTP/1.1\r\nHo st: a\r\n\r\n".into(), "name token"),
        ("GET http://a/ HTTP/1.1\r\nHost: a\r\nX: a\u{0}b\r\n\r\n".into(), "NUL"),
        ("GET http://a/ HTTP/1.1\r\nHost: a\r\nX: a\r\n b\r\n\r\n".into(), "obs-fold"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n".into(), "CL+TE"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n".into(), "two CL"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\n".into(), "signed CL"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 1, 1\r\n\r\n".into(), "list CL"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nContent-Length: 9223372036854775808\r\n\r\n".into(), "CL > 2^63-1"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".into(), "TE list"),
        ("POST http://a/ HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked \r\n\r\n".into(), "TE not exactly chunked"),
        (format!("GET http://a/ HTTP/1.1\r\nHost: a\r\n{many}\r\n"), "over 100 fields"),
        (format!("GET http://a/ HTTP/1.1\r\nHost: a\r\n{big}\r\n"), "over 64 KiB"),
        ("GET http://a/ HTTP/1.1\r\n\r\n".into(), "missing Host"),
        ("GET http://a/ HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n".into(), "two Host"),
        (String::from_utf8(H2_PREFACE.to_vec()).unwrap(), "h2 preface"),
    ];
    for (raw, why) in cases {
        assert_eq!(parse_request(raw.as_bytes()), Err(Malformed), "{why}");
    }
    assert_eq!(
        parse_request(&b"x".repeat(64 * 1024 + 1)),
        Err(Malformed),
        "no end of head within 64 KiB"
    );
}

// @spec EGR-HTTP-001
#[test]
fn http_001_chunks() {
    let mut d = ChunkDecoder::default();
    let (ev, done) = d.push(b"5;ext=1\r\nhello\r\n0\r\nX-T: 1\r\n\r\n").unwrap();
    assert!(done);
    assert_eq!(
        ev,
        [
            ChunkEvent::Data(b"hello".to_vec()),
            ChunkEvent::Trailers(vec![("X-T".into(), b"1".to_vec())])
        ]
    );
    let mut d = ChunkDecoder::default();
    assert_eq!(
        d.push(b"3\r\nab").unwrap(),
        (vec![ChunkEvent::Data(b"ab".to_vec())], false)
    );
    assert_eq!(
        d.push(b"c\r\n0\r\n\r\n").unwrap(),
        (vec![ChunkEvent::Data(b"c".to_vec())], true)
    );
    for bad in [
        &b"zz\r\n"[..],
        b"5\r\nhelloXX",
        b"5\nhello\r\n",
        b"-1\r\n",
        b"0\r\nX-T 1\r\n\r\n",
        b"fffffffffffffffff\r\n",
    ] {
        assert_eq!(
            ChunkDecoder::default().push(bad),
            Err(Malformed),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

// @spec EGR-HTTP-002
#[test]
fn http_002_reserialize() {
    let h = Head {
        method: "POST".into(),
        target: "/x?y".into(),
        version: "HTTP/1.0".into(),
        headers: vec![
            ("Host".into(), b"a.example".to_vec()),
            ("x-b".into(), b"2".to_vec()),
            ("X-A".into(), b"1".to_vec()),
        ],
    };
    assert_eq!(
        serialize_request(&h),
        b"POST /x?y HTTP/1.1\r\nHost: a.example\r\nx-b: 2\r\nX-A: 1\r\n\r\n"
    );
    assert_eq!(chunk(b"hello", false, &[]), b"5\r\nhello\r\n");
    assert_eq!(
        chunk(b"", true, &[("X-T".into(), b"1".to_vec())]),
        b"0\r\nX-T: 1\r\n\r\n"
    );
    assert_eq!(chunk(b"", true, &[]), b"0\r\n\r\n");
}

// @spec EGR-HTTP-005
#[test]
fn http_005_hygiene() {
    let base = || -> Vec<(String, Vec<u8>)> {
        [
            ("Host", "a"),
            ("Proxy-Authorization", "Basic x"),
            ("Proxy-Connection", "keep-alive"),
            ("Proxy-Authenticate", "x"),
            ("Connection", "keep-alive, X-Secret, upgrade"),
            ("Keep-Alive", "5"),
            ("TE", "trailers"),
            ("Trailer", "X-T"),
            ("Upgrade", "websocket"),
            ("X-Secret", "s"),
            ("Accept", "*/*"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect()
    };
    let names = |h: &[(String, Vec<u8>)]| h.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>();
    let mut h = base();
    hygiene(&mut h, false, false);
    assert_eq!(names(&h), ["Host", "Accept"]);
    let mut h = base();
    hygiene(&mut h, true, false);
    assert!(
        names(&h).contains(&"Upgrade".to_string()),
        "kept in an upgrade handshake"
    );
    assert!(!names(&h).contains(&"X-Secret".to_string()));
    let mut h = base();
    hygiene(&mut h, false, true);
    assert!(
        h.iter().any(|(k, v)| k == "TE" && v == b"trailers"),
        "TE: trailers on h2"
    );
    let mut h = vec![("TE".to_string(), b"gzip".to_vec())];
    hygiene(&mut h, false, true);
    assert!(h.is_empty());
}

// @spec EGR-HTTP-006
#[test]
fn http_006_connect_host() {
    assert!(host_matches_connect(
        "api.example.com",
        "api.example.com",
        443
    ));
    assert!(host_matches_connect(
        "API.example.com:443",
        "api.example.com",
        443
    ));
    assert!(host_matches_connect(
        "api.example.com:8443",
        "api.example.com",
        8443
    ));
    assert!(!host_matches_connect(
        "api.example.com:8443",
        "api.example.com",
        443
    ));
    assert!(!host_matches_connect(
        "evil.example.com",
        "api.example.com",
        443
    ));
    assert!(host_matches_connect(
        "[2001:db8::1]:443",
        "2001:db8::1",
        443
    ));
}

// @spec EGR-HTTP-007
#[test]
fn http_007_absolute_host() {
    assert!(host_matches_authority("a.example", "a.example", false));
    assert!(host_matches_authority("a.example:80", "a.example", false));
    assert!(host_matches_authority("a.example", "a.example:443", true));
    assert!(!host_matches_authority("b.example", "a.example", false));
    assert!(!host_matches_authority("a.example:81", "a.example", false));
}

// @spec EGR-HTTP-008
#[test]
fn http_008_response_framing() {
    let (r, f, _) = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "GET")
        .unwrap()
        .unwrap();
    assert_eq!((r.status, f), (200, Framing::Length(3)));
    assert_eq!(
        parse_response(b"HTTP/1.1 200 OK\r\n\r\n", "GET")
            .unwrap()
            .unwrap()
            .1,
        Framing::Close
    );
    assert_eq!(
        parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HEAD")
            .unwrap()
            .unwrap()
            .1,
        Framing::None
    );
    assert_eq!(
        parse_response(b"HTTP/1.1 204 No Content\r\n\r\n", "GET")
            .unwrap()
            .unwrap()
            .1,
        Framing::None
    );
    for bad in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
        b"HTTP/1.1 200 OK\nContent-Length: 3\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\n\r\n",
    ] {
        assert_eq!(
            parse_response(bad, "GET"),
            Err(Malformed),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

// @spec EGR-REQ-001
#[test]
fn req_001_targets() {
    assert_eq!(
        parse_target("CONNECT", "api.example.com:443").unwrap(),
        Target::Connect {
            host: "api.example.com".into(),
            port: 443
        }
    );
    assert_eq!(
        parse_target("CONNECT", "[2001:db8::1]:8443").unwrap(),
        Target::Connect {
            host: "2001:db8::1".into(),
            port: 8443
        }
    );
    assert_eq!(
        parse_target("GET", "http://a.example/x?y=1").unwrap(),
        Target::Absolute {
            https: false,
            host: "a.example".into(),
            port: 80,
            path: "/x?y=1".into(),
            authority: "a.example".into()
        }
    );
    assert_eq!(
        parse_target("POST", "https://a.example:8443").unwrap(),
        Target::Absolute {
            https: true,
            host: "a.example".into(),
            port: 8443,
            path: "/".into(),
            authority: "a.example:8443".into()
        }
    );
    for bad in [
        ("GET", "/x"),
        ("GET", "ftp://a.example/"),
        ("CONNECT", "a.example"),
        ("CONNECT", "a.example:0"),
        ("CONNECT", "a.example:99999"),
        ("GET", "http://u:p@a.example/"),
        ("GET", "*"),
    ] {
        assert!(parse_target(bad.0, bad.1).is_err(), "{bad:?}");
    }
}

// @spec EGR-TLS-006
#[test]
fn tls_006_h2_rules() {
    assert!(!upstream_h2_settings().enable_push);
    let h = |v: &[(&str, &str)]| {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect::<Vec<_>>()
    };
    assert!(
        check_h2_request(
            &h(&[
                (":method", "GET"),
                (":authority", "api.example.com"),
                (":path", "/"),
                ("accept", "*/*")
            ]),
            "api.example.com",
            443
        )
        .is_ok()
    );
    assert!(
        check_h2_request(
            &h(&[(":authority", "api.example.com"), ("te", "trailers")]),
            "api.example.com",
            443
        )
        .is_ok()
    );
    for bad in [
        h(&[
            (":authority", "api.example.com"),
            ("connection", "keep-alive"),
        ]),
        h(&[(":authority", "api.example.com"), ("keep-alive", "1")]),
        h(&[
            (":authority", "api.example.com"),
            ("transfer-encoding", "chunked"),
        ]),
        h(&[(":authority", "api.example.com"), ("te", "gzip")]),
        h(&[(":authority", "api.example.com"), ("Accept", "*/*")]),
        h(&[(":authority", "evil.example.com")]),
    ] {
        assert!(
            check_h2_request(&bad, "api.example.com", 443).is_err(),
            "{bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// DNS

struct FakeDns {
    calls: AtomicUsize,
    delay: Duration,
    fail: bool,
    /// While true, lookups block until the test opens the gate.
    closed: Mutex<bool>,
    gate: std::sync::Condvar,
}

impl FakeDns {
    fn open(&self) {
        *self.closed.lock().unwrap() = false;
        self.gate.notify_all();
    }
}

impl Lookup for FakeDns {
    fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut c = self.closed.lock().unwrap();
        while *c {
            c = self.gate.wait(c).unwrap();
        }
        drop(c);
        std::thread::sleep(self.delay);
        if self.fail || host.starts_with("nx") {
            return Err(std::io::Error::other("NXDOMAIN"));
        }
        Ok(vec![ip("93.184.216.34")])
    }
}

fn resolver(
    delay: Duration,
    cfg: DnsConfig,
) -> (Arc<Resolver>, Arc<FakeDns>, Arc<Mutex<Vec<Event>>>) {
    let f = Arc::new(FakeDns {
        calls: AtomicUsize::new(0),
        delay,
        fail: false,
        closed: Mutex::new(false),
        gate: std::sync::Condvar::new(),
    });
    let evs = Arc::new(Mutex::new(vec![]));
    let e2 = evs.clone();
    (
        Arc::new(Resolver::new(
            f.clone(),
            cfg,
            Arc::new(move |e| e2.lock().unwrap().push(e)),
        )),
        f,
        evs,
    )
}

// @spec EGR-DNS-001
#[test]
fn dns_001_pool_and_queue() {
    // The lookups block on a gate, so the pool and queue fill however slow the machine is.
    let (r, f, _) = resolver(Duration::from_millis(1), DnsConfig::default());
    *f.closed.lock().unwrap() = true;
    let spawn = |range: std::ops::Range<usize>| -> Vec<_> {
        range
            .map(|i| {
                let r = r.clone();
                std::thread::spawn(move || r.resolve(&format!("h{i}.example")))
            })
            .collect()
    };
    let wait = |done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    // Two phases: the workers take the first 4 before the rest arrive. Otherwise a slow machine
    // can queue all 68 before any worker starts, turning the last 4 away as Busy.
    let mut hs = spawn(0..4);
    wait(&|| f.calls.load(Ordering::SeqCst) == 4);
    hs.extend(spawn(4..68));
    // With the workers held at the gate, nothing leaves the queue.
    wait(&|| r.queued() == 64);
    assert_eq!(r.queued(), 64, "64 queued");
    assert_eq!(f.calls.load(Ordering::SeqCst), 4, "4 threads");
    assert_eq!(
        r.resolve("over.example"),
        Err(DnsError::Busy),
        "4 running + 64 queued"
    );
    f.open();
    for h in hs {
        assert!(h.join().unwrap().is_ok());
    }
    assert_eq!(DnsConfig::default().threads, 4);
    assert_eq!(DnsConfig::default().queue, 64);
}

// @spec EGR-DNS-002
#[test]
fn dns_002_timeout() {
    let (r, _, _) = resolver(
        Duration::from_millis(800),
        DnsConfig {
            timeout: Duration::from_millis(200),
            ..DnsConfig::default()
        },
    );
    let r2 = r.clone();
    let other = std::thread::spawn(move || r2.resolve("slow.example"));
    let t0 = Instant::now();
    assert_eq!(r.resolve("slow.example"), Err(DnsError::Timeout));
    assert!(t0.elapsed() < Duration::from_millis(500));
    assert_eq!(
        other.join().unwrap(),
        Err(DnsError::Timeout),
        "every waiter"
    );
    assert_eq!(DnsConfig::default().timeout, Duration::from_secs(5));
}

// @spec EGR-DNS-003
#[test]
fn dns_003_share_and_cache() {
    let (r, f, _) = resolver(
        Duration::from_millis(100),
        DnsConfig {
            ttl_ok: Duration::from_millis(300),
            ttl_err: Duration::from_millis(150),
            ..DnsConfig::default()
        },
    );
    let hs: Vec<_> = (0..5)
        .map(|_| {
            let r = r.clone();
            std::thread::spawn(move || r.resolve("same.example"))
        })
        .collect();
    for h in hs {
        h.join().unwrap().unwrap();
    }
    assert_eq!(f.calls.load(Ordering::SeqCst), 1, "shared");
    r.resolve("same.example").unwrap();
    assert_eq!(f.calls.load(Ordering::SeqCst), 1, "cached");
    std::thread::sleep(Duration::from_millis(350));
    r.resolve("same.example").unwrap();
    assert_eq!(f.calls.load(Ordering::SeqCst), 2, "expired");
    assert!(r.resolve("nx.example").is_err());
    assert!(r.resolve("nx.example").is_err());
    assert_eq!(f.calls.load(Ordering::SeqCst), 3, "failure cached");
    std::thread::sleep(Duration::from_millis(200));
    assert!(r.resolve("nx.example").is_err());
    assert_eq!(f.calls.load(Ordering::SeqCst), 4);
    let d = DnsConfig::default();
    assert_eq!(
        (d.ttl_ok, d.ttl_err),
        (Duration::from_secs(30), Duration::from_secs(5))
    );
}

// @spec EGR-DNS-004
#[test]
fn dns_004_recorded() {
    let (r, _, evs) = resolver(Duration::ZERO, DnsConfig::default());
    r.resolve("a.example").unwrap();
    let _ = r.resolve("nx.example");
    let e = evs.lock().unwrap();
    assert_eq!(
        e.iter().filter(|e| e.ty == EventType::DnsResolve).count(),
        2
    );
    assert!(format!("{:?}", e[0].data).contains("a.example"));
}

// ---------------------------------------------------------------------------------------------
// Upstream connect

// @spec EGR-DST-005, EGR-DST-006
#[test]
fn dst_005_006_staggered() {
    let a: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let b: SocketAddr = "192.0.2.2:443".parse().unwrap();
    let c: SocketAddr = "192.0.2.3:443".parse().unwrap();
    let tried = Arc::new(Mutex::new(vec![]));
    let t2 = tried.clone();
    let t0 = Instant::now();
    // `a` hangs, `b` answers after 50 ms.
    let r = staggered(
        &[a, b, c],
        Arc::new(move |s: SocketAddr| {
            t2.lock().unwrap().push((s, t0.elapsed()));
            if s == a {
                std::thread::sleep(Duration::from_secs(3));
                Err(std::io::Error::other("timeout"))
            } else {
                std::thread::sleep(Duration::from_millis(50));
                Ok(s)
            }
        }),
        Duration::from_millis(250),
        Duration::from_secs(10),
    );
    assert_eq!(r.unwrap(), b);
    let t = tried.lock().unwrap().clone();
    assert_eq!(
        t.iter().map(|x| x.0).collect::<Vec<_>>(),
        [a, b],
        "only checked addresses, in order"
    );
    assert!(
        t[1].1 >= Duration::from_millis(240) && t[1].1 < Duration::from_millis(600),
        "{t:?}"
    );
    // A fast failure moves on at once.
    let t0 = Instant::now();
    let r = staggered(
        &[a, b],
        Arc::new(move |s: SocketAddr| {
            if s == a {
                Err(std::io::Error::other("refused"))
            } else {
                Ok(s)
            }
        }),
        Duration::from_millis(250),
        Duration::from_secs(10),
    );
    assert_eq!(r.unwrap(), b);
    assert!(t0.elapsed() < Duration::from_millis(200));
    // Overall timeout.
    let t0 = Instant::now();
    let r = staggered(
        &[a],
        Arc::new(|_| -> std::io::Result<()> {
            std::thread::sleep(Duration::from_secs(3));
            Ok(())
        }),
        Duration::from_millis(250),
        Duration::from_millis(400),
    );
    assert!(r.is_err());
    assert!(t0.elapsed() < Duration::from_millis(1000));
    assert_eq!(egress::connect::CONNECT_TIMEOUT, Duration::from_secs(10));
}

// ---------------------------------------------------------------------------------------------
// Corporate proxy

fn env(pairs: &[(&str, &str)]) -> EnvSnapshot {
    EnvSnapshot::from_pairs(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())))
}

// @spec EGR-UP-001
#[test]
fn up_001_capture() {
    let (u, w) = from_env(&env(&[
        ("HTTPS_PROXY", "http://upper:1"),
        ("https_proxy", "http://lower:3128"),
        ("HTTP_PROXY", "http://plain:8080"),
        ("NO_PROXY", "internal.example"),
    ]));
    assert!(w.is_empty());
    assert_eq!(u.https.as_ref().unwrap().host, "lower");
    assert_eq!(u.https.as_ref().unwrap().port, 3128);
    assert_eq!(u.http.as_ref().unwrap().host, "plain");
    assert_eq!(u.no_proxy, ["internal.example"]);
    let (u, _) = from_env(&env(&[("ALL_PROXY", "http://all:3128")]));
    assert_eq!(
        u.https.as_ref().unwrap().host,
        "all",
        "all_proxy covers both"
    );
    assert_eq!(u.http.as_ref().unwrap().host, "all");
}

// @spec EGR-UP-002
#[test]
fn up_002_no_proxy_rules() {
    let (u, _) = from_env(&env(&[
        ("https_proxy", "http://p:3128"),
        ("http_proxy", "http://q:3128"),
        (
            "no_proxy",
            "internal.example, .corp.example,10.0.0.1,:8443x",
        ),
    ]));
    assert_eq!(u.for_dest("api.example.com", 443, true).unwrap().host, "p");
    assert_eq!(u.for_dest("api.example.com", 80, false).unwrap().host, "q");
    assert!(u.for_dest("internal.example", 443, true).is_none());
    assert!(
        u.for_dest("a.internal.example", 443, true).is_none(),
        "curl: a domain covers its subdomains"
    );
    assert!(u.for_dest("x.corp.example", 443, true).is_none());
    assert!(
        u.for_dest("corp.example", 443, true).is_none(),
        "curl strips the leading dot"
    );
    assert!(u.for_dest("notinternal.example", 443, true).is_some());
    assert!(u.for_dest("10.0.0.1", 443, true).is_none());
    let (all, _) = from_env(&env(&[("https_proxy", "http://p:3128"), ("no_proxy", "*")]));
    assert!(all.for_dest("anything.example", 443, true).is_none());
    let req = String::from_utf8(connect_request(
        u.https.as_ref().unwrap(),
        "api.example.com",
        443,
    ))
    .unwrap();
    assert!(
        req.starts_with("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n"),
        "{req}"
    );
    assert!(!req.contains("Proxy-Authorization"));
}

// @spec EGR-UP-003
#[test]
fn up_003_proxy_credentials() {
    let (u, _) = from_env(&env(&[("https_proxy", "http://corp%40user:p%3Ass@p:3128")]));
    let p = u.https.unwrap();
    assert_eq!(p.auth, Some(("corp@user".into(), "p:ss".into())));
    let req = String::from_utf8(connect_request(&p, "a.example", 443)).unwrap();
    let want = base64::engine::general_purpose::STANDARD.encode("corp@user:p:ss");
    assert!(
        req.contains(&format!("Proxy-Authorization: Basic {want}\r\n")),
        "{req}"
    );
    assert_eq!(
        auth_header(&p).unwrap().1,
        format!("Basic {want}").into_bytes()
    );
}

// @spec EGR-UP-004
#[test]
fn up_004_socks_ignored() {
    let (u, w) = from_env(&env(&[
        ("all_proxy", "socks5h://s:1080"),
        ("https_proxy", "socks5://s:1080"),
    ]));
    assert_eq!((u.https, u.http), (None, None));
    assert_eq!(w.len(), 1, "one warning: {w:?}");
    assert!(w[0].to_lowercase().contains("socks"));
}

// @spec EGR-UP-005
#[test]
fn up_005_chained_addresses() {
    assert_eq!(
        chained_addresses(Ok(vec![ip("127.0.0.1")])),
        Some(vec![ip("127.0.0.1")]),
        "checked like any other"
    );
    assert_eq!(
        chained_addresses(Err(DnsError::Failed("nx".into()))),
        None,
        "by hostname"
    );
    assert_eq!(chained_addresses(Err(DnsError::Timeout)), None);
}

// @spec EGR-UP-006
#[test]
fn up_006_auth_schemes() {
    let h = |v: &str| vec![("Proxy-Authenticate".to_string(), v.as_bytes().to_vec())];
    assert_eq!(connect_outcome(200, &[]), ConnectOutcome::Established);
    assert_eq!(connect_outcome(407, &h("NTLM")), ConnectOutcome::AuthScheme);
    assert_eq!(
        connect_outcome(407, &h("Negotiate")),
        ConnectOutcome::AuthScheme
    );
    assert_eq!(
        connect_outcome(407, &h("Basic realm=\"corp\"")),
        ConnectOutcome::Refused(407)
    );
    assert_eq!(connect_outcome(403, &[]), ConnectOutcome::Refused(403));
}

// ---------------------------------------------------------------------------------------------
// Mode

/// A real ClientHello from rustls.
#[allow(deprecated)]
pub fn client_hello(sni: &str, alpn: &[&[u8]]) -> Vec<u8> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    let ca = rcgen::CertificateParams::new(vec!["x.test".into()])
        .unwrap()
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    roots.add(ca.der().clone()).unwrap();
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut out = vec![];
    c.write_tls(&mut out).unwrap();
    out
}

// @spec EGR-MODE-001
#[test]
fn mode_001_choose() {
    let cred = [dom("api.openai.com", false, None)];
    let insp = [
        dom("api.deploy.example", false, None),
        dom("tracker.example", true, None),
    ];
    assert_eq!(choose("api.openai.com", 443, &cred, &insp), Mode::Intercept);
    assert_eq!(
        choose("api.deploy.example", 443, &cred, &insp),
        Mode::Intercept
    );
    assert_eq!(
        choose("x.tracker.example", 443, &cred, &insp),
        Mode::Intercept
    );
    for h in [
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "registry.npmjs.org",
        "upload.pypi.org",
        "crates.io",
    ] {
        assert_eq!(choose(h, 443, &[], &[]), Mode::Intercept, "{h}");
    }
    assert_eq!(
        choose("api.github.com", 443, &[], &[]),
        Mode::Tunnel,
        "exact list"
    );
    assert_eq!(choose("example.com", 443, &cred, &insp), Mode::Tunnel);
    assert_eq!(
        choose("api.openai.com", 8443, &cred, &insp),
        Mode::Tunnel,
        "port must match the destination"
    );
}

// @spec EGR-MODE-002
#[test]
fn mode_002_peek() {
    assert_eq!(egress::mode::PEEK_TIMEOUT, Duration::from_secs(10));
    let hello = client_hello("api.example.com", &[b"h2", b"http/1.1"]);
    assert_eq!(
        peek(&hello),
        Peek::Hello {
            sni: Some("api.example.com".into()),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
    );
    assert_eq!(peek(&hello[..20]), Peek::Incomplete);
    assert_eq!(peek(&hello[..3]), Peek::Incomplete);
    assert_eq!(peek(b"GET / HTTP/1.1\r\n"), Peek::NotTls);
    assert_eq!(peek(b"SSH-2.0-OpenSSH\r\n"), Peek::NotTls);
    // A hello split across two TLS records.
    let body = &hello[5..];
    let (a, b) = body.split_at(40);
    let mut split = vec![0x16, 0x03, 0x01, 0, a.len() as u8];
    split.extend(a);
    split.extend([0x16, 0x03, 0x01, (b.len() >> 8) as u8, b.len() as u8]);
    split.extend(b);
    assert!(matches!(peek(&split), Peek::Hello { sni: Some(_), .. }));
    assert_eq!(egress::mode::PEEK_TIMEOUT, Duration::from_secs(10));
}

// @spec EGR-MODE-003, EGR-MODE-004
#[test]
fn mode_003_004_check() {
    let h = |s: &str| normalize(s).unwrap();
    let hello = |sni: Option<&str>| Peek::Hello {
        sni: sni.map(String::from),
        alpn: vec![],
    };
    for m in [Mode::Tunnel, Mode::Intercept] {
        assert_eq!(
            check(&hello(Some("api.example.com")), &h("api.example.com"), m),
            Ok(())
        );
        assert_eq!(
            check(&hello(Some("evil.example.com")), &h("api.example.com"), m),
            Err("sni_mismatch")
        );
        assert_eq!(
            check(&hello(None), &h("api.example.com"), m),
            Err("sni_mismatch")
        );
        assert_eq!(check(&hello(None), &h("93.184.216.34"), m), Ok(()));
    }
    assert_eq!(
        check(
            &hello(Some("API.Example.com")),
            &h("api.example.com"),
            Mode::Tunnel
        ),
        Ok(()),
        "case-insensitive"
    );
    assert_eq!(
        check(&Peek::NotTls, &h("api.example.com"), Mode::Tunnel),
        Ok(())
    );
    assert_eq!(
        check(&Peek::NotTls, &h("api.example.com"), Mode::Intercept),
        Err("intercept_requires_tls")
    );
}

// ---------------------------------------------------------------------------------------------
// Agent environment

fn as_map(v: Vec<(String, Option<String>)>) -> std::collections::BTreeMap<String, Option<String>> {
    v.into_iter().collect()
}

// @spec EGR-ENV-001, EGR-ENV-002, EGR-ENV-003
#[test]
fn env_001_003_proxy_vars() {
    let m = as_map(egress::env::agent_env(
        "tok",
        41000,
        Path::new("/c/trust"),
        &env(&[("HTTPS_PROXY", "http://corp:1")]),
        &[],
        false,
    ));
    let url = "http://muzzle:tok@127.0.0.1:41000";
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "YARN_HTTP_PROXY",
        "YARN_HTTPS_PROXY",
        "CARGO_HTTP_PROXY",
        "PIP_PROXY",
    ] {
        assert_eq!(m[k].as_deref(), Some(url), "{k}");
    }
    for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        assert_eq!(m[k].as_deref(), Some("localhost,127.0.0.1,::1"), "{k}");
    }
    assert_eq!(m["NODE_USE_ENV_PROXY"].as_deref(), Some("1"));
}

// @spec EGR-ENV-002, EGR-ENV-003
#[test]
fn env_002_loopback_via_proxy_empties_no_proxy() {
    let m = as_map(egress::env::agent_env(
        "tok",
        41000,
        Path::new("/c/trust"),
        &env(&[("NO_PROXY", "localhost,.corp")]),
        &[],
        true,
    ));
    for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        assert_eq!(m[k].as_deref(), Some(""), "{k}");
    }
}

// @spec EGR-ENV-004
#[test]
fn env_004_trust_vars() {
    let m = as_map(egress::env::agent_env(
        "tok",
        41000,
        Path::new("/c/trust"),
        &env(&[("SSL_CERT_DIR", "/x")]),
        &[],
        false,
    ));
    for k in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "PIP_CERT",
        "GIT_SSL_CAINFO",
        "CARGO_HTTP_CAINFO",
        "AWS_CA_BUNDLE",
        "NIX_SSL_CERT_FILE",
        "DENO_CERT",
        "HEX_CACERTS_PATH",
    ] {
        assert_eq!(m[k].as_deref(), Some("/c/trust/bundle.pem"), "{k}");
    }
    assert_eq!(
        m["NODE_EXTRA_CA_CERTS"].as_deref(),
        Some("/c/trust/extra.pem")
    );
    assert_eq!(m["SSL_CERT_DIR"], None, "removed");
}

// @spec EGR-ENV-005
#[test]
fn env_005_git_config() {
    let inherited = env(&[
        ("GIT_CONFIG_COUNT", "2"),
        ("GIT_CONFIG_KEY_0", "a.b"),
        ("GIT_CONFIG_VALUE_0", "1"),
        ("GIT_CONFIG_KEY_1", "c.d"),
        ("GIT_CONFIG_VALUE_1", "2"),
    ]);
    let extra = vec![(
        "url.https://github.com/.insteadOf".to_string(),
        "git@github.com:".to_string(),
    )];
    let m = as_map(egress::env::agent_env(
        "tok",
        41000,
        Path::new("/t"),
        &inherited,
        &extra,
        false,
    ));
    assert_eq!(m["GIT_CONFIG_COUNT"].as_deref(), Some("4"));
    assert!(
        !m.contains_key("GIT_CONFIG_KEY_0") && !m.contains_key("GIT_CONFIG_KEY_1"),
        "inherited entries untouched"
    );
    assert_eq!(m["GIT_CONFIG_KEY_2"].as_deref(), Some("http.proxy"));
    assert_eq!(
        m["GIT_CONFIG_VALUE_2"].as_deref(),
        Some("http://muzzle:tok@127.0.0.1:41000")
    );
    assert_eq!(
        m["GIT_CONFIG_KEY_3"].as_deref(),
        Some("url.https://github.com/.insteadOf")
    );
    assert_eq!(m["GIT_CONFIG_VALUE_3"].as_deref(), Some("git@github.com:"));
    let m = as_map(egress::env::agent_env(
        "tok",
        1,
        Path::new("/t"),
        &env(&[]),
        &[],
        false,
    ));
    assert_eq!(
        (
            m["GIT_CONFIG_COUNT"].as_deref(),
            m["GIT_CONFIG_KEY_0"].as_deref()
        ),
        (Some("1"), Some("http.proxy"))
    );
}

// ---------------------------------------------------------------------------------------------
// Git over SSH

// @spec EGR-GIT-001
#[test]
fn git_001_rewrites() {
    let r = egress::git::ssh_rewrites(&[
        dom("github.com", false, None),
        dom("example.com", true, None),
        dom("git.corp.example", false, Some(8443)),
    ]);
    let want: Vec<(String, String)> = [
        ("url.https://github.com/.insteadOf", "git@github.com:"),
        ("url.https://github.com/.insteadOf", "ssh://git@github.com/"),
        ("url.https://github.com/.pushInsteadOf", "git@github.com:"),
        (
            "url.https://github.com/.pushInsteadOf",
            "ssh://git@github.com/",
        ),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    for w in &want {
        assert!(r.contains(w), "{w:?} in {r:?}");
    }
    assert!(
        !r.iter().any(|(k, _)| k.contains("example.com")),
        "no wildcards"
    );
    assert_eq!(
        r.iter()
            .filter(|(k, _)| k.contains("git.corp.example"))
            .count(),
        4
    );
}

// @spec EGR-GIT-002
#[test]
fn git_002_version() {
    assert_eq!(egress::git::version_ok("git version 2.31.0"), Some(true));
    assert_eq!(
        egress::git::version_ok("git version 2.39.5 (Apple Git-154)"),
        Some(true)
    );
    assert_eq!(egress::git::version_ok("git version 2.30.9"), Some(false));
    assert_eq!(egress::git::version_ok("git version 1.9"), Some(false));
    assert_eq!(egress::git::version_ok("nonsense"), None);
    let runs = Arc::new(AtomicUsize::new(0));
    let r2 = runs.clone();
    let v = egress::git::VersionCheck::new(Box::new(move || {
        r2.fetch_add(1, Ordering::SeqCst);
        Some("git version 2.25.1".into())
    }));
    assert_eq!(runs.load(Ordering::SeqCst), 0, "lazy");
    assert!(v.ensure().is_some_and(|w| w.contains("2.31")));
    assert_eq!(v.ensure(), None, "warned once");
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

// @spec EGR-GIT-003
#[test]
fn git_003_conflicts() {
    let text = "[url \"git@github.com:\"]\n\tpushInsteadOf = https://github.com/\n[url \"ssh://git@gitlab.com/\"]\n\tinsteadOf = https://gitlab.com/\n[url \"https://mirror.example/\"]\n\tinsteadOf = https://github.com/\n[url \"git@other.example:\"]\n\tinsteadOf = https://other.example/\n[core]\n\tfsmonitor = ./x\n";
    let w = egress::git::conflicts(
        Path::new("/home/u/.gitconfig"),
        text,
        &["github.com".into(), "gitlab.com".into()],
    );
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w.iter().all(|s| s.contains("/home/u/.gitconfig")));
    assert!(w[0].contains("pushInsteadOf") || w[1].contains("pushInsteadOf"));
    assert!(
        egress::git::conflicts(
            Path::new("x"),
            "[url \"git@github.com:\"\n",
            &["github.com".into()]
        )
        .is_empty(),
        "unparseable: nothing, no panic"
    );
}

/// A pkt-line stream: (payloads, flush positions as None).
fn pkts(mut b: &[u8]) -> Vec<Option<Vec<u8>>> {
    let mut out = vec![];
    while b.len() >= 4 {
        let n = usize::from_str_radix(std::str::from_utf8(&b[..4]).unwrap(), 16).unwrap();
        if n == 0 {
            out.push(None);
            b = &b[4..];
            continue;
        }
        out.push(Some(b[4..n].to_vec()));
        b = &b[n..];
    }
    assert!(b.is_empty(), "trailing bytes");
    out
}

fn push_body(caps: &str) -> Vec<u8> {
    let z = "0".repeat(40);
    let new = "1".repeat(40);
    let first = format!("{z} {new} refs/heads/main\0{caps}\n");
    let second = format!("{z} {new} refs/tags/v1\n");
    let mut b = format!(
        "{:04x}{first}{:04x}{second}0000",
        first.len() + 4,
        second.len() + 4
    )
    .into_bytes();
    b.extend_from_slice(b"PACK\0\0\0\x02");
    b
}

// @spec GATE-MSG-003, EGR-GIT-004
#[test]
fn msg_003_ci_refs_get_the_ci_action() {
    use egress::git::push_rejection_with;
    let text = "muzzle: POST github.com/o/r.git/git-receive-pack needs approval under gate rule git-push-ci\n";
    let what = vec![(
        "refs/heads/main".to_string(),
        "push changing CI definitions (.github/workflows/ci.yml)".to_string(),
    )];
    let report = |caps: &str, reason: &str, what: &[(String, String)]| -> Vec<String> {
        let out = push_rejection_with(
            "POST",
            "/o/r.git/git-receive-pack",
            &push_body(caps),
            text,
            reason,
            what,
        )
        .unwrap();
        let p = pkts(&out);
        let band1: Vec<u8> = if caps.contains("side-band") {
            p.iter()
                .flatten()
                .filter(|x| x[0] == 1)
                .flat_map(|x| x[1..].to_vec())
                .collect()
        } else {
            out.clone()
        };
        pkts(&band1)
            .into_iter()
            .flatten()
            .map(|x| String::from_utf8(x).unwrap())
            .collect()
    };
    for caps in ["report-status", "report-status side-band-64k"] {
        assert_eq!(
            report(caps, "denied_noninteractive", &what),
            [
                "unpack ok\n",
                "ng refs/heads/main muzzle: blocked: push changing CI definitions (.github/workflows/ci.yml), nobody at the terminal to approve\n",
                // A ref without a CI change keeps its own action.
                "ng refs/tags/v1 muzzle: blocked: push to tag v1, nobody at the terminal to approve\n",
            ],
            "{caps}"
        );
    }
    assert_eq!(
        report("report-status", "user_cancelled", &what)[1],
        "ng refs/heads/main muzzle: blocked: push changing CI definitions (.github/workflows/ci.yml), the developer said no\n"
    );
    // No overrides: the same as push_rejection.
    assert_eq!(
        push_rejection_with(
            "POST",
            "/o/r.git/git-receive-pack",
            &push_body("report-status"),
            text,
            "timeout",
            &[]
        ),
        egress::git::push_rejection(
            "POST",
            "/o/r.git/git-receive-pack",
            &push_body("report-status"),
            text,
            "timeout"
        )
    );
    // An override for a ref the push doesn't name changes nothing.
    let stray = vec![(
        "refs/heads/other".to_string(),
        "push changing CI definitions (x)".to_string(),
    )];
    assert!(
        !report("report-status", "timeout", &stray)
            .iter()
            .any(|l| l.contains("CI definitions"))
    );
    // An override can't smuggle a line break into the report.
    let evil = vec![(
        "refs/heads/main".to_string(),
        "x\nng refs/heads/zzz forged".to_string(),
    )];
    let r = report("report-status", "timeout", &evil);
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r.iter().all(|l| l.matches('\n').count() == 1), "{r:?}");
}

// @spec GATE-MSG-004, EGR-GIT-004
#[test]
fn msg_004_not_fetched_refs_get_the_fetch_hint() {
    use egress::git::push_rejection_with;
    let text = "muzzle: POST github.com/o/r.git/git-receive-pack refused: main changed on the host since your last fetch, so muzzle can't check this push's CI files; run git fetch and push again\n";
    let hint = vec![(
        "refs/heads/main".to_string(),
        "main changed on the host since your last fetch".to_string(),
    )];
    for caps in ["report-status", "report-status side-band-64k"] {
        let out = push_rejection_with(
            "POST",
            "/o/r.git/git-receive-pack",
            &push_body(caps),
            text,
            "ci_base_not_fetched",
            &hint,
        )
        .unwrap();
        let p = pkts(&out);
        let band1: Vec<u8> = if caps.contains("side-band") {
            p.iter()
                .flatten()
                .filter(|x| x[0] == 1)
                .flat_map(|x| x[1..].to_vec())
                .collect()
        } else {
            out.clone()
        };
        let lines: Vec<String> = pkts(&band1)
            .into_iter()
            .flatten()
            .map(|x| String::from_utf8(x).unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                "unpack ok\n",
                "ng refs/heads/main muzzle: blocked: main changed on the host since your last fetch, so muzzle can't check this push's CI files; run git fetch and push again\n",
                // The push's other refs keep GATE-MSG-002's line, with the same plain reason.
                "ng refs/tags/v1 muzzle: blocked: push to tag v1, so muzzle can't check this push's CI files; run git fetch and push again\n",
            ],
            "{caps}"
        );
    } // A hint can't smuggle a line into the report (defence in depth: names are escaped first).
    let evil = vec![(
        "refs/heads/main".to_string(),
        "main\nng refs/heads/zzz forged changed on the host since your last fetch".to_string(),
    )];
    let out = push_rejection_with(
        "POST",
        "/o/r.git/git-receive-pack",
        &push_body("report-status"),
        text,
        "ci_base_not_fetched",
        &evil,
    )
    .unwrap();
    let lines: Vec<String> = pkts(&out)
        .into_iter()
        .flatten()
        .map(|x| String::from_utf8(x).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(
        lines.iter().all(|l| l.matches('\n').count() == 1),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("ng refs/heads/zzz")),
        "{lines:?}"
    );
}

// @spec EGR-GIT-004, GATE-MSG-002
#[test]
fn git_004_refused_push_speaks_git() {
    use egress::git::push_rejection;
    let text = "muzzle: POST github.com/o/r.git/git-receive-pack needs approval under gate rule git-push-protected\nset its action to \"allow\" in your user config\n";
    // Not a push: no rewrite.
    assert!(
        push_rejection(
            "GET",
            "/o/r.git/info/refs?service=git-receive-pack",
            b"",
            text,
            "x"
        )
        .is_none()
    );
    assert!(
        push_rejection(
            "POST",
            "/o/r.git/git-upload-pack",
            &push_body("report-status"),
            text,
            "x"
        )
        .is_none()
    );
    assert!(push_rejection("POST", "/o/r.git/git-receive-pack", b"garbage", text, "x").is_none());

    // With a sideband: the text on band 2, the report on band 1.
    let out = push_rejection(
        "POST",
        "/o/r.git/git-receive-pack",
        &push_body("report-status side-band-64k agent=git/2.43.0"),
        text,
        "denied_noninteractive",
    )
    .unwrap();
    let p = pkts(&out);
    assert_eq!(p.last(), Some(&None));
    let band2: Vec<String> = p
        .iter()
        .flatten()
        .filter(|x| x[0] == 2)
        .map(|x| String::from_utf8_lossy(&x[1..]).into_owned())
        .collect();
    assert_eq!(band2.len(), 2);
    assert!(band2[0].starts_with("muzzle: POST github.com") && band2[0].ends_with('\n'));
    let band1: Vec<u8> = p
        .iter()
        .flatten()
        .filter(|x| x[0] == 1)
        .flat_map(|x| x[1..].to_vec())
        .collect();
    let report: Vec<String> = pkts(&band1)
        .into_iter()
        .flatten()
        .map(|x| String::from_utf8(x).unwrap())
        .collect();
    assert_eq!(
        report,
        [
            "unpack ok\n",
            "ng refs/heads/main muzzle: blocked: push to main, nobody at the terminal to approve\n",
            "ng refs/tags/v1 muzzle: blocked: push to tag v1, nobody at the terminal to approve\n"
        ]
    );

    // Without one: the report alone.
    let out = push_rejection(
        "POST",
        "/o/r.git/git-receive-pack",
        &push_body("report-status"),
        text,
        "user_cancelled",
    )
    .unwrap();
    let report: Vec<Option<String>> = pkts(&out)
        .into_iter()
        .map(|x| x.map(|v| String::from_utf8(v).unwrap()))
        .collect();
    assert_eq!(
        report,
        [
            Some("unpack ok\n".into()),
            Some(
                "ng refs/heads/main muzzle: blocked: push to main, the developer said no\n".into()
            ),
            Some("ng refs/tags/v1 muzzle: blocked: push to tag v1, the developer said no\n".into()),
            None
        ]
    );
}

// @spec GATE-MSG-002
#[test]
fn msg_002_refused_delete_names_the_branch() {
    let z = "0".repeat(40);
    let old = "1".repeat(40);
    let line = format!("{old} {z} refs/heads/keep\0report-status\n");
    let body = format!("{:04x}{line}0000", line.len() + 4).into_bytes();
    let out = egress::git::push_rejection(
        "POST",
        "/o/r.git/git-receive-pack",
        &body,
        "",
        "gate_denied:git-push-delete",
    )
    .unwrap();
    let s = String::from_utf8_lossy(&out);
    assert!(
        s.contains("ng refs/heads/keep muzzle: blocked: delete branch keep, rule git-push-delete refuses it\n"),
        "{s}"
    );
}

// A git push whose prompt timed out keeps GATE-MSG-002's ng line, not the 403 body's wording.
// @spec GATE-MSG-010
#[test]
fn msg_010_timed_out_push_keeps_its_ng_line() {
    let text = "muzzle: blocked: POST github.com/o/r.git/git-receive-pack needs approval under gate rule git-push-ci, and nobody answered muzzle's approval prompt within 60 s; run it again and answer the prompt, or raise [gating] prompt_timeout in your user config\n";
    let out = egress::git::push_rejection(
        "POST",
        "/o/r.git/git-receive-pack",
        &push_body("report-status"),
        text,
        "timeout",
    )
    .unwrap();
    let report: Vec<Option<String>> = pkts(&out)
        .into_iter()
        .map(|x| x.map(|v| String::from_utf8(v).unwrap()))
        .collect();
    assert_eq!(
        report,
        [
            Some("unpack ok\n".into()),
            Some("ng refs/heads/main muzzle: blocked: push to main, nobody answered the approval prompt in time\n".into()),
            Some("ng refs/tags/v1 muzzle: blocked: push to tag v1, nobody answered the approval prompt in time\n".into()),
            None
        ]
    );
}
