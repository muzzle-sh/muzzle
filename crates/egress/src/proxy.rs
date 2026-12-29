//! The proxy server: listener, per-connection pipeline, tunnels and interception (EGR-LSN,
//! EGR-REQ, EGR-MODE, EGR-TLS, EGR-FAIL).
//!
//! One thread per client connection, blocking I/O. HTTP/1.1 only towards both sides: the
//! client's `h2` ALPN offer is not passed upstream, so both ends settle on HTTP/1.1.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sandbox_core::audit::{Event, events, time};
use sandbox_core::cred::scrub::{self, ClientVersion, Decoder, Decoding};
use sandbox_core::gate::engine::{Grant, NetDescriptor, Verdict};
use sandbox_core::http::{BodyPrefix, Header, Request, Transport};
use sandbox_core::policy::DomainPattern;
use serde_json::Value;

use crate::addr::{self, AllowedBy};
use crate::auth::{AuthResult, FailureLimiter, PeerPorts, ProxyToken};
use crate::ca::{Ca, LeafCache};
use crate::connect::{ATTEMPT_DELAY, CONNECT_TIMEOUT, staggered};
use crate::dns::{DnsConfig, DnsError, Lookup, Resolver};
use crate::h2bridge;
use crate::host::{Host, allowed_by, normalize};
use crate::http1::{self, ChunkDecoder, ChunkEvent, Framing, Head, Malformed, ResponseHead};
use crate::mode::{self, Mode, Peek};
use crate::upstream::{ConnectOutcome, ProxyUrl, Upstream};

pub enum Listen {
    /// Linux: bind `127.0.0.1:0`.
    Loopback,
    /// macOS: the slot's pre-bound socket.
    Adopt(std::net::TcpListener),
}

/// Opens TCP connections to checked addresses (a test double maps them to local servers).
pub trait Dialer: Send + Sync {
    fn dial(&self, addr: SocketAddr) -> std::io::Result<TcpStream>;
}

pub struct Direct;

impl Dialer for Direct {
    fn dial(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
    }
}

/// Which loopback ports the agent may reach through the proxy (EGR-REQ-010).
pub trait Loopback: Send + Sync {
    /// `network.loopback_ports` lists the port.
    fn listed(&self, port: u16) -> bool;
    /// A session process is listening on the port right now (LNX-NET-009, MAC-NET-006).
    fn session_listened(&self, port: u16) -> bool;
    /// The client end of a proxy connection from `peer` to the proxy at `proxy` is held by a
    /// process inside the session's sandbox right now (MAC-NET-008). Asked for a request with
    /// no credentials (EGR-AUTH-007); Linux answers from published peer ports instead.
    fn peer_in_session(&self, peer: SocketAddr, proxy: SocketAddr) -> bool {
        let _ = (peer, proxy);
        false
    }
}

/// Rewrites intercepted response bytes (CRED's scrubber). Called with an empty slice at the end
/// of the body to flush what it holds back.
pub type Scrubber = Box<dyn FnMut(&[u8]) -> Vec<u8> + Send>;

/// A verdict, an observer for the answer, and `(ref, action)` pairs for a refused push.
pub type Decided = (
    Verdict,
    Option<Box<dyn crate::observe::ResponseObserver>>,
    Vec<(String, String)>,
);

/// GATE, CRED and AUD, as the proxy sees them.
pub trait ProxyHooks: Send + Sync {
    fn audit(&self, ev: Event);
    /// An exact-host session approval exists (GATE-NET-002).
    fn approved(&self, host: &str, port: u16) -> bool;
    /// The developer permanently allowlisted this exact host this session; it counts as an
    /// exact `network.allow` entry (EGR-DST-003).
    fn allowlisted(&self, host: &str, port: u16) -> bool {
        let _ = (host, port);
        false
    }
    fn network_access(&self, d: &NetDescriptor) -> Verdict;
    /// GATE evaluation, with CRED's checks and substitution (intercepted and forward requests).
    /// May edit `req`'s headers. CRED substitutes only on `Transport::VerifiedTls`.
    fn request(&self, req: &mut Request, transport: Transport) -> Verdict;
    /// `request`, plus an observer for the host's answer when GATE wants one (EGR-RESP-001).
    fn request_observed(
        &self,
        req: &mut Request,
        transport: Transport,
    ) -> (Verdict, Option<Box<dyn crate::observe::ResponseObserver>>) {
        (self.request(req, transport), None)
    }
    /// `request_observed`, plus the action each refused ref's `ng` line names when it isn't
    /// the one its ref update implies (GATE-MSG-003).
    fn request_refs(&self, req: &mut Request, transport: Transport) -> Decided {
        let (v, o) = self.request_observed(req, transport);
        (v, o, vec![])
    }
    /// A response scrubber for intercepted responses from `host` (decoded body bytes).
    fn scrubber(&self, host: &str) -> Option<Scrubber> {
        let _ = host;
        None
    }
    /// Server-to-client bytes of an upgraded (WebSocket) intercepted connection.
    fn ws_scrubber(&self, host: &str) -> Option<Scrubber> {
        let _ = host;
        None
    }
}

pub struct ProxyConfig {
    pub listen: Listen,
    pub token: ProxyToken,
    pub allow: Vec<DomainPattern>,
    pub credential_hosts: Vec<DomainPattern>,
    pub inspection_hosts: Vec<DomainPattern>,
    pub upstream: Upstream,
    pub ca: Arc<Ca>,
    /// Inherited CA certificates (DER), trusted for upstream verification as well.
    pub extra_roots: Vec<Vec<u8>>,
    pub lookup: Arc<dyn Lookup>,
    pub dns: DnsConfig,
    pub dialer: Arc<dyn Dialer>,
    /// Linux: the connect supervisor's published ports.
    pub peer_ports: Option<Arc<dyn PeerPorts>>,
    /// The platform's loopback answers; `None` reaches nothing on loopback.
    pub loopback: Option<Arc<dyn Loopback>>,
    /// How long to wait for a `CONNECT` client's first bytes: [`mode::PEEK_TIMEOUT`] (10 s,
    /// EGR-MODE-002) in sessions; tests shorten it.
    pub peek_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Http,
    Tunnel,
    Intercept,
}

struct Entry {
    kind: Kind,
    streams: Vec<TcpStream>,
}

pub(crate) struct Shared {
    token: ProxyToken,
    peek_timeout: Duration,
    /// HTTP/2 connection runtimes started (EGR-H2-002).
    pub(crate) h2_runtimes: AtomicU64,
    allow: Vec<DomainPattern>,
    credential_hosts: Vec<DomainPattern>,
    inspection_hosts: Vec<DomainPattern>,
    upstream: Upstream,
    ca: Arc<Ca>,
    extra_roots: Vec<Vec<u8>>,
    lookup: Arc<dyn Lookup>,
    dns_cfg: DnsConfig,
    dialer: Arc<dyn Dialer>,
    peer_ports: Option<Arc<dyn PeerPorts>>,
    loopback: Option<Arc<dyn Loopback>>,
    pub(crate) hooks: Arc<dyn ProxyHooks>,
    resolver: OnceLock<Resolver>,
    leaves: OnceLock<LeafCache>,
    tls_up: OnceLock<Result<Arc<rustls::ClientConfig>, String>>,
    pub(crate) degraded: AtomicBool,
    limiter: Mutex<FailureLimiter>,
    conns: Mutex<HashMap<u64, Entry>>,
    /// Set by `close_all` (under the `conns` lock): later arrivals are shut, not tracked.
    closed: AtomicBool,
    next_id: AtomicU64,
}

pub struct Proxy {
    sh: Arc<Shared>,
    addr: SocketAddr,
    /// Dropping the write end of the wake pipe stops the accept loop.
    wake: Mutex<Option<OwnedFd>>,
}

/// A refusal: status, reason, one-line body.
#[derive(Debug, Clone)]
struct Refusal {
    status: u16,
    reason: String,
    body: String,
}

/// How much of a refused push's pack is read and discarded before answering (EGR-GIT-004).
const GIT_DRAIN_LIMIT: usize = 512 << 20;

fn refusal(status: u16, reason: &str, body: String) -> Refusal {
    Refusal {
        status,
        reason: reason.into(),
        body,
    }
}

/// The addresses of a loopback target (`localhost`, or a loopback literal), if it is one.
fn loopback_target(host: &Host) -> Option<Vec<IpAddr>> {
    match host {
        Host::Name(n) if n == "localhost" => Some(vec![
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]),
        Host::Ip(ip) if ip.to_canonical().is_loopback() => Some(vec![ip.to_canonical()]),
        _ => None,
    }
}

fn loopback_refusal(hs: &str, port: u16) -> Refusal {
    refusal(
        403,
        "loopback_not_session_listener",
        format!(
            "muzzle: nothing started in this session is listening on {}; to reach a service outside the session, add {port} to network.loopback_ports",
            hostport(hs, port)
        ),
    )
}

/// How a destination is reached.
#[derive(Clone)]
struct Route {
    /// The checked addresses; `None` when chaining by hostname.
    addrs: Option<Vec<IpAddr>>,
    via: Option<ProxyUrl>,
    /// Allowed only as session-listened: check again once connected (EGR-REQ-010).
    recheck: bool,
}

/// What `net.request` records about a request.
pub(crate) struct Rec<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub target: &'a str,
    pub mode: &'a str,
    pub chained: bool,
}

/// The `ring` provider (REL-DEP-001's approved crypto); rustls deprecates it only for lacking
/// post-quantum key exchange.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn hostport(h: &str, port: u16) -> String {
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

fn header<'a>(h: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

fn has_token(h: &[(String, Vec<u8>)], name: &str, token: &str) -> bool {
    h.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .any(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        })
}

fn error_response(r: &Refusal, close: bool) -> Vec<u8> {
    let mut extra = vec![("X-Muzzle-Denied", r.reason.as_str())];
    if close {
        extra.push(("Connection", "close"));
    }
    // Denials explain themselves in one line (EGR-REQ-008), as JSON to clients that read only
    // JSON (EGR-REQ-011); protocol errors carry the reason in the header only.
    // @spec EGR-REQ-008, EGR-REQ-011
    if matches!(r.status, 403 | 421 | 503) {
        let (ct, body) = http1::denial_body(&format!("{}\n", r.body.trim_end()), JSON_BODY.get());
        http1::response_typed(r.status, ct, &extra, &body)
    } else {
        http1::response(r.status, &extra, "")
    }
}

impl Shared {
    pub(crate) fn record(&self, r: &Rec, decision: &str, reason: Option<&str>) {
        let url = if r.host.is_empty() {
            String::new()
        } else {
            format!("{}://{}{}", r.scheme, hostport(r.host, r.port), r.target)
        };
        let mut ev = events::net_request(time::now_ns(), r.method, &url, decision);
        ev.data.insert("mode".into(), Value::String(r.mode.into()));
        ev.data.insert("chained".into(), Value::Bool(r.chained));
        if !r.host.is_empty() {
            ev.data
                .insert("dest".into(), Value::String(hostport(r.host, r.port)));
        }
        if let Some(reason) = reason {
            ev.data
                .insert("reason".into(), Value::String(reason.into()));
        }
        // The proxy-level request of a connection served by peer attribution (EGR-AUTH-007).
        if CLIENT_PEER.get() && (r.method == "CONNECT" || r.mode == "forward") {
            ev.data
                .insert("client".into(), Value::String("peer".into()));
        }
        self.hooks.audit(ev);
    }

    fn resolver(&self) -> &Resolver {
        self.resolver.get_or_init(|| {
            let hooks = self.hooks.clone();
            Resolver::new(
                self.lookup.clone(),
                self.dns_cfg,
                Arc::new(move |e| hooks.audit(e)),
            )
        })
    }

    fn leaves(&self) -> &LeafCache {
        self.leaves
            .get_or_init(|| LeafCache::new(self.ca.clone(), crate::ca::LEAF_CACHE))
    }

    // Registry ---------------------------------------------------------------------------------

    fn register(self: &Arc<Self>, s: &TcpStream) -> ConnGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let streams = s.try_clone().map(|c| vec![c]).unwrap_or_default();
        let mut conns = lock(&self.conns);
        // Accepted before close_all but registering after it: close it too (EGR-FAIL-003).
        if self.closed.load(Ordering::SeqCst) {
            let _ = s.shutdown(Shutdown::Both);
        } else {
            conns.insert(
                id,
                Entry {
                    kind: Kind::Http,
                    streams,
                },
            );
        }
        drop(conns);
        ConnGuard {
            sh: self.clone(),
            id,
        }
    }

    /// Track another socket of connection `id`; `false` (and the socket shut) when the
    /// connection has been closed meanwhile.
    fn add_stream(&self, id: u64, s: &TcpStream) -> bool {
        let mut c = lock(&self.conns);
        match c.get_mut(&id) {
            Some(e) => {
                if let Ok(x) = s.try_clone() {
                    e.streams.push(x);
                }
                if self.degraded.load(Ordering::SeqCst) && e.kind != Kind::Http {
                    for s in &e.streams {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    return false;
                }
                true
            }
            None => {
                let _ = s.shutdown(Shutdown::Both);
                false
            }
        }
    }

    fn set_kind(&self, id: u64, kind: Kind) {
        if let Some(e) = lock(&self.conns).get_mut(&id) {
            e.kind = kind;
        }
    }

    // Admission --------------------------------------------------------------------------------

    /// Allowlist, approvals, GATE and the destination checks (EGR-REQ-005..008, EGR-DST,
    /// EGR-UP-005).
    // @spec EGR-DNS-005, EGR-REQ-007, EGR-DST-003, EGR-DST-004
    fn admit(&self, host: &Host, port: u16, tls: bool) -> Result<Route, Refusal> {
        let hs = host.as_str();
        let blocked = || {
            refusal(
                403,
                "destination_address_blocked",
                format!(
                    "muzzle: {} resolves only to addresses muzzle never connects to",
                    hostport(&hs, port)
                ),
            )
        };
        if let Some(addrs) = loopback_target(host) {
            return self.admit_loopback(&hs, port, addrs);
        }
        if let Host::Ip(ip) = host
            && addr::literal_blocked(*ip)
        {
            return Err(blocked());
        }
        let exact = self
            .allow
            .iter()
            .any(|p| !p.wildcard && allowed_by(p, host, port));
        let listed = exact || self.allow.iter().any(|p| allowed_by(p, host, port));
        let approved = self.hooks.approved(&hs, port);
        let literal = matches!(host, Host::Ip(_));
        // Private addresses need an exact allow entry, or an approval of the literal itself: a
        // hostname is approved without the developer seeing where it resolves (EGR-DST-003).
        let mut by_exact = exact || self.hooks.allowlisted(&hs, port) || (literal && approved);
        // GATE decides before any lookup: resolving a name the policy refuses would carry its
        // labels to a nameserver (EGR-DNS-005).
        if !(listed || approved) {
            let private_addr = match host {
                Host::Ip(ip) if addr::classify(*ip) == addr::AddrClass::Private => Some(*ip),
                _ => None,
            };
            let d = NetDescriptor {
                host: hs.clone(),
                port,
                private_addr,
                process: None,
                placeholder_seen: false,
            };
            match self.hooks.network_access(&d) {
                Verdict::Allow(g) => {
                    by_exact |= literal || g == Some(Grant::Allowlist);
                }
                Verdict::Deny { reason, .. } => {
                    let entry = if port == 443 {
                        hs.clone()
                    } else {
                        hostport(&hs, port)
                    };
                    return Err(refusal(
                        403,
                        &reason,
                        format!(
                            "muzzle: {} is not allowed; add \"{entry}\" to network.allow to allow it",
                            hostport(&hs, port)
                        ),
                    ));
                }
            }
        }
        let via = self.upstream.for_dest(&hs, port, tls).cloned();
        let resolved = match host {
            Host::Ip(ip) => Ok(vec![*ip]),
            Host::Name(n) => self.resolver().resolve(n),
        };
        let addrs = match (&via, resolved) {
            (Some(_), r) => crate::upstream::chained_addresses(r),
            (None, Ok(a)) => Some(a),
            (None, Err(DnsError::Busy)) => {
                return Err(refusal(
                    503,
                    "dns_busy",
                    format!("muzzle: too many DNS lookups in flight; retry {hs}"),
                ));
            }
            (None, Err(DnsError::Timeout)) => {
                return Err(refusal(
                    502,
                    "dns_timeout",
                    format!("muzzle: DNS lookup for {hs} timed out"),
                ));
            }
            (None, Err(DnsError::Failed(e))) => {
                return Err(refusal(
                    502,
                    "dns_failed",
                    format!("muzzle: can't resolve {hs}: {e}"),
                ));
            }
        };
        let addrs = match addrs {
            Some(a) => {
                let by = if by_exact {
                    AllowedBy::Exact
                } else {
                    AllowedBy::Wildcard
                };
                match addr::usable(&a, by) {
                    Ok(u) => Some(u),
                    Err(_) => {
                        // Refused only for lack of an exact entry: say which entry would do.
                        let private = a
                            .iter()
                            .find(|x| addr::classify(**x) == addr::AddrClass::Private);
                        return Err(match private {
                            Some(ip) if !by_exact => {
                                let entry = if port == 443 {
                                    hs.clone()
                                } else {
                                    hostport(&hs, port)
                                };
                                refusal(
                                    403,
                                    "private_address_needs_allow",
                                    format!(
                                        "muzzle: {} resolves to a private network address ({ip}); add \"{entry}\" to network.allow to reach it",
                                        hostport(&hs, port)
                                    ),
                                )
                            }
                            _ => blocked(),
                        });
                    }
                }
            }
            None => None,
        };
        Ok(Route {
            addrs,
            via,
            recheck: false,
        })
    }

    /// The agent's own servers and `network.loopback_ports`: never through an upstream proxy,
    /// never via GATE's network-access decision (EGR-REQ-010).
    // @spec EGR-REQ-010
    fn admit_loopback(&self, hs: &str, port: u16, addrs: Vec<IpAddr>) -> Result<Route, Refusal> {
        let lb = self.loopback.as_deref();
        let listed = lb.is_some_and(|l| l.listed(port));
        if !listed && !lb.is_some_and(|l| l.session_listened(port)) {
            return Err(loopback_refusal(hs, port));
        }
        Ok(Route {
            addrs: Some(addrs),
            via: None,
            recheck: !listed,
        })
    }

    // Upstream connections ---------------------------------------------------------------------

    fn dial_addrs(&self, addrs: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
        let sa: Vec<SocketAddr> = addrs.iter().map(|a| SocketAddr::new(*a, port)).collect();
        let s = if sa.len() == 1 {
            self.dialer.dial(sa[0])?
        } else {
            let d = self.dialer.clone();
            staggered(
                &sa,
                Arc::new(move |a| d.dial(a)),
                ATTEMPT_DELAY,
                CONNECT_TIMEOUT,
            )?
        };
        let _ = s.set_nodelay(true);
        keepalive(&s);
        Ok(s)
    }

    /// A TCP connection to the destination: direct, or through the corporate proxy (`CONNECT`
    /// when `tunnel`, else a connection to the proxy for an absolute-form request).
    fn dial(
        &self,
        host: &Host,
        port: u16,
        route: &Route,
        tunnel: bool,
    ) -> Result<TcpStream, Refusal> {
        let hs = host.as_str();
        let Some(p) = &route.via else {
            let addrs = route.addrs.as_deref().unwrap_or(&[]);
            let s = self.dial_addrs(addrs, port).map_err(|e| {
                refusal(
                    502,
                    "upstream_connect_failed",
                    format!("muzzle: can't connect to {}: {e}", hostport(&hs, port)),
                )
            })?;
            // The listener checked before the connect may have been replaced during it.
            if route.recheck
                && !self
                    .loopback
                    .as_deref()
                    .is_some_and(|l| l.session_listened(port))
            {
                let _ = s.shutdown(Shutdown::Both);
                return Err(loopback_refusal(&hs, port));
            }
            return Ok(s);
        };
        let unreachable = |e: String| {
            refusal(
                502,
                "upstream_proxy_unreachable",
                format!(
                    "muzzle: can't reach the upstream proxy {}: {e}",
                    hostport(&p.host, p.port)
                ),
            )
        };
        let paddrs = match p.host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => self
                .resolver()
                .resolve(&p.host)
                .map_err(|e| unreachable(format!("{e:?}")))?,
        };
        let mut s = self
            .dial_addrs(&paddrs, p.port)
            .map_err(|e| unreachable(e.to_string()))?;
        if !tunnel {
            return Ok(s);
        }
        let e = |x: std::io::Error| unreachable(x.to_string());
        s.write_all(&crate::upstream::connect_request(p, &hs, port))
            .map_err(e)?;
        let _ = s.set_read_timeout(Some(CONNECT_TIMEOUT));
        let mut buf = Vec::new();
        let head = read_head(&mut s, &mut buf, |b| http1::parse_response(b, "CONNECT"));
        let _ = s.set_read_timeout(None);
        let (h, _, _) = match head {
            Ok(Some(h)) => h,
            _ => {
                return Err(refusal(
                    502,
                    "upstream_proxy_malformed",
                    format!(
                        "muzzle: the upstream proxy {} sent no valid response to CONNECT",
                        hostport(&p.host, p.port)
                    ),
                ));
            }
        };
        match crate::upstream::connect_outcome(h.status, &h.headers) {
            ConnectOutcome::Established => Ok(s),
            ConnectOutcome::AuthScheme => Err(refusal(
                502,
                "upstream_proxy_auth",
                format!(
                    "muzzle: the upstream proxy {} requires an authentication scheme other than Basic",
                    hostport(&p.host, p.port)
                ),
            )),
            ConnectOutcome::Refused(st) => Err(refusal(
                502,
                "upstream_proxy_refused",
                format!(
                    "muzzle: the upstream proxy refused CONNECT {} ({st})",
                    hostport(&hs, port)
                ),
            )),
        }
    }

    fn tls_base(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        self.tls_up
            .get_or_init(|| {
                let provider = ring_provider();
                let roots: Vec<CertificateDer<'static>> = self
                    .extra_roots
                    .iter()
                    .map(|d| CertificateDer::from(d.clone()))
                    .collect();
                let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(
                    roots,
                    provider.clone(),
                )
                .map_err(|e| e.to_string())?;
                let cfg = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
                    .with_no_client_auth();
                Ok(Arc::new(cfg))
            })
            .clone()
    }

    /// TLS to the upstream with full verification (EGR-TLS-004/005).
    fn tls_upstream(
        &self,
        s: TcpStream,
        host: &Host,
        alpn: &[Vec<u8>],
    ) -> Result<Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>, Refusal> {
        let hs = host.as_str();
        let fail = |reason: &str, e: String| {
            refusal(502, reason, format!("muzzle: TLS to {hs} failed: {e}"))
        };
        let mut cfg = (*self
            .tls_base()
            .map_err(|e| fail("upstream_tls_failed", e))?)
        .clone();
        cfg.alpn_protocols = alpn.to_vec();
        let name = match host {
            Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
            Host::Name(n) => ServerName::try_from(n.clone())
                .map_err(|e| fail("upstream_tls_failed", e.to_string()))?,
        };
        let conn = rustls::ClientConnection::new(Arc::new(cfg), name)
            .map_err(|e| fail("upstream_tls_failed", e.to_string()))?;
        let mut t = Box::new(rustls::StreamOwned::new(conn, s));
        let _ = t.sock.set_read_timeout(Some(CONNECT_TIMEOUT));
        while t.conn.is_handshaking() {
            if let Err(e) = t.conn.complete_io(&mut t.sock) {
                let reason = match e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
                    Some(rustls::Error::InvalidCertificate(_)) => "upstream_tls_invalid",
                    _ => "upstream_tls_failed",
                };
                return Err(fail(reason, e.to_string()));
            }
        }
        let _ = t.sock.set_read_timeout(None);
        Ok(t)
    }
}

struct ConnGuard {
    sh: Arc<Shared>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        lock(&self.sh.conns).remove(&self.id);
    }
}

// ---------------------------------------------------------------------------------------------
// Streams

/// The client socket with the bytes already read in front.
struct Prefixed {
    pre: Vec<u8>,
    pos: usize,
    s: TcpStream,
}

impl Read for Prefixed {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.pre.len() {
            let n = b.len().min(self.pre.len() - self.pos);
            b[..n].copy_from_slice(&self.pre[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.s.read(b)
    }
}

impl Write for Prefixed {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.s.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.s.flush()
    }
}

impl AsRawFd for Prefixed {
    fn as_raw_fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }
}

enum Up {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Up {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Up::Plain(s) => s.read(b),
            Up::Tls(t) => t.read(b),
        }
    }
}

impl Write for Up {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Up::Plain(s) => s.write(b),
            Up::Tls(t) => t.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Up::Plain(s) => s.flush(),
            Up::Tls(t) => t.flush(),
        }
    }
}

impl Up {
    fn tcp(&self) -> &TcpStream {
        match self {
            Up::Plain(s) => s,
            Up::Tls(t) => &t.sock,
        }
    }
}

/// An upstream connection with its read buffer.
struct UpConn {
    io: Up,
    buf: Vec<u8>,
    /// (https, host, port) for forward-request reuse.
    key: (bool, String, u16),
}

/// The client side of an HTTP exchange.
trait Client: Read + Write {}
impl<T: Read + Write> Client for T {}

/// Read until `parse` yields a head. `Ok(None)` on EOF or a read error.
fn read_head<T>(
    s: &mut dyn Read,
    buf: &mut Vec<u8>,
    parse: impl Fn(&[u8]) -> Result<Option<T>, Malformed>,
) -> Result<Option<T>, Malformed> {
    let mut tmp = [0u8; 16384];
    loop {
        if !buf.is_empty()
            && let Some(t) = parse(buf)?
        {
            return Ok(Some(t));
        }
        match s.read(&mut tmp) {
            Ok(0) => return Ok(None),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Ok(None),
        }
    }
}

#[derive(Debug)]
enum BodyErr {
    Malformed,
    Eof,
}

/// A message body being read: decoded pieces in order.
struct Body {
    kind: BodyKind,
    pending: VecDeque<Vec<u8>>,
    trailers: Vec<(String, Vec<u8>)>,
}

enum BodyKind {
    None,
    Len(u64),
    Chunked(ChunkDecoder, bool),
    Close(bool),
}

impl Body {
    fn new(f: Framing) -> Body {
        let kind = match f {
            Framing::None | Framing::Length(0) => BodyKind::None,
            Framing::Length(n) => BodyKind::Len(n),
            Framing::Chunked => BodyKind::Chunked(ChunkDecoder::default(), false),
            Framing::Close => BodyKind::Close(false),
        };
        Body {
            kind,
            pending: VecDeque::new(),
            trailers: vec![],
        }
    }

    fn next(&mut self, s: &mut dyn Read, buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, BodyErr> {
        let mut tmp = [0u8; 16384];
        loop {
            if let Some(p) = self.pending.pop_front() {
                return Ok(Some(p));
            }
            match &mut self.kind {
                BodyKind::None => return Ok(None),
                BodyKind::Len(0) => return Ok(None),
                BodyKind::Len(left) => {
                    if !buf.is_empty() {
                        let n = (*left).min(buf.len() as u64) as usize;
                        *left -= n as u64;
                        return Ok(Some(buf.drain(..n).collect()));
                    }
                }
                BodyKind::Chunked(_, true) => return Ok(None),
                BodyKind::Chunked(dec, done) => {
                    if !buf.is_empty() {
                        let (ev, fin) = dec
                            .push(&std::mem::take(buf))
                            .map_err(|_| BodyErr::Malformed)?;
                        for e in ev {
                            match e {
                                ChunkEvent::Data(d) => self.pending.push_back(d),
                                ChunkEvent::Trailers(t) => self.trailers = t,
                            }
                        }
                        if fin {
                            *done = true;
                            *buf = dec.leftover();
                        }
                        continue;
                    }
                }
                BodyKind::Close(true) => return Ok(None),
                BodyKind::Close(_) => {
                    if !buf.is_empty() {
                        return Ok(Some(std::mem::take(buf)));
                    }
                }
            }
            match s.read(&mut tmp) {
                Ok(0) | Err(_) => {
                    if let BodyKind::Close(done) = &mut self.kind {
                        *done = true;
                        continue;
                    }
                    return Err(BodyErr::Eof);
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    }
}

fn write_head_resp(h: &ResponseHead) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", h.status, h.reason).into_bytes();
    for (k, v) in &h.headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

// ---------------------------------------------------------------------------------------------
// Bidirectional copy

/// Copy both ways until both directions end, without parsing (EGR-MODE-005). Optional TLS on
/// either side; `b_to_a` rewrites what flows from `b` to `a`.
#[allow(clippy::needless_range_loop)]
fn pump(a: &mut dyn PumpSide, b: &mut dyn PumpSide, mut b_to_a: Option<Scrubber>) {
    let mut open = [true, true];
    loop {
        // Drain what TLS already decrypted before polling.
        for dir in 0..2 {
            if !open[dir] {
                continue;
            }
            let (src, dst): (&mut dyn PumpSide, &mut dyn PumpSide) = if dir == 0 {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            match src.buffered() {
                Some(d) if !d.is_empty() => {
                    let d = if dir == 1 {
                        b_to_a.as_mut().map(|f| f(&d)).unwrap_or(d)
                    } else {
                        d
                    };
                    if dst.send(&d).is_err() {
                        return;
                    }
                }
                _ => {}
            }
        }
        if !open[0] && !open[1] {
            return;
        }
        let mut fds = [
            libc::pollfd {
                fd: if open[0] { a.fd() } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if open[1] { b.fd() } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfd entries.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        for dir in 0..2 {
            if !open[dir] || fds[dir].revents == 0 {
                continue;
            }
            let (src, dst): (&mut dyn PumpSide, &mut dyn PumpSide) = if dir == 0 {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            match src.recv() {
                Ok(Some(d)) => {
                    let d = if dir == 1 {
                        b_to_a.as_mut().map(|f| f(&d)).unwrap_or(d)
                    } else {
                        d
                    };
                    if !d.is_empty() && dst.send(&d).is_err() {
                        return;
                    }
                }
                Ok(None) | Err(_) => {
                    open[dir] = false;
                    if dir == 1
                        && let Some(f) = b_to_a.as_mut()
                    {
                        let rest = f(&[]);
                        if !rest.is_empty() {
                            let _ = dst.send(&rest);
                        }
                    }
                    dst.close_write();
                }
            }
        }
    }
}

trait PumpSide {
    fn fd(&self) -> RawFd;
    /// Plaintext already buffered (TLS).
    fn buffered(&mut self) -> Option<Vec<u8>>;
    /// One read: `Ok(None)` at EOF.
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>>;
    fn send(&mut self, d: &[u8]) -> std::io::Result<()>;
    fn close_write(&mut self);
}

impl PumpSide for TcpStream {
    fn fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn buffered(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut b = vec![0u8; 32768];
        let n = self.read(&mut b)?;
        if n == 0 {
            return Ok(None);
        }
        b.truncate(n);
        Ok(Some(b))
    }
    fn send(&mut self, d: &[u8]) -> std::io::Result<()> {
        self.write_all(d)
    }
    fn close_write(&mut self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

struct TlsSide<'a, C, S> {
    conn: &'a mut C,
    sock: &'a mut S,
    tcp: RawFd,
}

impl<C, S, D> PumpSide for TlsSide<'_, C, S>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
    S: Read + Write,
    D: rustls::SideData,
{
    fn fd(&self) -> RawFd {
        self.tcp
    }
    fn buffered(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut b = [0u8; 16384];
        loop {
            match self.conn.reader().read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&b[..n]),
            }
        }
        Some(out)
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let n = self.conn.read_tls(self.sock)?;
        let st = self
            .conn
            .process_new_packets()
            .map_err(std::io::Error::other)?;
        let mut out = self.buffered().unwrap_or_default();
        while self.conn.wants_write() {
            self.conn.write_tls(self.sock)?;
        }
        if out.is_empty() && (n == 0 || st.peer_has_closed()) {
            return Ok(None);
        }
        Ok(Some(std::mem::take(&mut out)))
    }
    fn send(&mut self, d: &[u8]) -> std::io::Result<()> {
        self.conn.writer().write_all(d)?;
        while self.conn.wants_write() {
            self.conn.write_tls(self.sock)?;
        }
        Ok(())
    }
    fn close_write(&mut self) {
        self.conn.send_close_notify();
        while self.conn.wants_write() {
            if self.conn.write_tls(self.sock).is_err() {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Connection handling

/// Per-session context of an HTTP exchange.
struct Ctx<'a> {
    host: &'a Host,
    port: u16,
    https: bool,
    mode: &'a str,
    transport: Transport,
}

impl Proxy {
    // @spec EGR-LSN-001, EGR-LSN-002, EGR-REQ-001, EGR-REQ-007, EGR-REQ-009, EGR-MODE-005
    pub fn start(cfg: ProxyConfig, hooks: Arc<dyn ProxyHooks>) -> std::io::Result<Proxy> {
        let listener = match cfg.listen {
            Listen::Loopback => TcpListener::bind("127.0.0.1:0")?,
            Listen::Adopt(l) => l,
        };
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let mut p = [0 as RawFd; 2];
        // SAFETY: p has room for two fds.
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: freshly created and owned here.
        let (rd, wr) = unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
        for fd in p {
            // SAFETY: valid fds.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let sh = Arc::new(Shared {
            token: cfg.token,
            peek_timeout: cfg.peek_timeout,
            h2_runtimes: AtomicU64::new(0),
            allow: cfg.allow,
            credential_hosts: cfg.credential_hosts,
            inspection_hosts: cfg.inspection_hosts,
            upstream: cfg.upstream,
            ca: cfg.ca,
            extra_roots: cfg.extra_roots,
            lookup: cfg.lookup,
            dns_cfg: cfg.dns,
            dialer: cfg.dialer,
            peer_ports: cfg.peer_ports,
            loopback: cfg.loopback,
            hooks,
            resolver: OnceLock::new(),
            leaves: OnceLock::new(),
            tls_up: OnceLock::new(),
            degraded: AtomicBool::new(false),
            limiter: Mutex::new(FailureLimiter::default()),
            conns: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
        });
        let s2 = sh.clone();
        std::thread::Builder::new()
            .name("muzzle-proxy".into())
            .spawn(move || accept_loop(s2, listener, rd))?;
        Ok(Proxy {
            sh,
            addr,
            wake: Mutex::new(Some(wr)),
        })
    }
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
    /// How many HTTP/2 connection runtimes this proxy has started (EGR-H2-002).
    pub fn h2_runtimes(&self) -> u64 {
        self.sh.h2_runtimes.load(Ordering::SeqCst)
    }
    /// `503 audit_degraded` for new requests; close every tunnel and intercepted connection.
    // @spec EGR-FAIL-001, EGR-FAIL-002
    pub fn set_degraded(&self) {
        self.sh.degraded.store(true, Ordering::SeqCst);
        for e in lock(&self.sh.conns)
            .values()
            .filter(|e| e.kind != Kind::Http)
        {
            for s in &e.streams {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
    // @spec EGR-LSN-003
    pub fn stop_accepting(&self) {
        lock(&self.wake).take();
    }
    /// PROC's forced phase ended.
    // @spec EGR-FAIL-003
    pub fn close_all(&self) {
        self.stop_accepting();
        let all: Vec<Entry> = {
            let mut conns = lock(&self.sh.conns);
            self.sh.closed.store(true, Ordering::SeqCst);
            conns.drain().map(|(_, e)| e).collect()
        };
        for e in all {
            for s in &e.streams {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    }
    pub fn open_connections(&self) -> usize {
        lock(&self.sh.conns).len()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop_accepting();
    }
}

fn accept_loop(sh: Arc<Shared>, l: TcpListener, wake: OwnedFd) {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid pollfd entries.
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        let stopping = fds[1].revents != 0;
        // Connections the kernel completed before the stop are still served.
        loop {
            match l.accept() {
                Ok((c, peer)) => {
                    let _ = c.set_nonblocking(false);
                    let _ = c.set_nodelay(true);
                    let guard = sh.register(&c);
                    let s2 = sh.clone();
                    let spawned = std::thread::Builder::new()
                        .name("muzzle-proxy-conn".into())
                        .spawn(move || {
                            let _g = guard;
                            handle(&s2, _g.id, c, peer);
                        });
                    if spawned.is_err() {
                        continue;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if stopping {
            // A connection whose handshake the client already saw can reach the accept queue a
            // moment later (macOS loopback); take those before closing, so they aren't reset.
            let until = Instant::now() + std::time::Duration::from_millis(20);
            while Instant::now() < until {
                let mut f = [libc::pollfd {
                    fd: l.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                }];
                // SAFETY: one valid pollfd entry.
                if unsafe { libc::poll(f.as_mut_ptr(), 1, 5) } > 0
                    && let Ok((c, peer)) = l.accept()
                {
                    let _ = c.set_nonblocking(false);
                    let guard = sh.register(&c);
                    let s2 = sh.clone();
                    let _ = std::thread::Builder::new()
                        .name("muzzle-proxy-conn".into())
                        .spawn(move || {
                            let _g = guard;
                            handle(&s2, _g.id, c, peer);
                        });
                }
            }
            return; // the listener closes here
        }
    }
}

thread_local! {
    /// The request this connection thread is serving was let in by peer attribution, not the
    /// token (EGR-AUTH-007). Each proxy connection is served on its own thread.
    static CLIENT_PEER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The request this connection thread is serving wants denial bodies as JSON
    /// (EGR-REQ-011). Set once its head and host are known; a `CONNECT` leaves it unset.
    static JSON_BODY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Record whether the request being served wants JSON denial bodies (EGR-REQ-011).
fn set_json_body(headers: &[(String, Vec<u8>)], host: &str) {
    let accept = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("accept"))
        .map(|(_, v)| v.as_slice());
    JSON_BODY.set(http1::wants_json(accept, host));
}

const NO_HOST: Rec<'static> = Rec {
    method: "",
    scheme: "",
    host: "",
    port: 0,
    target: "",
    mode: "forward",
    chained: false,
};

fn handle(sh: &Arc<Shared>, id: u64, mut c: TcpStream, peer: SocketAddr) {
    // @spec EGR-AUTH-005
    if let Some(pp) = &sh.peer_ports
        && !crate::auth::await_published(pp.as_ref(), peer.port())
    {
        sh.record(&NO_HOST, "deny", Some("client_unauthenticated"));
        close_gracefully(&c);
        return;
    }
    let mut buf = Vec::new();
    let mut up: Option<UpConn> = None;
    serve_client(sh, id, &mut c, &mut buf, &mut up, peer);
    drop(up);
    CLIENT_PEER.set(false);
    close_gracefully(&c);
}

/// Whether the client end of the connection from `peer` is a process inside the session's
/// sandbox (EGR-AUTH-007). On Linux every connection served got past EGR-AUTH-005's
/// published-peer-port check, which only the session's sandboxed processes pass.
fn peer_in_session(sh: &Shared, peer: SocketAddr, proxy: Option<SocketAddr>) -> bool {
    if sh.peer_ports.is_some() {
        return true;
    }
    match (&sh.loopback, proxy) {
        (Some(l), Some(proxy)) => l.peer_in_session(peer, proxy),
        _ => false,
    }
}

/// The record of a challenged request: its destination when the target parses (EGR-AUTH-002).
fn challenge_record(sh: &Shared, head: &Head) {
    let rec0 = Rec {
        method: &head.method,
        ..NO_HOST
    };
    match http1::parse_target(&head.method, &head.target) {
        Ok(http1::Target::Connect { host, port }) => match normalize(&host) {
            Ok(h) => sh.record(
                &Rec {
                    scheme: "https",
                    host: &h.as_str(),
                    port,
                    ..rec0
                },
                "challenge",
                Some("proxy_auth_required"),
            ),
            Err(_) => sh.record(&rec0, "challenge", Some("proxy_auth_required")),
        },
        Ok(http1::Target::Absolute {
            https,
            host,
            port,
            path,
            ..
        }) => match normalize(&host) {
            Ok(h) => sh.record(
                &Rec {
                    scheme: if https { "https" } else { "http" },
                    host: &h.as_str(),
                    port,
                    target: &path,
                    ..rec0
                },
                "challenge",
                Some("proxy_auth_required"),
            ),
            Err(_) => sh.record(&rec0, "challenge", Some("proxy_auth_required")),
        },
        Err(_) => sh.record(&rec0, "challenge", Some("proxy_auth_required")),
    }
}

fn serve_client(
    sh: &Arc<Shared>,
    id: u64,
    c: &mut TcpStream,
    buf: &mut Vec<u8>,
    up: &mut Option<UpConn>,
    peer: SocketAddr,
) {
    let proxy = c.local_addr().ok();
    let mut c = c;
    // The peer attribution answer, asked at most once per connection (EGR-AUTH-007).
    let mut attributed: Option<bool> = None;
    loop {
        CLIENT_PEER.set(false);
        JSON_BODY.set(false);
        let (head, framing, used) = match read_head(&mut c, buf, http1::parse_request) {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(_) => {
                sh.record(&NO_HOST, "deny", Some("malformed_request"));
                let _ = c.write_all(&error_response(
                    &refusal(400, "malformed_request", "muzzle: malformed request".into()),
                    true,
                ));
                return;
            }
        };
        buf.drain(..used);
        let rec0 = Rec {
            method: &head.method,
            ..NO_HOST
        };
        let creds = crate::auth::credentials(
            &head.method,
            header(&head.headers, "proxy-authorization"),
            header(&head.headers, "authorization"),
        );
        let mut auth = sh.token.check(creds);
        // No credentials: served if the peer is the session's, asked at most once per
        // connection; a no counts as a failure, and past the limit there is no lookup and no
        // response (EGR-AUTH-007, EGR-AUTH-008).
        // @spec EGR-AUTH-007, EGR-AUTH-008
        if auth == AuthResult::Missing {
            if attributed.is_none() {
                if lock(&sh.limiter).limited(Instant::now()) {
                    return;
                }
                let yes = peer_in_session(sh, peer, proxy);
                if !yes {
                    lock(&sh.limiter).fail(Instant::now());
                }
                attributed = Some(yes);
            }
            if attributed == Some(true) {
                CLIENT_PEER.set(true);
                auth = AuthResult::Ok;
            }
        }
        match auth {
            AuthResult::Ok => {}
            AuthResult::Missing => {
                // Recorded, so a client that gives up here leaves a trace (EGR-AUTH-002).
                challenge_record(sh, &head);
                let _ = c.write_all(&http1::response(
                    407,
                    &[("Proxy-Authenticate", "Basic realm=\"muzzle\"")],
                    "",
                ));
                if framing != Framing::None {
                    return;
                }
                continue;
            }
            AuthResult::Bad => {
                sh.record(&rec0, "deny", Some("client_unauthenticated"));
                if lock(&sh.limiter).fail(Instant::now()) {
                    let _ = c.write_all(&http1::response(
                        407,
                        &[
                            ("Proxy-Authenticate", "Basic realm=\"muzzle\""),
                            ("Connection", "close"),
                        ],
                        "",
                    ));
                }
                return;
            }
        }
        if sh.degraded.load(Ordering::SeqCst) {
            sh.record(&rec0, "deny", Some("audit_degraded"));
            let _ = c.write_all(&error_response(
                &refusal(
                    503,
                    "audit_degraded",
                    "muzzle: the session audit log is degraded; network access is suspended".into(),
                ),
                true,
            ));
            return;
        }
        let target = match http1::parse_target(&head.method, &head.target) {
            Ok(t) => t,
            Err(_) => {
                sh.record(&rec0, "deny", Some("malformed_request"));
                let _ = c.write_all(&error_response(&refusal(400, "malformed_request", "muzzle: the proxy accepts CONNECT and absolute-form http:// and https:// requests".into()), true));
                return;
            }
        };
        match target {
            http1::Target::Connect { host, port } => {
                let Ok(cc) = c.try_clone() else { return };
                connect(sh, id, cc, std::mem::take(buf), &host, port);
                return;
            }
            http1::Target::Absolute {
                https,
                host,
                port,
                path,
                authority,
            } => {
                if !forward(
                    sh, id, c, buf, head, framing, https, &host, port, &path, &authority, up,
                ) {
                    return;
                }
            }
        }
    }
}

/// Close without resetting: discard what the client already sent, then send FIN.
fn close_gracefully(c: &TcpStream) {
    let _ = c.shutdown(Shutdown::Write);
    let _ = c.set_nonblocking(true);
    let mut b = [0u8; 4096];
    let mut c2 = c;
    while matches!(c2.read(&mut b), Ok(n) if n > 0) {}
}

fn invalid_host(sh: &Shared, method: &str, c: &mut dyn Write) {
    sh.record(&Rec { method, ..NO_HOST }, "deny", Some("invalid_host"));
    let _ = c.write_all(&error_response(
        &refusal(400, "invalid_host", "muzzle: invalid host name".into()),
        true,
    ));
}

/// `CONNECT` (EGR-MODE).
fn connect(
    sh: &Arc<Shared>,
    id: u64,
    mut c: TcpStream,
    mut peeked: Vec<u8>,
    host_text: &str,
    port: u16,
) {
    let Ok(host) = normalize(host_text) else {
        return invalid_host(sh, "CONNECT", &mut c);
    };
    let hs = host.as_str();
    let rec = |mode, chained| Rec {
        method: "CONNECT",
        scheme: "https",
        host: &hs,
        port,
        target: "",
        mode,
        chained,
    };
    let route = match sh.admit(&host, port, true) {
        Ok(r) => r,
        Err(r) => {
            sh.record(
                &rec("tunnel", sh.upstream.for_dest(&hs, port, true).is_some()),
                "deny",
                Some(&r.reason),
            );
            let _ = c.write_all(&error_response(&r, true));
            return;
        }
    };
    let mode = mode::choose(&hs, port, &sh.credential_hosts, &sh.inspection_hosts);
    let mstr = if mode == Mode::Tunnel {
        "tunnel"
    } else {
        "intercept"
    };
    let chained = route.via.is_some();
    // Through a corporate proxy, its answer to our CONNECT decides the client's (EGR-UP-006).
    let mut pre: Option<TcpStream> = None;
    if chained {
        match sh.dial(&host, port, &route, true) {
            Ok(s) => pre = Some(s),
            Err(r) => {
                sh.record(&rec(mstr, chained), "deny", Some(&r.reason));
                let _ = c.write_all(&error_response(&r, true));
                return;
            }
        }
    }
    sh.record(&rec(mstr, chained), "allow", None);
    sh.set_kind(
        id,
        if mode == Mode::Tunnel {
            Kind::Tunnel
        } else {
            Kind::Intercept
        },
    );
    if let Some(p) = &pre
        && !sh.add_stream(id, p)
    {
        return;
    }
    if c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .is_err()
    {
        return;
    }
    // Peek at the client's first bytes (EGR-MODE-002).
    let deadline = Instant::now() + sh.peek_timeout;
    let mut tmp = [0u8; 16384];
    let mut pk = mode::peek(&peeked);
    while pk == Peek::Incomplete {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let _ = c.set_read_timeout(Some(left));
        match c.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => peeked.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
        pk = mode::peek(&peeked);
    }
    let _ = c.set_read_timeout(None);
    if let Err(reason) = mode::check(&pk, &host, mode) {
        sh.record(&rec(mstr, chained), "deny", Some(reason));
        return;
    }
    match mode {
        Mode::Tunnel => {
            let dialed = match pre {
                Some(p) => Ok(p),
                None => sh.dial(&host, port, &route, true),
            };
            let mut u = match dialed {
                Ok(u) => u,
                Err(r) => {
                    sh.record(&rec(mstr, chained), "error", Some(&r.reason));
                    return;
                }
            };
            if !sh.add_stream(id, &u) || u.write_all(&peeked).is_err() {
                return;
            }
            pump(&mut c, &mut u, None);
        }
        Mode::Intercept => {
            let alpn = match &pk {
                Peek::Hello { alpn, .. } => alpn.clone(),
                _ => vec![],
            };
            intercept(sh, id, c, peeked, &host, port, &route, alpn, pre);
        }
    }
}

fn untrusted_alert(e: &std::io::Error) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            A::BadCertificate
                | A::UnsupportedCertificate
                | A::CertificateRevoked
                | A::CertificateExpired
                | A::CertificateUnknown
                | A::UnknownCA
        ))
    )
}

/// Terminate the client's TLS with a muzzle leaf and process its requests (EGR-TLS).
// @spec EGR-TLS-003, EGR-TLS-007
#[allow(clippy::too_many_arguments)]
fn intercept(
    sh: &Arc<Shared>,
    id: u64,
    c: TcpStream,
    peeked: Vec<u8>,
    host: &Host,
    port: u16,
    route: &Route,
    client_alpn: Vec<Vec<u8>>,
    pre: Option<TcpStream>,
) {
    let hs = host.as_str();
    let chained = route.via.is_some();
    let rec = Rec {
        method: "CONNECT",
        scheme: "https",
        host: &hs,
        port,
        target: "",
        mode: "intercept",
        chained,
    };
    // The client's own list (EGR-TLS-003); the client then gets the upstream's choice.
    let offer = client_alpn;
    let first = match pre {
        Some(p) => Ok(p),
        None => sh.dial(host, port, route, true),
    };
    let mut upstream: Result<UpConn, Refusal> = first.and_then(|s| {
        if !sh.add_stream(id, &s) {
            return Err(refusal(503, "closed", String::new()));
        }
        sh.tls_upstream(s, host, &offer).map(|t| UpConn {
            io: Up::Tls(t),
            buf: vec![],
            key: (true, hs.clone(), port),
        })
    });
    let selected: Option<Vec<u8>> = match &upstream {
        Ok(UpConn { io: Up::Tls(t), .. }) => t.conn.alpn_protocol().map(|a| a.to_vec()),
        // No upstream: the client gets the `502` over HTTP/1.1 when it offered it.
        _ => offer.iter().find(|p| p.as_slice() == b"http/1.1").cloned(),
    };
    let leaf = sh.leaves().leaf(host, SystemTime::now());
    let provider = ring_provider();
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| b.with_no_client_auth())
        .and_then(|b| {
            b.with_single_cert(
                leaf.chain_der
                    .iter()
                    .map(|d| CertificateDer::from(d.clone()))
                    .collect(),
                PrivateKeyDer::Pkcs8(leaf.key_der.clone().into()),
            )
        });
    let Ok(mut cfg) = cfg else { return };
    cfg.alpn_protocols = selected.into_iter().collect();
    let Ok(conn) = rustls::ServerConnection::new(Arc::new(cfg)) else {
        return;
    };
    let mut t = rustls::StreamOwned::new(
        conn,
        Prefixed {
            pre: peeked,
            pos: 0,
            s: c,
        },
    );
    let _ = t.sock.s.set_read_timeout(Some(sh.peek_timeout));
    while t.conn.is_handshaking() {
        if let Err(e) = t.conn.complete_io(&mut t.sock) {
            let reason = if untrusted_alert(&e) {
                "client_tls_untrusted"
            } else {
                "client_tls_failed"
            };
            sh.record(&rec, "error", Some(reason));
            return;
        }
    }
    let _ = t.sock.s.set_read_timeout(None);
    if t.conn.alpn_protocol() == Some(b"h2") {
        let (cconn, csock) = t.into_parts();
        let rest = csock.pre[csock.pos.min(csock.pre.len())..].to_vec();
        let client = h2bridge::Handover::new(cconn, csock.s, rest);
        let upstream = match upstream {
            Ok(UpConn {
                io: Up::Tls(ut), ..
            }) => {
                let (uconn, usock) = ut.into_parts();
                Some(h2bridge::Handover::new(uconn, usock, vec![]))
            }
            _ => None,
        };
        let info = h2bridge::ConnInfo {
            host: host.clone(),
            port,
            chained,
        };
        // A new upstream connection under the same checks, for a stream whose upstream died
        // while it waited (EGR-DST-008); only an HTTP/2 one will do.
        let redial: h2bridge::Redial = {
            let (sh, host, route) = (sh.clone(), host.clone(), route.clone());
            Box::new(move || {
                let s = sh.dial(&host, port, &route, true).ok()?;
                if !sh.add_stream(id, &s) {
                    return None;
                }
                let t = sh.tls_upstream(s, &host, &[b"h2".to_vec()]).ok()?;
                if t.conn.alpn_protocol() != Some(b"h2") {
                    return None;
                }
                let (uconn, usock) = t.into_parts();
                Some(h2bridge::Handover::new(uconn, usock, vec![]))
            })
        };
        h2bridge::run(sh, client, upstream, info, redial);
        return;
    }
    let ctx = Ctx {
        host,
        port,
        https: true,
        mode: "intercept",
        transport: Transport::VerifiedTls,
    };
    let mut buf = Vec::new();
    loop {
        let (head, framing, used) = match read_head(&mut t, &mut buf, http1::parse_request) {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(_) => {
                sh.record(&rec, "deny", Some("malformed_request"));
                let _ = t.write_all(&error_response(
                    &refusal(400, "malformed_request", "muzzle: malformed request".into()),
                    true,
                ));
                return;
            }
        };
        buf.drain(..used);
        set_json_body(&head.headers, &hs);
        let r = Rec {
            method: &head.method,
            target: &head.target,
            ..rec
        };
        // @spec EGR-HTTP-006
        let host_ok = match header(&head.headers, "host") {
            Some(h) => http1::host_matches_connect(&String::from_utf8_lossy(h), &hs, port),
            None => true,
        };
        if !host_ok {
            sh.record(&r, "deny", Some("host_mismatch"));
            let _ = t.write_all(&error_response(
                &refusal(
                    421,
                    "host_mismatch",
                    format!("muzzle: this connection is for {}", hostport(&hs, port)),
                ),
                framing != Framing::None,
            ));
            if framing != Framing::None {
                return;
            }
            continue;
        }
        if sh.degraded.load(Ordering::SeqCst) {
            sh.record(&r, "deny", Some("audit_degraded"));
            let _ = t.write_all(&error_response(
                &refusal(
                    503,
                    "audit_degraded",
                    "muzzle: the session audit log is degraded; network access is suspended".into(),
                ),
                true,
            ));
            return;
        }
        let connect = || {
            sh.dial(host, port, route, true).and_then(|s| {
                if !sh.add_stream(id, &s) {
                    return Err(refusal(503, "closed", String::new()));
                }
                sh.tls_upstream(s, host, &offer).map(|t| UpConn {
                    io: Up::Tls(t),
                    buf: vec![],
                    key: (true, hs.clone(), port),
                })
            })
        };
        // Reconnect when the previous response closed the upstream connection.
        if upstream.as_ref().is_err_and(|e| e.reason == "reconnect") {
            upstream = connect();
        }
        let u = match &mut upstream {
            Ok(u) => u,
            Err(e) => {
                sh.record(&r, "error", Some(&e.reason));
                let _ = t.write_all(&error_response(e, true));
                return;
            }
        };
        let target = head.target.clone();
        match exchange(
            sh, &mut t, &mut buf, head, framing, u, &ctx, chained, &target, None, &connect,
        ) {
            Next::Continue => {}
            Next::UpstreamClosed => upstream = Err(refusal(502, "reconnect", String::new())),
            Next::Close => return,
            Next::Upgrade => {
                let ws = sh.hooks.ws_scrubber(&hs);
                let Ok(UpConn {
                    io: Up::Tls(ut), ..
                }) = &mut upstream
                else {
                    return;
                };
                let ut = &mut **ut;
                let utcp = ut.sock.as_raw_fd();
                let ctcp = t.sock.as_raw_fd();
                let mut a = TlsSide {
                    conn: &mut t.conn,
                    sock: &mut t.sock,
                    tcp: ctcp,
                };
                let mut b = TlsSide {
                    conn: &mut ut.conn,
                    sock: &mut ut.sock,
                    tcp: utcp,
                };
                pump(&mut a, &mut b, ws);
                return;
            }
        }
    }
}

/// An absolute-form request (EGR-REQ-002, EGR-REQ-003). `false` closes the client connection.
// @spec EGR-REQ-002, EGR-REQ-003, EGR-HTTP-004, EGR-HTTP-007
#[allow(clippy::too_many_arguments)]
fn forward(
    sh: &Arc<Shared>,
    id: u64,
    c: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut head: Head,
    framing: Framing,
    https: bool,
    host_text: &str,
    port: u16,
    path: &str,
    authority: &str,
    up: &mut Option<UpConn>,
) -> bool {
    let Ok(host) = normalize(host_text) else {
        invalid_host(sh, &head.method, c);
        return false;
    };
    let hs = host.as_str();
    set_json_body(&head.headers, &hs);
    let scheme = if https { "https" } else { "http" };
    let via = sh.upstream.for_dest(&hs, port, https).is_some();
    let rec = Rec {
        method: &head.method.clone(),
        scheme,
        host: &hs,
        port,
        target: path,
        mode: "forward",
        chained: via,
    };
    let deny = |c: &mut TcpStream, r: &Refusal, decision: &str| {
        sh.record(&rec, decision, Some(&r.reason));
        let _ = c.write_all(&error_response(r, true));
        false
    };
    match header(&head.headers, "host") {
        Some(h) if http1::host_matches_authority(&String::from_utf8_lossy(h), authority, https) => {
        }
        None if head.version == "HTTP/1.0" => head
            .headers
            .push(("Host".into(), authority.as_bytes().to_vec())),
        _ => {
            return deny(
                c,
                &refusal(
                    400,
                    "host_mismatch",
                    "muzzle: the Host header doesn't match the request target".into(),
                ),
                "deny",
            );
        }
    }
    let route = match sh.admit(&host, port, https) {
        Ok(r) => r,
        Err(r) => return deny(c, &r, "deny"),
    };
    let key = (https, hs.clone(), port);
    let connect = || -> Result<UpConn, Refusal> {
        let s = sh.dial(&host, port, &route, https)?;
        if !sh.add_stream(id, &s) {
            return Err(refusal(503, "closed", String::new()));
        }
        let io = if https {
            Up::Tls(sh.tls_upstream(s, &host, &[b"http/1.1".to_vec()])?)
        } else {
            Up::Plain(s)
        };
        Ok(UpConn {
            io,
            buf: vec![],
            key: key.clone(),
        })
    };
    if up.as_ref().is_none_or(|u| u.key != key) {
        *up = None;
        match connect() {
            Ok(u) => *up = Some(u),
            Err(r) if r.reason == "closed" => return false,
            Err(r) => return deny(c, &r, "error"),
        }
    }
    let u = up.as_mut().expect("connected above");
    // Plain HTTP through the corporate proxy keeps the absolute form and adds its credentials.
    let (upstream_target, proxy_auth) = match (&route.via, https) {
        (Some(p), false) => (
            Some(format!("http://{authority}{path}")),
            crate::upstream::auth_header(p),
        ),
        _ => (None, None),
    };
    let ctx = Ctx {
        host: &host,
        port,
        https,
        mode: "forward",
        transport: if https {
            Transport::VerifiedTls
        } else {
            Transport::Plaintext
        },
    };
    head.target = path.to_string();
    let extra = proxy_auth.map(|(k, v)| (k, v, upstream_target.unwrap_or_default()));
    match exchange(
        sh,
        c,
        buf,
        head,
        framing,
        u,
        &ctx,
        route.via.is_some(),
        path,
        extra,
        &connect,
    ) {
        Next::Continue => true,
        Next::UpstreamClosed => {
            *up = None;
            true
        }
        Next::Close => false,
        Next::Upgrade => {
            let Some(UpConn { io, .. }) = up.take() else {
                return false;
            };
            match io {
                Up::Plain(mut s) => pump(c, &mut s, None),
                Up::Tls(mut t) => {
                    let ufd = t.sock.as_raw_fd();
                    let mut b = TlsSide {
                        conn: &mut t.conn,
                        sock: &mut t.sock,
                        tcp: ufd,
                    };
                    pump(
                        c,
                        &mut b,
                        if https {
                            sh.hooks.ws_scrubber(&hs)
                        } else {
                            None
                        },
                    );
                }
            }
            false
        }
    }
}

enum Next {
    Continue,
    /// The upstream connection can't be reused.
    UpstreamClosed,
    Close,
    /// `101`: switch to raw copying.
    Upgrade,
}

impl PumpSide for Prefixed {
    fn fd(&self) -> RawFd {
        self.s.as_raw_fd()
    }
    fn buffered(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.s.recv()
    }
    fn send(&mut self, d: &[u8]) -> std::io::Result<()> {
        self.s.write_all(d)
    }
    fn close_write(&mut self) {
        let _ = self.s.shutdown(Shutdown::Write);
    }
}

pub(crate) fn decoding_of(headers: &[(String, Vec<u8>)]) -> Option<Decoding> {
    let encs: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    match encs.as_slice() {
        [] => Some(Decoding::Identity),
        [e] => match e.as_str() {
            "identity" => Some(Decoding::Identity),
            "gzip" | "x-gzip" => Some(Decoding::Gzip),
            "deflate" => Some(Decoding::Deflate),
            "br" => Some(Decoding::Brotli),
            _ => None,
        },
        _ => None,
    }
}

/// One request and its response (EGR-HTTP-002, EGR-HTTP-003, EGR-HTTP-005, EGR-HTTP-008).
/// `proxy_form`: the corporate proxy's `Proxy-Authorization` and the absolute-form target.
#[allow(clippy::too_many_arguments)]
fn exchange(
    sh: &Shared,
    c: &mut dyn Client,
    cbuf: &mut Vec<u8>,
    mut head: Head,
    framing: Framing,
    u: &mut UpConn,
    ctx: &Ctx,
    chained: bool,
    target: &str,
    proxy_form: Option<(String, Vec<u8>, String)>,
    redial: &dyn Fn() -> Result<UpConn, Refusal>,
) -> Next {
    let hs = ctx.host.as_str();
    let scheme = if ctx.https { "https" } else { "http" };
    let rec = Rec {
        method: &head.method,
        scheme,
        host: &hs,
        port: ctx.port,
        target,
        mode: ctx.mode,
        chained,
    };
    let client_close =
        has_token(&head.headers, "connection", "close") || head.version == "HTTP/1.0";
    let upgrade = header(&head.headers, "upgrade").is_some();
    http1::hygiene(&mut head.headers, upgrade, false);
    let mut body = Body::new(framing);
    // A body prefix for GATE (GATE-BUF-001).
    let mut early: Vec<Vec<u8>> = Vec::new();
    let mut prefix = None;
    let method_upper = head.method.to_ascii_uppercase();
    if framing != Framing::None && method_upper != "GET" && method_upper != "HEAD" {
        if has_token(&head.headers, "expect", "100-continue") {
            head.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("expect"));
            let _ = c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        let limit = sandbox_core::gate::push::SECTION_LIMIT;
        let mut dec = decoding_of(&head.headers).map(Decoder::new);
        let mut decoded = Vec::new();
        let mut undecodable = dec.is_none();
        let mut complete = false;
        let mut raw = 0usize;
        while raw < limit {
            match body.next(c, cbuf) {
                Ok(Some(d)) => {
                    raw += d.len();
                    if let Some(x) = dec.as_mut() {
                        match x.push(&d) {
                            Ok(v) => decoded.extend_from_slice(&v),
                            Err(_) => undecodable = true,
                        }
                    }
                    early.push(d);
                }
                Ok(None) => {
                    complete = true;
                    if let Some(x) = dec.as_mut() {
                        match x.finish() {
                            Ok(v) => decoded.extend_from_slice(&v),
                            Err(_) => undecodable = true,
                        }
                    }
                    break;
                }
                Err(_) => {
                    sh.record(&rec, "deny", Some("malformed_request"));
                    let _ = c.write_all(&error_response(
                        &refusal(
                            400,
                            "malformed_request",
                            "muzzle: malformed request body".into(),
                        ),
                        true,
                    ));
                    return Next::Close;
                }
            }
        }
        let complete = complete && decoded.len() <= limit;
        decoded.truncate(limit);
        prefix = Some(BodyPrefix {
            bytes: decoded,
            complete,
            undecodable,
        });
    }
    let mut req = Request {
        method: head.method.clone(),
        host: hs.clone(),
        port: ctx.port,
        target: head.target.clone(),
        headers: head
            .headers
            .iter()
            .map(|(k, v)| Header {
                name: k.clone(),
                value: v.clone(),
            })
            .collect(),
        body_prefix: prefix,
    };
    let (verdict, observer, ref_actions) = sh.hooks.request_refs(&mut req, ctx.transport);
    match verdict {
        Verdict::Allow(_) => sh.record(&rec, "allow", None),
        Verdict::Deny { reason, body: text } => {
            sh.record(&rec, "deny", Some(&reason));
            // A refused git push answers in git's protocol, so git shows why (EGR-GIT-004).
            if let Some(result) = req.body_prefix.as_ref().and_then(|p| {
                crate::git::push_rejection_with(
                    &req.method,
                    &req.target,
                    &p.bytes,
                    &text,
                    &reason,
                    &ref_actions,
                )
            }) {
                // Read the rest of the pack first, so git isn't cut off mid-upload.
                let mut drained = 0usize;
                let finished = loop {
                    match body.next(c, cbuf) {
                        Ok(None) => break true,
                        Ok(Some(d)) => {
                            drained += d.len();
                            if drained > GIT_DRAIN_LIMIT {
                                break false;
                            }
                        }
                        Err(_) => break false,
                    }
                };
                let close = !finished || client_close;
                let mut extra = vec![
                    ("X-Muzzle-Denied", reason.as_str()),
                    ("Cache-Control", "no-cache"),
                ];
                if close {
                    extra.push(("Connection", "close"));
                }
                let _ = c.write_all(&http1::response_bytes(
                    200,
                    "application/x-git-receive-pack-result",
                    &extra,
                    &result,
                ));
                return if close { Next::Close } else { Next::Continue };
            }
            let done =
                matches!(body.kind, BodyKind::None) || matches!(body.next(c, cbuf), Ok(None));
            let _ = c.write_all(&error_response(
                &refusal(403, &reason, text),
                !done || client_close,
            ));
            return if done && !client_close {
                Next::Continue
            } else {
                Next::Close
            };
        }
    }
    head.headers = req.headers.into_iter().map(|h| (h.name, h.value)).collect();
    if let Some((k, v, t)) = proxy_form {
        head.headers.push((k, v));
        head.target = t;
    }
    let chunked = framing == Framing::Chunked;
    let mut out = http1::serialize_request(&head);
    for d in &early {
        if chunked {
            out.extend_from_slice(&http1::chunk(d, false, &[]));
        } else {
            out.extend_from_slice(d);
        }
    }
    let up_err = |c: &mut dyn Client, reason: &str| {
        sh.record(&rec, "error", Some(reason));
        let _ = c.write_all(&error_response(
            &refusal(
                502,
                reason,
                format!(
                    "muzzle: the upstream connection to {} failed",
                    hostport(&hs, ctx.port)
                ),
            ),
            true,
        ));
        Next::Close
    };
    // The upstream closed while the request waited (for a decision, or idle between
    // requests): nothing was sent on it, so one new connection is safe (EGR-DST-008). Once a
    // byte is sent, a failure is never retried (EGR-DST-009).
    // @spec EGR-DST-008, EGR-DST-009
    if up_closed(u) {
        match redial() {
            Ok(n) => *u = n,
            Err(_) => return up_err(c, "upstream_closed"),
        }
    }
    if u.io.write_all(&out).is_err() {
        return up_err(c, "upstream_closed");
    }
    // The rest of the request body.
    loop {
        match body.next(c, cbuf) {
            Ok(Some(d)) => {
                let w = if chunked {
                    http1::chunk(&d, false, &[])
                } else {
                    d
                };
                if u.io.write_all(&w).is_err() {
                    return up_err(c, "upstream_closed");
                }
            }
            Ok(None) => {
                if chunked
                    && u.io
                        .write_all(&http1::chunk(&[], true, &body.trailers))
                        .is_err()
                {
                    return up_err(c, "upstream_closed");
                }
                break;
            }
            Err(_) => return Next::Close,
        }
    }
    let _ = u.io.flush();
    // The response, skipping interim 1xx.
    let (mut rh, rframing) = loop {
        let (rh, rf, used) = match read_head(&mut u.io, &mut u.buf, |b| {
            http1::parse_response(b, &head.method)
        }) {
            Ok(Some(h)) => h,
            Ok(None) => return up_err(c, "upstream_closed"),
            Err(_) => {
                let _ = u.io.tcp().shutdown(Shutdown::Both);
                return up_err(c, "upstream_malformed");
            }
        };
        u.buf.drain(..used);
        if (100..200).contains(&rh.status) && rh.status != 101 {
            let _ = c.write_all(&write_head_resp(&rh));
            continue;
        }
        break (rh, rf);
    };
    let up_close = has_token(&rh.headers, "connection", "close")
        || rh.version == "HTTP/1.0"
        || rframing == Framing::Close;
    if rh.status == 101 && upgrade {
        http1::hygiene(&mut rh.headers, true, false);
        let _ = c.write_all(&write_head_resp(&rh));
        if !u.buf.is_empty() && c.write_all(&std::mem::take(&mut u.buf)).is_err() {
            return Next::Close;
        }
        return Next::Upgrade;
    }
    // GATE reads the host's answer as received, before hygiene and scrubbing (EGR-RESP-001).
    let mut feed = observer.map(|o| crate::observe::Feed::new(o, rh.status, &rh.headers));
    http1::hygiene(&mut rh.headers, false, false);
    rh.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("transfer-encoding")
            && !(rframing == Framing::Chunked && k.eq_ignore_ascii_case("content-length"))
    });
    let mut scrubber = if ctx.transport == Transport::VerifiedTls && rframing != Framing::None {
        sh.hooks.scrubber(&hs)
    } else {
        None
    };
    let mut decoder = None;
    // The client connection ends with this response when it asked so, or when the body is
    // delimited by closing.
    let mut close_after = client_close || (rframing == Framing::Close && scrubber.is_none());
    let out_chunked;
    if let Some(_s) = scrubber.as_ref() {
        let cv = if head.version == "HTTP/1.0" {
            ClientVersion::Http10
        } else {
            ClientVersion::Http11
        };
        match scrub::plan_response(&head.method, rh.status, &rh.headers, cv) {
            Err(reason) => {
                let _ = u.io.tcp().shutdown(Shutdown::Both);
                sh.record(&rec, "deny", Some(reason));
                let _ = c.write_all(&error_response(
                    &refusal(
                        502,
                        reason,
                        format!("muzzle: can't scrub the response from {hs}"),
                    ),
                    true,
                ));
                return Next::Close;
            }
            Ok(plan) => {
                rh.headers
                    .retain(|(k, _)| !plan.remove.iter().any(|r| r.eq_ignore_ascii_case(k)));
                decoder = Some(Decoder::new(plan.decoding));
                match plan.framing {
                    scrub::Framing::Chunked => {
                        rh.headers
                            .push(("Transfer-Encoding".into(), b"chunked".to_vec()));
                        out_chunked = true;
                    }
                    scrub::Framing::CloseDelimited | scrub::Framing::NoLength => {
                        close_after = true;
                        out_chunked = false;
                    }
                    scrub::Framing::Untouched => {
                        scrubber = None;
                        decoder = None;
                        out_chunked = rframing == Framing::Chunked;
                    }
                }
            }
        }
    } else {
        out_chunked = rframing == Framing::Chunked;
        if out_chunked {
            rh.headers
                .push(("Transfer-Encoding".into(), b"chunked".to_vec()));
        }
    }
    if close_after {
        rh.headers.push(("Connection".into(), b"close".to_vec()));
    }
    if c.write_all(&write_head_resp(&rh)).is_err() {
        return Next::Close;
    }
    let mut rbody = Body::new(rframing);
    loop {
        match rbody.next(&mut u.io, &mut u.buf) {
            Ok(Some(d)) => {
                if let Some(f) = feed.as_mut() {
                    f.body(&d);
                }
                let d = match (decoder.as_mut(), scrubber.as_mut()) {
                    (Some(dec), Some(s)) => match dec.push(&d) {
                        Ok(x) => s(&x),
                        Err(_) => return Next::Close,
                    },
                    _ => d,
                };
                if d.is_empty() {
                    continue;
                }
                let w = if out_chunked {
                    http1::chunk(&d, false, &[])
                } else {
                    d
                };
                if c.write_all(&w).is_err() {
                    return Next::Close;
                }
            }
            Ok(None) => {
                if let Some(f) = feed.take() {
                    f.end();
                }
                let mut tail = Vec::new();
                if let (Some(dec), Some(s)) = (decoder.as_mut(), scrubber.as_mut()) {
                    match dec.finish() {
                        Ok(x) => {
                            tail = s(&x);
                            tail.extend(s(&[]));
                        }
                        Err(_) => return Next::Close,
                    }
                }
                let mut w = Vec::new();
                if out_chunked {
                    if !tail.is_empty() {
                        w.extend(http1::chunk(&tail, false, &[]));
                    }
                    let mut tr = std::mem::take(&mut rbody.trailers);
                    http1::hygiene(&mut tr, false, false);
                    w.extend(http1::chunk(&[], true, &tr));
                } else {
                    w = tail;
                }
                if !w.is_empty() && c.write_all(&w).is_err() {
                    return Next::Close;
                }
                let _ = c.flush();
                break;
            }
            Err(BodyErr::Malformed) => {
                sh.record(&rec, "error", Some("upstream_malformed"));
                return Next::Close;
            }
            Err(BodyErr::Eof) => return Next::Close,
        }
    }
    if close_after {
        return Next::Close;
    }
    if up_close {
        Next::UpstreamClosed
    } else {
        Next::Continue
    }
}

/// TCP keepalive on an upstream socket: probe after 30 s idle, every 10 s, give up after 3, so a
/// connection that died while the machine slept or a middlebox dropped it fails in under a
/// minute instead of hanging (EGR-DST-007). Best effort.
// @spec EGR-DST-007
pub fn keepalive(s: &TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, v: libc::c_int| {
        // SAFETY: `v` outlives the call; the length matches its type.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &v as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    };
    #[cfg(target_os = "macos")]
    let idle = libc::TCP_KEEPALIVE;
    #[cfg(not(target_os = "macos"))]
    let idle = libc::TCP_KEEPIDLE;
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, idle, 30);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
}

/// Whether an idle upstream connection has closed: EOF, an error, or anything unsolicited
/// (a server's farewell `408` or TLS alert) waiting on it. Reads without blocking.
fn up_closed(u: &mut UpConn) -> bool {
    if !u.buf.is_empty() {
        return true;
    }
    let tcp = match &u.io {
        Up::Plain(s) => s,
        Up::Tls(t) => &t.sock,
    };
    if tcp.set_nonblocking(true).is_err() {
        return true;
    }
    let mut b = [0u8; 1];
    let closed = match &mut u.io {
        Up::Plain(s) => {
            !matches!(s.peek(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        }
        // Through rustls, so session tickets and other handshake records are consumed, not
        // mistaken for data.
        Up::Tls(t) => {
            !matches!(t.read(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        }
    };
    let tcp = match &u.io {
        Up::Plain(s) => s,
        Up::Tls(t) => &t.sock,
    };
    tcp.set_nonblocking(false).is_err() || closed
}
