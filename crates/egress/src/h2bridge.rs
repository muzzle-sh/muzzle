//! HTTP/2 on intercepted connections (EGR LLD, *TLS Interception → HTTP/2 inside the session*).
//!
//! Entered on the connection's own thread once both TLS handshakes are done and the upstream has
//! selected `h2`. A tokio current-thread runtime lives for this connection alone; each client
//! stream is carried on one stream of a single upstream HTTP/2 connection.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use sandbox_core::cred::scrub::{self, ClientVersion, Decoder};
use sandbox_core::gate::engine::Verdict;
use sandbox_core::http::{BodyPrefix, Header, Request, Transport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::host::Host;
use crate::http1;
use crate::proxy::{Rec, Shared, decoding_of, hostport};

/// Client-facing limits (EGR-H2-008).
pub const MAX_CONCURRENT_STREAMS: u32 = 100;
pub const MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;

/// Fields HTTP/2 forbids in requests (RFC 9113 §8.2.2); `te` is checked separately.
const CONNECTION_SPECIFIC: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

// ---------------------------------------------------------------------------------------------
// An already-handshaken rustls connection over a tokio socket.

pub(crate) struct TlsIo {
    conn: rustls::Connection,
    io: tokio::net::TcpStream,
    /// Bytes read from the socket before the handover that rustls hasn't consumed.
    pre: Vec<u8>,
    eof: bool,
}

/// A handshaken TLS connection on a blocking socket, handed to the bridge.
pub(crate) struct Handover {
    conn: rustls::Connection,
    s: TcpStream,
    pre: Vec<u8>,
}

impl Handover {
    pub(crate) fn new(conn: impl Into<rustls::Connection>, s: TcpStream, pre: Vec<u8>) -> Self {
        Handover {
            conn: conn.into(),
            s,
            pre,
        }
    }
    /// Must run inside the runtime.
    fn into_async(self) -> std::io::Result<TlsIo> {
        self.s.set_read_timeout(None)?;
        self.s.set_nonblocking(true)?;
        Ok(TlsIo {
            conn: self.conn,
            io: tokio::net::TcpStream::from_std(self.s)?,
            pre: self.pre,
            eof: false,
        })
    }
}

impl TlsIo {
    /// Write pending TLS records; `Pending` while the socket is full.
    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.conn.wants_write() {
            let mut w = SyncWrite {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut w) {
                Ok(0) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Feed TLS records from the socket into rustls; `Ready(Ok(false))` at end of stream.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        let n = if !self.pre.is_empty() {
            let mut r: &[u8] = &self.pre;
            let n = self.conn.read_tls(&mut r)?;
            self.pre.drain(..n);
            n
        } else {
            let mut r = SyncRead {
                io: &mut self.io,
                cx,
            };
            match self.conn.read_tls(&mut r) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        if let Err(e) = self.conn.process_new_packets() {
            // Send the alert rustls queued, then fail.
            let _ = self.poll_flush_tls(cx);
            return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)));
        }
        Poll::Ready(Ok(n > 0))
    }
}

struct SyncRead<'a, 'b> {
    io: &'a mut tokio::net::TcpStream,
    cx: &'a mut Context<'b>,
}

impl Read for SyncRead<'_, '_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let mut rb = ReadBuf::new(b);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut rb) {
            Poll::Ready(Ok(())) => Ok(rb.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }
}

struct SyncWrite<'a, 'b> {
    io: &'a mut tokio::net::TcpStream,
    cx: &'a mut Context<'b>,
}

impl Write for SyncWrite<'_, '_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, b) {
            Poll::Ready(r) => r,
            Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for TlsIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.conn.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                // A peer that closes without close_notify ends the stream like EOF.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Poll::Ready(Ok(()));
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // Handshake-time and key-update records may need answering.
            let _ = this.poll_flush_tls(cx)?;
            if !ready!(this.poll_fill(cx))? {
                this.eof = true;
            }
        }
    }
}

impl AsyncWrite for TlsIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tls(cx))?;
        let n = this.conn.writer().write(b)?;
        let _ = this.poll_flush_tls(cx)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.conn.send_close_notify();
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------------------------
// The bridge.

/// What every stream on the connection shares.
#[derive(Clone)]
pub(crate) struct ConnInfo {
    pub host: Host,
    pub port: u16,
    pub chained: bool,
}

/// Opens a new upstream connection (blocking), or `None`.
pub(crate) type Redial = Box<dyn Fn() -> Option<Handover> + Send + Sync>;

/// The upstream HTTP/2 connection the streams share, replaced at most once per stream when it
/// died before that stream was sent (EGR-DST-008).
struct UpState {
    /// The current sender and its generation; `None` if there was never an upstream.
    cur: tokio::sync::Mutex<(u64, Option<h2::client::SendRequest<Bytes>>)>,
    redial: Arc<Redial>,
}

impl UpState {
    async fn current(&self) -> (u64, Option<h2::client::SendRequest<Bytes>>) {
        self.cur.lock().await.clone()
    }

    /// A sender on a live connection replacing generation `seen`: another stream's new
    /// connection if one has replaced it since, else a new one.
    async fn replace(&self, seen: u64) -> Option<h2::client::SendRequest<Bytes>> {
        let mut g = self.cur.lock().await;
        if g.0 != seen {
            return g.1.clone();
        }
        let redial = self.redial.clone();
        let h = tokio::task::spawn_blocking(move || redial()).await.ok()??;
        let send = handshake(h).await;
        *g = (seen + 1, send.clone());
        send
    }
}

/// The client handshake on an upstream connection, with push disabled (EGR-TLS-006).
async fn handshake(u: Handover) -> Option<h2::client::SendRequest<Bytes>> {
    let u = u.into_async().ok()?;
    let (send, conn) = h2::client::Builder::new()
        .enable_push(false)
        .handshake::<_, Bytes>(u)
        .await
        .ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Some(send)
}

/// Run the HTTP/2 bridge until the client connection ends (EGR-H2-001, EGR-H2-002).
// @spec EGR-H2-001, EGR-H2-002, EGR-H2-008, EGR-TLS-006
pub(crate) fn run(
    sh: &Arc<Shared>,
    client: Handover,
    upstream: Option<Handover>,
    info: ConnInfo,
    redial: Redial,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        return;
    };
    sh.h2_runtimes.fetch_add(1, Ordering::SeqCst);
    rt.block_on(async move {
        let Ok(client) = client.into_async() else {
            return;
        };
        // Upstream first: its SETTINGS disable push (EGR-TLS-006).
        let had = upstream.is_some();
        let up = match upstream {
            Some(u) => handshake(u).await,
            None => None,
        };
        // No upstream from the start: the CONNECT's dial failed, and every stream gets `502`.
        let up = had.then(|| {
            Arc::new(UpState {
                cur: tokio::sync::Mutex::new((0, up)),
                redial: Arc::new(redial),
            })
        });
        let Ok(mut server) = h2::server::Builder::new()
            .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
            .max_header_list_size(MAX_HEADER_LIST_SIZE)
            .handshake::<_, Bytes>(client)
            .await
        else {
            return;
        };
        while let Some(r) = server.accept().await {
            let Ok((req, respond)) = r else { break };
            tokio::spawn(stream(sh.clone(), req, respond, up.clone(), info.clone()));
        }
    });
}

/// A refusal on one stream, with the HTTP/1.1 status, reason header and body convention
/// (EGR-H2-007): a one-line body only on 403, 421 and 503, as JSON when `json` (EGR-REQ-011).
// @spec EGR-H2-007, EGR-REQ-011
fn refuse(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    reason: &str,
    text: &str,
    json: bool,
) {
    let body = matches!(status, 403 | 421 | 503) && !text.is_empty();
    let (ct, text) = crate::http1::denial_body(text, json);
    let mut r = http::Response::builder()
        .status(status)
        .header("x-muzzle-denied", reason);
    if body {
        r = r
            .header("content-type", ct)
            .header("content-length", text.len().to_string());
    }
    let Ok(r) = r.body(()) else { return };
    if let Ok(mut s) = respond.send_response(r, !body)
        && body
    {
        let _ = s.send_data(Bytes::copy_from_slice(text.as_bytes()), true);
    }
}

/// Regular request fields as (lowercase name, value).
type Fields = Vec<(String, Vec<u8>)>;

/// Validate a stream's request head; `Err((status, reason))` refuses it (EGR-H2-003..005,
/// EGR-TLS-006, EGR-HTTP-006).
// @spec EGR-H2-003, EGR-H2-004, EGR-H2-005
fn validate(
    parts: &http::request::Parts,
    host: &str,
    port: u16,
) -> Result<(String, Fields), (u16, &'static str)> {
    const BAD: (u16, &str) = (400, "malformed_request");
    if parts.method == Method::CONNECT {
        return Err((405, "h2_connect_unsupported"));
    }
    if parts.uri.scheme_str() != Some("https") {
        return Err(BAD);
    }
    let Some(authority) = parts.uri.authority().map(|a| a.as_str().to_string()) else {
        return Err(BAD);
    };
    let target = match parts.uri.path_and_query() {
        Some(p) if p.as_str().starts_with('/') => p.as_str().to_string(),
        Some(p) if p.as_str() == "*" && parts.method == Method::OPTIONS => "*".into(),
        _ => return Err(BAD),
    };
    let mut fields: Vec<(String, Vec<u8>)> = vec![(":authority".into(), authority.clone().into())];
    for (k, v) in &parts.headers {
        let name = k.as_str();
        if CONNECTION_SPECIFIC.contains(&name) || (name == "te" && v.as_bytes() != b"trailers") {
            return Err(BAD);
        }
        if name == "host" && !v.as_bytes().eq_ignore_ascii_case(authority.as_bytes()) {
            return Err(BAD);
        }
        fields.push((name.to_string(), v.as_bytes().to_vec()));
    }
    match http1::check_h2_request(&fields, host, port) {
        Ok(()) => {}
        Err("host_mismatch") => return Err((421, "host_mismatch")),
        Err(_) => return Err(BAD),
    }
    fields.remove(0);
    Ok((target, fields))
}

/// One client stream, end to end (EGR-H2-006, EGR-H2-007, EGR-H2-009..012).
// @spec EGR-H2-006, EGR-H2-007, EGR-H2-009, EGR-H2-010, EGR-H2-011, EGR-H2-012
async fn stream(
    sh: Arc<Shared>,
    req: http::Request<RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    up: Option<Arc<UpState>>,
    info: ConnInfo,
) {
    let hs = info.host.as_str();
    let (parts, mut body) = req.into_parts();
    let json = crate::http1::wants_json(
        parts.headers.get_all("accept").iter().map(|v| v.as_bytes()),
        &hs,
    );
    let method = parts.method.as_str().to_string();
    let raw_target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let rec = |target: &str, decision: &str, reason: Option<&str>| {
        sh.record(
            &Rec {
                method: &method,
                scheme: "https",
                host: &hs,
                port: info.port,
                target,
                mode: "intercept",
                chained: info.chained,
            },
            decision,
            reason,
        );
    };
    let (target, fields) = match validate(&parts, &hs, info.port) {
        Ok(v) => v,
        Err((status, reason)) => {
            rec(&raw_target, "deny", Some(reason));
            let text = format!(
                "muzzle: this connection is for {}",
                hostport(&hs, info.port)
            );
            refuse(&mut respond, status, reason, &text, json);
            return;
        }
    };
    if sh.degraded.load(Ordering::SeqCst) {
        rec(&target, "deny", Some("audit_degraded"));
        refuse(
            &mut respond,
            503,
            "audit_degraded",
            "muzzle: the session audit log is degraded; network access is suspended",
            json,
        );
        return;
    }
    // GATE's body prefix (GATE-BUF-001). Capacity is released while it is buffered, bounded by
    // the section limit.
    let mut early: Vec<Bytes> = Vec::new();
    let mut prefix = None;
    let ended = body.is_end_stream();
    let mut body_done = ended;
    if !ended && parts.method != Method::GET && parts.method != Method::HEAD {
        let limit = sandbox_core::gate::push::SECTION_LIMIT;
        let mut dec = decoding_of(&fields).map(Decoder::new);
        let mut decoded = Vec::new();
        let mut undecodable = dec.is_none();
        let mut raw = 0usize;
        while raw < limit {
            match body.data().await {
                Some(Ok(d)) => {
                    raw += d.len();
                    let _ = body.flow_control().release_capacity(d.len());
                    if let Some(x) = dec.as_mut() {
                        match x.push(&d) {
                            Ok(v) => decoded.extend_from_slice(&v),
                            Err(_) => undecodable = true,
                        }
                    }
                    early.push(d);
                }
                Some(Err(_)) => return,
                None => {
                    body_done = true;
                    if let Some(x) = dec.as_mut() {
                        match x.finish() {
                            Ok(v) => decoded.extend_from_slice(&v),
                            Err(_) => undecodable = true,
                        }
                    }
                    break;
                }
            }
        }
        let complete = body_done && decoded.len() <= limit;
        decoded.truncate(limit);
        prefix = Some(BodyPrefix {
            bytes: decoded,
            complete,
            undecodable,
        });
    }
    let mut req = Request {
        method: method.clone(),
        host: hs.clone(),
        port: info.port,
        target: target.clone(),
        headers: fields
            .iter()
            .map(|(k, v)| Header {
                name: k.clone(),
                value: v.clone(),
            })
            .collect(),
        body_prefix: prefix,
    };
    // The pipeline may wait for the developer: off the connection's thread (EGR-H2-006).
    let sh2 = sh.clone();
    let Ok((req, verdict, observer, ref_actions)) = tokio::task::spawn_blocking(move || {
        let (v, o, a) = sh2.hooks.request_refs(&mut req, Transport::VerifiedTls);
        (req, v, o, a)
    })
    .await
    else {
        return;
    };
    match verdict {
        Verdict::Allow(_) => rec(&target, "allow", None),
        Verdict::Deny { reason, body: text } => {
            rec(&target, "deny", Some(&reason));
            // A refused git push answers in git's protocol, so git shows why (EGR-GIT-004).
            let method = req.method.clone();
            if let Some(result) = req.body_prefix.as_ref().and_then(|p| {
                crate::git::push_rejection_with(
                    &method,
                    &req.target,
                    &p.bytes,
                    &text,
                    &reason,
                    &ref_actions,
                )
            }) {
                let r = http::Response::builder()
                    .status(200)
                    .header("x-muzzle-denied", reason.as_str())
                    .header("content-type", "application/x-git-receive-pack-result")
                    .header("cache-control", "no-cache")
                    .header("content-length", result.len().to_string())
                    .body(());
                if let Ok(r) = r
                    && let Ok(mut s) = respond.send_response(r, false)
                {
                    let _ = s.send_data(Bytes::from(result), true);
                }
                return;
            }
            refuse(&mut respond, 403, &reason, &text, json);
            return;
        }
    }
    let upstream_failed = |respond: &mut h2::server::SendResponse<Bytes>| {
        rec(&target, "error", Some("upstream_closed"));
        refuse(respond, 502, "upstream_closed", "", false);
    };
    let Some(state) = up else {
        upstream_failed(&mut respond);
        return;
    };
    let mut out = http::Request::builder()
        .method(parts.method.clone())
        .uri(&parts.uri)
        .version(http::Version::HTTP_2);
    for h in &req.headers {
        if h.name.eq_ignore_ascii_case("host") {
            continue;
        }
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_bytes(&h.value),
        ) {
            out = out.header(k, v);
        }
    }
    let Ok(out) = out.body(()) else {
        upstream_failed(&mut respond);
        return;
    };
    // A connection that died while this stream waited for its decision has had nothing of
    // this stream sent on it: one new connection (EGR-DST-008). A failure after `send_request`
    // accepted the stream is never retried (EGR-H2-011).
    // @spec EGR-DST-008, EGR-H2-011
    let end_now = body_done && early.is_empty();
    let (seen, cur) = state.current().await;
    let ready = match cur {
        Some(u) => u.ready().await.ok(),
        None => None,
    };
    let mut up = match ready {
        Some(u) => u,
        None => {
            let Some(u) = state.replace(seen).await else {
                upstream_failed(&mut respond);
                return;
            };
            let Ok(u) = u.ready().await else {
                upstream_failed(&mut respond);
                return;
            };
            u
        }
    };
    let Ok((resp, up_body)) = up.send_request(out, end_now) else {
        upstream_failed(&mut respond);
        return;
    };
    // The rest of the request body, concurrently with the response.
    if !end_now {
        tokio::spawn(pump_request(early, body, body_done, up_body));
    }
    let resp = match resp.await {
        Ok(r) => r,
        Err(e) => {
            if let Some(reason) = e.reason().filter(|_| e.is_reset()) {
                rec(&target, "error", Some("upstream_reset"));
                respond.send_reset(reason);
            } else {
                upstream_failed(&mut respond);
            }
            return;
        }
    };
    let (rparts, mut rbody) = resp.into_parts();
    let mut headers = rparts.headers;
    // GATE reads the host's answer as received, before scrubbing (EGR-RESP-001).
    let mut feed = observer.map(|o| {
        let pairs: Vec<(String, Vec<u8>)> = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        crate::observe::Feed::new(o, rparts.status.as_u16(), &pairs)
    });
    // CRED scrubbing under the HTTP/1.1 plan; DATA frames replace its framing (EGR-H2-010).
    let mut scrubber = sh.hooks.scrubber(&hs);
    let mut decoder = None;
    if scrubber.is_some() {
        let pairs: Vec<(String, Vec<u8>)> = headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        match scrub::plan_response(
            &method,
            rparts.status.as_u16(),
            &pairs,
            ClientVersion::Http11,
        ) {
            Err(reason) => {
                rec(&target, "deny", Some(reason));
                refuse(
                    &mut respond,
                    502,
                    reason,
                    &format!("muzzle: can't scrub the response from {hs}"),
                    false,
                );
                return;
            }
            Ok(plan) => {
                if plan.framing == scrub::Framing::Untouched {
                    scrubber = None;
                } else {
                    for r in &plan.remove {
                        headers.remove(r.as_str());
                    }
                    decoder = Some(Decoder::new(plan.decoding));
                }
            }
        }
    }
    let mut head = http::Response::builder().status(rparts.status);
    for (k, v) in &headers {
        head = head.header(k, v);
    }
    let Ok(head) = head.body(()) else { return };
    let end = rbody.is_end_stream();
    let Ok(mut client) = respond.send_response(head, end) else {
        return;
    };
    if end {
        if let Some(f) = feed.take() {
            f.end();
        }
        return;
    }
    while let Some(d) = rbody.data().await {
        let Ok(d) = d else {
            client.send_reset(Reason::INTERNAL_ERROR);
            return;
        };
        let n = d.len();
        if let Some(f) = feed.as_mut() {
            f.body(&d);
        }
        let d = match (decoder.as_mut(), scrubber.as_mut()) {
            (Some(dec), Some(s)) => match dec.push(&d) {
                Ok(x) => Bytes::from(s(&x)),
                Err(_) => {
                    client.send_reset(Reason::INTERNAL_ERROR);
                    return;
                }
            },
            _ => d,
        };
        if !d.is_empty() && send_all(&mut client, d).await.is_err() {
            return;
        }
        // Upstream capacity only once the client has taken the bytes (EGR-H2-009).
        let _ = rbody.flow_control().release_capacity(n);
    }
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
            Err(_) => {
                client.send_reset(Reason::INTERNAL_ERROR);
                return;
            }
        }
    }
    if !tail.is_empty() && send_all(&mut client, Bytes::from(tail)).await.is_err() {
        return;
    }
    match rbody.trailers().await {
        Ok(Some(mut tr)) => {
            strip_hop_by_hop(&mut tr);
            let _ = client.send_trailers(tr);
        }
        Ok(None) => {
            let _ = client.send_data(Bytes::new(), true);
        }
        Err(_) => client.send_reset(Reason::INTERNAL_ERROR),
    }
}

/// Copy the rest of a request body upstream, releasing client capacity only as the upstream
/// stream accepts the data (EGR-H2-009).
async fn pump_request(
    early: Vec<Bytes>,
    mut body: RecvStream,
    body_done: bool,
    mut up: SendStream<Bytes>,
) {
    for d in early {
        if send_all(&mut up, d).await.is_err() {
            return;
        }
    }
    if !body_done {
        while let Some(d) = body.data().await {
            let Ok(d) = d else {
                up.send_reset(Reason::CANCEL);
                return;
            };
            let n = d.len();
            if send_all(&mut up, d).await.is_err() {
                return;
            }
            let _ = body.flow_control().release_capacity(n);
        }
    }
    match body.trailers().await {
        Ok(Some(mut tr)) => {
            strip_hop_by_hop(&mut tr);
            let _ = up.send_trailers(tr);
        }
        Ok(None) => {
            let _ = up.send_data(Bytes::new(), true);
        }
        Err(_) => up.send_reset(Reason::CANCEL),
    }
}

/// Send `d` on `s` as its flow-control capacity allows.
async fn send_all(s: &mut SendStream<Bytes>, mut d: Bytes) -> Result<(), h2::Error> {
    while !d.is_empty() {
        s.reserve_capacity(d.len());
        let cap = match std::future::poll_fn(|cx| s.poll_capacity(cx)).await {
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(e),
            None => return Err(h2::Error::from(Reason::CANCEL)),
        };
        if cap == 0 {
            continue;
        }
        let chunk = d.split_to(cap.min(d.len()));
        s.send_data(chunk, false)?;
    }
    Ok(())
}

fn strip_hop_by_hop(h: &mut HeaderMap) {
    for n in CONNECTION_SPECIFIC {
        h.remove(*n);
    }
    h.remove("te");
    h.remove("trailer");
}
