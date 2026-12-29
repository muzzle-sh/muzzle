//! Strict HTTP/1.1 parsing, hygiene and re-serialization (EGR-HTTP).

pub const MAX_HEAD: usize = 64 * 1024;
pub const MAX_FIELDS: usize = 100;
pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    pub target: String,
    /// `"HTTP/1.1"` or `"HTTP/1.0"`.
    pub version: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Responses only: read to close.
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| tchar(*b))
}

/// The end of the head (index after `\r\n\r\n`), `Ok(None)` if not yet there. A bare LF is
/// malformed wherever it appears.
fn head_end(buf: &[u8]) -> Result<Option<usize>, Malformed> {
    let lim = buf.len().min(MAX_HEAD + 4);
    for i in 0..lim {
        match buf[i] {
            b'\n' if i == 0 || buf[i - 1] != b'\r' => return Err(Malformed),
            b'\r' if i + 1 < buf.len() && buf[i + 1] != b'\n' => return Err(Malformed),
            b'\n' if i >= 3 && &buf[i - 3..=i] == b"\r\n\r\n" => return Ok(Some(i + 1)),
            _ => {}
        }
    }
    if buf.len() > MAX_HEAD {
        Err(Malformed)
    } else {
        Ok(None)
    }
}

/// Header fields from the lines after the start line.
fn fields(lines: &[&[u8]]) -> Result<Vec<(String, Vec<u8>)>, Malformed> {
    if lines.len() > MAX_FIELDS {
        return Err(Malformed);
    }
    let mut out = Vec::with_capacity(lines.len());
    for l in lines {
        if l.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            return Err(Malformed); // obsolete line folding
        }
        let colon = l.iter().position(|b| *b == b':').ok_or(Malformed)?;
        let name = &l[..colon];
        if !token(name) {
            return Err(Malformed);
        }
        let v = &l[colon + 1..];
        let st = v
            .iter()
            .position(|b| *b != b' ' && *b != b'\t')
            .unwrap_or(v.len());
        let en = v
            .iter()
            .rposition(|b| *b != b' ' && *b != b'\t')
            .map(|i| i + 1)
            .unwrap_or(st);
        let value = &v[st..en.max(st)];
        if value.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
            return Err(Malformed);
        }
        out.push((
            String::from_utf8(name.to_vec()).map_err(|_| Malformed)?,
            value.to_vec(),
        ));
    }
    Ok(out)
}

fn split_head(head: &[u8]) -> Vec<&[u8]> {
    let body = &head[..head.len() - 4];
    body.split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect()
}

/// `Content-Length` / `Transfer-Encoding` framing.
fn body_framing(headers: &[(String, Vec<u8>)]) -> Result<Option<Framing>, Malformed> {
    let cl: Vec<&Vec<u8>> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v)
        .collect();
    let te: Vec<&Vec<u8>> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v)
        .collect();
    if !cl.is_empty() && !te.is_empty() {
        return Err(Malformed);
    }
    if cl.len() > 1 || te.len() > 1 {
        return Err(Malformed);
    }
    if let Some(v) = te.first() {
        return if v.as_slice() == b"chunked" {
            Ok(Some(Framing::Chunked))
        } else {
            Err(Malformed)
        };
    }
    if let Some(v) = cl.first() {
        if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
            return Err(Malformed);
        }
        let n: u64 = std::str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or(Malformed)?;
        if n > i64::MAX as u64 {
            return Err(Malformed);
        }
        return Ok(Some(Framing::Length(n)));
    }
    Ok(None)
}

/// Parse a request head from the front of `buf`. `Ok(None)` when more bytes are needed;
/// `Ok(Some((head, framing, consumed)))` when complete.
// @spec EGR-HTTP-001
pub fn parse_request(buf: &[u8]) -> Result<Option<(Head, Framing, usize)>, Malformed> {
    if buf.starts_with(H2_PREFACE)
        || (buf.len() < H2_PREFACE.len()
            && !buf.is_empty()
            && H2_PREFACE.starts_with(buf)
            && buf.len() >= 4)
    {
        return Err(Malformed);
    }
    let Some(end) = head_end(buf)? else {
        return Ok(None);
    };
    if end > MAX_HEAD {
        return Err(Malformed);
    }
    let lines = split_head(&buf[..end]);
    let start = lines[0];
    let parts: Vec<&[u8]> = start.split(|b| *b == b' ').collect();
    if parts.len() != 3
        || !token(parts[0])
        || parts[1].is_empty()
        || parts[1].iter().any(|b| *b <= 0x20 || *b == 0x7f)
    {
        return Err(Malformed);
    }
    let version = match parts[2] {
        b"HTTP/1.1" => "HTTP/1.1",
        b"HTTP/1.0" => "HTTP/1.0",
        _ => return Err(Malformed),
    };
    let headers = fields(&lines[1..])?;
    let hosts = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .count();
    if hosts > 1 || (hosts == 0 && version == "HTTP/1.1") {
        return Err(Malformed);
    }
    let framing = body_framing(&headers)?.unwrap_or(Framing::None);
    let head = Head {
        method: String::from_utf8(parts[0].to_vec()).map_err(|_| Malformed)?,
        target: String::from_utf8(parts[1].to_vec()).map_err(|_| Malformed)?,
        version: version.into(),
        headers,
    };
    Ok(Some((head, framing, end)))
}

/// Parse a response head; `method` decides bodyless responses.
// @spec EGR-HTTP-008
pub fn parse_response(
    buf: &[u8],
    method: &str,
) -> Result<Option<(ResponseHead, Framing, usize)>, Malformed> {
    let Some(end) = head_end(buf)? else {
        return Ok(None);
    };
    let lines = split_head(&buf[..end]);
    let start = std::str::from_utf8(lines[0]).map_err(|_| Malformed)?;
    let mut it = start.splitn(3, ' ');
    let version = it.next().ok_or(Malformed)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Malformed);
    }
    let code = it.next().ok_or(Malformed)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Malformed);
    }
    let status: u16 = code.parse().map_err(|_| Malformed)?;
    if status < 100 {
        return Err(Malformed);
    }
    let reason = it.next().unwrap_or("").to_string();
    let headers = fields(&lines[1..])?;
    let framing = body_framing(&headers)?;
    let framing = if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        Framing::None
    } else {
        framing.unwrap_or(Framing::Close)
    };
    Ok(Some((
        ResponseHead {
            version: version.into(),
            status,
            reason,
            headers,
        },
        framing,
        end,
    )))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkEvent {
    Data(Vec<u8>),
    Trailers(Vec<(String, Vec<u8>)>),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum CState {
    #[default]
    Size,
    Data(u64),
    DataEnd,
    Trailers,
    Done,
}

/// Incremental chunked decoder: chunk extensions are dropped.
#[derive(Debug, Default)]
pub struct ChunkDecoder {
    state: CState,
    buf: Vec<u8>,
    trailers: Vec<Vec<u8>>,
    trailer_bytes: usize,
}

/// A CRLF-terminated line at the front of `b`: `Ok(Some((line, consumed)))`.
fn line(b: &[u8], max: usize) -> Result<Option<(&[u8], usize)>, Malformed> {
    for i in 0..b.len() {
        if b[i] == b'\n' {
            if i == 0 || b[i - 1] != b'\r' {
                return Err(Malformed);
            }
            return Ok(Some((&b[..i - 1], i + 1)));
        }
        if i > max {
            return Err(Malformed);
        }
    }
    if b.len() > max {
        Err(Malformed)
    } else {
        Ok(None)
    }
}

impl ChunkDecoder {
    /// Feed bytes; returns events and whether the body is complete.
    // @spec EGR-HTTP-001
    pub fn push(&mut self, bytes: &[u8]) -> Result<(Vec<ChunkEvent>, bool), Malformed> {
        self.buf.extend_from_slice(bytes);
        let mut ev = Vec::new();
        let mut i = 0;
        loop {
            let rest = &self.buf[i..];
            match self.state {
                CState::Size => {
                    let Some((l, n)) = line(rest, 1024)? else {
                        break;
                    };
                    let size_part = l.split(|b| *b == b';').next().unwrap_or(b"");
                    let size_part = size_part.strip_suffix(b" ").unwrap_or(size_part);
                    if size_part.is_empty()
                        || size_part.len() > 16
                        || !size_part.iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err(Malformed);
                    }
                    let size = u64::from_str_radix(
                        std::str::from_utf8(size_part).map_err(|_| Malformed)?,
                        16,
                    )
                    .map_err(|_| Malformed)?;
                    i += n;
                    self.state = if size == 0 {
                        CState::Trailers
                    } else {
                        CState::Data(size)
                    };
                }
                CState::Data(left) => {
                    if rest.is_empty() {
                        break;
                    }
                    let take = (left as usize).min(rest.len());
                    ev.push(ChunkEvent::Data(rest[..take].to_vec()));
                    i += take;
                    self.state = if take as u64 == left {
                        CState::DataEnd
                    } else {
                        CState::Data(left - take as u64)
                    };
                }
                CState::DataEnd => {
                    if rest.len() < 2 {
                        if rest.first().is_some_and(|b| *b != b'\r') {
                            return Err(Malformed);
                        }
                        break;
                    }
                    if &rest[..2] != b"\r\n" {
                        return Err(Malformed);
                    }
                    i += 2;
                    self.state = CState::Size;
                }
                CState::Trailers => {
                    let Some((l, n)) = line(rest, MAX_HEAD)? else {
                        break;
                    };
                    i += n;
                    self.trailer_bytes += n;
                    if self.trailer_bytes > MAX_HEAD || self.trailers.len() > MAX_FIELDS {
                        return Err(Malformed);
                    }
                    if l.is_empty() {
                        let lines: Vec<&[u8]> =
                            self.trailers.iter().map(|v| v.as_slice()).collect();
                        let t = fields(&lines)?;
                        if !t.is_empty() {
                            ev.push(ChunkEvent::Trailers(t));
                        }
                        self.state = CState::Done;
                    } else {
                        self.trailers.push(l.to_vec());
                    }
                }
                CState::Done => break,
            }
        }
        self.buf.drain(..i);
        Ok((ev, self.state == CState::Done))
    }
    /// Bytes received after the end of the body (the next message).
    pub fn leftover(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

/// Remove proxy and hop-by-hop fields. `upgrade` keeps `Upgrade` (and `Connection: upgrade`) on
/// an upgrade handshake; `h2` keeps `TE: trailers`.
// @spec EGR-HTTP-005
pub fn hygiene(headers: &mut Vec<(String, Vec<u8>)>, upgrade: bool, h2: bool) {
    let named: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    let had_connection = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    headers.retain(|(k, v)| {
        let k = k.to_ascii_lowercase();
        match k.as_str() {
            "proxy-authorization"
            | "proxy-connection"
            | "proxy-authenticate"
            | "connection"
            | "keep-alive"
            | "trailer" => false,
            "te" => h2 && v.eq_ignore_ascii_case(b"trailers"),
            "upgrade" => upgrade,
            other => !named.iter().any(|n| n == other),
        }
    });
    if upgrade && had_connection {
        headers.push(("Connection".into(), b"upgrade".to_vec()));
    }
}

/// Build the upstream head from parsed fields: always `HTTP/1.1`, fields in order.
// @spec EGR-HTTP-002
pub fn serialize_request(head: &Head) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\n", head.method, head.target).into_bytes();
    for (k, v) in &head.headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Re-chunk one piece of body data (`data` empty ends the body; trailers follow).
// @spec EGR-HTTP-002
pub fn chunk(data: &[u8], last: bool, trailers: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    if !data.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
    if last {
        out.extend_from_slice(b"0\r\n");
        for (k, v) in trailers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Connect {
        host: String,
        port: u16,
    },
    Absolute {
        https: bool,
        host: String,
        port: u16,
        path: String,
        authority: String,
    },
}

/// `host[:port]` with bracketed IPv6; the host without brackets.
fn split_authority(a: &str) -> Result<(String, Option<u16>), Malformed> {
    let (host, port) = if let Some(r) = a.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or(Malformed)?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(Malformed)?),
        };
        (h.to_string(), port)
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (a.to_string(), None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Malformed);
            }
            match p.parse::<u32>() {
                Ok(n @ 1..=65535) => Some(n as u16),
                _ => return Err(Malformed),
            }
        }
    };
    if host.is_empty() {
        return Err(Malformed);
    }
    Ok((host, port))
}

/// Classify a request target (EGR-REQ-001). `Err` for origin-form and other schemes.
// @spec EGR-REQ-001
pub fn parse_target(method: &str, target: &str) -> Result<Target, Malformed> {
    if method == "CONNECT" {
        let (host, port) = split_authority(target)?;
        return Ok(Target::Connect {
            host,
            port: port.ok_or(Malformed)?,
        });
    }
    let lower = target
        .get(..8)
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_default();
    let (https, rest) = if lower.starts_with("http://") {
        (false, &target[7..])
    } else if lower.starts_with("https://") {
        (true, &target[8..])
    } else {
        return Err(Malformed);
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return Err(Malformed);
    }
    let mut path = rest[end..].split('#').next().unwrap_or("").to_string();
    if path.is_empty() || path.starts_with('?') {
        path.insert(0, '/');
    }
    let (host, port) = split_authority(authority)?;
    Ok(Target::Absolute {
        https,
        host,
        port: port.unwrap_or(if https { 443 } else { 80 }),
        path,
        authority: authority.to_string(),
    })
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Whether an intercepted request's `Host`/`:authority` agrees with the `CONNECT` target.
// @spec EGR-HTTP-006
pub fn host_matches_connect(host: &str, connect_host: &str, connect_port: u16) -> bool {
    let Ok((h, p)) = split_authority(host) else {
        return false;
    };
    same_host(&h, connect_host) && p.is_none_or(|p| p == connect_port)
}

/// Whether an absolute-form request's `Host` agrees with its target authority.
// @spec EGR-HTTP-007
pub fn host_matches_authority(host: &str, authority: &str, https: bool) -> bool {
    let def = if https { 443 } else { 80 };
    match (split_authority(host), split_authority(authority)) {
        (Ok((h1, p1)), Ok((h2, p2))) => {
            same_host(&h1, &h2) && p1.unwrap_or(def) == p2.unwrap_or(def)
        }
        _ => false,
    }
}

/// HTTP/2 request header validation: no connection-specific fields, lowercase names, and an
/// `:authority` that agrees with the `CONNECT` target. `Err(reason)` otherwise.
// @spec EGR-TLS-006
pub fn check_h2_request(
    headers: &[(String, Vec<u8>)],
    connect_host: &str,
    connect_port: u16,
) -> Result<(), &'static str> {
    for (k, v) in headers {
        if k.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err("malformed_request");
        }
        match k.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => {
                return Err("malformed_request");
            }
            "te" if v.as_slice() != b"trailers" => return Err("malformed_request"),
            ":authority"
                if !host_matches_connect(
                    &String::from_utf8_lossy(v),
                    connect_host,
                    connect_port,
                ) =>
            {
                return Err("host_mismatch");
            }
            "host"
                if !host_matches_connect(
                    &String::from_utf8_lossy(v),
                    connect_host,
                    connect_port,
                ) =>
            {
                return Err("host_mismatch");
            }
            _ => {}
        }
    }
    Ok(())
}

/// The HTTP/2 client settings muzzle sends upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Settings {
    pub enable_push: bool,
}

// @spec EGR-TLS-006
pub fn upstream_h2_settings() -> H2Settings {
    H2Settings { enable_push: false }
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        421 => "Misdirected Request",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

/// A complete proxy-generated response.
/// A response with any content type and body.
pub fn response_bytes(status: u16, ctype: &str, extra: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut s = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n",
        reason_phrase(status),
        body.len()
    );
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    let mut v = s.into_bytes();
    v.extend_from_slice(body);
    v
}

pub fn response(status: u16, extra: &[(&str, &str)], body: &str) -> Vec<u8> {
    response_typed(status, "text/plain; charset=utf-8", extra, body)
}

/// A response muzzle writes itself, with `content_type`.
pub fn response_typed(
    status: u16,
    content_type: &str,
    extra: &[(&str, &str)],
    body: &str,
) -> Vec<u8> {
    let mut s = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        reason_phrase(status),
        body.len()
    );
    for (k, v) in extra {
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    s.push_str("\r\n");
    s.push_str(body);
    s.into_bytes()
}

/// Whether a denial body goes out as JSON (EGR-REQ-011): the request's `Accept` lists a
/// media range whose subtype is `json` or ends in `+json` (any case, parameters ignored), or
/// the request is for a GitHub API host, whose clients (`gh api`) send `*/*` but read only JSON.
// @spec EGR-REQ-011
pub fn wants_json<'a>(accept: impl IntoIterator<Item = &'a [u8]>, host: &str) -> bool {
    if host.eq_ignore_ascii_case("api.github.com")
        || host.eq_ignore_ascii_case("uploads.github.com")
    {
        return true;
    }
    accept.into_iter().any(|v| {
        String::from_utf8_lossy(v).split(',').any(|range| {
            let mt = range
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            mt.split_once('/')
                .is_some_and(|(_, sub)| sub == "json" || sub.ends_with("+json"))
        })
    })
}

/// A denial line in the shape the client reads (EGR-REQ-011): (Content-Type, body).
// @spec EGR-REQ-011
pub fn denial_body(line: &str, json: bool) -> (&'static str, String) {
    if json {
        let l = line.trim_end_matches(['\r', '\n']);
        (
            "application/json; charset=utf-8",
            serde_json::json!({"message": l, "error": l}).to_string(),
        )
    } else {
        ("text/plain; charset=utf-8", line.to_string())
    }
}
