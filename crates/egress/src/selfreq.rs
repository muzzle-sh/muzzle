//! One HTTPS request that muzzle itself sends through its own proxy, so it is gated, credential-
//! substituted and audited like the agent's (GATE-GQL-006).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use rustls::pki_types::{CertificateDer, ServerName};

/// What to send.
pub struct SelfRequest<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// POST `req` to `https://<host><path>` through the proxy at `proxy`, trusting only muzzle's CA
/// (`ca_der`). `connected` gets the local port right after the TCP connect, before the proxy
/// needs it (EGR-AUTH-005 on Linux). Returns the status and the decoded body.
pub fn post(
    proxy: SocketAddr,
    token: &str,
    ca_der: &[u8],
    req: &SelfRequest<'_>,
    timeout: Duration,
    connected: &dyn Fn(u16),
) -> Result<(u16, Vec<u8>), String> {
    let deadline = Instant::now() + timeout;
    let left = || {
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    };
    let mut s = TcpStream::connect_timeout(&proxy, left()).map_err(|e| e.to_string())?;
    if let Ok(a) = s.local_addr() {
        connected(a.port());
    }
    s.set_read_timeout(Some(left()))
        .map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(left()))
        .map_err(|e| e.to_string())?;
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("muzzle:{token}"));
    write!(
        s,
        "CONNECT {h}:443 HTTP/1.1\r\nHost: {h}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n",
        h = req.host
    )
    .map_err(|e| e.to_string())?;
    let head = read_head(&mut s)?;
    let status = status_of(&head)?;
    if status != 200 {
        return Err(format!("proxy answered CONNECT with {status}"));
    }

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| e.to_string())?;
    let cfg = rustls::ClientConfig::builder_with_provider(crate::proxy::ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(req.host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut t = rustls::StreamOwned::new(conn, s);

    let mut out = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        req.path,
        req.host,
        req.body.len()
    )
    .into_bytes();
    for (k, v) in &req.headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    t.write_all(&out).map_err(|e| e.to_string())?;
    t.flush().map_err(|e| e.to_string())?;

    let mut all = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err("timed out".into());
        }
        t.sock
            .set_read_timeout(Some(left()))
            .map_err(|e| e.to_string())?;
        match t.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                all.extend_from_slice(&buf[..n]);
                if all.len() > 4 << 20 {
                    return Err("response too large".into());
                }
                if let Some(done) = complete(&all) {
                    return Ok(done);
                }
            }
            // A peer that closes without close_notify still delivered the body.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    complete(&all)
        .or_else(|| {
            let end = find(&all, b"\r\n\r\n")?;
            Some((status_of(&all[..end]).ok()?, all[end + 4..].to_vec()))
        })
        .ok_or_else(|| "incomplete response".into())
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn read_head(s: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err("response head too large".into());
        }
        match s.read(&mut b) {
            Ok(0) => return Err("proxy closed the connection".into()),
            Ok(_) => head.push(b[0]),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(head)
}

fn status_of(head: &[u8]) -> Result<u16, String> {
    let line = head.split(|c| *c == b'\n').next().unwrap_or_default();
    std::str::from_utf8(line)
        .ok()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "malformed status line".into())
}

fn header<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    std::str::from_utf8(head)
        .ok()?
        .split("\r\n")
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
}

/// The status and body once the response is complete (Content-Length or chunked).
fn complete(all: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = find(all, b"\r\n\r\n")?;
    let head = &all[..end];
    let body = &all[end + 4..];
    let status = status_of(head).ok()?;
    if header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let nl = find(&body[i..], b"\r\n")?;
            let size_text = std::str::from_utf8(&body[i..i + nl]).ok()?;
            let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
            i += nl + 2;
            if size == 0 {
                return Some((status, out));
            }
            out.extend_from_slice(body.get(i..i + size)?);
            i += size + 2;
        }
    }
    let len: usize = header(head, "content-length")?.parse().ok()?;
    (body.len() >= len).then(|| (status, body[..len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::complete;

    #[test]
    fn chunked_and_sized_bodies() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(complete(r), Some((200, b"hello".to_vec())));
        let r = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
        assert_eq!(complete(r), Some((200, b"hello".to_vec())));
        assert_eq!(
            complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"),
            None
        );
    }
}
