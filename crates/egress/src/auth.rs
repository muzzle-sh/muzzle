//! Client authentication (EGR-AUTH).

use std::time::{Duration, Instant};

use base64::Engine;

/// The per-session proxy token: 256 random bits, hex-encoded.
pub struct ProxyToken(String);

/// Constant-time byte comparison (length leaks only through the result).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u8 | u8::from(a.len() != b.len());
    for i in 0..n {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    std::hint::black_box(diff) == 0
}

impl ProxyToken {
    /// Generate a token and register it with the audit scrubber before returning it.
    // @spec EGR-AUTH-001
    pub fn generate(register: &dyn Fn(&str)) -> ProxyToken {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("the OS random source");
        let v = hex::encode(b);
        register(&v);
        ProxyToken(v)
    }
    pub fn from_value(v: &str) -> ProxyToken {
        ProxyToken(v.to_string())
    }
    pub fn value(&self) -> &str {
        &self.0
    }
    /// Check a `Proxy-Authorization` value: Basic, user `muzzle`, the token, compared in
    /// constant time.
    // @spec EGR-AUTH-002, EGR-AUTH-003
    pub fn check(&self, header: Option<&[u8]>) -> AuthResult {
        let Some(h) = header else {
            return AuthResult::Missing;
        };
        let Ok(s) = std::str::from_utf8(h) else {
            return AuthResult::Bad;
        };
        let Some((scheme, cred)) = s.trim().split_once(' ') else {
            return AuthResult::Bad;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return AuthResult::Bad;
        }
        let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(cred.trim()) else {
            return AuthResult::Bad;
        };
        let Some(colon) = dec.iter().position(|c| *c == b':') else {
            return AuthResult::Bad;
        };
        let user_ok = ct_eq(&dec[..colon], b"muzzle");
        let pass_ok = ct_eq(&dec[colon + 1..], self.0.as_bytes());
        if user_ok & pass_ok {
            AuthResult::Ok
        } else {
            AuthResult::Bad
        }
    }
}

/// The header holding a request's proxy credentials: `Proxy-Authorization`, or on `CONNECT`
/// only, Basic credentials for user `muzzle` in `Authorization`, where Maven 3.9.11 puts them
/// on parallel downloads (EGR-AUTH-006). Anything else in `Authorization` is the origin's, or
/// can't match the token, and counts as no credentials.
// @spec EGR-AUTH-006
pub fn credentials<'a>(
    method: &str,
    proxy_authorization: Option<&'a [u8]>,
    authorization: Option<&'a [u8]>,
) -> Option<&'a [u8]> {
    if proxy_authorization.is_some() || !method.eq_ignore_ascii_case("CONNECT") {
        return proxy_authorization;
    }
    let a = authorization?;
    let (scheme, cred) = std::str::from_utf8(a).ok()?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let dec = base64::engine::general_purpose::STANDARD
        .decode(cred.trim())
        .ok()?;
    dec.starts_with(b"muzzle:").then_some(a)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Ok,
    /// No header: `407` with a challenge, keep the connection.
    Missing,
    /// `407` and close.
    Bad,
}

/// More than 20 failures within one second: close without a response for the rest of it.
pub const FAILURE_LIMIT: u32 = 20;

#[derive(Debug, Default)]
pub struct FailureLimiter {
    window: Option<Instant>,
    count: u32,
}

impl FailureLimiter {
    /// Record a failure at `now`; returns whether a `407` may still be sent.
    // @spec EGR-AUTH-004
    pub fn fail(&mut self, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|w| now.saturating_duration_since(w) >= Duration::from_secs(1))
        {
            self.window = Some(now);
            self.count = 0;
        }
        self.count += 1;
        self.count <= FAILURE_LIMIT
    }
    /// Whether the limit is reached at `now`: the next failure would get no response.
    // @spec EGR-AUTH-008
    pub fn limited(&self, now: Instant) -> bool {
        self.window
            .is_some_and(|w| now.saturating_duration_since(w) < Duration::from_secs(1))
            && self.count >= FAILURE_LIMIT
    }
}

/// Linux: the connect supervisor's published peer ports (LNX-NET-001).
pub trait PeerPorts: Send + Sync {
    fn is_published(&self, port: u16) -> bool;
}

pub const PUBLISH_WAIT: Duration = Duration::from_millis(100);

/// Wait up to `PUBLISH_WAIT` for `port` to be published.
// @spec EGR-AUTH-005
pub fn await_published(ports: &dyn PeerPorts, port: u16) -> bool {
    let t0 = Instant::now();
    loop {
        if ports.is_published(port) {
            return true;
        }
        if t0.elapsed() >= PUBLISH_WAIT {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
