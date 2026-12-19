//! The inherited corporate upstream proxy (EGR-UP).

use std::net::IpAddr;

use base64::Engine;
use sandbox_core::policy::EnvSnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Userinfo from the URL: sent as Basic `Proxy-Authorization` to this proxy only.
    pub auth: Option<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Upstream {
    /// For `https` destinations and tunnels.
    pub https: Option<ProxyUrl>,
    /// For plain `http` destinations.
    pub http: Option<ProxyUrl>,
    pub no_proxy: Vec<String>,
}

fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

enum Parsed {
    Url(ProxyUrl),
    Socks,
    Invalid,
}

fn parse_url(v: &str) -> Parsed {
    let v = v.trim();
    let (scheme, rest) = match v.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), v),
    };
    let https = match scheme.as_str() {
        "http" => false,
        "https" => true,
        s if s.starts_with("socks") => return Parsed::Socks,
        _ => return Parsed::Invalid,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (auth, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => {
            let (u, p) = ui.split_once(':').unwrap_or((ui, ""));
            (Some((pct(u), pct(p))), hp)
        }
        None => (None, authority),
    };
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let Some((h, after)) = r.split_once(']') else {
            return Parsed::Invalid;
        };
        (h.to_string(), after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (hostport.to_string(), None),
        }
    };
    let port = match port {
        Some(p) => match p.parse::<u16>() {
            Ok(n) if n > 0 => n,
            _ => return Parsed::Invalid,
        },
        // curl's default proxy port.
        None => {
            if https {
                443
            } else {
                1080
            }
        }
    };
    if host.is_empty() {
        return Parsed::Invalid;
    }
    Parsed::Url(ProxyUrl {
        https,
        host: host.to_ascii_lowercase(),
        port,
        auth,
    })
}

/// Read the inherited proxy variables, preferring lowercase. Returns the warnings to print
/// (one for an ignored `socks*` URL).
// @spec EGR-UP-001, EGR-UP-004
pub fn from_env(env: &EnvSnapshot) -> (Upstream, Vec<String>) {
    let get = |name: &str| -> Option<String> {
        [name.to_string(), name.to_ascii_uppercase()]
            .iter()
            .find_map(|k| {
                env.get(k)
                    .and_then(|v| v.to_str())
                    .map(str::to_string)
                    .filter(|v| !v.trim().is_empty())
            })
    };
    let mut warnings = Vec::new();
    let mut socks = false;
    let mut take = |name: &str| -> Option<ProxyUrl> {
        match parse_url(&get(name)?) {
            Parsed::Url(u) => Some(u),
            Parsed::Socks => {
                socks = true;
                None
            }
            Parsed::Invalid => None,
        }
    };
    let all = take("all_proxy");
    let https = take("https_proxy").or_else(|| all.clone());
    let http = take("http_proxy").or(all);
    if socks {
        warnings.push("muzzle: ignoring the inherited SOCKS proxy setting; muzzle chains only through http:// or https:// upstream proxies".to_string());
    }
    let no_proxy = get("no_proxy")
        .map(|v| {
            v.split(',')
                .map(|e| e.trim().to_string())
                .filter(|e| !e.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (
        Upstream {
            https,
            http,
            no_proxy,
        },
        warnings,
    )
}

fn cidr_contains(net: &str, ip: IpAddr) -> bool {
    let Some((a, bits)) = net.split_once('/') else {
        return false;
    };
    let (Ok(a), Ok(bits)) = (a.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (a, ip) {
        (IpAddr::V4(n), IpAddr::V4(h)) if bits <= 32 => {
            let m = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(n) & m == u32::from(h) & m
        }
        (IpAddr::V6(n), IpAddr::V6(h)) if bits <= 128 => {
            let m = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(n) & m == u128::from(h) & m
        }
        _ => false,
    }
}

impl Upstream {
    /// The proxy to use for `host:port` (`tls` for TLS and tunnels), after the no-proxy list
    /// (curl's rules).
    // @spec EGR-UP-002
    pub fn for_dest(&self, host: &str, port: u16, tls: bool) -> Option<&ProxyUrl> {
        let _ = port;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let ip = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok();
        let excluded = self.no_proxy.iter().any(|e| {
            if e == "*" {
                return true;
            }
            let e = e
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if e.is_empty() {
                return false;
            }
            match ip {
                Some(ip) => e.parse::<IpAddr>().ok() == Some(ip) || cidr_contains(&e, ip),
                None => host == e || host.ends_with(&format!(".{e}")),
            }
        });
        if excluded {
            return None;
        }
        if tls {
            self.https.as_ref()
        } else {
            self.http.as_ref()
        }
    }
}

fn hostport(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The `CONNECT` request muzzle sends to the upstream proxy.
// @spec EGR-UP-002, EGR-UP-003
pub fn connect_request(p: &ProxyUrl, host: &str, port: u16) -> Vec<u8> {
    let hp = hostport(host, port);
    let mut s = format!("CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n");
    if let Some((k, v)) = auth_header(p) {
        s.push_str(&format!("{k}: {}\r\n", String::from_utf8_lossy(&v)));
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// `Proxy-Authorization` for an absolute-form plain-HTTP request through the proxy.
// @spec EGR-UP-003
pub fn auth_header(p: &ProxyUrl) -> Option<(String, Vec<u8>)> {
    let (u, pw) = p.auth.as_ref()?;
    let v = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{u}:{pw}"))
    );
    Some(("Proxy-Authorization".into(), v.into_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectOutcome {
    Established,
    /// `502 upstream_proxy_auth`: a scheme other than Basic was demanded.
    AuthScheme,
    Refused(u16),
}

/// Interpret the upstream proxy's response to `CONNECT`.
// @spec EGR-UP-006
pub fn connect_outcome(status: u16, headers: &[(String, Vec<u8>)]) -> ConnectOutcome {
    if (200..300).contains(&status) {
        return ConnectOutcome::Established;
    }
    if status == 407 {
        let schemes: Vec<String> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authenticate"))
            .map(|(_, v)| {
                String::from_utf8_lossy(v)
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            })
            .collect();
        if !schemes.is_empty() && !schemes.iter().any(|s| s == "basic") {
            return ConnectOutcome::AuthScheme;
        }
    }
    ConnectOutcome::Refused(status)
}

/// While chaining: the addresses to check, or `None` to proceed by hostname when local
/// resolution failed.
// @spec EGR-UP-005
pub fn chained_addresses(
    local: Result<Vec<std::net::IpAddr>, crate::dns::DnsError>,
) -> Option<Vec<std::net::IpAddr>> {
    local.ok()
}
