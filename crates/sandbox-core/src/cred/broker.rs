//! The per-request side of CRED: the foreign-credential check, substitution and injection
//! (CRED-CHK, CRED-SUB).

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::placeholder::PlaceholderKey;
use super::source::{Resolver, Secret};
use super::{CODE_AND_PACKAGE_HOSTS, Credential, HeaderScheme, Inject, is_git_smart_http};
use crate::audit::{Event, events, time};
use crate::http::{Header, Request, Transport};

/// What CRED tells GATE about a request (GATE surfaces these).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateSignal {
    ForeignCredential { host: String },
    DestinationMismatch { host: String, credential: String },
}

/// Hooks to the rest of the session.
pub trait BrokerHooks: Send + Sync {
    fn audit(&self, ev: Event);
    fn gate(&self, signal: GateSignal);
}

/// A request CRED refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub status: u16,
    pub reason: String,
    pub body: String,
}

/// How a credential reached a request (CRED-SUB-008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    Substituted(String),
    Injected(String),
}

/// The auth-carrying headers before the policy's `inject.header` names.
const AUTH_HEADERS: [&str; 7] = [
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "private-token",
    "job-token",
    "x-github-token",
];
/// The auth-carrying query parameters.
const AUTH_PARAMS: [&str; 4] = ["access_token", "private_token", "token", "api_key"];

const ANTHROPIC_HINT: &str = "ANTHROPIC_API_KEY is bound in your environment, so subscription OAuth auth was blocked. Unset ANTHROPIC_API_KEY to use your Claude subscription, or run: claude setup-token && muzzle secret set claude-oauth";

struct Bound {
    cred: Credential,
    placeholder: String,
}

pub struct Broker {
    creds: Vec<Bound>,
    auth_headers: Vec<String>,
    resolver: Arc<Resolver>,
    hooks: Arc<dyn BrokerHooks>,
    foreign: Mutex<Vec<(String, String)>>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}

fn replace_all(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn pct_decode(s: &str) -> Vec<u8> {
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
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    out
}

/// `Basic <b64>` split into the scheme prefix and decoded credentials.
fn basic_decoded(value: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(value).ok()?;
    let (scheme, rest) = s.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    STANDARD.decode(rest.trim()).ok()
}

/// Query parameters that pre-sign a URL (CRED-SUB-004).
fn presigned(req: &Request) -> bool {
    let names: Vec<String> = req
        .query_params()
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let has = |n: &str| names.iter().any(|k| k == n);
    has("x-amz-signature")
        || has("x-goog-signature")
        || (has("signature") && has("expires"))
        || (has("sig") && has("se"))
}

fn deny(status: u16, reason: &str, body: String) -> Denial {
    Denial {
        status,
        reason: reason.into(),
        body,
    }
}

impl Broker {
    pub fn new(
        creds: Vec<Credential>,
        key: &PlaceholderKey,
        resolver: Arc<Resolver>,
        hooks: Arc<dyn BrokerHooks>,
    ) -> Broker {
        let mut auth_headers: Vec<String> = AUTH_HEADERS.iter().map(|s| s.to_string()).collect();
        for c in &creds {
            for d in &c.destinations {
                for inj in [&d.inject, &d.git_inject].into_iter().flatten() {
                    if let Inject::Header { name, .. } = inj
                        && !auth_headers.contains(&name.to_ascii_lowercase())
                    {
                        auth_headers.push(name.to_ascii_lowercase());
                    }
                }
            }
        }
        let creds = creds
            .into_iter()
            .map(|c| Bound {
                placeholder: key.placeholder(&c.name, &c.prefix),
                cred: c,
            })
            .collect();
        Broker {
            creds,
            auth_headers,
            resolver,
            hooks,
            foreign: Mutex::new(Vec::new()),
        }
    }
    fn bound_creds(&self, host: &str, port: u16) -> Vec<&Bound> {
        self.creds
            .iter()
            .filter(|b| b.cred.destination_for(host, port).is_some())
            .collect()
    }
    /// Whether `host:port` is auth-guarded (a bound host or a code-and-package host).
    pub fn auth_guarded(&self, host: &str, port: u16) -> bool {
        self.bound(host, port) || (port == 443 && CODE_AND_PACKAGE_HOSTS.contains(&host))
    }
    /// Whether a credential is bound to `host:port`.
    pub fn bound(&self, host: &str, port: u16) -> bool {
        self.creds
            .iter()
            .any(|b| b.cred.destination_for(host, port).is_some())
    }
    fn is_auth_header(&self, name: &str) -> bool {
        self.auth_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name))
    }
    fn withheld(&self, credential: &str, host: &str, reason: &str) {
        self.hooks.audit(events::cred_withheld(
            time::now_ns(),
            credential,
            host,
            reason,
        ));
    }
    /// The 403 body and the summary hint for a foreign-credential denial (CRED-CHK-004).
    fn foreign_text(&self, host: &str, bound: &[&Bound]) -> (String, String) {
        if host == "api.anthropic.com"
            && bound
                .iter()
                .any(|b| b.cred.name == "anthropic" && b.cred.prov.provider == "builtin")
        {
            return (
                format!(
                    "muzzle: request to {host} denied: it carries a credential muzzle didn't issue. {ANTHROPIC_HINT}\n"
                ),
                ANTHROPIC_HINT.to_string(),
            );
        }
        let hint = match bound.first() {
            Some(b) => format!(
                "credential {} ({}) is bound to {host}; send its placeholder{}, or bind a different credential for this host in muzzle.toml [[credentials]]",
                b.cred.name,
                b.cred.source.describe(),
                b.cred
                    .placeholder_env
                    .first()
                    .map(|e| format!(" (${e})"))
                    .unwrap_or_default()
            ),
            None => format!(
                "{host} accepts only credentials bound by muzzle; bind one in muzzle.toml [[credentials]]"
            ),
        };
        (
            format!("muzzle: request to {host} carried a credential muzzle didn't issue: {hint}\n"),
            hint,
        )
    }
    /// The foreign-credential check, run before GATE (CRED-CHK-001).
    // @spec CRED-CHK-001, CRED-CHK-002, CRED-CHK-003, CRED-CHK-004
    pub fn check(&self, req: &Request, transport: Transport) -> Result<(), Denial> {
        let _ = transport;
        let host = req.host.as_str();
        if self.auth_guarded(host, req.port) {
            let bound = self.bound_creds(host, req.port);
            let ours = |v: &[u8]| bound.iter().any(|b| contains(v, b.placeholder.as_bytes()));
            let mut foreign = req
                .headers
                .iter()
                .filter(|h| self.is_auth_header(&h.name))
                .any(|h| {
                    let v = &h.value;
                    !(ours(v) || basic_decoded(v).is_some_and(|d| ours(&d)))
                });
            foreign |= req.query_params().iter().any(|(k, v)| {
                AUTH_PARAMS.iter().any(|p| k.eq_ignore_ascii_case(p)) && !ours(&pct_decode(v))
            });
            if foreign {
                let (body, hint) = self.foreign_text(host, &bound);
                let name = bound.first().map(|b| b.cred.name.as_str()).unwrap_or("");
                self.withheld(name, host, "foreign_credential");
                self.hooks.gate(GateSignal::ForeignCredential {
                    host: host.to_string(),
                });
                let mut f = self.foreign.lock().unwrap_or_else(|e| e.into_inner());
                if !f.iter().any(|(h, _)| h == host) {
                    f.push((host.to_string(), hint));
                }
                return Err(deny(403, "foreign_credential", body));
            }
            return Ok(());
        }
        // Not guarded: a placeholder anywhere is forwarded as is, and recorded (CRED-CHK-003).
        for b in &self.creds {
            let p = b.placeholder.as_bytes();
            let in_headers = req.headers.iter().any(|h| {
                contains(&h.value, p) || basic_decoded(&h.value).is_some_and(|d| contains(&d, p))
            });
            let in_url =
                contains(req.target.as_bytes(), p) || contains(&pct_decode(&req.target), p);
            let in_body = req
                .body_prefix
                .as_ref()
                .is_some_and(|bp| contains(&bp.bytes, p));
            if in_headers || in_url || in_body {
                self.withheld(&b.cred.name, host, "destination_mismatch");
                self.hooks.gate(GateSignal::DestinationMismatch {
                    host: host.to_string(),
                    credential: b.cred.name.clone(),
                });
            }
        }
        Ok(())
    }
    /// Substitute or inject after GATE allows. Returns the credentials applied.
    // @spec CRED-SUB-001, CRED-SUB-002, CRED-SUB-003, CRED-SUB-004, CRED-SUB-005, CRED-SUB-006, CRED-SUB-007, CRED-SUB-008, CRED-SUB-009
    pub fn substitute(
        &self,
        req: &mut Request,
        transport: Transport,
        degraded: bool,
    ) -> Result<Vec<Applied>, Denial> {
        if degraded {
            return Err(deny(
                503,
                "audit_degraded",
                "muzzle: the audit log is unavailable; requests are denied\n".into(),
            ));
        }
        let host = req.host.clone();
        if transport == Transport::Plaintext {
            // Bound to the host on any port: plain HTTP goes to port 80, destinations to 443.
            let on_host = self.creds.iter().filter(|b| {
                b.cred
                    .destinations
                    .iter()
                    .any(|d| d.host.matches(&host, d.host.port.unwrap_or(443)))
            });
            for b in on_host {
                let p = b.placeholder.as_bytes();
                if req.headers.iter().any(|h| contains(&h.value, p))
                    || contains(req.target.as_bytes(), p)
                {
                    self.withheld(&b.cred.name, &host, "plaintext");
                }
            }
            return Ok(vec![]);
        }
        let bound = self.bound_creds(&host, req.port);
        if bound.is_empty() {
            return Ok(vec![]);
        }
        // Responses must be scrubbable (CRED-SUB-007).
        req.headers
            .retain(|h| !h.name.eq_ignore_ascii_case("sec-websocket-extensions"));
        match req
            .headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case("accept-encoding"))
        {
            Some(h) => h.value = b"identity".to_vec(),
            None => req.headers.push(Header {
                name: "Accept-Encoding".into(),
                value: b"identity".to_vec(),
            }),
        }
        // Never in URLs or bodies (CRED-SUB-005).
        for b in &bound {
            let p = b.placeholder.as_bytes();
            if contains(req.target.as_bytes(), p)
                || contains(&pct_decode(&req.target), p)
                || req
                    .body_prefix
                    .as_ref()
                    .is_some_and(|bp| contains(&bp.bytes, p))
            {
                self.withheld(&b.cred.name, &host, "position_not_header");
            }
        }
        let mut applied: Vec<Applied> = Vec::new();
        let mut substituted_any = false;
        for i in 0..req.headers.len() {
            if !self.is_auth_header(&req.headers[i].name) {
                continue;
            }
            for b in &bound {
                let p = b.placeholder.as_bytes();
                let value = req.headers[i].value.clone();
                let direct = contains(&value, p);
                let basic = if direct {
                    None
                } else {
                    basic_decoded(&value).filter(|d| contains(d, p))
                };
                if !direct && basic.is_none() {
                    continue;
                }
                let secret = match self.secret(b, &host) {
                    Ok(s) => s,
                    Err(_) if anonymous_read(req, &host) => return Ok(strip_auth(self, req)),
                    Err(d) => return Err(d),
                };
                req.headers[i].value = match basic {
                    Some(d) => format!(
                        "Basic {}",
                        STANDARD.encode(replace_all(&d, p, secret.expose()))
                    )
                    .into_bytes(),
                    None => replace_all(&value, p, secret.expose()),
                };
                substituted_any = true;
                if !applied.contains(&Applied::Substituted(b.cred.name.clone())) {
                    applied.push(Applied::Substituted(b.cred.name.clone()));
                    self.hooks.audit(events::cred_inject(
                        time::now_ns(),
                        &b.cred.name,
                        &host,
                        "substituted",
                    ));
                }
            }
        }
        if !substituted_any && !presigned(req) {
            let git = is_git_smart_http(req.path(), req.query());
            let injector = bound.iter().find_map(|b| {
                let d = b.cred.destination_for(&host, req.port)?;
                let inj = if git {
                    d.git_inject.as_ref()
                } else {
                    d.inject.as_ref()
                }?;
                Some((*b, inj.clone()))
            });
            if let Some((b, inj)) = injector {
                let secret = match self.secret(b, &host) {
                    Ok(s) => s,
                    Err(_) if anonymous_read(req, &host) => return Ok(strip_auth(self, req)),
                    Err(d) => return Err(d),
                };
                let s = String::from_utf8_lossy(secret.expose()).into_owned();
                let (name, value) = match inj {
                    Inject::Header {
                        name,
                        scheme: HeaderScheme::Bearer,
                    } => (name, format!("Bearer {s}")),
                    Inject::Header {
                        name,
                        scheme: HeaderScheme::Token,
                    } => (name, format!("token {s}")),
                    Inject::Header {
                        name,
                        scheme: HeaderScheme::Raw,
                    } => (name, s),
                    Inject::Basic { user } => (
                        "Authorization".to_string(),
                        format!("Basic {}", STANDARD.encode(format!("{user}:{s}"))),
                    ),
                };
                req.headers.retain(|h| !h.name.eq_ignore_ascii_case(&name));
                req.headers.push(Header {
                    name,
                    value: value.into_bytes(),
                });
                applied.push(Applied::Injected(b.cred.name.clone()));
                self.hooks.audit(events::cred_inject(
                    time::now_ns(),
                    &b.cred.name,
                    &host,
                    "injected",
                ));
            }
        }
        Ok(applied)
    }
    fn secret(&self, b: &Bound, host: &str) -> Result<Arc<Secret>, Denial> {
        self.resolver.get(&b.cred.name).map_err(|u| {
            deny(
                403,
                u.reason(),
                unavailable_body(&b.cred.name, host, u.reason()),
            )
        })
    }
    /// Hosts with `foreign_credential` denials this session, with the hint (CRED-CHK-005).
    // @spec CRED-CHK-005
    pub fn foreign_summary(&self) -> Vec<(String, String)> {
        self.foreign
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    /// The (real value, placeholder) pairs bound to `host:port`, for response scrubbing.
    pub fn scrub_values(&self, host: &str, port: u16) -> Vec<(Arc<Secret>, String)> {
        self.bound_creds(host, port)
            .into_iter()
            .filter_map(|b| {
                self.resolver
                    .get(&b.cred.name)
                    .ok()
                    .map(|s| (s, b.placeholder.clone()))
            })
            .collect()
    }
}

/// A read on a GitHub host, which GitHub serves without a token for public data (CRED-SRC-010).
// @spec CRED-SRC-010
fn anonymous_read(req: &Request, host: &str) -> bool {
    let github = host == "github.com"
        || host.ends_with(".github.com")
        || host == "githubusercontent.com"
        || host.ends_with(".githubusercontent.com");
    if !github {
        return false;
    }
    let path = req.path();
    let receive = path.ends_with("/git-receive-pack")
        || req
            .query_params()
            .iter()
            .any(|(k, v)| *k == "service" && *v == "git-receive-pack");
    match req.method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" => !receive,
        "POST" if path.ends_with("/git-upload-pack") => true,
        "POST" if path == "/graphql" || path == "/api/graphql" => {
            crate::gate::graphql::classify_request(req) == Some(crate::gate::GraphqlOp::Query)
        }
        _ => false,
    }
}

/// Remove every auth-carrying header, so nothing the agent sent (a placeholder) goes upstream.
fn strip_auth(b: &Broker, req: &mut Request) -> Vec<Applied> {
    req.headers.retain(|h| !b.is_auth_header(&h.name));
    vec![]
}

/// The 403 body for a credential that couldn't be resolved (CRED-SRC-008).
// @spec CRED-SRC-008
// @spec GATE-MSG-001
pub fn unavailable_body(name: &str, host: &str, _reason: &str) -> String {
    format!(
        "muzzle: credential {name} can't be read, so muzzle refuses requests to {host} that need it; run muzzle doctor at a terminal to see why\n"
    )
}
