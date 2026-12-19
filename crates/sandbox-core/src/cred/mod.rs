//! The credential broker (CRED): the credential model, the agent's credential environment,
//! placeholders, sources, the foreign-credential check, substitution and injection, response
//! scrubbing, and exposure warnings.

pub mod broker;
pub mod env;
pub mod placeholder;
pub mod scrub;
pub mod source;
pub mod warn;

use std::path::PathBuf;

use crate::policy::{DomainPattern, Provenance, ResolvedPolicy};

/// How a real value is put into a request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inject {
    /// `<header>: Bearer <secret>`, `token <secret>` or `<secret>`.
    Header { name: String, scheme: HeaderScheme },
    /// `Authorization: Basic b64(<user>:<secret>)`.
    Basic { user: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderScheme {
    Bearer,
    Token,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub host: DomainPattern,
    /// The destination's own `inject`, else the credential-level one.
    pub inject: Option<Inject>,
    pub git_inject: Option<Inject>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `env:<NAME>`; catalog entries may list fallbacks (`GITHUB_TOKEN`, else `GH_TOKEN`).
    Env(Vec<String>),
    File(PathBuf),
    OsStore {
        service: String,
        account: String,
    },
}

/// An active credential, interpreted from a resolved `[[credentials]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub name: String,
    pub source: Source,
    pub placeholder_env: Vec<String>,
    pub prefix: String,
    pub destinations: Vec<Destination>,
    pub prov: Provenance,
}

impl Credential {
    /// The destination matching `host:port`, if any.
    pub fn destination_for(&self, host: &str, port: u16) -> Option<&Destination> {
        self.destinations
            .iter()
            .find(|d| d.host.matches(host, port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredError {
    pub spec: &'static str,
    pub message: String,
}

impl std::fmt::Display for CredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.spec)
    }
}

impl std::error::Error for CredError {}

fn err(spec: &'static str, message: String) -> CredError {
    CredError { spec, message }
}

fn parse_source(name: &str, text: &str, builtin: bool) -> Result<Source, CredError> {
    if let Some(var) = text.strip_prefix("env:") {
        if builtin && let Some(vars) = crate::policy::builtin::catalog_sources(name) {
            return Ok(Source::Env(vars.iter().map(|v| v.to_string()).collect()));
        }
        if !var.is_empty() {
            return Ok(Source::Env(vec![var.to_string()]));
        }
    } else if let Some(path) = text.strip_prefix("file:") {
        if !path.is_empty() {
            return Ok(Source::File(PathBuf::from(path)));
        }
    } else if let Some(rest) = text.strip_prefix("os-store:")
        && let Some((service, account)) = rest.split_once('/')
        && !service.is_empty()
        && !account.is_empty()
    {
        return Ok(Source::OsStore {
            service: service.into(),
            account: account.into(),
        });
    }
    Err(err(
        "CRED-MOD-001",
        format!(
            "credential {name:?}: source {text:?} must be env:<NAME>, file:<path> or os-store:<service>/<account>"
        ),
    ))
}

fn parse_inject(name: &str, v: &toml::Value) -> Result<Inject, CredError> {
    let bad = || {
        err(
            "CRED-MOD-001",
            format!("credential {name:?}: inject must be {{ header, scheme }} or {{ basic_user }}"),
        )
    };
    let t = v.as_table().ok_or_else(bad)?;
    if let Some(user) = t.get("basic_user") {
        if t.len() != 1 {
            return Err(bad());
        }
        return Ok(Inject::Basic {
            user: user.as_str().ok_or_else(bad)?.to_string(),
        });
    }
    let header = t
        .get("header")
        .and_then(|h| h.as_str())
        .filter(|h| !h.is_empty())
        .ok_or_else(bad)?;
    let scheme = match t.get("scheme").and_then(|s| s.as_str()).ok_or_else(bad)? {
        "bearer" => HeaderScheme::Bearer,
        "token" => HeaderScheme::Token,
        "raw" => HeaderScheme::Raw,
        _ => return Err(bad()),
    };
    if t.keys().any(|k| k != "header" && k != "scheme") {
        return Err(bad());
    }
    Ok(Inject::Header {
        name: header.to_string(),
        scheme,
    })
}

/// Whether two destination patterns can cover the same host.
fn overlaps(a: &DomainPattern, b: &DomainPattern) -> bool {
    if a.port.unwrap_or(443) != b.port.unwrap_or(443) {
        return false;
    }
    let covers = |w: &DomainPattern, h: &str| {
        h == w.host || (w.wildcard && h.ends_with(&format!(".{}", w.host)))
    };
    match (a.wildcard, b.wildcard) {
        (false, false) => a.host == b.host,
        (true, false) => covers(a, &b.host),
        (false, true) => covers(b, &a.host),
        (true, true) => covers(a, &b.host) || covers(b, &a.host),
    }
}

/// Interpret the resolved policy's `[[credentials]]` entries.
// @spec CRED-MOD-001, CRED-MOD-003
pub fn credentials(policy: &ResolvedPolicy) -> Result<Vec<Credential>, CredError> {
    let mut out = Vec::new();
    for rule in &policy.credentials {
        let c = &rule.value;
        let builtin = rule.prov.provider == "builtin";
        let source = parse_source(&c.name, &c.source, builtin)?;
        let level = c
            .extra
            .get("inject")
            .map(|v| parse_inject(&c.name, v))
            .transpose()?;
        let raw: Vec<toml::Value> = c
            .extra
            .get("destinations")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut destinations = Vec::new();
        for (i, host) in c.destinations.iter().enumerate() {
            let (inject, git_inject) = match raw.get(i).and_then(|v| v.as_table()) {
                Some(t) => (
                    t.get("inject")
                        .map(|v| parse_inject(&c.name, v))
                        .transpose()?,
                    t.get("git_inject")
                        .map(|v| parse_inject(&c.name, v))
                        .transpose()?,
                ),
                None => (level.clone(), None),
            };
            destinations.push(Destination {
                host: host.clone(),
                inject,
                git_inject,
            });
        }
        out.push(Credential {
            name: c.name.clone(),
            source,
            placeholder_env: c.placeholder_env.clone(),
            prefix: c.prefix.clone().unwrap_or_default(),
            destinations,
            prov: rule.prov.clone(),
        });
    }
    // One injector per host (CRED-MOD-003).
    for (i, a) in out.iter().enumerate() {
        for b in &out[i + 1..] {
            for da in a
                .destinations
                .iter()
                .filter(|d| d.inject.is_some() || d.git_inject.is_some())
            {
                for db in b
                    .destinations
                    .iter()
                    .filter(|d| d.inject.is_some() || d.git_inject.is_some())
                {
                    if overlaps(&da.host, &db.host) {
                        return Err(err(
                            "CRED-MOD-003",
                            format!(
                                "credentials {:?} and {:?} both inject into {}; at most one credential may inject per host",
                                a.name, b.name, da.host
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Every credential destination host with its credential name, in policy order: the implicit
/// `network.allow` entries (CRED-MOD-002).
// @spec CRED-MOD-002
pub fn implicit_allows(creds: &[Credential]) -> Vec<(String, DomainPattern)> {
    creds
        .iter()
        .flat_map(|c| {
            c.destinations
                .iter()
                .map(|d| (c.name.clone(), d.host.clone()))
        })
        .collect()
}

/// The startup-line fragment, e.g.
/// `muzzle: credentials: github → github.com, api.github.com`.
pub fn startup_line(creds: &[Credential]) -> Option<String> {
    if creds.is_empty() {
        return None;
    }
    let parts: Vec<String> = creds
        .iter()
        .map(|c| {
            format!(
                "{} → {}",
                c.name,
                c.destinations
                    .iter()
                    .map(|d| d.host.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .collect();
    Some(format!("muzzle: credentials: {}", parts.join("; ")))
}

/// Whether `path`/`query` make a git smart-HTTP request.
pub fn is_git_smart_http(path: &str, query: Option<&str>) -> bool {
    if path.ends_with("/git-upload-pack") || path.ends_with("/git-receive-pack") {
        return true;
    }
    path.ends_with("/info/refs")
        && query.is_some_and(|q| {
            q.split('&')
                .any(|p| p == "service=git-upload-pack" || p == "service=git-receive-pack")
        })
}

impl Source {
    /// `env:NAME`, `file:/path` or `os-store:service/account`, for messages.
    pub fn describe(&self) -> String {
        match self {
            Source::Env(v) => v
                .iter()
                .map(|n| format!("env:{n}"))
                .collect::<Vec<_>>()
                .join(" or "),
            Source::File(p) => format!("file:{}", p.display()),
            Source::OsStore { service, account } => format!("os-store:{service}/{account}"),
        }
    }
}

/// The code-and-package hosts (EGR), auth-guarded even with no credential bound.
pub const CODE_AND_PACKAGE_HOSTS: [&str; 6] = [
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "registry.npmjs.org",
    "upload.pypi.org",
    "crates.io",
];
