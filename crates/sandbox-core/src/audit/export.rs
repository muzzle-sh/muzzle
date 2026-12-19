//! Redacted export (AUD-EXPORT).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::events::parse_url;
use super::jcs::canonicalize;
use super::replay::status_label;
use super::scrub::Scrubber;
use super::verify::{VerifyStatus, split_lines, verify_bytes};
use super::writer::new_nonce;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jsonl,
    Markdown,
}

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub format: Format,
    pub redact_hosts: bool,
    pub force: bool,
    pub project_root: PathBuf,
    pub home: PathBuf,
    pub username: String,
    pub internal_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// The source is broken or unsealed and `--force` was not given (AUD-EXPORT-005).
    SourceNotIntact(String),
    Invalid(String),
}

static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>]+"#).unwrap());

fn path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// Replace `needle` where it starts on a boundary (`before`) and ends on one (`after`).
fn replace_bounded(
    s: &str,
    needle: &str,
    repl: &str,
    before: impl Fn(char) -> bool,
    after: impl Fn(char) -> bool,
) -> String {
    if needle.is_empty() || !s.contains(needle) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i..].starts_with(needle) {
            let prev_ok = s[..i].chars().next_back().is_none_or(&before);
            let next_ok = s[i + needle.len()..].chars().next().is_none_or(&after);
            if prev_ok && next_ok {
                out.push_str(repl);
                i += needle.len();
                continue;
            }
        }
        let c = s[i..].chars().next().unwrap();
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// RFC 1918, CGNAT, loopback, link-local, ULA.
fn internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => internal_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(internal_v4)
        }
    }
}

fn internal_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

struct Redactor<'a> {
    opts: &'a ExportOptions,
    scrubber: Scrubber,
    names: HashMap<(&'static str, String), String>,
    next: HashMap<&'static str, usize>,
}

impl<'a> Redactor<'a> {
    fn pseudonym(&mut self, kind: &'static str, value: &str) -> String {
        if let Some(p) = self.names.get(&(kind, value.to_string())) {
            return p.clone();
        }
        let n = self.next.entry(kind).or_insert(0);
        *n += 1;
        let p = format!("{kind}-{n}");
        self.names.insert((kind, value.to_string()), p.clone());
        p
    }

    fn internal_host(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if self.opts.internal_domains.iter().any(|d| {
            let d = d
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            h == d || h.ends_with(&format!(".{d}"))
        }) {
            return true;
        }
        // Under no public suffix (AUD-EXPORT-003): the matching rule is not a listed one.
        match psl::suffix(h.as_bytes()) {
            Some(s) => !s.is_known() || s.as_bytes() == h.as_bytes(),
            None => true,
        }
    }

    /// A host or address, pseudonymized when internal.
    fn host(&mut self, host: &str) -> String {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if internal_ip(ip) {
                self.pseudonym("ip", &ip.to_string())
            } else {
                host.to_string()
            };
        }
        if self.internal_host(host) {
            self.pseudonym("host", &host.to_ascii_lowercase())
        } else {
            host.to_string()
        }
    }

    /// `host:port`, `[v6]:port`, `ip:port`, or a unix socket path.
    fn dest(&mut self, d: &str) -> String {
        if d.starts_with('/') {
            let home = self.opts.home.to_string_lossy().to_string();
            let under_home = !home.is_empty() && (d == home || d.starts_with(&format!("{home}/")));
            return if under_home {
                self.pseudonym("path", d)
            } else {
                d.to_string()
            };
        }
        if let Some(rest) = d.strip_prefix('[')
            && let Some((h, port)) = rest.split_once(']')
        {
            let p = self.host(h);
            return format!("[{p}]{port}");
        }
        match d.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => {
                format!("{}:{p}", self.host(h))
            }
            _ if d.parse::<Ipv6Addr>().is_ok() => self.host(d),
            _ => self.host(d),
        }
    }

    /// AUD-EVT-006 structural rule for any URL inside a string.
    fn urls(&self, s: &str) -> String {
        if !s.contains("://") {
            return s.to_string();
        }
        URL.replace_all(s, |c: &regex::Captures| {
            parse_url(&c[0]).map_or_else(|| c[0].to_string(), |u| u.render())
        })
        .into_owned()
    }

    fn url_hosts(&mut self, s: &str) -> String {
        let mut out = s.to_string();
        let found: Vec<String> = URL.find_iter(s).map(|m| m.as_str().to_string()).collect();
        for u in found {
            if let Some(mut parsed) = parse_url(&u) {
                parsed.host = self.host(&parsed.host);
                out = out.replace(&u, &parsed.render());
            }
        }
        out
    }

    /// Project root, then home, then username, on boundaries (AUD-EXPORT-002).
    fn paths(&self, s: &str) -> String {
        let project = self.opts.project_root.to_string_lossy();
        let home = self.opts.home.to_string_lossy();
        let not_path = |c: char| !path_char(c) && c != '/';
        let mut out = replace_bounded(
            s,
            project.trim_end_matches('/'),
            "{project}",
            not_path,
            |c| !path_char(c),
        );
        out = replace_bounded(&out, home.trim_end_matches('/'), "~", not_path, |c| {
            !path_char(c)
        });
        let word = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
        replace_bounded(&out, &self.opts.username, "<user>", word, word)
    }

    fn string(&mut self, key: Option<&str>, s: &str) -> String {
        let mut out = self.urls(s);
        out = self.scrubber.scrub_str(&out);
        if self.opts.redact_hosts {
            out = match key {
                Some("host") => self.host(&out),
                Some("dest") => self.dest(&out),
                _ => self.url_hosts(&out),
            };
        }
        self.paths(&out)
    }

    fn value(&mut self, key: Option<&str>, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.string(key, s)),
            Value::Array(a) => {
                if key == Some("argv") && a.iter().all(Value::is_string) {
                    let argv: Vec<String> =
                        a.iter().map(|x| x.as_str().unwrap().to_string()).collect();
                    let scrubbed = self.scrubber.scrub_argv(&argv);
                    return Value::Array(
                        scrubbed
                            .iter()
                            .map(|s| Value::String(self.paths(s)))
                            .collect(),
                    );
                }
                Value::Array(a.iter().map(|x| self.value(key, x)).collect())
            }
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), self.value(Some(k), &m[k]));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

fn chain(records: Vec<Map<String, Value>>) -> Vec<String> {
    let mut prev = new_nonce();
    let mut out = Vec::with_capacity(records.len());
    for (seq, mut r) in records.into_iter().enumerate() {
        r.insert("seq".into(), Value::String(seq.to_string()));
        r.insert("prev".into(), Value::String(hex::encode(prev)));
        r.remove("hash");
        let v = Value::Object(r);
        let mut h = Sha256::new();
        h.update(prev);
        h.update(canonicalize(&v).as_bytes());
        let hash: [u8; 32] = h.finalize().into();
        let mut v = v;
        v["hash"] = Value::String(hex::encode(hash));
        out.push(canonicalize(&v));
        prev = hash;
    }
    out
}

fn fence_for(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in text.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

// @spec AUD-EXPORT-001, AUD-EXPORT-002, AUD-EXPORT-003, AUD-EXPORT-004, AUD-EXPORT-005, AUD-EXPORT-006
pub fn export(log: &[u8], opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let status = verify_bytes(log).map_err(|e| ExportError::Invalid(e.message))?;
    let label = status_label(&status);
    if status != VerifyStatus::IntactSealed && !opts.force {
        return Err(ExportError::SourceNotIntact(label));
    }
    let (lines, _) = split_lines(log);
    let source: Vec<Map<String, Value>> = lines
        .iter()
        .filter_map(|l| serde_json::from_slice::<Value>(l).ok())
        .filter_map(|v| v.as_object().cloned())
        .collect();
    let source_hash = source
        .last()
        .and_then(|r| r.get("hash"))
        .cloned()
        .unwrap_or(Value::Null);
    let first_ts = source
        .first()
        .and_then(|r| r.get("ts"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut red = Redactor {
        opts,
        scrubber: Scrubber::new(),
        names: HashMap::new(),
        next: HashMap::new(),
    };
    let mut records = vec![
        json!({
            "v": 1, "ev_ns": "0", "ts": first_ts, "type": "export.header",
            "data": {
                "source_hash": source_hash,
                "source_status": label,
                "redactions": {"paths": true, "hosts": opts.redact_hosts, "patterns": true},
            },
        })
        .as_object()
        .unwrap()
        .clone(),
    ];
    for r in &source {
        let mut out = Map::new();
        for k in ["v", "ev_ns", "ts", "type"] {
            if let Some(x) = r.get(k) {
                out.insert(k.into(), x.clone());
            }
        }
        out.insert(
            "data".into(),
            red.value(None, r.get("data").unwrap_or(&Value::Null)),
        );
        records.push(out);
    }
    let chained = chain(records);
    match opts.format {
        Format::Jsonl => {
            let mut b = Vec::new();
            for l in chained {
                b.extend_from_slice(l.as_bytes());
                b.push(b'\n');
            }
            Ok(b)
        }
        Format::Markdown => {
            let mut md = format!("# muzzle session export\n\nSource status: **{label}**\n\n");
            for l in chained {
                let f = fence_for(&l);
                md.push_str(&format!("{f}json\n{l}\n{f}\n\n"));
            }
            Ok(md.into_bytes())
        }
    }
}
