//! Builders for records whose content the specs constrain (AUD-EVT).

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::scrub::Scrubber;
use super::{Event, EventType, bytes_value, u64_value};

/// Total argv content cap per record (AUD-REC-008).
pub const ARGV_CAP: usize = 16 * 1024;

fn ev(ev_ns: u64, ty: EventType, data: Value) -> Event {
    match data {
        Value::Object(data) => Event { ev_ns, ty, data },
        _ => Event {
            ev_ns,
            ty,
            data: Map::new(),
        },
    }
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().map(|s| Value::String(s.clone())).collect())
}

/// Scrub argv (AUD-SCRUB-006) and cap its total content at 16 KiB (AUD-REC-008).
fn argv_value(argv: &[Vec<u8>]) -> Value {
    let scrubber = Scrubber::new();
    let mut out = Vec::new();
    let mut used = 0usize;
    for (i, a) in argv.iter().enumerate() {
        let v = match std::str::from_utf8(a) {
            Ok(s) => Value::String(s.to_string()),
            Err(_) => bytes_value(a),
        };
        let len = match &v {
            Value::String(s) => s.len(),
            other => other.to_string().len(),
        };
        if used + len > ARGV_CAP {
            let left = ARGV_CAP - used;
            if let Value::String(s) = &v {
                let mut cut = left;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push(Value::String(format!(
                    "{}…[+{} bytes]",
                    &s[..cut],
                    s.len() - cut
                )));
            }
            let rest = argv.len() - i - 1;
            if rest > 0 {
                out.push(Value::String(format!("…[+{rest} args]")));
            }
            break;
        }
        used += len;
        out.push(v);
    }
    // Structural rules need neighbouring arguments (`--token X`), so apply them across argv.
    let joined: Vec<String> = out
        .iter()
        .map(|v| v.as_str().map(String::from).unwrap_or_default())
        .collect();
    let scrubbed = scrubber.scrub_argv(&joined);
    Value::Array(
        out.into_iter()
            .zip(scrubbed)
            .map(|(v, s)| if v.is_string() { Value::String(s) } else { v })
            .collect(),
    )
}

/// Coverage of denial kinds on the host platform (AUD-EVT-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    pub network: bool,
    pub direct_connect: bool,
    pub filesystem: bool,
    pub credential: bool,
    pub gating: bool,
}

impl Coverage {
    /// The coverage v1 provides on the host OS.
    // @spec AUD-EVT-003
    pub fn host() -> Coverage {
        Coverage {
            network: true,
            direct_connect: cfg!(target_os = "linux"),
            filesystem: false,
            credential: true,
            gating: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStart {
    pub session_id: String,
    pub muzzle_version: String,
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub kernel_features: Vec<String>,
    pub protections: Vec<String>,
    /// Protections disabled by `--unsafe-no-kernel-sandbox`; empty when not in effect.
    pub unsafe_disabled: Option<Vec<String>>,
    pub coverage: Coverage,
    pub project_root: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub provider_ids: Vec<String>,
    pub policy_hash: Option<[u8; 32]>,
}

/// AUD-EVT-001 to AUD-EVT-003.
// @spec AUD-EVT-001, AUD-EVT-002, AUD-EVT-003
pub fn session_start(ev_ns: u64, s: &SessionStart) -> Event {
    let c = &s.coverage;
    let mut d = json!({
        "session_id": s.session_id,
        "muzzle_version": s.muzzle_version,
        "os": s.os,
        "arch": s.arch,
        "kernel": s.kernel,
        "kernel_features": strs(&s.kernel_features),
        "protections": strs(&s.protections),
        "protection": if s.unsafe_disabled.is_some() { "unprotected" } else { "kernel" },
        "coverage": {
            "network": c.network, "direct_connect": c.direct_connect, "filesystem": c.filesystem,
            "credential": c.credential, "gating": c.gating,
        },
        "project_root": bytes_value(&s.project_root),
        "argv": argv_value(&s.argv),
        "provider_ids": strs(&s.provider_ids),
    });
    if let Some(dis) = &s.unsafe_disabled {
        d["disabled_protections"] = strs(dis);
    }
    if let Some(h) = s.policy_hash {
        d["policy_hash"] = Value::String(hex::encode(h));
    }
    ev(ev_ns, EventType::SessionStart, d)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortReason {
    PolicyUntrusted,
    PolicyInvalid,
    KernelUnsupported,
    IntegrityCheckFailed,
    SinkOpenFailed,
    /// The project guard couldn't start (GATE-GRD-025).
    GuardUnavailable,
    /// The developer cancelled before the agent started (CLI-RUN-007).
    UserCancelled,
}

impl AbortReason {
    pub fn as_str(self) -> &'static str {
        match self {
            AbortReason::PolicyUntrusted => "policy_untrusted",
            AbortReason::PolicyInvalid => "policy_invalid",
            AbortReason::KernelUnsupported => "kernel_unsupported",
            AbortReason::IntegrityCheckFailed => "integrity_check_failed",
            AbortReason::SinkOpenFailed => "sink_open_failed",
            AbortReason::GuardUnavailable => "guard_unavailable",
            AbortReason::UserCancelled => "user_cancelled",
        }
    }
}

// @spec AUD-EVT-005
pub fn session_abort(ev_ns: u64, reason: AbortReason, detail: &str) -> Event {
    ev(
        ev_ns,
        EventType::SessionAbort,
        json!({"reason": reason.as_str(), "detail": detail}),
    )
}

/// AUD-EVT-004. Counts and suppressed counts are filled in by the writer.
// @spec AUD-EVT-004
/// `setup_ns` is muzzle's pre-spawn setup time (CLI-PERF-002), when the agent was spawned.
pub fn session_end(ev_ns: u64, exit_code: i32, duration_ns: u64, setup_ns: Option<u64>) -> Event {
    let mut e = ev(
        ev_ns,
        EventType::SessionEnd,
        json!({"exit_code": exit_code, "duration_ns": u64_value(duration_ns)}),
    );
    if let Some(s) = setup_ns {
        e.data.insert("setup_ns".into(), u64_value(s));
    }
    e
}

/// The parts of a URL that may be recorded (AUD-EVT-006): no userinfo, query keys only.
pub(crate) struct SafeUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query_keys: Vec<String>,
}

pub(crate) fn parse_url(url: &str) -> Option<SafeUrl> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or("");
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        (
            h.to_string(),
            after.strip_prefix(':').and_then(|p| p.parse().ok()),
        )
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse().ok())
            }
            _ => (hostport.to_string(), None),
        }
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let query_keys = query
        .map(|q| {
            q.split('&')
                .filter(|kv| !kv.is_empty())
                .map(|kv| kv.split('=').next().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default();
    Some(SafeUrl {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        port,
        path: if path.is_empty() {
            "/".into()
        } else {
            path.into()
        },
        query_keys,
    })
}

impl SafeUrl {
    /// `scheme://host[:port]/path[?k&k2]`, without userinfo or query values.
    pub fn render(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let port = self.port.map(|p| format!(":{p}")).unwrap_or_default();
        let q = if self.query_keys.is_empty() {
            String::new()
        } else {
            format!("?{}", self.query_keys.join("&"))
        };
        format!("{}://{host}{port}{}{q}", self.scheme, self.path)
    }
}

/// AUD-EVT-006: `url` is sanitized (userinfo removed, query values dropped).
// @spec AUD-EVT-006
pub fn net_request(ev_ns: u64, method: &str, url: &str, decision: &str) -> Event {
    let mut d = json!({"method": method, "decision": decision});
    if let Some(u) = parse_url(url) {
        let port = u.port.unwrap_or(if u.scheme == "http" { 80 } else { 443 });
        d["host"] = Value::String(u.host.clone());
        d["port"] = u64_value(port as u64);
        d["path"] = Value::String(u.path.clone());
        d["query_keys"] = strs(&u.query_keys);
    }
    ev(ev_ns, EventType::NetRequest, d)
}

/// AUD-EVT-007. Never takes a credential value.
// @spec AUD-EVT-007
pub fn cred_inject(ev_ns: u64, credential: &str, host: &str, decision: &str) -> Event {
    ev(
        ev_ns,
        EventType::CredInject,
        json!({"credential": credential, "host": host, "decision": decision}),
    )
}

/// AUD-EVT-007.
pub fn cred_withheld(ev_ns: u64, credential: &str, host: &str, reason: &str) -> Event {
    ev(
        ev_ns,
        EventType::CredWithheld,
        json!({"credential": credential, "host": host, "reason": reason, "decision": "deny"}),
    )
}

/// AUD-EVT-009: a quarantined hook, by path and hash.
// @spec AUD-EVT-009
pub fn guard_quarantine(ev_ns: u64, path: &[u8], content: &[u8], quarantine_path: &[u8]) -> Event {
    ev(
        ev_ns,
        EventType::GuardQuarantine,
        json!({
            "path": bytes_value(path),
            "sha256": hex::encode(Sha256::digest(content)),
            "size": u64_value(content.len() as u64),
            "quarantine_path": bytes_value(quarantine_path),
        }),
    )
}

/// AUD-EVT-009: reverted config keys, by name only.
pub fn guard_revert(ev_ns: u64, config_file: &[u8], keys: &[(&str, &str)], reason: &str) -> Event {
    let names: Vec<String> = keys.iter().map(|(k, _)| k.to_string()).collect();
    ev(
        ev_ns,
        EventType::GuardRevert,
        json!({"config_file": bytes_value(config_file), "keys": strs(&names), "reason": reason}),
    )
}
