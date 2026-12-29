//! The control socket's wire format (DASH-PROTO): UTF-8 JSON objects, one per line.

/// The protocol version (major, minor). A different major is refused (DASH-PROTO-003).
pub const VERSION: (u32, u32) = (1, 1);
/// The longest line accepted, newline excluded (DASH-PROTO-001).
pub const MAX_LINE: usize = 64 * 1024;

/// A prompt answer (DASH-PR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    ApproveOnce,
    AllowSession,
    Allowlist,
    Deny,
}

/// Where a prompt's resolution came from (DASH-PR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Terminal,
    Dash,
    System,
}

/// What a client is (DASH-PROTO-007): a dash makes prompts wait and may act; a watcher only
/// receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Dash,
    Watch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    Hello {
        version: (u32, u32),
        token: Vec<u8>,
        role: Role,
    },
    Answer {
        prompt: u64,
        choice: Choice,
    },
    Rename {
        name: Option<String>,
        desc: Option<String>,
    },
    Ack {
        item: String,
    },
    FloodOverride,
    /// End the session (DASH-STOP-001).
    Stop,
    /// Make this connection the attached terminal (DASH-ATT-001).
    Attach {
        cols: u16,
        rows: u16,
        /// The first history line the client doesn't have; `None`: it wants no history
        /// (DASH-ATT-019).
        history_from: Option<u64>,
    },
    /// Terminal input for the agent's pty (DASH-ATT-003).
    In(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
    },
    Detach,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Attention,
    Working,
    Idle,
}

/// A session's static facts, as in `<id>.json` (DASH-REG-004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    pub session: String,
    pub sigil: String,
    pub name: String,
    pub desc: String,
    pub project: String,
    /// `argv[0]`'s basename, never the arguments.
    pub agent: String,
    pub argc: usize,
    pub pid: i32,
    /// Start time, nanoseconds since the Unix epoch.
    pub start_ns: u64,
    pub interactive: bool,
    /// Started with `muzzle run --detach`: only such a session can be attached (DASH-REG-004).
    pub detached: bool,
}

/// An open prompt as a dash sees it (DASH-PROTO-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptInfo {
    pub id: u64,
    /// `network` or `action`.
    pub kind: String,
    /// `read`, `write` or `destructive`; `None` for network prompts.
    pub class: Option<String>,
    pub rules: Vec<String>,
    pub host: String,
    pub port: u16,
    pub method: Option<String>,
    pub path: Option<String>,
    pub reasons: Vec<String>,
    pub details: Vec<String>,
    /// Milliseconds left until the deadline when the message was made; never a wall clock.
    pub remaining_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedKind {
    /// A denied request: the host, the rule for action denials, the reason code and its plain text.
    Denial {
        host: String,
        rule: Option<String>,
        reason: String,
        plain: String,
    },
    /// A guard event: `quarantine` or `revert`, the path, and whether the git dir is shared.
    Guard {
        kind: String,
        path: String,
        shared: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedEntry {
    pub time_ns: u64,
    pub kind: FeedKind,
}

/// Something that puts a session in Needs attention (DASH-STAT-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionItem {
    /// Stable within a session: `prompt:<id>`, `burst:rule:<id>`, `burst:host:<host>`,
    /// `guard:<n>`, `flood`, `degraded`.
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    pub allowed: u64,
    pub denied: u64,
    pub prompts: u64,
    /// The session-end guard summary (GATE-GRD-026, DASH-PROTO-005): present when the guard
    /// quarantined or reverted anything, so a client can print `muzzle guard review <session>`.
    pub guard: Option<GuardCounts>,
}

/// Guard actions over the session (GATE-GRD-015's counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GuardCounts {
    pub quarantined: u64,
    pub reverted: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMsg {
    Welcome {
        version: (u32, u32),
        facts: Facts,
        section: Section,
        detail: String,
        /// The section without attention items: Working or Idle (DASH-STAT-007); `None`
        /// from a muzzle that doesn't send it.
        activity: Option<Section>,
        prompts: Vec<PromptInfo>,
        attention: Vec<AttentionItem>,
        feed: Vec<FeedEntry>,
    },
    PromptOpen(PromptInfo),
    PromptClose {
        id: u64,
        outcome: String,
        via: Via,
    },
    Feed(FeedEntry),
    Status {
        section: Section,
        detail: String,
        /// As in `Welcome` (DASH-STAT-007).
        activity: Option<Section>,
        attention: Vec<AttentionItem>,
    },
    Renamed {
        name: String,
        desc: String,
    },
    Ended {
        exit: i32,
        summary: Summary,
    },
    Error {
        code: String,
        message: String,
    },
    /// The attach took effect, at this pty size (DASH-ATT-001).
    Attached {
        cols: u16,
        rows: u16,
        /// The kept history's range, when the attach asked for history (DASH-ATT-019).
        history: Option<HistRange>,
    },
    /// History lines, or the agent's erase-scrollback (DASH-ATT-019, -020).
    History(History),
    /// The agent's terminal output (DASH-ATT-003).
    Out(Vec<u8>),
    /// The attach ended: `client`, `taken_over` or `ended`; `exit` when ended (DASH-ATT-008).
    Detached {
        reason: String,
        exit: Option<i32>,
    },
}

/// Why a line was refused (DASH-PROTO-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    TooLong,
    NotJson,
    NotObject,
    UnknownType(String),
    /// A field is missing or has the wrong type or value.
    BadField(&'static str),
}

use base64::Engine;
use serde_json::{Map, Value, json};

fn choice_str(c: Choice) -> &'static str {
    match c {
        Choice::ApproveOnce => "approve_once",
        Choice::AllowSession => "allow_session",
        Choice::Allowlist => "allowlist",
        Choice::Deny => "deny",
    }
}

fn choice_from(s: &str) -> Option<Choice> {
    Some(match s {
        "approve_once" => Choice::ApproveOnce,
        "allow_session" => Choice::AllowSession,
        "allowlist" => Choice::Allowlist,
        "deny" => Choice::Deny,
        _ => return None,
    })
}

impl Choice {
    pub fn as_str(self) -> &'static str {
        choice_str(self)
    }
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Terminal => "terminal",
            Via::Dash => "dash",
            Via::System => "system",
        }
    }
    fn from(s: &str) -> Option<Via> {
        Some(match s {
            "terminal" => Via::Terminal,
            "dash" => Via::Dash,
            "system" => Via::System,
            _ => return None,
        })
    }
}

impl Section {
    pub fn as_str(self) -> &'static str {
        match self {
            Section::Attention => "attention",
            Section::Working => "working",
            Section::Idle => "idle",
        }
    }
    fn from(s: &str) -> Option<Section> {
        Some(match s {
            "attention" => Section::Attention,
            "working" => Section::Working,
            "idle" => Section::Idle,
            _ => return None,
        })
    }
}

fn version_str(v: (u32, u32)) -> String {
    format!("{}.{}", v.0, v.1)
}

fn parse_version(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('.')?;
    let num = |x: &str| {
        if x.is_empty() || !x.bytes().all(|c| c.is_ascii_digit()) {
            None
        } else {
            x.parse::<u32>().ok()
        }
    };
    Some((num(a)?, num(b)?))
}

/// Parse a line into a JSON object and its `type`.
fn object(line: &[u8]) -> Result<(Map<String, Value>, String), ProtoError> {
    if line.len() > MAX_LINE {
        return Err(ProtoError::TooLong);
    }
    let text = std::str::from_utf8(line).map_err(|_| ProtoError::NotJson)?;
    let v: Value = serde_json::from_str(text).map_err(|_| ProtoError::NotJson)?;
    let Value::Object(o) = v else {
        return Err(ProtoError::NotObject);
    };
    let t = match o.get("type") {
        Some(Value::String(t)) => t.clone(),
        _ => return Err(ProtoError::BadField("type")),
    };
    Ok((o, t))
}

fn get_str<'a>(o: &'a Map<String, Value>, k: &'static str) -> Result<&'a str, ProtoError> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or(ProtoError::BadField(k))
}

fn get_u64(o: &Map<String, Value>, k: &'static str) -> Result<u64, ProtoError> {
    o.get(k)
        .and_then(Value::as_u64)
        .ok_or(ProtoError::BadField(k))
}

fn get_u16(o: &Map<String, Value>, k: &'static str) -> Result<u16, ProtoError> {
    o.get(k)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(ProtoError::BadField(k))
}

/// Terminal bytes: standard base64 with padding (DASH-ATT-003).
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn get_b64(o: &Map<String, Value>, k: &'static str) -> Result<Vec<u8>, ProtoError> {
    use base64::Engine;
    o.get(k)
        .and_then(Value::as_str)
        .and_then(|s| B64.decode(s).ok())
        .ok_or(ProtoError::BadField(k))
}

fn get_i64(o: &Map<String, Value>, k: &'static str) -> Result<i64, ProtoError> {
    o.get(k)
        .and_then(Value::as_i64)
        .ok_or(ProtoError::BadField(k))
}

fn get_bool(o: &Map<String, Value>, k: &'static str) -> Result<bool, ProtoError> {
    o.get(k)
        .and_then(Value::as_bool)
        .ok_or(ProtoError::BadField(k))
}

fn opt_str(o: &Map<String, Value>, k: &'static str) -> Result<Option<String>, ProtoError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(ProtoError::BadField(k)),
    }
}

fn strs(o: &Map<String, Value>, k: &'static str) -> Result<Vec<String>, ProtoError> {
    let a = o
        .get(k)
        .and_then(Value::as_array)
        .ok_or(ProtoError::BadField(k))?;
    a.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or(ProtoError::BadField(k))
        })
        .collect()
}

fn obj<'a>(v: &'a Value, k: &'static str) -> Result<&'a Map<String, Value>, ProtoError> {
    v.as_object().ok_or(ProtoError::BadField(k))
}

/// Parse one client line (without its newline).
// @spec DASH-PROTO-001
pub fn parse_client(line: &[u8]) -> Result<ClientMsg, ProtoError> {
    let (o, t) = object(line)?;
    match t.as_str() {
        "hello" => {
            let version = o
                .get("version")
                .and_then(Value::as_str)
                .and_then(parse_version)
                .ok_or(ProtoError::BadField("version"))?;
            let token = o
                .get("token")
                .and_then(Value::as_str)
                .and_then(|t| hex::decode(t).ok())
                .ok_or(ProtoError::BadField("token"))?;
            let role = match o.get("role") {
                None => Role::Dash,
                Some(Value::String(r)) if r == "dash" => Role::Dash,
                Some(Value::String(r)) if r == "watch" => Role::Watch,
                Some(_) => return Err(ProtoError::BadField("role")),
            };
            Ok(ClientMsg::Hello {
                version,
                token,
                role,
            })
        }
        "answer" => {
            let prompt = get_u64(&o, "prompt")?;
            let choice = o
                .get("choice")
                .and_then(Value::as_str)
                .and_then(choice_from)
                .ok_or(ProtoError::BadField("choice"))?;
            Ok(ClientMsg::Answer { prompt, choice })
        }
        "rename" => {
            let field = |k: &'static str| match o.get(k) {
                None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                Some(_) => Err(ProtoError::BadField(k)),
            };
            let name = field("name")?;
            let desc = field("desc")?;
            if name.is_none() && desc.is_none() {
                return Err(ProtoError::BadField("name"));
            }
            Ok(ClientMsg::Rename { name, desc })
        }
        "ack" => Ok(ClientMsg::Ack {
            item: get_str(&o, "item")?.to_string(),
        }),
        "flood_override" => Ok(ClientMsg::FloodOverride),
        "stop" => Ok(ClientMsg::Stop),
        "detach" => Ok(ClientMsg::Detach),
        "attach" => Ok(ClientMsg::Attach {
            cols: get_u16(&o, "cols")?,
            rows: get_u16(&o, "rows")?,
            history_from: match o.get("history_from") {
                None => None,
                Some(_) => Some(get_u64(&o, "history_from")?),
            },
        }),
        "resize" => Ok(ClientMsg::Resize {
            cols: get_u16(&o, "cols")?,
            rows: get_u16(&o, "rows")?,
        }),
        "in" => Ok(ClientMsg::In(get_b64(&o, "data")?)),
        _ => Err(ProtoError::UnknownType(t)),
    }
}

fn line(v: Value) -> Vec<u8> {
    sized_line(v, 128)
}

/// A line written into a buffer of about its size: a large one grown by doubling would take
/// up to twice it (DASH-PERF-011).
fn sized_line(v: Value, size: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(size);
    serde_json::to_writer(&mut b, &v).expect("JSON values serialize");
    b.push(b'\n');
    b
}

/// The length of `n` bytes in base64, padded.
fn b64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// One client message as a line, newline included.
pub fn encode_client(m: &ClientMsg) -> Vec<u8> {
    line(match m {
        ClientMsg::Hello {
            version,
            token,
            role,
        } => json!({
            "type": "hello", "version": version_str(*version), "token": hex::encode(token),
            "role": match role { Role::Dash => "dash", Role::Watch => "watch" },
        }),
        ClientMsg::Answer { prompt, choice } => {
            json!({"type": "answer", "prompt": prompt, "choice": choice_str(*choice)})
        }
        ClientMsg::Rename { name, desc } => {
            let mut o = Map::new();
            o.insert("type".into(), json!("rename"));
            if let Some(n) = name {
                o.insert("name".into(), json!(n));
            }
            if let Some(d) = desc {
                o.insert("desc".into(), json!(d));
            }
            Value::Object(o)
        }
        ClientMsg::Ack { item } => json!({"type": "ack", "item": item}),
        ClientMsg::FloodOverride => json!({"type": "flood_override"}),
        ClientMsg::Stop => json!({"type": "stop"}),
        ClientMsg::Detach => json!({"type": "detach"}),
        ClientMsg::Attach {
            cols,
            rows,
            history_from,
        } => {
            let mut v = json!({"type": "attach", "cols": cols, "rows": rows});
            if let Some(n) = history_from {
                v["history_from"] = json!(n);
            }
            v
        }
        ClientMsg::Resize { cols, rows } => json!({"type": "resize", "cols": cols, "rows": rows}),
        ClientMsg::In(b) => json!({"type": "in", "data": B64.encode(b)}),
    })
}

pub fn facts_value(f: &Facts) -> Value {
    json!({
        "session": f.session, "sigil": f.sigil, "name": f.name, "desc": f.desc,
        "project": f.project, "agent": f.agent, "argc": f.argc, "pid": f.pid,
        "start_ns": f.start_ns, "interactive": f.interactive, "detached": f.detached,
    })
}

pub fn facts_from(o: &Map<String, Value>) -> Result<Facts, ProtoError> {
    Ok(Facts {
        session: get_str(o, "session")?.into(),
        sigil: get_str(o, "sigil")?.into(),
        name: get_str(o, "name")?.into(),
        desc: get_str(o, "desc")?.into(),
        project: get_str(o, "project")?.into(),
        agent: get_str(o, "agent")?.into(),
        argc: get_u64(o, "argc")? as usize,
        pid: i32::try_from(get_i64(o, "pid")?).map_err(|_| ProtoError::BadField("pid"))?,
        start_ns: get_u64(o, "start_ns")?,
        interactive: get_bool(o, "interactive")?,
        // Absent from sessions before detach existed.
        detached: match o.get("detached") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(ProtoError::BadField("detached")),
        },
    })
}

fn prompt_fields(p: &PromptInfo, o: &mut Map<String, Value>) {
    for (k, v) in [
        ("id", json!(p.id)),
        ("kind", json!(p.kind)),
        ("class", json!(p.class)),
        ("rules", json!(p.rules)),
        ("host", json!(p.host)),
        ("port", json!(p.port)),
        ("method", json!(p.method)),
        ("path", json!(p.path)),
        ("reasons", json!(p.reasons)),
        ("details", json!(p.details)),
        ("remaining_ms", json!(p.remaining_ms)),
    ] {
        o.insert(k.into(), v);
    }
}

fn prompt_value(p: &PromptInfo) -> Value {
    let mut o = Map::new();
    prompt_fields(p, &mut o);
    Value::Object(o)
}

fn prompt_from(o: &Map<String, Value>) -> Result<PromptInfo, ProtoError> {
    Ok(PromptInfo {
        id: get_u64(o, "id")?,
        kind: get_str(o, "kind")?.into(),
        class: opt_str(o, "class")?,
        rules: strs(o, "rules")?,
        host: get_str(o, "host")?.into(),
        port: u16::try_from(get_u64(o, "port")?).map_err(|_| ProtoError::BadField("port"))?,
        method: opt_str(o, "method")?,
        path: opt_str(o, "path")?,
        reasons: strs(o, "reasons")?,
        details: strs(o, "details")?,
        remaining_ms: get_u64(o, "remaining_ms")?,
    })
}

fn feed_fields(e: &FeedEntry, o: &mut Map<String, Value>) {
    o.insert("time_ns".into(), json!(e.time_ns));
    match &e.kind {
        FeedKind::Denial {
            host,
            rule,
            reason,
            plain,
        } => {
            o.insert("kind".into(), json!("denial"));
            o.insert("host".into(), json!(host));
            o.insert("rule".into(), json!(rule));
            o.insert("reason".into(), json!(reason));
            o.insert("plain".into(), json!(plain));
        }
        FeedKind::Guard { kind, path, shared } => {
            o.insert("kind".into(), json!("guard"));
            o.insert("event".into(), json!(kind));
            o.insert("path".into(), json!(path));
            o.insert("shared".into(), json!(shared));
        }
    }
}

fn feed_value(e: &FeedEntry) -> Value {
    let mut o = Map::new();
    feed_fields(e, &mut o);
    Value::Object(o)
}

fn feed_from(o: &Map<String, Value>) -> Result<FeedEntry, ProtoError> {
    let time_ns = get_u64(o, "time_ns")?;
    let kind = match get_str(o, "kind")? {
        "denial" => FeedKind::Denial {
            host: get_str(o, "host")?.into(),
            rule: opt_str(o, "rule")?,
            reason: get_str(o, "reason")?.into(),
            plain: get_str(o, "plain")?.into(),
        },
        "guard" => FeedKind::Guard {
            kind: get_str(o, "event")?.into(),
            path: get_str(o, "path")?.into(),
            shared: get_bool(o, "shared")?,
        },
        _ => return Err(ProtoError::BadField("kind")),
    };
    Ok(FeedEntry { time_ns, kind })
}

fn attention_value(a: &[AttentionItem]) -> Value {
    Value::Array(
        a.iter()
            .map(|i| json!({"id": i.id, "text": i.text}))
            .collect(),
    )
}

fn attention_from(o: &Map<String, Value>) -> Result<Vec<AttentionItem>, ProtoError> {
    let a = o
        .get("attention")
        .and_then(Value::as_array)
        .ok_or(ProtoError::BadField("attention"))?;
    a.iter()
        .map(|v| {
            let o = obj(v, "attention")?;
            Ok(AttentionItem {
                id: get_str(o, "id")?.into(),
                text: get_str(o, "text")?.into(),
            })
        })
        .collect()
}

fn section_from(o: &Map<String, Value>) -> Result<Section, ProtoError> {
    o.get("section")
        .and_then(Value::as_str)
        .and_then(Section::from)
        .ok_or(ProtoError::BadField("section"))
}

/// Add `activity` (`working` or `idle`) to a status object; left out when unknown, and never
/// `attention` (DASH-STAT-007).
fn with_activity(mut v: Value, activity: Option<Section>) -> Value {
    if let (Some(a @ (Section::Working | Section::Idle)), Some(o)) = (activity, v.as_object_mut()) {
        o.insert("activity".into(), json!(a.as_str()));
    }
    v
}

/// `activity`: absent or `null` is none; `working` or `idle`; anything else is an error.
fn activity_from(o: &Map<String, Value>) -> Result<Option<Section>, ProtoError> {
    match o.get("activity") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s == "working" => Ok(Some(Section::Working)),
        Some(Value::String(s)) if s == "idle" => Ok(Some(Section::Idle)),
        Some(_) => Err(ProtoError::BadField("activity")),
    }
}

/// One server message as a line, newline included.
// @spec DASH-PROTO-005
pub fn encode_server(m: &ServerMsg) -> Vec<u8> {
    // The base64 data, and room for the rest.
    let size = 128
        + match m {
            ServerMsg::Out(b) => b64_len(b.len()),
            ServerMsg::History(History::Lines { lines, .. }) => {
                lines.iter().map(|l| b64_len(l.len()) + 3).sum()
            }
            _ => 0,
        };
    sized_line(
        match m {
            ServerMsg::Welcome {
                version,
                facts,
                section,
                detail,
                activity,
                prompts,
                attention,
                feed,
            } => with_activity(
                json!({
                    "type": "welcome",
                    "version": version_str(*version),
                    "facts": facts_value(facts),
                    "section": section.as_str(),
                    "detail": detail,
                    "prompts": prompts.iter().map(prompt_value).collect::<Vec<_>>(),
                    "attention": attention_value(attention),
                    "feed": feed.iter().map(feed_value).collect::<Vec<_>>(),
                }),
                *activity,
            ),
            ServerMsg::PromptOpen(p) => {
                let mut o = Map::new();
                o.insert("type".into(), json!("prompt.open"));
                prompt_fields(p, &mut o);
                Value::Object(o)
            }
            ServerMsg::PromptClose { id, outcome, via } => {
                json!({"type": "prompt.close", "id": id, "outcome": outcome, "via": via.as_str()})
            }
            ServerMsg::Feed(e) => {
                let mut o = Map::new();
                o.insert("type".into(), json!("feed"));
                feed_fields(e, &mut o);
                Value::Object(o)
            }
            ServerMsg::Status {
                section,
                detail,
                activity,
                attention,
            } => with_activity(
                json!({
                    "type": "status", "section": section.as_str(), "detail": detail,
                    "attention": attention_value(attention),
                }),
                *activity,
            ),
            ServerMsg::Renamed { name, desc } => {
                json!({"type": "renamed", "name": name, "desc": desc})
            }
            ServerMsg::Ended { exit, summary } => {
                let mut s = json!({"allowed": summary.allowed, "denied": summary.denied, "prompts": summary.prompts});
                if let Some(g) = summary.guard {
                    s["guard"] = json!({"quarantined": g.quarantined, "reverted": g.reverted});
                }
                json!({"type": "ended", "exit": exit, "summary": s})
            }
            ServerMsg::Error { code, message } => {
                json!({"type": "error", "code": code, "message": message})
            }
            ServerMsg::Attached {
                cols,
                rows,
                history,
            } => {
                let mut v = json!({"type": "attached", "cols": cols, "rows": rows});
                if let Some(h) = history {
                    v["history"] = json!({"oldest": h.oldest, "next": h.next});
                }
                v
            }
            ServerMsg::History(History::Lines { from, lines }) => json!({
                "type": "history",
                "from": from,
                "lines": lines.iter().map(|l| B64.encode(l)).collect::<Vec<_>>(),
            }),
            ServerMsg::History(History::Cleared) => json!({"type": "history", "cleared": true}),
            ServerMsg::Out(b) => json!({"type": "out", "data": B64.encode(b)}),
            ServerMsg::Detached { reason, exit } => match exit {
                Some(e) => json!({"type": "detached", "reason": reason, "exit": e}),
                None => json!({"type": "detached", "reason": reason}),
            },
        },
        size,
    )
}

/// The kept history: the oldest kept line's number and the next one's (DASH-ATT-019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistRange {
    pub oldest: u64,
    pub next: u64,
}

/// A `history` message (DASH-ATT-019, -020).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum History {
    /// Lines numbered `from`, `from + 1`, …: each a line's text with SGR attributes only.
    Lines { from: u64, lines: Vec<Vec<u8>> },
    /// The agent erased its scrollback (`CSI 3 J`).
    Cleared,
}

/// Parse one server line (without its newline): the dash's side.
pub fn parse_server(line: &[u8]) -> Result<ServerMsg, ProtoError> {
    let (o, t) = object(line)?;
    let list = |k: &'static str| {
        o.get(k)
            .and_then(Value::as_array)
            .ok_or(ProtoError::BadField(k))
    };
    Ok(match t.as_str() {
        "welcome" => ServerMsg::Welcome {
            version: o
                .get("version")
                .and_then(Value::as_str)
                .and_then(parse_version)
                .ok_or(ProtoError::BadField("version"))?,
            facts: facts_from(obj(o.get("facts").unwrap_or(&Value::Null), "facts")?)?,
            section: section_from(&o)?,
            detail: get_str(&o, "detail")?.into(),
            activity: activity_from(&o)?,
            prompts: list("prompts")?
                .iter()
                .map(|v| prompt_from(obj(v, "prompts")?))
                .collect::<Result<_, _>>()?,
            attention: attention_from(&o)?,
            feed: list("feed")?
                .iter()
                .map(|v| feed_from(obj(v, "feed")?))
                .collect::<Result<_, _>>()?,
        },
        "prompt.open" => ServerMsg::PromptOpen(prompt_from(&o)?),
        "prompt.close" => ServerMsg::PromptClose {
            id: get_u64(&o, "id")?,
            outcome: get_str(&o, "outcome")?.into(),
            via: o
                .get("via")
                .and_then(Value::as_str)
                .and_then(Via::from)
                .ok_or(ProtoError::BadField("via"))?,
        },
        "feed" => ServerMsg::Feed(feed_from(&o)?),
        "status" => ServerMsg::Status {
            section: section_from(&o)?,
            detail: get_str(&o, "detail")?.into(),
            activity: activity_from(&o)?,
            attention: attention_from(&o)?,
        },
        "renamed" => ServerMsg::Renamed {
            name: get_str(&o, "name")?.into(),
            desc: get_str(&o, "desc")?.into(),
        },
        "ended" => {
            let s = obj(o.get("summary").unwrap_or(&Value::Null), "summary")?;
            ServerMsg::Ended {
                exit: i32::try_from(get_i64(&o, "exit")?)
                    .map_err(|_| ProtoError::BadField("exit"))?,
                summary: Summary {
                    allowed: get_u64(s, "allowed")?,
                    denied: get_u64(s, "denied")?,
                    prompts: get_u64(s, "prompts")?,
                    guard: match s.get("guard") {
                        None => None,
                        Some(Value::Object(g)) => Some(GuardCounts {
                            quarantined: get_u64(g, "quarantined")
                                .map_err(|_| ProtoError::BadField("guard"))?,
                            reverted: get_u64(g, "reverted")
                                .map_err(|_| ProtoError::BadField("guard"))?,
                        }),
                        Some(_) => return Err(ProtoError::BadField("guard")),
                    },
                },
            }
        }
        "error" => ServerMsg::Error {
            code: get_str(&o, "code")?.into(),
            message: get_str(&o, "message")?.into(),
        },
        "attached" => ServerMsg::Attached {
            cols: get_u16(&o, "cols")?,
            rows: get_u16(&o, "rows")?,
            history: match o.get("history") {
                None => None,
                Some(Value::Object(h)) => Some(HistRange {
                    oldest: get_u64(h, "oldest").map_err(|_| ProtoError::BadField("history"))?,
                    next: get_u64(h, "next").map_err(|_| ProtoError::BadField("history"))?,
                }),
                Some(_) => return Err(ProtoError::BadField("history")),
            },
        },
        "history" => match o.get("cleared") {
            Some(Value::Bool(true)) => ServerMsg::History(History::Cleared),
            Some(_) => return Err(ProtoError::BadField("cleared")),
            None => {
                let from = get_u64(&o, "from")?;
                let lines = match o.get("lines") {
                    Some(Value::Array(a)) => a
                        .iter()
                        .map(|v| {
                            v.as_str()
                                .and_then(|s| B64.decode(s).ok())
                                .ok_or(ProtoError::BadField("lines"))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    _ => return Err(ProtoError::BadField("lines")),
                };
                ServerMsg::History(History::Lines { from, lines })
            }
        },
        "out" => ServerMsg::Out(get_b64(&o, "data")?),
        "detached" => ServerMsg::Detached {
            reason: get_str(&o, "reason")?.into(),
            exit: match o.get("exit") {
                None => None,
                Some(_) => Some(
                    i32::try_from(get_i64(&o, "exit")?)
                        .map_err(|_| ProtoError::BadField("exit"))?,
                ),
            },
        },
        _ => return Err(ProtoError::UnknownType(t)),
    })
}
