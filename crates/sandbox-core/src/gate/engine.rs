//! Network-access and request decisions, the prompt queue, and prompt interaction (GATE-NET,
//! GATE-RULE, GATE-CH, GATE-Q, GATE-FAIL).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::json;

use super::ui::{self, ActionView, Key, KeyDecoder, PromptView};
use super::{Action, Class, Facts, GateRule, combined, matching};
use crate::audit::{Event, EventType, time};
use crate::cred::broker::GateSignal;
use crate::dash::proto::{Choice, PromptInfo, Via};
use crate::http::Request;
use crate::policy::LayerKind;

/// What EGR knows about a destination when it asks for network access (EGR-REQ-007).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDescriptor {
    pub host: String,
    pub port: u16,
    /// The target's address when it is a private IP literal (GATE-UI-003). Hostnames aren't
    /// resolved before the decision (EGR-DNS-005), so this is `None` for them.
    pub private_addr: Option<IpAddr>,
    /// The requesting process where known (Linux).
    pub process: Option<(String, i32)>,
    /// CRED saw a placeholder for another host in the request.
    pub placeholder_seen: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    Once,
    Session,
    Allowlist,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow(Option<Grant>),
    /// `403` (EGR renders it) with `reason` and a one-line `body`.
    Deny {
        reason: String,
        body: String,
    },
}

/// The terminal side of a prompt, provided by the CLI over PROC's pty relay (PROC-PTY-003).
pub trait Overlay: Send + Sync {
    /// Pause agent output at a ground-state boundary, take the overlay, and discard pending
    /// developer input (`tcflush(TCIFLUSH)`).
    fn open(&self);
    fn write(&self, bytes: &[u8]);
    /// Developer input, waiting at most `timeout`.
    fn read(&self, timeout: Duration) -> Option<Vec<u8>>;
    /// Write the postamble restoring the agent's terminal modes (PROC-PTY-008) and resume.
    fn close(&self);
    /// The redraw nudge (GATE-UI-008).
    fn nudge(&self);
    /// Whether the agent is on the alternate screen (PROC's mode tracking). Line-mode agents
    /// get room made for the box (GATE-UI-009).
    fn full_screen(&self) -> bool {
        true
    }
}

/// POL's refusal to persist (POL-PERSIST-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistRefusal {
    pub reason: String,
    pub diff: String,
}

pub trait GateHooks: Send + Sync {
    fn audit(&self, ev: Event);
    /// Persist `host[:port]` to the project's `network.allow` (GATE-CH-004).
    fn persist_allow(&self, host: &str, port: u16) -> Result<(), PersistRefusal>;
}

#[derive(Debug, Clone)]
pub struct GateConfig {
    pub interactive: bool,
    /// Resolved `network.unknown = "deny"`.
    pub unknown_deny: bool,
    /// `[gating] prompt_timeout` (default 60 s).
    pub prompt_timeout: Duration,
    /// The input guard after drawing (400 ms).
    pub input_guard: Duration,
    /// The session sigil (4 characters).
    pub sigil: String,
    /// How long the notice for a denied unknown host stays up (GATE-NET-003; 3 s).
    pub toast: Duration,
    /// `[dash] prompt_timeout`: a prompt's deadline while a dash is connected (DASH-PR-006).
    pub dash_timeout: Duration,
}

impl Default for GateConfig {
    fn default() -> Self {
        GateConfig {
            interactive: true,
            unknown_deny: false,
            prompt_timeout: Duration::from_secs(60),
            input_guard: Duration::from_millis(400),
            sigil: "K7QF".into(),
            toast: Duration::from_secs(3),
            dash_timeout: Duration::from_secs(300),
        }
    }
}

/// Where prompt events go for connected dashes (DASH-PROTO-005). Called with no gate lock
/// held; must not block.
pub trait PromptSink: Send + Sync {
    fn opened(&self, p: &crate::dash::proto::PromptInfo);
    fn closed(&self, id: u64, outcome: &str, via: crate::dash::proto::Via);
    /// The flood guard's auto-deny period started (`true`) or ended (`false`).
    fn flood(&self, on: bool);
}

/// Why a dash answer was refused (DASH-PR-002, -004, -013).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    /// The prompt is already resolved, or never existed.
    Closed,
    /// `allowlist` for an action prompt, or `flood_override` with no flood guard active.
    Invalid,
    /// The audit log can't be written.
    Degraded,
}

/// Set when the waiting client's connection closes (GATE-Q-003).
#[derive(Clone, Default)]
pub struct Cancel(pub Arc<AtomicBool>);

/// The flood guard: more than this many prompts shown within the window (GATE-Q-008).
pub const FLOOD_PROMPTS: usize = 10;
pub const FLOOD_WINDOW: Duration = Duration::from_secs(60);
pub const FLOOD_PERIOD: Duration = Duration::from_secs(300);
/// Queued prompt keys (GATE-Q-010).
pub const QUEUE_CAP: usize = 32;

/// How often blocked threads re-check cancellation and state.
const POLL: Duration = Duration::from_millis(20);
/// The prompt thread's fallback wake-up while idle.
const WORKER_IDLE_WAIT: Duration = Duration::from_secs(1);

/// A resolved prompt: the verdict, and the outcome recorded in `gate.decision`.
#[derive(Debug, Clone)]
struct Res {
    verdict: Verdict,
    outcome: &'static str,
    /// Who resolved the prompt (DASH-PR-009); `None` for decisions made without one.
    via: Option<Via>,
}

impl Res {
    /// A decision made without queueing a prompt.
    fn pre(verdict: Verdict, outcome: &'static str) -> Res {
        Res {
            verdict,
            outcome,
            via: None,
        }
    }
    fn by(verdict: Verdict, outcome: &'static str, via: Via) -> Res {
        Res {
            verdict,
            outcome,
            via: Some(via),
        }
    }
}

/// A prompt event for the sink, emitted in order with no gate lock held.
enum SinkEv {
    Opened(PromptInfo),
    Closed(u64, &'static str, Via),
    Flood(bool),
}

struct Entry {
    key: String,
    view: PromptView,
    /// Network-access prompt (offers `a`).
    net: bool,
    waiters: usize,
    /// Each waiter's cancel flag: when all are set, the prompt is never shown (GATE-Q-003).
    cancels: Vec<Cancel>,
    shown: bool,
    res: Option<Res>,
    /// What the dash sees (remaining time filled in when sent).
    info: PromptInfo,
    /// Set at queue time while a dash is connected (DASH-PR-006); otherwise the terminal's
    /// timeout runs from `shown_at`.
    deadline: Option<Instant>,
    /// `deadline` is the dash's (`[dash] prompt_timeout`), not the terminal's (GATE-MSG-007).
    dash_deadline: bool,
    shown_at: Option<Instant>,
    /// Counted for the flood guard (GATE-Q-008, DASH-PR-012).
    counted: bool,
    /// A dash answer is being applied: nothing else may resolve it.
    claimed: bool,
    /// The request, for bodies: `connection to host:port`.
    what: String,
}

#[derive(Default)]
struct St {
    degraded: bool,
    shutdown: bool,
    suspended: bool,
    stop: bool,
    /// Session keys approved for the session (GATE-CH-005).
    session: HashSet<String>,
    /// Keys the developer allowlisted permanently this session (also on `session`).
    allowlisted: HashSet<String>,
    /// Developer denials per key (GATE-Q-007).
    denials: HashMap<String, u32>,
    shown_at: VecDeque<Instant>,
    flood_until: Option<Instant>,
    /// The flood notice is to be shown (`Some(false)`) or is up (`Some(true)`).
    notice: Option<bool>,
    queue: VecDeque<u64>,
    current: Option<u64>,
    entries: HashMap<u64, Entry>,
    next: u64,
    /// CRED signals by host, shown in the next prompt for that host.
    signals: Vec<GateSignal>,
    /// Notices for denied unknown hosts, waiting to be shown (GATE-NET-003).
    toasts: VecDeque<String>,
    /// Hosts that already had their notice this session.
    toasted: HashSet<String>,
    /// Connected dashes (DASH-PR-005).
    dashes: usize,
    /// A detached session's terminal is attached (GATE-Q-012).
    terminal: bool,
    /// The attached terminal was repainted: draw the shown prompt again (GATE-UI-011).
    redraw: bool,
    /// The flood guard's auto-deny period, as last reported to the sink.
    flood_on: bool,
    events: Vec<SinkEv>,
}

struct Inner {
    cfg: GateConfig,
    rules: Vec<GateRule>,
    overlay: Arc<dyn Overlay>,
    hooks: Arc<dyn GateHooks>,
    st: Mutex<St>,
    cv: Condvar,
    sink: Mutex<Option<Arc<dyn PromptSink>>>,
    /// Serializes emitting, so events reach the sink in the order they arose.
    emit_lock: Mutex<()>,
}

pub struct Gate {
    inner: Arc<Inner>,
}

/// A duration in whole seconds, a fraction rounded up (GATE-MSG-007).
fn ceil_secs(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

/// What a prompt showed, escaped as the prompt escapes it (GATE-MSG-009): `METHOD host/path`
/// for an action, `host:port` for network access.
fn prompt_what(view: &PromptView) -> String {
    let host = ui::sanitize(&view.host, 253);
    match &view.action {
        Some(a) => format!(
            "{} {host}{}",
            ui::sanitize(&a.method, 16),
            ui::sanitize(&a.path, 120)
        ),
        None => format!("{host}:{}", view.port),
    }
}

/// The body of a prompt that timed out (GATE-MSG-005, GATE-MSG-006).
// @spec GATE-MSG-005, GATE-MSG-006, GATE-MSG-007, GATE-MSG-009
fn timeout_body(view: &PromptView, secs: u64, setting: &str) -> String {
    let what = prompt_what(view);
    let nobody = format!("nobody answered muzzle's approval prompt within {secs} s");
    match &view.action {
        Some(a) => {
            let ids: Vec<String> = a.rules.iter().map(|r| ui::sanitize(&r.0, 160)).collect();
            format!(
                "muzzle: blocked: {what} needs approval under gate rule {}, and {nobody}; run it again and answer the prompt, or raise {setting} in your user config\n",
                ids.join(", ")
            )
        }
        None => {
            let host = ui::sanitize(&view.host, 253);
            let entry = if view.port == 443 {
                host
            } else {
                format!("{host}:{}", view.port)
            };
            format!(
                "muzzle: blocked: {what} isn't in network.allow, and {nobody}; run it again and answer the prompt, or add \"{entry}\" to network.allow in muzzle.toml\n"
            )
        }
    }
}

/// The body of a prompt the developer refused (GATE-MSG-008).
// @spec GATE-MSG-008, GATE-MSG-009
fn cancelled_body(view: &PromptView) -> String {
    format!(
        "muzzle: blocked: {}; the developer said no at muzzle's approval prompt\n",
        prompt_what(view)
    )
}

fn deny(reason: &str, body: String) -> Verdict {
    Verdict::Deny {
        reason: reason.into(),
        body,
    }
}

fn layer_name(l: LayerKind) -> &'static str {
    let t = ui::provenance_tag(l);
    &t[1..t.len() - 1]
}

fn class_rank(c: Class) -> u8 {
    match c {
        Class::Read => 0,
        Class::Write => 1,
        Class::Destructive => 2,
    }
}

fn class_name(c: Class) -> &'static str {
    match c {
        Class::Read => "read",
        Class::Write => "write",
        Class::Destructive => "destructive",
    }
}

/// What a decision record describes.
struct Subject<'a> {
    kind: &'static str,
    host: &'a str,
    port: u16,
    method: Option<&'a str>,
    path: Option<&'a str>,
    rules: &'a [&'a GateRule],
    /// The push's CI inspection (GATE-PUSH-030).
    ci: Option<&'a serde_json::Value>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether there is a terminal to prompt on: an interactive session, or a detached one
    /// with a terminal attached (GATE-Q-012).
    fn interactive(&self, st: &St) -> bool {
        self.cfg.interactive || st.terminal
    }

    fn record(
        &self,
        s: &Subject<'_>,
        v: &Verdict,
        outcome: &str,
        via: Option<Via>,
        start: Instant,
    ) {
        let rules: Vec<serde_json::Value> = s.rules.iter().map(|r| json!({"id": r.id, "layer": layer_name(r.layer), "action": format!("{:?}", r.action).to_lowercase()})).collect();
        let class = s
            .rules
            .iter()
            .map(|r| r.class)
            .max_by_key(|c| class_rank(*c));
        let mut d = json!({
            "kind": s.kind,
            "host": s.host,
            "port": s.port,
            "dest": format!("{}:{}", s.host, s.port),
            "rules": rules,
            "outcome": outcome,
            "decision": if matches!(v, Verdict::Allow(_)) { "allow" } else { "deny" },
            "wait_ms": start.elapsed().as_millis() as u64,
        });
        if let Some(c) = class {
            d["class"] = json!(class_name(c));
        }
        if let Some(m) = s.method {
            d["method"] = json!(m);
        }
        if let Some(p) = s.path {
            d["path"] = json!(p);
        }
        if let Verdict::Deny { reason, .. } = v {
            d["reason"] = json!(reason);
        }
        if let Some(ci) = s.ci {
            d["ci"] = ci.clone();
        }
        // @spec DASH-PR-009
        if let Some(v) = via {
            d["via"] = json!(v.as_str());
        }
        let serde_json::Value::Object(data) = d else {
            unreachable!()
        };
        self.hooks.audit(Event {
            ev_ns: time::now_ns(),
            ty: EventType::GateDecision,
            data,
        });
    }

    /// Hand queued events to the sink, in order, with no gate lock held.
    fn emit(&self) {
        let _order = self.emit_lock.lock().unwrap_or_else(|e| e.into_inner());
        let evs = std::mem::take(&mut self.lock().events);
        if evs.is_empty() {
            return;
        }
        let sink = self.sink.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(sink) = sink else {
            return;
        };
        for e in evs {
            match e {
                SinkEv::Opened(p) => sink.opened(&p),
                SinkEv::Closed(id, o, via) => sink.closed(id, o, via),
                SinkEv::Flood(on) => sink.flood(on),
            }
        }
    }

    /// A prompt's deadline: the dash's, else the terminal's from when it was shown.
    fn deadline_of(&self, e: &Entry) -> Option<Instant> {
        e.deadline
            .or(e.shown_at.map(|t| t + self.cfg.prompt_timeout))
    }

    fn info_now(&self, e: &Entry, now: Instant) -> PromptInfo {
        let mut p = e.info.clone();
        let d = self.deadline_of(e).unwrap_or(now + self.cfg.prompt_timeout);
        p.remaining_ms = d.saturating_duration_since(now).as_millis() as u64;
        p
    }

    /// Resolve open prompt `id` with `res`, as nobody else has (callers check).
    fn resolve(&self, st: &mut St, id: u64, res: Res) {
        if let Some(e) = st.entries.get_mut(&id) {
            st.events.push(SinkEv::Closed(
                id,
                res.outcome,
                res.via.unwrap_or(Via::System),
            ));
            e.res = Some(res);
        }
        st.queue.retain(|q| *q != id);
        self.cv.notify_all();
    }

    /// A prompt's `timeout`, its body naming the deadline that expired (GATE-MSG-005..007).
    fn timeout_res(&self, view: &PromptView, dash: bool) -> Res {
        let (d, setting) = if dash {
            (self.cfg.dash_timeout, "[dash] prompt_timeout")
        } else {
            (self.cfg.prompt_timeout, "[gating] prompt_timeout")
        };
        Res::by(
            deny("timeout", timeout_body(view, ceil_secs(d), setting)),
            "timeout",
            Via::System,
        )
    }

    /// Rows 5 and 6 of GATE-NET-001, then queue a prompt and wait for its decision.
    fn prompt(
        &self,
        key: String,
        view: PromptView,
        net: bool,
        cancel: &Cancel,
        what: &str,
        ni_body: String,
    ) -> Res {
        let mut st = self.lock();
        if st.degraded {
            return Res::pre(
                deny("audit_degraded", self.degraded_body(what)),
                "audit_degraded",
            );
        }
        if st.shutdown {
            return Res::pre(
                deny(
                    "shutdown",
                    format!("muzzle: {what} denied: the session is ending\n"),
                ),
                "shutdown",
            );
        }
        // @spec GATE-Q-011, DASH-PR-005
        if !self.interactive(&st) && st.dashes == 0 {
            return Res::pre(
                deny("denied_noninteractive", ni_body),
                "denied_noninteractive",
            );
        }
        let now = Instant::now();
        while st
            .shown_at
            .front()
            .is_some_and(|t| now.duration_since(*t) > FLOOD_WINDOW)
        {
            st.shown_at.pop_front();
        }
        if st.flood_until.is_none_or(|u| now >= u) && st.shown_at.len() > FLOOD_PROMPTS {
            st.flood_until = Some(now + FLOOD_PERIOD);
            if !st.flood_on {
                st.flood_on = true;
                st.events.push(SinkEv::Flood(true));
            }
            // The prompt thread times the flood guard's end.
            self.cv.notify_all();
            drop(st);
            self.emit();
            st = self.lock();
            if self.interactive(&st) {
                st.notice = Some(false);
                self.cv.notify_all();
                // The request that starts the flood waits (briefly) for the notice to go up.
                let t0 = Instant::now();
                while st.notice == Some(false) && t0.elapsed() < Duration::from_millis(500) {
                    st = self
                        .cv
                        .wait_timeout(st, POLL)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
        }
        if st.flood_until.is_some_and(|u| now < u) {
            return Res::pre(
                deny(
                    "auto_denied_flood",
                    format!(
                        "muzzle: {what} denied: too many requests needing approval; auto-denying for 5 min\n"
                    ),
                ),
                "auto_denied_flood",
            );
        }
        if st.denials.get(&key).copied().unwrap_or(0) >= 2 {
            return Res::pre(
                deny(
                    "auto_denied_repeat",
                    format!("muzzle: {what} denied: you denied it twice this session\n"),
                ),
                "auto_denied_repeat",
            );
        }
        let existing = st
            .entries
            .iter()
            .find(|(_, e)| e.key == key && e.res.is_none() && !e.claimed)
            .map(|(id, _)| *id);
        let id = match existing {
            Some(id) => {
                let e = st.entries.get_mut(&id).expect("entry");
                e.waiters += 1;
                e.cancels.push(cancel.clone());
                id
            }
            None => {
                if st.queue.len() >= QUEUE_CAP {
                    return Res::pre(
                        deny(
                            "prompt_queue_full",
                            format!("muzzle: {what} denied: too many prompts are waiting\n"),
                        ),
                        "prompt_queue_full",
                    );
                }
                let id = st.next;
                st.next += 1;
                // @spec DASH-PR-006, DASH-PR-012
                let dash = st.dashes > 0;
                if dash {
                    st.shown_at.push_back(now);
                }
                let info = prompt_info(id, &view, net);
                let e = Entry {
                    key,
                    view,
                    net,
                    waiters: 1,
                    cancels: vec![cancel.clone()],
                    shown: false,
                    res: None,
                    info,
                    deadline: dash.then(|| now + self.cfg.dash_timeout),
                    dash_deadline: dash,
                    shown_at: None,
                    counted: dash,
                    claimed: false,
                    what: what.to_string(),
                };
                let opened = self.info_now(&e, now);
                st.entries.insert(id, e);
                st.queue.push_back(id);
                st.events.push(SinkEv::Opened(opened));
                self.cv.notify_all();
                drop(st);
                self.emit();
                st = self.lock();
                id
            }
        };
        loop {
            let Some(e) = st.entries.get_mut(&id) else {
                // Removed by another waiter's cancellation: this one was cancelled too.
                return Res::by(deny("cancelled", String::new()), "cancelled", Via::System);
            };
            if let Some(r) = e.res.clone() {
                e.waiters -= 1;
                if e.waiters == 0 {
                    st.entries.remove(&id);
                }
                return r;
            }
            if cancel.0.load(Ordering::SeqCst) && !e.shown && !e.claimed {
                e.waiters -= 1;
                if e.waiters == 0 {
                    st.entries.remove(&id);
                    st.queue.retain(|q| *q != id);
                    st.events.push(SinkEv::Closed(id, "cancelled", Via::System));
                    drop(st);
                    self.emit();
                }
                return Res::by(deny("cancelled", String::new()), "cancelled", Via::System);
            }
            // A prompt not on the terminal times out here (DASH-PR-006); the shown one's
            // deadline is watched by the prompt thread.
            if !e.shown && !e.claimed && e.deadline.is_some_and(|d| Instant::now() >= d) {
                let r = self.timeout_res(&e.view, e.dash_deadline);
                self.resolve(&mut st, id, r);
                drop(st);
                self.emit();
                st = self.lock();
                continue;
            }
            st = self
                .cv
                .wait_timeout(st, POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn degraded_body(&self, what: &str) -> String {
        format!("muzzle: {what} denied: the audit log is unavailable\n")
    }

    /// Resolve every queued prompt (the shown one is resolved by the worker).
    fn resolve_queued(&self, st: &mut St, reason: &'static str) {
        let queued: Vec<u64> = st.queue.clone().into_iter().collect();
        for id in queued {
            if st
                .entries
                .get(&id)
                .is_some_and(|e| e.res.is_none() && !e.claimed)
            {
                let r = Res::by(
                    deny(
                        reason,
                        format!("muzzle: request denied: {}\n", super::plain_reason(reason)),
                    ),
                    reason,
                    Via::System,
                );
                self.resolve(st, id, r);
            }
        }
        self.cv.notify_all();
    }

    // ---- the prompt worker ----

    fn worker(self: Arc<Self>) {
        loop {
            let mut st = self.lock();
            loop {
                if st.stop {
                    return;
                }
                if st.flood_on && st.flood_until.is_none_or(|u| Instant::now() >= u) {
                    break;
                }
                // A non-interactive session has no terminal to draw on (DASH-PR-005).
                if self.interactive(&st)
                    && !st.suspended
                    && (st.notice == Some(false)
                        || (st.current.is_none()
                            && (!st.queue.is_empty() || !st.toasts.is_empty())))
                {
                    break;
                }
                // Every change it waits for notifies `cv`; the flood guard's end is timed.
                let wait = match st.flood_until {
                    Some(u) if st.flood_on => u
                        .saturating_duration_since(Instant::now())
                        .min(WORKER_IDLE_WAIT),
                    _ => WORKER_IDLE_WAIT,
                };
                st = self
                    .cv
                    .wait_timeout(st, wait)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            if st.flood_on && st.flood_until.is_none_or(|u| Instant::now() >= u) {
                st.flood_on = false;
                st.events.push(SinkEv::Flood(false));
                drop(st);
                self.emit();
                continue;
            }
            if st.notice == Some(false) {
                st.notice = Some(true);
                self.cv.notify_all();
                drop(st);
                self.flood_notice();
                continue;
            }
            if st.queue.is_empty()
                && let Some(text) = st.toasts.pop_front()
            {
                drop(st);
                self.toast(&text);
                continue;
            }
            let id = st.queue.pop_front().expect("queued");
            let Some(e) = st.entries.get_mut(&id) else {
                continue;
            };
            // Every waiter's client has gone: drop it unshown; the waiters report `cancelled`
            // without waiting for their next poll.
            // @spec GATE-Q-003
            if e.cancels.iter().all(|c| c.0.load(Ordering::SeqCst)) || e.claimed || e.res.is_some()
            {
                self.cv.notify_all();
                continue;
            }
            let now = Instant::now();
            e.shown = true;
            e.shown_at = Some(now);
            let first = !e.counted;
            e.counted = true;
            let deadline = e.deadline.unwrap_or(now + self.cfg.prompt_timeout);
            let mut view = e.view.clone();
            // The countdown shows what is left of the deadline (DASH-PR-006).
            view.timeout_secs = deadline
                .saturating_duration_since(now)
                .as_millis()
                .div_ceil(1000) as u32;
            let (net, key) = (e.net, e.key.clone());
            st.current = Some(id);
            if first {
                st.shown_at.push_back(now);
            }
            drop(st);
            match self.show(id, &view, net) {
                Shown::Suspended => {
                    let mut st = self.lock();
                    st.current = None;
                    if let Some(e) = st.entries.get_mut(&id) {
                        e.shown = false;
                        e.shown_at = None;
                        if e.res.is_none() && !e.claimed {
                            st.queue.push_front(id);
                        }
                    }
                    self.cv.notify_all();
                }
                Shown::External | Shown::Redraw => {
                    let mut st = self.lock();
                    st.current = None;
                    self.cv.notify_all();
                }
                // With a dash connected it goes back to waiting there, its deadline kept;
                // without one nobody can answer it.
                Shown::Detached => {
                    let mut st = self.lock();
                    st.current = None;
                    let dashes = st.dashes;
                    let open = st
                        .entries
                        .get(&id)
                        .is_some_and(|e| e.res.is_none() && !e.claimed);
                    if open && dashes > 0 {
                        let e = st.entries.get_mut(&id).expect("entry");
                        e.deadline = self.deadline_of(e);
                        e.shown = false;
                        e.shown_at = None;
                        st.queue.push_front(id);
                    } else if open {
                        let what = st.entries[&id].what.clone();
                        let r = Res::by(
                            deny(
                                "denied_noninteractive",
                                format!(
                                    "muzzle: {what} denied: {}\n",
                                    super::plain_reason("denied_noninteractive")
                                ),
                            ),
                            "denied_noninteractive",
                            Via::System,
                        );
                        self.resolve(&mut st, id, r);
                    }
                    self.cv.notify_all();
                    drop(st);
                    self.emit();
                }
                Shown::Done(res, grant_key) => {
                    let mut st = self.lock();
                    let open = st
                        .entries
                        .get(&id)
                        .is_some_and(|e| e.res.is_none() && !e.claimed);
                    if open {
                        apply(&mut st, key, &res, grant_key);
                        self.resolve(&mut st, id, res);
                    }
                    st.current = None;
                    self.cv.notify_all();
                    drop(st);
                    self.emit();
                }
            }
        }
    }

    /// Interrupting state: degraded, shutdown, suspended.
    fn interrupt(&self, prompt: Option<u64>) -> Option<Shown> {
        let st = self.lock();
        // Answered from a dash (DASH-PR-003).
        if let Some(id) = prompt
            && st
                .entries
                .get(&id)
                .is_none_or(|e| e.res.is_some() || e.claimed)
        {
            return Some(Shown::External);
        }
        if st.degraded {
            return Some(Shown::Done(
                Res::by(
                    deny("audit_degraded", self.degraded_body("request")),
                    "audit_degraded",
                    Via::System,
                ),
                None,
            ));
        }
        if st.shutdown || st.stop {
            return Some(Shown::Done(
                Res::by(
                    deny(
                        "shutdown",
                        "muzzle: request denied: the session is ending\n".into(),
                    ),
                    "shutdown",
                    Via::System,
                ),
                None,
            ));
        }
        if st.suspended {
            return Some(Shown::Suspended);
        }
        // @spec GATE-Q-012
        if !self.interactive(&st) {
            return Some(Shown::Detached);
        }
        None
    }

    // @spec GATE-UI-009
    fn open_box(&self, lines: &[String]) {
        self.overlay.open();
        let mut b = if self.overlay.full_screen() {
            vec![]
        } else {
            ui::make_room(lines.len())
        };
        b.extend(ui::preamble());
        b.extend(ui::draw(lines));
        self.overlay.write(&b);
    }

    fn close_box(&self, n: usize, nudge: bool) {
        self.overlay.write(&ui::clear(n));
        self.overlay.close();
        if nudge {
            self.overlay.nudge();
        }
    }

    /// Keys after the input guard, or the interrupting state. `None` on timeout.
    fn keys(
        &self,
        drawn: Instant,
        prompt: Option<u64>,
        fixed: Instant,
        dec: &mut KeyDecoder,
    ) -> Result<Vec<Key>, Option<Shown>> {
        loop {
            if let Some(s) = self.interrupt(prompt) {
                return Err(Some(s));
            }
            {
                let mut st = self.lock();
                if st.redraw {
                    st.redraw = false;
                    return Err(Some(Shown::Redraw));
                }
            }
            // A shown prompt's deadline can change while it is up (DASH-PR-007).
            let deadline = match prompt {
                Some(id) => {
                    let st = self.lock();
                    st.entries
                        .get(&id)
                        .and_then(|e| self.deadline_of(e))
                        .unwrap_or(fixed)
                }
                None => fixed,
            };
            let now = Instant::now();
            if now >= deadline {
                return Err(None);
            }
            let Some(bytes) = self.overlay.read(POLL.min(deadline - now)) else {
                continue;
            };
            // Input during the guard is discarded whole (GATE-UI-006).
            if drawn.elapsed() < self.cfg.input_guard {
                continue;
            }
            let keys = dec.feed(&bytes);
            if !keys.is_empty() {
                return Ok(keys);
            }
        }
    }

    /// Show one prompt and take its decision.
    fn show(&self, id: u64, view: &PromptView, net: bool) -> Shown {
        let mut lines = ui::render(view);
        self.open_box(&lines);
        let mut drawn = Instant::now();
        let deadline = drawn + self.cfg.prompt_timeout;
        let mut dec = KeyDecoder::default();
        let mut confirming = false;
        let res = 'decide: loop {
            let keys = match self.keys(drawn, Some(id), deadline, &mut dec) {
                Ok(k) => k,
                Err(Some(Shown::Suspended)) => {
                    self.close_box(lines.len(), false);
                    return Shown::Suspended;
                }
                Err(Some(Shown::External)) => {
                    self.close_box(lines.len(), true);
                    return Shown::External;
                }
                Err(Some(Shown::Detached)) => {
                    self.close_box(lines.len(), false);
                    return Shown::Detached;
                }
                // @spec GATE-UI-011
                Err(Some(Shown::Redraw)) => {
                    let mut b = ui::preamble();
                    b.extend(ui::draw(&lines));
                    self.overlay.write(&b);
                    drawn = Instant::now();
                    continue;
                }
                Err(Some(Shown::Done(r, _))) => break 'decide r,
                Err(None) => {
                    let dash = self
                        .lock()
                        .entries
                        .get(&id)
                        .is_some_and(|e| e.deadline.is_some() && e.dash_deadline);
                    break 'decide self.timeout_res(view, dash);
                }
            };
            for k in keys {
                if confirming {
                    if k == Key::Enter {
                        break 'decide Res::by(
                            Verdict::Allow(Some(Grant::Allowlist)),
                            "allowlist",
                            Via::Terminal,
                        );
                    }
                    confirming = false;
                    lines = ui::render(view);
                    self.overlay.write(&ui::draw(&lines));
                    continue;
                }
                match k {
                    Key::Char('o') => {
                        break 'decide Res::by(
                            Verdict::Allow(Some(Grant::Once)),
                            "approve_once",
                            Via::Terminal,
                        );
                    }
                    Key::Char('s') => {
                        break 'decide Res::by(
                            Verdict::Allow(Some(Grant::Session)),
                            "allow_session",
                            Via::Terminal,
                        );
                    }
                    Key::Char('a') if net => {
                        confirming = true;
                        lines = ui::render_confirm(view);
                        self.overlay.write(&ui::draw(&lines));
                        drawn = drawn.min(Instant::now());
                    }
                    Key::Char('d') | Key::Esc | Key::CtrlC | Key::CtrlZ | Key::CtrlD => {
                        break 'decide Res::by(
                            deny("user_cancelled", cancelled_body(view)),
                            "user_cancelled",
                            Via::Terminal,
                        );
                    }
                    _ => {}
                }
            }
        };
        self.close_box(lines.len(), true);
        if let Verdict::Allow(Some(Grant::Allowlist)) = res.verdict
            && let Err(refusal) = self.hooks.persist_allow(&view.host, view.port)
        {
            self.refused(view, &refusal);
            return Shown::Done(
                Res::by(
                    Verdict::Allow(Some(Grant::Once)),
                    "approve_once",
                    Via::Terminal,
                ),
                None,
            );
        }
        Shown::Done(res, None)
    }

    /// The second overlay after POL refuses to persist (GATE-CH-004).
    fn refused(&self, view: &PromptView, r: &PersistRefusal) {
        let mut body = vec![
            format!(
                "could not save {} to network.allow: {}",
                ui::sanitize(&view.host, ui::HOST_CAP),
                ui::sanitize(&r.reason, ui::REASON_CAP)
            ),
            "allowed once instead. The file changed:".to_string(),
        ];
        body.extend(
            r.diff
                .lines()
                .take(12)
                .map(|l| format!("  {}", ui::sanitize(l, ui::PATH_CAP))),
        );
        body.push(String::new());
        body.push("press any key to continue".into());
        let lines = ui::frame(&self.cfg.sigil, &body);
        self.open_box(&lines);
        let mut drawn = Instant::now();
        let until = drawn + self.cfg.prompt_timeout;
        let mut dec = KeyDecoder::default();
        while let Err(Some(Shown::Redraw)) = self.keys(drawn, None, until, &mut dec) {
            let mut b = ui::preamble();
            b.extend(ui::draw(&lines));
            self.overlay.write(&b);
            drawn = Instant::now();
        }
        self.close_box(lines.len(), true);
    }

    /// A notice that takes no input: up for `cfg.toast`, or until a prompt is waiting
    /// (GATE-NET-003).
    // @spec GATE-NET-003
    fn toast(&self, text: &str) {
        let lines = ui::frame(&self.cfg.sigil, &[text.to_string()]);
        self.open_box(&lines);
        let until = Instant::now() + self.cfg.toast;
        let mut st = self.lock();
        while Instant::now() < until && st.queue.is_empty() && !st.stop && !st.suspended {
            let left = until.saturating_duration_since(Instant::now());
            st = self
                .cv
                .wait_timeout(st, left.min(Duration::from_millis(100)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(st);
        self.close_box(lines.len(), true);
    }

    /// The flood notice, with `k` to keep prompting (GATE-Q-008/009). It closes early when a
    /// dash ends the period (DASH-PR-011).
    fn flood_notice(&self) {
        let body = vec![
            "too many requests needing approval; auto-denying for 5 min — [k] keep prompting"
                .to_string(),
        ];
        let lines = ui::frame(&self.cfg.sigil, &body);
        self.open_box(&lines);
        let drawn = Instant::now();
        let mut dec = KeyDecoder::default();
        let until = self.lock().flood_until.unwrap_or(drawn);
        let deadline = until.min(drawn + self.cfg.prompt_timeout);
        loop {
            {
                let st = self.lock();
                if st.flood_until.is_none() || st.stop || st.shutdown {
                    break;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let Some(bytes) = self.overlay.read(POLL.min(deadline - now)) else {
                continue;
            };
            if drawn.elapsed() < self.cfg.input_guard {
                continue;
            }
            if dec.feed(&bytes).contains(&Key::Char('k')) {
                let ended = {
                    let mut st = self.lock();
                    let on = st.flood_until.is_some();
                    st.flood_until = None;
                    st.shown_at.clear();
                    if st.flood_on {
                        st.flood_on = false;
                        st.events.push(SinkEv::Flood(false));
                    }
                    on
                };
                if ended {
                    self.record(
                        &FLOOD_SUBJECT,
                        &Verdict::Allow(None),
                        "flood_override",
                        Some(Via::Terminal),
                        drawn,
                    );
                }
                self.emit();
                break;
            }
        }
        self.close_box(lines.len(), true);
        let mut st = self.lock();
        st.notice = None;
        self.cv.notify_all();
    }
}

const FLOOD_SUBJECT: Subject<'static> = Subject {
    kind: "flood",
    host: "",
    port: 0,
    method: None,
    path: None,
    rules: &[],
    ci: None,
};

/// A resolution's effects on the session: grants, and the developer's denials (GATE-Q-007).
fn apply(st: &mut St, key: String, res: &Res, grant_key: Option<String>) {
    match &res.verdict {
        Verdict::Allow(Some(g @ (Grant::Session | Grant::Allowlist))) => {
            let k = grant_key.unwrap_or(key);
            if *g == Grant::Allowlist {
                st.allowlisted.insert(k.clone());
            }
            st.session.insert(k);
        }
        Verdict::Deny { reason, .. } if reason == "user_cancelled" => {
            *st.denials.entry(key).or_default() += 1
        }
        _ => {}
    }
}

/// What a dash is sent about a prompt, sanitized and capped like the overlay (DASH-PROTO-006).
// @spec DASH-PROTO-006
fn prompt_info(id: u64, v: &PromptView, net: bool) -> PromptInfo {
    let (class, rules, method, path, mut reasons, details) = match &v.action {
        Some(a) => (
            Some(class_name(a.class).to_string()),
            a.rules
                .iter()
                .map(|(id, _, _)| ui::sanitize(id, 64))
                .collect(),
            Some(ui::sanitize(&a.method, 16)),
            Some(ui::sanitize(&a.path, ui::PATH_CAP)),
            a.rules
                .iter()
                .map(|(_, l, r)| {
                    format!(
                        "{} {}",
                        ui::provenance_tag(*l),
                        ui::sanitize(r, ui::REASON_CAP)
                    )
                })
                .collect::<Vec<_>>(),
            a.details
                .iter()
                .map(|d| ui::sanitize(d, ui::DETAIL_CAP))
                .collect(),
        ),
        None => (None, vec![], None, None, vec![], vec![]),
    };
    if let Some((l, r)) = &v.reason {
        reasons.push(format!(
            "{} {}",
            ui::provenance_tag(*l),
            ui::sanitize(r, ui::REASON_CAP)
        ));
    }
    PromptInfo {
        id,
        kind: if net { "network" } else { "action" }.into(),
        class,
        rules,
        host: ui::sanitize(&v.host, ui::HOST_CAP),
        port: v.port,
        method,
        path,
        reasons,
        details,
        remaining_ms: 0,
    }
}

enum Shown {
    Suspended,
    /// A detached session's terminal detached while shown (GATE-Q-012).
    Detached,
    /// The attached terminal was repainted (internal to `show`).
    Redraw,
    /// Resolved elsewhere (a dash) while shown.
    External,
    /// The result, and the session key to grant if not the prompt's own.
    Done(Res, Option<String>),
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.inner.lock().stop = true;
        self.inner.cv.notify_all();
    }
}

impl Gate {
    // @spec GATE-Q-001, GATE-Q-002, GATE-Q-003, GATE-Q-007, GATE-Q-008, GATE-Q-009, GATE-Q-010, GATE-UI-001, GATE-UI-007, GATE-UI-008
    pub fn new(
        rules: Vec<GateRule>,
        cfg: GateConfig,
        overlay: Arc<dyn Overlay>,
        hooks: Arc<dyn GateHooks>,
    ) -> Gate {
        let inner = Arc::new(Inner {
            cfg,
            rules,
            overlay,
            hooks,
            st: Mutex::new(St::default()),
            cv: Condvar::new(),
            sink: Mutex::new(None),
            emit_lock: Mutex::new(()),
        });
        let w = inner.clone();
        std::thread::Builder::new()
            .name("muzzle-gate-prompt".into())
            .spawn(move || w.worker())
            .expect("spawn the prompt thread");
        Gate { inner }
    }

    /// A network-access decision (GATE-NET-001). Blocks while a prompt is pending.
    // @spec GATE-NET-001, GATE-NET-002, GATE-CH-001, GATE-CH-002, GATE-CH-004, GATE-CH-005, GATE-CH-006, GATE-CH-007
    pub fn network_access(&self, d: &NetDescriptor, cancel: &Cancel) -> Verdict {
        let start = Instant::now();
        let i = &self.inner;
        let key = format!("{}:{}", d.host, d.port);
        let what = format!("connection to {key}");
        let subject = Subject {
            kind: "network",
            host: &d.host,
            port: d.port,
            method: None,
            path: None,
            rules: &[],
            ci: None,
        };
        let finish = |v: Verdict, outcome: &str| {
            i.record(&subject, &v, outcome, None, start);
            v
        };
        let finish_res = |r: Res| {
            i.record(&subject, &r.verdict, r.outcome, r.via, start);
            r.verdict
        };
        let (degraded, approved, signals) = {
            let st = i.lock();
            let sig: Vec<String> = st
                .signals
                .iter()
                .filter_map(|s| match s {
                    GateSignal::DestinationMismatch { host, credential } if *host == d.host => {
                        Some(credential.clone())
                    }
                    _ => None,
                })
                .collect();
            (st.degraded, st.session.contains(&key), sig)
        };
        if degraded {
            return finish(
                deny("audit_degraded", i.degraded_body(&what)),
                "audit_degraded",
            );
        }
        // @spec GATE-NET-003
        if i.cfg.unknown_deny {
            let entry = if d.port == 443 {
                d.host.clone()
            } else {
                key.clone()
            };
            let mut st = i.lock();
            if i.interactive(&st) && st.toasted.insert(entry.clone()) {
                st.toasts
                    .push_back(format!("denied {entry} (not allowed in this session)"));
                i.cv.notify_all();
            }
            drop(st);
            return finish(
                deny(
                    "not_allowlisted",
                    format!(
                        "muzzle: {entry} isn't allowed in this session; to allow it, add \"{entry}\" to network.allow in muzzle.toml, or set network.unknown = \"prompt\" in your user config to be asked\n"
                    ),
                ),
                "deny",
            );
        }
        if approved {
            return finish(Verdict::Allow(None), "allow");
        }
        let ni_body = format!(
            "muzzle: {key} is not in network.allow and this session is non-interactive, so nobody can approve it; add \"{}\" to network.allow in muzzle.toml to allow it\n",
            if d.port == 443 {
                d.host.clone()
            } else {
                key.clone()
            }
        );
        let mut reason = "domain not in allowlist".to_string();
        if d.placeholder_seen || !signals.is_empty() {
            let names = if signals.is_empty() {
                "a credential".to_string()
            } else {
                format!("credential {}", signals.join(", "))
            };
            reason.push_str(&format!(
                "; the request carries a placeholder for {names}, which is not bound to this host"
            ));
        }
        let view = PromptView {
            sigil: i.cfg.sigil.clone(),
            process: d.process.clone(),
            host: d.host.clone(),
            port: d.port,
            action: None,
            private_addr: d.private_addr,
            reason: Some((LayerKind::Builtin, reason)),
            timeout_secs: i.cfg.prompt_timeout.as_secs() as u32,
        };
        finish_res(i.prompt(key, view, true, cancel, &what, ni_body))
    }

    /// A request decision (GATE-RULE-005 to -010). Blocks while a prompt is pending.
    // @spec GATE-RULE-007, GATE-RULE-008, GATE-RULE-009, GATE-RULE-010, GATE-CH-003, GATE-Q-011
    pub fn evaluate(&self, req: &Request, facts: &Facts, cancel: &Cancel) -> Verdict {
        let start = Instant::now();
        let i = &self.inner;
        let matched = matching(&i.rules, req, facts);
        let path = req.path();
        let subject = Subject {
            kind: "request",
            host: &req.host,
            port: req.port,
            method: Some(&req.method),
            path: Some(path),
            rules: &matched,
            ci: facts.ci.as_ref().map(|c| &c.audit),
        };
        let finish = |v: Verdict, outcome: &str| {
            i.record(&subject, &v, outcome, None, start);
            v
        };
        let finish_res = |r: Res| {
            i.record(&subject, &r.verdict, r.outcome, r.via, start);
            r.verdict
        };
        let what = format!("{} {}{}", req.method, req.host, path);
        if i.lock().degraded {
            return finish(
                deny("audit_degraded", i.degraded_body(&what)),
                "audit_degraded",
            );
        }
        match combined(&matched) {
            Action::Allow => return finish(Verdict::Allow(None), "allow"),
            Action::Deny => {
                let r = matched
                    .iter()
                    .find(|r| r.action == Action::Deny)
                    .expect("a deny rule");
                let body = format!(
                    "muzzle: {what} denied by gate rule {} ({}): {}\n",
                    r.id,
                    layer_name(r.layer),
                    ui::sanitize(&r.reason, ui::REASON_CAP)
                );
                return finish(deny(&format!("gate_denied:{}", r.id), body), "deny");
            }
            Action::Prompt => {}
        }
        let prompting: Vec<&GateRule> = matched
            .iter()
            .copied()
            .filter(|r| r.action == Action::Prompt)
            .collect();
        let mut ids: Vec<&str> = prompting.iter().map(|r| r.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        // A new ref whose protected base the agent hasn't fetched: refused at once with the
        // fetch hint, ahead of the non-interactive, flood and repeat checks, and counted as
        // neither a shown prompt nor a developer denial (GATE-PUSH-033).
        // @spec GATE-PUSH-033
        if ids.contains(&"git-push-ci")
            && let Some((_, hint)) = facts.ci.as_ref().and_then(|c| c.not_fetched.first())
        {
            let body = format!(
                "muzzle: {what} refused: {hint}, {}\n",
                super::plain_reason(super::CI_BASE_NOT_FETCHED)
            );
            return finish(deny(super::CI_BASE_NOT_FETCHED, body), "deny");
        }
        let mut key = format!(
            "{}|{}:{}|{}|{}",
            ids.join(","),
            req.host,
            req.port,
            req.method.to_ascii_uppercase(),
            path
        );
        // A push outside the project's remotes, alone: the key is the repository, so approving
        // it for the session covers any branch pushed there (GATE-PUSH-012).
        let foreign_only = ids == ["git-push-foreign-repo"];
        let foreign_repo = foreign_only
            .then(|| super::push::repo_from_request(&req.host, req.port, req.path()))
            .flatten();
        // A CI change: the key is the repository and what the CI files become, not the refs
        // (GATE-CH-009); an unreadable push (empty key) is never covered by a session approval.
        let ci = facts.ci.as_ref().filter(|_| {
            ids.iter()
                .any(|i| *i == "git-push-ci" || *i == "github-contents-ci")
        });
        let unkeyed = ci.is_some_and(|c| c.key.is_empty());
        // Only the CI rules (and the foreign-repo rule) ask: the refs leave the key. Any other
        // push rule keeps them, so approving a force push never covers another ref.
        let ci_only = ids.iter().all(|i| {
            matches!(
                *i,
                "git-push-ci" | "github-contents-ci" | "git-push-foreign-repo"
            )
        });
        let ci_key = ci.filter(|c| !c.key.is_empty());
        if let Some(repo) = &foreign_repo {
            key = format!("git-push-foreign-repo|{repo}");
        } else if let Some(c) = ci_key.filter(|_| ci_only) {
            key = format!(
                "{}|{}:{}|{}|ci|{}",
                ids.join(","),
                req.host,
                req.port,
                path,
                c.key
            );
        } else if !facts.push.is_empty()
            && let Some(b) = &req.body_prefix
            && let Ok(cmds) = super::push::parse_commands(&b.bytes, b.complete)
        {
            let mut refs: Vec<&str> = cmds.iter().map(|c| c.refname.as_str()).collect();
            refs.sort();
            refs.dedup();
            key.push_str(&format!("|{}", refs.join(",")));
            if let Some(c) = ci_key {
                key.push_str(&format!("|ci|{}", c.key));
            }
        }
        if !unkeyed && i.lock().session.contains(&key) {
            return finish(Verdict::Allow(None), "allow");
        }
        let ni_body = format!(
            "muzzle: {what} needs approval under gate rule {} and this session is non-interactive, so nobody can approve it; set its action to \"allow\" in a [[gate]] entry of your user config to allow it\n",
            ids.join(", ")
        );
        let class = prompting
            .iter()
            .map(|r| r.class)
            .max_by_key(|c| class_rank(*c))
            .unwrap_or(Class::Write);
        let view = PromptView {
            sigil: i.cfg.sigil.clone(),
            process: None,
            host: req.host.clone(),
            port: req.port,
            action: Some(ActionView {
                class,
                method: req.method.clone(),
                path: path.to_string(),
                rules: prompting
                    .iter()
                    .map(|r| (r.id.clone(), r.layer, r.reason.clone()))
                    .collect(),
                details: facts
                    .ci
                    .as_ref()
                    .map(|c| c.lines.clone())
                    .unwrap_or_default(),
            }),
            private_addr: None,
            reason: None,
            timeout_secs: i.cfg.prompt_timeout.as_secs() as u32,
        };
        finish_res(i.prompt(key, view, false, cancel, &what, ni_body))
    }

    /// Whether `host:port` has a session approval.
    pub fn approved(&self, host: &str, port: u16) -> bool {
        self.inner
            .lock()
            .session
            .contains(&format!("{host}:{port}"))
    }

    /// The developer permanently allowlisted `host:port` this session (EGR-DST-003).
    pub fn allowlisted(&self, host: &str, port: u16) -> bool {
        self.inner
            .lock()
            .allowlisted
            .contains(&format!("{host}:{port}"))
    }

    /// CRED's signals (`foreign_credential`, `destination_mismatch`), surfaced in the next
    /// prompt and the audit record.
    pub fn signal(&self, s: GateSignal) {
        let mut st = self.inner.lock();
        if !st.signals.contains(&s) {
            st.signals.push(s);
        }
    }

    /// The session became degraded (GATE-Q-004, GATE-FAIL-001).
    // @spec GATE-Q-004, GATE-FAIL-001
    pub fn set_degraded(&self) {
        let mut st = self.inner.lock();
        st.degraded = true;
        self.inner.resolve_queued(&mut st, "audit_degraded");
        drop(st);
        self.inner.emit();
    }

    /// Where prompt events go (DASH-PROTO-005).
    pub fn set_sink(&self, sink: std::sync::Arc<dyn PromptSink>) {
        *self.inner.sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    /// A detached session's terminal attached (`true`) or detached (`false`) (GATE-Q-012):
    /// the session is interactive exactly while one is attached.
    // @spec GATE-Q-012
    pub fn set_terminal(&self, attached: bool) {
        let i = &self.inner;
        let mut st = i.lock();
        st.terminal = attached;
        if !attached {
            st.redraw = false;
            if !i.cfg.interactive && st.dashes == 0 {
                i.resolve_queued(&mut st, "denied_noninteractive");
            }
        }
        i.cv.notify_all();
        drop(st);
        i.emit();
    }

    /// The attached terminal was just repainted (GATE-UI-011): draw a shown prompt again and
    /// restart its input guard.
    // @spec GATE-UI-011
    pub fn redraw(&self) {
        let mut st = self.inner.lock();
        if st.current.is_some() {
            st.redraw = true;
            self.inner.cv.notify_all();
        }
    }

    /// The number of connected dashes changed (DASH-PR-005..008).
    // @spec DASH-PR-005, DASH-PR-006, DASH-PR-007, DASH-PR-008
    pub fn set_dashes(&self, n: usize) {
        let i = &self.inner;
        let mut st = i.lock();
        let was = st.dashes;
        st.dashes = n;
        if was > 0 && n == 0 {
            let mut open: Vec<u64> = st
                .entries
                .iter()
                .filter(|(_, e)| e.res.is_none() && !e.claimed)
                .map(|(id, _)| *id)
                .collect();
            open.sort();
            let interactive = i.interactive(&st);
            for id in open {
                if !interactive {
                    // @spec DASH-PR-007, DASH-PR-010
                    let what = st.entries[&id].what.clone();
                    let r = Res::by(
                        deny(
                            "dash_disconnected",
                            format!(
                                "muzzle: {what} denied: {}\n",
                                super::plain_reason("dash_disconnected")
                            ),
                        ),
                        "dash_disconnected",
                        Via::System,
                    );
                    i.resolve(&mut st, id, r);
                } else if let Some(e) = st.entries.get_mut(&id) {
                    // The shown one counts from when it was shown; queued ones from when
                    // they will be.
                    e.deadline = None;
                    e.dash_deadline = false;
                }
            }
        }
        i.cv.notify_all();
        drop(st);
        i.emit();
    }

    /// A dash's answer to prompt `id` (DASH-PR-001..004, DASH-PR-013).
    // @spec DASH-PR-001, DASH-PR-002, DASH-PR-003, DASH-PR-004, DASH-PR-013
    pub fn answer(&self, id: u64, choice: Choice) -> Result<(), AnswerError> {
        let i = &self.inner;
        let mut st = i.lock();
        if st.degraded {
            return Err(AnswerError::Degraded);
        }
        let Some(e) = st.entries.get_mut(&id) else {
            return Err(AnswerError::Closed);
        };
        if e.res.is_some() || e.claimed {
            return Err(AnswerError::Closed);
        }
        if choice == Choice::Allowlist && !e.net {
            return Err(AnswerError::Invalid);
        }
        e.claimed = true;
        let (key, host, port) = (e.key.clone(), e.view.host.clone(), e.view.port);
        let view = e.view.clone();
        i.cv.notify_all();
        drop(st);
        let res = match choice {
            Choice::ApproveOnce => {
                Res::by(Verdict::Allow(Some(Grant::Once)), "approve_once", Via::Dash)
            }
            Choice::AllowSession => Res::by(
                Verdict::Allow(Some(Grant::Session)),
                "allow_session",
                Via::Dash,
            ),
            Choice::Allowlist => match i.hooks.persist_allow(&host, port) {
                Ok(()) => Res::by(
                    Verdict::Allow(Some(Grant::Allowlist)),
                    "allowlist",
                    Via::Dash,
                ),
                // POL refused to persist: allowed once instead, as at the terminal.
                Err(_) => Res::by(Verdict::Allow(Some(Grant::Once)), "approve_once", Via::Dash),
            },
            Choice::Deny => Res::by(
                deny("user_cancelled", cancelled_body(&view)),
                "user_cancelled",
                Via::Dash,
            ),
        };
        let mut st = i.lock();
        apply(&mut st, key, &res, None);
        i.resolve(&mut st, id, res);
        drop(st);
        i.emit();
        Ok(())
    }

    /// A dash's `flood_override` (DASH-PR-011).
    // @spec DASH-PR-011
    pub fn flood_override(&self) -> Result<(), AnswerError> {
        let i = &self.inner;
        let start = Instant::now();
        {
            let mut st = i.lock();
            if st.degraded {
                return Err(AnswerError::Degraded);
            }
            if !st.flood_until.is_some_and(|u| start < u) {
                return Err(AnswerError::Invalid);
            }
            st.flood_until = None;
            st.shown_at.clear();
            if st.flood_on {
                st.flood_on = false;
                st.events.push(SinkEv::Flood(false));
            }
            i.cv.notify_all();
        }
        i.record(
            &FLOOD_SUBJECT,
            &Verdict::Allow(None),
            "flood_override",
            Some(Via::Dash),
            start,
        );
        i.emit();
        Ok(())
    }

    /// Whether the flood guard's auto-deny period is on.
    pub fn flood_active(&self) -> bool {
        self.inner
            .lock()
            .flood_until
            .is_some_and(|u| Instant::now() < u)
    }

    /// Every queued and shown prompt, oldest first, with time remaining (DASH-PROTO-004).
    pub fn open_prompts(&self) -> Vec<PromptInfo> {
        let i = &self.inner;
        let st = i.lock();
        let now = Instant::now();
        let mut v: Vec<(u64, PromptInfo)> = st
            .entries
            .iter()
            .filter(|(_, e)| e.res.is_none() && !e.claimed)
            .map(|(id, e)| (*id, i.info_now(e, now)))
            .collect();
        v.sort_by_key(|(id, _)| *id);
        v.into_iter().map(|(_, p)| p).collect()
    }

    /// How many prompts are waiting behind the shown one (for tests that fill the queue).
    #[doc(hidden)]
    pub fn queued(&self) -> usize {
        self.inner.lock().queue.len()
    }

    /// Shutdown began or the agent exited (GATE-Q-005).
    // @spec GATE-Q-005
    pub fn shutdown(&self) {
        let mut st = self.inner.lock();
        st.shutdown = true;
        self.inner.resolve_queued(&mut st, "shutdown");
        drop(st);
        self.inner.emit();
        let mut st = self.inner.lock();
        // Wait (bounded) for the shown prompt to close before PROC restores the terminal.
        let t0 = Instant::now();
        while st.current.is_some() && t0.elapsed() < Duration::from_secs(1) {
            st = self
                .inner
                .cv
                .wait_timeout(st, POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// `SIGTSTP` / `SIGCONT` (GATE-Q-006).
    // @spec GATE-Q-006
    pub fn suspend(&self) {
        self.inner.lock().suspended = true;
        self.inner.cv.notify_all();
    }

    pub fn resume(&self) {
        self.inner.lock().suspended = false;
        self.inner.cv.notify_all();
    }
}
