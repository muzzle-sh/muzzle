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
        }
    }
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

/// A resolved prompt: the verdict, and the outcome recorded in `gate.decision`.
#[derive(Debug, Clone)]
struct Res {
    verdict: Verdict,
    outcome: &'static str,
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
}

struct Inner {
    cfg: GateConfig,
    rules: Vec<GateRule>,
    overlay: Arc<dyn Overlay>,
    hooks: Arc<dyn GateHooks>,
    st: Mutex<St>,
    cv: Condvar,
}

pub struct Gate {
    inner: Arc<Inner>,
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
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record(&self, s: &Subject<'_>, v: &Verdict, outcome: &str, start: Instant) {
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
        let serde_json::Value::Object(data) = d else {
            unreachable!()
        };
        self.hooks.audit(Event {
            ev_ns: time::now_ns(),
            ty: EventType::GateDecision,
            data,
        });
    }

    /// Rows 5 and 6 of GATE-NET-001, then queue a prompt and wait for its decision.
    fn prompt(&self, key: String, view: PromptView, net: bool, cancel: &Cancel, what: &str) -> Res {
        let mut st = self.lock();
        if st.degraded {
            return Res {
                verdict: deny("audit_degraded", self.degraded_body(what)),
                outcome: "audit_degraded",
            };
        }
        if st.shutdown {
            return Res {
                verdict: deny(
                    "shutdown",
                    format!("muzzle: {what} denied: the session is ending (shutdown)\n"),
                ),
                outcome: "shutdown",
            };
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
        if st.flood_until.is_some_and(|u| now < u) {
            return Res {
                verdict: deny(
                    "auto_denied_flood",
                    format!(
                        "muzzle: {what} denied: too many requests needing approval; auto-denying for 5 min (auto_denied_flood)\n"
                    ),
                ),
                outcome: "auto_denied_flood",
            };
        }
        if st.denials.get(&key).copied().unwrap_or(0) >= 2 {
            return Res {
                verdict: deny(
                    "auto_denied_repeat",
                    format!(
                        "muzzle: {what} denied: you denied it twice this session (auto_denied_repeat)\n"
                    ),
                ),
                outcome: "auto_denied_repeat",
            };
        }
        let existing = st
            .entries
            .iter()
            .find(|(_, e)| e.key == key && e.res.is_none())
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
                    return Res {
                        verdict: deny(
                            "prompt_queue_full",
                            format!(
                                "muzzle: {what} denied: too many prompts are waiting (prompt_queue_full)\n"
                            ),
                        ),
                        outcome: "prompt_queue_full",
                    };
                }
                let id = st.next;
                st.next += 1;
                st.entries.insert(
                    id,
                    Entry {
                        key,
                        view,
                        net,
                        waiters: 1,
                        cancels: vec![cancel.clone()],
                        shown: false,
                        res: None,
                    },
                );
                st.queue.push_back(id);
                self.cv.notify_all();
                id
            }
        };
        loop {
            let e = st.entries.get_mut(&id).expect("entry");
            if let Some(r) = e.res.clone() {
                e.waiters -= 1;
                if e.waiters == 0 {
                    st.entries.remove(&id);
                }
                return r;
            }
            if cancel.0.load(Ordering::SeqCst) && !e.shown {
                e.waiters -= 1;
                if e.waiters == 0 {
                    st.entries.remove(&id);
                    st.queue.retain(|q| *q != id);
                }
                return Res {
                    verdict: deny("cancelled", String::new()),
                    outcome: "cancelled",
                };
            }
            st = self
                .cv
                .wait_timeout(st, POLL)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn degraded_body(&self, what: &str) -> String {
        format!("muzzle: {what} denied: the audit log is unavailable (audit_degraded)\n")
    }

    /// Resolve every queued prompt (the shown one is resolved by the worker).
    fn resolve_queued(&self, st: &mut St, reason: &'static str) {
        let queued: Vec<u64> = st.queue.drain(..).collect();
        for id in queued {
            if let Some(e) = st.entries.get_mut(&id) {
                e.res = Some(Res {
                    verdict: deny(reason, format!("muzzle: request denied ({reason})\n")),
                    outcome: reason,
                });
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
                if !st.suspended
                    && (st.notice == Some(false)
                        || (st.current.is_none()
                            && (!st.queue.is_empty() || !st.toasts.is_empty())))
                {
                    break;
                }
                st = self
                    .cv
                    .wait_timeout(st, Duration::from_millis(200))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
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
            if e.cancels.iter().all(|c| c.0.load(Ordering::SeqCst)) {
                self.cv.notify_all();
                continue;
            }
            e.shown = true;
            let (view, net, key) = (e.view.clone(), e.net, e.key.clone());
            st.current = Some(id);
            st.shown_at.push_back(Instant::now());
            drop(st);
            match self.show(&view, net) {
                Shown::Suspended => {
                    let mut st = self.lock();
                    st.current = None;
                    if let Some(e) = st.entries.get_mut(&id) {
                        e.shown = false;
                    }
                    st.queue.push_front(id);
                    // A redraw after SIGCONT doesn't count as another prompt.
                    st.shown_at.pop_back();
                }
                Shown::Done(res, grant_key) => {
                    let mut st = self.lock();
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
                    if let Some(e) = st.entries.get_mut(&id) {
                        e.res = Some(res);
                    }
                    st.current = None;
                    self.cv.notify_all();
                }
            }
        }
    }

    /// Interrupting state: degraded, shutdown, suspended.
    fn interrupt(&self) -> Option<Shown> {
        let st = self.lock();
        if st.degraded {
            return Some(Shown::Done(
                Res {
                    verdict: deny("audit_degraded", self.degraded_body("request")),
                    outcome: "audit_degraded",
                },
                None,
            ));
        }
        if st.shutdown || st.stop {
            return Some(Shown::Done(
                Res {
                    verdict: deny(
                        "shutdown",
                        "muzzle: request denied: the session is ending (shutdown)\n".into(),
                    ),
                    outcome: "shutdown",
                },
                None,
            ));
        }
        if st.suspended {
            return Some(Shown::Suspended);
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
        deadline: Instant,
        dec: &mut KeyDecoder,
    ) -> Result<Vec<Key>, Option<Shown>> {
        loop {
            if let Some(s) = self.interrupt() {
                return Err(Some(s));
            }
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
    fn show(&self, view: &PromptView, net: bool) -> Shown {
        let mut lines = ui::render(view);
        self.open_box(&lines);
        let mut drawn = Instant::now();
        let deadline = drawn + self.cfg.prompt_timeout;
        let mut dec = KeyDecoder::default();
        let mut confirming = false;
        let res = 'decide: loop {
            let keys = match self.keys(drawn, deadline, &mut dec) {
                Ok(k) => k,
                Err(Some(Shown::Suspended)) => {
                    self.close_box(lines.len(), false);
                    return Shown::Suspended;
                }
                Err(Some(Shown::Done(r, _))) => break 'decide r,
                Err(None) => {
                    break 'decide Res {
                        verdict: deny(
                            "timeout",
                            format!(
                                "muzzle: {}:{} was not approved in time (timeout)\n",
                                view.host, view.port
                            ),
                        ),
                        outcome: "timeout",
                    };
                }
            };
            for k in keys {
                if confirming {
                    if k == Key::Enter {
                        break 'decide Res {
                            verdict: Verdict::Allow(Some(Grant::Allowlist)),
                            outcome: "allowlist",
                        };
                    }
                    confirming = false;
                    lines = ui::render(view);
                    self.overlay.write(&ui::draw(&lines));
                    continue;
                }
                match k {
                    Key::Char('o') => {
                        break 'decide Res {
                            verdict: Verdict::Allow(Some(Grant::Once)),
                            outcome: "approve_once",
                        };
                    }
                    Key::Char('s') => {
                        break 'decide Res {
                            verdict: Verdict::Allow(Some(Grant::Session)),
                            outcome: "allow_session",
                        };
                    }
                    Key::Char('a') if net => {
                        confirming = true;
                        lines = ui::render_confirm(view);
                        self.overlay.write(&ui::draw(&lines));
                        drawn = drawn.min(Instant::now());
                    }
                    Key::Char('d') | Key::Esc | Key::CtrlC | Key::CtrlZ | Key::CtrlD => {
                        break 'decide Res {
                            verdict: deny(
                                "user_cancelled",
                                format!(
                                    "muzzle: {}:{} was denied by the developer (user_cancelled)\n",
                                    view.host, view.port
                                ),
                            ),
                            outcome: "user_cancelled",
                        };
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
                Res {
                    verdict: Verdict::Allow(Some(Grant::Once)),
                    outcome: "approve_once",
                },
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
        let drawn = Instant::now();
        let mut dec = KeyDecoder::default();
        let _ = self.keys(drawn, drawn + self.cfg.prompt_timeout, &mut dec);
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

    /// The flood notice, with `k` to keep prompting (GATE-Q-008/009).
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
        if let Ok(keys) = self.keys(drawn, deadline, &mut dec)
            && keys.contains(&Key::Char('k'))
        {
            {
                let mut st = self.lock();
                st.flood_until = None;
                st.shown_at.clear();
            }
            let s = Subject {
                kind: "flood",
                host: "",
                port: 0,
                method: None,
                path: None,
                rules: &[],
            };
            self.record(&s, &Verdict::Allow(None), "flood_override", drawn);
        }
        self.close_box(lines.len(), true);
        let mut st = self.lock();
        st.notice = None;
        self.cv.notify_all();
    }
}

enum Shown {
    Suspended,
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
        };
        let finish = |v: Verdict, outcome: &str| {
            i.record(&subject, &v, outcome, start);
            v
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
            if i.cfg.interactive {
                let mut st = i.lock();
                if st.toasted.insert(entry.clone()) {
                    st.toasts
                        .push_back(format!("denied {entry} (not allowed in this session)"));
                    i.cv.notify_all();
                }
            }
            return finish(
                deny(
                    "not_allowlisted",
                    format!(
                        "muzzle: {entry} isn't allowed in this session (not_allowlisted); to allow it, add \"{entry}\" to network.allow in muzzle.toml, or set network.unknown = \"prompt\" in your user config to be asked\n"
                    ),
                ),
                "deny",
            );
        }
        if approved {
            return finish(Verdict::Allow(None), "allow");
        }
        if !i.cfg.interactive {
            let body = format!(
                "muzzle: {key} is not in network.allow and this session is non-interactive (denied_noninteractive); add \"{}\" to network.allow in muzzle.toml to allow it\n",
                if d.port == 443 {
                    d.host.clone()
                } else {
                    key.clone()
                }
            );
            return finish(deny("denied_noninteractive", body), "denied_noninteractive");
        }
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
        let r = i.prompt(key, view, true, cancel, &what);
        finish(r.verdict, r.outcome)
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
        };
        let finish = |v: Verdict, outcome: &str| {
            i.record(&subject, &v, outcome, start);
            v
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
        if let Some(repo) = &foreign_repo {
            key = format!("git-push-foreign-repo|{repo}");
        } else if !facts.push.is_empty()
            && let Some(b) = &req.body_prefix
            && let Ok(cmds) = super::push::parse_commands(&b.bytes, b.complete)
        {
            let mut refs: Vec<&str> = cmds.iter().map(|c| c.refname.as_str()).collect();
            refs.sort();
            refs.dedup();
            key.push_str(&format!("|{}", refs.join(",")));
        }
        if i.lock().session.contains(&key) {
            return finish(Verdict::Allow(None), "allow");
        }
        if !i.cfg.interactive {
            let body = format!(
                "muzzle: {what} needs approval under gate rule {} and this session is non-interactive (denied_noninteractive); set its action to \"allow\" in a [[gate]] entry of your user config to allow it\n",
                ids.join(", ")
            );
            return finish(deny("denied_noninteractive", body), "denied_noninteractive");
        }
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
            }),
            private_addr: None,
            reason: None,
            timeout_secs: i.cfg.prompt_timeout.as_secs() as u32,
        };
        let r = i.prompt(key, view, false, cancel, &what);
        finish(r.verdict, r.outcome)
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
