//! DASH-PR-001..013 (gate side), DASH-PROTO-004..006 (prompt facts), and the GATE amendments
//! (GATE-Q-006/-008/-011, GATE-CH-006): prompts answered from a dash, driven through a fake
//! overlay and a recording sink.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sandbox_core::audit::{Event, EventType};
use sandbox_core::dash::proto::{Choice, PromptInfo, Via};
use sandbox_core::gate::engine::{
    AnswerError, Cancel, Gate, GateConfig, GateHooks, Grant, NetDescriptor, Overlay,
    PersistRefusal, PromptSink, Verdict,
};
use sandbox_core::gate::{Action, Class, Facts, GateRule, Match};
use sandbox_core::http::Request;
use sandbox_core::policy::{DomainPattern, LayerKind};

// ---------------------------------------------------------------------------------------------
// Fakes (the overlay and hooks as in gate_engine.rs, plus a sink)

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ev {
    Open,
    Write(String),
    Close,
    Nudge,
}

struct Fake {
    log: Mutex<Vec<(Instant, Ev)>>,
    rx: Mutex<Receiver<Vec<u8>>>,
}

impl Overlay for Fake {
    fn open(&self) {
        self.log.lock().unwrap().push((Instant::now(), Ev::Open));
    }
    fn write(&self, bytes: &[u8]) {
        self.log.lock().unwrap().push((
            Instant::now(),
            Ev::Write(String::from_utf8_lossy(bytes).into_owned()),
        ));
    }
    fn read(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.rx.lock().unwrap().recv_timeout(timeout).ok()
    }
    fn close(&self) {
        self.log.lock().unwrap().push((Instant::now(), Ev::Close));
    }
    fn nudge(&self) {
        self.log.lock().unwrap().push((Instant::now(), Ev::Nudge));
    }
    fn full_screen(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct Hooks {
    events: Mutex<Vec<Event>>,
    persisted: Mutex<Vec<(String, u16)>>,
}

impl GateHooks for Hooks {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn persist_allow(&self, host: &str, port: u16) -> Result<(), PersistRefusal> {
        self.persisted.lock().unwrap().push((host.into(), port));
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Sk {
    Opened(PromptInfo),
    Closed(u64, String, Via),
    Flood(bool),
}

#[derive(Default)]
struct Sink {
    log: Mutex<Vec<(Instant, Sk)>>,
}

impl PromptSink for Sink {
    fn opened(&self, p: &PromptInfo) {
        self.log
            .lock()
            .unwrap()
            .push((Instant::now(), Sk::Opened(p.clone())));
    }
    fn closed(&self, id: u64, outcome: &str, via: Via) {
        self.log
            .lock()
            .unwrap()
            .push((Instant::now(), Sk::Closed(id, outcome.into(), via)));
    }
    fn flood(&self, on: bool) {
        self.log
            .lock()
            .unwrap()
            .push((Instant::now(), Sk::Flood(on)));
    }
}

struct T {
    gate: Arc<Gate>,
    fake: Arc<Fake>,
    keys: Sender<Vec<u8>>,
    hooks: Arc<Hooks>,
    sink: Arc<Sink>,
}

const GUARD: Duration = Duration::from_millis(150);
/// Scheduling slack for deadline checks on loaded CI runners.
/// CI's slow runners: MUZZLE_PERF_RELAX scales allowed lateness, never allowed earliness.
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}
fn slack() -> Duration {
    Duration::from_millis(250) * relax()
}

fn cfg() -> GateConfig {
    GateConfig {
        input_guard: GUARD,
        prompt_timeout: Duration::from_secs(5),
        dash_timeout: Duration::from_secs(8),
        ..GateConfig::default()
    }
}

fn ni() -> GateConfig {
    GateConfig {
        interactive: false,
        ..cfg()
    }
}

fn t_with(cfg: GateConfig) -> T {
    let (tx, rx) = channel();
    let fake = Arc::new(Fake {
        log: Mutex::new(vec![]),
        rx: Mutex::new(rx),
    });
    let hooks = Arc::new(Hooks::default());
    let gate = Arc::new(Gate::new(rules(), cfg, fake.clone(), hooks.clone()));
    let sink = Arc::new(Sink::default());
    gate.set_sink(sink.clone());
    T {
        gate,
        fake,
        keys: tx,
        hooks,
        sink,
    }
}

fn t() -> T {
    t_with(cfg())
}

/// A session with one dash connected.
fn td(cfg: GateConfig) -> T {
    let x = t_with(cfg);
    x.gate.set_dashes(1);
    x
}

fn rules() -> Vec<GateRule> {
    vec![GateRule {
        id: "del".into(),
        matches: vec![Match {
            hosts: vec![DomainPattern {
                host: "api.example.com".into(),
                wildcard: false,
                port: None,
            }],
            methods: vec!["DELETE".into()],
            path: None,
            graphql: None,
            git_push: None,
        }],
        class: Class::Destructive,
        action: Action::Prompt,
        reason: "deletes things".into(),
        layer: LayerKind::User,
    }]
}

fn nd(h: &str) -> NetDescriptor {
    NetDescriptor {
        host: h.into(),
        port: 443,
        private_addr: None,
        process: Some(("node".into(), 4121)),
        placeholder_seen: false,
    }
}

fn deny_reason(v: &Verdict) -> String {
    match v {
        Verdict::Deny { reason, .. } => reason.clone(),
        other => panic!("expected deny, got {other:?}"),
    }
}

fn deny_body(v: &Verdict) -> String {
    match v {
        Verdict::Deny { body, .. } => body.clone(),
        other => panic!("expected deny, got {other:?}"),
    }
}

impl T {
    fn net(&self, h: &str) -> JoinHandle<Verdict> {
        let g = self.gate.clone();
        let d = nd(h);
        std::thread::spawn(move || g.network_access(&d, &Cancel::default()))
    }
    fn net_c(&self, h: &str, c: Cancel) -> JoinHandle<Verdict> {
        let g = self.gate.clone();
        let d = nd(h);
        std::thread::spawn(move || g.network_access(&d, &c))
    }
    fn del(&self, path: &str) -> JoinHandle<Verdict> {
        let g = self.gate.clone();
        let r = Request::new("DELETE", "api.example.com", 443, path);
        std::thread::spawn(move || g.evaluate(&r, &Facts::default(), &Cancel::default()))
    }
    fn sk(&self) -> Vec<Sk> {
        self.sink
            .log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, e)| e.clone())
            .collect()
    }
    fn opened(&self) -> Vec<PromptInfo> {
        self.sk()
            .into_iter()
            .filter_map(|e| if let Sk::Opened(p) = e { Some(p) } else { None })
            .collect()
    }
    fn closed(&self) -> Vec<(u64, String, Via)> {
        self.sk()
            .into_iter()
            .filter_map(|e| {
                if let Sk::Closed(i, o, v) = e {
                    Some((i, o, v))
                } else {
                    None
                }
            })
            .collect()
    }
    fn until(&self, what: &str, f: impl Fn(&Self) -> bool) {
        let t0 = Instant::now();
        while !f(self) {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "never happened: {what}; sink: {:?}",
                self.sk()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    /// Wait until `n` prompts were queued (sent to the sink); the `n`th one's ID.
    fn queued_n(&self, n: usize) -> u64 {
        self.until(&format!("{n} prompts queued"), |x| x.opened().len() >= n);
        self.opened()[n - 1].id
    }
    fn opens(&self) -> usize {
        self.fake
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| *e == Ev::Open)
            .count()
    }
    fn closes(&self) -> usize {
        self.fake
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, e)| *e == Ev::Close)
            .count()
    }
    fn text(&self) -> String {
        self.fake
            .log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, e)| {
                if let Ev::Write(s) = e {
                    Some(s.clone())
                } else {
                    None
                }
            })
            .collect()
    }
    /// Wait until the terminal shows `n` prompts, then past its input guard.
    fn shown(&self, n: usize) {
        self.until(&format!("{n} shown"), |x| x.opens() >= n);
        std::thread::sleep(GUARD + Duration::from_millis(60));
    }
    fn press(&self, k: &[u8]) {
        self.keys.send(k.to_vec()).unwrap();
    }
    fn decisions(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.hooks
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == EventType::GateDecision)
            .map(|e| e.data.clone())
            .collect()
    }
    fn last_decision(&self) -> serde_json::Map<String, serde_json::Value> {
        self.until("a decision", |x| !x.decisions().is_empty());
        self.decisions().last().unwrap().clone()
    }
}

/// `d` was measured from when the test noticed the start (it polls), so it can fall short of
/// `want` by that lag; 100 ms covers a loaded CI runner.
fn within(d: Duration, want: Duration) {
    assert!(
        d + Duration::from_millis(100) >= want && d <= want + slack(),
        "took {d:?}, want about {want:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-001: answers from a dash have the terminal's effects

// @spec DASH-PR-001
#[test]
fn pr_001_approve_once_allows_this_request_only() {
    let x = td(cfg());
    let h = x.net("a.example.com");
    let id = x.queued_n(1);
    assert_eq!(x.gate.answer(id, Choice::ApproveOnce), Ok(()));
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    // The next request for the host prompts again.
    let _h2 = x.net("a.example.com");
    x.queued_n(2);
    let d = &x.decisions()[0];
    assert_eq!(d["outcome"], "approve_once");
    assert_eq!(d["via"], "dash");
    assert_eq!(d["host"], "a.example.com");
    x.gate.shutdown();
}

#[test]
fn pr_001_allow_session_allows_the_host_for_the_session() {
    let x = td(cfg());
    let h = x.net("s.example.com");
    let id = x.queued_n(1);
    assert_eq!(x.gate.answer(id, Choice::AllowSession), Ok(()));
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Session)));
    assert_eq!(x.net("s.example.com").join().unwrap(), Verdict::Allow(None));
    assert_eq!(x.opened().len(), 1, "no second prompt");
    assert!(!x.gate.allowlisted("s.example.com", 443));
    assert_eq!(x.hooks.persisted.lock().unwrap().len(), 0);
    let d = &x.decisions()[0];
    assert_eq!(d["outcome"], "allow_session");
    assert_eq!(d["via"], "dash");
}

#[test]
fn pr_001_allowlist_persists_the_host() {
    let x = td(cfg());
    let h = x.net("p.example.com");
    let id = x.queued_n(1);
    assert_eq!(x.gate.answer(id, Choice::Allowlist), Ok(()));
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Allowlist)));
    assert_eq!(
        *x.hooks.persisted.lock().unwrap(),
        vec![("p.example.com".to_string(), 443)]
    );
    assert!(x.gate.allowlisted("p.example.com", 443));
    let d = &x.decisions()[0];
    assert_eq!(d["outcome"], "allowlist");
    assert_eq!(d["via"], "dash");
}

#[test]
fn pr_001_deny_denies_as_the_terminal_does() {
    let x = td(cfg());
    let h = x.net("d.example.com");
    let id = x.queued_n(1);
    assert_eq!(x.gate.answer(id, Choice::Deny), Ok(()));
    let v = h.join().unwrap();
    assert_eq!(deny_reason(&v), "user_cancelled");
    let d = &x.decisions()[0];
    assert_eq!(d["outcome"], "user_cancelled");
    assert_eq!(d["via"], "dash");
}

#[test]
fn pr_001_dash_denies_count_toward_repeat_denial() {
    let x = td(cfg());
    for n in 1..=2 {
        let h = x.net("r.example.com");
        let id = x.queued_n(n);
        x.gate.answer(id, Choice::Deny).unwrap();
        h.join().unwrap();
    }
    assert_eq!(
        deny_reason(&x.net("r.example.com").join().unwrap()),
        "auto_denied_repeat"
    );
    assert_eq!(x.opened().len(), 2, "the third was never queued");
}

#[test]
fn pr_001_terminal_and_dash_denies_add_up() {
    let x = td(cfg());
    let h = x.net("r.example.com");
    x.queued_n(1);
    x.shown(1);
    x.press(b"d");
    h.join().unwrap();
    let h = x.net("r.example.com");
    let id = x.queued_n(2);
    x.gate.answer(id, Choice::Deny).unwrap();
    h.join().unwrap();
    assert_eq!(
        deny_reason(&x.net("r.example.com").join().unwrap()),
        "auto_denied_repeat"
    );
}

#[test]
fn pr_001_action_prompts_take_once_session_and_deny() {
    let x = td(cfg());
    let h = x.del("/a");
    let id = x.queued_n(1);
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));

    let h = x.del("/b");
    let id = x.queued_n(2);
    x.gate.answer(id, Choice::AllowSession).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Session)));

    let x = td(cfg());
    let h = x.del("/c");
    let id = x.queued_n(1);
    x.gate.answer(id, Choice::Deny).unwrap();
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
    assert!(x.decisions().iter().all(|d| d["via"] == "dash"));
}

#[test]
fn pr_001_every_waiter_of_a_deduplicated_prompt_gets_the_answer() {
    let x = td(cfg());
    let a = x.net("dup.example.com");
    let id = x.queued_n(1);
    let b = x.net("dup.example.com");
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(x.opened().len(), 1, "one prompt for both");
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(a.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    assert_eq!(b.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
}

#[test]
fn pr_001_answering_a_queued_prompt_behind_the_shown_one() {
    let x = td(cfg());
    let first = x.net("one.example.com");
    x.queued_n(1);
    x.shown(1);
    let second = x.net("two.example.com");
    let id2 = x.queued_n(2);
    x.gate.answer(id2, Choice::ApproveOnce).unwrap();
    assert_eq!(second.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    assert!(!first.is_finished(), "the shown prompt is still open");
    assert_eq!(x.opens(), 1, "the terminal still shows the first");
    x.press(b"o");
    first.join().unwrap();
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-002: first answer wins

// @spec DASH-PR-002
#[test]
fn pr_002_a_second_dash_answer_is_closed() {
    let x = td(cfg());
    let h = x.net("w.example.com");
    let id = x.queued_n(1);
    x.gate.answer(id, Choice::Deny).unwrap();
    assert_eq!(
        x.gate.answer(id, Choice::ApproveOnce),
        Err(AnswerError::Closed)
    );
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
    assert_eq!(x.decisions().len(), 1);
}

#[test]
fn pr_002_a_terminal_answer_first_closes_it_for_the_dash() {
    let x = td(cfg());
    let h = x.net("w.example.com");
    let id = x.queued_n(1);
    x.shown(1);
    x.press(b"o");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    x.until("closed", |x| !x.closed().is_empty());
    assert_eq!(x.gate.answer(id, Choice::Deny), Err(AnswerError::Closed));
    assert_eq!(
        x.closed(),
        vec![(id, "approve_once".to_string(), Via::Terminal)]
    );
    assert_eq!(x.decisions()[0]["via"], "terminal");
}

#[test]
fn pr_002_a_key_after_a_dash_answer_does_nothing() {
    let x = td(cfg());
    let h = x.net("w.example.com");
    let id = x.queued_n(1);
    x.shown(1);
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    x.press(b"d");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.decisions().len(), 1);
    assert_eq!(x.decisions()[0]["outcome"], "approve_once");
    assert_eq!(x.decisions()[0]["via"], "dash");
}

#[test]
fn pr_002_racing_answers_resolve_once() {
    for _ in 0..20 {
        let x = td(cfg());
        let h = x.net("race.example.com");
        let id = x.queued_n(1);
        let choices = [
            Choice::ApproveOnce,
            Choice::Deny,
            Choice::AllowSession,
            Choice::Deny,
        ];
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let g = x.gate.clone();
                let c = choices[i % 4];
                std::thread::spawn(move || (c, g.answer(id, c)))
            })
            .collect();
        let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
        let oks: Vec<_> = rs.iter().filter(|(_, r)| r.is_ok()).collect();
        assert_eq!(oks.len(), 1, "{rs:?}");
        assert!(
            rs.iter()
                .filter(|(_, r)| r.is_err())
                .all(|(_, r)| *r == Err(AnswerError::Closed))
        );
        let v = h.join().unwrap();
        let want = match oks[0].0 {
            Choice::ApproveOnce => Verdict::Allow(Some(Grant::Once)),
            Choice::AllowSession => Verdict::Allow(Some(Grant::Session)),
            _ => {
                assert_eq!(deny_reason(&v), "user_cancelled");
                v.clone()
            }
        };
        assert_eq!(v, want);
        x.until("recorded", |x| {
            !x.decisions().is_empty() && !x.closed().is_empty()
        });
        assert_eq!(x.decisions().len(), 1);
        assert_eq!(x.closed().len(), 1);
    }
}

#[test]
fn pr_002_an_unknown_prompt_is_closed() {
    let x = td(cfg());
    assert_eq!(x.gate.answer(0, Choice::Deny), Err(AnswerError::Closed));
    assert_eq!(
        x.gate.answer(u64::MAX, Choice::ApproveOnce),
        Err(AnswerError::Closed)
    );
    assert_eq!(x.decisions().len(), 0);
}

#[test]
fn pr_002_close_is_sent_once_with_the_outcome() {
    let x = td(cfg());
    let h = x.net("c.example.com");
    let id = x.queued_n(1);
    x.gate.answer(id, Choice::AllowSession).unwrap();
    h.join().unwrap();
    x.until("closed", |x| !x.closed().is_empty());
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        x.closed(),
        vec![(id, "allow_session".to_string(), Via::Dash)]
    );
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-003: the terminal follows a dash answer

// @spec DASH-PR-003
#[test]
fn pr_003_a_dash_answer_closes_the_overlay_and_shows_the_next() {
    let x = td(cfg());
    let a = x.net("first.example.com");
    let id1 = x.queued_n(1);
    x.shown(1);
    let b = x.net("second.example.com");
    x.queued_n(2);
    x.gate.answer(id1, Choice::ApproveOnce).unwrap();
    a.join().unwrap();
    x.until("next shown", |x| x.opens() == 2);
    assert!(x.closes() >= 1, "overlay closed before the next");
    x.until("second drawn", |x| x.text().contains("second.example.com"));
    std::thread::sleep(GUARD + Duration::from_millis(60));
    x.press(b"s");
    assert_eq!(b.join().unwrap(), Verdict::Allow(Some(Grant::Session)));
}

#[test]
fn pr_003_the_last_dash_answer_closes_the_overlay() {
    let x = td(cfg());
    let a = x.net("only.example.com");
    let id = x.queued_n(1);
    x.shown(1);
    x.gate.answer(id, Choice::Deny).unwrap();
    a.join().unwrap();
    x.until("overlay closed", |x| x.closes() == 1);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.opens(), 1);
}

#[test]
fn pr_003_the_next_prompt_gets_a_fresh_input_guard() {
    let x = td(cfg());
    let a = x.net("g1.example.com");
    let id1 = x.queued_n(1);
    x.shown(1);
    let b = x.net("g2.example.com");
    x.queued_n(2);
    x.gate.answer(id1, Choice::ApproveOnce).unwrap();
    a.join().unwrap();
    x.until("next shown", |x| x.opens() == 2);
    x.press(b"o"); // inside the guard
    std::thread::sleep(Duration::from_millis(60));
    assert!(!b.is_finished(), "key inside the guard was ignored");
    std::thread::sleep(GUARD);
    x.press(b"o");
    assert_eq!(b.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-004: no allowlisting of actions

// @spec DASH-PR-004
#[test]
fn pr_004_allowlist_for_an_action_is_invalid_and_leaves_it_open() {
    let x = td(cfg());
    let h = x.del("/x");
    let id = x.queued_n(1);
    assert_eq!(
        x.gate.answer(id, Choice::Allowlist),
        Err(AnswerError::Invalid)
    );
    std::thread::sleep(Duration::from_millis(80));
    assert!(!h.is_finished());
    assert_eq!(x.closed(), vec![]);
    assert_eq!(x.decisions().len(), 0);
    assert_eq!(x.hooks.persisted.lock().unwrap().len(), 0);
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-005 and GATE-Q-011: non-interactive sessions wait while a dash is connected

// @spec DASH-PR-005, GATE-Q-011
#[test]
fn pr_005_non_interactive_without_a_dash_denies_at_once() {
    let x = t_with(ni());
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("n.example.com").join().unwrap()),
        "denied_noninteractive"
    );
    assert!(t0.elapsed() < Duration::from_millis(500) * relax());
    assert_eq!(x.opened().len(), 0);
}

#[test]
fn pr_005_non_interactive_with_a_dash_waits_for_the_answer() {
    let x = td(ni());
    let h = x.net("n.example.com");
    let id = x.queued_n(1);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!h.is_finished(), "waiting for the dash");
    assert_eq!(x.opens(), 0, "nothing drawn on a non-interactive terminal");
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    assert_eq!(x.decisions()[0]["via"], "dash");
}

#[test]
fn pr_005_non_interactive_actions_also_wait() {
    let x = td(ni());
    let h = x.del("/y");
    let id = x.queued_n(1);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!h.is_finished());
    x.gate.answer(id, Choice::Deny).unwrap();
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
}

#[test]
fn pr_005_after_the_dash_leaves_new_requests_are_denied_at_once() {
    let x = td(ni());
    x.gate.set_dashes(0);
    assert_eq!(
        deny_reason(&x.net("n.example.com").join().unwrap()),
        "denied_noninteractive"
    );
}

#[test]
fn pr_005_queued_non_interactive_prompts_are_answered_in_any_order() {
    let x = td(ni());
    let hs: Vec<_> = (0..3)
        .map(|i| x.net(&format!("q{i}.example.com")))
        .collect();
    x.queued_n(3);
    let ids: Vec<u64> = x.opened().iter().map(|p| p.id).collect();
    x.gate.answer(ids[2], Choice::ApproveOnce).unwrap();
    x.gate.answer(ids[0], Choice::Deny).unwrap();
    x.gate.answer(ids[1], Choice::AllowSession).unwrap();
    let vs: Vec<Verdict> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    // Requests were spawned for q0, q1, q2; match each verdict to its prompt by host.
    let host_of = |id: u64| x.opened().iter().find(|p| p.id == id).unwrap().host.clone();
    let want = |h: &str| -> &str {
        if h == host_of(ids[2]) {
            "once"
        } else if h == host_of(ids[0]) {
            "deny"
        } else {
            "session"
        }
    };
    for (i, v) in vs.iter().enumerate() {
        let h = format!("q{i}.example.com");
        match want(&h) {
            "once" => assert_eq!(*v, Verdict::Allow(Some(Grant::Once)), "{h}"),
            "session" => assert_eq!(*v, Verdict::Allow(Some(Grant::Session)), "{h}"),
            _ => assert_eq!(deny_reason(v), "user_cancelled", "{h}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-006 and GATE-CH-006: the dash timeout

// @spec DASH-PR-006, GATE-CH-006
#[test]
fn pr_006_with_a_dash_the_deadline_is_the_dash_timeout() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_millis(300),
        dash_timeout: Duration::from_millis(900),
        ..cfg()
    });
    let t0 = Instant::now();
    let v = x.net("t.example.com").join().unwrap();
    assert_eq!(deny_reason(&v), "timeout");
    within(t0.elapsed(), Duration::from_millis(900));
}

#[test]
fn pr_006_without_a_dash_the_gating_timeout_applies() {
    let x = t_with(GateConfig {
        prompt_timeout: Duration::from_millis(300),
        dash_timeout: Duration::from_millis(900),
        ..cfg()
    });
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("t.example.com").join().unwrap()),
        "timeout"
    );
    within(t0.elapsed(), Duration::from_millis(300));
}

#[test]
fn pr_006_the_overlay_counts_down_to_the_dash_deadline() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_secs(5),
        dash_timeout: Duration::from_secs(300),
        ..cfg()
    });
    let _h = x.net("cd.example.com");
    x.shown(1);
    x.until("countdown drawn", |x| x.text().contains("(default in"));
    let text = x.text();
    assert!(
        text.contains("(default in 300s)") || text.contains("(default in 299s)"),
        "{text}"
    );
    assert!(!text.contains("(default in 5s)"), "{text}");
    x.gate.shutdown();
}

#[test]
fn pr_006_remaining_ms_counts_from_queue_time() {
    let x = td(GateConfig {
        dash_timeout: Duration::from_secs(10),
        ..cfg()
    });
    let _h = x.net("rm.example.com");
    x.queued_n(1);
    let p = x.opened()[0].clone();
    assert!(
        p.remaining_ms <= 10_000 && p.remaining_ms > 9_700,
        "{}",
        p.remaining_ms
    );
    std::thread::sleep(Duration::from_millis(500));
    let later = x.gate.open_prompts();
    assert_eq!(later.len(), 1);
    assert!(
        later[0].remaining_ms <= 9_500 && later[0].remaining_ms > 9_100,
        "remaining shrinks with time: {}",
        later[0].remaining_ms
    );
    x.gate.shutdown();
}

#[test]
fn pr_006_a_queued_prompt_does_not_get_a_fresh_deadline_when_shown() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_secs(5),
        dash_timeout: Duration::from_millis(900),
        ..cfg()
    });
    let t0 = Instant::now();
    let a = x.net("a.example.com");
    let b = x.net("b.example.com");
    // Both queued at t0; both time out at about t0 + 900 ms.
    assert_eq!(deny_reason(&a.join().unwrap()), "timeout");
    assert_eq!(deny_reason(&b.join().unwrap()), "timeout");
    within(t0.elapsed(), Duration::from_millis(900));
}

#[test]
fn pr_006_a_dash_connecting_later_does_not_change_the_deadline() {
    let x = t_with(GateConfig {
        prompt_timeout: Duration::from_millis(500),
        dash_timeout: Duration::from_secs(10),
        ..cfg()
    });
    let t0 = Instant::now();
    let h = x.net("late.example.com");
    x.queued_n(1);
    x.gate.set_dashes(1);
    // The dash sees what remains of the terminal deadline, not a fresh 10 s.
    let p = x.gate.open_prompts();
    assert_eq!(p.len(), 1);
    assert!(p[0].remaining_ms <= 500, "{}", p[0].remaining_ms);
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    within(t0.elapsed(), Duration::from_millis(500));
}

#[test]
fn pr_006_a_prompt_queued_after_the_dash_connects_uses_the_dash_timeout() {
    let x = t_with(GateConfig {
        prompt_timeout: Duration::from_millis(400),
        dash_timeout: Duration::from_millis(1_000),
        ..cfg()
    });
    x.gate.set_dashes(1);
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("later.example.com").join().unwrap()),
        "timeout"
    );
    within(t0.elapsed(), Duration::from_millis(1_000));
}

#[test]
fn pr_006_default_dash_timeout_is_300s() {
    assert_eq!(GateConfig::default().dash_timeout, Duration::from_secs(300));
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-007 / -010: the last dash disconnecting

// @spec DASH-PR-007, DASH-PR-010
#[test]
fn pr_007_non_interactive_prompts_are_denied_when_the_last_dash_leaves() {
    let x = td(ni());
    let a = x.net("a.example.com");
    let b = x.del("/z");
    x.queued_n(2);
    let t0 = Instant::now();
    x.gate.set_dashes(0);
    for h in [a, b] {
        let v = h.join().unwrap();
        assert_eq!(deny_reason(&v), "dash_disconnected");
        assert!(
            deny_body(&v).contains("the dashboard closed before anyone answered"),
            "{}",
            deny_body(&v)
        );
        assert!(!deny_body(&v).contains("dash_disconnected"), "no bare code");
    }
    assert!(t0.elapsed() < Duration::from_millis(500) * relax());
    let d = x.decisions();
    assert_eq!(d.len(), 2);
    assert!(
        d.iter()
            .all(|d| d["outcome"] == "dash_disconnected" && d["via"] == "system")
    );
    let closed = x.closed();
    assert_eq!(closed.len(), 2);
    assert!(
        closed
            .iter()
            .all(|(_, o, v)| o == "dash_disconnected" && *v == Via::System)
    );
}

#[test]
fn pr_007_one_of_two_dashes_leaving_changes_nothing() {
    let x = td(ni());
    x.gate.set_dashes(2);
    let h = x.net("two.example.com");
    let id = x.queued_n(1);
    x.gate.set_dashes(1);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!h.is_finished());
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
}

#[test]
fn pr_007_no_prompts_means_nothing_happens() {
    let x = td(ni());
    x.gate.set_dashes(0);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(x.decisions().len(), 0);
    assert_eq!(x.closed().len(), 0);
}

#[test]
fn pr_007_interactive_shown_prompt_falls_back_to_the_gating_timeout_from_when_shown() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_millis(1_000),
        dash_timeout: Duration::from_secs(30),
        ..cfg()
    });
    let h = x.net("i.example.com");
    x.until("shown", |x| x.opens() == 1);
    let shown_at = Instant::now();
    std::thread::sleep(Duration::from_millis(300));
    x.gate.set_dashes(0);
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    within(shown_at.elapsed(), Duration::from_millis(1_000));
    assert_eq!(x.last_decision()["via"], "system");
}

#[test]
fn pr_007_interactive_shown_prompt_past_its_gating_timeout_is_denied_at_once() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_millis(300),
        dash_timeout: Duration::from_secs(30),
        ..cfg()
    });
    let h = x.net("i.example.com");
    x.until("shown", |x| x.opens() == 1);
    std::thread::sleep(Duration::from_millis(600));
    assert!(!h.is_finished(), "the dash deadline holds it");
    let t0 = Instant::now();
    x.gate.set_dashes(0);
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    assert!(
        t0.elapsed() < Duration::from_millis(200) * relax(),
        "{:?}",
        t0.elapsed()
    );
}

#[test]
fn pr_007_interactive_queued_prompts_get_the_gating_timeout_when_shown() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_millis(700),
        dash_timeout: Duration::from_secs(30),
        ..cfg()
    });
    let a = x.net("a.example.com");
    x.shown(1);
    let b = x.net("b.example.com");
    x.queued_n(2);
    std::thread::sleep(Duration::from_millis(900)); // longer than prompt_timeout
    x.gate.set_dashes(0);
    // The shown prompt is past its gating timeout: denied at once. The queued one is not
    // denied, though it waited longer than the timeout: it was never shown.
    assert_eq!(deny_reason(&a.join().unwrap()), "timeout");
    x.until("second shown", |x| x.opens() == 2);
    let shown_at = Instant::now();
    assert!(!b.is_finished());
    assert_eq!(deny_reason(&b.join().unwrap()), "timeout");
    within(shown_at.elapsed(), Duration::from_millis(700));
}

#[test]
fn pr_007_interactive_disconnect_never_uses_dash_disconnected() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_millis(200),
        ..cfg()
    });
    let h = x.net("i.example.com");
    x.until("shown", |x| x.opens() == 1);
    x.gate.set_dashes(0);
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-008 and GATE-Q-006: suspension

// @spec DASH-PR-008, GATE-Q-006
#[test]
fn pr_008_with_a_dash_suspension_keeps_the_deadline() {
    let x = td(GateConfig {
        dash_timeout: Duration::from_millis(1_000),
        ..cfg()
    });
    let t0 = Instant::now();
    let h = x.net("z.example.com");
    x.until("shown", |x| x.opens() == 1);
    std::thread::sleep(Duration::from_millis(200));
    x.gate.suspend();
    std::thread::sleep(Duration::from_millis(300));
    x.gate.resume();
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    within(t0.elapsed(), Duration::from_millis(1_000));
}

#[test]
fn pr_008_with_a_dash_the_deadline_passes_while_suspended() {
    let x = td(GateConfig {
        dash_timeout: Duration::from_millis(600),
        ..cfg()
    });
    let t0 = Instant::now();
    let h = x.net("z.example.com");
    x.until("shown", |x| x.opens() == 1);
    x.gate.suspend();
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    within(t0.elapsed(), Duration::from_millis(600));
    x.gate.resume();
}

#[test]
fn pr_008_a_dash_can_answer_while_the_session_is_suspended() {
    let x = td(cfg());
    let h = x.net("z.example.com");
    let id = x.queued_n(1);
    x.until("shown", |x| x.opens() == 1);
    x.gate.suspend();
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    x.gate.resume();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.opens(), 1, "nothing to redraw after resume");
}

#[test]
fn pr_008_without_a_dash_resume_still_gives_a_fresh_timeout() {
    let x = t_with(GateConfig {
        prompt_timeout: Duration::from_millis(600),
        ..cfg()
    });
    let h = x.net("z.example.com");
    x.until("shown", |x| x.opens() == 1);
    x.gate.suspend();
    std::thread::sleep(Duration::from_millis(800));
    assert!(!h.is_finished());
    x.gate.resume();
    let r = Instant::now();
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    within(r.elapsed(), Duration::from_millis(600));
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-009: via

// @spec DASH-PR-009
#[test]
fn pr_009_via_terminal_and_dash() {
    let x = td(cfg());
    let h = x.net("t.example.com");
    x.shown(1);
    x.press(b"o");
    h.join().unwrap();
    let h = x.net("d.example.com");
    let id = x.queued_n(2);
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    h.join().unwrap();
    let d = x.decisions();
    assert_eq!(d[0]["via"], "terminal");
    assert_eq!(d[1]["via"], "dash");
}

#[test]
fn pr_009_via_system_for_timeout_shutdown_degraded_and_cancelled() {
    // timeout
    let x = td(GateConfig {
        dash_timeout: Duration::from_millis(200),
        ..cfg()
    });
    x.net("a.example.com").join().unwrap();
    assert_eq!(x.last_decision()["outcome"], "timeout");
    assert_eq!(x.last_decision()["via"], "system");
    x.until("closed", |x| !x.closed().is_empty());
    assert_eq!(x.closed()[0].2, Via::System);

    // shutdown
    let x = td(cfg());
    let h = x.net("b.example.com");
    x.queued_n(1);
    x.gate.shutdown();
    h.join().unwrap();
    assert_eq!(x.last_decision()["outcome"], "shutdown");
    assert_eq!(x.last_decision()["via"], "system");

    // audit_degraded
    let x = td(cfg());
    let h = x.net("c.example.com");
    x.queued_n(1);
    x.gate.set_degraded();
    assert_eq!(deny_reason(&h.join().unwrap()), "audit_degraded");
    x.until("closed", |x| !x.closed().is_empty());
    assert_eq!(x.closed()[0].1, "audit_degraded");
    assert_eq!(x.closed()[0].2, Via::System);

    // cancelled: every waiter went away (non-interactive, so it is queued, never shown:
    // a shown prompt stays until decided, GATE-Q-003)
    let x = td(ni());
    let c = Cancel::default();
    let h = x.net_c("e.example.com", c.clone());
    x.queued_n(1);
    c.0.store(true, std::sync::atomic::Ordering::SeqCst);
    h.join().unwrap();
    x.until("closed", |x| !x.closed().is_empty());
    assert_eq!(x.closed()[0].1, "cancelled");
    assert_eq!(x.closed()[0].2, Via::System);
    assert_eq!(x.last_decision()["via"], "system");
}

#[test]
fn pr_009_via_is_recorded_without_any_dash_too() {
    let x = t();
    let h = x.net("t.example.com");
    x.shown(1);
    x.press(b"d");
    h.join().unwrap();
    assert_eq!(x.decisions()[0]["via"], "terminal");
}

#[test]
fn pr_009_decisions_without_a_prompt_carry_no_via() {
    let x = t_with(ni());
    x.net("n.example.com").join().unwrap();
    let d = x.last_decision();
    assert_eq!(d["outcome"], "denied_noninteractive");
    assert!(!d.contains_key("via"), "{d:?}");
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-011 / -012 and GATE-Q-008: the flood guard

fn flood(x: &T) {
    for i in 1..=11 {
        let h = x.net(&format!("f{i}.example.com"));
        let id = x.queued_n(i);
        x.gate.answer(id, Choice::ApproveOnce).unwrap();
        h.join().unwrap();
    }
}

// @spec DASH-PR-012, GATE-Q-008
#[test]
fn pr_012_prompts_answered_only_from_the_dash_count_for_the_flood_guard() {
    let x = td(ni());
    flood(&x);
    assert_eq!(
        deny_reason(&x.net("f12.example.com").join().unwrap()),
        "auto_denied_flood"
    );
    assert!(x.sk().contains(&Sk::Flood(true)));
}

#[test]
fn pr_012_interactive_prompts_the_terminal_never_showed_count() {
    let x = td(cfg());
    // One prompt sits on the terminal while eleven others are answered from the dash.
    let held = x.net("held.example.com");
    x.shown(1);
    for i in 1..=10 {
        let h = x.net(&format!("f{i}.example.com"));
        let id = x.queued_n(i + 1);
        x.gate.answer(id, Choice::ApproveOnce).unwrap();
        h.join().unwrap();
    }
    assert_eq!(x.opens(), 1, "the terminal showed only the held prompt");
    assert_eq!(
        deny_reason(&x.net("over.example.com").join().unwrap()),
        "auto_denied_flood"
    );
    x.gate.shutdown();
    held.join().unwrap();
}

#[test]
fn pr_012_without_a_dash_unshown_prompts_do_not_count() {
    let x = t();
    let held = x.net("held.example.com");
    x.shown(1);
    // Ten prompts queued and cancelled before the terminal shows them.
    for i in 1..=10 {
        let c = Cancel::default();
        let h = x.net_c(&format!("c{i}.example.com"), c.clone());
        x.until("queued", |x| x.gate.queued() >= 1);
        c.0.store(true, std::sync::atomic::Ordering::SeqCst);
        h.join().unwrap();
    }
    x.press(b"o");
    held.join().unwrap();
    let h = x.net("next.example.com");
    x.shown(2);
    x.press(b"o");
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Once)),
        "no flood"
    );
}

// @spec DASH-PR-011
#[test]
fn pr_011_flood_override_ends_the_auto_deny_period() {
    let x = td(ni());
    flood(&x);
    x.net("f12.example.com").join().unwrap();
    assert_eq!(x.gate.flood_override(), Ok(()));
    let d = x.last_decision();
    assert_eq!(d["outcome"], "flood_override");
    assert_eq!(d["via"], "dash");
    x.until("flood ended", |x| x.sk().contains(&Sk::Flood(false)));
    let h = x.net("f13.example.com");
    let id = x.queued_n(12);
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Once)),
        "prompting again"
    );
}

#[test]
fn pr_011_flood_override_without_a_flood_is_invalid() {
    let x = td(cfg());
    assert_eq!(x.gate.flood_override(), Err(AnswerError::Invalid));
    assert_eq!(x.decisions().len(), 0);
}

#[test]
fn pr_011_a_second_override_is_invalid() {
    let x = td(ni());
    flood(&x);
    x.net("f12.example.com").join().unwrap();
    assert_eq!(x.gate.flood_override(), Ok(()));
    assert_eq!(x.gate.flood_override(), Err(AnswerError::Invalid));
    assert_eq!(
        x.decisions()
            .iter()
            .filter(|d| d["outcome"] == "flood_override")
            .count(),
        1
    );
}

#[test]
fn pr_011_terminal_k_also_reports_the_flood_ending() {
    let x = td(cfg());
    for i in 1..=11 {
        let h = x.net(&format!("k{i}.example.com"));
        x.shown(i);
        x.press(b"o");
        h.join().unwrap();
    }
    x.net("k12.example.com").join().unwrap();
    x.until("flood on", |x| x.sk().contains(&Sk::Flood(true)));
    x.until("notice drawn", |x| x.text().contains("[k] keep prompting"));
    std::thread::sleep(GUARD + Duration::from_millis(60));
    x.press(b"k");
    x.until("flood off", |x| x.sk().contains(&Sk::Flood(false)));
    assert_eq!(x.last_decision()["via"], "terminal");
}

// ---------------------------------------------------------------------------------------------
// DASH-PR-013: degraded

// @spec DASH-PR-013
#[test]
fn pr_013_answers_are_refused_while_degraded() {
    let x = td(cfg());
    let h = x.net("g.example.com");
    let id = x.queued_n(1);
    x.gate.set_degraded();
    h.join().unwrap();
    assert_eq!(
        x.gate.answer(id, Choice::ApproveOnce),
        Err(AnswerError::Degraded)
    );
    assert_eq!(
        x.gate.answer(9_999, Choice::Deny),
        Err(AnswerError::Degraded)
    );
    assert_eq!(x.gate.flood_override(), Err(AnswerError::Degraded));
}

// ---------------------------------------------------------------------------------------------
// DASH-PROTO-004..006: prompt facts sent to the dash

// @spec DASH-PROTO-005
#[test]
fn proto_005_open_is_sent_at_queue_time_not_show_time() {
    let x = td(cfg());
    let a = x.net("a.example.com");
    x.shown(1);
    let _b = x.net("b.example.com");
    x.queued_n(2);
    assert_eq!(x.opens(), 1, "the second is queued, not shown");
    x.press(b"o");
    a.join().unwrap();
    x.gate.shutdown();
}

#[test]
fn proto_005_ids_are_unique_and_increasing() {
    let x = td(ni());
    let hs: Vec<_> = (0..5)
        .map(|i| x.net(&format!("u{i}.example.com")))
        .collect();
    x.queued_n(5);
    let ids: Vec<u64> = x.opened().iter().map(|p| p.id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 5);
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
    x.gate.shutdown();
    for h in hs {
        h.join().unwrap();
    }
}

#[test]
fn proto_005_the_sink_sees_open_and_close_without_any_dash() {
    // The sink is told even with no dash connected; the control socket decides who to send to.
    let x = t();
    let h = x.net("n.example.com");
    x.shown(1);
    x.press(b"o");
    h.join().unwrap();
    x.until("closed", |x| !x.closed().is_empty());
    assert_eq!(x.opened().len(), 1);
    assert_eq!(x.closed()[0].1, "approve_once");
}

#[test]
fn proto_005_auto_denials_open_no_prompt() {
    let x = t_with(ni());
    x.net("n.example.com").join().unwrap();
    assert_eq!(x.sk(), vec![]);
}

// @spec DASH-PROTO-006
#[test]
fn proto_006_network_prompt_facts() {
    let x = td(cfg());
    let _h = x.net("facts.example.com");
    x.queued_n(1);
    let p = &x.opened()[0];
    assert_eq!(p.kind, "network");
    assert_eq!(p.class, None);
    assert_eq!(p.rules, Vec::<String>::new());
    assert_eq!(p.host, "facts.example.com");
    assert_eq!(p.port, 443);
    assert_eq!(p.method, None);
    assert_eq!(p.path, None);
    assert_eq!(
        p.reasons,
        vec!["[builtin] domain not in allowlist".to_string()]
    );
    assert_eq!(p.details, Vec::<String>::new());
    x.gate.shutdown();
}

#[test]
fn proto_006_action_prompt_facts() {
    let x = td(cfg());
    let _h = x.del("/repos/o/r");
    x.queued_n(1);
    let p = &x.opened()[0];
    assert_eq!(p.kind, "action");
    assert_eq!(p.class.as_deref(), Some("destructive"));
    assert_eq!(p.rules, vec!["del".to_string()]);
    assert_eq!(p.host, "api.example.com");
    assert_eq!(p.port, 443);
    assert_eq!(p.method.as_deref(), Some("DELETE"));
    assert_eq!(p.path.as_deref(), Some("/repos/o/r"));
    assert_eq!(p.reasons, vec!["[user] deletes things".to_string()]);
    x.gate.shutdown();
}

#[test]
fn proto_006_sanitized_and_capped_like_the_overlay() {
    let x = td(cfg());
    let long = format!("/{}", "p".repeat(300));
    let _a = x.del(&long);
    x.queued_n(1);
    let p = &x.opened()[0];
    let path = p.path.clone().unwrap();
    assert_eq!(path.chars().count(), 120, "PATH_CAP");
    assert_eq!(path, sandbox_core::gate::ui::sanitize(&long, 120));
    assert!(path.starts_with("/ppp"));

    let x = td(cfg());
    let evil = "a\u{202e}b\u{7}.example.com";
    let _b = x.net(evil);
    x.queued_n(1);
    let host = x.opened()[0].host.clone();
    assert!(
        !host.contains('\u{202e}') && !host.contains('\u{7}'),
        "{host:?}"
    );
    assert!(
        host.contains("\\u{202e}") && host.contains("\\u{7}"),
        "{host:?}"
    );
    x.gate.shutdown();
}

#[test]
fn proto_006_remaining_ms_never_exceeds_the_timeout_and_is_positive() {
    let x = td(GateConfig {
        dash_timeout: Duration::from_secs(10),
        ..cfg()
    });
    let _h = x.net("r.example.com");
    x.queued_n(1);
    let r = x.opened()[0].remaining_ms;
    assert!(r > 0 && r <= 10_000, "{r}");
    x.gate.shutdown();
}

// @spec DASH-PROTO-004
#[test]
fn proto_004_open_prompts_lists_shown_and_queued_oldest_first() {
    let x = td(cfg());
    assert_eq!(x.gate.open_prompts(), vec![]);
    let a = x.net("one.example.com");
    x.shown(1);
    let _b = x.net("two.example.com");
    // Each request runs on its own thread: wait for the second to queue before the third.
    x.queued_n(2);
    let _c = x.del("/three");
    x.queued_n(3);
    let p = x.gate.open_prompts();
    let hosts: Vec<_> = p.iter().map(|p| p.host.as_str()).collect();
    assert_eq!(
        hosts,
        vec!["one.example.com", "two.example.com", "api.example.com"]
    );
    let ids: Vec<u64> = x.opened().iter().map(|p| p.id).collect();
    assert_eq!(p.iter().map(|p| p.id).collect::<Vec<_>>(), ids);
    x.press(b"o");
    a.join().unwrap();
    x.until("one resolved", |x| x.gate.open_prompts().len() == 2);
    assert_eq!(x.gate.open_prompts()[0].host, "two.example.com");
    x.gate.shutdown();
    x.until("all resolved", |x| x.gate.open_prompts().is_empty());
}

// =============================================================================================
// GATE-Q-012 / GATE-UI-011: a detached session (non-interactive config) whose terminal attaches
// and detaches. `set_terminal` is the session telling the gate; `redraw` follows a repaint.

/// A detached session: configured non-interactive (CLI-INT-003).
fn det() -> T {
    t_with(ni())
}

fn writes_after(x: &T, t: Instant) -> String {
    x.fake
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|(at, _)| *at >= t)
        .filter_map(|(_, e)| {
            if let Ev::Write(s) = e {
                Some(s.clone())
            } else {
                None
            }
        })
        .collect()
}

// @spec GATE-Q-012
#[test]
fn q_012_nothing_attached_is_non_interactive() {
    let x = det();
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("n.example.com").join().unwrap()),
        "denied_noninteractive"
    );
    assert!(t0.elapsed() < Duration::from_millis(500) * relax());
    assert_eq!(x.opens(), 0);
}

#[test]
fn q_012_while_attached_prompts_are_drawn_on_the_terminal_and_answered_there() {
    let x = det();
    x.gate.set_terminal(true);
    let h = x.net("t.example.com");
    x.shown(1);
    assert!(x.text().contains("t.example.com"), "{}", x.text());
    x.press(b"o");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    assert_eq!(x.decisions()[0]["via"], "terminal");
}

#[test]
fn q_012_after_detaching_new_prompts_are_denied_at_once_again() {
    let x = det();
    x.gate.set_terminal(true);
    x.gate.set_terminal(false);
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("n.example.com").join().unwrap()),
        "denied_noninteractive"
    );
    assert!(t0.elapsed() < Duration::from_millis(500) * relax());
    assert_eq!(x.opens(), 0);
}

#[test]
fn q_012_a_terminal_attaching_shows_a_prompt_waiting_in_the_dash() {
    let x = t_with(GateConfig {
        dash_timeout: Duration::from_millis(1500),
        ..ni()
    });
    x.gate.set_dashes(1);
    let t0 = Instant::now();
    let h = x.net("w.example.com");
    x.queued_n(1);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(x.opens(), 0, "nothing to draw on yet");
    x.gate.set_terminal(true);
    x.until("drawn", |x| x.opens() == 1);
    assert!(x.text().contains("w.example.com"));
    // Its deadline is unchanged: it times out 1.5 s after it was opened, not after the attach.
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    let took = t0.elapsed();
    assert!(took >= Duration::from_millis(1500), "{took:?}");
    assert!(
        took < Duration::from_millis(1500) + slack(),
        "deadline kept: {took:?}"
    );
}

#[test]
fn q_012_first_answer_wins_between_the_dash_and_the_attached_terminal() {
    let x = td(ni());
    x.gate.set_terminal(true);
    let h = x.net("f.example.com");
    let id = x.queued_n(1);
    x.shown(1);
    x.gate.answer(id, Choice::Deny).unwrap();
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
    x.until("overlay closed", |x| x.closes() == 1);
    // A late key on the terminal answers nothing.
    x.press(b"o");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.decisions().len(), 1);
    assert_eq!(x.decisions()[0]["via"], "dash");
}

#[test]
fn q_012_detaching_while_shown_with_a_dash_leaves_it_waiting_with_its_deadline() {
    let x = t_with(GateConfig {
        dash_timeout: Duration::from_millis(1500),
        ..ni()
    });
    x.gate.set_dashes(1);
    x.gate.set_terminal(true);
    let t0 = Instant::now();
    let h = x.net("d.example.com");
    let id = x.queued_n(1);
    x.shown(1);
    x.gate.set_terminal(false);
    x.until("overlay closed", |x| x.closes() == 1);
    std::thread::sleep(Duration::from_millis(100));
    assert!(!h.is_finished(), "still waiting in the dash");
    assert_eq!(x.closed(), vec![], "not resolved");
    // Answerable from the dash.
    x.gate.answer(id, Choice::ApproveOnce).unwrap();
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    assert!(t0.elapsed() < Duration::from_millis(1500));
}

#[test]
fn q_012_detaching_while_shown_with_a_dash_keeps_the_original_deadline() {
    let x = t_with(GateConfig {
        dash_timeout: Duration::from_millis(1500),
        ..ni()
    });
    x.gate.set_dashes(1);
    x.gate.set_terminal(true);
    let t0 = Instant::now();
    let h = x.net("d.example.com");
    x.shown(1);
    std::thread::sleep(Duration::from_millis(400));
    x.gate.set_terminal(false);
    assert_eq!(deny_reason(&h.join().unwrap()), "timeout");
    let took = t0.elapsed();
    assert!(
        took >= Duration::from_millis(1500) && took < Duration::from_millis(1500) + slack(),
        "{took:?}"
    );
}

#[test]
fn q_012_detaching_while_shown_without_a_dash_denies_it() {
    let x = det();
    x.gate.set_terminal(true);
    let h = x.net("d.example.com");
    x.shown(1);
    let t0 = Instant::now();
    x.gate.set_terminal(false);
    assert_eq!(deny_reason(&h.join().unwrap()), "denied_noninteractive");
    assert!(t0.elapsed() < Duration::from_millis(500) * relax());
    x.until("overlay closed", |x| x.closes() == 1);
}

#[test]
fn q_012_queued_prompts_behind_the_shown_one_follow_the_same_rule() {
    let x = det();
    x.gate.set_terminal(true);
    let a = x.net("a.example.com");
    x.shown(1);
    let b = x.net("b.example.com");
    x.queued_n(2);
    x.gate.set_terminal(false);
    assert_eq!(deny_reason(&a.join().unwrap()), "denied_noninteractive");
    assert_eq!(deny_reason(&b.join().unwrap()), "denied_noninteractive");
}

// @spec GATE-UI-011
#[test]
fn ui_011_redraw_draws_the_shown_prompt_again() {
    let x = det();
    x.gate.set_terminal(true);
    let h = x.net("r.example.com");
    x.shown(1);
    let t = Instant::now();
    x.gate.redraw();
    x.until("redrawn", |x| writes_after(x, t).contains("r.example.com"));
    x.press(b"d");
    x.press(b"d");
    let _ = h.join();
}

#[test]
fn ui_011_redraw_restarts_the_input_guard() {
    // A long guard, so a slow runner's oversleeping can't carry the key past it: the first
    // guard has run out before the redraw, so only a restarted one can ignore the key.
    let guard = Duration::from_secs(1);
    let x = t_with(GateConfig {
        input_guard: guard,
        ..ni()
    });
    x.gate.set_terminal(true);
    let h = x.net("g.example.com");
    x.until("drawn", |x| x.opens() == 1);
    std::thread::sleep(guard + Duration::from_millis(100));
    let t = Instant::now();
    x.gate.redraw();
    // The guard counts from the redraw being sent, not from the call (GATE-UI-011).
    x.until("redrawn", |x| writes_after(x, t).contains("g.example.com"));
    // A key inside the restarted guard is ignored (the person hasn't seen the prompt yet).
    x.press(b"o");
    std::thread::sleep(guard + Duration::from_millis(100));
    if h.is_finished() {
        panic!(
            "the key inside the new guard was taken: {:?}",
            h.join().unwrap()
        );
    }
    assert_eq!(x.decisions().len(), 0);
    x.press(b"d");
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
}

#[test]
fn ui_011_redraw_with_nothing_shown_draws_nothing() {
    let x = det();
    x.gate.set_terminal(true);
    let t = Instant::now();
    x.gate.redraw();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(writes_after(&x, t), "");
    assert_eq!(x.opens(), 0);
}

#[test]
fn ui_011_the_attached_terminal_gets_the_same_guard_as_any_terminal() {
    // GATE-UI-006 on the attached terminal: a key right after the overlay is drawn is ignored.
    let x = det();
    x.gate.set_terminal(true);
    let h = x.net("k.example.com");
    x.until("drawn", |x| x.opens() == 1);
    x.press(b"o");
    std::thread::sleep(GUARD + Duration::from_millis(80));
    assert!(!h.is_finished());
    x.press(b"d");
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
}

// ---------------------------------------------------------------------------------------------
// GATE-MSG-007: a prompt timed while a dash was connected names the dash's setting

// @spec GATE-MSG-007
#[test]
fn msg_007_dash_timeout_names_the_dash_setting() {
    let x = td(GateConfig {
        prompt_timeout: Duration::from_secs(1),
        dash_timeout: Duration::from_secs(2),
        ..cfg()
    });
    let v = x.net("t.example.com").join().unwrap();
    assert_eq!(deny_reason(&v), "timeout");
    assert_eq!(
        deny_body(&v),
        "muzzle: blocked: t.example.com:443 isn't in network.allow, and nobody answered muzzle's approval prompt within 2 s; run it again and answer the prompt, or add \"t.example.com\" to network.allow in muzzle.toml\n"
    );
}

// Without a dash, the same session's prompt names [gating] prompt_timeout and its seconds.
// @spec GATE-MSG-007
#[test]
fn msg_007_terminal_timeout_names_the_gating_setting() {
    let x = t_with(GateConfig {
        prompt_timeout: Duration::from_secs(1),
        dash_timeout: Duration::from_secs(2),
        ..cfg()
    });
    let v = x.del("/x").join().unwrap();
    assert_eq!(deny_reason(&v), "timeout");
    let body = deny_body(&v);
    assert!(
        body.contains("within 1 s; run it again and answer the prompt, or raise [gating] prompt_timeout in your user config"),
        "{body}"
    );
}
