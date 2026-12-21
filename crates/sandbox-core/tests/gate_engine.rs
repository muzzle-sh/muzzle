//! GATE: network-access and request decisions, prompt interaction, queueing, limits, and the
//! degraded state. Prompts are driven through a fake overlay.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sandbox_core::audit::{Event, EventType};
use sandbox_core::gate::engine::{
    Cancel, Gate, GateConfig, GateHooks, Grant, NetDescriptor, Overlay, PersistRefusal, QUEUE_CAP,
    Verdict,
};
use sandbox_core::gate::{Action, Class, Facts, GateRule, Match};
use sandbox_core::http::Request;
use sandbox_core::policy::{DomainPattern, LayerKind};

// ---------------------------------------------------------------------------------------------
// Fakes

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
    /// The agent isn't on the alternate screen.
    line_mode: std::sync::atomic::AtomicBool,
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
        !self.line_mode.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Hooks {
    events: Mutex<Vec<Event>>,
    persisted: Mutex<Vec<(String, u16)>>,
    refuse: Mutex<Option<PersistRefusal>>,
}

impl GateHooks for Hooks {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn persist_allow(&self, host: &str, port: u16) -> Result<(), PersistRefusal> {
        if let Some(r) = self.refuse.lock().unwrap().clone() {
            return Err(r);
        }
        self.persisted.lock().unwrap().push((host.into(), port));
        Ok(())
    }
}

struct T {
    gate: Arc<Gate>,
    fake: Arc<Fake>,
    keys: Sender<Vec<u8>>,
    hooks: Arc<Hooks>,
}

const GUARD: Duration = Duration::from_millis(150);

fn cfg() -> GateConfig {
    GateConfig {
        input_guard: GUARD,
        prompt_timeout: Duration::from_secs(5),
        ..GateConfig::default()
    }
}

fn t_with(rules: Vec<GateRule>, cfg: GateConfig) -> T {
    let (tx, rx) = channel();
    let fake = Arc::new(Fake {
        log: Mutex::new(vec![]),
        rx: Mutex::new(rx),
        line_mode: Default::default(),
    });
    let hooks = Arc::new(Hooks::default());
    let gate = Arc::new(Gate::new(rules, cfg, fake.clone(), hooks.clone()));
    T {
        gate,
        fake,
        keys: tx,
        hooks,
    }
}

fn t() -> T {
    t_with(test_rules(), cfg())
}

fn host(h: &str) -> DomainPattern {
    DomainPattern {
        host: h.into(),
        wildcard: false,
        port: None,
    }
}

fn rule(id: &str, h: &str, methods: &[&str], action: Action, layer: LayerKind) -> GateRule {
    GateRule {
        id: id.into(),
        matches: vec![Match {
            hosts: vec![host(h)],
            methods: methods.iter().map(|m| m.to_string()).collect(),
            path: None,
            graphql: None,
            git_push: None,
        }],
        class: Class::Destructive,
        action,
        reason: format!("reason for {id}"),
        layer,
    }
}

fn test_rules() -> Vec<GateRule> {
    vec![
        rule(
            "del",
            "api.example.com",
            &["DELETE"],
            Action::Prompt,
            LayerKind::Builtin,
        ),
        rule(
            "forbid",
            "api.example.com",
            &["PURGE"],
            Action::Deny,
            LayerKind::User,
        ),
        rule(
            "also-prompt",
            "api.example.com",
            &["PURGE"],
            Action::Prompt,
            LayerKind::Project,
        ),
    ]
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

impl T {
    /// Ask for network access on a thread.
    fn net(&self, h: &str) -> JoinHandle<Verdict> {
        self.net_c(h, Cancel::default())
    }
    fn net_c(&self, h: &str, c: Cancel) -> JoinHandle<Verdict> {
        let g = self.gate.clone();
        let d = nd(h);
        std::thread::spawn(move || g.network_access(&d, &c))
    }
    fn eval(&self, method: &str, path: &str) -> JoinHandle<Verdict> {
        let g = self.gate.clone();
        let r = Request::new(method, "api.example.com", 443, path);
        std::thread::spawn(move || g.evaluate(&r, &Facts::default(), &Cancel::default()))
    }
    /// Wait until `n` prompts have opened, then until the input guard has passed.
    fn shown(&self, n: usize) {
        let t0 = Instant::now();
        while self.opens() < n {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "prompt {n} never opened; log: {:?}",
                self.events()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(GUARD + Duration::from_millis(60));
    }
    fn opens(&self) -> usize {
        self.events().iter().filter(|e| **e == Ev::Open).count()
    }
    fn events(&self) -> Vec<Ev> {
        self.fake
            .log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, e)| e.clone())
            .collect()
    }
    fn text(&self) -> String {
        self.events()
            .iter()
            .filter_map(|e| {
                if let Ev::Write(s) = e {
                    Some(s.clone())
                } else {
                    None
                }
            })
            .collect()
    }
    /// Wait until the UI has written `needle`: drawing is asynchronous to the verdict.
    /// Wait until `f` holds (10 s at most: loaded CI runners are slow).
    fn until(&self, what: &str, f: impl Fn(&Self) -> bool) {
        let t0 = Instant::now();
        while !f(self) {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "never happened: {what}; log: {:?}",
                self.events()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn wait_text(&self, needle: &str) {
        let t0 = Instant::now();
        while !self.text().contains(needle) {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "never drawn: {needle:?}; screen: {}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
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
}

fn deny_reason(v: &Verdict) -> String {
    match v {
        Verdict::Deny { reason, .. } => reason.clone(),
        other => panic!("expected deny, got {other:?}"),
    }
}

fn no_prompt(t: &T) {
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(t.opens(), 0, "{:?}", t.events());
}

// ---------------------------------------------------------------------------------------------
// Network access

// @spec GATE-NET-001
#[test]
fn net_001_decision_rows() {
    // Row 7: prompt.
    let x = t();
    let h = x.net("new.example.com");
    x.shown(1);
    x.press(b"o");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));

    // Row 1 beats row 2 and the overlay.
    let x = t_with(
        vec![],
        GateConfig {
            unknown_deny: true,
            ..cfg()
        },
    );
    x.gate.set_degraded();
    assert_eq!(
        deny_reason(&x.net("a.example.com").join().unwrap()),
        "audit_degraded"
    );
    // Row 2.
    let x = t_with(
        vec![],
        GateConfig {
            unknown_deny: true,
            ..cfg()
        },
    );
    assert_eq!(
        deny_reason(&x.net("a.example.com").join().unwrap()),
        "not_allowlisted"
    );
    // A notice may be drawn (GATE-NET-003), never a prompt.
    std::thread::sleep(Duration::from_millis(50));
    assert!(!x.text().contains("allow once"), "{}", x.text());
    // Row 4.
    let x = t_with(
        vec![],
        GateConfig {
            interactive: false,
            ..cfg()
        },
    );
    assert_eq!(
        deny_reason(&x.net("a.example.com").join().unwrap()),
        "denied_noninteractive"
    );
    // Row 3 beats row 4? No: the overlay can only hold interactive approvals, so check it
    // interactively: approve for the session, then ask again without a prompt.
    let x = t();
    let h = x.net("s.example.com");
    x.shown(1);
    x.press(b"s");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Session)));
    assert_eq!(x.net("s.example.com").join().unwrap(), Verdict::Allow(None));
    assert_eq!(x.opens(), 1, "no second prompt");
}

// @spec GATE-NET-002
#[test]
fn net_002_session_grants_are_exact() {
    let x = t();
    let h = x.net("api.example.com");
    x.shown(1);
    x.press(b"s");
    h.join().unwrap();
    assert!(x.gate.approved("api.example.com", 443));
    assert!(!x.gate.approved("sub.api.example.com", 443));
    assert!(!x.gate.approved("example.com", 443));
    assert!(!x.gate.approved("api.example.com", 8443));
}

// ---------------------------------------------------------------------------------------------
// Choices

// @spec GATE-CH-001, EGR-DST-003
#[test]
fn ch_001_keys() {
    for (keys, want) in [
        (&b"o"[..], Some(Grant::Once)),
        (b"s", Some(Grant::Session)),
        (b"a\r", Some(Grant::Allowlist)),
    ] {
        let x = t();
        let h = x.net("k.example.com");
        x.shown(1);
        x.press(keys);
        assert_eq!(h.join().unwrap(), Verdict::Allow(want), "{keys:?}");
        // Only a permanent allowlisting counts as an exact allow entry (EGR-DST-003).
        assert_eq!(
            x.gate.allowlisted("k.example.com", 443),
            want == Some(Grant::Allowlist),
            "{keys:?}"
        );
    }
    for k in [&b"d"[..], b"\x1b", b"\x03", b"\x1a", b"\x04"] {
        let x = t();
        let h = x.net("k.example.com");
        x.shown(1);
        x.press(k);
        assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled", "{k:?}");
        assert!(
            x.decisions()
                .iter()
                .any(|d| d["outcome"] == "user_cancelled"),
            "{k:?}: {:?}",
            x.decisions()
        );
    }
}

// @spec GATE-CH-002, GATE-CH-004
#[test]
fn ch_002_004_always_allow_needs_enter_and_persists() {
    let x = t();
    let h = x.net("p.example.com");
    x.shown(1);
    x.press(b"a");
    x.wait_text("press Enter to always allow p.example.com");
    x.press(b"x");
    std::thread::sleep(Duration::from_millis(50));
    x.press(b"o");
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Once)),
        "any other key goes back"
    );
    assert!(x.hooks.persisted.lock().unwrap().is_empty());

    let x = t();
    let d = NetDescriptor {
        port: 8443,
        ..nd("p.example.com")
    };
    let g = x.gate.clone();
    let h = std::thread::spawn(move || g.network_access(&d, &Cancel::default()));
    x.shown(1);
    x.press(b"a");
    std::thread::sleep(Duration::from_millis(30));
    x.press(b"\r");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Allowlist)));
    assert_eq!(
        *x.hooks.persisted.lock().unwrap(),
        [("p.example.com".to_string(), 8443)]
    );

    // Refused: approve once, and a second overlay with the reason and diff.
    let x = t();
    *x.hooks.refuse.lock().unwrap() = Some(PersistRefusal {
        reason: "muzzle.toml changed since it was trusted".into(),
        diff: "+allow = [\"evil\"]".into(),
    });
    let h = x.net("p.example.com");
    x.shown(1);
    x.press(b"a");
    std::thread::sleep(Duration::from_millis(30));
    x.press(b"\r");
    // The second overlay waits for acknowledgement.
    x.shown(2);
    x.press(b"\r");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    let text = x.text();
    assert!(
        text.contains("changed since it was trusted") && text.contains("+allow"),
        "{text}"
    );
}

// @spec GATE-CH-003
#[test]
fn ch_003_no_always_for_actions() {
    let x = t();
    let h = x.eval("DELETE", "/repos/1");
    x.shown(1);
    x.press(b"a");
    std::thread::sleep(Duration::from_millis(50));
    assert!(!x.text().contains("press Enter to always allow"));
    x.press(b"d");
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
}

// @spec GATE-CH-005, GATE-RULE-007
#[test]
fn ch_005_rule_007_approvals_lift_prompts_not_denies() {
    let x = t();
    let h = x.eval("DELETE", "/repos/1");
    x.shown(1);
    x.press(b"o");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
    let h = x.eval("DELETE", "/repos/1");
    x.shown(2);
    x.press(b"s");
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Session)),
        "once covered only that request"
    );
    assert_eq!(
        x.eval("DELETE", "/repos/1").join().unwrap(),
        Verdict::Allow(None),
        "session key on the overlay"
    );
    let h = x.eval("DELETE", "/repos/2");
    x.shown(3);
    x.press(b"d");
    assert_eq!(
        deny_reason(&h.join().unwrap()),
        "user_cancelled",
        "a different concrete path is a different key"
    );
    // PURGE matches a deny and a prompt rule: deny, and nothing lifts it.
    assert_eq!(
        deny_reason(&x.eval("PURGE", "/repos/1").join().unwrap()),
        "gate_denied:forbid"
    );
}

// @spec GATE-CH-006
#[test]
fn ch_006_timeout() {
    let x = t_with(
        vec![],
        GateConfig {
            prompt_timeout: Duration::from_millis(400),
            ..cfg()
        },
    );
    let t0 = Instant::now();
    assert_eq!(
        deny_reason(&x.net("slow.example.com").join().unwrap()),
        "timeout"
    );
    assert!(t0.elapsed() >= Duration::from_millis(400));
    assert_eq!(
        GateConfig::default().prompt_timeout,
        Duration::from_secs(60)
    );
}

// @spec GATE-CH-007
#[test]
fn ch_007_request_waits() {
    let x = t();
    let t0 = Instant::now();
    let h = x.net("w.example.com");
    x.shown(1);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!h.is_finished(), "held without a response");
    x.press(b"o");
    h.join().unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(300));
}

// ---------------------------------------------------------------------------------------------
// Request decisions

// @spec GATE-RULE-008
#[test]
fn rule_008_auto_deny_before_prompting() {
    let x = t_with(
        test_rules(),
        GateConfig {
            interactive: false,
            ..cfg()
        },
    );
    assert_eq!(
        deny_reason(&x.eval("DELETE", "/r").join().unwrap()),
        "denied_noninteractive"
    );
    let x = t();
    x.gate.set_degraded();
    assert_eq!(
        deny_reason(&x.eval("DELETE", "/r").join().unwrap()),
        "audit_degraded"
    );
    no_prompt(&x);
}

// @spec GATE-RULE-009
#[test]
fn rule_009_deny_reason() {
    let x = t();
    let v = x.eval("PURGE", "/x").join().unwrap();
    assert_eq!(deny_reason(&v), "gate_denied:forbid");
    no_prompt(&x);
    assert_eq!(
        x.eval("GET", "/x").join().unwrap(),
        Verdict::Allow(None),
        "no rule matched"
    );
}

// @spec GATE-RULE-010
#[test]
fn rule_010_decisions_recorded() {
    let x = t();
    x.eval("PURGE", "/x").join().unwrap();
    let h = x.eval("DELETE", "/y");
    x.shown(1);
    std::thread::sleep(Duration::from_millis(100));
    x.press(b"o");
    h.join().unwrap();
    let h = x.net("n.example.com");
    x.shown(2);
    x.press(b"d");
    h.join().unwrap();
    let d = x.decisions();
    assert_eq!(d.len(), 3, "{d:?}");
    let purge = &d[0];
    let rules = format!("{}", purge["rules"]);
    assert!(
        rules.contains("forbid") && rules.contains("also-prompt"),
        "every matched rule: {rules}"
    );
    assert!(
        rules.contains("user") && rules.contains("project"),
        "with provenance: {rules}"
    );
    assert_eq!(purge["class"], "destructive");
    assert!(purge["outcome"].as_str().unwrap().contains("deny"));
    let del = &d[1];
    assert!(
        del["wait_ms"].as_u64().unwrap() >= 100,
        "wait time: {del:?}"
    );
    assert!(del["outcome"].as_str().unwrap().contains("approve_once"));
    assert_eq!(d[2]["host"], "n.example.com");
}

// @spec GATE-FAIL-001
#[test]
fn fail_001_degraded_denies_even_allows() {
    let x = t();
    x.gate.set_degraded();
    assert_eq!(
        deny_reason(&x.eval("GET", "/no-rule").join().unwrap()),
        "audit_degraded"
    );
    assert_eq!(
        deny_reason(&x.net("q.example.com").join().unwrap()),
        "audit_degraded"
    );
    no_prompt(&x);
}

// ---------------------------------------------------------------------------------------------
// Presentation through the overlay

// @spec GATE-UI-001, GATE-UI-007
// A line-mode agent's output is scrolled up, not drawn over; full-screen agents are left alone.
// @spec GATE-UI-009
#[test]
fn ui_009_make_room_in_line_mode() {
    let x = t();
    x.fake
        .line_mode
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let h = x.net("o.example.com");
    x.shown(1);
    x.press(b"o");
    h.join().unwrap();
    let ev = x.events();
    let Ev::Write(first) = &ev[1] else {
        panic!("{ev:?}")
    };
    let rows = 1 + first.matches("\x1b[1B\r").count();
    let room = format!("{}\x1b[{rows}A", "\x1bD".repeat(rows));
    let pre = String::from_utf8(sandbox_core::gate::ui::preamble()).unwrap();
    assert!(
        first.starts_with(&format!("{room}{pre}")),
        "room for {rows} rows, then the preamble: {first:?}"
    );

    let x = t();
    let h = x.net("o.example.com");
    x.shown(1);
    x.press(b"o");
    h.join().unwrap();
    let Ev::Write(first) = &x.events()[1] else {
        panic!()
    };
    assert!(first.starts_with(&pre), "full screen: no scrolling");
}

#[test]
fn ui_001_007_open_and_close_order() {
    let x = t();
    let h = x.net("o.example.com");
    x.shown(1);
    x.press(b"o");
    h.join().unwrap();
    x.until("overlay closed", |x| x.events().contains(&Ev::Close));
    let ev = x.events();
    assert_eq!(ev[0], Ev::Open, "overlay first: {ev:?}");
    let Ev::Write(first) = &ev[1] else {
        panic!("{ev:?}")
    };
    assert!(
        first.starts_with(&String::from_utf8(sandbox_core::gate::ui::preamble()).unwrap()),
        "preamble before drawing"
    );
    assert!(x.text().contains("K7QF"), "sigil");
    let close = ev.iter().position(|e| *e == Ev::Close).expect("closed");
    let Ev::Write(clear) = &ev[close - 1] else {
        panic!("{ev:?}")
    };
    assert!(
        clear.contains("\x1b8"),
        "cursor restored before closing: {clear:?}"
    );
    assert_eq!(
        ev.last(),
        Some(&Ev::Nudge),
        "then the redraw nudge (GATE-UI-008)"
    );
}

// @spec GATE-UI-006
#[test]
fn ui_006_input_guard() {
    let x = t();
    let h = x.net("g.example.com");
    while x.opens() < 1 {
        std::thread::sleep(Duration::from_millis(2));
    }
    x.press(b"o");
    std::thread::sleep(GUARD + Duration::from_millis(60));
    assert!(!h.is_finished(), "typed during the guard: discarded");
    x.press(b"\x1b[200~o\x1b[201~");
    std::thread::sleep(Duration::from_millis(50));
    assert!(!h.is_finished(), "pasted: discarded");
    x.press(b"d");
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
    assert_eq!(
        GateConfig::default().input_guard,
        Duration::from_millis(400)
    );
}

// @spec GATE-UI-008
#[test]
fn ui_008_nudge_resizes_and_signals() {
    let mut m = 0;
    let mut s = 0;
    let ws = libc::winsize {
        ws_row: 40,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &ws as *const _ as *mut _,
            )
        },
        0
    );
    let seen = Mutex::new(vec![]);
    let t0 = Instant::now();
    sandbox_core::gate::ui::nudge(m, &|| {
        let mut w = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe { libc::ioctl(s, libc::TIOCGWINSZ, &mut w) };
        seen.lock()
            .unwrap()
            .push((t0.elapsed(), w.ws_col, w.ws_row));
    })
    .unwrap();
    let v = seen.into_inner().unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].1, v[0].2), (99, 40));
    assert_eq!((v[1].1, v[1].2), (100, 40));
    assert!(v[1].0 - v[0].0 >= Duration::from_millis(50));
    unsafe {
        libc::close(m);
        libc::close(s);
    }
}

// ---------------------------------------------------------------------------------------------
// Queue and lifecycle

// @spec GATE-Q-001, GATE-Q-002
#[test]
fn q_001_002_one_at_a_time_and_dedup() {
    let x = t();
    let a1 = x.net("a.example.com");
    x.shown(1);
    let a2 = x.net("a.example.com");
    let b = x.net("b.example.com");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.opens(), 1, "one prompt at a time");
    x.press(b"s");
    assert_eq!(a1.join().unwrap(), Verdict::Allow(Some(Grant::Session)));
    assert_eq!(
        a2.join().unwrap(),
        Verdict::Allow(Some(Grant::Session)),
        "same key shares the decision"
    );
    x.shown(2);
    x.press(b"d");
    assert_eq!(deny_reason(&b.join().unwrap()), "user_cancelled");
    assert_eq!(x.opens(), 2);
    let ev = x.events();
    let opens: Vec<usize> = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| **e == Ev::Open)
        .map(|(i, _)| i)
        .collect();
    assert!(
        ev[opens[0]..opens[1]].contains(&Ev::Close),
        "the first closed before the second opened"
    );
}

// @spec GATE-Q-003
#[test]
fn q_003_cancelled_waiters() {
    let x = t();
    let shown = Cancel::default();
    let a = x.net_c("a.example.com", shown.clone());
    x.shown(1);
    let c = Cancel::default();
    let b = x.net_c("b.example.com", c.clone());
    // Cancelled whether or not b has reached the queue yet, and however late its waiter polls:
    // the worker must not show it either way.
    c.0.store(true, Ordering::SeqCst);
    shown.0.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.opens(), 1);
    x.press(b"s");
    a.join().unwrap();
    let _ = b.join().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(x.opens(), 1, "the cancelled queued prompt was removed");
    assert!(
        x.gate.approved("a.example.com", 443),
        "a shown prompt stays until decided, and its decision counts"
    );
    assert!(
        x.decisions()
            .iter()
            .any(|d| d["host"] == "b.example.com" && d["outcome"] == "cancelled"),
        "{:?}",
        x.decisions()
    );
}

// @spec GATE-Q-004, GATE-Q-005
#[test]
fn q_004_005_degraded_and_shutdown_resolve_everything() {
    for (reason, act) in [("audit_degraded", 0), ("shutdown", 1)] {
        let x = t();
        let a = x.net("a.example.com");
        x.shown(1);
        let b = x.net("b.example.com");
        std::thread::sleep(Duration::from_millis(50));
        if act == 0 {
            x.gate.set_degraded();
        } else {
            x.gate.shutdown();
        }
        assert_eq!(deny_reason(&a.join().unwrap()), reason);
        assert_eq!(deny_reason(&b.join().unwrap()), reason);
        x.until("overlay closed", |x| x.events().contains(&Ev::Close));
        assert_eq!(
            x.events().iter().filter(|e| **e == Ev::Close).count(),
            1,
            "overlay closed"
        );
    }
}

// @spec GATE-Q-006
#[test]
fn q_006_suspend_and_resume() {
    let x = t_with(
        vec![],
        GateConfig {
            prompt_timeout: Duration::from_millis(800),
            ..cfg()
        },
    );
    let h = x.net("z.example.com");
    x.shown(1);
    x.gate.suspend();
    std::thread::sleep(Duration::from_millis(1000));
    assert!(!h.is_finished(), "no timeout while suspended");
    assert!(x.events().contains(&Ev::Close));
    x.gate.resume();
    while x.opens() < 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    x.press(b"o");
    std::thread::sleep(Duration::from_millis(50));
    assert!(!h.is_finished(), "fresh input guard");
    std::thread::sleep(GUARD + Duration::from_millis(10));
    x.press(b"o");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Once)));
}

// @spec GATE-Q-007
#[test]
fn q_007_repeat_denials() {
    let x = t();
    for i in 1..=2 {
        let h = x.net("r.example.com");
        x.shown(i);
        x.press(b"d");
        h.join().unwrap();
    }
    assert_eq!(
        deny_reason(&x.net("r.example.com").join().unwrap()),
        "auto_denied_repeat"
    );
    assert_eq!(x.opens(), 2);
}

// @spec GATE-Q-008, GATE-Q-009
#[test]
fn q_008_009_flood_guard_and_override() {
    let x = t();
    for i in 1..=11 {
        let h = x.net(&format!("f{i}.example.com"));
        x.shown(i);
        x.press(b"o");
        h.join().unwrap();
    }
    let v = x.net("f12.example.com").join().unwrap();
    assert_eq!(deny_reason(&v), "auto_denied_flood");
    x.wait_text("too many requests needing approval");
    x.wait_text("[k] keep prompting");
    // Override with k (after the guard).
    std::thread::sleep(GUARD + Duration::from_millis(60));
    x.press(b"k");
    x.until("flood override recorded", |x| {
        x.decisions()
            .iter()
            .any(|d| d["outcome"] == "flood_override")
    });
    let opens = x.opens();
    let h = x.net("f13.example.com");
    x.shown(opens + 1);
    x.press(b"o");
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Once)),
        "prompting again"
    );

    // Deduplicated and auto-denied requests don't count.
    let x = t();
    for i in 1..=10 {
        let h = x.net(&format!("g{i}.example.com"));
        x.shown(i);
        let dup = x.net(&format!("g{i}.example.com"));
        // Let the duplicate attach while the prompt is still pending.
        std::thread::sleep(Duration::from_millis(50));
        x.press(b"o");
        h.join().unwrap();
        dup.join().unwrap();
    }
    let h = x.net("g11.example.com");
    x.shown(11);
    x.press(b"o");
    assert_eq!(
        h.join().unwrap(),
        Verdict::Allow(Some(Grant::Once)),
        "the 11th shown prompt still prompts"
    );
}

// @spec GATE-Q-010
#[test]
fn q_010_queue_cap() {
    let x = t();
    let first = x.net("q0.example.com");
    x.shown(1);
    let queued: Vec<_> = (1..=QUEUE_CAP)
        .map(|i| x.net(&format!("q{i}.example.com")))
        .collect();
    x.until("queue full", |x| x.gate.queued() == QUEUE_CAP);
    assert_eq!(
        deny_reason(&x.net("over.example.com").join().unwrap()),
        "prompt_queue_full"
    );
    x.gate.shutdown();
    first.join().unwrap();
    for q in queued {
        q.join().unwrap();
    }
    assert_eq!(QUEUE_CAP, 32);
}

// @spec GATE-Q-011
#[test]
fn q_011_noninteractive_bodies() {
    let x = t_with(
        test_rules(),
        GateConfig {
            interactive: false,
            ..cfg()
        },
    );
    let Verdict::Deny { reason, body } = x.net("ni.example.com").join().unwrap() else {
        panic!()
    };
    assert_eq!(reason, "denied_noninteractive");
    assert!(
        body.contains("ni.example.com") && body.contains("network.allow"),
        "{body}"
    );
    let Verdict::Deny { body, .. } = x.eval("DELETE", "/x").join().unwrap() else {
        panic!()
    };
    assert!(body.contains("del"), "names the rule: {body}");
}

fn pkt(s: &str) -> Vec<u8> {
    format!("{:04x}{s}", s.len() + 4).into_bytes()
}

fn push_req(path: &str, refname: &str) -> Request {
    let mut r = Request::new("POST", "github.com", 443, path);
    let mut body = pkt(&format!(
        "{} {} {refname}\0report-status\n",
        "1".repeat(40),
        "2".repeat(40)
    ));
    body.extend_from_slice(b"0000");
    r.body_prefix = Some(sandbox_core::http::BodyPrefix {
        bytes: body,
        complete: true,
        undecodable: false,
    });
    r
}

// @spec GATE-PUSH-012
#[test]
fn push_012_session_approval_covers_the_repository() {
    let foreign = GateRule {
        id: "git-push-foreign-repo".into(),
        matches: vec![Match {
            hosts: vec![host("github.com")],
            methods: vec![],
            path: None,
            graphql: None,
            git_push: Some(sandbox_core::gate::PushKind::ForeignRepo),
        }],
        class: Class::Write,
        action: Action::Prompt,
        reason: "Pushing to a repository that isn't one of this project's remotes".into(),
        layer: LayerKind::Builtin,
    };
    let x = t_with(vec![foreign], cfg());
    let facts = Facts {
        graphql: None,
        push: vec![sandbox_core::gate::PushKind::ForeignRepo],
        ..Facts::default()
    };
    let run = |r: Request| {
        let g = x.gate.clone();
        let f = facts.clone();
        std::thread::spawn(move || g.evaluate(&r, &f, &Cancel::default()))
    };
    let h = run(push_req("/me/side.git/git-receive-pack", "refs/heads/a"));
    x.shown(1);
    x.press(b"s");
    assert_eq!(h.join().unwrap(), Verdict::Allow(Some(Grant::Session)));
    // Another branch, and the URL without `.git` and in another case: same repository.
    assert_eq!(
        run(push_req("/Me/side/git-receive-pack", "refs/heads/b"))
            .join()
            .unwrap(),
        Verdict::Allow(None)
    );
    // A different repository asks again.
    let h = run(push_req("/me/other.git/git-receive-pack", "refs/heads/a"));
    x.shown(2);
    x.press(b"d");
    assert_eq!(deny_reason(&h.join().unwrap()), "user_cancelled");
}

// @spec GATE-NET-003
#[test]
fn net_003_unknown_host_denied_at_once_with_a_notice() {
    let x = t_with(
        vec![],
        GateConfig {
            unknown_deny: true,
            toast: Duration::from_millis(300),
            ..cfg()
        },
    );
    let t0 = Instant::now();
    let v = x.net("httpbin.org").join().unwrap();
    assert!(
        t0.elapsed() < Duration::from_millis(250),
        "no wait for the developer"
    );
    let Verdict::Deny { reason, body } = &v else {
        panic!("{v:?}")
    };
    assert_eq!(reason, "not_allowlisted");
    for want in [
        "httpbin.org",
        "network.allow",
        "network.unknown = \"prompt\"",
    ] {
        assert!(body.contains(want), "{want}: {body}");
    }
    // One notice for the host, drawn and taken down without input.
    x.shown(1);
    let t1 = Instant::now();
    while !x.events().contains(&Ev::Close) {
        assert!(t1.elapsed() < Duration::from_secs(3), "{:?}", x.events());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(x.text().contains("denied httpbin.org"), "{}", x.text());
    // The same host again: denied, no second notice. Another host: its own notice.
    deny_reason(&x.net("httpbin.org").join().unwrap());
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(x.opens(), 1);
    deny_reason(&x.net("example.org").join().unwrap());
    x.shown(2);

    // Unattended: no notice at all.
    let y = t_with(
        vec![],
        GateConfig {
            unknown_deny: true,
            interactive: false,
            toast: Duration::from_millis(300),
            ..cfg()
        },
    );
    assert_eq!(
        deny_reason(&y.net("httpbin.org").join().unwrap()),
        "not_allowlisted"
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(y.opens(), 0);
}

// ---------------------------------------------------------------------------------------------
// Agent-visible refusal text

// @spec GATE-MSG-001
#[test]
fn msg_001_bodies_carry_no_bare_codes() {
    let mut out: Vec<Verdict> = vec![];
    let ni = GateConfig {
        interactive: false,
        ..cfg()
    };
    let x = t_with(test_rules(), ni);
    out.push(x.net("ni.example.com").join().unwrap());
    out.push(x.eval("DELETE", "/x").join().unwrap());
    let x = t_with(
        vec![],
        GateConfig {
            unknown_deny: true,
            ..cfg()
        },
    );
    out.push(x.net("u.example.com").join().unwrap());
    let x = t_with(test_rules(), cfg());
    out.push(x.eval("PURGE", "/x").join().unwrap());
    for i in 1..=2 {
        let h = x.net("r.example.com");
        x.shown(i);
        x.press(b"d");
        out.push(h.join().unwrap());
    }
    out.push(x.net("r.example.com").join().unwrap());
    let x = t_with(
        vec![],
        GateConfig {
            prompt_timeout: Duration::from_millis(200),
            ..cfg()
        },
    );
    out.push(x.net("slow.example.com").join().unwrap());
    let x = t();
    x.gate.set_degraded();
    out.push(x.net("d.example.com").join().unwrap());
    let x = t();
    x.gate.shutdown();
    out.push(x.net("s.example.com").join().unwrap());

    let mut seen = std::collections::BTreeSet::new();
    for v in out {
        let Verdict::Deny { reason, body } = v else {
            panic!("expected a deny, got {v:?}")
        };
        let code = reason.split(':').next().unwrap().to_string();
        assert!(
            !body.contains(&code),
            "{reason}: body names the code: {body}"
        );
        assert!(
            body.starts_with("muzzle: ") && body.ends_with('\n'),
            "{reason}: {body}"
        );
        seen.insert(code);
    }
    for c in [
        "denied_noninteractive",
        "not_allowlisted",
        "gate_denied",
        "user_cancelled",
        "auto_denied_repeat",
        "timeout",
        "audit_degraded",
        "shutdown",
    ] {
        assert!(seen.contains(c), "covered {c}: {seen:?}");
    }
}

// @spec GATE-MSG-001
#[test]
fn msg_001_plain_reasons() {
    use sandbox_core::gate::plain_reason as p;
    assert_eq!(
        p("denied_noninteractive"),
        "nobody at the terminal to approve"
    );
    assert_eq!(p("user_cancelled"), "the developer said no");
    assert_eq!(p("timeout"), "nobody answered the approval prompt in time");
    assert_eq!(
        p("gate_denied:git-push-protected-rewrite"),
        "rule git-push-protected-rewrite refuses it"
    );
    for c in [
        "auto_denied_repeat",
        "auto_denied_flood",
        "prompt_queue_full",
        "shutdown",
        "audit_degraded",
        "not_allowlisted",
        "credential_unavailable",
        "something_new",
    ] {
        let s = p(c);
        assert!(!s.is_empty() && !s.contains('_'), "{c}: {s}");
    }
}
