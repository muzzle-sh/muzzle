//! The single audit writer thread, flood control and failure semantics (AUD-WR, AUD-FLOOD,
//! AUD-FAIL).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::{Receiver, RecvTimeoutError, SendTimeoutError, Sender, bounded};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::events::{AbortReason, session_abort};
use super::jcs::canonicalize;
use super::local::LocalFileSink;
use super::scrub::Scrubber;
use super::store::{IndexEntry, append_index, check_sessions_dir};
use super::{AuditError, AuditSink, Event, EventType, SCHEMA_VERSION, SealedRecord, time};

/// Longest audit string field after scrubbing (AUD-REC-008).
pub const FIELD_CAP: usize = 4096;

/// A fresh random 32-byte session nonce from the OS CSPRNG (AUD-REC-006).
// @spec AUD-REC-006
pub fn new_nonce() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the OS random source is available");
    b
}

/// A message the writer hands to the CLI for display (AUD-FAIL-005, CLI-OUT-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub text: String,
}

/// Writer settings. [`WriterConfig::new`] gives the spec defaults; tests shorten the timers.
pub struct WriterConfig {
    pub session_id: String,
    /// `<state dir>/sessions`: the writer always adds the required [`super::LocalFileSink`] here
    /// (AUD-SINK-002) and appends the index entry on seal (AUD-ANCHOR-002).
    pub sessions_dir: PathBuf,
    pub start_wall: SystemTime,
    /// 32-byte random session nonce: record 0's `prev` (AUD-REC-006).
    pub nonce: [u8; 32],
    /// Bounded queue size (AUD-WR-002): 4096.
    pub queue_capacity: usize,
    /// Producer enqueue wait (AUD-WR-002): 250 ms.
    pub enqueue_timeout: Duration,
    /// Required-sink watchdog (AUD-WR-007): 2 s.
    pub watchdog: Duration,
    /// Coalescing window (AUD-FLOOD-001): 1 s.
    pub coalesce_window: Duration,
    /// Per-session size cap (AUD-FLOOD-002): 100 MiB.
    pub cap_bytes: u64,
    pub on_notice: Arc<dyn Fn(Notice) + Send + Sync>,
}

impl WriterConfig {
    // @spec AUD-WR-002, AUD-WR-007, AUD-FLOOD-001, AUD-FLOOD-002
    pub fn new(
        session_id: String,
        sessions_dir: PathBuf,
        start_wall: SystemTime,
        nonce: [u8; 32],
    ) -> WriterConfig {
        WriterConfig {
            session_id,
            sessions_dir,
            start_wall,
            nonce,
            queue_capacity: 4096,
            enqueue_timeout: Duration::from_millis(250),
            watchdog: Duration::from_secs(2),
            coalesce_window: Duration::from_secs(1),
            cap_bytes: 100 * 1024 * 1024,
            on_notice: Arc::new(|n: Notice| eprintln!("{}", n.text)),
        }
    }
}

/// Why a send failed: the session is (now) degraded and the producer must deny its action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Degraded;

enum Msg {
    Event(Event),
    Secret(String, Vec<u8>),
    Name(String, String),
    Seal(Event, Sender<SealOutcome>),
}

#[derive(Default)]
struct Shared {
    degraded: AtomicBool,
    enqueue_timeouts: AtomicU64,
}

/// The producer side. Cheap to clone.
#[derive(Clone)]
pub struct AuditHandle {
    tx: Sender<Msg>,
    shared: Arc<Shared>,
    timeout: Duration,
}

impl AuditHandle {
    /// Enqueue an event, waiting at most `enqueue_timeout` (AUD-WR-002, AUD-WR-003). While the
    /// session is degraded the event is still recorded where possible, but the send reports
    /// [`Degraded`] so the producer denies its action (AUD-FAIL-003).
    // @spec AUD-WR-002, AUD-WR-003
    pub fn send(&self, ev: Event) -> Result<(), Degraded> {
        match self.tx.send_timeout(Msg::Event(ev), self.timeout) {
            Ok(()) => {}
            Err(SendTimeoutError::Timeout(_)) => {
                self.shared.enqueue_timeouts.fetch_add(1, Ordering::SeqCst);
                self.shared.degraded.store(true, Ordering::SeqCst);
                return Err(Degraded);
            }
            Err(SendTimeoutError::Disconnected(_)) => return Err(Degraded),
        }
        if self.is_degraded() {
            Err(Degraded)
        } else {
            Ok(())
        }
    }

    /// Register a credential value with the scrubber (AUD-SCRUB-003). It travels through the
    /// same queue as events, so it applies to every event sent after it.
    // @spec AUD-SCRUB-003
    pub fn register_secret(&self, name: &str, value: &[u8]) {
        let _ = self.tx.send(Msg::Secret(name.to_string(), value.to_vec()));
    }

    /// The session's current name and description, for its index entry (DASH-NAME-005).
    // @spec DASH-NAME-005
    pub fn set_name(&self, name: &str, desc: &str) {
        let _ = self.tx.send(Msg::Name(name.to_string(), desc.to_string()));
    }

    /// Whether the session is degraded (AUD-FAIL-002). Never reverts to false.
    pub fn is_degraded(&self) -> bool {
        self.shared.degraded.load(Ordering::SeqCst)
    }
}

/// How the session's seal went (AUD-ANCHOR-002 status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealStatus {
    Sealed,
    Aborted,
    SealFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealOutcome {
    pub status: SealStatus,
    pub final_hash: [u8; 32],
    /// The one-line anchor printed to stderr (AUD-ANCHOR-001), if sealed.
    pub anchor_line: Option<String>,
}

/// The running writer thread.
pub struct AuditWriter {
    tx: Sender<Msg>,
    thread: Option<JoinHandle<()>>,
    watchdog: Option<(Arc<Watch>, JoinHandle<()>)>,
}

/// The in-flight sink call the watchdog observes (AUD-WR-007).
#[derive(Default)]
struct Watch {
    busy: Mutex<Option<Instant>>,
    fired: AtomicBool,
    stop: AtomicBool,
    /// The watchdog thread, unparked when a call starts so it sleeps only while idle.
    thread: Mutex<Option<thread::Thread>>,
}

struct Slot {
    sink: Box<dyn AuditSink>,
    live: bool,
}

type Key = (EventType, String, String);

/// An open run of identical denials (AUD-FLOOD-001). Held as an event, not yet a record.
struct Run {
    key: Key,
    first: Event,
    count: u64,
    first_ev_ns: u64,
    last_ev_ns: u64,
    deadline: Instant,
}

type Counts = BTreeMap<String, BTreeMap<String, u64>>;

struct State {
    session_id: String,
    sessions_dir: PathBuf,
    start_wall: SystemTime,
    window: Duration,
    cap_bytes: u64,
    watchdog: Duration,
    on_notice: Arc<dyn Fn(Notice) + Send + Sync>,
    seq: u64,
    prev: [u8; 32],
    scrubber: Scrubber,
    sinks: Vec<Slot>,
    bytes: u64,
    capped: bool,
    counts: Counts,
    suppressed: Counts,
    run: Option<Run>,
    batch: Vec<SealedRecord>,
    watch: Arc<Watch>,
    shared: Arc<Shared>,
    timeouts_noted: u64,
    /// The session's name and description, for its index entry (DASH-NAME-005).
    name: String,
    desc: String,
}

fn decision(data: &Map<String, Value>) -> String {
    data.get("decision")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string()
}

fn bump(c: &mut Counts, ty: &str, decision: &str, n: u64) {
    *c.entry(ty.to_string())
        .or_default()
        .entry(decision.to_string())
        .or_default() += n;
}

fn counts_value(c: &Counts) -> Value {
    Value::Object(
        c.iter()
            .map(|(t, m)| {
                (
                    t.clone(),
                    Value::Object(
                        m.iter()
                            .map(|(d, n)| (d.clone(), Value::String(n.to_string())))
                            .collect(),
                    ),
                )
            })
            .collect(),
    )
}

/// Scrub every string, then cap it at 4 KiB on a character boundary (AUD-SCRUB-001,
/// AUD-REC-008).
fn clean(v: &mut Value, s: &Scrubber) {
    match v {
        Value::String(text) => {
            let scrubbed = s.scrub_str(text);
            *text = truncate(scrubbed);
        }
        Value::Array(a) => a.iter_mut().for_each(|x| clean(x, s)),
        Value::Object(m) => m.values_mut().for_each(|x| clean(x, s)),
        _ => {}
    }
}

// @spec AUD-REC-008
fn truncate(s: String) -> String {
    if s.len() <= FIELD_CAP {
        return s;
    }
    let mut cut = FIELD_CAP;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…[+{} bytes]", &s[..cut], s.len() - cut)
}

impl State {
    /// Build the next record without committing `seq` or the chain (AUD-REC-001 to AUD-REC-006).
    fn make(&self, ev: &Event) -> SealedRecord {
        let mut data = Value::Object(ev.data.clone());
        clean(&mut data, &self.scrubber);
        let mut rec = json!({
            "v": SCHEMA_VERSION,
            "seq": self.seq.to_string(),
            "ev_ns": ev.ev_ns.to_string(),
            "ts": time::format(self.start_wall + Duration::from_nanos(ev.ev_ns)),
            "type": ev.ty.as_str(),
            "data": data,
            "prev": hex::encode(self.prev),
        });
        let mut h = Sha256::new();
        h.update(self.prev);
        h.update(canonicalize(&rec).as_bytes());
        let hash: [u8; 32] = h.finalize().into();
        rec["hash"] = Value::String(hex::encode(hash));
        SealedRecord {
            seq: self.seq,
            ty: ev.ty.as_str().to_string(),
            line: canonicalize(&rec).into_bytes(),
            hash,
        }
    }

    fn commit(&mut self, r: SealedRecord) {
        self.seq += 1;
        self.prev = r.hash;
        self.bytes += r.line.len() as u64 + 1;
        self.batch.push(r);
    }

    /// Write a record, honoring the size cap (AUD-FLOOD-002). `as_counted` says what a
    /// suppressed record stands for in the suppressed counts.
    fn emit(&mut self, ev: Event, as_counted: Option<(&str, &str, u64)>) {
        let exempt = ev.ty.is_seal()
            || ev.ty == EventType::AuditDegraded
            || ev.ty == EventType::AuditCapReached;
        let suppress = |st: &mut State, ev: &Event| {
            let (t, d, n) = as_counted
                .map(|(t, d, n)| (t.to_string(), d.to_string(), n))
                .unwrap_or_else(|| (ev.ty.as_str().to_string(), decision(&ev.data), 1));
            bump(&mut st.suppressed, &t, &d, n);
        };
        if self.capped && !exempt {
            suppress(self, &ev);
            return;
        }
        let r = self.make(&ev);
        if !exempt && self.bytes + r.line.len() as u64 + 1 > self.cap_bytes {
            self.capped = true;
            let cap = Event {
                ev_ns: ev.ev_ns,
                ty: EventType::AuditCapReached,
                data: json!({"cap_bytes": self.cap_bytes.to_string()})
                    .as_object()
                    .unwrap()
                    .clone(),
            };
            let c = self.make(&cap);
            self.commit(c);
            suppress(self, &ev);
            return;
        }
        self.commit(r);
    }

    /// Close the open run (AUD-FLOOD-001, AUD-FLOOD-004).
    fn close_run(&mut self) {
        let Some(run) = self.run.take() else { return };
        if run.count == 1 {
            self.emit(run.first, None);
            return;
        }
        let (ty, dest, dec) = &run.key;
        let data = json!({
            "type": ty.as_str(), "dest": dest, "decision": dec, "count": run.count.to_string(),
            "first_ev_ns": run.first_ev_ns.to_string(), "last_ev_ns": run.last_ev_ns.to_string(),
        });
        let ev = Event {
            ev_ns: run.last_ev_ns,
            ty: EventType::AuditCoalesced,
            data: data.as_object().unwrap().clone(),
        };
        let (t, d) = (ty.as_str().to_string(), dec.clone());
        self.emit(ev, Some((&t, &d, run.count)));
    }

    // @spec AUD-FLOOD-001, AUD-EVT-004
    fn on_event(&mut self, ev: Event) {
        let dec = decision(&ev.data);
        bump(&mut self.counts, ev.ty.as_str(), &dec, 1);
        let dest = ev
            .data
            .get("dest")
            .or_else(|| ev.data.get("host"))
            .and_then(Value::as_str);
        let key = match dest {
            Some(d) if dec.starts_with("deny") && !self.capped => {
                Some((ev.ty, d.to_string(), dec.clone()))
            }
            _ => None,
        };
        if let Some(key) = key {
            let window = self.window.as_nanos() as u64;
            if let Some(run) = &mut self.run
                && run.key == key
                && ev.ev_ns.abs_diff(run.first_ev_ns) <= window
            {
                run.count += 1;
                run.last_ev_ns = ev.ev_ns;
                return;
            }
            self.close_run();
            self.run = Some(Run {
                key,
                first_ev_ns: ev.ev_ns,
                last_ev_ns: ev.ev_ns,
                first: ev,
                count: 1,
                deadline: Instant::now() + self.window,
            });
        } else {
            self.close_run();
            self.emit(ev, None);
        }
    }

    /// Run one sink call under the watchdog (AUD-WR-007).
    fn call(
        &mut self,
        i: usize,
        f: impl FnOnce(&mut dyn AuditSink) -> Result<(), AuditError>,
    ) -> Result<(), AuditError> {
        let required = self.sinks[i].sink.required();
        if required {
            *self.watch.busy.lock().unwrap() = Some(Instant::now());
            if let Some(t) = &*self.watch.thread.lock().unwrap() {
                t.unpark();
            }
        }
        let r = f(self.sinks[i].sink.as_mut());
        *self.watch.busy.lock().unwrap() = None;
        if required && self.watch.fired.swap(false, Ordering::SeqCst) {
            return Err(AuditError {
                message: format!("call took longer than {:?}", self.watchdog),
            });
        }
        r
    }

    fn notice(&self, text: String) {
        (self.on_notice)(Notice { text });
    }

    /// Disable a failed sink; degrade the session if it was required (AUD-FAIL-002,
    /// AUD-FAIL-005, AUD-FAIL-006). Returns the `audit.degraded` event for the other sinks.
    // @spec AUD-FAIL-002, AUD-FAIL-005, AUD-FAIL-006
    fn fail_sink(&mut self, i: usize, reason: &str, lost: usize) -> Event {
        self.sinks[i].live = false;
        let id = self.sinks[i].sink.id().to_string();
        let required = self.sinks[i].sink.required();
        if required {
            self.shared.degraded.store(true, Ordering::SeqCst);
            self.notice(format!(
                "muzzle: audit sink \"{id}\" failed ({reason}); {lost} queued audit records were not persisted to it. \
                 The session is degraded: new network connections, credential injection and gated actions are denied until it ends."
            ));
        } else {
            self.notice(format!("muzzle: optional audit sink \"{id}\" failed ({reason}) and was disabled; {lost} records were not persisted to it."));
        }
        let data = json!({"sink": id, "required": required, "reason": reason, "lost": lost.to_string(), "degraded": required});
        Event {
            ev_ns: 0,
            ty: EventType::AuditDegraded,
            data: data.as_object().unwrap().clone(),
        }
    }

    /// Hand every pending record to each live sink (AUD-WR-004), then report any failures to
    /// the sinks that remain.
    fn flush(&mut self) {
        while !self.batch.is_empty() {
            let batch = std::mem::take(&mut self.batch);
            let mut failures = Vec::new();
            for i in 0..self.sinks.len() {
                if !self.sinks[i].live {
                    continue;
                }
                if let Err(e) = self.call(i, |s| s.write(&batch)) {
                    failures.push((i, e.message, batch.len()));
                }
            }
            for (i, why, lost) in failures {
                let ev = self.fail_sink(i, &why, lost);
                self.emit(ev, None);
            }
        }
    }

    /// Record a producer enqueue timeout once (AUD-WR-003).
    fn check_timeouts(&mut self) {
        let n = self.shared.enqueue_timeouts.load(Ordering::SeqCst);
        if n > self.timeouts_noted {
            if self.timeouts_noted == 0 {
                self.notice(
                    "muzzle: the audit queue stayed full; the session is degraded: new network connections, credential injection and gated actions are denied until it ends.".into(),
                );
                let data = json!({"sink": "queue", "required": true, "reason": "enqueue_timeout", "degraded": true});
                self.close_run();
                self.emit(
                    Event {
                        ev_ns: 0,
                        ty: EventType::AuditDegraded,
                        data: data.as_object().unwrap().clone(),
                    },
                    None,
                );
            }
            self.timeouts_noted = n;
        }
    }

    fn handle(&mut self, m: Msg) -> Option<(Event, Sender<SealOutcome>)> {
        match m {
            Msg::Event(e) => self.on_event(e),
            Msg::Secret(n, v) => self.scrubber.add_secret(&n, &v),
            Msg::Name(n, d) => {
                self.name = n;
                self.desc = d;
            }
            Msg::Seal(e, reply) => return Some((e, reply)),
        }
        None
    }

    // @spec AUD-EVT-004, AUD-FLOOD-003, AUD-FAIL-007, AUD-ANCHOR-001, AUD-ANCHOR-002
    fn seal(&mut self, mut seal: Event) -> SealOutcome {
        self.close_run();
        self.check_timeouts();
        self.flush();
        if seal.ty == EventType::SessionEnd {
            seal.data
                .insert("counts".into(), counts_value(&self.counts));
            seal.data
                .insert("suppressed".into(), counts_value(&self.suppressed));
            seal.data
                .entry("duration_ns")
                .or_insert_with(|| Value::String(seal.ev_ns.to_string()));
        }
        let r = self.make(&seal);
        self.seq += 1;
        self.prev = r.hash;
        let mut failed = !self.sinks[0].live;
        for i in 0..self.sinks.len() {
            if !self.sinks[i].live {
                continue;
            }
            let id = self.sinks[i].sink.id().to_string();
            if let Err(e) = self.call(i, |s| s.close(&r)) {
                if self.sinks[i].sink.required() {
                    failed = true;
                }
                self.notice(format!(
                    "muzzle: failed to seal the audit log in sink \"{id}\": {}",
                    e.message
                ));
            }
        }
        if failed && self.sinks[0].live {
            // The local log itself sealed; the failure was in another required sink.
        } else if !self.sinks[0].live {
            self.notice(format!(
                "muzzle: the audit log for session {} could not be sealed",
                self.session_id
            ));
        }
        let status = if failed {
            SealStatus::SealFailed
        } else if seal.ty == EventType::SessionAbort {
            SealStatus::Aborted
        } else {
            SealStatus::Sealed
        };
        let entry = IndexEntry {
            session_id: self.session_id.clone(),
            start: self.start_wall,
            end: SystemTime::now(),
            status,
            final_hash: r.hash,
            name: self.name.clone(),
            desc: self.desc.clone(),
        };
        if let Err(e) = append_index(&self.sessions_dir, &entry) {
            self.notice(format!(
                "muzzle: could not record the session in the index: {}",
                e.message
            ));
        }
        let anchor_line = (status != SealStatus::SealFailed).then(|| {
            format!(
                "muzzle: session {} sealed {}",
                self.session_id,
                &hex::encode(r.hash)[..16]
            )
        });
        SealOutcome {
            status,
            final_hash: r.hash,
            anchor_line,
        }
    }

    fn run(mut self, rx: Receiver<Msg>) {
        const BATCH_WINDOW: Duration = Duration::from_millis(1);
        // Every message wakes the writer; the tick only bounds how late a producer's enqueue
        // timeout (AUD-WR-003) is recorded when no message follows it.
        const TICK: Duration = Duration::from_secs(1);
        loop {
            let wait = match &self.run {
                Some(r) => r
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .min(TICK),
                None => TICK,
            };
            let first = match rx.recv_timeout(wait) {
                Ok(m) => Some(m),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let mut sealing = None;
            let worked = first.is_some();
            if let Some(m) = first {
                // Take only what was queued at wakeup, so a fast producer still meets the
                // bounded queue (AUD-WR-002) and each wakeup's batch is finite (AUD-WR-004).
                let queued = rx.len();
                sealing = self.handle(m);
                for _ in 0..queued {
                    if sealing.is_some() {
                        break;
                    }
                    match rx.try_recv() {
                        Ok(m) => sealing = self.handle(m),
                        Err(_) => break,
                    }
                }
            }
            if self
                .run
                .as_ref()
                .is_some_and(|r| Instant::now() >= r.deadline)
            {
                self.close_run();
            }
            self.check_timeouts();
            self.flush();
            if let Some((ev, reply)) = sealing {
                let out = self.seal(ev);
                let _ = reply.send(out);
                return;
            }
            // Batching window: after work, collect for a moment without parking on the queue, so
            // producers in a burst enqueue without paying for a wake-up (AUD-PERF-001).
            // `seal()` unparks the writer, so the seal never waits out the window.
            if worked {
                thread::park_timeout(BATCH_WINDOW);
            }
        }
    }
}

impl AuditWriter {
    /// Open the local file sink, then each extra sink, with the header, and start the writer
    /// thread. A required sink that fails to open aborts: `session.abort` (`sink_open_failed`)
    /// goes to the sinks that opened (AUD-FAIL-001).
    // @spec AUD-WR-001, AUD-SINK-001, AUD-SINK-002, AUD-SINK-003, AUD-FAIL-001
    pub fn start(
        cfg: WriterConfig,
        extra_sinks: Vec<Box<dyn AuditSink>>,
        header: Event,
    ) -> Result<(AuditWriter, AuditHandle), AuditError> {
        check_sessions_dir(&cfg.sessions_dir)?;
        let mut sinks: Vec<Slot> = vec![Slot {
            sink: Box::new(LocalFileSink::new(&cfg.sessions_dir, &cfg.session_id)),
            live: true,
        }];
        sinks.extend(
            extra_sinks
                .into_iter()
                .map(|sink| Slot { sink, live: true }),
        );
        let shared = Arc::new(Shared::default());
        let watch = Arc::new(Watch::default());
        let mut st = State {
            session_id: cfg.session_id.clone(),
            sessions_dir: cfg.sessions_dir.clone(),
            start_wall: cfg.start_wall,
            window: cfg.coalesce_window,
            cap_bytes: cfg.cap_bytes,
            watchdog: cfg.watchdog,
            on_notice: cfg.on_notice.clone(),
            seq: 0,
            prev: cfg.nonce,
            scrubber: Scrubber::new(),
            sinks,
            bytes: 0,
            capped: false,
            counts: Counts::new(),
            suppressed: Counts::new(),
            run: None,
            batch: Vec::new(),
            watch: watch.clone(),
            shared: shared.clone(),
            timeouts_noted: 0,
            name: String::new(),
            desc: String::new(),
        };
        let head = st.make(&header);
        st.seq = 1;
        st.prev = head.hash;
        st.bytes = head.line.len() as u64 + 1;

        let mut open_failures = Vec::new();
        let mut abort: Option<String> = None;
        for i in 0..st.sinks.len() {
            if let Err(e) = st.sinks[i].sink.open(&head) {
                st.sinks[i].live = false;
                let id = st.sinks[i].sink.id().to_string();
                if st.sinks[i].sink.required() {
                    abort = Some(format!(
                        "required audit sink \"{id}\" failed to open: {}",
                        e.message
                    ));
                    break;
                }
                open_failures.push((i, e.message));
            }
        }
        if let Some(detail) = abort {
            let r = st.make(&session_abort(
                header.ev_ns,
                AbortReason::SinkOpenFailed,
                &detail,
            ));
            for slot in st.sinks.iter_mut().filter(|s| s.live) {
                let _ = slot.sink.close(&r);
            }
            if st.sinks[0].live || st.sinks.len() > 1 {
                let entry = IndexEntry {
                    session_id: st.session_id.clone(),
                    start: st.start_wall,
                    end: SystemTime::now(),
                    status: SealStatus::Aborted,
                    final_hash: r.hash,
                    name: String::new(),
                    desc: String::new(),
                };
                let _ = append_index(&st.sessions_dir, &entry);
            }
            return Err(AuditError {
                message: format!("sink_open_failed: {detail}"),
            });
        }
        for (i, why) in open_failures {
            st.sinks[i].live = true;
            let ev = st.fail_sink(i, &format!("open failed: {why}"), 0);
            st.emit(ev, None);
        }

        let (tx, rx) = bounded(cfg.queue_capacity.max(1));
        let wd = {
            let watch = watch.clone();
            let shared = shared.clone();
            let limit = cfg.watchdog;
            thread::Builder::new()
                .name("muzzle-audit-watchdog".into())
                .spawn(move || {
                    // Parked rather than asleep: a call starting unparks it, so it sleeps while no
                    // call runs and wakes once at a running call's limit; stopping unparks it too,
                    // so the seal never waits on it.
                    while !watch.stop.load(Ordering::SeqCst) {
                        let busy = *watch.busy.lock().unwrap();
                        match busy {
                            None => thread::park(),
                            Some(t) if t.elapsed() > limit => {
                                watch.fired.store(true, Ordering::SeqCst);
                                shared.degraded.store(true, Ordering::SeqCst);
                                thread::park();
                            }
                            Some(t) => thread::park_timeout(
                                limit.saturating_sub(t.elapsed()) + Duration::from_millis(1),
                            ),
                        }
                    }
                })
                .map_err(|e| AuditError {
                    message: e.to_string(),
                })?
        };
        *watch.thread.lock().unwrap() = Some(wd.thread().clone());
        let thread = thread::Builder::new()
            .name("muzzle-audit-writer".into())
            .spawn(move || st.run(rx))
            .map_err(|e| AuditError {
                message: e.to_string(),
            })?;
        let handle = AuditHandle {
            tx: tx.clone(),
            shared,
            timeout: cfg.enqueue_timeout,
        };
        Ok((
            AuditWriter {
                tx,
                thread: Some(thread),
                watchdog: Some((watch, wd)),
            },
            handle,
        ))
    }

    /// Drain the queue, write `seal` (a `session.end` or `session.abort`) and close the sinks.
    /// For `session.end`, the writer fills in record and suppressed counts (AUD-EVT-004,
    /// AUD-FLOOD-003).
    pub fn seal(mut self, seal: Event) -> SealOutcome {
        let (reply_tx, reply_rx) = bounded(1);
        let sent = self.tx.send(Msg::Seal(seal, reply_tx)).is_ok();
        // Cut short any batching window so session exit pays no extra wait.
        if let Some(t) = &self.thread {
            t.thread().unpark();
        }
        let out = if sent { reply_rx.recv().ok() } else { None };
        self.shutdown();
        out.unwrap_or(SealOutcome {
            status: SealStatus::SealFailed,
            final_hash: [0; 32],
            anchor_line: None,
        })
    }

    fn shutdown(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some((w, t)) = self.watchdog.take() {
            w.stop.store(true, Ordering::SeqCst);
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

impl Drop for AuditWriter {
    fn drop(&mut self) {
        if let Some((w, t)) = &self.watchdog {
            w.stop.store(true, Ordering::SeqCst);
            t.thread().unpark();
        }
    }
}
