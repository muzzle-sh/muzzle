//! `muzzle run`: the session, start to finish (CLI-RUN). Each component decides; this module
//! only orders them, passes values between them and renders what they report.

use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use egress::proxy::{Listen, Proxy, ProxyConfig, ProxyHooks};
use sandbox_core::audit::events::{self, AbortReason, Coverage, SessionStart};
use sandbox_core::audit::writer::{AuditHandle, SealStatus};
use sandbox_core::audit::{AuditWriter, Event, EventType, WriterConfig};
use sandbox_core::cred::broker::{Broker, BrokerHooks, GateSignal};
use sandbox_core::cred::source::{OsStore, ResolverHooks};
use sandbox_core::cred::{self, Credential};
use sandbox_core::gate::engine::{
    Cancel, Gate, GateConfig, GateHooks, NetDescriptor, Overlay, PersistRefusal, Verdict,
};
use sandbox_core::gate::guard::{Guard, GuardHooks, WatchMode};
use sandbox_core::gate::{self, Facts, GateRule};
use sandbox_core::http::{Request, Transport};
use sandbox_core::policy::domain::DomainPattern;
use sandbox_core::policy::persist::{PersistError, PolicyWriter, dir_id};
use sandbox_core::policy::trust::{ReviewRequest, Reviewer, TrustStore};
use sandbox_core::policy::{
    EnvSnapshot, LoadContext, Locations, Platform, ResolvedPolicy, Resolver, Unknown,
};
use sandbox_core::proc::exit::AgentOutcome;
use sandbox_core::proc::lifecycle::{self, ShutdownConfig, ShutdownHooks, Tracker};
use sandbox_core::proc::pty::{self, Relay, RelayEvent, TerminalGuard};
use sandbox_core::proc::signals::{self, SignalAction, SignalWaiter, Waker};
use sandbox_core::proc::spawn::{self, ChildStage, Command, SpawnError, SpawnOptions};
use sandbox_core::spec::SandboxSpec;

use crate::args::RunArgs;
use crate::output::{self, Notice, NoticeSink, Severity, StartupInfo, SummaryInput};
use crate::run::{Abort, SessionEnv, Wait};
use crate::{exit, hint, interactive, nest, seed, settings};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn mkdir_private(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
}

/// The process-wide audit clock (AUD-REC-004): `run` starts it together with `start_wall`.
fn now_ns(_t0: Instant) -> u64 {
    sandbox_core::audit::time::now_ns()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What the detection step found.
struct Detected {
    kernel: String,
    features: Vec<String>,
    protections: Vec<String>,
    lost: Vec<String>,
    startup_lines: Vec<String>,
    #[cfg(target_os = "linux")]
    layers: Option<sandbox_linux::detect::Layers>,
    error: Option<String>,
}

#[cfg(target_os = "linux")]
fn detect(unsafe_mode: bool) -> Detected {
    let f = sandbox_linux::detect::detect();
    let mut features = vec![];
    if let Ok(a) = &f.landlock {
        features.push(format!("landlock_abi_{a}"));
    }
    if f.seccomp_notify {
        features.push("seccomp_notify".into());
    }
    if f.pidfd_open {
        features.push("pidfd_open".into());
    }
    if f.pidfd_getfd {
        features.push("pidfd_getfd".into());
    }
    match sandbox_linux::detect::check(&f, unsafe_mode) {
        Ok(l) => {
            let mut protections = vec![];
            if l.landlock_abi.is_some() {
                protections.push("filesystem".into());
            }
            if l.seccomp {
                protections.push("syscall_filter".into());
            }
            if l.notify {
                protections.push("network_connect_supervision".into());
            }
            Detected {
                kernel: f.kernel.clone(),
                features,
                protections,
                lost: l.lost.clone(),
                startup_lines: l.stderr.clone(),
                layers: Some(l),
                error: None,
            }
        }
        Err(e) => Detected {
            kernel: f.kernel.clone(),
            features,
            protections: vec![],
            lost: vec![],
            startup_lines: vec![],
            layers: None,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(target_os = "macos")]
fn detect(unsafe_mode: bool) -> Detected {
    let v = sandbox_macos::platform::os_version();
    let kernel = format!(
        "macOS {}.{} ({})",
        v.0,
        v.1,
        sandbox_macos::platform::os_build()
    );
    let error = sandbox_macos::platform::check_version(v)
        .err()
        .map(|e| e.to_string());
    let backend = if sandbox_macos::cache::Backend::System.has_private_api() {
        "seatbelt_private_api"
    } else {
        "seatbelt_public_api"
    };
    let (protections, lost) = if unsafe_mode {
        (
            vec![],
            vec![
                "filesystem confinement".to_string(),
                "network confinement (direct connections)".to_string(),
            ],
        )
    } else {
        (
            vec!["filesystem".to_string(), "network".to_string()],
            vec![],
        )
    };
    Detected {
        kernel,
        features: vec![backend.into()],
        protections,
        lost,
        startup_lines: vec![],
        error,
    }
}

/// The session's audit writer, or what is known before it starts.
struct AuditState {
    writer: Option<AuditWriter>,
}

/// Counters for the session-end summary, fed by the audit stream.
#[derive(Default)]
struct Counts {
    allowed: AtomicU64,
    denied: AtomicU64,
    injections: AtomicU64,
    prompts: Mutex<HashMap<String, u64>>,
    denied_hosts: Mutex<HashMap<String, u64>>,
    denied_loopback: Mutex<HashMap<String, u64>>,
    /// Denied gated actions (`METHOD host/path (rule ids)`), in first-seen order.
    denied_actions: Mutex<Vec<(String, u64)>>,
    /// Requests whose gate denial was counted as an action; their `net.request` deny that
    /// follows isn't a host denial.
    action_requests: Mutex<HashMap<(String, String, String), u64>>,
}

fn field<'a>(d: &'a serde_json::Map<String, serde_json::Value>, k: &str) -> &'a str {
    d.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

impl Counts {
    fn observe(&self, ev: &Event) {
        let d = &ev.data;
        let decision = d.get("decision").and_then(|v| v.as_str());
        match ev.ty {
            EventType::NetConnect | EventType::NetRequest => match decision {
                Some("allow") => {
                    self.allowed.fetch_add(1, Ordering::Relaxed);
                }
                Some("deny") => {
                    self.denied.fetch_add(1, Ordering::Relaxed);
                    if field(d, "reason") == "loopback_not_session_listener" {
                        *self
                            .denied_loopback
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .entry(field(d, "dest").to_string())
                            .or_default() += 1;
                        return;
                    }
                    let key = (
                        field(d, "method").to_string(),
                        field(d, "host").to_string(),
                        field(d, "path").to_string(),
                    );
                    let mut pending = self
                        .action_requests
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(n) = pending.get_mut(&key) {
                        *n -= 1;
                        if *n == 0 {
                            pending.remove(&key);
                        }
                        return;
                    }
                    drop(pending);
                    let host = d
                        .get("host")
                        .or_else(|| d.get("dest"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !host.is_empty() {
                        *self
                            .denied_hosts
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .entry(host)
                            .or_default() += 1;
                    }
                }
                _ => {}
            },
            EventType::CredInject if decision != Some("deny") => {
                self.injections.fetch_add(1, Ordering::Relaxed);
            }
            EventType::GateDecision => {
                if field(d, "kind") == "request" && decision == Some("deny") {
                    let (m, h, path) = (field(d, "method"), field(d, "host"), field(d, "path"));
                    let ids: Vec<&str> = d
                        .get("rules")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|r| r.get("id").and_then(|v| v.as_str()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let label = if ids.is_empty() {
                        format!("{m} {h}{path}")
                    } else {
                        format!("{m} {h}{path} ({})", ids.join(", "))
                    };
                    let mut a = self
                        .denied_actions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match a.iter_mut().find(|(l, _)| *l == label) {
                        Some((_, n)) => *n += 1,
                        None => a.push((label, 1)),
                    }
                    drop(a);
                    *self
                        .action_requests
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry((m.to_string(), h.to_string(), path.to_string()))
                        .or_default() += 1;
                }
                // Decided without a prompt: no rule matched, a rule's own allow or deny, or a
                // denial that never reached the developer.
                const UNPROMPTED: [&str; 5] = [
                    "allow",
                    "rule_allow",
                    "deny",
                    "denied_noninteractive",
                    "audit_degraded",
                ];
                if let Some(o) = d.get("outcome").and_then(|v| v.as_str())
                    && !UNPROMPTED.contains(&o)
                {
                    *self
                        .prompts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(o.to_string())
                        .or_default() += 1;
                }
            }
            _ => {}
        }
    }
}

/// One audit path for every component: counts, then the writer. A failed send marks the
/// session degraded; the producer's own logic decides what to deny.
#[derive(Clone)]
struct Audit {
    handle: AuditHandle,
    counts: Arc<Counts>,
    t0: Instant,
    /// The control socket, for the dash's feed and status (DASH-STAT-001).
    dash: Arc<crate::dashlink::DashLink>,
}

impl Audit {
    fn send(&self, mut ev: Event) -> bool {
        if ev.ev_ns == 0 {
            ev.ev_ns = now_ns(self.t0);
        }
        self.counts.observe(&ev);
        self.dash.observe(&ev);
        self.handle.send(ev).is_ok()
    }
}

/// The terminal side of the project-file review (POL-TRUST-005).
struct TerminalReviewer {
    interactive: bool,
    cancelled: Arc<AtomicBool>,
}

fn read_answer(cancelled: &AtomicBool) -> bool {
    let mut line = Vec::new();
    loop {
        match crate::run::wait_input(0) {
            Ok(Wait::Input) => {}
            _ => {
                cancelled.store(true, Ordering::SeqCst);
                return false;
            }
        }
        match crate::run::read_byte(0) {
            Some(b'\n') | Some(b'\r') => break,
            Some(b) => line.push(b),
            None => {
                cancelled.store(true, Ordering::SeqCst);
                return false;
            }
        }
    }
    matches!(line.trim_ascii(), b"y" | b"Y" | b"yes")
}

impl Reviewer for TerminalReviewer {
    fn approve(&mut self, req: &ReviewRequest) -> bool {
        if !self.interactive {
            return false;
        }
        let mut e = std::io::stderr();
        let _ = writeln!(
            e,
            "muzzle: this project's muzzle.toml {}:",
            if req.is_diff {
                "changed since you reviewed it"
            } else {
                "needs review"
            }
        );
        let _ = writeln!(e, "{}", req.display);
        if req.flagged_chars > 0 {
            let _ = writeln!(
                e,
                "muzzle: {} invisible or look-alike characters are flagged above",
                req.flagged_chars
            );
        }
        let _ = writeln!(e, "It grants:");
        for g in &req.effective_grants {
            let _ = writeln!(e, "  {g}");
        }
        let _ = write!(e, "Trust this file? [y/N] ");
        let _ = e.flush();
        read_answer(&self.cancelled)
    }
    fn confirm_removal(&mut self, project_root: &Path) -> bool {
        if !self.interactive {
            return false;
        }
        let mut e = std::io::stderr();
        let _ = write!(
            e,
            "muzzle: {}/muzzle.toml was removed; run without it? [y/N] ",
            project_root.display()
        );
        let _ = e.flush();
        read_answer(&self.cancelled)
    }
}

/// The supervise loop's fallback wake-up when nothing happens: every event it handles wakes it.
const IDLE_WAIT: Duration = Duration::from_secs(1);

/// Requests from GATE's prompt thread to the relay on the main thread.
enum OverlayReq {
    Open,
    Write(Vec<u8>),
    Read(Duration),
    Close,
    Nudge,
    /// Whether the agent is on the alternate screen: `Some` if so.
    FullScreen,
}

/// One overlay call and the channel its result comes back on.
type OverlayCall = (OverlayReq, Sender<Option<Vec<u8>>>);

/// GATE's overlay over the pty relay: each call is carried out by the main loop.
struct OverlayBridge {
    tx: Mutex<Sender<OverlayCall>>,
    /// Wakes the supervise loop, which carries out the call.
    waker: Option<Waker>,
}

impl OverlayBridge {
    fn call(&self, r: OverlayReq) -> Option<Vec<u8>> {
        let (rtx, rrx) = channel();
        if self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send((r, rtx))
            .is_err()
        {
            return None;
        }
        if let Some(w) = &self.waker {
            w.wake();
        }
        rrx.recv().ok().flatten()
    }
}

impl Overlay for OverlayBridge {
    fn open(&self) {
        self.call(OverlayReq::Open);
    }
    fn write(&self, bytes: &[u8]) {
        self.call(OverlayReq::Write(bytes.to_vec()));
    }
    fn read(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.call(OverlayReq::Read(timeout))
    }
    fn close(&self) {
        self.call(OverlayReq::Close);
    }
    fn nudge(&self) {
        self.call(OverlayReq::Nudge);
    }
    fn full_screen(&self) -> bool {
        self.call(OverlayReq::FullScreen).is_some()
    }
}

/// Non-interactive sessions never show prompts.
struct NoOverlay;
impl Overlay for NoOverlay {
    fn open(&self) {}
    fn write(&self, _b: &[u8]) {}
    fn read(&self, _t: Duration) -> Option<Vec<u8>> {
        None
    }
    fn close(&self) {}
    fn nudge(&self) {}
}

/// Everything the proxy, GATE, CRED and the guard report back to the session.
struct Hub {
    audit: Audit,
    notices: Arc<NoticeSink>,
    gate: Mutex<Option<Arc<Gate>>>,
    broker: Mutex<Option<Arc<Broker>>>,
    cancel: Cancel,
    degraded: AtomicBool,
    gitdir: PathBuf,
    protected_refs: Vec<String>,
    /// The project's remotes, read at session start (GATE-PUSH-009).
    remotes: Vec<gate::push::RepoId>,
    push_repos: Vec<String>,
    project_root: PathBuf,
    project_id: (u64, u64),
    trust_store: TrustStore,
    preset_hint: Option<String>,
    /// muzzle's own route to GitHub for node lookups, set once the proxy runs (GATE-GQL-006).
    nodes: std::sync::OnceLock<NodeLookup>,
    /// Node owners already looked up this session.
    node_owners: Mutex<std::collections::HashMap<String, crate::ghnodes::Owner>>,
    /// What this session last pushed to each ref of the project's repositories (GATE-PUSH-014).
    ledger: Arc<Mutex<gate::push::PushLedger>>,
    /// The effective git hosts (GATE-BI-002).
    git_hosts: Vec<sandbox_core::policy::DomainPattern>,
    /// The CI paths in effect (GATE-PUSH-023).
    ci_paths: Vec<String>,
    /// The protected refs each repository last advertised (GATE-PUSH-025).
    adverts: Arc<Mutex<gate::ci::AdvertBook>>,
}

/// How muzzle reaches its own proxy for a node lookup.
struct NodeLookup {
    proxy: std::net::SocketAddr,
    token: String,
    ca_der: Vec<u8>,
    published: Option<Arc<PublishedPorts>>,
}

/// The longest a node lookup may take (GATE-GQL-006).
const NODE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

impl Hub {
    fn gate(&self) -> Option<Arc<Gate>> {
        self.gate.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn broker(&self) -> Option<Arc<Broker>> {
        self.broker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    fn facts(&self, req: &Request) -> (Facts, Option<gate::ci::PushTarget>) {
        let graphql = gate::graphql::classify_request(req);
        // @spec GATE-PUSH-004, GATE-PUSH-011, GATE-PUSH-022, GATE-GQL-007, GATE-BI-004
        let pf = {
            let ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
            let adverts = self.adverts.lock().unwrap_or_else(|e| e.into_inner());
            gate::ci::request_facts(
                req,
                &gate::ci::PushContext {
                    gitdir: &self.gitdir,
                    protected: &self.protected_refs,
                    remotes: &self.remotes,
                    push_repos: &self.push_repos,
                    ci_paths: &self.ci_paths,
                    ledger: &ledger,
                    adverts: &adverts,
                    limits: Default::default(),
                },
            )
        };
        let (push, ci, target) = (pf.kinds, pf.ci, pf.target);
        // @spec GATE-GQL-004, GATE-GQL-005, GATE-GQL-008
        let routine = graphql == Some(gate::GraphqlOp::Mutation)
            && req.host == "api.github.com"
            && req.path() == "/graphql"
            && gate::graphql::mutation_refs(req).is_some_and(|m| {
                gate::graphql::is_routine(&m.fields)
                    && self.on_project(&m.ids)
                    && (!gate::graphql::merges(&m.fields) || self.own_pull_requests(&m.ids))
            });
        (
            Facts {
                graphql,
                push,
                routine,
                ci,
            },
            target,
        )
    }

    /// The IDs name at least one pull request, and every one is the session's own: its head is
    /// what this session last pushed to that branch. Always a fresh lookup: the head moves
    /// (GATE-GQL-008).
    fn own_pull_requests(&self, ids: &[String]) -> bool {
        let Some(heads) = self
            .query_nodes(ids)
            .and_then(|b| crate::ghnodes::pr_heads(&b, ids))
        else {
            return false;
        };
        let ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        !heads.is_empty()
            && heads
                .values()
                .all(|h| gate::push::own_pull_request(h, &self.remotes, &self.push_repos, &ledger))
    }

    /// Every ID is the project's repository or something in one, or a user or team; at least
    /// one is in the project (GATE-GQL-004). Unknown IDs are looked up (GATE-GQL-006).
    fn on_project(&self, ids: &[String]) -> bool {
        use crate::ghnodes::Owner;
        let missing: Vec<String> = {
            let c = self.node_owners.lock().unwrap_or_else(|e| e.into_inner());
            ids.iter()
                .filter(|i| !c.contains_key(*i))
                .cloned()
                .collect()
        };
        if !missing.is_empty() {
            let Some(found) = self.look_up(&missing) else {
                return false;
            };
            self.node_owners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(found);
        }
        let c = self.node_owners.lock().unwrap_or_else(|e| e.into_inner());
        let mut in_project = false;
        for id in ids {
            match c.get(id) {
                Some(Owner::Actor) => {}
                Some(Owner::Repo(nwo)) => {
                    match gate::push::repo_from_api_path(&format!("/repos/{nwo}")) {
                        Some(r) if !gate::push::is_foreign(&r, &self.remotes, &self.push_repos) => {
                            in_project = true
                        }
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        in_project
    }

    /// One read-only `nodes(ids:)` query through muzzle's own proxy, so the session's GitHub
    /// credential is injected and the request is audited (GATE-GQL-006).
    // @spec GATE-GQL-006
    fn look_up(
        &self,
        ids: &[String],
    ) -> Option<std::collections::HashMap<String, crate::ghnodes::Owner>> {
        crate::ghnodes::parse(&self.query_nodes(ids)?, ids)
    }

    /// GitHub's answer to the nodes query for `ids`, if it answered `200`.
    fn query_nodes(&self, ids: &[String]) -> Option<Vec<u8>> {
        let n = self.nodes.get()?;
        let req = egress::selfreq::SelfRequest {
            host: "api.github.com",
            path: "/graphql",
            headers: vec![
                ("Content-Type".into(), b"application/json".to_vec()),
                ("User-Agent".into(), b"muzzle".to_vec()),
            ],
            body: crate::ghnodes::body(ids),
        };
        let port = Mutex::new(None);
        let publish = |p: u16| {
            if let Some(pp) = &n.published {
                pp.0.lock().unwrap_or_else(|e| e.into_inner()).insert(p);
            }
            *port.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
        };
        let out = egress::selfreq::post(
            n.proxy,
            &n.token,
            &n.ca_der,
            &req,
            NODE_LOOKUP_TIMEOUT,
            &publish,
        );
        if let (Some(pp), Some(p)) = (
            &n.published,
            *port.lock().unwrap_or_else(|e| e.into_inner()),
        ) {
            pp.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&p);
        }
        match out {
            Ok((200, body)) => Some(body),
            _ => None,
        }
    }
}

impl ProxyHooks for Hub {
    fn audit(&self, ev: Event) {
        self.audit.send(ev);
    }
    fn approved(&self, host: &str, port: u16) -> bool {
        self.gate().is_some_and(|g| g.approved(host, port))
    }
    fn allowlisted(&self, host: &str, port: u16) -> bool {
        self.gate().is_some_and(|g| g.allowlisted(host, port))
    }
    fn network_access(&self, d: &NetDescriptor) -> Verdict {
        match self.gate() {
            Some(g) => g.network_access(d, &self.cancel),
            None => Verdict::Deny {
                reason: "shutting_down".into(),
                body: "muzzle: the session is ending".into(),
            },
        }
    }
    fn request(&self, req: &mut Request, transport: Transport) -> Verdict {
        self.request_refs(req, transport).0
    }
    fn request_observed(
        &self,
        req: &mut Request,
        transport: Transport,
    ) -> (Verdict, Option<Box<dyn egress::observe::ResponseObserver>>) {
        let (v, o, _) = self.request_refs(req, transport);
        (v, o)
    }
    /// An allowed push to one of the project's repositories is recorded from the host's
    /// answer, not when it is forwarded (GATE-PUSH-014).
    // @spec GATE-PUSH-014
    // An advertisement read is recorded the same way (GATE-PUSH-025); a refused CI push names
    // its CI change in the ref's `ng` line (GATE-MSG-003), or the fetch hint (GATE-MSG-004).
    fn request_refs(&self, req: &mut Request, transport: Transport) -> egress::proxy::Decided {
        let (Some(g), Some(b)) = (self.gate(), self.broker()) else {
            return (
                Verdict::Deny {
                    reason: "shutting_down".into(),
                    body: "muzzle: the session is ending".into(),
                },
                None,
                vec![],
            );
        };
        let (facts, target) = self.facts(req);
        let advert = gate::ci::advert_target(req, &self.git_hosts);
        let v = gate::pipeline::evaluate(
            &b,
            &g,
            req,
            transport,
            &facts,
            &self.cancel,
            self.degraded.load(Ordering::SeqCst),
        );
        let observer = match (&v, target, req.body_prefix.as_ref()) {
            (Verdict::Allow(_), Some(t), Some(body)) if !t.foreign => {
                Some(Box::new(crate::pushobs::PushObserver::new(
                    self.ledger.clone(),
                    t.repo,
                    t.commands,
                    &body.bytes,
                ))
                    as Box<dyn egress::observe::ResponseObserver>)
            }
            // @spec GATE-PUSH-025
            (Verdict::Allow(_), _, _) if advert.is_some() => {
                Some(Box::new(crate::advertobs::AdvertObserver::new(
                    self.adverts.clone(),
                    advert.expect("an advertisement target"),
                    &self.protected_refs,
                ))
                    as Box<dyn egress::observe::ResponseObserver>)
            }
            // A model request is in flight until its response ends (DASH-STAT-002).
            (Verdict::Allow(_), _, _) => self
                .audit
                .dash
                .model_request(&req.host)
                .map(|o| Box::new(o) as Box<dyn egress::observe::ResponseObserver>),
            _ => None,
        };
        // The refused refs' `ng` actions: the fetch hint for `ci_base_not_fetched`, else the CI
        // ones (GATE-MSG-003, GATE-MSG-004).
        let reason = match &v {
            Verdict::Deny { reason, .. } => reason.as_str(),
            _ => "",
        };
        let ref_actions = gate::ci::ng_overrides(facts.ci.as_ref(), reason);
        (v, observer, ref_actions)
    }
    fn scrubber(&self, host: &str) -> Option<egress::proxy::Scrubber> {
        let b = self.broker()?;
        let values = b.scrub_values(host, 443);
        if values.is_empty() {
            return None;
        }
        let plain: Vec<(Vec<u8>, String)> = values
            .iter()
            .map(|(v, n)| (v.expose().to_vec(), n.clone()))
            .collect();
        let mut sc = cred::scrub::StreamScrubber::new(&plain);
        Some(Box::new(move |chunk: &[u8]| sc.push(chunk)))
    }
}

impl GateHooks for Hub {
    fn audit(&self, ev: Event) {
        self.audit.send(ev);
    }
    fn persist_allow(&self, host: &str, port: u16) -> Result<(), PersistRefusal> {
        let entry = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let mut sink = |e: sandbox_core::policy::persist::PersistEvent| {
            let data = match e {
                sandbox_core::policy::persist::PersistEvent::Written {
                    file,
                    entry,
                    new_hash,
                } => {
                    serde_json::json!({"file": file.to_string_lossy(), "entry": entry, "new_hash": hex(&new_hash), "result": "written"})
                }
                sandbox_core::policy::persist::PersistEvent::RefusedUntrustedChange { file } => {
                    serde_json::json!({"file": file.to_string_lossy(), "result": "refused_untrusted_change"})
                }
            };
            let serde_json::Value::Object(m) = data else {
                return;
            };
            self.audit.send(Event {
                ev_ns: 0,
                ty: EventType::PolicyPersisted,
                data: m,
            });
        };
        let mut w = PolicyWriter {
            project_root: self.project_root.clone(),
            project_id: self.project_id,
            store: &self.trust_store,
            preset_hint: self.preset_hint.clone(),
            audit: &mut sink,
        };
        w.add_network_allow(&entry).map_err(|e| match e {
            PersistError::Refused(r) => PersistRefusal {
                reason: "untrusted_change".into(),
                diff: r.diff,
            },
            PersistError::Io(e) => PersistRefusal {
                reason: e.to_string(),
                diff: String::new(),
            },
            PersistError::ProjectMoved => PersistRefusal {
                reason: "project_moved".into(),
                diff: String::new(),
            },
        })
    }
}

impl BrokerHooks for Hub {
    fn audit(&self, ev: Event) {
        self.audit.send(ev);
    }
    fn gate(&self, signal: GateSignal) {
        if let Some(g) = Hub::gate(self) {
            g.signal(signal);
        }
    }
}

impl ResolverHooks for Hub {
    fn withheld(&self, credential: &str, reason: &str) {
        self.audit
            .send(events::cred_withheld(0, credential, "", reason));
    }
    fn register(&self, _credential: &str, value: &[u8]) {
        self.audit.handle.register_secret(_credential, value);
    }
}

impl GuardHooks for Hub {
    fn audit(&self, ev: Event) {
        self.audit.send(ev);
    }
    fn notice(&self, text: &str) {
        self.notices.emit(Notice {
            severity: Severity::Warning,
            text: text.trim_start_matches("muzzle: ").to_string(),
            fix: None,
        });
    }
}

/// The Linux connect supervisor publishes the local ports of sockets connected to the proxy
/// (LNX-NET-001, EGR auth).
#[derive(Default)]
struct PublishedPorts(Mutex<std::collections::HashSet<u16>>);
impl egress::auth::PeerPorts for PublishedPorts {
    fn is_published(&self, port: u16) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&port)
    }
}

/// The proxy's loopback answers (EGR-REQ-010): `network.loopback_ports`, and the platform's
/// session-listened check (LNX-NET-009, MAC-NET-006).
struct SessionLoopback {
    listed: Vec<u16>,
    #[cfg(target_os = "linux")]
    bound: Arc<sandbox_linux::notify::BoundSockets>,
    #[cfg(target_os = "macos")]
    marker: PathBuf,
    /// The tracked processes, refreshed by the supervision loop: scanned first.
    #[cfg(target_os = "macos")]
    tracked: Mutex<Vec<sandbox_core::proc::Pid>>,
    /// Processes that started before this, µs since the epoch, belong to an earlier session.
    #[cfg(target_os = "macos")]
    since_us: u64,
}
impl egress::proxy::Loopback for SessionLoopback {
    fn listed(&self, port: u16) -> bool {
        self.listed.contains(&port)
    }
    fn session_listened(&self, port: u16) -> bool {
        #[cfg(target_os = "linux")]
        return self.bound.listening(port);
        #[cfg(target_os = "macos")]
        {
            let hint = self
                .tracked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            sandbox_macos::track::session_listens(port, &hint, &self.marker, self.since_us)
        }
    }
    /// The client end of a proxy connection is a session process (MAC-NET-008). Linux never
    /// asks: its published peer ports already say so (EGR-AUTH-007).
    #[cfg(target_os = "macos")]
    fn peer_in_session(&self, peer: std::net::SocketAddr, proxy: std::net::SocketAddr) -> bool {
        let hint = self
            .tracked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        sandbox_macos::track::session_connected(
            peer.port(),
            proxy.port(),
            &hint,
            &self.marker,
            self.since_us,
        )
    }
}

/// The OS secret store for `os-store:` sources.
fn os_store(env: &EnvSnapshot) -> Arc<dyn OsStore> {
    Arc::new(crate::ostore::System::new(env))
}

/// The executable `execve` runs: `cmd` itself when it has a slash, else the first match on the
/// snapshot's `PATH`.
fn resolve_program(cmd: &OsStr, env: &EnvSnapshot) -> PathBuf {
    if cmd.as_bytes().contains(&b'/') {
        return PathBuf::from(cmd);
    }
    let path = env
        .get("PATH")
        .map(|p| p.to_os_string())
        .unwrap_or_else(|| OsString::from("/usr/bin:/bin"));
    for d in std::env::split_paths(&path) {
        let c = d.join(cmd);
        if let Ok(m) = std::fs::metadata(&c) {
            use std::os::unix::fs::PermissionsExt;
            if m.is_file() && m.permissions().mode() & 0o111 != 0 {
                return c;
            }
        }
    }
    PathBuf::from(cmd)
}

fn cstr(b: &[u8]) -> CString {
    CString::new(b.iter().copied().filter(|c| *c != 0).collect::<Vec<u8>>()).unwrap_or_default()
}

fn install_nonce(state_dir: &Path) -> Result<String, String> {
    let p = state_dir.join("install-nonce");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return Ok(s);
        }
    }
    let n = crate::random::nonce_from(crate::random::os_random)?;
    let _ = egress::trust::write_atomic(state_dir, "install-nonce", n.as_bytes());
    Ok(n)
}

fn user_and_host() -> (String, String) {
    // SAFETY: getpwuid returns a pointer into static storage or null; read immediately.
    let user = unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            "user".to_string()
        } else {
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned()
        }
    };
    let mut buf = [0u8; 256];
    // SAFETY: buffer of the given size.
    let host = if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        "localhost".into()
    };
    (user, host)
}

/// The tracker the platform provides.
#[cfg(target_os = "linux")]
type PlatformTracker = sandbox_linux::track::LinuxTracker;
#[cfg(target_os = "macos")]
type PlatformTracker = sandbox_macos::track::MacTracker;

fn agent_status(t: &PlatformTracker) -> Option<i32> {
    t.agent_status()
}

fn outcome_of(status: i32) -> AgentOutcome {
    if libc::WIFSIGNALED(status) {
        AgentOutcome::Signaled(libc::WTERMSIG(status))
    } else {
        AgentOutcome::Exited(libc::WEXITSTATUS(status))
    }
}

struct Stop<'a> {
    proxy: &'a Proxy,
    hub: &'a Hub,
    relay: Option<&'a mut Relay>,
    terminal: Option<&'a TerminalGuard>,
}

impl ShutdownHooks for Stop<'_> {
    fn stop_new_work(&mut self) {
        self.proxy.stop_accepting();
        if let Some(g) = self.hub.gate() {
            g.shutdown();
        }
        if let Some(r) = self.relay.as_deref_mut() {
            r.stop_forwarding();
        }
    }
    fn close_listener(&mut self) {}
    fn restore_terminal(&mut self) {
        if let Some(t) = self.terminal {
            t.restore();
        }
    }
}

/// Ask the first-run questions, or print the unattended notice (CLI-SETUP-001, -003, -004).
// @spec CLI-SETUP-001, CLI-SETUP-003, CLI-SETUP-004
fn first_run(
    args: &RunArgs,
    home: &Path,
    snapshot: &EnvSnapshot,
    cwd: &Path,
    terminal: &dyn interactive::Terminal,
    eprint: &dyn Fn(&str),
) {
    let interactive = interactive::interactive(terminal, args.non_interactive);
    let claude = hint::detect(&args.command) == Some("claude-code")
        || args.preset.as_deref() == Some("claude-code");
    if !claude && !(interactive && cfg!(target_os = "macos")) {
        return;
    }
    let _ = cwd;
    let loc = Locations::resolve(home, snapshot);
    if mkdir_private(&loc.state_dir).is_err() {
        return;
    }
    let dirs: Vec<PathBuf> = snapshot
        .get("PATH")
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    let store = crate::ostore::System::new(snapshot);
    let facts = crate::setup::gather(interactive, claude, &loc, snapshot, &dirs, true, &store);
    let plan = crate::setup::plan(&facts);
    if plan.notice_claude {
        eprint(crate::setup::NOT_SIGNED_IN);
    }
    if !(plan.ask_claude || plan.ask_ca) {
        return;
    }
    let senv = crate::secret::SecretEnv {
        config_dir: loc.config_dir.clone(),
        state_dir: loc.state_dir.clone(),
        store: &store,
    };
    let mut io = crate::setup::TermIo {
        state_dir: loc.state_dir.clone(),
        cache_dir: loc.cache_dir.clone(),
        user: crate::dispatch::username(),
        host: crate::dispatch::hostname(),
    };
    crate::setup::first_run(&plan, &mut io, &senv);
}

/// Run a session (see [`crate::run::session`]).
/// The one-line reason a session stops when its guard can't start (GATE-GRD-025).
pub fn guard_start_error(e: &std::io::Error) -> String {
    let cause: String = e
        .to_string()
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    match e.raw_os_error() {
        Some(libc::EMFILE) | Some(libc::ENFILE) => format!(
            "the project guard can't start: {cause}; raise the open-file limit (ulimit -n) and run again"
        ),
        _ => format!("the project guard can't start: {cause}"),
    }
}

/// Where the macOS sandbox's start-up warnings go (MAC-SLOT-004, MAC-CACHE-004).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxWarnings {
    /// Printed as warning notices.
    pub print: Vec<String>,
    /// Recorded in `sandbox.applied`.
    pub record: Vec<String>,
}

/// The slot fallback's warning is only recorded: past 16 sessions every start would print it,
/// and it costs about 5 ms. Profile-preparation warnings (the private API missing) are printed
/// and recorded.
// @spec MAC-SLOT-004, MAC-CACHE-004
pub fn sandbox_warnings(slot: Option<&str>, prepare: &[String]) -> SandboxWarnings {
    let prepare: Vec<String> = prepare
        .iter()
        .map(|w| w.trim_start_matches("muzzle: ").to_string())
        .collect();
    SandboxWarnings {
        print: prepare.clone(),
        record: slot
            .map(str::to_string)
            .into_iter()
            .chain(prepare)
            .collect(),
    }
}

pub fn run(args: RunArgs, mut env: SessionEnv) -> i32 {
    // A detached session's supervisor: its stderr is kept for the report to the calling
    // process, which it gets by whatever path the session returns (DASH-DET-002, -003).
    // @spec DASH-DET-003, PROC-EXIT-006
    if let Some(fd) = args.supervisor_fd {
        env.stderr = Box::new(crate::detach::supervise(fd));
        let code = run_session(args, env);
        crate::detach::report_end(code);
        return 0;
    }
    run_session(args, env)
}

fn run_session(args: RunArgs, env: SessionEnv) -> i32 {
    // Start the audit clock at the session's wall-clock start, so every producer's `ev_ns`
    // shares one base.
    let _ = sandbox_core::audit::time::now_ns();
    let t0 = Instant::now();
    let start_wall = SystemTime::now();
    let SessionEnv {
        home,
        env: snapshot,
        cwd,
        terminal,
        stderr,
    } = env;
    let stderr = Arc::new(Mutex::new(stderr));
    let eprint = |s: &str| {
        let mut e = stderr.lock().unwrap_or_else(|e| e.into_inner());
        let _ = e.write_all(s.as_bytes());
        let _ = e.flush();
    };

    let detached = args.supervisor_fd.is_some();
    let caller = args.detach && !detached;
    // @spec CLI-CMD-008
    if caller
        && let Some(fd) = args.report_fd
        && !crate::detach::writable_fd(fd)
    {
        eprint(&format!(
            "muzzle: --report-fd {fd} isn't a file descriptor open for writing\nusage: {}\n",
            crate::args::usage_line("run")
        ));
        return 2;
    }
    // A detached session never passes through: it would leave the sandbox (CLI-NEST-005).
    // @spec CLI-NEST-005
    if caller && nest::session_id(&snapshot).is_some() {
        eprint(&crate::run::abort_line(&Abort {
            reason: "nested_session".into(),
            message: "muzzle run --detach can't start inside a muzzle session: nested sessions run in their parent's sandbox and can't outlive it".into(),
        }));
        return exit::PRESPAWN;
    }
    // Nested session: pass through when proven inside a sandbox, refuse otherwise (CLI-NEST).
    if let Some(id) = nest::session_id(&snapshot) {
        let state_dir = sandbox_core::policy::Locations::resolve(&home, &snapshot).state_dir;
        if !nest::inside_sandbox(&state_dir) {
            eprint(&crate::run::abort_line(&Abort {
                reason: "nested_session".into(),
                message: nest::NOT_SANDBOXED.into(),
            }));
            return exit::PRESPAWN;
        }
        eprint(&nest::notice(&id));
        return nest::exec(&args.command, &mut |m| eprint(m));
    }
    // First run: Claude sign-in and certificate trust, asked before any signal is blocked so
    // `claude setup-token` and `security` run normally (CLI-SETUP).
    if !detached {
        first_run(&args, &home, &snapshot, &cwd, terminal.as_ref(), &eprint);
    }
    // Raise the open-file limit before any thread exists; the agent gets the original back
    // (PROC-SPAWN-012, PROC-SPAWN-013).
    sandbox_core::proc::limits::raise_nofile();
    // Block signals before any thread exists (PROC-SPAWN-001).
    if let Err(e) = signals::block_supervisor_signals() {
        eprint(&format!("muzzle: cannot block signals: {e}\n"));
        return exit::PRESPAWN;
    }
    // The loopback, /tmp and per-user temp dir snapshots (MAC-NET-007, MAC-FS-008, MAC-FS-009),
    // taken on a thread while the rest of setup runs, before anything of the session exists.
    // @spec MAC-FS-009
    #[cfg(target_os = "macos")]
    let snapshots = {
        let state_dir = Locations::resolve(&home, &snapshot).state_dir;
        std::thread::spawn(move || {
            (
                sandbox_macos::loopback::closed_ports().ok(),
                sandbox_macos::tmp::existing(),
                sandbox_macos::profile::user_temp_cached(&state_dir)
                    .and_then(|t| sandbox_macos::tmp::existing_in(&t)),
            )
        })
    };
    let interactive = interactive::interactive(terminal.as_ref(), args.non_interactive);
    let session_id = ulid::Ulid::new().to_string();
    let sigil = match crate::random::sigil_from(crate::random::os_random) {
        Ok(s) => s,
        Err(e) => {
            eprint(&format!("muzzle: the system random source failed: {e}\n"));
            return exit::PRESPAWN;
        }
    };

    // Detection, locations and integrity.
    let det = detect(args.unsafe_no_kernel_sandbox);
    let loc = Locations::resolve(&home, &snapshot);
    let sessions_dir = loc.state_dir.join("sessions");
    let mut start = SessionStart {
        session_id: session_id.clone(),
        muzzle_version: VERSION.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        kernel: det.kernel.clone(),
        kernel_features: det.features.clone(),
        protections: det.protections.clone(),
        unsafe_disabled: args.unsafe_no_kernel_sandbox.then(|| det.lost.clone()),
        coverage: Coverage::host(),
        project_root: cwd.as_os_str().as_bytes().to_vec(),
        argv: args.command.iter().map(|a| a.as_bytes().to_vec()).collect(),
        provider_ids: vec![],
        policy_hash: None,
    };
    let notices = Arc::new(NoticeSink::new(
        interactive,
        Box::new(SharedWriter(stderr.clone())),
    ));
    let writer_cfg = |notices: Arc<NoticeSink>| {
        let mut c = WriterConfig::new(
            session_id.clone(),
            sessions_dir.clone(),
            start_wall,
            sandbox_core::audit::writer::new_nonce(),
        );
        c.on_notice = Arc::new(move |n| {
            notices.emit(Notice {
                severity: Severity::Error,
                text: n.text.trim_start_matches("muzzle: ").to_string(),
                fix: None,
            })
        });
        c
    };
    // A pre-spawn abort: session.start with what is known, then session.abort (AUD-EVT-005).
    let abort = |start: &SessionStart, reason: AbortReason, message: String| -> i32 {
        eprint(&crate::run::abort_line(&Abort {
            reason: reason.as_str().into(),
            message: message.clone(),
        }));
        if mkdir_private(&sessions_dir).is_ok()
            && let Ok((w, _h)) = AuditWriter::start(
                writer_cfg(notices.clone()),
                vec![],
                events::session_start(0, start),
            )
        {
            w.seal(events::session_abort(now_ns(t0), reason, &message));
        }
        exit::PRESPAWN
    };
    // `<cache>/trust` exists before resolution so its read grant is not skipped (POL-PROT-004).
    for d in [
        &loc.config_dir,
        &loc.state_dir,
        &loc.cache_dir,
        &loc.cache_dir.join("trust"),
    ] {
        if let Err(e) = mkdir_private(d) {
            return abort(
                &start,
                AbortReason::IntegrityCheckFailed,
                format!("{}: {e}", d.display()),
            );
        }
    }
    if let Err(e) = sandbox_core::policy::locations::check_integrity(
        &sandbox_core::policy::locations::integrity_items(&loc, None),
    ) {
        return abort(
            &start,
            AbortReason::IntegrityCheckFailed,
            format!("{}; fix the permissions or run muzzle doctor", e.message),
        );
    }
    if let Some(e) = &det.error {
        return abort(
            &start,
            AbortReason::KernelUnsupported,
            format!("{e}; see muzzle doctor"),
        );
    }

    // Project root and preset hint.
    let root = match sandbox_core::policy::root::discover_project_root(&cwd, &home) {
        Ok(r) => r,
        Err(e) => return abort(&start, AbortReason::PolicyInvalid, e.to_string()),
    };
    start.project_root = root.as_os_str().as_bytes().to_vec();
    let project_file = root.join("muzzle.toml");
    let has_file = std::fs::symlink_metadata(&project_file).is_ok();
    let preset_hint = match hint::preset_hint(
        &args.command,
        args.preset.as_deref(),
        has_file.then_some(project_file.as_path()),
    ) {
        Ok(h) => h,
        Err(m) => return abort(&start, AbortReason::PolicyInvalid, m),
    };

    // The per-session temp dir and, on macOS, the slot.
    #[cfg(target_os = "macos")]
    let claim = {
        let nonce = match install_nonce(&loc.state_dir) {
            Ok(n) => n,
            Err(e) => {
                return abort(
                    &start,
                    AbortReason::IntegrityCheckFailed,
                    format!("the system random source failed: {e}"),
                );
            }
        };
        let can_bind = |port: u16| std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
        // SAFETY: getuid has no failure mode.
        match sandbox_macos::slots::claim(
            &loc.state_dir,
            unsafe { libc::getuid() },
            &nonce,
            &can_bind,
        ) {
            Ok(c) => c,
            Err(e) => {
                return abort(
                    &start,
                    AbortReason::IntegrityCheckFailed,
                    format!("cannot claim a session slot: {e}"),
                );
            }
        }
    };
    #[cfg(target_os = "macos")]
    let tmp_dir = claim.tmp_dir().to_path_buf();
    #[cfg(target_os = "linux")]
    let tmp_dir = {
        let _ = install_nonce;
        let d = PathBuf::from(format!("/tmp/muzzle-{session_id}"));
        if let Err(e) = mkdir_private(&d) {
            return abort(
                &start,
                AbortReason::IntegrityCheckFailed,
                format!("{}: {e}", d.display()),
            );
        }
        d
    };

    // Policy: load, trust gate, seed, resolve.
    let cancelled = Arc::new(AtomicBool::new(false));
    let lctx = LoadContext {
        project_root: root.clone(),
        locations: loc.clone(),
        tmp_dir: tmp_dir.clone(),
        platform: Platform::host(),
        preset_hint: preset_hint.clone(),
        launch_env: snapshot.clone(),
        interactive,
        trust_pin: args.trust_policy,
    };
    let reviewer = TerminalReviewer {
        interactive,
        cancelled: cancelled.clone(),
    };
    let mut seeder = seed::Seeder {
        home: home.clone(),
        platform: Platform::host(),
        env: snapshot.clone(),
        created: vec![],
        errors: vec![],
    };
    let policy: ResolvedPolicy = match Resolver::default_providers(&lctx, Box::new(reviewer))
        .and_then(|providers| {
            start.provider_ids = providers.iter().map(|p| p.id().to_string()).collect();
            Resolver { providers }.resolve(&lctx, &mut seeder)
        }) {
        Ok(p) => p,
        Err(e) => {
            if cancelled.load(Ordering::SeqCst) {
                return abort(
                    &start,
                    AbortReason::UserCancelled,
                    "cancelled before the agent started".into(),
                );
            }
            if e.spec.starts_with("POL-TRUST") {
                let mut m = e.to_string();
                if !m.contains("muzzle policy trust") {
                    m.push_str("; review it with muzzle policy trust");
                }
                return abort(&start, AbortReason::PolicyUntrusted, m);
            }
            return abort(
                &start,
                AbortReason::PolicyInvalid,
                format!("{e}; check it with muzzle policy check"),
            );
        }
    };
    start.policy_hash = Some(policy.policy_hash);
    for e in &seeder.errors {
        notices.emit(Notice {
            severity: Severity::Warning,
            text: format!("seed: {e}"),
            fix: None,
        });
    }

    // Credentials: interpret, plan the agent environment, scrub muzzle's own (CRED-ENV-007).
    let creds: Vec<Credential> = match cred::credentials(&policy) {
        Ok(c) => c,
        Err(e) => return abort(&start, AbortReason::PolicyInvalid, e.to_string()),
    };
    let key = match sandbox_core::cred::placeholder::PlaceholderKey::load_or_create(&loc.state_dir)
    {
        Ok(k) => k,
        Err(e) => {
            return abort(
                &start,
                AbortReason::IntegrityCheckFailed,
                format!("placeholder key: {e}"),
            );
        }
    };
    // `--detach`: every step that may ask or abort has run here; the supervisor does the rest,
    // pinned to the policy accepted here (DASH-DET-001). This process registers nothing and
    // starts no audit log.
    if caller {
        #[cfg(target_os = "linux")]
        let _ = std::fs::remove_dir(&tmp_dir);
        #[cfg(target_os = "macos")]
        {
            claim.empty_tmp();
            drop(claim);
        }
        return crate::detach::launch(&args, policy.project_sha256, &snapshot, &cwd, &eprint);
    }
    let pass: Vec<String> = policy.env_pass.iter().map(|r| r.value.clone()).collect();
    let plan = cred::env::plan(&snapshot, &creds, &key, &pass);
    // SAFETY: no thread exists yet (CLI-RUN-002); nothing else reads the environment.
    unsafe { cred::env::zero_in_place(&plan.remove) };
    if let Some(n) = plan.notice() {
        notices.emit(Notice {
            severity: Severity::Info,
            text: n.trim_start_matches("muzzle: ").to_string(),
            fix: None,
        });
    }

    // ── Threads may start from here. ──
    // The per-session tool dirs are file-system creations nothing before the agent's environment
    // needs, so they're made beside the proxy and guard start (CLI-PERF-002, CLI LLD § Budget).
    let tool_dirs = {
        let (h, e, t) = (home.clone(), snapshot.clone(), tmp_dir.clone());
        std::thread::Builder::new()
            .name("muzzle-seed".into())
            .spawn(move || seed::tool_dirs(h, e, t))
    };
    if let Err(e) = mkdir_private(&sessions_dir) {
        return abort(
            &start,
            AbortReason::SinkOpenFailed,
            format!("{}: {e}", sessions_dir.display()),
        );
    }
    let (writer, handle) = match AuditWriter::start(
        writer_cfg(notices.clone()),
        vec![],
        events::session_start(0, &start),
    ) {
        Ok(x) => x,
        Err(e) => {
            eprint(&crate::run::abort_line(&Abort {
                reason: "sink_open_failed".into(),
                message: format!("cannot open the audit log: {e:?}"),
            }));
            return exit::PRESPAWN;
        }
    };
    let mut audit_state = AuditState {
        writer: Some(writer),
    };
    let counts = Arc::new(Counts::default());
    let audit = Audit {
        handle,
        counts: counts.clone(),
        t0,
        dash: crate::dashlink::DashLink::new(crate::control::model_hosts(
            policy
                .presets
                .iter()
                .map(String::as_str)
                .find(|p| matches!(*p, "claude-code" | "codex")),
        )),
    };
    let seal_abort = |st: &mut AuditState, reason: AbortReason, message: String| -> i32 {
        eprint(&crate::run::abort_line(&Abort {
            reason: reason.as_str().into(),
            message: message.clone(),
        }));
        if let Some(w) = st.writer.take() {
            w.seal(events::session_abort(now_ns(t0), reason, &message));
        }
        exit::PRESPAWN
    };

    let rules: Vec<GateRule> = match gate::rules(&policy) {
        Ok(r) => r,
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::PolicyInvalid,
                format!("{} [{}]", e.message, e.spec),
            );
        }
    };
    let project_id = dir_id(&root).unwrap_or((0, 0));
    let trust_store = match TrustStore::open(&loc.state_dir) {
        Ok(s) => s,
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::IntegrityCheckFailed,
                format!("trust store: {e}"),
            );
        }
    };
    let hub = Arc::new(Hub {
        audit: audit.clone(),
        notices: notices.clone(),
        gate: Mutex::new(None),
        broker: Mutex::new(None),
        cancel: Cancel::default(),
        degraded: AtomicBool::new(false),
        // A linked worktree's objects live in its common dir (GATE-PUSH-007).
        gitdir: gate::guard::resolve_set(&root, &[])
            .gitdir
            .unwrap_or_else(|| root.join(".git")),
        protected_refs: gate::protected_refs(&policy),
        remotes: gate::guard::project_remotes(&root)
            .iter()
            .filter_map(|u| gate::push::repo_from_url(u))
            .collect(),
        push_repos: gate::push_repos(&policy),
        project_root: root.clone(),
        project_id,
        trust_store,
        preset_hint: preset_hint.clone(),
        nodes: Default::default(),
        node_owners: Default::default(),
        ledger: Default::default(),
        git_hosts: gate::git_hosts(&policy),
        ci_paths: gate::ci::ci_paths(
            &policy
                .ci_paths
                .iter()
                .map(|r| r.value.clone())
                .collect::<Vec<_>>(),
        ),
        adverts: Default::default(),
    });

    // CA and trust files, before the sandbox so the trust dir grant exists (EGR-TRUST).
    let (user, hostname) = user_and_host();
    let ca = match egress::ca::Ca::load_or_create(&loc.state_dir, &user, &hostname) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::IntegrityCheckFailed,
                format!("muzzle CA: {e}"),
            );
        }
    };
    let trust_dir = loc.cache_dir.join("trust");
    let sources = egress::trust::inherited_sources(&snapshot);
    let bundles: Vec<&Path> = egress::trust::LINUX_BUNDLES.iter().map(Path::new).collect();
    let system_bundle = if cfg!(target_os = "linux") {
        egress::trust::linux_bundle(&bundles)
    } else {
        None
    };
    let fp = ca.fingerprint();
    let key_now = egress::trust::CacheKey::compute(
        &sources,
        system_bundle.as_deref(),
        &fp,
        SystemTime::now(),
    );
    let mut trust_notes = vec![];
    let extra_roots = egress::trust::collect_inherited(&sources, &mut |n| trust_notes.push(n));
    for n in trust_notes {
        notices.emit(Notice {
            severity: Severity::Warning,
            text: n.trim_start_matches("muzzle: ").to_string(),
            fix: None,
        });
    }
    let trust_state = egress::trust::startup(&trust_dir, &key_now, &fp);
    if trust_state == egress::trust::Startup::RebuildNow
        && let Err(e) = egress::trust::rebuild(
            &trust_dir,
            &extra_roots,
            &egress::trust::platform_roots(),
            &ca.cert_der(),
            &key_now,
        )
    {
        return seal_abort(
            &mut audit_state,
            AbortReason::IntegrityCheckFailed,
            format!("trust files: {e}"),
        );
    }
    // Sandbox preparation. The proxy's listener is bound first so its port is known.
    #[cfg(target_os = "macos")]
    let listener = std::net::TcpListener::bind(("127.0.0.1", claim.proxy_port()));
    #[cfg(target_os = "linux")]
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0));
    let listener = match listener {
        Ok(l) => l,
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::SinkOpenFailed,
                format!("cannot bind the proxy listener: {e}"),
            );
        }
    };
    let proxy_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let use_pty = interactive && pty::use_pty(interactive, terminal.foreground());
    let pty_pair = if use_pty {
        match pty::open_pty(Some(0)) {
            Ok(p) => Some(p),
            Err(e) => {
                return seal_abort(
                    &mut audit_state,
                    AbortReason::SinkOpenFailed,
                    format!("cannot open a pty: {e}"),
                );
            }
        }
    } else if detached {
        // A supervisor-owned pty with default attributes (PROC-PTY-009).
        match pty::open_pty(None) {
            Ok(p) => Some(p),
            Err(e) => {
                return seal_abort(
                    &mut audit_state,
                    AbortReason::SinkOpenFailed,
                    format!("cannot open a pty: {e}"),
                );
            }
        }
    } else {
        None
    };
    // An interactive session's pty, on the developer's terminal.
    let terminal_pty = pty_pair.is_some() && !detached;
    // @spec PROC-PTY-009, PROC-PTY-010
    let detached_pty = match (&pty_pair, detached) {
        (Some(p), true) => match crate::detach::dup(p.master.as_raw_fd()) {
            Ok(m) => Some(crate::detach::DetachedPty::start(
                m,
                sandbox_core::dash::screen::clamp_size(
                    args.pty_size.unwrap_or(crate::detach::DEFAULT_SIZE).0,
                    args.pty_size.unwrap_or(crate::detach::DEFAULT_SIZE).1,
                ),
                audit.dash.clone(),
            )),
            Err(e) => {
                return seal_abort(
                    &mut audit_state,
                    AbortReason::SinkOpenFailed,
                    format!("cannot open a pty: {e}"),
                );
            }
        },
        _ => None,
    };
    // The control socket for `muzzle dash`, bound before spawn (DASH-REG-001); without one the
    // session runs and says why once (DASH-REG-003).
    // Nothing of it reaches the agent: the listener and lock are close-on-exec and no path or
    // token goes in its environment (DASH-SEC-006).
    // @spec DASH-REG-001, DASH-REG-003, DASH-REG-004, DASH-SEC-006
    let mut dash_deny: Vec<PathBuf> = vec![loc.state_dir.join("run")];
    let dash_reg = {
        let start_ns = start_wall
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let agent = Path::new(&args.command[0])
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let facts = sandbox_core::dash::proto::Facts {
            session: session_id.clone(),
            sigil: sigil.clone(),
            name: args.name.clone().unwrap_or_default(),
            desc: args.desc.clone().unwrap_or_default(),
            project: root.to_string_lossy().into_owned(),
            agent: sandbox_core::gate::ui::sanitize(&agent, usize::MAX),
            argc: args.command.len().saturating_sub(1),
            pid: std::process::id() as i32,
            start_ns,
            interactive: terminal_pty,
            detached,
        };
        crate::dashlink::register(
            &loc.state_dir,
            snapshot.get("XDG_RUNTIME_DIR").map(PathBuf::from),
            facts,
        )
    };
    let dash_note = match &dash_reg {
        Ok(_) => serde_json::Value::String("bound".into()),
        Err(cause) => {
            eprint(&format!(
                "muzzle: warning: no control socket for muzzle dash: {cause}\n"
            ));
            serde_json::Value::String(format!("unavailable: {cause}"))
        }
    };
    let (dash_listener, dash_facts, reg_guard) = match dash_reg {
        Ok(r) => {
            if let Some(n) = &r.fallback {
                dash_deny.push(n.clone());
            }
            (
                Some(r.listener),
                Some(r.facts),
                crate::dashlink::RegGuard(r.reg),
            )
        }
        Err(_) => (
            None,
            None,
            crate::dashlink::RegGuard(Arc::new(Mutex::new(None))),
        ),
    };
    let mut spec = SandboxSpec::from_policy(
        &policy,
        proxy_port,
        tmp_dir.clone(),
        pty_pair.as_ref().map(|p| p.slave_path.clone()),
    );
    // The run dirs: never readable or connectable from the sandbox (DASH-SEC-001).
    // @spec DASH-SEC-001
    for d in &dash_deny {
        spec.deny_connect.push(d.clone());
        if let Ok(c) = std::fs::canonicalize(d)
            && c != *d
        {
            spec.deny_connect.push(c);
        }
    }
    spec.unsafe_no_kernel_sandbox = args.unsafe_no_kernel_sandbox;
    #[cfg(target_os = "macos")]
    {
        (
            spec.loopback_closed,
            spec.tmp_existing,
            spec.user_temp_existing,
        ) = snapshots.join().unwrap_or((None, None, None));
    }
    // A private /tmp where user namespaces work, unless a grant already covers /tmp.
    // @spec LNX-TMP-001
    #[cfg(target_os = "linux")]
    {
        spec.private_tmp = !args.unsafe_no_kernel_sandbox
            && !sandbox_linux::privtmp::conflicts(&spec)
            && sandbox_linux::privtmp::available(&loc.state_dir).is_ok();
    }
    let claude = policy
        .presets
        .iter()
        .any(|p| p == "claude-code")
        .then(|| seed::claude_config(&home, &snapshot));
    if let Some(c) = &claude
        && c.write_dir.is_dir()
        && !spec.write.contains(&c.write_dir)
    {
        spec.write.push(c.write_dir.clone());
    }
    // @spec CLI-PRE-010
    if policy.presets.iter().any(|p| p == "java")
        && let Some(j) = seed::java_home(&home, &snapshot, Platform::host())
        && !spec.read.contains(&j)
    {
        spec.read.push(j);
    }
    // Toolchains found from PATH, read-only, secrets carved out.
    // @spec CLI-TC-001, CLI-TC-003
    {
        let tc = crate::toolchains::Ctx::for_session(&loc, &root, Platform::host());
        let roots = crate::toolchains::resolve(
            &tc,
            &snapshot,
            Some(&loc.cache_dir.join("path-roots")),
            &crate::toolchains::Limits::default(),
            std::time::SystemTime::now(),
        );
        for g in roots.read_grants() {
            if !spec.read.contains(&g) {
                spec.read.push(g);
            }
        }
    }
    // The muzzle binary itself, so nested runs pass through (CLI-NEST-004).
    if let Ok(exe) = std::env::current_exe().and_then(std::fs::canonicalize)
        && !spec.read.contains(&exe)
    {
        spec.read.push(exe);
    }
    let published = Arc::new(PublishedPorts::default());
    let loopback = Arc::new(SessionLoopback {
        listed: policy
            .network
            .loopback_ports
            .iter()
            .map(|r| r.value)
            .collect(),
        #[cfg(target_os = "linux")]
        bound: Arc::default(),
        #[cfg(target_os = "macos")]
        marker: claim.marker().to_path_buf(),
        #[cfg(target_os = "macos")]
        tracked: Mutex::new(vec![]),
        // Start times have µs resolution; the clock read before spawn may round up.
        #[cfg(target_os = "macos")]
        since_us: sandbox_macos::track::epoch_us(start_wall).saturating_sub(1_000),
    });

    #[cfg(target_os = "linux")]
    let (mut sandbox, applied) = {
        let layers = det.layers.clone().unwrap_or_default();
        let a = audit.clone();
        let p = published.clone();
        let hooks = sandbox_linux::sandbox::Hooks {
            audit: Some(Arc::new(move |ev| {
                a.send(ev);
            })),
            on_proxy_connect: Some(Arc::new(move |port| {
                p.0.lock().unwrap_or_else(|e| e.into_inner()).insert(port);
            })),
            bound: Some(loopback.bound.clone()),
        };
        match sandbox_linux::sandbox::LinuxSandbox::prepare(&spec, &layers, hooks) {
            Ok(x) => x,
            Err(e) => {
                return seal_abort(
                    &mut audit_state,
                    AbortReason::KernelUnsupported,
                    e.to_string(),
                );
            }
        }
    };
    #[cfg(target_os = "macos")]
    let (mut sandbox, applied) = {
        use sandbox_macos::cache::Backend;
        let backend = if Backend::System.has_private_api() {
            Backend::System
        } else {
            Backend::PublicOnly
        };
        let slot = sandbox_macos::profile::SlotValues {
            proxy_port,
            tmp_dir: tmp_dir.clone(),
            marker: claim.marker().to_path_buf(),
        };
        let profile = sandbox_macos::profile::generate(
            &spec,
            &slot,
            &sandbox_macos::profile::Host::detect_cached(
                &loc.state_dir,
                snapshot.get("DEVELOPER_DIR").map(Path::new),
            ),
        );
        match sandbox_macos::cache::prepare(
            backend,
            &loc.state_dir,
            claim.index(),
            &sandbox_macos::platform::os_build(),
            &profile.text,
        ) {
            Ok((prep, warnings)) => {
                let routed = sandbox_warnings(claim.warning(), &warnings);
                for w in routed.print {
                    notices.emit(Notice {
                        severity: Severity::Warning,
                        text: w,
                        fix: None,
                    });
                }
                let mut skipped = spec.skipped.clone();
                skipped.extend(profile.skipped.clone());
                let applied = sandbox_core::spec::Applied {
                    mechanisms: vec!["seatbelt".into()],
                    skipped,
                    warnings: routed.record,
                    lost: det.lost.clone(),
                };
                (
                    sandbox_macos::sandbox::MacSandbox::new(prep, backend),
                    applied,
                )
            }
            Err(e) => {
                return seal_abort(
                    &mut audit_state,
                    AbortReason::KernelUnsupported,
                    e.to_string(),
                );
            }
        }
    };
    {
        let mut ev = applied.event(now_ns(t0));
        ev.data.insert("control_socket".into(), dash_note);
        audit.send(ev);
    }

    // Proxy.
    let (upstream, up_warnings) = egress::upstream::from_env(&snapshot);
    for w in up_warnings {
        notices.emit(Notice {
            severity: Severity::Warning,
            text: w.trim_start_matches("muzzle: ").to_string(),
            fix: None,
        });
    }
    let token_hub = audit.clone();
    let token = egress::auth::ProxyToken::generate(&|t| {
        token_hub
            .handle
            .register_secret("proxy_token", t.as_bytes())
    });
    let token_value = token.value().to_string();
    let implicit = cred::implicit_allows(&creds);
    let mut allow: Vec<DomainPattern> = policy
        .network
        .allow
        .iter()
        .map(|r| r.value.clone())
        .collect();
    allow.extend(implicit.iter().map(|(_, h)| h.clone()));
    let credential_hosts: Vec<DomainPattern> = creds
        .iter()
        .flat_map(|c| c.destinations.iter().map(|d| d.host.clone()))
        .collect();
    let inspection_hosts = gate::inspection_hosts(&rules);
    let resolver = Arc::new(cred::source::Resolver::start(
        &creds,
        &snapshot,
        os_store(&snapshot),
        hub.clone(),
    ));
    // Keychain items macOS will ask the password for: say so, and in an interactive session
    // ask now, while the developer is at the terminal, not minutes into the agent's work.
    // @spec CRED-SRC-011, CRED-SRC-012
    #[cfg(target_os = "macos")]
    {
        let store = crate::ostore::System::new(&snapshot);
        let prompting = crate::secret::keychain_prompts(
            creds.iter().map(|c| (c.name.as_str(), &c.source)),
            &store,
        );
        for name in &prompting {
            notices.emit(Notice {
                severity: Severity::Warning,
                text: crate::secret::keychain_prompt_notice(name),
                fix: None,
            });
        }
        if terminal_pty {
            for name in &prompting {
                let _ = resolver.resolve_now(name);
            }
        }
    }
    let broker = Arc::new(Broker::new(creds.clone(), &key, resolver, hub.clone()));
    *hub.broker.lock().unwrap_or_else(|e| e.into_inner()) = Some(broker.clone());
    let unknown_deny = policy.network.unknown == Unknown::Deny;
    // The supervise loop blocks on this: signals, and wake-ups from stop and overlay calls.
    let mut waiter = SignalWaiter::new().ok();
    let waker = waiter.as_ref().map(SignalWaiter::waker);
    let overlay_rx: Option<Receiver<OverlayCall>>;
    let overlay: Arc<dyn Overlay> = if terminal_pty {
        let (tx, rx) = channel();
        overlay_rx = Some(rx);
        Arc::new(OverlayBridge {
            tx: Mutex::new(tx),
            waker: waker.clone(),
        })
    } else if let Some(dp) = &detached_pty {
        overlay_rx = None;
        Arc::new(crate::detach::DetachedOverlay(dp.clone()))
    } else {
        overlay_rx = None;
        Arc::new(NoOverlay)
    };
    let gate_cfg = GateConfig {
        interactive: terminal_pty,
        unknown_deny,
        prompt_timeout: Duration::from_secs(policy.prompt_timeout.unwrap_or(60) as u64),
        sigil: sigil.clone(),
        dash_timeout: policy
            .dash_prompt_timeout
            .map_or(GateConfig::default().dash_timeout, |s| {
                Duration::from_secs(s as u64)
            }),
        ..GateConfig::default()
    };
    let gate_engine = Arc::new(Gate::new(rules, gate_cfg, overlay, hub.clone()));
    if let Some(dp) = &detached_pty {
        dp.set_gate(gate_engine.clone());
    }
    // `stop` from a client (DASH-STOP-001), seen by the supervise loop.
    let stop_requested = Arc::new(AtomicBool::new(false));
    let mut session_name = args.name.clone().unwrap_or_default();
    *hub.gate.lock().unwrap_or_else(|e| e.into_inner()) = Some(gate_engine.clone());
    // The control socket serves from here; the agent's pid is known after spawn.
    let agent_pid = Arc::new(std::sync::atomic::AtomicI32::new(0));
    if let (Some(l), Some(f)) = (dash_listener, dash_facts) {
        let pids: Box<dyn Fn() -> Vec<i32> + Send + Sync> = {
            let agent = agent_pid.clone();
            #[cfg(target_os = "macos")]
            let lb = loopback.clone();
            Box::new(move || {
                let p = agent.load(Ordering::Relaxed);
                if p <= 0 {
                    return vec![];
                }
                let mut v = vec![p];
                #[cfg(target_os = "linux")]
                v.extend(sandbox_linux::track::descendants_of(p));
                #[cfg(target_os = "macos")]
                v.extend(
                    lb.tracked
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .filter(|q| **q != p),
                );
                v
            })
        };
        let (a1, a2, a3) = (audit.clone(), audit.clone(), audit.clone());
        let hooks = Arc::new(crate::dashlink::Hooks {
            reg: reg_guard.0.clone(),
            facts: Mutex::new(f.clone()),
            audit: Box::new(move |ev| {
                a1.send(ev);
            }),
            set_name: Box::new(move |n, d| a2.handle.set_name(n, d)),
            degraded: Box::new(move || a3.handle.is_degraded()),
            pids,
            last: Mutex::new(vec![]),
            agent: agent_pid.clone(),
            stop: {
                let (s, w) = (stop_requested.clone(), waker.clone());
                Box::new(move |_pid| {
                    s.store(true, Ordering::SeqCst);
                    if let Some(w) = &w {
                        w.wake();
                    }
                })
            },
            // @spec GATE-Q-012, CLI-INT-003
            attach_changed: {
                let g = gate_engine.clone();
                Box::new(move |on| g.set_terminal(on))
            },
        });
        session_name = f.name.clone();
        audit.handle.set_name(&f.name, &f.desc);
        // SAFETY: getuid has no failure mode.
        let ctl = crate::control::Control::start(
            l,
            crate::control::ControlConfig::new(unsafe { libc::getuid() }, loc.state_dir.clone()),
            gate_engine.clone(),
            f,
            Arc::new(crate::control::OsPeers),
            hooks,
        );
        audit.dash.set(ctl);
        if let Some(dp) = &detached_pty {
            audit.dash.set_attach_port(dp.clone());
        }
    }
    let cfg = ProxyConfig {
        listen: Listen::Adopt(listener),
        token,
        allow: allow.clone(),
        credential_hosts,
        inspection_hosts,
        upstream,
        ca: ca.clone(),
        extra_roots: extra_roots.clone(),
        lookup: Arc::new(egress::dns::Platform),
        dns: Default::default(),
        dialer: Arc::new(egress::proxy::Direct),
        peer_ports: if cfg!(target_os = "linux") {
            Some(published.clone() as Arc<dyn egress::auth::PeerPorts>)
        } else {
            None
        },
        loopback: Some(loopback.clone() as Arc<dyn egress::proxy::Loopback>),
        // @spec EGR-MODE-002
        peek_timeout: egress::mode::PEEK_TIMEOUT,
    };
    let proxy = match Proxy::start(cfg, hub.clone()) {
        Ok(p) => p,
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::SinkOpenFailed,
                format!("cannot start the proxy: {e}"),
            );
        }
    };
    let _ = hub.nodes.set(NodeLookup {
        proxy: proxy.addr(),
        token: token_value.clone(),
        ca_der: ca.cert_der(),
        published: cfg!(target_os = "linux").then(|| published.clone()),
    });

    // Guard snapshot and watches.
    let review_globs: Vec<String> = policy
        .guard_review_paths
        .iter()
        .map(|r| r.value.clone())
        .collect();
    let guard = match Guard::start(
        &root,
        &loc.state_dir,
        &session_id,
        &review_globs,
        WatchMode::Native,
        hub.clone(),
    ) {
        Ok(g) => Some(g),
        // Never unguarded: a hook the agent plants would run on the host (GATE-GRD-025).
        // @spec GATE-GRD-025
        Err(e) => {
            return seal_abort(
                &mut audit_state,
                AbortReason::GuardUnavailable,
                guard_start_error(&e),
            );
        }
    };

    // Startup line and banner.
    let banner = args
        .unsafe_no_kernel_sandbox
        .then(|| output::unsafe_banner(&det.lost));
    if let Some(b) = &banner {
        eprint(b);
    }
    for l in &det.startup_lines {
        eprint(&format!("{l}\n"));
    }
    let info = StartupInfo {
        session_id: session_id.clone(),
        sigil: sigil.clone(),
        presets: policy.presets.clone(),
        hosts: allow.len(),
        credentials: creds
            .iter()
            .map(|c| {
                (
                    c.name.clone(),
                    c.destinations.iter().map(|d| d.host.to_string()).collect(),
                )
            })
            .collect(),
        // A detached session asks whenever a terminal is attached (CLI-INT-003).
        interactive: interactive || detached,
        suggest_init: !has_file && preset_hint.is_none(),
    };
    eprint(&format!("{}\n", output::startup_line(&info, args.quiet)));

    // The agent's environment and command.
    let git_rewrites = egress::git::ssh_rewrites(&allow);
    let proxy_env = egress::env::agent_env(
        &token_value,
        proxy_port,
        &trust_dir,
        &snapshot,
        &git_rewrites,
        // macOS: loopback HTTP goes through the proxy, which reaches the agent's own servers.
        cfg!(target_os = "macos"),
    );
    let removed: Vec<OsString> = proxy_env
        .iter()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| OsString::from(k))
        .collect();
    let mut contributions: Vec<(sandbox_core::proc::env::EnvSource, String, String)> = vec![];
    use sandbox_core::proc::env::EnvSource;
    contributions.extend(
        proxy_env
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|v| (EnvSource::Proxy, k.clone(), v.clone()))),
    );
    contributions.extend(
        plan.set
            .iter()
            .map(|(k, v)| (EnvSource::Credentials, k.clone(), v.clone())),
    );
    #[cfg(target_os = "linux")]
    contributions.extend(
        sandbox
            .env()
            .into_iter()
            .map(|(k, v)| (EnvSource::Platform, k, v)),
    );
    #[cfg(target_os = "macos")]
    contributions.extend(
        claim
            .env()
            .into_iter()
            .map(|(k, v)| (EnvSource::Platform, k, v)),
    );
    contributions.push((EnvSource::Cli, crate::nest::VAR.into(), session_id.clone()));
    // Joined before the environment is built; if the thread couldn't start or panicked, the same
    // work runs here (both are safe to repeat).
    let tool_dirs = tool_dirs
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| seed::tool_dirs(home.clone(), snapshot.clone(), tmp_dir.clone()));
    contributions.extend(
        tool_dirs
            .env
            .into_iter()
            .map(|(k, v)| (EnvSource::Cli, k, v)),
    );
    // @spec CLI-BASE-016
    for text in tool_dirs.notices {
        notices.emit(Notice {
            severity: Severity::Warning,
            text,
            fix: None,
        });
    }
    // @spec CLI-BASE-005, CLI-BASE-006, CLI-BASE-007, CLI-BASE-008
    let caches = seed::cache_env(
        Platform::host(),
        &home,
        &loc.cache_home,
        &loc.data_home,
        &tmp_dir,
        &spec.write,
        &snapshot,
        seed::same_device(&root, &tmp_dir),
    );
    // @spec CLI-BASE-020
    let store_strip = seed::store_dir_strip(&caches, &snapshot);
    if let Some((_, dir)) = caches.iter().find(|(k, _)| k == "CARGO_HOME")
        && let Some(text) =
            seed::cargo_home(&home, &seed::cargo_real(&home, &snapshot), Path::new(dir))
    {
        notices.emit(Notice {
            severity: Severity::Warning,
            text,
            fix: None,
        });
    }
    // The JVM, Maven and (when its home is the session's) Gradle reach the proxy
    // (CLI-BASE-009..011). A file that can't be written costs only that tool's network access.
    // @spec CLI-BASE-009, CLI-BASE-010, CLI-BASE-011
    contributions.extend(
        seed::java_env(Platform::host(), &tmp_dir, proxy_port, &snapshot)
            .into_iter()
            .map(|(k, v)| (EnvSource::Cli, k, v)),
    );
    let _ = seed::maven_settings(&tmp_dir, proxy_port, &token_value);
    if let Some((_, g)) = caches.iter().find(|(k, _)| k == "GRADLE_USER_HOME") {
        use std::os::unix::fs::DirBuilderExt;
        let g = Path::new(g);
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(g);
        let _ = seed::gradle_properties(g, proxy_port, &token_value);
    }
    contributions.extend(caches.into_iter().map(|(k, v)| (EnvSource::Cli, k, v)));
    if let Some(c) = &claude
        && let Some((k, v)) = &c.set_env
    {
        contributions.push((EnvSource::Cli, k.clone(), v.clone()));
    }
    if claude.is_some() {
        contributions.extend(
            seed::claude_env(&tmp_dir)
                .into_iter()
                .map(|(k, v)| (EnvSource::Cli, k, v)),
        );
    }
    let inherited: Vec<(OsString, OsString)> = snapshot
        .0
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let strip = |k: &OsStr| {
        plan.remove.iter().any(|r| r == k)
            || removed.iter().any(|r| r == k)
            || store_strip.iter().any(|r| r == k)
    };
    let agent_env = sandbox_core::proc::env::build_agent_env(&inherited, &strip, &contributions);
    let program = resolve_program(&args.command[0], &snapshot);
    let cmd = Command {
        program: cstr(program.as_os_str().as_bytes()),
        argv: args.command.iter().map(|a| cstr(a.as_bytes())).collect(),
        env: agent_env
            .iter()
            .map(|(k, v)| {
                let mut b = k.clone().into_vec();
                b.push(b'=');
                b.extend_from_slice(v.as_bytes());
                cstr(&b)
            })
            .collect(),
        cwd: Some(cstr(cwd.as_os_str().as_bytes())),
    };

    // Spawn. A macOS session keeps the Mac from idle sleep until it ends (CLI-RUN-009).
    // @spec CLI-RUN-009
    #[cfg(target_os = "macos")]
    let _awake = sandbox_macos::power::Awake::hold(&format!("muzzle session {session_id}"));
    let terminal_guard = if terminal_pty {
        TerminalGuard::enter_raw(0).ok()
    } else {
        None
    };
    let (master, slave) = match pty_pair {
        Some(p) => (Some(p.master), Some(p.slave)),
        None => (None, None),
    };
    // Pre-spawn setup ends here (CLI-PERF-002); `t0` was taken on entering `run`, after argument
    // parsing and the password-database lookup.
    let setup_ns = t0.elapsed().as_nanos() as u64;
    let spawned = spawn::spawn(&cmd, SpawnOptions { pty_slave: slave }, &mut sandbox);
    let pid = match spawned {
        Ok(s) => {
            agent_pid.store(s.pid, Ordering::Relaxed);
            s.pid
        }
        Err(SpawnError::Child {
            stage: ChildStage::Exec,
            errno,
        }) => {
            drop(terminal_guard);
            let in_read_grant = policy
                .filesystem
                .read
                .iter()
                .chain(policy.filesystem.write.iter())
                .any(|r| program.starts_with(&r.path));
            let plan = sandbox_core::proc::exit::plan_exit(&AgentOutcome::ExecFailed {
                errno,
                path: program.clone(),
                in_read_grant,
            });
            if let Some(m) = &plan.message {
                eprint(&format!("muzzle: {m}\n"));
            }
            proxy.stop_accepting();
            proxy.close_all();
            if let Some(g) = guard {
                g.stop();
            }
            if let Some(w) = audit_state.writer.take() {
                w.seal(events::session_end(now_ns(t0), plan.code, now_ns(t0), None));
            }
            return plan.code;
        }
        Err(e) => {
            drop(terminal_guard);
            return seal_abort(
                &mut audit_state,
                AbortReason::KernelUnsupported,
                format!("cannot start the agent: {e}"),
            );
        }
    };
    notices.spawned();
    // @spec DASH-DET-002
    if detached {
        crate::detach::report_spawned(&session_id, &session_name);
    }

    // Deferred work: background trust rebuild, git-config conflict scan, ancestor-env scan.
    if trust_state == egress::trust::Startup::RebuildInBackground {
        let (td, roots, der, key) = (
            trust_dir.clone(),
            extra_roots.clone(),
            ca.cert_der(),
            key_now.clone(),
        );
        std::thread::Builder::new()
            .name("muzzle-trust-rebuild".into())
            .spawn(move || {
                let _ = egress::trust::rebuild(
                    &td,
                    &roots,
                    &egress::trust::platform_roots(),
                    &der,
                    &key,
                );
            })
            .ok();
    }
    {
        let hosts: Vec<String> = allow.iter().map(|h| h.to_string()).collect();
        for f in [home.join(".gitconfig"), root.join(".git/config")] {
            if let Ok(text) = std::fs::read_to_string(&f) {
                for c in egress::git::conflicts(&f, &text, &hosts) {
                    notices.emit(Notice {
                        severity: Severity::Warning,
                        text: c.trim_start_matches("muzzle: ").to_string(),
                        fix: None,
                    });
                }
            }
        }
        let mut warner = cred::warn::Warner::new(Platform::host(), policy.warnings.clone());
        let mut grants: Vec<PathBuf> = policy
            .filesystem
            .read
            .iter()
            .map(|r| r.path.clone())
            .collect();
        grants.extend(policy.filesystem.write.iter().map(|r| r.path.clone()));
        for w in warner
            .env_credentials(&creds)
            .into_iter()
            .chain(warner.agent_credential_files(&home, &grants))
        {
            notices.emit(Notice {
                severity: Severity::Warning,
                text: w.text.trim_start_matches("muzzle: ").to_string(),
                fix: None,
            });
        }
    }

    // Supervise until the agent exits or a signal ends the session.
    #[cfg(target_os = "linux")]
    let mut tracker = sandbox_linux::track::LinuxTracker::new(pid);
    #[cfg(target_os = "macos")]
    let mut tracker = match sandbox_macos::track::MacTracker::new(
        pid,
        claim.marker().to_path_buf(),
        start_wall,
    ) {
        Ok(t) => t,
        Err(e) => {
            // SAFETY: killing the agent's group we just created.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            return seal_abort(
                &mut audit_state,
                AbortReason::KernelUnsupported,
                format!("cannot track the agent: {e}"),
            );
        }
    };
    // A detached session's master is read by its own threads (PROC-PTY-010).
    let mut relay = master.filter(|_| terminal_pty).map(|m| Relay::new(0, 1, m));
    let mut stopped = false;
    let mut paused = false;
    // Tracker events wake the loop too (macOS: the tracker's kqueue); if they can't, it polls.
    #[cfg(target_os = "macos")]
    let watched = waiter
        .as_ref()
        .is_some_and(|w| w.watch_fd(tracker.fd()).is_ok());
    #[cfg(target_os = "linux")]
    let watched = true;
    let wake_fds = waiter
        .as_ref()
        .map(SignalWaiter::poll_fds)
        .unwrap_or_default();
    loop {
        // Block until something happens: a signal (the agent's exit included, as SIGCHLD), a
        // wake-up (stop, an overlay call), terminal I/O or a tracker event; the timeout is only a
        // fallback, or the next ledger sample (PROC-TRACK-006).
        let wait = if waiter.is_none() || !watched {
            Duration::from_millis(10)
        } else {
            #[cfg(target_os = "macos")]
            {
                tracker.until_sample().min(IDLE_WAIT)
            }
            #[cfg(target_os = "linux")]
            IDLE_WAIT
        };
        // Whether the signal wait below blocks: not after the relay already waited.
        let mut block = relay.is_none();
        if let Some(r) = relay.as_mut() {
            match r.pump_with(wait, &wake_fds) {
                Ok(RelayEvent::InputEof) => break,
                // The master hung up: the relay returns at once from now on.
                Ok(RelayEvent::Hangup) => block = true,
                _ => {}
            }
            if let Some(rx) = &overlay_rx {
                while let Ok((req, reply)) = rx.try_recv() {
                    let out = match req {
                        OverlayReq::Open => {
                            paused = r.pause_output().is_ok();
                            None
                        }
                        OverlayReq::Write(b) => {
                            let _ = r.overlay_write(&b);
                            None
                        }
                        OverlayReq::Read(t) => {
                            let mut buf = [0u8; 64];
                            match r.overlay_read(&mut buf, t) {
                                Ok(n) if n > 0 => Some(buf[..n].to_vec()),
                                _ => None,
                            }
                        }
                        OverlayReq::Close => {
                            if paused {
                                let _ = r.resume();
                                paused = false;
                            }
                            None
                        }
                        OverlayReq::FullScreen => r.modes().alt_screen.then(Vec::new),
                        OverlayReq::Nudge => {
                            let _ = gate::ui::nudge(r.master(), &|| unsafe {
                                libc::kill(-pid, libc::SIGWINCH);
                            });
                            None
                        }
                    };
                    let _ = reply.send(out);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = tracker.poll(Duration::ZERO);
            *loopback.tracked.lock().unwrap_or_else(|e| e.into_inner()) = tracker.tracked();
        }
        let sig = match waiter.as_mut() {
            Some(w) => w
                .next(if block { wait } else { Duration::ZERO })
                .ok()
                .flatten(),
            None => {
                if block {
                    std::thread::sleep(wait);
                }
                None
            }
        };
        let mut stop = false;
        // @spec DASH-STOP-001
        if !stopped && stop_requested.load(Ordering::SeqCst) {
            stopped = true;
            tracker.signal_group(libc::SIGTERM);
            stop = true;
        }
        // A detached session has no relay: its signals are handled as non-interactive,
        // attached or not.
        // @spec PROC-SIG-004
        if let Some(s) = sig {
            match signals::signal_action(s, pty_pair_present(&relay)) {
                SignalAction::Forward => {
                    tracker.signal_group(s);
                }
                SignalAction::ForwardAndShutdown => {
                    tracker.signal_group(s);
                    stop = true;
                }
                SignalAction::Suspend => lifecycle::suspend(terminal_guard.as_ref(), &mut tracker),
                SignalAction::Resume => {
                    lifecycle::resume(terminal_guard.as_ref(), relay.as_mut(), 0, &mut tracker)
                }
                SignalAction::ForwardAndStop => {
                    tracker.signal_group(s);
                    // SAFETY: stopping ourselves alongside the agent.
                    unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
                }
                SignalAction::Resize => {
                    if let Some(r) = relay.as_mut() {
                        let _ = r.propagate_winsize(0);
                    }
                }
                SignalAction::Reap => tracker.reap(),
                SignalAction::Ignore => {}
            }
        }
        tracker.reap();
        if stop || tracker.agent_reaped() {
            break;
        }
    }
    if let Some(r) = relay.as_mut() {
        let _ = r.drain_after_reap();
    }

    // Shutdown.
    let set = settings::derive(policy.shutdown_grace, &policy.audit);
    let report = {
        let mut hooks = Stop {
            proxy: &proxy,
            hub: &hub,
            relay: relay.as_mut(),
            terminal: terminal_guard.as_ref(),
        };
        lifecycle::shutdown(
            &mut tracker,
            &mut hooks,
            ShutdownConfig {
                grace: set.shutdown_grace,
                max_rounds: 50,
                poll: Duration::from_millis(20),
            },
        )
    };
    drop(terminal_guard);
    audit.send(report.event(now_ns(t0)));
    let status = agent_status(&tracker);
    let outcome = status
        .map(outcome_of)
        .unwrap_or(AgentOutcome::Signaled(libc::SIGKILL));
    let guard_report = guard.as_ref().map(|g| g.final_sweep());
    proxy.close_all();
    *hub.gate.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if let Some(g) = guard {
        g.stop();
    }
    let degraded = audit.handle.is_degraded();
    let plan_code = sandbox_core::proc::exit::plan_exit(&outcome).code;
    // Clients get `ended` and are closed before the seal, so it records them (DASH-PROTO-005).
    audit.dash.end(
        plan_code,
        sandbox_core::dash::proto::Summary {
            allowed: counts.allowed.load(Ordering::Relaxed),
            denied: counts.denied.load(Ordering::Relaxed),
            prompts: counts
                .prompts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .sum(),
            // @spec GATE-GRD-026
            guard: guard_report.as_ref().and_then(|r| {
                let (q, v) = (r.quarantined.len() as u64, r.reverted.len() as u64);
                (q + v > 0).then_some(sandbox_core::dash::proto::GuardCounts {
                    quarantined: q,
                    reverted: v,
                })
            }),
        },
    );
    let seal = audit_state.writer.take().map(|w| {
        let mut end = events::session_end(now_ns(t0), plan_code, now_ns(t0), Some(setup_ns));
        if stopped {
            end.data.insert("reason".into(), "stopped".into());
        }
        w.seal(end)
    });
    // After the seal, so the index holds the session first (DASH-REG-005).
    reg_guard.remove();
    let _ = sandbox_core::audit::store::prune(&sessions_dir, SystemTime::now(), set.retention);
    // Read-only directories (Go's module cache) included (LNX-TMP-005).
    // @spec LNX-TMP-005
    #[cfg(target_os = "linux")]
    let _ = sandbox_core::fsclean::remove_tree(&tmp_dir);
    #[cfg(target_os = "linux")]
    sandbox_linux::privtmp::remove(&tmp_dir);
    // Emptied now, outside pre-spawn setup, so the next session's claim finds it empty.
    #[cfg(target_os = "macos")]
    claim.empty_tmp();

    // Summary and exit status.
    let seal_status = match seal.as_ref().map(|s| s.status) {
        Some(SealStatus::Sealed) if degraded => "sealed (audit degraded)",
        Some(SealStatus::Sealed) => "sealed",
        Some(SealStatus::Aborted) => "aborted",
        Some(SealStatus::SealFailed) | None => "seal_failed",
    };
    let audit_failure = if degraded {
        Some("audit_degraded")
    } else if seal_status == "seal_failed" {
        Some("seal_failed")
    } else {
        None
    };
    let (exit_plan, failure_line) = exit::after_agent(&outcome, audit_failure);
    let exit_text = match &outcome {
        AgentOutcome::Exited(c) => format!("exit {c}"),
        AgentOutcome::Signaled(s) => format!("killed by {}", lifecycle::signal_name(*s)),
        AgentOutcome::ExecFailed { .. } => "not started".into(),
    };
    let mut denied_hosts: Vec<(String, u64)> = counts
        .denied_hosts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    denied_hosts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut denied_loopback: Vec<(String, u64)> = counts
        .denied_loopback
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    denied_loopback.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut prompts: Vec<(String, u64)> = counts
        .prompts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    prompts.sort();
    let guard_items = guard_report.as_ref().map_or(0, |r| {
        (r.quarantined.len() + r.reverted.len() + r.review_changed.len()) as u64
    });
    let mut held = notices.held();
    if let Some(l) = failure_line {
        held.push(Notice {
            severity: Severity::Error,
            text: l.trim_start_matches("muzzle: ").to_string(),
            fix: None,
        });
    }
    let summary = SummaryInput {
        session_id: session_id.clone(),
        duration: t0.elapsed(),
        exit: exit_text,
        allowed: counts.allowed.load(Ordering::Relaxed),
        denied: counts.denied.load(Ordering::Relaxed),
        prompts,
        injections: counts.injections.load(Ordering::Relaxed),
        denied_hosts,
        denied_loopback,
        denied_actions: counts
            .denied_actions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
        foreign_hints: broker
            .foreign_summary()
            .into_iter()
            .map(|(h, c)| format!("a request to {h} carried a credential for {c}"))
            .collect(),
        guard_items,
        notices: held,
        seal: seal_status.into(),
        unsafe_banner: banner,
    };
    if let Some(s) = output::summary(&summary, args.quiet) {
        eprint(&s);
    }
    if let Some(a) = seal.as_ref().and_then(|s| s.anchor_line.clone()) {
        eprint(&format!("{a}\n"));
    }
    drop(stderr);
    if let Some(sig) = exit_plan.raise.filter(|_| !detached) {
        // SAFETY: restore the default action, unblock, and re-raise the agent's death signal.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, sig);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            libc::raise(sig);
        }
    }
    let _ = RawFd::from(0);
    let _ = AsRawFd::as_raw_fd(&std::io::stdin());
    exit_plan.code
}

fn pty_pair_present(relay: &Option<Relay>) -> bool {
    relay.is_some()
}

/// A `Write` over the session's shared stderr.
struct SharedWriter(Arc<Mutex<Box<dyn Write + Send>>>);
impl Write for SharedWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(outcome: &str, decision: &str) -> Event {
        let mut data = serde_json::Map::new();
        data.insert("outcome".into(), outcome.into());
        data.insert("decision".into(), decision.into());
        Event {
            ev_ns: 0,
            ty: EventType::GateDecision,
            data,
        }
    }

    // A gated action's host is already allowed: it is listed as an action, not as a host to
    // add to network.allow.
    // @spec CLI-SUM-001
    #[test]
    fn sum_001_actions_apart_from_hosts() {
        let c = Counts::default();
        let ev = |ty, pairs: &[(&str, serde_json::Value)]| Event {
            ev_ns: 0,
            ty,
            data: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        };
        c.observe(&ev(
            EventType::GateDecision,
            &[
                ("kind", "request".into()),
                ("decision", "deny".into()),
                ("outcome", "denied_noninteractive".into()),
                ("host", "api.github.com".into()),
                ("method", "DELETE".into()),
                ("path", "/repos/a/b".into()),
                (
                    "rules",
                    serde_json::json!([{"id": "github-rest-delete", "action": "prompt"}]),
                ),
            ],
        ));
        c.observe(&ev(
            EventType::NetRequest,
            &[
                ("decision", "deny".into()),
                ("host", "api.github.com".into()),
                ("method", "DELETE".into()),
                ("path", "/repos/a/b".into()),
                ("mode", "intercept".into()),
            ],
        ));
        c.observe(&ev(
            EventType::NetRequest,
            &[
                ("decision", "deny".into()),
                ("host", "example.org".into()),
                ("method", "CONNECT".into()),
                ("path", "/".into()),
                ("mode", "tunnel".into()),
            ],
        ));
        let hosts: Vec<_> = c.denied_hosts.lock().unwrap().keys().cloned().collect();
        assert_eq!(hosts, vec!["example.org".to_string()]);
        assert_eq!(
            c.denied_actions.lock().unwrap().clone(),
            vec![(
                "DELETE api.github.com/repos/a/b (github-rest-delete)".to_string(),
                1
            )]
        );
        assert_eq!(c.denied.load(Ordering::Relaxed), 2);
    }

    // The summary counts prompts the developer saw, by outcome; decisions made without a prompt
    // (no rule matched, a rule's own allow or deny, non-interactive denial) are not prompts.
    // @spec CLI-SUM-001
    #[test]
    fn sum_001_counts_only_prompted_decisions() {
        let c = Counts::default();
        for (o, d) in [
            ("allow", "allow"),
            ("rule_allow", "allow"),
            ("deny", "deny"),
            ("denied_noninteractive", "deny"),
            ("audit_degraded", "deny"),
            ("approve_once", "allow"),
            ("timeout", "deny"),
        ] {
            c.observe(&gate(o, d));
        }
        let mut p: Vec<_> = c.prompts.lock().unwrap().clone().into_iter().collect();
        p.sort();
        assert_eq!(
            p,
            vec![("approve_once".to_string(), 1), ("timeout".to_string(), 1)]
        );
    }
}
