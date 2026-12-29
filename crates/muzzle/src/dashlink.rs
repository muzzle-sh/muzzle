//! A session's side of `muzzle dash`: registering its control socket (DASH-REG, DASH-NAME-001),
//! feeding the control socket what the session sees (DASH-STAT, DASH-UI-005's feed), and the
//! hooks the control socket calls back (DASH-NAME-004, DASH-STAT-004).

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sandbox_core::audit::{Event, EventType};
use sandbox_core::dash::names;
use sandbox_core::dash::proto::{Facts, FeedEntry, FeedKind, Summary};
use sandbox_core::dash::registry::{self, NoRunDir, Registration};
use sandbox_core::dash::status::DenialKey;

use crate::control::{Control, ControlHooks};

fn wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// A bound control socket and its entries.
pub struct Registered {
    pub reg: Arc<Mutex<Option<Registration>>>,
    pub listener: UnixListener,
    pub facts: Facts,
    /// The run dir, when it isn't under the state dir (the sandbox must seal it too).
    pub fallback: Option<PathBuf>,
}

/// Removes the entries when the session returns by any path (DASH-REG-005): after the seal on
/// every path, since each seals before it returns.
pub struct RegGuard(pub Arc<Mutex<Option<Registration>>>);

impl RegGuard {
    // @spec DASH-REG-005
    pub fn remove(&self) {
        if let Some(r) = self.0.lock().unwrap_or_else(|e| e.into_inner()).take() {
            r.remove();
        }
    }
}

impl Drop for RegGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Choose the run dir, sweep it, name the session and register it (DASH-REG-001..006,
/// DASH-NAME-001). `facts.name` empty means "the default name". The error is the warning's
/// cause (DASH-REG-003).
// @spec DASH-REG-001, DASH-REG-002, DASH-REG-003, DASH-REG-006, DASH-NAME-001
pub fn register(
    state_dir: &Path,
    xdg_runtime: Option<PathBuf>,
    mut facts: Facts,
) -> Result<Registered, String> {
    let plat = registry::this_platform(xdg_runtime);
    // SAFETY: getuid has no failure mode.
    let uid = unsafe { libc::getuid() };
    let dir =
        registry::choose_run_dir(state_dir, &facts.session, &plat, uid).map_err(|e| match e {
            NoRunDir::TooLong => format!(
                "the socket path under {} is too long{}",
                state_dir.join("run").display(),
                if cfg!(target_os = "linux") {
                    " and $XDG_RUNTIME_DIR is unset"
                } else {
                    ""
                }
            ),
            NoRunDir::BadRuntimeDir(x) => format!(
                "the socket path under {} is too long and {} isn't a private dir of yours",
                state_dir.join("run").display(),
                x.display()
            ),
        })?;
    let mut dirs = registry::run_dirs_for_dash(state_dir);
    if !dirs.contains(&dir) {
        dirs.push(dir.clone());
    }
    let mut live: Vec<String> = vec![];
    for d in &dirs {
        registry::sweep_stale(d);
        for id in registry::listed(d) {
            if registry::is_live(d, &id)
                && let Some(f) = registry::read_facts(d, &id)
            {
                live.push(f.name);
            }
        }
    }
    if facts.name.is_empty() {
        facts.name = names::default_name(Path::new(&facts.project), &live, &facts.sigil);
    }
    let (reg, listener) = registry::register(state_dir, &dir, &facts)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let fallback = (!dir.starts_with(state_dir)).then(|| dir.clone());
    Ok(Registered {
        reg: Arc::new(Mutex::new(Some(reg))),
        listener,
        facts,
        fallback,
    })
}

/// The path a guard event names: `path` (a hook) or `config_file` (a revert).
/// How long a gate denial waits for its proxy event (they follow at once on one thread).
const GATED_TTL: std::time::Duration = std::time::Duration::from_secs(5);

/// A request's destination as both the gate and the proxy can name it: host without IPv6
/// brackets, and port (a number or a string), falling back to splitting `dest`.
fn dest_key(d: &serde_json::Map<String, serde_json::Value>) -> (String, String) {
    let host = d.get("host").and_then(|v| v.as_str()).unwrap_or("");
    let port = match d.get("port") {
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let dest = d.get("dest").and_then(|v| v.as_str()).unwrap_or("");
    let (dh, dp) = dest.rsplit_once(':').unwrap_or((dest, ""));
    let host = if host.is_empty() { dh } else { host };
    let port = if port.is_empty() {
        dp.to_string()
    } else {
        port
    };
    (
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase(),
        port,
    )
}

// @spec DASH-STAT-006
fn path_of(d: &serde_json::Map<String, serde_json::Value>) -> String {
    // A string, or `{"b64": …}` for a path that isn't UTF-8 (AUD bytes_value): shown lossily.
    let s = |k: &str| -> String {
        match d.get(k) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Object(o)) => o
                .get("b64")
                .and_then(|v| v.as_str())
                .and_then(|b| {
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD.decode(b).ok()
                })
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default(),
            _ => String::new(),
        }
    };
    let p = s("path");
    if p.is_empty() { s("config_file") } else { p }
}

/// The control socket as the rest of the session reaches it.
pub struct DashLink {
    ctl: RwLock<Option<Control>>,
    model_hosts: Vec<&'static str>,
    next: AtomicU64,
    /// This session's guard actions, each an attention item until session end (DASH-STAT-001).
    guard: Mutex<Vec<sandbox_core::dash::status::GuardItem>>,
    /// Gate denials whose proxy event hasn't come yet, by destination: the gate's
    /// `gate.decision` is the denial, and the network event that follows for the same request
    /// isn't counted again (DASH-PROTO-005, DASH-STAT-005).
    /// Keyed by host (brackets dropped) and port, since the gate and the proxy spell an IPv6
    /// `dest` differently; an entry older than `GATED_TTL` is dropped (its proxy event never came).
    gated: Mutex<
        std::collections::HashMap<(String, String), std::collections::VecDeque<std::time::Instant>>,
    >,
}

impl DashLink {
    pub fn new(model_hosts: Vec<&'static str>) -> Arc<DashLink> {
        Arc::new(DashLink {
            ctl: RwLock::new(None),
            model_hosts,
            next: AtomicU64::new(1),
            guard: Mutex::new(vec![]),
            gated: Mutex::new(std::collections::HashMap::new()),
        })
    }
    pub fn set(&self, c: Control) {
        *self.ctl.write().unwrap_or_else(|e| e.into_inner()) = Some(c);
    }
    fn with(&self, f: impl FnOnce(&Control)) {
        if let Some(c) = self.ctl.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            f(c);
        }
    }
    /// The agent's output for the attached terminal, fed to the screen model in the same
    /// order (DASH-ATT-003, -006).
    pub fn output_fed(&self, bytes: &[u8], feed: impl FnOnce(&[u8]) -> Vec<crate::control::Fed>) {
        match self.ctl.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(c) => c.output_fed(bytes, feed),
            // Nothing to send it to: the history events are dropped (the lines stay kept).
            None => drop(feed(bytes)),
        }
    }
    /// Bytes for the attached terminal only (the gate's overlay).
    pub fn output(&self, bytes: &[u8]) {
        self.with(|c| c.output(bytes));
    }
    pub fn set_attach_port(&self, port: Arc<dyn crate::control::AttachPort>) {
        self.with(|c| c.set_attach_port(port));
    }
    pub fn active(&self) -> bool {
        self.ctl.read().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Send `ended` and close every client (DASH-PROTO-005); before the seal, so the
    /// disconnections are in the log.
    pub fn end(&self, exit: i32, summary: Summary) {
        let c = self.ctl.write().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(c) = c {
            c.end(exit, summary);
        }
    }

    /// What an audit event tells the dash: denials and guard actions for the feed, any request
    /// for the status (DASH-STAT-001, DASH-UI-005).
    // @spec DASH-STAT-001, DASH-PROTO-005
    pub fn observe(&self, ev: &Event) {
        if !self.active() {
            return;
        }
        let d = &ev.data;
        let s = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let deny = d.get("decision").and_then(|v| v.as_str()) == Some("deny");
        match ev.ty {
            EventType::NetConnect | EventType::NetRequest => {
                self.with(|c| c.request(0, false));
                let gated = deny && {
                    let mut g = self.gated.lock().unwrap_or_else(|e| e.into_inner());
                    let k = dest_key(d);
                    let now = std::time::Instant::now();
                    let hit = g.get_mut(&k).is_some_and(|q| {
                        while q
                            .front()
                            .is_some_and(|t| now.duration_since(*t) > GATED_TTL)
                        {
                            q.pop_front();
                        }
                        q.pop_front().is_some()
                    });
                    if g.get(&k).is_some_and(|q| q.is_empty()) {
                        g.remove(&k);
                    }
                    hit
                };
                if deny && !gated {
                    let host = if s("host").is_empty() {
                        s("dest")
                    } else {
                        s("host")
                    };
                    let reason = s("reason");
                    let e = FeedEntry {
                        time_ns: wall_ns(),
                        kind: FeedKind::Denial {
                            host: host.clone(),
                            rule: None,
                            plain: sandbox_core::gate::plain_reason(&reason),
                            reason,
                        },
                    };
                    self.with(|c| c.feed(e, Some(DenialKey::Host(host))));
                }
            }
            EventType::GateDecision if deny => {
                let rule = d
                    .get("rules")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|r| r.get("id"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let host = s("host");
                // A network policy denial records `outcome: deny` and its reason apart.
                let reason = match (s("outcome").as_str(), s("reason")) {
                    ("deny", r) if !r.is_empty() => r,
                    (o, _) => o.to_string(),
                };
                {
                    let mut g = self.gated.lock().unwrap_or_else(|e| e.into_inner());
                    let now = std::time::Instant::now();
                    // Drop what expired anywhere, so the map stays small.
                    g.retain(|_, q| {
                        q.retain(|t| now.duration_since(*t) <= GATED_TTL);
                        !q.is_empty()
                    });
                    g.entry(dest_key(d)).or_default().push_back(now);
                }
                let key = match &rule {
                    Some(r) => DenialKey::Rule(r.clone()),
                    None => DenialKey::Host(host.clone()),
                };
                let e = FeedEntry {
                    time_ns: wall_ns(),
                    kind: FeedKind::Denial {
                        host,
                        rule,
                        plain: sandbox_core::gate::plain_reason(&reason),
                        reason,
                    },
                };
                self.with(|c| c.feed(e, Some(key)));
            }
            EventType::GuardQuarantine | EventType::GuardRevert | EventType::GuardReview => {
                let kind = match ev.ty {
                    EventType::GuardQuarantine => "quarantine",
                    EventType::GuardRevert => "revert",
                    _ => "review",
                };
                let path = if s("path").is_empty() {
                    s("config_file")
                } else {
                    s("path")
                };
                let e = FeedEntry {
                    time_ns: wall_ns(),
                    kind: FeedKind::Guard {
                        kind: kind.into(),
                        path,
                        shared: d.get("shared").and_then(|v| v.as_bool()).unwrap_or(false),
                    },
                };
                self.with(|c| c.feed(e, None));
                if ev.ty != EventType::GuardReview {
                    let keys: Vec<String> = d
                        .get("keys")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|k| k.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    self.with(|c| {
                        let reason = sandbox_core::dash::status::guard_reason(
                            kind,
                            &path_of(d),
                            &keys,
                            &c.project(),
                        );
                        let mut g = self.guard.lock().unwrap_or_else(|e| e.into_inner());
                        let n = g.len() as u64 + 1;
                        g.push(sandbox_core::dash::status::GuardItem { n, reason });
                        let items = g.clone();
                        drop(g);
                        c.guard_items(&items);
                    });
                }
            }
            _ => {}
        }
    }

    /// A request about to be forwarded: when it goes to a model host, it is in flight until
    /// the returned observer sees its response end or is dropped (DASH-STAT-002).
    // @spec DASH-STAT-002
    pub fn model_request(self: &Arc<Self>, host: &str) -> Option<ModelObserver> {
        if !self.active() || !crate::control::is_model_request(&self.model_hosts, host, true) {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.with(|c| c.request(id, true));
        Some(ModelObserver {
            link: self.clone(),
            id,
            done: false,
        })
    }
}

pub struct ModelObserver {
    link: Arc<DashLink>,
    id: u64,
    done: bool,
}

impl ModelObserver {
    fn finish(&mut self) {
        if !self.done {
            self.done = true;
            let id = self.id;
            self.link.with(|c| c.request_end(id));
        }
    }
}

impl egress::observe::ResponseObserver for ModelObserver {
    fn limit(&self) -> usize {
        usize::MAX
    }
    fn head(&mut self, _status: u16, _headers: &[(String, Vec<u8>)]) -> egress::observe::Flow {
        egress::observe::Flow::More
    }
    fn body(&mut self, _decoded: &[u8]) -> egress::observe::Flow {
        egress::observe::Flow::More
    }
    fn end(&mut self, _how: egress::observe::Ended) {
        self.finish();
    }
}

impl Drop for ModelObserver {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Applies a new name and description to the audit index.
pub type SetName = Box<dyn Fn(&str, &str) + Send + Sync>;

/// The control socket's hooks into the session.
pub struct Hooks {
    pub reg: Arc<Mutex<Option<Registration>>>,
    pub facts: Mutex<Facts>,
    pub audit: Box<dyn Fn(Event) + Send + Sync>,
    pub set_name: SetName,
    pub degraded: Box<dyn Fn() -> bool + Send + Sync>,
    /// The agent and its live descendants.
    pub pids: Box<dyn Fn() -> Vec<i32> + Send + Sync>,
    pub last: Mutex<Vec<crate::proctree::Proc>>,
    /// The agent's own pid: not a "running" command.
    pub agent: Arc<std::sync::atomic::AtomicI32>,
    /// `stop` from a client (DASH-STOP-001): begin shutdown.
    pub stop: Box<dyn Fn(i32) + Send + Sync>,
    /// A terminal attached or detached (GATE-Q-012).
    pub attach_changed: Box<dyn Fn(bool) + Send + Sync>,
}

impl ControlHooks for Hooks {
    fn audit(&self, ev: Event) {
        (self.audit)(ev);
    }
    // @spec DASH-NAME-004
    fn renamed(&self, name: &str, desc: &str) {
        let mut f = self.facts.lock().unwrap_or_else(|e| e.into_inner());
        f.name = name.to_string();
        f.desc = desc.to_string();
        if let Some(r) = self.reg.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = r.rewrite(&f);
        }
        (self.set_name)(name, desc);
    }
    fn degraded(&self) -> bool {
        (self.degraded)()
    }
    fn stop(&self, client_pid: i32) {
        (self.stop)(client_pid);
    }
    fn attach_changed(&self, attached: bool) {
        (self.attach_changed)(attached);
    }
    // @spec DASH-STAT-004
    fn cpu_time(&self) -> Option<Duration> {
        let ps = crate::proctree::read(&(self.pids)());
        let total = ps.iter().map(|p| p.cpu).sum();
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = ps;
        Some(total)
    }
    fn procs(&self) -> Option<crate::control::ProcList> {
        let now = Instant::now();
        Some(
            self.last
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|p| p.pid != self.agent.load(Ordering::Relaxed))
                .map(|p| {
                    (
                        p.pid,
                        p.name.clone(),
                        crate::proctree::started_at(p.start_us, now),
                    )
                })
                .collect(),
        )
    }
}
