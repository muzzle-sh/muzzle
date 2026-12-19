//! DNS resolution (EGR-DNS).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sandbox_core::audit::{Event, EventType, time};
use serde_json::json;

/// The platform resolver, or a test double.
pub trait Lookup: Send + Sync + 'static {
    fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// `getaddrinfo`.
pub struct Platform;

impl Lookup for Platform {
    fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let mut out: Vec<IpAddr> = Vec::new();
        for a in (host, 0u16).to_socket_addrs()? {
            if !out.contains(&a.ip()) {
                out.push(a.ip());
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsConfig {
    pub threads: usize,
    pub queue: usize,
    pub timeout: Duration,
    pub ttl_ok: Duration,
    pub ttl_err: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            threads: 4,
            queue: 64,
            timeout: Duration::from_secs(5),
            ttl_ok: Duration::from_secs(30),
            ttl_err: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// `503 dns_busy`.
    Busy,
    /// `502 dns_timeout`.
    Timeout,
    Failed(String),
}

type Outcome = Result<Vec<IpAddr>, String>;

#[derive(Default)]
struct Slot {
    /// When a worker started the lookup, and its outcome.
    done: Mutex<(Option<Instant>, Option<Outcome>)>,
    cv: Condvar,
}

#[derive(Default)]
struct St {
    cache: HashMap<String, (Instant, Outcome)>,
    inflight: HashMap<String, Arc<Slot>>,
    queue: VecDeque<String>,
    stop: bool,
}

struct Inner {
    lookup: Arc<dyn Lookup>,
    cfg: DnsConfig,
    audit: Arc<dyn Fn(Event) + Send + Sync>,
    st: Mutex<St>,
    work: Condvar,
}

pub struct Resolver {
    inner: Arc<Inner>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn worker(self: Arc<Self>) {
        loop {
            let host = {
                let mut st = self.lock();
                loop {
                    if st.stop {
                        return;
                    }
                    if let Some(h) = st.queue.pop_front() {
                        if let Some(s) = st.inflight.get(&h) {
                            s.done.lock().unwrap_or_else(|e| e.into_inner()).0 =
                                Some(Instant::now());
                            s.cv.notify_all();
                        }
                        break h;
                    }
                    st = self.work.wait(st).unwrap_or_else(|e| e.into_inner());
                }
            };
            let t0 = Instant::now();
            let r: Outcome = self
                .lookup
                .lookup(&host)
                .map_err(|e| e.to_string())
                .and_then(|v| {
                    if v.is_empty() {
                        Err("no addresses".into())
                    } else {
                        Ok(v)
                    }
                });
            let mut d = json!({"host": host, "duration_us": t0.elapsed().as_micros() as u64});
            match &r {
                Ok(a) => {
                    d["addrs"] = json!(a.iter().map(|x| x.to_string()).collect::<Vec<_>>());
                    d["decision"] = json!("ok");
                }
                Err(e) => {
                    d["error"] = json!(e);
                    d["decision"] = json!("failed");
                }
            }
            let serde_json::Value::Object(data) = d else {
                unreachable!()
            };
            (self.audit)(Event {
                ev_ns: time::now_ns(),
                ty: EventType::DnsResolve,
                data,
            });
            let ttl = if r.is_ok() {
                self.cfg.ttl_ok
            } else {
                self.cfg.ttl_err
            };
            let slot = {
                let mut st = self.lock();
                st.cache
                    .insert(host.clone(), (Instant::now() + ttl, r.clone()));
                st.inflight.remove(&host)
            };
            if let Some(s) = slot {
                s.done.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
                s.cv.notify_all();
            }
        }
    }
}

impl Resolver {
    // @spec EGR-DNS-001, EGR-DNS-002, EGR-DNS-003, EGR-DNS-004
    pub fn new(
        lookup: Arc<dyn Lookup>,
        cfg: DnsConfig,
        audit: Arc<dyn Fn(Event) + Send + Sync>,
    ) -> Resolver {
        let inner = Arc::new(Inner {
            lookup,
            cfg,
            audit,
            st: Mutex::new(St::default()),
            work: Condvar::new(),
        });
        for _ in 0..cfg.threads.max(1) {
            let i = inner.clone();
            std::thread::Builder::new()
                .name("muzzle-dns".into())
                .spawn(move || i.worker())
                .expect("spawn a DNS thread");
        }
        Resolver { inner }
    }
    /// Lookups waiting for a worker.
    pub fn queued(&self) -> usize {
        self.inner.lock().queue.len()
    }
    pub fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let i = &self.inner;
        let slot = {
            let mut st = i.lock();
            if let Some((exp, r)) = st.cache.get(host) {
                if Instant::now() < *exp {
                    return r.clone().map_err(DnsError::Failed);
                }
                st.cache.remove(host);
            }
            match st.inflight.get(host) {
                Some(s) => s.clone(),
                None => {
                    if st.queue.len() >= i.cfg.queue {
                        return Err(DnsError::Busy);
                    }
                    let s = Arc::new(Slot::default());
                    st.inflight.insert(host.to_string(), s.clone());
                    st.queue.push_back(host.to_string());
                    i.work.notify_one();
                    s
                }
            }
        };
        // The timeout runs from when a worker starts the lookup; a lookup stuck in the queue
        // behind hung ones times out after four timeouts.
        let queued_limit = Instant::now() + i.cfg.timeout * 4;
        let mut done = slot.done.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(r) = done.1.as_ref() {
                return r.clone().map_err(DnsError::Failed);
            }
            let deadline = match done.0 {
                Some(started) => started + i.cfg.timeout,
                None => queued_limit,
            };
            let now = Instant::now();
            if now >= deadline {
                return Err(DnsError::Timeout);
            }
            done = slot
                .cv
                .wait_timeout(done, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.inner.lock().stop = true;
        self.inner.work.notify_all();
    }
}
