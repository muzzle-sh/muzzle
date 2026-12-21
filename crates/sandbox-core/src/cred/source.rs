//! Credential sources and the resolver thread (CRED-SRC).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::{CredError, Credential, Source};
use crate::policy::EnvSnapshot;

/// How long a request waits for a resolution in progress (CRED-SRC-004).
pub const RESOLVE_WAIT: Duration = Duration::from_secs(30);

/// A real value: zeroed on drop, locked in memory where allowed (CRED-SRC-009).
pub struct Secret {
    bytes: Vec<u8>,
    locked: bool,
}

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Secret {
        let bytes = bytes.into_boxed_slice().into_vec();
        let locked =
            !bytes.is_empty() && unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) } == 0;
        Secret { bytes, locked }
    }
    pub fn expose(&self) -> &[u8] {
        &self.bytes
    }
    /// Whether the buffer is `mlock`ed.
    pub fn locked(&self) -> bool {
        self.locked
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
        if self.locked {
            unsafe { libc::munlock(self.bytes.as_ptr().cast(), self.bytes.capacity()) };
        }
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// The OS secret store (Keychain on macOS, Secret Service on Linux), provided by the platform
/// crate (CRED-SRC-005).
pub trait OsStore: Send + Sync {
    fn read(&self, service: &str, account: &str) -> Result<Vec<u8>, String>;
}

/// Why a credential is unavailable (CRED-SRC-007, CRED-SRC-008).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// Missing, empty, unreadable, or refused by the OS store.
    Unavailable,
    InvalidValue,
    /// The wait expired while the resolution continues (CRED-SRC-004).
    Timeout,
}

impl Unavailable {
    /// The audit / 403 reason.
    pub fn reason(self) -> &'static str {
        match self {
            Unavailable::InvalidValue => "invalid_value",
            _ => "credential_unavailable",
        }
    }
}

/// A value's validity (CRED-SRC-007).
// @spec CRED-SRC-007
pub fn validate(value: &[u8]) -> Result<(), Unavailable> {
    if value.len() < 8 || value.iter().any(|b| *b < 0x20 || *b == 0x7f) {
        return Err(Unavailable::InvalidValue);
    }
    Ok(())
}

/// Session-start checks for a `file:` source (CRED-SRC-002). `grants` are the resolved read and
/// write grants. A file that doesn't exist yet passes; it fails at first use (CRED-SRC-008).
// @spec CRED-SRC-002
pub fn check_file_source(path: &Path, grants: &[PathBuf]) -> Result<(), CredError> {
    let fail = |why: &str| {
        Err(CredError {
            spec: "CRED-SRC-002",
            message: format!("credential file {}: {why}", path.display()),
        })
    };
    if !path.is_absolute() {
        return fail("the path must be absolute");
    }
    if let Some(g) = grants.iter().find(|g| path.starts_with(g)) {
        return fail(&format!(
            "it lies inside the grant {}, so the agent could read it",
            g.display()
        ));
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return fail(&format!("cannot stat it: {e}")),
    };
    use std::os::unix::fs::MetadataExt;
    if meta.file_type().is_symlink() {
        return fail("it is a symlink");
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        return fail("it is not owned by the current user");
    }
    if meta.mode() & 0o044 != 0 {
        return fail("it is group- or world-readable (use chmod 600)");
    }
    Ok(())
}

/// Read a `file:` source, stripping one trailing LF or CRLF (CRED-SRC-006).
// @spec CRED-SRC-006
pub fn read_file_source(path: &Path) -> Result<Vec<u8>, Unavailable> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Unavailable::Unavailable)?;
    let mut v = Vec::new();
    f.by_ref()
        .take(1 << 20)
        .read_to_end(&mut v)
        .map_err(|_| Unavailable::Unavailable)?;
    if v.ends_with(b"\r\n") {
        v.truncate(v.len() - 2);
    } else if v.ends_with(b"\n") {
        v.truncate(v.len() - 1);
    }
    Ok(v)
}

/// Called once per credential that becomes unavailable (records `cred.withheld`), and with
/// each real value before its first use (registers it with the audit scrubber, CRED-AUD-001).
pub trait ResolverHooks: Send + Sync {
    fn withheld(&self, credential: &str, reason: &str);
    fn register(&self, credential: &str, value: &[u8]);
}

enum State {
    Lazy(Source),
    InProgress,
    Ready(Arc<Secret>),
    Failed(Unavailable),
}

struct Shared {
    states: Mutex<HashMap<String, State>>,
    changed: Condvar,
}

/// Resolves every credential: `env:` at start from the launching environment, `file:` and
/// `os-store:` on first use on a dedicated thread.
pub struct Resolver {
    shared: Arc<Shared>,
    tx: Mutex<Sender<(String, Source)>>,
    wait: Duration,
}

/// Turn a raw value into a secret, or the reason it is unusable. Empty counts as missing.
fn accept(v: Vec<u8>) -> Result<Secret, Unavailable> {
    if v.is_empty() {
        return Err(Unavailable::Unavailable);
    }
    validate(&v)?;
    Ok(Secret::new(v))
}

impl Resolver {
    // @spec CRED-SRC-001, CRED-SRC-003, CRED-SRC-008, CRED-AUD-001
    pub fn start(
        creds: &[Credential],
        launch: &EnvSnapshot,
        store: Arc<dyn OsStore>,
        hooks: Arc<dyn ResolverHooks>,
    ) -> Resolver {
        let mut states = HashMap::new();
        for c in creds {
            let st = match &c.source {
                Source::Env(_) => {
                    let v = super::env::env_value(launch, c)
                        .map(|v| std::os::unix::ffi::OsStrExt::as_bytes(v).to_vec())
                        .unwrap_or_default();
                    match accept(v) {
                        Ok(s) => {
                            hooks.register(&c.name, s.expose());
                            State::Ready(Arc::new(s))
                        }
                        Err(u) => {
                            hooks.withheld(&c.name, u.reason());
                            State::Failed(u)
                        }
                    }
                }
                other => State::Lazy(other.clone()),
            };
            states.insert(c.name.clone(), st);
        }
        let shared = Arc::new(Shared {
            states: Mutex::new(states),
            changed: Condvar::new(),
        });
        let (tx, rx) = channel::<(String, Source)>();
        let sh = shared.clone();
        std::thread::Builder::new()
            .name("muzzle-cred-resolver".into())
            .spawn(move || {
                for (name, source) in rx {
                    let raw = match &source {
                        Source::File(p) => read_file_source(p),
                        Source::OsStore { service, account } => store
                            .read(service, account)
                            .map_err(|_| Unavailable::Unavailable),
                        Source::Env(_) => Err(Unavailable::Unavailable),
                    };
                    let st = match raw.and_then(accept) {
                        Ok(s) => {
                            hooks.register(&name, s.expose());
                            State::Ready(Arc::new(s))
                        }
                        Err(u) => {
                            hooks.withheld(&name, u.reason());
                            State::Failed(u)
                        }
                    };
                    sh.states
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(name, st);
                    sh.changed.notify_all();
                }
            })
            .expect("spawn the credential resolver thread");
        Resolver {
            shared,
            tx: Mutex::new(tx),
            wait: RESOLVE_WAIT,
        }
    }
    /// Like [`Resolver::start`] with a different wait limit (tests).
    pub fn with_wait(mut self, wait: Duration) -> Resolver {
        self.wait = wait;
        self
    }
    /// The credential's real value, waiting for a resolution in progress (CRED-SRC-004).
    // @spec CRED-SRC-004
    pub fn get(&self, name: &str) -> Result<Arc<Secret>, Unavailable> {
        self.get_until(name, Some(Instant::now() + self.wait))
    }
    /// The credential's real value, waiting for its resolution without a time limit: a
    /// Keychain dialog shown at session start, before the agent runs (CRED-SRC-012).
    // @spec CRED-SRC-012
    pub fn resolve_now(&self, name: &str) -> Result<Arc<Secret>, Unavailable> {
        self.get_until(name, None)
    }
    fn get_until(&self, name: &str, deadline: Option<Instant>) -> Result<Arc<Secret>, Unavailable> {
        let mut states = self.shared.states.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match states.get(name) {
                None => return Err(Unavailable::Unavailable),
                Some(State::Ready(s)) => return Ok(s.clone()),
                Some(State::Failed(u)) => return Err(*u),
                Some(State::Lazy(src)) => {
                    let src = src.clone();
                    states.insert(name.to_string(), State::InProgress);
                    let _ = self
                        .tx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .send((name.to_string(), src));
                }
                Some(State::InProgress) => {
                    let wait = match deadline {
                        None => Duration::from_secs(3600),
                        Some(d) => {
                            let now = Instant::now();
                            if now >= d {
                                return Err(Unavailable::Timeout);
                            }
                            d - now
                        }
                    };
                    states = self
                        .shared
                        .changed
                        .wait_timeout(states, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            }
        }
    }
}

/// Process hardening for real values: `RLIMIT_CORE` 0 on macOS (CRED-SRC-009).
// @spec CRED-SRC-009
pub fn harden_process() {
    #[cfg(target_os = "macos")]
    unsafe {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}
