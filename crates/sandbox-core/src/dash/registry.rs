//! The run dir and each session's entries in it (DASH-REG).

use std::path::{Path, PathBuf};

use super::proto::Facts;

/// Where the platform's fallback run dirs are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Platform {
    /// `confstr(_CS_DARWIN_USER_TEMP_DIR)`, when known.
    Macos { darwin_temp: Option<PathBuf> },
    /// `$XDG_RUNTIME_DIR`, when set.
    Linux { xdg_runtime: Option<PathBuf> },
}

impl Platform {
    /// `sun_path`'s capacity in bytes (104 on macOS, 108 on Linux), including the NUL.
    pub fn sun_path_max(&self) -> usize {
        match self {
            Platform::Macos { .. } => 104,
            Platform::Linux { .. } => 108,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoRunDir {
    /// No candidate gives a socket path short enough.
    TooLong,
    /// `$XDG_RUNTIME_DIR` isn't owned by the user or isn't `0700`.
    BadRuntimeDir(PathBuf),
}

fn sock_len(dir: &Path, session_id: &str) -> usize {
    dir.as_os_str().len() + 1 + session_id.len() + ".sock".len()
}

fn fits(dir: &Path, session_id: &str, plat: &Platform) -> bool {
    // sun_path holds the path and its NUL.
    sock_len(dir, session_id) < plat.sun_path_max()
}

fn runtime_dir_ok(x: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(x) {
        Ok(m) => m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700,
        Err(_) => false,
    }
}

/// Choose the run dir for a session (DASH-REG-002). `uid` is checked against
/// `$XDG_RUNTIME_DIR`'s owner.
// @spec DASH-REG-002
pub fn choose_run_dir(
    state_dir: &Path,
    session_id: &str,
    plat: &Platform,
    uid: u32,
) -> Result<PathBuf, NoRunDir> {
    let primary = state_dir.join("run");
    if fits(&primary, session_id, plat) {
        return Ok(primary);
    }
    match plat {
        Platform::Macos {
            darwin_temp: Some(t),
        } => {
            let d = t.join("muzzle-run");
            if fits(&d, session_id, plat) {
                Ok(d)
            } else {
                Err(NoRunDir::TooLong)
            }
        }
        Platform::Linux {
            xdg_runtime: Some(x),
        } => {
            if !runtime_dir_ok(x, uid) {
                return Err(NoRunDir::BadRuntimeDir(x.clone()));
            }
            let d = x.join("muzzle");
            if fits(&d, session_id, plat) {
                Ok(d)
            } else {
                Err(NoRunDir::TooLong)
            }
        }
        _ => Err(NoRunDir::TooLong),
    }
}

/// This machine's platform, for `choose_run_dir`.
pub fn this_platform(xdg_runtime: Option<PathBuf>) -> Platform {
    #[cfg(target_os = "macos")]
    {
        let _ = xdg_runtime;
        Platform::Macos {
            darwin_temp: darwin_temp(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Platform::Linux { xdg_runtime }
    }
}

#[cfg(target_os = "macos")]
fn darwin_temp() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 1024];
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n == 0 || n > buf.len() {
        return None;
    }
    buf.truncate(n - 1);
    let p = PathBuf::from(std::ffi::OsStr::from_bytes(&buf));
    // confstr's answer ends in '/'; canonical, so the sandbox rule matches the real path.
    std::fs::canonicalize(&p).ok().or(Some(p))
}

/// The run dir a dash should look in: `<state dir>/run-dir` if present, else `<state dir>/run`.
pub fn run_dir_for_dash(state_dir: &Path) -> PathBuf {
    match std::fs::read_to_string(state_dir.join("run-dir")) {
        Ok(s) if !s.trim_end().is_empty() => PathBuf::from(s.trim_end_matches(['\n', '\r'])),
        _ => state_dir.join("run"),
    }
}

/// Every run dir a dash should look in: `<state dir>/run` and the recorded fallback.
pub fn run_dirs_for_dash(state_dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![state_dir.join("run")];
    let f = run_dir_for_dash(state_dir);
    if !v.contains(&f) {
        v.push(f);
    }
    v
}

/// A session's registration: its lock is held until `remove` or drop.
pub struct Registration {
    pub dir: PathBuf,
    pub id: String,
    lock: std::fs::File,
}

static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Write `path` through an exclusively created temp file in the same dir, renamed into place.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().expect("an entry is in a dir");
    let name = path
        .file_name()
        .expect("an entry has a name")
        .to_string_lossy();
    let tmp = dir.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let r = f
        .write_all(text.as_bytes())
        .and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl Registration {
    pub fn sock_path(&self) -> PathBuf {
        self.dir.join(format!("{}.sock", self.id))
    }
    pub fn json_path(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.id))
    }
    pub fn lock_path(&self) -> PathBuf {
        self.dir.join(format!("{}.lock", self.id))
    }

    /// Rewrite `<id>.json` through an exclusive temp file renamed into place (DASH-NAME-004).
    pub fn rewrite(&self, facts: &Facts) -> std::io::Result<()> {
        write_atomic(&self.json_path(), &facts_json(facts))
    }

    /// Remove the three entries, then release the lock (DASH-REG-005).
    // @spec DASH-REG-005
    pub fn remove(self) {
        let _ = std::fs::remove_file(self.sock_path());
        let _ = std::fs::remove_file(self.json_path());
        let _ = std::fs::remove_file(self.lock_path());
        drop(self.lock);
    }
}

fn try_lock(f: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Create the run dir (`0700`) and the session's entries, each appearing complete (DASH-REG-001,
/// -004): `<id>.lock` renamed into place already locked, then `<id>.json`, then `<id>.sock`
/// renamed into place already `0600` and listening. `state_dir` is where `run-dir` is recorded
/// when the run dir isn't `<state dir>/run`.
// @spec DASH-REG-001, DASH-REG-004
pub fn register(
    state_dir: &Path,
    dir: &Path,
    facts: &Facts,
) -> std::io::Result<(Registration, std::os::unix::net::UnixListener)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    super::token::ensure_private_dir(dir)?;
    let id = facts.session.clone();
    // A session already registered under this ID holds its lock.
    if take_stale(dir, &id).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("session {id} is already registered"),
        ));
    }
    // The lock: locked under a temporary name, then renamed into place.
    let lock_tmp = dir.join(format!(".{id}.l"));
    let _ = std::fs::remove_file(&lock_tmp);
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_tmp)?;
    if !try_lock(&lock) {
        let _ = std::fs::remove_file(&lock_tmp);
        return Err(std::io::Error::other("can't lock a new lock file"));
    }
    let reg = Registration {
        dir: dir.to_path_buf(),
        id: id.clone(),
        lock,
    };
    if let Err(e) = std::fs::rename(&lock_tmp, reg.lock_path()) {
        let _ = std::fs::remove_file(&lock_tmp);
        return Err(e);
    }
    // From here a failure removes what was made.
    let made = (|| {
        reg.rewrite(facts)?;
        // The socket: bound, `0600` and listening under a temporary name, then renamed.
        let sock_tmp = dir.join(format!(".{id}.t"));
        let _ = std::fs::remove_file(&sock_tmp);
        let bound = std::os::unix::net::UnixListener::bind(&sock_tmp).and_then(|l| {
            std::fs::set_permissions(&sock_tmp, std::fs::Permissions::from_mode(0o600))?;
            std::fs::rename(&sock_tmp, reg.sock_path())?;
            Ok(l)
        });
        if bound.is_err() {
            let _ = std::fs::remove_file(&sock_tmp);
        }
        let listener = bound?;
        if dir != state_dir.join("run") {
            std::fs::create_dir_all(state_dir)?;
            write_atomic(
                &state_dir.join("run-dir"),
                &format!("{}\n", dir.to_string_lossy()),
            )?;
        }
        Ok(listener)
    })();
    match made {
        Ok(listener) => Ok((reg, listener)),
        Err(e) => {
            reg.remove();
            Err(e)
        }
    }
}

/// The `<id>.json` text for `facts` (DASH-REG-004).
pub fn facts_json(facts: &Facts) -> String {
    let mut s = super::proto::facts_value(facts).to_string();
    s.push('\n');
    s
}

/// Parse an `<id>.json` text.
pub fn parse_facts(text: &str) -> Option<Facts> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    super::proto::facts_from(v.as_object()?).ok()
}

/// Read `<dir>/<id>.json`, not following a symlink.
pub fn read_facts(dir: &Path, id: &str) -> Option<Facts> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(format!("{id}.json")))
        .ok()?;
    let mut s = String::new();
    f.by_ref().take(64 * 1024).read_to_string(&mut s).ok()?;
    parse_facts(&s)
}

/// Lock `<id>.lock` if it can be: `Some(file)` holding the lock when the session isn't live,
/// `Some` without a file when there's no lock file, `None` when it's live (or can't be told).
fn take_stale(dir: &Path, id: &str) -> Option<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(format!("{id}.lock")))
    {
        Ok(f) => {
            if try_lock(&f) {
                Some(Some(f))
            } else {
                None
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

/// Whether the session `id` in `dir` is live: its lock can't be taken.
pub fn is_live(dir: &Path, id: &str) -> bool {
    take_stale(dir, id).is_none()
}

/// Remove every session's entries whose lock can be taken; returns the removed IDs, sorted
/// (DASH-REG-006).
// @spec DASH-REG-006
pub fn sweep_stale(dir: &Path) -> Vec<String> {
    let names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    // Sessions with any entry.
    let mut ids: Vec<String> = names
        .iter()
        .filter_map(|n| {
            let (id, ext) = n.rsplit_once('.')?;
            (matches!(ext, "sock" | "json" | "lock") && !id.is_empty() && !id.starts_with('.'))
                .then(|| id.to_string())
        })
        .collect();
    ids.sort();
    ids.dedup();
    let temp_of = |n: &str| -> Option<String> {
        let rest = n.strip_prefix('.')?;
        rest.split_once('.').map(|(id, _)| id.to_string())
    };
    let mut out = Vec::new();
    for id in &ids {
        if let Some(held) = take_stale(dir, id) {
            for ext in ["sock", "json", "lock"] {
                let _ = std::fs::remove_file(dir.join(format!("{id}.{ext}")));
            }
            for n in names.iter().filter(|n| temp_of(n).as_deref() == Some(id)) {
                let _ = std::fs::remove_file(dir.join(n));
            }
            drop(held);
            out.push(id.clone());
        }
    }
    // A temporary file whose session has no entries: a crash mid-registration, once it is
    // older than any registration takes.
    for n in &names {
        let Some(id) = temp_of(n) else { continue };
        if ids.contains(&id) {
            continue;
        }
        let p = dir.join(n);
        let old = std::fs::symlink_metadata(&p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|a| a > std::time::Duration::from_secs(60));
        if old {
            let _ = std::fs::remove_file(&p);
        }
    }
    out
}

/// The IDs of sessions with a `.sock` entry in `dir`, sorted.
pub fn listed(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            let id = n.strip_suffix(".sock")?;
            (!id.is_empty() && !id.starts_with('.')).then(|| id.to_string())
        })
        .collect();
    v.sort();
    v
}
