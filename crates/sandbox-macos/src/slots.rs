//! Session slots (MAC-SLOT): 16 per user, each with a stable proxy port, temp dir and marker.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const SLOTS: u32 = 16;
pub const PORT_RANGE: std::ops::RangeInclusive<u16> = 49152..=65535;

/// A claimed slot. The lock is held until this value is dropped.
#[derive(Debug)]
pub struct Slot {
    pub index: u32,
    pub proxy_port: u16,
    pub tmp_dir: PathBuf,
    /// `<state>/slots/<k>/marker-<install-nonce>`: exists; its read rule identifies processes
    /// in this slot's sandbox. See [`control_path`].
    pub marker: PathBuf,
    _lock: File,
}

/// The outcome of claiming: a slot, or the uncached fallback.
#[derive(Debug)]
pub enum Claim {
    Slot(Slot),
    /// No slot could be claimed (MAC-SLOT-004).
    Fallback {
        proxy_port: u16,
        tmp_dir: PathBuf,
        marker: PathBuf,
        warning: String,
    },
}

impl Claim {
    pub fn proxy_port(&self) -> u16 {
        match self {
            Claim::Slot(s) => s.proxy_port,
            Claim::Fallback { proxy_port, .. } => *proxy_port,
        }
    }
    pub fn tmp_dir(&self) -> &Path {
        match self {
            Claim::Slot(s) => &s.tmp_dir,
            Claim::Fallback { tmp_dir, .. } => tmp_dir,
        }
    }
    pub fn marker(&self) -> &Path {
        match self {
            Claim::Slot(s) => &s.marker,
            Claim::Fallback { marker, .. } => marker,
        }
    }
    /// The fallback's warning, `None` for a slot (MAC-SLOT-004).
    pub fn warning(&self) -> Option<&str> {
        match self {
            Claim::Slot(_) => None,
            Claim::Fallback { warning, .. } => Some(warning),
        }
    }
    /// The slot index, `None` for the fallback.
    pub fn index(&self) -> Option<u32> {
        match self {
            Claim::Slot(s) => Some(s.index),
            Claim::Fallback { .. } => None,
        }
    }
    /// Empty the temp dir without following symlinks, keeping the dir (its path is in the cached
    /// profile). Called when the session ends, while the slot is still held, so the next
    /// claim's emptying finds nothing to remove. Best effort: the claim empties it again.
    // @spec MAC-SLOT-006
    pub fn empty_tmp(&self) {
        let _ = empty_dir(self.tmp_dir());
    }
    /// `TMPDIR` for the agent (MAC-SLOT-003).
    pub fn env(&self) -> Vec<(String, String)> {
        vec![("TMPDIR".into(), self.tmp_dir().display().to_string())]
    }
}

fn lock_nb(f: &File) -> bool {
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

fn mkdir_private(p: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("getrandom");
    u32::from_ne_bytes(b)
}

/// `slots/ports.toml`: `<k> = <port>` per line.
fn read_ports(path: &Path) -> BTreeMap<u32, u16> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            Some((
                k.trim().trim_matches('"').parse().ok()?,
                v.trim().parse().ok()?,
            ))
        })
        .collect()
}

fn write_ports(path: &Path, ports: &BTreeMap<u32, u16>) -> io::Result<()> {
    let tmp = path.with_extension("toml.tmp");
    let mut f = File::create(&tmp)?;
    writeln!(f, "# muzzle session slots: slot = proxy port")?;
    for (k, p) in ports {
        writeln!(f, "\"{k}\" = {p}")?;
    }
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

/// The slot's stable port: persisted, or chosen at random in [`PORT_RANGE`] distinct from the
/// other slots' ports.
fn slot_port(dir: &Path, k: u32) -> io::Result<u16> {
    // Serialize ports.toml updates across concurrent claims.
    let guard = open_lock(&dir.join("ports.lock"))?;
    unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX) };
    let path = dir.join("ports.toml");
    let mut ports = read_ports(&path);
    if let Some(p) = ports.get(&k) {
        return Ok(*p);
    }
    let span = (*PORT_RANGE.end() - *PORT_RANGE.start()) as u32 + 1;
    let port = loop {
        let p = *PORT_RANGE.start() + (random_u32() % span) as u16;
        if !ports.values().any(|q| *q == p) {
            break p;
        }
    };
    ports.insert(k, port);
    write_ports(&path, &ports)?;
    Ok(port)
}

/// Remove everything inside `dir` without following symlinks, read-only directories included
/// (MAC-SLOT-007).
fn empty_dir(dir: &Path) -> io::Result<()> {
    sandbox_core::fsclean::empty_dir(dir)
}

/// The control file next to every marker: no profile grants it, so a sandbox that may read it
/// may read anything and its marker check proves nothing.
pub fn control_path(marker: &Path) -> PathBuf {
    // marker = <state>/slots/<k>/marker-<nonce> or <state>/fallback/<tag>/marker-<nonce>
    marker
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new("/"))
        .join("control")
}

/// Create the marker (and its control file). `sandbox_check` only answers for paths that exist.
fn make_marker(dir: &Path, nonce: &str) -> io::Result<PathBuf> {
    let m = dir.join(format!("marker-{nonce}"));
    for p in [&m, &control_path(&m)] {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(p)
        {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    Ok(m)
}

/// Claim the lowest-numbered slot whose lock can be taken and whose port `can_bind` accepts.
/// `install_nonce` is a per-install random value persisted by the caller.
// @spec MAC-SLOT-001, MAC-SLOT-002, MAC-SLOT-003, MAC-SLOT-004, MAC-SLOT-007
pub fn claim(
    state_dir: &Path,
    _uid: u32,
    install_nonce: &str,
    can_bind: &dyn Fn(u16) -> bool,
) -> std::io::Result<Claim> {
    let dir = state_dir.join("slots");
    mkdir_private(&dir)?;
    for k in 0..SLOTS {
        let lock = open_lock(&dir.join(format!("{k}.lock")))?;
        if !lock_nb(&lock) {
            continue;
        }
        let proxy_port = slot_port(&dir, k)?;
        if !can_bind(proxy_port) {
            continue;
        }
        let tmp_dir = dir.join(k.to_string()).join("tmp");
        mkdir_private(&tmp_dir)?;
        // A slot whose temp dir can't be emptied is skipped, not fatal (MAC-SLOT-007).
        if empty_dir(&tmp_dir).is_err() {
            continue;
        }
        let marker = make_marker(&dir.join(k.to_string()), install_nonce)?;
        return Ok(Claim::Slot(Slot {
            index: k,
            proxy_port,
            tmp_dir,
            marker,
            _lock: lock,
        }));
    }
    // Fallback: an ephemeral port and a per-session temp dir; the profile is compiled uncached.
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let proxy_port = l.local_addr()?.port();
    drop(l);
    let tag = format!("f{}-{:08x}", std::process::id(), random_u32());
    let tmp_dir = state_dir.join("fallback").join(&tag).join("tmp");
    mkdir_private(&tmp_dir)?;
    Ok(Claim::Fallback {
        proxy_port,
        tmp_dir,
        marker: make_marker(&state_dir.join("fallback").join(&tag), install_nonce)?,
        warning: format!(
            "all {SLOTS} session slots are in use; this session's profile is compiled without the cache"
        ),
    })
}
