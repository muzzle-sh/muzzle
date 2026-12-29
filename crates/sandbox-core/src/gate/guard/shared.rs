//! One baseline per repository, joined by every live session on it (GATE-GRD-020, -021).
//!
//! `<state dir>/guard/repos/<SHA-256 of the canonical git dir>/` holds `baseline`,
//! `baseline.lock` and one `<session>.live` file per session. Every lock is an OS `flock`: the
//! kernel drops it when its process dies, so a crash leaves no stale lock. Lock files are opened
//! close-on-exec, so an agent process never inherits one.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn flock(f: &File, op: libc::c_int) -> io::Result<()> {
    loop {
        // SAFETY: a valid descriptor.
        if unsafe { libc::flock(f.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn open_lock(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// Whether `path`'s lock is held by someone (a live session). A file that can't be opened isn't.
fn is_live(path: &Path) -> bool {
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    else {
        return false;
    };
    match flock(&f, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => false,
        Err(e) => e.kind() == io::ErrorKind::WouldBlock,
    }
}

/// This session's membership of a repository's baseline.
pub struct Shared {
    dir: PathBuf,
    lock: File,
    live: Option<File>,
    me: std::ffi::OsString,
}

/// Holds `baseline.lock` until dropped (through its own descriptor of the same open file).
pub struct Locked(File);

impl Drop for Locked {
    fn drop(&mut self) {
        let _ = flock(&self.0, libc::LOCK_UN);
    }
}

/// The baseline directory for a canonical git dir.
pub fn repo_dir(state_dir: &Path, canonical_gitdir: &Path) -> PathBuf {
    let h = Sha256::digest(canonical_gitdir.as_os_str().as_bytes());
    state_dir.join("guard/repos").join(hex::encode(h))
}

impl Shared {
    /// Join the repository's baseline. Under `baseline.lock`: delete per-session files that
    /// aren't live; when none is left, write `current()` as the baseline; otherwise use the
    /// stored one unchanged. Returns the membership and the baseline bytes.
    // @spec GATE-GRD-020
    pub fn join(
        state_dir: &Path,
        canonical_gitdir: &Path,
        session: &str,
        current: impl FnOnce() -> Vec<u8>,
    ) -> io::Result<(Shared, Vec<u8>)> {
        let dir = repo_dir(state_dir, canonical_gitdir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let lock = open_lock(&dir.join("baseline.lock"))?;
        let me = std::ffi::OsString::from(format!("{session}.live"));
        let bytes = {
            flock(&lock, libc::LOCK_EX)?;
            let _held = Locked(lock.try_clone()?);
            let mut others = false;
            for e in std::fs::read_dir(&dir)?.flatten() {
                let name = e.file_name();
                if !name.as_bytes().ends_with(b".live") || name == me {
                    continue;
                }
                if is_live(&e.path()) {
                    others = true;
                } else {
                    let _ = std::fs::remove_file(e.path());
                }
            }
            let stored = if others {
                std::fs::read(dir.join("baseline")).ok()
            } else {
                None
            };
            let bytes = match stored {
                Some(b) => b,
                None => {
                    let b = current();
                    let tmp = dir.join(format!("baseline.{session}.tmp"));
                    std::fs::write(&tmp, &b)?;
                    std::fs::rename(&tmp, dir.join("baseline"))?;
                    b
                }
            };
            let live = open_lock(&dir.join(&me))?;
            flock(&live, libc::LOCK_EX | libc::LOCK_NB)?;
            (bytes, live)
        };
        let (bytes, live) = bytes;
        Ok((
            Shared {
                dir,
                lock,
                live: Some(live),
                me,
            },
            bytes,
        ))
    }

    /// Hold `baseline.lock` while acting, so one guard acts on a change and the others then see
    /// it equal to the baseline (GATE-GRD-021).
    pub fn lock(&self) -> Option<Locked> {
        let f = self.lock.try_clone().ok()?;
        flock(&f, libc::LOCK_EX).ok()?;
        Some(Locked(f))
    }

    /// Whether another session's file on this baseline is live.
    pub fn others_live(&self) -> bool {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return false;
        };
        rd.flatten().any(|e| {
            let n = e.file_name();
            n.as_bytes().ends_with(b".live") && n != self.me && is_live(&e.path())
        })
    }

    /// Leave: drop this session's lock and remove its file.
    pub fn leave(&mut self) {
        if self.live.take().is_some()
            && let Some(_held) = self.lock()
        {
            let _ = std::fs::remove_file(self.dir.join(&self.me));
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.leave();
    }
}

/// One baseline record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    pub kind: String,
    pub name: Vec<u8>,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

/// `kind\t<hex name>\t<octal mode>\t<len>\n<bytes>\n` per record.
pub fn encode(recs: &[Rec]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in recs {
        out.extend_from_slice(
            format!(
                "{}\t{}\t{:o}\t{}\n",
                r.kind,
                hex::encode(&r.name),
                r.mode,
                r.bytes.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&r.bytes);
        out.push(b'\n');
    }
    out
}

/// The records of `b`; stops at the first malformed one.
pub fn decode(b: &[u8]) -> Vec<Rec> {
    let mut out = vec![];
    let mut i = 0;
    while let Some(nl) = b[i..].iter().position(|c| *c == b'\n') {
        let head = String::from_utf8_lossy(&b[i..i + nl]).into_owned();
        let f: Vec<&str> = head.split('\t').collect();
        let parsed = (|| {
            let name = hex::decode(f.get(1)?).ok()?;
            let mode = u32::from_str_radix(f.get(2)?, 8).ok()?;
            let len: usize = f.get(3)?.parse().ok()?;
            Some((f.first()?.to_string(), name, mode, len))
        })();
        let Some((kind, name, mode, len)) = parsed else {
            break;
        };
        let start = i + nl + 1;
        let Some(bytes) = b.get(start..start + len) else {
            break;
        };
        out.push(Rec {
            kind,
            name,
            mode,
            bytes: bytes.to_vec(),
        });
        i = start + len + 1;
        if i >= b.len() {
            break;
        }
    }
    out
}

pub fn name_of(r: &Rec) -> &OsStr {
    OsStr::from_bytes(&r.name)
}
