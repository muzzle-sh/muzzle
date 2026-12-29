//! Sessions directory, index, id resolution and retention (AUD-STORE, AUD-ANCHOR-002).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use ulid::Ulid;

use super::AuditError;
use super::time;
use super::writer::SealStatus;
use crate::sys;

fn err(message: impl Into<String>) -> AuditError {
    AuditError {
        message: message.into(),
    }
}

/// Verify the sessions directory's owner, mode `0700` and non-symlink status (AUD-STORE-002).
// @spec AUD-STORE-002
pub fn check_sessions_dir(dir: &Path) -> Result<(), AuditError> {
    let fail = |why: String| {
        err(format!(
            "integrity_check_failed: sessions directory {}: {why}",
            dir.display()
        ))
    };
    let md = fs::symlink_metadata(dir).map_err(|e| fail(e.to_string()))?;
    if md.file_type().is_symlink() {
        return Err(fail("is a symlink; expected a directory".into()));
    }
    if !md.is_dir() {
        return Err(fail("is not a directory".into()));
    }
    if md.uid() != sys::uid() {
        return Err(fail(format!(
            "owned by uid {}, expected uid {}",
            md.uid(),
            sys::uid()
        )));
    }
    let mode = md.mode() & 0o7777;
    if mode != 0o700 {
        return Err(fail(format!("has mode {mode:04o}, expected 0700")));
    }
    Ok(())
}

/// One line of `<state dir>/sessions/index.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub session_id: String,
    pub start: SystemTime,
    pub end: SystemTime,
    pub status: SealStatus,
    pub final_hash: [u8; 32],
    /// The session's final name and description (DASH-NAME-005).
    pub name: String,
    pub desc: String,
}

fn status_str(s: SealStatus) -> &'static str {
    match s {
        SealStatus::Sealed => "sealed",
        SealStatus::Aborted => "aborted",
        SealStatus::SealFailed => "seal_failed",
    }
}

/// Append one complete line with a single `O_APPEND` write (AUD-ANCHOR-002).
// @spec AUD-ANCHOR-002
pub fn append_index(sessions_dir: &Path, entry: &IndexEntry) -> Result<(), AuditError> {
    let v = json!({
        "session_id": entry.session_id,
        "start": time::format(entry.start),
        "end": time::format(entry.end),
        "status": status_str(entry.status),
        "final_hash": hex::encode(entry.final_hash),
        "name": entry.name,
        "desc": entry.desc,
    });
    let mut line = super::jcs::canonicalize(&v).into_bytes();
    line.push(b'\n');
    let path = sessions_dir.join("index.jsonl");
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(sys::O_NOFOLLOW | sys::O_CLOEXEC)
        .open(&path)
        .map_err(|e| err(format!("{}: {e}", path.display())))?;
    let n = f
        .write(&line)
        .map_err(|e| err(format!("{}: {e}", path.display())))?;
    if n != line.len() {
        return Err(err(format!("{}: short write", path.display())));
    }
    Ok(())
}

pub fn read_index(sessions_dir: &Path) -> Result<Vec<IndexEntry>, AuditError> {
    let path = sessions_dir.join("index.jsonl");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(err(format!("{}: {e}", path.display()))),
    };
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || {
            err(format!(
                "{}:{}: malformed index entry",
                path.display(),
                n + 1
            ))
        };
        let v: Value = serde_json::from_str(line).map_err(|_| bad())?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(bad);
        let status = match s("status")? {
            "sealed" => SealStatus::Sealed,
            "aborted" => SealStatus::Aborted,
            "seal_failed" => SealStatus::SealFailed,
            _ => return Err(bad()),
        };
        let hash: [u8; 32] = hex::decode(s("final_hash")?)
            .ok()
            .and_then(|h| h.try_into().ok())
            .ok_or_else(bad)?;
        out.push(IndexEntry {
            session_id: s("session_id")?.to_string(),
            start: time::parse(s("start")?).ok_or_else(bad)?,
            end: time::parse(s("end")?).ok_or_else(bad)?,
            status,
            final_hash: hash,
            // Entries written before names existed have neither (DASH-NAME-005).
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            desc: v
                .get("desc")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    NotFound,
    Ambiguous(Vec<String>),
}

/// Session logs in the directory: (ULID, path, size).
fn sessions(dir: &Path) -> Vec<(Ulid, PathBuf, u64)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut out: Vec<(Ulid, PathBuf, u64)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".jsonl")?;
            let id = Ulid::from_string(stem).ok()?;
            let md = fs::symlink_metadata(e.path()).ok()?;
            md.is_file().then(|| (id, e.path(), md.len()))
        })
        .collect();
    out.sort_by_key(|(id, _, _)| *id);
    out
}

/// Resolve a unique id prefix or `last` to a log path (AUD-STORE-005).
// @spec AUD-STORE-005
pub fn resolve_session(sessions_dir: &Path, query: &str) -> Result<PathBuf, ResolveError> {
    let all = sessions(sessions_dir);
    if query == "last" {
        return all
            .last()
            .map(|(_, p, _)| p.clone())
            .ok_or(ResolveError::NotFound);
    }
    if query.is_empty() {
        return Err(ResolveError::NotFound);
    }
    let q = query.to_ascii_uppercase();
    let hits: Vec<&(Ulid, PathBuf, u64)> = all
        .iter()
        .filter(|(id, _, _)| id.to_string().starts_with(&q))
        .collect();
    match hits.as_slice() {
        [] => Err(ResolveError::NotFound),
        [(_, p, _)] => Ok(p.clone()),
        many => Err(ResolveError::Ambiguous(
            many.iter().map(|(id, _, _)| id.to_string()).collect(),
        )),
    }
}

/// Retention limits (AUD-STORE-006, AUD-STORE-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    pub max_age_days: u32,
    pub keep_newest: u32,
    pub max_bytes: u64,
}

/// Sessions younger than this are never pruned (AUD-STORE-006).
pub const MIN_AGE_DAYS: u32 = 7;
/// The newest sessions that are never pruned (AUD-STORE-006).
pub const MIN_KEEP: u32 = 20;

impl Retention {
    /// 30 days, 20 sessions, 1 GiB.
    // @spec AUD-STORE-006
    pub fn defaults() -> Retention {
        Retention {
            max_age_days: 30,
            keep_newest: MIN_KEEP,
            max_bytes: 1 << 30,
        }
    }

    /// Apply `[audit]` settings, never going below the floor (AUD-STORE-009).
    // @spec AUD-STORE-009
    pub fn from_config(
        days: Option<u32>,
        sessions: Option<u32>,
        max_bytes: Option<u64>,
    ) -> Retention {
        let d = Retention::defaults();
        Retention {
            max_age_days: days.unwrap_or(d.max_age_days).max(MIN_AGE_DAYS),
            keep_newest: sessions.unwrap_or(d.keep_newest).max(MIN_KEEP),
            max_bytes: max_bytes.unwrap_or(d.max_bytes),
        }
    }
}

/// Prune under the prune lock, skipping locked logs; returns the deleted session ids
/// (AUD-STORE-006 to AUD-STORE-008).
// @spec AUD-STORE-006, AUD-STORE-007, AUD-STORE-008
pub fn prune(
    sessions_dir: &Path,
    now: SystemTime,
    retention: Retention,
) -> Result<Vec<String>, AuditError> {
    let lock_path = sessions_dir.join(".prune.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(sys::O_NOFOLLOW | sys::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| err(format!("{}: {e}", lock_path.display())))?;
    if !sys::lock_exclusive_nb(&lock).map_err(|e| err(e.to_string()))? {
        // Another process is pruning; it will do the work.
        return Ok(vec![]);
    }
    let all = sessions(sessions_dir);
    let day = Duration::from_secs(86_400);
    // Age from the ULID timestamp, never file metadata (AUD-STORE-007).
    let age = |id: &Ulid| {
        now.duration_since(UNIX_EPOCH + Duration::from_millis(id.timestamp_ms()))
            .unwrap_or_default()
    };
    let newest_floor = all.len().saturating_sub(retention.keep_newest as usize);
    let prunable = |i: usize, id: &Ulid| i < newest_floor && age(id) >= day * MIN_AGE_DAYS;
    let mut deleted = Vec::new();
    let mut alive: Vec<bool> = vec![true; all.len()];
    let try_delete = |i: usize, deleted: &mut Vec<String>, alive: &mut Vec<bool>| -> bool {
        let (id, path, _) = &all[i];
        // Skip a log held by a running session (AUD-STORE-008).
        let Ok(f) = File::open(path) else {
            return false;
        };
        if !sys::lock_exclusive_nb(&f).unwrap_or(false) {
            return false;
        }
        if fs::remove_file(path).is_ok() {
            deleted.push(id.to_string());
            alive[i] = false;
            return true;
        }
        false
    };
    for (i, (id, _, _)) in all.iter().enumerate() {
        if prunable(i, id) && age(id) > day * retention.max_age_days {
            try_delete(i, &mut deleted, &mut alive);
        }
    }
    let mut total: u64 = all
        .iter()
        .zip(&alive)
        .filter(|(_, a)| **a)
        .map(|((_, _, s), _)| *s)
        .sum();
    for (i, (id, _, size)) in all.iter().enumerate() {
        if total <= retention.max_bytes {
            break;
        }
        if alive[i] && prunable(i, id) && try_delete(i, &mut deleted, &mut alive) {
            total -= size;
        }
    }
    sys::unlock(&lock);
    Ok(deleted)
}
