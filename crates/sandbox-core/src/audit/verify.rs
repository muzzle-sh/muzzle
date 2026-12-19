//! Chain verification (AUD-VERIFY).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::jcs::canonicalize;
use crate::sys;

/// Verification result for one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    IntactSealed,
    Unsealed,
    InProgress,
    /// The first record that fails verification.
    Broken {
        seq: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    pub message: String,
}

fn verr(m: impl Into<String>) -> VerifyError {
    VerifyError { message: m.into() }
}

/// The complete lines of a log and the partial final line, if any.
pub(crate) fn split_lines(log: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut lines: Vec<&[u8]> = log.split(|b| *b == b'\n').collect();
    let partial = lines.pop().unwrap_or(&[]);
    (lines, partial)
}

fn hex32(v: &Value) -> Option<[u8; 32]> {
    let s = v.as_str()?;
    if s.len() != 64 || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Whether a line parses as a record header: an object with `seq`, `prev` and `hash`.
fn header_ok(line: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    v.is_object()
        && v.get("seq").is_some_and(Value::is_string)
        && hex32(&v["prev"]).is_some()
        && v.get("hash").is_some()
}

/// Check one complete line against its position and predecessor; `Some(hash)` when intact.
fn check(line: &[u8], index: u64, prev: Option<[u8; 32]>) -> Option<([u8; 32], String)> {
    let v: Value = serde_json::from_slice(line).ok()?;
    // Byte-identical to its own JCS form; this also rejects duplicate keys (AUD-VERIFY-003).
    if canonicalize(&v).as_bytes() != line {
        return None;
    }
    let obj = v.as_object()?;
    if obj.get("seq")?.as_str()? != index.to_string() {
        return None;
    }
    let p = hex32(obj.get("prev")?)?;
    if let Some(expected) = prev
        && p != expected
    {
        return None;
    }
    let stored = hex32(obj.get("hash")?)?;
    let mut without = obj.clone();
    without.remove("hash");
    let mut h = Sha256::new();
    h.update(p);
    h.update(canonicalize(&Value::Object(without)).as_bytes());
    let got: [u8; 32] = h.finalize().into();
    (got == stored).then(|| {
        (
            got,
            obj.get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        )
    })
}

/// Verify log bytes: chain, JCS form, duplicate keys, seal (AUD-VERIFY-002 to AUD-VERIFY-004).
// @spec AUD-VERIFY-002, AUD-VERIFY-003, AUD-VERIFY-004
pub fn verify_bytes(log: &[u8]) -> Result<VerifyStatus, VerifyError> {
    let (lines, partial) = split_lines(log);
    match lines.first() {
        Some(h) if header_ok(h) => {}
        Some(_) => return Err(verr("unparseable header")),
        None if !partial.is_empty() && header_ok(partial) => return Ok(VerifyStatus::Unsealed),
        None => {
            return Err(verr(if log.is_empty() {
                "empty log"
            } else {
                "unparseable header"
            }));
        }
    }
    let mut prev = None;
    let mut sealed = false;
    for (i, line) in lines.iter().enumerate() {
        let i = i as u64;
        if sealed {
            return Ok(VerifyStatus::Broken { seq: i });
        }
        match check(line, i, prev) {
            Some((hash, ty)) => {
                prev = Some(hash);
                sealed = ty == "session.end" || ty == "session.abort";
            }
            None => return Ok(VerifyStatus::Broken { seq: i }),
        }
    }
    if !partial.is_empty() || !sealed {
        Ok(VerifyStatus::Unsealed)
    } else {
        Ok(VerifyStatus::IntactSealed)
    }
}

/// Read a log file and report whether a live session holds its lock (AUD-STORE-004).
pub(crate) fn read_log(path: &Path) -> Result<(Vec<u8>, bool), VerifyError> {
    let e = |x: std::io::Error| verr(format!("{}: {x}", path.display()));
    let mut f = File::open(path).map_err(e)?;
    if !f.metadata().map_err(e)?.is_file() {
        return Err(verr(format!("{}: not a regular file", path.display())));
    }
    let free = sys::lock_shared_nb(&f).map_err(e)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(e)?;
    if free {
        sys::unlock(&f);
    }
    Ok((buf, !free))
}

/// Verify a log file, reporting `InProgress` while a live session holds its lock.
// @spec AUD-VERIFY-001
pub fn verify_file(path: &Path) -> Result<VerifyStatus, VerifyError> {
    let (bytes, locked) = read_log(path)?;
    if locked {
        Ok(VerifyStatus::InProgress)
    } else {
        verify_bytes(&bytes)
    }
}

/// `muzzle verify` exit code (AUD-VERIFY-001).
// @spec AUD-VERIFY-001
pub fn exit_code(result: &Result<VerifyStatus, VerifyError>) -> i32 {
    match result {
        Ok(VerifyStatus::IntactSealed) => 0,
        Ok(VerifyStatus::Broken { .. }) => 1,
        Ok(VerifyStatus::Unsealed) => 2,
        Ok(VerifyStatus::InProgress) => 3,
        Err(_) => 4,
    }
}
