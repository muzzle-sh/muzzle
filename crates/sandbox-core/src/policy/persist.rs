//! Persisting policy writes to `muzzle.toml` (POL-PERSIST).

use std::ffi::CString;
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use toml_edit::{Array, DocumentMut, Item, Value};

use super::trust::{ProjectFile, TrustStore, line_diff, sha256};
use super::{DomainPattern, DomainUsage, LayerKind};

/// A `policy.persisted` audit event as POL reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistEvent {
    Written {
        file: PathBuf,
        entry: String,
        new_hash: [u8; 32],
    },
    RefusedUntrustedChange {
        file: PathBuf,
    },
}

/// Refusal carrying the diff against the trusted snapshot (POL-PERSIST-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistRefusal {
    pub diff: String,
}

#[derive(Debug)]
pub enum PersistError {
    Refused(PersistRefusal),
    Io(std::io::Error),
    /// The project directory is no longer the session's `{project}` (POL-PERSIST-003 step 1).
    ProjectMoved,
}

impl From<std::io::Error> for PersistError {
    fn from(e: std::io::Error) -> Self {
        PersistError::Io(e)
    }
}

/// The writer for `muzzle.toml`.
pub struct PolicyWriter<'a> {
    pub project_root: PathBuf,
    /// Device and inode of `{project}` at session start.
    pub project_id: (u64, u64),
    pub store: &'a TrustStore,
    /// Preset hint applied this session, if any (POL-PERSIST-006).
    pub preset_hint: Option<String>,
    pub audit: &'a mut dyn FnMut(PersistEvent),
}

fn invalid(msg: impl Into<String>) -> PersistError {
    PersistError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        msg.into(),
    ))
}

/// The comparison key for an allow entry: normalized when it parses, raw otherwise.
fn allow_key(s: &str) -> String {
    DomainPattern::parse(s, LayerKind::User, DomainUsage::NetworkAllow)
        .map(|p| p.to_string())
        .unwrap_or_else(|_| s.to_string())
}

fn push_unique(arr: &mut Array, host: &str) -> bool {
    let key = allow_key(host);
    if arr
        .iter()
        .any(|v| v.as_str().is_some_and(|s| allow_key(s) == key))
    {
        return false;
    }
    let first_prefix = arr
        .get(0)
        .and_then(|v| v.decor().prefix())
        .and_then(|p| p.as_str())
        .unwrap_or("")
        .to_string();
    // Everything between the last value and `]`, wherever toml_edit keeps it.
    let last_suffix = arr
        .iter()
        .last()
        .and_then(|v| v.decor().suffix())
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let tail = format!("{last_suffix}{}", arr.trailing().as_str().unwrap_or(""));
    let multiline = first_prefix.contains('\n') || tail.contains('\n');
    if multiline && let Some(last) = arr.len().checked_sub(1).and_then(|i| arr.get_mut(i)) {
        last.decor_mut().set_suffix("");
    }
    arr.push(host);
    // Multi-line array: the new entry goes on its own line after anything trailing the last
    // one (such as a comment), with the first entry's indentation.
    if multiline && let Some(nl) = tail.rfind('\n') {
        let indent = first_prefix.rsplit('\n').next().unwrap_or("").to_string();
        let last = arr.len() - 1;
        if let Some(v) = arr.get_mut(last) {
            v.decor_mut()
                .set_prefix(format!("{}{indent}", &tail[..=nl]));
        }
        arr.set_trailing(format!("\n{}", &tail[nl + 1..]));
        arr.set_trailing_comma(true);
    }
    true
}

/// `original` with `host` added to `network.allow`, formatting preserved (POL-PERSIST-004).
/// `None` when the host is already listed.
fn add_allow(original: &str, host: &str) -> Result<Option<String>, PersistError> {
    let crlf = original.contains("\r\n") && !original.replace("\r\n", "").contains('\n');
    let mut doc: DocumentMut = original
        .parse()
        .map_err(|e| invalid(format!("muzzle.toml is not valid TOML: {e}")))?;
    let changed = match doc.get_mut("network") {
        None => {
            let nl = if crlf { "\r\n" } else { "\n" };
            let mut out = original.to_string();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push_str(nl);
            }
            out.push_str(&format!("[network]{nl}allow = [{}]{nl}", Value::from(host)));
            return Ok(Some(out));
        }
        Some(Item::Table(t)) => match t.get_mut("allow") {
            Some(item) => {
                let arr = item
                    .as_array_mut()
                    .ok_or_else(|| invalid("network.allow is not an array"))?;
                push_unique(arr, host)
            }
            None => {
                let mut arr = Array::new();
                arr.push(host);
                t.insert("allow", Item::Value(Value::Array(arr)));
                true
            }
        },
        Some(Item::Value(Value::InlineTable(t))) => match t.get_mut("allow") {
            Some(v) => {
                let arr = v
                    .as_array_mut()
                    .ok_or_else(|| invalid("network.allow is not an array"))?;
                push_unique(arr, host)
            }
            None => {
                let mut arr = Array::new();
                arr.push(host);
                t.insert("allow", Value::Array(arr));
                true
            }
        },
        Some(_) => return Err(invalid("`network` is not a table")),
    };
    if !changed {
        return Ok(None);
    }
    let mut out = doc.to_string();
    if crlf {
        out = out.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    Ok(Some(out))
}

impl PolicyWriter<'_> {
    fn file(&self) -> PathBuf {
        self.project_root.join("muzzle.toml")
    }

    /// POL-PERSIST-001/002: the current file (if any), when it may be written.
    fn verified_current(&mut self) -> Result<Option<Vec<u8>>, PersistError> {
        let current = ProjectFile::load(&self.project_root).map_err(|e| invalid(e.to_string()))?;
        let entry = self.store.get(&self.project_root)?;
        let ok = match (&current, &entry) {
            (Some(f), Some(e)) => f.sha256 == e.sha256,
            (None, None) => true,
            _ => false,
        };
        if !ok {
            let old = entry
                .map(|e| String::from_utf8_lossy(&e.snapshot).into_owned())
                .unwrap_or_default();
            let new = current
                .map(|f| String::from_utf8_lossy(&f.bytes).into_owned())
                .unwrap_or_default();
            let file = self.file();
            (self.audit)(PersistEvent::RefusedUntrustedChange { file });
            return Err(PersistError::Refused(PersistRefusal {
                diff: line_diff(&old, &new),
            }));
        }
        Ok(current.map(|f| f.bytes))
    }

    /// Add `host` to `network.allow` (break-glass "allowlist").
    // @spec POL-PERSIST-001, POL-PERSIST-002, POL-PERSIST-004, POL-PERSIST-005, POL-PERSIST-006
    pub fn add_network_allow(&mut self, host: &str) -> Result<(), PersistError> {
        let current = self.verified_current()?;
        let content = match current {
            Some(bytes) => {
                let text = String::from_utf8(bytes)
                    .map_err(|_| invalid("muzzle.toml is not valid UTF-8"))?;
                match add_allow(&text, host)? {
                    Some(t) => t,
                    None => return Ok(()),
                }
            }
            None => {
                let mut t = String::new();
                if let Some(h) = &self.preset_hint {
                    let list: Vec<String> = super::builtin::hint_presets(h)
                        .into_iter()
                        .map(|p| Value::from(p).to_string())
                        .collect();
                    t.push_str(&format!("extends = [{}]\n\n", list.join(", ")));
                }
                t.push_str(&format!("[network]\nallow = [{}]\n", Value::from(host)));
                t
            }
        };
        self.commit(content.as_bytes(), host)
    }

    /// Write a whole new file (`muzzle init`).
    // @spec POL-PERSIST-003
    pub fn write_new(&mut self, content: &str) -> Result<(), PersistError> {
        self.verified_current()?;
        self.commit(content.as_bytes(), "muzzle.toml")
    }

    /// POL-PERSIST-003 and POL-PERSIST-005.
    // @spec POL-PERSIST-003, POL-PERSIST-005
    fn commit(&mut self, bytes: &[u8], entry: &str) -> Result<(), PersistError> {
        let dir = open_dir(&self.project_root)?;
        let m = std::fs::File::from(dir.try_clone()?).metadata()?;
        if (m.dev(), m.ino()) != self.project_id {
            return Err(PersistError::ProjectMoved);
        }
        write_atomic_at(&dir, bytes)?;
        self.store.set(&self.project_root, bytes)?;
        let file = self.file();
        (self.audit)(PersistEvent::Written {
            file,
            entry: entry.to_string(),
            new_hash: sha256(bytes),
        });
        Ok(())
    }
}

fn cstr(p: &Path) -> std::io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))
}

fn cvt(r: libc::c_int) -> std::io::Result<libc::c_int> {
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn open_dir(path: &Path) -> std::io::Result<OwnedFd> {
    let c = cstr(path)?;
    // SAFETY: c is a valid path; the returned fd is owned below.
    let fd = cvt(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Temp file (exclusive, no-follow, 0600) in `dir`, fsync, rename over `muzzle.toml`, fsync dir.
fn write_atomic_at(dir: &OwnedFd, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = CString::new(format!(".muzzle.toml.{}", hex::encode(rnd))).unwrap();
    let target = CString::new("muzzle.toml").unwrap();
    // SAFETY: valid dirfd and names.
    let fd = cvt(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    })?;
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let r = (|| {
        f.write_all(bytes)?;
        crate::sys::full_sync(&f)?;
        cvt(unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                tmp.as_ptr(),
                dir.as_raw_fd(),
                target.as_ptr(),
            )
        })?;
        cvt(unsafe { libc::fsync(dir.as_raw_fd()) }).map(|_| ())
    })();
    if r.is_err() {
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
    }
    r
}

/// Device and inode of a directory, for [`PolicyWriter::project_id`].
pub fn dir_id(path: &Path) -> std::io::Result<(u64, u64)> {
    let m = std::fs::File::from(open_dir(path)?).metadata()?;
    Ok((m.dev(), m.ino()))
}

#[cfg(test)]
mod tests {
    use super::add_allow;

    // @spec POL-PERSIST-004
    #[test]
    fn multiline_array_gets_a_new_line_after_a_trailing_comment() {
        let out = add_allow(
            "[network]\nallow = [\n  \"a.example\", # main api\n]\n",
            "b.example",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            out,
            "[network]\nallow = [\n  \"a.example\", # main api\n  \"b.example\",\n]\n"
        );
        let out = add_allow(
            "[network]\nallow = [\n    \"a.example\",\n    \"c.example\"\n]\n",
            "b.example",
        )
        .unwrap()
        .unwrap();
        assert!(
            out.contains("\"c.example\",") && out.contains("    \"b.example\""),
            "{out}"
        );
        assert!(out.parse::<toml::Table>().is_ok(), "{out}");
        let crlf = add_allow(
            "[network]\r\nallow = [\r\n  \"a.example\",\r\n]\r\n",
            "b.example",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            crlf,
            "[network]\r\nallow = [\r\n  \"a.example\",\r\n  \"b.example\",\r\n]\r\n"
        );
    }
}
