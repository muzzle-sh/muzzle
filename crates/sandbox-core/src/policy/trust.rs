//! Project policy trust (POL-TRUST).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::parse::{MAX_POLICY_BYTES, parse_layer};
use super::{LayerKind, PolicyError, PolicyLayer, Source};

/// One trusted version of a project's `muzzle.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEntry {
    pub sha256: [u8; 32],
    pub snapshot: Vec<u8>,
}

/// The trust store under `<state dir>/trust/` (POL-TRUST-001).
///
/// One file per canonical project root, named by the SHA-256 of that path. Each file is
/// `<hex sha256 of snapshot>\n<snapshot>`, replaced by temp file and rename.
#[derive(Debug)]
pub struct TrustStore {
    pub dir: PathBuf,
}

fn invalid(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

impl TrustStore {
    // @spec POL-TRUST-001
    pub fn open(state_dir: &Path) -> std::io::Result<TrustStore> {
        let dir = state_dir.join("trust");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(TrustStore { dir })
    }

    fn entry_path(&self, project_root: &Path) -> PathBuf {
        let canon = fs::canonicalize(project_root)
            .unwrap_or_else(|_| super::paths::canonicalize(project_root));
        use std::os::unix::ffi::OsStrExt;
        self.dir
            .join(hex::encode(sha256(canon.as_os_str().as_bytes())))
    }

    pub fn get(&self, project_root: &Path) -> std::io::Result<Option<TrustEntry>> {
        read_entry(&self.entry_path(project_root))
    }

    /// Replace the entry for `project_root` (POL-TRUST-010).
    // @spec POL-TRUST-001, POL-TRUST-010
    pub fn set(&self, project_root: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let path = self.entry_path(project_root);
        let mut body = hex::encode(sha256(bytes)).into_bytes();
        body.push(b'\n');
        body.extend_from_slice(bytes);
        atomic_write(&self.dir, &path, &body)?;
        if let Some(c) = repo_key(project_root) {
            atomic_write(&self.dir, &self.repo_entry_path(&c), &body)?;
        }
        Ok(())
    }

    fn repo_entry_path(&self, common: &Path) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        self.dir.join(format!(
            "repo-{}",
            hex::encode(sha256(common.as_os_str().as_bytes()))
        ))
    }

    /// The repository entry for `project_root`'s git repository, when it is a genuine checkout
    /// (POL-TRUST-011, POL-TRUST-012).
    pub fn get_repo(&self, project_root: &Path) -> std::io::Result<Option<TrustEntry>> {
        match repo_key(project_root) {
            Some(c) => read_entry(&self.repo_entry_path(&c)),
            None => Ok(None),
        }
    }

    // @spec POL-TRUST-007
    pub fn remove(&self, project_root: &Path) -> std::io::Result<()> {
        match fs::remove_file(self.entry_path(project_root)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

fn read_entry(path: &Path) -> std::io::Result<Option<TrustEntry>> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let nl = bytes
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| invalid(format!("{}: malformed trust entry", path.display())))?;
    let mut sha = [0u8; 32];
    hex::decode_to_slice(&bytes[..nl], &mut sha)
        .map_err(|_| invalid(format!("{}: malformed trust entry", path.display())))?;
    let snapshot = bytes[nl + 1..].to_vec();
    if sha256(&snapshot) != sha {
        return Err(invalid(format!(
            "{}: trust entry does not match its hash",
            path.display()
        )));
    }
    Ok(Some(TrustEntry {
        sha256: sha,
        snapshot,
    }))
}

/// The canonical git common dir of `project_root`, when it is a genuine checkout: `.git` is a
/// directory, or a file naming `<common>/worktrees/<name>` whose `gitdir` file names this
/// `.git` back. Only `git worktree add` writes that pair.
// @spec POL-TRUST-012
pub fn repo_key(project_root: &Path) -> Option<PathBuf> {
    let root = fs::canonicalize(project_root).ok()?;
    let dotgit = root.join(".git");
    let md = fs::symlink_metadata(&dotgit).ok()?;
    if md.is_dir() {
        return fs::canonicalize(&dotgit).ok();
    }
    if !md.is_file() || md.len() > 4096 {
        return None;
    }
    let text = fs::read_to_string(&dotgit).ok()?;
    let target = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
    let admin = fs::canonicalize(root.join(target)).ok()?;
    let parent = admin.parent()?;
    if parent.file_name()? != "worktrees" {
        return None;
    }
    let common = parent.parent()?.to_path_buf();
    if !fs::symlink_metadata(&common).ok()?.is_dir() {
        return None;
    }
    let back = fs::read_to_string(admin.join("gitdir")).ok()?;
    let back = fs::canonicalize(Path::new(back.trim_end_matches(['\n', '\r']))).ok()?;
    (back == dotgit).then_some(common)
}

/// `--trust-policy`: the project file must exist and hash to `pin` (POL-TRUST-013).
// @spec POL-TRUST-013
pub fn pinned_gate(
    project_root: &Path,
    file: Option<&ProjectFile>,
    pin: &[u8; 32],
) -> Result<TrustOutcome, PolicyError> {
    match file {
        Some(f) if &f.sha256 == pin => Ok(TrustOutcome::Pinned),
        Some(f) => Err(gate_err(
            "POL-TRUST-013",
            project_root,
            format!(
                "--trust-policy {} does not match: the file's SHA-256 is {}; review the change and update the pin",
                hex::encode(pin),
                hex::encode(f.sha256)
            ),
        )),
        None => Err(gate_err(
            "POL-TRUST-013",
            project_root,
            "--trust-policy is set, but there is no muzzle.toml".into(),
        )),
    }
}

/// Write `body` to a fresh temp file in `dir`, fsync it, rename it over `target`, fsync `dir`.
pub(crate) fn atomic_write(dir: &Path, target: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".partial-{}", hex::encode(rnd)));
    let r = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        fs::rename(&tmp, target)?;
        fs::File::open(dir)?.sync_all()
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// The project file's bytes, read once (POL-TRUST-002, POL-TRUST-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFile {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
}

impl ProjectFile {
    /// `Ok(None)` when `muzzle.toml` is absent.
    // @spec POL-TRUST-002, POL-TRUST-003
    pub fn load(project_root: &Path) -> Result<Option<ProjectFile>, PolicyError> {
        let path = project_root.join("muzzle.toml");
        let fail = |why: String| PolicyError {
            spec: "POL-TRUST-002",
            file: Some(path.clone()),
            line: None,
            col: None,
            message: why,
        };
        let mut f = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(fail(
                    "muzzle.toml is a symlink; it must be a regular file".into(),
                ));
            }
            Err(e) => return Err(fail(format!("cannot open muzzle.toml: {e}"))),
        };
        let m = f
            .metadata()
            .map_err(|e| fail(format!("cannot inspect muzzle.toml: {e}")))?;
        if !m.file_type().is_file() {
            return Err(fail("muzzle.toml is not a regular file".into()));
        }
        if m.len() > MAX_POLICY_BYTES as u64 {
            return Err(fail("muzzle.toml is larger than 256 KiB".into()));
        }
        let mut bytes = Vec::with_capacity(m.len() as usize);
        (&mut f)
            .take(MAX_POLICY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| fail(format!("cannot read muzzle.toml: {e}")))?;
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(fail("muzzle.toml is larger than 256 KiB".into()));
        }
        let sha256 = sha256(&bytes);
        Ok(Some(ProjectFile {
            path,
            bytes,
            sha256,
        }))
    }
}

/// What the developer is shown before approving a project file (POL-TRUST-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRequest {
    /// The escaped file, or an escaped diff against the trusted snapshot.
    pub display: String,
    pub is_diff: bool,
    /// The effective grants the project layer adds, one per line.
    pub effective_grants: Vec<String>,
    /// Number of characters flagged by POL-TRUST-006.
    pub flagged_chars: usize,
}

/// The developer's side of the trust gate. The CLI implements it on the terminal.
pub trait Reviewer {
    fn approve(&mut self, req: &ReviewRequest) -> bool;
    fn confirm_removal(&mut self, project_root: &Path) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    NoProjectFile,
    AlreadyTrusted,
    /// Matched `--trust-policy` (POL-TRUST-013).
    Pinned,
    Approved,
    RemovalConfirmed,
}

fn gate_err(spec: &'static str, root: &Path, message: String) -> PolicyError {
    PolicyError {
        spec,
        file: Some(root.join("muzzle.toml")),
        line: None,
        col: None,
        message,
    }
}

fn io_err(root: &Path, e: std::io::Error) -> PolicyError {
    gate_err("POL-TRUST-001", root, format!("trust store: {e}"))
}

/// Run the trust gate for the project file (POL-TRUST-004 to POL-TRUST-008, POL-TRUST-010).
// @spec POL-TRUST-004, POL-TRUST-005, POL-TRUST-007, POL-TRUST-008, POL-TRUST-010, POL-TRUST-011
pub fn trust_gate(
    store: &TrustStore,
    project_root: &Path,
    file: Option<&ProjectFile>,
    interactive: bool,
    reviewer: &mut dyn Reviewer,
) -> Result<TrustOutcome, PolicyError> {
    let entry = store
        .get(project_root)
        .map_err(|e| io_err(project_root, e))?;
    let non_interactive = |what: &str| {
        gate_err(
            "POL-TRUST-008",
            project_root,
            format!(
                "{what} needs review, but this session is non-interactive; run `muzzle policy trust` in {}",
                project_root.display()
            ),
        )
    };
    let Some(f) = file else {
        let Some(_) = entry else {
            return Ok(TrustOutcome::NoProjectFile);
        };
        if !interactive {
            return Err(non_interactive("the removal of the trusted muzzle.toml"));
        }
        if !reviewer.confirm_removal(project_root) {
            return Err(gate_err(
                "POL-TRUST-007",
                project_root,
                "removal of the project policy was not confirmed".into(),
            ));
        }
        store
            .remove(project_root)
            .map_err(|e| io_err(project_root, e))?;
        return Ok(TrustOutcome::RemovalConfirmed);
    };
    if entry.as_ref().is_some_and(|e| e.sha256 == f.sha256) {
        return Ok(TrustOutcome::AlreadyTrusted);
    }
    // Another checkout of the same repository approved these exact bytes (POL-TRUST-011).
    let repo = store
        .get_repo(project_root)
        .map_err(|e| io_err(project_root, e))?;
    if repo.as_ref().is_some_and(|e| e.sha256 == f.sha256) {
        return Ok(TrustOutcome::AlreadyTrusted);
    }
    if !interactive {
        return Err(non_interactive(if entry.is_some() {
            "the changed muzzle.toml"
        } else {
            "the untrusted muzzle.toml"
        }));
    }
    let new_text = String::from_utf8_lossy(&f.bytes);
    let (raw, is_diff) = match &entry {
        Some(e) => (
            line_diff(&String::from_utf8_lossy(&e.snapshot), &new_text),
            true,
        ),
        None => (new_text.to_string(), false),
    };
    let escaped = escape_for_review(&raw);
    let src = Source {
        provider: "project-file".into(),
        location: f.path.to_string_lossy().into_owned(),
    };
    let effective_grants = match parse_layer(&f.bytes, LayerKind::Project, src) {
        Ok(l) => effective_grants(&l),
        Err(e) => vec![format!(
            "(the file does not validate and will be rejected: {e})"
        )],
    };
    let req = ReviewRequest {
        display: escaped.text,
        is_diff,
        effective_grants,
        flagged_chars: escaped.flagged,
    };
    if !reviewer.approve(&req) {
        return Err(gate_err(
            "POL-TRUST-005",
            project_root,
            "the project policy was not approved".into(),
        ));
    }
    store
        .set(project_root, &f.bytes)
        .map_err(|e| io_err(project_root, e))?;
    Ok(TrustOutcome::Approved)
}

/// Everything a project layer adds, one grant per line.
pub fn effective_grants(l: &PolicyLayer) -> Vec<String> {
    let mut g = vec![];
    g.extend(l.extends.iter().map(|r| format!("preset {}", r.value)));
    g.extend(
        l.filesystem
            .read
            .iter()
            .map(|r| format!("read {}", r.value)),
    );
    g.extend(
        l.filesystem
            .write
            .iter()
            .map(|r| format!("write {}", r.value)),
    );
    g.extend(
        l.filesystem
            .deny
            .iter()
            .map(|r| format!("deny {}", r.value)),
    );
    g.extend(
        l.filesystem
            .deny_write
            .iter()
            .map(|r| format!("deny_write {}", r.value)),
    );
    g.extend(
        l.network
            .allow
            .iter()
            .map(|r| format!("network {}", r.value)),
    );
    g.extend(
        l.network
            .loopback_ports
            .iter()
            .map(|r| format!("loopback port {}", r.value)),
    );
    if let Some(u) = &l.network.unknown {
        g.push(format!("unknown hosts: {:?}", u.value).to_lowercase());
    }
    g.extend(l.gates.iter().map(|r| format!("gate {}", r.value.id)));
    g.extend(
        l.gating
            .protected_refs
            .iter()
            .map(|r| format!("protected ref {}", r.value)),
    );
    g.extend(
        l.gating
            .push_repos
            .iter()
            .map(|r| format!("push repo {}", r.value)),
    );
    g.extend(
        l.guard_review_paths
            .iter()
            .map(|r| format!("guarded path {}", r.value)),
    );
    g.into_iter().map(|s| escape_for_review(&s).text).collect()
}

/// A line diff of `old` → `new`: unchanged lines with two spaces, removals with `-`, additions
/// with `+`.
pub(crate) fn line_diff(old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let mut out = String::new();
    if a.len().saturating_mul(b.len()) > 4_000_000 {
        a.iter().for_each(|l| out.push_str(&format!("-{l}\n")));
        b.iter().for_each(|l| out.push_str(&format!("+{l}\n")));
        return out;
    }
    // LCS table, suffix form.
    let mut t = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            t[i][j] = if a[i] == b[j] {
                t[i + 1][j + 1] + 1
            } else {
                t[i + 1][j].max(t[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            out.push_str(&format!("  {}\n", a[i]));
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || t[i][j + 1] >= t[i + 1][j]) {
            out.push_str(&format!("+{}\n", b[j]));
            j += 1;
        } else {
            out.push_str(&format!("-{}\n", a[i]));
            i += 1;
        }
    }
    out
}

/// Text made safe for review display, with the count of flagged characters (POL-TRUST-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escaped {
    pub text: String,
    pub flagged: usize,
}

/// Printable ASCII, tab and LF pass through; every other character becomes a visible `<U+XXXX>`
/// escape and is counted.
// @spec POL-TRUST-006
pub fn escape_for_review(text: &str) -> Escaped {
    let mut out = String::with_capacity(text.len());
    let mut flagged = 0;
    for c in text.chars() {
        if c == '\t' || c == '\n' || (' '..='~').contains(&c) {
            out.push(c);
        } else {
            flagged += 1;
            out.push_str(&format!("<U+{:04X}>", c as u32));
        }
    }
    Escaped { text: out, flagged }
}
