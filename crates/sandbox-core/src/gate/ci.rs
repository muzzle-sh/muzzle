//! CI definitions in a push (GATE-PUSH-022 to -031): which paths are CI definitions, what the
//! host advertised before the push, what a command changes in them, and what the prompt, the
//! refusal and the audit record say about it (GATE-CH-008/009, GATE-MSG-003, GATE-PUSH-030).
//! Objects are read with the ancestry walk's hash-verifying reader; git is never run.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::PushKind;
use super::push::odb::{Fail, Odb};
use super::push::{Command, RepoId, WalkLimits};

/// The built-in CI paths (GATE-PUSH-023).
pub const BUILTIN_CI_PATHS: [&str; 4] = [
    ".github/workflows/**",
    ".github/actions/**",
    ".gitlab-ci.yml",
    "bitbucket-pipelines.yml",
];

/// The advertisement observer's decoded limit (GATE-PUSH-025).
pub const ADVERT_DECODED_LIMIT: usize = 16 * 1024 * 1024;

/// The empty tree, the base of a push to a repository with no protected ref (GATE-CH-008).
pub const EMPTY_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
pub const EMPTY_TREE_SHA256: &str =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

/// Tag levels followed (GATE-PUSH-027).
const MAX_PEEL: usize = 8;
/// Changes listed in a prompt (GATE-CH-008) and recorded (GATE-PUSH-030).
const PROMPT_CHANGES: usize = 10;
const AUDIT_CHANGES: usize = 50;
/// The prompt's detail line cap (GATE-UI-004) and the ng path cap (GATE-MSG-003).
const LINE_CAP: usize = 160;
const NG_PATH_CAP: usize = 100;
/// Blobs larger than this are described by size (GATE-CH-008).
const TEXT_LIMIT: usize = 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// CI paths

/// The CI paths in effect: the built-in ones, then `extra` (`[gating] ci_paths`), without
/// duplicates.
// @spec GATE-PUSH-023
pub fn ci_paths(extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = BUILTIN_CI_PATHS.iter().map(|s| s.to_string()).collect();
    for e in extra {
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    out
}

/// One path component against one pattern component: `*` any run, `?` one character.
fn comp_match(p: &[u8], s: &[u8]) -> bool {
    match p {
        [] => s.is_empty(),
        [b'*', rest @ ..] => (0..=s.len()).any(|i| comp_match(rest, &s[i..])),
        [b'?', rest @ ..] => !s.is_empty() && comp_match(rest, &s[1..]),
        [c, rest @ ..] => s.first() == Some(c) && comp_match(rest, &s[1..]),
    }
}

fn path_match(p: &[&str], s: &[&str]) -> bool {
    match p {
        [] => s.is_empty(),
        ["**", rest @ ..] => (0..=s.len()).any(|i| path_match(rest, &s[i..])),
        [c, rest @ ..] => {
            !s.is_empty() && comp_match(c.as_bytes(), s[0].as_bytes()) && path_match(rest, &s[1..])
        }
    }
}

/// Whether some path below directory `dir` could match `p`.
fn may_contain(p: &[&str], dir: &[&str]) -> bool {
    match p {
        [] => false,
        ["**", ..] => true,
        [c, rest @ ..] => match dir {
            [] => true,
            [d, drest @ ..] => comp_match(c.as_bytes(), d.as_bytes()) && may_contain(rest, drest),
        },
    }
}

/// Patterns split into components, once per inspection.
struct Patterns(Vec<Vec<String>>);

impl Patterns {
    fn new(patterns: &[String]) -> Patterns {
        Patterns(
            patterns
                .iter()
                .map(|p| p.split('/').map(str::to_string).collect())
                .collect(),
        )
    }
    fn each(&self) -> impl Iterator<Item = Vec<&str>> {
        self.0
            .iter()
            .map(|p| p.iter().map(String::as_str).collect())
    }
    fn matches(&self, comps: &[&str]) -> bool {
        !comps.is_empty() && self.each().any(|p| path_match(&p, comps))
    }
    fn descend(&self, comps: &[&str]) -> bool {
        self.each().any(|p| may_contain(&p, comps))
    }
}

/// Whether `path` (slash-separated, from the repository root) is a CI path (GATE-PUSH-023).
// @spec GATE-PUSH-023
pub fn is_ci_path(patterns: &[String], path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let comps: Vec<&str> = path.split('/').collect();
    Patterns::new(patterns).matches(&comps)
}

/// For a GitHub contents API path (`/repos/{owner}/{repo}/contents/{path}`, query allowed):
/// whether it names a CI path (GATE-BI-004). `None` when the path isn't a contents path.
// @spec GATE-BI-004
pub fn contents_is_ci(patterns: &[String], api_path: &str) -> Option<bool> {
    let raw = api_path.split('?').next().unwrap_or("");
    let file = contents_file(raw)?;
    let Some(bytes) = decode_strict(file) else {
        return Some(true);
    };
    let Ok(p) = String::from_utf8(bytes) else {
        return Some(true);
    };
    if p.contains(['\\', '\0']) {
        return Some(true);
    }
    let p = p.strip_prefix('/').unwrap_or(&p);
    let p = p.trim_end_matches('/');
    let comps: Vec<&str> = p.split('/').collect();
    if comps
        .iter()
        .any(|c| c.is_empty() || *c == "." || *c == "..")
    {
        return Some(true);
    }
    Some(Patterns::new(patterns).matches(&comps))
}

/// The raw part after `/repos/{owner}/{repo}/contents/`.
fn contents_file(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("/repos/")?;
    let mut it = rest.splitn(4, '/');
    let (owner, repo, contents, file) = (it.next()?, it.next()?, it.next()?, it.next()?);
    (!owner.is_empty() && !repo.is_empty() && contents == "contents").then_some(file)
}

/// Percent-decode once; `None` for a bad escape.
fn decode_strict(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// The advertisement

/// One advertised protected ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisedRef {
    pub refname: String,
    pub oid: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvertStep {
    More,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdvState {
    /// Before the head.
    Unstarted,
    /// The first packet: the `# service` header or the first ref.
    Start,
    /// After the header: its flush.
    HeaderFlush,
    /// Ref lines; `true` until the first.
    Refs(bool),
    Done,
}

/// Reads a `git-receive-pack` ref advertisement (GATE-PUSH-025).
#[derive(Debug)]
pub struct AdvertReader {
    protected: Vec<String>,
    state: AdvState,
    started: bool,
    buf: Vec<u8>,
    taken: usize,
    width: Option<usize>,
    refs: Vec<AdvertisedRef>,
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn zero(oid: &str) -> bool {
    oid.bytes().all(|c| c == b'0')
}

impl AdvertReader {
    /// `protected`: the protected-ref patterns (GATE-BI-003).
    pub fn new(protected: &[String]) -> AdvertReader {
        AdvertReader {
            protected: protected.to_vec(),
            state: AdvState::Unstarted,
            started: false,
            buf: Vec::new(),
            taken: 0,
            width: None,
            refs: Vec::new(),
        }
    }

    // @spec GATE-PUSH-025
    pub fn head(&mut self, status: u16, content_type: Option<&[u8]>) -> AdvertStep {
        if self.state != AdvState::Unstarted {
            return self.step();
        }
        let media_ok = content_type
            .and_then(|c| std::str::from_utf8(c).ok())
            .and_then(|c| c.split(';').next())
            .is_some_and(|m| {
                m.trim()
                    .eq_ignore_ascii_case("application/x-git-receive-pack-advertisement")
            });
        if status != 200 || !media_ok {
            self.state = AdvState::Done;
            return AdvertStep::Done;
        }
        self.started = true;
        self.state = AdvState::Start;
        AdvertStep::More
    }

    fn step(&self) -> AdvertStep {
        if self.state == AdvState::Done {
            AdvertStep::Done
        } else {
            AdvertStep::More
        }
    }

    pub fn body(&mut self, bytes: &[u8]) -> AdvertStep {
        if matches!(self.state, AdvState::Done | AdvState::Unstarted) {
            return AdvertStep::Done;
        }
        let room = ADVERT_DECODED_LIMIT.saturating_sub(self.taken);
        let k = bytes.len().min(room);
        self.buf.extend_from_slice(&bytes[..k]);
        self.taken += k;
        let mut pos = 0;
        while self.state != AdvState::Done {
            let Some(h) = self.buf.get(pos..pos + 4) else {
                break;
            };
            let len = std::str::from_utf8(h)
                .ok()
                .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                .and_then(|h| usize::from_str_radix(h, 16).ok());
            let Some(len) = len else {
                self.state = AdvState::Done;
                break;
            };
            if len == 0 {
                pos += 4;
                self.state = match self.state {
                    AdvState::HeaderFlush => AdvState::Refs(true),
                    _ => AdvState::Done,
                };
                continue;
            }
            if !(5..=65520).contains(&len) {
                self.state = AdvState::Done;
                break;
            }
            if self.buf.len() < pos + len {
                break;
            }
            let line = self.buf[pos + 4..pos + len].to_vec();
            pos += len;
            self.packet(&line);
        }
        self.buf.drain(..pos);
        if k < bytes.len() {
            // The decoded limit: what was read stands.
            self.state = AdvState::Done;
        }
        self.step()
    }

    fn packet(&mut self, line: &[u8]) {
        match self.state {
            AdvState::Start if line.starts_with(b"# service=") => {
                self.state = AdvState::HeaderFlush;
            }
            AdvState::Start => {
                self.state = AdvState::Refs(true);
                self.ref_line(line, true);
            }
            AdvState::Refs(first) => self.ref_line(line, first),
            _ => self.state = AdvState::Done,
        }
    }

    fn ref_line(&mut self, line: &[u8], first: bool) {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let nul = line.iter().position(|c| *c == 0);
        let line = match (nul, first) {
            (Some(n), true) => &line[..n],
            (None, false) => line,
            _ => {
                self.state = AdvState::Done;
                return;
            }
        };
        let parsed = std::str::from_utf8(line)
            .ok()
            .and_then(|t| t.split_once(' '))
            .filter(|(o, n)| is_hex_oid(o) && !n.is_empty() && !n.contains(' '));
        let Some((oid, name)) = parsed else {
            self.state = AdvState::Done;
            return;
        };
        if *self.width.get_or_insert(oid.len()) != oid.len() {
            self.state = AdvState::Done;
            return;
        }
        self.state = AdvState::Refs(false);
        if name == ".have" || name.ends_with("^{}") {
            return;
        }
        if self.protected.iter().any(|p| super::glob_match(p, name)) {
            self.refs.push(AdvertisedRef {
                refname: name.to_string(),
                oid: oid.to_string(),
            });
        }
    }

    /// What to record for the repository, however the body ended; `None` leaves the record
    /// unchanged.
    pub fn finish(self) -> Option<Vec<AdvertisedRef>> {
        self.started.then_some(self.refs)
    }
}

/// The latest advertisement per repository, for the session (GATE-PUSH-025).
#[derive(Debug, Default, Clone)]
pub struct AdvertBook {
    refs: HashMap<RepoId, Vec<AdvertisedRef>>,
}

impl AdvertBook {
    pub fn record(&mut self, repo: &RepoId, refs: Vec<AdvertisedRef>) {
        self.refs.insert(repo.clone(), refs);
    }
    pub fn get(&self, repo: &RepoId) -> Option<&[AdvertisedRef]> {
        self.refs.get(repo).map(Vec::as_slice)
    }
}

/// For a `GET` of a `git-receive-pack` advertisement on a git host, its repository
/// (GATE-PUSH-025).
// @spec GATE-PUSH-025
pub fn advert_target(
    req: &crate::http::Request,
    git_hosts: &[crate::policy::DomainPattern],
) -> Option<RepoId> {
    if req.method != "GET" || !git_hosts.iter().any(|h| h.matches(&req.host, req.port)) {
        return None;
    }
    let receive = req
        .query()
        .is_some_and(|q| q.split('&').any(|kv| kv == "service=git-receive-pack"));
    if !receive {
        return None;
    }
    let (path, _) = super::normalize_path(req.path());
    let repo_path = path.strip_suffix("/info/refs")?;
    super::push::repo_at(&req.host, req.port, repo_path)
}

// ---------------------------------------------------------------------------------------------
// Inspection

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    Removed,
}

impl ChangeKind {
    fn word(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Modified => "modified",
            ChangeKind::Removed => "removed",
        }
    }
}

/// A tree entry at a CI path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Git's octal mode as a number: 0o100644, 0o100755, 0o120000, 0o160000, 0o040000.
    pub mode: u32,
    pub oid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
    pub old: Option<Entry>,
    pub new: Option<Entry>,
}

/// What a command was compared with (GATE-PUSH-024/026/031).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// The command's old-oid.
    Old,
    /// A protected ref from the advertisement (its tip or the fork point).
    Protected(String),
    /// The advertisement lists no protected ref.
    Empty,
}

/// Why a command couldn't be inspected (GATE-PUSH-027/029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uninspectable {
    /// An object on the pushed side or the base is missing.
    Missing(String),
    /// An object failed hash verification.
    Corrupt(String),
    /// A tree or tag object doesn't parse.
    Malformed(String),
    /// A new ref pushed with no advertisement read for the repository.
    NoAdvertisement,
    /// More than the entry limit was read.
    TooManyEntries,
    /// The comparison ran out of time.
    TooSlow,
    /// A tag that doesn't end at a commit, or a chain longer than 8.
    NotACommit(String),
    /// No readable protected ref matched, and these were skipped because their commits fail
    /// verification or don't parse (GATE-PUSH-029).
    Skipped(Vec<String>),
    /// No readable protected ref matched, and these protected refs' commits aren't in the local
    /// repository: refused with a `git fetch` hint (GATE-PUSH-033).
    NotFetched(Vec<String>),
}

impl std::fmt::Display for Uninspectable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Uninspectable::Missing(o) => write!(f, "object {o} isn't in the local repository"),
            Uninspectable::Corrupt(o) => write!(f, "object {o} failed verification"),
            Uninspectable::Malformed(o) => write!(f, "object {o} doesn't parse"),
            Uninspectable::NoAdvertisement => {
                write!(f, "muzzle didn't see the host's refs for this push")
            }
            Uninspectable::TooManyEntries => write!(
                f,
                "more than {} tree entries to compare",
                CiLimits::default().max_entries
            ),
            Uninspectable::TooSlow => write!(
                f,
                "the comparison took longer than {} ms",
                CiLimits::default().max_time.as_millis()
            ),
            Uninspectable::NotACommit(o) => write!(f, "{o} doesn't lead to a commit"),
            Uninspectable::Skipped(refs) => write!(
                f,
                "couldn't check against {} (not in the local repository)",
                refs.join(", ")
            ),
            Uninspectable::NotFetched(refs) => write!(
                f,
                "couldn't check against {} (changed on the host since the last fetch)",
                refs.join(", ")
            ),
        }
    }
}

/// One command's CI inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub refname: String,
    /// Changed CI entries, by path in byte order.
    pub changes: Vec<Change>,
    pub base: Option<Base>,
    /// The commit compared with (old-oid, a protected tip or a fork point); `None` for
    /// `Base::Empty` or when not inspectable.
    pub base_commit: Option<String>,
    /// The pushed commit (a tag followed to its commit).
    pub new_commit: Option<String>,
    pub uninspectable: Option<Uninspectable>,
}

impl Inspection {
    /// Whether the command is a `ci_change` (GATE-PUSH-022/029).
    pub fn is_change(&self) -> bool {
        self.uninspectable.is_some() || !self.changes.is_empty()
    }
}

/// GATE-PUSH-029's limits; the fork-point search uses `walk` (GATE-PUSH-008).
#[derive(Debug, Clone, Copy)]
pub struct CiLimits {
    pub max_entries: usize,
    pub max_time: Duration,
    pub walk: WalkLimits,
}

impl Default for CiLimits {
    fn default() -> Self {
        CiLimits {
            max_entries: 50_000,
            max_time: Duration::from_millis(200),
            walk: WalkLimits::default(),
        }
    }
}

/// The repository's object id width in hex digits, from its config.
fn hex_len(gitdir: &Path) -> usize {
    let cfg = std::fs::read_to_string(gitdir.join("config")).unwrap_or_default();
    let sha256 = cfg.lines().any(|l| {
        let l = l.trim().to_ascii_lowercase();
        l.starts_with("objectformat")
            && l.split_once('=').is_some_and(|(_, v)| v.trim() == "sha256")
    });
    if sha256 { 64 } else { 40 }
}

type R<T> = Result<T, Uninspectable>;

#[derive(Debug)]
struct TreeEntry {
    mode: u32,
    name: String,
    oid: String,
}

impl TreeEntry {
    fn is_tree(&self) -> bool {
        self.mode == 0o040000
    }
    fn entry(&self) -> Entry {
        Entry {
            mode: self.mode,
            oid: self.oid.clone(),
        }
    }
}

type Queue = BinaryHeap<(i64, Reverse<u64>, String)>;

struct Inspector<'a> {
    odb: Odb,
    hexlen: usize,
    patterns: &'a Patterns,
    limits: CiLimits,
    start: Instant,
    entries: usize,
    trees: HashMap<String, Rc<Vec<TreeEntry>>>,
    commits: HashMap<String, (Vec<String>, i64)>,
    shallow: bool,
}

fn parse_mode(m: &[u8]) -> Option<u32> {
    match m {
        b"100644" => Some(0o100644),
        b"100755" => Some(0o100755),
        b"100664" => Some(0o100664),
        b"120000" => Some(0o120000),
        b"160000" => Some(0o160000),
        b"40000" => Some(0o040000),
        _ => None,
    }
}

impl<'a> Inspector<'a> {
    fn new(gitdir: &Path, patterns: &'a Patterns, limits: CiLimits) -> Inspector<'a> {
        let hexlen = hex_len(gitdir);
        Inspector {
            odb: Odb::open(&gitdir.join("objects"), hexlen),
            hexlen,
            patterns,
            limits,
            start: Instant::now(),
            entries: 0,
            trees: HashMap::new(),
            commits: HashMap::new(),
            shallow: std::fs::metadata(gitdir.join("shallow")).is_ok_and(|m| m.len() > 0),
        }
    }

    fn valid(&self, oid: &str) -> bool {
        oid.len() == self.hexlen && is_hex_oid(oid)
    }

    fn time(&self) -> R<()> {
        if self.start.elapsed() >= self.limits.max_time {
            return Err(Uninspectable::TooSlow);
        }
        Ok(())
    }

    fn object(&self, oid: &str) -> R<(u8, Vec<u8>)> {
        self.time()?;
        let id = hex::decode(oid).map_err(|_| Uninspectable::Malformed(oid.into()))?;
        self.odb.read(&id).map_err(|f| match f {
            Fail::Missing => Uninspectable::Missing(oid.into()),
            Fail::Corrupt => Uninspectable::Corrupt(oid.into()),
        })
    }

    /// The first line's value after `key `, as an object id.
    fn header_id(&self, data: &[u8], key: &[u8]) -> Option<String> {
        let first = data.split(|c| *c == b'\n').next().unwrap_or(b"");
        first
            .strip_prefix(key)
            .and_then(|t| std::str::from_utf8(t).ok())
            .filter(|t| self.valid(t))
            .map(str::to_string)
    }

    /// Follow tags to a commit (GATE-PUSH-027): the commit and its root tree.
    fn peel(&self, oid: &str) -> R<(String, String)> {
        if !self.valid(oid) {
            return Err(Uninspectable::Malformed(oid.into()));
        }
        let mut cur = oid.to_string();
        for depth in 0..=MAX_PEEL {
            let (kind, data) = self.object(&cur)?;
            match kind {
                1 => {
                    let tree = self
                        .header_id(&data, b"tree ")
                        .ok_or_else(|| Uninspectable::Malformed(cur.clone()))?;
                    return Ok((cur, tree));
                }
                4 if depth < MAX_PEEL => {
                    cur = self
                        .header_id(&data, b"object ")
                        .ok_or_else(|| Uninspectable::Malformed(cur.clone()))?;
                }
                _ => return Err(Uninspectable::NotACommit(oid.into())),
            }
        }
        Err(Uninspectable::NotACommit(oid.into()))
    }

    /// A tree's entries, verified to be what git itself writes.
    fn tree(&mut self, oid: &str) -> R<Rc<Vec<TreeEntry>>> {
        if let Some(t) = self.trees.get(oid) {
            return Ok(t.clone());
        }
        let (kind, data) = self.object(oid)?;
        let bad = || Uninspectable::Malformed(oid.into());
        if kind != 2 {
            return Err(bad());
        }
        let hl = self.hexlen / 2;
        let mut out = Vec::new();
        let mut names: HashSet<&[u8]> = HashSet::new();
        let mut prev: Option<Vec<u8>> = None;
        let mut i = 0;
        while i < data.len() {
            let sp = data[i..].iter().position(|c| *c == b' ').ok_or_else(bad)? + i;
            let mode = parse_mode(&data[i..sp]).ok_or_else(bad)?;
            let nul = data[sp + 1..]
                .iter()
                .position(|c| *c == 0)
                .ok_or_else(bad)?
                + sp
                + 1;
            let name = &data[sp + 1..nul];
            let id = data.get(nul + 1..nul + 1 + hl).ok_or_else(bad)?;
            i = nul + 1 + hl;
            if name.is_empty()
                || name == b"."
                || name == b".."
                || name.eq_ignore_ascii_case(b".git")
                || name.contains(&b'/')
            {
                return Err(bad());
            }
            let mut key = name.to_vec();
            if mode == 0o040000 {
                key.push(b'/');
            }
            if prev.as_ref().is_some_and(|p| *p >= key) || !names.insert(name) {
                return Err(bad());
            }
            prev = Some(key);
            out.push(TreeEntry {
                mode,
                name: String::from_utf8_lossy(name).into_owned(),
                oid: hex::encode(id),
            });
        }
        self.entries += out.len();
        if self.entries > self.limits.max_entries {
            return Err(Uninspectable::TooManyEntries);
        }
        let t = Rc::new(out);
        self.trees.insert(oid.to_string(), t.clone());
        Ok(t)
    }

    /// The CI changes from tree `old` to tree `new` (`None`: no tree), sorted by path bytes.
    fn diff(&mut self, old: Option<&str>, new: Option<&str>) -> R<Vec<Change>> {
        let mut out = Vec::new();
        self.diff_in(old, new, &mut Vec::new(), &mut out)?;
        out.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        Ok(out)
    }

    fn diff_in(
        &mut self,
        old: Option<&str>,
        new: Option<&str>,
        prefix: &mut Vec<String>,
        out: &mut Vec<Change>,
    ) -> R<()> {
        let ot = match old {
            Some(t) => self.tree(t)?,
            None => Rc::new(Vec::new()),
        };
        let nt = match new {
            Some(t) => self.tree(t)?,
            None => Rc::new(Vec::new()),
        };
        let by_name = |t: &Rc<Vec<TreeEntry>>| -> HashMap<String, usize> {
            t.iter()
                .enumerate()
                .map(|(k, e)| (e.name.clone(), k))
                .collect()
        };
        let (om, nm) = (by_name(&ot), by_name(&nt));
        let mut names: Vec<&str> = ot
            .iter()
            .chain(nt.iter())
            .map(|e| e.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        for name in names {
            let o = om.get(name).map(|k| &ot[*k]);
            let n = nm.get(name).map(|k| &nt[*k]);
            prefix.push(name.to_string());
            let comps: Vec<&str> = prefix.iter().map(String::as_str).collect();
            let o_tree = o.filter(|e| e.is_tree()).map(|e| e.oid.clone());
            let n_tree = n.filter(|e| e.is_tree()).map(|e| e.oid.clone());
            let descend = (o_tree.is_some() || n_tree.is_some()) && self.patterns.descend(&comps);
            let is_ci = self.patterns.matches(&comps);
            let path = comps.join("/");
            if descend {
                self.diff_in(o_tree.as_deref(), n_tree.as_deref(), prefix, out)?;
            }
            if is_ci {
                let ol = o.filter(|e| !e.is_tree()).map(TreeEntry::entry);
                let nl = n.filter(|e| !e.is_tree()).map(TreeEntry::entry);
                let kind = match (&ol, &nl) {
                    (None, Some(_)) => Some(ChangeKind::Added),
                    (Some(_), None) => Some(ChangeKind::Removed),
                    (Some(a), Some(b)) if a != b => Some(ChangeKind::Modified),
                    _ => None,
                };
                if let Some(kind) = kind {
                    out.push(Change {
                        path,
                        kind,
                        old: ol,
                        new: nl,
                    });
                }
            }
            prefix.pop();
        }
        Ok(())
    }

    /// A commit's parents and committer time, for the fork-point walk.
    fn parents(&mut self, oid: &str) -> Option<(Vec<String>, i64)> {
        if let Some(c) = self.commits.get(oid) {
            return Some(c.clone());
        }
        let (kind, data) = self.object(oid).ok()?;
        if kind != 1 {
            return None;
        }
        let mut parents = Vec::new();
        let mut time = 0;
        for line in data.split(|c| *c == b'\n') {
            if line.is_empty() {
                break;
            }
            if let Some(p) = line.strip_prefix(b"parent ") {
                let p = std::str::from_utf8(p).ok().filter(|p| self.valid(p))?;
                parents.push(p.to_string());
            } else if let Some(c) = line.strip_prefix(b"committer ") {
                let c = String::from_utf8_lossy(c);
                let mut w = c.rsplit(' ');
                let _tz = w.next();
                time = w.next().and_then(|t| t.parse().ok()).unwrap_or(0);
            }
        }
        let v = (parents, time);
        self.commits.insert(oid.to_string(), v.clone());
        Some(v)
    }

    fn enqueue(
        &mut self,
        q: &mut Queue,
        flags: &mut HashMap<String, u8>,
        seq: &mut u64,
        oid: &str,
        f: u8,
    ) -> Option<()> {
        let had = flags.get(oid).copied().unwrap_or(0);
        if had != 0 && (had | f) == had {
            return Some(());
        }
        flags.insert(oid.to_string(), had | f);
        let (_, t) = self.parents(oid)?;
        *seq += 1;
        q.push((t, Reverse(*seq), oid.to_string()));
        Some(())
    }

    /// The merge bases of commits `a` and `b` under the walk's limits (GATE-PUSH-007/008);
    /// `None` when they can't be found.
    fn merge_bases(&mut self, a: &str, b: &str) -> Option<Vec<String>> {
        const P1: u8 = 1;
        const P2: u8 = 2;
        const STALE: u8 = 4;
        if self.shallow {
            return None;
        }
        let walk_start = Instant::now();
        let mut flags: HashMap<String, u8> = HashMap::new();
        let mut q = Queue::new();
        let mut seq = 0u64;
        self.enqueue(&mut q, &mut flags, &mut seq, a, P1)?;
        self.enqueue(&mut q, &mut flags, &mut seq, b, P2)?;
        let mut found: Vec<String> = Vec::new();
        let mut visited = 0usize;
        while q.iter().any(|(_, _, o)| flags[o] & STALE == 0) {
            let (_, _, oid) = q.pop()?;
            visited += 1;
            if visited > self.limits.walk.max_commits
                || walk_start.elapsed() >= self.limits.walk.max_time
                || self.start.elapsed() >= self.limits.max_time
            {
                return None;
            }
            let mut f = flags[&oid];
            if f & (P1 | P2) == (P1 | P2) && f & STALE == 0 {
                if !found.contains(&oid) {
                    found.push(oid.clone());
                }
                f |= STALE;
                flags.insert(oid.clone(), f);
            }
            let (parents, _) = self.parents(&oid)?;
            for p in parents {
                self.enqueue(&mut q, &mut flags, &mut seq, &p, f)?;
            }
        }
        // Drop a candidate that is an ancestor of another.
        let mut bases = Vec::new();
        for c in &found {
            let mut redundant = false;
            for d in found.iter().filter(|d| *d != c) {
                if self.reaches(d, c, walk_start)? {
                    redundant = true;
                }
            }
            if !redundant {
                bases.push(c.clone());
            }
        }
        Some(bases)
    }

    /// Whether `from` has `to` as an ancestor; `None` past the limits.
    fn reaches(&mut self, from: &str, to: &str, walk_start: Instant) -> Option<bool> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut q = VecDeque::from([from.to_string()]);
        while let Some(o) = q.pop_front() {
            if seen.len() > self.limits.walk.max_commits
                || walk_start.elapsed() >= self.limits.walk.max_time
            {
                return None;
            }
            if o == to {
                return Some(true);
            }
            if !seen.insert(o.clone()) {
                continue;
            }
            for p in self.parents(&o)?.0 {
                q.push_back(p);
            }
        }
        Some(false)
    }
}

/// `main`, `master`, then the others by byte order (GATE-PUSH-031).
fn base_order(refs: &[AdvertisedRef]) -> Vec<&AdvertisedRef> {
    let rank = |r: &str| match r {
        "refs/heads/main" => 0,
        "refs/heads/master" => 1,
        _ => 2,
    };
    let mut v: Vec<&AdvertisedRef> = refs.iter().collect();
    v.sort_by(|a, b| {
        rank(&a.refname)
            .cmp(&rank(&b.refname))
            .then_with(|| a.refname.as_bytes().cmp(b.refname.as_bytes()))
    });
    v.dedup_by(|a, b| a.refname == b.refname);
    v
}

/// Inspect one command; `None` for a delete (GATE-PUSH-022).
// @spec GATE-PUSH-022, GATE-PUSH-024, GATE-PUSH-026, GATE-PUSH-027, GATE-PUSH-028, GATE-PUSH-029, GATE-PUSH-031
pub fn inspect(
    gitdir: &Path,
    cmd: &Command,
    patterns: &[String],
    advertised: Option<&[AdvertisedRef]>,
    limits: CiLimits,
) -> Option<Inspection> {
    if zero(&cmd.new) {
        return None;
    }
    let pats = Patterns::new(patterns);
    let mut ins = Inspector::new(gitdir, &pats, limits);
    let mut out = Inspection {
        refname: cmd.refname.clone(),
        changes: vec![],
        base: None,
        base_commit: None,
        new_commit: None,
        uninspectable: None,
    };
    if let Err(u) = inspect_into(&mut ins, cmd, advertised, &mut out) {
        out.uninspectable = Some(u);
    }
    Some(out)
}

fn inspect_into(
    ins: &mut Inspector,
    cmd: &Command,
    advertised: Option<&[AdvertisedRef]>,
    out: &mut Inspection,
) -> R<()> {
    ins.time()?;
    let (nc, nt) = ins.peel(&cmd.new)?;
    out.new_commit = Some(nc.clone());
    if !zero(&cmd.old) {
        let (bc, bt) = ins.peel(&cmd.old)?;
        out.changes = ins.diff(Some(&bt), Some(&nt))?;
        out.base = Some(Base::Old);
        out.base_commit = Some(bc);
        return Ok(());
    }
    let ad = advertised.ok_or(Uninspectable::NoAdvertisement)?;
    if ad.is_empty() {
        out.changes = ins.diff(None, Some(&nt))?;
        out.base = Some(Base::Empty);
        return Ok(());
    }
    let mut skipped = Vec::new();
    // Skipped because the tip commit isn't here (and its id is this repository's length): a
    // fetch would bring it (GATE-PUSH-033).
    let mut missing = Vec::new();
    // The first readable ref's comparison, for the listing when nothing matches.
    let mut first: Option<(String, String, Vec<Change>)> = None;
    for r in base_order(ad) {
        let (tc, tt) = match ins.peel(&r.oid) {
            Ok(x) => x,
            Err(Uninspectable::TooSlow) => return Err(Uninspectable::TooSlow),
            Err(e) => {
                if e == Uninspectable::Missing(r.oid.clone()) && r.oid.len() == nc.len() {
                    missing.push(r.refname.clone());
                }
                skipped.push(r.refname.clone());
                continue;
            }
        };
        let d = ins.diff(Some(&tt), Some(&nt))?;
        if d.is_empty() {
            out.base = Some(Base::Protected(r.refname.clone()));
            out.base_commit = Some(tc);
            return Ok(());
        }
        let mut listing = None;
        for mb in ins.merge_bases(&tc, &nc).unwrap_or_default() {
            let (_, mt) = ins.peel(&mb)?;
            let dm = ins.diff(Some(&mt), Some(&nt))?;
            if dm.is_empty() {
                out.base = Some(Base::Protected(r.refname.clone()));
                out.base_commit = Some(mb);
                return Ok(());
            }
            if listing.is_none() {
                listing = Some((mb, dm));
            }
        }
        if first.is_none() {
            let (c, ch) = listing.unwrap_or((tc, d));
            first = Some((r.refname.clone(), c, ch));
        }
    }
    let Some((name, c, ch)) = first else {
        // Nothing readable to compare with: when a fetch would bring a tip, say so rather
        // than ask about a change nobody can see (GATE-PUSH-033).
        if !missing.is_empty() {
            return Err(Uninspectable::NotFetched(missing));
        }
        return Err(Uninspectable::Skipped(skipped));
    };
    out.base = Some(Base::Protected(name));
    out.base_commit = Some(c);
    out.changes = ch;
    if !skipped.is_empty() {
        return Err(Uninspectable::Skipped(skipped));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// What the prompt, the refusal, the session key and the audit say

fn ref_display(r: &str) -> String {
    if let Some(b) = r.strip_prefix("refs/heads/") {
        b.to_string()
    } else if let Some(t) = r.strip_prefix("refs/tags/") {
        format!("tag {t}")
    } else {
        r.to_string()
    }
}

fn short(o: &str) -> &str {
    &o[..o.len().min(7)]
}

/// How one side of a change reads in the prompt.
enum Side {
    Lines(usize),
    Bytes(usize),
    Symlink(String),
    Submodule(String),
    Unreadable,
}

impl Side {
    fn of(odb: &Odb, e: &Entry) -> Side {
        if e.mode == 0o160000 {
            return Side::Submodule(short(&e.oid).to_string());
        }
        let data = hex::decode(&e.oid)
            .ok()
            .and_then(|id| odb.read(&id).ok())
            .filter(|(k, _)| *k == 3)
            .map(|(_, d)| d);
        let Some(d) = data else {
            return Side::Unreadable;
        };
        if e.mode == 0o120000 {
            return Side::Symlink(String::from_utf8_lossy(&d).into_owned());
        }
        if d.len() > TEXT_LIMIT || d.contains(&0) {
            return Side::Bytes(d.len());
        }
        let n = d.iter().filter(|c| **c == b'\n').count()
            + usize::from(d.last().is_some_and(|c| *c != b'\n'));
        Side::Lines(n)
    }
    fn text(&self) -> String {
        match self {
            Side::Lines(1) => "1 line".into(),
            Side::Lines(n) => format!("{n} lines"),
            Side::Bytes(n) => format!("{n} bytes"),
            Side::Symlink(t) => format!("symlink to {t}"),
            Side::Submodule(s) => format!("submodule {s}"),
            Side::Unreadable => "unreadable".into(),
        }
    }
}

fn describe(odb: &Odb, c: &Change) -> String {
    let side = |e: &Option<Entry>| e.as_ref().map(|e| Side::of(odb, e));
    match (side(&c.old), side(&c.new)) {
        (None, Some(n)) => n.text(),
        (Some(o), None) => o.text(),
        (Some(o), Some(n)) => {
            let body = match (&o, &n) {
                (Side::Lines(a), Side::Lines(_)) | (Side::Bytes(a), Side::Bytes(_)) => {
                    format!("{a} → {}", n.text())
                }
                (Side::Submodule(a), Side::Submodule(b)) => format!("submodule {a} → {b}"),
                _ => format!("{} → {}", o.text(), n.text()),
            };
            let (om, nm) = (
                c.old.as_ref().map_or(0, |e| e.mode),
                c.new.as_ref().map_or(0, |e| e.mode),
            );
            let regular = |m: u32| matches!(m, 0o100644 | 0o100755 | 0o100664);
            if regular(om) && regular(nm) && om != nm {
                format!("{body} (mode {om:o} → {nm:o})")
            } else {
                body
            }
        }
        (None, None) => String::new(),
    }
}

fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_./-+,:=@%^".contains(&c));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// The `git diff` line: the paths, or the CI paths that matched when that's too long.
fn diff_line(patterns: &[String], base: &str, new: &str, changes: &[Change]) -> String {
    let head = format!("  see: git diff {base}..{new} -- ");
    let paths: Vec<String> = changes.iter().map(|c| shell_quote(&c.path)).collect();
    let line = format!("{head}{}", paths.join(" "));
    if line.chars().count() <= LINE_CAP {
        return line;
    }
    let specs: Vec<String> = patterns
        .iter()
        .filter(|p| {
            changes
                .iter()
                .any(|c| is_ci_path(std::slice::from_ref(*p), &c.path))
        })
        .map(|p| {
            let p = p.strip_suffix("/**").unwrap_or(p);
            if p.contains(['*', '?']) {
                format!("':(glob){p}'")
            } else {
                shell_quote(p)
            }
        })
        .collect();
    format!("{head}{}", specs.join(" "))
}

/// The prompt's lines for a push's CI changes (GATE-CH-008).
// @spec GATE-CH-008
pub fn prompt_lines(gitdir: &Path, patterns: &[String], inspections: &[Inspection]) -> Vec<String> {
    let odb = Odb::open(&gitdir.join("objects"), hex_len(gitdir));
    let mut out = Vec::new();
    for i in inspections {
        let name = ref_display(&i.refname);
        if let Some(u) = &i.uninspectable {
            out.push(format!("{name}: couldn't inspect the CI files: {u}"));
            continue;
        }
        if i.changes.is_empty() {
            continue;
        }
        let new = i.new_commit.clone().unwrap_or_default();
        let against = match (&i.base, &i.base_commit) {
            (Some(Base::Old), Some(c)) => format!("against its current tip {}", short(c)),
            (Some(Base::Protected(r)), Some(c)) => {
                format!("against {} at {}", ref_display(r), short(c))
            }
            _ => "against an empty repository".to_string(),
        };
        out.push(format!("{name} changes CI definitions ({against}):"));
        for c in i.changes.iter().take(PROMPT_CHANGES) {
            out.push(format!(
                "  {}  {}  {}",
                c.path,
                c.kind.word(),
                describe(&odb, c)
            ));
        }
        if i.changes.len() > PROMPT_CHANGES {
            out.push(format!("  and {} more", i.changes.len() - PROMPT_CHANGES));
        }
        let base = match &i.base_commit {
            Some(c) => c.clone(),
            None if new.len() == 64 => EMPTY_TREE_SHA256.to_string(),
            None => EMPTY_TREE_SHA1.to_string(),
        };
        out.push(diff_line(patterns, &base, &new, &i.changes));
    }
    out
}

/// The per-ref `ng` actions for a refused push: the fetch hint when the refusal is
/// `ci_base_not_fetched` (GATE-MSG-004), else the CI actions (GATE-MSG-003).
// @spec GATE-MSG-003, GATE-MSG-004
pub fn ng_overrides(ci: Option<&super::CiFacts>, reason: &str) -> Vec<(String, String)> {
    match ci {
        Some(c) if reason == super::CI_BASE_NOT_FETCHED => c.not_fetched.clone(),
        Some(c) => c.ng.clone(),
        None => vec![],
    }
}

/// The action of a not-fetched new ref's `ng` line (GATE-MSG-004).
fn not_fetched_action(refs: &[String]) -> String {
    let names: Vec<&str> = refs
        .iter()
        .map(|r| {
            r.strip_prefix("refs/heads/")
                .or_else(|| r.strip_prefix("refs/tags/"))
                .unwrap_or(r)
        })
        .collect();
    format!(
        "{} changed on the host since your last fetch",
        super::ui::sanitize(&names.join(", "), NG_PATH_CAP)
    )
}

/// The action in a refused ref's `ng` line (GATE-MSG-003).
// @spec GATE-MSG-003
pub fn ng_action(i: &Inspection) -> String {
    if i.uninspectable.is_some() {
        return "push changing CI definitions (not inspectable)".into();
    }
    let Some(first) = i.changes.first() else {
        return "push changing CI definitions".into();
    };
    let path = super::ui::sanitize(&first.path, NG_PATH_CAP);
    match i.changes.len() {
        1 => format!("push changing CI definitions ({path})"),
        n => format!("push changing CI definitions ({path}, and {} more)", n - 1),
    }
}

/// The part of a `git-push-ci` session key that stands for the change (GATE-CH-009).
// @spec GATE-CH-009
pub fn session_change_key(repo: &RepoId, inspections: &[Inspection]) -> String {
    use sha2::Digest as _;
    let mut items: Vec<String> = Vec::new();
    for i in inspections.iter().filter(|i| i.is_change()) {
        if let Some(u) = &i.uninspectable {
            items.push(format!(
                "u\0{}\0{}\0{u:?}",
                i.refname,
                i.new_commit.as_deref().unwrap_or("-")
            ));
            continue;
        }
        for c in &i.changes {
            let to = c
                .new
                .as_ref()
                .map_or("-".to_string(), |e| format!("{:o} {}", e.mode, e.oid));
            items.push(format!("c\0{}\0{to}", c.path));
        }
    }
    items.sort();
    items.dedup();
    let mut h = sha2::Sha256::new();
    h.update(format!("{repo}\n").as_bytes());
    for it in &items {
        h.update(it.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// The `ci` field of the push's `gate.decision` (GATE-PUSH-030).
// @spec GATE-PUSH-030
pub fn audit_fields(inspections: &[Inspection]) -> serde_json::Value {
    use serde_json::{Value, json};
    let mut budget = AUDIT_CHANGES;
    let mut more = 0usize;
    let mut commands = Vec::new();
    for i in inspections.iter().filter(|i| i.is_change()) {
        let base = match &i.base {
            Some(Base::Old) => json!("old"),
            Some(Base::Protected(r)) => json!(r),
            Some(Base::Empty) => json!("empty"),
            None => Value::Null,
        };
        let mut changes = Vec::new();
        for c in &i.changes {
            if budget == 0 {
                more += 1;
                continue;
            }
            budget -= 1;
            changes.push(json!({"path": c.path, "change": c.kind.word()}));
        }
        let mut cmd = json!({"ref": i.refname, "base": base, "changes": changes});
        if let Some(u) = &i.uninspectable {
            cmd["ci_inspect"] = json!(u.to_string());
        }
        commands.push(cmd);
    }
    let mut v = json!({ "commands": commands });
    if more > 0 {
        v["more"] = json!(more);
    }
    v
}

// ---------------------------------------------------------------------------------------------
// A request's push facts

/// What a session knows when it classifies a git push or a GitHub contents write.
pub struct PushContext<'a> {
    /// The project repository's git dir (GATE-GRD-001).
    pub gitdir: &'a Path,
    /// Protected-ref patterns (GATE-BI-003).
    pub protected: &'a [String],
    /// The project's remotes (GATE-PUSH-009).
    pub remotes: &'a [RepoId],
    /// `[gating] push_repos`.
    pub push_repos: &'a [String],
    /// The CI paths in effect (GATE-PUSH-023).
    pub ci_paths: &'a [String],
    /// What this session pushed (GATE-PUSH-014).
    pub ledger: &'a super::push::PushLedger,
    /// The advertisements read this session (GATE-PUSH-025).
    pub adverts: &'a AdvertBook,
    pub limits: CiLimits,
}

/// A parsed push to a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTarget {
    pub repo: RepoId,
    pub foreign: bool,
    pub commands: Vec<Command>,
}

/// The push classes and CI facts of one request (GATE-PUSH-004/011/015/022..031, GATE-GQL-007,
/// GATE-BI-004).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushFacts {
    pub kinds: Vec<PushKind>,
    pub ci: Option<super::CiFacts>,
    pub target: Option<PushTarget>,
}

/// The push facts of `req`.
// @spec GATE-PUSH-004, GATE-PUSH-011, GATE-PUSH-015, GATE-PUSH-022, GATE-GQL-007, GATE-BI-004
pub fn request_facts(req: &crate::http::Request, ctx: &PushContext) -> PushFacts {
    let mut f = PushFacts::default();
    if req.method.eq_ignore_ascii_case("POST") && req.path().ends_with("/git-receive-pack") {
        receive_pack_facts(req, ctx, &mut f);
    }
    if req.host == "api.github.com"
        && ["POST", "PATCH", "PUT"]
            .iter()
            .any(|m| req.method.eq_ignore_ascii_case(m))
    {
        if req.method.eq_ignore_ascii_case("PUT")
            && contents_is_ci(ctx.ci_paths, req.path()) == Some(true)
        {
            let file = contents_file(req.path()).unwrap_or("");
            let shown = String::from_utf8_lossy(&super::percent_decode(file)).into_owned();
            f.kinds.push(PushKind::CiChange);
            f.ci = Some(super::CiFacts {
                // Never covered by a session approval: the content isn't inspected.
                key: String::new(),
                lines: vec![format!(
                    "The request writes {shown} through GitHub's contents API."
                )],
                ng: vec![],
                audit: serde_json::json!({ "contents": shown }),
                not_fetched: vec![],
            });
        }
        if let Some(r) = super::push::repo_from_api_path(req.path())
            && super::push::is_foreign(&r, ctx.remotes, ctx.push_repos)
        {
            f.kinds.push(PushKind::ForeignRepo);
        }
    }
    f
}

fn receive_pack_facts(req: &crate::http::Request, ctx: &PushContext, f: &mut PushFacts) {
    let repo = super::push::repo_from_request(&req.host, req.port, req.path());
    let foreign = repo
        .as_ref()
        .is_none_or(|r| super::push::is_foreign(r, ctx.remotes, ctx.push_repos));
    let cmds = match &req.body_prefix {
        Some(b) if !b.undecodable => super::push::parse_commands(&b.bytes, b.complete).ok(),
        _ => None,
    };
    let Some(cmds) = cmds else {
        // Unreadable: every class but `protected_rewrite`, so it asks rather than refuses.
        f.kinds = vec![
            PushKind::Delete,
            PushKind::ProtectedRef,
            PushKind::NonFastForward,
            PushKind::CiChange,
        ];
        f.ci = Some(super::CiFacts {
            key: String::new(),
            lines: vec![
                "The push's commands couldn't be read, so its CI files weren't inspected.".into(),
            ],
            ng: vec![],
            audit: serde_json::json!({
                "commands": [],
                "ci_inspect": "the push's commands couldn't be read",
            }),
            not_fetched: vec![],
        });
        if foreign {
            f.kinds.push(PushKind::ForeignRepo);
        }
        return;
    };
    let owned = match &repo {
        Some(r) if !foreign => Some((r, ctx.ledger)),
        _ => None,
    };
    f.kinds = super::push::classify_owned(&cmds, ctx.gitdir, ctx.protected, ctx.limits.walk, owned);
    let advertised = repo.as_ref().and_then(|r| ctx.adverts.get(r));
    let inspections: Vec<Inspection> = cmds
        .iter()
        .filter_map(|c| inspect(ctx.gitdir, c, ctx.ci_paths, advertised, ctx.limits))
        .filter(Inspection::is_change)
        .collect();
    if !inspections.is_empty() {
        let key_repo = repo.clone().unwrap_or(RepoId {
            host: req.host.clone(),
            path: String::new(),
        });
        f.kinds.push(PushKind::CiChange);
        f.ci = Some(super::CiFacts {
            key: session_change_key(&key_repo, &inspections),
            lines: prompt_lines(ctx.gitdir, ctx.ci_paths, &inspections),
            ng: inspections
                .iter()
                .map(|i| (i.refname.clone(), ng_action(i)))
                .collect(),
            audit: audit_fields(&inspections),
            not_fetched: inspections
                .iter()
                .filter_map(|i| match &i.uninspectable {
                    Some(Uninspectable::NotFetched(refs)) => {
                        Some((i.refname.clone(), not_fetched_action(refs)))
                    }
                    _ => None,
                })
                .collect(),
        });
    }
    if foreign {
        f.kinds.push(PushKind::ForeignRepo);
    }
    if let Some(r) = repo {
        f.target = Some(PushTarget {
            repo: r,
            foreign,
            commands: cmds,
        });
    }
}
