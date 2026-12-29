//! The project guard (GATE-GRD): git hooks, git config and run-on-open files.

mod fsx;
pub mod gitcfg;
mod shared;
mod watch;

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest, Sha256};

use super::engine::Overlay;
use super::ui::{self, Key, KeyDecoder};
use crate::audit::{Event, EventType, events, time};
use crate::policy::root::{GitLink, git_link};
use fsx::{Dir, Kind};

/// Whether `key` (git's `section[.subsection].name` form) is dangerous (GATE-GRD-003).
// @spec GATE-GRD-003
pub fn is_dangerous_key(key: &str) -> bool {
    let Some((sec, rest)) = key.split_once('.') else {
        return false;
    };
    let sec = sec.to_ascii_lowercase();
    let (sub, name) = match rest.rsplit_once('.') {
        Some((s, n)) => (Some(s), n.to_ascii_lowercase()),
        None => (None, rest.to_ascii_lowercase()),
    };
    matches!(
        (sec.as_str(), sub, name.as_str()),
        (
            "core",
            None,
            "fsmonitor"
                | "hookspath"
                | "sshcommand"
                | "pager"
                | "editor"
                | "askpass"
                | "gitproxy"
                | "worktree"
        ) | ("sequence", None, "editor")
            | ("diff", None, "external")
            | ("credential", None, "helper")
            | ("gpg", None, "program")
            | ("include", None, "path")
            | ("extensions", None, "worktreeconfig")
            | ("credential", Some(_), "helper")
            | ("gpg", Some(_), "program")
            | ("includeif", Some(_), "path")
            | ("alias", _, _)
            | ("filter", Some(_), _)
            | ("diff", Some(_), "textconv" | "command")
            | ("merge", Some(_), "driver")
            | ("remote", Some(_), "uploadpack" | "receivepack")
            | ("url", Some(_), "insteadof" | "pushinsteadof")
    )
}

/// The guarded set resolved at session start (GATE-GRD-001/002).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardSet {
    /// `None` when no repository exists or the git dir is outside the project.
    pub gitdir: Option<PathBuf>,
    pub hooks_dir: Option<PathBuf>,
    pub config_files: Vec<PathBuf>,
    pub review_files: Vec<PathBuf>,
    /// Other checkouts' entries under `<gitdir>/worktrees/` (GATE-GRD-001); not this one's own.
    pub worktree_entries: Vec<PathBuf>,
}

/// Lexical normalization (no symlinks followed).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            o => out.push(o),
        }
    }
    out
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// A config path value, relative to `base`.
fn config_path(base: &Path, v: &str) -> PathBuf {
    let v = gitcfg::unquote(v);
    if let Some(rest) = v.strip_prefix("~/")
        && let Some(h) = home()
    {
        return normalize(&h.join(rest));
    }
    normalize(&base.join(v))
}

fn config_values(path: &Path, want: impl Fn(&str) -> bool) -> Vec<String> {
    let Ok(b) = std::fs::read(path) else {
        return vec![];
    };
    gitcfg::entries(&gitcfg::parse(&b))
        .into_iter()
        .filter(|(k, _)| want(&k.to_ascii_lowercase()))
        .map(|(_, v)| v)
        .collect()
}

/// `{project}/.git`'s git dir, when it lies inside the project.
fn find_gitdir(project: &Path) -> Option<PathBuf> {
    let dotgit = project.join(".git");
    let md = std::fs::symlink_metadata(&dotgit).ok()?;
    let gitdir = if md.is_dir() {
        dotgit
    } else if md.is_file() {
        let text = std::fs::read_to_string(&dotgit).ok()?;
        let target = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
        normalize(&project.join(target))
    } else {
        return None;
    };
    gitdir.starts_with(project).then_some(gitdir)
}

const REVIEW_FILES: &[&str] = &[
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".vscode/launch.json",
    ".vscode/extensions.json",
    ".idea/workspace.xml",
    ".envrc",
    "mise.toml",
    ".mise.toml",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".cursor/mcp.json",
];
const REVIEW_DIRS: &[&str] = &[".devcontainer", ".mise", ".codex"];

fn is_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
}

fn walk_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 16 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk_files(&e.path(), depth + 1, out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

/// Files under `base` matching the glob segments.
fn expand(base: &Path, segs: &[&str], out: &mut Vec<PathBuf>) {
    let Some((seg, rest)) = segs.split_first() else {
        if is_file(base) {
            out.push(base.to_path_buf());
        }
        return;
    };
    if *seg == "**" {
        let mut all = Vec::new();
        walk_files(base, 0, &mut all);
        let pat = rest.join("/");
        for f in all {
            if let Ok(rel) = f.strip_prefix(base)
                && (pat.is_empty()
                    || super::glob_match(&format!("**/{pat}"), &format!("/{}", rel.display()))
                    || super::glob_match(&pat, &rel.display().to_string()))
            {
                out.push(f);
            }
        }
        return;
    }
    if !seg.contains('*') {
        expand(&base.join(seg), rest, out);
        return;
    }
    let Ok(rd) = std::fs::read_dir(base) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        if super::glob_match(seg, &name.to_string_lossy())
            && e.file_type().is_ok_and(|t| !t.is_symlink())
        {
            expand(&e.path(), rest, out);
        }
    }
}

fn review_files(project: &Path, globs: &[String]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = REVIEW_FILES
        .iter()
        .map(|f| project.join(f))
        .filter(|p| is_file(p))
        .collect();
    for d in REVIEW_DIRS {
        walk_files(&project.join(d), 0, &mut out);
    }
    expand(project, &["*.code-workspace"], &mut out);
    for g in globs {
        let segs: Vec<&str> = g
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        expand(project, &segs, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

// @spec GATE-GRD-001, GATE-GRD-002
pub fn resolve_set(project: &Path, review_globs: &[String]) -> GuardSet {
    let mut set = GuardSet {
        review_files: review_files(project, review_globs),
        ..GuardSet::default()
    };
    let (gitdir, own) = match git_link(project) {
        GitLink::Worktree { common, admin } => (common, admin.file_name().map(OsStr::to_os_string)),
        GitLink::Dir(_) | GitLink::Other(_) => match find_gitdir(project) {
            Some(g) => (g, None),
            None => return set,
        },
        GitLink::None | GitLink::Broken { .. } => return set,
    };
    let config = gitdir.join("config");
    let hooks_path = config_values(&config, |k| k == "core.hookspath")
        .pop()
        .map(|v| config_path(project, &v))
        .filter(|p| p.starts_with(project));
    set.hooks_dir = Some(hooks_path.unwrap_or_else(|| gitdir.join("hooks")));
    let mut files = vec![config.clone(), gitdir.join("config.worktree")];
    if let Ok(rd) = std::fs::read_dir(gitdir.join("worktrees")) {
        let mut wts: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path().join("config.worktree"))
            .collect();
        wts.sort();
        files.extend(wts);
    }
    // Includes inside the project, followed transitively.
    let mut i = 0;
    while i < files.len() && files.len() < 64 {
        let f = files[i].clone();
        let base = f.parent().unwrap_or(project).to_path_buf();
        for v in config_values(&f, |k| {
            k == "include.path" || (k.starts_with("includeif.") && k.ends_with(".path"))
        }) {
            let p = config_path(&base, &v);
            if (p.starts_with(project) || p.starts_with(&gitdir)) && !files.contains(&p) {
                files.push(p);
            }
        }
        i += 1;
    }
    set.config_files = files;
    if let Ok(rd) = std::fs::read_dir(gitdir.join("worktrees")) {
        let mut es: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter(|e| own.as_deref() != Some(e.file_name().as_os_str()))
            .map(|e| e.path())
            .collect();
        es.sort();
        set.worktree_entries = es;
    }
    set.gitdir = Some(gitdir);
    set
}

/// The project's remote URLs (`remote.*.url`, `remote.*.pushurl`) from the config files the
/// guard covers, read without running git (GATE-PUSH-009).
// @spec GATE-PUSH-009
pub fn project_remotes(project: &Path) -> Vec<String> {
    let set = resolve_set(project, &[]);
    let mut out = vec![];
    for f in &set.config_files {
        for v in config_values(f, |k| {
            k.starts_with("remote.") && (k.ends_with(".url") || k.ends_with(".pushurl"))
        }) {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// Rewrite `current` with every dangerous key restored to its value in `snapshot`, keeping
/// other changes and formatting. `None` when no dangerous key differs. Returns the new bytes
/// and the reverted key names.
pub fn revert_config(snapshot: &[u8], current: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
    gitcfg::revert(snapshot, current, is_dangerous_key)
}

pub trait GuardHooks: Send + Sync {
    fn audit(&self, ev: Event);
    /// A warning notice for the CLI (CLI-OUT-002).
    fn notice(&self, text: &str);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMode {
    Native,
    /// Behave as if no watch could be established (GATE-GRD-008).
    Unavailable,
}

/// What the guard did this session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Hook names quarantined.
    pub quarantined: Vec<String>,
    /// Config files and the keys reverted in each.
    pub reverted: Vec<(PathBuf, Vec<String>)>,
    pub review_changed: Vec<PathBuf>,
}

impl Report {
    pub fn is_empty(&self) -> bool {
        self.quarantined.is_empty() && self.reverted.is_empty() && self.review_changed.is_empty()
    }
}

enum HookSnap {
    File { bytes: Vec<u8>, mode: u32 },
    Link(Vec<u8>),
}

struct Cfg {
    dir: Dir,
    name: OsString,
    path: PathBuf,
    snap: Vec<u8>,
    /// Guarded against an empty baseline after a gitdir change (GATE-GRD-011).
    fresh: bool,
}

/// The `{project}/.git` entry's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ptr {
    Missing,
    Dir(u64, u64),
    File(Vec<u8>),
    Other,
}

struct Quarantined {
    /// The item's number in `quarantine/manifest` (GATE-GRD-017).
    n: usize,
    name: OsString,
    qpath: PathBuf,
    link: bool,
    mode: u32,
}

struct St {
    project: Dir,
    project_path: PathBuf,
    /// `<state dir>/guard/<session>/`.
    gdir: PathBuf,
    globs: Vec<String>,
    ptr: Ptr,
    hooks: Option<(Dir, PathBuf)>,
    hook_snap: HashMap<OsString, HookSnap>,
    configs: Vec<Cfg>,
    review_snap: HashMap<PathBuf, Option<Vec<u8>>>,
    report: Report,
    quarantined: Vec<Quarantined>,
    /// Agent versions of reverted config files, by path.
    agent_configs: HashMap<PathBuf, Vec<u8>>,
    /// The latest manifest number of each reverted config file.
    config_q: HashMap<PathBuf, usize>,
    qn: usize,
    noticed: bool,
    state_dir: PathBuf,
    session: String,
    /// The git dir, pinned, when it lies outside the project (a linked worktree's common dir).
    git_root: Option<(PathBuf, Dir)>,
    /// The session is a verified linked worktree (POL-ROOT-004): its common dir stays guarded.
    worktree: bool,
    /// This checkout's own entry under `<gitdir>/worktrees/`.
    own_entry: Option<OsString>,
    /// Membership of the repository's shared baseline (GATE-GRD-020); `None` after a gitdir
    /// change or when it couldn't be joined.
    shared: Option<shared::Shared>,
    /// `<gitdir>/worktrees/`, pinned, and the baseline entries other than this one's own.
    wt_dir: Option<Dir>,
    entries: Vec<Entry>,
    /// Open handles of the present entries, for the watch.
    entry_dirs: Vec<Dir>,
}

/// A worktree entry in the baseline (GATE-GRD-022).
struct Entry {
    name: OsString,
    gitdir: Vec<u8>,
    commondir: Option<Vec<u8>>,
    /// `HEAD` as last seen.
    head: Option<Vec<u8>>,
}

fn now() -> u64 {
    time::now_ns()
}

fn ptr_of(project: &Dir) -> Ptr {
    match project.lstat(OsStr::new(".git")) {
        Ok(None) => Ptr::Missing,
        Ok(Some((Kind::Dir, dev, ino))) => Ptr::Dir(dev, ino),
        Ok(Some((Kind::File { .. }, _, _))) => Ptr::File(
            project
                .read(OsStr::new(".git"))
                .ok()
                .flatten()
                .unwrap_or_default(),
        ),
        _ => Ptr::Other,
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)
}

/// The parent directory handle and final name of `path` inside `project`.
fn open_parent(project: &Dir, project_path: &Path, path: &Path) -> Option<(Dir, OsString)> {
    let rel = path.strip_prefix(project_path).ok()?;
    let name = rel.file_name()?.to_os_string();
    let dir = project.walk(rel.parent().unwrap_or(Path::new(""))).ok()?;
    Some((dir, name))
}

impl St {
    /// The parent directory handle and final name of `path`, inside the project or the
    /// pinned git dir.
    fn open_in(&self, path: &Path) -> Option<(Dir, OsString)> {
        open_parent(&self.project, &self.project_path, path).or_else(|| {
            let (gp, gd) = self.git_root.as_ref()?;
            open_parent(gd, gp, path)
        })
    }

    /// A manifest path: relative to the project, or `@gitdir/`-prefixed relative to a pinned
    /// git dir outside it (GATE-GRD-017).
    fn manifest_rel(&self, path: &Path) -> PathBuf {
        if let Ok(r) = path.strip_prefix(&self.project_path) {
            return r.to_path_buf();
        }
        if let Some((gp, _)) = &self.git_root
            && let Ok(r) = path.strip_prefix(gp)
        {
            return Path::new("@gitdir").join(r);
        }
        path.to_path_buf()
    }

    /// Resolve and pin the git side, and take its baseline: at start, the repository's shared
    /// one (GATE-GRD-020); after a gitdir change, an empty one (GATE-GRD-011).
    fn load_git(&mut self, empty: bool) {
        let set = resolve_set(&self.project_path, &[]);
        self.hooks = None;
        self.hook_snap.clear();
        self.configs.clear();
        self.wt_dir = None;
        self.entries.clear();
        self.entry_dirs.clear();
        let start = !empty && self.shared.is_none();
        if start
            && let Some(g) = &set.gitdir
            && !g.starts_with(&self.project_path)
        {
            self.git_root = Dir::open(g).ok().map(|d| (g.clone(), d));
        }
        if let Some(h) = &set.hooks_dir
            && let Some((parent, name)) = self.open_in(h)
            && let Ok(d) = parent.sub(&name)
        {
            if !empty {
                for n in d.entries().unwrap_or_default() {
                    let snap = match d.lstat(&n) {
                        Ok(Some((Kind::File { mode }, _, _))) => d
                            .read(&n)
                            .ok()
                            .flatten()
                            .map(|bytes| HookSnap::File { bytes, mode }),
                        Ok(Some((Kind::Link, _, _))) => d.readlink(&n).ok().map(HookSnap::Link),
                        _ => None,
                    };
                    if let Some(s) = snap {
                        self.hook_snap.insert(n, s);
                    }
                }
            }
            self.hooks = Some((d, h.clone()));
        }
        for path in &set.config_files {
            let Some((dir, name)) = self.open_in(path) else {
                continue;
            };
            let snap = if empty {
                vec![]
            } else {
                dir.read(&name).ok().flatten().unwrap_or_default()
            };
            self.configs.push(Cfg {
                dir,
                name,
                path: path.clone(),
                snap,
                fresh: empty,
            });
        }
        if let Some(g) = &set.gitdir
            && !empty
        {
            if let Some((p, n)) = self.open_in(&g.join("worktrees")) {
                self.wt_dir = p.sub(&n).ok();
            }
            if start {
                self.join_baseline(g);
            }
        }
        // The session's own snapshot: one file, records `<name>\t<len>\n<bytes>\n`
        // (GATE-GRD-004, GATE-GRD-017).
        let mut out: Vec<u8> = Vec::new();
        let mut record = |name: &str, bytes: &[u8]| {
            out.extend_from_slice(format!("{name}\t{}\n", bytes.len()).as_bytes());
            out.extend_from_slice(bytes);
            out.push(b'\n');
        };
        for (n, snap) in &self.hook_snap {
            let bytes = match snap {
                HookSnap::File { bytes, .. } | HookSnap::Link(bytes) => bytes,
            };
            record(&format!("hooks/{}", n.to_string_lossy()), bytes);
        }
        for (i, c) in self.configs.iter().enumerate() {
            record(&format!("config/{i}"), &c.snap);
        }
        let (dev, ino) = fd_id(self.project.fd()).unwrap_or((0, 0));
        let mut proj = format!("{dev}\n{ino}\n").into_bytes();
        proj.extend_from_slice(self.project_path.as_os_str().as_bytes());
        record("project", &proj);
        if let Some((gp, gd)) = &self.git_root {
            let (dev, ino) = fd_id(gd.fd()).unwrap_or((0, 0));
            let mut g = format!("{dev}\n{ino}\n").into_bytes();
            g.extend_from_slice(gp.as_os_str().as_bytes());
            record("gitdir", &g);
        }
        let _ = write_private(&self.gdir.join("snapshot"), &out);
    }

    /// Join the repository's baseline and take hooks, config and worktree entries inside the
    /// git dir from it (GATE-GRD-020). Items outside the git dir stay per-session.
    // @spec GATE-GRD-020, GATE-GRD-022
    fn join_baseline(&mut self, gitdir: &Path) {
        use shared::Rec;
        let Ok(canon) = std::fs::canonicalize(gitdir) else {
            return;
        };
        let rel = |p: &Path| -> Option<Vec<u8>> {
            p.strip_prefix(gitdir)
                .ok()
                .map(|r| r.as_os_str().as_bytes().to_vec())
        };
        let rec = |kind: &str, name: Vec<u8>, mode: u32, bytes: Vec<u8>| Rec {
            kind: kind.into(),
            name,
            mode,
            bytes,
        };
        let mut recs: Vec<Rec> = vec![];
        if let Some((_, hp)) = &self.hooks
            && let Some(hr) = rel(hp)
        {
            recs.push(rec("hooksdir", hr, 0, vec![]));
            for (n, snap) in &self.hook_snap {
                let name = rel(&hp.join(n)).unwrap_or_default();
                recs.push(match snap {
                    HookSnap::File { bytes, mode } => rec("hook", name, *mode, bytes.clone()),
                    HookSnap::Link(t) => rec("link", name, 0, t.clone()),
                });
            }
        }
        for c in &self.configs {
            if let Some(r) = rel(&c.path) {
                recs.push(rec("config", r, 0, c.snap.clone()));
            }
        }
        // Every entry, this checkout's own included: other sessions guard it.
        if let Some(wd) = &self.wt_dir {
            for n in wd.entries().unwrap_or_default() {
                let Ok(d) = wd.sub(&n) else { continue };
                for (kind, f) in [
                    ("entry-gitdir", "gitdir"),
                    ("entry-commondir", "commondir"),
                    ("entry-head", "HEAD"),
                ] {
                    if let Ok(Some(b)) = d.read(OsStr::new(f)) {
                        recs.push(rec(kind, n.as_bytes().to_vec(), 0, b));
                    }
                }
            }
        }
        let Ok((sh, bytes)) = shared::Shared::join(&self.state_dir, &canon, &self.session, || {
            shared::encode(&recs)
        }) else {
            return;
        };
        self.shared = Some(sh);
        let base = shared::decode(&bytes);
        let find = |kind: &str, name: &[u8]| base.iter().find(|r| r.kind == kind && r.name == name);
        if let Some((_, hp)) = &self.hooks
            && let Some(hr) = rel(hp)
            && find("hooksdir", &hr).is_some()
        {
            self.hook_snap.clear();
            for r in &base {
                let p = Path::new(shared::name_of(r));
                if p.parent().map(|x| x.as_os_str().as_bytes()) != Some(&hr[..]) {
                    continue;
                }
                let Some(n) = p.file_name() else { continue };
                let snap = match r.kind.as_str() {
                    "hook" => HookSnap::File {
                        bytes: r.bytes.clone(),
                        mode: r.mode,
                    },
                    "link" => HookSnap::Link(r.bytes.clone()),
                    _ => continue,
                };
                self.hook_snap.insert(n.to_os_string(), snap);
            }
        }
        for c in &mut self.configs {
            if let Some(r) = rel(&c.path)
                && let Some(b) = find("config", &r)
            {
                c.snap = b.bytes.clone();
            }
        }
        let mut names: Vec<&[u8]> = base
            .iter()
            .filter(|r| r.kind == "entry-gitdir")
            .map(|r| &r.name[..])
            .collect();
        names.dedup();
        for n in names {
            let name = OsStr::from_bytes(n).to_os_string();
            if self.own_entry.as_ref() == Some(&name) {
                continue;
            }
            let get = |k: &str| find(k, n).map(|r| r.bytes.clone());
            let Some(gd) = get("entry-gitdir") else {
                continue;
            };
            let cur_head = self
                .wt_dir
                .as_ref()
                .and_then(|w| w.sub(&name).ok())
                .and_then(|d| d.read(OsStr::new("HEAD")).ok().flatten());
            self.entries.push(Entry {
                head: cur_head.or_else(|| get("entry-head")),
                name,
                gitdir: gd,
                commondir: get("entry-commondir"),
            });
        }
    }

    /// Add `shared_gitdir: true` when another session on the baseline is live (GATE-GRD-021).
    fn emit(&self, mut ev: Event, audit: &dyn GuardHooks) {
        if self.shared.as_ref().is_some_and(|s| s.others_live()) {
            ev.data.insert("shared_gitdir".into(), json!(true));
        }
        audit.audit(ev);
    }

    /// Whether the checkout named by an entry's baseline `gitdir` file exists and its `.git`
    /// file names that entry (GATE-GRD-022, GATE-GRD-023).
    fn checkout_names(&self, e: &Entry) -> bool {
        let Some(gd) = self
            .git_root
            .as_ref()
            .map(|(p, _)| p.clone())
            .or_else(|| std::fs::canonicalize(self.project_path.join(".git")).ok())
        else {
            return false;
        };
        let entry = gd.join("worktrees").join(&e.name);
        let line = String::from_utf8_lossy(&e.gitdir);
        let Some(line) = line.lines().next().map(|l| l.trim_end_matches('\r')) else {
            return false;
        };
        let dotgit = normalize(&entry.join(line));
        let Ok(md) = std::fs::symlink_metadata(&dotgit) else {
            return false;
        };
        if !md.is_file() || md.len() > 4096 {
            return false;
        }
        let Ok(text) = std::fs::read_to_string(&dotgit) else {
            return false;
        };
        let Some(target) = text
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("gitdir:"))
            .map(str::trim)
        else {
            return false;
        };
        let t = normalize(&dotgit.parent().unwrap_or(Path::new("/")).join(target));
        if t == entry {
            return true;
        }
        t.file_name() == Some(e.name.as_os_str())
            && t.parent().and_then(|p| std::fs::canonicalize(p).ok())
                == std::fs::canonicalize(gd.join("worktrees")).ok()
    }

    /// Restore other checkouts' entries the agent deleted or changed (GATE-GRD-022); leave
    /// those whose checkout is gone or names another entry (GATE-GRD-023).
    // @spec GATE-GRD-022, GATE-GRD-023
    fn scan_entries(&mut self, audit: &dyn GuardHooks) {
        let Some(wd) = self.wt_dir.take() else {
            return;
        };
        for i in 0..self.entries.len() {
            let name = self.entries[i].name.clone();
            let ok = match wd.lstat(&name) {
                Ok(Some((Kind::Dir, _, _))) => match wd.sub(&name) {
                    Ok(d) => {
                        let read = |f: &str| d.read(OsStr::new(f)).ok().flatten();
                        let e = &mut self.entries[i];
                        if let Some(h) = read("HEAD") {
                            e.head = Some(h);
                        }
                        read("gitdir").as_deref() == Some(&e.gitdir[..])
                            && (e.commondir.is_none() || read("commondir") == e.commondir)
                    }
                    Err(_) => false,
                },
                _ => false,
            };
            if ok || !self.checkout_names(&self.entries[i]) {
                continue;
            }
            match wd.lstat(&name) {
                Ok(Some((Kind::Dir, _, _))) => {}
                Ok(Some(_)) => {
                    let _ = wd.unlink(&name);
                    let _ = wd.mkdir(&name, 0o755);
                }
                _ => {
                    let _ = wd.mkdir(&name, 0o755);
                }
            }
            let Ok(d) = wd.sub(&name) else { continue };
            let e = &self.entries[i];
            let mut wrote = d
                .write_atomic(OsStr::new("gitdir"), &e.gitdir, 0o644)
                .is_ok();
            if let Some(c) = &e.commondir {
                wrote &= d.write_atomic(OsStr::new("commondir"), c, 0o644).is_ok();
            }
            if let Some(h) = &e.head
                && d.lstat(OsStr::new("HEAD")).ok().flatten().is_none()
            {
                let _ = d.write_atomic(OsStr::new("HEAD"), h, 0o644);
            }
            if !wrote {
                continue;
            }
            let path = self
                .git_root
                .as_ref()
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| self.project_path.join(".git"))
                .join("worktrees")
                .join(&name);
            let mut ev =
                events::guard_revert(now(), path.as_os_str().as_bytes(), &[], "worktree_entry");
            ev.data
                .insert("entry".into(), json!(name.to_string_lossy()));
            self.emit(ev, audit);
        }
        // Restored entries included.
        self.entry_dirs = self
            .entries
            .iter()
            .filter_map(|e| wd.sub(&e.name).ok())
            .collect();
        self.wt_dir = Some(wd);
    }

    fn read_rel(&self, path: &Path) -> Option<Vec<u8>> {
        let (d, n) = open_parent(&self.project, &self.project_path, path)?;
        d.read(&n).ok().flatten()
    }

    /// `mode` is `None` for a symlink (`content` is then its link text).
    fn quarantine(
        &mut self,
        hooks: &Dir,
        hooks_path: &Path,
        name: &OsStr,
        content: &[u8],
        mode: Option<u32>,
        audit: &dyn GuardHooks,
    ) {
        // A file snapshot is renamed over the entry, replacing it atomically: unlinking first
        // would leave a moment with no hook at all.
        let unlink = !matches!(self.hook_snap.get(name), Some(HookSnap::File { .. }));
        let (link, mode) = (mode.is_none(), mode.unwrap_or(0o755));
        self.qn += 1;
        let qdir = self.gdir.join("quarantine");
        // Created on first use, not at start: most sessions never quarantine anything.
        {
            use std::os::unix::fs::DirBuilderExt;
            let _ = std::fs::DirBuilder::new().mode(0o700).create(&qdir);
        }
        let qpath = qdir.join(format!("{:04}-{}", self.qn, name.to_string_lossy()));
        let _ = write_private(&qpath, content);
        let rel = self.manifest_rel(&hooks_path.join(name));
        append_manifest(
            &self.gdir,
            self.qn,
            if link { "link" } else { "hook" },
            mode,
            &qpath,
            &rel,
        );
        if unlink {
            let _ = hooks.unlink(name);
        }
        let n = name.to_string_lossy().into_owned();
        if !self.report.quarantined.contains(&n) {
            self.report.quarantined.push(n);
        }
        let ev = events::guard_quarantine(
            now(),
            hooks_path.join(name).as_os_str().as_bytes(),
            content,
            qpath.as_os_str().as_bytes(),
        );
        self.emit(ev, audit);
        self.quarantined.push(Quarantined {
            n: self.qn,
            name: name.to_os_string(),
            qpath,
            link,
            mode,
        });
    }

    // @spec GATE-GRD-009
    fn scan_hooks(&mut self, audit: &dyn GuardHooks) {
        let Some((d, hp)) = self.hooks.take() else {
            return;
        };
        for n in d.entries().unwrap_or_default() {
            let snap = self.hook_snap.get(&n);
            match d.lstat(&n) {
                Ok(Some((Kind::Link, _, _))) => {
                    let Ok(text) = d.readlink(&n) else { continue };
                    if matches!(snap, Some(HookSnap::Link(t)) if *t == text) {
                        continue;
                    }
                    self.quarantine(&d, &hp, &n, &text, None, audit);
                }
                Ok(Some((Kind::File { mode }, _, _))) => {
                    let Ok(Some(bytes)) = d.read(&n) else {
                        continue;
                    };
                    if matches!(snap, Some(HookSnap::File { bytes: b, mode: m }) if *b == bytes && *m == mode)
                    {
                        continue;
                    }
                    self.quarantine(&d, &hp, &n, &bytes, Some(mode), audit);
                }
                _ => continue,
            }
            match self.hook_snap.get(&n) {
                Some(HookSnap::File { bytes, mode }) => {
                    let _ = d.write_atomic(&n, bytes, *mode);
                }
                Some(HookSnap::Link(t)) => {
                    let _ = d.symlink(t, &n);
                }
                None => {}
            }
        }
        self.hooks = Some((d, hp));
    }

    // @spec GATE-GRD-010
    fn scan_configs(&mut self, audit: &dyn GuardHooks) {
        for i in 0..self.configs.len() {
            let c = &self.configs[i];
            let (cur, was_link) = match c.dir.lstat(&c.name) {
                Ok(Some((Kind::Link, _, _))) => (vec![], true),
                _ => (
                    c.dir.read(&c.name).ok().flatten().unwrap_or_default(),
                    false,
                ),
            };
            let (new, keys) = if was_link {
                // Never follow a planted symlink: put the snapshot back in its place.
                let _ = c.dir.unlink(&c.name);
                (c.snap.clone(), vec!["(symlink)".to_string()])
            } else {
                match revert_config(&c.snap, &cur) {
                    Some(r) => r,
                    None => continue,
                }
            };
            let mode = c.dir.file_mode(&c.name).unwrap_or(0o644);
            // git's lock, waited for up to 1 s, then bypassed.
            let mut lock = c.name.clone();
            lock.push(".lock");
            let t0 = Instant::now();
            let held = loop {
                match c.dir.create_excl(&lock, mode) {
                    Ok(f) => break Some(f),
                    Err(_) if t0.elapsed() < Duration::from_secs(1) => {
                        std::thread::sleep(Duration::from_millis(20))
                    }
                    Err(_) => break None,
                }
            };
            let wrote = match held {
                Some(mut f) => {
                    use std::io::Write;
                    let ok = f.write_all(&new).and_then(|_| f.sync_all()).is_ok();
                    drop(f);
                    if ok {
                        c.dir.rename(&lock, &c.name).is_ok()
                    } else {
                        let _ = c.dir.unlink(&lock);
                        false
                    }
                }
                None => c.dir.write_atomic(&c.name, &new, mode).is_ok(),
            };
            if !wrote {
                continue;
            }
            let reason = if c.fresh {
                "gitdir_changed"
            } else {
                "dangerous_key"
            };
            let pairs: Vec<(&str, &str)> = keys.iter().map(|k| (k.as_str(), "")).collect();
            let ev = events::guard_revert(now(), c.path.as_os_str().as_bytes(), &pairs, reason);
            self.emit(ev, audit);
            let path = c.path.clone();
            self.qn += 1;
            let qdir = self.gdir.join("quarantine");
            {
                use std::os::unix::fs::DirBuilderExt;
                let _ = std::fs::DirBuilder::new().mode(0o700).create(&qdir);
            }
            let qpath = qdir.join(format!("{:04}-config", self.qn));
            let _ = write_private(&qpath, &cur);
            let rel = self.manifest_rel(&path);
            append_manifest(&self.gdir, self.qn, "config", mode, &qpath, &rel);
            self.config_q.insert(path.clone(), self.qn);
            self.agent_configs.insert(path.clone(), cur);
            match self.report.reverted.iter_mut().find(|(p, _)| *p == path) {
                Some((_, ks)) => {
                    for k in keys {
                        if !ks.contains(&k) {
                            ks.push(k);
                        }
                    }
                }
                None => self.report.reverted.push((path, keys)),
            }
        }
    }

    // @spec GATE-GRD-011
    fn rescan(&mut self, audit: &dyn GuardHooks) {
        let p = ptr_of(&self.project);
        if p != self.ptr {
            self.ptr = p;
            // A linked worktree keeps guarding the common dir it was granted.
            if !self.worktree {
                self.shared = None;
                self.load_git(true);
            }
        }
        // One guard acts on a change; the others then find it equal to the baseline.
        let _held = self.shared.as_ref().and_then(|s| s.lock());
        self.scan_hooks(audit);
        self.scan_configs(audit);
        self.scan_entries(audit);
    }

    fn targets(&self) -> watch::Targets {
        let mut dirs = vec![self.project.fd()];
        let mut files = Vec::new();
        if let Some((d, _)) = &self.hooks {
            dirs.push(d.fd());
            for n in d.entries().unwrap_or_default() {
                files.push((d.fd(), n));
            }
        }
        for c in &self.configs {
            if !dirs.contains(&c.dir.fd()) {
                dirs.push(c.dir.fd());
            }
            files.push((c.dir.fd(), c.name.clone()));
        }
        if let Some(w) = &self.wt_dir {
            dirs.push(w.fd());
        }
        for d in &self.entry_dirs {
            // inotify watches a directory's entries; kqueue needs the files themselves.
            if cfg!(target_os = "linux") {
                dirs.push(d.fd());
            }
            for f in ["gitdir", "commondir", "HEAD"] {
                files.push((d.fd(), OsString::from(f)));
            }
        }
        watch::Targets { dirs, files }
    }
}

pub struct Guard {
    st: Arc<Mutex<St>>,
    hooks: Arc<dyn GuardHooks>,
    session: String,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// (read, write) ends of the watcher's wake pipe.
    wake: (OwnedFd, OwnedFd),
    degraded: AtomicBool,
}

const WATCH_NOTICE: &str = "muzzle: project guard: file watching is unavailable; checking guarded files every second instead";

fn lock(st: &Mutex<St>) -> MutexGuard<'_, St> {
    st.lock().unwrap_or_else(|e| e.into_inner())
}

fn watcher(
    st: Arc<Mutex<St>>,
    hooks: Arc<dyn GuardHooks>,
    stop: Arc<AtomicBool>,
    mode: WatchMode,
    wake: RawFd,
) {
    // One watch for the guard's life, re-pointed at the current targets on each pass.
    let mut armed: Option<watch::Watch> = None;
    while !stop.load(Ordering::SeqCst) {
        if mode == WatchMode::Native {
            let t = lock(&st).targets();
            armed = match armed.take() {
                Some(mut w) => w.rearm(&t).ok().map(|_| w),
                None => watch::Watch::arm(&t).ok(),
            };
        }
        lock(&st).rescan(hooks.as_ref());
        match &armed {
            Some(w) => {
                // Halting writes to `wake`, which ends the wait: the timeout is only a fallback.
                while !stop.load(Ordering::SeqCst) && !w.wait(Duration::from_secs(5), wake) {}
            }
            None => {
                {
                    let mut s = lock(&st);
                    if !s.noticed {
                        s.noticed = true;
                        hooks.notice(WATCH_NOTICE);
                    }
                }
                // Rescan once a second; halting ends the wait early through `wake`.
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let _ = watch::poll_pair(wake, -1, Duration::from_secs(1));
            }
        }
    }
}

/// What a review-category file can execute, for the review overlay's warning line.
fn executes(rel: &str) -> &'static str {
    match rel {
        ".mcp.json" | ".cursor/mcp.json" => "MCP server command",
        ".vscode/tasks.json" => "VS Code task",
        ".vscode/launch.json" => "VS Code launch configuration",
        ".vscode/settings.json" | ".vscode/extensions.json" => {
            "VS Code settings that can run commands"
        }
        ".envrc" => "shell code run by direnv",
        "mise.toml" | ".mise.toml" => "mise tasks and hooks",
        ".claude/settings.json" | ".claude/settings.local.json" => "agent hooks and permissions",
        ".idea/workspace.xml" => "IDE run configuration",
        r if r.starts_with(".devcontainer/") => "dev container commands",
        r if r.starts_with(".mise/") => "mise tasks and hooks",
        r if r.starts_with(".codex/") => "agent configuration (MCP servers, commands)",
        r if r.ends_with(".code-workspace") => "VS Code workspace tasks",
        _ => "configuration that may run code",
    }
}

fn line_diff(old: &[u8], new: &[u8]) -> Vec<String> {
    let o = String::from_utf8_lossy(old);
    let n = String::from_utf8_lossy(new);
    let ol: Vec<&str> = o.lines().collect();
    let nl: Vec<&str> = n.lines().collect();
    let mut out: Vec<String> = ol
        .iter()
        .filter(|l| !nl.contains(l))
        .map(|l| format!("- {}", ui::sanitize(l, ui::PATH_CAP)))
        .collect();
    out.extend(
        nl.iter()
            .filter(|l| !ol.contains(l))
            .map(|l| format!("+ {}", ui::sanitize(l, ui::PATH_CAP))),
    );
    out.truncate(10);
    out
}

enum ItemKind {
    Hook(usize),
    Config(PathBuf),
    Review(PathBuf),
}

const REVIEW_GUARD: Duration = Duration::from_millis(400);
const REVIEW_TIMEOUT: Duration = Duration::from_secs(120);

impl Guard {
    /// Snapshot the guarded set into `<state dir>/guard/<session>/` and start watching.
    // @spec GATE-GRD-004, GATE-GRD-005, GATE-GRD-006, GATE-GRD-008, GATE-GRD-009, GATE-GRD-010, GATE-GRD-011, GATE-GRD-016, GATE-GRD-017
    pub fn start(
        project: &Path,
        state_dir: &Path,
        session: &str,
        review_globs: &[String],
        mode: WatchMode,
        hooks: Arc<dyn GuardHooks>,
    ) -> std::io::Result<Guard> {
        use std::os::unix::fs::DirBuilderExt;
        let gdir = state_dir.join("guard").join(session);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&gdir)?;
        let pdir = Dir::open(project)?;
        let ptr = ptr_of(&pdir);
        let (worktree, own_entry) = match git_link(project) {
            GitLink::Worktree { admin, .. } => (true, admin.file_name().map(OsStr::to_os_string)),
            _ => (false, None),
        };
        let mut st = St {
            project: pdir,
            project_path: project.to_path_buf(),
            gdir: gdir.clone(),
            globs: review_globs.to_vec(),
            ptr,
            hooks: None,
            hook_snap: HashMap::new(),
            configs: vec![],
            review_snap: HashMap::new(),
            report: Report::default(),
            quarantined: vec![],
            agent_configs: HashMap::new(),
            config_q: HashMap::new(),
            qn: 0,
            noticed: false,
            state_dir: state_dir.to_path_buf(),
            session: session.to_string(),
            git_root: None,
            worktree,
            own_entry,
            shared: None,
            wt_dir: None,
            entries: vec![],
            entry_dirs: vec![],
        };
        st.load_git(false);
        let mut manifest = serde_json::Map::new();
        for f in review_files(project, review_globs) {
            let bytes = st.read_rel(&f);
            manifest.insert(
                f.display().to_string(),
                json!(bytes.as_ref().map(|b| hex::encode(Sha256::digest(b)))),
            );
            st.review_snap.insert(f, bytes);
        }
        let _ = write_private(
            &gdir.join("snapshot-review.json"),
            serde_json::Value::Object(manifest).to_string().as_bytes(),
        );
        if mode == WatchMode::Unavailable {
            st.noticed = true;
            hooks.notice(WATCH_NOTICE);
        }
        let st = Arc::new(Mutex::new(st));
        let stop = Arc::new(AtomicBool::new(false));
        // The watcher waits on this pipe too, so halting never waits out a poll interval.
        let mut pfd = [0; 2];
        if unsafe { libc::pipe(pfd.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (wake_r, wake_w) =
            unsafe { (OwnedFd::from_raw_fd(pfd[0]), OwnedFd::from_raw_fd(pfd[1])) };
        for fd in pfd {
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let t = {
            let (st, hooks, stop) = (st.clone(), hooks.clone(), stop.clone());
            let wake = wake_r.as_raw_fd();
            std::thread::Builder::new()
                .name("muzzle-guard".into())
                .spawn(move || watcher(st, hooks, stop, mode, wake))?
        };
        Ok(Guard {
            st,
            hooks,
            session: session.to_string(),
            stop,
            thread: Mutex::new(Some(t)),
            wake: (wake_r, wake_w),
            degraded: AtomicBool::new(false),
        })
    }
    /// Compare every guarded file with its snapshot (watch overflow or error).
    // @spec GATE-GRD-007
    pub fn rescan(&self) {
        lock(&self.st).rescan(self.hooks.as_ref());
    }
    fn halt(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = unsafe { libc::write(self.wake.1.as_raw_fd(), b"x".as_ptr().cast(), 1) };
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
    }
    /// The final sweep at shutdown (GATE-GRD-012).
    // @spec GATE-GRD-012
    pub fn final_sweep(&self) -> Report {
        self.halt();
        let mut st = lock(&self.st);
        st.rescan(self.hooks.as_ref());
        let mut files: Vec<PathBuf> = st.review_snap.keys().cloned().collect();
        files.extend(review_files(&st.project_path, &st.globs));
        files.sort();
        files.dedup();
        for f in files {
            let now = st.read_rel(&f);
            let then = st.review_snap.get(&f).cloned().flatten();
            if now != then && !st.report.review_changed.contains(&f) {
                st.report.review_changed.push(f);
            }
        }
        st.report.clone()
    }
    /// The session became degraded: the guard keeps quarantining and reverting (GATE-GRD-016).
    pub fn set_degraded(&self) {
        self.degraded.store(true, Ordering::SeqCst);
    }
    /// Whether the guard fell back to polling (recorded in `sandbox.applied`, GATE-GRD-008).
    pub fn polling(&self) -> bool {
        lock(&self.st).noticed
    }
    pub fn report(&self) -> Report {
        lock(&self.st).report.clone()
    }

    fn items(&self, st: &St) -> Vec<ItemKind> {
        let mut out = Vec::new();
        // The latest quarantined version of each hook.
        let mut seen: Vec<&OsStr> = Vec::new();
        for (i, q) in st.quarantined.iter().enumerate().rev() {
            if !seen.contains(&q.name.as_os_str()) {
                seen.push(&q.name);
                out.push(ItemKind::Hook(i));
            }
        }
        out.reverse();
        out.extend(
            st.report
                .reverted
                .iter()
                .map(|(p, _)| ItemKind::Config(p.clone())),
        );
        out.extend(
            st.report
                .review_changed
                .iter()
                .map(|p| ItemKind::Review(p.clone())),
        );
        out
    }

    fn review_event(&self, item: &str, kind: &str, outcome: &str) {
        let data = json!({"item": item, "kind": kind, "outcome": outcome, "session": self.session});
        let serde_json::Value::Object(data) = data else {
            unreachable!()
        };
        self.hooks.audit(Event {
            ev_ns: now(),
            ty: EventType::GuardReview,
            data,
        });
    }

    /// The session-end review overlay (GATE-GRD-014).
    // @spec GATE-GRD-014, GATE-GRD-018
    pub fn review_interactive(&self, overlay: &dyn Overlay) {
        self.halt();
        let mut st = lock(&self.st);
        let items = self.items(&st);
        if items.is_empty() {
            return;
        }
        let total = items.len();
        for (n, item) in items.into_iter().enumerate() {
            let rel = |p: &Path| {
                p.strip_prefix(&st.project_path)
                    .unwrap_or(p)
                    .display()
                    .to_string()
            };
            let (label, kind, body, blocked, key) = match &item {
                ItemKind::Hook(i) => {
                    let q = &st.quarantined[*i];
                    let content = std::fs::read(&q.qpath).unwrap_or_default();
                    let name = q.name.to_string_lossy().into_owned();
                    let mut b = vec![format!(
                        "quarantined git hook: {}",
                        ui::sanitize(&name, ui::PATH_CAP)
                    )];
                    b.extend(line_diff(b"", &content));
                    (name, "hook", b, true, 'r')
                }
                ItemKind::Config(p) => {
                    let keys = st
                        .report
                        .reverted
                        .iter()
                        .find(|(x, _)| x == p)
                        .map(|(_, k)| k.join(", "))
                        .unwrap_or_default();
                    let r = rel(p);
                    (
                        r.clone(),
                        "config",
                        vec![format!(
                            "reverted git config keys in {}: {}",
                            ui::sanitize(&r, ui::PATH_CAP),
                            ui::sanitize(&keys, ui::REASON_CAP)
                        )],
                        true,
                        'r',
                    )
                }
                ItemKind::Review(p) => {
                    let r = rel(p);
                    let old = st.review_snap.get(p).cloned().flatten().unwrap_or_default();
                    let new = st.read_rel(p).unwrap_or_default();
                    let mut b = vec![format!(
                        "changed: {} (can run: {})",
                        ui::sanitize(&r, ui::PATH_CAP),
                        executes(&r)
                    )];
                    b.extend(line_diff(&old, &new));
                    (r, "review", b, false, 'v')
                }
            };
            let act = ask_item(overlay, body, n, total, blocked, key);
            let outcome = match (&item, act) {
                (ItemKind::Hook(i), true) => {
                    let q = &st.quarantined[*i];
                    let content = std::fs::read(&q.qpath).unwrap_or_default();
                    if let Some((d, hp)) = &st.hooks {
                        let _ = d.unlink(&q.name);
                        let _ = if q.link {
                            d.symlink(&content, &q.name)
                        } else {
                            d.write_atomic(&q.name, &content, q.mode)
                        };
                        let data = json!({"path": crate::audit::bytes_value(hp.join(&q.name).as_os_str().as_bytes()), "kind": "hook"});
                        let serde_json::Value::Object(data) = data else {
                            unreachable!()
                        };
                        self.hooks.audit(Event {
                            ev_ns: now(),
                            ty: EventType::GuardRestored,
                            data,
                        });
                    }
                    "restored"
                }
                (ItemKind::Config(p), true) => {
                    if let Some(agent) = st.agent_configs.get(p).cloned()
                        && let Some(c) = st.configs.iter().find(|c| c.path == *p)
                    {
                        let mode = c.dir.file_mode(&c.name).unwrap_or(0o644);
                        let _ = c.dir.write_atomic(&c.name, &agent, mode);
                        let data = json!({"path": crate::audit::bytes_value(p.as_os_str().as_bytes()), "kind": "config"});
                        let serde_json::Value::Object(data) = data else {
                            unreachable!()
                        };
                        self.hooks.audit(Event {
                            ev_ns: now(),
                            ty: EventType::GuardRestored,
                            data,
                        });
                    }
                    "restored"
                }
                (ItemKind::Review(p), true) => {
                    if let Some((d, name)) = open_parent(&st.project, &st.project_path, p) {
                        match st.review_snap.get(p).cloned().flatten() {
                            Some(b) => {
                                let mode = d.file_mode(&name).unwrap_or(0o644);
                                let _ = d.write_atomic(&name, &b, mode);
                            }
                            None => {
                                let _ = d.unlink(&name);
                            }
                        }
                    }
                    "reverted"
                }
                (ItemKind::Review(_), false) => "kept",
                (_, false) => "kept_blocked",
            };
            let n = match &item {
                ItemKind::Hook(i) => Some(st.quarantined[*i].n),
                ItemKind::Config(p) => st.config_q.get(p).copied(),
                ItemKind::Review(_) => None,
            };
            if let Some(n) = n {
                append_resolved(&st.gdir, n, outcome);
            }
            self.review_event(&label, kind, outcome);
        }
        overlay.nudge();
        st.report = Report {
            review_changed: vec![],
            ..st.report.clone()
        };
    }
    /// The non-interactive summary line(s) for stderr (GATE-GRD-015).
    // @spec GATE-GRD-015
    pub fn review_noninteractive(&self) -> String {
        let st = lock(&self.st);
        let r = &st.report;
        if r.is_empty() {
            return String::new();
        }
        for item in self.items(&st) {
            let (label, kind) = match item {
                ItemKind::Hook(i) => (
                    st.quarantined[i].name.to_string_lossy().into_owned(),
                    "hook",
                ),
                ItemKind::Config(p) => (p.display().to_string(), "config"),
                ItemKind::Review(p) => (p.display().to_string(), "review"),
            };
            self.review_event(&label, kind, "deferred_noninteractive");
        }
        let keys: usize = r.reverted.iter().map(|(_, k)| k.len()).sum();
        format!(
            "muzzle: project guard: {} hook(s) quarantined, {keys} git config key(s) reverted, {} review file(s) changed; blocked items stay blocked. Review with: muzzle guard review {}\n",
            r.quarantined.len(),
            r.review_changed.len(),
            self.session
        )
    }
    pub fn stop(self) {
        self.halt();
        if let Some(mut s) = lock(&self.st).shared.take() {
            s.leave();
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Show one review item and wait for the developer's choice: `true` when they confirmed
/// `key` (restore or revert), `false` to keep the default (GATE-GRD-014).
fn ask_item(
    overlay: &dyn Overlay,
    mut body: Vec<String>,
    n: usize,
    total: usize,
    blocked: bool,
    key: char,
) -> bool {
    body.insert(
        0,
        format!("project guard review, item {} of {total}", n + 1),
    );
    body.push(String::new());
    let choice = if blocked {
        "kept blocked by default — [r] restore the agent's version   [Enter] keep blocked"
    } else {
        "kept by default — [v] revert to the session-start version   [Enter] keep"
    };
    let confirm = if blocked {
        "press Enter to restore the agent's version, any other key to go back"
    } else {
        "press Enter to revert, any other key to go back"
    };
    let draw = |extra: &str| {
        let mut b = body.clone();
        b.push(extra.to_string());
        ui::frame("guard", &b)
    };
    let mut lines = draw(choice);
    overlay.open();
    let mut bytes = ui::preamble();
    bytes.extend(ui::draw(&lines));
    overlay.write(&bytes);
    let drawn = Instant::now();
    let mut dec = KeyDecoder::default();
    let mut confirming = false;
    let act = 'item: loop {
        if drawn.elapsed() >= REVIEW_TIMEOUT {
            break false;
        }
        let Some(input) = overlay.read(Duration::from_millis(50)) else {
            continue;
        };
        if drawn.elapsed() < REVIEW_GUARD {
            continue;
        }
        for k in dec.feed(&input) {
            if confirming {
                if k == Key::Enter {
                    break 'item true;
                }
                confirming = false;
                lines = draw(choice);
                overlay.write(&ui::draw(&lines));
            } else if k == Key::Char(key) {
                confirming = true;
                lines = draw(confirm);
                overlay.write(&ui::draw(&lines));
            } else if matches!(
                k,
                Key::Enter | Key::Esc | Key::Char('d') | Key::CtrlC | Key::CtrlD
            ) {
                break 'item false;
            }
        }
    };
    overlay.write(&ui::clear(lines.len()));
    overlay.close();
    act
}

/// Device and inode of an open descriptor.
fn fd_id(fd: RawFd) -> Option<(u64, u64)> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor and buffer.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev as u64, st.st_ino as u64))
}

fn append(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        let _ = f.write_all(bytes);
    }
}

/// Append one `quarantine/manifest` record (GATE-GRD-017).
fn append_manifest(gdir: &Path, n: usize, kind: &str, mode: u32, qpath: &Path, rel: &Path) {
    let q = qpath.file_name().unwrap_or_default().as_bytes();
    let r = rel.as_os_str().as_bytes();
    let mut rec = format!("{n} {kind} {:o} {} {}\n", mode & 0o7777, q.len(), r.len()).into_bytes();
    rec.extend_from_slice(q);
    rec.extend_from_slice(r);
    rec.push(b'\n');
    append(&gdir.join("quarantine/manifest"), &rec);
}

/// Record a review's decision on item `n` (GATE-GRD-018).
fn append_resolved(gdir: &Path, n: usize, outcome: &str) {
    append(
        &gdir.join("quarantine/resolved"),
        format!("{n} {outcome}\n").as_bytes(),
    );
}

/// One stored quarantine item.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredItem {
    n: usize,
    kind: String,
    mode: u32,
    file: OsString,
    rel: PathBuf,
}

fn parse_manifest(bytes: &[u8]) -> Vec<StoredItem> {
    let mut out = vec![];
    let mut i = 0;
    while let Some(nl) = bytes[i..].iter().position(|b| *b == b'\n') {
        let head = String::from_utf8_lossy(&bytes[i..i + nl]).into_owned();
        let f: Vec<&str> = head.split(' ').collect();
        let parsed = (|| {
            let n = f.first()?.parse().ok()?;
            let mode = u32::from_str_radix(f.get(2)?, 8).ok()?;
            let ql: usize = f.get(3)?.parse().ok()?;
            let rl: usize = f.get(4)?.parse().ok()?;
            Some((n, f.get(1)?.to_string(), mode, ql, rl))
        })();
        let Some((n, kind, mode, ql, rl)) = parsed else {
            break;
        };
        let start = i + nl + 1;
        let Some(payload) = bytes.get(start..start + ql + rl) else {
            break;
        };
        out.push(StoredItem {
            n,
            kind,
            mode,
            file: OsStr::from_bytes(&payload[..ql]).to_os_string(),
            rel: PathBuf::from(OsStr::from_bytes(&payload[ql..])),
        });
        i = start + ql + rl + 1;
        if i > bytes.len() {
            break;
        }
    }
    out
}

/// The latest record per path that no review has decided (GATE-GRD-018).
fn unresolved(gdir: &Path) -> Vec<StoredItem> {
    let items =
        parse_manifest(&std::fs::read(gdir.join("quarantine/manifest")).unwrap_or_default());
    let resolved: Vec<usize> = std::fs::read_to_string(gdir.join("quarantine/resolved"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split(' ').next()?.parse().ok())
        .collect();
    let mut latest: Vec<StoredItem> = vec![];
    for it in items {
        match latest.iter_mut().find(|x| x.rel == it.rel) {
            Some(x) => *x = it,
            None => latest.push(it),
        }
    }
    latest.retain(|it| !resolved.contains(&it.n));
    latest
}

/// The `project` record of a session's snapshot: (device, inode, path).
fn stored_project(gdir: &Path) -> Option<((u64, u64), PathBuf)> {
    stored_record(gdir, "project")
}

/// A `<dev>\n<ino>\n<path>` record of a session's snapshot (`project` or `gitdir`).
fn stored_record(gdir: &Path, want: &str) -> Option<((u64, u64), PathBuf)> {
    let b = std::fs::read(gdir.join("snapshot")).ok()?;
    let mut i = 0;
    while let Some(nl) = b[i..].iter().position(|c| *c == b'\n') {
        let head = String::from_utf8_lossy(&b[i..i + nl]).into_owned();
        let (name, len) = head.rsplit_once('\t')?;
        let len: usize = len.parse().ok()?;
        let start = i + nl + 1;
        let body = b.get(start..start + len)?;
        if name == want {
            let mut parts = body.splitn(3, |c| *c == b'\n');
            let dev = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
            let ino = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
            let path = PathBuf::from(OsStr::from_bytes(parts.next()?));
            return Some(((dev, ino), path));
        }
        i = start + len + 1;
        if i >= b.len() {
            break;
        }
    }
    None
}

/// A finished session's stored guard state (GATE-GRD-019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSession {
    pub session: String,
    pub project: PathBuf,
    /// Device and inode of the project directory at session start.
    pub project_id: (u64, u64),
    pub unresolved: usize,
}

/// Every session under `<state dir>/guard/` with a project record, by session id (ULIDs sort
/// by time, so oldest first).
// @spec GATE-GRD-019
pub fn stored_sessions(state_dir: &Path) -> Vec<StoredSession> {
    let Ok(rd) = std::fs::read_dir(state_dir.join("guard")) else {
        return vec![];
    };
    let mut out: Vec<StoredSession> = rd
        .flatten()
        .filter_map(|e| {
            let session = e.file_name().into_string().ok()?;
            let gdir = e.path();
            let (project_id, project) = stored_project(&gdir)?;
            Some(StoredSession {
                session,
                project,
                project_id,
                unresolved: unresolved(&gdir).len(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.session.cmp(&b.session));
    out
}

/// Review a finished session's unresolved items from its stored state (GATE-GRD-019).
/// Returns each decided item's path and outcome.
// @spec GATE-GRD-019
pub fn review_stored(
    state_dir: &Path,
    session: &str,
    overlay: &dyn Overlay,
) -> Result<Vec<(PathBuf, &'static str)>, String> {
    let gdir = state_dir.join("guard").join(session);
    let (id, project_path) =
        stored_project(&gdir).ok_or_else(|| format!("no stored guard state for {session}"))?;
    let project =
        Dir::open(&project_path).map_err(|e| format!("{}: {e}", project_path.display()))?;
    if fd_id(project.fd()) != Some(id) {
        return Err(format!(
            "{} is no longer the directory session {session} ran in (device and inode differ)",
            project_path.display()
        ));
    }
    let items = unresolved(&gdir);
    // Items in a linked worktree's common dir: only into the directory the session guarded.
    let git = if items.iter().any(|it| it.rel.starts_with("@gitdir")) {
        let (gid, gpath) = stored_record(&gdir, "gitdir")
            .ok_or_else(|| format!("no stored git dir record for {session}"))?;
        let d = Dir::open(&gpath).map_err(|e| format!("{}: {e}", gpath.display()))?;
        if fd_id(d.fd()) != Some(gid) {
            return Err(format!(
                "{} is no longer the git dir session {session} guarded (device and inode differ)",
                gpath.display()
            ));
        }
        Some(d)
    } else {
        None
    };
    let total = items.len();
    let mut out = vec![];
    for (i, it) in items.iter().enumerate() {
        let content = std::fs::read(gdir.join("quarantine").join(&it.file)).unwrap_or_default();
        let shown = ui::sanitize(&it.rel.display().to_string(), ui::PATH_CAP);
        let mut body = vec![match it.kind.as_str() {
            "config" => format!("reverted git config (the agent's version): {shown}"),
            _ => format!("quarantined git hook: {shown}"),
        }];
        body.extend(line_diff(b"", &content));
        let act = ask_item(overlay, body, i, total, true, 'r');
        let outcome = if act {
            let name = it.rel.file_name().map(OsStr::to_os_string);
            let (root, rel) = match (it.rel.strip_prefix("@gitdir"), &git) {
                (Ok(r), Some(g)) => (g, r),
                _ => (&project, it.rel.as_path()),
            };
            let restored = name.and_then(|name| {
                let d = root.walk(rel.parent().unwrap_or(Path::new(""))).ok()?;
                if it.kind == "link" {
                    let _ = d.unlink(&name);
                    d.symlink(&content, &name).ok()
                } else {
                    d.write_atomic(&name, &content, it.mode).ok()
                }
            });
            if restored.is_none() {
                // Left unresolved: the path no longer leads where it did without a symlink.
                continue;
            }
            "restored"
        } else {
            "kept_blocked"
        };
        append_resolved(&gdir, it.n, outcome);
        out.push((it.rel.clone(), outcome));
    }
    Ok(out)
}

/// Quarantine items left by sessions without a seal: (session, count) (GATE-GRD-013).
// @spec GATE-GRD-013
pub fn leftovers(state_dir: &Path, sessions_dir: &Path) -> Vec<(String, usize)> {
    let sealed: Vec<String> = crate::audit::store::read_index(sessions_dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.status == crate::audit::writer::SealStatus::Sealed)
        .map(|e| e.session_id)
        .collect();
    let Ok(rd) = std::fs::read_dir(state_dir.join("guard")) else {
        return vec![];
    };
    let mut out: Vec<(String, usize)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if sealed.contains(&name) {
                return None;
            }
            let n = unresolved(&e.path()).len();
            (n > 0).then_some((name, n))
        })
        .collect();
    out.sort();
    out
}

/// The startup message for leftovers.
pub fn leftovers_message(items: &[(String, usize)]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let total: usize = items.iter().map(|(_, n)| n).sum();
    let cmds: Vec<String> = items
        .iter()
        .map(|(s, _)| format!("muzzle guard review {s}"))
        .collect();
    Some(format!(
        "muzzle: {total} quarantined item(s) from sessions that ended without a seal; review with: {}",
        cmds.join("; ")
    ))
}
