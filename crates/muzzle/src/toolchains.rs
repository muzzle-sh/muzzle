//! Toolchains found from `PATH` (CLI LLD § Toolchains found from `PATH`): the install roots
//! behind the developer's `PATH` entries inside home, opened read-only, with secrets carved out.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sandbox_core::policy::{EnvSnapshot, Locations, Platform};

/// Where the session stands: home, the XDG dirs, the project, muzzle's own dirs and the
/// protected paths, all absolute.
pub struct Ctx {
    pub home: PathBuf,
    pub data_home: PathBuf,
    pub cache_home: PathBuf,
    pub project: PathBuf,
    /// muzzle's config, state and cache dirs.
    pub own: Vec<PathBuf>,
    /// Protected paths (POL-PROT-001), expanded.
    pub protected: Vec<PathBuf>,
    pub platform: Platform,
}

impl Ctx {
    pub fn for_session(loc: &Locations, project: &Path, platform: Platform) -> Ctx {
        let home = &loc.home;
        let mut protected: Vec<PathBuf> = sandbox_core::policy::builtin::protected_paths(platform)
            .into_iter()
            .map(|g| match g.strip_prefix("~/") {
                Some(r) => home.join(r),
                None => PathBuf::from(g),
            })
            .collect();
        protected.extend(loc.legacy_dirs());
        Ctx {
            home: home.clone(),
            data_home: loc.data_home.clone(),
            cache_home: loc.cache_home.clone(),
            project: project.to_path_buf(),
            own: vec![
                loc.config_dir.clone(),
                loc.state_dir.clone(),
                loc.cache_dir.clone(),
            ],
            protected,
            platform,
        }
    }
}

/// The bounds of one resolve (CLI-TC-001, CLI-TC-005, CLI-TC-007).
pub struct Limits {
    pub max_roots: usize,
    pub max_links: usize,
    pub max_carve_grants: usize,
    pub max_entries: usize,
    pub max_age: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_roots: 64,
            max_links: 4096,
            max_carve_grants: 256,
            max_entries: 200_000,
            max_age: Duration::from_secs(7 * 86400),
        }
    }
}

/// A root opened read-only: `grants` is the root itself, or its carve-out.
pub struct Opened {
    pub root: PathBuf,
    pub from: PathBuf,
    pub grants: Vec<PathBuf>,
    pub carved: Vec<PathBuf>,
}

/// A candidate root or `PATH` entry that opened nothing, and why.
pub struct Skipped {
    pub path: PathBuf,
    pub from: PathBuf,
    pub reason: String,
}

#[derive(Default)]
pub struct Roots {
    pub opened: Vec<Opened>,
    pub skipped: Vec<Skipped>,
}

impl Roots {
    /// Every read grant, in order.
    pub fn read_grants(&self) -> Vec<PathBuf> {
        self.opened
            .iter()
            .flat_map(|o| o.grants.iter().cloned())
            .collect()
    }
}

const WIDE: &str = "wider than a toolchain's own folder";
const PROTECTED: &str = "inside a protected path";
const OWN: &str = "inside muzzle's own files";

/// Derive the toolchain roots from the inherited `PATH`. With `cache`, scan results are read
/// from and written to that file; without it every root is scanned afresh and nothing is
/// written (doctor).
// @spec CLI-TC-001, CLI-TC-002, CLI-TC-003, CLI-TC-004, CLI-TC-005, CLI-TC-006, CLI-TC-007
pub fn resolve(
    ctx: &Ctx,
    env: &EnvSnapshot,
    cache: Option<&Path>,
    limits: &Limits,
    now: SystemTime,
) -> Roots {
    let home = std::fs::canonicalize(&ctx.home).unwrap_or_else(|_| ctx.home.clone());
    let mut out = Roots::default();
    let mut cands: Vec<(PathBuf, PathBuf)> = vec![];
    let mut seen: Vec<&[u8]> = vec![];
    let path = env.get("PATH").map(|p| p.as_bytes()).unwrap_or_default();
    let cargo_bin = std::fs::canonicalize(crate::seed::cargo_real(&ctx.home, env))
        .ok()
        .map(|c| c.join("bin"));
    for raw in path.split(|b| *b == b':') {
        if raw.first() != Some(&b'/') || seen.contains(&raw) {
            continue;
        }
        seen.push(raw);
        let Ok(d) = std::fs::canonicalize(std::ffi::OsStr::from_bytes(raw)) else {
            continue;
        };
        if !d.is_dir() || !d.starts_with(&home) {
            continue;
        }
        consider(ctx, &home, &d, &d, &mut cands, &mut out.skipped);
        if cargo_bin.as_deref() == Some(d.as_path()) {
            let rustup = env
                .get("RUSTUP_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| ctx.home.join(".rustup"));
            if let Ok(r) = std::fs::canonicalize(rustup)
                && r.is_dir()
                && r.starts_with(&home)
            {
                consider_root(ctx, &home, r.clone(), &r, &d, &mut cands, &mut out.skipped);
            }
        }
        linked(ctx, &home, &d, limits, &mut cands, &mut out.skipped);
    }
    // Docker's CLI plugins run like executables on PATH, but Docker finds them itself
    // (CLI-TC-009). The directory opens only when it is one, not a link to one.
    // @spec CLI-TC-009
    let plugins = home.join(".docker/cli-plugins");
    if std::fs::symlink_metadata(&plugins).is_ok_and(|m| m.is_dir()) {
        consider(ctx, &home, &plugins, &plugins, &mut cands, &mut out.skipped);
        linked(ctx, &home, &plugins, limits, &mut cands, &mut out.skipped);
    }

    // A root inside another collapses into it.
    let mut roots: Vec<(PathBuf, PathBuf)> = vec![];
    for (r, from) in cands {
        if roots.iter().any(|(k, _)| r.starts_with(k)) {
            continue;
        }
        roots.retain(|(k, _)| !k.starts_with(&r));
        roots.push((r, from));
    }

    let mut cached = cache.map(read_cache).unwrap_or_default();
    let mut fresh: Vec<Record> = vec![];
    for (i, (root, from)) in roots.into_iter().enumerate() {
        if i >= limits.max_roots {
            out.skipped.push(Skipped {
                path: root,
                from,
                reason: format!("more than {} toolchain roots", limits.max_roots),
            });
            continue;
        }
        let key = key_of(&root);
        let hit = cache.and(key.as_ref()).and_then(|k| {
            cached.iter().find(|r| {
                r.root == root
                    && &r.key == k
                    && now
                        .duration_since(r.scanned)
                        .is_ok_and(|age| age <= limits.max_age)
            })
        });
        let result = match hit {
            Some(r) => r.result.clone(),
            None => {
                let res = scan(ctx, &root, limits);
                if let Some(k) = key {
                    fresh.push(Record {
                        root: root.clone(),
                        key: k,
                        scanned: now,
                        result: res.clone(),
                    });
                }
                res
            }
        };
        match result {
            Ok((grants, carved)) => out.opened.push(Opened {
                root,
                from,
                grants,
                carved,
            }),
            Err(reason) => out.skipped.push(Skipped {
                path: root,
                from,
                reason,
            }),
        }
    }
    if let Some(file) = cache
        && !fresh.is_empty()
    {
        cached.retain(|r| !fresh.iter().any(|f| f.root == r.root));
        cached.extend(fresh);
        write_cache(file, &cached);
    }
    out
}

/// Rule 5: each entry of `d` that links to a file elsewhere inside home opens the target's
/// directory under the root rules.
fn linked(
    ctx: &Ctx,
    home: &Path,
    d: &Path,
    limits: &Limits,
    cands: &mut Vec<(PathBuf, PathBuf)>,
    skipped: &mut Vec<Skipped>,
) {
    let Ok(rd) = std::fs::read_dir(d) else {
        return;
    };
    for e in rd.take(limits.max_links).flatten() {
        if !e.file_type().is_ok_and(|t| t.is_symlink()) {
            continue;
        }
        let Ok(t) = std::fs::canonicalize(e.path()) else {
            continue;
        };
        if !t.is_file() || !t.starts_with(home) {
            continue;
        }
        if let Some(td) = t.parent()
            && td != d
        {
            consider(ctx, home, td, d, cands, skipped);
        }
    }
}

/// Apply the root rules to a directory `d` that holds executables (CLI-TC-001/002).
fn consider(
    ctx: &Ctx,
    home: &Path,
    d: &Path,
    from: &Path,
    cands: &mut Vec<(PathBuf, PathBuf)>,
    skipped: &mut Vec<Skipped>,
) {
    let last = d.file_name().map(|n| n.as_bytes());
    let root = match last {
        Some(b"shims") | Some(b"bin") => d.parent().unwrap_or(d).to_path_buf(),
        _ => d.to_path_buf(),
    };
    consider_root(ctx, home, root, d, from, cands, skipped);
}

/// Open `root` for the entry `d`; fall back to `d` when `root` is too wide.
fn consider_root(
    ctx: &Ctx,
    home: &Path,
    root: PathBuf,
    d: &Path,
    from: &Path,
    cands: &mut Vec<(PathBuf, PathBuf)>,
    skipped: &mut Vec<Skipped>,
) {
    if let Some(why) = sealed(ctx, d) {
        skipped.push(Skipped {
            path: d.to_path_buf(),
            from: from.to_path_buf(),
            reason: why.into(),
        });
        return;
    }
    let mut root = root;
    if root != d && wide(ctx, home, &root, true) {
        skipped.push(Skipped {
            path: root,
            from: from.to_path_buf(),
            reason: WIDE.into(),
        });
        root = d.to_path_buf();
    }
    if wide(ctx, home, &root, false) {
        skipped.push(Skipped {
            path: root,
            from: from.to_path_buf(),
            reason: WIDE.into(),
        });
        return;
    }
    if !cands.iter().any(|(r, _)| *r == root) {
        cands.push((root, from.to_path_buf()));
    }
}

/// A path that is or lies inside a protected path or muzzle's own dirs.
fn sealed(ctx: &Ctx, p: &Path) -> Option<&'static str> {
    if ctx.protected.iter().any(|x| p.starts_with(x)) {
        Some(PROTECTED)
    } else if ctx.own.iter().any(|x| p.starts_with(x)) {
        Some(OWN)
    } else {
        None
    }
}

/// Too wide to be a toolchain root (CLI-TC-002). A plain folder directly in home (`~/work`) is
/// too wide only when reached by going up from a `PATH` entry: named on `PATH` itself (`~/bin`),
/// it holds executables.
fn wide(ctx: &Ctx, home: &Path, x: &Path, widened: bool) -> bool {
    if home.starts_with(x) {
        return true;
    }
    if widened
        && x.parent() == Some(home)
        && !x
            .file_name()
            .is_some_and(|n| n.as_bytes().starts_with(b"."))
    {
        return true;
    }
    let fixed = [
        home.join(".config"),
        home.join(".local"),
        home.join(".local/share"),
        home.join(".local/state"),
        ctx.data_home.clone(),
        ctx.cache_home.clone(),
        home.join("Library"),
        home.join("Library/Application Support"),
        home.join("Library/Caches"),
    ];
    fixed.iter().any(|f| f == x)
        || ctx.project.starts_with(x)
        || ctx.own.iter().any(|o| o.starts_with(x))
}

/// On the secret denylist by name (CLI LLD's list); `parent` is the containing dir's name.
fn denylisted(name: &[u8], parent: &[u8]) -> bool {
    const NAMES: &[&[u8]] = &[
        b"credentials",
        b"credentials.toml",
        b"credentials.json",
        b".credentials.json",
        b".npmrc",
        b".yarnrc.yml",
        b".pypirc",
        b".netrc",
        b".git-credentials",
        b"gradle.properties",
        b".env",
    ];
    const PREFIXES: &[&[u8]] = &[b".env.", b"id_rsa", b"id_ed25519", b"id_ecdsa", b"id_dsa"];
    NAMES.contains(&name)
        || PREFIXES.iter().any(|p| name.starts_with(p))
        || (parent == b".m2" && (name == b"settings.xml" || name == b"settings-security.xml"))
        || (parent == b"gh" && name == b"hosts.yml")
}

type ScanResult = Result<(Vec<PathBuf>, Vec<PathBuf>), String>;

/// Levels of a root the scan reads: its entries and those of each directory directly inside it,
/// the same region the cache key watches (CLI-TC-004, CLI-TC-007).
const SCAN_LEVELS: usize = 2;

/// Scan `root`'s top two levels without following links; return its grants and carve-outs, or
/// why it's refused.
fn scan(ctx: &Ctx, root: &Path, limits: &Limits) -> ScanResult {
    let mut matches: Vec<PathBuf> = vec![];
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut count = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let parent = dir
            .file_name()
            .map(|n| n.as_bytes())
            .unwrap_or_default()
            .to_vec();
        for e in rd.flatten() {
            count += 1;
            if count >= limits.max_entries {
                return Err(format!("more than {} entries", limits.max_entries));
            }
            let p = e.path();
            let name = e.file_name();
            if denylisted(name.as_bytes(), &parent)
                || ctx.protected.contains(&p)
                || ctx.own.contains(&p)
            {
                matches.push(p);
                continue;
            }
            if depth + 1 < SCAN_LEVELS && e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((p, depth + 1));
            }
        }
    }
    if matches.is_empty() {
        return Ok((vec![root.to_path_buf()], vec![]));
    }
    matches.sort();
    let mut grants = vec![];
    carve(root, &matches, &mut grants, limits.max_carve_grants)?;
    Ok((grants, matches))
}

/// Grant every entry of `dir` except the matches, descending into entries that contain one.
fn carve(
    dir: &Path,
    matches: &[PathBuf],
    out: &mut Vec<PathBuf>,
    limit: usize,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("can't read {}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if matches.contains(&p) {
            continue;
        }
        if matches.iter().any(|m| m.starts_with(&p)) {
            carve(&p, matches, out, limit)?;
        } else {
            out.push(p);
        }
        if out.len() > limit {
            return Err(format!("its carve-out needs more than {limit} grants"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The scan cache (CLI-TC-007): one line per root,
// `root \t key \t scanned-secs \t ok|refused \t grants|reason \t carved`, lists joined by \x1f.

struct Record {
    root: PathBuf,
    key: String,
    scanned: SystemTime,
    result: ScanResult,
}

/// The root's device, inode and mtime, and the mtime of each directory directly inside it.
fn key_of(root: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(root).ok()?;
    let mut key = format!("{}:{}:{}.{}", m.dev(), m.ino(), m.mtime(), m.mtime_nsec());
    let mut kids: Vec<(Vec<u8>, i64, i64)> = vec![];
    for e in std::fs::read_dir(root).ok()?.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir())
            && let Ok(cm) = e.metadata()
        {
            kids.push((
                e.file_name().as_bytes().to_vec(),
                cm.mtime(),
                cm.mtime_nsec(),
            ));
        }
    }
    kids.sort();
    for (n, s, ns) in kids {
        key.push('|');
        key.push_str(&hex::encode(n));
        key.push_str(&format!("={s}.{ns}"));
    }
    Some(key)
}

fn clean(p: &Path) -> Option<&str> {
    p.to_str().filter(|s| !s.contains(['\t', '\n', '\x1f']))
}

fn read_cache(file: &Path) -> Vec<Record> {
    let Ok(text) = std::fs::read_to_string(file) else {
        return vec![];
    };
    let list = |s: &str| -> Vec<PathBuf> {
        s.split('\x1f')
            .filter(|x| !x.is_empty())
            .map(PathBuf::from)
            .collect()
    };
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [root, key, secs, status, a, b] = f[..] else {
                return None;
            };
            let root = PathBuf::from(root);
            if !root.is_absolute() || key.is_empty() {
                return None;
            }
            let scanned = UNIX_EPOCH + Duration::from_secs(secs.parse().ok()?);
            let result = match status {
                "ok" => {
                    let grants = list(a);
                    if grants.is_empty() || !grants.iter().all(|g| g.starts_with(&root)) {
                        return None;
                    }
                    Ok((grants, list(b)))
                }
                "refused" => Err(a.to_string()),
                _ => return None,
            };
            Some(Record {
                root,
                key: key.to_string(),
                scanned,
                result,
            })
        })
        .collect()
}

fn write_cache(file: &Path, recs: &[Record]) {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let mut text = String::new();
    for r in recs
        .iter()
        .rev()
        .take(512)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let Some(root) = clean(&r.root) else { continue };
        let secs = r
            .scanned
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let join = |v: &[PathBuf]| -> Option<String> {
            v.iter()
                .map(|p| clean(p).map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .map(|v| v.join("\x1f"))
        };
        let line = match &r.result {
            Ok((g, c)) => match (join(g), join(c)) {
                (Some(g), Some(c)) => format!("{root}\t{}\t{secs}\tok\t{g}\t{c}\n", r.key),
                _ => continue,
            },
            Err(why) if !why.contains(['\t', '\n']) => {
                format!("{root}\t{}\t{secs}\trefused\t{why}\t\n", r.key)
            }
            Err(_) => continue,
        };
        text.push_str(&line);
    }
    let Some(dir) = file.parent() else { return };
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let tmp = dir.join(format!(".path-roots.{}", std::process::id()));
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .is_ok();
    if !ok || std::fs::rename(&tmp, file).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

// ---------------------------------------------------------------------------------------------

fn shown(p: &Path, home: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(r) if r.as_os_str().is_empty() => "~".into(),
        Ok(r) => format!("~/{}", r.display()),
        Err(_) => p.display().to_string(),
    }
}

/// `doctor`'s listing: each root with its `PATH` entry and carve-outs, then what wasn't opened.
// @spec CLI-DOC-008
pub fn doctor_lines(roots: &Roots, home: &Path) -> Vec<String> {
    let n = roots.opened.len();
    let mut v = vec![if n == 0 {
        "toolchains opened from PATH: none".to_string()
    } else {
        format!("toolchains opened from PATH: {n}")
    }];
    for o in &roots.opened {
        let mut l = format!("  {} (from {})", shown(&o.root, home), shown(&o.from, home));
        if !o.carved.is_empty() {
            let c: Vec<String> = o.carved.iter().map(|p| shown(p, home)).collect();
            l.push_str(&format!(", without {}", c.join(", ")));
        }
        v.push(l);
    }
    for s in &roots.skipped {
        v.push(format!(
            "  not opened: {} (from {}): {}",
            shown(&s.path, home),
            shown(&s.from, home),
            s.reason
        ));
    }
    v
}
