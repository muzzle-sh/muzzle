//! Preset seed files and dirs, and Claude Code's config dir (CLI-PRE-003, CLI-PRE-005,
//! CLI-SEED).

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use sandbox_core::policy::resolve::ResolveHooks;
use sandbox_core::policy::{EnvSnapshot, Locations, Platform};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedContent {
    Bytes(&'static [u8]),
    /// A copy of `source` (`~/`-relative, read without following symlinks), or `fallback`
    /// when it doesn't exist.
    CopyOf {
        source: &'static str,
        fallback: &'static [u8],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedFile {
    /// Under `~/`, `{cache_home}/` or `{data_home}/`.
    pub path: String,
    pub content: SeedContent,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seeds {
    /// Under `~/`, `{cache_home}/` or `{data_home}/`, created in order.
    pub dirs: Vec<String>,
    pub files: Vec<SeedFile>,
}

/// The Go build cache: Go follows `XDG_CACHE_HOME` on Linux but not on macOS.
pub fn go_build_cache(platform: Platform) -> &'static str {
    match platform {
        Platform::MacOs => "~/Library/Caches/go-build",
        Platform::Linux => "{cache_home}/go-build",
    }
}

/// The seeds a compiled-in preset declares (none for unknown names).
// @spec CLI-PRE-003, CLI-PRE-005
pub fn seeds_for(preset: &str, platform: Platform, env: &EnvSnapshot) -> Seeds {
    let dirs = |v: &[&str]| Seeds {
        dirs: v.iter().map(|d| d.to_string()).collect(),
        files: vec![],
    };
    match preset {
        "claude-code" if env.get("CLAUDE_CONFIG_DIR").is_some() => Seeds::default(),
        "claude-code" => Seeds {
            dirs: vec!["~/.claude".into()],
            files: vec![SeedFile {
                path: "~/.claude/.claude.json".into(),
                content: SeedContent::CopyOf {
                    source: "~/.claude.json",
                    fallback: b"{}",
                },
            }],
        },
        "codex" => dirs(&["~/.codex"]),
        "cursor-agent" => dirs(&["~/.cursor"]),
        "rust" => dirs(&["~/.cargo/registry", "~/.cargo/git"]),
        "node" => dirs(&["~/.npm", "~/.yarn/berry"]),
        "python" => dirs(&["{cache_home}/pip", "{cache_home}/uv"]),
        "go" => dirs(&["~/go/pkg/mod", "~/go/pkg/sumdb", go_build_cache(platform)]),
        "java" => dirs(&["~/.m2/repository", "~/.gradle/caches", "~/.gradle/wrapper"]),
        _ => Seeds::default(),
    }
}

/// What the `claude-code` preset does about `CLAUDE_CONFIG_DIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeConfig {
    /// The variable to set in the agent's environment, when the developer hasn't set it.
    pub set_env: Option<(String, String)>,
    /// The directory the preset grants write on.
    pub write_dir: PathBuf,
}

// @spec CLI-PRE-005
pub fn claude_config(home: &Path, env: &EnvSnapshot) -> ClaudeConfig {
    match env.get("CLAUDE_CONFIG_DIR") {
        Some(d) => ClaudeConfig {
            set_env: None,
            write_dir: PathBuf::from(d),
        },
        None => {
            let d = home.join(".claude");
            ClaudeConfig {
                set_env: Some(("CLAUDE_CONFIG_DIR".into(), d.to_string_lossy().into_owned())),
                write_dir: d,
            }
        }
    }
}

/// The inherited `JAVA_HOME` the `java` preset may read: an existing absolute directory, not
/// home itself or an ancestor of it, and not in or over a protected path.
// @spec CLI-PRE-010
pub fn java_home(home: &Path, env: &EnvSnapshot, platform: Platform) -> Option<PathBuf> {
    let p = PathBuf::from(env.get("JAVA_HOME")?);
    if !p.is_absolute() || !p.is_dir() || home.starts_with(&p) {
        return None;
    }
    let protected = sandbox_core::policy::builtin::protected_paths(platform)
        .into_iter()
        .map(|g| match g.strip_prefix("~/") {
            Some(r) => home.join(r),
            None => PathBuf::from(g),
        });
    for f in protected {
        if p.starts_with(&f) || f.starts_with(&p) {
            return None;
        }
    }
    Some(p)
}

/// The largest `config.yml` copied into the session's gh config dir.
const GH_CONFIG_MAX: u64 = 1 << 20;

/// Create `{tmp}/gh` (0700) with a copy of the developer's gh `config.yml`, never `hosts.yml`,
/// and return the `GH_CONFIG_DIR` assignment for the agent. `~/.config/gh` stays protected:
/// gh refuses to start when `hosts.yml` exists but is unreadable, while a missing one is fine.
/// The copy is best effort; a session never fails over it.
// @spec CLI-BASE-002
pub fn gh_config(home: &Path, env: &EnvSnapshot, tmp: &Path) -> (String, String) {
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = tmp.join("gh");
    let made = std::fs::DirBuilder::new().mode(0o700).create(&dir).is_ok();
    let src = match env.get("GH_CONFIG_DIR") {
        Some(d) if Path::new(d).is_absolute() => PathBuf::from(d),
        _ => home.join(".config/gh"),
    }
    .join("config.yml");
    let content = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&src)
        .ok()
        .filter(|f| {
            f.metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= GH_CONFIG_MAX)
        })
        .and_then(|f| {
            let mut buf = vec![];
            f.take(GH_CONFIG_MAX + 1).read_to_end(&mut buf).ok()?;
            (buf.len() as u64 <= GH_CONFIG_MAX).then_some(buf)
        });
    if made && let Some(c) = content {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("config.yml"))
            .and_then(|mut f| f.write_all(&c));
    }
    ("GH_CONFIG_DIR".into(), dir.to_string_lossy().into_owned())
}

/// Create `{tmp}/uv/tools` and `{tmp}/uv/bin` (0700) and return the `UV_TOOL_DIR` and
/// `UV_TOOL_BIN_DIR` assignments for the agent, overriding inherited values. The developer's
/// tool environments run outside the sandbox later, so they stay unwritable. Best effort.
// @spec CLI-BASE-003
/// Every per-session tool dir in `{tmp}` with its assignment for the agent: `gh`'s config dir,
/// uv's tool dirs, then zsh's temp-file prefix; and `{tmp}/cache` for the per-session caches
/// (`cache_env`). Owned arguments so the session can run it on a worker thread beside the
/// proxy and guard start (pre-spawn setup, CLI-PERF-002).
// @spec CLI-BASE-002, CLI-BASE-003, CLI-BASE-004, CLI-BASE-005
pub fn tool_dirs(home: PathBuf, env: EnvSnapshot, tmp: PathBuf) -> Vec<(String, String)> {
    use std::os::unix::fs::DirBuilderExt;
    let mut v = vec![gh_config(&home, &env, &tmp)];
    v.extend(uv_tool_dirs(&tmp));
    v.push(zsh_env(&tmp));
    let _ = std::fs::DirBuilder::new()
        .mode(0o700)
        .create(tmp.join("cache"));
    v
}

/// zsh names heredoc temp files from `TMPPREFIX` (default `/tmp/zsh`), not `TMPDIR`.
// @spec CLI-BASE-004
pub fn zsh_env(tmp: &Path) -> (String, String) {
    (
        "TMPPREFIX".into(),
        tmp.join("zsh").to_string_lossy().into_owned(),
    )
}

/// The cache variables to set for the agent: each cache whose real location no write grant
/// covers goes to `{tmp}/cache/<name>`, and `XDG_CACHE_HOME` too when no grant lies inside
/// `cache_home` (CLI LLD § Per-session caches).
// @spec CLI-BASE-005, CLI-BASE-006
pub fn cache_env(
    platform: Platform,
    home: &Path,
    cache_home: &Path,
    tmp: &Path,
    write: &[PathBuf],
) -> Vec<(String, String)> {
    let covered = |p: &Path| write.iter().any(|w| p.starts_with(w));
    let pip = match platform {
        Platform::MacOs => home.join("Library/Caches/pip"),
        Platform::Linux => cache_home.join("pip"),
    };
    let caches = [
        ("UV_CACHE_DIR", cache_home.join("uv"), "uv"),
        ("PIP_CACHE_DIR", pip, "pip"),
        ("npm_config_cache", home.join(".npm"), "npm"),
        ("YARN_GLOBAL_FOLDER", home.join(".yarn/berry"), "yarn-berry"),
    ];
    let dir = tmp.join("cache");
    let mut out: Vec<(String, String)> = caches
        .into_iter()
        .filter(|(_, real, _)| !covered(real))
        .map(|(k, _, sub)| (k.to_string(), dir.join(sub).to_string_lossy().into_owned()))
        .collect();
    if !write
        .iter()
        .any(|w| w.starts_with(cache_home) || cache_home.starts_with(w))
    {
        out.push((
            "XDG_CACHE_HOME".into(),
            dir.join("xdg").to_string_lossy().into_owned(),
        ));
    }
    out
}

pub fn uv_tool_dirs(tmp: &Path) -> Vec<(String, String)> {
    use std::os::unix::fs::DirBuilderExt;
    let uv = tmp.join("uv");
    let _ = std::fs::DirBuilder::new().mode(0o700).create(&uv);
    [("UV_TOOL_DIR", "tools"), ("UV_TOOL_BIN_DIR", "bin")]
        .into_iter()
        .map(|(k, sub)| {
            let d = uv.join(sub);
            let _ = std::fs::DirBuilder::new().mode(0o700).create(&d);
            (k.to_string(), d.to_string_lossy().into_owned())
        })
        .collect()
}

/// What the `claude-code` preset sets in the agent's environment, overriding inherited
/// values: Claude Code's temp dir (it ignores `TMPDIR` for `/tmp/claude-<uid>`, which isn't
/// writable and is shared with unsandboxed sessions) and its switch for telemetry, error
/// reporting and update checks.
// @spec CLI-PRE-008
pub fn claude_env(tmp: &Path) -> Vec<(String, String)> {
    vec![
        (
            "CLAUDE_CODE_TMPDIR".into(),
            tmp.to_string_lossy().into_owned(),
        ),
        (
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(),
            "1".into(),
        ),
    ]
}

fn rel_components(path: &str) -> Result<Vec<String>, String> {
    let rest = path
        .strip_prefix("~/")
        .ok_or_else(|| format!("seed path {path:?} is not under ~/"))?;
    plain_components(path, rest)
}

fn plain_components(path: &str, rest: &str) -> Result<Vec<String>, String> {
    let mut out = vec![];
    for c in Path::new(rest).components() {
        match c {
            Component::Normal(n) => out.push(n.to_string_lossy().into_owned()),
            _ => {
                return Err(format!(
                    "seed path {path:?} must be a plain path below its root"
                ));
            }
        }
    }
    if out.is_empty() {
        return Err(format!("seed path {path:?} names its root itself"));
    }
    Ok(out)
}

/// Where a seed path is created: the directory walked from, and the components below it.
/// `{cache_home}` and `{data_home}` under home are walked from home, so their missing parents
/// are created like any other; outside home they are walked from the XDG dir itself.
struct Placement {
    root: PathBuf,
    comps: Vec<String>,
}

fn place(path: &str, locs: &Locations) -> Result<Placement, String> {
    let xdg = [
        ("{cache_home}/", &locs.cache_home),
        ("{data_home}/", &locs.data_home),
    ];
    let Some((token, base)) = xdg.iter().find(|(t, _)| path.starts_with(t)) else {
        return Ok(Placement {
            root: locs.home.clone(),
            comps: rel_components(path)?,
        });
    };
    let below = plain_components(path, &path[token.len()..])?;
    match base.strip_prefix(&locs.home) {
        Ok(rel) => {
            // `Locations::resolve` normalizes, so `rel` holds only normal components.
            let mut comps: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            comps.extend(below);
            Ok(Placement {
                root: locs.home.clone(),
                comps,
            })
        }
        Err(_) => Ok(Placement {
            root: (*base).clone(),
            comps: below,
        }),
    }
}

/// Check a declared seed path: under home, `{cache_home}` or `{data_home}`, outside protected
/// and persistence paths and muzzle's own dirs.
// @spec CLI-SEED-002
pub fn validate(path: &str, locs: &Locations, platform: Platform) -> Result<PathBuf, String> {
    let pl = place(path, locs)?;
    let full = pl.comps.iter().fold(pl.root.clone(), |p, c| p.join(c));
    let home = &locs.home;
    let mut fenced: Vec<PathBuf> = sandbox_core::policy::builtin::protected_paths(platform)
        .into_iter()
        .chain(sandbox_core::policy::builtin::persistence_paths(platform))
        .map(|p| match p.strip_prefix("~/") {
            Some(r) => home.join(r),
            None => PathBuf::from(p),
        })
        .collect();
    fenced.extend([
        locs.config_dir.clone(),
        locs.state_dir.clone(),
        locs.cache_dir.clone(),
    ]);
    for f in &fenced {
        if full.starts_with(f) || f.starts_with(&full) {
            return Err(format!(
                "seed path {path:?} overlaps protected path {}",
                f.display()
            ));
        }
    }
    Ok(full)
}

fn cstr(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("bad path component {s:?}"))
}

fn open_dir_at(dir: &OwnedFd, name: &str) -> std::io::Result<OwnedFd> {
    let c = CString::new(name).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `dir` is a valid descriptor and `c` a NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by openat and is owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_home(home: &Path) -> Result<OwnedFd, String> {
    let c = CString::new(home.as_os_str().as_bytes()).map_err(|_| "bad home path".to_string())?;
    // SAFETY: NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "{}: {}",
            home.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: owned descriptor from open.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Walk `comps` from `home`, creating each missing directory 0700 with `mkdirat`, never
/// following symlinks. Returns the last directory's handle.
fn ensure_dirs(
    home: &Path,
    comps: &[String],
    created: &mut Vec<PathBuf>,
) -> Result<OwnedFd, String> {
    let mut fd = open_home(home)?;
    let mut path = home.to_path_buf();
    for c in comps {
        path.push(c);
        let name = cstr(c)?;
        // SAFETY: valid descriptor and name.
        let r = unsafe { libc::mkdirat(fd.as_raw_fd(), name.as_ptr(), 0o700) };
        if r == 0 {
            created.push(path.clone());
        } else {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                return Err(format!("{}: {e}", path.display()));
            }
        }
        fd = open_dir_at(&fd, c)
            .map_err(|e| format!("{}: {e} (symlinks are not followed)", path.display()))?;
    }
    Ok(fd)
}

/// Read `~/`-relative `source` without following symlinks; `None` if it doesn't exist.
fn read_source(home: &Path, source: &str) -> Result<Option<Vec<u8>>, String> {
    let comps = rel_components(source)?;
    let (file, dirs) = comps.split_last().ok_or("empty source")?;
    let mut fd = open_home(home)?;
    for d in dirs {
        fd = match open_dir_at(&fd, d) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(format!("{source}: {e}")),
        };
    }
    let name = cstr(file)?;
    // SAFETY: valid descriptor and name.
    let raw = unsafe {
        libc::openat(
            fd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(format!("{source}: {e} (symlinks are not followed)"));
    }
    // SAFETY: owned descriptor from openat.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    let m = f.metadata().map_err(|e| format!("{source}: {e}"))?;
    if !m.is_file() {
        return Err(format!("{source}: not a regular file"));
    }
    let mut buf = vec![];
    std::io::Read::read_to_end(&mut f, &mut buf).map_err(|e| format!("{source}: {e}"))?;
    Ok(Some(buf))
}

/// Create missing seed dirs (0700) and files (0600), exclusively, relative to directory handles,
/// never following symlinks and never modifying what exists. Returns what was created.
// @spec CLI-SEED-001
pub fn create(locs: &Locations, seeds: &Seeds, platform: Platform) -> Result<Vec<PathBuf>, String> {
    let home = locs.home.as_path();
    let mut created = vec![];
    for d in &seeds.dirs {
        validate(d, locs, platform)?;
        let pl = place(d, locs)?;
        // An XDG dir outside home that doesn't exist is left alone: grants on it are inert.
        if pl.root != locs.home && !pl.root.is_dir() {
            continue;
        }
        ensure_dirs(&pl.root, &pl.comps, &mut created)?;
    }
    for f in &seeds.files {
        let full = validate(&f.path, locs, platform)?;
        let pl = place(&f.path, locs)?;
        if pl.root != locs.home && !pl.root.is_dir() {
            continue;
        }
        let (name, parents) = pl.comps.split_last().ok_or("empty seed path")?;
        let dir = ensure_dirs(&pl.root, parents, &mut created)?;
        let cname = cstr(name)?;
        // Skip without reading the source when the file exists.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor, name and out-pointer.
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            continue;
        }
        let bytes = match &f.content {
            SeedContent::Bytes(b) => b.to_vec(),
            SeedContent::CopyOf { source, fallback } => {
                read_source(home, source)?.unwrap_or_else(|| fallback.to_vec())
            }
        };
        // SAFETY: valid descriptor and name.
        let raw = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                cname.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(format!("{}: {e}", full.display()));
        }
        // SAFETY: owned descriptor from openat.
        let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        std::io::Write::write_all(&mut file, &bytes)
            .map_err(|e| format!("{}: {e}", full.display()))?;
        created.push(full);
    }
    Ok(created)
}

/// POL's seeding hook: called with the presets applied by trusted sources, after the trust gate
/// and before canonicalization.
pub struct Seeder {
    pub home: PathBuf,
    pub platform: Platform,
    pub env: EnvSnapshot,
    pub created: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl ResolveHooks for Seeder {
    // @spec CLI-SEED-003
    fn seed(&mut self, applied_presets: &[String]) {
        for p in applied_presets {
            let seeds = seeds_for(p, self.platform, &self.env);
            let locs = Locations::resolve(&self.home, &self.env);
            match create(&locs, &seeds, self.platform) {
                Ok(c) => self.created.extend(c),
                Err(e) => self.errors.push(e),
            }
        }
    }
}
