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
/// Docker's, uv's tool dirs, then zsh's temp-file prefix; and `{tmp}/cache` for the per-session caches
/// (`cache_env`). Owned arguments so the session can run it on a worker thread beside the
/// proxy and guard start (pre-spawn setup, CLI-PERF-002).
// @spec CLI-BASE-002, CLI-BASE-003, CLI-BASE-004, CLI-BASE-005, CLI-BASE-013
pub fn tool_dirs(home: PathBuf, env: EnvSnapshot, tmp: PathBuf) -> ToolDirs {
    use std::os::unix::fs::DirBuilderExt;
    let mut v = vec![gh_config(&home, &env, &tmp)];
    let (docker, notice) = docker_config(&home, &env, &tmp);
    v.push(docker);
    v.extend(uv_tool_dirs(&tmp));
    v.push(zsh_env(&tmp));
    let _ = std::fs::DirBuilder::new()
        .mode(0o700)
        .create(tmp.join("cache"));
    ToolDirs {
        env: v,
        notices: notice.into_iter().collect(),
    }
}

/// The per-session tool dirs' assignments for the agent, and the session-end notices staging
/// them produced (CLI-BASE-016).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolDirs {
    pub env: Vec<(String, String)>,
    pub notices: Vec<String>,
}

/// The largest Docker `config.json` staged into a session.
const DOCKER_CONFIG_MAX: u64 = 1 << 20;
/// The largest context `meta.json` staged into a session.
const DOCKER_META_MAX: u64 = 64 << 10;
/// The most contexts staged into a session.
const DOCKER_CONTEXTS_MAX: usize = 64;

/// A config file read the way every stager reads one: never through a link, capped.
enum Source {
    /// Absent, a link, or not a regular file: skipped quietly.
    Skipped,
    TooLarge,
    Read(Vec<u8>),
}

fn read_source_file(p: &Path, max: u64) -> Source {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_file() => {}
        _ => return Source::Skipped,
    }
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
    else {
        return Source::Skipped;
    };
    match f.metadata() {
        Ok(m) if !m.is_file() => return Source::Skipped,
        Ok(m) if m.len() > max => return Source::TooLarge,
        Err(_) => return Source::Skipped,
        _ => {}
    }
    let mut buf = vec![];
    if f.take(max + 1).read_to_end(&mut buf).is_err() {
        return Source::Skipped;
    }
    if buf.len() as u64 > max {
        return Source::TooLarge;
    }
    Source::Read(buf)
}

fn write_new_private(p: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)
        .and_then(|mut f| f.write_all(bytes));
}

/// The keys of Docker's `config.json` a session keeps, each with its expected type (CLI LLD
/// § Docker CLI config). Everything else, credentials included, is dropped.
fn docker_key_kept(k: &str, v: &serde_json::Value) -> bool {
    let strings = |o: &serde_json::Value| {
        o.as_object()
            .is_some_and(|m| m.values().all(serde_json::Value::is_string))
    };
    match k {
        "currentContext" | "detachKeys" | "experimental" => v.is_string(),
        "features" | "aliases" => strings(v),
        "cliPluginsExtraDirs" => v
            .as_array()
            .is_some_and(|a| a.iter().all(serde_json::Value::is_string)),
        _ => k.ends_with("Format") && v.is_string(),
    }
}

/// Whether a Docker endpoint URL carries a password in its userinfo.
fn host_has_password(host: &str) -> bool {
    let rest = host.split_once("://").map_or(host, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or("");
    authority
        .rsplit_once('@')
        .is_some_and(|(userinfo, _)| userinfo.contains(':'))
}

/// A context's metadata rebuilt from its allowlist, or `None` to skip it (CLI-BASE-017).
fn docker_context(meta: &serde_json::Value) -> Option<serde_json::Value> {
    use serde_json::{Map, Value};
    let name = meta.get("Name")?.as_str()?;
    let mut out = Map::new();
    out.insert("Name".into(), Value::String(name.into()));
    if let Some(d) = meta
        .pointer("/Metadata/Description")
        .filter(|d| d.is_string())
    {
        let mut m = Map::new();
        m.insert("Description".into(), d.clone());
        out.insert("Metadata".into(), Value::Object(m));
    }
    let mut ep = Map::new();
    if let Some(h) = meta
        .pointer("/Endpoints/docker/Host")
        .and_then(Value::as_str)
    {
        if host_has_password(h) {
            return None;
        }
        ep.insert("Host".into(), Value::String(h.into()));
    }
    if let Some(t) = meta
        .pointer("/Endpoints/docker/SkipTLSVerify")
        .filter(|t| t.is_boolean())
    {
        ep.insert("SkipTLSVerify".into(), t.clone());
    }
    if !ep.is_empty() {
        let mut e = Map::new();
        e.insert("docker".into(), Value::Object(ep));
        out.insert("Endpoints".into(), Value::Object(e));
    }
    Some(Value::Object(out))
}

/// Stage each context's metadata (the first 64 directories in byte order), never `tls`, and
/// return the staged context names (CLI-BASE-017, CLI-BASE-018).
fn docker_contexts(src: &Path, dst: &Path) -> Vec<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::DirBuilderExt;
    let meta = src.join("contexts/meta");
    let Ok(rd) = std::fs::read_dir(&meta) else {
        return vec![];
    };
    let mut dirs: Vec<std::ffi::OsString> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name())
        .collect();
    dirs.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    dirs.truncate(DOCKER_CONTEXTS_MAX);
    let mut names = vec![];
    let out = dst.join("contexts/meta");
    for id in dirs {
        let Source::Read(b) = read_source_file(&meta.join(&id).join("meta.json"), DOCKER_META_MAX)
        else {
            continue;
        };
        let Some(ctx) = serde_json::from_slice::<serde_json::Value>(&b)
            .ok()
            .filter(serde_json::Value::is_object)
            .as_ref()
            .and_then(docker_context)
        else {
            continue;
        };
        let d = out.join(&id);
        if std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&d)
            .is_err()
        {
            continue;
        }
        let Ok(bytes) = serde_json::to_vec(&ctx) else {
            continue;
        };
        write_new_private(&d.join("meta.json"), &bytes);
        if let Some(n) = ctx["Name"].as_str() {
            names.push(n.to_string());
        }
    }
    names
}

/// Stage `{tmp}/docker` from the developer's Docker config dir and return the `DOCKER_CONFIG`
/// assignment, with a session-end notice when the source `config.json` was unusable.
/// `config.json` is rebuilt from an allowlist, context metadata likewise, and `contexts/tls`
/// is never touched. Best effort; a session never fails over it.
// @spec CLI-BASE-013, CLI-BASE-014, CLI-BASE-015, CLI-BASE-016, CLI-BASE-017, CLI-BASE-018, CLI-BASE-019, CRED-CFG-001, CRED-CFG-002
pub fn docker_config(
    home: &Path,
    env: &EnvSnapshot,
    tmp: &Path,
) -> ((String, String), Option<String>) {
    use serde_json::{Map, Value};
    use std::os::unix::fs::DirBuilderExt;
    let dir = tmp.join("docker");
    let var = (
        "DOCKER_CONFIG".to_string(),
        dir.to_string_lossy().into_owned(),
    );
    let src = match env.get("DOCKER_CONFIG") {
        Some(d) if Path::new(d).is_absolute() => PathBuf::from(d),
        _ => home.join(".docker"),
    };
    if std::fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
        return (var, None);
    }
    let file = src.join("config.json");
    let mut notice = None;
    let mut kept = Map::new();
    let unusable = match read_source_file(&file, DOCKER_CONFIG_MAX) {
        Source::Skipped => false,
        Source::TooLarge => true,
        Source::Read(b) => match serde_json::from_slice::<Value>(&b) {
            Ok(Value::Object(o)) => {
                kept = o
                    .into_iter()
                    .filter(|(k, v)| docker_key_kept(k, v))
                    .collect();
                false
            }
            _ => true,
        },
    };
    if unusable {
        let shown = match file.strip_prefix(home) {
            Ok(r) => format!("~/{}", r.display()),
            Err(_) => file.display().to_string(),
        };
        notice = Some(format!(
            "docker ran without your {shown}: muzzle couldn't read it as a JSON object of at most 1 MiB"
        ));
    }
    let mut plugins = match kept.remove("cliPluginsExtraDirs") {
        Some(Value::Array(a)) => a,
        _ => vec![],
    };
    plugins.push(Value::String(
        src.join("cli-plugins").to_string_lossy().into_owned(),
    ));
    kept.insert("cliPluginsExtraDirs".into(), Value::Array(plugins));
    let names = docker_contexts(&src, &dir);
    if let Some(cur) = kept.get("currentContext").and_then(Value::as_str)
        && cur != "default"
        && !names.iter().any(|n| n == cur)
    {
        kept.remove("currentContext");
    }
    if let Ok(bytes) = serde_json::to_vec(&Value::Object(kept)) {
        write_new_private(&dir.join("config.json"), &bytes);
    }
    (var, notice)
}

/// Whether `a` and `b` are on the same device (`st_dev`), so pnpm 10 can hard-link between
/// them (CLI-BASE-020). Unknown counts as the same.
pub fn same_device(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev(),
        _ => true,
    }
}

/// The inherited store-dir variables to remove when the pnpm store is redirected
/// (CLI-BASE-020): every case variant of `npm_config_store_dir` and `pnpm_config_store_dir`
/// that `caches` doesn't set.
// @spec CLI-BASE-020
pub fn store_dir_strip(caches: &[(String, String)], env: &EnvSnapshot) -> Vec<std::ffi::OsString> {
    if !caches.iter().any(|(k, _)| k == "PNPM_HOME") {
        return vec![];
    }
    env.0
        .keys()
        .filter(|k| {
            k.to_str().is_some_and(|n| {
                let l = n.to_ascii_lowercase();
                (l == "npm_config_store_dir" || l == "pnpm_config_store_dir")
                    && !caches.iter().any(|(c, _)| c == n)
            })
        })
        .cloned()
        .collect()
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
/// covers goes to the session, and `XDG_CACHE_HOME` too when no grant lies inside
/// `cache_home` (CLI LLD § Per-session caches). `MAVEN_OPTS` is appended to, never replaced.
// @spec CLI-BASE-005, CLI-BASE-006, CLI-BASE-007, CLI-BASE-020, CLI-BASE-021
#[allow(clippy::too_many_arguments)]
pub fn cache_env(
    platform: Platform,
    home: &Path,
    cache_home: &Path,
    data_home: &Path,
    tmp: &Path,
    write: &[PathBuf],
    env: &EnvSnapshot,
    same_device: bool,
) -> Vec<(String, String)> {
    let covered = |p: &Path| write.iter().any(|w| p.starts_with(w));
    let mac = platform == Platform::MacOs;
    let lib_cache = |name: &str| home.join("Library/Caches").join(name);
    let abs = |k: &str| env.get(k).map(PathBuf::from).filter(|p| p.is_absolute());
    let dir = tmp.join("cache");
    let s = |p: PathBuf| p.to_string_lossy().into_owned();
    let mut out: Vec<(String, String)> = vec![];
    let mut add = |real: PathBuf, vars: Vec<(&str, String)>| {
        if !covered(&real) {
            out.extend(vars.into_iter().map(|(k, v)| (k.to_string(), v)));
        }
    };
    let pip = if mac {
        lib_cache("pip")
    } else {
        cache_home.join("pip")
    };
    add(
        cache_home.join("uv"),
        vec![("UV_CACHE_DIR", s(dir.join("uv")))],
    );
    add(pip, vec![("PIP_CACHE_DIR", s(dir.join("pip")))]);
    add(
        home.join(".npm"),
        vec![("npm_config_cache", s(dir.join("npm")))],
    );
    add(
        home.join(".yarn/berry"),
        vec![("YARN_GLOBAL_FOLDER", s(dir.join("yarn-berry")))],
    );
    if mac {
        add(
            lib_cache("Yarn"),
            vec![("YARN_CACHE_FOLDER", s(dir.join("yarn")))],
        );
    }
    // pnpm 10 reads npm_config_*, which npm warns about, so the store moves with pnpm's home;
    // npm_config_store_dir only where pnpm 10 can't link into {tmp} (CLI-BASE-020, -021).
    // @spec CLI-BASE-020, CLI-BASE-021
    let pnpm = abs("PNPM_HOME")
        .map(|h| h.join("store"))
        .unwrap_or_else(|| {
            if mac {
                home.join("Library/pnpm/store")
            } else {
                data_home.join("pnpm/store")
            }
        });
    let store = s(dir.join("pnpm/store"));
    let mut pnpm_vars = vec![
        ("PNPM_HOME", s(dir.join("pnpm"))),
        ("pnpm_config_store_dir", store.clone()),
    ];
    if !same_device {
        pnpm_vars.push(("npm_config_store_dir", store));
    }
    add(pnpm, pnpm_vars);
    add(
        home.join(".bun/install/cache"),
        vec![("BUN_INSTALL_CACHE_DIR", s(dir.join("bun")))],
    );
    let deno = if mac {
        lib_cache("deno")
    } else {
        cache_home.join("deno")
    };
    add(deno, vec![("DENO_DIR", s(dir.join("deno")))]);
    let gopath = env
        .get("GOPATH")
        .and_then(|v| {
            v.to_str()
                .and_then(|v| v.split(':').next())
                .map(PathBuf::from)
        })
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("go"));
    let modcache = abs("GOMODCACHE").unwrap_or_else(|| gopath.join("pkg/mod"));
    add(
        modcache,
        vec![
            ("GOPATH", s(tmp.join("go"))),
            ("GOMODCACHE", s(tmp.join("go/pkg/mod"))),
        ],
    );
    let gocache = if mac {
        lib_cache("go-build")
    } else {
        cache_home.join("go-build")
    };
    add(
        abs("GOCACHE").unwrap_or(gocache),
        vec![("GOCACHE", s(dir.join("go-build")))],
    );
    let gradle = abs("GRADLE_USER_HOME").unwrap_or_else(|| home.join(".gradle"));
    add(
        gradle.join("caches"),
        vec![("GRADLE_USER_HOME", s(dir.join("gradle")))],
    );
    let m2 = abs("MAVEN_USER_HOME").unwrap_or_else(|| home.join(".m2"));
    let repo_opt = format!("-Dmaven.repo.local={}", s(dir.join("m2/repository")));
    let opts = match env.get("MAVEN_OPTS").and_then(|v| v.to_str()) {
        Some(o) if !o.trim().is_empty() => format!("{o} {repo_opt}"),
        _ => repo_opt,
    };
    // The wrapper's home and the repository are granted separately: the java preset grants
    // only the repository, and ./mvnw writes `wrapper` (CLI-BASE-012).
    // @spec CLI-BASE-012
    add(
        m2.join("wrapper"),
        vec![("MAVEN_USER_HOME", s(dir.join("m2")))],
    );
    add(m2.join("repository"), vec![("MAVEN_OPTS", opts)]);
    add(
        cargo_real(home, env).join("registry"),
        vec![("CARGO_HOME", s(dir.join("cargo")))],
    );
    if !write
        .iter()
        .any(|w| w.starts_with(cache_home) || cache_home.starts_with(w))
    {
        out.push(("XDG_CACHE_HOME".into(), s(dir.join("xdg"))));
    }
    out
}

/// The developer's Cargo home: the inherited absolute `CARGO_HOME`, else `~/.cargo`.
pub fn cargo_real(home: &Path, env: &EnvSnapshot) -> PathBuf {
    env.get("CARGO_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".cargo"))
}

/// The largest Cargo config copied into a session's Cargo home.
const CARGO_CONFIG_MAX: u64 = 1 << 20;

/// Create the session's Cargo home (0700) with a copy of the developer's `config.toml` (else
/// `config`), unless it carries a registry token or credential provider, or doesn't parse:
/// then nothing is copied and the returned notice says so. Credentials are never copied.
/// Links and oversized files are skipped quietly. Best effort.
// @spec CLI-BASE-008
pub fn cargo_home(home: &Path, real: &Path, session: &Path) -> Option<String> {
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let made = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(session)
        .is_ok();
    let name = ["config.toml", "config"]
        .into_iter()
        .find(|n| std::fs::symlink_metadata(real.join(n)).is_ok())?;
    let src = real.join(name);
    let content = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&src)
        .ok()
        .filter(|f| {
            f.metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= CARGO_CONFIG_MAX)
        })
        .and_then(|f| {
            let mut buf = vec![];
            f.take(CARGO_CONFIG_MAX + 1).read_to_end(&mut buf).ok()?;
            (buf.len() as u64 <= CARGO_CONFIG_MAX).then_some(buf)
        })?;
    let clean = std::str::from_utf8(&content)
        .ok()
        .and_then(|t| t.parse::<toml::Table>().ok())
        .is_some_and(|t| !has_secret_key(&toml::Value::Table(t)));
    if !clean {
        let shown = match src.strip_prefix(home) {
            Ok(r) => format!("~/{}", r.display()),
            Err(_) => src.display().to_string(),
        };
        return Some(format!(
            "cargo ran without your {shown}: it holds a registry token"
        ));
    }
    if made {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(session.join(name))
            .and_then(|mut f| f.write_all(&content));
    }
    None
}

fn has_secret_key(v: &toml::Value) -> bool {
    match v {
        toml::Value::Table(t) => t
            .iter()
            .any(|(k, v)| k == "token" || k == "credential-provider" || has_secret_key(v)),
        toml::Value::Array(a) => a.iter().any(has_secret_key),
        _ => false,
    }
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

/// The JVM's and Maven's environment: the proxy as system properties (the JVM ignores
/// `HTTPS_PROXY`), the session temp dir (the JVM ignores `TMPDIR`, and its default can be
/// sealed), on macOS IPv4 sockets (seatbelt can't allow the IPv4-mapped loopback that
/// dual-stack sockets use), and
/// Maven's settings file. Inherited values go last, so the developer's own settings win. The
/// token is never in these values: the JVM prints `JAVA_TOOL_OPTIONS` on start.
// @spec CLI-BASE-009, CLI-BASE-010
pub fn java_env(
    platform: Platform,
    tmp: &Path,
    port: u16,
    env: &EnvSnapshot,
) -> Vec<(String, String)> {
    let join = |ours: String, var: &str| match env.get(var).and_then(|v| v.to_str()) {
        Some(v) if !v.trim().is_empty() => format!("{ours} {v}"),
        _ => ours,
    };
    let mut jto = format!(
        "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port} \
         -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={port}"
    );
    jto.push_str(&format!(" -Djava.io.tmpdir={}", tmp.display()));
    if platform == Platform::MacOs {
        jto.push_str(" -Djava.net.preferIPv4Stack=true");
    }
    vec![
        ("JAVA_TOOL_OPTIONS".into(), join(jto, "JAVA_TOOL_OPTIONS")),
        (
            "MAVEN_ARGS".into(),
            join(
                format!("-s {}", tmp.join("maven/settings.xml").display()),
                "MAVEN_ARGS",
            ),
        ),
    ]
}

/// Write `contents` to `path` with mode 0600, replacing any file there.
fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(contents.as_bytes())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Maven's settings file with the session proxy and its credentials; returns its path.
// @spec CLI-BASE-010
pub fn maven_settings(tmp: &Path, port: u16, token: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = tmp.join("maven");
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let pw = xml_escape(token);
    let proxy = |proto: &str| {
        format!(
            "    <proxy>\n      <id>muzzle-{proto}</id>\n      <active>true</active>\n      \
             <protocol>{proto}</protocol>\n      <host>127.0.0.1</host>\n      \
             <port>{port}</port>\n      <username>muzzle</username>\n      \
             <password>{pw}</password>\n    </proxy>\n"
        )
    };
    let path = dir.join("settings.xml");
    write_private(
        &path,
        &format!(
            "<settings>\n  <proxies>\n{}{}  </proxies>\n</settings>\n",
            proxy("http"),
            proxy("https")
        ),
    )?;
    Ok(path)
}

/// Gradle's properties in the session's Gradle home: the proxy and its credentials, with Basic
/// allowed for HTTPS tunnels (the JDK disables it by default).
// @spec CLI-BASE-011
pub fn gradle_properties(gradle_home: &Path, port: u16, token: &str) -> std::io::Result<()> {
    let pw = token.replace('\\', "\\\\");
    let mut out = String::new();
    for proto in ["http", "https"] {
        out.push_str(&format!(
            "systemProp.{proto}.proxyHost=127.0.0.1\nsystemProp.{proto}.proxyPort={port}\n\
             systemProp.{proto}.proxyUser=muzzle\nsystemProp.{proto}.proxyPassword={pw}\n"
        ));
    }
    out.push_str("systemProp.jdk.http.auth.tunneling.disabledSchemes=\n");
    write_private(&gradle_home.join("gradle.properties"), &out)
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
