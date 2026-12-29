//! Toolchains found from PATH (CLI LLD § Toolchains found from `PATH`): which roots open, which
//! are refused, the secret carve-outs, the limits, the scan cache and doctor's listing.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use muzzle_cli::toolchains::{self, Ctx, Limits, Roots};
use sandbox_core::policy::{EnvSnapshot, Platform};

struct T {
    _d: tempfile::TempDir,
    home: PathBuf,
    proj: PathBuf,
    cache: PathBuf,
}

fn t() -> T {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let home = base.join("home");
    let proj = home.join("code/app");
    std::fs::create_dir_all(&proj).unwrap();
    let cache = home.join(".cache/muzzle");
    std::fs::create_dir_all(&cache).unwrap();
    T {
        home,
        proj,
        cache,
        _d: d,
    }
}

impl T {
    fn h(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.h(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn file(&self, rel: &str) -> PathBuf {
        let p = self.h(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"x").unwrap();
        p
    }
    fn ctx(&self) -> Ctx {
        Ctx {
            home: self.home.clone(),
            data_home: self.h(".local/share"),
            cache_home: self.h(".cache"),
            project: self.proj.clone(),
            own: vec![
                self.h(".config/muzzle"),
                self.h(".local/state/muzzle"),
                self.cache.clone(),
            ],
            protected: [
                "~/.ssh",
                "~/.cargo/credentials.toml",
                "~/.docker/config.json",
            ]
            .iter()
            .map(|p| self.h(&p[2..]))
            .collect(),
            platform: Platform::MacOs,
        }
    }
    fn env(&self, path: &[&str], extra: &[(&str, &str)]) -> EnvSnapshot {
        let p: Vec<String> = path
            .iter()
            .map(|e| match e.strip_prefix("~/") {
                Some(r) => self.h(r).to_string_lossy().into_owned(),
                None => e.to_string(),
            })
            .collect();
        let mut pairs = vec![("PATH".to_string(), p.join(":"))];
        pairs.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        EnvSnapshot::from_pairs(pairs)
    }
    /// A fresh resolve (no cache), as doctor does.
    fn fresh(&self, path: &[&str]) -> Roots {
        toolchains::resolve(
            &self.ctx(),
            &self.env(path, &[]),
            None,
            &Limits::default(),
            SystemTime::now(),
        )
    }
    fn cached(&self, path: &[&str], now: SystemTime) -> Roots {
        toolchains::resolve(
            &self.ctx(),
            &self.env(path, &[]),
            Some(&self.cache.join("path-roots")),
            &Limits::default(),
            now,
        )
    }
    fn rel(&self, p: &Path) -> String {
        format!("~/{}", p.strip_prefix(&self.home).unwrap().display())
    }
    fn roots(&self, r: &Roots) -> Vec<String> {
        r.opened.iter().map(|o| self.rel(&o.root)).collect()
    }
    fn grants(&self, r: &Roots) -> Vec<String> {
        let mut g: Vec<String> = r.read_grants().iter().map(|p| self.rel(p)).collect();
        g.sort();
        g
    }
    fn skipped(&self, r: &Roots) -> Vec<(String, String)> {
        r.skipped
            .iter()
            .map(|s| (self.rel(&s.path), s.reason.clone()))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-001: which roots

// Each rule: a `bin` dir opens its parent, a `shims` dir opens its parent, any other dir opens
// itself, and each root names the PATH entry it came from.
// @spec CLI-TC-001
#[test]
fn tc_001_rules() {
    let t = t();
    t.file(".nvm/versions/node/v20.1.0/bin/node");
    t.file(".nvm/versions/node/v20.1.0/lib/node_modules/npm/index.js");
    t.file(".pyenv/shims/python");
    t.file(".pyenv/versions/3.12.1/bin/python3.12");
    t.file(".dotnet/tools/dotnet-ef");
    let r = t.fresh(&[
        "~/.nvm/versions/node/v20.1.0/bin",
        "~/.pyenv/shims",
        "~/.dotnet/tools",
    ]);
    assert_eq!(
        t.roots(&r),
        [
            "~/.nvm/versions/node/v20.1.0",
            "~/.pyenv",
            "~/.dotnet/tools"
        ]
    );
    assert_eq!(
        r.opened.iter().map(|o| t.rel(&o.from)).collect::<Vec<_>>(),
        [
            "~/.nvm/versions/node/v20.1.0/bin",
            "~/.pyenv/shims",
            "~/.dotnet/tools"
        ]
    );
    assert!(r.skipped.is_empty(), "{:?}", t.skipped(&r));
}

// SDKMAN's `current` link resolves to the exact version; the root is that version, not the
// whole candidates dir.
// @spec CLI-TC-001
#[test]
fn tc_001_symlinked_entry_resolves_first() {
    let t = t();
    t.file(".sdkman/candidates/java/21.0.2-tem/bin/java");
    t.file(".sdkman/candidates/java/21.0.2-tem/lib/modules");
    t.file(".sdkman/candidates/java/17.0.9-tem/bin/java");
    symlink(
        t.h(".sdkman/candidates/java/21.0.2-tem"),
        t.h(".sdkman/candidates/java/current"),
    )
    .unwrap();
    let r = t.fresh(&["~/.sdkman/candidates/java/current/bin"]);
    assert_eq!(t.roots(&r), ["~/.sdkman/candidates/java/21.0.2-tem"]);
    assert_eq!(t.grants(&r), ["~/.sdkman/candidates/java/21.0.2-tem"]);
}

// rustup: `~/.cargo/bin` holds proxies that run toolchains from `~/.rustup`, which opens too;
// `CARGO_HOME` and `RUSTUP_HOME` move both.
// @spec CLI-TC-001
#[test]
fn tc_001_rustup() {
    let t = t();
    t.file(".cargo/bin/cargo");
    t.file(".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc");
    t.file(".rustup/settings.toml");
    let r = t.fresh(&["~/.cargo/bin"]);
    assert_eq!(t.roots(&r), ["~/.cargo", "~/.rustup"]);

    t.file("tools/cargo/bin/cargo");
    t.file("tools/rustup/toolchains/x/bin/rustc");
    let ctx = t.ctx();
    let env = t.env(
        &["~/tools/cargo/bin"],
        &[
            ("CARGO_HOME", t.h("tools/cargo").to_str().unwrap()),
            ("RUSTUP_HOME", t.h("tools/rustup").to_str().unwrap()),
        ],
    );
    let r = toolchains::resolve(&ctx, &env, None, &Limits::default(), SystemTime::now());
    assert_eq!(t.roots(&r), ["~/tools/cargo", "~/tools/rustup"]);
    // Without a rustup home on disk, nothing extra opens.
    let t2 = self::t();
    t2.file(".cargo/bin/cargo");
    assert_eq!(t2.roots(&t2.fresh(&["~/.cargo/bin"])), ["~/.cargo"]);
}

// Executables linked into a PATH dir from elsewhere in home open their own roots: pipx and
// `uv tool` venvs behind `~/.local/bin`. `~/.local/bin` itself opens as itself, since its
// parent `~/.local` is too wide.
// @spec CLI-TC-001, CLI-TC-002
#[test]
fn tc_001_linked_executables() {
    let t = t();
    t.file(".local/share/uv/tools/ruff/bin/ruff");
    t.file(".local/share/uv/tools/ruff/lib/python3.12/site-packages/ruff/__init__.py");
    t.dir(".local/bin");
    symlink(
        t.h(".local/share/uv/tools/ruff/bin/ruff"),
        t.h(".local/bin/ruff"),
    )
    .unwrap();
    // A link to something outside home opens nothing extra.
    symlink("/usr/bin/true", t.h(".local/bin/sys")).unwrap();
    let r = t.fresh(&["~/.local/bin"]);
    assert_eq!(
        t.roots(&r),
        ["~/.local/bin", "~/.local/share/uv/tools/ruff"]
    );
    assert!(
        t.skipped(&r)
            .iter()
            .any(|(p, why)| p == "~/.local" && why.contains("wide")),
        "{:?}",
        t.skipped(&r)
    );
}

// At most `max_links` entries of a PATH dir are read for links.
// @spec CLI-TC-001
#[test]
fn tc_001_link_limit() {
    let t = t();
    t.dir(".local/bin");
    for n in ["a", "b", "c"] {
        t.file(&format!(".local/share/tools/{n}/bin/{n}"));
        symlink(
            t.h(&format!(".local/share/tools/{n}/bin/{n}")),
            t.h(&format!(".local/bin/{n}")),
        )
        .unwrap();
    }
    let limits = Limits {
        max_links: 2,
        ..Limits::default()
    };
    let r = toolchains::resolve(
        &t.ctx(),
        &t.env(&["~/.local/bin"], &[]),
        None,
        &limits,
        SystemTime::now(),
    );
    // ~/.local/bin plus the targets of the two entries read.
    assert_eq!(r.opened.len(), 3, "{:?}", t.roots(&r));
}

// Only absolute entries inside home count; relative, empty, missing and duplicate entries are
// ignored, and a root inside another root collapses into it.
// @spec CLI-TC-001
#[test]
fn tc_001_entries_ignored_and_merged() {
    let t = t();
    t.file(".volta/bin/node");
    t.file(".volta/tools/image/node/20.1.0/bin/node");
    let r = t.fresh(&[
        "/usr/bin",
        "",
        ".",
        "bin",
        "~/.volta/bin",
        "~/.volta/bin",
        "~/does-not-exist/bin",
        "~/.volta/tools/image/node/20.1.0/bin",
    ]);
    assert_eq!(t.roots(&r), ["~/.volta"]);
    assert!(r.skipped.is_empty(), "{:?}", t.skipped(&r));
    // A PATH without home entries opens nothing.
    assert!(t.fresh(&["/usr/bin", "/bin"]).opened.is_empty());
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-002: never wider

// A root that would be home, a plain folder in home, an XDG or Library parent, or an ancestor
// of the project or muzzle's dirs is refused, and the PATH entry itself opens instead.
// @spec CLI-TC-002
#[test]
fn tc_002_wide_roots_fall_back_to_the_entry() {
    let t = t();
    for d in [
        "bin",
        "work/bin",
        ".config/bin",
        ".local/share/bin",
        "Library/bin",
        "Library/Application Support/bin",
        "code/bin",
        ".cache/bin",
    ] {
        t.file(&format!("{d}/tool"));
    }
    let r = t.fresh(&[
        "~/bin",
        "~/work/bin",
        "~/.config/bin",
        "~/.local/share/bin",
        "~/Library/bin",
        "~/Library/Application Support/bin",
        "~/code/bin",
        "~/.cache/bin",
    ]);
    assert_eq!(
        t.roots(&r),
        [
            "~/bin",
            "~/work/bin",
            "~/.config/bin",
            "~/.local/share/bin",
            "~/Library/bin",
            "~/Library/Application Support/bin",
            "~/code/bin",
            "~/.cache/bin",
        ]
    );
    let refused: Vec<String> = t.skipped(&r).into_iter().map(|(p, _)| p).collect();
    assert_eq!(
        refused,
        [
            "~/",
            "~/work",
            "~/.config",
            "~/.local/share",
            "~/Library",
            "~/Library/Application Support",
            "~/code",
            "~/.cache",
        ]
    );
}

// An entry that is itself too wide, or is or lies inside a protected path, opens nothing.
// @spec CLI-TC-002
#[test]
fn tc_002_entries_that_open_nothing() {
    let t = t();
    t.file(".ssh/bin/x");
    t.file(".local/state/muzzle/bin/x");
    t.file("code/x");
    let r = t.fresh(&[
        "~/",
        "~/.ssh/bin",
        "~/.ssh",
        "~/.local/state/muzzle/bin",
        "~/code",
    ]);
    assert!(r.opened.is_empty(), "{:?}", t.roots(&r));
    let skipped = t.skipped(&r);
    assert!(skipped.iter().any(|(p, w)| p == "~/" && w.contains("wide")));
    assert!(
        skipped
            .iter()
            .any(|(p, w)| p == "~/.ssh/bin" && w.contains("protected"))
    );
    assert!(
        skipped
            .iter()
            .any(|(p, w)| p == "~/.ssh" && w.contains("protected"))
    );
    // muzzle's own state dir is protected: nothing below it opens.
    assert!(
        skipped
            .iter()
            .any(|(p, _)| p == "~/.local/state/muzzle/bin")
    );
    // ~/code holds the project.
    assert!(
        skipped
            .iter()
            .any(|(p, w)| p == "~/code" && w.contains("wide"))
    );
}

// macOS's Library dirs and Linux's XDG dirs are refused on either platform.
// @spec CLI-TC-002
#[test]
fn tc_002_library_caches() {
    let t = t();
    t.file("Library/Caches/bin/x");
    let r = t.fresh(&["~/Library/Caches/bin"]);
    assert_eq!(t.roots(&r), ["~/Library/Caches/bin"]);
    assert_eq!(t.skipped(&r)[0].0, "~/Library/Caches");
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-004 / 006: secrets carved out

// `~/.cargo` opens without `credentials.toml`: every sibling is granted, the secret is not.
// @spec CLI-TC-004
#[test]
fn tc_004_cargo_credentials_carved() {
    let t = t();
    t.file(".cargo/bin/cargo");
    t.file(".cargo/registry/index/x");
    t.file(".cargo/config.toml");
    t.file(".cargo/credentials.toml");
    t.file(".cargo/env");
    let r = t.fresh(&["~/.cargo/bin"]);
    assert_eq!(t.roots(&r), ["~/.cargo"]);
    assert_eq!(
        t.grants(&r),
        [
            "~/.cargo/bin",
            "~/.cargo/config.toml",
            "~/.cargo/env",
            "~/.cargo/registry"
        ]
    );
    assert_eq!(
        r.opened[0]
            .carved
            .iter()
            .map(|p| t.rel(p))
            .collect::<Vec<_>>(),
        ["~/.cargo/credentials.toml"]
    );
}

// A match one level down is carved along its path; one three levels down isn't scanned.
// @spec CLI-TC-004
#[test]
fn tc_004_two_levels_scanned() {
    let t = t();
    let v = ".nvm/versions/node/v20.1.0";
    t.file(&format!("{v}/bin/node"));
    t.file(&format!("{v}/include/node.h"));
    t.file(&format!("{v}/lib/.npmrc"));
    t.file(&format!("{v}/lib/libnode.a"));
    t.file(&format!("{v}/lib/node_modules/leaky/.env"));
    let r = t.fresh(&[&format!("~/{v}/bin")]);
    assert_eq!(
        t.grants(&r),
        [
            format!("~/{v}/bin"),
            format!("~/{v}/include"),
            format!("~/{v}/lib/libnode.a"),
            format!("~/{v}/lib/node_modules"),
        ]
    );
    assert_eq!(
        r.opened[0]
            .carved
            .iter()
            .map(|p| t.rel(p))
            .collect::<Vec<_>>(),
        [format!("~/{v}/lib/.npmrc")]
    );
    // Deep package trees are neither refused nor walked: 40 levels of node_modules open whole.
    let t = self::t();
    t.file(".deepnode/bin/node");
    let deep: String = (0..40).map(|i| format!("node_modules/p{i}/")).collect();
    t.file(&format!(".deepnode/lib/{deep}.env"));
    assert_eq!(t.grants(&t.fresh(&["~/.deepnode/bin"])), ["~/.deepnode"]);
}

// The denylist by name: what is carved and what isn't.
// @spec CLI-TC-004
#[test]
fn tc_004_denylist_names() {
    let t = t();
    let r0 = ".tool/1.0";
    let carved = [
        "credentials",
        "credentials.toml",
        "credentials.json",
        ".credentials.json",
        ".npmrc",
        ".yarnrc.yml",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "gradle.properties",
        ".env",
        ".env.local",
        "id_rsa",
        "id_ed25519",
        "id_ed25519.pub",
        "id_ecdsa",
        "id_dsa",
        ".m2/settings.xml",
        ".m2/settings-security.xml",
        "gh/hosts.yml",
    ];
    let kept = [
        "cacert.pem",
        "server.key",
        ".envrc",
        "environment",
        "conf/settings.xml",
        "conf/hosts.yml",
        "my_id_rsa",
    ];
    t.file(&format!("{r0}/bin/tool"));
    for f in carved.iter().chain(kept.iter()) {
        t.file(&format!("{r0}/{f}"));
    }
    let r = t.fresh(&[&format!("~/{r0}/bin")]);
    let mut got: Vec<String> = r.opened[0]
        .carved
        .iter()
        .map(|p| {
            p.strip_prefix(t.h(r0))
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    got.sort();
    let mut want: Vec<String> = carved.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(got, want);
    let grants: Vec<PathBuf> = r.read_grants();
    for k in kept {
        let p = t.h(&format!("{r0}/{k}"));
        assert!(
            grants.iter().any(|g| p.starts_with(g)),
            "{k} should stay readable: {:?}",
            t.grants(&r)
        );
    }
    for c in carved {
        let p = t.h(&format!("{r0}/{c}"));
        assert!(
            !grants.iter().any(|g| p.starts_with(g)),
            "{c} should be carved: {:?}",
            t.grants(&r)
        );
    }
}

// A protected path inside a root is carved like a denylisted name: `~/.docker` opens without
// `config.json`.
// @spec CLI-TC-004
#[test]
fn tc_004_protected_path_inside_root() {
    let t = t();
    t.file(".docker/bin/docker-compose");
    t.file(".docker/config.json");
    t.file(".docker/contexts/meta/x");
    let r = t.fresh(&["~/.docker/bin"]);
    assert_eq!(t.grants(&r), ["~/.docker/bin", "~/.docker/contexts"]);
}

// A denylisted directory is carved whole and not descended into.
// @spec CLI-TC-004
#[test]
fn tc_004_denylisted_directory() {
    let t = t();
    t.file(".tool/bin/tool");
    t.file(".tool/.env/inner/file");
    let r = t.fresh(&["~/.tool/bin"]);
    assert_eq!(t.grants(&r), ["~/.tool/bin"]);
    assert_eq!(
        r.opened[0]
            .carved
            .iter()
            .map(|p| t.rel(p))
            .collect::<Vec<_>>(),
        ["~/.tool/.env"]
    );
}

// The scan doesn't follow links: a link to a folder of secrets adds no carve-outs and isn't
// walked, but a link whose own name is on the denylist is carved.
// @spec CLI-TC-006
#[test]
fn tc_006_scan_does_not_follow_links() {
    let t = t();
    t.file(".tool/bin/tool");
    t.file("elsewhere/.env");
    t.file("elsewhere/credentials.toml");
    symlink(t.h("elsewhere"), t.h(".tool/linked")).unwrap();
    symlink(t.h("elsewhere/.env"), t.h(".tool/.npmrc")).unwrap();
    let r = t.fresh(&["~/.tool/bin"]);
    assert_eq!(
        r.opened[0]
            .carved
            .iter()
            .map(|p| t.rel(p))
            .collect::<Vec<_>>(),
        ["~/.tool/.npmrc"]
    );
    assert_eq!(t.grants(&r), ["~/.tool/bin", "~/.tool/linked"]);
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-005: limits

// @spec CLI-TC-005
#[test]
fn tc_005_carve_limit() {
    let t = t();
    t.file(".tool/bin/tool");
    for i in 0..5 {
        t.file(&format!(".tool/d{i}/x"));
    }
    t.file(".tool/d0/.env");
    let limits = Limits {
        max_carve_grants: 3,
        ..Limits::default()
    };
    let r = toolchains::resolve(
        &t.ctx(),
        &t.env(&["~/.tool/bin"], &[]),
        None,
        &limits,
        SystemTime::now(),
    );
    assert!(r.opened.is_empty(), "{:?}", t.roots(&r));
    assert!(
        t.skipped(&r)
            .iter()
            .any(|(p, w)| p == "~/.tool" && w.contains("carve")),
        "{:?}",
        t.skipped(&r)
    );
}

// @spec CLI-TC-005
#[test]
fn tc_005_entry_limit() {
    let t = t();
    t.file(".wide/bin/tool");
    for i in 0..10 {
        t.file(&format!(".wide/f{i}"));
    }
    // Entries below the top two levels don't count.
    t.file(".narrow/bin/tool");
    for i in 0..20 {
        t.file(&format!(".narrow/lib/pkg/f{i}"));
    }
    let limits = Limits {
        max_entries: 10,
        ..Limits::default()
    };
    let r = toolchains::resolve(
        &t.ctx(),
        &t.env(&["~/.wide/bin", "~/.narrow/bin"], &[]),
        None,
        &limits,
        SystemTime::now(),
    );
    assert_eq!(t.roots(&r), ["~/.narrow"]);
    let s = t.skipped(&r);
    assert!(
        s.iter()
            .any(|(p, w)| p == "~/.wide" && w.contains("entries")),
        "{s:?}"
    );
}

// At most `max_roots` roots, in PATH order; the rest are skipped and reported.
// @spec CLI-TC-005
#[test]
fn tc_005_root_limit() {
    let t = t();
    let mut path = vec![];
    for i in 0..4 {
        t.file(&format!(".t{i}/bin/x"));
        path.push(format!("~/.t{i}/bin"));
    }
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    let limits = Limits {
        max_roots: 2,
        ..Limits::default()
    };
    let r = toolchains::resolve(&t.ctx(), &t.env(&p, &[]), None, &limits, SystemTime::now());
    assert_eq!(t.roots(&r), ["~/.t0", "~/.t1"]);
    let s: Vec<String> = t.skipped(&r).into_iter().map(|(p, _)| p).collect();
    assert_eq!(s, ["~/.t2", "~/.t3"]);
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-007: the scan cache

// A secret dropped at a root's top level (`cargo login`) or directly inside one of its
// directories changes a covered mtime and is carved at the next start; one two levels deep is
// not seen until the cache expires, which proves the cache is used.
// @spec CLI-TC-007
#[test]
fn tc_007_cache_invalidation() {
    let t = t();
    let now = SystemTime::now();
    t.file(".cargo/bin/cargo");
    t.file(".cargo/registry/index/cache/x");
    let r = t.cached(&["~/.cargo/bin"], now);
    assert_eq!(t.grants(&r), ["~/.cargo"]);
    assert!(t.cache.join("path-roots").is_file());

    // The cached result is what's used: a planted record answers while its key matches...
    let file = t.cache.join("path-roots");
    let text = std::fs::read_to_string(&file).unwrap();
    let f: Vec<&str> = text.lines().next().unwrap().split('\t').collect();
    std::fs::write(
        &file,
        format!("{}\t{}\t{}\trefused\tplanted\t\n", f[0], f[1], f[2]),
    )
    .unwrap();
    let r = t.cached(&["~/.cargo/bin"], now);
    assert!(r.opened.is_empty());
    assert_eq!(
        t.skipped(&r),
        [("~/.cargo".to_string(), "planted".to_string())]
    );
    // ...and past 7 days the root is scanned afresh.
    let r = t.cached(&["~/.cargo/bin"], now + Duration::from_secs(7 * 86400 + 1));
    assert_eq!(t.grants(&r), ["~/.cargo"]);

    // Top level: `cargo login`.
    let t = self::t();
    t.file(".cargo/bin/cargo");
    t.file(".cargo/registry/x");
    assert_eq!(t.grants(&t.cached(&["~/.cargo/bin"], now)), ["~/.cargo"]);
    std::thread::sleep(Duration::from_millis(20));
    t.file(".cargo/credentials.toml");
    assert_eq!(
        t.grants(&t.cached(&["~/.cargo/bin"], now)),
        ["~/.cargo/bin", "~/.cargo/registry"]
    );

    // Directly inside a directory of the root.
    let t = self::t();
    t.file(".tool/bin/tool");
    t.file(".tool/lib/x");
    assert_eq!(t.grants(&t.cached(&["~/.tool/bin"], now)), ["~/.tool"]);
    std::thread::sleep(Duration::from_millis(20));
    t.file(".tool/lib/.npmrc");
    assert_eq!(
        t.grants(&t.cached(&["~/.tool/bin"], now)),
        ["~/.tool/bin", "~/.tool/lib/x"]
    );
}

// A root replaced by another directory (new inode) is rescanned; an unreadable or corrupt
// cache file is ignored, never trusted.
// @spec CLI-TC-007
#[test]
fn tc_007_cache_key_and_corruption() {
    let t = t();
    let now = SystemTime::now();
    t.file(".tool/bin/tool");
    assert_eq!(t.grants(&t.cached(&["~/.tool/bin"], now)), ["~/.tool"]);
    std::fs::rename(t.h(".tool"), t.h(".tool-old")).unwrap();
    t.file(".tool/bin/tool");
    t.file(".tool/.env");
    // Same mtimes can't be assumed equal across dirs, but the inode differs for sure.
    assert_eq!(t.grants(&t.cached(&["~/.tool/bin"], now)), ["~/.tool/bin"]);

    std::fs::write(t.cache.join("path-roots"), b"\xff\xfegarbage\n\t\t\n").unwrap();
    assert_eq!(t.grants(&t.cached(&["~/.tool/bin"], now)), ["~/.tool/bin"]);
}

// Doctor's fresh resolve reads no cache and writes none.
// @spec CLI-TC-007, CLI-DOC-008
#[test]
fn tc_007_fresh_resolve_writes_nothing() {
    let t = t();
    t.file(".tool/bin/tool");
    let _ = t.fresh(&["~/.tool/bin"]);
    assert!(!t.cache.join("path-roots").exists());
    // And ignores the cache: a planted refusal doesn't apply.
    let now = SystemTime::now();
    let _ = t.cached(&["~/.tool/bin"], now);
    let file = t.cache.join("path-roots");
    let text = std::fs::read_to_string(&file).unwrap();
    let f: Vec<&str> = text.lines().next().unwrap().split('\t').collect();
    std::fs::write(
        &file,
        format!("{}\t{}\t{}\trefused\tplanted\t\n", f[0], f[1], f[2]),
    )
    .unwrap();
    let before = std::fs::read(&file).unwrap();
    assert_eq!(t.grants(&t.fresh(&["~/.tool/bin"])), ["~/.tool"]);
    assert_eq!(std::fs::read(t.cache.join("path-roots")).unwrap(), before);
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-008: start-up cost

// With every scan cached, resolving 20 PATH entries into 10 roots takes at most 3 ms at the
// median of 50 runs (relaxed by MUZZLE_PERF_RELAX on CI runners).
// @spec CLI-TC-008
#[test]
fn tc_008_cached_resolve_is_fast() {
    let t = t();
    let mut path = vec![];
    for i in 0..10 {
        let v = format!(".mgr{i}/versions/1.0");
        t.file(&format!("{v}/bin/tool"));
        for j in 0..20 {
            t.file(&format!("{v}/lib/pkg{j}/index.js"));
        }
        path.push(format!("~/{v}/bin"));
        path.push(format!("~/.mgr{i}/versions/1.0/bin"));
    }
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    let now = SystemTime::now();
    let first = t.cached(&p, now);
    assert_eq!(first.opened.len(), 10);
    let mut times: Vec<Duration> = (0..50)
        .map(|_| {
            let s = std::time::Instant::now();
            let r = t.cached(&p, now);
            let e = s.elapsed();
            assert_eq!(r.opened.len(), 10);
            e
        })
        .collect();
    times.sort();
    let relax: u32 = std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let budget = Duration::from_millis(3) * relax;
    assert!(times[25] <= budget, "median {:?} > {budget:?}", times[25]);
}

// ---------------------------------------------------------------------------------------------
// CLI-DOC-008: doctor's listing

// @spec CLI-DOC-008
#[test]
fn doc_008_lists_roots_carve_outs_and_refusals() {
    let t = t();
    t.file(".cargo/bin/cargo");
    t.file(".cargo/credentials.toml");
    t.file("work/bin/x");
    t.file(".ssh/bin/x");
    let r = t.fresh(&["~/.cargo/bin", "~/work/bin", "~/.ssh/bin"]);
    let lines = toolchains::doctor_lines(&r, &t.home);
    let all = lines.join("\n");
    assert_eq!(lines[0], "toolchains opened from PATH: 2", "{all}");
    assert!(
        lines.contains(
            &"  ~/.cargo (from ~/.cargo/bin), without ~/.cargo/credentials.toml".to_string()
        ),
        "{all}"
    );
    assert!(
        lines.contains(&"  ~/work/bin (from ~/work/bin)".to_string()),
        "{all}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("  not opened: ~/work (from ~/work/bin): ")),
        "{all}"
    );
    assert!(
        lines.iter().any(
            |l| l.starts_with("  not opened: ~/.ssh/bin (from ~/.ssh/bin): ")
                && l.contains("protected")
        ),
        "{all}"
    );
    // Nothing on PATH under home.
    let none = toolchains::doctor_lines(&t.fresh(&["/usr/bin"]), &t.home);
    assert_eq!(none, ["toolchains opened from PATH: none"]);
}

// ---------------------------------------------------------------------------------------------
// CLI-TC-009: Docker's CLI plugins

// ~/.docker/cli-plugins opens read-only even when nothing on PATH points there; config.json and
// contexts beside it stay closed.
// @spec CLI-TC-009
#[test]
fn tc_009_docker_cli_plugins_opened() {
    let t = t();
    t.file(".docker/cli-plugins/docker-compose");
    t.file(".docker/cli-plugins/docker-buildx");
    t.file(".docker/config.json");
    t.file(".docker/contexts/tls/a/docker/key.pem");
    let r = t.fresh(&["/usr/bin"]);
    assert_eq!(t.grants(&r), ["~/.docker/cli-plugins"]);
    assert_eq!(t.roots(&r), ["~/.docker/cli-plugins"]);
}

// Absent, not a directory, or itself a link: nothing opens.
// @spec CLI-TC-009
#[test]
fn tc_009_docker_cli_plugins_absent_or_linked() {
    let t1 = t();
    assert!(t1.grants(&t1.fresh(&[])).is_empty(), "absent");
    let t2 = t();
    t2.file(".docker/cli-plugins");
    assert!(t2.grants(&t2.fresh(&[])).is_empty(), "a file");
    let t3 = t();
    t3.file(".plugins-real/docker-compose");
    std::fs::create_dir_all(t3.h(".docker")).unwrap();
    symlink(t3.h(".plugins-real"), t3.h(".docker/cli-plugins")).unwrap();
    assert!(t3.grants(&t3.fresh(&[])).is_empty(), "a link");
}

// Entries that link elsewhere inside home open their target's install root (rule 5); links
// out of home add nothing.
// @spec CLI-TC-009
#[test]
fn tc_009_docker_cli_plugins_linked_entries() {
    let t = t();
    t.file(".tools/compose/bin/docker-compose");
    t.file(".tools/compose/lib/x");
    t.dir(".docker/cli-plugins");
    symlink(
        t.h(".tools/compose/bin/docker-compose"),
        t.h(".docker/cli-plugins/docker-compose"),
    )
    .unwrap();
    symlink("/usr/bin/true", t.h(".docker/cli-plugins/docker-true")).unwrap();
    let r = t.fresh(&[]);
    assert_eq!(t.grants(&r), ["~/.docker/cli-plugins", "~/.tools/compose"]);
}

// With ~/.docker/bin on PATH (Docker Desktop), ~/.docker is already split around config.json;
// the plugin dir is granted once.
// @spec CLI-TC-009
#[test]
fn tc_009_docker_cli_plugins_with_docker_bin_on_path() {
    let t = t();
    t.file(".docker/bin/docker");
    t.file(".docker/cli-plugins/docker-compose");
    t.file(".docker/config.json");
    let r = t.fresh(&["~/.docker/bin"]);
    assert_eq!(t.grants(&r), ["~/.docker/bin", "~/.docker/cli-plugins"]);
}

// A secret name inside the plugin dir is carved out like any root's (CLI-TC-004).
// @spec CLI-TC-009
#[test]
fn tc_009_docker_cli_plugins_carved() {
    let t = t();
    t.file(".docker/cli-plugins/docker-compose");
    t.file(".docker/cli-plugins/.env");
    let r = t.fresh(&[]);
    assert_eq!(t.grants(&r), ["~/.docker/cli-plugins/docker-compose"]);
}

// With Docker Desktop's ~/.docker/bin on PATH, ~/.docker opens as a root; the built-in
// protected paths carve out config.json, every context's TLS keys and .token_seed, while bin,
// cli-plugins and the context metadata stay readable.
// @spec CLI-TC-004, POL-PROT-001
#[test]
fn tc_004_docker_root_carves_tls_keys_and_token_seed() {
    let t = t();
    t.file(".docker/bin/docker");
    t.file(".docker/cli-plugins/docker-compose");
    t.file(".docker/config.json");
    t.file(".docker/.token_seed");
    t.file(".docker/contexts/meta/abc/meta.json");
    t.file(".docker/contexts/tls/abc/docker/key.pem");
    let mut ctx = t.ctx();
    ctx.protected = sandbox_core::policy::builtin::protected_paths(Platform::MacOs)
        .iter()
        .map(|p| t.h(p.strip_prefix("~/").unwrap_or(p)))
        .collect();
    let r = toolchains::resolve(
        &ctx,
        &t.env(&["~/.docker/bin"], &[]),
        None,
        &Limits::default(),
        SystemTime::now(),
    );
    let grants = t.grants(&r);
    assert_eq!(
        grants,
        [
            "~/.docker/bin",
            "~/.docker/cli-plugins",
            "~/.docker/contexts/meta"
        ]
    );
    for secret in [
        ".docker/contexts/tls/abc/docker/key.pem",
        ".docker/.token_seed",
        ".docker/config.json",
    ] {
        let p = t.h(secret);
        assert!(
            !r.read_grants().iter().any(|g| p.starts_with(g)),
            "{secret} is readable: {grants:?}"
        );
    }
}
