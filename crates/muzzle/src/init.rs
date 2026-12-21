//! `muzzle init` (CLI-INIT).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sandbox_core::policy::persist::{PersistError, PolicyWriter, dir_id};
use sandbox_core::policy::trust::{ProjectFile, TrustStore};
use sandbox_core::policy::{
    CredentialEntry, EnvSnapshot, LayerKind, Locations, Platform, Source, builtin, parse_layer,
};

use crate::args::InitArgs;

/// What `init` sees of its surroundings.
pub struct InitEnv {
    pub project_root: PathBuf,
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub platform: Platform,
    /// The directories of `PATH`, in order.
    pub path_dirs: Vec<PathBuf>,
    pub env: EnvSnapshot,
    pub interactive: bool,
}

impl InitEnv {
    fn locations(&self) -> Locations {
        let xdg = Locations::resolve(&self.home, &self.env);
        Locations {
            home: self.home.clone(),
            config_dir: self.config_dir.clone(),
            state_dir: self.state_dir.clone(),
            cache_dir: self.cache_dir.clone(),
            cache_home: xdg.cache_home,
            data_home: xdg.data_home,
        }
    }
}

/// The developer's answers.
pub trait Prompter {
    /// Pick one of `options`; `None` cancels.
    fn choose(&mut self, question: &str, options: &[String]) -> Option<usize>;
    /// `question` has no `[y/N]`; the prompter adds it.
    fn confirm(&mut self, question: &str) -> bool;
    /// Print text before a question.
    fn show(&mut self, text: &str);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOutcome {
    pub code: i32,
    /// Everything printed.
    pub output: String,
    pub written: bool,
}

/// Agent commands and their presets, in detection order.
pub const AGENTS: &[(&str, &str)] = &[
    ("claude", "claude-code"),
    ("codex", "codex"),
    ("cursor-agent", "cursor-agent"),
];

/// Whether an executable named `name` is in one of `path_dirs`.
pub fn on_path(path_dirs: &[PathBuf], name: &str) -> bool {
    path_dirs.iter().any(|d| {
        std::fs::metadata(d.join(name))
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

/// The agent presets found on `PATH`, in `claude`, `codex`, `cursor-agent` order.
// @spec CLI-INIT-003
pub fn detect_agents(path_dirs: &[PathBuf]) -> Vec<&'static str> {
    AGENTS
        .iter()
        .filter(|(cmd, _)| on_path(path_dirs, cmd))
        .map(|(_, p)| *p)
        .collect()
}

/// Toolchain presets for the marker files in the project root.
// @spec CLI-INIT-004
pub fn detect_toolchains(project_root: &Path) -> Vec<&'static str> {
    let has = |f: &str| project_root.join(f).is_file();
    let names: Vec<String> = std::fs::read_dir(project_root)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let mut out = vec![];
    if has("Cargo.toml") {
        out.push("rust");
    }
    if has("package.json") {
        out.push("node");
    }
    if has("pyproject.toml")
        || has("uv.lock")
        || names
            .iter()
            .any(|n| n.starts_with("requirements") && n.ends_with(".txt"))
    {
        out.push("python");
    }
    if has("go.mod") {
        out.push("go");
    }
    if [
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ]
    .iter()
    .any(|f| has(f))
    {
        out.push("java");
    }
    out
}

/// A compiled-in preset's grants, one per line (`read ~/.x`, `write ~/.y`, `network host`).
pub fn preset_grants(name: &str) -> Vec<String> {
    let Some(src) = builtin::preset_source(name) else {
        return vec![];
    };
    let Ok(t) = src.parse::<toml::Table>() else {
        return vec![];
    };
    let list = |sec: &str, key: &str| -> Vec<String> {
        t.get(sec)
            .and_then(|s| s.get(key))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut g = vec![];
    g.extend(
        list("filesystem", "read")
            .into_iter()
            .map(|p| format!("read {p}")),
    );
    g.extend(
        list("filesystem", "write")
            .into_iter()
            .map(|p| format!("write {p}")),
    );
    g.extend(
        list("network", "allow")
            .into_iter()
            .map(|h| format!("network {h}")),
    );
    g
}

/// The paths a preset makes readable (read and write grants), expanded under `home`.
pub fn preset_readable(name: &str, home: &Path) -> Vec<PathBuf> {
    preset_grants(name)
        .iter()
        .filter_map(|g| g.strip_prefix("read ").or_else(|| g.strip_prefix("write ")))
        .map(|p| match p.strip_prefix("~/") {
            Some(r) => home.join(r),
            None => PathBuf::from(p),
        })
        .collect()
}

/// The credentials that would be active: catalog entries whose source variable is set, then
/// user-layer entries (which replace catalog entries by name).
pub fn active_credentials(
    loc: &Locations,
    platform: Platform,
    env: &EnvSnapshot,
) -> Vec<CredentialEntry> {
    let mut out: Vec<CredentialEntry> = builtin::base_layer(loc, platform, env, None)
        .map(|l| l.credentials.into_iter().map(|r| r.value).collect())
        .unwrap_or_default();
    let user = loc.config_dir.join("config.toml");
    if let Ok(bytes) = std::fs::read(&user) {
        let src = Source {
            provider: "user-file".into(),
            location: user.to_string_lossy().into_owned(),
        };
        if let Ok(l) = parse_layer(&bytes, LayerKind::User, src) {
            for c in l.credentials {
                out.retain(|e| e.name != c.value.name);
                out.push(c.value);
            }
        }
    }
    out
}

fn proposal(extends: &[&str]) -> String {
    let list = extends
        .iter()
        .map(|e| format!("\"{e}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "# muzzle policy for this project: see `muzzle policy explain`.\nversion = 1\nextends = [{list}]\n"
    )
}

// @spec CLI-INIT-001, CLI-INIT-002, CLI-INIT-003, CLI-INIT-005, CLI-INIT-006, CLI-INIT-007, CLI-INIT-008, CLI-INIT-009, CLI-INIT-010, CLI-INIT-011, CLI-INIT-012, CLI-INIT-013, CLI-INIT-014, CLI-INIT-015
pub fn run(args: &InitArgs, env: &InitEnv, prompter: &mut dyn Prompter) -> InitOutcome {
    let mut out = String::new();
    let fail = |out: String| InitOutcome {
        code: 1,
        output: out,
        written: false,
    };
    let root = &env.project_root;

    // 1. An existing file.
    let existing = match ProjectFile::load(root) {
        Ok(f) => f,
        Err(e) => return fail(format!("muzzle: {}\n", e.message)),
    };
    let store = match TrustStore::open(&env.state_dir) {
        Ok(s) => s,
        Err(e) => return fail(format!("muzzle: cannot open the trust store: {e}\n")),
    };
    if let Some(f) = &existing {
        if !args.force {
            return fail(format!(
                "muzzle: {} already exists; see what it allows with muzzle policy explain\n",
                f.path.display()
            ));
        }
        let trusted = store
            .get(root)
            .ok()
            .flatten()
            .is_some_and(|e| e.sha256 == f.sha256);
        if !trusted {
            return fail(format!(
                "muzzle: {} doesn't match its reviewed version; review it with muzzle policy trust, or delete it, before init --force\n",
                f.path.display()
            ));
        }
    }

    // 2. The agent preset.
    let agent: Option<String> = match &args.preset {
        Some(p) => Some(p.clone()),
        None => {
            let found = detect_agents(&env.path_dirs);
            match found.len() {
                0 => None,
                1 => Some(found[0].to_string()),
                _ if env.interactive => {
                    let opts: Vec<String> = found.iter().map(|s| s.to_string()).collect();
                    match prompter.choose("Which agent will you run in this project?", &opts) {
                        Some(i) if i < opts.len() => Some(opts[i].clone()),
                        _ => return fail("muzzle: init cancelled\n".into()),
                    }
                }
                _ => {
                    return fail(format!(
                        "muzzle: found several agents on PATH ({}); choose one with --preset <name>\n",
                        found.join(", ")
                    ));
                }
            }
        }
    };
    if let Some(a) = &agent
        && !builtin::PRESET_NAMES.contains(&a.as_str())
    {
        return fail(format!(
            "muzzle: unknown preset {a:?}; presets: {}\n",
            builtin::PRESET_NAMES.join(", ")
        ));
    }

    // 3. Toolchains.
    let toolchains = detect_toolchains(root);
    let mut extends: Vec<&str> = agent
        .as_deref()
        .map(builtin::hint_presets)
        .unwrap_or_default();
    for t in toolchains {
        if !extends.contains(&t) {
            extends.push(t);
        }
    }
    let content = proposal(&extends);

    // 4. Show.
    if let Some(f) = &existing {
        out.push_str("Current muzzle.toml:\n");
        out.push_str(&String::from_utf8_lossy(&f.bytes));
        out.push_str("\nReplacing it with:\n");
    } else {
        out.push_str(&format!(
            "Proposed {}:\n",
            root.join("muzzle.toml").display()
        ));
    }
    out.push_str(&content);
    out.push_str("\nEffective grants (in addition to the built-in base layer):\n");
    // Read grants of paths missing here (other Node managers' install dirs, macOS paths on
    // Linux) grant nothing now; count them instead of listing them.
    let mut absent = 0;
    for p in &extends {
        for g in preset_grants(p) {
            let missing = g
                .strip_prefix("read ~/")
                .is_some_and(|rest| !env.home.join(rest).exists());
            if missing {
                absent += 1;
            } else {
                out.push_str(&format!("  {p}: {g}\n"));
            }
        }
    }
    if absent > 0 {
        out.push_str(&format!(
            "  ({absent} more read grants for install locations not on this machine)\n"
        ));
    }
    let go = if args.yes {
        true
    } else if env.interactive {
        prompter.show(&out);
        out.clear();
        prompter.confirm("Write muzzle.toml?")
    } else {
        out.push_str("\nNot written: run muzzle init --yes to write it without asking.\n");
        return fail(out);
    };
    if !go {
        out.push_str("Not written.\n");
        return InitOutcome {
            code: 1,
            output: out,
            written: false,
        };
    }

    // 5. Write through POL's persist procedure, which records the trust entry.
    let project_id = match dir_id(root) {
        Ok(id) => id,
        Err(e) => return fail(format!("{out}muzzle: {}: {e}\n", root.display())),
    };
    let mut audit = |_e| {};
    let mut w = PolicyWriter {
        project_root: root.clone(),
        project_id,
        store: &store,
        preset_hint: None,
        audit: &mut audit,
    };
    if let Err(e) = w.write_new(&content) {
        let why = match e {
            PersistError::Refused(r) => {
                format!("the file changed since it was reviewed:\n{}", r.diff)
            }
            PersistError::Io(e) => e.to_string(),
            PersistError::ProjectMoved => "the project directory moved".into(),
        };
        return fail(format!("{out}muzzle: cannot write muzzle.toml: {why}\n"));
    }
    out.push_str(&format!("Wrote {}.\n", root.join("muzzle.toml").display()));
    // @spec CLI-INIT-010
    out.push_str(&format!(
        "Commit muzzle.toml: it is this project's shared policy and holds no secrets. Personal changes go in {}.\n",
        crate::cmds::tilde(&env.config_dir.join("config.toml"), &env.home)
    ));

    // 6. Credential walkthrough.
    let loc = env.locations();
    let creds = active_credentials(&loc, env.platform, &env.env);
    if creds.is_empty() {
        out.push_str("\nNo credentials will be active.\n");
    } else {
        out.push_str("\nCredentials that will be active (injected only for these hosts):\n");
        for c in &creds {
            let hosts = c
                .destinations
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("  {} → {hosts} (from {})\n", c.name, c.source));
        }
    }
    let is_claude = agent.as_deref() == Some("claude-code");
    if is_claude {
        let subscription = creds
            .iter()
            .any(|c| ["anthropic", "anthropic-auth", "claude-oauth"].contains(&c.name.as_str()));
        if !subscription {
            out.push_str(
                "\nClaude sign-in: your first `muzzle run -- claude` will offer to sign Claude in (or run muzzle setup now).\n",
            );
        }
        out.push_str(
            "\nClaude settings: inside muzzle, Claude uses its own copy, ~/.claude/.claude.json, made once from \
             ~/.claude.json. Delete the copy to make it again.\n",
        );
    }
    if env.env.get("ANTHROPIC_API_KEY").is_some() {
        out.push_str("\nANTHROPIC_API_KEY is set: it takes precedence and blocks subscription authentication.\n");
    }
    if env.platform == Platform::MacOs {
        for c in creds.iter().filter(|c| c.source.starts_with("env:")) {
            let var = c
                .source
                .trim_start_matches("env:")
                .split(',')
                .next()
                .unwrap_or("")
                .to_string();
            let var = if env.env.get(&var).is_some() {
                var
            } else {
                c.placeholder_env.first().cloned().unwrap_or(var)
            };
            out.push_str(&format!(
                "\nMove {} to the Keychain: muzzle secret set {}\n  then remove `export {var}=…` from your shell profile.\n",
                c.name, c.name
            ));
        }
    }

    // 7. Agent credential files.
    let readable: Vec<PathBuf> = extends
        .iter()
        .flat_map(|p| preset_readable(p, &env.home))
        .collect();
    let mut warner = sandbox_core::cred::warn::Warner::new(env.platform, Default::default());
    for w in warner.agent_credential_files(&env.home, &readable) {
        out.push_str(&format!("\n{}\n", w.text));
    }

    // 8. Python and shared memory.
    if extends.contains(&"python") {
        out.push_str(
            "\nPython: multiprocessing primitives need POSIX shared memory, which is off by default because every \
             same-user app shares it. Set `[ipc] posix_shm = true` in the user config to turn it on.\n",
        );
    }

    // 9. macOS trust for Keychain-only clients.
    if env.platform == Platform::MacOs
        && (on_path(&env.path_dirs, "gh") || on_path(&env.path_dirs, "go"))
    {
        out.push_str("\ngh or go found: they need muzzle's certificate. Your first run offers to install it (or run muzzle trust install now).\n");
    }

    // 10. Next step.
    let cmd = agent
        .as_deref()
        .and_then(|a| AGENTS.iter().find(|(_, p)| *p == a))
        .map_or("<agent>", |(c, _)| *c);
    out.push_str(&format!("\nNext: muzzle run -- {cmd}\n"));
    InitOutcome {
        code: 0,
        output: out,
        written: true,
    }
}
