//! The built-in base layer, compiled-in presets and the credential catalog (POL-PROV, POL-PROT).
//!
//! Content owned by other segments is not built here: the platform base grants are applied by the
//! sandboxes (LNX-FS-004, MAC), and the built-in gate rules by GATE (GATE-BI-001).

use std::path::Path;

use super::parse::parse_layer;
use super::{
    EnvSnapshot, LayerKind, LoadContext, Locations, Platform, PolicyError, PolicyLayer,
    PolicyProvider, Provenance, Rule, Source, TrustClass,
};

/// Names of every compiled-in preset.
pub const PRESET_NAMES: &[&str] = &[
    "claude-code",
    "codex",
    "cursor-agent",
    "rust",
    "node",
    "python",
    "go",
    "java",
    "registries",
];

/// The agent presets: a hint naming one also applies `registries` (POL-PROV-005).
pub const AGENT_PRESETS: &[&str] = &["claude-code", "codex", "cursor-agent"];

/// The presets a preset hint applies, in order (POL-PROV-005, POL-PERSIST-006, CLI-INIT-004).
pub fn hint_presets(hint: &str) -> Vec<&str> {
    if AGENT_PRESETS.contains(&hint) {
        vec![hint, "registries"]
    } else {
        vec![hint]
    }
}

// The Node install trees (CLI LLD, CLI-PRE-007) are spelled out in both agent presets: npm
// global installs under a per-user Node manager live there, interpreter included.
// @spec CLI-PRE-007
const CLAUDE_CODE: &str = r#"
[filesystem]
read = [
    "~/.claude.json", "~/.local/share/claude", "~/.local/bin/claude",
    "~/.npm-global", "~/.local/lib/node_modules", "~/.nvm/versions/node", "~/.volta/tools",
    "~/.fnm/node-versions", "~/.local/share/fnm/node-versions",
    "~/Library/Application Support/fnm/node-versions", "~/.asdf/installs/nodejs",
    "~/.local/share/mise/installs/node", "~/.bun/bin", "~/.bun/install/global",
]
write = ["~/.claude"]
[network]
allow = ["api.anthropic.com", "statsig.anthropic.com", "console.anthropic.com", "claude.ai"]
"#;

const CODEX: &str = r#"
[filesystem]
read = [
    "~/.npm-global", "~/.local/lib/node_modules", "~/.nvm/versions/node", "~/.volta/tools",
    "~/.fnm/node-versions", "~/.local/share/fnm/node-versions",
    "~/Library/Application Support/fnm/node-versions", "~/.asdf/installs/nodejs",
    "~/.local/share/mise/installs/node", "~/.bun/bin", "~/.bun/install/global",
]
write = ["~/.codex"]
[network]
allow = ["api.openai.com", "chatgpt.com", "auth.openai.com"]
"#;

const CURSOR_AGENT: &str = r#"
[filesystem]
read = ["~/.local/share/cursor-agent"]
write = ["~/.cursor"]
[network]
allow = ["api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh"]
"#;

const RUST: &str = r#"
[filesystem]
read = ["~/.rustup", "~/.cargo/bin"]
write = ["~/.cargo/registry", "~/.cargo/git"]
[network]
allow = ["crates.io", "index.crates.io", "static.crates.io", "static.rust-lang.org"]
"#;

const NODE: &str = r#"
[filesystem]
read = ["~/.nvm", "~/.volta", "~/.fnm", "~/.yarn"]
write = ["~/.npm", "{cache_home}/yarn", "~/.yarn/berry", "{data_home}/pnpm"]
[network]
allow = ["registry.npmjs.org", "registry.yarnpkg.com"]
"#;

const PYTHON: &str = r#"
[filesystem]
read = ["~/.pyenv", "{data_home}/uv/python", "{data_home}/uv/tools", "{data_home}/pipx", "~/Library/Application Support/pipx", "~/.local/pipx"]
write = ["{cache_home}/pip", "{cache_home}/uv"]
[network]
allow = ["pypi.org", "files.pythonhosted.org"]
"#;

// Package downloads, network only: no cache write grants (the toolchain presets add those).
// Publishing stays gated (package-publish) and foreign tokens stay refused (CRED-CHK-002).
// The download hosts take no anonymous writes; `go.dev` does (playground pastes), so it and
// `github.com` stay out (CLI-PRE-013). None of them is bound or gated, so they're tunneled.
// @spec CLI-PRE-009, CLI-PRE-013, CLI-PRE-014
const REGISTRIES: &str = r#"
[network]
allow = [
    "registry.npmjs.org", "registry.yarnpkg.com",
    "pypi.org", "files.pythonhosted.org",
    "crates.io", "index.crates.io", "static.crates.io",
    "proxy.golang.org", "sum.golang.org",
    "repo.maven.apache.org", "repo1.maven.org",
    "plugins.gradle.org", "plugins-artifacts.gradle.org",
    "services.gradle.org", "downloads.gradle.org",
    "vuln.go.dev", "dl.google.com",
    "release-assets.githubusercontent.com", "objects.githubusercontent.com",
]
"#;

// JDK install roots (paths that don't exist are skipped) and the Maven and Gradle caches. Not
// `~/.m2/settings.xml` or `~/.gradle/gradle.properties`: both often hold repository passwords
// (CLI-PRE-011). The inherited JAVA_HOME is granted at session start (CLI-PRE-010).
// @spec CLI-PRE-001, CLI-PRE-011
const JAVA: &str = r#"
[filesystem]
read = ["~/.sdkman/candidates/java", "~/.jenv", "~/.asdf/installs/java", "{data_home}/mise/installs/java", "~/.jdks", "{cache_home}/coursier/arc", "~/Library/Java/JavaVirtualMachines"]
write = ["~/.m2/repository", "~/.gradle/caches", "~/.gradle/wrapper"]
[network]
allow = ["repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "plugins-artifacts.gradle.org", "services.gradle.org", "downloads.gradle.org"]
"#;

// @spec CLI-PRE-012
const GO_MACOS: &str = r#"
[filesystem]
write = ["~/go/pkg/mod", "~/go/pkg/sumdb", "~/Library/Caches/go-build"]
[network]
allow = ["proxy.golang.org", "sum.golang.org", "vuln.go.dev", "dl.google.com"]
"#;

const GO_LINUX: &str = r#"
[filesystem]
write = ["~/go/pkg/mod", "~/go/pkg/sumdb", "{cache_home}/go-build"]
[network]
allow = ["proxy.golang.org", "sum.golang.org", "vuln.go.dev", "dl.google.com"]
"#;

/// The TOML source of a compiled-in preset.
// @spec POL-FILE-007
pub fn preset_source(name: &str) -> Option<&'static str> {
    Some(match name {
        "claude-code" => CLAUDE_CODE,
        "codex" => CODEX,
        "cursor-agent" => CURSOR_AGENT,
        "rust" => RUST,
        "node" => NODE,
        "python" => PYTHON,
        "go" if cfg!(target_os = "macos") => GO_MACOS,
        "go" => GO_LINUX,
        "java" => JAVA,
        "registries" => REGISTRIES,
        _ => return None,
    })
}

/// A compiled-in preset as a layer (POL-PROJ-005: always the trusted preset class).
pub(crate) fn preset_layer(name: &str) -> Result<PolicyLayer, PolicyError> {
    let src = preset_source(name).ok_or_else(|| PolicyError {
        spec: "POL-FILE-004",
        file: None,
        line: None,
        col: None,
        message: format!("unknown preset {name:?}"),
    })?;
    parse_layer(
        src.as_bytes(),
        LayerKind::Preset,
        Source {
            provider: "builtin".into(),
            location: format!("builtin:preset:{name}"),
        },
    )
}

/// Protected (`deny`) paths of the built-in base layer, unexpanded (POL-PROT-001), for `platform`.
// @spec POL-PROT-001
pub fn protected_paths(platform: Platform) -> Vec<String> {
    let mut v: Vec<&str> = vec![
        "~/.ssh",
        "~/.gnupg",
        "~/.aws",
        "~/.config/gcloud",
        "~/.azure",
        "~/.kube",
        "~/.docker/config.json",
        "~/.docker/contexts/tls",
        "~/.docker/.token_seed",
        "~/.oci",
        "~/.netrc",
        "~/.git-credentials",
        "~/.npmrc",
        "~/.pypirc",
        "~/.cargo/credentials.toml",
        "~/.config/gh",
        "~/.password-store",
        "~/Library/Keychains",
    ];
    match platform {
        Platform::MacOs => v.extend([
            "~/Library/Application Support/Google/Chrome",
            "~/Library/Application Support/Chromium",
            "~/Library/Application Support/Firefox",
            "~/Library/Safari",
            "~/Library/Application Support/BraveSoftware",
        ]),
        Platform::Linux => v.extend([
            "~/.config/google-chrome",
            "~/.config/chromium",
            "~/.mozilla",
            "~/.config/BraveSoftware",
        ]),
    }
    v.into_iter().map(String::from).collect()
}

/// What the base layer grants as `read` under home (CLI-BASE-001): git's global config, so `git`
/// works in the project, and the XDG user bin dir, so tools installed there can run. All stay
/// persistence paths (no write).
pub const BASE_HOME_READ: &[&str] = &[
    "~/.gitconfig",
    "~/.config/git/config",
    "~/.config/git/ignore",
    "~/.config/git/attributes",
    "~/.local/bin",
];

/// Persistence (`deny_write`) paths of the built-in base layer, unexpanded (POL-PROT-003).
// @spec POL-PROT-003
pub fn persistence_paths(platform: Platform) -> Vec<String> {
    let _ = platform;
    [
        "~/.bashrc",
        "~/.bash_profile",
        "~/.bash_login",
        "~/.profile",
        "~/.zshrc",
        "~/.zshenv",
        "~/.zprofile",
        "~/.zlogin",
        "~/.config/fish",
        "~/Library/LaunchAgents",
        "~/.config/systemd/user",
        "~/.config/autostart",
        "~/.local/bin",
        "~/.cargo/bin",
        "~/go/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "~/.docker/cli-plugins",
        "~/.gitconfig",
        "~/.config/git",
        "~/.local/share/direnv",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// The credential catalog (CRED-CAT-001): (source variables in order of preference, entry TOML
/// without `source`).
const CATALOG: &[(&[&str], &str)] = &[
    (
        &["ANTHROPIC_API_KEY"],
        r#"name = "anthropic"
placeholder_env = ["ANTHROPIC_API_KEY"]
prefix = "sk-ant-"
destinations = ["api.anthropic.com"]"#,
    ),
    (
        &["ANTHROPIC_AUTH_TOKEN"],
        r#"name = "anthropic-auth"
placeholder_env = ["ANTHROPIC_AUTH_TOKEN"]
destinations = ["api.anthropic.com"]"#,
    ),
    (
        &["CLAUDE_CODE_OAUTH_TOKEN"],
        r#"name = "claude-oauth"
placeholder_env = ["CLAUDE_CODE_OAUTH_TOKEN"]
prefix = "sk-ant-oat01-"
destinations = ["api.anthropic.com"]"#,
    ),
    (
        &["OPENAI_API_KEY"],
        r#"name = "openai"
placeholder_env = ["OPENAI_API_KEY"]
prefix = "sk-"
destinations = ["api.openai.com"]"#,
    ),
    (
        &["GITHUB_TOKEN", "GH_TOKEN"],
        r#"name = "github"
placeholder_env = ["GITHUB_TOKEN", "GH_TOKEN"]
destinations = [
  { host = "github.com", git_inject = { basic_user = "x-access-token" } },
  "api.github.com", "uploads.github.com", "codeload.github.com", "raw.githubusercontent.com",
]
inject = { header = "Authorization", scheme = "bearer" }"#,
    ),
    (
        &["GITLAB_TOKEN"],
        r#"name = "gitlab"
placeholder_env = ["GITLAB_TOKEN"]
destinations = [{ host = "gitlab.com", git_inject = { basic_user = "oauth2" }, inject = { header = "PRIVATE-TOKEN", scheme = "raw" } }]"#,
    ),
    (
        &["NPM_TOKEN"],
        r#"name = "npm"
placeholder_env = ["NPM_TOKEN"]
destinations = ["registry.npmjs.org"]
inject = { header = "Authorization", scheme = "bearer" }"#,
    ),
    (
        &["HF_TOKEN"],
        r#"name = "huggingface"
placeholder_env = ["HF_TOKEN"]
destinations = ["huggingface.co"]
inject = { header = "Authorization", scheme = "bearer" }"#,
    ),
];

/// The TOML fields of catalog entry `name`, without `source` (CRED-CAT-001).
pub fn catalog_entry(name: &str) -> Option<&'static str> {
    CATALOG
        .iter()
        .find(|(_, body)| body.starts_with(&format!("name = \"{name}\"\n")))
        .map(|(_, body)| *body)
}

/// The source variables of catalog entry `name`, in order of preference (CRED-CAT-001).
pub fn catalog_sources(name: &str) -> Option<&'static [&'static str]> {
    CATALOG
        .iter()
        .find(|(_, body)| body.starts_with(&format!("name = \"{name}\"\n")))
        .map(|(vars, _)| *vars)
}

fn quote(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn lossy(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Build the base layer: base grants, protected and persistence paths including the resolved
/// muzzle dirs (POL-PROT-002, POL-PROT-004), the active catalog entries (POL-PROV-007) and the
/// preset hint as an implicit `extends` (POL-PROV-005).
///
/// The fixed content is built directly rather than parsed, to stay inside the resolution budget
/// (POL-PERF-001); each rule gets its own provenance line in `builtin:base`.
// @spec POL-PROT-002, POL-PROT-004, POL-PROV-005, POL-PROV-007, CLI-BASE-001, POL-LEG-001
pub fn base_layer(
    loc: &Locations,
    platform: Platform,
    launch_env: &EnvSnapshot,
    preset_hint: Option<&str>,
) -> Result<PolicyLayer, PolicyError> {
    let source = Source {
        provider: "builtin".into(),
        location: "builtin:base".into(),
    };
    let mut line = 0;
    let mut rule = |value: String| {
        line += 1;
        Rule {
            value,
            prov: Provenance {
                provider: source.provider.clone(),
                source: source.location.clone(),
                line,
                col: 1,
            },
        }
    };
    let mut layer = PolicyLayer {
        kind: Some(LayerKind::Builtin),
        source: Some(source.clone()),
        version: 1,
        ..Default::default()
    };
    if let Some(h) = preset_hint {
        if !PRESET_NAMES.contains(&h) {
            return Err(PolicyError {
                spec: "POL-FILE-004",
                file: None,
                line: None,
                col: None,
                message: format!(
                    "unknown preset {h:?}; known presets: {}",
                    PRESET_NAMES.join(", ")
                ),
            });
        }
        for p in hint_presets(h) {
            layer.extends.push(rule(p.to_string()));
        }
    }
    let mut deny = protected_paths(platform);
    deny.push(lossy(&loc.config_dir));
    deny.push(lossy(&loc.state_dir));
    // The old name's dirs hold the old CA key, the placeholder key and audit logs (POL-LEG-001).
    deny.extend(loc.legacy_dirs().iter().map(|d| lossy(d)));
    let mut deny_write = persistence_paths(platform);
    deny_write.push(lossy(&loc.cache_dir));
    dedup(&mut deny);
    dedup(&mut deny_write);
    layer
        .filesystem
        .read
        .push(rule(lossy(&loc.cache_dir.join("trust"))));
    for p in BASE_HOME_READ {
        layer.filesystem.read.push(rule((*p).to_string()));
    }
    layer.filesystem.write.push(rule("{project}".into()));
    layer.filesystem.write.push(rule("{tmp}".into()));
    layer.filesystem.deny = deny.into_iter().map(&mut rule).collect();
    layer.filesystem.deny_write = deny_write.into_iter().map(&mut rule).collect();
    // `network.unknown` is left unset: it resolves to "deny" unless a layer asks for "prompt"
    // (POL-MERGE-010).

    let mut creds = String::new();
    for (vars, body) in CATALOG {
        if let Some(var) = vars.iter().find(|v| launch_env.get(v).is_some()) {
            creds.push_str(&format!(
                "[[credentials]]\nsource = {}\n{body}\n",
                quote(&format!("env:{var}"))
            ));
        }
    }
    if !creds.is_empty() {
        let src = Source {
            provider: "builtin".into(),
            location: "builtin:catalog".into(),
        };
        layer.credentials = parse_layer(creds.as_bytes(), LayerKind::Builtin, src)?.credentials;
    }
    Ok(layer)
}

fn dedup(v: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

/// Provider for the base layer and presets (layers 0 and 1). Presets named by `extends` in any
/// layer are expanded during resolution.
#[derive(Debug, Default)]
pub struct BuiltinProvider;

impl PolicyProvider for BuiltinProvider {
    fn id(&self) -> &str {
        "builtin"
    }
    fn trust(&self) -> TrustClass {
        TrustClass::Trusted
    }
    // @spec POL-PROV-002, POL-PROV-005
    fn load(&self, ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError> {
        let has_project_file =
            std::fs::symlink_metadata(ctx.project_root.join("muzzle.toml")).is_ok();
        let hint = if has_project_file {
            None
        } else {
            ctx.preset_hint.as_deref()
        };
        let mut base = base_layer(&ctx.locations, ctx.platform, &ctx.launch_env, hint)?;
        linked_worktree(&ctx.project_root, &mut base)?;
        Ok(vec![base])
    }
}

/// Provenance source of the linked-worktree grant (POL-ROOT-004).
pub const LINKED_WORKTREE: &str = "builtin:linked worktree";

/// A linked worktree's common dir, granted `write` (POL-ROOT-004); a claimed worktree whose
/// link is broken stops the session (POL-ROOT-005). Decided here, once (POL-ROOT-008).
// @spec POL-ROOT-004, POL-ROOT-005, POL-ROOT-007, POL-ROOT-008
fn linked_worktree(project_root: &Path, layer: &mut PolicyLayer) -> Result<(), PolicyError> {
    use super::root::{GitLink, git_link};
    match git_link(project_root) {
        GitLink::Worktree { common, .. } => {
            layer.filesystem.write.push(Rule {
                value: lossy(&common),
                prov: Provenance {
                    provider: "builtin".into(),
                    source: LINKED_WORKTREE.into(),
                    line: 1,
                    col: 1,
                },
            });
            Ok(())
        }
        GitLink::Broken { admin } => Err(PolicyError {
            spec: "POL-ROOT-005",
            file: None,
            line: None,
            col: None,
            message: format!(
                "{} is a linked git worktree, but its git dir {} doesn't link back to it (the checkout or the repository was moved); run `git worktree repair` in the main checkout or in this one, then start again",
                project_root.display(),
                admin.display()
            ),
        }),
        _ => Ok(()),
    }
}
