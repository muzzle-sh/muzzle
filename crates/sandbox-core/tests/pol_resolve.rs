//! POL-PATH, POL-MERGE, POL-PROV, POL-PROT and POL-PROJ-005: resolution of layers into one
//! policy.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Instant;

use common::{World, accepts};
use sandbox_core::policy::builtin::{
    BuiltinProvider, base_layer, persistence_paths, protected_paths,
};
use sandbox_core::policy::paths::{Tokens, canonicalize, expand, is_within};
use sandbox_core::policy::resolve::{NoHooks, merge_layers};
use sandbox_core::policy::{
    AccessMode, EnvSnapshot, LayerKind, LayerKind::*, LoadContext, Platform, PolicyError,
    PolicyLayer, PolicyProvider, ResolvedPolicy, Resolver, TrustClass, Unknown, parse_layer,
};

// ------------------------------------------------------------------ helpers

fn base(w: &World) -> PolicyLayer {
    let mut l = base_layer(&w.loc, Platform::host(), &EnvSnapshot::default(), None).unwrap();
    l.kind = Some(Builtin);
    l
}

/// Merge the built-in base with `extra` layers.
fn merge(w: &World, extra: &[(LayerKind, &str)]) -> Result<ResolvedPolicy, PolicyError> {
    let mut layers = vec![base(w)];
    for (k, t) in extra {
        layers.push(w.layer(*k, t));
    }
    merge_layers(&layers, &w.ctx())
}

#[track_caller]
fn merge_ok(w: &World, extra: &[(LayerKind, &str)]) -> ResolvedPolicy {
    merge(w, extra).unwrap_or_else(|e| panic!("merge failed: {e}"))
}

#[track_caller]
fn merge_err(w: &World, extra: &[(LayerKind, &str)], spec: &str) {
    match merge(w, extra) {
        Ok(_) => panic!("expected {spec}"),
        Err(e) => assert_eq!(e.spec, spec, "{e}"),
    }
}

fn paths(rules: &[sandbox_core::policy::resolve::PathRule]) -> Vec<PathBuf> {
    rules.iter().map(|r| r.path.clone()).collect()
}

/// A provider that yields fixed TOML layers.
struct Fixed {
    id: &'static str,
    trust: TrustClass,
    layers: Vec<(LayerKind, String)>,
    fail: bool,
}

impl Fixed {
    fn new(id: &'static str, kind: LayerKind, toml: &str) -> Box<Fixed> {
        Box::new(Fixed {
            id,
            trust: TrustClass::Trusted,
            layers: vec![(kind, toml.to_string())],
            fail: false,
        })
    }
}

impl PolicyProvider for Fixed {
    fn id(&self) -> &str {
        self.id
    }
    fn trust(&self) -> TrustClass {
        self.trust
    }
    fn load(&self, _ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError> {
        if self.fail {
            return Err(PolicyError {
                spec: "TEST",
                file: None,
                line: None,
                col: None,
                message: "provider failed".into(),
            });
        }
        self.layers
            .iter()
            .map(|(k, t)| {
                let src = sandbox_core::policy::Source {
                    provider: self.id.into(),
                    location: format!("{}:{k:?}", self.id),
                };
                let mut l = parse_layer(t.as_bytes(), *k, src)?;
                l.kind = Some(*k);
                Ok(l)
            })
            .collect()
    }
}

fn resolve(
    w: &World,
    ctx: &LoadContext,
    providers: Vec<Box<dyn PolicyProvider>>,
) -> Result<ResolvedPolicy, PolicyError> {
    let _ = w;
    Resolver { providers }.resolve(ctx, &mut NoHooks)
}

// ------------------------------------------------------------------ POL-PATH

fn tokens(w: &World) -> Tokens {
    Tokens {
        home: w.home.clone(),
        project: w.project.clone(),
        tmp: w.tmp.clone(),
        cache_home: w.home.join(".cache"),
        data_home: PathBuf::from("/xdg/data"),
    }
}

// @spec POL-PATH-001
#[test]
fn token_expansion() {
    let w = World::new();
    let t = tokens(&w);
    assert_eq!(expand("~", &t).unwrap(), w.home);
    assert_eq!(expand("~/.cargo", &t).unwrap(), w.home.join(".cargo"));
    assert_eq!(expand("{home}/x", &t).unwrap(), w.home.join("x"));
    assert_eq!(
        expand("{project}/target", &t).unwrap(),
        w.project.join("target")
    );
    assert_eq!(expand("{tmp}", &t).unwrap(), w.tmp);
    assert_eq!(
        expand("{cache_home}/uv", &t).unwrap(),
        w.home.join(".cache/uv")
    );
    assert_eq!(
        expand("{data_home}/pnpm", &t).unwrap(),
        PathBuf::from("/xdg/data/pnpm")
    );
    assert_eq!(expand("/opt/x", &t).unwrap(), PathBuf::from("/opt/x"));
}

// @spec POL-PATH-001
#[test]
fn environment_variables_are_not_expanded() {
    let w = World::new();
    let t = tokens(&w);
    assert_eq!(
        expand("/opt/$HOME/x", &t).unwrap(),
        PathBuf::from("/opt/$HOME/x")
    );
    assert_eq!(
        expand("/opt/${USER}", &t).unwrap(),
        PathBuf::from("/opt/${USER}")
    );
}

// @spec POL-PATH-002
#[test]
fn relative_empty_and_dotdot_rejected() {
    let w = World::new();
    let t = tokens(&w);
    for bad in [
        "relative/x",
        "$HOME/x",
        "./x",
        "/a/../b",
        "{project}/../escape",
        "/a//b",
        "/a/./b",
    ] {
        let e = expand(bad, &t).expect_err(bad);
        assert_eq!(e.spec, "POL-PATH-002", "{bad}: {e}");
    }
}

// @spec POL-PATH-003
#[test]
fn canonicalize_existing_prefix_and_literal_remainder() {
    let w = World::new();
    let real = w.mkdir("real");
    let link = w.home.join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(canonicalize(&link), real);
    assert_eq!(
        canonicalize(&link.join("missing/tail")),
        real.join("missing/tail")
    );
    assert_eq!(canonicalize(&w.home.join("nope/x")), w.home.join("nope/x"));
}

// @spec POL-PATH-004
#[test]
fn component_comparison_not_string_prefix() {
    assert!(is_within(
        Path::new("/h/.ssh/id"),
        Path::new("/h/.ssh"),
        false
    ));
    assert!(is_within(Path::new("/h/.ssh"), Path::new("/h/.ssh"), false));
    assert!(!is_within(
        Path::new("/h/.ssh2"),
        Path::new("/h/.ssh"),
        false
    ));
    assert!(!is_within(Path::new("/h"), Path::new("/h/.ssh"), false));
    assert!(!is_within(
        Path::new("/H/.SSH"),
        Path::new("/h/.ssh"),
        false
    ));
}

// @spec POL-PATH-004
#[test]
fn case_insensitive_comparison_with_unicode_normalization() {
    assert!(is_within(
        Path::new("/H/.SSH/id"),
        Path::new("/h/.ssh"),
        true
    ));
    // NFC "é" vs NFD "e\u{301}"
    assert!(is_within(
        Path::new("/h/caf\u{e9}/x"),
        Path::new("/h/cafe\u{301}"),
        true
    ));
    assert!(!is_within(
        Path::new("/h/.ssh2"),
        Path::new("/h/.SSH"),
        true
    ));
}

// @spec POL-PATH-004
#[cfg(target_os = "macos")]
#[test]
fn default_macos_volume_is_case_insensitive() {
    let w = World::new();
    assert!(sandbox_core::policy::paths::volume_is_case_insensitive(
        &w.home
    ));
}

// @spec POL-PATH-005
#[test]
fn symlinked_protected_path_is_protected_at_both_forms() {
    let w = World::new();
    let target = w.mkdir("dotfiles/ssh");
    symlink(&target, w.home.join(".ssh")).unwrap();
    let p = merge_ok(&w, &[]);
    let ssh = p
        .filesystem
        .deny
        .iter()
        .find(|r| r.literal == w.home.join(".ssh"))
        .expect("~/.ssh protected");
    assert_eq!(ssh.path, target);
    // Reading the target through either name is rejected by the nesting rule.
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~/dotfiles/ssh/config\"]\n")],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~/.ssh/config\"]\n")],
        "POL-MERGE-004",
    );
}

// @spec POL-PATH-006
#[test]
fn access_mode_rights() {
    let r = AccessMode::Read.rights();
    assert!(r.read && r.execute && !r.write && !r.create && !r.delete && !r.rename);
    let wr = AccessMode::Write.rights();
    assert!(wr.read && wr.write && wr.create && wr.delete && wr.rename);
    let d = AccessMode::Deny.rights();
    assert!(
        d.read && d.execute && d.write && d.create && d.delete && d.rename,
        "deny removes everything"
    );
    let dw = AccessMode::DenyWrite.rights();
    assert!(
        !dw.read && !dw.execute && dw.write && dw.create && dw.delete && dw.rename,
        "deny_write removes write only"
    );
}

// @spec POL-PATH-007
#[test]
fn missing_grants_are_skipped() {
    let w = World::new();
    let exists = w.mkdir("tools");
    let p = merge_ok(
        &w,
        &[(
            User,
            "[filesystem]\nread = [\"~/tools\", \"~/not-yet\"]\nwrite = [\"~/later\"]\n",
        )],
    );
    assert!(paths(&p.filesystem.read).contains(&exists));
    assert!(!paths(&p.filesystem.read).contains(&w.home.join("not-yet")));
    assert!(!paths(&p.filesystem.write).contains(&w.home.join("later")));
    let skipped = paths(&p.filesystem.skipped);
    assert!(
        skipped.contains(&w.home.join("not-yet")) && skipped.contains(&w.home.join("later")),
        "{skipped:?}"
    );
}

// ------------------------------------------------------------------ POL-MERGE

// @spec POL-MERGE-001
#[test]
fn allows_are_a_union() {
    let w = World::new();
    let a = w.mkdir("a");
    let b = w.mkdir("b");
    let p = merge_ok(
        &w,
        &[
            (
                User,
                "[filesystem]\nread = [\"~/a\"]\n[network]\nallow = [\"a.example\"]\nloopback_ports = [3000]\nunix_sockets = [\"/var/run/x.sock\"]\n",
            ),
            (
                Project,
                "[filesystem]\nread = [\"~/b\"]\nwrite = [\"{project}\"]\n[network]\nallow = [\"b.example\"]\nloopback_ports = [5173]\n",
            ),
        ],
    );
    let read = paths(&p.filesystem.read);
    assert!(read.contains(&a) && read.contains(&b));
    assert!(paths(&p.filesystem.write).contains(&w.project));
    let hosts: Vec<_> = p
        .network
        .allow
        .iter()
        .map(|r| r.value.host.clone())
        .collect();
    assert!(hosts.contains(&"a.example".into()) && hosts.contains(&"b.example".into()));
    let ports: Vec<_> = p.network.loopback_ports.iter().map(|r| r.value).collect();
    assert!(ports.contains(&3000) && ports.contains(&5173));
    assert_eq!(p.network.unix_sockets.len(), 1);
}

// @spec POL-MERGE-002
#[test]
fn denies_are_a_union() {
    let w = World::new();
    let docs = w.mkdir("Documents");
    let notes = w.mkdir("notes");
    let p = merge_ok(
        &w,
        &[
            (User, "[filesystem]\ndeny = [\"~/Documents\"]\n"),
            (
                Managed,
                "bundle_version = 1\n[filesystem]\ndeny_write = [\"~/notes\"]\n",
            ),
        ],
    );
    assert!(paths(&p.filesystem.deny).contains(&docs));
    assert!(paths(&p.filesystem.deny_write).contains(&notes));
}

// @spec POL-MERGE-002, POL-MERGE-004
#[test]
fn a_deny_from_any_layer_beats_an_allow_from_any_other() {
    let w = World::new();
    w.mkdir("shared");
    merge_err(
        &w,
        &[
            (
                Managed,
                "bundle_version = 1\n[filesystem]\ndeny = [\"~/shared\"]\n",
            ),
            (User, "[filesystem]\nread = [\"~/shared\"]\n"),
        ],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[
            (User, "[filesystem]\ndeny = [\"~/shared\"]\n"),
            (
                Managed,
                "bundle_version = 1\n[filesystem]\nread = [\"~/shared\"]\n",
            ),
        ],
        "POL-MERGE-004",
    );
}

// @spec POL-MERGE-003
#[test]
fn user_may_replace_builtin_catalog_entry() {
    let w = World::new();
    let env = EnvSnapshot::from_pairs([("GITHUB_TOKEN", "ghp_x")]);
    let mut b = base_layer(&w.loc, Platform::host(), &env, None).unwrap();
    b.kind = Some(Builtin);
    let user = w.layer(User, "[[credentials]]\nname = \"github\"\nsource = \"os-store:muzzle/github\"\ndestinations = [\"github.com\"]\n");
    let p = merge_layers(&[b, user], &w.ctx()).unwrap();
    let gh: Vec<_> = p
        .credentials
        .iter()
        .filter(|c| c.value.name == "github")
        .collect();
    assert_eq!(gh.len(), 1);
    assert_eq!(gh[0].value.source, "os-store:muzzle/github");
}

// @spec POL-MERGE-003
#[test]
fn other_cross_layer_collisions_rejected() {
    let w = World::new();
    let gate = |id: &str| {
        format!(
            "[[gate]]\nid = \"{id}\"\nmatch = {{ host = \"x.example\" }}\naction = \"prompt\"\n"
        )
    };
    let managed_gate = format!("bundle_version = 1\n{}", gate("g"));
    merge_err(
        &w,
        &[(Managed, &managed_gate), (User, &gate("g"))],
        "POL-MERGE-003",
    );
    merge_err(
        &w,
        &[(User, &gate("g")), (Project, &gate("g"))],
        "POL-MERGE-003",
    );

    let env = EnvSnapshot::from_pairs([("GITHUB_TOKEN", "ghp_x")]);
    let mut b = base_layer(&w.loc, Platform::host(), &env, None).unwrap();
    b.kind = Some(Builtin);
    let managed = w.layer(Managed, "bundle_version = 1\n[[credentials]]\nname = \"github\"\nsource = \"env:CORP\"\ndestinations = [\"github.com\"]\n");
    assert_eq!(
        merge_layers(&[b, managed], &w.ctx()).unwrap_err().spec,
        "POL-MERGE-003"
    );
}

// @spec POL-MERGE-004
#[test]
fn allows_nested_with_deny_or_protected_rejected() {
    let w = World::new();
    w.mkdir(".ssh");
    w.mkdir("Documents/sub");
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~/.ssh\"]\n")],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~\"]\n")],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(
            User,
            "[filesystem]\ndeny = [\"~/Documents\"]\nwrite = [\"~/Documents/sub\"]\n",
        )],
        "POL-MERGE-004",
    );
    w.mkdir(".ssh2");
    merge_ok(&w, &[(User, "[filesystem]\nread = [\"~/.ssh2\"]\n")]);
}

// @spec POL-MERGE-005
#[test]
fn writes_nested_with_deny_write_or_persistence_rejected() {
    let w = World::new();
    w.mkdir(".local/bin");
    w.mkdir(".local/share");
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.local/bin\"]\n")],
        "POL-MERGE-005",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.local\"]\n")],
        "POL-MERGE-005",
    );
    // Reading a persistence path is fine.
    merge_ok(&w, &[(User, "[filesystem]\nread = [\"~/.local/bin\"]\n")]);
}

// @spec POL-MERGE-006
#[test]
fn denies_inside_project_rejected() {
    let w = World::new();
    fs::create_dir(w.project.join("secrets")).unwrap();
    merge_err(
        &w,
        &[(User, "[filesystem]\ndeny = [\"{project}/secrets\"]\n")],
        "POL-MERGE-006",
    );
    merge_err(
        &w,
        &[(
            Project,
            "[filesystem]\ndeny_write = [\"{project}/secrets\"]\n",
        )],
        "POL-MERGE-006",
    );
}

// @spec POL-MERGE-007
#[test]
fn policy_hash_is_deterministic_and_content_sensitive() {
    let w = World::new();
    let a = merge_ok(&w, &[(User, "[network]\nallow = [\"a.example\"]\n")]);
    let a2 = merge_ok(&w, &[(User, "[network]\nallow = [\"a.example\"]\n")]);
    let b = merge_ok(&w, &[(User, "[network]\nallow = [\"b.example\"]\n")]);
    assert_eq!(a.policy_hash, a2.policy_hash);
    assert_ne!(a.policy_hash, b.policy_hash);
    assert_ne!(a.policy_hash, [0u8; 32]);
}

// @spec POL-MERGE-008
#[test]
fn resolved_policy_is_a_snapshot() {
    let w = World::new();
    w.write_user_config("[network]\nallow = [\"a.example\"]\n");
    let ctx = w.ctx();
    let p = Resolver {
        providers: vec![
            Box::new(BuiltinProvider),
            Box::new(sandbox_core::policy::providers::UserFileProvider),
        ],
    }
    .resolve(&ctx, &mut NoHooks)
    .unwrap();
    w.write_user_config("[network]\nallow = [\"b.example\"]\n");
    assert!(p.network.allow.iter().any(|r| r.value.host == "a.example"));
    assert!(!p.network.allow.iter().any(|r| r.value.host == "b.example"));
}

// @spec POL-MERGE-009
#[test]
fn ci_paths_are_a_union() {
    let w = World::new();
    let p = merge_ok(
        &w,
        &[
            (
                Managed,
                "bundle_version = 1\n[gating]\nci_paths = [\"deploy/**\", \"ci/**\"]\n",
            ),
            (User, "[gating]\nci_paths = [\"ci/**\", \"Jenkinsfile\"]\n"),
            (Project, "[gating]\nci_paths = [\".circleci/config.yml\"]\n"),
        ],
    );
    let mut v: Vec<&str> = p.ci_paths.iter().map(|r| r.value.as_str()).collect();
    v.sort();
    assert_eq!(
        v,
        [".circleci/config.yml", "Jenkinsfile", "ci/**", "deploy/**"]
    );
    // Each once, though two layers named `ci/**`.
    assert_eq!(p.ci_paths.iter().filter(|r| r.value == "ci/**").count(), 1);
}

// @spec POL-MERGE-009
#[test]
fn list_settings_are_unions() {
    let w = World::new();
    let p = merge_ok(
        &w,
        &[
            (
                Managed,
                "bundle_version = 1\n[gating]\ngit_hosts = [\"git.a.example\"]\nprotected_refs = [\"refs/heads/main\"]\n[env]\npass = [\"A\"]\n",
            ),
            (
                User,
                "[gating]\ngit_hosts = [\"git.b.example\"]\npush_repos = [\"github.com/u/*\"]\n[env]\npass = [\"B\"]\n[guard]\nreview_paths = [\"u/**\"]\n",
            ),
            (
                Project,
                "[gating]\nprotected_refs = [\"refs/heads/prod\"]\npush_repos = [\"github.com/p/*\"]\n[guard]\nreview_paths = [\"p/**\"]\n",
            ),
        ],
    );
    assert_eq!(p.push_repos.len(), 2);
    assert_eq!(p.git_hosts.len(), 2);
    assert_eq!(p.ci_paths, vec![], "none declared");
    assert_eq!(p.protected_refs.len(), 2);
    assert_eq!(p.guard_review_paths.len(), 2);
    assert_eq!(p.env_pass.len(), 2);
}

// @spec POL-MERGE-010
#[test]
fn unknown_deny_wins() {
    let w = World::new();
    // The default is deny; a layer opts into prompting (POL-MERGE-010).
    assert_eq!(merge_ok(&w, &[]).network.unknown, Unknown::Deny);
    assert_eq!(
        merge_ok(&w, &[(User, "[network]\nunknown = \"prompt\"\n")])
            .network
            .unknown,
        Unknown::Prompt
    );
    assert_eq!(
        merge_ok(
            &w,
            &[
                (User, "[network]\nunknown = \"prompt\"\n"),
                (Project, "[network]\nunknown = \"deny\"\n")
            ]
        )
        .network
        .unknown,
        Unknown::Deny
    );
}

// @spec POL-MERGE-011
#[test]
fn posix_shm_true_if_any_layer_sets_it() {
    let w = World::new();
    assert!(!merge_ok(&w, &[]).posix_shm);
    assert!(!merge_ok(&w, &[(User, "[ipc]\nposix_shm = false\n")]).posix_shm);
    assert!(
        merge_ok(
            &w,
            &[
                (Managed, "bundle_version = 1\n[ipc]\nposix_shm = true\n"),
                (User, "[ipc]\nposix_shm = false\n")
            ]
        )
        .posix_shm
    );
}

// @spec POL-MERGE-013
#[test]
fn new_ptys_only_from_user_layer() {
    let w = World::new();
    assert!(!merge_ok(&w, &[]).new_ptys);
    assert!(!merge_ok(&w, &[(User, "[terminal]\nnew_ptys = false\n")]).new_ptys);
    assert!(merge_ok(&w, &[(User, "[terminal]\nnew_ptys = true\n")]).new_ptys);
}

// ------------------------------------------------------------------ POL-PROT

// @spec POL-PROT-001
#[test]
fn protected_list() {
    for platform in [Platform::Linux, Platform::MacOs] {
        let p = protected_paths(platform);
        for expected in [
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
        ] {
            assert!(
                p.iter().any(|x| x == expected),
                "{platform:?} missing {expected}"
            );
        }
    }
    let mac = protected_paths(Platform::MacOs);
    for b in [
        "~/Library/Application Support/Google/Chrome",
        "~/Library/Application Support/Chromium",
        "~/Library/Application Support/Firefox",
        "~/Library/Safari",
        "~/Library/Application Support/BraveSoftware",
    ] {
        assert!(mac.iter().any(|x| x == b), "macOS missing {b}");
    }
    let linux = protected_paths(Platform::Linux);
    for b in [
        "~/.config/google-chrome",
        "~/.config/chromium",
        "~/.mozilla",
        "~/.config/BraveSoftware",
    ] {
        assert!(linux.iter().any(|x| x == b), "Linux missing {b}");
    }
}

// @spec POL-PROT-002, POL-PROT-004
#[test]
fn muzzle_dirs_in_base_layer() {
    let w = World::new();
    let b = base(&w);
    let has = |list: &[sandbox_core::policy::Rule<String>], p: &Path| {
        list.iter().any(|r| Path::new(&r.value) == p)
    };
    assert!(has(&b.filesystem.deny, &w.loc.config_dir));
    assert!(has(&b.filesystem.deny, &w.loc.state_dir));
    assert!(has(&b.filesystem.deny_write, &w.loc.cache_dir));
    assert!(has(&b.filesystem.read, &w.loc.cache_dir.join("trust")));
}

// @spec POL-PROT-003
#[test]
fn persistence_list() {
    for platform in [Platform::Linux, Platform::MacOs] {
        let p = persistence_paths(platform);
        for expected in [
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
        ] {
            assert!(
                p.iter().any(|x| x == expected),
                "{platform:?} missing {expected}"
            );
        }
    }
}

// @spec POL-PROT-001, POL-PROT-003
#[test]
fn no_layer_can_lift_protection() {
    let w = World::new();
    w.mkdir(".aws");
    w.mkdir(".cargo/bin");
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~/.aws\"]\n")],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(
            Managed,
            "bundle_version = 1\n[filesystem]\nwrite = [\"~/.cargo/bin\"]\n",
        )],
        "POL-MERGE-005",
    );
}

// Docker's CLI plugins run outside the sandbox, so no layer can grant writing there.
// @spec POL-PROT-003
#[test]
fn docker_cli_plugins_never_writable() {
    let w = World::new();
    w.mkdir(".docker/cli-plugins");
    merge_err(
        &w,
        &[(
            Managed,
            "bundle_version = 1\n[filesystem]\nwrite = [\"~/.docker/cli-plugins\"]\n",
        )],
        "POL-MERGE-005",
    );
}

// ------------------------------------------------------------------ POL-PROV

// @spec POL-PROV-001
#[test]
fn resolver_uses_the_supplied_provider_list() {
    let w = World::new();
    let ctx = w.ctx();
    let p = resolve(
        &w,
        &ctx,
        vec![
            Box::new(BuiltinProvider),
            Fixed::new(
                "acme-cloud",
                Managed,
                "bundle_version = 1\n[network]\nallow = [\"acme.example\"]\n",
            ),
        ],
    )
    .unwrap();
    assert_eq!(p.provider_ids, ["builtin", "acme-cloud"]);
    let r = p
        .network
        .allow
        .iter()
        .find(|r| r.value.host == "acme.example")
        .unwrap();
    assert_eq!(r.prov.provider, "acme-cloud");
}

// @spec POL-PROV-002
#[test]
fn default_provider_order() {
    struct Never;
    impl sandbox_core::policy::trust::Reviewer for Never {
        fn approve(&mut self, _: &sandbox_core::policy::trust::ReviewRequest) -> bool {
            false
        }
        fn confirm_removal(&mut self, _: &Path) -> bool {
            false
        }
    }
    let w = World::new();
    let ids = |w: &World| -> Vec<String> {
        Resolver::default_providers(&w.ctx(), Box::new(Never))
            .unwrap()
            .iter()
            .map(|p| p.id().to_string())
            .collect()
    };
    assert_eq!(ids(&w), ["builtin", "user-file", "project-file"]);
    w.write_user_config("[managed]\npath = \"/etc/muzzle/bundle.toml\"\npubkey = \"RWQ\"\n");
    assert_eq!(ids(&w), ["builtin", "managed", "user-file", "project-file"]);
}

// @spec POL-PROV-003
#[test]
fn any_provider_error_aborts() {
    let w = World::new();
    let ctx = w.ctx();
    let bad = Box::new(Fixed {
        id: "flaky",
        trust: TrustClass::Trusted,
        layers: vec![],
        fail: true,
    });
    assert!(resolve(&w, &ctx, vec![Box::new(BuiltinProvider), bad]).is_err());
}

// @spec POL-PROV-004
#[test]
fn every_rule_has_provenance() {
    let w = World::new();
    w.mkdir("tools");
    let ctx = w.ctx();
    let p = resolve(&w, &ctx, vec![Box::new(BuiltinProvider), Fixed::new("user-file", User, "version = 1\n[network]\nallow = [\n  \"a.example\",\n]\n[filesystem]\nread = [\"~/tools\"]\n")]).unwrap();
    let a = p
        .network
        .allow
        .iter()
        .find(|r| r.value.host == "a.example")
        .unwrap();
    assert_eq!(
        (
            a.prov.provider.as_str(),
            a.prov.source.as_str(),
            a.prov.line,
            a.prov.col
        ),
        ("user-file", "user-file:User", 4, 3)
    );
    let t = p
        .filesystem
        .read
        .iter()
        .find(|r| r.path == w.home.join("tools"))
        .unwrap();
    assert_eq!((t.prov.line, t.prov.col), (7, 9));
    // Built-in rules carry provenance too.
    assert!(
        p.filesystem
            .deny
            .iter()
            .all(|r| r.prov.provider == "builtin")
    );
}

// @spec POL-PROV-005
#[test]
fn preset_hint_applies_only_without_project_file() {
    let w = World::new();
    let mut ctx = w.ctx();
    ctx.preset_hint = Some("codex".into());
    let p = resolve(&w, &ctx, vec![Box::new(BuiltinProvider)]).unwrap();
    assert_eq!(
        p.presets,
        ["codex", "registries"],
        "an agent hint brings registries"
    );
    assert!(
        p.network
            .allow
            .iter()
            .any(|r| r.value.host == "files.pythonhosted.org"),
        "registries' hosts apply"
    );
    // A toolchain hint (--preset node) is applied alone.
    let mut tctx = w.ctx();
    tctx.preset_hint = Some("node".into());
    let p = resolve(&w, &tctx, vec![Box::new(BuiltinProvider)]).unwrap();
    assert_eq!(p.presets, ["node"]);

    w.write_project_file("[network]\nallow = [\"x.example\"]\n");
    let p = resolve(&w, &ctx, vec![Box::new(BuiltinProvider)]).unwrap();
    assert!(
        p.presets.is_empty(),
        "hint must be ignored when muzzle.toml exists"
    );

    let b = base_layer(
        &w.loc,
        Platform::host(),
        &EnvSnapshot::default(),
        Some("codex"),
    )
    .unwrap();
    assert_eq!(
        b.extends
            .iter()
            .map(|r| r.value.as_str())
            .collect::<Vec<_>>(),
        ["codex", "registries"]
    );
}

// @spec POL-PROV-006
#[test]
fn session_options_do_not_affect_policy_hash() {
    let w = World::new();
    let mut ctx = w.ctx();
    ctx.interactive = true;
    let a = resolve(&w, &ctx, vec![Box::new(BuiltinProvider)]).unwrap();
    ctx.interactive = false;
    let b = resolve(&w, &ctx, vec![Box::new(BuiltinProvider)]).unwrap();
    assert_eq!(a.policy_hash, b.policy_hash);
    assert_eq!(a, b);
}

// @spec POL-PROV-007
#[test]
fn catalog_entries_only_for_present_variables() {
    let w = World::new();
    let names = |env: &[(&str, &str)]| -> Vec<String> {
        let env = EnvSnapshot::from_pairs(env.iter().map(|(k, v)| (*k, *v)));
        base_layer(&w.loc, Platform::host(), &env, None)
            .unwrap()
            .credentials
            .iter()
            .map(|c| c.value.name.clone())
            .collect()
    };
    assert!(names(&[]).is_empty());
    assert_eq!(names(&[("ANTHROPIC_API_KEY", "sk-ant-x")]), ["anthropic"]);
    assert_eq!(names(&[("GH_TOKEN", "ghp_x")]), ["github"]);
    let mut all = names(&[
        ("GITHUB_TOKEN", "a"),
        ("NPM_TOKEN", "b"),
        ("UNRELATED", "c"),
    ]);
    all.sort();
    assert_eq!(all, ["github", "npm"]);
}

// ------------------------------------------------------------------ POL-PROJ-005

// @spec POL-PROJ-005
#[test]
fn presets_extended_by_project_keep_trusted_class() {
    let w = World::new();
    let registry = w.mkdir(".cargo/registry");
    let ctx = w.ctx();
    let p = resolve(
        &w,
        &ctx,
        vec![
            Box::new(BuiltinProvider),
            Fixed::new("project-file", Project, "extends = [\"rust\"]\n"),
        ],
    )
    .unwrap();
    // A project layer can't grant writes outside {project}, but the rust preset it extends can.
    let r = p
        .filesystem
        .write
        .iter()
        .find(|r| r.path == registry)
        .expect("preset write grant applied");
    assert_eq!(r.prov.provider, "builtin");
    assert_eq!(p.presets, ["rust"]);
}

// ------------------------------------------------------------------ POL-PERF

// @spec POL-PERF-001
#[test]
#[ignore = "timing: run with --release --ignored on the reference hardware (make bench)"]
fn resolution_under_200_us() {
    let w = World::new();
    w.write_user_config("[network]\nallow = [\"a.example\", \"b.example\"]\n");
    let ctx = w.ctx();
    let providers: Vec<Box<dyn PolicyProvider>> = vec![
        Box::new(BuiltinProvider),
        Box::new(sandbox_core::policy::providers::UserFileProvider),
        Fixed::new(
            "project-file",
            Project,
            "extends = [\"rust\"]\n[network]\nallow = [\"crates.example\"]\n",
        ),
    ];
    let r = Resolver { providers };
    let mut samples: Vec<u128> = (0..200)
        .map(|_| {
            let t = Instant::now();
            r.resolve(&ctx, &mut NoHooks).unwrap();
            t.elapsed().as_micros()
        })
        .collect();
    samples.sort();
    let p50 = samples[samples.len() / 2];
    assert!(p50 <= 200 * u128::from(relax()), "p50 {p50} µs > 200 µs");
}

#[allow(dead_code)]
fn _unused(_: &str) {
    let _ = accepts;
}

// ================================================================== edge cases

// @spec POL-PATH-001, POL-PATH-002
#[test]
fn only_known_tokens_expand() {
    let w = World::new();
    let t = tokens(&w);
    for bad in ["~user/x", "{HOME}/x", "{foo}/x", "{ project }/x", "~~/x"] {
        assert_eq!(
            expand(bad, &t).expect_err(bad).spec,
            "POL-PATH-002",
            "{bad}"
        );
    }
    assert_eq!(
        expand("/opt/~/x", &t).unwrap(),
        PathBuf::from("/opt/~/x"),
        "~ only expands at the start"
    );
    assert_eq!(
        expand("/opt/{home}", &t).unwrap(),
        PathBuf::from("/opt/{home}"),
        "tokens only expand at the start"
    );
}

// @spec POL-PATH-002
#[test]
fn trailing_slash_is_not_an_empty_component() {
    let w = World::new();
    assert_eq!(
        expand("/opt/x/", &tokens(&w)).unwrap(),
        PathBuf::from("/opt/x")
    );
    assert_eq!(expand("{project}/", &tokens(&w)).unwrap(), w.project);
}

// @spec POL-PATH-003
#[test]
fn canonicalize_relative_and_chained_symlinks() {
    let w = World::new();
    let real = w.mkdir("a/real");
    symlink("real", w.home.join("a/rel")).unwrap();
    symlink(w.home.join("a/rel"), w.home.join("chain")).unwrap();
    assert_eq!(canonicalize(&w.home.join("a/rel/x")), real.join("x"));
    assert_eq!(canonicalize(&w.home.join("chain/y/z")), real.join("y/z"));
    // A dangling symlink is followed to its (missing) target, so a later-created target is the
    // path the policy talks about, as the kernel would resolve it.
    symlink(w.home.join("nowhere"), w.home.join("dangling")).unwrap();
    assert_eq!(
        canonicalize(&w.home.join("dangling/x")),
        w.home.join("nowhere/x")
    );
}

// @spec POL-PATH-004
#[test]
fn equality_and_trailing_components() {
    assert!(is_within(Path::new("/a/b/"), Path::new("/a/b"), false));
    assert!(is_within(Path::new("/a/b"), Path::new("/a/b/"), false));
    assert!(is_within(Path::new("/a"), Path::new("/"), false));
    assert!(!is_within(Path::new("/ab"), Path::new("/a"), true));
}

// @spec POL-PATH-005
#[test]
fn unlinked_protected_path_has_equal_literal_and_canonical_forms() {
    let w = World::new();
    w.mkdir(".gnupg");
    let p = merge_ok(&w, &[]);
    let g = p
        .filesystem
        .deny
        .iter()
        .find(|r| r.literal == w.home.join(".gnupg"))
        .unwrap();
    assert_eq!(g.path, g.literal);
    // Missing protected paths are still listed (by literal) so a later-created one is covered by policy checks.
    assert!(
        p.filesystem
            .deny
            .iter()
            .any(|r| r.literal == w.home.join(".aws"))
    );
}

// @spec POL-PATH-005
#[test]
fn persistence_path_via_symlink_protected_at_target() {
    let w = World::new();
    let target = w.mkdir("dotfiles/bin");
    w.mkdir(".local");
    symlink(&target, w.home.join(".local/bin")).unwrap();
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/dotfiles/bin\"]\n")],
        "POL-MERGE-005",
    );
}

// @spec POL-PATH-007
#[test]
fn dangling_symlink_grant_is_skipped_and_files_can_be_granted() {
    let w = World::new();
    symlink(w.home.join("gone"), w.home.join("link")).unwrap();
    fs::write(w.home.join("tool.cfg"), "").unwrap();
    let p = merge_ok(
        &w,
        &[(User, "[filesystem]\nread = [\"~/link\", \"~/tool.cfg\"]\n")],
    );
    assert!(
        paths(&p.filesystem.skipped)
            .iter()
            .any(|s| s.ends_with("gone") || s.ends_with("link"))
    );
    assert!(paths(&p.filesystem.read).contains(&w.home.join("tool.cfg")));
}

// @spec POL-PATH-007
#[test]
fn skipped_grants_keep_provenance() {
    let w = World::new();
    let p = merge_ok(&w, &[(User, "[filesystem]\nwrite = [\"~/later\"]\n")]);
    let s = p
        .filesystem
        .skipped
        .iter()
        .find(|r| r.path == w.home.join("later"))
        .unwrap();
    assert_eq!(s.prov.provider, "user-file");
}

fn gate(id: &str) -> String {
    format!("[[gate]]\nid = \"{id}\"\nmatch = {{ host = \"x.example\" }}\naction = \"prompt\"\n")
}

// @spec POL-MERGE-003
#[test]
fn collision_matrix() {
    let w = World::new();
    let layer = |k: LayerKind, body: &str| {
        let text = if k == Managed {
            format!("bundle_version = 1\n{body}")
        } else {
            body.to_string()
        };
        w.layer(k, &text)
    };
    let g = gate("g");
    let ok_pairs = [(Builtin, User), (Preset, User)];
    let bad_pairs = [
        (Builtin, Managed),
        (Builtin, Project),
        (Preset, Managed),
        (Preset, Project),
        (Managed, User),
        (Managed, Project),
        (User, Project),
        (Builtin, Preset),
    ];
    for (a, b) in ok_pairs {
        let p = merge_layers(&[base(&w), layer(a, &g), layer(b, &g)], &w.ctx())
            .unwrap_or_else(|e| panic!("{a:?}->{b:?}: {e}"));
        let gs: Vec<_> = p.gates.iter().filter(|x| x.value.id == "g").collect();
        assert_eq!(gs.len(), 1, "{a:?}->{b:?}");
        assert_eq!(gs[0].prov.provider, "user-file", "user entry must win");
    }
    for (a, b) in bad_pairs {
        let e = merge_layers(&[base(&w), layer(a, &g), layer(b, &g)], &w.ctx())
            .expect_err(&format!("{a:?}->{b:?}"));
        assert_eq!(e.spec, "POL-MERGE-003", "{a:?}->{b:?}");
    }
    // Distinct ids concatenate in layer order.
    let p = merge_layers(
        &[
            base(&w),
            layer(Managed, &gate("m")),
            layer(User, &gate("u")),
            layer(Project, &gate("p")),
        ],
        &w.ctx(),
    )
    .unwrap();
    let ids: Vec<_> = p
        .gates
        .iter()
        .map(|x| x.value.id.as_str())
        .filter(|i| ["m", "u", "p"].contains(i))
        .collect();
    assert_eq!(ids, ["m", "u", "p"]);
}

// @spec POL-MERGE-004
#[test]
fn nesting_with_deny_both_directions_and_equality() {
    let w = World::new();
    w.mkdir("box/inner");
    let deny = "[filesystem]\ndeny = [\"~/box\"]\n";
    merge_err(
        &w,
        &[
            (Managed, &format!("bundle_version = 1\n{deny}")),
            (User, "[filesystem]\nread = [\"~/box\"]\n"),
        ],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[
            (Managed, &format!("bundle_version = 1\n{deny}")),
            (User, "[filesystem]\nwrite = [\"~/box/inner\"]\n"),
        ],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[
            (Managed, &format!("bundle_version = 1\n{deny}")),
            (User, "[filesystem]\nread = [\"~\"]\n"),
        ],
        "POL-MERGE-004",
    );
}

// @spec POL-MERGE-004
#[cfg(target_os = "macos")]
#[test]
fn nesting_check_is_case_insensitive_on_macos_volumes() {
    let w = World::new();
    w.mkdir(".ssh");
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"~/.SSH\"]\n")],
        "POL-MERGE-004",
    );
}

// @spec POL-MERGE-005
#[test]
fn persistence_equal_file_and_ancestors() {
    let w = World::new();
    fs::write(w.home.join(".bashrc"), "").unwrap();
    w.mkdir(".config/fish");
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.bashrc\"]\n")],
        "POL-MERGE-005",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.config\"]\n")],
        "POL-MERGE-005",
    );
    // A user deny_write behaves the same as a built-in persistence path.
    w.mkdir("keep");
    merge_err(
        &w,
        &[
            (User, "[filesystem]\ndeny_write = [\"~/keep\"]\n"),
            (
                Managed,
                "bundle_version = 1\n[filesystem]\nwrite = [\"~/keep\"]\n",
            ),
        ],
        "POL-MERGE-005",
    );
    // But read of a deny_write path is fine.
    merge_ok(
        &w,
        &[(
            User,
            "[filesystem]\ndeny_write = [\"~/keep\"]\nread = [\"~/keep\"]\n",
        )],
    );
}

// @spec POL-MERGE-006
#[test]
fn deny_inside_project_via_symlink_rejected() {
    let w = World::new();
    fs::create_dir(w.project.join("data")).unwrap();
    symlink(w.project.join("data"), w.home.join("data-link")).unwrap();
    merge_err(
        &w,
        &[(User, "[filesystem]\ndeny = [\"~/data-link\"]\n")],
        "POL-MERGE-006",
    );
}

// @spec POL-MERGE-007
#[test]
fn policy_hash_covers_every_setting() {
    let w = World::new();
    let h = |extra: &[(LayerKind, &str)]| merge_ok(&w, extra).policy_hash;
    let base_hash = h(&[]);
    for (k, t) in [
        (User, "[network]\nunknown = \"prompt\"\n"),
        (User, "[ipc]\nposix_shm = true\n"),
        (User, "[network]\nloopback_ports = [3000]\n"),
        (User, "[gating]\nprotected_refs = [\"refs/heads/x\"]\n"),
        (User, "[guard]\nreview_paths = [\"a/**\"]\n"),
        (User, "[env]\npass = [\"X\"]\n"),
        (User, "[session]\nshutdown_grace = 9\n"),
        (User, "[gating]\nprompt_timeout = 99\n"),
        (User, &gate("z")),
        (
            User,
            "[[credentials]]\nname = \"c\"\nsource = \"env:C\"\ndestinations = [\"c.example\"]\n",
        ),
    ] {
        assert_ne!(h(&[(k, t)]), base_hash, "hash ignores: {t}");
    }
}

// @spec POL-MERGE-010
#[test]
fn unknown_from_managed_deny_cannot_be_reopened() {
    let w = World::new();
    let p = merge_ok(
        &w,
        &[
            (
                Managed,
                "bundle_version = 1\n[network]\nunknown = \"deny\"\n",
            ),
            (User, "[network]\nunknown = \"prompt\"\n"),
        ],
    );
    assert_eq!(p.network.unknown, Unknown::Deny);
}

// @spec POL-PROV-002
#[test]
fn provider_list_order_is_layer_order_for_merge() {
    let w = World::new();
    w.write_user_config(
        "[[gate]]\nid = \"g\"\nmatch = { host = \"x.example\" }\naction = \"prompt\"\n",
    );
    w.write_project_file(&gate("g"));
    // Default list with user before project: the project collides with the user entry.
    let ctx = w.ctx();
    let store = sandbox_core::policy::trust::TrustStore::open(&w.loc.state_dir).unwrap();
    store.set(&w.project, gate("g").as_bytes()).unwrap();
    struct Yes;
    impl sandbox_core::policy::trust::Reviewer for Yes {
        fn approve(&mut self, _: &sandbox_core::policy::trust::ReviewRequest) -> bool {
            true
        }
        fn confirm_removal(&mut self, _: &Path) -> bool {
            true
        }
    }
    let providers = Resolver::default_providers(&ctx, Box::new(Yes)).unwrap();
    let e = Resolver { providers }
        .resolve(&ctx, &mut NoHooks)
        .unwrap_err();
    assert_eq!(e.spec, "POL-MERGE-003");
}

// @spec POL-PROV-004
#[test]
fn errors_from_resolution_name_source_position() {
    let w = World::new();
    w.mkdir(".ssh");
    let ctx = w.ctx();
    let e = resolve(
        &w,
        &ctx,
        vec![
            Box::new(BuiltinProvider),
            Fixed::new("user-file", User, "\n[filesystem]\nread = [\"~/.ssh\"]\n"),
        ],
    )
    .unwrap_err();
    assert_eq!(e.spec, "POL-MERGE-004");
    assert_eq!(e.line, Some(3));
}

// @spec POL-PROV-005, POL-FILE-004
#[test]
fn unknown_preset_hint_is_an_error() {
    let w = World::new();
    let e = base_layer(
        &w.loc,
        Platform::host(),
        &EnvSnapshot::default(),
        Some("vim"),
    )
    .unwrap_err();
    assert_eq!(e.spec, "POL-FILE-004");
}

// @spec POL-PROV-005
#[test]
fn hint_and_explicit_extends_both_apply_once() {
    let w = World::new();
    let mut ctx = w.ctx();
    ctx.preset_hint = Some("claude-code".into());
    let p = resolve(
        &w,
        &ctx,
        vec![
            Box::new(BuiltinProvider),
            Fixed::new("user-file", User, "extends = [\"claude-code\", \"node\"]\n"),
        ],
    )
    .unwrap();
    assert_eq!(
        p.presets,
        ["claude-code", "registries", "node"],
        "a preset applies once, in first-listed order"
    );
}

// @spec POL-PROV-007
#[test]
fn catalog_entry_contents_come_from_the_catalog() {
    let w = World::new();
    let env = EnvSnapshot::from_pairs([("ANTHROPIC_API_KEY", "sk-ant-x")]);
    let b = base_layer(&w.loc, Platform::host(), &env, None).unwrap();
    let c = &b.credentials[0].value;
    assert_eq!(c.source, "env:ANTHROPIC_API_KEY");
    assert_eq!(c.prefix.as_deref(), Some("sk-ant-"));
    assert_eq!(
        c.destinations
            .iter()
            .map(|d| d.host.as_str())
            .collect::<Vec<_>>(),
        ["api.anthropic.com"]
    );
    // GITHUB_TOKEN wins over GH_TOKEN when both exist; still one entry.
    let env = EnvSnapshot::from_pairs([("GITHUB_TOKEN", "a"), ("GH_TOKEN", "b")]);
    let b = base_layer(&w.loc, Platform::host(), &env, None).unwrap();
    let gh: Vec<_> = b
        .credentials
        .iter()
        .filter(|c| c.value.name == "github")
        .collect();
    assert_eq!(gh.len(), 1);
    assert_eq!(gh[0].value.source, "env:GITHUB_TOKEN");
}

// @spec POL-PROJ-005
#[test]
fn project_layer_own_rules_stay_restricted_even_next_to_presets() {
    let w = World::new();
    let ctx = w.ctx();
    let e = resolve(
        &w,
        &ctx,
        vec![
            Box::new(BuiltinProvider),
            Fixed::new(
                "project-file",
                Project,
                "extends = [\"rust\"]\n[filesystem]\nwrite = [\"~/.cargo/registry\"]\n",
            ),
        ],
    );
    assert_eq!(e.unwrap_err().spec, "POL-PROJ-003");
}

// ================================================================== review round 2

// @spec POL-MERGE-005, POL-PATH-004
#[cfg(target_os = "macos")]
#[test]
fn persistence_paths_match_case_insensitively_on_macos() {
    let w = World::new();
    fs::write(w.home.join(".zshrc"), "").unwrap();
    w.mkdir(".local/bin");
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.ZSHRC\"]\n")],
        "POL-MERGE-005",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.Local/Bin\"]\n")],
        "POL-MERGE-005",
    );
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"~/.LOCAL\"]\n")],
        "POL-MERGE-005",
    );
}

// @spec POL-MERGE-004, POL-PATH-003
#[test]
fn innocent_looking_project_symlink_into_protected_dir_is_caught_after_canonicalization() {
    let w = World::new();
    let ssh = w.mkdir(".ssh");
    symlink(&ssh, w.project.join("innocent-link")).unwrap();
    merge_err(
        &w,
        &[(User, "[filesystem]\nread = [\"{project}/innocent-link\"]\n")],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(
            Project,
            "[filesystem]\nread = [\"{project}/innocent-link\"]\n",
        )],
        "POL-MERGE-004",
    );
    merge_err(
        &w,
        &[(
            User,
            "[filesystem]\nread = [\"{project}/innocent-link/id_ed25519\"]\n",
        )],
        "POL-MERGE-004",
    );
    let e = merge(
        &w,
        &[(
            Project,
            "[filesystem]\nwrite = [\"{project}/innocent-link\"]\n",
        )],
    )
    .unwrap_err();
    assert!(e.spec == "POL-MERGE-004" || e.spec == "POL-PROJ-003", "{e}");
    // A symlink to a harmless dir is fine and resolves to its target.
    let ok = w.mkdir("shared");
    symlink(&ok, w.project.join("shared-link")).unwrap();
    let p = merge_ok(
        &w,
        &[(User, "[filesystem]\nread = [\"{project}/shared-link\"]\n")],
    );
    assert!(paths(&p.filesystem.read).contains(&ok));
}

// @spec POL-MERGE-005, POL-PATH-003
#[test]
fn project_symlink_into_persistence_path_cannot_be_written() {
    let w = World::new();
    let bin = w.mkdir(".local/bin");
    symlink(&bin, w.project.join("tools")).unwrap();
    merge_err(
        &w,
        &[(User, "[filesystem]\nwrite = [\"{project}/tools\"]\n")],
        "POL-MERGE-005",
    );
}

/// CI's hosted runners and kernel VMs aren't the reference hardware: `MUZZLE_PERF_RELAX=N`
/// multiplies the budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

// ------------------------------------------------------------------ POL-LEG

// @spec POL-LEG-001
#[test]
fn leg_001_legacy_dirs_sealed() {
    let w = World::new();
    let b = base(&w);
    for d in [&w.loc.config_dir, &w.loc.state_dir, &w.loc.cache_dir] {
        let legacy = d.with_file_name("airlock");
        assert!(
            b.filesystem
                .deny
                .iter()
                .any(|r| Path::new(&r.value) == legacy),
            "{} must be protected: it holds the old CA key, placeholder key and audit logs",
            legacy.display()
        );
    }
}

// @spec POL-LEG-003
#[test]
fn leg_003_legacy_user_config_refused_until_moved() {
    let w = World::new();
    let old = w.loc.config_dir.with_file_name("airlock");
    fs::create_dir_all(&old).unwrap();
    fs::write(
        old.join("config.toml"),
        "[network]\nallow = [\"a.example\"]\n",
    )
    .unwrap();
    let providers = || -> Vec<Box<dyn PolicyProvider>> {
        vec![
            Box::new(BuiltinProvider),
            Box::new(sandbox_core::policy::providers::UserFileProvider),
        ]
    };
    let e = resolve(&w, &w.ctx(), providers()).unwrap_err();
    assert_eq!(e.spec, "POL-LEG-003");
    let new = w.loc.config_dir.join("config.toml");
    assert!(
        e.message
            .contains(&old.join("config.toml").display().to_string())
            && e.message.contains(&new.display().to_string()),
        "{}",
        e.message
    );
    // Once the new file exists, the old one is ignored.
    w.write_user_config("[network]\nallow = [\"b.example\"]\n");
    resolve(&w, &w.ctx(), providers()).unwrap();
}

// @spec DASH-PR-006, POL-FILE-008
#[test]
fn dash_prompt_timeout_resolves_from_the_user_layer() {
    let w = World::new();
    assert_eq!(merge_ok(&w, &[]).dash_prompt_timeout, None);
    assert_eq!(
        merge_ok(&w, &[(User, "[dash]\nprompt_timeout = 900\n")]).dash_prompt_timeout,
        Some(900)
    );
}

// @spec POL-MERGE-007
#[test]
fn policy_hash_covers_the_dash_timeout() {
    let w = World::new();
    let a = merge_ok(&w, &[]).policy_hash;
    let b = merge_ok(&w, &[(User, "[dash]\nprompt_timeout = 900\n")]).policy_hash;
    let c = merge_ok(&w, &[(User, "[dash]\nprompt_timeout = 901\n")]).policy_hash;
    assert_ne!(a, b);
    assert_ne!(b, c);
}

// @spec DASH-ATT-013
#[test]
fn dash_detach_key_resolves_from_the_user_layer_and_is_not_policy() {
    let w = World::new();
    assert_eq!(merge_ok(&w, &[]).dash_detach_key, None);
    let r = merge_ok(&w, &[(User, "[dash]\ndetach_key = \"ctrl-b\"\n")]);
    assert_eq!(r.dash_detach_key.as_deref(), Some("ctrl-b"));
    // A client-side key binding changes nothing the sandbox enforces: the policy hash (and so
    // trust and --trust-policy pins) is unaffected.
    assert_eq!(r.policy_hash, merge_ok(&w, &[]).policy_hash);
}
