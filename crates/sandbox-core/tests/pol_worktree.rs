//! POL-ROOT-004 to -008, POL-MERGE-006 and POL-TRUST-012: a linked `git worktree` as the
//! project. Its repository's common dir is granted for writing, or the session doesn't start.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use common::World;
use sandbox_core::policy::builtin::BuiltinProvider;
use sandbox_core::policy::resolve::NoHooks;
use sandbox_core::policy::trust::repo_key;
use sandbox_core::policy::{
    LayerKind, LoadContext, PolicyError, PolicyLayer, PolicyProvider, ResolvedPolicy, Resolver,
    TrustClass, parse_layer,
};

const PROV: &str = "builtin:linked worktree";

/// A linked worktree `<home>/<name>` of the repository whose git dir is `common`, written the way
/// `git worktree add` writes it (absolute paths both ways).
fn worktree_of(w: &World, common: &Path, name: &str) -> PathBuf {
    let wt = w.home.join(name);
    fs::create_dir_all(&wt).unwrap();
    let admin = common.join("worktrees").join(name);
    fs::create_dir_all(&admin).unwrap();
    fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    fs::write(admin.join("HEAD"), "ref: refs/heads/x\n").unwrap();
    wt
}

/// The world's own repository (`<home>/work/repo/.git`) with a linked worktree `<home>/<name>`.
fn worktree(w: &World, name: &str) -> (PathBuf, PathBuf) {
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    (worktree_of(w, &common, name), common)
}

fn ctx_at(w: &World, root: &Path) -> LoadContext {
    LoadContext {
        project_root: root.to_path_buf(),
        ..w.ctx()
    }
}

fn resolve_at(
    w: &World,
    root: &Path,
    extra: Vec<Box<dyn PolicyProvider>>,
) -> Result<ResolvedPolicy, PolicyError> {
    let mut providers: Vec<Box<dyn PolicyProvider>> = vec![Box::new(BuiltinProvider)];
    providers.extend(extra);
    Resolver { providers }.resolve(&ctx_at(w, root), &mut NoHooks)
}

#[track_caller]
fn resolve_ok(w: &World, root: &Path) -> ResolvedPolicy {
    resolve_at(w, root, vec![]).unwrap_or_else(|e| panic!("{e}"))
}

#[track_caller]
fn resolve_err(w: &World, root: &Path) -> PolicyError {
    match resolve_at(w, root, vec![]) {
        Ok(_) => panic!("expected the session start to fail for {}", root.display()),
        Err(e) => e,
    }
}

/// The write grants that came from the linked-worktree rule.
fn worktree_grants(p: &ResolvedPolicy) -> Vec<PathBuf> {
    p.filesystem
        .write
        .iter()
        .filter(|r| r.prov.source == PROV)
        .map(|r| r.path.clone())
        .collect()
}

fn writes(p: &ResolvedPolicy) -> Vec<PathBuf> {
    p.filesystem.write.iter().map(|r| r.path.clone()).collect()
}

/// A user layer with fixed TOML.
struct UserToml(String);
impl PolicyProvider for UserToml {
    fn id(&self) -> &str {
        "user"
    }
    fn trust(&self) -> TrustClass {
        TrustClass::Trusted
    }
    fn load(&self, _ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError> {
        let src = sandbox_core::policy::Source {
            provider: "user".into(),
            location: "user:test".into(),
        };
        let mut l = parse_layer(self.0.as_bytes(), LayerKind::User, src)?;
        l.kind = Some(LayerKind::User);
        Ok(vec![l])
    }
}

// ------------------------------------------------------------------------------- POL-ROOT-004

// @spec POL-ROOT-004
#[test]
fn root_004_linked_worktree_grants_its_common_dir_only() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    let p = resolve_ok(&w, &wt);
    assert_eq!(
        worktree_grants(&p),
        std::slice::from_ref(&common),
        "{:?}",
        writes(&p)
    );
    // Nothing else of the repository: not the main checkout, not the admin dir by itself.
    assert!(!writes(&p).contains(&w.project), "{:?}", writes(&p));
    assert!(
        !writes(&p)
            .iter()
            .any(|g| g != &common && g.starts_with(&w.project)),
        "{:?}",
        writes(&p)
    );
    // The project itself keeps its ordinary grant.
    assert!(writes(&p).contains(&wt), "{:?}", writes(&p));
}

// @spec POL-ROOT-004
#[test]
fn root_004_ordinary_checkout_and_plain_dir_get_no_extra_grant() {
    let w = World::new();
    assert_eq!(
        worktree_grants(&resolve_ok(&w, &w.project)),
        Vec::<PathBuf>::new()
    );
    let plain = w.mkdir("plain");
    assert_eq!(
        worktree_grants(&resolve_ok(&w, &plain)),
        Vec::<PathBuf>::new()
    );
}

// @spec POL-ROOT-004
#[test]
fn root_004_relative_paths_resolve_against_their_own_file() {
    // git 2.48+ with worktree.useRelativePaths writes both pointers relative.
    let w = World::new();
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    let wt = w.home.join("rel");
    fs::create_dir_all(&wt).unwrap();
    let admin = common.join("worktrees/rel");
    fs::create_dir_all(&admin).unwrap();
    // <home>/rel/.git → <home>/work/repo/.git/worktrees/rel
    fs::write(wt.join(".git"), "gitdir: ../work/repo/.git/worktrees/rel\n").unwrap();
    // <home>/work/repo/.git/worktrees/rel/gitdir → <home>/rel/.git
    fs::write(admin.join("gitdir"), "../../../../../rel/.git\n").unwrap();
    fs::write(admin.join("commondir"), "../..\n").unwrap();
    assert_eq!(
        worktree_grants(&resolve_ok(&w, &wt)),
        std::slice::from_ref(&common)
    );
}

// @spec POL-ROOT-004
#[test]
fn root_004_checkout_reached_through_a_symlink() {
    let w = World::new();
    let (wt, common) = worktree(&w, "real");
    // git recorded the path through a symlink; the project is its canonical form.
    let link = w.home.join("via-link");
    symlink(&wt, &link).unwrap();
    fs::write(
        common.join("worktrees/real/gitdir"),
        format!("{}\n", link.join(".git").display()),
    )
    .unwrap();
    assert_eq!(worktree_grants(&resolve_ok(&w, &wt)), [common]);
}

// @spec POL-ROOT-004
#[test]
fn root_004_commondir_file_is_not_consulted() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    let elsewhere = w.mkdir("elsewhere");
    fs::write(
        common.join("worktrees/wt1/commondir"),
        format!("{}\n", elsewhere.display()),
    )
    .unwrap();
    let p = resolve_ok(&w, &wt);
    assert_eq!(worktree_grants(&p), [common]);
    assert!(!writes(&p).contains(&elsewhere));
}

// @spec POL-ROOT-004
#[test]
fn root_004_policy_explain_provenance() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    let p = resolve_ok(&w, &wt);
    let r = p
        .filesystem
        .write
        .iter()
        .find(|r| r.path == common)
        .expect("grant");
    assert_eq!(
        (r.prov.provider.as_str(), r.prov.source.as_str()),
        ("builtin", PROV)
    );
}

// ------------------------------------------------------------------------------- POL-ROOT-005

// @spec POL-ROOT-005
#[test]
fn root_005_broken_back_pointer_stops_the_session() {
    let w = World::new();
    let (wt, common) = worktree(&w, "moved");
    let admin = common.join("worktrees/moved");
    // The checkout was moved: git's back-pointer names the old place.
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", w.home.join("old-place/.git").display()),
    )
    .unwrap();
    let e = resolve_err(&w, &wt);
    assert_eq!(e.spec, "POL-ROOT-005", "{e}");
    assert!(e.message.contains("git worktree repair"), "{}", e.message);
    assert!(
        e.message.contains(&admin.display().to_string()),
        "names the gitdir: {}",
        e.message
    );
}

// @spec POL-ROOT-005
#[test]
fn root_005_missing_admin_dir_or_back_pointer() {
    let w = World::new();
    // The repository was moved: the `.git` file names an admin dir that no longer exists.
    let wt = w.mkdir("orphan");
    let gone = w.home.join("gone/.git/worktrees/orphan");
    fs::write(wt.join(".git"), format!("gitdir: {}\n", gone.display())).unwrap();
    assert_eq!(resolve_err(&w, &wt).spec, "POL-ROOT-005");
    // The admin dir exists but has no `gitdir` file (a forged pointer).
    let (wt2, common) = worktree(&w, "forged");
    fs::remove_file(common.join("worktrees/forged/gitdir")).unwrap();
    assert_eq!(resolve_err(&w, &wt2).spec, "POL-ROOT-005");
}

// ------------------------------------------------------------------------------- POL-ROOT-006

/// A repository whose git dir is `common` (created), with a worktree `<home>/<name>`.
fn repo_at(w: &World, common: &Path, name: &str) -> PathBuf {
    fs::create_dir_all(common).unwrap();
    let common = fs::canonicalize(common).unwrap();
    worktree_of(w, &common, name)
}

#[track_caller]
fn refused(w: &World, wt: &Path, common: &Path, reason: &str) {
    let e = resolve_err(w, wt);
    assert_eq!(e.spec, "POL-ROOT-006", "{e}");
    let c = fs::canonicalize(common).unwrap();
    assert!(
        e.message.contains(&c.display().to_string()),
        "{}",
        e.message
    );
    assert!(e.message.contains(reason), "{reason:?} in {}", e.message);
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_in_a_protected_path() {
    let w = World::new();
    let common = w.home.join(".ssh/keys-repo/.git");
    let wt = repo_at(&w, &common, "wt-ssh");
    refused(&w, &wt, &common, "protected");
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_in_a_persistence_path() {
    let w = World::new();
    let common = w.home.join(".config/git/dotfiles/.git");
    let wt = repo_at(&w, &common, "wt-git");
    refused(&w, &wt, &common, "persistence");
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_contains_muzzles_dirs() {
    let w = World::new();
    // A "git dir" at ~/.local/state holds muzzle's state dir and no protected or persistence path.
    let common = w.home.join(".local/state");
    let wt = repo_at(&w, &common, "wt-local");
    refused(&w, &wt, &common, "muzzle");
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_contains_a_protected_path() {
    let w = World::new();
    // ~/.docker holds a protected file (~/.docker/config.json) and nothing else sealed.
    let common = w.home.join(".docker");
    fs::create_dir_all(&common).unwrap();
    fs::write(common.join("config.json"), "{}").unwrap();
    let wt = repo_at(&w, &common, "wt-docker");
    refused(&w, &wt, &common, "protected");
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_is_home_or_above() {
    let w = World::new();
    let wt = repo_at(&w, &w.home, "wt-home");
    refused(&w, &wt, &w.home, "home");
    let above = w.home.parent().unwrap().to_path_buf();
    let wt = repo_at(&w, &above, "wt-above");
    refused(&w, &wt, &above, "home");
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_under_tmp_is_granted() {
    // Not refused on either OS: on Linux a grant under /tmp turns the private /tmp off
    // (LNX), so the repository stays visible to the agent.
    let w = World::new();
    let d = tempfile::Builder::new()
        .prefix("muzzle-wt-")
        .tempdir_in("/tmp")
        .unwrap();
    let common = d.path().join("repo/.git");
    let wt = repo_at(&w, &common, "wt-tmp");
    let c = fs::canonicalize(&common).unwrap();
    assert_eq!(worktree_grants(&resolve_ok(&w, &wt)), [c]);
}

// ------------------------------------------------------------------------------- POL-ROOT-007

// @spec POL-ROOT-007
#[test]
fn root_007_submodule_gitdir_gets_no_grant_and_starts() {
    let w = World::new();
    let modules = w.project.join(".git/modules/sub");
    fs::create_dir_all(&modules).unwrap();
    let sub = w.mkdir("work/repo/sub");
    fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
    let p = resolve_ok(&w, &sub);
    assert_eq!(worktree_grants(&p), Vec::<PathBuf>::new());
    let m = fs::canonicalize(&modules).unwrap();
    assert!(!writes(&p).contains(&m), "{:?}", writes(&p));
}

// ------------------------------------------------------------------------------- POL-ROOT-008

// @spec POL-ROOT-008
#[test]
fn root_008_decided_once_from_the_start_state() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    let p = resolve_ok(&w, &wt);
    // Repointing `.git` afterwards changes nothing already resolved...
    let other = w.mkdir("other/.git/worktrees/wt1");
    fs::write(wt.join(".git"), format!("gitdir: {}\n", other.display())).unwrap();
    assert_eq!(worktree_grants(&p), std::slice::from_ref(&common));
    // ...and the resolved policy carries the grant as a plain path, not a pointer to re-read.
    assert!(p.filesystem.write.iter().any(|r| r.path == common));
}

// ------------------------------------------------------------------------------- POL-MERGE-006

// @spec POL-MERGE-006
#[test]
fn merge_006_no_denies_inside_the_common_dir() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    fs::create_dir_all(common.join("hooks")).unwrap();
    for toml in [
        format!(
            "[filesystem]\ndeny = [{:?}]\n",
            common.join("hooks").display().to_string()
        ),
        format!(
            "[filesystem]\ndeny_write = [{:?}]\n",
            common.join("config").display().to_string()
        ),
    ] {
        match resolve_at(
            &w,
            &wt,
            vec![Box::new(UserToml(format!("version = 1\n{toml}")))],
        ) {
            Ok(_) => panic!("accepted {toml}"),
            Err(e) => assert_eq!(e.spec, "POL-MERGE-006", "{e}"),
        }
    }
    // Outside a granted common dir, the same deny is fine.
    let elsewhere = w.mkdir("elsewhere");
    let toml = format!(
        "version = 1\n[filesystem]\ndeny = [{:?}]\n",
        elsewhere.display().to_string()
    );
    resolve_at(&w, &wt, vec![Box::new(UserToml(toml))]).unwrap();
}

// ------------------------------------------------------------------------------- POL-TRUST-012

// @spec POL-TRUST-012
#[test]
fn trust_012_relative_back_pointer_resolves_against_its_file() {
    let w = World::new();
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    let wt = w.home.join("rel");
    fs::create_dir_all(&wt).unwrap();
    let admin = common.join("worktrees/rel");
    fs::create_dir_all(&admin).unwrap();
    fs::write(wt.join(".git"), "gitdir: ../work/repo/.git/worktrees/rel\n").unwrap();
    fs::write(admin.join("gitdir"), "../../../../../rel/.git\n").unwrap();
    // The supervisor's own current directory must not matter.
    let _cwd = std::env::set_current_dir(&w.tmp);
    assert_eq!(repo_key(&wt), Some(common));
}

// ------------------------------------------------------------------------------- more cases

/// Run git in `dir` with a fixed identity.
fn git(dir: &Path, args: &[&str]) {
    let o = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

// @spec POL-ROOT-004
#[test]
fn root_004_real_git_worktree_add() {
    let w = World::new();
    fs::remove_dir_all(w.project.join(".git")).unwrap();
    git(&w.project, &["init", "-q"]);
    git(&w.project, &["commit", "-q", "--allow-empty", "-m", "a"]);
    let wt = w.home.join("lane1");
    git(
        &w.project,
        &["worktree", "add", "-q", "-b", "lane1", wt.to_str().unwrap()],
    );
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    assert_eq!(worktree_grants(&resolve_ok(&w, &wt)), [common]);
}

// @spec POL-ROOT-004
#[test]
fn root_004_bare_repository_as_the_common_dir() {
    let w = World::new();
    let bare = w.home.join("srv/app.git");
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    git(&w.home.join("srv"), &["init", "-q", "--bare", "app.git"]);
    let seed = w.mkdir("seed");
    git(&seed, &["init", "-q", "-b", "main"]);
    git(&seed, &["commit", "-q", "--allow-empty", "-m", "a"]);
    git(&seed, &["push", "-q", bare.to_str().unwrap(), "main"]);
    let wt = w.home.join("bare-wt");
    git(
        &bare,
        &["worktree", "add", "-q", wt.to_str().unwrap(), "main"],
    );
    let common = fs::canonicalize(&bare).unwrap();
    assert_eq!(worktree_grants(&resolve_ok(&w, &wt)), [common]);
}

// @spec POL-ROOT-004
#[test]
fn root_004_worktree_inside_the_main_checkout() {
    // Claude Code's own pattern: <repo>/.claude/worktrees/<name>.
    let w = World::new();
    fs::remove_dir_all(w.project.join(".git")).unwrap();
    git(&w.project, &["init", "-q"]);
    git(&w.project, &["commit", "-q", "--allow-empty", "-m", "a"]);
    let wt = w.project.join(".claude/worktrees/agent-a");
    fs::create_dir_all(wt.parent().unwrap()).unwrap();
    git(
        &w.project,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "agent-a",
            wt.to_str().unwrap(),
        ],
    );
    let common = fs::canonicalize(w.project.join(".git")).unwrap();
    let p = resolve_ok(&w, &wt);
    assert_eq!(worktree_grants(&p), [common]);
    assert!(
        !writes(&p).contains(&w.project),
        "not the enclosing checkout"
    );
}

// @spec POL-ROOT-004
#[test]
fn root_004_back_pointer_with_crlf_and_dotdot_components() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    fs::write(
        common.join("worktrees/wt1/gitdir"),
        format!("{}\r\n", wt.join(".git").display()),
    )
    .unwrap();
    fs::write(
        wt.join(".git"),
        format!("gitdir: {}/worktrees/../worktrees/wt1\n", common.display()),
    )
    .unwrap();
    assert_eq!(worktree_grants(&resolve_ok(&w, &wt)), [common]);
}

// @spec POL-ROOT-005
#[test]
fn root_005_back_pointer_naming_the_checkout_not_its_git_file() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    fs::write(
        common.join("worktrees/wt1/gitdir"),
        format!("{}\n", wt.display()),
    )
    .unwrap();
    assert_eq!(resolve_err(&w, &wt).spec, "POL-ROOT-005");
}

// @spec POL-ROOT-007
#[test]
fn root_007_malformed_git_files_start_without_a_grant() {
    let w = World::new();
    for (name, body) in [
        ("empty", String::new()),
        ("no-prefix", "/somewhere/.git/worktrees/x\n".to_string()),
        ("garbage", "\u{0}\u{1}not git\n".to_string()),
        ("huge", format!("gitdir: {}\n", "a/".repeat(5000))),
    ] {
        let d = w.mkdir(&format!("malformed-{name}"));
        fs::write(d.join(".git"), body).unwrap();
        let p = resolve_ok(&w, &d);
        assert_eq!(worktree_grants(&p), Vec::<PathBuf>::new(), "{name}");
    }
}

// Attack: the agent builds a fake "repository" inside its own project and points `.git` at it.
// The grant can only land on what the project already covers.
// @spec POL-ROOT-004
#[test]
fn root_004_attack_forged_worktree_inside_the_project() {
    let w = World::new();
    let (wt, _common) = worktree(&w, "wt1");
    let fake = wt.join("fake");
    let admin = fake.join("worktrees/x");
    fs::create_dir_all(&admin).unwrap();
    fs::write(
        admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
    let p = resolve_ok(&w, &wt);
    for g in worktree_grants(&p) {
        assert!(
            g.starts_with(&wt),
            "grant outside the project: {}",
            g.display()
        );
    }
}

// Attack: a symlink in the project leads into a protected dir holding a real-looking repository.
// @spec POL-ROOT-006
#[test]
fn root_006_attack_common_dir_reached_through_a_symlink_into_ssh() {
    let w = World::new();
    let real = w.home.join(".ssh/repo/.git");
    fs::create_dir_all(&real).unwrap();
    let link = w.home.join("innocent");
    symlink(w.home.join(".ssh/repo"), &link).unwrap();
    let wt = worktree_of(&w, &link.join(".git"), "wt-link");
    let e = resolve_err(&w, &wt);
    assert_eq!(e.spec, "POL-ROOT-006", "{e}");
    assert!(e.message.contains("protected"), "{}", e.message);
}

// @spec POL-ROOT-006
#[test]
fn root_006_common_dir_inside_muzzles_own_state() {
    let w = World::new();
    let common = w.loc.state_dir.join("sneaky/.git");
    let wt = repo_at(&w, &common, "wt-state");
    assert_eq!(resolve_err(&w, &wt).spec, "POL-ROOT-006");
}

// @spec POL-ROOT-006
#[cfg(target_os = "macos")]
#[test]
fn root_006_case_variant_of_a_protected_path_on_macos() {
    let w = World::new();
    fs::create_dir_all(w.home.join(".ssh")).unwrap();
    let common = w.home.join(".SSH/r/.git");
    let wt = repo_at(&w, &common, "wt-case");
    assert_eq!(resolve_err(&w, &wt).spec, "POL-ROOT-006");
}

// @spec POL-MERGE-006
#[test]
fn merge_006_deny_on_the_common_dir_itself_and_from_the_project_layer() {
    let w = World::new();
    let (wt, common) = worktree(&w, "wt1");
    let toml = format!(
        "version = 1\n[filesystem]\ndeny = [{:?}]\n",
        common.display().to_string()
    );
    match resolve_at(&w, &wt, vec![Box::new(UserToml(toml))]) {
        Ok(_) => panic!("accepted a deny on the common dir"),
        Err(e) => assert_eq!(e.spec, "POL-MERGE-006", "{e}"),
    }
}

// @spec POL-PERF-001
#[test]
#[ignore = "timing: run with --release --ignored on the reference hardware (make bench)"]
fn perf_001_resolution_in_a_worktree_under_200_us() {
    let w = World::new();
    let (wt, _) = worktree(&w, "wt1");
    let ctx = ctx_at(&w, &wt);
    let r = Resolver {
        providers: vec![Box::new(BuiltinProvider)],
    };
    let mut samples: Vec<u128> = (0..200)
        .map(|_| {
            let t = std::time::Instant::now();
            r.resolve(&ctx, &mut NoHooks).unwrap();
            t.elapsed().as_micros()
        })
        .collect();
    samples.sort();
    let p50 = samples[samples.len() / 2];
    assert!(p50 <= 200, "p50 {p50} µs > 200 µs");
}
