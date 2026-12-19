//! POL-LOC (resolved locations, integrity) and POL-ROOT (project root discovery).

mod common;

use std::ffi::CStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::World;
use sandbox_core::policy::locations::{
    Accounts, ExpectedType, IntegrityItem, check_integrity, check_integrity_with, integrity_items,
};
use sandbox_core::policy::root::discover_project_root;
use sandbox_core::policy::{EnvSnapshot, Locations};

fn passwd_home() -> PathBuf {
    // SAFETY: getpwuid returns a pointer to static storage; we copy out immediately.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        assert!(!pw.is_null());
        PathBuf::from(CStr::from_ptr((*pw).pw_dir).to_str().unwrap())
    }
}

// @spec POL-LOC-001
#[test]
fn home_comes_from_password_database() {
    assert_eq!(Locations::home_from_passwd().unwrap(), passwd_home());
}

// @spec POL-LOC-001
#[test]
fn resolve_ignores_home_variable() {
    let env = EnvSnapshot::from_pairs([("HOME", "/evil")]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(loc.home, PathBuf::from("/home/u"));
    for d in [&loc.config_dir, &loc.state_dir, &loc.cache_dir] {
        assert!(!d.starts_with("/evil"), "{d:?} derived from $HOME");
    }
}

// The XDG cache and data homes behind `{cache_home}` and `{data_home}`: the variable when it is
// absolute, otherwise the default under home, on both platforms.
// @spec POL-PATH-008
#[test]
fn xdg_cache_and_data_homes() {
    let loc = Locations::resolve(Path::new("/home/u"), &EnvSnapshot::default());
    assert_eq!(loc.cache_home, PathBuf::from("/home/u/.cache"));
    assert_eq!(loc.data_home, PathBuf::from("/home/u/.local/share"));
    let env = EnvSnapshot::from_pairs([
        ("XDG_CACHE_HOME", "/var/cache/u"),
        ("XDG_DATA_HOME", "/data/u/"),
    ]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(loc.cache_home, PathBuf::from("/var/cache/u"));
    assert_eq!(loc.data_home, PathBuf::from("/data/u"));
    assert_eq!(loc.cache_dir, PathBuf::from("/var/cache/u/muzzle"));
    let env = EnvSnapshot::from_pairs([("XDG_CACHE_HOME", "rel/cache"), ("XDG_DATA_HOME", "")]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(
        loc.cache_home,
        PathBuf::from("/home/u/.cache"),
        "relative ignored"
    );
    assert_eq!(loc.data_home, PathBuf::from("/home/u/.local/share"));
}

// @spec POL-LOC-002, POL-LOC-003, POL-LOC-007
#[test]
fn xdg_defaults() {
    let loc = Locations::resolve(Path::new("/home/u"), &EnvSnapshot::default());
    assert_eq!(loc.config_dir, PathBuf::from("/home/u/.config/muzzle"));
    assert_eq!(loc.state_dir, PathBuf::from("/home/u/.local/state/muzzle"));
    assert_eq!(loc.cache_dir, PathBuf::from("/home/u/.cache/muzzle"));
}

// @spec POL-LOC-002, POL-LOC-003, POL-LOC-007
#[test]
fn xdg_absolute_values_are_honored() {
    let env = EnvSnapshot::from_pairs([
        ("XDG_CONFIG_HOME", "/x/cfg"),
        ("XDG_STATE_HOME", "/x/state"),
        ("XDG_CACHE_HOME", "/x/cache"),
    ]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(loc.config_dir, PathBuf::from("/x/cfg/muzzle"));
    assert_eq!(loc.state_dir, PathBuf::from("/x/state/muzzle"));
    assert_eq!(loc.cache_dir, PathBuf::from("/x/cache/muzzle"));
}

// @spec POL-LOC-002, POL-LOC-003, POL-LOC-007
#[test]
fn xdg_relative_values_are_ignored() {
    let env = EnvSnapshot::from_pairs([
        ("XDG_CONFIG_HOME", "cfg"),
        ("XDG_STATE_HOME", "./state"),
        ("XDG_CACHE_HOME", ""),
    ]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(loc.config_dir, PathBuf::from("/home/u/.config/muzzle"));
    assert_eq!(loc.state_dir, PathBuf::from("/home/u/.local/state/muzzle"));
    assert_eq!(loc.cache_dir, PathBuf::from("/home/u/.cache/muzzle"));
}

// @spec POL-LOC-008
#[test]
fn xdg_values_are_normalized() {
    // macOS's $TMPDIR ends in '/', so "$TMPDIR/x" has a doubled separator.
    let env = EnvSnapshot::from_pairs([
        ("XDG_CONFIG_HOME", "/var/T//b/./cfg/"),
        ("XDG_STATE_HOME", "/var/T//b/state"),
        ("XDG_CACHE_HOME", "//var/T/b//cache//"),
    ]);
    let loc = Locations::resolve(Path::new("/home//u/"), &env);
    let raw = |p: &Path| p.as_os_str().to_str().unwrap().to_string();
    assert_eq!(raw(&loc.config_dir), "/var/T/b/cfg/muzzle");
    assert_eq!(raw(&loc.state_dir), "/var/T/b/state/muzzle");
    assert_eq!(raw(&loc.cache_dir), "/var/T/b/cache/muzzle");
    assert_eq!(raw(&loc.home), "/home/u");
}

// @spec POL-LOC-004
#[test]
fn muzzle_dirs_inside_project_tmp_or_write_grant_abort() {
    let w = World::new();
    assert!(w.loc.check_placement(&w.project, &w.tmp, &[]).is_ok());

    let mut inside_project = w.loc.clone();
    inside_project.state_dir = w.project.join(".state/muzzle");
    let e = inside_project
        .check_placement(&w.project, &w.tmp, &[])
        .unwrap_err();
    assert_eq!(e.spec, "POL-LOC-004");
    assert!(
        e.message.contains(".state/muzzle"),
        "error should name the dir: {e}"
    );

    let mut inside_tmp = w.loc.clone();
    inside_tmp.config_dir = w.tmp.join("cfg");
    assert_eq!(
        inside_tmp
            .check_placement(&w.project, &w.tmp, &[])
            .unwrap_err()
            .spec,
        "POL-LOC-004"
    );

    let grant = w.home.join(".cache");
    assert_eq!(
        w.loc
            .check_placement(&w.project, &w.tmp, &[grant])
            .unwrap_err()
            .spec,
        "POL-LOC-004"
    );
}

// @spec POL-LOC-004
#[test]
fn placement_check_uses_canonical_paths() {
    let w = World::new();
    let link = w.home.join("cfg-link");
    symlink(&w.project, &link).unwrap();
    let mut loc = w.loc.clone();
    loc.config_dir = link.join("muzzle");
    assert_eq!(
        loc.check_placement(&w.project, &w.tmp, &[])
            .unwrap_err()
            .spec,
        "POL-LOC-004"
    );
}

fn item(path: PathBuf, expected: ExpectedType) -> IntegrityItem {
    IntegrityItem {
        path,
        expected,
        optional: false,
    }
}

// @spec POL-LOC-005
#[test]
fn integrity_accepts_private_owned_files() {
    let w = World::new();
    let cfg = w.loc.config_dir.join("config.toml");
    w.write_user_config("");
    check_integrity(&[
        item(w.loc.config_dir.clone(), ExpectedType::Dir),
        item(cfg, ExpectedType::File),
    ])
    .unwrap();
}

/// An account database where the file's group is shared (or private, per the fields).
struct Fake {
    primary: Option<u32>,
    members: Vec<String>,
    others: bool,
}
impl Accounts for Fake {
    fn user(&self, _uid: u32) -> Option<(u32, String)> {
        self.primary.map(|g| (g, "me".to_string()))
    }
    fn members(&self, _gid: u32) -> Option<Vec<String>> {
        Some(self.members.clone())
    }
    fn primary_for_others(&self, _gid: u32, _uid: u32) -> bool {
        self.others
    }
}
fn gid_of(p: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(p).unwrap().gid()
}
fn private(p: &Path) -> Fake {
    Fake {
        primary: Some(gid_of(p)),
        members: vec![],
        others: false,
    }
}

// @spec POL-LOC-005
#[test]
fn integrity_rejects_group_or_world_writable() {
    let w = World::new();
    let shared = Fake {
        primary: None,
        members: vec!["alice".into()],
        others: true,
    };
    fs::set_permissions(&w.loc.state_dir, fs::Permissions::from_mode(0o770)).unwrap();
    let it = [item(w.loc.state_dir.clone(), ExpectedType::Dir)];
    let e = check_integrity_with(&it, &shared).unwrap_err();
    assert_eq!(e.spec, "POL-LOC-005");
    fs::set_permissions(&w.loc.state_dir, fs::Permissions::from_mode(0o702)).unwrap();
    assert!(
        check_integrity_with(&it, &private(&w.loc.state_dir)).is_err(),
        "world-writable, even in a private group"
    );
}

// @spec POL-LOC-005, POL-LOC-009
#[test]
fn loc_009_private_group_may_write() {
    let w = World::new();
    w.write_user_config("");
    let cfg = w.loc.config_dir.join("config.toml");
    fs::set_permissions(&w.loc.config_dir, fs::Permissions::from_mode(0o775)).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o664)).unwrap();
    let it = [
        item(w.loc.config_dir.clone(), ExpectedType::Dir),
        item(cfg.clone(), ExpectedType::File),
    ];
    check_integrity_with(&it, &private(&cfg)).unwrap();
    // Listing only the user as a member is still private.
    let mut me_only = private(&cfg);
    me_only.members = vec!["me".into()];
    check_integrity_with(&it, &me_only).unwrap();
}

// @spec POL-LOC-009
#[test]
fn loc_009_shared_groups_may_not_write() {
    let w = World::new();
    w.write_user_config("");
    let cfg = w.loc.config_dir.join("config.toml");
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o664)).unwrap();
    let it = [item(cfg.clone(), ExpectedType::File)];
    let g = gid_of(&cfg);
    for (why, f) in [
        (
            "another member",
            Fake {
                primary: Some(g),
                members: vec!["alice".into()],
                others: false,
            },
        ),
        (
            "another user's primary group",
            Fake {
                primary: Some(g),
                members: vec![],
                others: true,
            },
        ),
        (
            "not the user's primary group",
            Fake {
                primary: Some(g.wrapping_add(1)),
                members: vec![],
                others: false,
            },
        ),
        (
            "unknown user",
            Fake {
                primary: None,
                members: vec![],
                others: false,
            },
        ),
    ] {
        assert!(
            check_integrity_with(&it, &f).is_err(),
            "{why} must not be able to write"
        );
    }
}

// @spec POL-LOC-006
#[test]
fn loc_006_mode_error_gives_the_chmod() {
    let w = World::new();
    w.write_user_config("");
    let cfg = w.loc.config_dir.join("config.toml");
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o666)).unwrap();
    let e =
        check_integrity_with(&[item(cfg.clone(), ExpectedType::File)], &private(&cfg)).unwrap_err();
    assert!(
        e.message.contains(&format!("chmod go-w {}", cfg.display())),
        "{}",
        e.message
    );
    // A symlink is not a mode problem: no chmod suggested.
    let link = w.home.join("cfg-link");
    symlink(&w.loc.config_dir, &link).unwrap();
    let e = check_integrity_with(&[item(link, ExpectedType::Dir)], &private(&cfg)).unwrap_err();
    assert!(!e.message.contains("chmod"), "{}", e.message);
}

// @spec POL-LOC-005
#[test]
fn integrity_rejects_symlinks_and_wrong_types() {
    let w = World::new();
    let link = w.home.join("cfg-link");
    symlink(&w.loc.config_dir, &link).unwrap();
    assert_eq!(
        check_integrity(&[item(link, ExpectedType::Dir)])
            .unwrap_err()
            .spec,
        "POL-LOC-005"
    );

    w.write_user_config("");
    let cfg = w.loc.config_dir.join("config.toml");
    assert_eq!(
        check_integrity(&[item(cfg, ExpectedType::Dir)])
            .unwrap_err()
            .spec,
        "POL-LOC-005"
    );
}

// @spec POL-LOC-005
#[test]
fn integrity_optional_items_may_be_absent_required_may_not() {
    let w = World::new();
    let missing = w.loc.config_dir.join("config.toml");
    check_integrity(&[IntegrityItem {
        path: missing.clone(),
        expected: ExpectedType::File,
        optional: true,
    }])
    .unwrap();
    assert!(check_integrity(&[item(missing, ExpectedType::File)]).is_err());
}

// @spec POL-LOC-005
#[test]
fn integrity_items_cover_the_listed_files() {
    let w = World::new();
    let bundle = PathBuf::from("/etc/muzzle/bundle.toml");
    let items = integrity_items(&w.loc, Some(&bundle));
    let paths: Vec<_> = items.iter().map(|i| i.path.clone()).collect();
    for expected in [
        w.loc.config_dir.clone(),
        w.loc.state_dir.clone(),
        w.loc.cache_dir.clone(),
        w.loc.cache_dir.join("trust"),
        w.loc.config_dir.join("config.toml"),
        w.loc.state_dir.join("trust"),
        bundle.clone(),
        PathBuf::from("/etc/muzzle/bundle.toml.minisig"),
    ] {
        assert!(
            paths.contains(&expected),
            "missing {expected:?} in {paths:?}"
        );
    }
    let opt = |p: &Path| items.iter().find(|i| i.path == p).unwrap().optional;
    assert!(opt(&w.loc.config_dir.join("config.toml")));
    assert!(opt(&w.loc.cache_dir.join("trust")));
    assert!(!opt(&bundle), "a configured bundle is required");
    assert!(
        !integrity_items(&w.loc, None)
            .iter()
            .any(|i| i.path == bundle)
    );
}

// @spec POL-LOC-006
#[test]
fn integrity_error_names_file_observed_and_expected_values() {
    let w = World::new();
    fs::set_permissions(&w.loc.state_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let e = check_integrity(&[item(w.loc.state_dir.clone(), ExpectedType::Dir)]).unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains(w.loc.state_dir.to_str().unwrap()), "{msg}");
    assert!(msg.contains("777"), "observed mode missing: {msg}");
    assert!(msg.contains("owner"), "owner missing: {msg}");
    assert!(msg.contains("expected"), "expected values missing: {msg}");
}

// @spec POL-ROOT-001
#[test]
fn root_is_nearest_dir_with_muzzle_toml_or_git() {
    let w = World::new();
    let deep = w.project.join("src/a/b");
    fs::create_dir_all(&deep).unwrap();
    assert_eq!(discover_project_root(&deep, &w.home).unwrap(), w.project);

    // muzzle.toml in a subdirectory wins over the outer .git
    let sub = w.project.join("src");
    fs::write(sub.join("muzzle.toml"), "").unwrap();
    assert_eq!(discover_project_root(&deep, &w.home).unwrap(), sub);
}

// @spec POL-ROOT-001
#[test]
fn git_file_counts_as_marker() {
    let w = World::new();
    let wt = w.home.join("work/worktree");
    fs::create_dir_all(wt.join("x")).unwrap();
    fs::write(wt.join(".git"), "gitdir: /elsewhere\n").unwrap();
    assert_eq!(discover_project_root(&wt.join("x"), &w.home).unwrap(), wt);
}

// @spec POL-ROOT-002
#[test]
fn walk_stops_before_home_and_falls_back_to_cwd() {
    let w = World::new();
    fs::write(w.home.join("muzzle.toml"), "").unwrap();
    let plain = w.home.join("notes/today");
    fs::create_dir_all(&plain).unwrap();
    assert_eq!(discover_project_root(&plain, &w.home).unwrap(), plain);
}

// @spec POL-ROOT-002
#[test]
fn walk_stops_at_filesystem_root_outside_home() {
    let w = World::new();
    let outside = w.tmp.join("scratch");
    fs::create_dir_all(&outside).unwrap();
    assert_eq!(discover_project_root(&outside, &w.home).unwrap(), outside);
}

// @spec POL-ROOT-003
#[test]
fn root_equal_to_or_above_home_aborts() {
    let w = World::new();
    assert_eq!(
        discover_project_root(&w.home, &w.home).unwrap_err().spec,
        "POL-ROOT-003"
    );
    assert_eq!(
        discover_project_root(Path::new("/"), &w.home)
            .unwrap_err()
            .spec,
        "POL-ROOT-003"
    );
    let parent = w.home.parent().unwrap().to_path_buf();
    assert_eq!(
        discover_project_root(&parent, &w.home).unwrap_err().spec,
        "POL-ROOT-003"
    );
}

// ================================================================== edge cases

// @spec POL-LOC-002, POL-LOC-003, POL-LOC-007
#[test]
fn xdg_trailing_slash_and_mixed_settings() {
    let env = EnvSnapshot::from_pairs([
        ("XDG_CONFIG_HOME", "/x/cfg/"),
        ("XDG_STATE_HOME", "relative"),
    ]);
    let loc = Locations::resolve(Path::new("/home/u"), &env);
    assert_eq!(loc.config_dir, PathBuf::from("/x/cfg/muzzle"));
    assert_eq!(
        loc.state_dir,
        PathBuf::from("/home/u/.local/state/muzzle"),
        "only the invalid one falls back"
    );
    assert_eq!(loc.cache_dir, PathBuf::from("/home/u/.cache/muzzle"));
}

// @spec POL-LOC-004
#[test]
fn placement_equal_to_project_or_grant_and_each_dir_checked() {
    let w = World::new();
    let mut eq_project = w.loc.clone();
    eq_project.cache_dir = w.project.clone();
    assert_eq!(
        eq_project
            .check_placement(&w.project, &w.tmp, &[])
            .unwrap_err()
            .spec,
        "POL-LOC-004"
    );

    let grant = w.loc.state_dir.clone();
    let e = w
        .loc
        .check_placement(&w.project, &w.tmp, &[grant])
        .unwrap_err();
    assert!(
        e.message.contains("state"),
        "error must name the state dir: {e}"
    );

    let mut cache_in_tmp = w.loc.clone();
    cache_in_tmp.cache_dir = w.tmp.join("c");
    let e = cache_in_tmp
        .check_placement(&w.project, &w.tmp, &[])
        .unwrap_err();
    assert!(e.message.contains(w.tmp.join("c").to_str().unwrap()), "{e}");

    // A grant that merely shares a string prefix is not "inside".
    let sibling = w.home.join(".config/muzzle-other");
    std::fs::create_dir_all(&sibling).unwrap();
    w.loc
        .check_placement(&w.project, &w.tmp, &[sibling])
        .unwrap();
}

// @spec POL-LOC-005
#[test]
fn integrity_rejects_files_owned_by_another_user() {
    // Root-owned system paths stand in for "not owned by the current uid".
    assert_ne!(unsafe { libc::getuid() }, 0, "run tests as a normal user");
    let e = check_integrity(&[item(PathBuf::from("/etc/hosts"), ExpectedType::File)]).unwrap_err();
    assert_eq!(e.spec, "POL-LOC-005");
    assert!(e.to_string().contains("owner"), "{e}");
    assert!(check_integrity(&[item(PathBuf::from("/usr"), ExpectedType::Dir)]).is_err());
}

// @spec POL-LOC-005
#[test]
fn integrity_mode_bits_exactly() {
    let w = World::new();
    w.write_user_config("");
    let cfg = w.loc.config_dir.join("config.toml");
    for (m, ok) in [
        (0o600, true),
        (0o644, true),
        (0o640, true),
        (0o400, true),
        (0o620, false),
        (0o602, false),
        (0o666, false),
        (0o660, false),
    ] {
        fs::set_permissions(&cfg, fs::Permissions::from_mode(m)).unwrap();
        // A group with other members, so the private-group rule (POL-LOC-009) doesn't apply.
        let shared = Fake {
            primary: Some(gid_of(&cfg)),
            members: vec!["alice".into()],
            others: true,
        };
        assert_eq!(
            check_integrity_with(&[item(cfg.clone(), ExpectedType::File)], &shared).is_ok(),
            ok,
            "mode {m:o}"
        );
    }
}

// @spec POL-LOC-005
#[test]
fn integrity_rejects_fifo_where_file_expected() {
    let w = World::new();
    let fifo = w.loc.config_dir.join("config.toml");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(
        check_integrity(&[item(fifo, ExpectedType::File)])
            .unwrap_err()
            .spec,
        "POL-LOC-005"
    );
}

// @spec POL-LOC-005
#[test]
fn integrity_checks_every_item_not_just_the_first() {
    let w = World::new();
    fs::set_permissions(&w.loc.cache_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let e = check_integrity(&[
        item(w.loc.config_dir.clone(), ExpectedType::Dir),
        item(w.loc.cache_dir.clone(), ExpectedType::Dir),
    ])
    .unwrap_err();
    assert!(
        e.to_string().contains(w.loc.cache_dir.to_str().unwrap()),
        "{e}"
    );
}

// @spec POL-LOC-006
#[test]
fn integrity_error_for_symlink_names_type() {
    let w = World::new();
    let link = w.home.join("state-link");
    symlink(&w.loc.state_dir, &link).unwrap();
    let msg = check_integrity(&[item(link.clone(), ExpectedType::Dir)])
        .unwrap_err()
        .to_string();
    assert!(
        msg.contains(link.to_str().unwrap()) && msg.contains("symlink"),
        "{msg}"
    );
}

// @spec POL-ROOT-001
#[test]
fn nested_repo_inside_a_dir_with_muzzle_toml_uses_the_repo() {
    let w = World::new();
    // ~/work/muzzle.toml above ~/work/repo/.git must not capture the repo.
    fs::write(w.home.join("work/muzzle.toml"), "").unwrap();
    assert_eq!(
        discover_project_root(&w.project, &w.home).unwrap(),
        w.project
    );
    let sibling = w.home.join("work/other");
    fs::create_dir_all(sibling.join(".git")).unwrap();
    assert_eq!(discover_project_root(&sibling, &w.home).unwrap(), sibling);
}

// @spec POL-ROOT-001
#[test]
fn both_markers_in_one_dir_and_cwd_is_the_root() {
    let w = World::new();
    fs::write(w.project.join("muzzle.toml"), "").unwrap();
    assert_eq!(
        discover_project_root(&w.project, &w.home).unwrap(),
        w.project
    );
}

// @spec POL-ROOT-001
#[test]
fn walk_starts_from_canonical_cwd() {
    let w = World::new();
    let link = w.home.join("shortcut");
    symlink(w.project.join("src"), &link).ok();
    fs::create_dir_all(w.project.join("src")).unwrap();
    let root = discover_project_root(&link, &w.home).unwrap();
    assert_eq!(
        root, w.project,
        "symlinked cwd must resolve via its canonical path"
    );
}

// @spec POL-ROOT-002
#[test]
fn marker_directly_under_home_is_found() {
    let w = World::new();
    let repo = w.home.join("dotrepo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("a")).unwrap();
    assert_eq!(
        discover_project_root(&repo.join("a"), &w.home).unwrap(),
        repo
    );
}

// @spec POL-ROOT-003
#[test]
fn git_in_home_itself_does_not_make_home_the_root() {
    let w = World::new();
    fs::create_dir(w.home.join(".git")).unwrap();
    let d = w.home.join("notes");
    fs::create_dir_all(&d).unwrap();
    assert_eq!(
        discover_project_root(&d, &w.home).unwrap(),
        d,
        "walk stops before home"
    );
}

// ================================================================== review round 2

// @spec POL-LOC-004, POL-PATH-004
#[cfg(target_os = "macos")]
#[test]
fn placement_inside_project_detected_case_insensitively_on_macos() {
    let w = World::new();
    let upper = PathBuf::from(w.project.to_str().unwrap().to_uppercase()).join("cache");
    let mut loc = w.loc.clone();
    loc.cache_dir = upper;
    assert_eq!(
        loc.check_placement(&w.project, &w.tmp, &[])
            .unwrap_err()
            .spec,
        "POL-LOC-004"
    );
}

// @spec POL-LEG-004
#[test]
fn leg_004_airlock_toml_marks_the_root() {
    let w = World::new();
    let sub = w.project.join("src");
    let deep = sub.join("a");
    fs::create_dir_all(&deep).unwrap();
    fs::write(sub.join("airlock.toml"), "").unwrap();
    assert_eq!(discover_project_root(&deep, &w.home).unwrap(), sub);
}
