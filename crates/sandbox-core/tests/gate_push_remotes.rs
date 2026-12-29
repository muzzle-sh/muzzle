//! Pushes outside the project's remotes (GATE-PUSH-009 to -011).

use std::fs;

use sandbox_core::gate::guard::project_remotes;
use sandbox_core::gate::push::{
    RepoId, is_foreign, repo_from_api_path, repo_from_request, repo_from_url,
};

fn r(host: &str, path: &str) -> Option<RepoId> {
    Some(RepoId {
        host: host.into(),
        path: path.into(),
    })
}

// @spec GATE-PUSH-010
#[test]
fn push_010_remote_url_forms_reduce_to_host_and_path() {
    for url in [
        "https://github.com/acme/app.git",
        "https://github.com/acme/app",
        "https://github.com/acme/app/",
        "https://github.com:443/acme/app.git",
        "https://oauth2@github.com/acme/app.git",
        "https://x-access-token:ghp_x@github.com/acme/app.git",
        "https://GitHub.com/Acme/App.git",
        "ssh://git@github.com/acme/app.git",
        "ssh://git@github.com:22/acme/app",
        "git@github.com:acme/app.git",
        "github.com:acme/app",
        "https://github.com/acme/%61pp.git",
    ] {
        assert_eq!(repo_from_url(url), r("github.com", "acme/app"), "{url}");
    }
    // Case matters off the three big hosts; a non-default https port is kept.
    assert_eq!(
        repo_from_url("https://git.corp.example/Team/App.git"),
        r("git.corp.example", "Team/App")
    );
    assert_eq!(
        repo_from_url("https://git.corp.example:8443/team/app"),
        r("git.corp.example:8443", "team/app")
    );
    // Only one `.git` and one `/` come off.
    assert_eq!(
        repo_from_url("https://gitlab.com/a/b.git.git"),
        r("gitlab.com", "a/b.git")
    );
    // Local paths are not network repositories.
    for url in [
        "/srv/git/app.git",
        "./app",
        "file:///srv/app.git",
        "",
        "https://github.com/",
    ] {
        assert_eq!(repo_from_url(url), None, "{url}");
    }
}

// @spec GATE-PUSH-010
#[test]
fn push_010_requests_reduce_the_same_way() {
    for (host, port, path) in [
        ("github.com", 443, "/acme/app.git/git-receive-pack"),
        ("github.com", 443, "/acme/app/git-receive-pack"),
        ("github.com", 443, "/Acme/APP.git/git-receive-pack"),
        ("github.com", 443, "/acme/%61pp.git/git-receive-pack"),
    ] {
        assert_eq!(
            repo_from_request(host, port, path),
            r("github.com", "acme/app"),
            "{path}"
        );
    }
    assert_eq!(
        repo_from_request("git.corp.example", 8443, "/team/app.git/git-receive-pack"),
        r("git.corp.example:8443", "team/app")
    );
    assert_eq!(
        repo_from_request("github.com", 443, "/acme/app.git/info/refs"),
        None
    );
}

// @spec GATE-PUSH-011
#[test]
fn push_011_foreign_unless_a_remote_or_push_repos() {
    let remotes: Vec<RepoId> = [
        "git@github.com:acme/app.git",
        "https://git.corp.example/team/app",
    ]
    .iter()
    .filter_map(|u| repo_from_url(u))
    .collect();
    let globs = vec![
        "github.com/acme-forks/*".to_string(),
        "gitlab.com/me/**".to_string(),
    ];
    let req = |h: &str, p: &str| repo_from_request(h, 443, p).unwrap();
    assert!(!is_foreign(
        &req("github.com", "/ACME/app.git/git-receive-pack"),
        &remotes,
        &globs
    ));
    assert!(!is_foreign(
        &req("git.corp.example", "/team/app/git-receive-pack"),
        &remotes,
        &globs
    ));
    assert!(!is_foreign(
        &req("github.com", "/acme-forks/app/git-receive-pack"),
        &remotes,
        &globs
    ));
    assert!(!is_foreign(
        &req("github.com", "/Acme-Forks/app/git-receive-pack"),
        &remotes,
        &globs
    ));
    assert!(!is_foreign(
        &req("gitlab.com", "/me/group/app/git-receive-pack"),
        &remotes,
        &globs
    ));
    for (h, p) in [
        ("github.com", "/acme/app-public/git-receive-pack"),
        ("github.com", "/attacker/drop.git/git-receive-pack"),
        ("github.com", "/acme-forks/a/b/git-receive-pack"),
        ("git.corp.example", "/Team/App/git-receive-pack"),
        ("gitlab.com", "/acme/app/git-receive-pack"),
    ] {
        assert!(is_foreign(&req(h, p), &remotes, &globs), "{h}{p}");
    }
    // No remotes at all: every push is foreign.
    assert!(is_foreign(
        &req("github.com", "/acme/app/git-receive-pack"),
        &[],
        &[]
    ));
}

// @spec GATE-PUSH-009
#[test]
fn push_009_remotes_come_from_the_project_config() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    fs::create_dir_all(p.join(".git")).unwrap();
    fs::write(
        p.join(".git/config"),
        "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\
         [remote \"Up\"]\n\turl = https://github.com/upstream/app\n\tpushurl = https://github.com/acme/app-push\n\
         [include]\n\tpath = ../extra.cfg\n",
    )
    .unwrap();
    fs::write(
        p.join("extra.cfg"),
        "[remote \"more\"]\n\turl = https://gitlab.com/a/b\n",
    )
    .unwrap();
    let mut got = project_remotes(p);
    got.sort();
    assert_eq!(
        got,
        [
            "git@github.com:acme/app.git",
            "https://github.com/acme/app-push",
            "https://github.com/upstream/app",
            "https://gitlab.com/a/b",
        ]
    );
    // No repository: no remotes.
    let e = tempfile::tempdir().unwrap();
    assert!(project_remotes(e.path()).is_empty());
}

// @spec GATE-PUSH-009
#[test]
fn push_009_linked_worktree_reads_the_common_config() {
    let d = tempfile::tempdir().unwrap();
    let main = d.path().join("main");
    let wt = d.path().join("wt");
    let git = |dir: &std::path::Path, args: &[&str]| {
        let o = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@e"])
            .args(args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    fs::create_dir(&main).unwrap();
    git(&main, &["init", "-q"]);
    git(
        &main,
        &["remote", "add", "origin", "https://github.com/acme/app.git"],
    );
    git(&main, &["commit", "-q", "--allow-empty", "-m", "a"]);
    git(
        &main,
        &["worktree", "add", "-q", "-b", "lane", wt.to_str().unwrap()],
    );
    assert_eq!(project_remotes(&wt), ["https://github.com/acme/app.git"]);
}

// @spec GATE-GQL-007
#[test]
fn gql_007_rest_paths_name_their_repository() {
    for p in [
        "/repos/acme/app/issues",
        "/repos/Acme/App/pulls/3/comments",
        "/repos/acme/app",
        "/repos/acme/%61pp/issues",
    ] {
        assert_eq!(repo_from_api_path(p), r("github.com", "acme/app"), "{p}");
    }
    for p in [
        "/user/repos",
        "/repos/acme",
        "/repos//app/issues",
        "/gists",
        "/graphql",
    ] {
        assert_eq!(repo_from_api_path(p), None, "{p}");
    }
}
