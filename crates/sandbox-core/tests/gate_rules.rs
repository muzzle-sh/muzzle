//! GATE: rules and matching, built-in rules, body buffering, GraphQL, git push
//! classification, and prompt presentation helpers.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as Cmd;
use std::time::Duration;

use common::World;
use sandbox_core::gate::graphql::{classify, classify_request, operation_texts};
use sandbox_core::gate::push::{
    Command, Malformed, PushLedger, RepoId, WalkLimits, classify as classify_push, classify_owned,
    is_ancestor, parse_commands,
};
use sandbox_core::gate::ui::{
    ActionView, Key, KeyDecoder, PromptView, preamble, provenance_tag, render, sanitize,
};
use sandbox_core::gate::{
    Action, Class, Facts, GateRule, GraphqlOp, PushKind, builtin_rules, combined, git_hosts,
    glob_match, inspection_hosts, matching, normalize_path, protected_refs, rules,
};
use sandbox_core::http::{BodyPrefix, Request};
use sandbox_core::policy::builtin::BuiltinProvider;
use sandbox_core::policy::providers::UserFileProvider;
use sandbox_core::policy::resolve::{NoHooks, Resolver};
use sandbox_core::policy::{LayerKind, ResolvedPolicy};

fn resolved(user: &str) -> ResolvedPolicy {
    let w = World::new();
    w.write_user_config(user);
    Resolver {
        providers: vec![Box::new(BuiltinProvider), Box::new(UserFileProvider)],
    }
    .resolve(&w.ctx(), &mut NoHooks)
    .unwrap()
}

fn req(method: &str, host: &str, target: &str) -> Request {
    Request::new(method, host, 443, target)
}

fn ids(m: &[&GateRule]) -> Vec<String> {
    let mut v: Vec<String> = m.iter().map(|r| r.id.clone()).collect();
    v.sort();
    v.dedup();
    v
}

fn builtin() -> Vec<GateRule> {
    builtin_rules(&git_hosts(&resolved("")))
}

fn matched(rules: &[GateRule], r: &Request) -> Vec<String> {
    ids(&matching(rules, r, &Facts::default()))
}

// ---------------------------------------------------------------------------------------------
// Rules

const USER_RULES: &str = r#"
[[gate]]
id = "deploy-delete"
match = { host = "api.deploy.example", methods = ["DELETE"], path = "/apps/*/releases/**" }
class = "destructive"
action = "deny"
reason = "No deleting releases"

[[gate]]
id = "deploy-read"
match = { host = "api.deploy.example", methods = ["GET"] }
class = "read"
action = "allow"
reason = "Reads are fine"

[[gate]]
id = "hostonly"
match = { host = "*.tracker.example" }
class = "write"
action = "prompt"
reason = "Tracker"
"#;

// @spec GATE-RULE-001
#[test]
fn rule_001_schema() {
    let r = rules(&resolved(USER_RULES)).unwrap();
    let d = r.iter().find(|r| r.id == "deploy-delete").unwrap();
    assert_eq!(
        (d.class, d.action, d.layer),
        (Class::Destructive, Action::Deny, LayerKind::User)
    );
    assert_eq!(d.reason, "No deleting releases");
    assert_eq!(d.matches[0].methods, ["DELETE"]);
    assert_eq!(d.matches[0].path.as_deref(), Some("/apps/*/releases/**"));
    assert_eq!(d.matches[0].hosts[0].host, "api.deploy.example");
    assert!(
        r.iter()
            .any(|r| r.id == "github-rest-delete" && r.layer == LayerKind::Builtin),
        "built-ins follow"
    );

    let gq = rules(&resolved(
        "[[gate]]\nid = \"g\"\nmatch = { host = \"api.x.example\", graphql = \"mutation\" }\nclass = \"write\"\naction = \"prompt\"\nreason = \"r\"\n\n[[gate]]\nid = \"p\"\nmatch = { host = \"git.x.example\", git_push = \"non_fast_forward\" }\nclass = \"destructive\"\naction = \"prompt\"\nreason = \"r\"\n",
    ))
    .unwrap();
    assert_eq!(
        gq.iter().find(|r| r.id == "g").unwrap().matches[0].graphql,
        Some(GraphqlOp::Mutation)
    );
    assert_eq!(
        gq.iter().find(|r| r.id == "p").unwrap().matches[0].git_push,
        Some(PushKind::NonFastForward)
    );
    let rw = rules(&resolved(
        "[[gate]]\nid = \"w\"\nmatch = { host = \"git.x.example\", git_push = \"protected_rewrite\" }\nclass = \"destructive\"\naction = \"prompt\"\nreason = \"r\"\n",
    ))
    .unwrap();
    assert_eq!(
        rw.iter().find(|r| r.id == "w").unwrap().matches[0].git_push,
        Some(PushKind::ProtectedRewrite)
    );

    for bad in [
        "[[gate]]\nid = \"b\"\nmatch = { host = \"a.example\" }\nclass = \"nuclear\"\naction = \"prompt\"\nreason = \"r\"\n",
        "[[gate]]\nid = \"b\"\nmatch = { host = \"a.example\" }\nclass = \"write\"\naction = \"maybe\"\nreason = \"r\"\n",
        "[[gate]]\nid = \"b\"\nmatch = { host = \"a.example\", graphql = \"both\" }\nclass = \"write\"\naction = \"prompt\"\nreason = \"r\"\n",
        "[[gate]]\nid = \"b\"\nmatch = { host = \"a.example\", git_push = \"any\" }\nclass = \"write\"\naction = \"prompt\"\nreason = \"r\"\n",
        "[[gate]]\nid = \"b\"\nmatch = { methods = [\"GET\"] }\nclass = \"write\"\naction = \"prompt\"\nreason = \"r\"\n",
    ] {
        let p = resolved(bad);
        assert!(rules(&p).is_err(), "rejects:\n{bad}");
    }
}

// @spec GATE-BI-001, GATE-BI-004
#[test]
fn bi_001_ci_rules() {
    let b = builtin();
    let ci = Facts {
        push: vec![PushKind::CiChange],
        ..Facts::default()
    };
    // A push changing CI files, on each git host, and nowhere else.
    for h in ["github.com", "gitlab.com", "bitbucket.org"] {
        assert_eq!(
            ids(&matching(
                &b,
                &req("POST", h, "/a/b.git/git-receive-pack"),
                &ci
            )),
            ["git-push-ci"],
            "{h}"
        );
    }
    assert!(
        matching(
            &b,
            &req("POST", "example.com", "/a/b.git/git-receive-pack"),
            &ci
        )
        .is_empty()
    );
    // A contents write to a CI path: the caller's fact is what matches.
    let contents = "/repos/acme/app/contents/.github/workflows/ci.yml";
    assert_eq!(
        ids(&matching(&b, &req("PUT", "api.github.com", contents), &ci)),
        ["github-contents-ci"]
    );
    assert!(
        matching(
            &b,
            &req("PUT", "api.github.com", contents),
            &Facts::default()
        )
        .is_empty()
    );
    assert!(matching(&b, &req("GET", "api.github.com", contents), &ci).is_empty());
    assert!(matching(&b, &req("POST", "api.github.com", contents), &ci).is_empty());
    assert!(
        matching(
            &b,
            &req("PUT", "api.github.com", "/repos/acme/app/pulls/1"),
            &ci
        )
        .is_empty()
    );
    assert_eq!(
        ids(&matching(
            &b,
            &req("DELETE", "api.github.com", contents),
            &Facts::default()
        )),
        ["github-rest-delete"]
    );
    // Git Data API ref writes ask; blobs, trees, commits and tags made server-side don't.
    for (m, p) in [
        ("POST", "/repos/acme/app/git/refs"),
        ("PATCH", "/repos/acme/app/git/refs/heads/main"),
        ("PATCH", "/repos/acme/app/git/refs/heads/feature/x"),
        ("PATCH", "/repos/acme/app/git/refs/tags/v1"),
    ] {
        assert_eq!(
            ids(&matching(
                &b,
                &req(m, "api.github.com", p),
                &Facts::default()
            )),
            ["github-git-refs"],
            "{m} {p}"
        );
    }
    for (m, p) in [
        ("GET", "/repos/acme/app/git/refs"),
        ("GET", "/repos/acme/app/git/refs/heads/main"),
        ("GET", "/repos/acme/app/git/ref/heads/main"),
        ("POST", "/repos/acme/app/git/blobs"),
        ("POST", "/repos/acme/app/git/trees"),
        ("POST", "/repos/acme/app/git/commits"),
        ("POST", "/repos/acme/app/git/tags"),
        ("PUT", "/repos/acme/app/git/refs/heads/main"),
        ("POST", "/repos/acme/app/merges"),
    ] {
        assert!(
            matching(&b, &req(m, "api.github.com", p), &Facts::default()).is_empty(),
            "{m} {p}"
        );
    }
    assert_eq!(
        ids(&matching(
            &b,
            &req(
                "DELETE",
                "api.github.com",
                "/repos/acme/app/git/refs/heads/x"
            ),
            &Facts::default()
        )),
        ["github-rest-delete"]
    );
    // On another repository, a ref write is also a foreign write.
    let foreign = Facts {
        push: vec![PushKind::ForeignRepo],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req(
                "PATCH",
                "api.github.com",
                "/repos/me/side/git/refs/heads/main"
            ),
            &foreign
        )),
        ["github-git-refs", "github-rest-foreign-write"]
    );
    // A foreign push changing CI files: both rules.
    let both = Facts {
        push: vec![PushKind::ForeignRepo, PushKind::CiChange],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req("POST", "github.com", "/me/side.git/git-receive-pack"),
            &both
        )),
        ["git-push-ci", "git-push-foreign-repo"]
    );
}

// @spec GATE-BI-005
#[test]
fn bi_005_workflow_dispatch_stays_allowed() {
    let b = builtin();
    for p in [
        "/repos/acme/app/actions/workflows/ci.yml/dispatches",
        "/repos/acme/app/actions/workflows/12345/dispatches",
    ] {
        assert!(
            matching(&b, &req("POST", "api.github.com", p), &Facts::default()).is_empty(),
            "{p}"
        );
    }
    // Re-running and cancelling runs on the project's repository: no built-in rule either.
    for p in [
        "/repos/acme/app/actions/runs/1/rerun",
        "/repos/acme/app/actions/runs/1/cancel",
    ] {
        assert!(
            matching(&b, &req("POST", "api.github.com", p), &Facts::default()).is_empty(),
            "{p}"
        );
    }
    // On a repository that isn't the project's, it's a foreign write.
    let foreign = Facts {
        push: vec![PushKind::ForeignRepo],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req(
                "POST",
                "api.github.com",
                "/repos/me/side/actions/workflows/x.yml/dispatches"
            ),
            &foreign
        )),
        ["github-rest-foreign-write"]
    );
}

// @spec GATE-RULE-001, GATE-PUSH-022
#[test]
fn rule_001_git_push_ci_change_condition() {
    let r = rules(&resolved(
        "[[gate]]\nid = \"c\"\nmatch = { host = \"git.x.example\", git_push = \"ci_change\" }\nclass = \"write\"\naction = \"deny\"\nreason = \"r\"\n",
    ))
    .unwrap();
    let c = r.iter().find(|x| x.id == "c").unwrap();
    assert_eq!(c.matches[0].git_push, Some(PushKind::CiChange));
    // An unknown value names every accepted one.
    let p = resolved(
        "[[gate]]\nid = \"b\"\nmatch = { host = \"a.example\", git_push = \"ci\" }\nclass = \"write\"\naction = \"prompt\"\nreason = \"r\"\n",
    );
    let e = rules(&p).unwrap_err().message;
    for v in [
        "delete",
        "protected_ref",
        "non_fast_forward",
        "protected_rewrite",
        "foreign_repo",
        "ci_change",
    ] {
        assert!(e.contains(&format!("\"{v}\"")), "{e}");
    }
    // The built-in can be turned to `allow` or `deny` by the user layer, as any built-in.
    let r = rules(&resolved(
        "[[gate]]\nid = \"git-push-ci\"\nmatch = { host = \"github.com\", git_push = \"ci_change\" }\nclass = \"write\"\naction = \"allow\"\nreason = \"trusted\"\n",
    ))
    .unwrap();
    assert!(
        r.iter()
            .any(|x| x.id == "git-push-ci" && x.action == Action::Allow)
    );
}

// @spec GATE-RULE-002
#[test]
fn rule_002_inspection_hosts() {
    let r = rules(&resolved(USER_RULES)).unwrap();
    let hosts: Vec<String> = inspection_hosts(&r)
        .iter()
        .map(|d| d.host.clone())
        .collect();
    assert!(hosts.contains(&"api.deploy.example".to_string()));
    assert!(
        hosts.contains(&"api.github.com".to_string())
            && hosts.contains(&"registry.npmjs.org".to_string())
    );
    assert!(
        !hosts.contains(&"tracker.example".to_string()),
        "a host-only rule needs no inspection"
    );
    assert!(
        r.iter()
            .find(|r| r.id == "hostonly")
            .is_some_and(|r| !r.inspects())
    );
    assert!(
        r.iter()
            .find(|r| r.id == "github-graphql-mutation")
            .is_some_and(|r| r.needs_body())
    );
    assert!(
        r.iter()
            .find(|r| r.id == "github-rest-delete")
            .is_some_and(|r| r.inspects() && !r.needs_body())
    );
}

// @spec GATE-RULE-003
#[test]
fn rule_003_path_globs() {
    assert!(glob_match("/apps/*/releases", "/apps/web/releases"));
    assert!(!glob_match("/apps/*/releases", "/apps/web/x/releases"));
    assert!(glob_match("/apps/**", "/apps/web/x/releases"));
    assert!(glob_match("/gists/**", "/gists/abc/comments"));
    assert!(!glob_match("/gists/**", "/gistsx"));
    assert_eq!(
        normalize_path("/a/./b/../c%41"),
        ("/a/cA".to_string(), false)
    );
    assert_eq!(normalize_path("/repos/%61cme/app").0, "/repos/acme/app");
    let r = rules(&resolved(USER_RULES)).unwrap();
    assert_eq!(
        matched(
            &r,
            &req(
                "DELETE",
                "api.deploy.example",
                "/apps/x/./releases/v1/../v2?force=1"
            )
        ),
        ["deploy-delete"]
    );
    assert_eq!(
        matched(
            &r,
            &req("DELETE", "api.deploy.example", "/apps/x/y/releases/v1")
        ),
        Vec::<String>::new(),
        "* is one segment"
    );
    assert_eq!(
        matched(
            &r,
            &req("DELETE", "api.deploy.example", "/apps/%78/releases/v1")
        ),
        ["deploy-delete"],
        "matched decoded"
    );
}

// @spec GATE-RULE-004
#[test]
fn rule_004_ambiguous_paths() {
    assert!(normalize_path("/a%2Fb").1);
    assert!(normalize_path("/a%2fb").1);
    assert!(normalize_path("/a%00b").1);
    let r = rules(&resolved(USER_RULES)).unwrap();
    // An allow rule never matches an ambiguous path; prompt and deny rules always do.
    let m = matched(&r, &req("GET", "api.deploy.example", "/x%2Fy"));
    assert!(!m.contains(&"deploy-read".to_string()), "{m:?}");
    let m = matched(
        &r,
        &req("DELETE", "api.deploy.example", "/unrelated%2Fpath"),
    );
    assert_eq!(
        m,
        ["deploy-delete"],
        "a deny rule matches whatever its path"
    );
    let m = matched(&r, &req("GET", "api.deploy.example", "/unrelated%00"));
    assert!(m.is_empty(), "methods still have to match: {m:?}");
}

// @spec GATE-RULE-006
#[test]
fn rule_006_most_restrictive_wins() {
    let r = rules(&resolved(USER_RULES)).unwrap();
    let get = |id: &str| r.iter().find(|x| x.id == id).unwrap();
    assert_eq!(combined(&[]), Action::Allow);
    assert_eq!(combined(&[get("deploy-read")]), Action::Allow);
    assert_eq!(
        combined(&[get("deploy-read"), get("hostonly")]),
        Action::Prompt
    );
    assert_eq!(
        combined(&[get("hostonly"), get("deploy-delete"), get("deploy-read")]),
        Action::Deny
    );
    assert!(
        matched(&r, &req("POST", "api.unrelated.example", "/")).is_empty(),
        "unmatched: allowed"
    );
}

// ---------------------------------------------------------------------------------------------
// Built-in rules

// @spec GATE-BI-001
#[test]
fn bi_001_builtin_rules() {
    let b = builtin();
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            "DELETE",
            "api.github.com",
            "/repos/acme/app",
            &["github-rest-delete"],
        ),
        ("POST", "api.github.com", "/gists", &["github-gists"]),
        ("PATCH", "api.github.com", "/gists/abc", &["github-gists"]),
        (
            "POST",
            "api.github.com",
            "/gists/abc/comments",
            &["github-gists"],
        ),
        (
            "POST",
            "api.github.com",
            "/user/repos",
            &["github-repo-create"],
        ),
        (
            "POST",
            "api.github.com",
            "/orgs/acme/repos",
            &["github-repo-create"],
        ),
        (
            "POST",
            "api.github.com",
            "/repos/acme/app/forks",
            &["github-repo-create"],
        ),
        (
            "POST",
            "api.github.com",
            "/repos/acme/app/generate",
            &["github-repo-create"],
        ),
        (
            "PATCH",
            "api.github.com",
            "/repos/acme/app",
            &["github-repo-settings"],
        ),
        (
            "POST",
            "api.github.com",
            "/repos/acme/app/transfer",
            &["github-repo-settings"],
        ),
        (
            "PUT",
            "api.github.com",
            "/repos/acme/app/collaborators/eve",
            &["github-access"],
        ),
        (
            "POST",
            "api.github.com",
            "/repos/acme/app/keys",
            &["github-access"],
        ),
        ("POST", "api.github.com", "/user/keys", &["github-access"]),
        (
            "POST",
            "api.github.com",
            "/user/gpg_keys",
            &["github-access"],
        ),
        (
            "POST",
            "api.github.com",
            "/user/ssh_signing_keys",
            &["github-access"],
        ),
        (
            "POST",
            "api.github.com",
            "/repos/acme/app/hooks",
            &["github-access"],
        ),
        (
            "POST",
            "api.github.com",
            "/orgs/acme/hooks",
            &["github-access"],
        ),
        (
            "PUT",
            "api.github.com",
            "/orgs/acme/memberships/eve",
            &["github-access"],
        ),
        (
            "PUT",
            "api.github.com",
            "/repos/acme/app/actions/secrets/TOKEN",
            &["github-actions-secrets"],
        ),
        (
            "PUT",
            "api.github.com",
            "/orgs/acme/actions/secrets/TOKEN",
            &["github-actions-secrets"],
        ),
        (
            "PUT",
            "api.github.com",
            "/repos/acme/app/environments/prod/secrets/TOKEN",
            &["github-actions-secrets"],
        ),
        (
            "PUT",
            "registry.npmjs.org",
            "/left-pad",
            &["package-publish"],
        ),
        (
            "PUT",
            "registry.npmjs.org",
            "/@scope%2fpkg",
            &["package-publish"],
        ),
        ("POST", "upload.pypi.org", "/legacy/", &["package-publish"]),
        (
            "PUT",
            "crates.io",
            "/api/v1/crates/new",
            &["package-publish"],
        ),
        (
            "POST",
            "plugins.gradle.org",
            "/api/v1/publish/versions/new/com.example.plugin",
            &["package-publish"],
        ),
        (
            "PUT",
            "plugins.gradle.org",
            "/api/v1/publish/versions/activate/com.example.plugin/1.0",
            &["package-publish"],
        ),
        (
            "PUT",
            "api.github.com",
            "/repos/acme/app/pulls/7/merge",
            &["github-rest-merge"],
        ),
        (
            "POST",
            "hooks.slack.com",
            "/services/T/B/x",
            &["chat-webhooks"],
        ),
        (
            "POST",
            "discord.com",
            "/api/webhooks/1/abc",
            &["chat-webhooks"],
        ),
        (
            "POST",
            "api.telegram.org",
            "/bot1:abc/sendMessage",
            &["chat-webhooks"],
        ),
    ];
    for (m, h, p, want) in cases {
        assert_eq!(matched(&b, &req(m, h, p)), *want, "{m} {h}{p}");
    }
    for (m, h, p) in [
        ("GET", "api.github.com", "/repos/acme/app"),
        ("POST", "api.github.com", "/repos/acme/app/issues"),
        ("GET", "api.github.com", "/gists"),
        ("GET", "discord.com", "/api/webhooks/1/abc"),
        ("POST", "discord.com", "/api/v9/channels"),
        ("GET", "registry.npmjs.org", "/left-pad"),
        (
            "GET",
            "plugins.gradle.org",
            "/m2/com/example/plugin/1.0/plugin-1.0.pom",
        ),
        (
            "GET",
            "plugins.gradle.org",
            "/api/v1/publish/versions/new/x",
        ),
        ("POST", "plugins.gradle.org", "/api/v1/search"),
        // Only a PUT to the merge endpoint is a REST merge.
        ("GET", "api.github.com", "/repos/acme/app/pulls/7/merge"),
        ("PUT", "api.github.com", "/repos/acme/app/pulls/7"),
        ("PUT", "api.github.com", "/repos/acme/app/pulls/7/merge/x"),
        ("PUT", "uploads.github.com", "/repos/acme/app/pulls/7/merge"),
    ] {
        assert!(matched(&b, &req(m, h, p)).is_empty(), "{m} {h}{p}");
    }
    let get = |id: &str| {
        b.iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    for (id, class) in [
        ("github-rest-delete", Class::Destructive),
        ("github-graphql-mutation", Class::Write),
        ("github-repo-create", Class::Write),
        ("github-rest-merge", Class::Write),
        ("github-repo-settings", Class::Destructive),
        ("github-access", Class::Destructive),
        ("github-actions-secrets", Class::Destructive),
        ("package-publish", Class::Write),
        ("git-push-delete", Class::Destructive),
        ("git-push-force", Class::Destructive),
        ("git-push-foreign-repo", Class::Write),
        ("github-rest-foreign-write", Class::Write),
        ("chat-webhooks", Class::Write),
        ("git-push-ci", Class::Write),
        ("github-contents-ci", Class::Write),
        ("github-git-refs", Class::Destructive),
    ] {
        assert_eq!(
            (get(id).class, get(id).action, get(id).layer),
            (class, Action::Prompt, LayerKind::Builtin),
            "{id}"
        );
    }
    // Gists are refused without asking.
    let gists = get("github-gists");
    assert_eq!(
        (gists.class, gists.action, gists.layer),
        (Class::Write, Action::Deny, LayerKind::Builtin)
    );
    // Exactly these rules, and no other: a plain push to a protected branch has none.
    let mut all: Vec<&str> = b.iter().map(|r| r.id.as_str()).collect();
    all.sort();
    assert_eq!(
        all,
        [
            "chat-webhooks",
            "git-push-ci",
            "git-push-delete",
            "git-push-force",
            "git-push-foreign-repo",
            "git-push-protected-rewrite",
            "github-access",
            "github-actions-secrets",
            "github-contents-ci",
            "github-gists",
            "github-git-refs",
            "github-graphql-mutation",
            "github-repo-create",
            "github-repo-settings",
            "github-rest-delete",
            "github-rest-foreign-write",
            "github-rest-merge",
            "package-publish",
        ]
    );
    let plain_protected = Facts {
        push: vec![PushKind::ProtectedRef],
        ..Facts::default()
    };
    assert!(
        matching(
            &b,
            &req("POST", "github.com", "/acme/app.git/git-receive-pack"),
            &plain_protected
        )
        .is_empty()
    );
    // GraphQL and push rules match through facts.
    let gql = Facts {
        graphql: Some(GraphqlOp::Mutation),
        push: vec![],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req("POST", "api.github.com", "/graphql"),
            &gql
        )),
        ["github-graphql-mutation"]
    );
    let q = Facts {
        graphql: Some(GraphqlOp::Query),
        push: vec![],
        ..Facts::default()
    };
    assert!(matching(&b, &req("POST", "api.github.com", "/graphql"), &q).is_empty());
    let push = Facts {
        graphql: None,
        push: vec![
            PushKind::Delete,
            PushKind::NonFastForward,
            PushKind::ForeignRepo,
        ],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req("POST", "github.com", "/acme/app.git/git-receive-pack"),
            &push
        )),
        ["git-push-delete", "git-push-force", "git-push-foreign-repo"]
    );
    // Rewriting or deleting a protected branch is refused without asking.
    let rw = get("git-push-protected-rewrite");
    assert_eq!(
        (rw.class, rw.action, rw.layer),
        (Class::Destructive, Action::Deny, LayerKind::Builtin)
    );
    let rewrite = Facts {
        push: vec![
            PushKind::ProtectedRef,
            PushKind::NonFastForward,
            PushKind::ProtectedRewrite,
        ],
        ..Facts::default()
    };
    let m = matching(
        &b,
        &req("POST", "github.com", "/acme/app.git/git-receive-pack"),
        &rewrite,
    );
    assert_eq!(ids(&m), ["git-push-force", "git-push-protected-rewrite"]);
    assert_eq!(combined(&m), Action::Deny);
}

// @spec GATE-BI-002, GATE-BI-003
#[test]
fn bi_002_003_git_hosts_and_protected_refs() {
    let p = resolved(
        "[gating]\ngit_hosts = [\"git.corp.example\"]\nprotected_refs = [\"refs/heads/prod\"]\n",
    );
    let hosts: Vec<String> = git_hosts(&p).iter().map(|d| d.host.clone()).collect();
    assert_eq!(
        hosts,
        [
            "github.com",
            "gitlab.com",
            "bitbucket.org",
            "git.corp.example"
        ]
    );
    let b = builtin_rules(&git_hosts(&p));
    let push = Facts {
        graphql: None,
        push: vec![PushKind::NonFastForward],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req("POST", "git.corp.example", "/x.git/git-receive-pack"),
            &push
        )),
        ["git-push-force"]
    );
    assert!(
        matching(
            &b,
            &req("POST", "git.other.example", "/x.git/git-receive-pack"),
            &push
        )
        .is_empty()
    );
    let refs = protected_refs(&p);
    for r in [
        "refs/heads/main",
        "refs/heads/master",
        "refs/heads/release/**",
        "refs/heads/prod",
    ] {
        assert!(refs.contains(&r.to_string()), "{r}: {refs:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// GraphQL

fn body(r: Request, bytes: &[u8]) -> Request {
    let mut r = r;
    r.body_prefix = Some(BodyPrefix {
        bytes: bytes.to_vec(),
        complete: true,
        undecodable: false,
    });
    r
}

// @spec GATE-GQL-001
#[test]
fn gql_001_operation_sources() {
    let json = body(
        req("POST", "api.github.com", "/graphql").with_header("Content-Type", "application/json"),
        br#"{"query":"mutation { x }","variables":{}}"#,
    );
    assert_eq!(operation_texts(&json).unwrap(), ["mutation { x }"]);
    let batch = body(
        req("POST", "api.github.com", "/graphql").with_header("Content-Type", "application/json"),
        br#"[{"query":"{ a }"},{"query":"mutation { b }"}]"#,
    );
    assert_eq!(
        operation_texts(&batch).unwrap(),
        ["{ a }", "mutation { b }"]
    );
    let raw = body(
        req("POST", "api.github.com", "/graphql")
            .with_header("Content-Type", "application/graphql"),
        b"mutation { c }",
    );
    assert_eq!(operation_texts(&raw).unwrap(), ["mutation { c }"]);
    let get = req(
        "GET",
        "api.github.com",
        "/graphql?query=mutation%20%7B%20d%20%7D",
    );
    assert_eq!(operation_texts(&get).unwrap(), ["mutation { d }"]);
    assert_eq!(
        classify_request(&batch),
        Some(GraphqlOp::Mutation),
        "any element"
    );
}

// @spec GATE-GQL-002, GATE-GQL-003
#[test]
fn gql_002_003_lexer_and_classification() {
    for q in [
        "{ viewer { login } }",
        "query Q { viewer { login } }",
        "# mutation in a comment\n{ a }",
        "{ a(text: \"mutation { x }\") }",
        "{ a(text: \"\"\"\nmutation { x }\n\"\"\") }",
        "query { mutation: field }",
        "fragment F on T { mutation } query { ...F }",
    ] {
        assert_eq!(classify(q), GraphqlOp::Query, "{q}");
    }
    for q in [
        "mutation { deleteRepo }",
        "  mutation M($a: ID!) { x(a: $a) }",
        "subscription { s }",
        "query A { a } mutation B { b }",
        "{ a(text: \"unterminated) }",
        "{ a",
        "mutation",
        "@@@",
    ] {
        assert_eq!(classify(q), GraphqlOp::Mutation, "{q}");
    }
}

// @spec GATE-BUF-001, GATE-BUF-002
#[test]
fn buf_001_002_limits_and_undecodable() {
    let mut big = body(
        req("POST", "api.github.com", "/graphql").with_header("Content-Type", "application/json"),
        br#"{"query":"{ a "#,
    );
    big.body_prefix.as_mut().unwrap().complete = false;
    assert_eq!(
        classify_request(&big),
        Some(GraphqlOp::Mutation),
        "a prefix that doesn't hold the whole body"
    );
    let mut bad = req("POST", "api.github.com", "/graphql");
    bad.body_prefix = Some(BodyPrefix {
        bytes: vec![],
        complete: false,
        undecodable: true,
    });
    assert_eq!(
        classify_request(&bad),
        Some(GraphqlOp::Mutation),
        "undecodable"
    );
    // Push sections over 64 KiB match every git_push condition.
    let mut huge = Vec::new();
    while huge.len() <= 64 * 1024 {
        huge.extend(pkt(&format!("{} {} refs/heads/b{}\n", Z40, O1, huge.len())));
    }
    assert_eq!(parse_commands(&huge, false), Err(Malformed::TooLarge));
    assert_eq!(sandbox_core::gate::push::SECTION_LIMIT, 64 * 1024);
}

// ---------------------------------------------------------------------------------------------
// Git push

fn pkt(s: &str) -> Vec<u8> {
    format!("{:04x}{s}", s.len() + 4).into_bytes()
}

const Z40: &str = "0000000000000000000000000000000000000000";
const O1: &str = "1111111111111111111111111111111111111111";
const O2: &str = "2222222222222222222222222222222222222222";

fn section(lines: &[String]) -> Vec<u8> {
    let mut b: Vec<u8> = lines.iter().flat_map(|l| pkt(l)).collect();
    b.extend(b"0000");
    b
}

// @spec GATE-PUSH-001, GATE-PUSH-003
#[test]
fn push_001_003_command_section() {
    let mut b = section(&[
        format!("{O1} {O2} refs/heads/main\0report-status side-band-64k\n"),
        format!("{O2} {Z40} refs/heads/old\n"),
    ]);
    b.extend(pkt("push-option-ignored\n"));
    b.extend(b"0000PACK\x00\x00\x00\x02");
    let c = parse_commands(&b, false).unwrap();
    assert_eq!(
        c,
        [
            Command {
                old: O1.into(),
                new: O2.into(),
                refname: "refs/heads/main".into()
            },
            Command {
                old: O2.into(),
                new: Z40.into(),
                refname: "refs/heads/old".into()
            }
        ]
    );
    assert_eq!(parse_commands(b"0000", true).unwrap(), [], "the probe");
    let s256 = "a".repeat(64);
    assert_eq!(
        parse_commands(&section(&[format!("{s256} {s256} refs/heads/x\n")]), true)
            .unwrap()
            .len(),
        1,
        "SHA-256 ids"
    );
    for bad in [
        section(&[format!("{O1} {} refs/heads/x\n", "a".repeat(64))]),
        section(&[format!("{O1} {O2}refs/heads/x\n")]),
        section(&[format!("{O1} zz{} refs/heads/x\n", &O2[2..])]),
        b"00zz".to_vec(),
        pkt(&format!("{O1} {O2} refs/heads/x\n")),
    ] {
        assert_eq!(
            parse_commands(&bad, true),
            Err(Malformed::Malformed),
            "{}",
            String::from_utf8_lossy(&bad)
        );
    }
}

// @spec GATE-PUSH-002
#[test]
fn push_002_signed_pushes() {
    let b = section(&[
        "push-cert\0report-status\n".to_string(),
        "certificate version 0.1\n".into(),
        "pusher Dev <d@example.com> 1 +0000\n".into(),
        "pushee https://github.com/acme/app.git\n".into(),
        "nonce 123\n".into(),
        "\n".into(),
        format!("{O1} {Z40} refs/heads/gone\n"),
        "-----BEGIN PGP SIGNATURE-----\n".into(),
        "x\n".into(),
        "-----END PGP SIGNATURE-----\n".into(),
        "push-cert-end\n".into(),
    ]);
    let c = parse_commands(&b, true).unwrap();
    assert_eq!(
        c,
        [Command {
            old: O1.into(),
            new: Z40.into(),
            refname: "refs/heads/gone".into()
        }]
    );
}

// @spec GATE-PUSH-004
#[test]
fn push_004_malformed_matches_every_push_rule() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(parse_commands(b"zzzz", true), Err(Malformed::Malformed));
    let _ = d;
    // The caller turns Err into every class; the classes are what rules match on.
    let b = builtin();
    let all = Facts {
        graphql: None,
        push: vec![
            PushKind::Delete,
            PushKind::ProtectedRef,
            PushKind::NonFastForward,
            PushKind::CiChange,
        ],
        ..Facts::default()
    };
    assert_eq!(
        ids(&matching(
            &b,
            &req("POST", "github.com", "/a/b.git/git-receive-pack"),
            &all
        )),
        ["git-push-ci", "git-push-delete", "git-push-force"]
    );
}

/// A repository built with the git CLI (tests only; the implementation never runs git).
struct Repo {
    _d: tempfile::TempDir,
    dir: PathBuf,
}

impl Repo {
    fn new() -> Repo {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let r = Repo { _d: d, dir };
        r.git(&["init", "-q", "-b", "main"]);
        r
    }
    fn git(&self, args: &[&str]) -> String {
        let o = Cmd::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(&self.dir)
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }
    fn commit(&self, msg: &str) -> String {
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.git(&["rev-parse", "HEAD"])
    }
    fn gitdir(&self) -> PathBuf {
        self.dir.join(".git")
    }
}

fn lim() -> WalkLimits {
    WalkLimits::default()
}

// @spec GATE-PUSH-007
#[test]
fn push_007_linked_worktree_reads_the_common_dirs_objects() {
    let r = Repo::new();
    let a = r.commit("a");
    let wt = r.dir.join("wt");
    r.git(&["worktree", "add", "-q", "-b", "lane", wt.to_str().unwrap()]);
    let in_wt = |args: &[&str]| -> String {
        let o = Cmd::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(&wt)
            .env_remove("GIT_DIR")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    in_wt(&["commit", "-q", "--allow-empty", "-m", "b"]);
    let b = in_wt(&["rev-parse", "HEAD"]);
    // The session's <gitdir> for the worktree is the common dir (GATE-GRD-001).
    let gitdir = sandbox_core::gate::guard::resolve_set(&wt, &[])
        .gitdir
        .expect("a linked worktree's git dir");
    assert_eq!(gitdir, std::fs::canonicalize(r.gitdir()).unwrap());
    assert_eq!(
        is_ancestor(&gitdir, &a, &b, lim()),
        Some(true),
        "a fast-forward"
    );
    assert_eq!(is_ancestor(&gitdir, &b, &a, lim()), Some(false));
}

// @spec GATE-PUSH-007
#[test]
fn push_007_ancestry_from_verified_objects() {
    let r = Repo::new();
    let a = r.commit("a");
    let b = r.commit("b");
    r.git(&["checkout", "-q", "-b", "side", &a]);
    let c = r.commit("c");
    assert_eq!(is_ancestor(&r.gitdir(), &a, &b, lim()), Some(true));
    assert_eq!(is_ancestor(&r.gitdir(), &b, &a, lim()), Some(false));
    assert_eq!(is_ancestor(&r.gitdir(), &b, &c, lim()), Some(false));

    // Grafts, replace refs, alternates and the commit graph are ignored.
    fs::create_dir_all(r.gitdir().join("info")).unwrap();
    fs::write(r.gitdir().join("info/grafts"), format!("{c} {b}\n")).unwrap();
    r.git(&["replace", "--graft", &c, &b]);
    r.git(&["commit-graph", "write", "--reachable"]);
    assert_eq!(
        is_ancestor(&r.gitdir(), &b, &c, lim()),
        Some(false),
        "grafts and replacements ignored"
    );

    // Packed objects are read too.
    r.git(&["gc", "-q", "--prune=now"]);
    assert!(
        fs::read_dir(r.gitdir().join("objects/pack"))
            .unwrap()
            .count()
            > 0
    );
    assert_eq!(
        is_ancestor(&r.gitdir(), &a, &b, lim()),
        Some(true),
        "from packs"
    );
    assert_eq!(is_ancestor(&r.gitdir(), &b, &c, lim()), Some(false));
}

fn loose_path(gitdir: &Path, oid: &str) -> PathBuf {
    gitdir.join("objects").join(&oid[..2]).join(&oid[2..])
}

// @spec GATE-PUSH-008
#[test]
fn push_008_uncertain_is_none() {
    let r = Repo::new();
    let a = r.commit("a");
    let b = r.commit("b");
    // Missing object.
    assert_eq!(
        is_ancestor(&r.gitdir(), &O1.replace('1', "3"), &b, lim()),
        None
    );
    // A forged loose object: content that doesn't hash to its name.
    let c = r.commit("c");
    let forged = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent {a}\nauthor x <x> 1 +0000\ncommitter x <x> 1 +0000\n\nforged\n"
    );
    let raw = format!("commit {}\0{forged}", forged.len());
    let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
    std::io::Write::write_all(&mut z, raw.as_bytes()).unwrap();
    let p = loose_path(&r.gitdir(), &c);
    fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    fs::write(&p, z.finish().unwrap()).unwrap();
    assert_eq!(
        is_ancestor(&r.gitdir(), &b, &c, lim()),
        None,
        "fails verification"
    );

    // Shallow.
    let s = Repo::new();
    let x = s.commit("x");
    let y = s.commit("y");
    fs::write(s.gitdir().join("shallow"), format!("{x}\n")).unwrap();
    assert_eq!(is_ancestor(&s.gitdir(), &x, &y, lim()), None);

    // Limits.
    let l = Repo::new();
    let first = l.commit("0");
    for i in 1..20 {
        l.commit(&i.to_string());
    }
    let last = l.git(&["rev-parse", "HEAD"]);
    assert_eq!(
        is_ancestor(
            &l.gitdir(),
            &first,
            &last,
            WalkLimits {
                max_commits: 5,
                max_time: Duration::from_secs(5)
            }
        ),
        None
    );
    assert_eq!(
        is_ancestor(
            &l.gitdir(),
            &first,
            &last,
            WalkLimits {
                max_commits: 100,
                max_time: Duration::ZERO
            }
        ),
        None
    );
    assert_eq!(is_ancestor(&l.gitdir(), &first, &last, lim()), Some(true));
}

// @spec GATE-PUSH-005, GATE-PUSH-006
#[test]
fn push_005_006_command_classes() {
    let r = Repo::new();
    let a = r.commit("a");
    let b = r.commit("b");
    r.git(&["checkout", "-q", "-b", "side", &a]);
    let c = r.commit("c");
    let prot = vec![
        "refs/heads/main".to_string(),
        "refs/heads/release/**".to_string(),
    ];
    let cmd = |old: &str, new: &str, r: &str| Command {
        old: old.into(),
        new: new.into(),
        refname: r.into(),
    };
    let cls = |cmds: &[Command]| {
        let mut v = classify_push(cmds, &r.gitdir(), &prot, lim());
        v.sort_by_key(|k| *k as u8);
        v.dedup();
        v
    };
    assert_eq!(
        cls(&[cmd(&a, &b, "refs/heads/feature")]),
        [],
        "fast-forward to an unprotected ref"
    );
    assert_eq!(cls(&[cmd(Z40, &b, "refs/heads/new")]), [], "creating a ref");
    assert_eq!(
        cls(&[cmd(&b, Z40, "refs/heads/feature")]),
        [PushKind::Delete]
    );
    assert_eq!(
        cls(&[cmd(&a, &b, "refs/heads/main")]),
        [PushKind::ProtectedRef]
    );
    assert_eq!(
        cls(&[cmd(&a, &b, "refs/heads/release/1.0")]),
        [PushKind::ProtectedRef]
    );
    assert_eq!(
        cls(&[cmd(&b, &c, "refs/heads/feature")]),
        [PushKind::NonFastForward]
    );
    assert_eq!(
        cls(&[cmd(&b, Z40, "refs/heads/main"), cmd(&b, &c, "refs/heads/x")]),
        [
            PushKind::Delete,
            PushKind::ProtectedRef,
            PushKind::NonFastForward,
            PushKind::ProtectedRewrite
        ],
        "deleting main"
    );
}

// @spec GATE-PUSH-013
#[test]
fn push_013_protected_rewrite_is_per_command() {
    let r = Repo::new();
    let a = r.commit("a");
    let b = r.commit("b");
    r.git(&["checkout", "-q", "-b", "side", &a]);
    let c = r.commit("c");
    let prot = vec!["refs/heads/main".to_string()];
    let cmd = |old: &str, new: &str, r: &str| Command {
        old: old.into(),
        new: new.into(),
        refname: r.into(),
    };
    let has = |cmds: &[Command]| {
        classify_push(cmds, &r.gitdir(), &prot, lim()).contains(&PushKind::ProtectedRewrite)
    };
    assert!(has(&[cmd(&b, &c, "refs/heads/main")]), "force push to main");
    assert!(has(&[cmd(&b, Z40, "refs/heads/main")]), "deleting main");
    assert!(
        !has(&[cmd(&a, &b, "refs/heads/main")]),
        "fast-forward of main"
    );
    assert!(
        !has(&[cmd(&a, &b, "refs/heads/main"), cmd(&b, &c, "refs/heads/x")]),
        "main fast-forwarded and another branch forced, in one push"
    );
}

// ---------------------------------------------------------------------------------------------
// Presentation helpers

// @spec GATE-UI-004
#[test]
fn ui_004_sanitize_and_truncate() {
    assert_eq!(sanitize("api.example.com", 253), "api.example.com");
    assert_eq!(sanitize("a\x1bb", 253), "a\\u{1b}b");
    assert_eq!(sanitize("a\u{202e}b", 253), "a\\u{202e}b", "bidi");
    assert_eq!(sanitize("a\u{200b}b", 253), "a\\u{200b}b", "zero-width");
    assert_eq!(sanitize("a\nb", 253), "a\\u{a}b");
    let long = "x".repeat(300);
    let s = sanitize(&long, 120);
    assert_eq!(s.chars().count(), 120);
    assert!(
        s.contains('…') && s.starts_with('x') && s.ends_with('x'),
        "middle-truncated"
    );
}

// @spec GATE-UI-005
#[test]
fn ui_005_provenance_tags() {
    assert_eq!(provenance_tag(LayerKind::Builtin), "[builtin]");
    assert_eq!(provenance_tag(LayerKind::Preset), "[preset]");
    assert_eq!(provenance_tag(LayerKind::Managed), "[managed]");
    assert_eq!(provenance_tag(LayerKind::User), "[user]");
    assert_eq!(provenance_tag(LayerKind::Project), "[project]");
}

// @spec GATE-UI-009
#[test]
fn ui_009_make_room_bytes() {
    assert_eq!(
        sandbox_core::gate::ui::make_room(3),
        b"\x1bD\x1bD\x1bD\x1b[3A".to_vec()
    );
}

// @spec GATE-UI-002, GATE-UI-003
#[test]
fn ui_002_003_render() {
    let net = PromptView {
        sigil: "K7QF".into(),
        process: Some(("node".into(), 4121)),
        host: "10.1.2.3".into(),
        port: 443,
        action: None,
        private_addr: Some("10.1.2.3".parse().unwrap()),
        reason: Some((LayerKind::Builtin, "domain not in allowlist".into())),
        timeout_secs: 60,
    };
    // @spec GATE-UI-010
    assert_eq!(
        sandbox_core::gate::ui::render_confirm(&net).len(),
        render(&net).len(),
        "the confirmation box keeps the prompt's height"
    );
    let text = render(&net).join("\n");
    for want in [
        "K7QF",
        "node (pid 4121)",
        "10.1.2.3:443",
        "[builtin] domain not in allowlist",
        "private network address (10.1.2.3)",
        "[o]",
        "[s]",
        "[a]",
        "[d]",
        "60s",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    // A hostname isn't resolved before the prompt, so the prompt never says where it resolves.
    assert!(!text.contains("resolves"), "{text}");
    let act = PromptView {
        action: Some(ActionView {
            class: Class::Destructive,
            method: "DELETE".into(),
            path: "/repos/acme/app".into(),
            rules: vec![
                (
                    "github-rest-delete".into(),
                    LayerKind::Builtin,
                    "Deleting GitHub resources".into(),
                ),
                (
                    "proj".into(),
                    LayerKind::Project,
                    "Use the release process\x1b[31m".into(),
                ),
            ],
            details: vec![],
        }),
        private_addr: None,
        reason: None,
        host: "api.github.com".into(),
        ..net
    };
    let text = render(&act).join("\n");
    for want in [
        "destructive: DELETE api.github.com/repos/acme/app",
        "github-rest-delete",
        "[builtin] Deleting GitHub resources",
        "[project] Use the release process\\u{1b}[31m",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    assert!(
        !text.contains("[a]"),
        "no permanent allowlisting for actions (GATE-CH-003)"
    );
    assert!(!text.contains("private network"));
}

// @spec GATE-UI-001
#[test]
fn ui_001_preamble() {
    let p = String::from_utf8(preamble()).unwrap();
    for (seq, what) in [
        ("\x1b7", "save cursor"),
        ("\x1b[0m", "reset attributes"),
        ("\x1b[?25h", "show cursor"),
        ("\x1b[?2004l", "bracketed paste off"),
        ("\x1b[?1000l", "mouse off"),
        ("\x1b[?1006l", "SGR mouse off"),
    ] {
        assert!(p.contains(seq), "{what}");
    }
}

// @spec GATE-UI-006
#[test]
fn ui_006_key_decoding() {
    let mut d = KeyDecoder::default();
    assert_eq!(d.feed(b"o"), [Key::Char('o')]);
    assert_eq!(d.feed(b"\x1b[A"), [], "CSI discarded");
    assert_eq!(d.feed(b"\x1bOP"), [], "SS3 discarded");
    assert_eq!(d.feed(b"\x1b]0;title\x07"), [], "OSC discarded");
    assert_eq!(d.feed(b"\x1bP1$r\x1b\\"), [], "DCS discarded");
    assert_eq!(
        d.feed(b"\x1b[200~aaaa\x1b[201~"),
        [],
        "bracketed paste discarded"
    );
    // Split across reads.
    assert_eq!(d.feed(b"\x1b[200~ao"), []);
    assert_eq!(d.feed(b"s\x1b[201~d"), [Key::Char('d')]);
    assert_eq!(d.feed(b"\r"), [Key::Enter]);
    assert_eq!(
        d.feed(b"\x03\x1a\x04"),
        [Key::CtrlC, Key::CtrlZ, Key::CtrlD]
    );
    // A lone Esc (no sequence follows in the same read) is a keypress.
    assert_eq!(d.feed(b"\x1b"), [Key::Esc]);
}

// @spec GATE-GQL-007
#[test]
fn gql_007_rest_writes_on_other_repos_ask() {
    let b = builtin_rules(&git_hosts(&resolved("")));
    let foreign = Facts {
        graphql: None,
        push: vec![PushKind::ForeignRepo],
        ..Facts::default()
    };
    let own = Facts::default();
    for (m, p) in [
        ("POST", "/repos/attacker/drop/issues"),
        ("PATCH", "/repos/attacker/drop/issues/1"),
        ("PUT", "/repos/attacker/drop/contents/x.txt"),
    ] {
        assert!(
            ids(&matching(&b, &req(m, "api.github.com", p), &foreign))
                .contains(&"github-rest-foreign-write".to_string()),
            "{m} {p}"
        );
        assert!(
            !ids(&matching(&b, &req(m, "api.github.com", p), &own))
                .contains(&"github-rest-foreign-write".to_string()),
            "{m} {p} on the project's own repo"
        );
    }
    // Reads never match.
    assert!(
        !ids(&matching(
            &b,
            &req("GET", "api.github.com", "/repos/attacker/drop"),
            &foreign
        ))
        .contains(&"github-rest-foreign-write".to_string())
    );
}

// @spec GATE-PUSH-014, GATE-PUSH-015
#[test]
fn push_014_015_rewriting_the_sessions_own_push() {
    let r = Repo::new();
    let a = r.commit("a");
    let b = r.commit("b");
    r.git(&["checkout", "-q", "-b", "side", &a]);
    let c = r.commit("c"); // b and c diverge from a
    let prot = vec!["refs/heads/main".to_string()];
    let app = RepoId {
        host: "github.com".into(),
        path: "acme/app".into(),
    };
    let other = RepoId {
        host: "github.com".into(),
        path: "acme/other".into(),
    };
    let cmd = |old: &str, new: &str, r: &str| Command {
        old: old.into(),
        new: new.into(),
        refname: r.into(),
    };
    let cls = |l: &PushLedger, repo: &RepoId, cmds: &[Command]| {
        let mut v = classify_owned(cmds, &r.gitdir(), &prot, lim(), Some((repo, l)));
        v.sort_by_key(|k| *k as u8);
        v
    };
    let feat = "refs/heads/feature";
    let mut l = PushLedger::default();
    assert_eq!(l.tip(&app, feat), None);
    // Nothing recorded yet: rewriting the branch is a force push.
    assert_eq!(
        cls(&l, &app, &[cmd(&b, &c, feat)]),
        [PushKind::NonFastForward]
    );

    // The session pushes b to feature: recorded per repository and ref.
    l.record(
        &app,
        false,
        &[cmd(Z40, &b, feat)],
        &accepted(&[cmd(Z40, &b, feat)]),
    );
    assert_eq!(l.tip(&app, feat), Some(b.as_str()));
    assert_eq!(l.tip(&app, "refs/heads/other"), None);
    assert_eq!(l.tip(&other, feat), None);

    // Rewriting its own push (remote tip = b) doesn't ask.
    assert_eq!(cls(&l, &app, &[cmd(&b, &c, feat)]), []);
    // The same rewrite without the ledger (or a foreign push: the caller passes none) asks.
    assert_eq!(
        classify_owned(&[cmd(&b, &c, feat)], &r.gitdir(), &prot, lim(), None),
        [PushKind::NonFastForward]
    );
    assert_eq!(
        classify_push(&[cmd(&b, &c, feat)], &r.gitdir(), &prot, lim()),
        [PushKind::NonFastForward]
    );
    // Someone else's tip (c), another ref, another repository: still a force push.
    assert_eq!(
        cls(&l, &app, &[cmd(&c, &b, feat)]),
        [PushKind::NonFastForward]
    );
    assert_eq!(
        cls(&l, &app, &[cmd(&b, &c, "refs/heads/other")]),
        [PushKind::NonFastForward]
    );
    assert_eq!(
        cls(&l, &other, &[cmd(&b, &c, feat)]),
        [PushKind::NonFastForward]
    );
    // One own rewrite doesn't excuse another command in the same push.
    assert_eq!(
        cls(&l, &app, &[cmd(&b, &c, feat), cmd(&b, &c, "refs/heads/x")]),
        [PushKind::NonFastForward]
    );
    // Fast-forwards and new refs are unaffected.
    assert_eq!(cls(&l, &app, &[cmd(&a, &b, "refs/heads/y")]), []);
    assert_eq!(cls(&l, &app, &[cmd(Z40, &c, "refs/heads/z")]), []);

    // A protected branch the session pushed stays a protected rewrite.
    l.record(
        &app,
        false,
        &[cmd(&a, &b, "refs/heads/main")],
        &accepted(&[cmd(&a, &b, "refs/heads/main")]),
    );
    assert_eq!(l.tip(&app, "refs/heads/main"), Some(b.as_str()));
    assert_eq!(
        cls(&l, &app, &[cmd(&b, &c, "refs/heads/main")]),
        [
            PushKind::ProtectedRef,
            PushKind::NonFastForward,
            PushKind::ProtectedRewrite
        ]
    );

    // A later push replaces the entry: the old tip no longer counts.
    l.record(
        &app,
        false,
        &[cmd(&b, &c, feat)],
        &accepted(&[cmd(&b, &c, feat)]),
    );
    assert_eq!(l.tip(&app, feat), Some(c.as_str()));
    assert_eq!(
        cls(&l, &app, &[cmd(&b, &a, feat)]),
        [PushKind::NonFastForward]
    );
    assert_eq!(cls(&l, &app, &[cmd(&c, &b, feat)]), []);
    // A delete removes it.
    l.record(
        &app,
        false,
        &[cmd(&c, Z40, feat)],
        &accepted(&[cmd(&c, Z40, feat)]),
    );
    assert_eq!(l.tip(&app, feat), None);
    // A push to a repository that isn't the project's records nothing.
    l.record(
        &other,
        true,
        &[cmd(Z40, &b, feat)],
        &accepted(&[cmd(Z40, &b, feat)]),
    );
    assert_eq!(l.tip(&other, feat), None);
    // Several commands in one push are each recorded.
    l.record(
        &app,
        false,
        &[cmd(Z40, &a, "refs/heads/p"), cmd(Z40, &b, "refs/heads/q")],
        &accepted(&[cmd(Z40, &a, "refs/heads/p"), cmd(Z40, &b, "refs/heads/q")]),
    );
    assert_eq!(
        (l.tip(&app, "refs/heads/p"), l.tip(&app, "refs/heads/q")),
        (Some(a.as_str()), Some(b.as_str()))
    );
}

/// Every command's ref, as the host reports them all `ok` (GATE-PUSH-014).
fn accepted(cmds: &[sandbox_core::gate::push::Command]) -> Vec<String> {
    cmds.iter().map(|c| c.refname.clone()).collect()
}
