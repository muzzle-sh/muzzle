//! Routine GitHub GraphQL writes (GATE-GQL-004, GATE-GQL-005): the fields a mutation calls and
//! the node IDs it names.

use sandbox_core::gate::graphql::{MutationRefs, is_routine, merges, mutation_refs};
use sandbox_core::gate::push::{Command, PrHead, PushLedger, RepoId, own_pull_request};
use sandbox_core::gate::{Facts, GraphqlOp, builtin_rules, matching};
use sandbox_core::http::{BodyPrefix, Request};
use sandbox_core::policy::DomainPattern;

fn post(body: &str) -> Request {
    let mut r = Request::new("POST", "api.github.com", 443, "/graphql");
    r.headers.push(sandbox_core::http::Header {
        name: "content-type".into(),
        value: b"application/json".to_vec(),
    });
    r.body_prefix = Some(BodyPrefix {
        bytes: body.as_bytes().to_vec(),
        complete: true,
        undecodable: false,
    });
    r
}

fn refs(query: &str, vars: serde_json::Value) -> Option<MutationRefs> {
    mutation_refs(&post(
        &serde_json::json!({"query": query, "variables": vars}).to_string(),
    ))
}

fn ids(r: &MutationRefs) -> Vec<&str> {
    let mut v: Vec<&str> = r.ids.iter().map(String::as_str).collect();
    v.sort();
    v
}

// @spec GATE-GQL-005
#[test]
fn gql_005_ids_from_variables_and_literals() {
    // What `gh pr create` sends.
    let r = refs(
        "mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }",
        serde_json::json!({"input": {"repositoryId": "R_1", "baseRefName": "main", "headRefName": "x", "title": "t", "body": "b"}}),
    )
    .unwrap();
    assert_eq!(r.fields, ["createPullRequest"]);
    assert_eq!(ids(&r), ["R_1"]);

    // Literal arguments, `id` keys, lists.
    let r = refs(
        "mutation { addComment(input: {subjectId: \"I_5\", body: \"hi #1\"}) { clientMutationId } \
         updateIssue(input: {id: \"I_6\", title: \"t\"}) { issue { id } } \
         addLabelsToLabelable(input: {labelableId: \"I_6\", labelIds: [\"LA_1\", \"LA_2\"]}) { clientMutationId } }",
        serde_json::json!(null),
    )
    .unwrap();
    assert_eq!(
        r.fields,
        ["addComment", "updateIssue", "addLabelsToLabelable"]
    );
    assert_eq!(ids(&r), ["I_5", "I_6", "LA_1", "LA_2"]);

    // A variable typed ID is an ID wherever it goes; an alias doesn't hide the field.
    let r = refs(
        "mutation($s: ID!, $who: [ID!]!) { c: addComment(input: {subjectId: $s, body: \"x\"}) { clientMutationId } \
         addAssigneesToAssignable(input: {assignableId: $s, assigneeIds: $who}) { clientMutationId } }",
        serde_json::json!({"s": "I_9", "who": ["U_1"]}),
    )
    .unwrap();
    assert_eq!(r.fields, ["addComment", "addAssigneesToAssignable"]);
    assert_eq!(ids(&r), ["I_9", "U_1"]);
}

// @spec GATE-GQL-005
#[test]
fn gql_005_unreadable_mutations_are_not_analysed() {
    for (q, v) in [
        // Not a mutation.
        ("query { viewer { login } }", serde_json::json!(null)),
        // A fragment spread or a directive at the top.
        (
            "mutation { ...F } fragment F on Mutation { addStar(input: {starrableId: \"R_1\"}) { clientMutationId } }",
            serde_json::json!(null),
        ),
        (
            "mutation @x { addComment(input: {subjectId: \"I_1\", body: \"b\"}) { clientMutationId } }",
            serde_json::json!(null),
        ),
        // Variables that aren't an object.
        (
            "mutation($s: ID!) { addComment(input: {subjectId: $s, body: \"b\"}) { clientMutationId } }",
            serde_json::json!("I_1"),
        ),
        // An escaped string where an ID goes.
        (
            "mutation { addComment(input: {subjectId: \"I\\u005f1\", body: \"b\"}) { clientMutationId } }",
            serde_json::json!(null),
        ),
        // Doesn't parse.
        (
            "mutation { addComment(input: {subjectId: \"I_1\" }",
            serde_json::json!(null),
        ),
    ] {
        assert!(refs(q, v).is_none(), "{q}");
    }
    // A batched array is never analysed.
    let batch = serde_json::json!([{"query": "mutation { addComment(input: {subjectId: \"I_1\", body: \"b\"}) { clientMutationId } }"}]);
    assert!(mutation_refs(&post(&batch.to_string())).is_none());
}

// @spec GATE-GQL-004
#[test]
fn gql_004_routine_fields_and_the_rule_exemption() {
    assert!(is_routine(&[
        "createPullRequest".into(),
        "addComment".into()
    ]));
    // Merging is on the list; GATE-GQL-008 narrows it to the session's own pull requests.
    assert!(is_routine(&["mergePullRequest".into()]));
    assert!(merges(&["mergePullRequest".into()]));
    assert!(merges(&["addComment".into(), "mergePullRequest".into()]));
    assert!(!merges(&["createPullRequest".into(), "addComment".into()]));
    for f in [
        "enablePullRequestAutoMerge",
        "closePullRequest",
        "deleteIssue",
        "addStar",
        "updateRepository",
        "createRepository",
    ] {
        assert!(!is_routine(&["createPullRequest".into(), f.into()]), "{f}");
    }
    assert!(!is_routine(&[]));

    // A routine mutation on the project's repositories doesn't match the built-in rule; a user
    // rule on mutations still does.
    let gh = vec![DomainPattern {
        host: "github.com".into(),
        wildcard: false,
        port: None,
    }];
    let mut rules = builtin_rules(&gh);
    let mut user = rules
        .iter()
        .find(|r| r.id == "github-graphql-mutation")
        .unwrap()
        .clone();
    user.id = "mine".into();
    user.layer = sandbox_core::policy::LayerKind::User;
    rules.push(user);
    let r = Request::new("POST", "api.github.com", 443, "/graphql");
    let routine = Facts {
        graphql: Some(GraphqlOp::Mutation),
        routine: true,
        ..Facts::default()
    };
    let other = Facts {
        graphql: Some(GraphqlOp::Mutation),
        ..Facts::default()
    };
    let ids = |f: &Facts| -> Vec<String> {
        matching(&rules, &r, f)
            .iter()
            .map(|r| r.id.clone())
            .collect()
    };
    assert_eq!(ids(&routine), ["mine"]);
    assert_eq!(ids(&other), ["github-graphql-mutation", "mine"]);
}

// @spec GATE-GQL-008
#[test]
fn gql_008_merge_only_the_sessions_own_pull_requests() {
    let app = RepoId {
        host: "github.com".into(),
        path: "acme/app".into(),
    };
    let remotes = vec![app.clone()];
    let push_repos = vec!["github.com/acme/tools-*".to_string()];
    let tip = "b".repeat(40);
    let mut l = PushLedger::default();
    l.record(
        &app,
        false,
        &[Command {
            old: "0".repeat(40),
            new: tip.clone(),
            refname: "refs/heads/feat".into(),
        }],
        &accepted(&[Command {
            old: "0".repeat(40),
            new: tip.clone(),
            refname: "refs/heads/feat".into(),
        }]),
    );
    let tools = RepoId {
        host: "github.com".into(),
        path: "acme/tools-x".into(),
    };
    l.record(
        &tools,
        false,
        &[Command {
            old: "0".repeat(40),
            new: tip.clone(),
            refname: "refs/heads/t".into(),
        }],
        &accepted(&[Command {
            old: "0".repeat(40),
            new: tip.clone(),
            refname: "refs/heads/t".into(),
        }]),
    );
    let pr = |repo: &str, r: &str, oid: &str| PrHead {
        head_repo: repo.into(),
        head_ref: r.into(),
        head_oid: oid.into(),
    };
    let own = |p: &PrHead| own_pull_request(p, &remotes, &push_repos, &l);
    // The head is what this session last pushed to that branch of a project repository.
    assert!(own(&pr("acme/app", "feat", &tip)));
    assert!(
        own(&pr("Acme/App", "feat", &tip)),
        "GitHub names are caseless"
    );
    assert!(
        own(&pr("acme/tools-x", "t", &tip)),
        "a push_repos repository"
    );
    // Someone pushed on top, or it's another branch, a fork, or a branch never pushed here.
    assert!(!own(&pr("acme/app", "feat", &"c".repeat(40))));
    assert!(!own(&pr("acme/app", "other", &tip)));
    assert!(!own(&pr("eve/app", "feat", &tip)));
    assert!(!own(&pr("acme/elsewhere", "feat", &tip)));
    // No head repository (deleted fork) or a malformed one never counts.
    assert!(!own(&pr("", "feat", &tip)));
    assert!(!own(&pr("acme", "feat", &tip)));
    assert!(!own(&pr("acme/app/x", "feat", &tip)));
    // headRefName is a branch name, never a full ref.
    assert!(!own(&pr("acme/app", "refs/heads/feat", &tip)));
}

/// Every command's ref, as the host reports them all `ok` (GATE-PUSH-014).
fn accepted(cmds: &[sandbox_core::gate::push::Command]) -> Vec<String> {
    cmds.iter().map(|c| c.refname.clone()).collect()
}
