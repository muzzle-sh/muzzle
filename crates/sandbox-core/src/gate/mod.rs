//! Action gating (GATE): rules and classification, network-access and request decisions, the
//! break-glass prompt, and the project guard.

/// Why muzzle refused, in the words the agent reads (GATE-MSG-001). Reason codes stay in the
/// audit log and `muzzle replay`; text the agent sees carries this instead.
// @spec GATE-MSG-001
pub fn plain_reason(code: &str) -> String {
    if let Some(id) = code.strip_prefix("gate_denied:") {
        return format!("rule {id} refuses it");
    }
    match code {
        "denied_noninteractive" => "nobody at the terminal to approve",
        "user_cancelled" => "the developer said no",
        "timeout" => "nobody answered the approval prompt in time",
        "auto_denied_repeat" => "the developer said no to this twice in this session",
        "auto_denied_flood" => "too many approval requests, so muzzle refuses them for 5 minutes",
        CI_BASE_NOT_FETCHED => {
            "so muzzle can't check this push's CI files; run git fetch and push again"
        }
        "prompt_queue_full" => "too many approval requests are waiting",
        "shutdown" | "cancelled" => "the session is ending",
        "dash_disconnected" => "the dashboard closed before anyone answered",
        "audit_degraded" => "muzzle can't write its audit log",
        "not_allowlisted" => "the host isn't allowed in this session",
        "credential_unavailable" => "muzzle can't read the credential it needs",
        "foreign_credential" => "it carries a credential muzzle didn't issue",
        _ => "muzzle's policy refuses it",
    }
    .to_string()
}

pub mod ci;
pub mod engine;
pub mod graphql;
pub mod guard;
pub mod pipeline;
pub mod push;
pub mod ui;

use crate::http::Request;
use crate::policy::{DomainPattern, GateEntry, LayerKind, Provenance, ResolvedPolicy, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Allow,
    Prompt,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Read,
    Write,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphqlOp {
    Mutation,
    Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushKind {
    Delete,
    ProtectedRef,
    NonFastForward,
    /// The request writes to a repository that isn't one of the project's: a git push
    /// (GATE-PUSH-011) or a GitHub REST write (GATE-GQL-007).
    ForeignRepo,
    /// One command rewrites or deletes a protected ref (GATE-PUSH-013).
    ProtectedRewrite,
    /// A command changes a CI definition, or couldn't be inspected (GATE-PUSH-022/029); for
    /// the contents API, a write to a CI path (GATE-BI-004).
    CiChange,
}

/// One alternative of a rule's match. A rule matches when any alternative does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub hosts: Vec<DomainPattern>,
    /// Empty: any method.
    pub methods: Vec<String>,
    pub path: Option<String>,
    pub graphql: Option<GraphqlOp>,
    pub git_push: Option<PushKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRule {
    pub id: String,
    pub matches: Vec<Match>,
    pub class: Class,
    pub action: Action,
    pub reason: String,
    /// The layer that supplied the rule (GATE-UI-005).
    pub layer: LayerKind,
}

impl GateRule {
    /// Whether the rule needs request inspection (GATE-RULE-002).
    pub fn inspects(&self) -> bool {
        self.matches.iter().any(|m| {
            !m.methods.is_empty() || m.path.is_some() || m.graphql.is_some() || m.git_push.is_some()
        })
    }
    /// Whether the rule needs a body prefix (GATE-BUF-001).
    pub fn needs_body(&self) -> bool {
        self.matches
            .iter()
            .any(|m| m.graphql.is_some() || m.git_push.is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateError {
    pub spec: &'static str,
    pub message: String,
}

/// The layer a provenance record came from.
pub fn layer_of(prov: &Provenance) -> LayerKind {
    match prov.provider.as_str() {
        "builtin" if prov.source.starts_with("builtin:preset") => LayerKind::Preset,
        "builtin" => LayerKind::Builtin,
        "managed" => LayerKind::Managed,
        "project-file" => LayerKind::Project,
        _ => LayerKind::User,
    }
}

fn gate_err(id: &str, why: String) -> GateError {
    GateError {
        spec: "GATE-RULE-001",
        message: format!("[[gate]] {id:?}: {why}"),
    }
}

fn entry_str<'a>(t: &'a toml::Table, key: &str, id: &str) -> Result<Option<&'a str>, GateError> {
    match t.get(key) {
        None => Ok(None),
        Some(toml::Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(gate_err(id, format!("`{key}` must be a string"))),
    }
}

fn parse_entry(e: &Rule<GateEntry>) -> Result<GateRule, GateError> {
    let g = &e.value;
    let id = g.id.as_str();
    if g.match_host.is_empty() {
        return Err(gate_err(id, "`match.host` is required".into()));
    }
    let empty = toml::Table::new();
    let m = match g.extra.get("match") {
        Some(toml::Value::Table(t)) => t,
        Some(_) => return Err(gate_err(id, "`match` must be a table".into())),
        None => &empty,
    };
    let methods = match m.get("methods") {
        None => vec![],
        Some(toml::Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(|s| s.to_ascii_uppercase())
                    .ok_or_else(|| gate_err(id, "`methods` must be a list of strings".into()))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(gate_err(id, "`methods` must be a list of strings".into())),
    };
    let path = entry_str(m, "path", id)?.map(str::to_string);
    if path.as_deref().is_some_and(|p| !p.starts_with('/')) {
        return Err(gate_err(id, "`path` must start with `/`".into()));
    }
    let graphql = match entry_str(m, "graphql", id)? {
        None => None,
        Some("mutation") => Some(GraphqlOp::Mutation),
        Some("query") => Some(GraphqlOp::Query),
        Some(o) => {
            return Err(gate_err(
                id,
                format!("`graphql` must be \"mutation\" or \"query\", not {o:?}"),
            ));
        }
    };
    let git_push = match entry_str(m, "git_push", id)? {
        None => None,
        Some("delete") => Some(PushKind::Delete),
        Some("protected_ref") => Some(PushKind::ProtectedRef),
        Some("non_fast_forward") => Some(PushKind::NonFastForward),
        Some("foreign_repo") => Some(PushKind::ForeignRepo),
        Some("protected_rewrite") => Some(PushKind::ProtectedRewrite),
        Some("ci_change") => Some(PushKind::CiChange),
        Some(o) => {
            return Err(gate_err(
                id,
                format!(
                    "`git_push` must be \"delete\", \"protected_ref\", \"non_fast_forward\", \"protected_rewrite\", \"foreign_repo\" or \"ci_change\", not {o:?}"
                ),
            ));
        }
    };
    let class = match entry_str(&g.extra, "class", id)? {
        Some("read") => Class::Read,
        Some("write") => Class::Write,
        Some("destructive") => Class::Destructive,
        o => {
            return Err(gate_err(
                id,
                format!("`class` must be \"read\", \"write\" or \"destructive\", not {o:?}"),
            ));
        }
    };
    let action = match entry_str(&g.extra, "action", id)? {
        Some("allow") => Action::Allow,
        Some("prompt") => Action::Prompt,
        Some("deny") => Action::Deny,
        o => {
            return Err(gate_err(
                id,
                format!("`action` must be \"allow\", \"prompt\" or \"deny\", not {o:?}"),
            ));
        }
    };
    let reason = entry_str(&g.extra, "reason", id)?.unwrap_or("").to_string();
    Ok(GateRule {
        id: id.to_string(),
        matches: vec![Match {
            hosts: g.match_host.clone(),
            methods,
            path,
            graphql,
            git_push,
        }],
        class,
        action,
        reason,
        layer: layer_of(&e.prov),
    })
}

/// The resolved `[[gate]]` entries followed by the built-in rules.
// @spec GATE-RULE-001
pub fn rules(policy: &ResolvedPolicy) -> Result<Vec<GateRule>, GateError> {
    let mut out: Vec<GateRule> = policy
        .gates
        .iter()
        .map(parse_entry)
        .collect::<Result<_, _>>()?;
    out.extend(builtin_rules(&git_hosts(policy)));
    Ok(out)
}

fn exact(host: &str) -> DomainPattern {
    DomainPattern {
        host: host.into(),
        wildcard: false,
        port: None,
    }
}

fn m(hosts: &[&str], methods: &[&str], path: Option<&str>) -> Match {
    Match {
        hosts: hosts.iter().map(|h| exact(h)).collect(),
        methods: methods.iter().map(|s| s.to_string()).collect(),
        path: path.map(str::to_string),
        graphql: None,
        git_push: None,
    }
}

fn builtin(id: &str, class: Class, reason: &str, matches: Vec<Match>) -> GateRule {
    GateRule {
        id: id.into(),
        matches,
        class,
        action: Action::Prompt,
        reason: reason.into(),
        layer: LayerKind::Builtin,
    }
}

/// The built-in rules (GATE-BI-001), with the effective git hosts and protected refs.
// @spec GATE-BI-001, GATE-BI-002, GATE-BI-003
pub fn builtin_rules(git_hosts: &[DomainPattern]) -> Vec<GateRule> {
    use Class::*;
    const GH: &[&str] = &["api.github.com"];
    let paths = |method: &str, ps: &[&str]| -> Vec<Match> {
        ps.iter().map(|p| m(GH, &[method], Some(p))).collect()
    };
    let push = |kind: PushKind| Match {
        hosts: git_hosts.to_vec(),
        methods: vec![],
        path: None,
        graphql: None,
        git_push: Some(kind),
    };
    let mut access = paths(
        "POST",
        &[
            "/repos/*/*/keys",
            "/user/keys",
            "/user/gpg_keys",
            "/user/ssh_signing_keys",
            "/repos/*/*/hooks",
            "/orgs/*/hooks",
        ],
    );
    access.extend(paths(
        "PUT",
        &["/repos/*/*/collaborators/*", "/orgs/*/memberships/*"],
    ));
    vec![
        builtin(
            "github-rest-delete",
            Destructive,
            "Deleting GitHub resources",
            vec![m(GH, &["DELETE"], None)],
        ),
        builtin(
            "github-graphql-mutation",
            Write,
            "GitHub GraphQL mutation",
            vec![Match {
                graphql: Some(GraphqlOp::Mutation),
                ..m(GH, &[], Some("/graphql"))
            }],
        ),
        GateRule {
            action: Action::Deny,
            ..builtin(
                "github-gists",
                Write,
                "Creating or editing a gist",
                vec![
                    m(GH, &["POST"], Some("/gists")),
                    m(GH, &["POST", "PATCH"], Some("/gists/**")),
                ],
            )
        },
        builtin(
            "github-repo-create",
            Write,
            "Creating a repository",
            paths(
                "POST",
                &[
                    "/user/repos",
                    "/orgs/*/repos",
                    "/repos/*/*/forks",
                    "/repos/*/*/generate",
                ],
            ),
        ),
        builtin(
            "github-repo-settings",
            Destructive,
            "Changing repository settings (visibility, name, archive, transfer)",
            vec![
                m(GH, &["PATCH"], Some("/repos/*/*")),
                m(GH, &["POST"], Some("/repos/*/*/transfer")),
            ],
        ),
        builtin(
            "github-access",
            Destructive,
            "Granting access (collaborators, keys, webhooks, memberships)",
            access,
        ),
        builtin(
            "github-actions-secrets",
            Destructive,
            "Writing an Actions secret",
            paths(
                "PUT",
                &[
                    "/repos/*/*/actions/secrets/*",
                    "/orgs/*/actions/secrets/*",
                    "/repos/*/*/environments/*/secrets/*",
                ],
            ),
        ),
        builtin(
            "package-publish",
            Write,
            "Publishing a package",
            vec![
                m(&["registry.npmjs.org"], &["PUT"], Some("/**")),
                m(&["upload.pypi.org"], &["POST"], Some("/legacy/**")),
                m(&["crates.io"], &["PUT"], Some("/api/v1/crates/new")),
                m(
                    &["plugins.gradle.org"],
                    &["POST", "PUT"],
                    Some("/api/v1/publish/**"),
                ),
            ],
        ),
        builtin(
            "git-push-delete",
            Destructive,
            "Deleting a branch or tag",
            vec![push(PushKind::Delete)],
        ),
        builtin(
            "git-push-force",
            Destructive,
            "Force-pushing (history rewrite)",
            vec![push(PushKind::NonFastForward)],
        ),
        GateRule {
            action: Action::Deny,
            ..builtin(
                "git-push-protected-rewrite",
                Destructive,
                "Rewriting or deleting a protected branch",
                vec![push(PushKind::ProtectedRewrite)],
            )
        },
        builtin(
            "git-push-foreign-repo",
            Write,
            "Pushing to a repository that isn't one of this project's remotes",
            vec![push(PushKind::ForeignRepo)],
        ),
        // @spec GATE-PUSH-022, GATE-BI-004
        builtin(
            "git-push-ci",
            Write,
            "Pushing changes to CI definitions",
            vec![push(PushKind::CiChange)],
        ),
        builtin(
            "github-contents-ci",
            Write,
            "Writing a CI definition through the contents API",
            vec![Match {
                git_push: Some(PushKind::CiChange),
                ..m(GH, &["PUT"], Some("/repos/*/*/contents/**"))
            }],
        ),
        builtin(
            "github-git-refs",
            Destructive,
            "Creating or moving a ref through the Git Data API",
            vec![
                m(GH, &["POST"], Some("/repos/*/*/git/refs")),
                m(GH, &["PATCH"], Some("/repos/*/*/git/refs/**")),
            ],
        ),
        builtin(
            "github-rest-foreign-write",
            Write,
            "Writing to a GitHub repository that isn't one of this project's",
            ["POST", "PATCH", "PUT"]
                .iter()
                .flat_map(|meth| {
                    ["/repos/*/*", "/repos/*/*/**"].map(|p| Match {
                        git_push: Some(PushKind::ForeignRepo),
                        ..m(GH, &[meth], Some(p))
                    })
                })
                .collect(),
        ),
        builtin(
            "github-rest-merge",
            Write,
            "Merging a pull request through the REST API",
            vec![m(GH, &["PUT"], Some("/repos/*/*/pulls/*/merge"))],
        ),
        builtin(
            "chat-webhooks",
            Write,
            "Posting to a chat webhook",
            vec![
                m(&["hooks.slack.com"], &["POST"], None),
                m(&["discord.com"], &["POST"], Some("/api/webhooks/**")),
                m(&["api.telegram.org"], &["POST"], None),
            ],
        ),
    ]
}

/// The effective git hosts: the three defaults plus `[gating] git_hosts`.
pub fn git_hosts(policy: &ResolvedPolicy) -> Vec<DomainPattern> {
    let mut out: Vec<DomainPattern> = ["github.com", "gitlab.com", "bitbucket.org"]
        .iter()
        .map(|h| exact(h))
        .collect();
    for r in &policy.git_hosts {
        if !out.contains(&r.value) {
            out.push(r.value.clone());
        }
    }
    out
}

/// The effective protected-ref patterns: the defaults plus `[gating] protected_refs`.
pub fn protected_refs(policy: &ResolvedPolicy) -> Vec<String> {
    let mut out: Vec<String> = [
        "refs/heads/main",
        "refs/heads/master",
        "refs/heads/release/**",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for r in &policy.protected_refs {
        if !out.contains(&r.value) {
            out.push(r.value.clone());
        }
    }
    out
}

/// The resolved `[gating] push_repos` globs (GATE-PUSH-011).
pub fn push_repos(policy: &ResolvedPolicy) -> Vec<String> {
    policy.push_repos.iter().map(|r| r.value.clone()).collect()
}

/// Hosts EGR must intercept because a rule inspects requests there (GATE-RULE-002).
// @spec GATE-RULE-002
pub fn inspection_hosts(rules: &[GateRule]) -> Vec<DomainPattern> {
    let mut out: Vec<DomainPattern> = Vec::new();
    for r in rules.iter().filter(|r| r.inspects()) {
        for m in &r.matches {
            for h in &m.hosts {
                if !out.contains(h) {
                    out.push(h.clone());
                }
            }
        }
    }
    out
}

/// Percent-decode `s` into bytes.
pub(crate) fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// The decoded, dot-segment-normalized path, and whether it is ambiguous (`%2F` or `%00`).
pub fn normalize_path(raw: &str) -> (String, bool) {
    let lower = raw.to_ascii_lowercase();
    let ambiguous = lower.contains("%2f") || lower.contains("%00");
    let decoded = String::from_utf8_lossy(&percent_decode(raw)).into_owned();
    // RFC 3986 §5.2.4 on segments.
    let mut out: Vec<&str> = Vec::new();
    let segs: Vec<&str> = decoded.split('/').collect();
    let n = segs.len();
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == n;
        match *seg {
            "." => {
                if last {
                    out.push("");
                }
            }
            ".." => {
                if out.len() > 1 {
                    out.pop();
                }
                if last {
                    out.push("");
                }
            }
            s => out.push(s),
        }
    }
    let mut p = out.join("/");
    if !p.starts_with('/') {
        p.insert(0, '/');
    }
    (p, ambiguous)
}

/// `*` within one segment, `**` across segments.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p {
            [] => s.is_empty(),
            [b'*', b'*', rest @ ..] => (0..=s.len()).any(|i| go(rest, &s[i..])),
            [b'*', rest @ ..] => (0..=s.len())
                .take_while(|i| *i == 0 || s[i - 1] != b'/')
                .any(|i| go(rest, &s[i..])),
            [c, rest @ ..] => s.first() == Some(c) && go(rest, &s[1..]),
        }
    }
    go(pattern.as_bytes(), path.as_bytes())
}

/// Facts about a request a rule may need, computed by the caller (git push classes need the
/// repository; see [`push`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `None`: not GraphQL or not inspected.
    pub graphql: Option<GraphqlOp>,
    /// The push classes present, or every class if the section was malformed or too large.
    pub push: Vec<PushKind>,
    /// A GraphQL mutation that is routine on the project's repositories (GATE-GQL-004): the
    /// built-in `github-graphql-mutation` rule doesn't apply.
    pub routine: bool,
    /// The push's CI inspection, when a command is a `ci_change` (GATE-CH-008/009,
    /// GATE-MSG-003, GATE-PUSH-030).
    pub ci: Option<CiFacts>,
}

/// What the prompt, the session key, the refusal and the audit record say about a push's CI
/// changes, computed by the caller from [`ci::inspect`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiFacts {
    /// Stands for the change in a `git-push-ci` session key (GATE-CH-009).
    pub key: String,
    /// Extra prompt lines (GATE-CH-008).
    pub lines: Vec<String>,
    /// Per ref, the action of its `ng` line (GATE-MSG-003).
    pub ng: Vec<(String, String)>,
    /// The `ci` field of `gate.decision` (GATE-PUSH-030).
    pub audit: serde_json::Value,
    /// Per new ref whose protected base isn't fetched, the action of its `ng` line when the
    /// push is refused with `ci_base_not_fetched` (GATE-PUSH-033, GATE-MSG-004).
    pub not_fetched: Vec<(String, String)>,
}

/// A new ref refused because its protected base isn't fetched (GATE-PUSH-033).
pub const CI_BASE_NOT_FETCHED: &str = "ci_base_not_fetched";

/// The built-in rule a routine mutation is exempt from (GATE-GQL-004).
pub const ROUTINE_EXEMPT_RULE: &str = "github-graphql-mutation";

/// The rules matching `req` (GATE-RULE-003/004).
// @spec GATE-RULE-003, GATE-RULE-004
pub fn matching<'a>(rules: &'a [GateRule], req: &Request, facts: &Facts) -> Vec<&'a GateRule> {
    let (path, ambiguous) = normalize_path(req.path());
    rules
        .iter()
        .filter(|r| {
            if ambiguous && r.action == Action::Allow {
                return false;
            }
            // @spec GATE-GQL-004
            if facts.routine && r.layer == LayerKind::Builtin && r.id == ROUTINE_EXEMPT_RULE {
                return false;
            }
            r.matches.iter().any(|m| {
                let host = m.hosts.iter().any(|h| h.matches(&req.host, req.port));
                let method = m.methods.is_empty()
                    || m.methods
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&req.method));
                if !(host && method) {
                    return false;
                }
                if ambiguous {
                    return true;
                }
                m.path.as_deref().is_none_or(|p| glob_match(p, &path))
                    && m.graphql.is_none_or(|g| facts.graphql == Some(g))
                    && m.git_push.is_none_or(|k| facts.push.contains(&k))
            })
        })
        .collect()
}

/// The most restrictive action among `matched`, `Allow` when none (GATE-RULE-006).
// @spec GATE-RULE-006
pub fn combined(matched: &[&GateRule]) -> Action {
    matched
        .iter()
        .map(|r| r.action)
        .max()
        .unwrap_or(Action::Allow)
}
