//! `policy`, `sessions`, `export`, `guard review` and `doctor` (CLI-POL, CLI-SES, CLI-GRD,
//! CLI-DOC).

use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use sandbox_core::policy::trust::{
    ProjectFile, ReviewRequest, Reviewer, TrustStore, effective_grants, trust_gate,
};
use sandbox_core::policy::{
    EnvSnapshot, LayerKind, LoadContext, Locations, Platform, PolicyError, Provenance,
    ResolvedPolicy, Resolver, Source, builtin, parse_layer,
};
use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub code: i32,
    pub output: String,
}

fn ok(output: String) -> Outcome {
    Outcome { code: 0, output }
}
fn fail(output: String) -> Outcome {
    Outcome { code: 1, output }
}

/// What the read-only commands see.
#[derive(Clone)]
pub struct Ctx {
    pub cwd: PathBuf,
    pub locations: Locations,
    pub platform: Platform,
    pub env: EnvSnapshot,
    pub interactive: bool,
    pub path_dirs: Vec<PathBuf>,
}

/// A reviewer that never approves (read-only commands).
struct Refuse;
impl Reviewer for Refuse {
    fn approve(&mut self, _r: &ReviewRequest) -> bool {
        false
    }
    fn confirm_removal(&mut self, _p: &Path) -> bool {
        false
    }
}

/// A stand-in for the session temp dir with the same placement as a real session's: the slot
/// temp dir on macOS (MAC-SLOT-003), a per-session dir under `/tmp` on Linux.
fn session_tmp_form(loc: &Locations) -> PathBuf {
    if cfg!(target_os = "macos") {
        loc.state_dir.join("slots/0/tmp")
    } else {
        PathBuf::from("/tmp/muzzle-session")
    }
}

/// The project file's state for the read-only commands.
pub enum ProjectState {
    None,
    Trusted(ProjectFile),
    /// Untrusted or changed since review: not applied.
    Pending(ProjectFile),
}

/// The project root and the state of its `muzzle.toml`.
pub fn project(ctx: &Ctx) -> Result<(PathBuf, ProjectState), PolicyError> {
    let root = sandbox_core::policy::root::discover_project_root(&ctx.cwd, &ctx.locations.home)?;
    let state = match ProjectFile::load(&root)? {
        None => ProjectState::None,
        Some(f) => {
            let trusted = TrustStore::open(&ctx.locations.state_dir)
                .ok()
                .and_then(|s| s.get(&root).ok().flatten())
                .is_some_and(|e| e.sha256 == f.sha256);
            if trusted {
                ProjectState::Trusted(f)
            } else {
                ProjectState::Pending(f)
            }
        }
    };
    Ok((root, state))
}

/// Resolve the policy without applying an untrusted project file and without seeding.
pub fn resolve_readonly(
    ctx: &Ctx,
    root: &Path,
    state: &ProjectState,
    preset_hint: Option<String>,
) -> Result<ResolvedPolicy, PolicyError> {
    let lctx = LoadContext {
        project_root: root.to_path_buf(),
        locations: ctx.locations.clone(),
        tmp_dir: session_tmp_form(&ctx.locations),
        platform: ctx.platform,
        preset_hint,
        launch_env: ctx.env.clone(),
        interactive: false,
        trust_pin: None,
    };
    let mut providers = Resolver::default_providers(&lctx, Box::new(Refuse))?;
    if !matches!(state, ProjectState::Trusted(_)) {
        providers.retain(|p| p.id() != "project-file");
    }
    Resolver { providers }.resolve(&lctx, &mut sandbox_core::policy::resolve::NoHooks)
}

fn prov(p: &Provenance) -> String {
    if p.line > 0 {
        format!("[{} {}:{}:{}]", p.provider, p.source, p.line, p.col)
    } else {
        format!("[{} {}]", p.provider, p.source)
    }
}

fn coverage(platform: Platform) -> Vec<&'static str> {
    match platform {
        Platform::MacOs => vec![
            "filesystem: enforced by Seatbelt; denials are not individually observable",
            "network: direct connections blocked by Seatbelt; every host decision is made and audited by the proxy",
            "credentials and gated actions: enforced and audited by the proxy",
            "limits: LAN hosts reachable through the proxy only when allowed; KERN_PROCARGS2 readable",
        ],
        Platform::Linux => vec![
            "filesystem: enforced by Landlock; denials observed through the seccomp supervisor where supported",
            "network: direct connections refused by the seccomp supervisor; every host decision is made and audited by the proxy",
            "credentials and gated actions: enforced and audited by the proxy",
        ],
    }
}

fn pending_grants(f: &ProjectFile) -> Result<Vec<String>, String> {
    let src = Source {
        provider: "project-file".into(),
        location: f.path.to_string_lossy().into_owned(),
    };
    parse_layer(&f.bytes, LayerKind::Project, src)
        .map(|l| effective_grants(&l))
        .map_err(|e| e.to_string())
}

/// What `policy explain` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Explain {
    /// A short summary (CLI-POL-005).
    Summary,
    /// Every rule with provenance (CLI-POL-001).
    All,
    Json,
}

/// The built-in gates, in plain words; ids not listed are counted.
fn gate_words(id: &str) -> Option<&'static str> {
    Some(match id {
        "github-rest-merge" => "merge a pull request through the REST API",
        "git-push-force" => "force-push",
        "git-push-protected-rewrite" => "rewriting or deleting main or other protected branches",
        "git-push-delete" => "delete remote branches",
        "git-push-foreign-repo" | "github-rest-foreign-write" => {
            "push or write to repos that aren't this project's"
        }
        "github-graphql-mutation" | "github-rest-delete" => {
            "change things on GitHub (PRs, issues, deletes)"
        }
        "github-repo-create" | "github-repo-settings" => "create repos or change repo settings",
        "github-access" | "github-actions-secrets" => "change GitHub access or Actions secrets",
        "github-gists" => "create gists",
        "package-publish" => "publish packages",
        "chat-webhooks" => "post to chat webhooks",
        _ => return None,
    })
}

/// The summary's order: the actions a developer most often hits first.
const GATE_ORDER: &[&str] = &[
    "force-push",
    "delete remote branches",
    "push or write to repos that aren't this project's",
    "change things on GitHub (PRs, issues, deletes)",
    "merge a pull request through the REST API",
    "publish packages",
    "create repos or change repo settings",
    "change GitHub access or Actions secrets",
    "create gists",
    "post to chat webhooks",
];

fn named(items: &[String], max: usize) -> String {
    if items.len() <= max {
        items.join(", ")
    } else {
        format!(
            "{}, and {} more",
            items[..max].join(", "),
            items.len() - max
        )
    }
}

pub(crate) fn tilde(p: &Path, home: &Path) -> String {
    match p.strip_prefix(home) {
        Ok(r) if r.as_os_str().is_empty() => "~".into(),
        Ok(r) => format!("~/{}", r.display()),
        Err(_) => p.display().to_string(),
    }
}

// @spec CLI-POL-001, CLI-POL-002, CLI-POL-005
pub fn policy_explain(ctx: &Ctx, mode: Explain) -> Outcome {
    let json = mode == Explain::Json;
    let (root, state) = match project(ctx) {
        Ok(x) => x,
        Err(e) => return fail(format!("muzzle: {e}\n")),
    };
    let policy = match resolve_readonly(ctx, &root, &state, None) {
        Ok(p) => p,
        Err(e) => return fail(format!("muzzle: {e}\n")),
    };
    let creds = sandbox_core::cred::credentials(&policy).unwrap_or_default();
    let implicit = sandbox_core::cred::implicit_allows(&creds);
    let builtin_gates = sandbox_core::gate::builtin_rules(
        &policy
            .git_hosts
            .iter()
            .map(|r| r.value.clone())
            .collect::<Vec<_>>(),
    );
    let protected = builtin::protected_paths(ctx.platform);
    let persistence = builtin::persistence_paths(ctx.platform);
    type Pending = Option<(PathBuf, Result<Vec<String>, String>)>;
    let (file_state, pending): (&str, Pending) = match &state {
        ProjectState::None => ("none", None),
        ProjectState::Trusted(_) => ("trusted", None),
        ProjectState::Pending(f) => ("pending review", Some((f.path.clone(), pending_grants(f)))),
    };
    if json {
        let paths = |v: &[sandbox_core::policy::resolve::PathRule]| -> Value {
            v.iter()
                .map(|r| json!({"path": r.path.to_string_lossy(), "provenance": prov(&r.prov)}))
                .collect()
        };
        let v = json!({
            "project_root": root.to_string_lossy(),
            "project_file": file_state,
            "presets": policy.presets,
            "filesystem": {
                "read": paths(&policy.filesystem.read),
                "write": paths(&policy.filesystem.write),
                "deny": paths(&policy.filesystem.deny),
                "deny_write": paths(&policy.filesystem.deny_write),
                "skipped": paths(&policy.filesystem.skipped),
            },
            "network": {
                "allow": policy.network.allow.iter().map(|r| json!({"host": r.value.to_string(), "provenance": prov(&r.prov)})).collect::<Vec<_>>(),
                "implicit_credential_allows": implicit.iter().map(|(n, h)| json!({"host": h.to_string(), "credential": n})).collect::<Vec<_>>(),
                "loopback_ports": policy.network.loopback_ports.iter().map(|r| r.value).collect::<Vec<_>>(),
                "unknown": format!("{:?}", policy.network.unknown).to_lowercase(),
            },
            "credentials": creds.iter().map(|c| json!({"name": c.name, "source": c.source.describe(), "destinations": c.destinations.iter().map(|d| d.host.to_string()).collect::<Vec<_>>(), "provenance": prov(&c.prov)})).collect::<Vec<_>>(),
            "gates": policy.gates.iter().map(|r| json!({"id": r.value.id, "provenance": prov(&r.prov)})).collect::<Vec<_>>(),
            "builtin_gates": builtin_gates.iter().map(|g| g.id.clone()).collect::<Vec<_>>(),
            "protected_paths": protected,
            "persistence_paths": persistence,
            "coverage": coverage(ctx.platform),
            "pending": pending.as_ref().map(|(p, g)| json!({"file": p.to_string_lossy(), "status": "pending review", "effective_grants": g.clone().unwrap_or_default(), "error": g.clone().err()})),
            "policy_hash": policy.policy_hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        });
        return ok(serde_json::to_string_pretty(&v).unwrap_or_default() + "\n");
    }
    if mode == Explain::Summary {
        return ok(summary(
            ctx,
            &root,
            file_state,
            &policy,
            &creds,
            &builtin_gates,
            &protected,
        ));
    }
    let mut o = format!(
        "Policy for {}\nProject file: {file_state}\n",
        root.display()
    );
    if !policy.presets.is_empty() {
        o.push_str(&format!("Presets: {}\n", policy.presets.join(", ")));
    }
    o.push_str("\nFilesystem:\n");
    for (what, v) in [
        ("read", &policy.filesystem.read),
        ("write", &policy.filesystem.write),
        ("deny", &policy.filesystem.deny),
        ("deny_write", &policy.filesystem.deny_write),
    ] {
        for r in v {
            o.push_str(&format!(
                "  {what:<10} {}  {}\n",
                r.path.display(),
                prov(&r.prov)
            ));
        }
    }
    for r in &policy.filesystem.skipped {
        o.push_str(&format!(
            "  skipped    {} (missing at start)  {}\n",
            r.literal.display(),
            prov(&r.prov)
        ));
    }
    o.push_str("\nNetwork:\n");
    for r in &policy.network.allow {
        o.push_str(&format!("  allow {}  {}\n", r.value, prov(&r.prov)));
    }
    for (n, h) in &implicit {
        o.push_str(&format!("  allow {h}  [implicit: credential {n}]\n"));
    }
    for r in &policy.network.loopback_ports {
        o.push_str(&format!("  loopback port {}  {}\n", r.value, prov(&r.prov)));
    }
    o.push_str(&format!(
        "  unknown hosts: {}\n",
        format!("{:?}", policy.network.unknown).to_lowercase()
    ));
    o.push_str("\nCredentials:\n");
    if creds.is_empty() {
        o.push_str("  none\n");
    }
    for c in &creds {
        let hosts = c
            .destinations
            .iter()
            .map(|d| d.host.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        o.push_str(&format!(
            "  {} ({}) → {hosts}  {}\n",
            c.name,
            c.source.describe(),
            prov(&c.prov)
        ));
    }
    o.push_str("\nGated actions:\n");
    for g in &builtin_gates {
        o.push_str(&format!("  {}  [builtin]\n", g.id));
    }
    for r in &policy.gates {
        o.push_str(&format!("  {}  {}\n", r.value.id, prov(&r.prov)));
    }
    o.push_str(&format!(
        "\nProtected paths (never readable): {}\n",
        protected.join(", ")
    ));
    o.push_str(&format!(
        "Persistence paths (never writable): {}\n",
        persistence.join(", ")
    ));
    o.push_str(&format!(
        "\nCoverage on {}:\n",
        if ctx.platform == Platform::MacOs {
            "macOS"
        } else {
            "Linux"
        }
    ));
    for c in coverage(ctx.platform) {
        o.push_str(&format!("  {c}\n"));
    }
    if policy.presets.iter().any(|p| p == "claude-code") {
        o.push_str("\nclaude-code: state lives in ~/.claude/.claude.json, seeded once from ~/.claude.json; delete it to re-seed.\n");
    }
    if let Some((p, g)) = pending {
        o.push_str(&format!(
            "\n{} is pending review and NOT applied. Review it with muzzle policy trust.\n",
            p.display()
        ));
        match g {
            Ok(g) => {
                o.push_str("Its effective grants would be:\n");
                for l in g {
                    o.push_str(&format!("  {l}\n"));
                }
            }
            Err(e) => o.push_str(&format!("It doesn't parse: {e}\n")),
        }
    }
    ok(o)
}

// @spec CLI-POL-005
fn summary(
    ctx: &Ctx,
    root: &Path,
    file_state: &str,
    policy: &ResolvedPolicy,
    creds: &[sandbox_core::cred::Credential],
    gates: &[sandbox_core::gate::GateRule],
    protected: &[String],
) -> String {
    let home = &ctx.locations.home;
    let mut o = format!("muzzle policy for {}\n", tilde(root, home));
    let presets = if policy.presets.is_empty() {
        String::new()
    } else {
        format!("; presets: {}", policy.presets.join(", "))
    };
    o.push_str(&format!("  muzzle.toml: {file_state}{presets}\n"));
    if file_state == "pending review" {
        o.push_str("  It is NOT applied until you review it: muzzle policy trust\n");
    }
    let writes: Vec<String> = policy
        .filesystem
        .write
        .iter()
        .map(|r| {
            if r.path == root {
                "this project".to_string()
            } else if r.path == session_tmp_form(&ctx.locations) {
                "a temp folder".to_string()
            } else {
                tilde(&r.path, home)
            }
        })
        .collect();
    let mut w = writes.clone();
    if let Some(i) = w.iter().position(|x| x == "this project") {
        let p = w.remove(i);
        w.insert(0, p);
    }
    o.push_str(&format!("  Can write: {}\n", named(&w, 4)));
    let hosts: Vec<String> = policy
        .network
        .allow
        .iter()
        .map(|r| r.value.to_string())
        .collect();
    o.push_str(&format!(
        "  Can reach: {}\n",
        if hosts.is_empty() {
            "only the hosts its keys need".into()
        } else {
            named(&hosts, 5)
        }
    ));
    if creds.is_empty() {
        o.push_str("  Keys: none\n");
    } else {
        let k: Vec<String> = creds
            .iter()
            .map(|c| {
                let h: Vec<String> = c.destinations.iter().map(|d| d.host.to_string()).collect();
                format!("{} → {}", c.name, named(&h, 2))
            })
            .collect();
        let more = k.len().saturating_sub(4);
        let mut keys = k.into_iter().take(4).collect::<Vec<_>>().join("; ");
        if more > 0 {
            keys.push_str(&format!("; and {more} more"));
        }
        o.push_str(&format!(
            "  Keys: {keys} (the agent sees placeholders, never the values)\n"
        ));
    }
    let sealed: Vec<String> = protected.to_vec();
    o.push_str(&format!(
        "  Sealed, never readable: {}\n",
        named(&sealed, 6)
    ));
    let mut asks: Vec<&str> = vec![];
    let mut refused: Vec<&str> = vec![];
    let mut other = 0;
    for g in gates
        .iter()
        .filter(|g| {
            if g.action != sandbox_core::gate::Action::Deny {
                return true;
            }
            refused.extend(gate_words(&g.id));
            false
        })
        .map(|g| g.id.as_str())
        .chain(policy.gates.iter().map(|r| r.value.id.as_str()))
    {
        match gate_words(g) {
            Some(w) if !asks.contains(&w) => asks.push(w),
            Some(_) => {}
            None => other += 1,
        }
    }
    asks.sort_by_key(|w| GATE_ORDER.iter().position(|g| g == w));
    let mut a = asks.join(", ");
    if other > 0 {
        a.push_str(&format!(", and {other} more"));
    }
    if !refused.is_empty() {
        a.push_str(&format!("; refuses {}", refused.join(", ")));
    }
    o.push_str(&format!("  Asks you first: {a}\n"));
    o.push_str(&format!(
        "  Unknown hosts: {}\n",
        match policy.network.unknown {
            sandbox_core::policy::Unknown::Prompt =>
                "asks you at a terminal, blocked when unattended",
            sandbox_core::policy::Unknown::Deny =>
                "denied at once, listed at the end (to be asked instead: network.unknown = \"prompt\" in your user config)",
        }
    ));
    o.push_str("Every rule and where it comes from: muzzle policy explain --all\n");
    o
}

// @spec CLI-POL-003
pub fn policy_trust(ctx: &Ctx, reviewer: &mut dyn Reviewer) -> Outcome {
    if !ctx.interactive {
        return fail("muzzle: policy trust needs an interactive terminal\n".into());
    }
    let r = (|| {
        let root =
            sandbox_core::policy::root::discover_project_root(&ctx.cwd, &ctx.locations.home)?;
        let file = ProjectFile::load(&root)?;
        let store = TrustStore::open(&ctx.locations.state_dir).map_err(|e| PolicyError {
            spec: "POL-TRUST-001",
            file: None,
            line: None,
            col: None,
            message: format!("cannot open the trust store: {e}"),
        })?;
        trust_gate(&store, &root, file.as_ref(), true, reviewer)
    })();
    use sandbox_core::policy::trust::TrustOutcome::*;
    match r {
        Ok(NoProjectFile) => ok("No muzzle.toml in this project.\n".into()),
        Ok(AlreadyTrusted | Pinned) => ok("muzzle.toml is already trusted.\n".into()),
        Ok(Approved) => ok("muzzle.toml trusted.\n".into()),
        Ok(RemovalConfirmed) => {
            ok("Removal of muzzle.toml confirmed; its trust entry is cleared.\n".into())
        }
        Err(e) => fail(format!("muzzle: {e}\n")),
    }
}

/// The doctor's preset line (CLI-DOC-003).
// @spec CLI-DOC-003
pub fn doctor_presets_line(presets: &[String], from_file: bool) -> String {
    const PICKED: &str = "chosen from the agent command at muzzle run \
        (claude → claude-code, codex → codex, cursor-agent → cursor-agent)";
    if from_file {
        let names = if presets.is_empty() {
            "none".to_string()
        } else {
            presets.join(", ")
        };
        format!("presets: {names} (from muzzle.toml extends)")
    } else if presets.is_empty() {
        format!("presets: {PICKED}")
    } else {
        format!("presets: {}, plus one {PICKED}", presets.join(", "))
    }
}

// @spec CLI-POL-004
pub fn policy_check(ctx: &Ctx) -> Outcome {
    let mut errors = vec![];
    let mut checked = vec![];
    let user = ctx.locations.config_dir.join("config.toml");
    if let Ok(b) = std::fs::read(&user) {
        let src = Source {
            provider: "user-file".into(),
            location: user.to_string_lossy().into_owned(),
        };
        if let Err(e) = parse_layer(&b, LayerKind::User, src) {
            errors.push(e.to_string());
        }
        checked.push(user);
    }
    match sandbox_core::policy::root::discover_project_root(&ctx.cwd, &ctx.locations.home)
        .and_then(|r| ProjectFile::load(&r))
    {
        Ok(Some(f)) => {
            let src = Source {
                provider: "project-file".into(),
                location: f.path.to_string_lossy().into_owned(),
            };
            if let Err(e) = parse_layer(&f.bytes, LayerKind::Project, src) {
                errors.push(e.to_string());
            }
            checked.push(f.path);
        }
        Ok(None) => {}
        Err(e) => errors.push(e.to_string()),
    }
    if errors.is_empty() {
        let list = checked
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        ok(if checked.is_empty() {
            "No policy files to check.\n".into()
        } else {
            format!("valid: {list}\n")
        })
    } else {
        fail(errors.iter().map(|e| format!("{e}\n")).collect())
    }
}

/// Resolve a session `<id>` (prefix or `last`) to its log.
// @spec CLI-CMD-004
pub fn resolve_id(sessions_dir: &Path, id: &str) -> Result<PathBuf, String> {
    use sandbox_core::audit::store::{ResolveError, resolve_session};
    resolve_session(sessions_dir, id).map_err(|e| match e {
        ResolveError::NotFound => {
            format!("no session matches {id:?}; list them with muzzle sessions")
        }
        ResolveError::Ambiguous(v) => format!("{id:?} matches several sessions: {}", v.join(", ")),
    })
}

/// The session's `session.start` and `session.end` data, read from its log.
fn log_summary(path: &Path) -> (Option<Value>, Option<Value>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let mut start = None;
    let mut end = None;
    for l in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        match v["type"].as_str() {
            Some("session.start") if start.is_none() => start = Some(v["data"].clone()),
            Some("session.end") => end = Some(v["data"].clone()),
            _ => {}
        }
    }
    (start, end)
}

fn rfc3339(t: std::time::SystemTime) -> String {
    sandbox_core::audit::time::format(t)
        .chars()
        .take(19)
        .collect::<String>()
        + "Z"
}

// @spec CLI-SES-001
// @spec DASH-NAME-005
pub fn sessions(sessions_dir: &Path, limit: Option<usize>, json: bool) -> Outcome {
    let index = match sandbox_core::audit::store::read_index(sessions_dir) {
        Ok(i) => i,
        Err(e) => return fail(format!("muzzle: cannot read the session index: {e}\n")),
    };
    let scrubber = sandbox_core::audit::scrub::Scrubber::new();
    let mut rows: Vec<Value> = index
        .iter()
        .rev()
        .map(|e| {
            let (start, end) = log_summary(&sessions_dir.join(format!("{}.jsonl", e.session_id)));
            let project = start.as_ref().and_then(|s| s["project_root"].as_str().map(str::to_string)).unwrap_or_default();
            let argv: Vec<String> = start
                .as_ref()
                .and_then(|s| s["argv"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            let command = scrubber.scrub_argv(&argv).join(" ");
            let exit = end.as_ref().and_then(|e| e["exit_code"].as_i64());
            json!({
                "session_id": e.session_id,
                "name": e.name,
                "start": rfc3339(e.start),
                "project": project,
                "command": command,
                "exit_code": exit,
                "status": format!("{:?}", e.status).to_lowercase().replace("sealfailed", "seal_failed"),
            })
        })
        .collect();
    if let Some(n) = limit {
        rows.truncate(n);
    }
    if json {
        return ok(serde_json::to_string_pretty(&rows).unwrap_or_default() + "\n");
    }
    if rows.is_empty() {
        return ok("No sessions.\n".into());
    }
    let mut o = String::new();
    for r in &rows {
        let exit = r["exit_code"]
            .as_i64()
            .map_or("-".to_string(), |c| c.to_string());
        // The session's name, when it has one (DASH-NAME-005).
        let name = r["name"]
            .as_str()
            .filter(|n| !n.is_empty())
            .map(|n| format!("{n}  "))
            .unwrap_or_default();
        o.push_str(&format!(
            "{}  {}  {}  exit {exit}  {name}{}  {}\n",
            r["session_id"].as_str().unwrap_or(""),
            r["start"].as_str().unwrap_or(""),
            r["status"].as_str().unwrap_or(""),
            r["project"].as_str().unwrap_or(""),
            r["command"].as_str().unwrap_or("")
        ));
    }
    ok(o)
}

/// Write `bytes` to `out` (exclusive create) or return them for stdout.
// @spec CLI-SES-002
pub fn export_output(
    bytes: &[u8],
    out: Option<&Path>,
    stdout: &mut dyn Write,
) -> Result<(), String> {
    let Some(p) = out else {
        return stdout
            .write_all(bytes)
            .and_then(|_| stdout.flush())
            .map_err(|e| e.to_string());
    };
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| "bad path".to_string())?;
    // SAFETY: NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "{}: {}",
            p.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: owned descriptor from open.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// A finished session's guard items, as GATE stored them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardSession {
    pub session_id: String,
    pub project: PathBuf,
    /// Device and inode of the project directory at session start.
    pub project_id: (u64, u64),
    pub unresolved: usize,
}

/// GATE's stored guard state and its review (cross-segment seam: see TODO).
pub trait GuardSessions {
    /// Sessions with stored guard items, oldest first.
    fn list(&self) -> Vec<GuardSession>;
    /// Run GATE's review overlay and safe file operations on the session's items.
    fn review(&self, session: &GuardSession) -> Result<(), String>;
}

/// GATE's stored guard state under `<state dir>/guard/` (GATE-GRD-019), reviewed on the
/// controlling terminal.
pub struct StateGuardStore {
    state_dir: PathBuf,
}

impl StateGuardStore {
    pub fn new(state_dir: PathBuf) -> StateGuardStore {
        StateGuardStore { state_dir }
    }
}

impl GuardSessions for StateGuardStore {
    fn list(&self) -> Vec<GuardSession> {
        sandbox_core::gate::guard::stored_sessions(&self.state_dir)
            .into_iter()
            .map(|s| GuardSession {
                session_id: s.session,
                project: s.project,
                project_id: s.project_id,
                unresolved: s.unresolved,
            })
            .collect()
    }
    fn review(&self, session: &GuardSession) -> Result<(), String> {
        let tty = TtyOverlay::open().map_err(|e| format!("/dev/tty: {e}"))?;
        sandbox_core::gate::guard::review_stored(&self.state_dir, &session.session_id, &tty)
            .map(|_| ())
    }
}

/// The review overlay on the controlling terminal, in raw mode while an item is shown.
struct TtyOverlay {
    tty: std::fs::File,
    raw: std::sync::Mutex<Option<sandbox_core::proc::pty::TerminalGuard>>,
}

impl TtyOverlay {
    fn open() -> std::io::Result<TtyOverlay> {
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")?;
        Ok(TtyOverlay {
            tty,
            raw: std::sync::Mutex::new(None),
        })
    }
}

impl sandbox_core::gate::engine::Overlay for TtyOverlay {
    fn open(&self) {
        use std::os::fd::AsRawFd;
        let fd = self.tty.as_raw_fd();
        // SAFETY: valid descriptor; drop pending input before the item is drawn.
        unsafe { libc::tcflush(fd, libc::TCIFLUSH) };
        *self.raw.lock().unwrap_or_else(|e| e.into_inner()) =
            sandbox_core::proc::pty::TerminalGuard::enter_raw(fd).ok();
    }
    fn write(&self, bytes: &[u8]) {
        let _ = (&self.tty).write_all(bytes);
    }
    fn read(&self, timeout: std::time::Duration) -> Option<Vec<u8>> {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let mut p = libc::pollfd {
            fd: self.tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, timeout.as_millis() as libc::c_int) } <= 0 {
            return None;
        }
        let mut buf = [0u8; 64];
        match (&self.tty).read(&mut buf) {
            Ok(n) if n > 0 => Some(buf[..n].to_vec()),
            _ => None,
        }
    }
    fn close(&self) {
        // Dropping the guard restores the saved attributes.
        self.raw.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
    fn nudge(&self) {}
    /// `muzzle guard review` runs from the developer's shell: line mode (GATE-UI-009).
    fn full_screen(&self) -> bool {
        false
    }
}

// @spec CLI-GRD-001, CLI-GRD-002, CLI-GRD-003
pub fn guard_review(id: Option<&str>, interactive: bool, store: &dyn GuardSessions) -> Outcome {
    if !interactive {
        return fail("muzzle: guard review needs an interactive terminal\n".into());
    }
    let all = store.list();
    let pick = match id {
        Some(q) => {
            let q = q.to_ascii_uppercase();
            let hits: Vec<&GuardSession> = all
                .iter()
                .filter(|s| s.session_id.to_ascii_uppercase().starts_with(&q))
                .collect();
            match hits.as_slice() {
                [s] => (*s).clone(),
                [] => {
                    return fail(format!(
                        "muzzle: no session with guard items matches {q:?}\n"
                    ));
                }
                _ => return fail(format!("muzzle: {q:?} matches several sessions\n")),
            }
        }
        None => match all.iter().rev().find(|s| s.unresolved > 0) {
            Some(s) => s.clone(),
            None => return ok("No session has unresolved guard items.\n".into()),
        },
    };
    match sandbox_core::policy::persist::dir_id(&pick.project) {
        Ok(id) if id == pick.project_id => {}
        _ => {
            return fail(format!(
                "muzzle: {} is no longer the directory session {} ran in (device and inode differ); refusing to change files there\n",
                pick.project.display(),
                pick.session_id
            ));
        }
    }
    match store.review(&pick) {
        Ok(()) => ok(format!(
            "Reviewed the guard items of session {}.\n",
            pick.session_id
        )),
        Err(e) => fail(format!("muzzle: {e}\n")),
    }
}

fn platform_report(o: &mut String) -> bool {
    #[cfg(target_os = "linux")]
    {
        let f = sandbox_linux::detect::detect();
        o.push_str(&format!("Platform: Linux {}\n", f.kernel));
        match &f.landlock {
            Ok(abi) => o.push_str(&format!("  Landlock ABI {abi}\n")),
            Err(e) => o.push_str(&format!("  Landlock unavailable: {e:?}\n")),
        }
        o.push_str(&format!(
            "  seccomp user notification: {}\n  pidfd_open: {}  pidfd_getfd: {}\n",
            f.seccomp_notify, f.pidfd_open, f.pidfd_getfd
        ));
        f.landlock.is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        let v = sysctl_string("kern.osproductversion").unwrap_or_else(|| "unknown".into());
        o.push_str(&format!("Platform: macOS {v}\n  Seatbelt: available\n"));
        true
    }
}

/// Whether sessions get a private `/tmp`, probed afresh without touching the cache
/// (CLI-DOC-001, CLI-DOC-007).
// @spec CLI-DOC-007
#[cfg(target_os = "linux")]
fn private_tmp_report(o: &mut String) {
    use sandbox_linux::privtmp;
    match privtmp::probe() {
        Ok(()) => o.push_str("  private /tmp: available\n"),
        Err(e) => {
            o.push_str(&format!(
                "  private /tmp: unavailable ({e}); sessions can't use /tmp\n"
            ));
            if e == privtmp::APPARMOR {
                o.push_str(&private_tmp_fix(
                    &std::env::current_exe().unwrap_or_default(),
                ));
            }
        }
    }
}

/// The commands that install muzzle's AppArmor profile for `exe`, flush left so they paste
/// as a working heredoc (CLI-DOC-007, LNX-TMP-004).
#[cfg(target_os = "linux")]
pub fn private_tmp_fix(exe: &std::path::Path) -> String {
    let exe = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    format!(
        "  To give sessions a private /tmp, allow muzzle to create user namespaces (run again if\n  muzzle's path changes, e.g. after an upgrade):\n\nsudo tee /etc/apparmor.d/muzzle >/dev/null <<'EOF'\n{}EOF\nsudo apparmor_parser -r /etc/apparmor.d/muzzle\n\n",
        sandbox_linux::privtmp::apparmor_profile(&exe)
    )
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: size query with a null buffer.
    if unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: buffer of the reported size.
    if unsafe {
        libc::sysctlbyname(
            c.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(len);
    Some(
        String::from_utf8_lossy(&buf)
            .trim_end_matches('\0')
            .to_string(),
    )
}

fn git_version(path_dirs: &[PathBuf]) -> Option<String> {
    let git = path_dirs
        .iter()
        .map(|d| d.join("git"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/git"));
    let o = std::process::Command::new(git)
        .arg("--version")
        .env_clear()
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

// @spec CLI-DOC-001, CLI-DOC-002
/// For an `os-store:muzzle/<name>` credential, whether this build can read it (CLI-DOC-004).
fn secret_note(
    c: &sandbox_core::cred::Credential,
    store: &dyn crate::secret::SecretStore,
) -> String {
    use crate::secret::SecretState;
    let sandbox_core::cred::Source::OsStore { service, account } = &c.source else {
        return String::new();
    };
    let name = &c.name;
    let ours = service == crate::secret::SERVICE;
    match store.probe_item(service, account) {
        SecretState::Readable => String::new(),
        SecretState::Missing if ours => format!(": not stored: run muzzle secret set {name}"),
        SecretState::Missing => String::new(),
        SecretState::Unreadable if ours => {
            format!(": stored, but this muzzle build can't read it: run muzzle secret set {name}")
        }
        SecretState::Unreadable => format!(
            ": stored by another program, so macOS asks for your password each session: run muzzle secret set {name}"
        ),
    }
}

// @spec CLI-DOC-004
pub fn doctor(ctx: &Ctx, store: &dyn crate::secret::SecretStore) -> Outcome {
    let mut o = String::new();
    let mut can_start = platform_report(&mut o);
    let l = &ctx.locations;
    #[cfg(target_os = "linux")]
    private_tmp_report(&mut o);
    o.push_str("\nDirectories:\n");
    let items: Vec<_> = sandbox_core::policy::locations::integrity_items(l, None)
        .into_iter()
        .map(|mut i| {
            i.optional = true;
            i
        })
        .collect();
    for (name, p) in [
        ("config", &l.config_dir),
        ("state", &l.state_dir),
        ("cache", &l.cache_dir),
    ] {
        let note = if p.exists() {
            ""
        } else {
            " (created on first run)"
        };
        o.push_str(&format!("  {name}: {}{note}\n", p.display()));
    }
    match sandbox_core::policy::locations::check_integrity(&items) {
        Ok(()) => o.push_str("  integrity: ok\n"),
        Err(e) => {
            can_start = false;
            o.push_str(&format!("  integrity: FAILED: {}\n", e.message));
        }
    }
    let trust = l.cache_dir.join("trust");
    match std::fs::metadata(&trust).and_then(|m| m.modified()) {
        Ok(t) => {
            let age = t.elapsed().unwrap_or_default().as_secs();
            o.push_str(&format!(
                "  trust files: {} (built {}h ago)\n",
                trust.display(),
                age / 3600
            ));
        }
        Err(_) => o.push_str("  trust files: not built yet (built on first run)\n"),
    }
    if ctx.platform == Platform::MacOs {
        let installed = std::fs::read(l.state_dir.join("ca/ca.der"))
            .ok()
            .is_some_and(|der| egress::trust_cmd::installed(&der, &crate::trust::SystemKeychain));
        o.push_str(&format!(
            "  muzzle CA in the login Keychain: {}\n",
            if installed {
                "installed"
            } else {
                "not installed (muzzle trust install)"
            }
        ));
    }
    match git_version(&ctx.path_dirs) {
        Some(v) => {
            let okv = egress::git::version_ok(&v);
            o.push_str(&format!(
                "\n{v}{}\n",
                if okv == Some(false) {
                    " (too old for muzzle's git rewrites)"
                } else {
                    ""
                }
            ));
        }
        None => o.push_str("\ngit: not found\n"),
    }
    let agents = crate::init::detect_agents(&ctx.path_dirs);
    o.push_str(&format!(
        "Agents on PATH: {}\n",
        if agents.is_empty() {
            "none".into()
        } else {
            agents.join(", ")
        }
    ));
    let mut not_a_project = false;
    let mut unsupplied: Vec<String> = vec![];
    match project(ctx) {
        Ok((root, state)) => {
            o.push_str(&format!("Project: {}\n", root.display()));
            let from_file = !matches!(state, ProjectState::None);
            match &state {
                ProjectState::Pending(f) => {
                    o.push_str(&format!(
                        "  {} is pending review: run muzzle policy trust\n",
                        f.path.display()
                    ));
                    if !ctx.interactive {
                        can_start = false;
                    }
                    let src = Source {
                        provider: "project-file".into(),
                        location: f.path.to_string_lossy().into_owned(),
                    };
                    if let Err(e) = parse_layer(&f.bytes, LayerKind::Project, src) {
                        o.push_str(&format!("  {e}\n"));
                        can_start = false;
                    }
                }
                ProjectState::Trusted(_) | ProjectState::None => {}
            }
            match resolve_readonly(ctx, &root, &state, None) {
                Ok(p) => {
                    o.push_str(&format!(
                        "  {}\n",
                        doctor_presets_line(&p.presets, from_file)
                    ));
                    let creds = sandbox_core::cred::credentials(&p).unwrap_or_default();
                    o.push_str("Credentials that would be active:\n");
                    if creds.is_empty() {
                        o.push_str("  none\n");
                    }
                    for c in &creds {
                        let note = secret_note(c, store);
                        if !note.is_empty() {
                            unsupplied.push(c.name.clone());
                        }
                        o.push_str(&format!("  {} ({}){note}\n", c.name, c.source.describe(),));
                    }
                    // @spec CLI-DOC-008
                    let tc = crate::toolchains::Ctx::for_session(l, &root, ctx.platform);
                    let roots = crate::toolchains::resolve(
                        &tc,
                        &ctx.env,
                        None,
                        &crate::toolchains::Limits::default(),
                        std::time::SystemTime::now(),
                    );
                    for line in crate::toolchains::doctor_lines(&roots, &l.home) {
                        o.push_str(&line);
                        o.push('\n');
                    }
                }
                Err(e) => {
                    can_start = false;
                    o.push_str(&format!("  policy: {e}\n"));
                }
            }
        }
        Err(e) if e.spec == "POL-ROOT-003" => {
            not_a_project = true;
            o.push_str("Project: none here (this is your home folder or above it)\n");
        }
        Err(e) => {
            can_start = false;
            o.push_str(&format!("Project: {e}\n"));
        }
    }
    // @spec CLI-DOC-005, CLI-DOC-006
    let verdict = if can_start && not_a_project {
        "muzzle is set up. cd into a project folder to start a session there.".to_string()
    } else if can_start && !unsupplied.is_empty() {
        format!(
            "A session can start here, but muzzle can't supply: {}. Run muzzle secret set <name> for each.",
            unsupplied.join(", ")
        )
    } else if can_start {
        "A session can start here.".to_string()
    } else {
        "A session can't start here; fix the items above.".to_string()
    };
    o.push_str(&format!("\n{verdict}\n"));
    let can_start = can_start && !not_a_project;
    Outcome {
        code: if can_start { 0 } else { 1 },
        output: o,
    }
}
