//! The resolution pipeline: trust gate, seed hook, canonicalization, restrictions, merge,
//! validation and `policy_hash` (POL-MERGE).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use super::builtin::{BuiltinProvider, preset_layer};
use super::managed::SignedFileProvider;
use super::paths::{
    CanonCache, Tokens, expand, is_within, key, keys_related, volume_is_case_insensitive,
};
use super::providers::{ProjectFileProvider, UserFileProvider, load_user_layer};
use super::trust::TrustStore;
use super::{
    AuditSection, CredentialEntry, DomainPattern, GateEntry, LayerKind, LoadContext, PolicyError,
    PolicyLayer, PolicyProvider, Provenance, Rule, TrustClass, Unknown, WarningsSection,
};

/// Called between the trust gate and canonicalization (POL-TRUST-009, CLI-SEED-001).
pub trait ResolveHooks {
    /// Create seed files and dirs for the presets that will be applied.
    fn seed(&mut self, applied_presets: &[String]);
}

/// No-op hooks.
pub struct NoHooks;
impl ResolveHooks for NoHooks {
    fn seed(&mut self, _applied_presets: &[String]) {}
}

/// A filesystem grant after expansion and canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRule {
    pub path: PathBuf,
    /// Literal expanded form, kept for protected and persistence paths (POL-PATH-005).
    pub literal: PathBuf,
    pub prov: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedFs {
    pub read: Vec<PathRule>,
    pub write: Vec<PathRule>,
    pub deny: Vec<PathRule>,
    pub deny_write: Vec<PathRule>,
    /// Grants whose path did not exist at session start (POL-PATH-007).
    pub skipped: Vec<PathRule>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedNet {
    pub allow: Vec<Rule<DomainPattern>>,
    pub loopback_ports: Vec<Rule<u16>>,
    pub unix_sockets: Vec<PathRule>,
    pub unknown: Unknown,
}

/// The one immutable policy value a session uses.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedPolicy {
    pub filesystem: ResolvedFs,
    pub network: ResolvedNet,
    pub credentials: Vec<Rule<CredentialEntry>>,
    pub gates: Vec<Rule<GateEntry>>,
    pub prompt_timeout: Option<u32>,
    /// `[dash] prompt_timeout` (DASH-PR-006).
    pub dash_prompt_timeout: Option<u32>,
    /// `[dash] detach_key` (DASH-ATT-013).
    pub dash_detach_key: Option<String>,
    pub git_hosts: Vec<Rule<DomainPattern>>,
    pub protected_refs: Vec<Rule<String>>,
    pub push_repos: Vec<Rule<String>>,
    /// `[gating] ci_paths`, a union across layers (POL-MERGE-009).
    pub ci_paths: Vec<Rule<String>>,
    pub guard_review_paths: Vec<Rule<String>>,
    pub env_pass: Vec<Rule<String>>,
    pub warnings: WarningsSection,
    pub shutdown_grace: Option<u32>,
    pub audit: AuditSection,
    pub posix_shm: bool,
    /// `[terminal] new_ptys`, from the user layer only (POL-MERGE-013).
    pub new_ptys: bool,
    /// Presets applied, in order.
    pub presets: Vec<String>,
    pub provider_ids: Vec<String>,
    pub policy_hash: [u8; 32],
    /// The SHA-256 of the project file that was reviewed and parsed; `None` without one.
    pub project_sha256: Option<[u8; 32]>,
}

/// Resolves policy from an ordered provider list (POL-PROV-001).
pub struct Resolver {
    pub providers: Vec<Box<dyn PolicyProvider>>,
}

fn tokens(ctx: &LoadContext) -> Tokens {
    Tokens {
        home: ctx.locations.home.clone(),
        project: ctx.project_root.clone(),
        tmp: ctx.tmp_dir.clone(),
        cache_home: ctx.locations.cache_home.clone(),
        data_home: ctx.locations.data_home.clone(),
    }
}

impl Resolver {
    /// The default provider list (POL-PROV-002): builtin, managed (only when the user config
    /// configures it), user file, project file. Reads the user config to find `[managed]`.
    // @spec POL-PROV-002
    pub fn default_providers(
        ctx: &LoadContext,
        reviewer: Box<dyn super::trust::Reviewer + Send>,
    ) -> Result<Vec<Box<dyn PolicyProvider>>, PolicyError> {
        let user = load_user_layer(ctx)?;
        let mut v: Vec<Box<dyn PolicyProvider>> = vec![Box::new(BuiltinProvider)];
        if let Some(u) = &user
            && let Some(m) = &u.managed
        {
            let t = tokens(ctx);
            let path = expand(&m.path, &t)?;
            let write_grants = u
                .filesystem
                .write
                .iter()
                .filter_map(|r| expand(&r.value, &t).ok())
                .collect();
            v.push(Box::new(SignedFileProvider {
                path,
                pubkey: m.pubkey.clone(),
                state_dir: ctx.locations.state_dir.clone(),
                write_grants,
            }));
        }
        v.push(Box::new(UserFileProvider));
        let store = TrustStore::open(&ctx.locations.state_dir).map_err(|e| PolicyError {
            spec: "POL-TRUST-001",
            file: Some(ctx.locations.state_dir.join("trust")),
            line: None,
            col: None,
            message: format!("cannot open the trust store: {e}"),
        })?;
        v.push(Box::new(ProjectFileProvider {
            store,
            reviewer: Mutex::new(reviewer),
        }));
        Ok(v)
    }

    // @spec POL-PROV-001, POL-PROV-003, POL-PROV-006, POL-TRUST-009
    pub fn resolve(
        &self,
        ctx: &LoadContext,
        hooks: &mut dyn ResolveHooks,
    ) -> Result<ResolvedPolicy, PolicyError> {
        let mut layers = vec![];
        let mut ids = vec![];
        for p in &self.providers {
            ids.push(p.id().to_string());
            for mut l in p.load(ctx)? {
                if l.kind.is_none() {
                    l.kind = Some(if p.trust() == TrustClass::Untrusted {
                        LayerKind::Project
                    } else {
                        LayerKind::User
                    });
                }
                layers.push(l);
            }
        }
        // Every layer has passed its trust gate here; seed, then canonicalize (POL-TRUST-009).
        let ordered = order(&layers);
        hooks.seed(&applied_presets(&ordered));
        let mut r = merge_layers(&layers, ctx)?;
        r.provider_ids = ids;
        Ok(r)
    }
}

fn kind(l: &PolicyLayer) -> LayerKind {
    l.kind.unwrap_or(LayerKind::User)
}

/// Layers in layer order (POL-PROV-002), stable within a kind.
fn order(layers: &[PolicyLayer]) -> Vec<&PolicyLayer> {
    let mut v: Vec<&PolicyLayer> = layers.iter().collect();
    v.sort_by_key(|l| kind(l));
    v
}

/// Presets named by `extends` in any layer, once each, in first-listed order.
fn applied_presets(layers: &[&PolicyLayer]) -> Vec<String> {
    let mut seen = HashSet::new();
    layers
        .iter()
        .flat_map(|l| l.extends.iter())
        .map(|r| r.value.clone())
        .filter(|n| seen.insert(n.clone()))
        .collect()
}

fn at(spec: &'static str, prov: &Provenance, message: String) -> PolicyError {
    PolicyError {
        spec,
        file: Some(PathBuf::from(&prov.source)),
        line: Some(prov.line),
        col: Some(prov.col),
        message,
    }
}

/// Merge a named entry with the collision rules (POL-MERGE-003).
fn merge_named<T>(
    acc: &mut Vec<(LayerKind, Rule<T>)>,
    k: LayerKind,
    rule: Rule<T>,
    key: impl Fn(&T) -> String,
    what: &str,
) -> Result<(), PolicyError> {
    let name = key(&rule.value);
    match acc.iter().position(|(_, r)| key(&r.value) == name) {
        None => acc.push((k, rule)),
        Some(i) => {
            let prev = acc[i].0;
            if k == LayerKind::User && matches!(prev, LayerKind::Builtin | LayerKind::Preset) {
                acc[i] = (k, rule);
            } else {
                let p = &acc[i].1.prov;
                return Err(at(
                    "POL-MERGE-003",
                    &rule.prov,
                    format!(
                        "{what} {name:?} is already defined by {} ({}:{}); only the user config may replace a built-in or preset entry",
                        p.provider, p.source, p.line
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Resolution after the trust gate and seed hook: token expansion, canonicalization,
/// project-layer path restrictions, merge, validation and `policy_hash` (POL-MERGE-001 to 011).
/// `layers` must be in provider order; each layer's `kind` must be set.
// @spec POL-MERGE-001, POL-MERGE-002, POL-MERGE-003, POL-MERGE-004, POL-MERGE-005, POL-MERGE-006, POL-MERGE-007
// @spec POL-MERGE-008, POL-MERGE-009, POL-MERGE-010, POL-MERGE-011, POL-MERGE-013, POL-PATH-005, POL-PATH-007, POL-PROJ-005, POL-LOC-004
pub fn merge_layers(
    layers: &[PolicyLayer],
    ctx: &LoadContext,
) -> Result<ResolvedPolicy, PolicyError> {
    let given = order(layers);
    let presets = applied_presets(&given);
    let preset_layers: Vec<PolicyLayer> = presets
        .iter()
        .map(|n| preset_layer(n))
        .collect::<Result<_, _>>()?;
    // Built-ins, then presets (explicit and via `extends`), then the rest.
    let mut all: Vec<&PolicyLayer> = given
        .iter()
        .copied()
        .filter(|l| kind(l) <= LayerKind::Preset)
        .collect();
    all.extend(preset_layers.iter());
    all.extend(
        given
            .iter()
            .copied()
            .filter(|l| kind(l) > LayerKind::Preset),
    );

    let t = tokens(ctx);
    let ci = volume_is_case_insensitive(&ctx.locations.home);
    let cache = std::cell::RefCell::new(CanonCache::default());
    let project = cache.borrow_mut().canonicalize(&ctx.project_root);
    let resolve_path = |r: &Rule<String>| -> Result<PathRule, PolicyError> {
        let literal = expand(&r.value, &t).map_err(|e| at(e.spec, &r.prov, e.message))?;
        Ok(PathRule {
            path: cache.borrow_mut().canonicalize(&literal),
            literal,
            prov: r.prov.clone(),
        })
    };

    let mut fs = super::resolve::ResolvedFs::default();
    let mut grants: Vec<(bool, PathRule)> = vec![]; // (is_write, rule)
    let mut allow: Vec<Rule<DomainPattern>> = vec![];
    let mut ports: Vec<Rule<u16>> = vec![];
    let mut sockets: Vec<PathRule> = vec![];
    // @spec POL-MERGE-010
    let mut any_prompt = false;
    let mut any_deny = false;
    let mut creds = vec![];
    let mut gates = vec![];
    let mut git_hosts: Vec<Rule<DomainPattern>> = vec![];
    let mut protected_refs: Vec<Rule<String>> = vec![];
    let mut push_repos: Vec<Rule<String>> = vec![];
    let mut ci_paths: Vec<Rule<String>> = vec![];
    let mut review: Vec<Rule<String>> = vec![];
    let mut env_pass: Vec<Rule<String>> = vec![];
    let mut warnings = WarningsSection::default();
    let mut prompt_timeout = None;
    let mut shutdown_grace = None;
    let mut audit = AuditSection::default();
    let mut posix_shm = false;
    let mut new_ptys = false;
    let mut dash_prompt_timeout = None;
    let mut dash_detach_key = None;
    let mut provider_ids: Vec<String> = vec![];

    fn union<T: Clone, K: PartialEq>(
        acc: &mut Vec<Rule<T>>,
        add: &[Rule<T>],
        key: impl Fn(&T) -> K,
    ) {
        for r in add {
            if !acc.iter().any(|x| key(&x.value) == key(&r.value)) {
                acc.push(r.clone());
            }
        }
    }

    for l in &all {
        let k = kind(l);
        if let Some(s) = &l.source
            && !provider_ids.contains(&s.provider)
        {
            provider_ids.push(s.provider.clone());
        }
        for (is_write, list) in [(false, &l.filesystem.read), (true, &l.filesystem.write)] {
            for r in list {
                grants.push((is_write, resolve_path(r)?));
            }
        }
        for r in &l.filesystem.deny {
            fs.deny.push(resolve_path(r)?);
        }
        for r in &l.filesystem.deny_write {
            fs.deny_write.push(resolve_path(r)?);
        }
        union(&mut allow, &l.network.allow, |v| v.clone());
        union(&mut ports, &l.network.loopback_ports, |v| *v);
        for r in &l.network.unix_sockets {
            let p = resolve_path(r)?;
            if !sockets.iter().any(|s| s.path == p.path) {
                sockets.push(p);
            }
        }
        match l.network.unknown.as_ref().map(|u| u.value) {
            Some(Unknown::Deny) => any_deny = true,
            Some(Unknown::Prompt) => any_prompt = true,
            None => {}
        }
        for c in &l.credentials {
            merge_named(
                &mut creds,
                k,
                c.clone(),
                |v: &CredentialEntry| v.name.clone(),
                "credential",
            )?;
        }
        for g in &l.gates {
            merge_named(
                &mut gates,
                k,
                g.clone(),
                |v: &GateEntry| v.id.clone(),
                "gate",
            )?;
        }
        union(&mut git_hosts, &l.gating.git_hosts, |v| v.clone());
        union(&mut protected_refs, &l.gating.protected_refs, |v| v.clone());
        union(&mut push_repos, &l.gating.push_repos, |v| v.clone());
        // @spec POL-MERGE-009
        union(&mut ci_paths, &l.gating.ci_paths, |v| v.clone());
        union(&mut review, &l.guard_review_paths, |v| v.clone());
        union(&mut env_pass, &l.env_pass, |v| v.clone());
        if let Some(w) = &l.warnings {
            warnings.env_credential = w.env_credential.or(warnings.env_credential);
            warnings.ancestor_env = w.ancestor_env.or(warnings.ancestor_env);
            warnings.agent_credential_files =
                w.agent_credential_files.or(warnings.agent_credential_files);
        }
        if let Some(p) = &l.gating.prompt_timeout {
            prompt_timeout = Some(p.value);
        }
        if let Some(s) = &l.session {
            shutdown_grace = s.shutdown_grace.or(shutdown_grace);
        }
        if let Some(a) = &l.audit {
            audit = a.clone();
        }
        posix_shm |= l.ipc_posix_shm == Some(true);
        if k == LayerKind::User {
            new_ptys |= l.terminal_new_ptys == Some(true);
            if let Some(t) = &l.dash_prompt_timeout {
                dash_prompt_timeout = Some(t.value);
            }
            if let Some(k) = &l.dash_detach_key {
                dash_detach_key = Some(k.clone());
            }
        }
    }

    // POL-ROOT-006: a linked worktree's common dir that can't be granted.
    let commons: Vec<PathBuf> = grants
        .iter()
        .filter(|(w, g)| *w && g.prov.source == super::builtin::LINKED_WORKTREE)
        .map(|(_, g)| g.path.clone())
        .collect();
    for c in &commons {
        if let Some(reason) = ungrantable(c, &fs, ctx, ci, &cache) {
            return Err(PolicyError {
                spec: "POL-ROOT-006",
                file: None,
                line: None,
                col: None,
                message: format!(
                    "this linked worktree's repository git dir {} {reason}; muzzle can't let the agent write there. Run the agent in a checkout of a repository kept elsewhere",
                    c.display()
                ),
            });
        }
    }
    // POL-MERGE-006: no denies inside {project} or a granted common dir.
    for d in fs.deny.iter().chain(&fs.deny_write) {
        if let Some(c) = commons
            .iter()
            .find(|c| is_within(&d.path, c, ci) || is_within(&d.literal, c, ci))
        {
            return Err(at(
                "POL-MERGE-006",
                &d.prov,
                format!(
                    "deny entries may not lie inside the repository's git dir {} that this linked worktree writes to ({})",
                    c.display(),
                    d.path.display()
                ),
            ));
        }
        if is_within(&d.path, &project, ci) || is_within(&d.literal, &project, ci) {
            return Err(at(
                "POL-MERGE-006",
                &d.prov,
                format!(
                    "deny entries may not lie inside the project ({})",
                    d.path.display()
                ),
            ));
        }
    }
    // POL-MERGE-004/005 (both forms of every deny, POL-PATH-005).
    type Keys = (Vec<u8>, Vec<u8>);
    let keys = |r: &PathRule| -> Keys { (key(&r.path, ci), key(&r.literal, ci)) };
    let deny_keys: Vec<Keys> = fs.deny.iter().map(keys).collect();
    let deny_write_keys: Vec<Keys> = fs.deny_write.iter().map(keys).collect();
    let hits = |g: &Keys, list: &[PathRule], list_keys: &[Keys]| -> Option<PathBuf> {
        list_keys
            .iter()
            .position(|d| {
                keys_related(&g.0, &d.0) || keys_related(&g.0, &d.1) || keys_related(&g.1, &d.1)
            })
            .map(|i| list[i].literal.clone())
    };
    for (is_write, g) in &grants {
        let gk = keys(g);
        if *is_write && let Some(d) = hits(&gk, &fs.deny_write, &deny_write_keys) {
            return Err(at(
                "POL-MERGE-005",
                &g.prov,
                format!(
                    "write {} overlaps the persistence or deny_write path {}",
                    g.literal.display(),
                    d.display()
                ),
            ));
        }
        // The session temp dir may lie strictly inside the state dir (macOS slot temp dir,
        // MAC-SLOT-003); that one path is exempt from the state dir's protection.
        let state_k = key(&ctx.locations.state_dir, ci);
        let tmp_k = key(&ctx.tmp_dir, ci);
        let session_tmp = *is_write
            && (gk.0 == tmp_k || gk.1 == tmp_k)
            && tmp_k.len() > state_k.len()
            && keys_related(&tmp_k, &state_k);
        let deny_hit = if session_tmp {
            let rest: Vec<usize> = (0..fs.deny.len())
                .filter(|i| deny_keys[*i].0 != state_k && deny_keys[*i].1 != state_k)
                .collect();
            let list: Vec<PathRule> = rest.iter().map(|i| fs.deny[*i].clone()).collect();
            let lk: Vec<Keys> = rest.iter().map(|i| deny_keys[*i].clone()).collect();
            hits(&gk, &list, &lk)
        } else {
            hits(&gk, &fs.deny, &deny_keys)
        };
        if let Some(d) = deny_hit {
            let mode = if *is_write { "write" } else { "read" };
            return Err(at(
                "POL-MERGE-004",
                &g.prov,
                format!(
                    "{mode} {} overlaps the protected or denied path {}",
                    g.literal.display(),
                    d.display()
                ),
            ));
        }
    }
    // POL-PATH-007: missing grants are inert and listed as skipped.
    for (is_write, g) in grants {
        let list = if !std::fs::metadata(&g.path).is_ok() {
            &mut fs.skipped
        } else if is_write {
            &mut fs.write
        } else {
            &mut fs.read
        };
        if !list.iter().any(|x| x.path == g.path) {
            list.push(g);
        }
    }
    let write_paths: Vec<PathBuf> = fs.write.iter().map(|r| r.path.clone()).collect();
    ctx.locations.check_placement_with(
        &ctx.project_root,
        &ctx.tmp_dir,
        &write_paths,
        &mut cache.borrow_mut(),
        Some(ci),
    )?;

    let mut r = ResolvedPolicy {
        filesystem: fs,
        network: super::resolve::ResolvedNet {
            allow,
            loopback_ports: ports,
            unix_sockets: sockets,
            unknown: if any_prompt && !any_deny {
                Unknown::Prompt
            } else {
                Unknown::Deny
            },
        },
        credentials: creds.into_iter().map(|(_, r)| r).collect(),
        gates: gates.into_iter().map(|(_, r)| r).collect(),
        prompt_timeout,
        dash_prompt_timeout,
        dash_detach_key,
        git_hosts,
        protected_refs,
        push_repos,
        ci_paths,
        guard_review_paths: review,
        env_pass,
        warnings,
        shutdown_grace,
        audit,
        posix_shm,
        new_ptys,
        presets,
        provider_ids,
        policy_hash: [0; 32],
        project_sha256: all
            .iter()
            .find(|l| kind(l) == LayerKind::Project)
            .and_then(|l| l.sha256),
    };
    r.policy_hash = policy_hash(&r);
    Ok(r)
}

/// Length-prefixed fields fed straight into SHA-256: an unambiguous canonical serialization.
struct H(Sha256);

impl H {
    fn bytes(&mut self, b: &[u8]) {
        self.0.update((b.len() as u64).to_le_bytes());
        self.0.update(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn tag(&mut self, t: &str) {
        self.0.update([0xff]);
        self.str(t);
    }
    fn n(&mut self, n: u64) {
        self.0.update(n.to_le_bytes());
    }
    fn opt(&mut self, n: Option<u64>) {
        match n {
            Some(v) => {
                self.0.update([1]);
                self.n(v);
            }
            None => self.0.update([0]),
        }
    }
    fn paths(&mut self, t: &str, v: &[PathRule]) {
        self.tag(t);
        self.n(v.len() as u64);
        for r in v {
            self.bytes(r.literal.as_os_str().as_encoded_bytes());
            self.bytes(r.path.as_os_str().as_encoded_bytes());
        }
    }
    fn strs<'a>(&mut self, t: &str, v: impl ExactSizeIterator<Item = &'a str>) {
        self.tag(t);
        self.n(v.len() as u64);
        v.for_each(|s| self.str(s));
    }
    fn doms<'a>(&mut self, t: &str, v: impl ExactSizeIterator<Item = &'a DomainPattern>) {
        self.tag(t);
        self.n(v.len() as u64);
        v.for_each(|d| self.str(&d.to_string()));
    }
    fn toml(&mut self, t: &toml::Table) {
        // toml::Table is ordered by key, so its display form is deterministic.
        self.str(&t.to_string());
    }
}

/// SHA-256 of a canonical serialization of every setting, without provenance (POL-MERGE-007).
fn policy_hash(r: &ResolvedPolicy) -> [u8; 32] {
    let mut h = H(Sha256::new());
    h.str("muzzle-policy-v1");
    h.paths("read", &r.filesystem.read);
    h.paths("write", &r.filesystem.write);
    h.paths("deny", &r.filesystem.deny);
    h.paths("deny_write", &r.filesystem.deny_write);
    h.paths("skipped", &r.filesystem.skipped);
    h.doms("allow", r.network.allow.iter().map(|x| &x.value));
    h.tag("loopback_ports");
    h.n(r.network.loopback_ports.len() as u64);
    r.network
        .loopback_ports
        .iter()
        .for_each(|p| h.n(p.value as u64));
    h.paths("unix_sockets", &r.network.unix_sockets);
    h.tag("unknown");
    h.n(matches!(r.network.unknown, Unknown::Deny) as u64);
    h.tag("credentials");
    h.n(r.credentials.len() as u64);
    for c in &r.credentials {
        let c = &c.value;
        h.str(&c.name);
        h.str(&c.source);
        h.strs(
            "placeholder_env",
            c.placeholder_env.iter().map(String::as_str),
        );
        h.strs("prefix", c.prefix.iter().map(String::as_str));
        h.doms("destinations", c.destinations.iter());
        h.toml(&c.extra);
    }
    h.tag("gates");
    h.n(r.gates.len() as u64);
    for g in &r.gates {
        h.str(&g.value.id);
        h.doms("match_host", g.value.match_host.iter());
        h.toml(&g.value.extra);
    }
    h.tag("prompt_timeout");
    h.opt(r.prompt_timeout.map(u64::from));
    // Only when set, so every policy hash without it is unchanged.
    if let Some(t) = r.dash_prompt_timeout {
        h.tag("dash_prompt_timeout");
        h.n(u64::from(t));
    }
    h.doms("git_hosts", r.git_hosts.iter().map(|x| &x.value));
    h.strs(
        "protected_refs",
        r.protected_refs.iter().map(|x| x.value.as_str()),
    );
    h.strs("push_repos", r.push_repos.iter().map(|x| x.value.as_str()));
    h.strs("ci_paths", r.ci_paths.iter().map(|x| x.value.as_str()));
    h.strs(
        "review_paths",
        r.guard_review_paths.iter().map(|x| x.value.as_str()),
    );
    h.strs("env_pass", r.env_pass.iter().map(|x| x.value.as_str()));
    h.tag("warnings");
    let w = &r.warnings;
    for f in [w.env_credential, w.ancestor_env, w.agent_credential_files] {
        h.opt(f.map(u64::from));
    }
    h.tag("shutdown_grace");
    h.opt(r.shutdown_grace.map(u64::from));
    h.tag("audit");
    h.opt(r.audit.retention_days.map(u64::from));
    h.opt(r.audit.retention_sessions.map(u64::from));
    h.opt(r.audit.retention_max_bytes);
    h.doms("internal_domains", r.audit.internal_domains.iter());
    h.tag("posix_shm");
    h.n(r.posix_shm as u64);
    h.tag("new_ptys");
    h.n(r.new_ptys as u64);
    h.strs("presets", r.presets.iter().map(String::as_str));
    h.0.finalize().into()
}

/// Why a linked worktree's common dir can't be granted (POL-ROOT-006), if it can't.
// @spec POL-ROOT-006
fn ungrantable(
    c: &Path,
    fs: &ResolvedFs,
    ctx: &LoadContext,
    ci: bool,
    cache: &std::cell::RefCell<CanonCache>,
) -> Option<String> {
    let related = |a: &Path, b: &Path| is_within(a, b, ci) || is_within(b, a, ci);
    let home = cache.borrow_mut().canonicalize(&ctx.locations.home);
    if is_within(&home, c, ci) {
        return Some(format!(
            "is the home directory {} or an ancestor of it",
            home.display()
        ));
    }
    let l = &ctx.locations;
    let mut own: Vec<PathBuf> = vec![
        l.config_dir.clone(),
        l.state_dir.clone(),
        l.cache_dir.clone(),
    ];
    own.extend(l.legacy_dirs());
    for d in &own {
        let d = cache.borrow_mut().canonicalize(d);
        if related(c, &d) {
            return Some(format!(
                "is, lies inside or contains muzzle's own directory {}",
                d.display()
            ));
        }
    }
    let base = |r: &&PathRule| r.prov.source == "builtin:base";
    let own_c: Vec<PathBuf> = own
        .iter()
        .map(|d| cache.borrow_mut().canonicalize(d))
        .collect();
    for d in fs.deny.iter().filter(base) {
        if own_c.contains(&d.path) {
            continue;
        }
        if related(c, &d.path) || related(c, &d.literal) {
            return Some(format!(
                "is, lies inside or contains the protected path {}",
                d.literal.display()
            ));
        }
    }
    for d in fs.deny_write.iter().filter(base) {
        if own_c.contains(&d.path) {
            continue;
        }
        if related(c, &d.path) || related(c, &d.literal) {
            return Some(format!(
                "is, lies inside or contains the persistence path {}",
                d.literal.display()
            ));
        }
    }
    None
}
