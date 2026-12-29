//! Policy file syntax (POL-FILE) and the per-layer shape and restriction rules.

use std::collections::HashSet;
use std::ops::Range;
use std::path::PathBuf;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use super::builtin::PRESET_NAMES;
use super::domain::DomainUsage;
use super::paths::{Tokens, expand};
use super::{
    AuditSection, CredentialEntry, DomainPattern, GateEntry, LayerKind, ManagedSection,
    PolicyError, PolicyLayer, Provenance, Rule, SessionSection, Source, Unknown, WarningsSection,
};

/// Maximum size of any policy file (POL-FILE-002).
pub const MAX_POLICY_BYTES: usize = 256 * 1024;

/// Ports a project layer may not open on loopback (POL-PROJ-006).
pub const SENSITIVE_PORTS: &[u16] = &[
    22, 25, 111, 135, 139, 445, 631, 1433, 1521, 2375, 2376, 2379, 2380, 3306, 5432, 5672, 5984,
    6379, 6443, 7474, 7687, 8086, 8200, 8500, 9042, 9092, 9200, 9300, 10250, 11211, 11434, 15672,
    27017,
];

type Val<'i> = Spanned<DeValue<'i>>;

struct P<'a> {
    text: &'a str,
    kind: LayerKind,
    source: &'a Source,
}

impl P<'_> {
    fn pos(&self, offset: usize) -> (u32, u32) {
        let before = &self.text[..offset.min(self.text.len())];
        let line = before.matches('\n').count() as u32 + 1;
        let col = before.rsplit('\n').next().unwrap_or("").chars().count() as u32 + 1;
        (line, col)
    }

    fn err(
        &self,
        spec: &'static str,
        span: Range<usize>,
        message: impl Into<String>,
    ) -> PolicyError {
        let (l, c) = self.pos(span.start);
        PolicyError {
            spec,
            file: Some(PathBuf::from(&self.source.location)),
            line: Some(l),
            col: Some(c),
            message: message.into(),
        }
    }

    fn prov(&self, span: Range<usize>) -> Provenance {
        let (line, col) = self.pos(span.start);
        Provenance {
            provider: self.source.provider.clone(),
            source: self.source.location.clone(),
            line,
            col,
        }
    }

    fn rule<T>(&self, value: T, span: Range<usize>) -> Rule<T> {
        Rule {
            value,
            prov: self.prov(span),
        }
    }

    /// Reject keys outside `allowed` (POL-FILE-001).
    fn keys(&self, t: &DeTable<'_>, allowed: &[&str], what: &str) -> Result<(), PolicyError> {
        for (k, _) in t.iter() {
            if !allowed.contains(&k.get_ref().as_ref()) {
                return Err(self.err(
                    "POL-FILE-001",
                    k.span(),
                    format!("unknown key `{}` in {what}", k.get_ref()),
                ));
            }
        }
        Ok(())
    }

    fn table<'v, 'i>(&self, v: &'v Val<'i>, what: &str) -> Result<&'v DeTable<'i>, PolicyError> {
        v.get_ref()
            .as_table()
            .ok_or_else(|| self.err("POL-FILE-001", v.span(), format!("{what} must be a table")))
    }

    fn array<'v, 'i>(
        &self,
        v: &'v Val<'i>,
        what: &str,
        spec: &'static str,
    ) -> Result<&'v [Val<'i>], PolicyError> {
        match v.get_ref() {
            DeValue::Array(a) => Ok(a),
            _ => Err(self.err(spec, v.span(), format!("{what} must be an array"))),
        }
    }

    fn string<'v>(
        &self,
        v: &'v Val<'_>,
        what: &str,
        spec: &'static str,
    ) -> Result<&'v str, PolicyError> {
        v.get_ref()
            .as_str()
            .ok_or_else(|| self.err(spec, v.span(), format!("{what} must be a string")))
    }

    fn strings(
        &self,
        v: &Val<'_>,
        what: &str,
        spec: &'static str,
    ) -> Result<Vec<Rule<String>>, PolicyError> {
        self.array(v, what, spec)?
            .iter()
            .map(|x| Ok(self.rule(self.string(x, what, spec)?.to_string(), x.span())))
            .collect()
    }

    fn int(&self, v: &Val<'_>) -> Option<i128> {
        match v.get_ref() {
            DeValue::Integer(i) => i128::from_str_radix(i.as_str(), i.radix()).ok(),
            _ => None,
        }
    }

    fn ranged(&self, v: &Val<'_>, what: &str, lo: i128, hi: i128) -> Result<i128, PolicyError> {
        match self.int(v) {
            Some(n) if (lo..=hi).contains(&n) => Ok(n),
            _ => Err(self.err(
                "POL-FILE-009",
                v.span(),
                format!("{what} must be an integer from {lo} to {hi}"),
            )),
        }
    }

    fn boolean(&self, v: &Val<'_>, what: &str) -> Result<bool, PolicyError> {
        v.get_ref().as_bool().ok_or_else(|| {
            self.err(
                "POL-FILE-009",
                v.span(),
                format!("{what} must be a boolean"),
            )
        })
    }

    fn domain(&self, v: &Val<'_>, usage: DomainUsage) -> Result<Rule<DomainPattern>, PolicyError> {
        let spec = if usage == DomainUsage::AuditInternal {
            "POL-FILE-009"
        } else {
            "POL-FILE-001"
        };
        let s = self.string(v, "a host pattern", spec)?;
        let p = DomainPattern::parse(s, self.kind, usage)
            .map_err(|e| self.err(e.spec, v.span(), e.message))?;
        Ok(self.rule(p, v.span()))
    }

    fn domains(
        &self,
        v: &Val<'_>,
        usage: DomainUsage,
        what: &str,
    ) -> Result<Vec<Rule<DomainPattern>>, PolicyError> {
        let spec = if usage == DomainUsage::AuditInternal {
            "POL-FILE-009"
        } else {
            "POL-FILE-001"
        };
        let out: Vec<_> = self
            .array(v, what, spec)?
            .iter()
            .map(|x| self.domain(x, usage))
            .collect::<Result<_, _>>()?;
        self.no_dups(&out, |r| r.value.clone(), what)?;
        Ok(out)
    }

    /// Reject a repeated value within one list (POL-FILE-005).
    fn no_dups<T, K: Eq + std::hash::Hash>(
        &self,
        rules: &[Rule<T>],
        key: impl Fn(&Rule<T>) -> K,
        what: &str,
    ) -> Result<(), PolicyError> {
        let mut seen = HashSet::new();
        for r in rules {
            if !seen.insert(key(r)) {
                return Err(PolicyError {
                    spec: "POL-FILE-005",
                    file: Some(PathBuf::from(&self.source.location)),
                    line: Some(r.prov.line),
                    col: Some(r.prov.col),
                    message: format!("duplicate entry in {what}"),
                });
            }
        }
        Ok(())
    }

    /// Path grammar check with placeholder tokens; the layer keeps the raw string (POL-PATH-002).
    fn path(&self, r: &Rule<String>) -> Result<(), PolicyError> {
        let t = Tokens {
            home: "/home".into(),
            project: "/project".into(),
            tmp: "/tmp".into(),
            cache_home: "/cache".into(),
            data_home: "/data".into(),
        };
        expand(&r.value, &t).map(|_| ()).map_err(|e| PolicyError {
            file: Some(PathBuf::from(&self.source.location)),
            line: Some(r.prov.line),
            col: Some(r.prov.col),
            ..e
        })
    }

    fn at(
        &self,
        r: &Rule<impl Sized>,
        spec: &'static str,
        message: impl Into<String>,
    ) -> PolicyError {
        PolicyError {
            spec,
            file: Some(PathBuf::from(&self.source.location)),
            line: Some(r.prov.line),
            col: Some(r.prov.col),
            message: message.into(),
        }
    }

    /// Where a table may appear (POL-FILE-007, POL-FILE-008, POL-PROJ-001, POL-PROJ-002,
    /// POL-PROJ-008, POL-MGD-006).
    fn allowed_in_layer(&self, name: &str, span: Range<usize>) -> Result<(), PolicyError> {
        use LayerKind::*;
        let k = self.kind;
        let deny = |spec: &'static str| {
            Err(self.err(
                spec,
                span.clone(),
                format!("`{name}` is not allowed in the {k:?} layer"),
            ))
        };
        match name {
            "warnings" | "session" | "audit" | "gating.prompt_timeout" | "terminal" | "dash"
                if !matches!(k, User | Builtin) =>
            {
                deny(if k == Project {
                    "POL-PROJ-008"
                } else {
                    "POL-FILE-008"
                })
            }
            "env" if !matches!(k, User | Managed | Builtin) => deny(if k == Project {
                "POL-PROJ-008"
            } else {
                "POL-FILE-008"
            }),
            "ipc" if k == Project => deny("POL-PROJ-008"),
            "gating.git_hosts" if !matches!(k, User | Managed | Builtin) => deny(if k == Project {
                "POL-PROJ-008"
            } else {
                "POL-FILE-008"
            }),
            "managed" if k != User => deny("POL-PROJ-002"),
            "credentials" if k == Project => deny("POL-PROJ-001"),
            "credentials" | "extends" if k == Preset => deny("POL-FILE-007"),
            _ => Ok(()),
        }
    }
}

/// Parse and validate one policy file as a layer of `kind`. Applies the syntax rules (POL-FILE),
/// the domain and socket grammar (POL-NET), the project-layer restrictions (POL-PROJ) and the
/// managed-bundle shape (POL-MGD-006). Paths stay unexpanded.
// @spec POL-FILE-001, POL-FILE-002, POL-FILE-003, POL-FILE-004, POL-FILE-005, POL-FILE-006, POL-FILE-007, POL-FILE-008, POL-FILE-009
// @spec POL-PROJ-001, POL-PROJ-002, POL-PROJ-003, POL-PROJ-004, POL-PROJ-006, POL-PROJ-007, POL-PROJ-008, POL-MGD-006
pub fn parse_layer(
    bytes: &[u8],
    kind: LayerKind,
    source: Source,
) -> Result<PolicyLayer, PolicyError> {
    let file_err = |spec: &'static str, line: Option<u32>, message: &str| PolicyError {
        spec,
        file: Some(PathBuf::from(&source.location)),
        line,
        col: line.map(|_| 1),
        message: message.into(),
    };
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(file_err(
            "POL-FILE-002",
            None,
            "policy file is larger than 256 KiB",
        ));
    }
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(file_err(
            "POL-FILE-001",
            Some(1),
            "policy file starts with a UTF-8 byte-order mark (BOM); remove it",
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| file_err("POL-FILE-001", None, "policy file is not valid UTF-8"))?;
    let p = P {
        text,
        kind,
        source: &source,
    };
    let doc = DeTable::parse(text).map_err(|e| {
        let span = e.span().unwrap_or(0..0);
        p.err(
            "POL-FILE-001",
            span,
            format!("invalid TOML: {}", e.message()),
        )
    })?;
    let doc = doc.get_ref();

    let mut layer = PolicyLayer {
        kind: Some(kind),
        source: Some(source.clone()),
        version: 1,
        ..Default::default()
    };
    let top: &[&str] = &[
        "version",
        "extends",
        "filesystem",
        "network",
        "credentials",
        "gate",
        "gating",
        "guard",
        "env",
        "warnings",
        "session",
        "audit",
        "ipc",
        "terminal",
        "dash",
        "managed",
        "bundle_version",
    ];
    if kind != LayerKind::Managed {
        p.keys(doc, &top[..top.len() - 1], "the policy file")?;
    } else {
        p.keys(doc, top, "the managed bundle")?;
        for (k, _) in doc.iter() {
            let name = k.get_ref().as_ref();
            if matches!(name, "warnings" | "session" | "audit") {
                return Err(p.err(
                    "POL-FILE-008",
                    k.span(),
                    format!("`[{name}]` is not allowed in a managed bundle"),
                ));
            }
            if name == "managed" {
                return Err(p.err(
                    "POL-PROJ-002",
                    k.span(),
                    "`[managed]` is only allowed in the user config",
                ));
            }
        }
        match doc.iter().find(|(k, _)| k.get_ref() == "bundle_version") {
            None => {
                return Err(p.err(
                    "POL-MGD-004",
                    0..0,
                    "a managed bundle needs a top-level `bundle_version`",
                ));
            }
            Some((_, v)) => match p.int(v) {
                Some(n) if n >= 0 && n <= u64::MAX as i128 => layer.bundle_version = Some(n as u64),
                _ => {
                    return Err(p.err(
                        "POL-MGD-004",
                        v.span(),
                        "`bundle_version` must be a non-negative integer",
                    ));
                }
            },
        }
    }

    for (k, v) in doc.iter() {
        let name = k.get_ref().as_ref();
        match name {
            "version" => {
                if p.int(v) != Some(1) {
                    return Err(p.err("POL-FILE-003", v.span(), "`version` must be 1"));
                }
            }
            "bundle_version" => {}
            "extends" => {
                p.allowed_in_layer("extends", k.span())?;
                let list = p.strings(v, "`extends`", "POL-FILE-004")?;
                for r in &list {
                    if !PRESET_NAMES.contains(&r.value.as_str()) {
                        return Err(p.at(
                            r,
                            "POL-FILE-004",
                            format!(
                                "unknown preset {:?}; known presets: {}",
                                r.value,
                                PRESET_NAMES.join(", ")
                            ),
                        ));
                    }
                }
                layer.extends = list;
            }
            "filesystem" => parse_fs(&p, v, &mut layer)?,
            "network" => parse_net(&p, v, &mut layer)?,
            "credentials" => {
                p.allowed_in_layer("credentials", k.span())?;
                for item in p.array(v, "`[[credentials]]`", "POL-FILE-001")? {
                    layer.credentials.push(parse_credential(&p, item)?);
                }
                p.no_dups(
                    &layer.credentials,
                    |r| r.value.name.clone(),
                    "[[credentials]] names",
                )?;
            }
            "gate" => {
                for item in p.array(v, "`[[gate]]`", "POL-FILE-001")? {
                    layer.gates.push(parse_gate(&p, item)?);
                }
                p.no_dups(&layer.gates, |r| r.value.id.clone(), "[[gate]] ids")?;
            }
            "gating" => {
                let t = p.table(v, "`[gating]`")?;
                p.keys(
                    t,
                    &[
                        "prompt_timeout",
                        "git_hosts",
                        "protected_refs",
                        "push_repos",
                        "ci_paths",
                    ],
                    "[gating]",
                )?;
                for (gk, gv) in t.iter() {
                    match gk.get_ref().as_ref() {
                        "prompt_timeout" => {
                            p.allowed_in_layer("gating.prompt_timeout", gk.span())?;
                            let n = p.ranged(gv, "`prompt_timeout`", 10, 600)?;
                            layer.gating.prompt_timeout = Some(p.rule(n as u32, gv.span()));
                        }
                        "git_hosts" => {
                            p.allowed_in_layer("gating.git_hosts", gk.span())?;
                            layer.gating.git_hosts =
                                p.domains(gv, DomainUsage::GitHost, "[gating] git_hosts")?;
                        }
                        "push_repos" => {
                            let mut out = vec![];
                            for x in p.array(gv, "`push_repos`", "POL-FILE-001")?.iter() {
                                let s = p.string(x, "`push_repos`", "POL-FILE-001")?;
                                if !push_repo_ok(s) {
                                    return Err(p.err(
                                        "POL-FILE-009",
                                        x.span(),
                                        format!("`push_repos` entry {s:?} must be `host/path`, with an exact lowercase hostname (optionally `:port`) and a path glob, like \"github.com/acme/*\""),
                                    ));
                                }
                                out.push(p.rule(s.to_string(), x.span()));
                            }
                            p.no_dups(&out, |r| r.value.clone(), "[gating] push_repos")?;
                            layer.gating.push_repos = out;
                        }
                        // @spec POL-FILE-009
                        "ci_paths" => {
                            let mut out = vec![];
                            for x in p.array(gv, "`ci_paths`", "POL-FILE-001")?.iter() {
                                let s = p.string(x, "`ci_paths`", "POL-FILE-001")?;
                                if !ci_path_ok(s) {
                                    return Err(p.err(
                                        "POL-FILE-009",
                                        x.span(),
                                        format!("`ci_paths` entry {s:?} must be a glob relative to the repository root, like \".circleci/**\": no leading `/`, no `.`, `..` or empty component, no backslash"),
                                    ));
                                }
                                out.push(p.rule(s.to_string(), x.span()));
                            }
                            p.no_dups(&out, |r| r.value.clone(), "[gating] ci_paths")?;
                            layer.gating.ci_paths = out;
                        }
                        _ => {
                            layer.gating.protected_refs =
                                p.strings(gv, "`protected_refs`", "POL-FILE-001")?;
                            p.no_dups(
                                &layer.gating.protected_refs,
                                |r| r.value.clone(),
                                "[gating] protected_refs",
                            )?;
                        }
                    }
                }
            }
            "guard" => {
                let t = p.table(v, "`[guard]`")?;
                p.keys(t, &["review_paths"], "[guard]")?;
                if let Some((_, rv)) = t.iter().next() {
                    layer.guard_review_paths = p.strings(rv, "`review_paths`", "POL-FILE-001")?;
                    p.no_dups(
                        &layer.guard_review_paths,
                        |r| r.value.clone(),
                        "[guard] review_paths",
                    )?;
                }
            }
            "env" => {
                p.allowed_in_layer("env", k.span())?;
                let t = p.table(v, "`[env]`")?;
                p.keys(t, &["pass"], "[env]")?;
                if let Some((_, pv)) = t.iter().next() {
                    layer.env_pass = p.strings(pv, "`pass`", "POL-FILE-001")?;
                    p.no_dups(&layer.env_pass, |r| r.value.clone(), "[env] pass")?;
                }
            }
            "warnings" => {
                p.allowed_in_layer("warnings", k.span())?;
                let t = p.table(v, "`[warnings]`")?;
                p.keys(
                    t,
                    &["env_credential", "ancestor_env", "agent_credential_files"],
                    "[warnings]",
                )?;
                let mut w = WarningsSection::default();
                for (wk, wv) in t.iter() {
                    let b = Some(p.boolean(wv, wk.get_ref())?);
                    match wk.get_ref().as_ref() {
                        "env_credential" => w.env_credential = b,
                        "ancestor_env" => w.ancestor_env = b,
                        _ => w.agent_credential_files = b,
                    }
                }
                layer.warnings = Some(w);
            }
            "session" => {
                p.allowed_in_layer("session", k.span())?;
                let t = p.table(v, "`[session]`")?;
                p.keys(t, &["shutdown_grace"], "[session]")?;
                let mut s = SessionSection::default();
                if let Some((_, sv)) = t.iter().next() {
                    s.shutdown_grace = Some(p.ranged(sv, "`shutdown_grace`", 0, 30)? as u32);
                }
                layer.session = Some(s);
            }
            "audit" => {
                p.allowed_in_layer("audit", k.span())?;
                let t = p.table(v, "`[audit]`")?;
                p.keys(
                    t,
                    &[
                        "retention_days",
                        "retention_sessions",
                        "retention_max_bytes",
                        "internal_domains",
                    ],
                    "[audit]",
                )?;
                let mut a = AuditSection::default();
                for (ak, av) in t.iter() {
                    match ak.get_ref().as_ref() {
                        "retention_days" => {
                            a.retention_days =
                                Some(p.ranged(av, "`retention_days`", 7, u32::MAX as i128)? as u32)
                        }
                        "retention_sessions" => {
                            a.retention_sessions =
                                Some(p.ranged(av, "`retention_sessions`", 20, u32::MAX as i128)?
                                    as u32)
                        }
                        "retention_max_bytes" => {
                            a.retention_max_bytes =
                                Some(p.ranged(av, "`retention_max_bytes`", 0, u64::MAX as i128)?
                                    as u64)
                        }
                        _ => {
                            a.internal_domains = p
                                .domains(
                                    av,
                                    DomainUsage::AuditInternal,
                                    "[audit] internal_domains",
                                )?
                                .into_iter()
                                .map(|r| r.value)
                                .collect()
                        }
                    }
                }
                layer.audit = Some(a);
            }
            "ipc" => {
                p.allowed_in_layer("ipc", k.span())?;
                let t = p.table(v, "`[ipc]`")?;
                p.keys(t, &["posix_shm"], "[ipc]")?;
                if let Some((_, iv)) = t.iter().next() {
                    layer.ipc_posix_shm = Some(p.boolean(iv, "`posix_shm`")?);
                }
            }
            "terminal" => {
                p.allowed_in_layer("terminal", k.span())?;
                let t = p.table(v, "`[terminal]`")?;
                p.keys(t, &["new_ptys"], "[terminal]")?;
                if let Some((_, tv)) = t.iter().next() {
                    layer.terminal_new_ptys = Some(p.boolean(tv, "`new_ptys`")?);
                }
            }
            // @spec DASH-PR-006, DASH-ATT-013, POL-FILE-008, POL-FILE-009
            "dash" => {
                p.allowed_in_layer("dash", k.span())?;
                let t = p.table(v, "`[dash]`")?;
                p.keys(t, &["prompt_timeout", "detach_key"], "[dash]")?;
                for (dk, dv) in t.iter() {
                    match &**dk.get_ref() {
                        "prompt_timeout" => {
                            let n = p.ranged(dv, "`prompt_timeout`", 10, 3600)?;
                            layer.dash_prompt_timeout = Some(p.rule(n as u32, dv.span()));
                        }
                        // Kept verbatim; `muzzle attach` validates it (DASH-ATT-013).
                        _ => {
                            layer.dash_detach_key =
                                Some(p.string(dv, dk.get_ref(), "POL-FILE-001")?.to_string());
                        }
                    }
                }
            }
            "managed" => {
                p.allowed_in_layer("managed", k.span())?;
                let t = p.table(v, "`[managed]`")?;
                p.keys(t, &["path", "pubkey"], "[managed]")?;
                let mut m = ManagedSection::default();
                for (mk, mv) in t.iter() {
                    let s = p.string(mv, mk.get_ref(), "POL-FILE-001")?.to_string();
                    if mk.get_ref() == "path" {
                        m.path = s
                    } else {
                        m.pubkey = s
                    }
                }
                if m.path.is_empty() || m.pubkey.is_empty() {
                    return Err(p.err(
                        "POL-FILE-001",
                        k.span(),
                        "`[managed]` needs both `path` and `pubkey`",
                    ));
                }
                layer.managed = Some(m);
            }
            _ => unreachable!("checked by keys()"),
        }
    }
    Ok(layer)
}

fn parse_fs(p: &P<'_>, v: &Val<'_>, layer: &mut PolicyLayer) -> Result<(), PolicyError> {
    let t = p.table(v, "`[filesystem]`")?;
    p.keys(t, &["read", "write", "deny", "deny_write"], "[filesystem]")?;
    for (k, lv) in t.iter() {
        let name = k.get_ref().as_ref();
        let list = p.strings(lv, &format!("filesystem.{name}"), "POL-FILE-001")?;
        for r in &list {
            p.path(r)?;
        }
        p.no_dups(&list, |r| r.value.clone(), &format!("filesystem.{name}"))?;
        match name {
            "read" => layer.filesystem.read = list,
            "write" => {
                if p.kind == LayerKind::Project {
                    for r in &list {
                        let under =
                            |tok: &str| r.value == tok || r.value.starts_with(&format!("{tok}/"));
                        if !(under("{project}") || under("{tmp}")) {
                            return Err(p.at(r, "POL-PROJ-003", format!("a project file may only grant write under {{project}} or {{tmp}}, not {:?}", r.value)));
                        }
                    }
                }
                layer.filesystem.write = list;
            }
            "deny" => layer.filesystem.deny = list,
            _ => layer.filesystem.deny_write = list,
        }
    }
    Ok(())
}

fn parse_net(p: &P<'_>, v: &Val<'_>, layer: &mut PolicyLayer) -> Result<(), PolicyError> {
    let t = p.table(v, "`[network]`")?;
    p.keys(
        t,
        &["allow", "loopback_ports", "unix_sockets", "unknown"],
        "[network]",
    )?;
    for (k, lv) in t.iter() {
        match k.get_ref().as_ref() {
            "allow" => {
                layer.network.allow = p.domains(lv, DomainUsage::NetworkAllow, "network.allow")?
            }
            "loopback_ports" => {
                let mut ports = vec![];
                for x in p.array(lv, "`loopback_ports`", "POL-NET-009")? {
                    let port = match p.int(x) {
                        Some(n @ 1..=65535) => n as u16,
                        _ => {
                            return Err(p.err(
                                "POL-NET-009",
                                x.span(),
                                "loopback ports must be integers from 1 to 65535",
                            ));
                        }
                    };
                    if p.kind == LayerKind::Project && SENSITIVE_PORTS.contains(&port) {
                        return Err(p.err("POL-PROJ-006", x.span(), format!("port {port} is a sensitive local service; only the user config may open it")));
                    }
                    ports.push(p.rule(port, x.span()));
                }
                p.no_dups(&ports, |r| r.value, "network.loopback_ports")?;
                layer.network.loopback_ports = ports;
            }
            "unix_sockets" => {
                if p.kind == LayerKind::Project {
                    return Err(p.err(
                        "POL-PROJ-004",
                        k.span(),
                        "a project file may not grant unix sockets",
                    ));
                }
                let list = p.strings(lv, "`unix_sockets`", "POL-FILE-001")?;
                for r in &list {
                    let v = r.value.as_str();
                    if v.starts_with('@')
                        || !(v.starts_with('/') || v.starts_with('~') || v.starts_with('{'))
                    {
                        return Err(p.at(r, "POL-NET-008", format!("unix socket {v:?} must be an absolute path (abstract sockets are not supported)")));
                    }
                    p.path(r)?;
                }
                p.no_dups(&list, |r| r.value.clone(), "network.unix_sockets")?;
                layer.network.unix_sockets = list;
            }
            _ => {
                let u = match lv.get_ref().as_str() {
                    Some("prompt") => Unknown::Prompt,
                    Some("deny") => Unknown::Deny,
                    _ => {
                        return Err(p.err(
                            "POL-FILE-009",
                            lv.span(),
                            "`network.unknown` must be \"prompt\" or \"deny\"",
                        ));
                    }
                };
                if p.kind == LayerKind::Project && u == Unknown::Prompt {
                    return Err(p.err(
                        "POL-PROJ-007",
                        lv.span(),
                        "a project file may only set `network.unknown = \"deny\"`",
                    ));
                }
                layer.network.unknown = Some(p.rule(u, lv.span()));
            }
        }
    }
    Ok(())
}

/// A `DeValue` as a `toml::Value`, for the fields POL passes through to their owners.
fn to_toml(v: &DeValue<'_>) -> toml::Value {
    match v {
        DeValue::String(s) => toml::Value::String(s.to_string()),
        DeValue::Integer(i) => i64::from_str_radix(i.as_str(), i.radix())
            .map(toml::Value::Integer)
            .unwrap_or(toml::Value::String(i.to_string())),
        DeValue::Float(f) => f
            .as_str()
            .parse()
            .map(toml::Value::Float)
            .unwrap_or(toml::Value::String(f.to_string())),
        DeValue::Boolean(b) => toml::Value::Boolean(*b),
        DeValue::Datetime(d) => toml::Value::Datetime(*d),
        DeValue::Array(a) => toml::Value::Array(a.iter().map(|x| to_toml(x.get_ref())).collect()),
        DeValue::Table(t) => toml::Value::Table(
            t.iter()
                .map(|(k, x)| (k.get_ref().to_string(), to_toml(x.get_ref())))
                .collect(),
        ),
    }
}

fn parse_credential(p: &P<'_>, v: &Val<'_>) -> Result<Rule<CredentialEntry>, PolicyError> {
    let t = p.table(v, "a `[[credentials]]` entry")?;
    p.keys(
        t,
        &[
            "name",
            "source",
            "placeholder_env",
            "prefix",
            "destinations",
            "inject",
        ],
        "[[credentials]]",
    )?;
    let mut c = CredentialEntry::default();
    let mut has_dest = false;
    for (k, x) in t.iter() {
        match k.get_ref().as_ref() {
            "name" => {
                c.name = p.string(x, "`name`", "POL-FILE-001")?.to_string();
                if c.name.is_empty()
                    || !c
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(p.err(
                        "POL-FILE-001",
                        x.span(),
                        "credential names may contain only letters, digits and hyphens",
                    ));
                }
            }
            "source" => c.source = p.string(x, "`source`", "POL-FILE-001")?.to_string(),
            "placeholder_env" => {
                c.placeholder_env = p
                    .strings(x, "`placeholder_env`", "POL-FILE-001")?
                    .into_iter()
                    .map(|r| r.value)
                    .collect()
            }
            "prefix" => {
                let s = p.string(x, "`prefix`", "POL-FILE-001")?;
                if s.len() > 16
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return Err(p.err(
                        "POL-FILE-001",
                        x.span(),
                        "`prefix` is up to 16 characters from [A-Za-z0-9_-]",
                    ));
                }
                c.prefix = Some(s.to_string());
            }
            "destinations" => {
                has_dest = true;
                for d in p.array(x, "`destinations`", "POL-FILE-001")? {
                    let host = match d.get_ref() {
                        DeValue::Table(dt) => {
                            p.keys(
                                dt,
                                &["host", "inject", "git_inject"],
                                "a credential destination",
                            )?;
                            let (_, h) = dt
                                .iter()
                                .find(|(k, _)| k.get_ref() == "host")
                                .ok_or_else(|| {
                                    p.err(
                                        "POL-FILE-001",
                                        d.span(),
                                        "a destination table needs `host`",
                                    )
                                })?;
                            h
                        }
                        _ => d,
                    };
                    c.destinations
                        .push(p.domain(host, DomainUsage::CredentialDestination)?.value);
                }
                if c.destinations.is_empty() {
                    return Err(p.err(
                        "POL-FILE-001",
                        x.span(),
                        "`destinations` must not be empty",
                    ));
                }
                c.extra.insert("destinations".into(), to_toml(x.get_ref()));
            }
            _ => {
                c.extra
                    .insert(k.get_ref().to_string(), to_toml(x.get_ref()));
            }
        }
    }
    if c.name.is_empty() || c.source.is_empty() || !has_dest {
        return Err(p.err(
            "POL-FILE-001",
            v.span(),
            "a `[[credentials]]` entry needs `name`, `source` and `destinations`",
        ));
    }
    Ok(p.rule(c, v.span()))
}

fn parse_gate(p: &P<'_>, v: &Val<'_>) -> Result<Rule<GateEntry>, PolicyError> {
    let t = p.table(v, "a `[[gate]]` entry")?;
    p.keys(t, &["id", "match", "class", "action", "reason"], "[[gate]]")?;
    let mut g = GateEntry::default();
    for (k, x) in t.iter() {
        match k.get_ref().as_ref() {
            "id" => g.id = p.string(x, "`id`", "POL-FILE-001")?.to_string(),
            "match" => {
                let m = p.table(x, "`match`")?;
                p.keys(
                    m,
                    &["host", "methods", "path", "graphql", "git_push"],
                    "a gate `match`",
                )?;
                if let Some((_, h)) = m.iter().find(|(k, _)| k.get_ref() == "host") {
                    match h.get_ref() {
                        DeValue::Array(a) => {
                            for e in a.iter() {
                                g.match_host.push(p.domain(e, DomainUsage::GateHost)?.value);
                            }
                        }
                        _ => g.match_host.push(p.domain(h, DomainUsage::GateHost)?.value),
                    }
                }
                g.extra.insert("match".into(), to_toml(x.get_ref()));
            }
            other => {
                g.extra.insert(other.to_string(), to_toml(x.get_ref()));
            }
        }
    }
    if g.id.is_empty() {
        return Err(p.err("POL-FILE-001", v.span(), "a `[[gate]]` entry needs an `id`"));
    }
    Ok(p.rule(g, v.span()))
}

/// `host[:port]/path-glob` with an exact lowercase hostname (POL-FILE-009).
/// A `[gating] ci_paths` glob: relative, slash-separated, every component non-empty and not
/// `.` or `..`, no backslash or NUL (POL-FILE-009).
fn ci_path_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['\\', '\0'])
        && s.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn push_repo_ok(s: &str) -> bool {
    let Some((hostport, path)) = s.split_once('/') else {
        return false;
    };
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    let host_ok = !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-');
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.parse::<u16>().is_ok_and(|n| n > 0));
    host_ok && port_ok && !path.is_empty() && !path.starts_with('/')
}
