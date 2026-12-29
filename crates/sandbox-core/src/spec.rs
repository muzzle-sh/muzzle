//! The platform-neutral sandbox spec: what `sandbox-linux` and `sandbox-macos` enforce, derived
//! from a [`ResolvedPolicy`] plus per-session values. Platform crates consume only this.

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use crate::audit::{Event, EventType};
use crate::policy::resolve::ResolvedPolicy;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxSpec {
    /// `read` grants (canonical, existing at session start).
    pub read: Vec<PathBuf>,
    /// `write` grants (canonical, existing at session start).
    pub write: Vec<PathBuf>,
    /// `deny` paths, canonical and literal forms (POL-PATH-005).
    pub deny: Vec<PathBuf>,
    /// `deny_write` paths, canonical and literal forms.
    pub deny_write: Vec<PathBuf>,
    /// Policy grants already skipped by POL because they did not exist (POL-PATH-007).
    pub skipped: Vec<PathBuf>,
    pub loopback_ports: Vec<u16>,
    /// macOS: the loopback ports closed to direct connects (MAC-NET-007); `None` when the
    /// snapshot couldn't be taken, so loopback stays closed except the proxy and `loopback_ports`.
    pub loopback_closed: Option<Vec<u16>>,
    /// macOS: the top-level entries of `/private/tmp` at session start (MAC-FS-008); `None`
    /// keeps `/tmp` sealed.
    pub tmp_existing: Option<Vec<PathBuf>>,
    /// macOS: the top-level entries of the Darwin per-user temp dir at session start
    /// (MAC-FS-009); `None` keeps it sealed, apart from xcrun's cache (MAC-BASE-015).
    pub user_temp_existing: Option<Vec<PathBuf>>,
    /// Linux: give the session a private `/tmp` in a user namespace (LNX-TMP-002).
    pub private_tmp: bool,
    pub unix_sockets: Vec<PathBuf>,
    /// Dirs whose unix sockets the agent may never connect to, whatever else is granted: the
    /// dash run dirs (DASH-SEC-001).
    pub deny_connect: Vec<PathBuf>,
    pub posix_shm: bool,
    /// `[terminal] new_ptys`: the agent may create ptys and open their slaves (LNX-FS-010, MAC-BASE-014).
    pub new_ptys: bool,
    /// The egress proxy's loopback port.
    pub proxy_port: u16,
    /// The per-session temp dir (`{tmp}`); on macOS the slot temp dir.
    pub tmp_dir: PathBuf,
    /// Interactive sessions: the agent's pty slave path.
    pub pty_slave: Option<PathBuf>,
    /// Shutdown, then deny new connects (PROC-STOP-002) and degraded audit (AUD-FAIL-003) are
    /// signalled at runtime, not here.
    pub unsafe_no_kernel_sandbox: bool,
    /// Provenance of network rules for audit (LNX-NET-008), keyed `loopback_ports:<port>`,
    /// `unix_sockets:<path>` or `write:<path>`; values `provider:source:line:col`.
    pub provenance: std::collections::BTreeMap<String, String>,
}

impl SandboxSpec {
    /// Map a resolved policy and session values to a spec.
    pub fn from_policy(
        p: &ResolvedPolicy,
        proxy_port: u16,
        tmp_dir: PathBuf,
        pty_slave: Option<PathBuf>,
    ) -> SandboxSpec {
        let both = |v: &[crate::policy::resolve::PathRule]| {
            let mut out = vec![];
            for r in v {
                out.push(r.path.clone());
                if r.literal != r.path {
                    out.push(r.literal.clone());
                }
            }
            out
        };
        SandboxSpec {
            read: p.filesystem.read.iter().map(|r| r.path.clone()).collect(),
            write: p.filesystem.write.iter().map(|r| r.path.clone()).collect(),
            deny: both(&p.filesystem.deny),
            deny_write: both(&p.filesystem.deny_write),
            skipped: p
                .filesystem
                .skipped
                .iter()
                .map(|r| r.path.clone())
                .collect(),
            loopback_ports: p.network.loopback_ports.iter().map(|r| r.value).collect(),
            loopback_closed: None,
            tmp_existing: None,
            user_temp_existing: None,
            private_tmp: false,
            deny_connect: vec![],
            unix_sockets: p
                .network
                .unix_sockets
                .iter()
                .map(|r| r.path.clone())
                .collect(),
            posix_shm: p.posix_shm,
            new_ptys: p.new_ptys,
            proxy_port,
            tmp_dir,
            pty_slave,
            unsafe_no_kernel_sandbox: false,
            provenance: provenance(p),
        }
    }
}

fn provenance(p: &ResolvedPolicy) -> std::collections::BTreeMap<String, String> {
    let fmt = |pr: &crate::policy::Provenance| {
        format!("{}:{}:{}:{}", pr.provider, pr.source, pr.line, pr.col)
    };
    let mut m = std::collections::BTreeMap::new();
    for r in &p.network.loopback_ports {
        m.insert(format!("loopback_ports:{}", r.value), fmt(&r.prov));
    }
    for r in &p.network.unix_sockets {
        m.insert(format!("unix_sockets:{}", r.path.display()), fmt(&r.prov));
    }
    for r in &p.filesystem.write {
        m.insert(format!("write:{}", r.path.display()), fmt(&r.prov));
    }
    m
}

/// What a platform sandbox applied, for `sandbox.applied` (AUD) and the CLI banner.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// e.g. `landlock-abi-4`, `seccomp`, `seccomp-notify`, `seatbelt-cached`.
    pub mechanisms: Vec<String>,
    /// Grants skipped because their path did not exist at session start.
    pub skipped: Vec<PathBuf>,
    pub warnings: Vec<String>,
    /// Protections lost under `--unsafe-no-kernel-sandbox`.
    pub lost: Vec<String>,
}

impl Applied {
    pub fn event(&self, ev_ns: u64) -> Event {
        let mut data = Map::new();
        data.insert("mechanisms".into(), json!(self.mechanisms));
        data.insert(
            "skipped".into(),
            Value::Array(
                self.skipped
                    .iter()
                    .map(|p| Value::String(p.display().to_string()))
                    .collect(),
            ),
        );
        data.insert("warnings".into(), json!(self.warnings));
        data.insert("lost".into(), json!(self.lost));
        Event {
            ev_ns,
            ty: EventType::SandboxApplied,
            data,
        }
    }
}

/// A platform sandbox failure that aborts session start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError {
    pub spec: &'static str,
    pub message: String,
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.spec)
    }
}

impl std::error::Error for SandboxError {}
