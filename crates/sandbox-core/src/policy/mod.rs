//! Policy model and providers (POL). See `docs/llds/policy-model.md`.
//!
//! Loading touches the filesystem; everything after load is a pure function from layers to a
//! [`ResolvedPolicy`].

pub mod builtin;
pub mod domain;
pub mod locations;
pub mod managed;
pub mod parse;
pub mod paths;
pub mod persist;
pub mod providers;
pub mod resolve;
pub mod root;
pub mod trust;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;

pub use domain::{DomainPattern, DomainUsage};
pub use locations::Locations;
pub use parse::parse_layer;
pub use resolve::{ResolveHooks, ResolvedPolicy, Resolver};

/// A fatal policy error. Every error names the EARS rule it enforces, and, when it comes from a
/// file, the file, line and column (POL-FILE-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// The EARS ID of the violated rule, e.g. `"POL-PROJ-001"`.
    pub spec: &'static str,
    pub file: Option<PathBuf>,
    pub line: Option<u32>,
    pub col: Option<u32>,
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(file) = &self.file {
            write!(f, "{}", file.display())?;
            if let (Some(l), Some(c)) = (self.line, self.col) {
                write!(f, ":{l}:{c}")?;
            }
            write!(f, ": ")?;
        }
        write!(f, "{} [{}]", self.message, self.spec)
    }
}

impl std::error::Error for PolicyError {}

/// Which layer a policy source belongs to (POL-PROV-002 order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LayerKind {
    Builtin,
    Preset,
    Managed,
    User,
    Project,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustClass {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
}

impl Platform {
    pub fn host() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Linux
        }
    }
}

/// Where a rule came from (POL-PROV-004).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Provenance {
    pub provider: String,
    pub source: String,
    pub line: u32,
    pub col: u32,
}

/// A value with its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule<T> {
    pub value: T,
    pub prov: Provenance,
}

/// Identifies one policy source for provenance and error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub provider: String,
    /// File path or URI.
    pub location: String,
}

/// A read-only copy of muzzle's launching environment, taken once at start-up (CLI-RUN-005).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvSnapshot(pub BTreeMap<OsString, OsString>);

impl EnvSnapshot {
    pub fn from_pairs<K: Into<OsString>, V: Into<OsString>>(
        pairs: impl IntoIterator<Item = (K, V)>,
    ) -> Self {
        EnvSnapshot(
            pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
    pub fn get(&self, key: impl AsRef<OsStr>) -> Option<&OsStr> {
        self.0.get(key.as_ref()).map(|v| v.as_os_str())
    }
}

/// `network.unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unknown {
    Prompt,
    Deny,
}

/// Filesystem access modes (POL-PATH-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
    Deny,
    DenyWrite,
}

/// The concrete rights an access mode grants, or removes for `Deny`/`DenyWrite`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Access {
    pub read: bool,
    pub execute: bool,
    pub write: bool,
    pub create: bool,
    pub delete: bool,
    pub rename: bool,
}

impl AccessMode {
    /// For `Read`/`Write`: the rights granted. For `Deny`/`DenyWrite`: the rights removed.
    // @spec POL-PATH-006
    pub fn rights(self) -> Access {
        let all = Access {
            read: true,
            execute: true,
            write: true,
            create: true,
            delete: true,
            rename: true,
        };
        let write_only = Access {
            read: false,
            execute: false,
            ..all
        };
        match self {
            AccessMode::Read => Access {
                read: true,
                execute: true,
                ..Default::default()
            },
            AccessMode::Write => all,
            AccessMode::Deny => all,
            AccessMode::DenyWrite => write_only,
        }
    }
}

/// One parsed, shape-valid, token-unexpanded policy layer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PolicyLayer {
    pub kind: Option<LayerKind>,
    pub source: Option<Source>,
    /// The SHA-256 of the reviewed bytes, for the project file (DASH-DET-001's pin).
    pub sha256: Option<[u8; 32]>,
    pub version: u32,
    pub bundle_version: Option<u64>,
    pub extends: Vec<Rule<String>>,
    pub filesystem: FsSection,
    pub network: NetSection,
    pub credentials: Vec<Rule<CredentialEntry>>,
    pub gates: Vec<Rule<GateEntry>>,
    pub gating: GatingSection,
    pub guard_review_paths: Vec<Rule<String>>,
    pub env_pass: Vec<Rule<String>>,
    pub warnings: Option<WarningsSection>,
    pub session: Option<SessionSection>,
    pub audit: Option<AuditSection>,
    pub ipc_posix_shm: Option<bool>,
    /// `[terminal] new_ptys` (user layer only).
    pub terminal_new_ptys: Option<bool>,
    /// `[dash] prompt_timeout` (user layer only; DASH-PR-006).
    pub dash_prompt_timeout: Option<Rule<u32>>,
    /// `[dash] detach_key` (user layer only; DASH-ATT-013): kept as written, checked by the
    /// attaching client.
    pub dash_detach_key: Option<String>,
    pub managed: Option<ManagedSection>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FsSection {
    /// Raw path strings, before token expansion.
    pub read: Vec<Rule<String>>,
    pub write: Vec<Rule<String>>,
    pub deny: Vec<Rule<String>>,
    pub deny_write: Vec<Rule<String>>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NetSection {
    pub allow: Vec<Rule<DomainPattern>>,
    pub loopback_ports: Vec<Rule<u16>>,
    pub unix_sockets: Vec<Rule<String>>,
    pub unknown: Option<Rule<Unknown>>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CredentialEntry {
    pub name: String,
    pub source: String,
    pub placeholder_env: Vec<String>,
    pub prefix: Option<String>,
    pub destinations: Vec<DomainPattern>,
    /// Remaining CRED-owned fields, shape-checked by POL and interpreted by CRED.
    pub extra: toml::Table,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct GateEntry {
    pub id: String,
    pub match_host: Vec<DomainPattern>,
    /// Remaining GATE-owned fields.
    pub extra: toml::Table,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct GatingSection {
    pub prompt_timeout: Option<Rule<u32>>,
    pub git_hosts: Vec<Rule<DomainPattern>>,
    pub protected_refs: Vec<Rule<String>>,
    pub push_repos: Vec<Rule<String>>,
    pub ci_paths: Vec<Rule<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WarningsSection {
    pub env_credential: Option<bool>,
    pub ancestor_env: Option<bool>,
    pub agent_credential_files: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionSection {
    pub shutdown_grace: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AuditSection {
    pub retention_days: Option<u32>,
    pub retention_sessions: Option<u32>,
    pub retention_max_bytes: Option<u64>,
    pub internal_domains: Vec<DomainPattern>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagedSection {
    pub path: String,
    pub pubkey: String,
}

/// What a provider needs to load its layers. Read-only.
#[derive(Debug, Clone)]
pub struct LoadContext {
    pub project_root: PathBuf,
    pub locations: Locations,
    /// The per-session temp directory (`{tmp}`).
    pub tmp_dir: PathBuf,
    pub platform: Platform,
    /// Preset detected by the CLI from the wrapped command (POL-PROV-005).
    pub preset_hint: Option<String>,
    pub launch_env: EnvSnapshot,
    pub interactive: bool,
    /// `--trust-policy`: the SHA-256 the project file must have (POL-TRUST-013).
    pub trust_pin: Option<[u8; 32]>,
}

/// The extension seam for policy sources (POL-PROV-001).
pub trait PolicyProvider: Send + Sync {
    /// Stable identifier, recorded in provenance and audit.
    fn id(&self) -> &str;
    fn trust(&self) -> TrustClass;
    /// Produce zero or more layers. Errors are fatal to session start.
    fn load(&self, ctx: &LoadContext) -> Result<Vec<PolicyLayer>, PolicyError>;
}
