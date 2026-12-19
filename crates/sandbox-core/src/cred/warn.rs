//! Exposure warnings (CRED-WARN).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::{Credential, Source};
use crate::policy::{Platform, WarningsSection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarnKind {
    EnvCredential,
    AncestorEnv,
    AgentCredentialFiles,
}

/// One warning: the CLI text and what `sandbox.applied` records (names and paths only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub kind: WarnKind,
    pub text: String,
    pub credentials: Vec<String>,
    pub paths: Vec<PathBuf>,
}

/// Emits each warning at most once per session, honoring `[warnings]` (CRED-WARN-004).
pub struct Warner {
    platform: Platform,
    flags: WarningsSection,
    /// (kind, credential) pairs already warned; files use an empty credential.
    done: HashSet<(u8, String)>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}

impl Warner {
    // @spec CRED-WARN-004
    pub fn new(platform: Platform, flags: WarningsSection) -> Warner {
        Warner {
            platform,
            flags,
            done: HashSet::new(),
        }
    }
    fn first(&mut self, kind: WarnKind, key: &str) -> bool {
        self.done.insert((kind as u8, key.to_string()))
    }
    /// After spawn: `env:` credentials on macOS (CRED-WARN-001).
    // @spec CRED-WARN-001
    pub fn env_credentials(&mut self, creds: &[Credential]) -> Vec<Warning> {
        if self.platform != Platform::MacOs || self.flags.env_credential == Some(false) {
            return vec![];
        }
        let mut out = Vec::new();
        for c in creds {
            let Source::Env(vars) = &c.source else {
                continue;
            };
            if !self.first(WarnKind::EnvCredential, &c.name) {
                continue;
            }
            let var = vars.first().map(String::as_str).unwrap_or("");
            out.push(Warning {
                kind: WarnKind::EnvCredential,
                text: format!(
                    "muzzle: {var} came from your shell environment; on macOS sandboxed processes can read it there. Store it with: muzzle secret set {}",
                    c.name
                ),
                credentials: vec![c.name.clone()],
                paths: vec![],
            });
        }
        out
    }
    /// After resolving a `file:`/`os-store:` credential on macOS: ancestor environments
    /// (CRED-WARN-002). `ancestors` are (pid, name, environment bytes) from the parent up.
    // @spec CRED-WARN-002
    pub fn ancestor_env(
        &mut self,
        credential: &str,
        value: &[u8],
        ancestors: &[(i32, String, Vec<u8>)],
    ) -> Vec<Warning> {
        if self.platform != Platform::MacOs || self.flags.ancestor_env == Some(false) {
            return vec![];
        }
        let Some((pid, name, _)) = ancestors.iter().find(|(_, _, env)| contains(env, value)) else {
            return vec![];
        };
        if !self.first(WarnKind::AncestorEnv, credential) {
            return vec![];
        }
        vec![Warning {
            kind: WarnKind::AncestorEnv,
            text: format!(
                "muzzle: the value of credential {credential} is still in the environment of {name} (pid {pid}); on macOS sandboxed processes can read it there. Remove the export from your shell configuration"
            ),
            credentials: vec![credential.to_string()],
            paths: vec![],
        }]
    }
    /// Agent credential files readable under the read grants (CRED-WARN-003).
    // @spec CRED-WARN-003
    pub fn agent_credential_files(&mut self, home: &Path, read_grants: &[PathBuf]) -> Vec<Warning> {
        if self.flags.agent_credential_files == Some(false) {
            return vec![];
        }
        let paths: Vec<PathBuf> = [".claude/.credentials.json", ".codex/auth.json"]
            .iter()
            .map(|f| home.join(f))
            .filter(|p| p.exists() && read_grants.iter().any(|g| p.starts_with(g)))
            .collect();
        if paths.is_empty() || !self.first(WarnKind::AgentCredentialFiles, "") {
            return vec![];
        }
        let list = paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        vec![Warning {
            kind: WarnKind::AgentCredentialFiles,
            text: format!(
                "muzzle: the agent can read its own login token ({list}); muzzle does not protect agent login files in v1"
            ),
            credentials: vec![],
            paths,
        }]
    }
}

/// muzzle's ancestors from the parent up to launchd: (pid, name, environment block), as far
/// as readable. macOS only.
pub fn ancestor_environments() -> Vec<(i32, String, Vec<u8>)> {
    #[cfg(target_os = "macos")]
    {
        macos::ancestors()
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![]
    }
}

#[cfg(target_os = "macos")]
mod macos {
    /// The parent pid and command name of `pid`.
    fn info(pid: i32) -> Option<(i32, String)> {
        let mut bi: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut bi as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if n != size {
            return None;
        }
        let comm: Vec<u8> = bi
            .pbi_comm
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        Some((
            bi.pbi_ppid as i32,
            String::from_utf8_lossy(&comm).into_owned(),
        ))
    }

    /// The environment strings of `pid`, NUL-separated, from `KERN_PROCARGS2`.
    fn environ(pid: i32) -> Vec<u8> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut len: libc::size_t = 0;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return vec![];
        }
        let mut buf = vec![0u8; len];
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return vec![];
        }
        buf.truncate(len);
        if buf.len() < 4 {
            return vec![];
        }
        let argc = i32::from_ne_bytes(buf[..4].try_into().expect("4 bytes")) as usize;
        // argc, exec path, padding NULs, argv strings, then environment strings.
        let mut i = 4;
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        while i < buf.len() && buf[i] == 0 {
            i += 1;
        }
        let mut seen = 0;
        while i < buf.len() && seen < argc {
            while i < buf.len() && buf[i] != 0 {
                i += 1;
            }
            i += 1;
            seen += 1;
        }
        buf[i.min(buf.len())..].to_vec()
    }

    pub fn ancestors() -> Vec<(i32, String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pid = unsafe { libc::getppid() };
        while pid > 0 && out.len() < 64 {
            let Some((ppid, name)) = info(pid) else { break };
            out.push((pid, name, environ(pid)));
            if pid == 1 {
                break;
            }
            pid = ppid;
        }
        out
    }
}
