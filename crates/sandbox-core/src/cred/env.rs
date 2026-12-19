//! The agent's credential environment (CRED-ENV).

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use super::placeholder::PlaceholderKey;
use super::{Credential, Source};
use crate::policy::EnvSnapshot;

const NAME_WORDS: [&str; 11] = [
    "TOKEN",
    "TOKENS",
    "SECRET",
    "SECRETS",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDENTIALS",
    "APIKEY",
    "AUTH",
];
const LAST_WORDS: [&str; 3] = ["KEY", "PAT", "DSN"];
const KNOWN: [&str; 5] = [
    "PGPASSWORD",
    "MYSQL_PWD",
    "REDISCLI_AUTH",
    "DATABASE_URL",
    "GOOGLE_APPLICATION_CREDENTIALS",
];
const NOT_SECRET: [&str; 4] = ["SSH_AUTH_SOCK", "XAUTHORITY", "GPG_AGENT_INFO", "AUTH_SOCK"];

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}

/// A URL whose userinfo carries a password: `scheme://user:pass@host`.
fn url_with_password(value: &[u8]) -> bool {
    let s = String::from_utf8_lossy(value);
    let Some((_, rest)) = s.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority
        .rsplit_once('@')
        .is_some_and(|(userinfo, _)| userinfo.contains(':'))
}

/// The secret heuristic (CRED-ENV-004).
// @spec CRED-ENV-004
pub fn looks_secret(name: &str, value: &[u8]) -> bool {
    let upper = name.to_ascii_uppercase();
    if NOT_SECRET.contains(&upper.as_str()) {
        return false;
    }
    let words: Vec<&str> = upper.split('_').collect();
    if words.iter().any(|w| NAME_WORDS.contains(w))
        || words.last().is_some_and(|w| LAST_WORDS.contains(w))
        || KNOWN.contains(&upper.as_str())
    {
        return true;
    }
    url_with_password(value)
        || (contains(value, b"-----BEGIN ") && contains(value, b"PRIVATE KEY-----"))
        || crate::audit::scrub::matches_token_pattern(&String::from_utf8_lossy(value))
}

/// What CRED does to the agent's environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvPlan {
    /// Variables removed (CRED-ENV-001 to -003), in launching-environment order.
    pub remove: Vec<OsString>,
    /// `placeholder_env` assignments (CRED-ENV-005).
    pub set: Vec<(String, String)>,
    /// Variables removed by the heuristic without a credential binding (CRED-ENV-006).
    pub unbound: Vec<String>,
}

impl EnvPlan {
    /// The one stderr line for unbound removals, when any.
    pub fn notice(&self) -> Option<String> {
        if self.unbound.is_empty() {
            return None;
        }
        Some(format!(
            "muzzle: withheld {} env vars with no credential binding: {} (see muzzle.toml [env] pass)",
            self.unbound.len(),
            self.unbound.join(", ")
        ))
    }
}

/// The real value of an `env:` credential: its first source variable that is set.
pub fn env_value<'a>(launch: &'a EnvSnapshot, c: &Credential) -> Option<&'a OsStr> {
    match &c.source {
        Source::Env(vars) => vars
            .iter()
            .find_map(|v| launch.get(v).filter(|x| !x.is_empty())),
        _ => None,
    }
}

/// Compute the plan. `pass` is the resolved `[env] pass` list.
// @spec CRED-ENV-001, CRED-ENV-002, CRED-ENV-003, CRED-ENV-005, CRED-ENV-006
pub fn plan(
    launch: &EnvSnapshot,
    creds: &[Credential],
    key: &PlaceholderKey,
    pass: &[String],
) -> EnvPlan {
    let mut by_source: BTreeSet<&str> = BTreeSet::new();
    let mut values: Vec<&[u8]> = Vec::new();
    let mut placeholder_names: BTreeSet<&str> = BTreeSet::new();
    let mut set = Vec::new();
    for c in creds {
        if let Source::Env(vars) = &c.source {
            by_source.extend(vars.iter().map(String::as_str));
            if let Some(v) = env_value(launch, c) {
                values.push(v.as_bytes());
            }
        }
        let ph = key.placeholder(&c.name, &c.prefix);
        for n in &c.placeholder_env {
            placeholder_names.insert(n);
            set.push((n.clone(), ph.clone()));
        }
    }
    let mut p = EnvPlan {
        set,
        ..EnvPlan::default()
    };
    for (k, v) in &launch.0 {
        let name = k.to_string_lossy();
        let bound = by_source.contains(name.as_ref())
            || values.iter().any(|real| contains(v.as_bytes(), real));
        let heuristic = !bound
            && !pass.iter().any(|x| x == name.as_ref())
            && !placeholder_names.contains(name.as_ref())
            && looks_secret(&name, v.as_bytes());
        if bound || heuristic {
            p.remove.push(k.clone());
        }
        if heuristic {
            p.unbound.push(name.into_owned());
        }
    }
    p
}

#[cfg(target_os = "macos")]
unsafe fn environ_ptr() -> *const *mut libc::c_char {
    unsafe { *libc::_NSGetEnviron() }
}

#[cfg(not(target_os = "macos"))]
unsafe fn environ_ptr() -> *const *mut libc::c_char {
    unsafe extern "C" {
        static environ: *const *mut libc::c_char;
    }
    unsafe { environ }
}

/// Zero, in place in the process's original environment block, the values of `names`.
///
/// # Safety
/// The process must be single-threaded; nothing may read the environment concurrently.
// @spec CRED-ENV-007
pub unsafe fn zero_in_place(names: &[OsString]) {
    let mut p = unsafe { environ_ptr() };
    if p.is_null() {
        return;
    }
    loop {
        let entry = unsafe { *p };
        if entry.is_null() {
            break;
        }
        let len = unsafe { libc::strlen(entry) };
        let bytes = unsafe { std::slice::from_raw_parts_mut(entry.cast::<u8>(), len) };
        if let Some(eq) = bytes.iter().position(|b| *b == b'=')
            && names.iter().any(|n| n.as_bytes() == &bytes[..eq])
        {
            for b in &mut bytes[eq + 1..] {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
        p = unsafe { p.add(1) };
    }
}
