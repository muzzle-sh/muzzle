//! Trust files in `<cache dir>/trust/` (EGR-TRUST).

use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use base64::Engine;
use sandbox_core::policy::EnvSnapshot;

pub const BUNDLE: &str = "bundle.pem";
pub const EXTRA: &str = "extra.pem";
pub const CA_FILE: &str = "muzzle-ca.pem";
pub const KEY_FILE: &str = "cache-key";
pub const MAX_FILE: u64 = 4 * 1024 * 1024;

/// Linux system bundles, first existing wins.
pub const LINUX_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The inherited variables naming CA files.
pub const CA_FILE_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "CARGO_HTTP_CAINFO",
    "AWS_CA_BUNDLE",
];

/// The certificate DER blocks in PEM text; other block types are skipped.
pub fn pem_certs(bytes: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let l = line.trim();
        match &mut body {
            None if l == "-----BEGIN CERTIFICATE-----" => body = Some(String::new()),
            None => {}
            Some(b) if l == "-----END CERTIFICATE-----" => {
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b.as_bytes())
                    && !der.is_empty()
                {
                    out.push(der);
                }
                body = None;
            }
            Some(_) if l.starts_with("-----") => body = None,
            Some(b) => b.push_str(l),
        }
    }
    out
}

/// SHA-256, hex (ring's implementation: fast in every build profile).
pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, b))
}

/// One certificate as PEM.
pub fn pem_encode(der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for c in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(c).expect("base64 is ASCII"));
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// The files the inherited CA variables name, plus `*.pem`, `*.crt` and `*.0` in `SSL_CERT_DIR`.
// @spec EGR-TRUST-003
pub fn inherited_sources(env: &EnvSnapshot) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for v in CA_FILE_VARS {
        if let Some(p) = env.get(v).filter(|p| !p.is_empty()) {
            let p = PathBuf::from(p);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    if let Some(dir) = env.get("SSL_CERT_DIR").filter(|p| !p.is_empty())
        && let Ok(rd) = std::fs::read_dir(dir)
    {
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|x| x == "pem" || x == "crt" || x == "0")
            })
            .collect();
        files.sort();
        for f in files {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// Read the certificates of every source, at most 4 MiB each; one notice per unreadable or
/// oversized file.
// @spec EGR-TRUST-003
pub fn collect_inherited(sources: &[PathBuf], notice: &mut dyn FnMut(String)) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for s in sources {
        match std::fs::metadata(s) {
            Ok(m) if m.len() > MAX_FILE => {
                notice(format!(
                    "muzzle: skipping CA file {} (larger than 4 MiB)",
                    s.display()
                ));
                continue;
            }
            Err(e) => {
                notice(format!("muzzle: can't read CA file {}: {e}", s.display()));
                continue;
            }
            Ok(_) => {}
        }
        match std::fs::read(s) {
            Ok(b) => {
                for c in pem_certs(&b) {
                    if !out.contains(&c) {
                        out.push(c);
                    }
                }
            }
            Err(e) => notice(format!("muzzle: can't read CA file {}: {e}", s.display())),
        }
    }
    out
}

/// The first existing Linux system bundle among `candidates`.
// @spec EGR-TRUST-004
pub fn linux_bundle(candidates: &[&Path]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|p| p.is_file())
        .map(|p| p.to_path_buf())
}

/// The platform roots: the Linux system bundle, or on macOS the System Roots anchors plus
/// admin/user-domain SSL trust roots, without distrusted certificates.
// @spec EGR-TRUST-004
pub fn platform_roots() -> Vec<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        // User settings override admin, which override system; the first domain to name a
        // certificate decides it. No specific settings means "trusted as a root".
        use security_framework::trust_settings::{
            Domain, TrustSettings, TrustSettingsForCertificate as T,
        };
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut roots = vec![];
        for domain in [Domain::User, Domain::Admin, Domain::System] {
            let ts = TrustSettings::new(domain);
            let Ok(iter) = ts.iter() else { continue };
            for cert in iter {
                let der = cert.to_der();
                if seen.contains(&der) {
                    continue;
                }
                let Ok(t) = ts.tls_trust_settings_for_certificate(&cert) else {
                    continue;
                };
                seen.insert(der.clone());
                if matches!(t.unwrap_or(T::TrustRoot), T::TrustRoot | T::TrustAsRoot) {
                    roots.push(der);
                }
            }
        }
        roots
    }
    #[cfg(not(target_os = "macos"))]
    {
        let cands: Vec<&Path> = LINUX_BUNDLES.iter().map(Path::new).collect();
        linux_bundle(&cands)
            .and_then(|p| std::fs::read(p).ok())
            .map(|b| pem_certs(&b))
            .unwrap_or_default()
    }
}

/// The three files' PEM text: (bundle, extra, ca). Deduplicated by hash, ordered inherited,
/// platform, muzzle CA.
// @spec EGR-TRUST-001, EGR-TRUST-005
pub fn render(inherited: &[Vec<u8>], platform: &[Vec<u8>], ca: &[u8]) -> (String, String, String) {
    let join = |parts: &[&[Vec<u8>]]| {
        let mut seen = HashSet::new();
        let mut s = String::new();
        for c in parts.iter().flat_map(|p| p.iter()) {
            if seen.insert(
                ring::digest::digest(&ring::digest::SHA256, c)
                    .as_ref()
                    .to_vec(),
            ) {
                s.push_str(&pem_encode(c));
            }
        }
        s
    };
    let ca = vec![ca.to_vec()];
    (
        join(&[inherited, platform, &ca]),
        join(&[inherited, &ca]),
        join(&[&ca]),
    )
}

/// Write `bytes` to `dir/name` through an exclusive no-follow temp file, mode 0644, fsync, rename.
// @spec EGR-TRUST-002
pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.{}", hex::encode(r)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let res = f
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .and_then(|_| f.write_all(bytes))
        .and_then(|_| f.sync_all());
    drop(f);
    // rename(2) replaces a planted symlink at the final name without following it.
    if let Err(e) = res.and_then(|_| std::fs::rename(&tmp, dir.join(name))) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// The rebuild cache key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey(pub String);

fn stat_line(p: &Path) -> String {
    match std::fs::metadata(p) {
        Ok(m) => format!(
            "{} {} {} {} {}",
            p.display(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ino()
        ),
        Err(_) => format!("{} missing", p.display()),
    }
}

impl CacheKey {
    // @spec EGR-TRUST-006
    pub fn compute(
        sources: &[PathBuf],
        system_bundle: Option<&Path>,
        ca_fingerprint: &str,
        now: SystemTime,
    ) -> CacheKey {
        let mut s = String::new();
        for p in sources {
            s.push_str(&format!("src {}\n", stat_line(p)));
        }
        if let Some(b) = system_bundle {
            s.push_str(&format!("system {}\n", stat_line(b)));
        }
        s.push_str(&format!("ca={ca_fingerprint}\n"));
        if cfg!(target_os = "macos") {
            // The keychain has no cheap change signal: rebuild at least daily.
            let day = now
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs() / 86400)
                .unwrap_or(0);
            s.push_str(&format!("day={day}\n"));
        }
        CacheKey(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Startup {
    UpToDate,
    /// Use the existing files; rebuild in the background.
    RebuildInBackground,
    /// Rebuild before spawning the agent.
    RebuildNow,
}

// @spec EGR-TRUST-006
pub fn startup(trust_dir: &Path, key: &CacheKey, ca_fingerprint: &str) -> Startup {
    if [BUNDLE, EXTRA, CA_FILE]
        .iter()
        .any(|f| !trust_dir.join(f).is_file())
    {
        return Startup::RebuildNow;
    }
    let Ok(stored) = std::fs::read_to_string(trust_dir.join(KEY_FILE)) else {
        return Startup::RebuildNow;
    };
    let stored_ca = stored.lines().find_map(|l| l.strip_prefix("ca="));
    if stored_ca != Some(ca_fingerprint) {
        return Startup::RebuildNow;
    }
    if stored == key.0 {
        Startup::UpToDate
    } else {
        Startup::RebuildInBackground
    }
}

/// Rebuild the trust dir and store `key` (session start, `trust refresh`, `trust rotate`).
// @spec EGR-TRUST-001, EGR-TRUST-007
pub fn rebuild(
    trust_dir: &Path,
    inherited: &[Vec<u8>],
    platform: &[Vec<u8>],
    ca: &[u8],
    key: &CacheKey,
) -> std::io::Result<()> {
    // @spec POL-LOC-007
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(trust_dir)?;
    }
    let (b, e, c) = render(inherited, platform, ca);
    write_atomic(trust_dir, CA_FILE, c.as_bytes())?;
    write_atomic(trust_dir, EXTRA, e.as_bytes())?;
    write_atomic(trust_dir, BUNDLE, b.as_bytes())?;
    write_atomic(trust_dir, KEY_FILE, key.0.as_bytes())
}
