//! `muzzle trust install|uninstall` (EGR-CMD).

use sha1::Digest;

/// Runs `security` and reports whether a GUI login session exists (macOS).
pub trait Keychain {
    fn run(&self, argv: &[String]) -> std::io::Result<(i32, String)>;
    fn gui_session(&self) -> bool;
}

const SECURITY: &str = "/usr/bin/security";
const LINUX_NOTE: &str = "muzzle: no installation is needed on Linux; agents use muzzle's trust files through their environment";

fn login_keychain() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    format!("{home}/Library/Keychains/login.keychain-db")
}

fn sha1_hex(der: &[u8]) -> String {
    hex::encode_upper(sha1::Sha1::digest(der))
}

fn run(kc: &dyn Keychain, args: &[&str]) -> Result<(i32, String), String> {
    let argv: Vec<String> = std::iter::once(SECURITY)
        .chain(args.iter().copied())
        .map(str::to_string)
        .collect();
    kc.run(&argv)
        .map_err(|e| format!("muzzle: can't run {SECURITY}: {e}"))
}

/// `Ok(message)` or `Err(message)` (non-zero exit).
// @spec EGR-CMD-001, EGR-CMD-002, EGR-CMD-004
pub fn install(ca_pem_path: &std::path::Path, kc: &dyn Keychain) -> Result<String, String> {
    if !cfg!(target_os = "macos") {
        return Ok(LINUX_NOTE.into());
    }
    if !kc.gui_session() {
        return Err("muzzle: `muzzle trust install` requires a logged-in GUI session (macOS asks for confirmation to change trust settings)".into());
    }
    let kcpath = login_keychain();
    let pem = ca_pem_path.display().to_string();
    let (code, out) = run(
        kc,
        &[
            "add-trusted-cert",
            "-r",
            "trustRoot",
            "-p",
            "ssl",
            "-k",
            &kcpath,
            &pem,
        ],
    )?;
    if code != 0 {
        return Err(format!(
            "muzzle: security add-trusted-cert failed ({code}): {}",
            out.trim()
        ));
    }
    Ok("muzzle: installed the muzzle CA in your login keychain, trusted for SSL only".into())
}

// @spec EGR-CMD-003, EGR-CMD-004
pub fn uninstall(ca_der: &[u8], kc: &dyn Keychain) -> Result<String, String> {
    if !cfg!(target_os = "macos") {
        return Ok(LINUX_NOTE.into());
    }
    if !installed(ca_der, kc) {
        return Ok("muzzle: the muzzle CA is not installed in your login keychain".into());
    }
    let kcpath = login_keychain();
    let (code, out) = run(
        kc,
        &["delete-certificate", "-Z", &sha1_hex(ca_der), "-t", &kcpath],
    )?;
    if code != 0 {
        return Err(format!(
            "muzzle: security delete-certificate failed ({code}): {}",
            out.trim()
        ));
    }
    Ok("muzzle: removed the muzzle CA and its trust settings from your login keychain".into())
}

/// Whether `ca_der` is in the login keychain.
/// Whether this CA is in the login keychain (CLI-DOC-001 status, EGR-CA-003 rotation).
// @spec CLI-DOC-001, EGR-CA-003
pub fn installed(ca_der: &[u8], kc: &dyn Keychain) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let kcpath = login_keychain();
    let sha1 = sha1_hex(ca_der);
    match run(
        kc,
        &[
            "find-certificate",
            "-a",
            "-Z",
            "-c",
            "muzzle local interception CA",
            &kcpath,
        ],
    ) {
        // `find-certificate -a` exits 0 with empty output when nothing matches: only a listed
        // SHA-1 equal to this CA's counts.
        Ok((0, out)) => out.to_ascii_uppercase().contains(&sha1),
        _ => false,
    }
}

/// `muzzle trust rotate`: a new CA, the trust dir rebuilt, and the keychain entry replaced if
/// the old CA was installed.
// @spec EGR-CA-003
pub fn rotate(
    state_dir: &std::path::Path,
    trust_dir: &std::path::Path,
    user: &str,
    hostname: &str,
    kc: &dyn Keychain,
) -> Result<String, String> {
    let e = |x: std::io::Error| format!("muzzle: trust rotate: {x}");
    let old = crate::ca::Ca::load_or_create(state_dir, user, hostname).map_err(e)?;
    let was = installed(&old.cert_der(), kc);
    let new = crate::ca::Ca::rotate(state_dir, user, hostname).map_err(e)?;
    let bundle: Vec<&std::path::Path> = crate::trust::LINUX_BUNDLES
        .iter()
        .map(std::path::Path::new)
        .collect();
    let sys = if cfg!(target_os = "macos") {
        None
    } else {
        crate::trust::linux_bundle(&bundle)
    };
    let key = crate::trust::CacheKey::compute(
        &[],
        sys.as_deref(),
        &new.fingerprint(),
        std::time::SystemTime::now(),
    );
    crate::trust::rebuild(
        trust_dir,
        &[],
        &crate::trust::platform_roots(),
        &new.cert_der(),
        &key,
    )
    .map_err(e)?;
    let mut msg = String::from("muzzle: generated a new muzzle CA and rebuilt the trust files");
    if was {
        uninstall(&old.cert_der(), kc)?;
        install(&trust_dir.join(crate::trust::CA_FILE), kc)?;
        msg.push_str("; replaced it in your login keychain");
    }
    Ok(msg)
}
