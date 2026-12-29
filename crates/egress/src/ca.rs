//! The muzzle CA and leaf certificates (EGR-CA, EGR-TLS-001, EGR-TLS-002).

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

use crate::host::Host;

pub const LEAF_CACHE: usize = 1024;
pub const LEAF_BEFORE: Duration = Duration::from_secs(3600);
pub const LEAF_AFTER: Duration = Duration::from_secs(24 * 3600);
pub const LEAF_MIN_LEFT: Duration = Duration::from_secs(3600);
const CA_VALIDITY: Duration = Duration::from_secs(3650 * 86400);

pub struct Ca {
    der: Vec<u8>,
    /// The key file; read and parsed into the issuer on the first leaf (session startup stays
    /// cheap).
    key_path: std::path::PathBuf,
    issuer: std::sync::OnceLock<Issuer<'static, KeyPair>>,
    fingerprint: std::sync::OnceLock<String>,
}

fn other(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Write `bytes` to `path` through an exclusive no-follow temp file with `mode`, then rename.
fn write_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| other("no parent directory"))?;
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(other)?;
    let tmp = dir.join(format!(".tmp-{}", hex::encode(r)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    let res = f
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .and_then(|_| f.write_all(bytes))
        .and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = res.and_then(|_| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

impl Ca {
    fn paths(state_dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let d = state_dir.join("ca");
        (d.join("ca.key"), d.join("ca.crt"))
    }

    fn generate(state_dir: &Path, user: &str, hostname: &str) -> std::io::Result<Ca> {
        let (key_path, crt_path) = Self::paths(state_dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(key_path.parent().expect("ca dir"))?;
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(other)?;
        let mut p = CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(
            DnType::CommonName,
            format!("muzzle local interception CA ({user}@{hostname})"),
        );
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = SystemTime::now();
        p.not_before = now.into();
        p.not_after = (now + CA_VALIDITY).into();
        let mut serial = [0u8; 16];
        getrandom::fill(&mut serial).map_err(other)?;
        serial[0] &= 0x7f;
        p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let cert = p.self_signed(&key).map_err(other)?;
        // The key is written only here, 0600 (EGR-CA-002).
        write_file(&key_path, key.serialize_pem().as_bytes(), 0o600)?;
        write_file(&crt_path, cert.pem().as_bytes(), 0o644)?;
        write_file(&crt_path.with_extension("der"), cert.der(), 0o644)?;
        let der = cert.der().to_vec();
        let issuer = Issuer::from_ca_cert_der(&der.clone().into(), key).map_err(other)?;
        Ok(Ca {
            der,
            key_path,
            issuer: std::sync::OnceLock::from(issuer),
            fingerprint: std::sync::OnceLock::new(),
        })
    }

    /// Hold an exclusive `flock` on `<state dir>/ca/ca.lock` (EGR-CA-004). Close-on-exec;
    /// released when the returned file is dropped.
    fn lock(state_dir: &Path) -> std::io::Result<std::fs::File> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let d = state_dir.join("ca");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&d)?;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(d.join("ca.lock"))?;
        loop {
            // SAFETY: a valid descriptor.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(f);
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Load `<state dir>/ca/ca.key` and its certificate, or generate them; one CA even when
    /// sessions start together (EGR-CA-004).
    // @spec EGR-CA-001, EGR-CA-002, EGR-CA-004
    pub fn load_or_create(state_dir: &Path, user: &str, hostname: &str) -> std::io::Result<Ca> {
        let _held = Self::lock(state_dir)?;
        let (key_path, crt_path) = Self::paths(state_dir);
        match std::fs::symlink_metadata(&key_path) {
            Ok(m) if m.is_file() && m.len() > 0 => {}
            Ok(_) => return Err(other("ca.key is not a regular, non-empty file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Self::generate(state_dir, user, hostname);
            }
            Err(e) => return Err(e),
        }
        // ca.der mirrors ca.crt and avoids decoding PEM at every session start.
        let der = match std::fs::read(crt_path.with_extension("der")) {
            Ok(d) if !d.is_empty() => d,
            _ => match std::fs::read(&crt_path) {
                Ok(pem) => crate::trust::pem_certs(&pem)
                    .into_iter()
                    .next()
                    .ok_or_else(|| other("ca.crt holds no certificate"))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Self::generate(state_dir, user, hostname);
                }
                Err(e) => return Err(e),
            },
        };
        Ok(Ca {
            der,
            key_path,
            issuer: std::sync::OnceLock::new(),
            fingerprint: std::sync::OnceLock::new(),
        })
    }
    /// Replace the CA with a new one (EGR-CA-003).
    // @spec EGR-CA-003
    pub fn rotate(state_dir: &Path, user: &str, hostname: &str) -> std::io::Result<Ca> {
        let _held = Self::lock(state_dir)?;
        Self::generate(state_dir, user, hostname)
    }
    fn issuer(&self) -> &Issuer<'static, KeyPair> {
        self.issuer.get_or_init(|| {
            let pem = std::fs::read_to_string(&self.key_path).expect("read ca.key");
            let key = KeyPair::from_pem(&pem).expect("ca.key is a valid key");
            Issuer::from_ca_cert_der(&self.der.clone().into(), key)
                .expect("ca.crt is a valid CA certificate")
        })
    }
    pub fn cert_der(&self) -> Vec<u8> {
        self.der.clone()
    }
    pub fn cert_pem(&self) -> String {
        crate::trust::pem_encode(&self.der)
    }
    /// SHA-256 of the certificate DER, hex.
    pub fn fingerprint(&self) -> String {
        self.fingerprint
            .get_or_init(|| crate::trust::sha256_hex(&self.der))
            .clone()
    }
}

#[derive(Debug, Clone)]
pub struct Leaf {
    /// Leaf first, then the CA.
    pub chain_der: Vec<Vec<u8>>,
    /// PKCS#8 of the session leaf key (one per session, shared by all leaves).
    pub key_der: Vec<u8>,
    pub not_after: SystemTime,
}

struct Lru {
    map: HashMap<Host, (Arc<Leaf>, u64)>,
    tick: u64,
    minted: usize,
}

pub struct LeafCache {
    ca: Arc<Ca>,
    key: KeyPair,
    cap: usize,
    lru: Mutex<Lru>,
}

impl LeafCache {
    pub fn new(ca: Arc<Ca>, cap: usize) -> LeafCache {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("generate the session leaf key");
        LeafCache {
            ca,
            key,
            cap: cap.max(1),
            lru: Mutex::new(Lru {
                map: HashMap::new(),
                tick: 0,
                minted: 0,
            }),
        }
    }

    fn mint(&self, host: &Host, now: SystemTime) -> Leaf {
        let mut p =
            CertificateParams::new(vec![host.as_str()]).expect("a normalized host is a valid SAN");
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, host.as_str());
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        p.not_before = (now - LEAF_BEFORE).into();
        let not_after = now + LEAF_AFTER;
        p.not_after = not_after.into();
        let mut serial = [0u8; 16];
        let _ = getrandom::fill(&mut serial);
        serial[0] &= 0x7f;
        p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let cert = p
            .signed_by(&self.key, self.ca.issuer())
            .expect("sign a leaf");
        // Second precision, as stored in the certificate.
        let secs = not_after
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Leaf {
            chain_der: vec![cert.der().to_vec(), self.ca.der.clone()],
            key_der: self.key.serialize_der(),
            not_after: SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
        }
    }

    /// The leaf for `host` (DNS name or IP literal) at `now`; minted when absent or with less
    /// than an hour left.
    // @spec EGR-TLS-001, EGR-TLS-002
    pub fn leaf(&self, host: &Host, now: SystemTime) -> Arc<Leaf> {
        let mut l = self.lru.lock().unwrap_or_else(|e| e.into_inner());
        l.tick += 1;
        let tick = l.tick;
        if let Some((leaf, t)) = l.map.get_mut(host)
            && leaf
                .not_after
                .duration_since(now)
                .is_ok_and(|left| left >= LEAF_MIN_LEFT)
        {
            *t = tick;
            return leaf.clone();
        }
        let leaf = Arc::new(self.mint(host, now));
        l.minted += 1;
        l.map.insert(host.clone(), (leaf.clone(), tick));
        while l.map.len() > self.cap {
            let Some(old) = l
                .map
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(h, _)| h.clone())
            else {
                break;
            };
            l.map.remove(&old);
        }
        leaf
    }
    pub fn len(&self) -> usize {
        self.lru.lock().unwrap_or_else(|e| e.into_inner()).map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// How many leaves have been minted.
    pub fn minted(&self) -> usize {
        self.lru.lock().unwrap_or_else(|e| e.into_inner()).minted
    }
}
