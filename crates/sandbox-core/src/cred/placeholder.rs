//! Placeholders (CRED-PH): `<prefix>muzzle_<name>_<22 base62>`, stable per (user, credential).

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The per-user placeholder key at `<state dir>/cred/placeholder.key`.
#[derive(Clone)]
pub struct PlaceholderKey([u8; 32]);

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("cred").join("placeholder.key")
}

fn random_key() -> std::io::Result<[u8; 32]> {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(k)
}

/// Write `key` to `path` through an exclusive 0600 temp file and a rename.
fn store(path: &Path, key: &[u8; 32]) -> std::io::Result<()> {
    let dir = path.parent().expect("key path has a parent");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let tmp = dir.join(format!(".placeholder.key.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(key)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(key);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::new()
        .chain_update(&ipad)
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(&opad)
        .chain_update(inner)
        .finalize()
        .into()
}

impl PlaceholderKey {
    pub fn from_bytes(b: [u8; 32]) -> PlaceholderKey {
        PlaceholderKey(b)
    }
    /// Load the key, creating it (256 random bits, mode 0600) when absent.
    // @spec CRED-PH-002
    pub fn load_or_create(state_dir: &Path) -> std::io::Result<PlaceholderKey> {
        let path = key_path(state_dir);
        match std::fs::read(&path) {
            Ok(b) if b.len() == 32 => Ok(PlaceholderKey(b.try_into().expect("32 bytes"))),
            Ok(_) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} is not a 32-byte key", path.display()),
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let k = random_key()?;
                store(&path, &k)?;
                Ok(PlaceholderKey(k))
            }
            Err(e) => Err(e),
        }
    }
    /// Replace the key with a new random one (`muzzle secret reset-placeholders`).
    // @spec CRED-PH-003
    pub fn reset(state_dir: &Path) -> std::io::Result<PlaceholderKey> {
        let k = random_key()?;
        store(&key_path(state_dir), &k)?;
        Ok(PlaceholderKey(k))
    }
    /// The placeholder for credential `name`.
    // @spec CRED-PH-001
    pub fn placeholder(&self, name: &str, prefix: &str) -> String {
        let mac = hmac_sha256(&self.0, name.as_bytes());
        let mut n = u128::from_be_bytes(mac[..16].try_into().expect("16 bytes"));
        let mut digits = [b'0'; 22];
        for d in digits.iter_mut().rev() {
            *d = BASE62[(n % 62) as usize];
            n /= 62;
        }
        format!(
            "{prefix}muzzle_{name}_{}",
            std::str::from_utf8(&digits).expect("ascii")
        )
    }
}
