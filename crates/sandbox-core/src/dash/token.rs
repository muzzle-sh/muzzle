//! The dash token (DASH-SEC-004, -005): 32 random bytes in `<state dir>/run/dash.token`.

use std::path::{Path, PathBuf};

pub const TOKEN_LEN: usize = 32;

/// `<state dir>/run/dash.token`.
pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join("run").join("dash.token")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenCheck {
    Ok,
    Missing,
    BadLength,
    Mismatch,
}

/// Create `dir` with mode `0700` if missing; refuse one that is a symlink, not a directory or
/// not the user's.
pub(crate) fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = std::fs::symlink_metadata(dir)?;
    let uid = unsafe { libc::getuid() };
    if !m.is_dir() || m.uid() != uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{} isn't a directory of the user's", dir.display()),
        ));
    }
    if m.mode() & 0o777 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn read_nofollow(p: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?;
    let mut b = Vec::with_capacity(TOKEN_LEN + 1);
    f.by_ref().take(TOKEN_LEN as u64 + 1).read_to_end(&mut b)?;
    Ok(b)
}

/// The dash's side: create the token with an exclusive create if missing, else read it,
/// retrying for up to 1 s while it holds fewer than 32 bytes (DASH-SEC-005).
// @spec DASH-SEC-005
pub fn create_or_read(state_dir: &Path) -> std::io::Result<[u8; TOKEN_LEN]> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let p = path(state_dir);
    ensure_private_dir(p.parent().expect("the token is in a dir"))?;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)
    {
        Ok(mut f) => {
            let mut t = [0u8; TOKEN_LEN];
            getrandom::fill(&mut t).map_err(|e| std::io::Error::other(e.to_string()))?;
            f.write_all(&t)?;
            f.sync_all()?;
            return Ok(t);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let start = std::time::Instant::now();
    loop {
        let b = read_nofollow(&p)?;
        if b.len() == TOKEN_LEN {
            let mut t = [0u8; TOKEN_LEN];
            t.copy_from_slice(&b);
            return Ok(t);
        }
        if b.len() > TOKEN_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} is longer than {TOKEN_LEN} bytes", p.display()),
            ));
        }
        if start.elapsed() >= std::time::Duration::from_secs(1) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} holds fewer than {TOKEN_LEN} bytes", p.display()),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The session's side: compare a presented token with the file, in constant time
/// (DASH-SEC-004).
// @spec DASH-SEC-004
pub fn verify(state_dir: &Path, presented: &[u8]) -> TokenCheck {
    let b = match read_nofollow(&path(state_dir)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return TokenCheck::Missing,
        Err(_) => return TokenCheck::BadLength,
    };
    if b.len() != TOKEN_LEN {
        return TokenCheck::BadLength;
    }
    if presented.len() != TOKEN_LEN {
        return TokenCheck::Mismatch;
    }
    // Constant time: every byte is compared whatever the earlier ones were.
    let mut diff = 0u8;
    for (a, c) in b.iter().zip(presented) {
        diff |= a ^ c;
    }
    if std::hint::black_box(diff) == 0 {
        TokenCheck::Ok
    } else {
        TokenCheck::Mismatch
    }
}
