//! Removing a session's temp files when some of its directories are read-only, as Go's module
//! cache leaves them (MAC-SLOT-007, LNX-TMP-005).

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Give a directory its owner's write and search permission, so its entries can be removed.
fn writable(dir: &Path) -> io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    let mode = m.permissions().mode();
    if mode & 0o300 != 0o300 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o700))?;
    }
    Ok(())
}

/// Remove everything inside `dir`, making each directory it descends into owner-writable
/// first. Symlinks are removed, never followed, so nothing outside `dir` changes.
pub fn empty_dir(dir: &Path) -> io::Result<()> {
    writable(dir)?;
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_dir() {
            remove_tree(&p)?;
        } else {
            std::fs::remove_file(&p)?;
        }
    }
    Ok(())
}

/// Remove `dir` and everything in it, as [`empty_dir`] does. A symlink is removed itself.
pub fn remove_tree(dir: &Path) -> io::Result<()> {
    if !std::fs::symlink_metadata(dir)?.file_type().is_dir() {
        return std::fs::remove_file(dir);
    }
    empty_dir(dir)?;
    std::fs::remove_dir(dir)
}
