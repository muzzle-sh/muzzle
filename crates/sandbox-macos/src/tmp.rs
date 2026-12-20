//! The entries of `/private/tmp` at session start (MAC-FS-008): sealed in the profile, while
//! the agent may create and use new ones.

use std::path::{Path, PathBuf};

/// More entries than this and `/tmp` stays sealed: the profile would grow without bound.
pub const MAX_ENTRIES: usize = 4096;

/// The top-level entries of `/private/tmp`, or `None` when they can't be listed or there are
/// more than [`MAX_ENTRIES`].
// @spec MAC-FS-008
pub fn existing() -> Option<Vec<PathBuf>> {
    entries(Path::new("/private/tmp"))
}

fn entries(dir: &Path) -> Option<Vec<PathBuf>> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).ok()? {
        out.push(dir.join(e.ok()?.file_name()));
        if out.len() > MAX_ENTRIES {
            return None;
        }
    }
    out.sort();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_names_and_gives_up_past_the_cap() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), "").unwrap();
        std::fs::create_dir(d.path().join("b")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", d.path().join("c")).unwrap();
        assert_eq!(
            entries(d.path()).unwrap(),
            ["a", "b", "c"].map(|n| d.path().join(n))
        );
        for i in 0..=MAX_ENTRIES {
            std::fs::write(d.path().join(format!("f{i}")), "").unwrap();
        }
        assert_eq!(entries(d.path()), None);
        assert_eq!(entries(&d.path().join("missing")), None);
    }
}
