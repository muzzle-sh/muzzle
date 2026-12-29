//! The entries of `/private/tmp` at session start (MAC-FS-008): sealed in the profile, while
//! the agent may create and use new ones.

use std::path::{Path, PathBuf};

pub use crate::profile::MAX_ENTRIES;

/// The top-level entries of `/private/tmp`, or `None` when they can't be listed or there are
/// more than [`MAX_ENTRIES`].
// @spec MAC-FS-008
pub fn existing() -> Option<Vec<PathBuf>> {
    entries(Path::new("/private/tmp"))
}

/// The top-level entries of `dir` (the Darwin per-user temp dir, MAC-FS-009), or `None` when
/// they can't be listed or there are more than [`MAX_ENTRIES`].
// @spec MAC-FS-009
pub fn existing_in(dir: &Path) -> Option<Vec<PathBuf>> {
    entries(dir)
}

fn entries(dir: &Path) -> Option<Vec<PathBuf>> {
    let mut names = vec![];
    for e in std::fs::read_dir(dir).ok()? {
        names.push(e.ok()?.file_name());
        if names.len() > MAX_ENTRIES {
            return None;
        }
    }
    // Sort the names as bytes: sorting the joined paths compares them component by component,
    // which cost ~3.5 ms for 4096 entries (MAC-PERF-002). Same order for one-component names.
    names.sort_unstable();
    Some(names.into_iter().map(|n| dir.join(n)).collect())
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
