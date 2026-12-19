//! Project root discovery (POL-ROOT).

use std::fs;
use std::path::{Path, PathBuf};

use super::PolicyError;
use super::paths::is_within;

fn err(spec: &'static str, message: String) -> PolicyError {
    PolicyError {
        spec,
        file: None,
        line: None,
        col: None,
        message,
    }
}

/// Walk up from `cwd` to the first directory containing `muzzle.toml` or `.git`, stopping before
/// `home` and at `/` (POL-ROOT-001 to POL-ROOT-003).
// @spec POL-ROOT-001, POL-ROOT-002, POL-ROOT-003, POL-LEG-004
pub fn discover_project_root(cwd: &Path, home: &Path) -> Result<PathBuf, PolicyError> {
    let cwd = fs::canonicalize(cwd).map_err(|e| {
        err(
            "POL-ROOT-001",
            format!("cannot resolve {}: {e}", cwd.display()),
        )
    })?;
    let home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut root = cwd.clone();
    let mut d = cwd.as_path();
    loop {
        if d == home {
            break;
        }
        let marked = |n: &str| fs::symlink_metadata(d.join(n)).is_ok();
        // `airlock.toml`: the old name, so POL-LEG-002 can name it (POL-LEG-004).
        if marked("muzzle.toml") || marked("airlock.toml") || marked(".git") {
            root = d.to_path_buf();
            break;
        }
        match d.parent() {
            Some(p) => d = p,
            None => break,
        }
    }
    if root.parent().is_none() || is_within(&home, &root, false) {
        return Err(err(
            "POL-ROOT-003",
            format!(
                "project root {} is the home directory, `/`, or an ancestor of home; run muzzle inside a project",
                root.display()
            ),
        ));
    }
    Ok(root)
}
