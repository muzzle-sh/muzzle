//! The git commit `muzzle version` reports (CLI-CMD-005, CLI-CMD-007). Shared by `build.rs` and
//! its test. Reads `.git` files directly; runs no commands and downloads nothing (REL-DEP-003).

use std::path::{Path, PathBuf};

/// `MUZZLE_BUILD_COMMIT` when set and non-empty (a build without `.git`, such as a Nix flake
/// build), else the commit read from `.git`, else `unknown`.
// @spec CLI-CMD-007
pub fn select(env: Option<String>, from_git: Option<String>) -> String {
    env.filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .or(from_git)
        .unwrap_or_else(|| "unknown".into())
}

/// The first 12 hex digits of `HEAD`'s commit, and the files to watch for changes.
/// In a linked worktree `.git` is a file naming the worktree's git dir, whose `commondir`
/// names the shared one that holds the refs.
pub fn from_git(git: &Path) -> (Option<String>, Vec<PathBuf>) {
    let (dir, common) = match std::fs::read_to_string(git) {
        Ok(f) => {
            let d = PathBuf::from(f.trim().strip_prefix("gitdir: ").unwrap_or(""));
            let d = if d.is_relative() {
                git.parent().unwrap_or(Path::new(".")).join(d)
            } else {
                d
            };
            let c = std::fs::read_to_string(d.join("commondir"))
                .map(|c| d.join(c.trim()))
                .unwrap_or_else(|_| d.clone());
            (d, c)
        }
        Err(_) => (git.to_path_buf(), git.to_path_buf()),
    };
    let mut watched = vec![dir.join("HEAD")];
    let commit = (|| {
        let head = std::fs::read_to_string(dir.join("HEAD")).ok()?;
        let head = head.trim();
        let Some(r) = head.strip_prefix("ref: ") else {
            return Some(head.chars().take(12).collect());
        };
        watched.push(common.join(r));
        let full = std::fs::read_to_string(common.join(r)).ok().or_else(|| {
            let packed = std::fs::read_to_string(common.join("packed-refs")).ok()?;
            packed
                .lines()
                .find(|l| l.ends_with(r))
                .map(|l| l.split(' ').next().unwrap_or("").to_string())
        })?;
        Some(full.trim().chars().take(12).collect())
    })();
    (commit, watched)
}
