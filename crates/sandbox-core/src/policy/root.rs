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

/// What a project's `.git` entry is (POL-ROOT-004/005/007, POL-TRUST-012, GATE-GRD-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitLink {
    /// No `.git`, or one that is neither a directory nor a regular file.
    None,
    /// `.git` is a directory (canonical).
    Dir(PathBuf),
    /// A verified linked worktree: the canonical common dir and this checkout's admin dir.
    Worktree { common: PathBuf, admin: PathBuf },
    /// `.git` names a gitdir under a `worktrees` directory, but git's link back is missing or
    /// names another place (POL-ROOT-005).
    Broken { admin: PathBuf },
    /// A `.git` file naming a gitdir outside any `worktrees` directory (a submodule), or
    /// unreadable or malformed.
    Other(Option<PathBuf>),
}

/// Lexical normalization (no symlinks followed).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            o => out.push(o),
        }
    }
    out
}

/// A small text file's first line, without its line ending; `None` when missing, larger than
/// 4 KiB or empty.
fn first_line(path: &Path) -> Option<String> {
    let md = fs::symlink_metadata(path).ok()?;
    if !md.is_file() || md.len() > 4096 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let l = text
        .lines()
        .next()?
        .trim_end_matches(['\r', '\n'])
        .to_string();
    (!l.is_empty()).then_some(l)
}

/// Classify `{project}/.git`. A relative path in either file resolves against the directory
/// holding that file; paths are compared canonical. git's `commondir` file is never read.
// @spec POL-ROOT-004, POL-ROOT-005, POL-ROOT-007, POL-TRUST-012
pub fn git_link(project_root: &Path) -> GitLink {
    let Ok(root) = fs::canonicalize(project_root) else {
        return GitLink::None;
    };
    let dotgit = root.join(".git");
    let Ok(md) = fs::symlink_metadata(&dotgit) else {
        return GitLink::None;
    };
    if md.is_dir() {
        return GitLink::Dir(dotgit);
    }
    if !md.is_file() {
        return GitLink::None;
    }
    let Some(line) = first_line(&dotgit) else {
        return GitLink::Other(None);
    };
    let Some(target) = line.strip_prefix("gitdir:").map(str::trim) else {
        return GitLink::Other(None);
    };
    if target.is_empty() {
        return GitLink::Other(None);
    }
    let claimed = normalize(&root.join(target));
    let in_worktrees =
        |p: &Path| p.parent().and_then(Path::file_name) == Some("worktrees".as_ref());
    if !in_worktrees(&claimed) {
        return GitLink::Other(Some(claimed));
    }
    let broken = |admin: PathBuf| GitLink::Broken { admin };
    let Ok(admin) = fs::canonicalize(&claimed) else {
        return broken(claimed);
    };
    if !in_worktrees(&admin) || !admin.is_dir() {
        return broken(admin);
    }
    let Some(common) = admin.parent().and_then(Path::parent).map(Path::to_path_buf) else {
        return broken(admin);
    };
    let Some(back) = first_line(&admin.join("gitdir")) else {
        return broken(admin);
    };
    match fs::canonicalize(admin.join(back.trim())) {
        Ok(b) if b == dotgit => GitLink::Worktree { common, admin },
        _ => broken(admin),
    }
}
