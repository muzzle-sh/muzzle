//! Session names and descriptions (DASH-NAME).

use std::path::Path;

pub const NAME_MAX: usize = 40;
pub const DESC_MAX: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    Empty,
    TooLong { max: usize, len: usize },
}

fn escape(s: &str) -> String {
    crate::gate::ui::sanitize(s, usize::MAX)
}

/// The default name: the project directory's basename, with `·<sigil>` when a live session
/// already uses it (DASH-NAME-001).
// @spec DASH-NAME-001
pub fn default_name(project: &Path, live: &[String], sigil: &str) -> String {
    let base = project
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| project.to_string_lossy().into_owned());
    let name = escape(&base);
    if live.contains(&name) {
        format!("{name}·{sigil}")
    } else {
        name
    }
}

fn check(s: &str, min: usize, max: usize) -> Result<String, NameError> {
    if s.is_empty() && min > 0 {
        return Err(NameError::Empty);
    }
    let e = escape(s);
    let len = e.chars().count();
    if len > max {
        return Err(NameError::TooLong { max, len });
    }
    Ok(e)
}

/// A name, sanitized, 1–40 characters after escaping (DASH-NAME-002, -003).
// @spec DASH-NAME-002, DASH-NAME-003
pub fn check_name(s: &str) -> Result<String, NameError> {
    check(s, 1, NAME_MAX)
}

/// A description, sanitized, 0–120 characters after escaping (DASH-NAME-002, -003).
pub fn check_desc(s: &str) -> Result<String, NameError> {
    check(s, 0, DESC_MAX)
}
