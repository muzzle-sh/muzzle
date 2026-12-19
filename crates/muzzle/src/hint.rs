//! The preset hint (CLI-HINT, POL-PROV-005).

use std::ffi::OsString;
use std::path::Path;

/// The preset detected from the wrapped command, if any.
// @spec CLI-HINT-001
pub fn detect(command: &[OsString]) -> Option<&'static str> {
    let first = command.first()?;
    let base = Path::new(first).file_name()?.to_str()?;
    let by_name = |n: &str| match n {
        "claude" => Some("claude-code"),
        "codex" => Some("codex"),
        "cursor-agent" => Some("cursor-agent"),
        _ => None,
    };
    if let Some(p) = by_name(base) {
        return Some(p);
    }
    let rest: &[OsString] = match base {
        "npx" | "bunx" => &command[1..],
        "pnpm" if command.get(1).is_some_and(|a| a == "dlx") => &command[2..],
        _ => return None,
    };
    let pkg = rest
        .iter()
        .filter_map(|a| a.to_str())
        .find(|a| !a.starts_with('-'))?;
    // `@scope/name@version` → `@scope/name`.
    let name = match pkg.strip_prefix('@') {
        Some(p) => format!("@{}", p.split('@').next().unwrap_or(p)),
        None => pkg.split('@').next().unwrap_or(pkg).to_string(),
    };
    match name.as_str() {
        "@anthropic-ai/claude-code" => Some("claude-code"),
        "@openai/codex" => Some("codex"),
        _ => None,
    }
}

/// The hint for this session. `project_file` is the project's `muzzle.toml` when it exists.
/// `Err` is the one-line reason for exit 125.
// @spec CLI-HINT-001, CLI-HINT-002, CLI-HINT-003
pub fn preset_hint(
    command: &[OsString],
    flag: Option<&str>,
    project_file: Option<&Path>,
) -> Result<Option<String>, String> {
    match (project_file, flag) {
        (Some(f), Some(p)) => Err(format!(
            "--preset {p} can't be used when {} exists; add \"{p}\" to its `extends` key instead",
            f.display()
        )),
        (Some(_), None) => Ok(None),
        (None, Some(p)) => Ok(Some(p.to_string())),
        (None, None) => Ok(detect(command).map(str::to_string)),
    }
}
