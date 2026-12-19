//! `muzzle version` (CLI-CMD-005).

/// Version, target triple, git commit and whether this is a signed release build.
// @spec CLI-CMD-005
pub fn text() -> String {
    let signed = if option_env!("RELEASE_SIGNED") == Some("1") {
        "yes"
    } else {
        "no"
    };
    format!(
        "muzzle {} ({})\ncommit {}\nsigned release: {signed}",
        env!("CARGO_PKG_VERSION"),
        env!("BUILD_TARGET"),
        env!("BUILD_GIT_COMMIT"),
    )
}
