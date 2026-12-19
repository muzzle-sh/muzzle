//! Records the target triple and the git commit for `muzzle version` (CLI-CMD-005, CLI-CMD-007).
//! Reads `.git` files directly; runs no commands and downloads nothing (REL-DEP-003).

use std::path::Path;

#[path = "build/commit.rs"]
mod commit;

fn main() {
    println!(
        "cargo:rustc-env=BUILD_TARGET={}",
        std::env::var("TARGET").unwrap_or_default()
    );
    println!("cargo:rerun-if-env-changed=RELEASE_SIGNED");
    println!("cargo:rerun-if-env-changed=MUZZLE_BUILD_COMMIT");
    let git = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.git");
    let (from_git, watched) = commit::from_git(&git);
    for p in watched {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    let c = commit::select(std::env::var("MUZZLE_BUILD_COMMIT").ok(), from_git);
    println!("cargo:rustc-env=BUILD_GIT_COMMIT={c}");
}
