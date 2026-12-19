//! A real kernel without Landlock: the fail-closed refusal and `--unsafe-no-kernel-sandbox`
//! (Linux). These run only where `MUZZLE_EXPECT_NO_LANDLOCK=1`, which CI's no-Landlock kernel
//! leg sets (REL-CI-003); elsewhere they return at once. The rest of the suite assumes Landlock,
//! and the same paths are covered with simulated detection in `lnx_filter`.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn expected() -> bool {
    std::env::var("MUZZLE_EXPECT_NO_LANDLOCK").as_deref() == Ok("1")
}

struct World {
    _d: tempfile::TempDir,
    base: PathBuf,
}

fn world() -> World {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    std::fs::create_dir_all(base.join("proj/.git")).unwrap();
    World { _d: d, base }
}

fn muzzle(w: &World, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_muzzle"))
        .args(args)
        .current_dir(w.base.join("proj"))
        .env("XDG_CONFIG_HOME", w.base.join("c"))
        .env("XDG_STATE_HOME", w.base.join("s"))
        .env("XDG_CACHE_HOME", w.base.join("k"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

// @spec LNX-DET-002
#[test]
fn det_002_refuses_without_landlock() {
    if !expected() {
        return;
    }
    let w = world();
    let o = muzzle(&w, &["run", "--non-interactive", "--", "/bin/echo", "ran"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "a session started: {err}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("ran"));
    for want in ["Landlock", "5.13", "--unsafe-no-kernel-sandbox"] {
        assert!(err.contains(want), "{want}: {err}");
    }
}

// @spec CLI-DOC-002
#[test]
fn doc_002_doctor_fails_without_landlock() {
    if !expected() {
        return;
    }
    let w = world();
    let o = muzzle(&w, &["doctor"]);
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(out.contains("Landlock"), "{out}");
}

// @spec LNX-UNSAFE-001, LNX-UNSAFE-002, CLI-OUT-005
#[test]
fn unsafe_001_002_runs_and_names_the_lost_protection() {
    if !expected() {
        return;
    }
    let w = world();
    let o = muzzle(
        &w,
        &[
            "run",
            "--non-interactive",
            "--unsafe-no-kernel-sandbox",
            "--quiet",
            "--",
            "/bin/echo",
            "ran",
        ],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("ran"));
    assert!(
        err.contains("UNSAFE") && err.contains("Landlock"),
        "the banner survives --quiet and names Landlock: {err}"
    );
}
