//! Nested `muzzle run` inside a real session (CLI-NEST-002 to CLI-NEST-004): the built binary,
//! the real kernel sandbox.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct World {
    _d: tempfile::TempDir,
    base: PathBuf,
    proj: PathBuf,
}

fn world() -> World {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let proj = base.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    // A file outside the project, which no session may read.
    std::fs::write(base.join("outside.txt"), "outside").unwrap();
    World { _d: d, base, proj }
}

fn muzzle(w: &World, args: &[&str]) -> Output {
    let xdg = |s: &str| w.base.join(s);
    Command::new(env!("CARGO_BIN_EXE_muzzle"))
        .args(args)
        .current_dir(&w.proj)
        .env_remove("MUZZLE_SESSION")
        .env("XDG_CONFIG_HOME", xdg("c"))
        .env("XDG_STATE_HOME", xdg("s"))
        .env("XDG_CACHE_HOME", xdg("k"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_muzzle")
}

fn outside(w: &World) -> String {
    w.base.join("outside.txt").to_string_lossy().into_owned()
}

// @spec CLI-NEST-002, CLI-NEST-004
#[test]
fn nest_002_inner_run_passes_through() {
    let w = world();
    // The inner run asks to loosen everything; it must change nothing.
    let inner = format!(
        "echo \"inner $MUZZLE_SESSION\"; cat {} && echo LEAK; exit 7",
        outside(&w)
    );
    let o = muzzle(
        &w,
        &[
            "run",
            "--non-interactive",
            "--quiet",
            "--",
            bin(),
            "run",
            "--unsafe-no-kernel-sandbox",
            "--preset",
            "rust",
            "--",
            "sh",
            "-c",
            &inner,
        ],
    );
    let (out, err) = (text(&o.stdout), text(&o.stderr));
    assert_eq!(o.status.code(), Some(7), "stdout {out}\nstderr {err}");
    assert!(
        err.contains("muzzle: already inside session ")
            && err.contains("this run's own policy and flags are ignored"),
        "{err}"
    );
    assert!(out.contains("inner "), "{out}");
    assert!(
        !out.contains("LEAK"),
        "the outer sandbox still applies: {out}"
    );
    assert!(!err.contains("UNSAFE"), "the inner flag was ignored: {err}");
}

// @spec CLI-NEST-002
#[test]
fn nest_002_exec_failure_codes() {
    let w = world();
    let o = muzzle(
        &w,
        &[
            "run",
            "--non-interactive",
            "--quiet",
            "--",
            bin(),
            "run",
            "--",
            "muzzle-no-such-command",
        ],
    );
    assert_eq!(o.status.code(), Some(127), "{}", text(&o.stderr));
}

// @spec CLI-NEST-003
#[test]
fn nest_003_stray_variable_outside_a_session() {
    let w = world();
    let o = Command::new(bin())
        .args(["run", "--non-interactive", "--", "cat", &outside(&w)])
        .current_dir(&w.proj)
        .env("MUZZLE_SESSION", "01JFXSTRAY")
        .env("XDG_CONFIG_HOME", w.base.join("c"))
        .env("XDG_STATE_HOME", w.base.join("s"))
        .env("XDG_CACHE_HOME", w.base.join("k"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(125), "{}", text(&o.stderr));
    assert!(text(&o.stderr).contains("not inside a muzzle sandbox"));
    assert!(
        !text(&o.stdout).contains("outside"),
        "never ran unsandboxed"
    );
}
