//! The supervisor's own argv and environment, seen from outside while a session runs (Linux).
#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The pid of a direct child of `parent` whose `comm` is `name`, if one exists.
fn child_named(parent: u32, name: &str) -> Option<u32> {
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // pid (comm) state ppid ...
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let comm = &stat[stat.find('(').unwrap() + 1..close];
        let ppid: u32 = stat[close + 2..]
            .split(' ')
            .nth(1)
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        if ppid == parent && comm == name {
            return Some(pid);
        }
    }
    None
}

// @spec LNX-SELF-002
#[test]
fn self_002_no_credential_in_supervisor_argv() {
    let d = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(d.path()).unwrap();
    let proj = base.join("proj");
    std::fs::create_dir_all(proj.join(".git")).unwrap();
    let mut b = [0u8; 18];
    getrandom::fill(&mut b).unwrap();
    // A catalog-bound credential (GITHUB_TOKEN) with a value that can't occur by chance.
    let secret: String = std::iter::once("ghp_".to_string())
        .chain(b.iter().map(|x| format!("{x:02x}")))
        .collect();
    let xdg = |s: &str| -> std::path::PathBuf { base.join(s) };
    let mut c = Command::new(env!("CARGO_BIN_EXE_muzzle"))
        .args(["run", "--non-interactive", "--quiet", "--", "sleep", "5"])
        .current_dir(&proj)
        .env("XDG_CONFIG_HOME", xdg("c"))
        .env("XDG_STATE_HOME", xdg("s"))
        .env("XDG_CACHE_HOME", xdg("k"))
        .env("GITHUB_TOKEN", &secret)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let sup = c.id();
    let end = Instant::now() + Duration::from_secs(10);
    let agent = loop {
        if let Some(p) = child_named(sup, "sleep") {
            break p;
        }
        assert!(Instant::now() < end, "the agent never started");
        std::thread::sleep(Duration::from_millis(20));
    };
    let cmdline = std::fs::read(format!("/proc/{sup}/cmdline")).unwrap();
    let environ = std::fs::read(format!("/proc/{sup}/environ"));
    let agent_env = std::fs::read(format!("/proc/{agent}/environ"));
    let _ = c.kill();
    let _ = c.wait();
    assert!(
        contains(&cmdline, b"sleep"),
        "read the supervisor's real argv: {:?}",
        String::from_utf8_lossy(&cmdline)
    );
    assert!(
        !contains(&cmdline, secret.as_bytes()),
        "credential in the supervisor's argv"
    );
    // The environment block too: unreadable (non-dumpable, LNX-SELF-001) or zeroed in place
    // (CRED-ENV-007).
    match environ {
        Ok(e) => assert!(
            !contains(&e, secret.as_bytes()),
            "credential in the supervisor's environ"
        ),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}"),
    }
    if let Ok(e) = agent_env {
        assert!(
            !contains(&e, secret.as_bytes()),
            "credential in the agent's environ"
        );
    }
}
