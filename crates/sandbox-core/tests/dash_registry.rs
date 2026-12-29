//! DASH-REG-001..006, DASH-SEC-002..005 (pure and file parts): the run dir, a session's
//! entries, stale cleanup, the token file, and the peer check.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sandbox_core::dash::peer::{self, Peer, PeerRefusal};
use sandbox_core::dash::proto::Facts;
use sandbox_core::dash::registry::*;
use sandbox_core::dash::token::{self, TOKEN_LEN, TokenCheck};

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

fn tmp() -> (tempfile::TempDir, PathBuf) {
    // Under /tmp: short enough for the sun_path boundary tests on every platform.
    let d = tempfile::tempdir_in("/tmp").unwrap();
    let p = fs::canonicalize(d.path()).unwrap();
    (d, p)
}

const ID: &str = "01MAKJ2BQRVWVTTW2DKAQWRT6G"; // 26 characters, like every session ULID

fn facts(id: &str) -> Facts {
    Facts {
        session: id.into(),
        sigil: "K7QF".into(),
        name: "rustcli".into(),
        desc: "builds tmstat".into(),
        project: "/Users/dev/repo".into(),
        agent: "claude".into(),
        argc: 3,
        pid: 4121,
        start_ns: 1_766_000_000_000_000_000,
        interactive: true,
        detached: false,
    }
}

/// A state dir under `base` whose `run/<ID>.sock` path is exactly `len` bytes.
fn state_with_sock_len(base: &Path, len: usize) -> PathBuf {
    let suffix = format!("/run/{ID}.sock").len();
    let fixed = base.as_os_str().len() + 1; // base + '/'
    assert!(len > fixed + suffix, "base too long for the test");
    let state = base.join("s".repeat(len - fixed - suffix));
    assert_eq!(
        state
            .join("run")
            .join(format!("{ID}.sock"))
            .as_os_str()
            .len(),
        len
    );
    state
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn flock_free(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let f = fs::OpenOptions::new().read(true).open(path).unwrap();
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Hold `<dir>/<id>.lock` as a live session would, from this process.
fn hold_lock(dir: &Path, id: &str) -> fs::File {
    use std::os::fd::AsRawFd;
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(format!("{id}.lock")))
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    f
}

fn fake_entries(dir: &Path, id: &str) {
    fs::write(dir.join(format!("{id}.sock")), b"").unwrap();
    fs::write(dir.join(format!("{id}.json")), b"{}").unwrap();
    fs::write(dir.join(format!("{id}.lock")), b"").unwrap();
}

// ---------------------------------------------------------------------------------------------
// DASH-REG-002: choosing the run dir

// @spec DASH-REG-002
#[test]
fn reg_002_uses_state_run_when_the_path_fits() {
    let (_d, base) = tmp();
    let state = base.join("state");
    let plat = Platform::Macos {
        darwin_temp: Some(base.join("T")),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Ok(state.join("run"))
    );
}

#[test]
fn reg_002_macos_103_bytes_fits_104_does_not() {
    let (_d, base) = tmp();
    let plat = Platform::Macos { darwin_temp: None };
    let fits = state_with_sock_len(&base, 103);
    assert_eq!(
        choose_run_dir(&fits, ID, &plat, uid()),
        Ok(fits.join("run"))
    );
    let over = state_with_sock_len(&base, 104);
    assert_eq!(
        choose_run_dir(&over, ID, &plat, uid()),
        Err(NoRunDir::TooLong)
    );
}

#[test]
fn reg_002_linux_107_bytes_fits_108_does_not() {
    let (_d, base) = tmp();
    let plat = Platform::Linux { xdg_runtime: None };
    let fits = state_with_sock_len(&base, 107);
    assert_eq!(
        choose_run_dir(&fits, ID, &plat, uid()),
        Ok(fits.join("run"))
    );
    let over = state_with_sock_len(&base, 108);
    assert_eq!(
        choose_run_dir(&over, ID, &plat, uid()),
        Err(NoRunDir::TooLong)
    );
}

#[test]
fn reg_002_macos_falls_back_to_the_darwin_temp_dir() {
    let (_d, base) = tmp();
    let t = base.join("T");
    fs::create_dir(&t).unwrap();
    let state = state_with_sock_len(&base, 150);
    let plat = Platform::Macos {
        darwin_temp: Some(t.clone()),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Ok(t.join("muzzle-run"))
    );
}

#[test]
fn reg_002_linux_falls_back_to_xdg_runtime_when_it_is_the_users_and_0700() {
    let (_d, base) = tmp();
    let x = base.join("xdg");
    fs::create_dir(&x).unwrap();
    fs::set_permissions(&x, fs::Permissions::from_mode(0o700)).unwrap();
    let state = state_with_sock_len(&base, 150);
    let plat = Platform::Linux {
        xdg_runtime: Some(x.clone()),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Ok(x.join("muzzle"))
    );
}

#[test]
fn reg_002_refuses_an_xdg_runtime_dir_that_is_not_0700() {
    let (_d, base) = tmp();
    let x = base.join("xdg");
    fs::create_dir(&x).unwrap();
    for mode in [0o755, 0o750, 0o701, 0o777] {
        fs::set_permissions(&x, fs::Permissions::from_mode(mode)).unwrap();
        let state = state_with_sock_len(&base, 150);
        let plat = Platform::Linux {
            xdg_runtime: Some(x.clone()),
        };
        assert_eq!(
            choose_run_dir(&state, ID, &plat, uid()),
            Err(NoRunDir::BadRuntimeDir(x.clone())),
            "mode {mode:o}"
        );
    }
}

#[test]
fn reg_002_refuses_an_xdg_runtime_dir_owned_by_someone_else() {
    let (_d, base) = tmp();
    let x = base.join("xdg");
    fs::create_dir(&x).unwrap();
    fs::set_permissions(&x, fs::Permissions::from_mode(0o700)).unwrap();
    let state = state_with_sock_len(&base, 150);
    let plat = Platform::Linux {
        xdg_runtime: Some(x.clone()),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid() + 1),
        Err(NoRunDir::BadRuntimeDir(x))
    );
}

#[test]
fn reg_002_refuses_a_missing_or_symlinked_xdg_runtime_dir() {
    let (_d, base) = tmp();
    let state = state_with_sock_len(&base, 150);
    let missing = base.join("nope");
    let plat = Platform::Linux {
        xdg_runtime: Some(missing.clone()),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Err(NoRunDir::BadRuntimeDir(missing))
    );
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    let link = base.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let plat = Platform::Linux {
        xdg_runtime: Some(link.clone()),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Err(NoRunDir::BadRuntimeDir(link))
    );
}

#[test]
fn reg_002_no_fallback_is_too_long() {
    let (_d, base) = tmp();
    let state = state_with_sock_len(&base, 150);
    for plat in [
        Platform::Macos { darwin_temp: None },
        Platform::Linux { xdg_runtime: None },
    ] {
        assert_eq!(
            choose_run_dir(&state, ID, &plat, uid()),
            Err(NoRunDir::TooLong)
        );
    }
}

#[test]
fn reg_002_a_fallback_that_is_itself_too_long_is_too_long() {
    let (_d, base) = tmp();
    let state = state_with_sock_len(&base, 150);
    let t = base.join("t".repeat(90));
    fs::create_dir(&t).unwrap();
    let plat = Platform::Macos {
        darwin_temp: Some(t),
    };
    assert_eq!(
        choose_run_dir(&state, ID, &plat, uid()),
        Err(NoRunDir::TooLong)
    );
}

#[test]
fn reg_002_choosing_creates_nothing() {
    let (_d, base) = tmp();
    let state = base.join("state");
    let _ = choose_run_dir(&state, ID, &Platform::Macos { darwin_temp: None }, uid());
    assert!(!state.exists());
}

#[test]
fn reg_002_sun_path_sizes() {
    assert_eq!(Platform::Macos { darwin_temp: None }.sun_path_max(), 104);
    assert_eq!(Platform::Linux { xdg_runtime: None }.sun_path_max(), 108);
}

#[test]
fn reg_002_the_dash_reads_run_dir_or_defaults_to_state_run() {
    let (_d, base) = tmp();
    assert_eq!(run_dir_for_dash(&base), base.join("run"));
    fs::write(base.join("run-dir"), "/x/muzzle-run\n").unwrap();
    assert_eq!(run_dir_for_dash(&base), PathBuf::from("/x/muzzle-run"));
}

// ---------------------------------------------------------------------------------------------
// DASH-REG-001 / -004: registering

// @spec DASH-REG-001
#[test]
fn reg_001_creates_the_run_dir_0700_and_three_entries() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    assert_eq!(
        fs::metadata(&run).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        names_in(&run),
        vec![
            format!("{ID}.json"),
            format!("{ID}.lock"),
            format!("{ID}.sock")
        ]
    );
    assert_eq!(reg.sock_path(), run.join(format!("{ID}.sock")));
}

#[test]
fn reg_001_the_socket_is_a_socket_with_mode_0600() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    let m = fs::symlink_metadata(reg.sock_path()).unwrap();
    assert!(m.file_type().is_socket());
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
}

#[test]
fn reg_001_the_socket_accepts_connections() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, l) = register(&base, &run, &facts(ID)).unwrap();
    let _c = std::os::unix::net::UnixStream::connect(reg.sock_path()).unwrap();
    let (_s, _) = l.accept().unwrap();
}

#[test]
fn reg_001_the_lock_is_held_while_registered() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    assert!(!flock_free(&reg.lock_path()));
    assert!(is_live(&run, ID));
}

#[test]
fn reg_001_the_lock_is_close_on_exec() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, l) = register(&base, &run, &facts(ID)).unwrap();
    let lock = reg.lock_path();
    // A child started while registered (as the agent is) must not inherit the lock: once the
    // session lets go, the lock is free even though the child still runs.
    // Wait until the child runs its own code: its exec (which closes close-on-exec fds) is then
    // done. Sampling right after spawn() raced the kernel's release on slow CI VMs.
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "echo up; exec sleep 5"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut up = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take().unwrap()),
        &mut up,
    )
    .unwrap();
    assert_eq!(up, "up\n");
    drop(l);
    drop(reg);
    let free = flock_free(&lock);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(free, "a child inherited the session lock");
}

#[test]
fn reg_001_keeps_an_existing_0700_run_dir_and_others_entries() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(run.join("dash.token"), [7u8; 32]).unwrap();
    let (_r, _l) = register(&base, &run, &facts(ID)).unwrap();
    assert_eq!(fs::read(run.join("dash.token")).unwrap(), vec![7u8; 32]);
}

#[test]
fn reg_001_two_sessions_register_side_by_side() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let other = "01MAKJ3T03YGTHHDFZ8P48H0NB";
    let (_a, _la) = register(&base, &run, &facts(ID)).unwrap();
    let (_b, _lb) = register(&base, &run, &facts(other)).unwrap();
    assert_eq!(listed(&run), vec![ID.to_string(), other.to_string()]);
    assert!(is_live(&run, ID) && is_live(&run, other));
}

#[test]
fn reg_001_refuses_to_register_an_id_whose_lock_is_held() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (_a, _la) = register(&base, &run, &facts(ID)).unwrap();
    assert!(register(&base, &run, &facts(ID)).is_err());
    // The first registration is untouched.
    assert!(is_live(&run, ID));
}

#[test]
fn reg_001_records_a_fallback_run_dir_in_state_run_dir() {
    let (_d, base) = tmp();
    let state = base.join("state");
    fs::create_dir(&state).unwrap();
    let fb = base.join("T/muzzle-run");
    let (_r, _l) = register(&state, &fb, &facts(ID)).unwrap();
    assert_eq!(
        fs::read_to_string(state.join("run-dir"))
            .unwrap()
            .trim_end(),
        fb.to_str().unwrap()
    );
    assert_eq!(run_dir_for_dash(&state), fb);
}

#[test]
fn reg_001_the_default_run_dir_writes_no_run_dir_file() {
    let (_d, base) = tmp();
    let (_r, _l) = register(&base, &base.join("run"), &facts(ID)).unwrap();
    assert!(!base.join("run-dir").exists());
}

#[test]
fn reg_001_a_stale_socket_file_with_a_free_lock_is_replaced() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
    fake_entries(&run, ID);
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    assert!(
        fs::symlink_metadata(reg.sock_path())
            .unwrap()
            .file_type()
            .is_socket()
    );
}

// @spec DASH-REG-004
#[test]
fn reg_004_the_json_holds_exactly_the_facts() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(reg.json_path()).unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "session": ID, "sigil": "K7QF", "name": "rustcli", "desc": "builds tmstat",
            "project": "/Users/dev/repo", "agent": "claude", "argc": 3, "pid": 4121,
            "start_ns": 1_766_000_000_000_000_000u64, "interactive": true, "detached": false
        })
    );
}

#[test]
fn reg_004_facts_json_round_trips() {
    let f = facts(ID);
    assert_eq!(parse_facts(&facts_json(&f)), Some(f));
    assert_eq!(parse_facts("not json"), None);
    assert_eq!(parse_facts("{}"), None);
}

#[test]
fn reg_004_never_holds_arguments() {
    // The facts type has no arguments to leak; the JSON has exactly the eleven keys above, so no
    // `argv`/`args` field can appear. A secret-looking name still only shows its basename.
    let mut f = facts(ID);
    f.agent = "claude".into();
    let text = facts_json(&f);
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "agent",
            "argc",
            "desc",
            "detached",
            "interactive",
            "name",
            "pid",
            "project",
            "session",
            "sigil",
            "start_ns"
        ]
    );
}

#[test]
fn reg_004_rewrite_replaces_the_json_atomically_and_leaves_no_temp_file() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, _l) = register(&base, &run, &facts(ID)).unwrap();
    let ino = fs::metadata(reg.json_path()).unwrap().ino();
    let mut f = facts(ID);
    f.name = "renamed".into();
    reg.rewrite(&f).unwrap();
    assert_eq!(
        parse_facts(&fs::read_to_string(reg.json_path()).unwrap()),
        Some(f)
    );
    assert_ne!(
        fs::metadata(reg.json_path()).unwrap().ino(),
        ino,
        "renamed into place"
    );
    assert_eq!(names_in(&run).len(), 3);
}

// ---------------------------------------------------------------------------------------------
// DASH-REG-005 / -006: removal and stale entries

// @spec DASH-REG-005
#[test]
fn reg_005_remove_deletes_the_entries_and_releases_the_lock() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (reg, l) = register(&base, &run, &facts(ID)).unwrap();
    drop(l);
    reg.remove();
    assert_eq!(names_in(&run), Vec::<String>::new());
    assert!(!is_live(&run, ID));
}

#[test]
fn reg_005_remove_leaves_other_sessions_alone() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let other = "01MAKJ3T03YGTHHDFZ8P48H0NB";
    let (a, _la) = register(&base, &run, &facts(ID)).unwrap();
    let (_b, _lb) = register(&base, &run, &facts(other)).unwrap();
    a.remove();
    assert_eq!(listed(&run), vec![other.to_string()]);
    assert!(is_live(&run, other));
}

// @spec DASH-REG-006
#[test]
fn reg_006_sweeps_entries_whose_lock_is_free() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fake_entries(&run, "B");
    fake_entries(&run, "A");
    assert_eq!(sweep_stale(&run), vec!["A".to_string(), "B".to_string()]);
    assert_eq!(names_in(&run), Vec::<String>::new());
}

#[test]
fn reg_006_keeps_live_sessions_even_with_a_dead_socket() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fake_entries(&run, "LIVE"); // the .sock is a regular file: connecting fails
    let _held = hold_lock(&run, "LIVE");
    fake_entries(&run, "DEAD");
    assert_eq!(sweep_stale(&run), vec!["DEAD".to_string()]);
    assert_eq!(names_in(&run), vec!["LIVE.json", "LIVE.lock", "LIVE.sock"]);
}

#[test]
fn reg_006_a_socket_with_no_lock_file_is_stale() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("X.sock"), b"").unwrap();
    fs::write(run.join("X.json"), b"{}").unwrap();
    assert_eq!(sweep_stale(&run), vec!["X".to_string()]);
    assert_eq!(names_in(&run), Vec::<String>::new());
}

#[test]
fn reg_006_leaves_the_token_and_unrelated_files() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("dash.token"), [1u8; 32]).unwrap();
    fs::write(run.join("notes.txt"), b"x").unwrap();
    fake_entries(&run, "S");
    assert_eq!(sweep_stale(&run), vec!["S".to_string()]);
    assert_eq!(names_in(&run), vec!["dash.token", "notes.txt"]);
}

#[test]
fn reg_006_sweeping_twice_removes_nothing_more() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fake_entries(&run, "S");
    assert_eq!(sweep_stale(&run).len(), 1);
    assert_eq!(sweep_stale(&run), Vec::<String>::new());
}

#[test]
fn reg_006_a_missing_run_dir_sweeps_nothing() {
    let (_d, base) = tmp();
    assert_eq!(sweep_stale(&base.join("nope")), Vec::<String>::new());
    assert_eq!(listed(&base.join("nope")), Vec::<String>::new());
}

#[test]
fn reg_006_does_not_follow_a_symlinked_entry() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    let victim = base.join("victim");
    fs::write(&victim, b"keep").unwrap();
    std::os::unix::fs::symlink(&victim, run.join("S.json")).unwrap();
    fs::write(run.join("S.sock"), b"").unwrap();
    assert_eq!(sweep_stale(&run), vec!["S".to_string()]);
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
}

#[test]
fn listed_names_only_sessions_with_a_socket() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("B.sock"), b"").unwrap();
    fs::write(run.join("A.sock"), b"").unwrap();
    fs::write(run.join("C.json"), b"{}").unwrap();
    fs::write(run.join("dash.token"), [0u8; 32]).unwrap();
    assert_eq!(listed(&run), vec!["A".to_string(), "B".to_string()]);
}

// ---------------------------------------------------------------------------------------------
// DASH-SEC-004 / -005: the token file

// @spec DASH-SEC-005
#[test]
fn sec_005_creates_a_32_byte_0600_token_and_its_run_dir() {
    let (_d, base) = tmp();
    let t = token::create_or_read(&base).unwrap();
    let p = token::path(&base);
    assert_eq!(p, base.join("run/dash.token"));
    assert_eq!(fs::read(&p).unwrap(), t.to_vec());
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(base.join("run")).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(TOKEN_LEN, 32);
}

#[test]
fn sec_005_reads_an_existing_token_without_rewriting_it() {
    let (_d, base) = tmp();
    let first = token::create_or_read(&base).unwrap();
    let ino = fs::metadata(token::path(&base)).unwrap().ino();
    let mtime = fs::metadata(token::path(&base)).unwrap().mtime_nsec();
    let second = token::create_or_read(&base).unwrap();
    assert_eq!(first, second);
    assert_eq!(fs::metadata(token::path(&base)).unwrap().ino(), ino);
    assert_eq!(
        fs::metadata(token::path(&base)).unwrap().mtime_nsec(),
        mtime
    );
}

#[test]
fn sec_005_a_deleted_token_is_replaced_by_a_new_random_one() {
    let (_d, base) = tmp();
    let a = token::create_or_read(&base).unwrap();
    fs::remove_file(token::path(&base)).unwrap();
    let b = token::create_or_read(&base).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
    assert_ne!(b, [0u8; 32]);
}

#[test]
fn sec_005_a_token_that_becomes_complete_is_read_after_waiting() {
    let (_d, base) = tmp();
    fs::create_dir_all(base.join("run")).unwrap();
    let p = token::path(&base);
    fs::write(&p, [9u8; 10]).unwrap();
    let p2 = p.clone();
    let w = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        fs::write(&p2, [9u8; 32]).unwrap();
    });
    let t0 = Instant::now();
    let t = token::create_or_read(&base).unwrap();
    w.join().unwrap();
    assert_eq!(t, [9u8; 32]);
    assert!(t0.elapsed() < Duration::from_millis(1_000));
}

#[test]
fn sec_005_a_token_that_stays_short_fails_after_one_second() {
    let (_d, base) = tmp();
    fs::create_dir_all(base.join("run")).unwrap();
    fs::write(token::path(&base), [9u8; 10]).unwrap();
    let t0 = Instant::now();
    assert!(token::create_or_read(&base).is_err());
    let e = t0.elapsed();
    assert!(
        e >= Duration::from_millis(1_000) && e < Duration::from_millis(2_000),
        "{e:?}"
    );
    assert_eq!(
        fs::read(token::path(&base)).unwrap(),
        vec![9u8; 10],
        "never rewritten"
    );
}

#[test]
fn sec_005_concurrent_dashes_agree_on_one_token() {
    let (_d, base) = tmp();
    let hs: Vec<_> = (0..16)
        .map(|_| {
            let b = base.clone();
            std::thread::spawn(move || token::create_or_read(&b).unwrap())
        })
        .collect();
    let toks: Vec<[u8; 32]> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(toks.len(), 16);
    assert!(toks.iter().all(|t| *t == toks[0]));
    assert_eq!(fs::read(token::path(&base)).unwrap(), toks[0].to_vec());
}

#[test]
fn sec_005_refuses_a_symlink_at_the_token_path() {
    let (_d, base) = tmp();
    fs::create_dir_all(base.join("run")).unwrap();
    let victim = base.join("victim");
    fs::write(&victim, b"not a token").unwrap();
    std::os::unix::fs::symlink(&victim, token::path(&base)).unwrap();
    assert!(token::create_or_read(&base).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"not a token");
}

// @spec DASH-SEC-004
#[test]
fn sec_004_verify_accepts_the_exact_token() {
    let (_d, base) = tmp();
    let t = token::create_or_read(&base).unwrap();
    assert_eq!(token::verify(&base, &t), TokenCheck::Ok);
}

#[test]
fn sec_004_verify_refuses_any_single_bit_flip() {
    let (_d, base) = tmp();
    let t = token::create_or_read(&base).unwrap();
    let mut flips = 0;
    for i in 0..32 {
        for bit in 0..8 {
            let mut x = t;
            x[i] ^= 1 << bit;
            assert_eq!(
                token::verify(&base, &x),
                TokenCheck::Mismatch,
                "byte {i} bit {bit}"
            );
            flips += 1;
        }
    }
    assert_eq!(flips, 256);
}

#[test]
fn sec_004_verify_refuses_wrong_lengths_as_mismatch() {
    let (_d, base) = tmp();
    let t = token::create_or_read(&base).unwrap();
    assert_eq!(token::verify(&base, &t[..31]), TokenCheck::Mismatch);
    let mut long = t.to_vec();
    long.push(0);
    assert_eq!(token::verify(&base, &long), TokenCheck::Mismatch);
    assert_eq!(token::verify(&base, &[]), TokenCheck::Mismatch);
}

#[test]
fn sec_004_verify_reports_a_missing_or_malformed_file() {
    let (_d, base) = tmp();
    assert_eq!(token::verify(&base, &[0u8; 32]), TokenCheck::Missing);
    fs::create_dir_all(base.join("run")).unwrap();
    fs::write(token::path(&base), [0u8; 31]).unwrap();
    assert_eq!(token::verify(&base, &[0u8; 31]), TokenCheck::BadLength);
    fs::write(token::path(&base), [0u8; 33]).unwrap();
    assert_eq!(token::verify(&base, &[0u8; 33]), TokenCheck::BadLength);
}

// ---------------------------------------------------------------------------------------------
// DASH-SEC-002 / -003: the peer check

// @spec DASH-SEC-002
#[test]
fn sec_002_same_uid_unsandboxed_is_accepted() {
    let p = Peer {
        uid: 501,
        pid: 10,
        sandboxed: Some(false),
    };
    assert_eq!(peer::check(&p, 501), Ok(()));
}

#[test]
fn sec_002_another_uid_is_refused_even_unsandboxed() {
    let p = Peer {
        uid: 502,
        pid: 10,
        sandboxed: Some(false),
    };
    assert_eq!(peer::check(&p, 501), Err(PeerRefusal::Uid));
    let root = Peer {
        uid: 0,
        pid: 1,
        sandboxed: Some(false),
    };
    assert_eq!(peer::check(&root, 501), Err(PeerRefusal::Uid));
}

#[test]
fn sec_002_the_uid_is_checked_before_the_sandbox() {
    let p = Peer {
        uid: 502,
        pid: 10,
        sandboxed: Some(true),
    };
    assert_eq!(peer::check(&p, 501), Err(PeerRefusal::Uid));
}

// @spec DASH-SEC-003
#[test]
fn sec_003_a_sandboxed_peer_is_refused() {
    let p = Peer {
        uid: 501,
        pid: 10,
        sandboxed: Some(true),
    };
    assert_eq!(peer::check(&p, 501), Err(PeerRefusal::Sandboxed));
}

#[test]
fn sec_003_an_unknown_sandbox_state_is_refused() {
    let p = Peer {
        uid: 501,
        pid: 10,
        sandboxed: None,
    };
    assert_eq!(peer::check(&p, 501), Err(PeerRefusal::Sandboxed));
}

fn status_text(seccomp: Option<&str>, nnp: Option<&str>) -> String {
    let mut s = String::from("Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t42\n");
    if let Some(n) = nnp {
        s.push_str(&format!("NoNewPrivs:\t{n}\n"));
    }
    if let Some(c) = seccomp {
        s.push_str(&format!("Seccomp:\t{c}\nSeccomp_filters:\t0\n"));
    }
    s.push_str("Cpus_allowed:\tff\n");
    s
}

#[test]
fn sec_003_linux_plain_process_is_not_sandboxed() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("0"), Some("0"))),
        Some(false)
    );
}

#[test]
fn sec_003_linux_seccomp_filter_mode_is_sandboxed() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("2"), Some("0"))),
        Some(true)
    );
}

#[test]
fn sec_003_linux_no_new_privs_is_sandboxed() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("0"), Some("1"))),
        Some(true)
    );
}

#[test]
fn sec_003_linux_muzzle_agents_show_both() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("2"), Some("1"))),
        Some(true)
    );
}

#[test]
fn sec_003_linux_strict_seccomp_is_not_the_filter_mode() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("1"), Some("0"))),
        Some(false)
    );
}

#[test]
fn sec_003_linux_one_field_is_enough_to_decide() {
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(None, Some("0"))),
        Some(false)
    );
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(Some("0"), None)),
        Some(false)
    );
    assert_eq!(
        peer::linux_status_sandboxed(&status_text(None, Some("1"))),
        Some(true)
    );
}

#[test]
fn sec_003_linux_neither_field_is_unknown() {
    assert_eq!(peer::linux_status_sandboxed(&status_text(None, None)), None);
    assert_eq!(peer::linux_status_sandboxed(""), None);
}

#[test]
fn sec_003_linux_spacing_and_lookalike_fields() {
    assert_eq!(peer::linux_status_sandboxed("Seccomp:   2\n"), Some(true));
    // `Seccomp_filters: 2` is not `Seccomp: 2`.
    assert_eq!(
        peer::linux_status_sandboxed("Seccomp:\t0\nSeccomp_filters:\t2\n"),
        Some(false)
    );
    // Garbage values are not a decision either way for that field.
    assert_eq!(peer::linux_status_sandboxed("Seccomp:\tx\n"), None);
}

// ---------------------------------------------------------------------------------------------
// DASH-REG-001 / REG-006: each entry appears complete; crash leftovers and temporary files

fn set_mtime_ago(p: &Path, secs: i64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let t = libc::timeval {
        tv_sec: (now - secs) as _,
        tv_usec: 0,
    };
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::utimes(c.as_ptr(), [t, t].as_ptr()) }, 0);
}

// @spec DASH-REG-001
#[test]
fn reg_001_registration_leaves_exactly_the_three_entries() {
    let (_d, base) = tmp();
    let run = base.join("run");
    let (_r, _l) = register(&base, &run, &facts(ID)).unwrap();
    assert_eq!(
        names_in(&run),
        vec![
            format!("{ID}.json"),
            format!("{ID}.lock"),
            format!("{ID}.sock")
        ]
    );
}

#[test]
fn reg_001_a_visible_socket_always_accepts() {
    // A watcher connects the moment `<id>.sock` appears; it must never be refused (a socket
    // seen between bind and listen would be). Probabilistic: it caught the race under load.
    let (_d, base) = tmp();
    let run = base.join("run");
    for i in 0..300 {
        let id = format!("01MAKJ2BQRVWVTTW2DKAQW{i:04}");
        let sock = run.join(format!("{id}.sock"));
        let w = std::thread::spawn(move || {
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(5) {
                if sock.exists() {
                    return std::os::unix::net::UnixStream::connect(&sock).map(|_| ());
                }
                std::hint::spin_loop();
            }
            Ok(())
        });
        let (r, _l) = register(&base, &run, &facts(&id)).unwrap();
        let got = w.join().unwrap();
        assert!(
            got.is_ok(),
            "attempt {i}: a visible socket refused: {got:?}"
        );
        r.remove();
    }
}

// @spec DASH-REG-006
#[test]
fn reg_006_facts_and_a_free_lock_without_a_socket_are_swept() {
    // A crash after the facts were written, before the socket was renamed into place.
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("C.json"), b"{}").unwrap();
    fs::write(run.join("C.lock"), b"").unwrap();
    fs::write(run.join(".C.t"), b"").unwrap();
    assert_eq!(sweep_stale(&run), vec!["C".to_string()]);
    assert_eq!(names_in(&run), Vec::<String>::new());
}

#[test]
fn reg_006_a_free_lock_alone_is_swept() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("L.lock"), b"").unwrap();
    assert_eq!(sweep_stale(&run), vec!["L".to_string()]);
    assert_eq!(names_in(&run), Vec::<String>::new());
}

#[test]
fn reg_006_a_live_sessions_entries_and_temporary_files_are_kept() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("LIVE.json"), b"{}").unwrap();
    fs::write(run.join("LIVE.lock"), b"").unwrap();
    let _held = hold_lock(&run, "LIVE");
    fs::write(run.join(".LIVE.t"), b"").unwrap();
    set_mtime_ago(&run.join(".LIVE.t"), 3600);
    assert_eq!(sweep_stale(&run), Vec::<String>::new());
    assert_eq!(names_in(&run), vec![".LIVE.t", "LIVE.json", "LIVE.lock"]);
}

#[test]
fn reg_006_an_orphan_temporary_file_goes_only_once_older_than_60s() {
    let (_d, base) = tmp();
    let run = base.join("run");
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join(".OLD.l"), b"").unwrap();
    set_mtime_ago(&run.join(".OLD.l"), 120);
    fs::write(run.join(".NEW.l"), b"").unwrap();
    set_mtime_ago(&run.join(".NEW.l"), 10);
    sweep_stale(&run);
    assert_eq!(names_in(&run), vec![".NEW.l"]);
}
