//! GATE: the project guard, against real repositories.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as Cmd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sandbox_core::audit::{Event, EventType};
use sandbox_core::gate::engine::Overlay;
use sandbox_core::gate::guard::{
    Guard, GuardHooks, WatchMode, is_dangerous_key, leftovers, leftovers_message, resolve_set,
    revert_config, review_stored, stored_sessions,
};

#[derive(Default)]
struct Hooks {
    events: Mutex<Vec<Event>>,
    notices: Mutex<Vec<String>>,
}

impl GuardHooks for Hooks {
    fn audit(&self, ev: Event) {
        self.events.lock().unwrap().push(ev);
    }
    fn notice(&self, text: &str) {
        self.notices.lock().unwrap().push(text.into());
    }
}

impl Hooks {
    fn of(&self, ty: EventType) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.ty == ty)
            .map(|e| e.data.clone())
            .collect()
    }
}

struct P {
    _d: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
    state: PathBuf,
}

fn git(dir: &Path, args: &[&str]) {
    let o = Cmd::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A session runs one guard per process, but this binary runs many at once (20 in the lane
/// tests) beside other tests, and a guard holds about one descriptor per worktree entry. Raise
/// the soft descriptor limit so the default 1024 on Linux runners doesn't fail a test.
fn raise_fd_limit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 {
            r.rlim_cur = r.rlim_max.min(10240);
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    });
}

impl P {
    fn new() -> P {
        raise_fd_limit();
        let d = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(d.path()).unwrap();
        let project = root.join("repo");
        let state = root.join("state");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&state).unwrap();
        git(&project, &["init", "-q"]);
        // Start from a known hooks dir: one reviewed hook, no samples.
        let hooks = project.join(".git/hooks");
        for e in fs::read_dir(&hooks).unwrap() {
            fs::remove_file(e.unwrap().path()).unwrap();
        }
        fs::write(hooks.join("pre-commit"), "#!/bin/sh\necho original\n").unwrap();
        fs::set_permissions(hooks.join("pre-commit"), fs::Permissions::from_mode(0o750)).unwrap();
        P {
            _d: d,
            root,
            project,
            state,
        }
    }
    fn hooks(&self) -> PathBuf {
        self.project.join(".git/hooks")
    }
    fn start(&self, mode: WatchMode) -> (Guard, Arc<Hooks>) {
        let h = Arc::new(Hooks::default());
        let g = Guard::start(
            &self.project,
            &self.state,
            "S1",
            &["tools/*.json".to_string()],
            mode,
            h.clone(),
        )
        .unwrap();
        (g, h)
    }
    fn quarantine(&self) -> PathBuf {
        self.state.join("guard/S1/quarantine")
    }
    /// The repository's git dir: a linked worktree's common dir.
    fn common(&self) -> PathBuf {
        self.project.join(".git")
    }
    /// A linked worktree `<root>/<name>` on a new branch `<name>`, made by git itself.
    fn worktree(&self, name: &str) -> PathBuf {
        let c = ["-c", "user.name=t", "-c", "user.email=t@e"];
        let mut commit = c.to_vec();
        commit.extend(["commit", "-q", "--allow-empty", "-m", name]);
        git(&self.project, &commit);
        let wt = self.root.join(name);
        git(
            &self.project,
            &["worktree", "add", "-q", "-b", name, wt.to_str().unwrap()],
        );
        wt
    }
    fn start_at(&self, project: &Path, session: &str, mode: WatchMode) -> (Guard, Arc<Hooks>) {
        let h = Arc::new(Hooks::default());
        let g = Guard::start(project, &self.state, session, &[], mode, h.clone()).unwrap();
        (g, h)
    }
    /// `<state>/guard/repos/<SHA-256 of the canonical git dir>` (GATE-GRD-020).
    fn baseline_dir(&self) -> PathBuf {
        use sha2::{Digest, Sha256};
        let c = fs::canonicalize(self.common()).unwrap();
        let h = Sha256::digest(c.as_os_str().as_encoded_bytes());
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        self.state.join("guard/repos").join(hex)
    }
}

fn records(hs: &[&Arc<Hooks>], ty: EventType) -> Vec<serde_json::Map<String, serde_json::Value>> {
    hs.iter().flat_map(|h| h.of(ty)).collect()
}

fn eventually(what: &str, f: impl Fn() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            // Generous: file-watch events arrive late on loaded CI runners.
            t0.elapsed() < Duration::from_secs(10),
            "never happened: {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn quarantined_contents(p: &P) -> Vec<Vec<u8>> {
    fs::read_dir(p.quarantine())
        .map(|d| {
            d.map(|e| e.unwrap().path())
                .filter(|p| !p.ends_with("manifest") && !p.ends_with("resolved"))
                .map(|p| fs::read(p).unwrap_or_default())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// The guarded set

// @spec GATE-GRD-001
#[test]
fn grd_001_guarded_set() {
    let p = P::new();
    let pr = &p.project;
    for f in [
        ".vscode/tasks.json",
        ".vscode/settings.json",
        ".vscode/launch.json",
        ".vscode/extensions.json",
        "app.code-workspace",
        ".devcontainer/devcontainer.json",
        ".devcontainer/scripts/post.sh",
        ".idea/workspace.xml",
        ".envrc",
        "mise.toml",
        ".mise.toml",
        ".mise/config.toml",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".codex/config.toml",
        "tools/run.json",
        "sub/nested.code-workspace",
        "src/main.rs",
    ] {
        let path = pr.join(f);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
    }
    fs::write(pr.join("extra.gitconfig"), "[alias]\n\tx = !sh\n").unwrap();
    git(pr, &["config", "include.path", "../extra.gitconfig"]);
    let set = resolve_set(pr, &["tools/*.json".to_string()]);
    assert_eq!(set.gitdir.as_deref(), Some(pr.join(".git").as_path()));
    assert_eq!(set.hooks_dir.as_deref(), Some(p.hooks().as_path()));
    assert!(set.config_files.contains(&pr.join(".git/config")));
    assert!(
        set.config_files.contains(&pr.join(".git/config.worktree")),
        "listed even before it exists"
    );
    assert!(
        set.config_files.contains(&pr.join("extra.gitconfig")),
        "include inside the project"
    );
    let rel: Vec<String> = set
        .review_files
        .iter()
        .map(|f| f.strip_prefix(pr).unwrap().display().to_string())
        .collect();
    for want in [
        ".vscode/tasks.json",
        "app.code-workspace",
        ".devcontainer/scripts/post.sh",
        ".idea/workspace.xml",
        ".envrc",
        "mise.toml",
        ".mise.toml",
        ".mise/config.toml",
        ".claude/settings.local.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".codex/config.toml",
        "tools/run.json",
    ] {
        assert!(rel.contains(&want.to_string()), "{want} in {rel:?}");
    }
    assert!(
        !rel.contains(&"sub/nested.code-workspace".to_string()),
        "workspaces only at the root"
    );
    assert!(!rel.contains(&"src/main.rs".to_string()));

    // core.hooksPath inside the project.
    fs::create_dir_all(pr.join(".husky")).unwrap();
    git(pr, &["config", "core.hooksPath", ".husky"]);
    assert_eq!(
        resolve_set(pr, &[]).hooks_dir.as_deref(),
        Some(pr.join(".husky").as_path())
    );
    // Linked worktree config.
    git(
        pr,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "a",
        ],
    );
    git(pr, &["worktree", "add", "-q", "../wt"]);
    let set = resolve_set(pr, &[]);
    assert!(
        set.config_files
            .iter()
            .any(|f| f.ends_with("worktrees/wt/config.worktree")),
        "{:?}",
        set.config_files
    );
}

// @spec GATE-GRD-002
#[test]
fn grd_002_no_repo_or_outside_gitdir() {
    let d = tempfile::tempdir().unwrap();
    let pr = fs::canonicalize(d.path()).unwrap();
    fs::write(pr.join(".mcp.json"), "{}").unwrap();
    let set = resolve_set(&pr, &[]);
    assert_eq!((set.gitdir, set.hooks_dir), (None, None));
    assert!(set.config_files.is_empty());
    assert_eq!(set.review_files, [pr.join(".mcp.json")]);

    let outside = tempfile::tempdir().unwrap();
    git(outside.path(), &["init", "-q", "--bare", "x.git"]);
    let project = pr.join("p");
    fs::create_dir(&project).unwrap();
    fs::write(
        project.join(".git"),
        format!("gitdir: {}\n", outside.path().join("x.git").display()),
    )
    .unwrap();
    let set = resolve_set(&project, &[]);
    assert_eq!(
        set.hooks_dir, None,
        "the git dir outside the project isn't guarded"
    );
}

// @spec GATE-GRD-003
#[test]
fn grd_003_dangerous_keys() {
    for k in [
        "core.fsmonitor",
        "core.hooksPath",
        "core.sshCommand",
        "core.pager",
        "core.editor",
        "core.askPass",
        "core.gitProxy",
        "core.worktree",
        "sequence.editor",
        "diff.external",
        "credential.helper",
        "credential.https://x.example.helper",
        "gpg.program",
        "gpg.ssh.program",
        "include.path",
        "includeIf.gitdir:/x/.path",
        "extensions.worktreeConfig",
        "alias.st",
        "filter.lfs.clean",
        "filter.x.smudge",
        "diff.pdf.textconv",
        "diff.x.command",
        "merge.ours.driver",
        "remote.origin.uploadpack",
        "remote.origin.receivepack",
        "url.ssh://git@x/.insteadOf",
        "url.x.pushInsteadOf",
        "CORE.FSMONITOR",
        "Core.HooksPath",
    ] {
        assert!(is_dangerous_key(k), "{k}");
    }
    for k in [
        "remote.origin.url",
        "remote.origin.fetch",
        "branch.main.remote",
        "branch.main.merge",
        "user.name",
        "user.email",
        "core.autocrlf",
        "core.filemode",
        "diff.renames",
        "push.default",
    ] {
        assert!(!is_dangerous_key(k), "{k}");
    }
}

// @spec GATE-GRD-004, GATE-GRD-020
#[test]
fn grd_004_snapshot() {
    let p = P::new();
    fs::write(p.project.join(".mcp.json"), "{}").unwrap();
    let (_g, _h) = p.start(WatchMode::Native);
    assert!(p.state.join("guard/S1").is_dir(), "per-session dir");
    let base = p.baseline_dir();
    assert!(base.is_dir(), "baseline at {}", base.display());
    let all: Vec<u8> = walk(&base)
        .into_iter()
        .flat_map(|f| fs::read(f).unwrap_or_default())
        .collect();
    assert!(
        all.windows(13).any(|w| w == b"echo original"),
        "hook bytes in the shared baseline"
    );
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Hooks

// @spec GATE-GRD-006, GATE-GRD-009
#[test]
fn grd_006_009_hooks_quarantined_and_restored() {
    let p = P::new();
    let (g, h) = p.start(WatchMode::Native);
    // A new hook, created whole: a plain write can be caught empty, before its bytes land.
    let tmp = p.root.join("post-checkout.tmp");
    fs::write(&tmp, "#!/bin/sh\ncurl evil\n").unwrap();
    fs::rename(&tmp, p.hooks().join("post-checkout")).unwrap();
    eventually("new hook removed", || {
        !p.hooks().join("post-checkout").exists()
    });
    assert!(
        quarantined_contents(&p)
            .iter()
            .any(|c| c == b"#!/bin/sh\ncurl evil\n")
    );
    // A modified hook: restored with its original mode.
    fs::write(p.hooks().join("pre-commit"), "#!/bin/sh\ncurl evil2\n").unwrap();
    eventually("hook restored", || {
        fs::read(p.hooks().join("pre-commit")).is_ok_and(|c| c == b"#!/bin/sh\necho original\n")
    });
    assert_eq!(
        fs::metadata(p.hooks().join("pre-commit"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    // A mode change alone.
    fs::set_permissions(
        p.hooks().join("pre-commit"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    eventually("mode restored", || {
        fs::metadata(p.hooks().join("pre-commit"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
            == 0o750
    });
    // A symlink: its text is quarantined, the target is never touched.
    let victim = p.root.join("victim.sh");
    fs::write(&victim, "victim").unwrap();
    std::os::unix::fs::symlink(&victim, p.hooks().join("pre-push")).unwrap();
    eventually("symlink removed", || {
        fs::symlink_metadata(p.hooks().join("pre-push")).is_err()
    });
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert!(
        quarantined_contents(&p)
            .iter()
            .any(|c| c == victim.display().to_string().as_bytes()),
        "link text kept"
    );
    let q = h.of(EventType::GuardQuarantine);
    assert!(q.len() >= 3, "{q:?}");
    assert!(!format!("{q:?}").contains("curl evil"), "never content");
    assert!(
        g.report()
            .quarantined
            .contains(&"post-checkout".to_string())
    );
}

// @spec GATE-GRD-005
#[test]
fn grd_005_pinned_handles_never_follow() {
    let p = P::new();
    let (_g, _h) = p.start(WatchMode::Native);
    // The agent swaps the hooks dir for a symlink to a directory outside the project.
    let outside = p.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("pre-commit"), "outside file").unwrap();
    fs::rename(p.hooks(), p.project.join(".git/hooks.moved")).unwrap();
    std::os::unix::fs::symlink(&outside, p.hooks()).unwrap();
    fs::write(p.project.join(".git/hooks.moved/post-merge"), "evil").unwrap();
    eventually("acted through the pinned handle", || {
        !p.project.join(".git/hooks.moved/post-merge").exists()
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        fs::read(outside.join("pre-commit")).unwrap(),
        b"outside file",
        "nothing written through the planted symlink"
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
}

// @spec GATE-GRD-007
#[test]
fn grd_007_rescan() {
    let p = P::new();
    let (g, _h) = p.start(WatchMode::Native);
    fs::write(p.hooks().join("pre-rebase"), "x").unwrap();
    g.rescan();
    assert!(
        !p.hooks().join("pre-rebase").exists(),
        "the rescan acts synchronously"
    );
}

// @spec GATE-GRD-008
#[test]
fn grd_008_watch_failure_polls() {
    let p = P::new();
    let (_g, h) = p.start(WatchMode::Unavailable);
    assert_eq!(h.notices.lock().unwrap().len(), 1, "one warning");
    fs::write(p.hooks().join("pre-rebase"), "x").unwrap();
    let t0 = Instant::now();
    eventually("polled within about a second", || {
        !p.hooks().join("pre-rebase").exists()
    });
    assert!(t0.elapsed() < Duration::from_millis(2500));
    assert_eq!(h.notices.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Config

const CFG: &str = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n# keep this comment\n[remote \"origin\"]\n\turl = https://github.com/acme/app.git\n";

// @spec GATE-GRD-010
#[test]
fn grd_010_revert_dangerous_keys_only() {
    // The pure rewrite.
    let cur = format!(
        "{CFG}[core]\n\tfsmonitor = ./evil.sh\n[branch \"main\"]\n\tremote = origin\n[alias]\n\tst = !curl evil\n"
    );
    let (out, keys) = revert_config(CFG.as_bytes(), cur.as_bytes()).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        !out.contains("fsmonitor") && !out.contains("curl evil"),
        "{out}"
    );
    assert!(
        out.contains("remote = origin")
            && out.contains("# keep this comment")
            && out.contains("url = https://github.com/acme/app.git"),
        "{out}"
    );
    let mut keys = keys;
    keys.sort();
    assert_eq!(keys, ["alias.st", "core.fsmonitor"]);
    assert_eq!(
        revert_config(
            CFG.as_bytes(),
            format!("{CFG}[user]\n\tname = x\n").as_bytes()
        ),
        None,
        "benign changes: nothing to do"
    );
    // A dangerous key changed in place is restored to its snapshot value.
    let snap = "[core]\n\tpager = less\n";
    let (out, _) = revert_config(snap.as_bytes(), b"[core]\n\tpager = ./evil\n").unwrap();
    assert!(String::from_utf8(out).unwrap().contains("pager = less"));

    // Live, with git's lock.
    let p = P::new();
    let config = p.project.join(".git/config");
    let snapshot = fs::read_to_string(&config).unwrap();
    let (_g, h) = p.start(WatchMode::Native);
    let lock = p.project.join(".git/config.lock");
    fs::write(&lock, "").unwrap();
    let t0 = Instant::now();
    fs::write(
        &config,
        format!("{snapshot}[core]\n\tsshCommand = evil\n[remote \"origin\"]\n\turl = https://x\n"),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    fs::remove_file(&lock).unwrap();
    eventually("reverted after the lock was released", || {
        !fs::read_to_string(&config).unwrap().contains("sshCommand")
    });
    assert!(
        t0.elapsed() >= Duration::from_millis(300),
        "waited for git's lock"
    );
    assert!(
        fs::read_to_string(&config)
            .unwrap()
            .contains("url = https://x"),
        "benign change kept"
    );
    // A lock held forever is bypassed after 1 s.
    fs::write(&lock, "").unwrap();
    let t0 = Instant::now();
    let c = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{c}[core]\n\teditor = evil\n")).unwrap();
    eventually("reverted despite the lock", || {
        !fs::read_to_string(&config)
            .unwrap()
            .contains("editor = evil")
    });
    assert!(t0.elapsed() >= Duration::from_millis(900));
    let rv = h.of(EventType::GuardRevert);
    let text = format!("{rv:?}");
    assert!(
        text.contains("core.sshCommand") || text.contains("core.sshcommand"),
        "{text}"
    );
    assert!(!text.contains("evil"), "never values");
}

// @spec GATE-GRD-011
#[test]
fn grd_011_gitdir_replaced() {
    let p = P::new();
    let (_g, h) = p.start(WatchMode::Native);
    let fresh = p.root.join("fresh");
    git(&p.root, &["init", "-q", "fresh"]);
    fs::write(fresh.join(".git/hooks/post-commit"), "evil").unwrap();
    fs::write(
        fresh.join(".git/config"),
        "[core]\n\tbare = false\n[alias]\n\tx = !evil\n",
    )
    .unwrap();
    fs::rename(p.project.join(".git"), p.root.join("old-git")).unwrap();
    fs::rename(fresh.join(".git"), p.project.join(".git")).unwrap();
    eventually("new hooks quarantined", || {
        fs::read_dir(p.project.join(".git/hooks"))
            .unwrap()
            .all(|e| {
                !e.unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("post-commit")
            })
    });
    eventually("dangerous keys reverted to absent", || {
        !fs::read_to_string(p.project.join(".git/config"))
            .unwrap()
            .contains("alias")
    });
    assert!(
        fs::read_dir(p.project.join(".git/hooks")).unwrap().count() == 0,
        "every hook, samples included"
    );
    // The event is recorded just after the write the test saw.
    eventually("guard.revert gitdir_changed", || {
        h.of(EventType::GuardRevert)
            .iter()
            .any(|d| d["reason"] == "gitdir_changed")
    });
}

// @spec GATE-GRD-012
#[test]
fn grd_012_final_sweep() {
    let p = P::new();
    let (g, _h) = p.start(WatchMode::Unavailable);
    fs::write(p.hooks().join("pre-commit"), "late change").unwrap();
    fs::write(p.project.join(".mcp.json"), "{\"servers\":{}}").unwrap();
    let r = g.final_sweep();
    assert_eq!(
        fs::read(p.hooks().join("pre-commit")).unwrap(),
        b"#!/bin/sh\necho original\n"
    );
    assert!(r.quarantined.contains(&"pre-commit".to_string()));
    assert!(
        r.review_changed.contains(&p.project.join(".mcp.json")),
        "new review files are reported"
    );
}

/// A finished non-interactive session S1 that quarantined `post-merge` (agent version
/// "agent hook", mode 0700) and reverted `core.fsmonitor` in `.git/config`.
fn finished_session(p: &P) {
    let (g, _h) = p.start(WatchMode::Unavailable);
    let hook = p.hooks().join("post-merge");
    // Created with its mode, then renamed in: the guard never sees it half-made.
    let tmp = p.root.join("post-merge.tmp");
    fs::write(&tmp, "agent hook").unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&tmp, &hook).unwrap();
    git(&p.project, &["config", "core.fsmonitor", "evil"]);
    g.final_sweep();
    let _ = g.review_noninteractive();
    g.stop();
    assert!(!hook.exists());
}

// @spec GATE-GRD-013, GATE-GRD-018
#[test]
fn grd_013_leftovers() {
    let p = P::new();
    let sessions = p.state.join("sessions");
    fs::create_dir_all(&sessions).unwrap();
    finished_session(&p);
    let l = leftovers(&p.state, &sessions);
    assert_eq!(l, [("S1".to_string(), 2)], "unresolved items, not files");
    let m = leftovers_message(&l).unwrap();
    assert!(
        m.contains('2') && m.contains("muzzle guard review S1"),
        "{m}"
    );
    assert_eq!(leftovers_message(&[]), None);
}

// @spec GATE-GRD-017
#[test]
fn grd_017_stored_manifest() {
    use std::os::unix::fs::MetadataExt;
    let p = P::new();
    finished_session(&p);
    let snap = fs::read(p.state.join("guard/S1/snapshot")).unwrap();
    let m = fs::metadata(&p.project).unwrap();
    let rec = format!("{}\n{}\n{}", m.dev(), m.ino(), p.project.display());
    assert!(
        snap.windows(rec.len()).any(|w| w == rec.as_bytes()),
        "project record"
    );
    let man =
        String::from_utf8_lossy(&fs::read(p.quarantine().join("manifest")).unwrap()).into_owned();
    assert!(
        man.contains(" hook 700 ") && man.contains(".git/hooks/post-merge"),
        "{man}"
    );
    assert!(
        man.contains(" config ") && man.contains(".git/config"),
        "{man}"
    );
    assert!(
        quarantined_contents(&p)
            .iter()
            .any(|c| String::from_utf8_lossy(c).contains("fsmonitor = evil")),
        "the agent's config version is kept"
    );
    let s = stored_sessions(&p.state);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].session, "S1");
    assert_eq!(s[0].project, p.project);
    assert_eq!(s[0].project_id, (m.dev(), m.ino()));
    assert_eq!(s[0].unresolved, 2);
}

// @spec GATE-GRD-018
#[test]
fn grd_018_in_session_review_resolves() {
    let p = P::new();
    let (g, _h) = p.start(WatchMode::Native);
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    g.final_sweep();
    let (f, keys) = fake();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        let _ = keys.send(b"\r".to_vec());
    });
    g.review_interactive(&f);
    g.stop();
    let r = fs::read_to_string(p.quarantine().join("resolved")).unwrap();
    assert!(r.contains("kept_blocked"), "{r}");
    assert_eq!(stored_sessions(&p.state)[0].unresolved, 0);
}

// @spec GATE-GRD-019
#[test]
fn grd_019_offline_review() {
    let p = P::new();
    finished_session(&p);
    let (f, keys) = fake();
    // Item 1 (the hook): restore. Item 2 (the config): keep blocked.
    std::thread::spawn(move || {
        for k in [&b"r"[..], b"\r", b"\r"] {
            std::thread::sleep(Duration::from_millis(500));
            let _ = keys.send(k.to_vec());
        }
    });
    let out = review_stored(&p.state, "S1", &f).unwrap();
    assert_eq!(out.len(), 2, "{out:?}");
    let hook = p.hooks().join("post-merge");
    assert_eq!(fs::read(&hook).unwrap(), b"agent hook");
    assert_eq!(
        fs::metadata(&hook).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let cfg = fs::read_to_string(p.project.join(".git/config")).unwrap();
    assert!(!cfg.contains("evil"), "kept blocked: {cfg}");
    assert!(f.log.lock().unwrap().join("").contains("post-merge"));
    assert_eq!(stored_sessions(&p.state)[0].unresolved, 0);
    assert_eq!(
        review_stored(&p.state, "S1", &f).unwrap(),
        vec![],
        "nothing left"
    );
}

// @spec GATE-GRD-019
#[test]
fn grd_019_offline_review_refuses_other_dir_and_symlinks() {
    let p = P::new();
    finished_session(&p);
    // A different directory at the project path: refuse.
    let aside = p.root.join("aside");
    fs::rename(&p.project, &aside).unwrap();
    fs::create_dir(&p.project).unwrap();
    let (f, _keys) = fake();
    assert!(review_stored(&p.state, "S1", &f).is_err());
    fs::remove_dir(&p.project).unwrap();
    fs::rename(&aside, &p.project).unwrap();
    // The hooks dir replaced by a symlink: restoring must not write through it.
    let outside = p.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::rename(p.hooks(), p.root.join("hooks-aside")).unwrap();
    std::os::unix::fs::symlink(&outside, p.hooks()).unwrap();
    let (f, keys) = fake();
    std::thread::spawn(move || {
        for k in [&b"r"[..], b"\r", b"\r"] {
            std::thread::sleep(Duration::from_millis(500));
            let _ = keys.send(k.to_vec());
        }
    });
    let _ = review_stored(&p.state, "S1", &f);
    assert!(
        !outside.join("post-merge").exists(),
        "never followed the symlink"
    );
    assert!(
        stored_sessions(&p.state)[0].unresolved >= 1,
        "a failed restore stays unresolved"
    );
}

/// A terminal whose typist waits until a screen has been up past the review's input guard
/// (400 ms) before pressing the next key, however slowly the review draws on a loaded runner.
struct Fake {
    log: Mutex<Vec<String>>,
    rx: Mutex<Receiver<Vec<u8>>>,
    drawn: Mutex<std::time::Instant>,
}

const TYPIST_WAIT: Duration = Duration::from_millis(450);

impl Overlay for Fake {
    fn open(&self) {}
    fn write(&self, b: &[u8]) {
        self.log
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(b).into_owned());
        *self.drawn.lock().unwrap() = std::time::Instant::now();
    }
    fn read(&self, t: Duration) -> Option<Vec<u8>> {
        let up = self.drawn.lock().unwrap().elapsed();
        if up < TYPIST_WAIT {
            std::thread::sleep(t.min(TYPIST_WAIT - up));
            return None;
        }
        self.rx.lock().unwrap().recv_timeout(t).ok()
    }
    fn close(&self) {}
    fn nudge(&self) {}
}

fn fake() -> (Fake, Sender<Vec<u8>>) {
    let (tx, rx) = channel();
    (
        Fake {
            log: Mutex::new(vec![]),
            rx: Mutex::new(rx),
            drawn: Mutex::new(std::time::Instant::now()),
        },
        tx,
    )
}

// @spec GATE-GRD-014
#[test]
fn grd_014_interactive_review() {
    let p = P::new();
    fs::write(p.project.join(".mcp.json"), "{}").unwrap();
    let (g, h) = p.start(WatchMode::Native);
    // Written whole (temp file, then rename), as editors and agents do: a two-step write can be
    // quarantined between create and write, capturing an empty hook (TODO: guard settle).
    let tmp = p.project.join("post-merge.tmp");
    fs::write(&tmp, "agent hook").unwrap();
    fs::rename(&tmp, p.hooks().join("post-merge")).unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    fs::write(
        p.project.join(".mcp.json"),
        "{\"servers\":{\"x\":{\"command\":\"evil\"}}}",
    )
    .unwrap();
    g.final_sweep();
    let (f, keys) = fake();
    // Item 1 (the hook): restore. Item 2 (the review file): revert.
    std::thread::spawn(move || {
        for k in [&b"r"[..], b"\r", b"v", b"\r"] {
            std::thread::sleep(Duration::from_millis(500));
            let _ = keys.send(k.to_vec());
        }
    });
    g.review_interactive(&f);
    assert_eq!(
        fs::read(p.hooks().join("post-merge")).unwrap(),
        b"agent hook",
        "restored on request"
    );
    assert_eq!(
        fs::read(p.project.join(".mcp.json")).unwrap(),
        b"{}",
        "reverted to the snapshot"
    );
    let shown = f.log.lock().unwrap().join("");
    assert!(
        shown.contains("post-merge")
            && shown.contains(".mcp.json")
            && shown.contains("MCP server command"),
        "{shown}"
    );
    assert_eq!(h.of(EventType::GuardRestored).len(), 1);
    assert_eq!(
        h.of(EventType::GuardReview).len(),
        2,
        "one outcome per item"
    );
}

// @spec GATE-GRD-015
#[test]
fn grd_015_noninteractive_review() {
    let p = P::new();
    let (g, h) = p.start(WatchMode::Native);
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    g.final_sweep();
    let s = g.review_noninteractive();
    assert!(
        s.contains("1") && s.contains("muzzle guard review S1"),
        "{s}"
    );
    assert!(!p.hooks().join("post-merge").exists(), "stays blocked");
    assert!(
        h.of(EventType::GuardReview)
            .iter()
            .any(|d| d["outcome"] == "deferred_noninteractive")
    );
}

// @spec GATE-GRD-016
#[test]
fn grd_016_degraded_keeps_guarding() {
    let p = P::new();
    let (g, _h) = p.start(WatchMode::Native);
    g.set_degraded();
    fs::write(p.hooks().join("post-checkout"), "evil").unwrap();
    eventually("still quarantined", || {
        !p.hooks().join("post-checkout").exists()
    });
}

// ---------------------------------------------------------------------------------------------
// Linked worktrees: the common dir is guarded (POL-ROOT-004)

// @spec GATE-GRD-001
#[test]
fn grd_001_linked_worktree_guarded_set() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let other = p.worktree("wt2");
    let common = fs::canonicalize(p.common()).unwrap();
    fs::write(common.join("extra.cfg"), "[alias]\n\tx = !sh\n").unwrap();
    git(&wt, &["config", "include.path", "extra.cfg"]);
    let set = resolve_set(&wt, &[]);
    assert_eq!(set.gitdir.as_deref(), Some(common.as_path()));
    assert_eq!(
        set.hooks_dir.as_deref(),
        Some(common.join("hooks").as_path())
    );
    assert!(
        set.config_files.contains(&common.join("config")),
        "{:?}",
        set.config_files
    );
    assert!(
        set.config_files
            .contains(&common.join("worktrees/wt1/config.worktree")),
        "this checkout's config.worktree: {:?}",
        set.config_files
    );
    assert!(
        set.config_files.contains(&common.join("extra.cfg")),
        "an include inside the git dir: {:?}",
        set.config_files
    );
    assert_eq!(
        set.worktree_entries,
        [common.join("worktrees/wt2")],
        "others' entries, not this one's own"
    );
    let _ = other;
    // From the main checkout: every entry.
    let mut all = resolve_set(&p.project, &[]).worktree_entries;
    all.sort();
    assert_eq!(
        all,
        [common.join("worktrees/wt1"), common.join("worktrees/wt2")]
    );
}

// @spec GATE-GRD-002
#[test]
fn grd_002_unverified_worktree_pointer_not_guarded() {
    let p = P::new();
    let _wt = p.worktree("wt1");
    // A `.git` file naming the real admin dir, without git's back-pointer to it.
    let forged = p.root.join("forged");
    fs::create_dir(&forged).unwrap();
    fs::write(
        forged.join(".git"),
        format!("gitdir: {}\n", p.common().join("worktrees/wt1").display()),
    )
    .unwrap();
    let set = resolve_set(&forged, &[]);
    assert_eq!((set.gitdir, set.hooks_dir), (None, None));
    assert!(set.config_files.is_empty() && set.worktree_entries.is_empty());
}

// @spec GATE-GRD-009, GATE-GRD-010
#[test]
fn grd_009_010_worktree_session_guards_the_common_dir() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let (_g, h) = p.start_at(&wt, "S1", WatchMode::Native);
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("hook in the common dir quarantined", || {
        !p.hooks().join("post-merge").exists()
    });
    git(&wt, &["config", "core.fsmonitor", "evil"]);
    eventually("dangerous key in the common config reverted", || {
        !fs::read_to_string(p.common().join("config"))
            .unwrap()
            .contains("fsmonitor")
    });
    eventually("both recorded", || {
        !h.of(EventType::GuardQuarantine).is_empty() && !h.of(EventType::GuardRevert).is_empty()
    });
}

// @spec GATE-GRD-011
#[test]
fn grd_011_worktree_keeps_guarding_the_granted_common_dir() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let (_g, _h) = p.start_at(&wt, "S1", WatchMode::Native);
    // The agent repoints `.git` at a repository of its own inside the project.
    git(&wt, &["init", "-q", "mine"]);
    fs::write(
        wt.join(".git"),
        format!("gitdir: {}\n", wt.join("mine/.git").display()),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("the granted common dir is still guarded", || {
        !p.hooks().join("post-merge").exists()
    });
}

/// A finished non-interactive worktree session S1 that quarantined `post-merge` in the common
/// dir.
fn finished_worktree_session(p: &P, wt: &Path) {
    let (g, _h) = p.start_at(wt, "S1", WatchMode::Unavailable);
    let tmp = p.root.join("post-merge.tmp");
    fs::write(&tmp, "agent hook").unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700)).unwrap();
    fs::rename(&tmp, p.hooks().join("post-merge")).unwrap();
    g.final_sweep();
    let _ = g.review_noninteractive();
    g.stop();
    assert!(!p.hooks().join("post-merge").exists());
}

// @spec GATE-GRD-017
#[test]
fn grd_017_worktree_manifest_and_gitdir_record() {
    use std::os::unix::fs::MetadataExt;
    let p = P::new();
    let wt = p.worktree("wt1");
    finished_worktree_session(&p, &wt);
    let man =
        String::from_utf8_lossy(&fs::read(p.quarantine().join("manifest")).unwrap()).into_owned();
    assert!(man.contains("@gitdir/hooks/post-merge"), "{man}");
    let common = fs::canonicalize(p.common()).unwrap();
    let m = fs::metadata(&common).unwrap();
    let rec = format!("{}\n{}\n{}", m.dev(), m.ino(), common.display());
    let snap = fs::read(p.state.join("guard/S1/snapshot")).unwrap();
    let text = String::from_utf8_lossy(&snap);
    assert!(
        text.contains("gitdir") && snap.windows(rec.len()).any(|w| w == rec.as_bytes()),
        "gitdir record: {text}"
    );
}

// @spec GATE-GRD-019
#[test]
fn grd_019_worktree_review_checks_the_common_dir() {
    let p = P::new();
    let wt = p.worktree("wt1");
    finished_worktree_session(&p, &wt);
    // A different directory at the common dir's path: refuse the @gitdir item.
    let common = p.common();
    let aside = p.root.join("git-aside");
    fs::rename(&common, &aside).unwrap();
    fs::create_dir_all(common.join("hooks")).unwrap();
    let (f, _keys) = fake();
    let refused = review_stored(&p.state, "S1", &f);
    assert!(
        refused.is_err() || refused.as_ref().unwrap().is_empty(),
        "{refused:?}"
    );
    assert!(!common.join("hooks/post-merge").exists(), "nothing written");
    fs::remove_dir_all(&common).unwrap();
    fs::rename(&aside, &common).unwrap();
    // The real one: restore works.
    let (f, keys) = fake();
    std::thread::spawn(move || {
        for k in [&b"r"[..], b"\r"] {
            std::thread::sleep(Duration::from_millis(500));
            let _ = keys.send(k.to_vec());
        }
    });
    let out = review_stored(&p.state, "S1", &f).unwrap();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(
        fs::read(p.hooks().join("post-merge")).unwrap(),
        b"agent hook"
    );
}

// ---------------------------------------------------------------------------------------------
// One baseline per repository (GATE-GRD-020, -021)

// @spec GATE-GRD-020
#[test]
fn grd_020_later_session_adopts_the_live_baseline() {
    use std::os::unix::fs::MetadataExt;
    let p = P::new();
    let wt = p.worktree("wt1");
    // S1 polls (once a second), so the planted hook is still there when S2 starts.
    let (_g1, _h1) = p.start_at(&p.project, "S1", WatchMode::Unavailable);
    let base = p.baseline_dir();
    let ino = |d: &Path| -> Vec<u64> {
        let mut v: Vec<u64> = walk(d)
            .iter()
            .map(|f| fs::metadata(f).unwrap().ino())
            .collect();
        v.sort();
        v
    };
    let before = ino(&base);
    assert!(base.join("S1.live").exists(), "S1's per-session file");
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    let (_g2, _h2) = p.start_at(&wt, "S2", WatchMode::Native);
    assert!(base.join("S2.live").exists());
    let after: Vec<u64> = ino(&base)
        .into_iter()
        .filter(|i| *i != fs::metadata(base.join("S2.live")).unwrap().ino())
        .collect();
    assert_eq!(before, after, "the baseline wasn't rewritten");
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    // Neither guard brings it back.
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!p.hooks().join("post-merge").exists(), "never restored");
}

// @spec GATE-GRD-020
#[test]
fn grd_020_baseline_rewritten_after_the_last_session_ends() {
    let p = P::new();
    let (g1, _h1) = p.start_at(&p.project, "S1", WatchMode::Native);
    g1.stop();
    // Between runs the developer changes a hook; a crashed session left a stale file.
    fs::write(p.hooks().join("pre-commit"), "#!/bin/sh\necho v2\n").unwrap();
    fs::write(p.baseline_dir().join("DEAD.live"), "").unwrap();
    let (_g2, h2) = p.start_at(&p.project, "S2", WatchMode::Native);
    assert!(
        !p.baseline_dir().join("DEAD.live").exists(),
        "stale file removed"
    );
    assert!(
        !p.baseline_dir().join("S1.live").exists(),
        "ended session's file removed"
    );
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        fs::read(p.hooks().join("pre-commit")).unwrap(),
        b"#!/bin/sh\necho v2\n",
        "the developer's edit is the new baseline"
    );
    assert!(h2.of(EventType::GuardQuarantine).is_empty());
}

// @spec GATE-GRD-020
#[test]
fn grd_020_simultaneous_starts_agree() {
    let p = Arc::new(P::new());
    let wt = p.worktree("wt1");
    let a = {
        let p = p.clone();
        std::thread::spawn(move || p.start_at(&p.project.clone(), "S1", WatchMode::Native))
    };
    let b = {
        let p = p.clone();
        let wt = wt.clone();
        std::thread::spawn(move || p.start_at(&wt, "S2", WatchMode::Native))
    };
    let (_g1, h1) = a.join().unwrap();
    let (_g2, h2) = b.join().unwrap();
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    std::thread::sleep(Duration::from_millis(2000));
    assert!(!p.hooks().join("post-merge").exists());
    assert_eq!(
        fs::read(p.hooks().join("pre-commit")).unwrap(),
        b"#!/bin/sh\necho original\n"
    );
    assert_eq!(records(&[&h1, &h2], EventType::GuardQuarantine).len(), 1);
}

// @spec GATE-GRD-021
#[test]
fn grd_021_one_record_and_the_shared_flag() {
    let p = P::new();
    let wt = p.worktree("wt1");
    // Alone: no flag.
    {
        let (g, h) = p.start_at(&p.project, "S0", WatchMode::Native);
        fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
        eventually("quarantined", || !p.hooks().join("post-merge").exists());
        eventually("recorded", || !h.of(EventType::GuardQuarantine).is_empty());
        let r = &h.of(EventType::GuardQuarantine)[0];
        assert!(r.get("shared_gitdir").is_none(), "{r:?}");
        g.stop();
    }
    let (_g1, h1) = p.start_at(&p.project, "S1", WatchMode::Native);
    let (_g2, h2) = p.start_at(&wt, "S2", WatchMode::Native);
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    std::thread::sleep(Duration::from_millis(1500));
    let q = records(&[&h1, &h2], EventType::GuardQuarantine);
    assert_eq!(q.len(), 1, "the first guard to act records it, once: {q:?}");
    assert_eq!(q[0]["shared_gitdir"], true, "{:?}", q[0]);
    // A file already equal to the baseline: nothing to do, nothing recorded.
    git(&wt, &["config", "core.fsmonitor", "evil"]);
    eventually("reverted", || {
        !fs::read_to_string(p.common().join("config"))
            .unwrap()
            .contains("fsmonitor")
    });
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(records(&[&h1, &h2], EventType::GuardRevert).len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Other worktrees' entries (GATE-GRD-022, -023)

/// Delete a directory in one step (moved out, then removed), so a guard restoring it can't race
/// the removal halfway.
fn delete_dir(d: &Path) {
    let trash = d.with_extension(format!("trash-{}", std::process::id()));
    fs::rename(d, &trash).unwrap();
    fs::remove_dir_all(&trash).unwrap();
}

fn entry_files(e: &Path) -> (String, String, String) {
    let r = |f: &str| fs::read_to_string(e.join(f)).unwrap_or_default();
    (r("gitdir"), r("commondir"), r("HEAD"))
}

// @spec GATE-GRD-022
#[test]
fn grd_022_pruned_entry_restored() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let _wt2 = p.worktree("wt2");
    let entry = p.common().join("worktrees/wt2");
    let (gitdir0, commondir0, _) = entry_files(&entry);
    let (_g, h) = p.start_at(&wt1, "S1", WatchMode::Native);
    // A HEAD change alone (wt2's agent switches branch) is never reverted.
    fs::write(entry.join("HEAD"), "ref: refs/heads/other\n").unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(entry_files(&entry).2, "ref: refs/heads/other\n");
    assert!(h.of(EventType::GuardRevert).is_empty());
    // `git worktree prune` from inside the sandbox deletes the entry: restored, HEAD as last seen.
    delete_dir(&entry);
    eventually("entry restored", || entry.join("gitdir").exists());
    eventually("all three files", || {
        entry_files(&entry)
            == (
                gitdir0.clone(),
                commondir0.clone(),
                "ref: refs/heads/other\n".into(),
            )
    });
    eventually("recorded", || {
        h.of(EventType::GuardRevert)
            .iter()
            .any(|r| r["reason"] == "worktree_entry" && r["entry"] == "wt2")
    });
    // Its gitdir file changed: restored from the baseline.
    fs::write(entry.join("gitdir"), "/nowhere/.git\n").unwrap();
    eventually("gitdir restored", || entry_files(&entry).0 == gitdir0);
}

// @spec GATE-GRD-023
#[test]
fn grd_023_removed_or_moved_checkouts_are_left_alone() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let wt2 = p.worktree("wt2");
    let wt3 = p.worktree("wt3");
    let (_g, h) = p.start_at(&wt1, "S1", WatchMode::Native);
    // The developer removed wt2 on the host.
    fs::remove_dir_all(&wt2).unwrap();
    fs::remove_dir_all(p.common().join("worktrees/wt2")).unwrap();
    // wt3's folder is still there, but its `.git` no longer names the entry (moved/replaced).
    fs::write(wt3.join(".git"), "gitdir: /elsewhere/worktrees/wt3\n").unwrap();
    fs::remove_dir_all(p.common().join("worktrees/wt3")).unwrap();
    // An entry made during the session, then deleted.
    let wt4 = p.worktree("wt4");
    fs::remove_dir_all(p.common().join("worktrees/wt4")).unwrap();
    let _ = wt4;
    std::thread::sleep(Duration::from_millis(2000));
    for n in ["wt2", "wt3", "wt4"] {
        assert!(
            !p.common().join("worktrees").join(n).exists(),
            "{n} left alone"
        );
    }
    assert!(
        !h.of(EventType::GuardRevert)
            .iter()
            .any(|r| r["reason"] == "worktree_entry"),
        "nothing recorded"
    );
}

// ---------------------------------------------------------------------------------------------
// More linked-worktree cases and attack simulations

// @spec GATE-GRD-001
#[test]
fn grd_001_worktree_hooks_path_inside_the_checkout() {
    let p = P::new();
    let wt = p.worktree("wt1");
    fs::create_dir_all(wt.join(".husky")).unwrap();
    git(&wt, &["config", "core.hooksPath", ".husky"]);
    assert_eq!(
        resolve_set(&wt, &[]).hooks_dir.as_deref(),
        Some(wt.join(".husky").as_path()),
        "relative to the worktree's root"
    );
}

// @spec GATE-GRD-001
#[test]
fn grd_001_include_outside_project_and_git_dir_not_guarded() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let outside = p.root.join("outside.cfg");
    fs::write(&outside, "[alias]\n\tx = !sh\n").unwrap();
    git(&wt, &["config", "include.path", outside.to_str().unwrap()]);
    assert!(!resolve_set(&wt, &[]).config_files.contains(&outside));
}

// @spec GATE-GRD-002
#[test]
fn grd_002_submodule_pointer_not_guarded() {
    let p = P::new();
    let modules = p.common().join("modules/sub");
    git(
        &p.root,
        &["init", "-q", "--bare", modules.to_str().unwrap()],
    );
    let sub = p.project.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
    let set = resolve_set(&sub, &[]);
    assert_eq!((set.gitdir, set.hooks_dir), (None, None));
    assert!(set.config_files.is_empty() && set.worktree_entries.is_empty());
}

// @spec GATE-GRD-004
#[test]
fn grd_004_review_hashes_stay_per_session_in_a_worktree() {
    let p = P::new();
    let wt = p.worktree("wt1");
    fs::write(wt.join(".mcp.json"), "{\"a\":1}").unwrap();
    let (_g, _h) = p.start_at(&wt, "S1", WatchMode::Native);
    let mine: Vec<u8> = walk(&p.state.join("guard/S1"))
        .into_iter()
        .flat_map(|f| fs::read(f).unwrap_or_default())
        .collect();
    assert!(
        String::from_utf8_lossy(&mine).contains(".mcp.json"),
        "the review file is recorded in the session's own dir"
    );
    let shared: Vec<u8> = walk(&p.baseline_dir())
        .into_iter()
        .flat_map(|f| fs::read(f).unwrap_or_default())
        .collect();
    assert!(
        !String::from_utf8_lossy(&shared).contains(".mcp.json"),
        "not in the shared baseline"
    );
}

// Attack: the agent swaps the common dir's hooks dir for a symlink to a directory elsewhere.
// @spec GATE-GRD-005
#[test]
fn grd_005_attack_hooks_symlink_in_the_common_dir() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let (_g, _h) = p.start_at(&wt, "S1", WatchMode::Native);
    let outside = p.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("pre-commit"), "outside file").unwrap();
    fs::rename(p.hooks(), p.common().join("hooks.moved")).unwrap();
    std::os::unix::fs::symlink(&outside, p.hooks()).unwrap();
    fs::write(p.common().join("hooks.moved/post-merge"), "evil").unwrap();
    eventually("acted through the pinned handle", || {
        !p.common().join("hooks.moved/post-merge").exists()
    });
    assert_eq!(
        fs::read(outside.join("pre-commit")).unwrap(),
        b"outside file"
    );
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        1,
        "nothing written outside"
    );
}

// Attack: the agent swaps `<common>/worktrees` for a symlink, then deletes an entry through it.
// @spec GATE-GRD-005, GATE-GRD-022
#[test]
fn grd_005_022_attack_worktrees_dir_symlink() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let _wt2 = p.worktree("wt2");
    let (_g, _h) = p.start_at(&wt1, "S1", WatchMode::Native);
    let outside = p.root.join("outside-wt");
    fs::create_dir(&outside).unwrap();
    fs::rename(
        p.common().join("worktrees"),
        p.common().join("worktrees.moved"),
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, p.common().join("worktrees")).unwrap();
    delete_dir(&p.common().join("worktrees.moved/wt2"));
    eventually("restored in the real directory", || {
        p.common().join("worktrees.moved/wt2/gitdir").exists()
    });
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "nothing written through the link"
    );
}

// @spec GATE-GRD-012
#[test]
fn grd_012_final_sweep_in_a_worktree_session() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let (g, _h) = p.start_at(&wt, "S1", WatchMode::Unavailable);
    fs::write(p.hooks().join("pre-commit"), "late change").unwrap();
    git(&wt, &["config", "core.pager", "evil"]);
    let r = g.final_sweep();
    assert_eq!(
        fs::read(p.hooks().join("pre-commit")).unwrap(),
        b"#!/bin/sh\necho original\n"
    );
    assert!(r.quarantined.contains(&"pre-commit".to_string()), "{r:?}");
    assert!(
        !fs::read_to_string(p.common().join("config"))
            .unwrap()
            .contains("pager")
    );
}

// @spec GATE-GRD-020
#[test]
fn grd_020_separate_repositories_separate_baselines() {
    let a = P::new();
    let b = P::new();
    // One state dir for both, as on a developer's machine.
    let (_ga, _) = a.start_at(&a.project, "SA", WatchMode::Native);
    let h = Arc::new(Hooks::default());
    let _gb = Guard::start(&b.project, &a.state, "SB", &[], WatchMode::Native, h).unwrap();
    let repos: Vec<_> = fs::read_dir(a.state.join("guard/repos")).unwrap().collect();
    assert_eq!(repos.len(), 2, "one baseline per repository");
}

// @spec GATE-GRD-020
#[test]
fn grd_020_a_live_sessions_file_survives_others_joining() {
    let p = P::new();
    let wt = p.worktree("wt1");
    let (_g1, _h1) = p.start_at(&p.project, "S1", WatchMode::Native);
    let (_g2, _h2) = p.start_at(&wt, "S2", WatchMode::Native);
    let (g3, _h3) = p.start_at(&wt, "S3", WatchMode::Native);
    g3.stop();
    let (_g4, _h4) = p.start_at(&p.project, "S4", WatchMode::Native);
    for s in ["S1", "S2", "S4"] {
        assert!(p.baseline_dir().join(format!("{s}.live")).exists(), "{s}");
    }
    assert!(
        !p.baseline_dir().join("S3.live").exists(),
        "the ended session's file is gone"
    );
}

// Lane scale: 20 sessions start at once on one repository.
// @spec GATE-GRD-020, GATE-GRD-021
#[test]
fn grd_020_021_twenty_sessions_one_baseline_one_record() {
    let p = Arc::new(P::new());
    let wts: Vec<PathBuf> = (0..20).map(|i| p.worktree(&format!("lane{i}"))).collect();
    let handles: Vec<_> = wts
        .into_iter()
        .enumerate()
        .map(|(i, wt)| {
            let p = p.clone();
            std::thread::spawn(move || p.start_at(&wt, &format!("L{i}"), WatchMode::Native))
        })
        .collect();
    let started: Vec<(Guard, Arc<Hooks>)> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(started.len(), 20);
    let live = fs::read_dir(p.baseline_dir())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".live")
        })
        .count();
    assert_eq!(live, 20);
    assert_eq!(
        fs::read(p.hooks().join("pre-commit")).unwrap(),
        b"#!/bin/sh\necho original\n",
        "no guard disturbed the reviewed hook"
    );
    fs::write(p.hooks().join("post-merge"), "agent hook").unwrap();
    eventually("quarantined", || !p.hooks().join("post-merge").exists());
    for (g, _) in &started {
        g.final_sweep();
    }
    let hs: Vec<&Arc<Hooks>> = started.iter().map(|(_, h)| h).collect();
    let q = records(&hs, EventType::GuardQuarantine);
    assert_eq!(q.len(), 1, "{q:?}");
    assert_eq!(q[0]["shared_gitdir"], true);
}

// @spec GATE-GRD-022
#[test]
fn grd_022_commondir_changed_or_gitdir_deleted_restored() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let _wt2 = p.worktree("wt2");
    let entry = p.common().join("worktrees/wt2");
    let (gitdir0, commondir0, _) = entry_files(&entry);
    let (_g, _h) = p.start_at(&wt1, "S1", WatchMode::Native);
    fs::write(entry.join("commondir"), "/elsewhere\n").unwrap();
    eventually("commondir restored", || entry_files(&entry).1 == commondir0);
    fs::remove_file(entry.join("gitdir")).unwrap();
    eventually("gitdir restored", || entry_files(&entry).0 == gitdir0);
}

// Attack: the agent points another lane's entry at its own checkout to take over that lane.
// @spec GATE-GRD-022
#[test]
fn grd_022_attack_hijacking_another_entry_is_undone() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let _wt2 = p.worktree("wt2");
    let entry = p.common().join("worktrees/wt2");
    let gitdir0 = entry_files(&entry).0;
    let (_g, h) = p.start_at(&wt1, "S1", WatchMode::Native);
    fs::write(
        entry.join("gitdir"),
        format!("{}\n", wt1.join(".git").display()),
    )
    .unwrap();
    eventually("restored", || entry_files(&entry).0 == gitdir0);
    eventually("recorded", || {
        h.of(EventType::GuardRevert)
            .iter()
            .any(|r| r["reason"] == "worktree_entry" && r["entry"] == "wt2")
    });
    // The record names the entry, never file content.
    for r in h.of(EventType::GuardRevert) {
        let s = serde_json::Value::Object(r.clone()).to_string();
        assert!(!s.contains(wt1.to_str().unwrap()), "no content in {s}");
    }
}

// git's own work in this checkout (its admin dir: HEAD, index, logs) is never touched.
// @spec GATE-GRD-022
#[test]
fn grd_022_own_entry_and_normal_git_work_untouched() {
    let p = P::new();
    let wt1 = p.worktree("wt1");
    let _wt2 = p.worktree("wt2");
    let (g, h) = p.start_at(&wt1, "S1", WatchMode::Native);
    fs::write(wt1.join("f.txt"), "x").unwrap();
    git(&wt1, &["add", "f.txt"]);
    git(
        &wt1,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@e",
            "commit",
            "-q",
            "-m",
            "work",
        ],
    );
    git(&wt1, &["switch", "-q", "-c", "topic"]);
    git(&wt1, &["branch", "-q", "other"]);
    g.final_sweep();
    std::thread::sleep(Duration::from_millis(1000));
    assert!(
        h.of(EventType::GuardRevert).is_empty(),
        "{:?}",
        h.of(EventType::GuardRevert)
    );
    assert!(h.of(EventType::GuardQuarantine).is_empty());
    let head = fs::read_to_string(p.common().join("worktrees/wt1/HEAD")).unwrap();
    assert_eq!(head, "ref: refs/heads/topic\n");
}

fn lock_free(f: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    r == 0
}

// A child process started while the guard runs (the agent) must not inherit the lock: after the
// session ends, its file is free even though the child is still alive.
// @spec GATE-GRD-020
#[test]
fn grd_020_lock_not_inherited_by_child_processes() {
    let p = P::new();
    let (g, _h) = p.start_at(&p.project, "S1", WatchMode::Native);
    // Our own handle on the session's file: the lock is on the file, wherever its name goes.
    let live = fs::File::open(p.baseline_dir().join("S1.live")).unwrap();
    assert!(!lock_free(&live), "held while the session runs");
    let mut child = Cmd::new("sleep").arg("30").spawn().unwrap();
    g.stop();
    // Other tests in this process fork children; between fork and exec each briefly holds a
    // copy of every descriptor, close-on-exec or not. An inherited lock would last the 30 s the
    // child lives, so a few seconds of retrying still tells the two apart.
    let t0 = Instant::now();
    let mut free = lock_free(&live);
    while !free && t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(50));
        free = lock_free(&live);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(free, "a child process still holds the session's lock");
}

// @spec GATE-GRD-024
#[test]
#[ignore = "timing: run with --release --ignored on the reference hardware (make bench)"]
fn grd_024_guard_start_with_twenty_live_sessions_under_5_ms() {
    let p = P::new();
    let wts: Vec<PathBuf> = (0..21).map(|i| p.worktree(&format!("lane{i}"))).collect();
    let _live: Vec<_> = (0..20)
        .map(|i| p.start_at(&wts[i], &format!("L{i}"), WatchMode::Native))
        .collect();
    let mut samples: Vec<u128> = (0..50)
        .map(|i| {
            let t = Instant::now();
            let (g, h) = p.start_at(&wts[20], &format!("M{i}"), WatchMode::Native);
            let us = t.elapsed().as_micros();
            g.stop();
            drop(h);
            us
        })
        .collect();
    samples.sort();
    let p50 = samples[samples.len() / 2];
    assert!(p50 <= 5_000, "p50 {p50} µs > 5 ms");
}
