//! LNX enforcement on a real kernel: detection, Landlock grants, seccomp denials, connect / bind /
//! listen / signal supervision, failure behavior, self-protection, and the Linux tracking back-end
//! (PROC-TRACK-001/002, PROC-STOP-004/005). Agents are this binary re-executed as a probe.
//!
//! Runs in the Lima VMs (Ubuntu 22.04 / 5.15 / ABI 1 and 24.04 / 6.8 / ABI 4).

#[cfg(target_os = "linux")]
mod lnx {
    use std::ffi::CString;
    use std::net::TcpListener;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use muzzle_testkit::{Trial, probe_argv, read_results};
    use sandbox_core::audit::{Event, EventType};
    use sandbox_core::proc::Pid;
    use sandbox_core::proc::lifecycle::{ShutdownConfig, ShutdownHooks, Tracker, shutdown};
    use sandbox_core::proc::pty::open_pty;
    use sandbox_core::proc::spawn::{Command, SpawnOptions, spawn};
    use sandbox_core::spec::{Applied, SandboxSpec};
    use sandbox_linux::detect::{Features, Layers, check, detect};
    use sandbox_linux::sandbox::{Hooks, LinuxSandbox, etc_java};
    use sandbox_linux::seccomp::{Arch, sys};
    use sandbox_linux::selfprot::make_nondumpable;
    use sandbox_linux::track::{
        LinuxTracker, children_via_proc_children, children_via_stat_scan, descendants_of,
        is_descendant,
    };

    fn c(s: impl AsRef<[u8]>) -> CString {
        CString::new(s.as_ref().to_vec()).unwrap()
    }

    fn canon(p: &Path) -> PathBuf {
        p.canonicalize().unwrap()
    }

    fn wait(pid: Pid) -> i32 {
        let mut st = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut st, 0) };
            if r == pid {
                return st;
            }
            if r < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return -1;
            }
        }
    }

    fn exited(st: i32) -> Option<i32> {
        libc::WIFEXITED(st).then(|| libc::WEXITSTATUS(st))
    }

    fn nr(n: sandbox_linux::seccomp::Nr) -> u32 {
        n.on(Arch::native()).unwrap()
    }

    fn errno_of(line: &str) -> Option<i32> {
        line.strip_prefix("errno ").map(|n| n.parse().unwrap())
    }

    fn val(line: &str) -> &str {
        line.strip_prefix("ok ")
            .unwrap_or_else(|| panic!("not ok: {line}"))
    }

    fn features() -> Features {
        detect()
    }

    fn layers() -> Layers {
        check(&features(), false).expect("the test VM supports every required feature")
    }

    /// A test session: temp dir, write-granted scratch dir, a stand-in proxy listener, and the
    /// audit events and proxy-port publications the supervisor produced.
    struct Session {
        _tmp: tempfile::TempDir,
        tmp: PathBuf,
        _scratch: tempfile::TempDir,
        scratch: PathBuf,
        proxy: TcpListener,
        events: Arc<Mutex<Vec<Event>>>,
        published: Arc<Mutex<Vec<u16>>>,
    }

    fn session() -> Session {
        let t = tempfile::tempdir().unwrap();
        let s = tempfile::tempdir().unwrap();
        Session {
            tmp: canon(t.path()),
            _tmp: t,
            scratch: canon(s.path()),
            _scratch: s,
            proxy: TcpListener::bind("127.0.0.1:0").unwrap(),
            events: Arc::default(),
            published: Arc::default(),
        }
    }

    struct Running {
        pid: Pid,
        out: PathBuf,
        sb: LinuxSandbox,
        applied: Applied,
    }

    impl Session {
        fn spec(&self) -> SandboxSpec {
            SandboxSpec {
                read: vec![canon(muzzle_testkit::self_exe().parent().unwrap())],
                write: vec![self.scratch.clone()],
                proxy_port: self.proxy.local_addr().unwrap().port(),
                tmp_dir: self.tmp.clone(),
                ..Default::default()
            }
        }
        fn hooks(&self) -> Hooks {
            let ev = self.events.clone();
            let pubs = self.published.clone();
            Hooks {
                audit: Some(Arc::new(move |e| ev.lock().unwrap().push(e))),
                on_proxy_connect: Some(Arc::new(move |p| pubs.lock().unwrap().push(p))),
                bound: None,
            }
        }
        fn start_with(
            &self,
            spec: &SandboxSpec,
            layers: &Layers,
            script: &str,
            pty: Option<std::os::fd::OwnedFd>,
        ) -> Running {
            let (mut sb, applied) =
                LinuxSandbox::prepare(spec, layers, self.hooks()).expect("prepare");
            let out = self.scratch.join(format!("out-{}", unique()));
            let argv = probe_argv(script);
            let mut env = vec![
                c("MUZZLE_PROBE=1"),
                c(format!("MUZZLE_PROBE_OUT={}", out.display())),
            ];
            for (k, v) in sb.env() {
                env.push(c(format!("{k}={v}")));
            }
            let cmd = Command {
                program: argv[0].clone(),
                argv,
                env,
                cwd: Some(c(self.scratch.as_os_str().as_bytes())),
            };
            let s = spawn(&cmd, SpawnOptions { pty_slave: pty }, &mut sb).expect("spawn");
            Running {
                pid: s.pid,
                out,
                sb,
                applied,
            }
        }
        fn start(&self, spec: &SandboxSpec, script: &str) -> Running {
            self.start_with(spec, &layers(), script, None)
        }
        fn run(&self, spec: &SandboxSpec, script: &str) -> (i32, Vec<String>) {
            let r = self.start(spec, script);
            let st = wait(r.pid);
            (st, read_results(&r.out))
        }
        fn connects(&self) -> Vec<serde_json::Value> {
            self.events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.ty == EventType::NetConnect)
                .map(|e| serde_json::Value::Object(e.data.clone()))
                .collect()
        }

        /// The connect events once one matches: the supervisor answers the agent before it
        /// writes the audit event, so a fast agent can exit first.
        fn connects_until(
            &self,
            want: impl Fn(&serde_json::Value) -> bool,
        ) -> Vec<serde_json::Value> {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let c = self.connects();
                if c.iter().any(&want) || std::time::Instant::now() > end {
                    return c;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn unique() -> String {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        format!(
            "{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        )
    }

    fn denied(line: &str) -> bool {
        matches!(errno_of(line), Some(e) if e == libc::EPERM || e == libc::EACCES)
    }

    fn listener() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        (l, p)
    }

    /// A host process that is not a descendant of the supervisor: double-forked with
    /// subreaping off, so it is re-parented to init like any unrelated process.
    struct Outsider(Pid);

    impl Outsider {
        fn spawn() -> Outsider {
            let mut p = [0; 2];
            unsafe { libc::pipe(p.as_mut_ptr()) };
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) };
            let mid = unsafe { libc::fork() };
            if mid == 0 {
                let g = unsafe { libc::fork() };
                if g == 0 {
                    unsafe { libc::sleep(30) };
                    unsafe { libc::_exit(0) };
                }
                unsafe { libc::write(p[1], (&g as *const Pid).cast(), 4) };
                unsafe { libc::_exit(0) };
            }
            wait(mid);
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
            let mut g: Pid = 0;
            unsafe { libc::read(p[0], (&mut g as *mut Pid).cast(), 4) };
            unsafe {
                libc::close(p[0]);
                libc::close(p[1]);
            }
            Outsider(g)
        }
        fn alive(&self) -> bool {
            alive(self.0)
        }
    }

    impl Drop for Outsider {
        fn drop(&mut self) {
            unsafe { libc::kill(self.0, libc::SIGKILL) };
        }
    }

    fn alive(pid: Pid) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    // -----------------------------------------------------------------------------------------
    // Detection

    // @spec LNX-DET-001
    pub fn det_001_detects_running_kernel() {
        let f = features();
        let uname = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        assert_eq!(f.kernel, uname.trim());
        let major_minor: Vec<u32> = f
            .kernel
            .split(['.', '-'])
            .take(2)
            .map(|x| x.parse().unwrap())
            .collect();
        let abi = f.landlock.expect("Landlock is active in the test VMs");
        if major_minor >= vec![6, 8] {
            assert!(abi >= 4, "6.8 ships ABI 4, got {abi}");
        } else {
            assert!(abi >= 1);
        }
        assert!(f.seccomp_notify && f.pidfd_open && f.pidfd_getfd && f.openat2);
        let yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .ok()
            .map(|s| s.trim().parse().unwrap());
        assert_eq!(f.ptrace_scope, yama);
        assert_eq!(f.wait_killable_recv, major_minor >= vec![5, 19]);
    }

    // -----------------------------------------------------------------------------------------
    // Filesystem

    // @spec LNX-FS-002
    pub fn fs_002_read_and_write_grants() {
        let s = session();
        let ro = tempfile::tempdir().unwrap();
        let rod = canon(ro.path());
        std::fs::write(rod.join("f"), b"data").unwrap();
        std::fs::copy("/bin/true", rod.join("t")).unwrap();
        let mut spec = s.spec();
        spec.read.push(rod.clone());
        let w = &s.scratch;
        let (st, r) = s.run(
            &spec,
            &format!(
                "read {r}/f; write {r}/f; create {r}/new; ls {r}; create {w}/a; rename {w}/a {w}/b; link {w}/b {w}/c; read {w}/b",
                r = rod.display(),
                w = w.display()
            ),
        );
        assert_eq!(exited(st), Some(0));
        assert_eq!(r[0], "ok", "read in a read grant: {r:?}");
        assert!(denied(&r[1]), "write in a read grant: {r:?}");
        assert!(denied(&r[2]), "create in a read grant: {r:?}");
        assert_eq!(r[3], "ok", "list a read grant");
        assert_eq!(
            &r[4..8],
            &["ok", "ok", "ok", "ok"],
            "full access in a write grant: {r:?}"
        );
        let (st, r) = s.run(&spec, &format!("exec {}/t", rod.display()));
        assert_eq!(exited(st), Some(0), "exec in a read grant: {r:?}");
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("f"), b"x").unwrap();
        let (_st, r) = s.run(
            &spec,
            &format!("read {}/f", canon(outside.path()).display()),
        );
        assert!(denied(&r[0]), "read outside every grant: {r:?}");
    }

    // @spec LNX-FS-003
    pub fn fs_003_missing_paths_skipped_and_listed() {
        let s = session();
        let mut spec = s.spec();
        let missing = s.scratch.join("not-yet");
        spec.read.push(missing.clone());
        let r = s.start(&spec, "print ok");
        wait(r.pid);
        assert!(
            r.applied.skipped.contains(&missing),
            "{:?}",
            r.applied.skipped
        );
        if !Path::new("/lib64").exists() {
            assert!(
                r.applied.skipped.contains(&PathBuf::from("/lib64")),
                "base grants are skipped too"
            );
        }
        assert!(
            r.applied.event(0).data["skipped"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == &serde_json::json!(missing.display().to_string()))
        );
        // A missing grant outside every other grant stays inert when created later.
        let outside = tempfile::tempdir().unwrap();
        let later = canon(outside.path()).join("later");
        let mut spec = s.spec();
        spec.read.push(later.clone());
        let r = s.start(&spec, &format!("sleep 200; read {}/f", later.display()));
        std::fs::create_dir_all(&later).unwrap();
        std::fs::write(later.join("f"), b"x").unwrap();
        wait(r.pid);
        let res = read_results(&r.out);
        assert!(
            denied(&res[1]),
            "a grant on a path created mid-session must stay inert: {res:?}"
        );
    }

    // @spec LNX-FS-004
    pub fn fs_004_base_grants() {
        let s = session();
        let (_st, r) = s.run(
            &s.spec(),
            &format!(
                "read /usr/bin/env; read /etc/passwd; read /etc/resolv.conf; read /etc/shadow; read /etc/hostname; write /dev/null; read /dev/urandom; read /sys/devices/system/cpu/online; create {}/x; ls /etc; read /etc/debian_version; read /etc/gitconfig",
                s.tmp.display()
            ),
        );
        assert_eq!(&r[0..2], &["ok", "ok"], "{r:?}");
        // Granted, though a minimal guest (CI's kernel VMs) may have no resolv.conf.
        assert!(
            r[2] == "ok"
                || (!std::path::Path::new("/etc/resolv.conf").exists()
                    && errno_of(&r[2]) == Some(libc::ENOENT)),
            "{r:?}"
        );
        assert!(
            denied(&r[3]) && denied(&r[4]),
            "unlisted /etc entries: {r:?}"
        );
        assert_eq!(&r[5..9], &["ok", "ok", "ok", "ok"], "{r:?}");
        assert!(denied(&r[9]), "/etc is not granted as a tree: {r:?}");
        // OS identification files, which pip's `distro` opens (Debian-family test hosts).
        if std::path::Path::new("/etc/debian_version").exists() {
            assert_eq!(r[10], "ok", "{r:?}");
        }
        // git's system config, where the host has one (GitHub's runners do).
        if std::path::Path::new("/etc/gitconfig").exists() {
            assert_eq!(r[11], "ok", "{r:?}");
        }
    }

    // The JDK's config dirs are picked from /etc's entries by name.
    // @spec LNX-FS-004
    pub fn fs_004_etc_java_entries() {
        let names = [
            "java",
            "java-17-openjdk",
            "java-21-openjdk",
            "javax",
            "java_home",
            "jvm",
            "openjdk-java",
            "java-",
            "passwd",
        ]
        .map(String::from);
        assert_eq!(
            etc_java(names.into_iter()),
            ["java", "java-", "java-17-openjdk", "java-21-openjdk"]
        );
    }

    // A packaged JDK's settings, linked into /etc, are readable; its neighbours aren't.
    // @spec LNX-FS-004
    pub fn fs_004_packaged_jdk_config_readable() {
        let Some(dir) = std::fs::read_dir("/etc").unwrap().find_map(|e| {
            let e = e.unwrap();
            let n = e.file_name().into_string().ok()?;
            let f = e.path().join("security/java.security");
            ((n == "java" || n.starts_with("java-")) && f.exists()).then_some(f)
        }) else {
            eprintln!("no packaged JDK config under /etc; skipped");
            return;
        };
        let s = session();
        let (_st, r) = s.run(
            &s.spec(),
            &format!("read {}; read /etc/hostname", dir.display()),
        );
        assert_eq!(r[0], "ok", "{r:?}");
        assert!(denied(&r[1]), "{r:?}");
    }

    // @spec LNX-FS-005
    pub fn fs_005_only_the_session_pty_slave() {
        let s = session();
        let other = open_pty(None).unwrap();
        let mine = open_pty(None).unwrap();
        let other_path = other.slave_path.clone();
        let mut spec = s.spec();
        spec.pty_slave = Some(mine.slave_path.clone());
        let r = s.start_with(
            &spec,
            &layers(),
            &format!(
                "write {}; write {}",
                mine.slave_path.display(),
                other_path.display()
            ),
            Some(mine.slave),
        );
        let _drain = std::thread::spawn({
            let m = mine.master;
            move || {
                let mut b = [0u8; 4096];
                while unsafe { libc::read(m.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) } > 0 {}
            }
        });
        wait(r.pid);
        let res = read_results(&r.out);
        assert_eq!(res[0], "ok", "own pty slave: {res:?}");
        assert!(denied(&res[1]), "another terminal: {res:?}");
        drop(other);
    }

    // /proc is readable as a tree, so descendants read their own /proc/self (libuv's
    // memoryUsage); Landlock's ptrace scoping keeps outside processes' secrets closed.
    // @spec LNX-FS-006, LNX-FS-007, LNX-FS-011
    pub fn fs_006_007_011_proc_tree_no_tmp_no_shm() {
        let s = session();
        let me = std::process::id();
        let (_st, r) = s.run(
            &s.spec(),
            &format!(
                "read /proc/cpuinfo; status_field Name; forked read /proc/self/stat; read /proc/{me}/environ; read /proc/{me}/mem; read /proc/{me}/maps; read /proc/1/stat; ls /proc; create /tmp/muzzle-{u}; create /dev/shm/muzzle-{u}; write /proc/self/comm",
                u = unique()
            ),
        );
        assert_eq!(r[0], "ok", "{r:?}");
        assert!(r[1].starts_with("ok "), "the agent's own /proc/self: {r:?}");
        assert_eq!(r[2], "ok", "a descendant's own /proc/self: {r:?}");
        assert!(denied(&r[3]), "an outside process's environ: {r:?}");
        assert!(denied(&r[4]), "an outside process's mem: {r:?}");
        assert!(denied(&r[5]), "an outside process's maps: {r:?}");
        assert_eq!(r[6], "ok", "ps-level info: {r:?}");
        assert!(r[7].starts_with("ok"), "/proc as a tree: {r:?}");
        assert!(denied(&r[8]), "/tmp: {r:?}");
        assert!(denied(&r[9]), "/dev/shm: {r:?}");
        assert!(denied(&r[10]), "no write to /proc: {r:?}");
    }

    // Where user namespaces work: the agent's /tmp is its own, empty of the host's entries, with
    // {tmp} still at its path, and the agent's uid unchanged. Elsewhere the probe says why.
    // @spec LNX-TMP-001, LNX-TMP-002, LNX-TMP-003
    pub fn tmp_001_002_003_private_tmp() {
        if let Err(why) = sandbox_linux::privtmp::probe() {
            eprintln!("private /tmp unavailable here ({why}); only the probe was checked");
            return;
        }
        let mut s = session();
        // A grant beneath /tmp turns the private /tmp off (it would hide the grant)...
        let mut spec = s.spec();
        spec.private_tmp = true;
        assert!(
            sandbox_linux::privtmp::conflicts(&spec),
            "scratch is under /tmp"
        );
        // ...so this session's scratch lives elsewhere.
        let outside = tempfile::tempdir_in(std::env::var("HOME").unwrap()).unwrap();
        s.scratch = canon(outside.path());
        let u = unique();
        let host = PathBuf::from(format!("/tmp/mz-host-{u}"));
        std::fs::write(&host, "host").unwrap();
        let mut spec = s.spec();
        spec.private_tmp = true;
        assert!(!sandbox_linux::privtmp::conflicts(&spec));
        let (_st, r) = s.run(
            &spec,
            &format!(
                "create /tmp/mz-own-{u}; read /tmp/mz-own-{u}; read {h}; create {t}/f; uid; ls /tmp",
                h = host.display(),
                t = s.tmp.display()
            ),
        );
        let _ = std::fs::remove_file(&host);
        assert_eq!(&r[0..2], &["ok", "ok"], "its own /tmp: {r:?}");
        assert_eq!(
            r[2], "errno 2",
            "the host's /tmp entries aren't there: {r:?}"
        );
        assert_eq!(r[3], "ok", "{{tmp}} at its path: {r:?}");
        assert_eq!(r[4], format!("ok {}", unsafe { libc::getuid() }), "{r:?}");
        assert!(r[5].starts_with("ok"), "{r:?}");
        let root = sandbox_linux::privtmp::root(&s.tmp);
        assert!(
            root.join(format!("mz-own-{u}")).exists(),
            "kept in the tmp root, not the host's /tmp"
        );
        assert!(!PathBuf::from(format!("/tmp/mz-own-{u}")).exists());
        sandbox_linux::privtmp::remove(&s.tmp);
        assert!(!root.exists(), "removed with the session");
    }

    // @spec LNX-FS-008
    pub fn fs_008_tmpdir() {
        let s = session();
        let (sb, _a) = LinuxSandbox::prepare(&s.spec(), &layers(), Hooks::default()).unwrap();
        assert_eq!(
            sb.env(),
            vec![("TMPDIR".to_string(), s.tmp.display().to_string())]
        );
    }

    // @spec LNX-FS-009
    pub fn fs_009_posix_shm_opt_in() {
        let s = session();
        let mut spec = s.spec();
        spec.posix_shm = true;
        let name = format!("/dev/shm/muzzle-{}", unique());
        let (_st, r) = s.run(&spec, &format!("create {name}"));
        let _ = std::fs::remove_file(&name);
        assert_eq!(r[0], "ok", "{r:?}");
    }

    // @spec LNX-FS-010
    pub fn fs_010_new_ptys_opt_in() {
        let s = session();
        let (_st, r) = s.run(&s.spec(), "openpty");
        assert!(r[0].starts_with("errno"), "off by default: {r:?}");
        let mut spec = s.spec();
        spec.new_ptys = true;
        let (_st, r) = s.run(&spec, "openpty");
        assert_eq!(r[0], "ok", "{r:?}");
    }

    // @spec LNX-UNSAFE-001
    pub fn unsafe_001_available_layers_still_apply() {
        let s = session();
        let mut f = features();
        f.landlock = Err(sandbox_linux::detect::LandlockMissing::NotEnabled);
        let l = check(&f, true).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("f"), b"x").unwrap();
        let r = s.start_with(
            &s.spec(),
            &l,
            &format!(
                "read {}/f; syscall {} 0",
                canon(outside.path()).display(),
                nr(sys::UNSHARE)
            ),
            None,
        );
        wait(r.pid);
        let res = read_results(&r.out);
        assert_eq!(
            res[0], "ok",
            "no filesystem confinement without Landlock: {res:?}"
        );
        assert_eq!(
            errno_of(&res[1]),
            Some(libc::EPERM),
            "seccomp still applies: {res:?}"
        );
        assert!(
            r.applied
                .lost
                .iter()
                .any(|x| x.to_lowercase().contains("filesystem"))
        );
    }

    // -----------------------------------------------------------------------------------------
    // Self-protection

    // @spec LNX-SELF-001
    pub fn self_001_supervisor_nondumpable() {
        let (rd, wr) = {
            let mut p = [0; 2];
            unsafe { libc::pipe(p.as_mut_ptr()) };
            (p[0], p[1])
        };
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let ok =
                make_nondumpable().is_ok() && unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } == 0;
            unsafe {
                libc::write(wr, [u8::from(ok)].as_ptr().cast(), 1);
                libc::sleep(5);
                libc::_exit(0);
            }
        }
        let mut b = [0u8; 1];
        unsafe { libc::read(rd, b.as_mut_ptr().cast(), 1) };
        let environ = std::fs::read(format!("/proc/{pid}/environ"));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        wait(pid);
        assert_eq!(b[0], 1, "PR_SET_DUMPABLE 0");
        // Same uid, but not dumpable: /proc/<pid>/environ is owned by root and unreadable.
        assert!(
            environ.is_err() || environ.unwrap().is_empty(),
            "the environment stayed readable"
        );
    }

    // @spec LNX-SELF-002
    pub fn self_002_no_credential_in_supervisor_argv() {
        let before = std::fs::read("/proc/self/cmdline").unwrap();
        let s = session();
        let mut spec = s.spec();
        spec.provenance
            .insert("write:/x".into(), "user:secret-looking:1:1".into());
        let (_st, _r) = s.run(&spec, "print hi");
        assert_eq!(
            std::fs::read("/proc/self/cmdline").unwrap(),
            before,
            "the sandbox never rewrites the supervisor's argv"
        );
    }

    // -----------------------------------------------------------------------------------------
    // seccomp on the real kernel

    // @spec LNX-SC-002, LNX-SC-003, LNX-SC-005, LNX-SC-006, LNX-SC-007, LNX-SC-008, LNX-SC-009, LNX-SC-011, LNX-SC-013
    pub fn sc_kernel_denials() {
        let s = session();
        let hi = 0xdead_beef_0000_0000u64 as i64;
        let script = [
            format!("syscall {} 0", nr(sys::UNSHARE)),
            "socket 2 2 0".to_string(),
            format!("syscall {} {} {} 0", nr(sys::SOCKET), 2 | hi, 2 | hi),
            format!("syscall {} 8 0", nr(sys::IO_URING_SETUP)),
            format!("syscall {} 16 1", nr(sys::PTRACE)),
            format!("syscall {} 0 0", nr(sys::CLONE3)),
            format!("syscall {} 1 0", nr(sys::PIDFD_OPEN)),
            format!("syscall {} {} 0", nr(sys::CLONE), 0x2000_0000 | 17),
            format!("syscall {} 1 8 0", nr(sys::SECCOMP)),
            format!("truncate {}/f", s.scratch.display()),
            "tiocsti".to_string(),
            format!("syscall {} 0 1 5", nr(sys::SETPRIORITY)),
            format!("syscall {} 0 {} 5", nr(sys::SETPRIORITY), hi | 1),
            format!("syscall {} 0 0 5", nr(sys::SETPRIORITY)),
            "socket 1 1 0".to_string(),
            "socket 2 1 6".to_string(),
        ];
        std::fs::write(s.scratch.join("f"), b"x").unwrap();
        let (_st, r) = s.run(&s.spec(), &script.join("; "));
        let want = [
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::ENOSYS),
            Some(libc::ENOSYS),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            Some(libc::EPERM),
            None,
            None,
            None,
        ];
        for (i, w) in want.iter().enumerate() {
            match w {
                Some(e) => assert_eq!(errno_of(&r[i]), Some(*e), "op {i} `{}`: {r:?}", script[i]),
                None => assert!(r[i].starts_with("ok"), "op {i} `{}`: {r:?}", script[i]),
            }
        }
    }

    // @spec LNX-SC-010
    pub fn sc_010_read_only_truncation_blocked() {
        let s = session();
        let ro = tempfile::tempdir().unwrap();
        let f = canon(ro.path()).join("f");
        std::fs::write(&f, b"precious").unwrap();
        let mut spec = s.spec();
        spec.read.push(canon(ro.path()));
        let (_st, r) = s.run(
            &spec,
            &format!(
                "trunc_ro {}; syscall {} -100 0 0 0",
                f.display(),
                nr(sys::OPENAT2)
            ),
        );
        assert!(denied(&r[0]), "O_RDONLY|O_TRUNC on a read grant: {r:?}");
        assert_eq!(
            std::fs::read(&f).unwrap(),
            b"precious",
            "the file was truncated"
        );
        if layers().landlock_abi.unwrap() < 3 {
            assert_eq!(
                errno_of(&r[1]),
                Some(libc::ENOSYS),
                "openat2 below ABI 3: {r:?}"
            );
        }
    }

    // @spec LNX-SC-012, LNX-SIG-002
    pub fn sc_012_f_setown_below_abi_6() {
        if layers().landlock_abi.unwrap() >= 6 {
            return;
        }
        let s = session();
        let (_st, r) = s.run(
            &s.spec(),
            &format!("socket 1 1 0; syscall {} 3 8 1", nr(sys::FCNTL)),
        );
        assert_eq!(errno_of(&r[1]), Some(libc::EPERM), "{r:?}");
    }

    // @spec LNX-SC-015
    pub fn sc_015_order_and_handshake() {
        let s = session();
        let (st, r) = s.run(
            &s.spec(),
            "status_field NoNewPrivs; status_field Seccomp; status_field Seccomp_filters",
        );
        assert_eq!(exited(st), Some(0));
        assert_eq!(val(&r[0]), "1");
        assert_eq!(val(&r[1]), "2");
        assert_eq!(val(&r[2]), "1", "exactly one filter");
    }

    // -----------------------------------------------------------------------------------------
    // Notification handling and connect

    // @spec LNX-NET-001, LNX-NOTIF-001, LNX-NOTIF-003, LNX-NET-008
    pub fn net_001_proxy_connect_and_port_published() {
        let s = session();
        let port = s.proxy.local_addr().unwrap().port();
        let (_st, r) = s.run(
            &s.spec(),
            &format!("socket 2 1 0; connect 127.0.0.1:{port}; name"),
        );
        assert_eq!(r[1], "ok", "{r:?}");
        let local: u16 = val(&r[2]).rsplit(':').next().unwrap().parse().unwrap();
        assert_eq!(*s.published.lock().unwrap(), vec![local]);
        let ev = s.connects();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0]["dest"], format!("127.0.0.1:{port}"));
        assert_eq!(ev[0]["decision"], "allow");
    }

    // @spec LNX-NET-002, LNX-NET-008, LNX-ADDR-002, LNX-ADDR-003
    pub fn net_002_loopback_ports() {
        let s = session();
        let (_l1, listed) = listener();
        let (_l2, unlisted) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        spec.provenance.insert(
            format!("loopback_ports:{listed}"),
            "user:config.toml:4:20".into(),
        );
        let (_st, r) = s.run(
            &spec,
            &format!(
                "socket 2 1 0; connect 127.0.0.1:{listed}; socket 2 1 0; connect 127.0.0.1:{unlisted}; socket 2 1 0; connect 0.0.0.0:{listed}; socket 2 1 0; connect 127.0.0.2:{listed}"
            ),
        );
        assert_eq!(r[1], "ok", "{r:?}");
        assert_eq!(errno_of(&r[3]), Some(libc::EACCES), "{r:?}");
        assert_eq!(r[5], "ok", "0.0.0.0 connects to loopback: {r:?}");
        assert_ne!(
            errno_of(&r[7]),
            Some(libc::EACCES),
            "127.0.0.2 is loopback (refused by the kernel, not by policy): {r:?}"
        );
        let ev = s.connects();
        let allow = ev
            .iter()
            .find(|e| e["dest"] == format!("127.0.0.1:{listed}"))
            .unwrap();
        assert!(
            allow["rule"]
                .as_str()
                .unwrap()
                .contains("user:config.toml:4:20"),
            "provenance: {allow}"
        );
        let deny = ev
            .iter()
            .find(|e| e["dest"] == format!("127.0.0.1:{unlisted}"))
            .unwrap();
        assert!(deny["decision"].as_str().unwrap().starts_with("deny"));
    }

    // @spec LNX-NET-002, LNX-NET-009, LNX-BIND-001
    pub fn net_009_session_listener_reachable_host_listener_not() {
        let s = session();
        // Free ports for the agent's own servers (taken and released here).
        let free = || listener().1;
        let (p1, p2) = (free(), free());
        let (_host, hostp) = listener();
        let (_st, r) = s.run(
            &s.spec(),
            &format!(
                "socket 2 1 0; bind 127.0.0.1:{p1}; listen; socket 2 1 0; connect 127.0.0.1:{p1}; \
                 socket 2 1 0; bind 0.0.0.0:{p2}; listen; socket 2 1 0; connect 127.0.0.1:{p2}; \
                 socket 2 1 0; connect 127.0.0.1:{hostp}; \
                 socket 2 1 0; bind 127.0.0.1:0; socket 2 1 0; connect 127.0.0.1:{p1}"
            ),
        );
        assert_eq!(r[4], "ok", "own listener: {r:?}");
        assert_eq!(
            r[9], "ok",
            "own wildcard listener (rewritten to loopback): {r:?}"
        );
        assert_eq!(errno_of(&r[11]), Some(libc::EACCES), "host listener: {r:?}");
        assert_eq!(r[15], "ok", "still listening: {r:?}");
        let ev = s.connects();
        let own = ev
            .iter()
            .find(|e| e["dest"] == format!("127.0.0.1:{p1}"))
            .unwrap();
        assert_eq!(own["decision"], "allow");
        assert!(
            own["rule"].as_str().unwrap().contains("session listener"),
            "{own}"
        );
    }

    // @spec LNX-NET-003, LNX-ADDR-001
    pub fn net_003_external_ips_denied() {
        let s = session();
        let (_l, listed) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        let (_st, r) = s.run(
            &spec,
            &format!(
                "socket 2 1 0; connect 1.1.1.1:443; socket 2 1 0; connect 10.0.0.1:80; socket 10 1 0; connect [2606:4700::1111]:443; socket 10 1 0; connect [::ffff:1.1.1.1]:443; socket 10 1 0; connect [::ffff:127.0.0.1]:{listed}"
            ),
        );
        for i in [1, 3, 5, 7] {
            assert_eq!(errno_of(&r[i]), Some(libc::EACCES), "op {i}: {r:?}");
        }
        assert_eq!(r[9], "ok", "mapped loopback: {r:?}");
    }

    // @spec LNX-NET-004
    pub fn net_004_unix_sockets_resolved_once() {
        let s = session();
        let other = tempfile::tempdir().unwrap();
        let other_sock = canon(other.path()).join("s");
        let _o = std::os::unix::net::UnixListener::bind(&other_sock).unwrap();
        let listed_dir = tempfile::tempdir().unwrap();
        let listed = canon(listed_dir.path()).join("docker.sock");
        let _l = std::os::unix::net::UnixListener::bind(&listed).unwrap();
        let mine = s.scratch.join("mine.sock");
        let _m = std::os::unix::net::UnixListener::bind(&mine).unwrap();
        std::os::unix::fs::symlink(&other_sock, s.scratch.join("sneaky.sock")).unwrap();
        let mut spec = s.spec();
        spec.unix_sockets.push(listed.clone());
        let (_st, r) = s.run(
            &spec,
            &format!(
                "socket 1 1 0; connect unix:{m}; socket 1 1 0; connect unix:{l}; socket 1 1 0; connect unix:{o}; socket 1 1 0; connect unix:{w}/sneaky.sock; socket 1 1 0; connect unix:mine.sock",
                m = mine.display(),
                l = listed.display(),
                o = other_sock.display(),
                w = s.scratch.display()
            ),
        );
        assert_eq!(r[1], "ok", "under a write grant: {r:?}");
        assert_eq!(r[3], "ok", "listed: {r:?}");
        assert_eq!(errno_of(&r[5]), Some(libc::EACCES), "elsewhere: {r:?}");
        assert_eq!(
            errno_of(&r[7]),
            Some(libc::EACCES),
            "a symlink in a write grant to a socket elsewhere: {r:?}"
        );
        assert_eq!(r[9], "ok", "relative to the agent's cwd: {r:?}");
    }

    // @spec LNX-NET-005, LNX-NET-006, LNX-NOTIF-006, LNX-NOTIF-007
    pub fn net_005_006_abstract_unspec_restart_family() {
        let s = session();
        let (_l, listed) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        let (_st, r) = s.run(
            &spec,
            &format!(
                "socket 1 1 0; connect abstract:muzzle-x; socket 1 1 0; bind abstract:muzzle-y; socket 2 1 0; connect 127.0.0.1:{listed}; connect 127.0.0.1:{listed}; connect unspec; socket 2 1 0; connect [::1]:{listed}"
            ),
        );
        assert_eq!(
            errno_of(&r[1]),
            Some(libc::EACCES),
            "abstract connect: {r:?}"
        );
        assert_eq!(errno_of(&r[3]), Some(libc::EACCES), "abstract bind: {r:?}");
        assert_eq!(r[5], "ok");
        assert_eq!(
            r[6], "ok",
            "a repeated connect to the same peer returns 0: {r:?}"
        );
        assert_eq!(r[7], "ok", "AF_UNSPEC is performed: {r:?}");
        assert_eq!(
            errno_of(&r[9]),
            Some(libc::EINVAL),
            "family mismatch: {r:?}"
        );
        assert!(
            s.connects().iter().all(|e| e["dest"] != "unspec"),
            "AF_UNSPEC is not audited"
        );
    }

    // @spec LNX-NOTIF-002
    pub fn notif_002_cannot_inspect() {
        let s = session();
        let (_l, listed) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        let (_st, r) = s.run(
            &spec,
            &format!("nondumpable; socket 2 1 0; connect 127.0.0.1:{listed}"),
        );
        assert_eq!(errno_of(&r[2]), Some(libc::EACCES), "{r:?}");
        assert!(
            s.connects()
                .iter()
                .any(|e| e["reason"] == "supervisor_cannot_inspect")
        );
    }

    /// A loopback listener whose backlog is full: further connects hang in SYN_SENT.
    fn black_hole() -> (Vec<std::net::TcpStream>, TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = l.as_raw_fd();
        unsafe { libc::listen(fd, 0) };
        let port = l.local_addr().unwrap().port();
        let mut held = vec![];
        for _ in 0..4 {
            if let Ok(s) = std::net::TcpStream::connect_timeout(
                &format!("127.0.0.1:{port}").parse().unwrap(),
                Duration::from_millis(200),
            ) {
                held.push(s);
            }
        }
        (held, l, port)
    }

    // @spec LNX-NOTIF-004, LNX-FAIL-002
    pub fn notif_004_slow_connects_do_not_stall_denials() {
        let s = session();
        let (_held, _l, hole) = black_hole();
        let mut spec = s.spec();
        spec.loopback_ports.push(hole);
        let hang: Vec<String> = (0..8)
            .map(|_| format!("socket 2 1 0; connect 127.0.0.1:{hole}"))
            .collect();
        let slow = s.start(&spec, &hang.join("; "));
        std::thread::sleep(Duration::from_millis(300));
        let t0 = Instant::now();
        let (_st, r) = s.run(&spec, "socket 2 1 0; connect 1.1.1.1:443");
        let el = t0.elapsed();
        unsafe { libc::kill(slow.pid, libc::SIGKILL) };
        wait(slow.pid);
        assert_eq!(errno_of(&r[1]), Some(libc::EACCES));
        assert!(
            el < Duration::from_millis(1500),
            "a denial waited behind slow connects: {el:?}"
        );
    }

    // @spec LNX-NOTIF-005
    pub fn notif_005_connect_timeout() {
        let s = session();
        let (_held, _l, hole) = black_hole();
        let mut spec = s.spec();
        spec.loopback_ports.push(hole);
        let t0 = Instant::now();
        let (_st, r) = s.run(&spec, &format!("socket 2 1 0; connect 127.0.0.1:{hole}"));
        let el = t0.elapsed();
        assert_eq!(errno_of(&r[1]), Some(libc::ETIMEDOUT), "{r:?}");
        assert!(
            el >= Duration::from_millis(4500) && el < Duration::from_secs(9),
            "{el:?}"
        );
    }

    // @spec LNX-NET-007
    pub fn net_007_degraded_denies_connects() {
        let s = session();
        let (_l, listed) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        let mut r = s.start(
            &spec,
            &format!("sleep 300; socket 2 1 0; connect 127.0.0.1:{listed}; connect unspec"),
        );
        r.sb.supervisor().unwrap().set_degraded(true);
        wait(r.pid);
        let res = read_results(&r.out);
        assert_eq!(errno_of(&res[2]), Some(libc::EACCES), "{res:?}");
        assert_eq!(res[3], "ok", "AF_UNSPEC still performed");
        let c = s.connects_until(|e| e["reason"] == "audit_degraded");
        assert!(c.iter().any(|e| e["reason"] == "audit_degraded"), "{c:?}");
    }

    // -----------------------------------------------------------------------------------------
    // Bind and listen

    // @spec LNX-BIND-001, LNX-BIND-002, LNX-BIND-006, LNX-BIND-007
    pub fn bind_001_002_006_007_loopback_rewrites() {
        let s = session();
        let mut r = s.start(
            &s.spec(),
            "socket 2 1 0; bind 127.0.0.1:0; listen; name; socket 2 1 0; bind 0.0.0.0:0; name; socket 2 1 0; listen; name; sleep 200",
        );
        // The agent reports each step as it goes; wait until the listen has happened.
        let deadline = Instant::now() + Duration::from_secs(10);
        while read_results(&r.out).len() < 6 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let bound = r.sb.supervisor().unwrap().session_bound_ports();
        wait(r.pid);
        let res = read_results(&r.out);
        assert_eq!(&res[1..3], &["ok", "ok"], "{res:?}");
        let p: u16 = val(&res[3]).rsplit(':').next().unwrap().parse().unwrap();
        assert!(bound.contains(&p), "session-bound ports {bound:?} lack {p}");
        assert!(
            val(&res[6]).starts_with("127.0.0.1:"),
            "0.0.0.0 rewritten: {res:?}"
        );
        assert_eq!(res[8], "ok");
        let n = val(&res[9]);
        assert!(
            n.starts_with("127.0.0.1:") && !n.ends_with(":0"),
            "listen without bind binds loopback first: {res:?}"
        );
    }

    // @spec LNX-BIND-003
    pub fn bind_003_v6_wildcard() {
        let s = session();
        let (_st, r) = s.run(&s.spec(), "socket 10 1 0; v6only 1; bind [::]:0; name; socket 10 1 0; v6only 0; bind [::]:0; name");
        assert!(val(&r[3]).starts_with("[::1]:"), "{r:?}");
        assert!(val(&r[7]).starts_with("[::ffff:127.0.0.1]:"), "{r:?}");
    }

    // @spec LNX-BIND-004
    pub fn bind_004_non_loopback_address() {
        let s = session();
        // From getifaddrs, not `hostname -I`: minimal distro images (Arch) lack `hostname`.
        // CI's kernel VMs have only loopback.
        let Some(ip) = non_loopback_ipv4() else {
            eprintln!("skipped: no non-loopback IPv4 address");
            return;
        };
        let (_st, r) = s.run(&s.spec(), &format!("socket 2 1 0; bind {ip}:0"));
        assert_eq!(errno_of(&r[1]), Some(libc::EADDRNOTAVAIL), "{r:?}");
    }

    /// The first non-loopback IPv4 address of an interface on this host.
    fn non_loopback_ipv4() -> Option<String> {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills head; freed below.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return None;
        }
        let mut found = None;
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: cur is a node of the list getifaddrs returned.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null()
                && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET
            {
                // SAFETY: AF_INET addresses are sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_loopback() {
                    found = Some(ip.to_string());
                    break;
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: head came from getifaddrs.
        unsafe { libc::freeifaddrs(head) };
        found
    }

    // @spec LNX-BIND-005
    pub fn bind_005_unix_bind_under_write_grants() {
        let s = session();
        let other = tempfile::tempdir().unwrap();
        let od = canon(other.path());
        std::os::unix::fs::symlink(&od, s.scratch.join("escape")).unwrap();
        let (_st, r) = s.run(
            &s.spec(),
            &format!(
                "socket 1 1 0; bind unix:{w}/srv.sock; socket 1 1 0; bind unix:{o}/srv.sock; socket 1 1 0; bind unix:{w}/escape/x.sock",
                w = s.scratch.display(),
                o = od.display()
            ),
        );
        assert_eq!(r[1], "ok", "{r:?}");
        assert!(s.scratch.join("srv.sock").exists());
        assert_eq!(errno_of(&r[3]), Some(libc::EACCES), "{r:?}");
        assert_eq!(
            errno_of(&r[5]),
            Some(libc::EACCES),
            "parent resolved through a symlink outside: {r:?}"
        );
        assert!(!od.join("x.sock").exists());
    }

    // -----------------------------------------------------------------------------------------
    // Signals

    // @spec LNX-SIG-001, LNX-SIG-002
    pub fn sig_001_only_session_descendants() {
        if layers().landlock_abi.unwrap() >= 6 {
            return;
        }
        let s = session();
        let outsider = Outsider::spawn();
        let (_st, r) = s.run(
            &s.spec(),
            &format!(
                "spawn_sleep 3000; kill_last 15; kill ppid 18; kill {o} 18; kill -1 18; kill 0 18; syscall {tg} {o} {o} 18",
                o = outsider.0,
                tg = nr(sys::TGKILL)
            ),
        );
        let outsider_alive = outsider.alive();
        assert_eq!(r[1], "ok", "own child: {r:?}");
        assert_eq!(errno_of(&r[2]), Some(libc::EPERM), "the supervisor: {r:?}");
        assert_eq!(
            errno_of(&r[3]),
            Some(libc::EPERM),
            "an outside process: {r:?}"
        );
        assert_eq!(errno_of(&r[4]), Some(libc::EPERM), "-1: {r:?}");
        assert_eq!(r[5], "ok", "own process group: {r:?}");
        assert_eq!(errno_of(&r[6]), Some(libc::EPERM), "tgkill outside: {r:?}");
        assert!(outsider_alive);
    }

    /// Thread-directed self-signals keep their thread (`pthread_kill`, Go preemption).
    // @spec LNX-SIG-001
    pub fn sig_001_thread_directed_self_signal() {
        let s = session();
        let (_st, r) = s.run(&s.spec(), "thread_signal");
        assert_eq!(r[0], "ok same-thread", "{r:?}");
    }

    // -----------------------------------------------------------------------------------------
    // Failure

    // @spec LNX-FAIL-001
    pub fn fail_001_closed_listener_fails_trapped_calls() {
        let s = session();
        let (_l, listed) = listener();
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        let mut r = s.start(
            &spec,
            &format!("sleep 300; socket 2 1 0; connect 127.0.0.1:{listed}; bind 127.0.0.1:0"),
        );
        r.sb.supervisor().unwrap().close();
        wait(r.pid);
        let res = read_results(&r.out);
        assert_eq!(errno_of(&res[2]), Some(libc::ENOSYS), "{res:?}");
        assert_eq!(errno_of(&res[3]), Some(libc::ENOSYS), "{res:?}");
    }

    // -----------------------------------------------------------------------------------------
    // PROC tracking on Linux

    // @spec PROC-TRACK-001
    pub fn track_001_enumeration_and_fallback_agree() {
        let s = session();
        let r = s.start(
            &s.spec(),
            "spawn_sleep 2000; spawn_sleep 2000; daemon_sleep 2000; sleep 1500",
        );
        std::thread::sleep(Duration::from_millis(300));
        let mut a =
            children_via_proc_children(r.pid).expect("CONFIG_PROC_CHILDREN is on in the test VMs");
        let mut b = children_via_stat_scan(r.pid);
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!(a.len(), 2, "two direct children");
        let all = descendants_of(r.pid);
        let res = read_results(&r.out);
        let daemon: Pid = val(&res[2]).parse().unwrap();
        // The daemon was re-parented to us (subreaper), so it is not the agent's descendant…
        assert!(!all.contains(&daemon));
        assert!(is_descendant(a[0], r.pid));
        assert!(!is_descendant(unsafe { libc::getpid() }, r.pid));
        for p in all.iter().chain([&daemon, &r.pid]) {
            unsafe { libc::kill(*p, libc::SIGKILL) };
        }
        wait(r.pid);
    }

    // @spec PROC-TRACK-002
    pub fn track_002_reaps_without_blocking() {
        let s = session();
        let r = s.start(&s.spec(), "spawn_sleep 50; exit 7");
        let mut t = LinuxTracker::new(r.pid);
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end && !t.agent_reaped() {
            t.reap();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(t.agent_reaped());
        assert_eq!(t.agent_status().map(exited), Some(Some(7)));
        std::thread::sleep(Duration::from_millis(150));
        t.reap();
        let zombies = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<Pid>().ok())
            .filter(|p| {
                std::fs::read_to_string(format!("/proc/{p}/stat"))
                    .map(|st| {
                        let rest = st.rsplit(')').next().unwrap();
                        let f: Vec<&str> = rest.split_whitespace().collect();
                        f[0] == "Z" && f[1].parse::<Pid>().unwrap() == unsafe { libc::getpid() }
                    })
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(zombies, 0, "orphaned grandchildren are reaped too");
    }

    struct NoHooks;
    impl ShutdownHooks for NoHooks {
        fn stop_new_work(&mut self) {}
        fn close_listener(&mut self) {}
        fn restore_terminal(&mut self) {}
    }

    // @spec PROC-STOP-004, PROC-STOP-005, PROC-STOP-008
    pub fn stop_005_pidfd_verified_kill_until_none_remain() {
        let s = session();
        let r = s.start(
            &s.spec(),
            "ignore 15; spawn_sleep 30000; spawn_sleep 30000; daemon_sleep 30000; sleep 30000",
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while read_results(&r.out).len() < 4 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let res = read_results(&r.out);
        let kids: Vec<Pid> = res
            .iter()
            .take(4)
            .skip(1)
            .map(|l| val(l).parse().unwrap())
            .collect();
        let outsider = Outsider::spawn();
        let mut t = LinuxTracker::new(r.pid);
        assert!(
            !t.signal_verified(outsider.0, 0),
            "an outside process fails verification"
        );
        let rep = shutdown(
            &mut t,
            &mut NoHooks,
            ShutdownConfig {
                grace: Duration::from_millis(200),
                // A killed process may take a while to finish exiting in a slow VM.
                max_rounds: 50 * super::relax(),
                poll: Duration::from_millis(10),
            },
        );
        std::thread::sleep(Duration::from_millis(100));
        let outsider_alive = outsider.alive();
        for k in &kids {
            assert!(
                !alive(*k)
                    || std::fs::read_to_string(format!("/proc/{k}/stat"))
                        .map(|s| s.contains(") Z"))
                        .unwrap_or(true),
                "{k} survived"
            );
        }
        assert!(rep.survivors.is_empty(), "{rep:?}");
        assert!(
            rep.signalled.iter().any(|x| x.signal == libc::SIGKILL),
            "TERM-ignoring processes were killed"
        );
        assert!(outsider_alive, "an outside process was signalled");
    }

    // -----------------------------------------------------------------------------------------
    // Performance

    // @spec LNX-PERF-001
    pub fn perf_001_detect_and_prepare_under_400_us() {
        let s = session();
        let mut v = vec![];
        for _ in 0..200 {
            let t0 = Instant::now();
            let f = detect();
            let l = check(&f, false).unwrap();
            let _ = LinuxSandbox::prepare(&s.spec(), &l, Hooks::default()).unwrap();
            v.push(t0.elapsed());
        }
        v.sort();
        eprintln!("detect + prepare p50 = {:?}", v[v.len() / 2]);
        assert!(v[v.len() / 2] <= Duration::from_micros(400) * super::relax());
    }

    // @spec LNX-PERF-002
    pub fn perf_002_supervised_loopback_connect_under_50_us() {
        let s = session();
        let (l, listed) = listener();
        // Accept and drop, so the backlog never fills.
        std::thread::spawn(move || {
            for c in l.incoming() {
                drop(c);
            }
        });
        let mut spec = s.spec();
        spec.loopback_ports.push(listed);
        // Each probe stays under the default 1024-descriptor limit.
        const N: usize = 300;
        const RUNS: usize = 4;
        let script = vec![format!("socket 2 1 0; time connect 127.0.0.1:{listed}"); N].join("; ");
        let samples = |lines: Vec<String>| -> Vec<u64> {
            lines
                .iter()
                .filter_map(|l| l.split_once(" ns="))
                .map(|(r, ns)| {
                    assert_eq!(r, "ok", "connect failed");
                    ns.parse().unwrap()
                })
                .collect()
        };
        let plain_run = || {
            let out = s.scratch.join(format!("out-{}", unique()));
            let argv = probe_argv(&script);
            let env = vec![
                c("MUZZLE_PROBE=1"),
                c(format!("MUZZLE_PROBE_OUT={}", out.display())),
            ];
            let cmd = Command {
                program: argv[0].clone(),
                argv,
                env,
                cwd: None,
            };
            let sp = spawn(
                &cmd,
                SpawnOptions::default(),
                &mut sandbox_core::proc::spawn::NoSandbox,
            )
            .unwrap();
            wait(sp.pid);
            read_results(&out)
        };
        let (mut sb, mut plain) = (vec![], vec![]);
        for _ in 0..RUNS {
            sb.extend(samples(s.run(&spec, &script).1));
            plain.extend(samples(plain_run()));
        }
        assert_eq!(sb.len(), N * RUNS);
        let q = |v: &mut Vec<u64>, p: f64| {
            v.sort_unstable();
            Duration::from_nanos(v[((v.len() - 1) as f64 * p) as usize])
        };
        let (sb50, pl50) = (q(&mut sb, 0.5), q(&mut plain, 0.5));
        let (sb99, pl99) = (q(&mut sb, 0.99), q(&mut plain, 0.99));
        // Added latency at p99: the supervised p99 less the unsupervised p99 of the same calls.
        let added = sb99.saturating_sub(pl99);
        eprintln!(
            "supervised connect p50 {sb50:?} p99 {sb99:?}; unsupervised p50 {pl50:?} p99 {pl99:?}; added at p99 {added:?} ({} samples)",
            sb.len()
        );
        assert!(added <= Duration::from_micros(50), "added at p99 {added:?}");
    }

    pub fn trials() -> Vec<Trial> {
        macro_rules! t {
            ($f:ident) => {
                Trial::test(stringify!($f), || {
                    $f();
                    Ok(())
                })
            };
        }
        vec![
            t!(det_001_detects_running_kernel),
            t!(fs_002_read_and_write_grants),
            t!(fs_003_missing_paths_skipped_and_listed),
            t!(fs_004_base_grants),
            t!(fs_004_etc_java_entries),
            t!(fs_004_packaged_jdk_config_readable),
            t!(fs_005_only_the_session_pty_slave),
            t!(fs_006_007_011_proc_tree_no_tmp_no_shm),
            t!(tmp_001_002_003_private_tmp),
            t!(fs_008_tmpdir),
            t!(fs_009_posix_shm_opt_in),
            t!(fs_010_new_ptys_opt_in),
            t!(unsafe_001_available_layers_still_apply),
            t!(self_001_supervisor_nondumpable),
            t!(self_002_no_credential_in_supervisor_argv),
            t!(sc_kernel_denials),
            t!(sc_010_read_only_truncation_blocked),
            t!(sc_012_f_setown_below_abi_6),
            t!(sc_015_order_and_handshake),
            t!(net_001_proxy_connect_and_port_published),
            t!(net_002_loopback_ports),
            t!(net_009_session_listener_reachable_host_listener_not),
            t!(net_003_external_ips_denied),
            t!(net_004_unix_sockets_resolved_once),
            t!(net_005_006_abstract_unspec_restart_family),
            t!(notif_002_cannot_inspect),
            t!(notif_004_slow_connects_do_not_stall_denials),
            t!(notif_005_connect_timeout),
            t!(net_007_degraded_denies_connects),
            t!(bind_001_002_006_007_loopback_rewrites),
            t!(bind_003_v6_wildcard),
            t!(bind_004_non_loopback_address),
            t!(bind_005_unix_bind_under_write_grants),
            t!(sig_001_only_session_descendants),
            t!(sig_001_thread_directed_self_signal),
            t!(fail_001_closed_listener_fails_trapped_calls),
            t!(track_001_enumeration_and_fallback_agree),
            t!(track_002_reaps_without_blocking),
            t!(stop_005_pidfd_verified_kill_until_none_remain),
            t!(perf_001_detect_and_prepare_under_400_us).with_ignored_flag(true),
            t!(perf_002_supervised_loopback_connect_under_50_us).with_ignored_flag(true),
        ]
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    muzzle_testkit::main(lnx::trials());
    #[cfg(not(target_os = "linux"))]
    muzzle_testkit::main(vec![]);
}

/// CI's hosted runners and kernel VMs aren't the reference hardware: `MUZZLE_PERF_RELAX=N`
/// multiplies the budgets (CI sets 3, as for `make bench-check`, REL-BENCH-004).
#[cfg(target_os = "linux")]
fn relax() -> u32 {
    std::env::var("MUZZLE_PERF_RELAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}
