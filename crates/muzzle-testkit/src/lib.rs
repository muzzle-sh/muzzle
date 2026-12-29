//! Test harness shared by muzzle's platform crates.
//!
//! Integration tests that exercise kernel enforcement need a real process inside the sandbox.
//! Each test binary built on this kit is also that process: [`main`] first checks for
//! `MUZZLE_PROBE=1` and, if set, runs the probe script given on the command line instead of
//! the tests. Tests start the probe with [`probe_argv`] through the spawn path under test.
//!
//! Tests run one at a time on the main thread, because the supervisor must fork from its main
//! thread (PROC-SPAWN-002) and `PR_SET_PDEATHSIG` is tied to the forking thread.
//!
//! # Probe script
//!
//! Arguments after `--probe` form a script of ops separated by `;`. Each op prints one line:
//! `ok`, `ok <value>`, or `errno <n>`. A failing op does not stop the script. Lines go to the
//! file named by `MUZZLE_PROBE_OUT` when set (spawned agents have no captured stdout),
//! otherwise to stdout.
//!
//! | op | effect |
//! |---|---|
//! | `read P` / `write P` / `create P` / `trunc_ro P` | open `P` read-only, write-only, `O_CREAT\|O_WRONLY`, `O_RDONLY\|O_TRUNC`; a leading `$TMPDIR` in `read`'s `P` is expanded |
//! | `mkdir_ro N` | make `$TMPDIR/N/sub/f` with the file 0444 and both dirs 0555 |
//! | `ls P` | open `P` as a directory and read one entry |
//! | `truncate P` | path-based `truncate(P, 0)` |
//! | `link A B` / `rename A B` | hard link / rename |
//! | `exec P [args…]` | `execv` (only returns on failure) |
//! | `syscall NR [a0…a5]` | raw `syscall`, args decimal or `0x` hex |
//! | `socket D T P` | `socket(D, T, P)`; the fd becomes the current socket |
//! | `connect A` / `bind A` | on the current socket; `A` is `ip:port`, `[ip6]:port`, `unix:PATH`, `abstract:NAME` or `unspec` |
//! | `listen` / `name` / `peer` | `listen(…, 16)`, `getsockname`, `getpeername` |
//! | `kill PID SIG` | `kill` (`PID` may be `ppid`) |
//! | `env NAME` | value of an environment variable |
//! | `fds` | the open descriptors, comma-separated |
//! | `sigmask` / `sigign` | blocked signals / signals with a non-default disposition, comma-separated |
//! | `ids` | `pid,ppid,pgid,sid` |
//! | `tty` | `isatty(0),isatty(1),isatty(2),tcgetpgrp(0)==getpgrp()` |
//! | `spawn_sleep MS` | fork a child that sleeps `MS` ms; prints its pid |
//! | `daemon_sleep MS` | double-fork a grandchild that sleeps `MS` ms; prints its pid |
//! | `sleep MS` / `print TEXT` / `exit N` / `raise SIG` | |
//! | `write_tty TEXT` | write `TEXT` (with `\e`, `\n` escapes) to stdout |
//! | `read_stdin N` | read up to `N` bytes from stdin and print them |
//! | `cwd` / `chdir P` | |
//! | `mach NAME` | macOS: `bootstrap_look_up`, `ok` if the service was found |
//! | `v6only N` | `IPV6_V6ONLY` on the current socket |
//! | `kill_last SIG` | signal the last `spawn_sleep` child |
//! | `ignore SIG` | set `SIG_IGN` for `SIG` (inherited by later children) |
//! | `nondumpable` | Linux: `PR_SET_DUMPABLE 0` |
//! | `tiocsti` | Linux: `ioctl(0, TIOCSTI, "x")` |
//! | `status_field NAME` | Linux: the value of `NAME:` in `/proc/self/status` |
//! | `thread_signal` | Linux: `tgkill` a second thread with `SIGUSR1`; `ok same-thread` if that thread received it |
//! | `sysctl NAME` | macOS: `sysctlbyname` |
//! | `sysctl_mib N…` | macOS: size probe `sysctl(mib, n, NULL, &len)` on the numeric MIB |
//! | `setpriority WHO PRIO` | `setpriority(PRIO_PROCESS, …)`; `WHO` is `self` (0), `ppid` or `last` (the last `spawn_sleep` child) |
//! | `unlink P` / `rmdir P` | |

use std::ffi::{CStr, CString, OsString};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

pub use libtest_mimic::{Arguments, Failed, Trial};

/// Entry point for a test binary: runs the probe when asked to, otherwise the tests,
/// sequentially on the main thread.
pub fn main(tests: Vec<Trial>) -> ! {
    if std::env::var_os("MUZZLE_PROBE").is_some() {
        let args: Vec<String> = std::env::args().collect();
        let script = args
            .iter()
            .position(|a| a == "--probe")
            .map(|i| args[i + 1..].join(" "))
            .unwrap_or_default();
        run_probe(&script);
        std::process::exit(0);
    }
    let mut args = Arguments::from_args();
    args.test_threads = Some(1);
    libtest_mimic::run(&args, tests).exit()
}

/// The argv that starts this binary as a probe running `script`.
pub fn probe_argv(script: &str) -> Vec<CString> {
    let exe = std::env::current_exe().expect("current_exe");
    vec![
        CString::new(exe.as_os_str().as_bytes()).unwrap(),
        CString::new("--probe").unwrap(),
        CString::new(script).unwrap(),
    ]
}

/// The environment entry that turns a test binary into a probe.
pub const PROBE_ENV: (&str, &str) = ("MUZZLE_PROBE", "1");

/// This test binary's path.
pub fn self_exe() -> std::path::PathBuf {
    std::env::current_exe().expect("current_exe")
}

/// Parse probe output into one result per op.
pub fn results(stdout: &str) -> Vec<String> {
    stdout.lines().map(str::to_string).collect()
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn res(r: libc::c_long) -> String {
    if r < 0 {
        format!("errno {}", errno())
    } else {
        "ok".into()
    }
}

fn cs(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn num(s: &str) -> i64 {
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap() as i64
    } else {
        s.parse().unwrap()
    }
}

fn unescape(s: &str) -> Vec<u8> {
    s.replace("\\e", "\x1b")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\s", " ")
        .into_bytes()
}

struct SockAddr {
    storage: libc::sockaddr_storage,
    len: libc::socklen_t,
}

fn sockaddr(spec: &str) -> SockAddr {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len;
    if spec == "unspec" {
        storage.ss_family = libc::AF_UNSPEC as _;
        len = std::mem::size_of::<libc::sa_family_t>() as libc::socklen_t;
        #[cfg(target_os = "macos")]
        {
            storage.ss_len = len as u8;
        }
    } else if let Some(p) = spec
        .strip_prefix("unix:")
        .map(|p| (p, false))
        .or(spec.strip_prefix("abstract:").map(|p| (p, true)))
    {
        let (path, abs) = p;
        let un = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_un) };
        un.sun_family = libc::AF_UNIX as _;
        let off = usize::from(abs);
        for (i, b) in path.bytes().enumerate() {
            un.sun_path[i + off] = b as libc::c_char;
        }
        len = (std::mem::size_of::<libc::sa_family_t>() + off + path.len() + usize::from(!abs))
            as libc::socklen_t;
        #[cfg(target_os = "macos")]
        {
            un.sun_len = len as u8;
        }
    } else {
        let sa: std::net::SocketAddr = spec.parse().expect("socket address");
        match sa {
            std::net::SocketAddr::V4(v4) => {
                let a = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
                a.sin_family = libc::AF_INET as _;
                a.sin_port = v4.port().to_be();
                a.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                #[cfg(target_os = "macos")]
                {
                    a.sin_len = len as u8;
                }
            }
            std::net::SocketAddr::V6(v6) => {
                let a = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
                a.sin6_family = libc::AF_INET6 as _;
                a.sin6_port = v6.port().to_be();
                a.sin6_addr.s6_addr = v6.ip().octets();
                len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                #[cfg(target_os = "macos")]
                {
                    a.sin6_len = len as u8;
                }
            }
        }
    }
    SockAddr { storage, len }
}

/// Format a socket address as `ip:port`, `[ip6]:port` or `unix:PATH`.
fn fmt_addr(s: &libc::sockaddr_storage, len: libc::socklen_t) -> String {
    match s.ss_family as i32 {
        libc::AF_INET => {
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in) };
            format!(
                "{}:{}",
                std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port)
            )
        }
        libc::AF_INET6 => {
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in6) };
            format!(
                "[{}]:{}",
                std::net::Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port)
            )
        }
        libc::AF_UNIX => {
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_un) };
            let n = (len as usize).saturating_sub(
                std::mem::size_of::<libc::sa_family_t>()
                    + if cfg!(target_os = "macos") { 1 } else { 0 },
            );
            // c_char is i8 on some targets and u8 on others (aarch64 Linux).
            #[allow(clippy::unnecessary_cast)]
            let bytes: Vec<u8> = a
                .sun_path
                .iter()
                .take(n)
                .map(|c| *c as u8)
                .take_while(|b| *b != 0)
                .collect();
            format!("unix:{}", String::from_utf8_lossy(&bytes))
        }
        f => format!("family {f}"),
    }
}

fn open_res(path: &str, flags: i32) -> String {
    let fd = unsafe { libc::open(cs(path).as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
    if fd < 0 {
        format!("errno {}", errno())
    } else {
        unsafe { libc::close(fd) };
        "ok".into()
    }
}

fn signal_list(set: &libc::sigset_t) -> String {
    (1..32)
        .filter(|s| unsafe { libc::sigismember(set, *s) } == 1)
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Run one probe script, printing one result line per op.
pub fn run_probe(script: &str) {
    let mut sock: libc::c_int = -1;
    let out_file = std::env::var_os("MUZZLE_PROBE_OUT");
    for op in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let w: Vec<&str> = op.split_whitespace().collect();
        // Written before the op runs for ops that may not return (`exec`, `exit`).
        // `time <op>` appends ` ns=<elapsed>`, timing only the op itself.
        let line = if w[0] == "time" && w.len() > 1 {
            let t0 = std::time::Instant::now();
            let r = run_op(&w[1..], &mut sock);
            let ns = t0.elapsed().as_nanos();
            format!("{r} ns={ns}")
        } else {
            run_op(&w, &mut sock)
        };
        emit(out_file.as_deref(), &line);
    }
}

/// Append one result line to `MUZZLE_PROBE_OUT` (opened per line, so no descriptor stays
/// open between ops) or to stdout.
fn emit(file: Option<&std::ffi::OsStr>, line: &str) {
    match file {
        Some(f) => {
            if let Ok(mut fh) = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(f)
            {
                let _ = writeln!(fh, "{line}");
            }
        }
        None => {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "{line}");
            let _ = o.flush();
        }
    }
}

/// Read the results a probe wrote to `path` (see `MUZZLE_PROBE_OUT`).
pub fn read_results(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|s| results(&s))
        .unwrap_or_default()
}

static LAST_CHILD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
#[cfg(target_os = "linux")]
static RECEIVER_TID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(target_os = "linux")]
extern "C" fn record_receiver(_: libc::c_int) {
    RECEIVER_TID.store(
        unsafe { libc::gettid() },
        std::sync::atomic::Ordering::SeqCst,
    );
}

fn run_op(w: &[&str], sock: &mut libc::c_int) -> String {
    unsafe {
        match w[0] {
            // A leading `$TMPDIR` is replaced with the session's value.
            "read" => match w[1].strip_prefix("$TMPDIR") {
                Some(rest) => open_res(
                    &format!("{}{rest}", std::env::var("TMPDIR").unwrap_or_default()),
                    libc::O_RDONLY,
                ),
                None => open_res(w[1], libc::O_RDONLY),
            },
            "write" => open_res(w[1], libc::O_WRONLY),
            "create" => open_res(w[1], libc::O_WRONLY | libc::O_CREAT),
            "trunc_ro" => open_res(w[1], libc::O_RDONLY | libc::O_TRUNC),
            // Create a pty and open its slave, as pexpect and node-pty do.
            "openpty" => {
                let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                if m < 0 {
                    return format!("errno {}", errno());
                }
                if libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
                    let e = errno();
                    libc::close(m);
                    return format!("errno {e}");
                }
                let name = libc::ptsname(m);
                let r = if name.is_null() {
                    format!("errno {}", errno())
                } else {
                    let sfd = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
                    if sfd < 0 {
                        format!("errno {}", errno())
                    } else {
                        libc::close(sfd);
                        "ok".into()
                    }
                };
                libc::close(m);
                r
            }
            // ttyname of stdin: "ok <name>" or "errno N".
            "ttyname" => {
                let n = libc::ttyname(0);
                if n.is_null() {
                    format!("errno {}", errno())
                } else {
                    format!("ok {}", std::ffi::CStr::from_ptr(n).to_string_lossy())
                }
            }
            "ls" => match std::fs::read_dir(w[1]) {
                Ok(mut d) => match d.next() {
                    Some(Err(e)) => format!("errno {}", e.raw_os_error().unwrap_or(0)),
                    _ => "ok".into(),
                },
                Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(0)),
            },
            "truncate" => res(libc::truncate(cs(w[1]).as_ptr(), 0) as _),
            "link" => res(libc::link(cs(w[1]).as_ptr(), cs(w[2]).as_ptr()) as _),
            "symlink" => res(libc::symlink(cs(w[1]).as_ptr(), cs(w[2]).as_ptr()) as _),
            "mkdir" => res(libc::mkdir(cs(w[1]).as_ptr(), 0o755) as _),
            "rename" => res(libc::rename(cs(w[1]).as_ptr(), cs(w[2]).as_ptr()) as _),
            "exec" => {
                let args: Vec<CString> = w[1..].iter().map(|a| cs(a)).collect();
                let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
                ptrs.push(std::ptr::null());
                libc::execv(args[0].as_ptr(), ptrs.as_ptr());
                format!("errno {}", errno())
            }
            "syscall" => {
                let a: Vec<i64> = w[1..]
                    .iter()
                    .map(|x| num(x))
                    .chain(std::iter::repeat(0))
                    .take(7)
                    .collect();
                let r = libc::syscall(a[0] as _, a[1], a[2], a[3], a[4], a[5], a[6]);
                if r < 0 {
                    format!("errno {}", errno())
                } else {
                    format!("ok {r}")
                }
            }
            "socket" => {
                let fd = libc::socket(num(w[1]) as i32, num(w[2]) as i32, num(w[3]) as i32);
                if fd < 0 {
                    format!("errno {}", errno())
                } else {
                    *sock = fd;
                    "ok".into()
                }
            }
            "connect" => {
                let a = sockaddr(w[1]);
                res(libc::connect(
                    *sock,
                    &a.storage as *const _ as *const libc::sockaddr,
                    a.len,
                ) as _)
            }
            "bind" => {
                let a = sockaddr(w[1]);
                res(libc::bind(
                    *sock,
                    &a.storage as *const _ as *const libc::sockaddr,
                    a.len,
                ) as _)
            }
            "listen" => res(libc::listen(*sock, 16) as _),
            "name" | "peer" => {
                let mut s: libc::sockaddr_storage = std::mem::zeroed();
                let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                let p = &mut s as *mut _ as *mut libc::sockaddr;
                let r = if w[0] == "name" {
                    libc::getsockname(*sock, p, &mut len)
                } else {
                    libc::getpeername(*sock, p, &mut len)
                };
                if r < 0 {
                    format!("errno {}", errno())
                } else {
                    format!("ok {}", fmt_addr(&s, len))
                }
            }
            "kill" => {
                let pid = if w[1] == "ppid" {
                    libc::getppid()
                } else {
                    num(w[1]) as i32
                };
                res(libc::kill(pid, num(w[2]) as i32) as _)
            }
            // The soft and hard open-file limits (PROC-SPAWN-013); `inf` for unlimited.
            "nofile" => {
                let mut r: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) != 0 {
                    format!("errno {}", errno())
                } else {
                    let f = |v: libc::rlim_t| {
                        if v == libc::RLIM_INFINITY {
                            "inf".to_string()
                        } else {
                            v.to_string()
                        }
                    };
                    format!("ok {} {}", f(r.rlim_cur), f(r.rlim_max))
                }
            }
            // Set the soft open-file limit to a number, or to the hard limit with `hard`.
            "setnofile" => {
                let mut r: libc::rlimit = std::mem::zeroed();
                libc::getrlimit(libc::RLIMIT_NOFILE, &mut r);
                r.rlim_cur = if w[1] == "hard" {
                    r.rlim_max
                } else {
                    num(w[1]) as libc::rlim_t
                };
                res(libc::setrlimit(libc::RLIMIT_NOFILE, &r) as _)
            }
            // `mkdirs <dir> <n>`: create `<dir>/x0` … `<dir>/x<n-1>`; the first failure's errno.
            "mkdirs" => {
                let n = num(w[2]);
                let mut r = "ok".to_string();
                for i in 0..n {
                    if let Err(e) = std::fs::create_dir(format!("{}/x{i}", w[1])) {
                        r = format!("errno {}", e.raw_os_error().unwrap_or(-1));
                        break;
                    }
                }
                r
            }
            "env" => match std::env::var_os(w[1]) {
                Some(v) => format!("ok {}", v.to_string_lossy()),
                None => "errno 0".into(),
            },
            "fds" => {
                let fds: Vec<String> = (0..1024)
                    .filter(|fd| libc::fcntl(*fd, libc::F_GETFD) >= 0)
                    .map(|fd| fd.to_string())
                    .collect();
                format!("ok {}", fds.join(","))
            }
            "sigmask" => {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut set);
                format!("ok {}", signal_list(&set))
            }
            "sigign" => {
                let v: Vec<String> = (1..32)
                    .filter(|s| *s != libc::SIGKILL && *s != libc::SIGSTOP)
                    .filter(|s| {
                        let mut old: libc::sigaction = std::mem::zeroed();
                        libc::sigaction(*s, std::ptr::null(), &mut old);
                        old.sa_sigaction != libc::SIG_DFL
                    })
                    .map(|s| s.to_string())
                    .collect();
                format!("ok {}", v.join(","))
            }
            "uid" => format!("ok {}", libc::getuid()),
            "ids" => format!(
                "ok {},{},{},{}",
                libc::getpid(),
                libc::getppid(),
                libc::getpgrp(),
                libc::getsid(0)
            ),
            "tty" => format!(
                "ok {},{},{},{}",
                libc::isatty(0),
                libc::isatty(1),
                libc::isatty(2),
                i32::from(libc::tcgetpgrp(0) == libc::getpgrp())
            ),
            "spawn_sleep" | "daemon_sleep" => {
                let ms = num(w[1]) as u64;
                let mut p = [0i32; 2];
                libc::pipe(p.as_mut_ptr());
                let pid = libc::fork();
                if pid == 0 {
                    if w[0] == "daemon_sleep" {
                        libc::setsid();
                        let g = libc::fork();
                        if g != 0 {
                            libc::write(p[1], &g as *const _ as *const libc::c_void, 4);
                            libc::_exit(0);
                        }
                    } else {
                        let me = libc::getpid();
                        libc::write(p[1], &me as *const _ as *const libc::c_void, 4);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                    libc::_exit(0);
                }
                let mut g = 0i32;
                libc::read(p[0], &mut g as *mut _ as *mut libc::c_void, 4);
                if w[0] == "daemon_sleep" {
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                } else {
                    LAST_CHILD.store(g, std::sync::atomic::Ordering::SeqCst);
                }
                format!("ok {g}")
            }
            "sleep" => {
                std::thread::sleep(std::time::Duration::from_millis(num(w[1]) as u64));
                "ok".into()
            }
            // Hold until the test creates `<path>` (it lives in a dir the sandbox can read), or
            // `<max_ms>` passes: `ok`, or `timeout`. Tests end sessions on events, not clocks.
            "await" => {
                let t0 = std::time::Instant::now();
                let max = std::time::Duration::from_millis(num(w[2]) as u64);
                loop {
                    if std::fs::metadata(w[1]).is_ok() {
                        break "ok".into();
                    }
                    if t0.elapsed() >= max {
                        break "timeout".into();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            "print" => format!("ok {}", w[1..].join(" ")),
            // Run a program to completion: `ok <exit code>`, or the spawn error.
            "run" => match std::process::Command::new(w[1])
                .args(&w[2..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            {
                Ok(st) => format!("ok {}", st.code().unwrap_or(-1)),
                Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
            },
            // A client that sends the proxy no credentials (a plain JVM): `CONNECT <target>` to
            // the proxy named by `HTTPS_PROXY`, ignoring its userinfo; the response's status.
            "proxy_nocreds" => {
                let v = std::env::var("HTTPS_PROXY").unwrap_or_default();
                let hostport = v
                    .trim_start_matches("http://")
                    .rsplit('@')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('/')
                    .to_string();
                use std::io::{Read, Write};
                match std::net::TcpStream::connect(&hostport) {
                    Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(0)),
                    Ok(mut c) => {
                        let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(10)));
                        let t = w[1];
                        let _ = write!(c, "CONNECT {t} HTTP/1.1\r\nHost: {t}\r\n\r\n");
                        let mut b = [0u8; 12];
                        match c.read_exact(&mut b) {
                            Ok(()) => format!("ok {}", String::from_utf8_lossy(&b[9..12])),
                            Err(_) => "ok none".into(),
                        }
                    }
                }
            }
            // A read-only tree as Go's module cache leaves it: `{dir}/sub/f`, file 0444, dirs
            // 0555. `{dir}` is `$TMPDIR/<name>`.
            "mkdir_ro" => {
                use std::os::unix::fs::PermissionsExt;
                let base = std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into());
                let d = std::path::Path::new(&base).join(w[1]);
                let r = (|| -> std::io::Result<()> {
                    std::fs::create_dir_all(d.join("sub"))?;
                    std::fs::write(d.join("sub/f"), b"x")?;
                    let set = |p: &std::path::Path, m| {
                        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))
                    };
                    set(&d.join("sub/f"), 0o444)?;
                    set(&d.join("sub"), 0o555)?;
                    set(&d, 0o555)
                })();
                match r {
                    Ok(()) => format!("ok {}", d.display()),
                    Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(0)),
                }
            }
            // Run the rest of the line in a forked child (a descendant of the agent) and
            // report its result.
            "forked" => {
                let mut p = [0 as libc::c_int; 2];
                if libc::pipe(p.as_mut_ptr()) != 0 {
                    return format!("errno {}", errno());
                }
                match libc::fork() {
                    -1 => format!("errno {}", errno()),
                    0 => {
                        libc::close(p[0]);
                        let mut s2 = -1;
                        let r = run_op(&w[1..], &mut s2);
                        libc::write(p[1], r.as_ptr().cast(), r.len());
                        libc::_exit(0)
                    }
                    pid => {
                        libc::close(p[1]);
                        let mut out = Vec::new();
                        let mut b = [0u8; 512];
                        loop {
                            let n = libc::read(p[0], b.as_mut_ptr().cast(), b.len());
                            if n <= 0 {
                                break;
                            }
                            out.extend_from_slice(&b[..n as usize]);
                        }
                        libc::close(p[0]);
                        let mut st = 0;
                        libc::waitpid(pid, &mut st, 0);
                        String::from_utf8_lossy(&out).into_owned()
                    }
                }
            }
            "exit" => {
                emit(std::env::var_os("MUZZLE_PROBE_OUT").as_deref(), "ok");
                let _ = std::io::stdout().flush();
                libc::_exit(num(w[1]) as i32)
            }
            "raise" => res(libc::raise(num(w[1]) as i32) as _),
            "write_tty" => {
                let b = unescape(&w[1..].join(" "));
                res(libc::write(1, b.as_ptr() as *const libc::c_void, b.len()) as _)
            }
            "read_stdin" => {
                let mut b = vec![0u8; num(w[1]) as usize];
                let n = libc::read(0, b.as_mut_ptr() as *mut libc::c_void, b.len());
                if n < 0 {
                    format!("errno {}", errno())
                } else {
                    format!("ok {}", String::from_utf8_lossy(&b[..n as usize]))
                }
            }
            "cwd" => format!(
                "ok {}",
                std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            "chdir" => res(libc::chdir(cs(w[1]).as_ptr()) as _),
            #[cfg(target_os = "macos")]
            "mach" => mach_lookup(w[1]),
            "v6only" => {
                let v: libc::c_int = num(w[1]) as i32;
                res(libc::setsockopt(
                    *sock,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &v as *const _ as *const libc::c_void,
                    4,
                ) as _)
            }
            "kill_last" => res(libc::kill(
                LAST_CHILD.load(std::sync::atomic::Ordering::SeqCst),
                num(w[1]) as i32,
            ) as _),
            "ignore" => {
                libc::signal(num(w[1]) as i32, libc::SIG_IGN);
                "ok".into()
            }
            #[cfg(target_os = "linux")]
            "nondumpable" => res(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) as _),
            #[cfg(target_os = "linux")]
            "tiocsti" => {
                let c = b'x';
                res(libc::ioctl(0, libc::TIOCSTI, &c) as _)
            }
            #[cfg(target_os = "linux")]
            "status_field" => {
                let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                match s
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("{}:", w[1])))
                {
                    Some(v) => format!("ok {}", v.trim()),
                    None => "errno 0".into(),
                }
            }
            #[cfg(target_os = "linux")]
            "thread_signal" => {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = record_receiver as extern "C" fn(libc::c_int) as usize;
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
                let (tx, rx) = std::sync::mpsc::channel();
                let h = std::thread::spawn(move || {
                    tx.send(libc::gettid()).unwrap();
                    let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
                    while RECEIVER_TID.load(std::sync::atomic::Ordering::SeqCst) == 0
                        && std::time::Instant::now() < end
                    {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                });
                let tid = rx.recv().unwrap();
                let r = libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, libc::SIGUSR1);
                h.join().unwrap();
                let got = RECEIVER_TID.load(std::sync::atomic::Ordering::SeqCst);
                if r < 0 {
                    format!("errno {}", errno())
                } else if got == tid {
                    "ok same-thread".into()
                } else {
                    format!("ok other-thread {got}")
                }
            }
            #[cfg(target_os = "macos")]
            "sysctl" => {
                let mut buf = [0u8; 256];
                let mut len = buf.len();
                res(libc::sysctlbyname(
                    cs(w[1]).as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                ) as _)
            }
            #[cfg(target_os = "macos")]
            "sysctl_mib" => {
                let mut mib: Vec<libc::c_int> =
                    w[1..].iter().map(|n| num(n) as libc::c_int).collect();
                let mut len: libc::size_t = 0;
                res(libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    std::ptr::null_mut(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                ) as _)
            }
            "setpriority" => {
                let who = match w[1] {
                    "self" => 0,
                    "ppid" => libc::getppid(),
                    "last" => LAST_CHILD.load(std::sync::atomic::Ordering::SeqCst),
                    n => num(n) as libc::pid_t,
                };
                res(libc::setpriority(libc::PRIO_PROCESS, who as _, num(w[2]) as libc::c_int) as _)
            }
            "unlink" => res(libc::unlink(cs(w[1]).as_ptr()) as _),
            "rmdir" => res(libc::rmdir(cs(w[1]).as_ptr()) as _),
            other => format!("bad op {other}"),
        }
    }
}

#[cfg(target_os = "macos")]
fn mach_lookup(name: &str) -> String {
    unsafe extern "C" {
        static bootstrap_port: libc::mach_port_t;
        fn bootstrap_look_up(
            bp: libc::mach_port_t,
            name: *const libc::c_char,
            sp: *mut libc::mach_port_t,
        ) -> libc::c_int;
    }
    let mut port: libc::mach_port_t = 0;
    let r = unsafe { bootstrap_look_up(bootstrap_port, cs(name).as_ptr(), &mut port) };
    if r == 0 {
        "ok".into()
    } else {
        format!("errno {r}")
    }
}

/// `CStr` view helper for tests.
pub fn c(s: &str) -> CString {
    cs(s)
}

/// Lossy conversion helper.
pub fn os(s: &CStr) -> OsString {
    OsString::from(std::ffi::OsStr::from_bytes(s.to_bytes()))
}
