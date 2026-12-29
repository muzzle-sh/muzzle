//! SBPL profile generation (MAC-BASE, MAC-FS, MAC-NET). Pure: the same inputs always produce
//! the same text (MAC-SLOT-005).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// More entries than this in a temp folder and it stays sealed: the profile would grow without
/// bound (MAC-FS-008, MAC-FS-009).
pub const MAX_ENTRIES: usize = 4096;

use sandbox_core::spec::SandboxSpec;

/// The MAC base sysctl list: exact names.
pub const SYSCTL_NAMES: &[&str] = &[
    "hw.ncpu",
    "hw.activecpu",
    "hw.physicalcpu",
    "hw.logicalcpu",
    "hw.memsize",
    "hw.pagesize",
    "hw.cachelinesize",
    "kern.osversion",
    "kern.osrelease",
    "kern.ostype",
    "kern.osproductversion",
    // uname(3), so `uname` and Node's `os` module.
    "kern.version",
    "hw.machine",
    "kern.argmax",
    "kern.hostname",
    "kern.boottime",
    "kern.maxfilesperproc",
    "sysctl.proc_translated",
    "vm.footprint_suppressed_changed",
    // libSystem reads these at every process start.
    "hw.pagesize_compat",
    "kern.osvariant_status",
    "machdep.ptrauth_enabled",
];

/// The MAC base sysctl list: prefixes.
pub const SYSCTL_PREFIXES: &[&str] = &["hw.optional.", "hw.perflevel", "machdep.cpu."];

/// The interface list `getifaddrs(3)` reads (`NET_RT_IFLIST`, `NET_RT_IFLIST2`), and no other
/// `net.routetable` name: routes and the ARP cache stay closed (MAC-BASE-018).
pub const SYSCTL_IFLIST_REGEX: &str = r"^net\.routetable\.0\.[0-9]+\.(3|6)\.[0-9]+$";

/// The mach-lookup allowlist (MAC-BASE-012).
pub const MACH_ALLOW: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.system.notification_center",
    "com.apple.system.logger",
    "com.apple.logd",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.cfprefsd.daemon",
    "com.apple.cfprefsd.agent",
    "com.apple.FSEvents",
    "com.apple.SystemConfiguration.configd",
];

/// Setuid/setgid binaries whose exec is denied (MAC-BASE-003).
pub const SETUID_DENY: &[&str] = &[
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/usr/bin/login",
    "/usr/bin/newgrp",
    "/usr/bin/at",
    "/usr/bin/atq",
    "/usr/bin/atrm",
    "/usr/bin/batch",
    "/usr/bin/crontab",
];

/// Where the dyld shared cache lives across supported macOS versions.
pub const DYLD_CACHE_CANDIDATES: &[&str] = &[
    "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
    "/System/Cryptexes/OS/System/Library/dyld",
    "/private/var/db/dyld",
];

const XCODE: &str = "/Applications/Xcode.app";

/// Where `xcode-select -s` records the selected developer dir.
const XCODE_SELECT_LINK: &str = "/private/var/db/xcode_select_link";

/// The Xcode bundles of the selected developer dir: for the target of `select_link` and for
/// `developer_dir` (the inherited `DEVELOPER_DIR`), the nearest ancestor of the canonical path
/// named `*.app` that contains `Contents/Developer`. Anything else adds nothing, so
/// `DEVELOPER_DIR` can't widen the profile beyond an Xcode bundle.
// @spec MAC-FS-007
pub fn xcode_bundles(select_link: &Path, developer_dir: Option<&Path>) -> Vec<PathBuf> {
    let bundle_of = |p: &Path| -> Option<PathBuf> {
        let c = std::fs::canonicalize(p).ok()?;
        c.ancestors()
            .find(|a| {
                a.extension().is_some_and(|e| e == "app") && a.join("Contents/Developer").is_dir()
            })
            .map(Path::to_path_buf)
    };
    let mut out: Vec<PathBuf> = vec![];
    for b in std::iter::once(select_link)
        .chain(developer_dir)
        .filter_map(bundle_of)
    {
        if !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

/// Base read grants that are directory trees (MAC-FS-003).
const BASE_READ_TREES: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Apple",
    // Installed framework bundles, no secrets: python.org's Python (`/usr/local/bin/python3`
    // resolves here and exec is checked on the target), R, Mono.
    "/Library/Frameworks",
    "/private/var/db/timezone",
    "/Library/Developer/CommandLineTools",
    // The system Ruby's gems and site dir: RubyGems reads them at load (MAC-FS-011).
    "/Library/Ruby",
];

/// Base read grants under `/private/etc` (MAC-FS-003).
const BASE_ETC: &[&str] = &[
    "hosts",
    "passwd",
    "group",
    "localtime",
    "ssl",
    "resolv.conf",
    "services",
    "protocols",
    // Python's mimetypes stats it, then fails if the open is denied.
    "apache2/mime.types",
];

/// Base write grants on devices (MAC-FS-004).
const BASE_DEV_WRITE: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
];

const MDNS: &str = "/private/var/run/mDNSResponder";

/// Host facts the base grants depend on. Fixed per machine, never per session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// `/opt/homebrew` on Apple Silicon, `/usr/local` on Intel.
    pub homebrew: PathBuf,
    /// Xcode bundles granted as read and exec trees (MAC-FS-003, MAC-FS-007).
    pub xcode_bundles: Vec<PathBuf>,
    /// The dyld shared-cache directories present on this OS.
    pub dyld_cache_dirs: Vec<PathBuf>,
    /// The canonical Darwin per-user temp dir (`confstr(_CS_DARWIN_USER_TEMP_DIR)`), for
    /// xcrun's cache (MAC-BASE-015).
    pub user_temp: Option<PathBuf>,
}

impl Host {
    fn detect_without_temp(developer_dir: Option<&Path>) -> Host {
        let homebrew = if cfg!(target_arch = "aarch64") {
            "/opt/homebrew"
        } else {
            "/usr/local"
        };
        let dyld_cache_dirs = DYLD_CACHE_CANDIDATES
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .collect();
        Host {
            homebrew: homebrew.into(),
            xcode_bundles: {
                let mut b: Vec<PathBuf> = Some(PathBuf::from(XCODE))
                    .filter(|x| x.is_dir())
                    .into_iter()
                    .collect();
                for x in xcode_bundles(Path::new(XCODE_SELECT_LINK), developer_dir) {
                    if !b.contains(&x) {
                        b.push(x);
                    }
                }
                b
            },
            dyld_cache_dirs,
            user_temp: None,
        }
    }
    /// Detect the current host, resolving the Darwin user temp dir afresh. No inherited
    /// `DEVELOPER_DIR`: only `xcode-select`'s choice.
    pub fn detect() -> Host {
        Host {
            user_temp: darwin_user_temp(),
            ..Host::detect_without_temp(None)
        }
    }
}

impl Host {
    /// [`Host::detect`], with the Darwin user temp dir read from `<state dir>/darwin-user-temp`
    /// when the cached value still holds, since the first `confstr` in a process costs
    /// 0.6–1.1 ms (MAC-BASE-016).
    // @spec MAC-BASE-016
    /// `developer_dir` is the inherited `DEVELOPER_DIR` (MAC-FS-007).
    pub fn detect_cached(state_dir: &Path, developer_dir: Option<&Path>) -> Host {
        let cache = state_dir.join("darwin-user-temp");
        let cached = std::fs::read(&cache)
            .ok()
            .map(|b| PathBuf::from(std::ffi::OsString::from_vec(b)))
            .filter(|p| valid_user_temp(p));
        let user_temp = cached.or_else(|| {
            let t = darwin_user_temp()?;
            let _ = write_cache(&cache, &t);
            Some(t)
        });
        Host {
            user_temp,
            ..Host::detect_without_temp(developer_dir)
        }
    }
}

use std::os::unix::ffi::OsStringExt;

/// The canonical Darwin per-user temp dir as [`Host::detect_cached`] will resolve it, without
/// writing the cache: for the session-start snapshot thread (MAC-FS-009).
pub fn user_temp_cached(state_dir: &Path) -> Option<PathBuf> {
    std::fs::read(state_dir.join("darwin-user-temp"))
        .ok()
        .map(|b| PathBuf::from(std::ffi::OsString::from_vec(b)))
        .filter(|p| valid_user_temp(p))
        .or_else(darwin_user_temp)
}

/// A cached user temp dir is used only while it is a real directory owned by this uid under
/// `/private/var/folders`.
fn valid_user_temp(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    p.starts_with("/private/var/folders")
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.file_type().is_dir() && m.uid() == unsafe { libc::getuid() })
}

fn write_cache(path: &Path, value: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(value.as_os_str().as_bytes())?;
    drop(f);
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(target_os = "macos")]
fn darwin_user_temp() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; 1024];
    // SAFETY: the buffer and its length are valid.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n == 0 || n > buf.len() {
        return None;
    }
    let p = Path::new(std::ffi::OsStr::from_bytes(&buf[..n - 1]));
    p.canonicalize().ok()
}

#[cfg(not(target_os = "macos"))]
fn darwin_user_temp() -> Option<PathBuf> {
    None
}

/// Per-slot values. Fixed for a slot, so the profile is cacheable (MAC-SLOT-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotValues {
    pub proxy_port: u16,
    pub tmp_dir: PathBuf,
    pub marker: PathBuf,
}

/// The result of generation: the profile and the grants it omitted (MAC-FS-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub text: String,
    pub skipped: Vec<PathBuf>,
}

/// Escape `s` as an SBPL string literal, including the quotes.
pub fn sbpl_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    // Fast path: nothing to escape (almost every path; MAC-PERF-002 emits thousands).
    if !s
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        out.push_str(s);
        out.push('"');
        return out;
    }
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ps(p: &Path) -> String {
    sbpl_string(&p.to_string_lossy())
}

fn subpaths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> String {
    paths
        .into_iter()
        .map(|p| format!(" (subpath {})", ps(p)))
        .collect()
}

/// The per-user temp dir `t`: new entries only, when its snapshot is usable (MAC-FS-009);
/// xcrun's cache never writable (MAC-FS-010) and readable last (MAC-BASE-015).
// @spec MAC-FS-009, MAC-FS-010, MAC-BASE-015
fn user_temp_rules(
    line: &mut impl FnMut(String),
    t: &Path,
    spec: &SandboxSpec,
    read: &[PathBuf],
    write: &[PathBuf],
) {
    let usable = spec.user_temp_existing.as_ref().filter(|e| {
        e.len() <= MAX_ENTRIES
            // Entries of another dir would seal the wrong paths: fail closed.
            && e.iter().all(|p| p.parent() == Some(t))
            && !read.iter().chain(write).any(|g| t.starts_with(g))
    });
    if let Some(existing) = usable {
        line(
            "; The per-user temp dir: new entries only; what was there at start stays sealed"
                .into(),
        );
        line(format!(
            "(allow file-read* file-write* process-exec* (subpath {}))",
            ps(t)
        ));
        line(format!(
            "(deny file-read* file-write* process-exec* (with no-log) (literal {}){})",
            ps(t),
            subpaths(existing.iter().map(PathBuf::as_path))
        ));
        line(format!(
            "(deny file-write-create (with no-log) (require-all (subpath {}) (require-not (vnode-type REGULAR-FILE DIRECTORY))))",
            ps(t)
        ));
    }
    let db = t.join("xcrun_db");
    line("; xcrun's tool-path cache: never writable; read only, after the denies above".into());
    line(format!(
        "(deny file-write* (with no-log) (literal {}))",
        ps(&db)
    ));
    line(format!("(allow file-read* (literal {}))", ps(&db)));
}

/// Generate the profile.
// @spec MAC-BASE-001, MAC-BASE-002, MAC-BASE-003, MAC-BASE-004, MAC-BASE-005, MAC-BASE-006, MAC-BASE-007, MAC-BASE-008, MAC-BASE-009, MAC-BASE-010, MAC-BASE-011, MAC-BASE-012, MAC-BASE-014, MAC-BASE-015, MAC-BASE-017
// @spec MAC-FS-001, MAC-FS-002, MAC-FS-003, MAC-FS-004, MAC-FS-005, MAC-FS-006, MAC-FS-008, MAC-FS-011, MAC-NET-001, MAC-NET-002, MAC-NET-003, MAC-NET-004, MAC-NET-005, MAC-SLOT-005
// @spec MAC-ESC-001, MAC-ESC-002, MAC-ESC-003, MAC-ESC-004, MAC-ESC-005
pub fn generate(spec: &SandboxSpec, slot: &SlotValues, host: &Host) -> Profile {
    let mut skipped = vec![];
    let mut present = |paths: &[PathBuf]| -> Vec<PathBuf> {
        let mut out = vec![];
        for p in paths {
            if p.exists() {
                out.push(p.clone());
            } else {
                skipped.push(p.clone());
            }
        }
        out
    };
    let read = present(&spec.read);
    let write = present(&spec.write);
    // Writable trees: policy write grants plus the slot's temp dir.
    let mut writable: Vec<&Path> = write.iter().map(PathBuf::as_path).collect();
    writable.push(&slot.tmp_dir);

    let mut t = String::new();
    let mut line = |s: String| {
        t.push_str(&s);
        t.push('\n');
    };
    line("(version 1)".into());
    line("(deny default)".into());
    line("; Noisy probes: denied by default anyway; keep them out of the log. Later grants override.".into());
    line("(deny file-read* file-write* (with no-log) (subpath \"/private/var/folders\") (literal \"/dev/dtracehelper\"))".into());
    line("(deny sysctl-read (with no-log) (sysctl-name \"kern.bootargs\") (sysctl-name \"security.mac.lockdown_mode_state\") (sysctl-name \"hw.ephemeral_storage\"))".into());

    line("; Base operations".into());
    line("(allow process-fork)".into());
    line("(allow signal (target same-sandbox))".into());
    line("(allow process-info* (target self))".into());
    line("(allow process-info* (target same-sandbox))".into());
    line("(allow file-read-metadata)".into());
    line("(allow file-read* (literal \"/\"))".into());
    // ttyname lists /dev to find the terminal's name; names only (MAC-BASE-017).
    line("(allow file-read-data (literal \"/dev\"))".into());
    line("(allow system-socket)".into());
    line(
        "(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/ptmx\") (literal \"/dev/null\") (regex #\"^/dev/ttys[0-9]+$\"))"
            .into(),
    );
    let mut sys = String::from("(allow sysctl-read");
    for n in SYSCTL_NAMES {
        let _ = write!(sys, " (sysctl-name {})", sbpl_string(n));
    }
    for n in SYSCTL_PREFIXES {
        let _ = write!(sys, " (sysctl-name-prefix {})", sbpl_string(n));
    }
    // @spec MAC-BASE-018
    let _ = write!(sys, " (sysctl-name-regex #\"{SYSCTL_IFLIST_REGEX}\")");
    sys.push(')');
    line(sys);
    // `nice` and zsh's background-job nice(5) on the process itself only (MAC-BASE-019).
    // @spec MAC-BASE-019
    line("(allow system-sched (target self))".into());
    line("(allow user-preference-read)".into());
    line("(allow ipc-posix-sem*)".into());
    if spec.posix_shm {
        line("(allow ipc-posix-shm*)".into());
    }
    let mut mach = String::from("(allow mach-lookup");
    for n in MACH_ALLOW {
        let _ = write!(mach, " (global-name {})", sbpl_string(n));
    }
    mach.push(')');
    line(mach);

    line("; Base filesystem".into());
    let mut trees: Vec<PathBuf> = BASE_READ_TREES.iter().map(PathBuf::from).collect();
    trees.push(host.homebrew.clone());
    trees.extend(host.xcode_bundles.iter().cloned());
    trees.extend(host.dyld_cache_dirs.iter().cloned());
    let mut base = format!(
        "(allow file-read* process-exec*{}",
        subpaths(trees.iter().map(PathBuf::as_path))
    );
    for e in BASE_ETC {
        let _ = write!(
            base,
            " (literal {})",
            sbpl_string(&format!("/private/etc/{e}"))
        );
    }
    let _ = write!(base, " (subpath {})", sbpl_string("/private/etc/ssl"));
    let _ = write!(
        base,
        " (literal {})",
        sbpl_string("/private/var/db/xcode_select_link")
    );
    base.push(')');
    line(base);
    let devs: String = BASE_DEV_WRITE
        .iter()
        .map(|d| format!(" (literal {})", sbpl_string(d)))
        .collect();
    line(format!("(allow file-read* file-write*{devs})"));
    if let Some(t) = &host.user_temp {
        user_temp_rules(&mut line, t, spec, &read, &write);
    }

    // @spec MAC-FS-008
    let tmp = Path::new("/private/tmp");
    if let Some(existing) = &spec.tmp_existing
        && !read.iter().chain(&write).any(|g| tmp.starts_with(g))
    {
        line("; /tmp: new entries only; what was there at start stays sealed".into());
        line(format!(
            "(allow file-read* file-write* process-exec* (subpath {}))",
            ps(tmp)
        ));
        // `(with no-log)`: a plain deny under `(deny default)` is dropped (MAC-NET-007).
        line(format!(
            "(deny file-read* file-write* process-exec* (with no-log) (literal {}){})",
            ps(tmp),
            subpaths(existing.iter().map(PathBuf::as_path))
        ));
        line(format!(
            "(deny file-write-create (with no-log) (require-all (subpath {}) (require-not (vnode-type REGULAR-FILE DIRECTORY))))",
            ps(tmp)
        ));
    }

    line("; Policy grants".into());
    for p in &read {
        line(format!(
            "(allow file-read* process-exec* (subpath {}))",
            ps(p)
        ));
    }
    for p in &write {
        line(format!(
            "(allow file-read* file-write* process-exec* (subpath {}))",
            ps(p)
        ));
    }

    line("; Network".into());
    // @spec MAC-NET-007
    if let Some(closed) = &spec.loopback_closed {
        line("(allow network-outbound (remote tcp \"localhost:*\"))".into());
        if !closed.is_empty() {
            // A plain deny here is dropped as redundant with `(deny default)` and the wildcard
            // allow wins (verified); `(with no-log)` keeps it.
            let mut deny = String::from("(deny network-outbound (with no-log)");
            for p in closed {
                let _ = write!(deny, " (remote tcp \"localhost:{p}\")");
            }
            deny.push(')');
            line(deny);
        }
    }
    let mut out = format!(
        "(allow network-outbound (remote tcp \"localhost:{}\")",
        slot.proxy_port
    );
    for p in &spec.loopback_ports {
        let _ = write!(out, " (remote tcp \"localhost:{p}\")");
    }
    for s in &spec.unix_sockets {
        let _ = write!(out, " (remote unix-socket (path-literal {}))", ps(s));
    }
    for w in &writable {
        let _ = write!(out, " (remote unix-socket (subpath {}))", ps(w));
    }
    out.push(')');
    line(out);
    let mut bind = String::from("(allow network-bind network-inbound (local tcp \"localhost:*\")");
    for w in &writable {
        let _ = write!(bind, " (local unix-socket (subpath {}))", ps(w));
    }
    bind.push(')');
    line(bind);

    line("; Denies: after every allow, so they win".into());
    line("(deny user-preference-write)".into());
    for b in SETUID_DENY {
        line(format!("(deny process-exec* (literal {}))", sbpl_string(b)));
    }
    line(format!(
        "(deny file-read* file-write* (literal {}))",
        sbpl_string(MDNS)
    ));
    line(format!(
        "(deny network-outbound (remote unix-socket (path-literal {})))",
        sbpl_string(MDNS)
    ));
    for p in &spec.deny {
        line(format!("(deny file-read* file-write* (subpath {}))", ps(p)));
    }
    // @spec DASH-SEC-001
    for p in &spec.deny_connect {
        line(format!("(deny file-read* file-write* (subpath {}))", ps(p)));
        line(format!(
            "(deny network-outbound (remote unix-socket (subpath {})))",
            ps(p)
        ));
    }
    for p in &spec.deny_write {
        line(format!("(deny file-write* file-link (subpath {}))", ps(p)));
    }
    // The slot dir lies inside the protected state dir, so its grants must follow that deny
    // (MAC-FS-005).
    line("; Slot grants: after the denies, which cover the state dir holding them".into());
    line(format!(
        "(allow file-read* file-write* (subpath {}))",
        ps(&slot.tmp_dir)
    ));
    line("; Slot marker: sandbox_check on it identifies this slot's processes".into());
    line(format!("(allow file-read* (literal {}))", ps(&slot.marker)));
    if spec.new_ptys {
        line("; [terminal] new_ptys: the agent may create ptys and open their slaves".into());
        line("(allow pseudo-tty)".into());
        line(
            "(allow file-read* file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))"
                .into(),
        );
    }
    Profile { text: t, skipped }
}
