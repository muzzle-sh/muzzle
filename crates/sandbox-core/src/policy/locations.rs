//! Resolved locations and integrity of muzzle's own files (POL-LOC).

use std::ffi::CStr;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::paths::{CanonCache, is_within, volume_is_case_insensitive};
use super::{EnvSnapshot, PolicyError};

/// muzzle's own directories, resolved without trusting `$HOME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locations {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    /// The XDG user cache and data dirs behind `{cache_home}` and `{data_home}` (POL-PATH-008).
    pub cache_home: PathBuf,
    pub data_home: PathBuf,
}

impl Locations {
    /// The home directory from the password database entry for the current uid (POL-LOC-001).
    // @spec POL-LOC-001
    pub fn home_from_passwd() -> std::io::Result<PathBuf> {
        let mut buf = vec![0u8; 4096];
        loop {
            // SAFETY: passwd is plain data; getpwuid_r fills it with pointers into buf.
            let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
            let mut out: *mut libc::passwd = std::ptr::null_mut();
            let r = unsafe {
                libc::getpwuid_r(
                    libc::getuid(),
                    &mut pw,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    &mut out,
                )
            };
            if r == libc::ERANGE && buf.len() < 1 << 20 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if r != 0 {
                return Err(std::io::Error::from_raw_os_error(r));
            }
            if out.is_null() || pw.pw_dir.is_null() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no password database entry for this uid",
                ));
            }
            // SAFETY: pw_dir points into buf, NUL-terminated.
            let dir = unsafe { CStr::from_ptr(pw.pw_dir) };
            use std::os::unix::ffi::OsStrExt;
            return Ok(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes())));
        }
    }

    /// Resolve the config, state and cache dirs from `home` and the `XDG_*` variables in `env`
    /// (POL-LOC-002, POL-LOC-003, POL-LOC-007). Never reads `$HOME`.
    // @spec POL-LOC-002, POL-LOC-003, POL-LOC-007, POL-LOC-008, POL-PATH-008
    pub fn resolve(home: &Path, env: &EnvSnapshot) -> Locations {
        // Lexical normalization: `components()` drops repeated separators, `.` components and a
        // trailing separator (macOS's $TMPDIR ends in '/', so "$TMPDIR/x" holds "//").
        let norm = |p: PathBuf| -> PathBuf { p.components().collect() };
        let home = norm(home.to_path_buf());
        let xdg = |var: &str, default: &str| -> PathBuf {
            norm(match env.get(var).map(Path::new) {
                Some(p) if p.is_absolute() => p.to_path_buf(),
                _ => home.join(default),
            })
        };
        let cache_home = xdg("XDG_CACHE_HOME", ".cache");
        Locations {
            home: home.clone(),
            config_dir: xdg("XDG_CONFIG_HOME", ".config").join("muzzle"),
            state_dir: xdg("XDG_STATE_HOME", ".local/state").join("muzzle"),
            cache_dir: cache_home.join("muzzle"),
            cache_home,
            data_home: xdg("XDG_DATA_HOME", ".local/share"),
        }
    }

    /// The dirs muzzle used under its old name, airlock (POL-LEG-001).
    pub fn legacy_dirs(&self) -> [PathBuf; 3] {
        [
            self.config_dir.with_file_name("airlock"),
            self.state_dir.with_file_name("airlock"),
            self.cache_dir.with_file_name("airlock"),
        ]
    }

    /// Fail if any of the dirs, canonicalized, lies inside `project`, `tmp` or a write grant
    /// (POL-LOC-004).
    // @spec POL-LOC-004
    pub fn check_placement(
        &self,
        project: &Path,
        tmp: &Path,
        write_grants: &[PathBuf],
    ) -> Result<(), PolicyError> {
        self.check_placement_with(project, tmp, write_grants, &mut CanonCache::default(), None)
    }

    /// [`Self::check_placement`] reusing a resolution cache and, when known, the volume's case
    /// sensitivity.
    pub(crate) fn check_placement_with(
        &self,
        project: &Path,
        tmp: &Path,
        write_grants: &[PathBuf],
        cache: &mut CanonCache,
        ci: Option<bool>,
    ) -> Result<(), PolicyError> {
        let mut outer: Vec<(String, PathBuf)> = vec![
            (
                format!("{{project}} ({})", project.display()),
                cache.canonicalize(project),
            ),
            (
                format!("{{tmp}} ({})", tmp.display()),
                cache.canonicalize(tmp),
            ),
        ];
        outer.extend(write_grants.iter().map(|g| {
            (
                format!("write grant {}", g.display()),
                cache.canonicalize(g),
            )
        }));
        for (label, dir) in [
            ("config dir", &self.config_dir),
            ("state dir", &self.state_dir),
            ("cache dir", &self.cache_dir),
        ] {
            let canon = cache.canonicalize(dir);
            for (what, o) in &outer {
                if is_within(
                    &canon,
                    o,
                    ci.unwrap_or_else(|| volume_is_case_insensitive(o)),
                ) {
                    return Err(PolicyError {
                        spec: "POL-LOC-004",
                        file: None,
                        line: None,
                        col: None,
                        message: format!(
                            "muzzle's {label} {} lies inside {what}; move it outside writable locations",
                            dir.display()
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// The type an integrity-checked path must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedType {
    Dir,
    File,
}

/// One path that POL-LOC-005 checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityItem {
    pub path: PathBuf,
    pub expected: ExpectedType,
    /// Optional items are skipped when absent; required ones fail when absent.
    pub optional: bool,
}

fn type_name(ft: fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt;
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_file() {
        "regular file"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else {
        "device"
    }
}

/// The password and group databases, as the private-group rule needs them (POL-LOC-009).
pub trait Accounts {
    /// The uid's primary gid and user name.
    fn user(&self, uid: u32) -> Option<(u32, String)>;
    /// The group's member names.
    fn members(&self, gid: u32) -> Option<Vec<String>>;
    /// Whether any password entry other than `uid` has `gid` as its primary group.
    fn primary_for_others(&self, gid: u32, uid: u32) -> bool;
}

/// The system's databases through libc.
pub struct SystemAccounts;

impl Accounts for SystemAccounts {
    fn user(&self, uid: u32) -> Option<(u32, String)> {
        let mut buf = vec![0u8; 16 * 1024];
        // SAFETY: pwd/result are out-params sized by the call; buf outlives their use.
        unsafe {
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            );
            if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
                return None;
            }
            let name = std::ffi::CStr::from_ptr(pwd.pw_name)
                .to_string_lossy()
                .into_owned();
            Some((pwd.pw_gid, name))
        }
    }
    fn members(&self, gid: u32) -> Option<Vec<String>> {
        let mut buf = vec![0u8; 64 * 1024];
        // SAFETY: as above; gr_mem is a NULL-terminated array inside buf.
        unsafe {
            let mut grp: libc::group = std::mem::zeroed();
            let mut result: *mut libc::group = std::ptr::null_mut();
            let rc = libc::getgrgid_r(
                gid,
                &mut grp,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            );
            if rc != 0 || result.is_null() {
                return None;
            }
            let mut out = vec![];
            let mut m = grp.gr_mem;
            while !m.is_null() && !(*m).is_null() {
                out.push(std::ffi::CStr::from_ptr(*m).to_string_lossy().into_owned());
                m = m.add(1);
            }
            Some(out)
        }
    }
    fn primary_for_others(&self, gid: u32, uid: u32) -> bool {
        // SAFETY: the getpwent iteration is process-global; it runs once, at session start,
        // before any thread that reads the password database.
        unsafe {
            libc::setpwent();
            let mut found = false;
            loop {
                let p = libc::getpwent();
                if p.is_null() {
                    break;
                }
                if (*p).pw_gid == gid && (*p).pw_uid != uid {
                    found = true;
                    break;
                }
            }
            libc::endpwent();
            found
        }
    }
}

/// Whether `gid` is `uid`'s private group: its primary group, nobody else's, with no other
/// members (POL-LOC-009).
// @spec POL-LOC-009
fn private_group(db: &dyn Accounts, uid: u32, gid: u32) -> bool {
    let Some((primary, name)) = db.user(uid) else {
        return false;
    };
    primary == gid
        && db
            .members(gid)
            .is_some_and(|m| m.iter().all(|n| *n == name))
        && !db.primary_for_others(gid, uid)
}

/// Verify ownership, mode, symlink status and type of each item (POL-LOC-005, POL-LOC-006).
pub fn check_integrity(items: &[IntegrityItem]) -> Result<(), PolicyError> {
    check_integrity_with(items, &SystemAccounts)
}

/// [`check_integrity`] against the given account databases.
// @spec POL-LOC-005, POL-LOC-006
pub fn check_integrity_with(items: &[IntegrityItem], db: &dyn Accounts) -> Result<(), PolicyError> {
    // SAFETY: getuid has no failure mode.
    let me = unsafe { libc::getuid() };
    for it in items {
        let want = match it.expected {
            ExpectedType::Dir => "directory",
            ExpectedType::File => "regular file",
        };
        let expected = format!(
            "expected owner uid {me}, not world-writable, not group-writable unless the group is yours alone, not a symlink, type {want}"
        );
        let m = match fs::symlink_metadata(&it.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && it.optional => continue,
            Err(e) => {
                return Err(PolicyError {
                    spec: "POL-LOC-005",
                    file: Some(it.path.clone()),
                    line: None,
                    col: None,
                    message: format!("{}: cannot inspect ({e}); {expected}", it.path.display()),
                });
            }
        };
        let ty = type_name(m.file_type());
        let mode = m.permissions().mode() & 0o7777;
        let mode_ok = mode & 0o002 == 0 && (mode & 0o020 == 0 || private_group(db, me, m.gid()));
        let rest_ok = ty == want && m.uid() == me;
        if !(mode_ok && rest_ok) {
            // Only the mode wrong: say how to fix it (POL-LOC-006).
            let fix = if rest_ok {
                format!("; fix with: chmod go-w {}", it.path.display())
            } else {
                String::new()
            };
            return Err(PolicyError {
                spec: "POL-LOC-005",
                file: Some(it.path.clone()),
                line: None,
                col: None,
                message: format!(
                    "{}: integrity check failed: observed owner uid {}, mode {mode:03o}, type {ty}; {expected}{fix}",
                    it.path.display(),
                    m.uid()
                ),
            });
        }
    }
    Ok(())
}

/// The items POL-LOC-005 lists for these locations: config, state and cache dirs, `<cache>/trust`
/// and `config.toml` when present, the trust store, and the managed bundle and signature if
/// configured.
pub fn integrity_items(loc: &Locations, managed_bundle: Option<&Path>) -> Vec<IntegrityItem> {
    let it = |path: PathBuf, expected, optional| IntegrityItem {
        path,
        expected,
        optional,
    };
    let mut v = vec![
        it(loc.config_dir.clone(), ExpectedType::Dir, false),
        it(loc.state_dir.clone(), ExpectedType::Dir, false),
        it(loc.cache_dir.clone(), ExpectedType::Dir, false),
        it(loc.cache_dir.join("trust"), ExpectedType::Dir, true),
        it(loc.config_dir.join("config.toml"), ExpectedType::File, true),
        it(loc.state_dir.join("trust"), ExpectedType::Dir, true),
    ];
    if let Some(b) = managed_bundle {
        let mut sig = b.as_os_str().to_owned();
        sig.push(".minisig");
        v.push(it(b.to_path_buf(), ExpectedType::File, false));
        v.push(it(PathBuf::from(sig), ExpectedType::File, false));
    }
    v
}
