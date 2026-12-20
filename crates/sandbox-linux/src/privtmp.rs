//! A private `/tmp` per session (LNX-TMP): the pre-exec child enters a user and mount
//! namespace and bind-mounts the session's tmp root over `/tmp`, keeping `{tmp}` at its path.
//! Convenience only: containment never depends on it, and where user namespaces are refused
//! `/tmp` stays sealed.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

/// The tmp root of a session whose `{tmp}` is `tmp`: `<{tmp}>.root`.
pub fn root(tmp: &Path) -> PathBuf {
    let mut s = tmp.as_os_str().to_owned();
    s.push(".root");
    PathBuf::from(s)
}

/// Whether a policy grant would be hidden or overridden by a private `/tmp`: one at `/tmp`,
/// above it, or beneath it (a project in `/tmp`), other than the session's `{tmp}`
/// (LNX-TMP-001).
pub fn conflicts(spec: &sandbox_core::spec::SandboxSpec) -> bool {
    let tmp = Path::new("/tmp");
    spec.read
        .iter()
        .chain(&spec.write)
        .any(|g| g != &spec.tmp_dir && (tmp.starts_with(g) || g.starts_with(tmp)))
}

/// Remove a session's tmp root and everything the agent left in its `/tmp` (LNX-TMP-003).
// @spec LNX-TMP-003
pub fn remove(tmp: &Path) {
    let _ = std::fs::remove_dir_all(root(tmp));
}

/// What the child needs, prepared in the supervisor so the child only makes syscalls.
pub struct Plan {
    tmp: CString,
    root: CString,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
}

fn maps() -> (Vec<u8>, Vec<u8>) {
    // SAFETY: getuid and getgid can't fail.
    let (u, g) = unsafe { (libc::getuid(), libc::getgid()) };
    (
        format!("{u} {u} 1\n").into_bytes(),
        format!("{g} {g} 1\n").into_bytes(),
    )
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other)
}

impl Plan {
    /// Create the tmp root (mode 0700) with an empty directory named like `{tmp}`. `{tmp}` must
    /// be a direct child of `/tmp`, so it keeps its path inside the private `/tmp`.
    pub fn new(tmp: &Path) -> io::Result<Plan> {
        let name = match (tmp.parent(), tmp.file_name()) {
            (Some(p), Some(n)) if p == Path::new("/tmp") => n,
            _ => return Err(io::Error::other("{tmp} isn't directly under /tmp")),
        };
        let root = root(tmp);
        let mut b = std::fs::DirBuilder::new();
        b.mode(0o700);
        b.create(&root)?;
        b.create(root.join(name))?;
        let (uid_map, gid_map) = maps();
        Ok(Plan {
            tmp: cstr(tmp)?,
            root: cstr(&root)?,
            uid_map,
            gid_map,
        })
    }

    /// Child side, before `NO_NEW_PRIVS` and Landlock (LNX-TMP-002). Async-signal-safe.
    ///
    /// # Safety
    /// Call only in the single-threaded pre-exec child.
    // @spec LNX-TMP-002
    pub unsafe fn apply(&self) -> Result<(), i32> {
        unsafe {
            enter(&self.uid_map, &self.gid_map)?;
            // Opened inside the new mount namespace: a bind source must be one of its mounts.
            let fd = libc::open(
                self.tmp.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if fd < 0 {
                return Err(errno());
            }
            let r = bind(self.root.as_ptr(), c"/tmp".as_ptr()).and_then(|()| {
                let mut buf = [0u8; 32];
                bind(fd_path(fd, &mut buf), self.tmp.as_ptr())
            });
            libc::close(fd);
            r
        }
    }
}

fn errno() -> i32 {
    // SAFETY: reads this thread's errno.
    unsafe { *libc::__errno_location() }
}

/// `/proc/self/fd/<fd>` in `buf`, NUL-terminated, without allocating.
fn fd_path(fd: i32, buf: &mut [u8; 32]) -> *const libc::c_char {
    const P: &[u8] = b"/proc/self/fd/";
    buf[..P.len()].copy_from_slice(P);
    let mut digits = [0u8; 10];
    let (mut n, mut k) = (fd as u32, 0);
    loop {
        digits[k] = b'0' + (n % 10) as u8;
        k += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..k {
        buf[P.len() + i] = digits[k - 1 - i];
    }
    buf[P.len() + k] = 0;
    buf.as_ptr().cast()
}

unsafe fn write_file(path: &std::ffi::CStr, data: &[u8]) -> Result<(), i32> {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(errno());
        }
        let n = libc::write(fd, data.as_ptr().cast(), data.len());
        let e = errno();
        libc::close(fd);
        if n != data.len() as isize {
            Err(e)
        } else {
            Ok(())
        }
    }
}

unsafe fn bind(src: *const libc::c_char, dst: *const libc::c_char) -> Result<(), i32> {
    // SAFETY: both are NUL-terminated paths.
    if unsafe { libc::mount(src, dst, std::ptr::null(), libc::MS_BIND, std::ptr::null()) } != 0 {
        return Err(errno());
    }
    Ok(())
}

/// The steps a probe failure is reported by.
const STEP_UNSHARE: i32 = 10;
const STEP_MAP: i32 = 11;
const STEP_MOUNT: i32 = 12;

/// Enter a new user and mount namespace mapping only our own ids, with every mount private.
unsafe fn enter(uid_map: &[u8], gid_map: &[u8]) -> Result<(), i32> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
            return Err(errno());
        }
        write_file(c"/proc/self/setgroups", b"deny")?;
        write_file(c"/proc/self/uid_map", uid_map)?;
        write_file(c"/proc/self/gid_map", gid_map)?;
        if libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(errno());
        }
    }
    Ok(())
}

/// Whether a private `/tmp` can be set up here: a forked child performs the same steps on a
/// throwaway bind of `/tmp` onto itself and exits (LNX-TMP-001).
// @spec LNX-TMP-001
pub fn probe() -> Result<(), String> {
    // SAFETY: getuid can't fail.
    if unsafe { libc::getuid() } == 0 {
        return Err("muzzle runs as root".into());
    }
    let (uid_map, gid_map) = maps();
    // SAFETY: the child makes only async-signal-safe syscalls, then `_exit`s.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(STEP_UNSHARE);
            }
            if write_file(c"/proc/self/setgroups", b"deny").is_err()
                || write_file(c"/proc/self/uid_map", &uid_map).is_err()
                || write_file(c"/proc/self/gid_map", &gid_map).is_err()
            {
                libc::_exit(STEP_MAP);
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
                || bind(c"/tmp".as_ptr(), c"/tmp".as_ptr()).is_err()
            {
                libc::_exit(STEP_MOUNT);
            }
            libc::_exit(0);
        }
    }
    let mut status = 0;
    // SAFETY: waiting for our own child.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if errno() != libc::EINTR {
            return Err(format!("waitpid: {}", io::Error::last_os_error()));
        }
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    match code {
        0 => Ok(()),
        STEP_UNSHARE => Err("unprivileged user namespaces are disabled".into()),
        STEP_MAP if apparmor_restricts() => Err(APPARMOR.into()),
        STEP_MAP => Err("the kernel refused the user namespace's id map".into()),
        STEP_MOUNT => Err("the kernel refused a mount in the user namespace".into()),
        _ => Err("the probe failed".into()),
    }
}

/// The reason given when Ubuntu's AppArmor default blocks it (CLI-DOC-007 matches on it).
pub const APPARMOR: &str = "AppArmor restricts unprivileged user namespaces";

fn apparmor_restricts() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|s| s.trim() == "1")
}

/// What the probe's answer depends on: the boot, Ubuntu's restriction switch, muzzle's
/// AppArmor profile (present, and when it last changed) and muzzle's own path, which the
/// profile names. Any change means probing again.
fn cache_key() -> String {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let profile = std::fs::metadata("/etc/apparmor.d/muzzle")
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or("none".to_string(), |d| d.as_nanos().to_string());
    let exe = std::env::current_exe().unwrap_or_default();
    format!(
        "{} {} {} {}",
        read("/proc/sys/kernel/random/boot_id"),
        read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        profile,
        exe.display()
    )
}

fn cache_file(state_dir: &Path) -> PathBuf {
    state_dir.join("private-tmp")
}

/// The probe's result, from the state-dir cache while its key still holds (LNX-TMP-001).
pub fn available(state_dir: &Path) -> Result<(), String> {
    let key = cache_key();
    if let Ok(s) = std::fs::read_to_string(cache_file(state_dir)) {
        let mut l = s.lines();
        if l.next() == Some(key.as_str()) {
            return match l.next() {
                Some("ok") => Ok(()),
                Some(r) => Err(r.trim_start_matches("no ").to_string()),
                None => Err("the probe failed".into()),
            };
        }
    }
    let r = probe();
    let line = match &r {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("no {e}"),
    };
    let _ = std::fs::write(cache_file(state_dir), format!("{key}\n{line}\n"));
    r
}

/// The AppArmor profile that lets `exe` create user namespaces (LNX-TMP-004, CLI-DOC-007).
pub fn apparmor_profile(exe: &Path) -> String {
    format!(
        "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile muzzle {} flags=(unconfined) {{\n  userns,\n\n  include if exists <local/muzzle>\n}}\n",
        exe.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_paths_and_roots() {
        let mut b = [0u8; 32];
        for (fd, want) in [
            (0, "/proc/self/fd/0"),
            (7, "/proc/self/fd/7"),
            (1234, "/proc/self/fd/1234"),
        ] {
            let p = fd_path(fd, &mut b);
            // SAFETY: fd_path NUL-terminates.
            let s = unsafe { std::ffi::CStr::from_ptr(p) };
            assert_eq!(s.to_str().unwrap(), want);
        }
        assert_eq!(
            root(Path::new("/tmp/muzzle-X")),
            Path::new("/tmp/muzzle-X.root")
        );
        assert!(Plan::new(Path::new("/var/tmp/muzzle-X")).is_err());
        // The .deb ships exactly this profile (LNX-TMP-004).
        assert_eq!(
            apparmor_profile(Path::new("/usr/bin/muzzle")),
            include_str!("../../../packaging/nfpm/apparmor-muzzle")
        );
        assert!(
            apparmor_profile(Path::new("/usr/bin/muzzle"))
                .contains("profile muzzle /usr/bin/muzzle flags=(unconfined) {\n  userns,")
        );
    }
}
