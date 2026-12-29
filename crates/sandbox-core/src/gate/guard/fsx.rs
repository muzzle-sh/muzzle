//! Directory-handle file operations: every operation is relative to a pinned directory, with
//! `O_NOFOLLOW` on the final component (GATE-GRD-005).

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path};

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// A pinned directory handle.
pub struct Dir(OwnedFd);

pub enum Kind {
    File { mode: u32 },
    Link,
    Dir,
    Other,
}

impl Dir {
    pub fn open(path: &Path) -> io::Result<Dir> {
        let p = cstr(path.as_os_str())?;
        let fd = check(unsafe { libc::open(p.as_ptr(), DIR_FLAGS) })?;
        Ok(Dir(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
    pub fn sub(&self, name: &OsStr) -> io::Result<Dir> {
        let n = cstr(name)?;
        let fd = check(unsafe { libc::openat(self.fd(), n.as_ptr(), DIR_FLAGS) })?;
        Ok(Dir(unsafe { OwnedFd::from_raw_fd(fd) }))
    }
    /// Walk a relative path, never following a symlink.
    pub fn walk(&self, rel: &Path) -> io::Result<Dir> {
        let mut d = self.sub(OsStr::new("."))?;
        for c in rel.components() {
            match c {
                Component::Normal(n) => d = d.sub(n)?,
                Component::CurDir => {}
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            }
        }
        Ok(d)
    }
    pub fn entries(&self) -> io::Result<Vec<OsString>> {
        let fd = check(unsafe { libc::openat(self.fd(), c".".as_ptr(), DIR_FLAGS) })?;
        let dp = unsafe { libc::fdopendir(fd) };
        if dp.is_null() {
            unsafe { libc::close(fd) };
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        loop {
            let e = unsafe { libc::readdir(dp) };
            if e.is_null() {
                break;
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) }
                .to_bytes()
                .to_vec();
            if name != b"." && name != b".." {
                out.push(OsString::from_vec(name));
            }
        }
        unsafe { libc::closedir(dp) };
        Ok(out)
    }
    /// `lstat` of an entry: `None` when absent. Returns (kind, dev, ino).
    pub fn lstat(&self, name: &OsStr) -> io::Result<Option<(Kind, u64, u64)>> {
        let n = cstr(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(self.fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(e)
            };
        }
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => Kind::File {
                mode: (st.st_mode & 0o7777) as u32,
            },
            libc::S_IFLNK => Kind::Link,
            libc::S_IFDIR => Kind::Dir,
            _ => Kind::Other,
        };
        Ok(Some((kind, st.st_dev as u64, st.st_ino as u64)))
    }
    /// Read a regular file (`O_NOFOLLOW`); `None` when absent.
    pub fn read(&self, name: &OsStr) -> io::Result<Option<Vec<u8>>> {
        let n = cstr(name)?;
        let fd = unsafe {
            libc::openat(
                self.fd(),
                n.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(e)
            };
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        let mut out = Vec::new();
        Read::by_ref(&mut f).take(16 << 20).read_to_end(&mut out)?;
        Ok(Some(out))
    }
    pub fn readlink(&self, name: &OsStr) -> io::Result<Vec<u8>> {
        let n = cstr(name)?;
        let mut buf = vec![0u8; 4096];
        let len =
            unsafe { libc::readlinkat(self.fd(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(len as usize);
        Ok(buf)
    }
    pub fn mkdir(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let n = cstr(name)?;
        check(unsafe { libc::mkdirat(self.fd(), n.as_ptr(), mode as libc::mode_t) }).map(|_| ())
    }
    pub fn unlink(&self, name: &OsStr) -> io::Result<()> {
        let n = cstr(name)?;
        check(unsafe { libc::unlinkat(self.fd(), n.as_ptr(), 0) }).map(|_| ())
    }
    /// Create `name` exclusively (`O_CREAT|O_EXCL|O_NOFOLLOW`).
    pub fn create_excl(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        let n = cstr(name)?;
        let fd = check(unsafe {
            libc::openat(
                self.fd(),
                n.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        })?;
        let f = unsafe { File::from_raw_fd(fd) };
        // Not subject to the umask.
        check(unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) })?;
        Ok(f)
    }
    pub fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let (a, b) = (cstr(from)?, cstr(to)?);
        check(unsafe { libc::renameat(self.fd(), a.as_ptr(), self.fd(), b.as_ptr()) }).map(|_| ())
    }
    /// Write `bytes` to a fresh temp name, then rename it over `name`.
    pub fn write_atomic(&self, name: &OsStr, bytes: &[u8], mode: u32) -> io::Result<()> {
        let mut r = [0u8; 8];
        let _ = getrandom::fill(&mut r);
        let tmp = OsString::from(format!(".muzzle-guard-{}", hex::encode(r)));
        let mut f = self.create_excl(&tmp, mode)?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            let _ = self.unlink(&tmp);
            return Err(e);
        }
        drop(f);
        self.rename(&tmp, name).inspect_err(|_| {
            let _ = self.unlink(&tmp);
        })
    }
    pub fn symlink(&self, target: &[u8], name: &OsStr) -> io::Result<()> {
        let t = CString::new(target).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let n = cstr(name)?;
        check(unsafe { libc::symlinkat(t.as_ptr(), self.fd(), n.as_ptr()) }).map(|_| ())
    }
    /// The mode of a regular file, if it is one.
    pub fn file_mode(&self, name: &OsStr) -> Option<u32> {
        match self.lstat(name).ok()?? {
            (Kind::File { mode }, _, _) => Some(mode),
            _ => None,
        }
    }
}
