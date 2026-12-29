//! Who may connect to a control socket (DASH-SEC-002, -003).

/// What the socket reports about a connecting process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
    /// `Some(true)` when sandboxed, `Some(false)` when not, `None` when it couldn't be read.
    pub sandboxed: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRefusal {
    Uid,
    Sandboxed,
}

/// Accept a peer only with the session's uid and known not to be sandboxed.
// @spec DASH-SEC-002, DASH-SEC-003
pub fn check(peer: &Peer, session_uid: u32) -> Result<(), PeerRefusal> {
    if peer.uid != session_uid {
        return Err(PeerRefusal::Uid);
    }
    match peer.sandboxed {
        Some(false) => Ok(()),
        _ => Err(PeerRefusal::Sandboxed),
    }
}

/// Whether a Linux `/proc/<pid>/status` text shows a sandboxed process (`Seccomp: 2` or
/// `NoNewPrivs: 1`); `None` when neither field is present.
// @spec DASH-SEC-003
pub fn linux_status_sandboxed(status: &str) -> Option<bool> {
    let mut seccomp = None;
    let mut nnp = None;
    for line in status.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k {
            "Seccomp" => {
                seccomp = match v {
                    "2" => Some(true),
                    "0" | "1" => Some(false),
                    _ => None,
                }
            }
            "NoNewPrivs" => {
                nnp = match v {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                }
            }
            _ => {}
        }
    }
    match (seccomp, nnp) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, None) => None,
        _ => Some(false),
    }
}

/// The peer's credentials and sandbox state, read from a connected Unix socket.
pub fn of_stream(s: &std::os::unix::net::UnixStream) -> std::io::Result<Peer> {
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    let (uid, pid) = creds(fd)?;
    Ok(Peer {
        uid,
        pid,
        sandboxed: sandboxed(pid),
    })
}

#[cfg(target_os = "macos")]
fn creds(fd: i32) -> std::io::Result<(u32, i32)> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // LOCAL_PEERPID: SOL_LOCAL (0), option 2.
    let r = unsafe { libc::getsockopt(fd, 0, 2, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((uid, pid))
}

#[cfg(target_os = "linux")]
fn creds(fd: i32) -> std::io::Result<(u32, i32)> {
    let mut c = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut c as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((c.uid, c.pid))
}

#[cfg(target_os = "macos")]
fn sandboxed(pid: i32) -> Option<bool> {
    unsafe extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            ty: libc::c_int,
            ...
        ) -> libc::c_int;
    }
    if pid <= 0 {
        return None;
    }
    // A NULL operation asks only whether the process is sandboxed: 1 yes, 0 no.
    match unsafe { sandbox_check(pid, std::ptr::null(), 0) } {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn sandboxed(pid: i32) -> Option<bool> {
    if pid <= 0 {
        return None;
    }
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| linux_status_sandboxed(&s))
}
