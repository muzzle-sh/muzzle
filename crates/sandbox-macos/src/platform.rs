//! Platform checks (MAC-PLAT-001).

use sandbox_core::spec::SandboxError;

/// The oldest supported macOS major version.
pub const MIN_MAJOR: u32 = 13;

pub(crate) fn sysctl_string(name: &str) -> Option<String> {
    let n = std::ffi::CString::new(name).ok()?;
    let mut len = 0usize;
    if unsafe {
        libc::sysctlbyname(
            n.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let mut buf = vec![0u8; len];
    if unsafe {
        libc::sysctlbyname(
            n.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(len);
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

/// The running macOS version as (major, minor).
pub fn os_version() -> (u32, u32) {
    let v = sysctl_string("kern.osproductversion").unwrap_or_default();
    let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// The running OS build (`kern.osversion`, e.g. `24G84`).
pub fn os_build() -> String {
    sysctl_string("kern.osversion").unwrap_or_else(|| "unknown".into())
}

/// Reject macOS older than 13.
// @spec MAC-PLAT-001
pub fn check_version(version: (u32, u32)) -> Result<(), SandboxError> {
    if version.0 >= MIN_MAJOR {
        return Ok(());
    }
    Err(SandboxError {
        spec: "MAC-PLAT-001",
        message: format!(
            "muzzle requires macOS {MIN_MAJOR} or later; this is macOS {}.{}",
            version.0, version.1
        ),
    })
}
