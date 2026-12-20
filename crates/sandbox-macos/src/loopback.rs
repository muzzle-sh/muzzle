//! The closed loopback ports (MAC-NET-007): the sensitive-service ports plus every TCP port in
//! use on the machine when the session starts, read from the kernel's system-wide TCP table.

use std::ffi::CStr;
use std::io;

use sandbox_core::policy::parse::SENSITIVE_PORTS;

/// `struct xinpgen`: the header before and after the records.
const XINPGEN_LEN: usize = 24;
/// `XSO_INPCB`: a record holding an `xinpcb_n`.
const XSO_INPCB: u32 = 0x10;

/// Every sensitive-service port and every local port of a TCP socket with no foreign port,
/// sorted and deduplicated.
// @spec MAC-NET-007
pub fn closed_ports() -> io::Result<Vec<u16>> {
    let mut v = tcp_unconnected_ports()?;
    v.extend_from_slice(SENSITIVE_PORTS);
    v.sort_unstable();
    v.dedup();
    Ok(v)
}

/// Local ports of TCP sockets with no foreign port (listeners, and bound sockets that never
/// connected), from `net.inet.tcp.pcblist_n`, the table `netstat` reads. Covers every user's
/// sockets without privilege.
pub fn tcp_unconnected_ports() -> io::Result<Vec<u16>> {
    let buf = read_sysctl(c"net.inet.tcp.pcblist_n")?;
    parse(&buf).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "pcblist_n"))
}

fn read_sysctl(name: &CStr) -> io::Result<Vec<u8>> {
    // The table can grow between the size query and the read: retry with headroom.
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: a size query with a null buffer.
        if unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        len += len / 4 + 4096;
        let mut buf = vec![0u8; len];
        // SAFETY: `buf` holds `len` bytes; the kernel writes at most `len` and updates it.
        let r = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if r == 0 {
            buf.truncate(len);
            return Ok(buf);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e);
        }
    }
    Err(io::Error::other("pcblist_n kept growing"))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Walk the records: an `xinpgen`, then records each starting `{u32 len; u32 kind}` and padded
/// to 8 bytes, ended by a record no longer than an `xinpgen` (as `netstat` does).
fn parse(b: &[u8]) -> Option<Vec<u16>> {
    let round = |n: usize| (n + 7) & !7;
    let mut at = round(u32_at(b, 0)? as usize);
    if at < XINPGEN_LEN {
        return None;
    }
    let mut out = vec![];
    while at + 8 <= b.len() {
        let len = u32_at(b, at)? as usize;
        if len <= XINPGEN_LEN {
            return Some(out);
        }
        if u32_at(b, at + 4)? == XSO_INPCB {
            // struct xinpcb_n { u32 xi_len; u32 xi_kind; u64 xi_inpp; u16 inp_fport; u16 inp_lport; … }
            let fport = u16::from_be_bytes(b.get(at + 16..at + 18)?.try_into().ok()?);
            let lport = u16::from_be_bytes(b.get(at + 18..at + 20)?.try_into().ok()?);
            if fport == 0 && lport != 0 {
                out.push(lport);
            }
        }
        at += round(len);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_tables_are_refused() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[8, 0, 0, 0]), None);
        // A header then a truncated record.
        let mut b = vec![0u8; 24];
        b[0] = 24;
        b.extend_from_slice(&[64, 0, 0, 0, 0x10, 0, 0, 0]);
        assert_eq!(parse(&b), None);
    }
}
