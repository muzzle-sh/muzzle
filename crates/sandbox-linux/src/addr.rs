//! The single canonical address classifier (LNX-ADDR).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Loopback,
    Unspecified,
    Other,
}

/// Unmap IPv4-mapped IPv6 addresses.
// @spec LNX-ADDR-001
pub fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

// @spec LNX-ADDR-001, LNX-ADDR-002
pub fn classify(ip: IpAddr) -> Class {
    let ip = unmap(ip);
    if ip.is_unspecified() {
        Class::Unspecified
    } else if ip.is_loopback() {
        Class::Loopback
    } else {
        Class::Other
    }
}

/// A `connect` destination after rewriting the unspecified address (including its IPv4-mapped
/// form) to loopback (LNX-ADDR-003). Other addresses are returned unchanged.
// @spec LNX-ADDR-003
pub fn connect_target(sa: SocketAddr) -> SocketAddr {
    let ip = unmap(sa.ip());
    let ip = match ip {
        IpAddr::V4(v) if v.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v) if v.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        _ => return sa,
    };
    SocketAddr::new(ip, sa.port())
}

/// The inodes of sockets in state LISTEN on `port`, from `/proc/net/tcp{,6}` text.
pub fn listen_inodes(table: &str, port: u16) -> Vec<u64> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let local = f.get(1)?;
            let p = u16::from_str_radix(local.rsplit(':').next()?, 16).ok()?;
            (p == port && *f.get(3)? == "0A").then(|| f.get(9)?.parse().ok())?
        })
        .collect()
}
