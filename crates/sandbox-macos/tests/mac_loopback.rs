//! The loopback snapshot against the real kernel table (MAC-NET-007).
#![cfg(target_os = "macos")]

use std::net::{TcpListener, TcpStream};

use sandbox_macos::loopback::{closed_ports, tcp_unconnected_ports};

// @spec MAC-NET-007
#[test]
fn net_007_listeners_are_in_the_snapshot_and_connections_are_not() {
    let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l6 = TcpListener::bind("[::1]:0").unwrap();
    let c = TcpStream::connect(l4.local_addr().unwrap()).unwrap();
    let (_s, _) = l4.accept().unwrap();
    let ports = tcp_unconnected_ports().unwrap();
    assert!(
        ports.contains(&l4.local_addr().unwrap().port()),
        "IPv4 listener"
    );
    assert!(
        ports.contains(&l6.local_addr().unwrap().port()),
        "IPv6 listener"
    );
    assert!(
        !ports.contains(&c.local_addr().unwrap().port()),
        "a connected client's port"
    );
    let all = closed_ports().unwrap();
    assert!(
        all.contains(&5432) && all.contains(&2375),
        "sensitive ports"
    );
    assert!(all.windows(2).all(|w| w[0] < w[1]), "sorted, no repeats");
}
