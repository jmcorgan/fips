//! Which addresses the transport dials, and which proxy addresses it takes.

use super::*;

#[test]
fn test_parse_target_addr_ipv4() {
    let addr = TransportAddr::from_string("192.0.2.10:2121");
    match parse_target_addr(&addr).unwrap() {
        SocksTarget::Ip(socket_addr) => {
            assert_eq!(
                socket_addr,
                "192.0.2.10:2121".parse::<SocketAddr>().unwrap()
            );
        }
        other => panic!("expected Ip variant, got {:?}", other),
    }
}

#[test]
fn test_parse_target_addr_ipv6_bracketed() {
    // A bracketed IPv6 literal parses cleanly as a SocketAddr, so the
    // connect path treats it as an Ip target with the brackets handled
    // correctly (this is the path that actually dials peers).
    let addr = TransportAddr::from_string("[2001:db8::1]:443");
    match parse_target_addr(&addr).unwrap() {
        SocksTarget::Ip(socket_addr) => {
            assert_eq!(
                socket_addr,
                "[2001:db8::1]:443".parse::<SocketAddr>().unwrap()
            );
        }
        other => panic!("expected Ip variant, got {:?}", other),
    }
}

#[test]
fn test_parse_target_addr_hostname() {
    let addr = TransportAddr::from_string("peer.example.com:8443");
    match parse_target_addr(&addr).unwrap() {
        SocksTarget::Hostname(host, port) => {
            assert_eq!(host, "peer.example.com");
            assert_eq!(port, 8443);
        }
        other => panic!("expected Hostname variant, got {:?}", other),
    }
}

#[test]
fn test_parse_target_addr_missing_port() {
    // No colon at all — cannot be split into host:port.
    let addr = TransportAddr::from_string("peer.example.com");
    assert!(parse_target_addr(&addr).is_err());
}

#[test]
fn test_parse_target_addr_non_numeric_port() {
    let addr = TransportAddr::from_string("peer.example.com:notaport");
    assert!(parse_target_addr(&addr).is_err());
}

#[test]
fn test_validate_host_port_ok() {
    assert!(validate_host_port("127.0.0.1:1080", "socks5_addr").is_ok());
    assert!(validate_host_port("proxy.local:9050", "socks5_addr").is_ok());
}

#[test]
fn test_validate_host_port_missing_port() {
    // No colon -> not host:port.
    assert!(validate_host_port("127.0.0.1", "socks5_addr").is_err());
}

#[test]
fn test_validate_host_port_non_numeric_port() {
    assert!(validate_host_port("127.0.0.1:abc", "socks5_addr").is_err());
}

/// Documents a known limitation: `validate_host_port` splits on the last
/// colon, so a bracketed IPv6 literal validates with port `1080` and a
/// host of `[::1]` (stray brackets) rather than being rejected. It is
/// harmless in practice because the SOCKS5 proxy defaults to an IPv4
/// loopback address, and the Tor transport has the same gap. Pin the
/// current behavior so any future change here is a deliberate one.
#[test]
fn test_validate_host_port_ipv6_bracket_is_accepted() {
    assert!(validate_host_port("[::1]:1080", "socks5_addr").is_ok());
}
