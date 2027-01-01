use super::*;

/// A listener on a wildcard address can accept two connections from one remote
/// address and port, on two addresses of this node.
#[test]
fn a_key_tells_apart_what_the_kernel_does_and_no_more() {
    let remote = || TransportAddr::from_string("10.0.0.1:5000");
    let at = |s: &str| s.parse::<SocketAddr>().expect("an address");
    let accepted = |local| PoolKey::inbound(remote(), at(local));
    assert_ne!(
        accepted("192.0.2.1:443"),
        accepted("192.0.2.2:443"),
        "defect: two accepted connections with one key"
    );
    assert_ne!(
        accepted("192.0.2.1:443"),
        PoolKey::outbound(remote()),
        "defect: a dialled and an accepted connection with one key"
    );
    assert_eq!(accepted("192.0.2.1:443"), accepted("192.0.2.1:443"));
    assert_eq!(PoolKey::outbound(remote()), PoolKey::outbound(remote()));
}

#[test]
fn a_key_with_a_local_address_is_of_an_accepted_connection() {
    let remote = || TransportAddr::from_string("10.0.0.1:5000");
    let local = "192.0.2.1:443".parse().expect("an address");
    assert_eq!(
        [
            PoolKey::inbound(remote(), local),
            PoolKey::outbound(remote())
        ]
        .map(|k| k.direction()),
        [Direction::Inbound, Direction::Outbound],
        "defect: which end opened a connection"
    );
}
