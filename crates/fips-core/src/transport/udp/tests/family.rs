//! Every pair of a socket and an address by family, and the address taken of those
//! found for a name.

use super::*;
use alloc::string::ToString;

const V4: &str = "192.0.2.7:2121";
const V6: &str = "[2001:db8::7]:2121";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A send is refused only from an IPv4 socket to an IPv6 address, mapped or not.
#[test]
fn a_send_is_refused_only_from_an_ipv4_socket_to_an_ipv6_address() {
    for v6 in ["[::]:9", "[::1]:9", "[2001:db8::1]:9"] {
        for to in [V4, V6, "[::ffff:192.0.2.7]:2121"] {
            assert_eq!(reaches(addr(v6), addr(to)), Ok(()), "{v6} to {to}");
        }
    }
    for local in ["0.0.0.0:9", "127.0.0.1:9", "192.0.2.1:9"] {
        assert_eq!(reaches(addr(local), addr(V4)), Ok(()), "{local} to {V4}");
        for to in [V6, "[::ffff:192.0.2.7]:2121"] {
            let (to, local) = (addr(to), addr(local));
            assert_eq!(reaches(local, to), Err(WrongFamily { to, local }));
        }
    }
}

#[test]
fn the_refusal_names_both_ends_and_the_family_of_each() {
    let refused = reaches(addr("0.0.0.0:2121"), addr(V6)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "[2001:db8::7]:2121 is IPv6 but this transport is bound to 0.0.0.0:2121 (IPv4)"
    );
}

/// A dial differs from a send in one direction: an IPv4 address is refused on an
/// IPv6 socket unless that is dual-stack, and there it is written as the socket
/// will name the peer.
#[test]
fn a_dial_maps_an_ipv4_address_on_a_dual_stack_socket_and_refuses_it_on_any_other_ipv6_one() {
    let mapped = "[::ffff:192.0.2.7]:2121";
    for (local, only_v6, remote, want) in [
        ("0.0.0.0:9", false, V4, Some(V4)),
        ("192.0.2.1:9", false, V4, Some(V4)),
        ("0.0.0.0:9", false, V6, None),
        ("192.0.2.1:9", false, V6, None),
        ("[::]:9", false, V6, Some(V6)),
        ("[::]:9", true, V6, Some(V6)),
        ("[2001:db8::1]:9", false, V6, Some(V6)),
        ("[::]:9", false, V4, Some(mapped)),
        ("[::]:9", true, V4, None),
        ("[2001:db8::1]:9", false, V4, None),
        ("[2001:db8::1]:9", true, V4, None),
    ] {
        assert_eq!(
            dial_addr(addr(local), only_v6, addr(remote)),
            want.map(addr),
            "{remote} from {local}, IPv6 only: {only_v6}"
        );
    }
}

/// The resolver's order is not ours: a DNS64 answer sorts the synthesized
/// AAAA first. A bound socket gets an answer of its own family when there
/// is one, and the first answer otherwise, as a caller with no socket does.
#[test]
fn a_name_gives_the_first_address_of_the_sockets_family_or_else_the_first() {
    let v6 = addr("[64:ff9b::c000:201]:2121");
    let v4 = addr("192.0.2.1:2121");
    let more = [v6, v4, addr(V6), addr(V4)];
    let bound_v4 = Some(addr("0.0.0.0:37259"));
    let bound_v6 = Some(addr("[::]:37259"));

    assert_eq!(pick(&more, bound_v4), Some(v4));
    assert_eq!(pick(&more, bound_v6), Some(v6));
    assert_eq!(pick(&more, None), Some(v6));
    // No answer in the socket's family: the first one. A dual-stack `[::]`
    // socket can still send to a name that has only an IPv4 address.
    assert_eq!(pick(&[v4, addr(V4)], bound_v6), Some(v4));
    assert_eq!(pick(&[v6, addr(V6)], bound_v4), Some(v6));
    assert_eq!(pick(&[], bound_v4), None);
    assert_eq!(pick(&[], None), None);
}
