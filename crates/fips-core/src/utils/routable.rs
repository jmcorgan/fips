//! Which addresses a direct dial or a punch packet may be sent to.
//!
//! The ranges are written once here because three callers judge by them: the
//! Nostr rendezvous, for the endpoints an overlay advert names and for the
//! candidates a peer offers to be punched at, and the node, for the addresses
//! a host name in an advert resolves to. Each range has a predicate of its
//! own where one caller needs it and another does not.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Addresses an advert must not name as a directly dialable endpoint: the
/// never-punchable ranges plus the private and documentation ones, which are
/// useless to a peer that found the advert on a relay, and the reserved ones
/// of [`is_reserved_ip`].
///
/// An IPv6 address that carries an IPv4 address in its last 32 bits is
/// judged by where a dial to it lands. An IPv4-mapped (`::ffff:0:0/96`) or
/// NAT64 (`64:ff9b::/96`) address is judged by the IPv4 address it carries:
/// the host's stack or a NAT64 gateway delivers to that address, and a
/// DNS64 resolver gives a public IPv4-only host a NAT64 address. An
/// IPv4-compatible (`::/96`) or IPv4-translated (`::ffff:0:0:0/96`) address
/// is refused whatever it carries: no public host is reached at one, and a
/// host with a `sit` tunnel or SIIT translator can deliver it to the IPv4
/// address, loopback included.
pub fn is_unroutable_direct_advert_ip(ip: IpAddr) -> bool {
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        let compatible = s[..6] == [0; 6];
        let translated = s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0;
        if compatible || translated {
            return true;
        }
        let nat64 = s[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
        if let Some(v4) = v6.to_ipv4_mapped().or(nat64.then(|| last_ipv4(v6))) {
            return is_unroutable_direct_advert_ip(IpAddr::V4(v4));
        }
    }
    is_never_punchable_ip(ip) || is_private_ip(ip) || is_doc_ip(ip) || is_reserved_ip(ip)
}

/// The IPv4 address in the last 32 bits of `v6`.
fn last_ipv4(v6: Ipv6Addr) -> Ipv4Addr {
    let o = v6.octets();
    Ipv4Addr::new(o[12], o[13], o[14], o[15])
}

/// Ranges no host is reachable at on the public internet: `0.0.0.0/8`,
/// `240.0.0.0/4` (which holds the broadcast address) and the IPv6
/// documentation range `2001:db8::/32`.
///
/// The advert's term only: the punch planner does not use it, so it refuses
/// no traversal target. `198.18.0.0/15`, the benchmarking range, is left out
/// on purpose: the NAT lab uses it as its public internet, and it is never on
/// a receiver's own network.
pub fn is_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 0 || v4.octets()[0] >= 240,
        IpAddr::V6(v6) => v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8,
    }
}

/// Addresses that are never a plausible destination for a punch packet, for
/// an advert endpoint or for anything else we would send to directly.
///
/// Private and unique-local ranges are deliberately absent: they are usable
/// on a shared LAN, and `is_private_ip` covers them separately so each caller
/// can decide whether a private destination makes sense for it. The
/// documentation ranges are absent for the same reason, in `is_doc_ip`.
pub fn is_never_punchable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Addresses that only reach a host sharing our local network.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}

/// The IPv4 documentation ranges: 192.0.2.0/24, 198.51.100.0/24 and
/// 203.0.113.0/24.
///
/// Held apart from `is_never_punchable_ip` because these ranges stand in for
/// public addresses throughout the traversal tests and in lab topologies
/// that route them internally. An advert must still not name one, so the
/// advert filter keeps this term.
pub fn is_doc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_documentation(),
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
#[path = "tests/routable.rs"]
mod tests;
