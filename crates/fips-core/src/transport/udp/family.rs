//! Which addresses a socket sends to, by address family.
//!
//! [`reaches`] and [`dial_addr`] look alike and are not the same rule. Both refuse
//! an IPv6 address on an IPv4 socket. For an IPv4 address on an IPv6 socket, a dial
//! takes only a wildcard socket that is dual-stack, and writes the address as that
//! socket will name the peer. A send leaves that direction to the kernel: by then
//! the address is chosen, and the kernel knows what its socket can do.

use core::fmt;
use core::net::SocketAddr;

/// An address that a socket cannot send to, for its family. The text is what the
/// sender is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongFamily {
    /// Where the datagram was to go.
    pub to: SocketAddr,
    /// What the socket is bound to.
    pub local: SocketAddr,
}

impl fmt::Display for WrongFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { to, local } = self;
        write!(
            f,
            "{to} is {} but this transport is bound to {local} ({})",
            name(to),
            name(local)
        )
    }
}

impl core::error::Error for WrongFamily {}

/// The name of an address's family, for messages.
fn name(addr: &SocketAddr) -> &'static str {
    if addr.is_ipv4() { "IPv4" } else { "IPv6" }
}

/// Whether a socket bound to `local` may be asked to send to `to`.
///
/// An IPv4 socket cannot send to an IPv6 address: the system's send fails with
/// EAFNOSUPPORT ("Address family not supported by protocol"), which says nothing
/// about which side is wrong, so it is said here instead. The other direction is
/// left to the kernel, since a dual-stack IPv6 socket can send to an IPv4 address.
#[inline]
pub fn reaches(local: SocketAddr, to: SocketAddr) -> Result<(), WrongFamily> {
    if local.is_ipv4() && to.is_ipv6() {
        return Err(WrongFamily { to, local });
    }
    Ok(())
}

/// Which of the addresses `found` for a name a socket bound to `local` sends to:
/// the first in its family, or the first of all when none is, or when there is no
/// socket to match.
///
/// The order is the resolver's. On a network with DNS64, such as an IPv6-only
/// mobile carrier, a name that has only an IPv4 address comes back with a
/// synthesized IPv6 one sorted first, which a socket bound to `0.0.0.0` cannot send
/// to. Falling back to the first keeps a dual-stack `[::]` socket able to reach a
/// name that has only an IPv4 address.
pub fn pick(found: &[SocketAddr], local: Option<SocketAddr>) -> Option<SocketAddr> {
    local
        .and_then(|local| {
            found
                .iter()
                .copied()
                .find(|addr| addr.is_ipv4() == local.is_ipv4())
        })
        .or_else(|| found.first().copied())
}

/// The address a socket bound to `local` sends to in order to reach `remote`, or
/// `None` when it cannot send to that family. `only_v6` is the socket's
/// `IPV6_V6ONLY`.
///
/// A socket on the IPv6 wildcard without `IPV6_V6ONLY` is dual-stack: it
/// reaches an IPv4 peer at the IPv4-mapped form of its address, which is also
/// what its receive side names the peer by.
pub fn dial_addr(local: SocketAddr, only_v6: bool, remote: SocketAddr) -> Option<SocketAddr> {
    match (local, remote) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => {
            Some(remote)
        }
        (SocketAddr::V6(local), SocketAddr::V4(remote))
            if local.ip().is_unspecified() && !only_v6 =>
        {
            let mapped = remote.ip().to_ipv6_mapped();
            Some(SocketAddr::new(mapped.into(), remote.port()))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "tests/family.rs"]
mod tests;
