//! Link events from a netlink socket, on Linux and Android. The kernel sends the
//! multicast groups asked for and no others.

use super::LinkEventSocket;

/// What tells whether an interface is there.
pub(super) const PRESENCE: u32 = groups::LINK;

/// Netlink multicast groups a watcher can subscribe to here.
///
/// Spelled as literals because the constants' names and availability differ
/// across libc versions; the values are ABI. These are the `RTMGRP_*` bitmask
/// form taken by `sockaddr_nl.nl_groups`, not the `RTNLGRP_*` ordinals.
pub mod groups {
    /// Interfaces appearing, disappearing, or changing state.
    pub const LINK: u32 = 0x1;
    /// IPv4 addresses added to or removed from an interface.
    pub const IPV4_IFADDR: u32 = 0x10;
    /// IPv4 route table changes, including the default route moving.
    pub const IPV4_ROUTE: u32 = 0x40;
    /// IPv6 addresses added to or removed from an interface.
    pub const IPV6_IFADDR: u32 = 0x100;
    /// IPv6 route table changes.
    pub const IPV6_ROUTE: u32 = 0x400;

    /// Everything that can change which local address the host would use to
    /// reach a given destination.
    ///
    /// [`LINK`] alone does not cover it. A default route moving between two
    /// interfaces that both stay up emits no link message at all — verified
    /// with `ip monitor`, which reports zero events in the link group for
    /// that change and two in the route group. A watcher that wants to hear
    /// about egress-path changes rather than interface presence needs this.
    pub const EGRESS_PATH: u32 = LINK | IPV4_IFADDR | IPV4_ROUTE | IPV6_IFADDR | IPV6_ROUTE;
}

/// Open a socket subscribed to `groups`, non-blocking.
pub(super) fn open(groups: u32) -> std::io::Result<LinkEventSocket> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let socket = LinkEventSocket { fd };

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = groups;
    let ret = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(socket)
}

#[cfg(test)]
impl LinkEventSocket {
    /// The multicast group mask this socket is actually subscribed to, read
    /// back from the kernel rather than remembered from the bind.
    ///
    /// `getsockname` on a netlink socket fills `sockaddr_nl.nl_groups` with the
    /// legacy 32-bit subscription mask, which covers every group in
    /// [`groups`]. Reading it back is the only way to tell a watcher that
    /// *asked* for the right groups from one that got them: a bind with a
    /// wrong mask succeeds just as happily as a bind with the right one, and
    /// then silently never delivers the messages the caller subscribed for.
    pub(super) fn bound_groups(&self) -> Option<u32> {
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `self.fd` is the netlink socket this struct owns, and `sa` /
        // `len` are a correctly sized out-parameter pair for `getsockname`.
        let rc = unsafe {
            libc::getsockname(self.fd, &mut sa as *mut _ as *mut libc::sockaddr, &mut len)
        };
        if rc < 0 {
            return None;
        }
        Some(sa.nl_groups)
    }
}
