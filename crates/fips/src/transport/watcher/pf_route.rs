//! Link events from a `PF_ROUTE` socket, on macOS and FreeBSD. It cannot choose:
//! every routing message goes to every reader, `RTM_IFINFO` among them. So whoever
//! wants more than link events has it here already, and is woken more often.

use super::LinkEventSocket;

/// What tells whether an interface is there. There is nothing to select with it.
pub(super) const PRESENCE: u32 = 0;

/// Open a socket, non-blocking. There are no groups to choose.
pub(super) fn open(_groups: u32) -> std::io::Result<LinkEventSocket> {
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let socket = LinkEventSocket { fd };

    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(socket)
}
