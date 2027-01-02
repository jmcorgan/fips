//! How large the buffer for a datagram is, and how long to wait after a read that
//! failed.

use crate::time::Duration;

/// The wait after the second failed read in a row.
const WAIT_MIN: Duration = Duration::from_millis(100);

/// The longest wait after a failed read.
const WAIT_MAX: Duration = Duration::from_secs(1);

/// Bytes of receive buffer per datagram on a transport of this MTU: room for a
/// packet, and 100 bytes of headroom for a peer configured a little larger.
#[inline]
pub fn buffer_len(mtu: u16) -> usize {
    usize::from(mtu) + 100
}

/// The reads of one socket that serves every peer.
///
/// Such a socket is not given up, however often a read fails: the host goes on
/// trying, and this only keeps it from spinning on an error that lasts. An isolated
/// error costs no wait, since a system may report what became of one datagram sent
/// as an error of the next read, as Windows does for an ICMP port unreachable.
#[derive(Debug, Default)]
pub struct Reads {
    /// How long to wait after the next failure, or `None` while the last read gave
    /// a datagram.
    next: Option<Duration>,
}

impl Reads {
    /// A read gave a datagram.
    #[inline]
    pub fn came(&mut self) {
        self.next = None;
    }

    /// A read failed. Returns how long to wait before the next one, or `None` to let
    /// other tasks run and then read again at once.
    pub fn failed(&mut self) -> Option<Duration> {
        let wait = self.next;
        self.next = Some(wait.map_or(WAIT_MIN, |wait| (wait * 2).min(WAIT_MAX)));
        wait
    }
}

#[cfg(test)]
#[path = "tests/reads.rs"]
mod tests;
