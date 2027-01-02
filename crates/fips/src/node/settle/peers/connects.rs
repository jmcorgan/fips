//! The dials whose connection is not open yet.
//!
//! On a transport that has to connect first (TCP, Tor), a dial asks for its
//! connection and waits here until the transport says how that went. It has a
//! link and a handshake entry already, and no msg1, no index and no leg that
//! counts down.

use crate::peer::handshake::DialOrigin;
use fips_core::identity::PeerIdentity;
use fips_core::transport::{LinkId, TransportAddr, TransportId};

use super::PeerTable;

/// State for a link waiting for transport-level connection establishment.
///
/// For connection-oriented transports (TCP, Tor), the transport connect runs
/// asynchronously. This struct holds the data needed to complete the handshake
/// once the connection is ready.
pub(in crate::node) struct PendingConnect {
    /// The link that was created for this connection.
    pub(in crate::node) link_id: LinkId,
    /// Which transport is being used.
    pub(in crate::node) transport_id: TransportId,
    /// The remote address being connected to.
    pub(in crate::node) remote_addr: TransportAddr,
    /// The peer identity (for handshake initiation).
    pub(in crate::node) peer_identity: PeerIdentity,
    /// Where the dial came from, copied from its handshake entry.
    pub(in crate::node) origin: DialOrigin,
}

impl PeerTable {
    /// The dials whose connection is not open yet, in the order they asked for
    /// it.
    pub(in crate::node) fn connects(&self) -> &[PendingConnect] {
        &self.connects
    }

    /// A dial asked for its connection.
    pub(in crate::node) fn connect_out(&mut self, dial: PendingConnect) {
        self.connects.push(dial);
    }

    /// Take out the dial at `at` in [`PeerTable::connects`], whose connection
    /// opened or failed. Those after it move up by one.
    pub(in crate::node) fn take_connect(&mut self, at: usize) -> PendingConnect {
        self.connects.remove(at)
    }

    /// The dial on `link` is given up, whatever its connection comes to.
    pub(in crate::node) fn forget_connect(&mut self, link: LinkId) {
        self.connects.retain(|dial| dial.link_id != link);
    }
}
