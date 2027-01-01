//! The dial-time check of an open-discovery advert's addresses.
//!
//! Ingest judges an advert endpoint by its text: an IP literal by the
//! address it names, a host name by its form only. A host name can still
//! resolve to loopback or a LAN address. An advert from a node this node is
//! configured to dial, an address the operator gave through the control
//! API, and a configured peer's own addresses are dialed as given; only an
//! open-discovery candidate's addresses are resolved here first and dialed
//! at an address the advert endpoint rule admits.

use std::net::SocketAddr;
use std::time::Duration;

use fips_core::transport::{TransportAddr, TransportId};
use fips_core::utils::routable::is_unroutable_direct_advert_ip;
use tracing::debug;

use crate::node::Node;
use crate::transport::{TransportHandle, resolve_socket_addrs};

/// The longest a TCP host name's lookup holds the dial, the same bound the
/// UDP transport waits on a cold lookup. A name not resolved in time is not
/// dialed on this attempt; the retry schedule tries it again, by which time
/// the host's resolver has usually cached it. Not measured.
const RESOLVE_WAIT: Duration = Duration::from_millis(250);

/// Where a dial's addresses came from, which decides whether they are
/// checked for what they resolve to before the dial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::node) enum Provenance {
    /// Held for the peer by configuration or the control API, or by a
    /// configured peer's advert: dialed as given.
    #[default]
    Held,
    /// The advert of a node this node is not configured to dial, found by
    /// open discovery: a UDP or TCP address is resolved and dialed only at
    /// an address [`admits`] accepts.
    OpenAdvert,
}

/// Whether an open-discovery candidate may be dialed at `addr`: the advert
/// endpoint rule's test of an IP literal, applied to the resolved address.
fn admits(addr: SocketAddr) -> bool {
    !is_unroutable_direct_advert_ip(addr.ip())
}

impl Node {
    /// The address to dial an open-discovery candidate's `remote_addr` at
    /// over `transport_id`, or `None` when it is not to be dialed on this
    /// attempt.
    ///
    /// A UDP address is resolved through the transport's own cache, which
    /// waits on a cold lookup for a bounded time and picks one address in
    /// the socket's family; a TCP address by a lookup bounded by
    /// [`RESOLVE_WAIT`], taking the first address [`admits`] accepts. The
    /// dial then goes to that numeric address, so a second lookup cannot
    /// answer differently. Any other transport is dialed as given: a Tor
    /// endpoint is a version 3 onion, resolved by Tor and not here.
    pub(in crate::node) async fn vet_open_address(
        &self,
        npub: &str,
        transport_id: TransportId,
        remote_addr: TransportAddr,
    ) -> Option<TransportAddr> {
        let resolved = match self.runtime.transports.get(&transport_id)? {
            TransportHandle::Udp(udp) => udp
                .resolve_for_off_task(&remote_addr)
                .await
                .map(|a| vec![a]),
            TransportHandle::Tcp(_) => {
                match tokio::time::timeout(RESOLVE_WAIT, resolve_socket_addrs(&remote_addr)).await {
                    Ok(found) => found.map(Iterator::collect),
                    Err(_) => {
                        debug!(
                            npub = %npub,
                            addr = %remote_addr,
                            "Open-discovery address still resolving, not dialed this attempt"
                        );
                        return None;
                    }
                }
            }
            _ => return Some(remote_addr),
        };
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(e) => {
                debug!(
                    npub = %npub,
                    addr = %remote_addr,
                    error = %e,
                    "Open-discovery address did not resolve, not dialed this attempt"
                );
                return None;
            }
        };
        let Some(dial) = resolved.iter().copied().find(|a| admits(*a)) else {
            debug!(
                npub = %npub,
                addr = %remote_addr,
                resolved = ?resolved,
                "Not dialing an open-discovery address that resolves only to unroutable addresses"
            );
            return None;
        };
        Some(TransportAddr::from_socket_addr(dial))
    }
}
