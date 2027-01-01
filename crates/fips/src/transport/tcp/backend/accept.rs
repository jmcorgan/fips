//! The accept loop: takes in the peers that dial this end, if they may join.

use super::super::stats::TcpStats;
use super::conn::{log_closed, start_connection};
use super::socket::{configure_accepted_socket, read_mss_mtu};
use crate::transport::PacketTx;
use crate::transport::pool::Pool;
use crate::utils::accept;
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::Refused;
use fips_core::transport::{TransportAddr, TransportId};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

/// Socket configuration parameters passed to the accept loop.
pub(crate) struct AcceptConfig {
    pub(crate) mtu: u16,
    pub(crate) nodelay: bool,
    pub(crate) keepalive_secs: u64,
    pub(crate) recv_buf: usize,
    pub(crate) send_buf: usize,
}

/// TCP accept loop — runs as a spawned task when bind_addr is configured.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_loop(
    listener: TcpListener,
    transport_id: TransportId,
    packet_tx: PacketTx,
    pool: Arc<Pool>,
    cfg: AcceptConfig,
    stats: Arc<TcpStats>,
) {
    let AcceptConfig {
        mtu,
        nodelay,
        keepalive_secs,
        recv_buf,
        send_buf,
    } = cfg;
    debug!(transport_id = %transport_id, "TCP accept loop starting");

    let what = format!("TCP {transport_id}");
    loop {
        let (stream, peer_addr) = accept::next(&what, || listener.accept()).await;
        // The pool key is the four-tuple, so the local address is
        // needed before anything else is done with the socket. A
        // socket whose local address cannot be read is already
        // broken; drop it rather than pool it under a key that could
        // collide with another connection.
        let local_addr = match stream.local_addr() {
            Ok(a) => a,
            Err(e) => {
                warn!(
                    transport_id = %transport_id,
                    peer_addr = %peer_addr,
                    error = %e,
                    "Failed to read local address of accepted socket"
                );
                stats.record_connection_rejected();
                continue;
            }
        };

        // This loop is the only one to enter an inbound connection, so
        // between here and the join below the counts can only fall.
        let admitted = pool.lock().table().may_accept(peer_addr.ip());
        if let Err(refused) = admitted {
            stats.record_connection_rejected();
            match refused {
                Refused::Full { max } => debug!(
                    transport_id = %transport_id,
                    peer_addr = %peer_addr,
                    max,
                    "Rejecting inbound TCP connection (max_inbound_connections reached)"
                ),
                Refused::SourceFull { open, max } => {
                    stats.record_source_rejected();
                    debug!(
                        transport_id = %transport_id,
                        peer_addr = %peer_addr,
                        open_from_source = open,
                        max,
                        "Rejecting inbound TCP connection (max_inbound_per_source reached)"
                    );
                }
            }
            continue;
        }

        // Configure socket options
        let std_stream = match stream.into_std() {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    transport_id = %transport_id,
                    error = %e,
                    "Failed to convert accepted stream to std"
                );
                continue;
            }
        };

        if let Err(e) =
            configure_accepted_socket(&std_stream, nodelay, keepalive_secs, recv_buf, send_buf)
        {
            warn!(
                transport_id = %transport_id,
                peer_addr = %peer_addr,
                error = %e,
                "Failed to configure accepted socket"
            );
            continue;
        }

        // Read TCP_MAXSEG for the logs; it bounds nothing
        let mss_mtu = read_mss_mtu(&std_stream, mtu);

        let stream = match TcpStream::from_std(std_stream) {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    transport_id = %transport_id,
                    error = %e,
                    "Failed to convert accepted stream back to tokio"
                );
                continue;
            }
        };

        let remote_addr = TransportAddr::from_string(&peer_addr.to_string());
        let key = PoolKey::inbound(remote_addr.clone(), local_addr);

        // Its receive loop needs the lock before it reads, so nothing is read
        // from a connection that is not in the pool yet or not counted as
        // accepted, and no loop can end before its connection has joined.
        let (replaced, open_from_source) = {
            let mut shared = pool.lock();
            let replaced = shared.join(key.clone(), Some(peer_addr.ip()), |id| {
                start_connection(
                    stream,
                    &key,
                    id,
                    mss_mtu,
                    transport_id,
                    &packet_tx,
                    &pool,
                    &stats,
                )
            });
            stats.record_connection_accepted();
            (replaced, shared.table().open_from(peer_addr.ip()))
        };
        if let Some(old) = &replaced {
            // The last connection from this address and port has closed, but
            // its receive loop has not cleaned up yet, and now finds nothing
            // of its own to clean up.
            old.abort();
        }

        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            local_addr = %local_addr,
            mss_mtu,
            open_from_source,
            open_total = stats.pool_inbound_count(),
            "Accepted inbound TCP connection"
        );
        if let Some(old) = replaced {
            log_closed(transport_id, &old.closed);
        }
    }
}
