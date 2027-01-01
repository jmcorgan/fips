//! The accept loop: takes in the peers that dial this end, if they may join.

use super::super::inbound_from_source;
use super::super::pool::{ConnectionPool, TcpConnection};
use super::super::stats::TcpStats;
use super::conn::{tcp_receive_loop, tcp_send_loop};
use super::socket::{configure_accepted_socket, read_mss_mtu};
use crate::transport::PacketTx;
use crate::transport::stream::next_conn_id;
use crate::utils::accept;
use fips_core::transport::stream::{
    Direction, InboundDeadline, PATH_QUEUE_DEPTH, PoolKey, SEND_QUEUE_DEPTH,
};
use fips_core::transport::{TransportAddr, TransportId};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Socket configuration parameters passed to the accept loop.
pub(crate) struct AcceptConfig {
    pub(crate) mtu: u16,
    pub(crate) max_inbound: usize,
    /// Most inbound connections one source (IPv4 address or IPv6 /64) may
    /// hold at once.
    pub(crate) source_cap: usize,
    pub(crate) nodelay: bool,
    pub(crate) keepalive_secs: u64,
    pub(crate) recv_buf: usize,
    pub(crate) send_buf: usize,
    pub(crate) deadline: InboundDeadline,
}

/// TCP accept loop — runs as a spawned task when bind_addr is configured.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_loop(
    listener: TcpListener,
    transport_id: TransportId,
    packet_tx: PacketTx,
    pool: ConnectionPool,
    cfg: AcceptConfig,
    stats: Arc<TcpStats>,
) {
    let AcceptConfig {
        mtu,
        max_inbound,
        source_cap,
        nodelay,
        keepalive_secs,
        recv_buf,
        send_buf,
        deadline,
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

        // Check inbound connection cap. Counts only inbound (accepted)
        // connections currently held in the pool; outbound connections live
        // in the same pool but are not subject to the operator-facing
        // inbound cap.
        if stats.pool_inbound_count() >= max_inbound as u64 {
            stats.record_connection_rejected();
            debug!(
                transport_id = %transport_id,
                peer_addr = %peer_addr,
                max = max_inbound,
                "Rejecting inbound TCP connection (max_inbound_connections reached)"
            );
            continue;
        }

        // Per-source cap: one address (or IPv6 /64) may not take
        // every inbound slot. Counted from the pool rather than a
        // separate per-source counter so it cannot drift from it.
        // This loop is the only inserter of inbound entries, so
        // between here and the insert below the count can only fall.
        let from_source = inbound_from_source(&*pool.lock().await, peer_addr.ip());
        if from_source >= source_cap {
            stats.record_connection_rejected();
            stats.record_source_rejected();
            debug!(
                transport_id = %transport_id,
                peer_addr = %peer_addr,
                open_from_source = from_source,
                max = source_cap,
                "Rejecting inbound TCP connection (max_inbound_per_source reached)"
            );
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

        // Split and spawn receive task
        let (read_half, write_half) = stream.into_split();

        let recv_pool = pool.clone();
        let recv_packet_tx = packet_tx.clone();
        let recv_stats = stats.clone();
        let recv_key = key.clone();
        let send_key = key.clone();

        // Readiness barrier: the receive task must not reach its
        // cleanup path before the pool insert and counter bump below,
        // or it would remove nothing and leave an orphaned entry with
        // a permanently incremented inbound counter.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let id = next_conn_id();
        let msg2_sent = Arc::new(AtomicBool::new(false));
        let recv_msg2_sent = msg2_sent.clone();

        let recv_task = tokio::spawn(async move {
            tcp_receive_loop(
                read_half,
                transport_id,
                recv_key,
                id,
                recv_packet_tx,
                recv_pool,
                recv_stats,
                Direction::Inbound,
                Some(deadline),
                Some(ready_rx),
                recv_msg2_sent,
            )
            .await;
        });

        let (send_tx, send_rx) = mpsc::channel(SEND_QUEUE_DEPTH);
        let (path_tx, path_rx) = mpsc::channel(PATH_QUEUE_DEPTH);
        let send_task = tokio::spawn(tcp_send_loop(
            write_half,
            path_rx,
            send_rx,
            transport_id,
            send_key,
            id,
            pool.clone(),
            stats.clone(),
            msg2_sent,
        ));

        let conn = TcpConnection {
            send_tx,
            path_tx,
            send_task,
            recv_task,
            mtu: mss_mtu,
            established_at: Instant::now(),
            direction: Direction::Inbound,
            id,
        };

        // Counted under the pool lock, so that nothing can take the entry out
        // and count it out before it has been counted in.
        let replaced = {
            let mut pool_guard = pool.lock().await;
            let replaced = pool_guard.insert(key, conn);
            if replaced.is_none() {
                stats.record_pool_inbound_added();
            }
            replaced
        };
        // The count taken at the gate plus this connection, unless it took
        // the place of one counted there. It can read one high if a
        // connection from the same source closed since the gate.
        let open_from_source = from_source + usize::from(replaced.is_none());
        if let Some(old) = replaced {
            // The last connection from this address and port has closed, but
            // its receive loop has not cleaned up yet. The new connection
            // keeps its slot, which is why nothing was counted above: a loop
            // removes only the entry with its own id, so the old one will
            // find the new connection's, remove nothing and count nothing
            // out. Counting the new one as well would lose a slot until the
            // daemon restarts. An inbound key only ever holds an inbound
            // connection.
            old.recv_task.abort();
            old.send_task.abort();
        }

        stats.record_connection_accepted();

        // Release the receive task now that both the pool entry and
        // the inbound counter are in place.
        let _ = ready_tx.send(());

        debug!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            local_addr = %local_addr,
            mss_mtu,
            open_from_source,
            open_total = stats.pool_inbound_count(),
            "Accepted inbound TCP connection"
        );
    }
}
