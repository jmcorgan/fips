//! The two loops of a connection, its writer and its reader, and how it ends.

use super::super::stats::TcpStats;
use crate::time::TimerInstant;
use crate::transport::framing::{RECV_CEILING, read_fmp_packet};
use crate::transport::pool::{Connection, Pool, read_end};
use crate::transport::{PacketTx, ReceivedPacket};
use fips_core::time::Instant as _;
use fips_core::transport::TransportId;
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::{Closed, ConnId, End, Next};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tracing::{debug, trace};

/// Log the close line of a connection. Each has one, whoever ended it.
pub(crate) fn log_closed(transport_id: TransportId, closed: &Closed<TimerInstant>) {
    let entry = &closed.entry;
    let lifetime = TimerInstant::now().saturating_duration_since(entry.since);
    debug!(
        transport_id = %transport_id,
        remote_addr = %entry.key.remote,
        direction = ?entry.key.direction(),
        lifetime_s = lifetime.as_secs(),
        frames = entry.frames,
        msg2_sent = closed.msg2,
        reason = %closed.end.reason(),
        "Closed TCP connection"
    );
}

/// Start the receive loop and the writer of `stream`, a connection just opened
/// or accepted, which is joining the pool as `id` and is named by `key`.
///
/// The caller holds the pool's lock until it has joined, so neither loop may
/// hold anything that takes it before it runs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_connection(
    stream: TcpStream,
    key: &PoolKey,
    id: ConnId,
    mss_mtu: u16,
    transport_id: TransportId,
    packet_tx: &PacketTx,
    pool: &Arc<Pool>,
    stats: &Arc<TcpStats>,
) -> Connection {
    let (read_half, write_half) = stream.into_split();

    let recv_task = tokio::spawn(tcp_receive_loop(
        read_half,
        transport_id,
        key.clone(),
        id,
        packet_tx.clone(),
        pool.clone(),
        stats.clone(),
    ));

    let wake = Arc::new(Notify::new());
    let send_task = tokio::spawn(tcp_send_loop(
        write_half,
        transport_id,
        key.clone(),
        id,
        pool.clone(),
        wake.clone(),
        stats.clone(),
    ));

    Connection {
        wake,
        send_task,
        recv_task,
        mtu: mss_mtu,
    }
}

/// Per-connection writer task: the only place a TCP write is ever awaited.
///
/// This exists so the caller does not await the wire. `write_all` on a stream
/// blocks once the kernel send buffer fills, which is precisely what a peer
/// that has stopped draining causes — and the callers are the rx loop's tick
/// handlers, where blocking holds every other arm of the select behind it. The
/// loop owns the write half outright, so no other task can hold it and no
/// other task can be held by it.
///
/// It asks the table for one frame at a time: path messages come before data,
/// so a probe waits behind at most the frame being written. When there is none
/// it waits for `wake`, and it ends when the table says so, once its connection
/// was closed and everything queued is written.
///
/// On a write error the connection is taken out of the pool, as
/// `tcp_receive_loop` does when it ends. The receive task is aborted with it
/// rather than left to notice on its own, because a half-closed connection is
/// not something either side should keep.
///
/// It is taken out by its `id`. A writer can outlive its connection's place in
/// the pool, and by the time its write fails a newer connection may have the
/// same four-tuple; that one is left alone.
///
/// Frames are written whole. A partial write followed by an error takes the
/// connection down with it, so the peer never sees a frame it cannot
/// resynchronise from.
pub(crate) async fn tcp_send_loop(
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    transport_id: TransportId,
    key: PoolKey,
    id: ConnId,
    pool: Arc<Pool>,
    wake: Arc<Notify>,
    stats: Arc<TcpStats>,
) {
    let _takes_out = pool.takes_out(id, |left| log_closed(transport_id, &left.closed));
    let remote_addr = &key.remote;
    loop {
        // On a line of its own, so the lock is free again before any wait.
        let next = pool.lock().next_frame(id);
        let frame = match next {
            Next::Write(frame) => frame,
            Next::Wait => {
                wake.notified().await;
                continue;
            }
            Next::Stop => break,
        };
        if let Err(e) = writer.write_all(&frame).await {
            stats.record_send_error();
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                error = %e,
                "TCP write failed; dropping connection"
            );
            return;
        }
        stats.record_send(frame.len());
        trace!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            bytes = frame.len(),
            "TCP packet sent"
        );
    }
    // The connection has left the pool already, so there is nothing to clean up.
    trace!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        "TCP writer task exiting"
    );
}

/// Per-connection TCP receive loop.
///
/// Reads complete FMP packets using the stream reader, accepting
/// established frames up to `RECV_CEILING`, and delivers them to the node
/// via the packet channel. On error or EOF, takes the connection out of the
/// pool and exits.
///
/// The table says how long each frame may take: the first when the loop starts,
/// each later one when it is told of the frame before, and that time runs from
/// the delivery of that frame. The first question waits until the connection has
/// joined, since whoever started this loop holds the pool's lock until then.
///
/// `id` is the connection's identity. The connection is taken out by it, so a
/// loop whose connection has already been replaced by a
/// newer one at the same address leaves that one alone. When it does take its
/// own out it also stops the writer: the loop ended on EOF, a read error or a
/// missed deadline, and frames still queued for a connection in that state are
/// not worth writing.
pub(crate) async fn tcp_receive_loop(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    transport_id: TransportId,
    key: PoolKey,
    id: ConnId,
    packet_tx: PacketTx,
    pool: Arc<Pool>,
    stats: Arc<TcpStats>,
) {
    let _takes_out = pool.takes_out(id, |left| log_closed(transport_id, &left.closed));
    let remote_addr = &key.remote;
    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        "TCP receive loop starting"
    );
    let ceiling = if node_fault!(TcpRecvBoundedByMtu) {
        pool.lock().conn(id).map_or(RECV_CEILING, |c| c.mtu)
    } else {
        RECV_CEILING
    };

    // A connection that has left was taken out by someone who stops this loop
    // and logs its end.
    let Some(mut next) = pool.lock().table().first_read(id) else {
        return;
    };
    let left = loop {
        let read = read_fmp_packet(&mut reader, ceiling);
        let read = match next.within {
            Some(limit) => match tokio::time::timeout(limit, read).await {
                Ok(read) => read,
                // Not a recv error: `record_recv_error` means framing or I/O
                // failure, and folding deadline expiries into it corrupts
                // that counter.
                Err(_) => break pool.lock().expired(id),
            },
            None => read.await,
        };
        let data = match read {
            Ok(data) => data,
            Err(e) => {
                stats.record_recv_error();
                // EOF or protocol error — remove connection from pool
                debug!(
                    transport_id = %transport_id,
                    remote_addr = %remote_addr,
                    error = %e,
                    "TCP receive error, removing connection"
                );
                break pool.lock().ended(id, read_end(&e));
            }
        };
        next = match pool.lock().frame(id) {
            Some(next) => next,
            None => return,
        };
        stats.record_recv(data.len());
        trace!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            bytes = data.len(),
            "TCP packet received"
        );

        let packet = ReceivedPacket::new(transport_id, remote_addr.clone(), data);
        if packet_tx.send(packet).await.is_err() {
            debug!(
                transport_id = %transport_id,
                "Packet channel closed, stopping TCP receive loop"
            );
            break pool.lock().ended(id, End::ChannelClosed);
        }
    };

    if let Some(left) = &left {
        left.conn.send_task.abort();
        if let End::Silent { limit, .. } = left.closed.end {
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                deadline = left.closed.end.reason(),
                timeout_secs = limit.as_secs_f64(),
                "No complete frame within the inbound deadline, dropping inbound connection"
            );
        }
    }
    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        direction = ?key.direction(),
        "TCP receive loop stopped"
    );
    if let Some(left) = left {
        log_closed(transport_id, &left.closed);
    }
}
