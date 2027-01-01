//! The two loops of a connection, its writer and its reader, and the line its
//! end is logged with.

use super::super::pool::ConnectionPool;
use super::super::stats::TcpStats;
use crate::transport::framing::{RECV_CEILING, StreamError, read_fmp_packet};
use crate::transport::stream::{ConnId, remove_own};
use crate::transport::{PacketTx, ReceivedPacket};
use fips_core::transport::stream::{Direction, InboundDeadline, PoolKey, is_msg2};
use fips_core::transport::{TransportAddr, TransportId};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, trace};

/// The close reason for a receive that failed with `e`.
fn read_failure_reason(e: &StreamError) -> &'static str {
    match e {
        StreamError::Io(io) => match io.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => "remote-closed",
            _ => "read-error",
        },
        StreamError::Frame(_) => "framing",
    }
}

/// The record of one connection's receive loop, logged as its close line
/// when the loop ends, however it ends.
///
/// It is logged from `Drop` because a loop can also end by being aborted:
/// closing the connection, a failed write, stopping the transport and a new
/// connection from the same address and port all abort the receive task, which
/// drops the loop at its await point and runs nothing after it. The frame
/// count lives in the loop, so no other site can log it.
struct CloseNote {
    transport_id: TransportId,
    remote_addr: TransportAddr,
    direction: Direction,
    started: Instant,
    /// Complete frames received.
    frames: u64,
    /// Set by the writer once it has written a msg2 on the connection.
    msg2_sent: Arc<AtomicBool>,
    /// Why the loop ended. Left at `local` when it is aborted, which only
    /// this node does. That includes a connection the remote closed and
    /// replaced with a new one before this loop had read the close.
    reason: &'static str,
}

impl Drop for CloseNote {
    fn drop(&mut self) {
        debug!(
            transport_id = %self.transport_id,
            remote_addr = %self.remote_addr,
            direction = ?self.direction,
            lifetime_s = self.started.elapsed().as_secs(),
            frames = self.frames,
            msg2_sent = self.msg2_sent.load(Ordering::Relaxed),
            reason = %self.reason,
            "Closed TCP connection"
        );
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
/// On a write error the connection is removed from the pool, mirroring
/// `tcp_receive_loop`'s teardown contract: the pool entry is removed and the
/// direction counter decremented only when the removal returned `Some`, so a
/// concurrent `close`/`stop` of the same address cannot double-count. The
/// receive task is aborted here rather than left to notice on its own, because
/// a half-closed connection is not something either side should keep.
///
/// The entry is removed only when it carries this connection's `id`. A writer
/// can outlive its entry, and by the time its write fails a newer connection
/// may hold the same four-tuple; that one is left alone.
///
/// Frames are written whole. A partial write followed by an error takes the
/// connection down with it, so the peer never sees a frame it cannot
/// resynchronise from.
///
/// `msg2_sent` is set once a msg2 has been written, for the receive loop's
/// close line.
///
/// Path messages (`paths`) are taken before data (`frames`) whenever both
/// are waiting, so a probe waits behind at most the frame being written. The
/// loop ends when both queues' senders have gone and both queues are empty.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn tcp_send_loop(
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut paths: mpsc::Receiver<Vec<u8>>,
    mut frames: mpsc::Receiver<Vec<u8>>,
    transport_id: TransportId,
    key: PoolKey,
    id: ConnId,
    pool: ConnectionPool,
    stats: Arc<TcpStats>,
    msg2_sent: Arc<AtomicBool>,
) {
    let remote_addr = &key.remote;
    loop {
        let frame = tokio::select! {
            biased;
            Some(frame) = paths.recv() => frame,
            Some(frame) = frames.recv() => frame,
            else => break,
        };
        match writer.write_all(&frame).await {
            Ok(()) => {
                if is_msg2(&frame) {
                    msg2_sent.store(true, Ordering::Relaxed);
                }
                stats.record_send(frame.len());
                trace!(
                    transport_id = %transport_id,
                    remote_addr = %remote_addr,
                    bytes = frame.len(),
                    "TCP packet sent"
                );
            }
            Err(e) => {
                stats.record_send_error();
                debug!(
                    transport_id = %transport_id,
                    remote_addr = %remote_addr,
                    error = %e,
                    "TCP write failed; dropping connection"
                );
                let removed = {
                    let mut pool = pool.lock().await;
                    remove_own(&mut pool, &key, id)
                };
                // The removed entry's `send_task` is this task, which returns
                // below, so only the receive task needs stopping.
                if let Some(conn) = removed {
                    conn.recv_task.abort();
                    match conn.direction {
                        Direction::Inbound => stats.record_pool_inbound_removed(),
                        Direction::Outbound => stats.record_pool_outbound_removed(),
                    }
                }
                return;
            }
        }
    }
    // Both senders are gone: the pool entry was dropped, so the connection
    // is already being torn down and there is nothing to clean up here.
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
/// via the packet channel. On error or EOF, removes the
/// connection from the pool and exits. `direction` is captured here so
/// the cleanup path can decrement the correct `pool_inbound` /
/// `pool_outbound` counter regardless of whether the matching pool
/// entry survived to be removed.
///
/// `deadline` bounds the wait for every complete frame: the first-frame
/// deadline until one arrives, the idle deadline for each one after. It is
/// `Some` for inbound connections (which hold a capped pool slot from
/// accept) and `None` for outbound ones. `ready_rx`, when
/// present, is the accept loop's readiness barrier: the loop must not run
/// its cleanup before the accept loop has inserted the pool entry.
///
/// `id` is the connection's identity. The cleanup removes the entry at
/// `remote_addr` only when it carries this id, so a loop whose entry has
/// already been replaced by a newer connection at the same address leaves
/// that connection alone. When it does remove its own entry it also stops the
/// entry's writer: the loop ended on EOF, a read error or a missed deadline,
/// and frames still queued for a connection in that state are not worth
/// writing.
///
/// Every loop logs one close line when it ends, through a [`CloseNote`]
/// created on entry; `msg2_sent` is shared with the connection's writer.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn tcp_receive_loop(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    transport_id: TransportId,
    key: PoolKey,
    id: ConnId,
    packet_tx: PacketTx,
    pool: ConnectionPool,
    stats: Arc<TcpStats>,
    direction: Direction,
    deadline: Option<InboundDeadline>,
    ready_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    msg2_sent: Arc<AtomicBool>,
) {
    let remote_addr = &key.remote;
    let mut note = CloseNote {
        transport_id,
        remote_addr: remote_addr.clone(),
        direction,
        started: Instant::now(),
        frames: 0,
        msg2_sent,
        reason: "local",
    };
    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        "TCP receive loop starting"
    );

    // An `Err` here means the accept loop went away between the insert and
    // the signal. Fall through to the cleanup below rather than returning,
    // so a pooled entry cannot be stranded with the counter incremented.
    let admitted = match ready_rx {
        Some(rx) => rx.await.is_ok(),
        None => true,
    };

    if admitted {
        let ceiling = if node_fault!(TcpRecvBoundedByMtu) {
            pool.lock().await.get(&key).map_or(RECV_CEILING, |c| c.mtu)
        } else {
            RECV_CEILING
        };
        let mut first = true;
        loop {
            let read = match deadline {
                // Bound every read. A remote that goes silent, before or after
                // its first frame, otherwise holds its inbound slot for as
                // long as it keeps the socket open.
                Some(d) => {
                    let limit = d.for_read(first);
                    match tokio::time::timeout(limit, read_fmp_packet(&mut reader, ceiling)).await {
                        Ok(result) => result,
                        Err(_) => {
                            // Not a recv error: `record_recv_error` means
                            // framing or I/O failure, and folding deadline
                            // expiries into it corrupts that counter.
                            debug!(
                                transport_id = %transport_id,
                                remote_addr = %remote_addr,
                                deadline = InboundDeadline::phase(first),
                                timeout_secs = limit.as_secs_f64(),
                                "No complete frame within the inbound deadline, dropping inbound connection"
                            );
                            note.reason = InboundDeadline::phase(first);
                            break;
                        }
                    }
                }
                None => read_fmp_packet(&mut reader, ceiling).await,
            };
            first = false;

            match read {
                Ok(data) => {
                    note.frames += 1;
                    stats.record_recv(data.len());

                    trace!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        bytes = data.len(),
                        "TCP packet received"
                    );

                    let packet = ReceivedPacket::new(transport_id, key.remote.clone(), data);

                    if packet_tx.send(packet).await.is_err() {
                        debug!(
                            transport_id = %transport_id,
                            "Packet channel closed, stopping TCP receive loop"
                        );
                        note.reason = "channel-closed";
                        break;
                    }
                }
                Err(e) => {
                    stats.record_recv_error();
                    // EOF or protocol error — remove connection from pool
                    debug!(
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        error = %e,
                        "TCP receive error, removing connection"
                    );
                    note.reason = read_failure_reason(&e);
                    break;
                }
            }
        }
    }

    // Clean up: remove ourselves from the pool, then decrement the
    // direction-specific pool counter. Decrement is conditional on the
    // entry actually being removed so a double-cleanup never drives
    // the counter below zero.
    let mut pool_guard = pool.lock().await;
    let removed = remove_own(&mut pool_guard, &key, id);
    drop(pool_guard);
    if let Some(conn) = removed {
        conn.send_task.abort();
        match direction {
            Direction::Inbound => stats.record_pool_inbound_removed(),
            Direction::Outbound => stats.record_pool_outbound_removed(),
        }
    }

    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        direction = ?direction,
        "TCP receive loop stopped"
    );
}
