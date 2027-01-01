//! The connections of a transport that dials through a SOCKS5 proxy: how one is
//! set up, and its two loops, the writer and the reader.
//!
//! Which connections there are, how long one may stay silent, which frame goes
//! out next and what is refused is decided by the transport's table, which is
//! asked through its [pool](crate::transport::pool). The code here reads and
//! writes.

use super::ProxiedStats;
use crate::transport::framing::{RECV_CEILING, read_fmp_packet};
use crate::transport::pool::{Connection, Pool, Shared, read_end};
use crate::transport::stream::ConnectOutcome;
use crate::transport::{ConnectionState, Lane, PacketTx, ReceivedPacket};
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::{ConnId, End, Next, Unsent};
use fips_core::transport::{TransportAddr, TransportId};
use std::sync::{Arc, MutexGuard};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Notify;
use tracing::{debug, trace};

/// What the connections of one transport have in common.
pub(crate) struct Proxied<S> {
    /// The transport's name in the log: "Tor" or "Nym".
    pub(crate) label: &'static str,
    pub(crate) transport_id: TransportId,
    pub(crate) packet_tx: PacketTx,
    pub(crate) pool: Arc<Pool>,
    pub(crate) stats: Arc<S>,
    /// Logs that a receive loop has stopped, with the fields and under the target
    /// of the transport.
    pub(crate) stopped: fn(TransportId, &PoolKey),
}

impl<S> Clone for Proxied<S> {
    fn clone(&self) -> Self {
        Self {
            label: self.label,
            transport_id: self.transport_id,
            packet_tx: self.packet_tx.clone(),
            pool: self.pool.clone(),
            stats: self.stats.clone(),
            stopped: self.stopped,
        }
    }
}

impl<S: ProxiedStats> Proxied<S> {
    /// Report what dial `id` to `remote` came to. A connection it opened joins the
    /// pool there and then, whether or not anyone is waiting for it, and the
    /// answer is true. If the transport was stopped meanwhile it is nobody's, and
    /// is closed here.
    pub(crate) fn dialled(
        &self,
        id: ConnId,
        remote: &TransportAddr,
        opened: ConnectOutcome,
    ) -> bool {
        let mut shared = self.pool.lock();
        let (stream, mtu) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                shared.failed(id, remote, error);
                return false;
            }
        };
        let known = shared.dialled(id, remote);
        if known {
            self.join_dialled(&mut shared, remote, stream, mtu);
        }
        known
    }

    /// Make `stream`, just opened to `remote`, a connection of the pool: start its
    /// two loops and count it.
    pub(crate) fn join_dialled(
        &self,
        shared: &mut Shared,
        remote: &TransportAddr,
        stream: TcpStream,
        mtu: u16,
    ) {
        let key = PoolKey::outbound(remote.clone());
        shared.join(key.clone(), None, |id| self.start(stream, &key, id, mtu));
        self.stats.record_connection_established();
    }

    /// Start the receive loop and the writer of `stream`, a connection just opened
    /// or accepted, which is joining the pool as `id` and is named by `key`.
    ///
    /// The caller holds the pool's lock until it has joined, so neither loop may
    /// hold anything that takes it before it runs.
    pub(crate) fn start(
        &self,
        stream: TcpStream,
        key: &PoolKey,
        id: ConnId,
        mtu: u16,
    ) -> Connection {
        let (read_half, write_half) = stream.into_split();
        let recv_task = tokio::spawn(receive_loop(self.clone(), read_half, key.clone(), id));
        let wake = Arc::new(Notify::new());
        let send_task = tokio::spawn(send_loop(
            self.clone(),
            write_half,
            key.clone(),
            id,
            wake.clone(),
        ));
        Connection {
            wake,
            send_task,
            recv_task,
            mtu,
        }
    }
}

/// Queue `frame` in `lane` for the writer of the connection to `addr`, and wake
/// that writer if it waits. Never dials and never awaits the wire.
///
/// With no connection, someone wants one all the same, so what the last dial came
/// to is told here if nobody has asked.
pub(crate) fn send(
    mut shared: MutexGuard<'_, Shared>,
    addr: &TransportAddr,
    lane: Lane,
    frame: Vec<u8>,
) -> Result<(), Unsent> {
    let queued = shared.send(addr, lane, frame);
    let gone = matches!(queued, Err(Unsent::NotConnected));
    let why = gone.then(|| shared.ask(addr));
    drop(shared);
    if let Some(ConnectionState::Failed(error)) = why {
        debug!(
            remote_addr = %addr,
            error = %error,
            "Background SOCKS5 connect failed, nothing to send on"
        );
    }
    if let Some(wake) = queued? {
        wake.notify_one();
    }
    Ok(())
}

/// Per-connection writer task: the only place a write to a proxied stream is
/// ever awaited.
///
/// The reasoning is the TCP transport's, and the shape is deliberately the
/// same. `write_all` blocks once the local socket to the proxy stops draining,
/// and the callers are the rx loop's tick handlers, where that holds every
/// other arm of the select. The loop owns the write half, so nothing else can
/// block on it.
///
/// It asks the table for one frame at a time, waits for `wake` when there is
/// none, and ends when the table says so, once its connection was closed and
/// everything queued is written. If a write fails the connection leaves the pool
/// with this loop and its receive loop is stopped. It is taken out by its `id`,
/// so a writer that outlives its connection leaves a newer one at the same
/// address alone.
pub(crate) async fn send_loop<S: ProxiedStats>(
    of: Proxied<S>,
    mut writer: OwnedWriteHalf,
    key: PoolKey,
    id: ConnId,
    wake: Arc<Notify>,
) {
    let _takes_out = of.pool.takes_out(id, |_| {});
    let remote_addr = &key.remote;
    loop {
        // On a line of its own, so the lock is free again before any wait.
        let next = of.pool.lock().next_frame(id);
        let frame = match next {
            Next::Write(frame) => frame,
            Next::Wait => {
                wake.notified().await;
                continue;
            }
            Next::Stop => break,
        };
        if let Err(e) = writer.write_all(&frame).await {
            of.stats.record_send_error();
            debug!(
                transport_id = %of.transport_id,
                remote_addr = %remote_addr,
                error = %e,
                "{} write failed; dropping connection",
                of.label
            );
            return;
        }
        of.stats.record_send(frame.len());
        trace!(
            transport_id = %of.transport_id,
            remote_addr = %remote_addr,
            bytes = frame.len(),
            "{} packet sent",
            of.label
        );
    }
    trace!(
        transport_id = %of.transport_id,
        remote_addr = %remote_addr,
        "{} writer task exiting",
        of.label
    );
}

/// Per-connection receive loop: reads complete FMP packets, delivers them to the
/// node, and takes the connection out of the pool when it ends.
///
/// Every frame is read up to `RECV_CEILING`, whatever the local `mtu`, as
/// the TCP receive loop reads: nothing tells a sender its peer's `mtu`, so a
/// peer configured higher sends frames above it, and bounding receives by
/// the local value would drop the connection on the first of them.
///
/// The table says how long each frame may take: the first when the loop starts,
/// each later one when it is told of the frame before, and that time runs from
/// the delivery of that frame. The first question waits until the connection has
/// joined, since whoever started this loop holds the pool's lock until then.
///
/// The connection is taken out by its `id`, so a loop whose connection has been
/// replaced leaves the newer one at its address alone. When it takes its own out
/// it also stops the writer: frames still queued for a connection that has ended
/// are not worth writing.
pub(crate) async fn receive_loop<S: ProxiedStats>(
    of: Proxied<S>,
    mut reader: OwnedReadHalf,
    key: PoolKey,
    id: ConnId,
) {
    let _takes_out = of.pool.takes_out(id, |_| {});
    let transport_id = of.transport_id;
    let remote_addr = &key.remote;
    debug!(
        transport_id = %transport_id,
        remote_addr = %remote_addr,
        "{} receive loop starting",
        of.label
    );
    let ceiling = if node_fault!(ProxiedRecvBoundedByMtu) {
        of.pool.lock().conn(id).map_or(RECV_CEILING, |c| c.mtu)
    } else {
        RECV_CEILING
    };

    // A connection that has left was taken out by someone who stops this loop.
    let Some(mut next) = of.pool.lock().table().first_read(id) else {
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
                Err(_) => break of.pool.lock().expired(id),
            },
            None => read.await,
        };
        let data = match read {
            Ok(data) => data,
            Err(e) => {
                of.stats.record_recv_error();
                debug!(
                    transport_id = %transport_id,
                    remote_addr = %remote_addr,
                    error = %e,
                    "{} receive error, removing connection",
                    of.label
                );
                break of.pool.lock().ended(id, read_end(&e));
            }
        };
        next = match of.pool.lock().frame(id) {
            Some(next) => next,
            None => return,
        };
        of.stats.record_recv(data.len());
        trace!(
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            bytes = data.len(),
            "{} packet received",
            of.label
        );

        let packet = ReceivedPacket::new(transport_id, remote_addr.clone(), data);
        if of.packet_tx.send(packet).await.is_err() {
            debug!(
                transport_id = %transport_id,
                "Packet channel closed, stopping {} receive loop",
                of.label
            );
            break of.pool.lock().ended(id, End::ChannelClosed);
        }
    };

    if let Some(left) = left {
        left.conn.send_task.abort();
        if let End::Silent { limit, .. } = left.closed.end {
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                deadline = left.closed.end.reason(),
                timeout_secs = limit.as_secs_f64(),
                "No complete frame within the inbound deadline, dropping inbound {} connection",
                of.label
            );
        }
    }
    (of.stopped)(transport_id, &key);
}

#[cfg(test)]
#[path = "tests/conn.rs"]
mod conn_tests;
