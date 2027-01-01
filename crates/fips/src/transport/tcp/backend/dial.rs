//! Dialling a peer.

use super::super::stats::TcpStats;
use super::conn::start_connection;
use super::socket::{configure_socket, read_mss_mtu};
use crate::config::TcpConfig;
use crate::transport::pool::{Pool, Shared};
use crate::transport::stream::ConnectOutcome;
use crate::transport::{PacketTx, TransportError, resolve_socket_addrs};
use fips_core::transport::stream::PoolKey;
use fips_core::transport::stream::table::ConnId;
use fips_core::transport::{TransportAddr, TransportId};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::debug;

/// What a dial's task needs of its transport.
#[derive(Clone)]
pub(crate) struct Dialler {
    pub(crate) transport_id: TransportId,
    pub(crate) config: TcpConfig,
    pub(crate) packet_tx: PacketTx,
    pub(crate) pool: Arc<Pool>,
    pub(crate) stats: Arc<TcpStats>,
}

impl Dialler {
    /// The task of dial `id`, which opens a connection to `remote`.
    pub(crate) async fn dial(self, id: ConnId, remote: TransportAddr) {
        let opened = open_connection(self.transport_id, &remote, &self.config, &self.stats).await;
        self.ended(id, &remote, opened);
    }

    /// Report what dial `id` to `remote` came to. A connection it opened joins the
    /// pool there and then, whether or not anyone is waiting for it. If the
    /// transport was stopped meanwhile it is nobody's, and is closed here.
    pub(crate) fn ended(&self, id: ConnId, remote: &TransportAddr, opened: ConnectOutcome) {
        let mut shared = self.pool.lock();
        let (stream, mss_mtu) = match opened {
            Ok(opened) => opened,
            Err(error) => return shared.failed(id, remote, error),
        };
        if !shared.dialled(id, remote) {
            return;
        }
        self.join(&mut shared, remote, stream, mss_mtu);
        drop(shared);
        debug!(
            transport_id = %self.transport_id,
            remote_addr = %remote,
            mss_mtu,
            "TCP connection established (background connect)"
        );
    }

    /// Make `stream`, just opened to `remote`, a connection of the pool: start its
    /// two loops and count it.
    pub(crate) fn join(
        &self,
        shared: &mut Shared,
        remote: &TransportAddr,
        stream: TcpStream,
        mss_mtu: u16,
    ) {
        let key = PoolKey::outbound(remote.clone());
        shared.join(key.clone(), None, |id| {
            start_connection(
                stream,
                &key,
                id,
                mss_mtu,
                self.transport_id,
                &self.packet_tx,
                &self.pool,
                &self.stats,
            )
        });
        self.stats.record_connection_established();
    }
}

/// Dial `remote_addr` and set the socket up, for a connection that can join.
///
/// Failures are counted here, where they happen; whoever later takes the result
/// does not count them again.
async fn open_connection(
    transport_id: TransportId,
    remote_addr: &TransportAddr,
    config: &TcpConfig,
    stats: &TcpStats,
) -> ConnectOutcome {
    // Resolve address (may involve DNS for hostnames)
    let socket_addrs: Vec<_> = resolve_socket_addrs(remote_addr).await?.collect();

    // A refusal is logged with its OS error by connect_to_any_addr.
    let timeout_ms = config.connect_timeout_ms();
    let connected = connect_to_any_addr(transport_id, remote_addr, &socket_addrs, timeout_ms).await;
    let stream = match connected {
        Ok(stream) => stream,
        Err(error @ TransportError::ConnectionRefused) => {
            stats.record_connect_refused();
            return Err(error);
        }
        Err(error @ TransportError::Timeout) => {
            stats.record_connect_timeout();
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                "Background TCP connect timed out"
            );
            return Err(error);
        }
        Err(error) => return Err(error),
    };

    // Configure socket options via socket2
    let std_stream = stream
        .into_std()
        .map_err(|e| TransportError::StartFailed(format!("into_std: {}", e)))?;
    configure_socket(&std_stream, config)?;

    // Read TCP_MAXSEG for the logs; it bounds nothing
    let mss_mtu = read_mss_mtu(&std_stream, config.mtu());

    // Convert back to tokio
    let stream = TcpStream::from_std(std_stream)
        .map_err(|e| TransportError::StartFailed(format!("from_std: {}", e)))?;

    Ok((stream, mss_mtu))
}

/// Connect to the first reachable of a peer's resolved addresses within one timeout.
pub(crate) async fn connect_to_any_addr(
    transport_id: TransportId,
    remote_addr: &TransportAddr,
    socket_addrs: &[SocketAddr],
    timeout_ms: u64,
) -> Result<TcpStream, TransportError> {
    if socket_addrs.is_empty() {
        return Err(TransportError::InvalidAddress(format!(
            "DNS resolution returned no addresses for {}",
            remote_addr
        )));
    }

    // Try candidates in resolver order within one overall connection timeout.
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(socket_addrs),
    )
    .await
    {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => {
            // Tokio returns the last candidate's error; keep it in the log,
            // since the returned variant does not carry it.
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                error = %error,
                "TCP connect failed"
            );
            Err(TransportError::ConnectionRefused)
        }
        Err(_) => Err(TransportError::Timeout),
    }
}
