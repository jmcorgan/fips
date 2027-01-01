//! Helpers that more than one of the files beside this one uses.

use super::*;
use crate::config::{DirectoryServiceConfig, TcpConfig};
use crate::testutil::until_stopped;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;

pub(super) fn make_config() -> TorConfig {
    TorConfig {
        socks5_addr: Some("127.0.0.1:19050".to_string()),
        ..Default::default()
    }
}

/// A destination TCP transport behind a mock SOCKS5 proxy, and a
/// started Tor transport pointed at the proxy.
pub(super) async fn tor_behind_mock_proxy() -> (
    TorTransport,
    TcpTransport,
    crate::transport::PacketRx,
    TransportAddr,
) {
    let (dest_tx, dest_rx) = packet_channel(32);
    let dest_config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut dest = TcpTransport::new(TransportId::new(100), None, dest_config, dest_tx);
    dest.start_async().await.unwrap();
    let dest_addr = dest.local_addr().unwrap();

    let mock = MockSocks5Server::new(dest_addr).await.unwrap();
    let proxy_addr = mock.addr();
    let _proxy_handle = mock.spawn();

    let (tx, _rx) = packet_channel(32);
    let config = TorConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        ..Default::default()
    };
    let mut t = TorTransport::new(TransportId::new(200), None, config, tx);
    t.start_async().await.unwrap();
    let target = TransportAddr::from_string(&dest_addr.to_string());
    (t, dest, dest_rx, target)
}

/// Put a connection with these two tasks into `pool`: one that the listener at
/// `accepted_on` took in, or one this end opened.
pub(super) fn join_by_hand(
    pool: &ProxiedPool<Direction>,
    stats: &TorStats,
    remote: &TransportAddr,
    accepted_on: Option<SocketAddr>,
    [writer, reader]: [JoinHandle<()>; 2],
) {
    let meta = match accepted_on {
        Some(_) => Direction::Inbound,
        None => Direction::Outbound,
    };
    let conn = ProxiedConnection {
        send_tx: tokio::sync::mpsc::channel(1).0,
        path_tx: tokio::sync::mpsc::channel(1).0,
        send_task: writer,
        recv_task: reader,
        mtu: 1400,
        established_at: Instant::now(),
        meta,
        id: next_conn_id(),
    };
    let mut pool = pool.try_lock().expect("precondition: the pool is free");
    pool.insert(remote.clone(), conn);
    match meta {
        Direction::Inbound => stats.record_pool_inbound_added(),
        Direction::Outbound => stats.record_pool_outbound_added(),
    }
}

/// Give `t` a dial to `remote` that runs until it is stopped, and calls `then` as
/// it ends.
pub(super) fn dial_by_hand(
    t: &TorTransport,
    remote: &TransportAddr,
    then: impl FnOnce() + Send + 'static,
) {
    let task = until_stopped(then);
    let mut dials = t.connecting.try_lock().expect("precondition: nobody dials");
    dials.insert(remote.clone(), ConnectingEntry { task });
}

/// A started transport in `directory` mode that hands its frames to `tx`, and
/// where its listener is, to which Tor would forward the onion service. `set`
/// does what else the test wants before the start.
///
/// The port is picked free and then bound by the transport, so another process
/// can take it in between; a failed start is tried again on another.
pub(super) async fn onion_service(
    max_inbound_connections: Option<usize>,
    tx: PacketTx,
    set: impl Fn(&mut TorTransport),
) -> (TorTransport, SocketAddr) {
    let dir = tempfile::TempDir::new().unwrap();
    let hostname = dir.path().join("hostname");
    std::fs::write(&hostname, format!("{}.onion\n", "a".repeat(56))).unwrap();
    for _ in 0..5 {
        let listen = crate::testutil::closed_tcp_port();
        let config = TorConfig {
            mode: Some("directory".to_string()),
            max_inbound_connections,
            directory_service: Some(DirectoryServiceConfig {
                hostname_file: Some(hostname.to_str().unwrap().to_string()),
                bind_addr: Some(listen.to_string()),
            }),
            ..make_config()
        };
        let mut t = TorTransport::new(TransportId::new(1), None, config, tx.clone());
        set(&mut t);
        if t.start_async().await.is_ok() {
            return (t, listen);
        }
    }
    panic!("precondition: an onion listener can be bound on loopback");
}
