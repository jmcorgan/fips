//! Helpers that more than one of the files beside this one uses.

use super::*;
use crate::config::TcpConfig;
use crate::testutil::{until_stopped, wait_until};
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;
use tokio::task::JoinHandle;

/// Test config: a syntactically valid loopback proxy address, with the
/// startup readiness probe disabled (no real nym-socks5-client runs in
/// unit tests) and a short connect timeout to bound any accidental dial.
pub(super) fn make_config() -> NymConfig {
    NymConfig {
        socks5_addr: Some("127.0.0.1:1080".to_string()),
        startup_timeout_secs: Some(0),
        connect_timeout_ms: Some(2000),
        ..Default::default()
    }
}

/// A destination TCP transport behind a mock SOCKS5 proxy, and a started
/// Nym transport dialing through it.
pub(super) async fn nym_via_mock_proxy() -> (
    TcpTransport,
    crate::transport::PacketRx,
    NymTransport,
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

    let (nym_tx, _nym_rx) = packet_channel(32);
    let nym_config = NymConfig {
        socks5_addr: Some(proxy_addr.to_string()),
        startup_timeout_secs: Some(5),
        connect_timeout_ms: Some(5000),
        ..Default::default()
    };
    let mut nym = NymTransport::new(TransportId::new(200), None, nym_config, nym_tx);
    nym.start_async().await.unwrap();
    let target = TransportAddr::from_string(&dest_addr.to_string());
    (dest, dest_rx, nym, target)
}

/// Put a connection to `remote` with these two tasks into the pool of `t`.
pub(super) fn join_by_hand(
    t: &NymTransport,
    remote: &TransportAddr,
    [writer, reader]: [JoinHandle<()>; 2],
) {
    let key = PoolKey::outbound(remote.clone());
    t.pool.lock().join(key, None, |_| Connection {
        wake: Arc::default(),
        send_task: writer,
        recv_task: reader,
        mtu: 1400,
    });
}

/// Give `t` a dial to `remote` that runs until it is stopped, and calls `then` as
/// it ends.
pub(super) fn dial_by_hand(
    t: &NymTransport,
    remote: &TransportAddr,
    then: impl FnOnce() + Send + 'static,
) {
    t.pool.lock().dial(remote, |_| until_stopped(then));
}

/// Wait until the background connect to `target` has ended, without asking what it
/// came to.
pub(super) async fn wait_connect_finished(t: &NymTransport, target: &TransportAddr) {
    let finished = wait_until(
        || t.pool.lock().table().dial(target).is_none(),
        Duration::from_secs(3),
    )
    .await;
    assert!(finished, "background connect to {target} never finished");
}
