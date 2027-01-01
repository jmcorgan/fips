//! Helpers that more than one of the files beside this one uses.

use super::*;
use crate::config::TcpConfig;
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
