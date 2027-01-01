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

/// msg1 wire size: 4 prefix + 4 sender_idx + 106 noise_msg1 = 114 bytes.
const MSG1_WIRE_SIZE: usize = 114;

/// msg1 payload_len: sender_idx(4) + noise_msg1(106) = 110.
const MSG1_PAYLOAD_LEN: u16 = (MSG1_WIRE_SIZE - 4) as u16;

/// Build a msg1 frame (114 bytes) for testing.
pub(super) fn build_msg1_frame() -> Vec<u8> {
    let mut frame = vec![0xAA; MSG1_WIRE_SIZE];
    frame[0] = 0x01; // ver=0, phase=1
    frame[1] = 0x00; // flags
    frame[2..4].copy_from_slice(&MSG1_PAYLOAD_LEN.to_le_bytes());
    frame
}
