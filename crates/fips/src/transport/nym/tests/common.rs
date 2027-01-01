//! Helpers that more than one of the files beside this one uses.

use super::*;
use crate::config::TcpConfig;
use crate::transport::packet_channel;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;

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

/// msg1 wire size: 4 prefix + 4 sender_idx + 106 noise_msg1 = 114 bytes.
const MSG1_WIRE_SIZE: usize = 114;

/// msg1 payload_len: sender_idx(4) + noise_msg1(106) = 110.
const MSG1_PAYLOAD_LEN: u16 = (MSG1_WIRE_SIZE - 4) as u16;

/// Build a msg1 FMP frame (114 bytes) that `read_fmp_packet` accepts.
pub(super) fn build_msg1_frame() -> Vec<u8> {
    let mut frame = vec![0xAA; MSG1_WIRE_SIZE];
    frame[0] = 0x01; // ver=0, phase=1
    frame[1] = 0x00; // flags
    frame[2..4].copy_from_slice(&MSG1_PAYLOAD_LEN.to_le_bytes());
    frame
}
