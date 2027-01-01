//! Starting and stopping, and what the transport says of itself.

use super::test_common::make_config;
use super::*;
use crate::transport::packet_channel;

#[test]
fn test_config_defaults() {
    let config = NymConfig::default();
    assert_eq!(config.socks5_addr(), "127.0.0.1:1080");
    assert_eq!(config.connect_timeout_ms(), 300_000);
    assert_eq!(config.mtu(), 1400);
    assert_eq!(config.startup_timeout_secs(), 120);
}

#[test]
fn test_transport_type() {
    let (tx, _rx) = packet_channel(32);
    let transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    let tt = transport.transport_type();
    assert_eq!(tt.name, "nym");
    assert!(tt.connection_oriented);
    assert!(tt.reliable);
}

#[test]
fn test_accept_connections_false() {
    let (tx, _rx) = packet_channel(32);
    let transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    assert!(!transport.accept_connections());
}

#[test]
fn test_discover_returns_empty() {
    let (tx, _rx) = packet_channel(32);
    let transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    assert!(transport.discover().unwrap().is_empty());
}

#[test]
fn test_sync_methods_return_not_supported() {
    let (tx, _rx) = packet_channel(32);
    let mut transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    assert!(transport.start().is_err());
    assert!(transport.stop().is_err());
    let addr = TransportAddr::from_string("127.0.0.1:2121");
    assert!(transport.send(&addr, &[0u8; 10]).is_err());
}

#[tokio::test]
async fn test_start_stop() {
    let (tx, _rx) = packet_channel(32);
    let mut transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    assert_eq!(transport.state(), TransportState::Up);
    transport.stop_async().await.unwrap();
    assert_eq!(transport.state(), TransportState::Down);
}

#[tokio::test]
async fn test_double_start_fails() {
    let (tx, _rx) = packet_channel(32);
    let mut transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    transport.start_async().await.unwrap();
    assert!(transport.start_async().await.is_err());
}

#[tokio::test]
async fn test_stop_not_started_fails() {
    let (tx, _rx) = packet_channel(32);
    let mut transport = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    assert!(transport.stop_async().await.is_err());
}

#[tokio::test]
async fn test_invalid_socks5_addr_start_fails() {
    let (tx, _rx) = packet_channel(32);
    let config = NymConfig {
        socks5_addr: Some("not-a-host-port".to_string()),
        startup_timeout_secs: Some(0),
        ..Default::default()
    };
    let mut transport = NymTransport::new(TransportId::new(1), None, config, tx);
    assert!(transport.start_async().await.is_err());
}
