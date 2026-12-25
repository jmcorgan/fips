//! When the transport advertises: only once it has a listener for the port
//! number the advertisement carries.

use super::*;
use io::MockBleIo;

/// A transport with `advertise` on and `accept_connections` as given, once
/// started: the PSM it put on the air, if any, and how many times it did.
async fn advertised(accept: bool) -> (Option<u16>, u64) {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let config = BleConfig {
        advertise: Some(true),
        accept_connections: Some(accept),
        scan: Some(false),
        ..BleConfig::default()
    };
    let io = MockBleIo::new("hci0", near);
    let mut t = BleTransport::new(TransportId::new(1), None, config, io, tx);
    t.start_async().await.unwrap();
    assert_eq!(t.state, TransportState::Up);
    let seen = (
        t.io.advertised_psm(),
        t.stats.snapshot().advertisements_sent,
    );
    t.stop_async().await.unwrap();
    seen
}

#[tokio::test]
async fn a_transport_that_accepts_no_connections_does_not_advertise() {
    assert_eq!(advertised(false).await, (None, 0));
}

#[tokio::test]
async fn a_transport_that_accepts_connections_advertises_its_listener() {
    assert_eq!(advertised(true).await, (Some(DEFAULT_PSM), 1));
}
