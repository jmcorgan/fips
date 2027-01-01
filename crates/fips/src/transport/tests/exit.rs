//! What each kind of transport says about its listening task before a start,
//! while it runs and after a stop, through the handle the node asks.
//!
//! The answer that must not go wrong is `None`, nothing to listen on, for a
//! transport that is working as configured: read as an end it would call a
//! healthy node faulted. So every configuration that has no listener is here,
//! and each check is for the exact answer. A task that does end by itself is
//! tested beside each transport, and so are, through the handle too, the two
//! listeners not started here: Ethernet and an onion service.

use super::loopback::{LoopbackTransport, new_registry};
use super::nym::NymTransport;
use super::tcp::TcpTransport;
use super::tor::TorTransport;
use super::udp::UdpTransport;
use super::*;
use crate::config::{NymConfig, TcpConfig, TorConfig, UdpConfig};

const LOCAL: &str = "127.0.0.1:0";

fn id() -> TransportId {
    TransportId::new(1)
}

/// Start `transport` and stop it, checking what it says at each point:
/// `while_up` between the two, and nothing to watch before and after.
async fn says(case: &str, mut transport: TransportHandle, while_up: Option<bool>) {
    assert_eq!(
        transport.recv_task_finished(),
        None,
        "defect: {case}, never started, has a task to watch"
    );
    transport
        .start()
        .await
        .unwrap_or_else(|e| panic!("precondition: {case} starts: {e}"));
    assert_eq!(
        transport.recv_task_finished(),
        while_up,
        "defect: {case}, started"
    );
    transport
        .stop()
        .await
        .unwrap_or_else(|e| panic!("precondition: {case} stops: {e}"));
    assert_eq!(
        transport.recv_task_finished(),
        None,
        "defect: {case}, stopped, reads as one whose task ended"
    );
}

#[tokio::test]
async fn a_started_transport_that_listens_reads_as_listening() {
    let (tx, _rx) = packet_channel(8);
    let udp = UdpConfig {
        bind_addr: Some(LOCAL.to_string()),
        ..Default::default()
    };
    let udp = UdpTransport::new(id(), None, udp, tx.clone());
    says("a UDP transport", TransportHandle::Udp(udp), Some(false)).await;

    let tcp = TcpConfig {
        bind_addr: Some(LOCAL.to_string()),
        ..Default::default()
    };
    let tcp = TcpTransport::new(id(), None, tcp, tx);
    says(
        "a TCP transport with a listener",
        TransportHandle::Tcp(tcp),
        Some(false),
    )
    .await;
}

#[tokio::test]
async fn a_transport_that_only_dials_has_nothing_to_watch() {
    let (tx, _rx) = packet_channel(8);
    let tcp = TcpTransport::new(id(), None, TcpConfig::default(), tx.clone());
    says(
        "a TCP transport with no bind_addr",
        TransportHandle::Tcp(tcp),
        None,
    )
    .await;

    let tor = TorTransport::new(id(), None, TorConfig::default(), tx.clone());
    says(
        "a Tor transport in socks5 mode",
        TransportHandle::Tor(tor),
        None,
    )
    .await;

    // The start waits for its proxy to take a connection.
    let proxy = tokio::net::TcpListener::bind(LOCAL).await.unwrap();
    let nym = NymConfig {
        socks5_addr: Some(proxy.local_addr().unwrap().to_string()),
        ..Default::default()
    };
    let nym = NymTransport::new(id(), None, nym, tx);
    says("a Nym transport", TransportHandle::Nym(nym), None).await;

    let loopback = LoopbackTransport::new(id(), TransportAddr::from_string("a"), new_registry());
    says(
        "a loopback transport",
        TransportHandle::Loopback(loopback),
        None,
    )
    .await;
}

#[cfg(ble_available)]
#[tokio::test]
async fn a_ble_transport_is_watched_only_when_it_accepts_connections() {
    use super::ble::addr::BleAddr;
    use super::ble::io::MockBleIo;
    use crate::config::BleConfig;

    for (accepts, while_up) in [(true, Some(false)), (false, None)] {
        let (tx, _rx) = packet_channel(8);
        let config = BleConfig {
            accept_connections: Some(accepts),
            ..Default::default()
        };
        let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
        let io = MockBleIo::new("hci0", near);
        let ble = DefaultBleTransport::new(id(), None, config, io, tx);
        says(
            &format!("a BLE transport with accept_connections {accepts}"),
            TransportHandle::Ble(ble),
            while_up,
        )
        .await;
    }
}
