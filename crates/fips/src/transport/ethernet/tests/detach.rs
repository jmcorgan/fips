//! What the binder leaves behind when the interface it is bound to goes away,
//! and what the node is told then, at a stop and at a drop.

use super::*;
use crate::transport::PresenceRx;
use secp256k1::{Secp256k1, SecretKey};

/// A transport on an interface no host has, so the binder's probe finds it
/// gone the first time the transport reads as bound.
fn transport_on_a_missing_interface() -> (EthernetTransport, super::super::PacketRx) {
    let config = EthernetConfig {
        interface: "fips-detach-x0".to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: None,
        beacon_interval_secs: None,
        optional: Some(true),
        role: crate::config::TransportRole::default(),
    };
    let (tx, rx) = super::super::packet_channel(8);
    (
        EthernetTransport::new(TransportId::new(1), None, config, tx),
        rx,
    )
}

/// The key a beacon names its sender by.
fn beacon_key() -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x42; 32]).expect("a valid secret key");
    sk.public_key(&secp).x_only_public_key().0
}

#[tokio::test]
async fn a_beacon_heard_before_the_interface_detaches_is_not_left_to_drain() {
    // A beacon heard on the binding sits in the buffer until the next
    // discovery tick drains it. If the interface goes away first, the
    // neighbour it names is reached through a binding that no longer
    // exists, and a dial to it cannot be sent.
    let (mut eth, _rx) = transport_on_a_missing_interface();
    eth.start_async()
        .await
        .expect("absence is not a start failure");
    assert_eq!(eth.presence(), Presence::Absent);

    // The receive loop's part, then the bind's: a beacon buffered on a
    // binding the transport reads as held. The binder's next probe finds
    // the interface gone and takes the detach branch.
    eth.neighbor_buffer
        .add_peer([0x16, 0x2c, 0x01, 0x84, 0x27, 0x54], beacon_key());
    eth.presence.transition(Presence::Present);

    let deadline = Instant::now() + Duration::from_secs(10);
    while eth.presence() == Presence::Present {
        assert!(
            Instant::now() < deadline,
            "the binder never detached the missing interface"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(eth.presence(), Presence::Absent);

    let drained = eth.discover().expect("discover");
    assert!(
        drained.is_empty(),
        "a beacon heard before the detach was left to drain: {drained:?}"
    );

    eth.stop_async().await.expect("stop");
}

/// The next edge the node is told, or `None` if it is told none within `limit`.
async fn edge(rx: &mut PresenceRx, limit: Duration) -> Option<bool> {
    let told = tokio::time::timeout(limit, rx.recv()).await.ok()?;
    Some(told.expect("the channel is open").present)
}

/// A start that finds the interface binds it and tells the node before there
/// is a binder, so the binder begins with a binding it did not make. It has to
/// take that one back too: otherwise the node goes on reading an interface
/// that is gone as present for as long as it stays away.
#[tokio::test]
async fn a_binder_that_begins_with_a_binding_tells_the_node_once_when_its_interface_goes() {
    let (eth, _rx) = transport_on_a_missing_interface();
    let (tx, mut edges) = tokio::sync::mpsc::channel(4);
    eth.presence.record_bind([0x02, 0, 0, 0, 0, 1]);
    eth.neighbor_buffer
        .add_peer([0x16, 0x2c, 0x01, 0x84, 0x27, 0x54], beacon_key());
    let ctx = Arc::new(BinderContext {
        shutdown: eth.shutdown.clone(),
        transport_id: eth.transport_id,
        name: None,
        interface: eth.interface.clone(),
        config: eth.config.clone(),
        policy: eth.policy,
        packet_tx: eth.packet_tx.clone(),
        neighbor_buffer: eth.neighbor_buffer.clone(),
        stats: eth.stats.clone(),
        binding: eth.binding.clone(),
        presence: eth.presence.clone(),
        local_pubkey: None,
        presence_tx: Some(tx),
    });
    let binder = tokio::spawn(binder_loop(ctx, None));

    assert_eq!(
        edge(&mut edges, Duration::from_secs(10)).await,
        Some(false),
        "the node was not told that the interface went"
    );
    assert_eq!(eth.presence(), Presence::Absent);
    assert!(
        eth.discover().unwrap().is_empty(),
        "a neighbour heard on the binding that went was left to drain"
    );
    assert_eq!(
        edge(&mut edges, 2 * WATCH_INTERVAL).await,
        None,
        "told again at a later probe"
    );
    binder.abort();
}

/// A transport that waits for its interface, and the channel its edges go to,
/// with the edge of the start already taken.
async fn waiting() -> (EthernetTransport, PresenceRx) {
    let (mut eth, _rx) = transport_on_a_missing_interface();
    let (tx, mut edges) = tokio::sync::mpsc::channel(4);
    eth.set_presence_tx(tx);
    eth.start_async().await.expect("start");
    assert_eq!(
        edges.try_recv().map(|e| e.present),
        Ok(false),
        "precondition: the start tells the node the interface is away"
    );
    (eth, edges)
}

/// Every edge still to come, once nobody is left who could send another.
async fn rest(edges: &mut PresenceRx) -> Vec<bool> {
    let mut told = Vec::new();
    let all = async {
        while let Some(edge) = edges.recv().await {
            told.push(edge.present);
        }
    };
    tokio::time::timeout(Duration::from_secs(10), all)
        .await
        .expect("the transport and its binder are gone");
    told
}

#[tokio::test]
async fn a_stop_tells_the_node_once_if_the_interface_was_present_and_nothing_if_it_was_not() {
    for (present, told) in [(true, vec![false]), (false, vec![])] {
        let (mut eth, mut edges) = waiting().await;
        if present {
            eth.presence.transition(Presence::Present);
        }
        eth.stop_async().await.expect("stop");
        drop(eth);
        assert_eq!(
            rest(&mut edges).await,
            told,
            "present at the stop: {present}"
        );
    }
}

/// A dropped transport is one the node has let go of already, so there is
/// nobody to tell.
#[tokio::test]
async fn a_transport_dropped_while_its_interface_is_present_tells_the_node_nothing() {
    let (eth, mut edges) = waiting().await;
    eth.presence.transition(Presence::Present);
    drop(eth);
    assert_eq!(rest(&mut edges).await, [] as [bool; 0]);
}

/// A loop that outlived its binding would go on reading a socket nobody else
/// holds, one more at each rebind.
#[tokio::test]
async fn a_teardown_ends_every_loop_of_its_binding() {
    let (eth, _rx) = transport_on_a_missing_interface();
    let (mut loops, mut ends) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        let (held, end) = tokio::sync::oneshot::channel::<()>();
        loops.push(tokio::spawn(async move {
            let _held = held;
            std::future::pending().await
        }));
        ends.push(end);
    }
    *eth.binding.tasks.lock().unwrap() = loops;

    eth.binding.tear_down();
    for end in ends {
        let end = tokio::time::timeout(Duration::from_secs(10), end).await;
        assert!(end.is_ok(), "a loop outlived the teardown");
    }
}
