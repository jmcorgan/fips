//! USB transport integration tests.
//!
//! Two nodes joined by an in-memory [`UsbLink`] pair, driven the way a cable
//! drives them: the link is attached, each side's hello publishes the other,
//! and the node's ordinary discovery path takes it from there — no address is
//! ever dialled.

use super::*;
use crate::config::UsbConfig;
use crate::transport::usb::{UsbLink, UsbLinkQueue, UsbTransport};
use crate::transport::{TransportHandle, packet_channel};
use fips_core::proto::path::PathState;
use fips_core::transport::TransportId;
use spanning_tree::{TestNode, cleanup_nodes, process_available_packets};
use std::sync::Arc;

/// A node with a started USB transport, and the queue its links arrive on.
async fn make_test_node_usb() -> (TestNode, Arc<UsbLinkQueue>) {
    let mut node = make_node();
    // Discovery only dials from a running node.
    node.supervisor.state = NodeState::Running;
    let transport_id = TransportId::new(1);
    let links = Arc::new(UsbLinkQueue::new());

    let (packet_tx, packet_rx) = packet_channel(256);
    let mut transport = UsbTransport::new(
        transport_id,
        None,
        UsbConfig::default(),
        Arc::clone(&links),
        packet_tx,
    );
    transport.set_local_pubkey(node.identity().pubkey().serialize());
    transport.start_async().await.unwrap();
    node.transports
        .insert(transport_id, TransportHandle::Usb(transport));

    let test_node = TestNode {
        node,
        transport_id,
        packet_rx: spanning_tree::bridge_to_unbounded(packet_rx),
        // A USB node has no address of its own; only links do.
        addr: TransportAddr::from_string("usb"),
    };
    (test_node, links)
}

/// Wait until `node`'s USB transport has pooled the link labelled `label`,
/// that is, until its hello has completed.
async fn wait_for_link(node: &TestNode, label: &str) {
    let addr = TransportAddr::from_string(label);
    let Some(handle) = node.node.transports.get(&node.transport_id) else {
        panic!("no USB transport");
    };
    for _ in 0..200 {
        if handle.has_connection(&addr).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("USB link {label} never completed its hello");
}

/// Run the node loops the rx loop would — discovery, pending connects,
/// inbound packets — until nothing more happens.
async fn settle(nodes: &mut [TestNode]) {
    let mut quiet = 0;
    for _ in 0..300 {
        for n in nodes.iter_mut() {
            n.node.poll_transport_discovery().await;
            n.node.poll_pending_connects().await;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        if process_available_packets(nodes).await == 0 {
            quiet += 1;
            if quiet >= 10 {
                return;
            }
        } else {
            quiet = 0;
        }
    }
}

/// Plugging a cable between two nodes makes them peers, with both ends
/// publishing the other and dialling at once.
#[tokio::test]
async fn a_cable_makes_two_nodes_peers() {
    let (n0, links0) = make_test_node_usb().await;
    let (n1, links1) = make_test_node_usb().await;
    let mut nodes = vec![n0, n1];

    let (a, b) = UsbLink::pair("acc0", "host/1-1");
    links0.push(a);
    links1.push(b);
    wait_for_link(&nodes[0], "acc0").await;
    wait_for_link(&nodes[1], "host/1-1").await;
    settle(&mut nodes).await;

    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "node 0 should have node 1 as peer"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "node 1 should have node 0 as peer"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Two links joined through relay tasks the test can kill, so the cable can
/// be pulled: aborting the relays closes both ends, as an unplug does.
fn cable(a_label: &str, b_label: &str) -> (UsbLink, UsbLink, Vec<tokio::task::JoinHandle<()>>) {
    use tokio::sync::mpsc;
    fn relay(
        mut from: mpsc::Receiver<Vec<u8>>,
        to: mpsc::Sender<Vec<u8>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(chunk) = from.recv().await {
                if to.send(chunk).await.is_err() {
                    break;
                }
            }
        })
    }
    let (a_tx, a_out) = mpsc::channel(8);
    let (b_in_tx, b_rx) = mpsc::channel(8);
    let (b_tx, b_out) = mpsc::channel(8);
    let (a_in_tx, a_rx) = mpsc::channel(8);
    let relays = vec![relay(a_out, b_in_tx), relay(b_out, a_in_tx)];
    (
        UsbLink {
            label: a_label.into(),
            rx: a_rx,
            tx: a_tx,
            node_close: Default::default(),
        },
        UsbLink {
            label: b_label.into(),
            rx: b_rx,
            tx: b_tx,
            node_close: Default::default(),
        },
        relays,
    )
}

/// Pulling the cable removes the peer on both ends within a fast path tick
/// or two, not after the link-dead timeout: the transport reports the link
/// closed and the node acts on it.
#[tokio::test]
async fn pulling_the_cable_removes_the_peer_at_once() {
    let (n0, links0) = make_test_node_usb().await;
    let (n1, links1) = make_test_node_usb().await;
    let mut nodes = vec![n0, n1];

    let (a, b, relays) = cable("acc0", "host/1-1");
    links0.push(a);
    links1.push(b);
    wait_for_link(&nodes[0], "acc0").await;
    wait_for_link(&nodes[1], "host/1-1").await;
    settle(&mut nodes).await;
    let addr_0 = *nodes[0].node.node_addr();
    let addr_1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "peered before the pull"
    );
    assert!(
        nodes[1].node.get_peer(&addr_0).is_some(),
        "peered before the pull"
    );

    for relay in relays {
        relay.abort();
    }
    let pulled = std::time::Instant::now();
    loop {
        for n in nodes.iter_mut() {
            n.node.read_closed_links().await;
        }
        if nodes[0].node.get_peer(&addr_1).is_none() && nodes[1].node.get_peer(&addr_0).is_none() {
            break;
        }
        assert!(
            pulled.elapsed() < Duration::from_secs(1),
            "peers still present a second after the cable was pulled"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    cleanup_nodes(&mut nodes).await;
}

/// Two cables into one USB transport, to two nodes: pulling one removes
/// only the peer at its address, not every peer on the transport.
/// Mutation: drop the address check from the one-path removal in
/// `read_closed_links`.
#[tokio::test]
async fn pulling_one_of_two_cables_removes_only_its_peer() {
    let (hub, hub_links) = make_test_node_usb().await;
    let (n1, links1) = make_test_node_usb().await;
    let (n2, links2) = make_test_node_usb().await;
    let mut nodes = vec![hub, n1, n2];

    let (a1, b1) = UsbLink::pair("host/1-1", "acc0");
    hub_links.push(a1);
    links1.push(b1);
    let (a2, b2, relays) = cable("host/1-2", "acc0");
    hub_links.push(a2);
    links2.push(b2);
    wait_for_link(&nodes[0], "host/1-1").await;
    wait_for_link(&nodes[0], "host/1-2").await;
    wait_for_link(&nodes[1], "acc0").await;
    wait_for_link(&nodes[2], "acc0").await;
    settle(&mut nodes).await;
    let (addr_1, addr_2) = (*nodes[1].node.node_addr(), *nodes[2].node.node_addr());
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some() && nodes[0].node.get_peer(&addr_2).is_some(),
        "precondition: the hub has both peers"
    );

    for relay in relays {
        relay.abort();
    }
    let pulled = std::time::Instant::now();
    while nodes[0].node.get_peer(&addr_2).is_some() {
        nodes[0].node.read_closed_links().await;
        assert!(
            pulled.elapsed() < Duration::from_secs(1),
            "the pulled cable's peer is still present"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        nodes[0].node.get_peer(&addr_1).is_some(),
        "the other cable's peer is kept"
    );

    cleanup_nodes(&mut nodes).await;
}

/// The active path, as (transport, address), of `tn`'s link to `peer`.
fn active_at(tn: &TestNode, peer: &NodeAddr) -> Option<(TransportId, TransportAddr)> {
    let path = tn.node.get_peer(peer)?.active_path()?;
    Some((path.transport_id(), path.addr().clone()))
}

/// A link ending under the active path of a link that holds another Live
/// path moves the link onto that path at once and keeps the peer and its
/// session: no removal and no handshake. The ending is reported as a USB
/// transport reports a pulled cable, here by the loopback test transport.
#[tokio::test]
async fn a_closed_link_under_the_active_path_moves_the_link_to_its_other_path() {
    let (mut nodes, b, _a2, b2) = super::paths::two_transports(1280).await;
    let t1 = nodes[0].transport_id;
    let b1 = nodes[1].addr.clone();
    let t2 = super::paths::t2();
    assert_eq!(
        active_at(&nodes[0], &b),
        Some((t1, b1.clone())),
        "precondition: p is active"
    );
    let session = nodes[0].node.get_peer(&b).unwrap().their_index();
    assert!(session.is_some(), "precondition: the link has a session");

    super::paths::loopback(&nodes[0], t1).end_link(&b1);
    nodes[0].node.read_closed_links().await;

    let peer = nodes[0].node.get_peer(&b);
    assert!(peer.is_some(), "the peer is kept: it has another path");
    assert_eq!(
        active_at(&nodes[0], &b),
        Some((t2, b2.clone())),
        "the link moved to q at once"
    );
    assert_eq!(
        peer.unwrap().their_index(),
        session,
        "the session is kept: no new handshake"
    );
    assert_ne!(
        super::paths::state_at(&nodes[0], &b, t1, &b1),
        Some(PathState::Live),
        "p is no longer Live"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A link ending under a standby path leaves the active path where it is.
#[tokio::test]
async fn a_closed_link_under_a_standby_path_leaves_the_active_path() {
    let (mut nodes, b, _a2, b2) = super::paths::two_transports(1280).await;
    let t1 = nodes[0].transport_id;
    let b1 = nodes[1].addr.clone();
    let t2 = super::paths::t2();

    super::paths::loopback(&nodes[0], t2).end_link(&b2);
    nodes[0].node.read_closed_links().await;

    assert!(nodes[0].node.get_peer(&b).is_some(), "the peer is kept");
    assert_eq!(
        active_at(&nodes[0], &b),
        Some((t1, b1)),
        "the active path is unchanged"
    );
    assert_ne!(
        super::paths::state_at(&nodes[0], &b, t2, &b2),
        Some(PathState::Live),
        "q is no longer Live"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A link closing under one of several paths takes its pair out of the
/// node's path listings as well as the path machine: a cable plugged in
/// again at the same address (a host's label is its bus port) is then
/// offered to the machine afresh, instead of being taken as a repeat of a
/// pair it still lists until the beacon silence.
/// Mutation: step `Gone` without dropping the pair from the listings.
#[tokio::test]
async fn a_pair_whose_link_closed_is_offered_again_at_its_next_report() {
    use crate::node::handlers::path_intake::Feed;
    use fips_core::proto::path::Input;

    let (mut nodes, b, _a2, _b2) = super::paths::two_transports(1280).await;
    let t1 = nodes[0].transport_id;
    let b1 = nodes[1].addr.clone();
    let listings = &mut nodes[0].node.paths.listings;
    listings.report(b, Feed::Beacon, t1, b1.clone(), 0);
    assert!(
        listings
            .listed(&b, Feed::Beacon)
            .contains(&(t1, b1.clone())),
        "precondition: discovery lists p"
    );

    super::paths::loopback(&nodes[0], t1).end_link(&b1);
    nodes[0].node.read_closed_links().await;

    let listings = &mut nodes[0].node.paths.listings;
    assert!(
        !listings
            .listed(&b, Feed::Beacon)
            .contains(&(t1, b1.clone())),
        "p is no longer listed"
    );
    let again = listings.report(b, Feed::Beacon, t1, b1.clone(), 1000);
    assert!(
        matches!(&again[..], [Input::Candidate { transport, addr, .. }] if *transport == t1 && *addr == b1),
        "p reported again is a candidate: {again:?}"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Give `tn`, a loopback test node, a started USB transport `id` whose
/// packets reach the node's one receive channel, and return the queue its
/// links arrive on.
async fn add_usb_transport(tn: &mut TestNode, id: TransportId) -> Arc<UsbLinkQueue> {
    let links = Arc::new(UsbLinkQueue::new());
    let (packet_tx, mut packet_rx) = packet_channel(256);
    let (_, node_rx) = spanning_tree::LOOPBACK_REGISTRY
        .lock()
        .unwrap()
        .get(&tn.addr)
        .expect("a loopback test node")
        .clone();
    tokio::spawn(async move {
        while let Some(packet) = packet_rx.recv().await {
            if node_rx.send(packet).is_err() {
                break;
            }
        }
    });
    let mut transport = UsbTransport::new(
        id,
        None,
        UsbConfig::default(),
        Arc::clone(&links),
        packet_tx,
    );
    transport.set_local_pubkey(tn.node.identity().pubkey().serialize());
    transport.start_async().await.unwrap();
    tn.node
        .transports
        .insert(id, TransportHandle::Usb(transport));
    links
}

/// A cable plugged in while its peer is already connected over another
/// transport is skipped then, as a live peer's every other candidate is;
/// once that other link ends, the cable must bring the peer back. The
/// transport therefore reports a pooled link at every discovery, not once.
/// Mutation: drain the reports in `discover()` again.
#[tokio::test]
async fn a_cable_brings_back_a_peer_whose_other_link_ended() {
    let mut nodes =
        super::rekey_parity::linked_pair(super::paths::disabled(), super::paths::disabled()).await;
    for n in nodes.iter_mut() {
        n.node.supervisor.state = NodeState::Running;
    }
    let t1 = nodes[0].transport_id;
    let usb = TransportId::new(2);
    let links0 = add_usb_transport(&mut nodes[0], usb).await;
    let links1 = add_usb_transport(&mut nodes[1], usb).await;
    let (addr_0, addr_1) = (*nodes[0].node.node_addr(), *nodes[1].node.node_addr());

    let (a, b) = UsbLink::pair("acc0", "host/1-1");
    links0.push(a);
    links1.push(b);
    let label_0 = TransportAddr::from_string("acc0");
    let label_1 = TransportAddr::from_string("host/1-1");
    for (n, label) in [(&nodes[0], &label_0), (&nodes[1], &label_1)] {
        let handle = n.node.transports.get(&usb).unwrap();
        let mut pooled = false;
        for _ in 0..200 {
            if handle.has_connection(label).await {
                pooled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(pooled, "the cable's hello completes at {label}");
    }
    // Each node hears the cable while its peer is live over loopback.
    settle(&mut nodes).await;
    assert_eq!(
        active_at(&nodes[0], &addr_1).map(|(t, _)| t),
        Some(t1),
        "precondition: the peer is still on loopback"
    );

    let (b1, a1) = (nodes[1].addr.clone(), nodes[0].addr.clone());
    super::paths::loopback(&nodes[0], t1).end_link(&b1);
    super::paths::loopback(&nodes[1], t1).end_link(&a1);
    for n in nodes.iter_mut() {
        n.node.read_closed_links().await;
    }
    assert!(
        nodes[0].node.get_peer(&addr_1).is_none(),
        "precondition: the loopback link's end removes the peer"
    );

    settle(&mut nodes).await;
    assert_eq!(
        active_at(&nodes[0], &addr_1),
        Some((usb, label_0)),
        "node 0 has node 1 back over the cable"
    );
    assert_eq!(
        active_at(&nodes[1], &addr_0),
        Some((usb, label_1)),
        "node 1 has node 0 back over the cable"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Ask the control socket at `path` for its peer listing, as `fipsctl`
/// does; `None` while nothing answers there.
#[cfg(unix)]
async fn peer_count(path: &std::path::Path) -> Option<usize> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(path).await.ok()?;
    stream
        .write_all(b"{\"command\":\"show_peers\"}\n")
        .await
        .ok()?;
    stream.shutdown().await.ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.ok()?;
    let reply: serde_json::Value = serde_json::from_str(reply.trim()).ok()?;
    reply["data"]["peers"].as_array().map(Vec::len)
}

/// A node with one USB transport and nothing else bound but its control
/// socket at `control`.
#[cfg(unix)]
fn usb_only_config(control: &std::path::Path) -> crate::Config {
    let mut config = crate::Config::new();
    config.transports.usb = crate::config::TransportInstances::Single(UsbConfig::default());
    config.node.control.enabled = true;
    config.node.control.socket_path = control.to_string_lossy().into_owned();
    config.dns.enabled = false;
    config
}

/// The wiring end to end, as a started node runs it: the node hands its
/// USB transports its closed-link Notify when it creates them, and its rx
/// loop wakes on it and removes the peer of a pulled cable, well inside
/// the 30 s link-dead timeout. Nothing here calls `read_closed_links`.
/// Mutation: create the USB transport without the node's Notify; or drop
/// the rx loop's branch that wakes on it.
#[cfg(unix)]
#[tokio::test]
async fn a_running_node_removes_a_pulled_cables_peer_without_waiting_for_link_dead() {
    let dir = tempfile::tempdir().unwrap();
    let (control_a, control_b) = (dir.path().join("a.sock"), dir.path().join("b.sock"));
    let mut node_a = make_node_with(usb_only_config(&control_a));
    let mut node_b = make_node_with(usb_only_config(&control_b));
    let usb_a = node_a.enable_app_owned_usb();
    let usb_b = node_b.enable_app_owned_usb();
    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    let (a, b, relays) = cable("acc0", "host/1-1");
    usb_a.link(a);
    usb_b.link(b);

    let watch = async {
        let until = async |control: &std::path::Path, want: usize, within: Duration| {
            let poll = async {
                while peer_count(control).await != Some(want) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            tokio::time::timeout(within, poll).await.is_ok()
        };
        assert!(
            until(&control_a, 1, Duration::from_secs(15)).await
                && until(&control_b, 1, Duration::from_secs(15)).await,
            "precondition: the cable peers the two nodes"
        );
        for relay in relays {
            relay.abort();
        }
        assert!(
            until(&control_a, 0, Duration::from_secs(5)).await
                && until(&control_b, 0, Duration::from_secs(5)).await,
            "a pulled cable's peer is removed within seconds, not at link-dead"
        );
    };
    tokio::select! {
        result = node_a.run_rx_loop() => panic!("node A's rx loop exited: {result:?}"),
        result = node_b.run_rx_loop() => panic!("node B's rx loop exited: {result:?}"),
        () = watch => {}
    }
    node_a.stop().await.unwrap();
    node_b.stop().await.unwrap();
}
