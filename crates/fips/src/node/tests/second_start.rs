//! A node stopped and started again inside one process.
//!
//! The daemon starts its node once and exits after the stop; an embedder can
//! stop the same `Node` and start it again. The decrypt workers return each
//! frame they open on a channel the receive loop takes, and the loop drops
//! the receiver when it returns, so what these tests ask is whether the loop
//! of the second start reads the channel the second start's workers send on,
//! or, where the second start runs no workers, whether the first start's are
//! gone. The peers outlive the stop as well, and a queued send can outlive
//! the transport, so the last tests ask whether a node on a fixed UDP port
//! can bind it again after a peer was linked or with a send still running.
//! The tests that carry a packet run two started nodes on loopback UDP, each
//! embedder played by the channel pair of its app-owned TUN.

use super::app_tun::{app_tun_config, ipv6_packet, udp_addr};
use super::*;
use crate::node::decrypt_worker::DecryptWorkerPool;
use crate::node::worker_set::TestWorker;
use crate::node::{NodeState, TunOutboundTx};
use std::sync::mpsc::Receiver;

/// How long a packet is offered to a node before it counts as not arriving.
const WAIT: Duration = Duration::from_secs(15);

/// Start `node`, run its receive loop into a shutdown that is already
/// asked for, and shut it down, which leaves it ready for another start.
async fn run_once(node: &mut Node) {
    node.start()
        .await
        .expect("precondition: the first start succeeds");
    node.run_rx_loop_with_shutdown(std::future::ready(()))
        .await
        .expect("precondition: the first receive loop returns cleanly");
    node.finish_shutdown().await;
    assert_eq!(
        node.state(),
        NodeState::Stopped,
        "precondition: the first run ends stopped"
    );
}

/// Install `node`'s app-owned TUN and start it, returning the embedder's
/// ends. A receive loop drops the receiver of the app's packets when it
/// returns, so each start needs its own TUN.
async fn start_with_app(node: &mut Node) -> (TunOutboundTx, Receiver<Vec<u8>>) {
    let ends = node.enable_app_owned_tun();
    node.start().await.expect("precondition: the node starts");
    assert!(
        node.state().is_operational(),
        "precondition: the started node serves, not {}",
        node.state()
    );
    ends
}

/// Whether a packet from the app of a new node that dials the started node
/// `b` reaches `b`'s app, read from `b_inbound`, within [`WAIT`]. The link
/// and the session come up while the packet is offered, so it is offered
/// until it arrives. A packet that never arrives counts only when the link
/// itself came up at both ends. Both nodes are stopped at the end.
async fn a_new_peer_reaches_the_app(b: &mut Node, b_inbound: &Receiver<Vec<u8>>) -> bool {
    let mut config = app_tun_config();
    config.peers.push(crate::config::PeerConfig::new(
        b.npub(),
        "udp",
        udp_addr(b).to_string(),
    ));
    let mut a = Node::new(config).expect("precondition: the new peer is built");
    let (a_outbound, _a_inbound) = start_with_app(&mut a).await;

    let packet = ipv6_packet(
        a.identity().address().to_ipv6(),
        b.identity().address().to_ipv6(),
        120,
    );
    let offer = async {
        let deadline = tokio::time::Instant::now() + WAIT;
        while tokio::time::Instant::now() < deadline {
            a_outbound
                .send(packet.clone())
                .await
                .expect("precondition: the new peer takes its app's packets");
            tokio::time::sleep(Duration::from_millis(200)).await;
            if std::iter::from_fn(|| b_inbound.try_recv().ok()).any(|p| p == packet) {
                return true;
            }
        }
        false
    };
    let arrived = tokio::select! {
        end = a.run_rx_loop() => panic!("precondition: the new peer's loop runs on, not {end:?}"),
        end = b.run_rx_loop() => panic!("precondition: the node's loop runs on, not {end:?}"),
        arrived = offer => arrived,
    };

    let linked = a.get_peer(b.node_addr()).is_some() && b.get_peer(a.node_addr()).is_some();
    a.stop().await.expect("precondition: the new peer stops");
    b.stop().await.expect("precondition: the node stops");
    assert!(
        arrived || linked,
        "precondition: the link between the new peer and the node came up"
    );
    arrived
}

/// Whether what `node`'s decrypt workers send reaches its receive loop: the
/// channel is open and the node holds the receiver its next loop takes.
fn holds_the_workers_channel(node: &mut Node) -> bool {
    let pools = &mut node.runtime.pools;
    !pools.events_tx().is_closed() && pools.events_mut().is_some()
}

/// A node started a second time holds an open channel for the frames its
/// decrypt workers open, as it did at its first start.
#[tokio::test]
async fn a_second_start_reads_what_its_decrypt_workers_return() {
    let mut node = Node::new(app_tun_config()).expect("precondition: the node is built");
    assert!(
        holds_the_workers_channel(&mut node),
        "precondition: a new node holds the channel"
    );
    let _first = node.enable_app_owned_tun();
    run_once(&mut node).await;

    let _second = start_with_app(&mut node).await;
    assert!(
        node.runtime.pools.decrypt().is_some(),
        "precondition: the second start runs decrypt workers"
    );
    let closed = node.runtime.pools.events_tx().is_closed();
    let held = node.runtime.pools.events_mut().is_some();
    let reads = holds_the_workers_channel(&mut node);
    node.stop().await.expect("precondition: the node stops");
    assert!(
        reads,
        "defect: after a second start the decrypt workers' channel is closed: {closed}, \
         and the node holds its receiver: {held}"
    );
}

/// A node stopped and started again delivers a new peer's packet to its app.
#[tokio::test]
async fn a_restarted_node_receives_from_a_new_peer() {
    let mut node = Node::new(app_tun_config()).expect("precondition: the node is built");
    let _first = node.enable_app_owned_tun();
    run_once(&mut node).await;

    let (_outbound, inbound) = start_with_app(&mut node).await;
    assert!(
        node.runtime.pools.decrypt().is_some(),
        "precondition: the second start runs decrypt workers"
    );
    assert!(
        a_new_peer_reaches_the_app(&mut node, &inbound).await,
        "defect: no packet from a new peer reached the restarted node's app in {WAIT:?}"
    );
}

/// The same exchange with a node started once: what the restart tests ask of
/// a restarted node, a node on its first start does.
#[tokio::test]
async fn a_node_started_once_receives_from_a_new_peer() {
    let mut node = Node::new(app_tun_config()).expect("precondition: the node is built");
    let (_outbound, inbound) = start_with_app(&mut node).await;
    assert!(
        node.runtime.pools.decrypt().is_some(),
        "precondition: the start runs decrypt workers"
    );
    assert!(
        a_new_peer_reaches_the_app(&mut node, &inbound).await,
        "defect: no packet from a new peer reached the node's app in {WAIT:?}"
    );
}

/// A restarted node none of whose decrypt workers started opens its frames
/// on the receive loop, and delivers a new peer's packet to its app: apart
/// from the workers, a restart carries traffic.
#[tokio::test]
async fn a_restarted_node_with_no_decrypt_worker_receives_from_a_new_peer() {
    let mut node = Node::new(app_tun_config()).expect("precondition: the node is built");
    let _first = node.enable_app_owned_tun();
    run_once(&mut node).await;

    node.runtime.pools.staged().decrypt = Some(DecryptWorkerPool::for_test(vec![
        TestWorker::FailSpawn,
        TestWorker::FailSpawn,
    ]));
    let (_outbound, inbound) = start_with_app(&mut node).await;
    assert!(
        node.runtime.pools.staged().decrypt.is_none() && node.runtime.pools.decrypt().is_none(),
        "precondition: the second start took the staged pool and kept no worker"
    );
    assert!(
        a_new_peer_reaches_the_app(&mut node, &inbound).await,
        "defect: no packet from a new peer reached the restarted node's app in {WAIT:?}"
    );
}

/// A node that ran decrypt workers and is started again without any opens
/// its frames on the receive loop: the first start's workers, whose channel
/// nothing reads any more, are not used.
#[tokio::test]
async fn a_node_restarted_with_decrypt_workers_turned_off_receives_from_a_new_peer() {
    let mut node = Node::new(app_tun_config()).expect("precondition: the node is built");
    let _first = node.enable_app_owned_tun();
    run_once(&mut node).await;
    assert!(
        node.runtime.pools.decrypt().is_some(),
        "precondition: the first start ran decrypt workers"
    );

    node.runtime.pools.staged().no_decrypt = true;
    let (_outbound, inbound) = start_with_app(&mut node).await;
    assert!(
        !node.runtime.pools.staged().no_decrypt,
        "precondition: the second start ran no decrypt workers"
    );
    let kept = node.runtime.pools.decrypt().is_some();
    assert!(
        a_new_peer_reaches_the_app(&mut node, &inbound).await,
        "defect: no packet from a new peer reached the restarted node's app in {WAIT:?}; \
         the first start's workers are still installed: {kept}"
    );
}

/// A loopback address with a port that is free now and that no port-zero
/// bind of another test is given: it lies below the range those draw from.
fn fixed_addr() -> std::net::SocketAddr {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + (std::process::id() % 5_000) as u16;
    (0..5_000)
        .map(|_| base + NEXT.fetch_add(1, Ordering::Relaxed))
        .map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .find(|addr| std::net::UdpSocket::bind(addr).is_ok())
        .expect("precondition: a free port")
}

/// The configuration of an app-owned TUN node on a fixed UDP port.
fn fixed_port_config() -> Config {
    let mut config = app_tun_config();
    config.transports.udp = crate::config::TransportInstances::Single(crate::config::UdpConfig {
        bind_addr: Some(fixed_addr().to_string()),
        ..Default::default()
    });
    config
}

/// Hold `socket` for 200 ms on another thread, as an encrypt worker with a
/// send queued on it does, then let it go.
fn hold_for_a_send<S: Send + 'static>(socket: S) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(socket);
    })
}

/// Start the stopped `node` again while `send` may still run, and stop it:
/// the port must have been free when the stop before this returned.
async fn starts_on_the_same_port(node: &mut Node, send: std::thread::JoinHandle<()>) {
    let _app = node.enable_app_owned_tun();
    let started = node.start().await;
    send.join().expect("precondition: the send ends");
    assert!(
        started.is_ok(),
        "defect: the second start on the same port failed: {started:?}"
    );
    node.stop().await.expect("the node stops");
}

/// A node on a fixed UDP port whose receive loop has returned while a peer
/// was linked to it over a connected socket, not yet shut down, and that
/// socket. The peer is stopped.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn ran_with_a_linked_peer() -> (
    Node,
    std::sync::Arc<crate::transport::udp::ConnectedPeerSocket>,
) {
    let mut peer = Node::new(app_tun_config()).expect("precondition: the peer is built");
    let _peer_app = start_with_app(&mut peer).await;
    let peer_addr = *peer.node_addr();

    let mut config = fixed_port_config();
    config.peers.push(crate::config::PeerConfig::new(
        peer.npub(),
        "udp",
        udp_addr(&peer).to_string(),
    ));
    let mut node = Node::new(config).expect("precondition: the node is built");
    let _app = start_with_app(&mut node).await;

    // The loop holds the node, so the socket is seen in what it publishes.
    let seen = node.runtime.published.entities().clone();
    let connected = async move {
        while !seen
            .load()
            .peers
            .iter()
            .any(|row| row.node_addr == peer_addr && row.bound_source.is_some())
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let run = async {
        tokio::select! {
            end = peer.run_rx_loop() => panic!("precondition: the peer's loop runs on, not {end:?}"),
            end = node.run_rx_loop_with_shutdown(connected) => end,
        }
    };
    tokio::time::timeout(WAIT, run)
        .await
        .expect("precondition: the peer is linked over a connected socket")
        .expect("precondition: the receive loop returns cleanly");
    peer.stop().await.expect("precondition: the peer stops");
    let socket = node
        .get_peer(&peer_addr)
        .and_then(|p| p.connected_udp())
        .expect("precondition: the node still holds the peer's connected socket");
    (node, socket)
}

/// A node on a fixed UDP port, stopped while a peer was linked, starts again
/// on that port and delivers a new peer's packet to its app.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_node_on_a_fixed_port_stopped_with_a_linked_peer_starts_again() {
    let (mut node, socket) = ran_with_a_linked_peer().await;
    drop(socket);
    node.finish_shutdown().await;

    let (_outbound, inbound) = node.enable_app_owned_tun();
    let started = node.start().await;
    assert!(
        started.is_ok(),
        "defect: the second start on the same port failed: {started:?}"
    );
    assert!(
        a_new_peer_reaches_the_app(&mut node, &inbound).await,
        "defect: no packet from a new peer reached the restarted node's app in {WAIT:?}"
    );
}

/// A stop waits for a send that still holds a peer's connected socket, as an
/// encrypt worker's may, so the port is free when the stop returns.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_stop_waits_for_a_send_still_holding_a_connected_socket() {
    let (mut node, socket) = ran_with_a_linked_peer().await;
    let send = hold_for_a_send(socket);
    node.finish_shutdown().await;
    starts_on_the_same_port(&mut node, send).await;
}

/// The same with the peer already removed, as one that answers the shutdown
/// is before the stop closes anything: its socket is still waited for.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_stop_waits_for_the_connected_socket_of_a_removed_peer() {
    let (mut node, socket) = ran_with_a_linked_peer().await;
    let peer_addr = *node
        .peers
        .keys()
        .next()
        .expect("precondition: the peer is held");
    let send = hold_for_a_send(socket);
    node.remove_active_peer(&peer_addr);
    assert!(
        node.peers.is_empty(),
        "precondition: the stop finds no peer"
    );
    node.finish_shutdown().await;
    starts_on_the_same_port(&mut node, send).await;
}

/// A stop waits for a send that still holds the listen socket, as every
/// queued send does and as one to a peer with no connected socket uses.
#[tokio::test]
async fn a_stop_waits_for_a_send_still_holding_the_listen_socket() {
    let mut node = Node::new(fixed_port_config()).expect("precondition: the node is built");
    let _app = start_with_app(&mut node).await;
    let socket = node
        .runtime
        .transports
        .values()
        .find_map(|transport| match transport {
            crate::transport::TransportHandle::Udp(udp) => udp.async_socket(),
            _ => None,
        })
        .expect("precondition: the started node holds a listen socket");
    let send = hold_for_a_send(socket);
    node.stop().await.expect("precondition: the node stops");
    starts_on_the_same_port(&mut node, send).await;
}
