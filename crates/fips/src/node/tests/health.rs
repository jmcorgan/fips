//! What the node's health is made of and when it is published.
//!
//! The supervisor's state machine resolves the health and the node writes it
//! to the published state, so when a resolved health is published is the
//! node's choice: at once for a child that exits or an interface that comes
//! or goes, and once, at its end, for a start. `order.rs` holds the order of
//! those writes among the other steps of a start, a stop and a drain.
//!
//! The last part is a started node whose transports stop listening. Each test
//! ends the receive loop of a real UDP transport as a panic would, and looks
//! at what the node says and still does.

use super::*;
use crate::config::{TransportInstances, UdpConfig};
use crate::control::read_handle::snapshot_dispatch;
use crate::node::lifecycle::supervisor::{Child, Event};
use crate::node::order::{Mark, arm, before, on_presence, take};
use crate::node::peering::retry::peering_at;
use crate::testutil::{LogCapture, capture_logs_scoped};
use crate::transport::TransportPresence;

/// The child of the transport `id`.
fn transport(id: u32) -> Child {
    Child::Transport(TransportId::new(id))
}

/// The interface of the transport `id` coming, or going.
fn edge(id: u32, present: bool) -> TransportPresence {
    TransportPresence {
        transport_id: TransportId::new(id),
        present,
        health_relevant: true,
    }
}

/// A node seen running with two transports and a DNS responder up, though it
/// was never started. It binds no control socket.
fn running() -> Node {
    let mut config = Config::new();
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    node.supervisor
        .seed(vec![transport(1), transport(2), Child::Dns]);
    node.supervisor.force(NodeState::Running);
    node
}

/// The states written since the trace was armed.
fn published() -> Vec<NodeState> {
    take()
        .into_iter()
        .filter_map(|mark| match mark {
            Mark::State(state) => Some(state),
            _ => None,
        })
        .collect()
}

/// The three questions are answered by lists of states, which take a new one
/// as a no without a word from the compiler.
#[test]
fn a_faulted_node_is_operational_and_can_be_stopped_but_not_started() {
    let state = NodeState::Faulted;
    assert!(state.is_operational(), "defect: it refuses to serve");
    assert!(state.can_stop(), "defect: it cannot be stopped");
    assert!(!state.can_start(), "defect: it can be started twice");
    assert_eq!(state.to_string(), "faulted");
}

/// An edge can come after the last child's start has been judged and before
/// the start publishes its health. Here the only transport loses its
/// interface as the machine takes the last child's outcome, which leaves the
/// machine at `Running` for the final read of the edges to correct.
#[tokio::test]
async fn a_start_publishes_once_and_counts_an_edge_that_comes_after_its_last_child() {
    let last = if cfg!(unix) {
        Child::DecryptWorkers
    } else {
        transport(1)
    };
    let fed = Mark::Fed {
        child: last,
        up: true,
    };
    let mut node = make_healthy_node();
    on_presence(move |tx| {
        before(fed, move || {
            tx.try_send(edge(1, false))
                .expect("precondition: the channel takes the edge");
        });
    });

    arm();
    node.start().await.expect("precondition: the node starts");
    assert_eq!(
        published(),
        [NodeState::Starting, NodeState::Degraded],
        "defect: a start does not publish the health its last edge leaves, once"
    );
    assert_eq!(
        node.supervisor.degraded(),
        [transport(1)].into(),
        "precondition: the edge reached the start"
    );
    node.stop().await.unwrap();
}

#[tokio::test]
async fn a_drain_of_the_presence_edges_returns_the_last_health_and_publishes_none() {
    let mut node = running();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    node.runtime.inlets.stage_presence(tx.clone(), rx);

    assert_eq!(
        node.drain_transport_presence(),
        None,
        "defect: a health is resolved with no edge"
    );
    for (edges, last) in [
        (vec![edge(1, false)], NodeState::Degraded),
        (vec![edge(2, false), edge(2, true)], NodeState::Degraded),
        (
            vec![edge(2, false), edge(2, true), edge(1, true)],
            NodeState::Running,
        ),
    ] {
        for edge in edges {
            tx.try_send(edge).unwrap();
        }
        arm();
        let health = node.drain_transport_presence();
        assert_eq!(
            (health, published()),
            (Some(last), vec![]),
            "defect: the health is not the last edge's, or it is published here"
        );
    }
}

/// The receive loop publishes the health an edge resolves as it reads the
/// edge. The shutdown fires once both edges are read, so the drain's own write
/// comes after theirs.
#[tokio::test]
async fn the_receive_loop_publishes_the_health_of_each_presence_edge_it_reads() {
    let mut node = running();
    let (_packets, rx) = packet_channel(1);
    node.runtime.inlets.stage_packets(None, rx);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    node.runtime.inlets.stage_presence(None, rx);
    for edge in [edge(1, false), edge(1, true)] {
        tx.try_send(edge)
            .expect("precondition: the channel takes the edge");
    }

    arm();
    let ran = tokio::time::timeout(
        Duration::from_secs(10),
        node.run_rx_loop_with_shutdown(async {
            while tx.capacity() < tx.max_capacity() {
                tokio::task::yield_now().await;
            }
        }),
    )
    .await;
    let published = published();
    assert!(
        matches!(ran, Ok(Ok(()))),
        "precondition: the loop reads the edges, then ends: {ran:?}"
    );
    assert_eq!(
        published,
        [NodeState::Degraded, NodeState::Running, NodeState::Draining],
        "defect: the loop does not publish the health of an edge when it reads it"
    );
}

/// A teardown is planned from the children seen up, so what an earlier exit or
/// a lost interface left in the machine is gone by the time it is planned.
#[tokio::test]
async fn a_stop_and_a_drain_forget_which_children_had_failed_or_were_absent() {
    async fn degraded() -> Node {
        let mut node = running();
        node.step_child_exited(Child::Dns);
        node.supervisor.note(Event::ChildAbsent {
            child: transport(1),
        });
        assert_eq!(
            (node.supervisor.degraded(), node.supervisor.absent().clone()),
            ([Child::Dns, transport(1)].into(), [transport(1)].into()),
            "precondition: one child has failed and one is absent"
        );
        node
    }

    let mut stopped = degraded().await;
    stopped.stop().await.expect("precondition: the node stops");
    let mut draining = degraded().await;
    draining.enter_drain().await;
    assert!(
        draining.supervisor.is_draining(),
        "precondition: the node drains"
    );
    assert_eq!(
        (
            stopped.supervisor.degraded(),
            draining.supervisor.degraded()
        ),
        ([].into(), [].into()),
        "defect: a node that stopped, or one that drains, still counts a child \
         that failed or was absent"
    );
}

// === A transport that stops listening while the node runs ===

/// The line logged for each transport that has.
const STOPPED: &str = "Transport stopped listening: its task ended";

/// A config with no control socket and no DNS responder.
fn quiet() -> Config {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.dns.enabled = false;
    config
}

/// A started node with `n` UDP transports, which get the ids 1 to `n`.
async fn listening(n: u32) -> Node {
    let mut config = quiet();
    let udp = |i| {
        let udp = UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        };
        (format!("udp{i}"), udp)
    };
    config.transports.udp = TransportInstances::Named((1..=n).map(udp).collect());
    let mut node = make_node_with(config);
    node.start().await.expect("precondition: the node starts");
    assert_eq!(
        node.state(),
        NodeState::Running,
        "precondition: a healthy node"
    );
    node
}

/// End the receive loop of the transport `id`, as a panic in it would.
async fn deafen(node: &Node, id: u32) {
    match node.runtime.transports.get(&TransportId::new(id)) {
        Some(TransportHandle::Udp(udp)) => udp.end_receive().await,
        _ => panic!("precondition: a UDP transport {id}"),
    }
}

/// A started node that has lost its only listener and noticed.
async fn faulted() -> Node {
    let mut node = listening(1).await;
    deafen(&node, 1).await;
    node.poll_transport_exits();
    assert_eq!(
        node.state(),
        NodeState::Faulted,
        "precondition: the node noticed"
    );
    node
}

/// The lines of `log` that say a transport stopped listening.
fn stopped(log: &LogCapture) -> Vec<String> {
    let mut lines = log.warnings();
    lines.retain(|line| line.contains(STOPPED));
    lines
}

/// The receive loop runs for longer than a tick's period, so it takes the
/// ended task into account however the first tick falls.
#[tokio::test]
async fn a_node_whose_only_transport_stops_listening_is_faulted_and_keeps_running() {
    let mut node = listening(1).await;
    deafen(&node, 1).await;
    assert_eq!(
        node.state(),
        NodeState::Running,
        "precondition: nothing has looked yet"
    );

    let ran = tokio::time::timeout(
        Duration::from_millis(1500),
        node.run_rx_loop_with_shutdown(std::future::pending()),
    )
    .await;
    assert!(
        ran.is_err(),
        "defect: the receive loop ended with its last listener: {ran:?}"
    );
    assert_eq!(node.state(), NodeState::Faulted);
    assert!(node.state().is_operational());

    node.stop()
        .await
        .expect("defect: a faulted node does not stop");
    assert_eq!(node.state(), NodeState::Stopped);

    node.start()
        .await
        .expect("defect: a node that was faulted does not start again");
    node.tick(false).await;
    assert_eq!(
        node.state(),
        NodeState::Running,
        "defect: a restart does not clear the state"
    );
    node.stop().await.unwrap();
}

#[tokio::test]
async fn a_node_that_loses_one_of_two_listeners_is_degraded() {
    let mut node = listening(2).await;
    deafen(&node, 1).await;
    node.tick(false).await;
    assert_eq!(node.state(), NodeState::Degraded);
    assert_eq!(node.supervisor.degraded(), [transport(1)].into());

    deafen(&node, 2).await;
    node.tick(false).await;
    assert_eq!(node.state(), NodeState::Faulted);
    node.stop().await.unwrap();
}

#[tokio::test]
async fn an_ended_listener_is_logged_and_published_once() {
    let mut node = listening(1).await;
    deafen(&node, 1).await;
    let (log, _guard) = capture_logs_scoped();
    arm();
    for _ in 0..3 {
        node.tick(false).await;
    }
    assert_eq!(
        published(),
        [NodeState::Faulted],
        "defect: the state is not published once"
    );
    let lines = stopped(&log);
    assert!(
        matches!(lines.as_slice(), [line] if line.contains("udp1")),
        "defect: not one line, naming the transport: {lines:?}"
    );
    node.stop().await.unwrap();
}

/// The transports are held in a map with no order of its own, so with five a
/// sweep that kept the map's order would pass once in 120 runs.
#[tokio::test]
async fn listeners_that_end_together_are_reported_by_ascending_id() {
    let mut node = listening(5).await;
    for id in 1..=5 {
        deafen(&node, id).await;
    }
    let ended = node.runtime.transports.finished();
    assert_eq!(ended, [1, 2, 3, 4, 5].map(TransportId::new));
    node.stop().await.unwrap();
}

/// What the sweep must stay quiet about: a node whose listeners are up, one
/// that only dials, and one that waits for its interface.
#[tokio::test]
async fn a_node_with_no_ended_listener_logs_and_publishes_nothing() {
    let mut dials = quiet();
    dials.transports.tcp = TransportInstances::Single(crate::config::TcpConfig::default());
    let mut nodes = vec![
        ("listens", listening(2).await, NodeState::Running),
        ("only dials", make_node_with(dials), NodeState::Running),
    ];
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut waits = quiet();
        waits.transports.udp = TransportInstances::Single(UdpConfig {
            bind_addr: Some("0.0.0.0:0".to_string()),
            interface: Some("fipsh-none0".to_string()),
            ..Default::default()
        });
        nodes.push((
            "waits for its interface",
            make_node_with(waits),
            NodeState::Degraded,
        ));
    }
    for (case, node, state) in &mut nodes {
        if node.state() == NodeState::Created {
            node.start().await.expect("precondition: the node starts");
        }
        assert_eq!(node.state(), *state, "precondition: a node that {case}");
        let (log, _guard) = capture_logs_scoped();
        arm();
        for _ in 0..3 {
            node.tick(false).await;
        }
        assert_eq!(
            (published(), stopped(&log)),
            (vec![], vec![]),
            "defect: a node that {case} is told a listener ended"
        );
        node.stop().await.unwrap();
    }
}

/// The dial a queued retry makes is the same one with every listener gone: it
/// is made, and the retry stays queued.
#[tokio::test]
async fn a_faulted_node_keeps_its_retry_schedule() {
    let mut retried = Vec::new();
    for mut node in [listening(1).await, faulted().await] {
        let npub = Identity::generate().npub();
        let peer = *PeerIdentity::from_npub(&npub).unwrap().node_addr();
        node.peering.reconciler.retry_pending.insert(
            peer,
            crate::node::peering::retry::RetryState {
                peer_config: crate::config::PeerConfig::new(npub, "udp", "127.0.0.1:9"),
                retry_count: 0,
                retry_after: None,
                reconnect: true,
                expires_at: None,
                source: crate::node::peering::vet::Provenance::Held,
            },
        );
        node.process_pending_retries(peering_at(1)).await;
        let queued = node.peering.reconciler.retry_pending.get(&peer);
        let tries = queued.map(|state| state.retry_count);
        retried.push((node.state(), tries, node.dials_in_flight().count()));
        node.stop().await.unwrap();
    }
    let (_, tries, dials) = retried[0];
    assert!(
        tries.is_some() && dials == 1,
        "precondition: a running node makes the dial and keeps the retry: {retried:?}"
    );
    assert_eq!(
        retried[1],
        (NodeState::Faulted, tries, dials),
        "defect: a faulted node treats a queued retry another way"
    );
}

/// A client of the control socket matches on the text, so it is part of the
/// protocol.
#[tokio::test]
async fn a_faulted_node_says_so_in_its_status() {
    let mut node = faulted().await;
    node.record_stats_history();
    let request = crate::control::protocol::Request {
        command: "show_status".to_string(),
        params: None,
    };
    let reply = snapshot_dispatch(&request, &node.control_read_handle())
        .expect("precondition: the status is served from the last snapshot");
    assert_eq!(reply.data.expect("a status")["state"], "faulted");
    node.stop().await.unwrap();
}

#[tokio::test]
async fn a_faulted_node_drains_and_stops() {
    let mut node = faulted().await;
    node.enter_drain().await;
    assert_eq!(node.state(), NodeState::Draining);
    assert!(node.supervisor.is_draining());
    node.finish_shutdown().await;
    assert_eq!(node.state(), NodeState::Stopped);
    assert!(node.runtime.transports.is_empty());
}

/// The receive loop ticks through a drain, and what ends then is the drain's
/// own business: the state stays the drain's.
#[tokio::test]
async fn a_listener_that_ends_during_a_drain_is_not_reported() {
    let mut node = listening(1).await;
    node.enter_drain().await;
    deafen(&node, 1).await;
    let (log, _guard) = capture_logs_scoped();
    arm();
    node.tick(false).await;
    assert_eq!((published(), stopped(&log)), (vec![], vec![]));
    node.finish_shutdown().await;
    assert_eq!(node.state(), NodeState::Stopped);
}
