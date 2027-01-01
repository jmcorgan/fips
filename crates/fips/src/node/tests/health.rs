//! What the node's health is made of and when it is published.
//!
//! The supervisor's state machine resolves the health and the node writes it
//! to the published state, so when a resolved health is published is the
//! node's choice: at once for a child that exits or an interface that comes
//! or goes, and once, at its end, for a start. `order.rs` holds the order of
//! those writes among the other steps of a start, a stop and a drain.

use super::*;
use crate::node::lifecycle::supervisor::{Child, Event};
use crate::node::order::{Mark, arm, before, on_presence, take};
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
