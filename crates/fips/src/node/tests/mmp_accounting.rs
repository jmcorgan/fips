//! What a link's MMP metrics take from the peer's ReceiverReports: a report
//! claiming link counters this node has not yet sent is refused, so it
//! neither moves the metrics nor becomes the reference later reports are
//! judged against, and its line names the peer; and a counter this node used
//! for a frame that never left it is not read as path loss, while a record of
//! one from a link session already replaced is dropped. Loopback nodes only.

use super::bloom::{arm_rekeys, cutover, mmp_between};
use super::rekey_parity::linked_pair;
use super::spanning_tree::{TestNode, cleanup_nodes, drain_all_packets};
use super::*;
use crate::proto::mmp::ReceiverReport;

/// A ReceiverReport body, as `handle_receiver_report` takes it (its type
/// byte stripped), that claims `highest` as the highest link counter
/// received and `packets` frames received in all.
fn report(highest: u64, packets: u64) -> Vec<u8> {
    ReceiverReport {
        highest_counter: highest,
        cumulative_packets_recv: packets,
        cumulative_bytes_recv: packets * 100,
        timestamp_echo: 1,
        dwell_time: 0,
        max_burst_loss: 0,
        mean_burst_loss: 0,
        jitter: 0,
        ecn_ce_count: 0,
        owd_trend: 0,
        burst_loss_count: 0,
        cumulative_reorder_count: 0,
        interval_packets_recv: 1,
        interval_bytes_recv: 100,
    }
    .encode()[1..]
        .to_vec()
}

/// The link counters node 0 has used toward `peer` so far.
fn sent(nodes: &[TestNode], peer: &NodeAddr) -> u64 {
    nodes[0]
        .node
        .get_peer(peer)
        .and_then(|p| p.noise_session())
        .map(|s| s.current_send_counter())
        .expect("node 0 holds a link session with the peer")
}

/// The highest counter of the last report node 0's metrics for `peer` took.
fn reference(nodes: &[TestNode], peer: &NodeAddr) -> Option<u64> {
    let mmp = nodes[0].node.get_peer(peer)?.mmp()?;
    mmp.metrics.rr_counters().map(|(highest, _, _)| highest)
}

/// A report whose highest counter is above any link counter this node has
/// used is refused: ETX keeps its value, and the next honest report is
/// still taken. Before the bound such a report drove ETX to its 100 clamp
/// and, as the new reference, made every later honest report look
/// regressed.
#[tokio::test]
async fn a_link_report_claiming_counters_never_sent_is_refused() {
    let mut nodes = linked_pair(Config::new(), Config::new()).await;
    let b = *nodes[1].node.node_addr();
    crate::time::advance(Duration::from_millis(500));
    let used = sent(&nodes, &b);
    assert!(used >= 3, "precondition: the handshake used link counters");

    nodes[0]
        .node
        .handle_receiver_report(&b, &report(used - 3, used - 2))
        .await;
    assert_eq!(
        reference(&nodes, &b),
        Some(used - 3),
        "precondition: an honest report is taken"
    );
    let etx = nodes[0]
        .node
        .get_peer(&b)
        .unwrap()
        .mmp()
        .unwrap()
        .metrics
        .etx;

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    nodes[0]
        .node
        .handle_receiver_report(&b, &report(used + 1_000_000, used - 1))
        .await;
    drop(guard);
    let lines = logs.lines_with("Ignoring MMP ReceiverReport claiming counters not yet sent");
    let from = format!(" from={}", nodes[0].node.peer_display_name(&b));
    assert!(
        lines.len() == 1 && lines[0].contains(&from),
        "the refusal's line names the peer that sent the report: {lines:?}"
    );
    let metrics = &nodes[0].node.get_peer(&b).unwrap().mmp().unwrap().metrics;
    assert_eq!(
        reference(&nodes, &b),
        Some(used - 3),
        "a report claiming counters never sent must not become the reference"
    );
    assert_eq!(metrics.etx, etx, "a refused report must not move ETX");

    let used = sent(&nodes, &b);
    nodes[0]
        .node
        .handle_receiver_report(&b, &report(used - 1, used))
        .await;
    assert_eq!(
        reference(&nodes, &b),
        Some(used - 1),
        "the next honest report must still be taken"
    );

    cleanup_nodes(&mut nodes).await;
}

/// A Heartbeat link message, padded to `len` bytes.
fn heartbeat(len: usize) -> Vec<u8> {
    let mut message = vec![0u8; len];
    message[0] = crate::proto::link::LinkMessageType::Heartbeat.to_byte();
    message
}

/// A link frame the transport refused after its counter was reserved never
/// left the node. The peer sees the counter as a gap, but the forward loss
/// node 0 derives from the peer's next report must not count it: ten
/// refused sends between ten delivered ones read as no loss.
#[tokio::test]
async fn link_frames_refused_before_leaving_do_not_read_as_loss() {
    let mut nodes = linked_pair(Config::new(), Config::new()).await;
    let b = *nodes[1].node.node_addr();
    mmp_between(&mut nodes, 1, 0).await;
    assert!(
        reference(&nodes, &b).is_some(),
        "precondition: node 0 holds a report from node 1"
    );

    for _ in 0..10 {
        let refused = nodes[0]
            .node
            .send_encrypted_link_message(&b, &heartbeat(2_000))
            .await;
        assert!(refused.is_err(), "precondition: the transport refuses it");
        nodes[0]
            .node
            .send_encrypted_link_message(&b, &heartbeat(1))
            .await
            .expect("an in-MTU send is taken");
    }
    drain_all_packets(&mut nodes, false).await;
    mmp_between(&mut nodes, 1, 0).await;

    let metrics = &nodes[0].node.get_peer(&b).unwrap().mmp().unwrap().metrics;
    assert_eq!(
        metrics.delivery_ratio_forward, 1.0,
        "counters of frames that never left must not read as path loss"
    );
    assert_eq!(metrics.loss_rate(), 0.0);
    assert_eq!(metrics.unsent_total(), 10, "each refused frame is counted");
    let shown = crate::control::queries::show_mmp(&nodes[0].node);
    assert_eq!(
        shown["peers"][0]["link_layer"]["unsent_frames"], 10,
        "and shown by show_mmp"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Link frames node 0 has recorded as never sent toward `peer`, over its
/// link MMP's life.
fn unsent_total(nodes: &[TestNode], peer: &NodeAddr) -> u64 {
    let mmp = nodes[0].node.get_peer(peer).and_then(|p| p.mmp());
    mmp.expect("node 0 holds link MMP for the peer")
        .metrics
        .unsent_total()
}

/// A record of a frame that never left names the link session it was sealed
/// under. One the node drains after the link has cut over to a new session,
/// as from an encrypt worker that finished late, is dropped: its counter
/// says nothing about the new session's counters. A record under the new
/// session is taken, so the drain does reach the link's metrics.
#[tokio::test]
async fn an_unsent_record_of_a_replaced_link_session_is_dropped() {
    use crate::node::unsent::Unsent;
    use fips_core::proto::rekey::Slot;

    let mut nodes = linked_pair(Config::new(), Config::new()).await;
    let b = *nodes[1].node.node_addr();
    let tag = |nodes: &[TestNode]| {
        nodes[0]
            .node
            .get_peer(&b)
            .and_then(|p| p.epoch_tag(Slot::Current))
            .expect("node 0 has a current link epoch")
    };
    let old = tag(&nodes);
    arm_rekeys(&mut nodes, 0);
    cutover(&mut nodes, 0, 1).await;
    let new = tag(&nodes);
    assert_ne!(old, new, "precondition: the link cut over");

    let counter = sent(&nodes, &b) - 1;
    let before = unsent_total(&nodes, &b);
    nodes[0].node.runtime.unsent.push(Unsent::Link {
        peer: b,
        tag: old,
        counter,
    });
    nodes[0].node.drain_unsent();
    assert_eq!(
        unsent_total(&nodes, &b),
        before,
        "a record of the replaced session must not reach the new metrics"
    );

    nodes[0].node.runtime.unsent.push(Unsent::Link {
        peer: b,
        tag: new,
        counter,
    });
    nodes[0].node.drain_unsent();
    assert_eq!(
        unsent_total(&nodes, &b),
        before + 1,
        "control: a record of the current session is taken"
    );

    cleanup_nodes(&mut nodes).await;
}
