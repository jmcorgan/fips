//! Sessions started from the native API and from a probe go through the
//! session table cap.
//!
//! The TUN path, inbound setup and the retry after discovery all call
//! `admit_new_session` before a new entry is made. A native flow toward a new
//! destination and a probe's open-session step must too, or a local client can
//! grow the table past `max_sessions`, after which every new inbound peer and
//! TUN destination is refused until the extra entries age out.
//!
//! Admission also refuses when half-open entries fill their share of a table
//! that still has room, so the last tests check that the native counter and
//! the probe's report name a refused admission rather than a full table.

use super::*;
use crate::native::registry::FlowKey;
use crate::node::tests::session::{deliver_forged_setup_over_link, make_session_capped_pair};
use crate::node::tests::spanning_tree::{
    TestNode, cleanup_nodes, populate_all_coord_caches, run_tree_test_with_configs,
};

/// Node 0 peered directly with nodes 1 and 2, so both are routable from it,
/// with node 0's session table capped at one entry.
async fn capped_hub() -> Vec<TestNode> {
    let configs = (0..3)
        .map(|i| {
            let mut config = Config::new();
            config.node.rekey.enabled = false;
            if i == 0 {
                config.node.limits.max_sessions = 1;
            }
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1), (0, 2)]).await;
    populate_all_coord_caches(&mut nodes);
    nodes
}

fn flow_to(nodes: &[TestNode], idx: usize) -> FlowKey {
    FlowKey {
        peer: *nodes[idx].node.node_addr(),
        remote: 7000,
        local: 7001,
    }
}

#[tokio::test]
async fn a_native_flow_to_a_new_destination_is_refused_when_the_session_table_is_full() {
    let mut nodes = capped_hub().await;
    let node1 = *nodes[1].node.node_addr();
    let node2 = *nodes[2].node.node_addr();
    let (key1, key2) = (flow_to(&nodes, 1), flow_to(&nodes, 2));
    let (xonly1, xonly2) = (
        nodes[1].node.identity().pubkey(),
        nodes[2].node.identity().pubkey(),
    );

    nodes[0]
        .node
        .handle_native_outbound(key1, xonly1, b"first".to_vec())
        .await;
    assert!(
        nodes[0].node.sessions.contains_key(&node1),
        "healthy path: the first native flow starts a session under the cap"
    );
    let table_full = nodes[0].node.stats().session.table_full;
    let lookups = nodes[0].node.metrics().lookup.req_initiated.get();

    nodes[0]
        .node
        .handle_native_outbound(key2, xonly2, b"second".to_vec())
        .await;

    assert_eq!(
        nodes[0].node.sessions.len(),
        1,
        "a native flow must not grow the session table past max_sessions"
    );
    assert!(!nodes[0].node.sessions.contains_key(&node2));
    assert_eq!(
        nodes[0].node.stats().session.table_full,
        table_full + 1,
        "the refusal is counted as a full table"
    );
    assert_eq!(
        nodes[0].node.metrics().native.drop_not_admitted.get(),
        1,
        "the dropped datagram is counted in the native family"
    );
    assert!(
        !nodes[0].node.pending_native.contains_key(&node2),
        "the refused datagram is not held"
    );
    assert_eq!(
        nodes[0].node.metrics().lookup.req_initiated.get(),
        lookups,
        "a refused datagram starts no lookup"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_probe_does_not_open_a_session_past_max_sessions() {
    let mut nodes = capped_hub().await;
    let node1 = *nodes[1].node.node_addr();
    let node1_pubkey = nodes[1].node.identity().pubkey_full();
    let node2 = *nodes[2].node.node_addr();
    nodes[0]
        .node
        .initiate_session(node1, node1_pubkey)
        .await
        .expect("the first session starts under the cap");

    let npub = nodes[2].node.identity().npub();
    let data = nodes[0]
        .node
        .api_probe_start(&npub)
        .await
        .expect("probe admitted");
    let id = data["probe_id"].as_u64().expect("probe_id is a number");
    // The session stage runs inside the admission step for a direct peer; one
    // more poll hands its outcome to the probe.
    nodes[0].node.poll_probes().await;

    assert_eq!(
        nodes[0].node.sessions.len(),
        1,
        "a probe must not grow the session table past max_sessions"
    );
    assert!(!nodes[0].node.sessions.contains_key(&node2));
    let session = nodes[0]
        .node
        .probe_job(id)
        .expect("probe job")
        .probe()
        .snapshot()
        .session;
    assert!(
        session
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("not admitted")),
        "the probe reports the refusal: {session:?}"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Node 1 capped at 16 sessions with its half-open share (8) used up by
/// forged setups from node 0, so the table has room but admission refuses.
async fn half_open_share_used_up() -> Vec<TestNode> {
    const MAX: usize = 16;
    let mut nodes = make_session_capped_pair(MAX).await;
    for _ in 0..MAX / 2 {
        deliver_forged_setup_over_link(&mut nodes).await;
    }
    assert_eq!(
        nodes[1].node.sessions.len(),
        MAX / 2,
        "precondition: the half-open share is used up and the table is not full"
    );
    nodes
}

#[tokio::test]
async fn a_native_flow_refused_for_a_used_up_half_open_share_is_counted_as_not_admitted() {
    let mut nodes = half_open_share_used_up().await;
    let node0 = *nodes[0].node.node_addr();
    let key = FlowKey {
        peer: node0,
        remote: 7000,
        local: 7001,
    };
    let xonly0 = nodes[0].node.identity().pubkey();
    let table_full = nodes[1].node.stats().session.table_full;
    let half_open_full = nodes[1].node.stats().session.half_open_full;

    nodes[1]
        .node
        .handle_native_outbound(key, xonly0, b"refused".to_vec())
        .await;

    assert!(!nodes[1].node.sessions.contains_key(&node0));
    assert_eq!(
        nodes[1].node.stats().session.table_full,
        table_full,
        "the table had room, so this is not a full table"
    );
    assert_eq!(
        nodes[1].node.stats().session.half_open_full,
        half_open_full + 1,
        "the session layer counts the used-up half-open share"
    );
    assert_eq!(
        nodes[1].node.metrics().native.drop_not_admitted.get(),
        1,
        "the dropped datagram is counted in the native family"
    );
    cleanup_nodes(&mut nodes).await;
}

#[tokio::test]
async fn a_probe_refused_for_a_used_up_half_open_share_does_not_report_a_full_table() {
    let mut nodes = half_open_share_used_up().await;
    let node0 = *nodes[0].node.node_addr();
    let npub = nodes[0].node.identity().npub();
    let data = nodes[1]
        .node
        .api_probe_start(&npub)
        .await
        .expect("probe admitted");
    let id = data["probe_id"].as_u64().expect("probe_id is a number");
    nodes[1].node.poll_probes().await;

    assert!(!nodes[1].node.sessions.contains_key(&node0));
    let session = nodes[1]
        .node
        .probe_job(id)
        .expect("probe job")
        .probe()
        .snapshot()
        .session;
    assert!(
        session
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("not admitted")),
        "the probe reports the refusal without claiming a full table: {session:?}"
    );
    cleanup_nodes(&mut nodes).await;
}
