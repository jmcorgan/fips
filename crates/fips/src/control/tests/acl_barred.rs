//! `show_acl` lists the peers barred after a redial loop, on the loop and
//! off it alike, and the `unbar` command clears a running bar and says so
//! when the peer it names has none.

use super::tests::build_test_node;
use super::*;

#[test]
fn show_acl_lists_a_barred_peer_with_its_time_left_and_trips_on_and_off_the_loop() {
    let mut node = build_test_node();
    let peer = fips_core::identity::NodeAddr::from_bytes([7; 16]);
    node.bar_for_test(peer);
    node.record_stats_history();
    let handle = node.control_read_handle();
    for data in [show_acl(&node), show_acl_from_handle(&handle)] {
        let barred = data["barred"].as_array().expect("barred is a list");
        assert_eq!(barred.len(), 1, "one peer is barred: {data}");
        let entry = &barred[0];
        assert_eq!(entry["node_addr"], hex::encode([7u8; 16]));
        assert_eq!(entry["trips"], 1);
        let left = entry["remaining_secs"].as_u64().expect("remaining_secs");
        assert!(
            (1_790..=1_800).contains(&left),
            "the first bar has about 30 minutes left: {left}"
        );
    }
}

#[tokio::test]
async fn unbar_clears_a_running_bar_and_answers_peer_not_barred_when_there_is_none() {
    let mut node = build_test_node();
    let identity = crate::Identity::generate();
    let npub = identity.npub();
    let peer = *identity.node_addr();
    let params = json!({ "npub": npub });
    let reply = crate::control::commands::dispatch(&mut node, "unbar", Some(&params)).await;
    assert_eq!(reply.status, "error");
    assert_eq!(
        reply.message.as_deref(),
        Some(format!("peer not barred: {npub}").as_str())
    );
    node.bar_for_test(peer);
    let reply = crate::control::commands::dispatch(&mut node, "unbar", Some(&params)).await;
    assert_eq!(reply.status, "ok", "{:?}", reply.message);
    assert!(!node.barred_for_test(&peer), "the bar is cleared");
    let reply = crate::control::commands::dispatch(&mut node, "unbar", None).await;
    assert_eq!(reply.message.as_deref(), Some("missing 'npub' parameter"));
}
