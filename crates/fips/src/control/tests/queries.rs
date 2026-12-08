//! What `fipsctl` and `fipstop` show for `show_status` now that the IPv6
//! adapter answers its own keys: the node's reply with the adapter's merged
//! in is the reply the node alone gave before, byte for byte, and without
//! the adapter the keys carry the fallback values. The node's control socket
//! answers none of the adapter's keys, and no longer answers
//! `show_listening_sockets`.
//!
//! The file also covers when `show_status` says the node last published its
//! state (`published_at_ms`): the value is the publishing tick's wall-clock
//! reading, it advances with each tick, it stays put between ticks, and
//! before the first tick it holds the time the seed snapshot was built.

use super::tests::{assert_snapshot, build_test_node, render};
use super::*;
use crate::control::compose;
use crate::control::protocol::Request;
use crate::control::read_handle::snapshot_dispatch;
use crate::ipv6tun::status::render_status;

/// The test node's `show_status` with the adapter's reply merged in, as a
/// client prints it.
fn composed(adapter: Option<&Value>) -> String {
    let node = build_test_node();
    let mut data = show_status(&node);
    compose("show_status", &mut data, adapter);
    render(data)
}

#[test]
fn the_node_status_with_the_adapter_reply_merged_in_is_the_status_the_node_alone_gave() {
    let node = build_test_node();
    let adapter = render_status(&node.ipv6tun_status());
    // The fixture is a byte copy of the node's `show_status` fixture from
    // before the adapter answered its own keys, plus `published_at_ms`.
    assert_snapshot("show_status_composed", &composed(Some(&adapter)));
}

#[test]
fn a_fixed_adapter_reply_merges_into_the_status_the_node_alone_gave() {
    let adapter = json!({
        "tun_state": "disabled",
        "tun_name": "-",
        "effective_ipv6_mtu": 1203,
        "host_drops": 0,
    });
    assert_snapshot("show_status_composed", &composed(Some(&adapter)));
}

#[test]
fn without_the_adapter_the_status_shows_no_tun_and_an_mtu_of_zero() {
    assert_snapshot("show_status_fallback", &composed(None));
}

#[test]
fn the_node_status_alone_carries_none_of_the_adapter_keys() {
    let mut node = build_test_node();
    node.record_stats_history();
    let handle = node.control_read_handle();
    for data in [show_status(&node), show_status_from_handle(&handle)] {
        for key in ["tun_state", "tun_name", "effective_ipv6_mtu", "host_drops"] {
            assert!(data.get(key).is_none(), "{key} is the adapter's to answer");
        }
    }
}

#[tokio::test]
async fn the_node_socket_answers_show_listening_sockets_as_an_unknown_command() {
    let mut node = build_test_node();
    node.record_stats_history();
    let request = Request {
        command: "show_listening_sockets".to_string(),
        params: None,
    };
    let handle = node.control_read_handle();
    assert!(
        snapshot_dispatch(&request, &handle).is_none(),
        "the read handle no longer serves the panel"
    );
    let reply = crate::control::commands::dispatch(&mut node, &request.command, None).await;
    assert_eq!(reply.status, "error");
    assert_eq!(
        reply.message.as_deref(),
        Some("unknown command: show_listening_sockets")
    );
}

/// `published_at_ms` from a `show_status` reply.
fn published(data: &Value) -> u64 {
    data["published_at_ms"]
        .as_u64()
        .expect("show_status carries published_at_ms as an integer")
}

/// `published_at_ms` as the control socket serves it, off the main loop.
fn published_off_loop(node: &Node) -> u64 {
    published(&show_status_from_handle(&node.control_read_handle()))
}

#[test]
fn published_at_ms_is_the_wall_clock_reading_of_the_tick_that_published_the_snapshot() {
    let mut node = build_test_node();
    let before = crate::time::wall_ms();
    node.record_stats_history();
    let after = crate::time::wall_ms();
    let off_loop = published_off_loop(&node);
    assert!(
        (before..=after).contains(&off_loop),
        "published_at_ms {off_loop} is outside the tick's window {before}..={after}"
    );
    assert_eq!(published(&show_status(&node)), off_loop);
}

#[test]
fn published_at_ms_advances_by_the_wall_time_between_two_publishing_ticks() {
    let mut node = build_test_node();
    node.record_stats_history();
    let first = published_off_loop(&node);
    crate::time::step_wall(5_000);
    node.record_stats_history();
    let second = published_off_loop(&node);
    assert!(
        second >= first + 5_000,
        "published_at_ms moved from {first} to {second} across five seconds of ticks"
    );
}

#[test]
fn published_at_ms_stays_put_while_no_tick_publishes() {
    let mut node = build_test_node();
    node.record_stats_history();
    let published_at = published_off_loop(&node);
    crate::time::step_wall(5_000);
    assert_eq!(published_off_loop(&node), published_at);
    assert_eq!(published(&show_status(&node)), published_at);
}

#[test]
fn before_the_first_tick_published_at_ms_is_when_the_node_built_its_seed_snapshot() {
    let before = crate::time::wall_ms();
    let node = build_test_node();
    let after = crate::time::wall_ms();
    let seed = published_off_loop(&node);
    assert!(
        (before..=after).contains(&seed),
        "published_at_ms {seed} is outside the build's window {before}..={after}"
    );
}
