//! A flush of the native datagrams held for a destination, when one of its
//! sends fails.
//!
//! The first send that fails ends the flush and what is behind it is dropped,
//! whatever the failure changed: what went before it is sent and counted, and
//! nothing stays held.

use super::held_tun::session_on_a_failing_path;
use super::paths::{active_of, t2};
use super::session::{make_warmup_pair, pump_until_quiet, session_with_its_route_lost};
use super::spanning_tree::{TestNode, cleanup_nodes, plug, unplug};
use super::*;
use crate::native::registry::FlowKey;
use crate::node::handlers::PendingNative;
use crate::testutil::{capture_logs_acting, capture_logs_scoped};

const OVERSIZE: &str = "Native API datagram exceeds the payload limit to its destination, dropping";
const UNSENT: &str = "Failed to send a queued native datagram";

/// Hold a native datagram of each of `sizes` for `dest`, in order.
fn hold(node: &mut Node, dest: NodeAddr, sizes: &[usize]) {
    let key = FlowKey {
        peer: dest,
        remote: 7000,
        local: 7001,
    };
    let datagrams = sizes.iter().map(|len| PendingNative {
        key,
        payload: vec![5; *len],
    });
    node.pending_native
        .entry(dest)
        .or_default()
        .extend(datagrams);
}

/// Native datagrams sent, their bytes, and datagrams dropped for their size.
fn counted(tn: &TestNode) -> [u64; 3] {
    let native = &tn.node.metrics().native;
    [
        native.sent_datagrams.get(),
        native.sent_bytes.get(),
        native.drop_oversize.get(),
    ]
}

/// The far end goes between the first datagram and the third: the one over the
/// limit between them logs a line, and is not sent. The fourth would fit.
#[tokio::test]
async fn a_native_flush_whose_send_fails_in_the_middle_sends_what_is_before_it_and_drops_the_rest()
{
    let mut nodes = make_warmup_pair(0).await;
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let far = nodes[1].addr.clone();
    nodes[0]
        .node
        .sessions
        .get_mut(&b)
        .and_then(|entry| entry.mmp_mut())
        .expect("the session keeps measurements")
        .path_mtu
        .seed_source_mtu(1200);
    let received = |nodes: &[TestNode]| {
        let entry = nodes[1].node.get_session(&a).expect("B's session");
        entry.traffic_counters().1
    };
    let (before, arrived) = (counted(&nodes[0]), received(&nodes));
    hold(&mut nodes[0].node, b, &[10, 1150, 20, 30]);

    let taken = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (logs, guard) = {
        let (far, taken) = (far.clone(), taken.clone());
        capture_logs_acting(OVERSIZE, move || {
            *taken.lock().unwrap() = Some(unplug(&far));
        })
    };
    nodes[0].node.flush_pending_native(&b).await;
    drop(guard);

    let messages: Vec<_> = logs.records().into_iter().map(|(_, _, m)| m).collect();
    let after = counted(&nodes[0]);
    assert_eq!(
        messages,
        [OVERSIZE, UNSENT],
        "defect: one send fails, and none is tried after it"
    );
    assert_eq!(
        [0, 1, 2].map(|i| after[i] - before[i]),
        [1, 10, 1],
        "defect: one datagram of 10 bytes sent, and one over the limit"
    );
    assert_eq!(
        nodes[0].node.pending_native_datagrams(),
        0,
        "defect: nothing stays held"
    );

    let inbox = taken.lock().unwrap().take();
    plug(&far, inbox.expect("the far end went off the wire"));
    nodes[0].node.flush_pending_native(&b).await;
    pump_until_quiet(&mut nodes).await;
    assert_eq!(
        received(&nodes) - arrived,
        1,
        "defect: only what was before the failure arrives"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The failure moves the link to its other path, so each datagram behind the
/// one that failed could be sent, and none is.
#[tokio::test]
async fn a_native_flush_whose_failed_send_moves_the_link_still_drops_the_rest() {
    let (mut nodes, b) = session_on_a_failing_path().await;
    let before = counted(&nodes[0]);
    hold(&mut nodes[0].node, b, &[10, 20, 30]);

    let (logs, guard) = capture_logs_scoped();
    nodes[0].node.flush_pending_native(&b).await;
    drop(guard);

    assert_eq!(
        active_of(&nodes[0], &b).0,
        t2(),
        "precondition: the failure moved the link"
    );
    assert_eq!(logs.lines_with(UNSENT).len(), 1, "one send failed");
    assert_eq!(
        counted(&nodes[0]),
        before,
        "defect: nothing behind the failure is sent"
    );
    assert_eq!(
        nodes[0].node.pending_native_datagrams(),
        0,
        "defect: nothing stays held"
    );

    // The other path carries what is held from now on.
    hold(&mut nodes[0].node, b, &[40]);
    nodes[0].node.flush_pending_native(&b).await;
    assert_eq!(
        counted(&nodes[0])[1] - before[1],
        40,
        "control: the path the link moved to sends"
    );
    cleanup_nodes(&mut nodes).await;
}

/// With no next hop left the send fails for want of a route, and the flush
/// still looks for none. A datagram sent at once does.
#[tokio::test]
async fn a_native_flush_that_fails_for_want_of_a_route_starts_no_lookup() {
    let (mut nodes, c) = session_with_its_route_lost(false).await;
    let lookups = |tn: &TestNode| {
        serde_json::to_string(&tn.node.metrics().lookup.snapshot()).expect("counters")
    };
    let before = lookups(&nodes[0]);
    hold(&mut nodes[0].node, c, &[10, 20]);

    let (logs, guard) = capture_logs_scoped();
    nodes[0].node.flush_pending_native(&c).await;
    drop(guard);

    assert_eq!(logs.lines_with(UNSENT).len(), 1, "one send failed");
    assert_eq!(
        (lookups(&nodes[0]), nodes[0].node.lookups.is_pending(&c)),
        (before.clone(), false),
        "defect: the flush starts a lookup"
    );
    assert_eq!(nodes[0].node.pending_native_datagrams(), 0, "none is held");

    let flow = FlowKey {
        peer: c,
        remote: 7000,
        local: 7001,
    };
    let key = nodes[2].node.identity().pubkey();
    nodes[0]
        .node
        .handle_native_outbound(flow, key, vec![5; 30])
        .await;
    assert_ne!(
        lookups(&nodes[0]),
        before,
        "control: a datagram sent at once looks the route up"
    );
    cleanup_nodes(&mut nodes).await;
}
