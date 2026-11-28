//! The routing tables and the native API's pending flows against steps of
//! the wall clock.
//!
//! Lookups (the retry ladder, the transit dedup cache, the forward limiter,
//! the post-failure backoff), the coordinate cache (expiry, the verification
//! window), the routing-error limiter, the PathBroken quorum, path MTUs
//! learned from lookups and pending native flows each measure an interval.
//! A step of the system clock must neither expire, retry or forget as though
//! time had passed, nor hold as though it had not, and the ages the control
//! socket shows for these tables must not jump with the step.
//!
//! Each test freezes the monotonic clock (`crate::time::freeze`), so it moves
//! only by `crate::time::advance`, and moves the wall clock with
//! `crate::time::step_wall`. Time passing is both together ([`pass`]); a
//! clock step is the wall clock alone ([`step`]). Every fixture is built
//! before the freeze, since the frozen drain of the spanning-tree fixtures
//! steps the wall clock on its own. The hooks are thread-local and each test
//! runs on its own thread, so the tests are safe beside others.
//!
//! The last four tests check that the control socket and the published
//! snapshots report these tables' times as Unix milliseconds: a row whose
//! stamp is on another scale fails them.

use super::coord_forgery::{Fixture, V, fixture};
use super::*;
use crate::control::queries::{show_cache, show_native_flows, show_routing};
use crate::native::link::NativeMessage;
use crate::native::registry::PENDING_DEADLINE_MS;
use crate::proto::bloom::BloomFilter;
use crate::proto::lookup::{LookupRequest, LookupResponse};
use crate::proto::stp::TreeCoordinate;
use fips_core::transport::LinkId;
use serde_json::Value;
use spanning_tree::{cleanup_nodes, run_tree_test, verify_tree_convergence};
use tokio::sync::{mpsc, oneshot};

/// One hour, the size of every clock step here that does not derive its
/// size from an interval.
const HOUR_MS: i64 = 3_600_000;

/// An age the control socket may show for an entry written just now on a
/// frozen monotonic clock: the test's own run time, with margin. A step of
/// the wall clock that leaked into the age shows as an hour.
const FRESH_AGE_MS: u64 = 60_000;

/// The port native flows are delivered to.
const NATIVE_PORT: u16 = 7000;

/// More than the transit routing-error limiter's per-destination interval
/// (100 ms, `proto::routing::limits`), which configuration does not set.
const PAST_ERROR_INTERVAL: Duration = Duration::from_secs(1);

/// Now on the clock the node reads for its routing tables.
fn route_now() -> crate::time::HostInstant {
    Node::route_now()
}

/// The tick's pass over the pending lookups, on the tick's clock.
async fn tick_lookups(node: &mut Node) {
    node.check_pending_lookups(Node::route_now()).await;
}

/// The tick's expiry pass over learned path MTUs, on the tick's clock.
fn tick_path_mtu(node: &mut Node) {
    node.purge_expired_path_mtu(Node::route_now());
}

/// Time passing: both clocks move by `d`.
fn pass(d: Duration) {
    crate::time::advance(d);
    crate::time::step_wall(i64::try_from(d.as_millis()).expect("a test duration fits an i64"));
}

/// A step of the system clock by `ms`, either way: the wall clock alone.
fn step(ms: i64) {
    crate::time::step_wall(ms);
}

/// A node with one tree peer whose filter holds a fresh target, so a lookup
/// for the target proceeds, is sent and stays pending, and a request for it
/// arriving from another peer is forwarded.
fn lookup_node(config: Config) -> (Node, NodeAddr) {
    use crate::peer::ActivePeer;
    let mut node = make_node_with(config);
    let target = *Identity::generate().node_addr();
    let peer_identity = Identity::generate();
    let peer_addr = *peer_identity.node_addr();
    let mut peer = ActivePeer::new(
        PeerIdentity::from_pubkey(peer_identity.pubkey()),
        LinkId::new(1),
        0,
    );
    let mut bloom = BloomFilter::new();
    bloom.insert(&target);
    peer.update_filter(bloom, 1, 0);
    node.peers.raw().insert(peer_addr, peer);
    let our_addr = *node.node_addr();
    let decl = crate::proto::stp::ParentDeclaration::new(peer_addr, our_addr, 1, 0);
    let coords = TreeCoordinate::from_addrs(vec![peer_addr, our_addr]).unwrap();
    node.tree_state_mut().update_peer(decl, coords);
    assert!(
        node.is_tree_peer(&peer_addr),
        "precondition: the peer is a tree peer, so a lookup goes out through it"
    );
    (node, target)
}

/// The attempt number of the pending lookup for `target`.
fn attempt(node: &Node, target: &NodeAddr) -> u8 {
    node.lookup
        .pending_lookups
        .get(target)
        .expect("precondition: the lookup is still pending")
        .attempt
}

/// Encode a lookup request for `target` with `id`, as a peer sends it.
fn lookup_request(id: u64, target: NodeAddr) -> Vec<u8> {
    let origin = make_node_addr(0xCC);
    let coords = TreeCoordinate::from_addrs(vec![origin, make_node_addr(0)]).unwrap();
    LookupRequest::new(id, target, origin, coords, 5, 0).encode()[1..].to_vec()
}

/// Hand the node a datagram from `src` to `dest` arriving over the link to
/// `from`, which it has no route for, so it answers with a routing error.
async fn inject_unroutable(node: &mut Node, from: &NodeAddr, src: NodeAddr, dest: NodeAddr) {
    let dg = crate::proto::link::SessionDatagram::new(src, dest, vec![0x10, 0x00, 0x00, 0x00])
        .with_ttl(8);
    node.handle_session_datagram(from, &dg.encode()[1..], false)
        .await;
}

/// Routing errors the transit limiter suppressed.
fn suppressed(node: &Node) -> u64 {
    node.metrics().errors.emit_over_dest_interval.get()
}

/// Record `request_id` as outstanding for `target`, as a sent lookup does.
fn seed_pending_lookup(node: &mut Node, target: NodeAddr, request_id: u64) {
    node.lookup
        .pending_lookups
        .entry(target)
        .or_insert_with(|| crate::proto::lookup::PendingLookup::new(route_now()))
        .record(request_id);
}

/// A verified lookup response for a fresh target carrying `path_mtu`, with
/// the target's identity registered and the lookup outstanding, so the
/// handler takes the originator branch. Returns the target's IPv6 address
/// and the encoded body.
fn verified_lookup_response(
    node: &mut Node,
    request_id: u64,
    path_mtu: u16,
) -> (fips_core::identity::Ipv6Address, Vec<u8>) {
    let target_identity = Identity::generate();
    let target = *target_identity.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![target, make_node_addr(0xF0)]).unwrap();
    node.register_identity(target, target_identity.pubkey_full());
    seed_pending_lookup(node, target, request_id);
    let proof = target_identity.sign(&LookupResponse::proof_bytes(request_id, &target, &coords));
    let mut response = LookupResponse::new(request_id, target, coords, proof);
    response.path_mtu = path_mtu;
    (
        fips_core::identity::Ipv6Address::from_node_addr(&target),
        response.encode()[1..].to_vec(),
    )
}

/// Bind a native listener on [`NATIVE_PORT`] and return its arrivals.
fn listen_native(node: &mut Node) -> mpsc::Receiver<crate::native::registry::Arrival> {
    let (arrivals_tx, arrivals) = mpsc::channel(8);
    let (reply_tx, mut reply_rx) = oneshot::channel();
    node.handle_native(NativeMessage::Listen {
        port: Some(NATIVE_PORT),
        arrivals: arrivals_tx,
        reply: reply_tx,
    });
    assert_eq!(
        reply_rx.try_recv().expect("precondition: Listen answers"),
        Ok(NATIVE_PORT),
        "precondition: the node holds the listener port"
    );
    arrivals
}

/// Deliver a datagram from a fresh peer to the listener, which announces a
/// pending flow.
fn deliver_native(node: &mut Node) {
    let peer = Identity::generate();
    let outcome = node.native_deliver(
        *peer.node_addr(),
        peer.pubkey(),
        5000,
        NATIVE_PORT,
        b"hello".to_vec(),
    );
    assert!(
        matches!(outcome, crate::native::link::Outcome::Announced(_)),
        "precondition: the datagram announces a pending flow, got {outcome:?}"
    );
}

/// Pending native flows the tick expired.
fn flows_expired(node: &Node) -> u64 {
    node.metrics().native.flows_expired.get()
}

/// A node whose cache keeps entries well past an hour, holding one entry
/// written now, and the entry's address.
fn node_with_cached_entry() -> (Node, NodeAddr) {
    let mut config = Config::new();
    config.node.cache.coord_ttl_secs = 3 * 3600;
    let mut node = make_node_with(config);
    let dest = make_node_addr(0xD1);
    let coords = TreeCoordinate::from_addrs(vec![dest, make_node_addr(0xF0)]).unwrap();
    let _ = node.coord_cache_mut().insert(dest, coords, route_now());
    (node, dest)
}

/// The one row of `rows` whose `key` is `value`.
fn row<'a>(rows: &'a Value, key: &str, value: &str) -> &'a Value {
    rows.as_array()
        .expect("precondition: the rows are an array")
        .iter()
        .find(|r| r[key] == value)
        .expect("precondition: the row is listed")
}

/// A row field as `u64`.
fn field(row: &Value, key: &str) -> u64 {
    row[key]
        .as_u64()
        .unwrap_or_else(|| panic!("precondition: {key} is a number"))
}

/// Whether a stamp shown for an event between the wall-clock readings
/// `before` and `after` lies between them. An instant is shown as the wall
/// clock less its monotonic age in whole milliseconds, from two clock reads,
/// so it may read a millisecond early; `after` is read once the rows are
/// rendered, which covers the late side.
fn shown_between(stamp: u64, before: u64, after: u64) -> bool {
    (before.saturating_sub(1)..=after).contains(&stamp)
}

/// The cache rows the control socket shows, on the loop and from the
/// published snapshot, for `dest`.
fn cache_rows(node: &mut Node, dest: &NodeAddr) -> [Value; 2] {
    let addr = hex::encode(dest.as_bytes());
    let on_loop = show_cache(node);
    node.record_stats_history();
    let off_loop = crate::control::queries::show_cache_from_handle(&node.control_read_handle());
    [
        row(&on_loop["entries"], "node_addr", &addr).clone(),
        row(&off_loop["entries"], "node_addr", &addr).clone(),
    ]
}

/// The pending-lookup rows the control socket shows, on the loop and from
/// the published snapshot, for `target`.
fn lookup_rows(node: &mut Node, target: &NodeAddr) -> [Value; 2] {
    let addr = hex::encode(target.as_bytes());
    let on_loop = show_routing(node);
    node.record_stats_history();
    let off_loop = crate::control::queries::show_routing_from_handle(&node.control_read_handle());
    [
        row(&on_loop["pending_lookups"], "target", &addr).clone(),
        row(&off_loop["pending_lookups"], "target", &addr).clone(),
    ]
}

/// The one native flow row the control socket shows, on the loop and from
/// the published snapshot.
fn native_rows(node: &mut Node) -> [Value; 2] {
    let on_loop = show_native_flows(node);
    node.record_stats_history();
    let off_loop =
        crate::control::queries::show_native_flows_from_handle(&node.control_read_handle());
    let first = |v: &Value| {
        let flows = v["flows"]
            .as_array()
            .expect("precondition: flows is an array");
        assert_eq!(flows.len(), 1, "precondition: the one flow is listed");
        flows[0].clone()
    };
    [first(&on_loop), first(&off_loop)]
}

// ============================================================================
// Lookups
// ============================================================================

#[tokio::test]
async fn a_pending_lookup_retries_on_time_after_a_backward_wall_clock_step() {
    let (mut control, control_target) = lookup_node(Config::new());
    let (mut node, target) = lookup_node(Config::new());
    let first_rung = Duration::from_secs(control.config().node.lookup.attempt_timeouts_secs[0]);
    crate::time::freeze();

    let _ = control.maybe_initiate_lookup(&control_target).await;
    assert_eq!(attempt(&control, &control_target), 1);
    pass(first_rung + Duration::from_millis(100));
    tick_lookups(&mut control).await;
    assert_eq!(
        attempt(&control, &control_target),
        2,
        "precondition: the first retry goes out once its rung has passed on both clocks"
    );

    let _ = node.maybe_initiate_lookup(&target).await;
    step(-HOUR_MS);
    pass(first_rung + Duration::from_millis(100));
    tick_lookups(&mut node).await;
    assert_eq!(
        attempt(&node, &target),
        2,
        "defect: the first retry did not go out on time because the wall clock stepped back"
    );
}

#[tokio::test]
async fn a_forward_wall_clock_step_does_not_time_out_a_last_rung_lookup_early() {
    let mut config = Config::new();
    config.node.lookup.attempt_timeouts_secs = vec![600];
    let (mut control, control_target) = lookup_node(config.clone());
    let (mut node, target) = lookup_node(config);
    crate::time::freeze();

    let _ = control.maybe_initiate_lookup(&control_target).await;
    pass(Duration::from_secs(601));
    tick_lookups(&mut control).await;
    assert_eq!(
        control.metrics().lookup.resp_timed_out.get(),
        1,
        "precondition: the last rung times out once it has passed on both clocks"
    );

    let _ = node.maybe_initiate_lookup(&target).await;
    tick_lookups(&mut node).await;
    assert_eq!(
        attempt(&node, &target),
        1,
        "precondition: a lookup sent just now is still on its only rung"
    );
    step(HOUR_MS);
    tick_lookups(&mut node).await;
    assert_eq!(
        node.metrics().lookup.resp_timed_out.get(),
        0,
        "defect: a lookup sent just now timed out because the wall clock stepped forward"
    );
}

#[tokio::test]
async fn a_transit_forwards_a_new_lookup_for_a_target_after_a_backward_wall_clock_step() {
    let (mut node, target) = lookup_node(Config::new());
    let interval = Duration::from_secs(node.config().node.lookup.forward_min_interval_secs)
        + PAST_ERROR_INTERVAL;
    let from = make_node_addr(0xAA);
    let limited = |node: &Node| node.metrics().lookup.req_forward_rate_limited.get();
    crate::time::freeze();

    node.handle_lookup_request(&from, &lookup_request(1, target))
        .await;
    pass(interval);
    node.handle_lookup_request(&from, &lookup_request(2, target))
        .await;
    assert_eq!(
        limited(&node),
        0,
        "precondition: a request one interval after the last is forwarded"
    );
    node.handle_lookup_request(&from, &lookup_request(3, target))
        .await;
    assert_eq!(
        limited(&node),
        1,
        "precondition: a request inside the interval is refused"
    );

    step(-HOUR_MS);
    pass(interval);
    node.handle_lookup_request(&from, &lookup_request(4, target))
        .await;
    assert_eq!(
        limited(&node),
        1,
        "defect: a request one interval after the last was refused because the wall clock stepped back"
    );
}

#[tokio::test]
async fn a_duplicate_lookup_request_is_still_dropped_after_a_forward_wall_clock_step() {
    let mut node = make_node();
    let from = make_node_addr(0xAA);
    let request = lookup_request(999, make_node_addr(0xBB));
    let duplicates = |node: &Node| node.metrics().lookup.req_duplicate.get();
    crate::time::freeze();

    node.handle_lookup_request(&from, &request).await;
    node.handle_lookup_request(&from, &request).await;
    assert_eq!(
        duplicates(&node),
        1,
        "precondition: a request seen just now is dropped as a duplicate"
    );

    step(HOUR_MS);
    node.handle_lookup_request(&from, &request).await;
    assert_eq!(
        duplicates(&node),
        2,
        "defect: a request seen just now was taken as new because the wall clock stepped forward"
    );
}

#[tokio::test]
async fn a_failed_target_may_be_looked_up_again_once_its_backoff_has_passed_despite_a_backward_wall_clock_step()
 {
    let mut config = Config::new();
    config.node.lookup.backoff_base_secs = 10;
    config.node.lookup.backoff_max_secs = 10;
    let window = Duration::from_secs(config.node.lookup.backoff_base_secs + 1);
    // No peers: every lookup is a bloom miss, which records a failure.
    let mut control = make_node_with(config.clone());
    let mut node = make_node_with(config);
    let target = make_node_addr(0xBB);
    let suppressed = |node: &Node| node.metrics().lookup.req_backoff_suppressed.get();
    crate::time::freeze();

    let _ = control.maybe_initiate_lookup(&target).await;
    let _ = control.maybe_initiate_lookup(&target).await;
    assert_eq!(
        suppressed(&control),
        1,
        "precondition: a target that failed just now is held back"
    );
    pass(window);
    let _ = control.maybe_initiate_lookup(&target).await;
    assert_eq!(
        suppressed(&control),
        1,
        "precondition: the target is let through once its backoff has passed on both clocks"
    );

    let _ = node.maybe_initiate_lookup(&target).await;
    step(-HOUR_MS);
    pass(window);
    let _ = node.maybe_initiate_lookup(&target).await;
    assert_eq!(
        suppressed(&node),
        0,
        "defect: a target was held back past its backoff because the wall clock stepped back"
    );
}

// ============================================================================
// The routing-error limiter
// ============================================================================

#[tokio::test]
async fn a_transit_routing_error_is_emitted_after_a_backward_wall_clock_step() {
    let mut node = make_node();
    let peer = make_node_addr(0xAA);
    let (src, dest) = (make_node_addr(0x01), make_node_addr(0x02));
    crate::time::freeze();

    inject_unroutable(&mut node, &peer, src, dest).await;
    pass(PAST_ERROR_INTERVAL);
    inject_unroutable(&mut node, &peer, src, dest).await;
    assert_eq!(
        suppressed(&node),
        0,
        "precondition: an error one interval after the last goes out"
    );
    inject_unroutable(&mut node, &peer, src, dest).await;
    assert_eq!(
        suppressed(&node),
        1,
        "precondition: an error inside the interval is suppressed"
    );

    step(-HOUR_MS);
    pass(PAST_ERROR_INTERVAL);
    inject_unroutable(&mut node, &peer, src, dest).await;
    assert_eq!(
        suppressed(&node),
        1,
        "defect: an error one interval after the last was suppressed because the wall clock stepped back"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_transit_mtu_exceeded_is_emitted_after_a_backward_wall_clock_step() {
    use super::connected_udp::peer_behind_the_encrypt_workers;
    use crate::proto::fmp::wire::FRAME_OVERHEAD;
    use crate::proto::link::{SESSION_DATAGRAM_HEADER_SIZE, SessionDatagram};

    let (mut node, peer, _stats, _remote) = peer_behind_the_encrypt_workers().await;
    let mtu = node
        .transports
        .get(&fips_core::transport::TransportId::new(1))
        .expect("precondition: the fixture's UDP transport")
        .mtu();
    let len = mtu as usize + 1 - FRAME_OVERHEAD - SESSION_DATAGRAM_HEADER_SIZE;
    let oversize = SessionDatagram::new(peer, peer, vec![0u8; len]).encode();
    crate::time::freeze();

    async fn forward(node: &mut Node, peer: &NodeAddr, oversize: &[u8]) {
        node.handle_session_datagram(peer, &oversize[1..], false)
            .await;
    }
    forward(&mut node, &peer, &oversize).await;
    pass(PAST_ERROR_INTERVAL);
    forward(&mut node, &peer, &oversize).await;
    assert_eq!(
        node.metrics()
            .forwarding
            .snapshot()
            .drop_mtu_exceeded_packets,
        2,
        "precondition: each oversize forward is refused for the MTU"
    );
    assert_eq!(
        suppressed(&node),
        0,
        "precondition: an MtuExceeded one interval after the last goes out"
    );
    forward(&mut node, &peer, &oversize).await;
    assert_eq!(
        suppressed(&node),
        1,
        "precondition: an MtuExceeded inside the interval is suppressed"
    );

    step(-HOUR_MS);
    pass(PAST_ERROR_INTERVAL);
    forward(&mut node, &peer, &oversize).await;
    let suppressed = suppressed(&node);
    for (_, t) in node.transports.iter_mut() {
        t.stop().await.ok();
    }
    assert_eq!(
        suppressed, 1,
        "defect: an MtuExceeded one interval after the last was suppressed because the wall clock stepped back"
    );
}

// ============================================================================
// The coordinate cache
// ============================================================================

/// A three-node line, 0 - 1 - 2, in which node 0 holds node 2's coordinates
/// written now, so it routes to node 2 through node 1 from its cache alone.
async fn cached_route() -> (Vec<spanning_tree::TestNode>, NodeAddr, NodeAddr) {
    let mut nodes = run_tree_test(3, &[(0, 1), (1, 2)], false).await;
    verify_tree_convergence(&nodes);
    let via = *nodes[1].node.node_addr();
    let dest = *nodes[2].node.node_addr();
    let coords = nodes[2].node.tree_state().my_coords().clone();
    let cache = nodes[0].node.coord_cache_mut();
    cache.remove(&dest);
    let _ = cache.insert(dest, coords, route_now());
    (nodes, via, dest)
}

#[tokio::test]
async fn a_cached_route_survives_a_forward_wall_clock_step_past_the_cache_ttl() {
    let (mut nodes, via, dest) = cached_route().await;
    let ttl_ms = nodes[0].node.coord_cache().default_ttl_ms();
    crate::time::freeze();

    assert_eq!(
        nodes[0].node.find_next_hop(&dest).map(|p| *p.node_addr()),
        Some(via),
        "precondition: the cached coordinates route through node 1"
    );
    step(i64::try_from(ttl_ms).expect("precondition: the TTL fits an i64") + HOUR_MS);
    let hop = nodes[0].node.find_next_hop(&dest).map(|p| *p.node_addr());
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        hop,
        Some(via),
        "defect: coordinates cached just now expired because the wall clock stepped forward"
    );
}

#[tokio::test]
async fn a_cached_route_expires_at_its_ttl_despite_a_backward_wall_clock_step() {
    let (mut control, _, control_dest) = cached_route().await;
    let (mut nodes, _, dest) = cached_route().await;
    let past_ttl = Duration::from_millis(nodes[0].node.coord_cache().default_ttl_ms() + 1_000);
    crate::time::freeze();

    pass(past_ttl);
    let control_hop = control[0].node.find_next_hop(&control_dest).is_some();
    cleanup_nodes(&mut control).await;
    assert!(
        !control_hop,
        "precondition: a cached route expires once its TTL has passed on both clocks"
    );

    // The control's pass moved this fixture's clocks too; write its entry
    // again so the step below starts from a fresh one.
    let coords = nodes[2].node.tree_state().my_coords().clone();
    let _ = nodes[0]
        .node
        .coord_cache_mut()
        .insert(dest, coords, route_now());
    step(-HOUR_MS);
    pass(past_ttl);
    let hop = nodes[0].node.find_next_hop(&dest).is_some();
    cleanup_nodes(&mut nodes).await;
    assert!(
        !hop,
        "defect: a cached route was served past its TTL because the wall clock stepped back"
    );
}

/// Give the fixture's victim a cache TTL four times the verification window,
/// so expiry never decides what a test sees, and write its verified entry
/// for the destination again, now.
fn verify_again(fx: &mut Fixture) {
    let cache = fx.nodes[V].node.coord_cache_mut();
    cache.set_default_ttl_ms(4 * fips_core::cache::VERIFIED_TTL_MS);
    cache.insert_verified(fx.dest, fx.real.clone(), route_now());
}

#[tokio::test]
async fn a_verified_entry_accepts_a_move_hint_once_its_window_has_passed_despite_a_backward_wall_clock_step()
 {
    let mut control = fixture().await;
    let mut fx = fixture().await;
    let window = Duration::from_millis(fips_core::cache::VERIFIED_TTL_MS + 1_000);
    crate::time::freeze();
    verify_again(&mut control);
    verify_again(&mut fx);

    control.forged_setup().await;
    assert_eq!(
        control.next_hop(),
        Some(control.p1),
        "precondition: inside its window a verified entry refuses a hint"
    );
    pass(window);
    control.forged_setup().await;
    assert_eq!(
        control.next_hop(),
        Some(control.p2),
        "precondition: once the window has passed on both clocks a hint replaces it"
    );
    cleanup_nodes(&mut control.nodes).await;

    step(-HOUR_MS);
    pass(window);
    assert!(
        fx.nodes[V].node.coord_cache().get_entry(&fx.dest).is_some(),
        "precondition: the entry is still cached when the hint arrives"
    );
    fx.forged_setup().await;
    let hop = fx.next_hop();
    let p2 = fx.p2;
    cleanup_nodes(&mut fx.nodes).await;
    assert_eq!(
        hop,
        Some(p2),
        "defect: a verified entry refused a hint past its window because the wall clock stepped back"
    );
}

// ============================================================================
// The PathBroken quorum
// ============================================================================

#[tokio::test]
async fn path_broken_reports_on_two_links_inside_the_window_reach_quorum_despite_a_forward_wall_clock_step()
 {
    use crate::proto::fsp::quorum::QUORUM_WINDOW_MS;
    use fips_core::cache::{CoordSource, VERIFIED_TTL_MS};

    // A step and the passing second must fit between the quorum window and
    // the verification window, or this tests the verification window instead
    // of the quorum; a change of either constant that closes the gap stops
    // the build here.
    const {
        assert!(
            QUORUM_WINDOW_MS + 2_000 < VERIFIED_TTL_MS,
            "a step must fall between the quorum window and the verification window"
        )
    };
    let step_ms = (QUORUM_WINDOW_MS + VERIFIED_TTL_MS) / 2;
    let mut control = fixture().await;
    let mut fx = fixture().await;
    crate::time::freeze();
    verify_again(&mut control);
    verify_again(&mut fx);
    let source = |fx: &Fixture| {
        fx.nodes[V]
            .node
            .coord_cache()
            .get_entry(&fx.dest)
            .map(|e| e.source())
    };
    let demoted = |fx: &Fixture| fx.nodes[V].node.metrics().errors.broken_demoted.get();
    let (p1, p2) = (control.p1, control.p2);
    control.path_broken(make_node_addr(0xB1), p1).await;
    pass(Duration::from_secs(1));
    control.path_broken(make_node_addr(0xB2), p2).await;
    assert_eq!(
        (source(&control), demoted(&control)),
        (Some(CoordSource::Hint), 1),
        "precondition: reports over two links a second apart demote the entry"
    );
    cleanup_nodes(&mut control.nodes).await;

    let (p1, p2) = (fx.p1, fx.p2);
    fx.path_broken(make_node_addr(0xB1), p1).await;
    step(i64::try_from(step_ms).expect("precondition: the step fits an i64"));
    pass(Duration::from_secs(1));
    assert_eq!(
        fx.entry(),
        Some((fx.real.clone(), true)),
        "precondition: after the step the entry is still present and verified, so the \
         second report meets the quorum"
    );
    fx.path_broken(make_node_addr(0xB2), p2).await;
    let (present, source, demoted) = (
        fx.entry().map(|(coords, _)| coords),
        source(&fx),
        demoted(&fx),
    );
    let real = fx.real.clone();
    cleanup_nodes(&mut fx.nodes).await;
    assert_eq!(
        (present, source, demoted),
        (Some(real), Some(CoordSource::Hint), 1),
        "defect: two reports a second apart did not reach the quorum because the wall clock \
         stepped forward between them"
    );
}

// ============================================================================
// Path MTUs learned from lookups
// ============================================================================

#[tokio::test]
async fn a_path_mtu_learned_from_a_lookup_is_not_purged_by_a_forward_wall_clock_step() {
    let mut control = make_node();
    let mut node = make_node();
    let from = make_node_addr(0xAA);
    let (control_fips, control_body) = verified_lookup_response(&mut control, 801, 1280);
    let (target_fips, body) = verified_lookup_response(&mut node, 802, 1280);
    let ttl_ms = node.config().node.cache.coord_ttl() * 1000;
    crate::time::freeze();

    control.handle_lookup_response(&from, &control_body).await;
    pass(Duration::from_millis(ttl_ms + 1_000));
    tick_path_mtu(&mut control);
    assert_eq!(
        control.path_mtu_lookup_get(&control_fips),
        None,
        "precondition: a learned path MTU expires once the TTL has passed on both clocks"
    );

    node.handle_lookup_response(&from, &body).await;
    tick_path_mtu(&mut node);
    assert_eq!(
        node.path_mtu_lookup_get(&target_fips),
        Some(1280),
        "precondition: the response wrote the path MTU and an ordinary tick keeps it"
    );
    step(i64::try_from(ttl_ms).expect("precondition: the TTL fits an i64") + HOUR_MS);
    tick_path_mtu(&mut node);
    assert_eq!(
        node.path_mtu_lookup_get(&target_fips),
        Some(1280),
        "defect: a path MTU learned just now was purged because the wall clock stepped forward"
    );
}

/// The path MTU a lookup response supplies is stamped with the instant its
/// coordinates are cached at, so the clamp cannot outlive the route it was
/// learned with.
#[tokio::test]
async fn a_lookup_response_stamps_its_path_mtu_with_the_instant_its_coordinates_are_cached_at() {
    let mut node = make_node();
    let (target_fips, body) = verified_lookup_response(&mut node, 803, 1280);
    node.handle_lookup_response(&make_node_addr(0xAA), &body)
        .await;

    let learned = node
        .path_mtu_lookup_entry(&target_fips)
        .and_then(|e| e.learned)
        .expect("precondition: the response wrote an expiring path MTU");
    let created = node
        .coord_cache()
        .iter(route_now())
        .find(|(addr, _)| fips_core::identity::Ipv6Address::from_node_addr(addr) == target_fips)
        .map(|(_, e)| e.created_at())
        .expect("precondition: the response cached the coordinates");
    assert_eq!(
        learned, created,
        "defect: the path MTU and the coordinates it came with are stamped at different instants"
    );
}

// ============================================================================
// Pending native flows
// ============================================================================

#[tokio::test]
#[ignore = "known defect: a forward wall step expires a pending native flow early"]
async fn a_pending_native_flow_is_not_expired_early_by_a_forward_wall_clock_step() {
    let mut node = make_node();
    let _arrivals = listen_native(&mut node);
    crate::time::freeze();

    deliver_native(&mut node);
    node.native_expire();
    assert_eq!(
        flows_expired(&node),
        0,
        "precondition: a flow announced just now survives a tick"
    );
    step(HOUR_MS);
    node.native_expire();
    assert_eq!(
        flows_expired(&node),
        0,
        "defect: a flow announced just now expired because the wall clock stepped forward"
    );
}

#[tokio::test]
#[ignore = "known defect: a backward wall step holds a pending native flow past its deadline"]
async fn a_pending_native_flow_expires_at_its_deadline_despite_a_backward_wall_clock_step() {
    let mut control = make_node();
    let mut node = make_node();
    let _control_arrivals = listen_native(&mut control);
    let _arrivals = listen_native(&mut node);
    let past_deadline = Duration::from_millis(PENDING_DEADLINE_MS + 1_000);
    crate::time::freeze();

    deliver_native(&mut control);
    pass(past_deadline);
    control.native_expire();
    assert_eq!(
        flows_expired(&control),
        1,
        "precondition: a pending flow expires once its deadline has passed on both clocks"
    );

    deliver_native(&mut node);
    step(-HOUR_MS);
    pass(past_deadline);
    node.native_expire();
    assert_eq!(
        flows_expired(&node),
        1,
        "defect: a pending flow was held past its deadline because the wall clock stepped back"
    );
}

// ============================================================================
// Shown ages
// ============================================================================

#[tokio::test]
async fn a_cache_entrys_shown_age_does_not_jump_with_a_forward_wall_clock_step() {
    let (mut node, dest) = node_with_cached_entry();
    crate::time::freeze();

    for r in cache_rows(&mut node, &dest) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "precondition: an entry written just now shows a small age, got {r}"
        );
    }
    step(HOUR_MS);
    for r in cache_rows(&mut node, &dest) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "defect: an entry written just now shows an age of {} ms because the wall clock \
             stepped forward",
            field(&r, "age_ms")
        );
    }
}

#[tokio::test]
async fn a_pending_lookups_shown_age_does_not_jump_with_a_forward_wall_clock_step() {
    let (mut node, target) = lookup_node(Config::new());
    crate::time::freeze();
    let _ = node.maybe_initiate_lookup(&target).await;

    for r in lookup_rows(&mut node, &target) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "precondition: a lookup sent just now shows a small age, got {r}"
        );
    }
    step(HOUR_MS);
    for r in lookup_rows(&mut node, &target) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "defect: a lookup sent just now shows an age of {} ms because the wall clock \
             stepped forward",
            field(&r, "age_ms")
        );
    }
}

#[tokio::test]
#[ignore = "known defect: a native flow's shown age jumps with a wall step"]
async fn a_native_flows_shown_age_does_not_jump_with_a_forward_wall_clock_step() {
    let mut node = make_node();
    let _arrivals = listen_native(&mut node);
    crate::time::freeze();
    deliver_native(&mut node);

    for r in native_rows(&mut node) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "precondition: a flow announced just now shows a small age, got {r}"
        );
    }
    step(HOUR_MS);
    for r in native_rows(&mut node) {
        assert!(
            field(&r, "age_ms") < FRESH_AGE_MS,
            "defect: a flow announced just now shows an age of {} ms because the wall clock \
             stepped forward",
            field(&r, "age_ms")
        );
    }
}

// ============================================================================
// Shown times are Unix milliseconds
// ============================================================================

#[tokio::test]
async fn the_control_socket_shows_a_cache_entrys_last_use_as_unix_milliseconds() {
    let before = crate::time::wall_ms();
    let (mut node, dest) = node_with_cached_entry();
    let rows = cache_rows(&mut node, &dest);
    let after = crate::time::wall_ms();

    for r in rows {
        let last_used = field(&r, "last_used_ms");
        assert!(
            shown_between(last_used, before, after),
            "defect: an entry written between {before} and {after} shows last use {last_used}"
        );
    }
    let on_loop = show_cache(&node);
    assert_eq!(
        on_loop["expired"], 0,
        "the fresh entry is not counted expired"
    );
}

#[tokio::test]
async fn the_routing_snapshot_holds_a_fresh_cache_entry_unexpired() {
    let before = crate::time::wall_ms();
    let (mut node, dest) = node_with_cached_entry();
    node.record_stats_history();
    let off_loop = crate::control::queries::show_cache_from_handle(&node.control_read_handle());
    let entry = row(
        &off_loop["entries"],
        "node_addr",
        &hex::encode(dest.as_bytes()),
    );
    let bound = crate::time::wall_ms() - before;
    assert!(
        field(entry, "age_ms") <= bound,
        "defect: the snapshot shows an entry written at most {bound} ms ago with an age of {} ms",
        field(entry, "age_ms")
    );
    assert_eq!(
        off_loop["expired"], 0,
        "defect: the snapshot counts an entry written just now as expired"
    );
}

#[tokio::test]
async fn the_control_socket_shows_a_pending_lookups_times_as_unix_milliseconds() {
    let (mut node, target) = lookup_node(Config::new());
    let before = crate::time::wall_ms();
    let _ = node.maybe_initiate_lookup(&target).await;
    let rows = lookup_rows(&mut node, &target);
    let after = crate::time::wall_ms();

    for r in rows {
        for key in ["initiated_ms", "last_sent_ms"] {
            let at = field(&r, key);
            assert!(
                shown_between(at, before, after),
                "defect: a lookup sent between {before} and {after} shows {key} {at}"
            );
        }
    }
}

#[tokio::test]
async fn the_control_socket_shows_a_native_flows_age_from_a_unix_millisecond_stamp() {
    let mut node = make_node();
    let _arrivals = listen_native(&mut node);
    let before = crate::time::wall_ms();
    deliver_native(&mut node);

    let rows = native_rows(&mut node);
    let bound = crate::time::wall_ms() - before;
    for r in rows {
        let age = field(&r, "age_ms");
        assert!(
            age <= bound,
            "defect: a flow announced at most {bound} ms ago shows an age of {age} ms"
        );
    }
    let native = node.control_read_handle().native();
    let since = native.flows[0].since_ms;
    assert!(
        (before..=crate::time::wall_ms()).contains(&since),
        "defect: the snapshot's flow stamp {since} is not a Unix millisecond time"
    );
}
