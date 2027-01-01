//! Tests for what the lookups decide of a request, a response and a tick.

use super::util::{
    MockView, PARAMS, distinct_addr, empty_lookups, evicted, make_request, make_request_id, notes,
    outcome, sent_to, suppressing_lookups, take,
};
use crate::identity::{Identity, NodeAddr, PeerKey};
use crate::proto::coord::TreeCoordinate;
use crate::proto::lookup::*;
use crate::testutil::{TestEntropy, TestInstant, make_node_addr};
use alloc::vec;
use alloc::vec::Vec;
use secp256k1::schnorr::Signature;

/// The proof digest a response under test carries, where the test is not
/// about telling responses apart.
const DIGEST: [u8; 8] = [0x5A; 8];

/// The link peer a response under test arrives from, where the test is not
/// about which peer that is.
fn responder() -> NodeAddr {
    make_node_addr(0xE0)
}

/// A recent-request entry for a request from `from_peer` naming `target`,
/// forwarded to [`responder`].
fn transited(from_peer: NodeAddr, target: NodeAddr) -> RecentRequest<TestInstant> {
    let mut recent = RecentRequest::new(from_peer, target, TestInstant(1000));
    recent.forwarded_to.push(responder());
    recent
}

/// A node with one tree peer, which may reach every target.
fn near() -> MockView {
    MockView::new(vec![(make_node_addr(0x77), true, true)])
}

/// Pass `request` on from the peer 0xCC and give the peers it goes to and
/// whether they are the fallback, or `None` if it goes to nobody.
fn forward(request: &LookupRequest, rv: &MockView) -> Option<(Vec<NodeAddr>, bool)> {
    let effects = take(&mut empty_lookups(), request, &make_node_addr(0xCC), rv, 0);
    match outcome(&effects) {
        LookupNote::PassedOn { fallback, .. } => Some((sent_to(&effects), fallback)),
        LookupNote::NobodyToPassTo(_) => None,
        other => panic!("expected a request to pass on: {other:?}"),
    }
}

/// Make one request for a target and give the peers it goes to.
fn initiate(rv: &MockView) -> Vec<NodeAddr> {
    initiate_over(rv, PARAMS.min_mtu)
}

/// As [`initiate`], for links that carry at least `min_mtu`.
fn initiate_over(rv: &MockView, min_mtu: u16) -> Vec<NodeAddr> {
    let params = LookupParams { min_mtu, ..PARAMS };
    let target = make_node_addr(0xAA);
    let (asked, effects) = empty_lookups().attempt_unchecked::<TestEntropy>(
        &target,
        &params,
        rv,
        &rv.tally,
        TestInstant(0),
    );
    let to = sent_to(&effects);
    assert_eq!(asked, to.len());
    to
}

/// Give `lookup` a response whose proof has `digest`, and return its line. No
/// key is known, so one that answers a lookup of this node's ends as
/// [`LookupNote::KeyUnknown`].
fn respond(
    lookup: &mut Lookups<TestInstant>,
    request_id: u64,
    target: &NodeAddr,
    from: &NodeAddr,
    digest: [u8; 8],
) -> LookupNote {
    let mut proof = [0; 64];
    proof[..8].copy_from_slice(&digest);
    let proof = Signature::from_byte_array(proof);
    let response = LookupResponse::new(request_id, *target, TreeCoordinate::root(*target), proof);
    let payload = &response.encode()[1..];
    let near = near();
    let effects = lookup.response(
        from,
        payload,
        &near,
        &near.tally,
        |_| None,
        TestInstant(1000),
    );
    outcome(&effects)
}

/// What a tick leaves to be done.
struct Due {
    /// (target, new attempt number)
    retries: Vec<(NodeAddr, u8)>,
    /// (target, failure count after recording)
    timeouts: Vec<(NodeAddr, Option<u32>)>,
}

/// Tick `lookup` at `now` with these attempt timeouts.
fn tick(lookup: &mut Lookups<TestInstant>, now: u64, ladder: &[u64]) -> Due {
    let params = LookupParams { ladder, ..PARAMS };
    let mut due = Due {
        retries: Vec::new(),
        timeouts: Vec::new(),
    };
    let near = near();
    for effect in lookup.tick::<TestEntropy>(&params, &near, &near.tally, TestInstant(now)) {
        match effect {
            LookupEffect::Step(LookupStep::Retry { target, attempt }) => {
                due.retries.push((target, attempt));
            }
            LookupEffect::Step(LookupStep::GiveUp { target, failures }) => {
                due.timeouts.push((target, failures));
            }
            LookupEffect::Step(LookupStep::Sweep { .. }) => {}
            other => panic!("a tick only leaves steps: {other:?}"),
        }
    }
    due
}

/// Start a lookup for `dest`, which one tree peer reaches if `reachable`, and
/// return why it was refused, or `None` if it was not.
fn start(
    lookup: &mut Lookups<TestInstant>,
    dest: &NodeAddr,
    now: u64,
    reachable: bool,
) -> Option<LookupNote> {
    let rv = MockView::new(vec![(make_node_addr(0x77), true, reachable)]);
    let started = lookup.start::<TestEntropy>(dest, &PARAMS, &rv, &rv.tally, TestInstant(now));
    started.err().map(|(_, note)| note)
}

/// Answer `lookup`'s request `request_id` for `who` with a genuine response,
/// and return what it changes.
fn accept(
    lookup: &mut Lookups<TestInstant>,
    who: &Identity<TestEntropy>,
    request_id: u64,
    path_mtu: u16,
) -> Vec<LookupEffect<TestInstant>> {
    let target = who.node_addr();
    let coords = TreeCoordinate::root(*target);
    let proof = who.sign(&LookupResponse::proof_bytes(request_id, target, &coords));
    let mut response = LookupResponse::new(request_id, *target, coords, proof);
    response.path_mtu = path_mtu;
    let payload = &response.encode()[1..];
    let key = |_: &_| Some(who.pubkey_full());
    let near = near();
    lookup.response(
        &responder(),
        payload,
        &near,
        &near.tally,
        key,
        TestInstant(1000),
    )
}

#[test]
fn picks_only_tree_peers_when_a_tree_peer_matches() {
    let tree_peer = make_node_addr(1);
    let non_tree_peer = make_node_addr(2);
    let rv = MockView::new(vec![(tree_peer, true, true), (non_tree_peer, false, true)]);
    let (peers, used_fallback) = forward(&make_request(3), &rv).expect("expected Forward");
    assert!(!used_fallback, "tree match must not use fallback");
    assert_eq!(peers, vec![tree_peer]);
}

#[test]
fn falls_back_to_non_tree_peers_when_no_tree_peer_matches() {
    let non_tree_a = make_node_addr(3);
    let non_tree_b = make_node_addr(4);
    // A tree peer exists but does not reach the target.
    let tree_no_reach = make_node_addr(5);
    let rv = MockView::new(vec![
        (tree_no_reach, true, false),
        (non_tree_a, false, true),
        (non_tree_b, false, true),
    ]);
    let (peers, used_fallback) =
        forward(&make_request(3), &rv).expect("expected Forward via fallback");
    assert!(used_fallback, "no tree match must use fallback");
    assert_eq!(peers, vec![non_tree_a, non_tree_b]);
}

#[test]
fn returns_no_peers_when_nothing_reaches_target() {
    let tree_peer = make_node_addr(6);
    let non_tree_peer = make_node_addr(7);
    let rv = MockView::new(vec![
        (tree_peer, true, false),
        (non_tree_peer, false, false),
    ]);
    assert_eq!(forward(&make_request(3), &rv), None);
}

#[test]
fn returns_ttl_exhausted_when_ttl_is_zero() {
    let tree_peer = make_node_addr(8);
    let rv = MockView::new(vec![(tree_peer, true, true)]);
    let from = make_node_addr(0xCC);
    let effects = take(&mut empty_lookups(), &make_request(0), &from, &rv, 0);
    assert!(matches!(outcome(&effects), LookupNote::OutOfHops(_)));
}

#[test]
fn initiate_picks_only_tree_peers_and_never_falls_back() {
    let tree_peer = make_node_addr(1);
    let non_tree_peer = make_node_addr(2);
    let rv = MockView::new(vec![(tree_peer, true, true), (non_tree_peer, false, true)]);
    assert_eq!(initiate(&rv), vec![tree_peer]);
}

#[test]
fn initiate_returns_empty_when_only_non_tree_peers_reach() {
    // A tree peer exists but cannot reach the target; only cross-links reach.
    // A request passed on would fall back to the cross-links here; one of this
    // node's does NOT: the known tree-only origination gap (see
    // `Lookups::attempt`).
    let tree_no_reach = make_node_addr(5);
    let non_tree_a = make_node_addr(3);
    let non_tree_b = make_node_addr(4);
    let rv = MockView::new(vec![
        (tree_no_reach, true, false),
        (non_tree_a, false, true),
        (non_tree_b, false, true),
    ]);
    assert!(initiate(&rv).is_empty());
}

#[test]
fn initiate_returns_empty_when_nothing_reaches_target() {
    let tree_peer = make_node_addr(6);
    let non_tree_peer = make_node_addr(7);
    let rv = MockView::new(vec![
        (tree_peer, true, false),
        (non_tree_peer, false, false),
    ]);
    assert!(initiate(&rv).is_empty());
}

#[test]
fn leaf_node_does_not_forward() {
    let tree_peer = make_node_addr(1);
    let from = make_node_addr(0xCC);
    let rv = MockView {
        leaf: true,
        ..MockView::new(vec![(tree_peer, true, true)])
    };
    let mut lookup = empty_lookups();
    let effects = take(&mut lookup, &make_request(3), &from, &rv, 0);
    assert!(effects.is_empty(), "nothing is sent or said: {effects:?}");
    // Counted as one to pass on, as one that no peer can take is, but not as
    // that one is.
    assert_eq!(rv.counted(LookupCount::RequestForwarded), 1);
    assert_eq!(rv.counted(LookupCount::RequestNoPeer), 0);
    assert!(
        lookup.recent().requests[&1].forwarded_to.is_empty(),
        "nobody was asked, so nobody may answer"
    );
}

#[test]
fn forward_excludes_non_full_peers() {
    let full_tree = make_node_addr(1);
    let lite_tree = make_node_addr(2);
    let rv = MockView {
        not_full: vec![lite_tree],
        ..MockView::new(vec![(full_tree, true, true), (lite_tree, true, true)])
    };
    let (peers, used_fallback) =
        forward(&make_request(3), &rv).expect("expected Forward to the Full tree peer only");
    assert!(!used_fallback);
    assert_eq!(peers, vec![full_tree]);
}

#[test]
fn forward_excludes_peers_below_min_mtu() {
    let ok_tree = make_node_addr(1);
    let small_tree = make_node_addr(2);
    let rv = MockView {
        links: vec![(ok_tree, 1280), (small_tree, 1279)],
        ..MockView::new(vec![(ok_tree, true, true), (small_tree, true, true)])
    };
    let request = |min_mtu| LookupRequest {
        min_mtu,
        ..make_request(3)
    };
    let (peers, used_fallback) = forward(&request(1280), &rv)
        .expect("expected Forward to the MTU-satisfying tree peer only");
    assert!(!used_fallback);
    assert_eq!(
        peers,
        vec![ok_tree],
        "defect: passed on over a link below the request's min_mtu"
    );
    let (peers, _) = forward(&request(0), &rv).expect("a request that asks for no size");
    assert_eq!(peers, vec![ok_tree, small_tree]);
}

#[test]
fn initiate_excludes_peers_that_are_not_full_or_below_min_mtu() {
    let good = make_node_addr(1);
    let lite = make_node_addr(2);
    let small = make_node_addr(3);
    let rv = MockView {
        not_full: vec![lite],
        links: vec![(good, 1280), (small, 1279)],
        ..MockView::new(vec![
            (good, true, true),
            (lite, true, true),
            (small, true, true),
        ])
    };
    assert_eq!(
        initiate_over(&rv, 1280),
        vec![good],
        "defect: asked a peer that is not Full or over a link below min_mtu"
    );
    assert_eq!(initiate(&rv), vec![good, small], "any link will do for 0");
}

#[test]
fn classify_response_transit_on_fresh_forwarded_request() {
    let from_peer = make_node_addr(0x11);
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xF1);
    lookup
        .recent_mut()
        .requests
        .insert(42, transited(from_peer, target));

    // With no lookup of ours outstanding for the target, transit is decided by
    // the dedup record — pass a target no pending lookup mentions.
    match respond(&mut lookup, 42, &target, &responder(), DIGEST) {
        LookupNote::Relayed { next_hop: peer, .. } => assert_eq!(peer, from_peer),
        _ => panic!("expected Transit"),
    }
    // The relayed response is remembered after the first transit.
    assert_eq!(lookup.recent().requests.get(&42).unwrap().relayed, [DIGEST]);
}

#[test]
fn classify_response_already_forwarded_on_second_call() {
    let from_peer = make_node_addr(0x22);
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xF2);
    lookup
        .recent_mut()
        .requests
        .insert(7, transited(from_peer, target));

    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), DIGEST),
        LookupNote::Relayed { .. }
    ));
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), DIGEST),
        LookupNote::AlreadyRelayed(_)
    ));
}

#[test]
fn classify_response_originator_wins_over_a_transit_dedup_record() {
    // Regression. A copy of a request we originated can be flooded back to us
    // and filed in the dedup cache as ordinary transit, keyed on our own
    // request_id. Consulting the dedup record first then classified the answer
    // as Transit and relayed it to the peer that looped the request, so the
    // pending lookup was never satisfied and discovery failed with "no reply"
    // while the responses were in fact arriving. Originator-ness wins.
    let target = make_node_addr(0x61);
    let looping_peer = make_node_addr(0x62);
    let mut lookup = empty_lookups();
    lookup
        .recent_mut()
        .requests
        .insert(4242, transited(looping_peer, target));
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(4242);
    lookup.in_flight_mut().insert(target, pending);

    assert!(matches!(
        respond(&mut lookup, 4242, &target, &responder(), DIGEST),
        LookupNote::KeyUnknown(_)
    ));
    // And nothing was reverse-path forwarded on our behalf.
    assert!(
        lookup
            .recent()
            .requests
            .get(&4242)
            .unwrap()
            .relayed
            .is_empty()
    );
}

#[test]
fn classify_response_originator_when_a_pending_lookup_issued_the_id() {
    // No dedup record, so this is not a response we transit. It counts as ours
    // only because the target has a lookup outstanding and that lookup issued
    // the very request_id the response carries.
    let target = make_node_addr(0x51);
    let mut lookup = empty_lookups();
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(999);
    lookup.in_flight_mut().insert(target, pending);

    assert!(matches!(
        respond(&mut lookup, 999, &target, &responder(), DIGEST),
        LookupNote::KeyUnknown(_)
    ));
}

#[test]
fn classify_response_unsolicited_when_nothing_correlates_the_id() {
    // The three ways a response can fail to correlate, each of which must be
    // dropped before the identity resolve and the signature verify rather than
    // being treated as an answer to something we asked for.
    let target = make_node_addr(0x52);
    let other = make_node_addr(0x53);
    let mut lookup = empty_lookups();

    // 1. Nothing outstanding at all.
    assert!(matches!(
        respond(&mut lookup, 999, &target, &responder(), DIGEST),
        LookupNote::Unsolicited(..)
    ));

    // 2. A lookup is outstanding for the target, but it never issued this id:
    //    a harvested response cannot be replayed against a live lookup.
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(1);
    lookup.in_flight_mut().insert(target, pending);
    assert!(matches!(
        respond(&mut lookup, 999, &target, &responder(), DIGEST),
        LookupNote::Unsolicited(..)
    ));

    // 3. The id was issued, but for a different target: the id is bound to the
    //    exchange it was drawn for and cannot be redirected onto another name.
    assert!(matches!(
        respond(&mut lookup, 1, &other, &responder(), DIGEST),
        LookupNote::Unsolicited(..)
    ));

    // The matching pair still classifies as ours, so the checks above are
    // discriminating rather than rejecting everything.
    assert!(matches!(
        respond(&mut lookup, 1, &target, &responder(), DIGEST),
        LookupNote::KeyUnknown(_)
    ));
}

#[test]
fn on_response_accepted_clears_state_and_emits_effects() {
    let who = Identity::generate();
    let target = *who.node_addr();
    // Backoff enabled, so the seeded failure below is recorded.
    let mut lookup = suppressing_lookups();

    // Seed a backoff entry and a pending lookup for the target.
    lookup
        .backoff_mut()
        .record_failure(&target, TestInstant(1000));
    assert!(!lookup.backoff().is_empty(), "precondition: backoff seeded");
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(7);
    lookup.in_flight_mut().insert(target, pending);
    assert!(lookup.in_flight().contains_key(&target));

    let path_mtu = 1400u16;
    let effects = accept(&mut lookup, &who, 7, path_mtu);

    // Success state must be cleared.
    assert!(
        lookup.backoff().is_empty(),
        "backoff entry must clear on success"
    );
    assert!(
        !lookup.in_flight().contains_key(&target),
        "pending lookup must be dropped"
    );

    // The line, then exactly the four things to do, in order.
    let now = TestInstant(1000);
    let [LookupEffect::Note(LookupNote::Found { .. }), rest @ ..] = &effects[..] else {
        panic!("expected the line first: {effects:?}");
    };
    let expected = [
        LookupEffect::CacheCoords {
            target,
            coords: TreeCoordinate::root(target),
            path_mtu: Some(path_mtu),
            now,
        },
        LookupEffect::WritePathMtu {
            target,
            key: PeerKey::from_xonly(&who.pubkey()),
            path_mtu,
            now,
        },
        LookupEffect::ResetWarmup(target),
        LookupEffect::RetryHeld(target),
    ];
    assert_eq!(rest, expected);
}

#[test]
fn sub_floor_warning_carries_the_request_id_the_response_arrived_with() {
    let who = Identity::generate();
    let mut lookup = empty_lookups();

    // Distinct from path_mtu below, so substituting it for the correlator
    // fails rather than coincidentally matching.
    let request_id = 0xDEAD_BEEF_0000_0001u64;
    let path_mtu = 14u16;
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(request_id);
    lookup.in_flight_mut().insert(*who.node_addr(), pending);
    let effects = accept(&mut lookup, &who, request_id, path_mtu);

    let LookupNote::MtuBelowFloor(seen, mtu) = outcome(&effects) else {
        panic!("a sub-floor path MTU is warned of");
    };
    assert_eq!(mtu, path_mtu);
    assert_eq!(
        seen.request_id, request_id,
        "the sub-floor path-MTU warning must carry the correlator of the response \
         it is about, or it cannot name the exchange its sibling warnings do"
    );
}

#[test]
fn poll_pending_no_action_before_first_deadline() {
    let target = make_node_addr(0x30);
    let mut lookup = empty_lookups();
    let t0 = 10_000u64;
    lookup
        .in_flight_mut()
        .insert(target, PendingLookup::new(TestInstant(t0)));

    // Just before the attempt-1 deadline (1s): nothing fires.
    let outcome = tick(&mut lookup, t0 + 999, &[1, 2, 4, 8]);
    assert!(outcome.retries.is_empty(), "no retry before deadline");
    assert!(outcome.timeouts.is_empty(), "no timeout before deadline");

    // Entry unchanged.
    let entry = lookup.in_flight().get(&target).unwrap();
    assert_eq!(entry.attempt, 1);
    assert_eq!(entry.last_sent, TestInstant(t0));
}

#[test]
fn poll_pending_retries_at_first_deadline() {
    let target = make_node_addr(0x31);
    let mut lookup = empty_lookups();
    let t0 = 10_000u64;
    lookup
        .in_flight_mut()
        .insert(target, PendingLookup::new(TestInstant(t0)));

    // At the attempt-1 deadline (t0 + 1000): one retry to attempt 2.
    let outcome = tick(&mut lookup, t0 + 1000, &[1, 2, 4, 8]);
    assert_eq!(outcome.retries, vec![(target, 2)]);
    assert!(outcome.timeouts.is_empty());

    // Entry mutated: attempt bumped, last_sent refreshed.
    let entry = lookup.in_flight().get(&target).unwrap();
    assert_eq!(entry.attempt, 2);
    assert_eq!(entry.last_sent, TestInstant(t0 + 1000));
}

#[test]
fn poll_pending_final_timeout_at_max_attempt() {
    let target = make_node_addr(0x32);
    let mut lookup = empty_lookups();

    // Drive the entry to attempt == max (4) with a known last_sent.
    let tn = 50_000u64;
    let mut entry = PendingLookup::new(TestInstant(tn));
    entry.attempt = 4;
    entry.last_sent = TestInstant(tn);
    lookup.in_flight_mut().insert(target, entry);

    // attempt_timeouts_secs[3] == 8 → deadline at tn + 8000.
    let outcome = tick(&mut lookup, tn + 8000, &[1, 2, 4, 8]);
    assert!(outcome.retries.is_empty(), "max attempt cannot retry");
    assert_eq!(
        outcome.timeouts,
        vec![(target, None)],
        "one timeout, no failure count while backoff is disabled"
    );

    // Entry removed and, with the default disabled backoff, nothing recorded.
    assert!(
        !lookup.in_flight().contains_key(&target),
        "timed-out entry must be removed"
    );
    assert_eq!(lookup.backoff().entry_count(), 0);
}

#[test]
fn poll_pending_final_timeout_at_max_attempt_records_a_failure_with_backoff_enabled() {
    let target = make_node_addr(0x32);
    let mut lookup = suppressing_lookups();

    let tn = 50_000u64;
    let mut entry = PendingLookup::new(TestInstant(tn));
    entry.attempt = 4;
    entry.last_sent = TestInstant(tn);
    lookup.in_flight_mut().insert(target, entry);

    let outcome = tick(&mut lookup, tn + 8000, &[1, 2, 4, 8]);
    assert_eq!(
        outcome.timeouts,
        vec![(target, Some(1))],
        "one timeout, failure #1"
    );
    assert!(!lookup.in_flight().contains_key(&target));
    assert_eq!(lookup.backoff().failure_count(&target), 1);
}

#[test]
fn with_backoff_enabled_an_entry_is_forgotten_once_its_window_and_one_cap_interval_have_passed_on_the_lookup_tick()
 {
    let target = make_node_addr(0x34);
    // 30 s base, 300 s cap.
    let mut lookup = suppressing_lookups();
    let t = 1_000u64;
    assert!(matches!(
        start(&mut lookup, &target, t, false),
        Some(LookupNote::Unclaimed(_))
    ));
    assert_eq!(lookup.backoff().entry_count(), 1, "precondition: recorded");

    let forget_at = t + 30_000 + 300_000;
    tick(&mut lookup, forget_at - 1, &[1, 2, 4, 8]);
    assert_eq!(
        lookup.backoff().entry_count(),
        1,
        "one millisecond before the forget time the entry must be kept"
    );

    tick(&mut lookup, forget_at, &[1, 2, 4, 8]);
    assert_eq!(
        lookup.backoff().entry_count(),
        0,
        "the lookup tick must forget an entry once its window and one cap interval have passed"
    );
}

#[test]
fn a_bloom_miss_under_the_default_disabled_backoff_records_nothing_so_ten_thousand_distinct_misses_leave_the_failure_table_empty()
 {
    let mut lookup = empty_lookups();
    let mut misses = 0u32;
    for i in 0..10_000u32 {
        if matches!(
            start(&mut lookup, &distinct_addr(i), 1_000 + u64::from(i), false),
            Some(LookupNote::Unclaimed(_))
        ) {
            misses += 1;
        }
    }
    // Control: every call took the bloom-miss path, so an empty table below
    // is not a path that never ran.
    assert_eq!(misses, 10_000);
    assert_eq!(
        lookup.backoff().entry_count(),
        0,
        "disabled backoff must record no failure, but the table holds {} entries",
        lookup.backoff().entry_count()
    );
    assert!(lookup.in_flight().is_empty());
}

#[test]
fn with_backoff_enabled_a_failed_target_is_suppressed_inside_its_window_allowed_after_it_and_escalates_on_the_next_failure()
 {
    let target = make_node_addr(0x35);
    let mut lookup = suppressing_lookups();
    let t = 1_000u64;
    assert!(matches!(
        start(&mut lookup, &target, t, false),
        Some(LookupNote::Unclaimed(_))
    ));

    match start(&mut lookup, &target, t + 29_999, true) {
        Some(LookupNote::HeldBack(_, failures)) => assert_eq!(failures, 1),
        _ => panic!("expected Suppressed inside the 30 s window"),
    }

    // The lookup tick at the window's end must keep the count.
    tick(&mut lookup, t + 30_000, &[1, 2, 4, 8]);
    assert_eq!(lookup.backoff().failure_count(&target), 1);

    assert!(matches!(
        start(&mut lookup, &target, t + 30_000, false),
        Some(LookupNote::Unclaimed(_))
    ));
    assert_eq!(lookup.backoff().failure_count(&target), 2, "escalates");
    assert!(
        lookup
            .backoff()
            .is_suppressed(&target, TestInstant(t + 30_000 + 59_999))
    );
    assert!(
        !lookup
            .backoff()
            .is_suppressed(&target, TestInstant(t + 30_000 + 60_000)),
        "the second window is 60 s"
    );
}

// --- what becomes of a request ---

#[test]
fn classify_request_forwards_fresh_and_records_it() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    let request = make_request_id(1, target, 3);

    let effects = take(&mut lookup, &request, &from, &view, 1000);
    assert!(matches!(outcome(&effects), LookupNote::PassedOn { .. }));
    // Recorded for reverse-path forwarding.
    assert!(lookup.recent().requests.contains_key(&1));
    assert_eq!(lookup.recent().requests.get(&1).unwrap().from_peer, from);
}

#[test]
fn classify_request_duplicate_on_second_call() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    let request = make_request_id(1, target, 3);

    assert!(matches!(
        outcome(&take(&mut lookup, &request, &from, &view, 1000)),
        LookupNote::PassedOn { .. }
    ));
    assert!(matches!(
        outcome(&take(&mut lookup, &request, &from, &view, 1000)),
        LookupNote::Repeated(_)
    ));
}

#[test]
fn classify_request_drops_our_own_request_looped_back_to_us() {
    // Regression, request side of the same defect. Our flood reaches a peer
    // that circulates it back; the only identity test is whether the target
    // is us, which a lookup we originated never satisfies. Recording it would
    // file our own request_id as a transit entry and forward the copy again,
    // so it is dropped as the duplicate it is. The answer is accepted by the
    // originator-first check either way; keeping the id out of the transit
    // record also leaves a response after completion with nothing to relay.
    let mut lookup = empty_lookups();
    let looping_peer = make_node_addr(0x01);
    let view = near();
    let who = Identity::generate();
    let target = *who.node_addr();
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(77);
    lookup.in_flight_mut().insert(target, pending);

    // Built here rather than through `make_request_id`, whose origin is a
    // third party: the defect is our *own* request returning, so the request
    // under test has to carry our address as its origin. The guard keys on
    // the id and ignores the origin, so this asserts the same behaviour the
    // helper would; it asserts it on the shape the defect actually has.
    let request = LookupRequest::new(77, target, view.addr, 3, 0);
    let classification = take(&mut lookup, &request, &looping_peer, &view, 1000);
    assert!(matches!(
        outcome(&classification),
        LookupNote::OwnReturned(_)
    ));
    assert!(evicted(&classification).is_none());
    // Crucially, our own id must not enter the transit dedup cache.
    assert!(!lookup.recent().requests.contains_key(&77));
    assert!(lookup.recent().by_peer.is_empty());
    // A response for it is then ours to accept.
    assert!(matches!(
        respond(&mut lookup, 77, &target, &responder(), DIGEST),
        LookupNote::KeyUnknown(_)
    ));
    // Once the lookup completes, a later response for the same id finds no
    // pending lookup and no transit record, so nothing relays it anywhere.
    accept(&mut lookup, &who, 77, 1280);
    assert!(matches!(
        respond(&mut lookup, 77, &target, &responder(), DIGEST),
        LookupNote::Unsolicited(..)
    ));
}

#[test]
fn classify_request_records_our_own_id_as_transit_once_its_lookup_has_timed_out() {
    // The own-request guard reaches only as far as the pending lookup. Once
    // the ladder times out and the entry is dropped, a late copy of our own
    // request is indistinguishable from transit: it is recorded and forwarded,
    // and a later copy of it is a duplicate.
    let mut lookup = empty_lookups();
    let looping_peer = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    let t0 = 1000u64;
    let mut pending = PendingLookup::new(TestInstant(t0));
    pending.record(77);
    lookup.in_flight_mut().insert(target, pending);

    // A one-rung ladder of 1s: the entry times out at t0 + 1000.
    let now = t0 + 1000;
    let due = tick(&mut lookup, now, &[1]);
    assert_eq!(due.timeouts.len(), 1, "the lookup must time out");

    let request = make_request_id(77, target, 3);
    let first = take(&mut lookup, &request, &looping_peer, &view, now);
    assert!(matches!(outcome(&first), LookupNote::PassedOn { .. }));
    assert!(lookup.recent().requests.contains_key(&77));

    let second = take(&mut lookup, &request, &looping_peer, &view, now);
    assert!(matches!(outcome(&second), LookupNote::Repeated(_)));
}

#[test]
fn classify_request_records_an_own_id_older_than_the_recorded_window_as_transit() {
    // A pending lookup keeps only the last MAX_RECORDED_IDS (eight) ids its
    // ladder issued. A returning copy of an earlier attempt is outside the
    // guard's reach and goes through as transit; a recent one is still caught.
    let mut lookup = empty_lookups();
    let looping_peer = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    let mut pending = PendingLookup::new(TestInstant(1000));
    for id in 1..=9 {
        pending.record(id);
    }
    lookup.in_flight_mut().insert(target, pending);

    let oldest = take(
        &mut lookup,
        &make_request_id(1, target, 3),
        &looping_peer,
        &view,
        1000,
    );
    assert!(matches!(outcome(&oldest), LookupNote::PassedOn { .. }));
    assert!(lookup.recent().requests.contains_key(&1));

    let newest = take(
        &mut lookup,
        &make_request_id(9, target, 3),
        &looping_peer,
        &view,
        1000,
    );
    assert!(matches!(outcome(&newest), LookupNote::OwnReturned(_)));
    assert!(!lookup.recent().requests.contains_key(&9));
}

#[test]
fn an_own_id_that_is_also_in_the_dedup_cache_is_dropped_as_a_repeat() {
    let mut lookup = empty_lookups();
    let (from, target, view) = (make_node_addr(0x01), make_node_addr(0xAA), near());
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(77);
    lookup.in_flight_mut().insert(target, pending);
    let seen = Seen {
        request_id: 77,
        from,
        target,
    };
    lookup.recent_mut().record(seen, TestInstant(1000));

    let request = make_request_id(77, target, 3);
    let effects = take(&mut lookup, &request, &from, &view, 1000);
    assert_eq!(notes(&effects), [LookupNote::Repeated(seen)]);
}

#[test]
fn classify_request_still_transits_a_foreign_id_for_a_target_we_are_looking_up() {
    // The guard keys on the id, not the target: another node's lookup for the
    // same target must still be transited normally while ours is outstanding.
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    let mut pending = PendingLookup::new(TestInstant(1000));
    pending.record(77);
    lookup.in_flight_mut().insert(target, pending);

    let request = make_request_id(88, target, 3);
    let effects = take(&mut lookup, &request, &from, &view, 1000);
    assert!(matches!(outcome(&effects), LookupNote::PassedOn { .. }));
    assert_eq!(lookup.recent().requests.get(&88).unwrap().from_peer, from);
}

#[test]
fn classify_request_evicts_rather_than_refusing_a_full_dedup_cache() {
    // Regression. The cache-full path used to drop the arriving request, so
    // one peer emitting fresh request_ids could stop this node forwarding
    // anyone's lookups and answering lookups for itself. A full cache now
    // evicts instead, charged to the peer holding the most entries and not to
    // the one that comes under its share. With one peer the share is the whole
    // cache, so the peer that fills it here is not over its own.
    let mut lookup = empty_lookups();
    let (hoarder, newcomer) = (make_node_addr(0x01), make_node_addr(0x02));
    let view = near();
    let target = make_node_addr(0xAA);
    // Fill the cache to its bound with distinct request_ids, through
    // `record` so the per-peer index stays level with the cache. A
    // direct `requests.insert` would leave the index short and turn
    // the eviction policy into a no-op, so the test would pass without
    // exercising it.
    let max_recent = MAX_RECENT_LOOKUP_REQUESTS;
    for id in 100..(100 + max_recent as u64) {
        let seen = Seen {
            request_id: id,
            from: hoarder,
            target: make_node_addr(0xF0),
        };
        lookup.recent_mut().record(seen, TestInstant(1000));
    }
    assert_eq!(lookup.recent().requests.len(), max_recent);

    let request = make_request_id(1, target, 3);
    let classification = take(&mut lookup, &request, &newcomer, &view, 1000);
    assert!(
        matches!(outcome(&classification), LookupNote::PassedOn { .. }),
        "a full cache must not stop the node forwarding"
    );
    let evicted =
        evicted(&classification).expect("admitting into a full cache must evict something");
    assert_eq!(evicted.request_id, 100, "the oldest entry is what pays");
    assert_eq!(
        evicted.peer, hoarder,
        "and the peer that filled the cache is what pays"
    );
    let line = notes(&classification).remove(0);
    assert_eq!(
        line,
        LookupNote::Evicted(evicted, newcomer),
        "defect: the line names the peer that is let in"
    );
    // The arriving request is admitted, the evicted one is gone, and the
    // cache has not grown past its bound.
    assert!(lookup.recent().requests.contains_key(&1));
    assert!(!lookup.recent().requests.contains_key(&100));
    assert_eq!(lookup.recent().requests.len(), max_recent);
}

#[test]
fn classify_request_respond_as_target() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let my_addr = make_node_addr(0xAA);
    let view = MockView {
        addr: my_addr,
        ..near()
    };
    // target == my_addr
    let request = make_request_id(1, my_addr, 3);

    assert!(matches!(
        outcome(&take(&mut lookup, &request, &from, &view, 1000)),
        LookupNote::Answering { .. }
    ));
    // Recorded before the target decision.
    assert!(lookup.recent().requests.contains_key(&1));
}

#[test]
fn classify_request_ttl_exhausted_for_non_target() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    // ttl 0 → not forwardable, and not the target.
    let request = make_request_id(1, target, 0);

    assert!(matches!(
        outcome(&take(&mut lookup, &request, &from, &view, 1000)),
        LookupNote::OutOfHops(_)
    ));
}

#[test]
fn plan_transit_forward_rate_limited() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let target = make_node_addr(0xAA);
    // Pre-seed the forward limiter so should_forward(from, target) returns
    // false on the next call within the (default 2s) min interval.
    assert!(
        lookup
            .forward_limiter_mut()
            .should_forward(&from, &target, TestInstant(1000))
    );

    let request = make_request_id(1, target, 3);
    let effects = take(&mut lookup, &request, &from, &near(), 1000);
    assert!(matches!(outcome(&effects), LookupNote::TooSoon(_)));
    assert!(sent_to(&effects).is_empty());
    assert!(
        lookup.recent().requests[&1].forwarded_to.is_empty(),
        "a rate-limited request records no peer it was sent to"
    );
}

#[test]
fn classify_request_purges_expired_entries() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let view = near();
    let target = make_node_addr(0xAA);
    // An expiry that is not that of `PARAMS`, so that the test holds the
    // setting to be the one that is used.
    let params = LookupParams {
        recent_expiry_ms: 5000,
        ..PARAMS
    };
    // At 10_000 the first is 9000 old, which is over the expiry, and the
    // second 5000, which is not.
    for (request_id, at) in [(55, 1000), (56, 5000)] {
        let seen = Seen {
            request_id,
            from,
            target,
        };
        lookup.recent_mut().record(seen, TestInstant(at));
    }
    let request = make_request_id(1, target, 3);
    let payload = &request.encode()[1..];
    let now = TestInstant(10_000);
    let effects = lookup.request(&from, payload, &params, &view, &view.tally, now);
    assert!(matches!(outcome(&effects), LookupNote::PassedOn { .. }));
    // The expired entry (55) must have been purged, and only that.
    assert!(!lookup.recent().requests.contains_key(&55));
    assert!(lookup.recent().requests.contains_key(&56));
    // The fresh request is recorded.
    assert!(lookup.recent().requests.contains_key(&1));
}

#[test]
fn poll_pending_full_ladder_end_to_end() {
    let target = make_node_addr(0x33);
    let mut lookup = empty_lookups();
    let t0 = 0u64;
    lookup
        .in_flight_mut()
        .insert(target, PendingLookup::new(TestInstant(t0)));
    let ladder = [1u64, 2, 4, 8];

    // attempt 1 → 2 at deadline 1s
    let o = tick(&mut lookup, t0 + 1000, &ladder);
    assert_eq!(o.retries, vec![(target, 2)]);
    // attempt 2 → 3 at deadline 2s after last send
    let o = tick(&mut lookup, t0 + 1000 + 2000, &ladder);
    assert_eq!(o.retries, vec![(target, 3)]);
    // attempt 3 → 4 at deadline 4s after last send
    let o = tick(&mut lookup, t0 + 1000 + 2000 + 4000, &ladder);
    assert_eq!(o.retries, vec![(target, 4)]);
    // attempt 4 is max → final timeout at deadline 8s after last send
    let last = t0 + 1000 + 2000 + 4000;
    let o = tick(&mut lookup, last + 8000, &ladder);
    assert!(o.retries.is_empty());
    assert_eq!(o.timeouts, vec![(target, None)]);
    assert!(!lookup.in_flight().contains_key(&target));
    assert_eq!(lookup.backoff().entry_count(), 0);
}

// --- What starts a lookup, and one with nobody to ask ---

#[test]
fn initiate_gate_deduplicated_when_pending() {
    let dest = make_node_addr(0x40);
    let mut lookup = empty_lookups();
    lookup
        .in_flight_mut()
        .insert(dest, PendingLookup::new(TestInstant(500)));

    // reachable=true would otherwise Proceed, but the pending entry wins.
    assert!(matches!(
        start(&mut lookup, &dest, 1000, true),
        Some(LookupNote::Pending(_))
    ));
}

#[test]
fn initiate_gate_suppressed_by_backoff() {
    let dest = make_node_addr(0x41);
    let mut lookup = suppressing_lookups();
    // One failure arms suppression under with_params(30, 300).
    lookup
        .backoff_mut()
        .record_failure(&dest, TestInstant(1000));
    assert!(
        lookup.backoff().is_suppressed(&dest, TestInstant(1000)),
        "precondition: suppressed"
    );

    match start(&mut lookup, &dest, 1000, true) {
        Some(LookupNote::HeldBack(_, failures)) => assert_eq!(failures, 1),
        _ => panic!("expected Suppressed"),
    }
    // No pending entry was inserted on the suppress path.
    assert!(!lookup.in_flight().contains_key(&dest));
}

#[test]
fn initiate_gate_bloom_miss_records_failure() {
    let dest = make_node_addr(0x42);

    // Default (disabled) backoff: nothing recorded.
    let mut lookup = empty_lookups();
    assert!(matches!(
        start(&mut lookup, &dest, 1000, false),
        Some(LookupNote::Unclaimed(_))
    ));
    assert_eq!(lookup.backoff().entry_count(), 0);
    assert!(!lookup.in_flight().contains_key(&dest));

    // Enabled backoff: a failure was recorded, and no pending entry created.
    let mut lookup = suppressing_lookups();
    assert!(matches!(
        start(&mut lookup, &dest, 1000, false),
        Some(LookupNote::Unclaimed(_))
    ));
    assert_eq!(lookup.backoff().failure_count(&dest), 1);
    assert!(!lookup.in_flight().contains_key(&dest));
}

#[test]
fn initiate_gate_proceed_inserts_pending() {
    let dest = make_node_addr(0x43);
    let mut lookup = empty_lookups();
    let now_ms = 7_777u64;

    assert!(start(&mut lookup, &dest, now_ms, true).is_none());
    // The pending entry now exists, stamped with now_ms.
    let entry = lookup
        .in_flight()
        .get(&dest)
        .expect("Proceed must insert a pending lookup");
    assert_eq!(entry.last_sent, TestInstant(now_ms));
    assert_eq!(entry.attempt, 1);
}

#[test]
fn initiate_failed_drops_pending_and_records_failure() {
    let dest = make_node_addr(0x44);
    // A peer outside the tree claims the target, so the gate lets it pass.
    let rv = MockView::new(vec![(make_node_addr(0x02), false, true)]);

    // Default (disabled) backoff: the entry is dropped and nothing recorded.
    let mut lookup = empty_lookups();
    let started = lookup.start::<TestEntropy>(&dest, &PARAMS, &rv, &rv.tally, TestInstant(1000));
    assert!(
        matches!(started, Ok((_, 0, _))),
        "precondition: nobody asked"
    );
    assert!(
        !lookup.in_flight().contains_key(&dest),
        "pending entry must be dropped"
    );
    assert_eq!(lookup.backoff().entry_count(), 0);

    // Enabled backoff: the failure is recorded.
    let mut lookup = suppressing_lookups();
    let started = lookup.start::<TestEntropy>(&dest, &PARAMS, &rv, &rv.tally, TestInstant(1000));
    assert!(
        matches!(started, Ok((_, 0, _))),
        "precondition: nobody asked"
    );
    assert!(!lookup.in_flight().contains_key(&dest));
    assert_eq!(lookup.backoff().failure_count(&dest), 1);
}

// --- Reverse-path relay: who may answer a request, and how often ---

/// A proof digest distinct per `n`.
fn digest(n: u8) -> [u8; 8] {
    [n; 8]
}

/// Take request `request_id` for `target` from `upstream`, which passes it on
/// to `downstream`. The upstream peer's filter also reaches the target, so the
/// record shows the forward leaving it out rather than the view never offering
/// it.
fn forwarded(
    lookup: &mut Lookups<TestInstant>,
    request_id: u64,
    target: NodeAddr,
    upstream: NodeAddr,
    downstream: &[NodeAddr],
) {
    let request = make_request_id(request_id, target, 5);
    let mut peers: Vec<(NodeAddr, bool, bool)> =
        downstream.iter().map(|peer| (*peer, true, true)).collect();
    peers.push((upstream, true, true));
    let effects = take(lookup, &request, &upstream, &MockView::new(peers), 1000);
    assert!(
        matches!(outcome(&effects), LookupNote::PassedOn { .. }),
        "precondition: the request is forwarded"
    );
    assert_eq!(sent_to(&effects), downstream, "precondition: sent on");
}

#[test]
fn a_response_from_the_requests_upstream_peer_is_ineligible() {
    let mut lookup = empty_lookups();
    let upstream = make_node_addr(0x01);
    let target = make_node_addr(0xAA);
    forwarded(&mut lookup, 7, target, upstream, &[responder()]);

    assert!(matches!(
        respond(&mut lookup, 7, &target, &upstream, digest(1)),
        LookupNote::NotAnAnswer(_, Ineligibility::NotSentTo)
    ));
    assert!(
        lookup.recent().requests[&7].relayed.is_empty(),
        "an ineligible response must not take a place in the relay memory"
    );
}

#[test]
fn a_response_for_another_target_is_ineligible() {
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    let other = make_node_addr(0xAB);
    forwarded(&mut lookup, 7, target, make_node_addr(0x01), &[responder()]);

    assert!(matches!(
        respond(&mut lookup, 7, &other, &responder(), digest(1)),
        LookupNote::NotAnAnswer(_, Ineligibility::OtherTarget)
    ));
    // From a peer the request was not sent to either, the target is the
    // reason that is given.
    assert!(matches!(
        respond(&mut lookup, 7, &other, &make_node_addr(0x0F), digest(1)),
        LookupNote::NotAnAnswer(_, Ineligibility::OtherTarget)
    ));
    // The same peer naming the request's own target is relayed, so the
    // refusal above is the target check and not a refusal of the peer.
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(1)),
        LookupNote::Relayed { .. }
    ));
}

#[test]
fn a_response_from_a_peer_the_request_was_not_forwarded_to_is_ineligible() {
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    let stranger = make_node_addr(0x0F);
    forwarded(&mut lookup, 7, target, make_node_addr(0x01), &[responder()]);

    assert!(matches!(
        respond(&mut lookup, 7, &target, &stranger, digest(1)),
        LookupNote::NotAnAnswer(_, Ineligibility::NotSentTo)
    ));
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(2)),
        LookupNote::Relayed { .. }
    ));
}

#[test]
fn a_response_to_a_request_this_node_did_not_forward_is_ineligible() {
    let mut lookup = empty_lookups();
    let upstream = make_node_addr(0x01);
    let target = make_node_addr(0xAA);
    let request = make_request_id(7, target, 5);
    let rv = MockView::new(vec![(responder(), true, false)]);
    let effects = take(&mut lookup, &request, &upstream, &rv, 1000);
    assert!(
        matches!(outcome(&effects), LookupNote::NobodyToPassTo(_)),
        "precondition: no peer reaches the target"
    );

    assert!(lookup.recent().requests[&7].forwarded_to.is_empty());
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(1)),
        LookupNote::NotAnAnswer(_, Ineligibility::NotSentTo)
    ));
}

#[test]
fn a_response_from_each_peer_the_request_was_forwarded_to_is_eligible() {
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    let upstream = make_node_addr(0x01);
    let downstream = [
        make_node_addr(0x02),
        make_node_addr(0x03),
        make_node_addr(0x04),
    ];
    forwarded(&mut lookup, 7, target, upstream, &downstream);

    for (n, peer) in downstream.iter().enumerate() {
        match respond(&mut lookup, 7, &target, peer, digest(n as u8)) {
            LookupNote::Relayed { next_hop, .. } => assert_eq!(next_hop, upstream),
            _ => panic!("a response from a peer the request went to must be relayed"),
        }
    }
}

#[test]
fn an_identical_response_is_relayed_once() {
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    forwarded(&mut lookup, 7, target, make_node_addr(0x01), &[responder()]);

    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(1)),
        LookupNote::Relayed { .. }
    ));
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(1)),
        LookupNote::AlreadyRelayed(_)
    ));
}

#[test]
fn a_reverse_path_cycle_stops_after_one_circuit() {
    // Three transits whose reverse paths form a ring: A has the request from
    // C and sent it to B, B from A and sent it to C, C from B and sent it to
    // A. Each hop is eligible, so only the relay memory ends the circuit.
    let target = make_node_addr(0xAA);
    let addrs = [
        make_node_addr(0x0A),
        make_node_addr(0x0B),
        make_node_addr(0x0C),
    ];
    let mut nodes: Vec<Lookups<TestInstant>> = (0..3).map(|_| empty_lookups()).collect();
    for (i, node) in nodes.iter_mut().enumerate() {
        let upstream = addrs[(i + 2) % 3];
        let downstream = addrs[(i + 1) % 3];
        forwarded(node, 7, target, upstream, &[downstream]);
    }

    // B answers A, and the response follows the reverse path from there.
    let (mut at, mut sender) = (0usize, addrs[1]);
    let mut relays = 0;
    for _ in 0..30 {
        match respond(&mut nodes[at], 7, &target, &sender, digest(1)) {
            LookupNote::Relayed { next_hop, .. } => {
                relays += 1;
                sender = addrs[at];
                at = addrs
                    .iter()
                    .position(|addr| *addr == next_hop)
                    .expect("the reverse path stays on the ring");
            }
            LookupNote::AlreadyRelayed(_) => break,
            _ => panic!("every hop on the ring is eligible"),
        }
    }
    assert_eq!(
        relays, 3,
        "the response must go round the ring once and then stop"
    );
}

#[test]
fn the_duplicate_memory_holds_at_most_eight_digests() {
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    forwarded(&mut lookup, 7, target, make_node_addr(0x01), &[responder()]);

    for n in 0..20u8 {
        respond(&mut lookup, 7, &target, &responder(), digest(n));
        assert!(lookup.recent().requests[&7].relayed.len() <= MAX_RELAYED_DIGESTS);
    }
    assert_eq!(MAX_RELAYED_DIGESTS, 8);
    let relayed: Vec<[u8; 8]> = lookup.recent().requests[&7]
        .relayed
        .iter()
        .copied()
        .collect();
    assert_eq!(
        relayed,
        (12..20u8).map(digest).collect::<Vec<_>>(),
        "the memory keeps the newest eight, oldest dropped first"
    );
    // The oldest has gone, so a late copy of it is relayed once more.
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(0)),
        LookupNote::Relayed { .. }
    ));
}

#[test]
fn a_ninth_distinct_response_is_still_relayed() {
    // A duplicate filter, not a ceiling: a forger that answers first any
    // number of times must not stop the genuine answer.
    let mut lookup = empty_lookups();
    let target = make_node_addr(0xAA);
    forwarded(&mut lookup, 7, target, make_node_addr(0x01), &[responder()]);

    for n in 0..MAX_RELAYED_DIGESTS as u8 {
        assert!(matches!(
            respond(&mut lookup, 7, &target, &responder(), digest(n)),
            LookupNote::Relayed { .. }
        ));
    }
    assert!(matches!(
        respond(&mut lookup, 7, &target, &responder(), digest(0xFF)),
        LookupNote::Relayed { .. }
    ));
}

// --- Transit forward limiter: who shares a slot, and what fills it ---

/// Take one transit request, with one tree peer that reaches every target, and
/// return what became of it.
fn transit_request(
    lookup: &mut Lookups<TestInstant>,
    request_id: u64,
    target: NodeAddr,
    from: &NodeAddr,
    now_ms: u64,
) -> LookupNote {
    let request = make_request_id(request_id, target, 5);
    outcome(&take(lookup, &request, from, &near(), now_ms))
}

#[test]
fn one_peer_refreshing_a_target_does_not_suppress_another_peers_request_for_it() {
    let mut lookup = empty_lookups();
    let attacker = make_node_addr(0x01);
    let honest = make_node_addr(0x02);
    let target = make_node_addr(0xAA);

    assert!(matches!(
        transit_request(&mut lookup, 1, target, &attacker, 1_000),
        LookupNote::PassedOn { .. }
    ));
    assert!(
        matches!(
            transit_request(&mut lookup, 2, target, &honest, 1_500),
            LookupNote::PassedOn { .. }
        ),
        "another link peer's request for the same target was suppressed by the first \
         peer's entry"
    );
}

#[test]
fn a_peer_repeating_a_target_within_the_interval_is_still_suppressed() {
    let mut lookup = empty_lookups();
    let peer = make_node_addr(0x01);
    let target = make_node_addr(0xAA);

    assert!(matches!(
        transit_request(&mut lookup, 1, target, &peer, 1_000),
        LookupNote::PassedOn { .. }
    ));
    assert!(matches!(
        transit_request(&mut lookup, 2, target, &peer, 1_500),
        LookupNote::TooSoon(_)
    ));
}

#[test]
fn a_target_no_peer_reaches_takes_no_limiter_entry() {
    let mut lookup = empty_lookups();
    let from = make_node_addr(0x01);
    let unreachable = make_node_addr(0xAB);
    let request = make_request_id(1, unreachable, 5);
    // A peer exists, but no peer's filter reaches the target.
    let rv = MockView::new(vec![(make_node_addr(0x05), true, false)]);

    assert!(
        matches!(
            outcome(&take(&mut lookup, &request, &from, &rv, 1_000)),
            LookupNote::NobodyToPassTo(_)
        ),
        "precondition: no peer can carry the request"
    );
    assert_eq!(
        lookup.forward_limiter().len(),
        0,
        "a request no peer can carry took a forward limiter entry"
    );

    // The same peer and target once a peer reaches it: the limiter records
    // it and suppresses the repeat, so the zero above is the forward leaving
    // the limiter alone and not a limiter that records nothing.
    assert!(matches!(
        transit_request(&mut lookup, 2, unreachable, &from, 1_100),
        LookupNote::PassedOn { .. }
    ));
    assert_eq!(lookup.forward_limiter().len(), 1);
    assert!(matches!(
        transit_request(&mut lookup, 3, unreachable, &from, 1_200),
        LookupNote::TooSoon(_)
    ));
}

#[test]
fn a_full_limiter_still_records_the_newcomer() {
    // MAX_FORWARD_ENTRIES (4096) is the production bound on the limiter.
    let mut lookup = empty_lookups();
    let flooder = make_node_addr(0x01);
    let honest = make_node_addr(0x02);
    let now = 1_000;
    for i in 0..MAX_FORWARD_ENTRIES as u32 {
        transit_request(
            &mut lookup,
            10_000 + u64::from(i),
            distinct_addr(i + 1),
            &flooder,
            now,
        );
    }
    assert_eq!(
        lookup.forward_limiter().len(),
        MAX_FORWARD_ENTRIES,
        "precondition: the flooder's made-up targets fill the limiter"
    );

    let target = make_node_addr(0xAA);
    assert!(matches!(
        transit_request(&mut lookup, 1, target, &honest, now),
        LookupNote::PassedOn { .. }
    ));
    assert!(
        matches!(
            transit_request(&mut lookup, 2, target, &honest, now + 100),
            LookupNote::TooSoon(_)
        ),
        "with the limiter full, a repeat for the same target inside the interval was \
         forwarded: the newcomer was admitted without being recorded"
    );
}

#[test]
fn poll_pending_retries_rather_than_times_out_under_a_ladder_of_256_entries() {
    // `len() as u8` once made a 256-entry ladder count as zero attempts, so
    // the first deadline was the final timeout.
    let target = make_node_addr(0x33);
    let mut lookup = empty_lookups();
    let t0 = 10_000u64;
    lookup
        .in_flight_mut()
        .insert(target, PendingLookup::new(TestInstant(t0)));

    let ladder = [1u64; 256];
    let outcome = tick(&mut lookup, t0 + 1000, &ladder);
    assert!(
        outcome.timeouts.is_empty(),
        "a 256-entry ladder timed out at attempt 1"
    );
    assert_eq!(outcome.retries, vec![(target, 2)]);
}

#[test]
fn poll_pending_neither_overflows_nor_times_out_on_a_huge_ladder_entry() {
    let target = make_node_addr(0x34);
    let mut lookup = empty_lookups();
    let t0 = 10_000u64;
    lookup
        .in_flight_mut()
        .insert(target, PendingLookup::new(TestInstant(t0)));

    let outcome = tick(&mut lookup, t0 + 3_600_000, &[u64::MAX]);
    assert!(outcome.retries.is_empty());
    assert!(outcome.timeouts.is_empty());
    assert!(lookup.in_flight().contains_key(&target));
}
