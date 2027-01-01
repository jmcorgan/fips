//! What the lookups ask for at each event, given a view of the node made up
//! for the test. No node, no clock and no queue: a test plays the queue's part
//! by handing back the steps it is given.

use super::util::{MockView, PARAMS, notes, sent_to};
use crate::identity::{Identity, NodeAddr, NodePrefix, PeerIdentity, PeerKey};
use crate::proto::coord::TreeCoordinate;
use crate::proto::lookup::*;
use crate::proto::mmp::MIN_ACTIONABLE_PATH_MTU;
use crate::proto::probe::LookupOutcomeKind;
use crate::testutil::{TestEntropy, TestInstant};
use alloc::vec;
use alloc::vec::Vec;
use secp256k1::PublicKey;

fn addr(byte: u8) -> NodeAddr {
    NodeAddr::from_bytes([byte; 16])
}

const TARGET: u8 = 0xEE;

/// Peers at these addresses: each with whether it is in the tree, and whether
/// it may reach the targets of the test.
fn peers(peers: &[(u8, bool, bool)]) -> Vec<(NodeAddr, bool, bool)> {
    let peer = |(byte, tree, reaches): &(u8, bool, bool)| (addr(*byte), *tree, *reaches);
    peers.iter().map(peer).collect()
}

/// The peers of a node at `addr(1)`.
fn around(of: &[(u8, bool, bool)]) -> MockView {
    MockView {
        addr: addr(1),
        coords: TreeCoordinate::from_addrs(vec![addr(1), addr(0)]).unwrap(),
        ..MockView::new(peers(of))
    }
}

/// Lookups that hold a failed target back for a minute, and the time.
fn lookups() -> (Lookups<TestInstant>, TestInstant) {
    let lookups = Lookups::new(
        LookupBackoff::with_params(60, 60),
        LookupForwardRateLimiter::new(),
    );
    (lookups, TestInstant(10_000))
}

fn after(start: TestInstant, secs: u64) -> TestInstant {
    TestInstant(start.0 + secs * 1000)
}

#[test]
fn a_lookup_asks_the_tree_peers_that_may_reach_its_target_with_the_settings_it_is_given() {
    let (mut lookups, now) = lookups();
    let view = around(&[
        (2, true, true),
        (3, false, true),
        (4, true, false),
        (5, true, true),
    ]);
    let params = LookupParams {
        min_mtu: 1280,
        ..PARAMS
    };

    let (kind, asked, effects) = lookups
        .start::<TestEntropy>(&addr(TARGET), &params, &view, &view.tally, now)
        .expect("a lookup that starts");

    assert_eq!((kind, asked), (LookupOutcomeKind::Sent, 2));
    assert_eq!(sent_to(&effects), [addr(2), addr(5)]);
    let LookupEffect::Note(LookupNote::Started {
        request_id,
        asked,
        peers,
        ..
    }) = effects[0]
    else {
        panic!("defect: the start is logged before the sends: {effects:?}");
    };
    assert_eq!((asked, peers), (2, 4), "defect: the line's two counts");
    for effect in &effects[1..] {
        let LookupEffect::Send { bytes, what, .. } = effect else {
            panic!("defect: nothing but sends after the line: {effect:?}");
        };
        assert_eq!(*what, LookupSend::Request);
        let request = LookupRequest::decode(&bytes[1..]).expect("a request");
        assert_eq!(
            (request.request_id, request.target, request.origin),
            (request_id, addr(TARGET), addr(1))
        );
        assert_eq!(request.origin_coords, view.coords);
        assert_eq!((request.ttl, request.min_mtu), (9, 1280));
    }
}

#[test]
fn a_lookup_that_is_refused_says_why_and_changes_nothing_in_flight() {
    let (mut lookups, now) = lookups();
    let near = around(&[(2, true, true)]);
    let far = near.with(peers(&[(2, true, false)]));
    let mut start = |target: u8, view: &MockView| {
        lookups
            .start::<TestEntropy>(&addr(target), &PARAMS, view, &view.tally, now)
            .map(|(_, asked, _)| asked)
    };

    assert_eq!(start(TARGET, &near), Ok(1));
    assert_eq!(
        start(TARGET, &near),
        Err((
            LookupOutcomeKind::Deduplicated,
            LookupNote::Pending(addr(TARGET))
        ))
    );
    assert_eq!(
        start(3, &far),
        Err((LookupOutcomeKind::BloomMiss, LookupNote::Unclaimed(addr(3))))
    );
    assert_eq!(
        start(3, &near),
        Err((
            LookupOutcomeKind::Suppressed,
            LookupNote::HeldBack(addr(3), 1)
        ))
    );
    let pending: Vec<_> = lookups.pending().map(|(target, _)| *target).collect();
    assert_eq!(pending, [addr(TARGET)]);
    assert_eq!(near.counted(LookupCount::LookupInitiated), 1);
}

#[test]
fn a_lookup_with_nobody_to_ask_ends_as_a_failure_at_once() {
    let (mut lookups, now) = lookups();
    let view = around(&[(2, false, true)]);

    let (kind, asked, effects) = lookups
        .start::<TestEntropy>(&addr(TARGET), &PARAMS, &view, &view.tally, now)
        .expect("a claimed target passes the gate");

    assert_eq!((kind, asked), (LookupOutcomeKind::ZeroFanout, 0));
    assert!(
        matches!(
            effects[..],
            [
                LookupEffect::Note(LookupNote::Started { asked: 0, .. }),
                LookupEffect::Note(LookupNote::NobodyAsked(_))
            ]
        ),
        "{effects:?}"
    );
    assert!(!lookups.is_pending(&addr(TARGET)), "defect: left pending");
    assert_eq!(
        view.placed.get(),
        0,
        "defect: a request was made for nobody"
    );
    let again = lookups.start::<TestEntropy>(&addr(TARGET), &PARAMS, &view, &view.tally, now);
    assert_eq!(
        again.map(|(_, asked, _)| asked),
        Err((
            LookupOutcomeKind::Suppressed,
            LookupNote::HeldBack(addr(TARGET), 1)
        ))
    );
}

/// The tick plans no send itself: a retry goes to the peers there are when
/// the queue comes to it, which what was done before it may have changed.
#[test]
fn a_tick_leaves_every_part_for_later_and_a_retry_asks_the_peers_there_are_by_then() {
    let (mut lookups, start) = lookups();
    let view = around(&[(2, true, true)]);
    let [ending, first, second] = [9, 7, 8].map(addr);
    for (target, at) in [(ending, 0), (first, 3), (second, 3)] {
        lookups
            .start::<TestEntropy>(&target, &PARAMS, &view, &view.tally, after(start, at))
            .expect("a lookup that starts");
    }
    // The first tick sends the one that ends its second attempt.
    let due = lookups.tick::<TestEntropy>(&PARAMS, &view, &view.tally, after(start, 3));
    let retry = LookupStep::Retry {
        target: ending,
        attempt: 2,
    };
    let sweep = LookupStep::Sweep {
        now: after(start, 3),
    };
    assert_eq!(due, [retry, sweep].map(LookupEffect::Step), "defect: early");
    lookups.step::<TestEntropy>(retry, &PARAMS, &view, &view.tally, after(start, 3));
    assert_eq!(view.counted(LookupCount::LookupInitiated), 4);

    let now = after(start, 6);
    let due = lookups.tick::<TestEntropy>(&PARAMS, &view, &view.tally, now);
    let retry = |target| LookupStep::Retry { target, attempt: 2 };
    let give_up = LookupStep::GiveUp {
        target: ending,
        failures: Some(1),
    };
    let steps = [
        retry(first),
        retry(second),
        give_up,
        LookupStep::Sweep { now },
    ];
    assert_eq!(due, steps.map(LookupEffect::Step), "defect: the order");
    assert_eq!(
        (
            view.counted(LookupCount::LookupInitiated),
            view.counted(LookupCount::LookupTimedOut)
        ),
        (4, 0),
        "defect: counted before the queue came to it"
    );

    let effects = lookups.step::<TestEntropy>(retry(first), &PARAMS, &view, &view.tally, now);
    assert_eq!(sent_to(&effects), [addr(2)]);
    assert_eq!(
        effects.last(),
        Some(&LookupEffect::Note(LookupNote::Retried(first, 2))),
        "logged as sent after its sends"
    );
    let moved = view.with(peers(&[(2, true, false), (3, true, true)]));
    let effects = lookups.step::<TestEntropy>(retry(second), &PARAMS, &moved, &moved.tally, now);
    assert_eq!(sent_to(&effects), [addr(3)]);
    assert_eq!(
        lookups.step::<TestEntropy>(give_up, &PARAMS, &moved, &moved.tally, now),
        [LookupEffect::Unreachable {
            target: ending,
            failures: Some(1)
        }]
    );
    assert_eq!(view.counted(LookupCount::LookupTimedOut), 1);
}

#[test]
fn a_changed_topology_lets_a_failed_target_be_looked_up_again() {
    let (mut lookups, now) = lookups();
    let far = around(&[(2, true, false)]);
    let near = around(&[(2, true, true)]);
    let start = |lookups: &mut Lookups<TestInstant>, view: &MockView| {
        let started = lookups.start::<TestEntropy>(&addr(TARGET), &PARAMS, view, &view.tally, now);
        started.map(|(_, asked, _)| asked).map_err(|(kind, _)| kind)
    };
    assert_eq!(
        start(&mut lookups, &far),
        Err(LookupOutcomeKind::BloomMiss),
        "precondition"
    );
    assert_eq!(
        start(&mut lookups, &near),
        Err(LookupOutcomeKind::Suppressed),
        "precondition"
    );

    assert_eq!(lookups.topology_changed(), 1);
    assert_eq!(start(&mut lookups, &near), Ok(1));
    assert_eq!(lookups.topology_changed(), 0, "nothing failed since");
}

/// The body of a request for `target`, from a node beyond the peers.
fn request_for(target: NodeAddr, request_id: u64, ttl: u8) -> Vec<u8> {
    let coords = TreeCoordinate::from_addrs(vec![addr(0xCC), addr(0)]).unwrap();
    LookupRequest::new(request_id, target, addr(0xCC), coords, ttl, 0).encode()[1..].to_vec()
}

#[test]
fn a_request_for_this_node_is_answered_to_its_peer_until_that_peers_signing_budget_is_spent() {
    let (mut lookups, now) = lookups();
    lookups.set_sign_budget(1.0, 0.0);
    let view = around(&[(2, true, false)]);

    let effects = lookups.request(
        &addr(2),
        &request_for(addr(1), 5, 3),
        &PARAMS,
        &view,
        &view.tally,
        now,
    );

    let [
        LookupEffect::Note(for_us),
        LookupEffect::Note(answering),
        send,
    ] = &effects[..]
    else {
        panic!("defect: two lines and a send: {effects:?}");
    };
    assert!(matches!(for_us, LookupNote::ForUs { request_id: 5, .. }));
    assert!(matches!(
        answering,
        LookupNote::Answering { path_mtu: 1400, .. }
    ));
    let LookupEffect::Send { to, bytes, what } = send else {
        panic!("defect: no answer: {send:?}");
    };
    assert_eq!((*to, *what), (addr(2), LookupSend::Answer));
    let response = LookupResponse::decode(&bytes[1..]).expect("a response");
    assert_eq!((response.request_id, response.target), (5, addr(1)));
    assert_eq!(
        response.path_mtu, 1400,
        "defect: the link it leaves on counts"
    );
    assert_eq!(response.target_coords, view.coords);
    let proof = LookupResponse::proof_bytes(5, &addr(1), &view.coords);
    let signer = PeerIdentity::from_pubkey(view.who.pubkey());
    assert!(signer.verify(&proof, &response.proof), "defect: the proof");

    let effects = lookups.request(
        &addr(2),
        &request_for(addr(1), 6, 3),
        &PARAMS,
        &view,
        &view.tally,
        now,
    );
    let seen = Seen {
        request_id: 6,
        from: addr(2),
        target: addr(1),
    };
    assert_eq!(
        effects,
        [LookupEffect::Note(LookupNote::BudgetSpent(seen))],
        "defect: a spent budget must not sign"
    );
    assert_eq!(
        (
            view.counted(LookupCount::RequestReceived),
            view.counted(LookupCount::RequestForUs),
            view.counted(LookupCount::Refused(LookupReject::ReqSignRateLimited))
        ),
        (2, 1, 1)
    );
}

/// The hop limit is on passing a request on. One that arrives with its last hop
/// spent has reached the node it is for.
#[test]
fn a_request_for_this_node_with_no_hop_left_is_answered() {
    let (mut lookups, now) = lookups();
    let view = around(&[(2, true, false)]);

    let effects = lookups.request(
        &addr(2),
        &request_for(addr(1), 5, 0),
        &PARAMS,
        &view,
        &view.tally,
        now,
    );

    assert_eq!(sent_to(&effects), [addr(2)], "defect: not answered");
    assert!(matches!(
        notes(&effects)[..],
        [LookupNote::ForUs { .. }, LookupNote::Answering { .. }]
    ));
    assert_eq!(view.counted(LookupCount::RequestForUs), 1);
}

#[test]
fn a_request_is_passed_to_the_tree_peers_that_may_reach_its_target_and_never_back() {
    let (mut lookups, now) = lookups();
    let view = around(&[
        (2, true, true),
        (3, true, true),
        (4, false, true),
        (5, true, true),
    ]);

    let effects = lookups.request(
        &addr(3),
        &request_for(addr(TARGET), 5, 3),
        &PARAMS,
        &view,
        &view.tally,
        now,
    );

    assert_eq!(sent_to(&effects), [addr(2), addr(5)]);
    let recent = &lookups.recent().requests[&5];
    assert_eq!(
        recent.forwarded_to,
        [addr(2), addr(5)],
        "only those may answer"
    );
    let LookupEffect::Send { bytes, what, .. } = &effects[1] else {
        panic!("defect: the line, then the sends: {effects:?}");
    };
    assert_eq!(*what, LookupSend::Forward);
    let passed = LookupRequest::decode(&bytes[1..]).expect("a request");
    assert_eq!((passed.request_id, passed.ttl), (5, 2));
    assert_eq!(
        notes(&effects),
        [LookupNote::PassedOn {
            seen: Seen {
                request_id: 5,
                from: addr(3),
                target: addr(TARGET)
            },
            origin: addr(0xCC),
            ttl: 2,
            to: vec![addr(2), addr(5)],
            fallback: false
        }]
    );
}

/// A request leaves the tree only when no tree peer may reach its target, and
/// is then counted as one that did.
#[test]
fn a_request_goes_outside_the_tree_only_with_no_tree_peer_for_it_and_is_counted() {
    let (mut lookups, now) = lookups();
    let tree = around(&[(2, true, true), (3, true, true), (4, false, true)]);
    let outside = tree.with(peers(&[
        (2, true, false),
        (3, true, false),
        (4, false, true),
    ]));
    let (one, other) = (addr(TARGET), addr(0xDD));
    let mut pass = |view: &MockView, target, id| {
        let effects = lookups.request(
            &addr(3),
            &request_for(target, id, 3),
            &PARAMS,
            view,
            &view.tally,
            now,
        );
        let to = sent_to(&effects);
        let [LookupNote::PassedOn { fallback, .. }] = notes(&effects)[..] else {
            panic!("defect: one line, that it was passed on");
        };
        (to, fallback, tree.counted(LookupCount::RequestFallback))
    };

    assert_eq!(pass(&tree, one, 5), (vec![addr(2)], false, 0));
    assert_eq!(pass(&outside, other, 6), (vec![addr(4)], true, 1));
}

/// Each way a request ends here, with the counter that says which.
#[test]
fn a_request_that_goes_no_further_says_why() {
    let (mut lookups, now) = lookups();
    let near = around(&[(2, true, true), (3, true, false)]);
    let far = near.with(peers(&[(3, true, false)]));
    let mut take = |view: &MockView, body: &[u8]| {
        let effects = lookups.request(&addr(3), body, &PARAMS, view, &view.tally, now);
        assert_eq!(sent_to(&effects), [], "defect: sent on");
        let [note] = &notes(&effects)[..] else {
            panic!("defect: one line each");
        };
        note.clone()
    };
    let seen = |request_id, target| Seen {
        request_id,
        from: addr(3),
        target,
    };
    let (target, other) = (addr(TARGET), addr(0xDD));

    assert!(matches!(
        take(&near, &[0; 5]),
        LookupNote::BadRequest(from, _) if from == addr(3)
    ));
    let last = take(&near, &request_for(target, 5, 0));
    assert_eq!(last, LookupNote::OutOfHops(seen(5, target)));
    let again = take(&near, &request_for(target, 5, 3));
    assert_eq!(again, LookupNote::Repeated(seen(5, target)));
    let nobody = take(&far, &request_for(other, 6, 3));
    assert_eq!(nobody, LookupNote::NobodyToPassTo(seen(6, other)));

    let passed = lookups.request(
        &addr(3),
        &request_for(target, 7, 3),
        &PARAMS,
        &near,
        &near.tally,
        now,
    );
    assert_eq!(sent_to(&passed), [addr(2)], "precondition");
    let soon = lookups.request(
        &addr(3),
        &request_for(target, 8, 3),
        &PARAMS,
        &near,
        &near.tally,
        now,
    );
    assert_eq!(
        soon,
        [LookupEffect::Note(LookupNote::TooSoon(seen(8, target)))]
    );
    lookups
        .start::<TestEntropy>(&target, &PARAMS, &near, &near.tally, now)
        .expect("a lookup that starts");
    let own = lookups.in_flight()[&target].ids[0];
    let back = lookups.request(
        &addr(3),
        &request_for(target, own, 3),
        &PARAMS,
        &near,
        &near.tally,
        now,
    );
    assert_eq!(
        back,
        [LookupEffect::Note(LookupNote::OwnReturned(seen(
            own, target
        )))]
    );

    let counts = [
        LookupCount::Refused(LookupReject::ReqDecodeError),
        LookupCount::Refused(LookupReject::ReqTtlExhausted),
        LookupCount::Refused(LookupReject::ReqDuplicate),
        LookupCount::RequestNoPeer,
        LookupCount::RequestTooSoon,
        LookupCount::Refused(LookupReject::ReqOwnLoopback),
    ];
    assert_eq!(counts.map(|count| near.counted(count)), [1; 6]);
    assert_eq!(
        near.counted(LookupCount::RequestForwarded),
        2,
        "a request for nobody counts too"
    );
    assert_eq!(
        near.counted(LookupCount::RequestReceived),
        7,
        "defect: each that came counts, one that cannot be read too"
    );
}

/// The body of `who`'s answer to `request_id`, with `path_mtu` as the peers on
/// the way have lowered it.
fn answer_of(who: &Identity<TestEntropy>, request_id: u64, path_mtu: u16) -> Vec<u8> {
    let target = *who.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![target, addr(0)]).unwrap();
    let proof = who.sign(&LookupResponse::proof_bytes(request_id, &target, &coords));
    let mut response = LookupResponse::new(request_id, target, coords, proof);
    response.path_mtu = path_mtu;
    response.encode()[1..].to_vec()
}

/// A key finder for a node that must not be asked for one.
fn no_key(_: &NodePrefix) -> Option<PublicKey> {
    panic!("defect: the key of a target this node did not ask about was looked up")
}

#[test]
fn an_answer_to_a_request_passed_on_goes_back_the_way_it_came_and_reads_no_key() {
    let (mut lookups, now) = lookups();
    let view = around(&[(2, true, true), (3, true, false)]);
    let who = Identity::generate();
    let target = *who.node_addr();
    let passed = lookups.request(
        &addr(3),
        &request_for(target, 5, 3),
        &PARAMS,
        &view,
        &view.tally,
        now,
    );
    assert_eq!(sent_to(&passed), [addr(2)], "precondition");
    let seen = |from| Seen {
        request_id: 5,
        from,
        target,
    };
    let body = answer_of(&who, 5, 9_000);

    let stranger = lookups.response(&addr(4), &body, &view, &view.tally, no_key, now);
    let why = Ineligibility::NotSentTo;
    assert_eq!(
        stranger,
        [LookupEffect::Note(LookupNote::NotAnAnswer(
            seen(addr(4)),
            why
        ))]
    );

    let effects = lookups.response(&addr(2), &body, &view, &view.tally, no_key, now);
    let [
        LookupEffect::Note(note),
        LookupEffect::Send { to, bytes, what },
    ] = &effects[..]
    else {
        panic!("defect: a line and a send: {effects:?}");
    };
    assert_eq!((*to, *what), (addr(3), LookupSend::Relay));
    let relayed = LookupNote::Relayed {
        seen: seen(addr(2)),
        next_hop: addr(3),
        path_mtu: 1400,
    };
    assert_eq!(*note, relayed);
    assert_eq!(
        LookupResponse::decode(&bytes[1..]).unwrap().path_mtu,
        1400,
        "defect: the link it goes back on counts"
    );

    let again = lookups.response(&addr(2), &body, &view, &view.tally, no_key, now);
    let note = LookupNote::AlreadyRelayed(seen(addr(2)));
    assert_eq!(again, [LookupEffect::Note(note)]);
    let unasked = lookups.response(
        &addr(2),
        &answer_of(&who, 6, 1400),
        &view,
        &view.tally,
        no_key,
        now,
    );
    assert!(matches!(
        unasked[..],
        [LookupEffect::Note(LookupNote::Unsolicited(_, false))]
    ));
    let unsolicited = LookupCount::Refused(LookupReject::RespUnsolicited);
    assert_eq!(view.counted(LookupCount::ResponseForwarded), 1);
    assert_eq!(view.counted(unsolicited), 1);
}

#[test]
fn an_answer_to_this_nodes_own_request_is_checked_with_the_targets_key_and_then_acted_on_in_order()
{
    let (mut lookups, now) = lookups();
    let view = around(&[(2, true, true)]);
    let who = Identity::generate();
    let target = *who.node_addr();
    let coords = TreeCoordinate::from_addrs(vec![target, addr(0)]).unwrap();
    let ask = |lookups: &mut Lookups<TestInstant>| {
        let (_, asked, _) = lookups
            .start::<TestEntropy>(&target, &PARAMS, &view, &view.tally, now)
            .expect("a lookup that starts");
        assert_eq!(asked, 1, "precondition");
        lookups.in_flight()[&target].ids[0]
    };
    let asked = ::core::cell::Cell::new(0);
    let known = |prefix: &NodePrefix| {
        assert_eq!(*prefix, target.prefix());
        asked.set(asked.get() + 1);
        Some(who.pubkey_full())
    };
    let id = ask(&mut lookups);
    let seen = Seen {
        request_id: id,
        from: addr(2),
        target,
    };
    let refused = |note| [LookupEffect::Note(note)];

    let body = answer_of(&who, id, 1300);
    let effects = lookups.response(
        &addr(2),
        &body,
        &view,
        &view.tally,
        |_: &NodePrefix| None,
        now,
    );
    assert_eq!(effects, refused(LookupNote::KeyUnknown(seen)));
    let mut forged = body.clone();
    *forged.last_mut().unwrap() ^= 1;
    let effects = lookups.response(&addr(2), &forged, &view, &view.tally, known, now);
    assert_eq!(effects, refused(LookupNote::BadProof(seen)));
    assert_eq!(asked.get(), 1, "defect: the key marks as used either way");
    let effects = lookups.response(&addr(2), &[0; 5], &view, &view.tally, no_key, now);
    assert!(matches!(
        &effects[..],
        [LookupEffect::Note(LookupNote::BadResponse(from, _))] if *from == addr(2)
    ));
    let refusals = [
        LookupReject::RespIdentityMiss,
        LookupReject::RespProofFailed,
        LookupReject::RespDecodeError,
    ];
    assert_eq!(
        refusals.map(|why| view.counted(LookupCount::Refused(why))),
        [1; 3],
        "defect: each refusal counts as its own"
    );
    assert_eq!(
        view.counted(LookupCount::ResponseReceived),
        3,
        "defect: each that came counts, one that cannot be read too"
    );
    assert!(
        lookups.is_pending(&target),
        "defect: a refusal ends nothing"
    );

    let effects = lookups.response(&addr(2), &body, &view, &view.tally, known, now);
    let found = |seen, path_mtu| {
        LookupEffect::Note(LookupNote::Found {
            seen,
            depth: 1,
            path_mtu,
        })
    };
    let cache = |path_mtu| LookupEffect::CacheCoords {
        target,
        coords: coords.clone(),
        path_mtu,
        now,
    };
    let write = LookupEffect::WritePathMtu {
        target,
        key: PeerKey::from_xonly(&who.pubkey()),
        path_mtu: 1300,
        now,
    };
    let rest = [
        LookupEffect::ResetWarmup(target),
        LookupEffect::RetryHeld(target),
    ];
    let [reset, retry] = rest.clone();
    assert_eq!(
        effects,
        [found(seen, 1300), cache(Some(1300)), write, reset, retry],
        "defect: the held packets go last, over the route just cached"
    );
    assert!(!lookups.is_pending(&target));

    // A path MTU no path can have is left out, and the rest is kept.
    let low = MIN_ACTIONABLE_PATH_MTU - 1;
    let id = ask(&mut lookups);
    let seen = Seen {
        request_id: id,
        ..seen
    };
    let effects = lookups.response(
        &addr(2),
        &answer_of(&who, id, low),
        &view,
        &view.tally,
        known,
        now,
    );
    let below = LookupEffect::Note(LookupNote::MtuBelowFloor(seen, low));
    let [reset, retry] = rest;
    assert_eq!(
        effects,
        [found(seen, low), below, cache(None), reset, retry]
    );
    assert_eq!(view.counted(LookupCount::ResponseMtuBelowFloor), 1);
}
