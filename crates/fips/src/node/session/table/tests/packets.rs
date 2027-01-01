//! What each data message leaves in its session (`../packets.rs`): on its way
//! out sealed here or for a worker, and on its way in read, refused or of an
//! epoch no longer measured.

use super::*;
use crate::config::SessionMmpConfig;
use crate::node::session::SealFailure;
use crate::node::session::effect::Frame;
use crate::proto::fsp::wire::{FSP_HEADER_SIZE, FspEncryptedHeader, parse_encrypted_coords};
use crate::proto::stp::TreeCoordinate;
use fips_core::proto::rekey::{NodeKeys, PeerKey, Reason};

/// The ports and three bytes.
const BODY: &[u8] = &[9, 0, 7, 0, 1, 2, 3];

/// The time every message here is sent and taken at.
fn now() -> SessionInstant {
    session_at(5_000)
}

/// The two ends of a session that is up and measured, each in its own table:
/// that of the end which opened it, and the other. Each names its peer by 1.
fn ends() -> [Sessions; 2] {
    let (ours, theirs) = xx_pair(1, 2);
    [(ours, true), (theirs, false)].map(|(keys, opened)| {
        let mut entry = entry_as(keys, opened);
        entry.init_mmp(&SessionMmpConfig::default());
        let mut sessions = sessions(1);
        sessions.insert(peer(), entry);
        sessions
    })
}

fn peer() -> NodeAddr {
    NodeAddr::from_bytes([1; 16])
}

/// A data message of `from`'s, sealed there.
fn sealed(from: &mut Sessions) -> (Vec<u8>, Frame) {
    let made = from.seal_data(&peer(), None, BODY, now(), &local());
    made.expect("the message is sealed")
}

/// Have `at` read `message`, whose sealed part follows its header.
fn read(at: &mut Sessions, src: NodeAddr, message: &[u8]) -> Result<Opened, Unreadable> {
    let header = FspEncryptedHeader::parse(message).expect("a header");
    let keys: NodeKeys = local();
    at.open_frame(&src, &header, message, FSP_HEADER_SIZE, now(), &keys)
}

#[test]
fn only_a_session_that_is_up_sends_data_and_with_the_coordinates_while_some_are_left() {
    let [mut s, _] = ends();
    let opening = dial(&mut s);
    let refused = |s: &Sessions, dest: NodeAddr| s.outgoing(&dest).expect_err("no data goes there");
    assert!(matches!(refused(&s, stranger()), SealFailure::NoSession));
    assert!(matches!(refused(&s, opening), SealFailure::NotEstablished));

    assert!(s.rewarm(&peer(), 2));
    for left in [2, 1] {
        assert_eq!(s.outgoing(&peer()).ok(), Some(true), "{left} are left");
        s.spend_warmup(&peer());
    }
    assert_eq!(
        s.outgoing(&peer()).ok(),
        Some(false),
        "defect: none is left"
    );
}

#[test]
fn a_message_with_the_coordinates_says_so_in_its_header_and_has_both_ahead_of_what_is_sealed() {
    let [mut s, _] = ends();
    let places = [3, 4].map(|n| TreeCoordinate::root(NodeAddr::from_bytes([n; 16])));
    let places = (places[0].clone(), places[1].clone());
    let made = s.seal_data(&peer(), Some(&places), BODY, now(), &local());
    let (message, frame) = made.expect("the message is sealed");
    let header = FspEncryptedHeader::parse(&message).expect("a header");
    assert!(header.has_coords(), "defect: the header does not say so");
    let rest = &message[FSP_HEADER_SIZE..];
    let (ours, theirs, size) = parse_encrypted_coords(rest).expect("two places");
    assert_eq!((ours, theirs), (Some(places.0), Some(places.1)));
    assert_eq!(rest.len() - size, frame.len, "defect: what is counted");

    let (plain, _) = sealed(&mut s);
    let header = FspEncryptedHeader::parse(&plain).expect("a header");
    assert!(!header.has_coords());
}

/// A worker seals it later, so its size is counted before there is one.
#[cfg(unix)]
#[test]
fn a_message_for_a_worker_is_counted_as_one_sealed_here_and_holds_its_session_to_the_next_hop() {
    let [mut s, _] = ends();
    let (_, here) = sealed(&mut s);
    let reserved = s.reserve(&peer(), false, BODY, 1_300, now(), &local());
    let reserved = reserved.ok().flatten().expect("the key is handed out");
    let there = reserved.counted();
    let next = Frame {
        counter: here.counter + 1,
        ..here
    };
    assert_eq!(there, next, "defect: it is not counted alike");
    assert_eq!(s.path_mtu(&peer()), Some(1_300), "defect: the path MTU");
}

#[test]
fn a_data_message_sent_is_use_of_its_session_and_evidence_of_its_size() {
    let [mut s, _] = ends();
    let (_, frame) = sealed(&mut s);
    let booked = Booked {
        frame,
        bytes: 3,
        wire: 140,
        now: now(),
    };
    s.sent_data(&peer(), booked);
    s.sent_data(&stranger(), booked);
    let entry = s.get(&peer()).expect("the session");
    assert_eq!(entry.traffic_counters(), (1, 0, 3, 0));
    assert_eq!(entry.last_activity(), now(), "defect: it counts as idle");
    assert_eq!(entry.max_sent_wire_len(), 140);
    let entry = s.get_mut(&peer()).expect("the session");
    let sender = &mut entry.mmp_mut().expect("it is measured").sender;
    let report = sender.build_report(0).expect("a message was sent");
    assert_eq!(
        (report.cumulative_packets_sent, report.interval_bytes_sent),
        (1, frame.len as u32),
        "defect: what the peer is told was sent"
    );
}

#[test]
fn a_frame_that_no_session_can_read_is_counted_by_why() {
    let [mut near, mut far] = ends();
    let opening = dial(&mut far);
    let (message, _) = sealed(&mut near);
    let refused = |far: &mut Sessions, src| read(far, src, &message).err();
    assert_eq!(refused(&mut far, stranger()), Some(Unreadable::NoSession));
    assert_eq!(refused(&mut far, opening), Some(Unreadable::NotUp));
    assert_eq!((far.stats().unknown_session, far.stats().bad_state), (1, 1));
}

/// Neither is a refusal the machine's outputs are counted or logged for: the
/// frame was dropped, and its line is where it came in.
#[test]
fn a_frame_is_read_once_and_a_copy_and_a_damaged_one_are_refused_and_ask_for_nothing() {
    let [mut near, mut far] = ends();
    let (message, frame) = sealed(&mut near);
    let first = read(&mut far, peer(), &message).expect("the session is up");
    let (range, tag) = first.delivered.expect("defect: it is not read");
    assert_eq!(&first.frame[range][6..], BODY);
    assert_eq!(Some(tag), far.get(&peer()).unwrap().current_tag());
    assert_eq!((first.refused, first.effects), (None, vec![]));

    let (mut damaged, _) = sealed(&mut near);
    *damaged.last_mut().unwrap() ^= 1;
    for (message, why) in [
        (&message, Reason::Replay),
        (&damaged, Reason::FrameUnauthenticated),
    ] {
        let again = read(&mut far, peer(), message).expect("the session is up");
        assert_eq!(again.delivered, None, "defect: {why:?} is delivered");
        assert_eq!((again.refused, again.effects), (Some(why), vec![]));
    }
    assert_eq!(frame.counter, 0, "precondition: the first of its epoch");
}

/// The peer goes on under the old keys until it hears this node under the new
/// ones, and what it sends meanwhile is delivered.
#[test]
fn a_frame_of_an_epoch_no_longer_measured_shows_its_path_and_its_sender_and_nothing_else() {
    let [_, mut far] = ends();
    let current = far.get(&peer()).unwrap().current_tag().expect("it is up");
    let [_, other] = ends();
    let retired = other.get(&peer()).unwrap().current_tag().expect("it is up");
    assert_ne!(current, retired, "precondition");
    let arrival = |counter, path_mtu| Arrival {
        counter,
        timestamp: 10,
        len: 13,
        ce: false,
        path_mtu,
        now: now(),
    };
    let key = PeerKey::from_xonly(&keypair(1).x_only_public_key().0);
    let measured = |far: &Sessions| {
        let mmp = far.get(&peer()).unwrap().mmp().expect("it is measured");
        let packets = mmp.receiver.cumulative_packets_recv();
        (packets, mmp.path_mtu.last_observed_mtu())
    };
    assert_eq!(
        far.arrived(&peer(), retired, arrival(9, 1_200), true),
        Some(key),
        "defect: it has no sender to be delivered as from"
    );
    assert_eq!(
        measured(&far),
        (0, 1_200),
        "defect: under the retired epoch"
    );
    assert_eq!(
        far.arrived(&peer(), current, arrival(4, 1_100), false),
        None,
        "defect: a report is delivered to nobody"
    );
    assert_eq!(measured(&far), (1, 1_100), "defect: under the current one");
}

#[test]
fn a_data_message_taken_is_use_of_its_session() {
    let [_, mut far] = ends();
    far.took_data(&peer(), 7, now());
    far.took_data(&stranger(), 7, now());
    let entry = far.get(&peer()).expect("the session");
    assert_eq!(entry.traffic_counters(), (0, 1, 0, 7));
    assert_eq!(entry.last_activity(), now(), "defect: it counts as idle");
}
