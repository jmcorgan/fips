//! What the transport does with a received frame, without a socket: what it gives
//! the node, whom it keeps as a neighbour, what it counts and what it logs. What
//! a frame is taken for is tested in `fips-core`, where that is decided.

use super::*;
use secp256k1::{Secp256k1, SecretKey};

/// A unicast source: the low bit of the first octet is clear.
const UNICAST: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

/// An IPv4 multicast group address.
const MULTICAST: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];

fn pubkey() -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    sk.public_key(&secp).x_only_public_key().0
}

/// A neighbour's beacon.
fn beacon() -> Vec<u8> {
    Beacon::new(pubkey()).bytes().to_vec()
}

/// What a transport that has heard nobody has under its lock.
pub(super) fn shared() -> Arc<Mutex<Shared>> {
    Arc::new(Mutex::new(Shared {
        presence: Machine::new(AbsencePolicy::Required, TimerInstant::now()),
        neighbours: Neighbours::default(),
    }))
}

/// What one frame came to: what it delivered, who is kept as a neighbour
/// afterwards, and the counters.
type Came = (Option<ReceivedPacket>, Vec<[u8; 6]>, EthernetStats);

/// Run one frame through the dispatch with listening on.
fn dispatch(frame: &[u8], src: [u8; 6]) -> Came {
    dispatch_listening(frame, src, true)
}

/// Run one frame through the dispatch.
fn dispatch_listening(frame: &[u8], src: [u8; 6], listen: bool) -> Came {
    let (shared, stats, id) = (shared(), EthernetStats::new(), TransportId::new(1));
    let packet = dispatch_frame(frame, src, listen, &shared, &stats, id);
    let heard = locked(&shared).take_neighbours(id);
    (
        packet,
        heard.into_iter().map(|(mac, _)| mac).collect(),
        stats,
    )
}

#[test]
fn a_frame_from_a_group_source_is_counted_as_one_and_neither_delivered_nor_kept() {
    for frame in [beacon(), data_frame(b"payload")] {
        let (packet, kept, stats) = dispatch(&frame, MULTICAST);
        assert!(packet.is_none(), "delivered: {packet:?}");
        assert!(kept.is_empty(), "kept for dialing: {kept:?}");
        assert_eq!(stats.snapshot().group_drops, 1, "the drop is counted");
    }
}

#[test]
fn the_sender_of_a_beacon_is_kept_as_a_neighbour() {
    let (packet, kept, stats) = dispatch(&beacon(), UNICAST);
    assert!(packet.is_none());
    assert_eq!(kept, [UNICAST]);
    assert_eq!(stats.snapshot().beacons_recv, 1);
    assert_eq!(stats.snapshot().group_drops, 0);
}

#[test]
fn a_data_frame_from_a_unicast_source_is_delivered() {
    let (packet, kept, _stats) = dispatch(&data_frame(b"payload"), UNICAST);
    let packet = packet.expect("the data frame was not delivered");
    assert_eq!(packet.remote_addr, TransportAddr::from_mac(UNICAST));
    assert_eq!(packet.data, b"payload");
    assert!(kept.is_empty(), "a data frame is no beacon");
}

/// `beacons_recv` counts what came in under the beacon type, so a neighbour
/// that speaks another version shows there and nowhere else.
#[test]
fn a_beacon_is_counted_but_its_sender_not_kept_with_listen_off_or_when_it_cannot_be_read() {
    let beacon = beacon();
    let cut = &beacon[..beacon.len() - 1];
    for (what, frame, listen) in [
        ("listen off", &beacon[..], false),
        ("cut short", cut, true),
        ("cut short, listen off", cut, false),
    ] {
        let (packet, kept, stats) = dispatch_listening(frame, UNICAST, listen);
        assert!(packet.is_none(), "{what}");
        assert!(kept.is_empty(), "{what}: kept for dialing");
        let counts = stats.snapshot();
        assert_eq!(counts.beacons_recv, 1, "{what}");
        assert_eq!(counts.beacons_dropped, 0, "{what}");
    }
}

/// Have `eth` hear a beacon from neighbour number `n`.
fn hear_from(eth: &EthernetTransport, n: u16) {
    let [high, low] = n.to_be_bytes();
    let src = [0x02, 0, 0, 0, high, low];
    let id = eth.transport_id;
    let packet = dispatch_frame(&beacon(), src, true, &eth.shared, &eth.stats, id);
    assert!(packet.is_none());
}

/// A transport that was never started.
fn transport() -> EthernetTransport {
    let (tx, _rx) = crate::transport::packet_channel(1);
    EthernetTransport::new(TransportId::new(1), None, EthernetConfig::default(), tx)
}

/// Every beacon is counted as received, and the one there is no room for as
/// dropped too.
#[test]
fn of_1025_neighbours_heard_1024_are_kept_and_one_is_counted_as_dropped() {
    let eth = transport();
    (0..1025).for_each(|n| hear_from(&eth, n));
    let counts = eth.stats().snapshot();
    assert_eq!(counts.beacons_recv, 1025);
    assert_eq!(counts.beacons_dropped, 1);
    assert_eq!(eth.discover().unwrap().len(), 1024);
}

#[test]
fn a_discovered_peer_is_the_senders_mac_and_its_key_and_is_reported_once_last_heard_last() {
    let eth = transport();
    // "2|\u{46c}Zd": six bytes that decode as UTF-8, seen on a veth MAC. It is
    // shown as a MAC all the same.
    let text = [0x32, 0x7c, 0xd1, 0xac, 0x5a, 0x64];
    assert!(core::str::from_utf8(&text).is_ok());
    for src in [text, UNICAST, text] {
        dispatch_frame(
            &beacon(),
            src,
            true,
            &eth.shared,
            &eth.stats,
            eth.transport_id,
        );
    }
    let peers = eth.discover().unwrap();
    let addrs: Vec<String> = peers.iter().map(|p| p.addr.to_string()).collect();
    assert_eq!(addrs, ["02:11:22:33:44:55", "32:7c:d1:ac:5a:64"]);
    for peer in &peers {
        assert_eq!(peer.transport_id, TransportId::new(1));
        assert_eq!(peer.pubkey_hint, Beacon::new(pubkey()).hint());
    }
    assert!(eth.discover().unwrap().is_empty(), "reported twice");
}

/// What a frame is, its bytes, its source, and what it adds to `frames_recv`,
/// `group_drops` and `beacons_recv`.
type Counted<'a> = (&'static str, &'a [u8], [u8; 6], [u64; 3]);

#[test]
fn each_frame_is_counted_as_received_and_only_a_group_source_or_a_beacon_as_more() {
    let data = data_frame(b"payload");
    let truncated = &data[..data.len() - 1];
    let cases: [Counted; 7] = [
        ("empty", &[], UNICAST, [0, 0, 0]),
        ("empty, from a group", &[], MULTICAST, [0, 0, 0]),
        ("data", &data, UNICAST, [1, 0, 0]),
        ("data, from a group", &data, MULTICAST, [1, 1, 0]),
        ("unknown type", &[0x7f, 1, 2], UNICAST, [1, 0, 0]),
        ("shorter than its header", &data[..2], UNICAST, [1, 0, 0]),
        ("shorter than its length", truncated, UNICAST, [1, 0, 0]),
    ];
    for (what, frame, src, want) in cases {
        let (packet, _, stats) = dispatch(frame, src);
        let counts = stats.snapshot();
        assert_eq!(
            [counts.frames_recv, counts.group_drops, counts.beacons_recv],
            want,
            "{what}"
        );
        let bytes = if want[0] == 1 { frame.len() as u64 } else { 0 };
        assert_eq!(counts.bytes_recv, bytes, "{what}");
        assert_eq!(counts.frames_too_short, 0, "{what}");
        assert_eq!(packet.is_some(), what == "data", "{what}");
    }
}

/// Every line logged while `f` runs, as its target and then its level, text and
/// fields.
fn logged(f: impl FnOnce()) -> Vec<String> {
    let ((), logs) = crate::testutil::capture_logs(f);
    let targets = logs.records().into_iter().map(|(_, target, _)| target);
    targets
        .zip(logs.lines())
        .map(|(target, line)| format!("{target} {line}"))
        .collect()
}

#[test]
fn what_a_frame_is_taken_for_is_logged_at_trace_in_these_words() {
    let data = data_frame(b"payload");
    let beacon = beacon();
    let cases: [(&str, &[u8], [u8; 6], &str); 6] = [
        (
            "data",
            &data,
            UNICAST,
            "Ethernet data frame received transport_id=transport:1 \
             remote_mac=02:11:22:33:44:55 bytes=7",
        ),
        (
            "data, from a group",
            &data,
            MULTICAST,
            "Frame from a group source address, dropping transport_id=transport:1 \
             remote_mac=01:00:5e:00:00:01",
        ),
        (
            "shorter than its header",
            &data[..2],
            UNICAST,
            "Data frame too short (2 bytes), ignoring",
        ),
        (
            "shorter than its length",
            &data[..data.len() - 1],
            UNICAST,
            "Data frame length field (7) exceeds available bytes (6), ignoring",
        ),
        (
            "beacon",
            &beacon,
            UNICAST,
            "Neighbor beacon received transport_id=transport:1 remote_mac=02:11:22:33:44:55",
        ),
        (
            "unknown type",
            &[0x7f, 1, 2],
            UNICAST,
            "Unknown frame type, dropping transport_id=transport:1 frame_type=127",
        ),
    ];
    for (what, frame, src, text) in cases {
        let lines = logged(|| drop(dispatch(frame, src)));
        let want = format!("fips::transport::ethernet TRACE message={text}");
        assert_eq!(lines, [want], "{what}");
    }
    for (what, frame) in [
        ("empty", &[][..]),
        ("a beacon cut short", &beacon[..beacon.len() - 1]),
    ] {
        let lines = logged(|| drop(dispatch(frame, UNICAST)));
        assert_eq!(lines, [] as [String; 0], "{what}");
    }
}

/// Anything on the segment can cause refusals, so it must not choose how much is
/// logged of them.
#[test]
fn a_look_for_neighbours_tells_of_refused_beacons_at_the_first_and_the_tenth_only() {
    let eth = transport();
    for refused in 0..=12 {
        (0..1024).for_each(|n| hear_from(&eth, n));
        if refused > 0 {
            hear_from(&eth, 1024);
        }
        let want: &[String] = match refused {
            1 | 10 => &[format!(
                "fips::transport::ethernet WARN message=discovery buffer full, \
                 beacons from unseen neighbors refused transport_id=transport:1 \
                 dropped={refused} cap=1024"
            )],
            _ => &[],
        };
        let lines = logged(|| drop(eth.discover()));
        assert_eq!(lines, want, "after {refused} refusals");
    }
}
