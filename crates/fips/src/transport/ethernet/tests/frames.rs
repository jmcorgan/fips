//! The per-frame receive rules and the destination check, without a socket.
//!
//! A MAC whose first octet has its low bit set is a group address (multicast
//! or broadcast). It is never a valid unicast sender, so a frame claiming one
//! as its source is dropped before dispatch, and nothing but the beacon itself
//! is sent to one.

use super::*;
use secp256k1::{Secp256k1, SecretKey};

/// A unicast source: the low bit of the first octet is clear.
const UNICAST: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

/// An IPv4 multicast group address.
const MULTICAST: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];

/// The broadcast address.
const BROADCAST: [u8; 6] = [0xff; 6];

fn pubkey() -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    sk.public_key(&secp).x_only_public_key().0
}

/// A data frame carrying `payload`: type, little-endian length, payload.
fn data_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![FRAME_TYPE_DATA];
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// What one frame came to: what it delivered, the discovery buffer's contents
/// afterwards and the counters.
type Heard = (Option<ReceivedPacket>, Vec<DiscoveredPeer>, EthernetStats);

/// Run one frame through the dispatch with listening on.
fn dispatch(frame: &[u8], src: [u8; 6]) -> Heard {
    dispatch_listening(frame, src, true)
}

/// Run one frame through the dispatch.
fn dispatch_listening(frame: &[u8], src: [u8; 6], listen: bool) -> Heard {
    let neighbors = NeighborBuffer::new(TransportId::new(1));
    let stats = EthernetStats::new();
    let packet = dispatch_frame(frame, src, listen, &neighbors, &stats, TransportId::new(1));
    (packet, neighbors.take(), stats)
}

#[test]
fn a_beacon_from_a_group_source_is_not_buffered() {
    for src in [MULTICAST, BROADCAST] {
        let (packet, buffered, stats) = dispatch(&build_beacon(&pubkey()), src);
        assert!(packet.is_none());
        assert_eq!(stats.snapshot().group_drops, 1, "the drop is counted");
        assert!(
            buffered.is_empty(),
            "a beacon from {} was buffered for dialing",
            format_mac(&src)
        );
    }
}

#[test]
fn a_data_frame_from_a_group_source_is_not_delivered() {
    for src in [MULTICAST, BROADCAST] {
        let (packet, _buffered, stats) = dispatch(&data_frame(b"payload"), src);
        assert_eq!(stats.snapshot().group_drops, 1, "the drop is counted");
        assert!(
            packet.is_none(),
            "a data frame from {} was delivered",
            format_mac(&src)
        );
    }
}

#[test]
fn a_group_destination_is_refused() {
    for dst in [MULTICAST, BROADCAST] {
        let result = parse_mac_addr(&TransportAddr::from_bytes(&dst));
        assert!(
            matches!(result, Err(TransportError::InvalidAddress(_))),
            "a send to {} was not refused: {result:?}",
            format_mac(&dst)
        );
    }
}

#[test]
fn a_beacon_from_a_unicast_source_is_buffered() {
    let (packet, buffered, stats) = dispatch(&build_beacon(&pubkey()), UNICAST);
    assert!(packet.is_none());
    assert_eq!(buffered.len(), 1, "the beacon was not buffered");
    assert_eq!(buffered[0].addr, TransportAddr::from_mac(UNICAST));
    assert_eq!(stats.snapshot().beacons_recv, 1);
    assert_eq!(stats.snapshot().group_drops, 0);
}

#[test]
fn a_data_frame_from_a_unicast_source_is_delivered() {
    let (packet, _buffered, _stats) = dispatch(&data_frame(b"payload"), UNICAST);
    let packet = packet.expect("the data frame was not delivered");
    assert_eq!(packet.remote_addr, TransportAddr::from_mac(UNICAST));
    assert_eq!(packet.data, b"payload");
}

#[test]
fn a_unicast_destination_is_accepted() {
    let mac = parse_mac_addr(&TransportAddr::from_bytes(&UNICAST)).unwrap();
    assert_eq!(mac, UNICAST);
}

/// The one place a test states the header's length as a number; the rest
/// reckon with `HEADER_LEN`.
#[test]
fn the_header_before_a_payload_is_3_bytes() {
    assert_eq!(HEADER_LEN, 3);
    assert_eq!(data_frame(b"payload").len(), b"payload".len() + 3);
}

#[test]
fn a_beacon_is_counted_but_not_buffered_with_listen_off() {
    let beacon = build_beacon(&pubkey());
    let (_, buffered, stats) = dispatch_listening(&beacon, UNICAST, true);
    assert_eq!(buffered.len(), 1, "precondition: the beacon is a good one");
    assert_eq!(stats.snapshot().beacons_recv, 1);

    let (packet, buffered, stats) = dispatch_listening(&beacon, UNICAST, false);
    assert!(packet.is_none());
    assert!(
        buffered.is_empty(),
        "a transport that does not listen kept a neighbour"
    );
    assert_eq!(stats.snapshot().beacons_recv, 1);
    assert_eq!(stats.snapshot().beacons_dropped, 0);
}

/// `beacons_recv` counts what came in under the beacon type, so a neighbour
/// that speaks another version shows there and nowhere else.
#[test]
fn a_beacon_of_another_version_or_with_a_key_that_is_no_point_is_counted_but_not_buffered() {
    let good = build_beacon(&pubkey());
    let mut version = good;
    version[1] = 0xff;
    let mut key = good;
    key[2..].fill(0xff);
    for (what, beacon) in [
        ("another version", &version[..]),
        ("a key that is no point", &key[..]),
        ("its last byte missing", &good[..good.len() - 1]),
    ] {
        let (packet, buffered, stats) = dispatch(beacon, UNICAST);
        assert!(packet.is_none(), "{what}");
        assert!(buffered.is_empty(), "{what}: buffered for dialing");
        let counts = stats.snapshot();
        assert_eq!(counts.beacons_recv, 1, "{what}");
        assert_eq!(counts.beacons_dropped, 0, "{what}");
    }
}

/// Every beacon is counted as received, and the one the full buffer refuses as
/// dropped too.
#[test]
fn of_1025_neighbours_heard_1024_are_buffered_and_one_is_counted_as_dropped() {
    let neighbors = NeighborBuffer::new(TransportId::new(1));
    let stats = EthernetStats::new();
    let beacon = build_beacon(&pubkey());
    for n in 0..1025u16 {
        let [high, low] = n.to_be_bytes();
        let src = [0x02, 0, 0, 0, high, low];
        let packet = dispatch_frame(&beacon, src, true, &neighbors, &stats, TransportId::new(1));
        assert!(packet.is_none());
    }
    let counts = stats.snapshot();
    assert_eq!(counts.beacons_recv, 1025);
    assert_eq!(counts.beacons_dropped, 1);
    assert_eq!(neighbors.take().len(), 1024);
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
    let beacon = build_beacon(&pubkey());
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
    let neighbors = NeighborBuffer::new(TransportId::new(1));
    let stats = EthernetStats::new();
    let beacon = build_beacon(&pubkey());
    let hear = |n: u16| {
        let [high, low] = n.to_be_bytes();
        let src = [0x02, 0, 0, 0, high, low];
        dispatch_frame(&beacon, src, true, &neighbors, &stats, TransportId::new(1));
    };
    for refused in 0..=12 {
        (0..1024).for_each(hear);
        if refused > 0 {
            hear(1024);
        }
        let want: &[String] = match refused {
            1 | 10 => &[format!(
                "fips::transport::ethernet::neighbor WARN message=discovery buffer full, \
                 beacons from unseen neighbors refused transport_id=transport:1 \
                 dropped={refused} cap=1024"
            )],
            _ => &[],
        };
        let lines = logged(|| drop(neighbors.take()));
        assert_eq!(lines, want, "after {refused} refusals");
    }
}
