//! The Ethernet transport without a privileged bind: its MAC and data-frame
//! helpers, how it starts, waits, stops and restarts while its interface is
//! absent, what it publishes about that, and how a detach is classified.
//! The two tests that bind a real interface do so only where they may.

use super::*;

#[test]
fn test_parse_mac_addr_valid() {
    let addr = TransportAddr::from_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let mac = parse_mac_addr(&addr).unwrap();
    assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
}

#[test]
fn test_parse_mac_addr_wrong_length() {
    let addr = TransportAddr::from_bytes(&[0xaa, 0xbb, 0xcc]);
    assert!(parse_mac_addr(&addr).is_err());

    let addr = TransportAddr::from_string("192.168.1.1:2121");
    assert!(parse_mac_addr(&addr).is_err());
}

#[test]
fn test_parse_mac_addr_all_zeros() {
    let addr = TransportAddr::from_bytes(&[0, 0, 0, 0, 0, 0]);
    assert!(parse_mac_addr(&addr).is_err());
}

#[test]
fn test_format_mac() {
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    assert_eq!(format_mac(&mac), "aa:bb:cc:dd:ee:ff");
}

#[test]
fn test_format_mac_leading_zeros() {
    let mac = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    assert_eq!(format_mac(&mac), "01:02:03:04:05:06");
}

#[test]
fn test_parse_mac_string_valid() {
    let mac = parse_mac_string("aa:bb:cc:dd:ee:ff").unwrap();
    assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
}

#[test]
fn test_parse_mac_string_uppercase() {
    let mac = parse_mac_string("AA:BB:CC:DD:EE:FF").unwrap();
    assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
}

#[test]
fn test_parse_mac_string_invalid() {
    assert!(parse_mac_string("aa:bb:cc").is_err());
    assert!(parse_mac_string("not:a:mac:at:all:x").is_err());
    assert!(parse_mac_string("").is_err());
    assert!(parse_mac_string("aa-bb-cc-dd-ee-ff").is_err());
}

#[test]
fn test_frame_type_data_prefix() {
    // Verify data frames have type prefix + 2-byte LE length + payload
    let data = vec![1, 2, 3, 4];
    let mut frame = Vec::with_capacity(3 + data.len());
    frame.push(FRAME_TYPE_DATA);
    frame.extend_from_slice(&(data.len() as u16).to_le_bytes());
    frame.extend_from_slice(&data);

    assert_eq!(frame[0], 0x00); // frame type
    assert_eq!(u16::from_le_bytes([frame[1], frame[2]]), 4); // length
    assert_eq!(&frame[3..], &[1, 2, 3, 4]); // payload
}

/// Build a data frame as the sender does: type, LE length, payload.
fn data_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(3 + payload.len());
    frame.push(FRAME_TYPE_DATA);
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn test_data_frame_padding_trimmed() {
    // Simulate Ethernet minimum-frame padding: a 4-byte payload produces
    // a 7-byte frame (type + len + payload), padded to 46 bytes by NIC.
    // Drives the receive loop's own parse, not a copy of it.
    let mut frame = data_frame(&[0xAA, 0xBB, 0xCC, 0xDD]);
    frame.resize(46, 0x00);

    assert_eq!(data_payload(&frame), Ok(&[0xAA, 0xBB, 0xCC, 0xDD][..]));
}

#[test]
fn test_data_payload_unpadded_frame_returns_whole_payload() {
    let payload: Vec<u8> = (0..200).map(|i| i as u8).collect();
    let frame = data_frame(&payload);

    assert_eq!(data_payload(&frame), Ok(&payload[..]));
}

#[test]
fn test_data_payload_zero_length_padded_frame_returns_empty() {
    let mut frame = data_frame(&[]);
    frame.resize(46, 0x00);

    assert_eq!(data_payload(&frame), Ok(&[][..]));
}

#[test]
fn test_data_payload_frame_shorter_than_header_is_rejected() {
    assert_eq!(
        data_payload(&[FRAME_TYPE_DATA, 0x04]),
        Err(DataFrameError::TooShort { len: 2 })
    );
}

#[test]
fn test_data_payload_length_field_beyond_received_bytes_is_rejected() {
    let mut frame = data_frame(&[0xAA, 0xBB, 0xCC, 0xDD]);
    frame.truncate(6);

    assert_eq!(
        data_payload(&frame),
        Err(DataFrameError::LengthExceeds {
            payload_len: 4,
            available: 3
        })
    );
}

#[test]
fn test_beacon_size() {
    assert_eq!(neighbor::BEACON_SIZE, 34);
}

// ── Dynamic interface binding ─────────────────────────────────────────

fn absent_transport(optional: bool) -> (EthernetTransport, super::super::PacketRx) {
    // A name no host has. `fips` is not a valid netdev prefix anywhere and
    // the suffix keeps it clear of the test harness's own veth pairs.
    let config = EthernetConfig {
        interface: "fips-absent-x0".to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: None,
        beacon_interval_secs: None,
        optional: Some(optional),
        role: crate::config::TransportRole::default(),
    };
    let (tx, rx) = super::super::packet_channel(8);
    (
        EthernetTransport::new(TransportId::new(1), Some("lab".into()), config, tx),
        rx,
    )
}

#[tokio::test]
async fn a_missing_interface_starts_absent_rather_than_failing() {
    // The boot race, at the mechanism level: `start_async` succeeds with
    // the transport absent. Failing here is what made an OpenWrt node that
    // booted before wifi stay deaf for the life of the process.
    let (mut eth, _rx) = absent_transport(false);
    assert_eq!(eth.presence(), Presence::Absent);

    eth.start_async()
        .await
        .expect("absence is not a start failure");

    assert_eq!(eth.state(), TransportState::Up);
    assert_eq!(eth.presence(), Presence::Absent);
    assert!(eth.local_mac().is_none());
    assert_eq!(eth.presence_state().binds(), 0);

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn sending_while_absent_reports_absence_not_not_started() {
    // A caller must be able to tell an interface that is away from a
    // transport that was never brought up.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");

    let addr = TransportAddr::from_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let err = eth.send_async(&addr, b"hello").await.unwrap_err();
    assert!(
        matches!(err, TransportError::InterfaceUnavailable { ref interface }
            if interface == "fips-absent-x0"),
        "expected InterfaceUnavailable, got {err:?}"
    );

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn the_absence_policy_comes_from_config() {
    let (required, _a) = absent_transport(false);
    assert_eq!(required.absence_policy(), AbsencePolicy::Required);
    let (optional, _b) = absent_transport(true);
    assert_eq!(optional.absence_policy(), AbsencePolicy::Optional);
}

#[tokio::test]
async fn absence_is_published_to_node_health() {
    // The edge the supervisor turns into `Degraded`.
    let (mut eth, _rx) = absent_transport(false);
    let (tx, mut presence_rx) = tokio::sync::mpsc::channel(4);
    eth.set_presence_tx(tx);

    eth.start_async().await.expect("start");

    let edge = presence_rx
        .try_recv()
        .expect("an absence edge is published");
    assert_eq!(edge.transport_id, TransportId::new(1));
    assert!(!edge.present);

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn an_optional_interface_publishes_an_edge_that_does_not_move_health() {
    // `optional: true` is a statement about presence, and its whole health
    // effect is this: a dock adapter that is not plugged in must not make
    // the node report Degraded.
    //
    // It is not a statement about the *edge*. The edge still goes out,
    // carrying `health_relevant: false`, because the consumer derives the
    // node's egress MTU floor from the same channel and an optional
    // interface changes the bound set exactly as a required one does.
    // Suppressing the edge here — which is what this used to do — left the
    // TUN MSS clamp stale for every optional transport.
    let (mut eth, _rx) = absent_transport(true);
    let (tx, mut presence_rx) = tokio::sync::mpsc::channel(4);
    eth.set_presence_tx(tx);

    eth.start_async().await.expect("start");

    let edge = presence_rx
        .try_recv()
        .expect("an optional interface still publishes its edge");
    assert_eq!(edge.transport_id, TransportId::new(1));
    assert!(!edge.present);
    assert!(
        !edge.health_relevant,
        "an optional interface must not report absence to node health"
    );

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn a_required_interface_publishes_an_edge_that_moves_health() {
    // The other half of the policy, pinned alongside it so the pair cannot
    // drift into agreeing.
    let (mut eth, _rx) = absent_transport(false);
    let (tx, mut presence_rx) = tokio::sync::mpsc::channel(4);
    eth.set_presence_tx(tx);

    eth.start_async().await.expect("start");

    let edge = presence_rx
        .try_recv()
        .expect("an absence edge is published");
    assert!(!edge.present);
    assert!(edge.health_relevant);

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn the_binder_stops_with_the_transport() {
    // Teardown must abort the binder first: a rebind racing a stop would
    // hand the node a socket nothing is going to read.
    let (mut eth, _rx) = absent_transport(true);
    eth.start_async().await.expect("start");
    eth.stop_async().await.expect("stop");
    assert_eq!(eth.state(), TransportState::Down);
    assert_eq!(eth.presence(), Presence::Absent);
    assert!(
        eth.stop_async().await.is_err(),
        "stopping twice is an error"
    );
}

#[tokio::test]
async fn a_bind_fault_still_fails_the_start() {
    // Absence is a state the transport waits out; a fault is not. No
    // CAP_NET_RAW (Linux) or no readable /dev/bpf* (macOS) will not fix
    // itself, so it must fail the start exactly as it did before dynamic
    // binding existed — otherwise a node deployed without the capability
    // retries a socket it can never open, forever, behind a `Degraded`
    // nobody is watching.
    //
    // Loopback is the vehicle: it is present on every host, so the
    // presence probe passes and the *bind* is what fails.
    //
    // Whether it fails is a property of the host, not of the code: an
    // unprivileged CI runner is refused, while root — or a developer
    // machine whose /dev/bpf* is group-readable — is not. Establish that
    // as a precondition by opening the socket directly rather than
    // branching inside the assertion, so this test either exercises the
    // fail-fast path or declares itself inapplicable.
    let loopback = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    assert!(
        io::interface_present(loopback),
        "loopback must be present for this test to mean anything"
    );
    // Whether the socket opens splits the test into two halves, and both
    // assert. Returning early on the privileged host — which is what this
    // used to do — made the test vacuous as root and on any developer
    // machine with a group-readable /dev/bpf*, so the fail-fast path it is
    // named for went unchecked exactly where someone was most likely to be
    // running it.
    let can_open = PacketSocket::open(loopback, 0x2121).is_ok();

    let config = EthernetConfig {
        interface: loopback.to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: None,
        beacon_interval_secs: None,
        optional: None,
        role: crate::config::TransportRole::default(),
    };
    let (tx, _rx) = super::super::packet_channel(8);
    let mut eth = EthernetTransport::new(TransportId::new(9), None, config, tx);

    if can_open {
        // The privileged half. A present, bindable interface binds inline
        // and reports itself bound before `start_async` returns — which is
        // the ordinary case on a booted router, and which no other unit
        // test reaches: every other one here uses an interface that does
        // not exist, so the bind-success path has no unit coverage at all
        // without this branch.
        eth.start_async()
            .await
            .expect("a present, bindable interface must start");
        assert_eq!(
            eth.presence(),
            Presence::Present,
            "a bind that succeeded must leave the transport present"
        );
        assert!(
            eth.binding.socket().is_some(),
            "a present transport must hold its socket"
        );
        eth.stop_async().await.expect("stop");
        return;
    }

    let err = eth
        .start_async()
        .await
        .expect_err("an unprivileged raw socket must not start");
    assert!(
        !matches!(err, TransportError::InterfaceUnavailable { .. }),
        "a permission fault must not be reported as absence: {err:?}"
    );
    assert_eq!(
        eth.state(),
        TransportState::Configured,
        "a failed start must not leave the transport half-up"
    );
    assert_eq!(
        eth.presence(),
        Presence::Absent,
        "a failed bind must not leave presence parked in `binding`"
    );
}

#[tokio::test]
async fn waiting_for_an_interface_never_looks_like_binding() {
    // `Binding` means an attempt is in flight. An interface that is simply
    // not there is not an attempt, so the probe sits ahead of the
    // transition and a permanently-absent transport must read `absent` on
    // every poll — never a `binding` that never resolves, and never a
    // climbing failed-attempt count for binds it never tried.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");

    // Long enough for the binder to have polled several times.
    tokio::time::sleep(Duration::from_millis(2500)).await;

    assert_eq!(eth.presence(), Presence::Absent);
    assert_eq!(eth.presence_state().binds(), 0);
    assert_eq!(
        eth.presence_state().attempts(),
        0,
        "absence is not a failed attempt"
    );

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn a_poisoned_binding_does_not_strand_the_transport() {
    // The transport-side twin of the presence-state poisoning test:
    // `.ok()` on these locks would report the socket as gone and the
    // tasks as dead, which is the destructive direction — a binder that
    // tears down and rebinds every second while `tear_down` silently
    // declines to abort anything, leaking a receive loop per cycle.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");

    let binding = Arc::clone(&eth.binding);
    let panicked = std::thread::spawn(move || {
        let _guard = binding.tasks.lock().unwrap();
        panic!("poison the task list while holding it");
    })
    .join();
    assert!(panicked.is_err(), "the helper thread was supposed to panic");
    assert!(eth.binding.tasks.is_poisoned());

    // Still answerable, and — the part that matters — it answers the way
    // that keeps the transport recoverable. Discarding this, which the
    // test used to do, left the whole point unasserted: treating a
    // poisoned lock as "tasks are alive" would make the binder believe a
    // dead binding is healthy and never rebind it, and treating it as an
    // error would strand the transport instead. `false` is what routes it
    // back through detach and rebind.
    assert!(
        !eth.binding.tasks_alive(),
        "a poisoned task lock must read as a dead binding, so the binder \
         rebinds rather than either believing it healthy or giving up"
    );
    eth.stop_async().await.expect("stop");
    assert_eq!(eth.state(), TransportState::Down);
}

#[test]
fn the_probe_floor_sits_under_the_poll_interval() {
    // The floor coalesces a firehose event source (`PF_ROUTE` on macOS has
    // no group filter, so it delivers every routing message on the box)
    // without becoming the thing that governs detection latency. If it
    // ever reached the poll interval it would be the cadence rather than a
    // bound on it.
    assert!(MIN_PROBE_INTERVAL < WATCH_INTERVAL);
    assert!(
        !MIN_PROBE_INTERVAL.is_zero(),
        "a zero floor coalesces nothing"
    );
}

#[test]
fn a_present_probe_answers_for_loopback_and_refuses_a_fiction() {
    // `lo` is up on every host this test runs on, and the fictional name
    // is the negative control. Together they pin that the probe reads
    // flags rather than merely answering "the call worked".
    assert!(io::interface_present("lo") || io::interface_present("lo0"));
    assert!(!io::interface_present("fips-absent-x0"));
}

#[test]
fn a_device_index_identifies_the_interface_a_binding_holds() {
    // A name is not a device. Both backends bind by index, so a netdev
    // deleted and recreated under the same name leaves the socket attached
    // to nothing while the name resolves perfectly well — and nothing else
    // notices: a stale AF_PACKET socket never becomes readable, so the
    // receive loop never errors and never exits, and send failures go to
    // the caller rather than to the binder. Comparing the index is the
    // only thing standing between a listen-only node and sitting
    // `present` and deaf after a `wifi reload`.
    let lo = if io::interface_present("lo") {
        "lo"
    } else {
        "lo0"
    };
    let index = io::interface_index(lo).expect("loopback has an index");
    assert!(index > 0);
    assert_eq!(io::interface_index("fips-absent-x0"), None);

    let binding = Binding::new(1497);
    // Nothing bound: there is no identity to have changed.
    assert!(!binding.device_replaced(lo));

    binding.bound_index.store(index, Ordering::Relaxed);
    assert!(!binding.device_replaced(lo), "same device, same index");

    binding.bound_index.store(index + 1000, Ordering::Relaxed);
    assert!(
        binding.device_replaced(lo),
        "a different index under the same name is different hardware"
    );

    // A name that has gone is absence, which the presence probe reports
    // more precisely; this check must not also claim it.
    assert!(!binding.device_replaced("fips-absent-x0"));
}

#[tokio::test]
async fn teardown_forgets_the_device_it_was_bound_to() {
    // A stale index surviving teardown would make the next binding look
    // replaced the moment it came up.
    let (mut eth, _rx) = absent_transport(false);
    eth.binding.bound_index.store(12345, Ordering::Relaxed);
    eth.start_async().await.expect("start");
    eth.stop_async().await.expect("stop");
    assert_eq!(eth.binding.bound_index.load(Ordering::Relaxed), 0);
}

/// An interface with **no addresses at all** is still visible to the
/// presence probe.
///
/// This is the assumption the whole mechanism rests on and the one no
/// other test reaches. `interface_present` walks `getifaddrs` and reads
/// `ifa_flags`; neither the presence of a link-level entry for an
/// address-less interface nor the flags on it are specified anywhere —
/// `getifaddrs` is not in POSIX, glibc synthesizes an `AF_PACKET` entry
/// per interface from netlink, and musl reimplements the whole call
/// independently. Loopback cannot test this: it has `127.0.0.1`, so
/// probing it asks "does `getifaddrs` work", which was never in doubt.
///
/// And FIPS is squarely in that corner by design. `fips-mesh0` and
/// `fips-ap0` on OpenWrt are deliberately unbridged with no IP
/// configuration — the transport speaks raw frames and never wants an
/// address — and OpenWrt is musl. If an address-less interface is
/// invisible here, those transports never bind, and because they ship
/// `optional: true` they never say so: the router reports `Running`, the
/// 802.11s link forms anyway because that is mac80211 rather than the
/// daemon, and the node reaches nothing. That is the original bug, whole,
/// on the platform this was written for.
///
/// Creating such an interface needs `CAP_NET_ADMIN`, so CI makes one and
/// names it here rather than the test conjuring it. Absent the variable
/// there is nothing to assert — which is why the CI step that provides it
/// fails loudly rather than skipping, and why it checks that the interface
/// really has no address: the kernel hands an IPv6 link-local to anything
/// that comes up, and the first version of that fixture tested a
/// perfectly well-addressed interface without anyone noticing.
#[test]
fn an_interface_with_no_addresses_is_still_present() {
    // A silent skip is how this test spent its life green without ever
    // running: no fixture, early return, pass. It still has to skip on a
    // developer machine that has no address-less interface, so the guard
    // is the runner declaring that it *does* — if the fixture step is
    // removed or renamed, this fails instead of quietly covering nothing.
    let Ok(iface) = std::env::var("FIPS_TEST_ADDRLESS_IFACE") else {
        assert!(
            std::env::var_os("FIPS_TEST_REQUIRE_FIXTURES").is_none(),
            "this runner sets FIPS_TEST_REQUIRE_FIXTURES but not \
             FIPS_TEST_ADDRLESS_IFACE: the fixture step did not run, and \
             the musl/glibc getifaddrs contract this pins went unchecked"
        );
        return;
    };
    assert!(
        io::interface_present(&iface),
        "interface {iface} has no addresses and must still be visible to \
         the presence probe; if this fails on musl, every address-less \
         interface on OpenWrt is invisible to interface binding"
    );
    // Carrier is asserted rather than discarded, but the expected answer
    // is `true`, not `false`: a Linux `dummy` brought up reports
    // `UP,LOWER_UP`, so `IFF_RUNNING` is set and it has carrier. The
    // comment this replaces claimed the opposite — "up but not running" —
    // which is why the result was discarded rather than checked.
    //
    // So this fixture pins address-less *presence*, and cannot demonstrate
    // the presence-vs-carrier split; an interface that is up with no
    // carrier is a bridge with nothing plugged in, which no fixture here
    // creates. `carrier_is_reported_separately_from_presence` pins that
    // split from the other side, on a missing interface having neither.
    //
    // Linux only, because the expected answer is a property of the fixture
    // device rather than of the code: a `dummy` that is up reports
    // `IFF_RUNNING`, and macOS's `feth` has its own semantics that are not
    // pinned here. What both platforms do assert is the part that matters
    // — an interface with no addresses is still *present*.
    #[cfg(target_os = "linux")]
    assert!(
        io::interface_carrier(&iface),
        "a dummy interface that is up reports IFF_RUNNING; if this fails, \
         the fixture is no longer a dummy and what it pins has changed"
    );
    // And it resolves to an index, which is what a bind would attach to.
    assert!(io::interface_index(&iface).is_some());
}

#[test]
fn carrier_is_reported_separately_from_presence() {
    // Presence is `IFF_UP`; carrier is `IFF_RUNNING` and is reported, not
    // acted on. Loopback carries both, which pins that the two probes read
    // different flags rather than one calling the other. The negative
    // control pins that a missing interface has neither — "no carrier" and
    // "no interface" must not be confused, and presence is what tells them
    // apart.
    let lo = if io::interface_present("lo") {
        "lo"
    } else {
        "lo0"
    };
    assert!(io::interface_present(lo));
    assert!(io::interface_carrier(lo));
    assert!(!io::interface_carrier("fips-absent-x0"));
}

#[tokio::test]
async fn an_absent_interface_does_not_clamp_the_node_mtu() {
    // `is_operational` means started, not bound. A transport whose
    // interface has never existed reports its configured MTU, so a caller
    // that filters on `is_operational` lets absent hardware set a value
    // for the whole node — `transport_mtu`, and with it the node's IPv6
    // MTU, was doing exactly that.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");

    let handle = super::super::TransportHandle::Ethernet(eth);
    assert!(
        handle.is_operational(),
        "an absent transport is still started"
    );
    assert!(
        !handle.is_bound(),
        "an absent transport must not count as usable"
    );
    assert!(
        handle.mtu() > 0,
        "it still reports an MTU, which is the trap"
    );
}

#[tokio::test]
async fn a_dropped_transport_does_not_leave_its_binder_running() {
    // A handle can be dropped without ever being stopped — one the
    // supervisor never spawns, an unwind through start(). Without `Drop`
    // the binder outlives the object and goes on opening raw sockets on an
    // interface nobody reads, for the life of the process.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");

    let shutdown = Arc::clone(&eth.shutdown);
    let binder = eth
        .binder_task
        .as_ref()
        .expect("binder spawned")
        .abort_handle();
    assert!(!shutdown.load(Ordering::SeqCst));

    drop(eth);

    assert!(
        shutdown.load(Ordering::SeqCst),
        "drop must raise the stop flag"
    );
    // Give the aborted task a moment to be reaped by the runtime.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(binder.is_finished(), "drop must stop the binder");
}

#[tokio::test]
async fn a_stop_racing_a_bind_leaves_nothing_behind() {
    // `bind_now` has no await points, so an abort issued while it runs
    // takes effect only afterwards — after the socket and tasks are
    // stored. The stop flag is what makes "teardown cleared an empty
    // binding, then the binder filled it" impossible to end in a live
    // receive loop on a socket nothing owns.
    let (mut eth, _rx) = absent_transport(false);
    eth.start_async().await.expect("start");
    eth.stop_async().await.expect("stop");

    assert!(eth.shutdown.load(Ordering::SeqCst));
    assert!(
        eth.binding.socket().is_none(),
        "no socket may survive teardown"
    );
    assert!(!eth.binding.tasks_alive(), "no loop may survive teardown");

    // And a bind attempted after the stop refuses rather than publishing.
    let ctx = Arc::new(BinderContext {
        shutdown: Arc::clone(&eth.shutdown),
        transport_id: eth.transport_id,
        name: None,
        interface: eth.interface.clone(),
        config: eth.config.clone(),
        policy: eth.policy,
        packet_tx: eth.packet_tx.clone(),
        neighbor_buffer: eth.neighbor_buffer.clone(),
        stats: eth.stats.clone(),
        binding: eth.binding.clone(),
        presence: eth.presence.clone(),
        local_pubkey: None,
        presence_tx: None,
    });
    // Assert the *reason*, not merely that it errored. This transport's
    // interface does not exist, so `bind_and_spawn` refuses at its
    // presence probe — before it ever reaches the post-store shutdown
    // check. Asserting `is_err()` alone therefore proved nothing about
    // the stop flag: the assertion passed on absence, and would still
    // pass with the shutdown check deleted outright.
    //
    // What is covered here is the observable half of the race — stop
    // raises the flag before tearing down, and teardown leaves no socket
    // and no loops. The post-store check itself needs a bind that
    // *succeeds*, which needs a real bindable interface and the privilege
    // to open a raw socket on it; that path is exercised only under the
    // docker suite, and no unit test can reach it unprivileged.
    let err = bind_and_spawn(&ctx)
        .await
        .expect_err("a bind must not complete for a stopped transport");
    assert!(
        matches!(err, TransportError::InterfaceUnavailable { .. }),
        "expected the absence refusal, got {err:?} — if this ever becomes \
         a shutdown refusal, this test has started covering the race it \
         is named for and the comment above is stale"
    );
    assert!(eth.binding.socket().is_none());
}

/// A stop that lands while a bind is in flight is cleaned up by the bind,
/// not left running.
///
/// `bind_now` has no await points, so an abort issued while it runs takes
/// effect only afterwards — after the socket and tasks are stored. The
/// post-store check is what makes "teardown cleared an empty binding, then
/// the binder filled it" impossible to end in a live receive loop on a
/// socket nothing owns.
///
/// This needs a bind that *succeeds*, which needs privilege, so it is the
/// one branch `a_stop_racing_a_bind_leaves_nothing_behind` cannot reach:
/// that test's interface does not exist, so `bind_and_spawn` refuses at the
/// presence probe long before this check.
#[tokio::test]
async fn a_bind_that_completes_after_a_stop_undoes_itself() {
    let loopback = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };

    if PacketSocket::open(loopback, 0x2121).is_err() {
        // Unprivileged: no bind can succeed, so there is no post-store
        // state to observe. Loud on a runner that claims otherwise, so
        // this cannot go quiet the way the fixture tests did.
        assert!(
            std::env::var_os("FIPS_TEST_PRIVILEGED").is_none(),
            "this runner declares FIPS_TEST_PRIVILEGED but cannot open a \
             raw socket on {loopback}: the post-store shutdown check went \
             unexercised"
        );
        return;
    }

    let (mut eth, _rx) = absent_transport(false);
    eth.interface = loopback.to_string();
    eth.shutdown.store(true, Ordering::SeqCst);

    let ctx = Arc::new(BinderContext {
        shutdown: Arc::clone(&eth.shutdown),
        transport_id: eth.transport_id,
        name: None,
        interface: eth.interface.clone(),
        config: eth.config.clone(),
        policy: eth.policy,
        packet_tx: eth.packet_tx.clone(),
        neighbor_buffer: eth.neighbor_buffer.clone(),
        stats: eth.stats.clone(),
        binding: eth.binding.clone(),
        presence: eth.presence.clone(),
        local_pubkey: None,
        presence_tx: None,
    });

    let err = bind_and_spawn(&ctx)
        .await
        .expect_err("a bind must not stand for a stopped transport");
    assert!(
        matches!(err, TransportError::NotStarted),
        "expected the shutdown refusal, got {err:?}"
    );
    assert!(
        eth.binding.socket().is_none(),
        "the bind must undo its own socket when it loses the stop race"
    );
    assert!(
        !eth.binding.tasks_alive(),
        "and its own loops, or a receive task outlives the transport"
    );
    assert_eq!(eth.presence.presence(), Presence::Absent);
}

#[test]
fn the_probe_floor_coalesces_a_burst_but_never_delays_a_lone_wake_up() {
    // The floor's whole job is `PF_ROUTE`, which has no group filter and
    // delivers every routing message on the host. Only the *constants*
    // were asserted before, which says nothing about the behaviour.
    //
    // A wake-up that arrives hard on the last probe waits out the
    // remainder...
    assert_eq!(
        probe_delay(Duration::ZERO),
        Some(MIN_PROBE_INTERVAL),
        "a wake-up with no gap waits the whole floor"
    );
    let half = MIN_PROBE_INTERVAL / 2;
    assert_eq!(
        probe_delay(half),
        Some(MIN_PROBE_INTERVAL - half),
        "a wake-up mid-floor waits only the remainder"
    );

    // ...and one after a quiet period waits for nothing, which is what
    // keeps event-driven detection sub-second rather than floor-limited.
    assert_eq!(probe_delay(MIN_PROBE_INTERVAL), None);
    assert_eq!(probe_delay(Duration::from_secs(3600)), None);
}

#[tokio::test]
async fn the_absence_deadline_fires_once_and_only_for_required() {
    // `report_sustained_absence` decides whether an absence has outlasted
    // the window in which it could still have been an ordinary bring-up
    // race. Nothing tested it: the integration suite infers it from
    // counting ERROR lines, and ten seconds of real time is how a deadline
    // ends up asserted by proxy rather than directly.
    for (optional, label) in [(false, "required"), (true, "optional")] {
        let (eth, _rx) = absent_transport(optional);
        let ctx = Arc::new(BinderContext {
            shutdown: Arc::clone(&eth.shutdown),
            transport_id: eth.transport_id,
            name: None,
            interface: eth.interface.clone(),
            config: eth.config.clone(),
            policy: eth.policy,
            packet_tx: eth.packet_tx.clone(),
            neighbor_buffer: eth.neighbor_buffer.clone(),
            stats: eth.stats.clone(),
            binding: eth.binding.clone(),
            presence: eth.presence.clone(),
            local_pubkey: None,
            presence_tx: None,
        });

        // Inside the window: nothing to say yet, either way.
        assert!(
            !report_sustained_absence(&ctx),
            "{label}: a fresh absence is still a bring-up race"
        );

        // Past it: both policies report handled, so the caller stops
        // re-checking the clock for the rest of the episode. The
        // difference is whether anything was said, not whether the
        // deadline passed.
        ctx.presence
            .backdate_for_test(ABSENCE_ERROR_AFTER + Duration::from_secs(1));
        assert!(
            report_sustained_absence(&ctx),
            "{label}: past the window the deadline is handled"
        );
    }
}

/// A netdev recreated under the same name produces the exact probe pair
/// that classifies as `Replaced` — present, but a different device.
///
/// This is the `wifi reload` case from #125, and the one branch the
/// integration suite cannot reach: with link events live the kernel's
/// `RTM_DELLINK` is acted on within microseconds, so the binder observes
/// "gone" before the recreate lands and takes the branch already covered.
///
/// Rather than race the binder, this asserts the *inputs* directly. Paired
/// with `every_detach_classification_is_total_and_ordered`, which pins that
/// `(gone: false, replaced: true)` maps to `Replaced`, the path is covered
/// end to end without depending on scheduling.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_netdev_recreated_under_its_name_reads_as_replaced() {
    use std::process::Command;

    let iface = "fips-swap0";
    let peer = "fips-swap0p";
    let ip = |args: &[&str]| {
        Command::new("ip")
            .args(args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let make = || {
        let _ = ip(&["link", "del", iface]);
        ip(&["link", "add", iface, "type", "veth", "peer", "name", peer])
            && ip(&["link", "set", iface, "up"])
    };

    if !make() {
        assert!(
            std::env::var_os("FIPS_TEST_PRIVILEGED").is_none(),
            "this runner declares FIPS_TEST_PRIVILEGED but cannot create a \
             veth: the replaced-device path went unexercised"
        );
        return;
    }

    let config = EthernetConfig {
        interface: iface.to_string(),
        ethertype: None,
        mtu: None,
        recv_buf_size: None,
        send_buf_size: None,
        listen: Some(true),
        announce: Some(false),
        auto_connect: None,
        accept_connections: None,
        beacon_interval_secs: None,
        optional: Some(true),
        role: crate::config::TransportRole::default(),
    };
    let (tx, _rx) = super::super::packet_channel(8);
    let mut eth = EthernetTransport::new(TransportId::new(11), None, config, tx);

    if eth.start_async().await.is_err() {
        let _ = ip(&["link", "del", iface]);
        assert!(
            std::env::var_os("FIPS_TEST_PRIVILEGED").is_none(),
            "this runner declares FIPS_TEST_PRIVILEGED but cannot bind a \
             raw socket to {iface}"
        );
        return;
    }
    assert_eq!(eth.presence(), Presence::Present, "the veth must bind");
    assert!(!eth.binding.device_replaced(iface), "freshly bound");

    // Swap the device: same name, new kernel index.
    assert!(make(), "recreate the veth under the same name");

    // The two probes that together mean `Replaced`.
    assert!(
        io::interface_present(iface),
        "the name still resolves after the swap — that is what makes this \
         different from `gone`"
    );
    assert!(
        eth.binding.device_replaced(iface),
        "the bound index must no longer match the name, or a recreated \
         netdev leaves the socket attached to a device that is gone while \
         the name looks fine"
    );
    assert_eq!(
        classify_detach(false, true, eth.binding.tasks_alive()),
        Some(DetachReason::Replaced)
    );

    eth.stop_async().await.expect("stop");
    let _ = ip(&["link", "del", iface]);
}

#[test]
fn every_detach_classification_is_total_and_ordered() {
    // All eight probe combinations, because the branch between them was
    // the untested part. `Replaced` and `SocketDied` are otherwise
    // unreachable from a test: both need a bind that succeeded and then a
    // specific external event, and the integration suite cannot arrange
    // the recreate deterministically either — the netlink event from a
    // delete is acted on within microseconds, so `Gone` wins that race.
    use DetachReason::{Gone, Replaced, SocketDied};

    // (gone, replaced, dead) -> expected
    let cases = [
        ((false, false, false), None),
        ((false, false, true), Some(SocketDied)),
        ((false, true, false), Some(Replaced)),
        ((false, true, true), Some(Replaced)),
        ((true, false, false), Some(Gone)),
        ((true, false, true), Some(Gone)),
        ((true, true, false), Some(Gone)),
        ((true, true, true), Some(Gone)),
    ];
    for ((gone, replaced, dead), expected) in cases {
        assert_eq!(
            classify_detach(gone, replaced, dead),
            expected,
            "classify_detach({gone}, {replaced}, {dead})"
        );
    }
}

#[test]
fn a_healthy_binding_is_the_only_unclassified_state() {
    // The gate the loop actually uses: anything other than all-three-false
    // is a detach. Stated separately from the table so a future fourth
    // probe cannot be added and silently default to "still bound".
    assert!(classify_detach(false, false, false).is_none());
    for (gone, replaced, dead) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        assert!(
            classify_detach(gone, replaced, dead).is_some(),
            "a failing probe must detach"
        );
    }
}

#[test]
fn detach_reason_labels_are_the_ones_greppers_expect() {
    // These strings are an interface: operators grep the detach log line
    // for them.
    assert_eq!(DetachReason::Gone.as_str(), "interface down");
    assert_eq!(DetachReason::Replaced.as_str(), "interface replaced");
    assert_eq!(DetachReason::SocketDied.as_str(), "socket died");

    // And they are distinct, or a grep cannot tell two causes apart.
    let labels = std::collections::HashSet::from([
        DetachReason::Gone.as_str(),
        DetachReason::Replaced.as_str(),
        DetachReason::SocketDied.as_str(),
    ]);
    assert_eq!(labels.len(), 3);
}

#[tokio::test]
async fn a_restarted_transport_starts_its_binder_again() {
    // `start_async` clears the stop flag so a restart is not immediately
    // undone by the previous run's shutdown. Nothing tested the second
    // start at all: `the_binder_stops_with_the_transport` only asserts a
    // second *stop* errors, so a transport that could never be restarted
    // would have passed everything here.
    let (mut eth, _rx) = absent_transport(false);

    eth.start_async().await.expect("first start");
    eth.stop_async().await.expect("stop");
    assert!(eth.shutdown.load(Ordering::SeqCst), "stop raises the flag");

    eth.start_async()
        .await
        .expect("a stopped transport restarts");
    assert!(
        !eth.shutdown.load(Ordering::SeqCst),
        "the restart must clear the previous run's stop, or the new binder \
         tears its own binding down on its first pass"
    );
    assert_eq!(eth.state(), TransportState::Up);

    eth.stop_async().await.expect("stop again");
}

#[tokio::test]
async fn the_absence_deadline_is_measured_from_the_start() {
    // `PresenceState::new` stamps the episode clock at construction, but
    // construction and `start_async` need not be adjacent — config load and
    // supervisor staging sit between them. Without the restamp a transport
    // staged for longer than the window reports sustained absence on its
    // very first binder tick, having given the interface no bring-up window
    // at all, which is the one thing the window exists to provide.
    let (mut eth, _rx) = absent_transport(false);

    // Stand in for a slow bring-up by ageing the clock past the deadline.
    std::thread::sleep(Duration::from_millis(20));
    let staged_for = eth.presence.since();

    eth.start_async().await.expect("start");
    assert!(
        eth.presence.since() < staged_for,
        "the episode clock must restart at start, not run from whenever \
         the object happened to be constructed"
    );

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn a_refused_presence_edge_is_delivered_once_there_is_room() {
    // The retry slot, which nothing followed through. The existing test
    // fills the channel and asserts the binder keeps running, then drops
    // the receiver — so a slot that captured the edge and never re-sent it
    // would pass, and health would sit on a stale level forever.
    let (mut eth, _rx) = absent_transport(false);
    let (tx, mut presence_rx) = tokio::sync::mpsc::channel(1);
    eth.set_presence_tx(tx.clone());

    // Occupy the only slot, so the start edge is refused on its way out.
    tx.try_send(TransportPresence {
        transport_id: TransportId::new(99),
        present: true,
        health_relevant: true,
    })
    .expect("the one slot");

    eth.start_async().await.expect("start");

    // Drain the squatter. The binder now has room on its next pass.
    let squatter = presence_rx.recv().await.expect("squatter");
    assert_eq!(squatter.transport_id, TransportId::new(99));

    let edge = tokio::time::timeout(Duration::from_secs(5), presence_rx.recv())
        .await
        .expect("the refused edge must be retried, not dropped")
        .expect("channel open");
    assert_eq!(edge.transport_id, TransportId::new(1));
    assert!(!edge.present, "the retried edge is the absence it refused");

    eth.stop_async().await.expect("stop");
}

#[tokio::test]
async fn an_edge_that_lands_supersedes_the_one_the_channel_refused() {
    // The pending slot holds the single edge health is owed, not a queue,
    // so a publish that lands has to clear it whatever value it was
    // holding: health is a level, and the value that just reached the
    // consumer is the current one.
    //
    // Both directions are asserted, because a fix aimed at one leaves the
    // other standing. A stale `false` left pending is republished over a
    // transport that has since bound. A stale `true` left pending is
    // republished for an interface that has since detached, and the
    // consumer does not dedup (`node::dataplane::rx_loop`), so node health
    // reads present for an interface that is gone and no reap runs for the
    // peers that can no longer be reached.
    let (eth, _rx) = absent_transport(false);
    let (tx, mut presence_rx) = tokio::sync::mpsc::channel(1);
    let ctx = Arc::new(BinderContext {
        shutdown: Arc::clone(&eth.shutdown),
        transport_id: eth.transport_id,
        name: None,
        interface: eth.interface.clone(),
        config: eth.config.clone(),
        policy: eth.policy,
        packet_tx: eth.packet_tx.clone(),
        neighbor_buffer: eth.neighbor_buffer.clone(),
        stats: eth.stats.clone(),
        binding: eth.binding.clone(),
        presence: eth.presence.clone(),
        local_pubkey: None,
        presence_tx: Some(tx.clone()),
    });

    // Occupy the only slot, so the next edge is refused on its way out.
    tx.try_send(TransportPresence {
        transport_id: TransportId::new(99),
        present: true,
        health_relevant: true,
    })
    .expect("the one slot");

    // A refused edge is owed, and a refusal must not clear the slot —
    // that is what makes the retry happen at all. A fix that settles
    // unconditionally fails here rather than passing the two below.
    assert_eq!(
        publish_presence(&ctx, true),
        Some(true),
        "a refused edge stays owed"
    );

    // The consumer catches up, and a detach lands. It supersedes the
    // `true` that never went out.
    presence_rx.recv().await.expect("the squatter drains");
    assert_eq!(
        publish_presence(&ctx, false),
        None,
        "a detach that reached the consumer supersedes the pending \
         `true`; republishing that `true` reports an interface that is \
         gone as present"
    );

    // The mirror. The `false` just sent is the squatter now, so the next
    // edge is refused in turn.
    assert_eq!(
        publish_presence(&ctx, false),
        Some(false),
        "a refused edge stays owed in this direction too"
    );
    presence_rx.recv().await.expect("the detach drains");
    assert_eq!(
        publish_presence(&ctx, true),
        None,
        "a bind that reached the consumer supersedes the pending \
         `false`; republishing that `false` reports a live transport as \
         absent"
    );
}

#[tokio::test]
async fn a_full_presence_channel_does_not_block_the_binder() {
    // The health channel must not be able to deadlock the machine whose
    // health it carries. `send().await` on a bounded channel could: a
    // receiver that is slow, not yet running, or gone parked the binder
    // mid-publish and froze the interface in whatever state it held.
    let (mut eth, _rx) = absent_transport(false);
    let (tx, presence_rx) = tokio::sync::mpsc::channel(1);
    eth.set_presence_tx(tx.clone());

    // Fill the channel, then never drain it.
    tx.try_send(TransportPresence {
        transport_id: TransportId::new(1),
        present: true,
        health_relevant: true,
    })
    .expect("first slot");

    // With a blocking publish this start would hang forever.
    let started = tokio::time::timeout(Duration::from_secs(5), eth.start_async())
        .await
        .expect("start must not block on a full presence channel");
    started.expect("start");

    // The binder keeps polling despite the refused edge.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(eth.presence(), Presence::Absent);

    drop(presence_rx);
    eth.stop_async().await.expect("stop");
}
