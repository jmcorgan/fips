//! Tests for `../mod.rs`, the platform-neutral logic of the macOS backend.

use super::*;
use crate::transport::ble::io::{BleAcceptor, BleIo, BleStream};
use crate::transport::ble::io_radio::{BleRadio, BleRadioSlot, RadioIo};
use std::sync::Mutex;
use std::sync::mpsc;

// --- address mapping -------------------------------------------------

#[test]
fn a_peer_maps_to_the_same_address_every_time() {
    let id = *b"\x12\x34\x56\x78\x9a\xbc\xde\xf0\x0f\xed\xcb\xa9\x87\x65\x43\x21";
    assert_eq!(peer_addr(id), peer_addr(id));
    assert_eq!(peer_addr(id).adapter, RADIO_ADAPTER);
}

/// Pinned, because the mapping must not drift between releases: after an
/// upgrade every peer would reappear under a new address, and the
/// learned-PSM and cooldown state keyed on the old one would be lost.
#[test]
fn the_mapping_is_pinned() {
    let id: [u8; 16] = std::array::from_fn(|i| i as u8);
    assert_eq!(peer_addr(id).device, [0x7E, 0x84, 0xDC, 0x94, 0x77, 0x85]);
}

/// Config validation names the CoreBluetooth adapter without access to
/// this module; the two must agree.
#[test]
fn config_names_the_radio_adapter() {
    assert_eq!(crate::config::Config::COREBLUETOOTH_ADAPTER, RADIO_ADAPTER);
}

#[test]
fn a_uuid_string_parses_to_its_bytes() {
    assert_eq!(
        parse_uuid("00010203-0405-0607-0809-0A0B0C0D0E0F"),
        Some(std::array::from_fn(|i| i as u8))
    );
    assert_eq!(
        parse_uuid(&FIPS_SERVICE_UUID.to_lowercase()).map(u128::from_be_bytes),
        Some(0x9c90_b790_2cc5_42c0_9f87_c9cc_4064_8f4c)
    );
}

#[test]
fn a_malformed_uuid_string_does_not_parse() {
    assert_eq!(parse_uuid(""), None);
    assert_eq!(parse_uuid("00010203-0405-0607-0809-0A0B0C0D0E"), None);
    assert_eq!(parse_uuid("000102030405060708090A0B0C0D0E0F"), None);
    assert_eq!(parse_uuid("0G010203-0405-0607-0809-0A0B0C0D0E0F"), None);
}

#[test]
fn distinct_peers_map_to_distinct_addresses() {
    let a = peer_addr([1; 16]);
    let mut other = [1; 16];
    other[15] = 2;
    assert_ne!(a, peer_addr(other));
}

#[test]
fn a_mapped_address_is_locally_administered_unicast() {
    for seed in [0u8, 1, 0x55, 0xFF] {
        let device = peer_addr([seed; 16]).device;
        assert_eq!(device[0] & 0x02, 0x02, "locally administered");
        assert_eq!(device[0] & 0x01, 0x00, "unicast");
    }
}

// --- UUID handling ---------------------------------------------------

#[test]
fn the_psm_key_is_recognised_in_short_and_expanded_form() {
    assert!(is_psm_service_data_key(&[0x9C, 0x90]));
    let mut expanded = [0u8; 16];
    expanded[2..4].copy_from_slice(&[0x9C, 0x90]);
    expanded[4..].copy_from_slice(&BASE_UUID_TAIL);
    assert!(is_psm_service_data_key(&expanded));
}

#[test]
fn other_uuids_are_not_the_psm_key() {
    assert!(
        !is_psm_service_data_key(&[0x90, 0x9C]),
        "byte order matters"
    );
    assert!(!is_psm_service_data_key(&[0x18, 0x0F]));
    // The FIPS service UUID itself starts 9C90 but is not base-range.
    let fips: Vec<u8> = (0..16)
        .map(|i| {
            u8::from_str_radix(&FIPS_SERVICE_UUID.replace('-', "")[i * 2..i * 2 + 2], 16).unwrap()
        })
        .collect();
    assert!(!is_psm_service_data_key(&fips));
    assert!(!is_psm_service_data_key(&[0x9C]));
}

#[test]
fn the_service_uuid_matches_the_one_bluez_advertises() {
    assert_eq!(
        u128::from_str_radix(&FIPS_SERVICE_UUID.replace('-', ""), 16).unwrap(),
        0x9c90_b790_2cc5_42c0_9f87_c9cc_4064_8f4c
    );
}

// --- dial PSM decision -----------------------------------------------

/// A peer that advertised its PSM is dialled straight away, with no GATT
/// round trip.
#[test]
fn an_advertised_psm_skips_gatt() {
    let plan = DialPlan::new(0x00C1, Some(0x00C1));
    assert_eq!(plan.on_connected(), DialStep::Open(0x00C1));
}

/// The transport may have forgotten a refused advertised PSM and fallen
/// back; what it asks for is what is dialled.
#[test]
fn an_advertised_psm_still_dials_what_the_transport_asked_for() {
    let plan = DialPlan::new(0x0085, Some(0x00C1));
    assert_eq!(plan.on_connected(), DialStep::Open(0x0085));
}

/// The Mac ↔ Mac path: no PSM in the advert, so it is read over GATT and
/// the read value wins over the requested fallback.
#[test]
fn no_advertised_psm_reads_it_over_gatt() {
    let plan = DialPlan::new(0x0085, None);
    assert_eq!(plan.on_connected(), DialStep::DiscoverService);
    assert_eq!(plan.on_service(true), DialStep::DiscoverCharacteristic);
    assert_eq!(plan.on_characteristic(true), DialStep::ReadPsm);
    assert_eq!(
        plan.on_psm_read(Some(&psm::encode_psm(0x00C3))),
        DialStep::Open(0x00C3)
    );
}

/// A legacy UUID-only advertiser serves no FIPS GATT service.
#[test]
fn a_peer_without_the_service_is_dialled_at_the_requested_psm() {
    let plan = DialPlan::new(0x0085, None);
    assert_eq!(plan.on_service(false), DialStep::Open(0x0085));
}

#[test]
fn a_service_without_the_characteristic_falls_back() {
    let plan = DialPlan::new(0x0085, None);
    assert_eq!(plan.on_characteristic(false), DialStep::Open(0x0085));
}

#[test]
fn a_failed_read_falls_back() {
    let plan = DialPlan::new(0x0085, None);
    assert_eq!(plan.on_psm_read(None), DialStep::Open(0x0085));
}

#[test]
fn a_malformed_or_zero_read_falls_back() {
    let plan = DialPlan::new(0x0085, None);
    assert_eq!(plan.on_psm_read(Some(&[0xC3])), DialStep::Open(0x0085));
    assert_eq!(plan.on_psm_read(Some(&[0, 0])), DialStep::Open(0x0085));
}

/// A number outside the LE dynamic range is no PSM, whoever serves it.
#[test]
fn a_read_outside_the_dynamic_range_falls_back() {
    let plan = DialPlan::new(0x0085, None);
    for psm in [0x0100, 0x007F] {
        assert_eq!(
            plan.on_psm_read(Some(&psm::encode_psm(psm))),
            DialStep::Open(0x0085),
            "{psm:#06x}"
        );
    }
}

// --- advert throttling -----------------------------------------------

#[test]
fn an_unchanged_advert_is_passed_once_per_interval() {
    let mut t = AdvertThrottle::new(Duration::from_secs(1));
    let a = peer_addr([7; 16]);
    let t0 = Instant::now();
    assert!(t.admit(&a, Some(0x00C1), t0));
    assert!(!t.admit(&a, Some(0x00C1), t0 + Duration::from_millis(500)));
    assert!(t.admit(&a, Some(0x00C1), t0 + Duration::from_millis(1000)));
}

/// A restarted peer re-advertises on a new PSM. Holding that back for the
/// rest of the interval would have the transport dial the dead one.
#[test]
fn a_changed_psm_is_passed_at_once() {
    let mut t = AdvertThrottle::new(Duration::from_secs(1));
    let a = peer_addr([7; 16]);
    let t0 = Instant::now();
    assert!(t.admit(&a, Some(0x00C1), t0));
    assert!(t.admit(&a, Some(0x00C5), t0 + Duration::from_millis(10)));
    assert!(t.admit(&a, None, t0 + Duration::from_millis(20)));
}

#[test]
fn peers_are_throttled_independently() {
    let mut t = AdvertThrottle::new(Duration::from_secs(1));
    let t0 = Instant::now();
    assert!(t.admit(&peer_addr([1; 16]), None, t0));
    assert!(t.admit(&peer_addr([2; 16]), None, t0));
}

#[test]
fn quiet_peers_are_swept() {
    let mut t = AdvertThrottle::new(Duration::from_secs(1));
    let t0 = Instant::now();
    for i in 0..THROTTLE_SWEEP_THRESHOLD {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        t.admit(&peer_addr(id), None, t0);
    }
    t.admit(&peer_addr([0xEE; 16]), None, t0 + Duration::from_secs(3600));
    assert_eq!(t.last.len(), 1);
}

// --- stream pumps ----------------------------------------------------

/// A radio that does nothing; the pumps only touch the bridge.
struct IdleRadio;

impl BleRadio for IdleRadio {
    fn listen(&self) -> u16 {
        0x00C1
    }
    fn connect(&self, _: i64, _: &BleAddr, _: u16) {}
    fn start_advertising(&self, _: u16) {}
    fn stop_advertising(&self) {}
    fn start_scanning(&self) {}
    fn stop_scanning(&self) {}
    fn close_channel(&self, _: i64) {}
}

/// Reads chunks fed by the test; the end of the feed is end of stream.
struct FedReader(mpsc::Receiver<Vec<u8>>);

impl ChannelRead for FedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.recv() {
            Ok(chunk) => {
                buf[..chunk.len()].copy_from_slice(&chunk);
                Ok(chunk.len())
            }
            Err(_) => Ok(0),
        }
    }
}

/// Accepts at most `per_write` bytes per call, like a byte stream with
/// little room, and records what it was given.
struct ShortWriter {
    per_write: usize,
    out: Arc<Mutex<Vec<u8>>>,
}

impl ChannelWrite for ShortWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(self.per_write);
        self.out.lock().unwrap().extend_from_slice(&data[..n]);
        Ok(n)
    }
}

async fn accepted_channel() -> (
    Arc<BleRadioBridge>,
    i64,
    crate::transport::ble::io_radio::RadioStream,
) {
    let bridge = BleRadioBridge::new(Arc::new(IdleRadio));
    let slot = Arc::new(BleRadioSlot::new());
    slot.install(Arc::clone(&bridge));
    let io = RadioIo::new(slot);
    let (mut acceptor, _) = io.listen(0x0085).await.unwrap();
    let ch_id = bridge.deliver_inbound(peer_addr([3; 16]), 512, 512);
    let stream = acceptor.accept().await.unwrap();
    (bridge, ch_id, stream)
}

#[tokio::test(flavor = "multi_thread")]
async fn pumps_carry_bytes_both_ways_and_write_short_writes_whole() {
    let (bridge, ch_id, stream) = accepted_channel().await;
    let (feed, rx) = mpsc::channel();
    let out = Arc::new(Mutex::new(Vec::new()));
    spawn_pumps(
        Arc::clone(&bridge),
        ch_id,
        FedReader(rx),
        ShortWriter {
            per_write: 3,
            out: Arc::clone(&out),
        },
        512,
    )
    .unwrap();

    feed.send(b"inbound".to_vec()).unwrap();
    let mut buf = [0u8; 64];
    let n = stream.recv(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"inbound");

    stream.send(b"outbound bytes").await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while out.lock().unwrap().len() < 14 {
        assert!(Instant::now() < deadline, "writer never finished");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(out.lock().unwrap().as_slice(), b"outbound bytes");
}

/// The platform stream ending is the peer closing: the transport must see
/// end of stream, not a link that has merely gone quiet.
#[tokio::test(flavor = "multi_thread")]
async fn the_stream_ending_reads_as_end_of_stream() {
    let (bridge, ch_id, stream) = accepted_channel().await;
    let (feed, rx) = mpsc::channel::<Vec<u8>>();
    spawn_pumps(
        Arc::clone(&bridge),
        ch_id,
        FedReader(rx),
        ShortWriter {
            per_write: 64,
            out: Arc::default(),
        },
        512,
    )
    .unwrap();

    drop(feed);
    let mut buf = [0u8; 8];
    assert_eq!(stream.recv(&mut buf).await.unwrap(), 0);
    assert!(!bridge.channel_open(ch_id));
}

/// Dropping the stream must stop the writer rather than leave it polling
/// a dead channel for the life of the process.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_stream_stops_the_writer() {
    let (bridge, ch_id, stream) = accepted_channel().await;
    let (_feed, rx) = mpsc::channel::<Vec<u8>>();
    spawn_pumps(
        Arc::clone(&bridge),
        ch_id,
        FedReader(rx),
        ShortWriter {
            per_write: 64,
            out: Arc::default(),
        },
        512,
    )
    .unwrap();

    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(5);
    // The writer holds the bridge; once it exits only the test's own
    // handle and the reader's remain.
    while Arc::strong_count(&bridge) > 2 {
        assert!(Instant::now() < deadline, "writer still running");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A writer that cannot make progress fails the channel instead of
/// spinning on it.
#[test]
fn a_zero_length_write_is_an_error() {
    struct Stuck;
    impl ChannelWrite for Stuck {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Ok(0)
        }
    }
    assert_eq!(
        write_all(&mut Stuck, b"x").unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
}

// --- L2CAP listener ----------------------------------------------------

/// A listener published and up.
fn listener_up(psm: u16) -> Listener {
    let mut l = Listener::default();
    assert!(l.wants_publish());
    assert!(l.begin().is_empty());
    assert_eq!(
        l.on_published(psm, true),
        PublishOutcome::Up { psm, failures: 0 }
    );
    l
}

/// The leak that exhausted bluetoothd: a power cycle must not forget a
/// PSM, but unpublish it before the next publish.
#[test]
fn a_power_cycle_unpublishes_the_old_psm_before_publishing_again() {
    let mut l = listener_up(194);
    l.power_off();
    assert_eq!(l.published(), None);
    assert!(l.wants_publish());
    assert_eq!(l.begin(), vec![194]);
    assert_eq!(
        l.on_published(195, true),
        PublishOutcome::Up {
            psm: 195,
            failures: 0
        }
    );
    l.power_off();
    assert_eq!(l.begin(), vec![195]);
    // Each one is unpublished once.
    assert!(l.take_stale().is_empty());
}

/// Power cycles with no publish in between keep every PSM.
#[test]
fn stale_psms_accumulate_until_a_publish() {
    let mut l = listener_up(200);
    l.power_off();
    l.power_off();
    assert_eq!(l.begin(), vec![200]);
}

/// A publish answered after the power-off that abandoned it: its PSM is
/// held by bluetoothd all the same.
#[test]
fn a_late_publish_answer_is_stale() {
    let mut l = Listener::default();
    l.begin();
    l.power_off();
    assert_eq!(l.on_published(201, true), PublishOutcome::Stray);
    assert_eq!(l.published(), None);
    assert!(l.wants_publish());
    assert_eq!(l.begin(), vec![201]);
}

/// While a publish is in flight nothing publishes again.
#[test]
fn one_publish_at_a_time() {
    let mut l = Listener::default();
    l.begin();
    assert!(!l.wants_publish());
    assert!(!l.may_republish());
}

/// Failures warn once, then only every `PUBLISH_WARN_EVERY`, and ask for
/// a new manager every `PUBLISH_RECREATE_AFTER`.
#[test]
fn repeated_failures_are_rate_limited_and_recreate_the_manager() {
    let mut l = Listener::default();
    let mut warned = Vec::new();
    let mut recreated = Vec::new();
    for _ in 0..PUBLISH_WARN_EVERY {
        if l.published().is_none() {
            l.begin();
        } else {
            assert!(l.may_republish());
            l.begin();
        }
        match l.on_published(0, false) {
            PublishOutcome::Failed {
                failures,
                warn,
                recreate,
            } => {
                if warn {
                    warned.push(failures);
                }
                if recreate {
                    recreated.push(failures);
                }
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(l.published(), Some(0));
        assert_eq!(l.psm(), None);
    }
    assert_eq!(warned, vec![1, PUBLISH_WARN_EVERY]);
    assert_eq!(
        recreated.len() as u32,
        PUBLISH_WARN_EVERY / PUBLISH_RECREATE_AFTER
    );
    assert_eq!(recreated[0], PUBLISH_RECREATE_AFTER);

    // Success reports how many failures it ended, and resets the count.
    l.begin();
    assert_eq!(
        l.on_published(192, true),
        PublishOutcome::Up {
            psm: 192,
            failures: PUBLISH_WARN_EVERY
        }
    );
    l.power_off();
    l.begin();
    assert!(matches!(
        l.on_published(0, false),
        PublishOutcome::Failed {
            failures: 1,
            warn: true,
            ..
        }
    ));
}

/// A replaced manager publishes again on power-on, while the failed
/// listener keeps the radio reported up meanwhile.
#[test]
fn a_replaced_manager_publishes_on_power_on() {
    let mut l = Listener::default();
    l.begin();
    l.on_published(0, false);
    assert!(!l.wants_publish());
    l.manager_replaced();
    assert_eq!(l.published(), Some(0));
    assert!(l.wants_publish());
    l.begin();
    assert!(!l.wants_publish());
    assert_eq!(
        l.on_published(193, true),
        PublishOutcome::Up {
            psm: 193,
            failures: 1
        }
    );
}

/// Only one delayed retry is outstanding at a time.
#[test]
fn retries_do_not_stack() {
    let mut l = Listener::default();
    assert!(l.schedule_retry());
    assert!(!l.schedule_retry());
    l.retry_fired();
    assert!(l.schedule_retry());
}

/// A power-on after an abandoned publish waits for its answer; a
/// success's PSM is unpublished before the next publish, which is then
/// the one the next answer belongs to.
#[test]
fn an_abandoned_publish_answered_during_the_hold_is_unpublished_before_the_next() {
    let mut l = Listener::default();
    assert!(l.begin().is_empty());
    l.power_off();
    assert!(!l.wants_publish());
    let hold = l.begin_hold().expect("a hold begins");
    assert_eq!(l.begin_hold(), None);
    assert!(!l.wants_publish());
    assert_eq!(l.on_published(201, true), PublishOutcome::Stray);
    assert!(l.wants_publish());
    // The hold's timer firing after the answer changes nothing.
    assert!(!l.end_hold(hold));
    assert!(l.wants_publish());
    assert_eq!(l.begin(), vec![201]);
    assert_eq!(
        l.on_published(202, true),
        PublishOutcome::Up {
            psm: 202,
            failures: 0
        }
    );
    assert!(!l.end_hold(hold));
    assert_eq!(l.psm(), Some(202));
    assert!(l.take_stale().is_empty());
}

/// An abandoned publish's error ends the hold and is not counted as a
/// failure of the publish after it.
#[test]
fn an_abandoned_publish_failing_during_the_hold_ends_it_without_a_failure() {
    let mut l = Listener::default();
    l.begin();
    l.power_off();
    assert!(l.begin_hold().is_some());
    assert!(!l.wants_publish());
    assert_eq!(l.on_published(0, false), PublishOutcome::Stray);
    assert_eq!(l.published(), None);
    assert!(l.wants_publish());
    assert!(l.begin().is_empty());
    assert_eq!(
        l.on_published(202, true),
        PublishOutcome::Up {
            psm: 202,
            failures: 0
        }
    );
}

/// With no answer, the hold ends when its time is up, and the publish
/// goes ahead.
#[test]
fn the_hold_ends_when_its_time_is_up_with_no_answer() {
    let mut l = Listener::default();
    l.begin();
    l.power_off();
    let hold = l.begin_hold().expect("a hold begins");
    assert!(!l.wants_publish());
    assert!(l.end_hold(hold));
    assert!(l.wants_publish());
    assert!(l.begin().is_empty());
    assert_eq!(
        l.on_published(203, true),
        PublishOutcome::Up {
            psm: 203,
            failures: 0
        }
    );
}

/// A power-off during a hold, still unanswered, holds again at the next
/// power-on, and the earlier hold's timer does not end the new one.
#[test]
fn a_power_off_during_the_hold_starts_a_new_one() {
    let mut l = Listener::default();
    l.begin();
    l.power_off();
    let first = l.begin_hold().expect("a hold begins");
    l.power_off();
    assert!(!l.wants_publish());
    assert!(!l.end_hold(first));
    assert!(!l.wants_publish());
    let second = l.begin_hold().expect("a new hold begins");
    assert_ne!(first, second);
    assert!(!l.end_hold(first));
    assert!(!l.wants_publish());
    assert!(l.end_hold(second));
    assert!(l.wants_publish());
}

/// A power-off with nothing in flight publishes at once on power-on.
#[test]
fn a_power_off_with_no_publish_in_flight_does_not_hold() {
    let mut l = listener_up(194);
    l.power_off();
    assert_eq!(l.begin_hold(), None);
    assert!(l.wants_publish());
}

/// A publish begun while one is abandoned ends the wait, so a later
/// clean power-off does not hold.
#[test]
fn a_publish_begun_while_abandoned_leaves_no_hold_behind() {
    let mut l = Listener::default();
    l.begin();
    l.power_off();
    l.begin();
    assert_eq!(
        l.on_published(202, true),
        PublishOutcome::Up {
            psm: 202,
            failures: 0
        }
    );
    l.power_off();
    assert!(l.wants_publish());
    assert_eq!(l.begin_hold(), None);
}
