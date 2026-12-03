//! Tests for `../corebluetooth.rs` (macOS only). The hardware tests are
//! ignored and run only on a Mac.

use super::*;

/// The characteristic UUID `psm` specifies must be the one CoreBluetooth
/// itself names, or a Mac would serve and look for its PSM somewhere no
/// other Apple stack does.
#[test]
fn the_psm_characteristic_is_apples() {
    let apple = unsafe { objc2_core_bluetooth::CBUUIDL2CAPPSMCharacteristicString };
    assert_eq!(
        apple.to_string().to_uppercase(),
        psm::L2CAP_PSM_CHARACTERISTIC_UUID
    );
}

/// The service-data key CoreBluetooth would report for a BlueZ or
/// Android advert is recognised in the form CoreBluetooth gives it.
#[test]
fn corebluetooth_reports_the_psm_key_in_a_recognised_form() {
    let key = unsafe { CBUUID::UUIDWithString(&NSString::from_str("9C90")) };
    assert!(is_psm_service_data_key(&unsafe { key.data() }.to_vec()));
}

#[test]
fn an_advert_with_psm_service_data_yields_the_psm() {
    unsafe {
        let key = CBUUID::UUIDWithString(&NSString::from_str("9C90"));
        let value = NSData::with_bytes(&psm::encode_psm(0x00C1));
        let value: &AnyObject = &value;
        let key: &CBUUID = &key;
        let service_data = NSDictionary::<CBUUID, AnyObject>::from_slices(&[key], &[value]);
        let service_data: &AnyObject = &service_data;
        let adv = NSDictionary::from_slices(&[CBAdvertisementDataServiceDataKey], &[service_data]);
        assert_eq!(advertised_psm(&adv), Some(0x00C1));
    }
}

#[test]
fn an_advert_without_service_data_yields_none() {
    let adv = NSDictionary::<NSString, AnyObject>::new();
    assert_eq!(advertised_psm(&adv), None);
}

/// Hardware smoke test: Bluetooth on, permission granted. The radio comes
/// up, publishes a listener on an OS-assigned PSM, installs a bridge that
/// reports it, and advertises and scans without error.
///
/// `cargo test --lib corebluetooth -- --ignored --nocapture`
#[tokio::test]
#[ignore = "needs a Bluetooth adapter and Bluetooth permission"]
async fn the_radio_comes_up_on_hardware() {
    use crate::transport::ble::io::BleIo;
    use crate::transport::ble::io_radio::RadioIo;

    let slot = Arc::new(BleRadioSlot::new());
    let radio = MacRadio::start(Arc::clone(&slot), 2048);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !slot.is_installed() {
        assert!(Instant::now() < deadline, "Bluetooth never came up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let io = RadioIo::with_owner(Arc::clone(&slot), radio);
    let (_acceptor, psm) = io.listen(0x0085).await.unwrap();
    println!("published L2CAP listener on PSM {psm:#06x}");
    assert_ne!(psm, 0, "a listener was published");
    io.start_advertising(psm).await.unwrap();
    let mut scanner = io.start_scanning().await.unwrap();
    // Report any FIPS peers in range; none is not a failure.
    let listen_until = tokio::time::Instant::now() + Duration::from_secs(5);
    while let Ok(Some(advert)) = tokio::time::timeout_at(
        listen_until,
        crate::transport::ble::io::BleScanner::next(&mut scanner),
    )
    .await
    {
        println!(
            "advert: {} psm={:?} rssi={:?}",
            advert.addr, advert.psm, advert.rssi
        );
    }
    io.stop_advertising().await.unwrap();
    io.stop_scanning().await.unwrap();
}

/// Hardware dial test: a FIPS peer in range. Dials the first one heard,
/// at the PSM it advertised or, if it advertised none, at whatever GATT
/// yields, and checks an L2CAP channel opens. The peer sees a channel
/// on which no Noise handshake ever completes.
///
/// `cargo test --lib corebluetooth -- --ignored --nocapture`
#[tokio::test]
#[ignore = "needs Bluetooth permission and a FIPS peer in range"]
async fn dials_a_peer_on_hardware() {
    use crate::transport::ble::io::{BleIo, BleScanner, BleStream};
    use crate::transport::ble::io_radio::RadioIo;

    let slot = Arc::new(BleRadioSlot::new());
    let radio = MacRadio::start(Arc::clone(&slot), 2048);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !slot.is_installed() {
        assert!(Instant::now() < deadline, "Bluetooth never came up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let io = RadioIo::with_owner(Arc::clone(&slot), radio);
    let mut scanner = io.start_scanning().await.unwrap();
    let advert = tokio::time::timeout(Duration::from_secs(15), scanner.next())
        .await
        .expect("no FIPS peer in range")
        .unwrap();
    let psm = advert.psm.unwrap_or(crate::transport::ble::DEFAULT_PSM);
    println!("dialling {} at psm {psm:#06x}", advert.addr);
    let stream = tokio::time::timeout(Duration::from_secs(20), io.connect(&advert.addr, psm))
        .await
        .expect("dial timed out")
        .expect("dial failed");
    println!("L2CAP channel open to {}", stream.remote_addr());
    assert_eq!(stream.remote_addr(), &advert.addr);
    // A peer whose BLE transport auto-connects dials the newly linked
    // address with a Noise handshake, so its first message should
    // arrive through the reader pump.
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.recv(&mut buf))
        .await
        .expect("nothing received")
        .unwrap();
    println!("received {n} bytes: {}", hex::encode(&buf[..n]));
    assert!(n > 0, "the peer's opening message arrived");
    io.stop_scanning().await.unwrap();
}

// --- cross-thread stream close -----------------------------------------
//
// A channel's pump threads block in `read:maxLength:` and
// `write:maxLength:` on unscheduled streams, and are unblocked by the
// queue closing those streams from another thread. Foundation does not
// document that a close ends a blocked call; these tests are what the
// `SAFETY` comments on `StreamReader` and `StreamWriter` rest on.

/// The radio, up, as the transport sees it.
async fn radio_up() -> crate::transport::ble::io_radio::RadioIo {
    let slot = Arc::new(BleRadioSlot::new());
    let radio = MacRadio::start(Arc::clone(&slot), 2048);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !slot.is_installed() {
        assert!(Instant::now() < deadline, "Bluetooth never came up");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    crate::transport::ble::io_radio::RadioIo::with_owner(slot, radio)
}

/// Dial the first FIPS peer heard, as `dials_a_peer_on_hardware` does.
async fn dial_first_peer(
    io: &crate::transport::ble::io_radio::RadioIo,
) -> crate::transport::ble::io_radio::RadioStream {
    use crate::transport::ble::io::{BleIo, BleScanner};
    let mut scanner = io.start_scanning().await.unwrap();
    let advert = tokio::time::timeout(Duration::from_secs(15), scanner.next())
        .await
        .expect("no FIPS peer in range")
        .unwrap();
    let psm = advert.psm.unwrap_or(crate::transport::ble::DEFAULT_PSM);
    println!("dialling {} at psm {psm:#06x}", advert.addr);
    let stream = tokio::time::timeout(Duration::from_secs(20), io.connect(&advert.addr, psm))
        .await
        .expect("dial timed out")
        .expect("dial failed");
    io.stop_scanning().await.unwrap();
    stream
}

/// Wait up to `within` for channel `ch_id`'s `pump` thread to exit.
async fn assert_pump_exits(pump: super::super::pump_census::Pump, ch_id: i64, within: Duration) {
    let started = Instant::now();
    while super::super::pump_census::running(pump, ch_id) {
        assert!(
            started.elapsed() < within,
            "{pump:?} thread of channel {ch_id} still running {within:?} after its stream was dropped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("{pump:?} exited {:?} after the drop", started.elapsed());
}

/// A reader parked in a blocking read ends when the stream is dropped:
/// the drop closes the platform stream from the radio's queue, on
/// another thread, and that close must end the read.
///
/// Needs `sink_on_hardware` running on a second Mac, and no other FIPS
/// peer in range. The sink sends nothing and never closes, so the reader
/// is parked from the start and only the close can end its read. A FIPS
/// node would not do: one that auto-connects dials the new address with a
/// Noise handshake, and the read would end on that message whether or not
/// the close works.
///
/// `cargo test --lib corebluetooth -- --ignored --nocapture blocked_reader`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Bluetooth permission and sink_on_hardware on a second Mac"]
async fn a_blocked_reader_exits_when_its_stream_is_dropped_on_hardware() {
    use super::super::pump_census::Pump;

    let io = radio_up().await;
    let stream = dial_first_peer(&io).await;
    let ch_id = stream.ch_id();
    // Give the reader time to park in the read.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        super::super::pump_census::running(Pump::Reader, ch_id),
        "the reader ended before the drop: the peer closed the channel, so it is not the sink"
    );

    drop(stream);
    assert_pump_exits(Pump::Reader, ch_id, Duration::from_secs(5)).await;
    assert_pump_exits(Pump::Writer, ch_id, Duration::from_secs(5)).await;
}

/// A writer blocked because the peer stopped reading ends when the
/// stream is dropped.
///
/// Needs `sink_on_hardware` running on a second Mac, and no other FIPS
/// peer in range: the sink accepts a channel and never reads it. The test
/// writes until a send has waited a full second, which means the radio
/// has stopped taking bytes and the writer is parked in a write, then
/// drops the stream.
///
/// `cargo test --lib corebluetooth -- --ignored --nocapture blocked_writer`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Bluetooth permission and sink_on_hardware on a second Mac"]
async fn a_blocked_writer_exits_when_its_stream_is_dropped_on_hardware() {
    use super::super::pump_census::Pump;
    use crate::transport::ble::io::BleStream;

    let io = radio_up().await;
    let stream = Arc::new(dial_first_peer(&io).await);
    let ch_id = stream.ch_id();

    let packet = vec![0xA5u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut sent = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "the peer kept reading {sent} bytes; this test needs one that stops"
        );
        match tokio::time::timeout(Duration::from_secs(1), stream.send(&packet)).await {
            Ok(Ok(())) => sent += packet.len(),
            Ok(Err(e)) => panic!("the peer closed the channel after {sent} bytes: {e}"),
            Err(_) => break,
        }
    }
    println!("writer blocked after {sent} bytes");
    assert!(super::super::pump_census::running(Pump::Writer, ch_id));

    drop(Arc::into_inner(stream).expect("no send still holds the stream"));
    assert_pump_exits(Pump::Writer, ch_id, Duration::from_secs(5)).await;
    assert_pump_exits(Pump::Reader, ch_id, Duration::from_secs(5)).await;
}

/// The peer the blocked-reader and blocked-writer tests need: advertises,
/// accepts channels for two minutes, and never reads, writes or closes
/// them. Run it on a second Mac.
///
/// `cargo test --lib corebluetooth -- --ignored --nocapture sink_on_hardware`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a helper for the blocked-stream tests, run on a second Mac"]
async fn sink_on_hardware() {
    use crate::transport::ble::io::{BleAcceptor, BleIo, BleStream};

    let io = radio_up().await;
    let (mut acceptor, psm) = io.listen(crate::transport::ble::DEFAULT_PSM).await.unwrap();
    io.start_advertising(psm).await.unwrap();
    println!("sink advertising; listener on psm {psm:#06x}");
    let mut held = Vec::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(120);
    while let Ok(Ok(stream)) = tokio::time::timeout_at(until, acceptor.accept()).await {
        println!("holding a channel from {} unread", stream.remote_addr());
        held.push(stream);
    }
    io.stop_advertising().await.unwrap();
}
