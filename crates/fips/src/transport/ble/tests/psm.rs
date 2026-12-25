//! Which listener port numbers (PSMs) learned from a peer are used: those in
//! the LE dynamic range, `0x0080` to `0x00FF`, and no others (FRC-1301
//! Section 6.5.1).
//!
//! The adverts here are handed to the scan loop decoded, so its own check is
//! tested apart from the decoders', as it is for a radio that decodes adverts
//! itself.

use super::*;
use io::{MockBleIo, MockBleStream, ScanAdvert};
use std::time::Duration;

/// The configured PSM, which a peer with no learned PSM is dialled at.
const CONFIGURED: u16 = 0x0085;

/// The peer whose adverts the tests inject.
fn peer() -> BleAddr {
    BleAddr::parse("hci0/AA:BB:CC:DD:EE:02").unwrap()
}

/// The PSMs dialled, in order.
type Dials = tokio::sync::mpsc::UnboundedReceiver<u16>;

/// A scanning transport configured at `psm`, over a mock radio on which every
/// dial connects and then hears nothing, so its key exchange times out. A
/// refusal would make the transport forget what it learned.
async fn scanning(psm: u16) -> (BleTransport<MockBleIo>, Dials) {
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let io = MockBleIo::new("hci0", near.clone());
    let (dial_tx, dials) = tokio::sync::mpsc::unbounded_channel();
    let far = std::sync::Mutex::new(Vec::new());
    io.set_connect_handler(move |addr, psm| {
        let _ = dial_tx.send(psm);
        let (ours, theirs) = MockBleStream::pair(near.clone(), addr.clone(), 2048);
        far.lock().unwrap().push(theirs);
        Ok(ours)
    });
    let config = BleConfig {
        psm: Some(psm),
        advertise: Some(false),
        ..BleConfig::default()
    };
    let mut t = BleTransport::new(TransportId::new(1), None, config, io, tx);
    let secp = secp256k1::Secp256k1::new();
    let key = secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
    t.set_local_pubkey(key.x_only_public_key(&secp).0.serialize());
    t.start_async().await.unwrap();
    (t, dials)
}

/// The PSM a transport configured at [`CONFIGURED`] dials on an advert that
/// carries `advertised`.
async fn dialled_on(advertised: Option<u16>) -> u16 {
    let (mut t, mut dials) = scanning(CONFIGURED).await;
    let mut advert = ScanAdvert::new(peer());
    advert.psm = advertised;
    t.io.inject_scan_advert(advert).await;
    let psm = tokio::time::timeout(Duration::from_secs(5), dials.recv())
        .await
        .expect("the advertiser is dialled")
        .unwrap();
    t.stop_async().await.unwrap();
    psm
}

#[test]
fn a_decoded_number_outside_the_dynamic_range_is_no_psm() {
    let cases: [(&[u8], Option<u16>); 9] = [
        (&[0x7F, 0x00], None),
        (&[0x00, 0x01], None),
        (&[0x00, 0x00], None),
        (&[0xFF, 0xFF], None),
        (&[0x80, 0x00], Some(0x0080)),
        (&[0x85, 0x00], Some(0x0085)),
        (&[0x85, 0x00, 0xFF], Some(0x0085)),
        (&[0xC1, 0x00, 0xFF], Some(0x00C1)),
        (&[0xFF, 0x00], Some(0x00FF)),
    ];
    for (value, psm) in cases {
        assert_eq!(psm::decode_psm(value), psm, "service data {value:02x?}");
        assert_eq!(psm::decode_gatt_psm(value), psm, "GATT value {value:02x?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_advertised_number_outside_the_dynamic_range_is_not_dialled() {
    let mut wrong = Vec::new();
    for advertised in [0x0100, 0x007F, 0x0000, 0x1234, u16::MAX] {
        let dialled = dialled_on(Some(advertised)).await;
        if dialled != CONFIGURED {
            wrong.push(format!("{advertised:#06x} was dialled at {dialled:#06x}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(start_paused = true)]
async fn an_advertised_number_inside_the_dynamic_range_is_dialled() {
    for advertised in [0x0080, 0x00C1, 0x00FF] {
        assert_eq!(dialled_on(Some(advertised)).await, advertised);
    }
    assert_eq!(dialled_on(None).await, CONFIGURED);
}

/// An ignored number says nothing about where the peer listens, so it leaves
/// the one learned before it in use.
#[tokio::test(start_paused = true)]
async fn an_ignored_number_does_not_replace_the_one_learned_before() {
    let (mut t, mut dials) = scanning(CONFIGURED).await;
    t.io.inject_scan_advert(ScanAdvert::with_psm(peer(), 0x00C1))
        .await;
    assert_eq!(dials.recv().await, Some(0x00C1), "precondition: learned");
    t.io.inject_scan_advert(ScanAdvert::with_psm(peer(), 0x0100))
        .await;
    // Past the first dial's key exchange, so the second advert is read, and
    // short of the probe's own retry.
    tokio::time::sleep(Duration::from_secs(PUBKEY_EXCHANGE_TIMEOUT_SECS + 1)).await;
    t.connect_async(&peer().to_transport_addr()).await.unwrap();
    assert_eq!(dials.recv().await, Some(0x00C1));
    t.stop_async().await.unwrap();
}

/// Only a learned number is checked: the configured one is dialled as given.
#[tokio::test(start_paused = true)]
async fn a_configured_number_outside_the_dynamic_range_is_dialled() {
    let (mut t, mut dials) = scanning(0x1234).await;
    t.io.inject_scan_result(peer()).await;
    assert_eq!(dials.recv().await, Some(0x1234));
    t.stop_async().await.unwrap();
}
