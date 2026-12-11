use super::*;

/// Without `host_serials` every device is admitted; with it, only a listed
/// serial number, and never a device with none.
/// Mutation: admit everything; or admit a device with no serial number.
#[test]
fn host_serials_admit_only_the_devices_they_list() {
    assert!(admits(&None, Some("R58M12345")));
    assert!(admits(&None, None));

    let listed: Serials = Some(Arc::from(vec!["R58M12345".to_string()]));
    assert!(admits(&listed, Some("R58M12345")));
    assert!(
        admits(&listed, Some(" R58M12345 ")),
        "whitespace is ignored"
    );
    assert!(!admits(&listed, Some("ZY22ABCDE")));
    assert!(!admits(&listed, None));
    assert!(!admits(&listed, Some("")));

    let none: Serials = Some(Arc::from(Vec::<String>::new()));
    assert!(
        !admits(&none, Some("R58M12345")),
        "an empty list admits none"
    );
}

/// A phone is asked once while its switch runs and for the cooldown
/// after, whoever offers it; asked again after the cooldown, after a
/// failed switch, and after it came up as an accessory.
#[test]
fn a_phone_is_asked_once_per_plug() {
    let switches = Switches::default();
    let t0 = Instant::now();
    let key = switch_key(Some("R58M12345"), "host/1-2");

    assert!(switches.claim(&key, t0), "first offer is asked");
    assert!(
        !switches.claim(&key, t0 + Duration::from_millis(5)),
        "a second handover while the switch runs is not asked"
    );
    switches.sent(&key, t0 + Duration::from_secs(1));
    assert!(
        !switches.claim(&key, t0 + Duration::from_secs(3)),
        "the phone back briefly as an ordinary device is not asked again"
    );
    assert!(
        !switches.claim(
            &key,
            t0 + Duration::from_secs(1) + SWITCH_COOLDOWN - Duration::from_millis(1)
        ),
        "the cooldown runs from the start request"
    );
    assert!(
        switches.claim(&key, t0 + Duration::from_secs(1) + SWITCH_COOLDOWN),
        "after the cooldown the phone is asked again"
    );

    let other = switch_key(Some("ZY22ABC"), "host/1-3");
    assert!(switches.claim(&other, t0), "another phone is its own claim");
    switches.release(&other);
    assert!(
        switches.claim(&other, t0),
        "a released claim is asked again at once"
    );
}

/// The key is the serial whatever the label, so a phone the embedder
/// labels differently on each handover is still one phone; a device
/// with no serial falls back to its label.
#[test]
fn the_switch_key_is_the_serial_else_the_label() {
    assert_eq!(
        switch_key(Some("R58M12345"), "/dev/bus/usb/001/004"),
        switch_key(Some("R58M12345"), "/dev/bus/usb/001/007"),
    );
    assert_ne!(switch_key(None, "a"), switch_key(None, "b"));
    assert_eq!(switch_key(Some("  "), "a"), switch_key(None, "a"));
    assert_ne!(switch_key(Some("a"), "x"), switch_key(None, "a"));
}

#[test]
fn a_zero_length_packet_follows_only_short_aligned_transfers() {
    assert!(needs_zlp(512, 512));
    assert!(needs_zlp(1024, 512));
    assert!(needs_zlp(USB_TRANSFER_MAX - 512, 512));
    assert!(!needs_zlp(USB_TRANSFER_MAX, 512));
    assert!(!needs_zlp(513, 512));
    assert!(!needs_zlp(37, 512));
    assert!(!needs_zlp(0, 512));
}

/// Hardware check against a real phone running an app that accepts the
/// FIPS accessory and echoes every byte back. Not part of the suite:
///
/// ```text
/// cargo test --features usb-host --lib aoa_echo_against_a_phone -- --ignored --nocapture
/// ```
///
/// Plug the phone in first. It is switched into accessory mode, every
/// transfer size that needs (or must not get) a zero-length packet is
/// echoed, and then a pipelined stream measures throughput.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a phone on USB running an echoing accessory app"]
async fn aoa_echo_against_a_phone() {
    let links = Arc::new(UsbLinkQueue::new());
    let host = tokio::spawn(run(
        Arc::clone(&links),
        "https://example.invalid".into(),
        Switches::default(),
        None,
    ));
    let mut link = tokio::time::timeout(Duration::from_secs(15), links.next_link())
        .await
        .expect("no accessory came up within 15 s");
    println!("linked: {}", link.label);

    async fn echo(link: &mut UsbLink, payload: Vec<u8>) {
        let len = payload.len();
        link.tx.send(payload.clone()).await.unwrap();
        let mut got = Vec::with_capacity(len);
        while got.len() < len {
            let chunk = tokio::time::timeout(Duration::from_secs(3), link.rx.recv())
                .await
                .unwrap_or_else(|_| panic!("echo of {len} B stalled at {} B", got.len()))
                .expect("link closed");
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, payload, "echo of {len} B differs");
    }

    // Sizes around every boundary the pumps treat specially.
    for len in [
        1,
        37,
        511,
        512,
        513,
        1024,
        4096,
        16000,
        USB_TRANSFER_MAX - 512,
        USB_TRANSFER_MAX,
    ] {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        echo(&mut link, payload).await;
        println!("echoed {len} B");
    }

    // Pipelined: the writer keeps sending while the reader drains.
    let transfers = 2000usize;
    let size = USB_TRANSFER_MAX;
    let tx = link.tx.clone();
    let start = std::time::Instant::now();
    let writer = tokio::spawn(async move {
        for i in 0..transfers {
            tx.send(vec![i as u8; size]).await.unwrap();
        }
    });
    let mut received = 0usize;
    while received < transfers * size {
        let chunk = tokio::time::timeout(Duration::from_secs(3), link.rx.recv())
            .await
            .expect("pipelined echo stalled")
            .expect("link closed");
        received += chunk.len();
    }
    writer.await.unwrap();
    let secs = start.elapsed().as_secs_f64();
    let mb = (transfers * size) as f64 / 1e6;
    println!(
        "pipelined: {mb:.1} MB each way in {secs:.2} s = {:.1} MB/s per direction",
        mb / secs
    );
    host.abort();
}
