use super::*;
use crate::transport::packet_channel;
use secp256k1::{Secp256k1, SecretKey};

fn test_pubkey(seed: u8) -> [u8; 32] {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    sk.public_key(&secp).x_only_public_key().0.serialize()
}

/// An FMP established frame with `payload_len` bytes of payload, each byte
/// set to `fill`: the smallest thing the receive loop accepts as a packet.
fn fmp_frame(payload_len: u16, fill: u8) -> Vec<u8> {
    let mut frame = vec![fill; 16 + payload_len as usize + 16];
    frame[0] = 0x00; // version 0, phase established
    frame[1] = 0x00;
    frame[2..4].copy_from_slice(&payload_len.to_le_bytes());
    frame
}

struct Side {
    transport: UsbTransport,
    links: Arc<UsbLinkQueue>,
    packets: crate::transport::PacketRx,
    pubkey: [u8; 32],
}

async fn side(seed: u8) -> Side {
    let (packet_tx, packets) = packet_channel(64);
    let links = Arc::new(UsbLinkQueue::new());
    let mut transport = UsbTransport::new(
        TransportId::new(seed as u32),
        None,
        UsbConfig::default(),
        Arc::clone(&links),
        packet_tx,
    );
    let pubkey = test_pubkey(seed);
    transport.set_local_pubkey(pubkey);
    transport.start_async().await.unwrap();
    Side {
        transport,
        links,
        packets,
        pubkey,
    }
}

/// Wait until `cond` holds, failing the test after a second.
async fn wait_for(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while !cond().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Two started transports joined by one cable.
async fn cabled() -> (Side, Side, TransportAddr, TransportAddr) {
    let a = side(1).await;
    let b = side(2).await;
    let (link_a, link_b) = UsbLink::pair("acc0", "host/1-1");
    a.links.push(link_a);
    b.links.push(link_b);
    let (ta_a, ta_b) = (
        TransportAddr::from_string("acc0"),
        TransportAddr::from_string("host/1-1"),
    );
    wait_for("both links pooled", async || {
        a.transport.has_connection(&ta_a).await && b.transport.has_connection(&ta_b).await
    })
    .await;
    (a, b, ta_a, ta_b)
}

#[tokio::test]
async fn a_cable_publishes_each_peer_with_its_key() {
    let (a, b, ta_a, ta_b) = cabled().await;

    let seen_by_a = a.transport.discover().unwrap();
    assert_eq!(seen_by_a.len(), 1);
    assert_eq!(seen_by_a[0].addr, ta_a);
    assert_eq!(seen_by_a[0].pubkey_hint.unwrap().serialize(), b.pubkey);

    let seen_by_b = b.transport.discover().unwrap();
    assert_eq!(seen_by_b[0].addr, ta_b);
    assert_eq!(seen_by_b[0].pubkey_hint.unwrap().serialize(), a.pubkey);

    // Not drained: a pooled link is reported at every poll.
    let again = a.transport.discover().unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].addr, ta_a);
    assert_eq!(
        a.transport.connection_state_sync(&ta_a),
        ConnectionState::Connected
    );
    a.transport.connect_async(&ta_a).await.unwrap();
}

/// A link the node closes is no longer reported.
/// Mutation: leave the report in place in `close_connection_async`.
#[tokio::test]
async fn a_closed_link_is_no_longer_reported() {
    let (a, _b, ta_a, _ta_b) = cabled().await;
    assert_eq!(a.transport.discover().unwrap().len(), 1);

    a.transport.close_connection_async(&ta_a).await;
    assert!(a.transport.discover().unwrap().is_empty());
}

/// A link the node closes tells its backend so; one that ends on its own
/// does not, so a host backend recovers only the latter.
/// Mutation: drop the `set()` in `close_connection_async`; or set it in
/// `link_ended` as well.
#[tokio::test]
async fn only_a_node_close_marks_the_link_closed_by_the_node() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    let flag = link_a.node_close.clone();
    a.links.push(link_a);
    far.tx.send(hello_for(&test_pubkey(2))).await.unwrap();
    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    a.transport.close_connection_async(&ta).await;
    assert!(flag.is_set(), "a node close is marked");

    let (link_a, far) = UsbLink::pair("acc1", "far");
    let flag = link_a.node_close.clone();
    a.links.push(link_a);
    far.tx.send(hello_for(&test_pubkey(2))).await.unwrap();
    let ta = TransportAddr::from_string("acc1");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    drop(far);
    wait_for("link ended", async || {
        !a.transport.has_connection(&ta).await
    })
    .await;
    assert!(!flag.is_set(), "a link that ended on its own is not");
}

/// A link that ends on its own is no longer reported.
/// Mutation: leave the report in place in `link_ended`.
#[tokio::test]
async fn an_ended_link_is_no_longer_reported() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    far.tx.send(hello_for(&test_pubkey(2))).await.unwrap();
    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    assert_eq!(a.transport.discover().unwrap().len(), 1);

    drop(far);
    wait_for("link ended", async || {
        !a.transport.has_connection(&ta).await
    })
    .await;
    assert!(a.transport.discover().unwrap().is_empty());
}

#[tokio::test]
async fn a_packet_crosses_the_link_whole() {
    let (a, mut b, ta_a, ta_b) = cabled().await;
    let frame = fmp_frame(100, 7);
    a.transport.send_async(&ta_a, &frame).await.unwrap();

    let got = tokio::time::timeout(Duration::from_secs(1), b.packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.data, frame);
    assert_eq!(got.remote_addr, ta_b);
}

#[tokio::test]
async fn queued_packets_share_transfers_and_arrive_in_order() {
    let (a, mut b, ta_a, _) = cabled().await;
    // Queue a burst faster than the writer drains it.
    let frames: Vec<Vec<u8>> = (0..40).map(|i| fmp_frame(900, i as u8)).collect();
    for frame in &frames {
        a.transport.send_async(&ta_a, frame).await.unwrap();
    }
    for frame in &frames {
        let got = tokio::time::timeout(Duration::from_secs(1), b.packets.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.data, frame);
    }
    let stats = a.transport.stats().snapshot();
    assert_eq!(stats.packets_sent, 40);
    assert!(
        stats.transfers_sent < stats.packets_sent,
        "expected coalescing, got {} transfers for {} packets",
        stats.transfers_sent,
        stats.packets_sent
    );
}

#[tokio::test]
async fn no_transfer_exceeds_the_usb_limit() {
    let a = side(1).await;
    let (link_a, mut far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);

    // Play the far end by hand: answer the hello, then watch the transfers.
    let mut theirs = HELLO_MAGIC.to_vec();
    theirs.push(HELLO_VERSION);
    theirs.extend_from_slice(&test_pubkey(2));
    far.tx.send(theirs).await.unwrap();
    let hello = far.rx.recv().await.unwrap();
    assert_eq!(&hello[..4], &HELLO_MAGIC);

    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    for i in 0..30 {
        a.transport
            .send_async(&ta, &fmp_frame(2000, i))
            .await
            .unwrap();
    }
    let mut total = 0;
    while total < 30 * (2000 + 32) {
        let transfer = far.rx.recv().await.unwrap();
        assert!(
            transfer.len() <= USB_TRANSFER_MAX,
            "transfer of {}",
            transfer.len()
        );
        total += transfer.len();
    }
}

#[tokio::test]
async fn a_link_that_is_not_fips_is_dropped() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    far.tx.send(vec![0u8; HELLO_SIZE]).await.unwrap();

    let ta = TransportAddr::from_string("acc0");
    wait_for("hello failure", async || {
        a.transport.stats().snapshot().hello_failures == 1
    })
    .await;
    assert!(!a.transport.has_connection(&ta).await);
    assert!(a.transport.discover().unwrap().is_empty());
}

/// Both ends use the lower of the two versions, and any of 1 or above is
/// accepted.
/// Mutation: require an exact match; or take the higher.
#[test]
fn the_agreed_hello_version_is_the_lower_of_the_two() {
    assert_eq!(agreed_version(0), None);
    assert_eq!(agreed_version(1), Some(1));
    assert_eq!(agreed_version(2), Some(1));
    assert_eq!(agreed_version(u8::MAX), Some(1));
}

/// A node of a later hello version links with this one: its hello, with
/// a higher version byte and the same layout, is accepted.
/// Mutation: refuse a version other than ours.
#[tokio::test]
async fn a_hello_of_a_later_version_links() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    let mut theirs = hello_for(&test_pubkey(2));
    theirs[4] = 2;
    far.tx.send(theirs).await.unwrap();

    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    assert_eq!(a.transport.stats().snapshot().hello_failures, 0);
    let seen = a.transport.discover().unwrap();
    assert_eq!(seen[0].pubkey_hint.unwrap().serialize(), test_pubkey(2));
}

/// Send `theirs` as the far end's hello, then end the link if `eof`, and
/// assert the link is refused: a hello failure counted and nothing pooled.
async fn refused(theirs: Vec<u8>, eof: bool) {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    far.tx.send(theirs).await.unwrap();
    // Hold the far end so the link stays up, unless `eof` ends it now.
    let _far = if eof {
        drop(far);
        None
    } else {
        Some(far)
    };

    wait_for("hello failure", async || {
        a.transport.stats().snapshot().hello_failures == 1
    })
    .await;
    assert!(
        !a.transport
            .has_connection(&TransportAddr::from_string("acc0"))
            .await
    );
    assert!(a.transport.discover().unwrap().is_empty());
}

/// Version 0 is below the lowest there is.
/// Mutation: accept any version.
#[tokio::test]
async fn a_hello_of_version_0_is_refused() {
    let mut theirs = hello_for(&test_pubkey(2));
    theirs[4] = 0;
    refused(theirs, false).await;
}

/// A key that is not on the curve is refused, all-0xff being past the
/// field's modulus.
/// Mutation: take the key's bytes unchecked.
#[tokio::test]
async fn a_hello_with_an_invalid_key_is_refused() {
    refused(hello_for(&[0xff; 32]), false).await;
}

/// A hello cut short by the link ending is refused at once, not at the
/// hello timeout.
/// Mutation: treat end of file as more to wait for.
#[tokio::test]
async fn a_short_hello_then_end_of_file_is_refused() {
    let theirs = hello_for(&test_pubkey(2))[..HELLO_SIZE - 5].to_vec();
    tokio::time::timeout(HELLO_TIMEOUT / 2, refused(theirs, true))
        .await
        .expect("refused before the hello timeout");
}

#[tokio::test]
async fn our_own_key_echoed_back_is_refused() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    let mut echo = HELLO_MAGIC.to_vec();
    echo.push(HELLO_VERSION);
    echo.extend_from_slice(&a.pubkey);
    far.tx.send(echo).await.unwrap();

    wait_for("hello failure", async || {
        a.transport.stats().snapshot().hello_failures == 1
    })
    .await;
    assert!(
        !a.transport
            .has_connection(&TransportAddr::from_string("acc0"))
            .await
    );
}

/// Attach a link labelled `label` to `side` and play its far end by hand:
/// send the hello of the node `seed`, and wait until the link is pooled.
/// The returned far end keeps the link up until it is dropped, as a cable.
async fn attach_far(side: &Side, label: &str, seed: u8) -> (UsbLink, TransportAddr) {
    let (near, far) = UsbLink::pair(label, "far");
    side.links.push(near);
    far.tx.send(hello_for(&test_pubkey(seed))).await.unwrap();
    let ta = TransportAddr::from_string(label);
    wait_for("link pooled", async || {
        side.transport.has_connection(&ta).await
    })
    .await;
    (far, ta)
}

/// A replug ends the old link on its own: the accessory's read fails, or
/// the host's transfer does, as the cable comes out. The old link leaves
/// the pool and is reported closed, and the new one is pooled beside
/// nothing.
/// Mutation: report no closed link when a reader ends.
#[tokio::test]
async fn a_replug_ends_the_old_link_and_links_again() {
    let a = side(1).await;
    let (far_old, ta_old) = attach_far(&a, "acc0", 2).await;

    drop(far_old);
    wait_for("old link removed", async || {
        !a.transport.has_connection(&ta_old).await
    })
    .await;
    let (_far_new, ta_new) = attach_far(&a, "acc1", 2).await;

    assert!(!a.transport.has_connection(&ta_old).await);
    assert!(a.transport.has_connection(&ta_new).await);
    assert_eq!(a.transport.take_closed_links(), vec![ta_old]);
    assert_eq!(a.transport.stats().snapshot().links_replaced, 0);
}

/// A closed report names only the address. A link pooled at the address
/// before the node reads the report withdraws it, so the node does not
/// take the new link for the one that ended.
/// Mutation: leave a pending closed report when a link is pooled at it.
#[tokio::test]
async fn a_link_pooled_again_at_an_address_withdraws_its_closed_report() {
    let a = side(1).await;
    let (far_old, ta) = attach_far(&a, "host/1-1", 2).await;
    drop(far_old);
    wait_for("old link removed", async || {
        !a.transport.has_connection(&ta).await
    })
    .await;

    let (_far_new, _) = attach_far(&a, "host/1-1", 2).await;
    assert!(a.transport.take_closed_links().is_empty());
}

/// A link at a label still in use is a link on the same port that has not
/// noticed its cable go yet: the newcomer takes its place. The node keeps
/// using the address, so nothing is reported closed.
/// Mutation: keep the older link at a label in use.
#[tokio::test]
async fn a_link_at_a_label_in_use_replaces_the_older_one() {
    let a = side(1).await;
    let (_far_old, ta) = attach_far(&a, "host/1-1", 2).await;
    let (near, far_new) = UsbLink::pair("host/1-1", "far");
    a.links.push(near);
    far_new.tx.send(hello_for(&test_pubkey(2))).await.unwrap();

    wait_for("older link replaced", async || {
        a.transport.stats().snapshot().links_replaced == 1
    })
    .await;
    assert!(a.transport.has_connection(&ta).await);
    assert!(a.transport.take_closed_links().is_empty());
}

/// The key in a hello is a claim anyone can make before Noise has run, so
/// a hello naming a linked peer's key must not take that peer's link out
/// of the pool: a device plugged in to claim it would otherwise cut a
/// working, authenticated link, again and again.
/// Mutation: evict pooled links to the node the new hello names.
#[tokio::test]
async fn an_unproven_hello_claiming_a_linked_peers_key_leaves_its_link_pooled() {
    let a = side(1).await;
    let (mut far, ta) = attach_far(&a, "acc0", 2).await;
    let (_claimant, ta_claimant) = attach_far(&a, "host/1-1", 2).await;

    assert!(
        a.transport.has_connection(&ta).await,
        "the genuine link stays"
    );
    assert!(a.transport.has_connection(&ta_claimant).await);
    assert!(a.transport.take_closed_links().is_empty());
    assert_eq!(a.transport.stats().snapshot().links_replaced, 0);

    // And it still carries traffic.
    let frame = fmp_frame(8, 0x5a);
    a.transport.send_async(&ta, &frame).await.unwrap();
    let mut got = Vec::new();
    while got.len() < HELLO_SIZE + frame.len() {
        got.extend(far.rx.recv().await.expect("link open"));
    }
    assert_eq!(&got[HELLO_SIZE..], &frame[..]);
}

#[tokio::test]
async fn an_unplugged_link_leaves_the_pool() {
    let a = side(1).await;
    let (link_a, far) = UsbLink::pair("acc0", "far");
    a.links.push(link_a);
    let mut theirs = HELLO_MAGIC.to_vec();
    theirs.push(HELLO_VERSION);
    theirs.extend_from_slice(&test_pubkey(2));
    far.tx.send(theirs).await.unwrap();

    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || {
        a.transport.has_connection(&ta).await
    })
    .await;
    drop(far);
    wait_for("link removed", async || {
        !a.transport.has_connection(&ta).await
    })
    .await;
}

#[tokio::test]
async fn a_link_attached_before_start_is_taken_on_start() {
    let (packet_tx, _packets) = packet_channel(8);
    let links = Arc::new(UsbLinkQueue::new());
    let (link_a, link_b) = UsbLink::pair("acc0", "host/1-1");
    links.push(link_a);

    let mut a = UsbTransport::new(
        TransportId::new(1),
        None,
        UsbConfig::default(),
        Arc::clone(&links),
        packet_tx,
    );
    a.set_local_pubkey(test_pubkey(1));
    let b = side(2).await;
    b.links.push(link_b);
    a.start_async().await.unwrap();

    let ta = TransportAddr::from_string("acc0");
    wait_for("link pooled", async || a.has_connection(&ta).await).await;
}

#[tokio::test]
async fn sends_to_an_unknown_link_fail_without_dialling() {
    let a = side(1).await;
    let ta = TransportAddr::from_string("nowhere");
    assert!(matches!(
        a.transport.send_async(&ta, &fmp_frame(10, 0)).await,
        Err(TransportError::NotConnected)
    ));
    assert!(matches!(
        a.transport.connect_async(&ta).await,
        Err(TransportError::NotConnected)
    ));
    assert_eq!(
        a.transport.connection_state_sync(&ta),
        ConnectionState::None
    );
}

#[tokio::test]
async fn a_transport_without_a_key_refuses_to_start() {
    let (packet_tx, _packets) = packet_channel(8);
    let mut t = UsbTransport::new(
        TransportId::new(1),
        None,
        UsbConfig::default(),
        Arc::new(UsbLinkQueue::new()),
        packet_tx,
    );
    assert!(matches!(
        t.start_async().await,
        Err(TransportError::StartFailed(_))
    ));
}

/// A far end that sends no hello is never pooled, and is dropped at
/// `HELLO_TIMEOUT`: the reason the conformance listing exempts USB from the
/// rule that a silent accepted connection is closed within its deadline.
#[tokio::test(start_paused = true)]
async fn a_far_end_that_sends_no_hello_is_dropped_unpooled_at_the_hello_timeout() {
    let a = side(1).await;
    let (near, mut far) = UsbLink::pair("acc0", "far");
    let at = TransportAddr::from_string("acc0");
    a.links.push(near);
    assert!(
        far.rx.recv().await.is_some(),
        "precondition: the transport sends its hello"
    );

    tokio::time::sleep(HELLO_TIMEOUT - Duration::from_millis(100)).await;
    assert!(
        !a.transport.has_connection(&at).await,
        "a link without a hello is not pooled"
    );
    assert_eq!(
        a.transport.stats().snapshot().hello_failures,
        0,
        "dropped before the timeout"
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        far.rx.recv().await.is_none(),
        "the silent link is closed at the hello timeout"
    );
    assert_eq!(a.transport.stats().snapshot().hello_failures, 1);
    assert!(!a.transport.has_connection(&at).await);
}

/// Dropping a link over a descriptor whose read never returns — an
/// accessory session that ended before it was opened — closes the
/// descriptor: the reader is interrupted instead of holding it until the
/// next unplug, which Android needs free to start the next session.
/// Mutation: leave the reader blocked when the writer ends.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_dropped_link_frees_a_descriptor_whose_read_never_returns() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let link = rt.block_on(async { UsbLink::from_fd(ours.into(), "accessory-test") });
    // Let the reader block in its read.
    std::thread::sleep(std::time::Duration::from_millis(50));
    drop(link);

    theirs
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 1];
    let n = theirs
        .read(&mut buf)
        .expect("the far end sees the descriptor closed, not a timeout");
    assert_eq!(n, 0, "end of file: the link's descriptor is closed");
}

/// Dropping a link whose writer is blocked — the far end stopped reading,
/// as a host whose link ended does — closes the descriptor too: once its
/// write has made no progress for `DRAIN_STALL`, the writer is interrupted
/// as the reader is, rather than holding it for the whole drain timeout.
/// Mutation: retry an interrupted write whatever the stop flag says, or
/// drain until the timeout whether or not the writer makes progress.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_dropped_link_frees_a_descriptor_whose_write_never_returns() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let (ours, theirs) = UnixStream::pair().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let link = rt.block_on(async { UsbLink::from_fd(ours.into(), "accessory-test") });
    // Queue more than the socket holds, so the writer blocks in a write.
    for _ in 0..64 {
        if link.tx.try_send(vec![0u8; USB_TRANSFER_MAX]).is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    drop(link);

    // Without reading a byte, the far end sees ours closed.
    let mut fds = [libc::pollfd {
        fd: theirs.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    }];
    // SAFETY: one valid pollfd for the call's duration.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, 2000) };
    assert_eq!(ready, 1, "the far end is told within the timeout");
    assert_ne!(
        fds[0].revents & libc::POLLRDHUP,
        0,
        "the link's descriptor is closed"
    );
}

/// A link whose write fails ends at once, even while its reader is still
/// blocked: an accessory opened just after its session ended fails its first
/// write, and waiting out the hello's timeout instead held the descriptor
/// long enough for a quick replug to fail.
/// Mutation: end the link only on the reader or on a drop.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_link_whose_write_fails_ends_while_its_read_still_blocks() {
    use std::os::unix::net::UnixStream;

    let (ours, theirs) = UnixStream::pair().unwrap();
    // The far end takes no more bytes, but keeps its own side open, so our
    // read would block for ever.
    theirs.shutdown(std::net::Shutdown::Read).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut link = UsbLink::from_fd(ours.into(), "accessory-test");
        link.tx.send(b"hello".to_vec()).await.unwrap();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(2), link.rx.recv())
            .await
            .expect("the link ends within the timeout");
        assert!(ended.is_none(), "the link's receiver is closed");
    });
    drop(theirs);
}
