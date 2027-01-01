//! How a connection ends, and what that takes out of the pool.

use super::test_common::{dial_by_hand, join_by_hand, make_config, nym_via_mock_proxy};
use super::*;
use crate::testutil::{until_stopped, wait_until};
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use crate::transport::test_dial::connected;

/// A connection displaced from the pool by a newer one at the same address
/// must not remove the newer one when its own receive loop ends.
///
/// Both join as one that a dial opened does, and the MTU marks which entry
/// is pooled. The last step checks the newer connection still removes its
/// own entry.
#[tokio::test]
async fn nym_displaced_connection_cannot_remove_its_successor() {
    let (tx, _rx) = packet_channel(32);
    let mut nym = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    nym.start_async().await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap();
    let remote = TransportAddr::from_string(&listen.to_string());

    let a = TcpStream::connect(listen).await.unwrap();
    let (sa, _) = listener.accept().await.unwrap();
    let b = TcpStream::connect(listen).await.unwrap();
    let (sb, _) = listener.accept().await.unwrap();

    let of = nym.proxied();
    of.join_dialled(&mut nym.pool.lock(), &remote, a, 1400);
    // Let its loop start and wait for a frame, before it is displaced.
    tokio::time::sleep(Duration::from_millis(20)).await;
    of.join_dialled(&mut nym.pool.lock(), &remote, b, 1300);
    {
        let shared = nym.pool.lock();
        assert_eq!(shared.table().total(), 1);
        assert_eq!(shared.find(&remote).map(|c| c.mtu), Some(1300));
    }

    drop(sa);
    assert!(
        wait_until(
            || nym.stats().snapshot().recv_errors == 1,
            Duration::from_secs(2)
        )
        .await,
        "the displaced connection's receive loop should have read EOF"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        nym.pool.lock().find(&remote).map(|c| c.mtu),
        Some(1300),
        "the displaced connection's teardown removed its successor"
    );

    drop(sb);
    assert!(
        wait_until(
            || nym.stats().snapshot().recv_errors == 2,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's receive loop should have read EOF"
    );
    assert!(
        wait_until(
            || nym.pool.lock().table().total() == 0,
            Duration::from_secs(2)
        )
        .await,
        "the newer connection's teardown should remove its own entry"
    );
}

/// A connection removes its own entry when the far side closes.
#[tokio::test]
async fn nym_connect_teardown_removes_its_own_entry() {
    let (mut dest, mut dest_rx, mut nym, target) = nym_via_mock_proxy().await;

    let frame = build_msg1_frame();
    connected(&nym, &target).await;
    nym.send_async(&target, &frame).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), dest_rx.recv())
        .await
        .expect("timeout waiting for packet")
        .expect("channel closed");
    assert_eq!(received.data, frame);
    assert_eq!(nym.pool.lock().table().total(), 1);

    dest.stop_async().await.unwrap();
    assert!(
        wait_until(
            || nym.pool.lock().table().total() == 0,
            Duration::from_secs(5)
        )
        .await,
        "the receive loop should remove its own entry"
    );
    assert_eq!(
        nym.stats().snapshot().recv_errors,
        1,
        "the empty pool must be the receive loop's teardown"
    );

    nym.stop_async().await.unwrap();
}

/// A stop ends the dials first, then the readers, and last the writers of
/// connections closed earlier. When it returns all of them have ended. The writer
/// of a connection still open is stopped but not waited for, so it is not looked
/// for here.
///
/// Waiting for one of them may hide that another is not waited for. So a second
/// round has no connection closed earlier, and the reader has to be waited for
/// itself.
#[tokio::test]
async fn a_stop_ends_dials_then_readers_then_closed_writers() {
    for all in [true, false] {
        a_stop_ends_its_tasks_in_order(all).await;
    }
}

async fn a_stop_ends_its_tasks_in_order(all: bool) {
    let (tx, _rx) = packet_channel(1);
    let mut t = NymTransport::new(TransportId::new(1), None, make_config(), tx);
    t.start_async().await.unwrap();
    let ended = Arc::new(std::sync::Mutex::new(Vec::new()));
    let note = |name: &'static str| {
        let ended = ended.clone();
        move || ended.lock().unwrap().push(name)
    };
    let done = || tokio::spawn(async {});
    let [closed, open, dialled] =
        ["192.0.2.1:9", "192.0.2.2:9", "192.0.2.3:9"].map(TransportAddr::from_string);
    let reader = until_stopped(note("reader"));
    join_by_hand(&t, &open, [done(), reader]);
    dial_by_hand(&t, &dialled, note("dial"));
    if all {
        let writer = until_stopped(note("writer of the closed connection"));
        join_by_hand(&t, &closed, [writer, done()]);
        t.close_connection_async(&closed).await;
    }
    // Each has to run once before a stop can find it running.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        ended.lock().unwrap().is_empty(),
        "precondition: all of them run when the stop begins"
    );

    t.stop_async().await.unwrap();
    let mut order = vec!["dial", "reader", "writer of the closed connection"];
    order.truncate(if all { 3 } else { 2 });
    assert_eq!(
        *ended.lock().unwrap(),
        order,
        "defect: what had ended when the stop returned, in order, with all of them: {all}"
    );
}
