use super::*;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn link_read_joins_and_splits_chunks() {
    let (tx, rx) = mpsc::channel(4);
    let mut reader = LinkRead::new(rx);
    tx.send(vec![1, 2]).await.unwrap();
    tx.send(vec![]).await.unwrap();
    tx.send(vec![3, 4, 5]).await.unwrap();
    drop(tx);

    let mut first = [0u8; 3];
    reader.read_exact(&mut first).await.unwrap();
    assert_eq!(first, [1, 2, 3]);
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, [4, 5]);
}

#[cfg(unix)]
#[tokio::test]
async fn gather_fills_a_transfer_and_carries_the_overflow() {
    let (tx, mut rx) = mpsc::channel(8);
    for len in [6000, 6000, 6000, 100] {
        tx.send(vec![0u8; len]).await.unwrap();
    }
    let mut carried = None;
    let first = rx.recv().await.unwrap();
    // 6000 + 6000 fit; the third 6000 would pass 16 KiB and is carried.
    assert_eq!(gather(first, &mut rx, &mut carried).len(), 12000);
    let next = carried.take().unwrap();
    assert_eq!(gather(next, &mut rx, &mut carried).len(), 6100);
    assert!(carried.is_none());
}

#[tokio::test]
async fn a_queued_link_is_taken_once_and_waits_otherwise() {
    let queue = Arc::new(UsbLinkQueue::new());
    let (a, _b) = UsbLink::pair("a", "b");
    queue.push(a);
    assert_eq!(queue.next_link().await.label, "a");

    let waiter = tokio::spawn({
        let queue = Arc::clone(&queue);
        async move { queue.next_link().await.label }
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    let (c, _d) = UsbLink::pair("c", "d");
    UsbAttach::new(Arc::clone(&queue)).link(c);
    assert_eq!(waiter.await.unwrap(), "c");
}

#[cfg(unix)]
#[tokio::test]
async fn an_fd_link_carries_bytes_both_ways_and_closes_with_the_peer() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let link = UsbLink::from_fd(ours.into(), "acc0");

    link.tx.send(b"ping".to_vec()).await.unwrap();
    // The far end answers and hangs up, which must close our side.
    tokio::task::spawn_blocking(move || {
        let mut got = [0u8; 4];
        theirs.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        theirs.write_all(b"pong").unwrap();
    })
    .await
    .unwrap();

    let mut reader = LinkRead::new(link.rx);
    let mut back = Vec::new();
    reader.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"pong");
}

/// A deliberate close drops the link's receiver at once but lets its
/// writer finish the queue: what was queued before the close, the
/// Disconnect last of all, still reaches the far end. The far end reads
/// slowly, so the writer is mid-write when the receiver goes and the
/// reader is woken.
/// Mutation: stop the writer with the reader when the receiver drops.
#[cfg(unix)]
#[tokio::test]
async fn a_dropped_receiver_lets_the_writer_finish_its_queue() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    const CHUNKS: usize = 64;
    let total = CHUNKS * USB_TRANSFER_MAX;
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let link = UsbLink::from_fd(ours.into(), "acc0");

    let far = tokio::task::spawn_blocking(move || {
        theirs
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut got = 0;
        let mut buf = vec![0u8; 4096];
        while got < total {
            match theirs.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        got
    });

    // The transport's side of a close: the reader goes first, then the
    // send loop drains into the link and drops its sender.
    drop(link.rx);
    for i in 0..CHUNKS {
        link.tx
            .send(vec![i as u8; USB_TRANSFER_MAX])
            .await
            .expect("the writer is still taking chunks");
    }
    drop(link.tx);

    assert_eq!(
        far.await.unwrap(),
        total,
        "every queued byte reaches the far end"
    );
}

/// A link no transport takes, whose far end hangs up, still ends and gives
/// its descriptor back: its writer, waiting for a chunk that never comes,
/// is stopped with it. The far end sees our side close.
/// Mutation: wait for the writer's next chunk with `blocking_recv` again.
#[cfg(unix)]
#[tokio::test]
async fn an_untaken_link_frees_its_descriptor_when_the_far_end_hangs_up() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let (ours, mut theirs) = UnixStream::pair().unwrap();
    // Held, as a queue holds a link no transport has taken: its sender
    // stays open, so the writer has nothing to end on but the stop.
    let _link = UsbLink::from_fd(ours.into(), "acc0");

    let closed = tokio::task::spawn_blocking(move || {
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        theirs
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0u8; 16];
        matches!(theirs.read(&mut buf), Ok(0))
    });
    assert!(
        closed.await.unwrap(),
        "our side of the descriptor is closed once the far end hangs up"
    );
}
