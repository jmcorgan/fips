//! What an encrypt worker records when it gives up on a frame: the link
//! counter, and any session counter, each abandoned frame carried, so the
//! MMP state measuring their epochs does not read them as path loss.

use super::unix_tests::{count_received, counted_job, open_async};
use super::*;
use crate::node::unsent::{Unsent, UnsentNote, UnsentQueue};
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::TagSource;
use std::net::UdpSocket;

/// A job to `dest` carrying link counter `counter`, with a note on `queue`
/// that records it, and records session counter `counter + 100` too when
/// `session` is set.
fn noted_job(
    socket: &AsyncUdpSocket,
    dest: SocketAddr,
    counter: u64,
    session: bool,
    queue: &Arc<UnsentQueue>,
) -> FmpSendJob {
    let tag = TagSource::new().draw();
    let peer = NodeAddr::from_bytes([1; 16]);
    let mut job = counted_job(socket, dest, 40, counter, &Arc::new(UdpStats::new()));
    let session = session.then_some(Unsent::Session {
        dest: NodeAddr::from_bytes([2; 16]),
        tag,
        counter: counter + 100,
    });
    job.unsent = Some(UnsentNote::new(
        queue.clone(),
        Unsent::Link { peer, tag, counter },
        session,
    ));
    job
}

/// The counters recorded on `queue`, link and session apart.
fn recorded(queue: &UnsentQueue) -> (Vec<u64>, Vec<u64>) {
    let (mut link, mut session) = (Vec::new(), Vec::new());
    for unsent in queue.take() {
        match unsent {
            Unsent::Link { counter, .. } => link.push(counter),
            Unsent::Session { counter, .. } => session.push(counter),
        }
    }
    (link, session)
}

/// A hard send error ends the flush: the failing frame and the frames the
/// flush then never tries each record their counters. The failing
/// destination is an IPv6 address on an IPv4 socket, which the kernel
/// refuses outright.
#[test]
fn frames_a_flush_abandons_on_a_send_error_record_their_counters() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("tokio rt");
    let recv = UdpSocket::bind("127.0.0.1:0").expect("bind recv");
    let good = recv.local_addr().unwrap();
    let bad: SocketAddr = "[::1]:9".parse().unwrap();
    let socket = open_async(&rt);
    let queue = Arc::new(UnsentQueue::default());

    let mut batch = vec![
        noted_job(&socket, bad, 7, true, &queue),
        noted_job(&socket, good, 8, false, &queue),
        noted_job(&socket, good, 9, true, &queue),
    ];
    assert!(
        flush_direct_batch_sync(&mut batch).is_err(),
        "precondition: the kernel refuses the IPv6 destination"
    );
    assert_eq!(count_received(&recv), 0);

    let (mut link, mut session) = recorded(&queue);
    link.sort_unstable();
    session.sort_unstable();
    assert_eq!(link, vec![7, 8, 9], "each abandoned frame's link counter");
    assert_eq!(session, vec![107, 109], "and its session counter");
}

/// Frames the kernel takes record nothing.
#[test]
fn frames_a_flush_sends_record_no_counter() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("tokio rt");
    let recv = UdpSocket::bind("127.0.0.1:0").expect("bind recv");
    let good = recv.local_addr().unwrap();
    let socket = open_async(&rt);
    let queue = Arc::new(UnsentQueue::default());

    let mut batch = vec![
        noted_job(&socket, good, 7, true, &queue),
        noted_job(&socket, good, 8, false, &queue),
    ];
    flush_direct_batch_sync(&mut batch).expect("flush ok");
    assert_eq!(count_received(&recv), 2);
    assert_eq!(recorded(&queue), (vec![], vec![]));
}
