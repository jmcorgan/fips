//! The onion-service accept loop in a process with no file descriptor left: it
//! waits between attempts instead of spinning on the connection it cannot
//! take, and accepts again once a descriptor is free.
//!
//! The loop is driven directly, since the production path to it needs a
//! hostname file that Tor manages.

use super::*;
use crate::testutil::{shortage, wait_until};
use crate::transport::packet_channel;

#[test]
fn the_onion_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_accepts() {
    const TEST: &str = "transport::tor::accept_tests::the_onion_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_accepts";
    if shortage::run_in_child(TEST) {
        return;
    }
    shortage::block_on(async {
        let (tx, _rx) = packet_channel(8);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(TorStats::new());
        let accept = tokio::spawn(tor_accept_loop(
            listener,
            TransportId::new(1),
            tx,
            Arc::new(Mutex::new(HashMap::new())),
            1400,
            64,
            InboundDeadline {
                first_frame: Duration::from_secs(30),
                idle: Duration::from_secs(30),
            },
            stats.clone(),
        ));
        let connect = || std::net::TcpStream::connect(addr).unwrap();

        let clients = shortage::starve(connect).await;
        let late = connect();
        assert!(
            wait_until(
                || stats.snapshot().connections_accepted > 0,
                Duration::from_secs(5)
            )
            .await,
            "nothing was accepted once a descriptor was free"
        );
        drop((clients, late));
        accept.abort();
    });
}
