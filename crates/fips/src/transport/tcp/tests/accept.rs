//! The TCP accept loop in a process with no file descriptor left: it waits
//! between attempts instead of spinning on the connection it cannot take, and
//! accepts again once a descriptor is free.

use super::*;
use crate::testutil::{shortage, wait_until};
use crate::transport::packet_channel;

#[test]
fn the_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_accepts() {
    const TEST: &str = "transport::tcp::accept_tests::the_accept_loop_waits_between_attempts_while_out_of_descriptors_and_then_accepts";
    if shortage::run_in_child(TEST) {
        return;
    }
    shortage::block_on(async {
        let (tx, _rx) = packet_channel(8);
        let config = TcpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        };
        let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
        transport.start_async().await.unwrap();
        let addr = transport.local_addr().unwrap();
        let connect = || std::net::TcpStream::connect(addr).unwrap();

        let clients = shortage::starve(connect).await;
        let late = connect();
        assert!(
            wait_until(
                || transport.stats().snapshot().connections_accepted > 0,
                Duration::from_secs(5)
            )
            .await,
            "nothing was accepted once a descriptor was free"
        );
        drop((clients, late));
        transport.stop_async().await.unwrap();
    });
}
