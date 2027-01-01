//! What the transport says once the accept loop of its onion service has
//! ended by itself.

use super::*;
use crate::config::DirectoryServiceConfig;
use crate::testutil::wait_until;
use crate::transport::{TransportHandle, packet_channel};
use std::time::Duration;

#[tokio::test]
async fn an_onion_accept_loop_that_ended_by_itself_is_reported() {
    let dir = tempfile::TempDir::new().unwrap();
    let hostname = dir.path().join("hostname");
    let onion = format!("{}.onion\n", "a".repeat(56));
    std::fs::write(&hostname, onion).unwrap();
    let (tx, _rx) = packet_channel(8);
    let config = TorConfig {
        mode: Some("directory".to_string()),
        directory_service: Some(DirectoryServiceConfig {
            hostname_file: Some(hostname.to_str().unwrap().to_string()),
            bind_addr: Some("127.0.0.1:0".to_string()),
        }),
        ..Default::default()
    };
    let mut transport = TorTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    let accepts = transport.accept_task.as_ref().unwrap().abort_handle();
    // Asked through the handle, as the node asks.
    let mut handle = TransportHandle::Tor(transport);
    assert_eq!(handle.recv_task_finished(), Some(false));

    accepts.abort();
    assert!(
        wait_until(|| accepts.is_finished(), Duration::from_secs(5)).await,
        "precondition: the accept loop ends"
    );
    assert_eq!(
        handle.recv_task_finished(),
        Some(true),
        "defect: an onion service that accepts nobody any more is not reported"
    );
    handle.stop().await.unwrap();
    assert_eq!(handle.recv_task_finished(), None);
}
