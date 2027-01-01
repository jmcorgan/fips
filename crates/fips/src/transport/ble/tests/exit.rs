//! Which of the transport's tasks count when one ends by itself: the accept
//! loop does, the scan does not.

use super::*;
use crate::testutil::wait_until;
use crate::transport::packet_channel;
use io::MockBleIo;
use std::time::Duration;

/// A started transport that accepts connections as `accepts` says and scans.
async fn started(accepts: bool) -> (BleTransport<MockBleIo>, crate::transport::PacketRx) {
    let (tx, rx) = packet_channel(8);
    let config = BleConfig {
        accept_connections: Some(accepts),
        scan: Some(true),
        ..Default::default()
    };
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let io = MockBleIo::new("hci0", near);
    let mut transport = BleTransport::new(TransportId::new(1), None, config, io, tx);
    transport.start_async().await.unwrap();
    (transport, rx)
}

/// Abort `task` and wait until it is gone.
async fn end(task: &Option<JoinHandle<()>>) {
    let task = task.as_ref().expect("precondition: the task was started");
    task.abort();
    assert!(
        wait_until(|| task.is_finished(), Duration::from_secs(5)).await,
        "precondition: the task ends"
    );
}

#[tokio::test]
async fn an_accept_loop_that_ended_by_itself_is_reported() {
    let (mut transport, _rx) = started(true).await;
    assert_eq!(transport.recv_task_finished(), Some(false));
    end(&transport.accept_task).await;
    assert_eq!(transport.recv_task_finished(), Some(true));
    transport.stop_async().await.unwrap();
    assert_eq!(transport.recv_task_finished(), None);
}

#[tokio::test]
async fn an_ended_scan_is_not_reported() {
    for (accepts, says) in [(true, Some(false)), (false, None)] {
        let (transport, _rx) = started(accepts).await;
        end(&transport.scan_probe_task).await;
        assert_eq!(
            transport.recv_task_finished(),
            says,
            "defect: accept_connections {accepts}"
        );
    }
}
