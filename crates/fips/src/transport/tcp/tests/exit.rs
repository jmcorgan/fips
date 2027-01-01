//! What the transport says once its accept loop has ended by itself, and what
//! becomes of a connection the loop had taken.

use super::*;
use crate::testutil::wait_until;
use crate::transport::framing::build_msg1_frame;
use crate::transport::packet_channel;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn an_accept_loop_that_ended_by_itself_is_reported_until_the_stop() {
    let (tx, _rx) = packet_channel(8);
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    assert_eq!(transport.recv_task_finished(), Some(false));

    transport.accept_task.as_ref().unwrap().abort();
    assert!(
        wait_until(
            || transport.recv_task_finished() == Some(true),
            Duration::from_secs(5)
        )
        .await,
        "defect: a transport that accepts nobody any more reads {:?}",
        transport.recv_task_finished()
    );
    transport
        .stop_async()
        .await
        .expect("defect: a transport whose accept loop has ended does not stop");
    assert_eq!(transport.recv_task_finished(), None);
}

#[tokio::test]
async fn a_connection_taken_before_the_accept_loop_ended_still_delivers() {
    let (tx, mut rx) = packet_channel(8);
    let config = TcpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut transport = TcpTransport::new(TransportId::new(1), None, config, tx);
    transport.start_async().await.unwrap();
    let mut peer = TcpStream::connect(transport.local_addr().unwrap())
        .await
        .unwrap();
    let frame = build_msg1_frame();
    for ended in [false, true] {
        if ended {
            let accepts = transport.accept_task.as_ref().unwrap();
            accepts.abort();
            assert!(
                wait_until(|| accepts.is_finished(), Duration::from_secs(5)).await,
                "precondition: the accept loop ends"
            );
        }
        peer.write_all(&frame).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
        assert_eq!(
            got.ok().flatten().map(|packet| packet.data.to_vec()),
            Some(frame.clone()),
            "defect: accept loop ended: {ended}, and the connection's frame is lost"
        );
    }
    transport.stop_async().await.unwrap();
}
