//! What an instance says once a task it receives with has ended by itself:
//! its receive loop, or the binder of one bound to an interface.

use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::testutil::wait_until;
use crate::transport::packet_channel;

#[tokio::test]
async fn a_receive_loop_that_ended_by_itself_is_reported() {
    let (tx, _rx) = packet_channel(8);
    let config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(TransportId::new(1), None, config, tx);
    udp.start_async().await.unwrap();
    assert_eq!(udp.recv_task_finished(), Some(false));

    udp.end_receive().await;
    assert_eq!(udp.recv_task_finished(), Some(true));
    udp.stop_async()
        .await
        .expect("defect: an instance whose receive loop has ended does not stop");
    assert_eq!(udp.recv_task_finished(), None);
}

/// An instance bound to an interface no host has, started: a binder and no
/// socket.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn waiting() -> (UdpTransport, crate::transport::PacketRx) {
    let (tx, rx) = packet_channel(8);
    let config = UdpConfig {
        bind_addr: Some("0.0.0.0:0".to_string()),
        interface: Some("fipsx-none0".to_string()),
        ..Default::default()
    };
    let mut udp = UdpTransport::new(TransportId::new(1), None, config, tx);
    udp.start_async().await.unwrap();
    (udp, rx)
}

/// Abort the instance's binder and wait until it is gone.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn end_binder(udp: &UdpTransport) {
    let binder = udp.binder_task.as_ref().expect("precondition: a binder");
    binder.abort();
    assert!(
        wait_until(|| binder.is_finished(), Duration::from_secs(5)).await,
        "precondition: the binder ends"
    );
}

/// Give the instance a socket with its receive loop, as its binder would, and
/// record that its interface had `index` then.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn hold(udp: &UdpTransport, index: Option<u32>) {
    let raw = UdpRawSocket::open("127.0.0.1:0".parse().unwrap(), 65_536, 65_536).unwrap();
    udp.opener()
        .hold(raw, index)
        .expect("precondition: the instance holds a socket");
}

/// Name the loopback interface, which every host has, as the instance's, and
/// return its index.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn on_loopback(udp: &mut UdpTransport) -> u32 {
    let name = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    udp.config.interface = Some(name.to_string());
    io::interface_index(name).expect("precondition: a loopback interface")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_instance_waiting_for_its_interface_is_reported_only_once_its_binder_ends() {
    let (mut udp, _rx) = waiting().await;
    assert_eq!(
        udp.recv_task_finished(),
        Some(false),
        "defect: a missing interface reads as an end"
    );
    end_binder(&udp).await;
    assert_eq!(udp.recv_task_finished(), Some(true));
    udp.stop_async().await.unwrap();
    assert_eq!(udp.recv_task_finished(), None);
}

/// The instance's own binder would drop the ended loop at some point during
/// the test, so one that does nothing stands in for it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_ended_receive_loop_with_a_binder_to_replace_it_is_not_reported() {
    let (mut udp, _rx) = waiting().await;
    end_binder(&udp).await;
    udp.binder_task = Some(tokio::spawn(std::future::pending()));
    hold(&udp, None);

    udp.end_receive().await;
    assert_eq!(
        udp.recv_task_finished(),
        Some(false),
        "defect: a receive loop the binder will replace reads as an end"
    );
}

/// Without its binder the instance still receives, until its interface goes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn an_ended_binder_beside_a_running_receive_loop_is_not_reported() {
    let (mut udp, _rx) = waiting().await;
    end_binder(&udp).await;
    let index = on_loopback(&mut udp);
    hold(&udp, Some(index));
    assert_eq!(udp.recv_task_finished(), Some(false));

    udp.end_receive().await;
    assert_eq!(udp.recv_task_finished(), Some(true));
}

/// The receive loop goes on waiting on a socket whose interface has gone, and
/// with the binder ended nothing binds the interface that takes its name.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_receive_loop_whose_interface_went_is_reported_once_the_binder_has_ended() {
    let (mut udp, _rx) = waiting().await;
    end_binder(&udp).await;
    hold(&udp, Some(1));
    assert_eq!(
        udp.recv_task_finished(),
        Some(true),
        "defect: an instance whose interface is gone is not reported"
    );
    let index = on_loopback(&mut udp);
    hold(&udp, Some(index + 1));
    assert_eq!(
        udp.recv_task_finished(),
        Some(true),
        "defect: an instance whose interface was replaced is not reported"
    );
}

/// An operator reads these words in the log of a detach. An interface that is not
/// there is named before one that was replaced, and both before the receive loop,
/// which need not end with them.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn what_ended_a_binding_is_named_the_interface_first() {
    let (mut udp, _rx) = waiting().await;
    end_binder(&udp).await;
    let index = on_loopback(&mut udp);
    let loopback = udp.config.interface.clone().unwrap();
    hold(&udp, Some(index));
    let reason = |interface: &str, index| udp.binding.detach_reason(interface, index);

    assert_eq!(reason(&loopback, Some(index)), None);
    for other in [Some(index + 1), None] {
        assert_eq!(reason(&loopback, other), Some("interface replaced"));
    }
    udp.end_receive().await;
    assert_eq!(reason("fipsx-none0", Some(index)), Some("interface gone"));
    assert_eq!(
        reason(&loopback, Some(index + 1)),
        Some("interface replaced")
    );
    assert_eq!(reason(&loopback, Some(index)), Some("socket died"));
}
