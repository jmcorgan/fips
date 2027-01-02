//! What the transport says, and what its binder sees, once a task of its own has
//! ended: that binder, or a loop of the binding it made.
//!
//! It needs no root. The transport starts on an interface no host has, so its
//! binder waits and makes no binding, and the tests put tasks of their own
//! where a binding's would be. Where the device must be there, they name the
//! loopback interface after the start.

use super::*;
use crate::testutil::wait_until;
use crate::transport::{PacketRx, TransportHandle, packet_channel};
use std::time::Duration;

/// An interface every host has.
const LOOPBACK: &str = if cfg!(target_os = "macos") {
    "lo0"
} else {
    "lo"
};

/// A started transport whose interface is missing.
async fn waiting() -> (EthernetTransport, PacketRx) {
    let (tx, rx) = packet_channel(8);
    let config = EthernetConfig {
        interface: "fipse-none0".to_string(),
        ..Default::default()
    };
    let mut eth = EthernetTransport::new(TransportId::new(1), None, config, tx);
    eth.start_async().await.unwrap();
    (eth, rx)
}

/// Abort the transport's binder and wait until it is gone.
async fn end_binder(eth: &EthernetTransport) {
    let binder = eth.binder_task.as_ref().expect("precondition: a binder");
    binder.abort();
    assert!(
        wait_until(|| binder.is_finished(), Duration::from_secs(5)).await,
        "precondition: the binder ends"
    );
}

/// Give the binding a receive loop and a beacon, each running or ended.
async fn bind(eth: &EthernetTransport, receiving: bool, beaconing: bool) {
    let mut tasks = Vec::new();
    for runs in [receiving, beaconing] {
        let task = tokio::spawn(std::future::pending());
        if !runs {
            task.abort();
            assert!(
                wait_until(|| task.is_finished(), Duration::from_secs(5)).await,
                "precondition: the loop ends"
            );
        }
        tasks.push(task);
    }
    *eth.binding.tasks.lock().unwrap() = tasks;
}

#[tokio::test]
async fn a_transport_waiting_for_its_interface_is_reported_only_once_its_binder_ends() {
    let (eth, _rx) = waiting().await;
    // Asked through the handle, as the node asks.
    let mut handle = TransportHandle::Ethernet(eth);
    assert_eq!(
        handle.recv_task_finished(),
        Some(false),
        "defect: a missing interface reads as an end"
    );
    let TransportHandle::Ethernet(eth) = &handle else {
        unreachable!()
    };
    end_binder(eth).await;
    assert_eq!(
        handle.recv_task_finished(),
        Some(true),
        "defect: a transport nothing binds again is not reported"
    );
    handle.stop().await.unwrap();
    assert_eq!(handle.recv_task_finished(), None);
}

#[tokio::test]
async fn an_ended_receive_loop_is_not_reported_while_the_binder_can_replace_it() {
    let (eth, _rx) = waiting().await;
    bind(&eth, false, true).await;
    assert_eq!(eth.recv_task_finished(), Some(false));
    end_binder(&eth).await;
    assert_eq!(eth.recv_task_finished(), Some(true));
}

/// A beacon that gave up does not make the receive loop beside it deaf.
#[tokio::test]
async fn a_running_receive_loop_is_not_reported_whatever_else_has_ended() {
    let (mut eth, _rx) = waiting().await;
    end_binder(&eth).await;
    eth.interface = LOOPBACK.to_string();
    for beaconing in [true, false] {
        bind(&eth, true, beaconing).await;
        assert_eq!(
            eth.recv_task_finished(),
            Some(false),
            "defect: the beacon runs: {beaconing}"
        );
    }
}

/// The receive loop goes on waiting on a socket whose device has gone, and
/// with the binder ended nothing binds the device that takes its name.
#[tokio::test]
async fn a_receive_loop_whose_device_went_is_reported_once_the_binder_has_ended() {
    let (mut eth, _rx) = waiting().await;
    bind(&eth, true, false).await;
    assert_eq!(
        eth.recv_task_finished(),
        Some(false),
        "defect: a device whose return the binder waits for reads as an end"
    );
    end_binder(&eth).await;
    bind(&eth, true, false).await;
    assert_eq!(
        eth.recv_task_finished(),
        Some(true),
        "defect: a transport whose device is gone is not reported"
    );

    let index = io::interface_index(LOOPBACK).expect("precondition: a loopback interface");
    eth.interface = LOOPBACK.to_string();
    for (bound, ended) in [(index, false), (index + 1, true)] {
        eth.binding.bound_index.store(bound, Ordering::Relaxed);
        assert_eq!(
            eth.recv_task_finished(),
            Some(ended),
            "defect: bound to device {bound}, and the interface is {index}"
        );
    }
}

/// Either loop gives its socket up by ending, and the binder binds again for a
/// beacon that gave up as it does for a receive loop.
#[tokio::test]
async fn a_look_reads_a_binding_as_running_only_while_both_its_loops_run() {
    let (eth, _rx) = waiting().await;
    assert!(!eth.context().look().running, "with no binding");
    for (receiving, beaconing) in [(true, true), (true, false), (false, true), (false, false)] {
        bind(&eth, receiving, beaconing).await;
        assert_eq!(
            eth.context().look().running,
            receiving && beaconing,
            "receiving: {receiving}, beaconing: {beaconing}"
        );
    }
}
