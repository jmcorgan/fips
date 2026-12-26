//! Tests for `../inlets.rs`: what a start opens is what the receive loop
//! takes, and the channel outlives the taking.

use super::*;
use crate::node::netmon::NetChange;
use fips_core::transport::TransportId;
use tokio::sync::mpsc::error::TryRecvError;

/// An edge of the transport `id`.
fn edge(id: u32) -> TransportPresence {
    TransportPresence {
        transport_id: TransportId::new(id),
        present: true,
        health_relevant: true,
    }
}

#[test]
fn a_taken_exit_receiver_hears_a_child_and_stays_open_once_the_child_is_gone() {
    let mut inlets = Inlets::default();
    assert!(
        inlets.exit_tx().is_none() && inlets.take_exits().is_none(),
        "defect: an end of the exit channel exists before a start opens it"
    );

    inlets.open_exits();
    let child = inlets.exit_tx().expect("defect: no sender for a child");
    let mut rx = inlets.take_exits().expect("defect: no receiver to take");
    assert!(
        inlets.take_exits().is_none(),
        "defect: the receiver is taken twice"
    );

    child.try_send(Child::Mdns).unwrap();
    drop(child);
    assert_eq!(rx.try_recv(), Ok(Child::Mdns));
    assert_eq!(
        rx.try_recv(),
        Err(TryRecvError::Empty),
        "defect: the channel closed with its last child"
    );
}

#[test]
fn the_queued_presence_edges_come_once_in_order_and_leave_the_channel_to_the_loop() {
    let mut inlets = Inlets::default();
    assert!(
        inlets.presence_tx().is_none() && inlets.edges().is_empty(),
        "defect: a presence channel exists before a start opens it"
    );

    inlets.open_presence();
    let binder = inlets.presence_tx().expect("defect: no sender");
    binder.try_send(edge(1)).unwrap();
    binder.try_send(edge(2)).unwrap();
    assert_eq!(
        inlets.edges(),
        [edge(1), edge(2)],
        "defect: the queued edges are not the ones read"
    );
    assert_eq!(inlets.edges(), [], "defect: an edge is read twice");

    binder
        .try_send(edge(3))
        .expect("defect: reading the edges closed the channel");
    drop(binder);
    let mut rx = inlets.take_presence().expect("defect: no receiver to take");
    assert_eq!(rx.try_recv(), Ok(edge(3)));
    assert_eq!(
        rx.try_recv(),
        Err(TryRecvError::Empty),
        "defect: the channel closed with its last transport"
    );
    assert_eq!(
        inlets.edges(),
        [],
        "defect: edges are read from a receiver the loop has taken"
    );
}

/// A child or a transport of an earlier start reports to nobody: its sender is
/// on a channel the next start has replaced.
#[test]
fn a_second_open_replaces_both_ends_of_a_channel() {
    let mut inlets = Inlets::default();
    inlets.open_exits();
    inlets.open_presence();
    let child = inlets.exit_tx().unwrap();
    let binder = inlets.presence_tx().unwrap();

    inlets.open_exits();
    inlets.open_presence();
    assert!(
        child.is_closed() && binder.is_closed(),
        "defect: an earlier start's receiver is still held"
    );
    inlets.exit_tx().unwrap().try_send(Child::Dns).unwrap();
    inlets.presence_tx().unwrap().try_send(edge(1)).unwrap();
    assert_eq!(
        inlets.take_exits().unwrap().try_recv(),
        Ok(Child::Dns),
        "defect: the exit channel's ends are of two channels"
    );
    assert_eq!(
        inlets.take_presence().unwrap().try_recv(),
        Ok(edge(1)),
        "defect: the presence channel's ends are of two channels"
    );
}

#[test]
fn a_dropped_network_receiver_closes_the_detectors_channel_and_a_taken_one_does_not() {
    let mut inlets = Inlets::default();
    let (tx, rx) = mpsc::channel(1);
    inlets.set_netmon(rx);
    let mut rx = inlets.take_netmon().expect("defect: no receiver to take");
    inlets.drop_netmon();
    tx.try_send(NetChange::for_test(1)).unwrap();
    assert!(
        rx.try_recv().is_ok(),
        "defect: dropping an absent receiver closed the one the loop took"
    );

    inlets.set_netmon(rx);
    inlets.drop_netmon();
    assert!(
        tx.is_closed() && inlets.take_netmon().is_none(),
        "defect: the network receiver outlives its drop"
    );
}

#[test]
fn the_adapters_exits_are_taken_apart_from_the_childrens() {
    use crate::ipv6tun::lifecycle::Exit;

    let mut inlets = Inlets::default();
    inlets.open_exits();
    let (tx, rx) = mpsc::channel(1);
    inlets.set_adapter_exits(rx);
    tx.try_send(Exit::Tun).unwrap();
    let mut rx = inlets
        .take_adapter_exits()
        .expect("defect: no receiver to take");
    assert!(
        matches!(rx.try_recv(), Ok(Exit::Tun)) && inlets.take_adapter_exits().is_none(),
        "defect: the adapter's receiver is not the one it was given"
    );
    assert!(
        inlets.take_exits().is_some(),
        "defect: taking the adapter's receiver took the children's"
    );
}
