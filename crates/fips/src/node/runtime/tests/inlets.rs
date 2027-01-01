//! Tests for `../inlets.rs`: what a start opens is what the receive loop
//! takes, and the channel outlives the taking.

use super::*;
use crate::node::netmon::NetChange;
use crate::transport::ReceivedPacket;
use fips_core::transport::{TransportAddr, TransportId};
use tokio::sync::mpsc::error::TryRecvError;

/// What a receive loop takes from `inlets`, over a packet channel opened for
/// it.
fn taken(inlets: &mut Inlets) -> Taken {
    inlets.open_packets(1);
    inlets.take().expect("defect: nothing to take")
}

/// The receiver in `kept`, which must be the node's own and not an idle one.
#[track_caller]
fn held<T>(kept: Kept<T>) -> mpsc::Receiver<T> {
    let (rx, idle) = kept;
    assert!(
        idle.is_none(),
        "defect: an idle channel is handed out in place of the one held"
    );
    rx
}

/// Whether `kept` is an idle channel, which stays open while its sender is
/// held.
fn idle<T>(kept: &mut Kept<T>) -> bool {
    kept.1.is_some() && matches!(kept.0.try_recv(), Err(TryRecvError::Empty))
}

/// An edge of the transport `id`.
fn edge(id: u32) -> TransportPresence {
    TransportPresence {
        transport_id: TransportId::new(id),
        present: true,
        health_relevant: true,
    }
}

/// A packet from the transport `id`.
fn packet(id: u32) -> ReceivedPacket {
    ReceivedPacket::new(
        TransportId::new(id),
        TransportAddr::from_string("nobody"),
        vec![0; 2],
    )
}

#[test]
fn the_packet_channel_holds_the_size_asked_for_and_every_sender_feeds_the_receiver_taken() {
    let mut inlets = Inlets::default();
    assert!(
        inlets.packets_gone() && inlets.packet_tx().is_none(),
        "defect: a packet channel exists before a start opens it"
    );

    let first = inlets.open_packets(2);
    let late = inlets.packet_tx().expect("defect: no sender to clone");
    first.try_send(packet(1)).unwrap();
    late.try_send(packet(2))
        .expect("defect: the channel holds fewer packets than asked for");
    assert!(
        first.try_send(packet(3)).is_err(),
        "defect: the channel holds more packets than asked for"
    );

    assert_eq!(
        inlets.packets().map(|rx| rx.len()),
        Some(2),
        "defect: the packets are not on the receiver the node holds"
    );
    let mut rx = inlets.take().expect("defect: no receiver to take").packets;
    assert!(
        inlets.packets().is_none() && inlets.take().is_none(),
        "defect: the receiver is taken twice"
    );
    for id in [1, 2] {
        assert_eq!(
            rx.try_recv().map(|p| p.transport_id).ok(),
            Some(TransportId::new(id)),
            "defect: a packet is lost or out of order"
        );
    }
    drop((first, late));
    assert_eq!(
        rx.try_recv().err(),
        Some(TryRecvError::Empty),
        "defect: the channel closed with its last transport"
    );
}

#[test]
fn a_drop_of_the_packet_channel_lets_go_of_both_ends() {
    let mut inlets = Inlets::default();
    let transport = inlets.open_packets(1);
    inlets.drop_packets();
    assert!(
        inlets.packets_gone() && inlets.packet_tx().is_none(),
        "defect: the node still holds an end of the packet channel"
    );
    assert!(
        transport.is_closed(),
        "defect: a transport can still send to a node that dropped the channel"
    );

    // Once the receive loop has taken the receiver, the sender is the only end
    // left to drop.
    let transport = inlets.open_packets(1);
    let mut rx = inlets.take().unwrap().packets;
    assert!(
        !inlets.packets_gone(),
        "defect: a channel whose sender is held reads as gone"
    );
    inlets.drop_packets();
    drop(transport);
    assert_eq!(
        rx.try_recv().err(),
        Some(TryRecvError::Disconnected),
        "defect: a sender outlives the drop"
    );
}

#[test]
fn a_taken_exit_receiver_hears_a_child_and_stays_open_once_the_child_is_gone() {
    let mut inlets = Inlets::default();
    assert!(
        inlets.exit_tx().is_none() && idle(&mut taken(&mut inlets).exits),
        "defect: an end of the exit channel exists before a start opens it"
    );

    inlets.open_exits();
    let child = inlets.exit_tx().expect("defect: no sender for a child");
    let mut rx = held(taken(&mut inlets).exits);
    assert!(
        idle(&mut taken(&mut inlets).exits),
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
    let mut rx = held(taken(&mut inlets).presence);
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
    let taken = taken(&mut inlets);
    assert_eq!(
        held(taken.exits).try_recv(),
        Ok(Child::Dns),
        "defect: the exit channel's ends are of two channels"
    );
    assert_eq!(
        held(taken.presence).try_recv(),
        Ok(edge(1)),
        "defect: the presence channel's ends are of two channels"
    );
}

#[test]
fn a_dropped_network_receiver_closes_the_detectors_channel_and_a_taken_one_does_not() {
    let mut inlets = Inlets::default();
    let (tx, rx) = mpsc::channel(1);
    inlets.set_netmon(rx);
    let mut rx = held(taken(&mut inlets).netmon);
    inlets.drop_netmon();
    tx.try_send(NetChange::for_test(1)).unwrap();
    assert!(
        rx.try_recv().is_ok(),
        "defect: dropping an absent receiver closed the one the loop took"
    );

    inlets.set_netmon(rx);
    inlets.drop_netmon();
    assert!(
        tx.is_closed() && idle(&mut taken(&mut inlets).netmon),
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
    inlets.exit_tx().unwrap().try_send(Child::Mdns).unwrap();
    let taken = taken(&mut inlets);
    assert!(
        matches!(held(taken.adapter_exits).try_recv(), Ok(Exit::Tun)),
        "defect: the adapter's receiver is not the one it was given"
    );
    assert_eq!(
        held(taken.exits).try_recv(),
        Ok(Child::Mdns),
        "defect: the children's receiver is not the one a start opened"
    );
}

#[test]
fn a_take_with_no_packet_channel_leaves_every_other_receiver() {
    let mut inlets = Inlets::default();
    inlets.open_exits();
    inlets.open_presence();
    let (_adapter, rx) = mpsc::channel(1);
    inlets.set_adapter_exits(rx);
    let (_netmon, rx) = mpsc::channel(1);
    inlets.set_netmon(rx);
    assert!(
        inlets.take().is_none(),
        "defect: a node with no packet channel has receivers to serve"
    );

    let taken = taken(&mut inlets);
    assert_eq!(
        [
            taken.exits.1.is_some(),
            taken.adapter_exits.1.is_some(),
            taken.presence.1.is_some(),
            taken.netmon.1.is_some(),
        ],
        [false; 4],
        "defect: a refused take lost the exits, the adapter's exits, the \
         presence edges or the changes of network"
    );
}

/// An idle channel comes with its sender, and closes when that is dropped, so
/// whoever reads the receiver has to hold both.
#[test]
fn a_receiver_no_start_made_is_taken_as_an_idle_channel_with_its_sender() {
    fn open_until_its_sender_goes<T>(mut kept: Kept<T>) -> bool {
        let open = idle(&mut kept);
        let (mut rx, sender) = kept;
        drop(sender);
        open && matches!(rx.try_recv(), Err(TryRecvError::Disconnected))
    }

    let taken = taken(&mut Inlets::default());
    assert_eq!(
        [
            open_until_its_sender_goes(taken.exits),
            open_until_its_sender_goes(taken.adapter_exits),
            open_until_its_sender_goes(taken.presence),
            open_until_its_sender_goes(taken.netmon),
        ],
        [true; 4],
        "defect: an idle exit, adapter exit, presence or network channel is \
         not open exactly as long as the sender handed out with it"
    );
}
