//! Listeners count against the node's flow ceiling.
//!
//! Every listener a client binds holds a daemon socket pair half and a task
//! until the client closes it, so a registry that let listeners past
//! `max_flows` let one client bind until the daemon ran out of descriptors.
//! These tests fill the ceiling with listeners and flows together and check
//! that the next `listen` or `connect` is refused with the existing
//! `TooManyFlows`, which a client reads as `EMFILE`.
//!
//! The suite's limits allow eight flows.

use super::tests::{HostClock, arrivals, at, key, limits, peer, sink};
use super::*;
use crate::native::protocol::errno;

/// Bind `count` listeners on consecutive ports from 4242, returning the ports.
fn bind(registry: &mut Registry, count: usize) -> Vec<u16> {
    (0..count as u16)
        .map(|offset| {
            let (tx, _rx) = arrivals();
            registry.listen(Some(4242 + offset), tx).unwrap()
        })
        .collect()
}

/// Open `count` flows to one peer from ephemeral ports.
fn open(registry: &mut Registry, count: usize) {
    for _ in 0..count {
        let (tx, _rx) = sink();
        registry
            .connect(key(1), 5000, None, tx, at::<HostClock>(0))
            .unwrap();
    }
}

#[test]
fn a_listen_past_the_ceiling_of_flows_and_listeners_is_refused_with_emfile() {
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    bind(&mut registry, max / 2);
    open(&mut registry, max - max / 2);

    let (tx, _rx) = arrivals();
    let refused = registry.listen(None, tx).unwrap_err();
    assert_eq!(refused, RegistryError::TooManyFlows(max));
    assert_eq!(errno(&refused), "EMFILE");

    let (tx, _rx) = arrivals();
    assert_eq!(
        registry.listen(Some(6000), tx).unwrap_err(),
        RegistryError::TooManyFlows(max),
        "a named port is refused at the ceiling as an ephemeral one is"
    );
}

#[test]
fn listeners_alone_cannot_pass_the_ceiling() {
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    bind(&mut registry, max);

    let (tx, _rx) = arrivals();
    assert_eq!(
        registry.listen(None, tx).unwrap_err(),
        RegistryError::TooManyFlows(max)
    );
    assert_eq!(registry.port_count(), max, "the refusal claimed no port");
}

#[test]
fn a_connect_counts_the_listeners_a_client_holds() {
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    bind(&mut registry, max - 1);
    open(&mut registry, 1);

    let (tx, _rx) = sink();
    assert_eq!(
        registry
            .connect(key(1), 5000, None, tx, at::<HostClock>(0))
            .unwrap_err(),
        RegistryError::TooManyFlows(max)
    );
}

#[test]
fn a_released_listener_gives_its_slot_back() {
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    let ports = bind(&mut registry, max);

    registry.release_listener(ports[0]);
    let (tx, _rx) = arrivals();
    assert!(
        registry.listen(None, tx).is_ok(),
        "the slot a closed listener held stayed taken"
    );
}

#[test]
fn below_the_ceiling_listen_and_connect_behave_as_before() {
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    bind(&mut registry, max / 2);
    open(&mut registry, 1);

    let (tx, _rx) = arrivals();
    let port = registry.listen(None, tx).unwrap();
    assert!(port >= PORT_EPHEMERAL_MIN);

    let (tx, _rx) = arrivals();
    assert_eq!(
        registry.listen(Some(4242), tx).unwrap_err(),
        RegistryError::PortTaken(4242),
        "a held port is still refused as taken, not as the ceiling"
    );

    let (tx, _rx) = sink();
    assert!(
        registry
            .connect(key(1), 5000, None, tx, at::<HostClock>(0))
            .is_ok()
    );
}

#[test]
fn an_arrival_is_not_refused_for_the_listeners_a_client_holds() {
    // Arrivals are counted against flows alone: a listener is what an arrival
    // lands on, so counting it there would let a client's binds refuse the
    // peers it listens for.
    let max = limits().max_flows;
    let mut registry = Registry::new(limits());
    bind(&mut registry, max);

    assert!(
        matches!(
            registry.deliver(peer(7), key(7), 5000, 4242, at::<HostClock>(0)),
            Delivery::Arrived(..)
        ),
        "an arrival on a held listener was refused for the listeners alone"
    );
}
