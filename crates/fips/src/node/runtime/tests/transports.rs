//! Tests for `../transports.rs`: what the node keeps beside a transport is
//! read and dropped apart from the transport itself.

use super::*;
use crate::config::UdpConfig;
use crate::transport::packet_channel;
use crate::transport::udp::UdpTransport;
use fips_core::identity::PeerIdentity;
#[cfg(unix)]
use std::sync::Arc;

/// Two UDP transports, neither started, with their ids.
fn two() -> (Transports, [TransportId; 2]) {
    let mut transports = Transports::new();
    let (tx, _) = packet_channel(1);
    let ids = [(); 2].map(|()| {
        let id = transports.next_id();
        let udp = UdpTransport::new(id, None, UdpConfig::default(), tx.clone());
        transports.insert(id, TransportHandle::Udp(udp));
        id
    });
    (transports, ids)
}

/// Set the kernel's count of the drops at `id`'s socket.
fn dropped(transports: &Transports, id: TransportId, count: u64) {
    match transports.get(&id) {
        Some(TransportHandle::Udp(udp)) => udp.stats().set_kernel_drops(count),
        _ => panic!("precondition: a UDP transport {id}"),
    }
}

#[test]
fn ids_start_at_one_and_one_of_a_removed_transport_is_not_given_again() {
    let (mut transports, ids) = two();
    assert_eq!(
        ids,
        [1, 2].map(TransportId::new),
        "defect: the ids a new node gives its transports"
    );
    assert!(
        transports.remove(&ids[1]).is_some(),
        "precondition: the last transport was held"
    );
    assert_eq!(
        transports.next_id(),
        TransportId::new(3),
        "defect: an id is given twice"
    );
}

#[test]
fn a_transport_is_named_once_when_it_starts_dropping_and_again_only_after_a_quiet_sample() {
    let (mut transports, [first, second]) = two();
    assert_eq!(transports.sample_drops(), [], "defect: no kernel drop yet");
    assert!(!transports.dropping(), "defect: no kernel drop yet");

    dropped(&transports, second, 5);
    assert_eq!(
        transports.sample_drops(),
        [second],
        "defect: the transport that started dropping is not the one named"
    );
    dropped(&transports, second, 6);
    assert_eq!(
        transports.sample_drops(),
        [],
        "defect: a transport still dropping is named again"
    );
    assert!(transports.dropping(), "defect: the second drop is not seen");

    assert_eq!(transports.sample_drops(), [], "defect: nothing new dropped");
    assert!(
        !transports.dropping(),
        "defect: a sample with no new drop leaves the transport dropping"
    );
    dropped(&transports, first, 1);
    dropped(&transports, second, 7);
    let mut named = transports.sample_drops();
    named.sort_by_key(TransportId::as_u32);
    assert_eq!(
        named,
        [first, second],
        "defect: a transport that drops again is not named"
    );
}

#[test]
fn a_removed_transport_leaves_its_drop_sample_until_it_is_forgotten() {
    let (mut transports, [_, id]) = two();
    dropped(&transports, id, 1);
    transports.sample_drops();
    assert!(
        transports.remove(&id).is_some() && !transports.contains_key(&id),
        "precondition: the transport is taken out"
    );
    assert!(
        transports.dropping(),
        "defect: the drop sample went with the transport"
    );
    transports.forget_drops(&id);
    assert!(
        !transports.dropping(),
        "defect: a forgotten drop sample still counts"
    );
}

#[test]
fn a_removed_transport_leaves_the_record_of_its_adoption_until_that_is_removed() {
    let (mut transports, [id, _]) = two();
    let peer = PeerIdentity::from_pubkey(crate::Identity::generate().pubkey());
    let remote = "198.51.100.7:4000"
        .parse()
        .expect("precondition: a socket address");
    transports
        .adopted_mut()
        .insert(id, peer.npub(), *peer.node_addr(), remote);
    assert!(
        transports.remove(&id).is_some() && !transports.contains_key(&id),
        "precondition: the transport is taken out"
    );
    assert!(
        transports.adopted().contains(&id),
        "defect: the record of the adoption went with the transport"
    );
    transports.adopted_mut().remove(&id);
    assert!(
        !transports.adopted().contains(&id),
        "defect: a removed record still counts the transport as adopted"
    );
}

#[cfg(unix)]
#[test]
fn a_watched_socket_outlives_its_transport_and_a_closed_one_is_forgotten() {
    let (mut transports, [id, _]) = two();
    let [closed, open, last] = [(); 3].map(|()| Arc::new(()));
    transports.watch_socket(Arc::downgrade(&closed));
    transports.watch_socket(Arc::downgrade(&open));
    drop(closed);
    transports.remove(&id);
    transports.watch_socket(Arc::downgrade(&last));

    let held: Vec<bool> = transports
        .take_sockets()
        .iter()
        .map(|socket| socket.strong_count() > 0)
        .collect();
    assert_eq!(
        held,
        [true, true],
        "defect: a teardown does not wait on the open sockets and no other"
    );
    assert!(
        transports.take_sockets().is_empty(),
        "defect: a second teardown waits on the first one's sockets"
    );
}
