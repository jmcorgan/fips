//! Tests for `../adapter.rs`: what an attach made is what the receive loop
//! takes and a detach drops, and the payload limit reaches the adapter once
//! for each change.

use super::*;
use crate::ipv6tun::config::Settings;
use crate::ipv6tun::link::{Datagram, Learned, MeshLink, any_key, pair};
use tokio::sync::mpsc::error::TryRecvError;

fn adapter() -> Adapter {
    Adapter::new(Handles::new(
        "fd00::1".parse().unwrap(),
        Settings::with_tun(false),
    ))
}

/// An adapter linked as an attach links it, with the adapter's end.
fn linked() -> (Adapter, MeshLink) {
    let mut adapter = adapter();
    let (mesh, host_link, datagrams, learned) = pair(1, 1);
    adapter.link(host_link, datagrams, learned);
    (adapter, mesh)
}

#[test]
fn an_attach_leaves_both_receivers_to_be_taken_once_and_the_link_open() {
    let mut fresh = adapter();
    assert!(
        !fresh.linked() && fresh.take_datagrams().is_none() && fresh.take_learned().is_none(),
        "defect: an end of the link exists before an attach"
    );

    let (mut adapter, mut mesh) = linked();
    let datagram = Datagram {
        peer: any_key(),
        payload: vec![1],
    };
    let learned = Learned {
        peer: any_key(),
        seq: 1,
    };
    mesh.datagrams.try_send(datagram.clone()).unwrap();
    mesh.learned.try_send(learned).unwrap();

    let mut datagrams = adapter.take_datagrams().expect("defect: no receiver");
    let mut keys = adapter.take_learned().expect("defect: no receiver");
    assert!(
        adapter.take_datagrams().is_none() && adapter.take_learned().is_none(),
        "defect: a receiver is taken twice"
    );
    assert_eq!(
        (datagrams.try_recv(), keys.try_recv()),
        (Ok(datagram), Ok(learned)),
        "defect: a receiver taken is not the one the adapter sends to"
    );
    assert!(
        adapter.linked() && mesh.from_mesh.try_recv() == Err(TryRecvError::Empty),
        "defect: taking the receivers ended the link"
    );
}

#[test]
fn an_unlink_ends_the_link_in_both_directions() {
    let (mut adapter, mut mesh) = linked();
    adapter.unlink();
    assert!(
        !adapter.linked() && mesh.from_mesh.try_recv() == Err(TryRecvError::Disconnected),
        "defect: the node still holds its sender"
    );
    assert!(
        mesh.datagrams.is_closed() && mesh.learned.is_closed(),
        "defect: the node still holds a receiver"
    );
}

#[test]
fn a_payload_limit_is_pushed_once_for_each_change_and_only_recorded_with_no_link() {
    let mut adapter = adapter();
    let first = adapter.mtu().published();
    adapter.publish(first + 1);
    assert_eq!(
        adapter.mtu().published(),
        first + 1,
        "defect: a limit published with no link is not there for the attach"
    );

    let (mut mesh, host_link, datagrams, learned) = pair(1, 1);
    adapter.link(host_link, datagrams, learned);
    for limit in [first + 1, first + 2, first + 2, first] {
        adapter.publish(limit);
    }
    let pushed: Vec<_> = std::iter::from_fn(|| mesh.from_mesh.try_recv().ok()).collect();
    assert_eq!(
        pushed,
        [first + 2, first].map(|payload_limit| FromMesh::NodeMtu { payload_limit }),
        "defect: the adapter is not told of each change once"
    );
}
