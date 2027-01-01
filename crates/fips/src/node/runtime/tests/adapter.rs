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

/// A datagram fits whole up to the limit itself. Over it, one that rebuilds to
/// an IPv6 packet of ours is cut to pieces that each fit, and any other is too
/// big. A drawn identification is in each piece, so the pieces are compared by
/// their sizes.
#[test]
fn a_datagram_fits_whole_or_in_pieces_or_not_at_all() {
    let (adapter, peer) = (adapter(), any_key());
    let mut packet = vec![0u8; 640];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&600u16.to_be_bytes());
    packet[6..8].copy_from_slice(&[17, 64]);
    packet[8..24].copy_from_slice(&adapter.ipv6tun().our_addr().octets());
    packet[24..40].copy_from_slice(peer.address().as_bytes());
    let payload = crate::ipv6tun::ipv6_shim::compress_ipv6(&packet).expect("an IPv6 packet");
    let len = u16::try_from(payload.len()).expect("it is short");

    assert_eq!(adapter.fit(&peer, &payload, len), Fitted::Whole);
    let Fitted::Pieces(pieces) = adapter.fit(&peer, &payload, len - 1) else {
        panic!("defect: a packet over the limit is not cut");
    };
    assert!(
        pieces.len() > 1 && pieces.iter().all(|piece| piece.len() < usize::from(len)),
        "defect: a piece is over the limit"
    );
    assert_eq!(
        adapter.fit(&peer, &[1; 200], 199),
        Fitted::TooBig,
        "defect: what is no packet of ours is cut"
    );
}

#[test]
fn an_attach_leaves_both_receivers_to_be_taken_once_and_the_link_open() {
    let mut fresh = adapter();
    let mut none = fresh.take();
    assert!(
        !fresh.linked() && none.datagrams.1.is_some() && none.learned.1.is_some(),
        "defect: an end of the link exists before an attach"
    );
    assert_eq!(
        (
            none.app.0.try_recv(),
            none.datagrams.0.try_recv(),
            none.learned.0.try_recv()
        ),
        (
            Err(TryRecvError::Empty),
            Err(TryRecvError::Empty),
            Err(TryRecvError::Empty)
        ),
        "defect: a channel that stands in for a missing one is not open"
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

    let taken = adapter.take();
    let ((mut datagrams, None), (mut keys, None)) = (taken.datagrams, taken.learned) else {
        panic!("defect: an idle channel is handed out in place of the link's");
    };
    let again = adapter.take();
    assert!(
        again.datagrams.1.is_some() && again.learned.1.is_some(),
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
fn the_packets_of_a_tun_the_embedder_owns_are_taken_with_the_links() {
    let mut adapter = adapter();
    let (tx, rx) = mpsc::channel(1);
    adapter.ipv6tun_mut().install_outbound(rx);
    tx.try_send(vec![7]).unwrap();
    let (mut packets, idle) = adapter.take().app;
    assert_eq!(
        (packets.try_recv(), idle.is_none()),
        (Ok(vec![7]), true),
        "defect: the embedder's packets are not on the receiver taken"
    );
    assert!(
        adapter.take().app.1.is_some(),
        "defect: the receiver is taken twice"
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
