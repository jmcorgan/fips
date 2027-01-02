//! The encrypt workers' reports of sends to unreachable addresses
//! (`encrypt_worker.rs`) and the node's handling of them
//! (`handlers/path.rs`): which failures a worker reports, and that a report
//! reaches the path it names. And which failures of the node's own sends its
//! path machines are told of, and as what. And what a send that is refused
//! costs the epoch it was sealed under: whether it took a counter, and
//! whether that counter is recorded as never sent. Loopback nodes only.

use super::paths::{
    active_of, exchange, loopback, prepared_pair, second_transport, state_at, t2, transport_at,
};
use super::roam_redial::{Multipath, Pair, arm_from_tap};
use super::spanning_tree::{TestNode, cleanup_nodes};
use super::*;
use crate::node::unsent::Unsent;
use crate::testutil::capture_logs_scoped;
use fips_core::proto::path::PathState;
use fips_core::proto::rekey::{EpochTag, Slot};
use std::net::SocketAddr;

/// Only unix starts encrypt workers, so only unix builds their reporter.
#[cfg(unix)]
#[test]
fn a_worker_reports_only_an_unreachable_destination() {
    use crate::node::encrypt_worker::report_failure;
    use crate::node::handlers::path::SendReport;
    use std::io::{Error, ErrorKind};
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let transport = TransportId::new(3);
    let dest: SocketAddr = "198.51.100.9:2121".parse().unwrap();
    for kind in [ErrorKind::NetworkUnreachable, ErrorKind::NetworkDown] {
        report_failure(Some(&tx), transport, dest, &Error::from(kind));
        assert_eq!(
            rx.try_recv(),
            Ok(SendReport { transport, dest }),
            "{kind:?}"
        );
    }
    report_failure(
        Some(&tx),
        transport,
        dest,
        &Error::from(ErrorKind::PermissionDenied),
    );
    assert!(rx.try_recv().is_err(), "a send refused for another reason");
    // A full channel drops the report and does not block.
    let unreachable = Error::from(ErrorKind::HostUnreachable);
    for _ in 0..3 {
        report_failure(Some(&tx), transport, dest, &unreachable);
    }
    assert!(rx.try_recv().is_ok() && rx.try_recv().is_ok());
    assert!(rx.try_recv().is_err(), "the third report was dropped");
    report_failure(None, transport, dest, &unreachable);
}

/// A send that finds no connection is reported to the path machine as a
/// connection gone, not as an address unreachable, and a failure that says
/// nothing of the path is not reported.
#[test]
fn a_failed_send_reports_an_unreachable_address_and_a_lost_connection_apart() {
    use crate::node::path_failure;
    use crate::transport::TransportError;
    use fips_core::proto::path::Input;
    let (transport, addr) = (t2(), TransportAddr::from_string("198.51.100.9:2121"));
    let told = |e: TransportError| path_failure(&e, transport, &addr);
    assert_eq!(
        told(TransportError::Unreachable("no route".into())),
        Some(Input::SendFailed {
            transport,
            addr: addr.clone()
        })
    );
    assert_eq!(
        told(TransportError::NotConnected),
        Some(Input::Dropped {
            transport,
            addr: addr.clone()
        })
    );
    for e in [
        TransportError::SendFailed("outbound queue full".into()),
        TransportError::NotStarted,
        TransportError::Timeout,
    ] {
        assert_eq!(told(e), None);
    }
}

/// Two linked nodes with multipath enabled, A (0) dialling B (1) at B's
/// address `b1`, which has the form of a socket address, and each with a
/// second loopback transport `t2()`. A holds p, (t1, `b1`), and q (`t2()`,
/// B2), both Live, p active. Returns the nodes, B's address, `b1` and B2.
/// The tests of one process share the loopback addresses, so each gives a
/// `b1` of its own.
async fn socket_pair(b1: &str) -> (Vec<TestNode>, NodeAddr, SocketAddr, TransportAddr) {
    let b1: SocketAddr = b1.parse().unwrap();
    let mut nodes = prepared_pair(|nodes| {
        let t1 = nodes[1].transport_id;
        nodes[1].addr = transport_at(&mut nodes[1], t1, &b1.to_string());
    })
    .await;
    second_transport(&mut nodes[0], t2(), 1280);
    let b2 = second_transport(&mut nodes[1], t2(), 1280);
    let b = *nodes[1].node.node_addr();
    nodes[0].node.offer_path(&b, t2(), b2.clone()).await;
    exchange(&mut nodes).await;
    assert_eq!(state_at(&nodes[0], &b, t2(), &b2), Some(PathState::Live));
    let t1 = nodes[0].transport_id;
    assert_eq!(active_of(&nodes[0], &b), (t1, nodes[1].addr.clone()));
    (nodes, b, b1, b2)
}

/// An encrypt worker's report of an unreachable address steps the path at that
/// pair, and one naming a pair no link holds moves nothing.
#[tokio::test]
async fn a_worker_report_steps_the_path_it_names() {
    let (mut nodes, b, b1, b2) = socket_pair("198.51.100.2:2121").await;
    let t1 = nodes[0].transport_id;
    // A report naming a pair no link holds, on the same transport.
    let elsewhere: SocketAddr = "198.51.100.3:2121".parse().unwrap();
    nodes[0].node.path_unreachable(t1, elsewhere).await;
    assert_eq!(active_of(&nodes[0], &b).0, t1, "nothing moves");
    let p = TransportAddr::from_string(&b1.to_string());
    assert_eq!(state_at(&nodes[0], &b, t1, &p), Some(PathState::Live));
    nodes[0].node.path_unreachable(t1, b1).await;
    assert_eq!(active_of(&nodes[0], &b), (t2(), b2), "the link moved to q");
    cleanup_nodes(&mut nodes).await;
}

/// The tag and the next send counter of the epoch `node` sends to `peer`
/// under.
fn epoch(node: &Node, peer: &NodeAddr) -> (EpochTag, u64) {
    let held = node.get_peer(peer).expect("the peer is held");
    let session = held.noise_session().expect("the peer has a session");
    let tag = held.epoch_tag(Slot::Current).expect("a current epoch");
    (tag, session.current_send_counter())
}

/// How a send of this node's is refused.
#[derive(Clone, Copy, Debug)]
enum Refused {
    /// The plaintext is too large to seal.
    Sealing,
    /// The frame is larger than the link's MTU, which the inline path finds
    /// out from the transport.
    Mtu,
    /// The transport holds no connection to the address.
    Unconnected,
    /// The address cannot be reached.
    Unreachable,
    /// The transport is gone.
    Gone,
}

impl Refused {
    /// Have `tn`'s transport refuse its sends this way, where it is the
    /// transport that does, and return a link message to be refused.
    fn arrange(self, tn: &mut TestNode) -> Vec<u8> {
        let tid = tn.transport_id;
        let heartbeat = vec![crate::proto::link::LinkMessageType::Heartbeat.to_byte()];
        match self {
            // With the 4-byte inner header, 1 byte more than fits.
            Refused::Sealing => {
                return vec![
                    0;
                    fips_core::noise::MAX_MESSAGE_SIZE - fips_core::noise::TAG_SIZE - 3
                ];
            }
            Refused::Mtu => return vec![0; 1300],
            Refused::Unconnected => loopback(tn, tid).set_unconnected(true),
            Refused::Unreachable => loopback(tn, tid).set_unreachable(true),
            Refused::Gone => {
                let gone = tn.node.runtime.transports.remove(&tid);
                assert!(gone.is_some(), "precondition: the transport was there");
            }
        }
        heartbeat
    }
}

/// A frame refused before it is sealed takes no counter and records none. One
/// the transport refuses has taken a counter, which is recorded as never
/// sent, once, under the epoch it belongs to, and is not counted as sent.
#[tokio::test]
async fn a_refused_frame_spends_a_counter_only_once_sealed_and_records_it_unsent() {
    for (how, spent) in [
        (Refused::Sealing, 0),
        (Refused::Mtu, 1),
        (Refused::Unconnected, 1),
        (Refused::Unreachable, 1),
        (Refused::Gone, 1),
    ] {
        let mut pair = Pair::new(Multipath::Off, true).await;
        let b = pair.b_addr();
        let message = how.arrange(&mut pair.nodes[0]);
        let node = &mut pair.nodes[0].node;
        let (tag, next) = epoch(node, &b);
        let booked = node.get_peer(&b).unwrap().link_stats().packets_sent;
        node.runtime.unsent.take();

        let sent = node.send_encrypted_link_message(&b, &message).await;

        assert!(sent.is_err(), "precondition: {how:?}: the send is refused");
        let recorded = (next..next + spent)
            .map(|counter| Unsent::Link {
                peer: b,
                tag,
                counter,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            (epoch(node, &b), node.runtime.unsent.take()),
            ((tag, next + spent), recorded),
            "defect: {how:?}: the epoch's next counter, and the counters recorded as never sent"
        );
        assert_eq!(
            node.get_peer(&b).unwrap().link_stats().packets_sent,
            booked,
            "defect: {how:?}: a refused frame is not counted as sent"
        );
        cleanup_nodes(&mut pair.nodes).await;
    }
}

/// A rekey prompt the transport refuses spends one counter of the epoch it is
/// sealed under, records it as never sent, and says so in the log. It is not
/// counted as sent, and the peer's path machine is not told: the path the
/// prompt was for stays as it was, where a frame refused the same way ends
/// it.
#[tokio::test]
async fn a_refused_rekey_prompt_spends_and_records_one_counter_and_tells_no_path_machine() {
    let (mut nodes, b, _, b2) = socket_pair("198.51.100.4:2121").await;
    let t1 = nodes[0].transport_id;
    let active = active_of(&nodes[0], &b);
    loopback(&nodes[0], t1).set_unreachable(true);
    let node = &mut nodes[0].node;
    let (tag, next) = epoch(node, &b);
    let booked = node.get_peer(&b).unwrap().link_stats().packets_sent;
    node.runtime.unsent.take();

    let (logs, guard) = capture_logs_scoped();
    node.run_link_step(&b, vec![crate::peer::LinkOutput::Prompt { tag }])
        .await;
    drop(guard);

    assert_eq!(
        (epoch(node, &b), node.runtime.unsent.take()),
        (
            (tag, next + 1),
            vec![Unsent::Link {
                peer: b,
                tag,
                counter: next
            }]
        ),
        "defect: the epoch's next counter, and the counters recorded as never sent"
    );
    assert_eq!(
        logs.lines_with("Failed to send link rekey prompt").len(),
        1,
        "defect: the refusal is logged once"
    );
    assert_eq!(
        node.get_peer(&b).unwrap().link_stats().packets_sent,
        booked,
        "defect: a refused prompt is not counted as sent"
    );
    assert_eq!(
        active_of(&nodes[0], &b),
        active,
        "defect: the path machine was told of a refused prompt"
    );

    // The control: a frame refused the same way moves the link to q.
    let beat = [crate::proto::link::LinkMessageType::Heartbeat.to_byte()];
    let sent = nodes[0].node.send_encrypted_link_message(&b, &beat).await;
    assert!(sent.is_err(), "precondition: the frame is refused too");
    assert_eq!(
        active_of(&nodes[0], &b),
        (t2(), b2),
        "precondition: the path machine acts on a refusal it is told of"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A message on a pending redial's leg takes a counter of the leg's own
/// session and none of the held peering's. Refused by the transport, it is
/// neither recorded as never sent nor logged: nothing measures the leg yet.
#[tokio::test]
async fn a_message_on_a_redial_leg_spends_the_legs_counter_and_a_refused_one_is_only_reported() {
    for refused in [false, true] {
        let mut pair = Pair::new(Multipath::Off, true).await;
        pair.run(60).await;
        let (a, tid) = (pair.a_addr(), pair.nodes[1].transport_id);
        let _tap = arm_from_tap(&mut pair, 0xD1A1).await;
        loopback(&pair.nodes[1], tid).set_unconnected(refused);
        let node = &mut pair.nodes[1].node;
        let redial = node.peers.redials().of(&a);
        let link = redial.expect("precondition: a redial is pending").link;
        let on_leg = |node: &Node| {
            let leg = node
                .peers
                .handshakes()
                .get(&link)
                .and_then(|entry| entry.leg());
            let session = leg.and_then(|leg| leg.noise_session.as_ref());
            let session = session.expect("the leg holds its session");
            session.current_send_counter()
        };
        let (held, leg) = (epoch(node, &a), on_leg(node));
        node.runtime.unsent.take();

        let (logs, guard) = capture_logs_scoped();
        let sent = node.send_on_leg(link, &[0x50, 4]).await;
        drop(guard);

        assert_eq!(
            (sent, on_leg(node) - leg, epoch(node, &a)),
            (!refused, 1, held),
            "defect: refused {refused}: whether it went, the leg's counters, the held epoch"
        );
        assert_eq!(
            (node.runtime.unsent.take(), logs.lines().len()),
            (Vec::new(), 0),
            "defect: refused {refused}: the counters recorded as never sent, and the lines"
        );
        cleanup_nodes(&mut pair.nodes).await;
    }
}
