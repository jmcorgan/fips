//! What a dial or an answer that comes to nothing leaves behind, and in what
//! order its parts go: the retry its peer is owed, the transport a NAT
//! traversal left it, and the link ids it drew.
//!
//! A configured peer's retry is counted once for each round of dials, when
//! the last dial toward it ends. What the count reads is the handshakes and
//! the pending connects the node still has, so it matters whether a dial's own
//! are gone when it is counted. Loopback nodes only.

use super::dialer::Dialer;
use super::paths::{disabled, hand, loopback, loopback_mut, take_packets};
use super::spanning_tree::{TestNode, cleanup_nodes, make_test_node_with_config};
use super::*;
use crate::config::PeerConfig;
use crate::node::settle::exec::Ambient;
use crate::proto::fmp::wire::{Msg1Header, build_msg1};
use crate::transport::TransportType;
use fips_core::transport::TransportId;

/// Two nodes with multipath off, B (1) a configured peer of A (0), and A
/// published as running, so a dial of B that fails is owed a retry.
async fn configured_pair() -> Vec<TestNode> {
    let b = make_test_node_with_config(disabled(), 1280).await;
    let mut config = disabled();
    config.peers.push(PeerConfig::new(
        b.node.npub(),
        "loopback",
        b.addr.to_string(),
    ));
    let mut a = make_test_node_with_config(config, 1280).await;
    a.node.supervisor.force(NodeState::Running);
    vec![a, b]
}

/// The identity of `tn`'s node, as another node dials it.
fn identity(tn: &TestNode) -> PeerIdentity {
    PeerIdentity::from_pubkey_full(tn.node.identity().pubkey_full())
}

/// Have A dial B over A's transport `tid`, at B's address.
async fn dial(nodes: &mut [TestNode], tid: TransportId) {
    let (id, at) = (identity(&nodes[1]), nodes[1].addr.clone());
    let dialled = nodes[0].node.initiate_connection(tid, at, id).await;
    dialled.expect("precondition: the dial starts");
}

/// How many failed dial rounds of `peer` `node` has counted, `None` when it
/// owes the peer no retry.
fn counted(node: &Node, peer: &NodeAddr) -> Option<u32> {
    let pending = &node.peering.reconciler.retry_pending;
    pending.get(peer).map(|state| state.retry_count)
}

/// What a dial holds: the links, the handshake entries, the pending connects
/// and the legs in the settlement core.
fn held(node: &Node) -> [usize; 4] {
    [
        node.peers.links().len(),
        node.peers.handshakes().len(),
        node.peering.pending_connects.len(),
        node.legs().iter().count(),
    ]
}

/// Have `node` refuse `who` from now on.
async fn deny(node: &mut Node, who: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let (allow, deny) = (
        dir.path().join("peers.allow"),
        dir.path().join("peers.deny"),
    );
    std::fs::write(&deny, format!("{who}\n")).unwrap();
    node.runtime.acl = crate::node::acl::PeerAclReloader::with_paths(allow, deny);
    node.reload_peer_acl().await;
    dir
}

/// A connect that fails is off the list of pending ones when the failure is
/// counted, so the round ends with it and the peer is owed a retry. One still
/// listed then would keep its own round open, and no retry would follow.
#[tokio::test]
async fn a_failed_connect_is_counted_and_leaves_nothing_of_its_dial() {
    let mut nodes = configured_pair().await;
    let (b, tid) = (*nodes[1].node.node_addr(), nodes[0].transport_id);
    loopback_mut(&mut nodes[0], tid).typed(TransportType::TCP);
    dial(&mut nodes, tid).await;
    assert_eq!(
        (held(&nodes[0].node), counted(&nodes[0].node, &b)),
        ([1, 1, 1, 0], None),
        "precondition: the dial waits for its connect, and nothing is counted"
    );
    // A transport that is gone fails the connects still pending on it.
    nodes[0].node.runtime.transports.remove(&tid);

    nodes[0].node.poll_pending_connects().await;

    assert_eq!(
        (held(&nodes[0].node), counted(&nodes[0].node, &b)),
        ([0; 4], Some(1)),
        "defect: what is left of the dial, and the rounds counted"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The same for a dial whose msg2 the access list refuses: the dial is gone
/// when the refusal is counted, and its connection is closed.
#[tokio::test]
async fn a_dial_refused_by_the_access_list_is_counted_with_nothing_left_of_it() {
    let mut nodes = configured_pair().await;
    let (b, tid) = (*nodes[1].node.node_addr(), nodes[0].transport_id);
    dial(&mut nodes, tid).await;
    for packet in take_packets(&mut nodes[1]) {
        hand(&mut nodes[1], packet).await;
    }
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    let npub = nodes[1].node.npub();
    let _dir = deny(&mut nodes[0].node, &npub).await;
    assert_eq!(
        (held(&nodes[0].node), counted(&nodes[0].node, &b)),
        ([1, 1, 0, 1], None),
        "precondition: the dial waits for its msg2, and nothing is counted"
    );

    hand(&mut nodes[0], msg2).await;

    assert_eq!(
        (held(&nodes[0].node), counted(&nodes[0].node, &b)),
        ([0; 4], Some(1)),
        "defect: what is left of the dial, and the rounds counted"
    );
    assert_eq!(
        loopback(&nodes[0], tid).closed(),
        [nodes[1].addr.clone()],
        "defect: the connection the dial was set up at is closed"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The refusal closes the connection the dial was set up at even while another
/// dial of the peer uses it: the peer may not be talked to there at all. The
/// close rule, which every other end of a dial goes by, would leave it open.
#[tokio::test]
async fn a_dial_refused_by_the_access_list_closes_a_connection_another_dial_uses() {
    let mut nodes = configured_pair().await;
    let (b, tid) = (*nodes[1].node.node_addr(), nodes[0].transport_id);
    dial(&mut nodes, tid).await;
    for packet in take_packets(&mut nodes[1]) {
        hand(&mut nodes[1], packet).await;
    }
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    dial(&mut nodes, tid).await;
    let npub = nodes[1].node.npub();
    let _dir = deny(&mut nodes[0].node, &npub).await;

    hand(&mut nodes[0], msg2).await;

    assert_eq!(
        loopback(&nodes[0], tid).closed(),
        [nodes[1].addr.clone()],
        "defect: the connection the refused dial was set up at is closed"
    );
    assert_eq!(
        (held(&nodes[0].node), counted(&nodes[0].node, &b)),
        ([1, 1, 0, 1], None),
        "defect: the other dial is kept, and it keeps the round of dials open"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The stale sweep counts and ends one dial at a time. Two dials of one peer
/// that failed together are one round: the first finds the second still open,
/// and the second finds the first gone. Counted before either was torn down,
/// each would find the other open and the round would never end.
#[tokio::test]
async fn two_failed_dials_of_one_peer_are_swept_as_one_round() {
    let mut nodes = configured_pair().await;
    let (b, tid) = (*nodes[1].node.node_addr(), nodes[0].transport_id);
    // Every msg1 is refused by the transport, which fails its dial.
    loopback(&nodes[0], tid).set_unconnected(true);
    dial(&mut nodes, tid).await;
    dial(&mut nodes, tid).await;
    let node = &mut nodes[0].node;
    assert_eq!(
        (held(node), counted(node, &b)),
        ([2, 2, 0, 2], None),
        "precondition: two dials failed, and nothing is counted"
    );
    assert!(
        node.peers
            .handshakes()
            .values()
            .all(|entry| entry.is_failed())
    );

    node.check_timeouts().await;

    assert_eq!(
        (held(node), counted(node, &b)),
        ([0; 4], Some(1)),
        "defect: what is left of the dials, and the rounds counted"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The sweep owes a retry only for a dial of this node's own. A failed answer
/// is swept with none, though its msg1 named a configured peer, and the session
/// index it held is free again.
#[tokio::test]
async fn a_failed_answer_is_swept_and_not_counted() {
    let mut nodes = configured_pair().await;
    let b = *nodes[1].node.node_addr();
    let (_dialer, msg1) = Dialer::new(&nodes[1].node, &nodes[0].node, 7);
    let header = Msg1Header::parse(&msg1).expect("a msg1 on the wire");
    let node = &mut nodes[0].node;
    let link = node.allocate_link_id();
    let index = node.peers.lease().unwrap();
    node.seed_handshake(HandshakeSeed::inbound(link, 1000).with_our_index(index))
        .unwrap();
    let (keys, epoch) = (node.identity().keypair(), node.startup_epoch());
    let entry = node.peers.handshake_mut(&link).unwrap();
    let noise = &msg1[header.noise_msg1_offset..];
    entry
        .receive_handshake_init(keys, epoch, noise, LegStamp::at(1000))
        .expect("precondition: the msg1 is read");
    let named = entry.conn_expected_identity().map(|id| *id.node_addr());
    assert_eq!(
        named,
        Some(b),
        "precondition: the msg1 named the configured peer"
    );
    entry.fail();

    node.check_timeouts().await;

    assert_eq!(
        (
            node.peers.handshakes().len(),
            counted(node, &b),
            node.peers.indices().count()
        ),
        (0, None, 0),
        "defect: the entries left, the rounds counted, and the indices held"
    );
    cleanup_nodes(&mut nodes).await;
}

/// An answer whose promotion is refused before its session is taken gives back
/// the session index its entry held, and its link and entry go.
#[tokio::test]
async fn a_refused_promotion_of_an_answer_frees_its_index() {
    let mut nodes = configured_pair().await;
    let (who, tid) = (identity(&nodes[1]), nodes[0].transport_id);
    let at = nodes[1].addr.clone();
    let node = &mut nodes[0].node;
    let link = node.allocate_link_id();
    let index = node.peers.lease().unwrap();
    let ours = SessionIndex::new(index.index());
    node.seed_handshake(HandshakeSeed::inbound(link, 1000).with_our_index(index))
        .unwrap();
    let ambient = Ambient {
        verified_identity: who,
        transport_id: tid,
        remote_addr: at,
        our_index: Some(ours),
        now_ms: 1000,
        is_outbound: false,
        why: None,
    };

    let promoted = node.promote(link, &ambient).await;

    assert!(!promoted, "precondition: no session, so no promotion");
    assert_eq!(
        (held(node), node.peers.indices().count()),
        ([0; 4], 0),
        "defect: what is left of the answer, and the indices held"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A dial over a transport adopted from a NAT traversal whose msg2 the access
/// list refuses leaves that transport for the sweep of unused ones, which
/// drops it once it has been unused for the link-dead timeout.
#[tokio::test]
async fn a_refused_msg2_leaves_the_adopted_transport_to_the_sweep() {
    crate::time::freeze();
    let mut nodes = configured_pair().await;
    let adopted = TransportId::new(7);
    super::paths::second_transport(&mut nodes[0], adopted, 1280);
    let b = identity(&nodes[1]);
    nodes[0].node.runtime.transports.adopted_mut().insert(
        adopted,
        b.npub(),
        *b.node_addr(),
        "198.51.100.7:4000".parse().unwrap(),
    );
    dial(&mut nodes, adopted).await;
    for packet in take_packets(&mut nodes[1]) {
        hand(&mut nodes[1], packet).await;
    }
    let msg2 = take_packets(&mut nodes[0]).remove(0);
    assert_eq!(
        msg2.transport_id, adopted,
        "precondition: the msg2 came over the adopted transport"
    );
    let _dir = deny(&mut nodes[0].node, &b.npub()).await;

    hand(&mut nodes[0], msg2).await;

    let node = &mut nodes[0].node;
    let kept = |node: &Node| {
        (
            node.runtime.transports.contains_key(&adopted),
            node.runtime.transports.adopted().contains(&adopted),
        )
    };
    assert_eq!(held(node), [0; 4], "precondition: the dial is gone");
    assert_eq!(
        kept(node),
        (true, true),
        "defect: the refusal dropped the adopted transport"
    );
    // One sweep finds it unused, and one past the limit drops it.
    node.check_timeouts().await;
    assert_eq!(kept(node), (true, true), "precondition: not yet unused");
    let limit = Duration::from_secs(node.config().node.link_dead_timeout_secs);
    crate::time::advance(limit + Duration::from_secs(1));
    node.check_timeouts().await;
    assert_eq!(
        kept(node),
        (false, false),
        "defect: the sweep drops what nothing uses"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Link ids are shown to operators, so which events draw one is kept: a msg1
/// that is read draws one even when it is then refused, one that is turned
/// away before it is read draws none, and a dial draws one even when its peer
/// is barred and nothing is opened for it.
#[tokio::test]
async fn a_read_msg1_and_every_dial_draw_a_link_id() {
    let mut nodes = configured_pair().await;
    let (tid, a) = (nodes[1].transport_id, nodes[0].addr.clone());
    let drawn = |tn: &TestNode| tn.node.peers.next_link();
    let noise = vec![0; fips_core::noise::HANDSHAKE_MSG1_SIZE];
    let unreadable = build_msg1(SessionIndex::new(7), &noise);

    let before = drawn(&nodes[1]);
    loopback(&nodes[1], tid).set_accepts(false);
    let msg1 = |data: &[u8]| ReceivedPacket::with_timestamp(tid, a.clone(), data.to_vec(), 1000);
    nodes[1].node.handle_msg1(msg1(&unreadable)).await;
    assert_eq!(
        drawn(&nodes[1]) - before,
        0,
        "defect: a msg1 turned away unread drew a link id"
    );
    loopback(&nodes[1], tid).set_accepts(true);
    nodes[1].node.handle_msg1(msg1(&unreadable)).await;
    assert_eq!(
        (drawn(&nodes[1]) - before, nodes[1].node.peers.links().len()),
        (1, 0),
        "defect: the link ids a msg1 that was read drew, and the links it left"
    );

    let (b, at) = (identity(&nodes[1]), nodes[1].addr.clone());
    let before = drawn(&nodes[0]);
    nodes[0].node.bar_for_test(*b.node_addr());
    let tid = nodes[0].transport_id;
    let dialled = nodes[0].node.initiate_connection(tid, at, b).await;
    assert!(
        matches!(dialled, Err(NodeError::AccessDenied(_))),
        "precondition: the dial of a barred peer is refused: {dialled:?}"
    );
    assert_eq!(
        (drawn(&nodes[0]) - before, held(&nodes[0].node)),
        (1, [0; 4]),
        "defect: the link ids a barred dial drew, and what it left"
    );
    cleanup_nodes(&mut nodes).await;
}
