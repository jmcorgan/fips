//! Link rekeys between two ends whose K-bits have fallen out of step.
//!
//! The K-bit in an established frame's header says which key epoch the
//! sender is on. Two paths leave the two ends of a link holding K-bits that
//! do not reflect the same history: a peer restart that our rekey msg1
//! reveals (the restarted peer promotes the msg1 as a fresh link at K-bit 0,
//! while we complete it as a rekey), and a second-path dial that we answer as
//! a rekey and the dialing peer completes as a cross-connection swap. After
//! either, the peer's frames on a new session can carry a K-bit equal to
//! ours. These tests drive both paths over loopback and assert on promotion
//! of the pending session and on the receiver's consecutive decryption
//! failure count, never on whether the peer survives.

use super::settle::audit::assert_coherent;
use super::*;
use crate::node::tests::spanning_tree::{
    TestNode, add_loopback_alias, cleanup_nodes, drain_all_packets, initiate_handshake,
    make_test_node_with_config, process_available_packets, restarted_node, run_tree_test,
};
use crate::proto::fmp::wire::{
    CommonPrefix, FLAG_KEY_EPOCH, PHASE_ESTABLISHED, PHASE_MSG2, build_established_header,
};
use crate::proto::link::LinkMessageType;
use fips_core::proto::rekey::Role;
use rand::Rng;

/// Rekey interval for both ends of the pairs below.
const REKEY_AFTER_SECS: u64 = 60;

/// Frames a test sends after the cutover it is about, well past the 20
/// consecutive failures at which the base code removes a peer.
const FRAMES: usize = 25;

/// A config with rekey on, triggered `after_secs` after the last one and never
/// by message count.
pub(super) fn rekey_config(after_secs: u64) -> crate::config::Config {
    let mut config = crate::config::Config::new();
    config.node.rekey.after_secs = after_secs;
    config.node.rekey.after_messages = u64::MAX;
    config
}

/// A session age past the jittered rekey trigger, and past the 30 s link
/// floor below which a msg1 from an established peer is a duplicate, not a
/// rekey. Backdating a session this far ages its link with it.
pub(super) fn trigger_age() -> Duration {
    Duration::from_secs(REKEY_AFTER_SECS + crate::node::REKEY_JITTER_SECS as u64 + 1)
}

/// Send one heartbeat from `from` to its peer `to` on `from`'s current
/// session.
pub(super) async fn heartbeat(from: &mut TestNode, to: &NodeAddr) {
    from.node
        .send_encrypted_link_message(to, &[LinkMessageType::Heartbeat.to_byte()])
        .await
        .expect("heartbeat send");
}

/// Process every packet queued at `tn`, and only there.
pub(super) async fn deliver(tn: &mut TestNode) -> usize {
    process_available_packets(std::slice::from_mut(tn)).await
}

/// Deliver queued packets between the nodes until a round moves none.
pub(super) async fn pump(nodes: &mut [TestNode]) {
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if process_available_packets(nodes).await == 0 {
            break;
        }
    }
}

/// `tn`'s consecutive decryption failure count for `peer`. A peer that is no
/// longer held panics here, which the caller's test counts as a failure.
pub(super) fn failures(tn: &TestNode, peer: &NodeAddr) -> u32 {
    tn.node
        .get_peer(peer)
        .expect("the receiver still holds the sender as a peer")
        .consecutive_decrypt_failures()
}

/// Age the link session each node holds for the other by `age`.
pub(super) fn age_link(nodes: &mut [TestNode], a: usize, b: usize, age: Duration) {
    let a_addr = *nodes[a].node.node_addr();
    let b_addr = *nodes[b].node.node_addr();
    nodes[a]
        .node
        .get_peer_mut(&b_addr)
        .unwrap()
        .test_backdate_session_established(age);
    nodes[b]
        .node
        .get_peer_mut(&a_addr)
        .unwrap()
        .test_backdate_session_established(age);
}

/// Two loopback nodes peered over FMP, node 0 dialling node 1.
pub(super) async fn linked_pair(
    cfg0: crate::config::Config,
    cfg1: crate::config::Config,
) -> Vec<TestNode> {
    let mut nodes = vec![
        make_test_node_with_config(cfg0, 1280).await,
        make_test_node_with_config(cfg1, 1280).await,
    ];
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    let addr0 = *nodes[0].node.node_addr();
    let addr1 = *nodes[1].node.node_addr();
    assert!(
        nodes[0].node.get_peer(&addr1).is_some() && nodes[1].node.get_peer(&addr0).is_some(),
        "precondition: the pair is peered"
    );
    nodes
}

/// Start `from`'s rekey to `to`, have `to` answer it as the responder, and
/// complete it at `from`, leaving `from` holding an initiator pending. Returns
/// the index of the pending `to` holds.
pub(super) async fn rekey_to_pending(
    nodes: &mut [TestNode],
    from: usize,
    to: usize,
) -> SessionIndex {
    let from_addr = *nodes[from].node.node_addr();
    let to_addr = *nodes[to].node.node_addr();
    nodes[from].node.poll_link_rekeys().await;
    assert!(
        nodes[from]
            .node
            .get_peer(&to_addr)
            .unwrap()
            .rekey_in_progress(),
        "precondition: the rekey initiator started a rekey"
    );
    assert_eq!(
        deliver(&mut nodes[to]).await,
        1,
        "precondition: only the rekey msg1 is queued at the responder"
    );
    let index = {
        let peer = nodes[to].node.get_peer(&from_addr).unwrap();
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "precondition: the responder holds a responder pending after the msg1"
        );
        peer.pending_our_index().unwrap()
    };
    assert_eq!(
        deliver(&mut nodes[from]).await,
        1,
        "precondition: only the msg2 is queued at the rekey initiator"
    );
    assert_eq!(
        nodes[from].node.get_peer(&to_addr).unwrap().pending_role(),
        Some(Role::Initiator),
        "precondition: the rekey initiator holds its pending after the msg2"
    );
    index
}

/// Run `node`'s rekey tick, which cuts over the pending it initiated.
pub(super) async fn cutover(tn: &mut TestNode, peer: &NodeAddr) {
    let expected = tn.node.get_peer(peer).unwrap().pending_our_index();
    tn.node.poll_link_rekeys().await;
    let p = tn.node.get_peer(peer).unwrap();
    assert!(
        p.pending_new_session().is_none() && p.our_index() == expected,
        "precondition: the tick cut over to the pending session"
    );
}

/// A link node A dialled to node B, after B restarted and A's rekey msg1
/// revealed it. Built by [`restart_revealed_by_our_rekey`].
pub(super) struct RestartedPeer {
    /// A at 0, the restarted B at 1.
    pub(super) nodes: Vec<TestNode>,
    pub(super) a_addr: NodeAddr,
    pub(super) b_addr: NodeAddr,
    /// The index of the pending session A's rekey produced.
    pub(super) pending_index: SessionIndex,
    /// The restarted B's frames to A that arrived after its msg2, held back.
    pub(super) held: Vec<ReceivedPacket>,
}

/// Peer A and B, restart B, and let A's rekey msg1 reach the restarted B,
/// as [`reveal_restart`] does.
async fn restart_revealed_by_our_rekey() -> RestartedPeer {
    reveal_restart(
        linked_pair(
            rekey_config(REKEY_AFTER_SECS),
            rekey_config(REKEY_AFTER_SECS),
        )
        .await,
    )
    .await
}

/// Restart B in the pair `nodes` built by [`linked_pair`], A at 0, and let
/// A's rekey msg1 reach the restarted B.
///
/// B has no peer for A, so it promotes the msg1 as a fresh link at K-bit 0.
/// A completes B's msg2 as a rekey, sees B's new startup epoch, and holds the
/// session as an initiator pending. B's first frames on the new link, which
/// name A's pending index, are held back from A.
pub(super) async fn reveal_restart(mut nodes: Vec<TestNode>) -> RestartedPeer {
    let a_addr = *nodes[0].node.node_addr();
    let b_addr = *nodes[1].node.node_addr();

    let restarted = restarted_node(&nodes[1], rekey_config(REKEY_AFTER_SECS));
    drop(std::mem::replace(&mut nodes[1], restarted));

    nodes[0]
        .node
        .get_peer_mut(&b_addr)
        .unwrap()
        .test_backdate_session_established(trigger_age());
    nodes[0].node.poll_link_rekeys().await;
    assert!(
        nodes[0].node.get_peer(&b_addr).unwrap().rekey_in_progress(),
        "precondition: A started a rekey to the restarted B"
    );
    assert_eq!(
        deliver(&mut nodes[1]).await,
        1,
        "precondition: only A's rekey msg1 is queued at the restarted B"
    );
    assert!(
        nodes[1].node.get_peer(&a_addr).is_some(),
        "precondition: the restarted B promoted A's msg1 as a fresh link"
    );

    let mut queued: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    let at = queued
        .iter()
        .position(|p| CommonPrefix::parse(&p.data).map(|c| c.phase) == Some(PHASE_MSG2))
        .expect("precondition: the restarted B's msg2 is queued at A");
    let msg2 = queued.remove(at);
    assert!(
        queued
            .iter()
            .all(|p| CommonPrefix::parse(&p.data).map(|c| c.phase) == Some(PHASE_ESTABLISHED)),
        "precondition: everything else queued at A is an established frame"
    );
    nodes[0].node.handle_msg2(msg2).await;

    let pending_index = {
        let peer = nodes[0].node.get_peer(&b_addr).unwrap();
        assert_eq!(
            peer.pending_role(),
            Some(Role::Initiator),
            "precondition: A holds an initiator pending after the msg2"
        );
        assert_eq!(
            peer.remote_epoch(),
            Some(nodes[1].node.startup_epoch()),
            "precondition: A recorded the restarted B's startup epoch"
        );
        peer.pending_our_index().unwrap()
    };
    assert!(
        !nodes[1].node.get_peer(&a_addr).unwrap().current_k_bit(),
        "precondition: the restarted B is at K-bit 0"
    );

    RestartedPeer {
        nodes,
        a_addr,
        b_addr,
        pending_index,
        held: queued,
    }
}

/// Hand each held frame to A, asserting that every one decrypts.
pub(super) async fn deliver_held(r: &mut RestartedPeer) {
    for packet in std::mem::take(&mut r.held) {
        r.nodes[0].node.handle_encrypted_frame(packet).await;
        assert_eq!(
            failures(&r.nodes[0], &r.b_addr),
            0,
            "precondition: A decrypts the restarted B's first frames on its new session"
        );
    }
}

/// Origin of the split: our rekey reveals a peer restart, we cut over, and
/// then the restarted peer rekeys. Its frames on the new session must be
/// adopted by A without a decryption failure.
#[tokio::test]
async fn a_peer_restart_revealed_by_our_rekey_leaves_the_peers_next_rekey_adopted_without_decrypt_failures()
 {
    let mut r = restart_revealed_by_our_rekey().await;
    let (a_addr, b_addr) = (r.a_addr, r.b_addr);
    cutover(&mut r.nodes[0], &b_addr).await;
    deliver_held(&mut r).await;
    // A's cutover prompt reaches B.
    deliver(&mut r.nodes[1]).await;

    // B rekeys and A answers.
    age_link(&mut r.nodes, 0, 1, trigger_age());
    let a_pending = rekey_to_pending(&mut r.nodes, 1, 0).await;
    cutover(&mut r.nodes[1], &a_addr).await;
    let frame_kbit = r.nodes[1].node.get_peer(&a_addr).unwrap().current_k_bit();

    for n in 1..=FRAMES {
        heartbeat(&mut r.nodes[1], &a_addr).await;
        deliver(&mut r.nodes[0]).await;
        assert_eq!(
            failures(&r.nodes[0], &b_addr),
            0,
            "A's decrypt-failure count after B's frame {n}"
        );
        if n == 1 {
            let peer = r.nodes[0].node.get_peer(&b_addr).unwrap();
            assert!(
                peer.pending_new_session().is_none() && peer.our_index() == Some(a_pending),
                "A's pending session is promoted by B's frame 1"
            );
            assert_eq!(
                peer.current_k_bit(),
                frame_kbit,
                "A's K-bit equals the frame's after the promotion"
            );
        }
    }

    assert_coherent(&mut r.nodes, "the end of the test").await;
    cleanup_nodes(&mut r.nodes).await;
}

/// The restarted peer's first frames name our pending index with K-bit 0,
/// equal to ours. They must promote the pending before our own tick does.
#[tokio::test]
async fn a_restarted_peers_first_frames_on_our_pending_index_promote_it_before_our_cutover() {
    let mut r = restart_revealed_by_our_rekey().await;
    let (a_addr, b_addr) = (r.a_addr, r.b_addr);
    let held = std::mem::take(&mut r.held);
    let total = held.len() + 3;
    let mut held = held.into_iter();

    for n in 1..=total {
        match held.next() {
            Some(packet) => r.nodes[0].node.handle_encrypted_frame(packet).await,
            None => {
                heartbeat(&mut r.nodes[1], &a_addr).await;
                deliver(&mut r.nodes[0]).await;
            }
        }
        assert_eq!(
            failures(&r.nodes[0], &b_addr),
            0,
            "A's decrypt-failure count after B's frame {n}"
        );
        if n == 1 {
            let peer = r.nodes[0].node.get_peer(&b_addr).unwrap();
            assert!(
                peer.pending_new_session().is_none() && peer.our_index() == Some(r.pending_index),
                "A's pending session is promoted by B's frame 1"
            );
            assert!(
                !peer.current_k_bit(),
                "A's K-bit is the frame's, 0, after the promotion"
            );
        }
    }

    assert_coherent(&mut r.nodes, "the end of the test").await;
    cleanup_nodes(&mut r.nodes).await;
}

/// A peer's frame on our pending index authenticates against the pending
/// session even when its K-bit already equals ours. It must promote the
/// pending, and our K-bit must then be the frame's.
#[tokio::test]
async fn a_peer_rekey_frame_on_our_pending_index_promotes_it_even_when_the_k_bits_already_match() {
    let mut nodes = linked_pair(
        rekey_config(REKEY_AFTER_SECS),
        rekey_config(REKEY_AFTER_SECS),
    )
    .await;
    let a_addr = *nodes[0].node.node_addr();
    let b_addr = *nodes[1].node.node_addr();
    age_link(&mut nodes, 0, 1, trigger_age());
    nodes[0]
        .node
        .get_peer_mut(&b_addr)
        .unwrap()
        .force_kbit(true);

    // B rekeys, A answers, B cuts over from K-bit 0 to 1.
    let a_pending = rekey_to_pending(&mut nodes, 1, 0).await;
    cutover(&mut nodes[1], &a_addr).await;
    assert!(
        nodes[1].node.get_peer(&a_addr).unwrap().current_k_bit(),
        "precondition: B sends at K-bit 1 after its cutover"
    );

    for n in 1..=FRAMES {
        heartbeat(&mut nodes[1], &a_addr).await;
        deliver(&mut nodes[0]).await;
        assert_eq!(
            failures(&nodes[0], &b_addr),
            0,
            "A's decrypt-failure count after B's frame {n}"
        );
        if n == 1 {
            let peer = nodes[0].node.get_peer(&b_addr).unwrap();
            assert!(
                peer.pending_new_session().is_none() && peer.our_index() == Some(a_pending),
                "A's pending session is promoted by B's frame 1"
            );
            assert!(
                peer.current_k_bit(),
                "A's K-bit is the frame's, 1, after the promotion"
            );
        }
    }

    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// Give `node` an established end-to-end session with `peer`, keyed by a
/// handshake of its own, as one held before `peer` restarted would be.
pub(super) fn stale_session(node: &mut Node, peer: NodeAddr) {
    let remote = crate::Identity::generate();
    let mut initiator = crate::noise::HandshakeState::new_initiator(
        node.identity().keypair(),
        remote.pubkey_full(),
    );
    initiator.set_local_epoch([1; 8]);
    let mut responder = crate::noise::HandshakeState::new_responder(remote.keypair());
    responder.set_local_epoch([2; 8]);
    let msg1 = initiator.write_message_1().unwrap();
    responder.read_message_1(&msg1).unwrap();
    let msg2 = responder.write_message_2().unwrap();
    initiator.read_message_2(&msg2).unwrap();
    let entry = crate::node::session::SessionEntry::keyed(
        peer,
        initiator.into_session().unwrap(),
        crate::node::session::session_at(1_000),
        true,
    );
    node.sessions.insert(peer, entry);
    assert!(
        node.get_session(&peer).is_some(),
        "precondition: a session is held"
    );
}

/// After a cutover on a rekey that revealed a peer restart, our K-bit must be
/// 0, the value the restarted peer holds, and a later cutover must toggle it
/// as usual; the peer adopts our next rekey and the two K-bits stay equal.
/// The cutover clears the end-to-end session the restarted peer lost.
#[tokio::test]
async fn our_cutover_after_a_restart_revealing_msg2_takes_k_bit_zero_and_our_next_rekey_toggles_it()
{
    // The script counts the frames each step queues. On a running clock a
    // slow host's real time can bring a timed send forward to a step that
    // does not expect it, so the clock moves only as the test moves it.
    crate::time::freeze();
    let mut r = restart_revealed_by_our_rekey().await;
    let (a_addr, b_addr) = (r.a_addr, r.b_addr);
    stale_session(&mut r.nodes[0].node, b_addr);
    cutover(&mut r.nodes[0], &b_addr).await;
    assert!(
        !r.nodes[0].node.get_peer(&b_addr).unwrap().current_k_bit(),
        "A takes K-bit 0 at the cutover a revealed restart caused"
    );
    assert!(
        r.nodes[0].node.get_session(&b_addr).is_none(),
        "the cutover a revealed restart caused clears the end-to-end session the restarted peer lost"
    );
    deliver_held(&mut r).await;
    // A's cutover prompt reaches B.
    deliver(&mut r.nodes[1]).await;

    // A rekeys again, B answers, A cuts over.
    age_link(&mut r.nodes, 0, 1, trigger_age());
    let b_pending = rekey_to_pending(&mut r.nodes, 0, 1).await;
    cutover(&mut r.nodes[0], &b_addr).await;
    assert!(
        r.nodes[0].node.get_peer(&b_addr).unwrap().current_k_bit(),
        "A's next cutover toggles its K-bit to 1"
    );

    for n in 1..=FRAMES {
        heartbeat(&mut r.nodes[0], &b_addr).await;
        deliver(&mut r.nodes[1]).await;
        assert_eq!(
            failures(&r.nodes[1], &a_addr),
            0,
            "B's decrypt-failure count after A's frame {n}"
        );
        if n == 1 {
            let peer = r.nodes[1].node.get_peer(&a_addr).unwrap();
            assert!(
                peer.pending_new_session().is_none() && peer.our_index() == Some(b_pending),
                "B's pending session is promoted by A's frame 1"
            );
        }
    }
    assert_eq!(
        r.nodes[0].node.get_peer(&b_addr).unwrap().current_k_bit(),
        r.nodes[1].node.get_peer(&a_addr).unwrap().current_k_bit(),
        "A's K-bit equals B's after B adopts A's rekey"
    );

    assert_coherent(&mut r.nodes, "the end of the test").await;
    cleanup_nodes(&mut r.nodes).await;
}

/// A pair caught mid-rekey: node 0 (B) initiated, node 1 (A) answered and
/// holds the responder pending, and B's msg2 is held back. Returns A's pending
/// index.
async fn responder_pending_pair() -> (Vec<TestNode>, SessionIndex) {
    let mut nodes = linked_pair(rekey_config(REKEY_AFTER_SECS), rekey_config(u64::MAX)).await;
    age_link(&mut nodes, 0, 1, trigger_age());
    let b_addr = *nodes[0].node.node_addr();
    nodes[0].node.poll_link_rekeys().await;
    assert_eq!(
        deliver(&mut nodes[1]).await,
        1,
        "precondition: only B's rekey msg1 is queued at A"
    );
    let index = {
        let peer = nodes[1].node.get_peer(&b_addr).unwrap();
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "precondition: A holds a responder pending after the msg1"
        );
        peer.pending_our_index().unwrap()
    };
    let held: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    assert_eq!(held.len(), 1, "precondition: only A's msg2 is held");
    (nodes, index)
}

/// A frame naming the pending index that does not authenticate against any
/// session neither promotes the pending nor escapes the failure count, at
/// either K-bit.
#[tokio::test]
async fn a_frame_on_the_pending_index_that_does_not_authenticate_neither_promotes_nor_escapes_the_failure_count()
 {
    let (mut nodes, pending_index) = responder_pending_pair().await;
    let b_addr = *nodes[0].node.node_addr();
    let (kbit, index) = {
        let peer = nodes[1].node.get_peer(&b_addr).unwrap();
        (peer.current_k_bit(), peer.our_index())
    };
    let failures_before = failures(&nodes[1], &b_addr);

    for (i, frame_kbit) in [kbit, !kbit].into_iter().enumerate() {
        let mut ciphertext = vec![0u8; 48];
        rand::rng().fill_bytes(&mut ciphertext);
        let flags = if frame_kbit { FLAG_KEY_EPOCH } else { 0 };
        let mut data = build_established_header(
            pending_index,
            1000 + i as u64,
            flags,
            ciphertext.len() as u16,
        )
        .to_vec();
        data.extend_from_slice(&ciphertext);
        let packet = ReceivedPacket::new(nodes[1].transport_id, nodes[0].addr.clone(), data);
        nodes[1].node.handle_encrypted_frame(packet).await;
    }

    let peer = nodes[1].node.get_peer(&b_addr).unwrap();
    assert_eq!(
        peer.pending_our_index(),
        Some(pending_index),
        "A keeps its pending session after frames that do not authenticate"
    );
    assert_eq!(peer.current_k_bit(), kbit, "A's K-bit is unchanged");
    assert_eq!(peer.our_index(), index, "A's current index is unchanged");
    assert_eq!(
        failures(&nodes[1], &b_addr),
        failures_before + 2,
        "A counts both frames as decryption failures"
    );

    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// A frame on the current index with a K-bit that differs from ours is tried
/// against the pending session, fails there, and must still decrypt on the
/// current session.
#[tokio::test]
async fn a_k_flipped_frame_on_the_current_index_that_fails_the_trial_still_decrypts_on_the_current_session()
 {
    let (mut nodes, pending_index) = responder_pending_pair().await;
    let a_addr = *nodes[1].node.node_addr();
    let b_addr = *nodes[0].node.node_addr();
    let (kbit, index, recv_before) = {
        let peer = nodes[1].node.get_peer(&b_addr).unwrap();
        (
            peer.current_k_bit(),
            peer.our_index(),
            peer.link_stats().packets_recv,
        )
    };
    nodes[0]
        .node
        .get_peer_mut(&a_addr)
        .unwrap()
        .force_kbit(!kbit);

    heartbeat(&mut nodes[0], &a_addr).await;
    deliver(&mut nodes[1]).await;

    let peer = nodes[1].node.get_peer(&b_addr).unwrap();
    assert_eq!(
        peer.consecutive_decrypt_failures(),
        0,
        "A's decrypt-failure count after B's K-flipped frame"
    );
    assert_eq!(
        peer.pending_our_index(),
        Some(pending_index),
        "A keeps its pending session"
    );
    assert_eq!(peer.current_k_bit(), kbit, "A's K-bit is unchanged");
    assert_eq!(peer.our_index(), index, "A's current index is unchanged");
    assert_eq!(
        peer.link_stats().packets_recv,
        recv_before + 1,
        "A receives B's frame on its current session"
    );

    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// A second-path dial on an aged session is answered as a rekey by the
/// larger node and completed as a cross-connection swap by the smaller one,
/// which keeps its K-bit. The smaller node's frames on the new session must
/// promote the larger node's pending session, leave the two K-bits equal,
/// and count no decryption failure.
///
/// The smaller node sees the larger as quiet, since a peer whose link is
/// live is not dialled; the larger node still hears the smaller one.
#[tokio::test]
async fn an_alternate_path_dial_on_an_aged_session_leaves_both_ends_able_to_authenticate() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let (s, l) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    age_link(&mut nodes, s, l, Duration::from_secs(31));
    super::control::quieten(&mut nodes[s], &l_addr);
    let s_index_before = nodes[s].node.get_peer(&l_addr).unwrap().our_index();

    // The smaller node dials the larger one on a second address.
    let alias = add_loopback_alias(&nodes[l].addr, nodes[l].transport_id);
    let l_npub = nodes[l].node.npub();
    nodes[s]
        .node
        .api_connect(&l_npub, &alias.to_string(), "loopback")
        .await
        .expect("precondition: api_connect on an alternate path succeeds");

    // Deliver the msg1 to the larger node only: it answers as a rekey.
    assert_eq!(
        deliver(&mut nodes[l]).await,
        1,
        "precondition: only the smaller node's msg1 is queued at the larger node"
    );
    let pending_index = {
        let peer = nodes[l].node.get_peer(&s_addr).unwrap();
        assert_eq!(
            peer.pending_role(),
            Some(Role::Responder),
            "precondition: L holds a responder pending after the msg1"
        );
        peer.pending_our_index()
            .expect("precondition: L's responder pending has an index")
    };

    // The smaller node completes the dial as a cross-connection swap.
    pump(&mut nodes).await;
    assert_ne!(
        nodes[s].node.get_peer(&l_addr).unwrap().our_index(),
        s_index_before,
        "precondition: S swapped to the alternate-path session"
    );

    for n in 1..=5 {
        heartbeat(&mut nodes[s], &l_addr).await;
        deliver(&mut nodes[l]).await;
        assert_eq!(
            failures(&nodes[l], &s_addr),
            0,
            "L's decrypt-failure count after S's heartbeat {n}"
        );
        if n == 1 {
            let peer = nodes[l].node.get_peer(&s_addr).unwrap();
            assert!(
                peer.pending_new_session().is_none(),
                "L's pending session is promoted by heartbeat 1"
            );
            assert_eq!(
                peer.our_index(),
                Some(pending_index),
                "L's current index is the pending index after heartbeat 1"
            );
            assert_eq!(
                peer.current_k_bit(),
                nodes[s].node.get_peer(&l_addr).unwrap().current_k_bit(),
                "L's K-bit equals S's after the adoption"
            );
        }
    }

    // The larger node's reply decrypts at the smaller node.
    let recv_before = nodes[s]
        .node
        .get_peer(&l_addr)
        .unwrap()
        .link_stats()
        .packets_recv;
    heartbeat(&mut nodes[l], &s_addr).await;
    deliver(&mut nodes[s]).await;
    assert_eq!(
        failures(&nodes[s], &l_addr),
        0,
        "S's decrypt-failure count after L's heartbeat"
    );
    assert_eq!(
        nodes[s]
            .node
            .get_peer(&l_addr)
            .unwrap()
            .link_stats()
            .packets_recv,
        recv_before + 1,
        "S receives L's heartbeat on its current session"
    );

    assert_coherent(&mut nodes, "the end of the test").await;
    cleanup_nodes(&mut nodes).await;
}

/// A cross-connection move resets the link's MMP receive state but keeps
/// the replaced session's start, so the moved link's silence must be
/// bounded by the peer's last frame and not by the session's age. The
/// smaller node dials the larger one on a second address over a link older
/// than the dead timeout, and completes the dial as a move before the
/// larger node has sent anything on the new session; a link-dead check at
/// that moment keeps the peer.
#[tokio::test]
async fn a_cross_connection_move_on_an_aged_session_keeps_the_link_alive_until_the_peers_first_frame()
 {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let (s, l) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let l_addr = *nodes[l].node.node_addr();
    age_link(&mut nodes, s, l, Duration::from_secs(31));
    super::control::quieten(&mut nodes[s], &l_addr);
    let s_index_before = nodes[s].node.get_peer(&l_addr).unwrap().our_index();

    let alias = add_loopback_alias(&nodes[l].addr, nodes[l].transport_id);
    let l_npub = nodes[l].node.npub();
    nodes[s]
        .node
        .api_connect(&l_npub, &alias.to_string(), "loopback")
        .await
        .expect("precondition: api_connect on an alternate path succeeds");
    assert_eq!(
        deliver(&mut nodes[l]).await,
        1,
        "precondition: only the smaller node's msg1 is queued at the larger node"
    );
    assert_eq!(
        deliver(&mut nodes[s]).await,
        1,
        "precondition: only the larger node's msg2 is queued at the smaller node"
    );
    {
        let peer = nodes[s].node.get_peer(&l_addr).unwrap();
        assert_ne!(
            peer.our_index(),
            s_index_before,
            "precondition: S moved the link onto the alternate-path session"
        );
        assert!(
            peer.mmp().unwrap().receiver.last_recv_ms().is_none(),
            "precondition: the move reset S's MMP receive state"
        );
        assert!(
            peer.session_age() >= Duration::from_secs(30),
            "precondition: the moved session keeps the replaced one's start"
        );
    }

    nodes[s].node.check_link_heartbeats().await;
    assert!(
        nodes[s].node.get_peer(&l_addr).is_some(),
        "S keeps L until L's first frame on the moved session"
    );

    // The test ends before the larger node has read the smaller node's first
    // frame on the moved session; delivered until idle, the two settle.
    super::settle::pump(&mut nodes).await;
    assert_coherent(&mut nodes, "the end of the test, delivered until idle").await;
    cleanup_nodes(&mut nodes).await;
}

/// A cross-connection move puts the peer on the winning session with a new
/// link rekey machine built from what the replaced one hands back. The
/// smaller node's own rekey in flight is abandoned and its drain of the
/// previous session ends, each releasing its index, and the decrypt workers
/// are given the new session; the moved session keeps the replaced one's
/// key-epoch bit, start, timestamp base and link age, the peer's startup
/// epoch, the key-epoch bit last seen on the peer's frames, and the replay
/// record.
///
/// The larger node dials the smaller one, so the smaller node's record
/// holds the link setup. The smaller node rekeys the link, cuts over and
/// hears the peer under the new session, starts another rekey, and then
/// dials the larger node on a second address, which the larger node
/// answers as a rekey and the smaller node completes as a swap.
#[tokio::test]
async fn a_cross_connection_move_abandons_our_rekey_ends_the_drain_and_keeps_the_k_bits_start_link_age_and_record()
 {
    let mut nodes = vec![
        make_test_node_with_config(rekey_config(REKEY_AFTER_SECS), 1280).await,
        make_test_node_with_config(rekey_config(REKEY_AFTER_SECS), 1280).await,
    ];
    let (s, l) = if nodes[0].node.node_addr() < nodes[1].node.node_addr() {
        (0, 1)
    } else {
        (1, 0)
    };
    let s_addr = *nodes[s].node.node_addr();
    let l_addr = *nodes[l].node.node_addr();
    initiate_handshake(&mut nodes, l, s).await;
    drain_all_packets(&mut nodes, false).await;

    // S's rekey, its cutover, and L's frame under the new session.
    age_link(&mut nodes, s, l, trigger_age());
    rekey_to_pending(&mut nodes, s, l).await;
    cutover(&mut nodes[s], &l_addr).await;
    deliver(&mut nodes[l]).await;
    deliver(&mut nodes[s]).await;
    let drained = nodes[s]
        .node
        .get_peer(&l_addr)
        .unwrap()
        .previous_our_index()
        .expect("precondition: S drains the session its cutover replaced");

    // L's session is old enough to answer a msg1 as a rekey; S's own rekey
    // is in flight, its msg1 lost.
    nodes[l]
        .node
        .get_peer_mut(&s_addr)
        .unwrap()
        .test_backdate_session_established(trigger_age());
    let attempt = super::start_link_rekey(&mut nodes[s].node, &l_addr).await;
    while nodes[l].packet_rx.try_recv().is_ok() {}
    let replaced = nodes[s].node.get_peer(&l_addr).unwrap().our_index();
    let before = nodes[s].node.get_peer(&l_addr).unwrap().link_anchors();
    assert!(
        before.as_ref().is_some_and(
            |a| a.peer_k.is_some() && a.record != fips_core::proto::rekey::Record::new()
        ),
        "precondition: S has seen L's key-epoch bit and holds the link setup's record"
    );
    #[cfg(unix)]
    {
        use crate::node::decrypt_worker::DecryptWorkerPool;
        let node = &mut nodes[s].node;
        node.runtime
            .pools
            .set_decrypt(Some(DecryptWorkerPool::spawn(1)));
        let offer = node.get_peer(&l_addr).unwrap().offer_to_workers();
        node.run_link_outputs(&l_addr, offer);
    }

    // S dials L on a second address; L answers as a rekey, and S completes
    // the dial as a cross-connection swap.
    super::control::quieten(&mut nodes[s], &l_addr);
    let alias = add_loopback_alias(&nodes[l].addr, nodes[l].transport_id);
    let l_npub = nodes[l].node.npub();
    nodes[s]
        .node
        .api_connect(&l_npub, &alias.to_string(), "loopback")
        .await
        .expect("precondition: api_connect on an alternate path succeeds");
    assert_eq!(
        deliver(&mut nodes[l]).await,
        1,
        "precondition: only S's dial msg1 is queued at L"
    );
    assert!(
        deliver(&mut nodes[s]).await >= 1,
        "precondition: L's msg2 reaches S"
    );

    let peer = nodes[s].node.get_peer(&l_addr).unwrap();
    assert_ne!(
        peer.our_index(),
        replaced,
        "precondition: S moved to the dial's session"
    );
    assert!(!peer.rekey_in_progress(), "the move abandons S's own rekey");
    assert_eq!(peer.previous_our_index(), None, "the move ends S's drain");
    for (what, index) in [("drained", drained), ("rekey attempt", attempt)] {
        assert!(
            !nodes[s].node.peers.by_index().contains_key(&index.as_u32()),
            "the {what} index is unbound at the move"
        );
    }
    super::link_index_audit::audit(&nodes[s].node, "the cross-connection move");
    assert_eq!(
        nodes[s].node.get_peer(&l_addr).unwrap().link_anchors(),
        before,
        "the moved session keeps the K-bits, start, timestamp base, link age, peer epoch and record"
    );

    cleanup_nodes(&mut nodes).await;
}

/// Hand A a fresh msg1 with the restarted B's identity and startup epoch,
/// arriving from B's address on A's established link, after discarding
/// whatever was queued at B. Returns whether anything A sent in answer is a
/// msg2 queued at B.
async fn crossing_dial_from_restarted_peer(r: &mut RestartedPeer) -> bool {
    while r.nodes[1].packet_rx.try_recv().is_ok() {}
    let b_identity = r.nodes[1].node.identity().clone();
    let b_epoch = r.nodes[1].node.startup_epoch();
    let source = r.nodes[0]
        .node
        .get_peer(&r.b_addr)
        .unwrap()
        .current_addr()
        .cloned()
        .expect("precondition: A holds B's link address");
    let data = super::establish_chartests::craft_msg1_wire(
        &r.nodes[0].node,
        &b_identity,
        b_epoch,
        SessionIndex::new(0x7171),
        Node::now_ms(),
    );
    let transport_id = r.nodes[0].transport_id;
    r.nodes[0]
        .node
        .handle_msg1(ReceivedPacket::with_timestamp(
            transport_id,
            source,
            data,
            Node::now_ms(),
        ))
        .await;
    std::iter::from_fn(|| r.nodes[1].packet_rx.try_recv().ok())
        .any(|p| CommonPrefix::parse(&p.data).map(|c| c.phase) == Some(PHASE_MSG2))
}

/// Our rekey revealed B's restart, and A has cut over to the session it
/// produced. 12 s later a crossing dial from B, which promoted A's msg1 as
/// a fresh link, must not be taken for a rekey: the link A shares with the
/// restarted B is 12 s old, however old A's peering is.
#[tokio::test]
async fn a_peer_restart_revealed_by_our_rekey_restarts_our_link_age_so_its_crossing_dial_is_not_taken_for_a_rekey()
 {
    let mut r = restart_revealed_by_our_rekey().await;
    let b_addr = r.b_addr;
    cutover(&mut r.nodes[0], &b_addr).await;
    deliver_held(&mut r).await;
    let link = {
        let p = r.nodes[0].node.get_peer_mut(&b_addr).unwrap();
        p.test_backdate_session_established(Duration::from_secs(12));
        p.test_backdate_drain_started(Duration::from_secs(12));
        p.link_id()
    };

    let answered = crossing_dial_from_restarted_peer(&mut r).await;

    let p = r.nodes[0].node.get_peer(&b_addr).expect("A keeps B");
    assert!(
        p.pending_new_session().is_none(),
        "the crossing dial must arm no pending"
    );
    assert_eq!(p.link_id(), link, "A's peering must keep its link");
    assert!(!answered, "the crossing dial must draw no msg2");
    assert_coherent(&mut r.nodes, "the end of the test").await;
    cleanup_nodes(&mut r.nodes).await;
}

/// Our rekey revealed B's restart, and A still holds the pending it
/// produced. A crossing dial from B, silent at A for 16 s, must be refused
/// while the pending is held: A keeps its pending and its link, and the
/// cutover then proceeds.
#[tokio::test]
async fn a_resent_dial_from_a_silent_restarted_peer_while_our_restart_pending_is_held_is_refused_and_keeps_the_link()
 {
    let mut r = restart_revealed_by_our_rekey().await;
    let b_addr = r.b_addr;
    let link = {
        let p = r.nodes[0].node.get_peer_mut(&b_addr).unwrap();
        p.touch(Node::now_ms() - 16_000);
        p.test_backdate_heard(Duration::from_secs(16));
        p.link_id()
    };

    let answered = crossing_dial_from_restarted_peer(&mut r).await;

    let p = r.nodes[0]
        .node
        .get_peer(&b_addr)
        .expect("A must keep its peering with B");
    assert_eq!(p.link_id(), link, "A's peering must keep its link");
    assert_eq!(
        p.pending_our_index(),
        Some(r.pending_index),
        "A must keep the pending its rekey produced"
    );
    assert!(!answered, "the crossing dial must draw no msg2");
    cutover(&mut r.nodes[0], &b_addr).await;
    deliver_held(&mut r).await;
    assert_coherent(&mut r.nodes, "the end of the test").await;
    cleanup_nodes(&mut r.nodes).await;
}

/// Our link rekey's new session takes the inverse of the K-bit the peer
/// was last seen sending under the current session, not the inverse of our
/// own: with the two ends' K-bits out of step, the new session's frames
/// then carry a K-bit that differs from the one the peer seals under, which
/// is what a peer that tries its pending session only on a differing K-bit
/// needs. A frame a decrypt worker authenticated counts as seen: on a node
/// with a decrypt pool nearly every frame under the current session is
/// opened there.
#[tokio::test]
async fn our_link_rekey_takes_the_inverse_of_the_k_bit_the_peer_was_last_seen_sending_inline_or_through_a_decrypt_worker()
 {
    let mut nodes = linked_pair(rekey_config(REKEY_AFTER_SECS), crate::config::Config::new()).await;
    let a_addr = *nodes[0].node.node_addr();
    let b_addr = *nodes[1].node.node_addr();
    // A is at K-bit 1, B at 0, and A has heard B at 0.
    nodes[0]
        .node
        .get_peer_mut(&b_addr)
        .unwrap()
        .force_kbit(true);
    heartbeat(&mut nodes[1], &a_addr).await;
    deliver(&mut nodes[0]).await;

    age_link(&mut nodes, 0, 1, trigger_age());
    rekey_to_pending(&mut nodes, 0, 1).await;
    cutover(&mut nodes[0], &b_addr).await;
    assert!(
        nodes[0].node.get_peer(&b_addr).unwrap().current_k_bit(),
        "A's new session takes 1, the inverse of the 0 it heard from B, not 0, the inverse of its own"
    );

    #[cfg(unix)]
    {
        use crate::node::decrypt_worker::DecryptFallback;

        // B adopts on A's frame and seals at A's new K-bit, 1. What B sends
        // A from here is opened by a decrypt worker: A sees only the bounce.
        heartbeat(&mut nodes[0], &b_addr).await;
        deliver(&mut nodes[1]).await;
        assert!(
            nodes[1].node.get_peer(&a_addr).unwrap().current_k_bit(),
            "precondition: B adopted A's new session at K-bit 1"
        );
        let _ = std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).count();
        let current = nodes[0]
            .node
            .get_peer(&b_addr)
            .unwrap()
            .our_index()
            .unwrap();
        let mut data = 0u32.to_le_bytes().to_vec();
        data.push(crate::proto::link::LinkMessageType::Heartbeat.to_byte());
        let bounce = DecryptFallback {
            source_node_addr: b_addr,
            transport_id: nodes[0].transport_id,
            remote_addr: nodes[1].addr.clone(),
            timestamp_ms: Node::now_ms(),
            packet_len: data.len() + 32,
            receiver_idx: current.as_u32(),
            fmp_counter: 1,
            fmp_flags: FLAG_KEY_EPOCH,
            fmp_plaintext_len: data.len(),
            packet_data: data,
            fmp_plaintext_offset: 0,
        };
        nodes[0].node.process_decrypt_fallback(bounce).await;

        age_link(&mut nodes, 0, 1, trigger_age());
        rekey_to_pending(&mut nodes, 0, 1).await;
        cutover(&mut nodes[0], &b_addr).await;
        assert!(
            !nodes[0].node.get_peer(&b_addr).unwrap().current_k_bit(),
            "A's next session takes 0, the inverse of the 1 a decrypt worker saw from B"
        );
    }

    // The test ends at node 0's cutover, before node 1 adopts; delivered
    // until idle, the two settle.
    super::settle::pump(&mut nodes).await;
    assert_coherent(&mut nodes, "the end of the test, delivered until idle").await;
    cleanup_nodes(&mut nodes).await;
}

/// Our rekey revealed B's restart, and A still holds the pending it
/// produced. A dial from B at its new epoch, ten minutes after A last heard
/// it, is judged as A's rekey judges it, by the epoch the rekey took at the
/// msg2: not a restart. A keeps its link and its pending and answers
/// nothing.
#[tokio::test]
async fn a_dial_from_a_restarted_peer_quiet_past_the_interval_while_our_restart_pending_is_held_keeps_the_pending()
 {
    let mut r = restart_revealed_by_our_rekey().await;
    let b_addr = r.b_addr;
    let link = r.nodes[0].node.get_peer(&b_addr).unwrap().link_id();
    crate::time::advance(Duration::from_secs(600));

    let answered = crossing_dial_from_restarted_peer(&mut r).await;

    let p = r.nodes[0]
        .node
        .get_peer(&b_addr)
        .expect("A must keep its peering with B");
    assert_eq!(
        p.link_id(),
        link,
        "defect: A replaced its peering with B as a restart"
    );
    assert_eq!(
        p.pending_our_index(),
        Some(r.pending_index),
        "A must keep the pending its rekey produced"
    );
    assert!(!answered, "the crossing dial must draw no msg2");
    cleanup_nodes(&mut r.nodes).await;
}

/// The link rekey machines take this node's keys from a copy the node
/// context caches. A change of startup epoch through `replace_context` must
/// rebuild that copy, or every link rekey msg1 this node writes would carry
/// the old epoch. B changes its startup epoch, keeping its peer for A, and
/// starts a link rekey: its poll steps the link machine through
/// `Node::step_link`, which writes the msg1 under the cached keys (an IK
/// msg2 is written by the handshake the node's msg1 read built, from keys
/// it takes from the context directly, so it does not read the cache).
/// The msg1 A receives must carry B's new epoch, read as A's node reads a
/// rekey msg1.
#[tokio::test]
async fn a_startup_epoch_changed_through_replace_context_reaches_the_peer_in_the_next_link_rekey_msg1()
 {
    use fips_core::proto::rekey::Msg1Read;
    let mut nodes = linked_pair(
        rekey_config(REKEY_AFTER_SECS),
        rekey_config(REKEY_AFTER_SECS),
    )
    .await;
    let a_addr = *nodes[0].node.node_addr();
    let old = nodes[1].node.startup_epoch();
    let new = [0x5A; 8];
    assert_ne!(old, new, "precondition: the epoch changes");
    nodes[1].node.replace_context(|ctx| ctx.startup_epoch = new);
    assert_eq!(nodes[1].node.startup_epoch(), new);
    assert!(
        nodes[1].node.get_peer(&a_addr).is_some(),
        "precondition: B keeps its peer for A"
    );

    age_link(&mut nodes, 0, 1, trigger_age());
    nodes[1].node.poll_link_rekeys().await;
    assert!(
        nodes[1].node.get_peer(&a_addr).unwrap().rekey_in_progress(),
        "precondition: B started a rekey to A"
    );
    let queued: Vec<ReceivedPacket> =
        std::iter::from_fn(|| nodes[0].packet_rx.try_recv().ok()).collect();
    let a_keys = nodes[0].node.session_node_keys();
    let epochs: Vec<[u8; 8]> = queued
        .iter()
        .filter_map(|p| {
            fips_core::proto::fmp::rekey::ik::read_msg1::<crate::identity::OsEntropy>(
                &a_keys, &p.data,
            )
        })
        .map(|tok| tok.get().epoch())
        .collect();
    assert_eq!(
        epochs,
        vec![new],
        "B's one rekey msg1 carries its new startup epoch"
    );
    cleanup_nodes(&mut nodes).await;
}
