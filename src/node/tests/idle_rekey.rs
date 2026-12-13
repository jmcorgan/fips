//! The idle sweep and a session rekey.
//!
//! A node that still holds an established session answers a fresh setup from
//! its peer as a rekey of that session. The idle sweep used to judge the
//! session only by the application data it last carried, which could be
//! nearly a whole idle timeout old, and so removed a session the peer had only
//! just set up again, without telling the peer. Every frame the peer sent
//! afterwards was dropped as belonging to an unknown session until the peer's
//! own end idled out.
//!
//! A completed rekey now restarts the idle timeout at both ends. The tests
//! here run on the session's wall clock: "time passing" is stood for by moving
//! an end's last activity into the past, and the sweep is called with a time
//! ahead of the clock.

use super::*;
use spanning_tree::{
    TestNode, cleanup_nodes, populate_all_coord_caches, process_available_packets,
    run_tree_test_with_configs, verify_tree_convergence,
};

/// Wall-time bound on any one exchange this file drives to completion.
const EXCHANGE_BOUND: Duration = Duration::from_secs(10);

/// Two peered nodes whose sessions start a rekey of their own only where
/// `eager` names them, after their first sent frame.
async fn pair(eager: [bool; 2]) -> Vec<TestNode> {
    let configs = eager
        .iter()
        .map(|&first| {
            let mut config = Config::new();
            config.node.rekey.after_messages = if first { 1 } else { u64::MAX };
            config.node.rekey.after_secs = u64::MAX;
            config
        })
        .collect();
    let mut nodes = run_tree_test_with_configs(configs, &[(0, 1)]).await;
    verify_tree_convergence(&nodes);
    populate_all_coord_caches(&mut nodes);
    nodes
}

/// Two peered nodes whose sessions never start a rekey of their own, so the
/// only handshakes are the ones a test drives.
async fn quiet_pair() -> Vec<TestNode> {
    pair([false, false]).await
}

/// Deliver queued packets between the nodes until `done` holds, or the
/// exchange bound runs out. Returns whether `done` held.
async fn pump_until(nodes: &mut [TestNode], done: impl Fn(&[TestNode]) -> bool) -> bool {
    let deadline = std::time::Instant::now() + EXCHANGE_BOUND;
    loop {
        if done(nodes) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        process_available_packets(nodes).await;
    }
}

/// Deliver queued packets until a round moves none.
async fn pump(nodes: &mut [TestNode]) {
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        if process_available_packets(nodes).await == 0 {
            break;
        }
    }
}

/// The other node's address, seen from `nodes[at]`.
fn peer_of(nodes: &[TestNode], at: usize) -> NodeAddr {
    *nodes[1 - at].node.node_addr()
}

/// Whether `nodes[at]` holds an established session with the other node.
fn established(nodes: &[TestNode], at: usize) -> bool {
    nodes[at]
        .node
        .get_session(&peer_of(nodes, at))
        .is_some_and(|e| e.is_established())
}

/// Whether `nodes[at]` holds an established session with the other node
/// and no rekey handshake is still running on it.
fn settled(nodes: &[TestNode], at: usize) -> bool {
    nodes[at]
        .node
        .get_session(&peer_of(nodes, at))
        .is_some_and(|e| e.is_established() && !e.has_rekey_in_progress())
}

/// Set the last application data `nodes[at]`'s session saw to `ms`.
fn idle_since(nodes: &mut [TestNode], at: usize, ms: u64) {
    let peer = peer_of(nodes, at);
    nodes[at]
        .node
        .get_session_mut(&peer)
        .expect("the session to backdate")
        .touch(ms);
}

/// Open a session from `nodes[from]` to the other node with no data on it,
/// as the health probe does, and run it to Established on both ends. Where
/// the other node already holds a session and takes the setup as a rekey,
/// this waits for that rekey to complete there.
async fn open_bare(nodes: &mut [TestNode], from: usize) {
    let to = 1 - from;
    let to_addr = *nodes[to].node.node_addr();
    let to_key = nodes[to].node.identity().pubkey_full();
    nodes[from]
        .node
        .initiate_session(to_addr, to_key)
        .await
        .expect("initiate_session failed");
    assert!(
        pump_until(nodes, |n| established(n, from) && settled(n, to)).await,
        "node {from}'s session must be established on both ends"
    );
}

/// Have the responder of a session `nodes[from]` opened send one session
/// frame back, so the initiator stops holding its msg3 for resend: a setup
/// from a peer that has not confirmed our msg3 is answered with that msg3,
/// not armed as a rekey.
async fn confirm_msg3(nodes: &mut [TestNode], from: usize) {
    let to = 1 - from;
    let to_addr = *nodes[to].node.node_addr();
    let from_addr = *nodes[from].node.node_addr();
    nodes[to]
        .node
        .send_coords_warmup(&from_addr)
        .await
        .expect("warmup send failed");
    assert!(
        pump_until(nodes, |n| n[from]
            .node
            .get_session(&to_addr)
            .is_some_and(|e| e.handshake_payload().is_none()))
        .await,
        "node {from} must hear from node {to} on the new session"
    );
}

/// Open a session from `nodes[from]` with no data and confirm its msg3.
async fn open_confirmed(nodes: &mut [TestNode], from: usize) {
    open_bare(nodes, from).await;
    confirm_msg3(nodes, from).await;
}

/// Send an IPv6 packet from `nodes[from]`'s TUN to the other node, with no
/// session between them at `from`, so the packet opens one and rides it once
/// established, and run the session to Established on both ends.
async fn open_carrying(nodes: &mut [TestNode], from: usize) {
    let to = 1 - from;
    let to_addr = *nodes[to].node.node_addr();
    let from_addr = *nodes[from].node.node_addr();
    let packet = super::session::build_ipv6_packet(
        &crate::FipsAddress::from_node_addr(&from_addr),
        &crate::FipsAddress::from_node_addr(&to_addr),
        b"ordinary traffic",
    );
    let recv_before = nodes[to]
        .node
        .get_session(&from_addr)
        .map_or(0, |e| e.traffic_counters().1);
    nodes[from].node.handle_tun_outbound(packet).await;
    assert!(
        pump_until(nodes, |n| established(n, from)
            && n[to]
                .node
                .get_session(&from_addr)
                .is_some_and(|e| e.traffic_counters().1 > recv_before))
        .await,
        "node {from}'s session must be established on both ends and carry its packet"
    );
}

/// The node that keeps its end (B) and the node that lets its end go and
/// sets the session up again (A), by index.
const B: usize = 0;
const A: usize = 1;

/// How the original session was opened and when A sets it up again.
#[derive(Clone, Copy, Debug)]
struct Shape {
    /// B opened the original session, as the health probe at B does;
    /// otherwise A opened it and B answered.
    b_opened: bool,
    /// How long the session has carried no data when A sets it up again.
    reopen_after: Duration,
    /// When A's end goes: by A's own idle sweep (`reopen_after` must then be
    /// past the idle timeout), or removed outright, as an end some other
    /// path closed.
    a_swept: bool,
    /// How long after A's setup completes B's idle sweep runs.
    sweep_after: Duration,
    /// A sets the session up again for an IPv6 packet from its TUN, which
    /// the session carries once established, rather than with no data.
    with_data: bool,
}

/// What B and A hold once B's sweep has run.
#[derive(Debug)]
struct Outcome {
    /// B counted A's setup as a rekey of its established session.
    rekey_armed: u64,
    /// B still holds an established session with A after its sweep.
    b_kept: bool,
    /// A holds an established session with B.
    a_holds: bool,
    /// When A's setup had completed at both ends (Unix ms).
    reopened_ms: u64,
}

/// Run the sequence for `shape` and report what both ends hold after B's
/// idle sweep. The nodes are returned for a caller that goes on.
async fn reopen(shape: Shape) -> (Outcome, Vec<TestNode>) {
    let mut nodes = quiet_pair().await;
    let b_addr = *nodes[B].node.node_addr();
    let idle_ms = nodes[B].node.config().node.session.idle_timeout_secs * 1000;

    open_confirmed(&mut nodes, if shape.b_opened { B } else { A }).await;

    // `reopen_after` passes with nothing sent on the session.
    let now = Node::now_ms();
    let quiet_since = now - shape.reopen_after.as_millis() as u64;
    idle_since(&mut nodes, A, quiet_since);
    idle_since(&mut nodes, B, quiet_since);
    if shape.a_swept {
        assert!(
            shape.reopen_after.as_millis() as u64 > idle_ms,
            "A's sweep needs its end idle"
        );
        nodes[A].node.purge_idle_sessions(now);
    } else {
        nodes[A].node.remove_session(&b_addr);
    }
    assert!(
        nodes[A].node.get_session(&b_addr).is_none(),
        "A's end must be gone before it sets the session up again"
    );
    assert!(
        established(&nodes, B),
        "B must still hold its end when A's setup arrives"
    );

    let armed_before = nodes[B].node.stats().session.rekey_armed;
    if shape.with_data {
        open_carrying(&mut nodes, A).await;
    } else {
        open_bare(&mut nodes, A).await;
    }
    let rekey_armed = nodes[B].node.stats().session.rekey_armed - armed_before;
    let reopened_ms = Node::now_ms();

    nodes[B]
        .node
        .purge_idle_sessions(reopened_ms + shape.sweep_after.as_millis() as u64);

    let outcome = Outcome {
        rekey_armed,
        b_kept: established(&nodes, B),
        a_holds: established(&nodes, A),
        reopened_ms,
    };
    (outcome, nodes)
}

/// The shape seen in production: B opened the session, A's sweep removes
/// A's end just past the idle timeout, A sets it up again at once, and B's
/// sweep runs 165 ms after A's setup completes.
const SEEN: Shape = Shape {
    b_opened: true,
    reopen_after: Duration::from_millis(90_800),
    a_swept: true,
    sweep_after: Duration::from_millis(165),
    with_data: false,
};

/// The session A has just set up again must survive B's idle sweep: B
/// completed a rekey on it a moment before, so it is not idle. Without that,
/// B's sweep reads only the last application data and removes it, leaving A
/// holding a one-sided session. The restarted timeout still runs out: B
/// removes the session an idle timeout after the rekey.
#[tokio::test]
async fn a_session_the_peer_set_up_again_as_a_rekey_survives_the_idle_sweep_that_follows() {
    let shapes = [
        SEEN,
        // B answered the original session.
        Shape {
            b_opened: false,
            ..SEEN
        },
        // Not only a just-expired end: A's end went another way 60 s in,
        // and B's sweep runs at its own original deadline, 31 s after A's
        // setup.
        Shape {
            b_opened: true,
            reopen_after: Duration::from_secs(60),
            a_swept: false,
            sweep_after: Duration::from_secs(31),
            with_data: false,
        },
    ];
    let mut failed = Vec::new();
    for shape in shapes {
        let (outcome, mut nodes) = reopen(shape).await;
        eprintln!("{shape:?} -> {outcome:?}");
        assert_eq!(
            outcome.rekey_armed, 1,
            "{shape:?}: B must answer A's fresh setup as a rekey"
        );
        assert!(
            outcome.a_holds,
            "{shape:?}: A must hold the session it set up"
        );
        if outcome.b_kept {
            let idle_ms = nodes[B].node.config().node.session.idle_timeout_secs * 1000;
            nodes[B]
                .node
                .purge_idle_sessions(outcome.reopened_ms + idle_ms + 2_000);
            assert!(
                !established(&nodes, B),
                "{shape:?}: B must still remove the session an idle timeout after the rekey"
            );
        } else {
            failed.push(shape);
        }
        cleanup_nodes(&mut nodes).await;
    }
    assert!(
        failed.is_empty(),
        "B's idle sweep removed the session A had just set up, in {failed:?}"
    );
}

/// Ordinary traffic did not lose the session this way, before the fix or
/// after it. An end that sets the session up again because it has a packet
/// to send sends that packet as soon as the session is established, and the
/// packet is application data, which restarts B's idle timeout.
#[tokio::test]
async fn a_session_set_up_again_for_application_data_survives_the_idle_sweep() {
    for shape in [
        Shape {
            with_data: true,
            ..SEEN
        },
        Shape {
            b_opened: true,
            reopen_after: Duration::from_secs(60),
            a_swept: false,
            sweep_after: Duration::from_secs(31),
            with_data: true,
        },
    ] {
        let (outcome, mut nodes) = reopen(shape).await;
        eprintln!("{shape:?} -> {outcome:?}");
        assert_eq!(
            outcome.rekey_armed, 1,
            "{shape:?}: B must answer as a rekey"
        );
        assert!(
            outcome.b_kept && outcome.a_holds,
            "{shape:?}: the data the session carried must keep it at B"
        );
        cleanup_nodes(&mut nodes).await;
    }
}

/// A rekey restarts the idle timeout at the initiator as well as at the
/// responder. Were it restarted at the responder alone, the initiator of a
/// rekey on a long-quiet session would sweep its end first and leave the
/// responder one-sided, the same failure the other way round.
#[tokio::test]
async fn a_completed_rekey_restarts_the_idle_timeout_at_both_ends() {
    // Node 0 starts a rekey after its first sent frame; node 1 never does.
    let mut nodes = pair([true, false]).await;
    let node1_addr = *nodes[1].node.node_addr();
    let idle_ms = nodes[0].node.config().node.session.idle_timeout_secs * 1000;

    open_confirmed(&mut nodes, 0).await;
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"crosses the rekey trigger")
        .await
        .expect("send_session_data failed");
    pump(&mut nodes).await;

    // 80 s pass with no data, then node 0's rekey runs at both ends.
    let now = Node::now_ms();
    idle_since(&mut nodes, 0, now - 80_000);
    idle_since(&mut nodes, 1, now - 80_000);
    nodes[0].node.check_session_rekey().await;
    let node0_addr = *nodes[0].node.node_addr();
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.has_rekey_in_progress() && e.is_rekey_initiator()),
        "node 0 must have initiated a rekey"
    );
    assert!(
        pump_until(&mut nodes, |n| {
            let done = |at: usize, peer: &NodeAddr| {
                n[at].node.get_session(peer).is_some_and(|e| {
                    !e.has_rekey_in_progress() && e.pending_new_session().is_some()
                })
            };
            done(0, &node1_addr) && done(1, &node0_addr)
        })
        .await,
        "node 0's rekey must complete at both ends"
    );

    // 100 s after the last data, 20 s after the rekey.
    for at in [0, 1] {
        nodes[at].node.purge_idle_sessions(now + 20_000);
    }
    assert!(
        established(&nodes, 0) && established(&nodes, 1),
        "both ends must keep a session rekeyed 20 s ago (initiator kept: {}, responder kept: {})",
        established(&nodes, 0),
        established(&nodes, 1)
    );

    // Measured from the rekey stamps themselves, so a slow pump cannot move
    // the deadline past the sweep.
    let rekeyed = [(0, node1_addr), (1, node0_addr)]
        .iter()
        .filter_map(|(at, peer)| nodes[*at].node.get_session(peer).map(|e| e.rekeyed_ms()))
        .max()
        .expect("both ends hold the session");
    for at in [0, 1] {
        nodes[at]
            .node
            .purge_idle_sessions(rekeyed + idle_ms + 2_000);
    }
    assert!(
        !established(&nodes, 0) && !established(&nodes, 1),
        "both ends must remove the session an idle timeout after the rekey"
    );
    cleanup_nodes(&mut nodes).await;
}

/// A session that carries no data and is not rekeyed still times out at the
/// idle timeout, at both ends.
#[tokio::test]
async fn an_idle_session_with_no_rekey_still_times_out_at_the_idle_timeout() {
    let mut nodes = quiet_pair().await;
    let idle_ms = nodes[0].node.config().node.session.idle_timeout_secs * 1000;
    open_confirmed(&mut nodes, 0).await;

    let now = Node::now_ms();
    idle_since(&mut nodes, 0, now - idle_ms + 1_000);
    idle_since(&mut nodes, 1, now - idle_ms + 1_000);
    for at in [0, 1] {
        nodes[at].node.purge_idle_sessions(now);
    }
    assert!(
        established(&nodes, 0) && established(&nodes, 1),
        "a session 1 s short of the idle timeout must be kept"
    );

    for at in [0, 1] {
        nodes[at].node.purge_idle_sessions(now + 2_000);
    }
    assert!(
        !established(&nodes, 0) && !established(&nodes, 1),
        "a session 1 s past the idle timeout must be removed at both ends"
    );
    cleanup_nodes(&mut nodes).await;
}
