//! The idle sweep and a session rekey.
//!
//! A node that still holds an established session answers a fresh setup from
//! its peer as a rekey of that session, and cuts over to the new keys at its
//! msg3. The idle sweep used to judge the session only by the application
//! data it last carried, which could be nearly a whole idle timeout old, and
//! so removed a session the peer had only just set up again, without telling
//! the peer. Every frame the peer sent afterwards was dropped as belonging to
//! an unknown session until the peer's own end idled out.
//!
//! A completed rekey now restarts the idle timeout at both ends. The session
//! clock is frozen in every test here, so time passes only by `advance`.

use super::*;
use spanning_tree::{
    TestNode, cleanup_nodes, populate_all_coord_caches, process_available_packets,
    run_tree_test_with_configs, verify_tree_convergence,
};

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

/// Three delivery passes over both nodes.
async fn pump(nodes: &mut [TestNode]) {
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        process_available_packets(nodes).await;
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

/// Run `nodes[at]`'s idle sweep at the session clock's now.
fn sweep(nodes: &mut [TestNode], at: usize) {
    nodes[at].node.purge_idle_sessions(Node::session_now());
}

/// Open a session from `nodes[from]` to the other node, with no data on it,
/// as the health probe does, and run it to Established on both ends.
async fn open_without_data(nodes: &mut [TestNode], from: usize) {
    let to = 1 - from;
    let to_addr = *nodes[to].node.node_addr();
    let to_key = nodes[to].node.identity().pubkey_full();
    nodes[from]
        .node
        .initiate_session(to_addr, to_key)
        .await
        .expect("initiate_session failed");
    pump(nodes).await;
    assert!(
        established(nodes, from) && established(nodes, to),
        "node {from}'s session must be established on both ends"
    );
}

/// Send an IPv6 packet from `nodes[from]`'s TUN to the other node, with no
/// session between them at `from`, so the packet opens one and rides it once
/// established, and run the session to Established on both ends.
async fn open_with_a_packet(nodes: &mut [TestNode], from: usize) {
    let to = 1 - from;
    let to_addr = *nodes[to].node.node_addr();
    let from_addr = *nodes[from].node.node_addr();
    let packet = super::session::build_ipv6_packet(
        &fips_core::identity::Ipv6Address::from_node_addr(&from_addr),
        &fips_core::identity::Ipv6Address::from_node_addr(&to_addr),
        b"ordinary traffic",
    );
    let recv_before = nodes[to]
        .node
        .get_session(&from_addr)
        .map_or(0, |e| e.traffic_counters().1);
    nodes[from].node.handle_tun_outbound(packet).await;
    pump(nodes).await;
    assert!(
        established(nodes, from) && established(nodes, to),
        "node {from}'s session must be established on both ends"
    );
    assert_eq!(
        nodes[to]
            .node
            .get_session(&from_addr)
            .map_or(0, |e| e.traffic_counters().1),
        recv_before + 1,
        "the packet that opened the session must arrive on it"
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
    /// How long after the original session's establishment A sets it up
    /// again, on the session clock.
    reopen_after: Duration,
    /// When A's end goes: by A's own idle sweep at `reopen_after` (which
    /// must then be past the idle timeout), or removed outright before it,
    /// as an end some other path closed.
    a_swept: bool,
    /// How long after A's setup B's idle sweep runs.
    b_sweep_after: Duration,
    /// A sets the session up again for an IPv6 packet from its TUN, which
    /// the session carries once established, rather than with no data as
    /// the probe does.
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
}

/// Run the sequence for `shape` and report what both ends hold after B's
/// idle sweep. The nodes are returned for a caller that goes on.
async fn reopen_over_an_idle_end(shape: Shape) -> (Outcome, Vec<TestNode>) {
    let mut nodes = quiet_pair().await;
    // From here the session clock moves only by `advance`.
    crate::time::freeze();
    let b_addr = *nodes[B].node.node_addr();
    let idle = Duration::from_secs(nodes[B].node.config().node.session.idle_timeout_secs);

    open_without_data(&mut nodes, if shape.b_opened { B } else { A }).await;

    crate::time::advance(shape.reopen_after);
    if shape.a_swept {
        assert!(shape.reopen_after > idle, "A's sweep needs its end idle");
        sweep(&mut nodes, A);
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
        open_with_a_packet(&mut nodes, A).await;
    } else {
        open_without_data(&mut nodes, A).await;
    }
    let rekey_armed = nodes[B].node.stats().session.rekey_armed - armed_before;

    crate::time::advance(shape.b_sweep_after);
    sweep(&mut nodes, B);

    let outcome = Outcome {
        rekey_armed,
        b_kept: established(&nodes, B),
        a_holds: established(&nodes, A),
    };
    (outcome, nodes)
}

/// The shape seen in production: B opened the session, A's sweep removes
/// A's end just past the idle timeout, A sets it up again at once, and B's
/// sweep runs 165 ms after B's cutover.
const SEEN: Shape = Shape {
    b_opened: true,
    reopen_after: Duration::from_millis(90_800),
    a_swept: true,
    b_sweep_after: Duration::from_millis(165),
    with_data: false,
};

/// The session A has just set up again must survive B's idle sweep: B cut
/// over to its keys a moment before, so it is not idle. Without that, B's
/// sweep reads only the last application data and removes it, leaving A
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
        // and B's sweep at its own original deadline, 31 s after the
        // cutover, removes the session A set up.
        Shape {
            b_opened: true,
            reopen_after: Duration::from_secs(60),
            a_swept: false,
            b_sweep_after: Duration::from_secs(31),
            with_data: false,
        },
    ];
    let mut failed = Vec::new();
    for shape in shapes {
        let (outcome, mut nodes) = reopen_over_an_idle_end(shape).await;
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
            let idle = Duration::from_secs(nodes[B].node.config().node.session.idle_timeout_secs);
            crate::time::advance(idle + Duration::from_secs(2) - shape.b_sweep_after);
            sweep(&mut nodes, B);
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

/// Ordinary traffic does not lose the session this way, with the fix or
/// without it. An end that sets the session up again because it has a
/// packet to send sends that packet as soon as the session is established,
/// right behind the msg3, and the packet is application data, which
/// restarts B's idle timeout.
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
            b_sweep_after: Duration::from_secs(31),
            with_data: true,
        },
    ] {
        let (outcome, mut nodes) = reopen_over_an_idle_end(shape).await;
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
    crate::time::freeze();
    let node1_addr = *nodes[1].node.node_addr();
    let idle = Duration::from_secs(nodes[0].node.config().node.session.idle_timeout_secs);

    open_without_data(&mut nodes, 0).await;
    nodes[0]
        .node
        .send_session_data(&node1_addr, 0, 0, b"crosses the rekey trigger")
        .await
        .expect("send_session_data failed");
    pump(&mut nodes).await;
    let tags = |nodes: &[TestNode]| {
        [0, 1].map(|at| {
            nodes[at]
                .node
                .get_session(&peer_of(nodes, at))
                .and_then(|e| e.current_tag())
        })
    };
    let before = tags(&nodes);

    // 80 s pass with no data, then node 0's rekey runs at both ends.
    crate::time::advance(Duration::from_secs(80));
    nodes[0].node.poll_session_rekeys(Node::session_now()).await;
    assert!(
        nodes[0]
            .node
            .get_session(&node1_addr)
            .is_some_and(|e| e.rekey_attempt()),
        "node 0 must have initiated a rekey"
    );
    // The initiator cuts over once it hears the responder under the new
    // keys, a pass after the responder's own cutover at the msg3.
    for _ in 0..3 {
        pump(&mut nodes).await;
    }
    let after = tags(&nodes);
    for at in [0, 1] {
        assert!(
            after[at].is_some() && after[at] != before[at],
            "node {at} must have cut over to the rekey's keys ({:?} -> {:?})",
            before[at],
            after[at]
        );
    }

    // 100 s after the last data, 20 s after the rekey.
    crate::time::advance(Duration::from_secs(20));
    for at in [0, 1] {
        sweep(&mut nodes, at);
    }
    assert!(
        established(&nodes, 0) && established(&nodes, 1),
        "both ends must keep a session rekeyed 20 s ago (initiator kept: {}, responder kept: {})",
        established(&nodes, 0),
        established(&nodes, 1)
    );

    // An idle timeout and 2 s after the rekey.
    crate::time::advance(idle + Duration::from_secs(2) - Duration::from_secs(20));
    for at in [0, 1] {
        sweep(&mut nodes, at);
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
    crate::time::freeze();
    let idle = Duration::from_secs(nodes[0].node.config().node.session.idle_timeout_secs);
    open_without_data(&mut nodes, 0).await;

    crate::time::advance(idle - Duration::from_secs(1));
    for at in [0, 1] {
        sweep(&mut nodes, at);
    }
    assert!(
        established(&nodes, 0) && established(&nodes, 1),
        "a session 1 s short of the idle timeout must be kept"
    );

    crate::time::advance(Duration::from_secs(2));
    for at in [0, 1] {
        sweep(&mut nodes, at);
    }
    assert!(
        !established(&nodes, 0) && !established(&nodes, 1),
        "a session 1 s past the idle timeout must be removed at both ends"
    );
    cleanup_nodes(&mut nodes).await;
}
