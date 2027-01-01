//! In what order a session's steps are carried out, where the order is what the
//! step is for: a msg3 before what is held for the session it completes, that
//! before the line that says the session is up, once, and what a session leaves
//! before the line that says it is gone; and that every end of a session is told
//! of, once.

use super::discovery::{assert_no_route, drain_tun, install_tun_channel, tun_packet};
use super::host_link::install_initiating;
use super::session::{pump_until_quiet, rekey_pair, start_rekey};
use super::spanning_tree::{cleanup_nodes, populate_all_coord_caches, run_tree_test};
use super::*;
use crate::ipv6tun::link::PeerKey;
use crate::native::registry::FlowKey;
use crate::node::probes::{ProbeAsk, ProbeEffect};
use crate::node::session::effect::{Ask, SessionAnswer, SessionEffect, Setup};
use crate::node::session::{Gone, session_at};
use crate::node::unsent::Unsent;
use crate::testutil::{capture_logs_acting, capture_logs_scoped};
use std::sync::{Arc, Mutex};

/// The far end is established only by the msg3, and drops what reaches it on
/// the session before that.
#[tokio::test]
async fn the_msg3_that_completes_a_session_leaves_before_what_is_held_for_it() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    populate_all_coord_caches(&mut nodes);
    let [a, b] = [0, 1].map(|i| *nodes[i].node.node_addr());
    let key = nodes[1].node.identity().pubkey();
    let (local, remote) = (9, 7);
    let flow = FlowKey {
        peer: b,
        remote,
        local,
    };
    let (logs, _guard) = capture_logs_scoped();
    let node = &mut nodes[0].node;
    node.handle_native_outbound(flow, key, vec![5; 40]).await;
    assert_eq!(
        node.pending_native_datagrams(),
        1,
        "precondition: a datagram waits for the session"
    );
    let packet = tun_packet(node, &b);
    node.handle_tun_outbound(packet).await;
    assert_eq!(
        node.tun_hold.count(&b),
        Some(1),
        "precondition: so does a host's packet"
    );
    pump_until_quiet(&mut nodes).await;

    let entry = nodes[1]
        .node
        .get_session(&a)
        .expect("the far end's session");
    assert_eq!(
        entry.traffic_counters().1,
        2,
        "defect: the far end takes both"
    );
    let early = "Encrypted message but session not established (awaiting handshake completion)";
    assert_eq!(
        logs.lines_with(early),
        [""; 0],
        "defect: something came before the msg3"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The line that says a session is up comes once what was held for it is on its
/// way, a host's packet and an application's datagram alike. Whoever reads it
/// can take the session as in use.
#[tokio::test]
async fn a_session_says_that_it_is_up_after_what_was_held_for_it_has_been_sent() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    populate_all_coord_caches(&mut nodes);
    let b = *nodes[1].node.node_addr();
    let key = nodes[1].node.identity().pubkey();
    let (peer, remote, local) = (b, 7, 9);
    let flow = FlowKey {
        peer,
        remote,
        local,
    };
    let metrics = nodes[0].node.metrics.clone();
    let sent = move || {
        let native = metrics.native.sent_datagrams.get();
        (native, metrics.forwarding.originated_packets.get())
    };
    let (before, at_line) = (sent(), Arc::new(Mutex::new(Vec::new())));
    let node = &mut nodes[0].node;
    node.handle_native_outbound(flow, key, vec![5; 40]).await;
    let packet = tun_packet(node, &b);
    node.handle_tun_outbound(packet).await;
    let held = (node.pending_native_datagrams(), node.tun_hold.count(&b));
    assert_eq!(held, (1, Some(1)), "precondition: both wait");

    let up = "Session established (initiator, XX)";
    let (log, guard) = {
        let (sent, at_line) = (sent.clone(), at_line.clone());
        capture_logs_acting(up, move || at_line.lock().unwrap().push(sent()))
    };
    pump_until_quiet(&mut nodes).await;
    drop(guard);

    // The setup, the msg3, the packet and the datagram.
    let want = [(before.0 + 1, before.1 + 4)];
    assert_eq!(*at_line.lock().unwrap(), want, "defect: the line is early");
    // The far end has neither an adapter nor a listener, and says so of each.
    let messages: Vec<String> = log.records().into_iter().map(|(_, _, m)| m).collect();
    let came = [
        "IPv6 shim packet decompressed (no TUN interface)",
        "Unknown FSP service port, dropping DataPacket",
    ];
    let came = came.map(|line| messages.iter().position(|message| message == line));
    assert!(came.iter().all(Option::is_some), "precondition: {came:?}");
    assert!(came[0] < came[1], "defect: the host's packet goes first");
    cleanup_nodes(&mut nodes).await;
}

/// A rekey installs keys as the first handshake does, and the session was up
/// before it.
#[tokio::test]
async fn each_side_says_once_that_a_session_is_up_and_neither_again_when_it_is_rekeyed() {
    let ups = |logs: &crate::testutil::LogCapture| {
        let of = |role: &str| format!("Session established ({role}, XX)");
        ["initiator", "responder"].map(|role| logs.lines_with(&of(role)).len())
    };
    let (logs, guard) = capture_logs_scoped();
    let mut nodes = rekey_pair([true, false], None).await;
    drop(guard);
    assert_eq!(ups(&logs), [1, 1], "defect: at the first handshake");

    let (logs, guard) = capture_logs_scoped();
    start_rekey(&mut nodes, 0).await;
    pump_until_quiet(&mut nodes).await;
    drop(guard);
    for role in ["initiator", "responder"] {
        let moved = format!("FSP rekey cutover complete ({role}), new session keys current");
        assert_eq!(logs.lines_with(&moved).len(), 1, "precondition: {role}");
    }
    assert_eq!(ups(&logs), [0, 0], "defect: at a rekey");
    cleanup_nodes(&mut nodes).await;
}

/// What ends a session.
#[derive(Clone, Copy, Debug)]
enum End {
    /// Its machine, out of counters or of attempts.
    Machine,
    /// The restart of its peer.
    Restart,
    /// Nothing sent or received on it for too long.
    Idle,
    /// The probe that opened it.
    Probe,
    /// The removal of the peer it is with.
    Removal,
}

/// Whoever uses a session is to be told when it is gone, whatever ended it, and
/// one that was never up is none of theirs.
#[tokio::test]
async fn each_end_of_a_session_is_told_of_once_with_its_key_and_whether_it_was_up() {
    let mut nodes = run_tree_test(3, &[(0, 1), (0, 2)], false).await;
    let peers = [1, 2].map(|i| nodes[i].node.identity().clone());
    let node = &mut nodes[0].node;
    for (by, up) in [
        (End::Machine, true),
        (End::Machine, false),
        (End::Restart, true),
        (End::Restart, false),
        (End::Idle, true),
        (End::Probe, true),
        (End::Probe, false),
        (End::Removal, true),
        (End::Removal, false),
    ] {
        let peer = &peers[usize::from(up)];
        let dest = *peer.node_addr();
        if up {
            super::host_link::install_established(node, peer);
        } else {
            install_initiating(node, peer);
        }
        let later = session_at(1_000_000);
        match by {
            End::Machine => {
                if up {
                    node.get_session_mut(&dest).unwrap().spend_counters();
                }
                node.poll_session_rekeys(later).await;
            }
            End::Restart => {
                assert!(node.close_session(&dest));
            }
            End::Idle => node.purge_idle_sessions(later),
            End::Probe => {
                let (id, target, ask) = (1, dest, ProbeAsk::CloseSession);
                node.carry_probe(ProbeEffect { id, target, ask }).await;
            }
            End::Removal => {
                let _ = node.remove_active_peer(&dest);
            }
        }
        assert!(
            node.get_session(&dest).is_none(),
            "precondition: {by:?} {up}"
        );
        let key = Some(peer.pubkey());
        assert_eq!(
            node.runtime.seams.take_gone(),
            [Gone { dest, key, up }],
            "defect: what is told of an end by {by:?}"
        );
    }
    cleanup_nodes(&mut nodes).await;
}

/// The opener is told that there is no session, and nobody else ever had it.
#[tokio::test]
async fn a_session_whose_first_setup_cannot_be_sent_is_not_told_of_as_gone() {
    let mut nodes = run_tree_test(2, &[(0, 1)], false).await;
    let (b, key) = {
        let far = nodes[1].node.identity();
        (*far.node_addr(), far.pubkey_full())
    };
    nodes[0].node.get_peer_mut(&b).unwrap().spend_counters();
    let opened = nodes[0].node.initiate_session(b, key).await;
    assert!(opened.is_err(), "precondition: the setup is not sent");
    assert!(nodes[0].node.get_session(&b).is_none(), "precondition");
    assert_eq!(nodes[0].node.runtime.seams.take_gone(), [], "defect");
    cleanup_nodes(&mut nodes).await;
}

/// The budget of its link peer refills with time, on a clock of its own, so a
/// setup that waited for a poll is charged when it is taken.
#[tokio::test]
async fn a_setup_that_waited_for_a_poll_is_charged_at_the_time_of_the_budgets_clock() {
    let mut node = make_node();
    node.setup_clock = Some(|| session_at(77_000));
    let stranger = make_node_addr(0xAA);
    let setup = Setup {
        src: stranger,
        link_peer: stranger,
        msg1: vec![0; 33],
        coords: crate::proto::stp::TreeCoordinate::root(stranger),
        now: session_at(5_000),
    };
    let answer = node.carry_session(SessionEffect::Setup(Box::new(setup)));
    let SessionAnswer::Now(charged_at) = answer.await else {
        panic!("defect: it is not answered with a time");
    };
    assert_eq!(charged_at, session_at(77_000), "defect: another clock");
}

/// A prompt is sealed before its coordinates are looked for, so its counter is
/// used, and the peer would report it as lost.
#[tokio::test]
async fn a_prompt_with_no_coordinates_to_go_by_records_its_counter_as_one_that_never_left() {
    let mut node = make_node();
    let remote = Identity::generate();
    super::host_link::install_established(&mut node, &remote);
    let dest = *remote.node_addr();
    let entry = node.get_session(&dest).expect("the session");
    let (tag, counter) = (entry.current_tag().expect("it is up"), entry.send_counter());
    node.runtime.unsent.take();

    let (logs, _guard) = capture_logs_scoped();
    prompt(&mut node, &dest, tag).await;

    let line = "FSP rekey prompt has no destination coordinates, counted as lost";
    assert_eq!(logs.lines_with(line).len(), 1, "precondition: it had none");
    assert_eq!(
        node.runtime.unsent.take(),
        [Unsent::Session { dest, tag, counter }],
        "defect: the counter reads as loss"
    );
}

/// Have the session to `dest` send a prompt under its epoch `tag`, as its
/// machine asks for one.
async fn prompt(node: &mut Node, dest: &NodeAddr, tag: fips_core::proto::rekey::EpochTag) {
    let ask = Ask::Prompt { dest: *dest, tag };
    node.run_sessions(vec![SessionEffect::Send(ask)]).await;
}

/// The host is answered, and the path MTU given up, by the time the line says
/// that the session is gone.
#[tokio::test]
async fn an_opening_that_timed_out_leaves_nothing_before_its_line() {
    let mut node = make_node();
    let tun = install_tun_channel(&mut node);
    let remote = Identity::generate();
    let dest = *remote.node_addr();
    install_initiating(&mut node, &remote);
    let packet = tun_packet(&node, &dest);
    node.test_hold(dest, PeerKey::from_xonly(&remote.pubkey()), packet);
    let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&dest);
    node.path_mtu_lookup_insert(fips_addr, 1200);

    let gone = "Session handshake timed out, removing";
    let tun = Arc::new(Mutex::new(tun));
    let answered = Arc::new(Mutex::new(Vec::new()));
    let (logs, guard) = {
        let (tun, answered) = (tun.clone(), answered.clone());
        capture_logs_acting(gone, move || {
            answered
                .lock()
                .unwrap()
                .extend(drain_tun(&tun.lock().unwrap()));
        })
    };
    node.poll_session_rekeys(session_at(100_000)).await;
    drop(guard);

    assert!(!node.sessions.contains_key(&dest), "precondition: it ended");
    let answers = answered.lock().unwrap();
    assert_eq!(answers.len(), 1, "defect: the host is answered first");
    assert_no_route(&answers[0]);
    let messages: Vec<String> = logs.records().into_iter().map(|(_, _, m)| m).collect();
    let released = "Released path_mtu_lookup entry for an invalidated path";
    assert_eq!(
        messages[messages.len() - 2..],
        [released, gone],
        "defect: the order of what the end logs"
    );
}
