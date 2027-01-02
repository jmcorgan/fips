//! The written order of the tick, of the receive loop's arms, and of a start
//! and a stop.
//!
//! Ordinary code holds these orders and no type does, so a change that swaps
//! two steps compiles. Each test runs the real code with the trace of
//! `node::order` armed and compares every mark with a list written here. The
//! lists are what the node does; a list that has to change means the
//! behaviour changed.
//!
//! The start and stop tests also compare the info, warning and error lines
//! logged from `fips::node::lifecycle` and its children, by level, target and
//! message: an operator filters on the target, so where a line is logged from
//! is part of its contract. Fields are left out, since ports and worker
//! counts differ between runs.

use super::spanning_tree::*;
use super::*;
use crate::node::lifecycle::supervisor::Child;
#[cfg(unix)]
use crate::node::order::{Arm, Lent};
use crate::node::order::{Mark, arm, take};
#[cfg(unix)]
use crate::testutil::{LogCapture, capture_logs_scoped};
use crate::utils::index::IndexAllocator;
#[cfg(unix)]
use tracing::Level;

/// Where `got` first departs from `want`, naming both entries, or `None` when
/// they are the same list.
fn departure<T: std::fmt::Debug + PartialEq>(got: &[T], want: &[T]) -> Option<String> {
    let name = |entry: Option<&T>| match entry {
        Some(entry) => format!("{entry:?}"),
        None => "nothing".to_string(),
    };
    (0..got.len().max(want.len()))
        .find(|&i| got.get(i) != want.get(i))
        .map(|i| {
            format!(
                "entry {i} is {}, and the written order has {}",
                name(got.get(i)),
                name(want.get(i))
            )
        })
}

/// Panic unless `got` is `want`, entry for entry, saying what `what` did
/// first that is not in the written order.
#[track_caller]
fn holds<T: std::fmt::Debug + PartialEq>(what: &str, got: &[T], want: &[T]) {
    if let Some(at) = departure(got, want) {
        panic!("defect: {what}: {at}\n  got:  {got:?}\n  want: {want:?}");
    }
}

/// How long a start or a teardown may take here before it counts as hung.
const ENDS_WITHIN: Duration = Duration::from_secs(60);

/// What `call` returns, or a panic saying that `what` never ended. A teardown
/// waits for the IPv6 adapter to let go, which it never does while the node
/// still holds a sender to it, and a hung test names no fault.
async fn ended<T>(what: &str, call: impl Future<Output = T>) -> T {
    match tokio::time::timeout(ENDS_WITHIN, call).await {
        Ok(result) => result,
        Err(_) => panic!("defect: {what} did not end within {ENDS_WITHIN:?}"),
    }
}

/// The marks since the trace was armed, without the ones inside a step.
fn steps() -> Vec<Mark> {
    take()
        .into_iter()
        .filter(|mark| !matches!(mark, Mark::Part(_)))
        .collect()
}

#[test]
fn the_order_check_names_a_swapped_a_missing_and_a_repeated_entry() {
    let want = ["one", "two", "three"];
    assert_eq!(departure(&want, &want), None);
    let cases: [(&str, &[&str], &str); 5] = [
        (
            "a swapped pair",
            &["one", "three", "two"],
            "entry 1 is \"three\", and the written order has \"two\"",
        ),
        (
            "a missing entry",
            &["one", "three"],
            "entry 1 is \"three\", and the written order has \"two\"",
        ),
        (
            "a missing last entry",
            &["one", "two"],
            "entry 2 is nothing, and the written order has \"three\"",
        ),
        (
            "a repeated entry",
            &["one", "one", "two", "three"],
            "entry 1 is \"one\", and the written order has \"two\"",
        ),
        (
            "a repeated last entry",
            &["one", "two", "three", "three"],
            "entry 3 is \"three\", and the written order has nothing",
        ),
    ];
    for (case, got, says) in cases {
        assert_eq!(
            departure(got, &want).as_deref(),
            Some(says),
            "defect: {case} is not named"
        );
    }
}

/// The steps of one tick, in order. An entry carries the `cfg` of its call.
const TICK_STEPS: &[&str] = &[
    "WholeTick",
    "CheckTimeouts",
    "NativeExpire",
    "Clocks",
    "ReloadPeerAcl",
    "ReloadHostMap",
    "PollPendingConnects",
    "PollNostrRendezvous",
    "PollLanRendezvous",
    "DrivePeerTimers",
    "PollSessionRekeys",
    "PurgeIdleSessions",
    "PurgeExpiredPathMtu",
    "ProcessPendingRetries",
    "CheckTreeState",
    "CheckBloomState",
    "ComputeMeshSize",
    "RecordStatsHistory",
    "PublishMtu",
    "SweepIdentities",
    "CheckMmpReports",
    "CheckSessionMmpReports",
    "CheckLinkHeartbeats",
    "PollLinkRekeys",
    "CheckPendingLookups",
    "PollProbes",
    "PollTransportDiscovery",
    "SampleTransportCongestion",
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    "ActivateConnectedUdpSessions",
    #[cfg(unix)]
    "PollWorkerLiveness",
    "PollTransportExits",
    #[cfg(debug_assertions)]
    "DebugAssertPeerMapsCoherent",
];

#[tokio::test]
async fn the_tick_runs_its_steps_in_the_written_order() {
    let want: Vec<Mark> = TICK_STEPS.iter().copied().map(Mark::Step).collect();

    let mut fresh = make_node();
    arm();
    fresh.tick(false).await;
    holds("the tick of a fresh node", &steps(), &want);

    let mut nodes = pair(Config::new()).await;
    arm();
    nodes[0].node.tick(false).await;
    holds("the tick of a node with a peer", &steps(), &want);
    cleanup_nodes(&mut nodes).await;
}

/// The name of the method a step of the tick is named after.
fn method(step: &str) -> String {
    let mut name = String::new();
    for c in step.chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

/// The steps named in the source of the tick, and what is wrong with them: a
/// step that is not around one call of the method it is named after, and a
/// use of the node outside every step.
///
/// The trace shows the names, and each is written beside its call. Two calls
/// exchanged under names that stay, or a call with no name, leave the trace
/// as it was.
fn labels(source: &str) -> (Vec<String>, Vec<String>) {
    let source = crate::testutil::with_lf(source);
    let (_, tick) = source
        .split_once("async fn tick(&mut self")
        .expect("precondition: the source has the tick");
    let (tick, _) = tick
        .split_once("\n    }\n")
        .expect("precondition: the tick ends");
    let code: String = tick
        .lines()
        .filter_map(|line| line.split("//").next())
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let code = code
        .replace("instr_step!(", "\n")
        .replace("ordered!(", "\n");
    let mut pieces = code.split('\n');
    let mut wrong: Vec<String> = pieces
        .next()
        .filter(|before| before.contains("self"))
        .map(|before| format!("before the first step: {before}"))
        .into_iter()
        .collect();
    let mut steps = Vec::new();
    for piece in pieces {
        let (step, code) = match piece.strip_prefix("Mark::Step(\"") {
            Some(rest) => rest.split_once("\"),"),
            None => piece
                .split_once("Step::")
                .and_then(|(_, rest)| rest.split_once(',')),
        }
        .unwrap_or_else(|| panic!("precondition: a step has a name: {piece}"));
        let held = match step {
            // The span around the others, and two clocks read from no node.
            "WholeTick" | "Clocks" => !code.contains("self"),
            _ => {
                code.starts_with(&format!("self.{}(", method(step)))
                    && code.matches("self").count() == 1
            }
        };
        if !held {
            wrong.push(format!("{step} is around {code}"));
        }
        steps.push(step.to_string());
    }
    (steps, wrong)
}

/// The source of the tick.
const TICK_SOURCE: &str = include_str!("../dataplane/rx_loop.rs");

#[test]
fn each_step_of_the_tick_is_named_after_the_one_method_it_calls() {
    let (steps, wrong) = labels(TICK_SOURCE);
    for step in TICK_STEPS {
        assert!(
            steps.iter().any(|named| named == step),
            "precondition: {step} is read from the source: {steps:?}"
        );
    }
    assert!(
        wrong.is_empty(),
        "defect: a step of the tick is not what its name says, or has no name: {wrong:#?}"
    );
}

#[test]
fn the_step_name_check_names_a_misnamed_an_unnamed_and_an_early_call() {
    let source = crate::testutil::with_lf(TICK_SOURCE);
    let plant = |from: &str, to: &str| {
        assert_eq!(
            source.matches(from).count(),
            1,
            "precondition: the source has {from:?} once"
        );
        labels(&source.replace(from, to)).1
    };
    let rekeys = "self.poll_link_rekeys().await";
    let cases = [
        (
            "a call under another step's name",
            plant(rekeys, "self.check_link_heartbeats().await"),
            "PollLinkRekeys is around self.check_link_heartbeats().await",
        ),
        (
            "a second call inside a step",
            plant(
                rekeys,
                "{ self.poll_link_rekeys().await; self.publish_mtu() }",
            ),
            "PollLinkRekeys is around {self.poll_link_rekeys().await;self.publish_mtu()}",
        ),
        (
            "a call after the last step",
            plant(
                "self.debug_assert_peer_maps_coherent()\n                );",
                "self.debug_assert_peer_maps_coherent()\n                );\n\
                 self.check_tree_state().await;",
            ),
            "DebugAssertPeerMapsCoherent is around \
             self.debug_assert_peer_maps_coherent());self.check_tree_state().await;",
        ),
        (
            "a call before the first step",
            plant(
                "async fn tick(&mut self, instr_on: bool) {",
                "async fn tick(&mut self, instr_on: bool) { self.publish_mtu();",
            ),
            "before the first step: ,instr_on:bool){self.publish_mtu();",
        ),
    ];
    for (case, wrong, says) in cases {
        assert!(
            matches!(wrong.as_slice(), [one] if one.starts_with(says)),
            "defect: {case} is not named: {wrong:?}"
        );
    }
}

/// The child of the transport created `n`th.
#[cfg(unix)]
fn transport(n: u32) -> Child {
    Child::Transport(TransportId::new(n))
}

/// What a start does for one child that comes up, or does not, and leaves
/// the node with `transports` in its table.
#[cfg(unix)]
fn started(child: Child, up: bool, transports: usize) -> [Mark; 3] {
    [
        Mark::Start(child),
        Mark::Presence { transports },
        Mark::Fed { child, up },
    ]
}

/// What a stop does for one child.
#[cfg(unix)]
fn stopped(child: Child) -> [Mark; 2] {
    [Mark::Stop(child), Mark::Stopped(child)]
}

/// A UDP instance on a port the kernel picks.
fn udp() -> crate::config::UdpConfig {
    crate::config::UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        accept_connections: Some(true),
        ..Default::default()
    }
}

/// A config with one UDP instance at `udp`, and neither the control socket
/// nor the DNS responder.
fn bare(udp: crate::config::UdpConfig) -> Config {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.dns.enabled = false;
    config.transports.udp = crate::config::TransportInstances::Single(udp);
    config
}

/// Turn on Nostr rendezvous, with relays that refuse every connection, and
/// advertise every UDP instance `config` has.
fn with_nostr(config: &mut Config) {
    let nostr = &mut config.node.rendezvous.nostr;
    nostr.enabled = true;
    nostr.advertise = true;
    nostr.policy = crate::config::NostrRendezvousPolicy::Open;
    nostr.advert_relays = vec!["wss://127.0.0.1:9".to_string()];
    nostr.dm_relays = vec!["wss://127.0.0.1:9".to_string()];
    for (_, udp) in config.transports.udp.iter_mut() {
        udp.advertise_on_nostr = Some(true);
        udp.public = Some(false);
    }
}

/// The lines logged at info and above from the lifecycle module and its
/// children, as level, target and message.
#[cfg(unix)]
fn lines(logs: &LogCapture) -> Vec<(Level, &'static str, String)> {
    const LIFECYCLE: &str = "fips::node::lifecycle";
    logs.records()
        .into_iter()
        .filter(|(level, target, _)| {
            *level <= Level::INFO
                && target
                    .strip_prefix(LIFECYCLE)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
        })
        // Logged only in a build with the `test-hooks` feature.
        .filter(|(_, _, message)| message != "Test hooks compiled in")
        .collect()
}

/// Panic unless the lifecycle lines in `logs` are `want`, in order.
#[cfg(unix)]
#[track_caller]
fn logged(what: &str, logs: &LogCapture, want: &[(Level, &'static str, &str)]) {
    let want: Vec<_> = want
        .iter()
        .map(|(level, target, message)| (*level, *target, message.to_string()))
        .collect();
    holds(&format!("the log of {what}"), &lines(logs), &want);
}

/// The targets the lifecycle lines carry.
#[cfg(unix)]
const LIFECYCLE: &str = "fips::node::lifecycle";
#[cfg(unix)]
const WORKERS: &str = "fips::node::lifecycle::workers";

/// A node with every child a test can start without privileges or multicast:
/// two UDP transports, both worker pools, Nostr on dead relays, a TUN whose
/// name is longer than the kernel allows, so that its open fails on any host,
/// and the DNS responder.
#[cfg(target_os = "linux")]
fn full() -> Node {
    let mut config = bare(udp());
    config.transports.udp = crate::config::TransportInstances::Named(
        ["a", "b"].map(|name| (name.to_string(), udp())).into(),
    );
    with_nostr(&mut config);
    config.tun.enabled = true;
    config.tun.name = Some("fips-order-too-long".to_string());
    config.dns.enabled = true;
    config.dns.bind_addr = Some("::1".to_string());
    config.dns.port = Some(0);
    make_node_with(config)
}

/// [`full`], started, with `tun` recorded as the device it created, so that a
/// stop has a TUN child to stop. The device must not exist: the stop deletes
/// it by name.
#[cfg(target_os = "linux")]
async fn full_started(tun: &str) -> Node {
    assert!(
        !std::path::Path::new("/sys/class/net").join(tun).exists(),
        "precondition: no device is named {tun}"
    );
    let mut node = full();
    node.start().await.expect("precondition: the node starts");
    assert_eq!(
        (node.state(), node.supervisor.degraded()),
        (NodeState::Degraded, [Child::Tun].into()),
        "precondition: every child but the TUN came up"
    );
    node.runtime.adapter.ipv6tun_mut().name_tun(tun);
    node
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_start_runs_its_steps_in_the_written_order() {
    let mut node = full();
    let (logs, _guard) = capture_logs_scoped();
    arm();
    node.start().await.expect("precondition: the node starts");
    let got = steps();
    assert_eq!(
        (node.state(), node.supervisor.degraded()),
        (NodeState::Degraded, [Child::Tun].into()),
        "precondition: every child but the TUN came up"
    );

    let mut want = vec![
        Mark::State(NodeState::Starting),
        Mark::Transports,
        Mark::Fsm("start"),
    ];
    want.extend(started(transport(1), true, 1));
    want.extend(started(transport(2), true, 2));
    want.extend(started(Child::EncryptWorkers, true, 2));
    want.extend(started(Child::DecryptWorkers, true, 2));
    want.extend(started(Child::Nostr, true, 2));
    want.extend([Mark::Connect, Mark::CheckAttach, Mark::Attach]);
    want.extend(started(Child::Tun, false, 2));
    want.extend(started(Child::Dns, true, 2));
    want.extend([
        Mark::Presence { transports: 2 },
        Mark::RunLink,
        Mark::State(NodeState::Degraded),
        Mark::Watch,
    ]);
    holds("a start", &got, &want);
    logged(
        "a start",
        &logs,
        &[
            (Level::INFO, LIFECYCLE, "Transports initialized"),
            (Level::INFO, WORKERS, "Spawned FMP-encrypt worker pool"),
            (Level::INFO, WORKERS, "Spawned FMP-decrypt worker pool"),
            (Level::INFO, LIFECYCLE, "Nostr overlay discovery enabled"),
            (
                Level::WARN,
                LIFECYCLE,
                "Node started DEGRADED: one or more configured optional children failed to \
                 start, or a configured interface is absent",
            ),
            (Level::INFO, LIFECYCLE, "Node started:"),
            (Level::INFO, LIFECYCLE, "       state: degraded"),
            (Level::INFO, LIFECYCLE, "  transports: 2"),
            (Level::INFO, LIFECYCLE, " connections: 0"),
        ],
    );
    ended("a stop", node.stop()).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_start_with_no_tun_or_dns_connects_peers_after_the_last_child() {
    let mut node = make_node_with(bare(udp()));
    arm();
    node.start().await.expect("precondition: the node starts");
    let got = steps();
    assert_eq!(
        node.state(),
        NodeState::Running,
        "precondition: every child came up"
    );

    let mut want = vec![
        Mark::State(NodeState::Starting),
        Mark::Transports,
        Mark::Fsm("start"),
    ];
    want.extend(started(transport(1), true, 1));
    want.extend(started(Child::EncryptWorkers, true, 1));
    want.extend(started(Child::DecryptWorkers, true, 1));
    want.extend([
        Mark::Presence { transports: 1 },
        Mark::Connect,
        Mark::CheckAttach,
        Mark::Attach,
        Mark::RunLink,
        Mark::State(NodeState::Running),
        Mark::Watch,
    ]);
    holds("a start with no TUN or DNS child", &got, &want);

    // With no TUN child the packet channels and the adapter go after the
    // last child, by the code a stop with one never reaches.
    arm();
    ended("a stop", node.stop()).await.unwrap();
    let got = steps();
    let mut want = vec![
        Mark::State(NodeState::Stopping),
        Mark::Seeded,
        Mark::Fsm("stop"),
        Mark::Idle,
        Mark::Disconnects { transports: 1 },
    ];
    want.extend(stopped(transport(1)));
    want.extend([
        Mark::Detach { packets_gone: true },
        Mark::CloseUdp,
        Mark::WatchEnd,
        Mark::State(NodeState::Stopped),
    ]);
    holds("a stop with no TUN or DNS child", &got, &want);
}

#[cfg(unix)]
#[tokio::test]
async fn a_start_with_no_transport_tears_down_without_a_disconnect() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = bare(crate::config::UdpConfig {
        bind_addr: Some(taken.local_addr().unwrap().to_string()),
        ..udp()
    });
    with_nostr(&mut config);
    let mut node = make_node_with(config);
    let (logs, _guard) = capture_logs_scoped();
    arm();
    let result = ended("a failed start", node.start()).await;
    let got = steps();
    assert!(
        matches!(result, Err(NodeError::NoOperationalTransports)),
        "precondition: no transport came up: {result:?}"
    );

    let mut want = vec![
        Mark::State(NodeState::Starting),
        Mark::Transports,
        Mark::Fsm("start"),
    ];
    want.extend(started(transport(1), false, 0));
    want.extend(started(Child::EncryptWorkers, true, 0));
    want.extend(started(Child::DecryptWorkers, true, 0));
    want.extend(started(Child::Nostr, true, 0));
    want.extend([
        Mark::Presence { transports: 0 },
        Mark::Connect,
        Mark::CheckAttach,
        Mark::Attach,
        Mark::RunLink,
        Mark::State(NodeState::Failed),
        Mark::Seeded,
        Mark::Fsm("stop"),
        Mark::Idle,
    ]);
    want.extend(stopped(Child::Nostr));
    want.extend([Mark::Detach { packets_gone: true }, Mark::CloseUdp]);
    holds("a start with no transport", &got, &want);
    logged(
        "a start with no transport",
        &logs,
        &[
            (Level::WARN, LIFECYCLE, "Transport failed to start"),
            (Level::INFO, WORKERS, "Spawned FMP-encrypt worker pool"),
            (Level::INFO, WORKERS, "Spawned FMP-decrypt worker pool"),
            (Level::INFO, LIFECYCLE, "Nostr overlay discovery enabled"),
            (
                Level::WARN,
                LIFECYCLE,
                "Node start failed: no operational transports came up; tearing down \
                 partially-started children",
            ),
        ],
    );
}

/// What a teardown of [`full_started`] does, `broadcast` or not.
#[cfg(target_os = "linux")]
fn teardown(broadcast: bool) -> Vec<Mark> {
    let mut want = vec![Mark::Idle];
    want.extend(stopped(Child::Dns));
    if broadcast {
        want.push(Mark::Disconnects { transports: 2 });
    }
    want.extend(stopped(Child::Nostr));
    want.extend(stopped(transport(1)));
    want.extend(stopped(transport(2)));
    want.push(Mark::Detach { packets_gone: true });
    want.extend(stopped(Child::Tun));
    want.extend([
        Mark::CloseUdp,
        Mark::WatchEnd,
        Mark::State(NodeState::Stopped),
    ]);
    want
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_stop_runs_its_steps_in_the_written_order() {
    let mut node = full_started("fips-absent-o1").await;
    let (logs, _guard) = capture_logs_scoped();
    arm();
    ended("a stop", node.stop()).await.unwrap();
    let got = steps();

    let mut want = vec![
        Mark::State(NodeState::Stopping),
        Mark::Seeded,
        Mark::Fsm("stop"),
    ];
    want.extend(teardown(true));
    holds("a stop", &got, &want);
    logged(
        "a stop",
        &logs,
        &[
            (Level::INFO, LIFECYCLE, "Node stopping"),
            (Level::INFO, LIFECYCLE, "Transport stopped"),
            (Level::INFO, LIFECYCLE, "Transport stopped"),
            (Level::INFO, LIFECYCLE, "Node stopped"),
        ],
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_drain_broadcasts_once_and_its_teardown_does_not() {
    let mut node = full_started("fips-absent-o2").await;
    let (logs, _guard) = capture_logs_scoped();
    arm();
    node.enter_drain().await;
    let got = steps();
    holds(
        "the entry to a drain",
        &got,
        &[
            Mark::Seeded,
            Mark::Fsm("drain"),
            Mark::State(NodeState::Draining),
            Mark::Disconnects { transports: 2 },
        ],
    );

    arm();
    ended("the end of a drain", node.finish_shutdown()).await;
    let got = steps();
    let mut want = vec![
        Mark::State(NodeState::Stopping),
        Mark::Fsm("drain deadline"),
    ];
    want.extend(teardown(false));
    holds("the end of a drain", &got, &want);
    logged(
        "a drain",
        &logs,
        &[
            (Level::INFO, LIFECYCLE, "Node draining"),
            (
                Level::INFO,
                LIFECYCLE,
                "Draining: broadcast shutdown Disconnect, waiting for peers to clear",
            ),
            (Level::INFO, LIFECYCLE, "Node stopping (drain complete)"),
            (Level::INFO, LIFECYCLE, "Transport stopped"),
            (Level::INFO, LIFECYCLE, "Transport stopped"),
            (Level::INFO, LIFECYCLE, "Node stopped"),
        ],
    );
}

/// Two nodes joined over loopback, the first built from `config`.
async fn pair(config: Config) -> Vec<TestNode> {
    let mut nodes = vec![
        make_test_node_with_config(config, 1280).await,
        make_test_node().await,
    ];
    initiate_handshake(&mut nodes, 0, 1).await;
    drain_all_packets(&mut nodes, false).await;
    verify_tree_convergence(&nodes);
    for node in &nodes {
        assert_eq!(
            node.node.peer_count(),
            1,
            "precondition: the two nodes peer"
        );
    }
    nodes
}

#[tokio::test]
async fn a_peer_receives_the_disconnect_of_a_stopping_node() {
    let mut nodes = pair(Config::new()).await;
    // The pair was joined without a start, which is what a stop asks for.
    nodes[0].node.supervisor.force(NodeState::Running);
    ended("a stop", nodes[0].node.stop()).await.unwrap();
    drain_all_packets(&mut nodes, false).await;
    assert_eq!(
        nodes[1].node.peer_count(),
        0,
        "defect: the peer of a stopped node was not told and still holds it"
    );
    cleanup_nodes(&mut nodes).await;
}

/// Every arm the receive loop of `node` runs, in order, from its first round
/// to its drain deadline, with `shutdown` as its shutdown signal.
///
/// The loop's two timers are made inside its function and on the real clock
/// their first ticks are not ready on the first poll, so the clock must be
/// paused, from the start of the test.
#[cfg(unix)]
async fn served(node: &mut Node, shutdown: impl Future<Output = ()>) -> Vec<Arm> {
    let before = tokio::time::Instant::now();
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        tokio::time::Instant::now(),
        before,
        "precondition: the clock is paused"
    );

    arm();
    let ran = tokio::time::timeout(
        Duration::from_secs(5),
        node.run_rx_loop_with_shutdown(shutdown),
    )
    .await;
    let trace = take();
    ran.expect("precondition: the loop ends at its drain deadline")
        .expect("precondition: the loop runs");
    trace
        .into_iter()
        .filter_map(|mark| match mark {
            Mark::Arm(arm) => Some(arm),
            _ => None,
        })
        .collect()
}

/// The arms of the receive loop in the order `node` first runs them, once
/// everything primed on it is ready and the shutdown has already fired.
///
/// Each round of the loop runs the first ready arm of its `biased` select, so
/// the first runs are the order of the arms that are ready before the first
/// round. The drain deadline is not one of them: its arm is disabled until
/// the shutdown has run, and every other arm has had its first run by then.
/// So it is last here wherever it stands in the select, and its place is
/// tested by the two tests of the drain deadline below.
#[cfg(unix)]
async fn arms(node: &mut Node) -> Vec<Arm> {
    // The first tick is the only one this test wants.
    node.runtime.seams.set_tick(Duration::from_secs(3600));
    let (packets, rx) = packet_channel(8);
    node.runtime.inlets.stage_packets(None, rx);
    packets
        .try_send(ReceivedPacket::new(
            TransportId::new(99),
            TransportAddr::from_string("nobody"),
            vec![0; 2],
        ))
        .unwrap();
    node.peers.wake_paths(Some(crate::peer::peer_now()));
    assert!(
        node.peers.paths().armed(),
        "precondition: the path timer's arm is enabled"
    );
    let mut first = Vec::new();
    for arm in served(node, std::future::ready(())).await {
        if !first.contains(&arm) {
            first.push(arm);
        }
    }
    first
}

/// A node that was never started has no end of most of the channels its
/// receive loop reads, and the loop reads idle ones it holds the senders of.
/// Three arms before the tick take whatever their channel returns, so if one
/// of those closed, its arm would be ready in every round and the loop would
/// never come to its tick. The shutdown fires at the first one, so a loop that
/// ends has had it.
#[tokio::test]
async fn the_receive_loop_of_a_node_that_was_never_started_reaches_its_tick() {
    use crate::node::order::{Arm, before};

    let mut config = Config::new();
    config.node.control.enabled = false;
    let mut node = make_node_with(config);
    let (_packets, rx) = packet_channel(1);
    node.runtime.inlets.stage_packets(None, rx);
    let (ticked, tick) = tokio::sync::oneshot::channel();
    before(Mark::Arm(Arm::Tick), move || {
        ticked.send(()).expect("precondition: the loop runs");
    });

    let ran = tokio::time::timeout(
        Duration::from_secs(10),
        node.run_rx_loop_with_shutdown(async {
            tick.await.expect("precondition: the step is still awaited");
        }),
    )
    .await;
    assert!(
        matches!(ran, Ok(Ok(()))),
        "defect: the receive loop never came to its tick: {ran:?}"
    );
}

/// A pair whose first node drains for `secs` seconds, so that its receive
/// loop ends at the drain deadline: the peer it holds keeps it from ending
/// sooner.
#[cfg(unix)]
async fn drained_after(secs: u64) -> Vec<TestNode> {
    let mut config = Config::new();
    config.node.control.enabled = false;
    config.node.drain_timeout_secs = Some(secs);
    pair(config).await
}

/// A channel with `item` waiting in it, its sender kept by the caller so the
/// arm that reads it never sees it closed.
#[cfg(unix)]
fn primed<T>(item: T) -> (tokio::sync::mpsc::Sender<T>, tokio::sync::mpsc::Receiver<T>) {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    assert!(
        tx.try_send(item).is_ok(),
        "precondition: the channel takes it"
    );
    (tx, rx)
}

/// A key no node here has.
#[cfg(unix)]
fn stranger() -> secp256k1::XOnlyPublicKey {
    crate::Identity::generate().pubkey()
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn the_receive_loop_polls_its_arms_in_the_written_order() {
    use crate::ipv6tun::lifecycle::Exit;
    use crate::ipv6tun::link::{Datagram, PeerKey};
    use crate::native::link::{NativeMessage, Outbound};
    use crate::native::registry::FlowKey;
    use crate::node::decrypt_worker::{DecryptFailureReport, DecryptWorkerEvent};
    use crate::node::handlers::path::SendReport;
    use crate::node::netmon::NetChange;
    use crate::transport::TransportPresence;

    let mut nodes = drained_after(0).await;
    let node = &mut nodes[0].node;
    let nobody = crate::testutil::make_node_addr(9);

    // The node was never started, so it holds no end of most of these
    // channels, and the loop would read dummies.
    let failure = DecryptWorkerEvent::DecryptFailure(DecryptFailureReport {
        source_node_addr: nobody,
        transport_id: TransportId::new(99),
        fmp_counter: 1,
        fmp_replay_highest: 0,
        receiver_idx: 1,
        remote_addr: TransportAddr::from_string("nobody"),
        fmp_flags: 0,
    });
    assert!(node.runtime.pools.events_tx().send(failure).is_ok());
    let (_children, rx) = primed(Child::Mdns);
    node.runtime.inlets.stage_exits(rx);
    node.runtime
        .inlets
        .set_adapter_exits(node.runtime.adapter.ipv6tun_mut().exits());
    let exits = node.runtime.adapter.ipv6tun().exit_sender().unwrap();
    exits.try_send(Exit::Dns).unwrap();
    // A transport no peer uses: an edge that takes the held peer's away
    // could withdraw the peer and end the loop early.
    let (_presence, rx) = primed(TransportPresence {
        transport_id: TransportId::new(99),
        present: true,
        health_relevant: true,
    });
    node.runtime.inlets.stage_presence(None, rx);
    let (_datagrams, rx) = primed(Datagram {
        peer: PeerKey::from_xonly(&stranger()),
        payload: vec![0; 40],
    });
    node.runtime.adapter.stage_datagrams(rx);
    let (_app, rx) = primed(vec![0; 40]);
    node.runtime.adapter.ipv6tun_mut().install_outbound(rx);
    let (_netmon, rx) = primed(NetChange::for_test(1));
    node.runtime.inlets.set_netmon(rx);
    let (_reports, rx) = primed(SendReport {
        transport: TransportId::new(1),
        dest: "127.0.0.1:9".parse().unwrap(),
    });
    node.runtime.pools.stage_reports(rx);
    crate::node::order::plug();
    let (response, _answer) = tokio::sync::oneshot::channel();
    crate::node::order::on_lend(move |lent: Lent| {
        let out = Outbound {
            key: FlowKey {
                peer: nobody,
                remote: 1,
                local: 1,
            },
            peer: stranger(),
            payload: vec![0; 4],
        };
        assert!(lent.out.try_send(out).is_ok());
        let release = NativeMessage::Release {
            flows: Vec::new(),
            listeners: Vec::new(),
        };
        let native = lent.native.expect("precondition: no native socket is up");
        assert!(native.try_send(release).is_ok());
        let request = crate::control::protocol::Request {
            command: "no_such_command".to_string(),
            params: None,
        };
        assert!(lent.control.try_send((request, response)).is_ok());
    });

    holds(
        "the receive loop",
        &arms(node).await,
        &[
            Arm::Fallback,
            Arm::Packets,
            Arm::ChildExit,
            Arm::AdapterExit,
            Arm::Presence,
            Arm::Datagrams,
            Arm::AppTun,
            Arm::NetChange,
            Arm::NativeOut,
            Arm::NativeRequest,
            Arm::Control,
            Arm::PathTick,
            Arm::Carrier,
            Arm::Reports,
            Arm::Tick,
            Arm::Shutdown,
            Arm::Deadline,
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The learned-key arm has a run of its own: the two packet arms before it
/// empty its channel before each packet, so it never runs beside them and its
/// place after them has no effect.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn learned_keys_are_read_before_a_network_change() {
    use crate::ipv6tun::link::{Learned, PeerKey};

    let mut nodes = drained_after(0).await;
    let node = &mut nodes[0].node;
    let (_learned, rx) = primed(Learned {
        peer: PeerKey::from_xonly(&stranger()),
        seq: 1,
    });
    node.runtime.adapter.stage_learned(rx);
    let (_netmon, rx) = primed(crate::node::netmon::NetChange::for_test(1));
    node.runtime.inlets.set_netmon(rx);

    holds(
        "the receive loop with a learned key",
        &arms(node).await,
        &[
            Arm::Packets,
            Arm::Learned,
            Arm::NetChange,
            Arm::PathTick,
            Arm::Tick,
            Arm::Shutdown,
            Arm::Deadline,
        ],
    );
    cleanup_nodes(&mut nodes).await;
}

/// An edge that is waiting when the drain begins is handled although the
/// deadline has already passed. The edge is sent as the shutdown completes, so
/// it is not there for the rounds before.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_passed_drain_deadline_waits_for_an_arm_that_is_ready() {
    use crate::transport::TransportPresence;

    let mut nodes = drained_after(0).await;
    let node = &mut nodes[0].node;
    node.runtime.seams.set_tick(Duration::from_secs(3600));
    let (_packets, rx) = packet_channel(8);
    node.runtime.inlets.stage_packets(None, rx);
    let (presence, rx) = tokio::sync::mpsc::channel(4);
    node.runtime.inlets.stage_presence(None, rx);

    let edge = presence.clone();
    let arms = served(node, async move {
        // A transport no peer uses, so the held peer stays.
        let sent = edge.try_send(TransportPresence {
            transport_id: TransportId::new(99),
            present: true,
            health_relevant: true,
        });
        assert!(sent.is_ok(), "precondition: the channel takes the edge");
    })
    .await;
    holds(
        "a drain with an edge waiting at its deadline",
        &from_shutdown(arms),
        &[Arm::Shutdown, Arm::Presence, Arm::Deadline],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The tick is the last arm that can be ready together with the deadline, so
/// a deadline that gives way to it gives way to every arm above it. The tick's
/// period and the drain are equally long and begin at one instant of the
/// paused clock, so both fall due at once.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_tick_due_at_the_drain_deadline_runs_before_it() {
    let mut nodes = drained_after(1).await;
    let node = &mut nodes[0].node;
    node.runtime.seams.set_tick(Duration::from_secs(1));
    let (_packets, rx) = packet_channel(8);
    node.runtime.inlets.stage_packets(None, rx);

    let mut arms = served(node, std::future::ready(())).await;
    // The loop goes idle here until its timers fall due, and it watches the
    // kernel's links, so any interface that changes on the host meanwhile
    // ends a wait. Those events are not this test's, and come at any time.
    arms.retain(|arm| *arm != Arm::Carrier);
    holds(
        "a drain with a tick due at its deadline",
        &from_shutdown(arms),
        &[Arm::Shutdown, Arm::Tick, Arm::Deadline],
    );
    cleanup_nodes(&mut nodes).await;
}

/// The part of `arms` that begins with the shutdown.
#[cfg(unix)]
fn from_shutdown(arms: Vec<Arm>) -> Vec<Arm> {
    arms.into_iter()
        .skip_while(|arm| *arm != Arm::Shutdown)
        .collect()
}

#[tokio::test]
async fn an_attach_and_a_detach_keep_their_inner_order() {
    // The adapter asks for the two feeds only while it has a TUN.
    let mut config = Config::new();
    config.tun.enabled = true;
    let mut node = make_node_with(config);

    arm();
    node.attach_host();
    holds(
        "an attach",
        &take(),
        &[
            Mark::Attach,
            Mark::Part("attached message"),
            Mark::Part("path MTU feed"),
            Mark::Part("identity feed"),
            Mark::Part("synced message"),
            Mark::Part("node's ends held"),
            Mark::Part("adapter attached"),
        ],
    );

    arm();
    node.detach_host().await;
    holds(
        "a detach",
        &take(),
        &[
            Mark::Detach { packets_gone: true },
            Mark::Part("node's ends dropped"),
            Mark::Part("identity feed ended"),
            Mark::Part("path MTU feed ended"),
            Mark::Part("adapter detached"),
        ],
    );
}

#[tokio::test]
async fn a_failed_adoption_undoes_itself_in_the_written_order() {
    let mut node = make_node();
    let (packet_tx, packet_rx) = packet_channel(64);
    node.runtime.inlets.stage_packets(packet_tx, packet_rx);
    node.supervisor.force(NodeState::Running);
    // No session index can be allocated, so the dial that ends the adoption
    // fails.
    *node.peers.raw_indices() = IndexAllocator::with_max_attempts(0);
    let handoff = crate::node::handoff::EstablishedTraversal::new(
        "sess-order",
        make_node().npub(),
        "127.0.0.1:9".parse().unwrap(),
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
    );

    arm();
    let result = node.adopt_established_traversal(handoff).await;
    let got = take();
    assert!(
        result.is_err() && node.runtime.transports.is_empty(),
        "precondition: the adoption fails and leaves no transport: {result:?}"
    );
    holds(
        "a failed adoption",
        &got,
        &[
            Mark::Part("record removed"),
            Mark::Part("paths removed"),
            Mark::Part("transport removed"),
            Mark::Part("transport stopped"),
            Mark::Part("MSS refreshed"),
        ],
    );
}

#[tokio::test]
async fn a_nostr_start_hands_over_its_sets_before_the_advert() {
    let mut config = bare(udp());
    with_nostr(&mut config);
    let mut node = make_node_with(config);
    arm();
    node.start().await.expect("precondition: the node starts");
    let got: Vec<Mark> = take()
        .into_iter()
        .skip_while(|mark| *mark != Mark::Start(Child::Nostr))
        .take_while(|mark| !matches!(mark, Mark::Presence { .. }))
        .collect();
    holds(
        "the start of Nostr rendezvous",
        &got,
        &[
            Mark::Start(Child::Nostr),
            Mark::Part("protected peers"),
            Mark::Part("offer peers"),
            Mark::Part("initial advert"),
            Mark::Part("engine set"),
            Mark::Part("start noted"),
        ],
    );
    ended("a stop", node.stop()).await.unwrap();
}
