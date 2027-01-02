//! Path candidate intake (`handlers/path_intake.rs`, and the listings it reports
//! to, `settle/peers/listings.rs`): which reports of a
//! linked peer's pairs become `Candidate` and `Unlisted` inputs, how a pair
//! the peer left and came back to is offered again and how often, which UDP
//! instance an mDNS advert is a candidate on, a linked peer's advert
//! reaching its link, and which of these resolve an address without logging.
//! Some tests open a UDP socket, so this module is in the `node-synthetic`
//! group.

use crate::node::handlers::path_intake::{UdpLane, mdns_lane};
use crate::node::settle::{
    BEACON_SILENCE, Feed, HEARD_REOFFER, LISTED_MAX, Listings, MDNS_REOFFER,
};
use fips_core::identity::NodeAddr;
use fips_core::proto::path::{Input, Source};
use fips_core::transport::{TransportAddr, TransportId};

/// The node address numbered `n`.
fn peer(n: u8) -> NodeAddr {
    NodeAddr::from_bytes([n; 16])
}

/// The beacon silence in milliseconds.
fn silence() -> u64 {
    BEACON_SILENCE.as_millis() as u64
}

/// The pair numbered `n` on transport 2.
fn pair(n: u32) -> (TransportId, TransportAddr) {
    (
        TransportId::new(2),
        TransportAddr::from_string(&format!("loopback:{n}")),
    )
}

/// The `Candidate` from `source` for `pair(n)`.
fn candidate(n: u32, source: Source) -> Input {
    let (transport, addr) = pair(n);
    Input::Candidate {
        transport,
        addr,
        source,
    }
}

/// The `Unlisted` from `source` for `pair(n)`.
fn unlisted(n: u32, source: Source) -> Input {
    let (transport, addr) = pair(n);
    Input::Unlisted {
        transport,
        addr,
        source,
    }
}

/// `feed` reports `pair(n)` for `who` at `now`.
fn report(l: &mut Listings, who: NodeAddr, feed: Feed, n: u32, now: u64) -> Vec<Input> {
    let (transport, addr) = pair(n);
    l.report(who, feed, transport, addr, now)
}

/// A pair a feed already lists gives nothing when reported again: the
/// core would take it as a repeat. Mutation: every report gives a
/// `Candidate`.
#[test]
fn a_known_pairs_report_gives_no_input() {
    let mut l = Listings::default();
    assert_eq!(
        report(&mut l, peer(1), Feed::Beacon, 1, 0),
        [candidate(1, Source::Discovery)]
    );
    assert_eq!(report(&mut l, peer(1), Feed::Beacon, 1, 1000), []);
    assert_eq!(
        report(&mut l, peer(2), Feed::Beacon, 1, 1000),
        [candidate(1, Source::Discovery)],
        "another peer's listing is its own"
    );
}

/// A pair unreported for the beacon silence is unlisted, and its next
/// report is a `Candidate` again; one reported within the silence keeps
/// its listing, its silence counted from its latest report. Mutations:
/// never expire; expire at the first check after a report.
#[test]
fn a_pair_silent_for_its_feeds_silence_is_unlisted_and_offered_again_when_next_reported() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Beacon, 1, 0);
    report(&mut l, peer(1), Feed::Beacon, 2, 0);
    assert_eq!(l.expire(1000, |_| true), [], "nothing is silent yet");
    report(&mut l, peer(1), Feed::Beacon, 2, silence() - 1);
    assert_eq!(
        l.expire(silence() - 1, |_| true),
        [],
        "a beacon short of the silence"
    );
    assert_eq!(
        l.expire(silence(), |_| true),
        [(peer(1), unlisted(1, Source::Discovery))],
        "pair 1 unheard for the silence; pair 2 heard since"
    );
    assert_eq!(l.listed(&peer(1), Feed::Beacon), [pair(2)]);
    assert_eq!(
        report(&mut l, peer(1), Feed::Beacon, 1, silence() + 1),
        [candidate(1, Source::Discovery)],
        "the pair's next report is fresh"
    );
}

/// A feed lists at most `LISTED_MAX` pairs for a peer: a new one past that
/// unlists the least recently reported. Mutation: no bound.
#[test]
fn a_peers_listing_is_bounded_and_the_oldest_pair_is_unlisted() {
    let mut l = Listings::default();
    for n in 0..LISTED_MAX as u32 {
        report(&mut l, peer(1), Feed::Beacon, n, u64::from(n));
    }
    // Pair 0 is reported again, so pair 1 is now the least recent.
    report(&mut l, peer(1), Feed::Beacon, 0, 100);
    assert_eq!(
        report(&mut l, peer(1), Feed::Beacon, 99, 200),
        [
            candidate(99, Source::Discovery),
            unlisted(1, Source::Discovery)
        ]
    );
    assert_eq!(l.listed(&peer(1), Feed::Beacon).len(), LISTED_MAX);
}

/// The listings of a peer no longer linked are dropped, with no input,
/// since its machine is gone with its link. Mutation: keep every peer.
#[test]
fn a_peer_no_longer_linked_is_dropped_without_inputs() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Beacon, 1, 0);
    report(&mut l, peer(2), Feed::Beacon, 1, 0);
    assert_eq!(l.expire(1000, |p| *p == peer(2)), []);
    assert_eq!(l.listed(&peer(1), Feed::Beacon), []);
    assert_eq!(l.listed(&peer(2), Feed::Beacon), [pair(1)]);
    assert_eq!(
        report(&mut l, peer(1), Feed::Beacon, 1, 2000),
        [candidate(1, Source::Discovery)],
        "a peer linked again starts afresh"
    );
}

/// `forget` drops everything listed for one peer, so each feed's next
/// report is a `Candidate` for its new machine, and leaves the others.
/// Mutation: `forget` does nothing.
#[test]
fn forget_drops_one_peers_listings_and_leaves_the_others() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Beacon, 1, 0);
    report(&mut l, peer(2), Feed::Beacon, 1, 0);
    l.forget(&peer(1));
    assert_eq!(
        report(&mut l, peer(1), Feed::Beacon, 1, 10),
        [candidate(1, Source::Discovery)]
    );
    assert_eq!(report(&mut l, peer(2), Feed::Beacon, 1, 10), []);
}

/// A whole-list feed gives a `Candidate` for a pair new to its list, an
/// `Unlisted` for one gone from it, and nothing for an unchanged list.
/// Mutation: never unlist from a whole list.
#[test]
fn a_whole_list_gives_candidates_for_new_pairs_and_unlisted_for_dropped_ones() {
    let mut l = Listings::default();
    let (p1, p2, p3) = (pair(1), pair(2), pair(3));
    assert_eq!(
        l.list(peer(1), Feed::Config, &[p1.clone(), p2.clone()], 0),
        [candidate(1, Source::Config), candidate(2, Source::Config)]
    );
    assert_eq!(
        l.list(peer(1), Feed::Config, &[p2.clone(), p1.clone()], 10),
        [],
        "the same list in another order"
    );
    assert_eq!(
        l.list(peer(1), Feed::Config, &[p2.clone(), p3], 20),
        [unlisted(1, Source::Config), candidate(3, Source::Config)]
    );
    assert_eq!(
        l.list(peer(1), Feed::Nostr, &[p2], 30),
        [candidate(2, Source::Nostr)],
        "each feed lists for itself"
    );
    assert_eq!(
        l.expire(u64::MAX, |_| true),
        [],
        "a whole list does not expire by silence"
    );
}

/// A UDP lane numbered `id`, bound to interface `ifindex` if any, local at
/// `local`, and dual-stack if that is the IPv6 wildcard.
fn lane(id: u32, ifindex: Option<u32>, local: &str) -> UdpLane {
    UdpLane {
        id: TransportId::new(id),
        ifindex,
        local: local.parse().unwrap(),
        only_v6: false,
    }
}

/// The lane numbered `id`, reaching the peer at `addr`.
fn on(id: u32, addr: std::net::SocketAddr) -> Option<(TransportId, std::net::SocketAddr)> {
    Some((TransportId::new(id), addr))
}

/// An mDNS advert is a candidate on the UDP instance bound to the interface
/// it arrived on, of its address family, not on the lowest-numbered one.
/// Mutation: always the lowest id.
#[test]
fn an_mdns_advert_is_attributed_to_the_instance_bound_to_its_interface() {
    let lanes = [
        lane(1, Some(2), "0.0.0.0:2121"),
        lane(2, Some(3), "0.0.0.0:2122"),
        lane(3, Some(3), "[::]:2121"),
        lane(4, Some(3), "0.0.0.0:2123"),
    ];
    let v4: std::net::SocketAddr = "192.0.2.7:2121".parse().unwrap();
    assert_eq!(mdns_lane(&lanes, v4, &[3]), on(2, v4));
    assert_eq!(mdns_lane(&lanes, v4, &[9, 2]), on(1, v4));
    let v6: std::net::SocketAddr = "[fe80::7%3]:2121".parse().unwrap();
    assert_eq!(mdns_lane(&lanes, v6, &[3]), on(3, v6));
}

/// An advert on no interface a lane is bound to falls back to the lowest
/// compatible instance, the one a dial of its address takes; an advert of
/// a family no lane has gets none.
#[test]
fn an_advert_on_no_bound_interface_falls_back_to_the_lowest_compatible_instance() {
    let lanes = [
        lane(5, Some(2), "0.0.0.0:2121"),
        lane(3, None, "0.0.0.0:2122"),
        lane(1, Some(4), "[::]:2121"),
    ];
    let v4: std::net::SocketAddr = "192.0.2.7:2121".parse().unwrap();
    assert_eq!(mdns_lane(&lanes, v4, &[9]), on(3, v4));
    assert_eq!(mdns_lane(&lanes, v4, &[]), on(3, v4));
    assert_eq!(
        mdns_lane(&lanes[..2], "[fe80::7%4]:2121".parse().unwrap(), &[4]),
        None
    );
}

/// A dual-stack IPv6 instance takes an IPv4 advert, at the IPv4-mapped
/// address, when it is the one bound to the advert's interface or when no
/// IPv4 instance is up. An IPv6-only one never does.
#[test]
fn an_ipv4_advert_is_attributed_to_a_dual_stack_instance_on_its_interface_at_the_mapped_address() {
    let v4: std::net::SocketAddr = "192.0.2.7:2121".parse().unwrap();
    let mapped: std::net::SocketAddr = "[::ffff:192.0.2.7]:2121".parse().unwrap();
    let four = lane(1, Some(2), "0.0.0.0:2121");
    let dual = lane(2, Some(3), "[::]:2121");
    assert_eq!(mdns_lane(&[four, dual], v4, &[3]), on(2, mapped));
    assert_eq!(mdns_lane(&[four, dual], v4, &[9]), on(1, v4));
    assert_eq!(mdns_lane(&[dual], v4, &[9]), on(2, mapped));

    let only = UdpLane {
        only_v6: true,
        ..dual
    };
    assert_eq!(mdns_lane(&[four, only], v4, &[3]), on(1, v4));
    assert_eq!(mdns_lane(&[only], v4, &[3]), None);
}

/// With multipath enabled, an mDNS advert of a peer the node holds a link
/// with is a path candidate from local discovery on the UDP instance it is
/// attributed to, once it has passed the on-link and impostor checks; it
/// starts no dial. Mutation: no report from mDNS.
#[tokio::test]
async fn a_linked_peers_mdns_advert_is_a_path_candidate_and_not_dialled() {
    use super::paths::{enabled, sources_at};
    use super::rekey_parity::linked_pair;
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;
    use crate::transport::{TransportHandle, packet_channel};

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let b = *nodes[1].node.node_addr();
    let udp_id = TransportId::new(7);
    let (packet_tx, _packet_rx) = packet_channel(64);
    let mut udp = UdpTransport::new(
        udp_id,
        None,
        UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        },
        packet_tx,
    );
    udp.start_async().await.unwrap();
    nodes[0]
        .node
        .runtime
        .transports
        .insert(udp_id, TransportHandle::Udp(udp));
    let at: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let advert = crate::mdns::LanChange::Discovered(crate::mdns::LanDiscoveredPeer {
        npub: nodes[1].node.npub(),
        scope: None,
        addr: at,
        interfaces: vec![super::bootstrap::LAN_TEST_IF],
        observed_at: std::time::Instant::now(),
    });
    let before = nodes[0].node.connection_count();
    nodes[0]
        .node
        .handle_lan_events(vec![advert], &super::bootstrap::loopback_prefix())
        .await;
    assert!(
        sources_at(&nodes[0], &b, udp_id, &TransportAddr::from_socket_addr(at))
            .is_some_and(|s| s.has(Source::Discovery)),
        "the linked peer's advert is a candidate from local discovery"
    );
    assert_eq!(
        nodes[0].node.connection_count(),
        before,
        "a linked peer's advert is not dialled"
    );
    super::bootstrap::stop_transports(&mut nodes[0].node).await;
    super::spanning_tree::cleanup_nodes(&mut nodes).await;
}

/// Each feed expires on its own silence: a beacon unheard for the beacon
/// silence is unlisted, while an mDNS listing does not expire by silence,
/// since mdns-sd does not report a current service again. A pair that
/// both list stays listed with the core's discovery source until both
/// are done with it. Mutations: one silence for every feed; unlist a pair
/// whatever another feed of the same source lists.
#[test]
fn each_feed_expires_on_its_own_silence() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Beacon, 1, 0);
    report(&mut l, peer(1), Feed::Beacon, 2, 0);
    assert_eq!(
        report(&mut l, peer(1), Feed::Mdns, 2, 0),
        [],
        "the core already lists pair 2 from discovery"
    );
    report(&mut l, peer(1), Feed::Mdns, 3, 0);
    assert_eq!(
        l.expire(silence(), |_| true),
        [(peer(1), unlisted(1, Source::Discovery))],
        "pair 2 is still listed by mDNS, and pair 3 does not expire"
    );
    assert_eq!(l.listed(&peer(1), Feed::Beacon), []);
    assert_eq!(l.listed(&peer(1), Feed::Mdns), [pair(2), pair(3)]);
    assert_eq!(l.expire(u64::MAX, |_| true), []);
}

/// A source that feeds a linked peer's path machine a candidate, for the
/// test of a change in the facts.
#[derive(Clone, Copy, Debug)]
enum Fed {
    /// An mDNS advert, on A's second transport.
    Mdns,
    /// A frame heard from no path, on A's second transport.
    Heard,
    /// The operator's `connect`, at a second address of B's on t1.
    Connect,
    /// The configuration, at a second address of B's on t1.
    Config,
}

/// One case of the test below: A and B linked with multipath on, B not
/// known to be capable (nothing from B reaches A after the link is made);
/// A's ACL denies B while `fed` reports a candidate, so no capability probe
/// goes; then the ACL allows B again, and A runs one discovery tick and
/// path ticks over one second with nothing delivered to it. Returns
/// whether a capability probe went in that second, and why not.
async fn acl_reload(fed: Fed) -> Result<(), String> {
    use super::paths::{capable_at, configure, enabled, second_transport, sources_at, t2};
    use super::rekey_parity::linked_pair;
    use super::spanning_tree::{add_loopback_alias, cleanup_nodes};
    use crate::config::PeerAddress;
    use crate::node::acl::PeerAclContext;
    use crate::node::settle::Feed;
    use std::time::Duration;

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let b = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    let (transport, b2) = match fed {
        Fed::Mdns | Fed::Heard => {
            second_transport(&mut nodes[0], t2(), 1280);
            (t2(), second_transport(&mut nodes[1], t2(), 1280))
        }
        Fed::Connect | Fed::Config => (
            t1,
            add_loopback_alias(&nodes[1].addr, nodes[1].transport_id),
        ),
    };
    assert!(!capable_at(&nodes[0], &b), "precondition: B not capable");

    let dir = tempfile::tempdir().unwrap();
    let deny = dir.path().join("peers.deny");
    std::fs::write(&deny, format!("{}\n", nodes[1].node.npub())).unwrap();
    // The reloader loads the files it is given when it is made.
    nodes[0]
        .node
        .isolate_peer_acl_for_test(dir.path().join("peers.allow"), deny.clone());
    assert!(
        nodes[0].node.get_peer(&b).is_some(),
        "precondition: the link stays"
    );
    let b_id =
        fips_core::identity::PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    assert!(
        nodes[0]
            .node
            .authorize_peer(&b_id, PeerAclContext::OutboundConnect, transport, &b2)
            .is_err(),
        "precondition: A would not dial B"
    );

    let source = match fed {
        Fed::Mdns => {
            nodes[0]
                .node
                .intake(&b, Feed::Mdns, transport, b2.clone())
                .await;
            Source::Discovery
        }
        Fed::Heard => {
            nodes[0]
                .node
                .intake(&b, Feed::Heard, transport, b2.clone())
                .await;
            Source::Heard
        }
        Fed::Connect => {
            let to = PeerAddress::new("loopback", b2.to_string());
            nodes[0].node.connect_candidate(&b, &to).await;
            Source::Request
        }
        Fed::Config => {
            configure(&mut nodes, 0, std::slice::from_ref(&b2)).await;
            Source::Config
        }
    };
    assert!(
        sources_at(&nodes[0], &b, transport, &b2).is_some_and(|s| s.has(source)),
        "precondition: the candidate is held from {source:?}"
    );
    let sent = |nodes: &[super::spanning_tree::TestNode]| {
        let bundle = nodes[0].node.get_peer(&b).unwrap().bundle().unwrap();
        (bundle.capability().sent(), bundle.next_wake())
    };
    let (before, wake) = sent(&nodes);
    assert_eq!(before, 0, "precondition: no capability probe while denied");
    assert_eq!(wake, None, "precondition: no capability wake while denied");
    while nodes[1].packet_rx.try_recv().is_ok() {}

    std::fs::remove_file(&deny).unwrap();
    assert!(
        nodes[0].node.reload_peer_acl().await,
        "precondition: the empty ACL is published"
    );
    // Nothing is delivered to A from here on, so no report from B steps
    // its machine: whatever does must be the node's own tick.
    let unhandled = nodes[0].packet_rx.len();
    nodes[0].node.poll_transport_discovery().await;
    for _ in 0..20 {
        crate::time::advance(Duration::from_millis(50));
        nodes[0].node.path_tick().await;
    }
    assert_eq!(
        nodes[0].packet_rx.len(),
        unhandled,
        "precondition: nothing taken from A's queue"
    );

    let (after, _) = sent(&nodes);
    let mut at_b = Vec::new();
    while let Ok(packet) = nodes[1].packet_rx.try_recv() {
        at_b.push((packet.transport_id, packet.remote_addr));
    }
    cleanup_nodes(&mut nodes).await;
    let a1 = (t1, nodes[0].addr.clone());
    if after != before + 1 {
        return Err(format!(
            "{fed:?}: {} capability probes in the second after the ACL allowed B",
            after - before
        ));
    }
    if at_b != [a1] {
        return Err(format!("{fed:?}: B holds {at_b:?}, not one frame from A1"));
    }
    Ok(())
}

/// A change in the facts the path rules read takes effect within one
/// discovery tick whatever source fed the candidate: once the ACL allows a
/// peer not known to be capable again, A sends its capability probe within
/// a second, with nothing from the peer stepping its machine. Each source
/// is its own case on its own pair of nodes, and the verdict names every
/// failing one. Mutation: step only the machines whose listings hold a
/// configured, Nostr or beaconed pair (red for mDNS, heard and connect).
#[tokio::test]
async fn a_change_in_the_acl_starts_capability_probing_within_one_discovery_tick_whatever_fed_the_candidate()
 {
    let mut failed = Vec::new();
    for fed in [Fed::Mdns, Fed::Heard, Fed::Connect, Fed::Config] {
        if let Err(e) = acl_reload(fed).await {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "failing cases: {failed:#?}");
}

/// A transport added takes effect within one discovery tick as the ACL's
/// change does in the test above: a candidate reported on a transport A does
/// not hold yet gives no probe and no wake, and once the transport appears A
/// sends its capability probe within a second, with no further report and
/// nothing from the peer stepping its machine. Mutation: no step on a poll.
#[tokio::test]
async fn a_transport_added_starts_capability_probing_within_one_discovery_tick() {
    use super::paths::{enabled, second_transport, sources_at, t2};
    use super::rekey_parity::linked_pair;
    use super::spanning_tree::cleanup_nodes;
    use crate::node::settle::Feed;
    use std::time::Duration;

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let b = *nodes[1].node.node_addr();
    let b2 = second_transport(&mut nodes[1], t2(), 1280);
    nodes[0].node.intake(&b, Feed::Mdns, t2(), b2.clone()).await;
    assert!(
        sources_at(&nodes[0], &b, t2(), &b2).is_some_and(|s| s.has(Source::Discovery)),
        "precondition: the candidate is held"
    );
    let sent = |nodes: &[super::spanning_tree::TestNode]| {
        let bundle = nodes[0].node.get_peer(&b).unwrap().bundle().unwrap();
        (bundle.capability().sent(), bundle.next_wake())
    };
    let (before, wake) = sent(&nodes);
    assert_eq!(
        before, 0,
        "precondition: no capability probe while the transport is absent"
    );
    assert_eq!(
        wake, None,
        "precondition: no capability wake while the transport is absent"
    );

    second_transport(&mut nodes[0], t2(), 1280);
    nodes[0].node.poll_transport_discovery().await;
    for _ in 0..20 {
        crate::time::advance(Duration::from_millis(50));
        nodes[0].node.path_tick().await;
    }
    let (after, _) = sent(&nodes);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(after, 1, "one capability probe within the tick");
}

/// The "Path input refused" lines in `logs`.
fn refused_lines(logs: &crate::testutil::LogCapture) -> usize {
    logs.lines()
        .iter()
        .filter(|line| line.contains("Path input refused"))
        .count()
}

/// A capable peer's configured candidate, refused while the ACL denied the
/// peer, is admitted within one discovery tick of the ACL allowing it, with
/// no fresh report of it, and its refusal is logged once, not at every
/// tick. FRC-1203 forbids testing a candidate on a transport the node would
/// not dial the peer on; that a change in the facts takes effect at the
/// next poll is this node's own choice. Mutations: no re-offer on a poll
/// (no admission); a re-offer reports its refusal every time (a refusal at
/// every tick).
#[tokio::test]
async fn a_configured_candidate_refused_while_the_acl_denied_the_peer_is_admitted_within_one_discovery_tick_of_the_acl_allowing_it()
 {
    use super::paths::{capable_at, configure, enabled, probe, sources_at, state_at};
    use super::rekey_parity::{deliver, linked_pair};
    use super::spanning_tree::{add_loopback_alias, cleanup_nodes};
    use crate::node::acl::PeerAclContext;
    use fips_core::proto::path::PathState;
    use std::time::Duration;

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let a = *nodes[0].node.node_addr();
    let b = *nodes[1].node.node_addr();
    let t1 = nodes[0].transport_id;
    let b2 = add_loopback_alias(&nodes[1].addr, nodes[1].transport_id);

    // B shows A it implements multipath: one probe from B on p.
    let id = nodes[1]
        .node
        .get_peer(&a)
        .unwrap()
        .bundle()
        .unwrap()
        .paths()
        .get(0)
        .unwrap()
        .path_id();
    nodes[1]
        .node
        .send_encrypted_link_message(&a, &probe(id, 64))
        .await
        .expect("B's probe goes out");
    deliver(&mut nodes[0]).await;
    assert!(capable_at(&nodes[0], &b), "precondition: B capable at A");
    assert_eq!(
        nodes[0].node.get_peer(&b).unwrap().paths().len(),
        1,
        "precondition: A holds one path"
    );
    while nodes[1].packet_rx.try_recv().is_ok() {}

    // A's ACL denies B; the reloader loads the files it is given when it
    // is made.
    let dir = tempfile::tempdir().unwrap();
    let deny = dir.path().join("peers.deny");
    std::fs::write(&deny, format!("{}\n", nodes[1].node.npub())).unwrap();
    nodes[0]
        .node
        .isolate_peer_acl_for_test(dir.path().join("peers.allow"), deny.clone());
    let b_id =
        fips_core::identity::PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    let denied = |nodes: &[super::spanning_tree::TestNode]| {
        nodes[0]
            .node
            .authorize_peer(&b_id, PeerAclContext::OutboundConnect, t1, &b2)
            .is_err()
    };
    assert!(denied(&nodes), "precondition: A would not dial B");
    assert!(
        nodes[0].node.get_peer(&b).is_some(),
        "precondition: the link stays"
    );

    let (logs, _guard) = crate::testutil::capture_logs_scoped();
    configure(&mut nodes, 0, std::slice::from_ref(&b2)).await;
    assert!(
        denied(&nodes),
        "precondition: still denied after the update"
    );
    assert!(
        sources_at(&nodes[0], &b, t1, &b2).is_some_and(|s| s.has(Source::Config)),
        "precondition: the configured address is a candidate"
    );
    assert_eq!(
        state_at(&nodes[0], &b, t1, &b2),
        None,
        "precondition: refused, not admitted"
    );
    assert_eq!(refused_lines(&logs), 1, "precondition: one refusal");

    for _ in 0..3 {
        crate::time::advance(Duration::from_secs(1));
        nodes[0].node.path_tick().await;
        nodes[0].node.poll_transport_discovery().await;
        assert_eq!(state_at(&nodes[0], &b, t1, &b2), None, "still refused");
    }
    assert_eq!(
        refused_lines(&logs),
        1,
        "a refusal with the rule unchanged is not logged at every tick"
    );
    while nodes[1].packet_rx.try_recv().is_ok() {}

    std::fs::remove_file(&deny).unwrap();
    assert!(
        nodes[0].node.reload_peer_acl().await,
        "precondition: the empty ACL is published"
    );
    nodes[0].node.poll_transport_discovery().await;
    assert_eq!(
        state_at(&nodes[0], &b, t1, &b2),
        Some(PathState::Probing),
        "admitted within one discovery tick of the ACL allowing B"
    );
    let mut at_b = Vec::new();
    while let Ok(packet) = nodes[1].packet_rx.try_recv() {
        at_b.push(packet.transport_id);
    }
    assert!(
        at_b.contains(&nodes[1].transport_id),
        "A's probe reached B on t1: {at_b:?}"
    );
    assert_eq!(refused_lines(&logs), 1, "no refusal since");
    cleanup_nodes(&mut nodes).await;
}

/// The debug lines in `logs` saying no running transport carries an address.
fn uncarried_lines(logs: &crate::testutil::LogCapture) -> Vec<String> {
    logs.lines_with("No operational transport for address type")
}

/// A linked peer's advert lists a Tor address and this node runs no Tor
/// transport: the address is read again on every discovery tick, and none of
/// those reads writes a line.
#[tokio::test]
async fn a_linked_peers_advert_of_an_address_no_transport_carries_is_read_every_tick_without_a_line()
 {
    use super::paths::enabled;
    use super::rekey_parity::linked_pair;
    use super::spanning_tree::cleanup_nodes;
    use crate::config::PeerConfig;
    use crate::node::Node;
    use crate::nostr::{NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind};
    use std::time::Duration;

    let mut config = enabled();
    config.node.rendezvous.nostr.enabled = true;
    let mut nodes = linked_pair(config, enabled()).await;
    let npub = nodes[1].node.npub();
    let engine = std::sync::Arc::new(NostrRendezvous::new_for_test());
    let endpoint = OverlayEndpointAdvert {
        transport: OverlayTransportKind::Tor,
        addr: "abcdefghijklmnop.onion:443".to_string(),
    };
    let advert =
        NostrRendezvous::cached_advert_for_test(npub.clone(), endpoint, Node::now_ms() / 1000);
    engine.insert_advert_for_test(npub.clone(), advert).await;
    let node = &mut nodes[0].node;
    node.runtime.features.nostr_mut().set_engine(engine);
    let peer = PeerConfig {
        npub,
        via_nostr: true,
        ..PeerConfig::default()
    };
    node.update_peers(vec![peer.clone()])
        .await
        .expect("precondition: B is configured");
    let listed = node
        .runtime
        .features
        .nostr()
        .cached_addresses(
            &peer,
            &[],
            &node.config().node.rendezvous.nostr,
            Node::now_ms(),
        )
        .await;
    assert!(
        listed.len() == 1 && node.pair_of(&listed[0]).is_err(),
        "precondition: the advert gives one address and no transport carries it: {listed:?}"
    );

    let (logs, guard) = crate::testutil::capture_logs_scoped();
    for _ in 0..5 {
        crate::time::advance(Duration::from_secs(1));
        node.poll_transport_discovery().await;
    }
    drop(guard);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(uncarried_lines(&logs), Vec::<String>::new());
}

/// A dial of an address no running transport carries still says so, once.
#[tokio::test]
async fn a_dial_of_an_address_no_transport_carries_logs_the_address_once() {
    use super::paths::enabled;
    use super::spanning_tree::{cleanup_nodes, make_test_node_with_config};
    use crate::config::PeerConfig;

    let mut nodes = vec![make_test_node_with_config(enabled(), 1280).await];
    let stranger = crate::Identity::generate().npub();
    let peer = PeerConfig::new(stranger, "tor", "abcdefghijklmnop.onion:443");
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    nodes[0]
        .node
        .update_peers(vec![peer])
        .await
        .expect("the peer list is taken");
    drop(guard);
    cleanup_nodes(&mut nodes).await;
    let lines = uncarried_lines(&logs);
    assert!(
        lines.len() == 1
            && lines[0].contains(" transport=tor")
            && lines[0].contains(" addr=abcdefghijklmnop.onion:443"),
        "{lines:?}"
    );
}

/// An operator's `connect` of an address no running transport carries, to a
/// peer whose link is live, is answered "peer live, not dialled": the line
/// is the only word on the address.
#[tokio::test]
async fn a_connect_of_an_address_no_transport_carries_to_a_live_peer_logs_the_address_once() {
    use super::paths::enabled;
    use super::rekey_parity::linked_pair;
    use super::spanning_tree::cleanup_nodes;

    let mut nodes = linked_pair(enabled(), enabled()).await;
    let npub = nodes[1].node.npub();
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    let reply = nodes[0]
        .node
        .api_connect(&npub, "abcdefghijklmnop.onion:443", "tor")
        .await
        .expect("the request is taken");
    drop(guard);
    cleanup_nodes(&mut nodes).await;
    assert_eq!(
        reply["refreshed"], false,
        "precondition: not dialled: {reply}"
    );
    let lines = uncarried_lines(&logs);
    assert!(
        lines.len() == 1 && lines[0].contains(" addr=abcdefghijklmnop.onion:443"),
        "{lines:?}"
    );
}

/// The UDP transport the mDNS tests below give node A.
fn udp() -> TransportId {
    TransportId::new(7)
}

/// The address their peer advertises, which nothing answers at.
const ADVERTISED: &str = "127.0.0.1:9";

/// `node`'s advert as the browser reports it, at [`ADVERTISED`].
fn advert_of(node: &super::spanning_tree::TestNode) -> crate::mdns::LanChange {
    crate::mdns::LanChange::Discovered(crate::mdns::LanDiscoveredPeer {
        npub: node.node.npub(),
        scope: None,
        addr: ADVERTISED.parse().unwrap(),
        interfaces: vec![super::bootstrap::LAN_TEST_IF],
        observed_at: std::time::Instant::now(),
    })
}

/// `node`'s advert going, as the browser reports it.
fn gone_of(node: &super::spanning_tree::TestNode) -> crate::mdns::LanChange {
    crate::mdns::LanChange::Gone(crate::mdns::LanGoneAddr {
        npub: node.node.npub(),
        addr: ADVERTISED.parse().unwrap(),
    })
}

/// The sources that list the advertised address for `peer` at A (node 0),
/// if any does.
fn advertised_sources(
    nodes: &[super::spanning_tree::TestNode],
    peer: &NodeAddr,
) -> Option<fips_core::proto::path::Sources> {
    let at = TransportAddr::from_socket_addr(ADVERTISED.parse().unwrap());
    super::paths::sources_at(&nodes[0], peer, udp(), &at).filter(|s| !s.is_empty())
}

/// The state of A's (node 0) path to `peer` at the advertised address.
fn advertised_state(
    nodes: &[super::spanning_tree::TestNode],
    peer: &NodeAddr,
) -> Option<fips_core::proto::path::PathState> {
    let at = TransportAddr::from_socket_addr(ADVERTISED.parse().unwrap());
    super::paths::state_at(&nodes[0], peer, udp(), &at)
}

/// A capable pair, A (0) with a UDP transport besides, where B's mDNS
/// advert gave A a path at an address nothing answers at. Returns the nodes
/// and B's address.
async fn advertised_pair() -> (Vec<super::spanning_tree::TestNode>, NodeAddr) {
    use crate::config::UdpConfig;
    use crate::transport::udp::UdpTransport;
    use crate::transport::{TransportHandle, packet_channel};
    use fips_core::proto::path::PathState;

    let (mut nodes, b, _, _) = super::paths::two_transports(1280).await;
    let config = UdpConfig {
        bind_addr: Some("127.0.0.1:0".to_string()),
        mtu: Some(1280),
        ..Default::default()
    };
    let (packet_tx, _) = packet_channel(64);
    let mut transport = UdpTransport::new(udp(), None, config, packet_tx);
    transport.start_async().await.unwrap();
    let node = &mut nodes[0].node;
    node.runtime
        .transports
        .insert(udp(), TransportHandle::Udp(transport));
    let advert = advert_of(&nodes[1]);
    lan(&mut nodes, vec![advert]).await;
    assert_eq!(
        advertised_state(&nodes, &b),
        Some(PathState::Probing),
        "precondition: the advert gives a path"
    );
    (nodes, b)
}

/// Hand A (node 0) `events` from its mDNS browser.
async fn lan(nodes: &mut [super::spanning_tree::TestNode], events: Vec<crate::mdns::LanChange>) {
    nodes[0]
        .node
        .handle_lan_events(events, &super::bootstrap::loopback_prefix())
        .await;
}

/// Run A's path ticks until its path at the advertised address is gone:
/// Dead unanswered, and discarded past its grace.
async fn forget_advertised(nodes: &mut [super::spanning_tree::TestNode], b: &NodeAddr) {
    use super::spanning_tree::process_available_packets;
    use std::time::Duration;

    for _ in 0..900 {
        if advertised_state(nodes, b).is_none() {
            return;
        }
        crate::time::advance(Duration::from_secs(1));
        nodes[0].node.path_tick().await;
        while process_available_packets(nodes).await > 0 {}
    }
    panic!("precondition: the path at the advertised address is discarded");
}

/// An address whose path was given up on while the peer was away is tried
/// again when the peer's advert comes back: the browser says when the advert
/// goes, so the one that follows is not taken for a repeat (FRC-1203).
/// Mutation: an advert that goes leaves its address listed.
#[tokio::test]
async fn an_mdns_address_whose_path_was_forgotten_is_probed_again_when_its_advert_comes_back() {
    let (mut nodes, b) = advertised_pair().await;
    forget_advertised(&mut nodes, &b).await;
    // The interface the advert was found on is gone too when it goes.
    let gone = gone_of(&nodes[1]);
    let none = fips_core::utils::onlink::OnLinkPrefixes::from_indexed([]);
    nodes[0].node.handle_lan_events(vec![gone], &none).await;
    assert_eq!(
        advertised_sources(&nodes, &b),
        None,
        "no source lists the address while its advert is gone"
    );
    let advert = advert_of(&nodes[1]);
    lan(&mut nodes, vec![advert]).await;
    let back = advertised_state(&nodes, &b);
    super::bootstrap::stop_transports(&mut nodes[0].node).await;
    super::spanning_tree::cleanup_nodes(&mut nodes).await;
    assert_eq!(back, Some(fips_core::proto::path::PathState::Probing));
}

/// An advert that goes and comes back between two ticks, soon after its address
/// was offered, is not offered again at once, and is offered on a later
/// discovery tick though the browser says nothing more. Mutations: take the
/// adverts found before those gone; forget a return that came too soon.
#[tokio::test]
async fn an_mdns_address_back_too_soon_is_offered_on_a_later_discovery_tick() {
    let (mut nodes, b) = advertised_pair().await;
    let events = vec![gone_of(&nodes[1]), advert_of(&nodes[1])];
    lan(&mut nodes, events).await;
    let at_once = advertised_sources(&nodes, &b);
    crate::time::advance(MDNS_REOFFER);
    nodes[0].node.intake_expire().await;
    let later = advertised_sources(&nodes, &b);
    super::bootstrap::stop_transports(&mut nodes[0].node).await;
    super::spanning_tree::cleanup_nodes(&mut nodes).await;
    assert_eq!(at_once, None, "not offered again at once");
    assert!(
        later.is_some_and(|s| s.has(Source::Discovery)),
        "offered once the interval has passed"
    );
}

/// [`HEARD_REOFFER`] in milliseconds.
fn heard_gap() -> u64 {
    HEARD_REOFFER.as_millis() as u64
}

/// [`MDNS_REOFFER`] in milliseconds.
fn mdns_gap() -> u64 {
    MDNS_REOFFER.as_millis() as u64
}

/// The link's path at `pair(n)` of `peer(1)` ended or moved away.
fn left(l: &mut Listings, n: u32) {
    let (transport, addr) = pair(n);
    l.left(&peer(1), transport, &addr);
}

/// mDNS withdraws `at` for `peer(1)`.
fn withdraw(l: &mut Listings, at: &str) -> Vec<Input> {
    l.withdraw(&peer(1), at.parse().unwrap())
}

/// The mDNS feed reports `at` for `peer(1)` on `transport` at `now`.
fn advertised(l: &mut Listings, transport: u32, at: &str, now: u64) -> Vec<Input> {
    let addr = TransportAddr::from_string(at);
    l.report(peer(1), Feed::Mdns, TransportId::new(transport), addr, now)
}

/// The input local discovery gives for `at` on `transport`: a `Candidate`,
/// or an `Unlisted` if `gone`.
fn discovery(transport: u32, at: &str, gone: bool) -> Input {
    let transport = TransportId::new(transport);
    let addr = TransportAddr::from_string(at);
    let source = Source::Discovery;
    if gone {
        Input::Unlisted {
            transport,
            addr,
            source,
        }
    } else {
        Input::Candidate {
            transport,
            addr,
            source,
        }
    }
}

/// Frames from an address the link's path left offer it again once the
/// interval since its last offer has passed, and only once. Mutation: offer
/// at the first frame.
#[test]
fn a_heard_pair_the_path_left_is_offered_again_once_no_sooner_than_the_interval() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Heard, 1, 0);
    left(&mut l, 1);
    let early = heard_gap() - 1;
    assert_eq!(report(&mut l, peer(1), Feed::Heard, 1, 10), []);
    assert_eq!(report(&mut l, peer(1), Feed::Heard, 1, early), []);
    assert_eq!(
        report(&mut l, peer(1), Feed::Heard, 1, heard_gap()),
        [unlisted(1, Source::Heard), candidate(1, Source::Heard)],
        "unlisted first, so the core takes the candidate as fresh"
    );
    assert_eq!(
        report(&mut l, peer(1), Feed::Heard, 1, 10 * heard_gap()),
        []
    );
}

/// A peer whose path keeps leaving an address it keeps sending from gets one
/// offer there per interval, not one per frame.
#[test]
fn a_peer_that_flaps_is_offered_no_more_than_once_an_interval() {
    let mut l = Listings::default();
    let mut offers = 0;
    let span = 60_000;
    for now in (0..span).step_by(10) {
        let out = report(&mut l, peer(1), Feed::Heard, 1, now);
        offers += out
            .iter()
            .filter(|i| matches!(i, Input::Candidate { .. }))
            .count();
        left(&mut l, 1);
    }
    assert_eq!(offers as u64, span / heard_gap());
}

/// A pair no path left stays a repeat however long the peer is heard there:
/// a rule may have refused it, or there was no room, and offering it again
/// would refuse it again. Neither does a path leaving another address, or
/// another peer's, offer it. Mutation: offer every listed pair again.
#[test]
fn a_heard_pair_no_path_left_is_not_offered_again() {
    let mut l = Listings::default();
    report(&mut l, peer(1), Feed::Heard, 1, 0);
    report(&mut l, peer(2), Feed::Heard, 1, 0);
    left(&mut l, 2);
    for now in (0..10 * heard_gap()).step_by(500) {
        assert_eq!(report(&mut l, peer(1), Feed::Heard, 1, now), []);
    }
    left(&mut l, 1);
    assert_eq!(
        report(&mut l, peer(2), Feed::Heard, 1, 10 * heard_gap()),
        []
    );
}

/// An address mDNS withdrew is unlisted, and offered again when it comes
/// back: at once if its last offer is long enough ago.
#[test]
fn a_withdrawn_mdns_address_is_offered_again_when_it_comes_back() {
    let at = "192.0.2.7:2121";
    let mut l = Listings::default();
    assert_eq!(advertised(&mut l, 2, at, 0), [discovery(2, at, false)]);
    assert_eq!(withdraw(&mut l, at), [discovery(2, at, true)]);
    assert_eq!(l.listed(&peer(1), Feed::Mdns), []);
    assert_eq!(withdraw(&mut l, at), [], "gone is said once");
    assert_eq!(
        advertised(&mut l, 2, at, mdns_gap()),
        [discovery(2, at, false)]
    );
    assert_eq!(advertised(&mut l, 2, at, 10 * mdns_gap()), []);
    assert_eq!(withdraw(&mut l, "192.0.2.7:2122"), [], "another port");
    assert_eq!(
        l.withdraw(&peer(2), at.parse().unwrap()),
        [],
        "another peer"
    );
}

/// An advert that goes and comes back every second gets one offer an
/// interval, whatever its sender: each return too soon is held until the
/// interval has passed and offered then.
#[test]
fn an_mdns_advert_that_flaps_is_offered_no_more_than_once_an_interval() {
    let at = "192.0.2.7:2121";
    let mut l = Listings::default();
    let mut offers = Vec::new();
    for now in (0..5 * mdns_gap()).step_by(1000) {
        withdraw(&mut l, at);
        let mut out = advertised(&mut l, 2, at, now);
        out.extend(l.expire(now, |_| true).into_iter().map(|(_, i)| i));
        if out.contains(&discovery(2, at, false)) {
            offers.push(now);
        }
    }
    let expected: Vec<u64> = (0..5).map(|n| n * mdns_gap()).collect();
    assert_eq!(offers, expected);
}

/// A return too soon followed by another withdrawal is offered by neither:
/// the address is gone. Mutation: keep the offer that was due.
#[test]
fn an_mdns_address_gone_again_before_its_offer_was_due_is_not_offered() {
    let at = "192.0.2.7:2121";
    let mut l = Listings::default();
    advertised(&mut l, 2, at, 0);
    withdraw(&mut l, at);
    assert_eq!(advertised(&mut l, 2, at, 1000), []);
    assert_eq!(withdraw(&mut l, at), [], "the core was told already");
    assert_eq!(l.expire(mdns_gap(), |_| true), []);
}

/// A withdrawal unlists the address on every transport it is listed on, in
/// the IPv4-mapped form a dual-stack transport lists it by too, and leaves
/// another scope of an IPv6 address alone. Mutations: compare the text;
/// compare the IP alone.
#[test]
fn a_withdrawn_mdns_address_is_unlisted_on_every_transport_in_either_form() {
    let mut l = Listings::default();
    advertised(&mut l, 2, "192.0.2.7:2121", 0);
    advertised(&mut l, 3, "[::ffff:192.0.2.7]:2121", 0);
    advertised(&mut l, 3, "[fe80::7%3]:2121", 0);
    advertised(&mut l, 3, "[fe80::7%4]:2121", 0);
    assert_eq!(
        withdraw(&mut l, "192.0.2.7:2121"),
        [
            discovery(2, "192.0.2.7:2121", true),
            discovery(3, "[::ffff:192.0.2.7]:2121", true),
        ]
    );
    assert_eq!(
        withdraw(&mut l, "[fe80::7%4]:2121"),
        [discovery(3, "[fe80::7%4]:2121", true)]
    );
    assert_eq!(l.listed(&peer(1), Feed::Mdns).len(), 1);
}

/// An address a beacon lists too is not unlisted when mDNS withdraws it, and
/// a withdrawn one does not count as listed by mDNS when the beacon goes
/// silent. Mutation: count a withdrawn address as listed.
#[test]
fn a_withdrawn_mdns_address_leaves_the_beacons_listing_alone() {
    let mut l = Listings::default();
    let at = "192.0.2.7:2121";
    let (transport, addr) = (TransportId::new(2), TransportAddr::from_string(at));
    l.report(peer(1), Feed::Beacon, transport, addr, 0);
    assert_eq!(advertised(&mut l, 2, at, 0), []);
    assert_eq!(withdraw(&mut l, at), [], "the beacon lists it still");
    assert_eq!(
        l.expire(silence(), |_| true),
        [(peer(1), discovery(2, at, true))]
    );
}

/// A sender that cycles forged addresses keeps no more than the bound
/// listed, and displaces the addresses it withdrew before one still
/// advertised. Mutation: drop the least recently reported whatever its
/// standing.
#[test]
fn withdrawn_mdns_addresses_are_bounded_and_go_before_one_still_advertised() {
    let honest = "192.0.2.7:2121";
    let mut l = Listings::default();
    advertised(&mut l, 2, honest, 0);
    for n in 0..1000u64 {
        let forged = format!("192.0.2.8:{}", 1000 + n);
        assert_eq!(
            advertised(&mut l, 2, &forged, 1 + n),
            [discovery(2, &forged, false)],
            "dropping a withdrawn address says nothing of it"
        );
        withdraw(&mut l, &forged);
    }
    let kept = [(TransportId::new(2), TransportAddr::from_string(honest))];
    assert_eq!(l.listed(&peer(1), Feed::Mdns), kept);
    assert!(l.held(&peer(1), Feed::Mdns) <= LISTED_MAX);
    l.expire(1001 + mdns_gap(), |_| true);
    assert_eq!(l.held(&peer(1), Feed::Mdns), 1, "the withdrawn ones go");
}
