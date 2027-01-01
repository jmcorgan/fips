//! A dial never waits on a relay for its peer's advert.
//!
//! Every dial runs on the node's event loop, where a wait holds up all
//! traffic. A `via_nostr` peer's dial therefore reads only the cached advert
//! and fetches a new one in the background, which is dialed as it arrives.

use super::udp_dns::{capped, empty, hooked_node_with, is_msg1, peer, recv, resolver, stop_all};
use super::*;
use crate::config::{Config, PeerAddress, PeerConfig};
use crate::nostr::{NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind};
use crate::testutil::capture_logs_scoped;
use std::sync::Arc;
use std::time::Instant;

/// How many peers without an address each test looks up.
const PEERS: usize = 4;

/// Far from both a dial that waits (2 s a peer) and one that does not.
const NO_WAIT: Duration = Duration::from_secs(1);

/// A relay that accepts connections and never speaks, so each fetch from it
/// runs its full 2 s.
fn silent_relay() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            held.push(stream);
        }
    });
    url
}

/// A running node configured to look up each of `npubs`, with an engine
/// whose only relay is silent.
async fn looking_up(npubs: &[String]) -> (Node, Arc<NostrRendezvous>) {
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = true;
    config.peers = npubs
        .iter()
        .map(|npub| PeerConfig {
            npub: npub.clone(),
            via_nostr: true,
            ..Default::default()
        })
        .collect();
    running(config).await
}

/// A configuration of one `via_nostr` peer, at `addresses`.
fn one_peer(npub: String, addresses: Vec<PeerAddress>) -> Config {
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = true;
    config.peers = vec![PeerConfig {
        npub,
        addresses,
        via_nostr: true,
        ..Default::default()
    }];
    config
}

/// A running node built from `config`, with an engine whose only relay is
/// silent.
async fn running(config: Config) -> (Node, Arc<NostrRendezvous>) {
    let nowhere = "127.0.0.1:9".parse().unwrap();
    let (mut node, _) = hooked_node_with(config, resolver(None, Ok(nowhere))).await;
    let engine = Arc::new(NostrRendezvous::new_for_test());
    engine
        .set_advert_relays_for_test(vec![silent_relay()])
        .await;
    node.runtime.features.nostr_mut().set_engine(engine.clone());
    (node, engine)
}

/// When `npub`'s retry is due.
fn due(node: &Node, npub: &str) -> Option<crate::node::peering::retry::PeeringInstant> {
    let addr = *PeerIdentity::from_npub(npub).unwrap().node_addr();
    let retry = node.peering.reconciler.retry_pending.get(&addr);
    retry.expect("a retry is scheduled").retry_after
}

/// Give `engine`'s cache an advert of `npub` at `addr`.
async fn cache(engine: &NostrRendezvous, npub: &str, addr: &str) {
    let endpoint = OverlayEndpointAdvert {
        transport: OverlayTransportKind::Udp,
        addr: addr.to_string(),
    };
    let created_at = Node::now_ms() / 1000;
    let advert = NostrRendezvous::cached_advert_for_test(npub.to_string(), endpoint, created_at);
    engine
        .insert_advert_for_test(npub.to_string(), advert)
        .await;
}

#[tokio::test]
async fn neither_the_first_dial_nor_a_retry_waits_on_a_relay() {
    let npubs: Vec<String> = (0..PEERS).map(|_| Identity::generate().npub()).collect();
    let (mut node, _engine) = looking_up(&npubs).await;

    let started = Instant::now();
    node.initiate_peer_connections().await;
    assert!(
        started.elapsed() < NO_WAIT,
        "start: {:?}",
        started.elapsed()
    );

    let later = crate::time::deadline(Node::peering_now(), Duration::from_secs(600));
    let started = Instant::now();
    node.process_pending_retries(later).await;
    assert!(
        started.elapsed() < NO_WAIT,
        "retry: {:?}",
        started.elapsed()
    );
    for npub in &npubs {
        assert!(due(&node, npub) > Some(later), "the retry was attempted");
    }
    stop_all(&mut node).await;
}

#[tokio::test]
async fn an_advert_that_arrives_is_dialed_without_waiting_out_the_backoff() {
    // The configuration may spell an npub in upper case.
    for upper in [false, true] {
        let (sock, peer_addr, peer_id) = peer();
        let npub = peer_id.npub();
        let spelled = if upper {
            npub.to_uppercase()
        } else {
            npub.clone()
        };
        let (mut node, engine) = looking_up(std::slice::from_ref(&spelled)).await;
        node.initiate_peer_connections().await;
        assert!(due(&node, &npub) > Some(Node::peering_now()));

        cache(&engine, &npub, &peer_addr.to_string()).await;
        engine.note_refreshed(spelled);
        capped(node.poll_nostr_rendezvous()).await;
        capped(node.process_pending_retries(Node::peering_now())).await;

        let (bytes, _) = recv(&sock).await;
        assert!(is_msg1(&bytes), "the advertised address should be dialed");
        stop_all(&mut node).await;
    }
}

/// A peer whose configured address is dead is dialed at its advertised one
/// while the first dial is still in flight, not after its handshake timeout.
#[tokio::test]
async fn an_advert_that_arrives_joins_a_dial_in_flight() {
    let (old, old_addr, peer_id) = peer();
    let (new, new_addr, _) = peer();
    let npub = peer_id.npub();
    let old_path = PeerAddress::new("udp", old_addr.to_string());
    let config = one_peer(npub.clone(), vec![old_path]);
    let (mut node, engine) = running(config).await;

    node.initiate_peer_connections().await;
    assert!(is_msg1(&recv(&old).await.0));

    cache(&engine, &npub, &new_addr.to_string()).await;
    engine.note_refreshed(npub);
    capped(node.poll_nostr_rendezvous()).await;

    assert!(is_msg1(&recv(&new).await.0));
    assert!(empty(&old), "the path already being dialed is left alone");
    stop_all(&mut node).await;
}

/// With `node.retry.max_retries` at 0 no retry follows a dial that found no
/// address, so the advert that arrives is dialed itself, or the peer would
/// never be: at start, and when it is added to a running node.
#[tokio::test]
async fn an_advert_that_arrives_is_dialed_when_retries_are_off() {
    for added in [false, true] {
        let (sock, peer_addr, peer_id) = peer();
        let npub = peer_id.npub();
        let mut config = one_peer(npub.clone(), Vec::new());
        config.node.retry.max_retries = 0;
        let peers = config.peers.clone();
        if added {
            config.peers.clear();
        }
        let (mut node, engine) = running(config).await;
        if added {
            node.update_peers(peers).await.unwrap();
        } else {
            node.initiate_peer_connections().await;
        }
        assert_eq!(node.connection_count(), 0, "no address to dial yet");

        cache(&engine, &npub, &peer_addr.to_string()).await;
        engine.note_refreshed(npub);
        capped(node.poll_nostr_rendezvous()).await;

        assert_eq!(node.connection_count(), 1, "added while running: {added}");
        assert!(is_msg1(&recv(&sock).await.0));
        stop_all(&mut node).await;
    }
}

/// A peer that links to this node while its advert is fetched, and that the
/// operator then disconnects, is not dialed again by the advert.
#[tokio::test]
async fn an_advert_that_arrives_after_an_operator_disconnect_is_not_dialed_when_retries_are_off() {
    let (sock, peer_addr, peer_id) = peer();
    let npub = peer_id.npub();
    let mut config = one_peer(npub.clone(), Vec::new());
    config.node.retry.max_retries = 0;
    let (mut node, engine) = running(config).await;
    node.initiate_peer_connections().await;

    let link = LinkId::new(7);
    let index = fips_core::proto::rekey::allocate(&mut node.index_allocator).unwrap();
    let now = Node::now_ms();
    let identity = seed_completed_connection_from(&mut node, link, &peer_id, now, |seed| {
        seed.with_our_index(index)
            .with_their_index(SessionIndex::new(42))
            .with_transport_id(TransportId::new(1))
            .with_source_addr(TransportAddr::from_string("127.0.0.1:9"))
    });
    node.install_handshake(link, identity, now).unwrap();
    node.api_disconnect(&npub).await.unwrap();

    cache(&engine, &npub, &peer_addr.to_string()).await;
    engine.note_refreshed(npub);
    capped(node.poll_nostr_rendezvous()).await;

    assert_eq!(node.connection_count(), 0);
    assert!(empty(&sock));
    stop_all(&mut node).await;
}

/// A node that is shutting down has said so to its peers and starts no new
/// handshake, neither with a peer whose link is quiet nor beside a dial in
/// flight.
#[tokio::test]
async fn an_advert_that_arrives_while_the_node_drains_is_not_dialed() {
    for quiet in [true, false] {
        let (old, old_addr, peer_id) = peer();
        let (new, new_addr, _) = peer();
        let npub = peer_id.npub();
        let old_path = PeerAddress::new("udp", old_addr.to_string());
        let addresses = if quiet { Vec::new() } else { vec![old_path] };
        let (mut node, engine) = running(one_peer(npub.clone(), addresses)).await;
        if quiet {
            hold(&mut node, &npub, true);
        } else {
            node.initiate_peer_connections().await;
            assert!(is_msg1(&recv(&old).await.0));
        }
        let dials = node.connection_count();

        node.enter_drain().await;
        cache(&engine, &npub, &new_addr.to_string()).await;
        engine.note_refreshed(npub);
        capped(node.poll_nostr_rendezvous()).await;

        assert_eq!(node.connection_count(), dials, "held and quiet: {quiet}");
        assert!(empty(&new));
        stop_all(&mut node).await;
    }
}

/// Have `node` hold the peer `npub` on link 7, silent past the heartbeat
/// interval when `quiet`.
fn hold(node: &mut Node, npub: &str, quiet: bool) {
    let identity = PeerIdentity::from_npub(npub).unwrap();
    let heartbeat = node.config().node.heartbeat_interval_secs;
    let silence = if quiet { (heartbeat + 1) * 1000 } else { 0 };
    let mut held = ActivePeer::new(identity, LinkId::new(7), Node::now_ms() - silence);
    held.set_current_addr(
        TransportId::new(1),
        TransportAddr::from_string("127.0.0.1:9"),
    );
    node.peers.raw().insert(*identity.node_addr(), held);
}

/// What a dial logs when the peer has no address yet and its advert is being
/// fetched.
const FETCHING: &str = "Peer has no address yet, fetching its advert";

/// The failures of a start and of a retry, each logged at WARN.
const START_FAILED: &str = "Failed to initiate peer connection";
const RETRY_FAILED: &str = "Retry connection initiation failed";

/// A moment by which every retry scheduled by now is due.
fn all_due() -> crate::node::peering::retry::PeeringInstant {
    crate::time::deadline(Node::peering_now(), Duration::from_secs(600))
}

/// The advert cache is empty at every start, so the first dial of a peer known
/// only by its advert is no failure to report. One still without an address
/// at the retry is, or an operator would never see it.
#[tokio::test]
async fn a_peer_whose_advert_is_not_cached_is_warned_about_at_the_retry_and_not_at_start() {
    let (logs, _guard) = capture_logs_scoped();
    let (mut node, _engine) = looking_up(&[Identity::generate().npub()]).await;

    node.initiate_peer_connections().await;
    assert_eq!(logs.lines_with(START_FAILED), [""; 0]);
    let fetching = logs.lines_with(FETCHING);
    assert_eq!(fetching.len(), 1, "{fetching:?}");
    assert!(fetching[0].starts_with("DEBUG"), "{fetching:?}");

    node.process_pending_retries(all_due()).await;
    let failed = logs.lines_with(RETRY_FAILED);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert!(failed[0].starts_with("WARN"), "{failed:?}");
    assert_eq!(
        logs.lines_with(FETCHING).len(),
        1,
        "said at the start alone"
    );
    stop_all(&mut node).await;
}

/// A fetch under way does not excuse an address that cannot be dialed.
#[tokio::test]
async fn a_via_nostr_peer_whose_configured_address_has_no_transport_is_warned_about_at_start() {
    let (logs, _guard) = capture_logs_scoped();
    let no_transport = PeerAddress::new("tcp", "127.0.0.1:9");
    let config = one_peer(Identity::generate().npub(), vec![no_transport]);
    let (mut node, _engine) = running(config).await;

    node.initiate_peer_connections().await;
    assert_eq!(logs.lines_with(START_FAILED).len(), 1);
    assert_eq!(logs.lines_with(FETCHING), [""; 0]);
    stop_all(&mut node).await;
}

/// Nor does it at the first retry after the peer's link is lost.
#[tokio::test]
async fn a_lost_via_nostr_peer_whose_configured_address_has_no_transport_is_warned_about_at_its_first_retry()
 {
    let (logs, _guard) = capture_logs_scoped();
    let id = Identity::generate();
    let no_transport = PeerAddress::new("tcp", "127.0.0.1:9");
    let (mut node, _engine) = running(one_peer(id.npub(), vec![no_transport])).await;
    node.note_link_dead(*id.node_addr(), Node::peering_now());

    node.process_pending_retries(all_due()).await;
    let failed = logs.lines_with(RETRY_FAILED);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert!(failed[0].starts_with("WARN"), "{failed:?}");
    assert_eq!(logs.lines_with(FETCHING), [""; 0]);
    stop_all(&mut node).await;
}

/// With no retry to follow, the first failure is also the last one said.
#[tokio::test]
async fn a_peer_without_an_address_is_warned_about_at_start_when_retries_are_off() {
    let (logs, _guard) = capture_logs_scoped();
    let mut config = one_peer(Identity::generate().npub(), Vec::new());
    config.node.retry.max_retries = 0;
    let (mut node, _engine) = running(config).await;

    node.initiate_peer_connections().await;
    assert_eq!(logs.lines_with(START_FAILED).len(), 1);
    assert_eq!(logs.lines_with(FETCHING), [""; 0]);
    stop_all(&mut node).await;
}

/// A peer that linked to this node was never looked up, so the first retry
/// after its link is lost is where its first fetch starts.
#[tokio::test]
async fn a_lost_peer_without_an_address_is_warned_about_from_its_second_retry() {
    let (logs, _guard) = capture_logs_scoped();
    let npub = Identity::generate().npub();
    let (mut node, _engine) = looking_up(std::slice::from_ref(&npub)).await;
    let addr = *PeerIdentity::from_npub(&npub).unwrap().node_addr();
    node.note_link_dead(addr, Node::peering_now());

    node.process_pending_retries(all_due()).await;
    assert_eq!(logs.lines_with(RETRY_FAILED), [""; 0]);
    assert_eq!(logs.lines_with(FETCHING).len(), 1);

    let later = crate::time::deadline(all_due(), Duration::from_secs(600));
    node.process_pending_retries(later).await;
    assert_eq!(logs.lines_with(RETRY_FAILED).len(), 1);
    assert_eq!(logs.lines_with(FETCHING).len(), 1);
    stop_all(&mut node).await;
}

/// A held peer that has moved is found by its new advert: a peer update
/// starts the fetch when the link is quiet, and the address it brings is
/// dialed beside that link. A live link is left alone.
#[tokio::test]
async fn an_advert_that_arrives_for_a_held_peer_is_dialed_only_when_its_link_is_quiet() {
    for quiet in [true, false] {
        let (sock, peer_addr, peer_id) = peer();
        let npub = peer_id.npub();
        let (mut node, engine) = looking_up(std::slice::from_ref(&npub)).await;
        let addr = *peer_id.node_addr();
        hold(&mut node, &npub, quiet);

        let same = node.config().peers().to_vec();
        node.update_peers(same).await.unwrap();
        assert_eq!(node.connection_count(), 0, "no address to dial yet");

        cache(&engine, &npub, &peer_addr.to_string()).await;
        engine.note_refreshed(npub);
        capped(node.poll_nostr_rendezvous()).await;

        assert_eq!(node.connection_count(), usize::from(quiet));
        if quiet {
            assert!(is_msg1(&recv(&sock).await.0));
        }
        let peer = node.get_peer(&addr).expect("the peer is still held");
        assert_eq!(peer.link_id(), LinkId::new(7), "on the link it had");
        stop_all(&mut node).await;
    }
}
