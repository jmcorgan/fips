//! A dial never waits on a relay for its peer's advert.
//!
//! Every dial runs on the node's event loop, where a wait holds up all
//! traffic. A `via_nostr` peer's dial therefore reads only the cached advert
//! and fetches a new one in the background, which is dialed as it arrives.

use super::udp_dns::{capped, empty, hooked_node_with, is_msg1, peer, recv, resolver, stop_all};
use super::*;
use crate::config::{Config, PeerAddress, PeerConfig};
use crate::nostr::{NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind};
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
    let nowhere = "127.0.0.1:9".parse().unwrap();
    let (mut node, _) = hooked_node_with(config, resolver(None, Ok(nowhere))).await;
    let engine = Arc::new(NostrRendezvous::new_for_test());
    engine
        .set_advert_relays_for_test(vec![silent_relay()])
        .await;
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());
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
    let mut config = Config::new();
    config.node.rendezvous.nostr.enabled = true;
    config.peers = vec![PeerConfig {
        npub: npub.clone(),
        addresses: vec![PeerAddress::new("udp", old_addr.to_string())],
        via_nostr: true,
        ..Default::default()
    }];
    let (mut node, _) = hooked_node_with(config, resolver(None, Ok(old_addr))).await;
    let engine = Arc::new(NostrRendezvous::new_for_test());
    engine
        .set_advert_relays_for_test(vec![silent_relay()])
        .await;
    node.supervisor.nostr_rendezvous.set_engine(engine.clone());

    node.initiate_peer_connections().await;
    assert!(is_msg1(&recv(&old).await.0));

    cache(&engine, &npub, &new_addr.to_string()).await;
    engine.note_refreshed(npub);
    capped(node.poll_nostr_rendezvous()).await;

    assert!(is_msg1(&recv(&new).await.0));
    assert!(empty(&old), "the path already being dialed is left alone");
    stop_all(&mut node).await;
}
