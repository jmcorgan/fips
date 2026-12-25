//! A stale-advert refetch takes a peer's advert to be gone only on a
//! relay's word: a relay must finish its answer (EOSE) and hold none. No
//! answer, a refusal and an unreachable relay leave the cached advert, with
//! its address, for the next dial. Each test runs the refetch through the
//! pump and the relay client, against relays on loopback.

use std::time::Duration;

use super::scripted_relay::{ScriptedRelay, closed};
use super::{NostrRendezvous, OverlayEndpointAdvert, OverlayTransportKind, now_ms};
use crate::nostr::NostrRefetchOutcome;

/// Refetch a peer whose valid advert is cached, from the advert relays
/// `urls`: the outcome, and whether the advert is still cached.
async fn refetch(urls: Vec<String>) -> (NostrRefetchOutcome, bool) {
    let runtime = NostrRendezvous::new_for_test();
    runtime.set_advert_relays_for_test(urls).await;
    let peer = crate::Identity::generate().npub();
    let advert = NostrRendezvous::cached_advert_for_test(
        peer.clone(),
        OverlayEndpointAdvert {
            transport: OverlayTransportKind::Tcp,
            addr: "8.8.8.8:443".to_string(),
        },
        now_ms() / 1_000,
    );
    runtime.insert_advert_for_test(peer.clone(), advert).await;
    let outcome = runtime.refetch_advert_for_stale_check(&peer).await;
    let kept = runtime.cached_created_at_for_test(&peer).await.is_some();
    runtime.shutdown().await.unwrap();
    (outcome, kept)
}

/// A relay that takes a subscription request and never answers it.
async fn silent() -> ScriptedRelay {
    ScriptedRelay::start(|_| Vec::new()).await
}

/// A relay that ends every subscription request with CLOSED for `reason`.
async fn refusing(reason: &'static str) -> ScriptedRelay {
    ScriptedRelay::start(move |message| match message[0].as_str() {
        Some("REQ") => vec![closed(message[1].as_str().unwrap(), reason)],
        _ => Vec::new(),
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refetch_no_relay_answers_keeps_the_cached_advert() {
    let relay = silent().await;
    let found = refetch(vec![relay.url.clone()]).await;
    assert_eq!(relay.requests().len(), 1, "setup: the relay was asked");
    assert_eq!(found, (NostrRefetchOutcome::Skipped, true));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refetch_every_relay_refuses_keeps_the_cached_advert() {
    let relay = refusing("error: could not read the database").await;
    let found = refetch(vec![relay.url.clone()]).await;
    assert_eq!(relay.requests().len(), 1, "setup: the relay was asked");
    assert_eq!(found, (NostrRefetchOutcome::Skipped, true));
}

/// The relay client reports a CLOSED with no machine-readable reason as an
/// ordinary end of the request.
#[tokio::test(flavor = "multi_thread")]
async fn a_refetch_every_relay_closes_without_a_known_reason_keeps_the_cached_advert() {
    let relay = refusing("going away").await;
    let found = refetch(vec![relay.url.clone()]).await;
    assert_eq!(relay.requests().len(), 1, "setup: the relay was asked");
    assert_eq!(found, (NostrRefetchOutcome::Skipped, true));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refetch_with_every_relay_unreachable_keeps_the_cached_advert() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    assert_eq!(
        refetch(vec![url]).await,
        (NostrRefetchOutcome::Skipped, true)
    );
}

/// One relay's finished, empty answer is enough: a relay that is silent and
/// one that refuses beside it do not keep a withdrawn advert.
#[tokio::test(flavor = "multi_thread")]
async fn a_refetch_one_relay_answers_empty_evicts_whatever_the_others_do() {
    let relays = [
        silent().await,
        ScriptedRelay::plain().await,
        refusing("error: overloaded").await,
    ];
    let urls = relays.iter().map(|relay| relay.url.clone()).collect();
    let found = refetch(urls).await;
    for relay in &relays {
        assert!(
            relay.requested(1, Duration::ZERO).await,
            "setup: every relay was asked"
        );
    }
    assert_eq!(found, (NostrRefetchOutcome::Evicted, false));
}
