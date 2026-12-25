use super::*;
use crate::nostr::machine::adverts::tests::{advert, ep};

fn machine() -> Publisher {
    // advertise=true
    Publisher::new(true)
}

/// The `created_at` of an advert `m` signs at `now`.
fn sign(m: &mut Publisher, now: u64) -> u64 {
    let created = m.next_created(now);
    m.signed(created);
    created
}

#[test]
fn an_advert_is_dated_by_the_clock_and_after_the_last_one() {
    let mut m = machine();
    assert_eq!(sign(&mut m, 1_000), 1_000, "the first");
    assert_eq!(sign(&mut m, 1_000), 1_001, "in the same second");
    assert_eq!(sign(&mut m, 1_001), 1_002, "while still ahead");
    assert_eq!(sign(&mut m, 1_060), 1_060, "once the clock is past it");
}

#[test]
fn a_burst_of_adverts_is_dated_at_most_five_seconds_ahead_and_never_earlier_than_the_last() {
    let mut m = machine();
    let burst: Vec<u64> = (0..8).map(|_| sign(&mut m, 1_000)).collect();
    assert_eq!(
        burst,
        [1_000, 1_001, 1_002, 1_003, 1_004, 1_005, 1_005, 1_005]
    );
    assert_eq!(sign(&mut m, 1_001), 1_006, "later again a second on");
}

#[test]
fn a_clock_stepped_back_a_few_seconds_still_dates_the_next_advert_later() {
    let mut m = machine();
    sign(&mut m, 1_000);
    assert_eq!(sign(&mut m, 997), 1_001);
    assert_eq!(sign(&mut m, 1_010), 1_010);
}

#[test]
fn a_clock_stepped_back_further_dates_the_next_advert_by_the_clock() {
    let mut m = machine();
    sign(&mut m, 1_000);
    assert_eq!(sign(&mut m, 994), 994, "not six seconds ahead of the clock");
    assert_eq!(sign(&mut m, 994), 995);
}

#[test]
fn set_local_advert_detects_change() {
    let mut m = machine();
    let a = advert(vec![ep("1.2.3.4:9000")]);
    assert!(m.set_local_advert(Some(a.clone())), "first set is a change");
    assert!(
        !m.set_local_advert(Some(a.clone())),
        "identical set is no change"
    );
    assert!(m.set_local_advert(None), "clearing is a change");
}

#[test]
fn plan_publish_strips_relays_for_non_nat_advert() {
    let mut m = machine();
    let mut a = advert(vec![ep("1.2.3.4:9000")]);
    a.signal_relays = Some(vec!["wss://relay".to_string()]);
    a.stun_servers = Some(vec!["stun:host:3478".to_string()]);
    m.set_local_advert(Some(a));
    match m.plan_publish().expect("plan ok") {
        PublishPlan::Publish(out) => {
            assert!(
                out.signal_relays.is_none(),
                "non-nat advert strips signalRelays"
            );
            assert!(
                out.stun_servers.is_none(),
                "non-nat advert strips stunServers"
            );
            assert_eq!(out.identifier, ADVERT_IDENTIFIER);
            assert_eq!(out.version, ADVERT_VERSION);
        }
        other => panic!("expected Publish, got {other:?}"),
    }
}

#[test]
fn plan_publish_keeps_relays_for_nat_advert() {
    let mut m = machine();
    let mut a = advert(vec![ep("nat")]);
    a.signal_relays = Some(vec!["wss://relay".to_string()]);
    a.stun_servers = Some(vec!["stun:host:3478".to_string()]);
    m.set_local_advert(Some(a));
    match m.plan_publish().expect("plan ok") {
        PublishPlan::Publish(out) => {
            assert!(out.has_udp_nat_endpoint());
            assert_eq!(out.signal_relays.as_deref().map(<[_]>::len), Some(1));
            assert_eq!(out.stun_servers.as_deref().map(<[_]>::len), Some(1));
        }
        other => panic!("expected Publish, got {other:?}"),
    }
}

#[test]
fn plan_publish_nat_without_relays_errors() {
    let mut m = machine();
    m.set_local_advert(Some(advert(vec![ep("nat")])));
    assert!(matches!(m.plan_publish(), Err(Error::InvalidAdvert(_))));
}

#[test]
fn plan_publish_nothing_when_no_local_advert() {
    let m = machine();
    assert!(matches!(m.plan_publish(), Ok(PublishPlan::Nothing)));
}

#[test]
fn plan_publish_nothing_when_advertising_disabled_even_with_a_local_advert() {
    let mut m = Publisher::new(false);
    m.set_local_advert(Some(advert(vec![ep("1.2.3.4:9000")])));
    assert!(matches!(m.plan_publish(), Ok(PublishPlan::Nothing)));
}
