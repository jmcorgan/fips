//! A subscription a relay closed: opened again on that relay alone, after
//! that relay's own wait, and logged.

use nostr::types::RelayUrl;

use super::*;

/// The relays of `params`.
const ADVERTS_1: &str = "wss://adverts-1.example";
const ADVERTS_2: &str = "wss://adverts-2.example";
const DM_1: &str = "wss://dm-1.example";

fn url(relay: &str) -> RelayUrl {
    RelayUrl::parse(relay).unwrap()
}

/// A machine whose start-up is done, and its signal and advert
/// subscriptions.
fn subscribed() -> (Harness, SubId, SubId) {
    with_params(params(10))
}

fn with_params(params: Params) -> (Harness, SubId, SubId) {
    let mut h = Harness::new(params);
    let (req, subs) = subscribe_of(&h.input(Input::Start)[0]).expect("a subscribe");
    let inbox = publishes(&h.input(Input::SubscribeDone {
        req,
        outcome: Outcome::Ok { reached: 2 },
    }));
    h.input(Input::PublishDone {
        req: inbox[0].0,
        outcome: Outcome::Ok { reached: 2 },
    });
    (h, subs[0], subs[1])
}

/// `relay` closes `sub`, giving `reason`; the actions that follow.
fn close(h: &mut Harness, relay: &str, sub: SubId, reason: &str) -> Vec<Action> {
    h.input(Input::SubscriptionClosed {
        relay: url(relay),
        sub,
        reason: reason.to_string(),
    })
}

/// The reopenings among `actions`: request, relay and subscriptions.
fn reopens(actions: &[Action]) -> Vec<(ReqId, RelayUrl, Vec<SubId>)> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::Reopen {
                req, relay, subs, ..
            } => Some((
                *req,
                relay.clone(),
                subs.iter().map(|(sub, _)| *sub).collect(),
            )),
            _ => None,
        })
        .collect()
}

/// The seconds until the next reopening, up to two minutes, and it.
fn next_reopen(h: &mut Harness) -> (u64, (ReqId, RelayUrl, Vec<SubId>)) {
    let from = h.ms;
    while h.ms - from <= 120_000 {
        if let Some(reopen) = reopens(&h.advance(1_000)).pop() {
            return ((h.ms - from) / 1_000, reopen);
        }
    }
    panic!("no reopening within two minutes");
}

/// `req` was sent to its relay.
fn sent(h: &mut Harness, req: ReqId) {
    let actions = h.input(Input::ReopenDone {
        req,
        outcome: Outcome::Ok { reached: 1 },
    });
    assert!(actions.is_empty(), "{actions:?}");
}

fn closed_lines(actions: &[Action]) -> Vec<Log> {
    logs(actions)
        .into_iter()
        .filter(|line| matches!(line, Log::SubscriptionClosed { .. }))
        .collect()
}

#[test]
fn a_closed_subscription_is_logged_and_opened_again_on_that_relay_without_republishing() {
    let (mut h, signals, adverts) = subscribed();
    let actions = close(&mut h, ADVERTS_2, adverts, "error: shutting down");
    assert_eq!(
        logs(&actions),
        vec![Log::SubscriptionClosed {
            relay: url(ADVERTS_2).to_string(),
            subscription: "adverts",
            reason: "error: shutting down".to_string(),
            wait_secs: 2,
        }]
    );
    assert_eq!(actions.len(), 1, "nothing is asked for at once");
    assert!(h.advance(1_999).is_empty());
    let actions = h.advance(1);
    let Action::Reopen {
        relay,
        subs,
        timeout,
        ..
    } = &actions[0]
    else {
        panic!("not a reopening: {actions:?}");
    };
    assert_eq!(actions.len(), 1, "and nothing is published: {actions:?}");
    assert_eq!(*relay, url(ADVERTS_2));
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].0, adverts);
    assert_eq!(
        subs[0].1,
        Filter::new()
            .kind(Kind::Custom(ADVERT_KIND))
            .identifier(ADVERT_IDENTIFIER)
    );
    assert_eq!(*timeout, Duration::from_secs(5));

    let line = &closed_lines(&close(&mut h, DM_1, signals, ""))[0];
    assert!(
        matches!(
            line,
            Log::SubscriptionClosed {
                subscription: "signals",
                ..
            }
        ),
        "{line:?}"
    );
}

#[test]
fn a_relay_that_keeps_closing_is_asked_after_two_seconds_doubling_to_sixty() {
    let (mut h, _, adverts) = subscribed();
    let mut waits = Vec::new();
    for _ in 0..7 {
        close(&mut h, ADVERTS_1, adverts, "blocked: go away");
        let (wait, (req, _, _)) = next_reopen(&mut h);
        waits.push(wait);
        sent(&mut h, req);
    }
    assert_eq!(waits, vec![2, 4, 8, 16, 32, 60, 60]);

    close(&mut h, ADVERTS_2, adverts, "blocked: go away");
    assert_eq!(next_reopen(&mut h).0, 2, "another relay has its own wait");
}

#[test]
fn a_subscription_that_stood_a_minute_starts_its_relays_wait_over() {
    let (mut h, _, adverts) = subscribed();
    let mut closed_after = |stood_ms: u64| {
        h.advance(stood_ms);
        close(&mut h, ADVERTS_1, adverts, "error: idle");
        let (wait, (req, _, _)) = next_reopen(&mut h);
        sent(&mut h, req);
        wait
    };
    assert_eq!(closed_after(0), 2);
    assert_eq!(closed_after(59_000), 4);
    assert_eq!(closed_after(60_000), 2);
}

#[test]
fn subscriptions_a_relay_closes_together_are_opened_together_after_one_wait() {
    let mut p = params(10);
    p.dm_relays = vec![ADVERTS_1.to_string()];
    let (mut h, signals, adverts) = with_params(p);
    close(&mut h, ADVERTS_1, signals, "rate-limited: slow down");
    h.advance(1_000);
    close(&mut h, ADVERTS_1, adverts, "rate-limited: slow down");
    let (wait, (_, _, subs)) = next_reopen(&mut h);
    assert_eq!(wait, 1);
    assert_eq!(subs, vec![signals, adverts]);
}

#[test]
fn a_reopening_that_fails_is_tried_again_after_the_next_wait() {
    let (mut h, _, adverts) = subscribed();
    close(&mut h, ADVERTS_1, adverts, "");
    let (_, (req, _, _)) = next_reopen(&mut h);
    let actions = h.input(Input::ReopenDone {
        req,
        outcome: Outcome::Err("relay not connected".to_string()),
    });
    assert_eq!(
        logs(&actions),
        vec![Log::ReopenFailed {
            relay: url(ADVERTS_1).to_string(),
            error: "nostr error: relay not connected".to_string(),
            wait_secs: 4,
        }]
    );
    let (wait, (_, relay, subs)) = next_reopen(&mut h);
    assert_eq!((wait, relay, subs), (4, url(ADVERTS_1), vec![adverts]));
}

#[test]
fn a_close_that_overtakes_the_reopenings_result_waits_for_it() {
    let (mut h, _, adverts) = subscribed();
    close(&mut h, ADVERTS_1, adverts, "");
    let (_, (req, _, _)) = next_reopen(&mut h);
    close(&mut h, ADVERTS_1, adverts, "");
    assert!(
        reopens(&h.advance(10_000)).is_empty(),
        "two reopenings ran on one relay at once"
    );
    sent(&mut h, req);
    assert_eq!(next_reopen(&mut h).1.2, vec![adverts]);
}

#[test]
fn a_subscription_held_again_after_authentication_is_neither_logged_nor_reopened() {
    let (mut h, _, adverts) = subscribed();
    let held = |h: &mut Harness| {
        h.input(Input::SubscriptionHeld {
            relay: url(ADVERTS_1),
            sub: adverts,
        })
    };
    let closed = close(&mut h, ADVERTS_1, adverts, "auth-required: who are you");
    assert!(closed.is_empty(), "{closed:?}");
    assert!(held(&mut h).is_empty());
    let after = h.advance(10_000);
    assert!(
        reopens(&after).is_empty() && closed_lines(&after).is_empty(),
        "{after:?}"
    );

    h.advance(60_000);
    close(&mut h, ADVERTS_1, adverts, "auth-required: who are you");
    let after = h.advance(2_000);
    assert_eq!(
        closed_lines(&after),
        vec![Log::SubscriptionClosed {
            relay: url(ADVERTS_1).to_string(),
            subscription: "adverts",
            reason: "auth-required: who are you".to_string(),
            wait_secs: 0,
        }],
        "a relay that did not take the subscription back is logged"
    );
    assert_eq!(reopens(&after).len(), 1);
}

#[test]
fn a_relay_that_closes_over_and_over_is_logged_once_a_wait() {
    let (mut h, _, adverts) = subscribed();
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines.extend(closed_lines(&close(
            &mut h,
            ADVERTS_1,
            adverts,
            "error: again",
        )));
        h.input(Input::SubscriptionHeld {
            relay: url(ADVERTS_1),
            sub: adverts,
        });
    }
    assert_eq!(lines.len(), 1);
}

#[test]
fn a_relay_we_did_not_open_the_subscription_on_cannot_close_it() {
    let (mut h, signals, _) = subscribed();
    let actions = close(&mut h, ADVERTS_1, signals, "error: not yours");
    assert!(actions.is_empty(), "{actions:?}");
    assert!(reopens(&h.advance(10_000)).is_empty());
}

#[test]
fn a_long_reason_is_cut_short_in_the_log() {
    let (mut h, _, adverts) = subscribed();
    let lines = closed_lines(&close(&mut h, ADVERTS_1, adverts, &"é".repeat(1_000)));
    let Log::SubscriptionClosed { reason, .. } = &lines[0] else {
        panic!("{lines:?}");
    };
    assert_eq!(reason.chars().count(), 128);
}
