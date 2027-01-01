//! Tests for the identity cache: what each event stores and drops, which reads
//! mark an entry as used, and what the adapter is to be told.

use super::*;
use crate::testutil::{TestEntropy, allocations, make_keypair};
use alloc::vec;

/// No bound that a test meets.
const ROOM: usize = 100;

/// A node, by its address and the two forms of its key.
#[derive(Clone, Copy)]
struct Who {
    addr: NodeAddr,
    full: PublicKey,
    key: PeerKey,
}

impl Who {
    fn new() -> Self {
        Self::of(make_keypair().public_key())
    }

    fn of(full: PublicKey) -> Self {
        let key = PeerKey::from_xonly(&full.x_only_public_key().0);
        let addr = key.addr();
        Self { addr, full, key }
    }

    /// One whose key has odd parity, which a lift from the x-only key loses.
    fn odd() -> Self {
        loop {
            let full = make_keypair().public_key();
            if full.x_only_public_key().1 == Parity::Odd {
                return Self::of(full);
            }
        }
    }

    fn xonly(&self) -> XOnlyPublicKey {
        self.full.x_only_public_key().0
    }

    /// The key as lifted from its x-only form.
    fn even(&self) -> PublicKey {
        self.xonly().public_key(Parity::Even)
    }

    fn known(&self) -> KeyNews {
        KeyNews::Known(self.key)
    }

    fn gone(&self, learned: u64) -> KeyNews {
        let key = self.key;
        KeyNews::Forgotten { key, learned }
    }
}

fn cache() -> IdentityCache {
    IdentityCache::new::<TestEntropy>()
}

/// A cache that tells an adapter, with nothing to replay.
fn told_cache() -> IdentityCache {
    let mut keys = cache();
    assert_eq!(keys.attach([]), vec![]);
    keys
}

/// When the entry of `who` was last used.
fn used(keys: &IdentityCache, who: &Who) -> Option<u64> {
    keys.values().find(|e| e.0 == who.addr).map(|e| e.2)
}

/// A session table that holds nothing under any prefix.
fn no_session(_: &NodePrefix) -> Option<(NodeAddr, XOnlyPublicKey)> {
    None
}

#[test]
fn a_registered_key_is_found_by_its_prefix_and_marked_as_used() {
    let mut keys = cache();
    let who = Who::odd();
    assert_eq!(keys.register(who.addr, who.full, 10, ROOM), None);
    let (found, news) = keys.resolve(&who.addr.prefix(), 20, ROOM, |_| {
        panic!("defect: a cached key is looked for among the sessions")
    });
    assert_eq!(found, Some((who.addr, who.full)));
    assert_eq!(news, None);
    assert_eq!(used(&keys, &who), Some(20), "defect: a use is not stamped");
    assert!(keys.contains(&who.addr.prefix()));
    assert_eq!(used(&keys, &who), Some(20), "asking is no use");
}

#[test]
fn past_the_bound_the_least_lately_used_entry_goes_and_never_the_new_one() {
    let mut keys = cache();
    let [a, b, c] = [0; 3].map(|_| Who::new());
    let _ = keys.register(a.addr, a.full, 30, 2);
    let _ = keys.register(b.addr, b.full, 20, 2);
    let _ = keys.register(c.addr, c.full, 20, 2);
    assert_eq!(keys.len(), 2);
    assert!(!keys.contains(&b.addr.prefix()), "defect: the oldest stays");
    // The one stored is older than every other.
    let d = Who::new();
    let _ = keys.register(d.addr, d.full, 1, 2);
    assert!(keys.contains(&d.addr.prefix()), "defect: the new one goes");
    assert!(!keys.contains(&c.addr.prefix()));
}

#[test]
fn a_key_only_a_session_holds_answers_and_is_cached_again() {
    let mut keys = told_cache();
    let who = Who::odd();
    let prefix = who.addr.prefix();
    let (found, news) = keys.resolve(&prefix, 5, ROOM, |asked| {
        assert_eq!(*asked, prefix);
        Some((who.addr, who.xonly()))
    });
    assert_eq!(found, Some((who.addr, who.even())), "the x-only key lifted");
    assert_eq!(news, Some(who.known()));
    assert_eq!(used(&keys, &who), Some(5));

    let nobody = Who::new();
    let (found, news) = keys.resolve(&nobody.addr.prefix(), 6, ROOM, no_session);
    assert_eq!((found, news), (None, None));
    assert_eq!(keys.len(), 1);
}

#[test]
fn a_sessions_key_is_kept_only_where_none_is_cached_and_a_cached_one_is_not_touched() {
    let mut keys = told_cache();
    let who = Who::odd();
    assert_eq!(keys.keep(&who.addr, 5, ROOM, |_| None), None);
    assert_eq!(keys.len(), 0, "a session with no proven key");
    let news = keys.keep(&who.addr, 6, ROOM, |asked| {
        assert_eq!(*asked, who.addr);
        Some(who.xonly())
    });
    assert_eq!(news, Some(who.known()));
    assert_eq!(used(&keys, &who), Some(6));
    let news = keys.keep(&who.addr, 7, ROOM, |_| Some(who.xonly()));
    assert_eq!(news, None);
    assert_eq!(
        used(&keys, &who),
        Some(6),
        "defect: keeping is taken for a use"
    );
}

#[test]
fn a_key_an_application_gives_is_stored_only_where_none_is_found_and_marks_the_one_that_is() {
    let mut keys = told_cache();
    let who = Who::odd();
    let _ = keys.register(who.addr, who.full, 1, ROOM);
    let news = keys.offer(&who.addr, who.even(), 2, ROOM, no_session);
    assert_eq!(news, None);
    let (found, _) = keys.resolve(&who.addr.prefix(), 3, ROOM, no_session);
    assert_eq!(
        found,
        Some((who.addr, who.full)),
        "defect: the parity is lost"
    );

    let _ = keys.offer(&who.addr, who.even(), 4, ROOM, no_session);
    assert_eq!(used(&keys, &who), Some(4), "defect: an offer is not a use");

    let new = Who::new();
    let news = keys.offer(&new.addr, new.full, 5, ROOM, no_session);
    assert_eq!(news, Some(new.known()));
    assert_eq!(used(&keys, &new), Some(5));

    // The key a session proved goes before the one that is given.
    let held = Who::odd();
    let session = |_: &NodePrefix| Some((held.addr, held.xonly()));
    let news = keys.offer(&held.addr, held.full, 6, ROOM, session);
    assert_eq!(news, Some(held.known()));
    let (found, _) = keys.resolve(&held.addr.prefix(), 7, ROOM, no_session);
    assert_eq!(found, Some((held.addr, held.even())));
}

#[test]
fn a_learned_key_is_stored_and_its_number_goes_with_the_next_forget() {
    let mut keys = told_cache();
    let [who, other] = [0; 2].map(|_| Who::odd());
    let (addr, news) = keys.learned(&who.key, 7, 10, 1);
    assert_eq!((addr, news), (Some(who.addr), Some(who.known())));
    let (found, _) = keys.resolve(&who.addr.prefix(), 10, 1, no_session);
    assert_eq!(found, Some((who.addr, who.even())));

    // An earlier report handled later does not lower the number, and one whose
    // key names no node raises it.
    assert_eq!(keys.learned(&other.key, 3, 20, 1).0, Some(other.addr));
    assert_eq!(keys.sweep(|_, _| false), vec![who.gone(7)]);
    let nobody = PeerKey::new([0xff; 32]);
    assert_eq!(keys.learned(&nobody, 9, 30, 1), (None, None));
    assert_eq!(keys.len(), 1, "a key off the curve is stored");
    let _ = keys.register(who.addr, who.full, 40, 1);
    assert_eq!(keys.sweep(|_, _| false), vec![other.gone(9)]);
}

#[test]
fn the_adapter_is_told_of_a_key_once_until_it_has_been_told_to_forget_it() {
    let mut keys = told_cache();
    let [who, other] = [0; 2].map(|_| Who::new());
    assert_eq!(
        keys.register(who.addr, who.full, 1, 1),
        Some(who.known()),
        "defect: a stored key the adapter does not hold is not told"
    );
    assert_eq!(keys.register(who.addr, who.full, 2, 1), None);
    let _ = keys.register(other.addr, other.full, 3, 1);
    // Out of the cache, and cached again before a sweep.
    assert_eq!(keys.register(who.addr, who.full, 4, 1), None);
    assert_eq!(keys.sweep(|_, _| false), vec![other.gone(0)]);
    assert_eq!(keys.sweep(|_, _| false), vec![], "it is forgotten once");
    assert_eq!(
        keys.register(other.addr, other.full, 5, 1),
        Some(other.known())
    );
}

#[test]
fn a_removed_key_stays_with_the_adapter_while_a_session_holds_it() {
    let mut keys = told_cache();
    let who = Who::new();
    let _ = keys.register(who.addr, who.full, 1, ROOM);
    keys.remove(&who.addr.prefix());
    let held = |addr: &NodeAddr, key: &PeerKey| *addr == who.addr && *key == who.key;
    assert_eq!(keys.sweep(held), vec![]);
    assert!(keys.told(&who.key));
    assert_eq!(keys.address(&who.key), Some(who.addr));
    assert_eq!(keys.sweep(|_, _| false), vec![who.gone(0)]);
    assert!(!keys.told(&who.key));
    assert_eq!(keys.address(&who.key), None);
}

#[test]
fn an_attach_tells_of_every_cached_key_and_of_those_only_sessions_hold() {
    let mut keys = cache();
    let [cached, both, held] = [0; 3].map(|_| Who::new());
    let _ = keys.register(cached.addr, cached.full, 1, ROOM);
    let _ = keys.register(both.addr, both.full, 1, ROOM);
    let news = keys.attach([both, held].map(|who| (who.xonly(), who.addr)));
    assert_eq!(news.len(), 3, "defect: a key told twice or not at all");
    for who in [cached, both, held] {
        assert!(news.contains(&who.known()));
        assert_eq!(keys.address(&who.key), Some(who.addr));
    }
    assert!(
        !keys.contains(&held.addr.prefix()),
        "a told key is not cached"
    );
    // Only the one that is not cached goes with its session.
    assert_eq!(keys.sweep(|_, _| false), vec![held.gone(0)]);
}

#[test]
fn with_no_adapter_nothing_is_told_and_a_second_attach_starts_from_the_cache() {
    let mut keys = told_cache();
    let [who, later] = [0; 2].map(|_| Who::new());
    let _ = keys.register(who.addr, who.full, 1, ROOM);
    keys.remove(&who.addr.prefix());
    keys.detach();
    assert_eq!(keys.register(later.addr, later.full, 2, ROOM), None);
    assert_eq!(keys.sweep(|_, _| false), vec![]);
    assert!(
        keys.told(&who.key),
        "with no adapter there is none to miss it"
    );
    assert_eq!(keys.attach([]), vec![later.known()]);
    assert_eq!(keys.sweep(|_, _| false), vec![], "what was removed is over");
}

/// A host packet's destination is looked up here each time, and a tick sweeps.
#[test]
fn a_cached_lookup_and_an_idle_sweep_allocate_nothing() {
    let mut keys = told_cache();
    let who = Who::new();
    let _ = keys.register(who.addr, who.full, 1, ROOM);
    let prefix = who.addr.prefix();
    let before = allocations();
    let found = keys.resolve(&prefix, 2, ROOM, no_session).0.is_some();
    let kept = keys.keep(&who.addr, 2, ROOM, |_| None).is_none();
    let swept = keys.sweep(|_, _| false).is_empty();
    assert_eq!(allocations(), before, "defect: a cached lookup allocated");
    assert!(found && kept && swept);
    drop(vec![0u8; 16]);
    assert!(allocations() > before, "the counter missed an allocation");
}
