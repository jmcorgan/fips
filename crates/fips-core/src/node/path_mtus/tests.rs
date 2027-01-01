//! Tests for the path MTUs: which value stays, what releases it, and what the
//! adapter is to be told.

use super::*;
use crate::testutil::{TestInstant, allocations, make_keypair, make_node_addr};
use alloc::format;
use alloc::vec;

type Mtus = PathMtus<TestInstant>;
type Entry = PathMtuEntry<TestInstant>;

/// The transport of a link.
fn one() -> TransportId {
    TransportId::new(1)
}

/// The transport of another link to the same peer.
fn two() -> TransportId {
    TransportId::new(2)
}

/// A destination: its address and its key.
fn dest() -> (Ipv6Address, PeerKey) {
    let key = PeerKey::from_xonly(&make_keypair().x_only_public_key().0);
    (key.address(), key)
}

fn at(ms: u64) -> TestInstant {
    TestInstant(ms)
}

/// No path MTU, with an adapter that takes them.
fn told() -> Mtus {
    let mut mtus = Mtus::new();
    assert_eq!(mtus.attach(), vec![]);
    mtus
}

/// The news that the path to `peer` carries `mtu`.
fn limit(peer: PeerKey, mtu: u16) -> Option<Publish> {
    let payload_limit = Some(payload_limit(mtu));
    Some(Publish {
        peer,
        payload_limit,
    })
}

/// The news that the limit of `peer` is released.
fn released(peer: PeerKey) -> Option<Publish> {
    let payload_limit = None;
    Some(Publish {
        peer,
        payload_limit,
    })
}

fn wrote(prior: Option<Entry>, len: usize) -> Write<TestInstant> {
    Write::Wrote { prior, len }
}

fn kept(existing: u16) -> Write<TestInstant> {
    Write::Kept { existing }
}

#[test]
fn a_looser_or_equal_value_from_any_carrier_leaves_the_tighter_one_and_a_tighter_one_replaces_it() {
    type Carrier =
        fn(&mut Mtus, Ipv6Address, PeerKey, u16) -> (Write<TestInstant>, Option<Publish>);
    let carriers: [(&str, Carrier); 3] = [
        ("a seed", |mtus, addr, key, mtu| {
            let (seeded, news) = mtus.seed(addr, key, one(), mtu, false);
            (seeded.write, news)
        }),
        ("an answer", |mtus, addr, key, mtu| {
            mtus.learned(addr, key, mtu, at(9))
        }),
        ("a session", |mtus, addr, key, mtu| {
            mtus.tighten(addr, Some(key), mtu)
        }),
    ];
    for (name, offer) in carriers {
        let mut mtus = told();
        let (addr, key) = dest();
        let first = Entry::held(1300);
        assert_eq!(mtus.insert(addr, Some(key), first), limit(key, 1300));
        for mtu in [1300, 1400] {
            let taken = offer(&mut mtus, addr, key, mtu);
            assert_eq!(
                taken,
                (kept(1300), None),
                "defect: {name} of {mtu} loosens 1300"
            );
            assert_eq!(mtus.get(&addr), Some(&first));
        }
        let taken = offer(&mut mtus, addr, key, 1299);
        assert_eq!(
            taken,
            (wrote(Some(first), 1), limit(key, 1299)),
            "defect: {name} of a tighter value is not taken"
        );
        assert_eq!(mtus.get(&addr).map(|e| e.mtu), Some(1299));
    }
}

#[test]
fn a_seed_from_another_transport_or_path_replaces_a_tighter_value() {
    let mut mtus = told();
    let (addr, key) = dest();
    let (seeded, news) = mtus.seed(addr, key, one(), 512, false);
    assert_eq!(seeded.write, wrote(None, 1));
    assert_eq!((seeded.prior_transport, seeded.relinked), (None, false));
    assert_eq!(news, limit(key, 512));

    let (seeded, news) = mtus.seed(addr, key, two(), 1280, false);
    assert_eq!(seeded.write, wrote(Some(Entry::held(512)), 1));
    assert_eq!(
        (seeded.prior_transport, seeded.relinked),
        (Some(one()), true)
    );
    assert_eq!(news, limit(key, 1280));

    let (seeded, news) = mtus.seed(addr, key, two(), 1400, true);
    assert_eq!(seeded.write, wrote(Some(Entry::held(1280)), 1));
    assert_eq!(
        (seeded.prior_transport, seeded.relinked),
        (Some(two()), true)
    );
    assert_eq!(news, limit(key, 1400));
}

#[test]
fn a_seed_that_is_declined_still_records_its_transport_and_a_value_from_no_link_stays() {
    let mut mtus = told();
    let (addr, key) = dest();
    let _ = mtus.learned(addr, key, 900, at(1));
    let (seeded, news) = mtus.seed(addr, key, one(), 1280, false);
    assert_eq!((seeded.write, news), (kept(900), None));
    assert!(!seeded.relinked, "defect: a first seed is taken for a move");
    let (seeded, _) = mtus.seed(addr, key, two(), 1280, false);
    assert!(seeded.relinked, "defect: the declined seed left no record");
}

#[test]
fn only_an_answers_value_expires_and_a_repeat_of_it_does_not_put_that_off() {
    let mut mtus = told();
    let [(far, far_key), (near, near_key), (held, held_key)] = [0; 3].map(|_| dest());
    let ttl = Duration::from_millis(100);
    let _ = mtus.learned(far, far_key, 1200, at(10));
    let _ = mtus.learned(far, far_key, 1200, at(60));
    let _ = mtus.seed(near, near_key, one(), 1280, false);
    let _ = mtus.learned(near, near_key, 1100, at(11));
    let _ = mtus.tighten(held, Some(held_key), 1150);

    assert_eq!(mtus.expire(ttl, at(109)), vec![]);
    assert_eq!(
        mtus.expire(ttl, at(110)),
        vec![(far, released(far_key))],
        "defect: the repeat put the expiry off"
    );
    assert_eq!(mtus.expire(ttl, at(111)), vec![(near, released(near_key))]);
    assert_eq!(mtus.expire(ttl, at(u64::MAX)), vec![]);
    assert_eq!(mtus.get(&held), Some(&Entry::held(1150)));
    assert_eq!(
        mtus.seeded_by(&near),
        Some(one()),
        "an expiry says nothing of the link"
    );
}

#[test]
fn a_release_forgets_the_value_and_the_transport_that_seeded_it() {
    let mut mtus = told();
    let (addr, key) = dest();
    let _ = mtus.seed(addr, key, one(), 512, false);
    assert_eq!(mtus.release(&addr), (true, released(key)));
    assert_eq!(mtus.get(&addr), None);
    let (seeded, _) = mtus.seed(addr, key, two(), 1280, false);
    assert_eq!(
        (seeded.prior_transport, seeded.relinked),
        (None, false),
        "defect: the record of the link outlives the release"
    );
    let _ = mtus.release(&addr);
    assert_eq!(
        mtus.release(&addr),
        (false, None),
        "there is none to release"
    );
}

#[test]
fn a_destination_may_be_released_once_each_interval_and_pays_for_itself_alone() {
    let mut mtus = Mtus::new();
    let [a, b] = [1, 2].map(make_node_addr);
    let interval = PATH_MTU_RELEASE_MIN_INTERVAL.as_millis() as u64;
    assert!(mtus.admits_release(&a, at(5)));
    assert!(!mtus.admits_release(&a, at(4 + interval)));
    assert!(mtus.admits_release(&b, at(4 + interval)));
    assert!(mtus.admits_release(&a, at(5 + interval)));
}

#[test]
fn an_adapter_is_told_of_every_keyed_entry_at_its_attach_and_of_nothing_once_it_has_gone() {
    let mut mtus = Mtus::new();
    let [(a, a_key), (b, b_key), (c, _)] = [0; 3].map(|_| dest());
    assert_eq!(mtus.insert(a, Some(a_key), Entry::held(1200)), None);
    assert_eq!(mtus.learned(b, b_key, 1300, at(1)).1, None);
    assert_eq!(mtus.insert(c, None, Entry::held(1000)), None);
    let news = mtus.attach();
    assert_eq!(news.len(), 2, "defect: the entries of the replay");
    for told in [limit(a_key, 1200), limit(b_key, 1300)] {
        assert!(news.contains(&told.expect("news")));
    }
    mtus.detach();
    assert_eq!(mtus.release(&a), (true, None));
    assert_eq!(mtus.attach(), vec![limit(b_key, 1300).expect("news")]);
}

#[test]
fn an_entry_without_a_key_releases_the_one_it_replaces_in_the_adapter() {
    let mut mtus = told();
    let (addr, key) = dest();
    let _ = mtus.insert(addr, Some(key), Entry::held(1300));
    assert_eq!(mtus.insert(addr, None, Entry::held(1200)), released(key));
    assert_eq!(mtus.insert(addr, None, Entry::held(1100)), None);
    assert_eq!(mtus.release(&addr), (true, None));
}

/// A log line prints the entry a value replaced as this.
#[test]
fn an_entry_prints_its_name_and_its_two_fields() {
    let held = format!("{:?}", Some(PathMtuEntry::<u8>::held(1200)));
    assert_eq!(held, "Some(PathMtuEntry { mtu: 1200, learned: None })");
    let learned = format!("{:?}", PathMtuEntry::learned(900, 7u8));
    assert_eq!(learned, "PathMtuEntry { mtu: 900, learned: Some(7) }");
}

/// A held packet is cut by its entry, and a tick looks for what has expired.
#[test]
fn a_read_a_declined_value_and_an_idle_expiry_allocate_nothing() {
    let mut mtus = told();
    let (addr, key) = dest();
    let _ = mtus.learned(addr, key, 1200, at(1));
    let before = allocations();
    let read = mtus.get(&addr).is_some();
    let (write, _) = mtus.tighten(addr, Some(key), 1300);
    let idle = mtus.expire(Duration::from_secs(1), at(2)).is_empty();
    assert_eq!(allocations(), before, "defect: a quiet call allocated");
    assert!(read && idle && write == kept(1200));
    drop(vec![0u8; 16]);
    assert!(allocations() > before, "the counter missed an allocation");
}
