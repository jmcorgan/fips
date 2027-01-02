//! What is known of a name, and what becomes of the datagrams sent to one, on a clock
//! that only the test moves. Scripts state one rule each, and random sequences of the
//! same calls are held against a plain list.

use super::*;
use crate::testutil::{SplitMix64, TestInstant};
use alloc::collections::BTreeSet;
use alloc::string::ToString;
use alloc::{format, vec};

/// The names of a transport whose socket is a number.
type Cache = Names<TestInstant, u8>;

const MINUTE: u64 = 60_000;
const HOUR: u64 = 3_600_000;

fn name(n: u64) -> TransportAddr {
    TransportAddr::from(format!("host{n}.invalid:2121"))
}

fn addr(n: u64) -> SocketAddr {
    format!("198.51.100.{n}:2121").parse().expect("an address")
}

fn at(ms: u64) -> TestInstant {
    TestInstant(ms)
}

/// Names of which the first was found at `addr(1)`, at 0 ms.
fn known_since_zero() -> Cache {
    let mut names = Cache::default();
    names.ask(at(0), &name(1));
    names.answered(at(0), &name(1), Some(addr(1)));
    names
}

/// Names of which the first is being looked up at `ms`, since then.
fn looked_up_at(mut names: Cache, ms: u64) -> Cache {
    let asked = names.ask(at(ms), &name(1));
    assert!(matches!(asked, Asked::LookUp { .. }), "{asked:?}");
    names
}

/// What to send after a lookup, as bytes.
fn sends(settled: &Settled<u8>) -> Vec<&[u8]> {
    settled.send.iter().map(Vec::as_slice).collect()
}

#[test]
fn a_numeric_address_needs_no_name() {
    for (text, want) in [
        ("198.51.100.1:2121", Some(addr(1))),
        ("[2001:db8::1]:2121", "[2001:db8::1]:2121".parse().ok()),
        ("host1.invalid:2121", None),
        ("198.51.100.1", None),
        ("", None),
    ] {
        assert_eq!(
            numeric(&TransportAddr::from(text.to_string())),
            want,
            "{text}"
        );
    }
    assert_eq!(numeric(&TransportAddr::new(vec![0xff, 0xfe])), None);
}

#[test]
fn an_address_is_current_for_a_minute_and_a_fallback_for_an_hour() {
    let stale = Some(addr(1));
    for (age, asked, held) in [
        (0, Asked::Known(addr(1)), Hold::Resolved(addr(1))),
        (MINUTE - 1, Asked::Known(addr(1)), Hold::Resolved(addr(1))),
        (MINUTE, Asked::LookUp { stale }, Hold::Held),
        (HOUR - 1, Asked::LookUp { stale }, Hold::Held),
        (HOUR, Asked::LookUp { stale: None }, Hold::Held),
    ] {
        let mut names = known_since_zero();
        assert_eq!(names.ask(at(age), &name(1)), asked, "asked at {age} ms");
        let got = names.hold(at(age), &name(1), b"a", 1, None);
        assert_eq!(got, held, "held at {age} ms");
    }
}

#[test]
fn a_lookup_that_runs_gives_the_old_address_only_while_it_is_a_fallback() {
    let mut names = looked_up_at(known_since_zero(), MINUTE);
    for (age, stale) in [
        (MINUTE, Some(addr(1))),
        (HOUR - 1, Some(addr(1))),
        (HOUR, None),
    ] {
        assert_eq!(names.ask(at(age), &name(1)), Asked::Running { stale });
    }
}

#[test]
fn a_name_is_looked_up_once_until_its_lookup_has_ended() {
    let unknown = Asked::LookUp { stale: None };
    let running = Asked::Running { stale: None };
    let mut names = Cache::default();
    assert_eq!(names.ask(at(0), &name(1)), unknown);
    for ms in [0, 250, HOUR] {
        assert_eq!(names.ask(at(ms), &name(1)), running, "at {ms} ms");
    }
    assert_eq!(names.ask(at(HOUR), &name(2)), unknown, "another name");

    names.answered(at(HOUR), &name(1), None);
    assert_eq!(names.ask(at(HOUR), &name(1)), unknown, "after a failure");
    names.lost(&name(1));
    assert_eq!(names.ask(at(HOUR), &name(1)), unknown, "after a loss");
    names.answered(at(HOUR), &name(1), Some(addr(1)));
    assert_eq!(names.ask(at(HOUR), &name(1)), Asked::Known(addr(1)));
    assert_eq!(
        names.ask(at(HOUR + MINUTE), &name(1)),
        Asked::LookUp {
            stale: Some(addr(1))
        }
    );
    assert_eq!(names.ask(at(HOUR), &name(2)), running, "the other name's");
}

#[test]
fn a_sender_uses_the_answer_then_the_old_address_and_fails_only_without_either() {
    let (new, old) = (addr(2), Some(addr(1)));
    for (stale, answer, want) in [
        (None, Some(Ok(new)), Found::Addr(new)),
        (old, Some(Ok(new)), Found::Addr(new)),
        (old, Some(Err("no such name")), Found::Addr(addr(1))),
        (
            None,
            Some(Err("no such name")),
            Found::Failed("no such name"),
        ),
        (old, None, Found::Stale(addr(1))),
        (None, None, Found::Pending),
    ] {
        assert_eq!(Found::after(stale, answer), want, "{stale:?}, {answer:?}");
    }
}

/// The failed lookup is the one that no host can show on purpose: it ends between a
/// sender's question and its hold.
#[test]
fn a_held_datagram_goes_to_the_address_there_is_and_else_says_why_not() {
    let old = Some(addr(1));
    for (hold, without, with) in [
        (
            Hold::Resolved(addr(2)),
            Target::To(addr(2)),
            Target::To(addr(2)),
        ),
        (Hold::Held, Target::Held, Target::To(addr(1))),
        (Hold::Duplicate, Target::Pending, Target::Pending),
        (Hold::Full, Target::Pending, Target::To(addr(1))),
        (Hold::Gone, Target::Failed, Target::To(addr(1))),
    ] {
        assert_eq!(hold.target(None), without, "{hold:?}, no old address");
        assert_eq!(hold.target(old), with, "{hold:?}, an old address");
    }
}

#[test]
fn no_more_than_four_are_held_and_a_repeat_is_told_from_one_too_many() {
    let mut names = looked_up_at(Cache::default(), 0);
    let mut hold = |bytes: &[u8]| names.hold(at(0), &name(1), bytes, 1, None);
    assert_eq!(hold(b"a"), Hold::Held);
    assert_eq!(hold(b"a"), Hold::Duplicate);
    for bytes in [b"b", b"c", b"d"] {
        assert_eq!(hold(bytes), Hold::Held);
    }
    assert_eq!(hold(b"e"), Hold::Full);
    assert_eq!(hold(b"d"), Hold::Duplicate);
    assert_eq!(names.held(&name(1)), Some(4));

    names.ask(at(0), &name(2));
    let other = names.hold(at(0), &name(2), b"a", 1, None);
    assert_eq!(other, Hold::Held, "each name has a limit of its own");
}

#[test]
fn nothing_is_held_for_a_name_that_is_not_looked_up() {
    let mut names = Cache::default();
    let gone = names.hold(at(0), &name(1), b"a", 1, None);
    assert_eq!((gone, names.held(&name(1))), (Hold::Gone, None));

    let mut names = looked_up_at(Cache::default(), 0);
    names.answered(at(0), &name(1), None);
    let gone = names.hold(at(0), &name(1), b"a", 1, None);
    assert_eq!((gone, names.held(&name(1))), (Hold::Gone, None));
}

#[test]
fn an_answer_sends_what_is_held_in_its_order_but_for_copies_that_arrived() {
    let mut names = looked_up_at(known_since_zero(), MINUTE);
    for (bytes, sent_to) in [
        (b"a", None),
        (b"b", Some(addr(1))),
        (b"c", Some(addr(2))),
        (b"d", None),
    ] {
        let held = names.hold(at(MINUTE), &name(1), bytes, 1, sent_to);
        assert_eq!(held, Hold::Held);
    }
    let settled = names.answered(at(MINUTE + 1), &name(1), Some(addr(2)));
    assert_eq!(sends(&settled), [b"a", b"b", b"d"]);
    assert_eq!((settled.by, settled.dropped), (Some(1), 0));
    assert_eq!(names.held(&name(1)), None);
    assert_eq!(names.known(&name(1)), Some((addr(2), at(MINUTE + 1))));
}

#[test]
fn a_failure_counts_what_was_never_sent_and_keeps_the_old_address_as_it_was() {
    let mut names = looked_up_at(known_since_zero(), MINUTE);
    for (bytes, sent_to) in [(b"a", Some(addr(1))), (b"b", None), (b"c", None)] {
        names.hold(at(MINUTE), &name(1), bytes, 1, sent_to);
    }
    let settled = names.answered(at(MINUTE + 1), &name(1), None);
    let want = Settled {
        by: Some(1),
        send: Vec::new(),
        dropped: 2,
    };
    assert_eq!(settled, want);
    assert_eq!(names.held(&name(1)), None);
    assert_eq!(names.known(&name(1)), Some((addr(1), at(0))));
}

#[test]
fn a_lost_lookup_takes_what_it_held_with_it() {
    let mut names = looked_up_at(known_since_zero(), MINUTE);
    names.hold(at(MINUTE), &name(1), b"a", 1, None);
    names.lost(&name(1));
    assert_eq!(names.held(&name(1)), None);
    assert_eq!(names.known(&name(1)), Some((addr(1), at(0))));

    let mut names = looked_up_at(names, MINUTE);
    let settled = names.answered(at(MINUTE), &name(1), Some(addr(2)));
    assert_eq!((settled.by, settled.send.len()), (None, 0));
}

#[test]
fn all_that_is_held_goes_out_by_what_the_first_came_with() {
    let mut names = looked_up_at(Cache::default(), 0);
    for (bytes, by) in [(b"a", 1), (b"b", 2)] {
        names.hold(at(0), &name(1), bytes, by, None);
    }
    let settled = names.answered(at(0), &name(1), Some(addr(1)));
    assert_eq!((settled.by, settled.send.len()), (Some(1), 2));
}

#[test]
fn a_stop_drops_what_is_held_and_leaves_the_lookup_to_hold_for_the_next_socket() {
    let mut names = looked_up_at(Cache::default(), 0);
    names.hold(at(0), &name(1), b"before", 1, None);
    names.stop();
    assert_eq!(names.held(&name(1)), Some(0), "the lookup runs on");
    assert_eq!(
        names.ask(at(0), &name(1)),
        Asked::Running { stale: None },
        "and is not started again"
    );

    names.hold(at(0), &name(1), b"after", 2, None);
    let settled = names.answered(at(0), &name(1), Some(addr(1)));
    assert_eq!(sends(&settled), [b"after"]);
    assert_eq!(settled.by, Some(2));
}

#[test]
fn a_lookup_that_ends_after_a_stop_sends_and_counts_nothing_and_is_remembered() {
    for found in [None, Some(addr(1))] {
        let mut names = looked_up_at(Cache::default(), 0);
        names.hold(at(0), &name(1), b"before", 1, None);
        names.stop();
        let want = Settled {
            by: None,
            send: Vec::new(),
            dropped: 0,
        };
        assert_eq!(names.answered(at(5), &name(1), found), want);
        assert_eq!(names.known(&name(1)), found.map(|addr| (addr, at(5))));
    }
}

// ---- How many names are remembered ----

type Remembered = BTreeMap<Name, Known<TestInstant>>;

/// The numbers of the names remembered, of the first ten.
fn remembered(known: &Remembered) -> Vec<u64> {
    (0..10)
        .filter(|n| known.contains_key(name(*n).as_bytes()))
        .collect()
}

/// Four names, 0 to 3, found a second after each other.
fn four() -> Remembered {
    let mut known = Remembered::new();
    for n in 0..4 {
        store(&mut known, Name(name(n)), addr(n), at(n * 1000), 4);
    }
    assert_eq!(remembered(&known), [0, 1, 2, 3]);
    known
}

/// The names are strings that a remote party can choose, so how many are remembered
/// has to be bounded no matter how many are dialled.
#[test]
fn no_more_names_are_remembered_than_the_limit() {
    let mut known = Remembered::new();
    for n in 0..13 {
        store(&mut known, Name(name(n)), addr(1), at(0), 8);
        assert!(known.len() <= 8, "{} names with a limit of 8", known.len());
    }
    assert_eq!(known.len(), 8);
}

#[test]
fn a_new_name_past_the_limit_takes_the_place_of_the_oldest_address() {
    let mut known = four();
    store(&mut known, Name(name(4)), addr(4), at(4000), 4);
    assert_eq!(remembered(&known), [1, 2, 3, 4]);
}

/// A name looked up again is the common case on a live node. It must not cost
/// another its place.
#[test]
fn a_name_found_again_is_brought_up_to_date_and_takes_no_others_place() {
    let mut known = four();
    store(&mut known, Name(name(0)), addr(9), at(4000), 4);
    assert_eq!(remembered(&known), [0, 1, 2, 3]);
    let first = known[name(0).as_bytes()];
    assert_eq!((first.addr, first.since), (addr(9), at(4000)));

    store(&mut known, Name(name(4)), addr(4), at(5000), 4);
    assert_eq!(remembered(&known), [0, 2, 3, 4], "it is no longer oldest");
}

/// A name dialled once would otherwise stay for the life of the process.
#[test]
fn a_new_name_sweeps_out_those_past_an_hour_and_keeps_every_fallback() {
    for (later, left) in [
        (2 * MINUTE, &[0, 1, 2, 3, 4][..]),
        (HOUR - 1, &[0, 1, 2, 3, 4]),
        (HOUR, &[1, 2, 3, 4]),
        (HOUR + 2000, &[3, 4]),
    ] {
        let mut known = four();
        store(&mut known, Name(name(4)), addr(4), at(later), 256);
        assert_eq!(remembered(&known), left, "at {later} ms");
    }
}

// ---- Random sequences ----

/// The same rules over plain lists, looked through from end to end.
#[derive(Default)]
struct Model {
    known: Vec<(u64, SocketAddr, u64)>,
    lookups: Vec<ModelLookup>,
}

struct ModelLookup {
    name: u64,
    held: Vec<(Vec<u8>, Option<SocketAddr>)>,
    by: Option<u8>,
}

impl Model {
    fn within(&self, now: u64, name: u64, age: u64) -> Option<SocketAddr> {
        let known = self.known.iter().find(|known| known.0 == name)?;
        (now - known.2 < age).then_some(known.1)
    }

    fn lookup(&mut self, name: u64) -> Option<&mut ModelLookup> {
        self.lookups.iter_mut().find(|lookup| lookup.name == name)
    }

    fn take(&mut self, name: u64) -> Option<ModelLookup> {
        let found = self.lookups.iter().position(|lookup| lookup.name == name)?;
        Some(self.lookups.remove(found))
    }

    fn ask(&mut self, now: u64, name: u64) -> Asked {
        if let Some(addr) = self.within(now, name, MINUTE) {
            return Asked::Known(addr);
        }
        let stale = self.within(now, name, HOUR);
        if self.lookup(name).is_some() {
            return Asked::Running { stale };
        }
        self.lookups.push(ModelLookup {
            name,
            held: Vec::new(),
            by: None,
        });
        Asked::LookUp { stale }
    }

    fn hold(
        &mut self,
        now: u64,
        name: u64,
        bytes: &[u8],
        by: u8,
        sent: Option<SocketAddr>,
    ) -> Hold {
        if let Some(addr) = self.within(now, name, MINUTE) {
            return Hold::Resolved(addr);
        }
        let Some(lookup) = self.lookup(name) else {
            return Hold::Gone;
        };
        if lookup.held.iter().any(|held| held.0 == bytes) {
            return Hold::Duplicate;
        }
        if lookup.held.len() == 4 {
            return Hold::Full;
        }
        lookup.held.push((bytes.to_vec(), sent));
        lookup.by = lookup.by.or(Some(by));
        Hold::Held
    }

    /// Returns also the name that had to make room, if one did.
    fn answered(
        &mut self,
        now: u64,
        name: u64,
        found: Option<SocketAddr>,
    ) -> (Settled<u8>, Option<u64>) {
        let mut evicted = None;
        if let Some(addr) = found {
            let again = self.known.iter().any(|known| known.0 == name);
            self.known.retain(|known| known.0 != name);
            if !again {
                self.known.retain(|known| now - known.2 < HOUR);
            }
            if self.known.len() == 256 {
                let age = |known: &&(u64, SocketAddr, u64)| (known.2, format!("host{}.", known.0));
                evicted = self.known.iter().min_by_key(age).map(|known| known.0);
                self.known.retain(|known| Some(known.0) != evicted);
            }
            self.known.push((name, addr, now));
        }
        let lookup = self.take(name);
        let (held, by) = lookup.map_or((Vec::new(), None), |lookup| (lookup.held, lookup.by));
        let mut settled = Settled {
            by,
            send: Vec::new(),
            dropped: 0,
        };
        for (bytes, sent) in held {
            match found {
                Some(_) if sent == found => {}
                Some(_) => settled.send.push(bytes),
                None => settled.dropped += usize::from(sent.is_none()),
            }
        }
        (settled, evicted)
    }

    fn stop(&mut self) {
        for lookup in &mut self.lookups {
            lookup.held.clear();
            lookup.by = None;
        }
    }
}

/// What a run met, so that one which never gets there is no pass.
#[derive(Debug, Default)]
struct Met {
    asked: [u32; 5],
    holds: [u32; 5],
    sent: u32,
    dropped: u32,
    evicted: u32,
    lost: u32,
}

/// A datagram has bytes of its own, or those of the one before it.
fn run(seed: u64, met: &mut Met) {
    let mut rng = SplitMix64::new(seed);
    let (mut names, mut model) = (Cache::default(), Model::default());
    let (mut now, mut serial) = (0, 0u32);
    // What came out since it was last held.
    let mut out = BTreeSet::new();
    // Few names meet each other often; many fill what is remembered.
    let pool = if seed.is_multiple_of(2) { 6 } else { 400 };
    for step in 0..3000 {
        let say = format!("seed {seed}, step {step}, {now} ms");
        if rng.chance(300) {
            let long = [1, 1000, MINUTE, HOUR / 2][rng.below(4) as usize];
            now += if pool == 6 {
                rng.below(long)
            } else {
                rng.below(1000)
            };
        }
        // One whose lookup runs, for half of the calls: else most would miss.
        let running = (model.lookups.len() as u64).max(1);
        let n = match model.lookups.get(rng.below(running) as usize) {
            Some(lookup) if rng.chance(500) => lookup.name,
            _ => rng.below(pool),
        };
        match rng.below(100) {
            0..=29 => {
                let got = names.ask(at(now), &name(n));
                assert_eq!(got, model.ask(now, n), "{say}");
                met.asked[match got {
                    Asked::Known(_) => 0,
                    Asked::Running { stale: None } => 1,
                    Asked::Running { .. } => 2,
                    Asked::LookUp { stale: None } => 3,
                    Asked::LookUp { .. } => 4,
                }] += 1;
            }
            30..=74 => {
                serial += u32::from(serial == 0 || rng.chance(800));
                let bytes = serial.to_le_bytes();
                let by = rng.below(3) as u8;
                let sent = rng.chance(500).then(|| addr(rng.below(3)));
                let got = names.hold(at(now), &name(n), &bytes, by, sent);
                assert_eq!(got, model.hold(now, n, &bytes, by, sent), "{say}");
                if got == Hold::Held {
                    out.remove(&(n, bytes.to_vec()));
                }
                met.holds[match got {
                    Hold::Resolved(_) => 0,
                    Hold::Held => 1,
                    Hold::Duplicate => 2,
                    Hold::Full => 3,
                    Hold::Gone => 4,
                }] += 1;
            }
            75..=96 => {
                let found = rng.chance(700).then(|| addr(rng.below(3)));
                let got = names.answered(at(now), &name(n), found);
                let (want, evicted) = model.answered(now, n, found);
                assert_eq!(got, want, "{say}");
                assert!(found.is_some() || got.send.is_empty(), "{say}");
                for bytes in &got.send {
                    assert!(
                        out.insert((n, bytes.clone())),
                        "{say}: held once, sent twice"
                    );
                }
                met.sent += got.send.len() as u32;
                met.dropped += got.dropped as u32;
                met.evicted += u32::from(evicted.is_some());
            }
            97 | 98 => {
                names.lost(&name(n));
                met.lost += u32::from(model.take(n).is_some());
            }
            _ => {
                names.stop();
                model.stop();
            }
        }
        assert!(names.known.len() <= 256, "{say}");
        let held = |lookup: &Lookup<u8>| lookup.held.len();
        assert!(names.lookups.values().map(held).all(|n| n <= 4), "{say}");
    }
    let mut left: Vec<_> = model
        .known
        .iter()
        .map(|known| (name(known.0).as_bytes().to_vec(), known.1, at(known.2)))
        .collect();
    left.sort();
    let known = names.known.iter();
    let known: Vec<_> = known
        .map(|(name, known)| (name.0.as_bytes().to_vec(), known.addr, known.since))
        .collect();
    assert_eq!(known, left, "seed {seed}: what is remembered at the end");
}

#[test]
fn random_sends_and_answers_agree_with_a_plain_list_of_the_same_rules() {
    let mut met = Met::default();
    for seed in 0..40 {
        run(seed, &mut met);
    }
    let Met {
        asked,
        holds,
        sent,
        dropped,
        evicted,
        lost,
    } = met;
    let mut counts = asked.to_vec();
    counts.extend(holds);
    counts.extend([sent, dropped, evicted, lost]);
    assert!(
        counts.iter().all(|n| *n > 100),
        "a kind met too seldom: {counts:?}"
    );
}
