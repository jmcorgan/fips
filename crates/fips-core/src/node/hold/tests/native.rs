//! Tests for the held native datagrams: what a flush asks for after each
//! send's verdict, what is counted, and what is given up.

use super::*;
use crate::testutil::{allocations, make_node_addr};
use crate::utils::verdict::Cause;
use alloc::vec;
use core::cell::RefCell;

const LIMITS: HoldLimits = HoldLimits {
    dests: 2,
    per_dest: 4,
};

/// What was counted, in order.
#[derive(Default)]
struct Counted(RefCell<Vec<NativeCount>>);

impl Counts<NativeCount> for Counted {
    fn count(&self, what: NativeCount) {
        self.0.borrow_mut().push(what);
    }
}

fn datagram(len: usize) -> HeldNative {
    HeldNative {
        local: 7,
        remote: 9,
        payload: vec![1; len],
    }
}

/// Datagrams of `sizes` held for `dest`.
fn holding(dest: NodeAddr, sizes: &[usize]) -> NativeHold {
    let mut hold = NativeHold::new();
    for len in sizes {
        hold.hold(dest, datagram(*len), LIMITS);
    }
    hold
}

fn send(dest: NodeAddr, len: usize) -> NativeEffect {
    let datagram = datagram(len);
    NativeEffect::Send { dest, datagram }
}

fn long(dest: NodeAddr, len: usize, max: usize) -> NativeEffect {
    NativeEffect::Note(NativeNote::TooLong { dest, len, max })
}

/// Answer each send of a flush of `dest` with the next of `verdicts`, and
/// return everything it asked for. The limit falls by 10 with each send.
fn flush(
    hold: &mut NativeHold,
    dest: NodeAddr,
    verdicts: &[Verdict],
    counts: &Counted,
) -> Vec<NativeEffect> {
    let mut asked = hold.flush(&dest, 100, counts);
    for (n, verdict) in verdicts.iter().enumerate() {
        let last = asked.last().and_then(NativeEffect::sent);
        let sent = last.expect("the flush waits for a send");
        let limit = 90 - 10 * n as u16;
        asked.extend(hold.sent(sent, verdict.clone(), limit, counts));
    }
    asked
}

/// The sizes sent are the limits themselves, 100 and then 90.
#[test]
fn a_flush_sends_one_at_a_time_in_order_each_judged_by_the_limit_after_the_one_before() {
    use Verdict::Accepted;
    let dest = make_node_addr(1);
    let counts = Counted::default();
    let mut hold = holding(dest, &[101, 100, 90, 85]);

    assert_eq!(
        hold.flush(&dest, 100, &counts),
        [long(dest, 101, 100), send(dest, 100)]
    );
    assert_eq!(hold.count(&dest), Some(2), "defect: the rest stays held");

    let mut hold = holding(dest, &[101, 100, 90, 85]);
    let counts = Counted::default();
    assert_eq!(
        flush(&mut hold, dest, &[Accepted, Accepted], &counts),
        [
            long(dest, 101, 100),
            send(dest, 100),
            send(dest, 90),
            long(dest, 85, 80)
        ],
        "defect: the limit is read again after each send"
    );
    assert_eq!(
        counts.0.take(),
        [
            NativeCount::TooLong,
            NativeCount::Sent(100),
            NativeCount::Sent(90),
            NativeCount::TooLong
        ]
    );
    assert!(hold.is_empty(), "defect: a queue is left");
}

/// Whichever send it is: the first, one in the middle or the last.
#[test]
fn a_refused_send_ends_the_flush_and_what_is_behind_it_is_dropped_uncounted() {
    use Verdict::{Accepted, Refused};
    let [dest, other] = [1, 2].map(make_node_addr);
    for sent in 0..3 {
        let mut hold = holding(dest, &[1, 2, 3]);
        hold.hold(other, datagram(4), LIMITS);
        let counts = Counted::default();
        let mut verdicts = vec![Accepted; sent];
        verdicts.push(Refused(Cause::new("no route")));

        let asked = flush(&mut hold, dest, &verdicts, &counts);
        let want: Vec<_> = (1..=sent + 1).map(|len| send(dest, len)).collect();
        assert_eq!(asked, want, "defect: a send after the refused one");
        let counted: Vec<_> = (1..=sent).map(NativeCount::Sent).collect();
        assert_eq!(counts.0.take(), counted, "defect: the refused one counts");
        assert!(!hold.holds(&dest), "defect: the rest is still held");
        assert_eq!(hold.count(&other), Some(1), "another's is untouched");
    }
}

#[test]
fn a_full_queue_drops_its_oldest_and_a_full_table_drops_what_is_for_a_new_destination() {
    let [one, two, three] = [1, 2, 3].map(make_node_addr);
    let mut hold = holding(one, &[1, 2, 3, 4, 5]);
    hold.hold(two, datagram(1), LIMITS);
    hold.hold(three, datagram(1), LIMITS);
    assert_eq!((hold.len(), hold.total()), (2, 5));
    assert!(!hold.holds(&three), "defect: held past the bound");
    assert_eq!(
        hold.flush(&one, 100, &Counted::default()),
        [send(one, 2)],
        "defect: the oldest goes"
    );
}

#[test]
fn a_purge_drops_what_nothing_is_working_to_reach_and_says_how_much() {
    let [one, two] = [1, 2].map(make_node_addr);
    let mut hold = holding(one, &[1, 2]);
    hold.hold(two, datagram(3), LIMITS);
    assert_eq!(hold.purge(|_| true), None);
    let note = hold.purge(|dest| *dest == two);
    let gone = NativeNote::Abandoned {
        destinations: 1,
        datagrams: 2,
    };
    assert_eq!(note, Some(gone));
    assert_eq!((hold.holds(&one), hold.holds(&two)), (false, true));
}

/// A flush is asked for with every frame a session receives, and a purge with
/// every tick.
#[test]
fn a_flush_and_a_purge_with_nothing_held_allocate_nothing() {
    let dest = make_node_addr(1);
    let (mut hold, counts) = (NativeHold::new(), Counted::default());
    let before = allocations();
    assert!(!hold.holds(&dest) && hold.flush(&dest, 100, &counts).is_empty());
    assert_eq!(hold.purge(|_| false), None);
    assert_eq!(allocations(), before, "defect: a quiet call allocated");
    hold.hold(dest, datagram(1), LIMITS);
    assert!(allocations() > before, "the counter missed an allocation");
}
