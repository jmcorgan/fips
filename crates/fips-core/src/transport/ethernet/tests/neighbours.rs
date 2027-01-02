//! Who is kept of the neighbours heard, in which order they come out, and when
//! refusals are told.

use super::*;
use alloc::vec;

/// Distinct MAC number `n`, for filling the table. Later ones sort first, so
/// that an order by address shows.
fn nth_mac(n: usize) -> [u8; 6] {
    let bytes = (0xffff - n as u64).to_be_bytes();
    [0x02, bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

/// The addresses a look takes out.
fn taken(table: &mut Neighbours) -> Vec<[u8; 6]> {
    let heard = table.take().heard;
    heard.into_iter().map(|(mac, _)| mac).collect()
}

#[test]
fn a_neighbour_comes_out_once_with_its_last_beacon() {
    let mut table = Neighbours::default();
    let (mac, old, new) = (nth_mac(0), Beacon::sample(1), Beacon::sample(2));
    assert!(table.add(mac, old));
    assert!(table.add(mac, new));
    assert_eq!(table.take().heard, [(mac, new)]);
    assert_eq!(table.take().heard, []);
}

#[test]
fn neighbours_come_out_in_the_order_they_were_last_heard() {
    let mut table = Neighbours::default();
    let [a, b, c] = [0, 1, 2].map(nth_mac);
    for mac in [a, b, c, a] {
        table.add(mac, Beacon::sample(1));
    }
    assert_eq!(taken(&mut table), [b, c, a]);
}

#[test]
fn past_the_cap_a_new_neighbour_is_refused_and_the_earliest_heard_are_kept() {
    let mut table = Neighbours::default();
    let beacon = Beacon::sample(1);
    for n in 0..MAX_NEIGHBOURS + 50 {
        assert_eq!(table.add(nth_mac(n), beacon), n < MAX_NEIGHBOURS, "{n}");
    }
    let want: Vec<_> = (0..MAX_NEIGHBOURS).map(nth_mac).collect();
    assert_eq!(taken(&mut table), want);
    assert!(table.add(nth_mac(5000), beacon), "a look makes room");
}

#[test]
fn a_neighbour_already_held_is_refreshed_when_there_is_no_room() {
    let mut table = Neighbours::default();
    let (old, new) = (Beacon::sample(1), Beacon::sample(2));
    for n in 0..=MAX_NEIGHBOURS {
        table.add(nth_mac(n), old);
    }
    assert!(table.add(nth_mac(0), new));
    let heard = table.take().heard;
    assert_eq!(heard.len(), MAX_NEIGHBOURS);
    assert_eq!(heard[0], (nth_mac(1), old));
    assert_eq!(heard[MAX_NEIGHBOURS - 1], (nth_mac(0), new));
}

/// The count is of all refusals ever, and a look at which there is nothing new
/// to tell of says nothing.
#[test]
fn refusals_are_told_at_the_first_and_then_at_each_tenfold() {
    let mut table = Neighbours::default();
    let beacon = Beacon::sample(1);
    let mut told = vec![];
    for (look, refusals) in [0, 1, 0, 8, 1, 89, 1, 5000, 0].into_iter().enumerate() {
        for n in 0..MAX_NEIGHBOURS + refusals {
            table.add(nth_mac(n), beacon);
        }
        if let Some(refused) = table.take().refused {
            told.push((look, refused));
        }
    }
    assert_eq!(told, [(1, 1), (4, 10), (6, 100), (7, 5100)]);
}

#[test]
fn next_decade_steps_by_powers_of_ten() {
    assert_eq!(next_decade(0), 1);
    assert_eq!(next_decade(1), 10);
    assert_eq!(next_decade(9), 10);
    assert_eq!(next_decade(10), 100);
    assert_eq!(next_decade(u64::MAX), u64::MAX);
}
