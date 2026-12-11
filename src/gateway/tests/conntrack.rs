//! Tests of the netlink conntrack reader limited to the pool prefix.

use super::tests::{SEQ, dnat_entry, entry, frame, tuple, v6};
use super::*;
use crate::gateway::pool::pool_tests::assert_view;

/// The pool prefix the tests read for.
const POOL: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0), 120);

/// A dump holding a client's flow to pool address `fd01::5`, answered by its
/// mesh node; a routed flow that names no pool address; and a flow whose only
/// pool address is its reply destination, `fd01::9`.
fn mixed_dump() -> Vec<u8> {
    let mut buf = frame(
        NetlinkPayload::from(dnat_entry(
            v6("fd01::5"),
            v6("fd9a::2"),
            Some(Status::SeenReply | Status::Confirmed),
        )),
        SEQ,
    );
    buf.extend(frame(
        NetlinkPayload::from(entry(
            tuple(v6("2001:db8::10"), v6("2001:db8::20")),
            tuple(v6("2001:db8::20"), v6("2001:db8::10")),
        )),
        SEQ,
    ));
    buf.extend(frame(
        NetlinkPayload::from(entry(
            tuple(v6("2001:db8::30"), v6("2001:db8::40")),
            tuple(v6("2001:db8::40"), v6("fd01::9")),
        )),
        SEQ,
    ));
    buf
}

#[test]
fn a_netlink_dump_within_the_pool_prefix_keeps_no_other_address() {
    let mut whole = ConntrackSnapshot::empty_read();
    count_dump(&mixed_dump(), SEQ, &mut whole).unwrap();
    assert!(
        whole.sessions_for(v6("2001:db8::20")) > 0,
        "the fixture names addresses outside the pool"
    );

    let mut scoped = ConntrackSnapshot::empty_within(POOL.0, POOL.1);
    count_dump(&mixed_dump(), SEQ, &mut scoped).unwrap();

    for addr in ["2001:db8::10", "2001:db8::20", "2001:db8::40", "fd9a::1"] {
        assert_eq!(scoped.sessions_for(v6(addr)), 0, "{addr} is counted");
    }
    assert!(
        !scoped.bound_to(v6("2001:db8::20"), v6("2001:db8::20")),
        "a binding outside the pool is recorded"
    );
    assert_eq!(
        scoped.len(),
        2,
        "only the two pool addresses are counted, not the {} the dump names",
        whole.len()
    );
}

#[test]
fn a_netlink_dump_within_the_pool_prefix_gives_the_pool_the_same_view() {
    let mut whole = ConntrackSnapshot::empty_read();
    count_dump(&mixed_dump(), SEQ, &mut whole).unwrap();
    let mut scoped = ConntrackSnapshot::empty_within(POOL.0, POOL.1);
    count_dump(&mixed_dump(), SEQ, &mut scoped).unwrap();

    assert_view(&scoped, &whole);
    assert!(scoped.replied_from(v6("fd01::5"), v6("fd9a::2")));
    assert_eq!(
        scoped.sessions_for(v6("fd01::9")),
        1,
        "a pool address seen only as a reply destination still counts"
    );
}
