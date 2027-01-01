use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("an address")
}

#[test]
fn inbound_sources_are_ipv4_addresses_and_ipv6_slash_64s() {
    assert_ne!(source_of(ip("10.0.0.1")), source_of(ip("10.0.0.2")));
    assert_eq!(source_of(ip("::ffff:10.0.0.1")), ip("10.0.0.1"));
    assert_eq!(
        source_of(ip("2001:db8:1:2::1")),
        source_of(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")),
        "one /64 is one source"
    );
    assert_ne!(
        source_of(ip("2001:db8:1:2::1")),
        source_of(ip("2001:db8:1:3::1")),
        "neighbouring /64s are different sources"
    );
    assert_eq!(source_of(ip("2001:db8:1:2::1")), ip("2001:db8:1:2::"));
}

#[test]
fn a_transports_own_cap_wins_over_the_nodes_and_the_nodes_over_the_default() {
    assert_eq!(
        [
            max_inbound(Some(64), Some(512), 256),
            max_inbound(Some(1024), Some(512), 256),
            max_inbound(None, Some(512), 256),
            max_inbound(None, None, 256),
        ],
        [64, 1024, 512, 256],
        "defect: the cap that applies"
    );
}

#[test]
fn a_read_waits_the_first_frame_deadline_until_a_frame_came_and_the_idle_one_after() {
    let deadline = InboundDeadline {
        first_frame: Duration::from_secs(3),
        idle: Duration::from_secs(7),
    };
    assert_eq!(
        [true, false].map(|first| (deadline.for_read(first), InboundDeadline::phase(first))),
        [
            (Duration::from_secs(3), "first-frame"),
            (Duration::from_secs(7), "idle"),
        ],
        "defect: the deadline of a read and its name in the log"
    );
}

#[test]
fn a_host_that_gives_no_deadlines_has_30_s_for_a_first_frame_and_64_s_for_a_later_one() {
    let deadline = InboundDeadline::default();
    assert_eq!(
        [true, false].map(|first| deadline.for_read(first)),
        [Duration::from_secs(30), Duration::from_secs(64)],
        "defect: the deadlines of the first and of a later frame"
    );
}
