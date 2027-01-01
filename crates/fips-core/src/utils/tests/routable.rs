use super::*;

/// The advert predicate is the three punch predicates plus the advert's own
/// reserved term. Each row gives the three punch predicates' verdict, taken
/// from the single disjunction the advert filter used before the split, and
/// the reserved term's.
#[test]
fn split_address_predicates_and_the_reserved_term_make_the_advert_predicate() {
    let cases = [
        ("127.0.0.1", true, false),
        ("::1", true, false),
        ("0.0.0.0", true, true),
        ("::", true, false),
        ("224.0.0.1", true, false),
        ("ff02::1", true, false),
        ("255.255.255.255", true, true),
        ("169.254.1.1", true, false),
        ("fe80::1", true, false),
        ("192.0.2.1", true, false),
        ("198.51.100.1", true, false),
        ("203.0.113.1", true, false),
        ("100.64.0.1", true, false),
        ("100.127.255.255", true, false),
        ("100.128.0.1", false, false),
        ("10.0.0.1", true, false),
        ("192.168.1.1", true, false),
        ("172.16.0.1", true, false),
        ("fd00::1", true, false),
        ("8.8.8.8", false, false),
        ("2001:4860:4860::8888", false, false),
        ("0.1.2.3", false, true),
        ("240.0.0.1", false, true),
        ("2001:db8::1", false, true),
        ("198.18.0.1", false, false),
    ];

    for (text, punch, reserved) in cases {
        let ip = text.parse::<IpAddr>().unwrap();
        assert_eq!(
            is_never_punchable_ip(ip) || is_private_ip(ip) || is_doc_ip(ip),
            punch,
            "the split predicates disagree with the old advert filter for {text}"
        );
        assert_eq!(is_reserved_ip(ip), reserved, "reserved term for {text}");
        assert_eq!(
            is_unroutable_direct_advert_ip(ip),
            punch || reserved,
            "unexpected advert verdict for {text}"
        );
    }
}

/// The documentation ranges are held out of the punch filter deliberately, so
/// that the reflexive addresses the traversal tests and lab topologies use as
/// public stand-ins keep working. An advert must still not name one.
#[test]
fn documentation_addresses_are_punchable_but_not_advertisable() {
    let ip = "198.51.100.20".parse::<IpAddr>().unwrap();

    assert!(!is_never_punchable_ip(ip));
    assert!(!is_private_ip(ip));
    assert!(is_unroutable_direct_advert_ip(ip));
}
