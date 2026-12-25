use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::Identity;
use mdns_sd::ScopedIp;

use super::{AdvertFamilies, LanChange, LanEvent, LanRendezvous, LanRendezvousConfig};

/// Distinct service type per test run so concurrent cargo-test workers
/// on the same machine don't cross-feed each other's adverts via the
/// shared 224.0.0.251 multicast group. The trailing `.local.` is
/// required by RFC 6763 — mdns-sd will reject anything else.
fn isolated_service_type(tag: &str) -> String {
    let rand: u32 = rand::random();
    format!("_fipstest-{tag}-{rand:08x}._udp.local.")
}

fn config_for(service_type: String) -> LanRendezvousConfig {
    LanRendezvousConfig {
        enabled: true,
        service_type,
        scope: None,
    }
}

#[test]
fn scoped_ipv4_advert_becomes_socket_addr() {
    let scoped = ScopedIp::from(IpAddr::V4(Ipv4Addr::new(192, 168, 178, 91)));
    let addr = super::socket_addr_from_scoped_ip(&scoped, 51820);

    assert_eq!(addr, Some(SocketAddr::from(([192, 168, 178, 91], 51820))));
}

#[test]
fn scope_less_ipv6_link_local_advert_is_skipped() {
    let scoped = ScopedIp::from(IpAddr::V6("fe80::32c5:99ff:fea7:5fe9".parse().unwrap()));

    assert!(super::socket_addr_from_scoped_ip(&scoped, 51820).is_none());
}

#[test]
fn non_link_local_ipv6_advert_is_preserved() {
    let scoped = ScopedIp::from(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let addr = super::socket_addr_from_scoped_ip(&scoped, 51820);

    assert_eq!(addr, Some("[::1]:51820".parse().unwrap()));
}

#[test]
fn an_ipv4_record_carries_every_interface_it_arrived_on() {
    let mut scoped = mdns_sd::ScopedIpV4::new(
        Ipv4Addr::new(192, 168, 1, 7),
        mdns_sd::InterfaceId {
            name: "eth0".to_string(),
            index: 2,
        },
    );
    assert_eq!(
        super::arrival_interfaces(&ScopedIp::V4(scoped.clone())),
        vec![2]
    );
    scoped = mdns_sd::ScopedIpV4::new(
        Ipv4Addr::new(192, 168, 1, 7),
        mdns_sd::InterfaceId::default(),
    );
    assert!(super::arrival_interfaces(&ScopedIp::V4(scoped)).is_empty());
    let unscoped = ScopedIp::from(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert!(super::arrival_interfaces(&unscoped).is_empty());
}

async fn wait_for_peer(
    discovery: &LanRendezvous,
    expected_npub: &str,
    timeout: Duration,
) -> Option<super::LanDiscoveredPeer> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        for event in discovery.drain_events().await {
            let LanEvent::Discovered(peer) = event;
            if peer.npub == expected_npub {
                return Some(peer);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// Two LanRendezvous instances on isolated service types — `a` browses
/// only its own type and never sees `b`, and vice versa. Sanity check
/// that the scope-isolation defense works (we'd lose isolation if mdns-
/// sd ever leaked across service types).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_service_types_do_not_cross_feed() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service_a = isolated_service_type("isolated-a");
    let service_b = isolated_service_type("isolated-b");

    let lan_a = LanRendezvous::start(
        &identity_a,
        Some("scope-x".to_string()),
        61001,
        config_for(service_a.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanRendezvous::start(
        &identity_b,
        Some("scope-x".to_string()),
        61002,
        config_for(service_b.clone()),
    )
    .await
    .expect("start b");

    // Give mDNS multicast time to settle, then confirm neither side saw
    // the other (different service type isolates them).
    tokio::time::sleep(Duration::from_secs(2)).await;
    let saw_b_from_a = wait_for_peer(
        &lan_a,
        identity_b.npub().as_str(),
        Duration::from_millis(500),
    )
    .await
    .is_some();
    let saw_a_from_b = wait_for_peer(
        &lan_b,
        identity_a.npub().as_str(),
        Duration::from_millis(500),
    )
    .await
    .is_some();

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    assert!(!saw_b_from_a, "isolated service types must not cross-feed");
    assert!(!saw_a_from_b, "isolated service types must not cross-feed");
}

/// Two LanRendezvous instances on the same service type and the same
/// scope: each should observe the other's advert within a few seconds.
/// Exercises the responder + browser + TXT plumbing end-to-end.
///
/// Ignored by default: relies on multicast-loopback semantics that
/// vary across macOS/Linux/Windows when two `ServiceDaemon` instances
/// run in the same process. Real cross-host LAN deployment exercises
/// the same code path correctly — verify with `cargo test -- --ignored
/// matched_scope_peers_observe_each_other` on a setup where this
/// matters, or via end-to-end integration with two daemons.
#[ignore = "two mDNS daemons in one process depend on the host's multicast loopback; run on a host where it works"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matched_scope_peers_observe_each_other() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service = isolated_service_type("matched");

    let lan_a = LanRendezvous::start(
        &identity_a,
        Some("scope-shared".to_string()),
        61101,
        config_for(service.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanRendezvous::start(
        &identity_b,
        Some("scope-shared".to_string()),
        61102,
        config_for(service.clone()),
    )
    .await
    .expect("start b");

    // Loopback mDNS resolution on macOS/Linux takes a moment.
    let observed_b =
        wait_for_peer(&lan_a, identity_b.npub().as_str(), Duration::from_secs(10)).await;
    let observed_a =
        wait_for_peer(&lan_b, identity_a.npub().as_str(), Duration::from_secs(10)).await;

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    let observed_b = observed_b.expect("a must see b");
    let observed_a = observed_a.expect("b must see a");

    assert_eq!(observed_b.scope.as_deref(), Some("scope-shared"));
    assert_eq!(observed_a.scope.as_deref(), Some("scope-shared"));
    assert_eq!(observed_b.addr.port(), 61102);
    assert_eq!(observed_a.addr.port(), 61101);
}

/// A browse-only instance sees an advertising peer on the same service type
/// and scope, and is not seen by it: it registers no advert.
///
/// Ignored by default for the reason `matched_scope_peers_observe_each_other`
/// is: two `ServiceDaemon` instances in one process rely on multicast
/// loopback, which varies across platforms. Run it with `--ignored` where
/// that works.
#[ignore = "two mDNS daemons in one process depend on the host's multicast loopback; run on a host where it works"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browse_only_instance_sees_an_advertising_peer_and_is_not_seen() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service = isolated_service_type("browse-only");

    let lan_a = LanRendezvous::browse_only(
        &identity_a,
        Some("scope-shared".to_string()),
        AdvertFamilies::BOTH,
        config_for(service.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanRendezvous::start(
        &identity_b,
        Some("scope-shared".to_string()),
        61302,
        config_for(service.clone()),
    )
    .await
    .expect("start b");
    assert_eq!(lan_a.advertised_port(), None);
    assert_eq!(lan_b.advertised_port(), Some(61302));

    let observed_b =
        wait_for_peer(&lan_a, identity_b.npub().as_str(), Duration::from_secs(10)).await;
    let observed_a =
        wait_for_peer(&lan_b, identity_a.npub().as_str(), Duration::from_secs(3)).await;

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    let observed_b = observed_b.expect("a browse-only instance must see the advertising peer");
    assert_eq!(observed_b.addr.port(), 61302);
    assert!(
        observed_a.is_none(),
        "a browse-only instance must not be advertised"
    );
}

/// Different scopes on the same service type must be filtered out by
/// the browser — peer in scope X does not surface to a browser in
/// scope Y, even if both adverts arrive on the same multicast group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_scope_advert_is_filtered() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service = isolated_service_type("cross-scope");

    let lan_a = LanRendezvous::start(
        &identity_a,
        Some("scope-a".to_string()),
        61201,
        config_for(service.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanRendezvous::start(
        &identity_b,
        Some("scope-b".to_string()),
        61202,
        config_for(service.clone()),
    )
    .await
    .expect("start b");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let saw_b = wait_for_peer(
        &lan_a,
        identity_b.npub().as_str(),
        Duration::from_millis(500),
    )
    .await;

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    assert!(saw_b.is_none(), "cross-scope advert must be filtered");
}

/// A resolved advert as mdns-sd hands it to the browser: service host
/// `host`, one IPv4 address, `port`, and the given TXT entries.
fn resolved_advert(
    host: &str,
    addr: &str,
    port: u16,
    txt: &[(&str, &str)],
) -> mdns_sd::ResolvedService {
    let props: std::collections::HashMap<String, String> = txt
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    mdns_sd::ServiceInfo::new(super::SERVICE_TYPE, "evil", host, addr, port, Some(props))
        .expect("valid service info")
        .as_resolved_service()
}

/// The host name a FIPS responder for `npub` registers.
fn fips_host(npub: &str) -> String {
    format!("{}.local.", super::advert_label(npub))
}

/// A sender on one link advertises its own instance whose SRV record names
/// the host of a machine on another of this node's links. mdns-sd resolves
/// that host's address on the other link and reports the advert with it, so
/// the advert must be refused here, before any address is read.
#[test]
fn an_advert_whose_service_host_is_another_machine_yields_no_lan_candidate() {
    let npub = Identity::generate().npub();
    let own = Identity::generate().npub();
    let forged = resolved_advert("printer.local.", "10.2.0.5", 22, &[("npub", &npub)]);
    assert_eq!(
        super::check_advert(&forged, &own, None).unwrap_err(),
        super::AdvertSkip::ForeignHost
    );

    // Control: the same advert naming the advertised node's own host passes.
    let honest = resolved_advert(&fips_host(&npub), "10.2.0.5", 22, &[("npub", &npub)]);
    let fields = super::check_advert(&honest, &own, None).expect("own host passes");
    assert_eq!(fields.npub, npub);
    assert_eq!(fields.port, 22);
}

#[test]
fn an_advert_naming_another_fips_nodes_host_yields_no_lan_candidate() {
    let npub = Identity::generate().npub();
    let other = Identity::generate().npub();
    let own = Identity::generate().npub();
    let advert = resolved_advert(&fips_host(&other), "10.2.0.5", 2121, &[("npub", &npub)]);
    assert_eq!(
        super::check_advert(&advert, &own, None).unwrap_err(),
        super::AdvertSkip::ForeignHost
    );
}

#[test]
fn a_fips_responders_host_name_matches_in_any_case_and_after_a_conflict_rename() {
    let npub = Identity::generate().npub();
    let label = super::advert_label(&npub);
    for host in [
        format!("{label}.local."),
        format!("{label}.local"),
        format!("{label}.local.").to_ascii_uppercase(),
        format!("{label}-2.local."),
        format!("{label}-17.local."),
    ] {
        assert!(super::host_is_advertisers(&host, &npub), "{host}");
    }
    for host in [
        format!("{label}-.local."),
        format!("{label}-x.local."),
        format!("{label}x.local."),
        format!("{label}.example."),
        format!("x{label}.local."),
        "printer.local.".to_string(),
    ] {
        assert!(!super::host_is_advertisers(&host, &npub), "{host}");
    }
    // An npub with no 16-character ASCII prefix names no host.
    assert!(!super::host_is_advertisers(
        "fips-npub1ééé.local.",
        "npub1ééééééé"
    ));
}

#[test]
fn the_advert_checks_keep_their_other_refusals() {
    let npub = Identity::generate().npub();
    let own = Identity::generate().npub();
    let host = fips_host(&npub);
    let no_npub = resolved_advert(&host, "10.2.0.5", 2121, &[("v", "1")]);
    assert_eq!(
        super::check_advert(&no_npub, &own, None).unwrap_err(),
        super::AdvertSkip::NoNpub
    );
    let echo = resolved_advert(&host, "10.2.0.5", 2121, &[("npub", &npub)]);
    assert_eq!(
        super::check_advert(&echo, &npub, None).unwrap_err(),
        super::AdvertSkip::Own
    );
    let scoped = resolved_advert(&host, "10.2.0.5", 2121, &[("npub", &npub), ("scope", "b")]);
    assert!(matches!(
        super::check_advert(&scoped, &own, Some("a")).unwrap_err(),
        super::AdvertSkip::CrossScope { .. }
    ));
    let same_scope = super::check_advert(&scoped, &own, Some("b")).expect("same scope passes");
    assert_eq!(same_scope.scope.as_deref(), Some("b"));
    let no_port = resolved_advert(&host, "10.2.0.5", 0, &[("npub", &npub)]);
    assert_eq!(
        super::check_advert(&no_port, &own, None).unwrap_err(),
        super::AdvertSkip::ZeroPort
    );
}

/// A record whose `v` is present and is not `1` belongs to another protocol
/// version and names no peer to dial (FRC-1301 Section 4.9.3). An empty `v`
/// is present and is not `1`. Mutation: read no version.
#[test]
fn an_advert_of_another_protocol_version_yields_no_lan_candidate() {
    let npub = Identity::generate().npub();
    let own = Identity::generate().npub();
    let host = fips_host(&npub);
    for (key, v) in [("v", "2"), ("v", "0"), ("v", "1.0"), ("v", ""), ("V", "2")] {
        let advert = resolved_advert(&host, "10.2.0.5", 2121, &[("npub", &npub), (key, v)]);
        let checked = super::check_advert(&advert, &own, None);
        assert_eq!(
            checked.err(),
            Some(super::AdvertSkip::Version(v.to_string())),
            "{key}={v:?}"
        );
    }
}

/// An advert of version 1, and one that names no version, are both taken.
#[test]
fn an_advert_of_version_1_or_of_no_stated_version_is_taken() {
    let npub = Identity::generate().npub();
    let own = Identity::generate().npub();
    let host = fips_host(&npub);
    for txt in [
        vec![("npub", npub.as_str()), ("v", "1")],
        vec![("npub", npub.as_str()), ("V", "1")],
        vec![("npub", npub.as_str())],
    ] {
        let advert = resolved_advert(&host, "10.2.0.5", 2121, &txt);
        let fields = super::check_advert(&advert, &own, None).expect("taken");
        assert_eq!(fields.npub, npub, "{txt:?}");
    }
}

/// TXT key names match without regard to ASCII case (FRC-1301 Section
/// 4.9.3), so a sender that writes `NPUB` or `Scope` is read like any other:
/// it is found on its own scope and refused on another.
#[test]
fn an_adverts_txt_keys_are_read_in_any_letter_case() {
    let npub = Identity::generate().npub();
    let own = Identity::generate().npub();
    let host = fips_host(&npub);
    for (npub_key, scope_key) in [("NPUB", "scope"), ("npub", "SCOPE"), ("Npub", "Scope")] {
        let txt = [(npub_key, npub.as_str()), (scope_key, "a")];
        let advert = resolved_advert(&host, "10.2.0.5", 2121, &txt);
        let fields = super::check_advert(&advert, &own, Some("a"))
            .unwrap_or_else(|skip| panic!("{npub_key}, {scope_key}: skipped as {skip:?}"));
        assert_eq!(fields.npub, npub);
        assert_eq!(fields.scope.as_deref(), Some("a"));
        assert_eq!(
            super::check_advert(&advert, &own, Some("b")).unwrap_err(),
            super::AdvertSkip::CrossScope {
                npub: npub.clone(),
                scope: Some("a".to_string()),
            },
            "{npub_key}, {scope_key}"
        );
    }
}

/// A skipped advert's npub comes from the sender's TXT record, and the
/// cross-scope skip line prints its first 16 bytes. A multi-byte character
/// across that cut must not panic the browser's event pump.
#[test]
fn a_cross_scope_advert_with_a_non_ascii_npub_is_logged_without_a_panic() {
    let own = Identity::generate().npub();
    let npub = "npub1aaaaaaaaaa\u{e9}zzzz";
    let advert = resolved_advert(
        "anything.local.",
        "10.2.0.5",
        2121,
        &[("npub", npub), ("scope", "b")],
    );
    let skip = super::check_advert(&advert, &own, Some("a")).unwrap_err();
    assert!(matches!(skip, super::AdvertSkip::CrossScope { .. }));

    let ((), logs) = crate::testutil::capture_logs(|| {
        super::log_skipped_advert(&advert, &skip, Some("a"));
    });
    let lines = logs.lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("npub=npub1aaaaaaaaaa ") && line.contains("cross-scope")),
        "skip line not logged: {lines:?}"
    );
}

/// The browser's host check binds an advert to the 55 bits of the npub its
/// host label carries, no more: an advert under another valid npub sharing a
/// FIPS node's label, naming that node's host, passes it. The node refuses
/// such adverts when the label is a known peer's (`node::tests::lan_label`).
#[test]
fn an_advert_under_another_npub_sharing_a_fips_hosts_label_passes_the_host_check() {
    let target = Identity::generate();
    let mut key = target.pubkey().serialize();
    let twin = (1..=u8::MAX)
        .find_map(|flip| {
            key[31] ^= flip;
            let found = secp256k1::XOnlyPublicKey::from_slice(&key).ok();
            key[31] ^= flip;
            found
        })
        .map(|pk| fips_core::identity::encode_npub(&pk))
        .expect("a valid twin key");
    let target_npub = target.npub();
    assert_ne!(twin, target_npub);
    assert_eq!(
        super::advert_label_of(&twin),
        super::advert_label_of(&target_npub)
    );

    let own = Identity::generate().npub();
    let forged = resolved_advert(
        &fips_host(&target_npub),
        "10.2.0.5",
        2121,
        &[("npub", &twin)],
    );
    let fields = super::check_advert(&forged, &own, None).expect("passes the host check");
    assert_eq!(fields.npub, twin);
}

/// An advert carrying this node's own npub is our own whatever the case of
/// its letters: a node accepts an npub in any case, so an upper- or
/// mixed-case copy of ours names this node, not a peer to dial.
#[test]
fn an_advert_carrying_our_npub_in_another_case_is_skipped_as_our_own() {
    let own = Identity::generate().npub();
    let mixed: String = own
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    for spelling in [own.clone(), own.to_ascii_uppercase(), mixed] {
        let echo = resolved_advert(&fips_host(&own), "10.2.0.5", 2121, &[("npub", &spelling)]);
        let checked = super::check_advert(&echo, &own, None);
        assert!(
            matches!(checked, Err(super::AdvertSkip::Own)),
            "an advert carrying {spelling} passed as a peer's: {checked:?}"
        );
    }
}

/// The advert lists only the address families the UDP socket receives: a
/// peer handed an address of another family would dial it and never be
/// answered. An IPv4 bind, or an IPv4-mapped one, receives IPv4 only; a
/// wildcard `[::]` bind receives both unless `IPV6_V6ONLY` is set (the
/// default under `net.ipv6.bindv6only=1`); an IPv6 bind to one address
/// receives IPv6 only, whatever the option.
/// Mutation: advertise both families for every socket.
#[test]
fn the_advert_lists_the_families_the_udp_socket_receives() {
    let v4_only = AdvertFamilies {
        ipv4: true,
        ipv6: false,
    };
    let v6_only = AdvertFamilies {
        ipv4: false,
        ipv6: true,
    };
    let cases: [(&str, bool, AdvertFamilies); 8] = [
        ("0.0.0.0:2121", false, v4_only),
        ("192.168.1.5:2121", false, v4_only),
        ("[::]:2121", false, AdvertFamilies::BOTH),
        ("[::]:2121", true, v6_only),
        ("[fe80::1%2]:2121", false, v6_only),
        ("[2001:db8::1]:2121", true, v6_only),
        ("[::ffff:192.168.1.5]:2121", false, v4_only),
        ("[::ffff:192.168.1.5]:2121", true, v4_only),
    ];
    for (addr, only_v6, want) in cases {
        let addr: SocketAddr = addr.parse().unwrap();
        assert_eq!(
            AdvertFamilies::of_socket(addr, only_v6),
            want,
            "{addr} with IPV6_V6ONLY={only_v6}"
        );
    }
}

/// What mdns-sd reports when the service `name` resolves to `addrs`, comma
/// separated, for `npub`, with the TXT protocol version `v`.
fn service(name: &str, npub: &str, addrs: &str, v: &str) -> mdns_sd::ServiceEvent {
    let txt = [("npub", npub), ("v", v)]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    let info = mdns_sd::ServiceInfo::new(
        super::SERVICE_TYPE,
        name,
        &fips_host(npub),
        addrs,
        2121,
        Some(txt),
    )
    .expect("valid service info");
    mdns_sd::ServiceEvent::ServiceResolved(Box::new(info.as_resolved_service()))
}

/// What mdns-sd reports when the service `name` goes.
fn removed(name: &str) -> mdns_sd::ServiceEvent {
    let ty = super::SERVICE_TYPE.to_string();
    let full = format!("{name}.{ty}");
    mdns_sd::ServiceEvent::ServiceRemoved(ty, full)
}

/// A browser for a node of its own, in no scope.
fn browser() -> super::Browser {
    super::Browser::new(Identity::generate().npub(), None)
}

/// The addresses found and gone that `events` report, each sorted.
fn split(events: Vec<LanChange>) -> (Vec<String>, Vec<String>) {
    let (mut found, mut lost) = (Vec::new(), Vec::new());
    for event in events {
        match event {
            LanChange::Discovered(peer) => found.push(peer.addr.ip().to_string()),
            LanChange::Gone(gone) => lost.push(gone.addr.ip().to_string()),
        }
    }
    found.sort();
    lost.sort();
    (found, lost)
}

/// The removal of a service names only the service, and the browser gives
/// back each address it had given for it, once. Mutation: log the removal
/// and give nothing.
#[test]
fn a_service_that_goes_gives_each_address_it_gave_as_gone() {
    let npub = Identity::generate().npub();
    let mut b = browser();
    b.take(service("a", &npub, "10.0.0.1,10.0.0.2", "1"));
    let gone = b.take(removed("a"));
    let LanChange::Gone(first) = &gone[0] else {
        panic!("not gone: {gone:?}");
    };
    assert_eq!((first.npub.as_str(), first.addr.port()), (&*npub, 2121));
    let (found, lost) = split(gone);
    assert!(found.is_empty());
    assert_eq!(lost, ["10.0.0.1", "10.0.0.2"]);
    assert!(b.take(removed("a")).is_empty(), "gone is said once");
}

/// `LanEvent` is public, and a program built on this crate may match it with
/// no wildcard arm, as the `let` here does: another variant would stop this
/// test from compiling. So an address gone is no event, and one found is.
#[test]
fn a_public_event_is_an_address_found_and_never_one_gone() {
    let npub = Identity::generate().npub();
    let mut b = browser();
    let mut changes = b.take(service("a", &npub, "10.0.0.1", "1"));
    changes.extend(b.take(removed("a")));
    assert_eq!(changes.len(), 2, "precondition: found, then gone");
    let events: Vec<LanEvent> = changes.into_iter().filter_map(LanChange::event).collect();
    assert_eq!(events.len(), 1, "{events:?}");
    for event in events {
        let LanEvent::Discovered(peer) = event;
        assert_eq!(peer.addr.ip().to_string(), "10.0.0.1");
    }
}

/// One address of several that expires is reported by a new resolve without
/// it, and by no removal: the browser gives it as gone, before what the
/// resolve found. Mutation: read only the removals.
#[test]
fn an_address_a_new_resolve_leaves_out_is_gone() {
    let npub = Identity::generate().npub();
    let mut b = browser();
    b.take(service("a", &npub, "10.0.0.1,10.0.0.2", "1"));
    let events = b.take(service("a", &npub, "10.0.0.2,10.0.0.3", "1"));
    assert!(
        matches!(&events[0], LanChange::Gone(_)),
        "gone comes first: {events:?}"
    );
    let (found, lost) = split(events);
    assert_eq!(lost, ["10.0.0.1"]);
    assert_eq!(found, ["10.0.0.2", "10.0.0.3"]);
}

/// A service that comes to advertise another protocol version, or another
/// npub, no longer gives what it gave.
#[test]
fn a_service_the_node_no_longer_takes_gives_its_addresses_as_gone() {
    let npub = Identity::generate().npub();
    let mut b = browser();
    b.take(service("a", &npub, "10.0.0.1", "1"));
    let (found, lost) = split(b.take(service("a", &npub, "10.0.0.1", "2")));
    assert!(found.is_empty());
    assert_eq!(lost, ["10.0.0.1"], "another version");

    b.take(service("a", &npub, "10.0.0.1", "1"));
    let other = Identity::generate().npub();
    let events = b.take(service("a", &other, "10.0.0.1", "1"));
    assert!(
        matches!(&events[0], LanChange::Gone(gone) if gone.npub == npub),
        "another npub: {events:?}"
    );
}

/// An address two services give for one npub is gone only when neither gives
/// it. Mutation: report it when the first goes.
#[test]
fn an_address_another_service_still_gives_for_the_npub_is_not_gone() {
    let npub = Identity::generate().npub();
    let mut b = browser();
    b.take(service("a", &npub, "10.0.0.1", "1"));
    b.take(service("b", &npub.to_ascii_uppercase(), "10.0.0.1", "1"));
    assert!(b.take(removed("a")).is_empty(), "b gives it");
    assert_eq!(split(b.take(removed("b"))).1, ["10.0.0.1"]);
}

/// Services past the bound are not remembered, and the ones remembered before
/// them stay: the first one's removal still gives its address. Mutations: no
/// bound; displace the oldest.
#[test]
fn a_full_record_of_services_takes_no_more_and_keeps_those_it_has() {
    use super::given::{Given, SERVICES_MAX};
    let at = |n: usize| SocketAddr::from(([10, 0, 0, 1], 1000 + n as u16));
    let mut g = Given::default();
    g.resolved("first", "npub1first", &[at(0)]);
    for n in 1..4 * SERVICES_MAX {
        g.resolved(&format!("s{n}"), "npub1other", &[at(n)]);
    }
    let known = (1..4 * SERVICES_MAX)
        .filter(|n| !g.removed(&format!("s{n}")).is_empty())
        .count();
    assert_eq!(known, SERVICES_MAX - 1);
    assert_eq!(
        g.removed("FIRST"),
        [("npub1first".to_string(), at(0))],
        "a name is one in any letter case"
    );
}

/// Past the addresses remembered for one service, those that stay advertised
/// are not taken for gone because the set came in another order. Mutation:
/// keep the first ones of each resolve.
#[test]
fn a_service_of_too_many_addresses_loses_none_to_their_order() {
    use super::given::{ADDRS_MAX, Given};
    let mut addrs: Vec<SocketAddr> = (0..2 * ADDRS_MAX as u8)
        .map(|n| SocketAddr::from(([10, 0, 0, n], 2121)))
        .collect();
    let mut g = Given::default();
    g.resolved("a", "npub1a", &addrs);
    addrs.reverse();
    assert!(g.resolved("a", "npub1a", &addrs).is_empty());
    let gone = g.removed("a");
    assert_eq!(gone.len(), ADDRS_MAX, "the bound holds");
}
