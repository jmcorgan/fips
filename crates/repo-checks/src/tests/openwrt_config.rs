//! The configuration the OpenWrt package ships, parsed as the daemon parses it.

use fips::Config;

/// The fips.yaml shipped in the OpenWrt package must keep parsing as the
/// config schema evolves, and must keep the absence policy it depends on.
///
/// The 802.11s mesh backhaul entries
/// (docs/how-to/set-up-80211s-mesh-backhaul.md) and the open-access SSID
/// entries (docs/how-to/set-up-open-access-ssid.md) ship **enabled** — one
/// per radio, so dual-band routers can run either on both bands — and
/// marked `optional: true`. They used to ship commented out, with
/// `fips-mesh-setup`/`fips-ap-setup` uncommenting the matching block; that
/// was a workaround for a transport whose missing interface was skipped
/// for the life of the process. The daemon now waits for the interface and
/// binds it when it appears, and `optional: true` is what keeps a stock
/// install that never runs those helpers quiet and un-`Degraded` about a
/// radio it was never going to have.
#[test]
fn shipped_openwrt_config_parses() {
    let yaml = include_str!("../../../../packaging/openwrt-ipk/files/etc/fips/fips.yaml");
    let config: Config = serde_yaml::from_str(yaml).expect("shipped OpenWrt fips.yaml");

    let eth = |name: &str| {
        config
            .transports
            .ethernet
            .iter()
            .find(|(n, _)| *n == Some(name))
            .map(|(_, cfg)| cfg.clone())
    };

    // The interfaces the setup helpers create: present, bound to the right
    // netdev, and optional. A regression to `optional: false` here would
    // report every stock router `Degraded` for a mesh it never configured.
    for (name, interface) in [
        ("mesh0", "fips-mesh0"),
        ("mesh1", "fips-mesh1"),
        ("ap0", "fips-ap0"),
        ("ap1", "fips-ap1"),
    ] {
        let cfg = eth(name).unwrap_or_else(|| panic!("{name} entry missing from fips.yaml"));
        assert_eq!(cfg.interface, interface, "{name} binds the wrong netdev");
        assert!(cfg.optional(), "{name} must ship optional");
    }

    // `phy0-sta0` only exists while a radio is in station mode.
    assert!(
        eth("wwan").expect("wwan entry").optional(),
        "wwan must ship optional"
    );

    // The wired ports exist on every supported board, so their absence is
    // a real fault and must stay loud. Marking these optional too would
    // make the whole ethernet block silent, which is the failure mode the
    // presence mechanism exists to stop hiding.
    for name in ["wan", "lan"] {
        assert!(
            !eth(name).expect("wired entry").optional(),
            "{name} must stay required"
        );
    }
}
