//! Tests of how the gateway reads the proxy NDP sysctls.

use super::*;

/// A sysctl tree under a temporary directory with `all/proxy_ndp` set to
/// `all` and `<lan>/proxy_ndp` to `lan`; `None` leaves the file out.
fn conf_tree(all: Option<&str>, lan: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, value) in [("all", all), ("br-lan", lan)] {
        std::fs::create_dir_all(dir.path().join(name)).unwrap();
        if let Some(value) = value {
            std::fs::write(
                dir.path().join(name).join("proxy_ndp"),
                format!("{value}\n"),
            )
            .unwrap();
        }
    }
    dir
}

/// Proxy NDP counts as on when either the `all` or the LAN interface's own
/// sysctl is set, off when both read zero, and unknown when neither reads.
#[test]
fn proxy_ndp_is_on_when_all_or_the_lan_interface_sets_it() {
    let cases = [
        (Some("0"), Some("0"), Some(false)),
        (Some("1"), Some("0"), Some(true)),
        (Some("0"), Some("1"), Some(true)),
        (None, Some("1"), Some(true)),
        (Some("0"), None, Some(false)),
        (None, None, None),
    ];
    for (all, lan, expected) in cases {
        let tree = conf_tree(all, lan);
        assert_eq!(
            proxy_on(tree.path(), "br-lan"),
            expected,
            "all {all:?}, br-lan {lan:?}"
        );
    }
}

/// The interface is read from the word after `dev` in `ip -6 route get`'s
/// answer, for a route into the mesh, a LAN route and a local one.
#[test]
fn the_route_interface_is_the_word_after_dev() {
    let cases = [
        (
            "fd99::5 from :: dev fips0 src fd77::1 metric 1024 pref medium\n",
            Some("fips0"),
        ),
        (
            "2001:db8:5::2 from :: dev lan0 proto kernel src 2001:db8:5::1 metric 256 pref medium\n",
            Some("lan0"),
        ),
        (
            "local ::1 dev lo table local proto kernel src ::1 metric 0 pref medium\n",
            Some("lo"),
        ),
        ("unreachable fd99::5 from :: proto kernel\n", None),
        ("", None),
    ];
    for (output, expected) in cases {
        assert_eq!(route_dev(output).as_deref(), expected, "{output:?}");
    }
}
