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

/// One root network namespace, deleted on drop, with a dummy LAN interface
/// `lan0`, standing in for a gateway host after an unclean exit.
struct HostNetns {
    name: String,
}

impl HostNetns {
    /// Create the namespace and its LAN interface. Needs root.
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let host = Self {
            name: format!("fipsgw-net-{}-{seq}", std::process::id()),
        };
        let ns = host.name.as_str();
        for args in [
            vec!["netns", "add", ns],
            vec!["-n", ns, "link", "set", "lo", "up"],
            vec!["-n", ns, "link", "add", "lan0", "type", "dummy"],
            vec!["-n", ns, "link", "set", "lan0", "up"],
        ] {
            crate::testutil::run_ok("ip", &args);
        }
        host
    }

    /// Run `ip` with `args` inside the namespace and panic unless it succeeds.
    fn ip(&self, args: &[&str]) {
        let mut all = vec!["-n", self.name.as_str()];
        all.extend_from_slice(args);
        crate::testutil::run_ok("ip", &all);
    }

    /// The stdout of `ip -n <ns> <args>`.
    fn show(&self, args: &[&str]) -> String {
        let out = std::process::Command::new("ip")
            .args(["-n", self.name.as_str()])
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Run a gateway start and clean stop of the pool route and proxy NDP
    /// set-up inside the namespace: the route added, then cleaned up.
    fn start_and_stop(&self) {
        crate::testutil::in_netns(&self.name, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut setup = NetSetup::new("lan0".to_string(), "fd01::/112".to_string());
                setup.add_pool_route().await.unwrap();
                setup.cleanup().await;
            });
        });
    }
}

impl Drop for HostNetns {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", self.name.as_str()])
            .status();
    }
}

/// A pool route left by an unclean exit is found by the next start, and that
/// start's clean stop removes it, so the host no longer claims the pool.
///
/// Needs root (a network namespace): build with `cargo test --lib --no-run`
/// and run the test binary under `sudo` with `--ignored`.
#[test]
#[ignore = "needs root: creates a network namespace"]
fn a_pool_route_left_by_an_unclean_exit_is_removed_by_the_next_clean_stop() {
    let host = HostNetns::new();
    host.ip(&["-6", "route", "add", "local", "fd01::/112", "dev", "lo"]);
    assert!(
        host.show(&["-6", "route", "show", "table", "local"])
            .contains("fd01::/112"),
        "the left-over route is in place"
    );

    host.start_and_stop();

    let local = host.show(&["-6", "route", "show", "table", "local"]);
    assert!(
        !local.contains("fd01::/112"),
        "the pool route outlived a clean stop:\n{local}"
    );
}

/// Proxy NDP entries inside the pool left by an unclean exit are removed by
/// the next clean stop, and an entry outside the pool is left alone.
///
/// Needs root (a network namespace).
#[test]
#[ignore = "needs root: creates a network namespace"]
fn proxy_entries_in_the_pool_left_by_an_unclean_exit_are_removed_and_others_kept() {
    let host = HostNetns::new();
    host.ip(&["-6", "neigh", "add", "proxy", "fd01::7", "dev", "lan0"]);
    host.ip(&["-6", "neigh", "add", "proxy", "2001:db8::7", "dev", "lan0"]);

    host.start_and_stop();

    let proxies = host.show(&["-6", "neigh", "show", "proxy", "dev", "lan0"]);
    assert!(
        !proxies.contains("fd01::7"),
        "a pool proxy entry outlived a clean stop:\n{proxies}"
    );
    assert!(
        proxies.contains("2001:db8::7"),
        "a proxy entry outside the pool was removed:\n{proxies}"
    );
}

/// A start's sweep removes proxy NDP entries in the pool left by an earlier
/// run before any address is issued, and keeps entries outside the pool.
///
/// Needs root (a network namespace).
#[test]
#[ignore = "needs root: creates a network namespace"]
fn the_start_sweep_removes_proxy_entries_in_the_pool_and_keeps_others() {
    let host = HostNetns::new();
    for addr in ["fd01::7", "fd01::ffff", "fd02::7", "2001:db8::7"] {
        host.ip(&["-6", "neigh", "add", "proxy", addr, "dev", "lan0"]);
    }

    let removed = crate::testutil::in_netns(&host.name, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut setup = NetSetup::new("lan0".to_string(), "fd01::/112".to_string());
            setup.sweep_proxy().await
        })
    });

    assert_eq!(removed, 2);
    let proxies = host.show(&["-6", "neigh", "show", "proxy", "dev", "lan0"]);
    let left = proxy_addrs(&proxies);
    let addr = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    assert_eq!(
        left.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        [addr("fd02::7"), addr("2001:db8::7")].into_iter().collect(),
        "{proxies}"
    );
}

/// Write an `ip` stand-in into `dir` that sleeps `delay` seconds before a
/// proxy NDP add and then runs the real `ip`, so an add is still running
/// when a stop's bound runs out.
fn slow_proxy_add(dir: &std::path::Path, delay: &str) -> std::path::PathBuf {
    let program = dir.join("ip");
    crate::testutil::write_script(
        &program,
        &format!(
            "#!/bin/sh\ncase \"$*\" in *neigh*add*proxy*) sleep {delay} ;; esac\nexec ip \"$@\"\n"
        ),
    );
    program
}

/// Queue adding the proxy entry for `addr`, its NAT rules already in place.
fn queue_add(neighbours: &mut Neighbours, addr: Ipv6Addr) {
    let (applied, rules) = tokio::sync::oneshot::channel();
    applied.send(()).unwrap();
    let (ready, _confirmed) = tokio::sync::watch::channel(false);
    neighbours.add(addr, rules, ready);
}

/// Run `queue` against a `Neighbours` whose adds outlast the stop bound,
/// then stop as the gateway does: finish at the bound, then the cleanup
/// sweep. The runtime stays up for `linger` after the sweep, as it does
/// while the NAT worker stops. Returns how many changes were abandoned and
/// the proxy entries listed once the runtime is gone.
fn stop_with_slow_adds(
    host: &HostNetns,
    queue: impl FnOnce(&mut Neighbours) + Send + 'static,
    linger: Duration,
) -> (usize, String) {
    let dir = tempfile::tempdir().unwrap();
    let program = slow_proxy_add(dir.path(), "1.5");
    let abandoned = crate::testutil::in_netns(&host.name, move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
            queue(&mut neighbours);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let abandoned = neighbours
                .finish(crate::gateway::shutdown::STOP_TIMEOUT)
                .await;
            let mut setup = NetSetup::new("lan0".to_string(), "fd01::/112".to_string());
            setup.cleanup().await;
            tokio::time::sleep(linger).await;
            abandoned
        })
    });
    std::thread::sleep(Duration::from_secs(2));
    (
        abandoned,
        host.show(&["-6", "neigh", "show", "proxy", "dev", "lan0"]),
    )
}

/// A proxy NDP add still running when the stop bound runs out is stopped
/// with it, so it cannot land after the cleanup sweep and outlive the stop.
///
/// Needs root (a network namespace).
#[test]
#[ignore = "needs root: creates a network namespace"]
fn a_proxy_add_abandoned_at_the_stop_bound_does_not_land_after_the_cleanup_sweep() {
    let host = HostNetns::new();
    let (abandoned, proxies) = stop_with_slow_adds(
        &host,
        |neighbours| queue_add(neighbours, "fd01::9".parse().unwrap()),
        Duration::ZERO,
    );
    assert!(
        !proxies.contains("fd01::9"),
        "an abandoned proxy add landed after the cleanup sweep:\n{proxies}"
    );
    assert_eq!(abandoned, 1);
}

/// Abandoning the latest change to an address abandons the earlier changes
/// it was queued behind, so none of them lands after the cleanup sweep while
/// the gateway is still stopping.
///
/// Needs root (a network namespace).
#[test]
#[ignore = "needs root: creates a network namespace"]
fn abandoning_a_chain_of_changes_to_one_address_stops_every_change_in_it() {
    let host = HostNetns::new();
    let (abandoned, proxies) = stop_with_slow_adds(
        &host,
        |neighbours| {
            let addr = "fd01::9".parse().unwrap();
            queue_add(neighbours, addr);
            neighbours.remove(addr);
        },
        Duration::from_secs(2),
    );
    assert!(
        !proxies.contains("fd01::9"),
        "an earlier change in an abandoned chain landed after the cleanup sweep:\n{proxies}"
    );
    assert_eq!(abandoned, 2);
}

/// `ip -6 neigh show proxy dev <lan>` lists one address per line; with no
/// `dev` filter the line names the interface too.
#[test]
fn the_proxy_listing_yields_the_address_that_starts_each_line() {
    let output = "2001:db8::7 proxy \nfd01::7 proxy \nfd01::8 dev lan0 proxy \n\n";
    let addr = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    assert_eq!(
        proxy_addrs(output),
        [addr("2001:db8::7"), addr("fd01::7"), addr("fd01::8")]
    );
    assert!(proxy_addrs("").is_empty());
    assert!(proxy_addrs("garbage line\n").is_empty());
}

/// The sweep's prefix test: inside the pool and outside it, a whole-space
/// prefix, and prefixes that do not parse.
#[test]
fn an_address_is_in_a_cidr_when_its_prefix_bits_match() {
    let addr = |s: &str| s.parse::<Ipv6Addr>().unwrap();
    assert!(in_cidr(addr("fd01::7"), "fd01::/112"));
    assert!(in_cidr(addr("fd01::ffff"), "fd01::/112"));
    assert!(!in_cidr(addr("fd01::1:0"), "fd01::/112"));
    assert!(!in_cidr(addr("fd02::7"), "fd01::/112"));
    assert!(in_cidr(addr("fd01::7"), "fd01::5/112"), "host bits set");
    assert!(in_cidr(addr("2001:db8::1"), "::/0"));
    assert!(in_cidr(addr("fd01::7"), "fd01::7/128"));
    assert!(!in_cidr(addr("fd01::8"), "fd01::7/128"));
    for bad in ["fd01::", "fd01::/129", "nonsense/112", "fd01::/x"] {
        assert!(!in_cidr(addr("fd01::7"), bad), "{bad}");
    }
}

/// The interface lookup finds loopback, fails for a name no interface has,
/// and refuses a name holding a NUL byte instead of panicking on it.
#[test]
fn the_interface_index_is_found_by_name_and_a_bad_name_fails() {
    let lo = iface_index("lo").expect("every network namespace has lo");
    assert!(lo > 0, "lo has index {lo}");
    assert!(
        iface_index("nosuchiface0").is_err(),
        "a name no interface has was found"
    );
    let nul = iface_index("lo\0x").expect_err("a name holding a NUL was looked up");
    assert_eq!(nul.kind(), std::io::ErrorKind::InvalidInput);
}
