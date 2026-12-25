//! Tests for `Config::apply_floors` (`floors.rs`): a value outside its bound
//! runs at the bound with one warning naming the key, the configured value
//! and the value used; a value bounded only for some uses is kept, with the
//! same warning naming the value used there; a value inside its bound, and
//! the shipped defaults, are kept without a warning. The bloom filter cap,
//! a float, and the lookup retry ladder, a list, have their own tests at the
//! end.

use super::*;
use crate::testutil::{capture_logs, log_field};

/// One bounded key, with values outside and inside its bound.
struct Case {
    /// The key as the warning names it.
    key: &'static str,
    /// The warning's message.
    message: &'static str,
    /// The value used where the bound applies, when the configured one is
    /// outside it.
    used: u64,
    /// Configured values outside the bound.
    outside: &'static [u64],
    /// Configured values the node runs with as given.
    inside: &'static [u64],
    /// Write the key in a configuration.
    set: fn(&mut Config, u64),
    /// Read the key from a configuration.
    get: fn(&Config) -> u64,
}

/// Every key `apply_floors` changes.
const CASES: &[Case] = &[
    Case {
        key: "node.link_dead_timeout_secs",
        message: "configured value is below the 30 s a link must stay silent before it is declared dead; running at 30 s",
        used: 30,
        outside: &[0, 3, 29],
        inside: &[30, 31, 300],
        set: |c, v| c.node.link_dead_timeout_secs = v,
        get: |c| c.node.link_dead_timeout_secs,
    },
    Case {
        key: "node.cache.coord_ttl_secs",
        message: "configured value is below the 300 s least lifetime of a coordinate cache entry; running at 300 s",
        used: 300,
        outside: &[0, 10, 299],
        inside: &[300, 301, 3_600],
        set: |c, v| c.node.cache.coord_ttl_secs = v,
        get: |c| c.node.cache.coord_ttl_secs,
    },
    Case {
        key: "node.bloom.update_debounce_ms",
        message: "configured value is below the 500 ms send interval; running at 500 ms",
        used: 500,
        outside: &[0, 100, 499],
        inside: &[500, 501, 60_000],
        set: |c, v| c.node.bloom.update_debounce_ms = v,
        get: |c| c.node.bloom.update_debounce_ms,
    },
    Case {
        key: "node.rendezvous.nostr.signal_ttl_secs",
        message: "configured value is below the 120 s least lifetime of a traversal signal; running at 120 s",
        used: 120,
        outside: &[0, 45, 119],
        inside: &[120, 179],
        set: |c, v| c.node.rendezvous.nostr.signal_ttl_secs = v,
        get: |c| c.node.rendezvous.nostr.signal_ttl_secs,
    },
    Case {
        key: "node.rendezvous.nostr.attempt_timeout_secs",
        message: "configured value is below the 10 s least punch attempt timeout; running at 10 s",
        used: 10,
        outside: &[0, 6, 9],
        inside: &[10, 11],
        set: |c, v| c.node.rendezvous.nostr.attempt_timeout_secs = v,
        get: |c| c.node.rendezvous.nostr.attempt_timeout_secs,
    },
    Case {
        key: "node.rendezvous.nostr.max_concurrent_incoming_offers",
        message: "configured value is below the 16 traversal offers a node must handle at once; running at 16",
        used: 16,
        outside: &[0, 15],
        inside: &[16, 17],
        set: |c, v| c.node.rendezvous.nostr.max_concurrent_incoming_offers = v as usize,
        get: |c| c.node.rendezvous.nostr.max_concurrent_incoming_offers as u64,
    },
    Case {
        key: "node.rendezvous.nostr.max_concurrent_offers_per_npub",
        message: "configured value is below the 4 traversal offers a node must handle at once from one sender; running at 4",
        used: 4,
        outside: &[0, 1, 3],
        inside: &[4, 5],
        set: |c, v| c.node.rendezvous.nostr.max_concurrent_offers_per_npub = v as usize,
        get: |c| c.node.rendezvous.nostr.max_concurrent_offers_per_npub as u64,
    },
    Case {
        key: "node.lookup.recent_expiry_secs",
        message: "configured value is below the 10 s a lookup request must be remembered for; running at 10 s",
        used: 10,
        outside: &[0, 1, 9],
        inside: &[10, 11, 60],
        set: |c, v| c.node.lookup.recent_expiry_secs = v,
        get: |c| c.node.lookup.recent_expiry_secs,
    },
    Case {
        key: "node.lookup.forward_min_interval_secs",
        message: "configured value is above the 2 s within which a repeated lookup may be refused; running at 2 s",
        used: 2,
        outside: &[3, 5],
        inside: &[2],
        set: |c, v| c.node.lookup.forward_min_interval_secs = v,
        get: |c| c.node.lookup.forward_min_interval_secs,
    },
    Case {
        key: "node.session.idle_timeout_secs",
        message: "configured value is below the 90 s an idle session must be held; running at 90 s",
        used: 90,
        outside: &[1, 45, 89],
        inside: &[0, 90, 300],
        set: |c, v| c.node.session.idle_timeout_secs = v,
        get: |c| c.node.session.idle_timeout_secs,
    },
    Case {
        key: "node.mmp.owd_window_size",
        message: "configured value is below the 2 samples a slope needs; running at 2",
        used: 2,
        outside: &[0, 1],
        inside: &[2, 32, 4_096],
        set: |c, v| c.node.mmp.owd_window_size = v as usize,
        get: |c| c.node.mmp.owd_window_size as u64,
    },
    Case {
        key: "node.mmp.owd_window_size",
        message: "configured value is above the 4096-sample cap; running at 4096",
        used: 4_096,
        outside: &[4_097, 1_000_000],
        inside: &[2, 32, 4_096],
        set: |c, v| c.node.mmp.owd_window_size = v as usize,
        get: |c| c.node.mmp.owd_window_size as u64,
    },
    Case {
        key: "node.session_mmp.owd_window_size",
        message: "configured value is below the 2 samples a slope needs; running at 2",
        used: 2,
        outside: &[0, 1],
        inside: &[2, 32, 4_096],
        set: |c, v| c.node.session_mmp.owd_window_size = v as usize,
        get: |c| c.node.session_mmp.owd_window_size as u64,
    },
    Case {
        key: "node.session_mmp.owd_window_size",
        message: "configured value is above the 4096-sample cap; running at 4096",
        used: 4_096,
        outside: &[4_097, 1_000_000],
        inside: &[2, 32, 4_096],
        set: |c, v| c.node.session_mmp.owd_window_size = v as usize,
        get: |c| c.node.session_mmp.owd_window_size as u64,
    },
];

/// Every key `apply_floors` keeps and warns about, its bound applying only
/// where it is used.
const CAPPED: &[Case] = &[
    Case {
        key: "node.rate_limit.handshake_max_resends",
        message: "configured value is above the 5 msg1 resends allowed to a handshake an mDNS advert directs at a node not configured to dial; those handshakes resend at most 5 times",
        used: 5,
        outside: &[6, 10],
        inside: &[0, 5],
        set: |c, v| c.node.rate_limit.handshake_max_resends = v as u32,
        get: |c| u64::from(c.node.rate_limit.handshake_max_resends),
    },
    Case {
        key: "node.rate_limit.handshake_timeout_secs",
        message: "configured value is above the 30 s a link rekey attempt may run; link rekey attempts end within 30 s",
        used: 30,
        outside: &[31, 60],
        inside: &[10, 30],
        set: |c, v| c.node.rate_limit.handshake_timeout_secs = v,
        get: |c| c.node.rate_limit.handshake_timeout_secs,
    },
];

/// Assert that `logs` holds exactly one warning, `case`'s, with target
/// `fips::config` and fields naming the key, `configured` and the value used.
fn assert_one_warning(case: &Case, configured: u64, logs: &crate::testutil::LogCapture) {
    assert_eq!(
        logs.warnings().len(),
        1,
        "{} = {configured}: one warning, got {:?}",
        case.key,
        logs.lines()
    );
    assert_eq!(
        logs.targets(case.message),
        vec!["fips::config"],
        "{} = {configured}: the warning's message and target, got {:?}",
        case.key,
        logs.lines()
    );
    let line = logs.line(case.message).unwrap();
    let key = format!("{:?}", case.key);
    assert_eq!(log_field(&line, "key"), Some(key.as_str()), "{line}");
    let configured = configured.to_string();
    assert_eq!(
        log_field(&line, "configured"),
        Some(configured.as_str()),
        "{line}"
    );
    let used = case.used.to_string();
    assert_eq!(log_field(&line, "used"), Some(used.as_str()), "{line}");
}

/// The default configuration with `case`'s key set to `value`, after
/// `apply_floors`, and the log it wrote.
fn floored(case: &Case, value: u64) -> (Config, crate::testutil::LogCapture) {
    let mut config = Config::default();
    (case.set)(&mut config, value);
    capture_logs(|| {
        config.apply_floors();
        config
    })
}

#[test]
fn a_value_outside_its_bound_runs_at_the_bound_with_one_warning_naming_the_key_the_configured_value_and_the_value_used()
 {
    for case in CASES {
        for &value in case.outside {
            let (config, logs) = floored(case, value);
            assert_eq!(
                (case.get)(&config),
                case.used,
                "{} = {value} was kept",
                case.key
            );
            assert_one_warning(case, value, &logs);
        }
    }
}

#[test]
fn a_value_above_a_bound_that_applies_only_to_some_uses_is_kept_with_one_warning_naming_the_value_used_there()
 {
    for case in CAPPED {
        for &value in case.outside {
            let (config, logs) = floored(case, value);
            assert_eq!(
                (case.get)(&config),
                value,
                "{} = {value} was changed",
                case.key
            );
            assert_one_warning(case, value, &logs);
        }
    }
}

#[test]
fn a_forward_interval_below_2_s_is_kept_with_one_warning_naming_it_as_the_value_used() {
    for interval in [0, 1] {
        let mut config = Config::default();
        config.node.lookup.forward_min_interval_secs = interval;
        let (config, logs) = capture_logs(|| {
            config.apply_floors();
            config
        });
        assert_eq!(config.node.lookup.forward_min_interval_secs, interval);
        let warnings = logs.warnings();
        assert_eq!(warnings.len(), 1, "{interval}: {warnings:?}");
        let line = &warnings[0];
        let interval = interval.to_string();
        for (field, value) in [
            ("key", "\"node.lookup.forward_min_interval_secs\""),
            ("configured", interval.as_str()),
            ("used", interval.as_str()),
        ] {
            assert_eq!(log_field(line, field), Some(value), "{line}");
        }
    }
}

#[test]
fn a_value_inside_its_bound_is_kept_without_a_warning() {
    for case in CASES.iter().chain(CAPPED) {
        for &value in case.inside {
            let (config, logs) = floored(case, value);
            assert_eq!((case.get)(&config), value, "{} = {value}", case.key);
            assert!(
                logs.warnings().is_empty(),
                "{} = {value} warned: {:?}",
                case.key,
                logs.lines()
            );
        }
    }
}

#[test]
fn the_default_configuration_is_inside_every_bound_and_logs_nothing() {
    let ((), logs) = capture_logs(|| Config::default().apply_floors());
    assert!(logs.lines().is_empty(), "{:?}", logs.lines());
}

#[test]
fn applying_the_floors_a_second_time_changes_and_logs_nothing() {
    let mut config = Config::default();
    for case in CASES {
        (case.set)(&mut config, case.outside[0]);
    }
    config.apply_floors();
    let once = config.to_yaml().unwrap();
    let (again, logs) = capture_logs(|| {
        config.apply_floors();
        config
    });
    assert_eq!(again.to_yaml().unwrap(), once);
    assert!(logs.lines().is_empty(), "{:?}", logs.lines());
}

#[test]
fn a_node_built_with_a_given_identity_runs_with_the_floors_applied() {
    // One node per case: a key bounded on both sides has a case for each
    // bound, and a configuration holds only one value for it.
    for case in CASES {
        let mut config = Config::default();
        (case.set)(&mut config, case.outside[0]);
        let node = crate::node::Node::with_identity(crate::Identity::generate(), config)
            .expect("the node is built");
        assert_eq!((case.get)(node.config()), case.used, "{}", case.key);
    }
}

#[test]
fn the_test_only_coord_ttl_key_is_written_back_only_when_set() {
    let yaml = Config::default().to_yaml().unwrap();
    assert!(
        !yaml.contains("test_coord_ttl_secs"),
        "the default configuration names the test-only key: {yaml}"
    );
    let mut config = Config::default();
    config.node.cache.test_ttl = Some(10);
    let yaml = config.to_yaml().unwrap();
    let back: Config = serde_yaml::from_str(&yaml).unwrap();
    assert_eq!(back.node.cache.test_ttl, Some(10), "{yaml}");
}

#[test]
fn a_test_only_coord_ttl_key_survives_layering_through_load_from_paths_and_load_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let first = dir.path().join("0.yaml");
    let second = dir.path().join("1.yaml");
    std::fs::write(
        &first,
        "transports:\n  udp: {}\nnode:\n  cache:\n    test_coord_ttl_secs: 10\n",
    )
    .unwrap();
    std::fs::write(&second, "node:\n  cache:\n    coord_size: 1000\n").unwrap();

    let (layered, _) = Config::load_from_paths(&[first.clone(), second]).expect("the files load");
    assert_eq!(layered.node.cache.test_ttl, Some(10));
    assert_eq!(layered.node.cache.coord_size, 1000);

    let single = Config::load_file(&first).expect("the file loads");
    assert_eq!(single.node.cache.test_ttl, Some(10));
}

#[test]
fn a_test_only_coord_ttl_key_is_used_by_coord_ttl_only_in_a_test_overrides_build() {
    let mut cache = crate::config::CacheConfig::default();
    assert_eq!(cache.coord_ttl(), cache.coord_ttl_secs, "unset");
    cache.test_ttl = Some(10);
    let expected = if cfg!(feature = "test-overrides") {
        10
    } else {
        300
    };
    assert_eq!(cache.coord_ttl(), expected, "test_coord_ttl_secs: 10");
}

#[test]
fn applying_the_floors_with_the_test_only_coord_ttl_key_set_keeps_it_and_warns_on_every_call() {
    let mut config = Config::default();
    config.node.cache.test_ttl = Some(10);
    let message = if cfg!(feature = "test-overrides") {
        "test-only key honoured by this test-overrides build; coordinate cache entries expire at this lifetime, whatever the 300 s floor"
    } else {
        "test-only key, honoured only by a build with the test-overrides feature; ignored"
    };
    for call in 0..2 {
        let (again, logs) = capture_logs(|| {
            config.apply_floors();
            config
        });
        config = again;
        assert_eq!(config.node.cache.test_ttl, Some(10), "call {call}");
        assert_eq!(config.node.cache.coord_ttl_secs, 300, "call {call}");
        assert_eq!(
            logs.targets(message),
            vec!["fips::config"],
            "call {call}: {:?}",
            logs.lines()
        );
        assert_eq!(logs.warnings().len(), 1, "call {call}: {:?}", logs.lines());
    }
}

/// The warning `apply_floors` logs when it replaces `node.bloom.max_inbound_fpr`.
const FPR_MESSAGE: &str =
    "configured value is outside the [0.20, 1.0) range of an inbound filter cap; running at 0.20";

/// Assert that a configured `node.bloom.max_inbound_fpr` of `cap` runs as
/// 0.20 with one warning naming the key, `cap` and 0.20.
fn assert_cap_floored(cap: f64) {
    let mut config = Config::default();
    config.node.bloom.max_inbound_fpr = cap;
    let (config, logs) = capture_logs(|| {
        config.apply_floors();
        config
    });
    assert_eq!(config.node.bloom.max_inbound_fpr, ACCEPT_FPR_CAP, "{cap}");
    assert_eq!(logs.warnings().len(), 1, "{cap}: {:?}", logs.lines());
    assert_eq!(
        logs.targets(FPR_MESSAGE),
        vec!["fips::config"],
        "{cap}: the warning's message and target, got {:?}",
        logs.lines()
    );
    let line = logs.line(FPR_MESSAGE).unwrap();
    assert_eq!(
        log_field(&line, "key"),
        Some("\"node.bloom.max_inbound_fpr\""),
        "{line}"
    );
    let configured = cap.to_string();
    assert_eq!(
        log_field(&line, "configured"),
        Some(configured.as_str()),
        "{line}"
    );
    assert_eq!(log_field(&line, "used"), Some("0.2"), "{line}");
}

#[test]
fn a_bloom_max_inbound_fpr_below_the_0_20_floor_runs_at_0_20_with_one_warning_naming_the_key() {
    // A cap below 0.20 discards the filters of conformant peers; 0 or a
    // negative cap discards every filter (FRC-1402 Section 4.7.1).
    for cap in [0.10, 0.0, 0.199, -0.1, f64::NEG_INFINITY] {
        assert_cap_floored(cap);
    }
}

#[test]
fn a_bloom_max_inbound_fpr_that_turns_the_cap_off_falls_back_to_the_0_20_default_with_one_warning()
{
    // At 1.0 or above, or NaN, the cap never fires and the poisoning check
    // is off.
    assert_eq!(
        Config::default().node.bloom.max_inbound_fpr,
        ACCEPT_FPR_CAP,
        "the fallback is the default"
    );
    for cap in [1.0, 1.5, f64::INFINITY, f64::NAN] {
        assert_cap_floored(cap);
    }
}

#[test]
fn a_bloom_max_inbound_fpr_at_or_above_0_20_and_below_1_0_is_left_alone_without_a_warning() {
    for cap in [0.20, 0.30, 0.99] {
        let mut config = Config::default();
        config.node.bloom.max_inbound_fpr = cap;
        let (config, logs) = capture_logs(|| {
            config.apply_floors();
            config
        });
        assert_eq!(config.node.bloom.max_inbound_fpr.to_bits(), cap.to_bits());
        assert!(logs.warnings().is_empty(), "{cap}: {:?}", logs.lines());
    }
}

#[test]
fn both_bloom_settings_below_their_floors_give_one_warning_each() {
    let mut config = Config::default();
    config.node.bloom.update_debounce_ms = 0;
    config.node.bloom.max_inbound_fpr = 0.0;
    let ((), logs) = capture_logs(|| config.apply_floors());
    assert_eq!(logs.warnings().len(), 2, "{:?}", logs.lines());
    for message in [
        "configured value is below the 500 ms send interval; running at 500 ms",
        FPR_MESSAGE,
    ] {
        assert_eq!(
            logs.targets(message),
            vec!["fips::config"],
            "{message}: {:?}",
            logs.lines()
        );
    }
}

/// The warning `apply_floors` logs when it raises
/// `node.bloom.child_echo_threshold`.
const ECHO_MESSAGE: &str = "configured value is below the 0.8 at which the child echo guard refuses no honest child's filter; running at 0.8";

/// The default configuration with a `node.bloom.child_echo_threshold` of
/// `threshold`, after `apply_floors`, and the log it wrote.
fn echoing(threshold: f64) -> (Config, crate::testutil::LogCapture) {
    let mut config = Config::default();
    config.node.bloom.child_echo_threshold = threshold;
    capture_logs(|| {
        config.apply_floors();
        config
    })
}

#[test]
fn a_child_echo_threshold_below_0_8_runs_at_0_8_with_one_warning_naming_the_key() {
    for threshold in [0.0, -1.0, 0.5, 0.79, f64::NEG_INFINITY] {
        let (config, logs) = echoing(threshold);
        assert_eq!(config.node.bloom.child_echo_threshold, 0.8, "{threshold}");
        assert_eq!(logs.warnings().len(), 1, "{threshold}: {:?}", logs.lines());
        assert_eq!(
            logs.targets(ECHO_MESSAGE),
            vec!["fips::config"],
            "{threshold}: the warning's message and target, got {:?}",
            logs.lines()
        );
        let line = logs.line(ECHO_MESSAGE).unwrap();
        let configured = threshold.to_string();
        for (field, value) in [
            ("key", "\"node.bloom.child_echo_threshold\""),
            ("configured", configured.as_str()),
            ("used", "0.8"),
        ] {
            assert_eq!(log_field(&line, field), Some(value), "{line}");
        }
    }
}

#[test]
fn a_child_echo_threshold_of_0_8_or_more_and_one_that_turns_the_guard_off_are_kept_silently() {
    // 1.0 and above, and NaN, turn the guard off.
    for threshold in [0.8, 0.9, 1.0, 1.5, f64::INFINITY, f64::NAN] {
        let (config, logs) = echoing(threshold);
        assert_eq!(
            config.node.bloom.child_echo_threshold.to_bits(),
            threshold.to_bits(),
            "{threshold}"
        );
        assert!(logs.lines().is_empty(), "{threshold}: {:?}", logs.lines());
    }
}

/// The lookup ladder key, as its warning's `key` field logs it.
const LADDER_KEY: &str = "\"node.lookup.attempt_timeouts_secs\"";

/// The default configuration with `ladder` as its lookup retry ladder, after
/// `apply_floors`, and the warnings it logged.
fn laddered(ladder: Vec<u64>) -> (Config, Vec<String>) {
    let mut config = Config::default();
    config.node.lookup.attempt_timeouts_secs = ladder;
    let (config, logs) = capture_logs(|| {
        config.apply_floors();
        config
    });
    (config, logs.warnings())
}

#[test]
fn an_empty_lookup_ladder_runs_as_the_default_with_one_warning_naming_the_key() {
    let (config, warnings) = laddered(Vec::new());
    assert_eq!(config.node.lookup.attempt_timeouts_secs, vec![3, 3, 3, 6]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        log_field(&warnings[0], "key"),
        Some(LADDER_KEY),
        "{warnings:?}"
    );
}

#[test]
fn a_lookup_ladder_over_255_entries_runs_its_first_255_with_one_warning_naming_the_lengths() {
    let ladder: Vec<u64> = (1..=300).collect();
    let (config, warnings) = laddered(ladder.clone());
    assert_eq!(config.node.lookup.attempt_timeouts_secs, ladder[..255]);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let line = &warnings[0];
    assert_eq!(log_field(line, "key"), Some(LADDER_KEY), "{line}");
    assert_eq!(log_field(line, "configured"), Some("300"), "{line}");
    assert_eq!(log_field(line, "used"), Some("255"), "{line}");
}

#[test]
fn the_default_lookup_ladder_and_one_of_255_entries_are_left_alone_without_a_warning() {
    let full: Vec<u64> = (1..=255).collect();
    for ladder in [Config::default().node.lookup.attempt_timeouts_secs, full] {
        let (config, warnings) = laddered(ladder.clone());
        assert_eq!(config.node.lookup.attempt_timeouts_secs, ladder);
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

#[test]
fn applying_the_floors_twice_leaves_the_bounded_ladder_and_warns_nothing_the_second_time() {
    let (mut config, _) = laddered(Vec::new());
    let ladder = config.node.lookup.attempt_timeouts_secs.clone();
    let (config, logs) = capture_logs(|| {
        config.apply_floors();
        config
    });
    assert_eq!(config.node.lookup.attempt_timeouts_secs, ladder);
    assert!(logs.warnings().is_empty(), "{:?}", logs.lines());
}

/// The transport types, each with the keys its instances must name.
const TRANSPORTS: &[(&str, &str)] = &[
    ("udp", ""),
    ("ethernet", ", interface: eth0"),
    ("tcp", ""),
    ("tor", ""),
    ("nym", ""),
    ("ble", ""),
];

/// The warning logged when a transport MTU is raised.
const MTU_MESSAGE: &str =
    "configured value is below the 256-byte least MTU of a link; running at 256";

/// Every configured transport MTU in `config`, by type and instance name.
fn mtus(config: &Config) -> Vec<Option<u16>> {
    let t = &config.transports;
    let udp = t.udp.iter().map(|(_, c)| c.mtu);
    let ethernet = t.ethernet.iter().map(|(_, c)| c.mtu);
    let tcp = t.tcp.iter().map(|(_, c)| c.mtu);
    let tor = t.tor.iter().map(|(_, c)| c.mtu);
    let nym = t.nym.iter().map(|(_, c)| c.mtu);
    let ble = t.ble.iter().map(|(_, c)| c.mtu);
    udp.chain(ethernet)
        .chain(tcp)
        .chain(tor)
        .chain(nym)
        .chain(ble)
        .collect()
}

/// The configuration `yaml` gives, after `apply_floors`, and its log.
fn loaded(yaml: &str) -> (Config, crate::testutil::LogCapture) {
    let mut config: Config =
        serde_yaml::from_str(yaml).unwrap_or_else(|e| panic!("{yaml:?} must parse: {e}"));
    capture_logs(|| {
        config.apply_floors();
        config
    })
}

#[test]
fn a_transport_mtu_below_256_runs_at_256_with_one_warning_naming_the_transports_key() {
    for (kind, rest) in TRANSPORTS {
        for mtu in [0, 200, 255] {
            for (instance, key) in [
                (
                    format!("{{mtu: {mtu}{rest}}}"),
                    format!("transports.{kind}.mtu"),
                ),
                (
                    format!("{{main: {{mtu: {mtu}{rest}}}}}"),
                    format!("transports.{kind}.main.mtu"),
                ),
            ] {
                let (config, logs) = loaded(&format!("transports: {{{kind}: {instance}}}"));
                assert_eq!(mtus(&config), [Some(256)], "{key} = {mtu}");
                assert_eq!(logs.warnings().len(), 1, "{key}: {:?}", logs.lines());
                let line = logs
                    .line(MTU_MESSAGE)
                    .unwrap_or_else(|| panic!("{key}: {:?}", logs.lines()));
                let (quoted, mtu) = (format!("{key:?}"), mtu.to_string());
                for (field, value) in [
                    ("key", quoted.as_str()),
                    ("configured", mtu.as_str()),
                    ("used", "256"),
                ] {
                    assert_eq!(log_field(&line, field), Some(value), "{line}");
                }
            }
        }
    }
}

#[test]
fn a_transport_mtu_of_256_or_more_and_one_not_configured_are_kept_without_a_warning() {
    for (kind, rest) in TRANSPORTS {
        for mtu in [Some(256), Some(1400), None] {
            let set = mtu.map_or("role: normal".into(), |mtu| format!("mtu: {mtu}"));
            let (config, logs) = loaded(&format!("transports: {{{kind}: {{{set}{rest}}}}}"));
            assert_eq!(mtus(&config), [mtu], "{kind}");
            assert!(logs.lines().is_empty(), "{kind}: {:?}", logs.lines());
        }
    }
}

#[test]
fn each_named_transport_instance_below_256_is_raised_and_the_others_are_kept() {
    let (config, logs) = loaded("transports: {udp: {a: {mtu: 100}, b: {mtu: 1400}, c: {mtu: 0}}}");
    let mut mtus = mtus(&config);
    mtus.sort();
    assert_eq!(mtus, [Some(256), Some(256), Some(1400)]);
    assert_eq!(logs.warnings().len(), 2, "{:?}", logs.lines());
}
