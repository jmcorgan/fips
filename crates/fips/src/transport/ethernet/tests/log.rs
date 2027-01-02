//! The log lines about the interface. Operators and the integration suites search
//! the log for them, so their words, their levels and their target are fixed here.

use super::*;
use crate::testutil::capture_logs;
use fips_core::transport::presence::DetachReason;

/// The level and the text of every line that `tell` leads to, for a transport with
/// this name and policy.
fn logged(name: Option<&str>, policy: AbsencePolicy, tell: Tell, event: &Event) -> Vec<String> {
    let config = EthernetConfig {
        interface: "fips-log-x0".to_string(),
        ..Default::default()
    };
    let (tx, _rx) = crate::transport::packet_channel(1);
    let eth = EthernetTransport::new(TransportId::new(4), name.map(Into::into), config, tx);
    let ctx = eth.context();
    let ((), logs) = capture_logs(|| ctx.tell(tell, policy, event));
    for (_, target, message) in logs.records() {
        assert_eq!(
            target, "fips::transport::ethernet",
            "the target of {message}"
        );
    }
    logs.lines()
}

#[test]
fn what_is_told_of_the_interface_is_logged_in_the_words_an_operator_searches_for() {
    use AbsencePolicy::{Optional, Required};
    let down = Tell::Detached(DetachReason::Gone);
    for (policy, tell, line) in [
        (
            Required,
            Tell::AbsentAtStart,
            "INFO message=Ethernet interface absent; waiting for it to appear \
             transport_id=transport:4 interface=fips-log-x0",
        ),
        (
            Optional,
            Tell::AbsentAtStart,
            "INFO message=Ethernet interface absent; waiting for it to appear (optional) \
             transport_id=transport:4 interface=fips-log-x0",
        ),
        (
            Required,
            Tell::StillAbsent { secs: 10 },
            "ERROR message=Ethernet interface still missing past the bring-up window; node \
             is degraded until it returns transport_id=transport:4 interface=fips-log-x0 absent_secs=10",
        ),
        (
            Required,
            Tell::ProbeFailed,
            "DEBUG message=Interface presence probe failed; holding the binding \
             transport_id=transport:4 interface=fips-log-x0",
        ),
        (
            Required,
            down,
            "WARN message=Ethernet interface detached transport_id=transport:4 \
             interface=fips-log-x0 reason=\"interface down\"",
        ),
        (
            Optional,
            down,
            "INFO message=Ethernet interface detached (optional) transport_id=transport:4 \
             interface=fips-log-x0 reason=\"interface down\"",
        ),
        (
            Required,
            Tell::Churning { streak: 3 },
            "WARN message=Ethernet binding keeps dying immediately after binding; backing \
             off and holding health until one lasts transport_id=transport:4 interface=fips-log-x0 \
             consecutive=3",
        ),
        (
            Required,
            Tell::Stable,
            "INFO message=Ethernet interface stable again transport_id=transport:4 \
             interface=fips-log-x0",
        ),
        (
            Required,
            Tell::Recovered,
            "INFO message=Ethernet interface recovered transport_id=transport:4 interface=fips-log-x0",
        ),
    ] {
        assert_eq!(logged(None, policy, tell, &Event::Wake), [line], "{tell:?}");
    }
}

#[test]
fn what_a_bind_came_to_is_logged_with_what_it_found() {
    let required = AbsencePolicy::Required;
    let bound = Event::Bound(Ok(Bound {
        mac: [2, 0, 0, 0, 0, 0xab],
        mtu: 1400,
        if_mtu: 1500,
        medium: Medium::Wired,
    }));
    assert_eq!(
        logged(
            Some("lan"),
            required,
            Tell::Started { rebind: false },
            &bound
        ),
        [
            "INFO message=Ethernet transport started name=lan interface=fips-log-x0 \
          mac=02:00:00:00:00:ab mtu=1400 if_mtu=1500 medium=Wired rebind=false"
        ]
    );
    assert_eq!(
        logged(None, required, Tell::Started { rebind: true }, &bound),
        [
            "INFO message=Ethernet transport started interface=fips-log-x0 \
          mac=02:00:00:00:00:ab mtu=1400 if_mtu=1500 medium=Wired rebind=true"
        ]
    );
    assert_eq!(
        logged(None, required, Tell::NewHardware, &bound),
        [
            "WARN message=Interface reappeared with a different MAC; treating as new \
          hardware and dropping cached neighbors transport_id=transport:4 interface=fips-log-x0 \
          mac=02:00:00:00:00:ab"
        ]
    );

    let refused = Event::Bound(Err(TransportError::StartFailed("no".into())));
    assert_eq!(
        logged(None, required, Tell::WontBind, &refused),
        [
            "ERROR message=Ethernet interface is present but will not bind; retrying \
          transport_id=transport:4 interface=fips-log-x0 error=transport failed to start: no"
        ]
    );
}
