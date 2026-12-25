//! How a failed call on an interface is reported, and how its MTU is read.

use super::*;

/// The interface is gone: absence, which the binder waits out.
#[test]
fn a_call_on_an_interface_that_has_gone_reports_it_absent() {
    for errno in [libc::ENODEV, libc::ENXIO] {
        let err = interface_error("eth9", "ioctl(X)", std::io::Error::from_raw_os_error(errno));
        assert!(
            matches!(&err, TransportError::InterfaceUnavailable { interface } if interface == "eth9"),
            "errno {errno}: {err:?}"
        );
    }
}

/// Any other failure is a fault on an interface that is there, and still
/// fails the start with the call named.
#[test]
fn a_call_that_fails_for_another_reason_is_a_start_failure_naming_the_call() {
    for errno in [libc::EPERM, libc::EMFILE, libc::EINVAL] {
        let err = interface_error("eth9", "ioctl(X)", std::io::Error::from_raw_os_error(errno));
        assert!(
            matches!(&err, TransportError::StartFailed(m) if m.starts_with("ioctl(X) failed: ")),
            "errno {errno}: {err:?}"
        );
    }
}

#[test]
fn an_interface_mtu_above_the_u16_range_saturates_instead_of_wrapping() {
    assert_eq!(saturate_mtu(1500), 1500);
    assert_eq!(saturate_mtu(65535), u16::MAX);
    assert_eq!(saturate_mtu(65536), u16::MAX);
    assert_eq!(saturate_mtu(65536 + 1500), u16::MAX);
    // Past `i32::MAX`, as the signed `ifreq` field shows it.
    assert_eq!(saturate_mtu(-1), u16::MAX);
}
