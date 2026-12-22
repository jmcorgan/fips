//! Tests for `../io_macos.rs`: the BPF ioctl request numbers, checked against
//! the `<sys/ioccom.h>` encoding of their `<net/bpf.h>` definitions, and the
//! interface reads of a start.

use super::*;

/// `_IOW(group, num, type)` from `<sys/ioccom.h>`: `IOC_IN`, then the size of
/// the argument in bits 16 to 28, the group in bits 8 to 15 and the number in
/// bits 0 to 7.
const fn iow(group: u8, num: u8, len: usize) -> libc::c_ulong {
    const IOC_IN: libc::c_ulong = 0x8000_0000;
    const IOCPARM_MASK: libc::c_ulong = 0x1fff;
    IOC_IN
        | ((len as libc::c_ulong & IOCPARM_MASK) << 16)
        | ((group as libc::c_ulong) << 8)
        | num as libc::c_ulong
}

const UINT: usize = std::mem::size_of::<libc::c_uint>();

// These are evaluated when the test target compiles, not when it runs, so the
// macOS cross-check on Linux catches a wrong request number that no Linux test
// run can reach.

// The encoder reproduces the two `_IOW(..., u_int)` requests already proven on
// a Mac, so the check below is not an encoder agreeing with itself.
const _: () = assert!(BIOCIMMEDIATE == iow(b'B', 112, UINT));
const _: () = assert!(BIOCSHDRCMPLT == iow(b'B', 117, UINT));

const _: () = assert!(BIOCSSEESENT == iow(b'B', 119, UINT));

#[test]
fn the_mac_address_read_reports_an_interface_that_is_gone_as_absent() {
    let err = get_mac_addr("fips-absent-x0").unwrap_err();
    assert!(
        matches!(&err, TransportError::InterfaceUnavailable { interface }
            if interface == "fips-absent-x0"),
        "{err:?}"
    );
}

#[test]
fn the_mtu_read_reports_an_interface_whose_index_is_gone_as_absent() {
    let err = get_if_mtu("bridge9", i32::MAX).unwrap_err();
    assert!(
        matches!(&err, TransportError::InterfaceUnavailable { interface } if interface == "bridge9"),
        "{err:?}"
    );
}

#[test]
fn the_mac_address_and_mtu_reads_of_a_present_interface_succeed() {
    let lo = get_if_index("lo0").unwrap();
    assert!(get_mac_addr("lo0").is_ok());
    assert!(get_if_mtu("lo0", lo).is_ok());
}
