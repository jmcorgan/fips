//! Which packets are too large for a transport.

use super::*;

/// A packet of exactly the MTU goes out, and the refusal of a larger one has both
/// numbers.
#[test]
fn a_packet_fits_up_to_the_mtu_and_no_further() {
    for mtu in [MTU_FLOOR, 1497, u16::MAX] {
        let most = usize::from(mtu);
        assert_eq!(fits(0, mtu), Ok(()));
        assert_eq!(fits(most, mtu), Ok(()), "{mtu}");
        for len in [most + 1, usize::MAX] {
            assert_eq!(fits(len, mtu), Err(TooLarge { len, mtu }));
        }
    }
}

/// A length is compared whole: one that is small in its low 16 bits is not.
#[test]
fn a_length_beyond_16_bits_is_not_cut_short() {
    let len = (1 << 16) + 10;
    assert_eq!(fits(len, 1497), Err(TooLarge { len, mtu: 1497 }));
}
