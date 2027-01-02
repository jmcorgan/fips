//! The bytes of a data frame and of a beacon, written out by hand. Every other
//! test builds its frames with `data_frame` and `Beacon`.

use super::*;
use crate::testutil::seeded_keypair;
use alloc::vec;

fn key() -> XOnlyPublicKey {
    seeded_keypair(7).x_only_public_key().0
}

impl Beacon {
    /// The beacon of node number `n`, for the tests that do not care what is in
    /// one.
    pub(in crate::transport::ethernet) fn sample(n: u64) -> Self {
        Self::new(seeded_keypair(n).x_only_public_key().0)
    }
}

#[test]
fn a_data_frame_is_its_type_the_payload_length_in_little_endian_and_the_payload() {
    assert_eq!(data_frame(&[1, 2, 3, 4]), [0x00, 4, 0, 1, 2, 3, 4]);
    let long = data_frame(&[9; 0x0102]);
    assert_eq!(long[..4], [0x00, 0x02, 0x01, 9]);
    assert_eq!(data_frame(&[]), [0x00, 0, 0]);
}

#[test]
fn the_header_before_a_payload_is_3_bytes() {
    assert_eq!(HEADER_LEN, 3);
    assert_eq!(data_frame(b"payload").len(), b"payload".len() + 3);
}

#[test]
fn a_beacon_is_its_type_its_version_and_the_senders_key() {
    let mut want = vec![0x01, 0x01];
    want.extend_from_slice(&key().serialize());
    let beacon = Beacon::new(key()).bytes();
    assert_eq!(beacon[..], want[..]);
    assert_eq!(beacon.len(), 34);
}

#[test]
fn a_beacon_reads_back_as_the_key_it_was_made_from_with_or_without_padding() {
    let sent = Beacon::new(key());
    let mut frame = sent.bytes().to_vec();
    assert_eq!(Beacon::read(&frame), Some(sent));
    frame.resize(46, 0);
    let read = Beacon::read(&frame).expect("a padded beacon");
    assert_eq!(read.hint(), Some(key()));
}

#[test]
fn a_beacon_cut_short_or_of_another_type_or_version_or_with_a_key_that_is_no_point_is_not_read() {
    let good = Beacon::new(key()).bytes();
    let with = |at: usize, byte: u8| {
        let mut frame = good;
        frame[at] = byte;
        frame
    };
    let mut no_point = good;
    no_point[2..].fill(0xff);
    for (what, frame) in [
        ("no bytes", &[][..]),
        ("its type and version alone", &good[..2]),
        ("its last byte missing", &good[..33]),
        ("the type of a data frame", &with(0, 0x00)),
        ("version 0", &with(1, 0x00)),
        ("version 2", &with(1, 0x02)),
        ("version 255", &with(1, 0xff)),
        ("a key that is no point", &no_point),
    ] {
        assert_eq!(Beacon::read(frame), None, "{what}");
    }
}

/// The offsets of the length field and of the payload, which a frame built and
/// read by the same code would not show.
#[test]
fn a_payload_is_read_from_where_the_length_field_ends() {
    assert_eq!(data_payload(&[0x00, 2, 0, 7, 8, 0, 0]), Ok(&[7, 8][..]));
    assert_eq!(
        data_payload(&[0x00, 2, 1, 7, 8]),
        Err(DataFrameError::LengthExceeds {
            payload_len: 0x0102,
            available: 2
        })
    );
}
