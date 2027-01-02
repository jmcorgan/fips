//! What a received datagram is taken for, under the default filter and under a
//! classifier of the host's.

use super::*;

const PROBE: [u8; 8] = [0x4E, 0x50, 0x54, 0x43, 0, 0, 0, 1];
const ACK: [u8; 8] = [0x4E, 0x50, 0x54, 0x41, 0, 0, 0, 1];
const FMP: &[u8] = b"valid-fmp-frame";
const MARKED: &[u8] = &[0xAA, 1, 2, 3];

/// A classifier that discards only datagrams starting `0xAA`, so a test can
/// tell it apart from the default filter.
fn discard_marked(data: &[u8]) -> DatagramClass {
    if data.first() == Some(&0xAA) {
        DatagramClass::Discard
    } else {
        DatagramClass::Fmp
    }
}

#[test]
fn the_default_filter_discards_punch_packets_and_passes_everything_else() {
    assert_eq!(classify(None, &PROBE), DatagramClass::Discard);
    assert_eq!(classify(None, &ACK), DatagramClass::Discard);
    assert_eq!(classify(None, &PROBE[..4]), DatagramClass::Discard);
    assert_eq!(classify(None, &PROBE[..3]), DatagramClass::Fmp);
    assert_eq!(classify(None, FMP), DatagramClass::Fmp);
    assert_eq!(classify(None, &[]), DatagramClass::Fmp);
}

#[test]
fn a_registered_classifier_decides_in_place_of_the_default_filter() {
    assert_eq!(
        classify(Some(discard_marked), MARKED),
        DatagramClass::Discard
    );
    assert_eq!(classify(Some(discard_marked), &PROBE), DatagramClass::Fmp);
}

#[test]
fn a_whole_datagram_is_heard_as_its_class_an_empty_one_too() {
    for (data, classifier, want) in [
        (&PROBE[..], None, Heard::Discard),
        (&PROBE, Some(discard_marked as Classifier), Heard::Fmp),
        (MARKED, None, Heard::Fmp),
        (MARKED, Some(discard_marked), Heard::Discard),
        (FMP, None, Heard::Fmp),
        (&[], None, Heard::Fmp),
    ] {
        assert_eq!(hear(data, false, classifier), want, "{data:?}");
    }
}

/// What is left of a datagram cut short may begin like a punch packet or like a
/// frame, and is neither.
#[test]
fn a_datagram_cut_short_is_that_whatever_is_left_of_it_and_no_classifier_sees_it() {
    fn never(data: &[u8]) -> DatagramClass {
        panic!("a classifier was shown {data:?}, which was cut short")
    }
    for data in [&PROBE[..], &ACK, MARKED, FMP, &[]] {
        for classifier in [None, Some(discard_marked as Classifier), Some(never)] {
            assert_eq!(hear(data, true, classifier), Heard::Cut, "{data:?}");
        }
    }
}
