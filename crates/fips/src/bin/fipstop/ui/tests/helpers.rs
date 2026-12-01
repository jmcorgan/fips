//! Tests for the shared fipstop display helpers in `../helpers.rs`.

use super::*;

#[test]
fn truncate_hex_cuts_a_non_ascii_character_at_the_cut_whole_instead_of_panicking() {
    // The cut for a 24-column field falls after 21 characters. Here the 21st
    // is a two-byte character, so byte 21 is inside it.
    let s = format!("{}\u{e9}{}", "a".repeat(20), "b".repeat(10));
    assert_eq!(truncate_hex(&s, 24), format!("{}\u{e9}...", "a".repeat(20)));
}

#[test]
fn truncate_hex_shortens_an_ascii_string_to_the_field_width_with_an_ellipsis() {
    assert_eq!(
        truncate_hex(&"a".repeat(30), 24),
        format!("{}...", "a".repeat(21))
    );
}

#[test]
fn truncate_hex_leaves_a_string_that_fits_the_field_by_characters_unchanged() {
    assert_eq!(truncate_hex(&"a".repeat(24), 24), "a".repeat(24));
    // Twenty-four characters, twenty-five bytes: it fits the field.
    let s = format!("{}\u{e9}", "a".repeat(23));
    assert_eq!(truncate_hex(&s, 24), s);
}

#[test]
fn format_count_keeps_every_u64_within_six_cells() {
    assert_eq!(format_count(0), "0");
    assert_eq!(format_count(999_999), "999999");
    assert_eq!(format_count(1_000_000), "1.00M");
    assert_eq!(format_count(12_345_678), "12.3M");
    assert_eq!(format_count(123_456_789), "123M");
    assert_eq!(format_count(999_999_999), "1.00G");
    assert_eq!(format_count(4_294_967_296), "4.29G");
    assert_eq!(format_count(u64::MAX), "18.4E");
    for shift in 0..64 {
        for n in [1u64 << shift, (1u64 << shift) - 1, u64::MAX >> shift] {
            assert!(format_count(n).len() <= 6, "{n} -> {}", format_count(n));
        }
    }
}

#[test]
fn format_quality_keeps_two_decimals_below_1000_and_rounds_from_there() {
    assert_eq!(format_quality(1.05), "1.05");
    assert_eq!(format_quality(999.99), "999.99");
    assert_eq!(format_quality(999.995), "1000");
    assert_eq!(format_quality(1000.0), "1000");
    assert_eq!(format_quality(2100.75), "2101");
    assert_eq!(format_quality(999_999.0), "999999");
    assert_eq!(format_quality(1.0e9), "1.00G");
    for v in [
        0.0,
        99.99,
        999.99,
        1000.0,
        10_100.0,
        999_999.4,
        1.0e12,
        f64::MAX,
    ] {
        assert!(format_quality(v).len() <= 6, "{v} -> {}", format_quality(v));
    }
}

#[test]
fn fit_columns_keeps_every_column_that_fits_and_drops_by_rank_otherwise() {
    use ratatui::layout::Constraint::{Length, Min};
    let widths = [Min(10), Length(5), Length(9), Length(3)];
    let ranks = [0, 1, 2, 3];
    // 10 + 5 + 9 + 3 and three gaps.
    assert_eq!(fit_columns(&widths, &ranks, 30), vec![0, 1, 2, 3]);
    // Rank 3 is the first to go.
    assert_eq!(fit_columns(&widths, &ranks, 29), vec![0, 1, 2]);
    // Rank 2 does not fit; rank 3, after it, still does.
    assert_eq!(fit_columns(&widths, &ranks, 20), vec![0, 1, 3]);
    assert_eq!(fit_columns(&widths, &ranks, 16), vec![0, 1]);
    // A rank 0 column is kept even where it does not fit.
    assert_eq!(fit_columns(&widths, &ranks, 4), vec![0]);
}

#[test]
fn ellipsize_marks_a_cut_and_leaves_a_value_that_fits() {
    assert_eq!(ellipsize("alice", 5), "alice");
    assert_eq!(ellipsize("alice", 4), "ali\u{2026}");
    assert_eq!(ellipsize("alice", 1), "\u{2026}");
    assert_eq!(ellipsize("alice", 0), "");
}
