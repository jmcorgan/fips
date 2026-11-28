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
