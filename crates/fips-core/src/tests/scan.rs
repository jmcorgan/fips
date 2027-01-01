//! Tests for `scan.rs`: that the check of a struct's fields fails for one that no
//! list names, on a struct made up for the test.

use super::*;

const TOY: &str = "struct Toy {\n    held: u64,\n}\n";

#[test]
fn a_struct_whose_fields_are_listed_passes() {
    assert_listed(TOY, "Toy", &[("held", ())]);
}

#[test]
#[should_panic(expected = "Toy.more has no line")]
fn a_struct_with_a_field_that_is_not_listed_fails() {
    let source = plant(TOY, "Toy", "    more: u64,");
    assert_listed(&source, "Toy", &[("held", ())]);
}
