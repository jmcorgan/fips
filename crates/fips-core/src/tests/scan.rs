//! Tests for `scan.rs`: that this crate's owners keep the rules, and that a
//! source which breaks one fails the check, on a struct and an owner made up
//! for the test.

use super::*;
use std::fs;
use std::path::{Path, PathBuf};

/// Every source in `dir` and in the directories below it, but for its tests: a
/// file `tests.rs`, or those of a directory named `tests`.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("the owner's directory reads") {
        let path = entry.expect("the directory entry reads").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "tests") {
                found.extend(sources(&path));
            }
        } else if path.extension().is_some_and(|kind| kind == "rs") && !path.ends_with("tests.rs") {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Every source is read, so that a file added below an owner's directory is
/// held to the rules with no line on a list.
#[test]
fn every_owner_of_this_crate_only_decides_and_each_of_its_fields_is_listed() {
    for owner in OWNERS {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(owner.dir);
        let read = |path: &Path| with_lf(&fs::read_to_string(path).expect("a source reads"));
        for path in sources(&dir) {
            assert_eq!(
                words(&read(&path)),
                Vec::<String>::new(),
                "defect: {path:?} does more than decide"
            );
        }
        let file = format!("{}/{}", owner.dir, owner.file);
        let source = read(&dir.join(owner.file));
        assert_decides(&file, &source, owner.name);
        assert_listed(&source, owner.name, owner.fields);
        for (field, held) in owner.fields {
            let (Held::Facet(why) | Held::Exempt(why)) = held;
            assert!(!why.trim().is_empty(), "defect: {field} says nothing");
        }
    }
}

#[test]
fn a_source_in_a_directory_below_an_owners_is_read_and_a_test_is_not() {
    let dir = std::env::temp_dir().join(format!("fips-core-scan-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for file in [
        "core.rs",
        "README.md",
        "tests/core.rs",
        "part/mod.rs",
        "part/deep/state.rs",
        "part/deep/tests.rs",
        "part/tests/mod.rs",
    ] {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().expect("a directory")).expect("it is made");
        fs::write(path, "").expect("the file is written");
    }
    let found = sources(&dir);
    fs::remove_dir_all(&dir).expect("the directory goes");
    let read = ["core.rs", "part/deep/state.rs", "part/mod.rs"];
    assert_eq!(
        found,
        read.map(|file| dir.join(file)),
        "defect: the sources read"
    );
}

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

const OWNER: &str = "struct Toy {\n    held: u64,\n}\n\nimpl Toy {\n    \
                     fn take(&mut self, now: u64) {\n        self.held = now;\n    }\n}\n";

#[test]
fn an_owner_that_only_decides_passes() {
    assert_decides("toy.rs", OWNER, "Toy");
}

#[test]
#[should_panic(expected = "toy.rs does more than decide")]
fn an_owner_that_reads_a_clock_fails() {
    let source = OWNER.replace("= now;", "= now();");
    assert_decides("toy.rs", &source, "Toy");
}
