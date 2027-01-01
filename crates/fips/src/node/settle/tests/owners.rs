//! The scan that keeps an owner to deciding. An owner is a part of the node
//! that is told what happened and returns what is to be done, for the work
//! queue (`crates/fips/src/node/work.rs`) to have carried out. What it may not
//! do, and how that is found, is `fips_core::scan`.

use crate::node::tests::survivors::{label, sources};
use crate::testutil::with_lf;
use fips_core::scan::{assert_decides, tokens};
use std::path::Path;

/// Each owner of this crate: its file, as `label` names it below `src/`, its
/// type and that of its effects. Those of `fips-core` are `fips_core::scan`'s
/// `OWNERS`, which its own tests scan.
const OWNERS: &[(&str, &str, &str)] = &[("node/probes.rs", "Probes", "ProbeEffect")];

#[test]
fn an_owner_only_decides_and_the_scan_finds_a_planted_line_of_each_kind() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (file, name, _) in OWNERS {
        let source = std::fs::read_to_string(root.join(file)).expect("the owner's source reads");
        assert_decides(file, &with_lf(&source), name);
    }
}

/// The type that each variant of `NodeEffect` in `source` holds: what the queue
/// can be asked to carry.
fn carried(source: &str) -> Vec<String> {
    let toks = tokens(source);
    let words: Vec<&str> = toks.iter().map(|(_, word)| word.as_str()).collect();
    let at = words
        .windows(3)
        .position(|words| words == ["enum", "NodeEffect", "{"])
        .expect("precondition: the enum that joins the owners' effects");
    let held = words[at + 3..].split(|word| *word == "}").next();
    let held = held.unwrap_or_default().split(|word| *word == ",");
    held.filter(|variant| !variant.is_empty())
        .map(|variant| match variant {
            [_, "(", effects, ")"] => effects.to_string(),
            other => other.concat(),
        })
        .collect()
}

/// A part that asks through the queue is an owner. `node/effects.rs` joins
/// them, and has effects of its own only to pass each on: each of its variants
/// holds the effects of one owner, in whichever crate that is.
#[test]
fn every_part_of_the_node_with_effects_is_held_to_the_rules_of_an_owner() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src.join("node"), &mut files);
    let mut asking: Vec<String> = Vec::new();
    for path in files {
        let toks = tokens(&std::fs::read_to_string(&path).expect("a source reads"));
        let asks = toks
            .windows(2)
            .any(|pair| pair[0].1 == "Effect" && pair[1].1 == "for");
        if asks {
            asking.push(label(&src, &path));
        }
    }
    asking.sort();
    let mut listed: Vec<&str> = OWNERS.iter().map(|(file, ..)| *file).collect();
    listed.push("node/effects.rs");
    listed.sort_unstable();
    assert_eq!(asking, listed, "defect: an owner the scan does not read");

    let joined = std::fs::read_to_string(src.join("node/effects.rs")).expect("the source reads");
    let mut scanned: Vec<&str> = OWNERS.iter().map(|(.., effects)| *effects).collect();
    scanned.extend(
        fips_core::scan::OWNERS
            .iter()
            .filter_map(|owner| owner.effects),
    );
    scanned.sort_unstable();
    let mut effects = carried(&joined);
    effects.sort();
    assert_eq!(
        effects, scanned,
        "defect: the queue carries what no scan reads"
    );
    let planted = joined.replacen("enum NodeEffect {", "enum NodeEffect {\n    X(XEffect),", 1);
    assert!(
        carried(&planted).contains(&"XEffect".to_string()),
        "defect: a planted effect is not found"
    );
}
