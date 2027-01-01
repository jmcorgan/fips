//! That every part of the node which asks for effects through the work queue
//! (`crates/fips/src/node/work.rs`) is held to deciding. Such a part, an owner,
//! is told what happened and returns what is to be done. What it may not do, and
//! how that is found, is `fips_core::scan`, whose `OWNERS` lists the owners of
//! `fips-core`, which that crate's own tests scan. fips-mesh has none of its own.

use crate::node::tests::survivors::{label, sources};
use fips_core::scan::tokens;
use std::path::Path;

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
    assert_eq!(
        asking,
        ["node/effects.rs"],
        "defect: an owner the scan does not read"
    );

    let joined = std::fs::read_to_string(src.join("node/effects.rs")).expect("the source reads");
    let owners = fips_core::scan::OWNERS.iter();
    let mut scanned: Vec<&str> = owners.map(|owner| owner.effects).collect();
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
