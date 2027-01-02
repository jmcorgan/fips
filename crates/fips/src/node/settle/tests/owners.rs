//! The scan that keeps an owner to deciding. An owner is a part of the node
//! that is told what happened and returns what is to be done, for the work
//! queue (`crates/fips/src/node/work.rs`) to have carried out. What it may not
//! do, and how that is found, is `fips_core::scan`.

use crate::node::tests::survivors::{label, sources};
use crate::testutil::with_lf;
use fips_core::scan::{assert_decides, tokens, words};
use std::path::Path;

/// An owner of this crate.
struct Owner {
    /// The file that has its type, as `label` names it below `src/`.
    file: &'static str,
    /// The directory every source of which is the owner's, as `label` names
    /// it, for an owner that has one.
    dir: Option<&'static str>,
    /// The file there that is the host's and not the owner's, and what it
    /// offers. The scan does not see what the owner has done by calling that,
    /// so the names are listed, and one more is noticed.
    host: Option<(&'static str, &'static [&'static str])>,
    /// Its type.
    name: &'static str,
    /// The type of its effects, or `None` while it asks for nothing through
    /// the queue.
    effects: Option<&'static str>,
}

/// The owners of this crate. Those of `fips-core` are `fips_core::scan`'s
/// `OWNERS`, which its own tests scan.
const OWNERS: &[Owner] = &[
    Owner {
        file: "node/probes.rs",
        dir: None,
        host: None,
        name: "Probes",
        effects: Some("ProbeEffect"),
    },
    Owner {
        file: "node/session/table/mod.rs",
        dir: Some("node/session"),
        host: Some((
            "node/session/host.rs",
            &[
                "SessionClock",
                "SessionInstant",
                "millis",
                "session_at",
                "session_after",
                "GlobalTags",
                "ThreadJitter",
                // Logs the timers the machine refuses.
                "session_params",
                "with_env",
                "with_scratch",
            ],
        )),
        name: "Sessions",
        effects: Some("SessionEffect"),
    },
    Owner {
        file: "node/settle/peers/mod.rs",
        dir: Some("node/settle/peers"),
        host: None,
        name: "PeerTable",
        effects: None,
    },
];

/// Every source in an owner's directory is read, so that a file added there is
/// held to the rules with no line on a list. The one that is left out must
/// still need it.
#[test]
fn an_owner_only_decides_and_the_scan_finds_a_planted_line_of_each_kind() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |file: &str| {
        let source = std::fs::read_to_string(root.join(file));
        with_lf(&source.expect("the owner's source reads"))
    };
    for owner in OWNERS {
        assert_decides(owner.file, &read(owner.file), owner.name);
        let Some(dir) = owner.dir else { continue };
        let mut files = Vec::new();
        sources(&root.join(dir), &mut files);
        let files: Vec<String> = files.iter().map(|path| label(&root, path)).collect();
        assert!(
            files.iter().any(|file| file == owner.file),
            "precondition: the directory read is the owner's"
        );
        for file in files {
            let source = read(&file);
            // What carries an owner's decisions out reads the owner, and not the
            // other way round.
            assert!(
                !tokens(&source).iter().any(|(_, word)| word == "exec"),
                "defect: {file} names the executor of what it decides"
            );
            let more = words(&source);
            let host = owner.host.filter(|(host, _)| *host == file);
            assert_eq!(
                more.is_empty(),
                host.is_none(),
                "defect: {file} does more than decide, or is left out for nothing: {more:?}"
            );
            if let Some((_, names)) = host {
                assert_eq!(offered(&source), names, "defect: what {file} offers");
                let planted = format!("{source}\npub(super) fn say() {{}}\n");
                assert_eq!(offered(&planted).last().unwrap(), "say");
            }
        }
    }
}

/// The items of `source` that code outside it can name, in order.
fn offered(source: &str) -> Vec<String> {
    let toks = tokens(source);
    let words: Vec<&str> = toks.iter().map(|(_, word)| word.as_str()).collect();
    let mut names = Vec::new();
    for (i, _) in words.iter().enumerate().filter(|(_, word)| **word == "pub") {
        let kinds = ["fn", "struct", "enum", "type", "const", "static", "use"];
        let mut item = words[i..].iter().skip_while(|word| !kinds.contains(word));
        names.extend(item.nth(1).map(|name| name.to_string()));
    }
    names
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
    // An owner with a directory keeps its effects in a file of it.
    let whose = |file| {
        let mut owners = OWNERS.iter();
        let owner = owners.find(|owner| {
            let dir = owner.dir.unwrap_or(owner.file);
            Path::new(file).starts_with(dir) && owner.effects.is_some()
        });
        owner.map_or(file, |owner| owner.file)
    };
    let asking: Vec<&str> = asking.iter().map(String::as_str).map(whose).collect();
    let asks = |owner: &&Owner| owner.effects.is_some();
    let mut listed: Vec<&str> = OWNERS.iter().filter(asks).map(|owner| owner.file).collect();
    listed.push("node/effects.rs");
    listed.sort_unstable();
    assert_eq!(asking, listed, "defect: an owner the scan does not read");

    let joined = std::fs::read_to_string(src.join("node/effects.rs")).expect("the source reads");
    let mut scanned: Vec<&str> = OWNERS.iter().filter_map(|owner| owner.effects).collect();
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
