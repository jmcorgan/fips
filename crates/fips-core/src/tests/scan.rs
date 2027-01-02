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

/// The names `transport/mod.rs` re-exports from its `types`: the words the
/// transports and the rest of this crate share.
fn shared_words(mod_rs: &str) -> Vec<String> {
    let toks: Vec<String> = tokens(mod_rs).into_iter().map(|(_, word)| word).collect();
    let head = ["pub", "use", "types", ":", ":", "{"];
    let at = toks.windows(head.len()).position(|w| w == head);
    let at = at.expect("precondition: transport/mod.rs re-exports from its types") + head.len();
    let names = toks[at..].iter().take_while(|word| *word != "}");
    names.filter(|word| *word != ",").cloned().collect()
}

/// Every name that `source`, a file outside `transport`, takes from it, with
/// its line. The module itself, imported to name more through it, is `self`,
/// and a glob is `*`.
///
/// It reads each `transport` that is followed by `::`, whatever comes before
/// it, and in a `use` also one that is not. So `crate::`, `super::` and a
/// group in braces are all seen, and a module of this name elsewhere would be
/// taken for this one.
fn taken_from_transport(source: &str) -> Vec<(usize, String)> {
    let toks = tokens(source);
    let word = |i: usize| toks.get(i).map_or("", |(_, word)| word.as_str());
    let mut found = Vec::new();
    let mut importing = false;
    for (i, (line, tok)) in toks.iter().enumerate() {
        match tok.as_str() {
            "use" => importing = word(i + 1) != "<",
            ";" => importing = false,
            "transport" if word(i + 1) == ":" && word(i + 2) == ":" => {
                if word(i + 3) != "{" {
                    found.push((*line, word(i + 3).to_string()));
                    continue;
                }
                // The first name of each entry of the group; what an entry has
                // after it is inside a module, which the first name gives away.
                let (mut depth, mut first) = (1, true);
                for (line, tok) in &toks[i + 4..] {
                    match tok.as_str() {
                        "{" => depth += 1,
                        "}" => depth -= 1,
                        "," if depth == 1 => first = true,
                        name if first => {
                            found.push((*line, name.to_string()));
                            first = false;
                        }
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
            "transport" if importing => found.push((*line, "self".to_string())),
            _ => {}
        }
    }
    found
}

/// Hold `files`, the sources outside `transport`, to `shared`, the only names
/// they may take from it.
fn assert_one_direction(files: &[(String, String)], shared: &[String]) {
    let taken: Vec<(&str, usize, String)> = files
        .iter()
        .flat_map(|(file, source)| {
            let found = taken_from_transport(source).into_iter();
            found.map(move |(line, name)| (file.as_str(), line, name))
        })
        .collect();
    assert!(
        taken.iter().any(|(.., name)| shared.contains(name)),
        "defect: no source was read that takes a shared word from transport"
    );
    let beyond: Vec<_> = taken
        .iter()
        .filter(|(.., name)| !shared.contains(name))
        .collect();
    assert!(
        beyond.is_empty(),
        "defect: code outside transport names more of it than the shared words: {beyond:?}"
    );
}

/// The sources of this crate outside `src/transport/` and its tests, by their
/// paths below `src/`.
fn outside_transport() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let own = src.join("transport");
    sources(&src)
        .into_iter()
        .filter(|path| !path.starts_with(&own))
        .map(|path| {
            let text = with_lf(&fs::read_to_string(&path).expect("a source reads"));
            let file = path.strip_prefix(&src).expect("a source is below src");
            (file.display().to_string(), text)
        })
        .collect()
}

fn transport_words() -> Vec<String> {
    let words = shared_words(&with_lf(include_str!("../transport/mod.rs")));
    assert!(
        words.iter().any(|word| word == "TransportAddr"),
        "precondition: the shared words read: {words:?}"
    );
    words
}

/// The transports' own rules may use the protocol; the protocol does not know
/// them. A second crate would have the compiler hold that.
#[test]
fn code_outside_transport_names_only_the_words_it_shares_with_the_transports() {
    assert_one_direction(&outside_transport(), &transport_words());
}

#[test]
fn a_path_into_a_transports_module_is_found_however_it_is_written() {
    let shared = transport_words();
    for (line, want) in [
        ("use crate::transport::framing;", "framing"),
        ("use crate::transport::framing::remaining;", "framing"),
        ("use super::super::transport::framing;", "framing"),
        ("use crate::transport::{TransportId, framing};", "framing"),
        ("use crate::{transport::{framing::{remaining}}};", "framing"),
        ("use crate::{proto, transport::framing};", "framing"),
        ("use crate::transport::*;", "*"),
        ("use crate::transport;", "self"),
        ("use crate::{proto, transport as t};", "self"),
        ("use crate::transport::{self, LinkId};", "self"),
        (
            "fn go() { crate::transport::framing::remaining(p, 1) }",
            "framing",
        ),
        ("pub use crate::transport::RECV_CEILING;", "RECV_CEILING"),
    ] {
        let mut taken = taken_from_transport(line);
        taken.retain(|(_, name)| !shared.contains(name));
        assert_eq!(
            taken,
            [(1, want.to_string())],
            "defect: a planted path is not found: {line}"
        );
    }
    for line in [
        "use crate::transport::{LinkId, TransportAddr as Addr};",
        "fn go(transport: TransportId) -> bool { transport == at.transport }",
        "// use crate::transport::framing;",
        "pub mod transport;",
    ] {
        let mut taken = taken_from_transport(line);
        taken.retain(|(_, name)| !shared.contains(name));
        assert_eq!(
            taken,
            [],
            "defect: taken for a path beyond the words: {line}"
        );
    }
}

#[test]
#[should_panic(expected = "no source was read that takes a shared word")]
fn the_check_of_the_direction_fails_when_it_reads_no_source() {
    assert_one_direction(&[], &transport_words());
}

/// Names of what a host has, beside those that [`words`] finds: the standard
/// library, which has sockets, files and threads, the crates a driver goes by, and
/// what a `cfg` asks of the system it builds for.
const HOST: &[&str] = &[
    "std",
    "libc",
    "tokio",
    "target_os",
    "target_family",
    "target_arch",
    "target_env",
    "target_vendor",
    "unix",
    "windows",
];

/// The names in `source` that what the transports decide does not use.
fn host_words(source: &str) -> Vec<String> {
    let toks = tokens(source).into_iter().map(|(_, word)| word);
    let mut found = words(source);
    found.extend(toks.filter(|word| HOST.contains(&word.as_str())));
    found
}

/// Each transport has one half here for every system it runs on, so that half is
/// told the time and what the system showed, and asks for neither.
#[test]
fn what_the_transports_decide_has_no_clock_socket_log_or_platform_of_its_own() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport");
    let files = sources(&dir);
    for want in [
        "ethernet/loops.rs",
        "presence/machine.rs",
        "stream/mod.rs",
        "udp/classify.rs",
        "udp/names.rs",
    ] {
        assert!(files.contains(&dir.join(want)), "{want} is not read");
    }
    for path in files {
        let source = with_lf(&fs::read_to_string(&path).expect("a source reads"));
        assert_eq!(
            host_words(&source),
            Vec::<String>::new(),
            "defect: {path:?} does more than decide"
        );
    }
}

#[test]
fn a_clock_a_socket_a_log_line_or_a_platform_is_found_in_what_a_transport_decides() {
    for (line, word) in [
        ("fn go() -> u64 { crate::time::mono_ms() }", "mono_ms"),
        ("fn go(clock: &impl Clock) { clock.now(); }", "now"),
        ("fn go() { warn!(\"gone\") }", "warn"),
        ("async fn go() {}", "async"),
        ("use std::net::UdpSocket;", "std"),
        ("use tokio::time::Instant;", "tokio"),
        ("const NONE: i32 = libc::ENXIO;", "libc"),
        ("#[cfg(target_os = \"linux\")]", "target_os"),
        ("#[cfg(not(unix))]", "unix"),
        ("const ON: bool = cfg!(windows);", "windows"),
    ] {
        assert_eq!(host_words(line), [word], "defect: {line}");
    }
    let told = "// the std clock, on target_os = linux\nfn go<I>(now: I) -> I { now }";
    assert_eq!(host_words(told), Vec::<String>::new());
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
