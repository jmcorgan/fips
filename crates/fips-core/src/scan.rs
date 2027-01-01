//! Reading Rust source as text, for tests that hold code to a rule no type can
//! state: what an owner may not do, and what the fields of a struct are.
//!
//! Both crates' tests use it, each on its own sources: a packaged crate has no
//! other crate's source beside it. fips-mesh reaches it through the
//! `test-hooks` feature.
//!
//! A source is read as rustfmt leaves it: a struct's fields and an impl's
//! methods one indent in, and a top-level item closed by a `}` alone on its
//! line.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::proto::rekey::code_text;

/// An owner that this crate has.
pub struct Owner {
    /// Its directory below `src/`. Every source there and in the directories
    /// below it is the owner's, and only decides, but for its tests: a file
    /// `tests.rs`, or those of a directory named `tests`.
    pub dir: &'static str,
    /// The file there that has its type.
    pub file: &'static str,
    /// Its type, as the struct is declared.
    pub name: &'static str,
    /// The type of its effects, as fips-mesh's work queue names it, or `None`
    /// if it asks for nothing through the queue. What such an owner returns is
    /// carried out at once by whoever called it. It is something to tell another
    /// part, which is not waited for and has no answer, or, on the path of a
    /// packet, a flush whose sends are each answered by a call to the owner.
    pub effects: Option<&'static str>,
    /// Every field of it, with what holds the field.
    pub fields: &'static [(&'static str, Held)],
}

/// What holds a field of an owner when the node changes a peer it holds.
#[derive(Clone, Copy, Debug)]
pub enum Held {
    /// The state that fips-mesh's table of transitions has a facet of this
    /// name for.
    Facet(&'static str),
    /// No change to a held peer writes it, for the reason given.
    Exempt(&'static str),
}

const HELD: Held = Held::Exempt("held for the destination's next session, which a removal keeps");
const BUDGET: Held =
    Held::Exempt("a rate budget that refills on its own clock; no change to a peer clears it");
const LATCH: Held = Held::Exempt("a node-wide log latch");
const BY_DEST: Held =
    Held::Exempt("keyed by a destination, a link peer or not; no change to a held peer writes it");

/// The owners of this crate. Its tests hold each to the rules of an owner and
/// its fields to this list; fips-mesh's hold every effect its queue carries to
/// an owner on this list or its own, and the facets to its table.
pub const OWNERS: &[Owner] = &[
    Owner {
        dir: "proto/lookup",
        file: "core.rs",
        name: "Lookups<I>",
        effects: Some("LookupEffect"),
        fields: &[
            (
                "recent",
                Held::Exempt(
                    "the requests of others, which age out; a removed peer's stay until they do",
                ),
            ),
            ("pending", BY_DEST),
            ("backoff", Held::Facet("LookupBackoff")),
            ("forward_limiter", BUDGET),
            ("sign_limiter", BUDGET),
            ("backoff_bound_log", LATCH),
            ("forward_bound_log", LATCH),
        ],
    },
    Owner {
        dir: "node/hold",
        file: "native.rs",
        name: "NativeHold",
        effects: Some("NativeEffect"),
        fields: &[("queues", HELD)],
    },
    Owner {
        dir: "node/hold",
        file: "tun.rs",
        name: "TunHold<I>",
        effects: None,
        fields: &[
            ("queues", HELD),
            ("ages", HELD),
            (
                "routing",
                Held::Exempt("since when the node has had any peer, not which"),
            ),
            ("bound_log", LATCH),
            ("refused", Held::Exempt("a node-wide count of refusals")),
        ],
    },
    Owner {
        dir: "node/identities",
        file: "mod.rs",
        name: "IdentityCache",
        effects: None,
        fields: &[
            ("entries", Held::Facet("Identity")),
            (
                "feed",
                Held::Exempt("what the adapter was told, which a sweep takes back, not a peer"),
            ),
            (
                "learned",
                Held::Exempt("a node-wide count of the adapter's reports"),
            ),
        ],
    },
    Owner {
        dir: "node/path_mtus",
        file: "mod.rs",
        name: "PathMtus<I>",
        effects: None,
        fields: &[
            ("entries", Held::Facet("PathMtu")),
            ("keys", Held::Facet("PathMtu")),
            ("seeded_by", Held::Facet("PathMtu")),
            ("release_limiter", BY_DEST),
            (
                "attached",
                Held::Exempt("whether there is an adapter to tell, which no peer changes"),
            ),
        ],
    },
];

/// `text` with each CRLF line ending made LF. `include_str!` gives a file as it
/// is checked out, and a checkout on Windows can end its lines with CRLF; a
/// test that finds or plants text across a line end reads its source through
/// this, so it sees LF either way.
pub fn with_lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// One token of a source's code: an identifier or one character of
/// punctuation, with its line.
pub type Token = (usize, String);

/// The code of `source` as tokens, leaving out comments and literals as
/// `code_text` does, so prose and strings may name what the code may not.
pub fn tokens(source: &str) -> Vec<Token> {
    let code = code_text(source);
    let mut out = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let mut word = String::new();
        for c in line.chars() {
            if c.is_ascii_alphanumeric() || c == '_' {
                word.push(c);
                continue;
            }
            if !word.is_empty() {
                out.push((n + 1, core::mem::take(&mut word)));
            }
            if !c.is_whitespace() {
                out.push((n + 1, c.to_string()));
            }
        }
        if !word.is_empty() {
            out.push((n + 1, word));
        }
    }
    out
}

/// The lines of the top-level item whose opening line ends with `header`, up
/// to the `}` that closes it, or `None` if `source` has no such item.
pub fn item<'a>(source: &'a str, header: &str) -> Option<Vec<&'a str>> {
    let mut lines = source.lines();
    lines.find(|line| !line.starts_with(' ') && line.ends_with(header))?;
    Some(lines.take_while(|line| *line != "}").collect())
}

/// A line one indent in, past its visibility: the visibility and the rest,
/// or `None` for a line at another depth, a comment or an attribute.
pub fn member(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("    ")?;
    if rest.starts_with([' ', '/', '#']) {
        return None;
    }
    let after = if rest.starts_with("pub(") {
        rest.find(") ").map(|end| end + 2)
    } else if rest.starts_with("pub ") {
        Some(4)
    } else {
        Some(0)
    }?;
    Some((rest[..after].trim_end(), &rest[after..]))
}

/// Each field of `name`'s struct in `source`, with its visibility (empty for
/// a private field) and its type as far as the line holds it.
pub fn fields<'a>(source: &'a str, name: &str) -> Vec<(&'a str, &'a str, &'a str)> {
    let lines = item(source, &format!("struct {name} {{"))
        .unwrap_or_else(|| panic!("precondition: no struct {name} in the source"));
    lines
        .into_iter()
        .filter_map(member)
        .filter_map(|(vis, rest)| {
            let (field, ty) = rest.split_once(':')?;
            let named = !field.is_empty()
                && field.starts_with(|c: char| c.is_ascii_lowercase())
                && field
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            (named && !ty.starts_with(':')).then(|| (vis, field, ty.trim().trim_end_matches(',')))
        })
        .collect()
}

/// What the census gets wrong for `name`'s struct: each field with no line,
/// each line with no field, and each name with more than one line.
pub fn gaps<T>(source: &str, name: &str, census: &[(&str, T)]) -> Vec<String> {
    let found: Vec<&str> = fields(source, name).iter().map(|(_, f, _)| *f).collect();
    let mut wrong = Vec::new();
    for field in &found {
        if !census.iter().any(|(listed, _)| listed == field) {
            wrong.push(format!("{name}.{field} has no line"));
        }
    }
    for (index, (listed, _)) in census.iter().enumerate() {
        if !found.contains(listed) {
            wrong.push(format!("{name}.{listed} is listed and is not a field"));
        }
        if census[..index].iter().any(|(earlier, _)| earlier == listed) {
            wrong.push(format!("{name}.{listed} is listed twice"));
        }
    }
    wrong
}

/// `source` with `line` added as the first field of `name`'s struct.
pub fn plant(source: &str, name: &str, line: &str) -> String {
    let header = format!("struct {name} {{\n");
    assert!(
        source.contains(&header),
        "precondition: the struct {name} to plant in"
    );
    source.replacen(&header, &format!("{header}{line}\n"), 1)
}

/// `source` without its line declaring `field`.
pub fn without(source: &str, field: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let gone: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| member(line).is_none_or(|(_, rest)| !rest.starts_with(&format!("{field}:"))))
        .collect();
    assert_eq!(
        gone.len() + 1,
        lines.len(),
        "precondition: one line declares {field}"
    );
    gone.join("\n")
}

/// Hold the census of `name`'s struct in `source` to its fields, and show that
/// it finds a field with no line and a line whose field is gone.
pub fn assert_listed<T>(source: &str, name: &str, census: &[(&str, T)]) {
    assert_eq!(
        gaps(source, name, census),
        Vec::<String>::new(),
        "defect: the census of {name}"
    );
    let planted = plant(source, name, "    by_peer: HashMap<NodeAddr, u64>,");
    assert_eq!(
        gaps(&planted, name, census),
        [format!("{name}.by_peer has no line")],
        "defect: a planted per-peer map is not found in {name}"
    );
    let (gone, _) = census[0];
    assert_eq!(
        gaps(&without(source, gone), name, census),
        [format!("{name}.{gone} is listed and is not a field")],
        "defect: a removed field of {name} still listed is not found"
    );
}

/// Names an owner's code does not use. An owner is a part of the node that is
/// told what happened and returns what is to be done, for the node's work queue
/// to have carried out. It has no `async` code, clock read, channel, log line
/// or use of `Node`, and its fields are private. A test of an owner cannot show
/// that: code that breaks a rule still gives the right effects.
///
/// The scan goes by names, so it does not see a clock read or a line logged
/// inside a function that an owner calls under another name.
const NEVER: &[&str] = &[
    "Node",
    "async",
    "await",
    "tracing",
    "HostClock",
    "SystemTime",
    "mono_ms",
    "mono_now",
    "wall_ms",
    "system_ms",
    "mpsc",
    "oneshot",
    "Sender",
    "Receiver",
];

/// Names an owner has of its own for a time it is given, and does not call.
const CLOCKS: &[&str] = &["now", "now_ms", "route_now", "session_now", "peer_now"];

/// The macros that log.
const LINES: &[&str] = &["trace", "debug", "info", "warn", "error", "event"];

/// The names in `source` that code which only decides does not use.
pub fn words(source: &str) -> Vec<String> {
    let toks = tokens(source);
    let mut found = Vec::new();
    for (i, (_, word)) in toks.iter().enumerate() {
        let word = word.as_str();
        let next = toks.get(i + 1).map_or("", |(_, next)| next.as_str());
        if NEVER.contains(&word)
            || (CLOCKS.contains(&word) && next == "(")
            || (LINES.contains(&word) && next == "!")
        {
            found.push(word.to_string());
        }
    }
    found
}

/// What in `source`, the file of the owner `name`, does more than decide.
pub fn breaches(source: &str, name: &str) -> Vec<String> {
    let mut found = words(source);
    for (vis, field, _) in fields(source, name) {
        if !vis.is_empty() {
            found.push(format!("{vis} {field}"));
        }
    }
    found
}

/// Hold `source`, which `file` has, to what the owner `name` may do, and show
/// that the scan finds a planted line of each kind in it.
pub fn assert_decides(file: &str, source: &str, name: &str) {
    assert_eq!(
        breaches(source, name),
        Vec::<String>::new(),
        "defect: {file} does more than decide"
    );
    for (line, word) in [
        ("async fn go() {}", "async"),
        ("fn go() { later.await }", "await"),
        ("fn go(node: &mut Node) {}", "Node"),
        ("use tracing::instrument;", "tracing"),
        ("fn go() { debug!(\"gone\") }", "debug"),
        ("fn go() { HostClock.elapsed() }", "HostClock"),
        ("fn go() { crate::time::mono_ms() }", "mono_ms"),
        ("fn go() { std::time::Instant::now() }", "now"),
        ("fn go() { Self::route_now() }", "route_now"),
        ("use tokio::sync::mpsc;", "mpsc"),
    ] {
        assert_eq!(
            breaches(&format!("{source}\n{line}\n"), name),
            [word],
            "defect: a planted line is not found in {file}: {line}"
        );
    }
    assert_eq!(
        breaches(&plant(source, name, "    pub(crate) x: u64,"), name),
        ["pub(crate) x"],
        "defect: a field others can reach is not found in {file}"
    );
    let told = "// async fn go(node: &Node) { debug!(now()) }\nfn go(now: u64) { at(now) }";
    assert_eq!(
        breaches(&format!("{source}\n{told}\n"), name),
        Vec::<String>::new(),
        "defect: a comment, or a time that is given, is taken for a breach"
    );
}

#[cfg(test)]
#[path = "tests/scan.rs"]
mod tests;
