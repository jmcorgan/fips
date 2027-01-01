//! Reading Rust source as text, for tests that hold code to a rule no type can
//! state, such as that each field of a struct is on a list.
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

#[cfg(test)]
#[path = "tests/scan.rs"]
mod tests;
