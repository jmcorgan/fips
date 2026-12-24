#!/usr/bin/env python3
"""Check that every interop Phase 8 zero check can see the lines it counts.

`interop-test.sh` ends a run by counting, on every node, the log lines that
match each key of its GLOBAL_PATTERNS table, and fails on any count above zero.
A count of zero proves something only if the daemon would have written the
line. Most of these lines are `debug!` events, and the daemon writes a debug
event only when the RUST_LOG that `generate-configs.sh` puts in the compose
file enables debug for the event's target. A pattern whose line is logged at a
level that RUST_LOG leaves off reads zero in every run, and its check passes
whatever happened.

The session decrypt failures among them are judged by `fsp-refusals.py`, which
sets aside those that the rekey lines around them explain. The lines it reads
for that (its CURRENT_LINES) are checked the same way: without those that end
a rekey, the judge would excuse more than it should.

`testing/check-log-strings.py` already requires each pattern's text to occur
somewhere in the crate sources. This check adds the level. For each
alternation branch of each GLOBAL_PATTERNS key it finds the tracing macros
(`trace!` to `error!`, and `event!`) in non-test code in the crate sources
(the root package's `src/`, or each `crates/*/src/` in a workspace) whose
string literals contain the branch's literal text, works out each macro's
target (its module path, or an explicit `target:`), and fails unless every
such macro is enabled by the generated RUST_LOG. The RUST_LOG read is the
base line every run gets, not the multipath additions, because Phase 8 runs in
every mode.

Test code is what no interop image contains: an item, or a module loaded by
`mod name;`, under a cfg that a plain release build of the binaries leaves
off (`test`, or the `test-hooks` feature), and files the tree's naming rules
mark as tests.

A branch that no tracing macro carries fails too, unless it is named in
ALLOWED (in check-log-strings.py, for text the runtime or the subscriber
writes) or in DISPLAY_TEXT below (for an error's Display text, which reaches a
log line only through some caller's `error = %e` field, so no single level
applies). Each DISPLAY_TEXT entry names the one error variant whose Display
text it is, and carries its reason. An entry fails when no pattern uses it,
when that variant's non-test `#[error(...)]` attribute no longer contains the
text, or when no non-test code constructs the variant, so the list cannot go
stale unnoticed. Another error that happens to share the text does not count,
nor do comments and other string literals, nor does a pattern that names the
variant: a match arm, an `if let`, or a `matches!`, including through tuple,
slice and struct-field patterns. The reading is by tokens, and two pattern
shapes still read as constructions: a struct field whose variant follows `&`,
`ref`, `mut` or `name @` (in a `matches!` too), and a typed let-else
(`let PAT: Type = expr else { ... }`). Such a pattern would keep an entry from
failing; none occurs in the tree.

It reads only the source at this checkout. The older releases the harness
also runs are not checked here; their log sites are read by hand when the
pattern table or the RUST_LOG line changes.

Usage: testing/interop/check-log-levels.py [--verbose]
Exit:  0 every pattern is live, 1 otherwise, 2 when a file it needs cannot be
       parsed.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
DRIVER = HERE / "interop-test.sh"
GENERATOR = HERE / "generate-configs.sh"
JUDGE = HERE / "fsp-refusals.py"

# Error Display texts a pattern may match, each with the `Enum::Variant` whose
# Display it is and where that error is logged. Keep this short: a pattern
# resting on one of these is only as live as the callers that log the error.
DISPLAY_TEXT = {
    "handshake failed": (
        "NodeError::HandshakeFailed",
        "a local failure to start a Noise handshake; callers log it as an "
        "error field in node::lifecycle: at warn for a discovered peer's "
        "auto-connect and for a Nostr NAT traversal adoption, and at debug "
        "(off at the generated RUST_LOG) for a configured peer's dial, which "
        "moves to its next address, and for a LAN-discovered peer's dial"
    ),
}

# What to do about each kind of problem, printed after the problems found.
HINTS = {
    "level": (
        "Enable the line's target at its level in generate-configs.sh's "
        "RUST_LOG_LINE,\nor change the pattern to a line that is logged."
    ),
    "unlogged": (
        "Change the pattern to text a non-test tracing macro logs. Text the "
        "runtime or the\nsubscriber writes belongs in check-log-strings.py's "
        "ALLOWED, and an error's\nDisplay text in DISPLAY_TEXT here."
    ),
    "display": (
        "Bring the DISPLAY_TEXT entry in check-log-levels.py in line with the "
        "source: name\nthe variant whose #[error(...)] text it is and that "
        "non-test code constructs,\nor drop the entry and the pattern branch "
        "that rests on it."
    ),
}

LEVELS = {"trace": 5, "debug": 4, "info": 3, "warn": 2, "error": 1, "off": 0}
MACROS = {"trace", "debug", "info", "warn", "error"}


def load_script(path: Path):
    """A script loaded as a module, for a file name `import` cannot take."""
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def global_patterns() -> list[tuple[int, str]]:
    """The GLOBAL_PATTERNS keys in interop-test.sh, with their line numbers."""
    lines = DRIVER.read_text(encoding="utf-8").splitlines()
    key = re.compile(r'^\s*\["([^"$]+)"\]=')
    found, inside = [], False
    for n, line in enumerate(lines, 1):
        if re.match(r"^\s*declare -A GLOBAL_PATTERNS=\(", line):
            inside = True
            continue
        if inside:
            if line.strip() == ")":
                break
            m = key.match(line)
            if m:
                found.append((n, m.group(1)))
    return found


def rust_log() -> str:
    """The base RUST_LOG value generate-configs.sh writes for every run."""
    text = GENERATOR.read_text(encoding="utf-8")
    values = re.findall(r'^RUST_LOG_LINE="RUST_LOG=([^"]+)"$', text, re.M)
    if len(values) != 1:
        raise ValueError(
            f"expected one RUST_LOG_LINE=\"RUST_LOG=...\" assignment in "
            f"{GENERATOR.relative_to(REPO)}, found {len(values)}"
        )
    return values[0]


def parse_filter(value: str) -> tuple[int, list[tuple[str, int]]]:
    """A RUST_LOG value as (default level, [(target, level)]).

    Only the forms generate-configs.sh writes are accepted: a bare level and
    `target=level`. Anything else is refused rather than guessed at.
    """
    default, directives = LEVELS["error"], []
    for part in value.split(","):
        part = part.strip()
        if "=" in part:
            target, level = part.split("=", 1)
        else:
            target, level = "", part
        level = level.strip().lower()
        if level not in LEVELS or any(c in target for c in "[]{}"):
            raise ValueError(f"RUST_LOG directive {part!r} is not target=level")
        if target:
            directives.append((target, LEVELS[level]))
        else:
            default = LEVELS[level]
    return default, directives


def enabled(target: str, level: str, rust_filter) -> bool:
    """Whether the filter passes an event, as tracing-subscriber's EnvFilter
    decides it: the directive with the longest target that prefixes the
    event's target wins, and the bare level applies when none does."""
    default, directives = rust_filter
    best, best_len = default, -1
    for prefix, lvl in directives:
        if target.startswith(prefix) and len(prefix) > best_len:
            best, best_len = lvl, len(prefix)
    return LEVELS[level] <= best


@dataclass
class Token:
    """One lexical token: kind is ident, str or punct."""

    kind: str
    text: str
    line: int


def tokenize(src: str) -> list[Token]:
    """Rust source as identifiers, string literals and punctuation.

    Comments, numbers, char literals and lifetimes are dropped. String
    literals keep their unescaped-enough content: escapes stay as written,
    which is what a literal log text compares against.
    """
    tokens, i, line, n = [], 0, 1, len(src)
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    line += src[i] == "\n"
                    i += 1
        elif m := re.compile(r'b?r(#*)"').match(src, i):
            end = '"' + m.group(1)
            j = src.find(end, m.end())
            j = n if j < 0 else j
            body = src[m.end():j]
            tokens.append(Token("str", body, line))
            line += body.count("\n")
            i = j + len(end)
        elif c == '"' or src.startswith('b"', i):
            start = i = i + (2 if c == "b" else 1)
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
            body = src[start:i]
            # A backslash-newline continues the literal without the break.
            body = re.sub(r"\\\n\s*", "", body)
            tokens.append(Token("str", body, line))
            line += src[start:i].count("\n")
            i += 1
        elif c == "'":
            # A char literal ('x', '\n', '\u{..}') or a lifetime ('a).
            if i + 1 < n and src[i + 1] == "\\":
                j = src.find("'", i + 2)
                i = n if j < 0 else j + 1
            elif i + 2 < n and src[i + 2] == "'":
                i += 3
            else:
                i += 1
        elif c.isalpha() or c == "_":
            m = re.compile(r"\w+").match(src, i)
            tokens.append(Token("ident", m.group(0), line))
            i = m.end()
        elif c.isdigit():
            i = re.compile(r"[\w.]+").match(src, i).end()
        else:
            tokens.append(Token("punct", c, line))
            i += 1
    return tokens


def brackets(tokens: list[Token]) -> tuple[list[int], list[int]]:
    """For each token, the index of its partner bracket (-1 for a token that
    is not a bracket) and of the innermost opening bracket around it (-1 at
    the top level)."""
    partner, parent, stack = [-1] * len(tokens), [-1] * len(tokens), []
    for j, t in enumerate(tokens):
        parent[j] = stack[-1] if stack else -1
        if t.kind != "punct":
            continue
        if t.text in "([{":
            stack.append(j)
        elif t.text in ")]}" and stack:
            opener = stack.pop()
            partner[opener], partner[j] = j, opener
            parent[j] = stack[-1] if stack else -1
    return partner, parent


def path_start(tokens: list[Token], i: int) -> int:
    """Index of the first segment of the `a::b::c` path whose last segment
    is tokens[i]."""
    while i >= 3 and tokens[i - 1].text == ":" and tokens[i - 2].text == ":":
        if tokens[i - 3].kind != "ident":
            break
        i -= 3
    return i


def in_matches_pattern(tokens: list[Token], opener: int, start: int) -> bool:
    """Whether tokens[start] sits in the pattern of a `matches!(expr,
    pattern)` whose argument list opens at tokens[opener]: after the first
    top-level comma, and before any top-level `if` guard."""
    if opener < 2 or tokens[opener - 1].text != "!":
        return False
    if tokens[opener - 2].text != "matches":
        return False
    seen_comma, depth = False, 0
    for t in tokens[opener + 1:start]:
        if t.kind == "punct" and t.text in "([{":
            depth += 1
        elif t.kind == "punct" and t.text in ")]}":
            depth -= 1
        elif depth == 0 and t.text == ",":
            seen_comma = True
        elif depth == 0 and t.text == "if" and seen_comma:
            return False
    return seen_comma


def path_ref(
    tokens: list[Token], i: int, partner: list[int], parent: list[int]
) -> tuple[str, bool] | None:
    """`Enum::Variant` when tokens[i:i + 4] is such a path, with whether the
    use constructs it.

    The use is stepped out through every parenthesis, bracket and struct
    field group it is an element of, and is a pattern when the token after
    the outermost of them is `=` (not `==`), `|` or `if`, or when one of
    them is a `matches!` pattern. So `Err(Enum::Variant(_)) =>`,
    `if let Some(Enum::Variant(e)) = x` and `matches!(x, Err(Enum::Variant(_)))`
    are patterns, and anything else counts as a construction, including the
    shapes the module docstring lists: a struct field whose path follows `&`,
    `ref`, `mut` or `name @`, and a typed let-else, whose `=` follows the type
    rather than the pattern. A block or match body is not stepped out of, so
    a use ending a match arm's body (`_ => Enum::Variant(e),`) is a
    construction. A value built inside a match guard
    (`x if x == Some(Enum::Variant) =>`) reads as a pattern, which can only
    make the check fail, never pass.
    """
    n = len(tokens)
    if i + 3 >= n or tokens[i].kind != "ident":
        return None
    if [t.text for t in tokens[i + 1:i + 3]] != [":", ":"]:
        return None
    if tokens[i + 3].kind != "ident":
        return None
    name = f"{tokens[i].text}::{tokens[i + 3].text}"
    start, j = path_start(tokens, i), i + 4
    if j < n and tokens[j].text in "({" and partner[j] >= 0:
        j = partner[j] + 1
    # Step out through each bracket group the use is an element of, so the
    # token tested is the one after the outermost such group.
    while j < n and tokens[j].text in ",)]}":
        opener = parent[j] if tokens[j].text == "," else partner[j]
        if opener < 0:
            break
        if tokens[opener].text == "{":
            # A brace group is stepped out of only for a struct field
            # (`Name { field: Enum::Variant(..) }`); otherwise it is a block
            # or a match body, and what follows it says nothing about this use.
            field = (
                start >= 3 and tokens[start - 1].text == ":"
                and tokens[start - 2].kind == "ident"
                and tokens[start - 3].text in ("{", ",")
                and parent[start] == opener
            )
            if not field:
                break
        if tokens[opener].text == "(" and in_matches_pattern(tokens, opener, start):
            return name, False
        start = opener
        if opener >= 1 and tokens[opener - 1].kind == "ident":
            start = path_start(tokens, opener - 1)
        j = partner[opener] + 1
    after = tokens[j].text if j < n else ""
    if after == "=" and j + 1 < n and tokens[j + 1].text == "=":
        after = "=="
    return name, after not in ("=", "|", "if")


def error_owner(tokens: list[Token], i: int, enums: list[tuple[str, int]]) -> str:
    """The `Enum::Variant` (or struct) an `#[error(...)]` attribute ending at
    tokens[i - 1] describes: the next name after any further attributes."""
    while i + 1 < len(tokens) and tokens[i].text == "#" and tokens[i + 1].text == "[":
        i = matching_close(tokens, i + 1) + 1
    while i < len(tokens) and tokens[i].text in ("pub", "struct", "(", "crate", ")"):
        i += 1
    name = tokens[i].text if i < len(tokens) else ""
    return f"{enums[-1][0]}::{name}" if enums else name


@dataclass
class Site:
    """A tracing macro call: where it is, its level, target and literals."""

    path: Path
    line: int
    level: str
    target: str
    literals: list[str]


def matching_close(tokens: list[Token], i: int) -> int:
    """Index of the bracket closing the one at tokens[i]."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for j in range(i, len(tokens)):
        t = tokens[j]
        if t.kind != "punct":
            continue
        if t.text in pairs:
            stack.append(pairs[t.text])
        elif stack and t.text == stack[-1]:
            stack.pop()
            if not stack:
                return j
    return len(tokens) - 1


def cfg_value(tokens: list[Token], i: int) -> tuple[bool | None, int]:
    """The value of the cfg predicate starting at tokens[i] in a build with
    neither `test` nor the `test-hooks` feature, and the index after it.

    None means the predicate depends on something else (a target, another
    feature), so some non-test build may satisfy it.
    """
    t = tokens[i]
    nxt = tokens[i + 1] if i + 1 < len(tokens) else None
    if nxt is not None and nxt.text == "(" and t.text in ("all", "any", "not"):
        close = matching_close(tokens, i + 1)
        values, j = [], i + 2
        while j < close:
            value, j = cfg_value(tokens, j)
            values.append(value)
            if j < close and tokens[j].text == ",":
                j += 1
        if t.text == "not":
            known = len(values) == 1 and values[0] is not None
            value = (not values[0]) if known else None
        else:
            # all() is decided by a false member, any() by a true one.
            decisive = t.text == "any"
            if decisive in values:
                value = decisive
            else:
                value = None if None in values else not decisive
        return value, close + 1
    if nxt is not None and nxt.text == "=":
        value = tokens[i + 2]
        off = t.text == "feature" and value.text == "test-hooks"
        return (False if off else None), i + 3
    return (False if t.text == "test" else None), i + 1


def is_test_cfg(attr: list[Token]) -> bool:
    """Whether an attribute is a cfg that only a test build satisfies.

    It is when the predicate is false with `test` and the `test-hooks`
    feature off, as in the plain `cargo build --release --bin ...` that
    build-images.sh makes the interop images with: `cfg(test)`,
    `cfg(all(test, unix))` and `cfg(any(test, feature = "test-hooks"))` are
    test-only, while `cfg(not(test))` and `cfg(any(test, windows))` are not.
    """
    if len(attr) < 3 or attr[0].text != "cfg" or attr[1].text != "(":
        return False
    value, _ = cfg_value(attr, 2)
    return value is False


def item_end(tokens: list[Token], i: int) -> int:
    """Index of the last token of the item, field, variant, match arm or
    statement starting at tokens[i]."""
    j = i
    while j < len(tokens):
        t = tokens[j]
        if t.kind == "punct" and t.text in ";,":
            return j
        if t.kind == "punct" and t.text == "}":
            return j - 1
        if t.kind == "punct" and t.text == "{":
            return matching_close(tokens, j)
        if t.kind == "punct" and t.text in "([":
            j = matching_close(tokens, j)
        j += 1
    return len(tokens) - 1


def path_attr(attr: list[Token]) -> str | None:
    """The file named by a `#[path = "..."]` attribute's tokens, else None."""
    if len(attr) == 3 and attr[0].text == "path" and attr[2].kind == "str":
        return attr[2].text
    return None


def test_module(
    path: Path, item: list[Token], mods: list[tuple[str, int]],
    explicit: str | None,
) -> Path | None:
    """The file a test-only `mod name;` declaration in `path` loads, if
    `item` (the tokens after its cfg attribute) is one; None otherwise.

    `explicit` is a `#[path = "..."]` seen before the cfg attribute; one
    after it is read from `item`. Either is relative to the declaring file's
    directory. Without one, a module declared in mod.rs, lib.rs or main.rs
    is a sibling file, and one declared in foo.rs lives under foo/; either
    may be name.rs or name/mod.rs.
    """
    j = 0
    while j < len(item) and item[j].text == "#":
        close = matching_close(item, j + 1)
        explicit = path_attr(item[j + 2:close]) or explicit
        j = close + 1
    if j < len(item) and item[j].text == "pub":
        j += 1
        if j < len(item) and item[j].text == "(":
            j = matching_close(item, j) + 1
    words = [t.text for t in item[j:j + 3]]
    if len(words) < 3 or words[0] != "mod" or words[2] != ";":
        return None
    name = words[1]
    base = path.parent
    if path.stem not in ("mod", "lib", "main"):
        base = base / path.stem
    for inline, _ in mods:
        base = base / inline
    if explicit is not None:
        return (path.parent / explicit).resolve()
    if (base / f"{name}.rs").exists():
        return (base / f"{name}.rs").resolve()
    return (base / name / "mod.rs").resolve()


def macro_sites(
    path: Path, base: str
) -> tuple[list[Site], list[tuple[str, str]], set[str], list[Path]]:
    """Every non-test tracing macro call in one file, its non-test
    `#[error(...)]` string literals with the variant each describes, the
    `Enum::Variant` paths its non-test code constructs, and the files its
    test-only `mod name;` declarations load."""
    tokens = tokenize(path.read_text(encoding="utf-8", errors="replace"))
    partner, parent = brackets(tokens)
    sites, displays, testmods, mods, enums, i = [], [], [], [], [], 0
    built = set()
    explicit = None
    while i < len(tokens):
        t = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        if t.kind == "punct" and t.text == "#" and nxt and nxt.text in "[!":
            k = i + 1 if nxt.text == "[" else i + 2
            close = matching_close(tokens, k)
            attr = tokens[k + 1:close]
            if nxt.text == "[" and is_test_cfg(attr):
                end = item_end(tokens, close + 1)
                item = tokens[close + 1:end + 1]
                found = test_module(path, item, mods, explicit)
                if found is not None:
                    testmods.append(found)
                i, explicit = end + 1, None
                continue
            if nxt.text == "[" and attr and attr[0].text == "error":
                owner = error_owner(tokens, close + 1, enums)
                displays.extend((owner, a.text) for a in attr if a.kind == "str")
            explicit = path_attr(attr) or explicit
            i = close + 1
            continue
        explicit = None
        if t.kind == "punct" and t.text == "}" and mods and mods[-1][1] == i:
            mods.pop()
        if t.kind == "punct" and t.text == "}" and enums and enums[-1][1] == i:
            enums.pop()
        if t.kind == "ident" and t.text == "enum" and nxt and nxt.kind == "ident":
            j = i + 2
            while j < len(tokens) and tokens[j].text not in "{;":
                j += 1
            if j < len(tokens) and tokens[j].text == "{":
                enums.append((nxt.text, matching_close(tokens, j)))
        ref = path_ref(tokens, i, partner, parent)
        if ref is not None and ref[1]:
            built.add(ref[0])
        if (
            t.kind == "ident" and t.text == "mod" and nxt and nxt.kind == "ident"
            and i + 2 < len(tokens) and tokens[i + 2].text == "{"
        ):
            mods.append((nxt.text, matching_close(tokens, i + 2)))
            i += 3
            continue
        is_macro = (
            t.kind == "ident" and (t.text in MACROS or t.text == "event")
            and nxt and nxt.text == "!"
            and i + 2 < len(tokens) and tokens[i + 2].text in "({["
        )
        if not is_macro:
            i += 1
            continue
        close = matching_close(tokens, i + 2)
        body = tokens[i + 3:close]
        level = t.text
        if t.text == "event":
            names = [b.text.lower() for b in body[:8] if b.kind == "ident"]
            level = next((w for w in names if w in MACROS), "")
        target = "::".join([base] + [m[0] for m in mods])
        for k in range(len(body) - 2):
            if (
                body[k].text == "target" and body[k + 1].text == ":"
                and body[k + 2].kind == "str"
            ):
                target = body[k + 2].text
        literals = [b.text for b in body if b.kind == "str"]
        if level and literals:
            sites.append(Site(path, t.line, level, target, literals))
        i = close + 1
    return sites, displays, built, testmods


def crate_roots() -> list[tuple[Path, str]]:
    """Each package's src/ with its library name."""
    roots = []
    for manifest in [REPO / "Cargo.toml", *sorted(REPO.glob("crates/*/Cargo.toml"))]:
        src = manifest.parent / "src"
        if not src.is_dir():
            continue
        names, section = {}, None
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if m := re.match(r"^\s*(\[\[?[\w.-]+\]\]?)\s*$", line):
                section = m.group(1)
            elif m := re.match(r'^\s*name\s*=\s*"([^"]+)"', line):
                names.setdefault(section, m.group(1))
        name = names.get("[lib]") or names["[package]"]
        roots.append((src, name.replace("-", "_")))
    return roots


def module_path(src: Path, crate: str, path: Path) -> str:
    """The module path tracing uses as the default target for a file.

    A file under src/bin/ belongs to that binary's crate, named for its file
    or directory.
    """
    parts = list(path.relative_to(src).with_suffix("").parts)
    if parts[0] == "bin":
        crate, parts = parts[1].replace("-", "_"), parts[2:]
        if parts and parts[0] == "main":
            parts = parts[1:]
    if parts and parts[-1] in ("mod", "lib", "main"):
        parts = parts[:-1]
    return "::".join([crate] + parts)


def is_test_file(path: Path) -> bool:
    """Test-only source files, by the tree's naming rules."""
    stem = path.stem
    return (
        "tests" in path.parts or stem in ("tests", "testutil", "testkit")
        or stem.endswith("_tests")
    )


def under_test_module(path: Path, testmods: set[Path]) -> bool:
    """Whether a file is a test-only module or one of its submodules.

    A submodule of name.rs lives under name/, and one of name/mod.rs under
    name/.
    """
    path = path.resolve()
    for mod in testmods:
        tree = mod.parent if mod.name == "mod.rs" else mod.with_suffix("")
        if path == mod or tree in path.parents:
            return True
    return False


def all_sites() -> tuple[list[Site], list[tuple[str, str]], set[str]]:
    """Every non-test tracing macro in the crate sources, every non-test
    error Display text with its variant, and every `Enum::Variant` that
    non-test code constructs.

    A file is test-only when its name says so, or when the `mod name;` that
    loads it, or one of its parent modules, sits under a test-only cfg.
    """
    per_file, testmods = [], set()
    for src, crate in crate_roots():
        for path in sorted(src.rglob("*.rs")):
            if is_test_file(path.relative_to(src)):
                continue
            module = module_path(src, crate, path)
            found, texts, refs, tests = macro_sites(path, module)
            per_file.append((path, found, texts, refs))
            testmods.update(tests)
    sites, displays, built = [], [], set()
    for path, found, texts, refs in per_file:
        if under_test_module(path, testmods):
            continue
        sites.extend(found)
        displays.extend(texts)
        built.update(refs)
    return sites, displays, built


def main() -> int:
    verbose = "--verbose" in sys.argv
    # check-log-strings.py has the pattern helpers and the allow-list.
    strings = load_script(REPO / "testing" / "check-log-strings.py")
    judge_lines = load_script(JUDGE).CURRENT_LINES
    try:
        patterns = global_patterns()
        value = rust_log()
        rust_filter = parse_filter(value)
    except ValueError as e:
        print(f"log-level check: {e}")
        return 2
    if not patterns:
        print(f"log-level check: no GLOBAL_PATTERNS table in {DRIVER.relative_to(REPO)}")
        return 2
    if not judge_lines:
        print(f"log-level check: no CURRENT_LINES in {JUDGE.relative_to(REPO)}")
        return 2
    checked = [
        (f"{DRIVER.relative_to(REPO)}:{n} {pattern!r}", pattern)
        for n, pattern in patterns
    ] + [
        (f"{JUDGE.relative_to(REPO)} {text!r}", re.escape(text))
        for text in judge_lines
    ]
    sites, displays, built = all_sites()
    if verbose:
        print(f"  RUST_LOG={value}")

    problems, used_display = [], set()
    for where, pattern in checked:
        for anchor in strings.literal_anchors(pattern):
            if anchor in strings.ALLOWED:
                if verbose:
                    print(f"  allow {where}: {anchor!r} ({strings.ALLOWED[anchor]})")
                continue
            if anchor in DISPLAY_TEXT:
                used_display.add(anchor)
                if verbose:
                    variant, reason = DISPLAY_TEXT[anchor]
                    print(f"  display {where}: {anchor!r} {variant} ({reason})")
                continue
            hits = [s for s in sites if any(anchor in lit for lit in s.literals)]
            if not hits:
                problems.append(
                    ("unlogged", f"{where}: no non-test tracing macro logs {anchor!r}")
                )
                continue
            for s in hits:
                at = f"{s.path.relative_to(REPO)}:{s.line} {s.level}! target {s.target}"
                if enabled(s.target, s.level, rust_filter):
                    if verbose:
                        print(f"  ok    {where}: {at}")
                else:
                    problems.append((
                        "level",
                        f"{where}: {at} is below the level RUST_LOG sets for it",
                    ))
    for text, (variant, _) in DISPLAY_TEXT.items():
        if text not in used_display:
            problems.append(
                ("display", f"DISPLAY_TEXT names {text!r}, which no pattern uses")
            )
        elif not any(o == variant and text in d for o, d in displays):
            problems.append((
                "display",
                f"DISPLAY_TEXT names {text!r} as {variant}'s Display text, "
                f"which its non-test #[error(...)] attribute does not contain",
            ))
        elif variant not in built:
            problems.append((
                "display",
                f"DISPLAY_TEXT names {text!r} as {variant}'s Display text, "
                f"and no non-test code constructs {variant}",
            ))

    print(
        f"log-level check: {len(checked)} patterns against "
        f"{len(sites)} tracing macros, {len(problems)} problems"
    )
    if problems:
        kinds = {kind for kind, _ in problems}
        if "level" in kinds:
            print(f"\nRUST_LOG written by {GENERATOR.relative_to(REPO)}: {value}")
        print()
        for _, p in problems:
            print(f"  {p}")
        for kind, hint in HINTS.items():
            if kind in kinds:
                print(f"\n{hint}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
