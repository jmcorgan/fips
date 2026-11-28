# `src/bin/fipstop/ui/tests/`

Unit tests for files in `src/bin/fipstop/ui/` that keep their tests outside
the source file. Each file here is a child module of the source file it
tests, declared from that file as `#[cfg(test)] #[path = "tests/<file>.rs"]
mod <name>;`, so it can reach the source file's private items. They run with
`cargo test --bin fipstop`.

- `helpers.rs` tests `../helpers.rs` as module `tests`: `truncate_hex`
  counts and cuts by character, so a non-ASCII character at the cut is kept
  whole rather than split (which panicked), an ASCII string longer than the
  field is cut to the field width with `...`, and a string that fits the
  field by characters is returned unchanged even when it is longer in bytes.
  `format_count` keeps every `u64` within six cells, switching from the
  plain number to an SI suffix at a million.

## Rules

- The render snapshot tests of the tabs are in `../snapshots.rs`, with
  their harness in `../testkit.rs`; they are not moved here. Tests of a
  helper or of other logic that needs no rendering go here.
