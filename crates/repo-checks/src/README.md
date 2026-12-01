# crates/repo-checks/src

The library of `fips-repo-checks`, which holds no code: `lib.rs` declares
the test module and nothing else. The checks are in `tests/`, compiled only
for this crate's unit tests.

- `lib.rs`: the crate's documentation and `#[cfg(test)] mod tests;`.
- `tests/`: the checks, one file per subject; its `README.md` says what each
  holds.

## Rules for this level

- Add no library code here. A helper the checks share goes in
  `tests/mod.rs`.
