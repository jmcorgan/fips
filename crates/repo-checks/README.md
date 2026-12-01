# crates/repo-checks

Package `fips-repo-checks`: checks on the repository as a whole, run as this
crate's unit tests. Each reads files outside any one published crate, so it
cannot live in one: fips-mesh's library tests run from its unpacked `.crate`
when the publication check runs (`testing/check-crate.sh`), and a test there
that read the repository would fail for anyone building the published crate.
This crate is never published.

It is a workspace member and a default member, like every crate under
`crates/`, so `cargo test`, `cargo test --lib` and `cargo nextest run --all`
at the top of the repository run its checks, in local CI and in GitHub CI's
unit-test jobs.

## Files

- `Cargo.toml`: the manifest. `publish = false`; fips-mesh and `serde_yaml`
  are dev-dependencies, for the check that parses a shipped configuration.
- `src/`: the empty library and its tests; `src/README.md` lists the checks.

## Rules for changing it

- No crate may depend on this one: a published crate that did could not be
  published.
- A check belongs here when it reads a file outside the crate whose
  behaviour it guards. A check that reads only one crate's own files stays
  in that crate.
- Checks find the repository through `repo_root()` in `src/tests/mod.rs`,
  two levels above this directory, which fails by name if the workspace
  manifest is not there.
