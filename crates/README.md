# crates

The workspace's crates, one directory each. The workspace manifest one level
up (`../Cargo.toml`) takes every directory here as a member and as a default
member, so a bare `cargo build`, `cargo clippy` or `cargo test` at the top of
the repository covers them all, and a crate added here needs no edit there.

- `fips/`: package `fips-mesh`, library `fips`. The daemon and the control
  tools (`fips`, `fipsctl`, `fipstop`, `fips-gateway`), the library they are
  built on, its benchmarks and the native datagram API examples. Published on
  crates.io, and the one package the `.deb` is built from.
- `fips-core/`: package `fips-core`, the `no_std` protocol core fips-mesh
  builds on. Published on crates.io with fips-mesh, at the same version;
  fips-mesh requires exactly that version of it.
- `repo-checks/`: package `fips-repo-checks`, checks on the repository as a
  whole (the packaging files, the shipped configurations, rules that span
  both crates' sources), run as its unit tests. Never published; nothing may
  depend on it.

## Rules for adding or changing a crate

- Keep crates one level deep, directly under this directory, so the
  `../../` paths a manifest uses to reach the top of the repository and the
  `crates/<name>` patterns the scripts use stay uniform.
- Name every package `fips-*`. GitHub CI's cache prune selects the
  workspace's own build products by that prefix.
- Every crate must build on every target the workspace builds for, empty if
  need be: the bare workspace commands build all of them everywhere.
- The version, edition, licence and the other shared package fields come
  from `[workspace.package]` in the top-level manifest, the build profiles
  from its `[profile.*]` tables (cargo reads profiles from there only), and
  shared dependencies from `[workspace.dependencies]`. Those dependency
  entries turn their default features off, so a crate that needs a
  dependency's defaults writes `default-features = true` when it inherits it;
  `testing/check-members.sh`, which builds each member on its own in local CI
  and GitHub CI, fails a crate that forgets.
- Scripts select a package by name (`cargo ... -p <name>`, or by name in
  `cargo metadata`), never by manifest path, so a crate can move without
  breaking them.
- The repository's source scans (`testing/check-comment-refs.sh`,
  `testing/check-portable-atomics.py`, `testing/check-log-strings.py`) read
  the `src/` directory of every crate here, so a new crate is held to them
  without an edit to the scans.
- Any crate fips-mesh depends on must be publishable on crates.io before
  fips-mesh is published.
- A crate that is published goes into the `CRATES` list in
  `testing/check-crate.sh`, in publication order; that script fails when
  the workspace's publishable members and its list differ. A crate that is
  not published sets `publish = false`.
