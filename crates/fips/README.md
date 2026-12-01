# crates/fips

The fips-mesh package: the `fips` library, the four binaries built on it,
their benchmarks and the two native datagram API examples. It is published on
crates.io as `fips-mesh`, since `fips` there is an unrelated crate; the
library and every binary keep the name `fips`. The repository's top-level
`README.md` is the crate's README on crates.io; this file describes the
directory for someone changing it and is not packaged.

## Files

- `Cargo.toml`: the package manifest. The version and the shared package
  fields are inherited from the workspace manifest two levels up, where a
  release changes the version; the features, the `[[bin]]` and `[[bench]]`
  targets and `[package.metadata.deb]`, from which the `.deb` is built, are
  here.
- `build.rs`: embeds the git revision and target in the binaries, sets the
  BLE `cfg` flags and `fips_repo_inventory` (below), and on macOS links
  `Info.plist` into the `fips` binary.
- `Info.plist`: the bundle dictionary carrying
  `NSBluetoothAlwaysUsageDescription`. `build.rs` links it into the `fips`
  binary's `__TEXT,__info_plist` section with `-sectcreate`, because macOS
  kills a process that uses CoreBluetooth without that key and a bare
  executable has no bundle to carry it. It lives here, beside its only
  reader, so a build of the published crate finds it.
- `LICENSE`: a symbolic link to the top-level `LICENSE`. cargo packages the
  file's contents, so the published crate carries the licence text.
- `src/`: the library and the binaries; its `README.md` describes the
  modules.
- `benches/`: Criterion micro-benchmarks.
- `examples/`: the two native datagram API programs, built as cargo example
  targets.

## Rules for changing it

- The `include` list in `Cargo.toml` is what the published crate carries.
  Nothing outside this directory can be in it, and no library test may read
  a file outside it: `testing/check-crate.sh` runs the library's tests from
  the unpacked crate. A check that reads the rest of the repository belongs
  in `../repo-checks/`, which is never published.
- The one exception is the map of pinned defects in
  `src/node/tests/settle/explore/`, which uses the explorer's internals and
  reads `testing/ignored-tests.txt`. It compiles only under the
  `fips_repo_inventory` `cfg`. `build.rs` sets it when the workspace manifest
  two levels up has this directory as its `crates/fips` and the inventory is
  present, and fails the build when that workspace is there and the
  inventory is not, so the repository never drops the test unseen. A
  published crate has no such workspace, so the test is absent from it. A
  build of the repository from a partial copy, such as the example
  Dockerfiles that copy `crates/`, must copy the inventory too.
- `[package.metadata.deb]` names packaging and documentation files as
  `../../packaging/...` and `../../docs/...`, relative to this directory. Its
  binary paths, `target/release/...`, are the workspace's target directory,
  not a directory here; cargo-deb resolves them that way and maps them to
  `target/<triple>/release/` under `--target`. `packaging/debian/build-deb.sh`
  names this package with `-p fips-mesh`.
- `build.rs` looks for `.git` in this directory and each directory above it,
  since the checkout's top is two levels up.
