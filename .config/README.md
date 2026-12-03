# .config

Tool configuration that the tools find by this path. There is one file, read
by cargo-nextest, which looks for `.config/nextest.toml` at the workspace
root. `cargo test` ignores it.

## Files

- `nextest.toml`: how nextest runs the workspace's tests.
  - `nextest-version`: the minimum nextest a host may run, and the exact
    version the install steps in `.github/workflows/ci.yml` pin.
  - Two profiles. `default` is what a local `cargo nextest run` uses, and
    `testing/ci-local.sh` runs that when nextest is installed. `ci` is what
    the GitHub unit-test jobs use (`cargo nextest run --all --profile ci`);
    it adds a JUnit report at `target/nextest/ci/junit.xml` and retries a
    failed test twice.
  - A per-test limit in both profiles: a test is ended after 300 s and fails
    as a timeout naming it, and the known-slow tests listed near the end get
    480 s.
  - Three test groups, `node-large`, `node-synthetic` and `node-settle`,
    each running one test at a time, with the filters that place tests in
    them. `node-settle` holds the `settle` and `path_control` node test
    modules, whose narrower socket use lets them run beside
    `node-synthetic` rather than inside it.
  - Four threads reserved for the rekey interleaving explorer, which runs
    scenarios on up to four threads of its own.

The comments in the file give the reasoning behind each setting; read them
before changing one.

## How it relates to the rest of the tree

- `testing/check-node-test-groups.py` recomputes the groups' membership
  from the source and fails when a socket-opening node test module or a
  holder of `lock_large_network_test()` is outside its group, and when a
  `settle` or `path_control` test reaches a socket kind `node-settle` does
  not allow without an entry in `testing/node-test-groups/exemptions.toml`.
  It also fails when a `slow-timeout` lacks `terminate-after`, and when
  `nextest-version` and the pin in `ci.yml` differ. Its fixtures are in
  `testing/node-test-groups/`, whose README explains the groups.
- `testing/check-nextest-flaky.sh` reads the `ci` profile's JUnit report on
  GitHub and annotates tests that passed only on retry; its fixtures are in
  `testing/nextest-flaky/`.
- `WORKERS` in `crates/fips-core/src/testutil.rs`, the most threads the explorer's
  runner uses at once, is the number this file declares in
  `threads-required`. The two change together.

## Rules for changing it

- The retries are in `ci` only, on purpose. They absorb packet loss on shared
  hosted runners; locally a test that fails once fails the run, because a
  failure under load is a bug to fix rather than to retry past.
- A node test module that starts opening a real socket goes into
  `node-synthetic`'s filter, or the guard fails. `node-settle` takes no
  other module: adding one means editing `SETTLE_MODULES` in the guard and
  stating the module's traffic there. The group filters keep the
  one shape the guard parses: anchored, scoped to `package(fips-mesh)`, one
  alternation. The `node-large` override comes first in each profile, since
  nextest takes the group from the first override that matches.
- The known-slow and thread-count filters are not package-scoped, because
  naming a package the workspace lacks is an error in nextest and the same
  file serves every branch, while a test name a branch lacks simply matches
  nothing.
- Each profile spells out its own limits and overrides. A change to one
  profile's group, limit or thread override normally belongs in the other
  too.
- Keep `terminate-after` on every `slow-timeout`. Without it a hung test runs
  until the job's timeout cancels the whole job, and no result names the
  test.
