# testing/rpm-install

The RPM install suite: the `fips-mesh` package installed with dnf in systemd
containers, and checked for what an operator on AlmaLinux 9 or Fedora meets.
`testing/README.md` describes the suite's scenarios in detail; this file
says what is here and what holds it together. No scenario reaches a
distribution mirror: each runs on a prebuilt image pinned by digest, and the
package is built in a pinned tools image (`images/README.md`).

The package under test is built the way the release builds it: the `.deb` is
built in the pinned container, its binaries are recovered, and
`packaging/rpm/build-rpm-container.sh --no-build` packages them. That is the
path only the release workflow takes (`make rpm` and `make rpm-host` reach the
other branch), so this suite is where it is exercised.

## Files

- `test.sh`: the suite. Scenarios `almalinux9`, `fedora`, `no-resolver` and
  `upgrade`; with no scenario named it runs all four. `--deb PATH` packages
  the binaries from a given container-built `.deb`, `--rpm PATH` tests a
  package as given, and with neither it builds the `.deb` itself. It sources
  `testing/lib/systemd-container.sh`, `testing/lib/systemd-scenario.sh`,
  `testing/lib/image-build.sh` and `packaging/build-floor.env`, and takes
  each scenario's prebuilt runtime image from `images/images.sh --fetch`.
  It fetches every image the chosen scenarios use once, before the first
  scenario, and stops at the first that fails, so a stalled pull costs the
  run one bounded pull rather than one per scenario.
  Each per-run scenario image is built `FROM` that image with the repository
  root as its context, copying the package from `.cache/`. It prints a
  passed, failed and skipped count and exits non-zero on any failure.
- `images/`: the recipes of the suite's prebuilt runtime images and
  `images.sh`, which builds candidates, resolves and checks the pinned
  images, and applies a refresh's pins; its README says how the images are
  refreshed.
- `.gitignore`: ignores `.cache/`.
- `.cache/` (not committed): the run's working files. `deb/`, `bin/` and
  `rpm/` hold the `.deb`, the binaries recovered from it and the package
  built from them, emptied each time the package is built; `next/` holds the
  higher-Release package for the upgrade. `rpm-for-image` is the package
  copied in for an image build and removed after it.

## How it is run

- GitHub: the `rpm-install` job in `.github/workflows/ci.yml`, one leg per
  scenario, each running `test.sh --deb` on the `.deb` the `deb-package` job
  built, under a 20-minute step.
- Local: `testing/ci-local.sh` runs `test.sh --deb` on the `.deb` it shares
  with deb-install and dns-resolver, at tier 2 and up, under its 1200 s
  limit.
- Refresh: `.github/workflows/rpm-images.yml` runs the whole suite on
  candidate images before it pushes them (`images/README.md`).

`testing/check-ci-parity.sh` compares the two runners' scenario sets through
`ALL_SCENARIOS` in `test.sh`, and `testing/check-image-scoping.sh` fails on an
image tag here that does not carry the run's suffix.

## Rules for changing it

- No scenario reaches a mirror. A package a scenario needs goes in the
  recipe of its prebuilt image (`images/`), and the images are refreshed;
  every repository in those images is disabled, and the suite fails a
  scenario whose container has one enabled.
- Every dnf call is bounded. An install or upgrade that blocks in a scriptlet
  is one of the defects the suite exists to catch, and an unbounded call would
  hang the run instead of failing it. The upgrade bound is the tighter one on
  purpose: `%postun` queues the restart with `--no-block`, so the transaction
  should return in seconds.
- The suite's only network use is pulling pinned images, each through
  `pull_pinned` (`testing/lib/image-build.sh`), which bounds every attempt.
  A new setup step that reaches the network is bounded the same way, or a
  stalled registry can again run the CI step out of time with no line
  saying why.
- No check pipes into `grep -q` or another reader that can stop early: under
  `pipefail` the writer can die of SIGPIPE after the match and the check
  fails although the text matched. Checks match on a here-string or on
  output captured first.
- A scenario image's tag and container names carry the run's suffix, and the
  scenario removes its image when it ends.
- A scenario added to `ALL_SCENARIOS` needs a leg in the GitHub matrix, or the
  parity check fails.
