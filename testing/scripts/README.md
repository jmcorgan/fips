# testing/scripts

Scripts shared by more than one harness under `testing/`. There is one.

## Files

- `build.sh`: builds the FIPS binaries for the Docker harnesses, copies them
  into `testing/docker/`, and builds the two shared test images from that
  directory, `fips-test:latest` (from `Dockerfile`) and
  `fips-test-app:latest` (from `Dockerfile.app`). `--no-docker` stops after
  the copy.

## What it builds

The binaries are the integration build, made with
`cargo build --profile integration --features test-overrides --bins --examples`
and written under `target/integration` rather than `target/release`, so no
package script, which reads `target/release`, can pick one up.
`test-overrides` makes the daemon honour test-only configuration keys, such
as the chaos scenarios' `node.cache.test_coord_ttl_secs`. `--examples`
brings in the two native datagram API example programs, `native-echo` and
`native-surface`, which the image carries; `--bins` keeps the daemon and its
tools, which `--examples` alone would drop. Because examples pull in
dev-dependency features, the binaries also carry `fips-core`'s test hooks.

It copies `fips`, `fipsctl`, `fips-gateway`, both examples and, when it was
built, `fipstop`. A missing example fails the copy here rather than inside
`docker build`, since the Dockerfile copies both unconditionally.

On macOS it cross-compiles for `x86_64-unknown-linux-musl` with
`cargo-zigbuild` and adds the rustup target if it is missing. Extra cargo
arguments can be passed in `FIPS_CARGO_BUILD_ARGS`; they are added to the
profile and feature arguments, never in place of them. When
`CARGO_TARGET_DIR` points outside the checkout, it warns that another
checkout building there can leave its binaries in this image.

## How it relates to the rest of testing/

`build.sh` is the hand-run builder. The `:latest` tags and `testing/docker/`
belong to hand runs: a run of `testing/ci-local.sh` builds the same
integration binaries itself, copies them into a per-run build context, and
tags per-run images, which every compose file and suite script reads through
`FIPS_TEST_IMAGE` and `FIPS_TEST_APP_IMAGE`, falling back to `:latest` when
those are unset. `testing/README.md` ("Per-run isolation") describes that
split.

Several harness scripts call it, some unless told to skip the build and
some when the image they need is missing: the firewall,
ACL allowlist, interface binding, NAT, STUN fault and medium change suites
among them. So does `testing/static/scripts/iperf-compare-refs.sh`, which runs it
once per git ref with its own `CARGO_TARGET_DIR` inside that ref's worktree.

## Rules for changing it

- Keep the cargo command lines in step with GitHub CI's build job in
  `.github/workflows/ci.yml` and the build stage of `testing/ci-local.sh`,
  which build the same integration binaries.
- `testing/check-image-scoping.sh` allows this script's `fips-test:latest` and
  `fips-test-app:latest` lines by their exact text, as the hand-build names.
  Changing those lines means updating its allowed list.
- It does not generate node configs. Each harness does that with its own
  generator after the build.
