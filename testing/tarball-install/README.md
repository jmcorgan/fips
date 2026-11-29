# testing/tarball-install

Tests the systemd tarball's `install.sh` as an upgrade, under a real systemd
in a Debian 12 container.

`fips-dns.service` and `fips-gateway.service` carry `Requires=fips.service`,
so stopping `fips` stops both. An upgrade that reads which units are running
only after stopping `fips` sees the other two as already stopped and starts
`fips` alone again. This suite installs the tarball, puts the units in a known
state, runs `install.sh` a second time as the upgrade, and checks that exactly
the units running before are running after.

## Files

- `test.sh`: the suite. Usage `./test.sh [--install-sh PATH] [scenario ...]`;
  no scenario runs all three, and `--install-sh` runs another `install.sh` in
  place of the tree's, for pointing the suite at an older script without
  editing the tree.

## Scenarios

Each runs on a fresh container.

- `all-active`: `fips`, `fips-dns` and `fips-gateway` running before the
  upgrade. All three must be running after it, and `fips` must have been
  restarted (its `InvocationID` changes).
- `fips-only`: only `fips` running. It must be running after, and the other
  two still stopped.
- `none-active`: nothing running, and nothing may be running after.

## What is real and what is stubbed

The staged tarball holds the real `packaging/systemd/install.sh`, the four
unit files from `packaging/systemd/` and `fips.yaml`, `hosts` and `fips.nft`
from `packaging/common/`, which is the file set `build-tarball.sh` ships. The
binaries are stubs: `fips` and `fips-gateway` sleep forever, so their units
stay active, and `fipsctl`, `fips-dns-setup` and `fips-dns-teardown` exit 0.
What is under test is `install.sh` against real units and a real systemd,
which carries the `Requires=` stop propagation; nothing depends on what the
binaries do.

The image is built from the pinned `DEBIAN12` base in
`testing/base-images.env` with only systemd, iproute2 and procps added, from
an empty build context; the tarball is copied in after the container starts.
The container is not privileged: it gets the capabilities and cgroup setup in
`testing/lib/systemd-container.sh`, and `/dev/net/tun`.

## How it is run

The `tarball-install` job of `.github/workflows/ci.yml` and the
`tarball-install` stage of `testing/ci-local.sh` (`run_tarball_install`) both
run `bash testing/tarball-install/test.sh`. It needs no FIPS build.

## Rules for changing it

- A unit counts as running only if systemd has not restarted it. Each check
  reads `ActiveState`, `SubState`, `Result` and `NRestarts`, holds an active
  unit for a few seconds, and fails at once on `auto-restart`, a restart
  count or a failed result, since a unit that failed and was restarted reads
  active again once the restart is through.
- A container that cannot boot or be inspected is a failure, never a skip.
  Every failed check prints the unit's status and journal, so a rare red
  carries its own diagnosis. Exit 0 only when every check passed.
- Every systemd query and every `install.sh` run is bounded, and the container
  names carry the run's suffix (`FIPS_CI_NAME_SUFFIX`).
- When `build-tarball.sh` ships a new file that `install.sh` reads, stage it
  in `stage_tarball` too, or the suite tests a tarball the release does not
  build.
