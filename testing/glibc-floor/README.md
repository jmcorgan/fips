# testing/glibc-floor

The cases for `../check-glibc-floor.sh`, the check that a shipped binary
needs no newer glibc than the floor `packaging/build-floor.env` declares.
`packaging/debian/build-deb-container.sh` runs it on every `.deb` it
builds, which covers GitHub CI's `deb-package` job, local CI's `.deb`
build and the release build, and `.github/workflows/package-linux.yml`
runs it again on the release tarball's binaries. The release run checks
artifacts nobody reads again, so how the check reports matters as much as
what it finds; these cases hold its exit codes to their meanings.

## Files

- `test.sh`: the cases. Exit 0 when every case behaved, 1 when one did
  not, 2 when the cases could not run (no `readelf`, `dpkg`, `dpkg-deb` or
  `tar`, or no dynamically linked `true` on `PATH`). A missing tool is
  named with the package that provides it, through `../lib/tool-hint.sh`
  when that file is there.

## What the cases hold

The check exits 0 when every input was examined and none is above the
floor, 1 when a binary is above it, and 2 when an input could not be
examined or there is no floor. The cases show each:

- an input it cannot examine (a text file, a tarball, a missing path, an
  unreadable file, skipped when run as root, a corrupt `.deb`, a `.deb`
  holding only a script) exits
  2, is reported as not checked where it was met and again in the list at
  the end of the run, and never draws the "installs cleanly and then fails
  to start" advice meant for a binary above the floor;
- a binary or a `.deb` binary at the floor passes, and one above it exits
  1 with the advice, even beside an input that could not be examined;
- with `FIPS_GLIBC_FLOOR` empty the floor comes from `build-floor.env`,
  and a missing file, an empty floor or a file declaring none exits 2 with
  "no floor to check against", while a file declaring one is read.

## How it stays independent of the host

Every input is built at run time from the host's own `true` executable,
whose highest glibc requirement becomes the floor of the passing cases; a
floor of 2.0 puts the same binary above it. Each case either sets
`FIPS_GLIBC_FLOOR` or runs a scratch copy of the check under a temporary
`testing/` beside a `packaging/build-floor.env` of its own, so nothing
depends on the host's glibc version or on the repository's floor file.

That scratch copy has no `lib/` beside it. The check sources
`lib/tool-hint.sh` only when the file is readable, for this reason, and a
change that makes it source the file unconditionally breaks these cases.

## Callers

`testing/ci-local.sh` runs it as the `glibc-floor` guard, and GitHub CI as
a step of its ci-parity job (`bash testing/glibc-floor/test.sh`).
`../check-shellcheck.sh` lints it and the check alike.
