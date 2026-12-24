# testing/deb-install

The Debian package install suite: installs the built `.deb` in a systemd
container for each target distribution and checks what an operator meets,
then upgrades, removes, purges and reinstalls it. `testing/README.md`
("deb-install") gives its place among the suites.

## Files

- `test.sh`: the whole suite. `./test.sh [--deb PATH] [scenario ...]`;
  with no scenario it runs all five, `debian12 debian13 ubuntu22 ubuntu24
  ubuntu26`. Exits 0 only when no check failed and none was skipped.
- `.gitignore`: ignores `.cache/`, where the package under test is kept
  (`.cache/deb/`).

## What a scenario checks

Each scenario builds an image from the distribution's pinned base (from
`testing/base-images.env`) with the runtime packages and this run's
package copied in, boots it as a systemd container, checks the container
holds this run's package by sha256, installs it with `apt-get install`,
and then checks:

- `fips.service` and `fips-dns.service` come up, and
  `dig @127.0.0.53 AAAA <npub>.fips` returns an answer through the
  resolver backend `fips-dns-setup` chose;
- the conffiles and the seeded `/etc/fips/fips.yaml` are in place;
- `fips-gateway` runs against the same daemon on the default pairing;
- a remove with the DNS routing file planted and `fips-dns` stopped deletes
  the file and restarts systemd-resolved, and a purge from the
  config-files state does the same.

`debian12` also runs the upgrade scenario, in an image with no package
installed, as four containers: an upgrade on a host that opted in to the
firewall and enabled the gateway (the ruleset replaced with no gap, the
gateway back on the new binary, nothing left enabled after a purge); a host
that never opted in (nothing started or enabled, and four reinstalls: with
a masked daemon, a gateway that cannot start, a daemon that cannot start,
which apt must fail promptly and `dpkg --configure -a` must finish once the
cause is fixed, and a configuration the daemon refuses, whose reason apt's
output must show); a disabled `fips-dns`
staying disabled, then an upgrade on a host whose TUN is renamed; and a
remove followed by a reinstall that must restore the operator's
enablement. Only Debian 12 takes it, since its systemd (252) is the one on
which a oneshot start behind a daemon in its restart loop waits for ever.

## The package under test

`--deb PATH` installs that package, which is how both CI runners call it:
one container build serves this suite, `dns-resolver` and `rpm-install`.
Without it the suite reuses the package in `.cache/deb/` when it is newer
than every file under `crates/fips/src/`, `crates/fips-core/`, `packaging/` and the two Cargo
files, and otherwise builds one through
`packaging/debian/build-deb-container.sh`, the script the release uses. The
cache holds one package at a time, and the suite installs the path the
build reports, never one found by listing the directory.

## Callers and the rules they impose

- `testing/ci-local.sh` runs it as `deb-install` with the `.deb` its build
  stage made; GitHub CI runs one leg per distribution, plus an arm64 leg on
  ubuntu22 that only GitHub can run.
- `testing/check-ci-parity.sh` reads the scenario list from the line
  `ALL_SCENARIOS="..."` in `test.sh`, so that line must stay on its own at
  column zero. A distribution added there needs a leg in
  `.github/workflows/ci.yml` too, or the parity check fails.
- The per-scenario images and containers carry `FIPS_CI_NAME_SUFFIX` and
  the run labels, and each image is removed when its scenario ends;
  `testing/check-image-scoping.sh` fails an unsuffixed tag.
- The containers are not privileged. The flags, the isolation check and the
  boot, unit-start and exec helpers come from
  `testing/lib/systemd-container.sh` and `testing/lib/systemd-scenario.sh`.
- No check pipes into a reader that can stop early (`grep -q`); under
  `pipefail` that can fail a check whose text matched. Checks match on a
  here-string or on output captured first.
