# testing/openwrt

Tests for the shell code the OpenWrt packages ship: the maintainer scripts
(`preinst`, `postinst`, `prerm`), the `fips-gateway` init script, the
first-boot setup `90-fips-setup` and the `fips-mesh-setup` helper. All of it
lives under `packaging/openwrt-ipk/` (`scripts/` and `files/`), and both the
`.ipk` and the `.apk` take their payload and maintainer scripts from there.

On a router these scripts run under busybox `ash`, so they are run under
`ash` here as well, never under the host's bash or dash. No router, no opkg,
no apk-tools and no FIPS binary is involved. The call order, arguments and
environment opkg and apk-tools give a maintainer script are reproduced from
their sources; a real `opkg upgrade` on a router image stays uncovered, as
the header of `scenarios.sh` records with the other gaps.

## How it is run

`maintainer-scripts-test.sh` is the entry point. It runs as the
`openwrt-scripts` job of `.github/workflows/ci.yml` and the `openwrt-scripts`
stage of `testing/ci-local.sh` (`run_openwrt_scripts`), in a job of its own
because it needs neither the FIPS build nor the shared test image. In order,
it:

1. Pulls a digest-pinned `busybox` image and four digest-pinned
   `openwrt/rootfs` images (22.03, 23.05, 24.10 and 25.12), each with a few
   attempts, so a registry outage reads as the harness not running.
2. Runs `package-test.sh --keep` on the host, which builds both packages and
   leaves the scripts the `.apk` registers and the `.ipk`'s payload in a
   temporary directory under `target/`.
3. Runs `scenarios.sh` in the busybox container, with the checkout mounted
   read-only at `/src` and the kept scripts at `/apk`.
4. Runs the `prerm` and `preinst` upgrade paths in a second busybox
   container with a read-only root, where neither can write its marker or
   hold, and requires each to exit 0 having stopped both services.
5. Runs `firewall-scenarios.sh` in each OpenWrt image, with `NET_ADMIN` so
   `fw4` can load its table into the container's own network namespace, and
   no network otherwise. The 22.03 and 23.05 images run a named subset of the
   cases to keep the job's time.
6. Runs `init-scenarios.sh` in the same four images.

The firewall and init runs go ahead when an earlier run failed, and the
worst exit code is returned.

## Files

- `maintainer-scripts-test.sh`: the driver above. It carries the image pins,
  with how to read a new digest, and the subset the older images run.
- `package-test.sh`: runs the real `packaging/openwrt-apk/build-apk.sh`
  against placeholder binaries and a stub `apk` that records what
  `apk mkpkg` was asked to package, and the real
  `packaging/openwrt-ipk/build-ipk.sh`, which needs only tar. It checks which
  lifecycle scripts the `.apk` registers and how its upgrade pair wraps the
  shared bodies, the `.ipk` control version, that every member of the `.ipk`
  and its two inner archives is owned by root, which firewall files both
  packages carry, and that the SDK feed Makefile ships the same scripts and
  files. It needs no docker. Each run uses a unique package version and
  removes only what it wrote to `dist/`. Whether the real `apk mkpkg`
  accepts the result is left to `.github/workflows/package-openwrt.yml`.
- `scenarios.sh`: the maintainer-script and init-guard scenarios, numbered in
  the file, run under ash against stub init scripts that record each call and
  keep an enable state, and a stub `uci`. They cover fresh install, upgrade
  from released packages and from packages carrying the current scripts,
  removal, the apk paths (executed directly with apk-tools v3's argv and a
  PATH-only environment), the init script's `gateway.enabled` guard and DNS
  port handling, the `90-fips-setup` migration of the old `listen` line, a
  package built from the SDK feed Makefile, and entries planted at the old
  `/tmp` upgrade-marker path.
- `firewall-scenarios.sh`: cases for `90-fips-setup`'s `fips` zone and its
  upgrade migration, and for `fips-mesh-setup`'s `fips_mesh` zone, against the
  image's real `uci`, `fw4` and `nft`. Each case resets the container to the
  image's stock configuration, starts `fw4`, builds a starting state (often
  the one the 0.5.2 package left), runs the setup under test and asserts on
  uci and on the loaded ruleset. A small tmpfs at `/fw-small` stands in for a
  full overlay.
- `init-scenarios.sh`: the `fips-gateway` init script under the image's own
  `rc.common`, `procd.sh`, `flock` and `uci`, with no procd or ubusd, against
  a stub gateway, stub `ip` and `sleep`, and recorders for `network`,
  `odhcpd` and `dnsmasq`.
- `fixtures/`: byte-for-byte copies of scripts and config earlier releases
  shipped, which the upgrade cases start from. Its README says which release
  each one comes from.

## Seams

Each scenario file takes the file under test from an environment variable,
defaulting to the copy in the checkout or the one built into the package:
`PREINST`, `POSTINST`, `PRERM`, `INIT_GATEWAY` and `APK_SCRIPTS` for
`scenarios.sh`; `FW_SETUP`, `FW_MESH_SETUP`, `FW_FIPS_YAML`, `FW_SNIPPETS` and
`FW_CASES` for `firewall-scenarios.sh`; `INIT_GATEWAY`, `PRERM`,
`POSTINST` and `INIT_CASES` for `init-scenarios.sh`. The driver passes them
through. They are how a scenario is seen to go red against a released script,
and how a fix is re-broken to check that its case catches it.
`OPENWRT_ASH_IMAGE` replaces the busybox image.

## Rules for changing it

- Exit 0 means every case passed, 1 that one failed, and 2 that the harness
  could not run, which is never read as a pass. Keep that split in anything
  added here.
- `firewall-scenarios.sh` and `init-scenarios.sh` each hold `ALL_CASES`, the
  number of cases in a full run, counted by hand from the list at the end of
  the file. A run that completes fewer exits 2, so adding or removing a case
  means updating that number.
- The scenario files run under ash: no bash constructs. `local`, which POSIX
  leaves undefined, is supported by ash and used in the firewall and init
  scenarios.
- A new firewall case that matters on 22.03 or 23.05 has to be added to
  `FW_OLDER_CASES` in the driver as well, or those images never run it.
- A new script shipped in the package is linted by `testing/check-shellcheck.sh`,
  which fails on a shipped sh script it does not list; that check is separate
  from this directory.
