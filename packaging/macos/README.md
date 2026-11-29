# packaging/macos

The macOS `.pkg` installer, built by `build-pkg.sh` with `pkgbuild` from
the Xcode command-line tools. `make pkg` runs it, and the macOS package
workflow (`.github/workflows/package-macos.yml`) runs it with
`--no-build`. It writes `deploy/fips-<version>-macos-<arch>.pkg`. The
configuration it ships comes from `../common/` (`fips.yaml` and `hosts`);
the target directory comes from `../common/target-dir.sh`.

`Info.plist` is also read by the cargo build itself: `build.rs` embeds it
in the `fips` binary on every macOS build, packaged or not.

## Files

- `build-pkg.sh`: stages the payload and generates the install scripts,
  then runs `pkgbuild`. The payload is `fips`, `fipsctl` and `fipstop` in
  `/usr/local/bin` (no `fips-gateway`), a hard link `fips-ble-agent` to
  `fips`, `fips.yaml.default` and `hosts.default` in
  `/usr/local/etc/fips/`, the two launchd plists below, and
  `/etc/resolver/fips` pointing `.fips` at `::1` port 5354. It fails if the
  stripped `fips` binary has lost its embedded `Info.plist`. The
  `preinstall` and `postinstall` scripts are written by this file, not kept
  as files: `postinstall` copies the defaults into place only when no
  `fips.yaml` or `hosts` exists, creates `/usr/local/var/log/fips` owned by
  root, flushes the DNS cache, creates the `fips` group (GID 999) and adds
  the console user, then (re)loads the daemon and the BLE agent in every
  GUI session. Both scripts stop a launchd job and wait for its process to
  exit before going on.
- `Info.plist`: the bundle dictionary carrying
  `NSBluetoothAlwaysUsageDescription`. `build.rs` links it into the `fips`
  binary's `__TEXT,__info_plist` section with `-sectcreate`, because
  macOS kills a process that uses CoreBluetooth without that key and a
  bare executable has no bundle to carry it.
- `com.fips.daemon.plist`: the LaunchDaemon, installed to
  `/Library/LaunchDaemons/`. Runs `fips` as root with
  `/usr/local/etc/fips/fips.yaml` and `--log-file
  /usr/local/var/log/fips/fips.log`, so the daemon rolls its own log;
  stdout goes to `/dev/null` and stderr to `fips.stderr.log` beside it.
  Restarted when it exits unsuccessfully.
- `com.fips.ble-agent.plist`: the LaunchAgent, installed to
  `/Library/LaunchAgents/` and limited to GUI (`Aqua`) sessions. Runs
  `fips-ble-agent --ble-agent` in the user's session, where Bluetooth
  permission can be granted, because macOS refuses Bluetooth to a root
  daemon. The agent serves the radio to the daemon over
  `/var/run/fips/ble-agent.sock`, which needs the user in the `fips`
  group.
- `uninstall.sh`: run from the source tree with `sudo`; not part of the
  package. Unloads the daemon and the agents, and removes the plists,
  `/etc/resolver/fips` and the binaries. Leaves `/usr/local/etc/fips/`
  and `/usr/local/var/log/fips/`.

## Rules for changing these files

- The resolver file's address and port must match the daemon's DNS bind
  (`::1`, port 5354).
- Removing `NSBluetoothAlwaysUsageDescription` from `Info.plist`, or the
  `-sectcreate` argument from `build.rs`, crashes the daemon the first time
  it touches Bluetooth; `build-pkg.sh` refuses to package such a binary.
- `fips-ble-agent` must stay a hard link: macOS names a process after the
  file it executed, and a symlink would show as `fips`.
- The labels `com.fips.daemon` and `com.fips.ble-agent` are used by
  `build-pkg.sh`'s scripts and by `uninstall.sh` to find the jobs; rename
  them in all three places together.
