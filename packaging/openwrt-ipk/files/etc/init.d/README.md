# packaging/openwrt-ipk/files/etc/init.d

The two procd init scripts the OpenWrt packages install in
`/etc/init.d/`, mode 0755. Both start with `#!/bin/sh /etc/rc.common` and
set `USE_PROCD=1`; rc.common supplies `start`, `stop`, `enable` and the
rest, and calls the `start_service`, `stop_service` and `reload_service`
functions defined here.

## Files

- `fips`: the mesh daemon (`START=95`, `STOP=10`). Loads `tun`, creates
  `/run/fips` as mode 0750 group `fips` so the daemon binds its control
  socket there rather than under `/tmp`, and runs `/usr/bin/fips --config
  /etc/fips/fips.yaml` under procd. A reload is a restart. The package's
  postinst enables and starts it.
- `fips-gateway`: the outbound LAN gateway (`START=96`, `STOP=09`),
  shipped disabled. procd does not run the gateway binary directly: it
  runs this script's `supervise` command, which waits up to 30 s for the
  daemon's TUN, starts `/usr/bin/fips-gateway`, moves dnsmasq's `.fips`
  upstream from the daemon (port 5354) to the gateway's DNS port once the
  gateway holds it, and moves it back whenever the gateway exits. A start
  also applies `../sysctl.d/fips-gateway.conf`, sets the LAN's
  `ra_default` to 2 (saving the old value in
  `/etc/fips/gateway-ra-default.saved`), adds a kernel route for the
  gateway pool on the LAN device, and, only with `gateway.global_prefix:
  true`, adds `2001:2:f1b5::1/64` to the LAN. Without the key, a start
  removes that prefix where an earlier start or an older package set it
  (also on `network.lan` when the gateway serves another interface), and
  keeps the prefix routed for seven days with two route6 sections,
  `network.fips_old_prefix` and `network.fips_old_prefix_src`, so a LAN
  client still holding an address there fails at once instead of hanging.
  It also adds them at its first run after an upgrade from v0.5.x, whose
  own stop may have removed the prefix already.
  `/etc/fips/gateway-old-prefix.until` records whether they are wanted:
  absent until such a start has run, `0` for none (the postinst writes it
  on a fresh install), or the epoch they stay until. They go at the first
  start after it, when the key is turned on, and when the gateway is
  turned off, through a network reload, never by deleting routes by hand.
  When `gateway.enabled` is not true in `fips.yaml`, a start runs nothing
  and removes the LAN prefix an earlier start added, and those routes.
  `disable` and `stop_service` are overridden so that turning the gateway
  off removes the prefix and the routes and restores `ra_default`.
  `../../../README.md` describes this behaviour for operators.

## Rules for changing these files

- Both services must respawn without a retry limit: the third value of
  their procd `respawn` parameter must be `0`, because procd stops
  respawning for good once the limit is used up, and a router may be
  reachable only over the mesh. `crates/repo-checks/src/tests/packaging.rs` reads every file
  in this directory, this README included, and checks each line that,
  once trimmed, begins with the `procd_set_param respawn` call. A line in
  any file here that begins that way is checked, and its third value must
  be `0`.
- `fips-gateway` honours `/var/run/fips-gateway-install-hold`, left by
  `../../../scripts/preinst` for packages built from the SDK feed: the
  first start after an install removes the hold, disables the service and
  starts nothing. The check comes first in `start_service`, before
  anything changes the router.
- `GW_DNS_DEFAULT` (5365) must equal the gateway's built-in default DNS
  listen port (`DEFAULT_DNS_LISTEN` in the gateway's source);
  `testing/openwrt/scenarios.sh` checks that the two agree. That suite
  sources `fips-gateway` directly, and `testing/openwrt/init-scenarios.sh`
  installs it, by default the copy from a built `.ipk`, and runs it in an
  OpenWrt rootfs image.
- `fips-gateway` reads `gateway.enabled`, `gateway.global_prefix` and
  `gateway.pool` from `fips.yaml` through `gateway_value` and
  `gateway_bool`, which must read them as the daemon does: a boolean is
  on for exactly `true`, `True` and `TRUE`. The daemon's tests in
  `crates/fips/src/config/tests/gateway_prefix.rs` pin that set, and
  `testing/openwrt/init-scenarios.sh` checks the script against it.
- Both are POSIX sh for busybox ash and must stay listed in
  `testing/check-shellcheck.sh`.
