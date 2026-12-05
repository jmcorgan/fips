# packaging/openwrt-ipk/scripts

The OpenWrt packages' maintainer scripts. They are package metadata, not
payload: nothing here is installed as a file on the router. They are kept
as files, rather than as heredocs in the builders, so that one body serves
three packagers and `testing/openwrt/` runs exactly what ships.

| Script | `.ipk` (`../build-ipk.sh`) | `.apk` (`../../openwrt-apk/build-apk.sh`) | SDK feed (`../Makefile`) |
| --- | --- | --- | --- |
| `preinst` | not used | not used | `Package/fips/preinst` |
| `postinst` | `CONTROL/postinst` | `post-install`, and `post-upgrade` with `export PKG_UPGRADE=1` added after the shebang | `Package/fips/postinst`, wrapped by OpenWrt around `default_postinst` |
| `prerm` | `CONTROL/prerm` | `pre-deinstall`, and `pre-upgrade` with `set -- upgrade "$1"` added after the shebang | `Package/fips/prerm`, wrapped by OpenWrt around `default_prerm` |

`build-apk.sh` adds its header line after a `#!/bin/sh` first line and
refuses a script that does not start with exactly that. The SDK Makefile
reads each script with `$(file < $(CURDIR)/scripts/<name>)`.

## Files

- `postinst`: runs `/etc/uci-defaults/90-fips-setup` and deletes it when
  it succeeds, then enables and starts `fips`. The gateway is left alone
  on a fresh install, where the postinst also writes `0` to
  `/etc/fips/gateway-old-prefix.until`, unless the file exists, so the
  gateway's init script never keeps routes for an older package's LAN
  prefix there; an upgrade leaves the file as it is, absent after any
  v0.5.x package. On an upgrade (`PKG_UPGRADE=1`) it reads the marker
  the outgoing `prerm` left: with a marker, it starts the gateway again
  only if it is still enabled; with none, which is what a 0.5.1 or older
  `prerm` leaves, it enables the gateway, since that `prerm` disabled it
  without recording its state. It also honours the marker at the `/tmp`
  path that 0.5.2 and 0.5.3 used.
- `prerm`: on an upgrade (`upgrade` as its first argument, or
  `PKG_UPGRADE=1`, which opkg exports for an upgrade whichever way the
  script is called) stops both services, leaves their enablement as it is,
  and writes the marker `/var/run/fips-prerm-upgrade`. On a removal it
  stops and disables both.
- `preinst`: used only by the SDK feed package, whose generated postinst
  enables and starts every init script the package ships. Unless the
  gateway is already enabled, it leaves the hold
  `/var/run/fips-gateway-install-hold`, which the gateway init script
  honours once by disabling itself and starting nothing. On an apk upgrade
  it also does what the outgoing `prerm` would have done, since apk runs no
  script of the outgoing package.

All three exit 0 at once when `IPKG_INSTROOT` is set, which is how an image
build runs them on the build host; the package README describes how to
keep the gateway off in a firmware image.

## Rules for changing these files

- They run under busybox ash on the router: POSIX sh only (`local` is
  allowed), listed in `SH_TARGETS` in `testing/check-shellcheck.sh`.
- opkg refuses an upgrade whose `prerm` exits non-zero, so the scripts
  write the marker and the hold with `command :` and end with `exit 0`; a
  failed redirection on plain `:` would exit the shell first.
- The marker and the hold live in `/var/run`, which only root can write,
  not `/tmp`, where another account could occupy the name first.
- `testing/openwrt/scenarios.sh` runs these scripts through upgrade,
  removal and reinstall cases under ash
  (`testing/openwrt/maintainer-scripts-test.sh` runs it in a busybox
  container, and the `prerm` and `preinst` upgrade paths again on a
  read-only root). `testing/openwrt/package-test.sh` checks that both built
  packages carry them and that the SDK Makefile names each one.
