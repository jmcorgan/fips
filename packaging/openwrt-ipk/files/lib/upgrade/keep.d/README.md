# packaging/openwrt-ipk/files/lib/upgrade/keep.d

`fips`, installed as `/lib/upgrade/keep.d/fips`, mode 0644. OpenWrt's
`sysupgrade` reads every file in `/lib/upgrade/keep.d/`, with
`/etc/sysupgrade.conf`, as a list of paths to carry over when it replaces
the firmware with settings kept: each line that is not blank and does not
begin with `#` is a path, and the files under it are kept (read in
`/sbin/sysupgrade` of the OpenWrt 24.10.8 rootfs image). This one names
`/etc/fips/`, so the node configuration, the persistent identity key
(`/etc/fips/fips.key`, when `node.identity.persistent` is on) and the
gateway's saved `ra_default` (`/etc/fips/gateway-ra-default.saved`)
survive a `sysupgrade`.

It covers only a `sysupgrade` that keeps settings. A package upgrade keeps
`fips.yaml` because both packages list it as a conffile, and the key
because it is not a package file.

Nothing outside `/etc/fips/` is listed. A copy of the fw4 includes under
`/usr/share/nftables.d/` for a zone other than `fips` is not kept; the
package README tells the operator to list such copies in
`/etc/sysupgrade.conf`.

Since `sysupgrade` reads every file in the installed directory, a file
placed there by mistake would be read as a path list. The builders install
`fips` by name, so this README is not shipped.
