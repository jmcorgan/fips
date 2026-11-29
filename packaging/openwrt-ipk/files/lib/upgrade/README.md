# packaging/openwrt-ipk/files/lib/upgrade

Mirrors `/lib/upgrade/` on the router, the directory OpenWrt's `sysupgrade`
reads its settings from. The package installs only `keep.d/fips`, the
list of paths `sysupgrade` keeps across a firmware upgrade; see
`keep.d/README.md`.
