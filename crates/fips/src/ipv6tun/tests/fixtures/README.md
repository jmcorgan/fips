# `crates/fips/src/ipv6tun/tests/fixtures/`

Captured `nft -j` output the tests in `..` load with `include_str!`. Each file
is the command's JSON as an OpenWrt router printed it, reformatted with an
indent and otherwise unchanged.

- `fw4-input.json` is `nft -j list chain inet fw4 input` on an OpenWrt
  23.05.6 VM (nftables 1.0.8) after the package's setup created the `fips`
  firewall zone with `fips0` as its device. The rule
  `iifname "fips0" jump input_fips` is how fw4 hands the TUN's traffic to the
  zone. OpenWrt 22.03.7, 24.10.8 and 25.12.6 print that rule in the same
  shape.
- `fw4-input-two-devices.json` is the same after a second device, `mesh1`,
  was added to the zone: the rule's right-hand side becomes the set
  `{ "fips0", "mesh1" }`.

A test that needs another shape edits one of these in memory rather than
adding a hand-written file, so every fixture stays something a router
printed.
