# packaging/openwrt-ipk/files/usr/share/nftables.d

The sources of the two fw4 includes the OpenWrt packages install. fw4,
OpenWrt's firewall, splices `.nft` files from per-chain subdirectories of
`/usr/share/nftables.d/` into the chains it generates (`chain-pre/<chain>/`
ahead of the chain's own rules, `chain-post/<chain>/` after them) while
its `auto_includes` option is on, which is the default; it reads only
files ending in `.nft` there (read in `/usr/share/ucode/fw4.uc` of the
OpenWrt 24.10.8 rootfs image). These files sit flat here, and the builders
install each one, mode 0644, under the subdirectory for its chain:

| Source | Installed as |
| --- | --- |
| `10-fips-port-forwards.nft` | `chain-post/input_fips/10-fips-port-forwards.nft` and `chain-post/forward_fips/10-fips-port-forwards.nft` |
| `10-fips-wan-icmpv6.nft` | `chain-pre/forward_wan/10-fips-wan-icmpv6.nft` |

## Files

- `10-fips-port-forwards.nft`: `ct status dnat accept`, in the `fips`
  zone's input and forward chains, after the zone's own rules.
  fips-gateway's port forwards are DNAT rules in its own nftables table,
  not fw4 redirects, so fw4 does not accept them for the zone by itself;
  this is the rule fw4 emits for a zone that has redirects. A `src fips`
  rule can still restrict them, since it comes first.
- `10-fips-wan-icmpv6.nft`: rejects ICMPv6 forwarded from the `wan` zone
  out the `fips0` TUN, ahead of OpenWrt's stock `Allow-ICMPv6-Forward`
  rule, which accepts ICMPv6 from `wan` into every zone. ICMPv6 belonging
  to a tracked flow is accepted before this chain is reached. It applies
  to a zone named `wan` only.

## Rules for changing these files

- Each file holds exactly one rule. `testing/openwrt/package-test.sh`
  compares the non-comment lines of each with the expected rule text,
  fails if either package installs a file at its flat source path, and
  checks that the `.ipk` copies are byte-identical to these sources. It
  also reads the SDK `Makefile`'s install lines for both, and checks that
  `.github/workflows/package-openwrt.yml` lists the installed paths.
- The ICMPv6 rule names the TUN as `fips0`; a renamed TUN is not covered.
- The files are installed only for the `fips` and `wan` zones. The package
  README describes the copies an operator makes for other zone names.
