# testing/openwrt/fixtures

Files that released OpenWrt packages installed, kept byte for byte so the
upgrade scenarios in `../` can start from the state a router running an
older release is really in. They are inputs, never the files under test:
those are read from `packaging/openwrt-ipk/` or from the package
`../package-test.sh --keep` builds.

Nothing enumerates this directory. `../scenarios.sh`,
`../firewall-scenarios.sh` and `../init-scenarios.sh` name each file
explicitly, under the checkout
mounted at `/src` in the test containers.

## Files

- `released-prerm`: the `prerm` of the packages released before the upgrade
  marker existed. It stops and disables both services on every call, so an
  upgrade from such a package loses whether the gateway was enabled.
  `scenarios.sh` runs it as the outgoing package in the upgrade-from-released
  scenarios (as `upgrade 0.5.1`) and on the SDK feed path.
- `released-prerm-0.5.3` and `released-postinst-0.5.3`: the `prerm` and
  `postinst` v0.5.3 shipped, which write and read the upgrade marker at
  `/tmp/fips-prerm-upgrade`. `scenarios.sh` uses the `prerm` for the upgrade
  from 0.5.3 and the `postinst` for the downgrade to 0.5.3, whose accepted
  outcome is a re-enabled gateway.
- `released-fips-gateway-0.5.2` and `released-prerm-0.5.2`: the
  `fips-gateway` init script and the `prerm` v0.5.2 shipped. That `prerm`
  stops the gateway on an upgrade, and that init script's stop deletes the
  LAN prefix and restarts odhcpd at once. `init-scenarios.sh` runs them as
  the outgoing package in the upgrade from 0.5.2, which the current
  package's first start must still keep the old prefix routed after.
- `released-fips.yaml`: the `fips.yaml` v0.5.0 and v0.5.1 shipped, from the
  v0.5.1 tag, with the gateway's DNS `listen` line still on `[::1]:5353`.
  v0.3.0 to v0.4.2 shipped an older file with the same `listen` line, so this
  one stands for them too. `scenarios.sh` checks that `90-fips-setup` rewrites
  that exact line and leaves variants of it alone; `firewall-scenarios.sh`
  installs it for a mesh case that must see the 0.5.2 helper change the file.
- `released-90-fips-setup`, `released-firewall.sh` and `released-99-fips`:
  the 0.5.2 package's first-boot setup, its firewall include and its hotplug
  hook for `fips0`. `firewall-scenarios.sh` (`released_state`) installs the
  last two, runs the setup, reloads the firewall and fires the hook, which
  leaves `fips0` in the `lan` zone with head-of-chain accepts: the state the
  zone migration upgrades from.
- `released-fips-mesh-setup`: the `fips-mesh-setup` helper as 0.5.2 shipped
  it, which puts the mesh interface in no firewall zone.
  `firewall-scenarios.sh` runs it to build the starting state for the mesh
  zone upgrade cases.

## Rules for changing it

- Never edit a fixture to match the current scripts. Each one is what a
  release shipped, and a scenario starting from it is only as good as that
  match. A fixture that turns out not to be what a release shipped is replaced
  with the real bytes from the release's tag.
- Add a file for another release rather than changing one, named
  `released-<file>` or `released-<file>-<version>`, and point the scenario at
  it by name.
