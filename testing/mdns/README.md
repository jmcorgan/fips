# testing/mdns

End-to-end check of mDNS LAN discovery: two daemons in separate containers
on one user-defined Docker bridge, with LAN rendezvous on, the same scope,
Nostr off and no configured peers. The only way they can find each other is
the advert one multicasts and the other browses for, so each listing the
other as an authenticated peer, at the other's address on that bridge, shows
the receive path working between two processes in two network namespaces.

The unit tests in `crates/fips/src/mdns/tests.rs` cannot show that: their positive test
needs two mDNS daemons in one process, which multicast loopback does not
support reliably, so it is ignored, and the two that run assert only that
something was not seen.

## Files

- `test.sh`: the whole suite, run as `bash testing/mdns/test.sh` (the file
  is not executable). Exit 0 when both nodes discovered and peered with each
  other, 1 when they did not, 2 when the harness could not run (no image,
  keys not derived, a network or container that would not start, or a
  daemon that never logged `lan: mDNS discovery started` within 30 s).

## What it does

1. Takes the image from `FIPS_TEST_IMAGE`, or builds a small Debian 13
   image from `target/release/fips` and `fipsctl`, refusing binaries older
   than any file under `crates/fips/src/`, `crates/fips-core/` or `Cargo.toml`.
2. Derives both identities with `testing/lib/derive_keys.py` (mesh name
   `fips-mdns`) and writes each config and key file: LAN rendezvous with
   scope `fips-mdns-test`, Nostr off, no TUN, no DNS, UDP on port 2121, and
   `node.identity.persistent: true`, the key going into the container as
   `/fips.key` beside the config.
3. Creates a bridge with a Docker-assigned subnet, so concurrent runs do
   not collide on addresses, and starts both daemons with
   `RUST_LOG=info,fips::mdns=debug`.
4. Waits up to `MDNS_DISCOVERY_TIMEOUT` seconds (default 60) for
   `fipsctl show peers` on each node to list the other, then requires the
   host part of that peer's `transport_addr` to be the other container's
   address on the bridge. A `show peers` that cannot be read counts as not
   listed and is reported, never as an answer.

All containers, networks and the built image carry the run labels from
`testing/lib/image-build.sh` and are removed on exit.

## Breaking it on purpose

Two settings exist to show the check can fail, and leave it red; a normal
run sets neither:

- `MDNS_SCOPE_B=<scope>` gives node B a scope other than node A's, so the
  adverts must be ignored.
- `MDNS_SPLIT_BRIDGES=1` puts node B on a bridge of its own, so no
  multicast reaches it.

## Callers

`testing/ci-local.sh` runs it as the `mdns` suite with its per-run image,
and GitHub CI as the `mdns` leg of the integration matrix with the image
its build job made.
