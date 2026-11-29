# testing/tor/directory-mode

The Tor transport's `directory` mode, inbound through an onion service that
Tor manages. Two containers from the shared test image, each running Tor and
FIPS together (`FIPS_TEST_MODE=tor-directory`):

- `fips-a`: its Tor publishes an onion service through `HiddenServiceDir`,
  forwarding onion port 8443 to FIPS on `127.0.0.1:8443`. FIPS reads the
  `.onion` address from the hostname file Tor writes; it needs no control
  port.
- `fips-b`: its Tor offers only a SOCKS5 proxy, and FIPS dials node A's
  `.onion` address on port 8443 through it.

`../README.md` covers what the two Tor scenarios share and how they are run.

## Files

- `docker-compose.yml`: the two services on a bridge network, each mounting
  its generated `configs/node-<x>.yaml` as `/etc/fips/fips.yaml`, its
  `configs/node-<x>.key` as `/etc/fips/fips.key` and its
  `torrc` as `/etc/tor/torrc`. Container names carry `FIPS_CI_NAME_SUFFIX`.
- `torrc`: node A's Tor. SOCKS5 on `127.0.0.1:9050` with `IsolateSOCKSAuth`,
  the onion service under `/var/lib/tor/fips_onion_service`, and no relay or
  exit. It leaves out `Sandbox 1`, which in Docker needs a seccomp profile
  and directory ownership the test does not set up; its header points
  production deployments at `packaging/torrc.fips`, which turns it on.
- `torrc.socks5`: node B's Tor. SOCKS5 only, no onion service, with
  `Sandbox 1`.
- `configs/`: the node config templates the script fills.
- `scripts/`: `directory-test.sh`, the test.

## The test

`scripts/directory-test.sh` starts node A alone, then reads A's log until a
line carrying `onion_address=<56 characters>.onion` appears (up to 120 s,
the time Tor needs to bootstrap and publish the descriptor). It writes that
address into node B's config, starts B, waits up to 180 s for both nodes to
report a connected peer, and pings each way.

Before any of that it requires `fips` and `fipsctl` binaries in this
directory, copying them from `../common/` when they are there and stopping
with an error when they are in neither place. The compose file runs the test
image's own binaries and mounts neither copy, and nothing in the tree puts
binaries in either place, so a fresh checkout has to supply them by hand for
this script to start.

## Rules for changing it

- Node A's FIPS config and its `torrc` must name the same hostname file and
  the same local port (`/var/lib/tor/fips_onion_service/hostname`,
  `127.0.0.1:8443`), and the script dials the onion address on that port.
- The entrypoint decides whether to create the onion service directory and
  wait for the hostname file by looking for `mode: "directory"` in the node's
  config, so node A's template has to keep that line as written.
