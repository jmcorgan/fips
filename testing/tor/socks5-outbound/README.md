# testing/tor/socks5-outbound

The Tor transport's outbound path through a SOCKS5 proxy to a clearnet peer.
Three containers on one bridge network:

- `tor-daemon`: Tor alone, from the `osminogin/tor-simple` image pinned by
  digest, configured by `../common/torrc` to offer SOCKS5 on port 9050 to the
  network.
- `fips-a`, `fips-b`: the shared test image with `FIPS_TEST_MODE=tor-socks5`
  (dnsmasq, sshd and fips, no Tor of their own). Each dials
  `test-us01.fips.network:443` through `tor-daemon:9050`.

Neither FIPS node peers with the other directly. Once both are peered with
`test-us01`, a public node outside this harness, traffic between them is
routed through it, so the pings cross Tor twice and depend on that node being
up. `../README.md` covers what the two Tor scenarios share and how they are
run.

## Files

- `docker-compose.yml`: the three services. The Tor image pin's comment
  points at `testing/base-images.env` for why images are pinned and how to
  move a pin. Container names carry `FIPS_CI_NAME_SUFFIX`.
- `configs/`: the node config templates the script fills.
- `scripts/`: `tor-test.sh`, the test.

## The test

`scripts/tor-test.sh` starts all three containers, waits up to 90 s for the
Tor daemon to log `Bootstrapped 100%`, then up to 180 s for both FIPS nodes
to report a connected peer. The first SOCKS5 dial can time out while Tor is
still building circuits, which is why the peer wait is long. It then waits
10 s for routing and pings each way. The script's header gives the expected
timings of each step.

## Rules for changing it

- The peer entry for `test-us01` (its npub and address) is in both templates;
  if that node's identity or address changes, both change together.
- The nodes reach the proxy by the compose service name, so renaming
  `tor-daemon` means changing `socks5_addr` in both templates.
