# testing/tor/socks5-outbound/scripts

- `tor-test.sh`: the socks5-outbound test. It works from the scenario
  directory one level up, so `docker compose` there picks up
  `../docker-compose.yml`. Phases:
  0. Derive both nodes' keys from a per-run mesh name
     (`testing/lib/derive_keys.py`) and fill both templates.
  1. Start the Tor daemon and both FIPS nodes.
  2. Wait up to 90 s for the Tor daemon to log `Bootstrapped 100%`.
  3. Wait up to 180 s for both nodes to report a connected peer, then 10 s
     more for routing.
  4. Eleven pings each way by `<npub>.fips`, routed through `test-us01`;
     every failed ping is a failure.
  5. Count panics, errors and SOCKS mentions in each node's log, warning on
     panics without failing.

  It then brings the project down and removes the generated configs. Exit 0
  when no ping failed, 1 otherwise, and 130 on an interrupt after bringing
  the project down.

Unlike the directory-mode script it needs no binaries in the tree: the
containers run the test image's own. It needs internet access, Docker,
`python3`, the test image (`FIPS_TEST_IMAGE`, or `fips-test:latest`) and the
public node `test-us01` to be reachable over Tor. Local CI runs it as the
`tor-socks5` suite when given `--with-tor`.
