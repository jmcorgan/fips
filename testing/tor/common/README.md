# testing/tor/common

- `torrc`: the configuration of the standalone Tor daemon in
  `../socks5-outbound/docker-compose.yml`, mounted read-only at
  `/etc/tor/torrc` in the `tor-daemon` container. It opens a SOCKS5 proxy on
  `0.0.0.0:9050`, so the FIPS containers on the compose network can reach it
  as `tor-daemon:9050`, with `IsolateSOCKSAuth`, which FIPS's per-destination
  SOCKS5 credentials require. It runs no relay or exit, turns on
  `VanguardsLiteEnabled`, `ConnectionPadding` and `SafeLogging`, and sets
  `__DisablePredictedCircuits` to shorten start-up, since the test is about
  SOCKS5 reachability rather than anonymity.

Despite the directory's name, only the socks5-outbound scenario uses this
file. The directory-mode scenario runs Tor inside its FIPS containers with
its own `torrc` and `torrc.socks5`.

`../directory-mode/scripts/directory-test.sh` also looks here for `fips` and
`fipsctl` binaries to copy into its own directory (see that scenario's
README). Binaries placed here are ignored by `../.gitignore`.
