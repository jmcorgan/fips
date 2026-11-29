# testing/tor

End-to-end tests of the Tor transport against the real Tor network. Two
scenarios, each a compose project with its own test script:

- `socks5-outbound/`: two FIPS nodes dial out through a separate Tor daemon's
  SOCKS5 proxy to the public test node `test-us01.fips.network:443`, which
  routes between them.
- `directory-mode/`: two containers each run Tor and FIPS together. Node A
  publishes an onion service through Tor's `HiddenServiceDir` (the transport's
  `directory` mode) and node B dials A's `.onion` address through its own
  Tor's SOCKS5 proxy.

Both need internet access: Tor has to bootstrap, and the socks5-outbound
scenario also needs `test-us01` to be up. A run takes a few minutes, most of
it waiting for Tor.

## How it is run

Only by hand or with `testing/ci-local.sh --with-tor`, which runs
`socks5-outbound/scripts/tor-test.sh` and then
`directory-mode/scripts/directory-test.sh` as the `tor-socks5` and
`tor-directory` suites. GitHub CI does not run them: they are the deliberate
local-only entries in `testing/check-ci-parity.sh`, because a live Tor
dependency is unreliable on hosted runners.

The FIPS containers run the shared test image (`FIPS_TEST_IMAGE`, or
`fips-test:latest` from `testing/scripts/build.sh`), and `FIPS_TEST_MODE`
picks the entrypoint's mode in `testing/docker/entrypoint.sh`: `tor-socks5`
starts dnsmasq, sshd and fips, and `tor-directory` starts dnsmasq and Tor,
waits for Tor to write the onion hostname file, and then starts fips.

## Files

- `common/`: the `torrc` for the socks5-outbound scenario's Tor daemon. See
  its README.
- `socks5-outbound/`, `directory-mode/`: the two scenarios, each with a
  `docker-compose.yml`, a `configs/` directory of node config templates and a
  `scripts/` directory holding its test script.
- `.gitignore`: ignores the configs the scripts generate from the templates
  (`*/configs/node-*.yaml`) and any `fips`, `fipsctl` or `fipstop` binary
  copied into the tree.

## What both scripts do

Each script generates fresh identities for its two nodes from a mesh name
that includes the time and its process id (`testing/lib/derive_keys.py`), so
concurrent runs do not clash on the public mesh. It fills the templates in
`configs/` with `sed`, starts the containers, waits for the nodes to report
connected peers, then sends eleven pings each way between the two nodes by
`<npub>.fips` and reports the mean round trip without the first. A ping that
fails counts as a failure; the log scan for panics and errors that follows
only prints counts and warnings. It brings the project down when it stops,
but removes the generated configs only when it reaches its end; an early
failure leaves them, ignored by git. Exit 0 only when no ping failed.

Container names carry `FIPS_CI_NAME_SUFFIX`, and `testing/ci-local.sh` sets
`COMPOSE_PROJECT_NAME` per run, so a run does not collide with another on the
same host.

## Rules for changing it

- `IsolateSOCKSAuth` must stay on every `SocksPort`: FIPS sends a SOCKS5
  username and password per destination for circuit isolation, and Tor
  refuses that authentication method without it.
- `testing/README.md` lists these scenarios in its table of harnesses; keep it
  in step when one is added.
