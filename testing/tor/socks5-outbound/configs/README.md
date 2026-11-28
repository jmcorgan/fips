# testing/tor/socks5-outbound/configs

Node config templates for the socks5-outbound scenario.
`../scripts/tor-test.sh` copies them to `node-a.yaml` and `node-b.yaml`
beside them, which `../docker-compose.yml` mounts as each node's
`/etc/fips/fips.yaml`, and writes keys derived for the run to `node-a.key`
and `node-b.key` (mode 0600), mounted as each node's `/etc/fips/fips.key`.
The generated files are ignored by `testing/tor/.gitignore` and removed at
the end of a run that completes.

- `node-a.yaml.tmpl`, `node-b.yaml.tmpl`: identical apart from the header.
  Each sets `node.identity.persistent: true`, enables the TUN (`fips0`, MTU
  1280) and the DNS responder, configures the Tor transport with SOCKS5 at
  `tor-daemon:9050`, and lists one `auto_connect` peer over Tor: `test-us01`
  at `test-us01.fips.network:443`, with its npub.

Neither template lists the other node. The two reach each other only through
`test-us01`, which is what the test's pings exercise.
