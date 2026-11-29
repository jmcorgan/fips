# testing/tor/directory-mode/configs

Node config templates for the directory-mode scenario.
`../scripts/directory-test.sh` fills each with `sed` and writes the result
beside it as `node-a.yaml` or `node-b.yaml`, which `../docker-compose.yml`
mounts as the node's `/etc/fips/fips.yaml`. Both templates set
`node.identity.persistent: true`; the script writes each node's key, derived
for the run, to `node-a.key` or `node-b.key` (mode 0600), mounted as the
node's `/etc/fips/fips.key`. The generated files are ignored by
`testing/tor/.gitignore` and removed at the end of a run that completes.

- `node-a.yaml.tmpl`: the onion service side, used as it is. The
  Tor transport runs in `directory` mode with SOCKS5 at `127.0.0.1:9050`,
  reads its `.onion` address from
  `/var/lib/tor/fips_onion_service/hostname` and listens on
  `127.0.0.1:8443`. It has no peers. Its header says it enables Tor's
  `Sandbox 1`; node A's `../torrc` leaves Sandbox out, and node B's
  `../torrc.socks5` is the one that sets it.
- `node-b.yaml.tmpl`: the dialling side. `{{NPUB_A}}` is node A's npub and
  `{{ONION_ADDR_A}}` the `<onion>:8443` address the script reads from node
  A's log once A is up. One
  `auto_connect` peer over the Tor transport, through SOCKS5 at
  `127.0.0.1:9050`.

Both enable the TUN (`fips0`, MTU 1280) and the DNS responder, which the
`<npub>.fips` pings rely on. The `mode: "directory"` line in node A's
template is also what the test image's entrypoint looks for before it
creates the onion service directory and waits for the hostname file.
