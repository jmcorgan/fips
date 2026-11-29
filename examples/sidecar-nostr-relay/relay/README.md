# examples/sidecar-nostr-relay/relay

- `strfry.conf`: the configuration of the strfry Nostr relay in this
  example's `app` container. `../docker-compose.yml` mounts it read-only at
  `/usr/src/app/strfry.conf`, the working directory where the container's
  entrypoint starts `strfry relay`. It is not copied into the image, so an
  edit takes effect when the container restarts, without a rebuild.

What the file sets that the rest of the example depends on:

- `db = "/usr/src/app/strfry-db/"`, where the compose file mounts the
  `relay-data` volume, so events survive a container being recreated.
- `relay.port = 7777`. nginx in the same container listens on port 80 over
  IPv4 and IPv6 and proxies WebSocket traffic to `127.0.0.1:7777`
  (`../Dockerfile.app`), and port 80 is what other mesh nodes reach at this
  node's `.fips` name. The port here and nginx's `proxy_pass` change
  together.
- `relay.bind = "127.0.0.1"`: strfry is reached only through nginx, never
  directly over the mesh.
- `dbParams.mapsize`, 1 GiB: the largest the database may grow. The relay
  accepts writes from any mesh peer, so this bounds the disk they can fill.

The rest are strfry's own settings: the relay information document (`info`,
whose `pubkey` and `contact` are empty), message and subscription limits,
event time windows, compression, logging, thread counts and negentropy
sync. strfry's documentation, linked in the file's header, describes each.
The comment above `enableTcpNoDelay` speaks of compression, which the
`compression` block sets.

`../../sidecar-nostr-mixnet-relay/relay/strfry.conf` is at present the same
file byte for byte. Nothing in the tree keeps the two in step.
