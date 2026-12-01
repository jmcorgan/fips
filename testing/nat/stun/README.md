# testing/nat/stun

The NAT lab's STUN server: a minimal responder that tells a node the
address and port its request arrived from, which behind the lab's routers is
the node's mapping on the WAN. It stands in for a public STUN server so the
lab needs no internet access.

## Files

- `stun_server.py`: listens on UDP `0.0.0.0:3478` and answers each Binding
  Request with a Binding Success Response carrying one
  `XOR-MAPPED-ADDRESS` attribute (IPv4 only) built from the request's
  source address. Anything else is dropped without a reply: a datagram
  shorter than the 20-byte header, a type other than Binding Request, a
  non-zero message length (a request carrying attributes), or a wrong magic
  cookie. Standard library only.
- `Dockerfile`: runs the script on `python:3.12-slim`, pinned by digest
  (`testing/base-images.env` says why and how to move a pin), and exposes
  3478/udp.

## How the lab uses it

`../docker-compose.yml` builds the `stun` service from this directory and
puts it at `.40` on both lab networks, the WAN and the shared LAN.
`../scripts/generate-configs.sh` writes `stun:<address>.40:3478` into every
node's config, and `../node/entrypoint.sh` waits for a UDP send to it before
the daemon starts. `../scripts/stun-faults-test.sh` drops, delays and then
stops this container to test how the daemon behaves without it, and the NAT
suites' failure dumps send it a probe from the nodes and routers.

## Rules for changing it

- It answers only what the daemon sends today: a Binding Request with no
  attributes, the 20-byte header that `create_stun_binding_request` in
  `crates/fips/src/nostr/machine/stun/mod.rs` builds. A daemon change that adds
  attributes to its request (for
  example a software or fingerprint attribute) would get no answer here,
  and the routed scenarios would fail as if STUN were unreachable.
- The response carries no `MAPPED-ADDRESS`, `SOFTWARE` or `FINGERPRINT`
  attribute, so a client that needs one of those cannot be tested against
  it as it stands.
