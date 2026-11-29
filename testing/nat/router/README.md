# testing/nat/router

The NAT router image of the NAT lab. Two routers run in the `cone` and
`symmetric` scenarios, `nat-a` and `nat-b` in `../docker-compose.yml`, each
between one node's private LAN and the shared WAN bridge. The same image is
also the helper `../scripts/setup-topology.sh` runs to create and place the
veth pairs.

## Files

- `Dockerfile`: a Debian 13 slim image (pinned by digest, the same pin as
  `DEBIAN13_SLIM` in `testing/base-images.env`) with `conntrack`,
  `iproute2`, `iptables`, `procps`, `tcpdump` and `netcat-openbsd`, and
  `entrypoint.sh` as its entrypoint. Built with this directory as the
  context.
- `entrypoint.sh`: waits for the LAN and WAN interfaces, then sets up
  forwarding and NAT and sleeps for ever.

## What the entrypoint sets up

It reads `NAT_MODE` (`cone` or `symmetric`), `LAN_HOST`, `LAN_SUBNET`,
`WAN_SUBNET`, and optionally `LAN_IF`, `WAN_IF`, `WAN_GATEWAY` and
`TCP_FORWARD_PORTS` (default 8443). The compose file names the interfaces:
`eth0` is the WAN, on the Docker bridge from the start, and `eth1` is the
LAN end of a veth pair that `setup-topology.sh` moves in after
`docker compose up`, so the entrypoint waits for it up to `IFACE_WAIT_SECS`
(120 s). Given no name, it finds an interface by the subnet it carries.

Then:

- forwarding on and reverse-path filtering off, and the default route
  through the WAN gateway (`.1` of the WAN subnet unless set);
- `FORWARD` policy `DROP`, with LAN to WAN allowed and WAN to LAN allowed
  only for established or related traffic;
- each port in `TCP_FORWARD_PORTS` on the WAN address forwarded to
  `LAN_HOST:8443`, the node's TCP transport, which is what the `symmetric`
  scenario's TCP fallback connects to;
- in `cone` mode, a full-cone emulation for the one LAN host: outbound UDP
  `SNAT`ed to the WAN address, keeping the source port, and every inbound UDP
  packet on the WAN address `DNAT`ed back to the LAN host whatever its
  source;
- in `symmetric` mode, outbound UDP `MASQUERADE --random-fully`, so a
  mapping's port is randomised and only conntrack state lets replies in;
- in both modes, other outbound traffic `MASQUERADE`d.

It prints `Router ready`, the routes and the rule sets, so a failed run's
container log shows the NAT it ran under. An unknown `NAT_MODE`, a missing
interface or a WAN interface with no address exits 1.

## Rules for changing it

- The cone model must stay an explicit `SNAT`/`DNAT` pair. Plain
  `MASQUERADE` translates the source but does not accept traffic from any
  remote once a mapping exists, which is what full-cone means and what the
  `cone` scenario relies on (`../README.md`, "NAT model notes").
- The cone rules serve exactly one LAN host per router. A second host
  behind one router would need per-port rules.
- `IFACE_WAIT_SECS` is set here rather than in the compose file, matching
  the node entrypoint's copy in `../node/entrypoint.sh`.
- `setup-topology.sh` takes the helper image from the running `nat-a`
  container unless `IP_HELPER_IMAGE` names another, so the image needs
  `iproute2` for that use too.
