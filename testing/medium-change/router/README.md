# testing/medium-change/router

The router of the medium-change lab: a plain IPv4 forwarder between node-a's
two access paths (`mc-primary`, `mc-secondary`) and the far segment
(`mc-far`) where node-b sits. It holds `.254` on all three networks and is
the next hop of every default route in the lab. The topology is drawn in
`../README.md`.

## Files

- `Dockerfile`: a Debian 13 slim image (pinned by digest, the same pin as
  `DEBIAN13_SLIM` in `testing/base-images.env`) with `iproute2`,
  `iputils-ping`, `procps` and `tcpdump`, and `entrypoint.sh` as its
  entrypoint. `../docker-compose.yml` builds it with this directory as the
  context; `../scripts/test.sh` builds it first, with the apt proxy
  arguments, when `FIPS_CI_APT_PROXY` is set.
- `entrypoint.sh`: checks that `/proc/sys/net/ipv4/ip_forward` reads 1
  and exits 1 naming the missing compose setting if it does not, prints the
  interfaces, then sleeps for ever.

## Rules for changing it

- No NAT and no firewall. The lab is about which source address node-a
  picks; a masquerading router would make both paths look the same to
  node-b and the defect would not reproduce.
- Forwarding and strict reverse-path filtering are set by compose's
  `sysctls:` for this service (`net.ipv4.ip_forward=1`, `rp_filter=1`), not
  here. Docker mounts `/proc/sys` read-only in an unprivileged container,
  so a `sysctl -w` would fail and, under `set -e`, stop the router. The
  entrypoint only checks the result.
- Strict `rp_filter` is what makes a stale source address fail: a packet
  still sourced from node-a's old path arrives on the wrong interface for
  its reverse route and is dropped, as a real gateway drops it. Without it
  the stale pin is harmless, the negative control passes, and every
  assertion in the suite is vacuous.
