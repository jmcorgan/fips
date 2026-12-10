# testing/docker

The build context of the two images most integration suites run:
`fips-test`, a Debian 13 image holding the daemon, its tools and the
services the suites test against, and `fips-test-app`, a plain client
container with network tools and no daemon. The binaries the image needs are copied in
here by a build step and are git-ignored; the tracked files are the
Dockerfiles, the entrypoint and the resolver file.

## Files

- `Dockerfile`: the `fips-test` image. Installs the network tools, sshd
  (key logins only; the firewall suite needs a listener on port 22),
  dnsmasq, tor, iperf3, nftables, conntrack, tcpdump and python3; configures
  dnsmasq to forward `.fips` to the daemon on `[::1]:5354` and everything
  else to Docker's resolver, with negative caching off; copies in the six
  binaries; makes `/run/fips` so the daemon's control socket is at
  `/run/fips/control.sock`, the path the chaos simulator queries; creates a
  `fips` group with the fixed gid 900, so the daemon gives `/run/fips` and its
  sockets to that group as a packaged install does (a host reading the socket
  through a bind mount needs a group with the same gid); and sets
  `entrypoint.sh` as the entrypoint.
- `Dockerfile.app`: the `fips-test-app` image, built from this same
  context. Network tools, sshd configured as above but not started, and
  `sleep infinity`. The sidecar suite runs it in the FIPS container's
  network namespace, and the gateway topology in `../static/` runs it as
  the two LAN clients behind the gateway.
- `entrypoint.sh`: picks a mode from `FIPS_TEST_MODE` and starts the
  services that mode needs before it runs the daemon (below).
- `resolv.conf`: `nameserver 127.0.0.1`, so the container resolves through
  its own dnsmasq. Copied into the image, and also bind-mounted over
  `/etc/resolv.conf` by most suites' compose files (static, firewall,
  sidecar, iface-binding, acl-allowlist, NAT, medium-change) and by the
  interop harness.
- `.gitignore`: ignores the binaries a build copies in: `fips`, `fipsctl`,
  `fipstop`, `fips-gateway`, and the native datagram API's example programs
  `native-echo` and `native-surface`.

## Modes

| `FIPS_TEST_MODE` | Starts | Used by |
| ---------------- | ------ | ------- |
| `default` | dnsmasq, sshd, iperf3 server, an HTTP server on port 8000, then `fips` | the mode when unset; firewall, iface-binding and acl-allowlist set it by name |
| `chaos` | ECN on, the default services, a second iperf3 server on port 5202 for UDP streams, then waits for the chaos runner's ready word before `fips` | the chaos simulator |
| `sidecar` | writes `fips.key` from `FIPS_NSEC` and `fips.yaml` from the `FIPS_*` peer variables, applies the iptables isolation rules, dnsmasq, then `fips` | the sidecar suite |
| `tor-socks5` | dnsmasq, sshd, then `fips` | the Tor SOCKS5 suite |
| `tor-directory` | dnsmasq, tor in directory mode, waits for the onion hostname, then `fips` | the Tor directory-mode suite |
| `gateway` | the default services without dnsmasq, then `fips` in the background, and `fips-gateway` once `fips0` exists and the daemon's DNS answers | the gateway topology in `../static/` |

In `chaos` mode a container whose config binds a transport to an
interface, or that has `FIPS_START_ON_READY=1`, does not start the daemon
until the runner writes the container's boot id to `/tmp/fips-veth-ready`
(at most 600 s). `../chaos/sim/veth.py` and `../chaos/sim/runner.py` write
that word, and `../chaos/README.md` ("Directed Outbound Configs") says why
a scenario needs it. In `gateway` mode the LAN interface is found at each
start as the one holding `FIPS_GW_LAN_ADDR`, and `fips-gateway` reads a
copy of the config that names it, since Docker does not promise which
`ethN` the LAN network gets.

## Who fills it and who builds from it

- `testing/scripts/build.sh` runs the integration build and copies the
  binaries here, then builds `fips-test:latest` and `fips-test-app:latest`.
  This directory is the hand-run context.
- `testing/ci-local.sh` never writes here. It copies every file of this
  directory except the binaries (a `*` glob, so not `.gitignore`) into a
  per-run context,
  `testing/docker-<run-id>/`, installs that run's binaries there, and tags
  the images by run id; it exports the context as `FIPS_BUILD_CONTEXT`.
  Compose files and suite scripts take `${FIPS_BUILD_CONTEXT:-../docker}`
  as their context, and `testing/check-image-scoping.sh` fails any other
  reference to this directory as a context.
- GitHub CI's build job copies the integration binaries here and builds
  both images from it. Each integration leg copies the binaries here again,
  because the static compose file still names this directory as a build
  context, and loads the images the build job made.
- `../chaos/agreement-break.sh` copies the run's context whole and replaces
  only `fips` with the break build.
- `../interop/build-images.sh` copies `Dockerfile`, `entrypoint.sh` and
  `resolv.conf` into a context of its own per ref, with stub
  `native-echo` and `native-surface`.

## Rules for changing it

- `Dockerfile` copies the six binaries by name, so a binary added to or
  removed from that line needs the same change in `build.sh`, in
  `ci-local.sh`'s skip list and binary install, in the GitHub build job,
  and in `../interop/build-images.sh`, which stages stubs for the two
  examples.
- The base image is pinned by digest, the same pin as `DEBIAN13_SLIM` in
  `../base-images.env`; `../check-base-pins.sh` fails an unpinned base.
- The mode names are part of each suite's compose file or script. A mode
  renamed here fails every container that asks for the old one with
  `Unknown FIPS_TEST_MODE`.
- `ci-local.sh` copies every file here into each run's context, so a file
  added here reaches every run's build context; only what the Dockerfiles
  `COPY` reaches the image.
