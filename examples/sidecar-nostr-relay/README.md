# FIPS Nostr Relay Sidecar

Runs a [strfry](https://github.com/hoytech/strfry) Nostr relay served
over the FIPS mesh at the node's `.fips` name. The relay container shares
the FIPS sidecar's network namespace, where iptables limits its IPv4
traffic; the Security Model section lists what still gets through.

## How to Run

### 1. Set your node identity

The relay needs a unique FIPS identity. Generate one with:

```bash
fipsctl keygen --stdout
```

`--stdout` prints the nsec and npub instead of writing `fips.key` and
`fips.pub`.

Then set it in `.env`:

```bash
# .env
FIPS_NSEC=nsec1...   # paste your nsec here
```

`FIPS_NSEC` is required — the container will refuse to start without it.

### 2. Start the stack

FIPS is compiled from source inside the Docker build stage — no local Rust
toolchain, Zig, or cargo-zigbuild needed.

```bash
cd examples/sidecar-nostr-relay
docker compose up -d
```

This starts two containers that share a network namespace:

- **fips** — FIPS daemon + dnsmasq. Owns the namespace, creates `fips0`.
- **app** — strfry relay + nginx. Joins the namespace via `network_mode: service:fips`.

The shipped `.env` peers the node with the public test node
`test-us01.fips.network:2121` (alias `vps`) over UDP; see
[Environment Variables](#environment-variables).

### 3. Verify

```bash
# FIPS node is up and has a mesh address:
docker exec sidecar-nostr-relay-fips-1 fipsctl show status

# Relay is listening (should list :80, nginx, and 127.0.0.1:7777, strfry;
# ss names only the fips process):
docker exec sidecar-nostr-relay-fips-1 ss -tlnp

# Peer link to the public node is established:
docker exec sidecar-nostr-relay-fips-1 fipsctl show peers

# Or check the logs:
docker compose logs -f
```

### 4. Connect to the relay

Your node's npub (and therefore its `.fips` name) is derived from its keypair:

```bash
docker exec sidecar-nostr-relay-fips-1 fipsctl show status
```

Connect from any FIPS-peered client using the node's npub:

```text
ws://npub1xxxx.fips:80
```

## Security Model

The sidecar pattern limits the app container's network access:

- **IPv4 limited to the FIPS ports**: iptables blocks all eth0 traffic
  except the FIPS UDP transport (port 2121), the local FIPS TCP listener
  (port 8443), and outbound TCP to peers' published endpoints (port 443).
  Inbound, only the FIPS ports accept new traffic; replies to outbound
  connections are admitted by connection state, so no IPv4 host reaches the
  relay on port 80 over eth0, whatever source port it uses.
- **The app keeps outbound TCP 443**: the rules match ports, not processes,
  so the app container can also open TCP connections to port 443 on any
  host, and send UDP to port 2121. Apart from those ports it cannot open a
  connection to the Docker bridge, the host network, or other IPv4
  addresses.
- **No IPv6 on eth0**: ip6tables blocks all IPv6 traffic on eth0. The app
  container cannot use link-local or any Docker-assigned IPv6 addresses.
- **FIPS mesh for everything else**: Apart from the eth0 ports above, the
  only routable network path is through `fips0` (`fd00::/8`), where traffic
  crosses the FIPS mesh with end-to-end encryption.
- **Loopback allowed**: `lo` is unrestricted for inter-process communication
  within the shared namespace.

This means the app container treats the FIPS mesh as its main network.
Because the rules cannot tell the app from the FIPS daemon, a compromised
application could still reach any host on TCP 443 or UDP 2121. Run the app
in a separate network namespace if that matters.

The relay itself is open: it accepts events from any mesh peer that reaches
port 80 at this node's `.fips` name, with no allowlist or write policy.
strfry listens on loopback only, behind nginx, and its database is capped at
1 GiB (`relay/strfry.conf`). Add a write policy there before running it
anywhere others can reach.

## Architecture

```text
┌───────────────────────────────────────────────────┐
│ Shared network namespace                          │
│                                                   │
│ ┌───────────────┐    ┌──────────────────────────┐ │
│ │ fips          │    │ app                      │ │
│ │               │    │                          │ │
│ │ fips daemon   │    │ your workload            │ │
│ │ fipsctl       │    │                          │ │
│ │ dnsmasq       │    │                          │ │
│ └───────────────┘    └──────────────────────────┘ │
│                                                   │
│ Interfaces:                                       │
│   lo    — loopback (unrestricted)                 │
│   eth0  — Docker bridge (iptables: FIPS only)     │
│   fips0 — FIPS TUN (fd00::/8, unrestricted)       │
└───────────────────────────────────────────────────┘
```

The FIPS sidecar owns the network namespace and creates the `fips0` TUN
interface. The app container joins via `network_mode: service:fips` and
sees the same interfaces. The entrypoint script applies iptables rules
before launching the FIPS daemon:

**IPv4 rules** (iptables):

- ACCEPT on `lo` (both directions)
- ACCEPT UDP to and from the local port 2121 on `eth0` (FIPS UDP transport)
- ACCEPT outbound UDP to port 2121 and outbound TCP to port 443 on `eth0`
  (peers' endpoints), and the replies to them by connection state
- ACCEPT TCP dport/sport 8443 on `eth0` (local FIPS TCP listener, `FIPS_TCP_BIND`)
- DROP everything else on `eth0`

**IPv6 rules** (ip6tables):

- ACCEPT on `lo` (both directions)
- ACCEPT on `fips0` (both directions)
- DROP everything on `eth0`

### DNS Resolution

DNS inside the container is handled by dnsmasq (127.0.0.1:53):

- `.fips` queries are forwarded to the FIPS daemon's built-in DNS resolver
  (127.0.0.1:5354), which resolves npub-based names to `fd00::/8` addresses
- All other queries are forwarded to Docker's embedded DNS (127.0.0.11)

The `resolv.conf` mount points the container's resolver at 127.0.0.1,
where dnsmasq handles the routing.

## Run with Peers

To connect the sidecar to an existing mesh, provide the peer's npub and
transport address:

```bash
FIPS_PEER_NPUB=npub1... \
FIPS_PEER_ADDR=203.0.113.10:2121 \
FIPS_PEER_ALIAS=gateway \
docker compose up -d
```

Verify the peer link:

```bash
docker exec sidecar-nostr-relay-fips-1 fipsctl show peers
docker exec sidecar-nostr-relay-fips-1 fipsctl show links
```

## Verify Connectivity and Isolation

From the app container:

```bash
# Ping a mesh node by npub (resolves via .fips DNS):
docker exec sidecar-nostr-relay-app-1 ping6 -c3 npub1xxxx.fips

# Fetch a web page from some other mesh node over FIPS
# (:8000 is a stand-in for that node's own service; this relay serves :80):
docker exec sidecar-nostr-relay-app-1 wget -qO- "http://npub1xxxx.fips:8000/"

# Docker bridge is blocked — this should fail:
docker exec sidecar-nostr-relay-app-1 ping -c1 -W2 172.20.1.1

# Loopback is allowed:
docker exec sidecar-nostr-relay-app-1 ping -c1 127.0.0.1
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `FIPS_NSEC` | *(required)* | Node secret key (hex or nsec1 bech32) |
| `FIPS_PEER_NPUB` | *(empty)* | Peer's npub to connect to |
| `FIPS_PEER_ADDR` | *(empty)* | Peer's transport address (e.g. `203.0.113.10:2121`) |
| `FIPS_PEER_ALIAS` | `peer` | Human-readable peer name |
| `FIPS_UDP_BIND` | `0.0.0.0:2121` | UDP transport bind address |
| `FIPS_TCP_BIND` | `0.0.0.0:8443` | TCP transport bind address. `docker-compose.yml` does not pass it to the container, so the entrypoint always uses this default; to change it, add it to the compose file's `environment` and change the `8443:8443` port mapping to match |
| `FIPS_PEER_TRANSPORT` | `udp` | Peer transport type (`udp` or `tcp`) |
| `FIPS_TUN_MTU` | `1280` | TUN interface MTU |
| `FIPS_UDP_MTU` | `1472` | UDP transport MTU (default is Docker bridge IPv4 max). Keep it at `1357` or more, the smallest that carries every IPv6 packet up to 1280 bytes; go lower only on an underlay path that cannot carry 1385-byte IPv4 packets |
| `FIPS_NETWORK` | `fips-sidecar-net` | Docker network name (set to join external network) |
| `FIPS_SUBNET` | `172.20.1.0/24` | Docker network subnet |
| `FIPS_IPV4` | `172.20.1.20` | Sidecar's IPv4 address on the Docker network |
| `RUST_LOG` | `info` | FIPS log level |

The defaults are the ones `docker-compose.yml` applies when a variable is
unset. Compose also reads the shipped `.env`, which leaves `FIPS_NSEC`
empty and sets `FIPS_PEER_NPUB`, `FIPS_PEER_ADDR=test-us01.fips.network:2121`,
`FIPS_PEER_ALIAS=vps` and `FIPS_PEER_TRANSPORT=udp`, so out of the box the
node peers with that public test node rather than running standalone. A
variable set in the shell overrides `.env`.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | The `fips` image: builds `fips`, `fipsctl` and `fipstop` from source, then a Debian runtime with dnsmasq (forwarding `.fips` to the daemon), iptables and diagnostic tools |
| `Dockerfile.dockerignore` | Limits the `../..` build context of `Dockerfile` to what the build needs |
| `Dockerfile.app` | The `app` image: the strfry binary on Alpine, with nginx proxying port 80 to strfry on `127.0.0.1:7777` |
| `docker-compose.yml` | The two services, the bridge network and the `relay-data` volume |
| `docker-compose.external-net.yml` | Override that joins an existing Docker network named by `FIPS_NETWORK` instead of creating one; add it with a second `-f` |
| `entrypoint.sh` | The `fips` container's entrypoint: writes `/etc/fips/fips.yaml` and the key file `/etc/fips/fips.key` from the environment, applies the iptables rules, starts dnsmasq and runs the daemon |
| `resolv.conf` | Mounted as `/etc/resolv.conf` in both containers, pointing the resolver at dnsmasq on `127.0.0.1` |
| `relay/strfry.conf` | strfry's configuration, mounted read-only into the `app` container |
| `.env` | Default environment for compose (see above) |

## Troubleshooting

**`FIPS_NSEC is required`** — The `FIPS_NSEC` environment variable is not
set. Either add it to `.env` or pass it on the command line. Generate a
random key with: `openssl rand -hex 32`

**`fips0` interface not appearing** — The FIPS daemon needs `/dev/net/tun`
and `NET_ADMIN` capability. Check that the compose file includes both:

```yaml
cap_add:
  - NET_ADMIN
devices:
  - /dev/net/tun:/dev/net/tun
```

**No peer connection established** — Check the link state with
`docker exec sidecar-nostr-relay-fips-1 fipsctl show links`. The isolation
rules drop ICMP on `eth0`, so `ping` to the peer fails even when it is
reachable. If joining an external Docker network, ensure `FIPS_NETWORK`,
`FIPS_SUBNET`, and `FIPS_IPV4` match the target network. Check logs with
`docker logs sidecar-nostr-relay-fips-1`.

**DNS not resolving `.fips` names** — Verify dnsmasq is answering:
`docker exec sidecar-nostr-relay-fips-1 dig +short @127.0.0.1 <npub>.fips AAAA`. Check that `resolv.conf` is
mounted (should contain `nameserver 127.0.0.1`). Verify the FIPS DNS
resolver is listening: `docker exec sidecar-nostr-relay-fips-1 dig @127.0.0.1 -p 5354 <npub>.fips AAAA`.

**iptables errors in entrypoint** — The sidecar container requires
`NET_ADMIN` capability for iptables. Without it, the isolation rules
cannot be applied and the entrypoint will fail.

## Production Considerations

**Secrets management**: The shipped `.env` leaves `FIPS_NSEC=` empty, so the
operator supplies the key. In production, use Docker secrets, a vault, or
inject the key via a secure CI/CD pipeline. Never commit production keys to
version control.

**Logging**: Set `RUST_LOG` to control log verbosity (`debug`, `info`,
`warn`, `error`). For production, configure the Docker logging driver with
size limits:

```yaml
logging:
  driver: json-file
  options:
    max-size: "10m"
    max-file: "3"
```

**Resource limits**: Add memory and CPU constraints in the compose file:

```yaml
deploy:
  resources:
    limits:
      memory: 256M
      cpus: "0.5"
```

**Multiple peers**: The entrypoint supports a single peer via environment
variables. For multiple peers, mount a custom `fips.yaml` directly; the
entrypoint then uses it as it is rather than generating one. Set
`node.identity.persistent: true` in it: the entrypoint still writes
`FIPS_NSEC` to `/etc/fips/fips.key`, and the daemon reads the key from there
only when the config is persistent.

```yaml
volumes:
  - ./my-fips.yaml:/etc/fips/fips.yaml:ro
```

**Health checks**: Add a Docker health check using `fipsctl`:

```yaml
healthcheck:
  test: ["CMD", "fipsctl", "show", "status"]
  interval: 30s
  timeout: 5s
  retries: 3
```
