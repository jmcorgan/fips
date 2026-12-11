# FIPS: Free Internetworking Peering System

![banner](docs/logos/fips_banner.png)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-orange.svg)](https://www.rust-lang.org/)
[![Status](https://img.shields.io/badge/status-v0.6.0-green.svg)](#status--roadmap)

A self-organizing encrypted mesh network built on Nostr identities,
capable of operating over arbitrary transports without central
infrastructure.

> FIPS is under active development. The protocol and APIs are not
> yet stable. See [Status & roadmap](#status--roadmap) below.

## What FIPS does

A machine running FIPS becomes a node in the mesh with a self-generated
cryptographic identity, tunneling existing IPv6 traffic over the mesh
or bypassing IP altogether and letting natively written applications
communicate directly with each other. In either case all traffic between
nodes is end-to-end encrypted and authenticated.

The mesh is self-organizing and permissionless. Any node can join and reach
any other node without a central address registry, routing configuration, or
coordination server. Peering between nodes can be manually configured or
use auto-discovery.

There are two equally-supported deployment modes.

**As an overlay** on top of existing IP networks, FIPS lets your node reach
any other FIPS node wherever it sits: behind a NAT, on a different ISP, on a
phone over cellular, on a laptop with only Bluetooth in range, or behind a
Tor onion.

**Ground up** over raw Ethernet, WiFi, or Bluetooth, FIPS provides a
complete permissionless network without any pre-existing IP infrastructure,
ISP, or DNS. Any node that joins the link gets routable IPv6 addresses, peer
discovery, and a path to every other node automatically. Support exists in
OpenWrt for turning a router radio into a backhaul link and for creating an
open access SSID so a phone or laptop can join without any configuration.

Either way, existing networking software runs over it unchanged — SSH, HTTP
servers, file transfer, anything IPv6-native works the same way it would on
a local network. Applications written to the FIPS native API skip that
layer entirely and address each other by public key, with no IPv6
emulation.

## Features

### The mesh

- **Self-organizing mesh routing.** Spanning-tree coordinates with
  bloom-filter-guided discovery; no global routing tables, no
  flooding.
- **Multi-transport.** UDP, TCP, Ethernet, Tor, Nym, and Bluetooth
  (BLE L2CAP) ship today; transports compose on a single mesh and a
  node may run several at once.
- **Multipath links.** A link to a peer can hold several paths at
  once, over different transports, interfaces or addresses, all inside
  one encrypted session. Each path is proven by an authenticated probe
  and watched; traffic uses one path at a time, leaves a failed path at
  once and moves to a better one only past a margin, with no new
  handshake. Operators rank transports by `role`, pin a link with
  `fipsctl path pin`, and see each link's paths with
  `fipsctl path show` and in `fipstop`. On by default. A link never
  mixes Tor or Nym paths with clear ones, and a peer running v0.5.x
  ignores the path messages and keeps the link on its one path.
- **Interfaces that come and go.** An Ethernet transport, and a UDP
  transport bound to a named interface (`transports.udp.interface`, on
  Linux and macOS), follow their interface: one that is missing at
  start, removed, or recreated is bound when it appears, with no
  restart, and the node reports `Degraded` while it is missing.
  `fipsctl show transports` and `fipstop` show whether each Ethernet
  interface is present, and one marked `optional` can be absent
  without degrading the node.
- **Network change detection.** The node notices when the local
  address it reaches a peer from changes, as when a laptop moves
  between Wi-Fi and a wired network, and moves its traffic to UDP
  peers onto the new route at once, in the same session, rather than
  leaving it on the old one until the link times out. Linux, Android,
  macOS and FreeBSD react to the kernel's route events, and Android
  falls back to a timer where the app sandbox refuses the subscription;
  other platforms check on a timer (`node.netmon.*`).
- **Self-assigned cryptographic identity.** secp256k1 / schnorr
  keypairs as node addresses; no registration, no central authority.
- **Two-layer encryption.** Noise IK between peers (hop-by-hop) and
  Noise XK between mesh endpoints (independent end-to-end), with
  periodic rekey for forward secrecy.
- **(Optional) Nostr-mediated discovery and NAT traversal.** Peers may
  publish endpoint adverts on public Nostr relays, exchange peering
  candidates, and establish direct paths through NATs using
  STUN-assisted hole punching. On the local network, mDNS LAN discovery
  finds peers directly without relays.

### Getting traffic onto it

- **IPv6 adapter.** A TUN interface maps each remote npub to an
  `fd00::/8` address, so unmodified IPv6 software reaches mesh
  peers as `<npub>.fips`. Built-in `.fips` DNS resolver, with
  optional static name mapping via `/etc/fips/hosts`.
- **Native datagram API.** A local program moves bytes between two
  public keys over the mesh, addressing a peer as `npub:port` with no
  IPv6 emulation and no TUN device in the path. `connect` and `bind`
  take a key and a port, and from there it is ordinary socket calls.
- **LAN gateway.** Optional `fips-gateway` service folds an entire
  unmodified LAN into the mesh: outbound (LAN clients reach mesh
  destinations through a DNS-allocated virtual IPv6 pool and
  nftables NAT) and inbound (LAN-side services exposed to the mesh
  through 1:1 port forwards).
- **OpenWrt support.** FIPS ships as an OpenWrt package. Routers run
  802.11s between themselves as a bare L2 link, with FIPS supplying the
  encryption, authentication and routing over it. A second helper brings
  up an open `!FIPS` SSID, the same on every router, which a FIPS client
  joins over WiFi without configuration.

### Running a node

- **Operator visibility.** `fipsctl` CLI for control and inspection
  with time-series stats history queryable for any metric,
  `fipstop` TUI for live status with inline sparkline dashboards,
  and a JSON-line control socket on the daemon and on `fips-gateway`
  for direct programmatic access.
- **Per-link metrics.** RTT, loss, jitter, and goodput on every
  hop, plus mesh-size estimation, via the Metrics Measurement
  Protocol.
- **ECN congestion signaling.** Hop-by-hop CE-flag relay with RFC
  3168 IPv6 marking and transport kernel-drop detection.
- **Mesh-interface security baseline.** Optional default-deny
  nftables policy for `fips0` shipped as a packaged conffile
  (`/etc/fips/fips.nft`) with an operator drop-in directory
  (`/etc/fips/fips.d/`) and a disabled-by-default
  `fips-firewall.service`. The baseline polices only the mesh
  interface, leaving Docker, Tor, and the host firewall untouched.
- **Reproducible builds** with toolchain pinning and
  `SOURCE_DATE_EPOCH`.

## Quick start

**Start from a released package.** Every packaged platform in the table
below gets an installer built and published per release, with checksums,
on the [releases page](https://github.com/jmcorgan/fips/releases/latest).
From v0.5.4 on, each release file is signed with the project's release key;
[docs/how-to/verify-downloads.md](docs/how-to/verify-downloads.md) shows
how to check one.
The release signing key is not yet published. <!-- release-key-fingerprint -->
Building from source produces the same artifacts and the same
post-install state, so it is the path to take when you want to modify
FIPS rather than run it.

On Debian or Ubuntu, download `fips_<version>_amd64.deb` (or
`_arm64.deb`) and install it:

```bash
sudo apt install ./fips_<version>_amd64.deb
sudo systemctl start fips fips-dns
```

This installs the daemon, CLI tools (`fipsctl`, `fipstop`), the
`fips-dns` service that wires `.fips` name resolution into the host
resolver, the optional `fips-gateway` service, systemd units, and a
default `/etc/fips/fips.yaml` you can edit before starting. The package
enables `fips` and `fips-dns` but starts neither, which is why the
second command is there.

On Fedora or RHEL, download `fips-mesh-<version>-<release>.x86_64.rpm` (or
`.aarch64.rpm`) and install it:

```bash
sudo dnf install ./fips-mesh-<version>-<release>.x86_64.rpm
sudo systemctl start fips fips-dns
```

The package is `fips-mesh` because Fedora's `fips` is an unrelated FITS image
viewer that owns `/usr/bin/fips`; the two conflict and dnf will say so.

It carries the same binaries as the `.deb` (built in the same pinned
container, checked against the same glibc floor) and leaves the same
post-install state. The `rpm-install` suite installs the x86_64 package
on AlmaLinux 9 and Fedora on every push and pull request; the aarch64
package is not install-tested. It does not delete `/etc/fips` when
removed, because rpm has no purge;
[packaging/README.md](packaging/README.md) has the full list of what it
does and does not share with the `.deb`.

For macOS, Windows, FreeBSD, pfSense (a package of its own, built under
`packaging/pfsense/`), OpenWrt, the systemd tarball or a Nix
flake, [packaging/README.md](packaging/README.md) gives the install
commands for each package format, and
[docs/getting-started.md](docs/getting-started.md) is the full
multi-platform installation guide.

To join a live mesh and reach your first peer, follow the new-user
tutorial progression starting at
[docs/tutorials/join-the-test-mesh.md](docs/tutorials/join-the-test-mesh.md).

### Building from source

To build the Debian package yourself rather than downloading it:

```bash
git clone https://github.com/jmcorgan/fips.git
cd fips
cargo install cargo-deb
cargo deb
sudo apt install ./target/debian/fips_*.deb
```

For the binaries alone, without an installer:

```bash
cargo build --release
```

Requires Rust 1.94.1+ (edition 2024). Linux, macOS, FreeBSD, and Windows
run as standalone daemons. FreeBSD is packaged for **x86_64 only**;
no aarch64 FreeBSD artifact is built or tested. Android and iOS are
supported as an **embedded crate** rather than as a standalone daemon: a
compile-gated library surface where the host app owns the TUN (a
`VpnService` on Android, a packet tunnel extension on iOS) and reaches
the built-in resolver through `Node::dns_local_addr()`. There is no
Android or iOS daemon artifact and no host-app guide. Transport and
feature availability varies by platform.

| Feature        | Debian/Ubuntu | Arch | NixOS | macOS  | OpenWrt         | FreeBSD | Android |   iOS   | Windows |
|----------------|:-------------:|:----:|:-----:|:------:|:---------------:|:-------:|:-------:|:-------:|:-------:|
| UDP            |      ✅       |  ✅  |  ✅   |   ✅   |       ✅        |   ✅    |   ✅    |   ✅    |   ✅    |
| TCP            |      ✅       |  ✅  |  ✅   |   ✅   |       ✅        |   ✅    |   ✅    |   ✅    |   ✅    |
| Tor            |      ✅       |  ✅  |  ✅   |   ✅   |       ✅        |   ✅    |   ❌    |   ❌    |   ✅    |
| Nym            |      ✅       |  ✅  |  ✅   |   ✅   |       ❌        |   ✅    |   ❌    |   ❌    |   ✅    |
| Ethernet       |      ✅       |  ✅  |  ✅   |   ✅   |       ✅        |   ❌    |   ❌    |   ❌    |   ❌    |
| BLE            |      ✅       |  ✅  |  ✅   |   ✅   |       ❌        |   ❌    |   ✅    |   ❌    |   ❌    |
| Native API     |      ✅       |  ✅  |  ✅   |   ✅   |       ✅        |   ✅    |   ❌    |   ❌    |   ❌    |
| Package format |    `.deb`     | AUR  | flake | `.pkg` | `.ipk` / `.apk` | `.pkg`  |   ❌    |   ❌    |   ZIP   |

A column records what builds and runs in a packaged daemon, FreeBSD on
x86_64 only. **Native API** is the native datagram API, which is off by
default; Windows cannot carry it, because it has no `SCM_RIGHTS` with
which to pass a descriptor. **Package format** names the artifact you install,
and a ❌ there means the platform ships none. Windows is the odd one:
its ZIP is an archive you unpack yourself rather than a package an
installer consumes, and there is no MSI.

pfSense has no column of its own, but it has its own package: the
FreeBSD package does not work on pfSense, so
[`packaging/pfsense/`](packaging/pfsense/) builds a separate one,
statically linked except on ARM, with pfSense's boot script and DNS
Resolver integration. CI builds it for CE 2.8.1 (FreeBSD 15) and for
CE 2.9.0 and Plus 26.x on x86_64 (FreeBSD 16, the same static
binaries relabelled) and attaches both to each release next to the
FreeBSD package; ARM is build-it-yourself. What each package has
been run on is in that directory's README.

Five of these columns are Linux: Debian/Ubuntu, Arch, NixOS, OpenWrt
and Android. Linux is not one target. Debian, Ubuntu, Arch and NixOS
are the same glibc build, and what
differs is the packaging: Debian and Ubuntu take the same `.deb`, Arch
takes `fips` from the AUR, and NixOS uses the Nix flake described
below, and Fedora and RHEL take the `.rpm` built from the same binaries by
`packaging/rpm/`. RPM-based distributions have no column of
their own for the same reason pfSense does not: the build is the glibc
one and only the packaging differs. **Only the `.deb` and the x86_64 `.rpm`
are exercised by an install test**: the `.deb` by the `deb-install` suite
across debian12, debian13, ubuntu22, ubuntu24 and ubuntu26, and the `.rpm`
by the `rpm-install` suite on AlmaLinux 9 and Fedora, including an
in-place upgrade; neither the AUR package nor the flake is. The `deb-install` suite runs on
every push and pull request, on x86_64, against a `.deb` built by the same
pinned container as the released one. The arm64 package, built the same way
on an arm64 runner, is installed, its daemon started and the package purged on
ubuntu22 on every push and pull request as well; its upgrade and conffile paths
are not exercised. The suite does not run at a tag: no workflow installs a
published artifact, so the released packages are checked by
hand. OpenWrt is a musl
target rather than glibc, and it takes an `.ipk` on 24.x and earlier or
an `.apk` on 25 and later; both carry the `fips-mesh-setup` and
`fips-ap-setup` helpers.

**Android records what compiles for `aarch64-linux-android` and
`armv7-linux-androideabi` under the CI cross-check and nothing more**: no transport in that column is
exercised on a device or an emulator, so read it as "compiles", not
"verified here". Being an embedded crate rather than a daemon platform, it
has nothing to
install, which is what its ❌ package format records. The BLE cell is
narrower still: the transport compiles, but the radio behind it is
supplied by the embedding application rather than by FIPS, and no part
of that path is device-tested.

**iOS records what compiles for `aarch64-apple-ios` and
`aarch64-apple-ios-sim` under the CI cross-check and nothing more**: CI
lints the library with clippy and never links it, and no part of the
iOS path is tested on a device or a simulator here. It
takes Android's app-owned TUN path, so the embedder reads and writes the
packets and FIPS never creates an interface. Where it differs from
Android is BLE: there is no iOS backend, so the transport is not built.
The native API listener and the Ethernet transport are not built on iOS
either, and Tor and Nym are ❌ in both mobile columns. To build the
library yourself on a Mac with Xcode (these commands, and linking the
result into an app as a static library, are not exercised by CI):

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo build -p fips-mesh --lib --target aarch64-apple-ios
cargo build -p fips-mesh --lib --target aarch64-apple-ios-sim
```

Link it into your app as a static library from a wrapper crate of your
own (`crate-type = ["staticlib"]`); FIPS itself ships no Xcode project
or Swift bindings.

On Linux, a source build requires `libclang` — the LAN gateway's
nftables bindings are generated by `bindgen` at build time, which
needs `libclang.so` on the build host. Install it before building
(`sudo apt install libclang-dev` on Debian / Ubuntu); without it the
build fails inside the `rustables` crate with an "Unable to find
libclang" error. This is a build-time prerequisite only — it is not a
runtime dependency, and the pre-built `.deb` artifacts do not need it.

BLE compiles on every glibc Linux target, on Android and on macOS, and
is excluded on musl. On macOS it uses CoreBluetooth, which a root launchd
daemon cannot use, so the `.pkg` also installs a per-user LaunchAgent
(`com.fips.ble-agent`) that lends the radio to the daemon while a member
of the `fips` group is logged in; Linux and Android peers cannot dial a
Mac, so the Mac needs `auto_connect: true`. Of the macOS pairings, only
Mac to Android has been run on hardware. On glibc Linux, libdbus is a hard build prerequisite
(`sudo apt install libdbus-1-dev pkg-config` on Debian / Ubuntu) —
without it the build fails inside `libdbus-sys` rather than skipping
BLE. The BlueZ daemon itself is a runtime dependency, not a build one.
The OpenWrt ipk is a musl target, so it omits BLE.

Nym (mixnet) transport builds on all desktop platforms. The OpenWrt
❌ is provisional, pending verification of `nym-socks5-client`
availability on the target; it will flip to ✅ only if confirmed
buildable there.

Alternatively, the repo ships a [Nix flake](flake.nix): `nix develop`
drops you into a shell with the pinned toolchain and every build
prerequisite (libclang, dbus, pkg-config) already provided, and
`nix build .#fips` builds all four binaries with no host setup. See the
Nix / NixOS section of [packaging/README.md](packaging/README.md).

### Using the Rust crates

The library is published on crates.io as
[`fips-mesh`](https://crates.io/crates/fips-mesh), since `fips` there is
an unrelated crate. The library inside it is still `fips`, so a
dependency names the package and keeps the key:

```toml
[dependencies]
fips = { package = "fips-mesh", version = "0.6" }
```

The protocol core is published beside it as
[`fips-core`](https://crates.io/crates/fips-core), a `no_std` crate for
a program that drives the protocol over its own I/O. The two are
released together, from one tag, at the same version, and `fips-mesh`
requires exactly its own version of `fips-core`. The `fips` library
re-exports the core as `fips::fips_core`, so code that uses `fips-mesh`
needs no second dependency. Versions of `fips-core` below 0.6.0 on
crates.io are an unrelated library from another code base. Code written
against v0.5.x should follow
[docs/how-to/migrate-an-embedder-to-v0.6.md](docs/how-to/migrate-an-embedder-to-v0.6.md).

`cargo install fips-mesh` installs the four binaries, and so does
`cargo install --locked --path crates/fips` from a checkout. Neither is
an install path for a node: the daemon also needs the service units, a
config, the `fips` group and the DNS setup that the packages provide.

## Documentation

`docs/` is organised by reader purpose:

- **[Tutorials](docs/tutorials/)** — hand-held walk-throughs from
  a fresh install through to a participating mesh node, plus
  advanced deployments (gateway on OpenWrt, hosting services,
  ground-up two-device mesh).
- **[How-to guides](docs/how-to/)** — operator recipes for
  specific tasks: firewall activation, Nostr discovery, Tor onion
  service, Bluetooth peering, 802.11s mesh backhaul and the open
  access SSID on OpenWrt, LAN gateway deployment and
  troubleshooting, MTU diagnostics, reachability diagnosis, host
  aliases, persistent identity, unprivileged-user setup, UDP buffer
  and file-descriptor tuning, using the native datagram API (and
  serving many peers from one thread, or writing a client in another
  language), upgrading a node to v0.6, and migrating an embedder to
  v0.6.
- **[Reference](docs/reference/)** — `fips.yaml` configuration,
  wire formats, control-socket protocol, CLI references for each
  binary, security posture matrix, Nostr events catalog, transport
  statistics inventory, native datagram API.
- **[Design](docs/design/)** — protocol-level architecture and
  layer specifications. Start with
  [fips-concepts.md](docs/design/fips-concepts.md) for the framing,
  then [fips-architecture.md](docs/design/fips-architecture.md) for
  the protocol stack.
- **[Release notes](docs/releases/)** — per-version notes, including
  [v0.5.3](docs/releases/release-notes-v0.5.3.md).

If you want to contribute, see [CONTRIBUTING.md](CONTRIBUTING.md)
and [testing/README.md](testing/README.md).

## Examples

- **[examples/sidecar-nostr-relay/](examples/sidecar-nostr-relay/)** —
  Run a [strfry](https://github.com/hoytech/strfry) Nostr relay
  reachable exclusively over the FIPS mesh. The relay container
  shares the FIPS sidecar's network namespace and is isolated from
  the host network.
- **[examples/sidecar-nostr-mixnet-relay/](examples/sidecar-nostr-mixnet-relay/)** —
  Single-container demo of FIPS peering through a **mixnet**
  (implemented with [Nym](https://nym.com/)): the FIPS daemon, the mixnet
  proxy, and a strfry Nostr relay all in one isolated container, with
  the direct route to the peer firewalled off so traffic provably
  crosses the mixnet.
- **[examples/k8s-sidecar/](examples/k8s-sidecar/)** — Run FIPS as
  a Kubernetes Pod sidecar. The sidecar creates `fips0` in the
  Pod's shared network namespace so every other container in the
  Pod gets mesh access without modification.
- **[examples/wireguard-sidecar-macos/](examples/wireguard-sidecar-macos/)** —
  Reach the FIPS mesh from a macOS host through a local Docker
  container over a WireGuard tunnel. Only traffic destined for
  `fd00::/8` transits the sidecar; regular internet traffic
  continues to use the host network.
- **[crates/fips/examples/native-echo.rs](crates/fips/examples/native-echo.rs)** and
  **[crates/fips/examples/native-surface.rs](crates/fips/examples/native-surface.rs)**: two
  programs on the native datagram API, built as cargo example targets
  (`cargo build --release --examples`); they run on Linux and FreeBSD.
  `native-echo` is an echo server and the reference client;
  `native-surface` asserts every public item of the client against a
  running daemon. See
  [crates/fips/examples/README.md](crates/fips/examples/README.md).

## Project structure

```text
Cargo.toml          The workspace: shared version, metadata, dependencies
                    and build profiles
crates/fips/        fips-mesh (lib fips): library + fips, fipsctl, fipstop,
                    fips-gateway binaries, benchmarks, native API examples
crates/fips-core/   fips-core: the no_std protocol core fips-mesh builds on
                    (published with fips-mesh)
crates/repo-checks/ fips-repo-checks: checks on the repository as a whole,
                    run as unit tests (never published)
docs/               Documentation: tutorials, how-to, reference, design
packaging/          Debian, RPM, AUR, systemd tarball, OpenWrt ipk/apk,
                    macOS .pkg, FreeBSD .pkg, pfSense .pkg, Windows ZIP,
                    NixOS module
examples/           Deployment examples (Nostr relay, mixnet Nostr relay,
                    K8s sidecar, macOS WireGuard)
testing/            Docker-based integration test harnesses + chaos
                    simulation
```

## Status & roadmap

FIPS is at **v0.6.0** on the `master` branch, the first feature release
since v0.5.0. Its theme is that a connection between two nodes now
outlives the network underneath it. A link to a peer can hold several
paths at once, over different transports and interfaces, and move
between them inside one encrypted session; transports follow named
interfaces as they appear and disappear; and the node notices when its
network changes and moves its traffic to the new route. The release also
adds packages for pfSense and for Fedora and RHEL, Bluetooth on macOS,
Nostr discovery and NAT traversal that are safer by default, and
`fips-core`, the protocol core as a `no_std` crate other projects can
build on, published on crates.io beside `fips-mesh`. It carries every
security and bug fix from the v0.5.x maintenance line. Operators moving
a node from v0.5.x should read
[docs/how-to/upgrade-a-node-to-v0.6.md](docs/how-to/upgrade-a-node-to-v0.6.md),
and code that uses the library should read
[docs/how-to/migrate-an-embedder-to-v0.6.md](docs/how-to/migrate-an-embedder-to-v0.6.md).
A v0.5.x node ignores the new path messages, so a mesh can mix the two
releases and nodes can be upgraded one at a time.

[v0.5.0](https://github.com/jmcorgan/fips/releases/tag/v0.5.0) was the
previous feature release. It added FreeBSD as a packaged platform, OpenWrt
setup helpers for an 802.11s mesh backhaul and an open client SSID, an
Android embedding interface, a native datagram API addressed by public
key, and published node health with a bounded shutdown drain. The core
protocol works end-to-end over UDP, TCP, Ethernet, Tor, Nym, and Bluetooth
on a global, public test mesh of thousands of nodes. New wire-format work
continues to be staged on the `next` branch for the subsequent release
line.

### What works today

- Spanning-tree construction with greedy coordinate routing.
- Bloom-filter-guided destination discovery (no flooding,
  single-path with retry).
- Two-layer Noise encryption (IK at the link, XK at the session)
  with periodic hitless rekey for forward secrecy at both layers.
- Persistent or ephemeral node identity with key-file management.
- IPv6 TUN adapter with built-in `.fips` DNS resolver and
  multi-backend auto-configuration (systemd dns-delegate,
  systemd-resolved, dnsmasq, NetworkManager).
- Native datagram API for FIPS-aware applications (npub:port
  addressing without the IPv6-shim path): off by default, with a
  surface that may still change.
- Static hostname mapping (`/etc/fips/hosts`) with auto-reload.
- Per-link metrics (RTT, loss, jitter, goodput) and mesh size
  estimation.
- ECN congestion signaling (hop-by-hop CE relay, IPv6 CE marking,
  kernel-drop detection).
- UDP, TCP, Ethernet, Tor, Nym (mixnet), and BLE transports (BLE
  via L2CAP CoC with per-link MTU negotiation, through BlueZ on Linux,
  CoreBluetooth on macOS, and a radio the host app supplies on
  Android).
- Multipath links: several paths per peer under one session, each
  probed and watched, with one carrying traffic and failover between
  them without a new handshake; on by default.
- Transports bound to named interfaces that follow them as they
  appear, disappear and are recreated, with Ethernet interface
  presence shown in `fipsctl` and `fipstop`.
- Network change detection (`node.netmon.*`), with a push an
  embedder can call from its platform's network callback.
- Nostr-mediated overlay endpoint discovery and UDP hole punching
  for NAT traversal, plus mDNS LAN discovery for local peers.
- LAN gateway (`fips-gateway`) with both outbound (LAN-to-mesh)
  and inbound (mesh-to-LAN port-forwarding) modes.
- Peer ACL: per-npub allow / deny admission control at the link
  layer; opt-in mesh-firewall baseline at `fips0` ingress.
- Runtime inspection and peer management via `fipsctl` (including
  `fipsctl probe` for reachability diagnosis and `fipsctl address`
  for mesh-address derivation) and `fipstop`.
- Reproducible builds with toolchain pinning and
  `SOURCE_DATE_EPOCH`.
- Node lifecycle and health reporting (`Starting`, `Running`,
  `Degraded`, `Failed`, `Draining`) with a fatal start when no
  transport comes up and a bounded shutdown drain window.
- OpenWrt setup helpers for an 802.11s mesh between routers
  (`fips-mesh-setup`) and for the open `!FIPS` client SSID
  (`fips-ap-setup`).
- Linux (Debian, RPM, systemd tarball, OpenWrt `.ipk` and `.apk`,
  AUR, Nix flake), macOS (`.pkg`), FreeBSD (`.pkg`, x86_64 only),
  pfSense (`.pkg`), and Windows (ZIP, service) packaging.
- Docker-based integration and chaos testing.

### Near-term priorities

- Security audit of the cryptographic protocols.

### Longer-term

- Packaged mobile applications: an Android host app, and iOS. The
  Android and iOS embedding interfaces ship today (see
  [Building from source](#building-from-source)); what is absent is a
  packaged app on either platform.
- Bandwidth-aware routing and QoS.
- Protocol stability and a versioned wire format.

## License

MIT — see [LICENSE](LICENSE).
