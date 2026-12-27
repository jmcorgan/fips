# Getting Started with FIPS

FIPS (Free Internetworking Peering System) is a self-organizing
encrypted mesh network built on Nostr identities. Your machine
becomes a node in the mesh with a self-generated cryptographic
identity, and existing networking software — SSH, web servers,
file transfer, anything IPv6-native — runs over the mesh
unchanged.

There are two common ways to deploy FIPS, and the rest of this
guide and the linked docs branch accordingly:

- **As an overlay** on top of existing IP networks (Ethernet,
  WiFi, the public internet, Tor), FIPS lets your node reach
  any other peer regardless of NAT, ISP, or physical location.
- **From the ground up** over non-IP transports — raw Ethernet,
  WiFi, Bluetooth — FIPS provides a complete permissionless
  network without any pre-existing IP infrastructure, ISP, or
  DNS.

The two paths share a lot of common ground — install, identity,
configuration. They diverge mainly in transport setup and the
deployment topology you choose.

There is no central server. Any node can run; any pair of
running nodes can mesh.

## What you'll need

- A Linux, macOS, FreeBSD, or Windows host. Linux is the most
  exercised platform; macOS, FreeBSD, and Windows installers are
  available. The FreeBSD package is built for **x86_64 only**.
- The pre-built installer for your platform (see the project
  README's [Quick start](../README.md#quick-start) section for
  download links), **or** a source checkout if you want to build
  the installer yourself.
- For the source-build path only: a working Rust toolchain (the
  version pinned in `rust-toolchain.toml` is auto-installed by
  rustup), and the platform-specific build dependencies listed in
  [packaging/README.md](../packaging/README.md).

## Install

FIPS is installed by running a binary installer for your
platform. The installer drops the daemon and CLI tools into
system locations, installs systemd / launchd / rc.d /
Windows-service unit files, places a default `fips.yaml`, and
creates the `fips` system group. `cargo install fips-mesh`, which
installs the crate published on crates.io, installs only the four
binaries and is not an install path: the daemon also needs its
service units, a config, the `fips` group and the DNS setup. The same
holds for `cargo install --locked --path crates/fips` from a checkout.
The crates.io packages, `fips-mesh` and the protocol core `fips-core`,
are for using FIPS as a Rust library; the project README's
[Using the Rust crates](../README.md#using-the-rust-crates) section
covers them.

You can either build the installer yourself from source, or
download a pre-built one from the release distribution. Both
paths produce the same installer artifacts and the same
post-install state.

### From the release distribution

The most direct path. The release distribution carries a
per-platform installer:

- Debian/Ubuntu: `.deb` package, for amd64 and arm64
- Fedora/RHEL: `.rpm` package, for x86_64 and aarch64, named `fips-mesh`
  (Fedora's `fips` is an unrelated FITS image viewer); see
  [run-on-fedora-or-rhel.md](how-to/run-on-fedora-or-rhel.md)
- Arch Linux: `fips` AUR package
- OpenWrt: `.ipk` and `.apk` packages
- macOS: `.pkg` installer
- FreeBSD: native `.pkg` (x86_64 only)
- pfSense: two `.pkg` packages, both x86_64 only, one for CE 2.8.1 and
  one for CE 2.9.0 and Plus 26.x; see
  [put-a-pfsense-firewall-on-the-mesh.md](how-to/put-a-pfsense-firewall-on-the-mesh.md)
- Windows: `.zip` with service-install scripts; see
  [run-on-windows.md](how-to/run-on-windows.md)
- Generic systemd Linux: `.tar.gz` with an `install.sh` script

The RPM and pfSense packages start with v0.6.0; the v0.5.x releases
do not carry them. Each file's name, its architectures and the checksum
files beside them are listed under
[Release files](reference/packages.md#release-files) in the packages
reference.

The `.deb`, the `.rpm` and the systemd tarball carry the same binaries and
support every version of a glibc distribution that its vendor still supports
for free: currently Ubuntu 22.04, Debian 12, Ubuntu 24.04, Debian 13 and
Ubuntu 26.04 on the Debian side, and RHEL 9 and later on the RPM side. Those
binaries are built in a container pinned to the oldest Debian-family member,
and the floor they are held to is the lowest of either family — RHEL 9's glibc
2.34 — declared in `packaging/build-floor.env` and checked by
`testing/check-glibc-floor.sh` on what the release workflow produces. The
`.rpm` also records that floor as an ordinary dependency, so a package built
above it is refused rather than installed. Arch and NixOS build from source on your
own machine, and OpenWrt is a musl target rather than glibc, so none of them
depends on that floor.

See the [project README's Quick start section](../README.md#quick-start)
for download links, and [packaging/README.md](../packaging/README.md)
for the install commands for each package format.

### FreeBSD

FreeBSD gets a native package built from `packaging/freebsd/`. It
ships `fips`, `fipsctl`, `fipstop`, the `fips` and `fips_dns` rc.d
services, and `.fips` DNS integration. `fips-gateway` is **not**
included: its NAT backend is nftables, which is Linux-only. The
Ethernet and BLE transports are unavailable on FreeBSD; UDP, TCP,
Tor, and Nym are.

On **pfSense** (CE or Plus) use the pfSense package rather than this
one: pfSense diverges from stock FreeBSD in how it boots packages,
generates the DNS resolver config, and applies upgrades, and the pfSense
package handles each. Each release carries
`fips-<version>-pfsense-ce2.8-amd64.pkg` for CE 2.8.1 and
`fips-<version>-pfsense-ce2.9-plus26-amd64.pkg` for CE 2.9.0 and for
Plus 26.x on Intel. For an ARM appliance, build the package yourself
from `packaging/pfsense/` on an aarch64 FreeBSD 16 host. See
[packaging/pfsense/README.md](../packaging/pfsense/README.md) for
installing it and wiring `.fips` into the DNS Resolver.

**One architecture.** The published artifact is
`fips-<version>-freebsd-amd64.pkg`. There is no aarch64 FreeBSD
build, so on any other architecture use the from-source path below.

```sh
pkg add ./fips-<version>-freebsd-amd64.pkg
sysrc fips_enable=YES fips_dns_enable=YES
service fips start
service fips_dns start
fipsctl show status
```

To upgrade, install the newer package with `pkg install` and restart
both services:

```sh
pkg install ./fips-<version>-freebsd-amd64.pkg
service fips restart
service fips_dns restart
```

The upgrade leaves a running daemon on the previous binary until the
restart, and the package prints that instruction. `service fips restart`
also starts a daemon that is not running, as it will not be after an
upgrade from 0.5.3 or earlier, whose packages stop both services. The
config, and the key file beside it, are kept.

FreeBSD differs from the Linux layout in three places worth knowing
before you go looking for files:

- Config lives at `/usr/local/etc/fips/fips.yaml`, not `/etc/fips/`.
  It installs with sample semantics and mode `0600`, so an edited
  file survives `pkg upgrade` and `pkg delete` and is not
  world-readable.
- The daemon runs under `daemon(8)` with pidfile
  `/var/run/fips/fips.pid` and logs to `/var/log/fips.log`, which
  newsyslog rotates at 1000 KB, keeping five compressed generations.
  The rc.conf knobs are `fips_config`, `fips_flags`, and
  `fips_logfile`; a log moved elsewhere with `fips_logfile` is not
  rotated unless you add its own newsyslog entry.
- The control socket resolves to `/var/run/fips/control.sock`. As on
  Linux, a `fips` group is created and its members can run `fipsctl`
  and `fipstop` without root (`pw groupmod fips -m <user>`, then
  re-login).

Making the local resolver the *system* resolver is a one-time
operator step the package deliberately does not take, and there are
field-tested caveats around unbound upstreams and `/etc/resolv.conf`.
Both are covered in the FreeBSD section of
[packaging/README.md](../packaging/README.md) and in
`packaging/freebsd/README.md`.

### From source

For development, custom builds, or unsupported architectures.
The `packaging/` tree builds the same installer formats locally;
you then apply the resulting installer the same way you would a
downloaded one.

```sh
git clone https://github.com/jmcorgan/fips.git
cd fips/packaging
make deb
```

The installer lands in `deploy/` at the project root. The targets
are:

- `deb`: the Debian/Ubuntu `.deb`, built in a pinned container, so
  it needs only docker
- `rpm`: the Fedora/RHEL `.rpm`, named `fips-mesh`, from binaries
  built in that same container and packaged in a second pinned image,
  so it too needs only docker
- `tarball`: the systemd install tarball
- `ipk` and `apk`: the OpenWrt packages, for 24.x and earlier and for
  25 and later; these two go to `dist/` instead of `deploy/`
- `aur`: the Arch `fips-git` package, checked with namcap; it stays in
  `packaging/aur/`
- `pkg`: the macOS `.pkg` installer, built on macOS with the Xcode
  command-line tools
- `freebsd` and `pfsense`: the FreeBSD and pfSense `.pkg`, built on
  FreeBSD; there, run their build scripts directly from `packaging/`,
  as `sh freebsd/build-pkg.sh` or `sh pfsense/build-pkg.sh`, since
  the Makefile runs its recipes under `/bin/bash`, which a stock
  FreeBSD install does not have
- `zip`: the Windows `.zip`, built with PowerShell
- `all`: `deb` and `tarball`, the default
- `deb-host` and `rpm-host`: the `.deb` or `.rpm` from the host's own
  toolchain, for local testing only, since nothing checks them against
  the oldest glibc the packages support
- `clean`: removes `deploy/`

Apply the result the same way you would a downloaded installer (for
example `sudo apt install ../deploy/fips_*.deb` on Debian/Ubuntu, from
`packaging/`).

See [packaging/README.md](../packaging/README.md) for per-format
build details, prerequisites and cross-target options.

### With Nix (flake)

On Nix/NixOS, a [flake](../flake.nix) at the project root builds the
binaries from source with the pinned toolchain and no manual
prerequisite install:

```sh
nix build .#fips          # all four binaries, into ./result/bin
nix develop               # dev shell with the toolchain + build deps
```

This path produces binaries only — it does not run the installer, so
there are no systemd units, no `fips` group, and no default `fips.yaml`.
Without the group, only the daemon's own user and root can run `fipsctl`
and `fipstop` against it.
On NixOS, wire the daemon in through your system configuration using the
flake's `nixosModules.default` output instead: import it and set
`services.fips.enable = true`. See
[packaging/nixos/README.md](../packaging/nixos/README.md) and the Nix /
NixOS section of [packaging/README.md](../packaging/README.md).

## What's installed and running

Here's what the installer leaves on your machine, what's
running, and what you'll need to set up yourself.

**Binaries installed system-wide:**

- `fips` (daemon)
- `fipsctl` (control-socket client)
- `fipstop` (live-status TUI)
- `fips-gateway` (Linux only)

**Files placed on disk:**

- `/etc/fips/fips.yaml` — default daemon config (preserved on
  upgrade). On macOS and FreeBSD this is
  `/usr/local/etc/fips/fips.yaml`.
- `/etc/fips/fips.nft` — mesh-interface nftables baseline (used
  only when the firewall service is enabled). Linux only.
- `/etc/fips/fips.d/` — empty drop-in directory for operator
  nftables additions. Linux only.
- Systemd, launchd, rc.d, or Windows-service unit files for the
  fips services. FreeBSD installs `fips` and `fips_dns` only, since
  `fips-gateway` and the nftables firewall service are Linux-only.

**System changes:**

- A `fips` system group is created. Add your user to it
  (`sudo usermod -aG fips $USER`, then re-login) to run
  `fipsctl` and `fipstop` without `sudo`.
- The runtime directory `/run/fips/` exists with mode
  `0750 root:fips`.

**Services enabled at install, and started on the next boot:**

- `fips.service` — the daemon. Brings up the `fips0` TUN
  adapter, listens on the configured transports, and exposes
  the control socket at `/run/fips/control.sock`.
- `fips-dns.service` — wires `.fips` hostname resolution into
  the host resolver (a `/etc/systemd/resolved.conf.d/` drop-in
  pointing at `[::1]:5354` on systemd hosts).

The Debian package enables both and starts neither, so a fresh install
leaves them stopped. Start them yourself rather than waiting for a
reboot:

```bash
sudo systemctl start fips fips-dns
```

**Services installed but not enabled** (operator opt-in):

- `fips-firewall.service` — applies `/etc/fips/fips.nft` to
  the mesh interface. See
  [how-to/enable-mesh-firewall.md](how-to/enable-mesh-firewall.md).

**What's working once both services are running:**

- The daemon is running with a fresh **ephemeral** identity —
  a new Nostr keypair is generated on every start.
- The `fips0` TUN adapter exists with the daemon's mesh address.
- The daemon's transport listeners are up: UDP `0.0.0.0:2121`
  and TCP `0.0.0.0:8443`. They are inert at this point because
  no other node knows your daemon's npub yet — see "What's not
  yet configured" below.
- `.fips` hostname resolution is plumbed into the host
  resolver. A stock RHEL 9 or a rebuild of it runs no resolver
  the package can configure, so set one up first; see
  [`.fips` DNS integration](reference/packages.md#fips-dns-integration).

**What's not yet configured** — these are what guide your next
steps:

- **No peers.** The daemon has nobody to talk to until you add
  a static peer entry, enable Nostr-mediated discovery, or
  bring up a transport (Ethernet, Bluetooth) where peers find
  each other automatically on the same physical link.
- **Ephemeral identity.** Your node's npub changes every
  restart. The
  [persistent-identity tutorial](tutorials/persistent-identity.md)
  walks through pinning the daemon to a stable Nostr keypair
  for any node others will reference by name.
- **Mesh firewall not active.** Inbound exposure on `fips0`
  follows the host's existing firewall rules until you enable
  the baseline service.

## Reaching mesh nodes by name

A FIPS node is identified by its Nostr public key (`npub1...`).
For ordinary IP software running over the mesh — SSH, web
browsers, `ping`, file transfer — use the form `<npub>.fips`
as the destination; the local `.fips` resolver translates that
to the corresponding mesh IPv6 address so the FIPS node can be
found. The resolver runs entirely on your machine and does not
generate any external DNS traffic.

For shorter forms, the resolver also consults two host maps
before falling back to direct npub lookup: `/etc/fips/hosts`
(shipped pre-populated with the public test mesh roster, and
freely editable for your own entries) and the `alias:` field
on configured peers in `fips.yaml`. So `test-us01.fips`,
`my-laptop.fips`, or any other shortname you map resolves the
same way `<npub>.fips` does. See
[how-to/host-aliases.md](how-to/host-aliases.md) for the full
mechanics.

## Join the test mesh

The fastest way to see FIPS in action is to connect your daemon
to the public FIPS test mesh. The
[Join the Test Mesh](tutorials/join-the-test-mesh.md) tutorial
walks through adding a single static peer entry, watching the
link come up, and reaching both that peer and a second mesh node
forwarded through it — a ten-minute exercise that demonstrates
the central FIPS guarantee that one good peer connects you to
the rest of the mesh.

## Where to go next

Documentation is organised into four sections, each with a different
job. Pick the one that matches what you want to do.

### [Tutorials](tutorials/)

Step-by-step lessons that take you from zero to a working setup.
Read these end-to-end. Start with
[Join the Test Mesh](tutorials/join-the-test-mesh.md) and follow
with
[ipv6-adapter-walkthrough](tutorials/ipv6-adapter-walkthrough.md)
to understand what each piece does, then move on to
[persistent-identity](tutorials/persistent-identity.md) and
the three Nostr-discovery tutorials —
[resolve-peers-via-nostr](tutorials/resolve-peers-via-nostr.md),
[advertise-your-node](tutorials/advertise-your-node.md), and
[open-discovery](tutorials/open-discovery.md) — to give your
node a stable npub, look up peer endpoints, publish your
own, and join the ambient discovery namespace. Then [host-a-service](tutorials/host-a-service.md) for hosting
a service on your node, and [ground-up-mesh](tutorials/ground-up-mesh.md)
for the second deployment mode where two devices peer over
Ethernet, WiFi, or Bluetooth with no IP between them.

### [How-To Guides](how-to/)

Task-oriented recipes for operators with a specific goal: enable a
firewall, deploy the LAN gateway, set up Bluetooth peering,
diagnose an MTU problem, configure persistent identity. Each guide
takes the shortest correct path from "I want to do X" to "X is done".

### [Reference](reference/)

Lookup material consulted on demand: wire formats, configuration
keys, command-line flags, control-socket commands. Austere by
design; no guidance on when to use a feature.

### [Design](design/)

Architectural and protocol-level explanations: the mesh layer, the
session layer, the spanning tree, Bloom-filter discovery, the
unified MTU model, the IPv6 adapter. Read these to understand *why*
FIPS makes the choices it does.

The design section's
[fips-concepts.md](design/fips-concepts.md) is a good entry point if
you want the mental model before touching any commands.
