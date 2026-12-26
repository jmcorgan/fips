# FIPS Testing

Integration and simulation test harnesses for FIPS, using Docker
containers running the full protocol stack.

## Test Harnesses

### [static/](static/) -- Static Docker Network

Fixed topologies with manual scripts for building, config generation,
connectivity tests (ping, iperf), and network impairment (netem).
Useful for deterministic debugging and validating specific topology
configurations.

| Topology            | Nodes | Transport | Description                                        |
| ------------------- | ----- | --------- | -------------------------------------------------- |
| mesh                | 5     | UDP       | Sparse mesh, 6 links, multi-hop                    |
| chain               | 5     | UDP       | Linear chain, max 4-hop paths                      |
| gateway             | 3     | UDP       | `fips-gateway` node with a LAN client, two targets |
| mixed-profile       | 4     | UDP       | Full, non-routing and leaf node profiles           |
| rekey               | 5     | UDP       | Rekey integration test topology                    |
| rekey-accept-off    | 5     | UDP       | Rekey, node b with `accept_connections: false`     |
| rekey-outbound-only | 5     | UDP       | Rekey, node b with `udp.outbound_only: true`       |

[`static/configs/topologies/`](static/configs/topologies/) has one file per
topology and its own README.

### [tor/](tor/) -- Tor Transport Integration

End-to-end Tor transport testing with Docker containers running real
Tor daemons. Requires internet access for Tor bootstrapping.

| Scenario       | Description                                              |
| -------------- | -------------------------------------------------------- |
| socks5-outbound | Outbound SOCKS5 connections through Tor to clearnet peer |
| directory-mode  | Inbound via HiddenServiceDir onion service (co-located)  |

### [nat/](nat/) -- NAT Traversal Lab

Real Docker NAT traversal tests for the Nostr/STUN bootstrap path,
using router containers with `iptables`-based NAT, a local Nostr relay,
and a local STUN responder.

| Scenario  | Description                                                  |
| --------- | ------------------------------------------------------------ |
| cone      | Two NATed peers establish a UDP traversal path               |
| symmetric | UDP traversal fails under symmetric NAT, TCP fallback wins   |
| lan       | Peers on the same LAN prefer local addresses over reflexive  |

The lan scenario also publishes a malformed overlay advert to the relay once
the peers are up, and requires both daemons to survive it and keep their
link. The same lab runs `stun-faults` in every run, and
`nostr-open-discovery`, the open-discovery startup scenario, only when named
(`ci-local.sh --only nostr-open-discovery`).

### [chaos/](chaos/) -- Stochastic Simulation

Automated network testing with configurable node counts, topology
algorithms (random geometric, Erdos-Renyi, chain, explicit), and fault
injection (netem mutation, link flaps, traffic generation, node churn,
scheduled steps). 20 scenario files covering general stress and node churn,
discovery over sparse topologies, spanning-tree and bloom-propagation
regression, transport-specific validation (UDP, TCP, Ethernet),
ECN/congestion testing, and multipath: two paths between a pair of
nodes, one failed by netem loss, by an interface taken down or in one
direction, with the switch, the probes to the stopped path and the
standby's rescue asserted. Scenarios are defined in YAML and executed
via a Python harness that manages the full lifecycle: topology
generation, Docker orchestration, fault scheduling, log collection, and
analysis.

### [interop/](interop/) -- Mixed-Version Interop Harness

Runs nodes of different FIPS builds together, in two forms:

- **The mixed-version scenarios** (`interop/compat.sh`): the tree under test
  beside the last two releases, in pairs of nodes taken through late, lost
  and one-way answers, and in a four-node mesh. The nightly runs them
  (`ci-local.sh --tier 3`, part `compat`), and one scenario runs by name with
  `--only` or `--rerun`.
- **The mesh with builds of one's own choosing**: an N-node full mesh from a
  node-spec, where every FMP, FSP, rekey and connectivity failure is
  attributed to a version pair (same-version vs MIXED). By hand, as are its
  netem stress loop and multipath modes.

Neither is a per-commit gate. What runs on every commit, in local CI and in
GitHub CI's `ci-parity` job, are two static guards: `log-levels`
(`interop/check-log-levels.py`) and `interop-checks`, the scenarios' release
list and the self-tests of their judge.

### [mesh-lab/](mesh-lab/) -- Mesh Reliability Lab

On-demand harness that runs a chosen integration suite N times under a
configurable host-pressure profile (idle / light / github-runner-
equivalent / heavy via `stress-ng`), per-container netem impairment,
and optional trace-level RUST_LOG, capturing per-rep diagnostics and a
mechanism-match summary across the run. Used for statistical reliability
characterization of known flake classes under calibrated stress, not as
a per-commit gate; not part of `ci-local.sh`.

### [sidecar/](sidecar/) -- Network Sidecar Isolation

FIPS running as a sidecar container that owns the network namespace of
a companion application container, with iptables/ip6tables rules
confining the app to the mesh. `scripts/test-sidecar.sh` boots a
three-node chain of such pairs and asserts both connectivity and
isolation. Run by hand only: no CI runs it, since static-chain asserts the
same multi-hop path and the isolation rules are the test image's own
(`ci-local.sh`'s header says why).

### [firewall/](firewall/) -- nftables Baseline

End-to-end exercise of the production `fips0` nftables baseline at
`packaging/common/fips.nft`, covering the default-deny, conntrack and
drop-in semantics.

### [iface-binding/](iface-binding/) -- Dynamic Interface Binding

Two nodes whose only transports are interface-bound, started before the
interface they name exists. Asserts the boot race (the daemon comes up
`Degraded` and binds when the interface appears, with no restart), the flap
(down/up in both directions), destroy-and-recreate, that an `optional`
interface's absence never moves node health, and that absence is logged once
on the edge rather than once per retry.

### [acl-allowlist/](acl-allowlist/) -- Peer ACL Enforcement

Six nodes with per-node allowlist files mounted at the runtime ACL
paths, exercising insiders, outsiders and allowed remotes at once to
check which peer pairs are admitted and which are rejected. Run by hand
only; retired from both CI runners as redundant with the unit and
in-process ACL tests (see `ci-local.sh`).

### [openwrt/](openwrt/) -- OpenWrt Maintainer Scripts

Runs the OpenWrt package scripts and the `fips-gateway` init script
under busybox `ash` against stubbed init scripts and `uci`, and checks
what the real `build-apk.sh` and `build-ipk.sh` package. Its firewall
scenarios run in pinned OpenWrt rootfs images with the real `uci`, `fw4`
and `nft`, and include a check that `fips-mesh-setup` leaves `fips.yaml`,
the `fips` init script and the running daemon alone. No router, opkg or
apk-tools is involved. Part of both CI runners as `openwrt-scripts`.

### [tarball-install/](tarball-install/) -- systemd Tarball Upgrade

Runs the systemd tarball's `install.sh` twice in a Debian 12 systemd
container, the second time as an upgrade, with stub binaries. Checks
that the units running before the upgrade (fips, fips-dns and
fips-gateway, in three combinations) are the ones running after it.
Part of both CI runners as `tarball-install`.

### [native-api/](native-api/) -- Native Datagram API

Checks the experimental native datagram API: a client process opens a
flow to a remote pubkey over a Unix socket, receives a file descriptor,
and exchanges datagrams on it with no TUN device and no IPv6 emulation.

### [mdns/](mdns/) -- mDNS LAN Discovery

Two daemons in separate containers on one Docker bridge, with LAN
rendezvous on, Nostr off and no configured peers, so they can find each
other only through the mDNS advert one multicasts and the other browses
for. Passes when each lists the other as a peer at its address on that
bridge. Part of both CI runners as `mdns`.

### [medium-change/](medium-change/) -- Transport-Medium Change

A multi-homed node whose default route moves between two live access paths
while mesh traffic is in flight, with the far peer reachable only through a
router so the path to it actually follows that default route. Asserts the
peering survives without a re-handshake (`link_id` and `authenticated_at_ms`
unchanged). It runs two rounds. With multipath off, the far side must re-pin
to the new source address. With multipath on, the far side may keep sending
to either address, and Phase 4 then takes down the interface it sends to:
it must switch to the other address within the K-timeout bound (1300 ms)
under the same session.

Includes a negative control that runs the same move with
`node.netmon.enabled: false` and requires the outage, so a topology that
has stopped exercising the bug fails rather than passing quietly.

### [dns-resolver/](dns-resolver/) -- `fips-dns-setup` Backends

Runs `fips-dns-setup` against each supported Linux resolver backend in
systemd containers, verifying backend detection, generated config and
teardown, plus an end-to-end scenario that resolves a `.fips` name
through the configured backend. The end-to-end scenarios run the
binaries from a Debian package: `--deb PATH` supplies one, and without
it the suite builds one through `packaging/debian/build-deb-container.sh`.

### [deb-install/](deb-install/) -- Debian Package Install

Installs the built `.deb` in systemd containers for each
target distro and verifies unit enablement, conffile placement and
end-to-end `.fips` resolution as a user would meet it. GitHub CI also
installs the arm64 package on ubuntu22 on an arm64 runner, a leg the
local run cannot have and the parity check reports as GitHub-only.

### [rpm-install/](rpm-install/) -- RPM Package Install

Installs the `fips-mesh` package in systemd containers and checks what an
operator meets on AlmaLinux 9 and Fedora: unit state after install (enabled,
not started), file placement and ownership, end-to-end `.fips` resolution, and
an erase with `fips-dns` stopped, where `%postun` alone must remove the DNS
drop-ins and restart systemd-resolved, and `/etc/fips` must survive. A `no-resolver` scenario pins what a stock EL9 host gets, where no
resolver backend applies: `fips-dns.service` reports active having configured
nothing, the saved backend is `none`, and the node itself works. An `upgrade`
scenario upgrades a running daemon in place and requires that the transaction
does not wait on the restart, that the daemon comes back on the new package,
and that a host which never enabled the gateway does not acquire it.

The package under test is built the way the release builds it: binaries
recovered from the container-built `.deb` and packaged with
`build-rpm-container.sh --no-build`, the path nothing else exercises. `--deb
PATH` supplies that `.deb`, as `ci-local.sh` and the GitHub job do; `--rpm
PATH` tests a package as given.

Each scenario runs on a prebuilt runtime image pinned by digest
([`rpm-install/images/`](rpm-install/images/)): AlmaLinux 9 with or without
systemd-resolved, or Fedora 44, with every package the scenario needs
already installed and every repository disabled. No scenario reaches a
distribution mirror: the install, erase and upgrade resolve against the
packages the image holds, and the suite fails a scenario whose container has
a repository enabled. Each image is pulled once, before the first scenario,
with each attempt bounded, and the run stops at the first that cannot be
pulled; its recipe label is checked against the recipe it should come from.
The per-run image built on top of it holds the package, so its tag carries
the run's suffix, as the container names do, and the scenario removes it
when it ends;
`check-image-scoping.sh` fails on an unsuffixed `fips-rpm-test` tag. The
package itself is built in the pinned packaging tools image, which has
rpm-build, systemd-rpm-macros and cpio installed and every repository
disabled too, so the suite's only network use is three image pulls
(`FIPS_BUILD_IMAGE`, the tools image and the runtime images). Each goes
through `pull_pinned` ([`lib/image-build.sh`](lib/image-build.sh)), which
retries a failed pull and bounds each attempt at `FIPS_PULL_TIMEOUT` (180 s),
so a pull that stalls fails inside the harness, naming the image, within
600 s; the GitHub job's 20-minute step and `ci-local.sh`'s 1200 s limit sit
above a healthy run plus that.

### [boringtun/](boringtun/) -- WireGuard Throughput Baseline

Two userspace WireGuard peers running Cloudflare BoringTun, measured
with `iperf3`, as a comparison baseline for FIPS tunnel throughput.

### [ble/](ble/) -- BLE L2CAP Spike

Standalone cargo project (`ble_spike`) that validates the `bluer` API
assumptions behind the `BleIo` trait against real adapters on two
machines. Not a Docker harness.

### [package-isolation/](package-isolation/) -- Package Build Isolation

Builds two marked trees in the package build container, in turn and
together, sharing a target volume, and checks that each package holds
its own tree's code and revision. Run by hand when changing the package
build; not part of `ci-local.sh` or GitHub CI.

### [windows/](windows/) -- Windows Installer Checks

Installs, upgrades and removes the Windows zip on throwaway GitHub-hosted
Windows runners, in Windows PowerShell 5.1 and PowerShell 7: the installer
over a running service, the refusals, the directory permissions, and the
documented commands. Started by hand
(`.github/workflows/windows-installer-checks.yml`), against a published
release, a Windows Package run or a build of a branch; not part of
`ci-local.sh` or of any run a push starts. [windows/README.md](windows/README.md)
gives the commands.

## Shared helpers (`lib/`)

The suites source shell helpers from [`lib/`](lib/). Among them,
[`lib/docker-run.sh`](lib/docker-run.sh) provides `run_container`, a detached
container start that passes the run labels itself, retries a start the Docker
daemon refuses (three attempts, 2 s apart), and reports a start that never
succeeds as an `INFRASTRUCTURE:` line naming Docker's error, so a daemon
refusal under side load is not read as FIPS failing to start. Its hermetic
test, [`lib/docker-run-test.sh`](lib/docker-run-test.sh), runs in local CI's
guards and in GitHub CI's ci-parity job, as does
[`lib/retry-build-test.sh`](lib/retry-build-test.sh), the test of
`retry_build` and of `pull_pinned`, which pulls a digest-pinned image with
each attempt bounded. `lib/` also holds the hermetic tests
of `ci-local.sh` itself, which run the same way:
[`lib/ci-args-test.sh`](lib/ci-args-test.sh) for its options,
[`lib/ci-plan-test.sh`](lib/ci-plan-test.sh) for its plan check (Tiers,
below) and [`lib/ci-lanes-test.sh`](lib/ci-lanes-test.sh) for its
integration lanes (below). [`lib/tool-hint.sh`](lib/tool-hint.sh)
provides `tool_hint`, which a local CI guard missing a tool (`dpkg`,
`readelf`, `nft`, the python3 `yaml` module and others) calls to name the
package that provides it on Debian and Ubuntu, Fedora and Arch; the guard
still exits 2.

## Running CI locally (`ci-local.sh`)

[`ci-local.sh`](ci-local.sh) runs the full local CI pipeline — build,
clippy, unit tests, and the integration suites (including the chaos
scenarios) — mirroring the GitHub `ci.yml` integration matrices. Run
`./ci-local.sh --help` for the full option list and `--list` for the
available suites. Every run starts with a parity check that verifies the
local suite set covers the same work as the GitHub matrix, per scenario for
chaos, per distro for deb-install and per scenario for rpm-install, across
every job that carries a
matrix, and that every build, lint, guard and unit-test step GitHub runs is a
stage of `--tier 2` and the reverse, by the check's table of GitHub steps and
local results; a divergence fails the run. A name proves nothing about a
command, so each mapped step must also run the command fragments the check
lists for it, taken from what `ci-local.sh` runs for its result, in real
command text (not a comment or an echo), and each kind of integration leg
must reach a step that runs its suite's script. Each of these steps must be
able to fail and must run: a `|| true` or `|| echo`, an `exit 0`, a command
behind `:` or `if false`, a pipe with no pipefail, `--no-run`, a
constant-false `if:` or a `continue-on-error:` fails the check. No step in
any workflow a push or a pull request starts may run the real-node walks
(fips-mesh's `explorers` feature, a test run with every feature, or
`FIPS_MUTATION_EXPLORERS`), counting values a matrix supplies: the
real-node walks run at the self-hosted CI runner's tier 2 only, so on a
tree that builds them the check lists their two stages, `root-explorers`
and `mutations-explorers`, as local-only; next builds none, so it lists
neither. Matching by
fragment does not parse the shell, so review still has to read a CI change.
The only exceptions are what one
runner cannot do, listed by name in the check: the Android, macOS and Windows
jobs, the build job's native release builds on its arm64, macOS and Windows
legs, and nextest's retry-flake report on GitHub, the zig cross-checks
locally. On Linux the release build is the `.deb` on both runners: GitHub's
`deb-package` job, and `deb-build` locally, and the check fails if the build
job's own release build runs on its `ubuntu-latest` leg too. GitHub runs the
same check as its own `ci-parity` job.
`--check-parity` runs it alone (see [check-ci-parity.sh](check-ci-parity.sh)),
and [`lib/ci-parity-test.sh`](lib/ci-parity-test.sh), another guard, plants
each kind of divergence in a scratch copy to show the check fails on it.

Both runners also run the static guards (`run_guards` here, the `ci-parity`
job on GitHub). Locally they include `cargo fmt --check` (`fmt`, GitHub's
`fmt` job), so a formatting slip reds the run without skipping the lints
after it. One of them,
[check-nostr-machine.py](check-nostr-machine.py), holds the Nostr machine
(`crates/fips/src/nostr/machine/`) to its fence: no `std`, `tokio`, `tracing` or
`nostr_sdk` path and nothing in fips-mesh outside the module. Its
fixtures are in [nostr-machine/](nostr-machine/). The root `clippy.toml` bans
the `nostr` items that read the clock or the OS random source, and
[nostr-ban/](nostr-ban/) checks, after the clippy stages of both runners,
that every entry of that ban still draws an error.
Another, [check-readmes.py](check-readmes.py) (`readmes`), fails when a
directory committed at HEAD has no `README.md`, or has one that is empty or
not a regular file. Its exemptions are listed in the script with their
reasons; an exempt directory that holds a `README.md` fails, and so does an
exemption naming a directory that no longer exists.

### Other guards and checks at this level

These top-level scripts are guards that both runners run: local CI
records each under the name given, and GitHub CI runs each as a step of
its `ci-parity` job. Each script's header states exactly what it reads and
what it cannot see.

| Script | What it checks | Local result |
| --- | --- | --- |
| `check-action-pins.sh` | Every third-party action a workflow uses is pinned to a 40-character commit SHA with its tag in a trailing comment. | `action-pins` |
| `check-comment-refs.sh` | No committed comment or document names a private planning identifier or plan vocabulary, and no comment in any `crates/*/src/` cites a `*.md` path missing from the tree. | `comment-refs` |
| `check-internal-refs.sh` | No committed text names a private host, domain, filesystem path or CI system of the maintainers, or attributes a rule to a person by date. The generic patterns are in the script, and its attribution and named-builder phrases are also matched when wrapped across a comment line; `FIPS_INTERNAL_NAMES_FILE`, when set, names a file of further private names (one regex per line), which GitHub CI does not set. | `internal-refs` |
| `check-portable-atomics.py` | Non-test code in any `crates/*/src/` uses no std `AtomicU64` or `AtomicI64`, which 32-bit MIPS lacks (`portable_atomic` instead). | `portable-atomics` |
| `check-mount-tmpdir.py` | No bare `mktemp` result becomes a `docker run` bind-mount source; `shared_tmpdir` in `lib/image-build.sh` is the way to make one. | `mount-tmpdir` |
| `check-ci-labels.py` | Every container, network, volume and image a CI script creates carries the run label beside the generic CI label. | `ci-labels` |
| `check-log-strings.py` | Every daemon log string a test matches on still occurs in some `crates/*/src/`, apart from an allow-list with reasons. | `log-strings` |
| [`interop/check-log-levels.py`](interop/check-log-levels.py) | Every pattern the interop harness's Phase 8 zero checks count is logged, in non-test code under `crates/*/src/`, at a level the RUST_LOG `interop/generate-configs.sh` writes enables, apart from a named list of error Display texts. | `log-levels` |
| [`interop/`](interop/): `releases.py`, `binaries.sh`, `judge.py`, `checks.sh` | The mixed-version scenarios, which only the nightly runs: their two releases are the newest in `CHANGELOG.md`, and their judge and rekey check give the right verdict on recorded sound and defective runs. | `interop-checks` |
| `check-trailing-log.py` | A shell function whose exit status a caller tests ends in an explicit `return`, not a logging call. | `trailing-log` |
| `check-chaos-schedule.py` | A chaos scenario's seeded draws do not change with Python's string hash seed. | `sim-schedule` |
| `check-package-versions.sh` | The package workflows' version steps, run from their own text, give a release candidate a `~` version that dpkg and opkg sort below the release. | `package-versions` |
| `check-node-test-groups.py` | The one-at-a-time nextest groups in `.config/nextest.toml` hold every node test module that opens a real socket and every test that takes `lock_large_network_test()`. Its fixtures, which run first, and its exemptions are in [`node-test-groups/`](node-test-groups/). | `node-test-groups` |
| `check-node-context.sh` | The `Node` struct in `crates/fips/src/node/mod.rs` re-declares no field `NodeContext` holds. | `node-context-guard` |

Two more checks have fixture directories whose cases run as guards on
both runners. [`check-nextest-flaky.sh`](check-nextest-flaky.sh) reads
the `ci` nextest profile's JUnit report after GitHub's unit-test jobs and
annotates each test that passed only on a retry; it runs only on GitHub,
and its fixtures are in [`nextest-flaky/`](nextest-flaky/)
(`nextest-flaky`). [`check-glibc-floor.sh`](check-glibc-floor.sh) fails a
binary or `.deb` that needs a newer glibc than
`packaging/build-floor.env` declares; `packaging/debian/build-deb-container.sh`
runs it on every `.deb` it builds and `package-linux.yml` on the release
tarball's binaries, and its cases are in [`glibc-floor/`](glibc-floor/)
(`glibc-floor`).

The rest are run by the package builds, by other workflows, or by hand:

| Script | What it checks | Run by |
| --- | --- | --- |
| `build-core-baremetal.sh` | Builds `fips-core` for `thumbv7em-none-eabihf` and `riscv32imac-unknown-none-elf`, where any dependency that links std fails. | GitHub's `core-baremetal` job; local CI's build stage as `core-baremetal` |
| `check-members.sh` | Builds each workspace member on its own (`cargo check -p <member>`, the list read from `cargo metadata`), so a member that relies on another's features, such as an inherited shared dependency without `default-features = true`, fails. | GitHub's `clippy` job; local CI's build stage as `member-check` |
| `check-crate.sh` | `fips-core` and `fips-mesh` would publish to crates.io together: the publishable members are exactly those two, fips-mesh requires fips-core's exact version, metadata limits, `test-hooks` unreachable from a dependent, a dry-run publish of the workspace, the size limit and each crate's unit tests from its unpacked `.crate`. | `crate.yml` |
| `check-deb-depends.sh` | A `.deb`'s Depends match what `dpkg-shlibdeps` derives from its binaries, and its Recommends match `[package.metadata.deb]` in `crates/fips/Cargo.toml`. | `packaging/debian/build-deb-container.sh` |
| `check-deb-revision.sh` | Every binary in a `.deb` carries the commit and dirty flag of the tree it was packaged from. | `packaging/debian/build-in-container.sh` |
| `check-rpm-floor.sh` | An RPM records no glibc requirement above the floor. | `packaging/rpm/build-rpm-container.sh` |
| `check-pfsense-pkg.sh` | A built pfSense `.pkg` and the scripts in it. | `package-freebsd.yml` |
| `repro-tarball-gate.sh` | Builds the systemd install tarball for a ref twice in throwaway worktrees, under two umasks, and compares the two byte for byte. | by hand |

### Tiers (`--tier`, `--plan`)

`--tier 1|2|3` (or `FIPS_CI_TIER`) runs one fixed set of stages, the set the
self-hosted CI runner runs for each kind of commit:

- **Tier 1, every branch push:** the guards, the build stage with the
  bare-metal build and the cross-target check, the unit tests with the core
  run without its slow suites, the known-defect lane, the profiling rerun and
  its audit reach, the release compile, and the root tests. No mutation lane
  and no integration suites.
- **Tier 2, trunk tips and landing candidates:** tier 1, with the `.deb`
  built at the start of the build stage, the workspace build with the
  profiling feature (`build-profiling`), the core's slow suites, the
  mutation lane, the musl unit tests, fips-mesh's real-node walks
  (`root-explorers`) with the mutation lane's explorer lines
  (`mutations-explorers`), which next does not build (below), and every
  integration suite but the
  nightly-only chaos scenarios, with the chaos runner's veth host-command
  test run just before the chaos suites. This is the set GitHub's `ci.yml`
  runs too, but for the walks and their mutation lines, which run on the
  self-hosted CI runner only, and it runs that test among
  its guards.
- **Tier 3, the nightly run of each trunk tip:** tier 2 and the nightly
  extras: a
  batch of every CI chaos scenario, three runs each, the same batch of the
  nightly-only chaos scenarios (`dual-udp-flap`, `two-bound-udp-bulk`,
  `churn-mixed-10` and `congestion-stress`, which no tier 1 or tier 2 run
  and no GitHub job takes), the long scenarios no other run takes
  (`dead-grace-long`, `maelstrom`, `maelstrom-sparse`), and the
  mixed-version scenarios (`compat-*`, [`interop/`](interop/)). `--with-tor`
  adds the Tor suites. The parity check lists the nightly-only scenarios, the
  long and the mixed-version ones included, as exceptions with a reason each,
  since GitHub CI has no nightly run.

Tier 1, which every branch push runs, runs no explorer and no
`build-profiling`: its `--all-features` clippy type-checks the profiling code
and `unit-tests-profiling` compiles and links the library's, so what it
leaves out is the non-test build of the feature alone, `fipsctl`'s profiling
path included, which the next tier 2 run and GitHub's `clippy` job make.
Under a tier the
root tests run in a container, the environment switches
(`FIPS_CI_BAREMETAL`, `FIPS_CI_SLOW_TESTS`, `FIPS_CI_ROOT_TESTS`) are
ignored, and an option that changes what runs is refused with exit 2; only
`-j`, `--plan` and, at tier 3, `--with-tor` combine with it.

Tier 3 is too long for one builder slot, so it also comes in parts, each run
alone on a fresh checkout:

- `testing/ci-local.sh --tier 2`: tier 2, guards and build stage included.
- `testing/ci-local.sh --tier 3 --part chaos`: `build-integration`, the
  chaos batch and the long scenarios (with `--with-tor`, the Tor suites).
- `testing/ci-local.sh --tier 3 --part compat`: `build-integration` and the
  mixed-version scenarios, about 12 minutes, using less than one core.

Together the three record exactly what `--tier 3` records, and
[`lib/ci-plan-test.sh`](lib/ci-plan-test.sh) holds them to that: no result of
tier 3 is missing from all of them, none lists a result tier 3 does not, and
no two share a result but `build-integration`, which each part
builds for itself.

A tree whose link handshake no release speaks has no mixed-version scenario:
its `COMPAT_SUITES` in `ci-local.sh` is empty, its tier 3 lists none, and it
refuses `--part compat` with exit 2, like a part it does not know. The tests
of the plan, the options and the parity check cover both kinds of tree on
either, so a merge between them changes that one list.

The `root-explorers` part went when tier 2 took the
real-node walks (2026-11-24), and the `core-explorers` part when
fips-core's settlement explorers were retired: each is now an unknown part
(`--part core-explorers`, `--part root-explorers`) and exits 2, which the
builder's nightly probe of the parts reads as a part this tree does not
have. A part
runs no guards and no build stage, since the nightly's tier 2 part runs
those on the same tree; a part whose plan lists nothing of its own exits
1, and the chaos part fails before building when it has no scenario.
`-j` and `--plan` combine with either part, and `--with-tor` with the chaos
part. A builder can test a tree for a part with `testing/ci-local.sh --tier 3
--part <name> --plan`, which exits 0 on a tree that has it and 2 on one
that does not.

`--tier <n> --plan` prints the results a green run of that tier records, in
order, and exits without running anything. It reads the same switches and
suite arrays the run does, and a green tier run is held to it: if the
results recorded differ from the plan, less a stage skipped for want of
something on the host, the run fails with `plan-match` naming each
difference. [`lib/ci-plan-test.sh`](lib/ci-plan-test.sh), one of the guards,
plants results to show that check passes the plan and fails on a missing or
an extra result.

The musl stage (`musl-tests`, tiers 2 and 3) runs `cargo test --lib --target
x86_64-unknown-linux-musl`, as GitHub's musl job does. A host without that
Rust target or `musl-gcc` (the `musl-tools` package) skips it, prints why,
and lists it under the summary as skipped; it is not counted against the
plan.

### The build stage's concurrent steps

Where the run builds the `.deb` (tier 2 and above), the package build runs
in the background from the start of the build stage to its end, beside the
lints, through [`lib/steps.sh`](lib/steps.sh); its container builds into a
target volume of its own. The plan lists `deb-build` where it starts, before
the lints, and the run records it when it ends. Two pairs of lints also run
beside each other: the two workspace clippy passes (`clippy`, with
`--all-features`, and `clippy-default-features`), and the core's
`core-fence` and `core-fence-slow`. Two cargo runs in one target directory
wait on its lock, so one of each pair has a target directory of its own,
nested in the run's (`${CARGO_TARGET_DIR:-target}`), where the self-hosted CI
runner keeps it warm between runs: `clippy-all-features/` (a few GB) and
`core-fence-slow/` (about 200 MB). Each step's output goes to a file and is
printed whole, between `=== step <name> ===` markers, when the stage
collects it, in the order the steps started. `ci-local.sh` itself records
each result, so a red in either step reds the run as a sequential step
would, and the steps after a red pair do not run. However the stage ends,
it collects every step it started before the next stage begins. A TERM or
INT to the run's PID, or the self-hosted CI runner's TERM to its process group,
stops the steps with the rest of the run, and a step's watchdog stops it when
the run is killed outright (Preemption-safety and exit codes, below).
[`lib/ci-lanes-test.sh`](lib/ci-lanes-test.sh) runs the stage itself over a
stand-in cargo and a stand-in package build to show each of this.

### The integration stage's lanes

Without `--only` or `--rerun`, the integration stage (stage 3) runs its
suites in lanes that run beside each other, from
[`lib/lanes.sh`](lib/lanes.sh). Each lane is a function in `ci-local.sh`,
`lane_<name>`, that runs its suites in the order listed. Three start with
the stage, because none of their suites needs the test images or the build
context (the three that install the package reuse the `.deb` the build
stage made), and a failed image build does not stop them:

- `L1`: openwrt-scripts, tarball-install.
- `L2`: deb-install.
- `L3`: dns-resolver, rpm-install.

Beside them the `prep` lane makes the integration build and the test images
(`build-integration`). When it succeeds, three more lanes start on those
images; when it fails, they do not, and its own result is the red:

- `L4`: veth-host, then the chaos scenarios (still `-j`/`PARALLEL_JOBS` at
  a time), both skipped with `--skip-chaos`.
- `L5`: firewall, iface-binding, medium-change, native-api, mdns. On
  master it starts with agreement-break (skipped with `--skip-chaos`); next
  leaves agreement-break out of its default run (the chaos agreement break
  lane, below).
- `L6`: static-mesh, static-chain, gateway, then the NAT scenarios and
  stun-faults.

The static topologies, and the NAT scenarios with the STUN faults, each
share a compose project, generated node configs and claimed networks, so
each family stays in order in one lane. veth-host stays just before the
chaos scenarios it tests the runner of. On master agreement-break runs
beside them rather than after them: it builds its break image in a build
context of its own and reads nothing of theirs.

The Tor suites, opt-in, run after every lane has ended. `--only` and
`--rerun` run their one suite in sequence, as before.

While the lanes run, the run log shows one line per step and per result:
`[lane <lane>] begin <suite>` as a lane starts a suite, and
`[lane <lane>] <result> PASS` or `FAIL` as it records one. Everything a lane
prints goes to its own log, which is printed whole when the lane ends,
between `=== lane <lane> (<s> s, exit <rc>) ===` and
`=== end of lane <lane> ===`, and is printed by the teardown instead when the
run is cancelled first. A lane that dies, ends without finishing, or cannot
be started records `lane-<lane>` red, a result no plan lists, so the run
cannot pass with a lane's suites missing, and so does `lanes-setup`,
recorded when the stage cannot start its lanes at all. Under job control
each lane leads a process group of its own; `bash` may print a job status
line such as `Terminated` for one, which names the lane. Beside each lane
runs a watchdog that stops it if `ci-local.sh` is killed without running its
trap (below).

The load sampler's window lines carry `lane=<lane>` inside a lane, so a
failed suite's load annotation covers its own lane's window, and a sample
whose `docker ps` failed reads `runs ?`, unknown, never 0
([`lib/load-annotate.py`](lib/load-annotate.py)). The summary adds one line
for the stage: its start and end in UTC epoch seconds, the least and most
other CI runs over its samples with the number that could not tell, and its
peak CPU stall.

[`lib/ci-lanes-test.sh`](lib/ci-lanes-test.sh), one of the guards
(`ci-lanes`), drives `lib/lanes.sh` with planted lanes: a lane that reds,
dies or loses its results reds the run, a TERM (to the PID or the group) or
INT leaves nothing of any lane alive, a lane's watchdog stops it when its
parent is killed outright, before or during the teardown, and the backstop
below kills what left the lane's tree and group.
[`lib/ci-args-test.sh`](lib/ci-args-test.sh) reads how `ci-local.sh` calls
it.

### The release build and the `.deb`

No run makes a plain `cargo build --release` of its own. Where an integration
suite that uses the package will run (tier 2 and above, a default run with
no tier, or `--only` of `dns-resolver`, `deb-install` or `rpm-install`), the
build stage starts building the `.deb` right after `nft-syntax` and
`lock-file`, in the
pinned container (`packaging/debian/build-deb-container.sh`), and runs the
lints beside it (below). It records the build as `deb-build` at the end of
the stage and writes the package to `deploy/fips_<version>_<arch>.deb` in the
checkout, with `deploy/ci-deb.txt` holding its sha256 and path. Every later
stage that needs it takes that one package: dns-resolver, deb-install,
rpm-install, and the mutation lane, whose normal-build fence reads the
package's `fips`. A failed package build stops the run at the end of the
build stage, after the lints have reported. The container reads the tree's
`Cargo.lock`, which an unlocked cargo in a lint rewrites in place when it is
stale, so `deb-build` is also red when the lock changed while the package
built: the stale lock its `--locked` build would have refused. The integration build is the run's other release-profile build,
and the release compile (`release-test-compile`) runs under the
`integration` profile, which inherits `release` unchanged, so it shares that
build's dependencies; a tree that does not compile is caught by the lints
and unit tests rather than by a build stage of its own at tier 1. `--rerun`
has no build stage, so there the first package suite builds the package.

### A commit's kept artifacts (`FIPS_CI_ARTIFACT_DIR`)

With `FIPS_CI_ARTIFACT_DIR=<dir>`, which the self-hosted CI runner sets, a run of
a clean tree keeps what it built for the integration stage under its commit:
the two test images, tagged `fips-test:commit-<sha>` and
`fips-test-app:commit-<sha>` and labelled `com.corganlabs.fips-ci.commit`,
the integration binaries in `<dir>/<sha>/bin`, and the `.deb` in
`<dir>/<sha>/deb`. A later run of the same commit in a fresh worktree with
the same variable (a re-run, a red retry, `--rerun`, or the nightly's chaos
part after the commit's tier 2) reuses them and skips the integration build,
the image builds and the package build, logging `reused ...`. Each is
created only when absent, never replaced, and only from a clean build of
exactly that commit; a reuse checks the label, the image's `fips` against
the kept one and the package's version against the commit, and builds
instead on any mismatch. The suites still start the run's own per-run
images, built from the commit tags with the run's own label, so the teardown
of the run that kept them leaves a reusing run's images alone. Two runs of
one commit that both keep: the one whose binaries are kept is the only one
whose images are tagged. The teardown never removes a commit tag
(`ci-cleanup.sh`); pruning them and `<dir>` is the builder's. Unset, or on a
tree with uncommitted changes, nothing is kept or reused.

The mixed-version scenarios keep the releases they run in the same place, in
`<dir>/release-<version>-<sha12>`, about 40 MB each, with a manifest of the
binaries' sums that every reuse checks. These belong to no one commit's runs:
a prune should leave them until the release leaves
[`interop/releases.env`](interop/releases.env), since without them each run
builds both releases again, about 6 minutes.

### What a red mixed-version run leaves (`FIPS_INTEROP_EVIDENCE_DIR`)

The run's log has each failing pair's timeline. Its record and both daemons'
logs, about 1 MB for a redial, are copied to `ci-compat-evidence*` under
`FIPS_INTEROP_EVIDENCE_DIR`, and the path is printed. The default is `/tmp`,
which is no use to a service with a private `/tmp`: there the copy goes when
the service stops, so such a runner should name a directory of its own.

### Base images

Every base image a CI image builds from, and every third-party image a suite
runs (the Tor relay, strfry, busybox), is pinned by its multi-arch index
digest, so two runs of one tree build on the same bases and a result that
stands for another run of the same tree stands on what that run would have
used. The suite scripts that build from an inline Dockerfile take their
pins from [`base-images.env`](base-images.env), which also says how to move
one; the Dockerfiles carry the same pins literally. The guard
[`check-base-pins.sh`](check-base-pins.sh) (`base-pins`, every tier, and
GitHub's ci-parity job) fails on a base without a digest, after showing on
planted fixtures that it can; `check-base-pins.sh --current` prints each
pin beside the digest the registry serves now. It also covers the two
sidecar examples, `examples/sidecar-nostr-relay/` and
`examples/sidecar-nostr-mixnet-relay/`, including the default of an `ARG`
a `FROM` takes its image from: users build those as published.

The RPM install suite's prebuilt images, pinned in `base-images.env` and
`../packaging/build-floor.env` beside their bases, are checked further by
[`rpm-install/images/images.sh`](rpm-install/images/images.sh) `--check`,
which `check-base-pins.sh` runs after its own planted fixture for it: each
pin's tag carries the hash of the recipe and base it was built from, so a
recipe or a base pin that moved without a refresh is red until the refresh
workflow has built new images and their pins are applied
([`rpm-install/images/README.md`](rpm-install/images/README.md)).

### An apt proxy for image builds (`FIPS_CI_APT_PROXY`)

A host with an apt cache sets `FIPS_CI_APT_PROXY=http://<host>:<port>`, and
every image build a CI run makes passes it to `docker build` or `docker
compose build` as the `http_proxy` build argument, from
[`lib/build-proxy.sh`](lib/build-proxy.sh): the test image, the root tests'
image, the package builder, the install and resolver suites' images, the NAT
and medium-change lab images, and the mdns and native-api images. Docker
predefines that argument, so no Dockerfile declares it, and it is not
written into the image, so no running container has it; it is never
exported and never given to `docker run`, so cargo, rustup and the test
containers' own traffic do not go through the proxy. Only plain-http
fetches use it; HTTPS fetches go direct. That is apt's mirrors, but also
any plain-http dnf or apk mirror the Fedora, AlmaLinux and Alpine images
fetch from, so the proxy must pass those through rather than serve apt
alone. Unset or empty, it changes nothing. GitHub never sets it.

### What only GitHub runs

GitHub additionally runs the library tests on macOS and Windows, and on
**musl** in every run (built for the musl target and run natively); the musl
leg exists because interface presence is built on `getifaddrs`/`ifa_flags`,
which musl reimplements independently, and OpenWrt is a musl target. A local
run certifies musl only at tier 2 or 3, and never the other two. Both runners
also run fips-mesh's library tests once more with fips-mesh's optional
features (`--features profiling,test-overrides`) enabled. GitHub's
`core-baremetal` job also builds the `no_std` core for two bare-metal targets
on every push; a local run does that at every tier, or with `--baremetal` or
`FIPS_CI_BAREMETAL=1`. GitHub's Linux test job also runs fips-core's slow test
suites (the rekey interleaving explorer and the guard-switch meta-tests among
them, behind the core's `slow-tests` feature) on every push; a local run
does that at tiers 2 and 3, or with `--slow-tests` or `FIPS_CI_SLOW_TESTS=1`.
Every other platform's test run skips them.

The real-node walks, the tests fips-mesh's `explorers` feature
gates, run in no GitHub workflow and no tier 1 run. They run at tier 2 with
their mutation lines, on the self-hosted CI runner only,
and in a run with `--explorers` (or `--explorers=root`; any other value
exits 2). `--explorers` runs, after the unit tests, exactly the tests the
feature adds to fips-mesh's library, recorded as `root-explorers`.
The names come from the two builds' own test lists, and an empty
difference fails the stage rather than passing on no tests. fips-core's
settlement explorers, which took hours (on the self-hosted CI runner the core's
whole test run with them took 123 minutes with the host shared,
2026-11-15), were retired, and no test explores a settlement start
exhaustively; whether one returns is an open decision. Its rekey
explorers run with the slow suites. With the walks, the mutation lane
runs again as a stage of its own, `mutations-explorers`: built with
fips-mesh's `explorers` feature, it runs only its lines whose test is a
root explorer (`FIPS_MUTATION_EXPLORERS=only`), which the plain lane
skips. Measured on a Linux host on 2026-11-24, at a one-minute load of 10 to
16 on 12 cores, the walks' module took 47 to 49 s
of tests and the explorer mutation lines 282 s, 20 lines over 7 switches,
each test run healthy and then on its switch. The one self-hosted runner figure before
they moved, the nightly part that ran both, was 562 s on 2026-11-17,
builds included; the tier 2 stage times on that runner come from its next full
run.

Next builds no real-node explorer: its handshake is XX and the explorer is
written for master's IK, so the module is under `#[cfg(any())]`
(`crates/fips/src/node/tests/settle/explore/README.md`) and fips-mesh's `explorers`
feature adds no test. On next, with fips-core's settlement explorers
retired too, no tier runs an explorer stage, `--explorers` is refused in
every form (`ROOT_EXPLORER` in `ci-local.sh`), and no tier and no part
records `root-explorers` or `mutations-explorers`, so the parity check
lists neither as local-only. Next's mutation manifest has no
line whose test is a root explorer, so the plain lane skips nothing.

The Linux and musl legs also create an address-less dummy interface
(`fips-probe0`) and pass its name to the tests as
`FIPS_TEST_ADDRLESS_IFACE`. That is the one assumption the interface-binding
mechanism rests on that no ordinary test can reach: loopback has addresses, so
probing it asks whether `getifaddrs` works rather than whether it reports an
interface that has none — which is exactly what `fips-mesh0` and `fips-ap0`
are on OpenWrt. Local CI makes the same interface at every tier, in the root
tests' container (`root-tests/addrless-iface.sh`), and runs that test there
against the glibc binary and, at tiers 2 and 3, the musl one. Set the
variable by hand to run the assertion against an interface you have created;
leave it unset and the assertion does not run.

### Ignored tests and the known-defect lane

An ignored test runs nowhere unless something runs it on purpose.
[`ignored-tests.txt`](ignored-tests.txt) lists every one, with the reason
class it is ignored under: `environment` (needs root, a namespace, hardware
or a permission the unit-test lane lacks), `benchmark`, `long-running`,
`helper`, or `known-defect` (asserts the correct behaviour and fails today).
[`check-ignored-tests.py`](check-ignored-tests.py), one of the static guards,
reds on an `#[ignore]` without a reason, an ignored test with no entry, and an
entry that names no ignored test. It reads the sources, so it sees tests every
platform compiles, but it cannot resolve module paths.

[`known-defect-lane.sh`](known-defect-lane.sh) runs in the unit-test stage,
here and on GitHub. It runs each `known-defect` test and expects it to fail
at its own assertion of the defect: one that passes reds the lane, so the
change that fixes a defect also removes its ignore and its inventory line,
and the test gates from then on. It also lists the ignored tests of each
library test binary and reds on one the inventory does not name under its
full path. Tests the host does not compile, such as the macOS hardware tests
on Linux, are checked only by the static guard.

A failing run counts as the defect only when the test's own first panic
message line starts with `defect:`. A test marks the assertion that states
the behaviour under test that way, and its setup checks with
`precondition:`. A known-defect test that fails at a `precondition:` check,
or at anything unmarked (a bare `unwrap()`, a shared helper's plain
`expect`, an overflow), reds the lane: it has stopped showing its defect.
The classifier is [`lib/test-verdict.sh`](lib/test-verdict.sh), shared with
the mutation lane. Before any inventory entry, the lane checks itself: it
runs the classifier's fixture test,
[`lib/test-verdict-test.sh`](lib/test-verdict-test.sh), and five planted
`helper` tests in `node::tests::settle::lane`, and exits 1 with `lane
self-check:` if any is classified other than its name says.

A known-defect test that predates the marker and lives in a file the change
adding it could not edit (inline tests in a production source file) is
pinned instead: the lane's `PINNED` list names it with the `file:line` of its
own defect assertion, and an unmarked failure at that line counts as still
failing. An unmarked failure at any other line is still a problem, and the
self-check shows both outcomes on a planted test. Giving such a test's
message the `defect:` prefix removes its pin.

Each test runs under a timeout (`FIPS_KNOWN_DEFECT_TIMEOUT`, default 120 s).
A test the timeout kills is a problem, not a test that still fails: it never
reached an assertion, so a known-defect test that hangs in its setup is not
taken for one failing at its defect. No current entry is a hang; a defect
whose only symptom is a hang would need its own explicit allowance in the
lane, as `PINNED` allows an unmarked line. `FIPS_KNOWN_DEFECT_INVENTORY`
points the lane at another inventory file, for trying it against an edited
copy.

### What `next` leaves off (`check-carried.py`)

This line takes `master` by merge, and a merge can drop a test, a switch or
a known-defect entry without anything going red: the suite stays green
because the test is no longer there. [`check-carried.py`](check-carried.py),
a static guard that lives on `next` only, reads the test names, the
`faults!` switches of `crates/fips-core/src/faults.rs` and the `known-defect`
entries of `ignored-tests.txt` at the `master` commit last merged, and the same
in the work tree. It reds on any of them that is neither here nor listed in
[`left-off-next.txt`](left-off-next.txt), and on an entry that has gone
stale either way: the item is on `next` now, or gone from that `master`
commit. A name `master` holds in several files is counted: each copy `next`
lacks needs an entry naming its file, and a copy that moved to another file
on `next` still counts as carried. Each entry carries a class: `no-site`
(the code is not on `next`), `next-rule` (the code is, under `next`'s rule),
`replaced` with the test that stands for it here, or `open`, which passes,
is printed on every run, and is settled by the next merge. The check cannot
say that a reason is true; a merge's review does.

The merged commit is the second parent of the newest merge on `HEAD`'s
first-parent line, never a branch name: the self-hosted CI runner's checkout and
a development checkout with unpushed trunks both have a `master` behind the
merge. The check prints that commit and the merge's subject. Only test
files a build reaches are read: it starts at the targets of each package's
`Cargo.toml` and follows `mod` declarations as rustc resolves them,
`#[path]` included. A file a merge drops from the module tree by losing its
`mod` line, left in place, reads as absent, and the check also names any
tracked file that holds a test and that no declaration reaches. A module
under `#[cfg(any())]`, such as the real-node explorer here, reads as absent,
since nothing builds it. Copies are counted rather than matched by path, so a
copy dropped in one file while another of its name is added elsewhere is not
seen; a test written by a macro is not seen either; and only tracked files
are read, so a stray untracked copy cannot pass for a carried test. A crash
exits 2, never a verdict. It runs in `ci-local.sh`'s static guards and not
in GitHub CI, whose shallow checkout holds no merge and whose pull-request
checkout is a merge with the pull request's head, not `master`. Before
reading the tree it runs a self-test over planted repositories, so a green
run has also shown it can fail; `--self-test` runs that alone.

### The mutation lane (`mutations/run.sh`)

[`mutations/`](mutations/) holds breaks that each put back the shape a
real defect took, or make the smallest change that fixes a known defect,
and [`mutations/run.sh`](mutations/run.sh), which runs the tests
[`mutations/manifest.txt`](mutations/manifest.txt) names for each break one
per process and classifies each run with
[`lib/test-verdict.sh`](lib/test-verdict.sh). A break is a switch, a
variant of `Fault` in `crates/fips-core/src/faults.rs` behind `node_fault!(Name)` and
turned on by `FIPS_NODE_FAULTS`, and every line runs against one build. A
new break is a switch, never a patch. A `red` line holds only at the
test's assertion of the behaviour the break breaks (its `defect:`
assertion, or an anchor for a test that predates the marker); a
`pass` line holds when the test passes. Every named test must also pass
with no switch. Before any line, a preflight checks that every switch has a
manifest line and a site, a fence requires the switches to be absent
from a normal build of `fips` (here, the `fips` in the run's `.deb`), and a
self-check on two planted switches
shows the script tells a red test from a green one. It runs in the
unit-test stage, here (recorded as `mutations`) and in GitHub CI's Linux
job, after the known-defect lane. On a host whose build has no BLE
transport the lines behind `ble_available` are skipped and counted. It
prints each break's test time summed and the total.

`FIPS_MUTATION_JOBS` runs several of its tests at once (default 1); local
CI runs the plain lane at 4 (`MUTATION_JOBS`) and the explorer lane and
GitHub at 1. The pool ([`mutations/pool.sh`](mutations/pool.sh)) never runs
two tests side by side that a nextest test group of `max-threads = 1` keeps
apart, which it learns from `check-node-test-groups.py --serial-groups`
reading `.config/nextest.toml`; never runs a test beside itself; prints
results in queue order; and counts a test whose job left no result as a
miss. Its cases, [`mutations/pool-test.sh`](mutations/pool-test.sh), are a
guard on both runners (`mutation-pool`).
[`mutations/README.md`](mutations/README.md) has the rules.

### The chaos agreement break lane (`chaos/agreement-break.sh`)

[`chaos/agreement-break.sh`](chaos/agreement-break.sh) shows that the chaos
`edge_agreement` assertion reds when a node switch puts a real defect's shape
back, and stays green without it. It builds the break image (the
`chaos-break` profile with fips-mesh's `test-hooks` feature, below),
runs one scenario on it twice at once, with `FIPS_NODE_FAULTS` set to
`BREAK_SWITCH` (default `MoveKeepsInboundLink`) and with nothing, and judges
the pair: the switch run must red at direction and crossing on its crossed
edges and nowhere else, the other must pass, and every node of each must log
`Test hooks compiled in` with the switch list it was given. Exit 0 when both
hold, 1 for a miss (a guard that guards nothing, or a red for another
reason), 2 when nothing could be established, which includes `BREAK_SWITCH`
set empty with a green no-switch run. The judge is
`agreement-break.sh --judge <dir>`, and
[`lib/agreement-break-test.sh`](lib/agreement-break-test.sh) tests it on
planted result directories. Local CI on master runs the lane as the
`agreement-break` suite, in integration lane `L5` beside the chaos scenarios
and skipped with them (`--skip-chaos`), at tier 2 and above, with its default
switch and scenario; on next the lane is left out of the default run and of
every integration lane until it has a switch that breaks next's crossing in
the shape its judge expects, the direction and crossing clauses red together
(`ci-local.sh`'s `AGREEMENT_BREAK_SUITES` says why).
`ci-local.sh --only agreement-break` or `--rerun agreement-break` runs it
alone. GitHub CI does
not run it (`check-ci-parity.sh` lists it as local-only, with the reason): it
builds a second image per run, and GitHub runs the assertion itself in
tcp-mesh. [`chaos/README.md`](chaos/README.md) has the rows it checks.

### The live audit's reach (`check-audit-reach.py`)

In a debug test build every node entry that can change a per-peer map audits
the maps on its way out (`crates/fips/src/node/settle/audit.rs`), except on a node a test
wrote past the map writers, which it skips for the rest of the test. A test
helper that marks a node it need not would turn the audit off in every test
that uses it, with the suite still green. So the unit-test stage that runs
fips-mesh's lib suite as threads in one process (`unit-tests-profiling` here,
the optional-features step in GitHub CI) sets `FIPS_AUDIT_REACH` to a file,
into which each audit writes one row per test thread, node and outcome, and
[`check-audit-reach.py`](check-audit-reach.py) then counts the (test, node)
pairs (recorded here as `audit-reach`). It exits 1 when fewer than 97.0% of
the pairs that reach an audit are audited, or fewer than 2300 are, and 2 on
an empty or unreadable file. The floors are constants at the top of the
script; lowering one is an edit a review sees. Under nextest a test's
thread does not name it, so the check does not read nextest runs.

### The open-file limit and `fd-peak.py`

Every command in the unit-test stage runs under the open-file soft limit
[`unit-fd-limit.sh`](unit-fd-limit.sh) prints (`UNIT_FD_LIMIT` in
`ci-local.sh`; each unprivileged test step of GitHub CI's Linux job reads the
same script): 512 on a runner of up to 48 test threads (`RUST_TEST_THREADS`,
or else the CPU count), and 8 more for each thread past 48. With one bound on
every runner, a leak, or a test that needs far more descriptors than the
rest, reds everywhere rather than only on the host whose limit is lowest.
512 sits under the 1024 a Linux service or login gets by default.

fips-mesh's lib suite is the heaviest, run as threads in one process with as
many tests at once as there are test threads. Its settlement explorer tests
(`crates/fips/src/node/tests/settle/explore`) each run many walks of real nodes side by
side, each walk with a runtime of its own, so before the walks were bounded
the peak grew with the host: more test threads let more of those tests run
together. A 20-CPU builder reached 511 and failed five tests with "Too many
open files". The walks are now held to 16 at once per process (`WALKS_AT_ONCE`),
so the explorer holds at most 16 walks' worth on any host (93 descriptors at
most in one test alone, and about 180 if all 16 were TCP walks), and the
rest of the peak is a few descriptors per test thread from the other tests.
Measured 2026-11-15 on a 12-CPU Linux host under side load,
`cargo test -p fips-mesh --lib --features profiling,test-overrides` at each
`RUST_TEST_THREADS`, read from the `fd-peak:` report:

| Test threads | Before the bound | After |
| --- | --- | --- |
| 12 | 401 | 160 |
| 24 | 511, 9 tests failed | 252 |
| 24, explorer tests skipped | 201 | 206 |
| 48 | not run | 341 |

So 512 leaves twice the 24-thread peak and half again the 48-thread one.
Past 48 threads the remaining growth, at most about 8 descriptors per added
thread in these runs, is what the limit's growth covers.

[`fd-peak.py`](fd-peak.py) wraps the stage's whole-workspace test run and
its optional-features run. It runs the command unchanged and passes its exit
status on, and while it runs it counts the open descriptors of each test
binary the command starts. At the end it prints, on `fd-peak:` lines, each
binary's highest count, when it was reached, and what the descriptors were
then: by kind, sockets by protocol, and the most frequent file paths. A run
that hits the limit then says what filled it, and a green run says how close
it came. It is a measurement, not a check: it samples every 2 ms, so a
shorter burst can be missed, though the limit itself still catches one.

### Root-only tests (`root-tests.sh`)

The unit tests that need root, most of them with network namespaces, are
`#[ignore]`d, so the ordinary unit-test runs skip them; they are `environment`
entries in `ignored-tests.txt`. [`root-tests.sh`](root-tests.sh) is the one
place that lists the `--ignored` filters that run them and how many tests each
filter must pass:

```text
testing/root-tests.sh <bin>
```

`<bin>` is the built `fips-mesh` library test executable (cargo's `fips` lib
target). The script builds nothing and needs no cargo or git, and it never
calls `sudo`: it must already run as root. GitHub's Linux job builds the binary
as the runner user and runs the script under `sudo`. `ci-local.sh --tier`
runs it as uid 0 in a container of the image in
[`root-tests/`](root-tests/), with the permissions below and no network,
recorded as `root-tests`; the run needs docker and no `sudo`, because the
self-hosted CI runner runs every pushed branch and will not give pushed code
passwordless `sudo`. `ci-local.sh --root-tests` (or `FIPS_CI_ROOT_TESTS=1`)
without a tier runs it under `sudo -n` instead, for a run by hand; it is off
by default.

Two more steps of GitHub's root and fixture jobs run in the same container
under a tier: [`root-tests/privileged.sh`](root-tests/privileged.sh), the
Ethernet and socket-buffer tests with `FIPS_TEST_PRIVILEGED=1`
(`privileged-bind`), and [`root-tests/addrless-iface.sh`](root-tests/addrless-iface.sh),
the address-less dummy interface and the test that reads it, against the
glibc binary (`addrless-iface`) and, at tiers 2 and 3, the musl one
(`addrless-iface-musl`). `--root-tests` without a tier runs
`privileged.sh` under `sudo -n` too.

Each filter group passes only when the binary exits 0 and libtest reports
exactly the group's count passed, since a filter that matches nothing still
reports `ok`. Every group runs, and the last line is the verdict: `PASS`
(exit 0), `FAIL` with the number of failed groups (exit 1: a test failed, or a
count did not match), or `ERROR` with the reason (exit 2: it could not run).

In a container the script needs uid 0, the `NET_ADMIN` and `SYS_ADMIN`
capabilities, `/dev/net/tun`, an AppArmor profile that allows the namespace
mount (Docker's default refuses it; `--security-opt apparmor=unconfined`), and
a writable `/proc/sys` (`--security-opt systempaths=unconfined`). Before any
test runs it creates a probe namespace, writes a sysctl inside it and deletes
it, and checks `/dev/net/tun`, so a missing permission is an `ERROR` naming it
rather than a run of failing tests.

### Cross-target compile check

`--cross-check` adds a stage to the build that compiles the crate and all its
test, example and bench targets for macOS, Windows and FreeBSD
(`x86_64-apple-darwin`, `x86_64-pc-windows-gnu`, `x86_64-unknown-freebsd`),
recording one result per target as `cross-check-<target>`. Everything else in
the run compiles for the Linux host only, so without it a Unix-only item used
without a `cfg` gate passes local CI and first fails on GitHub's macOS, Windows
or FreeBSD jobs. [`cross-check/check.sh`](cross-check/check.sh) runs
`cargo check --workspace --all-targets --target <target>` for each, with
`zig cc` as the C compiler for the crates that build C, and can be run on its
own, for all targets or for the ones named.

The stage is off by default, because it needs `zig` (0.16.0; found on `PATH`,
or named by `ZIG`). It also needs the three Rust targets for the pinned
toolchain; a missing one is installed with `rustup target add`, which needs the
rustup download server the first time. The targets are not listed in
`rust-toolchain.toml`, which would make every cargo call in the repository fetch
them, the package builds included. When the stage is asked for, a missing
`zig`, or a target that cannot be installed, fails the run with a message
naming it. All three targets build in `target/cross-check/`, reused between
runs.

The check is deliberately local-only: GitHub CI builds and tests on real
macOS, Windows and FreeBSD runners instead.

### Shell-script lint (`check-shellcheck.sh`)

[`check-shellcheck.sh`](check-shellcheck.sh) lints the shell scripts the
OpenWrt packages ship, the CI scripts it lists and the WireGuard example's
container entrypoint, recorded as `shellcheck`.
`ci-local.sh`, `ci.yml` and the OpenWrt package workflow all run it with the
shellcheck version that [`install-shellcheck.sh`](install-shellcheck.sh) pins,
not the host's or the runner image's, because versions report the same finding
under different codes. `install-shellcheck.sh <dir>` downloads the release
tarball, checks it against a pinned SHA-256 and leaves the binary at
`<dir>/shellcheck`; `check-shellcheck.sh` runs the binary named by
`SHELLCHECK`, or the `shellcheck` on `PATH` when it is unset. `ci-local.sh`
keeps the tarball in `${XDG_CACHE_HOME:-~/.cache}/fips-ci/shellcheck/`, so a
host needs the network only for its first run. If the pinned binary cannot be
installed the stage fails rather than falling back to the host's shellcheck.
The FreeBSD package workflow lints `pfsense-install-smoke.sh` with the same
pinned binary.

### Release signing key guard (`check-release-key.sh`)

[`check-release-key.sh`](check-release-key.sh) checks the published release
signing key, recorded as `release-key`. No tracked file may contain an
armored private key block. `packaging/signing/fips-release-key.asc` and
`packaging/signing/fips-release-key.fingerprint` must exist together or not
at all. When they exist, the key must be one EdDSA primary that can only
certify, with the fingerprint the file names and at least one signing
subkey with an expiry, and the lines in `README.md` and
`docs/how-to/verify-downloads.md` marked `<!-- release-key-fingerprint -->`
must show that fingerprint. When neither exists, it reports the key as not
yet published and passes. Its fixture tests, and the tests of the signing
scripts themselves, are in `packaging/signing/test-release-signing.sh`,
recorded as `release-signing`. Both need gpg 2.2 or later.

### nftables syntax check (`check-nft-syntax.sh`)

[`check-nft-syntax.sh`](check-nft-syntax.sh) runs `nft -c -f` on
`packaging/common/fips.nft`, recorded as `nft-syntax`. `nft -c` needs root, so
the script runs it in a private user and network namespace (`unshare -rn`)
where the host allows unprivileged user namespaces, and otherwise through
`sudo -n`, which fails at once rather than prompting for a password. Each way
is tried first on a small known-good ruleset, so exit 1 means nft refused the
ruleset or a file it includes (fips.nft includes the host's
`/etc/fips/fips.d/*.nft`, so a broken drop-in there fails it too), and exit 2
means the check could not run: `nft` is not installed, or the host has neither
unprivileged user namespaces nor passwordless sudo. `nft` is looked up on
`PATH` and then in `/usr/sbin` and `/sbin`, which a non-root login `PATH` on
Debian leaves out. Ubuntu 24.04 blocks unprivileged user namespaces
(`kernel.apparmor_restrict_unprivileged_userns = 1`), so there it needs
passwordless sudo.

### Per-run isolation and the `FIPS_CI_RUN_ID` override

Every invocation derives a **run id** and scopes all of its Docker
resources to it, so two simultaneous runs on the same host (for example,
one per git worktree, or an operator testing by hand while CI is in
flight) never collide:

- **Compose projects** are named `fipsci_<run-id>_<suite>`, so the
  networks and volumes compose creates are prefixed per run. Docker
  container names are global and a compose project does not scope them,
  so the suite compose files append `FIPS_CI_NAME_SUFFIX` (`-<run-id>`)
  to every explicit `container_name`, and the suite scripts append it
  wherever they address a container by name.
- **Build images** are tagged `fips-test:<run-id>` and
  `fips-test-app:<run-id>`, exported as `FIPS_TEST_IMAGE` /
  `FIPS_TEST_APP_IMAGE`, and **every** compose file and suite script reads
  those. The run does not write `fips-test:latest` at all: a bridge back to
  that shared mutable name would let a consumer that had been missed keep
  working while resolving whichever concurrent run wrote the tag last.
  `:latest` stays the hand-build name, produced by
  `testing/scripts/build.sh`, and remains the default every consumer falls
  back to when the variables are unset.
- **The build context** is a per-run copy at `testing/docker-<run-id>/`,
  exported as `FIPS_BUILD_CONTEXT`. It is absolute because compose resolves
  a relative build context against the compose file's own directory rather
  than the working directory. `testing/docker/` is the hand-run context and
  a CI run does not write to it. Without this, two runs race on the contents
  of one directory and either can build a correctly-per-run-tagged image
  from the other's binaries.
- **The image's binaries** come from the integration build, which
  `testing/scripts/build.sh`, local CI and GitHub CI's build job all run:
  `cargo build --profile integration`, with `--features test-overrides`
  and `--bins --examples`. The `test-overrides` feature honours test-only
  configuration keys such as the maelstrom scenarios'
  `node.cache.test_coord_ttl_secs`, and the `integration` profile builds in
  `target/integration`, so no package script, which reads `target/release`,
  can pick one up. `build.sh` no longer refreshes `target/release`.
  Because `--examples` brings in dev-dependency features, the binaries
  carry `fips-core`'s `test-hooks`, so `FIPS_NODE_FAULTS` appears in them
  and the core's own switches can be set; fips-mesh's `node_fault!`
  sites stay the literal `false`. Only a build with fips-mesh's own
  `test-hooks` feature (`--features test-overrides,test-hooks`, for the
  chaos break image) turns those on, and every node it starts logs
  `Test hooks compiled in faults=<names>`, the value of `FIPS_NODE_FAULTS`,
  empty when none is set. No integration or package build takes that
  feature. The break image's `fips` is built under the `chaos-break`
  profile, which inherits `integration` and writes `target/chaos-break`, so
  it never replaces the integration build's `target/integration/fips`;
  [`chaos/agreement-break.sh`](chaos/agreement-break.sh) builds it, copies
  the run's build context with that one binary replaced, and tags the image
  `$FIPS_TEST_IMAGE-break`, the run's own, removing it when it ends.
- Each chaos child's simulation claims a free `/24` in `10.30.0.0/16`
  itself ([`chaos/sim/netclaim.py`](chaos/sim/netclaim.py)): it tries to
  create its network on a candidate range and moves to the next on
  Docker's pool-overlap error, so Docker decides which run owns a range
  and two children, of one run or of concurrent runs, cannot overlap.
  `ci-local.sh` passes no `--subnet`. `10.30.x` sits outside Docker's
  default address pool and the fixed-subnet suites' `172.x` ranges.

By default the run id is `<short-git-sha>-<random>` — the SHA portion
records *what code* a container is testing, the random suffix keeps
simultaneous runs of the same SHA disjoint. Override it for a
reproducible, attach-by-name debug session:

```sh
FIPS_CI_RUN_ID=mydebug ./ci-local.sh --only static-mesh
# compose project fipsci_mydebug_static; containers fips-node-a-mydebug, etc.
```

`--rerun <suite>` is the fast path for the same debugging: the integration
build and that one suite, with no guards, lints or unit tests. It prints
a banner saying it is not a full local CI verdict.

### Preemption-safety and exit codes

`ci-local.sh` is safe to cancel mid-run. A signal trap first stops every
process the run started: the integration lanes and their suites, chaos
children, the mutation lane and each test it runs, the GNU `timeout`
processes that leave the run's process group, and anything a suite's own
TERM handler forks while it cleans up (`tree_kill` in
[`lib/proc-tree.sh`](lib/proc-tree.sh): TERM, up to 10 s, then KILL). It
then tears down *every* compose project the run started (not just the
current suite), bounded by a `timeout` so a stuck `compose down` cannot
wedge the trap. While the lanes run, `ci-local.sh` waits on them rather
than running a command in the foreground, and the mutation lane runs in the
background (`run_bg`) with the script waiting on it, so in both the trap
runs as soon as the signal arrives. The same holds while the build stage
waits on its concurrent steps. Other stages, such as the unit tests and the
builds, still run in the foreground, and a TERM to the script's PID waits for
the current one to end.

The trap cannot run when `ci-local.sh` itself is killed outright: SIGKILL,
an OOM kill, or a builder's stop that sends TERM and then KILL to the run's
process group with little or no grace between them, which can also cut the
teardown off once it has started. Each lane leads a process group of its
own, so a kill of the run's process group does not reach the lanes. Each
lane therefore has a watchdog ([`lib/lanes.sh`](lib/lanes.sh)) in a process
group of its own, which notices within half a second that `ci-local.sh` is
gone and stops the lane, its suites and their GNU `timeout` subtrees as the
teardown would. The teardown leaves the watchdogs alone, so one still acts
when the KILL lands while the teardown runs. The mutation lane's pool does
the same for each test it runs ([`mutations/pool.sh`](mutations/pool.sh)):
each job leads a process group of its own with a watchdog beside it, from
the same `tree_watchdog` in [`lib/proc-tree.sh`](lib/proc-tree.sh), which
ignores TERM because the teardown cannot tell it from the jobs. Before, a
job died of the KILL and left its GNU `timeout` running the test to the
end. The build stage's concurrent steps ([`lib/steps.sh`](lib/steps.sh)) do
the same: each leads a process group of its own with a watchdog beside it.
In the run's group a step would die of the builder's TERM at once and leave
the GNU `timeout` inside it running below nothing the teardown walks; in a
group of its own it is out of that TERM's reach, and the teardown stops it
with its `timeout`s.

What no watchdog reaches is a process that left the run's process group
outside the lanes and the build stage's steps (the GNU `timeout` around the
`.deb` build that a `--rerun` of a package suite makes for itself; any
other run that uses the package builds it in a step) or one that left both
a lane's tree and its group: a daemon a suite starts, or a GNU
`timeout` inside a lane, with whatever its suite's TERM handler forks, when
the KILL lands after the teardown's TERM has already ended the lane's shell.
For those the backstop is
`ci-cleanup.sh --run-id <id> --processes`, which kills every process whose
environment carries `FIPS_CI_RUN_ID=<id>`, other than its caller and the
caller's ancestors; `ci-local.sh` starts again once with the variable in its
environment if it was not there, so a forked lane carries it too. It refuses
while the run's live marker in `${FIPS_CI_LIVE_DIR:-/run/fips-ci}` names a
live process, and does no docker work. A builder can run it after killing a
run. It belongs before that run's docker reap, the order `ci-local.sh`'s
own teardown keeps, so nothing still running recreates what the reap removed. It kills by
environment alone, so whatever calls it must not let a process it wants kept,
such as the one writing the run's log, carry the run's id.

Exit codes distinguish a cancelled run from a failing one:

| Code | Meaning |
| ---- | ------- |
| `0`  | all stages passed |
| `1`  | one or more stages failed |
| `130` | interrupted by SIGINT — cancelled, not a failure |
| `143` | terminated by SIGTERM — cancelled, not a failure |

A preempting CI worker (the push-triggered, CI-gated build pipeline that
kills an in-flight run when a newer same-branch tip arrives) maps
`130`/`143` → *cancelled* (discard, do not record a failing commit), `0`
→ green, any other non-zero → red.

### Cleaning up leftover resources

Every CI-created container, network, and volume carries the label
`com.corganlabs.fips-ci=1`. If a run is hard-killed (SIGKILL, OOM, crash)
and leaves resources behind, reap them with:

```sh
./ci-local.sh --reap        # or: ./ci-cleanup.sh
```

[`ci-cleanup.sh`](ci-cleanup.sh) force-removes everything bearing the CI
label or a `fipsci_` compose-project prefix; it is safe to run when there
is nothing to reap and safe to run repeatedly. Pass `--run-id <id>` to
scope the sweep to a single run: it narrows both the label sweep and the
compose-project sweep. `--project-prefix` is refused unless `--run-id` is
also given.

It also removes the chaos simulation's leftover host-namespace veth
interfaces (`vh…a`/`vh…b`), the one resource it touches that is neither a
docker object nor labelled — a host interface can carry neither a label
nor a compose project, so it is matched by name shape alone. That makes
the reach here asymmetric with everything above, and worth stating
plainly:

- A bare `chaos.sh` run's **containers** survive a broad reap. Its
  compose project is not `fipsci_`, and the simulation labels only the
  network, not the services.
- A bare `chaos.sh` run's **veth interfaces do not.** An unscoped reap
  deletes them while they are in use, severing the Ethernet links of a
  live simulation and leaving its containers running.

So do not run a broad `--reap` while a bare simulation is up. Scope the
interface sweep with `--veth-suffixes` (which is what `ci-local.sh`'s own
teardown passes) or wait for the simulation to finish. `--project-prefix`
does not help here: it scopes only the compose-project sweep.
