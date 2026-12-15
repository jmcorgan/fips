# FIPS Testing

Integration and simulation test harnesses for FIPS, using Docker
containers running the full protocol stack.

## Test Harnesses

### [static/](static/) -- Static Docker Network

Fixed topologies with manual scripts for building, config generation,
connectivity tests (ping, iperf), and network impairment (netem).
Useful for deterministic debugging and validating specific topology
configurations.

| Topology    | Nodes | Transport | Description                      |
| ----------- | ----- | --------- | -------------------------------- |
| mesh        | 5     | UDP       | Sparse mesh, 6 links, multi-hop  |
| chain       | 5     | UDP       | Linear chain, max 4-hop paths    |
| rekey       | 5     | UDP       | Rekey integration test topology  |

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

### [chaos/](chaos/) -- Stochastic Simulation

Automated network testing with configurable node counts, topology
algorithms (random geometric, Erdos-Renyi, chain, explicit), and fault
injection (netem mutation, link flaps, traffic generation, node
churn). 10 scenarios covering general stress and node churn, discovery
over sparse topologies, spanning-tree and bloom-propagation regression,
transport-specific validation (UDP, TCP, Ethernet), and ECN/congestion
testing. Scenarios are
defined in YAML and executed via a Python harness that manages the full
lifecycle: topology generation, Docker orchestration, fault scheduling,
log collection, and analysis.

### [interop/](interop/) -- Mixed-Version Interop Harness

On-demand harness that runs an N-node full mesh from a node-spec where
each node can run a different build of the FIPS daemon, then attributes
every FMP/FSP/rekey/connectivity failure to a specific version pair
(same-version vs MIXED). Used to catch interop regressions between
builds, not as a per-commit CI gate; not part of `ci-local.sh`, apart from
its static guard `interop/check-log-levels.py`, which local CI runs as
`log-levels` and GitHub CI's `ci-parity` job runs too.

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
isolation.

### [firewall/](firewall/) -- nftables Baseline

End-to-end exercise of the production `fips0` nftables baseline at
`packaging/common/fips.nft`, covering the default-deny, conntrack and
drop-in semantics.

### [acl-allowlist/](acl-allowlist/) -- Peer ACL Enforcement

Six nodes with per-node allowlist files mounted at the runtime ACL
paths, exercising insiders, outsiders and allowed remotes at once to
check which peer pairs are admitted and which are rejected. Run by hand
only; retired from both CI runners as redundant with the unit and
in-process ACL tests (see `ci-local.sh`).

### [openwrt/](openwrt/) -- OpenWrt Maintainer Scripts

Runs the OpenWrt package scripts and the `fips-gateway` init script
under busybox `ash` against stubbed init scripts and `uci`, and checks
what the real `build-apk.sh` and `build-ipk.sh` package. No router,
opkg or apk-tools is involved. Part of both CI runners as
`openwrt-scripts`.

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

## Shared helpers (`lib/`)

The suites source shell helpers from [`lib/`](lib/). Among them,
[`lib/docker-run.sh`](lib/docker-run.sh) provides `run_container`, a detached
container start that passes the run labels itself, retries a start the Docker
daemon refuses (three attempts, 2 s apart), and reports a start that never
succeeds as an `INFRASTRUCTURE:` line naming Docker's error, so a daemon
refusal under side load is not read as FIPS failing to start. Its hermetic
test, [`lib/docker-run-test.sh`](lib/docker-run-test.sh), runs in local CI's
guards and in GitHub CI's ci-parity job. [`lib/tool-hint.sh`](lib/tool-hint.sh)
provides `tool_hint`, which a local CI guard missing a tool (`dpkg`, `readelf`,
`nft`, the python3 `yaml` module and others) calls to name the package that
provides it on Debian and Ubuntu, Fedora and Arch; the guard still exits 2.

## Running CI locally (`ci-local.sh`)

[`ci-local.sh`](ci-local.sh) runs the full local CI pipeline — build,
clippy, unit tests, and the integration suites (including the chaos
scenarios) — mirroring the GitHub `ci.yml` integration matrices. Run
`./ci-local.sh --help` for the full option list and `--list` for the
available suites. Every run starts with a parity check that verifies the
local suite set covers the same work as the GitHub matrix, per scenario for
chaos and per distro for deb-install, across every job that carries a
matrix; a divergence fails the run. GitHub
runs the same check as its own `ci-parity` job. `--check-parity` runs it
alone (see [check-ci-parity.sh](check-ci-parity.sh)).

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

### Root-only tests (`root-tests.sh`)

The unit tests that need root and network namespaces are `#[ignore]`d, so the
ordinary unit-test runs skip them. [`root-tests.sh`](root-tests.sh) is the one
place that lists the `--ignored` filters that run them and how many tests each
filter must pass:

```text
testing/root-tests.sh <bin>
```

`<bin>` is the built `fips-mesh` library test executable (cargo's `fips` lib
target). The script builds nothing and needs no cargo or git, and it never
calls `sudo`: it must already run as root. GitHub's Linux job builds the binary
as the runner user and runs the script under `sudo`; `ci-local.sh
--root-tests` (or `FIPS_CI_ROOT_TESTS=1`) does the same under `sudo -n`,
recorded as `root-tests`, and is off by default because the internal builder
runs `ci-local.sh` without `sudo` and is to run the script itself in a
container.

Each filter group passes only when the binary exits 0 and libtest reports
exactly the group's count passed, since a filter that matches nothing still
reports `ok`. Every group runs, and the last line is the verdict: `PASS`
(exit 0), `FAIL` with the number of failed groups (exit 1: a test failed, or a
count did not match), or `ERROR` with the reason (exit 2: it could not run).

In a container the script needs uid 0, the `NET_ADMIN` and `SYS_ADMIN`
capabilities, `/dev/net/tun`, an AppArmor profile that allows the namespace
mount (Docker's default refuses it; `--security-opt apparmor=unconfined`), and
a writable `/proc/sys` (`--security-opt systempaths=unconfined`). Before any
test runs it creates and deletes a probe namespace and checks `/dev/net/tun`,
so a missing permission is an `ERROR` naming it rather than a run of failing
tests.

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

### Test-image scoping guard (`check-image-scoping.sh`)

[`check-image-scoping.sh`](check-image-scoping.sh) reads every tracked file
under `testing/` except Markdown (the suites, compose files and helper
scripts) and fails when one names the shared `fips-test:latest` image (tagged
or left untagged), uses the shared `testing/docker/` directory as a build
context, or gives an image that bakes in a run's artifact a tag not scoped to
the run. It does not read the GitHub workflows. Local CI records it as
`image-scoping`. A local CI run builds and hands out run-scoped
images and build contexts (see "Per-run isolation" below); this guard stops a
consumer of the shared names being reintroduced, which would go unnoticed on
any host where a hand build has left them in place. Individually justified
references are listed in the script.

### Action pinning guard (`check-action-pins.sh`)

[`check-action-pins.sh`](check-action-pins.sh) requires every third-party
action in the tracked workflow and action files to be referenced by a
40-character commit SHA with its tag in a trailing comment, recorded as
`action-pins`. A tag can be moved to other code; a SHA cannot. Local actions
and `docker://` references are allowed. Its header lists what it does not
cover, such as what a pinned action itself fetches and anything a workflow
downloads at run time.

### Comment reference guard (`check-comment-refs.sh`)

[`check-comment-refs.sh`](check-comment-refs.sh) requires every reference a
source comment or committed document makes to resolve for a reader who has
only this repository, recorded as `comment-refs`. It runs three `git grep`
checks at HEAD: no private work-item identifier anywhere in the tree; no
comment under `src/` citing an `*.md` path that does not exist in the tree;
and no planning vocabulary (phase, milestone and step labels and the like)
that names a plan a reader cannot open. Its header records the known coverage
gaps.

### Portable atomics guard (`check-portable-atomics.py`)

[`check-portable-atomics.py`](check-portable-atomics.py) fails when non-test
code under `src/` uses `std` or `core`'s `AtomicU64` or `AtomicI64`, in any
import or path form, recorded as `portable-atomics`. The 32-bit MIPS targets
the OpenWrt packages are meant to cover have no 64-bit atomics, and no CI leg
builds for them, so such code uses `portable_atomic::AtomicU64` instead. Test
files are out of scope, and `src/transport/ble/io_android.rs` is exempt by
name because every Android target has 64-bit atomics.

### Bind-mount temporary directory guard (`check-mount-tmpdir.py`)

[`check-mount-tmpdir.py`](check-mount-tmpdir.py) fails when a bare `mktemp`
result can become a `docker run` bind-mount source, recorded as
`mount-tmpdir`. The Docker daemon resolves a mount source in the host's mount
namespace, so under a private `/tmp` (the internal builder's CI worker sets
systemd's `PrivateTmp=`) the container and the script work in two different
directories without either saying so. The sanctioned way to make such a
directory is `shared_tmpdir` in [`lib/image-build.sh`](lib/image-build.sh). A
`mktemp -d` that is safe is marked on its line with `# mount-tmpdir: <reason>`.
The check runs a self-test of planted cases first and exits 2 if any verdict
is wrong.

### CI resource label guard (`check-ci-labels.py`)

[`check-ci-labels.py`](check-ci-labels.py) fails when a container, network or
volume a CI script creates lacks the run label
`com.corganlabs.fips-ci.run=<run id>`, recorded as `ci-labels`. A run's
teardown reaps by that label alone, so a resource that carries only the
generic `com.corganlabs.fips-ci=1` label, or no label, outlives a killed run.
It reads the shell scripts, workflows and YAML files committed at HEAD and the
Python files under `testing/` and `packaging/`, following labels passed
literally, through a variable or through an array. A container that must not
carry the labels is exempted by a trailing `# ci-labels: <reason>` comment. As
with `check-mount-tmpdir.py`, a self-test runs first.

### Log string guard (`check-log-strings.py`)

[`check-log-strings.py`](check-log-strings.py) checks that every daemon log
string a test matches on still appears under `src/`, recorded as
`log-strings`. A test that greps for a message the daemon no longer emits
observes nothing, and an assertion of a zero count then passes for the wrong
reason. Strings that legitimately come from elsewhere (the Rust runtime's
panic text, tracing's level tokens, other containers' logs) are listed in the
script's `ALLOWED` table, each with its reason.

### Trailing log call guard (`check-trailing-log.py`)

[`check-trailing-log.py`](check-trailing-log.py) finds shell functions under
`testing/` that end in a logging call (`echo`, `log`, `record` and the like)
and whose exit status a caller tests, recorded as `trailing-log`. Such a
function returns 0 on every path that reaches its end, so the caller's gate
cannot fire. A function whose status is tested must end with an explicit
`return`; a reporting helper whose status nobody tests is not flagged.

### Chaos schedule guard (`check-chaos-schedule.py`)

[`check-chaos-schedule.py`](check-chaos-schedule.py) fails when a chaos
scenario's seeded draws depend on Python's string hash seed, recorded as
`sim-schedule`. It runs the simulator's topology and fault managers from
`chaos/sim/`, with their side-effecting methods replaced by recorders, under
several `PYTHONHASHSEED` values, and compares every draw. Before comparing it
shows the comparison can see a difference: a repeated seed must give the same
hash and the same draws, and a deliberately unsorted control draw must differ
between seeds. A method renamed in `chaos/sim/` makes it exit 2 until its
stub list is updated. It needs PyYAML and nothing built.

### Package version derivation check (`check-package-versions.sh`)

[`check-package-versions.sh`](check-package-versions.sh) runs the version
derivation steps of `package-linux.yml` and `package-openwrt.yml`, taken from
the workflow text rather than copied, and checks the result for a release tag,
a release-candidate tag and a branch build, recorded as `package-versions`. A
tag such as `v0.5.3-rc1` must become `0.5.3~rc1` in the `.deb` and
`v0.5.3~rc1` in the `.ipk`, so that dpkg and opkg sort the candidate below the
release, and the check confirms that ordering with dpkg. It also reads the
workflow wiring that passes the derived versions to the package builds. It
needs dpkg and PyYAML.

### Node test group guard (`check-node-test-groups.py`)

[`check-node-test-groups.py`](check-node-test-groups.py) keeps the two
one-at-a-time test groups in `.config/nextest.toml` in step with the source,
recorded as `node-test-groups`: every test module under `src/node/tests/` that
opens a real socket, directly or through a helper, must be in
`node-synthetic`, and every test that takes `lock_large_network_test()` must
be in `node-large`. It also checks that each profile's per-test
`slow-timeout` carries `terminate-after`, and that the nextest version the
config requires matches every pinned nextest install step in the workflows.
[`node-test-groups/`](node-test-groups/) holds its exemption list and its
fixture tests, run first under the same record; see its README.

### Per-run isolation and the `FIPS_CI_RUN_ID` override

Every invocation derives a **run id** and scopes all of its Docker
resources to it, so two simultaneous runs on the same host (for example,
one per git worktree, or an operator testing by hand while CI is in
flight) never collide:

- **Compose projects** are named `fipsci_<run-id>_<suite>`, so
  container, network, and volume names are all prefixed per run.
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
- Each parallel chaos child gets a unique, non-overlapping `/24` in
  `10.30.x` (via the sim `--subnet` override). `10.30.x` sits outside
  Docker's default address pool and the fixed-subnet suites' `172.x`
  ranges, so neither a sibling chaos child nor an auto-assigned network
  can swallow a pinned subnet.

By default the run id is `<short-git-sha>-<random>` — the SHA portion
records *what code* a container is testing, the random suffix keeps
simultaneous runs of the same SHA disjoint. Override it for a
reproducible, attach-by-name debug session:

```sh
FIPS_CI_RUN_ID=mydebug ./ci-local.sh --only static-mesh
# containers are named fipsci_mydebug_static_fips-node-a, etc.
```

`--rerun <suite>` is the fast path for the same debugging: the release
build and that one suite, with no guards, lints or unit tests. It prints
a banner saying it is not a full local CI verdict.

### Preemption-safety and exit codes

`ci-local.sh` is safe to cancel mid-run. A signal trap tears down *every*
compose project the run started (not just the current suite) and reaps
any in-flight parallel chaos children, bounded by a `timeout` so a stuck
`compose down` cannot wedge the trap. Exit codes distinguish a cancelled
run from a failing one:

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
is nothing to reap and safe to run repeatedly. Pass `--project-prefix` to
scope the sweep to a single run.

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

## Package, release and GitHub-only checks

These scripts check packages, releases or GitHub-only output, so none is a
stage of its own in local CI. The glibc floor, Debian Depends and Debian
package revision checks still run in a default local CI run: the
`dns-resolver` and `deb-install` suites share one package build through
`packaging/debian/build-deb-container.sh`, and that build runs all three on
the package it produces. Where local CI also runs a script's fixture tests,
the entry says so.

### Flaky-test reporter (`check-nextest-flaky.sh`)

[`check-nextest-flaky.sh`](check-nextest-flaky.sh) reads the JUnit report of
nextest's `ci` profile, which retries a failing test, and emits a GitHub
warning annotation and a step-summary line for each test that failed and then
passed on retry. It does not fail the step for a flaky test; it exits 2 when
there is no report or the report lists no tests. GitHub CI's unit-test jobs
run it after nextest. Nothing local runs nextest under the `ci` profile, so
local CI runs its fixture tests,
[`nextest-flaky/test.sh`](nextest-flaky/test.sh), recorded as
`nextest-flaky`.

### glibc floor check (`check-glibc-floor.sh`)

[`check-glibc-floor.sh`](check-glibc-floor.sh) fails when a shipped binary
needs a newer glibc than the floor in `packaging/build-floor.env` (or
`FIPS_GLIBC_FLOOR`). It reads the version requirements the dynamic loader
enforces, so it catches a binary that installs cleanly and then cannot start
on an older distribution. A `.deb` argument is unpacked and each executable in
`usr/bin` checked; anything else is checked as one ELF binary. An input it
cannot examine exits 2, never 1.
`packaging/debian/build-deb-container.sh` runs it on every package it builds,
which includes the package local CI builds for its `dns-resolver` and
`deb-install` suites, and `package-linux.yml` runs it on the release tarballs.
Local CI also runs its fixture cases,
[`glibc-floor/test.sh`](glibc-floor/test.sh), recorded as `glibc-floor`.

### Debian Depends check (`check-deb-depends.sh`)

[`check-deb-depends.sh`](check-deb-depends.sh) runs `dpkg-shlibdeps` over every
ELF object in a `.deb` and fails when the package's declared `Depends` does not
match: every derived entry must be shipped, and each shipped `>=` floor must
equal the derived one. Entries nothing derives, which are written by hand in
`Cargo.toml`, are listed rather than failed. It also compares the package's
`Recommends` with the one `Cargo.toml` declares.
`packaging/debian/build-deb-container.sh` runs it inside the build image, so it
reads the same symbols files and C library cargo-deb read; local CI reaches it
through the package build its `dns-resolver` and `deb-install` suites share.

### Debian package revision check (`check-deb-revision.sh`)

[`check-deb-revision.sh`](check-deb-revision.sh) checks that every binary in a
`.deb` reports, through `--version`, the commit and dirty flag of the tree it
was packaged from. A mismatch means the package was built from another tree or
a stale build, usually through a cargo target directory shared between
checkouts. `packaging/debian/build-in-container.sh` runs it after every package
build, so local CI reaches it through the package build its `dns-resolver` and
`deb-install` suites share.

### Crate publication check (`check-crate.sh`)

[`check-crate.sh`](check-crate.sh) checks that the root package would publish
to crates.io as `fips-mesh`, without publishing: the package name, the version
against a `v*` tag, the keyword and category metadata crates.io enforces at
upload, a `cargo publish --dry-run --locked`, the `.crate` size limit, and the
library's unit tests run from the unpacked `.crate`. `crate.yml` runs it on
every push to `maint` and every `v*` tag, before its publish job. It needs
cargo, jq and network access to crates.io.

### Reproducible tarball check (`repro-tarball-gate.sh`)

[`repro-tarball-gate.sh`](repro-tarball-gate.sh) builds the systemd install
tarball for a given ref twice at the same path, in throwaway worktrees, and
fails unless the two are byte-identical. A third build at a different path is
compared too, as a probe that never fails the run, and any difference is
narrowed to the files that differ. Run by hand at release time; no CI runs it.
