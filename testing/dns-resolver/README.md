# testing/dns-resolver

The suite for `fips-dns-setup` and `fips-dns-teardown`
(`packaging/common/`), the scripts that route `.fips` lookups to the daemon
through whichever resolver a host runs. Each scenario boots a systemd
container with one resolver setup, runs the setup script, checks the
backend it detected and the configuration it wrote, runs the teardown and
checks it removed what setup made. The end-to-end scenarios also run a real
daemon and gateway and resolve a `.fips` name through the configured
backend.

## Files

- `test.sh`: the whole suite. `./test.sh [--deb PATH] [scenario ...]`; with
  no scenario it runs every one in `ALL_SCENARIOS`. A `--deb` path that
  does not exist exits 2 before any scenario runs.
- `.gitignore`: ignores `.cache/`, where the `fips` and `fips-gateway`
  binaries unpacked from the package are kept.

## Scenarios

| Scenario | Host | What it checks |
| -------- | ---- | -------------- |
| `debian12-resolved`, `debian13-resolved`, `ubuntu22-resolved`, `ubuntu24-resolved`, `ubuntu26-resolved` | systemd-resolved on each distribution | the backend matches the container's systemd (`dns-delegate` from systemd 258, `global-drop-in` below it) and its file is written, and teardown removes it |
| `debian12-resolved-renamed-tun` | Debian 12, daemon config with `tun.name: mesh0` | setup does not wait for a `fips0` that never exists, writes the same global drop-in, and exits 0 |
| `dnsmasq` | Debian 12, standalone dnsmasq | the dnsmasq backend is detected, its config targets `::1#5354`, dnsmasq forwards `.fips` to a stand-in responder there after setup and stops after teardown, and stays running |
| `nm-dnsmasq` | Fedora, NetworkManager with its dnsmasq plugin | the `nm-dnsmasq` backend is detected and its config targets `::1#5354` |
| `no-resolver` | bare Debian 12 | the backend is `none`, the manual-instructions warning is printed, names no package manager and says to start systemd-resolved, and teardown removes the state file |
| `e2e-debian12`, `e2e-debian13`, `e2e-ubuntu22`, `e2e-ubuntu24`, `e2e-ubuntu26` | systemd-resolved, with a real `fips` and `fips-gateway` | `dig @127.0.0.53 AAAA <npub>.fips` answers through the backend; the daemon's and the gateway's DNS listeners drop a query from source port 19 and answer one from an ordinary port; the gateway on its default config binds `[::1]:5365`, and exits at the bind, naming the daemon, when its port is already held |

The other scenarios give the container a dummy `fips0` (the renamed-TUN
one a dummy `mesh0`); the e2e ones get `/dev/net/tun` and the daemon makes
its own.

## The binaries under test

The e2e scenarios take `fips` and `fips-gateway` from the Debian package,
built in the pinned floor container, so the same binaries run on all five
distributions. `--deb PATH` supplies the package, which is how both CI
runners call it (one package build serves this suite, `deb-install` and
`rpm-install`). Without it the suite builds one through
`packaging/debian/build-deb-container.sh`. Each e2e image bakes those
binaries in, so its tag carries `FIPS_CI_NAME_SUFFIX` and the container is
checked to hold them by sha256 before any test reads it.

## Callers and the rules they impose

- `testing/ci-local.sh` runs it as the `dns-resolver` suite with the
  `.deb` its build stage made, and GitHub CI as one job; the parity check
  compares them as a single leg, not per scenario.
- The images built from a fixed inline Dockerfile (`dnsmasq`,
  `nm-dnsmasq`, `no-resolver` and the resolved ones) are tagged without a
  run suffix, since they hold nothing of the run's. A change to one of those
  Dockerfiles needs a new tag, or a concurrent run of the old Dockerfile can
  replace the image between this run's build and its start; `test_dnsmasq`
  says so where it sets its tag.
- The containers are not privileged; the flags and the isolation check are
  `testing/lib/systemd-container.sh`. This suite defines its own
  `cleanup_container`, `build_image`, `wait_for_systemd` and container
  starts, and does not source `testing/lib/systemd-scenario.sh`.
- A signal trap removes the scenario's container and per-run image, since
  a killed run never reaches the scenario's own cleanup.
- As in the other install suites, no check pipes into a reader that can
  stop early; checks match on a here-string or captured output.
