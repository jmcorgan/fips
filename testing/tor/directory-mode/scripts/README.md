# testing/tor/directory-mode/scripts

- `directory-test.sh`: the directory-mode test. It works from the scenario
  directory one level up, so `docker compose` there picks up
  `../docker-compose.yml`. Phases:
  0. Require `fips` and `fipsctl` in the scenario directory, copying them
     from `../../common/` if they are there, and stop otherwise; derive both
     nodes' keys from a per-run mesh name; fill node A's template.
  1. Start node A alone.
  2. Wait up to 120 s for node A's log to carry its `.onion` address
     (`onion_address=...`, read with ANSI colour codes stripped).
  3. Fill node B's template with that address on port 8443 and start B.
  4. Wait up to 180 s for both nodes to report a connected peer, then
     10 s more for routing.
  5. Eleven pings each way by `<npub>.fips`; every failed ping is a failure.
  6. Count panics, errors and onion and directory-mode mentions in each log,
     warning on panics without failing.

  It then brings the project down and removes the generated configs. Exit 0
  when no ping failed, 1 otherwise, and 130 on an interrupt after bringing
  the project down.

Run it as `testing/ci-local.sh --with-tor` does, with `bash` from the
repository root, or directly. It needs internet access, Docker, `python3`
and the test image. The binaries phase 0 asks for are not what the containers
run (they run the image's own), and nothing in the tree puts them in place;
the script's error message says to build with `cargo build --release` and
copy them to `testing/tor/common/` or the scenario directory. `../README.md`
says more.
