# crates/fips/src/bin

The four binaries the `fips-mesh` package builds. Each is a thin program
over the `fips` library (`../lib.rs`): it parses its command line, loads
configuration or finds a socket, and calls into the library. Each is
listed as a `[[bin]]` target in `crates/fips/Cargo.toml` with an explicit path, so
the build does not depend on Cargo's discovery of this directory. The
Debian package installs all four to `/usr/bin` from `target/release`
(`[package.metadata.deb]` in `crates/fips/Cargo.toml`).

## Files

- `fips.rs`: the daemon. Loads the configuration (`--config` or the
  search paths, `../config/`), resolves the identity, sets up logging
  (stdout, or a size-rolled file from `--log-file` or `node.log_file`
  through `../utils/logfile.rs`), builds a `Node` (`../node/`) and runs it
  until a stop. Also the macOS BLE agent (`--ble-agent`), which holds the
  Bluetooth radio in a login session and lends it to the daemon, and the
  Windows service (`--service`, `--install-service`,
  `--uninstall-service`). Its Unix stop handling is in `fips/`.
- `fipsctl.rs`: the command-line control client. Sends one request per
  invocation to the daemon's control socket (`../control/`) and prints
  the reply: `show`, `acl`, `connect`,
  `disconnect`, `path`, `bloom`, `probe`, `stats` and, in a `profiling` build,
  `profile`. `keygen` and `address` work offline from key files and
  never contact the daemon. Peers are named by npub or by a host name
  from `/etc/fips/hosts`. For `show status` it also asks the IPv6
  adapter's socket and merges its keys (`fips::control::compose`).
- `fips-gateway.rs`: the outbound LAN gateway, Linux only. Loads the
  `gateway` section of the configuration and runs the components in
  `../gateway/`, whose README describes the start-up order and tasks.
- `fipstop/`: the terminal monitor, a directory binary whose entry point
  is `fipstop/main.rs`; its README describes it.
- `fips/`: modules of `fips.rs`, attached by `#[path]`; not a binary.
- `tests/`: unit tests of `fipsctl.rs`, each attached from it by
  `#[path]`; its README names each. They run with
  `cargo test -p fips-mesh --bins`.

## Rules for this level

- **Logic belongs in the library.** A binary parses arguments, wires the
  library's parts together and reports errors. Code another binary,
  test or example could use goes under `src/`, where unit and
  integration tests reach it.
- **Clients check the server before sending.** `fipsctl` and `fipstop`
  call `fips::utils::sockpeer` on every connection, and refuse a socket
  served by an account other than root, the user's own or `fips`.
- **No `main.rs` in `fips/` or `tests/`.** Cargo would take either
  directory for a binary of its own. Only `fipstop/` is a directory
  binary.
- **Binary names are installed paths.** The package name is `fips-mesh`
  but every binary keeps its name; packaging, service units and the test
  harness refer to these names.
- A binary's new tests go in a separate file: `tests/` for `fipsctl`,
  `fipstop/tests.rs` or `fipstop/ui/snapshots.rs` for `fipstop`, and
  `fips/` for the daemon. `fips.rs` and `fipsctl.rs` still carry older
  inline `mod tests` blocks.
