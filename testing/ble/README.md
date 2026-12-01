# testing/ble

A standalone cargo project, `ble-spike`, whose one binary `ble_spike` checks
the `bluer` (BlueZ) calls the Linux BLE transport is built on, against real
Bluetooth adapters on two machines. It is a hand-run probe, not a test: it
asserts nothing, prints what it saw, and no CI runner builds or runs it. It
is not a Docker harness.

## Files

- `Cargo.toml`: the package and its dependencies (`bluer` 0.17 with the
  `bluetoothd` and `l2cap` features, the same as fips-mesh's `bluer`
  dependency, plus `tokio` and `futures`). It declares an empty
  `[workspace]` of its own, so cargo does not take the directory for an
  unlisted member of the repository's workspace (whose members are only
  `.` and `core`) and refuse to load it.
- `Cargo.lock`: the lock file for this project alone, separate from the
  repository's.
- `ble_spike.rs`: the whole program. One `spike` module, run on a
  current-thread tokio runtime; any error prints `Error: ...` and exits 1.
- `.gitignore`: ignores this project's own `target/`.

## Commands

`ble_spike` powers on the default adapter and prints its name, address and
address type, then runs one command:

| Command | What it does |
| ------- | ------------ |
| `info` (default) | Nothing more. |
| `listen` | Advertises the FIPS service UUID as `fips-spike`, binds an L2CAP SeqPacket listener on the FIPS PSM, accepts one connection, prints both MTUs, answers the first message, then echoes one larger payload. |
| `connect <MAC>` | Scans LE for up to 10 s for the target (and reports whether it advertised the FIPS UUID), connects on the FIPS PSM with a 15 s bound, sends a short message, reads the reply, then sends a payload of the negotiated send MTU and reads its echo. |
| `sink` | Advertises as `fips-sink`, accepts one connection and counts the bytes and messages it receives until the peer closes, then prints the rate in kbps. |
| `throughput <MAC>` | Scans for the target, connects, and sends send-MTU-sized payloads for 10 s, stopping after more than 10 send errors, then prints the rate. |

`listen` pairs with `connect`, and `sink` with `throughput`, one on each
machine:

```text
host-a$ cd testing/ble && cargo build && ./target/debug/ble_spike listen
host-b$ ./target/debug/ble_spike connect <host-a MAC>
```

`FIPS_BLE_MTU` sets the receive MTU each side requests (default 2048), so
the two ends can be given different values to see how an asymmetric MTU
negotiates.

## Constants copied from the crate

The service UUID (`9c90b790-2cc5-42c0-9f87-c9cc40648f4c`) and the PSM
(`0x0085`) are written out here rather than imported, because the program
does not depend on the `fips` crate. The crate holds them in
`crates/fips/src/transport/ble/io_linux.rs` (the UUID) and `crates/fips/src/config/transport.rs`
(`DEFAULT_BLE_PSM`). A change to either there needs the same change here, or
the spike will probe a service the daemon no longer offers.

## Relation to the rest of the tree

The trait the spike's assumptions feed is `BleIo` in
`crates/fips/src/transport/ble/io.rs`, with its BlueZ implementation in
`crates/fips/src/transport/ble/io_linux.rs`. The parent `testing/README.md` lists this
directory among the harnesses.
