# Nym transport tests

Unit tests for files in `crates/fips/src/transport/nym/`, kept out of the source files.
Each file here is declared from `mod.rs` one level up with
`#[path = "tests/<file>.rs"]`, so it stays a child module of that file and
can reach its private items. No Nym client runs in any of them: a dial goes
through the mock SOCKS5 proxy in `../../socks5/mock.rs`, which forwards it to one
fixed target, a TCP transport or a plain listener.

- `start.rs`, declared as `mod start_tests`: starting and stopping, the settings
  a transport has by default, and the plain facts it gives about itself.
- `addr.rs`, declared as `mod addr_tests`: which peer addresses can be dialled
  and which proxy addresses the start takes.
- `connect.rs`, declared as `mod connect_tests`: the background connect. Its
  connection is reported as soon as it has opened and carries the first send, with
  nobody having asked; asking while the pool is in use waits for it; and a timeout
  and a SOCKS error are each counted.
- `send.rs`, declared as `mod send_tests`: a frame through the proxy;
  `NotConnected`, with nothing dialled, when there is no connection; and the
  refusal of a frame above the configured `mtu`.
- `close.rs`, declared as `mod close_tests`: the entry a receive loop takes out
  of the pool when it ends is its own, never that of a newer connection to the
  same address; and the order in which a stop ends its tasks.
- `common.rs`, declared as `mod test_common`: helpers more than one of the files
  here uses, among them a connection or a dial put into the transport by hand. A
  helper only one file uses stays in that file.

The path-message lane, and what else Tor and Nym do alike with a connection, is
tested for both together in `../../socks5/tests/`, and the rules every connection-oriented transport keeps in
`../../tests/conformance/`.
