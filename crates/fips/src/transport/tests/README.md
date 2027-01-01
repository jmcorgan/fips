# crates/fips/src/transport/tests

Unit tests for `crates/fips/src/transport/mod.rs` and the other files directly in
`crates/fips/src/transport/`, kept out of the source files. Each entry here is
declared from the file it tests with `#[cfg(test)]` and a
`#[path = "tests/..."]` attribute naming the file, or the `mod.rs` of a
directory, so it stays a child module of that file and can reach its
private items.

- `conformance/`: declared as
  `#[cfg(test)] #[path = "tests/conformance/mod.rs"] mod conformance;`.
  The lifecycle rules every connection-oriented transport keeps, written
  once and run against TCP, Tor, Nym and BLE, with a listing that fails the
  build when a transport kind has no entry. Its README states the rules.
- `connect.rs`: declared from `../stream.rs` as `mod connect_tests`. How a
  connection is opened, and that it is in the pool from then on.
  `finished_connect` returns the outcome even to a task that has spent its
  cooperative budget, and turns a panicked connect task into a failed connect. The rest runs over TCP, Tor and Nym through the handle: no send
  opens a connection, and a frame that is too large is refused for its size
  even without one; a second connect while the first runs opens no second
  connection, a close leaves a running connect alone and a stop ends it; a
  connect answered `Connected` is in the pool by then, and before it there was
  none; it is not lost when the asking task's budget is spent; and a failed one is
  reported once and can be tried again. The rules in `mod opened` are about a
  connection that has opened with nobody asking: it is there to use, a frame
  that comes is read, a close reaches it, neither an old failure nor a closed
  connection stands in the way of the next connect, one that the far end closed is
  told once as a failure, and one that nobody asks for is closed after its time and
  not a second before, by the next call and with a line in the log. That time is
  30 s where the connect timeout is shorter.
- `dial.rs`: declared from `mod.rs` as `pub(crate) mod test_dial`, and holds
  no test. How a test opens a TCP, Tor or Nym connection, here and in those
  transports' own tests: `connected` connects, waits until the connection is
  pooled and fails with the reason when it is not, and `failed` expects a
  connect to fail and returns the reason. A test sends only afterwards, as the
  node does.
- `error.rs`: declared as `mod error_tests`, because `mod.rs` already has
  an inline `tests` module. It covers the unreachable class of
  `TransportError`: `is_unreachable` is true for `Unreachable` and for an
  I/O error of kind `NetworkUnreachable`, `HostUnreachable` or
  `NetworkDown`, and false for `NotConnected` and every other failure;
  and `send_error` gives an unreachable error the same text a
  `SendFailed` of it shows, the kernel's `ENETUNREACH`, `EHOSTUNREACH`
  and `ENETDOWN` among them, while leaving any other error a
  `SendFailed`, neither of them transient.
- `exit.rs`: declared from `mod.rs` as `mod exit_tests`. What
  `recv_task_finished` answers through the handle, for every kind that needs
  no interface: nothing to watch before a start and after a stop; still
  listening for a started UDP transport and for a TCP or BLE one that
  accepts connections; and nothing to watch for a started transport that
  only dials (TCP with no `bind_addr`, Tor in `socks5` mode, Nym, BLE with
  `accept_connections` off, loopback). A task that does end by itself is
  tested beside each transport, in its own `tests/exit.rs`; those of Ethernet
  and of Tor in `directory` mode, which this file does not start, ask through
  the handle there.
- `framing.rs`: declared from `../framing.rs` as its `tests` module. The
  stream reader: whole frames of each kind, alone and one after another, up to
  the largest accepted; a refused prefix, which ends the read before another
  byte is taken; a stream that ends inside a prefix or a frame; and the texts
  of its errors, which the log lines of a failed receive show. Which prefixes
  are refused is tested in `fips-core`, whose rule it is.
- `medium.rs`: declared from `../medium.rs` as its `tests` module. The
  medium classifiers, which are pure, from facts captured on a Linux VM
  host's interfaces and from the layouts the kernel gives a Wi-Fi interface:
  an 802.11 interface is wireless by any of `wireless`, `phy80211` or
  `DEVTYPE=wlan`; an Ethernet-framed interface backed by hardware with no
  device type is wired; a bridge, a veth, a tunnel, the loopback interface,
  a WWAN or VLAN device and an absent interface are unknown. The sysfs read
  gives back the facts a temporary tree lays out the way sysfs does, and a
  name that would leave `/sys/class/net` is unknown without a read. BSD
  media words built from `<net/if_media.h>` are classified by their type
  bits, and so are the two a field tester read on a Mac: `0x80` from Wi-Fi
  is wireless and `0x100030` from a USB Ethernet adapter is wired. The
  macOS read itself (`SIOCGIFMEDIA`) is compiled by the cross-check and not
  run; the structure's 44-byte size and the request number built from it
  are held by compile-time assertions there.
- `presence.rs`: declared from `../presence.rs` as its `tests` module. The
  presence state starts absent, reports only real edges and tells new hardware
  by its MAC; its clock measures an absence or a binding, not a phase, so a
  failed bind does not restart it; a poisoned lock still answers; the bind
  back-off climbs to 30 s; bindings that die young back off, and after the third
  such death a new one is announced only once it has lasted 10 s; and the
  labels `show_transports` prints.
- `sockbuf.rs`: declared from `../sockbuf.rs` as its `tests` module. A
  buffer sized through `set_buffer` is never smaller than the plain socket
  option alone gives and is what the kernel reports, with or without
  `CAP_NET_ADMIN`; a grant below the request reads as clamped, and Linux's
  doubled report of a forced grant does not; a descriptor that is not a
  socket is an error. On Linux, with `CAP_NET_ADMIN`, a receive buffer is
  granted past `net.core.rmem_max`. Unprivileged that test returns early,
  and fails instead when `FIPS_TEST_PRIVILEGED` is set; run it by hand
  under `sudo` with that variable set.
- `watcher.rs`: declared from `../watcher.rs` as its `tests` module. On Linux
  the event source opens, for link events and for the wider egress-path
  groups; a source whose reads keep failing is given up after a few pauses
  instead of spinning; and a watcher with no source never fires.

`mod.rs` and `stream.rs` still carry older
inline `mod tests` blocks. New tests go here rather than into those blocks;
the inline blocks are not converted in passing. The transports' own tests
live beside each transport, in its directory; a rule every
connection-oriented transport must keep goes in `conformance/` instead, so
it is written once.
