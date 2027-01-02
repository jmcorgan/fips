# crates/fips/src/transport/ethernet/backend/tests

Unit tests for the sockets one level up. Each file is a child module of the source
file it tests, declared from there with `#[cfg(test)] #[path = "tests/<file>.rs"]`,
so it can reach that file's private items.

- `af_packet.rs` tests `../af_packet.rs` as module `drop_tests`: frames turned away by
  a full receive buffer are counted by `take_drops`, and reading the count resets it.
  It opens a packet socket on `lo`, so it needs `CAP_NET_RAW`; unprivileged it
  returns early, and fails instead when `FIPS_TEST_PRIVILEGED` is set. Run it by hand
  under `sudo` with that variable set. Its other tests need no privilege: the MAC
  address and MTU reads each report an index no interface has as absence, and both
  read `lo`.
- `socket_leak.rs` tests `../af_packet.rs` as its `tests` module: an open that fails,
  for a missing interface or an invalid name, leaves no descriptor behind. It counts
  them in a child process that runs this one test by its full name, so a rename has to
  change the name there too. It needs `CAP_NET_RAW`, with the same rule as
  `af_packet.rs`.
- `bpf_frame.rs` tests `../bpf_frame.rs` as its `tests` module, on every platform: a
  read is split into its frames, with runts and a header that claims more than was
  read skipped; and the `bpf_hdr` layout is the kernel's.
- `bpf_ioctl.rs` tests `../bpf.rs` as module `ioctl_tests`: each BPF ioctl request
  number it checks equals the `<sys/ioccom.h>` encoding of its `<net/bpf.h>`
  definition. The checks are `const` assertions, evaluated when the test target
  compiles, so the macOS cross-check on Linux fails on a wrong number. The encoder is
  also checked against two requests already in use on a Mac, so it is not only
  agreeing with itself. Its run-time tests, which only a Mac runs, need no root: the
  MAC address and MTU reads each report an interface that is gone as absent, and both
  read `lo0`.
- `bpf.rs` tests `../bpf.rs` as its `tests` module, on a Mac: the shutdown pipe the
  reader thread waits on reads as it should. Two more are `#[ignore]`d, since they open
  a BPF device as root: the kernel grants more than its default buffer, and the drop
  count of a bound descriptor can be read.

## Rules

- macOS is compiled by the cross-check here and not run. A check on `bpf.rs` that must
  hold without a Mac is a `const` assertion in `bpf_ioctl.rs`, since only compilation
  reaches it.
- What the transport does with a socket, its rebind among it, is tested in
  `../../tests/`.
