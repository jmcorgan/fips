# crates/fips/src/transport/ethernet/backend

The raw sockets of the Ethernet transport, one for each platform it runs on.
`../mod.rs` opens one at each bind, and reads, sends and counts drops through it;
the published path of the two types is `transport::ethernet::io`, which re-exports
them. What a frame means, when to bind and when to give a socket up is decided in
`fips_core::transport`, the same for both.

Each backend has the same surface: `PacketSocket`, which opens and binds, reads the
interface's MAC address and MTU, sends, receives and takes the kernel's count of
dropped frames; and `AsyncPacketSocket`, which wraps it for the runtime.

## What each can do

Both send, receive, and count the frames the kernel dropped. Where they differ,
each says so in its `CAN`, a `Can` of `mod.rs`, and the transport goes by that:

| | `AF_PACKET` (Linux) | BPF (macOS) |
| --- | --- | --- |
| `sees_unregister`: the socket says that its interface was unregistered | yes | no: the index stored at the bind stands in |
| `waits_on_stop`: a stop may wait for a task it aborted | yes | no: on a runtime of one thread it would deadlock |

Two calls are there in both and do nothing in one. BPF ignores the buffer sizes of
the configuration, since its buffer is sized when it is opened, and
`AsyncPacketSocket::shutdown` does nothing on Linux, where aborting the task is
enough.

## Files

- `mod.rs`: selects the backend, and holds `Can` and `PacketSocket::into_async`.
- `af_packet.rs` (Linux): the `AF_PACKET` / `SOCK_DGRAM` socket: open, bind by device
  index, interface MTU and MAC address, buffer sizes through `../../sockbuf.rs`,
  the drop count (`PACKET_STATISTICS`), and the socket's bound index, read back
  from the kernel. Its `AsyncPacketSocket` waits for the descriptor through
  `AsyncFd`.
- `bpf.rs` (macOS): the BPF descriptor (`/dev/bpf*`). BPF works on whole frames, so
  `send_to` puts the 14-byte Ethernet header in front and `recv_from` takes it off.
  The ioctl numbers and structure sizes are written out and held by compile-time
  assertions.
- `bpf_reader.rs` (macOS): the `AsyncPacketSocket` over it, a thread that does
  blocking reads and hands the frames over a channel. It ends at a shutdown, when
  nobody receives any more, or when `Reads` of `fips-core`, which the transport's
  receive loop goes by too, gives the descriptor up after failed reads in a row.
- `bpf_frame.rs` (macOS, and in tests): `parse_next_frame`, which splits one read into
  the frames the kernel chained in it by `bpf_hdr`. It makes no system call.
- `tests/`: the unit tests; its README describes them.

## Rules for this level

- No rule of the protocol is written here. A backend does not look into a payload.
- A difference between the backends that the transport has to know of is a field of
  `Can`, not a `cfg` in `../mod.rs`.
- Code here that makes no system call goes in a file of its own, compiled for tests
  on every platform, as `bpf_frame.rs` is.
