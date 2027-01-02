# crates/fips/src/transport/watcher

`LinkWatcher`, which wakes its caller when the kernel reports that something about
the host's network links changed. The module is `transport::watcher`, private to the
crate. The Ethernet transport and a UDP instance bound to an interface use it to see
an interface come and go, and the node's network monitor and path handling to see the
host move between networks.

A message is not parsed: an event only says to ask again. Whether an event source
opened at all is `is_event_driven`. A watcher without one never fires, so a caller
that waits for it beside a timer polls without a special case.

## What each source can do

| | `netlink.rs` (Linux, Android) | `pf_route.rs` (macOS, FreeBSD) |
| --- | --- | --- |
| Chooses what it hears | yes, by multicast group | no, every routing message on the host |
| `PRESENCE`, what `LinkWatcher::new` asks for | link events only | nothing to ask for |

So `with_groups` decides what is heard on Linux and Android only, and a caller must
expect to be woken for other reasons than its own. The values are in `groups`, which
is there only where they mean something; `groups::EGRESS_PATH` adds address and route
events to the link events.

## Files

- `mod.rs`: `LinkWatcher`, its socket, and `changed`, which drains the socket, backs
  off after a failed read and gives the source up after five in a row.
- `netlink.rs`, `pf_route.rs`: how each opens its socket, and what it can choose.
- `tests.rs`: on Linux the event source opens, for link events and no others by
  default, and for the wider egress-path groups; a source whose reads keep failing is given up after a few
  pauses instead of spinning; and a watcher with no source never fires.

## Rules for this level

- A source opens a socket and no more. What is done with an event, an error or a
  source that is not there is in `mod.rs`, once for both.
- The module keeps its name: the node names `transport::watcher` and its `groups`.
