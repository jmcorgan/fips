# Migrate an Embedder to v0.7

For code that uses the `fips` library crate (published as `fips-mesh`)
rather than running the `fips` daemon, moving from v0.6. Each section
names one change that can stop such code from building, or change what it
does, and what to do about it. v0.7.0 is not released yet; the CHANGELOG's
Unreleased section has every change made for it so far, and code moving
from v0.5 reads
[migrate-an-embedder-to-v0.6.md](migrate-an-embedder-to-v0.6.md) first.

## `fips::nostr::classify_datagram` is gone

**What changed.** The library no longer exports this function, which told a
UDP transport to discard the punch packets of a NAT traversal. A
`UdpTransport` with no classifier of its own discards them already, so the
node registers none any more.

**What to do.** Remove a `set_classifier(classify_datagram)` call; nothing
takes its place. A classifier of your own decides alone, as before, so it has
to discard these packets itself. If it called `classify_datagram` for that,
have it return `DatagramClass::Discard` where `fips::is_punch_packet` is true.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on `classify_datagram`.

## `RendezvousDriver` no longer tracks adopted sockets

**What changed.** The node keeps the record of the UDP sockets it takes over
from NAT traversals privately now. `fips::nostr::BootstrapPeer` and
`fips::nostr::MismatchEvidence` are gone, and so are these methods of
`fips::nostr::RendezvousDriver`:

- `is_bootstrap_transport`, `bootstrap_transport_npub` and `bootstrap_peer`;
- `insert_bootstrap_transport` and `remove_bootstrap_transport`;
- `mismatch_evidence`, `note_linked_bootstraps` and `unused_bootstraps`.

**What to do.** Nothing replaces them. A program that hands a traversed socket
to a node with `Node::adopt_established_traversal` needs no change. One that
drives a `RendezvousDriver` without a `Node` keeps its own record of the
transports it made from such sockets.

**Recorded in** the CHANGELOG's Unreleased section: the Library surface
entry on the record of the UDP sockets taken over from NAT traversals.
