# Network Change Detection

A laptop moves from Wi-Fi to a cable, a phone from Wi-Fi to cellular,
and the route to every peer moves with it. This document explains how
a node notices, why it finds out by sampling and not by trusting an
event, and what it does next. The settings, their limits and the exact
rules for what counts as a change are in
[configuration.md](../reference/configuration.md#medium-change-detection-nodenetmon).
To see it work, follow Step 8 of the
[roaming tutorial](../tutorials/roam-between-networks.md#step-8-read-the-network-change-line).

## The problem

On Linux and macOS an established UDP peer gets a socket of its own,
connected to that peer's address. The kernel then looks the route up
once, when the socket is connected, and fixes the local address the
socket sends from. That makes sending faster, and it is wrong as soon
as the host's route to that peer moves: the socket goes on sending
from an address on the network the host has left.

Nothing in the traffic says so. The peer answers the address it last
heard from, the link still counts as up, and nothing gets through
until the link-dead timeout removes it. Then the peers have to
handshake again and find their places in the tree again.

On the other platforms a UDP instance sends every packet from one
shared socket, and the kernel picks the route for each, so nothing is
left behind on the old network. The far end still sends to the old
address until it hears from the new one.

## Asking the kernel, one peer at a time

The node does not track interfaces, addresses or default routes. For
each peer it asks the kernel one question: which local address would
you send from to reach this peer? The set of answers, one per peer, is
the node's fingerprint of its network. Asking sends no packet.

On a UDP instance that names no `interface`, the kernel answered the
same question when it connected the peer's socket, so a different
answer now means that socket is stale. Two things follow from asking
about peers:

- **An interface the node does not peer over changes nothing.** A
  container bridge or a VPN that comes up is not the route to any
  peer, so it is in no answer. No list of interface names to ignore is
  needed.
- **A peer on the local network is seen as well.** It is reached by
  its subnet's route, not the default route. A check of the default
  route alone would miss a cable being pulled on a host whose default
  route is cellular.

The answer is for the address the link sends to now. On a link with
several paths that is the active path, so a switch to another path can
be reported as well. The switch has moved the traffic already, and the
report only confirms it.

Only a peer with a numeric IP address is asked about. One reached by
MAC address, or through a Tor or Nym proxy, has no route of its own to
ask about, and a hostname is not looked up, because that would put a
DNS wait inside the check.

## Why events only wake it

The operating system can say when something happened: a kernel routing
socket does on Linux, macOS and FreeBSD, and an app's network callback
does on Android and iOS. The node uses these only to decide when to
sample. Whether anything moved is always decided by comparing two
fingerprints. There are four reasons:

- **An event does not name peers.** It says that a route or an
  interface changed. Working out which peers that affects means asking
  the kernel about each peer, which is the sample itself.
- **Events come in bursts.** One handover removes an address, removes
  a route, adds an address and adds a route. Acting on the first would
  act on a state that is about to change.
- **An event can be early.** A platform's callback may run before the
  routing table it is about has been updated. When a pushed wake-up
  finds nothing changed, the node waits one debounce period and looks
  once more.
- **An event can be lost.** The kernel drops messages when it is short
  of memory, and a sandbox can refuse the subscription.

So a timer always runs underneath. Where there is no event source, or
it cannot be opened, the timer is the whole mechanism and its period
is the longest a change goes unnoticed. Everywhere else it is a
backstop.

This also keeps the platforms alike. Supporting another one means
adding a way to wake up, never a second definition of what a network
change is.

## Waiting for it to settle

When a sample differs, the node samples again after
`node.netmon.debounce_ms` until two in a row agree, for a limited
number of rounds. An interface that keeps flapping is therefore still
reported in the end. If the network settles back to where it began,
nothing is reported. Two reports are at least a second apart, so a
flapping interface cannot keep the node busy repairing sockets.

Peers that join or leave between two samples are not a change. That is
ordinary for a node and says nothing about its network. The one
exception is a new peer whose own socket already sends from an address
the kernel would no longer choose: it is reported at first sight.

## The reaction

A report names the peers whose answer moved, and the node acts on
those alone:

1. It closes the peer's own socket, where it has one. Sends go out
   through the shared socket at once, by the current route, and a new
   socket is opened for the peer on a later tick.
2. It sends the peer a heartbeat, if the peer is on a connectionless
   transport. The frame comes from the new address and authenticates,
   so the far end starts sending there without waiting.

No link is taken down. The Noise session, the tree position and the
end-to-end sessions carry on.

The reaction is limited to those peers because a node-wide one would
disturb links that were working. It also keeps one peer's movements
from touching another's link. The question is asked about the address
a peer was last heard from, so a peer that moves between two of its
own addresses can change the answer, but only its own.

A peer on TCP, Tor, Nym or BLE gets no immediate heartbeat. Its
connection cannot be moved to another local address, so one that was
stranded has to fail before it is replaced. Those peers keep their
periodic heartbeat, and the link-dead timeout is the backstop.

## What it does not cover

Three parts of the node notice that the network has changed, and each
answers a different question:

| Question | Noticed by |
| --- | --- |
| Can this transport hold a socket? | [Interface presence](fips-transport-layer.md#interface-presence) |
| Does this path still carry traffic? | [Path probes](fips-multi-path-switchover.md#liveness) |
| Does the route to this peer start elsewhere? | Network change detection |

A default route that moves between two interfaces which both stay up
is a change only the third one sees. A network that fails without any
route changing, such as a dead access point behind a switch, is one
only the probes see.

The detector is not part of the node's
[health](fips-node-lifecycle.md#health-is-a-level). If it stops, the
node recovers from a network change more slowly, and nothing else
changes.

## See also

- [push-network-changes-from-an-embedder.md](../how-to/push-network-changes-from-an-embedder.md):
  wake the detector from an Android or iOS app
- [fips-multi-path-switchover.md](fips-multi-path-switchover.md): how
  a link with more than one path moves between them
