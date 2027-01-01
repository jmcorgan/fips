# Node Lifecycle

How a node starts, what it does when part of it is missing, and how it
stops. The states as an operator sees them, with every cause of
`degraded` and the log line that names it, are in
[control-socket.md](../reference/control-socket.md#node-state). The
start-up log is in [cli-fips.md](../reference/cli-fips.md#start-up-log).

```text
created ──> starting ──> running <──> degraded ──> faulted
                │             │           │           │
                v             └───────────┼───────────┘
             failed                       v
                                      draining ──> stopping ──> stopped
```

## The supervisor

A node is made of parts that can fail one at a time: each configured
transport, two pools of crypto worker threads (on Unix), Nostr
rendezvous, LAN rendezvous, the TUN device and the DNS responder. One
supervisor owns the list. It decides what to start, in what order,
what the node's health is, and in what order to take things down.

The supervisor only decides. It is told that a part came up, failed,
ended, or lost its interface, and it answers with what to do. Other
code does the work and reports back. This is the same split the
protocol core uses (see
[fips-core.md](fips-core.md#decisions-without-io)), and for the same
reason: any order of failures can be tested without a real failure.

Some things run beside the node without being on the list, such as the
[network change detector](fips-network-change.md). Losing it makes the
node slower to recover from a network change, not unhealthy, so it
does not count towards health.

## Starting

The parts start in one fixed order: transports, crypto workers, Nostr,
LAN rendezvous, then the TUN and DNS. The node dials its configured
peers just before the TUN and DNS, so handshakes are already under way
when the first packet from the host arrives.

A part that fails to start does not stop the rest. The failure is
logged and counted, and start-up goes on. When every part has either
come up or failed, the node settles on one of three outcomes:

| Outcome | When |
| --- | --- |
| `running` | Everything configured came up, no required interface is missing |
| `degraded` | A transport came up; something else failed or is missing |
| `failed` | No transport came up |

Only the last is fatal. A node without a transport can reach nobody,
so whatever did start is taken down again and the daemon exits. With
one transport it can still do its main job, and a node that serves
without DNS is more use than one that is not there.

A part that is not configured never counts. A node with the TUN turned
off is not degraded for lacking one.

An interface that is missing is not a failure. A transport bound to it
starts, waits, and counts as up, so a node that boots before its Wi-Fi
interface exists waits for it and does not exit. See
[Interface Presence](fips-transport-layer.md#interface-presence).

## Health is a level

`degraded` means that something is missing now, not that something
went wrong at some point since the node started. Health is worked out
again at every change, in both directions.

That needs two kinds of cause, kept apart:

- **Missing.** A transport's interface is absent. This can end by
  itself, and when it does the cause is removed.
- **Failed.** A part did not start, or ended while the node ran. The
  node does not start it again, so the cause stays until the node
  restarts.

A node that is degraded for one missing interface returns to `running`
when the interface does. One that also lost its DNS responder stays
`degraded`.

An alarm can therefore watch the state itself. A `degraded` that
clears was a missing interface; one that stays needs a person.

### When no transport listens

Each transport that takes new links does so in a task of its own.
Such a task only ends by itself when something is wrong in the daemon.
Once a second the node looks at those of its configured transports,
and one whose task has ended counts as failed. With another transport
left the node is `degraded`.
With none it is `faulted`, straight from `running` if that was its only
one: no new session can come in, and it stays so until the daemon
restarts.

A `faulted` node is not a failed one. It still sends, and some of its
sessions go on, those over a TCP connection among them. So it does
everything it did before and can be stopped with a drain; only the
state it reports changes. A transport that waits for its interface is
listening as far as this goes, and a node whose only transport waits is
`degraded`.

### Nothing is restarted

The supervisor has no restart action. A missing interface is the one
fault that is expected to pass, and the transport that waits for it
also rebinds it, next to the socket it manages. A second mechanism
trying the same thing would only race it. For everything else the node
says what is wrong and leaves the restart to the operator or the
service manager.

### Crypto workers

On Unix, packets are encrypted and decrypted on worker threads, by
default one of each kind for each CPU. They are there for speed. The
main loop can do the same work, and on Windows it always does. So a
pool that starts short, or a worker that dies later, makes the node
`degraded` and never `failed`.

The two pools do not lose the same thing:

- **An encrypt worker** holds nothing. Packets that would have gone to
  it are encrypted on the main loop.
- **A decrypt worker** holds the receiving side of the links assigned
  to it. If it dies, what arrives on those links is dropped until each
  link rekeys or is set up again. Links that would have gone to it
  after that are decrypted on the main loop.

## Stopping

A stop has two parts: a short drain while the node still runs, and
then the teardown.

### The drain

When the daemon is asked to stop, it sends every peer a Disconnect and
goes on running for up to `node.drain_timeout_secs`, 2 seconds by
default. A peer that gets the Disconnect removes the link at once and
uses its other routes, where silence would have cost it the whole
link-dead timeout.

While it drains, the node still handles what arrives, so frames
already on their way are delivered or forwarded. It starts no dials of
its own, neither to the peers it has just let go nor to new ones it
discovers.

The drain ends early when no peers are left. Peers do not answer a
Disconnect, so a node with live links normally waits the whole time,
and one with none stops at once. A service manager's stop timeout has
to be longer than the drain, or the node is killed part way through.

### The teardown

The parts go down in one fixed order: DNS, Nostr, LAN rendezvous, the
transports, then the TUN. A failed start is taken down by the same
steps, so the order is defined once.

Last, the node waits up to a second for its UDP sockets to close,
because a socket still open would keep the port from the next start.

### For an embedder

Code that runs a node through the library can stop it either way. With
the drain, it gives the receive loop a future to stop on and calls
`finish_shutdown` when the loop returns. `Node::stop()` skips the
drain: it sends the Disconnects and takes the node down at once.

A node that has stopped can be started again. One whose start failed
cannot, and has to be built anew.

One start that fails is not taken down: when `start()` refuses because the
IPv6 adapter's port is granted to a program of the native API, the
transports that had come up stay up. Drop the node to free their ports
before building another.

## See also

- [Find out why a node is degraded or faulted](../how-to/diagnose-reachability.md#find-out-why-a-node-is-degraded-or-faulted)
- [cli-fips.md](../reference/cli-fips.md#exit-codes): exit codes, and a
  stop that arrives during start-up
