# crates/fips/src/node/lifecycle

Bringing the node up and down, and the I/O that starts new links: `start`,
`stop`, the graceful drain, the outbound dial, the discovery polls that
feed the peering reconciler, and the control API's `connect` and
`disconnect`. The module is `node::lifecycle`, declared `pub(crate)` in
`../mod.rs`; most of what it adds are `impl Node` methods, several of them
the crate's public API (`Node::start`, `Node::stop`,
`Node::finish_shutdown`, `Node::update_peers`,
`Node::adopt_established_traversal`).

## The supervisor split

What to bring up, what to tear down and in which order is decided by
`SupervisorFsm` in `supervisor.rs`, a synchronous `step(Event) ->
Vec<Action>` machine that reads no clock and performs no I/O. `mod.rs` is
its driver: it performs each `SpawnChild` or `StopChild` the machine names
and reports the result back as an `Event`. The driver reaches the machine
and the published `NodeState` through `Supervisor`, whose two fields are
private: `plan` begins a start, a stop or a drain, or ends a drain's window,
and returns the actions; `note` reports what became of a child and returns
the health that resolved, if any, publishing nothing; and `publish` is the one
write of the state. The machine's children are the
substrate the node's health is judged against: each transport (by id), the
encrypt and decrypt worker pools, Nostr rendezvous, mDNS, the TUN device
and the DNS responder.

- **Health.** When start-up's pending set empties, the machine resolves
  health once: no transport up is `Failed` (fatal); at least one transport
  up but a configured optional child failed or absent is `Degraded`;
  everything configured up is `Full`. While the node runs it resolves health
  again on each child exit and presence edge, in a method of its own: no
  transport left is `Faulted` and never `Failed`, and the machine stays in
  its running state, so the node still sends, serves the sessions that
  something other than the ended task receives for, and can be
  stopped and drained. `Faulted` changes only what an operator is told, and
  stays until a restart, since nothing puts an exited transport back. A child that was not configured never
  counts, and worker-pool losses are `Degraded` at most. The machine
  carries this fork to the driver as `Action::PublishState`; the other
  transitions of the published `NodeState` (`Starting`, `Draining`,
  `Stopping`, `Stopped`) are the driver's own. A start keeps the last health
  its children and their interfaces resolve and publishes it once, at its
  end; a child's exit and a presence edge at runtime publish at once.
- **Degraded is a level.** An interface-bound transport may come up
  absent and bind later, or unbind and rebind at runtime;
  `Event::ChildAbsent` and `Event::ChildPresent` move it in and out of a
  reversible set, and health is recomputed on every transition in both
  directions. An absent transport still counts as up, so a node that boots
  before its interface waits rather than failing, and one whose only
  interface goes is `Degraded` and not `Faulted`. There is no restart
  action: rebinding belongs to the transport's own binder task.
- **Shutdown.** `stop` tears down at once: it seeds the machine at `Running`
  from the children observed present (`reconstruct_supervised_up`) and executes
  the teardown plan (`execute_teardown`: DNS, the shutdown `Disconnect` to
  every peer, Nostr, mDNS, transports by ascending id, the packet channels,
  then TUN, and last the UDP sockets). The peers stay in the table across a
  stop, so what they hold that a later start needs, as their connected sockets
  hold the listen port, is let go here. A send still queued on an encrypt
  worker holds the listen socket too, and a removed peer's connected socket, so
  the teardown waits on the sockets `Transports` watches, the sockets
  themselves, and not on what the node still refers to. The graceful path is
  `enter_drain`, called by the receive loop when its shutdown signal fires: it
  publishes `Draining`, broadcasts one `Disconnect`, and clears the peering
  retry schedule; the receive loop owns the bounded wait, and `finish_shutdown`
  then runs the same teardown without broadcasting again.
- **Outside the child set.** The netmon detector (`../netmon/`) is
  spawned after bring-up and aborted at teardown, like the runtime
  child-liveness monitor, and is not a `Child`: its death slows recovery
  without making the node unhealthy, so it has no place in the start plan,
  the teardown order or the health policy.

## Files

- `mod.rs`: the driver. `start` (channels, transports, the supervised
  bring-up, the netmon detector), with one method per child that starts it,
  logs what came of it and returns the event for the machine
  (`start_transport`, `start_encrypt`, `start_decrypt`, `start_nostr`,
  `start_mdns`, `start_tun`, `start_dns`); `stop`, `enter_drain`,
  `finish_shutdown` and `execute_teardown`, which stops each child of its plan
  with `stop_child`. The steps between two children, such as the peers'
  connection and the adapter's attach, are in `start` and `execute_teardown`
  themselves; `drain_transport_presence`, which turns
  interface presence edges into machine events; `poll_transport_exits`, which
  the tick calls to report each transport whose listening task has ended by
  itself as an exited child, logging one line for it; the outbound dial
  (`initiate_peer_connections`, `initiate_peer_connection`,
  `initiate_connection` and `initiate_connection_from`, which starts an
  identified connection-oriented dial through `open_dial` in
  `../dataplane/establish.rs` and sends an identified connectionless
  dial's msg1 with `send_dial`; `poll_pending_connects`, which finishes a
  connection-oriented dial once its connect resolves, with `send_dial` for
  an identified leg and `start_handshake` for an anonymous one; and
  `start_handshake`, the inline dial of anonymous discovery, whose
  identity is learned from the XX msg2); the gate an anonymous beacon
  meets before it is dialled (`beacon_link_busy`, `beacon_peer`); the
  discovery polls the receive loop's tick calls
  (`poll_transport_discovery`, `poll_nostr_rendezvous`,
  `poll_lan_rendezvous`, the overlay sweep), each of which builds the
  reconciler's inputs and carries out its `PeeringAction`s; the input
  builders (`build_peering_policy`, `observe_peering`,
  `build_peering_budget`) and the limit constants they use;
  `update_peers`; `api_connect` and `api_disconnect`; and
  `adopt_traversal`, the hand-over of a hole-punched UDP path
  (`../handoff.rs`), which `poll_nostr_rendezvous` calls also for a peer
  being dialled in another way, and the public
  `adopt_established_traversal`, for a rendezvous outside the node, which
  refuses such a peer.
- `supervisor.rs`: `SupervisorFsm` with its `Child`, `Event`, `Action`,
  `Health`, `FailReason` and `SupState`, and `Supervisor`, the node's
  `supervisor` field: the published `NodeState` and the machine. Its module
  doc describes the bring-up and teardown order, the bounded drain, the health
  policy and interface presence. The Nostr and mDNS rendezvous, the transports with the
  UDP sockets a teardown waits on, the sender an embedder armed for the UDP
  listen sockets, the worker pools, the IPv6 adapter's handles
  and link, the packet channel, the channels the children report their exits
  and presence on, and the netmon receiver and task are in `../runtime/`. A
  start fills it; a teardown takes the Nostr engine, the mDNS handle, the
  transports and the watched sockets, drops the packet channel, the adapter's
  link and the netmon receiver and task, leaves the exit and presence channels
  for the next start to replace, and leaves the pools running. The tests drive
  synthetic event sequences: an inline `mod tests` block, and
  `tests/supervisor.rs` for a running node whose transports exit.
- `workers.rs`: what a crypto worker pool that started short, or lost
  workers since, means for the node. `pool_start` keeps a pool with any
  live worker and reports its child up only if every worker started;
  `poll_worker_liveness`, run on the tick, reports each further loss as
  the child exiting. Nothing restarts a worker. The pools are held, and
  built, in `../runtime/pools.rs`; what this installs and logs is decided
  here. A start that runs no decrypt workers drops the pool an earlier one
  left. Unix only in effect: off Unix the pools are never started.
  `frames_to_encrypt`, `wait_for_decrypts` and `next_opened`, in test builds
  only, let a node test count what the encrypt pool took, wait for the
  decrypt pool and take what it opened without naming the fields that hold
  them. Its tests are an inline block.
- `tests/`: unit tests of these files, kept out of the sources.

The peering decisions the discovery polls feed are in `../peering/`; the
receive loop that calls the polls on its tick is `../dataplane/rx_loop.rs`.
Node-level tests of this level's behaviour are in `../tests/`, among them
`update_peers.rs` (the runtime peer list), `bootstrap.rs` (the traversal
hand-over), `second_start.rs` (a node stopped and started again), `health.rs`
(which health a start publishes, and what a teardown forgets), `order.rs` (the
order of a start, a stop and a drain, the writes of the state included) and
`unit.rs`.

## Rules for this level

- The machine authors the order of every spawn and teardown; the driver
  does not reorder children itself. The drain and the immediate stop share
  one teardown author, so the order is defined once.
- The machine stays sans-IO: time and outcomes enter only as `Event`s.
- A stop and a drain rebuild the machine from the children observed present
  (`Supervisor::seed`), so it forgets which had failed or were absent. A drain
  publishes `Draining` before it sends the `Disconnect`s, and a start with no
  transport publishes `Failed` before it tears down what did come up.
- A subsystem whose death should not change node health does not become a
  `Child`.
- New unit tests go in a file under `tests/`, not in a further inline
  block.
