# testing/node-test-groups

Data and fixture tests for `testing/check-node-test-groups.py`, the guard that
keeps the node test groups in `.config/nextest.toml` in step with the source.

nextest runs each test in its own process, so it keeps tests apart with test
groups rather than locks. Three groups run their tests one at a time, and
beside each other:

- `node-large` holds the tests that take `lock_large_network_test()`, the
  100-node tests.
- `node-synthetic` holds the test modules under `crates/fips/src/node/tests/` that open a
  real socket, directly or through a helper.
- `node-settle` holds two such modules, `settle` and `path_control`, whose
  sockets are of a narrower kind (below), so they need not wait for
  `node-synthetic`'s tests.

Every other node test runs in parallel. The guard recomputes the memberships
from the source and fails when a socket module or a lock holder is outside its
group, so a new socket test cannot land outside the group unnoticed. Its
docstring states what counts as a socket use, how calls are resolved, the two
filter shapes it accepts, and its exit codes (0 pass, 1 finding, 2 cannot
check).

## node-settle

`node-synthetic` is serial because under load the loopback stack can drop a
lone one-shot msg1 while another socket test floods it, and because a started
node binds the control socket's shared default path. `node-settle` runs beside
it, so its modules may reach only sockets that do neither. The guard lists
them in `SETTLE_MODULES`, and allows there without an entry only these kinds
(`SETTLE_KINDS`): `TcpTransport` and `TcpListener` (TCP on 127.0.0.1),
`open_connected_fd` and `ConnectedPeerSocket` (connected UDP sockets aimed at
the discard port, which carry no handshake), and `EthernetTransport` (on an
interface no host has).

Unlike the group check, which stops at a function's first socket use, this
check collects every kind a settle or path_control function uses itself, and
every kind each flagged callee outside those two modules reaches,
transitively. It fails when:

- such a function uses another kind (a `UdpTransport`, a `UdpSocket`, another
  `start()` or receive loop) without a `[[settle_allow]]` entry for it;
- such a function calls a flagged function outside the two modules with no
  entry naming that callee in `via`, even when the callee reaches only allowed
  kinds;
- a callee named in `via` reaches a kind the entry does not list;
- a module other than the two is named in `node-settle`'s filter (a module
  joins the group only by an edit to `SETTLE_MODULES` that states its
  traffic);
- `node-settle` is not `max-threads = 1`; a missing group or a missing
  override in either profile is exit 2.

A `[[settle_allow]]` entry in `exemptions.toml` names the function (`fn`, in
`settle` or `path_control`), the primitives it may reach (`kinds`), the outside
callee it reaches them through (`via`, left out for the function's own uses),
and a `reason` saying why the traffic is safe beside `node-synthetic`. An entry
without a reason, with an unknown kind, or for a function outside the two
modules exits 2; one naming a function this branch lacks is a note.

The guard's `--survey` lists every call from the two modules to a socket helper
outside them, under `node-settle calls to socket helpers outside it`.

## How calls are resolved

A `Type::method(` call means the method of a type of that name in the
caller's own file module when that module has one, and only otherwise every
scanned type of the name. Types are known by their last path segment, so
without this two modules each defining a `Rig` would flag each other's tests:
`settle::rekey_cross` and `path_load` were once flagged through
`silent_backoff::Rig::new`, though each defines its own `Rig`. A module that
imports another's type (`silent_replay` uses `silent_backoff`'s `Rig`) still
reaches it, since it defines none of its own.

The guard also reads the per-test limits in the same file. Each profile's
`slow-timeout`, and every override's that sets one, must carry
`terminate-after`; without it a hung test runs until the job's timeout cancels
the job, and no result names the test. `limit-lost.case` shows this firing.

It also checks the pinned nextest version: `nextest-version.required` in the
same file must equal the version of every `tool: nextest@<ver>` install step
under `.github/workflows`, and an unpinned install is a finding.
`nextest-pin-mismatch.case` and `nextest-unpinned.case` show this firing.

## The `--serial-groups` mode

`check-node-test-groups.py --serial-groups` checks nothing. The mutation lane
(`testing/mutations/run.sh`) uses it to run its tests several at a time
without putting two tests side by side that nextest keeps apart. It reads
`<package><TAB><test>` lines on stdin and prints, for each in order,
`<group><TAB><max-threads>` for the first test-group override of the default
profile that matches (nextest takes the first), or `-<TAB>0` for none, with
the number of lines in each group on stderr. It matches with the guard's own
filter parser, so the filters are read in one place. It exits 2 on a config
it cannot parse, a malformed line, a group whose `max-threads` is not a
positive integer, or a socket group (every group the default profile's
overrides name but `node-large`) that matches none of the lines, so a lane
whose filters stopped matching cannot run those tests side by side.
`node-large` is not required: no mutation line takes the large lock. Its
cases are in `testing/mutations/pool-test.sh` (case l), since the lane is its
one consumer.

## Files

- `exemptions.toml`: `[[exempt]]` entries for primitive uses that open no
  socket, one per function and primitive, each with its reason; then the
  `[[settle_allow]]` entries described above. The guard reads it from here by
  default. One file serves `maint`, `master` and `next`, so an entry naming a
  function a branch lacks is reported as a note, not a failure.
- `test.sh`: the fixture runner. It runs from local CI's guards
  (`run_node_test_groups` in `testing/ci-local.sh`) and from the ci-parity job
  in `.github/workflows/ci.yml`; the two are kept in step by hand.
- `base.fixture`: a small tree that must pass. It is one file holding several:
  after its header, each `=== <path>` line starts a file at that path. Its
  modules cover each way a test can reach a socket (directly, through an
  aliased import, two helpers away, through a `crates/fips/src/testutil.rs` type, through a
  `#[path]` module, through a `mod.rs` helper that opens a connected UDP
  socket, through the rx loop's shutdown variant) and each way text only looks
  like one (comments, strings, raw strings, a `Vec`'s `.drain(`), and a BLE
  transport over the in-process mock radio, which opens no socket. Its
  `settle` directory module and `path_control` are in `node-settle`: between
  them they use each kind that group allows, and `settle` holds a started pair
  and a call to an outside UDP helper, each with its `[[settle_allow]]` entry.
- `ble-backend-outside.case`: two modules whose BLE transports run over a
  real radio backend (`BluerIo`, `RadioIo`) are outside node-synthetic. A BLE
  transport is flagged only by its backend: in a test build
  `DefaultBleTransport` runs over `MockBleIo`, which opens no socket.
- `*.case`: one case each, in the same format. The runner writes a case's files
  over a copy of the base tree. The header's `#` lines say what the case
  breaks; `expect exit N` is the status the guard must return, and each
  `expect <text>` or `expect-absent <text>` is a string its output must or must
  not contain, so a case that fails for the wrong reason fails the runner.
- The three `nested-*.case` files cover a directory module (`nested/mod.rs`
  declaring `nested/inner.rs`), whose tests are named
  `node::tests::nested::inner::<fn>` and which belongs to the group under its
  top-level name `nested`:
  - `nested-module-listed.case`: the nested file opens a socket and holds the
    large lock, the module is listed in both groups, and the guard passes.
  - `nested-socket-module-outside.case`: the nested file opens a socket itself
    and the module is outside node-synthetic.
  - `nested-helper-socket-module-outside.case`: the nested file reaches a
    socket only through another top-level module's helper, by
    `super::super::helpers::bound_transport`, and the module is outside
    node-synthetic.

- The `node-settle` cases, each breaking one rule above:
  - `settle-group-not-serial.case`: `node-settle` allows two threads.
  - `missing-settle-group.case`, `missing-settle-override.case`: the group,
    or its override in each profile, is gone (exit 2).
  - `other-module-in-settle-group.case`: `via_helper` is moved into
    `node-settle`.
  - `settle-in-socket-group.case`: `settle` is left in `node-synthetic`,
    whose filter matches first.
  - `settle-udp-transport.case`: a settle test opens its own UDP transport.
  - `settle-new-start.case`: a second settle test starts a node.
  - `settle-calls-outside-socket-helper.case`: `path_control` calls an
    outside TCP helper with no `via` entry; the kind alone is allowed, so
    only the call rule can catch it.
  - `settle-via-reaches-more.case`: the allowed outside helper also binds a
    UDP socket its entry does not list.
  - `settle-allow-without-reason.case`, `settle-allow-unknown-kind.case`: a
    malformed entry (exit 2).
  - `same-named-types.case`: three modules each define `Rig::new`; a settle
    helper is flagged through its own module's UDP one and not through
    another module's.
  - `inline-mod-rig.case`: two inline mods in one settle file, one defining
    a socket-free `Rig::new` and the other importing the outside UDP one; the
    second's call is flagged through the outside helper.

## Rules for changing it

- A new way for a test to reach a socket gets a primitive in the guard, a
  module in `base.fixture` that uses it, and a case that leaves that module out
  of the group.
- Each check the guard makes is shown to fire by a case. A change that removes
  a check, or makes one pass on input it cannot read, should turn a case red;
  if no case turns red, add one.
- The fixture trees are never compiled. They need only the text the guard
  reads, written as real code would be.
