# Security Reference

Consolidated security reference covering the nftables baseline, peer
ACL file format, cryptographic primitives, key material in memory,
rekey defaults, replay window, filesystem permissions, local control
clients, the native datagram API, the threat-resistance matrix, and
default network exposures per
transport. For the threat-model design and
rationale, see [../design/fips-security.md](../design/fips-security.md).
For the operator activation steps and drop-in recipes, see
[../how-to/enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md).

## nftables Baseline

The shipped baseline is `/etc/fips/fips.nft`. It defines a single
nftables table `inet fips` with two chains. Both match the mesh
interface through the define `fips_if`, set to `"fips0"` at the top of
the file. It must equal the daemon's `tun.name`: a node that renames its
TUN changes the define to match, or the chains police no traffic. The
`inbound` chain, hooked at `input`, is structured as follows:

| Step | Rule | Effect |
| ---- | ---- | ------ |
| 1 | `iifname != $fips_if return` | Match only traffic arriving on the mesh interface; everything else short-circuits. |
| 2 | `ct state established,related accept` | Allow conntrack replies and related ICMPv6 errors. |
| 3 | `icmpv6 type echo-request accept` | Allow IPv6 echo (ping6 reachability). |
| 4 | `include "/etc/fips/fips.d/*.nft"` | Splice in operator drop-ins (empty matches nothing). |
| 5 | `counter drop` | Default-deny everything else; counter increments on every drop. |

The `forward` chain, hooked at `forward`, sees fips-gateway's port
forwards to LAN hosts, which never reach `input`:

| Step | Rule | Effect |
| ---- | ---- | ------ |
| 1 | `iifname != $fips_if return` | Match only traffic arriving on the mesh interface. |
| 2 | `ct state established,related accept` | Allow packets of accepted connections. |
| 3 | `include "/etc/fips/fips.d/forward/*.nft"` | Splice in port-forward restrictions (a missing directory matches nothing). |
| 4 | `ct status dnat counter accept` | Accept the remaining port-forwarded connections; other traffic meets the chain's `accept` policy. |

Outbound from the mesh interface is unrestricted. The baseline is a
documented configuration file: operator edits to `/etc/fips/fips.nft`
are preserved across upgrades, except on NixOS, whose module loads the
packaged file; see
[fips-security.md](../design/fips-security.md#the-default-deny-baseline).

On Linux the daemon checks the loaded `inet fips` table each time it
brings its TUN up. When the table's `fips_if` names another interface, it
logs a warning on the `fips::control::firewall_state` target naming both,
saying that listeners on the TUN are reachable from the mesh. The
listening panel of `fipstop`, and the adapter's `show_listening_sockets`
answer it reads, then report the TUN as though no firewall were loaded. They
report it the same way, with no warning, when the first rule of the table's
`inbound` chain that returns or matches on the input interface is anything
other than `iifname != "<name>" return` with one literal name (a set, a
wildcard or `iif`, say), since which interfaces such a rule polices is not
read. No warning is given when no `inet fips` table is loaded.

The systemd unit is `fips-firewall.service` (oneshot). It is **not**
enabled by default; activation is an explicit operator gesture
documented in
[../how-to/enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md).

On OpenWrt the package loads no `inet fips` table. Its setup puts
`fips0` in a fw4 firewall zone of its own, `fips`, which rejects new
inbound connections except ping and gateway port forwards, and is on
by default. fipstop's listener panel and the `show_listening_sockets`
query see that the zone holds the TUN, so they report an active
firewall and show every listener as `unknown`: the zone's rules are
not read. `nft list chain inet fw4 input_fips` shows them.

## Drop-In File Format

Operator extensions live under `/etc/fips/fips.d/` with the `.nft`
suffix. Each file is included inline into the `inbound` chain at the
marked point and may contain any nftables rule lines valid in that
context.

Naming convention: `<purpose>-from-<source>.nft` keeps drop-ins easy
to scan. Examples shipped in the design discussion:

- `ssh-from-bastion.nft` — accept TCP/22 from a single mesh-node address
- `http-from-cluster.nft` — accept TCP/80 from a `/64` mesh-address prefix
- `dns-public.nft` — accept UDP/53 and TCP/53 from any mesh node
- `git-from-trusted.nft` — accept TCP/9418 from a set of mesh-node addresses

Port-forward restrictions live under `/etc/fips/fips.d/forward/`, also
with the `.nft` suffix, and are included into the `forward` chain. They
match a forward's target address and port, not its `listen_port`; see
[../how-to/deploy-gateway.md](../how-to/deploy-gateway.md#compose-with-the-mesh-firewall).

After editing, reload via
`sudo systemctl reload-or-restart fips-firewall.service` (or
equivalently `sudo nft -f /etc/fips/fips.nft` since the file is
idempotent).

## Cryptographic Primitives

| Component | Choice | Where Used |
| --------- | ------ | ---------- |
| Curve | secp256k1 | FMP IK, FSP XK, Schnorr signatures |
| Diffie-Hellman | ECDH on secp256k1 (x-only normalized) | Noise IK, Noise XK |
| AEAD | ChaCha20-Poly1305 | FMP link encryption, FSP session encryption |
| Hash | SHA-256 | NodeAddr derivation, Noise key schedule |
| Key derivation | HKDF-SHA256 | Noise key schedule |
| Signatures | secp256k1 Schnorr | TreeAnnounce, LookupResponse proof, Nostr adverts |
| Noise pattern (link) | `Noise_IK_secp256k1_ChaChaPoly_SHA256`, with the deviation below | FMP link layer (IK with epoch payload) |
| Noise pattern (session) | `Noise_XK_secp256k1_ChaChaPoly_SHA256`, with the deviation below | FSP session layer (XK with epoch payload) |

The curve, signatures and hash align with the Nostr cryptographic stack
(secp256k1, Schnorr, SHA-256). The AEAD is FIPS's own choice for Noise:
NIP-44, Nostr's encrypted messaging standard, uses ChaCha20 with
HMAC-SHA256 rather than ChaCha20-Poly1305.

### Deviation: Empty Associated Data in the Handshake AEAD

Both Noise patterns above deviate from the standard construction in one
respect. The handshake AEAD uses an empty associated-data field where
standard Noise `EncryptAndHash` uses the handshake hash `h`.

The choice was deliberate. Using secp256k1 rather than 25519 already put the
construction outside the curves the Noise specification names, and the
transcript hash bought no distinguishing value. The protocol name alone does
not set FIPS apart: Lightning's BOLT 8 uses the same
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. The two still do not interoperate.
FIPS hashes only the x coordinate of each DH result, sets no prologue and uses
empty handshake associated data; BOLT 8 hashes the compressed point, mixes the
prologue `lightning` into `h`, and uses `h` as the handshake AEAD's associated
data. Their first handshake messages also differ in size, 50 bytes for BOLT 8
against 33 for FIPS, and past that check the AEAD tag fails, so a BOLT 8 peer
is not confused with a FIPS peer.

That argument is about domain separation, and on those grounds it holds. It
does not cover transcript binding, which is the property actually absent.
Domain separation and DH binding survive through the chaining key `ck`, which
`mix_key` chains from `ck = h`, seeded from the protocol name in
`SymmetricState::initialize` (`crates/fips-core/src/noise/handshake.rs`). The handshake hash
`h` is maintained at every step and is never fed to the AEAD, so it binds
nothing.

## Key Material in Memory

The daemon clears the copies of secret material that its own code
holds once they are no longer needed: the node's long-term private
key when the identity is dropped, the static and ephemeral keypairs a
Noise handshake holds, the chaining key and handshake hash, the
per-message Diffie-Hellman results, the key-derivation outputs and the
two session keys derived from them, the bech32 and hex encodings of a
secret, and the configuration text, which in a file written for an
earlier release may still carry the removed `node.identity.nsec`.
The SHA-256 state that hashes
each Diffie-Hellman result and the HMAC states inside HKDF clear
themselves on drop, through the opt-in `zeroize` features of `sha2`
and `hmac`, which the daemon turns on. A completed session keeps its
own copy of the handshake hash and does not clear it, on purpose:
nothing derives a key from it, and the session hands it out to any
caller.

Each erase is a volatile write, and the optimiser does not remove a
volatile write as a dead store. `secp256k1`'s erase follows the write
with a compiler fence, and `zeroize`'s with an optimisation barrier (an
empty `asm!` block on x86_64); those limit how the compiler may reorder
code around the write, but it is the volatile write that keeps the
store. This was checked against generated code rather than assumed: in
an x86_64 release build (Rust 1.94.1, `secp256k1` 0.30.0, `zeroize`
1.9.0), every erase in the Noise handshake and identity code that is
linked into the daemon is present as stores in the machine code.

An erase reaches only the place it is called on. What it does not
reach:

- **Copies left by moves.** Moving a value copies its bytes and leaves
  the old bytes where they were. A handshake state is built on the
  stack and moved several times between being created and being
  dropped. Each of those moves leaves behind, in a stack frame that is
  no longer in use, a copy of the node's long-term private key and,
  once the handshake has started, of its ephemeral key and chaining
  key. Three moves out of the slots on a connection's handshake entry
  are cleared: when a completed handshake leaves the slot that held it,
  when a session is taken out of its slot for a rekey, and when the
  whole handshake state leaves the entry because the connection is
  promoted to an active peer, resolved as one side of a
  cross-connection, or reaped as stale. In each case the slot is
  overwritten as the value leaves. Other moves are not.
- **Loading the identity from a secret string.** Building the node's
  identity from its key file leaves
  copies of the private key, among them a whole intermediate identity,
  in that constructor's stack frame, and they are not cleared.
- **Registers and spilled temporaries**, which no code in the daemon
  can name.
- **Library state.** The cipher keys cached inside `ring`'s
  `LessSafeKey` have no clearing route. The daemon cannot clear the
  internal temporaries of the `libsecp256k1` C library either; the
  library clears some of its own, such as the nonce and secret scalar
  used in signing, on a best-effort basis.

Clearing therefore shortens how long secret material stays in memory
and removes it from the places the daemon's own code keeps it; it does
not guarantee that a secret is gone from the process. Reading what
remains requires access to the daemon's memory, or to a core dump or
swap image of it.

## Rekey Defaults

Both link-layer and session-layer Noise sessions rekey under one of
two triggers, configurable under `node.rekey.*`:

| Parameter | Default | Description |
| --------- | ------- | ----------- |
| `after_secs` | `120` | Time-based rekey threshold. |
| `after_messages` | `65536` | Message-count rekey threshold. |

In addition to the configurable triggers, the daemon retains the old
keys after each cutover so in-flight packets encrypted under them still
decrypt. A link and a session each keep them for 10 seconds after the
first message showing the peer has moved to the new keys, and at most
120 seconds after the cutover; messages under the old keys do not extend
that. Rekey rotates the Noise key schedule and, on a link, the session
indices.

## Replay Window

Both layers use explicit per-packet counters with a sliding bitmap
window for replay protection. The bitmap is **8192 entries** at both
layers — large enough to accommodate UDP reordering and packet loss
without false-positive replay rejection. Counters older than the
window are rejected. The same `ReplayWindow` and
`decrypt_with_replay_check()` implementation is used at both the FMP
and FSP layers.

## Peer ACL

Mesh-level ACL files `peers.allow` and `peers.deny`, in `/etc/fips/`
on Linux and other Unix, `/usr/local/etc/fips/` on macOS and FreeBSD
and `C:\ProgramData\fips\` on Windows, give the operator
allowlist/blocklist control over which npubs may complete the FMP
Noise IK link handshake.

On Windows, v0.5.1 and earlier read both files from `\etc\fips\`,
where any local user can create files, and releases up to v0.5.x still
read one left there while it was missing from `C:\ProgramData\fips\`.
From v0.6.0 only `C:\ProgramData\fips\` is read: a list left in
`\etc\fips\` is not applied, and the daemon warns about it at start.
`install-service.ps1` creates both files empty in
`C:\ProgramData\fips\`, and stops without installing when it finds
either file in `\etc\fips\` on the system drive with no copy in
`C:\ProgramData\fips\`, so that the old list is reviewed and moved or
deleted rather than silently dropped.

File format:

- One entry per line. An entry is either a bech32 `npub1...`,
  an alias defined in `/etc/fips/hosts`, or the literal `ALL`
  wildcard (case-insensitive).
- Lines beginning with `#` are comments.
- Blank lines are ignored.

Evaluation order (first match wins, default-allow on no match):

1. `peers.allow` — if the peer matches an entry here (or `ALL` is
   in `peers.allow`), the handshake is admitted, regardless of any
   `peers.deny` entry.
2. `peers.deny` — if the peer matches an entry here (or `ALL` is
   in `peers.deny`), the handshake is refused.
3. Otherwise the peer is admitted.

`peers.allow` is **not** an exclusive gate on its own: an unlisted
peer falls through to step 3 and is admitted unless it appears in
`peers.deny`. To turn `peers.allow` into a strict allowlist, place
`ALL` in `peers.deny` so every unlisted peer is rejected at step 2.

The `ALL` wildcard makes the operator's posture explicit:

- `ALL` in `peers.allow` admits every peer (same effect as the
  default-allow behavior, but documented in the file).
- `ALL` in `peers.deny` blocks every peer except those listed in
  `peers.allow` — the "allowlist-strict" posture.

In practice this collapses to a few common postures:

- **Default-allow with denylist**: leave `peers.allow` empty;
  populate `peers.deny`. All npubs may peer except those listed.
- **Allowlist-strict**: populate `peers.allow` and put `ALL`
  in `peers.deny`. Only the listed npubs may peer; everyone else
  is rejected at step 2.

A populated `peers.allow` with an empty `peers.deny` is not a
strict allowlist — it is equivalent to default-allow plus an
explicit "always-admit" set. The strict variant requires `ALL`
in `peers.deny`.

Aliases are resolved through `/etc/fips/hosts` at file-load
time. If `peers.allow` lists `peer-host` and `/etc/fips/hosts`
maps `peer-host` to a specific npub, that npub is admitted. If
`peer-host` is later remapped to a different npub, the ACL
re-resolves on the next mtime change. Operators should be aware
that ACL semantics follow the `hosts`-file aliasing, not just
the literal npubs visible in the file.

Both files are reloaded automatically when their mtime changes
— no daemon restart or signal is needed. ACL evaluation runs
after msg1 decryption but before any further peer-state
mutation; rate-limited msg1s never reach the ACL.

## Filesystem Permissions

| Path | Owner | Mode | Purpose |
| ---- | ----- | ---- | ------- |
| `/etc/fips/fips.key` | root:root | `0600` | Persistent identity private key (sensitive). |
| `/etc/fips/fips.pub` | root:root | `0644` | Public key (npub). |
| `/etc/fips/fips.yaml` | root:root | `0600` | Daemon configuration (seeded by `postinst` from `/usr/share/fips/fips.yaml.example`; not a conffile). |
| `/etc/fips/fips.nft` | root:root | `0644` | nftables baseline (dpkg conffile). |
| `/etc/fips/fips.d/` | root:root | `0755` | Operator drop-in directory. |
| `/etc/fips/hosts` | root:root | `0644` | Optional hostname → npub map (dpkg conffile). |
| `/etc/fips/peers.allow` | root:root | `0644` | Optional peer allowlist. |
| `/etc/fips/peers.deny` | root:root | `0644` | Optional peer denylist. |
| `/run/fips/control.sock` | root:fips | `0770` | Control socket (members of `fips` group can use `fipsctl`). |
| `/run/fips/control-ipv6tun.sock` | root:fips | `0770` | IPv6 adapter status socket, beside the control socket while the control socket is enabled (TUN state and name, IPv6 MTU, packets dropped toward the host, listening sockets). |
| `/run/fips/api.sock` | root:fips | `0770` | Native datagram API socket, when `node.native_api.enabled` is set (experimental; absent otherwise). |
| `/run/fips/` | root:fips | `0750` | Socket parent directory. |

The `/etc/fips/` paths are the Linux ones. macOS and FreeBSD use
`/usr/local/etc/fips/`; the Windows service keeps the key, config,
hosts and ACL files in `C:\ProgramData\fips\`, which
`install-service.ps1` restricts to SYSTEM and Administrators.

On Windows the IPv6 adapter's status socket is a TCP port on
`127.0.0.1`, the control port plus 2 (`21212` by default), and any local
user can connect to it, as to the control port.

Adding a user to the `fips` group grants `fipsctl` access without
requiring root. The daemon `chown`s the control socket and its parent
directory at bind time, and does the same for the native API socket when
that is enabled.

On a host with no `fips` group, or where the daemon may not give a socket to
it, that socket (the gateway's `/run/fips/gateway.sock` included) has mode
`0700` instead of `0770`: only the daemon's own user and root can open it.
Members of the daemon's own primary group cannot. The packages create the
group, except on OpenWrt; a source build and `cargo install` do not.

## Local Control Clients

`fipsctl` and `fipstop` reach the daemon through its control socket and
the IPv6 adapter's status socket beside it, and `fipstop` also reaches
`fips-gateway` through the gateway socket. Three rules keep another local
account from standing in for the daemon.

**Root uses the private directory only.** Unless `node.control.socket_path`
or the client's `-s` option names a path, which is used as given, a process
running as root, daemon or client, uses `/run/fips/control.sock`, or
`/var/run/fips/control.sock` on macOS and FreeBSD when `/run/fips` is
absent, and the daemon creates the directory when it binds. It never falls
back to `$XDG_RUNTIME_DIR` or `/tmp`, where another account could bind the
socket first. Any other process does fall back to them, last to
`/tmp/fips-control.sock`, which is what the owner check below covers. A
daemon does not take over a socket another process is listening on: it
logs a warning that the socket is already in use and runs without a
control socket.

**Owner check.** Before sending anything, both clients ask the kernel for
the uid of the process serving the socket (`SO_PEERCRED` on Linux,
`getpeereid` on macOS and FreeBSD) and talk only to root, to the user
running the client, or to the `fips` account. Any other server is refused,
whatever its groups, since a member of group `fips` can bind a socket in a
group-writable directory. The error names the path and the server's uid
and says nothing was sent. The uid is read from the connected socket, so
the path cannot be swapped between the check and its use, and the check
applies to a path given with `-s` as well. A client in a user namespace
that does not map the daemon's uid, such as a rootless container reaching
the host's socket through a bind mount, is given the overflow uid (usually
65534) and refuses the daemon.

**Reply text.** `fipsctl` replaces each control character in every string
of a reply, object keys included, with U+FFFD before printing it, so a
reply cannot drive the terminal.

On Windows the control socket and the adapter's status socket are TCP
ports on `127.0.0.1`. Neither client checks who is listening there, so a
client talks to whatever local process holds the port. `fipsctl` still
replaces control characters in the reply.

## Native Datagram API

**Experimental. Disabled by default** (`node.native_api.enabled`, default
`false`), and built on Linux, FreeBSD and macOS only. It is not a stable API
surface and not a reliability layer. Nor is it the application interface
planned for the next protocol version (v2), which is not yet designed. No
compatibility promise is made about it.

**Any user in the `fips` group can impersonate the node on the mesh.** The
API socket is created at mode `0770` owned by group `fips`, and that is the
entire authorization model. (With no `fips` group its mode is `0700`, for the
daemon's own user and root alone.) A process that can open it can:

- send datagrams under this node's identity to any peer it names, which
  peers authenticate as coming from this node;
- hold any port from 1024 upward and receive mesh traffic addressed to this
  node on it, including traffic another local program expected;
- do both without authenticating, without a capability check, and without
  any record beyond the daemon's own logs.

Group membership is therefore equivalent to possession of the node's
identity for the purpose of sending on the mesh. **On a node with the native
API enabled, treat membership of the `fips` group exactly as you would treat
`/etc/fips/fips.key`.** Grant it to the accounts that are trusted to speak as
the node and to no others, and review it before enabling the API on a shared
machine.

**Any node that can reach this one can open a flow to a held port.**
Nothing on the remote side is checked either: an arriving flow is accepted
from any node with a session to this one, limited only by the listener's
backlog, `max_flows` and one peer's quarter share of it. The `fips0` firewall
does not apply: native datagrams never pass through the TUN, in either
direction, so the `inet fips` nftables table neither filters nor counts them.
A program that serves only some nodes must check each flow's `peer_addr()` and
drop the rest.

**The file descriptor carries the grant, not the connection.** A setup call
hands the client a socket descriptor and the connection it was made on is then
closed; the flow or the held port lives until that descriptor is closed and
the daemon has let go of the copy it keeps while the descriptor is being
handed over. A descriptor is an ordinary kernel object, so it survives
`fork`, survives `exec` unless the client asked for it close-on-exec when it
received it, and can be handed to another process over `SCM_RIGHTS`. A
process holding one can send as this node on that flow, or receive on that
port, without ever opening the API socket and without being in the `fips`
group.
Nothing revokes a descriptor already handed out. Restarting the daemon closes
its own halves and ends every flow and listener at once, and that is the only
revocation there is.

Two consequences follow for `fipsctl` access. First, the `fips` group is
already the control-socket group, so enabling the native API silently
upgrades every existing `fipsctl` user from "can read node state and manage
peers" to "can send as the node". Second, an operator who wants the two
audiences separated must not enable the API on a node whose `fips` group has
been handed out for monitoring.

`node.native_api.debug_commands` (default `false`) is a second, independent
gate. It admits three commands (`inject`, `stats`, `arrive`) that exist for
the test harness: `arrive` makes the daemon dispatch a datagram as though a
peer had sent it, reaching any listener on this node under any peer identity
the caller names. Leave it off outside a test harness; a packaged node does
not enable it.

**A remote peer holding sessions under several keys can fill the node's flow
ceiling through a server that refuses flows by dropping them.** Until a
program first sends on a flow it accepted, the daemon keeps its own copy of
that flow's descriptor, so a flow accepted and dropped unanswered keeps its
slot against the node-wide `node.native_api.max_flows` until its listener is
dropped. One key's inbound flows, pending and accepted, are held to a quarter
of `max_flows`; an arrival past that share is dropped as
`peer flow limit reached` and counted in `drop_peer_share`. A single peer
opening flows from many source ports therefore stops at its share, but a peer
with sessions under four or more keys can still exhaust the ceiling, and
every other program on the node then gets `EMFILE` on `connect` and silently
loses arrivals on its listeners. The flows that make up a share stay pinned
until the listener is dropped. This is the accepted cost of keeping a flow
alive while its descriptor is on the way to the program; see
[../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md)
for what releases the daemon's copy.

The socket is local only. It is not reachable over the network, and nothing
about it changes the mesh's own authentication: a peer still verifies the
node's signature, which is precisely why a local caller that can send through
this socket is indistinguishable from the node itself.

See [configuration.md](configuration.md#native-datagram-api-nodenative_api)
for the key list and
[../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md)
for the client.

## Threat-Resistance Matrix

The link layer's threat-resistance matrix is consolidated here from
the FMP design document, together with the node's local threats (its
control socket, its config files and the native datagram API):

| Threat | Mitigation |
| ------ | ---------- |
| Connection exhaustion | Token-bucket rate limit + connection count limit |
| CPU exhaustion (msg1 flood) | Rate limit before crypto operations |
| Replay attacks | Counter-based nonces with sliding window (8192 entries) |
| State confusion | Strict handshake state machine validation |
| Spoofed encrypted packets | Index lookup + AEAD verification |
| Spoofed msg2 | Index lookup + Noise ephemeral key binding |
| Forged msg2 (anyone who saw msg1 can name its handshake, whose index msg1 carries in cleartext) | Each forged msg2 costs the dialling node one Diffie-Hellman operation, and none ends the attempt, so the genuine msg2 still completes it. On a first dial the number read is not limited, but only a forgery arriving on the transport the msg1 went out on is read; one from any other transport is discarded unread |
| Forged rekey msg2 spray | A link rekey reads at most 8 refused msg2s from anywhere. Past that it reads a msg2 only when it arrives on the peer's link and drops the rest unread, counted in the `off_link` handshake statistic. The genuine msg2 from the link is always read, and each rekey attempt starts its own count |
| Replayed msg1 from a peer's earlier run | Refused, with no answer, while the live peering has been heard from within the last 15 s, or, if it has never been heard from, while it is less than 1 s old. A live peering sends a heartbeat every 10 s by default (`node.heartbeat_interval_secs`), so a replay against one draws nothing. Also refused within 15 s of a restart or replacement that took down a peering that had been heard from. Each refusal is counted in the `bad_state` handshake statistic. Otherwise answered into a pending restart held beside the live peering, which replaces the peering only once the restart is proven: by a frame from the peer that authenticates under the restart's session, or, when the restart won the dial tie-break, by the msg2 answering this node's own dial at the restart's epoch. A copy from the pending restart's own address draws only the stored msg2, a copy from another address draws nothing, and at most eight distinct restart msg1s from one peer are answered within 15 s |
| Address spoofing | Cryptographic authority, not address-based |
| Session correlation | Index rotation on rekey |
| Inbound exposure on the mesh interface | Default-deny nftables baseline (operator opt-in), scoped by its `fips_if` define; on OpenWrt, the fw4 `fips` zone (on by default) |
| A mesh node sending an ICMPv6 error about this host's connection with another node | The IPv6 adapter delivers an ICMPv6 error (types 1 to 4) only when the packet it quotes went from this node to the error's sender. This holds with or without the nftables baseline, whose `related` rule would let the error through |
| Sybil identities | Discretionary peering + handshake rate limiting + optional peer ACL |
| Eclipse attack | Diverse peering across independent operators and transports |
| Unauthorized peer admission | Optional `peers.allow` and `peers.deny` lists, applied after msg1's DH reveals the initiator and before the link is registered, given a session index or answered with msg2; the msg1 rate limit bounds what refused initiators cost. `peers.allow` alone refuses no one: the strict posture needs `ALL` in `peers.deny` (see [Peer ACL](#peer-acl)) |
| A local account binding the control socket's path first (`/tmp/fips-control.sock` or an XDG directory, the fallbacks of a node not run as root) | A process running as root, daemon or client, never uses those fallbacks. A daemon does not take over a socket another process is listening on. See [Local Control Clients](#local-control-clients) |
| A local process posing as the daemon, to capture requests or write to the operator's terminal | `fipsctl` and `fipstop` read the server's uid before sending anything and refuse any account but root, their own and `fips`; `fipsctl` prints control characters in a reply as U+FFFD. Unix only: the Windows control port is TCP and has no owner check |
| A root daemon reading a config another account can write | Without `-c`, a process running as root reads only the system config, refuses one root does not own or that is group- or world-writable, and does not read user configs, `~/.fips.yaml` or `./fips.yaml`, warning about each it finds. A file given with `-c` is read as given (see [Search Paths](configuration.md#search-paths)) |
| One host taking every inbound TCP slot | `transports.tcp.max_inbound_per_source`: by default at most 8 inbound connections from one IPv4 address or one IPv6 /64, with refusals counted in `source_rejected` |
| A Tor or Nym peering tied to the node's clear addresses through multipath | A link keeps to the anonymity class of its first path (clear, Tor or Nym): no path over another class is made, whatever `node.path.*` or a transport's `role` says |
| Local impersonation via the native datagram API | API disabled by default; when enabled, `fips` group membership is the only gate and must be treated as key access. With no `fips` group only the daemon's own user and root can open the socket |

See [../design/fips-mesh-layer.md](../design/fips-mesh-layer.md) for
the unauthenticated-attack-surface analysis (only handshake msg1 is
reachable by unauthenticated parties), and
[../design/fips-mesh-operation.md](../design/fips-mesh-operation.md#privacy-considerations)
for the metadata-privacy model and the rejection of onion routing.

## Default Network Exposures by Transport

| Transport | Default Inbound | Default Bind | Opt-in |
| --------- | --------------- | ------------ | ------ |
| UDP | Listens on `0.0.0.0:2121` when a UDP instance is declared without `bind_addr`, unless `outbound_only` | `0.0.0.0:2121` by default | Declaring `transports.udp`; set `bind_addr` to narrow it or `outbound_only` to close it |
| TCP | None until `bind_addr` set | None — outbound-only without bind | Operator sets `transports.tcp.bind_addr` |
| Ethernet | Listens on configured interface (raw `AF_PACKET`) | EtherType 0x2121 on selected interface | Per-flag `listen`, `announce`, `auto_connect`, `accept_connections` |
| Tor | None until `directory_service` configured | `127.0.0.1:8443` (loopback only) | Operator sets `transports.tor.directory_service` and configures `HiddenServiceDir` in `torrc` |
| BLE | Off by default | n/a | Operator enables `transports.ble.*` |
| Nostr discovery | Off by default | n/a (relay client, not a listener) | Operator sets `node.rendezvous.nostr.enabled: true` |

The mesh-layer `fips0` interface is reachable from any mesh node that
can route to you, not only direct peers — your direct peers forward
traffic from any reachable mesh node onto your `fips0`. The
default-deny nftables baseline (operator opt-in) is the recommended
way to restrict inbound traffic on `fips0`. See
[../how-to/enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md).

## See also

- [../design/fips-security.md](../design/fips-security.md) — threat
  model and design rationale for the `fips0` baseline
- [../design/fips-mesh-layer.md](../design/fips-mesh-layer.md) — FMP
  link encryption, replay protection, rate limiting
- [../design/fips-session-layer.md](../design/fips-session-layer.md)
  — FSP end-to-end encryption, Noise XK, replay window
- [../how-to/enable-mesh-firewall.md](../how-to/enable-mesh-firewall.md)
  — operator activation and drop-in recipes
- [configuration.md](configuration.md) — full `node.rekey.*`,
  `node.rate_limit.*` parameter tables
- [../how-to/use-the-native-datagram-api.md](../how-to/use-the-native-datagram-api.md)
  — enabling the experimental native datagram API, and what group
  membership grants once it is on
