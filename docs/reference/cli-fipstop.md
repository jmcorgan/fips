# `fipstop`

Live-status terminal UI for a running FIPS daemon.

## Synopsis

```text
fipstop [-s SOCKET] [--gateway-socket PATH] [-r SECONDS]
```

## Description

`fipstop` is a `ratatui`-based dashboard. It opens the daemon control
socket, polls a small set of `show_*` queries on a timer, and renders
the state in a tabbed full-screen UI. A separate poll runs against the
gateway control socket when the Gateway tab is active.

`fipstop` is almost entirely read-only: the only state-mutating action
it offers is disconnecting a peer (`Del` on a selected Peers row, with
a confirmation prompt — see [Keybindings](#keybindings)). For
`connect` and other mutating commands, use
[`fipsctl`](cli-fipsctl.md).

## Options

| Flag | Argument | Default | Description |
| ---- | -------- | ------- | ----------- |
| `-s`, `--socket` | `PATH` | (auto) | Daemon control-socket path / port. Same default as `fipsctl`. `fipstop` also reads the IPv6 adapter's status socket beside the one given (see [Files](#files)). |
| `--gateway-socket` | `PATH` | (auto) | `fips-gateway` control-socket path / port. Default: `/run/fips/gateway.sock` (Unix), TCP port `21211` (Windows). |
| `-r`, `--refresh` | `SECONDS` | `2` | Poll interval. |
| `-V` | — | — | Print the short version, `<version> (rev <git-hash>)`. The `rev` part is omitted when the build could not read a git revision, as in a package built from a git worktree. |
| `--version` | — | — | Print the long version: short version plus build target triple. |
| `-h`, `--help` | — | — | Print usage and exit. |

## Tabs

Tabs cycle in this order. Each tab issues the listed control-socket
query on its first activation and on every refresh tick while active.

| Tab | Query | Shows |
| --- | ----- | ----- |
| **Node** | `show_status` on the control socket and on the IPv6 adapter's status socket, merged (+ `show_listening_sockets` on the adapter's) | Identity, version, uptime, peer/link/session counts, sparklines for mesh size, tree depth, peer count, bytes, loss. The Traffic block on this tab is split: TUN counters on the left, the **Listening on fips0** panel on the right (see below). |
| **Peers** | `show_peers` (+ `show_links`, `show_transports` cross-refs) | Authenticated peers in a table, with a child row for each path of a peer that has more than one; see [Paths](#paths-peers-tab). Selecting a row and pressing Enter opens a detail view. |
| **Transports** | `show_transports` (+ `show_links`, `show_peers` cross-refs) | Tree of transport instances with per-link children when expanded; see [Transports table](#transports-table-transports-tab). An Ethernet transport's detail view also carries an interface block; see [Interface block](#interface-block). |
| **Sessions** | `show_sessions` | End-to-end FSP sessions. |
| **Tree** | `show_tree` | Spanning-tree state and per-peer coordinates. |
| **Filters** | `show_bloom` | Per-peer Bloom-filter state. |
| **Performance** | `show_mmp` | Link-layer and session-layer MMP metrics. |
| **Routing** | `show_routing` (+ `show_cache` cross-ref) | Forwarding/discovery counters, pending lookups, retry state. |
| **Graphs** | `show_stats_history` family + `show_stats_peers` | Stacked time-series plots. Three modes: node-level metrics, one metric across peers, all metrics for one peer. |
| **Gateway** | `show_gateway` and `show_mappings` against the gateway socket | Pool summary, a utilisation gauge and the NAT mapping table when `fips-gateway` is running. Selecting a mapping and pressing Enter opens its detail; see [Gateway tab](#gateway-tab). Shows "Gateway not running" when the gateway socket is unreachable. |

The cycle order in the UI is: Node → Peers → Transports → Sessions →
Tree → Filters → Performance → Routing → Graphs → Gateway. The Links
and Cache tabs are not in the cycle but are fetched as cross-references
to populate Peers, Transports, and Routing detail views.

## Listening on fips0 panel (Node tab)

The right half of the Node tab's Traffic block lists local IPv6
listening sockets reachable from `fips0`, paired with the current
`inet fips` baseline filter classification for each (proto, port).
The panel exists to remind the operator which local services are
exposed to the mesh and which of those are admitted by the
default-deny firewall.

| Column | Meaning |
| ------ | ------- |
| **Proto** | `tcp` or `udp`. IPv4 listeners are not enumerated; `fips0` is IPv6-only. |
| **Port** | Listening port number. |
| **Process** | `comm(pid)` resolved by walking `/proc/<pid>/fd/`. A trailing `*` marks wildcard binds (`local_addr == ::`) — the bind is not fips0-specific, so the operator sees that the service is exposed across every interface, not just the mesh. |
| **State** | `OPEN` (default White) — the baseline filter has a canonical accept rule for this (proto, port). `filt` (DarkGray) — chain falls through to `counter drop`. `filt?` (DarkGray) — a rule references the port but uses matchers (saddr filter, jump, daddr) the panel cannot fully decompose; operator should `nft list table inet fips` to confirm. |

When `fips-firewall.service` is **not** active, the `inet fips`
table is absent. The panel renders every row in default White and
replaces the title with a yellow banner reading
"`Listening on fips0  fips-firewall.service inactive — all listeners exposed`".

On OpenWrt the package loads no `inet fips` table, and fw4's `fips`
zone polices `fips0` instead. While fw4's input chain hands the TUN to
that zone, the panel shows no banner and every row as `filt?`, because
the zone's own rules are not read. `nft list chain inet fw4 input_fips`
shows them.

The panel is read-only and unselectable. It refreshes on the same
poll tick as the rest of the Node tab. Sockets owned by other users
that the daemon could not resolve to a PID render as `?` in the
Process column; this only happens if the daemon itself is running
without root privileges (an unusual dev setup), since walking
`/proc/<pid>/fd/` for processes the daemon does not own requires
elevated capabilities.

The panel is Linux-only; on non-Linux daemons the query returns an
empty list and the panel hides.

## Paths (Peers tab)

A peer whose link holds more than one path is drawn as a small tree.
The peer row keeps the link-level columns (Dir, Loss, EffD, Goodput and
the packet counts) and leaves Transport, SRTT and LQI blank. One child
row per path follows it:

| Column | In a path row |
| ------ | ------------- |
| **Name** | The path's transport instance name, its transport type when the instance has no name, or `#<id>` when the transport is gone. The state follows it when the table is too narrow to show the Npub column. |
| **Npub** | The path's state (below). |
| **Transport** | `type/address` of the path. |
| **SRTT** | The path's last round-trip time in milliseconds, or `-` before one is measured. |
| **LQI** | The path's score. |

The state reads `active` for the path this node sends on, and otherwise
the path's own state (`probing`, `live`, `suspect`, `dead`). Suffixes
follow: `,pinned` when an operator pin names the path, `,remote` when
the peer has said it sends on that path and this node does not, and
`,backup` for a path on a transport whose `role` is `backup`. The active
path is green, a probing one yellow, a suspect or dead one red, and any
other dim.

A peer with one path, or a peer reported by a daemon that sends no
paths, stays on one line, and its Transport column shows that path's
transport and address. The selection cursor moves over peer rows only.

The detail view for a peer has a **Paths** section listing every path
the link holds, in the order the link holds them: the transport label,
`type/address` and state, then a line with the last and minimum
round-trip times, the number of round-trip samples, ETX and the score.

## Transports table (Transports tab)

Each transport instance is one row. A transport that has links shows
`▶` before its type, or `▼` once expanded, and its links follow it as
child rows. The table's title counts the transports, and the links
shown when any are expanded.

| Column | In a transport row | In a link row |
| ------ | ------------------ | ------------- |
| **Transport / Link** | The transport type, or `tor(<mode>)` for a Tor transport (`socks5` when the daemon reports no mode). | A tree mark, `└─` for the last link under its transport and `├─` for the others, then the link's direction as the daemon reports it: `outbound` or `inbound`, in green. |
| **Instance** | The instance name, followed by `(optional)` when the transport's interface has the `optional` absence policy. A `required` interface, the default, is not marked. Empty for an unnamed instance that is not optional. | Empty. A link takes its transport's instance. |
| **Bound to** | What the transport is attached to: the configured interface of an Ethernet transport, the first 16 characters of a Tor transport's onion address followed by `..`, or by `…` when the table is narrow (see Layout below), and empty until it has one; otherwise the bound local address, or `#<id>` when there is none. | The link's remote address, cut with `...` when longer than the column. |
| **State** | The transport's state (`configured`, `starting`, `up`, `down`, `failed`), or, for an Ethernet transport whose interface is not `present`, the interface's presence (`absent`, `binding`). Right-aligned. | The link's state (`connecting`, `connected`, `disconnected`, `failed`). |
| **Peer** | Empty. | The display name of the peer on the link. |
| **Tx**, **Rx** | Packets sent and received (frames, for Ethernet), as a [suffixed count](#counts-and-quality-indexes), or `-` when the daemon sends none. | Empty. |

**State shows presence where the two differ.** A transport reads `up`
from the moment it starts, and stays `up` while its interface is
missing, so for an Ethernet transport whose interface is `absent` or
`binding` the column shows that instead. A present interface shows the
transport's state.

**Row colours follow presence and policy.** A transport row is white
when it has no interface or its interface is `present`, yellow when the
interface is `binding` or is `absent` under the `optional` policy, and
red when a `required` interface is `absent`. A link row is uncoloured
apart from its label. The selected row is drawn bold on a
dark grey background and marked `▸`.

**Layout.** With a detail view open, the detail sits to the right of
the table (the table takes 40% of the width) at 110 columns or more,
and below 110 columns the table takes the top half of the screen and
the detail the bottom half. When the table itself is narrower than 100
columns it drops Tx and Rx, the first four columns narrow to fixed
widths that still hold an `(optional)` marker and a full MAC address
whole, and Peer takes what is left. Beside a detail view that means
below about 250 columns of terminal. The transport detail view shows the
counters.

The **Transport Detail** view lists the transport's id, type, state,
MTU, name and local address; the [interface block](#interface-block)
for an Ethernet transport; the Tor mode and onion address for Tor; the
packet or frame counts and byte counts; send and receive errors; and
the counters particular to the transport type (MTU exceeded for UDP,
TCP, Tor and Nym, kernel drops for UDP, connection counts for TCP, Tor
and Nym, SOCKS5 errors for Tor and Nym, control-port errors for Tor,
beacons and frame errors for Ethernet, and the Tor daemon's own status
when the daemon reports it).

The **Link Detail** view lists the link's id, direction, state, remote
address and age, its transport, and its peer with that peer's counters
and link metrics.

### Interface block

An Ethernet transport's detail view carries an extra Interface block.
It exists because the observability data shipped as JSON before it
reached this view, which left the live view reporting `up` for a
transport bound to nothing. The original OpenWrt failure was expensive
for that reason: the 802.11s link formed regardless, so nothing an
operator could see said the node was deaf.

| Field | Meaning |
| ----- | ------- |
| Interface | The interface name the instance is configured with. |
| Presence | `absent`, `binding` or `present`, and how long it has held, as in `present for 1.5m`. The clock restarts only when the interface becomes bound or unbound, so for `absent` and `binding` the time is since the interface was last unbound (or the transport last started), not time spent in the phase shown: `binding for 5.0m` means five minutes unbound. |
| Carrier | `yes` or `no`: whether a present interface has carrier. Present without carrier is a distinct state, and a normal one for a bridge with nothing plugged into it. |
| On absence | `required (absence degrades the node)` or `optional (absence is normal)`. |
| Binds | Successful binds since the transport was created: `1` after a clean start. A larger count reads `<n> (rebound)`, so a flapping interface reads as churn. |
| Failed binds | Failed binds since the last successful one. Shown only when there are any. |

**Any other transport has no block**, rather than an empty one, and that
includes a UDP instance with `interface` set.

## Gateway tab

When the gateway control socket answers, the tab shows a summary, a
pool gauge and the NAT mapping table. When it does not, the tab shows
"Gateway not running".

The summary gives the pool's CIDR (`pool`), the LAN interface
(`iface`), the DNS listen address and its upstream (`dns`), the DNS
TTL (`ttl`) and the pool grace period (`grace`); the pool's `total`,
`allocated`, `active`, `draining` and `free` addresses; the number of
NAT mappings; and the gateway's uptime. The **Pool Utilization** gauge
reads `<allocated>/<total> allocated (<percent>%)` and is green, then
yellow above 70%, then red above 90%.

| Column | Meaning |
| ------ | ------- |
| **Virtual IP** | The pool address handed out for the mapping. |
| **DNS Name** | The name the mapping was made for, cut with `…` when longer than the column. |
| **Mesh Addr** | The mapped node's mesh address, cut to 24 characters with `...`. |
| **State** | `Allocated`, `Active` or `Draining`. |
| **Sessions** | NAT sessions through the mapping, as a [suffixed count](#counts-and-quality-indexes). |
| **Age** | How long the mapping has existed, as a duration: `45s`, `3m 4s`, `2h 5m`, `365d 0h`. |
| **Last Ref** | How long since the mapping was last referenced, in the same form followed by `ago`. |

An `Active` mapping's row is green, a `Draining` one yellow, and an
`Allocated` one uncoloured.

Selecting a mapping and pressing Enter opens the **Mapping Detail**
view: the virtual IP, DNS name, mesh address, state and whether a reply
from the mesh address has been seen (`Used`), then the session count in
full and the age and last reference in days, hours, minutes and
seconds, leaving out leading zero units (`45s`, `3m 4s`,
`365d 0h 0m 0s`). A value wider than the pane wraps rather
than being cut. At 110 columns or more the detail sits to the right of
the table (the table takes 40% of the width); below 110 columns it sits
under the table, sized to its contents. When the terminal is too short
for the summary, the table and the whole detail, the summary is hidden
while the detail is open, so every field of the mapping shows without
scrolling.

## Display

### Narrow terminals

`fipstop` fits an 80-column terminal. A table wider than the screen
drops whole columns rather than shrinking every column until none can
be read, and a name or address longer than its column is cut with a
sign rather than clipped without one: with an ellipsis (`…`), except
for six values that end in `...`. A link's remote address is cut to
its column. A peer's npub (to 18 characters), a session's remote
address (10), a gateway mapping's mesh address (24), the Filters tab's
Node Addr (16) and each coordinate in the Tree tab's path (8) are cut
at that length whatever the width. A Tor transport's Bound to cell
shows the first 16 characters of its onion address followed by `..`
in the full-width Transports table; when that table is narrower than
100 columns the cell is too narrow for both, and shows the 16
characters followed by `…`.
A State cell is not shortened.

The Peers, Sessions and Gateway tables keep their columns in a fixed
order of priority. Each column is kept only when it still fits whole
after the ones before it, so a narrow column further down the list can
show while a wider one before it does not. The Peers, Sessions and
Gateway tables apply the same rule beside an open detail view, where
they have 40% of the width.

| Table | Columns, in the order they are kept | Every column from | At 80 columns | At 110 columns |
| ----- | ----------------------------------- | ----------------- | ------------- | -------------- |
| Peers | Name, LQI, SRTT, Loss, Goodput, Dir, EffD, Transport, Pkts Tx, Pkts Rx, Npub | 133 | Name, Dir, SRTT, Loss, LQI, EffD, Goodput | All but Pkts Rx and Npub |
| Sessions | Name and State, SQI, SRTT, Loss, Last Activity, Path MTU, Role, Remote Addr | 100 | All but Role and Remote Addr | All |
| Gateway | Virtual IP and State, DNS Name, Mesh Addr, Sessions, Last Ref, Age | 126 | Virtual IP, DNS Name, State, Sessions | All but Age and Last Ref |

The first entry of each list is always kept. Each column dropped from
a table is shown in that row's detail view. The Transports table and
the Transports and Gateway detail views change layout at fixed widths
instead; see [Transports table](#transports-table-transports-tab) and
[Gateway tab](#gateway-tab). On the Performance tab, a line that does
not fit its pane drops ETX and narrows the padding between fields.

### Counts and quality indexes

A count in a table column (Peers Pkts Tx and Pkts Rx, Transports Tx
and Rx, Gateway Sessions) is shown whole below a million, and from a
million with three significant digits and a suffix: `M`, `G`, `T`, `P`
or `E`, as in `12.3M` or `4.29G`. The detail views show the whole
number.

The Peers LQI column, which also holds a path row's score, and the
Sessions SQI column show two decimals below 1000. A value of 1000 or
more is rounded to a whole number, with the same suffixes from a
million. The detail views show two decimals.

### Selection

A selection stays on its entry rather than its row. A refresh can
reorder, add or remove rows, and the selection, any open detail view,
and the peer `Del` offers to disconnect follow the entry it was on: a
peer by its npub (its node address when it has none), a session by its
remote address, a transport or link by its id, and a NAT mapping by
its virtual IP together with its mesh address. When the entry leaves
the list, the selection is cleared and the detail view closes.
Collapsing every transport (`c`) moves a selected link's selection to
its transport and closes the link's detail. The Graphs tab's by-peer
modes follow a peer by its node address, or its display name when it
has none. When that peer leaves the history, `metric-by-peer` mode
closes its by-peer plot, and `peer-by-metric` mode shows the peer now in
its place.

### Missing values

Most fields the daemon does not send show `-`, so an older or newer
daemon that sends a different set of fields still draws. A missing
number that `fipstop` formats itself shows as zero instead: a byte
count as `0B`, a forwarding counter on the Node or Routing tab as
`0 pkts (0B)`, a Routing tab route class as `0 (0.0%)`, an
uptime as `0s`, a Gateway summary count as `0` and its TTL and grace
period as `0s`, an interface's bind count as `0`, and a listening
port as `0`. An optional value the daemon reports as unmeasured, such
as a peer's effective depth or a path's score, shows `—`. On the Tree
tab, a peer whose coordinates are under another root shows `-` for its
distance (`dist`), since the daemon reports `distance_to_us` as `null`
there.

## Keybindings

Press `?` at any time for an in-app help overlay. The overlay and the
status-bar hint footer both read from a single keybinding registry
keyed by `(tab, mode)`, so the always-visible hints describe exactly
the keys the current context accepts.

### Global

| Key | Action |
| --- | ------ |
| `q`, `Ctrl-C` | Quit. |
| `Tab` | Next tab. |
| `Shift-Tab` | Previous tab. |
| `g` | Jump to the Graphs tab. |
| `?` | Toggle the help overlay. |
| `Esc` | Close an open detail view; otherwise deselect the active table row. |

### Table tabs (Peers, Sessions, Transports, Gateway)

| Key | Action |
| --- | ------ |
| `Up`, `Down` | Move row selection. With a detail view open, scroll the detail instead. |
| `Enter` | Open detail view for the selected row: a peer, session, transport, link or NAT mapping. |
| `Esc` | Deselect the row (return to the tab's overview state). |

### Peers tab (extra)

| Key | Action |
| --- | ------ |
| `Del` | Disconnect the selected peer. Opens a `Y`/`N` confirmation modal first; this is the only state-mutating action in `fipstop`. |

### Transports tab (extra)

| Key | Action |
| --- | ------ |
| `Right`, `Space` | Expand the selected transport row to show its links, or collapse it when expanded. |
| `Left` | Collapse the selected transport row. |
| `e` | Expand all transports. |
| `c` | Collapse all transports. |

### Multi-pane scrolling tabs (Tree, Filters, Routing)

Each lays out stacked panes that scroll independently.

| Key | Action |
| --- | ------ |
| `f` | Move focus to the next pane. |
| `Up`, `Down` | Scroll the focused pane by one row. |
| `PageUp`, `PageDown` | Scroll the focused pane by ten rows. |
| `Home`, `End` | Jump to the top / bottom of the focused pane. |

### Performance tab (extra)

The Performance tab lays out two panes (Link MMP, Session MMP).

| Key | Action |
| --- | ------ |
| `f` | Move focus between the Link and Session MMP panes. |
| `Up`, `Down` | Scroll the focused pane. |
| `PageUp`, `PageDown` | Scroll the focused pane by ten rows. |
| `Home`, `End` | Jump to the top / bottom of the focused pane. |
| `s` | Cycle the sort column of the focused pane. |
| `Shift-S` | Toggle the sort direction of the focused pane. |

### Graphs tab (extra)

| Key | Action |
| --- | ------ |
| `Up`, `Down` | Scroll the stacked plots; in `metric-by-peer` mode, move the by-peer selection (and follow it when the by-peer detail is open). |
| `Right`, `Space` | Next time window. Cycles `1m / 1s` → `10m / 1s` → `1h / 1s` → `24h / 1m`. |
| `Left` | Previous time window. |
| `Enter` | In `metric-by-peer` mode, expand the selected peer summary into a full-pane plot. |
| `m` | Cycle view mode: `node` (stacked node metrics) → `metric-by-peer` (one per-peer metric across all peers) → `peer-by-metric` (all per-peer metrics for one peer). The header's `mode:` field shows the current mode. |
| `n` | Next selector (next per-peer metric in `metric-by-peer`; next peer in `peer-by-metric`). |
| `Shift-N` | Previous selector. |
| `s` | Cycle the sort column of the by-peer summary list. |
| `Shift-S` | Toggle the sort direction of the by-peer summary list. |

## Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0` | Normal quit. |
| `1` | Failed to initialise the terminal. The reason is printed to stderr. |

A failure to reach the daemon socket is **not** fatal: the dashboard
displays "Disconnected" in the status bar and retries on every refresh
tick.

## Environment

| Variable | Description |
| -------- | ----------- |
| `XDG_RUNTIME_DIR` | Used to derive the default control-socket and gateway-socket paths when `/run/fips` is absent and `fipstop` is not running as root. |

## Files

Same control-socket resolution rules as
[`fipsctl`](cli-fipsctl.md#files). The gateway socket follows the same
pattern with `gateway.sock` in place of `control.sock`; when not running
as root it falls back to `/tmp/fips-gateway.sock` if neither system path
nor `XDG_RUNTIME_DIR` is available. Like `fipsctl`, `fipstop` refuses a
control or gateway socket served by any account other than root, the
user running it, or the `fips` account.

`fipstop` also reads the IPv6 adapter's status socket beside the
control socket, given with `-s` or by default, named by the rule in
[control-socket.md](control-socket.md#where-it-is) (`control-ipv6tun.sock`
beside `control.sock`; on Windows the control port plus 2). A symlink
given with `-s` is followed to the real control socket first. The
Listening on fips0 panel is read from the adapter's socket, or from the
control socket when the adapter does not answer; an adapter socket that
cannot be reached is skipped for the next ten refreshes. The Node tab takes
`tun_state`, `tun_name` and `effective_ipv6_mtu` from the adapter only
when the daemon's `show_status` leaves them out; with no adapter
answering they show `disabled`, `-` and `0`.

## See also

- [`fipsctl`](cli-fipsctl.md) — issue mutating commands.
- [`fips`](cli-fips.md) — the daemon.
- [control-socket.md](control-socket.md) — wire protocol fipstop polls.
