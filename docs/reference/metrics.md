# Metrics Reference

Every counter that `fipsctl stats metrics` reports. The command sends the
control-socket query `show_metrics` and prints its `data` object: one
JSON object per counter family, keyed by family name, each holding that
family's counters as unsigned integers. For the protocol, see
[control-socket.md](control-socket.md); for the command, see
[cli-fipsctl.md](cli-fipsctl.md).

Per-transport counters (`kernel_drops`, `connections_rejected` and the
rest) are not in this snapshot. They are in `fipsctl show transports`,
listed in [transports.md](transports.md). Per-peer and per-session
figures are in `fipsctl show peers`, `show sessions` and `show mmp`.

## Reading the counters

- **Cumulative.** Every counter starts at zero when the daemon starts
  and only counts up. A daemon restart resets all of them, so a reading
  lower than the previous one means the daemon restarted.
- **Rates.** A rate is the difference between two readings divided by
  the time between them. "A sustained rate" below means a count that
  keeps rising over minutes. A single increment or a short burst is
  rarely meaningful on its own.
- **Live or as of the last tick.** Nine families are read live, at the
  moment of the query. The `handshake`, `session`, `mmp` and `transport`
  families are kept by the daemon's main loop and copied out once a
  second, on its tick, so they can be up to about a second old.
- **New in v0.6.0.** The `dataplane`, `handshake`, `session`, `mmp`
  and `transport` families are served from v0.6.0. v0.5 releases serve
  only the other eight; v0.4 releases serve six, without `lookup` and
  `native`.
- **Served off the main loop.** The query is answered without waiting
  for the main loop, so it answers on a node that is busy, and a scraper
  polling it does not slow the node down.
- **Counters that stay at zero.** `bloom.invalid`,
  `lookup.req_dedup_cache_full`, `lookup.resp_no_route` and
  `transport.inbound_cap_exceeded` are never incremented. The first
  three were served before v0.6.0 and are kept so a dashboard that reads
  them across versions does not lose the series. Each is described in
  its family below.
- **The same counters in other queries.** Some families also appear in
  other output, with the same values: `forwarding` in `show status`;
  `forwarding`, `discovery`, `lookup`, `congestion` and the `errors`
  family, there named `error_signals`, in `show routing`; `tree` as the
  `stats` of `show tree`; `bloom` as the `stats` of `show bloom`; and
  `native` as the `stats` of `show native-flows`.

## Families

<!-- markdownlint-disable MD013 -->
| Family | Read | Counts |
| ------ | ---- | ------ |
| [`forwarding`](#forwarding) | Live | Routed mesh datagrams this node receives, delivers, forwards, drops and originates, and coordinate-cache writes made from their headers |
| [`lookup`](#lookup) | Live | Discovery lookup requests and responses |
| `discovery` | Live | The same object as `lookup`, under its former name. Deprecated, and to be removed in a later release |
| [`tree`](#tree) | Live | Spanning-tree announcements and parent changes |
| [`bloom`](#bloom) | Live | Bloom-filter announcements |
| [`congestion`](#congestion) | Live | ECN congestion marks and kernel receive-drop onsets |
| [`errors`](#errors) | Live | Routing error signals this node receives and emits |
| [`native`](#native) | Live | Native datagram API flows, datagrams and drops |
| [`dataplane`](#dataplane) | Live | Encrypted link frames dropped before they are authenticated |
| [`handshake`](#handshake) | Last tick | Link handshake refusals, redials and restarts |
| [`session`](#session) | Last tick | End-to-end session refusals and rekey events |
| [`mmp`](#mmp) | Last tick | Link-layer MMP reports dropped |
| [`transport`](#transport) | Last tick | Link frames dropped for a bad length |

<!-- markdownlint-enable MD013 -->

## forwarding

A SessionDatagram is the routed mesh frame that carries end-to-end
session traffic between nodes. These counters cover each one that
arrives on a link, and each one this node sends as the source. Each
packet counter has a `_bytes` partner counting the size of the same
datagrams. The byte counters give sizes for rates; they do not add up
the way the packet counters below do, because they are not all
measured alike. `forwarded_bytes` counts each datagram one byte larger
than `received_bytes`, `delivered_bytes` and the drop counters do,
since it includes the message type byte, and `originated_bytes` is
measured on yet another basis.

Every datagram counted in `received_packets` ends in exactly one of
seven outcomes: `decode_error_packets`, `ttl_exhausted_packets`,
`delivered_packets`, `drop_no_route_packets`,
`drop_mtu_exceeded_packets`, `drop_send_error_packets` or
`forwarded_packets`. Those seven add up to `received_packets`.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `received_packets` / `received_bytes` | SessionDatagrams received from peers, whatever happens to them next | Traffic addressed to or through this node |
| `decode_error_packets` / `decode_error_bytes` | Received datagrams that could not be parsed, dropped | A peer sending malformed datagrams |
| `ttl_exhausted_packets` / `ttl_exhausted_bytes` | Transit datagrams that would leave this node with a TTL of zero, dropped. A datagram addressed to this node is never dropped for its TTL | A routing loop, or senders using a TTL too small for the mesh's diameter (`node.session.default_ttl`) |
| `delivered_packets` / `delivered_bytes` | Received datagrams addressed to this node, handed to its session layer | Traffic to this node |
| `forwarded_packets` / `forwarded_bytes` | Transit datagrams sent on toward their destination | Traffic through this node |
| `drop_no_route_packets` / `drop_no_route_bytes` | Transit datagrams with no next hop toward their destination, dropped. This node sends the source a routing error signal, unless the datagram was itself one | Traffic for destinations this node cannot route, often to nodes that have left the mesh. See the `errors` family |
| `drop_mtu_exceeded_packets` / `drop_mtu_exceeded_bytes` | Transit datagrams the next link refused as larger than its MTU, dropped. This node sends the source an MtuExceeded signal, unless the datagram was itself a routing signal | A sender whose path MTU is larger than a link on its path; see [../how-to/diagnose-mtu-issues.md](../how-to/diagnose-mtu-issues.md) |
| `drop_send_error_packets` / `drop_send_error_bytes` | Transit datagrams whose send failed for another reason, dropped | A failing link or transport toward the next hop |
| `originated_packets` / `originated_bytes` | SessionDatagrams this node sent as their source | This node's own session traffic |
| `route_tree_up` | Forwarded datagrams sent to an ancestor in the spanning tree | Part of `forwarded_packets`; the six `route_*` counters add up to it |
| `route_tree_down` | Forwarded datagrams sent to a descendant whose subtree holds the destination | As above |
| `route_tree_down_cross` | Forwarded datagrams sent to a descendant whose subtree does not hold the destination, a shortcut learned from cross-links that descendant advertised | As above |
| `route_crosslink_descend` | Forwarded datagrams sent to a peer that is neither ancestor nor descendant, whose subtree holds the destination | As above |
| `route_crosslink_ascend` | Forwarded datagrams sent to a peer that is neither ancestor nor descendant, whose subtree does not hold the destination | As above |
| `route_direct_peer` | Forwarded datagrams sent to a peer that is itself the destination | As above |
| `warm_malformed_packets` / `warm_malformed_bytes` | Received established-session messages carrying cleartext coordinates whose encrypted header is malformed (too short, or a bad version or flags), so their coordinates were not cached. Not a drop: the datagram is still delivered or forwarded | Senders whose established-session headers are malformed |
| `coord_warm_foreign_root` | Coordinate-cache writes refused because the coordinates name a tree root other than this node's | Tree churn after a root change, or coordinates being planted. Greedy tree routing finds no next hop for such an entry |
| `coord_warm_key_mismatch` | Coordinate-cache writes whose coordinates do not name the address they are filed under. Counted, not refused. Not a security signal: a forged write can pass it | Senders whose own cache missed sending their own coordinates as the destination's, which honest nodes do |
| `coord_hint_changed` | Coordinate-cache writes that replaced an entry with different coordinates | Destinations moving in the tree, or cache poisoning; the counter cannot tell the two apart, so watch it as a rate rather than as an alarm |
| `coord_hint_rejected` | Coordinate-cache writes refused because the entry was verified by a lookup and is still inside its verification window, or because the cache was full of live verified entries | Unverified coordinates disagreeing with verified ones |
| `coord_hint_unfunded` | Coordinate-cache writes the sending peer's per-peer budget could not pay for. An unpaid write of a new destination is still stored, where it cannot evict a paid entry. An unpaid update that would make an existing paid entry deeper than it has been charged for is refused, and the old coordinates are kept; it is counted here, not in `coord_hint_rejected`. The datagram is routed either way | A neighbour whose honest traffic needs more than the per-peer budget, or a neighbour flooding new destinations |

<!-- markdownlint-enable MD013 -->

## lookup

Discovery lookups find a destination's tree coordinates. A
LookupRequest is flooded toward the target through peers whose bloom
filters hold it, and the target answers with a signed LookupResponse
along the reverse path. `req_*` counters cover requests, `resp_*`
counters responses. The same object is also served as `discovery`.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `req_received` | LookupRequests received from peers | Lookup traffic reaching this node |
| `req_decode_error` | Received requests that could not be parsed, dropped | A peer sending malformed requests |
| `req_duplicate` | Received requests whose id this node had already recorded, dropped | A request reaching this node by more than one path, or replayed requests |
| `req_own_loopback` | Requests this node originated that came back to it, dropped | Bloom-filter false positives; the rate rises with filter fill. Occurs in healthy operation |
| `req_dedup_evicted` | Requests admitted to a full duplicate-detection cache, which evicted its oldest entry to make room | More distinct requests within `node.lookup.recent_expiry_secs` than the cache holds: a lookup flood |
| `req_dedup_cache_full` | Always zero. A full cache now evicts, counted in `req_dedup_evicted` | — |
| `req_target_is_us` | Requests for this node that it answered | Other nodes looking this node up |
| `req_sign_rate_limited` | Requests for this node it did not answer, because the peer they came from had spent its signing budget. Each answer costs a signature | A neighbour sending requests for this node faster than the budget allows |
| `req_ttl_exhausted` | Requests that arrived with no hops left, not forwarded | Lookups for targets farther away than the requester's lookup TTL (`node.lookup.ttl`) |
| `req_forwarded` | Requests this node tried to forward, counted whether or not a peer was found for them. Rate-limited ones are not counted | Lookups transiting this node |
| `req_forward_rate_limited` | Requests not forwarded because one for the same target from the same peer was forwarded within `node.lookup.forward_min_interval_secs` | A peer repeating lookups for one target faster than the interval |
| `req_no_tree_peer` | Forwarded requests for which no peer qualified | Requests reaching a dead end, often from stale bloom filters |
| `req_fallback_forwarded` | Forwarded requests sent to peers outside the tree because no tree peer's filter held the target | Stale filters or tree changes forcing the fallback |
| `req_initiated` | Lookup requests this node sent as originator, each attempt counted, retries included | This node looking destinations up |
| `req_deduplicated` | Lookups not started because one for the same destination was already pending | Traffic to a destination still being looked up |
| `req_backoff_suppressed` | Lookups not started because the destination's post-failure backoff was running. Zero unless `node.lookup.backoff_base_secs` is set | Traffic to destinations that recently failed lookup |
| `req_bloom_miss` | Lookups not started because no peer's bloom filter holds the destination | Traffic to addresses not in the mesh |
| `resp_received` | LookupResponses received from peers | Lookup answers reaching this node |
| `resp_decode_error` | Received responses that could not be parsed, dropped | A peer sending malformed responses |
| `resp_forwarded` | Responses relayed back toward the requester | Lookups this node transited being answered |
| `resp_unsolicited` | Responses that match no request this node has outstanding for that target, dropped | Duplicate answers after the first was accepted, since a request is flooded to every qualifying peer. Occurs in healthy operation; well above `resp_accepted`, it can be replayed responses |
| `resp_identity_miss` | Responses to this node's own lookups that could not be verified because the target's key was not known, dropped | Key information for lookup targets missing |
| `resp_proof_failed` | Responses to this node's own lookups whose signature did not verify, dropped | Forged responses, or a node on the path altering them |
| `resp_accepted` | Responses to this node's own lookups that verified; the coordinates are cached | Successful lookups |
| `resp_timed_out` | Lookups that ran out of attempts (`node.lookup.attempt_timeouts_secs`) without an answer; packets held for the destination are dropped | Destinations that cannot be found or reached |
| `resp_no_route` | Always zero. A response follows the reverse path its request recorded, so no routing decision is left to fail | — |

<!-- markdownlint-enable MD013 -->

## tree

TreeAnnounce messages carry each node's signed parent declaration and
its path to the root. A node sends one to every peer when its position
changes. With two or more peers it also sends one every
`node.tree.reeval_interval_secs` (60 by default) when nothing has
changed. After each link rekey, about every two minutes by default, each
end of the link sends the other one, changed or not. A node also resends
one a peer has not confirmed, which often happens once after a rekey.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `received` | TreeAnnounces received from peers | Tree changes, on top of the steady re-announcements, periodic and after link rekeys |
| `decode_error` | Received announces that could not be parsed, dropped | A peer sending malformed announces |
| `unknown_peer` | Received announces from a node this node does not hold as a peer, dropped | Announces racing a peer's removal |
| `addr_mismatch` | Received announces whose declaration names a node other than the peer that sent it, dropped | A misbehaving peer |
| `sig_failed` | Received announces whose declaration signature did not verify, dropped and logged at WARN | A misbehaving or forging peer |
| `ancestry_invalid` | Received announces whose path to the root is structurally invalid, dropped and logged at WARN | A misbehaving peer |
| `stale` | Received announces no newer than the declaration already held, ignored | Re-announcements of an unchanged declaration, periodic and after link rekeys, and their resends land here, so a stable tree has a steady rate: up to about one per peer per re-evaluation interval, and one or two per peer per link rekey |
| `accepted` | Received announces stored as the peer's new declaration | Tree changes reaching this node |
| `loop_detected` | Times this node's parent's path to the root contained this node and no other peer could be its parent, so it became root; logged at WARN. When another peer could, the move to it counts in `parent_switches`, and so does becoming root when that path ends at this node itself and no peer names a smaller root | Tree instability |
| `ancestry_changed` | Times this node kept its parent but its own path to the root changed, so it announced again | Changes above this node in the tree |
| `parent_switches` | Times this node changed parent or became the root, after an announce, a periodic re-evaluation, the first link measurement to a peer, or dropping a parent that has sent nothing since it was taken. Becoming root after a loop is counted in `loop_detected` instead, with the exception given there, and any change after the parent's removal in `parent_losses` | Tree churn. A steady rise is flapping; see `flap_dampened` |
| `parent_losses` | Times this node's parent was removed as a peer | An unstable link to the parent |
| `flap_dampened` | Times flap dampening engaged, suppressing parent changes this node could defer for a while, logged at WARN | Parent flapping |
| `sent` | TreeAnnounces sent | Tree changes, plus the re-announcements, periodic and after link rekeys, and resends |
| `rate_limited` | Announces to a peer held back by the per-peer rate limit and sent later | Tree changes arriving faster than announces may go out |
| `send_failed` | Announces whose send failed; each is retried on the next tick | A link refusing them; one too small for the announce is logged once at WARN |
| `outbound_sign_failed` | Times signing this node's own declaration failed | Should stay at zero; any count is a fault on this node |

<!-- markdownlint-enable MD013 -->

## bloom

FilterAnnounce messages carry each peer's bloom filter of the
destinations reachable through it. Lookups and routing read these
filters. The settings named here are in
[configuration.md](configuration.md).

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `received` | FilterAnnounces received from peers | Filter changes reaching this node, on top of one or two per peer per link rekey |
| `decode_error` | Received announces that could not be parsed, dropped | A peer sending malformed announces |
| `non_v1` | Received announces with a filter size or hash count other than version 1's, dropped | A peer running an incompatible filter format |
| `invalid` | Always zero. A decoded filter always matches its own size and hash count | — |
| `unknown_peer` | Received announces from a node this node does not hold as a peer, dropped | Announces racing a peer's removal |
| `stale` | Received announces whose sequence number is not newer than the one held, dropped | Replayed or reordered announces |
| `fill_exceeded` | Received announces whose false-positive rate is above `node.bloom.max_inbound_fpr`, dropped and logged at WARN. The peer's previous filter is kept | A peer whose filter is saturated or poisoned |
| `child_role_rejected` | Nothing any more, so an alert on it never fires: move it to `child_returns` | — |
| `child_returns` | Received announces from a tree child that return a filter this node recently sent it. While a child's filters are returns, a later one that still claims this node's side of the tree counts too, even if it holds less of what was sent. They are stored, and counted in `accepted` too, so they are not drops; what is merged for the child changes ([how it works](../design/fips-bloom-filters.md#child-echo-guard)) | A child that changed parent whose new TreeAnnounce has not arrived yet, or a loop below the child, which can add many a minute for as long as it lasts. What is concluded about the child is logged at WARN, at most once in five minutes for each child |
| `child_pauses` | Times this node left out for some seconds what comes from tree children with a loop below them | A loop below a child that keeps collecting nodes that left the mesh |
| `accepted` | Received announces stored as the peer's filter | Filter changes reaching this node, on top of one or two per peer per link rekey |
| `sent` | FilterAnnounces sent | Changes in what this node can reach, on top of one or two per peer per link rekey |
| `debounce_suppressed` | Announces held back by the per-peer debounce at the moment of sending. Stays at zero in practice, because the send pass already skips a peer whose debounce has not expired | — |
| `send_failed` | Announces whose send failed; each is retried on the next tick | A link refusing them; one too small for the announce is logged once at WARN |

<!-- markdownlint-enable MD013 -->

## congestion

ECN congestion signalling. A transit node that sees congestion toward
the next hop sets the CE flag on what it forwards, and passes on a CE
flag it received. Congestion is the outgoing link's loss rate at or
above `node.ecn.loss_threshold`, its ETX at or above
`node.ecn.etx_threshold`, or new kernel receive drops on any transport.
With `node.ecn.enabled: false`, `congestion_detected` stays at zero and
this node sets no CE flag of its own, though it still passes one on.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `congestion_detected` | Transit datagrams this node tried to forward while it saw congestion toward their next hop, counted before the send, so including those then dropped | A congested outgoing link or an overloaded receive path on this node |
| `ce_forwarded` | Forwarded datagrams that left with the CE flag set, whether set here or received set | Congestion on paths through this node |
| `ce_received` | Datagrams carrying the CE flag that arrive for this node's IPv6 adapter or a native API port, counted on arrival, before delivery, so a datagram the adapter or the native API then drops is counted too | Congestion on the paths to this node |
| `kernel_drop_events` | Times a transport went from no new kernel receive drops to new ones, sampled once a second. An onset count, not a frame count: the frames are in the transport's `kernel_drops` ([transports.md](transports.md)). Each onset is logged at WARN | Receive buffers on this node too small for the traffic; see [../how-to/tune-udp-buffers.md](../how-to/tune-udp-buffers.md) |

<!-- markdownlint-enable MD013 -->

## errors

Routing error signals: CoordsRequired, PathBroken and MtuExceeded. A
transit node that cannot route a datagram sends one back to the
datagram's source. The signals are not authenticated end to end, so the
source acts on one only if it names a destination this node has an
established session with, or is setting one up to. `show routing`
reports this family as `error_signals`.

The rows down to `lookup_resp_mtu_below_floor` count signals and path
MTU values this node receives. The `unbound_*` and `broken_*` rows count
what its checks decided about them; a signal counted in `unbound_coords`,
`unbound_broken` or `unbound_mtu` is also counted in the session
family's `unknown_session`. The last four rows count signals this node
handled as a transit node: `emit_over_peer_budget`,
`emit_over_dest_interval` and `signal_undeliverable` count signals it
did not send, and `emit_limiter_at_capacity` counts signals it sent
without recording them against their destination.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `coords_required` | CoordsRequired signals received: a transit node lacked this node's destination's coordinates | Transit nodes losing cached coordinates; the node answers with coordinates and a lookup |
| `path_broken` | PathBroken signals received: a transit node knew the destination but could not reach it | Paths breaking, or forged signals; read with `unbound_broken` and the `broken_*` counters |
| `mtu_exceeded` | MtuExceeded signals received: a link on the path was too small | A path narrower than this node's links |
| `mtu_exceeded_below_floor` | MtuExceeded signals ignored because the size they report is below the smallest usable path MTU | Forged signals, since an honest one cannot report such a size |
| `mtu_exceeded_uncorroborated` | MtuExceeded signals ignored because this node has sent nothing larger than the size they report since it last accepted a decrease | Forged or stale signals |
| `path_mtu_notif_below_floor` | Path MTU notifications from a session peer ignored because the size is below the smallest usable path MTU. These arrive authenticated, inside a session | A misconfigured or misbehaving session peer |
| `lookup_resp_mtu_below_floor` | Path MTU values in verified LookupResponses ignored for being below the smallest usable path MTU. The value is not covered by the signature | A node on the response path altering the value |
| `unbound_coords` | CoordsRequired signals refused because they name a destination this node has no established session with and is not setting one up to | Forged signals, or signals arriving after the session ended |
| `unbound_broken` | PathBroken signals refused for the same reason | As above |
| `unbound_mtu` | MtuExceeded signals refused for the same reason | As above |
| `unbound_forged` | The part of the three `unbound_*` counts whose addresses no honest sender could produce: the signal names this node as the destination, or gives the same address as source and destination | Fabricated signals; any count here is one |
| `broken_below_quorum` | Admitted PathBroken signals against lookup-verified coordinates that left them in place, because reports over distinct links had not reached the quorum | The ordinary result of a real break, reported over one link, as well as of forged reports through one neighbour |
| `broken_demoted` | Lookup-verified coordinates demoted after reports over distinct links reached the quorum | A real break reported from two directions, or forged reports arriving over two links |
| `broken_link_mismatch` | Admitted PathBroken signals that arrived over a link other than the one this node would send to the destination on. Counted, never refused | Asymmetric paths; the healthy rate is not zero, about 4 to 10 percent of genuine reports in a loopback measurement |
| `broken_reporter_mismatch` | Admitted PathBroken signals whose reporter is this node, the destination, or a node no closer to the destination than this one. Counted, never refused | Reporters with a different view of the tree; the healthy rate is not zero |
| `emit_over_peer_budget` | Signals this node did not send because the peer whose datagram caused them had spent its budget | A peer flooding unroutable traffic, or a hub relaying for more broken destinations than the budget allows |
| `emit_over_dest_interval` | Signals this node did not send because one for the same destination went out within the per-destination interval | An outage being reported once per interval instead of once per datagram |
| `emit_limiter_at_capacity` | Signals sent without being recorded for their destination, because the per-destination record was full | Many destinations failing at once; only the per-peer budget still limits what is sent |
| `signal_undeliverable` | Transit routing signals this node could neither route nor fit on the next link, dropped without a signal of their own. Each is also counted in `forwarding.drop_no_route_packets` or `forwarding.drop_mtu_exceeded_packets` | Signals heading to sources this node cannot reach |

<!-- markdownlint-enable MD013 -->

## native

The native datagram API (`node.native_api.*`, off by default). The
family is present on every platform, and its counters stay at zero
where the API is disabled or not built. The drop causes, and the
error texts that go with them, are in
[native-api.md](native-api.md#the-drop-causes-and-what-they-mean).

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `flows_opened` | Flows a local client opened | Clients starting conversations |
| `flows_accepted` | Flows taken off a listener's backlog to be handed to its client. A hand-off that then fails is also counted in `drop_listener_not_reading` or `drop_listener_gone` | Peers starting conversations with local listeners |
| `flows_closed` | Flows released | Conversations ending |
| `flows_expired` | Pending flows discarded because the listener's task never took them | Should stay at zero; a count is the daemon failing to complete an arrival |
| `sent_datagrams` / `sent_bytes` | Datagrams from local clients sent into a session, including ones held until the session came up | Outbound native traffic |
| `received_datagrams` / `received_bytes` | Inbound datagrams the daemon delivered to a flow, announced to a listener, or held for a pending flow | Inbound native traffic |
| `drop_no_port` | Inbound datagrams for a port nothing holds | Peers sending to a service not running here |
| `drop_backlog_full` | Inbound datagrams refused because the listener holds as many pending flows as it may (`node.native_api.backlog`) | A listener not accepting fast enough |
| `drop_too_many_flows` | Inbound datagrams refused at the node's `node.native_api.max_flows` | The node at its flow ceiling |
| `drop_peer_share` | Inbound datagrams refused because the sending peer already holds a quarter of `max_flows` | One peer opening many flows |
| `drop_pending_queue_full` | Inbound datagrams refused because a pending flow's queue is full (`node.native_api.pending_per_flow`) | A listener slow to take new flows |
| `drop_flow_queue_full` | Inbound datagrams refused because an established flow's queue is full | A client not reading |
| `drop_arrival_queue_full` | Inbound datagrams refused because the daemon's queue to a listener's task is full | A listener's task falling behind |
| `drop_listener_not_reading` | Arrivals that could not be written to a listener's client because it is not reading | A listener client not reading its descriptor |
| `drop_listener_gone` | Arrivals lost because the listener's client closed between the arrival being queued and written | Listener clients exiting |
| `drop_oversize` | Outbound datagrams larger than the node's limit or the session's path MTU, dropped without telling the client | A client sending above `max_payload()` or a narrower path |
| `drop_not_admitted` | Outbound datagrams to a new destination whose session was refused, dropped. `session.table_full` counts the same refusals | The session table at `node.limits.max_sessions` |

<!-- markdownlint-enable MD013 -->

## dataplane

Encrypted link frames dropped on the receive path before they are
authenticated. Because the frame is not authenticated, the drop cannot
be charged to a peer, and no peer's link statistics count it; these
counters are the only record.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `unknown_index` | Frames naming a receiver index this node has not allocated | A few follow the end of a rekey drain or a peer's removal. A sustained rate is a peer that keeps sending under a session this node has retired, the other side of a link that has diverged, or noise and probes. A rate-limited DEBUG line names the transport and address |
| `orphaned_index` | Frames naming an index still mapped to a peer this node no longer holds. The stale mapping is removed with the first such frame, so later frames for that index count as `unknown_index` | Should stay near zero |
| `decrypt_queue_full` | Frames dropped because their decrypt worker's queue was full. Decrypt workers run on Linux, macOS and other Unix systems only, so this stays at zero on Windows | Decryption falling behind the receive loop: a node short of CPU for its traffic |
| `redial_unopened` | Frames naming the index of a pending redial that did not decrypt under it. Nothing changes, and the held peer is not charged a failure | Corrupted or forged frames aimed at a redial |

<!-- markdownlint-enable MD013 -->

## handshake

The link handshake: the two-message Noise IK exchange (msg1 and msg2)
that sets up and rekeys the session on a link between peers. The drop
counters partition the refusals, each counted once in exactly one
counter. How a node treats a msg1 from a peer it already holds is in
[../design/fips-mesh-layer.md](../design/fips-mesh-layer.md), under
Reconnection and Rekey.

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `bad_state` | Handshake messages refused for any cause without a counter of its own: an `accept_connections: false` transport refusing a new peer, the peer ACL, a header that does not parse, a Noise step that fails, no free index, a send that fails, a msg1 refused inside a held peer's restart or replacement interval, a copy of the msg1 of a restart still pending, or of a redial still pending whose peer has since been lost, and other refusals before any cryptography | On a node with `accept_connections: false` or a deny list, strangers dialling it. Otherwise a peer retrying a handshake this node cannot complete; DEBUG lines name the cause |
| `unknown_connection` | Handshake messages that match nothing in progress: a msg2 for an index with no pending dial, a rekey msg2 with no rekey in flight, or a repeated msg1 with no stored answer to resend | Late resends of handshakes that already ended, or probing |
| `silent_backoff` | Msg1s refused unanswered because the identity's last three or more link sessions at that startup epoch ended without one authenticated frame, and its back-off is running. A session replaced by another msg1 of its own dial is not counted | A peer whose handshakes complete but whose frames never arrive |
| `max_peers` | Msg1s from a new identity refused at `node.limits.max_peers`, before any answer | The node full, or many new nodes dialling it |
| `rekey_pending` | Rekey msg1s refused because a rekey this node completed or answered still awaits its cutover, and msg1s put off for up to 2.5 s beside another answer the peer may hold: a redial beside a rekey, or a rekey or a replacement beside a redial or a restart | A few together are normal where a peer dials two addresses while this node still holds it. A run is the peer rekeying repeatedly while this node waits for a frame under the new keys, or a rekey this node answered that the peer never moved to, such as the peer's dial read as a rekey or a replayed msg1. In the second case neither end rekeys the link for up to 120 s, and the old session keeps carrying traffic while both ends hold it; a peer that has dropped its side and dials again on the link can be refused until this node's link-dead timeout, with traffic lost meanwhile |
| `rekey_tiebreak` | Rekey msg1s refused because this node's own rekey of the link is in flight and its address won the tie-break | One per crossing is normal; a run is a loop of simultaneous rekeys |
| `answered_before` | Msg1s refused as a copy of one this node answered or refused before, in a rekey cycle that has ended or on a link or session too young to rekey | Replayed msg1s, since a genuine peer does not resend one once answered. A few at link setup are normal where a peer dials several addresses at once: the resends of every msg1 but the one that set the link up |
| `off_link` | Same-epoch msg1s refused because they arrived away from the peer's working link, and rekey msg2s dropped unread from away from the link once the rekey had refused its quota of them | Something dialling as the peer from another address while the link works, such as replayed msg1s |
| `redial_held` | Redials refused because another redial or restart of the same peer is pending and young: under 1 s old, or under 2.5 s old when the msg1 first arrived and 2.5 s not yet passed since it was first refused | A peer dialling several addresses at once while this node still holds it, or dialling again in quick succession; a resend about three seconds later is answered |
| `redial_seen` | Redials refused because their msg1 already started a redial of the peer in the last 15 s, or set up a redial or restart of it still pending, or because the record of such msg1s is full | Replayed msg1s |
| `redial_dampened` | Redials refused because the peer's peering was replaced within the last 15 s | A peer whose link keeps being replaced |
| `redials` | Msg1s from a held peer, away from its working link, answered as a pending redial | The peer dialling from a new address, as after a network change |
| `redials_proven` | Pending redials that a frame from the peer proved, replacing the peering | Completed redials |
| `redials_adopted` | Pending redials proven on the held link, from a transport other than the redial's, which moved the held link onto the redial's session | Redials completing over another transport |
| `redial_session_reopens` | End-to-end sessions with the peer, in any state, that a redial's replacement of the peering removed and that this node then opened again successfully | Redials interrupting end-to-end sessions with the peer |
| `restarts_held` | Msg1s at a new startup epoch from a held peer, answered as a pending leg beside the peering | The peer restarting |
| `restarts_proven` | Pending restart legs that replaced the peering once proven | Peer restarts completing |
| `redial_loops` | Redial loops detected, by either rule: a peer whose redials kept replacing its peering, while none of its end-to-end traffic could be read or onto another transport each time, disconnected and barred (the line `Redial loop detected` names it and the rule) | Peers looping repeatedly; `fipsctl acl show` lists the barred ones |
| `split_loops` | The redial loops tripped by the split-session rule: three replacements in a row with none of the peer's end-to-end traffic readable, the fourth refused | A peer whose session never heals after it moves its link |
| `alternating_loops` | The redial loops tripped by the alternating-transport rule: five replacements in a row, each onto a transport the peer's link was not on and within 10 minutes of the last, the sixth refused | A peer whose link keeps moving between transports |
| `barred` | Msg1s, msg2s and this node's own dials refused because the peer is barred after a redial loop, not counted in `bad_state` | A barred peer still dialling this node |

<!-- markdownlint-enable MD013 -->

## session

End-to-end FSP sessions between nodes, set up with the three-message
Noise XK exchange: SessionSetup, SessionAck and SessionMsg3. A
SessionSetup that names an established peer is a rekey. See
[../design/fips-session-layer.md](../design/fips-session-layer.md).

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `unknown_session` | Session messages from an address this node has no session with, dropped. Routing error signals refused as unbound are counted here too, as well as in the `unbound_*` counters under [errors](#errors) | Peers still sending on a session this node has torn down, or traffic for a stale destination. If `unbound_coords`, `unbound_broken` or `unbound_mtu` rise with it, forged or late routing error signals |
| `bad_state` | Session messages the session's state cannot take, dropped: data before the session is established, a SessionAck with no setup of ours in flight, a SessionMsg3 with no answered setup | Messages arriving out of order or after a teardown |
| `addr_mismatch` | SessionMsg3s whose sender's key does not derive the address it claimed, dropped; no identity is registered | A node opening sessions under another node's address |
| `rekey_key_mismatch` | Rekeys whose SessionMsg3 carries a key other than the session's, abandoned; the session is kept | A node trying to take over another's session |
| `rekey_armed` | SessionSetups naming an established peer, held as a rekey candidate and answered. The setup is not authenticated, so genuine rekeys and forged setups both count | Peers rekeying or restarting. A rate far above what the peers' rekeys explain is something sending setups |
| `rekey_held` | SessionSetups naming an established peer dropped because its session already holds as many rekey candidates as it may | Setups being sprayed at the session |
| `rekey_pending` | SessionSetups refused because this node's own completed rekey is waiting for the peer and this node's address won the tie-break | Both sides rekeying at once |
| `rekey_tiebreak` | Peer rekeys completed while this node's own completed rekey was waiting, dropped because this node's address won the tie-break | As above |
| `rekey_yielded` | This node's in-flight rekeys given up because the peer's completed first | As above |
| `rekey_expired` | Rekey candidates that waited 40 s without a SessionMsg3 and were discarded; the session is kept | Rekeys that do not complete, or forged setups |
| `rekey_unanswered` | Rekeys this node started that got no readable SessionAck within the handshake timeout, given up to retry after a backoff; the session is kept | Setups or acks to that peer being lost |
| `pending_replaced` | Completed rekeys waiting for the peer's cutover replaced by a newer one from the same peer | Both ends completing a rekey at once: the node with the larger address gives up its own and takes the peer's, and logs `FSP rekey: newly completed session replaced one still awaiting cutover` at WARN, about once an hour per session between two v0.6.0 nodes. A steady run from one peer is a side that never moves to the new keys |
| `peer_restarted` | Rekeys that completed with a peer whose startup epoch had changed: the peer had restarted, and the session continues under the new keys | Peers restarting |
| `ack_handshake_failed` | SessionAcks that failed the handshake read for a session setup or rekey this node started; the attempt is kept and rolled back | A broken path to the responder, or forged acks holding a setup or rekey down |
| `setup_rate_limited` | SessionSetups refused by the per-link-peer setup limit, before any state is created | A neighbour relaying setups faster than the limit allows |
| `table_full` | Sessions not created because the table is at `node.limits.max_sessions` | The limit set below what this node carries, or something holding the table full |
| `half_open_full` | Received SessionSetups refused because unauthenticated half-open setups already hold their share of the table, half of `node.limits.max_sessions`. Sessions this node opens itself are not held to the share | A setup flood |
| `pending_destinations_full` | Packets from the IPv6 adapter to a new destination dropped because `node.session.pending_max_destinations` destinations already have packets held | First packets to new destinations being lost |

<!-- markdownlint-enable MD013 -->

## mmp

Link-layer MMP sender and receiver reports, which peers exchange to
measure loss, delay and throughput on each link. See
[../design/fips-mmp.md](../design/fips-mmp.md).

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `decode_error` | Reports that could not be parsed, dropped | A peer sending malformed reports |
| `unknown_peer` | Reports from a node this node does not hold as a peer, dropped | Reports racing a peer's removal |

<!-- markdownlint-enable MD013 -->

## transport

Node-level transport drops. Per-transport counters are in
[transports.md](transports.md).

<!-- markdownlint-disable MD013 -->
| Counter | Counts | A sustained rate means |
| ------- | ------ | ---------------------- |
| `payload_len_mismatch` | Link frames dropped because the payload length in their header does not match the frame the transport delivered | Frames corrupted or cut on a transport, or a sender with a framing fault |
| `inbound_cap_exceeded` | Always zero. Inbound connections refused at a transport's connection limit are counted in that transport's `connections_rejected` | — |

<!-- markdownlint-enable MD013 -->

## See also

- [monitor-a-node-with-metrics.md](../how-to/monitor-a-node-with-metrics.md):
  which of these to collect and alert on
- [control-socket.md](control-socket.md): the `show_metrics` query and
  the other read-only queries
- [cli-fipsctl.md](cli-fipsctl.md): `fipsctl stats metrics`
- [transports.md](transports.md): per-transport counters
- [native-api.md](native-api.md): the native API's drop causes
- [configuration.md](configuration.md): the settings named above
