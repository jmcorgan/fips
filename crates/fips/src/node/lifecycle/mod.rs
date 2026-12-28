//! Node lifecycle management: start, stop, and peer connection initiation.

pub(crate) mod supervisor;
mod workers;

use super::{Node, NodeError, NodeState};
use supervisor::{Action, Child, Event, PeeringDesired, SupervisorFsm};

use super::handlers::path_intake::{Advert, Feed, mdns_lane};
use super::peering::lan::{
    KnownLabels, LanOffer, MAX_PENDING_LAN_CANDIDATES, PendingLan, PendingPair, lan_target_on_link,
};
use super::peering::reconcile::{
    Budget, Candidate, DiscoveryPools, Gate, Observed, OverlayRow, PeeringAction, Policy,
};
use super::peering::retry::MAX_RETRY_CONNECTIONS_PER_TICK;
use super::peering::vet::Provenance;

use crate::config::{ConnectPolicy, PeerAddress, PeerConfig};
use crate::node::AddrKey;
use crate::node::acl::PeerAclContext;
use crate::node::handoff::{BootstrapHandoffResult, EstablishedTraversal};
#[cfg(test)]
use crate::node::order::Mark;
use crate::node::settle::exec::Removed;
use crate::nostr::{BootstrapEvent, NostrRendezvous, RendezvousDriver};
use crate::peer::handshake::{DialOrigin, Handshake, HandshakeCrypto};
use crate::proto::fmp::wire::build_msg1;
use crate::proto::fmp::{Disconnect, DisconnectReason};
use crate::proto::settle::links::Holder;
use crate::proto::settle::output::Why;
use crate::transport::{Link, packet_channel};
use fips_core::identity::{NodeAddr, PeerIdentity};
use fips_core::proto::path::Input as PathInput;
use fips_core::proto::path::{Match, PathState};
use fips_core::transport::{LinkDirection, LinkId, TransportAddr, TransportId};
use fips_core::utils::onlink::OnLinkPrefixes;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;
use tracing::{debug, info, warn};

const OPEN_DISCOVERY_RETRY_LIFETIME_MULTIPLIER: u64 = 2;
/// Parallel dial attempts to one peer over its candidate paths. Applies to
/// LAN candidates and to a configured peer's addresses, never to transport
/// neighbours, whose key is the remote's unproven claim. Every handshake in
/// flight expecting the peer counts against it, on any transport, so links
/// whose unproven claim names a configured peer can still hold that peer's
/// configured-address dials back while their handshakes live.
const MAX_PARALLEL_PATH_CANDIDATES_PER_PEER: usize = 4;
const MAX_DISCOVERY_CONNECTS_PER_TICK: usize = 16;

/// Why [`Node::pair_of`] found no operational transport for a peer address.
pub(in crate::node) struct Unresolved {
    /// The debug line a dial of the address gives.
    why: &'static str,
    /// The resolver's own error, where it has one.
    error: Option<NodeError>,
}

impl Unresolved {
    /// `why`, from a resolver with no error of its own.
    fn new(why: &'static str) -> Self {
        Self { why, error: None }
    }

    /// `why`, from a resolver that gave `error`.
    fn from_error(why: &'static str, error: NodeError) -> Self {
        Self {
            why,
            error: Some(error),
        }
    }
}

/// What [`Node::try_active_peer_alternative_addresses`] did for a held peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AltDial {
    /// A handshake was started on at least one candidate.
    Started,
    /// The peer's link is live, so nothing was dialled.
    PeerLive,
    /// The peer is quiet but has no concrete candidate to dial.
    NoNewPath,
}

/// What an anonymous beacon's pair is to the capable linked peer whose dial
/// gate it meets ([`Node::beacon_peer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::node) enum Held {
    /// A path the peer has proven: Live, or answered to one of our probes.
    Proven,
    /// A path still Probing that none of our probes has had answered.
    Probing,
}

/// The `detail` a control-API `connect` reports for a capable peer whose
/// link is live, when the address it names is now held as a path
/// candidate.
const CANDIDATE_DETAIL: &str = "peer live, address held as a path candidate";

/// The `detail` a control-API `connect` reports for a held peer whose link
/// is live.
const PEER_LIVE_DETAIL: &str = "peer live, not dialled";

/// The one warning a full LAN candidate set produces until it has been below
/// its bound for a minute, whether the offer that found it full replaced a
/// held candidate or was refused.
fn log_lan_set_full(first_at_bound: bool) {
    if first_at_bound {
        warn!(
            bound = MAX_PENDING_LAN_CANDIDATES,
            "LAN discovery candidate set full; new unconfigured candidates now replace held ones or are refused"
        );
    }
}

/// One outbound dial in flight that names the peer it expects; see
/// [`Node::dials_in_flight`].
#[derive(Clone, Copy, Debug)]
pub(in crate::node) struct DialInFlight {
    /// The peer the dial expects to reach.
    pub(in crate::node) peer: NodeAddr,
    /// Where the dial came from.
    pub(in crate::node) origin: DialOrigin,
    /// A handshake leg, rather than a transport connect still pending.
    pub(in crate::node) leg: bool,
}

impl DialInFlight {
    /// Whether the dial was made on a transport neighbour's unproven claim.
    pub(in crate::node) fn is_claim(&self) -> bool {
        self.origin == DialOrigin::NeighbourClaim
    }
}

impl Node {
    /// Replace the runtime peer list.
    ///
    /// Newly added auto-connect peers are dialed immediately, removed peers
    /// are dropped from retry bookkeeping, and existing peers get fresh
    /// address hints without tearing down an active link. An existing peer
    /// whose link is live keeps it and is not dialled, whatever addresses the
    /// new list gives it. One that has gone quiet past the heartbeat interval
    /// is dialled on its candidates, addresses other than its current one
    /// first, in parallel with the link it holds. The new addresses are kept
    /// for the reconnect after a link loss. A kept peer with a retry pending
    /// is retried under its new `auto_reconnect`: without limit when true, up
    /// to `node.retry.max_retries` when false.
    ///
    /// With multipath on (`node.path.enabled`), every linked peer's configured
    /// addresses, and the direct endpoints of its cached Nostr advert, are
    /// also offered to its link as path candidates; `nat` and a UDP or TCP
    /// address written as a host name are not. An address the new list drops
    /// is no longer offered from the configuration: it stays a candidate if
    /// another source still lists it or it is held back, and a path already
    /// running on it is not closed.
    ///
    /// Peer aliases follow the new list: `.fips` names, display names and
    /// peer ACL entries written as an alias are rebuilt from it, with the
    /// hosts file still taking precedence. Rebuilding the ACL re-reads the
    /// ACL files and checks the hosts file before any added peer is dialed.
    pub async fn update_peers(
        &mut self,
        new_peers: Vec<PeerConfig>,
    ) -> Result<crate::node::UpdatePeersOutcome, NodeError> {
        let mut new_by_addr: HashMap<NodeAddr, PeerConfig> =
            HashMap::with_capacity(new_peers.len());
        for mut peer in new_peers {
            let identity =
                PeerIdentity::from_npub(&peer.npub).map_err(|e| NodeError::InvalidPeerNpub {
                    npub: peer.npub.clone(),
                    reason: e.to_string(),
                })?;
            peer.npub = identity.npub();
            new_by_addr.insert(*identity.node_addr(), peer);
        }

        // Read the current peer set from the context *before* the swap below:
        // update_peers is the config-source mutation owner. It reads the current
        // (pre-update) peer set here, builds a fresh Config + context, then swaps
        // the whole Arc. Reading the live context Arc before the swap yields the
        // pre-update set the diff needs (the `update_peers_races_*` canary depends
        // on this ordering).
        let current_by_addr: HashMap<NodeAddr, PeerConfig> = self
            .context
            .config
            .peers()
            .iter()
            .filter_map(|peer| {
                PeerIdentity::from_npub(&peer.npub)
                    .ok()
                    .map(|identity| (*identity.node_addr(), peer.clone()))
            })
            .collect();

        let new_addrs: HashSet<_> = new_by_addr.keys().copied().collect();
        let current_addrs: HashSet<_> = current_by_addr.keys().copied().collect();

        let removed: Vec<_> = current_addrs.difference(&new_addrs).copied().collect();
        let added: Vec<_> = new_addrs.difference(&current_addrs).copied().collect();
        let kept: Vec<_> = new_addrs.intersection(&current_addrs).copied().collect();

        let mut outcome = crate::node::UpdatePeersOutcome::default();
        let mut refresh_configs = Vec::new();

        for node_addr in &removed {
            if self
                .peering
                .reconciler
                .retry_pending
                .remove(node_addr)
                .is_some()
            {
                debug!(
                    peer = %self.peer_display_name(node_addr),
                    "Dropping retry entry for peer removed from runtime peer list"
                );
            }
            self.peering.sole_dials.remove(node_addr);
            self.peer_aliases.remove(node_addr);
            outcome.removed += 1;
        }

        for node_addr in &kept {
            let new_peer = &new_by_addr[node_addr];
            let current_peer = &current_by_addr[node_addr];
            let changed = new_peer.addresses != current_peer.addresses
                || new_peer.alias != current_peer.alias
                || new_peer.connect_policy != current_peer.connect_policy
                || new_peer.auto_reconnect != current_peer.auto_reconnect
                || new_peer.via_nostr != current_peer.via_nostr;

            if changed {
                outcome.updated += 1;
                if let Some(state) = self.peering.reconciler.retry_pending.get_mut(node_addr) {
                    state.peer_config = new_peer.clone();
                    state.source = Provenance::Held;
                    // The retry limit follows the new auto_reconnect, so a
                    // pending retry neither stays bounded after the peer
                    // opts in nor stays unlimited after it opts out.
                    state.reconnect = new_peer.auto_reconnect;
                    state.retry_after = Some(Self::peering_now());
                }
                if let Ok(identity) = PeerIdentity::from_npub(&new_peer.npub) {
                    let name = new_peer
                        .alias
                        .clone()
                        .unwrap_or_else(|| identity.short_npub());
                    self.peer_aliases.insert(*node_addr, name);
                }
            } else {
                outcome.unchanged += 1;
            }

            if new_peer.is_auto_connect() && (!new_peer.addresses.is_empty() || new_peer.via_nostr)
            {
                refresh_configs.push(new_peer.clone());
            }
        }

        let added_configs: Vec<_> = added
            .iter()
            .map(|node_addr| new_by_addr[node_addr].clone())
            .collect();

        let mut new_config = (*self.context.config).clone();
        new_config.peers = new_by_addr.into_values().collect();
        self.replace_context(|ctx| ctx.config = std::sync::Arc::new(new_config));
        // At once rather than on the next tick, so an offer from an added
        // peer is answered, and one from a removed peer dropped, from here on.
        self.push_offer_peers();
        self.rebase_aliases().await;
        self.offer_configs().await;

        for peer_config in added_configs {
            outcome.added += 1;
            let Ok(identity) = PeerIdentity::from_npub(&peer_config.npub) else {
                continue;
            };
            let name = peer_config
                .alias
                .clone()
                .unwrap_or_else(|| identity.short_npub());
            self.peer_aliases.insert(*identity.node_addr(), name);
            self.register_identity(*identity.node_addr(), identity.pubkey_full());

            if peer_config.is_auto_connect()
                && let Err(err) = self.initiate_peer_connection(&peer_config).await
            {
                debug!(
                    npub = %peer_config.npub,
                    error = %err,
                    "Failed to initiate connection for newly added runtime peer"
                );
                self.note_handshake_timeout(*identity.node_addr(), Self::peering_now());
            }
        }

        for peer_config in refresh_configs {
            let Ok(identity) = PeerIdentity::from_npub(&peer_config.npub) else {
                continue;
            };
            let node_addr = *identity.node_addr();

            if self.peers.contains_key(&node_addr) {
                match self
                    .try_active_peer_alternative_addresses(&peer_config, identity)
                    .await
                {
                    Ok(AltDial::Started) => debug!(
                        peer = %self.peer_display_name(&node_addr),
                        "Started alternate-path handshake for quiet active peer"
                    ),
                    // An embedder may call this periodically; a line per call
                    // for every live peer would be noise.
                    Ok(AltDial::PeerLive | AltDial::NoNewPath) => {}
                    Err(err) => debug!(
                        npub = %peer_config.npub,
                        error = %err,
                        "Active peer alternate-path refresh did not start"
                    ),
                }
            } else {
                match self.initiate_peer_connection(&peer_config).await {
                    Ok(()) => {
                        let handshake_timeout_secs =
                            self.config().node.rate_limit.handshake_timeout_secs;
                        if let Some(state) =
                            self.peering.reconciler.retry_pending.get_mut(&node_addr)
                        {
                            state.peer_config = peer_config;
                            state.source = Provenance::Held;
                            state.retry_after = Some(crate::time::deadline(
                                Self::peering_now(),
                                Duration::from_millis(handshake_timeout_secs * 1000),
                            ));
                        }
                    }
                    Err(err) => {
                        debug!(
                            npub = %peer_config.npub,
                            error = %err,
                            "Refreshed peer addresses did not initiate a direct connection"
                        );
                        self.note_handshake_timeout(node_addr, Self::peering_now());
                    }
                }
            }
        }

        Ok(outcome)
    }

    /// Initiate connections to configured static peers.
    ///
    /// For each peer configured with AutoConnect policy, creates a link and
    /// peer entry, then starts the Noise handshake by sending the first message.
    pub(super) async fn initiate_peer_connections(&mut self) {
        mark!(Mark::Connect);
        // Build display name map from all configured peers (alias or short npub),
        // and pre-seed the identity cache from each peer's npub so that TUN packets
        // addressed to a configured peer can be dispatched (and trigger session
        // initiation) immediately on startup — without waiting for the link-layer
        // handshake to complete first.
        let peer_identities: Vec<(PeerIdentity, Option<String>)> = self
            .config()
            .peers()
            .iter()
            .filter_map(|pc| {
                PeerIdentity::from_npub(&pc.npub)
                    .ok()
                    .map(|id| (id, pc.alias.clone()))
            })
            .collect();

        for (identity, alias) in peer_identities {
            let name = alias.unwrap_or_else(|| identity.short_npub());
            self.peer_aliases.insert(*identity.node_addr(), name);
            // Pre-seed identity cache. The parity may be wrong (npub is x-only)
            // but will be corrected to the real value when the peer is promoted
            // after a successful Noise handshake.
            self.register_identity(*identity.node_addr(), identity.pubkey_full());
        }

        // Collect the auto-connect peer configs and build the mandatory-floor
        // reconcile inputs. This is the startup-gate seam: the
        // substrate is up (transports created, before TUN) but the published
        // NodeState is still `Starting`, so pass `Gate::Reconciling` EXPLICITLY
        // rather than deriving it from the published state (which would map to
        // `NotRunning` and dial nothing). This preserves today's startup dial
        // position exactly.
        let auto_connect_peers: Vec<PeerConfig> =
            self.config().auto_connect_peers().cloned().collect();

        if auto_connect_peers.is_empty() {
            debug!("No static peers configured");
            return;
        }

        // Recover the full `PeerConfig` for each emitted floor `Connect` from its
        // candidate identity (the core carries identity + a placeholder address;
        // the driver dial needs the config to expand addresses).
        let configs_by_addr: HashMap<NodeAddr, PeerConfig> = auto_connect_peers
            .iter()
            .filter_map(|pc| {
                PeerIdentity::from_npub(&pc.npub)
                    .ok()
                    .map(|id| (*id.node_addr(), pc.clone()))
            })
            .collect();

        debug!(
            count = configs_by_addr.len(),
            "Initiating static peer connections"
        );

        let policy = self.build_peering_policy(auto_connect_peers);
        let observed = self.observe_peering();
        let budget = self.build_peering_budget();
        let now = Self::peering_now();
        let actions = self.peering.reconciler.reconcile(
            &policy,
            &observed,
            &budget,
            &DiscoveryPools::default(),
            now,
            Self::now_ms(),
            Gate::Reconciling,
        );

        for action in actions {
            let PeeringAction::Connect(candidate) = action else {
                continue;
            };
            let Some(identity) = candidate.identity else {
                continue;
            };
            let node_addr = *identity.node_addr();
            let Some(peer_config) = configs_by_addr.get(&node_addr).cloned() else {
                continue;
            };
            // Asked before the dial, so an advert that lands during it is
            // not taken for a failure.
            let awaits_advert = self.awaits_advert(&peer_config).await;
            if let Err(e) = self.initiate_peer_connection(&peer_config).await {
                // Schedule a retry so transient address-resolution failures
                // (e.g. cached endpoints stale, NAT rebinds, all addresses
                // currently unreachable) recover without a daemon restart.
                self.note_handshake_timeout(node_addr, now);
                // The advert cache is empty at start, so a peer known only by
                // its advert has nothing to dial until the fetch brings it.
                if awaits_advert && self.first_failure(&node_addr) {
                    debug!(
                        npub = %peer_config.npub,
                        alias = ?peer_config.alias,
                        "Peer has no address yet, fetching its advert"
                    );
                } else {
                    warn!(
                        npub = %peer_config.npub,
                        alias = ?peer_config.alias,
                        error = %e,
                        "Failed to initiate peer connection"
                    );
                }
                // No-transport failures most often mean the cached overlay
                // advert is pointing at a dead post-NAT-rebind address. The
                // dial of a `via_nostr` peer has started a re-fetch itself;
                // force one for any other peer, so the next retry tick picks
                // up fresh endpoints.
                if matches!(e, crate::node::NodeError::NoTransportForType(_))
                    && !peer_config.via_nostr
                    && let Some(bootstrap) = self.supervisor.nostr_rendezvous.engine_arc()
                {
                    let npub = peer_config.npub.clone();
                    tokio::spawn(async move {
                        let _ = bootstrap.refetch_advert_for_stale_check(&npub).await;
                    });
                }
            }
        }
    }

    /// Initiate a connection to a single peer, on addresses held for it.
    ///
    /// Creates a link, starts the Noise handshake, and sends the first message.
    pub(super) async fn initiate_peer_connection(
        &mut self,
        peer_config: &crate::config::PeerConfig,
    ) -> Result<(), NodeError> {
        self.dial_peer(peer_config, Provenance::Held).await
    }

    /// Initiate a connection to a single peer, on addresses from `source`.
    pub(in crate::node) async fn dial_peer(
        &mut self,
        peer_config: &crate::config::PeerConfig,
        source: Provenance,
    ) -> Result<(), NodeError> {
        // Parse the peer's npub to get their identity
        let peer_identity =
            PeerIdentity::from_npub(&peer_config.npub).map_err(|e| NodeError::InvalidPeerNpub {
                npub: peer_config.npub.clone(),
                reason: e.to_string(),
            })?;

        let peer_node_addr = *peer_identity.node_addr();

        // Check if peer already exists (fully authenticated)
        if self.peers.contains_key(&peer_node_addr) {
            debug!(
                npub = %peer_config.npub,
                "Peer already exists, skipping"
            );
            return Ok(());
        }

        // Check if connection already in progress to this peer. A leg dialled
        // on a transport neighbour's claim does not count: it is unproven, so
        // it must not hold back the peer's configured address.
        if self.is_dialling_addressed(&peer_node_addr) {
            debug!(
                npub = %peer_config.npub,
                "Connection already in progress, skipping"
            );
            return Ok(());
        }

        self.refetch_advert_for_dial(peer_config);
        if peer_config.via_nostr
            && self.config().node.retry.max_retries == 0
            && !self
                .peering
                .reconciler
                .retry_pending
                .contains_key(&peer_node_addr)
        {
            self.peering.sole_dials.insert(peer_node_addr);
        }
        self.try_peer_addresses(peer_config, peer_identity, true, source)
            .await
    }

    /// Fetch the advert of a `via_nostr` peer about to be dialled, in the
    /// background: the dial itself reads only the cache. A new one comes back
    /// to [`Self::dial_refreshed_advert`].
    fn refetch_advert_for_dial(&self, peer_config: &PeerConfig) {
        if peer_config.via_nostr
            && let Some(engine) = self.supervisor.nostr_rendezvous.engine_arc()
        {
            engine.refetch_advert_for_dial(&peer_config.npub);
        }
    }

    /// Whether a dial of `peer_config` has nothing to dial until its advert
    /// is found: it is a `via_nostr` peer with no configured address and no
    /// advert cached, and the Nostr engine is there to fetch one.
    pub(in crate::node) async fn awaits_advert(&self, peer_config: &PeerConfig) -> bool {
        peer_config.addresses.is_empty()
            && RendezvousDriver::nostr_wanted(peer_config, &self.config().node.rendezvous.nostr)
            && self.supervisor.nostr_rendezvous.engine_arc().is_some()
            && self.peer_address_candidates(peer_config).await.is_empty()
    }

    /// A new advert of `npub`, a peer being dialled, has arrived. While a
    /// handshake with the peer is in flight, the advertised addresses join
    /// it. A peer we hold is dialled on them beside its link when that link
    /// is quiet, and left alone when it is live. Any other peer's retry is
    /// made due at once: its dial had no usable address, has ended since, or
    /// left only a NAT traversal under way, which the engine does not start
    /// a second time. With retries off that peer has none, and is dialled
    /// here, unless it has linked since its dial. A draining node dials
    /// nobody.
    async fn dial_refreshed_advert(&mut self, npub: &str) {
        if Gate::from_state(self.supervisor.state) == Gate::Suspended {
            return;
        }
        let Ok(identity) = PeerIdentity::from_npub(npub) else {
            return;
        };
        let node_addr = *identity.node_addr();
        let sole_dial = self.peering.sole_dials.remove(&node_addr);
        let held = self.peers.contains_key(&node_addr);
        if held && self.active_peer_link_is_live(&node_addr) {
            return;
        }
        let in_flight = self
            .dials_in_flight()
            .any(|dial| !dial.is_claim() && dial.peer == node_addr);
        if !held && !in_flight && !sole_dial {
            self.expedite_retry(&node_addr, Self::peering_now());
            return;
        }
        let configured = self.config().auto_connect_peers().find(|peer| {
            PeerIdentity::from_npub(&peer.npub).is_ok_and(|id| *id.node_addr() == node_addr)
        });
        let Some(peer_config) = configured.cloned() else {
            return;
        };
        // Either way, paths already being dialled are passed over.
        let dialed = if held {
            self.dial_quiet_peer(&peer_config, identity).await.map(drop)
        } else {
            let candidates = self.peer_address_candidates(&peer_config).await;
            self.attempt_peer_address_list(
                &peer_config,
                identity,
                true,
                Provenance::Held,
                &candidates,
            )
            .await
        };
        if let Err(e) = dialed {
            debug!(npub = %npub, error = %e, "No further address in the new advert");
        }
    }

    /// Whether a handshake leg expecting `peer_node_addr` is in flight, on
    /// any path and whatever the dial came from.
    ///
    /// The NAT traversal paths read this one: they reason about whether any
    /// handshake state exists for the peer, so a claim leg counts there.
    fn is_connecting_to_peer(&self, peer_node_addr: &NodeAddr) -> bool {
        self.dials_in_flight()
            .any(|dial| dial.leg && dial.peer == *peer_node_addr)
    }

    /// Whether a handshake leg expecting `peer_node_addr` is in flight that
    /// was not dialled on a transport neighbour's claim. The configured-dial
    /// guards read this one, so an unproven claim cannot hold them back.
    fn is_dialling_addressed(&self, peer_node_addr: &NodeAddr) -> bool {
        self.dials_in_flight()
            .any(|dial| dial.leg && !dial.is_claim() && dial.peer == *peer_node_addr)
    }

    /// Every outbound dial in flight that names the peer it expects: each
    /// handshake leg with an expected identity, then each pending transport
    /// connect. The one source for the per-node in-flight counts, so they
    /// agree on what a claim is.
    pub(in crate::node) fn dials_in_flight(&self) -> impl Iterator<Item = DialInFlight> + '_ {
        let legs = self.connections().filter_map(|(_, machine)| {
            machine.conn_expected_identity().map(|id| DialInFlight {
                peer: *id.node_addr(),
                origin: machine.dial_origin(),
                leg: true,
            })
        });
        // Anonymous first-contact legs have no NodeAddr and are correctly
        // excluded from the per-peer in-flight counts (they never retry and
        // cannot key the per-peer cap).
        let pending = self.peering.pending_connects.iter().filter_map(|pending| {
            pending.peer_identity.map(|id| DialInFlight {
                peer: *id.node_addr(),
                origin: pending.origin,
                leg: false,
            })
        });
        legs.chain(pending)
    }

    pub(in crate::node) fn is_connecting_to_peer_on_path(
        &self,
        peer_node_addr: &NodeAddr,
        transport_id: TransportId,
        remote_addr: &TransportAddr,
    ) -> bool {
        self.handshakes.values().any(|machine| {
            machine.leg().is_some()
                && machine
                    .conn_expected_identity()
                    .map(|id| id.node_addr() == peer_node_addr)
                    .unwrap_or(false)
                && machine.conn_transport_id() == Some(transport_id)
                && machine.conn_source_addr() == Some(remote_addr)
        }) || self.peering.pending_connects.iter().any(|pending| {
            pending
                .peer_identity
                .as_ref()
                .is_some_and(|id| id.node_addr() == peer_node_addr)
                && pending.transport_id == transport_id
                && pending.remote_addr == *remote_addr
        })
    }

    /// Find a UDP transport whose bound socket can send to `remote_addr`, and
    /// the address it reaches it at.
    ///
    /// A peer can be configured at both IPv4 and IPv6 addresses. An IPv4
    /// socket cannot send to an IPv6 target, so callers must choose by socket
    /// family rather than by transport type alone. A dual-stack `[::]` socket
    /// sends to an IPv4 target at its IPv4-mapped address, which is then the
    /// address returned, but only where no IPv4 socket can: an IPv4 socket is
    /// preferred, so adding a `[::]` instance does not move the IPv4 peers of
    /// one that is already there. A peer found by mDNS takes [`mdns_lane`]
    /// instead, which also weighs the interface its advert arrived on.
    ///
    /// `instance` names a specific configured UDP instance
    /// ([`TransportSpec`](crate::config::TransportSpec)) and is the only way to
    /// discriminate two wildcard sockets: they are family-compatible with the
    /// same addresses, so without a name the lowest `TransportId` always wins
    /// and one socket carries everything. When it is `Some`, a non-matching
    /// instance is never substituted — the caller gets `None` and can say so,
    /// rather than dialing down the wrong lane.
    fn find_udp_transport_for_remote_addr(
        &self,
        remote_addr: SocketAddr,
        instance: Option<&str>,
    ) -> Option<(TransportId, SocketAddr)> {
        self.transports
            .iter()
            .filter(|(id, handle)| {
                handle.transport_type().name == "udp"
                    && instance.is_none_or(|want| handle.name() == Some(want))
                    && handle.is_operational()
                    && !self.supervisor.nostr_rendezvous.is_bootstrap_transport(id)
            })
            .filter_map(|(id, handle)| Some((*id, handle.udp_dial_addr(remote_addr)?)))
            .min_by_key(|(id, dial)| (*dial != remote_addr, id.as_u32()))
    }

    /// Initiate a connection to a peer on a specific transport and address.
    ///
    /// For connectionless transports (UDP, Ethernet): allocates a link, starts
    /// the Noise XX handshake, sends msg1, and registers the connection for
    /// msg2 dispatch.
    ///
    /// For connection-oriented transports (TCP, Tor): allocates a link and
    /// starts a non-blocking transport connect. The handshake is deferred
    /// until the transport connection is established — the tick handler
    /// polls `connection_state()` and initiates the handshake when ready.
    ///
    /// The dial is recorded as [`DialOrigin::Addressed`]; a dial made because
    /// a transport neighbour claimed the key goes through
    /// [`initiate_connection_from`](Self::initiate_connection_from).
    pub(super) async fn initiate_connection(
        &mut self,
        transport_id: TransportId,
        remote_addr: TransportAddr,
        peer_identity: Option<PeerIdentity>,
    ) -> Result<(), NodeError> {
        self.initiate_connection_from(
            transport_id,
            remote_addr,
            peer_identity,
            DialOrigin::Addressed,
        )
        .await
    }

    /// [`initiate_connection`](Self::initiate_connection), recording where
    /// the dial came from on its handshake entry.
    pub(in crate::node) async fn initiate_connection_from(
        &mut self,
        transport_id: TransportId,
        remote_addr: TransportAddr,
        peer_identity: Option<PeerIdentity>,
        origin: DialOrigin,
    ) -> Result<(), NodeError> {
        if let Some(ref identity) = peer_identity {
            self.authorize_peer(
                identity,
                PeerAclContext::OutboundConnect,
                transport_id,
                &remote_addr,
            )?;
        }

        let is_connection_oriented = self
            .transports
            .get(&transport_id)
            .map(|t| t.transport_type().connection_oriented)
            .unwrap_or(false);

        // Allocate link ID and create link
        let link_id = self.allocate_link_id();

        let link = if is_connection_oriented {
            Link::new(
                link_id,
                transport_id,
                remote_addr.clone(),
                LinkDirection::Outbound,
                Duration::from_millis(self.config().node.base_rtt_ms),
            )
        } else {
            Link::connectionless(
                link_id,
                transport_id,
                remote_addr.clone(),
                LinkDirection::Outbound,
                Duration::from_millis(self.config().node.base_rtt_ms),
            )
        };

        // The link, and its pair in the reverse lookup. A dial whose
        // connection opens first has its link opened by the settlement
        // core, which the link table numbers it by.
        let connecting = if is_connection_oriented {
            self.core_connecting(
                link_id,
                peer_identity.map(|id| *id.node_addr()),
                crate::node::settle::decide::pair(transport_id, &remote_addr),
            )
        } else {
            None
        };
        match connecting {
            Some(no) => self.links.bind(self.core.parts_mut().0, link, no),
            None => self.links.open(self.core.parts_mut().0, link),
        }

        match peer_identity {
            Some(identity) => {
                // Identified dial: persist the outbound handshake entry at dial,
                // keyed by the same `link_id` as the (soon-to-be-built)
                // connection. It parks in `Discovered` (inert to reap and rekey —
                // absent from `peers`, never established) until `handle_msg2`
                // looks it up to drive the promote, or a connectionless dial
                // drives it to `Handshaking` to send. Its carrier index is
                // written at msg1 preparation (`prepare_outbound_msg1` /
                // `start_handshake`); a later inbound msg1 for the same peer is
                // handled on a FRESH `new_inbound` machine (`handle_msg1`), never
                // by driving this map-resident machine through the inbound path.
                // It is removed on every failure path in the dial window
                // (`prepare_outbound_msg1` / `poll_pending_connects`), mirroring
                // the connection's lifetime.
                let mut machine =
                    Handshake::new_outbound(link_id, Some(identity), Self::leg_stamp());
                machine.set_dial_origin(origin);
                self.handshakes.add(link_id, machine);

                if !is_connection_oriented {
                    // Connectionless: no connect step. Prepare msg1 in the shell —
                    // the index alloc, Noise leaf, and framing can fail and the
                    // error must propagate to the caller — then drive the machine
                    // to send it (the executor's `SendHandshake` msg1 branch sends
                    // the wire `prepare_outbound_msg1` armed on the connection).
                    self.prepare_outbound_msg1(link_id, transport_id, &remote_addr, identity)?;
                }

                // Carry out the dial: a connection-oriented dial connects
                // and queues its `PendingConnect`; a connectionless dial
                // sends the msg1 armed above.
                if is_connection_oriented {
                    self.open_dial(link_id, transport_id, remote_addr, identity)
                        .await;
                } else {
                    self.send_dial(link_id, transport_id, &remote_addr, false)
                        .await;
                }
                Ok(())
            }
            None => {
                // Anonymous-discovery dial: the inline path. The leg's control
                // machine is born inside `start_handshake` at leg creation
                // (identity-less; `handle_msg2` crystallizes the identity the XX
                // handshake learns). The connection-oriented connect window below
                // deliberately has no leg and no machine yet — the Failed arm of
                // `poll_pending_connects` only disposes machines for identified
                // legs, and stays correct because anonymous machines don't exist
                // until connect resolution reaches `start_handshake`.
                if is_connection_oriented {
                    // Connection-oriented: start non-blocking connect, defer handshake.
                    if let Some(transport) = self.transports.get(&transport_id) {
                        match transport.connect(&remote_addr).await {
                            Ok(()) => {
                                debug!(
                                    transport_id = %transport_id,
                                    remote_addr = %remote_addr,
                                    link_id = %link_id,
                                    "Transport connect initiated (anonymous discovery)"
                                );
                                self.peering.pending_connects.push(super::PendingConnect {
                                    link_id,
                                    transport_id,
                                    remote_addr,
                                    peer_identity: None,
                                    origin,
                                });
                            }
                            Err(e) => {
                                // Clean up link
                                self.core_connect_failed(link_id);
                                self.links.forget(
                                    self.core.parts_mut().0,
                                    &link_id,
                                    &(transport_id, remote_addr),
                                );
                                return Err(NodeError::TransportError(e.to_string()));
                            }
                        }
                    }
                    Ok(())
                } else {
                    // Connectionless: proceed with immediate handshake.
                    self.start_handshake(link_id, transport_id, remote_addr, None, origin)
                        .await
                }
            }
        }
    }

    /// Prepare an outbound Noise msg1 at dial for an IDENTIFIED leg: allocate the
    /// session index, run the Noise leaf, frame the wire, arm the shell-side
    /// resend, track `pending_outbound`, and embed the prepared connection on
    /// the dial-time handshake entry. Returns `Err` on index-allocation or
    /// Noise failure (cleaning the partial leg, including the dial-time control
    /// machine), leaving the armed wire on the connection for
    /// `send_stored_msg1` to transmit. Does NOT send — so the fallible setup
    /// can propagate its error synchronously before any machine drive.
    /// Anonymous-discovery legs use the monolithic `start_handshake` instead,
    /// whose machine is born after its fallible setup — so this is the only
    /// caller path whose Err arms clean up `handshakes` (the dial-time
    /// machine predates the failure).
    pub(in crate::node) fn prepare_outbound_msg1(
        &mut self,
        link_id: LinkId,
        transport_id: TransportId,
        remote_addr: &TransportAddr,
        peer_identity: PeerIdentity,
    ) -> Result<(), NodeError> {
        let peer_node_addr = *peer_identity.node_addr();

        let at = Self::leg_stamp();

        // The handshake entry drives the handshake, so it takes the crypto
        // carrier before the crypto runs. The machine was born at dial and
        // persisted in `initiate_connection`, so every live caller already has
        // one; recover with a fresh one if a direct caller ever skips the dial.
        debug_assert!(
            self.handshakes.contains_key(&link_id),
            "outbound msg1 prepared for link {link_id} with no dial-time machine"
        );
        self.handshakes
            .ensure(link_id, || {
                Handshake::new_outbound(link_id, Some(peer_identity), at)
            })
            .set_leg(HandshakeCrypto::new());

        // Allocate a session index for this handshake, as the lease the
        // promoted link's rekey machine takes over.
        let our_lease = match fips_core::proto::rekey::allocate(&mut self.index_allocator) {
            Some(lease) => lease,
            None => {
                // Clean up the link and dial-time entry we just created
                self.core_connect_failed(link_id);
                self.links.forget(
                    self.core.parts_mut().0,
                    &link_id,
                    &(transport_id, remote_addr.clone()),
                );
                self.remove_handshake(link_id);
                return Err(NodeError::IndexAllocationFailed(
                    fips_core::utils::index::IndexError::Exhausted.to_string(),
                ));
            }
        };
        let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());

        // Start the Noise handshake and get message 1
        // This frame's own copy of the node's long-term private key; the
        // handshake state keeps its own and clears that on drop.
        let mut our_keypair = self.identity().keypair();
        let startup_epoch = self.startup_epoch();
        let start_result = self
            .handshakes
            .get_mut(&link_id)
            .expect("dial-time machine carries the connection")
            .start_handshake(our_keypair, startup_epoch, at);
        our_keypair.non_secure_erase();
        let noise_msg1 = match start_result {
            Ok(msg) => msg,
            Err(e) => {
                // Clean up the index, link, and dial-time entry
                let _ = self
                    .index_allocator
                    .free(fips_core::utils::index::SessionIndex::new(
                        our_lease.release(),
                    ));
                self.core_connect_failed(link_id);
                self.links.forget(
                    self.core.parts_mut().0,
                    &link_id,
                    &(transport_id, remote_addr.clone()),
                );
                self.remove_handshake(link_id);
                return Err(NodeError::HandshakeFailed(e.to_string()));
            }
        };

        // Set index and transport info on the connection
        self.handshakes
            .get_mut(&link_id)
            .expect("dial-time machine carries the connection")
            .set_conn_source_addr(remote_addr.clone());

        // Build wire format msg1: [0x01][sender_idx:4 LE][noise_msg1:82]
        let wire_msg1 = build_msg1(our_index, &noise_msg1);

        debug!(
            peer = %self.peer_display_name(&peer_node_addr),
            transport_id = %transport_id,
            remote_addr = %remote_addr,
            link_id = %link_id,
            our_index = %our_index,
            "Connection initiated"
        );

        // Track in pending_outbound for msg2 dispatch
        self.pending_outbound
            .note((transport_id, our_index.as_u32()), link_id);
        // The dial's leg starts in the settlement core's legs, holding the
        // lease on its index until the core decides its msg2, with its msg1
        // as its resend source, capped as its origin caps its resends.
        let resends = self
            .handshakes
            .get(&link_id)
            .map(|machine| machine.dial_origin())
            .unwrap_or_default()
            .resend_limit(self.config().node.rate_limit.handshake_max_resends);
        self.core_dial(
            link_id,
            Some(peer_node_addr),
            crate::node::settle::decide::pair(transport_id, remote_addr),
            &wire_msg1,
            our_lease,
            resends,
            at.interval_ms,
        );

        let machine = self
            .handshakes
            .get_mut(&link_id)
            .expect("dial-time machine carries the connection");
        // The dial-born machine carrier was stamped at dial; re-stamp it with the
        // msg1-prep clock so the surviving `started_at`/`last_activity` carry
        // the preparation's provenance. The two clocks differ when a connect
        // round-trip separates dial from msg1 preparation.
        machine.set_conn_started_at(at.wall_ms);
        machine.touch_conn(at);
        // Record the transport ID on the surviving carrier (the leg no longer
        // projects it to the promotion hand-off); holds even if a direct caller
        // reached here without the dial-time `on_dial` write.
        machine.set_conn_transport_id(transport_id);
        // Store the msg1 wire on the surviving carrier (the connection does not
        // hold the resend source), for the reads that digest it; the dial's
        // leg holds its own copy as its resend source.
        machine.set_conn_handshake_msg1(wire_msg1);

        Ok(())
    }

    /// Start an outbound Noise handshake inline (allocate index, run the Noise
    /// leaf, arm the resend, track `pending_outbound`, persist the leg's
    /// handshake entry, and send msg1). Used by the anonymous-discovery dial
    /// paths (connectionless dial and the connection-oriented
    /// connect-resolution). Anonymous discovery (no `peer_identity`) leaves
    /// identity to be learned from the XX msg2, which crystallizes it onto the
    /// leg-born machine.
    pub(in crate::node) async fn start_handshake(
        &mut self,
        link_id: LinkId,
        transport_id: TransportId,
        remote_addr: TransportAddr,
        peer_identity: Option<PeerIdentity>,
        origin: DialOrigin,
    ) -> Result<(), NodeError> {
        // Create the handshake entry in handshake phase. Anonymous discovery
        // (no peer_identity) leaves identity to be learned from XX msg2.
        //
        // The machine drives the Noise crypto, so it is built before the leaf
        // runs — but it stays a LOCAL until all fallible setup has succeeded.
        // The index-alloc and Noise Err returns below therefore still just drop
        // it, leaving no registry trace and needing no disposal, exactly as the
        // pre-collapse local connection did.
        let at = Self::leg_stamp();
        let mut machine = Handshake::new_outbound(link_id, peer_identity, at);
        machine.set_dial_origin(origin);
        machine.set_leg(HandshakeCrypto::new());

        // Allocate a session index for this handshake, as the lease the
        // promoted link's rekey machine takes over.
        let Some(our_lease) = fips_core::proto::rekey::allocate(&mut self.index_allocator) else {
            // Clean up the link we just created
            self.core_connect_failed(link_id);
            self.links.forget(
                self.core.parts_mut().0,
                &link_id,
                &(transport_id, remote_addr),
            );
            return Err(NodeError::IndexAllocationFailed(
                fips_core::utils::index::IndexError::Exhausted.to_string(),
            ));
        };
        let our_index = fips_core::utils::index::SessionIndex::new(our_lease.index());

        // Start the Noise handshake and get message 1
        let our_keypair = self.identity().keypair();
        let noise_msg1 = match machine.start_handshake(our_keypair, self.startup_epoch(), at) {
            Ok(msg) => msg,
            Err(e) => {
                // Clean up the index and link
                let _ = self
                    .index_allocator
                    .free(fips_core::utils::index::SessionIndex::new(
                        our_lease.release(),
                    ));
                self.core_connect_failed(link_id);
                self.links.forget(
                    self.core.parts_mut().0,
                    &link_id,
                    &(transport_id, remote_addr),
                );
                return Err(NodeError::HandshakeFailed(e.to_string()));
            }
        };

        // Set index and transport info on the surviving carrier
        machine.set_conn_our_index(our_lease);
        machine.set_conn_transport_id(transport_id);
        machine.set_conn_source_addr(remote_addr.clone());

        // Build wire format msg1: [0x01][sender_idx:4 LE][noise_msg1:82]
        let wire_msg1 = build_msg1(our_index, &noise_msg1);

        if let Some(id) = machine.conn_expected_identity() {
            debug!(
                peer = %self.peer_display_name(id.node_addr()),
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                link_id = %link_id,
                our_index = %our_index,
                "Connection initiated"
            );
        } else {
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                link_id = %link_id,
                our_index = %our_index,
                "Anonymous discovery connection initiated"
            );
        }

        // Store msg1 on the carrier, which the dial's leg copies below. No
        // resend is scheduled: the leg is quiet.
        machine.set_conn_handshake_msg1(wire_msg1.clone());

        // Track in pending_outbound for msg2 dispatch
        self.pending_outbound
            .note((transport_id, our_index.as_u32()), link_id);
        // The persistent handshake entry enters the registry here, after all
        // fallible setup. Both production callers dial anonymously (identified
        // dials persist their machine at dial and go through
        // `prepare_outbound_msg1`), so the machine starts identity-less;
        // `handle_msg2` crystallizes the identity the XX handshake learns.
        // Inserted before the send below so no suspension point observes a
        // handshake in flight without a machine. The send-failure arm retains
        // the failed handshake and the machine keeps carrying it — the
        // stale-connection reaper disposes both together. No timers are armed
        // and no event is dispatched: this path sends msg1 inline, so the
        // machine parks at `Discovered` until msg2. The carrier was born on
        // this same stamp `at`, so its `started_at`/`last_activity` and its
        // interval-clock activity already carry the msg1-prep provenance.
        let named = machine.conn_expected_identity().map(|id| *id.node_addr());
        self.handshakes.add(link_id, machine);
        // Its leg starts in the settlement core's legs, holding its lease
        // until the core decides its msg2, and sending no resend: this path
        // arms none.
        if let Some(lease) = self
            .handshakes
            .get_mut(&link_id)
            .and_then(Handshake::take_our_index)
        {
            self.core_dial(
                link_id,
                named,
                crate::node::settle::decide::pair(transport_id, &remote_addr),
                &wire_msg1,
                lease,
                0,
                at.interval_ms,
            );
        }

        // Send the wire format handshake message. It never dials: if the
        // connection the dial resolved to has gone, the send fails at once
        // into the failure path below, after starting a background connect
        // to the dial address.
        if let Some(transport) = self.transports.get(&transport_id) {
            match self
                .send_nowait(transport, link_id, &remote_addr, &wire_msg1)
                .await
            {
                Ok(bytes) => {
                    debug!(
                        link_id = %link_id,
                        our_index = %our_index,
                        bytes,
                        "Sent Noise handshake message 1 (wire format)"
                    );
                }
                Err(e) => {
                    warn!(
                        link_id = %link_id,
                        error = %e,
                        "Failed to send handshake message"
                    );
                    // The entry is marked failed and kept: the
                    // stale-connection sweep reclaims it, and the event
                    // loop can handle retry logic until then.
                    self.core_flow(link_id, |link| fips_core::proto::fmp::flow::In::Failed {
                        link,
                        learned: None,
                    });
                    if let Some(entry) = self.handshakes.get_mut(&link_id) {
                        entry.send_failed();
                    }
                }
            }
        }

        Ok(())
    }

    /// Send the msg1 wire that `prepare_outbound_msg1` armed on the connection.
    /// On send error the handshake entry is marked failed and kept (the
    /// stale-connection sweep reclaims it, and msg1 resends stay due until
    /// then); a missing wire or transport is a no-op. Reached by
    /// `Node::send_dial` on both the connectionless dial and the
    /// connection-oriented connect-resolution path, after
    /// `prepare_outbound_msg1` has armed the wire.
    pub(in crate::node) async fn send_stored_msg1(
        &mut self,
        link_id: LinkId,
        transport_id: TransportId,
        remote_addr: &TransportAddr,
    ) {
        let wire_msg1 = match self
            .handshakes
            .get(&link_id)
            .and_then(|machine| machine.conn_handshake_msg1())
        {
            Some(w) => w.to_vec(),
            None => return,
        };
        let our_index = self
            .handshakes
            .get(&link_id)
            .filter(|machine| machine.leg().is_some())
            .and_then(|machine| machine.our_index());

        // Send the wire format handshake message. It never dials: if the
        // connection the dial resolved to has gone, the send fails at once
        // into the failure path below, after starting a background connect
        // to the dial address that the next attempt picks up.
        if let Some(transport) = self.transports.get(&transport_id) {
            match self
                .send_nowait(transport, link_id, remote_addr, &wire_msg1)
                .await
            {
                Ok(bytes) => {
                    if let Some(idx) = our_index {
                        debug!(
                            link_id = %link_id,
                            our_index = %idx,
                            bytes,
                            "Sent Noise handshake message 1 (wire format)"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        link_id = %link_id,
                        error = %e,
                        "Failed to send handshake message"
                    );
                    // The entry is marked failed and kept: the
                    // stale-connection sweep reclaims it, and the event
                    // loop can handle retry logic until then.
                    self.core_flow(link_id, |link| fips_core::proto::fmp::flow::In::Failed {
                        link,
                        learned: None,
                    });
                    if let Some(entry) = self.handshakes.get_mut(&link_id) {
                        entry.send_failed();
                    }
                }
            }
        }
    }

    /// Poll all transports for discovered peers and auto-connect.
    ///
    /// Called from the tick handler. Iterates operational transports,
    /// drains their discovery buffers, and initiates connections to
    /// newly discovered peers (if auto_connect is enabled).
    ///
    /// With multipath enabled, a beacon of a peer the node holds a link
    /// with is first a path candidate for that link, on every transport
    /// whether it auto-connects or not (multipath v1 draft, Section 5.5:
    /// no transport setting forbids probing a peer the node is linked
    /// with), and the listings' silences are checked once per poll. The
    /// beacon then meets the dial gate as before, so a live peer's beacon
    /// is never dialled. An anonymous beacon at a pair a capable linked
    /// peer holds as a proven path ([`Self::beacon_peer`]) is taken as that
    /// peer's beacon, and meets the same intake and the same gate. One at
    /// a pair the peer holds as a path still Probing, never acked, meets
    /// the same gate but is not taken as the peer's: while the gate holds
    /// the dial, it brings that path's next probe forward
    /// (`Input::Beacon`), so the link tests the pair it already holds. A
    /// pair the peer gave up on unproven (Dead, never acked) is dialled.
    pub(super) async fn poll_transport_discovery(&mut self) {
        let self_node_addr = *self.identity().node_addr();
        let intake = self.config().node.path.enabled;
        let mut heard: Vec<(NodeAddr, TransportId, TransportAddr)> = Vec::new();
        let mut prompted: Vec<(NodeAddr, TransportId, TransportAddr)> = Vec::new();

        // Drain each auto-connect transport's discovery buffer (the I/O) and
        // apply the driver-only prefilters that read live path-granular state the
        // sans-IO core cannot observe: self-skip, the active-peer
        // "fresh enough to skip" check, and the "already connecting on this exact
        // path" check. The surviving beacons become the opportunistic pool, in
        // transport-then-beacon iteration order; the core owns the connected /
        // admission / discovery-connect-budget decisions over them, and dials
        // each distinct path once.
        //
        // Collect-then-dial (as before): the pool snapshot is frozen while the
        // dataplane maps are unmutated, so the core sees stable slot counts —
        // the same guarantee the old collect-then-dial had.
        //
        // Anonymous (None-identity) beacons are first-contact links learned from
        // an unauthenticated shared-media beacon; their identity is only learned
        // from XX msg2. They carry `active_refresh = false`, have no NodeAddr to
        // key admission or the per-path dedupe, and bypass the discovery
        // connect budget in the core. The driver-only gates below are theirs:
        // the link index dedup (a handshake in flight or a live held peer's
        // link), and with multipath enabled the dial gate of a capable linked
        // peer that holds the beacon's pair as a proven path or as a path
        // still Probing.
        let mut transport_neighbors: Vec<Candidate> = Vec::new();
        for (transport_id, transport) in &self.transports {
            if !transport.is_operational() {
                continue;
            }
            let auto = transport.auto_connect();
            if !auto && !intake {
                // Still drain the buffer so it doesn't grow unbounded.
                let _ = transport.discover();
                continue;
            }
            let discovered = match transport.discover() {
                Ok(peers) => peers,
                Err(_) => continue,
            };
            for peer in discovered {
                let Some(pubkey) = peer.pubkey_hint else {
                    // Anonymous discovery (shared-media beacon without identity).
                    // Identity will be learned from XX handshake msg2. It names
                    // no peer, unless a capable linked peer holds its pair as a
                    // proven path: it is then that peer's beacon, a path
                    // candidate for it, and is not dialled while the link is
                    // live (multipath v1 draft, Section 5.4). A dial there
                    // would complete as a crossed handshake, which starts the
                    // peer's bundle again and drops its standby. A pair the
                    // peer holds as a path still Probing, as an interface's
                    // return leaves it, is not dialled while the link is live
                    // either: the beacon brings that path's next probe
                    // forward, and only the probe's answer can prove the
                    // pair, so the beacon is not listed as the peer's. Any
                    // other anonymous beacon is no path candidate, and a
                    // transport read only for candidates drops it. Dedup by
                    // transport address: skip it where the link index names
                    // a handshake in flight or the link of a held peer that
                    // is live (`beacon_link_busy`).
                    if intake
                        && let Some((node_addr, held)) = self.beacon_peer(*transport_id, &peer.addr)
                    {
                        if held == Held::Proven {
                            heard.push((node_addr, *transport_id, peer.addr.clone()));
                        }
                        if !auto || self.active_peer_link_is_live(&node_addr) {
                            if held == Held::Probing {
                                prompted.push((node_addr, *transport_id, peer.addr.clone()));
                            }
                            continue;
                        }
                    }
                    if !auto {
                        continue;
                    }
                    if self.beacon_link_busy(&(*transport_id, peer.addr.clone())) {
                        continue;
                    }
                    transport_neighbors.push(Candidate {
                        transport_id: *transport_id,
                        remote_addr: peer.addr,
                        identity: None,
                        active_refresh: false,
                    });
                    continue;
                };
                let identity = PeerIdentity::from_pubkey(pubkey);
                let node_addr = *identity.node_addr();

                // Skip self.
                if node_addr == self_node_addr {
                    continue;
                }

                let candidate_transport_id = *transport_id;
                let remote_addr = peer.addr;
                let connected = self.peers.contains_key(&node_addr);
                if intake && connected {
                    heard.push((node_addr, candidate_transport_id, remote_addr.clone()));
                }
                if !auto {
                    continue;
                }

                if connected {
                    // Active peer: skip every candidate while the link we
                    // already hold is live — the current path *and* any
                    // alternate one.
                    //
                    // Only the same-path case used to be skipped, which left
                    // the stated intent ("avoid churning a healthy link")
                    // covering exactly the case that could not churn anything.
                    // A peer reachable twice — the ordinary result of two
                    // machines sharing a LAN and a cable, since each beacons on
                    // both — was therefore re-dialled on its alternate path
                    // every discovery tick, forever. Each dial that completed
                    // promoted and displaced the incumbent, so the peer's link
                    // migrated back and forth on a fixed cadence, tearing down
                    // and re-establishing its session each time. Measured on
                    // real hardware: seventeen dials to one peer in fifteen
                    // minutes, alternating wifi and cable, displacing a link
                    // reporting `etx = 1.0` and `loss = 0.0`.
                    //
                    // When that peer is the parent — which the best path
                    // usually is — every migration also switched parents,
                    // invalidating the downstream coordinate cache and
                    // re-announcing to every peer. The cost of the churn was
                    // therefore mesh-wide while the benefit was nil: the link
                    // being replaced was already perfect.
                    //
                    // Failover is unaffected. Liveness is the gate, so a peer
                    // that stops answering goes stale within a heartbeat
                    // interval and every path, alternate included, is dialled
                    // again. What is given up is switching away from a link
                    // that is working, which is not a thing worth doing.
                    if self.active_peer_link_is_live(&node_addr) {
                        continue;
                    }
                    if self.is_connecting_to_peer_on_path(
                        &node_addr,
                        candidate_transport_id,
                        &remote_addr,
                    ) {
                        continue;
                    }
                } else if self.is_connecting_to_peer_on_path(
                    &node_addr,
                    candidate_transport_id,
                    &remote_addr,
                ) {
                    continue;
                }

                transport_neighbors.push(Candidate {
                    transport_id: candidate_transport_id,
                    remote_addr,
                    identity: Some(identity),
                    // Log-only flag; the core recomputes it from `connected`.
                    active_refresh: connected,
                });
            }
        }

        for (node_addr, transport_id, remote_addr) in heard {
            self.intake(&node_addr, Feed::Beacon, transport_id, remote_addr)
                .await;
        }
        for (node_addr, transport, addr) in prompted {
            self.step_path(&node_addr, PathInput::Beacon { transport, addr })
                .await;
        }
        self.offer_configs().await;
        self.intake_expire().await;
        self.read_carrier().await;
        self.reread().await;

        if transport_neighbors.is_empty() {
            return;
        }

        let pools = DiscoveryPools {
            transport_neighbors,
            ..DiscoveryPools::default()
        };
        let policy = self.build_peering_policy(Vec::new());
        let observed = self.observe_peering();
        let budget = self.build_peering_budget();
        let gate = Gate::from_state(self.supervisor.state);
        let actions = self.peering.reconciler.reconcile_opportunistic(
            &policy,
            &observed,
            &budget,
            &pools,
            Self::peering_now(),
            gate,
        );

        for action in actions {
            let PeeringAction::Connect(candidate) = action else {
                continue;
            };
            if let Some(ref id) = candidate.identity {
                info!(
                    peer = %self.peer_display_name(id.node_addr()),
                    transport_id = %candidate.transport_id,
                    remote_addr = %candidate.remote_addr,
                    active_refresh = candidate.active_refresh,
                    "Auto-connecting to discovered peer"
                );
            } else {
                info!(
                    transport_id = %candidate.transport_id,
                    remote_addr = %candidate.remote_addr,
                    "Auto-connecting to anonymous discovered peer"
                );
            }
            // The only dial site for a transport neighbour's key claim.
            if let Err(e) = self
                .initiate_connection_from(
                    candidate.transport_id,
                    candidate.remote_addr,
                    candidate.identity,
                    DialOrigin::NeighbourClaim,
                )
                .await
            {
                warn!(error = %e, "Failed to auto-connect to discovered peer");
            }
        }
    }

    pub(super) async fn poll_nostr_rendezvous(&mut self) {
        let Some(bootstrap) = self.supervisor.nostr_rendezvous.engine_arc() else {
            return;
        };

        // The engine has no Node reference, so it is told whether the node
        // has room for another peer, when that changes. One-tick lag is
        // acceptable: the inbound msg1 gate in handshake.rs remains the
        // authoritative cap.
        let capacity = self.outbound_admission_check();
        self.supervisor
            .nostr_rendezvous
            .send_capacity(&bootstrap, capacity);
        self.push_advert_protection();
        self.push_offer_peers();
        let peers = &self.peers;
        self.supervisor
            .nostr_rendezvous
            .note_linked_bootstraps(|addr| peers.contains_key(addr));

        if let Err(err) = self.refresh_overlay_advert(&bootstrap).await {
            debug!(error = %err, "Failed to refresh local Nostr overlay advert");
        }

        for npub in bootstrap.take_refreshed() {
            self.dial_refreshed_advert(&npub).await;
        }

        for event in bootstrap.drain_events().await {
            match event {
                BootstrapEvent::Established { traversal } => {
                    if !self.outbound_admission_check() {
                        debug!(
                            peer_npub = %traversal.peer_npub,
                            peers = self.peers.len(),
                            max_peers = self.max_peers(),
                            "Dropping established NAT traversal: at capacity"
                        );
                        continue;
                    }
                    let peer_npub = traversal.peer_npub.clone();
                    if let Ok(peer_identity) = PeerIdentity::from_npub(&peer_npub) {
                        let peer_addr = *peer_identity.node_addr();
                        if self.peers.contains_key(&peer_addr) {
                            debug!(
                                peer_npub = %peer_npub,
                                "Ignoring established NAT traversal for already-connected peer"
                            );
                            continue;
                        }
                        if self.is_connecting_to_peer(&peer_addr) {
                            // This node is dialling the peer in another way
                            // too: at another address, or over an earlier
                            // traversal. Whether that dial will be answered
                            // is not known, and the traversed path exists
                            // only on this socket, so both nodes dial over
                            // it. The smaller NodeAddr gives up its other
                            // handshakes first; the larger keeps them beside
                            // the new one. If both msg1s cross on the path,
                            // or another dial is answered as well, the
                            // handshake settles which session the link keeps,
                            // as for any crossed dials
                            // (`cross_connection_winner`).
                            let our_addr = self.identity().node_addr();
                            if our_addr >= &peer_addr {
                                if !self.has_traversal_room(&peer_addr) {
                                    debug!(
                                        peer_npub = %peer_npub,
                                        "Dropping established NAT traversal: no room for another dial to this peer"
                                    );
                                    continue;
                                }
                                debug!(
                                    peer_npub = %peer_npub,
                                    "NAT traversal finished during another dial to the peer: dialing over it too (larger addr)"
                                );
                            } else {
                                debug!(
                                    peer_npub = %peer_npub,
                                    "NAT traversal finished during another dial to the peer: giving up that dial (smaller addr)"
                                );
                                let now_ms = Self::now_ms();
                                let stale: Vec<LinkId> = self
                                    .connections()
                                    .filter(|(_, machine)| {
                                        machine
                                            .conn_expected_identity()
                                            .map(|id| id.node_addr() == &peer_addr)
                                            .unwrap_or(false)
                                    })
                                    .map(|(_, machine)| machine.link_id())
                                    .collect();
                                for link_id in stale {
                                    self.cleanup_stale_connection(link_id, now_ms).await;
                                }
                            }
                        }
                    }
                    match self.adopt_traversal(traversal).await {
                        Ok(handoff) => {
                            // `local_addr` lets an operator join a host socket
                            // table (ss/netstat) against our adoption events.
                            // `transport_id` separates several peers sharing one
                            // adopted transport from several adopted transports:
                            // an adopted transport inherits `accept_connections`,
                            // so it can admit peers beyond the one it was punched
                            // for, and the two cases are otherwise identical here.
                            info!(
                                peer_npub = %peer_npub,
                                transport_id = %handoff.transport_id,
                                local_addr = %handoff.local_addr,
                                "Adopted NAT traversal socket"
                            );
                        }
                        Err(err) => {
                            warn!(peer_npub = %peer_npub, error = %err, "Failed to adopt NAT traversal");
                            if let Ok(peer_identity) = PeerIdentity::from_npub(&peer_npub) {
                                self.note_handshake_timeout(
                                    *peer_identity.node_addr(),
                                    Self::peering_now(),
                                );
                            }
                        }
                    }
                }
                BootstrapEvent::Failed {
                    peer_config,
                    reason,
                } => {
                    let peer_identity = match PeerIdentity::from_npub(&peer_config.npub) {
                        Ok(identity) => identity,
                        Err(_) => continue,
                    };
                    let node_addr = *peer_identity.node_addr();
                    if self.peers.contains_key(&node_addr) {
                        debug!(
                            npub = %peer_config.npub,
                            error = %reason,
                            "Ignoring failed NAT traversal for already-connected peer"
                        );
                        continue;
                    }
                    if self.is_connecting_to_peer(&node_addr) {
                        debug!(
                            npub = %peer_config.npub,
                            error = %reason,
                            "Ignoring failed NAT traversal while peer handshake is already in progress"
                        );
                        continue;
                    }

                    let peering_now = Self::peering_now();
                    let reply = bootstrap.record_traversal_failure(&peer_config.npub).await;
                    // The cooldown is measured from the time the decision
                    // was computed at.
                    let (decision, now_ms) = (reply.decision, reply.at_ms);
                    if decision.should_warn {
                        warn!(
                            npub = %peer_config.npub,
                            error = %reason,
                            consecutive_failures = decision.consecutive_failures,
                            cooldown_secs = decision
                                .cooldown_until_ms
                                .map(|t| t.saturating_sub(now_ms) / 1000),
                            "NAT traversal failed"
                        );
                    } else {
                        debug!(
                            npub = %peer_config.npub,
                            error = %reason,
                            consecutive_failures = decision.consecutive_failures,
                            "NAT traversal failed (suppressed by warn-rate-limit)"
                        );
                    }

                    // B6: stale-advert eviction on the streak-threshold
                    // crossing. Fire-and-forget; the outcome is logged so
                    // operators can see when peers get cleaned up.
                    if decision.crossed_threshold {
                        let bootstrap = bootstrap.clone();
                        let npub = peer_config.npub.clone();
                        tokio::spawn(async move {
                            let outcome = bootstrap.refetch_advert_for_stale_check(&npub).await;
                            match outcome {
                                crate::nostr::NostrRefetchOutcome::Evicted => info!(
                                    npub = %npub,
                                    "stale-advert sweep: peer evicted from advert cache"
                                ),
                                crate::nostr::NostrRefetchOutcome::Refreshed => info!(
                                    npub = %npub,
                                    "stale-advert sweep: peer republished, cache refreshed and streak reset"
                                ),
                                crate::nostr::NostrRefetchOutcome::SameAdvert => debug!(
                                    npub = %npub,
                                    "stale-advert sweep: advert unchanged, cooldown stands"
                                ),
                                crate::nostr::NostrRefetchOutcome::Skipped => debug!(
                                    npub = %npub,
                                    "stale-advert sweep: skipped (no usable answer from advert_relays)"
                                ),
                            }
                        });
                    }

                    // The traversal was asked for by a dial of this config;
                    // a node this one is not configured to dial was found by
                    // open discovery, and its advert's addresses are checked.
                    let configured = self
                        .config()
                        .peers()
                        .iter()
                        .any(|peer| peer.npub == peer_config.npub);
                    let source = if configured {
                        Provenance::Held
                    } else {
                        Provenance::OpenAdvert
                    };
                    if self
                        .try_peer_addresses(&peer_config, peer_identity, false, source)
                        .await
                        .is_ok()
                    {
                        continue;
                    }

                    self.note_handshake_timeout(node_addr, peering_now);
                    if let Some(cooldown_until_ms) = decision.cooldown_until_ms
                        && let Some(state) =
                            self.peering.reconciler.retry_pending.get_mut(&node_addr)
                    {
                        // Push the next retry past the cooldown so the
                        // open-discovery sweep doesn't re-enqueue and the
                        // per-attempt backoff doesn't fire sooner. The cooldown is
                        // a wall-clock deadline, so it enters the schedule as the
                        // time left until it, from the same wall-clock read it
                        // was computed against. An unset schedule (`None`, due)
                        // orders before any instant, so it takes the cooldown.
                        let cooldown = std::time::Duration::from_millis(
                            cooldown_until_ms.saturating_sub(now_ms),
                        );
                        state.retry_after = state
                            .retry_after
                            .max(Some(crate::time::deadline(peering_now, cooldown)));
                    }
                }
            }
        }

        self.maybe_run_startup_open_discovery_sweep(&bootstrap)
            .await;
        self.queue_open_discovery_retries(&bootstrap).await;
    }

    /// Resolve the LAN-only discovery scope. Applications with explicit
    /// connectivity config can set `node.rendezvous.lan.scope` without
    /// changing the public Nostr discovery `app` tag. The older fallback
    /// extracts a scope from the Nostr app tag used by default scoped
    /// discovery.
    pub(super) fn lan_rendezvous_scope(&self) -> Option<String> {
        if let Some(scope) = self.config().node.rendezvous.lan.scope.as_deref() {
            let scope = scope.trim();
            if !scope.is_empty() {
                return Some(scope.to_string());
            }
        }

        let app = self.config().node.rendezvous.nostr.app.trim();
        if app.is_empty() {
            return None;
        }
        if let Some(rest) = app.strip_prefix("fips-overlay-v1:") {
            let scope = rest.trim();
            if scope.is_empty() {
                None
            } else {
                Some(scope.to_string())
            }
        } else {
            Some(app.to_string())
        }
    }

    /// Drain mDNS-discovered peers and initiate Noise XX handshakes.
    /// The handshake itself is the authentication — a spoofed mDNS advert
    /// with someone else's npub fails the XX exchange and is dropped.
    pub(super) async fn poll_lan_rendezvous(&mut self) {
        let Some(runtime) = self.supervisor.lan_rendezvous.clone() else {
            return;
        };
        let events = runtime.drain_changes().await;
        let now_ms = self.uptime().as_millis() as u64;
        self.lan_tick(events, now_ms).await;
    }

    /// One tick of LAN discovery: expire held candidates and release the
    /// set-full warning on every tick, then, when there are new adverts or
    /// held candidates, read this node's interface prefixes and dial within
    /// the budget. `now_ms` is the node's monotonic uptime in milliseconds.
    pub(in crate::node) async fn lan_tick(
        &mut self,
        events: Vec<crate::mdns::LanChange>,
        now_ms: u64,
    ) {
        if let Some(refused) = self.peering.lan.expire(now_ms) {
            info!(refused, "LAN discovery candidate set below its bound again");
        }
        self.prune_connected_lan();
        if events.is_empty() && self.peering.lan.is_empty() {
            return;
        }
        let on_link = crate::utils::onlink::read_system();
        if events.is_empty() {
            self.dial_pending_lan(&on_link).await;
        } else {
            self.handle_lan_events(events, &on_link).await;
        }
    }

    /// Drop held LAN candidates of nodes that are now connected, whichever
    /// address or path they connected through.
    fn prune_connected_lan(&mut self) {
        let connected: HashSet<NodeAddr> = self.peers.keys().copied().collect();
        self.peering.lan.prune_connected(&connected);
    }

    /// The node addresses of the configured peers, read afresh so a
    /// configuration reload applies on the next call.
    fn configured_node_addrs(&self) -> HashSet<NodeAddr> {
        self.config()
            .peers()
            .iter()
            .filter_map(|peer| fips_core::identity::PeerIdentity::from_npub(&peer.npub).ok())
            .map(|identity| *identity.node_addr())
            .collect()
    }

    /// The mDNS host labels of the configured and connected peers, read
    /// afresh so a configuration reload or a dropped link applies on the
    /// next call. A configured npub that does not parse is left out.
    fn known_lan_labels(&self) -> KnownLabels {
        let configured: Vec<fips_core::identity::PeerIdentity> = self
            .config()
            .peers()
            .iter()
            .filter_map(|peer| fips_core::identity::PeerIdentity::from_npub(&peer.npub).ok())
            .collect();
        KnownLabels::new(
            configured
                .iter()
                .chain(self.peers.values().map(|peer| peer.identity())),
        )
    }

    /// Take the mDNS browser's `events`. An address advertised no longer is
    /// unlisted for a linked peer, whatever this node's interfaces are now:
    /// the one it was found on may have gone with it. For the rest, hold each
    /// discovery that names an address on this node's links as a pending
    /// candidate on the UDP instance [`mdns_lane`] gives, unless its host
    /// label is a configured or connected peer's under another npub (see
    /// [`KnownLabels`]), then dial what the budget allows.
    pub(in crate::node) async fn handle_lan_events(
        &mut self,
        events: Vec<crate::mdns::LanChange>,
        on_link: &OnLinkPrefixes,
    ) {
        self.prune_connected_lan();
        let configured = self.configured_node_addrs();
        let known = self.known_lan_labels();
        let now_ms = self.uptime().as_millis() as u64;
        let lanes = self.udp_lanes();
        // In the order the events came: an address may go and come back.
        let mut linked: Vec<(NodeAddr, Advert)> = Vec::new();

        // No await in this block: the thread-local generator is not `Send`.
        {
            let mut rng = rand::rng();
            for event in events {
                let peer = match event {
                    crate::mdns::LanChange::Discovered(peer) => peer,
                    crate::mdns::LanChange::Gone(gone) => {
                        let id = fips_core::identity::PeerIdentity::from_npub(&gone.npub);
                        if let Ok(id) = id
                            && self.peers.contains_key(id.node_addr())
                        {
                            linked.push((*id.node_addr(), Advert::Gone(gone.addr)));
                        }
                        continue;
                    }
                };
                let Some((transport_id, dial_addr)) =
                    mdns_lane(&lanes, peer.addr, &peer.interfaces)
                else {
                    debug!(
                        addr = %peer.addr,
                        "lan: skip discovered peer with no compatible UDP transport"
                    );
                    continue;
                };
                if !lan_target_on_link(peer.addr, &peer.interfaces, on_link) {
                    if on_link.read_failed() {
                        debug!(
                            npub = %peer.npub,
                            addr = %peer.addr,
                            reason = "interface-read-failed",
                            "lan: ignoring advert; this node's interfaces could not be read"
                        );
                    } else {
                        debug!(
                            npub = %peer.npub,
                            addr = %peer.addr,
                            interfaces = ?peer.interfaces,
                            reason = "off-link",
                            "lan: ignoring advert for an address off the link it arrived on"
                        );
                    }
                    continue;
                }
                let identity = match fips_core::identity::PeerIdentity::from_npub(&peer.npub) {
                    Ok(id) => id,
                    Err(err) => {
                        debug!(npub = %peer.npub, error = %err, "lan: skip bad npub");
                        continue;
                    }
                };
                if known.is_impostor(&identity) {
                    debug!(
                        npub = %identity.short_npub(),
                        addr = %peer.addr,
                        reason = "known-label",
                        "lan: advert refused; its host label is a known peer's under another npub"
                    );
                    continue;
                }
                // A linked peer's advert is a path candidate too (multipath
                // v1 draft, Section 5.4, the note); its offer to the LAN
                // set below stays.
                if self.peers.contains_key(identity.node_addr()) {
                    let addr = TransportAddr::from_socket_addr(dial_addr);
                    linked.push((*identity.node_addr(), Advert::Found(transport_id, addr)));
                }
                let pair = PendingPair {
                    node: *identity.node_addr(),
                    identity,
                    transport_id,
                    addr: dial_addr,
                    interfaces: peer.interfaces,
                    first_seen_ms: now_ms,
                };
                match self.peering.lan.offer(pair, &configured, now_ms, &mut rng) {
                    LanOffer::Held | LanOffer::Duplicate => {}
                    LanOffer::RefusedPerNode => debug!(
                        npub = %identity.short_npub(),
                        addr = %peer.addr,
                        reason = "per-node-limit",
                        "lan: advert refused; node already holds its pending addresses"
                    ),
                    LanOffer::Replaced {
                        displaced,
                        first_at_bound,
                    } => {
                        log_lan_set_full(first_at_bound);
                        debug!(
                            npub = %displaced.identity.short_npub(),
                            addr = %displaced.addr,
                            reason = "set-full",
                            "lan: pending candidate displaced by a newer advert"
                        );
                    }
                    LanOffer::Refused { first_at_bound } => {
                        log_lan_set_full(first_at_bound);
                        debug!(
                            npub = %identity.short_npub(),
                            addr = %peer.addr,
                            reason = "set-full",
                            "lan: advert refused; candidate set full of configured peers"
                        );
                    }
                }
            }
        }

        for (node_addr, advert) in linked {
            self.intake_mdns(&node_addr, advert).await;
        }
        self.dial_pending_lan(on_link).await;
    }

    /// Dial held LAN candidates within the discovery budget and the in-flight
    /// cap, after dropping any whose address has left this node's links.
    ///
    /// When the interface read failed, nothing is dropped or dialled on this
    /// tick: an empty read would drop every held candidate, and mDNS reports
    /// an advert again only when it changes.
    pub(in crate::node) async fn dial_pending_lan(&mut self, on_link: &OnLinkPrefixes) {
        self.prune_connected_lan();
        if on_link.read_failed() {
            debug!(
                held = self.peering.lan.len(),
                "lan: interface read failed; held candidates kept for the next tick"
            );
            return;
        }
        let dropped = self.peering.lan.retain_on_link(on_link);
        if dropped > 0 {
            debug!(
                dropped,
                reason = "off-link",
                "lan: dropped pending candidates no longer on this node's links"
            );
        }
        let connecting = self.observe_peering().connecting;
        self.peering.lan.prune_dialed(&connecting);
        if self.peering.lan.is_empty() {
            return;
        }

        let configured = self.configured_node_addrs();
        let policy = self.build_peering_policy(Vec::new());
        let budget = self.build_peering_budget();
        let gate = Gate::from_state(self.supervisor.state);
        // No await in this block: the thread-local generator is not `Send`.
        let actions = {
            let mut rng = rand::rng();
            let lan: Vec<Candidate> = self
                .peering
                .lan
                .ordered(&configured, &mut rng)
                .into_iter()
                .map(|pair| Candidate {
                    transport_id: pair.transport_id,
                    remote_addr: TransportAddr::from_string(&pair.addr.to_string()),
                    identity: Some(pair.identity),
                    active_refresh: false,
                })
                .collect();
            let pools = DiscoveryPools {
                lan,
                lan_configured: configured.clone(),
                ..DiscoveryPools::default()
            };
            let observed = self.observe_peering();
            self.peering.reconciler.reconcile_opportunistic(
                &policy,
                &observed,
                &budget,
                &pools,
                Self::peering_now(),
                gate,
            )
        };

        for action in actions {
            let PeeringAction::Connect(candidate) = action else {
                continue;
            };
            let Some(identity) = candidate.identity else {
                continue;
            };
            let node = *identity.node_addr();
            // Every LAN candidate's address was written from a `SocketAddr`.
            let Some(addr) = candidate
                .remote_addr
                .as_str()
                .and_then(|text| text.parse::<SocketAddr>().ok())
            else {
                continue;
            };
            self.peering.lan.take(&node, addr);
            let origin = if configured.contains(&node) {
                DialOrigin::Addressed
            } else {
                self.peering.lan.note_dialed(node, addr);
                DialOrigin::MdnsAdvert
            };
            let local_addr = self
                .transports
                .get(&candidate.transport_id)
                .and_then(|transport| transport.local_addr());
            info!(
                npub = %identity.short_npub(),
                addr = %candidate.remote_addr,
                local_addr = ?local_addr,
                "lan: initiating handshake to discovered peer"
            );
            if let Err(err) = self
                .initiate_connection_from(
                    candidate.transport_id,
                    candidate.remote_addr,
                    Some(identity),
                    origin,
                )
                .await
            {
                debug!(
                    npub = %identity.short_npub(),
                    error = %err,
                    "lan: failed to initiate connection to discovered peer"
                );
            }
        }
    }

    /// Poll pending transport connects and initiate handshakes for ready ones.
    ///
    /// Called from the tick handler. For each pending connect, queries the
    /// transport's connection state. When a connection is established,
    /// marks the link as Connected and starts the Noise handshake.
    /// Failed connections are cleaned up and scheduled for retry.
    pub(super) async fn poll_pending_connects(&mut self) {
        self.connects_body().await;
        self.audit_live("poll_pending_connects");
    }

    /// The work of [`Self::poll_pending_connects`], which audits the per-peer maps
    /// after it.
    async fn connects_body(&mut self) {
        if self.peering.pending_connects.is_empty() {
            return;
        }

        let mut completed = Vec::new();

        for (i, pending) in self.peering.pending_connects.iter().enumerate() {
            let state = if let Some(transport) = self.transports.get(&pending.transport_id) {
                transport.connection_state(&pending.remote_addr)
            } else {
                crate::transport::ConnectionState::Failed("transport removed".into())
            };

            match state {
                crate::transport::ConnectionState::Connected => {
                    completed.push((i, true, None));
                }
                crate::transport::ConnectionState::Failed(reason) => {
                    completed.push((i, false, Some(reason)));
                }
                crate::transport::ConnectionState::Connecting => {
                    // Still in progress, check on next tick
                }
                crate::transport::ConnectionState::None => {
                    // Shouldn't happen — treat as failure
                    completed.push((i, false, Some("no connection attempt found".into())));
                }
            }
        }

        // Process completions in reverse order to preserve indices
        for (i, success, reason) in completed.into_iter().rev() {
            let pending = self.peering.pending_connects.remove(i);

            if success {
                // Mark link as Connected
                if let Some(link) = self.links.get_mut(&pending.link_id) {
                    link.set_connected();
                }

                debug!(
                    transport_id = %pending.transport_id,
                    remote_addr = %pending.remote_addr,
                    link_id = %pending.link_id,
                    origin = ?pending.origin,
                    "Transport connected, starting handshake"
                );

                match pending.peer_identity {
                    Some(identity) => {
                        // Identified leg: prepare msg1 now that the transport is
                        // connected, then drive the dial's entry to send
                        // it. The prepare (index alloc, Noise leaf, wire arm) MUST
                        // run BEFORE the `TransportConnected` drive: the executor's
                        // `SendHandshake` msg1 branch only transmits the wire this
                        // armed on the connection — a drive-only path would find no
                        // armed wire and silently send nothing.
                        if let Err(e) = self.prepare_outbound_msg1(
                            pending.link_id,
                            pending.transport_id,
                            &pending.remote_addr,
                            identity,
                        ) {
                            warn!(
                                link_id = %pending.link_id,
                                error = %e,
                                "Failed to start handshake after transport connect"
                            );
                            // Clean up link and dial-time entry on handshake failure
                            self.core_connect_failed(pending.link_id);
                            self.remove_link(&pending.link_id);
                            self.remove_handshake(pending.link_id);
                        } else {
                            // The connect resolved: send the msg1 just armed
                            // and arm the dial's timers.
                            self.send_dial(
                                pending.link_id,
                                pending.transport_id,
                                &pending.remote_addr,
                                true,
                            )
                            .await;
                        }
                    }
                    None => {
                        // Anonymous-discovery leg: the inline handshake persists
                        // the leg's handshake entry at leg birth. Its Err returns
                        // all precede that birth, so the cleanup below has no
                        // machine to dispose.
                        if let Err(e) = self
                            .start_handshake(
                                pending.link_id,
                                pending.transport_id,
                                pending.remote_addr.clone(),
                                None,
                                pending.origin,
                            )
                            .await
                        {
                            warn!(
                                link_id = %pending.link_id,
                                error = %e,
                                "Failed to start handshake after transport connect"
                            );
                            // Clean up link on handshake failure
                            self.core_connect_failed(pending.link_id);
                            self.remove_link(&pending.link_id);
                        }
                    }
                }
            } else {
                let reason = reason.unwrap_or_default();
                warn!(
                    transport_id = %pending.transport_id,
                    remote_addr = %pending.remote_addr,
                    link_id = %pending.link_id,
                    reason = %reason,
                    "Transport connect failed"
                );

                // Clean up link and, for identified legs, the dial-time entry,
                // then schedule the retry the settlement core asks for.
                // Anonymous discovery connections (no expected identity) don't
                // retry — they'll be rediscovered via the shared-medium beacon.
                let retries = match &pending.peer_identity {
                    Some(id) => self.core_unconnected(pending.link_id, *id.node_addr()),
                    None => {
                        self.core_connect_failed(pending.link_id);
                        Vec::new()
                    }
                };
                self.remove_link(&pending.link_id);
                if pending.peer_identity.is_some() {
                    self.remove_handshake(pending.link_id);
                }
                for peer in retries {
                    self.note_handshake_timeout(peer, Self::peering_now());
                }
            }
        }
    }

    // === State Transitions ===

    /// Start the node.
    ///
    /// Initializes the TUN interface (if configured), spawns I/O threads,
    /// and transitions to the Running state.
    pub async fn start(&mut self) -> Result<(), NodeError> {
        // A chaos break run looks for this line to know its image carries
        // the switches, and which ones it was started with; a run on an
        // image built without the feature has none.
        #[cfg(feature = "test-hooks")]
        warn!(
            faults = %std::env::var(fips_core::faults::VAR).unwrap_or_default(),
            "Test hooks compiled in"
        );
        if !self.supervisor.state.can_start() {
            return Err(NodeError::AlreadyStarted);
        }
        ordered!(
            Mark::State(NodeState::Starting),
            self.supervisor.state = NodeState::Starting
        );

        // Create packet channel for transport -> Node communication
        let packet_buffer_size = self.config().node.buffers.packet_channel;
        let (packet_tx, packet_rx) = packet_channel(packet_buffer_size);
        self.supervisor.packet_tx = Some(packet_tx.clone());
        self.packet_rx = Some(packet_rx);

        // Runtime child-liveness channel. Created before any child is
        // spawned so the mDNS/Nostr liveness monitor can clone the sender and
        // self-report its `Child` on exit. The sender stored on `self` is the
        // keep-alive; the rx_loop takes only the receiver, so the channel
        // never closes spuriously while the node runs.
        let (child_exit_tx, child_exit_rx) = tokio::sync::mpsc::channel(16);
        self.child_exit_tx = Some(child_exit_tx);
        self.child_exit_rx = Some(child_exit_rx);
        // The IPv6 adapter's TUN threads and DNS task report on a channel of
        // the adapter's own, opened for this start in the same way; the
        // receive loop maps each exit to its child.
        self.supervisor.exit_rx = Some(self.supervisor.ipv6tun.exits());

        // Interface-presence channel. Created before `create_transports` so
        // every interface-bound transport gets the sender at construction and
        // its very first bind attempt — the one `start_async` makes inline —
        // is already reportable. A boot race therefore reaches the FSM while
        // it is still `Starting`, and start-completion health resolves to
        // `Degraded` on the first publish rather than publishing `Full` and
        // correcting it a moment later.
        let (presence_tx, presence_rx) = tokio::sync::mpsc::channel(16);
        self.transport_presence_tx = Some(presence_tx);
        self.transport_presence_rx = Some(presence_rx);

        // Initialize transports first (before TUN, before Nostr discovery).
        // Creation allocates each transport's id; the supervisor FSM authors
        // the start order over those ids.
        let transport_handles = self.create_transports(&packet_tx).await;
        let transport_ids: Vec<TransportId> =
            transport_handles.iter().map(|h| h.transport_id()).collect();
        let mut pending_handles: HashMap<_, _> = transport_handles
            .into_iter()
            .map(|h| (h.transport_id(), h))
            .collect();

        // Singleton child booleans, with today's exact enable conditions.
        let nostr = self.config().node.rendezvous.nostr.enabled;
        let mdns = self.config().node.rendezvous.lan.enabled;
        // No Tun child when the TUN is app-owned (the embedder pre-set
        // `tun_tx` via `enable_app_owned_tun`) — FIPS does no system-TUN ops;
        // the channels installed before `start` carry both directions.
        let app_tun = self.supervisor.ipv6tun.app_tun();
        let tun = self.config().tun.enabled && !app_tun;
        let dns = self.config().dns.enabled;

        // Worker-pool booleans + counts. Unix only — the workers issue
        // sendmmsg(2) / sendmsg+UDP_GSO on raw fds via `AsRawFd`. Encrypt
        // always spawns on unix; decrypt spawns iff FIPS_DECRYPT_WORKERS != 0.
        // Counts are parsed up-front so the FSM can decide whether the decrypt
        // child exists; the actual spawns run when the SpawnChild actions do.
        #[cfg(unix)]
        let (encrypt_workers, decrypt_workers, encrypt_worker_count, decrypt_worker_count) = {
            let cpu_default = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .max(1);
            let encrypt_worker_count: usize = std::env::var("FIPS_ENCRYPT_WORKERS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(cpu_default)
                .max(1);
            let decrypt_worker_count: usize = std::env::var("FIPS_DECRYPT_WORKERS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(cpu_default);
            #[cfg(test)]
            let decrypt_worker_count =
                if std::mem::take(&mut self.supervisor.staged_pools.no_decrypt) {
                    0
                } else {
                    decrypt_worker_count
                };
            (
                true,
                decrypt_worker_count != 0,
                encrypt_worker_count,
                decrypt_worker_count,
            )
        };
        #[cfg(not(unix))]
        let (encrypt_workers, decrypt_workers) = (false, false);

        // Ask the supervisor FSM for the canonical spawn order.
        let actions = ordered!(
            Mark::Fsm("start"),
            self.supervisor.fsm.step(Event::Start {
                transports: transport_ids,
                encrypt_workers,
                decrypt_workers,
                nostr,
                mdns,
                tun,
                dns,
            })
        );

        // The FSM resolves start-completion health (Full/Degraded/Failed) when
        // `Starting.pending` empties and emits it as a `PublishState`
        // action. Capture that outcome — from the degenerate
        // no-children path (published on the `Event::Start` step itself) or from
        // the final `SubstrateUp`/`SubstrateFailed` below — to drive the
        // start-completion behavior after the spawn loop.
        let mut start_outcome: Option<NodeState> = None;
        for action in &actions {
            if let Action::PublishState(ns) = action {
                start_outcome = Some(*ns);
            }
        }

        // Execute each SpawnChild in order, reporting the outcome back so the
        // FSM's up-set tracks what actually came up. A child that fails to
        // start is logged and reported as `SubstrateFailed`, and start-up
        // continues with the next child. The machine then resolves health:
        // `Failed` if no transport came up, `Degraded` if at least one did
        // but some child failed or is absent. Two driver seams are woven in:
        // the "Transports initialized" info! after the last transport, and
        // the peer-connect after mDNS and before TUN.
        let mut transports_info_emitted = false;
        let mut peer_connect_done = false;
        for action in actions {
            let Action::SpawnChild(child) = action else {
                continue;
            };

            // Post-transport-loop seam: once, after all transport spawns and
            // before the first non-transport child.
            if !transports_info_emitted && !matches!(child, Child::Transport(_)) {
                if !self.transports.is_empty() {
                    info!(count = self.transports.len(), "Transports initialized");
                }
                transports_info_emitted = true;
            }

            // Peer-connect seam: once, immediately before the first Tun-or-Dns
            // child. Connect to static peers before TUN is active so handshake
            // messages can be sent before we start accepting packets.
            if !peer_connect_done && matches!(child, Child::Tun | Child::Dns) {
                if !node_fault!(StartConnectsLate) {
                    self.initiate_peer_connections().await;
                }
                // Attach the IPv6 adapter here, after the peers connect and
                // before its device or DNS responder starts, so what the
                // node knows is in the adapter before its first packet.
                self.check_attach()?;
                self.attach_host();
                peer_connect_done = true;
            }

            let feedback = match child {
                Child::Transport(id) => {
                    let mut handle = pending_handles
                        .remove(&id)
                        .expect("supervisor emitted SpawnChild for a created transport");
                    let transport_type = handle.transport_type().name;
                    let name = handle.name().map(|s| s.to_string());

                    match ordered!(Mark::Start(child), handle.start().await) {
                        Ok(()) => {
                            // Hand the freshly-bound socket to an embedder that
                            // armed `enable_app_owned_udp_fd`, labelled with the
                            // instance it belongs to so two UDP listeners can be
                            // told apart. Non-UDP handles report `None` for the
                            // fd by construction, so no transport-type test is
                            // needed here.
                            #[cfg(unix)]
                            if let (Some(tx), Some(fd)) =
                                (&self.supervisor.udp_fd_tx, handle.raw_fd())
                            {
                                let _ = tx.send(crate::node::AppOwnedUdpSocket {
                                    instance: name.clone(),
                                    fd,
                                });
                            }
                            self.transports.insert(id, handle);
                            Event::SubstrateUp { child }
                        }
                        Err(e) => {
                            if let Some(ref n) = name {
                                warn!(transport_type, name = %n, error = %e, "Transport failed to start");
                            } else {
                                warn!(transport_type, error = %e, "Transport failed to start");
                            }
                            Event::SubstrateFailed { child }
                        }
                    }
                }
                Child::EncryptWorkers => {
                    // A worker that cannot be started degrades the node; it
                    // never stops start-up.
                    #[cfg(unix)]
                    let start = ordered!(
                        Mark::Start(child),
                        self.start_encrypt_workers(encrypt_worker_count)
                    );
                    #[cfg(not(unix))]
                    let start = workers::PoolStart::ALL_LIVE;

                    // `FIPS_DECRYPT_WORKERS=0` disables the pool entirely
                    // and forces the in-line rx_loop decrypt path. When 0
                    // no DecryptWorkers child is emitted, so this info!
                    // sits here — exactly where the decrypt spawn would be
                    // in today's sequence (after the encrypt spawn+info,
                    // before nostr).
                    #[cfg(unix)]
                    if decrypt_worker_count == 0 {
                        // A pool left by an earlier start answers on a
                        // channel nothing reads any more.
                        self.supervisor.decrypt_workers = None;
                        info!("FIPS_DECRYPT_WORKERS=0 → in-line decrypt in rx_loop");
                    }
                    start.event(child)
                }
                Child::DecryptWorkers => {
                    // Shard-owned decrypt pool. A worker that cannot be
                    // started degrades the node; it never stops start-up.
                    #[cfg(unix)]
                    let start = ordered!(
                        Mark::Start(child),
                        self.start_decrypt_workers(decrypt_worker_count)
                    );
                    #[cfg(not(unix))]
                    let start = workers::PoolStart::ALL_LIVE;
                    start.event(child)
                }
                Child::Nostr => {
                    match ordered!(
                        Mark::Start(child),
                        NostrRendezvous::start(
                            self.identity(),
                            self.config().node.rendezvous.nostr.clone(),
                        )
                        .await
                    ) {
                        Ok(runtime) => {
                            // Before the first await: the engine's relay loops
                            // are already running and can replay stored
                            // adverts, which a full cache would refuse for
                            // configured peers it did not know were protected.
                            ordered!(
                                Mark::Part("protected peers"),
                                self.install_advert_protection(&runtime)
                            );
                            ordered!(
                                Mark::Part("offer peers"),
                                self.install_offer_peers(&runtime)
                            );
                            if let Err(err) = ordered!(
                                Mark::Part("initial advert"),
                                self.publish_initial_advert(&runtime).await
                            ) {
                                warn!(error = %err, "Failed to publish initial Nostr overlay advert");
                            }
                            ordered!(
                                Mark::Part("engine set"),
                                self.supervisor.nostr_rendezvous.set_engine(runtime)
                            );
                            ordered!(
                                Mark::Part("start noted"),
                                self.supervisor.nostr_rendezvous.mark_started()
                            );
                            info!("Nostr overlay discovery enabled");
                            Event::SubstrateUp { child }
                        }
                        Err(err) => {
                            warn!(error = %err, "Failed to start Nostr overlay discovery");
                            Event::SubstrateFailed { child }
                        }
                    }
                }
                Child::Mdns => {
                    // Advertise the port of the lowest-TransportId
                    // non-bootstrap operational UDP transport that accepts
                    // inbound handshakes, listing only the address families
                    // its socket receives. Bootstrap transports are not the
                    // node's listening data-plane socket, and the lowest id
                    // keeps the choice independent of HashMap iteration
                    // order. With UDP up but none accepting, browse only:
                    // the node can still dial what it finds, from the
                    // binding mdns_lane gives. With no UDP up, the runtime
                    // refuses to start.
                    let mut udp: Vec<_> = self
                        .transports
                        .iter()
                        .filter(|(id, h)| {
                            h.transport_type().name == "udp"
                                && h.is_operational()
                                && !self.supervisor.nostr_rendezvous.is_bootstrap_transport(id)
                        })
                        .filter_map(|(id, h)| {
                            h.local_addr().map(|addr| {
                                let families =
                                    crate::mdns::AdvertFamilies::of_socket(addr, h.only_v6());
                                (*id, addr.port(), families, h.accept_connections())
                            })
                        })
                        .collect();
                    udp.sort_by_key(|(id, ..)| id.as_u32());
                    let advertised = udp.iter().find(|(.., accepts)| *accepts);
                    let scope = self.lan_rendezvous_scope();
                    let config = self.config().node.rendezvous.lan.clone();
                    let started = match (advertised, udp.first()) {
                        (None, Some((_, _, families, _))) => {
                            ordered!(
                                Mark::Start(child),
                                crate::mdns::LanRendezvous::browse_only(
                                    self.identity(),
                                    scope,
                                    *families,
                                    config,
                                )
                                .await
                            )
                        }
                        _ => {
                            let (port, families) = advertised
                                .map(|(_, port, families, _)| (*port, *families))
                                .unwrap_or((0, crate::mdns::AdvertFamilies::BOTH));
                            ordered!(
                                Mark::Start(child),
                                crate::mdns::LanRendezvous::start_with_families(
                                    self.identity(),
                                    scope,
                                    port,
                                    families,
                                    config,
                                )
                                .await
                            )
                        }
                    };
                    match started {
                        Ok(runtime) => {
                            self.supervisor.lan_rendezvous = Some(runtime);
                            // Held candidates name transports of the previous
                            // run; start the new one empty.
                            self.peering.lan = PendingLan::default();
                            info!("LAN mDNS discovery enabled");
                            Event::SubstrateUp { child }
                        }
                        Err(err) => {
                            debug!(error = %err, "LAN mDNS discovery not started");
                            Event::SubstrateFailed { child }
                        }
                    }
                }
                Child::Tun => {
                    // Initialize TUN interface after transports and peers are
                    // ready.
                    match ordered!(Mark::Start(child), self.supervisor.ipv6tun.open_tun().await) {
                        Some(device) => {
                            // Publish the node-wide limit for whatever is bound
                            // right now. Starting the threads applies it first,
                            // and each later push moves the adapter's ceiling, so
                            // a transport binding or unbinding moves the clamp
                            // instead of leaving it at this instant's value; see
                            // `crate::ipv6tun::tun::MssCeiling`.
                            self.refresh_tun_mss_ceiling();
                            self.warn_shortfall();
                            self.supervisor.ipv6tun.spawn_tun(device)?;
                            Event::SubstrateUp { child }
                        }
                        None => Event::SubstrateFailed { child },
                    }
                }
                Child::Dns => {
                    let up = ordered!(Mark::Start(child), self.supervisor.ipv6tun.start_dns());
                    if up {
                        Event::SubstrateUp { child }
                    } else {
                        Event::SubstrateFailed { child }
                    }
                }
            };

            // Drain any presence edges this child's start produced *before*
            // reporting the child itself. An interface-bound transport whose
            // interface is missing reports absence from inside `start_async`
            // and then reports `SubstrateUp` (absence is a state, not a start
            // failure), so ordering the drain first means start-completion
            // health already knows about the absence when `pending` empties.
            // Otherwise a boot race publishes `Full` and corrects itself a
            // moment later, and every consumer sees a spurious transition.
            if !node_fault!(StartDrainsLate) {
                let _ = self.drain_transport_presence();
            }

            let feedback_actions = ordered!(
                Mark::Fed {
                    child,
                    up: matches!(feedback, Event::SubstrateUp { .. }),
                },
                self.supervisor.fsm.step(feedback)
            );
            for action in &feedback_actions {
                if let Action::PublishState(ns) = action {
                    start_outcome = Some(*ns);
                }
            }
            if node_fault!(StartDrainsLate) {
                let _ = self.drain_transport_presence();
            }
            if node_fault!(StartConnectsLate) && matches!(child, Child::Tun) {
                self.initiate_peer_connections().await;
            }
        }

        // Late edges: a transport that bound after its `SubstrateUp` was
        // reported, or one that detached during a later child's bring-up.
        if let Some(ns) = self.drain_transport_presence() {
            start_outcome = Some(ns);
        }

        // Seams that never triggered inside the loop: the "Transports
        // initialized" info! when there was no non-transport child, and the
        // peer-connect when there was no Tun/Dns child (it then runs here,
        // after the last child).
        if !transports_info_emitted && !self.transports.is_empty() {
            info!(count = self.transports.len(), "Transports initialized");
        }
        if !peer_connect_done {
            self.initiate_peer_connections().await;
            self.check_attach()?;
            self.attach_host();
        }
        // Whatever the adapter has not taken by now (no TUN threads came up)
        // is applied by its own task from here on.
        ordered!(Mark::RunLink, self.supervisor.ipv6tun.run_link());

        // Publish the FSM-resolved start-completion state.
        let outcome = start_outcome
            .expect("supervisor publishes a start-completion state when bring-up resolves");
        ordered!(Mark::State(outcome), self.supervisor.state = outcome);

        match outcome {
            NodeState::Failed => {
                // Zero transports came up — fatal. Tear down cleanly any
                // children that DID come up (a failed start must not leave the
                // node half-up), then return an error. `broadcast_disconnect =
                // false`: there is nothing to gracefully disconnect on a start
                // that never reached service. The daemon exits on this error.
                warn!(
                    "Node start failed: no operational transports came up; tearing down partially-started children"
                );
                let up = self.reconstruct_supervised_up();
                ordered!(
                    Mark::Seeded,
                    self.supervisor.fsm = SupervisorFsm::running_with(up)
                );
                let teardown = ordered!(Mark::Fsm("stop"), self.supervisor.fsm.step(Event::Stop));
                self.execute_teardown(teardown, false).await;
                return Err(NodeError::NoOperationalTransports);
            }
            NodeState::Degraded => {
                // Operational but missing one or more configured optional
                // children. Enumerate them for the operator, then proceed —
                // a degraded node serves traffic.
                warn!(
                    degraded_children = ?self.supervisor.fsm.degraded_children(),
                    absent_interfaces = ?self.supervisor.fsm.absent(),
                    "Node started DEGRADED: one or more configured optional children failed to \
                     start, or a configured interface is absent"
                );
            }
            _ => {}
        }

        // Runtime liveness monitor for the two poll-observable children (mDNS +
        // Nostr). Unlike the TUN threads and DNS task, these expose no exit hook,
        // so one task polls their `is_finished` accessors every 2s and reports
        // `Child::Mdns` / `Child::Nostr` on exit. It self-terminates once both
        // have been reported (or were never present), and is only armed when at
        // least one of them is actually running.
        let mon_lan = self.supervisor.lan_rendezvous.clone();
        let mon_nostr = self.supervisor.nostr_rendezvous.engine_arc();
        if let Some(mon_tx) = self.child_exit_tx.clone()
            && (mon_lan.is_some() || mon_nostr.is_some())
        {
            tokio::spawn(async move {
                let mut mdns_reported = mon_lan.is_none();
                let mut nostr_reported = mon_nostr.is_none();
                while !(mdns_reported && nostr_reported) {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if !mdns_reported && mon_lan.as_ref().is_some_and(|l| l.is_finished()) {
                        let _ = mon_tx.send(Child::Mdns).await;
                        mdns_reported = true;
                    }
                    if !nostr_reported && mon_nostr.as_ref().is_some_and(|n| n.is_finished()) {
                        let _ = mon_tx.send(Child::Nostr).await;
                        nostr_reported = true;
                    }
                }
            });
        }

        // Transport-medium change detection. Spawned after bring-up so its
        // first sample sees the transports the node actually came up with, and
        // outside the FSM's child set for the reason documented on
        // `Supervisor::netmon_rx`: a detector that dies costs recovery latency,
        // not health.
        let netmon_cfg = self.config().node.netmon.clone();
        if netmon_cfg.enabled {
            let (rx, task) = ordered!(
                Mark::Watch,
                crate::node::netmon::spawn_detector(
                    netmon_cfg,
                    self.entities_snapshot.clone(),
                    self.netmon_trigger.clone(),
                )
            );
            self.supervisor.netmon_rx = Some(rx);
            self.supervisor.netmon_task = Some(task);
        } else {
            crate::node::handlers::netmon::warn_detection_disabled();
        }

        // An app-owned TUN spawns no Tun child, so the check the Tun child
        // makes runs here, once the transports are up.
        if app_tun {
            self.warn_shortfall();
        }

        info!("Node started:");
        info!("       state: {}", self.supervisor.state);
        info!("  transports: {}", self.transports.len());
        info!(" connections: {}", self.connection_count());
        Ok(())
    }

    /// Stop the node.
    ///
    /// Shuts down TUN interface, stops I/O threads, and transitions to
    /// the Stopped state.
    pub async fn stop(&mut self) -> Result<(), NodeError> {
        if !self.supervisor.state.can_stop() {
            return Err(NodeError::NotStarted);
        }
        ordered!(
            Mark::State(NodeState::Stopping),
            self.supervisor.state = NodeState::Stopping
        );
        info!(state = %self.supervisor.state, "Node stopping");

        // Reconstruct the supervised up-set from observed runtime presence and
        // let the FSM author the teardown order (dns → nostr → mdns →
        // transports (ascending id) → tun).
        let up = self.reconstruct_supervised_up();
        ordered!(
            Mark::Seeded,
            self.supervisor.fsm = SupervisorFsm::running_with(up)
        );
        let actions = ordered!(Mark::Fsm("stop"), self.supervisor.fsm.step(Event::Stop));

        // Execute the teardown plan. `broadcast_disconnect = true`: the
        // immediate-stop path owns the single shutdown-Disconnect fan-out,
        // which the helper emits at the Dns→rest seam.
        self.execute_teardown(actions, true).await;

        // Stop and join the profile writer thread if a capture is armed.
        // Idempotent, and compiled away in a default build.
        crate::instr::shutdown();

        ordered!(
            Mark::State(NodeState::Stopped),
            self.supervisor.state = NodeState::Stopped
        );
        info!(state = %self.supervisor.state, "Node stopped");
        Ok(())
    }

    /// Execute an ordered `StopChild` teardown plan authored by the supervisor
    /// FSM, reporting each `ChildStopped` back so the machine reaches `Stopped`.
    ///
    /// This is the teardown body factored out of [`Self::stop`] so the drain
    /// path can reuse the exact same per-child teardown and channel-drop
    /// ordering. Two driver seams are woven in at their current positions:
    ///
    /// - **Seam (a), the shutdown-Disconnect fan-out** (after any Dns teardown,
    ///   before everything else) is gated on `broadcast_disconnect`. The
    ///   immediate `stop()` path passes `true` and emits it here; the drain path
    ///   passes `false` because it already broadcast once at drain entry and
    ///   must not re-broadcast.
    /// - **Seam (b), dropping the packet channels** (after all transports, before
    ///   TUN) always runs.
    async fn execute_teardown(&mut self, actions: Vec<Action>, broadcast_disconnect: bool) {
        // The TUN goes down here, so the IPv6-minimum warning is not judged
        // again until a later start's TUN comes up.
        ordered!(Mark::Idle, self.node_mtu.idle_short());
        // `broadcast_disconnect = false` (drain path) marks the fan-out already
        // done so neither the in-loop seam nor the trailing seam fires.
        let mut disconnect_done = !broadcast_disconnect;
        let mut packet_taken = false;
        for action in actions {
            let Action::StopChild(child) = action else {
                continue;
            };

            // Seam (a): send disconnect notifications to all active peers
            // before closing transports — after any Dns teardown, before
            // everything else.
            if !disconnect_done && !matches!(child, Child::Dns) && !node_fault!(StopSkipsSeam) {
                self.send_disconnect_to_all_peers(DisconnectReason::Shutdown)
                    .await;
                disconnect_done = true;
            }

            // Seam (b): drop the packet channels after all transports have
            // stopped and before the TUN teardown.
            if !packet_taken && matches!(child, Child::Tun) && !node_fault!(StopDropsLate) {
                self.supervisor.packet_tx.take();
                self.packet_rx.take();
                self.detach_host().await;
                packet_taken = true;
            }

            match child {
                Child::Dns => {
                    ordered!(Mark::Stop(child), self.supervisor.ipv6tun.stop_dns());
                }
                Child::Nostr => {
                    // Stop Nostr overlay discovery background work. The
                    // published advert is not withdrawn; it ages out by its
                    // NIP-40 expiration.
                    if let Some(bootstrap) = self.supervisor.nostr_rendezvous.take_engine()
                        && let Err(e) = ordered!(Mark::Stop(child), bootstrap.shutdown().await)
                    {
                        warn!(error = %e, "Failed to shutdown Nostr overlay discovery");
                    }
                }
                Child::Mdns => {
                    // Tear down LAN mDNS responder + browser. Best-effort: the
                    // OS will eventually time the advert out via its TTL even if
                    // we don't get a clean unregister out before the daemon exits.
                    if let Some(lan) = self.supervisor.lan_rendezvous.take() {
                        ordered!(Mark::Stop(child), lan.shutdown().await);
                    }
                }
                Child::Transport(id) => {
                    // Shutdown transport (they're packet producers)
                    if let Some(mut handle) = self.transports.remove(&id) {
                        let transport_type = handle.transport_type().name;
                        // A send queued on an encrypt worker holds the
                        // listen socket past the transport's stop.
                        #[cfg(unix)]
                        if let crate::transport::TransportHandle::Udp(udp) = &handle
                            && let Some(socket) = udp.async_socket()
                        {
                            self.supervisor.watch_socket(socket.watch());
                        }
                        match ordered!(Mark::Stop(child), handle.stop().await) {
                            Ok(()) => {
                                info!(transport_id = %id, transport_type, "Transport stopped");
                            }
                            Err(e) => {
                                warn!(
                                    transport_id = %id,
                                    transport_type,
                                    error = %e,
                                    "Transport stop failed"
                                );
                            }
                        }
                    }
                }
                Child::Tun => {
                    // Shutdown TUN interface
                    ordered!(Mark::Stop(child), self.supervisor.ipv6tun.stop_tun().await);
                }
                Child::EncryptWorkers | Child::DecryptWorkers => {
                    // Worker pools are never torn down in stop() (matches
                    // today); the FSM never emits StopChild for them, so this
                    // is unreachable.
                }
            }

            ordered!(
                Mark::Stopped(child),
                self.supervisor.fsm.step(Event::ChildStopped { child })
            );
        }

        // Seams that never triggered inside the loop (no non-Dns child for the
        // disconnect fan-out, no Tun child for dropping the packet channels).
        if !disconnect_done {
            self.send_disconnect_to_all_peers(DisconnectReason::Shutdown)
                .await;
        }
        if !packet_taken {
            self.supervisor.packet_tx.take();
            self.packet_rx.take();
            self.detach_host().await;
        }

        // A socket still open would hold the listen port against the next
        // start. After the transports and the packet channel, which a
        // connected socket's drain thread may be waiting on.
        #[cfg(unix)]
        self.close_udp_sockets().await;

        // The medium-change detector is a bare task with no teardown protocol
        // of its own: it holds no node state and owns nothing but a timer, so
        // aborting it is the whole shutdown. Dropping the receiver would also
        // end it at its next send, but only after one more poll interval, and a
        // stopped node should not still be sampling the network.
        if let Some(task) = self.supervisor.netmon_task.take() {
            ordered!(Mark::WatchEnd, task.abort());
        }
        self.supervisor.netmon_rx.take();
    }

    /// Tell the supervisor FSM that `child` exited on its own at runtime, and
    /// publish the health it resolves. Shared by the child-exit channel's arm
    /// in the rx loop and the tick's worker-liveness sweep, which steps the FSM
    /// directly because it runs on the loop that drains that channel.
    pub(in crate::node) fn step_child_exited(&mut self, child: Child) {
        let actions = ordered!(
            Mark::Fsm("child exited"),
            self.supervisor.fsm.step(Event::ChildExited { child })
        );
        for action in actions {
            if let Action::PublishState(ns) = action {
                ordered!(Mark::State(ns), self.supervisor.state = ns);
            }
        }
    }

    /// Feed every queued interface-presence edge to the supervisor FSM,
    /// returning the last [`NodeState`] it asked to publish (if any).
    ///
    /// Non-blocking: it drains what is already queued and returns. Used during
    /// bring-up, where the rx_loop's presence arm is not running yet — from
    /// then on that arm owns the same translation.
    pub(in crate::node) fn drain_transport_presence(&mut self) -> Option<NodeState> {
        mark!(Mark::Presence {
            transports: self.transports.len(),
        });
        let mut edges = Vec::new();
        if let Some(rx) = self.transport_presence_rx.as_mut() {
            while let Ok(edge) = rx.try_recv() {
                edges.push(edge);
            }
        }

        let mut published = None;
        let saw_edge = !edges.is_empty();
        for edge in edges {
            // Health is policy-filtered; the MTU refresh below is not. See
            // `saw_edge`.
            if !edge.health_relevant {
                continue;
            }
            let child = Child::Transport(edge.transport_id);
            let event = if edge.present {
                Event::ChildPresent { child }
            } else {
                Event::ChildAbsent { child }
            };
            let actions = ordered!(Mark::Fsm("presence"), self.supervisor.fsm.step(event));
            for action in actions {
                if let Action::PublishState(ns) = action {
                    published = Some(ns);
                }
            }
        }
        if saw_edge {
            // A bind or unbind changes which transports are bound, and so the
            // node's egress MTU floor. During bring-up a transport's edges
            // are drained before the adapter attaches, and the attach hands
            // the adapter the limit this leaves published; an edge after the
            // attach is pushed to it.
            self.refresh_tun_mss_ceiling();
        }
        published
    }

    /// Reconstruct the supervised up-set from observed runtime presence, so the
    /// FSM authors the teardown order regardless of how the node reached
    /// `Running`. Worker pools are deliberately excluded: today's teardown never
    /// stops them. Shared by [`Self::stop`] and [`Self::enter_drain`].
    fn reconstruct_supervised_up(&self) -> Vec<Child> {
        let mut up: Vec<Child> = Vec::new();
        if self.supervisor.ipv6tun.dns_up() {
            up.push(Child::Dns);
        }
        if self.supervisor.nostr_rendezvous.engine().is_some() {
            up.push(Child::Nostr);
        }
        if self.supervisor.lan_rendezvous.is_some() {
            up.push(Child::Mdns);
        }
        for id in self.transports.keys() {
            up.push(Child::Transport(*id));
        }
        if self.supervisor.ipv6tun.tun_up() {
            up.push(Child::Tun);
        }
        up
    }

    /// Enter the bounded graceful drain **in place**, called once by
    /// [`Self::run_rx_loop_with_shutdown`] when the shutdown signal fires.
    ///
    /// Seeds the FSM at `Running` from observed presence (same pattern as
    /// [`Self::stop`]), steps it into `Draining`, and executes the entry
    /// actions: broadcast a single shutdown `Disconnect`, and for
    /// `SetPeeringDesired(Empty)` clear the reconciler's retry schedule.
    /// `SuspendReplenish` needs no action, because `Gate::from_state` already
    /// suspends the reconciler for the whole `Draining` state, and `SetTimer`
    /// is ignored, because the bounded wait is the rx loop's deadline arm.
    /// Teardown is deferred to [`Self::finish_shutdown`].
    ///
    /// Called from an rx-loop `select!` arm body: the channel receivers are
    /// already moved into the loop's locals, so borrowing `self` here is sound.
    pub(in crate::node) async fn enter_drain(&mut self) {
        let up = self.reconstruct_supervised_up();
        ordered!(
            Mark::Seeded,
            self.supervisor.fsm = SupervisorFsm::running_with(up)
        );

        let drain_timeout = self.config().node.drain_timeout();
        // Absolute driver-clock ms, carried into `Draining`/`SetTimer` for
        // observability; the real bounded wait is the rx loop's deadline arm.
        let deadline_ms = Self::now_ms().saturating_add(drain_timeout.as_millis() as u64);

        let actions = ordered!(
            Mark::Fsm("drain"),
            self.supervisor.fsm.step(Event::Drain { deadline_ms })
        );

        // Publish the operator-visible `Draining` state (a direct write, like
        // the other `self.state` transitions this module uses). The
        // FSM-owned `PublishState` *action* is not needed for this single
        // transition; it carries only health outcomes, which a direct write
        // cannot express.
        ordered!(
            Mark::State(NodeState::Draining),
            self.supervisor.state = NodeState::Draining
        );
        info!(state = %self.supervisor.state, "Node draining");

        for action in actions {
            match action {
                Action::BroadcastDisconnect => {
                    self.send_disconnect_to_all_peers(DisconnectReason::Shutdown)
                        .await;
                }
                Action::SetTimer(_, _) => {
                    // The rx loop owns the bounded wait; the FSM's timer is
                    // carried for observability only. No-op here.
                }
                Action::SetPeeringDesired(PeeringDesired::Empty) => {
                    // reconciler drain-gate: clear the queued
                    // retry schedule so the disconnects the drain itself causes
                    // cannot leave reconnect entries behind.
                    self.peering.reconciler.retry_pending.clear();
                }
                Action::SuspendReplenish => {
                    // reconciler drain-gate: no extra latch needed. The whole
                    // drain window is `Gate::Suspended`
                    // (`Gate::from_state(NodeState::Draining)`), so the per-tick
                    // retry-dial reconcile and every peer-loss reflex read that
                    // gate and self-suppress for the duration of the drain.
                }
                Action::SpawnChild(_) | Action::StopChild(_) | Action::PublishState(_) => {
                    // Drain entry never emits child or publish-state actions
                    // (the `Draining` state is a direct write above); ignore
                    // defensively.
                }
            }
        }

        info!(
            drain_timeout_secs = drain_timeout.as_secs(),
            peers = self.peers.len(),
            "Draining: broadcast shutdown Disconnect, waiting for peers to clear"
        );
    }

    /// Finish shutdown after [`Self::run_rx_loop_with_shutdown`] returns.
    ///
    /// Branches on the supervisor's state:
    /// - if the loop drained (FSM in `Draining`), close the window
    ///   (`DrainDeadlineElapsed`) and tear down **without re-broadcasting** —
    ///   the fan-out already went out at drain entry;
    /// - otherwise the loop exited some other way (the packet channel closed
    ///   while still `Running` — the degenerate/error path), so fall back to the
    ///   immediate [`Self::stop`] (which broadcasts and tears down).
    pub async fn finish_shutdown(&mut self) {
        if self.supervisor.fsm.is_draining() {
            ordered!(
                Mark::State(NodeState::Stopping),
                self.supervisor.state = NodeState::Stopping
            );
            info!(state = %self.supervisor.state, "Node stopping (drain complete)");
            let stop_actions = ordered!(
                Mark::Fsm("drain deadline"),
                self.supervisor.fsm.step(Event::DrainDeadlineElapsed)
            );
            self.execute_teardown(stop_actions, false).await;
            crate::instr::shutdown();
            ordered!(
                Mark::State(NodeState::Stopped),
                self.supervisor.state = NodeState::Stopped
            );
            info!(state = %self.supervisor.state, "Node stopped");
        } else if let Err(e) = self.stop().await {
            warn!(error = %e, "Error during shutdown");
        }
    }

    /// Send disconnect notifications to all active peers.
    ///
    /// Best-effort: send failures are logged and ignored since the transport
    /// may already be degraded. This runs before transports are shut down.
    async fn send_disconnect_to_all_peers(&mut self, reason: DisconnectReason) {
        mark!(Mark::Disconnects {
            transports: self.transports.len(),
        });
        // Collect node_addrs to avoid borrow conflict with send helper
        let peer_addrs: Vec<NodeAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_session())
            .map(|(addr, _)| *addr)
            .collect();

        if peer_addrs.is_empty() {
            debug!(
                total_peers = self.peers.len(),
                "No sendable peers for disconnect notification"
            );
            return;
        }

        let mut sent = 0usize;
        for node_addr in &peer_addrs {
            if self.send_disconnect_to_peer(node_addr, reason).await {
                sent += 1;
            }
        }

        info!(sent, total = peer_addrs.len(), reason = %reason, "Sent disconnect notifications");
    }

    /// Send a Disconnect notification to a single peer.
    ///
    /// Best-effort: a send failure (peer already gone, transport down) is
    /// logged and swallowed so callers can proceed with teardown regardless.
    /// Returns `true` if the message was sent successfully.
    async fn send_disconnect_to_peer(
        &mut self,
        node_addr: &NodeAddr,
        reason: DisconnectReason,
    ) -> bool {
        let plaintext = Disconnect::new(reason).encode();
        match self
            .send_encrypted_link_message(node_addr, &plaintext)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                debug!(
                    peer = %self.peer_display_name(node_addr),
                    error = %e,
                    "Failed to send disconnect (transport may be down)"
                );
                false
            }
        }
    }

    fn static_peer_addresses(&self, peer_config: &PeerConfig) -> Vec<PeerAddress> {
        peer_config
            .addresses_by_priority()
            .into_iter()
            .cloned()
            .collect()
    }

    /// The transport and address a configured peer address dials to, or
    /// `None` (logged at debug) if no operational transport can carry it.
    /// For a caller about to dial; [`Node::pair_of`] is the same without the
    /// line.
    pub(in crate::node) fn resolve_peer_address(
        &self,
        addr: &PeerAddress,
    ) -> Option<(TransportId, TransportAddr)> {
        self.pair_of(addr)
            .inspect_err(|unresolved| {
                debug!(
                    transport = %addr.transport,
                    addr = %addr.addr,
                    error = unresolved.error.as_ref().map(tracing::field::display),
                    "{}",
                    unresolved.why
                );
            })
            .ok()
    }

    /// The transport and address a configured peer address dials to, or why
    /// no operational transport can carry it.
    ///
    /// The transport field may name a specific instance (`"udp/aware"`):
    /// the type half picks the resolver, the instance half is handed to
    /// whichever resolver can honour it, and only the UDP one can. The
    /// `"nat"` pseudo-address is not resolved here; callers handle it.
    pub(in crate::node) fn pair_of(
        &self,
        addr: &PeerAddress,
    ) -> Result<(TransportId, TransportAddr), Unresolved> {
        let spec = addr.spec();
        if addr.transport == "ethernet" {
            return self
                .resolve_ethernet_addr(&addr.addr)
                .map_err(|e| Unresolved::from_error("Failed to resolve Ethernet address", e));
        }
        if addr.transport == "ble" {
            #[cfg(ble_available)]
            return self
                .resolve_ble_addr(&addr.addr)
                .map_err(|e| Unresolved::from_error("Failed to resolve BLE address", e));
            #[cfg(not(ble_available))]
            return Err(Unresolved::new("BLE transport not available on this build"));
        }
        let tid = if spec.kind == "udp"
            && let Ok(remote_socket_addr) = addr.addr.parse::<SocketAddr>()
        {
            let (id, dial) = self
                .find_udp_transport_for_remote_addr(remote_socket_addr, spec.instance)
                .ok_or(Unresolved::new(
                    "No compatible operational UDP transport for address",
                ))?;
            if dial != remote_socket_addr {
                return Ok((id, TransportAddr::from_socket_addr(dial)));
            }
            id
        } else if spec.instance.is_some() {
            // Only the UDP resolver above can honour an instance name.
            // Matching any instance of the type here would be the silent
            // wrong-lane substitution this whole mechanism exists to
            // prevent, so refuse instead.
            return Err(Unresolved::new(
                "Instance-qualified address for a transport type that \
                 does not support instance selection",
            ));
        } else {
            self.find_transport_for_type(spec.kind)
                .ok_or(Unresolved::new("No operational transport for address type"))?
        };
        Ok((tid, TransportAddr::from_string(&addr.addr)))
    }

    async fn attempt_peer_address_list(
        &mut self,
        peer_config: &PeerConfig,
        peer_identity: PeerIdentity,
        allow_bootstrap_nat: bool,
        source: Provenance,
        addresses: &[PeerAddress],
    ) -> Result<(), NodeError> {
        let peer_node_addr = *peer_identity.node_addr();
        let mut attempted = 0usize;
        let max_attempts = self.path_candidate_attempt_budget(&peer_node_addr);
        if max_attempts == 0 {
            return Err(NodeError::NoTransportForType(format!(
                "no outbound slots available for {}",
                peer_config.npub
            )));
        }

        for addr in addresses {
            if attempted >= max_attempts {
                break;
            }
            // The transport field may name a specific instance
            // (`"udp/aware"`); everything below dispatches on the type half
            // and hands the instance half to whichever resolver can honour it.
            if addr.is_nat() {
                if !allow_bootstrap_nat {
                    continue;
                }
                if self
                    .supervisor
                    .nostr_rendezvous
                    .request_nostr_bootstrap(peer_config)
                    .await
                {
                    attempted = attempted.saturating_add(1);
                }
                continue;
            }

            let Some((transport_id, remote_addr)) = self.resolve_peer_address(addr) else {
                continue;
            };
            let remote_addr = match source {
                Provenance::Held => remote_addr,
                Provenance::OpenAdvert => {
                    let vetted = self
                        .vet_open_address(&peer_config.npub, transport_id, remote_addr)
                        .await;
                    let Some(vetted) = vetted else {
                        continue;
                    };
                    vetted
                }
            };

            if self.is_connecting_to_peer_on_path(&peer_node_addr, transport_id, &remote_addr) {
                continue;
            }

            match self
                .initiate_connection(transport_id, remote_addr, Some(peer_identity))
                .await
            {
                Ok(()) => attempted = attempted.saturating_add(1),
                Err(e @ NodeError::AccessDenied(_)) => return Err(e),
                Err(e) => {
                    debug!(
                        npub = %peer_config.npub,
                        transport_id = %transport_id,
                        error = %e,
                        "Connection attempt failed, trying next address"
                    );
                }
            }
        }

        if attempted > 0 {
            return Ok(());
        }

        Err(NodeError::NoTransportForType(format!(
            "no operational transport for any of {}'s addresses",
            peer_config.npub
        )))
    }

    async fn queue_open_discovery_retries(&mut self, bootstrap: &std::sync::Arc<NostrRendezvous>) {
        self.run_open_discovery_sweep(bootstrap, None).await;
    }

    /// Open-discovery cache sweep — drains the cached overlay adverts and
    /// enqueues retries for eligible peers via the sans-IO reconciler's overlay
    /// layer.
    ///
    /// The driver builds the [`DiscoveryPools`] overlay input from
    /// `bootstrap.cached_open_discovery_candidates(64, &skip)` (the I/O), excluding the
    /// node's own advert (the sans-IO core has no self-identity
    /// input), and supplies the configured-npub set, the per-npub cooldown set,
    /// and the startup-sweep max-age. `max_age_secs` is `None` for the per-tick
    /// sweep and `Some(startup_sweep_max_age_secs)` for the one-shot startup
    /// sweep.
    ///
    /// The core reproduces the old sweep's full skip order, configured-advert
    /// expedite, and enqueue budget internally: it inserts due-now entries into
    /// the relocated `retry_pending`, and the retry-slot `process_pending_retries`
    /// dials them later in the same tick (two-phase). This
    /// calls the reconciler's `reconcile_overlay` (the overlay layer only) —
    /// NOT the monolithic `reconcile()` — so the always-on retry-dial phase does
    /// not re-fire at this slot (which would double-dial the due entries and
    /// apply the per-tick 16-cap twice). The returned `ScheduleRetry` actions
    /// name exactly the newly enqueued peers; the driver consumes them to
    /// pre-seed the alias + identity caches for that set (the old sweep's
    /// per-enqueue `peer_aliases` / `register_identity` side effects).
    pub(in crate::node) async fn run_open_discovery_sweep(
        &mut self,
        bootstrap: &std::sync::Arc<NostrRendezvous>,
        max_age_secs: Option<u64>,
    ) {
        if !self.config().node.rendezvous.nostr.enabled
            || self.config().node.rendezvous.nostr.policy
                != crate::config::NostrRendezvousPolicy::Open
        {
            return;
        }

        let now_ms = Self::now_ms();
        let peering_now = Self::peering_now();
        let self_node_addr = *self.identity().node_addr();

        let configured_npubs = self
            .config()
            .peers()
            .iter()
            .map(|peer| peer.npub.clone())
            .collect::<HashSet<_>>();

        // Drain the cached overlay adverts (the I/O). Exclude our own advert
        // (O6): the sans-IO core has no self-identity input, so the driver
        // filters self here, reproducing the old sweep's self-skip. The cooldown
        // set mirrors the old per-candidate `bootstrap.cooldown_until` skip.
        //
        // `candidate_identities` keeps each forwarded candidate's `PeerIdentity`
        // keyed by NodeAddr so that, once the core decides which candidates to
        // enqueue, the driver can pre-seed the alias + identity caches for
        // exactly that set (below) — reproducing the old sweep's per-enqueue
        // `peer_aliases` / `register_identity` side effects byte-for-byte.
        let now_secs = now_ms / 1000;
        // Authors the sweep is certain to pass over without acting: those with
        // an established link, and unconfigured authors already queued. Left
        // out of the cache's window so they cannot take its slots.
        let skip = self
            .peers
            .values()
            .map(|peer| peer.npub_str().to_string())
            .chain(
                self.peering
                    .reconciler
                    .retry_pending
                    .values()
                    .map(|state| state.peer_config.npub.clone())
                    .filter(|npub| !configured_npubs.contains(npub)),
            )
            .collect::<HashSet<_>>();
        let candidates = bootstrap.cached_open_discovery_candidates(64, &skip).await;
        // `cached` and the self buckets feed the operator sweep summary below: the
        // raw cache size and the self-advert filter are the driver's to count,
        // since the sans-IO core never sees self (it is excluded from the pool).
        // The old sweep checked self at position 4 — *after* the age and
        // configured filters, which `continue` first — so a stale (startup only)
        // or self-configured own-advert was attributed to `skipped_age` /
        // `skipped_configured`, not `skipped_self`. Reproduce that precedence here
        // (the two predicates that preceded the old self check) so the restored
        // summary buckets self exactly as before; only a self-advert that clears
        // both counts as `skipped_self`.
        let cached_count = candidates.len();
        let mut skipped_self = 0usize;
        let mut skipped_self_as_age = 0usize;
        let mut skipped_self_as_configured = 0usize;
        let mut overlay = Vec::with_capacity(candidates.len());
        let mut overlay_cooldown = HashSet::new();
        let mut candidate_identities: HashMap<NodeAddr, PeerIdentity> = HashMap::new();
        for (npub, endpoints, created_at_secs) in candidates {
            if let Ok(identity) = PeerIdentity::from_npub(&npub) {
                let node_addr = *identity.node_addr();
                if node_addr == self_node_addr {
                    if max_age_secs
                        .is_some_and(|max_age| now_secs.saturating_sub(created_at_secs) > max_age)
                    {
                        skipped_self_as_age = skipped_self_as_age.saturating_add(1);
                    } else if configured_npubs.contains(&npub) {
                        skipped_self_as_configured = skipped_self_as_configured.saturating_add(1);
                    } else {
                        skipped_self = skipped_self.saturating_add(1);
                    }
                    continue;
                }
                candidate_identities.insert(node_addr, identity);
            }
            if bootstrap.cooldown_until(&npub, now_ms).is_some() {
                overlay_cooldown.insert(npub.clone());
            }
            // Mapped here, on the sweep's clock, which the reconciler's
            // `wall_ms` reads too.
            overlay.push(OverlayRow {
                addresses: RendezvousDriver::overlay_addresses(&endpoints, now_ms),
                npub,
                created_at_secs,
            });
        }

        let pools = DiscoveryPools {
            overlay,
            configured_npubs,
            overlay_cooldown,
            startup_sweep_max_age_secs: max_age_secs,
            ..DiscoveryPools::default()
        };

        let policy = self.build_peering_policy(Vec::new());
        let observed = self.observe_peering();
        let budget = self.build_peering_budget();
        let gate = Gate::from_state(self.supervisor.state);

        // Two-phase enqueue: reconcile_overlay inserts due-now
        // entries into retry_pending; the retry slot dials them. The core emits
        // a `ScheduleRetry` for exactly the NEW enqueues (the configured-advert
        // expedite bumps `retry_after` without emitting), which is precisely
        // the set the old sweep pre-seeded — its `register_identity` /
        // `peer_aliases` sat after every skip `continue`, so only enqueued
        // candidates reached it. Consuming the core's own output here to drive
        // that I/O bookkeeping is legitimate sans-IO: the core decides WHICH to
        // enqueue, the driver performs the side effects for exactly that set.
        let (actions, tally) = self.peering.reconciler.reconcile_overlay(
            &policy,
            &observed,
            &budget,
            &pools,
            peering_now,
            now_ms,
            gate,
        );

        for action in actions {
            let PeeringAction::ScheduleRetry { peer, .. } = action else {
                continue;
            };
            let Some(identity) = candidate_identities.get(&peer).copied() else {
                continue;
            };
            self.peer_aliases
                .entry(peer)
                .or_insert_with(|| identity.short_npub());
            self.register_identity(peer, identity.pubkey_full());
        }

        // Operator-facing sweep summary. Restores the log dropped when the sweep
        // moved into the sans-IO core: the core tallies each enqueue/skip
        // decision, the driver adds the two values only it holds (`cached`, the
        // raw cache size, and `skipped_self`), derives the caller label from the
        // sweep kind (startup passes a max-age, per-tick passes `None`), and
        // reproduces the old summarize gate (always on startup; per-tick only
        // when something was enqueued). Only summarizes when the core actually
        // reconciled — a not-running/suspended gate yields an empty default tally
        // that must not read as "ran, enqueued nothing".
        if matches!(gate, Gate::Reconciling) {
            let caller = if max_age_secs.is_some() {
                "startup"
            } else {
                "per-tick"
            };
            if tally.budget_zero {
                debug!(
                    caller = %caller,
                    "open-discovery sweep: enqueue budget is 0, skipping"
                );
            } else if caller == "startup" || tally.enqueued > 0 {
                // Fold the self-advert cases the old sweep attributed to the age
                // and configured buckets back into those buckets.
                let skipped_age = tally.skipped_age + skipped_self_as_age;
                let skipped_configured = tally.skipped_configured + skipped_self_as_configured;
                let skipped_total = skipped_self
                    + skipped_age
                    + skipped_configured
                    + tally.skipped_connected
                    + tally.skipped_retry_pending
                    + tally.skipped_connecting
                    + tally.skipped_no_endpoints
                    + tally.skipped_invalid_npub
                    + tally.skipped_cooldown;
                info!(
                    caller = %caller,
                    cached = cached_count,
                    queued = tally.enqueued,
                    skipped_age = skipped_age,
                    skipped_configured = skipped_configured,
                    skipped_self = skipped_self,
                    skipped_connected = tally.skipped_connected,
                    skipped_retry_pending = tally.skipped_retry_pending,
                    skipped_connecting = tally.skipped_connecting,
                    skipped_no_endpoints = tally.skipped_no_endpoints,
                    skipped_invalid_npub = tally.skipped_invalid_npub,
                    skipped_cooldown = tally.skipped_cooldown,
                    skipped_total = skipped_total,
                    "open-discovery sweep complete"
                );
            }
        }
    }

    /// One-shot startup sweep: runs once after the configured settle
    /// delay, iterating the cached overlay adverts and queueing retries
    /// for any peer with a recent enough advert that we haven't already
    /// configured statically or established a link to.
    ///
    /// Gated identically to [`run_open_discovery_sweep`]: requires
    /// `node.rendezvous.nostr.enabled` and `policy == open`.
    pub(in crate::node) async fn maybe_run_startup_open_discovery_sweep(
        &mut self,
        bootstrap: &std::sync::Arc<NostrRendezvous>,
    ) {
        if self.supervisor.nostr_rendezvous.startup_sweep_done() {
            return;
        }
        if !self.config().node.rendezvous.nostr.enabled
            || self.config().node.rendezvous.nostr.policy
                != crate::config::NostrRendezvousPolicy::Open
        {
            // Mark done so we don't keep re-checking on every tick.
            self.supervisor.nostr_rendezvous.set_startup_sweep_done();
            return;
        }
        let Some(started_at_ms) = self.supervisor.nostr_rendezvous.started_at_ms() else {
            return;
        };
        // The delay is measured on the monotonic clock the start was
        // stamped on; the advert-age filter in the sweep stays on the wall
        // clock, because advert timestamps are wall time.
        let now_ms = crate::time::mono_ms();
        let delay_ms = self
            .config()
            .node
            .rendezvous
            .nostr
            .startup_sweep_delay_secs
            .saturating_mul(1000);
        if now_ms < started_at_ms.saturating_add(delay_ms) {
            return;
        }

        let max_age_secs = self
            .config()
            .node
            .rendezvous
            .nostr
            .startup_sweep_max_age_secs;
        self.run_open_discovery_sweep(bootstrap, Some(max_age_secs))
            .await;
        self.supervisor.nostr_rendezvous.set_startup_sweep_done();
    }

    /// Build the reconciler [`Policy`] from config. `auto_connect_peers` is
    /// filled by the caller: the startup floor and the reflex wrappers pass the
    /// configured auto-connect set; the per-tick retry-dial slot passes an empty
    /// set so the config floor stays silent (cadence contract).
    pub(in crate::node) fn build_peering_policy(
        &self,
        auto_connect_peers: Vec<PeerConfig>,
    ) -> Policy {
        let cfg = self.config();
        let retry = &cfg.node.retry;
        let nostr = &cfg.node.rendezvous.nostr;
        Policy {
            auto_connect_peers,
            max_peers: self.max_peers(),
            max_connections: self.max_connections(),
            max_links: self.max_links(),
            retry_base_interval_ms: retry.base_interval_secs.saturating_mul(1000),
            retry_max_backoff_ms: retry.max_backoff_secs.saturating_mul(1000),
            retry_max_retries: retry.max_retries,
            handshake_timeout_ms: cfg
                .node
                .rate_limit
                .handshake_timeout_secs
                .saturating_mul(1000),
            open_discovery_enabled: nostr.enabled
                && nostr.policy == crate::config::NostrRendezvousPolicy::Open,
            open_discovery_max_pending: nostr.open_discovery_max_pending,
            open_discovery_expires_ms: nostr
                .advert_ttl_secs
                .saturating_mul(1000)
                .saturating_mul(OPEN_DISCOVERY_RETRY_LIFETIME_MULTIPLIER),
        }
    }

    /// Snapshot the live dataplane maps into the reconciler's [`Observed`] input.
    ///
    /// The `connected` / `connecting` sets gate the floor, retry-dial, overlay,
    /// and LAN layers; `in_flight_by_peer` feeds the LAN layer's per-peer
    /// parallel cap, computed as `path_candidate_attempt_budget` does:
    /// `legs(expected == addr) + pending_connects(addr)`. Dials made on a
    /// transport neighbour's claim are left out of all three, because the
    /// claim is unproven and must not hold back another path to the node;
    /// they are counted on their own in `claims_in_flight_by_peer`. The scalar
    /// counts stay unpopulated at the ceiling-only posture (no layer reads
    /// them; see [`Observed`]).
    pub(in crate::node) fn observe_peering(&self) -> Observed {
        let connected: HashSet<NodeAddr> = self.peers.keys().copied().collect();
        let mut connecting: HashSet<NodeAddr> = HashSet::new();
        let mut in_flight_by_peer: HashMap<NodeAddr, usize> = HashMap::new();
        let mut claims_in_flight_by_peer: HashMap<NodeAddr, usize> = HashMap::new();
        for dial in self.dials_in_flight() {
            if dial.is_claim() {
                *claims_in_flight_by_peer.entry(dial.peer).or_default() += 1;
                continue;
            }
            if dial.leg {
                connecting.insert(dial.peer);
            }
            *in_flight_by_peer.entry(dial.peer).or_default() += 1;
        }
        Observed {
            connected,
            connecting,
            in_flight_by_peer,
            claims_in_flight_by_peer,
            lan_in_flight: self.peering.lan.in_flight(),
            ..Observed::default()
        }
    }

    /// Build the admission [`Budget`] from the live maps. This is the surviving
    /// home for the slot arithmetic; the shared helpers it wraps stay until the
    /// overlay/opportunistic cutovers consume them.
    pub(in crate::node) fn build_peering_budget(&self) -> Budget {
        let peer_slots = if self.max_peers() == 0 {
            usize::MAX
        } else {
            self.max_peers().saturating_sub(self.peers.len())
        };
        Budget {
            handshake_slots: self.outbound_handshake_slots(),
            link_slots: self.outbound_link_slots(),
            peer_slots,
            admission_ok: self.outbound_admission_check(),
            discovery_per_tick: MAX_DISCOVERY_CONNECTS_PER_TICK,
            retry_per_tick: MAX_RETRY_CONNECTIONS_PER_TICK,
            per_peer_cap: MAX_PARALLEL_PATH_CANDIDATES_PER_PEER,
        }
    }

    fn outbound_handshake_slots(&self) -> usize {
        // Count pending connections (legs), not machines: a dial-born machine
        // in the connect window has no connection yet but DOES hold a
        // `pending_connects` slot, so counting machines would tally it twice.
        let used = self
            .connection_count()
            .saturating_add(self.peering.pending_connects.len());
        if self.max_connections() == 0 {
            usize::MAX
        } else {
            self.max_connections().saturating_sub(used)
        }
    }

    fn outbound_link_slots(&self) -> usize {
        if self.max_links() == 0 {
            usize::MAX
        } else {
            self.max_links().saturating_sub(self.links.len())
        }
    }

    fn path_candidate_attempt_budget(&self, peer_node_addr: &NodeAddr) -> usize {
        if !self.peers.contains_key(peer_node_addr)
            && self.max_peers() > 0
            && self.peers.len() >= self.max_peers()
        {
            return 0;
        }

        // Claim dials do not count: an unproven claim must not use up the
        // budget of a path held for the peer.
        let in_flight_for_peer = self
            .dials_in_flight()
            .filter(|dial| !dial.is_claim() && dial.peer == *peer_node_addr)
            .count();

        self.outbound_handshake_slots()
            .min(self.outbound_link_slots())
            .min(MAX_PARALLEL_PATH_CANDIDATES_PER_PEER.saturating_sub(in_flight_for_peer))
    }

    /// Whether a finished NAT traversal to `peer` may be adopted while this
    /// node is dialling `peer` in another way: the node has a handshake and
    /// a link to spare, and fewer than
    /// `MAX_PARALLEL_PATH_CANDIDATES_PER_PEER` of its dials to `peer` are over
    /// adopted sockets. A peer can finish traversals and answer no handshake,
    /// and each adopted socket is held until its dial ends. Dials at the
    /// peer's addresses do not count: however many go unanswered, the
    /// traversed path is still tried.
    fn has_traversal_room(&self, peer: &NodeAddr) -> bool {
        let traversed = self
            .connections()
            .filter(|(_, entry)| {
                entry
                    .conn_expected_identity()
                    .is_some_and(|id| id.node_addr() == peer)
                    && entry.conn_transport_id().is_some_and(|id| {
                        self.supervisor.nostr_rendezvous.is_bootstrap_transport(&id)
                    })
            })
            .count();
        self.outbound_handshake_slots() > 0
            && self.outbound_link_slots() > 0
            && traversed < MAX_PARALLEL_PATH_CANDIDATES_PER_PEER
    }

    /// Capture the advertisable-endpoint inputs of every operational
    /// transport into a snapshot the rendezvous driver can turn into an
    /// `OverlayAdvert` without borrowing the transport table across the
    /// STUN await. Iteration order matches `self.transports.values()`, and
    /// only transports whose type matched a configured listener are
    /// included, mirroring the original per-transport branch structure.
    fn advert_transport_snapshot(&self) -> Vec<crate::nostr::AdvertTransportSnapshot> {
        use crate::nostr::AdvertTransportSnapshot;
        let mut snapshot = Vec::new();
        for handle in self.transports.values() {
            if !handle.is_operational() {
                continue;
            }
            match handle.transport_type().name {
                "udp" => {
                    let Some(cfg) = self.lookup_udp_config(handle.name()) else {
                        continue;
                    };
                    snapshot.push(AdvertTransportSnapshot::Udp {
                        advertise: cfg.advertise_on_nostr(),
                        is_public: cfg.is_public(),
                        external_addr: cfg.external_advert_addr(),
                        local_addr: handle.local_addr(),
                        transport_key: handle.transport_id().as_u32(),
                    });
                }
                "tcp" => {
                    let Some(cfg) = self.lookup_tcp_config(handle.name()) else {
                        continue;
                    };
                    snapshot.push(AdvertTransportSnapshot::Tcp {
                        advertise: cfg.advertise_on_nostr(),
                        external_addr: cfg.external_advert_addr(),
                        local_addr: handle.local_addr(),
                    });
                }
                "tor" => {
                    let Some(cfg) = self.lookup_tor_config(handle.name()) else {
                        continue;
                    };
                    snapshot.push(AdvertTransportSnapshot::Tor {
                        advertise: cfg.advertise_on_nostr(),
                        onion_addr: handle.onion_address().map(|s| s.to_string()),
                        advertised_port: cfg.advertised_port(),
                    });
                }
                _ => {}
            }
        }
        snapshot
    }

    async fn refresh_overlay_advert(
        &mut self,
        bootstrap: &std::sync::Arc<NostrRendezvous>,
    ) -> Result<(), crate::nostr::BootstrapError> {
        let snapshot = self.advert_transport_snapshot();
        let config = std::sync::Arc::clone(&self.context.config);
        self.supervisor
            .nostr_rendezvous
            .refresh_overlay_advert(bootstrap, snapshot, &config.node.rendezvous.nostr)
            .await
    }

    /// Assemble and publish the first advert, waiting until it has been
    /// assembled, which is after any public address it needs is learned.
    async fn publish_initial_advert(
        &mut self,
        bootstrap: &std::sync::Arc<NostrRendezvous>,
    ) -> Result<(), crate::nostr::BootstrapError> {
        let snapshot = self.advert_transport_snapshot();
        let config = std::sync::Arc::clone(&self.context.config);
        self.supervisor
            .nostr_rendezvous
            .publish_initial_advert(bootstrap, snapshot, &config.node.rendezvous.nostr)
            .await
    }

    fn lookup_udp_config(&self, transport_name: Option<&str>) -> Option<&crate::config::UdpConfig> {
        match (&self.config().transports.udp, transport_name) {
            (crate::config::TransportInstances::Single(cfg), None) => Some(cfg),
            (crate::config::TransportInstances::Named(configs), Some(name)) => configs.get(name),
            _ => None,
        }
    }

    fn lookup_tcp_config(&self, transport_name: Option<&str>) -> Option<&crate::config::TcpConfig> {
        match (&self.config().transports.tcp, transport_name) {
            (crate::config::TransportInstances::Single(cfg), None) => Some(cfg),
            (crate::config::TransportInstances::Named(configs), Some(name)) => configs.get(name),
            _ => None,
        }
    }

    fn lookup_tor_config(&self, transport_name: Option<&str>) -> Option<&crate::config::TorConfig> {
        match (&self.config().transports.tor, transport_name) {
            (crate::config::TransportInstances::Single(cfg), None) => Some(cfg),
            (crate::config::TransportInstances::Named(configs), Some(name)) => configs.get(name),
            _ => None,
        }
    }

    pub(in crate::node) async fn try_peer_addresses(
        &mut self,
        peer_config: &PeerConfig,
        peer_identity: PeerIdentity,
        allow_bootstrap_nat: bool,
        source: Provenance,
    ) -> Result<(), NodeError> {
        let peer_node_addr = *peer_identity.node_addr();
        if self.peers.contains_key(&peer_node_addr) {
            debug!(
                npub = %peer_config.npub,
                "Peer already exists, skipping address attempts"
            );
            return Ok(());
        }
        if self.is_dialling_addressed(&peer_node_addr) {
            debug!(
                npub = %peer_config.npub,
                "Connection already in progress, skipping address attempts"
            );
            return Ok(());
        }

        let candidates = self.peer_address_candidates(peer_config).await;

        if candidates.is_empty() {
            return Err(NodeError::NoTransportForType(format!(
                "no addresses known for {}",
                peer_config.npub
            )));
        }

        if self
            .attempt_peer_address_list(
                peer_config,
                peer_identity,
                allow_bootstrap_nat,
                source,
                &candidates,
            )
            .await
            .is_ok()
        {
            return Ok(());
        }

        Err(NodeError::NoTransportForType(format!(
            "no operational transport for any of {}'s addresses",
            peer_config.npub
        )))
    }

    /// Dial a peer we already hold on its configured candidates, as an
    /// alternate path beside the link it has.
    ///
    /// A peer whose link is live is not dialled at all and reports
    /// [`AltDial::PeerLive`]. Between two nodes on this code such a dial did
    /// not move the link; both ends resolved it as a crossing dial on the link
    /// they already had. This is the rule discovery's dial gate applies, and
    /// it is checked before the candidate lookup, so a live peer with no known
    /// address is `PeerLive` rather than an error.
    ///
    /// A peer whose link is no longer live (past the heartbeat interval, or
    /// past `link_dead_timeout_secs` for a capable peer) is dialled on the
    /// candidates that differ from its current path, or on every concrete
    /// candidate when none does, and reports [`AltDial::Started`].
    ///
    /// [`Self::active_peer_link_is_live`] holds for a peer we do not hold, so
    /// callers must check `self.peers` first; both do.
    ///
    /// The candidates are those known now. The dial also starts a fetch of a
    /// `via_nostr` peer's advert, and [`Self::dial_refreshed_advert`] dials
    /// what a new one adds.
    async fn try_active_peer_alternative_addresses(
        &mut self,
        peer_config: &PeerConfig,
        peer_identity: PeerIdentity,
    ) -> Result<AltDial, NodeError> {
        let peer_node_addr = *peer_identity.node_addr();
        if self.active_peer_link_is_live(&peer_node_addr) {
            return Ok(AltDial::PeerLive);
        }
        self.refetch_advert_for_dial(peer_config);
        self.dial_quiet_peer(peer_config, peer_identity).await
    }

    /// The dial of [`Self::try_active_peer_alternative_addresses`], for a
    /// caller that has found the held peer's link no longer live. Starts no
    /// advert fetch.
    async fn dial_quiet_peer(
        &mut self,
        peer_config: &PeerConfig,
        peer_identity: PeerIdentity,
    ) -> Result<AltDial, NodeError> {
        let peer_node_addr = *peer_identity.node_addr();
        let candidates = self.peer_address_candidates(peer_config).await;

        if candidates.is_empty() {
            return Err(NodeError::NoTransportForType(format!(
                "no addresses known for {}",
                peer_config.npub
            )));
        }

        let concrete: Vec<_> = candidates
            .into_iter()
            .filter(|addr| !(addr.transport == "udp" && addr.addr.eq_ignore_ascii_case("nat")))
            .collect();
        let alternatives: Vec<_> = concrete
            .iter()
            .filter(|addr| !self.active_peer_matches_candidate(&peer_node_addr, addr))
            .cloned()
            .collect();
        let attempt_candidates = if alternatives.is_empty() {
            concrete
        } else {
            alternatives
        };

        if attempt_candidates.is_empty() {
            return Ok(AltDial::NoNewPath);
        }

        self.attempt_peer_address_list(
            peer_config,
            peer_identity,
            false,
            Provenance::Held,
            &attempt_candidates,
        )
        .await?;
        Ok(AltDial::Started)
    }

    /// The addresses to dial `peer_config` at now: its configured ones and
    /// its cached advert's. Every dial runs on the node's event loop, which
    /// must not wait on a relay, so a peer whose advert is not cached has only
    /// its configured addresses until the dial's background fetch brings it.
    async fn peer_address_candidates(&self, peer_config: &PeerConfig) -> Vec<PeerAddress> {
        let static_addresses = self.static_peer_addresses(peer_config);
        // The cache read takes the canonical npub alone, and a configuration
        // may spell it in upper case.
        let mut looked_up = peer_config.clone();
        if let Ok(identity) = PeerIdentity::from_npub(&peer_config.npub) {
            looked_up.npub = identity.npub();
        }
        let overlay_addresses = self
            .supervisor
            .nostr_rendezvous
            .cached_addresses(
                &looked_up,
                &static_addresses,
                &self.config().node.rendezvous.nostr,
                Self::now_ms(),
            )
            .await;

        let mut candidates = Vec::with_capacity(overlay_addresses.len() + static_addresses.len());
        for addr in overlay_addresses.into_iter().chain(static_addresses) {
            if !candidates.iter().any(|existing: &PeerAddress| {
                existing.transport == addr.transport && existing.addr == addr.addr
            }) {
                candidates.push(addr);
            }
        }

        candidates.sort_by(|a, b| match (a.seen_at_ms, b.seen_at_ms) {
            (Some(a_ts), Some(b_ts)) => b_ts.cmp(&a_ts),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
        candidates
    }

    /// Whether the link we already hold to this peer is answering.
    ///
    /// The gate on dialling an active peer at all. Phrased as liveness rather
    /// than as a property of the candidate, because the candidate's path is
    /// not the question: a live link should not be replaced by *any* path,
    /// and a dead one should be replaced by whichever path answers.
    ///
    /// A peer that has shown it implements multipath, on a node with
    /// multipath enabled, is live while an authentic frame has arrived on
    /// any of its paths within `link_dead_timeout_secs`: a node SHOULD NOT
    /// initiate a new handshake to a capable peer while the link to it is
    /// live (multipath v1 draft, Section 5.4), and its other addresses are
    /// found by its paths instead. Every other peer is live until it is
    /// quiet past the heartbeat interval ([`Self::peer_link_is_stale`]).
    /// A peer we do not hold is live.
    pub(in crate::node) fn active_peer_link_is_live(&self, peer_node_addr: &NodeAddr) -> bool {
        let Some(peer) = self.peers.get(peer_node_addr) else {
            return true;
        };
        let now_ms = Self::now_ms();
        let node = &self.config().node;
        if node.path.enabled && peer.bundle().is_some_and(|b| b.capable()) {
            return peer.idle_time(now_ms) <= node.link_dead_timeout_secs.saturating_mul(1000);
        }
        !self.peer_link_is_stale(peer, now_ms)
    }

    /// Whether the link the index names at `key` keeps an anonymous beacon
    /// there from being dialled: a handshake in flight, or a held peer
    /// whose link is live ([`Self::active_peer_link_is_live`]). The index
    /// names a held link at each of its proven paths as well as at its
    /// setup pair, so a beacon at a proven path of a peer silent past its
    /// liveness is dialled, as failover needs; a pair no link uses is
    /// dialled too.
    pub(in crate::node) fn beacon_link_busy(&self, key: &AddrKey) -> bool {
        let Some(id) = self.links.index().get(key) else {
            return false;
        };
        if node_fault!(BeaconSkipsAnyIndexed) {
            return true;
        }
        match self.links.holder(self.core.links(), id) {
            Some(Holder::Peer(peer)) => self.active_peer_link_is_live(&peer),
            _ => true,
        }
    }

    /// The linked peer whose dial gate an anonymous beacon from
    /// (`transport_id`, `addr`) meets, and what the pair is to it: a peer
    /// that has shown it implements multipath and holds the pair as a
    /// proven path, Live or answered to one of our probes, and failing
    /// that one that holds it as a path still Probing, never acked. A
    /// proven pair is preferred, so a pair held by two peers is the
    /// beacon of the one that proved it. The beacon is not authenticated,
    /// so a pair the peer gave up on unproven (Dead, never acked), or does
    /// not hold, names no peer. The rule of not dialling a live link
    /// applies to a capable peer only (multipath v1 draft, Section 5.4);
    /// any other peer's beacon is dialled as without multipath.
    pub(in crate::node) fn beacon_peer(
        &self,
        transport_id: TransportId,
        addr: &TransportAddr,
    ) -> Option<(NodeAddr, Held)> {
        let mut probing = None;
        for (node_addr, peer) in &self.peers {
            if !peer.bundle().is_some_and(|b| b.capable()) {
                continue;
            }
            match peer.path_match(transport_id, addr) {
                Match::Proven { .. } => return Some((*node_addr, Held::Proven)),
                Match::Unproven
                    if probing.is_none()
                        && peer.bundle().is_some_and(|b| {
                            let paths = b.paths();
                            paths
                                .find(transport_id, addr)
                                .and_then(|i| paths.get(i))
                                .is_some_and(|p| p.state() == PathState::Probing)
                        }) =>
                {
                    probing = Some((*node_addr, Held::Probing));
                }
                Match::Unproven | Match::None => {}
            }
        }
        probing
    }

    /// Whether `candidate`, a configured or advertised address of the peer
    /// at `peer_node_addr`, names the pair our frames to the peer go to now:
    /// its active path.
    ///
    /// The candidate is matched as a pair. Every transport its spec admits
    /// is tried, whether or not it is operational: the type must be equal,
    /// and so must the instance where the spec names one. On each, the
    /// address is taken as [`Node::path_addr`] gives it, or as the IPv4-mapped
    /// address a dual-stack UDP socket reaches it at, and the pair matches
    /// when the peer holds it as its active path. An Ethernet address
    /// (`interface/mac`) therefore never matches the MAC its path holds, as
    /// the string comparison this replaces never matched it. Trying every admitted
    /// transport, not only the one a dial would pick, keeps an unqualified
    /// address matching the instance the peer is on when two instances of a
    /// type share an address family. A peer held on a NAT-traversal
    /// transport never matches: that socket is the way on to a traversed
    /// path, and a configured address equal to its remote must still count
    /// as the way off. When the peer's transport handle is gone, only the
    /// address is compared.
    pub(in crate::node) fn active_peer_matches_candidate(
        &self,
        peer_node_addr: &NodeAddr,
        candidate: &PeerAddress,
    ) -> bool {
        let Some(peer) = self.peers.get(peer_node_addr) else {
            return false;
        };
        let Some(current_addr) = peer.current_addr() else {
            return false;
        };
        if peer
            .transport_id()
            .map(|id| self.supervisor.nostr_rendezvous.is_bootstrap_transport(&id))
            .unwrap_or(false)
        {
            return false;
        }
        let addr = self.path_addr(candidate);
        if peer
            .transport_id()
            .is_none_or(|id| !self.transports.contains_key(&id))
        {
            return addr == *current_addr;
        }

        // Compare against the candidate's *parsed* transport: a peer address
        // may name an instance (`"udp/aware"`), while a handle reports its type
        // and its instance name separately. Comparing the raw field to the type
        // name would call every instance-qualified address an alternative path,
        // so a platform lane that re-pushes its peers — Wi-Fi Aware does, on
        // every NDP callback — would re-dial a peer it is already connected to,
        // forever.
        let spec = candidate.spec();
        let numeric = candidate.addr.parse::<SocketAddr>().ok();
        self.transports
            .iter()
            .filter(|(_, handle)| {
                handle.transport_type().name == spec.kind
                    && spec.instance.is_none_or(|want| handle.name() == Some(want))
            })
            .any(|(id, handle)| {
                let mapped = numeric
                    .and_then(|remote| handle.udp_dial_addr(remote).filter(|a| *a != remote))
                    .map(TransportAddr::from_socket_addr);
                matches!(
                    peer.path_match(*id, mapped.as_ref().unwrap_or(&addr)),
                    fips_core::proto::path::Match::Proven { active: true, .. }
                )
            })
    }

    // === Control API methods ===

    /// Connect to a peer via the control API.
    ///
    /// Creates an ephemeral peer connection (not persisted to config, no
    /// auto-reconnect). Reuses the same connection path as auto-connect
    /// peers. Returns JSON data on success or an error message.
    ///
    /// For a peer the node already holds, the treatment is the one
    /// [`Node::update_peers`] gives a refreshed runtime peer. A peer whose
    /// link is live is not dialled: the response's `refreshed` is `false` and
    /// its `detail` is `"peer live, not dialled"`. With multipath enabled the
    /// address is held as a path candidate instead of being dialled; for a
    /// peer that has shown it implements multipath, the `detail` is then
    /// `"peer live, address held as a path candidate"`, unless the address
    /// is a path the link already holds. This is not an error, so a
    /// script that re-announces a live peer does not fail. A peer gone quiet
    /// past the heartbeat interval is dialled on the supplied address as an
    /// alternate path, in parallel with the link it holds, and `refreshed` is
    /// `true`.
    pub(crate) async fn api_connect(
        &mut self,
        npub: &str,
        address: &str,
        transport: &str,
    ) -> Result<serde_json::Value, String> {
        let mut peer_config = PeerConfig {
            npub: npub.to_string(),
            alias: None,
            addresses: vec![PeerAddress::new(transport, address)],
            connect_policy: ConnectPolicy::Manual,
            auto_reconnect: false,
            via_nostr: false,
        };
        peer_config.canonicalize_npub();

        // Pre-seed identity cache (same as initiate_peer_connections does).
        // An unparseable npub is left to `initiate_peer_connection` below,
        // which reports it as `InvalidPeerNpub`.
        let peer_identity = PeerIdentity::from_npub(npub).ok();
        if let Some(identity) = peer_identity.as_ref() {
            self.peer_aliases
                .insert(*identity.node_addr(), identity.short_npub());
            self.register_identity(*identity.node_addr(), identity.pubkey_full());
        }

        // A peer we already hold a session to must not fall through to
        // `initiate_peer_connection`: that returns Ok(()) the moment the peer
        // is in `self.peers`, so the command would report success without ever
        // trying the address it was handed. Route it through the same
        // alternate-path helper `update_peers` uses instead.
        if let Some(identity) = peer_identity
            && self.peers.contains_key(identity.node_addr())
        {
            if self.config().node.path.enabled
                && self.active_peer_link_is_live(identity.node_addr())
                && let Some(path) = self
                    .connect_candidate(identity.node_addr(), &peer_config.addresses[0])
                    .await
            {
                info!(
                    npub = %npub,
                    address = %address,
                    transport = %transport,
                    "API connect held the address as a path candidate of a live peer"
                );
                let detail = if path {
                    PEER_LIVE_DETAIL
                } else {
                    CANDIDATE_DETAIL
                };
                return Ok(serde_json::json!({
                    "npub": npub,
                    "address": address,
                    "transport": transport,
                    "refreshed": false,
                    "detail": detail,
                }));
            }
            let dial = self
                .try_active_peer_alternative_addresses(&peer_config, identity)
                .await
                .map_err(|e| e.to_string())?;
            let refreshed = dial == AltDial::Started;
            let peer_live = dial == AltDial::PeerLive;
            info!(
                npub = %npub,
                address = %address,
                transport = %transport,
                refreshed = refreshed,
                peer_live = peer_live,
                "API connect resolved against an already-connected peer"
            );
            let mut data = serde_json::json!({
                "npub": npub,
                "address": address,
                "transport": transport,
                "refreshed": refreshed,
            });
            if peer_live {
                data["detail"] = serde_json::json!(PEER_LIVE_DETAIL);
            }
            return Ok(data);
        }

        self.initiate_peer_connection(&peer_config)
            .await
            .map(|()| {
                info!(
                    npub = %npub,
                    address = %address,
                    transport = %transport,
                    "API connect initiated"
                );
                serde_json::json!({
                    "npub": npub,
                    "address": address,
                    "transport": transport,
                    "refreshed": false,
                })
            })
            .map_err(|e| e.to_string())
    }

    /// Disconnect a peer via the control API.
    ///
    /// Notifies the peer, removes it locally, closes the transport connection
    /// it was using, and suppresses auto-reconnect.
    pub(crate) async fn api_disconnect(&mut self, npub: &str) -> Result<serde_json::Value, String> {
        let result = self.disconnect_body(npub).await;
        self.audit_live("api_disconnect");
        result
    }

    /// The work of [`Self::api_disconnect`], which audits the per-peer maps
    /// after it.
    async fn disconnect_body(&mut self, npub: &str) -> Result<serde_json::Value, String> {
        let peer_identity =
            PeerIdentity::from_npub(npub).map_err(|e| format!("invalid npub '{npub}': {e}"))?;
        let node_addr = *peer_identity.node_addr();

        if !self.peers.contains_key(&node_addr) {
            return Err(format!("peer not found: {npub}"));
        }

        // Read the transport path the peer is actually sending over BEFORE the
        // teardown below drops the peer and its link — afterwards there is
        // nothing left to derive it from. `current_addr` rather than the
        // link's remote address, because roaming updates the former and it is
        // the address the pool entry (and its inbound-slot accounting) is
        // keyed by. Read before the notify too, which may fail over to
        // another path.
        let held = self.peer_link(&node_addr);

        // Notify the peer before we tear down the link, so it drops its own
        // session and re-handshakes symmetrically rather than holding a stale
        // session that never re-emits its tree/filter announcements. The link
        // must still exist for the send, so this runs before removal.
        // Best-effort: a send failure must not block the local teardown.
        self.send_disconnect_to_peer(&node_addr, DisconnectReason::ConfigurationChange)
            .await;

        // Remove the peer (full cleanup: sessions, indices, links, tree,
        // bloom), then close the transport connection at the pair read above
        // and suppress any pending auto-reconnect, as the table says. Those
        // two run whether or not the notify's send already had the peer
        // removed.
        let decided = self
            .remove(&node_addr, Why::Admin)
            .and_then(|removed| removed.decided);
        let removed = Removed {
            why: Why::Admin,
            held,
            noted: false,
            decided,
        };
        self.removed(&node_addr, removed).await;

        info!(npub = %npub, "API disconnect completed");

        Ok(serde_json::json!({
            "npub": npub,
            "disconnected": true,
        }))
    }

    /// Adopt an already-established UDP traversal and start the normal FIPS
    /// Noise handshake over it.
    ///
    /// This is intended for integration with an external rendezvous runtime
    /// that has already completed relay signaling, STUN observation, and UDP
    /// hole punching. After handoff, the adopted socket is owned by FIPS.
    ///
    /// A peer that is linked, or that this node is already dialling, is
    /// refused as [`NodeError::PeerAlreadyExists`].
    pub async fn adopt_established_traversal(
        &mut self,
        traversal: EstablishedTraversal,
    ) -> Result<BootstrapHandoffResult, NodeError> {
        if self.supervisor.state.is_operational()
            && let Ok(peer) = PeerIdentity::from_npub(&traversal.peer_npub)
            && self.is_connecting_to_peer(peer.node_addr())
        {
            debug!(
                peer_npub = %traversal.peer_npub,
                "Ignoring NAT traversal handoff while peer handshake is already in progress"
            );
            return Err(NodeError::PeerAlreadyExists(*peer.node_addr()));
        }
        self.adopt_traversal(traversal).await
    }

    /// The body of [`Self::adopt_established_traversal`], which also takes
    /// a peer this node is dialling already: the adopted socket is a path of
    /// its own, so the dial over it runs beside the others.
    async fn adopt_traversal(
        &mut self,
        traversal: EstablishedTraversal,
    ) -> Result<BootstrapHandoffResult, NodeError> {
        debug!(
            peer_npub = %traversal.peer_npub,
            session_id = %traversal.session_id,
            remote_addr = %traversal.remote_addr,
            "adopting established traversal socket"
        );

        if !self.supervisor.state.is_operational() {
            return Err(NodeError::NotStarted);
        }

        let packet_tx = self
            .supervisor
            .packet_tx
            .clone()
            .ok_or(NodeError::NotStarted)?;
        let peer_identity = PeerIdentity::from_npub(&traversal.peer_npub).map_err(|e| {
            NodeError::InvalidPeerNpub {
                npub: traversal.peer_npub.clone(),
                reason: e.to_string(),
            }
        })?;
        let peer_node_addr = *peer_identity.node_addr();
        if self.peers.contains_key(&peer_node_addr) {
            debug!(
                peer_npub = %traversal.peer_npub,
                "Ignoring NAT traversal handoff for already-connected peer"
            );
            return Err(NodeError::PeerAlreadyExists(peer_node_addr));
        }

        self.peer_aliases
            .insert(peer_node_addr, peer_identity.short_npub());
        self.register_identity(peer_node_addr, peer_identity.pubkey_full());

        let transport_id = self.allocate_transport_id();
        // Adopted ephemeral UDP transports inherit MTU + socket-buffer sizing
        // (and accept_connections / advertise flags) from the operator's
        // configured [transports.udp] when the bootstrap runtime doesn't
        // pass an explicit override. Lookup tries `transport_name` first
        // (covers the `Named` multi-listener variant) and falls back to the
        // unnamed `Single` listener, so single- and named-listener configs
        // both inherit cleanly.
        //
        // Tradeoff: with no operator UDP config the transport takes
        // `UdpConfig::default()`, MTU 1357: the smallest that carries a
        // 1280-byte IPv6 packet, needing an underlay path of 1385 bytes over
        // IPv4 (1405 over IPv6). A NAT-traversed flow crosses middleboxes
        // nobody vetted, so at that default, or at a higher operator-chosen
        // MTU it inherits, it may black-hole on a tighter path until the
        // underlay's own path-MTU discovery recovers, which it cannot where
        // the ICMP it relies on is filtered. Operators who raise the
        // primary MTU based on known-clean topology accept that tradeoff;
        // the silent drop on a too-low default was strictly worse for the
        // common case where the primary MTU is reachable.
        //
        // Bind / external address fields are cleared since the socket is
        // already bound. So is the interface: the traversal's socket is
        // bound to none, and a transport that named one would bind the
        // peer's connected socket to it, sending the link another way than
        // the one the traversal opened. A config the embedder passed keeps
        // its interface, which its socket may be bound to.
        let mut udp_config = traversal.transport_config.clone().unwrap_or_else(|| {
            let mut cfg = self
                .lookup_udp_config(traversal.transport_name.as_deref())
                .or_else(|| self.lookup_udp_config(None))
                .cloned()
                .unwrap_or_default();
            cfg.bind_addr = None;
            cfg.external_addr = None;
            cfg.interface = None;
            cfg
        });
        // A config the embedder passed has not been through
        // `Config::apply_floors`.
        crate::config::raise_mtu("transport_config.mtu", &mut udp_config.mtu);
        let mut transport = crate::transport::udp::UdpTransport::new(
            transport_id,
            traversal.transport_name.clone(),
            udp_config,
            packet_tx,
        );
        transport.set_classifier(crate::nostr::classify_datagram);

        transport
            .adopt_socket_async(traversal.socket)
            .await
            .map_err(|e| NodeError::BootstrapHandoff(e.to_string()))?;

        let local_addr = transport.local_addr().ok_or_else(|| {
            NodeError::BootstrapHandoff("adopted UDP transport has no local address".into())
        })?;

        self.transports.insert(
            transport_id,
            crate::transport::TransportHandle::Udp(transport),
        );
        self.supervisor.nostr_rendezvous.insert_bootstrap_transport(
            transport_id,
            traversal.peer_npub.clone(),
            peer_node_addr,
            traversal.remote_addr,
        );
        // The adopted transport is bound from here on, so it already counts
        // toward `transport_mtu()`; the SYN clamp has to follow it now.
        self.refresh_tun_mss_ceiling();

        let remote_addr = TransportAddr::from_string(&traversal.remote_addr.to_string());
        if let Err(err) = self
            .initiate_connection(transport_id, remote_addr.clone(), Some(peer_identity))
            .await
        {
            ordered!(
                Mark::Part("record removed"),
                self.supervisor
                    .nostr_rendezvous
                    .remove_bootstrap_transport(&transport_id)
            );
            // Every link's path machine discards its paths on the transport
            // before the transport goes.
            ordered!(
                Mark::Part("paths removed"),
                self.path_removed(transport_id).await
            );
            if let Some(mut handle) = ordered!(
                Mark::Part("transport removed"),
                self.transports.remove(&transport_id)
            ) {
                let _ = ordered!(Mark::Part("transport stopped"), handle.stop().await);
            }
            ordered!(Mark::Part("MSS refreshed"), self.refresh_tun_mss_ceiling());
            return Err(err);
        }

        info!(
            peer = %self.peer_display_name(&peer_node_addr),
            transport_id = %transport_id,
            local_addr = %local_addr,
            remote_addr = %traversal.remote_addr,
            session_id = %traversal.session_id,
            "adopted NAT traversal socket; handshake initiated"
        );

        Ok(BootstrapHandoffResult {
            transport_id,
            local_addr,
            remote_addr: traversal.remote_addr,
            peer_node_addr,
            session_id: traversal.session_id,
        })
    }
}
