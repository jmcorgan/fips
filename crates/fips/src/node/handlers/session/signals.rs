//! The plaintext routing signals as they arrive: CoordsRequired, PathBroken and
//! MtuExceeded. Which of them are believed, and what they change of a session,
//! is decided by `Sessions` (`crate::node::session`).

use crate::ipv6tun::link::PeerKey;
use crate::node::Node;
use crate::node::session::effect::{SessionStep, Signal};
use crate::node::session::{Estimate, Exceeded, SessionEvent};
use crate::proto::fsp::quorum::Broken;
use crate::proto::mmp::MIN_REACTIVE_PATH_MTU;
use crate::proto::probe::LookupOutcomeKind;
use crate::proto::routing::{CoordsRequired, MtuExceeded, PathBroken};
use fips_core::identity::NodeAddr;
use fips_core::node::path_mtus::Write;

impl Node {
    /// Whether the routing signal `signal`, in a datagram that claims to come
    /// from `src`, is acted on: `reporter` says in it that `dest` is
    /// concerned. `Sessions::believes` decides. One that is not has its line
    /// here.
    fn believes(
        &mut self,
        signal: Signal,
        src: &NodeAddr,
        dest: &NodeAddr,
        reporter: &NodeAddr,
    ) -> bool {
        let me = self.context.identity.node_addr();
        let Err(why) = self
            .sessions
            .believes(signal, src, dest, me, &*self.metrics)
        else {
            return true;
        };
        debug!(src = %src, dest = %dest, reporter = %reporter,
            signal = signal.name(), verdict = why.label(),
            "Routing signal names an address this node has not bound; dropping");
        false
    }

    /// Handle a CoordsRequired error signal from a transit router.
    ///
    /// The router couldn't route our packet because it lacks cached
    /// coordinates for the destination. Send a standalone CoordsWarmup
    /// immediately (rate-limited), trigger discovery, and reset the
    /// warmup counter for subsequent data packets.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `Sessions::believes`.
    pub(in crate::node) async fn handle_coords_required(
        &mut self,
        src_addr: &NodeAddr,
        inner: &[u8],
    ) {
        self.metrics().errors.coords_required.inc();

        let msg = match CoordsRequired::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed CoordsRequired");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen. Everything below acts on
        // it — warmup send, discovery, warmup-counter reset — so the gate has
        // to run before any of that, and ahead of the rate limiter, whose
        // state would otherwise be keyed on an attacker-chosen address.
        if !self.believes(
            Signal::CoordsRequired,
            src_addr,
            &msg.dest_addr,
            &msg.reporter,
        ) {
            return;
        }

        debug!(
            dest = %msg.dest_addr,
            reporter = %msg.reporter,
            "CoordsRequired: transit router needs coordinates"
        );

        let wanted = SessionEvent::CoordsRequired {
            dest: msg.dest_addr,
            key_known: self.has_cached_identity(&msg.dest_addr),
            now: Self::route_now(),
        };
        self.tell_sessions(wanted).await;
    }

    /// Handle a PathBroken error signal from a transit router.
    ///
    /// The router has coordinates but still can't route to the destination.
    /// Send a standalone CoordsWarmup immediately (rate-limited), re-validate
    /// the destination's coordinates by lookup, release its path MTU, and
    /// reset the warmup counter.
    ///
    /// Cached coordinates that are only a hint are removed. Coordinates a
    /// lookup verified are kept while the lookup re-validates them, and are
    /// demoted to a hint only once reports arriving over distinct links reach
    /// the quorum: the signal is unauthenticated, and deleting a verified
    /// entry on one report is what let the next forged warm replace it.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `Sessions::believes`. `link_peer` is the
    /// authenticated peer the datagram arrived over. It is the report's vote
    /// in the quorum, because the body's reporter is whatever the sender
    /// wrote, and it is compared with the forward path to count mismatches;
    /// it never refuses the signal.
    pub(in crate::node) async fn handle_path_broken(
        &mut self,
        src_addr: &NodeAddr,
        link_peer: &NodeAddr,
        inner: &[u8],
    ) {
        self.metrics().errors.path_broken.inc();

        let msg = match PathBroken::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed PathBroken");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen. The coord-cache action,
        // the lookup and the path-MTU release below all act on whatever
        // address the body names unless the gate refuses it here.
        if !self.believes(Signal::PathBroken, src_addr, &msg.dest_addr, &msg.reporter) {
            return;
        }

        debug!(
            dest = %msg.dest_addr,
            reporter = %msg.reporter,
            "PathBroken: transit router reports routing failure"
        );
        self.count_path_broken_mismatches(link_peer, &msg);

        let broken = SessionEvent::PathBroken {
            dest: msg.dest_addr,
            now: Self::route_now(),
        };
        self.tell_sessions(broken).await;

        // The vote is the link the report arrived over, so a sender on one
        // link counts once however many reporters it names.
        let dest = msg.dest_addr;
        let now = Self::route_now();
        let verified = self
            .coord_cache
            .get_entry(&dest)
            .is_some_and(|e| e.is_verified(now));
        let broken = self.broken_quorum.broken(dest, *link_peer, verified, now);
        match broken {
            Broken::Forget => {
                self.coord_cache.remove(&dest);
            }
            Broken::Demote => {
                self.coord_cache.demote(&dest);
                self.metrics().errors.broken_demoted.inc();
                debug!(dest = %dest,
                    "PathBroken quorum reached; demoted verified coordinates to a hint");
            }
            Broken::Keep { .. } => {}
        }
        self.cache_session_identity(&dest);
        self.maybe_initiate_lookup(&dest).await;
        if let Broken::Keep { distinct } = broken {
            self.metrics().errors.broken_below_quorum.inc();
            debug!(dest = %dest, distinct,
                "PathBroken below quorum; keeping verified coordinates pending the lookup");
        }

        // The path this destination's stored MTU described is gone, so release
        // it rather than carrying it onto whatever path replaces it. Rate
        // limited per destination on its own budget: PathBroken is
        // unauthenticated, and an unlimited release discards a genuinely
        // learned bottleneck as fast as it is relearned. The budget is not
        // shared with any other signal, so nothing else can spend it.
        //
        // A cache entry kept above still carries the MTU the lookup stored
        // with it, which describes the same path; clear it with the map so
        // the two do not disagree.
        if self
            .path_mtus
            .admits_release(&msg.dest_addr, Self::route_now())
        {
            self.path_mtu_lookup_release(&msg.dest_addr);
            self.coord_cache.clear_path_mtu(&msg.dest_addr);
        } else {
            trace!(dest = %msg.dest_addr,
                "PathBroken path MTU release rate-limited, keeping the stored value");
        }

        // Reset coords warmup counter so the next N packets include
        // COORDS_PRESENT, re-warming transit caches along the new path.
        let refill = SessionStep::Refill {
            dest,
            packets: self.config().node.session.coords_warmup_packets,
            signal: Signal::PathBroken,
        };
        self.tell_sessions(SessionEvent::Step(refill)).await;
    }

    /// Look `dest` up again after a send on its established session found no
    /// next hop.
    ///
    /// An end-to-end session outlives its route. A link change anywhere on
    /// the way (a wifi roam, a BLE drop, a re-plugged cable, the tree
    /// re-parenting) flushes the coordinates this node routes `dest` by,
    /// while both ends keep the session established. Lookups are otherwise
    /// started only for destinations without a session, so every send on it
    /// failed with "no route" until the idle timeout removed the session.
    ///
    /// The lookup is deduplicated, so a stream of failing sends starts one,
    /// and its answer restores the coordinates for the session already in
    /// place. The identity is cached from the session first: the answer is
    /// verified against it, and on a long-lived session it may have been
    /// evicted.
    ///
    /// Returns what the lookup gate decided, or `None` when `dest` still has
    /// a next hop and no lookup was asked for.
    pub(in crate::node) async fn relookup_lost_route(
        &mut self,
        dest: &NodeAddr,
    ) -> Option<LookupOutcomeKind> {
        if self.find_next_hop(dest).is_some() {
            return None;
        }
        self.cache_session_identity(dest);
        Some(self.maybe_initiate_lookup(dest).await.kind())
    }

    /// Count, without acting on, the two ways an admitted PathBroken can
    /// disagree with this node's own view of the path.
    ///
    /// Advisory only: both checks read state an attacker can influence and
    /// both have a non-zero healthy floor, so they size the problem rather
    /// than refuse anything.
    ///
    /// - Link: the signal arrived over a link other than the one this node
    ///   would forward to the destination on. A genuine report can also do
    ///   this when the reverse path differs from the forward one.
    /// - Reporter: the reporter is this node or the destination, or its known
    ///   coordinates are not strictly closer to the destination than this
    ///   node's. Forwarding makes strict progress under each forwarder's own
    ///   view of the destination, and a PathBroken arises exactly where that
    ///   view may differ from this node's, so a genuine report can count here
    ///   too. A reporter's coordinates are rarely known unless it is a direct
    ///   peer, so this mostly reads as unknown and is not counted.
    fn count_path_broken_mismatches(&self, link_peer: &NodeAddr, msg: &PathBroken) {
        let now = Self::route_now();
        let dest = &msg.dest_addr;
        let reporter = &msg.reporter;

        if let (Some(hop), _) = self.preview_next_hop(dest, now)
            && hop.node_addr != *link_peer
        {
            self.metrics().errors.broken_link_mismatch.inc();
            debug!(dest = %dest, link_peer = %link_peer, next_hop = %hop.node_addr,
                "PathBroken arrived off the forward link");
        }

        let implausible = if reporter == self.node_addr() || reporter == dest {
            true
        } else {
            let dest_coords = self.coord_cache.get(dest, now);
            let reporter_coords = self
                .tree_state
                .peer_coords(reporter)
                .or_else(|| self.coord_cache.get(reporter, now));
            match (dest_coords, reporter_coords) {
                (Some(d), Some(r)) => {
                    r.distance_to(d) >= self.tree_state.my_coords().distance_to(d)
                }
                _ => false,
            }
        };
        if implausible {
            self.metrics().errors.broken_reporter_mismatch.inc();
            debug!(dest = %dest, reporter = %reporter,
                "PathBroken reporter is not closer to the destination than this node");
        }
    }

    /// Handle an MtuExceeded error signal from a transit router.
    ///
    /// A transit router couldn't forward our packet because it exceeded the
    /// next-hop transport MTU. Apply the reported bottleneck MTU to our
    /// PathMtuState for the affected session, causing an immediate decrease.
    ///
    /// `src_addr` is the datagram's claimed source and is not
    /// end-to-end authenticated; see `Sessions::believes`.
    pub(in crate::node) async fn handle_mtu_exceeded(&mut self, src_addr: &NodeAddr, inner: &[u8]) {
        self.metrics().errors.mtu_exceeded.inc();

        let msg = match MtuExceeded::decode(inner) {
            Ok(m) => m,
            Err(e) => {
                debug!(error = %e, "Malformed MtuExceeded");
                return;
            }
        };

        // The premise: this signal carries no end-to-end authentication, so
        // the body's `dest_addr` is attacker-chosen, and the path MTU
        // write further down needs no session, no peer relationship and no
        // prior state to reach. This gate is about WHICH address may be
        // written; the floor guard below is about WHAT value may be written.
        // They are independent refusals — a bound destination can still carry
        // an unusable value — so neither subsumes the other and each keeps its
        // own counter.
        if !self.believes(Signal::MtuExceeded, src_addr, &msg.dest_addr, &msg.reporter) {
            return;
        }

        let peer_name = self.peer_display_name(&msg.dest_addr);
        debug!(
            dest = %peer_name,
            reporter = %msg.reporter,
            bottleneck_mtu = msg.mtu,
            "MtuExceeded: transit router reports oversized packet"
        );

        let exceeded = self
            .sessions
            .mtu_exceeded(&msg.dest_addr, msg.mtu, &*self.metrics);
        let (key, estimate) = match exceeded {
            Exceeded::Holds { key, estimate } => (key, estimate),
            Exceeded::BelowFloor => {
                warn!(
                    dest = %peer_name,
                    reporter = %msg.reporter,
                    bottleneck_mtu = msg.mtu,
                    floor = MIN_REACTIVE_PATH_MTU,
                    "MtuExceeded reports a path MTU below the actionable floor; ignoring"
                );
                return;
            }
            Exceeded::Unproven { sent } => {
                debug!(
                    dest = %peer_name,
                    reporter = %msg.reporter,
                    bottleneck_mtu = msg.mtu,
                    max_sent_wire_len = sent,
                    "MtuExceeded reports a bottleneck no smaller than anything this node has sent; ignoring"
                );
                return;
            }
        };
        match estimate {
            Estimate::Absent => {}
            Estimate::Kept(current) => debug!(
                dest = %peer_name,
                reporter = %msg.reporter,
                bottleneck_mtu = msg.mtu,
                current_mtu = current,
                "MtuExceeded at or above the current path MTU estimate; not applied"
            ),
            Estimate::Lowered { old, new } => info!(
                dest = %peer_name,
                old_mtu = old,
                new_mtu = new,
                reporter = %msg.reporter,
                "Path MTU decreased via reactive MtuExceeded signal"
            ),
        }

        // Mirror the bottleneck into the Ipv6Address-keyed lookup, which
        // publishes it to the IPv6 adapter's TCP MSS clamp. Discovery's reverse-
        // path response can carry a value too generous for the actual
        // forward path; the reactive signal from a forwarder that actually
        // dropped a packet is authoritative for "what fits". Keep the
        // tighter of existing-or-new — never loosen the clamp.
        //
        // The admission gate above, not this block, is what restricts which
        // addresses can be written here.
        let fips_addr = fips_core::identity::Ipv6Address::from_node_addr(&msg.dest_addr);
        // A signal is believed only about a destination this node opened a
        // session to or one a handshake proved, so its key is known.
        let peer_key = key.map(|key| PeerKey::from_xonly(&key));
        let (write, news) = self.path_mtus.tighten(fips_addr, peer_key, msg.mtu);
        self.runtime.adapter.tell(news);
        match write {
            Write::Kept { existing } => debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                bottleneck_mtu = msg.mtu,
                existing,
                "Reactive MtuExceeded: keeping tighter existing path_mtu_lookup value"
            ),
            Write::Wrote { prior, len } => debug!(
                dest = %peer_name,
                fips_addr = %fips_addr,
                bottleneck_mtu = msg.mtu,
                prior = ?prior,
                map_len = len,
                "Reactive MtuExceeded: tightened path_mtu_lookup"
            ),
        }
    }
}
