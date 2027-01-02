//! What the node's sources list for each linked peer as addresses it may be
//! reached at, and the `Candidate` and `Unlisted` inputs of the peer's path
//! machine that a report of one gives (FRC-1203).
//!
//! [`Listings`] holds, for each linked peer and each feed, the pairs that
//! feed lists. A feed that reports one pair at a time (a beacon) gives a
//! `Candidate` when it reports a pair it did not list and nothing when it
//! reports one again, and gives `Unlisted` once a pair has gone unreported
//! for the feed's silence. A feed that gives its whole list at once
//! (configuration, a Nostr advert) gives a `Candidate` for each pair new to
//! the list and `Unlisted` for each pair gone from it. The core needs that
//! `Unlisted`: it holds back a pair whose path it gave up on until a source
//! reports the pair afresh (FRC-1203), and a report from a source that
//! already lists the pair is a repeat, not fresh, so without it a source
//! that still hears the pair could never offer it again.
//!
//! A peer that comes back to an address therefore needs the feed to have
//! said it left. Two feeds do not say so by silence or by a new list. mDNS
//! says when an advert goes ([`Listings::withdraw`]). The addresses the peer
//! is heard from are refreshed by every frame, so the node marks one there
//! when the link's path at it ends or moves away ([`Listings::left`]), and
//! the next frame from it offers it again. Both are offered again no more
//! often than their [`Feed::reoffer`], so neither a peer that flaps nor a
//! sender of forged adverts gets a probe out of every report.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use fips_core::identity::NodeAddr;
use fips_core::proto::path::{Input, Source};
use fips_core::transport::{TransportAddr, TransportId};

/// How long a beacon may go unheard before its pair is unlisted: four
/// default beacon intervals (30 s), so one or two lost beacons do not
/// unlist a pair the peer still announces.
pub(in crate::node) const BEACON_SILENCE: Duration = Duration::from_secs(120);

/// How long a pair the peer is heard from on no path may go unheard
/// before it is unlisted. A pair the link admits is then heard on its path
/// and no longer reported, so this only bounds how long a pair the peer
/// has stopped sending from stays listed. A pair the link's path left is
/// reported again, and offered again ([`HEARD_REOFFER`]).
pub(in crate::node) const HEARD_SILENCE: Duration = Duration::from_secs(120);

/// The least time between two offers of a pair the peer is heard from: half
/// the default heartbeat interval, so a peer back at an address its path left
/// gets a path there at its first heartbeat or the next, well inside the
/// link-dead timeout, while frames arriving faster offer nothing more.
pub(in crate::node) const HEARD_REOFFER: Duration = Duration::from_secs(5);

/// The least time between two offers of an address mDNS withdrew and gave
/// again. Adverts are not authenticated, and an offer from local discovery
/// also tries again every other pair given up on over its transport, so an
/// advert that comes and goes is worth at most one a minute.
pub(in crate::node) const MDNS_REOFFER: Duration = Duration::from_secs(60);

/// The most pairs one feed lists for one peer. Beacons are not
/// authenticated, so a forged one could otherwise grow a peer's listing
/// without bound; the core's table holds only eight.
pub(in crate::node) const LISTED_MAX: usize = 16;

/// A source of candidates as the node hears it. Feeds that differ in how
/// they report, or in how long a silence means a pair is gone, are kept
/// apart even where the core counts them as one [`Source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::node) enum Feed {
    /// Beacons heard by a transport's discovery: local discovery.
    Beacon,
    /// The peer's configured addresses, as a whole list.
    Config,
    /// The direct endpoints of the peer's cached Nostr advert, as a whole
    /// list.
    Nostr,
    /// mDNS adverts: local discovery, one address at a time. mdns-sd
    /// reports a service again only when its records change, not while
    /// they stay current, so silence says nothing and an mDNS listing
    /// lasts until the browser says the address is advertised no longer, or
    /// the link goes or its machine starts again.
    Mdns,
    /// Addresses the peer is heard from on no path: authentic frames, not
    /// path messages, from a pair the link holds no path at.
    Heard,
}

/// The number of feeds.
const FEEDS: usize = 5;

impl Feed {
    /// Every feed, in index order.
    const ALL: [Self; FEEDS] = [
        Self::Beacon,
        Self::Config,
        Self::Nostr,
        Self::Mdns,
        Self::Heard,
    ];

    /// The feed's slot in a peer's listing.
    fn index(self) -> usize {
        match self {
            Self::Beacon => 0,
            Self::Config => 1,
            Self::Nostr => 2,
            Self::Mdns => 3,
            Self::Heard => 4,
        }
    }

    /// The core source the feed reports as.
    pub(in crate::node) fn source(self) -> Source {
        match self {
            Self::Beacon | Self::Mdns => Source::Discovery,
            Self::Config => Source::Config,
            Self::Nostr => Source::Nostr,
            Self::Heard => Source::Heard,
        }
    }

    /// How long a pair may go unreported before the feed no longer lists
    /// it; `None` for a feed that gives its whole list, which says so
    /// itself, and for mDNS, whose silence means nothing.
    fn silence(self) -> Option<Duration> {
        match self {
            Self::Beacon => Some(BEACON_SILENCE),
            Self::Heard => Some(HEARD_SILENCE),
            Self::Config | Self::Nostr | Self::Mdns => None,
        }
    }

    /// The least milliseconds between two offers of one pair the feed keeps
    /// listed; 0 for a feed whose pairs are offered again only once they
    /// were unlisted, by silence or by a new list.
    fn reoffer(self) -> u64 {
        let least = match self {
            Self::Heard => HEARD_REOFFER,
            Self::Mdns => MDNS_REOFFER,
            Self::Beacon | Self::Config | Self::Nostr => Duration::ZERO,
        };
        u64::try_from(least.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Where a pair stands with its feed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// The feed lists it.
    Current,
    /// The feed lists it, and the link's path at it has ended or moved away
    /// since it was offered: the feed's next report offers it again.
    Left,
    /// The feed withdrew it. It is kept only to limit how soon a report
    /// offers it again.
    Withdrawn,
    /// The feed withdrew it and reported it again too soon after its last
    /// offer. No later report need come, so [`Listings::expire`] offers it.
    Due,
}

/// One pair a feed lists or lately did. Instants are in
/// [`crate::time::mono_ms`] milliseconds.
#[derive(Clone, Debug)]
struct Listed {
    /// The local transport.
    transport: TransportId,
    /// The peer's address on it.
    addr: TransportAddr,
    /// When the feed last reported the pair.
    at: u64,
    /// When the pair was last offered, or would have been had another feed
    /// of the same source not listed it.
    offered: u64,
    /// Where it stands with the feed.
    standing: Standing,
}

impl Listed {
    /// The pair as a feed first lists it, at `now`.
    fn new(transport: TransportId, addr: TransportAddr, now: u64) -> Self {
        Self {
            transport,
            addr,
            at: now,
            offered: now,
            standing: Standing::Current,
        }
    }

    /// Whether it is the pair (`transport`, `addr`).
    fn is(&self, transport: TransportId, addr: &TransportAddr) -> bool {
        self.transport == transport && self.addr == *addr
    }

    /// Whether the feed lists it now, as the core was told.
    fn current(&self) -> bool {
        matches!(self.standing, Standing::Current | Standing::Left)
    }
}

/// What every feed lists for one peer.
type PeerListing = [Vec<Listed>; FEEDS];

/// The pairs each feed lists for each linked peer.
#[derive(Debug, Default)]
pub(in crate::node) struct Listings {
    /// Each peer's listing, by feed.
    by_peer: HashMap<NodeAddr, PeerListing>,
}

impl Listings {
    /// `feed` reports (`transport`, `addr`) for `peer` at `now`. A pair the
    /// feed did not list gives a `Candidate`, and if the feed then lists
    /// more than [`LISTED_MAX`] pairs for the peer, one is dropped: one it
    /// withdrew if there is one, else the least recently reported, which is
    /// unlisted. A pair it lists already only has its instant refreshed, and
    /// gives nothing, unless the link's path left it ([`Self::left`]): that
    /// one is unlisted and offered again, once [`Feed::reoffer`] has passed
    /// since its last offer. So is one the feed withdrew.
    pub(in crate::node) fn report(
        &mut self,
        peer: NodeAddr,
        feed: Feed,
        transport: TransportId,
        addr: TransportAddr,
        now: u64,
    ) -> Vec<Input> {
        let listing = self.by_peer.entry(peer).or_default();
        let list = &mut listing[feed.index()];
        if let Some(slot) = list.iter().position(|l| l.is(transport, &addr)) {
            let known = &mut list[slot];
            known.at = now;
            if known.standing == Standing::Current {
                return Vec::new();
            }
            if now.saturating_sub(known.offered) < feed.reoffer() {
                if known.standing == Standing::Withdrawn {
                    known.standing = Standing::Due;
                }
                return Vec::new();
            }
            return offer(listing, feed, slot, now);
        }
        let mut out = Vec::new();
        if !elsewhere(listing, feed, transport, &addr) {
            out.push(Input::Candidate {
                transport,
                addr: addr.clone(),
                source: feed.source(),
            });
        }
        let list = &mut listing[feed.index()];
        list.push(Listed::new(transport, addr, now));
        if list.len() > LISTED_MAX
            && let Some(oldest) = list
                .iter()
                .enumerate()
                .min_by_key(|(_, l)| (l.standing != Standing::Withdrawn, l.at))
                .map(|(i, _)| i)
        {
            let gone = list.remove(oldest);
            out.extend(unlisted(listing, feed, gone));
        }
        out
    }

    /// The link's path to `peer` at (`transport`, `addr`) ended or moved
    /// away. If the peer is listed as heard from there, its next frame from
    /// there offers the pair again: every frame refreshes that listing, so
    /// it would otherwise stay a repeat for as long as the peer sends.
    pub(in crate::node) fn left(
        &mut self,
        peer: &NodeAddr,
        transport: TransportId,
        addr: &TransportAddr,
    ) {
        let list = self
            .by_peer
            .get_mut(peer)
            .map(|listing| &mut listing[Feed::Heard.index()]);
        if let Some(known) = list.into_iter().flatten().find(|l| l.is(transport, addr)) {
            known.standing = Standing::Left;
        }
    }

    /// mDNS no longer gives `addr` for `peer`: unlist it on every transport
    /// it is listed on, whichever of them an advert of it would be
    /// attributed to now. Its next report is then an offer.
    pub(in crate::node) fn withdraw(&mut self, peer: &NodeAddr, addr: SocketAddr) -> Vec<Input> {
        let Some(listing) = self.by_peer.get_mut(peer) else {
            return Vec::new();
        };
        let mut gone = Vec::new();
        for known in &mut listing[Feed::Mdns.index()] {
            if !names(&known.addr, addr) {
                continue;
            }
            if known.current() {
                gone.push(known.clone());
            }
            known.standing = Standing::Withdrawn;
        }
        gone.into_iter()
            .filter_map(|l| unlisted(listing, Feed::Mdns, l))
            .collect()
    }

    /// `feed` gives its whole list for `peer` at `now`: `pairs`, of which
    /// the first [`LISTED_MAX`] distinct ones are kept. Each pair it did
    /// not list before gives a `Candidate`, and each it no longer lists an
    /// `Unlisted`, the `Unlisted` inputs first; an unchanged list gives
    /// nothing.
    pub(in crate::node) fn list(
        &mut self,
        peer: NodeAddr,
        feed: Feed,
        pairs: &[(TransportId, TransportAddr)],
        now: u64,
    ) -> Vec<Input> {
        if pairs.is_empty() && !self.by_peer.contains_key(&peer) {
            return Vec::new();
        }
        let listing = self.by_peer.entry(peer).or_default();
        let old = std::mem::take(&mut listing[feed.index()]);
        let mut new: Vec<Listed> = Vec::new();
        for (transport, addr) in pairs {
            if new.len() == LISTED_MAX {
                break;
            }
            if !new.iter().any(|l| l.is(*transport, addr)) {
                new.push(Listed::new(*transport, addr.clone(), now));
            }
        }
        let fresh: Vec<(TransportId, TransportAddr)> = new
            .iter()
            .filter(|l| !old.iter().any(|o| o.is(l.transport, &l.addr)))
            .map(|l| (l.transport, l.addr.clone()))
            .collect();
        let gone: Vec<Listed> = old
            .into_iter()
            .filter(|o| !new.iter().any(|l| l.is(o.transport, &o.addr)))
            .collect();
        listing[feed.index()] = new;
        let mut out: Vec<Input> = gone
            .into_iter()
            .filter_map(|l| unlisted(listing, feed, l))
            .collect();
        for (transport, addr) in fresh {
            if !elsewhere(listing, feed, transport, &addr) {
                out.push(Input::Candidate {
                    transport,
                    addr,
                    source: feed.source(),
                });
            }
        }
        out
    }

    /// Unlist every pair a feed has not reported for its silence at `now`,
    /// and drop every peer `linked` no longer holds, whose machine is gone
    /// with its link. Offer each withdrawn pair reported again too soon whose
    /// time has come, and forget each one withdrawn long enough ago that its
    /// next report may offer it at once. Returns the inputs, with their
    /// peers.
    pub(in crate::node) fn expire(
        &mut self,
        now: u64,
        linked: impl Fn(&NodeAddr) -> bool,
    ) -> Vec<(NodeAddr, Input)> {
        self.by_peer.retain(|peer, _| linked(peer));
        let mut out = Vec::new();
        for (peer, listing) in &mut self.by_peer {
            for feed in Feed::ALL {
                let early = |l: &Listed| now.saturating_sub(l.offered) < feed.reoffer();
                let list = &mut listing[feed.index()];
                list.retain(|l| l.standing != Standing::Withdrawn || early(l));
                for slot in 0..list.len() {
                    let known = &listing[feed.index()][slot];
                    if known.standing == Standing::Due && !early(known) {
                        let inputs = offer(listing, feed, slot, now);
                        out.extend(inputs.into_iter().map(|input| (*peer, input)));
                    }
                }
                let Some(silence) = feed.silence() else {
                    continue;
                };
                let silence = u64::try_from(silence.as_millis()).unwrap_or(u64::MAX);
                let list = &mut listing[feed.index()];
                let (gone, kept) = std::mem::take(list)
                    .into_iter()
                    .partition::<Vec<_>, _>(|l| now.saturating_sub(l.at) >= silence);
                *list = kept;
                for l in gone {
                    out.extend(unlisted(listing, feed, l).map(|input| (*peer, input)));
                }
            }
        }
        out
    }

    /// Drop everything listed for `peer`, whose path machine has started
    /// again with an empty candidate table: the next report of each pair
    /// is then a `Candidate` for the new machine.
    pub(in crate::node) fn forget(&mut self, peer: &NodeAddr) {
        self.by_peer.remove(peer);
    }

    /// How many pairs are kept for `feed` and `peer`, withdrawn ones too, for
    /// tests of the bound.
    #[cfg(test)]
    pub(in crate::node) fn held(&self, peer: &NodeAddr, feed: Feed) -> usize {
        self.by_peer
            .get(peer)
            .map_or(0, |listing| listing[feed.index()].len())
    }

    /// The pairs `feed` lists for `peer`, for tests.
    #[cfg(test)]
    pub(in crate::node) fn listed(
        &self,
        peer: &NodeAddr,
        feed: Feed,
    ) -> Vec<(TransportId, TransportAddr)> {
        self.by_peer.get(peer).map_or_else(Vec::new, |listing| {
            listing[feed.index()]
                .iter()
                .filter(|l| l.current())
                .map(|l| (l.transport, l.addr.clone()))
                .collect()
        })
    }
}

/// Whether a feed other than `feed` that reports as the same core source
/// lists (`transport`, `addr`) in `listing`: the core then lists the pair
/// for that source already, and must not be told it is new or gone.
fn elsewhere(
    listing: &PeerListing,
    feed: Feed,
    transport: TransportId,
    addr: &TransportAddr,
) -> bool {
    Feed::ALL
        .into_iter()
        .filter(|other| *other != feed && other.source() == feed.source())
        .any(|other| {
            listing[other.index()]
                .iter()
                .any(|l| l.current() && l.is(transport, addr))
        })
}

/// The `Unlisted` input for `gone`, which `feed` listed and no longer does,
/// unless it was withdrawn already or another feed of the same core source
/// still lists it.
fn unlisted(listing: &PeerListing, feed: Feed, gone: Listed) -> Option<Input> {
    let told = gone.current() && !elsewhere(listing, feed, gone.transport, &gone.addr);
    told.then_some(Input::Unlisted {
        transport: gone.transport,
        addr: gone.addr,
        source: feed.source(),
    })
}

/// Offer again the pair in `slot` of `feed`'s list at `now`: list it, and
/// give a fresh `Candidate`, after the `Unlisted` that makes it fresh if the
/// feed still listed it. Nothing is given while another feed of the same
/// core source lists the pair.
fn offer(listing: &mut PeerListing, feed: Feed, slot: usize, now: u64) -> Vec<Input> {
    let known = &mut listing[feed.index()][slot];
    let was = known.clone();
    known.standing = Standing::Current;
    known.offered = now;
    let (transport, addr) = (was.transport, was.addr.clone());
    let mut out: Vec<Input> = unlisted(listing, feed, was).into_iter().collect();
    if !elsewhere(listing, feed, transport, &addr) {
        out.push(Input::Candidate {
            transport,
            addr,
            source: feed.source(),
        });
    }
    out
}

/// Whether the listed address `listed` names the socket address `addr`. An
/// IPv4 address is the same in its IPv4-mapped form, which is how a
/// dual-stack transport lists it.
fn names(listed: &TransportAddr, addr: SocketAddr) -> bool {
    let plain = |a: SocketAddr| match a {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(a, |v4| SocketAddr::new(v4.into(), v6.port())),
        SocketAddr::V4(_) => a,
    };
    listed
        .as_str()
        .and_then(|text| text.parse().ok())
        .is_some_and(|listed| plain(listed) == plain(addr))
}
