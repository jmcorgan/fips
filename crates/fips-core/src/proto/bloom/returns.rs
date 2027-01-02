//! Tree children whose filter gives this node's own filter back.
//!
//! What this node sends a child leaves out the child's own part, so a child
//! whose filter holds what we sent it, and claims nodes that are not below it,
//! is either not below us any more or has a node below it that is not. Its
//! filter is stored like any other. What changes is what is merged for it
//! into the filters this node sends: see [`ChildView`].
//!
//! A child has a record exactly as long as its latest filter is such a
//! return. The caller passes in the time (monotonic milliseconds) and the
//! node's place in the tree ([`Around`]); nothing here reads a clock.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use super::core::AddrHash;
use super::limits::{
    CONFIRM_AFTER_MS, CONFIRM_FOR_MS, DOUBT_MS, ECHO_MIN_BITS, LIMIT_SPARE_BITS, PAUSE_ADDED_BITS,
    PAUSE_CLEARED_BITS, PAUSE_CLEARED_MS, PAUSE_GAP_MS, PAUSE_LONGEST_MS, PAUSE_MS, RETURN_SHARE,
    UNSEEN_MS,
};
use super::{BloomFilter, BloomState};
use crate::identity::NodeAddr;

/// What this node concludes about a tree child whose filter is a return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// It is not clear yet where the child is.
    Doubted,
    /// The child is ours, and something below it is not below it.
    Tainted,
    /// The child has another parent.
    Elsewhere,
}

impl core::fmt::Display for Standing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Standing::Doubted => "doubted",
            Standing::Tainted => "looped",
            Standing::Elsewhere => "elsewhere",
        })
    }
}

/// What is merged for a tree child into the filters this node sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildView<'a> {
    /// Its latest filter.
    Latest,
    /// Its last filter that was no return.
    Kept(&'a BloomFilter),
    /// Its address alone.
    Alone,
    /// Nothing: it is treated as a peer outside the tree.
    Nothing,
}

/// This node's tree neighbours, as they are now.
#[derive(Clone, Debug, Default)]
pub struct Around<'a> {
    /// Our parent; `None` at the root.
    pub parent: Option<NodeAddr>,
    /// Our ancestors up to the root, without this node.
    pub ancestors: Vec<NodeAddr>,
    /// Every peer whose declaration names us as its parent.
    pub children: Vec<NodeAddr>,
    /// The latest filter of each tree peer that sent one.
    pub filters: BTreeMap<NodeAddr, &'a BloomFilter>,
}

/// By what a child's filter was found to be a return.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Returned {
    /// Share of the sent filter that the child's filter holds.
    pub overlap: f64,
    /// The share above which a child's first one counts as a return.
    pub bound: f64,
    /// How many distinct filters were sent to the child after that one.
    pub sends_ago: usize,
}

/// A child whose standing changed. `None` is a child without a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    /// The child.
    pub child: NodeAddr,
    /// Its standing before.
    pub from: Option<Standing>,
    /// Its standing now.
    pub to: Option<Standing>,
}

/// When a child said that we are its parent.
#[derive(Clone, Copy, Debug, Default)]
struct Said {
    /// Last, whether that was news or not.
    last: Option<u64>,
    /// Last without news: the declaration we held, sent again. A child that
    /// does this tells us within a minute when it has another parent, whether
    /// or not the first word of it was lost.
    again: Option<u64>,
}

/// Kept for a child only while its latest filter is a return.
#[derive(Clone, Debug)]
struct Record {
    state: Standing,
    /// When it began.
    since: u64,
    /// Since when another tree peer has claimed the child without a break.
    seen: Option<u64>,
    /// Since when that sign has been missing; used in `Elsewhere` only.
    unseen: Option<u64>,
    /// The child's last filter that was no return: what is merged for it while
    /// it is first doubted, and what a peer below which it now is must claim.
    kept: Option<BloomFilter>,
    /// Whether the first doubt is over. In a later one `kept` is too old to
    /// be merged.
    judged: bool,
    /// The fewest bits the child alone added in or just after the last pause,
    /// or what it added before its first return. After a pause that did not
    /// clear the child, [`PAUSE_ADDED_BITS`] more than that.
    base: Option<usize>,
    /// Whether `base` comes from a pause. What was added before the first
    /// return can be far off: it is often read just after a move.
    measured: bool,
    /// The fewest so far since the start of the pause that is watched.
    low: Option<usize>,
}

impl Record {
    fn new(now: u64, kept: Option<BloomFilter>, base: Option<usize>) -> Self {
        Self {
            state: Standing::Doubted,
            since: now,
            seen: None,
            unseen: None,
            kept,
            judged: false,
            base,
            measured: false,
            low: None,
        }
    }

    /// Take in whether another tree peer claims the child now, and when the
    /// child last said that we are its parent.
    fn step(&mut self, seen: bool, said: Said, now: u64) {
        self.seen = seen.then(|| self.seen.unwrap_or(now));
        let counts = |at: u64| now.saturating_sub(at) <= CONFIRM_FOR_MS;
        let confirmed = said
            .last
            .is_some_and(|at| at >= self.since.saturating_add(CONFIRM_AFTER_MS) && counts(at));
        if self.state == Standing::Elsewhere {
            self.unseen = (!seen).then(|| self.unseen.unwrap_or(now));
            let gone = self
                .unseen
                .is_some_and(|at| now.saturating_sub(at) >= UNSEEN_MS);
            if gone && !confirmed {
                // It was elsewhere, and what we know to be below it is old:
                // the next claim of its address counts.
                self.kept = None;
            }
            if confirmed || gone {
                self.state = Standing::Tainted;
                (self.base, self.measured, self.low) = (None, false, None);
            }
            return;
        }
        let from = self.since.max(self.seen.unwrap_or(0));
        self.state = if confirmed {
            Standing::Tainted
        } else if now.saturating_sub(from) < DOUBT_MS {
            Standing::Doubted
        } else if seen && !said.again.is_some_and(counts) {
            Standing::Elsewhere
        } else {
            Standing::Tainted
        };
        self.unseen = None;
        self.judged |= self.state != Standing::Doubted;
    }
}

/// Whether `got` claims more than half of the addresses of `group` that
/// `sent` holds. An empty group is not claimed.
fn claims_most(
    got: &BloomFilter,
    sent: &BloomFilter,
    group: impl Iterator<Item = AddrHash>,
) -> bool {
    let (all, claimed) = group
        .filter(|addr| sent.holds(addr))
        .fold((0, 0), |(all, claimed), addr| {
            (all + 1, claimed + usize::from(got.holds(&addr)))
        });
    2 * claimed > all
}

/// A pause: what tainted children bring is left out, so that what only goes
/// round is gone when it is over.
#[derive(Clone, Copy, Debug)]
struct Pause {
    since: u64,
    /// Since when every tainted child has shown that it went round.
    cleared: Option<u64>,
    /// Whether it is over; it is watched for some time after that.
    ended: bool,
}

/// What is known about the children's returns.
#[derive(Clone, Debug)]
pub(super) struct Returns {
    records: BTreeMap<NodeAddr, Record>,
    said: BTreeMap<NodeAddr, Said>,
    /// The children left at their address alone because of the limit.
    held: BTreeSet<NodeAddr>,
    /// The running pause, or the last one while its effect is watched.
    pause: Option<Pause>,
    /// End of the last pause.
    rested: Option<u64>,
    /// How long a pause lasts at most; longer than [`PAUSE_MS`] once one was
    /// seen to go round only after it was over.
    longest: u64,
    /// Whether a node above this one is on the same loop.
    under: bool,
}

impl Default for Returns {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            said: BTreeMap::new(),
            held: BTreeSet::new(),
            pause: None,
            rested: None,
            longest: PAUSE_MS,
            under: false,
        }
    }
}

impl Returns {
    /// Forget everything about `peer`.
    pub(super) fn forget(&mut self, peer: &NodeAddr) {
        self.records.remove(peer);
        self.said.remove(peer);
        self.held.remove(peer);
    }

    fn state(&self, child: &NodeAddr) -> Option<Standing> {
        self.records.get(child).map(|r| r.state)
    }

    /// Whether a pause runs.
    fn resting(&self) -> bool {
        self.pause.is_some_and(|pause| !pause.ended)
    }

    /// What is merged for `child`; without the pause and the limit when
    /// `whole`.
    fn view(&self, child: &NodeAddr, whole: bool) -> ChildView<'_> {
        let record = self.records.get(child);
        match record.map(|r| r.state) {
            Some(Standing::Elsewhere) => ChildView::Nothing,
            _ if !whole && self.held.contains(child) => ChildView::Alone,
            Some(Standing::Doubted) => record
                .filter(|r| !r.judged)
                .and_then(|r| r.kept.as_ref())
                .map_or(ChildView::Latest, ChildView::Kept),
            Some(Standing::Tainted) if !whole && self.resting() => ChildView::Alone,
            _ => ChildView::Latest,
        }
    }

    /// Us and our other children, those known to be elsewhere left out.
    fn side(&self, us: &NodeAddr, child: &NodeAddr, around: &Around<'_>) -> Vec<AddrHash> {
        around
            .children
            .iter()
            .filter(|c| *c != child && self.state(c) != Some(Standing::Elsewhere))
            .chain(core::iter::once(us))
            .map(BloomFilter::addr_hash)
            .collect()
    }

    /// `base` and what is merged for every tree peer but `but`, as if there
    /// were neither a pause nor a child held back at the limit.
    fn union(
        &self,
        base: &BloomFilter,
        but: Option<&NodeAddr>,
        around: &Around<'_>,
    ) -> BloomFilter {
        let mut all = base.clone();
        for (peer, latest) in &around.filters {
            if Some(peer) == but {
                continue;
            }
            // Sizes always match: decode accepts the v1 size only.
            let _ = match self.view(peer, true) {
                ChildView::Latest => all.merge(latest),
                ChildView::Kept(kept) => all.merge(kept),
                ChildView::Alone | ChildView::Nothing => Ok(()),
            };
        }
        all
    }

    /// `base` and what is merged for every tree peer, as if there were no pause
    /// and only the children in `held` were held back; and the bits that more
    /// than one of these has. What a child alone adds is what of its filter is
    /// not among the latter.
    fn spread(
        &self,
        base: &BloomFilter,
        held: &BTreeSet<NodeAddr>,
        around: &Around<'_>,
    ) -> (BloomFilter, BloomFilter) {
        let (mut all, mut twice) = (base.clone(), BloomFilter::new());
        for (peer, latest) in &around.filters {
            let merged = match self.view(peer, true) {
                ChildView::Nothing => continue,
                ChildView::Alone => Cow::Owned(BloomFilter::of(peer)),
                _ if held.contains(peer) => Cow::Owned(BloomFilter::of(peer)),
                ChildView::Latest => Cow::Borrowed(*latest),
                ChildView::Kept(kept) => Cow::Borrowed(kept),
            };
            all.merge_counted(&merged, &mut twice);
        }
        (all, twice)
    }

    /// Start, watch or end the pause. Whether one ended.
    fn pause(&mut self, base: &BloomFilter, around: &Around<'_>, now: u64) -> bool {
        self.under = self.tainted().next().is_some() && self.above(base, around);
        if self.tainted().next().is_none() {
            let ended = self.resting();
            if ended {
                self.rested = Some(now);
            }
            (self.pause, self.longest) = (None, PAUSE_MS);
            return ended;
        }
        let gap = |at: u64| now.saturating_sub(at) >= PAUSE_GAP_MS;
        if self.pause.is_none() && !self.rested.is_none_or(gap) {
            return false;
        }
        let (_, twice) = self.spread(base, &BTreeSet::new(), around);
        let adds = |child: &NodeAddr| around.filters[child].ones_without(&twice);
        if let Some(pause) = self.pause {
            return self.watch(pause, adds, now);
        }
        // Enough must have piled up since the last one.
        let grown = self.tainted().any(|(child, record)| {
            record
                .base
                .is_none_or(|before| adds(child) >= before + PAUSE_ADDED_BITS)
        });
        if grown && !self.under {
            self.pause = Some(Pause {
                since: now,
                cleared: None,
                ended: false,
            });
        }
        false
    }

    /// The children found to be tainted.
    fn tainted(&self) -> impl Iterator<Item = (&NodeAddr, &Record)> {
        self.records
            .iter()
            .filter(|(_, r)| r.state == Standing::Tainted)
    }

    /// Follow what the tainted children add from the start of a pause. It is
    /// over when all of them have been down to what they added before for a
    /// moment, or after `longest`. A child that comes down only after that is
    /// on a longer loop, and the next pause may last as long as this trip
    /// took. Whether the pause ended.
    fn watch(&mut self, mut pause: Pause, adds: impl Fn(&NodeAddr) -> usize, now: u64) -> bool {
        let lasted = now.saturating_sub(pause.since);
        let (mut clear, mut late) = (true, false);
        for (child, record) in &mut self.records {
            if record.state != Standing::Tainted {
                continue;
            }
            let adds = adds(child);
            clear &= record
                .base
                .is_some_and(|before| adds < before + PAUSE_CLEARED_BITS);
            late |= record
                .low
                .is_some_and(|low| adds + PAUSE_CLEARED_BITS <= low);
            record.low = Some(record.low.map_or(adds, |low| low.min(adds)));
        }
        let over = lasted >= PAUSE_LONGEST_MS;
        if pause.ended {
            if late {
                self.longest = (lasted + PAUSE_CLEARED_MS).min(PAUSE_LONGEST_MS);
            }
            self.pause = Some(pause);
            if over {
                self.measured();
            }
            return false;
        }
        pause.cleared = clear.then(|| pause.cleared.unwrap_or(now));
        let settled = pause
            .cleared
            .is_some_and(|at| now.saturating_sub(at) >= PAUSE_CLEARED_MS);
        pause.ended = settled || lasted >= self.longest;
        self.pause = Some(pause);
        if pause.ended {
            self.rested = Some(now);
        }
        if settled || over {
            self.measured();
        }
        pause.ended
    }

    /// The pause needs no more watching: take in the fewest bits each child
    /// added.
    fn measured(&mut self) {
        self.pause = None;
        for record in self.records.values_mut() {
            let Some(low) = record.low.take() else {
                continue;
            };
            // Never down to what the last pause left: a node below the child
            // kept its old return, and more pauses would only cost lookups.
            // Twice as much must pile up for the next.
            let stuck = record.measured
                && record
                    .base
                    .is_some_and(|before| low >= before + PAUSE_CLEARED_BITS);
            record.base = Some(low + if stuck { PAUSE_ADDED_BITS } else { 0 });
            record.measured = true;
        }
    }

    /// Whether a node above this one is on the same loop: what we would send
    /// our parent gives back what the parent sent us. That node pauses. As
    /// for a child, once it is so it lasts while our ancestors are claimed.
    fn above(&self, base: &BloomFilter, around: &Around<'_>) -> bool {
        let Some(parent) = &around.parent else {
            return false;
        };
        let Some(theirs) = around.filters.get(parent) else {
            return false;
        };
        let ours = self.union(base, Some(parent), around);
        ours.echoes(theirs, RETURN_SHARE)
            || (self.under
                && claims_most(
                    &ours,
                    theirs,
                    around.ancestors.iter().map(BloomFilter::addr_hash),
                ))
    }

    /// How many bits of `child`'s `filter` nothing else merged here holds.
    fn adds(
        &self,
        child: &NodeAddr,
        filter: &BloomFilter,
        base: &BloomFilter,
        around: &Around<'_>,
    ) -> usize {
        filter.ones_without(&self.union(base, Some(child), around))
    }

    /// Leave tainted children at their address alone, the one that adds most
    /// first, until everything merged is within `most` bits. Nobody is left
    /// out when that does not get it there.
    fn limit(&mut self, base: &BloomFilter, around: &Around<'_>, most: usize) {
        let mut held = BTreeSet::new();
        loop {
            let (all, twice) = self.spread(base, &held, around);
            if all.count_ones() <= most {
                break;
            }
            let next = self
                .tainted()
                .map(|(child, _)| child)
                .filter(|child| !held.contains(*child))
                .max_by_key(|child| around.filters[*child].ones_without(&twice));
            let Some(child) = next.copied() else {
                held.clear();
                break;
            };
            held.insert(child);
        }
        self.held = held;
    }
}

impl BloomState {
    /// What is merged for tree child `child` into the filters we send.
    pub fn child_view(&self, child: &NodeAddr) -> ChildView<'_> {
        self.returns.view(child, false)
    }

    /// The last filter of `child` that was no return, while its latest one is
    /// one. It is merged only as long as [`child_view`](Self::child_view) says
    /// so, and kept after that to tell where the child is. `None` too when the
    /// child had sent none before, when the latest was found to be a return only
    /// some time after it came, as after the child left and came back, and when
    /// the kept one is too old to tell where the child is.
    pub fn kept_filter(&self, child: &NodeAddr) -> Option<&BloomFilter> {
        self.returns.records.get(child)?.kept.as_ref()
    }

    /// The standing of `child`; `None` while its latest filter is no return.
    pub fn child_standing(&self, child: &NodeAddr) -> Option<Standing> {
        self.returns.state(child)
    }

    /// Whether a pause runs: what children with a loop below them bring is
    /// left out of the filters we send.
    pub fn pausing(&self) -> bool {
        self.returns.resting()
    }

    /// Forget every child's returns: the guard is off.
    pub fn forget_returns(&mut self) {
        self.returns = Returns::default();
    }

    /// A tree declaration of `peer` came at `now`: the one we hold when
    /// `again`, else a fresh one. `was` and `is` tell whether it was and is
    /// our child.
    pub fn note_declared(&mut self, peer: &NodeAddr, was: bool, is: bool, again: bool, now: u64) {
        if !was || !is {
            self.returns.forget(peer);
        }
        if is {
            let said = self.returns.said.entry(*peer).or_default();
            said.last = Some(now);
            if again {
                said.again = Some(now);
            }
        }
    }

    /// Judge `child` after its announce of `got` was stored in the place of
    /// `replaced`. `around` is asked for only when `got` holds enough of a
    /// filter we sent, or the child's filter was a return before. Returns the
    /// readings if it is a return, and its change of standing.
    pub fn judge_announce<'a>(
        &mut self,
        child: &NodeAddr,
        got: &BloomFilter,
        replaced: Option<BloomFilter>,
        now: u64,
        around: impl FnOnce() -> Around<'a>,
    ) -> (Option<Returned>, Option<Turn>) {
        if self.returns.state(child).is_none()
            && !self
                .sent_history(child)
                .any(|sent| got.echoes(sent, RETURN_SHARE))
        {
            return (None, None);
        }
        self.judge(child, got, replaced, &around(), now)
    }

    /// Judge every child by what is held now, once a tick, then the pause and
    /// the limit. `max_fpr` is this node's own acceptance limit. Returns the
    /// changes of standing and whether a pause ended.
    pub fn judge_children(
        &mut self,
        around: &Around<'_>,
        max_fpr: f64,
        now: u64,
    ) -> (Vec<Turn>, bool) {
        let held = |child: &NodeAddr| {
            around.children.contains(child) && around.filters.contains_key(child)
        };
        self.returns.records.retain(|child, _| held(child));
        let was_resting = self.returns.resting();
        let was_held = self.returns.held.clone();

        let mut turns = Vec::new();
        for child in &around.children {
            if let Some(got) = around.filters.get(child) {
                turns.extend(self.judge(child, got, None, around, now).1);
            }
        }
        let mut ended = false;
        if !self.returns.records.is_empty() || self.returns.pause.is_some() || !was_held.is_empty()
        {
            let base = self.base_filter();
            ended = self.returns.pause(&base, around, now);
            let most = BloomFilter::most_ones(max_fpr).saturating_sub(LIMIT_SPARE_BITS);
            self.returns.limit(&base, around, most);
        }
        if !turns.is_empty()
            || was_resting != self.returns.resting()
            || was_held != self.returns.held
        {
            self.note_inbound_change();
        }
        (turns, ended)
    }

    fn judge(
        &mut self,
        child: &NodeAddr,
        got: &BloomFilter,
        replaced: Option<BloomFilter>,
        around: &Around<'_>,
        now: u64,
    ) -> (Option<Returned>, Option<Turn>) {
        let from = self.returns.state(child);
        let returned = self.returned(child, got, around);
        if returned.is_none() {
            self.returns.records.remove(child);
        } else {
            if !self.returns.records.contains_key(child) {
                let base = replaced
                    .as_ref()
                    .map(|kept| self.returns.adds(child, kept, &self.base_filter(), around));
                self.returns
                    .records
                    .insert(*child, Record::new(now, replaced, base));
            }
            let seen = self.seen_elsewhere(child, around);
            let said = self.returns.said.get(child).copied().unwrap_or_default();
            if let Some(record) = self.returns.records.get_mut(child) {
                record.step(seen, said, now);
            }
        }
        let to = self.returns.state(child);
        let turn = (from != to).then_some(Turn {
            child: *child,
            from,
            to,
        });
        (returned, turn)
    }

    /// Whether `got`, `child`'s filter, gives back one of the last filters we
    /// sent it: it holds much more of it than chance explains, and claims most
    /// of our ancestors or most of us and our other children, of those the
    /// sent filter holds. The two groups are counted apart, so that many of
    /// one cannot outvote the other.
    ///
    /// For a child that has a record the claims are enough. A node below it
    /// that refuses returns keeps an old one, which holds less and less of
    /// what we send; an honest filter claims neither group.
    fn returned(
        &self,
        child: &NodeAddr,
        got: &BloomFilter,
        around: &Around<'_>,
    ) -> Option<Returned> {
        let known = self.returns.records.contains_key(child);
        let mut groups: Option<[Vec<AddrHash>; 2]> = None;
        for (sends_ago, sent) in self.sent_history(child).enumerate() {
            if !known && !got.echoes(sent, RETURN_SHARE) {
                continue;
            }
            let groups = groups.get_or_insert_with(|| {
                [
                    around
                        .ancestors
                        .iter()
                        .map(BloomFilter::addr_hash)
                        .collect(),
                    self.returns.side(self.own_node_addr(), child, around),
                ]
            });
            let claimed = |group: &Vec<AddrHash>| claims_most(got, sent, group.iter().copied());
            if groups.iter().any(claimed) {
                return Some(Returned {
                    overlap: got.overlap(sent)?,
                    bound: got.echo_bound(RETURN_SHARE),
                    sends_ago,
                });
            }
        }
        None
    }

    /// Whether another tree peer claims `child`: another child that gives
    /// nothing back, or our parent, if its filter does not claim our side too.
    ///
    /// A fuller filter claims one address by chance often enough, and a real
    /// child must not be left out for that. So the peer must claim what is
    /// below the child too, as its last filter that was no return shows it.
    /// Once the child is known to be elsewhere its address is enough: what we
    /// know to be below it only gets older.
    fn seen_elsewhere(&self, child: &NodeAddr, around: &Around<'_>) -> bool {
        let addr = BloomFilter::addr_hash(child);
        let below = self
            .returns
            .records
            .get(child)
            .filter(|r| r.state != Standing::Elsewhere)
            .and_then(|r| r.kept.as_ref())
            .filter(|kept| kept.count_ones() >= ECHO_MIN_BITS);
        around.filters.iter().any(|(peer, filter)| {
            if peer == child
                || !filter.holds(&addr)
                || !below.is_none_or(|b| filter.echoes(b, RETURN_SHARE))
            {
                return false;
            }
            if Some(peer) != around.parent.as_ref() {
                return !self.returns.records.contains_key(peer);
            }
            let side = self.returns.side(self.own_node_addr(), child, around);
            2 * side.iter().filter(|a| filter.holds(a)).count() <= side.len()
        })
    }
}
