//! The identity cache: the keys of the nodes this node can name by address.
//!
//! Entries are keyed by bytes 1 to 15 of a node's IPv6 address, the prefix a
//! host packet names its destination by, and hold the node address, the full
//! public key and the time of the last use.
//!
//! A session that has proven its peer's key answers for the cache: a key that
//! is not cached is taken from the session the caller finds for it, and cached
//! again.
//!
//! While an adapter takes the node's keys, the cache also says what it is to be
//! told of them, as [`KeyNews`]: every key that is stored, and, once a removed
//! key is neither cached again nor held by a session, that it is gone. A
//! removed key stays with the adapter while a session holds it, because that
//! session answers for the cache. The adapter's copy is therefore never
//! narrower than what the node can resolve.
//!
//! The cache only decides, so it sends nothing: whoever calls it tells the
//! adapter what it returns, in order and before the next call.

use alloc::vec::Vec;

use secp256k1::{Parity, PublicKey, XOnlyPublicKey};

use crate::entropy::EntropySource;
use crate::identity::{NodeAddr, NodePrefix, PeerKey};
use crate::utils::hash::{HashMap, KeyedHasher};

/// One cached identity: the node address, its key, and when it was last used,
/// in milliseconds.
pub type Entry = (NodeAddr, PublicKey, u64);

/// What the adapter is to be told of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyNews {
    /// The node can route to this peer by its key.
    Known(PeerKey),
    /// The node can no longer route to this peer.
    Forgotten {
        /// The peer.
        key: PeerKey,
        /// The number of the last report of a learned key the node had handled
        /// when it decided this.
        learned: u64,
    },
}

/// What the adapter has been told, while it takes the node's keys.
struct Feed {
    /// Every key the adapter has been told of and not told to forget, with
    /// the node address it hashes to.
    told: HashMap<PeerKey, NodeAddr>,
    /// Keys the adapter holds that are not cached, to check on the next
    /// sweep: keys removed from the cache, and keys the attach told only
    /// because a session held them.
    removed: HashMap<PeerKey, ()>,
}

/// The keys the node knows, and what the adapter knows of them.
pub struct IdentityCache {
    /// The entries, by prefix. A stranger chooses its address, and every host
    /// packet is looked up here.
    entries: HashMap<NodePrefix, Entry>,
    /// What the adapter has been told, while it takes keys.
    feed: Option<Feed>,
    /// The number of the last key the adapter's DNS responder reported that
    /// the node has handled.
    learned: u64,
}

impl IdentityCache {
    /// An empty cache whose keys nobody is told of.
    pub fn new<E: EntropySource>() -> Self {
        Self {
            entries: HashMap::with_hasher(KeyedHasher::new::<E>()),
            feed: None,
            learned: 0,
        }
    }

    /// Store the key of `addr`, stamped as used at `now`, and past `max`
    /// entries drop the one least lately used. Never the one just stored:
    /// stamps are in milliseconds, so it can tie with the oldest.
    #[must_use]
    pub fn register(
        &mut self,
        addr: NodeAddr,
        pubkey: PublicKey,
        now: u64,
        max: usize,
    ) -> Option<KeyNews> {
        let prefix = addr.prefix();
        let news = self.store(prefix, (addr, pubkey, now));
        if self.entries.len() > max
            && let Some(oldest) = self
                .entries
                .iter()
                .filter(|(key, _)| **key != prefix)
                .min_by_key(|(_, (_, _, used))| *used)
                .map(|(key, _)| *key)
        {
            self.drop_entry(&oldest);
        }
        news
    }

    /// The node whose address has `prefix` and its key, stamped as used at
    /// `now`.
    ///
    /// The store is bounded and evicts by age without regard to the sessions,
    /// so a live session peer's entry can age out while its traffic is still
    /// arriving. On a miss, the session that `held` finds for the prefix
    /// answers instead, with the key its handshake proved, and its entry is
    /// registered again so the next lookup hits the store.
    #[must_use]
    pub fn resolve(
        &mut self,
        prefix: &NodePrefix,
        now: u64,
        max: usize,
        held: impl FnOnce(&NodePrefix) -> Option<(NodeAddr, XOnlyPublicKey)>,
    ) -> (Option<(NodeAddr, PublicKey)>, Option<KeyNews>) {
        if let Some(entry) = self.entries.get_mut(prefix) {
            entry.2 = now;
            return (Some((entry.0, entry.1)), None);
        }
        let Some((addr, key)) = held(prefix) else {
            return (None, None);
        };
        let pubkey = key.public_key(Parity::Even);
        let news = self.register(addr, pubkey, now, max);
        (Some((addr, pubkey)), news)
    }

    /// Store the key that the session to `addr` has proven, which `held`
    /// gives, if none is cached for it. A cached one is left as it is, its
    /// last use included.
    #[must_use]
    pub fn keep(
        &mut self,
        addr: &NodeAddr,
        now: u64,
        max: usize,
        held: impl FnOnce(&NodeAddr) -> Option<XOnlyPublicKey>,
    ) -> Option<KeyNews> {
        if self.contains(&addr.prefix()) {
            return None;
        }
        let key = held(addr)?;
        self.register(*addr, key.public_key(Parity::Even), now, max)
    }

    /// Store `pubkey`, which a local application gave for `addr`, only if
    /// [`Self::resolve`] finds none: a key that is known already keeps its own
    /// parity. It is stamped as used either way, so that it is not the oldest
    /// when a lookup's answer is checked against it.
    #[must_use]
    pub fn offer(
        &mut self,
        addr: &NodeAddr,
        pubkey: PublicKey,
        now: u64,
        max: usize,
        held: impl FnOnce(&NodePrefix) -> Option<(NodeAddr, XOnlyPublicKey)>,
    ) -> Option<KeyNews> {
        match self.resolve(&addr.prefix(), now, max, held) {
            (Some(_), news) => news,
            (None, _) => self.register(*addr, pubkey, now, max),
        }
    }

    /// Store `key`, which the adapter's DNS responder handed to the host in
    /// its report number `seq`, with the even-parity lift its npub names, and
    /// note the report handled. Gives the node address stored under.
    ///
    /// The responder reports only keys parsed from a resolved npub, so the
    /// key always converts today. One that did not would name no node: it is
    /// not stored, and the report is still noted handled so the count the
    /// adapter's forgets carry keeps moving.
    #[must_use]
    pub fn learned(
        &mut self,
        key: &PeerKey,
        seq: u64,
        now: u64,
        max: usize,
    ) -> (Option<NodeAddr>, Option<KeyNews>) {
        self.learned = self.learned.max(seq);
        let Ok(xonly) = key.to_xonly() else {
            return (None, None);
        };
        let addr = key.addr();
        let news = self.register(addr, xonly.public_key(Parity::Even), now, max);
        (Some(addr), news)
    }

    /// Start telling an adapter of the keys: every cached one, and every one
    /// in `held`, the keys sessions hold.
    ///
    /// A key told only because a session holds it is marked for the sweep
    /// as a removed key is, so the adapter forgets it once the session ends.
    #[must_use]
    pub fn attach(
        &mut self,
        held: impl IntoIterator<Item = (XOnlyPublicKey, NodeAddr)>,
    ) -> Vec<KeyNews> {
        let hasher = self.entries.hasher();
        let mut told = HashMap::with_hasher(hasher.clone());
        let mut removed = HashMap::with_hasher(hasher.clone());
        told.extend(self.entries.values().map(|entry| (key_of(entry), entry.0)));
        for (key, addr) in held {
            let key = PeerKey::from_xonly(&key);
            if !told.contains_key(&key) {
                told.insert(key, addr);
                removed.insert(key, ());
            }
        }
        let news = told.keys().copied().map(KeyNews::Known).collect();
        self.feed = Some(Feed { told, removed });
        news
    }

    /// Stop telling the adapter.
    pub fn detach(&mut self) {
        self.feed = None;
    }

    /// Have the adapter forget each removed key that is not cached again and
    /// that `held` says no session holds.
    #[must_use]
    pub fn sweep(&mut self, held: impl Fn(&NodeAddr, &PeerKey) -> bool) -> Vec<KeyNews> {
        let (entries, learned) = (&self.entries, self.learned);
        let Some(Feed { told, removed }) = &mut self.feed else {
            return Vec::new();
        };
        // Cached again: an entry for the key's prefix holds the key.
        let cached = |addr: &NodeAddr, key: &PeerKey| {
            let entry = entries.get(&addr.prefix());
            entry.is_some_and(|entry| key_of(entry) == *key)
        };
        let mut gone: Vec<PeerKey> = Vec::new();
        removed.retain(|key, ()| {
            let addr = told.get(key);
            if addr.is_some_and(|addr| cached(addr, key)) {
                return false;
            }
            let kept = addr.is_some_and(|addr| held(addr, key));
            if !kept {
                gone.push(*key);
            }
            kept
        });
        for key in &gone {
            told.remove(key);
        }
        let forgotten = |key| KeyNews::Forgotten { key, learned };
        gone.into_iter().map(forgotten).collect()
    }

    /// Whether an entry is stored under `prefix`. The entry is not stamped as
    /// used.
    pub fn contains(&self, prefix: &NodePrefix) -> bool {
        self.entries.contains_key(prefix)
    }

    /// The number of entries.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Every entry.
    pub fn values(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// The node address `key` hashes to, if the adapter has been told of
    /// it: it is kept from when the key was told.
    pub fn address(&self, key: &PeerKey) -> Option<NodeAddr> {
        self.feed.as_ref()?.told.get(key).copied()
    }

    /// Whether the adapter has been told of `key`, or none takes keys.
    pub fn told(&self, key: &PeerKey) -> bool {
        self.feed
            .as_ref()
            .is_none_or(|feed| feed.told.contains_key(key))
    }

    /// Store `entry` under `prefix`, and have the adapter told of its key if
    /// it has not been told already.
    fn store(&mut self, prefix: NodePrefix, entry: Entry) -> Option<KeyNews> {
        let key = key_of(&entry);
        let addr = entry.0;
        if let Some(old) = self.entries.insert(prefix, entry) {
            let old = key_of(&old);
            if old != key {
                self.mark_removed(old);
            }
        }
        let feed = self.feed.as_mut()?;
        feed.removed.remove(&key);
        let known = feed.told.insert(key, addr).is_some();
        (!known).then_some(KeyNews::Known(key))
    }

    /// Remove the entry under `prefix`. The adapter keeps the key until a
    /// sweep finds it neither cached again nor held by a session.
    fn drop_entry(&mut self, prefix: &NodePrefix) {
        if let Some(old) = self.entries.remove(prefix) {
            self.mark_removed(key_of(&old));
        }
    }

    /// Mark `key`, whose entry left the cache, for the next sweep if the
    /// adapter holds it.
    fn mark_removed(&mut self, key: PeerKey) {
        if let Some(feed) = &mut self.feed
            && feed.told.contains_key(&key)
        {
            feed.removed.insert(key, ());
        }
    }

    /// Remove the entry under `prefix`, as an eviction does.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn remove(&mut self, prefix: &NodePrefix) {
        self.drop_entry(prefix);
    }
}

/// The key of `entry`, as the adapter names it.
fn key_of(entry: &Entry) -> PeerKey {
    PeerKey::from_xonly(&entry.1.x_only_public_key().0)
}

#[cfg(test)]
mod tests;
