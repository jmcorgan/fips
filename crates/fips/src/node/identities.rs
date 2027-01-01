//! The node's side of its identity cache.
//!
//! `IdentityCache` in the core (`fips_core::node::identities`) decides which
//! keys are kept and what the IPv6 adapter is to be told of them. The methods
//! here give it the time, the configured size and the keys sessions have
//! proven, and tell the adapter what it returns at once: that is an unbounded
//! channel send, which is not waited for and has no answer.

use std::collections::HashMap;

use fips_core::identity::{NodeAddr, NodePrefix, PeerKey};
use fips_core::node::identities::IdentityCache;
use secp256k1::{PublicKey, XOnlyPublicKey};

use crate::node::Node;
use crate::node::runtime::Adapter;
use crate::node::session::SessionEntry;

/// The node whose address has `prefix` and the key it has proven to its session
/// in `sessions`, if it has one that is past its handshake.
fn proven(
    sessions: &HashMap<NodeAddr, SessionEntry>,
    prefix: &NodePrefix,
) -> Option<(NodeAddr, XOnlyPublicKey)> {
    let mut named = sessions.iter().filter(|(addr, _)| addr.prefix() == *prefix);
    named.find_map(|(addr, entry)| entry.peer_key().map(|key| (*addr, key)))
}

/// [`Node::lookup_by_fips_prefix`] on the parts of the node it uses, for a
/// caller that has another part to change.
pub(in crate::node) fn resolve(
    keys: &mut IdentityCache,
    sessions: &HashMap<NodeAddr, SessionEntry>,
    adapter: &Adapter,
    prefix: &NodePrefix,
    max: usize,
) -> Option<(NodeAddr, PublicKey)> {
    let held = |prefix: &NodePrefix| proven(sessions, prefix);
    let (found, news) = keys.resolve(prefix, Node::now_ms(), max, held);
    adapter.tell(news);
    found
}

impl Node {
    /// Register a node in the identity cache for Ipv6Address → NodeAddr lookup.
    pub(crate) fn register_identity(&mut self, node_addr: NodeAddr, pubkey: PublicKey) {
        let max = self.identity_cache_max();
        let news = self
            .identity_cache
            .register(node_addr, pubkey, Self::now_ms(), max);
        self.runtime.adapter.tell(news);
    }

    /// Look up a destination by Ipv6Address prefix (bytes 1-15 of the IPv6
    /// address), in the cache or else among the sessions that have proven their
    /// peer's key. Marks the entry as used.
    pub(crate) fn lookup_by_fips_prefix(
        &mut self,
        prefix: &NodePrefix,
    ) -> Option<(NodeAddr, PublicKey)> {
        let max = self.identity_cache_max();
        resolve(
            &mut self.identity_cache,
            &self.sessions,
            &self.runtime.adapter,
            prefix,
            max,
        )
    }

    /// Cache the identity of `dest` from its session entry if the identity
    /// cache has none.
    ///
    /// A lookup's answer is verified against the target's cached key, so a
    /// lookup for a destination whose identity has been evicted runs to its
    /// timeout and drops the packets queued for it as unreachable. A session
    /// whose handshake completed holds the key it authenticated; one still
    /// being set up has proven no key, and nothing it holds is cached.
    pub(in crate::node) fn cache_session_identity(&mut self, dest: &NodeAddr) {
        let max = self.identity_cache_max();
        let sessions = &self.sessions;
        let held = |dest: &NodeAddr| sessions.get(dest).and_then(SessionEntry::peer_key);
        let news = self.identity_cache.keep(dest, Self::now_ms(), max, held);
        self.runtime.adapter.tell(news);
    }

    /// Cache the key a native flow supplied for `peer` before a session is
    /// started for it.
    ///
    /// `initiate_session` registers the key only once it has a route. Without
    /// one, the discovery lookup verifies its answer against this cache, so
    /// without this the answer is dropped.
    pub(in crate::node) fn cache_flow_key(&mut self, peer: &NodeAddr, pubkey: PublicKey) {
        let max = self.identity_cache_max();
        let sessions = &self.sessions;
        let held = |prefix: &NodePrefix| proven(sessions, prefix);
        let news = self
            .identity_cache
            .offer(peer, pubkey, Self::now_ms(), max, held);
        self.runtime.adapter.tell(news);
    }

    /// Tell the adapter to forget each key the node can no longer route to.
    /// Called on every tick.
    pub(in crate::node) fn sweep_identities(&mut self) {
        let sessions = &self.sessions;
        let news = self.identity_cache.sweep(|addr, key| {
            let held = sessions.get(addr).and_then(SessionEntry::key);
            held.is_some_and(|held| PeerKey::from_xonly(&held) == *key)
        });
        self.runtime.adapter.tell(news);
        #[cfg(debug_assertions)]
        for (addr, entry) in &self.sessions {
            if let Some(key) = entry.key() {
                debug_assert!(
                    self.identity_cache.told(&PeerKey::from_xonly(&key)),
                    "the session to {addr} holds a key the adapter was never told of"
                );
            }
        }
    }

    /// Check if a node's identity is in the cache (without LRU touch).
    pub(crate) fn has_cached_identity(&self, addr: &NodeAddr) -> bool {
        self.identity_cache.contains(&addr.prefix())
    }

    /// Number of identity cache entries.
    pub fn identity_cache_len(&self) -> usize {
        self.identity_cache.len()
    }

    /// Iterate over identity cache entries.
    ///
    /// Returns `(NodeAddr, PublicKey, last_seen_ms)` for each cached identity.
    /// Used by the `show_identity_cache` control query.
    pub fn identity_cache_iter(&self) -> impl Iterator<Item = (&NodeAddr, &PublicKey, u64)> {
        self.identity_cache
            .values()
            .map(|(addr, pk, ts)| (addr, pk, *ts))
    }

    /// Configured maximum identity cache size.
    pub fn identity_cache_max(&self) -> usize {
        self.config().node.cache.identity_size
    }
}
