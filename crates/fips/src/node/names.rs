//! What the node calls the other nodes it names in its logs and on its
//! control socket: the host map, and the display name each peer was given.
//!
//! Both come from the configured peers and the hosts file, and neither
//! changes how a node is reached. A peer is given a display name when it is
//! configured or first dialled, looked up or adopted: its alias, or its short
//! npub. The host map also resolves names to npubs; it is
//! `HostMapReloadable` in `reloadable.rs`, which reads the hosts file. The
//! rules that need more than these two, the peer, the session and the hex
//! form, are in `Node::display_name`.

use std::collections::HashMap;
use std::path::PathBuf;

use fips_core::identity::NodeAddr;

use super::reloadable::{HostMapReloadable, Reloadable};
use crate::hosts::HostMap;

/// The names the node knows other nodes by.
pub(in crate::node) struct Names {
    /// Static hostname → npub mapping for DNS resolution.
    /// Built at construction from peer aliases and /etc/fips/hosts, with the
    /// peer aliases replaced by `update_peers`, and published through a
    /// lock-free snapshot for the display path.
    hosts: HostMapReloadable,

    /// Human-readable names for configured peers (alias or short npub).
    /// Populated at startup from peer config and updated by `update_peers`.
    aliases: HashMap<NodeAddr, String>,
}

impl Names {
    /// The names of a node whose configured peers' aliases are `base`, read
    /// with the hosts file at `path` merged over them. No peer has a display
    /// name yet.
    pub(in crate::node) fn new(base: HostMap, path: PathBuf) -> Self {
        Self {
            hosts: HostMapReloadable::new(base, path),
            aliases: HashMap::new(),
        }
    }

    /// The name shown for `addr`: its hostname in the host map, or the
    /// display name it was given. `None` when it has neither.
    pub(in crate::node) fn known(&self, addr: &NodeAddr) -> Option<String> {
        let hosts = self.hosts.load();
        if let Some(hostname) = hosts.lookup_hostname(addr) {
            return Some(hostname.to_string());
        }
        self.aliases.get(addr).cloned()
    }

    /// The display name `addr` was given, whatever the host map calls it. The
    /// periodic metrics lines and a removed peer's metrics teardown lines name
    /// it by this.
    pub(in crate::node) fn alias(&self, addr: &NodeAddr) -> Option<&String> {
        self.aliases.get(addr)
    }

    /// Give `addr` the display name `name`, in place of any it had.
    pub(in crate::node) fn set_alias(&mut self, addr: NodeAddr, name: String) {
        self.aliases.insert(addr, name);
    }

    /// Give `addr` the display name `name` makes, unless it has one.
    pub(in crate::node) fn fill_alias(&mut self, addr: NodeAddr, name: impl FnOnce() -> String) {
        self.aliases.entry(addr).or_insert_with(name);
    }

    /// Forget the display name `addr` was given. The host map keeps its own.
    pub(in crate::node) fn forget(&mut self, addr: &NodeAddr) {
        self.aliases.remove(addr);
    }

    /// Every display name given, for the statistics snapshot to copy.
    pub(in crate::node) fn aliases(&self) -> &HashMap<NodeAddr, String> {
        &self.aliases
    }

    /// Read the hosts file again if it changed. Returns `true` if the host
    /// map was replaced.
    pub(in crate::node) async fn reload(&mut self) -> bool {
        self.hosts.reload().await
    }

    /// Replace the peer aliases under the host map with `base`. The hosts
    /// file as last read stays merged over them, and the display names given
    /// stay as they are.
    pub(in crate::node) fn rebase(&mut self, base: HostMap) {
        self.hosts.set_base(base);
    }

    /// The npub the host map resolves `name` to.
    #[cfg(test)]
    pub(in crate::node) fn npub(&self, name: &str) -> Option<String> {
        self.hosts.load().lookup_npub(name).map(String::from)
    }
}

#[cfg(test)]
#[path = "tests/names.rs"]
mod tests;
