//! Host-to-npub static mapping.
//!
//! Provides a `HostMap` that resolves human-readable hostnames to Nostr
//! public keys (npubs). Populated from two sources:
//!
//! 1. Peer `alias` fields in the YAML configuration
//! 2. An operator-maintained hosts file (`/etc/fips/hosts`)
//!
//! The DNS resolver checks the host map before falling back to direct
//! npub resolution, enabling `gateway.fips` instead of `npub1...xyz.fips`.

use crate::config::PeerConfig;
use fips_core::identity::{NodeAddr, PeerIdentity};
use std::collections::HashMap;
use std::path::Path;
use std::time::SystemTime;
use tracing::{debug, info, warn};

/// Default path for the FIPS hosts file.
///
/// On macOS (`packaging/macos/`) and FreeBSD (`packaging/freebsd/`) the
/// install layout ships config under `/usr/local/etc/fips/`, not
/// `/etc/fips/`; the default follows the platform's packaging so aliases
/// edited by the operator are actually loaded. Linux and other Unix keep
/// the historic `/etc/fips/` location; Windows uses `%ProgramData%`.
#[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
pub const DEFAULT_HOSTS_PATH: &str = "/etc/fips/hosts";
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub const DEFAULT_HOSTS_PATH: &str = "/usr/local/etc/fips/hosts";
#[cfg(windows)]
pub const DEFAULT_HOSTS_PATH: &str = r"C:\ProgramData\fips\hosts";

/// Bidirectional hostname ↔ npub mapping table.
#[derive(Debug, Clone, Default)]
pub struct HostMap {
    /// hostname (lowercase) → npub string
    by_name: HashMap<String, String>,
    /// NodeAddr → hostname (for reverse display lookups)
    by_addr: HashMap<NodeAddr, String>,
}

/// Errors from host map operations.
#[derive(Debug, thiserror::Error)]
pub enum HostMapError {
    #[error("invalid hostname '{hostname}': {reason}")]
    InvalidHostname { hostname: String, reason: String },

    #[error("invalid npub '{npub}': {source}")]
    InvalidNpub {
        npub: String,
        source: fips_core::identity::IdentityError,
    },

    #[error("I/O error reading {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },

    #[error("{path}:{line}: {reason}")]
    Parse {
        path: String,
        line: usize,
        reason: String,
    },
}

impl HostMap {
    /// Create an empty host map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a hostname → npub mapping.
    ///
    /// Validates the hostname and npub before inserting. The hostname is
    /// stored in lowercase for case-insensitive matching.
    pub fn insert(&mut self, hostname: &str, npub: &str) -> Result<(), HostMapError> {
        validate_hostname(hostname)?;

        let peer = PeerIdentity::from_npub(npub).map_err(|e| HostMapError::InvalidNpub {
            npub: npub.to_string(),
            source: e,
        })?;

        let key = hostname.to_ascii_lowercase();
        self.by_name.insert(key.clone(), npub.to_string());
        self.by_addr.insert(*peer.node_addr(), key);
        Ok(())
    }

    /// Look up the npub for a hostname (case-insensitive).
    pub fn lookup_npub(&self, hostname: &str) -> Option<&str> {
        self.by_name
            .get(&hostname.to_ascii_lowercase())
            .map(|s| s.as_str())
    }

    /// Look up the hostname for a NodeAddr (reverse lookup for display).
    pub fn lookup_hostname(&self, node_addr: &NodeAddr) -> Option<&str> {
        self.by_addr.get(node_addr).map(|s| s.as_str())
    }

    /// Number of entries in the map.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Whether the map is empty.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Build a host map from configured peer aliases.
    ///
    /// Peers with a valid `alias` field are inserted. Invalid hostnames
    /// or npubs are logged as warnings and skipped.
    pub fn from_peer_configs(peers: &[PeerConfig]) -> Self {
        Self::from_aliases(
            peers
                .iter()
                .filter_map(|peer| Some((peer.alias.as_deref()?, peer.npub.as_str()))),
        )
    }

    /// Build a host map from `(alias, npub)` pairs, in order, skipping and
    /// warning about each invalid one.
    pub(crate) fn from_aliases<'a>(aliases: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut map = Self::new();
        for (alias, npub) in aliases {
            if let Err(e) = map.insert(alias, npub) {
                warn!(
                    alias = %alias,
                    npub = %npub,
                    error = %e,
                    "Skipping invalid peer alias for host map"
                );
            }
        }
        if !map.is_empty() {
            debug!(count = map.len(), "Host map entries from peer config");
        }
        map
    }

    /// Load a host map from a hosts file.
    ///
    /// If the file does not exist, returns an empty map (not an error).
    /// Parse errors on individual lines are logged as warnings and skipped.
    /// A read failure is logged and also yields an empty map; a caller that
    /// must not mistake an unreadable file for an empty one uses
    /// [`Self::try_load_hosts_file`] instead.
    pub fn load_hosts_file(path: &Path) -> Self {
        match Self::try_load_hosts_file(path) {
            Ok(map) => map,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "Failed to read hosts file");
                Self::new()
            }
        }
    }

    /// Load a host map from a hosts file, reporting read failures.
    ///
    /// An absent file is a policy, not a fault: it resolves to an empty map
    /// and `Ok`. Anything else — no read permission, an I/O error, non-UTF-8
    /// content, or a `NotFound` that contradicts a successful stat and so
    /// means the file is being rewritten under us — is returned as an error
    /// so the caller can keep whatever it loaded last.
    pub fn try_load_hosts_file(path: &Path) -> Result<Self, std::io::Error> {
        let contents = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && file_mtime(path).is_none() => {
                debug!(path = %path.display(), "No hosts file found, skipping");
                return Ok(Self::new());
            }
            Err(e) => return Err(e),
        };

        let mut map = Self::new();
        for (line_num, line) in contents.lines().enumerate() {
            let trimmed = line.trim();

            // Skip empty lines and comments
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let fields: Vec<&str> = trimmed.split_whitespace().collect();
            if fields.len() != 2 {
                warn!(
                    path = %path.display(),
                    line = line_num + 1,
                    content = %trimmed,
                    "Expected 'hostname npub', skipping"
                );
                continue;
            }

            let hostname = fields[0];
            let npub = fields[1];

            if let Err(e) = map.insert(hostname, npub) {
                warn!(
                    path = %path.display(),
                    line = line_num + 1,
                    error = %e,
                    "Skipping invalid hosts file entry"
                );
            }
        }

        if !map.is_empty() {
            info!(path = %path.display(), count = map.len(), "Loaded hosts file");
        }
        Ok(map)
    }

    /// Merge another host map into this one. The other map wins on conflicts.
    pub fn merge(&mut self, other: HostMap) {
        for (name, npub) in other.by_name {
            self.by_name.insert(name, npub);
        }
        for (addr, name) in other.by_addr {
            self.by_addr.insert(addr, name);
        }
    }
}

/// Return the modification time of a file, or `None` if it doesn't exist or
/// the metadata can't be read.
pub fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

/// Tracks a hosts file and reloads it when the modification time changes.
///
/// Holds the base host map (from peer config aliases), the hosts file as last
/// read, and the current effective map (base + hosts file). On each
/// `check_reload()`, stats the hosts file and rebuilds the effective map if
/// the mtime has changed and the file reads; a file that does not read leaves
/// the last map in place and is read again on the next check. The base is
/// replaced when the node's peer list is replaced at runtime.
pub struct HostMapReloader {
    /// Base map from peer config aliases, replaced by `set_base`.
    base: HostMap,
    /// The hosts file as last applied, kept so a new base can be merged under
    /// it without reading the file again.
    file: HostMap,
    /// Current effective map (base merged with hosts file).
    effective: HostMap,
    /// Path to the hosts file.
    path: std::path::PathBuf,
    /// Last observed modification time (None if file didn't exist).
    last_mtime: Option<SystemTime>,
    /// Whether the last read failed, so `check_reload` warns once per run of
    /// failed reads rather than on every check.
    failing: bool,
}

impl HostMapReloader {
    /// Create a new reloader.
    ///
    /// Performs the initial load of the hosts file and merges with the base map.
    pub fn new(base: HostMap, path: std::path::PathBuf) -> Self {
        // A failed initial read records no mtime, so the next check sees a
        // change and retries rather than treating the unread file as empty
        // for the lifetime of the process.
        let (last_mtime, hosts_file, failing) = match HostMap::try_load_hosts_file(&path) {
            Ok(map) => (file_mtime(&path), map, false),
            Err(e) => {
                warn!(path = %path.display(), error = %e, "Failed to read hosts file");
                (None, HostMap::new(), true)
            }
        };
        let mut effective = base.clone();
        effective.merge(hosts_file.clone());

        Self {
            base,
            file: hosts_file,
            effective,
            path,
            last_mtime,
            failing,
        }
    }

    /// Get a reference to the current effective host map.
    pub fn hosts(&self) -> &HostMap {
        &self.effective
    }

    /// Path of the hosts file this reloader tracks.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check if the hosts file has been modified and reload if so.
    ///
    /// A read that fails keeps the map last read and records no mtime, as
    /// [`Self::try_check_reload`] does, so the next call reads the file again:
    /// a permission fix, which leaves the mtime alone, is picked up. The first
    /// failure of a run is logged at warn and the rest at debug; the read that
    /// ends the run is logged at info. Only a read ends a run: an unchanged
    /// modification time reads nothing. An absent file is not a failure: it
    /// leaves only the base. Returns `true` if the map was reloaded.
    pub fn check_reload(&mut self) -> bool {
        match self.try_check_reload() {
            Ok(changed) => {
                if changed && std::mem::take(&mut self.failing) {
                    info!(
                        path = %self.path.display(),
                        "Hosts file read again after a failed read"
                    );
                }
                changed
            }
            Err(e) => {
                if self.failing {
                    debug!(path = %self.path.display(), error = %e, "Hosts file still unreadable");
                } else {
                    warn!(
                        path = %self.path.display(),
                        error = %e,
                        "Failed to read hosts file; keeping the names last read"
                    );
                }
                self.failing = true;
                false
            }
        }
    }

    /// Check if the hosts file has been modified and reload if so, reporting
    /// read failures.
    ///
    /// On failure neither the recorded mtime nor the effective map is
    /// touched, so the caller keeps its last-good state and the next call
    /// retries. Returns `true` if the map was reloaded.
    pub fn try_check_reload(&mut self) -> Result<bool, std::io::Error> {
        let current_mtime = file_mtime(&self.path);

        if current_mtime == self.last_mtime {
            return Ok(false);
        }

        let hosts_file = HostMap::try_load_hosts_file(&self.path)?;
        self.last_mtime = current_mtime;
        self.apply(hosts_file);
        Ok(true)
    }

    /// Replace the peer-alias base and rebuild the effective map over the
    /// hosts file as last read, which still wins on conflicts.
    ///
    /// Reads no file and leaves the recorded mtime alone, so a hosts-file
    /// change is still picked up by the next reload check.
    pub(crate) fn set_base(&mut self, base: HostMap) {
        let mut effective = base.clone();
        effective.merge(self.file.clone());
        self.base = base;
        self.effective = effective;
    }

    /// Replace the effective map with the base merged with a freshly read
    /// hosts file, and keep that file as the one last applied.
    fn apply(&mut self, hosts_file: HostMap) {
        let mut new_effective = self.base.clone();
        new_effective.merge(hosts_file.clone());
        self.file = hosts_file;

        let count = new_effective.len();
        self.effective = new_effective;

        info!(
            path = %self.path.display(),
            entries = count,
            "Reloaded hosts file"
        );
    }
}

/// Validate a hostname for use as a FIPS DNS alias.
///
/// Rules:
/// - ASCII alphanumeric and hyphens only `[a-zA-Z0-9-]`
/// - Must not start or end with a hyphen
/// - 1–63 characters
/// - Must not start with `npub1` (prevents ambiguity with npub resolution)
pub fn validate_hostname(hostname: &str) -> Result<(), HostMapError> {
    let err = |reason: &str| HostMapError::InvalidHostname {
        hostname: hostname.to_string(),
        reason: reason.to_string(),
    };

    if hostname.is_empty() {
        return Err(err("empty hostname"));
    }

    if hostname.len() > 63 {
        return Err(err("exceeds 63 characters"));
    }

    if hostname.to_ascii_lowercase().starts_with("npub1") {
        return Err(err(
            "must not start with 'npub1' (ambiguous with npub resolution)",
        ));
    }

    if hostname.starts_with('-') {
        return Err(err("must not start with a hyphen"));
    }

    if hostname.ends_with('-') {
        return Err(err("must not end with a hyphen"));
    }

    for ch in hostname.chars() {
        if !ch.is_ascii_alphanumeric() && ch != '-' {
            return Err(err(&format!("invalid character '{ch}'")));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    // --- default path tests ---

    // Guard against the path regression: the macOS and FreeBSD install
    // layouts ship config under `/usr/local/etc/fips/`, so the default hosts
    // path must follow it, or host-file aliases are silently unloaded there
    // (see the `NotFound` no-op in `load_hosts_file`).
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn test_default_hosts_path_follows_packaging_layout() {
        assert_eq!(DEFAULT_HOSTS_PATH, "/usr/local/etc/fips/hosts");
    }

    // Other Unix/Linux keeps the historic `/etc/fips/` location.
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "freebsd"))))]
    #[test]
    fn test_default_hosts_path_keeps_etc_fips_layout() {
        assert_eq!(DEFAULT_HOSTS_PATH, "/etc/fips/hosts");
    }

    // --- validate_hostname tests ---

    #[test]
    fn test_valid_hostnames() {
        let valid = [
            "gateway",
            "peer-host",
            "a",
            "node1",
            "my-peer-2",
            "A",
            "GATEWAY",
            "a1b2c3",
            &"x".repeat(63),
        ];
        for h in valid {
            assert!(validate_hostname(h).is_ok(), "should be valid: {h}");
        }
    }

    #[test]
    fn test_invalid_hostnames() {
        let cases = [
            ("", "empty"),
            ("-starts", "starts with hyphen"),
            ("ends-", "ends with hyphen"),
            ("has space", "space"),
            ("has.dot", "dot"),
            ("has_underscore", "underscore"),
            (&"x".repeat(64), "too long"),
            ("npub1foo", "npub1 prefix"),
            ("NPUB1bar", "npub1 prefix case"),
        ];
        for (h, desc) in cases {
            assert!(
                validate_hostname(h).is_err(),
                "should be invalid ({desc}): {h}"
            );
        }
    }

    // --- HostMap insert / lookup tests ---

    #[test]
    fn test_insert_and_lookup() {
        let id = Identity::generate();
        let npub = id.npub();

        let mut map = HostMap::new();
        map.insert("gateway", &npub).unwrap();

        assert_eq!(map.lookup_npub("gateway"), Some(npub.as_str()));
        assert_eq!(map.lookup_npub("GATEWAY"), Some(npub.as_str()));
        assert_eq!(map.lookup_npub("Gateway"), Some(npub.as_str()));
        assert_eq!(map.lookup_hostname(id.node_addr()), Some("gateway"));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn test_insert_invalid_hostname() {
        let id = Identity::generate();
        let mut map = HostMap::new();
        assert!(map.insert("", &id.npub()).is_err());
        assert!(map.is_empty());
    }

    #[test]
    fn test_insert_invalid_npub() {
        let mut map = HostMap::new();
        assert!(map.insert("gateway", "not-an-npub").is_err());
        assert!(map.is_empty());
    }

    #[test]
    fn test_insert_duplicate_overwrites() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();

        let mut map = HostMap::new();
        map.insert("gateway", &id1.npub()).unwrap();
        map.insert("gateway", &id2.npub()).unwrap();

        assert_eq!(map.lookup_npub("gateway"), Some(id2.npub().as_str()));
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn test_lookup_missing() {
        let map = HostMap::new();
        assert!(map.lookup_npub("nonexistent").is_none());
    }

    // --- from_peer_configs tests ---

    #[test]
    fn test_from_peer_configs_with_alias() {
        let id = Identity::generate();
        let peers = vec![PeerConfig {
            npub: id.npub(),
            alias: Some("core".to_string()),
            ..Default::default()
        }];

        let map = HostMap::from_peer_configs(&peers);
        assert_eq!(map.lookup_npub("core"), Some(id.npub().as_str()));
    }

    #[test]
    fn test_from_peer_configs_without_alias() {
        let id = Identity::generate();
        let peers = vec![PeerConfig {
            npub: id.npub(),
            alias: None,
            ..Default::default()
        }];

        let map = HostMap::from_peer_configs(&peers);
        assert!(map.is_empty());
    }

    #[test]
    fn test_from_peer_configs_invalid_alias_skipped() {
        let id = Identity::generate();
        let peers = vec![PeerConfig {
            npub: id.npub(),
            alias: Some("has space".to_string()),
            ..Default::default()
        }];

        let map = HostMap::from_peer_configs(&peers);
        assert!(map.is_empty());
    }

    // --- load_hosts_file tests ---

    #[test]
    fn test_load_hosts_file_not_found() {
        let map = HostMap::load_hosts_file(Path::new("/nonexistent/path/hosts"));
        assert!(map.is_empty());
    }

    #[test]
    fn test_load_hosts_file_valid() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();
        let content = format!(
            "# A comment\n\
             gateway   {}\n\
             \n\
             # Another comment\n\
             peer-host {}\n",
            id1.npub(),
            id2.npub()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, content).unwrap();

        let map = HostMap::load_hosts_file(&path);
        assert_eq!(map.len(), 2);
        assert_eq!(map.lookup_npub("gateway"), Some(id1.npub().as_str()));
        assert_eq!(map.lookup_npub("peer-host"), Some(id2.npub().as_str()));
    }

    #[test]
    fn test_load_hosts_file_skips_bad_lines() {
        let id = Identity::generate();
        let content = format!(
            "gateway   {}\n\
             bad_host   {}\n\
             too many fields here\n\
             good-host   {}\n",
            id.npub(),
            id.npub(),
            id.npub()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, content).unwrap();

        let map = HostMap::load_hosts_file(&path);
        // "gateway" is valid, "bad_host" has underscore, middle line has 3 fields
        // "good-host" is valid
        assert_eq!(map.len(), 2);
        assert!(map.lookup_npub("gateway").is_some());
        assert!(map.lookup_npub("good-host").is_some());
    }

    #[test]
    fn test_load_hosts_file_whitespace_handling() {
        let id = Identity::generate();
        let content = format!(
            "  # indented comment  \n\
             \t gateway \t {} \t \n\
             \n\
             \t  \n",
            id.npub()
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, content).unwrap();

        let map = HostMap::load_hosts_file(&path);
        assert_eq!(map.len(), 1);
        assert!(map.lookup_npub("gateway").is_some());
    }

    // --- merge tests ---

    #[test]
    fn test_merge_non_overlapping() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();

        let mut map1 = HostMap::new();
        map1.insert("alpha", &id1.npub()).unwrap();

        let mut map2 = HostMap::new();
        map2.insert("beta", &id2.npub()).unwrap();

        map1.merge(map2);
        assert_eq!(map1.len(), 2);
        assert!(map1.lookup_npub("alpha").is_some());
        assert!(map1.lookup_npub("beta").is_some());
    }

    #[test]
    fn test_merge_overlapping_other_wins() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();

        let mut map1 = HostMap::new();
        map1.insert("gateway", &id1.npub()).unwrap();

        let mut map2 = HostMap::new();
        map2.insert("gateway", &id2.npub()).unwrap();

        map1.merge(map2);
        assert_eq!(map1.len(), 1);
        assert_eq!(map1.lookup_npub("gateway"), Some(id2.npub().as_str()));
    }

    // --- HostMapReloader tests ---

    #[test]
    fn test_reloader_initial_load() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();

        // Base map from peer config
        let mut base = HostMap::new();
        base.insert("core", &id1.npub()).unwrap();

        // Hosts file with another entry
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, format!("gateway   {}\n", id2.npub())).unwrap();

        let reloader = HostMapReloader::new(base, path);
        assert_eq!(reloader.hosts().len(), 2);
        assert!(reloader.hosts().lookup_npub("core").is_some());
        assert!(reloader.hosts().lookup_npub("gateway").is_some());
    }

    #[test]
    fn test_reloader_no_hosts_file() {
        let id = Identity::generate();
        let mut base = HostMap::new();
        base.insert("core", &id.npub()).unwrap();

        let reloader = HostMapReloader::new(base, std::path::PathBuf::from("/nonexistent/hosts"));
        // Only base entries present
        assert_eq!(reloader.hosts().len(), 1);
        assert!(reloader.hosts().lookup_npub("core").is_some());
    }

    #[test]
    fn test_reloader_detects_file_change() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, format!("gateway   {}\n", id1.npub())).unwrap();

        let mut reloader = HostMapReloader::new(HostMap::new(), path.clone());
        assert_eq!(reloader.hosts().len(), 1);
        assert_eq!(
            reloader.hosts().lookup_npub("gateway"),
            Some(id1.npub().as_str())
        );

        // No change yet
        assert!(!reloader.check_reload());

        // Modify the file — bump mtime by writing new content
        // Sleep briefly to ensure mtime changes (filesystem granularity)
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(
            &path,
            format!("gateway   {}\nnew-host   {}\n", id1.npub(), id2.npub()),
        )
        .unwrap();

        assert!(reloader.check_reload());
        assert_eq!(reloader.hosts().len(), 2);
        assert!(reloader.hosts().lookup_npub("new-host").is_some());
    }

    #[test]
    fn test_reloader_detects_file_deletion() {
        let id = Identity::generate();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, format!("gateway   {}\n", id.npub())).unwrap();

        let mut reloader = HostMapReloader::new(HostMap::new(), path.clone());
        assert_eq!(reloader.hosts().len(), 1);

        // Delete the file
        std::fs::remove_file(&path).unwrap();

        assert!(reloader.check_reload());
        assert!(reloader.hosts().is_empty());
    }

    #[test]
    fn test_reloader_detects_file_creation() {
        let id = Identity::generate();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");

        // Start with no file
        let mut reloader = HostMapReloader::new(HostMap::new(), path.clone());
        assert!(reloader.hosts().is_empty());

        // Create the file
        std::fs::write(&path, format!("gateway   {}\n", id.npub())).unwrap();

        assert!(reloader.check_reload());
        assert_eq!(reloader.hosts().len(), 1);
        assert!(reloader.hosts().lookup_npub("gateway").is_some());
    }

    #[test]
    fn test_reloader_preserves_base_on_reload() {
        let id_base = Identity::generate();
        let id_file = Identity::generate();

        let mut base = HostMap::new();
        base.insert("core", &id_base.npub()).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, format!("gateway   {}\n", id_file.npub())).unwrap();

        let mut reloader = HostMapReloader::new(base, path.clone());
        assert_eq!(reloader.hosts().len(), 2);

        // Delete hosts file — base entries should remain
        std::fs::remove_file(&path).unwrap();
        assert!(reloader.check_reload());
        assert_eq!(reloader.hosts().len(), 1);
        assert!(reloader.hosts().lookup_npub("core").is_some());
        assert!(reloader.hosts().lookup_npub("gateway").is_none());
    }

    /// Build a one-entry host map.
    fn one_entry(name: &str, id: &Identity) -> HostMap {
        let mut map = HostMap::new();
        map.insert(name, &id.npub()).unwrap();
        map
    }

    /// Replacing the base swaps the peer aliases while the hosts file, as it
    /// was last re-read at runtime through either reload path, stays merged on
    /// top and still wins on conflicts.
    #[test]
    fn set_base_replaces_peer_aliases_and_keeps_the_last_reloaded_hosts_file_on_top() {
        let [x, y, z, v, w, u, t] = std::array::from_fn(|_| Identity::generate());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, format!("f {}\na {}\n", y.npub(), z.npub())).unwrap();

        let mut reloader = HostMapReloader::new(one_entry("a", &x), path.clone());
        let npub = |r: &HostMapReloader, name: &str| r.hosts().lookup_npub(name).map(String::from);
        assert_eq!(npub(&reloader, "f"), Some(y.npub()), "startup file entry");

        // Step 1: the file changes at runtime and is re-read by check_reload.
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(&path, format!("g {}\na {}\n", v.npub(), z.npub())).unwrap();
        assert!(reloader.check_reload(), "check_reload sees the rewrite");
        reloader.set_base(one_entry("b", &w));
        assert_eq!(npub(&reloader, "b"), Some(w.npub()), "new base alias");
        assert_eq!(
            npub(&reloader, "g"),
            Some(v.npub()),
            "file entry added at runtime survives set_base"
        );
        assert_eq!(npub(&reloader, "a"), Some(z.npub()), "file still wins");
        assert_eq!(
            npub(&reloader, "f"),
            None,
            "file entry removed at runtime stays removed"
        );
        let x_addr = *PeerIdentity::from_npub(&x.npub()).unwrap().node_addr();
        assert_eq!(
            reloader.hosts().lookup_hostname(&x_addr),
            None,
            "old base npub no longer reverse-resolves"
        );

        // Step 2: the file changes again and is re-read by try_check_reload.
        std::thread::sleep(std::time::Duration::from_millis(50));
        std::fs::write(&path, format!("h {}\na {}\n", u.npub(), z.npub())).unwrap();
        assert!(
            reloader.try_check_reload().unwrap(),
            "try_check_reload sees the rewrite"
        );
        reloader.set_base(one_entry("c", &t));
        assert_eq!(npub(&reloader, "c"), Some(t.npub()), "second base alias");
        assert_eq!(
            npub(&reloader, "h"),
            Some(u.npub()),
            "file entry re-read by try_check_reload survives set_base"
        );
        assert_eq!(npub(&reloader, "a"), Some(z.npub()), "file still wins");
        for gone in ["g", "f", "b"] {
            assert_eq!(npub(&reloader, gone), None, "{gone} no longer resolves");
        }
    }
}
