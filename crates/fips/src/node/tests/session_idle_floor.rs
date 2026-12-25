//! The least time an idle session is held against
//! `node.session.idle_timeout_secs`.
//!
//! A node must not discard a session as idle sooner than 90 s after its last
//! `Data` message (FRC-1501, Section 4.4), since the other end may send on it
//! until then. A node given a shorter timeout runs at 90 s; 0 turns the
//! discard off.

use super::session::make_noise_session;
use super::*;
use crate::node::session::SessionEntry;

/// Whether a node configured with an idle timeout of `timeout` still holds
/// an established session `secs` after its last activity.
fn held_after(timeout: u64, secs: u64) -> bool {
    let mut config = Config::new();
    config.node.session.idle_timeout_secs = timeout;
    let mut node = make_node_with(config);
    crate::time::freeze();
    let remote = Identity::generate();
    let addr = *remote.node_addr();
    let noise = make_noise_session(node.identity(), &remote);
    let entry = SessionEntry::keyed(addr, noise, Node::session_now(), true);
    node.sessions.insert(addr, entry);
    crate::time::advance(Duration::from_secs(secs));
    crate::time::step_wall(i64::try_from(secs * 1000).unwrap());
    node.purge_idle_sessions(Node::session_now());
    node.sessions.contains_key(&addr)
}

#[test]
fn a_session_quiet_for_89_s_is_held_whatever_shorter_idle_timeout_is_configured() {
    for timeout in [1, 45, 89] {
        for quiet in [46, 89] {
            assert!(
                held_after(timeout, quiet),
                "idle_timeout_secs = {timeout}: the session was discarded after {quiet} s, \
                 inside the 90 s it must be held"
            );
        }
    }
}

/// The purge runs in this setup, so the test above can fail; and an idle
/// timeout of 0 is still off.
#[test]
fn a_session_quiet_for_91_s_is_discarded_unless_the_idle_timeout_is_0() {
    assert!(!held_after(45, 91));
    assert!(!held_after(90, 91));
    assert!(held_after(0, 91));
    assert!(held_after(0, 3_600));
}
