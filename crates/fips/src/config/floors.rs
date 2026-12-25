//! Bounds applied to configured values before a node runs with them.
//!
//! A value outside its bound is not refused: the node runs at the bound and
//! logs one warning naming the key, the configured value and the value used,
//! so a deployed config that sets it keeps starting.

use super::{Config, LookupConfig};
use crate::node::REKEY_HANDSHAKE;
use crate::peer::handshake::DISCOVERY_RESENDS;
use crate::proto::bloom::ACCEPT_FPR_CAP;
use crate::proto::mmp::{MAX_OWD_WINDOW_SIZE, MIN_OWD_WINDOW_SIZE};
use crate::transport::MTU_FLOOR;
use std::cmp::Ordering;
use std::fmt::Display;

/// Least time in seconds a link must stay silent before it is declared dead
/// (FRC-1201 Section 6.4).
const DEAD_FLOOR: u64 = 30;

/// Least lifetime in seconds of a coordinate cache entry since it was last
/// written or read (FRC-1404 Section 4.5.1).
const COORD_FLOOR: u64 = 300;

/// Least time in seconds a lookup request is remembered, so its answer can be
/// relayed (FRC-1403 Section 4.1).
const RECENT_FLOOR: u64 = 10;

/// Interval in seconds within which a transit node refuses a repeated lookup
/// for one target from one link peer (FRC-1403 Section 4.9).
const FORWARD_INTERVAL: u64 = 2;

/// Least time in seconds a session is held after its last application data
/// (FRC-1501 Section 4.4).
const IDLE_FLOOR: u64 = 90;

/// Least interval in ms between two filter announcements to one peer
/// (FRC-1402 Section 4.5.2).
const DEBOUNCE_FLOOR: u64 = 500;

/// Least `node.bloom.child_echo_threshold`, also its default. Lower, an
/// honest child's filter can cross the guard's bound by chance, which the
/// guard must not let happen (FRC-1402 Section 4.7.2).
const ECHO_FLOOR: f64 = 0.8;

/// Least lifetime in seconds of a Nostr traversal signal (FRC-1601 Section
/// 3.4, as are the three below).
const SIGNAL_FLOOR: u64 = 120;

/// Least time in seconds a punch attempt runs before it is given up.
const ATTEMPT_FLOOR: u64 = 10;

/// Least number of traversal offers a node handles at once.
const OFFERS_FLOOR: usize = 16;

/// Least number of traversal offers a node handles at once from one sender.
const SENDER_FLOOR: usize = 4;

/// Most entries of the lookup retry ladder that are run. A lookup counts its
/// attempts in a `u8`.
const LADDER_CAP: usize = u8::MAX as usize;

impl Config {
    /// Bring every value a protocol bound covers inside its bound, warning
    /// once for each one changed. A value bounded only for some uses is
    /// kept, and capped where it is used; a warning says so. Also warns
    /// when the lookup forward interval is below its usual value, which is
    /// kept, and when a test-only key is set.
    ///
    /// A second call changes nothing.
    pub(crate) fn apply_floors(&mut self) {
        self.floor_linkdead();
        self.warn_resends();
        self.warn_rekey();
        self.floor_coord();
        self.warn_testttl();
        self.floor_debounce();
        self.floor_fpr();
        self.floor_echo();
        self.floor_signal();
        self.floor_attempt();
        self.floor_offers();
        self.floor_ladder();
        self.floor_recent();
        self.bound_forward();
        self.floor_idle();
        self.floor_owd();
        self.floor_mtus();
    }

    /// Raise `node.link_dead_timeout_secs` to 30 s.
    fn floor_linkdead(&mut self) {
        raise(
            "node.link_dead_timeout_secs",
            &mut self.node.link_dead_timeout_secs,
            DEAD_FLOOR,
            "configured value is below the 30 s a link must stay silent before it is declared dead; running at 30 s",
        );
    }

    /// Warn when `node.rate_limit.handshake_max_resends` is above the cap on
    /// a handshake an mDNS advert directs at an unconfigured node.
    ///
    /// The value is kept: dials to configured peers use it as given, and
    /// the retransmit driver caps only those handshakes.
    fn warn_resends(&self) {
        let configured = self.node.rate_limit.handshake_max_resends;
        if configured > DISCOVERY_RESENDS {
            clamped(
                "node.rate_limit.handshake_max_resends",
                configured,
                DISCOVERY_RESENDS,
                "configured value is above the 5 msg1 resends allowed to a handshake an mDNS advert directs at a node not configured to dial; those handshakes resend at most 5 times",
            );
        }
    }

    /// Warn when `node.rate_limit.handshake_timeout_secs` is above the 30 s
    /// term of a link rekey attempt.
    ///
    /// The value is kept: initial link handshakes and session handshakes
    /// use it as given, and the link rekey parameters cap it.
    fn warn_rekey(&self) {
        let configured = self.node.rate_limit.handshake_timeout_secs;
        if configured > REKEY_HANDSHAKE {
            clamped(
                "node.rate_limit.handshake_timeout_secs",
                configured,
                REKEY_HANDSHAKE,
                "configured value is above the 30 s a link rekey attempt may run; link rekey attempts end within 30 s",
            );
        }
    }

    /// Raise `node.cache.coord_ttl_secs` to 300 s.
    fn floor_coord(&mut self) {
        raise(
            "node.cache.coord_ttl_secs",
            &mut self.node.cache.coord_ttl_secs,
            COORD_FLOOR,
            "configured value is below the 300 s least lifetime of a coordinate cache entry; running at 300 s",
        );
    }

    /// Warn when the test-only `node.cache.test_coord_ttl_secs` is set: a
    /// build with the `test-overrides` feature runs the coordinate cache at
    /// it, and any other build ignores it.
    ///
    /// Runs after `floor_coord`, so the value reported as used by a build
    /// without the feature is the floored one.
    fn warn_testttl(&self) {
        let Some(configured) = self.node.cache.test_ttl else {
            return;
        };
        let why = if cfg!(feature = "test-overrides") {
            "test-only key honoured by this test-overrides build; coordinate cache entries expire at this lifetime, whatever the 300 s floor"
        } else {
            "test-only key, honoured only by a build with the test-overrides feature; ignored"
        };
        clamped(
            "node.cache.test_coord_ttl_secs",
            configured,
            self.node.cache.coord_ttl(),
            why,
        );
    }

    /// Raise `node.bloom.update_debounce_ms` to the 500 ms send interval.
    fn floor_debounce(&mut self) {
        raise(
            "node.bloom.update_debounce_ms",
            &mut self.node.bloom.update_debounce_ms,
            DEBOUNCE_FLOOR,
            "configured value is below the 500 ms send interval; running at 500 ms",
        );
    }

    /// Bring `node.bloom.max_inbound_fpr` into `[0.20, 1.0)`.
    ///
    /// Below 0.20 the cap discards conformant peers' filters (FRC-1402
    /// Section 4.7.1); at 1.0 and above, or NaN, it never fires and the
    /// poisoning check is off. Both run as 0.20, which is the floor and also
    /// the default, so one branch serves both.
    fn floor_fpr(&mut self) {
        let configured = self.node.bloom.max_inbound_fpr;
        if !(ACCEPT_FPR_CAP..1.0).contains(&configured) {
            clamped(
                "node.bloom.max_inbound_fpr",
                configured,
                ACCEPT_FPR_CAP,
                "configured value is outside the [0.20, 1.0) range of an inbound filter cap; running at 0.20",
            );
            self.node.bloom.max_inbound_fpr = ACCEPT_FPR_CAP;
        }
    }

    /// Raise `node.bloom.child_echo_threshold` to 0.8. 1.0 and above, and
    /// NaN, turn the guard off and are kept.
    fn floor_echo(&mut self) {
        raise(
            "node.bloom.child_echo_threshold",
            &mut self.node.bloom.child_echo_threshold,
            ECHO_FLOOR,
            "configured value is below the 0.8 at which the child echo guard refuses no honest child's filter; running at 0.8",
        );
    }

    /// Raise `node.rendezvous.nostr.signal_ttl_secs` to 120 s.
    ///
    /// Applied before validation, so the replay-window check sees the
    /// lifetime the node runs with.
    fn floor_signal(&mut self) {
        raise(
            "node.rendezvous.nostr.signal_ttl_secs",
            &mut self.node.rendezvous.nostr.signal_ttl_secs,
            SIGNAL_FLOOR,
            "configured value is below the 120 s least lifetime of a traversal signal; running at 120 s",
        );
    }

    /// Raise `node.rendezvous.nostr.attempt_timeout_secs` to 10 s.
    fn floor_attempt(&mut self) {
        raise(
            "node.rendezvous.nostr.attempt_timeout_secs",
            &mut self.node.rendezvous.nostr.attempt_timeout_secs,
            ATTEMPT_FLOOR,
            "configured value is below the 10 s least punch attempt timeout; running at 10 s",
        );
    }

    /// Raise the two inbound traversal offer limits to 16 at once and 4 from
    /// one sender, 0 included.
    fn floor_offers(&mut self) {
        let nostr = &mut self.node.rendezvous.nostr;
        raise(
            "node.rendezvous.nostr.max_concurrent_incoming_offers",
            &mut nostr.max_concurrent_incoming_offers,
            OFFERS_FLOOR,
            "configured value is below the 16 traversal offers a node must handle at once; running at 16",
        );
        raise(
            "node.rendezvous.nostr.max_concurrent_offers_per_npub",
            &mut nostr.max_concurrent_offers_per_npub,
            SENDER_FLOOR,
            "configured value is below the 4 traversal offers a node must handle at once from one sender; running at 4",
        );
    }

    /// Bound `node.lookup.attempt_timeouts_secs` to between one and 255
    /// entries.
    ///
    /// An empty ladder would fail nearly every lookup at the next tick, so it
    /// runs as the default ladder. A lookup counts its attempts in a `u8`, so
    /// a ladder over 255 entries runs its first 255. Every reader of the
    /// ladder (the lookup retries, the hold time for queued packets and the
    /// probe's discovery budget) sees the bounded value. Entry sizes are not
    /// bounded here; those readers saturate.
    fn floor_ladder(&mut self) {
        let ladder = &mut self.node.lookup.attempt_timeouts_secs;
        if ladder.is_empty() {
            *ladder = LookupConfig::default().attempt_timeouts_secs;
            clamped(
                "node.lookup.attempt_timeouts_secs",
                "[]",
                format!("{ladder:?}"),
                "configured lookup ladder is empty; running the default ladder",
            );
        } else if ladder.len() > LADDER_CAP {
            clamped(
                "node.lookup.attempt_timeouts_secs",
                ladder.len(),
                LADDER_CAP,
                "configured lookup ladder has more than 255 entries (configured and used are lengths); running its first 255",
            );
            ladder.truncate(LADDER_CAP);
        }
    }

    /// Raise `node.lookup.recent_expiry_secs` to 10 s.
    fn floor_recent(&mut self) {
        raise(
            "node.lookup.recent_expiry_secs",
            &mut self.node.lookup.recent_expiry_secs,
            RECENT_FLOOR,
            "configured value is below the 10 s a lookup request must be remembered for; running at 10 s",
        );
    }

    /// Lower `node.lookup.forward_min_interval_secs` to 2 s.
    ///
    /// Above it this node would refuse other nodes' retries, which they
    /// cannot see. Below it only more repeats are sent on, so the value is
    /// kept, with a warning.
    fn bound_forward(&mut self) {
        let interval = &mut self.node.lookup.forward_min_interval_secs;
        let configured = *interval;
        let why = match configured.cmp(&FORWARD_INTERVAL) {
            Ordering::Equal => return,
            Ordering::Greater => {
                "configured value is above the 2 s within which a repeated lookup may be refused; running at 2 s"
            }
            Ordering::Less => {
                "configured value is below the 2 s within which a repeated lookup should be refused; kept, so repeats are sent on sooner"
            }
        };
        *interval = configured.min(FORWARD_INTERVAL);
        clamped(
            "node.lookup.forward_min_interval_secs",
            configured,
            *interval,
            why,
        );
    }

    /// Raise `node.session.idle_timeout_secs` to 90 s. 0 turns the idle
    /// discard off and is kept.
    fn floor_idle(&mut self) {
        let timeout = &mut self.node.session.idle_timeout_secs;
        if *timeout != 0 {
            raise(
                "node.session.idle_timeout_secs",
                timeout,
                IDLE_FLOOR,
                "configured value is below the 90 s an idle session must be held; running at 90 s",
            );
        }
    }

    /// Bring both MMP one-way delay windows into 2 to 4096 samples.
    ///
    /// Below 2 no slope forms, and 0 turns off the ring's eviction so it grows
    /// with every frame. The ring is allocated up front per peer and per
    /// session, so above 4096 only the memory grows; nothing reads the trend
    /// beyond display (FRC-1202 Section 4.3.6).
    fn floor_owd(&mut self) {
        let keys = [
            (
                "node.mmp.owd_window_size",
                &mut self.node.mmp.owd_window_size,
            ),
            (
                "node.session_mmp.owd_window_size",
                &mut self.node.session_mmp.owd_window_size,
            ),
        ];
        for (key, size) in keys {
            raise(
                key,
                size,
                MIN_OWD_WINDOW_SIZE,
                "configured value is below the 2 samples a slope needs; running at 2",
            );
            if *size > MAX_OWD_WINDOW_SIZE {
                clamped(
                    key,
                    *size,
                    MAX_OWD_WINDOW_SIZE,
                    "configured value is above the 4096-sample cap; running at 4096",
                );
                *size = MAX_OWD_WINDOW_SIZE;
            }
        }
    }

    /// Raise the `mtu` of every configured transport instance to 256 bytes.
    fn floor_mtus(&mut self) {
        let transports = &mut self.transports;
        floor_mtu("udp", transports.udp.iter_mut(), |c| &mut c.mtu);
        floor_mtu("ethernet", transports.ethernet.iter_mut(), |c| &mut c.mtu);
        floor_mtu("tcp", transports.tcp.iter_mut(), |c| &mut c.mtu);
        floor_mtu("tor", transports.tor.iter_mut(), |c| &mut c.mtu);
        floor_mtu("nym", transports.nym.iter_mut(), |c| &mut c.mtu);
        floor_mtu("ble", transports.ble.iter_mut(), |c| &mut c.mtu);
    }
}

/// Raise the `mtu` of each instance of the transport type `kind` to 256
/// bytes.
fn floor_mtu<'a, T: 'a>(
    kind: &str,
    instances: impl Iterator<Item = (Option<&'a str>, &'a mut T)>,
    mtu: fn(&mut T) -> &mut Option<u16>,
) {
    for (name, config) in instances {
        let key = match name {
            Some(name) => format!("transports.{kind}.{name}.mtu"),
            None => format!("transports.{kind}.mtu"),
        };
        raise_mtu(&key, mtu(config));
    }
}

/// Raise a configured transport `mtu`, named `key` in the warning, to the
/// least link MTU. One left unset keeps its transport's default.
pub(crate) fn raise_mtu(key: &str, mtu: &mut Option<u16>) {
    if let Some(mtu) = mtu {
        raise(
            key,
            mtu,
            MTU_FLOOR,
            "configured value is below the 256-byte least MTU of a link; running at 256",
        );
    }
}

/// Raise `value`, configured as `key`, to `floor` when it is below it,
/// logging `why` with the key, the configured value and the value used.
fn raise<T: Copy + PartialOrd + Display>(key: &str, value: &mut T, floor: T, why: &str) {
    if *value < floor {
        clamped(key, *value, floor, why);
        *value = floor;
    }
}

/// Log that `key` was configured as `configured` and is used as `used`, for
/// the reason `why`.
fn clamped(key: &str, configured: impl Display, used: impl Display, why: &str) {
    tracing::warn!(
        target: "fips::config",
        key,
        configured = %configured,
        used = %used,
        "{why}"
    );
}

#[cfg(test)]
#[path = "tests/floors.rs"]
mod tests;
