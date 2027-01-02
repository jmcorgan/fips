//! What a transport bound to an interface decides about that interface.
//!
//! Such a transport is a long-lived object that is *sometimes bound*. The
//! interface it names may not exist when the daemon starts, may appear minutes
//! later, may vanish and return mid-operation, and may never appear at all.
//! [`machine`] decides when to look for it, when to bind and how long to wait
//! after a failure, when a binding is over and what the node is told of it.
//! Looking, binding and waiting are the host's.
//!
//! ```text
//! Absent ──attach──> Binding ──ok──> Present
//!   ^                   │              │
//!   ├─────── fail ──────┘              │
//!   └────────────── detach ────────────┘
//! ```
//!
//! Start-time absence and a detach at runtime are the same state: a node that
//! boots before its wifi and a node whose wifi reloads at 03:00 take one path.
//!
//! An interface is up when it exists and the operator has enabled it
//! (`IFF_UP`). Carrier is deliberately not part of it: binding needs none, and
//! a socket outlives a carrier flap.

pub mod churn;
pub mod machine;

use crate::time::{Duration, backoff};

/// How absence of the configured interface is reported.
///
/// Describes *the interface's presence*, not the transport's importance: an
/// optional interface that is present is used exactly as hard as any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbsencePolicy {
    /// Naming an interface in configuration is a statement that you expect it,
    /// so the default is to complain: absence degrades node health from the
    /// first edge, and if it outlasts the ten seconds in which it could still
    /// have been an ordinary bring-up race, it is reported once at `error`.
    Required,
    /// Absence is normal for this interface (a dock adapter, a radio that only
    /// exists on some hardware): no health impact, `info` on the edge.
    Optional,
}

impl AbsencePolicy {
    /// `optional: true` in configuration selects [`AbsencePolicy::Optional`].
    pub fn from_optional(optional: bool) -> Self {
        if optional {
            Self::Optional
        } else {
            Self::Required
        }
    }

    /// Whether absence should be hidden from node health.
    pub fn is_optional(self) -> bool {
        matches!(self, Self::Optional)
    }

    /// Operator-facing label, used by `show_transports`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
        }
    }
}

/// Where a transport sits in the presence cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Not bound: the interface is missing or down, or it is there and the
    /// wait after a failed bind is running. No socket, no loops.
    Absent,
    /// The interface is up and a bind is in flight.
    Binding,
    /// Bound, with a live socket and running loops.
    Present,
}

impl Presence {
    /// Operator-facing label, used by `show_transports`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Binding => "binding",
            Self::Present => "present",
        }
    }
}

impl core::fmt::Display for Presence {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a bound interface stopped being usable.
///
/// What a host sees of a binding are three independent facts, and the
/// operator-facing distinction between them is the whole diagnostic value of
/// the detach line: "the cable is out" and "your netdev was recreated under
/// you" want different responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetachReason {
    /// The name no longer resolves, or resolves to an interface that is down.
    Gone,
    /// The name still resolves, but to a *different device* than the one bound
    /// — a recreated veth, a reloaded phy. The socket is attached to something
    /// that no longer exists while the name looks fine.
    Replaced,
    /// The socket's loops have exited, so the descriptor under them is dead
    /// even though the interface is present and unchanged.
    SocketDied,
}

impl DetachReason {
    /// The `reason=` field of the detach log line.
    ///
    /// These strings are load-bearing: `testing/iface-binding/test.sh` greps
    /// them, and an operator greps them. Changing one is a change to an
    /// interface, not a wording tweak.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gone => "interface down",
            Self::Replaced => "interface replaced",
            Self::SocketDied => "socket died",
        }
    }
}

/// How long a *required* interface may be absent before it is an error.
///
/// Absence is a state the machine handles, so it is not an error for
/// happening — a daemon that wins the race against its own radio, or a cable
/// out for two seconds, is the ordinary case this mechanism exists to absorb,
/// and calling that an error at t=0 and "recovered" at t=0.2 s is cry-wolf.
/// Past this window it is no longer a race: something an operator has to fix
/// is wrong, and the log should say so once.
///
/// One window for both shapes of absence. A node that boots before its wifi
/// and a node whose wifi reloads at 03:00 take one code path everywhere else;
/// giving them different deadlines would make the two differ again.
///
/// Tuned against the platforms this exists for: comfortably past a veth or a
/// container coming up, short enough that a mesh radio which never appears is
/// named while somebody is still watching the boot. Raising it hides a real
/// fault for longer; lowering it starts reporting ordinary bring-up races.
pub const ABSENCE_ERROR_AFTER: Duration = Duration::from_secs(10);

/// How often the interface is looked at when nothing says that it changed.
///
/// Deliberately small. A look is cheap, and letting this drift to tens of
/// seconds reintroduces exactly the boot-race latency the mechanism exists to
/// remove.
pub const PROBE_EVERY: Duration = Duration::from_secs(1);

/// The least time between two looks at the interface.
///
/// Linux can tell of link changes alone. macOS's `PF_ROUTE` has no filter and
/// delivers every routing message on the host — route churn, ARP, DHCP
/// renewals, a VPN going up and down — and each one would otherwise cost a walk
/// over every interface. Ten looks a second keep detection sub-second while
/// bounding the work an unrelated chatty network can cause.
pub const PROBE_GAP: Duration = Duration::from_millis(100);

/// How long to wait after the `attempts`th failed bind in a row: 1 s, doubling
/// to a ceiling of 30 s.
///
/// For bind failures that are *not* absence: permission denied, buffer sizing,
/// a BPF device shortage. Absence itself does not back off, since looking for
/// an interface costs next to nothing.
pub fn bind_backoff(attempts: u32) -> Duration {
    backoff(
        attempts.saturating_sub(1),
        Duration::from_secs(1),
        Duration::from_secs(30),
    )
}

/// Whether the device a socket is bound to is no longer the one that carries
/// the interface's name.
///
/// `named` is the index the name has now, and `held` the one the socket is
/// bound to, -1 once its interface was unregistered, or `None` with no binding.
/// A recreated device takes a new index, so the old socket is bound to nothing
/// while the name resolves fine. Nothing else notices that: the receive loop on
/// such a socket never becomes readable, so it never fails and never ends, and
/// a send that fails is reported to its caller. Without this a node that only
/// listens stays bound and deaf after a wifi reload.
///
/// A name that is gone has not been replaced; looking for the interface says
/// that more precisely.
pub fn replaced(named: Option<u32>, held: Option<i64>) -> bool {
    match (named, held) {
        (Some(named), Some(held)) => i64::from(named) != held,
        _ => false,
    }
}

/// Why a binding is over, from what the host saw of it, or `None` while it
/// holds.
///
/// Precedence is `Gone` before `Replaced` before `SocketDied`, and it matters:
/// an interface that has gone away has also, trivially, been "replaced" and
/// its socket is also dead, so the most specific true statement about *why*
/// has to win.
pub fn classify(gone: bool, replaced: bool, dead: bool) -> Option<DetachReason> {
    if gone {
        Some(DetachReason::Gone)
    } else if replaced {
        Some(DetachReason::Replaced)
    } else if dead {
        Some(DetachReason::SocketDied)
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
