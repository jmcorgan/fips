//! The stats history lives in `fips_core::node::stats_history`; this module
//! binds its clock to [`HostClock`](crate::time::HostClock).

/// The stats history, on the host clock.
pub(crate) type StatsHistory = fips_core::node::stats_history::StatsHistory<crate::time::HostClock>;
/// One peer's state at a stats tick, on the host clock.
pub(crate) type PeerSnapshot = fips_core::node::stats_history::PeerSnapshot<crate::time::HostClock>;
