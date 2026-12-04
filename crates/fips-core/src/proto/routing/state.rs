//! Routing-subsystem state owned by `Node`.
//!
//! Groups the routing error-signal rate limiter behind a single struct so
//! the forwarding handlers can evolve toward a sans-IO core without
//! threading the limiter field through `Node`.

use super::limits::RoutingErrorRateLimiter;
use crate::time::Instant;

/// Routing-subsystem state, measured on instants of type `I`.
pub struct Router<I> {
    /// Rate limiter for routing error signals (CoordsRequired / PathBroken).
    #[doc(hidden)]
    pub error_limiter: RoutingErrorRateLimiter<I>,
}

/// The same as `Router::new`.
impl<I: Instant> Default for Router<I> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I: Instant> Router<I> {
    /// Create routing state with a default error-signal rate limiter,
    /// matching the pre-refactor initialization exactly.
    pub fn new() -> Self {
        Self {
            error_limiter: RoutingErrorRateLimiter::new(),
        }
    }
}
