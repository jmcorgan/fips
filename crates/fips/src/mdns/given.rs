//! The addresses each mDNS service gave the node, sans-IO.
//!
//! mdns-sd says that a service went by its name alone, and says that one
//! address of several went only by resolving the service again without it.
//! [`Given`] remembers what each service gave, so that either gives back the
//! addresses gone.
//!
//! Adverts are not authenticated, so both dimensions are bounded, by
//! [`SERVICES_MAX`] and [`ADDRS_MAX`]. What does not fit is not remembered,
//! and its going is then not reported: the node keeps the address listed, as
//! it does while the advert stands. A service already remembered keeps its
//! place when others follow.

use std::collections::HashMap;
use std::net::SocketAddr;

/// The most services remembered.
pub(super) const SERVICES_MAX: usize = 256;

/// The most addresses remembered for one service: what the node lists for a
/// peer from one feed.
pub(super) const ADDRS_MAX: usize = 16;

/// What one service last gave.
#[derive(Debug)]
struct Service {
    /// The advertised npub, in lower case.
    npub: String,
    /// The addresses it was advertised at, the longest held first.
    addrs: Vec<SocketAddr>,
}

/// The addresses given by each service, by the service's full name in lower
/// case, since DNS names and npubs compare without regard to ASCII case.
#[derive(Debug, Default)]
pub(super) struct Given {
    services: HashMap<String, Service>,
}

impl Given {
    /// The service `name` now advertises `npub` at `addrs`, and at nothing
    /// else. Returns each npub and address it gave before that no remembered
    /// service gives now.
    pub(super) fn resolved(
        &mut self,
        name: &str,
        npub: &str,
        addrs: &[SocketAddr],
    ) -> Vec<(String, SocketAddr)> {
        let name = name.to_ascii_lowercase();
        let npub = npub.to_ascii_lowercase();
        let before = self.services.remove(&name);
        // Those held already come first: past the bound, an address that
        // stays advertised must not lose its place to the order of a set.
        let mut held: Vec<SocketAddr> = before
            .iter()
            .filter(|s| s.npub == npub)
            .flat_map(|s| &s.addrs)
            .copied()
            .filter(|a| addrs.contains(a))
            .collect();
        for addr in addrs {
            if held.len() == ADDRS_MAX {
                break;
            }
            if !held.contains(addr) {
                held.push(*addr);
            }
        }
        if !held.is_empty() && self.services.len() < SERVICES_MAX {
            self.services.insert(name, Service { npub, addrs: held });
        }
        self.gone(before)
    }

    /// The service `name` went, or is no longer one the node takes. Returns
    /// what it gave, as [`Self::resolved`] does.
    pub(super) fn removed(&mut self, name: &str) -> Vec<(String, SocketAddr)> {
        let before = self.services.remove(&name.to_ascii_lowercase());
        self.gone(before)
    }

    /// Each address of `before` that no remembered service gives for its
    /// npub.
    fn gone(&self, before: Option<Service>) -> Vec<(String, SocketAddr)> {
        let Some(Service { npub, addrs }) = before else {
            return Vec::new();
        };
        addrs
            .into_iter()
            .filter(|addr| {
                !self
                    .services
                    .values()
                    .any(|s| s.npub == npub && s.addrs.contains(addr))
            })
            .map(|addr| (npub.clone(), addr))
            .collect()
    }
}
