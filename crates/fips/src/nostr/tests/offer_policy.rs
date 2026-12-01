//! The policy the machine's offer gate runs under, as `Params::from`
//! (`types.rs`) reads it from `node.rendezvous.nostr.policy`.

use crate::config::{NostrRendezvousConfig, NostrRendezvousPolicy};

use super::super::machine::params::{Offers, Params};

/// The machine's offer setting for a configuration with `policy`.
fn offers(policy: NostrRendezvousPolicy) -> Offers {
    Params::from(&NostrRendezvousConfig {
        policy,
        ..NostrRendezvousConfig::default()
    })
    .offers
}

#[test]
fn the_open_policy_answers_offers_from_any_npub() {
    assert_eq!(offers(NostrRendezvousPolicy::Open), Offers::Any);
}

#[test]
fn the_configured_only_policy_answers_only_configured_peers() {
    assert_eq!(
        offers(NostrRendezvousPolicy::ConfiguredOnly),
        Offers::Configured
    );
}

#[test]
fn the_disabled_policy_answers_only_configured_peers_as_configured_only_does() {
    assert_eq!(offers(NostrRendezvousPolicy::Disabled), Offers::Configured);
}

#[test]
fn the_default_configuration_answers_only_configured_peers() {
    assert_eq!(
        Params::from(&NostrRendezvousConfig::default()).offers,
        Offers::Configured
    );
}
