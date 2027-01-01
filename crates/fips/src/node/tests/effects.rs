//! Tests for `../effects.rs`: whom an effect's answer goes to.

use super::*;
use fips_core::identity::NodeAddr;

#[test]
fn a_step_of_the_lookups_comes_back_to_them_and_no_other_effect_of_theirs_does() {
    let target = NodeAddr::from_bytes([7; 16]);
    let step = LookupStep::Retry { target, attempt: 2 };

    let asker = NodeEffect::Lookup(LookupEffect::Step(step)).asker();
    assert_eq!(
        asker,
        Asker::Lookup(Some(step)),
        "the answer brings it back"
    );
    let asker = NodeEffect::Lookup(LookupEffect::RetryHeld(target)).asker();
    assert_eq!(asker, Asker::Lookup(None));
}
