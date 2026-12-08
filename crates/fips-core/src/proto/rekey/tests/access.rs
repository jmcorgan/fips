//! The accessors that read one field of the view without building it.

use super::super::tests::stub::{Node, Xk, fsp, last, ordered};
use crate::proto::rekey::{Identity, MsgKind, Rekey};
use crate::testutil::TestClock;

/// Assert that `identity` and `peer_epoch` read what the view reports, and
/// return the identity for the caller's own check of the state reached.
fn agrees(m: &Rekey<Xk, TestClock>) -> Identity {
    let view = m.view();
    assert_eq!(m.identity(), view.identity, "identity() is the view's");
    assert_eq!(
        m.peer_epoch(),
        view.peer_epoch,
        "peer_epoch() is the view's"
    );
    m.identity()
}

#[test]
fn identity_and_peer_epoch_match_the_view_for_key_and_claimed_bonds_before_and_after_the_first_epoch()
 {
    let (x, y) = ordered(1, 2);
    let (mut a, mut b) = (Node::<Xk>::new(x), Node::<Xk>::new(y));
    a.open_out(0, b.local.key, fsp());
    // A key bond with no epoch yet: only the address is claimed.
    assert_eq!(agrees(a.m()), Identity::Claimed(b.local.addr()));
    assert_eq!(a.m().peer_epoch(), None);
    let s = last(&mut a.wire, MsgKind::Setup);
    b.open_in(10, a.local.addr(), &s, fsp());
    // A claimed bond with no epoch yet.
    assert_eq!(agrees(b.m()), Identity::Claimed(a.local.addr()));
    a.recv(20, &last(&mut b.wire, MsgKind::Ack));
    // A key bond under its first epoch: the key is proven and the peer's
    // startup epoch known.
    assert_eq!(agrees(a.m()), Identity::Proven(b.local.key));
    assert_eq!(a.m().peer_epoch(), Some(b.local.epoch));
    b.recv(30, &last(&mut a.wire, MsgKind::Msg3));
    // The claimed bond, completed: the msg3 proved the key it claimed.
    assert_eq!(agrees(b.m()), Identity::Proven(a.local.key));
    assert_eq!(b.m().peer_epoch(), Some(a.local.epoch));
}
