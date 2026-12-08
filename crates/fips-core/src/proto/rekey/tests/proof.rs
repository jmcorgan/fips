//! Tests of `proof.rs`.

use super::*;
use crate::identity::sha256;

/// The node address `key` hashes to, written out here rather than read
/// from the identity module: the first 16 bytes of the SHA-256 of its X
/// coordinate.
fn hashed(key: &PeerKey) -> NodeAddr {
    let digest = sha256(key.bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    NodeAddr::from_bytes(bytes)
}

/// Keys whose X coordinates differ in every byte position between them.
fn keys() -> impl Iterator<Item = PeerKey> {
    (0u8..8).map(|i| {
        let mut x = [0u8; 32];
        for (j, b) in x.iter_mut().enumerate() {
            *b = i.wrapping_mul(37).wrapping_add(j as u8);
        }
        PeerKey::new(x)
    })
}

#[test]
fn a_held_key_bond_answers_the_address_the_key_hashes_to() {
    for key in keys() {
        let held = PeerBond::new(Bond::Key(key));
        assert_eq!(held.addr(), hashed(&key), "{key:?}");
        assert_eq!(held.addr(), Bond::Key(key).addr(), "{key:?}");
        assert_eq!(held.bond(), Bond::Key(key));
    }
}

#[test]
fn a_held_claimed_bond_answers_the_claimed_address_unchanged() {
    for key in keys() {
        let claimed = hashed(&key);
        let held = PeerBond::new(Bond::Claimed(claimed));
        assert_eq!(held.addr(), claimed);
        assert_eq!(held.bond(), Bond::Claimed(claimed));
    }
    // An address no key in the test hashes to is still answered as claimed.
    let other = NodeAddr::from_bytes([0xa5; 16]);
    assert_eq!(PeerBond::new(Bond::Claimed(other)).addr(), other);
}

#[test]
fn a_bond_rebuilt_for_a_new_key_answers_the_new_keys_address() {
    let mut keys = keys();
    let first = keys.next().expect("a key");
    let second = keys.next().expect("another key");
    let before = PeerBond::new(Bond::Claimed(hashed(&first)));
    let after = PeerBond::new(Bond::Key(second));
    assert_eq!(before.addr(), hashed(&first));
    assert_eq!(after.addr(), hashed(&second));
    assert_ne!(after, before);
}

#[test]
fn a_held_bond_renders_as_the_bond_alone() {
    for key in keys() {
        for bond in [Bond::Key(key), Bond::Claimed(hashed(&key))] {
            assert_eq!(
                alloc::format!("{:?}", PeerBond::new(bond)),
                alloc::format!("{bond:?}"),
                "the machine's state digests render the bond as before"
            );
        }
    }
}
