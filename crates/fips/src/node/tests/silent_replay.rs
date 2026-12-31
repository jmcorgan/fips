//! Copies of one captured msg1 that differ only in what the msg1 does not
//! authenticate, replayed against the silent-session back-off.
//!
//! The header's `sender_idx` and the first byte of the ephemeral key are not
//! covered by the msg1's AEAD, so a party holding one capture can rewrite
//! them before each replay. Each copy still carries the capture's
//! ephemeral, and must count once however it is changed.

use super::establish_chartests::with_other_parity;
use super::silent_backoff::{EPOCH, Rig};

/// Offset of the msg1 header's `sender_idx`, after the 4-byte common prefix.
const SENDER_IDX_OFFSET: usize = 4;

#[tokio::test]
async fn copies_of_one_msg1_with_a_changed_sender_idx_count_once_and_leave_the_genuine_peer_accepted()
 {
    let mut rig = Rig::new().await;
    let captured = rig.msg1(EPOCH);
    for i in 0..3u8 {
        let mut copy = captured.clone();
        copy[SENDER_IDX_OFFSET] = copy[SENDER_IDX_OFFSET].wrapping_add(0x40 + i);
        rig.deliver(copy).await;
        assert!(rig.link().is_some(), "copy {i} was promoted");
        rig.reap().await;
    }
    rig.drain().await;
    let refused = rig.silent_rejects();
    let silent = rig.node.gates().silent(&rig.peer());

    let data = rig.msg1(EPOCH);
    rig.deliver(data).await;

    assert_eq!(
        rig.silent_rejects(),
        refused,
        "the genuine peer's msg1 was refused by the back-off (silent count {silent:?})"
    );
    assert_eq!(silent, Some(1), "the three copies counted as one session");
    assert!(rig.link().is_some(), "the genuine peer's msg1 was promoted");
}

/// Two captures and a copy of one of them are two silent sessions, one
/// short of the back-off. The peer's own msg1 is the third distinct one, and
/// its session's silent end starts it.
#[tokio::test]
async fn a_copy_with_the_ephemerals_first_byte_changed_does_not_count_as_a_third_silent_session() {
    let mut rig = Rig::new().await;
    let (one, two) = (rig.msg1(EPOCH), rig.msg1(EPOCH));
    for (name, data) in [
        ("the first capture", one.clone()),
        ("its copy", with_other_parity(&one)),
        ("the second capture", two),
    ] {
        rig.deliver(data).await;
        assert!(rig.link().is_some(), "{name} was promoted");
        rig.reap().await;
    }
    rig.drain().await;
    let refused = rig.silent_rejects();
    let silent = rig.node.gates().silent(&rig.peer());

    let data = rig.msg1(EPOCH);
    rig.deliver(data).await;
    assert_eq!(
        rig.silent_rejects(),
        refused,
        "the genuine peer's msg1 was refused by the back-off (silent count {silent:?})"
    );
    assert_eq!(silent, Some(2), "the copy counted as a session of its own");
    assert!(rig.link().is_some(), "the genuine peer's msg1 was promoted");

    rig.reap().await;
    let data = rig.msg1(EPOCH);
    rig.deliver(data).await;
    assert_eq!(
        rig.silent_rejects(),
        refused + 1,
        "three distinct silent sessions start the back-off"
    );
}
