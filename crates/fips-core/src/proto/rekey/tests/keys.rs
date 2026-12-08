//! The production profiles' keys: the trial open writes into the caller's
//! buffer.

use alloc::vec;
use alloc::vec::Vec;

use super::NoiseKeys;
use crate::noise::{HandshakeState, NoiseSession};
use crate::proto::rekey::{FrameHint, SessionKeys};
use crate::testutil::TestEntropy;

/// The header length the test keys authenticate.
const AAD: usize = 4;

/// A keypair from fixed secret bytes.
fn keypair(byte: u8) -> secp256k1::Keypair {
    let secp = secp256k1::Secp256k1::new();
    let secret = secp256k1::SecretKey::from_slice(&[byte; 32]).expect("a valid secret key");
    secp256k1::Keypair::from_secret_key(&secp, &secret)
}

/// Two ends of one XX session: the sender's and the receiver's.
fn sessions() -> (NoiseSession, NoiseSession) {
    let (a, b) = (keypair(1), keypair(2));
    let mut init = HandshakeState::<TestEntropy>::new_initiator(a);
    init.set_local_epoch([1; 8]);
    let mut resp = HandshakeState::<TestEntropy>::new_responder(b);
    resp.set_local_epoch([2; 8]);
    let msg1 = init.write_message_1().expect("msg1");
    resp.read_message_1(&msg1).expect("read msg1");
    let msg2 = resp.write_message_2().expect("msg2");
    init.read_message_2(&msg2).expect("read msg2");
    let msg3 = init.write_message_3().expect("msg3");
    resp.read_message_3(&msg3).expect("read msg3");
    (
        init.into_session().expect("initiator session"),
        resp.into_session().expect("responder session"),
    )
}

/// A frame of `header` then `body` sealed under `header`, and its hint.
fn frame(sender: &mut NoiseSession, header: [u8; AAD], body: &[u8]) -> (Vec<u8>, FrameHint) {
    let counter = sender.current_send_counter();
    let mut f = header.to_vec();
    f.extend(sender.encrypt_with_aad(body, &header).expect("sealed"));
    let hint = FrameHint {
        counter,
        k: false,
        index: 0,
        body: AAD,
    };
    (f, hint)
}

#[test]
fn a_trial_open_leaves_the_plaintext_in_a_reused_buffer_and_the_buffer_empty_on_failure() {
    let (mut sender, receiver) = sessions();
    let keys = NoiseKeys::<AAD>::new(receiver);
    let (genuine, hint) = frame(&mut sender, [7, 7, 7, 7], b"the first body");
    let mut out = vec![0xEE; 64];
    assert!(
        keys.open(&hint, &genuine, &mut out),
        "a genuine frame opens"
    );
    assert_eq!(out, b"the first body");
    let mut forged = genuine.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(!keys.open(&hint, &forged, &mut out), "a forged frame fails");
    assert!(out.is_empty(), "a failed open leaves the buffer empty");
    let mut wrong_header = genuine.clone();
    wrong_header[0] ^= 1;
    out.extend_from_slice(b"leftover");
    assert!(
        !keys.open(&hint, &wrong_header, &mut out),
        "the header is authenticated"
    );
    assert!(out.is_empty(), "a failed open leaves the buffer empty");
    let (second, hint2) = frame(&mut sender, [8, 8, 8, 8], b"two");
    assert!(keys.open(&hint2, &second, &mut out));
    assert_eq!(out, b"two", "the buffer holds the latest plaintext alone");
}
