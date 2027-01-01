//! Unit tests for `SessionEntry` (`mod.rs`): what the entry keeps per key
//! epoch (the MMP receiver, the inner-header timestamps) across the
//! cutovers its rekey machine makes, the parameters that machine is built
//! with, and the key a proven identity names (`proven_key`).

use super::*;
use crate::noise::HandshakeState;
use crate::proto::fsp::wire::{FSP_FLAG_K, build_fsp_header};
use fips_core::noise::NoiseSession;
use fips_core::proto::rekey::{Config, MAX_AFTER, Output, Slot, TagSource};
use secp256k1::{Keypair, Secp256k1, SecretKey};

/// The DataPacket message type, for frames sealed through the entry.
const DATA: u8 = crate::proto::fsp::SessionMessageType::DataPacket as u8;

/// The startup epoch the responder of [`xx_pair`] writes into its msg2.
const RESPONDER_EPOCH: [u8; 8] = [0xD4, 0xC3, 0xB2, 0xA1, 0x44, 0x33, 0x22, 0x11];

/// Deterministic keypair from a single seed byte.
pub(super) fn keypair(seed: u8) -> Keypair {
    let secp = Secp256k1::new();
    let mut bytes = [1u8; 32];
    bytes[0] = seed;
    let sk = SecretKey::from_slice(&bytes).expect("valid secret key");
    Keypair::from_secret_key(&secp, &sk)
}

/// Run a full XX handshake and return `(initiator_session,
/// responder_session)` — a paired sender/receiver. Every call makes fresh
/// ephemerals, so two calls with the same seeds give two key epochs of one
/// pair of peers, which is what the epochs of one session are.
pub(super) fn xx_pair(init_seed: u8, resp_seed: u8) -> (NoiseSession, NoiseSession) {
    let mut initiator = HandshakeState::new_initiator(keypair(init_seed));
    initiator.set_local_epoch(TEST_PEER_EPOCH);
    let mut responder = HandshakeState::new_responder(keypair(resp_seed));
    responder.set_local_epoch(RESPONDER_EPOCH);

    let msg1 = initiator.write_message_1().unwrap();
    responder.read_message_1(&msg1).unwrap();
    let msg2 = responder.write_message_2().unwrap();
    initiator.read_message_2(&msg2).unwrap();
    let msg3 = initiator.write_message_3().unwrap();
    responder.read_message_3(&msg3).unwrap();

    (
        initiator.into_session().unwrap(),
        responder.into_session().unwrap(),
    )
}

/// Seal an FSP frame: returns `(ciphertext, counter, header_bytes,
/// k_bit)` exactly as the send path produces them.
fn seal(sender: &mut NoiseSession, plaintext: &[u8], k_bit: bool) -> (Vec<u8>, u64, [u8; 12]) {
    let counter = sender.current_send_counter();
    let flags = if k_bit { FSP_FLAG_K } else { 0 };
    let header = build_fsp_header(counter, flags, plaintext.len() as u16);
    let ciphertext = sender.encrypt_with_aad(plaintext, &header).unwrap();
    (ciphertext, counter, header)
}

/// Build a `SessionEntry` whose `current` slot is `session`.
fn entry_with_current(session: NoiseSession) -> SessionEntry {
    entry_as(session, true)
}

/// This node's keys as a machine call borrows them: the responder side of
/// [`xx_pair`], whose static a peer's rekey setup is answered with.
pub(super) fn local() -> NodeKeys {
    NodeKeys::new(keypair(2), [0; 8])
}

/// The coordinates every handshake message in these tests carries.
pub(super) fn coords() -> TreeCoordinate {
    TreeCoordinate::root(NodeAddr::from_bytes([7u8; 16]))
}

/// The peer's rekey of `entry`'s session, through the machine at `now`: its
/// setup is held and acknowledged, and its msg3 completes it. Returns the
/// peer's side of the new epoch.
fn answer_peer_rekey(entry: &mut SessionEntry, now: SessionInstant) -> NoiseSession {
    let mut peer = HandshakeState::new_initiator(keypair(1));
    peer.set_local_epoch(TEST_PEER_EPOCH);
    let msg1 = peer.write_message_1().unwrap();
    let ack = sent(entry.step_setup(
        &msg1,
        NodeAddr::from_bytes([7u8; 16]),
        coords(),
        now,
        &local(),
    ))
    .expect("the setup is held and acknowledged");
    peer.read_message_2(&ack).unwrap();
    let msg3 = peer.write_message_3().unwrap();
    let out = entry.step_final(&msg3, now, &local());
    assert!(
        out.iter().any(|o| matches!(o, Output::Installed { .. })),
        "the msg3 completes the held setup: {out:?}"
    );
    peer.into_session().unwrap()
}

/// This node's own rekey of `entry`'s session, started by a poll at `now`
/// and answered by the peer at `done`. Returns the peer's side of the new
/// epoch.
fn own_rekey(entry: &mut SessionEntry, now: SessionInstant, done: SessionInstant) -> NoiseSession {
    let msg1 = sent(entry.poll_rekey(now, true, &local())).expect("the trigger starts a rekey");
    let mut peer = HandshakeState::new_responder(keypair(1));
    peer.set_local_epoch(TEST_PEER_EPOCH);
    peer.read_message_1(&msg1).unwrap();
    let ack = peer.write_message_2().unwrap();
    let replied = entry.step_reply(&ack, coords(), done, &local());
    assert!(!replied.mismatch, "the peer's own ack bonds");
    let msg3 = sent(replied.out).expect("msg3 is sent");
    peer.read_message_3(&msg3).unwrap();
    peer.into_session().unwrap()
}

/// The handshake message among `out`'s sends, if any.
fn sent(out: SessionOutputs) -> Option<Vec<u8>> {
    out.into_iter().find_map(|o| match o {
        Output::Send { msg, .. } => Some(msg),
        _ => None,
    })
}

/// Build a `SessionEntry` whose `current` slot is `session`, made by a
/// first handshake this node started when `initiator` is set.
pub(super) fn entry_as(session: NoiseSession, initiator: bool) -> SessionEntry {
    let addr = NodeAddr::from_bytes([7u8; 16]);
    SessionEntry::keyed(addr, session, session_at(1_000), initiator)
}

/// Open a frame `sender` seals on `entry` at `now`, as the receive path
/// does, and return the slot and the tag of the epoch it opened under.
fn open_tagged(
    entry: &mut SessionEntry,
    sender: &mut NoiseSession,
    k: bool,
    now: SessionInstant,
) -> (Slot, EpochTag) {
    let (ct, counter, hdr) = seal(sender, b"a frame", k);
    let mut frame = hdr.to_vec();
    frame.extend_from_slice(&ct);
    match entry.step_frame(
        &mut frame,
        hdr.len(),
        counter,
        k,
        now,
        &local(),
        &mut Vec::new(),
    ) {
        Framed::Delivered { tag, .. } => (Slot::Current, tag),
        Framed::Outputs(out) => out
            .into_iter()
            .find_map(|o| match o {
                Output::Deliver { slot, tag, .. } => Some((slot, tag)),
                _ => None,
            })
            .expect("a held epoch opens and delivers the frame"),
    }
}

// The session MMP receiver belongs to the epoch it measures. A cutover
// moves it to the new epoch, so the retired epoch's frames, still delivered
// while it drains, no longer reach it.
#[test]
fn mmp_state_is_per_epoch() {
    let (mut old_send, old_recv) = xx_pair(1, 2);
    let mut entry = entry_as(old_recv, false);
    entry.init_mmp(&SessionMmpConfig::default());

    let (slot, old_tag) = open_tagged(&mut entry, &mut old_send, false, session_at(1_100));
    assert_eq!(slot, Slot::Current);
    assert!(
        entry.epoch_mmp(old_tag).is_some(),
        "MMP measures the current epoch"
    );

    // The peer's rekey completes here (this node answered it), and the
    // responder cuts over at once.
    let mut new_send = answer_peer_rekey(&mut entry, session_at(2_000));

    // A frame the peer sealed under the retired epoch is delivered but
    // reaches no MMP state.
    let (slot, tag) = open_tagged(&mut entry, &mut old_send, false, session_at(2_100));
    assert_eq!((slot, tag), (Slot::Previous, old_tag));
    assert!(
        entry.epoch_mmp(old_tag).is_none(),
        "a retired epoch's frame must not reach the new epoch's MMP state"
    );

    // The new epoch's frames reach it.
    let (slot, new_tag) = open_tagged(&mut entry, &mut new_send, true, session_at(2_200));
    assert_eq!(slot, Slot::Current);
    assert_ne!(new_tag, old_tag);
    assert!(
        entry.epoch_mmp(new_tag).is_some(),
        "MMP measures the new epoch"
    );
}

// The counters of a new epoch start at 0 again. The receiver's highest counter
// and its reorder count start again with them, at whichever end cuts over:
// otherwise each frame under the new keys would be reported to the peer as
// reordered until they pass the old epoch's.
#[test]
fn a_cutover_starts_the_receivers_highest_counter_and_reorder_count_again() {
    // Past the time trigger at any jitter, which starts the own rekey.
    const T: u64 = 140_000;
    for initiator in [true, false] {
        let (mut old_send, old_recv) = xx_pair(1, 2);
        let mut entry = entry_as(old_recv, initiator);
        entry.init_mmp(&SessionMmpConfig::default());
        // Take the sender's next frame at `at`, and give back what a report
        // made then says of the highest counter and the frames out of order.
        let take = |entry: &mut SessionEntry, sender: &mut NoiseSession, k, at| {
            let counter = sender.current_send_counter();
            let (slot, tag) = open_tagged(entry, sender, k, session_at(at));
            assert_eq!(slot, Slot::Current, "precondition");
            let mmp = entry.epoch_mmp(tag).expect("the epoch is measured");
            mmp.receiver.record_recv(counter, at as u32, 7, false, at);
            let report = mmp.receiver.build_report(at).expect("a frame came");
            (report.highest_counter, report.cumulative_reorder_count)
        };
        for n in 0..3 {
            let said = take(&mut entry, &mut old_send, false, T + n);
            assert_eq!(said, (n, 0), "precondition: the old epoch");
        }

        let mut new_send = if initiator {
            // Its peer's first frame under the new keys is the cutover.
            own_rekey(&mut entry, session_at(T + 10), session_at(T + 20))
        } else {
            answer_peer_rekey(&mut entry, session_at(T + 20))
        };
        for n in 0..2 {
            let said = take(&mut entry, &mut new_send, true, T + 30 + n);
            assert_eq!(said, (n, 0), "defect: initiator {initiator}: frame {n}");
        }
    }
}

// A rekey initiator's inner-header timestamps under the new keys count from
// its completion and keep counting through its cutover, so they never step
// back at the peer; a responder's count from its cutover. The rekey age
// counts from the cutover either way.
#[test]
fn an_initiators_timestamps_count_from_its_rekey_completion_and_a_responders_from_its_cutover() {
    // Past the time trigger at any jitter, which starts the own rekey.
    const T: u64 = 140_000;
    for (initiator, since) in [(true, T + 5_000), (false, T + 7_000)] {
        let (_cur_send, cur_recv) = xx_pair(1, 2);
        let mut entry = entry_with_current(cur_recv);
        if initiator {
            // The rekey completes at 5 s; the peer's first frame under the
            // new keys, at 7 s, is the cutover.
            let mut new_send = own_rekey(&mut entry, session_at(T), session_at(T + 5_000));
            let (slot, _) = open_tagged(&mut entry, &mut new_send, true, session_at(T + 7_000));
            assert_eq!(slot, Slot::Current, "the pending epoch's frame cut over");
        } else {
            // The peer's msg3 completes the rekey at 7 s, and the responder
            // cuts over at once.
            let _ = answer_peer_rekey(&mut entry, session_at(T + 7_000));
        }
        assert_eq!(entry.session_start(), Some(session_at(T + 7_000)));
        assert_eq!(
            entry.session_timestamp(session_at(T + 8_000)),
            (T + 8_000 - since) as u32,
            "initiator {initiator}: timestamps count from {since} ms"
        );
        let frame = entry
            .seal_frame(session_at(T + 8_000), 0, DATA, b"x")
            .expect("the entry seals under its new epoch");
        assert_eq!(frame.timestamp, (T + 8_000 - since) as u32);
    }
}

/// The node's handshake timeout reaches the session rekey machine at any
/// length, a long one included (the pending hold is raised to outlast its
/// confirmation window), and so do its rekey thresholds, down to the
/// smallest interval the configuration accepts and with the largest values
/// taken as the largest the machine accepts. Only timers the machine cannot
/// take at all fall back to the session defaults, and the thresholds still
/// reach it.
#[test]
fn session_params_take_the_configured_timers_and_thresholds_and_fall_back_only_when_they_cannot_fit()
 {
    let mut node = crate::config::NodeConfig::default();
    for secs in [30, 118, 119, 120, 300] {
        node.rate_limit.handshake_timeout_secs = secs;
        let params = session_params(&node);
        assert_eq!(
            params.config().handshake,
            Duration::from_secs(secs),
            "a {secs} s handshake timeout must reach the machine"
        );
        assert_eq!(
            params.config().backoff,
            Some(Duration::from_secs(8)),
            "a long timeout raises the pending hold, not the backoff cap"
        );
    }
    node.rate_limit.handshake_timeout_secs = 3;
    assert_eq!(
        session_params(&node).config().handshake,
        Config::fsp().handshake,
        "a timeout under the tick plus 3 s falls back to the defaults"
    );

    node.rekey.after_secs = 300;
    node.rekey.after_messages = 7;
    let config = *session_params(&node).config();
    assert_eq!(
        (config.after, config.messages, config.handshake),
        (Duration::from_secs(300), 7, Config::fsp().handshake),
        "the thresholds reach the machine whatever the timers fell back to"
    );
    node.rate_limit.handshake_timeout_secs = 30;
    node.rekey.after_secs = u64::MAX;
    node.rekey.after_messages = u64::MAX;
    let config = *session_params(&node).config();
    assert_eq!(
        (config.after, config.messages),
        (Duration::from_secs(MAX_AFTER), Config::fsp().soft),
        "the idiom for switching a trigger off is its largest accepted value"
    );
    node.rekey.after_secs = 16;
    node.rekey.after_messages = 7;
    let config = *session_params(&node).config();
    assert_eq!(
        (config.after, config.messages),
        (Duration::from_secs(16), 7),
        "the smallest interval the configuration accepts reaches the machine"
    );
}

/// A log filter names the target, which stays this directory's module whichever
/// file the line is written in.
#[test]
fn a_threshold_the_machine_refuses_is_warned_of_under_the_session_target() {
    let mut node = crate::config::NodeConfig::default();
    node.rekey.after_secs = 1;
    let (log, _guard) = crate::testutil::capture_logs_scoped();
    let params = session_params(&node);
    assert_eq!(params.config().after, Config::fsp().after, "the default");
    assert_eq!(
        log.targets("Session rekeys use the default thresholds"),
        ["fips::node::session"]
    );
}

/// A jitter source that always draws `0`.
struct FixedJitter;

impl JitterSource for FixedJitter {
    /// Always zero.
    fn draw(&mut self, _bound: u16) -> u16 {
        0
    }
}

/// What one step left an entry with, rendered for comparison: the outputs
/// (a steady delivery written as the one `Deliver` it stands for), the
/// frame's bytes, the machine's state digest and the epoch the MMP follows.
fn stepped(
    entry: &SessionEntry,
    outputs: Vec<Output<FspProfile<OsEntropy>>>,
    frame: &[u8],
) -> (String, Vec<u8>, String, Option<EpochTag>) {
    (
        format!("{outputs:?}"),
        frame.to_vec(),
        format!("{:?}", entry.machine),
        entry.mmp_epoch,
    )
}

/// Two receivers with identical keys and identical machines take the same
/// frames, one through `step_frame` and one through the machine's full
/// frame row (`step_full`). After every frame they must agree on the
/// outputs, the delivered bytes, the whole machine (its `Debug` prints the
/// current epoch with its tag and the memory with its jitter) and the epoch
/// the MMP follows, with nothing masked.
///
/// The keys come from one XX handshake whose responder is forked before it
/// reads msg3, so both receivers hold the same session. The machines are
/// built by `keyed_twin` with a fresh tag source each (both draw tag 0)
/// and a jitter source that always draws 0, so they agree field for field;
/// no input below draws a tag or a jitter, so the process-wide sources the
/// steps lend are never consulted. Were one to draw, the machines would
/// differ and the test would fail rather than pass.
#[test]
fn twin_receivers_on_real_noise_keys_agree_after_every_frame_whether_it_takes_step_frame_or_the_full_row()
 {
    let init_kp = keypair(1);
    let resp_kp = keypair(2);
    let mut initiator = HandshakeState::new_initiator(init_kp);
    initiator.set_local_epoch(TEST_PEER_EPOCH);
    let mut responder = HandshakeState::new_responder(resp_kp);
    responder.set_local_epoch([0xD4, 0xC3, 0xB2, 0xA1, 0x44, 0x33, 0x22, 0x11]);
    let msg1 = initiator.write_message_1().unwrap();
    responder.read_message_1(&msg1).unwrap();
    let msg2 = responder.write_message_2().unwrap();
    initiator.read_message_2(&msg2).unwrap();
    let msg3 = initiator.write_message_3().unwrap();
    let mut twin = fips_core::noise::Fork::fork(&responder);
    responder.read_message_3(&msg3).unwrap();
    twin.read_message_3(&msg3).unwrap();
    let mut sender = initiator.into_session().unwrap();

    let addr = NodeAddr::from_bytes([7u8; 16]);
    let me = NodeAddr::from_bytes([0; 16]);
    let params = session_params(&crate::config::NodeConfig::default());
    let keys = local();
    let now = session_at(1_000);
    let build = |session| {
        SessionEntry::keyed_twin(
            addr,
            session,
            params,
            &keys,
            me,
            now,
            &mut TagSource::new(),
            &mut FixedJitter,
        )
    };
    let mut fast = build(responder.into_session().unwrap());
    let mut full = build(twin.into_session().unwrap());
    assert_eq!(
        format!("{:?}", fast.machine),
        format!("{:?}", full.machine),
        "the twins start alike"
    );

    let data = |ts: u32| crate::proto::fsp::wire::fsp_prepend_inner_header(ts, DATA, 0, b"body");
    let warmup = crate::proto::fsp::wire::fsp_prepend_inner_header(
        5,
        crate::proto::fsp::SessionMessageType::CoordsWarmup.to_byte(),
        0,
        &[],
    );
    let mut frames = Vec::new();
    for plaintext in [data(1), data(2), data(3)] {
        let (ct, counter, hdr) = seal(&mut sender, &plaintext, false);
        let mut f = hdr.to_vec();
        f.extend_from_slice(&ct);
        frames.push((f, counter, "data"));
    }
    let replay = frames[1].clone();
    frames.push((replay.0, replay.1, "a replay"));
    let (ct, counter, hdr) = seal(&mut sender, &data(4), false);
    let mut forged = hdr.to_vec();
    forged.extend_from_slice(&ct);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    frames.push((forged, counter, "a forged frame"));
    let (ct, counter, hdr) = seal(&mut sender, &warmup, false);
    let mut prompt = hdr.to_vec();
    prompt.extend_from_slice(&ct);
    frames.push((prompt, counter, "a CoordsWarmup prompt"));
    let (ct, counter, hdr) = seal(&mut sender, &data(6), false);
    let mut after = hdr.to_vec();
    after.extend_from_slice(&ct);
    frames.push((after, counter, "data after them"));

    let (mut buf_fast, mut buf_full) = (Vec::new(), Vec::new());
    let mut steady = 0;
    for (i, (f, counter, what)) in frames.iter().enumerate() {
        let at = session_after(now, 10 * (i as u64 + 1));
        let mut a = f.clone();
        let outs = match fast.step_frame(&mut a, 12, *counter, false, at, &keys, &mut buf_fast) {
            Framed::Delivered { tag, range } => {
                steady += 1;
                vec![Output::Deliver {
                    slot: Slot::Current,
                    tag,
                    range,
                }]
            }
            Framed::Outputs(out) => out,
        };
        let got_fast = stepped(&fast, outs, &a);
        let mut b = f.clone();
        let outs = full.step_full(&mut b, 12, *counter, false, at, &keys, &mut buf_full);
        let got_full = stepped(&full, outs, &b);
        assert_eq!(
            got_fast, got_full,
            "frame {i} ({what}): step_frame and the full row agree"
        );
    }
    assert!(
        steady >= 3,
        "the later data frames and the prompt took the steady branch: {steady}"
    );
}

#[test]
fn proven_key_names_the_key_of_a_proven_identity_and_nothing_for_a_claimed_one() {
    let key = PeerKey::from_xonly(&crate::Identity::generate().pubkey());
    assert_eq!(proven_key(Identity::Proven(key)), Some(key));
    assert_eq!(proven_key(Identity::Claimed(key.addr())), None);
}
