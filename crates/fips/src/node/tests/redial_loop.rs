//! A peer whose redials keep replacing its peering while none of its
//! end-to-end traffic can be read, or keep moving it onto the other
//! transport: the redial-loop rule's two triggers, the bar they raise, and
//! the redials of a working peer that do neither, which never raise one.
//!
//! The split-session trigger bars at the fourth swap in a row whose
//! interval showed A's session traffic over its own link unreadable. The
//! alternating-transport trigger bars at the sixth swap in a row that moved
//! A onto a transport its link was not on, whatever its session traffic
//! showed (a local rule), so a working peer that
//! fails over between transports more than five times within ten minutes is
//! barred too, and the tests of working peers that are never barred make
//! fewer alternating swaps or stay on one transport.
//!
//! The pair is the one of `roam_redial`: two loopback nodes on a frozen
//! clock, every receive-loop timer run in its order. B is given a second
//! loopback transport, so a dial of A's to B's other address reaches B off
//! the link it holds A on, as a dial on another transport does.

use super::paths::{second_transport, t2};
use super::roam_redial::{Multipath, Pair, since};
use super::spanning_tree::{cleanup_nodes, make_test_node};
use super::*;
use crate::node::stats::HandshakeStatsSnapshot;
use crate::proto::settle::gates::Gates;
use crate::proto::settle::input::Seen;
use crate::proto::settle::params::Params;

/// B's handshake counters now.
fn counters(pair: &Pair) -> HandshakeStatsSnapshot {
    pair.nodes[1].node.stats().handshake.snapshot()
}

/// What B saw of A's end-to-end traffic since B last promoted A.
fn b_seen(pair: &Pair) -> Option<Seen> {
    pair.nodes[1]
        .node
        .get_peer(&pair.a_addr())
        .map(|p| p.session_seen().0)
}

/// Whether node `at` holds an established end-to-end session to node `to`.
fn session(pair: &Pair, at: usize, to: usize) -> bool {
    let peer = *pair.nodes[to].node.node_addr();
    pair.nodes[at]
        .node
        .sessions
        .get(&peer)
        .is_some_and(|s| s.is_established())
}

/// Run `secs` seconds with A sending one end-to-end datagram to B at the
/// start of each; B sends none.
async fn a_talks(pair: &mut Pair, secs: u64) {
    let b = pair.b_addr();
    for _ in 0..secs {
        let _ = pair.nodes[0]
            .node
            .send_session_data(&b, 0, 0, b"a-only")
            .await;
        pair.pump().await;
        pair.run(1).await;
    }
}

/// A and B peered, A having opened an end-to-end session to B, and B given
/// a second transport at a second address: the pair and B's two addresses.
async fn talking_pair(a_smaller: bool) -> (Pair, TransportAddr, TransportAddr) {
    let mut pair = Pair::new(Multipath::Off, a_smaller).await;
    let b2 = second_transport(&mut pair.nodes[1], t2(), 1280);
    let b1 = pair.nodes[1].addr.clone();
    let b_key = pair.nodes[1].node.identity().pubkey_full();
    let b = pair.b_addr();
    pair.nodes[0]
        .node
        .initiate_session(b, b_key)
        .await
        .expect("precondition: A opens a session to B");
    pair.pump().await;
    a_talks(&mut pair, 5).await;
    assert!(
        session(&pair, 0, 1) && session(&pair, 1, 0),
        "precondition: both ends hold the session"
    );
    (pair, b1, b2)
}

/// A sends B, over A's own link, one end-to-end session frame no session of
/// B's can read; nothing when A no longer holds B.
async fn a_sends_unreadable(pair: &mut Pair) {
    use crate::proto::fsp::wire::{build_fsp_encrypted, build_fsp_header};
    let (a, b) = (pair.a_addr(), pair.b_addr());
    let header = build_fsp_header(1 << 40, 0, 32);
    let fsp = build_fsp_encrypted(&header, &[0xA5; 48]);
    let datagram = crate::proto::link::SessionDatagram::new(a, b, fsp).encode();
    let _ = pair.nodes[0]
        .node
        .send_encrypted_link_message(&b, &datagram)
        .await;
    pair.pump().await;
}

/// A's own dial of B at `to`, a failover that keeps A's end-to-end
/// session: A moves onto it at its msg2, and B, which holds A on another
/// link, answers it as a redial and swaps it in at A's first frame there.
async fn failover(pair: &mut Pair, to: &TransportAddr) {
    let tid = pair.nodes[0].transport_id;
    let id = PeerIdentity::from_pubkey_full(pair.nodes[1].node.identity().pubkey_full());
    pair.nodes[0]
        .node
        .initiate_connection(tid, to.clone(), id)
        .await
        .expect("precondition: A's failover dial starts");
    pair.pump().await;
}

/// What one failover interval showed at B: A's traffic readable within 5 s
/// of the swap, and whether the whole interval, read just before the next
/// failover, was a split.
#[derive(Debug)]
struct Interval {
    proven: u64,
    early: Option<Seen>,
    late: Option<Seen>,
}

/// `n` failovers of A's, `every` seconds apart, alternating between B's two
/// addresses, with A talking throughout and B silent; after `age` seconds
/// of talk first. With `bad`, A also sends one session frame B cannot read
/// that many seconds after each swap, past the first 5. What each interval
/// showed, and B's counters over them.
async fn failovers(
    a_smaller: bool,
    age: u64,
    n: usize,
    every: u64,
    bad: Option<u64>,
) -> (Vec<Interval>, HandshakeStatsSnapshot) {
    let (mut pair, b1, b2) = talking_pair(a_smaller).await;
    a_talks(&mut pair, age).await;
    let was = counters(&pair);
    let mut out = Vec::new();
    for i in 0..n {
        let before = counters(&pair).redials_proven;
        let to = if i % 2 == 0 { b2.clone() } else { b1.clone() };
        failover(&mut pair, &to).await;
        a_talks(&mut pair, 5).await;
        let early = b_seen(&pair);
        let after = bad.unwrap_or(every).clamp(5, every);
        a_talks(&mut pair, after - 5).await;
        if bad.is_some() {
            a_sends_unreadable(&mut pair).await;
        }
        a_talks(&mut pair, every - after).await;
        out.push(Interval {
            proven: counters(&pair).redials_proven - before,
            early,
            late: b_seen(&pair),
        });
    }
    let r = since(&counters(&pair), &was);
    cleanup_nodes(&mut pair.nodes).await;
    (out, r)
}

/// Whether every interval of a run had one proven swap, A's traffic read at
/// B within 5 s of it, and no split by the end of it.
fn healed(intervals: &[Interval]) -> bool {
    let p = Params::default();
    intervals.iter().all(|i| {
        i.proven == 1
            && i.early.is_some_and(|s| s.readable >= 1)
            && i.late
                .is_some_and(|s| !Gates::<crate::peer::PeerInstant>::split(&s, &p))
    })
}

/// The gate experiment: a master peer's own failover keeps its end-to-end
/// session, and the one B reopens at its swap is cut over at A at its msg3,
/// so A's own traffic is read at B again within one session handshake.
/// Run with each node address order, and spaced at the loop's 20 s.
#[tokio::test]
async fn a_master_peers_failover_that_keeps_its_session_has_its_own_traffic_read_after_the_swap() {
    for a_smaller in [true, false] {
        let (intervals, r) = failovers(a_smaller, 0, 4, 20, None).await;
        eprintln!("a_smaller {a_smaller}: {intervals:?} {r:?}");
        assert!(
            intervals.iter().all(|i| i.proven == 1),
            "precondition: each failover was a proven redial swap at B, a_smaller {a_smaller}: {intervals:?}"
        );
        assert!(
            healed(&intervals) && r.redial_loops == 0,
            "defect: A's traffic is read at B after each swap, a_smaller {a_smaller}: {intervals:?} {r:?}"
        );
    }
}

/// [`a_master_peers_failover_that_keeps_its_session_has_its_own_traffic_read_after_the_swap`]
/// once the session has passed its rekey age and been rekeyed, about 100 s
/// in: the session B reopens meets a session rekeyed since its
/// establishment. A window in which A's own rekey waits for its cutover
/// when B's setup arrives is not reached here: on the loopback pair the
/// rekey cuts over within the step it starts in, B's session reports
/// arriving at once.
#[tokio::test]
async fn a_master_peers_failover_after_its_session_has_rekeyed_has_its_own_traffic_read_after_the_swap()
 {
    for a_smaller in [true, false] {
        let (intervals, r) = failovers(a_smaller, 130, 2, 20, None).await;
        eprintln!("rekeyed, a_smaller {a_smaller}: {intervals:?} {r:?}");
        assert!(
            intervals.iter().all(|i| i.proven == 1),
            "precondition: each failover was a proven redial swap at B, a_smaller {a_smaller}: {intervals:?}"
        );
        assert!(
            healed(&intervals) && r.redial_loops == 0,
            "defect: A's traffic is read at B after each swap, a_smaller {a_smaller}: {intervals:?} {r:?}"
        );
    }
}

/// B, with A's real node held still, facing an emulated A: each redial is a
/// fresh dial of A's identity at A's epoch, from a new address, that keeps
/// its old session and sends session frames B cannot read, as the remote
/// that moves its link to the other transport does.
pub(super) struct Looping {
    pub(super) pair: Pair,
    dialer: Option<Dialer>,
    pub(super) at: Option<(TransportId, TransportAddr)>,
    taps: Vec<tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket>>,
    sidx: u32,
    counter: u64,
    /// msg1s B sent to A's real address since the emulation began.
    b_dials: usize,
    /// A third peer of B's, once `join_transit` has run.
    transit: Option<Transit>,
    /// What reached the emulated A's address after the last redial's
    /// proving frame.
    proved: Vec<ReceivedPacket>,
    /// The redial before the last one's dialer, whose link B held A on
    /// when the last redial arrived.
    held: Option<Dialer>,
    /// What reached that redial's address since the last redial began.
    to_held: Vec<ReceivedPacket>,
    /// The transport B holds A on, as the emulation last left it.
    pub(super) held_tid: TransportId,
}

/// Which transport an emulated redial comes from.
#[derive(Clone, Copy, Debug)]
pub(super) enum Hop {
    /// The one B does not hold A on.
    Alternate,
    /// The one B holds A on, at a new address.
    Stay,
}

/// A third identity, emulated as A is, that B holds as a peer over its own
/// link and that relays end-to-end frames claiming another source.
struct Transit {
    dialer: Dialer,
    at: (TransportId, TransportAddr),
    rx: tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket>,
}

impl Looping {
    /// A and B peered with `multipath`, then A held still, with B given a
    /// second transport; with `configure`, B holds A as a configured
    /// auto-connect peer. The emulated A sends no multipath capability.
    pub(super) async fn new(configure: bool, multipath: Multipath) -> Looping {
        let mut pair = Pair::new(multipath, true).await;
        second_transport(&mut pair.nodes[1], t2(), 1280);
        if configure {
            let a = &pair.nodes[0];
            let cfg = crate::config::PeerConfig::new(a.node.npub(), "loopback", a.addr.to_string());
            pair.nodes[1]
                .node
                .update_peers(vec![cfg])
                .await
                .expect("precondition: B configures A");
            pair.pump().await;
        }
        assert!(pair.b_holds_a(), "precondition: B holds A");
        let held_tid = pair.nodes[1].transport_id;
        Looping {
            pair,
            dialer: None,
            at: None,
            taps: Vec::new(),
            sidx: 0x100,
            counter: 0,
            b_dials: 0,
            transit: None,
            proved: Vec::new(),
            held: None,
            to_held: Vec::new(),
            held_tid,
        }
    }

    fn b(&mut self) -> &mut Node {
        &mut self.pair.nodes[1].node
    }

    /// Hand B `data` from the emulated A at its current address: what
    /// reached that address in return.
    async fn deliver(&mut self, data: Vec<u8>) -> Vec<ReceivedPacket> {
        let (tid, at) = self.at.clone().expect("the emulated A has an address");
        self.deliver_from(tid, at, data).await
    }

    /// Hand B `data` from address `at` on transport `tid`: what reached the
    /// emulated A's current address in return.
    async fn deliver_from(
        &mut self,
        tid: TransportId,
        at: TransportAddr,
        data: Vec<u8>,
    ) -> Vec<ReceivedPacket> {
        let packet = ReceivedPacket::with_timestamp(tid, at, data, Node::now_ms());
        self.b().process_packet(packet).await;
        self.settle().await
    }

    /// The Disconnects B sent the emulated A on its last redial's leg in
    /// answer to that redial's proving frame.
    fn leg_disconnects(&mut self) -> usize {
        let disconnect = crate::proto::link::LinkMessageType::Disconnect.to_byte();
        let dialer = self.dialer.as_mut().expect("the last redial was answered");
        self.proved
            .iter()
            .filter_map(|p| dialer.unseal(&p.data))
            .filter(|m| m.first() == Some(&disconnect))
            .count()
    }

    /// The Disconnects B sent the emulated A on the link it held A on when
    /// the last redial arrived, since that redial began.
    fn held_disconnects(&mut self) -> usize {
        let disconnect = crate::proto::link::LinkMessageType::Disconnect.to_byte();
        let dialer = self.held.as_mut().expect("B held A on an earlier redial");
        self.to_held
            .iter()
            .filter_map(|p| dialer.unseal(&p.data))
            .filter(|m| m.first() == Some(&disconnect))
            .count()
    }

    /// A third identity T dials B on B's first transport and B promotes it,
    /// so B holds T over T's own link.
    async fn join_transit(&mut self) {
        let tid = self.pair.nodes[1].transport_id;
        let (at, mut rx) = super::spanning_tree::loopback_tap(tid);
        let t = make_node();
        let (mut dialer, msg1) = Dialer::new(&t, &self.pair.nodes[1].node, 0x80);
        self.deliver_from(tid, at.clone(), msg1).await;
        let mut msg2 = None;
        while let Ok(p) = rx.try_recv() {
            if super::roam_redial::phase(&p) == Some(crate::proto::fmp::wire::PHASE_MSG2) {
                msg2 = Some(p);
            }
        }
        dialer.answered(&msg2.expect("precondition: B answers T's msg1").data);
        let frame = dialer.frame();
        self.transit = Some(Transit {
            dialer,
            at: (tid, at.clone()),
            rx,
        });
        self.deliver_from(tid, at, frame).await;
        let t_addr = *t.node_addr();
        assert!(
            self.b().get_peer(&t_addr).is_some(),
            "precondition: B holds T"
        );
    }

    /// Hand B what it sent to itself, drop what it sent to A's real node
    /// and to the emulated A, counting B's msg1s to A's real address and
    /// keeping what reached the emulated A's address before its current
    /// one, until B is quiet; what reached the emulated A's current address
    /// is returned.
    async fn settle(&mut self) -> Vec<ReceivedPacket> {
        let mut to_emulated = Vec::new();
        for _ in 0..100 {
            let mut moved = 0;
            while let Ok(p) = self.pair.nodes[1].packet_rx.try_recv() {
                self.pair.nodes[1].node.process_packet(p).await;
                moved += 1;
            }
            while let Ok(p) = self.pair.nodes[0].packet_rx.try_recv() {
                if super::roam_redial::phase(&p) == Some(crate::proto::fmp::wire::PHASE_MSG1) {
                    self.b_dials += 1;
                }
                moved += 1;
            }
            if let Some(t) = self.transit.as_mut() {
                while t.rx.try_recv().is_ok() {
                    moved += 1;
                }
            }
            let last = self.taps.len().saturating_sub(1);
            for (i, tap) in self.taps.iter_mut().enumerate() {
                while let Ok(p) = tap.try_recv() {
                    if i == last {
                        to_emulated.push(p);
                    } else if i + 1 == last {
                        self.to_held.push(p);
                    }
                    moved += 1;
                }
            }
            if moved == 0 {
                break;
            }
        }
        to_emulated
    }

    /// Move the clocks on `secs` seconds in half-second steps, running B's
    /// timers, A's real node held still.
    async fn run(&mut self, secs: u64) {
        for _ in 0..secs * 2 {
            crate::time::advance(std::time::Duration::from_millis(500));
            crate::time::step_wall(500);
            self.pair.t += 500;
            super::roam_redial::tick(&mut self.pair.nodes[1].node).await;
            self.settle().await;
        }
    }

    /// The emulated A redials B from a new address on transport `tid`: a
    /// fresh msg1, B's msg2 read, and the first frame under it, which proves
    /// the redial. Whether B answered.
    pub(super) async fn redial(&mut self, tid: TransportId) -> bool {
        self.settle().await;
        self.held = self.dialer.take();
        self.to_held.clear();
        let (at, rx) = super::spanning_tree::loopback_tap(tid);
        self.taps.push(rx);
        self.at = Some((tid, at));
        self.sidx += 1;
        let (dialer, msg1) = Dialer::new(
            &self.pair.nodes[0].node,
            &self.pair.nodes[1].node,
            self.sidx,
        );
        let (tid, at) = self.at.clone().unwrap();
        let packet = ReceivedPacket::with_timestamp(tid, at, msg1, Node::now_ms());
        self.b().process_packet(packet).await;
        let replies = self.settle().await;
        let Some(msg2) = replies
            .iter()
            .find(|p| super::roam_redial::phase(p) == Some(crate::proto::fmp::wire::PHASE_MSG2))
        else {
            self.dialer = None;
            return false;
        };
        let mut dialer = dialer;
        dialer.answered(&msg2.data);
        let frame = dialer.frame();
        self.dialer = Some(dialer);
        self.proved = self.deliver(frame).await;
        if self.pair.b_holds_a() {
            self.held_tid = tid;
        }
        true
    }

    /// A fresh dial of B by the emulated A from a new address on transport
    /// `tid`, for a test that hands B its packets itself: the msg1, the
    /// address, what B sends there, and the dialer.
    pub(super) fn fresh(
        &mut self,
        tid: TransportId,
    ) -> (
        Vec<u8>,
        TransportAddr,
        tokio::sync::mpsc::UnboundedReceiver<ReceivedPacket>,
        Dialer,
    ) {
        let (at, rx) = super::spanning_tree::loopback_tap(tid);
        self.sidx += 1;
        let (dialer, msg1) = Dialer::new(
            &self.pair.nodes[0].node,
            &self.pair.nodes[1].node,
            self.sidx,
        );
        (msg1, at, rx, dialer)
    }

    /// The emulated A redials B from a new address on transport `tid`, then
    /// proves the redial by its first frame under it sent from the address B
    /// holds it at, as a peer that moved onto the redial's session without
    /// moving address does: B adopts the redial onto the held link. The
    /// emulated A then sends from the held address under the redial's
    /// session. Whether B answered.
    async fn adopt(&mut self, tid: TransportId) -> bool {
        self.settle().await;
        let (held_tid, held_at) = self.at.clone().expect("the emulated A holds a link");
        let (at, rx) = super::spanning_tree::loopback_tap(tid);
        self.taps.push(rx);
        self.sidx += 1;
        let (mut dialer, msg1) = Dialer::new(
            &self.pair.nodes[0].node,
            &self.pair.nodes[1].node,
            self.sidx,
        );
        let packet = ReceivedPacket::with_timestamp(tid, at, msg1, Node::now_ms());
        self.b().process_packet(packet).await;
        let replies = self.settle().await;
        let Some(msg2) = replies
            .iter()
            .find(|p| super::roam_redial::phase(p) == Some(crate::proto::fmp::wire::PHASE_MSG2))
        else {
            self.taps.pop();
            return false;
        };
        dialer.answered(&msg2.data);
        let frame = dialer.frame();
        // The new address is given up: B's replies go to the held one.
        self.taps.pop();
        self.dialer = Some(dialer);
        self.proved = self.deliver_from(held_tid, held_at, frame).await;
        true
    }

    /// A session datagram from A to B whose end-to-end frame B cannot read.
    fn unreadable_datagram(&mut self) -> Vec<u8> {
        use crate::proto::fsp::wire::{build_fsp_encrypted, build_fsp_header};
        self.counter += 1;
        let header = build_fsp_header(self.counter, 0, 32);
        let fsp = build_fsp_encrypted(&header, &[0xA5; 48]);
        crate::proto::link::SessionDatagram::new(self.pair.a_addr(), self.pair.b_addr(), fsp)
            .encode()
    }

    /// One end-to-end session frame from the emulated A that B cannot read,
    /// over the emulated A's own link.
    async fn unreadable(&mut self) {
        let datagram = self.unreadable_datagram();
        let frame = self
            .dialer
            .as_mut()
            .expect("the emulated A holds a link")
            .link(&datagram);
        self.deliver(frame).await;
    }

    /// B opens an end-to-end session to A unless it holds one opening
    /// already; the emulated A never answers it.
    async fn hold_opening(&mut self) {
        let a = self.pair.a_addr();
        let a_key = self.pair.nodes[0].node.identity().pubkey_full();
        self.b()
            .initiate_session(a, a_key)
            .await
            .expect("precondition: B opens a session to A");
        self.settle().await;
        assert!(
            self.b()
                .sessions
                .get(&a)
                .is_some_and(|s| !s.is_established()),
            "precondition: B's session to A is not established"
        );
    }

    /// One end-to-end session frame claiming A as its source that B cannot
    /// read, relayed over T's link.
    async fn relayed(&mut self) {
        let datagram = self.unreadable_datagram();
        let t = self.transit.as_mut().expect("T has joined");
        let frame = t.dialer.link(&datagram);
        let (tid, at) = t.at.clone();
        self.deliver_from(tid, at, frame).await;
    }

    /// A link heartbeat from the emulated A, and no session frame.
    async fn heartbeat(&mut self) {
        let frame = self.dialer.as_mut().expect("a link").frame();
        self.deliver(frame).await;
    }

    /// `secs` seconds with the emulated A sending what `talk` says once a
    /// second.
    pub(super) async fn talk(&mut self, secs: u64, talk: Talk) {
        for s in 0..secs {
            match talk {
                Talk::Unreadable => self.unreadable().await,
                Talk::UnreadableOpening => {
                    self.hold_opening().await;
                    self.unreadable().await;
                }
                Talk::FirstOnly if s == 0 => self.unreadable().await,
                Talk::FirstOnly | Talk::Heartbeats => self.heartbeat().await,
                Talk::Relayed => {
                    self.heartbeat().await;
                    self.relayed().await;
                }
            }
            self.run(1).await;
        }
    }

    /// `rounds` redials `every` seconds apart, each from a new address on
    /// the transport `hop` picks against the one B holds A on, each
    /// followed by `talk`; stops at the first redial B does not answer, or
    /// once B no longer holds A. The redials answered.
    pub(super) async fn rounds(
        &mut self,
        rounds: usize,
        every: u64,
        talk: Talk,
        hop: Hop,
    ) -> usize {
        let t1 = self.pair.nodes[1].transport_id;
        let mut answered = 0;
        for _ in 0..rounds {
            let tid = match hop {
                Hop::Alternate if self.held_tid == t1 => t2(),
                Hop::Alternate => t1,
                Hop::Stay => self.held_tid,
            };
            if !self.redial(tid).await {
                break;
            }
            answered += 1;
            if !self.pair.b_holds_a() {
                break;
            }
            self.talk(every, talk).await;
        }
        answered
    }
}

/// What the emulated A sends between its redials.
#[derive(Clone, Copy, Debug)]
pub(super) enum Talk {
    /// A session frame B cannot read, once a second.
    Unreadable,
    /// The same, with B holding a session to A it has opened and A has not
    /// answered as each frame arrives.
    UnreadableOpening,
    /// One such frame just after the swap, then heartbeats only.
    FirstOnly,
    /// Heartbeats only, no session frame.
    Heartbeats,
    /// Heartbeats over A's own link, and once a second a session frame
    /// claiming A that B cannot read, relayed by T.
    Relayed,
}

use super::dialer::Dialer;

/// The loop: three redial swaps run, each interval after the first with
/// A's session frames unreadable, and the fourth proof is refused: A is
/// disconnected and barred, told so by a Disconnect on the refused redial's
/// leg and one on the link B held it on, and B's end-to-end session to it
/// is closed. Its next msg1 draws no
/// msg2, and B's own dial to it is refused with the time the bar has left.
#[tokio::test]
async fn a_peer_whose_redials_replace_its_peering_with_its_session_traffic_unreadable_is_disconnected_and_refused_at_the_fourth()
 {
    let mut l = Looping::new(false, Multipath::Off).await;
    let a = l.pair.a_addr();
    let a_key = l.pair.nodes[0].node.identity().pubkey_full();
    let was = counters(&l.pair);
    l.rounds(3, 20, Talk::Unreadable, Hop::Alternate).await;
    let opened = l.b().initiate_session(a, a_key).await;
    l.settle().await;
    assert!(
        opened.is_ok() && l.b().sessions.contains_key(&a),
        "precondition: B holds a session to A before the trip: {opened:?}"
    );
    l.rounds(1, 20, Talk::Unreadable, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 3
            && r.redial_loops == 1
            && r.split_loops == 1
            && r.alternating_loops == 0,
        "defect: three swaps run and the fourth is refused as a split loop: {r:?}"
    );
    assert!(
        !l.pair.b_holds_a() && !l.b().sessions.contains_key(&a),
        "defect: the barred peer is disconnected and its session closed"
    );
    assert_eq!(
        l.leg_disconnects(),
        1,
        "defect: the trip sends a Disconnect on the refused redial's leg"
    );
    assert_eq!(
        l.held_disconnects(),
        1,
        "defect: the trip sends a Disconnect on the link B held A on"
    );
    let barred = counters(&l.pair).barred;
    assert!(
        !l.redial(t2()).await,
        "defect: a barred peer's msg1 draws no msg2"
    );
    assert!(counters(&l.pair).barred > barred, "the refusal is counted");
    let tid = l.pair.nodes[1].transport_id;
    let a_at = l.pair.nodes[0].addr.clone();
    let id = PeerIdentity::from_pubkey_full(l.pair.nodes[0].node.identity().pubkey_full());
    let dial = l.b().initiate_connection(tid, a_at, id).await;
    assert!(
        matches!(&dial, Err(NodeError::AccessDenied(m)) if m.contains("barred after a redial loop for")),
        "defect: B's own dial to a barred peer is refused: {dial:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// The loop again, with B holding a session to A that A has not answered
/// for the whole run: a frame that arrives before the session is established
/// is as unreadable as one of an unknown session, and counts toward the
/// split.
#[tokio::test]
async fn a_peer_whose_session_frames_reach_a_session_not_yet_established_after_each_redial_swap_is_barred_at_the_fourth()
 {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    let session = |l: &Looping| {
        let s = l.pair.nodes[1].node.sessions.stats().snapshot(0);
        (s.bad_state, s.unknown_session)
    };
    let (unanswered, unknown) = session(&l);
    l.rounds(3, 20, Talk::UnreadableOpening, Hop::Alternate)
        .await;
    assert_eq!(
        session(&l),
        (unanswered + 60, unknown),
        "precondition: every frame met B's unanswered session"
    );
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 3 && l.pair.b_holds_a(),
        "precondition: three swaps ran: {r:?}"
    );
    l.rounds(1, 20, Talk::UnreadableOpening, Hop::Alternate)
        .await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 3
            && r.redial_loops == 1
            && r.split_loops == 1
            && r.alternating_loops == 0
            && !l.pair.b_holds_a(),
        "defect: the fourth swap is refused as a split loop: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// A configured peer barred after a redial loop keeps its reconnect, which
/// is not dialled while the bar runs, and is dialled once it ends.
#[tokio::test]
async fn a_configured_peer_barred_after_a_redial_loop_is_dialled_again_only_after_the_bar_ends() {
    let mut l = Looping::new(true, Multipath::Off).await;
    l.rounds(4, 20, Talk::Unreadable, Hop::Alternate).await;
    let a = l.pair.a_addr();
    assert!(
        !l.pair.b_holds_a() && counters(&l.pair).redial_loops == 1,
        "precondition: A is barred"
    );
    assert!(
        l.b().peering.reconciler.retry_state(&a).is_some(),
        "defect: the configured peer's reconnect is kept"
    );
    l.b_dials = 0;
    let refused = counters(&l.pair).barred;
    l.run(120).await;
    assert!(
        l.b_dials == 0 && counters(&l.pair).barred == refused,
        "defect: B tries no dial of a barred peer while its bar runs: {} msg1s, {} refused",
        l.b_dials,
        counters(&l.pair).barred - refused
    );
    crate::time::advance(std::time::Duration::from_secs(30 * 60));
    crate::time::step_wall(30 * 60 * 1000);
    l.run(5).await;
    assert!(l.b_dials >= 1, "defect: B dials the peer once its bar ends");
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// A barred peer's msg1 is answered again once the bar lapses.
#[tokio::test]
async fn a_barred_peer_connects_again_after_the_bar_lapses() {
    let mut l = Looping::new(false, Multipath::Off).await;
    l.rounds(4, 20, Talk::Unreadable, Hop::Alternate).await;
    assert!(!l.pair.b_holds_a(), "precondition: A is barred");
    crate::time::advance(std::time::Duration::from_secs(30 * 60));
    crate::time::step_wall(30 * 60 * 1000);
    l.run(1).await;
    assert!(
        l.redial(t2()).await && l.pair.b_holds_a(),
        "defect: the peer connects again after its bar"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// The operator's unbar lets a barred peer connect again at once.
#[tokio::test]
async fn unbar_lets_a_barred_peer_connect_again() {
    let mut l = Looping::new(false, Multipath::Off).await;
    l.rounds(4, 20, Talk::Unreadable, Hop::Alternate).await;
    assert!(!l.pair.b_holds_a(), "precondition: A is barred");
    let npub = l.pair.nodes[0].node.npub();
    assert!(l.b().api_unbar(&npub).is_ok(), "the unbar runs");
    assert!(
        l.redial(t2()).await && l.pair.b_holds_a(),
        "defect: the peer connects again after the unbar"
    );
    assert!(
        l.b().api_unbar(&npub).is_err(),
        "a second unbar finds no bar"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// Split redial swaps eleven minutes apart never join one chain.
#[tokio::test]
async fn redial_swaps_eleven_minutes_apart_with_unreadable_traffic_never_bar() {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    l.rounds(5, 11 * 60, Talk::Unreadable, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 5 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: swaps past the loop window never bar: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// Redial swaps 20 s apart on the transport B holds A on, from a new
/// address each time, with no session frame between them never bar:
/// nothing was unreadable, and no swap moved A onto another transport.
#[tokio::test]
async fn redial_swaps_on_one_transport_with_no_session_traffic_never_bar() {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    l.rounds(6, 20, Talk::Heartbeats, Hop::Stay).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 6 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: swaps on one transport with no session traffic never bar: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// Unreadable session frames claiming A as their source, relayed by a
/// transit peer while A's redials swap every 20 s on one transport, never
/// bar A: only a frame over A's own link shows a split, and a transit node
/// could forge any other. B counts them as relayed, not as A's.
#[tokio::test]
async fn unreadable_frames_claiming_a_peer_relayed_by_a_transit_peer_while_its_redials_swap_on_one_transport_never_bar_it()
 {
    let mut l = Looping::new(false, Multipath::Off).await;
    l.join_transit().await;
    let was = counters(&l.pair);
    l.rounds(6, 20, Talk::Relayed, Hop::Stay).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 6 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: frames a transit peer relays never bar the peer they claim: {r:?}"
    );
    let a = l.pair.a_addr();
    let seen = l.b().get_peer(&a).map(|p| p.session_seen());
    assert!(
        seen.is_some_and(|(s, relayed)| s.unreadable == 0 && relayed >= 1),
        "defect: B counts the relayed frames as relayed, not as A's: {seen:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// A peer whose only session frame after each redial swap on one transport
/// reaches B before the session could have healed, inside the grace, as a
/// master peer's frames sealed under its old keys do, is never barred.
#[tokio::test]
async fn a_peer_whose_only_frames_after_each_redial_swap_on_one_transport_precede_the_session_heal_is_never_barred()
 {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    l.rounds(6, 20, Talk::FirstOnly, Hop::Stay).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 6 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: frames inside the grace show no split: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// A master peer failing over between B's transports every 20 s with its
/// own traffic, five times, is never barred: each swap heals, and five
/// alternating swaps do not reach the alternating trip.
#[tokio::test]
async fn a_master_peer_failing_over_five_times_every_twenty_seconds_with_its_own_traffic_is_never_barred()
 {
    for a_smaller in [true, false] {
        let (intervals, r) = failovers(a_smaller, 0, 5, 20, None).await;
        assert!(
            r.redials_proven == 5 && r.redial_loops == 0,
            "defect: a healing failover never bars, a_smaller {a_smaller}: {intervals:?} {r:?}"
        );
    }
}

/// A master peer failing over between B's transports a sixth time within
/// ten minutes is barred at that sixth swap even though its own traffic is
/// read after each: the alternating trigger reads no session traffic (the
/// rule deliberately accepts barring a link that really
/// flaps this fast).
#[tokio::test]
async fn a_master_peer_failing_over_between_transports_a_sixth_time_within_ten_minutes_is_barred_even_with_its_own_traffic()
 {
    for a_smaller in [true, false] {
        let (intervals, r) = failovers(a_smaller, 0, 6, 20, None).await;
        assert!(
            r.redials_proven == 5
                && r.redial_loops == 1
                && r.alternating_loops == 1
                && r.split_loops == 0,
            "defect: the sixth alternating failover is refused as an alternating loop, a_smaller {a_smaller}: {intervals:?} {r:?}"
        );
    }
}

/// A's interface goes and comes back at a new address, so A withdraws B
/// and redials it from that address.
async fn detach(pair: &mut Pair) {
    let tid = pair.nodes[0].transport_id;
    pair.nodes[0].node.path_presence(tid, false).await;
    pair.move_a(super::roam_redial::OldAddr::Blackhole);
    pair.nodes[0].node.path_presence(tid, true).await;
    pair.note();
    pair.pump().await;
}

/// A master peer failing over every 20 s with its own traffic read, and one
/// frame B cannot read 8 s after each swap, past the grace, is never
/// barred: an interval with any readable frame shows no split, however late
/// its unreadable one came. Five failovers, so the alternating trigger is
/// not reached.
#[tokio::test]
async fn a_master_peer_whose_five_failovers_bring_readable_traffic_and_a_late_unreadable_frame_is_never_barred()
 {
    let grace = Params::default().splitgrace;
    for a_smaller in [true, false] {
        let (intervals, r) = failovers(a_smaller, 0, 5, 20, Some(8)).await;
        assert!(
            r.redials_proven == 5 && r.redial_loops == 0,
            "defect: readable traffic in an interval keeps it from showing a split, a_smaller {a_smaller}: {intervals:?} {r:?}"
        );
        assert!(
            intervals.iter().all(|i| i.proven == 1
                && i.late.is_some_and(|s| s.readable >= 1
                    && s.unreadable >= 1
                    && s.lastbad.is_some_and(|d| d >= grace))),
            "each interval had readable traffic and an unreadable frame past the grace, a_smaller {a_smaller}: {intervals:?}"
        );
    }
}

/// A master peer that roams by detach every 20 s, talking throughout, is
/// never barred, and its traffic is read after each swap. Its redials come
/// from a new address on the transport B holds it on, so no swap
/// alternates.
#[tokio::test]
async fn a_master_peer_that_roams_by_detach_every_twenty_seconds_with_its_own_traffic_is_never_barred()
 {
    for a_smaller in [true, false] {
        let (mut pair, _, _) = talking_pair(a_smaller).await;
        let was = counters(&pair);
        let b_key = pair.nodes[1].node.identity().pubkey_full();
        let b = pair.b_addr();
        let mut read = Vec::new();
        for _ in 0..6 {
            if !pair.b_holds_a() {
                break;
            }
            detach(&mut pair).await;
            // A's withdrawal closed its side of the session: it opens one
            // again to talk.
            a_talks(&mut pair, 6).await;
            let _ = pair.nodes[0].node.initiate_session(b, b_key).await;
            a_talks(&mut pair, 14).await;
            read.push(b_seen(&pair).map(|s| s.readable));
        }
        let r = since(&counters(&pair), &was);
        assert!(
            r.redials_proven == 6 && r.redial_loops == 0,
            "defect: a roaming peer is never barred, a_smaller {a_smaller}: {r:?} {read:?}"
        );
        assert!(
            read.iter().all(|n| n.is_some_and(|n| n >= 1)),
            "A's traffic is read after each swap, a_smaller {a_smaller}: {read:?}"
        );
        cleanup_nodes(&mut pair.nodes).await;
    }
}

/// A msg2 answering this node's own dial of a peer barred while the dial
/// was in flight is refused as a barred peer's, not as a refused restart,
/// and the dial goes with it.
#[tokio::test]
async fn a_msg2_answering_our_dial_of_a_peer_barred_while_the_dial_was_in_flight_is_refused_as_barred()
 {
    let mut nodes = vec![make_test_node().await, make_test_node().await];
    let a = *nodes[0].node.node_addr();
    let id = PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
    let (tid, a_at) = (nodes[1].transport_id, nodes[0].addr.clone());
    nodes[1]
        .node
        .initiate_connection(tid, a_at, id)
        .await
        .expect("precondition: B dials A");
    while let Ok(p) = nodes[0].packet_rx.try_recv() {
        nodes[0].node.process_packet(p).await;
    }
    nodes[1].node.bar_for_test(a);
    let was = nodes[1].node.stats().handshake.snapshot();
    let mut msg2s = 0;
    while let Ok(p) = nodes[1].packet_rx.try_recv() {
        if super::roam_redial::phase(&p) == Some(crate::proto::fmp::wire::PHASE_MSG2) {
            msg2s += 1;
        }
        nodes[1].node.process_packet(p).await;
    }
    let r = since(&nodes[1].node.stats().handshake.snapshot(), &was);
    assert_eq!(msg2s, 1, "precondition: A's msg2 reached B");
    assert!(
        r.barred == 1 && r.bad_state == 0,
        "defect: the msg2 is refused as a barred peer's: {r:?}"
    );
    assert!(
        nodes[1].node.get_peer(&a).is_none() && nodes[1].node.peers.handshakes().is_empty(),
        "defect: the dial goes with the refusal"
    );
    cleanup_nodes(&mut nodes).await;
}

/// The field shape of the alternating loop, with B at `multipath`: an
/// emulated A that redials every 20 s, each time from the transport B does
/// not hold it on, and sends no session frame at all. Five swaps run and
/// the sixth proof is refused: A is disconnected and barred as an
/// alternating loop, told so on the refused redial's leg and on the link B
/// held it on, and B's end-to-end session to it is closed. Its next msg1
/// draws no msg2, and B's own dial to it is refused.
async fn alternating_loop_is_barred_at_the_sixth(multipath: Multipath) {
    let mut l = Looping::new(false, multipath).await;
    let a = l.pair.a_addr();
    let a_key = l.pair.nodes[0].node.identity().pubkey_full();
    let was = counters(&l.pair);
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let opened = l.b().initiate_session(a, a_key).await;
    l.settle().await;
    let r = since(&counters(&l.pair), &was);
    let seen = b_seen(&l.pair);
    assert!(
        r.redials_proven == 5
            && l.pair.b_holds_a()
            && seen.is_some_and(|s| s.readable == 0 && s.unreadable == 0)
            && opened.is_ok()
            && l.b().sessions.contains_key(&a),
        "precondition: five alternating swaps ran with no session traffic, and B holds a session to A: {r:?} {seen:?} {opened:?}"
    );
    let (logs, guard) = crate::testutil::capture_logs_scoped();
    l.rounds(1, 20, Talk::Heartbeats, Hop::Alternate).await;
    drop(guard);
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 5
            && r.redial_loops == 1
            && r.alternating_loops == 1
            && r.split_loops == 0,
        "defect: five alternating swaps run and the sixth is refused as an alternating loop: {r:?}"
    );
    assert!(
        !l.pair.b_holds_a() && !l.b().sessions.contains_key(&a),
        "defect: the barred peer is disconnected and its session closed"
    );
    assert_eq!(
        l.leg_disconnects(),
        1,
        "defect: the trip sends a Disconnect on the refused redial's leg"
    );
    assert_eq!(
        l.held_disconnects(),
        1,
        "defect: the trip sends a Disconnect on the link B held A on"
    );
    let lines =
        logs.lines_with("Redial loop detected: disconnected the peer and refusing its connections");
    assert!(
        lines.len() == 1 && lines[0].contains("rule=alternating-transports"),
        "defect: the trip's line names the alternating rule: {lines:?}"
    );
    let barred = counters(&l.pair).barred;
    assert!(
        !l.redial(t2()).await,
        "defect: a barred peer's msg1 draws no msg2"
    );
    assert!(
        counters(&l.pair).barred > barred,
        "defect: the refusal is counted"
    );
    let tid = l.pair.nodes[1].transport_id;
    let a_at = l.pair.nodes[0].addr.clone();
    let id = PeerIdentity::from_pubkey_full(l.pair.nodes[0].node.identity().pubkey_full());
    let dial = l.b().initiate_connection(tid, a_at, id).await;
    assert!(
        matches!(&dial, Err(NodeError::AccessDenied(m)) if m.contains("barred after a redial loop for")),
        "defect: B's own dial to a barred peer is refused: {dial:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

#[tokio::test]
async fn a_peer_whose_redials_alternate_transports_every_twenty_seconds_with_no_session_traffic_is_disconnected_and_barred_at_the_sixth()
 {
    alternating_loop_is_barred_at_the_sixth(Multipath::Off).await;
}

#[tokio::test]
async fn a_peer_whose_redials_alternate_transports_every_twenty_seconds_with_no_session_traffic_is_disconnected_and_barred_at_the_sixth_with_multipath_on_at_b()
 {
    alternating_loop_is_barred_at_the_sixth(Multipath::BOnly).await;
}

/// Five redial swaps alternating B's transports every 20 s, with no session
/// traffic, with B at `multipath`: none bars.
async fn five_alternating_swaps_never_bar(multipath: Multipath) {
    let mut l = Looping::new(false, multipath).await;
    let was = counters(&l.pair);
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 5 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: five alternating swaps never bar: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

#[tokio::test]
async fn five_redial_swaps_alternating_transports_every_twenty_seconds_never_bar() {
    five_alternating_swaps_never_bar(Multipath::Off).await;
}

#[tokio::test]
async fn five_redial_swaps_alternating_transports_every_twenty_seconds_never_bar_with_multipath_on_at_b()
 {
    five_alternating_swaps_never_bar(Multipath::BOnly).await;
}

/// A redial swap on the transport B holds A on, between alternating ones,
/// starts the alternating count again: five more alternating swaps run, and
/// only the sixth after it bars.
#[tokio::test]
async fn a_same_transport_redial_swap_between_alternating_ones_starts_the_count_again() {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 5 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "precondition: five alternating swaps ran: {r:?}"
    );
    l.rounds(1, 20, Talk::Heartbeats, Hop::Stay).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 6 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: the swap on the held transport runs and does not count as the sixth alternating one: {r:?}"
    );
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 11 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: five alternating swaps after the same-transport one run: {r:?}"
    );
    l.rounds(1, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 11 && r.alternating_loops == 1 && !l.pair.b_holds_a(),
        "defect: the sixth alternating swap after the same-transport one bars: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// A redial adopted onto the held link, between alternating swaps, starts
/// the alternating count again: five more alternating swaps run.
#[tokio::test]
async fn a_redial_adopted_onto_the_held_link_between_alternating_swaps_starts_the_count_again() {
    let mut l = Looping::new(false, Multipath::Off).await;
    let t1 = l.pair.nodes[1].transport_id;
    let was = counters(&l.pair);
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 5 && l.pair.b_holds_a(),
        "precondition: five alternating swaps ran: {r:?}"
    );
    let away = if l.held_tid == t1 { t2() } else { t1 };
    let answered = l.adopt(away).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        answered && r.redials_adopted == 1 && r.redials_proven == 5 && l.pair.b_holds_a(),
        "precondition: the redial was adopted onto the held link: {r:?}"
    );
    l.talk(20, Talk::Heartbeats).await;
    l.rounds(5, 20, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 10 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: five alternating swaps after the adoption run: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}

/// Alternating redial swaps eleven minutes apart never join one chain.
#[tokio::test]
async fn alternating_redial_swaps_eleven_minutes_apart_never_bar() {
    let mut l = Looping::new(false, Multipath::Off).await;
    let was = counters(&l.pair);
    l.rounds(6, 11 * 60, Talk::Heartbeats, Hop::Alternate).await;
    let r = since(&counters(&l.pair), &was);
    assert!(
        r.redials_proven == 6 && r.redial_loops == 0 && l.pair.b_holds_a(),
        "defect: alternating swaps past the loop window never bar: {r:?}"
    );
    cleanup_nodes(&mut l.pair.nodes).await;
}
