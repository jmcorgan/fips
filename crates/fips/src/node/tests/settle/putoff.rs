//! Two msg1s of one peer that arrive close together, on real nodes over
//! paths with a delay: what the answering node does with the second while it
//! cannot tell which of its answers the peer read.
//!
//! The dialer (node 0) reaches the answering node (node 1) over one or two
//! [`Path`]s, each a pair of loopback addresses the test taps, so it knows
//! which path carried a packet, delays it, or loses it in one direction. The
//! test clock is frozen and moved only by the rig ([`Rig::run`]), from one
//! packet's arrival or one second's tick to the next, with both nodes'
//! receive-loop timers run at each tick. No timer is shortened, so a dialer
//! resends its msg1 at 1, 3, 7 and 15 s as it does in service.
//!
//! The rules tested here, with the parameters they read:
//!
//! - a msg1 the unheard floor refused is put off, and a resend of it from
//!   the same pair is judged again 2.5 s after that refusal while the
//!   peering is still unheard, and is a copy once it is heard
//!   (`settle::params::Params::putoff`);
//! - an unheard peering replaced by a msg1 of its own dial is not counted as
//!   a silent session;
//! - a redial or a restart that meets a younger one pending is put off in the
//!   same way, its wait counted from its own first refusal
//!   (`settle::gates::Gates::slot`).

use super::super::crossed_dial::hand;
use super::super::establish_chartests::craft_msg1_wire;
use super::super::rekey_parity::{age_link, rekey_config};
use super::super::roam_redial::{phase, since, tick};
use super::super::spanning_tree::{
    LOOPBACK_REGISTRY, TestNode, cleanup_nodes, initiate_handshake, node_as, ordered_ids,
    restarted_node,
};
use super::super::*;
use super::{AGED, alias, heartbeat_reaches, indices, one_session, quiet, tap, with_path};
use crate::node::stats::HandshakeStatsSnapshot;
use crate::proto::fmp::wire::{PHASE_MSG1, PHASE_MSG2};
use crate::proto::link::LinkMessageType;
use crate::transport::TransportHandle;
use crate::transport::loopback::LoopbackTransport;
use fips_core::transport::TransportId;
use std::collections::BTreeMap;
use tokio::sync::mpsc::UnboundedReceiver;

/// The dialer's index.
const D: usize = 0;
/// The answering node's index.
const P: usize = 1;
/// The rekey interval of every node here, in seconds: longer than any run, so
/// a link aged past the floor a msg1 is judged by ([`AGED`]) starts no rekey
/// of its own, and the only msg1s are those a test sends.
const QUIET: u64 = 3_600;

/// One path between the two nodes, and how long it takes each way; a
/// direction with no delay given loses what is sent on it.
struct Path {
    tid: TransportId,
    /// The answering node's address on it, which the dialer dials.
    at: TransportAddr,
    /// The dialer's address on it, as the answering node sees it.
    from: TransportAddr,
    there: Option<u64>,
    back: Option<u64>,
    rx_at: UnboundedReceiver<ReceivedPacket>,
    rx_from: UnboundedReceiver<ReceivedPacket>,
}

/// A packet that reached a node, kept for the test to read.
struct Seen {
    at: u64,
    node: usize,
    path: usize,
    phase: Option<u8>,
    data: Vec<u8>,
}

/// Two nodes, the paths between them and what is on its way.
struct Rig {
    nodes: Vec<TestNode>,
    paths: Vec<Path>,
    /// Milliseconds since the rig was built.
    t: u64,
    /// Packets on their way, by arrival and then by order sent: the node,
    /// the path and the packet.
    flight: BTreeMap<(u64, u64), (usize, usize, ReceivedPacket)>,
    sent: u64,
    seen: Vec<Seen>,
    /// Every link the answering node has held the dialer on, in order.
    held: Vec<LinkId>,
}

/// The shape of a rig: multipath, which node address is the larger, the
/// transports the two paths are on, and each path's delay each way.
#[derive(Clone, Copy)]
struct Shape {
    on: bool,
    larger: bool,
    /// Both paths on one transport, as an IPv4 and an IPv6 address of one
    /// UDP socket are.
    shared: bool,
    delay: [(Option<u64>, Option<u64>); 2],
}

/// Two paths of `ms` each way, on two transports, the dialer the smaller
/// node.
fn both(on: bool, ms: u64) -> Shape {
    Shape {
        on,
        larger: false,
        shared: false,
        delay: [(Some(ms), Some(ms)); 2],
    }
}

impl Rig {
    async fn new(shape: Shape) -> Rig {
        crate::time::freeze();
        let (d_id, p_id) = ordered_ids(!shape.larger, Identity::generate);
        let config = || with_path(rekey_config(QUIET), shape.on);
        let mut nodes = vec![
            node_as(d_id, config(), 1280).await,
            node_as(p_id, config(), 1280).await,
        ];
        for tn in nodes.iter_mut() {
            tn.node.supervisor.force(crate::node::NodeState::Running);
        }
        let first = nodes[D].transport_id;
        let other = TransportId::new(2);
        if !shape.shared {
            for tn in nodes.iter_mut() {
                let (addr, _rx) = tap(other);
                let lo = LoopbackTransport::new(other, addr, LOOPBACK_REGISTRY.clone());
                tn.node
                    .runtime
                    .transports
                    .insert(other, TransportHandle::Loopback(lo));
            }
        }
        let paths = shape
            .delay
            .iter()
            .enumerate()
            .map(|(i, &(there, back))| {
                let tid = if i == 0 || shape.shared { first } else { other };
                let (at, rx_at) = tap(tid);
                let (from, rx_from) = tap(tid);
                Path {
                    tid,
                    at,
                    from,
                    there,
                    back,
                    rx_at,
                    rx_from,
                }
            })
            .collect();
        Rig {
            nodes,
            paths,
            t: 0,
            flight: BTreeMap::new(),
            sent: 0,
            seen: Vec::new(),
            held: Vec::new(),
        }
    }

    fn addr(&self, n: usize) -> NodeAddr {
        *self.nodes[n].node.node_addr()
    }

    /// Put what the nodes sent on its way, lose what its path loses, and
    /// note the link the answering node holds the dialer on.
    fn collect(&mut self) {
        for (i, path) in self.paths.iter_mut().enumerate() {
            let ways = [
                (P, &mut path.rx_at, path.there, &path.from),
                (D, &mut path.rx_from, path.back, &path.at),
            ];
            for (to, rx, delay, source) in ways {
                while let Ok(mut packet) = rx.try_recv() {
                    let Some(ms) = delay else { continue };
                    packet.remote_addr = source.clone();
                    packet.transport_id = path.tid;
                    self.sent += 1;
                    self.flight
                        .insert((self.t + ms, self.sent), (to, i, packet));
                }
            }
        }
        let d = self.addr(D);
        if let Some(link) = self.nodes[P].node.get_peer(&d).map(|p| p.link_id())
            && self.held.last() != Some(&link)
        {
            self.held.push(link);
        }
    }

    /// Move the clocks to `to`.
    fn clock(&mut self, to: u64) {
        crate::time::advance(Duration::from_millis(to - self.t));
        crate::time::step_wall((to - self.t) as i64);
        self.t = to;
    }

    /// Run for `ms`: every packet handed over at its arrival, and every
    /// node's timers at each whole second.
    async fn run(&mut self, ms: u64) {
        let end = self.t + ms;
        loop {
            self.collect();
            let ticks = (self.t / 1_000 + 1) * 1_000;
            let due = self.flight.keys().next().map(|(at, _)| *at);
            let next = due.map_or(ticks, |at| at.min(ticks));
            if next > end {
                self.clock(end);
                return;
            }
            self.clock(next);
            if due == Some(next) {
                let (_, (to, path, mut packet)) = self.flight.pop_first().expect("a packet is due");
                packet.timestamp_ms = Node::now_ms();
                self.seen.push(Seen {
                    at: self.t,
                    node: to,
                    path,
                    phase: phase(&packet),
                    data: packet.data.clone(),
                });
                hand_over(&mut self.nodes[to].node, packet).await;
            } else {
                for tn in self.nodes.iter_mut() {
                    tick(&mut tn.node).await;
                }
            }
        }
    }

    /// The dialer dials the answering node at each path of `paths`, in one
    /// pass, as a node dials a peer's configured addresses.
    async fn dial(&mut self, paths: &[usize]) {
        let id = PeerIdentity::from_pubkey_full(self.nodes[P].node.identity().pubkey_full());
        for &i in paths {
            let (tid, at) = (self.paths[i].tid, self.paths[i].at.clone());
            self.nodes[D]
                .node
                .initiate_connection(tid, at, id)
                .await
                .expect("precondition: the dial starts");
        }
    }

    /// Link the pair over the first path, prove the second on the same link,
    /// and age the link so both ends could rekey it.
    async fn aged_on_both(&mut self) {
        self.dial(&[0]).await;
        self.run(2_000).await;
        let (d, p) = (self.addr(D), self.addr(P));
        let (tid, at) = (self.paths[1].tid, self.paths[1].at.clone());
        self.nodes[D].node.offer_path(&p, tid, at).await;
        self.run(5_000).await;
        assert!(
            self.nodes[P].node.get_peer(&d).is_some_and(|peer| matches!(
                peer.path_match(tid, &self.paths[1].from),
                fips_core::proto::path::Match::Proven { .. }
            )),
            "precondition: the answering node's link holds the second path proven"
        );
        assert!(self.works().await, "precondition: the pair is linked");
        age_link(&mut self.nodes, D, P, AGED);
    }

    /// Hand the answering node `data` as a msg1 from `from`, an address of
    /// no path, on the first path's transport.
    async fn play(&mut self, from: &TransportAddr, data: &[u8]) {
        let packet = ReceivedPacket::with_timestamp(
            self.paths[0].tid,
            from.clone(),
            data.to_vec(),
            Node::now_ms(),
        );
        hand(&mut self.nodes[P].node, packet).await;
        self.collect();
    }

    /// A capture of a msg1 of the dialer's identity at `epoch`: genuine, its
    /// handshake state dropped, so no frame can follow it.
    fn capture(&self, epoch: [u8; 8], sidx: u32) -> Vec<u8> {
        craft_msg1_wire(
            &self.nodes[P].node,
            self.nodes[D].node.identity(),
            epoch,
            SessionIndex::new(sidx),
            Node::now_ms(),
        )
    }

    /// Both ends drop the other and what is on its way is lost.
    fn part(&mut self) {
        let (d, p) = (self.addr(D), self.addr(P));
        self.nodes[D].node.remove_active_peer(&p);
        self.nodes[P].node.remove_active_peer(&d);
        self.collect();
        self.flight.clear();
    }

    /// Replace the dialer by a new run of it: its identity and addresses, a
    /// new startup epoch and no peers. What is on its way is lost.
    fn restart_dialer(&mut self) {
        self.collect();
        self.flight.clear();
        let config = self.nodes[D].node.config().clone();
        let mut node = restarted_node(&self.nodes[D], config);
        node.node.supervisor.force(crate::node::NodeState::Running);
        let tid = node.transport_id;
        for path in self.paths.iter().filter(|p| p.tid != tid) {
            let lo = LoopbackTransport::new(path.tid, path.from.clone(), LOOPBACK_REGISTRY.clone());
            node.node
                .runtime
                .transports
                .insert(path.tid, TransportHandle::Loopback(lo));
        }
        self.nodes[D] = node;
    }

    /// Give the dialer a new address on each path, as a node that moved
    /// networks has.
    fn renumber(&mut self) {
        for path in self.paths.iter_mut() {
            (path.from, path.rx_from) = tap(path.tid);
        }
    }

    /// Whether the two are on one session.
    fn one(&self) -> bool {
        one_session(&self.nodes, D, P)
    }

    /// Whether a frame sent now each way authenticates at the other end, the
    /// two then on one session.
    async fn works(&mut self) -> bool {
        let wait = self
            .paths
            .iter()
            .flat_map(|p| [p.there, p.back])
            .flatten()
            .max()
            .unwrap_or(0)
            + 10;
        for (from, to) in [(D, P), (P, D)] {
            let (a, b) = (self.addr(from), self.addr(to));
            let got = |rig: &Rig| {
                rig.nodes[to]
                    .node
                    .get_peer(&a)
                    .map(|p| p.link_stats().packets_recv)
            };
            let was = got(self);
            let beat = [LinkMessageType::Heartbeat.to_byte()];
            let sent = self.nodes[from]
                .node
                .send_encrypted_link_message(&b, &beat)
                .await;
            self.run(wait).await;
            if sent.is_err() || got(self) <= was {
                return false;
            }
        }
        self.one()
    }

    /// The answering node's handshake counters.
    fn counters(&self) -> HandshakeStatsSnapshot {
        self.nodes[P].node.stats().handshake.snapshot()
    }

    /// When each msg1 of the dialer reached the answering node over `path`
    /// from `from` on.
    fn msg1s(&self, path: usize, from: u64) -> Vec<u64> {
        self.seen
            .iter()
            .filter(|s| {
                s.node == P && s.path == path && s.phase == Some(PHASE_MSG1) && s.at >= from
            })
            .map(|s| s.at)
            .collect()
    }

    /// What the test prints when an assertion fails.
    fn state(&self) -> String {
        format!(
            "at {} ms, (ours, theirs) at the dialer and back {:?}, links held {:?}, counters {:?}",
            self.t,
            indices(&self.nodes, D, P),
            self.held,
            self.counters()
        )
    }
}

/// Hand `packet` to `node` as its receive loop does.
async fn hand_over(node: &mut Node, packet: ReceivedPacket) {
    // Boxed: the handler's future is large, and a test thread's stack holds
    // the rig's beside it.
    Box::pin(node.process_packet(packet)).await;
}

/// How long after the first of a dial's msg1s an answer to its second
/// resend is read and a frame follows it: the resend leaves 3 to 4 s after
/// the msg1.
fn second_resend(ms: u64) -> u64 {
    4_000 + 4 * ms + 100
}

// ---------------------------------------------------------------------------
// A dial over two paths, one of them one-way
// ---------------------------------------------------------------------------

/// The peer's first address works and its second carries nothing back. The
/// session from the first answer is kept through every resend of the second
/// msg1, at two dials of the pair, the second after both ends dropped it.
async fn second_one_way(on: bool, ms: u64) {
    let mut shape = both(on, ms);
    shape.delay[1].1 = None;
    let mut rig = Rig::new(shape).await;
    for round in 1..=2 {
        rig.held.clear();
        let from = rig.t;
        rig.dial(&[0, 1]).await;
        rig.run(20_000).await;
        assert!(
            rig.msg1s(1, from).len() >= 2,
            "precondition: the second msg1 and its resends arrive"
        );
        assert!(
            rig.held.len() == 1 && rig.one() && rig.works().await,
            "defect: {ms} ms each way, dial {round}: the peering of the first answer was replaced or lost: {}",
            rig.state()
        );
        rig.part();
        rig.run(1_000).await;
    }
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_5_ms() {
    second_one_way(false, 5).await;
}

/// [`a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_5_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_5_ms_with_multipath_on()
 {
    second_one_way(true, 5).await;
}

#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_300_ms() {
    second_one_way(false, 300).await;
}

/// [`a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_300_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_300_ms_with_multipath_on()
 {
    second_one_way(true, 300).await;
}

#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_600_ms() {
    second_one_way(false, 600).await;
}

/// [`a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_600_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_600_ms_with_multipath_on()
 {
    second_one_way(true, 600).await;
}

#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_1200_ms() {
    second_one_way(false, 1_200).await;
}

/// [`a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_1200_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_second_address_is_one_way_keeps_the_first_answers_session_at_1200_ms_with_multipath_on()
 {
    second_one_way(true, 1_200).await;
}

/// The peer's first address carries nothing back, and its second works. The
/// first resend of the second msg1 is refused, and the resend about 3 s in
/// replaces the unheard peering: the pair is linked within the first dial.
async fn first_one_way(on: bool, shared: bool) {
    let mut shape = both(on, 10);
    shape.shared = shared;
    shape.delay[0].1 = None;
    let mut rig = Rig::new(shape).await;
    rig.dial(&[0, 1]).await;
    rig.run(2_500).await;
    let early = rig.one();
    assert_eq!(
        rig.msg1s(1, 0).len(),
        2,
        "precondition: the second msg1 and its first resend arrived"
    );
    assert!(
        !early,
        "defect: the first resend replaced a peering whose answer the peer may just have read: {}",
        rig.state()
    );
    rig.run(second_resend(10) - 2_500).await;
    assert!(
        rig.works().await && rig.held.len() == 2,
        "defect: a peer whose first address is one-way is not linked by its resend at 3 s: {}",
        rig.state()
    );
    rig.run(20_000).await;
    assert!(
        rig.works().await && rig.held.len() == 2,
        "defect: the peering did not last: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other() {
    first_one_way(false, false).await;
}

/// [`a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other`] with multipath on.
#[tokio::test]
async fn a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other_with_multipath_on()
 {
    first_one_way(true, false).await;
}

#[tokio::test]
async fn a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other_on_one_transport()
 {
    first_one_way(false, true).await;
}

/// [`a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other_on_one_transport`] with multipath on.
#[tokio::test]
async fn a_dial_whose_first_address_is_one_way_links_at_the_second_resend_of_the_other_on_one_transport_with_multipath_on()
 {
    first_one_way(true, true).await;
}

/// Three dials a reconnect interval apart, each of which reaches the peer on
/// both paths. Nothing comes back on either for the first two, and on the
/// second alone at the third. Each of the first two dials leaves one silent
/// session, so no back-off runs at the third, and the pair is linked by its
/// resend about 3 s in.
async fn three_dials(on: bool, shared: bool) {
    let mut shape = both(on, 10);
    shape.shared = shared;
    shape.delay[0].1 = None;
    shape.delay[1].1 = None;
    let mut rig = Rig::new(shape).await;
    let d = rig.addr(D);
    for _ in 0..2 {
        rig.dial(&[0, 1]).await;
        rig.run(35_000).await;
        assert!(
            rig.nodes[P].node.get_peer(&d).is_none(),
            "precondition: the link-dead timeout ended what the dial left: {}",
            rig.state()
        );
    }
    let refused = rig.counters().silent_backoff;
    rig.paths[1].back = Some(10);
    rig.dial(&[0, 1]).await;
    rig.run(second_resend(10)).await;
    let backoff = rig.counters().silent_backoff - refused;
    assert!(
        rig.works().await && backoff == 0,
        "defect: the third dial is not linked by its resend at 3 s, {backoff} of its msg1s refused by the back-off: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links() {
    three_dials(false, false).await;
}

/// [`dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links`] with multipath on.
#[tokio::test]
async fn dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links_with_multipath_on()
 {
    three_dials(true, false).await;
}

#[tokio::test]
async fn dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links_on_one_transport()
 {
    three_dials(false, true).await;
}

/// [`dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links_on_one_transport`] with multipath on.
#[tokio::test]
async fn dials_with_every_answer_lost_leave_one_silent_session_each_and_the_third_links_on_one_transport_with_multipath_on()
 {
    three_dials(true, true).await;
}

/// Every answer to a peer's dials is lost for three dials, and both paths
/// then work. Each dial leaves one silent session, though the answering node
/// answered two msg1s of it, so the back-off they start is its first, 30 s,
/// and a dial once it has run is answered, as one of a peer with a single
/// address would be.
async fn recovers(on: bool) {
    let mut shape = both(on, 10);
    shape.delay[0].1 = None;
    shape.delay[1].1 = None;
    let mut rig = Rig::new(shape).await;
    let d = rig.addr(D);
    let mut silent = Vec::new();
    for _ in 0..3 {
        rig.dial(&[0, 1]).await;
        rig.run(35_000).await;
        silent.push(rig.nodes[P].node.gates().silent(&d));
    }
    rig.paths[0].back = Some(10);
    rig.paths[1].back = Some(10);
    rig.run(30_000).await;
    rig.dial(&[0, 1]).await;
    rig.run(1_000).await;
    assert!(
        silent == [Some(1), Some(2), Some(3)] && rig.works().await,
        "defect: three dials with every answer lost left {silent:?} silent sessions, and the dial after the first back-off is not answered: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn three_dials_with_every_answer_lost_start_one_back_off_and_the_dial_after_it_links() {
    recovers(false).await;
}

/// [`three_dials_with_every_answer_lost_start_one_back_off_and_the_dial_after_it_links`] with multipath on.
#[tokio::test]
async fn three_dials_with_every_answer_lost_start_one_back_off_and_the_dial_after_it_links_with_multipath_on()
 {
    recovers(true).await;
}

/// Both paths work, but the first answer is lost once, and the second path
/// is the quicker back. At the first resends the answering node sends its
/// stored answer again and leaves the second msg1 a copy: were it to answer
/// that too, the dialer would read the second answer first and could keep
/// the session the answering node had replaced.
async fn first_answer_lost(on: bool, ms: u64) {
    let mut shape = both(on, ms);
    shape.delay[0].1 = None;
    let mut rig = Rig::new(shape).await;
    rig.dial(&[0, 1]).await;
    rig.run(500).await;
    rig.paths[0].back = Some(ms + 40);
    rig.run(3_000).await;
    assert!(
        rig.held.len() == 1 && rig.works().await,
        "defect: {ms} ms each way: the resent second msg1 replaced the peering, or the pair is split: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_10_ms() {
    first_answer_lost(false, 10).await;
}

/// [`a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_10_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_10_ms_with_multipath_on()
 {
    first_answer_lost(true, 10).await;
}

#[tokio::test]
async fn a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_250_ms() {
    first_answer_lost(false, 250).await;
}

/// [`a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_250_ms`] with multipath on.
#[tokio::test]
async fn a_dial_whose_first_answer_is_lost_once_links_on_the_first_answer_at_250_ms_with_multipath_on()
 {
    first_answer_lost(true, 250).await;
}

/// A dial over two healthy paths, slower than the first resend's round trip
/// at the longer delays: one peering, no redial, every resend of the second
/// msg1 a copy, and one session that carries a frame each way.
async fn healthy(on: bool, ms: u64) {
    let mut rig = Rig::new(both(on, ms)).await;
    rig.dial(&[0, 1]).await;
    rig.run(20_000).await;
    let resends = rig.msg1s(1, 0).len() as u64 - 1;
    let c = rig.counters();
    assert!(
        resends >= 2,
        "precondition: the second msg1 was resent after the peering was heard"
    );
    assert!(
        rig.held.len() == 1 && c.redials == 0 && c.answered_before == resends,
        "defect: {ms} ms each way: {resends} resends of the second msg1 were not all copies: {}",
        rig.state()
    );
    assert!(
        rig.works().await,
        "defect: {ms} ms each way: the pair is not on one session: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_220_ms() {
    healthy(false, 220).await;
}

/// [`a_healthy_dial_over_two_paths_keeps_one_peering_at_220_ms`] with multipath on.
#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_220_ms_with_multipath_on() {
    healthy(true, 220).await;
}

#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_300_ms() {
    healthy(false, 300).await;
}

/// [`a_healthy_dial_over_two_paths_keeps_one_peering_at_300_ms`] with multipath on.
#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_300_ms_with_multipath_on() {
    healthy(true, 300).await;
}

#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_600_ms() {
    healthy(false, 600).await;
}

/// [`a_healthy_dial_over_two_paths_keeps_one_peering_at_600_ms`] with multipath on.
#[tokio::test]
async fn a_healthy_dial_over_two_paths_keeps_one_peering_at_600_ms_with_multipath_on() {
    healthy(true, 600).await;
}

/// A pair linked over two paths and aged past the rekey trigger: the first
/// path stops carrying anything back, and the dialer drops its side and
/// dials both again. The answering node reads the first msg1 as a rekey on
/// its link and holds it, and refuses the second, which is on the link too,
/// for as long as it holds the link. Its link-dead timeout ends that, and
/// the next dial is linked by its resend about 3 s in. With multipath off the
/// second address is off the link, which another rule answers.
#[tokio::test]
async fn an_aged_link_redialled_with_its_first_address_one_way_links_at_the_dial_after_link_dead_with_multipath_on()
 {
    let mut rig = Rig::new(both(true, 10)).await;
    rig.aged_on_both().await;
    rig.paths[0].back = None;
    let (d, p) = (rig.addr(D), rig.addr(P));
    let dropped = rig.t;
    rig.nodes[D].node.remove_active_peer(&p);
    rig.collect();
    rig.flight.clear();
    let was = rig.counters();
    rig.dial(&[0, 1]).await;
    rig.run(20_000).await;
    let c = since(&rig.counters(), &was);
    assert!(
        rig.nodes[P].node.get_peer(&d).is_some() && c.rekey_pending > 0 && !rig.one(),
        "precondition: the second msg1 is refused behind the answered rekey while the link is held: {}",
        rig.state()
    );
    rig.run(15_000).await;
    assert!(
        rig.nodes[P].node.get_peer(&d).is_none() && rig.t == dropped + 35_000,
        "precondition: the answering node dropped the link at its timeout: {}",
        rig.state()
    );
    rig.dial(&[0, 1]).await;
    rig.run(second_resend(10)).await;
    assert!(
        rig.works().await,
        "defect: the dial after the link-dead timeout is not linked by its resend at 3 s: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

// ---------------------------------------------------------------------------
// Captured msg1s played around a genuine dial
// ---------------------------------------------------------------------------

/// A genuine dial over one path, with `captures` captured msg1s of the
/// dialer's current run played at their worst: the first half a second
/// ahead, and each other put off in that peering's first second, then played
/// again just ahead of the resend that would get the dialer in. How long
/// after its msg1 the dialer is linked.
async fn linked_behind(captures: usize, copy: bool) -> Option<u64> {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    let epoch = rig.nodes[D].node.startup_epoch();
    let caught: Vec<Vec<u8>> = (0..captures)
        .map(|n| rig.capture(epoch, 0xC0FF00 + n as u32))
        .collect();
    rig.run(1_000).await;
    for c in &caught {
        rig.play(&bad, c).await;
        rig.run(50).await;
    }
    rig.run(1_500 - rig.t).await;
    let start = rig.t;
    rig.dial(&[0]).await;
    // The dialer's resends leave on its tick: 1.5, 3.5, 7.5 and 15.5 s in.
    let mut plays: Vec<(u64, Vec<u8>)> = caught
        .iter()
        .skip(1)
        .zip([3_100u64, 7_100, 15_100])
        .map(|(c, at)| (start + at, c.clone()))
        .collect();
    if copy {
        rig.run(100).await;
        let live = rig
            .seen
            .iter()
            .find(|s| s.node == P && s.phase == Some(PHASE_MSG1))
            .expect("precondition: the dialer's msg1 arrived")
            .data
            .clone();
        plays.push((start + 2_600, live));
    }
    let mut linked = None;
    while rig.t < start + 34_000 && linked.is_none() {
        rig.run(20).await;
        if let Some(i) = plays.iter().position(|(at, _)| *at <= rig.t) {
            let (_, data) = plays.remove(i);
            rig.play(&bad, &data).await;
        }
        if rig.one() {
            linked = Some(rig.t - start);
        }
    }
    let works = linked.is_some() && rig.works().await;
    cleanup_nodes(&mut rig.nodes).await;
    linked.filter(|_| works)
}

#[tokio::test]
async fn one_capture_played_ahead_of_a_dial_holds_it_off_to_its_second_resend() {
    let got = linked_behind(1, false).await;
    assert!(
        got.is_some_and(|ms| ms <= 4_000),
        "defect: one capture held a genuine peer off for {got:?} ms of its dial"
    );
}

#[tokio::test]
async fn two_captures_played_around_a_dial_hold_it_off_to_its_third_resend() {
    let got = linked_behind(2, false).await;
    assert!(
        got.is_some_and(|ms| ms <= 8_300),
        "defect: two captures held a genuine peer off for {got:?} ms of its dial"
    );
}

#[tokio::test]
async fn three_captures_played_around_a_dial_hold_it_off_to_its_fourth_resend() {
    let got = linked_behind(3, false).await;
    assert!(
        got.is_some_and(|ms| ms <= 16_300),
        "defect: three captures held a genuine peer off for {got:?} ms of its dial"
    );
}

/// The party that played a capture ahead of the dial also copies the
/// dialer's own msg1 and sends the copy from its address just past the wait:
/// the copy is not judged again, and the dialer is answered at its own
/// resend, at its own address.
#[tokio::test]
async fn a_copy_of_the_live_msg1_from_another_address_does_not_spend_its_second_resend() {
    let got = linked_behind(1, true).await;
    assert!(
        got.is_some_and(|ms| ms <= 4_000),
        "defect: a copy of the live msg1 from another address cost the peer its dial: {got:?} ms"
    );
}

/// A dialer that has just restarted, dialled by itself over one path, while
/// captures of its earlier run are played half a second ahead of its msg1
/// and of each resend. The earlier run's captures name another epoch. It is
/// linked by its second dial's resend about 3 s in. A plain bound on what
/// the captures cost, which no switch moves at these times.
#[tokio::test]
async fn a_restarted_peer_behind_captures_of_its_earlier_run_links_within_two_dials() {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    let plays: Vec<(u64, Vec<u8>)> = [0u64, 1_500, 3_500, 7_500, 15_500]
        .iter()
        .enumerate()
        .map(|(n, at)| (500 + at, rig.capture([0x5A; 8], 0xC0FF00 + n as u32)))
        .collect();
    let start = 1_000;
    let mut dials = vec![start, start + 35_000];
    let mut plays = plays;
    let mut linked = None;
    while rig.t < start + 80_000 && linked.is_none() {
        rig.run(20).await;
        if plays.first().is_some_and(|(at, _)| *at <= rig.t) {
            let (_, data) = plays.remove(0);
            rig.play(&bad, &data).await;
        }
        if dials.first().is_some_and(|at| *at <= rig.t) {
            dials.remove(0);
            rig.dial(&[0]).await;
        }
        if rig.one() {
            linked = Some(rig.t - start);
        }
    }
    assert!(
        linked.is_some_and(|ms| ms <= 35_000 + second_resend(10)) && rig.works().await,
        "defect: captures of its earlier run held a restarted peer off for {linked:?} ms: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

/// A capture the unheard floor put off in the first second of a genuine
/// dial, played again once the peering is heard: on the young link, on the
/// link once it is old enough to rekey, and on the pair's next link. It is a
/// copy each time: nothing is answered, and no redial, pending or
/// replacement comes of it.
async fn copies_once_heard(on: bool) {
    let mut rig = Rig::new(both(on, 300)).await;
    let d = rig.addr(D);
    let (bad, mut rx) = tap(rig.paths[0].tid);
    let caught = rig.capture(rig.nodes[D].node.startup_epoch(), 0xC0FFEE);
    rig.dial(&[0]).await;
    rig.run(400).await;
    let refused = rig.counters().bad_state;
    rig.play(&bad, &caught).await;
    assert!(
        rig.held.len() == 1 && rig.counters().bad_state == refused + 1,
        "precondition: the floor put the capture off: {}",
        rig.state()
    );
    rig.run(5_000).await;
    assert!(rig.works().await, "precondition: the pair is linked");
    let was = rig.counters();
    let mut wrong = Vec::new();
    let mut check = |rig: &Rig, when: &str, links: usize| {
        let peer = rig.nodes[P].node.get_peer(&d);
        let c = since(&rig.counters(), &was);
        if rig.held.len() != links
            || c.redials != 0
            || rig.nodes[P].node.peers.redials().of(&d).is_some()
            || peer.is_none_or(|p| p.pending_role().is_some())
        {
            wrong.push(format!("{when}: {}", rig.state()));
        }
    };
    rig.play(&bad, &caught).await;
    check(&rig, "on the young link", 1);
    age_link(&mut rig.nodes, D, P, AGED);
    rig.play(&bad, &caught).await;
    check(&rig, "on the aged link", 1);
    rig.part();
    rig.dial(&[0]).await;
    rig.run(5_000).await;
    assert!(rig.one(), "precondition: the pair is linked again");
    rig.play(&bad, &caught).await;
    check(&rig, "on the next link", 2);
    let drawn = std::iter::from_fn(|| rx.try_recv().ok())
        .filter(|p| phase(p) == Some(PHASE_MSG2))
        .count();
    cleanup_nodes(&mut rig.nodes).await;
    assert!(
        wrong.is_empty() && drawn == 0,
        "defect: a msg1 put off at the floor is more than a copy once the peering is heard, {drawn} msg2s drawn: {wrong:#?}"
    );
}

#[tokio::test]
async fn a_capture_put_off_at_the_floor_is_a_copy_on_every_link_once_the_peering_is_heard() {
    copies_once_heard(false).await;
}

/// [`a_capture_put_off_at_the_floor_is_a_copy_on_every_link_once_the_peering_is_heard`] with multipath on.
#[tokio::test]
async fn a_capture_put_off_at_the_floor_is_a_copy_on_every_link_once_the_peering_is_heard_with_multipath_on()
 {
    copies_once_heard(true).await;
}

// ---------------------------------------------------------------------------
// A redial or a restart that meets a younger one
// ---------------------------------------------------------------------------

/// The dialer restarts after 20 s in which nothing of it arrived, and dials
/// both addresses, one of which carries nothing back. The answering node,
/// which still holds it, holds the first msg1 as a leg beside the peering and
/// puts the second off. With the second address one-way the dialer proves
/// the first leg, though its first resend of the second msg1 arrives before
/// that; with the first one-way the second msg1's resend after its wait is
/// answered.
async fn restarts(on: bool, ms: u64, lost: usize) {
    let mut rig = Rig::new(both(on, ms)).await;
    rig.dial(&[0]).await;
    rig.run(10_000).await;
    assert!(rig.works().await, "precondition: the pair is linked");
    rig.paths[0].there = None;
    rig.run(20_000).await;
    let d = rig.addr(D);
    assert!(
        rig.nodes[P].node.get_peer(&d).is_some(),
        "precondition: the answering node still holds the dialer"
    );
    rig.restart_dialer();
    rig.paths[0].there = Some(ms);
    rig.paths[lost].back = None;
    // Dialed as a tick falls, so the first resend leaves as early as it can.
    rig.run(1_000 - rig.t % 1_000).await;
    let epoch = rig.nodes[D].node.startup_epoch();
    let start = rig.t;
    let was = rig.counters();
    rig.dial(&[0, 1]).await;
    rig.run(second_resend(ms)).await;
    let c = since(&rig.counters(), &was);
    let held = rig.nodes[P]
        .node
        .get_peer(&d)
        .and_then(|p| p.remote_epoch());
    let legs = if lost == 1 { 1 } else { 2 };
    assert!(
        rig.works().await && held == Some(epoch) && c.restarts_held == legs,
        "defect: {ms} ms each way, address {lost} one-way: the restarted peer is not on the leg it proved {} ms after its dial, {} legs held: {}",
        rig.t - start,
        c.restarts_held,
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_700_ms()
 {
    restarts(false, 700, 1).await;
}

/// [`a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_700_ms`] with multipath on.
#[tokio::test]
async fn a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_700_ms_with_multipath_on()
 {
    restarts(true, 700, 1).await;
}

#[tokio::test]
async fn a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_1100_ms()
 {
    restarts(false, 1_100, 1).await;
}

/// [`a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_1100_ms`] with multipath on.
#[tokio::test]
async fn a_restarted_peers_dial_with_its_second_address_one_way_links_on_the_first_answer_at_1100_ms_with_multipath_on()
 {
    restarts(true, 1_100, 1).await;
}

#[tokio::test]
async fn a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_700_ms()
 {
    restarts(false, 700, 0).await;
}

/// [`a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_700_ms`] with multipath on.
#[tokio::test]
async fn a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_700_ms_with_multipath_on()
 {
    restarts(true, 700, 0).await;
}

#[tokio::test]
async fn a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_1100_ms()
 {
    restarts(false, 1_100, 0).await;
}

/// [`a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_1100_ms`] with multipath on.
#[tokio::test]
async fn a_restarted_peers_dial_with_its_first_address_one_way_links_at_the_second_resend_of_the_other_at_1100_ms_with_multipath_on()
 {
    restarts(true, 1_100, 0).await;
}

/// The dialer drops the peer and dials it again from two new addresses, the
/// second of which nothing sent back reaches. The answering node answers
/// the first msg1 as a redial and holds the second back, so the dialer's
/// first frame proves the redial it read.
async fn two_redials(on: bool, ms: u64) {
    let mut rig = Rig::new(both(on, ms)).await;
    rig.dial(&[0]).await;
    rig.run(12_000).await;
    assert!(rig.works().await, "precondition: the pair is linked");
    rig.run(1_000 - rig.t % 1_000).await;
    let p = rig.addr(P);
    rig.nodes[D].node.remove_active_peer(&p);
    rig.collect();
    rig.flight.clear();
    rig.renumber();
    rig.paths[1].back = None;
    let was = rig.counters();
    rig.dial(&[0, 1]).await;
    rig.run(second_resend(ms)).await;
    let c = since(&rig.counters(), &was);
    assert!(
        rig.works().await && c.redials == 1 && c.redials_proven == 1,
        "defect: {ms} ms each way: the dialer's redial is not the one it read the answer to: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_700_ms() {
    two_redials(false, 700).await;
}

/// [`two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_700_ms`] with multipath on.
#[tokio::test]
async fn two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_700_ms_with_multipath_on()
 {
    two_redials(true, 700).await;
}

#[tokio::test]
async fn two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_1100_ms() {
    two_redials(false, 1_100).await;
}

/// [`two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_1100_ms`] with multipath on.
#[tokio::test]
async fn two_redials_from_new_addresses_the_second_one_way_settle_on_the_first_at_1100_ms_with_multipath_on()
 {
    two_redials(true, 1_100).await;
}

/// A party arms a leg from a capture a second ahead of the peer's own msg1,
/// and another 1.5 s ahead of its second resend: the soonest a msg1 that
/// first arrives is let through. The peer's wait runs from its own msg1's
/// first refusal, so that resend is answered, for a restart (captures of the
/// earlier run) and for a redial from a new address.
async fn behind_captured_legs(restart: bool) {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    rig.dial(&[0]).await;
    rig.run(10_000).await;
    let epoch = rig.nodes[D].node.startup_epoch();
    let captured = if restart { [0x5A; 8] } else { epoch };
    let caught = [
        rig.capture(captured, 0xC0FF01),
        rig.capture(captured, 0xC0FF02),
    ];
    let (d, p) = (rig.addr(D), rig.addr(P));
    if restart {
        rig.paths[0].there = None;
        rig.run(20_000).await;
        rig.restart_dialer();
        rig.paths[0].there = Some(10);
    } else {
        rig.nodes[D].node.remove_active_peer(&p);
        rig.collect();
        rig.flight.clear();
        rig.renumber();
    }
    assert!(
        rig.nodes[P].node.get_peer(&d).is_some(),
        "precondition: the answering node holds the dialer"
    );
    rig.run(1_000 - rig.t % 1_000).await;
    let was = rig.counters();
    rig.play(&bad, &caught[0]).await;
    rig.run(1_000).await;
    rig.dial(&[0]).await;
    rig.run(1_500).await;
    rig.play(&bad, &caught[1]).await;
    let c = since(&rig.counters(), &was);
    assert_eq!(
        c.redials + c.restarts_held,
        2,
        "precondition: both captures armed a leg"
    );
    rig.run(second_resend(10) - 1_500).await;
    assert!(
        rig.works().await,
        "defect: legs armed from captures held the peer's own msg1 off at its second resend: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_restart_behind_legs_armed_from_captures_links_at_its_second_resend() {
    behind_captured_legs(true).await;
}

#[tokio::test]
async fn a_redial_behind_legs_armed_from_captures_links_at_its_second_resend() {
    behind_captured_legs(false).await;
}

// ---------------------------------------------------------------------------
// A redial beside a rekey
// ---------------------------------------------------------------------------

/// Which of a dialer's two msg1s reaches the answering node from an address
/// off their link; the other comes from the address the link is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Away {
    /// The one read first, answered as a redial.
    First,
    /// The one read second, behind a msg1 answered on the link.
    Second,
}

/// The age of the link two dials meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// Past the rekey trigger: a msg1 on it is the peer's rekey.
    Aged,
    /// Too young to rekey, and silent for 17 s, past the floor a frame sets:
    /// a msg1 on it replaces the peering.
    Silent,
}

/// What [`two_dials`] varies.
#[derive(Clone, Copy, Debug)]
struct Dials {
    on: bool,
    /// Whether the dialer is the node with the larger address.
    larger: bool,
    away: Away,
    link: Link,
    /// Whether the answers to the first round are lost, and both msg1s read
    /// again 1.1 s later.
    lost: bool,
    /// Whether the dialer reads the answers in the other order.
    reverse: bool,
}

/// The dialer has dropped the peer and dials it at two addresses of one
/// socket, and the answering node, which holds it on `link`, reads both
/// msg1s before the dialer reads an answer. What is wrong, if anything: the
/// answering node sent other than one answer, or the pair is not on one
/// session that carries a frame each way at once.
async fn two_dials(c: Dials) -> Result<(), String> {
    crate::time::freeze();
    let (d_id, p_id) = ordered_ids(!c.larger, Identity::generate);
    let config = || with_path(rekey_config(QUIET), c.on);
    let mut nodes = vec![
        node_as(d_id, config(), 1280).await,
        node_as(p_id, config(), 1280).await,
    ];
    initiate_handshake(&mut nodes, D, P).await;
    quiet(&mut nodes).await;
    match c.link {
        Link::Aged => age_link(&mut nodes, D, P, AGED),
        Link::Silent => {
            crate::time::advance(Duration::from_secs(17));
            crate::time::step_wall(17_000);
        }
    }
    let peer = *nodes[P].node.node_addr();
    let id = PeerIdentity::from_pubkey_full(nodes[P].node.identity().pubkey_full());
    let tid = nodes[P].transport_id;
    let first = nodes[P].addr.clone();
    let second = alias(&first, tid);
    let elsewhere = alias(&nodes[D].addr, tid);
    nodes[D].node.remove_active_peer(&peer);
    for at in [first, second.clone()] {
        nodes[D]
            .node
            .initiate_connection(tid, at, id)
            .await
            .expect("precondition: both dials start");
    }
    let mut msg1s = queued(&mut nodes[P]);
    assert_eq!(msg1s.len(), 2, "precondition: both msg1s are sent");
    msg1s[usize::from(c.away == Away::Second)].remote_addr = elsewhere;
    give(&mut nodes[P], msg1s.clone()).await;
    let mut answers = queued(&mut nodes[D]);
    if c.lost {
        crate::time::advance(Duration::from_millis(1_100));
        give(&mut nodes[P], msg1s).await;
        answers = queued(&mut nodes[D]);
    }
    let msg2s = answers
        .iter()
        .filter(|p| phase(p) == Some(PHASE_MSG2))
        .count();
    // The second answer, if there is one, and what follows it come from the
    // address the second dial went to.
    let mut seen = 0;
    for packet in answers.iter_mut() {
        seen += usize::from(phase(packet) == Some(PHASE_MSG2));
        if seen == 2 {
            packet.remote_addr = second.clone();
        }
    }
    if c.reverse {
        answers.reverse();
    }
    give(&mut nodes[D], answers).await;
    quiet(&mut nodes).await;
    let there = heartbeat_reaches(&mut nodes, D, P).await;
    let back = heartbeat_reaches(&mut nodes, P, D).await;
    let one = one_session(&nodes, D, P);
    let at = indices(&nodes, D, P);
    cleanup_nodes(&mut nodes).await;
    if msg2s == 1 && there.is_ok() && back.is_ok() && one {
        Ok(())
    } else {
        Err(format!(
            "{c:?}: {msg2s} answers, heartbeats {there:?} and {back:?}, one session {one}, (ours, theirs) {at:?}"
        ))
    }
}

/// What `tn` was sent and has not read.
fn queued(tn: &mut TestNode) -> Vec<ReceivedPacket> {
    std::iter::from_fn(|| tn.packet_rx.try_recv().ok()).collect()
}

/// Hand `packets` to `tn`, each arriving now.
async fn give(tn: &mut TestNode, packets: Vec<ReceivedPacket>) {
    for mut packet in packets {
        packet.timestamp_ms = Node::now_ms();
        hand_over(&mut tn.node, packet).await;
    }
}

/// [`two_dials`] for both address orders and both orders the answers can be
/// read in, every failure reported together.
async fn every_order(on: bool, away: Away, link: Link, lost: bool) {
    let mut bad = Vec::new();
    for larger in [false, true] {
        for reverse in [false, true] {
            let case = Dials {
                on,
                larger,
                away,
                link,
                lost,
                reverse,
            };
            if let Err(e) = two_dials(case).await {
                bad.push(e);
            }
        }
    }
    assert!(
        bad.is_empty(),
        "defect: two dials of a node that dropped the peer, one off the link, were both answered or left the pair split: {bad:#?}"
    );
}

#[tokio::test]
async fn two_dials_on_an_aged_link_the_second_from_a_new_address_are_answered_once() {
    every_order(false, Away::Second, Link::Aged, false).await;
}

/// [`two_dials_on_an_aged_link_the_second_from_a_new_address_are_answered_once`] with multipath on.
#[tokio::test]
async fn two_dials_on_an_aged_link_the_second_from_a_new_address_are_answered_once_with_multipath_on()
 {
    every_order(true, Away::Second, Link::Aged, false).await;
}

#[tokio::test]
async fn two_dials_on_an_aged_link_the_first_from_a_new_address_are_answered_once() {
    every_order(false, Away::First, Link::Aged, false).await;
}

/// [`two_dials_on_an_aged_link_the_first_from_a_new_address_are_answered_once`] with multipath on.
#[tokio::test]
async fn two_dials_on_an_aged_link_the_first_from_a_new_address_are_answered_once_with_multipath_on()
 {
    every_order(true, Away::First, Link::Aged, false).await;
}

#[tokio::test]
async fn two_dials_on_a_young_silent_link_the_second_from_a_new_address_are_answered_once() {
    every_order(false, Away::Second, Link::Silent, false).await;
}

/// [`two_dials_on_a_young_silent_link_the_second_from_a_new_address_are_answered_once`] with multipath on.
#[tokio::test]
async fn two_dials_on_a_young_silent_link_the_second_from_a_new_address_are_answered_once_with_multipath_on()
 {
    every_order(true, Away::Second, Link::Silent, false).await;
}

#[tokio::test]
async fn two_dials_on_a_young_silent_link_the_first_from_a_new_address_are_answered_once() {
    every_order(false, Away::First, Link::Silent, false).await;
}

/// [`two_dials_on_a_young_silent_link_the_first_from_a_new_address_are_answered_once`] with multipath on.
#[tokio::test]
async fn two_dials_on_a_young_silent_link_the_first_from_a_new_address_are_answered_once_with_multipath_on()
 {
    every_order(true, Away::First, Link::Silent, false).await;
}

/// The answers to the first round are lost and both msg1s are resent
/// together 1.1 s later: the first draws its answer again, and the second is
/// still put off.
#[tokio::test]
async fn two_dials_whose_first_answer_is_lost_are_answered_once_at_their_resends() {
    every_order(false, Away::Second, Link::Aged, true).await;
}

/// [`two_dials_whose_first_answer_is_lost_are_answered_once_at_their_resends`] with multipath on.
#[tokio::test]
async fn two_dials_whose_first_answer_is_lost_are_answered_once_at_their_resends_with_multipath_on()
{
    every_order(true, Away::Second, Link::Aged, true).await;
}

/// [`two_dials_whose_first_answer_is_lost_are_answered_once_at_their_resends`]
/// with the msg1 off the link read first, so the one put off is the rekey.
#[tokio::test]
async fn two_dials_whose_first_answer_is_lost_the_first_from_a_new_address_are_answered_once_at_their_resends()
 {
    every_order(false, Away::First, Link::Aged, true).await;
}

/// [`two_dials_whose_first_answer_is_lost_the_first_from_a_new_address_are_answered_once_at_their_resends`] with multipath on.
#[tokio::test]
async fn two_dials_whose_first_answer_is_lost_the_first_from_a_new_address_are_answered_once_at_their_resends_with_multipath_on()
 {
    every_order(true, Away::First, Link::Aged, true).await;
}

impl Rig {
    /// Link the pair over the first path and age the link; the second path
    /// stays off it.
    async fn aged(&mut self) {
        self.dial(&[0]).await;
        self.run(12_000).await;
        assert!(self.works().await, "precondition: the pair is linked");
        age_link(&mut self.nodes, D, P, AGED);
        self.run(1_000 - self.t % 1_000).await;
    }

    /// The dialer drops the peer, telling it nothing.
    fn drop_peer(&mut self) {
        let p = self.addr(P);
        self.nodes[D].node.remove_active_peer(&p);
        self.collect();
        self.flight.clear();
    }
}

/// The rekey's answer never arrives, its path carrying nothing back. The
/// redial put off beside it is answered at its resend about 3 s in, and the
/// dialer's frame proves it.
async fn rekey_answer_lost(on: bool) {
    let mut rig = Rig::new(both(on, 10)).await;
    rig.aged().await;
    rig.paths[0].back = None;
    rig.drop_peer();
    let was = rig.counters();
    rig.dial(&[0, 1]).await;
    rig.run(2_500).await;
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 0 && c.rekey_pending == 2,
        "defect: the redial beside the rekey is not put off at its msg1 and its first resend: {}",
        rig.state()
    );
    rig.run(second_resend(10) - 2_500).await;
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 1 && c.redials_proven == 1 && rig.works().await,
        "defect: the redial put off beside a rekey whose answer was lost is not answered at its second resend: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_whose_answer_is_lost_links_at_its_second_resend() {
    rekey_answer_lost(false).await;
}

/// [`a_redial_put_off_beside_a_rekey_whose_answer_is_lost_links_at_its_second_resend`] with multipath on.
#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_whose_answer_is_lost_links_at_its_second_resend_with_multipath_on()
 {
    rekey_answer_lost(true).await;
}

/// Nothing of the dialer has arrived for 28.5 s when it dials, the address
/// `away` first or second and the first dialled one-way, so the link-dead
/// timeout removes the peering while the other msg1 is put off beside the
/// first's answer. The first msg1's resend then sets a peering up whose
/// answer is lost again. The other msg1 is no copy there: it is put off under
/// that peering in its turn, and its resend about 7 s in is answered.
async fn dies_waiting(on: bool, away: Away) {
    let mut rig = Rig::new(both(on, 10)).await;
    rig.aged().await;
    rig.paths[0].there = None;
    rig.run(28_500).await;
    rig.drop_peer();
    let (first, second) = match away {
        Away::First => (1, 0),
        Away::Second => (0, 1),
    };
    (rig.paths[first].there, rig.paths[first].back) = (Some(5), None);
    rig.paths[second].there = Some(10);
    let (d, was) = (rig.addr(D), rig.counters());
    let link = |rig: &Rig| rig.nodes[P].node.get_peer(&d).map(|p| p.link_id());
    let old = link(&rig);
    rig.dial(&[first, second]).await;
    rig.run(500).await;
    assert!(
        old.is_some() && link(&rig) == old && since(&rig.counters(), &was).rekey_pending == 1,
        "precondition: the second msg1 is put off on the held link: {}",
        rig.state()
    );
    rig.run(2_000).await;
    assert!(
        link(&rig) != old && !rig.one(),
        "precondition: the link-dead timeout removed the peering while the msg1 waited: {}",
        rig.state()
    );
    rig.run(8_100 - 2_500).await;
    assert!(
        rig.works().await,
        "defect: a msg1 put off when the link-dead timeout removed the peering is a copy on the next link, and the dial is lost: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_when_the_link_is_declared_dead_links_within_its_dial() {
    dies_waiting(false, Away::Second).await;
}

/// [`a_redial_put_off_beside_a_rekey_when_the_link_is_declared_dead_links_within_its_dial`] with multipath on.
#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_when_the_link_is_declared_dead_links_within_its_dial_with_multipath_on()
 {
    dies_waiting(true, Away::Second).await;
}

#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_when_the_link_is_declared_dead_links_within_its_dial() {
    dies_waiting(false, Away::First).await;
}

/// [`a_rekey_put_off_beside_a_redial_when_the_link_is_declared_dead_links_within_its_dial`] with multipath on.
#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_when_the_link_is_declared_dead_links_within_its_dial_with_multipath_on()
 {
    dies_waiting(true, Away::First).await;
}

/// Both paths work, with about a second each way. The link-dead timeout
/// removes the peering while the msg1 on the link is put off beside the
/// answered redial of the other, whose leg outlives it, and the dialer's
/// frame then proves that redial. It read that answer, so every later resend
/// of the other msg1 is a copy: there is no second swap.
async fn dies_then_proven(on: bool) {
    let mut rig = Rig::new(both(on, 10)).await;
    rig.aged().await;
    rig.paths[0].there = None;
    rig.run(28_500).await;
    rig.drop_peer();
    for path in rig.paths.iter_mut() {
        (path.there, path.back) = (Some(1_000), Some(1_000));
    }
    rig.paths[1].there = Some(900);
    let was = rig.counters();
    let from = rig.t;
    rig.dial(&[0, 1]).await;
    rig.run(2_600).await;
    let (d, c) = (rig.addr(D), since(&rig.counters(), &was));
    assert!(
        c.redials == 1
            && c.redials_proven == 0
            && c.rekey_pending == 1
            && rig.nodes[P].node.get_peer(&d).is_none(),
        "precondition: the link-dead timeout removed the peering while the rekey waited: {}",
        rig.state()
    );
    rig.run(20_000).await;
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 1 && c.redials_proven == 1 && rig.held.len() == 2 && rig.works().await,
        "defect: a rekey put off when the link-dead timeout removed the peering is answered beside the redial the peer proved: {}",
        rig.state()
    );
    // Checked last: a dialer moved to a second session stops resending.
    let resends = rig.msg1s(0, from).len();
    assert_eq!(resends, 5, "precondition: the msg1 and its four resends");
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_rekey_put_off_when_the_link_is_declared_dead_is_a_copy_once_the_peer_proves_the_redial()
{
    dies_then_proven(false).await;
}

/// [`a_rekey_put_off_when_the_link_is_declared_dead_is_a_copy_once_the_peer_proves_the_redial`] with multipath on.
#[tokio::test]
async fn a_rekey_put_off_when_the_link_is_declared_dead_is_a_copy_once_the_peer_proves_the_redial_with_multipath_on()
 {
    dies_then_proven(true).await;
}

/// Both paths work, with about 1.4 s each way, and the dialer's second msg1
/// leaves 1.1 s behind its first, one on the link and the other off it. The
/// second is put off beside the first's answer. Its first resend arrives once
/// that answer is 2.5 s old and before the frame that proves it: 1.55 s after
/// the msg1's own first refusal, so it is still put off, and the pair stays
/// on the first answer's session.
async fn slow_pair(on: bool, away: Away, link: Link) {
    let mut rig = Rig::new(both(on, 10)).await;
    match link {
        Link::Aged => rig.aged().await,
        Link::Silent => {
            rig.dial(&[0]).await;
            rig.run(2_000).await;
            assert!(rig.works().await, "precondition: the pair is linked");
            rig.paths[0].there = None;
            rig.run(17_000).await;
        }
    }
    rig.drop_peer();
    for path in rig.paths.iter_mut() {
        (path.there, path.back) = (Some(1_400), Some(1_400));
    }
    // The dialer's ticks then fall at 650, 1,650 and 2,650 ms of its dial, so
    // the second msg1's first resend leaves at the last of them.
    rig.run(1_350 - rig.t % 1_000).await;
    let (first, second) = match away {
        Away::First => (1, 0),
        Away::Second => (0, 1),
    };
    let (was, from, links) = (rig.counters(), rig.t, rig.held.len());
    rig.dial(&[first]).await;
    rig.run(1_100).await;
    rig.dial(&[second]).await;
    rig.run(3_050).await;
    assert_eq!(
        rig.msg1s(second, from),
        [from + 2_500, from + 4_050],
        "precondition: the second msg1 and its first resend arrive"
    );
    assert!(
        !rig.one(),
        "precondition: no frame has shown which answer the dialer read"
    );
    rig.run(6_000).await;
    let c = since(&rig.counters(), &was);
    let redials = u64::from(away == Away::First);
    assert!(
        c.redials == redials
            && c.redials_proven == redials
            && rig.held.len() == links + usize::from(away == Away::First)
            && rig.works().await,
        "defect: a msg1 put off beside an answer was answered at its first resend, before the frame that proves the answer: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend() {
    slow_pair(false, Away::First, Link::Aged).await;
}

/// [`a_rekey_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend`] with multipath on.
#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend_with_multipath_on()
 {
    slow_pair(true, Away::First, Link::Aged).await;
}

#[tokio::test]
async fn a_replacement_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend() {
    slow_pair(false, Away::First, Link::Silent).await;
}

/// [`a_replacement_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend`] with multipath on.
#[tokio::test]
async fn a_replacement_put_off_beside_a_redial_over_a_slow_path_is_held_at_its_first_resend_with_multipath_on()
 {
    slow_pair(true, Away::First, Link::Silent).await;
}

#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_over_a_slow_path_is_held_at_its_first_resend() {
    slow_pair(false, Away::Second, Link::Aged).await;
}

/// [`a_redial_put_off_beside_a_rekey_over_a_slow_path_is_held_at_its_first_resend`] with multipath on.
#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_over_a_slow_path_is_held_at_its_first_resend_with_multipath_on()
 {
    slow_pair(true, Away::Second, Link::Aged).await;
}

/// Both paths work. The dialer reads the rekey's answer and moves to it, and
/// every resend of its other msg1, at 1, 3, 7 and 15 s, is a copy: no redial
/// is answered and the answering node's link stays.
async fn adopted(on: bool) {
    let mut rig = Rig::new(both(on, 10)).await;
    rig.aged().await;
    rig.drop_peer();
    let was = rig.counters();
    let from = rig.t;
    rig.dial(&[0, 1]).await;
    rig.run(20_000).await;
    let resends = rig.msg1s(1, from).len();
    assert_eq!(resends, 5, "precondition: the msg1 and its four resends");
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 0 && rig.held.len() == 1 && rig.works().await,
        "defect: a msg1 put off beside a rekey the peer moved to is answered: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_the_peer_moves_to_stays_a_copy() {
    adopted(false).await;
}

/// [`a_redial_put_off_beside_a_rekey_the_peer_moves_to_stays_a_copy`] with multipath on.
#[tokio::test]
async fn a_redial_put_off_beside_a_rekey_the_peer_moves_to_stays_a_copy_with_multipath_on() {
    adopted(true).await;
}

/// The msg1 off the link arrives first and is answered as a redial, and the
/// one on the link is put off beside it. The dialer's frame proves the
/// redial, and every resend of the other msg1, at 1, 3, 7 and 15 s, is a
/// copy on the link that replaced the old one: there is no second swap.
async fn proven(on: bool) {
    let mut shape = both(on, 20);
    shape.delay[1] = (Some(5), Some(40));
    let mut rig = Rig::new(shape).await;
    rig.aged().await;
    // Dialed between two ticks, so the last resend comes once the dampener
    // the swap stamped has cleared.
    rig.run(500).await;
    rig.drop_peer();
    let was = rig.counters();
    let from = rig.t;
    rig.dial(&[0, 1]).await;
    rig.run(20_000).await;
    let resends = rig.msg1s(0, from).len();
    assert_eq!(resends, 5, "precondition: the msg1 and its four resends");
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 1 && c.redials_proven == 1 && rig.held.len() == 2 && rig.works().await,
        "defect: a rekey put off beside a redial the peer proved is answered on the new link: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_the_peer_proves_stays_a_copy_on_the_new_link() {
    proven(false).await;
}

/// [`a_rekey_put_off_beside_a_redial_the_peer_proves_stays_a_copy_on_the_new_link`] with multipath on.
#[tokio::test]
async fn a_rekey_put_off_beside_a_redial_the_peer_proves_stays_a_copy_on_the_new_link_with_multipath_on()
 {
    proven(true).await;
}

/// The dialer rekeys its own link, and a party arms a redial from a capture
/// just ahead of the rekey's msg1 and another just ahead of its second
/// resend, the soonest a msg1 that first arrives is let through beside the
/// first. The rekey's wait runs from its own first refusal, so that resend
/// is answered and the rekey completes.
#[tokio::test]
async fn a_rekey_behind_redials_armed_from_captures_is_answered_at_its_second_resend() {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    let epoch = rig.nodes[D].node.startup_epoch();
    rig.aged().await;
    let caught = [rig.capture(epoch, 0xC0FF01), rig.capture(epoch, 0xC0FF02)];
    let (d, p) = (rig.addr(D), rig.addr(P));
    let index = |rig: &Rig| rig.nodes[P].node.get_peer(&d).and_then(|q| q.our_index());
    let before = index(&rig);
    let was = rig.counters();
    rig.play(&bad, &caught[0]).await;
    super::super::start_link_rekey(&mut rig.nodes[D].node, &p).await;
    assert!(
        rig.nodes[D]
            .node
            .get_peer(&p)
            .is_some_and(|q| q.rekey_in_progress()),
        "precondition: the dialer started its rekey"
    );
    rig.run(2_900).await;
    rig.play(&bad, &caught[1]).await;
    assert_eq!(
        since(&rig.counters(), &was).redials,
        2,
        "precondition: both captures armed a redial"
    );
    rig.run(2_000).await;
    let after = index(&rig);
    let works = rig.works().await;
    assert!(
        works && after != before,
        "defect: redials armed from captures held the peer's rekey off at its second resend: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

/// A party arms a pending on the aged link from a capture and, within that
/// pending's first second, plays `captures` more from an address off the
/// link. The dialer, which dropped the peer, dials from a new address 900 ms
/// in: whether or not the captures have filled the list of msg1s put off,
/// its msg1 is not used up, and its resend about 3 s in is answered.
async fn behind_captures(captures: u32) {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    let epoch = rig.nodes[D].node.startup_epoch();
    rig.aged().await;
    rig.drop_peer();
    let home = rig.paths[0].from.clone();
    let armer = rig.capture(epoch, 0xC0FE00);
    rig.play(&home, &armer).await;
    let d = rig.addr(D);
    assert!(
        rig.nodes[P]
            .node
            .get_peer(&d)
            .is_some_and(|q| q.pending_role().is_some()),
        "precondition: the capture on the link armed a pending"
    );
    for n in 0..captures {
        let data = rig.capture(epoch, 0xC0FF00 + n);
        rig.play(&bad, &data).await;
    }
    rig.run(900).await;
    rig.dial(&[1]).await;
    rig.run(second_resend(10)).await;
    assert!(
        rig.works().await,
        "defect: {captures} captures used up the peer's own redial: {}",
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}

#[tokio::test]
async fn a_redial_behind_eight_captures_put_off_beside_a_pending_links_at_its_second_resend() {
    behind_captures(8).await;
}

#[tokio::test]
async fn a_redial_behind_twelve_captures_put_off_beside_a_pending_links_at_its_second_resend() {
    behind_captures(12).await;
}

/// One capture put off beside a pending that another armed, played again
/// every 15 s through the pending's 120 s hold while the pair's link works:
/// it arms one redial, and every later play is a copy the link machine
/// refuses, so none is left to the refusal of a pending redial's copies.
#[tokio::test]
async fn one_capture_played_every_15_s_through_a_pendings_hold_arms_one_redial() {
    let mut rig = Rig::new(both(false, 10)).await;
    let (bad, _rx) = tap(rig.paths[0].tid);
    let epoch = rig.nodes[D].node.startup_epoch();
    rig.aged().await;
    let home = rig.paths[0].from.clone();
    let (armer, capture) = (rig.capture(epoch, 0xC0FE00), rig.capture(epoch, 0xC0FF00));
    let was = rig.counters();
    rig.play(&home, &armer).await;
    rig.run(100).await;
    rig.play(&bad, &capture).await;
    rig.run(2_900).await;
    for _ in 0..8 {
        // From another address each time: at its own the pending redial's
        // stored answer is sent again.
        let (elsewhere, _rx) = tap(rig.paths[0].tid);
        rig.play(&elsewhere, &capture).await;
        rig.run(15_000).await;
    }
    let c = since(&rig.counters(), &was);
    assert!(
        c.redials == 1 && c.redial_seen == 0 && rig.held.len() == 1 && rig.works().await,
        "defect: one capture armed {} redials over the pending's hold, and {} later plays were judged as redials: {}",
        c.redials,
        c.redial_seen,
        rig.state()
    );
    cleanup_nodes(&mut rig.nodes).await;
}
