//! The census of the node's state, and the scan that keeps a peer's record
//! closed.
//!
//! Every field of `Node`, of the probes, of the sessions, of the supervisor, of
//! the names, of the peer table, of the path driver, and of the runtime and its
//! parts is listed here with what holds it: one of this module's per-peer map
//! wrappers, the facets of the
//! transition table whose rows it holds, or an exemption with its reason. The
//! fields of an owner in `fips-core` are listed in `fips_core::scan` in the
//! same way and read against its source by that crate's tests; here its facets
//! are held to those of the field of `Node` that has it. The list is read
//! against the struct's source, so a field added with no line, or a line left
//! for a field that is gone, fails whatever the field's type. A struct inside
//! another has a list of its own, and the facets of the two lists are the
//! same. That catches what a scan for types naming a peer cannot: a per-peer
//! map inside a new struct, or behind a type alias. What it still cannot catch
//! is a field put on the exempt list wrongly; the reason beside it is what a
//! reader checks.
//!
//! `fips_core::scan` reads the source, as rustfmt leaves it. Each source is read
//! with its line endings made LF, so a checkout that ends lines with CRLF reads
//! the same.

use std::sync::LazyLock;

use crate::node::settle::table::Facet;
use crate::testutil::with_lf;
use fips_core::scan::{self, Owner, assert_listed, fields, gaps, item, member, plant, without};

/// What holds a field.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// One of the per-peer map wrappers of `node::settle`.
    Table,
    /// The state the table's rows name by these facets.
    Facets(&'static [Facet]),
    /// No change to a held peer writes it, for the reason given.
    Exempt(&'static str),
}

use Held::{Exempt, Facets, Table};

/// A struct's fields, each with what holds it.
type List<'a> = &'a [(&'a str, Held)];

const NODE_WIDE: &str = "node-wide: it holds nothing per peer";
const CHANNEL: &str = "a channel end: it carries events, not state";
const LATCH: &str = "a node-wide log latch or budget";
const COUNTS: &str = "node-wide counters, which a peer's changes add to and never reset";
const SNAPSHOT: &str = "a read copy the tick republishes from the live state";
const PACING: &str = "a node-wide pacing stamp";
const ANCHOR: &str = "a stateless decision anchor";
const TEST: &str = "a test's override of a clock or a tick";
const COUNT: &str = "a test's count of the inputs the node handed the settlement core";
const BY_DEST: &str =
    "keyed by a destination, a link peer or not; no change to a held peer writes it";
const BUDGET: &str = "a rate budget that refills on its own clock; no change to a peer clears it";
const HELD: &str = "held for the destination's next session, which a removal keeps";
const OPEN_BUF: &str =
    "working memory a rekey machine opens one frame into; it means nothing between calls";
const FROM_FILES: &str = "loaded from the configuration and its files, not from a peering";

/// The map wrappers of this module the peer table can hold.
const WRAPPERS: &[&str] = &[
    "PeerMap",
    "LinkTable",
    "HandshakeMap",
    "BindMap",
    "RedialMap",
];

/// Every field of `Node`, with what holds it.
const NODE: &[(&str, Held)] = &[
    ("context", Exempt(NODE_WIDE)),
    ("supervisor", Exempt(NODE_WIDE)),
    (
        "work",
        Exempt("what is left of the event being handled; it holds nothing between events"),
    ),
    ("tree_state", Facets(&[Facet::Tree])),
    ("bloom_state", Facets(&[Facet::Bloom])),
    ("coord_cache", Exempt(BY_DEST)),
    ("path_mtus", Facets(&[Facet::PathMtu])),
    (
        "runtime",
        Facets(&[Facet::Verified, Facet::Connection, Facet::Bootstrap]),
    ),
    (
        "peers",
        Facets(&[
            Facet::Dampener,
            Facet::Silent,
            Facet::Replayed,
            Facet::Records,
        ]),
    ),
    ("sessions", Facets(&[Facet::Session])),
    ("identity_cache", Facets(&[Facet::Identity])),
    ("tun_hold", Exempt(HELD)),
    ("native", Exempt(NODE_WIDE)),
    ("native_hold", Exempt(HELD)),
    ("lookups", Facets(&[Facet::LookupBackoff])),
    ("probes", Exempt(BY_DEST)),
    ("stats", Exempt(COUNTS)),
    ("metrics", Exempt(COUNTS)),
    ("stats_history", Exempt(COUNTS)),
    ("peers_by_index", Table),
    ("index_budget", Exempt(LATCH)),
    ("version_budget", Exempt(LATCH)),
    ("length_budget", Exempt(LATCH)),
    ("handshake_budget", Exempt(LATCH)),
    ("msgtype_budget", Exempt(LATCH)),
    (
        "tree_carry",
        Exempt("a mutation-lane break's stamp, taken by the install that follows"),
    ),
    (
        "paths",
        Facets(&[
            Facet::PathConnects,
            Facet::PathCloses,
            Facet::PathListings,
            Facet::PathCarrier,
        ]),
    ),
    ("setup_clock", Exempt(TEST)),
    ("peer_error_budget", Exempt(BUDGET)),
    ("coord_hint_budget", Exempt(BUDGET)),
    ("routing", Exempt(BY_DEST)),
    ("mmp", Exempt(ANCHOR)),
    ("broken_quorum", Exempt(BY_DEST)),
    ("peering", Facets(&[Facet::Reconnect])),
    ("last_parent_reeval", Exempt(PACING)),
    ("last_congestion_log", Exempt(PACING)),
    ("estimated_mesh_size", Exempt(NODE_WIDE)),
    ("last_mesh_size_log", Exempt(PACING)),
    ("seq_origin", Exempt(NODE_WIDE)),
    ("names", Exempt(FROM_FILES)),
    (
        "decrypt_registered_sessions",
        Exempt(
            "follows the rekey machine's indices: registered as a worker takes a \
             session, dropped at its revoke",
        ),
    ),
    ("open_buf", Exempt(OPEN_BUF)),
];

/// Every field of the peer table, with what holds it.
const PEERS: &[(&str, Held)] = &[
    ("peers", Table),
    (
        "core",
        Facets(&[Facet::Dampener, Facet::Silent, Facet::Replayed]),
    ),
    ("links", Table),
    ("handshakes", Table),
    (
        "connects",
        Exempt("the dials still connecting: none is a held peer's, and each goes with its link"),
    ),
    ("redials", Table),
    ("inputs", Exempt(COUNT)),
    (
        "indices",
        Exempt("allocates the indices the rekey machine holds, whose row says when they go"),
    ),
    ("next_link", Exempt("an allocator's next value")),
    ("records", Facets(&[Facet::Records])),
    ("limiter", Exempt(BUDGET)),
];

/// Every field of the node's probes, with what holds it.
const PROBES: &[(&str, Held)] = &[
    ("jobs", Exempt(BY_DEST)),
    ("claims", Exempt(BY_DEST)),
    ("next_id", Exempt("an allocator's next value")),
];

/// Every field of the node's sessions, with what holds it.
const SESSIONS: &[(&str, Held)] = &[
    ("table", Facets(&[Facet::Session])),
    ("setups", Exempt(BUDGET)),
    ("replies", Exempt(BY_DEST)),
    ("open_buf", Exempt(OPEN_BUF)),
    (
        "reported",
        Exempt("what came of one tick's reports; it is empty between ticks"),
    ),
    (
        "unopened",
        Exempt("why one session could not be opened, until whoever wanted it is told"),
    ),
    ("stats", Exempt(COUNTS)),
];

/// Every field of the lifecycle supervisor, with what holds it.
// The machine comes first: the scan is tried without the first field listed,
// and the machine has a `state` of its own in the same source.
const SUPERVISOR: &[(&str, Held)] = &[
    (
        "fsm",
        Exempt("the node's children, its transports and tasks, not its peers"),
    ),
    ("state", Exempt(NODE_WIDE)),
];

/// Every field of the node's names, with what holds it.
const NAMES: &[(&str, Held)] = &[
    ("hosts", Exempt(FROM_FILES)),
    ("aliases", Exempt(FROM_FILES)),
];

/// Every field of the path driver, with what holds it.
const PATH_DRIVER: &[(&str, Held)] = &[
    ("connecting", Facets(&[Facet::PathConnects])),
    ("closing", Facets(&[Facet::PathCloses])),
    (
        "wake",
        Exempt("a deadline the tick takes again from the machines' own wakes"),
    ),
    ("polls", Exempt(TEST)),
    ("carrier", Facets(&[Facet::PathCarrier])),
    ("listings", Facets(&[Facet::PathListings])),
];

/// Every field of the node's transports, with what holds it.
const TRANSPORTS: &[(&str, Held)] = &[
    ("handles", Facets(&[Facet::Verified, Facet::Connection])),
    ("drops", Exempt("keyed by transport, not by peer")),
    ("adopted", Facets(&[Facet::Bootstrap])),
    ("next_id", Exempt("an allocator's next value")),
    (
        "sockets",
        Exempt("watches that a teardown reads; they keep no socket open"),
    ),
];

/// Every field of the record of adopted transports, with what holds it.
const ADOPTED: &[(&str, Held)] = &[
    ("ids", Facets(&[Facet::Bootstrap])),
    ("peers", Facets(&[Facet::Bootstrap])),
];

/// Every field of the runtime, with what holds it.
const RUNTIME: &[(&str, Held)] = &[
    ("seams", Exempt(NODE_WIDE)),
    (
        "features",
        Exempt("the handles of the Nostr and mDNS rendezvous"),
    ),
    (
        "pools",
        Exempt("worker threads and the channels they answer on"),
    ),
    (
        "adapter",
        Exempt("the IPv6 adapter's handles and the ends of its link"),
    ),
    (
        "transports",
        Facets(&[Facet::Verified, Facet::Connection, Facet::Bootstrap]),
    ),
    ("inlets", Exempt(CHANNEL)),
    ("watch", Exempt(NODE_WIDE)),
    // Each record names its epoch, and one whose epoch is gone is dropped
    // when the queue is read.
    ("unsent", Exempt(CHANNEL)),
    ("acl", Exempt(FROM_FILES)),
    ("published", Exempt(SNAPSHOT)),
];

/// Every field of the runtime's published snapshots, with what holds it.
const PUBLISHED: &[(&str, Held)] = &[
    ("stats", Exempt(SNAPSHOT)),
    ("routing", Exempt(SNAPSHOT)),
    ("entities", Exempt(SNAPSHOT)),
    ("native", Exempt(SNAPSHOT)),
];

/// Every field of the runtime's seams, with what holds it.
const SEAMS: &[(&str, Held)] = &[
    ("udp_fd_tx", Exempt(CHANNEL)),
    ("ble_radio", Exempt(NODE_WIDE)),
    ("tick", Exempt(TEST)),
    ("gone", Exempt("a test's list of the sessions that ended")),
];

/// Every field of the runtime's features, with what holds it.
const FEATURES: &[(&str, Held)] = &[
    (
        "nostr",
        Exempt("the engine's handle and what it was last sent, nothing of a peer"),
    ),
    (
        "lan",
        Exempt("the engine's handle: what it finds is held by the peering state"),
    ),
];

/// Every field of the runtime's inlets, with what holds it.
const INLETS: &[(&str, Held)] = &[
    ("packet_tx", Exempt(CHANNEL)),
    ("packet_rx", Exempt(CHANNEL)),
    ("child_exit_tx", Exempt(CHANNEL)),
    ("child_exit_rx", Exempt(CHANNEL)),
    ("presence_tx", Exempt(CHANNEL)),
    ("presence_rx", Exempt(CHANNEL)),
    ("exit_rx", Exempt(CHANNEL)),
    ("netmon_rx", Exempt(CHANNEL)),
];

/// Every field of the runtime's pools, with what holds it.
const POOLS: &[(&str, Held)] = &[
    ("events_rx", Exempt(CHANNEL)),
    (
        "encrypt",
        Exempt("worker threads, each holding a frame only while it seals and sends it"),
    ),
    (
        "decrypt",
        Exempt(
            "worker threads, whose sessions follow the rekey machine's indices: \
             registered at an offer, dropped at the revoke",
        ),
    ),
    ("events_tx", Exempt(CHANNEL)),
    ("reports", Exempt(CHANNEL)),
    ("staged", Exempt("the pools a test hands to the next start")),
];

/// Every field of the runtime's adapter, with what holds it.
const ADAPTER: &[(&str, Held)] = &[
    (
        "ipv6tun",
        Exempt(
            "the adapter's handles: what they hold per peer is the adapter's copy, \
             which it changes on the node's messages",
        ),
    ),
    ("host_link", Exempt(CHANNEL)),
    ("datagram_rx", Exempt(CHANNEL)),
    ("learned_rx", Exempt(CHANNEL)),
    ("mtu", Exempt(NODE_WIDE)),
];

/// Every field of the runtime's watch, with what holds it.
const WATCH: &[(&str, Held)] = &[
    ("task", Exempt("the network detector's task")),
    ("trigger", Exempt(NODE_WIDE)),
];

/// The setters `ActivePeer` has, the last three only under `cfg(test)`. A
/// peer's state changes by the event that changes it, not by a setter, so a
/// new setter takes a line here only with a reason its state has no event.
/// `set_fed` writes no state of the peer's: it sets the test's mark
/// that the live audit's `links-mirror` and the node's resync read, put back
/// around the frame's accounting and cleared by the resync.
const SETTERS: &[&str] = &[
    "set_connected_udp",
    "set_handshake_msg2",
    "set_tree_announce_min_interval_ms",
    "set_last_tree_announce_sent_ms",
    "set_link_id",
    "set_current_addr",
    "set_remote_epoch",
    "set_fed",
];

static NODE_SOURCE: LazyLock<String> = LazyLock::new(|| with_lf(include_str!("../../mod.rs")));
static SUPERVISOR_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../lifecycle/supervisor.rs")));
static PEERS_SOURCE: LazyLock<String> = LazyLock::new(|| with_lf(include_str!("../peers/mod.rs")));
static PROBES_SOURCE: LazyLock<String> = LazyLock::new(|| with_lf(include_str!("../../probes.rs")));
static SESSIONS_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../session/table/mod.rs")));
static NAMES_SOURCE: LazyLock<String> = LazyLock::new(|| with_lf(include_str!("../../names.rs")));
static PATH_SOURCE: LazyLock<String> = LazyLock::new(|| with_lf(include_str!("../peers/paths.rs")));
static RUNTIME_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/mod.rs")));
static PUBLISHED_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/published.rs")));
static SEAMS_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/seams.rs")));
static FEATURES_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/features.rs")));
static INLETS_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/inlets.rs")));
static POOLS_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/pools.rs")));
static ADAPTER_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/adapter.rs")));
static TRANSPORTS_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/transports.rs")));
static ADOPTED_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/adopted.rs")));
static WATCH_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../runtime/watch.rs")));
static ACTIVE_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../../peer/active.rs")));
static DATA_SOURCE: LazyLock<String> =
    LazyLock::new(|| with_lf(include_str!("../../../peer/data.rs")));

/// Where the facets of a struct's list differ from those of the field that
/// holds the struct, each list given with its struct's name: each facet only
/// one of the two names. A field that is not listed by facets holds none.
fn split(outer: (&str, List), field: &str, inner: (&str, List)) -> Vec<String> {
    let (outer, listed) = outer;
    let (inner, parts) = inner;
    let Some((_, held)) = listed.iter().find(|(name, _)| *name == field) else {
        return vec![format!("{outer}.{field} has no line")];
    };
    let whole = match held {
        Facets(facets) => *facets,
        Table | Exempt(_) => &[],
    };
    let mut wrong = Vec::new();
    for (part, held) in parts {
        if let Facets(facets) = held {
            for facet in facets.iter().filter(|facet| !whole.contains(facet)) {
                wrong.push(format!(
                    "{inner}.{part} holds {facet:?}, which {outer}.{field} does not list"
                ));
            }
        }
    }
    for facet in whole {
        if !parts
            .iter()
            .any(|(_, held)| matches!(held, Facets(facets) if facets.contains(facet)))
        {
            wrong.push(format!(
                "{outer}.{field} lists {facet:?}, which no field of {inner} holds"
            ));
        }
    }
    wrong
}

#[test]
fn every_node_field_has_an_owner_and_the_scan_finds_a_planted_one() {
    assert_eq!(
        gaps(&NODE_SOURCE, "Node", NODE),
        Vec::<String>::new(),
        "defect: the census of Node"
    );

    let planted = plant(&NODE_SOURCE, "Node", "    by_peer: HashMap<NodeAddr, u64>,");
    assert_eq!(
        gaps(&planted, "Node", NODE),
        ["Node.by_peer has no line"],
        "defect: a planted per-peer map is not found"
    );
    let planted = plant(&NODE_SOURCE, "Node", "    pub(crate) msg1_x: u64,");
    assert_eq!(
        gaps(&planted, "Node", NODE),
        ["Node.msg1_x has no line"],
        "defect: a planted field with a digit in its name is not found"
    );
    let planted = plant(&NODE_SOURCE, "Node", "    wrapped_x:\n        Option<u64>,");
    assert_eq!(
        gaps(&planted, "Node", NODE),
        ["Node.wrapped_x has no line"],
        "defect: a planted field whose type wraps is not found"
    );
    let planted = plant(
        &NODE_SOURCE,
        "Node",
        "    /// doc_x: a comment.\n    #[cfg(test)]\n    nested_x: HashMap<\n\
         \x20       inner_x: u64,\n    >,",
    );
    assert_eq!(
        gaps(&planted, "Node", NODE),
        ["Node.nested_x has no line"],
        "defect: a comment or a continuation line is read as a field"
    );
    assert_eq!(
        gaps(&without(&NODE_SOURCE, "seq_origin"), "Node", NODE),
        ["Node.seq_origin is listed and is not a field"],
        "defect: a removed field still listed is not found"
    );
}

/// Whether `Node` in `source` declares the field `first` before `second`, and
/// so drops it first.
fn drops_before(source: &str, first: &str, second: &str) -> bool {
    let at = |name: &str| {
        let place = fields(source, "Node")
            .iter()
            .position(|(_, f, _)| *f == name);
        place.unwrap_or_else(|| panic!("defect: Node has no field {name}"))
    };
    at(first) < at(second)
}

/// A node dropped without a stop drops its fields in the order they are
/// declared. The transports, in `runtime`, go before the peers, which own
/// their connected UDP sockets and the threads that drain them.
#[test]
fn a_dropped_node_drops_its_transports_before_its_peers() {
    assert!(
        drops_before(&NODE_SOURCE, "runtime", "peers"),
        "defect: Node declares its peers before its runtime"
    );
    let planted = plant(&NODE_SOURCE, "Node", "    early: settle::PeerTable,");
    assert!(
        !drops_before(&planted, "runtime", "early"),
        "defect: peers declared before the runtime are not found"
    );
}

#[test]
fn a_source_checked_out_with_crlf_line_endings_is_read_and_planted_in_as_its_lf_text() {
    let crlf = NODE_SOURCE.replace('\n', "\r\n");
    assert!(
        crlf.contains("struct Node {\r\n"),
        "precondition: a copy of the source with CRLF line endings"
    );
    let source = with_lf(&crlf);
    assert_eq!(
        gaps(&source, "Node", NODE),
        Vec::<String>::new(),
        "defect: the census of Node read from a CRLF checkout"
    );
    let planted = plant(&source, "Node", "    by_peer: HashMap<NodeAddr, u64>,");
    assert_eq!(
        gaps(&planted, "Node", NODE),
        ["Node.by_peer has no line"],
        "defect: a field planted in a CRLF checkout's source is not found"
    );
}

#[test]
fn every_path_driver_field_has_an_owner() {
    assert_eq!(
        gaps(&PATH_SOURCE, "PathDriver", PATH_DRIVER),
        Vec::<String>::new(),
        "defect: the census of the path driver"
    );

    let planted = plant(
        &PATH_SOURCE,
        "PathDriver",
        "    by_peer: HashMap<NodeAddr, u64>,",
    );
    assert_eq!(
        gaps(&planted, "PathDriver", PATH_DRIVER),
        ["PathDriver.by_peer has no line"],
        "defect: a planted per-peer map is not found"
    );
    let planted = plant(&PATH_SOURCE, "PathDriver", "    msg1_x: u64,");
    assert_eq!(
        gaps(&planted, "PathDriver", PATH_DRIVER),
        ["PathDriver.msg1_x has no line"],
        "defect: a planted field with a digit in its name is not found"
    );
    assert_eq!(
        gaps(&without(&PATH_SOURCE, "wake"), "PathDriver", PATH_DRIVER),
        ["PathDriver.wake is listed and is not a field"],
        "defect: a removed field still listed is not found"
    );
}

#[test]
fn every_field_of_the_parts_of_the_node_has_an_owner_and_the_scan_finds_a_planted_one() {
    let parts: [(&str, &str, List); 15] = [
        (&PEERS_SOURCE, "PeerTable", PEERS),
        (&PROBES_SOURCE, "Probes", PROBES),
        (&SESSIONS_SOURCE, "Sessions", SESSIONS),
        (&SUPERVISOR_SOURCE, "Supervisor", SUPERVISOR),
        (&NAMES_SOURCE, "Names", NAMES),
        (&RUNTIME_SOURCE, "Runtime", RUNTIME),
        (&SEAMS_SOURCE, "Seams", SEAMS),
        (&FEATURES_SOURCE, "Features", FEATURES),
        (&INLETS_SOURCE, "Inlets", INLETS),
        (&POOLS_SOURCE, "Pools", POOLS),
        (&ADAPTER_SOURCE, "Adapter", ADAPTER),
        (&WATCH_SOURCE, "Watch", WATCH),
        (&TRANSPORTS_SOURCE, "Transports", TRANSPORTS),
        (&ADOPTED_SOURCE, "Adopted", ADOPTED),
        (&PUBLISHED_SOURCE, "Published", PUBLISHED),
    ];
    for (source, name, census) in parts {
        assert_listed(source, name, census);
    }
}

/// The field of `Node` that holds each owner of `fips-core`. The owner's own
/// fields are listed there, and read against its source by that crate's tests.
const CORE_OWNERS: &[(&str, &str)] = &[
    ("lookups", "Lookups<I>"),
    ("native_hold", "NativeHold"),
    ("tun_hold", "TunHold<I>"),
    ("identity_cache", "IdentityCache"),
    ("path_mtus", "PathMtus<I>"),
];

/// What holds each field of a `fips-core` owner, in this module's words.
fn core_list(owner: &Owner) -> Vec<(&'static str, Held)> {
    let held = |held: &scan::Held| match *held {
        scan::Held::Exempt(reason) => Exempt(reason),
        scan::Held::Facet(name) => {
            let of_name = |facet: &Facet| format!("{facet:?}") == name;
            let at = Facet::ALL.iter().position(of_name);
            let at = at.unwrap_or_else(|| panic!("defect: the table has no facet {name}"));
            Facets(&Facet::ALL[at..=at])
        }
    };
    let fields = owner.fields.iter();
    fields.map(|(field, by)| (*field, held(by))).collect()
}

#[test]
fn an_owner_in_the_core_and_the_field_that_holds_it_name_the_same_facets() {
    let listed: Vec<&str> = CORE_OWNERS.iter().map(|(_, name)| *name).collect();
    let owners: Vec<&str> = scan::OWNERS.iter().map(|owner| owner.name).collect();
    assert_eq!(listed, owners, "defect: an owner no field is named for");
    for ((field, name), owner) in CORE_OWNERS.iter().zip(scan::OWNERS) {
        let parts = core_list(owner);
        assert_eq!(
            split(("Node", NODE), field, (name, &parts)),
            Vec::<String>::new(),
            "defect: the facets of Node.{field}"
        );
        let node: Vec<(&str, Held)> = NODE.iter().filter(|(f, _)| f != field).copied().collect();
        let node = [&node[..], &[(*field, Exempt(NODE_WIDE))]].concat();
        let backed = parts.iter().filter(|(_, held)| matches!(held, Facets(_)));
        assert_eq!(
            split(("Node", &node), field, (name, &parts)).len(),
            backed.count(),
            "defect: a facet of {name} that Node.{field} does not list is not found"
        );
    }
}

#[test]
fn a_struct_and_the_field_that_holds_it_name_the_same_facets() {
    for (outer, field, inner) in [
        (("Node", NODE), "peers", ("PeerTable", PEERS)),
        (("Node", NODE), "probes", ("Probes", PROBES)),
        (("Node", NODE), "sessions", ("Sessions", SESSIONS)),
        (("Node", NODE), "supervisor", ("Supervisor", SUPERVISOR)),
        (("Node", NODE), "names", ("Names", NAMES)),
        (("Node", NODE), "paths", ("PathDriver", PATH_DRIVER)),
        (("Transports", TRANSPORTS), "adopted", ("Adopted", ADOPTED)),
        (("Node", NODE), "runtime", ("Runtime", RUNTIME)),
        (("Runtime", RUNTIME), "seams", ("Seams", SEAMS)),
        (("Runtime", RUNTIME), "features", ("Features", FEATURES)),
        (
            ("Runtime", RUNTIME),
            "transports",
            ("Transports", TRANSPORTS),
        ),
        (("Runtime", RUNTIME), "inlets", ("Inlets", INLETS)),
        (("Runtime", RUNTIME), "pools", ("Pools", POOLS)),
        (("Runtime", RUNTIME), "adapter", ("Adapter", ADAPTER)),
        (("Runtime", RUNTIME), "watch", ("Watch", WATCH)),
        (("Runtime", RUNTIME), "published", ("Published", PUBLISHED)),
    ] {
        assert_eq!(
            split(outer, field, inner),
            Vec::<String>::new(),
            "defect: the facets of {}.{field}",
            outer.0
        );
    }

    let held: List = &[("x", Facets(&[Facet::Session]))];
    let exempt: List = &[("x", Exempt(NODE_WIDE))];
    assert_eq!(
        split(("Outer", exempt), "x", ("Inner", held)),
        ["Inner.x holds Session, which Outer.x does not list"],
        "defect: a facet inside an exempt field is not found"
    );
    assert_eq!(
        split(("Outer", held), "x", ("Inner", exempt)),
        ["Outer.x lists Session, which no field of Inner holds"],
        "defect: a facet nothing inside the field holds is not found"
    );
    assert_eq!(
        split(("Outer", held), "y", ("Inner", held)),
        ["Outer.y has no line"],
        "defect: a field that is not listed is not found"
    );
}

#[test]
fn every_exemption_has_a_reason_every_facet_a_field_and_every_map_wrapper_the_table() {
    for (field, held) in NODE
        .iter()
        .chain(PEERS)
        .chain(PROBES)
        .chain(SESSIONS)
        .chain(SUPERVISOR)
        .chain(NAMES)
        .chain(PATH_DRIVER)
        .chain(TRANSPORTS)
        .chain(ADOPTED)
        .chain(RUNTIME)
        .chain(SEAMS)
        .chain(FEATURES)
        .chain(INLETS)
        .chain(POOLS)
        .chain(ADAPTER)
        .chain(WATCH)
        .chain(PUBLISHED)
    {
        if let Exempt(reason) = held {
            assert!(
                !reason.trim().is_empty(),
                "defect: {field} is exempt with no reason"
            );
        }
    }

    for facet in Facet::ALL {
        assert!(
            NODE.iter()
                .any(|(_, held)| matches!(held, Facets(facets) if facets.contains(facet))),
            "defect: {facet:?} is held by no field of Node"
        );
    }

    for (_, field, ty) in fields(&NODE_SOURCE, "Node") {
        let listed = NODE.iter().find(|(f, _)| *f == field).map(|(_, held)| held);
        // The peer table and the path driver are no map wrappers. Their own
        // fields are listed, and the table's are asked below.
        let parts = ["settle::PeerTable", "settle::PathDriver"];
        let wrapper = ty.starts_with("settle::") && !parts.contains(&ty);
        assert_eq!(
            wrapper,
            matches!(listed, Some(Table)),
            "defect: Node.{field}, of type {ty}, is a map wrapper of this module \
             exactly when the census says the table holds it"
        );
    }
    // Nor is the settlement core's table, which the peer table holds: it has the
    // link records the link table's index is derived from, the handshake legs,
    // keyed by the link table's numbers, the restart gates' facets and the peers
    // it holds.
    for (_, field, ty) in fields(&PEERS_SOURCE, "PeerTable") {
        let listed = PEERS.iter().find(|(f, _)| *f == field);
        assert_eq!(
            WRAPPERS.contains(&ty),
            matches!(listed, Some((_, Table))),
            "defect: PeerTable.{field}, of type {ty}, is a map wrapper of this module \
             exactly when the census says the table holds it"
        );
    }
}

/// The name of each `fn set_` method in `ActivePeer`'s impl in `source`.
fn setters(source: &str) -> Vec<&str> {
    item(source, "impl ActivePeer {")
        .expect("precondition: an impl ActivePeer in the source")
        .into_iter()
        .filter_map(member)
        .filter_map(|(_, rest)| rest.strip_prefix("fn "))
        .filter(|rest| rest.starts_with("set_"))
        .map(|rest| rest.split(['(', '<']).next().unwrap_or_default())
        .collect()
}

/// Each field of `PeerData` in `source` that is not `pub(super)`, with its
/// visibility.
fn opened(source: &str) -> Vec<String> {
    fields(source, "PeerData")
        .into_iter()
        .filter(|(vis, _, _)| *vis != "pub(super)")
        .map(|(vis, field, _)| format!("{vis} {field}").trim().to_string())
        .collect()
}

#[test]
fn no_setter_beyond_the_list_and_the_scan_finds_a_planted_one() {
    let mut found = setters(&ACTIVE_SOURCE);
    found.sort_unstable();
    let mut listed = SETTERS.to_vec();
    listed.sort_unstable();
    assert_eq!(
        found, listed,
        "defect: ActivePeer's setters are not the listed ones"
    );

    let planted = ACTIVE_SOURCE.replacen(
        "impl ActivePeer {\n",
        "impl ActivePeer {\n    /// fn set_y is a comment.\n\
         \x20   pub(crate) fn set_x(&mut self) {}\n",
        1,
    );
    assert_ne!(
        planted, *ACTIVE_SOURCE,
        "precondition: the impl to plant in"
    );
    assert!(
        setters(&planted).contains(&"set_x"),
        "defect: a planted setter is not found"
    );
    assert!(
        !setters(&planted).contains(&"set_y"),
        "defect: a comment is read as a setter"
    );

    assert_eq!(
        opened(&DATA_SOURCE),
        Vec::<String>::new(),
        "defect: a field of PeerData is open beyond the peer module"
    );
    assert!(
        fields(&DATA_SOURCE, "PeerData").len() > 1,
        "precondition: the scan reads PeerData's fields"
    );
    let planted = plant(
        &DATA_SOURCE,
        "PeerData",
        "    pub(crate) wide_x: u64,\n    pub open_x: u64,",
    );
    assert_eq!(
        opened(&planted),
        ["pub(crate) wide_x", "pub open_x"],
        "defect: a planted open field of PeerData is not found"
    );
    let planted = format!(
        "{}\npub(crate) struct Departed {{\n    pub heard: bool,\n\
         \x20   pub frame_heard: bool,\n}}\n",
        *DATA_SOURCE
    );
    assert_eq!(
        opened(&planted),
        Vec::<String>::new(),
        "defect: the open fields of what a removal hands over are read as the record's"
    );
}
