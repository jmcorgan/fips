//! The scan that keeps each change of the peer table to the places that make
//! it.
//!
//! The table's fields are private, so nothing changes them but its methods. That
//! leaves open who calls one: a second place that closes a link, or takes a
//! handshake's leg off the core, compiles and is right about the table while the
//! node around it is not. So each method of the table that changes it has a line
//! here with the functions outside the table that call it, and one more caller,
//! or one fewer, is a change of this list.
//!
//! A few changes of a peer have no method yet, and take the peer itself to
//! change: [`OPEN`] lists those, each with its reason, and no more may join
//! them.
//!
//! A call is found by the name the node gives the table, `peers`. A call through
//! another name would not be, so the scan also finds each way to come by one: a
//! borrow of the whole table to write, a pattern that takes it out of the node,
//! and another table put in its place.
//!
//! A function of the node that only passes a change on would leave its callers off
//! the list, so [`WRAPPERS`] lists those functions, with who calls each. It stops
//! there: who calls a function that does more than that is not listed.

use super::scans::{STEPS, calls_of, reads, test_only, within};
use crate::node::tests::survivors::{label, sources};
use fips_core::scan::tokens;
use std::collections::BTreeSet;
use std::path::Path;

/// The table's directory, as `label` names it below `src/`.
const TABLE: &str = "node/settle/peers/";

/// The method that hands out a peer to be changed in place.
const WHOLE: &str = "get_mut";

/// The functions outside the table that call [`WHOLE`], each with its file and
/// why no method of the table makes its change. The list only gets shorter: a
/// new change of a peer is a method, named for what happened.
const OPEN: &[(&str, &str, &str)] = &[
    (
        "node/dataplane/encrypted.rs",
        "account_authentic",
        "one frame is counted on its path, its link and its session, and what \
         the node does next is read off the peer between the counts",
    ),
    (
        "node/handlers/mmp.rs",
        "handle_receiver_report",
        "the lines about the report are logged between the steps that take it",
    ),
    (
        "node/mod.rs",
        "get_peer_mut",
        "the public method that hands a peer out; nothing of the node calls it",
    ),
    (
        "node/mod.rs",
        "send_frame",
        "the counter is taken after checks that read the transport, from the \
         peer the header was read from",
    ),
];

/// Each other method of the table that changes it, but for the [`STEPS`] of the
/// settlement core, whose callers `scans.rs` lists with their reasons: the
/// functions outside the table that call it, each with its file.
const WRITERS: &[(&str, &[(&str, &str)])] = &[
    (
        "add_handshake",
        &[
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/handlers/redial.rs", "arm_redial"),
            ("node/lifecycle/mod.rs", "initiate_connection_from"),
        ],
    ),
    ("admit_msg1", &[("node/handlers/handshake.rs", "msg1_body")]),
    (
        "adopt_dial",
        &[
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/handlers/redial.rs", "adopt_redial"),
        ],
    ),
    (
        "announced_tree",
        &[("node/tree.rs", "send_tree_announce_to_peer")],
    ),
    (
        "answered_off",
        &[("node/handlers/handshake.rs", "msg1_to_link")],
    ),
    ("bind", &[("node/handlers/rekey.rs", "run_link_outputs")]),
    (
        "bind_link",
        &[
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/handlers/redial.rs", "arm_redial"),
            ("node/lifecycle/mod.rs", "initiate_connection_from"),
        ],
    ),
    (
        "carried_tree",
        &[("node/settle/exec/install.rs", "install")],
    ),
    ("carrier_read", &[("node/handlers/path.rs", "read_carrier")]),
    ("carrier_uses", &[("node/handlers/path.rs", "read_carrier")]),
    (
        "carry_tree",
        &[
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/handlers/redial.rs", "swap_redial"),
        ],
    ),
    (
        "charge_path",
        &[("node/dataplane/encrypted.rs", "charge_failure")],
    ),
    ("claim_path", &[("node/settle/exec/paths.rs", "link_claim")]),
    (
        "clear_path_udp",
        &[("node/settle/exec/paths.rs", "clear_old")],
    ),
    (
        "clear_udp",
        &[(
            "node/dataplane/connected_udp.rs",
            "clear_connected_udp_for_peer",
        )],
    ),
    (
        "close_later",
        &[("node/settle/exec/paths.rs", "queue_closes")],
    ),
    ("close_link", &[("node/mod.rs", "remove_link")]),
    ("connect_out", &[("node/lifecycle/mod.rs", "open_dial")]),
    ("count_line", &[("node/handlers/handshake.rs", "shown")]),
    (
        "count_refused",
        &[("node/handlers/handshake.rs", "refuse_silent")],
    ),
    ("cut_over", &[("node/handlers/rekey.rs", "link_cutover")]),
    ("drop_entry", &[("node/mod.rs", "remove_handshake")]),
    (
        "drop_handshake",
        &[("node/settle/exec/end.rs", "drop_handshake")],
    ),
    (
        "ensure_handshake",
        &[("node/lifecycle/mod.rs", "prepare_outbound_msg1")],
    ),
    (
        "expire_pairs",
        &[("node/handlers/path_intake.rs", "intake_expire")],
    ),
    ("file_record", &[("node/settle/exec/remove.rs", "remove")]),
    (
        "follow_link",
        &[("node/settle/exec/paths.rs", "link_follow")],
    ),
    (
        "forget_connect",
        &[("node/lifecycle/mod.rs", "admin_removal")],
    ),
    (
        "forget_pairs",
        &[("node/handlers/path_intake.rs", "paths_renewed")],
    ),
    (
        "forget_waiting",
        &[("node/settle/exec/remove.rs", "remove")],
    ),
    (
        "frame_authentic",
        &[
            ("node/dataplane/encrypted.rs", "frame_body"),
            (
                "node/dataplane/encrypted.rs",
                "process_authentic_fmp_plaintext",
            ),
        ],
    ),
    (
        "frame_failed",
        &[
            ("node/dataplane/encrypted.rs", "log_decrypt_failure"),
            (
                "node/dataplane/encrypted.rs",
                "process_decrypt_failure_report",
            ),
        ],
    ),
    (
        "frame_sent",
        &[
            ("node/handlers/session/send.rs", "send_by_worker"),
            ("node/mod.rs", "send_frame"),
        ],
    ),
    ("frame_unsent", &[("node/handlers/mmp.rs", "drain_unsent")]),
    ("free_lease", &[("node/settle/decide.rs", "free_lease")]),
    (
        "handshake_mut",
        &[
            ("node/handlers/handshake.rs", "install_handshake"),
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/handlers/handshake.rs", "promote"),
            ("node/handlers/redial.rs", "adopt_redial"),
            ("node/handlers/redial.rs", "send_on_leg"),
            ("node/handlers/timeout.rs", "cleanup_stale_connection"),
            ("node/lifecycle/mod.rs", "prepare_outbound_msg1"),
            ("node/lifecycle/mod.rs", "send_stored_msg1"),
            ("node/settle/exec/install.rs", "setup_note"),
        ],
    ),
    (
        "heartbeat_sent",
        &[
            ("node/handlers/mmp.rs", "heartbeats_body"),
            (
                "node/handlers/netmon.rs",
                "heartbeat_moved_peers_after_net_change",
            ),
        ],
    ),
    (
        "heartbeat_tried",
        &[
            ("node/handlers/mmp.rs", "heartbeats_body"),
            (
                "node/handlers/netmon.rs",
                "heartbeat_moved_peers_after_net_change",
            ),
        ],
    ),
    (
        "hold_link",
        &[
            ("node/settle/exec/cross.rs", "hold_dial"),
            ("node/settle/exec/install.rs", "install"),
        ],
    ),
    ("install", &[("node/settle/exec/install.rs", "install")]),
    (
        "lease",
        &[
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/handlers/redial.rs", "arm_redial"),
            ("node/lifecycle/mod.rs", "prepare_outbound_msg1"),
        ],
    ),
    (
        "lease_handshake",
        &[
            ("node/handlers/handshake.rs", "install_handshake"),
            ("node/handlers/handshake.rs", "installed"),
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/handlers/redial.rs", "adopt_redial"),
            ("node/handlers/redial.rs", "swap_redial"),
        ],
    ),
    (
        "left_pair",
        &[
            ("node/dataplane/encrypted.rs", "account_authentic"),
            ("node/handlers/path.rs", "run_outputs"),
        ],
    ),
    (
        "link_connected",
        &[("node/lifecycle/mod.rs", "connects_body")],
    ),
    ("link_frame", &[("node/handlers/rekey.rs", "link_frame")]),
    ("link_mut", &[("node/mod.rs", "get_link_mut")]),
    ("list_pair", &[("node/handlers/path_intake.rs", "intake")]),
    (
        "list_pairs",
        &[("node/handlers/path_intake.rs", "offer_configured")],
    ),
    (
        "may_announce_tree",
        &[("node/tree.rs", "send_tree_announce_to_peer")],
    ),
    (
        "metrics_logged",
        &[("node/handlers/mmp.rs", "check_mmp_reports")],
    ),
    (
        "move_carrier",
        &[("node/settle/exec/cross.rs", "hold_dial")],
    ),
    ("next_link_id", &[("node/mod.rs", "allocate_link_id")]),
    ("note_redial", &[("node/handlers/redial.rs", "arm_redial")]),
    (
        "note_setup",
        &[("node/settle/exec/install.rs", "setup_note")],
    ),
    ("open_link", &[("node/mod.rs", "add_link")]),
    (
        "owe_tree",
        &[
            ("node/tree.rs", "send_tree_announce_to_peer"),
            ("node/tree.rs", "tree_resend"),
        ],
    ),
    (
        "owe_tree_all",
        &[
            ("node/settle/exec/mod.rs", "effect"),
            ("node/settle/exec/remove.rs", "remove"),
        ],
    ),
    ("paths_due", &[("node/handlers/path.rs", "pathtick_body")]),
    (
        "place_in_tree",
        &[
            ("node/handlers/redial.rs", "swap_redial"),
            ("node/tree.rs", "handle_tree_announce"),
        ],
    ),
    (
        "receiver_report",
        &[("node/handlers/mmp.rs", "check_mmp_reports")],
    ),
    (
        "release_udp",
        &[("node/dataplane/connected_udp.rs", "close_udp_sockets")],
    ),
    (
        "rewake_paths",
        &[("node/handlers/path.rs", "pathtick_body")],
    ),
    ("seal", &[("node/handlers/session/send.rs", "seal_link")]),
    (
        "seal_prompt",
        &[("node/handlers/rekey.rs", "send_link_prompt")],
    ),
    (
        "seat_udp",
        &[(
            "node/dataplane/connected_udp.rs",
            "activate_connected_udp_for_peer",
        )],
    ),
    (
        "sender_report",
        &[("node/handlers/mmp.rs", "check_mmp_reports")],
    ),
    (
        "session_frame",
        &[("node/handlers/session/mod.rs", "note_session")],
    ),
    ("settle", &[("node/settle/exec/mod.rs", "effect")]),
    ("step_link", &[("node/handlers/rekey.rs", "step_link")]),
    ("step_path", &[("node/handlers/path.rs", "step_path")]),
    (
        "store_filter",
        &[
            ("node/bloom.rs", "store_filter"),
            ("node/handlers/redial.rs", "swap_redial"),
        ],
    ),
    (
        "take",
        &[
            ("node/mod.rs", "remove_peer"),
            ("node/settle/exec/remove.rs", "remove"),
        ],
    ),
    ("take_closing", &[("node/handlers/path.rs", "drain_closes")]),
    (
        "take_connect",
        &[("node/lifecycle/mod.rs", "connects_body")],
    ),
    ("take_leg", &[("node/mod.rs", "take_leg")]),
    (
        "take_record",
        &[("node/settle/exec/install.rs", "keyed_peer")],
    ),
    (
        "take_refused",
        &[
            ("node/handlers/handshake.rs", "note_peer_heard"),
            ("node/settle/exec/remove.rs", "note_refusal"),
        ],
    ),
    (
        "take_waiting",
        &[("node/handlers/path.rs", "poll_connects")],
    ),
    ("turn_link", &[("node/handlers/rekey.rs", "adopted")]),
    (
        "unbind",
        &[
            ("node/dataplane/encrypted.rs", "frame_body"),
            ("node/handlers/rekey.rs", "run_link_outputs"),
        ],
    ),
    (
        "wait_for",
        &[
            ("node/handlers/path.rs", "poll_connects"),
            ("node/handlers/path.rs", "run_outputs"),
        ],
    ),
    (
        "wake_paths",
        &[("node/dataplane/encrypted.rs", "account_authentic")],
    ),
    (
        "with_session",
        &[("node/settle/exec/install.rs", "keyed_peer")],
    ),
    (
        "withdraw_pair",
        &[("node/handlers/path_intake.rs", "intake_mdns")],
    ),
    (
        "worker_dropped",
        &[(
            "node/dataplane/encrypted.rs",
            "unregister_decrypt_worker_session",
        )],
    ),
    (
        "worker_took",
        &[("node/handlers/rekey.rs", "delegate_link_epoch")],
    ),
];

/// The functions that borrow, set or name a whole `peers` and take no table out of
/// a node, each with its file and what it does.
const OTHERS: &[(&str, &str, &str)] = &[
    (
        "node/lifecycle/mod.rs",
        "update_peers",
        "sets the peers of a configuration",
    ),
    ("node/mod.rs", "with_identity", "makes the node"),
    (
        "node/runtime/adopted.rs",
        "unused",
        "goes over the peers of the transports adopted from NAT traversals",
    ),
];

/// The functions of `Node` that pass a change on to the table and change nothing
/// else, so that a call of one is a call of the writer behind it: each with the
/// functions that call it. One with none is for the code outside this crate and
/// the tests.
const WRAPPERS: &[(&str, &[(&str, &str)])] = &[
    ("add_link", &[]),
    (
        "allocate_link_id",
        &[
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/lifecycle/mod.rs", "initiate_connection_from"),
        ],
    ),
    (
        "drop_handshake",
        &[
            ("node/handlers/handshake.rs", "installed"),
            ("node/handlers/handshake.rs", "promote"),
            ("node/settle/exec/end.rs", "drop_unsent_dial"),
            ("node/settle/exec/end.rs", "end_handshake"),
        ],
    ),
    (
        "free_lease",
        &[
            ("node/handlers/handshake.rs", "install_handshake"),
            ("node/handlers/handshake.rs", "installed"),
            ("node/handlers/handshake.rs", "msg1_body"),
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/handlers/handshake.rs", "promote"),
            ("node/handlers/handshake.rs", "send_answer"),
            ("node/handlers/redial.rs", "adopt_redial"),
            ("node/handlers/redial.rs", "arm_redial"),
            ("node/handlers/redial.rs", "swap_redial"),
            ("node/handlers/redial.rs", "yield_redial"),
            ("node/handlers/rekey.rs", "run_link_outputs"),
            ("node/handlers/timeout.rs", "cleanup_stale_connection"),
            ("node/handlers/timeout.rs", "reap_leg"),
            ("node/handlers/timeout.rs", "run_legs_out"),
            ("node/lifecycle/mod.rs", "prepare_outbound_msg1"),
            ("node/mod.rs", "drop_leg"),
            ("node/settle/decide.rs", "give_up"),
            ("node/settle/decide.rs", "take_removal"),
            ("node/settle/exec/cross.rs", "lease_freed"),
        ],
    ),
    ("get_link_mut", &[]),
    ("get_peer_mut", &[]),
    (
        "remove_handshake",
        &[
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/handlers/handshake.rs", "promote"),
            ("node/lifecycle/mod.rs", "connects_body"),
            ("node/lifecycle/mod.rs", "prepare_outbound_msg1"),
            ("node/settle/exec/remove.rs", "remove"),
        ],
    ),
    (
        "remove_link",
        &[
            ("node/handlers/handshake.rs", "msg2_body"),
            ("node/lifecycle/mod.rs", "connects_body"),
            ("node/settle/exec/cross.rs", "loser_removed"),
            ("node/settle/exec/remove.rs", "remove"),
        ],
    ),
    ("remove_peer", &[]),
    (
        "take_leg",
        &[
            ("node/handlers/handshake.rs", "install_handshake"),
            ("node/handlers/timeout.rs", "cleanup_stale_connection"),
            ("node/mod.rs", "drop_leg"),
        ],
    ),
];

/// What the calls of [`WRAPPERS`]' names are on when they are not on the node:
/// the table, a handshake's entry, whose own leg is taken, and the spanning tree's
/// state, which has peers of its own.
const NOT_NODE: &[&str] = &["entry", "peers", "tree_state"];

/// The methods of `PeerTable` in `source` that code outside its directory can
/// call to change it, but for those of test builds. `root` says that `source` is
/// the directory's `mod.rs`, whose `pub(super)` reaches outside it.
fn changes(source: &str, root: bool) -> Vec<String> {
    let toks = tokens(source);
    let words: Vec<&str> = toks.iter().map(|(_, word)| word.as_str()).collect();
    let word = |i: usize| words.get(i).copied().unwrap_or("");
    let before = |i: usize| i.checked_sub(1).map_or("", word);
    let mut found = Vec::new();
    // Whether the block is the table's, and whether it is of a trait, whose
    // methods have no visibility of their own.
    let (mut table, mut of_trait) = (false, false);
    for (i, this) in words.iter().enumerate() {
        // An item, and not the type of an argument.
        if *this == "impl" && ["", ";", "}", "]", "unsafe"].contains(&before(i)) {
            let header = words[i..].split(|word| *word == "{").next();
            let header = header.unwrap_or_default();
            let kind = header.iter().rposition(|word| *word == "for");
            of_trait = kind.is_some();
            table = header[kind.unwrap_or(0)..].contains(&"PeerTable");
        }
        if !table || *this != "fn" {
            continue;
        }
        if !of_trait && !reaches_out(&words[..i], root) {
            continue;
        }
        // Past any generics, to the arguments.
        let mut at = i + 2;
        if word(at) == "<" {
            let ends = |at| word(at) == ">" && word(at - 1) != "-" && word(at + 1) == "(";
            while at < words.len() && !ends(at) {
                at += 1;
            }
            at += 1;
        }
        // The receiver, in any of its forms: `&mut self`, `&'a mut self`,
        // `mut self`, `self: &mut Self`.
        let receiver = words.get(at + 1..).unwrap_or_default();
        let receiver = receiver.split(|word| [",", ")"].contains(word)).next();
        let receiver = receiver.unwrap_or_default();
        let writes = receiver.contains(&"self") && receiver.contains(&"mut");
        let name = word(i + 1);
        if writes && !test_only(source, name) {
            found.push(name.to_string());
        }
    }
    found
}

/// Whether the function that follows `before` can be called from outside the
/// table's directory: by any visibility but none, `pub(self)`, and `pub(super)`
/// in a file below its `root`.
fn reaches_out(before: &[&str], root: bool) -> bool {
    let kinds = ["const", "async", "unsafe"];
    let kept = before.iter().rposition(|word| !kinds.contains(word));
    let before = &before[..kept.map_or(0, |last| last + 1)];
    match before {
        [.., "pub"] => true,
        [.., "pub", "(", "self", ")"] => false,
        [.., "pub", "(", "super", ")"] => root,
        // `pub(crate)`, or `pub(in ..)` some part of it.
        [.., "crate", ")"] => true,
        [.., ")"] => {
            let open = before.iter().rposition(|word| *word == "(");
            open.is_some_and(|open| before[..open].ends_with(&["pub"]))
        }
        _ => false,
    }
}

/// The places in `source` that take a whole `peers` to write, each as its line
/// and function: that borrow it, that put another in its place, and that name it
/// among the fields of a node (`Node { peers: table, .. }`), which a pattern does
/// to take it under another name.
fn lent(source: &str) -> Vec<(usize, String)> {
    let toks = tokens(source);
    let fns = within(&toks);
    let words: Vec<&str> = toks.iter().map(|(_, word)| word.as_str()).collect();
    let word = |i: usize| words.get(i).copied().unwrap_or("");
    let mut found = BTreeSet::new();
    for i in 0..words.len() {
        let mut note = |at: usize| {
            found.insert((toks[at].0, fns[at].clone()));
        };
        match words[i] {
            "&" if word(i + 1) == "mut" => {
                // The path borrowed: names joined by dots.
                let mut at = i + 2;
                while word(at + 1) == "." {
                    at += 2;
                }
                if at > i + 2 && word(at) == "peers" {
                    note(i);
                }
            }
            // `==` and `=>` put nothing there.
            "." if reads(&toks, i + 1, &["peers", "="]) && !["=", ">"].contains(&word(i + 3)) => {
                note(i + 1);
            }
            // A literal or a pattern, and not the type's own item, a block of
            // its methods or a function that returns one.
            "Node" | "Self"
                if word(i + 1) == "{"
                    && !["struct", "impl", "for", ">"]
                        .contains(&i.checked_sub(1).map_or("", word)) =>
            {
                let mut depth = 0usize;
                for at in i + 1..words.len() {
                    match word(at) {
                        "{" | "(" | "[" => depth += 1,
                        "}" | ")" | "]" => depth -= 1,
                        "peers"
                            if depth == 1
                                && ["{", ",", "ref", "mut", "]"].contains(&word(at - 1)) =>
                        {
                            note(at);
                        }
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

/// The functions of `source` whose whole body is one call of a method of `names`
/// on the table.
fn passes_on(source: &str, names: &[&str]) -> Vec<String> {
    let toks = tokens(source);
    let words: Vec<&str> = toks.iter().map(|(_, word)| word.as_str()).collect();
    let mut found = Vec::new();
    for (i, _) in words.iter().enumerate().filter(|(_, word)| **word == "fn") {
        let Some(open) = words[i..].iter().position(|word| *word == "{") else {
            break;
        };
        let body = &words[i + open + 1..];
        let ["self", ".", "peers", ".", name, "(", args @ ..] = body else {
            continue;
        };
        let mut depth = 1usize;
        let end = args.iter().position(|word| {
            match *word {
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        let rest = end.map_or(&[][..], |end| &args[end + 1..]);
        if names.contains(name) && matches!(rest, ["}", ..] | [";", "}", ..]) {
            found.push(words[i + 1].to_string());
        }
    }
    found
}

/// The calls `found` in `source`, which is `file`'s, but for those of test
/// builds.
fn callers(file: &str, source: &str, found: Vec<(usize, String, String)>) -> Vec<Call> {
    let found = found.into_iter();
    let found = found.filter(|(_, function, _)| !test_only(source, function));
    found
        .map(|(_, function, what)| {
            let name = what.trim_matches(['.', '(']);
            let name = name.rsplit("::").next().unwrap_or(name);
            (name.to_string(), file.to_string(), function)
        })
        .collect()
}

/// A call that changes the table: the name called, and the file and the function
/// it is called from.
type Call = (String, String, String);

/// The calls that `list` allows.
fn lines(list: &[(&str, &[(&str, &str)])]) -> BTreeSet<Call> {
    let each = list.iter().flat_map(|(name, places)| {
        let places = places.iter();
        places.map(move |(file, function)| (*name, *file, *function))
    });
    each.map(|(name, file, function)| (name.into(), file.into(), function.into()))
        .collect()
}

/// The calls `found` in the sources are those `listed`, each and no more.
fn same(found: &BTreeSet<Call>, listed: &BTreeSet<Call>) {
    let more: Vec<_> = found.difference(listed).collect();
    assert!(
        more.is_empty(),
        "defect: the peer table is changed from a place not listed: {more:#?}"
    );
    let gone: Vec<_> = listed.difference(found).collect();
    assert!(
        gone.is_empty(),
        "defect: a listed place changes the table no more: {gone:#?}"
    );
}

#[test]
fn each_writer_of_the_peer_table_is_called_only_from_where_it_is_listed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let files: Vec<(String, String)> = files
        .iter()
        .map(|path| {
            let source = std::fs::read_to_string(path).expect("the source file reads");
            (label(&root, path), source)
        })
        .collect();

    let held = |name: &&String| {
        let name = name.as_str();
        !STEPS.contains(&name) && name != WHOLE
    };
    let found: Vec<String> = files
        .iter()
        .filter(|(file, _)| file.starts_with(TABLE))
        .flat_map(|(file, source)| changes(source, file.ends_with("/mod.rs")))
        .collect();
    for name in STEPS.iter().chain([&WHOLE]) {
        assert!(
            found.iter().any(|method| method == name),
            "precondition: {name} is a writer of the table"
        );
    }
    let writers: BTreeSet<&str> = found.iter().filter(held).map(String::as_str).collect();
    let listed: BTreeSet<&str> = WRITERS.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        writers, listed,
        "defect: the table's writers and their list"
    );

    let names: Vec<&str> = writers.iter().copied().chain([WHOLE]).collect();
    let wrappers: Vec<&str> = WRAPPERS.iter().map(|(name, _)| *name).collect();
    let (mut calls, mut through) = (BTreeSet::new(), BTreeSet::new());
    let mut whole = BTreeSet::new();
    for (file, source) in files.iter().filter(|(file, _)| !file.starts_with(TABLE)) {
        let of_table = |name: &str| name == "peers";
        let found = calls_of(source, of_table, &["PeerTable"], &names);
        calls.extend(callers(file, source, found));
        let of_node = |name: &str| !NOT_NODE.contains(&name);
        let found = calls_of(source, of_node, &["Node", "Self"], &wrappers);
        through.extend(callers(file, source, found));
        for name in passes_on(source, &names) {
            assert!(
                wrappers.contains(&name.as_str()),
                "defect: {file} {name} passes a change on, and its callers are not listed"
            );
        }

        // The field is private to the node's part of the crate.
        if !file.starts_with("node/") {
            continue;
        }
        let places = lent(source)
            .into_iter()
            .map(|(_, function)| (file.clone(), function));
        whole.extend(places);
    }
    for (file, function, why) in OPEN {
        assert!(!why.is_empty(), "defect: {file} {function} has no reason");
    }
    let open = OPEN
        .iter()
        .map(|(file, function, _)| (WHOLE.to_string(), file.to_string(), function.to_string()));
    let listed = lines(WRITERS).into_iter().chain(open).collect();
    same(&calls, &listed);
    same(&through, &lines(WRAPPERS));
    let others = OTHERS
        .iter()
        .map(|(file, function, _)| (file.to_string(), function.to_string()));
    assert_eq!(
        whole,
        others.collect(),
        "defect: the functions that take a whole `peers`, and the list of those \
         that may"
    );
}

#[test]
fn the_scan_finds_a_planted_writer_of_each_form() {
    let planted = "impl PeerTable {\n\
                   \x20   pub(in crate::node) fn drop_all(&mut self) {}\n\
                   \x20   pub(in crate::node) fn count(&self) -> usize { 0 }\n\
                   \x20   pub(in crate::node) fn with(&self, all: &mut Vec<Link>) {}\n\
                   \x20   fn own(&mut self) {}\n\
                   \x20   pub(super) fn near(&mut self) {}\n\
                   \x20   pub(self) fn mine(&mut self) {}\n\
                   \x20   pub(in crate::node) fn put(&mut self, make: impl FnOnce() -> Link) {}\n\
                   \x20   pub(in crate::node) fn each<F: Fn() -> (A, B)>(&mut self, go: F) {}\n\
                   \x20   pub(crate) fn wide(&mut self) {}\n\
                   \x20   pub fn open(&mut self) {}\n\
                   \x20   pub(in crate::node::settle) fn typed(self: &mut Self) {}\n\
                   \x20   pub(crate) async fn held<'a>(&'a mut self) {}\n\
                   \x20   /// For a test.\n\
                   \x20   #[cfg(test)]\n\
                   \x20   pub(in crate::node) fn raw(&mut self) {}\n\
                   }\n\
                   impl LinkTable {\n\
                   \x20   pub(in crate::node) fn close(&mut self) {}\n\
                   }\n\
                   impl DerefMut for PeerTable {\n\
                   \x20   fn deref_mut(&mut self) -> &mut PeerMap { &mut self.peers }\n\
                   }\n\
                   impl From<PeerTable> for Other {\n\
                   \x20   fn from(mut self) {}\n\
                   }\n";
    let mut out = vec![
        "drop_all",
        "put",
        "each",
        "wide",
        "open",
        "typed",
        "held",
        "deref_mut",
    ];
    assert_eq!(
        changes(planted, false),
        out,
        "defect: the writers read from a file of the table's directory"
    );
    out.insert(1, "near");
    assert_eq!(
        changes(planted, true),
        out,
        "defect: the writers read from the directory's own file"
    );
}

#[test]
fn the_scan_finds_a_planted_call_and_each_way_to_take_the_whole_table() {
    let planted = "impl Node {\n\
                   \x20   fn shortcut(&mut self) {\n\
                   \x20       self.peers\n\
                   \x20           .close_link(&id);\n\
                   \x20       let table = &mut self.peers;\n\
                   \x20       table.close_link(&id);\n\
                   \x20       go(&mut node.peers);\n\
                   \x20       // go(&mut self.peers) in a comment lends nothing.\n\
                   \x20       let one = &mut self.peers.get_mut(&peer);\n\
                   \x20       let own = &mut peers;\n\
                   \x20       let Node { peers: table, .. } = self;\n\
                   \x20       let Self { names, ref mut peers, .. } = *self;\n\
                   \x20       self.peers = table;\n\
                   \x20       if self.peers == table && Facts { peers: &self.peers }.any() {}\n\
                   \x20       let Node { names, work: Work { peers }, .. } = self;\n\
                   \x20   }\n\
                   \x20   fn made() -> Node { peers, }\n\
                   }\n\
                   struct Node { peers: PeerTable }\n";
    let of_table = |name: &str| name == "peers";
    let calls = calls_of(planted, of_table, &["PeerTable"], &["close_link"]);
    assert_eq!(
        calls,
        [(4, "shortcut".to_string(), ".close_link(".to_string())],
        "defect: the calls found by the table's name"
    );
    assert_eq!(
        calls_of(planted, of_table, &["PeerTable"], &[WHOLE]),
        [(9, "shortcut".to_string(), ".get_mut(".to_string())],
        "defect: a peer taken out to be changed in place is not found"
    );
    let at = |line| (line, "shortcut".to_string());
    assert_eq!(
        lent(planted),
        [5, 7, 11, 12, 13].map(at),
        "defect: the places found that take the whole table"
    );
}

#[test]
fn the_scan_finds_a_planted_function_that_passes_a_change_on_and_its_callers() {
    let planted = "impl Node {\n\
                   \x20   pub fn gone(&mut self, id: &LinkId) -> Option<Link> {\n\
                   \x20       self.peers.close_link(id)\n\
                   \x20   }\n\
                   \x20   fn gone_too(&mut self, link: &Link) {\n\
                   \x20       self.peers.close_link(&link.id());\n\
                   \x20   }\n\
                   \x20   fn more(&mut self, id: &LinkId) {\n\
                   \x20       self.peers.close_link(id);\n\
                   \x20       self.gone(id);\n\
                   \x20   }\n\
                   \x20   fn next(node: &mut Node) { node.gone(id); Node::gone(node, id); peers.gone(id); }\n\
                   \x20   fn counted(&self) -> usize { self.peers.len() }\n\
                   }\n";
    assert_eq!(
        passes_on(planted, &["close_link"]),
        ["gone", "gone_too"],
        "defect: the functions found that only pass a change on"
    );
    let found = calls_of(planted, |name| name != "peers", &["Node"], &["gone"]);
    let found = callers("a.rs", planted, found);
    let by = |function: &str| ("gone".to_string(), "a.rs".to_string(), function.to_string());
    assert_eq!(
        found,
        ["more", "next", "next"].map(by),
        "defect: the callers found of a function that passes a change on"
    );
}
