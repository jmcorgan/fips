//! `bloom_find` at a node U with a parent P, an honest child H and a child C
//! that gives U's filter back: which of a few addresses each filter U holds
//! contains, and which of them U says it merges. Built on the chain of
//! `bloom_echo.rs`, which is where C's states come from.

use super::bloom_echo::{Chain, addrs, elsewhere, filter_of, return_at_the_root};
use super::*;
use crate::control::commands::dispatch;
use crate::proto::bloom::{BloomFilter, Standing};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// U's answer for `asked`.
async fn find(node: &mut Node, asked: &[NodeAddr]) -> Value {
    let asked: Vec<String> = asked.iter().map(NodeAddr::to_string).collect();
    let params = json!({ "addresses": asked });
    let response = dispatch(node, "bloom_find", Some(&params)).await;
    assert_eq!(response.status, "ok", "{:?}", response.message);
    response.data.expect("data")
}

/// The row of `peer` in an answer.
fn row<'a>(answer: &'a Value, peer: &NodeAddr) -> &'a Value {
    let rows = answer["peer_filters"].as_array().expect("rows");
    rows.iter()
        .find(|row| row["peer"] == peer.to_string())
        .expect("a row for the peer")
}

/// What an answer must say of `filter`: its size, its set bits and which of
/// `asked` it contains.
fn told(filter: &BloomFilter, asked: &[NodeAddr]) -> Value {
    let holds: Vec<usize> = (0..asked.len())
        .filter(|i| filter.contains(&asked[*i]))
        .collect();
    json!({
        "set_bits": filter.count_ones(),
        "num_bits": 8192,
        "hash_count": 5,
        "holds": holds,
    })
}

/// The first of `from` that none of `filters` contains.
fn outside(from: Vec<NodeAddr>, filters: &[&BloomFilter]) -> NodeAddr {
    from.into_iter()
        .find(|addr| !filters.iter().any(|f| f.contains(addr)))
        .expect("an address outside the filters")
}

#[tokio::test]
async fn each_filter_held_of_a_parent_an_honest_child_and_a_returning_child_tells_what_it_contains()
{
    let (mut chain, h) = Chain::with_sibling().await;
    let (p, c) = (chain.p, chain.c);
    let (of_p, sent_c) = chain.parent_side(0xA1, 200).await;
    let from_p = chain.stored(&p).unwrap();
    // Chosen so that no filter claims one by chance where it must not.
    let in_h = outside(addrs(0xB1, 50), &[&from_p, &sent_c]);
    let absent = outside(addrs(0xE1, 50), &[&from_p, &sent_c, &filter_of(&[h, in_h])]);
    let from_h = filter_of(&[h, in_h]);
    chain.announce(h, &from_h).await;
    let sent_c = chain.send(c).await;
    let kept = filter_of(&[c]);
    let sent_p = chain.send(p).await;
    chain.announce(c, &sent_c).await;
    assert_eq!(chain.standing(), Some(Standing::Doubted), "setup");

    let asked = [of_p[0], in_h, c, absent];
    let answer = find(chain.node(), &asked).await;
    assert_eq!(answer["addresses"], json!(asked.map(|a| a.to_string())));
    assert_eq!(
        answer["own_node_addr"],
        chain.node().node_addr().to_string()
    );
    let rows = answer["peer_filters"].as_array().unwrap();
    let order: Vec<&Value> = rows.iter().map(|row| &row["peer"]).collect();
    let mut peers = [p, h, c];
    peers.sort();
    assert_eq!(json!(order), json!(peers.map(|a| a.to_string())));

    let parent = row(&answer, &p);
    assert_eq!(parent["tree_role"], "parent");
    assert_eq!(parent["returns"], Value::Null);
    assert_eq!(parent["merged"], "received");
    assert_eq!(parent["received"], told(&from_p, &asked));
    assert_eq!(parent["received"]["holds"], json!([0]));
    assert_eq!(parent["kept"], Value::Null);
    assert_eq!(parent["sent"], told(&sent_p, &asked));
    assert_eq!(parent["sent"]["holds"], json!([1, 2]));

    let honest = row(&answer, &h);
    assert_eq!(honest["tree_role"], "child");
    assert_eq!(honest["returns"], Value::Null);
    assert_eq!(honest["merged"], "received");
    assert_eq!(honest["received"], told(&from_h, &asked));
    assert_eq!(honest["received"]["holds"], json!([1]));
    assert_eq!(honest["kept"], Value::Null);

    let returning = row(&answer, &c);
    assert_eq!(returning["tree_role"], "child");
    assert_eq!(returning["returns"], "doubted");
    assert_eq!(returning["merged"], "kept");
    assert_eq!(returning["received"], told(&sent_c, &asked));
    let held = returning["received"]["holds"].as_array().unwrap();
    assert!(held.contains(&json!(0)) && held.contains(&json!(1)));
    assert!(!held.contains(&json!(3)), "{held:?}");
    assert_eq!(returning["kept"], told(&kept, &asked));
    assert_eq!(returning["kept"]["holds"], json!([2]));
    assert_eq!(returning["sent"], told(&sent_c, &asked));
    chain.cleanup().await;
}

/// Its latest filter must not be shown in the place of the honest one.
#[tokio::test]
async fn a_returning_child_that_sent_no_filter_before_is_shown_without_a_kept_one() {
    let mut chain = Chain::new().await;
    let c = chain.c;
    let (of_p, sent) = chain.parent_side(0xA1, 200).await;
    chain.node().peers.get_mut(&c).unwrap().clear_filter();
    chain.announce(c, &sent).await;
    let asked = [of_p[0], c];
    let answer = find(chain.node(), &asked).await;
    let row = row(&answer, &c);
    assert_eq!(row["returns"], "doubted");
    assert_eq!(row["merged"], "received");
    assert_eq!(chain.merged(&c), Some(sent.clone()));
    assert_eq!(row["received"], told(&sent, &asked));
    assert_eq!(row["kept"], Value::Null);
    chain.cleanup().await;
}

/// What an answer says is merged is what goes into the filters U sends, from
/// the first doubt about C through a pause to after it, and C's last honest
/// filter is shown all that time. U is the root here, since a node whose parent
/// is on the loop too leaves the pause to it.
#[tokio::test]
async fn what_is_said_to_be_merged_is_what_is_merged_through_every_standing_of_a_child() {
    let (mut chain, honest, _) = return_at_the_root(0.20).await;
    let (p, c) = (chain.p, chain.c);
    let mut seen = BTreeSet::new();
    for _ in 0..30 {
        let answer = find(chain.node(), &[]).await;
        let child = row(&answer, &c);
        assert_eq!(child["kept"], told(&honest, &[]), "{}", child["returns"]);
        let said = &child["merged"];
        let expected = match said.as_str().expect("something is merged") {
            "received" => chain.stored(&c).unwrap(),
            "kept" => honest.clone(),
            "address" => filter_of(&[c]),
            other => panic!("unknown: {other}"),
        };
        assert_eq!(chain.merged(&c), Some(expected), "said {said}");
        assert_eq!(row(&answer, &p)["merged"], "received");
        seen.insert(format!("{} {said}", child["returns"]));
        chain.seconds(1).await;
    }
    let all = [
        r#""doubted" "kept""#,
        r#""looped" "address""#,
        r#""looped" "received""#,
    ];
    assert_eq!(seen, all.map(String::from).into(), "every step was reached");
    chain.cleanup().await;
}

#[tokio::test]
async fn a_child_taken_for_elsewhere_is_said_to_have_nothing_merged_but_still_shows_its_filters() {
    let (mut chain, echo) = elsewhere().await;
    let c = chain.c;
    let asked = addrs(0xA1, 20);
    let answer = find(chain.node(), &asked).await;
    let row = row(&answer, &c);
    assert_eq!(row["returns"], "elsewhere");
    assert_eq!(row["merged"], Value::Null);
    assert_eq!(chain.merged(&c), None);
    assert_eq!(row["received"], told(&echo, &asked));
    chain.cleanup().await;
}

#[tokio::test]
async fn a_peer_outside_the_tree_is_said_to_have_nothing_merged_but_still_shows_its_filters() {
    let mut chain = Chain::new().await;
    let c = chain.c;
    chain.node().tree_state.remove_peer(&c);
    let sent = chain.send(c).await;
    let answer = find(chain.node(), &[c]).await;
    let row = row(&answer, &c);
    assert_eq!(row["tree_role"], "none");
    assert_eq!(row["merged"], Value::Null);
    assert_eq!(chain.merged(&c), None);
    assert_eq!(row["received"], told(&filter_of(&[c]), &[c]));
    assert_eq!(row["sent"], told(&sent, &[c]));
    chain.cleanup().await;
}

/// A peer whose filter has not come yet, and that was sent none.
#[tokio::test]
async fn a_peer_without_filters_has_a_row_with_none_of_them_and_nothing_merged() {
    let mut chain = Chain::new().await;
    let (p, c) = (chain.p, chain.c);
    let node = chain.node();
    node.peers.get_mut(&p).unwrap().clear_filter();
    node.bloom_state.forget_sent(&p);
    let answer = find(node, &[c]).await;
    let row = row(&answer, &p);
    for key in ["merged", "received", "kept", "sent"] {
        assert_eq!(row.get(key), Some(&Value::Null), "{key}");
    }
    chain.cleanup().await;
}

/// The query changes nothing: the same is pending, recorded and merged after it,
/// and it gives the same answer again.
#[tokio::test]
async fn asking_changes_no_bloom_state() {
    let (mut chain, h) = Chain::with_sibling().await;
    let (of_p, sent) = chain.parent_side(0xA1, 200).await;
    let c = chain.c;
    chain.announce(c, &sent).await;
    // The announce has set this, which would hide that the query does.
    chain.node().bloom_state.take_inbound_change();
    let before = format!("{:?}", chain.node().bloom_state);
    let first = find(chain.node(), &[of_p[0], h]).await;
    assert_eq!(format!("{:?}", chain.node().bloom_state), before);
    assert_eq!(find(chain.node(), &[of_p[0], h]).await, first);
    chain.cleanup().await;
}
