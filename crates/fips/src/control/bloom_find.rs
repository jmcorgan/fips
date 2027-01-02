//! `bloom_find`: which of the Bloom filters this node holds contain given
//! node addresses.
//!
//! The query runs on the node's main loop. The published snapshot carries the
//! filters' sizes and counts only, and copying every filter into it each tick
//! would cost every node something for a question that is rarely asked. It
//! reads the filters and changes nothing.

use super::protocol::Response;
use crate::node::Node;
use crate::node::diag::TreeRole;
use crate::proto::bloom::{BloomFilter, ChildView};
use fips_core::identity::{NodeAddr, PeerIdentity};
use serde_json::{Value, json};

/// The most addresses one request may name.
pub const MAX_ADDRS: usize = 4096;

/// Read a node address, written as an npub or as 32 hex digits, both in any
/// letter case.
pub fn parse_addr(text: &str) -> Result<NodeAddr, String> {
    let npub = text
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("npub1"));
    if npub {
        return PeerIdentity::from_npub(text)
            .map(|peer| *peer.node_addr())
            .map_err(|e| format!("invalid npub: {e}"));
    }
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(text, &mut bytes)
        .map_err(|_| "neither an npub nor a node address of 32 hex digits".to_string())?;
    Ok(NodeAddr::from_bytes(bytes))
}

/// The addresses a request names, in its order.
fn addresses(params: Option<&Value>) -> Result<Vec<NodeAddr>, String> {
    let params = params.ok_or("missing params for bloom_find")?;
    let list = params
        .get("addresses")
        .and_then(Value::as_array)
        .ok_or("missing 'addresses' parameter")?;
    if list.len() > MAX_ADDRS {
        return Err(format!(
            "too many addresses: {}, at most {MAX_ADDRS} in one request",
            list.len()
        ));
    }
    list.iter()
        .enumerate()
        .map(|(i, item)| {
            let text = item.as_str().ok_or("not a string".to_string());
            text.and_then(parse_addr)
                .map_err(|e| format!("addresses[{i}]: {e}"))
        })
        .collect()
}

/// Which filter of `peer` the node merges into the filters it sends, once the
/// peer has sent one, as the row names it: what `tree_filter` in
/// `node/bloom.rs` merges.
fn merged(node: &Node, peer: &NodeAddr) -> Option<&'static str> {
    match node.tree_role(peer) {
        TreeRole::None => None,
        TreeRole::Parent => Some("received"),
        TreeRole::Child => match node.bloom_state().child_view(peer) {
            ChildView::Latest => Some("received"),
            ChildView::Kept(_) => Some("kept"),
            ChildView::Alone => Some("address"),
            ChildView::Nothing => None,
        },
    }
}

/// For each filter this node holds of a peer, or last sent it, which of the
/// given addresses test positive in it.
///
/// Params: `{"addresses": ["npub1...", "<32 hex digits>", ...]}`
pub(crate) fn bloom_find(node: &Node, params: Option<&Value>) -> Response {
    let addrs = match addresses(params) {
        Ok(addrs) => addrs,
        Err(e) => return Response::error(e),
    };
    // Hashing is the expensive part of a test, so each address is hashed once
    // and not once for every filter.
    let hashes: Vec<_> = addrs.iter().map(BloomFilter::addr_hash).collect();
    let find = |filter: &BloomFilter| {
        let holds: Vec<usize> = (0..hashes.len())
            .filter(|i| filter.holds(&hashes[*i]))
            .collect();
        json!({
            "set_bits": filter.count_ones(),
            "num_bits": filter.num_bits(),
            "hash_count": filter.hash_count(),
            "holds": holds,
        })
    };

    let bloom = node.bloom_state();
    let mut peers: Vec<_> = node.peers().collect();
    // The peer table has no order of its own.
    peers.sort_unstable_by_key(|peer| *peer.node_addr());
    let peer_filters: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let addr = peer.node_addr();
            let received = peer.inbound_filter();
            json!({
                "peer": addr.to_string(),
                "display_name": node.peer_display_name(addr),
                "tree_role": node.tree_role(addr).to_string(),
                "returns": bloom.child_standing(addr).map(|s| s.to_string()),
                // Nothing is merged for a peer that has sent no filter.
                "merged": received.and_then(|_| merged(node, addr)),
                "received": received.map(find),
                "kept": bloom.kept_filter(addr).map(find),
                "sent": bloom.last_sent_filter(addr).map(find),
            })
        })
        .collect();

    Response::ok(json!({
        "own_node_addr": node.node_addr().to_string(),
        "addresses": addrs.iter().map(NodeAddr::to_string).collect::<Vec<_>>(),
        "peer_filters": peer_filters,
    }))
}

#[cfg(test)]
#[path = "tests/bloom_find.rs"]
mod tests;
