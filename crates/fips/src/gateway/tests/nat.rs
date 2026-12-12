//! Tests that the NAT table matches the TUN by the name it is given, and
//! that the batches it encodes match the recorded ones.
//!
//! The daemon names its TUN from `tun.name`, so the gateway builds every
//! interface match on the TUN from that name rather than from `fips0`.
//!
//! The golden tests hold the encoded batch for a fixed set of manager states
//! to the bytes recorded in `fixtures/`, and the ruleset a kernel builds from
//! each to the listing recorded beside it.

use super::*;
use std::net::SocketAddrV6;

/// A manager whose TUN is named `tun`, holding one mapping and one port
/// forward, so every rule that matches the TUN is emitted.
fn tun_manager(tun: &str) -> NatManager {
    let pool = (Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0), 112);
    let mut mgr = NatManager::with_state("br-lan".to_string(), tun.to_string(), pool);
    let virtual_ip = Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1);
    mgr.mappings.insert(
        virtual_ip,
        NatMapping {
            virtual_ip,
            mesh_addr: Ipv6Addr::new(0xfd02, 0, 0, 0, 0, 0, 0, 1),
        },
    );
    mgr.port_forwards = vec![PortForward {
        proto: Proto::Tcp,
        listen_port: 8080,
        target: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0),
    }];
    mgr
}

/// How many of the rules a rebuild of `mgr` emits compare an interface name
/// with `name`.
fn rules_naming(mgr: &NatManager, name: &str) -> usize {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(0);
    let matches = [
        Expr::cmp(Operator::Equal, bytes.clone()),
        Expr::cmp(Operator::NotEqual, bytes),
    ];
    mgr.rebuild_batches()
        .into_iter()
        .flatten()
        .filter_map(|op| mgr.rule_for(op).expect("the rule builds"))
        .filter(|rule| rule.exprs.iter().any(|e| matches.contains(e)))
        .count()
}

/// With a TUN named `fipsx`, no rule matches `fips0`, and as many rules match
/// `fipsx` as match `fips0` when the TUN has the default name.
#[test]
fn every_tun_match_uses_the_configured_tun_name() {
    let default = rules_naming(&tun_manager("fips0"), "fips0");
    assert!(default > 0, "no rule matches the default TUN name");
    let renamed = tun_manager("fipsx");
    assert_eq!(
        rules_naming(&renamed, "fips0"),
        0,
        "a rule still matches fips0 when the TUN is named fipsx"
    );
    assert_eq!(
        rules_naming(&renamed, "fipsx"),
        default,
        "fewer rules match the configured TUN name than match the default one"
    );
}

// Golden batches.
//
// The encoded batches for a fixed set of manager states, recorded in
// `fixtures/`, so a change to the encoder that alters a single byte, or the
// ruleset a kernel builds from it, fails here.
// `crates/fips/src/gateway/tests/fixtures/README.md` says how they were made
// and how to record them again.

/// The environment variable that turns the golden tests into recorders: when
/// set, they write their output into the directory it names, then fail, so a
/// recording run never passes as a comparison.
const RECORD_DIR: &str = "FIPS_NFT_FIXTURE_DIR";

/// The pool the golden managers are built with, unless a case says otherwise.
const GOLDEN_POOL: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0), 112);

/// The table the `odd-names` case uses, so a fixture shows every object
/// naming its own table rather than the default one.
const GOLDEN_TABLE: &str = "fips_golden";

/// A pool address with `last` as its last group.
fn golden_vip(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, last)
}

/// A mesh address with `last` as its last group.
fn golden_mesh(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd02, 0, 0, 0, 0, 0, 0, last)
}

/// Map `virtual_ip` to `mesh_addr` in `mgr`'s state, sending nothing.
fn golden_map(mgr: &mut NatManager, virtual_ip: Ipv6Addr, mesh_addr: Ipv6Addr) {
    mgr.mappings.insert(
        virtual_ip,
        NatMapping {
            virtual_ip,
            mesh_addr,
        },
    );
}

/// The two port forwards the forward cases carry: TCP 8080 to `[::1]:80` and
/// UDP 5353 to `[fd00::53]:53`.
fn golden_forwards() -> Vec<PortForward> {
    vec![
        PortForward {
            proto: Proto::Tcp,
            listen_port: 8080,
            target: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 80, 0, 0),
        },
        PortForward {
            proto: Proto::Udp,
            listen_port: 5353,
            target: SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x53), 53, 0, 0),
        },
    ]
}

/// A manager on `br-lan` and `fips0` with the default table and pool and
/// `count` mappings, `golden_vip(i)` to `golden_mesh(i)`.
fn golden_manager(count: u16) -> NatManager {
    let mut mgr = NatManager::with_state("br-lan".to_string(), "fips0".to_string(), GOLDEN_POOL);
    for i in 1..=count {
        golden_map(&mut mgr, golden_vip(i), golden_mesh(i));
    }
    mgr
}

/// A rebuild's ops with the per-mapping rules in a fixed order.
///
/// A rebuild emits each mapping's DNAT, output DNAT and SNAT in the
/// iteration order of the mapping table, a hash map, so with two or more
/// mappings the batch bytes change from run to run. The recorded batches are
/// built from the same ops with those triples sorted by virtual IP. Every
/// other op keeps its place.
fn canonical_ops(mgr: &NatManager) -> Vec<NatOp> {
    let ops = mgr.rebuild_batches().remove(0);
    let is_mapping =
        |op: &NatOp| matches!(op, NatOp::Dnat(_) | NatOp::OutputDnat(_) | NatOp::Snat(_));
    let Some(start) = ops.iter().position(is_mapping) else {
        return ops;
    };
    let end = ops
        .iter()
        .rposition(is_mapping)
        .expect("a mapping op exists")
        + 1;
    assert!(
        ops[start..end].iter().all(is_mapping),
        "the per-mapping ops are not contiguous in the rebuild"
    );
    let mut vips: Vec<Ipv6Addr> = ops[start..end]
        .iter()
        .filter_map(|op| match op {
            NatOp::Dnat(vip) => Some(*vip),
            _ => None,
        })
        .collect();
    vips.sort();
    assert_eq!(
        vips.len() * 3,
        end - start,
        "a mapping lacks one of its three rules"
    );
    let mut canonical = ops[..start].to_vec();
    for vip in vips {
        canonical.extend([NatOp::Dnat(vip), NatOp::OutputDnat(vip), NatOp::Snat(vip)]);
    }
    canonical.extend_from_slice(&ops[end..]);
    canonical
}

/// One recorded batch: its name, the manager that encodes it, and the ops.
struct GoldenCase {
    name: &'static str,
    mgr: NatManager,
    ops: Vec<NatOp>,
}

impl GoldenCase {
    /// A case encoding `mgr`'s rebuild in canonical order.
    fn rebuild(name: &'static str, mgr: NatManager) -> Self {
        let ops = canonical_ops(&mgr);
        Self { name, mgr, ops }
    }

    /// The case's encoded batch.
    fn encode(&self) -> Vec<u8> {
        self.mgr
            .encode_batch(&self.ops)
            .expect("the golden batch encodes")
    }
}

/// The cases recorded byte for byte, in the order they are checked. The
/// first six are rebuilds whose rulesets are also recorded from a kernel;
/// `cleanup` is the batch that deletes the table.
fn golden_cases() -> Vec<GoldenCase> {
    let empty = golden_manager(0);
    let one = golden_manager(1);
    // A fourth virtual IP on an already mapped mesh address puts that address
    // in the mesh-source set once.
    let mut several = golden_manager(3);
    golden_map(&mut several, golden_vip(4), golden_mesh(2));
    let mut forwards = golden_manager(0);
    forwards.port_forwards = golden_forwards();
    let mut both = golden_manager(2);
    both.port_forwards = golden_forwards();
    // A renamed TUN, a LAN name of the longest length the kernel allows
    // (IFNAMSIZ less its NUL), a pool given with host bits set at /64, and a
    // table that is not the default one.
    let pool = (Ipv6Addr::new(0xfd01, 0, 0, 0, 0xdead, 0xbeef, 0, 1), 64);
    let mut odd = NatManager::with_state_in(
        GOLDEN_TABLE,
        "lan-interface15".to_string(),
        "fipsx".to_string(),
        pool,
    );
    golden_map(
        &mut odd,
        Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 7),
        golden_mesh(7),
    );
    odd.port_forwards = golden_forwards()[..1].to_vec();
    let cleanup = golden_manager(0);
    vec![
        GoldenCase::rebuild("empty", empty),
        GoldenCase::rebuild("one-mapping", one),
        GoldenCase::rebuild("several-mappings", several),
        GoldenCase::rebuild("forwards-only", forwards),
        GoldenCase::rebuild("forwards-and-mappings", both),
        GoldenCase::rebuild("odd-names", odd),
        GoldenCase {
            name: "cleanup",
            mgr: cleanup,
            ops: vec![NatOp::Table(MsgType::Del)],
        },
    ]
}

/// The large cases, of which only the length and digest are recorded: 2000
/// mappings, past the default netlink send limit, and 2340, the most distinct
/// mesh addresses one set-element message carries.
fn large_cases() -> Vec<GoldenCase> {
    vec![
        GoldenCase::rebuild("many-mappings", golden_manager(2000)),
        GoldenCase::rebuild("full-element-message", golden_manager(2340)),
    ]
}

/// The recorded length and digest of the large case named `name`.
fn fixture_digest(name: &str) -> &'static str {
    match name {
        "many-mappings" => include_str!("fixtures/many-mappings.sha256"),
        "full-element-message" => include_str!("fixtures/full-element-message.sha256"),
        other => panic!("no recorded digest named {other}"),
    }
}

/// The recorded batch of the case named `name`.
fn fixture_hex(name: &str) -> &'static str {
    match name {
        "empty" => include_str!("fixtures/empty.hex"),
        "one-mapping" => include_str!("fixtures/one-mapping.hex"),
        "several-mappings" => include_str!("fixtures/several-mappings.hex"),
        "forwards-only" => include_str!("fixtures/forwards-only.hex"),
        "forwards-and-mappings" => include_str!("fixtures/forwards-and-mappings.hex"),
        "odd-names" => include_str!("fixtures/odd-names.hex"),
        "cleanup" => include_str!("fixtures/cleanup.hex"),
        other => panic!("no recorded batch named {other}"),
    }
}

/// The recorded kernel listing of the case named `name`.
fn fixture_ruleset(name: &str) -> &'static str {
    match name {
        "empty" => include_str!("fixtures/empty.ruleset.json"),
        "one-mapping" => include_str!("fixtures/one-mapping.ruleset.json"),
        "several-mappings" => include_str!("fixtures/several-mappings.ruleset.json"),
        "forwards-only" => include_str!("fixtures/forwards-only.ruleset.json"),
        "forwards-and-mappings" => include_str!("fixtures/forwards-and-mappings.ruleset.json"),
        "odd-names" => include_str!("fixtures/odd-names.ruleset.json"),
        other => panic!("no recorded ruleset named {other}"),
    }
}

/// The byte range of every netlink message in `batch`, padding included, so
/// the ranges cover the batch end to end.
fn message_ranges(batch: &[u8]) -> Vec<std::ops::Range<usize>> {
    let headers = nl_headers(batch).expect("the batch parses");
    let mut ranges = Vec::with_capacity(headers.len());
    for (i, header) in headers.iter().enumerate() {
        let end = headers.get(i + 1).map_or(batch.len(), |next| next.offset);
        ranges.push(header.offset..end);
    }
    ranges
}

/// `batch` as fixture text: one message per line in lowercase hex.
fn hex_lines(batch: &[u8]) -> String {
    message_ranges(batch)
        .into_iter()
        .map(|range| hex::encode(&batch[range]) + "\n")
        .collect()
}

/// The length and SHA-256 digest of `batch`, as the large case records them.
fn digest_line(batch: &[u8]) -> String {
    use sha2::Digest;
    format!(
        "{} {}\n",
        batch.len(),
        hex::encode(sha2::Sha256::digest(batch))
    )
}

/// Every attribute in `buf`, one per line at `depth`, recursing into those
/// flagged `NLA_F_NESTED`. Nothing is interpreted beyond the netlink
/// attribute layout, so flags, lengths and padding show exactly as sent.
fn describe_attrs(buf: &[u8], depth: usize, out: &mut String) {
    use std::fmt::Write;
    let indent = "  ".repeat(depth);
    let mut offset = 0;
    while offset < buf.len() {
        let rest = &buf[offset..];
        if rest.len() < 4 {
            let _ = writeln!(out, "{indent}trailing {}", hex::encode(rest));
            return;
        }
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        let raw = u16::from_ne_bytes([rest[2], rest[3]]);
        if len < 4 || len > rest.len() {
            let _ = writeln!(out, "{indent}malformed len={len}: {}", hex::encode(rest));
            return;
        }
        let nested = raw & libc::NLA_F_NESTED as u16 != 0;
        let order = raw & libc::NLA_F_NET_BYTEORDER as u16 != 0;
        let value = &rest[4..len];
        let padded = len.div_ceil(4) * 4;
        let pad = &rest[len..padded.min(rest.len())];
        let _ = write!(
            out,
            "{indent}type={} raw=0x{raw:04x}{}{} len={len}",
            raw & libc::NLA_TYPE_MASK as u16,
            if nested { " nested" } else { "" },
            if order { " net-byteorder" } else { "" },
        );
        if pad.iter().any(|b| *b != 0) {
            let _ = write!(out, " pad={}", hex::encode(pad));
        }
        if nested {
            let _ = writeln!(out);
            describe_attrs(value, depth + 1, out);
        } else {
            let _ = writeln!(out, " value={}", hex::encode(value));
        }
        offset += padded;
    }
}

/// One netlink message, its header, its `nfgenmsg` and its attribute tree,
/// written from the netlink and nfnetlink header layouts alone.
fn describe_message(msg: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    if msg.len() < NLMSG_HDRLEN {
        return format!("short message {}\n", hex::encode(msg));
    }
    let u16_at = |at: usize| u16::from_ne_bytes([msg[at], msg[at + 1]]);
    let u32_at = |at: usize| u32::from_ne_bytes(msg[at..at + 4].try_into().expect("4 bytes"));
    let len = u32_at(0) as usize;
    let kind = u16_at(4);
    let _ = writeln!(
        out,
        "nlmsg len={len} type=0x{kind:04x} (subsys {} msg {}) flags=0x{:04x} seq={} pid={}",
        kind >> 8,
        kind & 0xff,
        u16_at(6),
        u32_at(8),
        u32_at(12),
    );
    let end = len.min(msg.len());
    if end >= NLMSG_HDRLEN + 4 {
        let _ = writeln!(
            out,
            "  nfgenmsg family={} version={} res_id={}",
            msg[16],
            msg[17],
            hex::encode(&msg[18..20]),
        );
        describe_attrs(&msg[NLMSG_HDRLEN + 4..end], 2, &mut out);
    } else if end > NLMSG_HDRLEN {
        let _ = writeln!(out, "  payload {}", hex::encode(&msg[NLMSG_HDRLEN..end]));
    }
    if msg.len() > end {
        let _ = writeln!(out, "  padding {}", hex::encode(&msg[end..]));
    }
    out
}

/// Every message of `batch`, described.
fn describe_batch(batch: &[u8]) -> String {
    message_ranges(batch)
        .into_iter()
        .enumerate()
        .map(|(i, range)| format!("[{i}] {}", describe_message(&batch[range])))
        .collect()
}

/// Why `actual` differs from the recorded batch `expected`: the offset of
/// the first differing byte and the message holding it, decoded on both
/// sides. `None` when the two are equal.
fn batch_mismatch(expected: &str, actual: &[u8]) -> Option<String> {
    let lines: Vec<Vec<u8>> = expected
        .lines()
        .map(|line| hex::decode(line).expect("fixture lines are hex"))
        .collect();
    let recorded: Vec<u8> = lines.concat();
    if recorded == actual {
        return None;
    }
    let first = recorded
        .iter()
        .zip(actual)
        .position(|(a, b)| a != b)
        .unwrap_or(recorded.len().min(actual.len()));
    let mut start = 0;
    let mut index = 0;
    for (i, line) in lines.iter().enumerate() {
        if first < start + line.len() {
            index = i;
            break;
        }
        start += line.len();
        index = i + 1;
    }
    let expected_msg = lines.get(index).map_or_else(
        || "(no recorded message here)\n".to_string(),
        |line| describe_message(line),
    );
    let actual_msg = message_ranges(actual)
        .into_iter()
        .find(|range| range.contains(&first) || range.start == first)
        .map_or_else(
            || "(no encoded message here)\n".to_string(),
            |range| describe_message(&actual[range]),
        );
    Some(format!(
        "{} recorded bytes, {} encoded; first difference at byte {first}, in message {index}\n\
         recorded:\n{expected_msg}encoded:\n{actual_msg}",
        recorded.len(),
        actual.len(),
    ))
}

/// Write `contents` to `name` in the recording directory.
fn record_file(dir: &std::path::Path, name: &str, contents: &str) {
    std::fs::write(dir.join(name), contents)
        .unwrap_or_else(|e| panic!("cannot write {name} into {}: {e}", dir.display()));
}

/// Each case encodes to exactly the bytes recorded for it, and each large
/// case to its recorded length and digest.
///
/// With `FIPS_NFT_FIXTURE_DIR` set it records instead: each case's batch as
/// `<case>.hex`, its decoded form as `<case>.txt` (not kept in the tree) and
/// each large case's `<case>.sha256`, then fails.
#[test]
fn encoded_batches_match_the_recorded_bytes() {
    let record = std::env::var_os(RECORD_DIR).map(std::path::PathBuf::from);
    let mut failures = Vec::new();
    for case in golden_cases() {
        let batch = case.encode();
        assert_eq!(
            batch,
            case.encode(),
            "{} encodes differently twice",
            case.name
        );
        match &record {
            Some(dir) => {
                record_file(dir, &format!("{}.hex", case.name), &hex_lines(&batch));
                record_file(dir, &format!("{}.txt", case.name), &describe_batch(&batch));
            }
            None => {
                if let Some(why) = batch_mismatch(fixture_hex(case.name), &batch) {
                    failures.push(format!("{}: {why}", case.name));
                }
            }
        }
    }
    for case in large_cases() {
        let line = digest_line(&case.encode());
        match &record {
            Some(dir) => record_file(dir, &format!("{}.sha256", case.name), &line),
            None => {
                let recorded = fixture_digest(case.name);
                if line != recorded {
                    failures.push(format!("{}: encoded {line}recorded {recorded}", case.name));
                }
            }
        }
    }
    if let Some(dir) = record {
        panic!(
            "recorded the golden batches into {}; nothing was compared",
            dir.display()
        );
    }
    assert!(
        failures.is_empty(),
        "encoded batches differ from the recorded ones:\n{}",
        failures.join("\n")
    );
}

/// An expression's kind with the variant that changes its encoding: the
/// meta key, compare operator, payload field, verdict, data register, NAT
/// type with whether it rewrites a port, and reject type and code.
fn expr_variant(expr: &Expr) -> String {
    match expr {
        Expr::Meta(key) => format!("meta {key:?}"),
        Expr::Cmp(op, _) => format!("cmp {op:?}"),
        Expr::Payload(field) => format!("payload {field:?}"),
        Expr::Bitwise { .. } => "bitwise".to_string(),
        Expr::Lookup { .. } => "lookup".to_string(),
        Expr::Verdict(verdict) => format!("verdict {verdict:?}"),
        Expr::Data { reg, .. } => format!("data {reg:?}"),
        Expr::Nat { kind, port, .. } => format!("nat {kind:?} port {}", port.is_some()),
        Expr::Masquerade => "masquerade".to_string(),
        Expr::Counter => "counter".to_string(),
        Expr::CtState => "ct state".to_string(),
        Expr::Reject { kind, code } => format!("reject {kind:?} {code:?}"),
    }
}

/// The recorded rebuilds between them use every expression the NAT table
/// builds, in every variant it builds, so the byte comparison covers the
/// whole encoder and not only the expressions one case happens to hold.
#[test]
fn the_recorded_cases_use_every_expression_kind() {
    let expected: std::collections::BTreeSet<String> = [
        "meta Nfproto",
        "meta Iifname",
        "meta Oifname",
        "meta L4Proto",
        "cmp Equal",
        "cmp NotEqual",
        "payload Ip6Saddr",
        "payload Ip6Daddr",
        "payload Icmp6Type",
        "payload TcpDport",
        "payload UdpDport",
        "bitwise",
        "lookup",
        "verdict Accept",
        "verdict Drop",
        "data Reg1",
        "data Reg2",
        "nat Snat port false",
        "nat Dnat port false",
        "nat Dnat port true",
        "masquerade",
        "counter",
        "ct state",
        "reject IcmpxUnreach PortUnreach",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let mut used = std::collections::BTreeSet::new();
    for case in golden_cases().into_iter().filter(|c| c.name != "cleanup") {
        for op in &case.ops {
            if let Some(rule) = case.mgr.rule_for(*op).expect("the rule builds") {
                used.extend(rule.exprs.iter().map(expr_variant));
            }
        }
    }
    let missing: Vec<&String> = expected.difference(&used).collect();
    assert!(
        missing.is_empty(),
        "no recorded case uses {missing:?}, so its encoding is unchecked"
    );
    let unlisted: Vec<&String> = used.difference(&expected).collect();
    assert!(
        unlisted.is_empty(),
        "the rules build {unlisted:?}, which this list does not name"
    );
}

/// The most distinct mesh addresses one element message of the mesh-source
/// set carries: each element takes 28 bytes, and a message's elements go in
/// one netlink attribute with a 16-bit length.
const ELEMS_PER_MESSAGE: usize = 2340;

/// The attributes of `buf` as (type, value), each value as long as its
/// header says, walking to the end of `buf`.
fn walk_attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = usize::from(u16::from_ne_bytes([buf[at], buf[at + 1]]));
        let kind = u16::from_ne_bytes([buf[at + 2], buf[at + 3]]) & libc::NLA_TYPE_MASK as u16;
        assert!(
            len >= 4 && at + len <= buf.len(),
            "attribute at {at} runs off"
        );
        out.push((kind, &buf[at + 4..at + len]));
        at += len.div_ceil(4) * 4;
    }
    out
}

/// The number of element messages in `batch` and the addresses they carry,
/// in the order sent. Each message's element list must be its last
/// attribute and reach the end of the message, so a list whose length
/// wrapped fails here rather than reading as a shorter list.
fn sent_mesh_sources(batch: &[u8]) -> (usize, Vec<Ipv6Addr>) {
    const NEWSETELEM: u16 = (libc::NFNL_SUBSYS_NFTABLES as u16) << 8 | 12;
    let mut messages = 0;
    let mut sources = Vec::new();
    for header in nl_headers(batch).expect("the batch parses") {
        if header.kind != NEWSETELEM {
            continue;
        }
        messages += 1;
        // The nfgenmsg comes first, then the table, the set and the list.
        let body = walk_attrs(&header.payload(batch)[4..]);
        let kinds: Vec<u16> = body.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [1, 2, 3], "element message {}", header.seq);
        for (_, elem) in walk_attrs(body[2].1) {
            let key = walk_attrs(elem);
            let value = walk_attrs(key[0].1);
            let octets: [u8; 16] = value[0].1.try_into().expect("a 16-byte key");
            sources.push(Ipv6Addr::from(octets));
        }
    }
    (messages, sources)
}

/// A rebuild with more distinct mesh addresses than one element message
/// carries encodes, sending the mesh-source set's elements in as many
/// messages as they need, every address once and in order, with the
/// acknowledgement still asked only of the batch's last object. At the limit
/// the list is one message, as it always was.
///
/// Before the gateway encoded its own batches, the element list's attribute
/// length wrapped past this point, and the kernel accepted a batch whose
/// mesh-source set was truncated or empty.
#[test]
fn a_rebuild_past_one_element_message_carries_every_mesh_address() {
    for count in [2340u16, 2341, 4680, 5000] {
        let mgr = golden_manager(count);
        for ops in mgr.rebuild_batches() {
            let batch = mgr
                .encode_batch(&ops)
                .unwrap_or_else(|e| panic!("{count} distinct mesh addresses: {e}"));
            let (messages, sources) = sent_mesh_sources(&batch);
            assert_eq!(
                messages,
                usize::from(count).div_ceil(ELEMS_PER_MESSAGE),
                "{count} distinct mesh addresses: element messages"
            );
            let expected: Vec<Ipv6Addr> = (1..=count).map(golden_mesh).collect();
            assert!(
                sources == expected,
                "{count} distinct mesh addresses: {} sent, not each once in order",
                sources.len()
            );
            let headers = nl_headers(&batch).expect("the batch parses");
            let acked: Vec<u32> = headers
                .iter()
                .filter(|h| h.flags & libc::NLM_F_ACK as u16 != 0)
                .map(|h| h.seq)
                .collect();
            let last = headers[headers.len() - 2].seq;
            assert_eq!(acked, [last], "{count}: acknowledgements asked");
            check_admissible(batch.len()).expect("the batch is admissible");
        }
    }

    // More mappings than one message carries, over fewer distinct mesh
    // addresses, still send each address once, in one message.
    let mut mgr = golden_manager(2340);
    golden_map(&mut mgr, golden_vip(2341), golden_mesh(1));
    let batch = mgr.encode_batch(&canonical_ops(&mgr)).unwrap();
    let (messages, sources) = sent_mesh_sources(&batch);
    assert_eq!(messages, 1);
    assert_eq!(sources.len(), 2340);
}

/// `nft -j list ruleset` in this process's network namespace, normalised:
/// the `metainfo` entry and every `handle` dropped, and each set's elements
/// sorted, since the kernel's listing order of a hash set is not part of
/// the ruleset.
fn listed_ruleset() -> serde_json::Value {
    let output = std::process::Command::new("nft")
        .args(["-j", "list", "ruleset"])
        .output()
        .expect("nft runs");
    assert!(
        output.status.success(),
        "nft list ruleset failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut listing: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("nft prints JSON");
    if let Some(entries) = listing
        .get_mut("nftables")
        .and_then(serde_json::Value::as_array_mut)
    {
        entries.retain(|entry| entry.get("metainfo").is_none());
    }
    normalise_listing(&mut listing);
    listing
}

/// Drop every `handle` key and sort every `elem` array, recursively.
fn normalise_listing(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.remove("handle");
            if let Some(serde_json::Value::Array(elems)) = map.get_mut("elem") {
                elems.sort_by_key(|elem| elem.to_string());
            }
            for child in map.values_mut() {
                normalise_listing(child);
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(normalise_listing),
        _ => {}
    }
}

/// Where a normalised listing differs from the recorded one: the first
/// entry that differs, printed on both sides. `None` when they are equal.
fn listing_mismatch(recorded: &serde_json::Value, listed: &serde_json::Value) -> Option<String> {
    if recorded == listed {
        return None;
    }
    let entries =
        |value: &serde_json::Value| value["nftables"].as_array().cloned().unwrap_or_default();
    let (recorded, listed) = (entries(recorded), entries(listed));
    let index = recorded
        .iter()
        .zip(&listed)
        .position(|(a, b)| a != b)
        .unwrap_or(recorded.len().min(listed.len()));
    let show = |entry: Option<&serde_json::Value>| {
        entry.map_or_else(
            || "(none)".to_string(),
            |e| serde_json::to_string_pretty(e).expect("JSON prints"),
        )
    };
    Some(format!(
        "{} recorded entries, {} listed; first difference at entry {index}\nrecorded: {}\nlisted: {}",
        recorded.len(),
        listed.len(),
        show(recorded.get(index)),
        show(listed.get(index)),
    ))
}

/// Whether a normalised listing holds no object.
fn listing_empty(listing: &serde_json::Value) -> bool {
    listing["nftables"].as_array().is_some_and(Vec::is_empty)
}

/// Each recorded rebuild, sent to a kernel, installs the ruleset recorded
/// for it, and the cleanup then leaves no table; each large batch is
/// accepted with every rule it carries.
///
/// Run as root in a network namespace of its own (`sudo unshare -n`); it
/// refuses to run in the host's. With `FIPS_NFT_FIXTURE_DIR` set it records
/// each listing as `<case>.ruleset.json` instead of comparing, then fails.
#[test]
#[ignore = "requires CAP_NET_ADMIN and nft in an isolated network namespace"]
fn golden_batches_install_the_recorded_ruleset() {
    let own = std::fs::read_link("/proc/self/ns/net").expect("own network namespace");
    let host = std::fs::read_link("/proc/1/ns/net").expect("init's network namespace");
    assert_ne!(own, host, "run this test in a network namespace of its own");
    let record = std::env::var_os(RECORD_DIR).map(std::path::PathBuf::from);
    assert!(
        listing_empty(&listed_ruleset()),
        "the namespace already holds a ruleset"
    );
    for case in golden_cases().into_iter().filter(|c| c.name != "cleanup") {
        send_batch(&case.encode()).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let listing = listed_ruleset();
        match &record {
            Some(dir) => {
                let text = serde_json::to_string_pretty(&listing).expect("JSON prints") + "\n";
                record_file(dir, &format!("{}.ruleset.json", case.name), &text);
            }
            None => {
                let recorded: serde_json::Value =
                    serde_json::from_str(fixture_ruleset(case.name)).expect("fixture is JSON");
                if let Some(why) = listing_mismatch(&recorded, &listing) {
                    panic!(
                        "{}: the kernel's ruleset differs from the recorded one\n{why}",
                        case.name
                    );
                }
            }
        }
        if matches!(case.name, "empty" | "one-mapping") {
            // The production path, where the op order is the manager's own.
            case.mgr.rebuild().unwrap();
            assert_eq!(
                listed_ruleset(),
                listing,
                "{}: a rebuild installs a different ruleset",
                case.name
            );
        }
        let name = case.name;
        case.mgr.cleanup().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            listing_empty(&listed_ruleset()),
            "{name}: the cleanup left a ruleset behind"
        );
    }
    for large in large_cases() {
        let name = large.name;
        send_batch(&large.encode()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let rules = large
            .ops
            .iter()
            .filter(|op| large.mgr.rule_for(**op).expect("the rule builds").is_some())
            .count();
        let listing = listed_ruleset();
        let listed = listing["nftables"]
            .as_array()
            .expect("a listing")
            .iter()
            .filter(|entry| entry.get("rule").is_some())
            .count();
        assert_eq!(
            listed, rules,
            "{name}: the kernel holds a different number of rules"
        );
        large
            .mgr
            .cleanup()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            listing_empty(&listed_ruleset()),
            "{name}: the cleanup left a ruleset behind"
        );
    }
    if let Some(dir) = record {
        panic!(
            "recorded the kernel listings into {}; nothing was compared",
            dir.display()
        );
    }
}

/// The addresses in the set `set` of the gateway's table, from
/// `nft -j list set`, sorted.
fn listed_set(set: &str) -> Vec<Ipv6Addr> {
    let output = std::process::Command::new("nft")
        .args(["-j", "list", "set", "inet", TABLE_NAME, set])
        .output()
        .expect("nft runs");
    assert!(
        output.status.success(),
        "nft list set failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listing: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("nft prints JSON");
    let entry = listing["nftables"]
        .as_array()
        .expect("a listing")
        .iter()
        .find_map(|entry| entry.get("set"))
        .expect("the listing holds the set");
    let mut addrs: Vec<Ipv6Addr> = entry
        .get("elem")
        .and_then(serde_json::Value::as_array)
        .map(|elems| {
            elems
                .iter()
                .map(|e| {
                    e.as_str()
                        .and_then(|a| a.parse().ok())
                        .unwrap_or_else(|| panic!("element {e} is not an address"))
                })
                .collect()
        })
        .unwrap_or_default();
    addrs.sort();
    addrs
}

/// A rebuild with 5000 distinct mesh addresses, more than one element
/// message carries, installs every one of them in the kernel's mesh-source
/// set, and every rule it carries.
///
/// Run as root in a network namespace of its own (`sudo unshare -n`); it
/// refuses to run in the host's.
#[test]
#[ignore = "requires CAP_NET_ADMIN and nft in an isolated network namespace"]
fn a_rebuild_past_one_element_message_installs_every_mesh_address() {
    let own = std::fs::read_link("/proc/self/ns/net").expect("own network namespace");
    let host = std::fs::read_link("/proc/1/ns/net").expect("init's network namespace");
    assert_ne!(own, host, "run this test in a network namespace of its own");
    assert!(
        listing_empty(&listed_ruleset()),
        "the namespace already holds a ruleset"
    );
    const COUNT: u16 = 5000;
    let mgr = golden_manager(COUNT);
    mgr.rebuild().unwrap();
    let expected: Vec<Ipv6Addr> = (1..=COUNT).map(golden_mesh).collect();
    let listed = listed_set(MESH_SOURCE_SET);
    assert!(
        listed == expected,
        "the kernel's {MESH_SOURCE_SET} holds {} of {COUNT} addresses",
        listed.len()
    );
    let rules = canonical_ops(&mgr)
        .iter()
        .filter(|op| mgr.rule_for(**op).expect("the rule builds").is_some())
        .count();
    let listed_rules = listed_ruleset()["nftables"]
        .as_array()
        .expect("a listing")
        .iter()
        .filter(|entry| entry.get("rule").is_some())
        .count();
    assert_eq!(
        listed_rules, rules,
        "the kernel holds a different number of rules"
    );
    mgr.cleanup().unwrap();
    assert!(listing_empty(&listed_ruleset()));
}
