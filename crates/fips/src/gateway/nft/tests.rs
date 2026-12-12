//! Tests of the nftables message encoder against bytes worked out by hand.
//!
//! Each expected attribute below is written from `linux/netfilter/nf_tables.h`
//! and the netlink attribute layout: its length (header plus value, without
//! padding), its type with `NLA_F_NESTED` (0x8000) where it is a nest, and
//! its value. The lengths are counted by hand, so a wrong length, type, flag,
//! value or order in the encoder fails here against one small object, where
//! the golden batches in `crates/fips/src/gateway/tests/fixtures/` would
//! show it only as a byte offset in a whole batch.

use super::*;

/// `NLA_F_NESTED`, written out.
const NESTED: u16 = 0x8000;

/// One attribute: a header of `len` and `kind`, `value`, and zero padding to
/// four bytes. `len` is the hand-counted length, checked against the value.
fn attr(len: u16, kind: u16, value: &[u8]) -> Vec<u8> {
    assert_eq!(
        usize::from(len),
        4 + value.len(),
        "hand-counted length of attribute {kind:#06x}"
    );
    let mut out = Vec::new();
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().div_ceil(4) * 4, 0);
    out
}

/// A big-endian 32-bit attribute value.
fn be(value: u32) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

/// One netlink message: header, `nfgenmsg` and `body`, with the hand-counted
/// `len` checked.
fn message(len: u32, kind: u16, flags: u16, seq: u32, nfgen: [u8; 4], body: &[u8]) -> Vec<u8> {
    assert_eq!(len as usize, 20 + body.len(), "hand-counted message length");
    let mut out = Vec::new();
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&nfgen);
    out.extend_from_slice(body);
    out
}

/// An expression list entry named `name` holding the data nest `data`.
fn element(len: u16, name_len: u16, name: &[u8], data_len: u16, data: &[u8]) -> Vec<u8> {
    let inner = [attr(name_len, 1, name), attr(data_len, 2 | NESTED, data)].concat();
    attr(len, 1 | NESTED, &inner)
}

/// The encoded form of `expr`.
fn encoded(expr: &Expr) -> Vec<u8> {
    let nla = expr.encode().expect("the expression encodes");
    let mut buf = vec![0u8; nla.buffer_len()];
    nla.emit(&mut buf);
    buf
}

/// `nfgenmsg` of an object in the inet family.
const INET: [u8; 4] = [1, 0, 0, 0];

/// `nfgenmsg` of a batch begin or end: unspecified family, and the nftables
/// subsystem (10) as `res_id` in host order.
fn control() -> [u8; 4] {
    let res = 10u16.to_ne_bytes();
    [0, 0, res[0], res[1]]
}

/// meta writes its destination register 1 and its key (nfproto, iifname) as big-endian u32s.
#[test]
fn meta_loads_its_key_into_register_1() {
    let data = [attr(8, 1, &be(1)), attr(8, 2, &be(15))].concat();
    assert_eq!(
        encoded(&Expr::Meta(MetaKey::Nfproto)),
        element(32, 8, b"meta", 20, &data)
    );
    let data = [attr(8, 1, &be(1)), attr(8, 2, &be(6))].concat();
    assert_eq!(
        encoded(&Expr::Meta(MetaKey::Iifname)),
        element(32, 8, b"meta", 20, &data)
    );
}

/// cmp writes register 1, its operator, and its value nested as NFTA_DATA_VALUE.
#[test]
fn cmp_compares_register_1_with_a_nested_value() {
    let value = attr(16, 3 | NESTED, &attr(11, 1, b"br-lan\0"));
    let data = [attr(8, 1, &be(1)), attr(8, 2, &be(1)), value].concat();
    assert_eq!(
        encoded(&Expr::cmp(Operator::NotEqual, *b"br-lan\0")),
        element(48, 7, b"cmp", 36, &data)
    );
    let value = attr(12, 3 | NESTED, &attr(5, 1, &[10]));
    let data = [attr(8, 1, &be(1)), attr(8, 2, &be(0)), value].concat();
    assert_eq!(
        encoded(&Expr::cmp(Operator::Equal, [10u8])),
        element(44, 7, b"cmp", 32, &data)
    );
}

/// payload loads into register 1 the base, offset and length of each field the gateway matches.
#[test]
fn payload_loads_each_field_from_its_header_offset() {
    // (field, base, offset, length): IPv6 addresses at 8 and 24 of the
    // network header, the ICMPv6 type at 0 and a TCP or UDP destination port
    // at 2 of the transport header.
    for (field, base, offset, len) in [
        (Field::Ip6Saddr, 1, 8, 16),
        (Field::Ip6Daddr, 1, 24, 16),
        (Field::Icmp6Type, 2, 0, 1),
        (Field::TcpDport, 2, 2, 2),
        (Field::UdpDport, 2, 2, 2),
    ] {
        let data = [
            attr(8, 1, &be(1)),
            attr(8, 2, &be(base)),
            attr(8, 3, &be(offset)),
            attr(8, 4, &be(len)),
        ]
        .concat();
        assert_eq!(
            encoded(&Expr::Payload(field)),
            element(52, 11, b"payload", 36, &data),
            "{field:?}"
        );
    }
}

/// bitwise writes register 1 as source and destination, the length, and the
/// mask and xor nested as data values.
#[test]
fn bitwise_masks_register_1_in_place() {
    let data = [
        attr(8, 1, &be(1)),
        attr(8, 2, &be(1)),
        attr(8, 3, &be(4)),
        attr(12, 4 | NESTED, &attr(8, 1, &[0xff, 0xff, 0, 0])),
        attr(12, 5 | NESTED, &attr(8, 1, &[0, 0, 0, 0])),
    ]
    .concat();
    let expr = Expr::bitwise([0xff, 0xff, 0, 0], [0u8; 4]).unwrap();
    assert_eq!(encoded(&expr), element(68, 11, b"bitwise", 52, &data));
}

/// bitwise refuses a mask and xor whose lengths differ.
#[test]
fn bitwise_refuses_a_mask_and_xor_of_different_lengths() {
    assert_eq!(
        Expr::bitwise([0xffu8; 16], [0u8; 4]),
        Err(Error::BitwiseLength { mask: 16, xor: 4 })
    );
}

/// lookup writes the set name, its batch-local set id and source register 1.
#[test]
fn lookup_names_the_set_and_its_batch_id() {
    let table = Table::new(NetfilterProtoFamily::Inet, "t");
    let set = Set::ipv6(&table, "fips_mesh_sources", 1);
    let data = [
        attr(21, 1, b"fips_mesh_sources"),
        attr(8, 2, &be(1)),
        attr(8, 4, &be(1)),
    ]
    .concat();
    assert_eq!(
        encoded(&Expr::lookup(&set)),
        element(60, 10, b"lookup", 44, &data)
    );
}

/// A verdict is an immediate into register 0 carrying the verdict code in a nested verdict.
#[test]
fn a_verdict_is_an_immediate_into_the_verdict_register() {
    for (verdict, code) in [(Verdict::Drop, 0), (Verdict::Accept, 1)] {
        let verdict_nest = attr(12, 2 | NESTED, &attr(8, 1, &be(code)));
        let data = [attr(8, 1, &be(0)), attr(16, 2 | NESTED, &verdict_nest)].concat();
        assert_eq!(
            encoded(&Expr::Verdict(verdict)),
            element(48, 13, b"immediate", 28, &data),
            "{verdict:?}"
        );
    }
}

/// A data immediate writes its register and its value nested as NFTA_DATA_VALUE.
#[test]
fn data_is_an_immediate_into_the_named_register() {
    let data = [
        attr(8, 1, &be(2)),
        attr(12, 2 | NESTED, &attr(6, 1, &[0x00, 0x50])),
    ]
    .concat();
    let expr = Expr::Data {
        value: vec![0x00, 0x50],
        reg: Register::Reg2,
    };
    assert_eq!(encoded(&expr), element(44, 13, b"immediate", 24, &data));
}

/// nat writes its type, the IPv6 family and its address register, and a port
/// register only when it has one.
#[test]
fn nat_names_its_type_family_and_registers() {
    // SNAT (0) of an IPv6 (10) address in register 1.
    let data = [attr(8, 1, &be(0)), attr(8, 2, &be(10)), attr(8, 3, &be(1))].concat();
    let snat = Expr::Nat {
        kind: NatKind::Snat,
        addr: Register::Reg1,
        port: None,
    };
    assert_eq!(encoded(&snat), element(40, 7, b"nat", 28, &data));

    // DNAT (1) with the port in register 2, as NFTA_NAT_REG_PROTO_MIN (5).
    let data = [
        attr(8, 1, &be(1)),
        attr(8, 2, &be(10)),
        attr(8, 3, &be(1)),
        attr(8, 5, &be(2)),
    ]
    .concat();
    let dnat = Expr::Nat {
        kind: NatKind::Dnat,
        addr: Register::Reg1,
        port: Some(Register::Reg2),
    };
    assert_eq!(encoded(&dnat), element(48, 7, b"nat", 36, &data));
}

/// masq and counter are sent with an empty data nest.
#[test]
fn masquerade_and_counter_carry_an_empty_data_nest() {
    assert_eq!(encoded(&Expr::Masquerade), element(16, 8, b"masq", 4, &[]));
    assert_eq!(encoded(&Expr::Counter), element(20, 11, b"counter", 4, &[]));
}

/// ct loads the state key into register 1, and the established and related
/// state bits together are 6.
#[test]
fn ct_state_loads_the_state_key_into_register_1() {
    let data = [attr(8, 1, &be(1)), attr(8, 2, &be(0))].concat();
    assert_eq!(encoded(&Expr::CtState), element(32, 6, b"ct", 20, &data));
    assert_eq!(CT_ESTABLISHED | CT_RELATED, 6);
}

/// reject writes its type as a big-endian u32 and its code as a single byte.
#[test]
fn reject_sends_its_type_as_32_bits_and_its_code_as_one_byte() {
    let data = [attr(8, 1, &be(2)), attr(5, 2, &[1])].concat();
    let expr = Expr::Reject {
        kind: RejectKind::IcmpxUnreach,
        code: IcmpxCode::PortUnreach,
    };
    assert_eq!(encoded(&expr), element(36, 10, b"reject", 20, &data));
}

/// An empty batch is a begin and an end message, each naming the nftables subsystem.
#[test]
fn an_empty_batch_is_a_begin_and_an_end_naming_the_nftables_subsystem() {
    let expected = [
        message(20, 16, 1, 0, control(), &[]),
        message(20, 17, 1, 1, control(), &[]),
    ]
    .concat();
    assert_eq!(Batch::new().finalize(), expected);
}

/// A batch numbers its messages from 0 and sends each object with its message type and flags.
#[test]
fn a_batch_numbers_its_objects_and_sends_each_with_its_flags() {
    let table = Table::new(NetfilterProtoFamily::Inet, "t");
    let chain = Chain::new(&table)
        .with_name("c")
        .with_type(ChainKind::Nat)
        .with_hook(Hook::new(InetHookNumber::LocalOut, -100));
    let set = Set::ipv6(&table, "s", 1);
    let elements = Elements::new(&set, vec!["fd02::1".parse().unwrap()]);
    let rule = Rule::new(&chain).unwrap().with_expr(Expr::Counter);

    let mut batch = Batch::new();
    batch.add_table(&table, MsgType::Add);
    batch.add_table(&table, MsgType::Del);
    batch.add_chain(&chain).unwrap();
    batch.add_set(&set);
    batch.add_elements(&elements).unwrap();
    batch.add_rule(&rule).unwrap();
    let bytes = batch.finalize();

    let name_t = attr(5, 1, b"t");
    let hook = attr(
        20,
        4 | NESTED,
        &[attr(8, 1, &be(3)), attr(8, 2, &[0xff, 0xff, 0xff, 0x9c])].concat(),
    );
    let chain_body = [attr(5, 1, b"t"), attr(5, 3, b"c"), hook, attr(7, 7, b"nat")].concat();
    let set_body = [
        attr(5, 1, b"t"),
        attr(5, 2, b"s"),
        attr(8, 4, &be(8)),
        attr(8, 5, &be(16)),
        attr(8, 10, &be(1)),
    ]
    .concat();
    let key = attr(
        20,
        1,
        &"fd02::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
    );
    let one = attr(28, 1 | NESTED, &attr(24, 1 | NESTED, &key));
    let elements_body = [
        attr(5, 1, b"t"),
        attr(5, 2, b"s"),
        attr(32, 3 | NESTED, &one),
    ]
    .concat();
    let rule_body = [
        attr(5, 1, b"t"),
        attr(5, 2, b"c"),
        attr(24, 4 | NESTED, &element(20, 11, b"counter", 4, &[])),
    ]
    .concat();
    let expected = [
        message(20, 16, 0x0001, 0, control(), &[]),
        // NEWTABLE with NLM_F_CREATE, DELTABLE with no flag beside the request.
        message(28, 0x0a00, 0x0401, 1, INET, &name_t),
        message(28, 0x0a02, 0x0001, 2, INET, &name_t),
        message(64, 0x0a03, 0x0401, 3, INET, &chain_body),
        message(60, 0x0a09, 0x0401, 4, INET, &set_body),
        message(68, 0x0a0c, 0x0401, 5, INET, &elements_body),
        // NEWRULE with NLM_F_CREATE and NLM_F_APPEND.
        message(60, 0x0a06, 0x0c01, 6, INET, &rule_body),
        message(20, 17, 0x0001, 7, control(), &[]),
    ]
    .concat();
    assert_eq!(bytes, expected);
}

/// Chains, rules, sets and element lists take the name and family of their own table.
#[test]
fn every_object_names_its_own_table_and_family() {
    let table = Table::new(NetfilterProtoFamily::IPv6, "other");
    let chain = Chain::new(&table).with_name("c");
    let rule = Rule::new(&chain).unwrap();
    let set = Set::ipv6(&table, "s", 1);
    let elements = Elements::new(&set, Vec::new());
    for (object, (name, family)) in [
        ("chain", (&chain.table, chain.family)),
        ("rule", (&rule.table, rule.family)),
        ("set", (&set.table, set.family)),
        ("elements", (&elements.table, elements.family)),
    ] {
        assert_eq!(name, "other", "{object}");
        assert_eq!(family, NetfilterProtoFamily::IPv6, "{object}");
    }
}

/// A rule cannot be built on a chain that has no name.
#[test]
fn a_rule_needs_a_named_chain() {
    let table = Table::new(NetfilterProtoFamily::Inet, "t");
    assert_eq!(Rule::new(&Chain::new(&table)), Err(Error::UnnamedChain));
}

/// A chain without a hook or type sends only its table and name.
#[test]
fn a_chain_sends_only_the_attributes_it_has() {
    let table = Table::new(NetfilterProtoFamily::Inet, "t");
    let mut batch = Batch::new();
    batch.add_chain(&Chain::new(&table).with_name("c")).unwrap();
    let bytes = batch.finalize();
    let body = [attr(5, 1, b"t"), attr(5, 3, b"c")].concat();
    assert_eq!(
        bytes[20..56],
        message(36, 0x0a03, 0x0401, 1, INET, &body)[..]
    );
}

/// Attributes of `buf` as (type, value), each value as long as its header says.
fn attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = usize::from(u16::from_ne_bytes([buf[at], buf[at + 1]]));
        let kind = u16::from_ne_bytes([buf[at + 2], buf[at + 3]]);
        assert!(
            len >= 4 && at + len <= buf.len(),
            "attribute at {at} runs off"
        );
        out.push((kind, &buf[at + 4..at + len]));
        at += len.div_ceil(4) * 4;
    }
    out
}

/// The keys of each element message in `batch`, in the order sent, with
/// each message's sequence number. Each message must hold its table, its set
/// and one element nest whose header length covers the rest of the message,
/// so a length that wrapped fails here instead of dropping keys.
fn element_messages(batch: &[u8]) -> Vec<(u32, Vec<std::net::Ipv6Addr>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < batch.len() {
        let len = u32::from_ne_bytes(batch[at..at + 4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes([batch[at + 4], batch[at + 5]]);
        let seq = u32::from_ne_bytes(batch[at + 8..at + 12].try_into().unwrap());
        if kind == 0x0a0c {
            let body = attrs(&batch[at + 20..at + len]);
            assert_eq!(
                body.len(),
                3,
                "message {seq} holds {} attributes",
                body.len()
            );
            assert_eq!(body[0], (1, &b"t"[..]), "message {seq} table");
            assert_eq!(body[1], (2, &b"s"[..]), "message {seq} set");
            let (nest_kind, list) = body[2];
            assert_eq!(nest_kind, 3 | NESTED, "message {seq} element nest");
            assert!(
                list.len() + 4 <= usize::from(u16::MAX),
                "message {seq}: element nest of {} bytes",
                list.len() + 4
            );
            let keys = attrs(list)
                .into_iter()
                .map(|(elem_kind, elem)| {
                    assert_eq!(elem_kind, 1 | NESTED);
                    let key = attrs(elem);
                    assert_eq!(key.len(), 1);
                    assert_eq!(key[0].0, 1 | NESTED);
                    let value = attrs(key[0].1);
                    assert_eq!(value.len(), 1);
                    assert_eq!(value[0].0, 1);
                    let octets: [u8; 16] = value[0].1.try_into().expect("a 16-byte key");
                    std::net::Ipv6Addr::from(octets)
                })
                .collect();
            out.push((seq, keys));
        }
        at += len;
    }
    out
}

/// An element list longer than one message can carry goes out as several
/// element messages, each with an element nest within the 16-bit attribute
/// length, numbered in turn, carrying every key once and in order. A list
/// that fits one message stays one message.
#[test]
fn an_element_list_past_one_message_is_split_across_messages_in_order() {
    // Each element is 28 bytes, so one nest holds 2340 of them within the
    // 65535-byte limit of a 16-bit attribute length.
    let table = Table::new(NetfilterProtoFamily::Inet, "t");
    let set = Set::ipv6(&table, "s", 1);
    let keys = |n: u32| -> Vec<std::net::Ipv6Addr> {
        (0..n)
            .map(|i| std::net::Ipv6Addr::from(0xfd02_u128 << 112 | u128::from(i)))
            .collect()
    };
    for (count, sizes) in [
        (0, vec![0]),
        (1, vec![1]),
        (2340, vec![2340]),
        (2341, vec![2340, 1]),
        (4680, vec![2340, 2340]),
        (5000, vec![2340, 2340, 320]),
    ] {
        let sent = keys(count);
        let mut batch = Batch::new();
        batch
            .add_elements(&Elements::new(&set, sent.clone()))
            .unwrap_or_else(|e| panic!("{count} keys: {e}"));
        let messages = element_messages(&batch.finalize());
        let got: Vec<usize> = messages.iter().map(|(_, k)| k.len()).collect();
        assert_eq!(got, sizes, "{count} keys: keys per message");
        let seqs: Vec<u32> = messages.iter().map(|(seq, _)| *seq).collect();
        let expected: Vec<u32> = (1..=sizes.len() as u32).collect();
        assert_eq!(seqs, expected, "{count} keys: message numbers");
        let all: Vec<std::net::Ipv6Addr> = messages.into_iter().flat_map(|(_, k)| k).collect();
        assert!(
            all == sent,
            "{count} keys: the keys sent differ from the list"
        );
    }
}

/// A nest is built up to the 16-bit attribute length and refused past it.
/// Children are padded to four bytes, so the largest nest that fits holds
/// 65528 bytes of children; one more byte of value pads to 65532, and the
/// nest would need 65536.
#[test]
fn a_nest_past_the_attribute_length_is_refused() {
    let fits = nest(1, &[bytes(1, &[0; 65524])]).unwrap();
    let mut buf = vec![0u8; fits.buffer_len()];
    fits.emit(&mut buf);
    assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), 65532);
    assert_eq!(u16::from_ne_bytes([buf[2], buf[3]]), 1 | NESTED);
    assert_eq!(
        nest(1, &[bytes(1, &[0; 65525])]).err(),
        Some(Error::Oversize { len: 65532 })
    );
}
