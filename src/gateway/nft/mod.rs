//! nftables netlink messages for the gateway's NAT table.
//!
//! The objects the gateway installs (a table, its base chains, one set of
//! IPv6 addresses with its elements, and rules) and the batch that carries
//! them to the kernel in one transaction. Message types, attribute numbers
//! and values come from the kernel's uapi headers
//! (`linux/netfilter/nf_tables.h`, `linux/netfilter/nfnetlink.h` and
//! `linux/netfilter.h`); attributes are laid out with `netlink-packet-core`
//! and the kernel's own enumerations are taken from
//! `netlink-packet-netfilter` where it defines them. Sending the batch and
//! reading the kernel's answer stay with the NAT manager.

mod expr;

pub(crate) use expr::{
    CT_ESTABLISHED, CT_RELATED, Expr, Field, IcmpxCode, NatKind, RejectKind, Verdict,
};
pub(crate) use netlink_packet_netfilter::NetfilterProtoFamily;
pub(crate) use netlink_packet_netfilter::nftables::{InetHookNumber, MetaKey, Operator, Register};

use std::net::Ipv6Addr;

use netlink_packet_core::{
    DefaultNla, Emitable, NLA_F_NESTED, NLM_F_APPEND, NLM_F_CREATE, NLM_F_REQUEST, NetlinkHeader,
};

/// Length of a `struct nlmsghdr`.
const NLMSG_HDRLEN: usize = 16;

/// Length of a `struct nfgenmsg`.
const NFGENMSG_LEN: usize = 4;

/// Length of an attribute header, `struct nlattr`.
const NLA_HDRLEN: usize = 4;

/// `NFNL_SUBSYS_NFTABLES`, from `linux/netfilter/nfnetlink.h`.
const SUBSYS: u16 = 10;

/// Message types: `NFNL_MSG_BATCH_*` from `linux/netfilter/nfnetlink.h` and
/// `NFT_MSG_*` from `linux/netfilter/nf_tables.h`. An nftables message's
/// netlink type is the subsystem in the high byte and one of these below.
mod msg {
    /// `NFNL_MSG_BATCH_BEGIN`, `NLMSG_MIN_TYPE`.
    pub const BEGIN: u16 = 16;
    /// `NFNL_MSG_BATCH_END`.
    pub const END: u16 = 17;
    /// `NFT_MSG_NEWTABLE`.
    pub const NEWTABLE: u16 = 0;
    /// `NFT_MSG_DELTABLE`.
    pub const DELTABLE: u16 = 2;
    /// `NFT_MSG_NEWCHAIN`.
    pub const NEWCHAIN: u16 = 3;
    /// `NFT_MSG_NEWRULE`.
    pub const NEWRULE: u16 = 6;
    /// `NFT_MSG_NEWSET`.
    pub const NEWSET: u16 = 9;
    /// `NFT_MSG_NEWSETELEM`.
    pub const NEWSETELEM: u16 = 12;
}

/// `NFTA_TABLE_*`.
mod table {
    /// `NFTA_TABLE_NAME`.
    pub const NAME: u16 = 1;
}

/// `NFTA_CHAIN_*` and `NFTA_HOOK_*`.
mod chain {
    /// `NFTA_CHAIN_TABLE`.
    pub const TABLE: u16 = 1;
    /// `NFTA_CHAIN_NAME`.
    pub const NAME: u16 = 3;
    /// `NFTA_CHAIN_HOOK`.
    pub const HOOK: u16 = 4;
    /// `NFTA_CHAIN_TYPE`.
    pub const TYPE: u16 = 7;
    /// `NFTA_HOOK_HOOKNUM`, inside `NFTA_CHAIN_HOOK`.
    pub const HOOKNUM: u16 = 1;
    /// `NFTA_HOOK_PRIORITY`, inside `NFTA_CHAIN_HOOK`.
    pub const PRIORITY: u16 = 2;
}

/// `NFTA_RULE_*`.
mod rule {
    /// `NFTA_RULE_TABLE`.
    pub const TABLE: u16 = 1;
    /// `NFTA_RULE_CHAIN`.
    pub const CHAIN: u16 = 2;
    /// `NFTA_RULE_EXPRESSIONS`.
    pub const EXPRESSIONS: u16 = 4;
}

/// `NFTA_SET_*`.
mod set {
    /// `NFTA_SET_TABLE`.
    pub const TABLE: u16 = 1;
    /// `NFTA_SET_NAME`.
    pub const NAME: u16 = 2;
    /// `NFTA_SET_KEY_TYPE`.
    pub const KEYTYPE: u16 = 4;
    /// `NFTA_SET_KEY_LEN`.
    pub const KEYLEN: u16 = 5;
    /// `NFTA_SET_ID`.
    pub const ID: u16 = 10;
}

/// `NFTA_SET_ELEM_LIST_*` and `NFTA_SET_ELEM_*`.
mod elems {
    /// `NFTA_SET_ELEM_LIST_TABLE`.
    pub const TABLE: u16 = 1;
    /// `NFTA_SET_ELEM_LIST_SET`.
    pub const SET: u16 = 2;
    /// `NFTA_SET_ELEM_LIST_ELEMENTS`.
    pub const ELEMENTS: u16 = 3;
    /// `NFTA_SET_ELEM_KEY`, inside each element.
    pub const KEY: u16 = 1;
    /// `NFTA_DATA_VALUE`, inside the key.
    pub const VALUE: u16 = 1;
}

/// `NFTA_LIST_*`: one entry of a list of nests.
mod list {
    /// `NFTA_LIST_ELEM`.
    pub const ELEM: u16 = 1;
}

/// Length of one set element as sent: the list entry, the key nest and the
/// key's 16-byte value, each behind an attribute header.
const ELEM_LEN: usize = 3 * NLA_HDRLEN + 16;

/// The most elements one `NFT_MSG_NEWSETELEM` message carries.
///
/// A message's elements go in one nest, whose length is a 16-bit field, so
/// longer lists are split across messages. Splitting only at this size keeps
/// a list that fits one nest in one message.
const ELEMS_PER_MSG: usize = (u16::MAX as usize - NLA_HDRLEN) / ELEM_LEN;

/// The key type `nft` gives a set of IPv6 addresses (its `ipv6_addr`).
///
/// The kernel stores the key type without reading it; `nft` uses it to
/// print the set's elements, so `nft list` shows them as addresses.
const IPV6_KEYTYPE: u32 = 8;

/// Why a batch could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Error {
    /// A rule was made for a chain that has no name to send.
    #[error("chain has no name")]
    UnnamedChain,
    /// A bitwise mask and XOR value of different lengths.
    #[error("bitwise mask of {mask} bytes and XOR value of {xor} bytes differ in length")]
    BitwiseLength {
        /// The mask's length.
        mask: usize,
        /// The XOR value's length.
        xor: usize,
    },
    /// An attribute too long for the 16-bit netlink attribute length.
    #[error("netlink attribute value of {len} bytes exceeds the 16-bit attribute length")]
    Oversize {
        /// The value's length.
        len: usize,
    },
}

/// Whether a table message creates or deletes the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MsgType {
    /// `NFT_MSG_NEWTABLE`, which succeeds whether or not the table exists.
    Add,
    /// `NFT_MSG_DELTABLE`, which removes the table and everything in it.
    Del,
}

/// An nftables table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    /// The table's name.
    pub(crate) name: String,
    /// The table's family; every object in the table is sent with it.
    pub(crate) family: NetfilterProtoFamily,
}

impl Table {
    /// A table named `name` in `family`.
    pub(crate) fn new(family: NetfilterProtoFamily, name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            family,
        }
    }
}

/// What a base chain does with the packets it sees, as `NFTA_CHAIN_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainKind {
    /// `nat`: its rules rewrite addresses.
    Nat,
    /// `filter`: its rules accept, drop or reject.
    Filter,
}

impl ChainKind {
    /// The type name the kernel registers the chain type under.
    fn name(self) -> &'static str {
        match self {
            Self::Nat => "nat",
            Self::Filter => "filter",
        }
    }
}

/// Where a base chain attaches: a netfilter hook and a priority within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hook {
    /// The hook.
    pub(crate) class: InetHookNumber,
    /// The chain's priority at the hook; lower runs first.
    pub(crate) priority: i32,
}

impl Hook {
    /// A hook at `class` with `priority`.
    pub(crate) fn new(class: InetHookNumber, priority: i32) -> Self {
        Self { class, priority }
    }
}

/// An nftables chain. A chain with a type and a hook is a base chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    /// The name of the table the chain is in.
    pub(crate) table: String,
    /// The table's family.
    pub(crate) family: NetfilterProtoFamily,
    /// The chain's name, which a rule needs to name the chain.
    pub(crate) name: Option<String>,
    /// The chain's type.
    pub(crate) kind: Option<ChainKind>,
    /// The chain's hook.
    pub(crate) hook: Option<Hook>,
}

impl Chain {
    /// An unnamed chain in `table`, with no type and no hook.
    pub(crate) fn new(table: &Table) -> Self {
        Self {
            table: table.name.clone(),
            family: table.family,
            name: None,
            kind: None,
            hook: None,
        }
    }

    /// The chain with `name`. The kernel, not this, limits its length.
    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// The chain with type `kind`.
    pub(crate) fn with_type(mut self, kind: ChainKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// The chain attached at `hook`.
    pub(crate) fn with_hook(mut self, hook: Hook) -> Self {
        self.hook = Some(hook);
        self
    }
}

/// A rule: expressions appended to the end of a chain.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Rule {
    /// The name of the chain's table.
    pub(crate) table: String,
    /// The table's family.
    pub(crate) family: NetfilterProtoFamily,
    /// The chain's name.
    pub(crate) chain: String,
    /// The rule's expressions, in order.
    pub(crate) exprs: Vec<Expr>,
}

impl Rule {
    /// An empty rule in `chain`, refused when the chain has no name.
    pub(crate) fn new(chain: &Chain) -> Result<Self, Error> {
        let name = chain.name.clone().ok_or(Error::UnnamedChain)?;
        Ok(Self {
            table: chain.table.clone(),
            family: chain.family,
            chain: name,
            exprs: Vec::new(),
        })
    }

    /// The rule with `expr` appended.
    pub(crate) fn with_expr(mut self, expr: Expr) -> Self {
        self.exprs.push(expr);
        self
    }
}

/// A named set of IPv6 addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Set {
    /// The name of the set's table.
    pub(crate) table: String,
    /// The family the set message is sent with, which must be the table's.
    pub(crate) family: NetfilterProtoFamily,
    /// The set's name.
    pub(crate) name: String,
    /// The set's id within a batch, by which a rule in the same batch can
    /// refer to it.
    pub(crate) id: u32,
}

impl Set {
    /// An empty set of IPv6 addresses named `name` in `table`, with `id`.
    pub(crate) fn ipv6(table: &Table, name: impl Into<String>, id: u32) -> Self {
        Self {
            table: table.name.clone(),
            family: table.family,
            name: name.into(),
            id,
        }
    }
}

/// Elements to add to a set of IPv6 addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Elements {
    /// The name of the set's table.
    pub(crate) table: String,
    /// The table's family.
    pub(crate) family: NetfilterProtoFamily,
    /// The set's name.
    pub(crate) set: String,
    /// The addresses, in the order they are sent.
    pub(crate) keys: Vec<Ipv6Addr>,
}

impl Elements {
    /// `keys` for `set`.
    pub(crate) fn new(set: &Set, keys: Vec<Ipv6Addr>) -> Self {
        Self {
            table: set.table.clone(),
            family: set.family,
            set: set.name.clone(),
            keys,
        }
    }
}

/// An nftables batch: the messages between a batch begin and a batch end,
/// which the kernel applies as one transaction.
///
/// Messages are numbered from 0, the batch begin, in the order they are
/// added. No message asks for an acknowledgement; the sender decides which
/// one does.
#[derive(Debug)]
pub(crate) struct Batch {
    /// The encoded messages so far.
    buf: Vec<u8>,
    /// The sequence number of the next message.
    seq: u32,
}

impl Batch {
    /// A batch holding only its batch begin.
    pub(crate) fn new() -> Self {
        let mut batch = Self {
            buf: Vec::new(),
            seq: 0,
        };
        batch.control(msg::BEGIN);
        batch
    }

    /// Add `table`, or delete it.
    pub(crate) fn add_table(&mut self, table: &Table, op: MsgType) {
        let (kind, flags) = match op {
            MsgType::Add => (msg::NEWTABLE, NLM_F_CREATE),
            MsgType::Del => (msg::DELTABLE, 0),
        };
        self.object(
            kind,
            flags,
            table.family,
            &[bytes(table::NAME, table.name.as_bytes())],
        );
    }

    /// Add `chain`, sending only the attributes it has.
    pub(crate) fn add_chain(&mut self, c: &Chain) -> Result<(), Error> {
        let mut attrs = vec![bytes(chain::TABLE, c.table.as_bytes())];
        if let Some(name) = &c.name {
            attrs.push(bytes(chain::NAME, name.as_bytes()));
        }
        if let Some(hook) = c.hook {
            attrs.push(nest(
                chain::HOOK,
                &[
                    u32be(chain::HOOKNUM, u32::from(hook.class)),
                    // The kernel reads the priority as a signed 32-bit value.
                    u32be(chain::PRIORITY, hook.priority as u32),
                ],
            )?);
        }
        if let Some(kind) = c.kind {
            attrs.push(bytes(chain::TYPE, kind.name().as_bytes()));
        }
        self.object(msg::NEWCHAIN, NLM_F_CREATE, c.family, &attrs);
        Ok(())
    }

    /// Append `r` to the end of its chain.
    pub(crate) fn add_rule(&mut self, r: &Rule) -> Result<(), Error> {
        let exprs = r
            .exprs
            .iter()
            .map(Expr::encode)
            .collect::<Result<Vec<_>, _>>()?;
        let attrs = [
            bytes(rule::TABLE, r.table.as_bytes()),
            bytes(rule::CHAIN, r.chain.as_bytes()),
            nest(rule::EXPRESSIONS, &exprs)?,
        ];
        self.object(msg::NEWRULE, NLM_F_CREATE | NLM_F_APPEND, r.family, &attrs);
        Ok(())
    }

    /// Add the set `s`, with no flags: a plain set of 16-byte keys.
    pub(crate) fn add_set(&mut self, s: &Set) {
        let attrs = [
            bytes(set::TABLE, s.table.as_bytes()),
            bytes(set::NAME, s.name.as_bytes()),
            u32be(set::KEYTYPE, IPV6_KEYTYPE),
            u32be(set::KEYLEN, 16),
            u32be(set::ID, s.id),
        ];
        self.object(msg::NEWSET, NLM_F_CREATE, s.family, &attrs);
    }

    /// Add the elements `e` to their set, which is named, not referred to by
    /// id.
    ///
    /// The keys go in order, [`ELEMS_PER_MSG`] to a message, so a list of
    /// any length is sent whole; an empty list is one message with no
    /// elements.
    pub(crate) fn add_elements(&mut self, e: &Elements) -> Result<(), Error> {
        let mut chunks: Vec<&[Ipv6Addr]> = e.keys.chunks(ELEMS_PER_MSG).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        for chunk in chunks {
            let keys = chunk
                .iter()
                .map(|key| {
                    let value = bytes(elems::VALUE, &key.octets());
                    nest(list::ELEM, &[nest(elems::KEY, &[value])?])
                })
                .collect::<Result<Vec<_>, _>>()?;
            let attrs = [
                bytes(elems::TABLE, e.table.as_bytes()),
                bytes(elems::SET, e.set.as_bytes()),
                nest(elems::ELEMENTS, &keys)?,
            ];
            self.object(msg::NEWSETELEM, NLM_F_CREATE, e.family, &attrs);
        }
        Ok(())
    }

    /// The batch with its batch end, as bytes ready to send.
    pub(crate) fn finalize(mut self) -> Vec<u8> {
        self.control(msg::END);
        self.buf
    }

    /// Append a batch begin or end.
    ///
    /// Its `nfgenmsg` names the nftables subsystem in `res_id`. That field is
    /// big-endian elsewhere, but the subsystem goes in host order here, as
    /// libnftnl sends it; the kernel takes either form for this subsystem.
    fn control(&mut self, kind: u16) {
        let mut nfgen = [0u8; NFGENMSG_LEN];
        nfgen[2..].copy_from_slice(&SUBSYS.to_ne_bytes());
        self.push(kind, 0, nfgen, &[]);
    }

    /// Append an nftables object message of type `kind` in `family`.
    fn object(
        &mut self,
        kind: u16,
        flags: u16,
        family: NetfilterProtoFamily,
        attrs: &[DefaultNla],
    ) {
        let nfgen = [u8::from(family), 0, 0, 0];
        self.push((SUBSYS << 8) | kind, flags, nfgen, attrs);
    }

    /// Append one message: its header, its `nfgenmsg` and its attributes.
    fn push(&mut self, kind: u16, flags: u16, nfgen: [u8; NFGENMSG_LEN], attrs: &[DefaultNla]) {
        let body = attrs.buffer_len();
        let len = NLMSG_HDRLEN + NFGENMSG_LEN + body;
        let mut header = NetlinkHeader::default();
        header.length = u32::try_from(len).expect("a batch message is far below 4 GiB");
        header.message_type = kind;
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.seq;
        let start = self.buf.len();
        self.buf.resize(start + len, 0);
        header.emit(&mut self.buf[start..start + NLMSG_HDRLEN]);
        self.buf[start + NLMSG_HDRLEN..start + NLMSG_HDRLEN + NFGENMSG_LEN].copy_from_slice(&nfgen);
        attrs.emit(&mut self.buf[start + NLMSG_HDRLEN + NFGENMSG_LEN..]);
        self.seq += 1;
    }
}

/// An attribute holding `value` as a big-endian 32-bit number.
fn u32be(kind: u16, value: u32) -> DefaultNla {
    DefaultNla::new(kind, value.to_be_bytes().to_vec())
}

/// An attribute holding `value` as it is. Names go this way, with no NUL
/// terminator: the kernel compares a name by its attribute length.
fn bytes(kind: u16, value: &[u8]) -> DefaultNla {
    DefaultNla::new(kind, value.to_vec())
}

/// An attribute flagged `NLA_F_NESTED` holding `children`, refused when the
/// result would not fit the 16-bit attribute length.
fn nest(kind: u16, children: &[DefaultNla]) -> Result<DefaultNla, Error> {
    let len = children.buffer_len();
    if len + NLA_HDRLEN > usize::from(u16::MAX) {
        return Err(Error::Oversize { len });
    }
    let mut value = vec![0u8; len];
    children.emit(&mut value);
    Ok(DefaultNla::new(kind | NLA_F_NESTED, value))
}

#[cfg(test)]
mod tests;
