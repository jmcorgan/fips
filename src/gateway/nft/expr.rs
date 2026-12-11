//! The nftables expressions the gateway's rules use, and their netlink
//! encoding.
//!
//! Each expression is one `NFTA_LIST_ELEM` of a rule's
//! `NFTA_RULE_EXPRESSIONS`, holding the expression's name and an
//! `NFTA_EXPR_DATA` nest of its attributes. Attribute numbers and values
//! come from `linux/netfilter/nf_tables.h` and `linux/netfilter.h`; every
//! 32-bit attribute value is big-endian, and data values are raw bytes.

use netlink_packet_core::DefaultNla;
use netlink_packet_netfilter::nftables::{MetaKey, Operator, Register};

use super::{Error, Set, bytes, nest, u32be};

/// `NFTA_EXPR_*`: an expression's name and its attribute nest.
mod node {
    /// `NFTA_EXPR_NAME`.
    pub const NAME: u16 = 1;
    /// `NFTA_EXPR_DATA`.
    pub const DATA: u16 = 2;
}

/// `NFTA_DATA_*`: the contents of a data nest.
mod data {
    /// `NFTA_DATA_VALUE`.
    pub const VALUE: u16 = 1;
    /// `NFTA_DATA_VERDICT`.
    pub const VERDICT: u16 = 2;
    /// `NFTA_VERDICT_CODE`, inside `NFTA_DATA_VERDICT`.
    pub const CODE: u16 = 1;
}

/// `NFTA_META_*`.
mod meta {
    /// `NFTA_META_DREG`.
    pub const DREG: u16 = 1;
    /// `NFTA_META_KEY`.
    pub const KEY: u16 = 2;
}

/// `NFTA_CMP_*`.
mod cmp {
    /// `NFTA_CMP_SREG`.
    pub const SREG: u16 = 1;
    /// `NFTA_CMP_OP`.
    pub const OP: u16 = 2;
    /// `NFTA_CMP_DATA`.
    pub const DATA: u16 = 3;
}

/// `NFTA_PAYLOAD_*`, and the header bases a payload load reads from.
mod payload {
    /// `NFTA_PAYLOAD_DREG`.
    pub const DREG: u16 = 1;
    /// `NFTA_PAYLOAD_BASE`.
    pub const BASE: u16 = 2;
    /// `NFTA_PAYLOAD_OFFSET`.
    pub const OFFSET: u16 = 3;
    /// `NFTA_PAYLOAD_LEN`.
    pub const LEN: u16 = 4;
    /// `NFT_PAYLOAD_NETWORK_HEADER`.
    pub const NETWORK: u32 = 1;
    /// `NFT_PAYLOAD_TRANSPORT_HEADER`.
    pub const TRANSPORT: u32 = 2;
}

/// `NFTA_BITWISE_*`.
mod bitwise {
    /// `NFTA_BITWISE_SREG`.
    pub const SREG: u16 = 1;
    /// `NFTA_BITWISE_DREG`.
    pub const DREG: u16 = 2;
    /// `NFTA_BITWISE_LEN`.
    pub const LEN: u16 = 3;
    /// `NFTA_BITWISE_MASK`.
    pub const MASK: u16 = 4;
    /// `NFTA_BITWISE_XOR`.
    pub const XOR: u16 = 5;
}

/// `NFTA_LOOKUP_*`.
mod lookup {
    /// `NFTA_LOOKUP_SET`.
    pub const SET: u16 = 1;
    /// `NFTA_LOOKUP_SREG`.
    pub const SREG: u16 = 2;
    /// `NFTA_LOOKUP_SET_ID`.
    pub const ID: u16 = 4;
}

/// `NFTA_IMMEDIATE_*`.
mod immediate {
    /// `NFTA_IMMEDIATE_DREG`.
    pub const DREG: u16 = 1;
    /// `NFTA_IMMEDIATE_DATA`.
    pub const DATA: u16 = 2;
}

/// `NFTA_NAT_*`, and the address family the gateway translates.
mod nat {
    /// `NFTA_NAT_TYPE`.
    pub const TYPE: u16 = 1;
    /// `NFTA_NAT_FAMILY`.
    pub const FAMILY: u16 = 2;
    /// `NFTA_NAT_REG_ADDR_MIN`.
    pub const ADDR: u16 = 3;
    /// `NFTA_NAT_REG_PROTO_MIN`.
    pub const PROTO: u16 = 5;
    /// `NFPROTO_IPV6`, from `linux/netfilter.h`.
    pub const IPV6: u32 = 10;
}

/// `NFTA_CT_*`, and the one key the gateway loads.
mod ct {
    /// `NFTA_CT_DREG`.
    pub const DREG: u16 = 1;
    /// `NFTA_CT_KEY`.
    pub const KEY: u16 = 2;
    /// `NFT_CT_STATE`.
    pub const STATE: u32 = 0;
}

/// `NFTA_REJECT_*`.
mod reject {
    /// `NFTA_REJECT_TYPE`.
    pub const TYPE: u16 = 1;
    /// `NFTA_REJECT_ICMP_CODE`, a single byte.
    pub const CODE: u16 = 2;
}

/// `NF_CT_STATE_BIT(IP_CT_ESTABLISHED)`, from
/// `linux/netfilter/nf_conntrack_common.h`: the bit a `ct state` load sets
/// for an established flow.
pub(crate) const CT_ESTABLISHED: u32 = 1 << 1;

/// `NF_CT_STATE_BIT(IP_CT_RELATED)`: the bit for a related flow.
pub(crate) const CT_RELATED: u32 = 1 << 2;

/// A packet header field a payload expression loads into register 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    /// The IPv6 source address: 16 bytes at offset 8 of the network header.
    Ip6Saddr,
    /// The IPv6 destination address: 16 bytes at offset 24.
    Ip6Daddr,
    /// The ICMPv6 type: 1 byte at offset 0 of the transport header.
    Icmp6Type,
    /// The TCP destination port: 2 bytes at offset 2.
    TcpDport,
    /// The UDP destination port: 2 bytes at offset 2.
    UdpDport,
}

impl Field {
    /// The field's header base, offset and length, in bytes.
    fn place(self) -> (u32, u32, u32) {
        match self {
            Self::Ip6Saddr => (payload::NETWORK, 8, 16),
            Self::Ip6Daddr => (payload::NETWORK, 24, 16),
            Self::Icmp6Type => (payload::TRANSPORT, 0, 1),
            Self::TcpDport | Self::UdpDport => (payload::TRANSPORT, 2, 2),
        }
    }
}

/// A terminal verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// `NF_ACCEPT`.
    Accept,
    /// `NF_DROP`.
    Drop,
}

impl Verdict {
    /// The verdict code, from `linux/netfilter.h`.
    fn code(self) -> u32 {
        match self {
            Self::Drop => 0,
            Self::Accept => 1,
        }
    }
}

/// Which address a NAT expression rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatKind {
    /// `NFT_NAT_SNAT`: the source.
    Snat,
    /// `NFT_NAT_DNAT`: the destination.
    Dnat,
}

impl NatKind {
    /// The `NFTA_NAT_TYPE` value.
    fn code(self) -> u32 {
        match self {
            Self::Snat => 0,
            Self::Dnat => 1,
        }
    }
}

/// How a reject answers, as `NFTA_REJECT_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RejectKind {
    /// `NFT_REJECT_ICMPX_UNREACH`: an ICMP unreachable of the packet's own
    /// family, with a code that means the same for IPv4 and IPv6.
    IcmpxUnreach,
}

impl RejectKind {
    /// The `NFTA_REJECT_TYPE` value.
    fn code(self) -> u32 {
        match self {
            Self::IcmpxUnreach => 2,
        }
    }
}

/// The code of an `IcmpxUnreach` reject, the same for IPv4 and IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IcmpxCode {
    /// `NFT_REJECT_ICMPX_PORT_UNREACH`.
    PortUnreach,
}

impl IcmpxCode {
    /// The `NFTA_REJECT_ICMP_CODE` value.
    fn code(self) -> u8 {
        match self {
            Self::PortUnreach => 1,
        }
    }
}

/// One expression of a rule.
///
/// Every load writes register 1 and every compare, mask and lookup reads it;
/// only `Data` and `Nat` name their registers, because a port forward puts
/// its port in register 2.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    /// `meta <key>`.
    Meta(MetaKey),
    /// Compare register 1 with the bytes.
    Cmp(Operator, Vec<u8>),
    /// Load a header field.
    Payload(Field),
    /// `register 1 = (register 1 & mask) ^ xor`.
    Bitwise {
        /// The AND mask.
        mask: Vec<u8>,
        /// The XOR value, as long as the mask.
        xor: Vec<u8>,
    },
    /// Match when register 1 is an element of the set.
    Lookup {
        /// The set's name.
        set: String,
        /// The set's id within the batch that creates it.
        id: u32,
    },
    /// Stop with a verdict.
    Verdict(Verdict),
    /// Load the bytes into a register.
    Data {
        /// The bytes.
        value: Vec<u8>,
        /// The register they go to.
        reg: Register,
    },
    /// Rewrite an IPv6 address, and a port when `port` names a register.
    Nat {
        /// Source or destination.
        kind: NatKind,
        /// The register holding the new address.
        addr: Register,
        /// The register holding the new port, if any.
        port: Option<Register>,
    },
    /// Rewrite the source to the outgoing interface's address.
    Masquerade,
    /// Count packets and bytes.
    Counter,
    /// Load the connection tracking state bits.
    CtState,
    /// Answer the packet with an error and drop it.
    Reject {
        /// How to answer.
        kind: RejectKind,
        /// The code to answer with.
        code: IcmpxCode,
    },
}

impl Expr {
    /// A compare of register 1 with `data`.
    pub(crate) fn cmp(op: Operator, data: impl Into<Vec<u8>>) -> Self {
        Self::Cmp(op, data.into())
    }

    /// A mask and XOR of register 1, refused when the two differ in length.
    pub(crate) fn bitwise(
        mask: impl Into<Vec<u8>>,
        xor: impl Into<Vec<u8>>,
    ) -> Result<Self, Error> {
        let (mask, xor) = (mask.into(), xor.into());
        if mask.len() != xor.len() {
            return Err(Error::BitwiseLength {
                mask: mask.len(),
                xor: xor.len(),
            });
        }
        Ok(Self::Bitwise { mask, xor })
    }

    /// A lookup of register 1 in `set`, by its name and its id.
    pub(crate) fn lookup(set: &Set) -> Self {
        Self::Lookup {
            set: set.name.clone(),
            id: set.id,
        }
    }

    /// The expression's kernel name, `NFTA_EXPR_NAME`.
    fn name(&self) -> &'static str {
        match self {
            Self::Meta(_) => "meta",
            Self::Cmp(..) => "cmp",
            Self::Payload(_) => "payload",
            Self::Bitwise { .. } => "bitwise",
            Self::Lookup { .. } => "lookup",
            Self::Verdict(_) | Self::Data { .. } => "immediate",
            Self::Nat { .. } => "nat",
            Self::Masquerade => "masq",
            Self::Counter => "counter",
            Self::CtState => "ct",
            Self::Reject { .. } => "reject",
        }
    }

    /// The attributes inside the expression's `NFTA_EXPR_DATA` nest, in the
    /// order they are sent.
    fn attrs(&self) -> Result<Vec<DefaultNla>, Error> {
        let reg1 = u32::from(Register::Reg1);
        Ok(match self {
            Self::Meta(key) => vec![u32be(meta::DREG, reg1), u32be(meta::KEY, u32::from(*key))],
            Self::Cmp(op, value) => vec![
                u32be(cmp::SREG, reg1),
                u32be(cmp::OP, u32::from(*op)),
                nest(cmp::DATA, &[bytes(data::VALUE, value)])?,
            ],
            Self::Payload(field) => {
                let (base, offset, len) = field.place();
                vec![
                    u32be(payload::DREG, reg1),
                    u32be(payload::BASE, base),
                    u32be(payload::OFFSET, offset),
                    u32be(payload::LEN, len),
                ]
            }
            Self::Bitwise { mask, xor } => vec![
                u32be(bitwise::SREG, reg1),
                u32be(bitwise::DREG, reg1),
                u32be(bitwise::LEN, len32(mask.len())?),
                nest(bitwise::MASK, &[bytes(data::VALUE, mask)])?,
                nest(bitwise::XOR, &[bytes(data::VALUE, xor)])?,
            ],
            Self::Lookup { set, id } => vec![
                bytes(lookup::SET, set.as_bytes()),
                u32be(lookup::SREG, reg1),
                u32be(lookup::ID, *id),
            ],
            Self::Verdict(verdict) => {
                let code = u32be(data::CODE, verdict.code());
                vec![
                    u32be(immediate::DREG, u32::from(Register::Verdict)),
                    nest(immediate::DATA, &[nest(data::VERDICT, &[code])?])?,
                ]
            }
            Self::Data { value, reg } => vec![
                u32be(immediate::DREG, u32::from(*reg)),
                nest(immediate::DATA, &[bytes(data::VALUE, value)])?,
            ],
            Self::Nat { kind, addr, port } => {
                let mut attrs = vec![
                    u32be(nat::TYPE, kind.code()),
                    u32be(nat::FAMILY, nat::IPV6),
                    u32be(nat::ADDR, u32::from(*addr)),
                ];
                if let Some(port) = port {
                    attrs.push(u32be(nat::PROTO, u32::from(*port)));
                }
                attrs
            }
            Self::Masquerade | Self::Counter => Vec::new(),
            Self::CtState => vec![u32be(ct::DREG, reg1), u32be(ct::KEY, ct::STATE)],
            Self::Reject { kind, code } => vec![
                u32be(reject::TYPE, kind.code()),
                bytes(reject::CODE, &[code.code()]),
            ],
        })
    }

    /// The expression as one `NFTA_LIST_ELEM` of a rule's expression list:
    /// its name, then its attributes in an `NFTA_EXPR_DATA` nest, which is
    /// sent empty for an expression with no attributes.
    pub(super) fn encode(&self) -> Result<DefaultNla, Error> {
        nest(
            super::list::ELEM,
            &[
                bytes(node::NAME, self.name().as_bytes()),
                nest(node::DATA, &self.attrs()?)?,
            ],
        )
    }
}

/// A length as a 32-bit attribute value.
fn len32(len: usize) -> Result<u32, Error> {
    u32::try_from(len).map_err(|_| Error::Oversize { len })
}
