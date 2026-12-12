# `crates/fips/src/gateway/nft/`

The nftables message encoder for the gateway's NAT table. `../nat.rs`
decides what the table holds; this directory turns those objects into the
netlink bytes of one nftables batch. Opening the netfilter netlink socket,
sending the batch and reading the kernel's acknowledgements stay in
`../nat.rs` (`open_batch_socket`, `send_batch`, `AckReader`), as does the
choice of which one message asks for an acknowledgement (`keep_last_ack`).

- `mod.rs`: the objects (`Table`, `Chain` with its `Hook` and `ChainKind`,
  `Rule`, `Set` of IPv6 addresses, `Elements`), the `Batch` that frames
  them between a batch begin and a batch end, and the attribute helpers
  every message is built from. Its doc comments name the uapi identifier of
  each message type and attribute number.
- `expr.rs`: `Expr`, the expressions the gateway's rules use (meta, cmp,
  payload, bitwise, lookup, immediate as a verdict or data, nat, masq,
  counter, ct state and reject), and how each is encoded.
- `tests.rs`: each expression and object against bytes worked out by hand
  from the uapi header, so a wrong attribute shows up against one small
  object, an element list split across messages with every key sent once
  and in order, and a nest past the 16-bit attribute length refused.

## Rules

- The encoder is written from the kernel's uapi headers
  (`linux/netfilter/nf_tables.h`, `linux/netfilter/nfnetlink.h`,
  `linux/netfilter.h` and `linux/netfilter/nf_conntrack_common.h`), with
  attribute layout from `netlink-packet-core` and the kernel's own
  enumerations (registers, meta keys, compare operators, inet hooks,
  protocol families) from `netlink-packet-netfilter`.
- Its output is held byte for byte to the batches recorded in
  `crates/fips/src/gateway/tests/fixtures/` by
  `encoded_batches_match_the_recorded_bytes`, and the rulesets a kernel
  builds from them to the listings recorded there by the root test beside
  it. A change here that alters any byte fails that test; a deliberate
  change to what the gateway installs records the fixtures again, as
  `crates/fips/src/gateway/tests/fixtures/README.md` says, and is reviewed
  as a ruleset change.
- Every 32-bit attribute value is big-endian. Names go without a NUL
  terminator; interface names inside compare data keep theirs, because the
  kernel compares those bytes as they are.
- Every nest, including an expression's data nest, sets `NLA_F_NESTED`. An
  expression with no attributes (masq, counter) still sends an empty data
  nest.
- The batch begin and end carry the nftables subsystem in `res_id` in host
  byte order, as libnftnl sends it.
- Messages are numbered from 0, the batch begin, and request no
  acknowledgement; the sender sets `NLM_F_ACK` on the one it waits for.
- A set's elements go 2340 to a message (`ELEMS_PER_MSG`), the most one
  element nest holds within the 16-bit attribute length, so a longer list
  is split across several element messages in order, and a list that fits
  one message is sent as one. Any other nest too long for that length is
  refused, not truncated.
- `Rule::new` refuses a chain with no name, so a rebuild fails before any
  socket opens. Name lengths are left to the kernel to check.
- The module is private to `crates/fips/src/gateway/` and sits under the
  same conditions as the rest of the gateway; it adds nothing to the
  crate's public API.
