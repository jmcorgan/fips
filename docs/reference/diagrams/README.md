# docs/reference/diagrams

Byte-layout figures for the FMP and FSP messages, embedded in
`../wire-formats.md`, and only there. Each figure sits beside the table in
that document that lists the same fields, and its title gives the message's
type byte or handshake phase and its size. They are hand-written SVG with no
generator in the tree, drawn in monospace on a dark background like the
design figures in `docs/design/diagrams/`.

The encodings themselves are defined by the codecs in
`core/src/proto/*/wire.rs` and the protocol's specification documents; these
figures illustrate them for a reader.

## Files

Link layer (FMP):

- `common-prefix.svg`: the 4-byte prefix every FMP and FSP packet starts
  with.
- `established-outer-header.svg`, `established-inner-header.svg`,
  `established-complete-frame.svg`: an established frame's 16-byte outer
  header (the AEAD associated data), its 5-byte inner header (plaintext after
  decryption), and the whole encrypted frame.
- `noise-xx-msg1.svg`, `noise-xx-msg2.svg`, `noise-xx-msg3.svg`,
  `handshake-flow.svg`: the three Noise XX handshake messages (phases 0x1
  to 0x3) and the exchange between them.
- `tree-announce.svg`, `ancestry-entry.svg`: `TreeAnnounce` (0x10) and the
  32-byte ancestry entry it carries one of per hop.
- `filter-announce.svg`: `FilterAnnounce`, the bloom filter announcement.
- `lookup-request.svg`, `lookup-response.svg`: `LookupRequest` (0x30) and
  `LookupResponse` (0x31). Both figures still show the earlier layouts
  and disagree with their tables until they are redrawn:
  `lookup-request.svg` draws the origin coordinates (46 + 16n bytes),
  which this line's request does not carry (44 bytes, then TLV entries),
  and `lookup-response.svg` omits the TLV entries that follow the proof.
- `session-datagram.svg`: `SessionDatagram` (0x00), which carries FSP
  traffic across the mesh.
- `disconnect.svg`: `Disconnect` (0x50).
- `sender-report.svg`, `receiver-report.svg`: the link-measurement
  `SenderReport` (0x01) and `ReceiverReport` (0x02).

Session layer (FSP):

- `fsp-complete-message.svg`: a whole encrypted FSP message.
- `session-setup.svg`, `session-ack.svg`, `session-msg3.svg`: the three Noise
  XX handshake messages as the session layer carries them, `SessionSetup`,
  `SessionAck` and `SessionMsg3` (phases 0x1 to 0x3).
- `path-mtu-notification.svg`: `PathMtuNotification` (0x13).
- `coords-required.svg`, `path-broken.svg`, `mtu-exceeded.svg`: the
  plaintext error signals `CoordsRequired` (0x20), `PathBroken` (0x21) and
  `MtuExceeded` (0x22).

## Rules for changing it

- A figure states sizes and offsets in its title and boxes. When a
  message's layout changes, its table in `../wire-formats.md` and its figure
  change in the same commit; nothing checks one against the other.
- Search `docs/` for a file's name before renaming or removing it; the links
  are relative and nothing checks that they resolve.
