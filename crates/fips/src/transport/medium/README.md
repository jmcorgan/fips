# crates/fips/src/transport/medium

Whether an interface is wired or wireless, as the operating system reports it. The
module is `transport::medium`, private to the crate and there on Linux and macOS,
where a transport can be bound to an interface by its frames; the Ethernet transport
is its one user. It calls `read` at each bind, never on the send path. A link's path
machine ranks paths by the answer when their scores are within the switch margin.

Each source says what it can tell. What it cannot settle is `Unknown`, which leaves
the ranking to the score:

| | `sysfs.rs` (Linux) | `ifmedia.rs` (macOS) |
| --- | --- | --- |
| Reads | `type`, `uevent`, `wireless`, `phy80211` and `device` in `/sys/class/net/<interface>` | the media word, by the `SIOCGIFMEDIA` ioctl |
| Wireless | any mark of an 802.11 interface | an 802.11 media type |
| Wired | framed as Ethernet, backed by hardware and naming no device type | an Ethernet media type |
| Unknown | a bridge, a VLAN, a veth, a tunnel, or no such interface | no media word, or one of another type |

## Files

- `mod.rs`: `read`, which refuses a name that would leave the interface directory and
  asks the system's source.
- `sysfs.rs`, `ifmedia.rs`: one source each: a read, and a classifier that is a pure
  function of what was read. The classifiers are compiled for tests on both
  platforms.
- `tests.rs`: the classifiers, from facts captured on a Linux VM host's interfaces and
  from the layouts the kernel gives a Wi-Fi interface: an 802.11 interface is
  wireless by any of `wireless`, `phy80211` or `DEVTYPE=wlan`; an Ethernet-framed
  interface backed by hardware with no device type is wired; a bridge, a veth, a
  tunnel, the loopback interface, a WWAN or VLAN device and an absent interface are
  unknown. The sysfs read gives back the facts a temporary tree lays out the way sysfs
  does, and a name that would leave `/sys/class/net` is unknown without a read. BSD
  media words built from `<net/if_media.h>` are classified by their type bits, and so
  are the two a field tester read on a Mac: `0x80` from Wi-Fi is wireless and
  `0x100030` from a USB Ethernet adapter is wired. The macOS read itself is compiled by
  the cross-check and not run; the structure's 44-byte size and the request number
  built from it are held by compile-time assertions there.

## Rules for this level

- A classifier reads one system's own facts, so it stays beside the read of them, and
  not in `fips-core`.
- Take what the system does not say for `Unknown`. A wrong `Wired` or `Wireless`
  moves traffic.
