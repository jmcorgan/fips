//! What Linux says of an interface, in a few files under
//! `/sys/class/net/<interface>`. Everything but the one read of that directory also
//! runs in the tests of other platforms.

use fips_core::proto::path::Medium;
use std::path::Path;

/// The ARPHRD hardware type of an Ethernet-framed interface (`ARPHRD_ETHER`
/// in `<linux/if_arp.h>`), which Wi-Fi interfaces report as well.
const ARPHRD_ETHER: u16 = 1;

/// Where Linux lists its network interfaces.
#[cfg(target_os = "linux")]
const SYSFS_NET: &str = "/sys/class/net";

/// The medium of `interface`, as this host's sysfs gives it.
#[cfg(target_os = "linux")]
pub(super) fn read(interface: &str) -> Medium {
    from_sysfs(&read_sysfs(Path::new(SYSFS_NET), interface))
}

/// What Linux's sysfs says about one network interface, under
/// `/sys/class/net/<interface>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Sysfs {
    /// `type`: the interface's ARPHRD hardware type, where it was readable.
    pub(super) arphrd: Option<u16>,
    /// Whether the `wireless` directory is present: the interface answers
    /// the wireless extensions.
    pub(super) wireless: bool,
    /// Whether the `phy80211` link is present: the interface belongs to an
    /// 802.11 radio.
    pub(super) phy80211: bool,
    /// `DEVTYPE` from `uevent`, where the kernel gives one: `wlan`,
    /// `bridge`, `vlan`, `wwan` and the like. A plain network card gives
    /// none.
    pub(super) devtype: Option<String>,
    /// Whether the `device` link is present: the interface is backed by
    /// hardware, where a bridge, a veth, a VLAN or a tunnel is not.
    pub(super) device: bool,
}

/// The medium sysfs's facts say: wireless for an 802.11 interface, wired for
/// an Ethernet-framed interface backed by hardware that names no device
/// type, and unknown for anything else. A bridge, a VLAN, a veth or a bond
/// stays unknown, since what lies under it may be a radio, and so does an
/// interface that is not there.
pub(super) fn from_sysfs(facts: &Sysfs) -> Medium {
    if facts.wireless || facts.phy80211 || facts.devtype.as_deref() == Some("wlan") {
        Medium::Wireless
    } else if facts.arphrd == Some(ARPHRD_ETHER) && facts.device && facts.devtype.is_none() {
        Medium::Wired
    } else {
        Medium::Unknown
    }
}

/// Read `interface`'s facts from the sysfs network directory `root`,
/// `/sys/class/net` outside tests. A file that cannot be read is a fact not
/// given, so an interface that is not there reads as no facts at all.
pub(super) fn read_sysfs(root: &Path, interface: &str) -> Sysfs {
    let dir = root.join(interface);
    let arphrd = std::fs::read_to_string(dir.join("type"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let devtype = std::fs::read_to_string(dir.join("uevent"))
        .ok()
        .and_then(|uevent| {
            uevent
                .lines()
                .find_map(|line| line.strip_prefix("DEVTYPE="))
                .map(|ty| ty.trim().to_owned())
        });
    Sysfs {
        arphrd,
        wireless: dir.join("wireless").is_dir(),
        phy80211: dir.join("phy80211").exists(),
        devtype,
        device: dir.join("device").exists(),
    }
}
