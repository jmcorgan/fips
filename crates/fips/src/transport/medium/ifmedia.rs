//! What macOS says of an interface: its media word, from `SIOCGIFMEDIA`. Reading
//! the word runs on a Mac only, and what it means is tested on every platform.

use fips_core::proto::path::Medium;

/// The medium of `interface`, as its media word gives it. Unknown where it has none.
#[cfg(target_os = "macos")]
pub(super) fn read(interface: &str) -> Medium {
    request::media_word(interface).map_or(Medium::Unknown, from_media_word)
}

/// The type bits of a media word (`IFM_NMASK` in `<net/if_media.h>`).
const IFM_NMASK: i32 = 0xe0;

/// The type of an Ethernet media word (`IFM_ETHER`).
pub(super) const IFM_ETHER: i32 = 0x20;

/// The type of an 802.11 media word (`IFM_IEEE80211`).
pub(super) const IFM_IEEE80211: i32 = 0x80;

/// The medium a BSD media word says: wireless for an 802.11 type, wired for
/// an Ethernet type, and unknown for any other.
pub(super) fn from_media_word(word: i32) -> Medium {
    match word & IFM_NMASK {
        IFM_IEEE80211 => Medium::Wireless,
        IFM_ETHER => Medium::Wired,
        _ => Medium::Unknown,
    }
}

/// The request for the interface's media word.
#[cfg(target_os = "macos")]
mod request {
    use crate::ipv6tun::bsdnet::{IOC_INOUT, ioc};
    use std::mem::size_of;

    /// `SIOCGIFMEDIA`, `_IOWR('i', 56, struct ifmediareq)`. The number
    /// carries the structure's size, 44 bytes, and the kernel refuses a
    /// request whose size does not match its own structure, so it is built
    /// from the size rather than written out.
    const SIOCGIFMEDIA: libc::c_ulong = ioc(IOC_INOUT, b'i', 56, size_of::<IfMediaReq>());

    /// `struct ifmediareq`, which the `libc` crate does not define for
    /// Apple targets. Apple's `<net/if.h>` declares it under
    /// `#pragma pack(4)`, so the trailing pointer sits at offset 36 rather
    /// than 40 and the structure is 44 bytes, not the 48 natural alignment
    /// gives on a 64-bit target. `packed(4)` keeps that layout and the
    /// header's field types; no field is aligned above 4 except the
    /// pointer, which is never read and never referenced. The kernel fills
    /// fields this read does not use.
    #[repr(C, packed(4))]
    #[allow(dead_code)]
    struct IfMediaReq {
        /// The interface's name, NUL-terminated.
        ifm_name: [libc::c_char; libc::IFNAMSIZ],
        /// The current media word.
        ifm_current: libc::c_int,
        /// The don't-care mask.
        ifm_mask: libc::c_int,
        /// The media status.
        ifm_status: libc::c_int,
        /// The active media word.
        ifm_active: libc::c_int,
        /// How many words `ifm_ulist` holds; zero asks for none.
        ifm_count: libc::c_int,
        /// The supported media words, not asked for.
        ifm_ulist: *mut libc::c_int,
    }

    const _: () = assert!(size_of::<IfMediaReq>() == 44);
    const _: () = assert!(SIOCGIFMEDIA == 0xC02C_6938);

    /// The media word of `interface`: the active word where the driver
    /// gives one, the current word otherwise. `None` where the ioctl fails,
    /// as it does for an interface with no media, such as a bridge or a
    /// tunnel, or one that is not there.
    pub(super) fn media_word(interface: &str) -> Option<i32> {
        let name = interface.as_bytes();
        if name.len() >= libc::IFNAMSIZ {
            return None;
        }
        let mut ifm_name = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, src) in ifm_name.iter_mut().zip(name) {
            *dst = *src as libc::c_char;
        }
        // A null list with a count of zero, so the kernel writes no list.
        let mut req = IfMediaReq {
            ifm_name,
            ifm_current: 0,
            ifm_mask: 0,
            ifm_status: 0,
            ifm_active: 0,
            ifm_count: 0,
            ifm_ulist: std::ptr::null_mut(),
        };
        // SAFETY: plain socket creation; the descriptor is closed below.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return None;
        }
        // SAFETY: `req` is a live `ifmediareq` of the size the request
        // number names, which the ioctl fills in place.
        let ret = unsafe { libc::ioctl(sock, SIOCGIFMEDIA, &raw mut req) };
        // SAFETY: `sock` is the descriptor opened above.
        unsafe { libc::close(sock) };
        if ret < 0 {
            return None;
        }
        // Copies out of the packed structure; no reference to a field.
        let (active, current) = (req.ifm_active, req.ifm_current);
        Some(if active != 0 { active } else { current })
    }
}
