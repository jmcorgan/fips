//! What a received datagram is, before FMP sees it.
//!
//! FRC-1301 reserves two four-byte prefixes on every UDP binding instance for
//! punch packets, which are not FMP frames and must be discarded there. The
//! default filter discards them, so the rule holds on every instance with
//! nothing registered, and the node registers nothing. A [`Classifier`]
//! registered with an instance decides in the default filter's place, so it
//! must discard the reserved prefixes itself.

use crate::utils::punch::is_punch_packet;

/// What happens to a received datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramClass {
    /// Handed to FMP.
    Fmp,
    /// Dropped silently, before FMP sees it.
    Discard,
}

/// A classifier that can be registered with a UDP transport instance. It is a
/// plain function so that whatever receives for the instance can carry it by
/// copy.
pub type Classifier = fn(&[u8]) -> DatagramClass;

/// The class of `data` under `classifier`, or under the default filter when
/// none is registered: a punch packet is discarded, and anything else goes to FMP.
#[inline]
pub fn classify(classifier: Option<Classifier>, data: &[u8]) -> DatagramClass {
    match classifier {
        Some(classify) => classify(data),
        None if is_punch_packet(data) => DatagramClass::Discard,
        None => DatagramClass::Fmp,
    }
}

/// What a datagram just read is.
///
/// A host counts every one but [`Cut`](Self::Cut) as received, and that one apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// The system cut it short to fit the receive buffer, to be dropped. FMP could
    /// not open it, and would leave no trace of why.
    Cut,
    /// Not for FMP, to be dropped.
    Discard,
    /// Handed to FMP, an empty one too.
    Fmp,
}

/// What the datagram `data` is, which the system cut short or not.
///
/// A classifier is never shown one that was cut short, whose bytes are not all
/// there.
#[inline]
pub fn hear(data: &[u8], cut: bool, classifier: Option<Classifier>) -> Heard {
    if cut {
        return Heard::Cut;
    }
    match classify(classifier, data) {
        DatagramClass::Discard => Heard::Discard,
        DatagramClass::Fmp => Heard::Fmp,
    }
}

#[cfg(test)]
#[path = "tests/classify.rs"]
mod tests;
