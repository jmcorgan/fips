//! Peer settlement: how two nodes that dial each other, restart or rekey
//! settle on one session on one link.
//!
//! The settlement core is the sans-IO judgement the node shell calls. It is
//! compiled in every build, and the node decides every handshake and
//! removal through it (`src/node/settle` in the root crate). It holds the
//! link records ([`links`]), the restart gates ([`gates`]) and the
//! handshake legs ([`legs`]), with the intervals they read ([`params`]),
//! and the judgements over them ([`table`]), which take an [`input`] and
//! return [`output`]s. How a handshake's messages are classified is the
//! table's [`flow`]: the IK flow, or another a profile outside this
//! directory adds. One function ([`join`]) joins a peer's rekey
//! machine and path bundle to the core: it makes their builds, moves and
//! closes, and says which of their outputs are core inputs. The reference
//! model (`model`) beside it and the deterministic world the settlement
//! tests explore (under `tests`) are both compiled for this crate's own
//! tests alone, so neither reaches the root crate's `test-hooks` build.
//! No core file refers to the model, and the model refers to no core item.
//! The schedules a real node and the joint world both run, with what each
//! end holds after each step (`parity`), are compiled for tests and the
//! `test-hooks` feature, so the root crate's tests read them too.

#![deny(clippy::wildcard_enum_match_arm)]

/// Whether the test-only switch `$f` is on (see `faults.rs`).
#[cfg(test)]
macro_rules! fault {
    ($f:ident) => {
        $crate::proto::settle::faults::on($crate::proto::settle::faults::Fault::$f)
    };
}

/// Outside test builds no guard can be switched off.
#[cfg(not(test))]
macro_rules! fault {
    ($f:ident) => {
        false
    };
}

#[cfg(test)]
mod faults;
pub mod flow;
pub mod gates;
pub mod input;
#[doc(hidden)]
pub mod join;
pub mod legs;
pub mod links;
#[cfg(test)]
pub mod model;
pub mod output;
pub mod params;
#[cfg(any(test, feature = "test-hooks"))]
pub mod parity;
pub mod table;

#[cfg(test)]
pub(crate) mod tests;
