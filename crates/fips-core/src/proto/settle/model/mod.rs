//! A reference model of peer settlement, written from FRC-1201 Sections 5.5
//! to 5.8, with Sections 3.3, 5.3, 6.4, 7.3, 7.4 and 7.5, and the local
//! rules, without reference to the code that implements them.
//!
//! From an abstract [`history`] of what one node saw of one peer identity,
//! [`judge::Judge`] gives the node's settled handshake and link, each
//! msg1's class, each peer change's transition, and the `(transport,
//! address)` each link still needs. Where the FRC is silent the model
//! follows a named [`judge::LocalRule`]. Tests compare the code with it;
//! when they disagree, the question is whether the model misreads the FRC,
//! the code breaks it, or a local rule decides it.
//!
//! `no_std` with `alloc`, and compiled only for tests. Every item is `pub`,
//! so none is reported unused because only the model's own tests use it.

pub mod history;
pub mod judge;

#[cfg(test)]
mod tests;
