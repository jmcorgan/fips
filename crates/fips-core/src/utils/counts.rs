//! How a part that only decides counts in counters it does not keep.

/// A family of counters that the host keeps, told by `K` which to add to.
///
/// An owner that keeps its own plain integers counts in those and needs none
/// of this. It is for a family that is read while the owner runs, from outside
/// the task that has the owner, so that the numbers cannot be the owner's own.
///
/// It is given to each entry point beside the view, which is only read. The
/// owner counts where it decides, not through its effects: a count is no work
/// for the host to do later, and a refusal that has no effect counts too. The
/// host implements it on its counters, once for each family.
pub trait Counts<K> {
    /// Count `what`, with the amount it carries if it has one. It does not
    /// allocate or wait.
    fn count(&self, what: K);
}
