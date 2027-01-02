//! Generic Bloom filter data structure.

use core::fmt;

use super::{BloomError, DEFAULT_FILTER_SIZE_BITS, DEFAULT_HASH_COUNT, ECHO_MIN_BITS};
use crate::identity::NodeAddr;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

/// A Bloom filter for probabilistic set membership.
///
/// Used in FIPS to track which destinations are reachable through a peer.
/// The filter uses double hashing to generate k hash functions from two
/// base hashes derived from the input.
#[derive(Clone)]
pub struct BloomFilter {
    /// Bit array storage (packed as bytes).
    bits: Vec<u8>,
    /// Number of bits in the filter.
    num_bits: usize,
    /// Number of hash functions to use.
    hash_count: u8,
}

/// The two base hashes of an address.
pub type AddrHash = (u64, u64);

/// The bits set in `f` of `a` and `b`, eight bytes at a time.
fn count(a: &[u8], b: &[u8], f: impl Fn(u64, u64) -> u64) -> usize {
    let word = |bytes: &[u8]| {
        let mut word = [0u8; 8];
        word.copy_from_slice(bytes);
        u64::from_le_bytes(word)
    };
    let (a8, b8) = (a.chunks_exact(8), b.chunks_exact(8));
    let tail: u32 = a8
        .remainder()
        .iter()
        .zip(b8.remainder())
        .map(|(a, b)| f(u64::from(*a), u64::from(*b)).count_ones())
        .sum();
    let whole: u32 = a8
        .zip(b8)
        .map(|(a, b)| f(word(a), word(b)).count_ones())
        .sum();
    (whole + tail) as usize
}

impl BloomFilter {
    /// Create a new empty Bloom filter with default parameters.
    pub fn new() -> Self {
        Self::with_params(DEFAULT_FILTER_SIZE_BITS, DEFAULT_HASH_COUNT)
            .expect("default params are valid")
    }

    /// The filter that holds `node_addr` alone.
    pub(super) fn of(node_addr: &NodeAddr) -> Self {
        let mut filter = Self::new();
        filter.insert(node_addr);
        filter
    }

    /// Create a Bloom filter with custom parameters.
    pub fn with_params(num_bits: usize, hash_count: u8) -> Result<Self, BloomError> {
        if num_bits == 0 || !num_bits.is_multiple_of(8) {
            return Err(BloomError::SizeNotByteAligned(num_bits));
        }
        if hash_count == 0 {
            return Err(BloomError::ZeroHashCount);
        }

        let num_bytes = num_bits / 8;
        Ok(Self {
            bits: vec![0u8; num_bytes],
            num_bits,
            hash_count,
        })
    }

    /// Create a Bloom filter from raw bytes.
    pub fn from_bytes(bytes: Vec<u8>, hash_count: u8) -> Result<Self, BloomError> {
        if hash_count == 0 {
            return Err(BloomError::ZeroHashCount);
        }
        if bytes.is_empty() {
            return Err(BloomError::SizeNotByteAligned(0));
        }
        let num_bits = bytes.len() * 8;
        Ok(Self {
            bits: bytes,
            num_bits,
            hash_count,
        })
    }

    /// Create a Bloom filter from a byte slice.
    pub fn from_slice(bytes: &[u8], hash_count: u8) -> Result<Self, BloomError> {
        Self::from_bytes(bytes.to_vec(), hash_count)
    }

    /// Insert a NodeAddr into the filter.
    pub fn insert(&mut self, node_addr: &NodeAddr) {
        let (h1, h2) = Self::base_hashes(node_addr.as_bytes());
        for i in 0..self.hash_count {
            let bit_index = self.bit_index(h1, h2, i);
            self.set_bit(bit_index);
        }
    }

    /// Check if the filter might contain a NodeAddr.
    ///
    /// Returns `true` if the item might be in the set (possible false positive).
    /// Returns `false` if the item is definitely not in the set.
    pub fn contains(&self, node_addr: &NodeAddr) -> bool {
        self.contains_bytes(node_addr.as_bytes())
    }

    /// Check if the filter might contain raw bytes.
    #[doc(hidden)]
    pub fn contains_bytes(&self, data: &[u8]) -> bool {
        let (h1, h2) = Self::base_hashes(data);
        for i in 0..self.hash_count {
            let bit_index = self.bit_index(h1, h2, i);
            if !self.get_bit(bit_index) {
                return false;
            }
        }
        true
    }

    /// The two base hashes of an address, for testing many filters for it.
    #[doc(hidden)]
    pub fn addr_hash(node_addr: &NodeAddr) -> AddrHash {
        Self::base_hashes(node_addr.as_bytes())
    }

    /// Whether the filter might contain the address hashed to `addr`.
    #[doc(hidden)]
    pub fn holds(&self, addr: &AddrHash) -> bool {
        (0..self.hash_count).all(|i| self.get_bit(self.bit_index(addr.0, addr.1, i)))
    }

    /// Merge another filter into this one (OR operation).
    ///
    /// After merge, this filter contains all elements from both filters.
    pub fn merge(&mut self, other: &BloomFilter) -> Result<(), BloomError> {
        if self.num_bits != other.num_bits {
            return Err(BloomError::InvalidSize {
                expected: self.num_bits,
                got: other.num_bits,
            });
        }

        for (a, b) in self.bits.iter_mut().zip(other.bits.iter()) {
            *a |= b;
        }
        Ok(())
    }

    /// Merge `other` into this one and add to `twice` the bits that both had.
    pub(super) fn merge_counted(&mut self, other: &BloomFilter, twice: &mut BloomFilter) {
        for ((a, b), t) in self.bits.iter_mut().zip(&other.bits).zip(&mut twice.bits) {
            *t |= *a & b;
            *a |= b;
        }
    }

    /// Create a new filter that is the union of this and another.
    pub fn union(&self, other: &BloomFilter) -> Result<Self, BloomError> {
        let mut result = self.clone();
        result.merge(other)?;
        Ok(result)
    }

    /// Clear all bits in the filter.
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }

    /// Count the number of set bits (population count).
    pub fn count_ones(&self) -> usize {
        count(&self.bits, &self.bits, |a, _| a)
    }

    /// How many bits set in this filter are not set in `other`.
    pub(super) fn ones_without(&self, other: &BloomFilter) -> usize {
        count(&self.bits, &other.bits, |a, b| a & !b)
    }

    /// The most bits a filter of the default size and hash count can have set
    /// at a false-positive rate of `max_fpr` or less.
    pub(super) fn most_ones(max_fpr: f64) -> usize {
        let fits = |ones: usize| {
            let fill = ones as f64 / DEFAULT_FILTER_SIZE_BITS as f64;
            crate::proto::math::powi(fill, u32::from(DEFAULT_HASH_COUNT)) <= max_fpr
        };
        let (mut low, mut high) = (0, DEFAULT_FILTER_SIZE_BITS);
        while low < high {
            let mid = (low + high).div_ceil(2);
            if fits(mid) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    /// The share of `sent`'s set bits that are also set in this filter.
    ///
    /// Near 1 when this filter contains what was sent, as a filter returned
    /// to its sender does; near this filter's fill ratio when the two are
    /// unrelated. `None` when the sizes differ or `sent` has no bit set.
    pub fn overlap(&self, sent: &BloomFilter) -> Option<f64> {
        if self.num_bits != sent.num_bits {
            return None;
        }
        let sent_ones = sent.count_ones();
        if sent_ones == 0 {
            return None;
        }
        let both = count(&self.bits, &sent.bits, |a, b| a & b);
        Some(both as f64 / sent_ones as f64)
    }

    /// Whether this filter, announced by a tree child, returns the filter
    /// `sent` that we sent that child.
    ///
    /// True when [`overlap`](Self::overlap) exceeds
    /// [`echo_bound`](Self::echo_bound): more than `threshold` of the part
    /// of `sent` that this filter's fill does not explain by chance. An
    /// unrelated filter overlaps `sent` at about its own fill ratio; a filter
    /// containing everything sent overlaps it at 1.0, whatever its fill.
    ///
    /// Always false when `threshold` is 1.0 or above (the guard is off;
    /// checked here so that rounding in the bound cannot let an exact return
    /// count), when `sent` has fewer than [`ECHO_MIN_BITS`] set bits (an
    /// honest child can match a small filter by chance), when the sizes
    /// differ, and when this filter is saturated (no headroom; the FPR cap
    /// rejects it first). A NaN threshold compares false, so nothing is a
    /// return then.
    pub fn echoes(&self, sent: &BloomFilter, threshold: f64) -> bool {
        if threshold >= 1.0 || sent.count_ones() < ECHO_MIN_BITS {
            return false;
        }
        let Some(overlap) = self.overlap(sent) else {
            return false;
        };
        if self.count_ones() >= self.num_bits {
            return false;
        }
        overlap > self.echo_bound(threshold)
    }

    /// The overlap above which [`echoes`](Self::echoes) calls this filter a
    /// return: its fill ratio plus `threshold` of the headroom above it.
    pub fn echo_bound(&self, threshold: f64) -> f64 {
        let fill = self.fill_ratio();
        fill + threshold * (1.0 - fill)
    }

    /// Estimate the fill ratio (set bits / total bits).
    pub fn fill_ratio(&self) -> f64 {
        self.count_ones() as f64 / self.num_bits as f64
    }

    /// Current false-positive rate: fill ratio raised to the hash count.
    pub fn fpr(&self) -> f64 {
        crate::proto::math::powi(self.fill_ratio(), self.hash_count as u32)
    }

    /// Estimate the number of elements in the filter.
    ///
    /// Uses the formula: n = -(m/k) * ln(1 - X/m)
    /// where m = num_bits, k = hash_count, X = count_ones
    ///
    /// Returns `None` when the filter's FPR exceeds `max_fpr` (antipoison
    /// cap) or the filter is saturated (`count_ones() >= num_bits`). Pass
    /// `f64::INFINITY` for `max_fpr` to disable the cap — useful in
    /// Debug/log contexts where no policy is in scope. The saturated
    /// branch is always honored regardless of `max_fpr`, preventing the
    /// `f64::INFINITY` return that the previous signature produced.
    pub fn estimated_count(&self, max_fpr: f64) -> Option<f64> {
        let m = self.num_bits as f64;
        let k = self.hash_count as f64;
        let x = self.count_ones() as f64;

        if x >= m {
            return None;
        }

        let fill = x / m;
        let fpr = self.fpr();
        if fpr > max_fpr {
            return None;
        }

        Some(-(m / k) * libm::log(1.0 - fill))
    }

    /// Check if the filter is empty.
    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&b| b == 0)
    }

    /// Get the raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// Get the filter size in bits.
    pub fn num_bits(&self) -> usize {
        self.num_bits
    }

    /// Get the filter size in bytes.
    pub fn num_bytes(&self) -> usize {
        self.bits.len()
    }

    /// Get the number of hash functions.
    pub fn hash_count(&self) -> u8 {
        self.hash_count
    }

    /// Compute the two base hashes for `data` with a single SHA-256 digest.
    ///
    /// Double hashing derives the k hash functions from two base hashes:
    /// h(x,i) = (h1(x) + i*h2(x)) mod m. Computing the digest once here and
    /// reusing `(h1, h2)` across all k functions avoids re-hashing per k.
    fn base_hashes(data: &[u8]) -> (u64, u64) {
        // Use first 16 bytes of SHA-256 for h1 and h2.
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        let hash = hasher.finalize();

        // h1 from first 8 bytes, h2 from next 8 bytes (little-endian).
        let h1 = u64::from_le_bytes(hash[0..8].try_into().unwrap());
        let h2 = u64::from_le_bytes(hash[8..16].try_into().unwrap());
        (h1, h2)
    }

    /// Derive the bit index for hash function `k` from the base hashes.
    ///
    /// Uses double hashing: h(x,k) = (h1(x) + k*h2(x)) mod m.
    fn bit_index(&self, h1: u64, h2: u64, k: u8) -> usize {
        let combined = h1.wrapping_add((k as u64).wrapping_mul(h2));
        (combined as usize) % self.num_bits
    }

    fn set_bit(&mut self, index: usize) {
        let byte_index = index / 8;
        let bit_offset = index % 8;
        self.bits[byte_index] |= 1 << bit_offset;
    }

    fn get_bit(&self, index: usize) -> bool {
        let byte_index = index / 8;
        let bit_offset = index % 8;
        (self.bits[byte_index] >> bit_offset) & 1 == 1
    }
}

impl Default for BloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for BloomFilter {
    fn eq(&self, other: &Self) -> bool {
        self.num_bits == other.num_bits
            && self.hash_count == other.hash_count
            && self.bits == other.bits
    }
}

impl Eq for BloomFilter {}

impl fmt::Debug for BloomFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BloomFilter")
            .field("bits", &self.num_bits)
            .field("hash_count", &self.hash_count)
            .field("fill_ratio", &format!("{:.2}%", self.fill_ratio() * 100.0))
            .field(
                "est_count",
                &match self.estimated_count(f64::INFINITY) {
                    Some(n) => format!("{:.0}", n),
                    None => "saturated".to_string(),
                },
            )
            .finish()
    }
}
