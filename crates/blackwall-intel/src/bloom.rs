//! In-memory Bloom filter used as the O(1) pre-check in front of the SQLite IOC store.
//!
//! The filter answers one question per executed binary: *could* its SHA-256 be a known
//! indicator? A negative answer is final (a Bloom filter never yields false negatives),
//! so a clean binary is dismissed without touching the database at all — that is the
//! "zero disk I/O for clean binaries" requirement of TDD 4.3.
//!
//! Sizing follows the classic formula `m = -n ln(p) / (ln 2)^2`, `k = (m/n) ln 2`, which
//! puts 500,000 hashes at a 0.1 % false-positive rate into ~0.9 MB of RAM.
//!
//! The filter is deterministic: the same digest always maps to the same bits, so it can
//! be rebuilt from `ioc_hashes` at every service start (see [`crate::db`]).

/// Bits per `u64` word.
const BITS_PER_WORD: u64 = 64;
/// Upper bound on the number of probes, so a degenerate configuration cannot spin.
const MAX_HASHES: u32 = 24;

/// A Bloom filter over SHA-256 digests (and any other byte string).
///
/// `insert`/`contains` never allocate, which is what keeps the fast path at O(1) and
/// well under the 5 µs budget of TDD 4.1.
#[derive(Debug, Clone, PartialEq)]
pub struct BloomFilter {
    words: Vec<u64>,
    num_bits: u64,
    hash_count: u32,
    inserted: u64,
    target_fp_rate: f64,
}

impl BloomFilter {
    /// Builds a filter sized for `items` entries at `fp_rate` false-positive probability.
    ///
    /// `fp_rate` is clamped to `1e-6 ..= 0.5`. At least 64 bits are allocated, so even an
    /// empty database has a usable filter.
    pub fn with_capacity(items: usize, fp_rate: f64) -> Self {
        let fp = fp_rate.clamp(1e-6, 0.5);
        let n = items.max(1) as f64;
        let ln2 = std::f64::consts::LN_2;
        let bits = (-n * fp.ln() / (ln2 * ln2))
            .ceil()
            .max(BITS_PER_WORD as f64);
        let num_bits = bits as u64;
        let hashes = ((num_bits as f64 / n) * ln2).round() as u32;
        Self::with_params(num_bits, hashes.clamp(1, MAX_HASHES), fp)
    }

    /// Builds a filter with explicit geometry (used when loading a persisted sizing).
    pub fn with_params(num_bits: u64, hash_count: u32, target_fp_rate: f64) -> Self {
        let num_bits = num_bits.max(BITS_PER_WORD);
        let words = ((num_bits + BITS_PER_WORD - 1) / BITS_PER_WORD) as usize;
        Self {
            words: vec![0u64; words],
            num_bits,
            hash_count: hash_count.clamp(1, MAX_HASHES),
            inserted: 0,
            target_fp_rate,
        }
    }

    /// Number of addressable bits.
    pub fn bit_len(&self) -> u64 {
        self.num_bits
    }

    /// Number of probes per lookup.
    pub fn hash_count(&self) -> u32 {
        self.hash_count
    }

    /// Number of distinct inserts requested (duplicates are counted once).
    pub fn len(&self) -> u64 {
        self.inserted
    }

    /// `true` when nothing was inserted yet (every lookup is a clean negative).
    pub fn is_empty(&self) -> bool {
        self.inserted == 0
    }

    /// Probability the filter was sized for.
    pub fn target_fp_rate(&self) -> f64 {
        self.target_fp_rate
    }

    /// Moments of set bits; useful for the false-positive estimate and diagnostics.
    pub fn set_bits(&self) -> u64 {
        self.words.iter().map(|word| word.count_ones() as u64).sum()
    }

    /// Estimated current false-positive probability: `(1 - e^(-kn/m))^k`.
    pub fn estimated_false_positive_rate(&self) -> f64 {
        let m = self.num_bits as f64;
        let k = self.hash_count as f64;
        let n = self.inserted as f64;
        (1.0 - (-k * n / m).exp()).powf(k)
    }

    /// Adds a digest. Returns `true` when at least one bit was newly set, i.e. when this
    /// digest was not already (probably) present.
    pub fn insert(&mut self, item: &[u8]) -> bool {
        let (h1, h2) = hashes(item);
        let mut new_bits = false;
        for probe in 0..self.hash_count {
            let index = self.index(h1, h2, probe);
            let word = (index / BITS_PER_WORD) as usize;
            let mask = 1u64 << (index % BITS_PER_WORD);
            if self.words[word] & mask == 0 {
                self.words[word] |= mask;
                new_bits = true;
            }
        }
        if new_bits {
            self.inserted = self.inserted.saturating_add(1);
        }
        new_bits
    }

    /// `false` means the digest is definitely unknown; `true` means *maybe* known.
    pub fn contains(&self, item: &[u8]) -> bool {
        let (h1, h2) = hashes(item);
        (0..self.hash_count).all(|probe| {
            let index = self.index(h1, h2, probe);
            let word = (index / BITS_PER_WORD) as usize;
            let mask = 1u64 << (index % BITS_PER_WORD);
            self.words[word] & mask != 0
        })
    }

    /// Empties the filter but keeps its geometry (used before a rebuild).
    pub fn clear(&mut self) {
        self.words.iter_mut().for_each(|word| *word = 0);
        self.inserted = 0;
    }

    /// Bit position of probe `probe` for the hashed pair (double hashing).
    fn index(&self, h1: u64, h2: u64, probe: u32) -> u64 {
        h1.wrapping_add(u64::from(probe).wrapping_mul(h2)) % self.num_bits
    }
}

/// Two independent 64-bit hashes of `item`; the second is forced odd so that the
/// double-hashing stride is always coprime with a power-of-two sized filter.
fn hashes(item: &[u8]) -> (u64, u64) {
    let h1 = fnv1a64(item, 0xcbf2_9ce4_8422_2325);
    let h2 = fnv1a64(item, 0x9e37_79b9_7f4a_7c15) | 1;
    (mix64(h1), mix64(h2) | 1)
}

/// FNV-1a 64-bit with an explicit basis (so two independent streams come cheap).
fn fnv1a64(item: &[u8], basis: u64) -> u64 {
    let mut hash = basis;
    for byte in item {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// SplitMix64 finaliser: spreads the FNV output over all 64 bits.
fn mix64(value: u64) -> u64 {
    let mut z = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(index: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&index.to_le_bytes());
        out[4..12].copy_from_slice(&mix64(u64::from(index)).to_le_bytes());
        out
    }

    #[test]
    fn sizing_matches_the_tdd_budget() {
        // TDD 4.3: 500,000 hashes at 0.1% -> about 0.9 MB.
        let filter = BloomFilter::with_capacity(500_000, 0.001);
        let bytes = filter.bit_len() / 8;
        assert!(
            (700_000..=1_200_000).contains(&bytes),
            "500k filter took {bytes} bytes"
        );
        assert!(
            (7..=12).contains(&filter.hash_count()),
            "k={} outside the sane range",
            filter.hash_count()
        );
    }

    #[test]
    fn a_negative_answer_is_never_wrong() {
        let mut filter = BloomFilter::with_capacity(10_000, 0.001);
        for index in 0..10_000 {
            filter.insert(&digest(index));
        }
        for index in 0..10_000 {
            assert!(
                filter.contains(&digest(index)),
                "false negative for {index} — the fast path would miss an IOC"
            );
        }
        // The counter counts inserts that set a new bit, so a rare collision makes it
        // under-report by a handful; it is a sizing aid, never a correctness signal.
        assert!(
            filter.len() >= 9_900,
            "inserted counter {} drifted",
            filter.len()
        );
        assert!(!filter.is_empty());
    }

    #[test]
    fn false_positive_rate_stays_within_the_sizing_target() {
        let mut filter = BloomFilter::with_capacity(10_000, 0.001);
        for index in 0..10_000u32 {
            filter.insert(&digest(index));
        }
        let trials = 20_000u32;
        let positives = (100_000..100_000 + trials)
            .filter(|index| filter.contains(&digest(*index)))
            .count();
        let rate = positives as f64 / trials as f64;
        assert!(
            rate < 0.01,
            "false-positive rate {rate} is far above the 0.1% target"
        );
    }

    #[test]
    fn an_empty_filter_contains_nothing() {
        let filter = BloomFilter::with_capacity(1_000, 0.001);
        for index in 0..1_000u32 {
            assert!(!filter.contains(&digest(index)));
        }
        assert!(filter.is_empty());
        assert_eq!(filter.set_bits(), 0);
        assert_eq!(filter.estimated_false_positive_rate(), 0.0);
    }

    #[test]
    fn inserting_the_same_digest_twice_does_not_grow_the_count() {
        let mut filter = BloomFilter::with_capacity(100, 0.01);
        let sha = digest(7);
        assert!(filter.insert(&sha));
        assert!(!filter.insert(&sha), "the second insert set no new bit");
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn geometry_is_deterministic_for_the_same_input() {
        let mut left = BloomFilter::with_capacity(1_000, 0.01);
        let mut right = BloomFilter::with_capacity(1_000, 0.01);
        for index in 0..500u32 {
            left.insert(&digest(index));
            right.insert(&digest(index));
        }
        assert_eq!(left, right, "a rebuilt filter must match the live one");
        assert_eq!(left.set_bits(), right.set_bits());
    }

    #[test]
    fn clear_keeps_geometry_and_drops_membership() {
        let mut filter = BloomFilter::with_capacity(1_000, 0.01);
        filter.insert(&digest(1));
        let geometry = (filter.bit_len(), filter.hash_count());
        filter.clear();
        assert_eq!((filter.bit_len(), filter.hash_count()), geometry);
        assert!(filter.is_empty());
        assert!(!filter.contains(&digest(1)));
    }

    #[test]
    fn degenerate_capacities_are_clamped_not_panicking() {
        let mut filter = BloomFilter::with_capacity(0, 0.0);
        assert_eq!(filter.bit_len(), BITS_PER_WORD);
        assert!((1..=MAX_HASHES).contains(&filter.hash_count()));
        assert!(filter.target_fp_rate() > 0.0);
        filter.insert(b"x");
        assert!(filter.contains(b"x"));

        let filter = BloomFilter::with_params(0, 0, 0.001);
        assert_eq!(filter.bit_len(), BITS_PER_WORD);
        assert_eq!(filter.hash_count(), 1);
        assert!(!filter.contains(b"x"));
    }

    #[test]
    fn arbitrary_byte_strings_are_supported() {
        let mut filter = BloomFilter::with_capacity(64, 0.001);
        filter.insert(b"LockBit");
        assert!(filter.contains(b"LockBit"));
    }
}
