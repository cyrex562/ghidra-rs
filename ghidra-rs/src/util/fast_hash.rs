//! A cheap, non-cryptographic hasher for the hot in-memory maps (keyed by addresses and varnodes) of the analysis
//! passes, where the default `SipHash` of `std::collections::HashMap` costs more than the lookup.
//!
//! This has no Java counterpart: Java's `HashMap` hashes with `hashCode()`. The maps that use it are never iterated
//! for output (the default `RandomState` would make such an order differ from run to run already), so changing the
//! hasher changes no result.

use std::hash::{BuildHasherDefault, Hasher};

/// The multiply-rotate hash of the Firefox/rustc "Fx" family.
#[derive(Default, Clone, Copy)]
pub struct FastHasher {
    hash: u64,
}

const SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;

impl FastHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(SEED);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.add(u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut last = [0u8; 8];
            last[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(last) ^ ((rest.len() as u64) << 56));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        // the multiply leaves the entropy in the high bits; hashbrown wants it in the low ones as well
        self.hash ^ (self.hash >> 32)
    }
}

/// The `BuildHasher` of [`FastHasher`].
pub type FastBuildHasher = BuildHasherDefault<FastHasher>;
/// A `HashMap` over [`FastHasher`]; make one with `HashMap::default()`.
pub type HashMap<K, V> = std::collections::HashMap<K, V, FastBuildHasher>;
/// A `HashSet` over [`FastHasher`]; make one with `HashSet::default()`.
pub type HashSet<K> = std::collections::HashSet<K, FastBuildHasher>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_behaves_like_the_std_map() {
        let mut map: HashMap<(i32, u64), &str> = HashMap::default();
        for i in 0..10_000u64 {
            map.insert(((i % 7) as i32, i * 4096), "v");
        }
        assert_eq!(map.len(), 10_000);
        assert_eq!(map.get(&(3, 3 * 4096)), Some(&"v"));
        assert_eq!(map.remove(&(3, 3 * 4096)), Some("v"));
        assert!(map.get(&(3, 3 * 4096)).is_none());
    }

    #[test]
    fn set_distinguishes_strings_of_different_length() {
        let mut set: HashSet<String> = HashSet::default();
        set.insert("ab".to_string());
        set.insert("ab\0".to_string());
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn nearby_keys_spread_over_the_low_bits() {
        let mut low = std::collections::HashSet::new();
        for i in 0..256u64 {
            let mut h = FastHasher::default();
            h.write_u64(i);
            low.insert(h.finish() & 0xff);
        }
        assert!(low.len() > 128);
    }
}
