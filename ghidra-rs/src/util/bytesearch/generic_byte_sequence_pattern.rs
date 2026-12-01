use std::marker::PhantomData;
use std::ops::Deref;

use crate::util::bytesearch::ditted_bit_sequence::DittedBitSequence;
use crate::util::bytesearch::generic_match_action::GenericMatchAction;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;

/// A simple byte/mask [`Pattern`] with an associated [`GenericMatchAction`].
///
/// Port of `ghidra.util.bytesearch.GenericByteSequencePattern<T>`. This class is normally used to
/// find some number of sequence patterns within a sequence of bytes; when the byte/mask pattern
/// is matched, the [`GenericMatchAction`] is "applied". `T` is the class of the memento the
/// action carries.
///
/// Java's class extends `Pattern` with two constructors and nothing else, so this is a thin
/// wrapper that derefs to the [`Pattern`] it built; [`into_pattern`](Self::into_pattern) hands
/// the pattern to a searcher.
pub struct GenericByteSequencePattern<T> {
    pattern: Pattern,
    _memento: PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> GenericByteSequencePattern<T> {
    /// Port of `GenericByteSequencePattern(byte[], GenericMatchAction<T>)`: a sequence of bytes
    /// with no mask and the action to apply if the pattern matches.
    pub fn new(bytes_sequence: &[u8], action: GenericMatchAction<T>) -> Self {
        Self::from_sequence(DittedBitSequence::from_bytes(bytes_sequence.to_vec()), action)
    }

    /// Port of `GenericByteSequencePattern(byte[], byte[], GenericMatchAction<T>)`: a sequence of
    /// bytes with a mask whose 1 bits must match the sequence's bits.
    pub fn with_mask(bytes_sequence: &[u8], mask: &[u8], action: GenericMatchAction<T>) -> Self {
        Self::from_sequence(DittedBitSequence::from_bytes_and_mask(bytes_sequence.to_vec(), mask.to_vec()), action)
    }

    fn from_sequence(sequence: DittedBitSequence, action: GenericMatchAction<T>) -> Self {
        let actions: Vec<Box<dyn MatchAction>> = vec![Box::new(action)];
        GenericByteSequencePattern {
            pattern: Pattern::from_parts(sequence, 0, Vec::new(), actions),
            _memento: PhantomData,
        }
    }
}

impl<T> GenericByteSequencePattern<T> {
    /// The pattern, to give to a searcher.
    pub fn into_pattern(self) -> Pattern {
        self.pattern
    }
}

impl<T> Deref for GenericByteSequencePattern<T> {
    type Target = Pattern;

    fn deref(&self) -> &Pattern {
        &self.pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::bytesearch::byte_pattern::BytePattern;

    #[test]
    fn a_plain_sequence_matches_exactly_its_bytes_with_one_action() {
        let p = GenericByteSequencePattern::new(&[0x55, 0x48, 0x89, 0xe5], GenericMatchAction::new("prologue"));
        assert_eq!(p.size(), 4);
        assert!(p.is_match(0, 0x55));
        assert!(!p.is_match(0, 0x56));
        assert!(p.is_match(3, 0xe5));
        assert_eq!(p.get_mark_offset(), 0);
        assert!(p.get_post_rules().is_empty());
        assert_eq!(p.get_match_actions().len(), 1);
        assert_eq!(p.sequence().get_num_fixed_bits(), 32);
    }

    #[test]
    fn a_mask_leaves_zero_bits_free() {
        let p = GenericByteSequencePattern::with_mask(&[0x48, 0x80], &[0xff, 0xf0], GenericMatchAction::new(1u32));
        assert!(p.is_match(1, 0x80));
        assert!(p.is_match(1, 0x8f));
        assert!(!p.is_match(1, 0x99));
        assert_eq!(p.sequence().get_num_fixed_bits(), 12);
    }

    #[test]
    fn into_pattern_keeps_the_action_and_is_searchable() {
        use crate::util::bytesearch::BulkPatternSearcher;
        let pattern = GenericByteSequencePattern::new(&[0xc3, 0x90], GenericMatchAction::new(())).into_pattern();
        let searcher = BulkPatternSearcher::new(vec![pattern.clone()]);
        let mut results = Vec::new();
        searcher.search(&[0x00, 0xc3, 0x90, 0xc3, 0x90], &mut results);
        let starts: Vec<u64> = results.iter().map(|m| m.get_start()).collect();
        assert_eq!(starts, vec![1, 3]);
        assert_eq!(results[0].get_pattern().get_match_actions().len(), 1);
    }
}
