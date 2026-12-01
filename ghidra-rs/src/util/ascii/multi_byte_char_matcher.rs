//! Looks for runs of characters of 1, 2 or 4 bytes each in a stream of bytes.
//!
//! Java source: `ghidra.util.ascii.MultiByteCharMatcher`.
//!
//! # Shape
//!
//! Java's `ByteStreamCharMatcher` interface has this one implementer in `orig_src`, so (the
//! "interface with exactly one implementer is Java's header-file idiom" rule) this is a concrete
//! type and the stream searchers hold it directly. The byte-to-character conversion is done
//! inline with the matcher's byte order rather than through a `DataConverter` object.
//!
//! [`MultiByteCharMatcher::get_sequence`] answers a [`Sequence`] by value: Java builds a new one
//! for the wide widths and hands out the inner matcher's shared one for UTF-8; here both are
//! built fresh from the inner matcher's, which differs only in identity.
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::unicode32_data_type::Unicode32DataType;
use crate::program::model::data::unicode_data_type::UnicodeDataType;
use crate::program::model::lang::Endian;
use crate::util::ascii::min_length_char_sequence_matcher::MinLengthCharSequenceMatcher;
use crate::util::ascii::sequence::Sequence;
use crate::util::ascii::{CharSetRecognizer, CharWidth};

/// A matcher of character sequences in a byte stream whose characters are `char_width` bytes
/// wide, read starting `offset` bytes into the stream.
///
/// Port of `ghidra.util.ascii.MultiByteCharMatcher`.
pub struct MultiByteCharMatcher {
    char_matcher: MinLengthCharSequenceMatcher,
    index: i64,
    offset: i64,
    bytes: [u8; 4],
    big_endian: bool,
    bytes_per_char: usize,
    char_width: CharWidth,
}

impl MultiByteCharMatcher {
    /// Port of `MultiByteCharMatcher(int, CharSetRecognizer, CharWidth, Endian, int, int)`.
    ///
    /// # Panics
    /// If `offset` is not in `0..char_width.size()` (Java's `IllegalArgumentException`).
    pub fn new(
        min_length: i32,
        char_set: Box<dyn CharSetRecognizer>,
        char_width: CharWidth,
        endian: Endian,
        alignment: i32,
        offset: i32,
    ) -> Self {
        let bytes_per_char = usize::from(char_width.size());
        assert!(
            offset >= 0 && (offset as usize) < bytes_per_char,
            "offset must be between 0 and bytesPerChar"
        );
        let char_alignment = Self::compute_char_sequence_alignment(alignment, bytes_per_char as i32);
        MultiByteCharMatcher {
            char_matcher: MinLengthCharSequenceMatcher::new(min_length, char_set, char_alignment),
            index: -1,
            offset: i64::from(offset),
            bytes: [0; 4],
            big_endian: endian.is_big_endian(),
            bytes_per_char,
            char_width,
        }
    }

    /// Port of `computeCharSequenceAlignemt(int, int)`.
    fn compute_char_sequence_alignment(alignment: i32, bytes_in_char: i32) -> i32 {
        (alignment / bytes_in_char).max(1)
    }

    /// The width of the characters this matcher reads.
    pub fn char_width(&self) -> CharWidth {
        self.char_width
    }

    /// Adds the next contiguous byte of the stream. Returns `true` if it ended a sequence
    /// (retrievable with [`Self::get_sequence`]). Port of `add(byte)`.
    pub fn add(&mut self, b: u8) -> bool {
        if self.char_width == CharWidth::Utf8 {
            // if only one byte per char, take shortcut
            return self.char_matcher.add_char(i32::from(b));
        }

        self.index += 1;
        if self.index < self.offset {
            return false;
        }
        let modulo = ((self.index - self.offset) % self.bytes_per_char as i64) as usize;
        self.bytes[modulo] = b;

        if modulo < self.bytes_per_char - 1 {
            return false;
        }
        let c = if self.bytes_per_char == 2 {
            let raw = [self.bytes[0], self.bytes[1]];
            // `converter.getShort(bytes)` is a signed short widened to an int
            i32::from(if self.big_endian { i16::from_be_bytes(raw) } else { i16::from_le_bytes(raw) })
        } else if self.big_endian {
            i32::from_be_bytes(self.bytes)
        } else {
            i32::from_le_bytes(self.bytes)
        };
        self.char_matcher.add_char(c)
    }

    /// The sequence just found, in byte offsets of the stream. Port of `getSequence()`.
    pub fn get_sequence(&self) -> Option<Sequence> {
        let sequence = self.char_matcher.get_sequence()?;
        let per_char = self.bytes_per_char as i64;
        let string_type: Box<dyn crate::program::model::data::abstract_string_data_type::AbstractStringDataType> =
            match self.char_width {
                CharWidth::Utf8 => return Some(Sequence::new(
                    sequence.get_start(),
                    sequence.get_end(),
                    Box::new(StringDataType::new(None)),
                    sequence.is_null_terminated(),
                )),
                CharWidth::Utf16 => Box::new(UnicodeDataType::new(None)),
                CharWidth::Utf32 => Box::new(Unicode32DataType::new(None)),
            };
        let start = sequence.get_start() * per_char + self.offset;
        let end = sequence.get_end() * per_char + per_char - 1 + self.offset;
        Some(Sequence::new(start, end, string_type, sequence.is_null_terminated()))
    }

    /// Signals the end of the stream: `true` if a sequence ends there. Port of `endSequence()`.
    pub fn end_sequence(&mut self) -> bool {
        self.char_matcher.end_sequence()
    }

    /// Readies this matcher for another stream. Port of `reset()`.
    pub fn reset(&mut self) {
        self.index = -1;
        self.char_matcher.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::ascii::AsciiCharSetRecognizer;

    fn matcher(min: i32, width: CharWidth, endian: Endian, alignment: i32, offset: i32) -> MultiByteCharMatcher {
        MultiByteCharMatcher::new(min, Box::new(AsciiCharSetRecognizer), width, endian, alignment, offset)
    }

    /// Feeds `bytes`, collecting `(start, end, null_terminated)` of every sequence found,
    /// including one ended by the end of the stream.
    fn run(m: &mut MultiByteCharMatcher, bytes: &[u8]) -> Vec<(i64, i64, bool)> {
        let mut found = Vec::new();
        for &b in bytes {
            if m.add(b) {
                let s = m.get_sequence().unwrap();
                found.push((s.get_start(), s.get_end(), s.is_null_terminated()));
            }
        }
        if m.end_sequence() {
            let s = m.get_sequence().unwrap();
            found.push((s.get_start(), s.get_end(), s.is_null_terminated()));
        }
        found
    }

    /// The display name of the data type of the first sequence found in `bytes`.
    fn first_sequence_type(m: &mut MultiByteCharMatcher, bytes: &[u8]) -> String {
        for &b in bytes {
            if m.add(b) {
                return m.get_sequence().unwrap().get_string_data_type().get_display_name();
            }
        }
        panic!("no sequence found");
    }

    #[test]
    fn utf8_reports_byte_offsets_and_a_terminator() {
        let mut m = matcher(4, CharWidth::Utf8, Endian::Little, 1, 0);
        let found = run(&mut m, b"\xffhello\0\xff");
        assert_eq!(found, [(1, 6, true)]);
    }

    #[test]
    fn utf8_sequence_has_the_string_type_and_ends_at_the_stream() {
        let mut m = matcher(4, CharWidth::Utf8, Endian::Little, 1, 0);
        assert!(!m.add(b'a') && !m.add(b'b') && !m.add(b'c') && !m.add(b'd'));
        assert!(m.end_sequence());
        let s = m.get_sequence().unwrap();
        assert_eq!((s.get_start(), s.get_end(), s.is_null_terminated()), (0, 3, false));
        assert_eq!(s.get_string_data_type().get_display_name(), "string");
    }

    #[test]
    fn utf16_little_endian_scales_the_sequence_to_bytes() {
        let mut m = matcher(4, CharWidth::Utf16, Endian::Little, 1, 0);
        let found = run(&mut m, b"h\0e\0l\0l\0o\0\0\0");
        assert_eq!(found, [(0, 11, true)]);
        assert_eq!(first_sequence_type(&mut matcher(4, CharWidth::Utf16, Endian::Little, 1, 0), b"h\0e\0l\0l\0o\0\0\0"), "unicode");
    }

    #[test]
    fn utf16_big_endian_and_odd_offset() {
        let mut m = matcher(4, CharWidth::Utf16, Endian::Big, 1, 1);
        // one stray byte, then "test" + terminator, big-endian
        let found = run(&mut m, b"\xff\0t\0e\0s\0t\0\0");
        assert_eq!(found, [(1, 10, true)]);
    }

    #[test]
    fn utf32_pairs_four_bytes_and_names_the_wide_type() {
        let mut m = matcher(4, CharWidth::Utf32, Endian::Little, 1, 0);
        let mut bytes = Vec::new();
        for c in "wide".chars() {
            bytes.extend_from_slice(&(c as u32).to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        let found = run(&mut m, &bytes);
        assert_eq!(found, [(0, 19, true)]);
        assert_eq!(first_sequence_type(&mut matcher(4, CharWidth::Utf32, Endian::Little, 1, 0), &bytes), "unicode32");
    }

    #[test]
    fn a_negative_utf16_unit_is_not_a_character_and_ends_the_run() {
        // 0xFFFF reads as a signed short, -1, which no recognizer contains
        let mut m = matcher(4, CharWidth::Utf16, Endian::Little, 1, 0);
        let found = run(&mut m, b"a\0b\0c\0d\0\xff\xff");
        assert_eq!(found, [(0, 7, false)]);
    }

    #[test]
    fn alignment_is_in_characters() {
        // a 2 byte alignment of one byte characters: the run must start at an even offset
        let mut m = matcher(4, CharWidth::Utf8, Endian::Little, 2, 0);
        assert_eq!(run(&mut m, b"\xffabcdef\0"), [(2, 7, true)]);
        // a 4 byte alignment of 2 byte characters is every 2nd character
        let mut m = matcher(4, CharWidth::Utf16, Endian::Little, 4, 0);
        let found = run(&mut m, b"\xff\xffa\0b\0c\0d\0e\0f\0\0\0");
        assert_eq!(found, [(4, 15, true)]);
    }

    #[test]
    fn reset_readies_the_matcher_for_another_stream() {
        let mut m = matcher(4, CharWidth::Utf16, Endian::Little, 1, 0);
        assert!(run(&mut m, b"a\0b\0c\0").is_empty());
        m.reset();
        assert_eq!(run(&mut m, b"t\0e\0s\0t\0\0\0"), [(0, 9, true)]);
    }

    #[test]
    #[should_panic(expected = "offset must be between 0 and bytesPerChar")]
    fn an_offset_beyond_the_character_width_is_rejected() {
        matcher(4, CharWidth::Utf16, Endian::Little, 1, 2);
    }
}
