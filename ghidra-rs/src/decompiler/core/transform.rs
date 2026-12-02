//! Laned registers (`LanedRegister` and `LanedIterator` of `transform.hh/.cc`).
//!
//! The rest of `transform.hh` (`TransformVar`, `TransformOp`, `LaneDescription`,
//! `TransformManager`) works on a `Funcdata` and is ported with it.

use super::error::{CoreError, CoreResult};

/// The largest lane size a `vector_lane_sizes` attribute may name.
const MAX_LANE_SIZE: i32 = 16;

/// A (register) storage location of a given size and the ways it might be split into lanes
/// (`LanedRegister`).
///
/// The record is keyed by the size of the whole register only: the decompiler does not tell
/// laned registers of the same size apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanedRegister {
    whole_size: i32,
    size_bit_mask: u32,
}

impl LanedRegister {
    /// A record for a register of `size` bytes, with a 1-bit in `mask` for every permissible
    /// lane size (`LanedRegister(int4,uint4)`).
    pub fn new(size: i32, mask: u32) -> LanedRegister {
        LanedRegister { whole_size: size, size_bit_mask: mask }
    }

    /// Collect the lane sizes of a `vector_lane_sizes` attribute for a register of
    /// `register_size` bytes (`parseSizes`).
    ///
    /// `lane_sizes` is a comma separated list of sizes in bytes. As with the C++ stream
    /// extraction, each number may be decimal, `0x` hexadecimal or `0` octal, leading white space
    /// is skipped and an item that is not a number reads as 0.
    ///
    /// # Errors
    /// A size outside `0..=16` ("Bad lane size").
    pub fn parse_sizes(register_size: i32, lane_sizes: &str) -> CoreResult<LanedRegister> {
        let mut record = LanedRegister::new(register_size, 0);
        for value in lane_sizes.split(',') {
            let size = read_integer(value);
            if !(0..=MAX_LANE_SIZE as i64).contains(&size) {
                return Err(CoreError::low(format!("Bad lane size: {value}")));
            }
            record.add_lane_size(size as i32);
        }
        Ok(record)
    }

    /// The size in bytes of the whole laned register (`getWholeSize`).
    pub fn whole_size(&self) -> i32 {
        self.whole_size
    }

    /// The bit mask of possible lane sizes (`getSizeBitMask`).
    pub fn size_bit_mask(&self) -> u32 {
        self.size_bit_mask
    }

    /// Add a new `size` to the allowed list (`addLaneSize`). Sizes above 16 are not allowed by
    /// [`parse_sizes`](Self::parse_sizes); a size of 32 or more is ignored.
    pub fn add_lane_size(&mut self, size: i32) {
        if (0..32).contains(&size) {
            self.size_bit_mask |= 1u32 << size;
        }
    }

    /// Is `size` among the allowed lane sizes (`allowedLane`)?
    pub fn allowed_lane(&self, size: i32) -> bool {
        (0..32).contains(&size) && (self.size_bit_mask >> size) & 1 != 0
    }

    /// Iterate over the possible lane sizes, smallest first (`begin`/`end`).
    pub fn iter(&self) -> LanedIterator {
        LanedIterator { size: 0, mask: self.size_bit_mask }
    }
}

impl<'a> IntoIterator for &'a LanedRegister {
    type Item = i32;
    type IntoIter = LanedIterator;

    fn into_iter(self) -> LanedIterator {
        self.iter()
    }
}

/// Iterator over the possible lane sizes of a [`LanedRegister`] (`LanedIterator`), in increasing
/// order.
#[derive(Clone, Copy, Debug)]
pub struct LanedIterator {
    /// The next candidate lane size.
    size: i32,
    /// The collection being iterated over.
    mask: u32,
}

impl Iterator for LanedIterator {
    type Item = i32;

    /// `normalize` then `operator*`/`operator++`: the next size whose bit is set.
    fn next(&mut self) -> Option<i32> {
        while self.size < 32 && (self.mask >> self.size) != 0 {
            let size = self.size;
            self.size += 1;
            if (self.mask >> size) & 1 != 0 {
                return Some(size);
            }
        }
        None
    }
}

/// Read an integer the way `istream >> int4` does with no base flag set: optional sign, `0x`
/// hexadecimal, leading-`0` octal or decimal; no digits reads as 0 (C++11 writes 0 on failure).
fn read_integer(text: &str) -> i64 {
    let text = text.trim_start();
    let (negative, rest) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (radix, digits) = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, hex)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    let magnitude = i64::from_str_radix(&digits[..end], radix).unwrap_or(0);
    if negative {
        -magnitude
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sizes_builds_the_mask_and_iterates_in_order() {
        let r = LanedRegister::parse_sizes(32, "1,2,4,8").unwrap();
        assert_eq!(r.whole_size(), 32);
        assert_eq!(r.size_bit_mask(), (1 << 1) | (1 << 2) | (1 << 4) | (1 << 8));
        assert_eq!(r.iter().collect::<Vec<_>>(), [1, 2, 4, 8]);
        assert!(r.allowed_lane(4) && !r.allowed_lane(3) && !r.allowed_lane(-1) && !r.allowed_lane(40));
        assert_eq!((&r).into_iter().count(), 4);
    }

    #[test]
    fn parse_sizes_reads_numbers_like_a_stream() {
        let r = LanedRegister::parse_sizes(16, " 0x10, 010,2").unwrap();
        assert_eq!(r.iter().collect::<Vec<_>>(), [2, 8, 16]);
        // an empty item reads as 0, as C++11 extraction does on failure
        assert_eq!(LanedRegister::parse_sizes(16, "4,,8").unwrap().iter().collect::<Vec<_>>(), [0, 4, 8]);
    }

    #[test]
    fn parse_sizes_rejects_out_of_range_sizes() {
        assert!(LanedRegister::parse_sizes(16, "1,17").unwrap_err().to_string().contains("Bad lane size: 17"));
        assert!(LanedRegister::parse_sizes(16, "-1").is_err());
    }

    #[test]
    fn empty_record_iterates_nothing_and_add_lane_size_accumulates() {
        let mut r = LanedRegister::default();
        assert_eq!(r.iter().next(), None);
        r.add_lane_size(16);
        r.add_lane_size(1);
        r.add_lane_size(99);
        assert_eq!(r.iter().collect::<Vec<_>>(), [1, 16]);
        assert_eq!(r.size_bit_mask(), (1 << 16) | 2);
        // the iterator copies the mask: iterating twice gives the same sizes
        assert_eq!(r.iter().count(), r.iter().count());
    }
}
