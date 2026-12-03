//! [`CircleRange`]: a set of integers modulo `2^n`, held as a half-open circular interval with a
//! stride (`CircleRange` in `rangeutil.hh/.cc`).
//!
//! The range is `[left, right)` over the integers mod `mask + 1`, walked in steps of `step`. A
//! range with `left == right` is *everything* (of the right phase, when `step > 1`), not
//! nothing; the empty set is a separate flag. All arithmetic wraps, as the unsigned 64-bit
//! arithmetic of the C++ does.
//!
//! # Return conventions
//!
//! C++ `intersect` and `circleUnion` return an integer code, `0` for "result is one interval,
//! `this` updated" and `2` for "result is two pieces, `this` untouched". Here both return
//! `bool`: `true` is code `0`. `invert` still returns the old step, and `translate2Op`'s four
//! outcomes are the [`RangeComparison`] enum.

use std::fmt;

use crate::decompiler::core::address::{
    bit_transitions, calc_mask, count_leading_zeros, leastsigbit_set, mostsigbit_set, sign_extend,
    sign_extend_sized,
};
use crate::decompiler::core::ir::{IrGraph, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

/// Map from raw overlap bit patterns to the normalized overlap code (`CircleRange::arrange`).
const ARRANGE: &[u8; 64] = b"gcgbegdagggggggeggggcgbggggggggcdfgggggggegdggggbgggfggggcgbegda";

/// How a [`CircleRange`] is expressed as a comparison with a constant (the result of
/// `translate2Op`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeComparison {
    /// The range is exactly the set of inputs for which `opcode` returns true (C++ code `0`).
    /// The constant is `constant`, sitting in input slot `slot`.
    Op {
        /// The comparison op-code.
        opcode: OpCode,
        /// The constant operand.
        constant: u64,
        /// The input slot holding the constant.
        slot: usize,
    },
    /// Every input must return true (C++ code `1`).
    All,
    /// The range cannot be written as a single comparison (C++ code `2`).
    Impossible,
    /// No input may return true: the range is empty (C++ code `3`).
    None,
}

/// The result of [`CircleRange::pull_back`]: the one unknown input of the op and, if the constant
/// operand carried symbol markup, that constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PullBack {
    /// The non-constant input varnode the range now describes.
    pub vn: VarnodeId,
    /// The constant input carrying symbol markup (the C++ `constMarkup` out-parameter), if any.
    pub const_markup: Option<VarnodeId>,
}

/// A set of integers: a circular interval with a stride (`CircleRange`).
#[derive(Clone, Copy, Debug)]
pub struct CircleRange {
    left: u64,
    right: u64,
    mask: u64,
    is_empty: bool,
    step: i32,
}

impl Default for CircleRange {
    /// The empty range (`CircleRange(void)`).
    fn default() -> Self {
        CircleRange { left: 0, right: 0, mask: 0, is_empty: true, step: 1 }
    }
}

impl PartialEq for CircleRange {
    /// Two empty ranges are equal whatever their stale fields hold (`operator==`).
    fn eq(&self, op2: &CircleRange) -> bool {
        if self.is_empty != op2.is_empty {
            return false;
        }
        if self.is_empty {
            return true;
        }
        self.left == op2.left
            && self.right == op2.right
            && self.mask == op2.mask
            && self.step == op2.step
    }
}
impl Eq for CircleRange {}

impl CircleRange {
    /// An empty range (`CircleRange()`).
    pub fn empty() -> CircleRange {
        CircleRange::default()
    }

    /// Construct from explicit boundaries (`CircleRange(lft,rgt,size,stp)`). The first element is
    /// `lft`; the sequence proceeds by `stp` up to but not including `rgt`. The remainders of the
    /// two boundaries modulo the step should agree. The boundaries are reduced to the domain
    /// (12.2).
    pub fn new(lft: u64, rgt: u64, size: i32, stp: i32) -> CircleRange {
        let mask = calc_mask(size);
        CircleRange { left: lft & mask, right: rgt & mask, mask, is_empty: false, step: stp }
    }

    /// The range holding the single value 0 or 1 (`CircleRange(bool)`).
    pub fn from_bool(val: bool) -> CircleRange {
        CircleRange {
            left: val as u64,
            right: val as u64 + 1,
            mask: 0xff,
            is_empty: false,
            step: 1,
        }
    }

    /// The range holding the single value `val` in a `size`-byte domain (`CircleRange(val,size)`).
    pub fn single(val: u64, size: i32) -> CircleRange {
        let mask = calc_mask(size);
        CircleRange { left: val, right: val.wrapping_add(1) & mask, mask, is_empty: false, step: 1 }
    }

    /// Set directly to specific boundaries (`setRange(lft,rgt,size,step)`).
    pub fn set_range(&mut self, lft: u64, rgt: u64, size: i32, step: i32) {
        *self = CircleRange::new(lft, rgt, size, step);
    }

    /// Set to a single value (`setRange(val,size)`).
    pub fn set_single(&mut self, val: u64, size: i32) {
        *self = CircleRange::single(val, size);
    }

    /// Set to every value of a `size`-byte domain (`setFull`).
    pub fn set_full(&mut self, size: i32) {
        self.mask = calc_mask(size);
        self.step = 1;
        self.left = 0;
        self.right = 0;
        self.is_empty = false;
    }

    /// Is the range empty (`isEmpty`)?
    pub const fn is_empty(&self) -> bool {
        self.is_empty
    }
    /// Does the range hold every possible value (`isFull`)?
    pub const fn is_full(&self) -> bool {
        !self.is_empty && self.step == 1 && self.left == self.right
    }
    /// Does the range hold exactly one value (`isSingle`)?
    pub fn is_single(&self) -> bool {
        !self.is_empty && self.right == (self.left.wrapping_add(self.step as u64) & self.mask)
    }
    /// The left boundary, the first element (`getMin`).
    pub const fn get_min(&self) -> u64 {
        self.left
    }
    /// The right-most integer in the range (`getMax`).
    pub fn get_max(&self) -> u64 {
        self.right.wrapping_sub(self.step as u64) & self.mask
    }
    /// The right boundary, the first integer past the range (`getEnd`).
    pub const fn get_end(&self) -> u64 {
        self.right
    }
    /// The domain mask (`getMask`).
    pub const fn get_mask(&self) -> u64 {
        self.mask
    }
    /// The step (`getStep`).
    pub const fn get_step(&self) -> i32 {
        self.step
    }

    /// Advance `val`, an element of the range, to the next element; `false` once it falls off the
    /// end (`getNext`).
    ///
    /// ```text
    /// let mut val = range.get_min();
    /// loop { /* use val */ if !range.get_next(&mut val) { break; } }
    /// ```
    pub fn get_next(&self, val: &mut u64) -> bool {
        *val = val.wrapping_add(self.step as u64) & self.mask;
        *val != self.right
    }

    /// Normalize the representation of full sets: every `left == right` range is the same set
    /// (`normalize`).
    fn normalize(&mut self) {
        if self.left == self.right {
            if self.step != 1 {
                self.left %= self.step as u64;
            } else {
                self.left = 0;
            }
            self.right = self.left;
        }
    }

    /// Complement; only valid for step 1 (`complement`).
    fn complement(&mut self) {
        if self.is_empty {
            self.left = 0;
            self.right = 0;
            self.is_empty = false;
            return;
        }
        if self.left == self.right {
            self.is_empty = true;
            return;
        }
        std::mem::swap(&mut self.left, &mut self.right);
    }

    /// Convert to a boolean range. If the original contained 0 and 1 the result is `[0,2)`, only
    /// 0 gives `[0,1)`, only 1 gives `[1,2)`, neither gives empty. `true` if both were present
    /// (`convertToBoolean`).
    fn convert_to_boolean(&mut self) -> bool {
        if self.is_empty {
            return false;
        }
        let contains_zero = self.contains_val(0);
        let contains_one = self.contains_val(1);
        self.mask = 0xff;
        self.step = 1;
        if contains_zero && contains_one {
            self.left = 0;
            self.right = 2;
            self.is_empty = false;
            return true;
        } else if contains_zero {
            self.left = 0;
            self.right = 1;
            self.is_empty = false;
        } else if contains_one {
            self.left = 1;
            self.right = 2;
            self.is_empty = false;
        } else {
            self.is_empty = true;
        }
        false
    }

    /// Restrict a (non-empty) `[myleft,myright)` to a new stride with remainder `rem`. `true` if
    /// the result is empty (`newStride`).
    fn new_stride(
        mask: u64,
        step: i32,
        old_step: i32,
        rem: u32,
        myleft: &mut u64,
        myright: &mut u64,
    ) -> bool {
        if old_step != 1 {
            let old_rem = (*myleft % old_step as u64) as u32;
            if old_rem != rem % old_step as u32 {
                return true; // Step is completely off
            }
        }
        let orig_order = *myleft < *myright;
        let left_rem = (*myleft % step as u64) as u32;
        let right_rem = (*myright % step as u64) as u32;
        if left_rem > rem {
            *myleft = myleft.wrapping_add(rem.wrapping_add(step as u32).wrapping_sub(left_rem) as u64);
        } else {
            *myleft = myleft.wrapping_add((rem - left_rem) as u64);
        }
        if right_rem > rem {
            *myright =
                myright.wrapping_add(rem.wrapping_add(step as u32).wrapping_sub(right_rem) as u64);
        } else {
            *myright = myright.wrapping_add((rem - right_rem) as u64);
        }
        *myleft &= mask;
        *myright &= mask;
        let new_order = *myleft < *myright;
        orig_order != new_order
    }

    /// Fit `[myleft,myright)` into a smaller domain. `true` if nothing is left (`newDomain`).
    fn new_domain(new_mask: u64, new_step: i32, myleft: &mut u64, myright: &mut u64) -> bool {
        let rem = if new_step != 1 { *myleft % new_step as u64 } else { 0 };
        if *myleft > new_mask {
            if *myright > new_mask {
                // Both bounds out of range of newMask
                if *myleft < *myright {
                    return true; // Old range is completely out of bounds of new mask
                }
                *myleft = rem;
                *myright = rem; // Old range contained everything in newMask
                return false;
            }
            *myleft = rem; // Take everything up to left edge of new range
        }
        if *myright > new_mask {
            *myright = rem; // Take everything up to right edge of new range
        }
        if *myleft == *myright {
            *myleft = rem; // Normalize the everything
            *myright = rem;
        }
        false
    }

    /// Classify how two ranges' boundaries interleave around the circle into one of the codes
    /// `a`..`g` (`encodeRangeOverlaps`).
    ///
    /// Listing the four boundaries in clockwise order, starting at `op2.l` unless `op2.l` is in
    /// `[l,r)` (then at `l`): `a = (l r op2.l op2.r)`, `b = (l op2.l r op2.r)`,
    /// `c = (l op2.l op2.r r)`, `d = (op2.l l r op2.r)`, `e = (op2.l l op2.r r)`,
    /// `f = (op2.l op2.r l r)`, `g = (l op2.r op2.l r)`.
    fn encode_range_overlaps(op1left: u64, op1right: u64, op2left: u64, op2right: u64) -> u8 {
        let mut val = if op1left <= op1right { 0x20 } else { 0 };
        val |= if op1left <= op2left { 0x10 } else { 0 };
        val |= if op1left <= op2right { 0x8 } else { 0 };
        val |= if op1right <= op2left { 4 } else { 0 };
        val |= if op1right <= op2right { 2 } else { 0 };
        val |= if op2left <= op2right { 1 } else { 0 };
        ARRANGE[val]
    }

    /// The number of integers in the range (`getSize`).
    pub fn get_size(&self) -> u64 {
        if self.is_empty {
            return 0;
        }
        let step = self.step as u64;
        if self.left < self.right {
            (self.right - self.left) / step
        } else {
            let mut val = self
                .mask
                .wrapping_sub(self.left.wrapping_sub(self.right))
                .wrapping_add(step)
                / step;
            if val == 0 {
                // Overflow: all uintb values are in the range. Lie by one, which does not matter
                // for the jump-table use.
                val = self.mask;
                if step > 1 {
                    val /= step;
                    val += 1;
                }
            }
            val
        }
    }

    /// The maximum information content over the range: the index (+1) of the most significant
    /// non-zero bit of the absolute value, maximized across all values (`getMaxInfo`).
    pub fn get_max_info(&self) -> i32 {
        let half_point = self.mask ^ (self.mask >> 1);
        if self.contains_val(half_point) {
            return 64 - count_leading_zeros(half_point);
        }
        let size_left = if half_point & self.left == 0 {
            count_leading_zeros(self.left)
        } else {
            count_leading_zeros(!self.left & self.mask)
        };
        let size_right = if half_point & self.right == 0 {
            count_leading_zeros(self.right)
        } else {
            count_leading_zeros(!self.right & self.mask)
        };
        64 - size_right.min(size_left)
    }

    /// Does `self` contain every element of `op2` (`contains(const CircleRange &)`)?
    pub fn contains(&self, op2: &CircleRange) -> bool {
        if self.is_empty {
            return op2.is_empty;
        }
        if op2.is_empty {
            return true;
        }
        if self.step > op2.step {
            // `self` must have the smaller or equal step, except when op2 is a single element
            if !op2.is_single() {
                return false;
            }
        }
        if self.left == self.right {
            return true;
        }
        if op2.left == op2.right {
            return false;
        }
        if self.left % self.step as u64 != op2.left % self.step as u64 {
            return false; // Wrong phase
        }
        if self.left == op2.left && self.right == op2.right {
            return true;
        }
        let overlap = Self::encode_range_overlaps(self.left, self.right, op2.left, op2.right);
        overlap == b'c' || (overlap == b'b' && self.right == op2.right)
        // The C++ notes one missed case: op2.step > step with boundaries that do not show
        // containment although the smaller step up to `right` still covers the edge points.
    }

    /// Is `val` a member of the range (`contains(uintb)`)?
    pub fn contains_val(&self, val: u64) -> bool {
        if self.is_empty {
            return false;
        }
        if self.step != 1 && self.left % self.step as u64 != val % self.step as u64 {
            return false; // Phase is wrong
        }
        if self.left < self.right {
            if val < self.left {
                return false;
            }
            if self.right <= val {
                return false;
            }
        } else if self.right < self.left {
            return val < self.right || val >= self.left;
        }
        true
    }

    /// Set `self` to the union of `self` and `op2` if that is a single interval. Returns `false`
    /// (leaving `self` untouched) if the union is two pieces (`circleUnion`; `true` is code 0).
    pub fn circle_union(&mut self, op2: &CircleRange) -> bool {
        if op2.is_empty {
            return true;
        }
        if self.is_empty {
            *self = *op2;
            return true;
        }
        if self.mask != op2.mask {
            return false; // Cannot do proper union with different domains
        }
        let mut a_right = self.right;
        let mut b_right = op2.right;
        let mut new_step = self.step;
        if self.step < op2.step {
            if self.is_single() {
                new_step = op2.step;
                a_right = self.left.wrapping_add(new_step as u64) & self.mask;
            } else {
                return false;
            }
        } else if op2.step < self.step {
            if op2.is_single() {
                new_step = self.step;
                b_right = op2.left.wrapping_add(new_step as u64) & self.mask;
            } else {
                return false;
            }
        }
        let rem = if new_step != 1 {
            let r = self.left % new_step as u64;
            if r != op2.left % new_step as u64 {
                return false;
            }
            r
        } else {
            0
        };
        if self.left == a_right || op2.left == b_right {
            self.left = rem;
            self.right = rem;
            self.step = new_step;
            return true;
        }
        let overlap = Self::encode_range_overlaps(self.left, a_right, op2.left, b_right);
        match overlap {
            b'a' | b'f' => {
                if a_right == op2.left {
                    self.right = b_right;
                    self.step = new_step;
                    return true;
                }
                if self.left == b_right {
                    self.left = op2.left;
                    self.right = a_right;
                    self.step = new_step;
                    return true;
                }
                false // 2 pieces
            }
            b'b' => {
                self.right = b_right;
                self.step = new_step;
                true
            }
            b'c' => {
                self.right = a_right;
                self.step = new_step;
                true
            }
            b'd' => {
                self.left = op2.left;
                self.right = b_right;
                self.step = new_step;
                true
            }
            b'e' => {
                self.left = op2.left;
                self.right = a_right;
                self.step = new_step;
                true
            }
            b'g' => {
                // Either impossible or covers the whole circle
                self.left = rem;
                self.right = rem;
                self.step = new_step;
                true
            }
            _ => false,
        }
    }

    /// Turn `self` into a range containing both `self` and `op2`, adding as few other values as
    /// possible (`minimalContainer`). If both are single values whose distance is a power of two
    /// no bigger than `max_step`, the result gets that step. `true` if the container is
    /// everything.
    pub fn minimal_container(&mut self, op2: &CircleRange, max_step: i32) -> bool {
        if self.is_single() && op2.is_single() {
            let (min, max) = if self.get_min() < op2.get_min() {
                (self.get_min(), op2.get_min())
            } else {
                (op2.get_min(), self.get_min())
            };
            let diff = max.wrapping_sub(min);
            if diff > 0 && diff <= max_step as u64 && leastsigbit_set(diff) == mostsigbit_set(diff)
            {
                self.step = diff as i32;
                self.left = min;
                self.right = max.wrapping_add(self.step as u64) & self.mask;
                return false;
            }
        }

        // Treat original ranges as having step=1
        let a_right = self.right.wrapping_sub(self.step as u64).wrapping_add(1);
        let b_right = op2.right.wrapping_sub(op2.step as u64).wrapping_add(1);
        self.step = 1;
        self.mask |= op2.mask;

        let overlap = Self::encode_range_overlaps(self.left, a_right, op2.left, b_right);
        match overlap {
            b'a' => {
                // order (l r op2.l op2.r)
                let vacant1 = self.left.wrapping_add(self.mask.wrapping_sub(b_right)).wrapping_add(1);
                let vacant2 = op2.left.wrapping_sub(a_right);
                if vacant1 < vacant2 {
                    self.left = op2.left;
                    self.right = a_right;
                } else {
                    self.right = b_right;
                }
            }
            b'f' => {
                // order (op2.l op2.r l r)
                let vacant1 = op2.left.wrapping_add(self.mask.wrapping_sub(a_right)).wrapping_add(1);
                let vacant2 = self.left.wrapping_sub(b_right);
                if vacant1 < vacant2 {
                    self.right = b_right;
                } else {
                    self.left = op2.left;
                    self.right = a_right;
                }
            }
            b'b' => self.right = b_right,
            b'c' => self.right = a_right,
            b'd' => {
                self.left = op2.left;
                self.right = b_right;
            }
            b'e' => {
                self.left = op2.left;
                self.right = a_right;
            }
            b'g' => {
                // Entire circle is covered
                self.left = 0;
                self.right = 0;
            }
            _ => {}
        }
        self.normalize();
        self.left == self.right
    }

    /// Convert to the complementary range, first turning the step into 1. Returns the original
    /// step (`invert`).
    pub fn invert(&mut self) -> i32 {
        let res = self.step;
        self.step = 1;
        self.complement();
        res
    }

    /// Set `self` to the intersection of `self` and `op2` if that is a single interval. Returns
    /// `false` (leaving `self` untouched) if the intersection is two pieces (`intersect`;
    /// `true` is code 0). The result may be empty.
    pub fn intersect(&mut self, op2: &CircleRange) -> bool {
        if self.is_empty {
            return true; // Intersection with empty is empty
        }
        if op2.is_empty {
            self.is_empty = true;
            return true;
        }
        let mut myleft = self.left;
        let mut myright = self.right;
        let mut op2left = op2.left;
        let mut op2right = op2.right;
        let new_step;
        if self.step < op2.step {
            new_step = op2.step;
            let rem = (op2left % new_step as u64) as u32;
            if Self::new_stride(self.mask, new_step, self.step, rem, &mut myleft, &mut myright) {
                self.is_empty = true;
                return true;
            }
        } else if op2.step < self.step {
            new_step = self.step;
            let rem = (myleft % new_step as u64) as u32;
            if Self::new_stride(op2.mask, new_step, op2.step, rem, &mut op2left, &mut op2right) {
                self.is_empty = true;
                return true;
            }
        } else {
            new_step = self.step;
        }
        let new_mask = self.mask & op2.mask;
        if self.mask != new_mask {
            if Self::new_domain(new_mask, new_step, &mut myleft, &mut myright) {
                self.is_empty = true;
                return true;
            }
        } else if op2.mask != new_mask
            && Self::new_domain(new_mask, new_step, &mut op2left, &mut op2right)
        {
            self.is_empty = true;
            return true;
        }
        if myleft == myright {
            // Intersect with this everything
            self.left = op2left;
            self.right = op2right;
        } else if op2left == op2right {
            // Intersect with op2 everything
            self.left = myleft;
            self.right = myright;
        } else {
            let overlap = Self::encode_range_overlaps(myleft, myright, op2left, op2right);
            match overlap {
                b'a' | b'f' => self.is_empty = true, // empty set
                b'b' => {
                    self.left = op2left;
                    self.right = myright;
                    if self.left == self.right {
                        self.is_empty = true;
                    }
                }
                b'c' => {
                    self.left = op2left;
                    self.right = op2right;
                }
                b'd' => {
                    self.left = myleft;
                    self.right = myright;
                }
                b'e' => {
                    self.left = myleft;
                    self.right = op2right;
                    if self.left == self.right {
                        self.is_empty = true;
                    }
                }
                b'g' => {
                    if myleft == op2right {
                        self.left = op2left;
                        self.right = myright;
                        if self.left == self.right {
                            self.is_empty = true;
                        }
                    } else if op2left == myright {
                        self.left = myleft;
                        self.right = op2right;
                        if self.left == self.right {
                            self.is_empty = true;
                        }
                    } else {
                        return false; // 2 pieces
                    }
                }
                _ => return false,
            }
        }
        self.mask = new_mask;
        self.step = new_step;
        true
    }

    /// Try to set the range from a putative mask of possibly non-zero bits: every value whose
    /// non-zero bits lie within `nzmask`. Leaves `self` alone and returns `false` if `nzmask` is
    /// not a valid mask (`setNZMask`).
    pub fn set_nz_mask(&mut self, nzmask: u64, size: i32) -> bool {
        let trans = bit_transitions(nzmask, size);
        if trans > 2 {
            return false; // Too many transitions to form a valid range
        }
        let has_step = nzmask & 1 == 0;
        if !has_step && trans == 2 {
            return false; // Two sections of non-zero bits
        }
        self.is_empty = false;
        if trans == 0 {
            self.mask = calc_mask(size);
            if has_step {
                // All zeros: range containing only zero
                self.step = 1;
                self.left = 0;
                self.right = 1;
            } else {
                // All ones: everything
                self.step = 1;
                self.left = 0;
                self.right = 0;
            }
            return true;
        }
        let shift = leastsigbit_set(nzmask);
        self.step = 1i32.wrapping_shl(shift as u32);
        self.mask = calc_mask(size);
        self.left = 0;
        self.right = nzmask.wrapping_add(self.step as u64) & self.mask;
        true
    }

    /// Change the step, removing elements: the boundaries move only to the new phase `rem`
    /// modulo the new step (`setStride`).
    pub fn set_stride(&mut self, new_step: i32, rem: u64) {
        let is_everything = !self.is_empty && self.left == self.right;
        if new_step == self.step {
            return;
        }
        let mut a_right = self.right.wrapping_sub(self.step as u64);
        self.step = new_step;
        if self.step == 1 {
            return; // No remainder to fill in
        }
        let step = self.step as u64;
        let mut cur_rem = self.left % step;
        self.left = self.left.wrapping_sub(cur_rem).wrapping_add(rem);
        cur_rem = a_right % step;
        a_right = a_right.wrapping_sub(cur_rem).wrapping_add(rem);
        self.right = a_right.wrapping_add(step);
        if !is_everything && self.left == self.right {
            self.is_empty = true;
        }
    }

    /// Pull `self`, the set of possible outputs of a unary op, back to the set of inputs that
    /// produce them (`pullBackUnary`). `false` if the inputs do not form a range.
    pub fn pull_back_unary(&mut self, opc: OpCode, in_size: i32, out_size: i32) -> bool {
        // If there is nothing in the output set, no input will map to it
        if self.is_empty {
            return true;
        }
        let step = self.step as u64;
        match opc {
            OpCode::CpuiBoolNegate => {
                if !self.convert_to_boolean() {
                    self.left ^= 1; // Flip the boolean range
                    self.right = self.left.wrapping_add(1);
                }
                // else: both outputs possible => both inputs possible
            }
            OpCode::CpuiCopy => {} // Identity transform on range
            OpCode::CpuiInt2comp => {
                let val = (!self.left).wrapping_add(1).wrapping_add(step) & self.mask;
                self.left = (!self.right).wrapping_add(1).wrapping_add(step) & self.mask;
                self.right = val;
            }
            OpCode::CpuiIntNegate => {
                let val = (!self.left).wrapping_add(step) & self.mask;
                self.left = (!self.right).wrapping_add(step) & self.mask;
                self.right = val;
            }
            OpCode::CpuiIntZext => {
                let val = calc_mask(in_size); // (smaller) input mask
                let rem = self.left % step;
                let zextrange = CircleRange {
                    left: rem,
                    right: val.wrapping_add(1).wrapping_add(rem), // Biggest possible range of ZEXT
                    mask: self.mask,
                    step: self.step, // Keep the same stride
                    is_empty: false,
                };
                if !self.intersect(&zextrange) {
                    return false;
                }
                self.left &= val;
                self.right &= val;
                self.mask &= val; // Preserve the stride
            }
            OpCode::CpuiIntSext => {
                let val = calc_mask(in_size); // (smaller) input mask
                let rem = self.left & step;
                let mut sextrange = CircleRange {
                    left: (val ^ (val >> 1)).wrapping_add(rem), // High order bit for (small) input space
                    right: 0,
                    mask: self.mask,
                    step: self.step, // Keep the same stride
                    is_empty: false,
                };
                sextrange.right = sign_extend_sized(sextrange.left, in_size, out_size);
                if !sextrange.intersect(self) {
                    return false;
                }
                if !sextrange.is_empty() {
                    return false;
                }
                self.left &= val;
                self.right &= val;
                self.mask &= val; // Preserve the stride
            }
            _ => return false,
        }
        true
    }

    /// Pull `self`, the set of possible outputs of a binary op with one constant input `val` (in
    /// slot `1 - slot`), back to the set of values of the other input (`pullBackBinary`). `false`
    /// if they do not form a range.
    pub fn pull_back_binary(
        &mut self,
        opc: OpCode,
        val: u64,
        slot: usize,
        in_size: i32,
        _out_size: i32,
    ) -> bool {
        // If there is nothing in the output set, no input will map to it
        if self.is_empty {
            return true;
        }
        match opc {
            OpCode::CpuiIntEqual => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true; // All possible outs => all possible ins
                }
                let yes_complement = self.left == 0;
                self.left = val;
                self.right = val.wrapping_add(1) & self.mask;
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntNotequal => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                self.left = val.wrapping_add(1) & self.mask;
                self.right = val;
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntLess => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                if slot == 0 {
                    if val == 0 {
                        self.is_empty = true; // X < 0 is always false
                    } else {
                        self.left = 0;
                        self.right = val;
                    }
                } else if val == self.mask {
                    self.is_empty = true; // 0xffff < X is always false
                } else {
                    self.left = val.wrapping_add(1) & self.mask;
                    self.right = 0;
                }
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntLessequal => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                if slot == 0 {
                    self.left = 0;
                    self.right = val.wrapping_add(1) & self.mask;
                } else {
                    self.left = val;
                    self.right = 0;
                }
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntSless => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                let neg_inf = (self.mask >> 1).wrapping_add(1);
                if slot == 0 {
                    if val == neg_inf {
                        self.is_empty = true; // X < -infinity, is always false
                    } else {
                        self.left = neg_inf; // -infinity
                        self.right = val;
                    }
                } else if val == self.mask >> 1 {
                    self.is_empty = true; // infinity < X, is always false
                } else {
                    self.left = val.wrapping_add(1) & self.mask;
                    self.right = neg_inf; // -infinity
                }
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntSlessequal => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                let neg_inf = (self.mask >> 1).wrapping_add(1);
                if slot == 0 {
                    self.left = neg_inf; // -infinity
                    self.right = val.wrapping_add(1) & self.mask;
                } else {
                    self.left = val;
                    self.right = neg_inf; // -infinity
                }
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntCarry => {
                let both = self.convert_to_boolean();
                self.mask = calc_mask(in_size);
                if both {
                    return true;
                }
                let yes_complement = self.left == 0;
                if val == 0 {
                    self.is_empty = true; // Nothing carries adding zero
                } else {
                    self.left = self.mask.wrapping_sub(val).wrapping_add(1) & self.mask;
                    self.right = 0;
                }
                if yes_complement {
                    self.complement();
                }
            }
            OpCode::CpuiIntAdd => {
                self.left = self.left.wrapping_sub(val) & self.mask;
                self.right = self.right.wrapping_sub(val) & self.mask;
            }
            OpCode::CpuiIntSub => {
                if slot == 0 {
                    self.left = self.left.wrapping_add(val) & self.mask;
                    self.right = self.right.wrapping_add(val) & self.mask;
                } else {
                    self.left = val.wrapping_sub(self.left) & self.mask;
                    self.right = val.wrapping_sub(self.right) & self.mask;
                }
            }
            OpCode::CpuiIntRight => {
                if self.step != 1 {
                    return false;
                }
                let right_bound = (calc_mask(in_size).wrapping_shr(val as u32)).wrapping_add(1); // The maximal right bound
                if (self.left >= right_bound && self.right >= right_bound && self.left >= self.right)
                    || (self.left == 0 && self.right >= right_bound)
                    || self.left == self.right
                {
                    // covers everything in range of shift: so domain is everything
                    self.left = 0;
                    self.right = 0;
                } else {
                    if self.left > right_bound {
                        self.left = right_bound;
                    }
                    if self.right > right_bound {
                        self.right = 0;
                    }
                    self.left = self.left.wrapping_shl(val as u32) & self.mask;
                    self.right = self.right.wrapping_shl(val as u32) & self.mask;
                    if self.left == self.right {
                        self.is_empty = true;
                    }
                }
            }
            OpCode::CpuiIntSright => {
                if self.step != 1 {
                    return false;
                }
                let mut rightb = calc_mask(in_size);
                let mut leftb = rightb.wrapping_shr(val.wrapping_add(1) as u32);
                rightb ^= leftb; // Smallest negative possible
                leftb = leftb.wrapping_add(1); // Biggest positive (+1) possible
                if (self.left >= leftb
                    && self.left <= rightb
                    && self.right >= leftb
                    && self.right <= rightb
                    && self.left >= self.right)
                    || self.left == self.right
                {
                    // covers everything in range of shift: so domain is everything
                    self.left = 0;
                    self.right = 0;
                } else {
                    if self.left > leftb && self.left < rightb {
                        self.left = leftb;
                    }
                    if self.right > leftb && self.right < rightb {
                        self.right = rightb;
                    }
                    self.left = self.left.wrapping_shl(val as u32) & self.mask;
                    self.right = self.right.wrapping_shl(val as u32) & self.mask;
                    if self.left == self.right {
                        self.is_empty = true;
                    }
                }
            }
            _ => return false,
        }
        true
    }

    /// Pull `self` back through the p-code op `op`, setting it to the range of the one unknown
    /// input if the values of that input that put the output in `self` form a range (`pullBack`).
    /// Returns that input, or `None` if the op is not unary/binary-with-a-constant or the
    /// pull-back is not a range.
    ///
    /// If `use_nzmask` is set and the input's non-zero mask forms a range, `self` is intersected
    /// with it. Symbol markup on the constant operand is reported in
    /// [`PullBack::const_markup`]; a constant carries markup here when it has the `mapped` flag
    /// (the varnode does not hold the `SymbolEntry` itself yet).
    pub fn pull_back(&mut self, ir: &IrGraph, op: OpId, use_nzmask: bool) -> Option<PullBack> {
        let pcode = &ir.obank[op];
        let res;
        let mut const_markup = None;
        match pcode.num_input() {
            1 => {
                res = pcode.input(0)?;
                if ir.vbank[res].is_constant() {
                    return None;
                }
                let out = pcode.output()?;
                if !self.pull_back_unary(pcode.code(), ir.vbank[res].size(), ir.vbank[out].size()) {
                    return None;
                }
            }
            2 => {
                // Find the non-constant varnode input and its slot; the other must be constant
                let mut slot = 0usize;
                let mut r = pcode.input(0)?;
                let mut constvn = pcode.input(1)?;
                if ir.vbank[r].is_constant() {
                    slot = 1;
                    constvn = r;
                    r = pcode.input(slot)?;
                    if ir.vbank[r].is_constant() {
                        return None;
                    }
                } else if !ir.vbank[constvn].is_constant() {
                    return None;
                }
                res = r;
                let val = ir.vbank[constvn].offset();
                let opc = pcode.code();
                let out = pcode.output()?;
                if !self.pull_back_binary(opc, val, slot, ir.vbank[res].size(), ir.vbank[out].size())
                {
                    if use_nzmask && opc == OpCode::CpuiSubpiece && val == 0 {
                        // If everything we are truncating is known to be zero, we may still
                        // have a range
                        let msbset = mostsigbit_set(ir.vbank[res].nz_mask());
                        let msbset = (msbset + 8) / 8;
                        if ir.vbank[out].size() < msbset {
                            return None; // Some bytes we are chopping off might not be zero
                        }
                        // Keep the range but make the mask bigger. If the range wraps, widening
                        // the mask adds all the new space to it, which the nzmask intersection
                        // below removes again.
                        self.mask = calc_mask(ir.vbank[res].size());
                    } else {
                        return None;
                    }
                }
                if ir.vbank[constvn].is_mapped() {
                    const_markup = Some(constvn);
                }
            }
            _ => return None, // Neither unary or binary
        }

        if use_nzmask {
            let mut nzrange = CircleRange::default();
            if !nzrange.set_nz_mask(ir.vbank[res].nz_mask(), ir.vbank[res].size()) {
                return Some(PullBack { vn: res, const_markup });
            }
            // If the intersect does not succeed (2 pieces) the original range is preserved and
            // the pull-back is still considered successful.
            self.intersect(&nzrange);
        }
        Some(PullBack { vn: res, const_markup })
    }

    /// Set `self` to the image of `in1` under a unary op, if that is a range (`pushForwardUnary`).
    pub fn push_forward_unary(
        &mut self,
        opc: OpCode,
        in1: &CircleRange,
        in_size: i32,
        out_size: i32,
    ) -> bool {
        if in1.is_empty {
            self.is_empty = true;
            return true;
        }
        match opc {
            OpCode::CpuiCast | OpCode::CpuiCopy => *self = *in1,
            OpCode::CpuiIntZext => {
                self.is_empty = false;
                self.step = in1.step;
                self.mask = calc_mask(out_size);
                let step = self.step as u64;
                if in1.left == in1.right {
                    self.left = in1.left % step;
                    self.right = in1.mask.wrapping_add(1).wrapping_add(self.left);
                } else {
                    self.left = in1.left;
                    self.right = in1.right.wrapping_sub(in1.step as u64) & in1.mask;
                    if self.right < self.left {
                        return false; // Extending causes 2 pieces
                    }
                    self.right = self.right.wrapping_add(step); // Impossible for it to wrap with bigger mask
                }
            }
            OpCode::CpuiIntSext => {
                self.is_empty = false;
                self.step = in1.step;
                self.mask = calc_mask(out_size);
                if in1.left == in1.right {
                    let rem = in1.left % self.step as u64;
                    self.right = calc_mask(in_size) >> 1;
                    self.left = (calc_mask(out_size) ^ self.right).wrapping_add(rem);
                    self.right = self.right.wrapping_add(1).wrapping_add(rem);
                } else {
                    self.left = sign_extend_sized(in1.left, in_size, out_size);
                    self.right = sign_extend_sized(
                        in1.right.wrapping_sub(in1.step as u64) & in1.mask,
                        in_size,
                        out_size,
                    );
                    if (self.right as i64) < (self.left as i64) {
                        return false; // Extending causes 2 pieces
                    }
                    self.right = self.right.wrapping_add(self.step as u64) & self.mask;
                }
            }
            OpCode::CpuiInt2comp => {
                self.is_empty = false;
                self.step = in1.step;
                self.mask = in1.mask;
                let step = self.step as u64;
                self.right = (!in1.left).wrapping_add(1).wrapping_add(step) & self.mask;
                self.left = (!in1.right).wrapping_add(1).wrapping_add(step) & self.mask;
                self.normalize();
            }
            OpCode::CpuiIntNegate => {
                self.is_empty = false;
                self.step = in1.step;
                self.mask = in1.mask;
                let step = self.step as u64;
                self.left = (!in1.right).wrapping_add(step) & self.mask;
                self.right = (!in1.left).wrapping_add(step) & self.mask;
                self.normalize();
            }
            OpCode::CpuiBoolNegate | OpCode::CpuiFloatNan => {
                self.is_empty = false;
                self.mask = 0xff;
                self.step = 1;
                self.left = 0;
                self.right = 2;
            }
            _ => return false,
        }
        true
    }

    /// Set `self` to the image of `in1`, `in2` under a binary op, if that is a range
    /// (`pushForwardBinary`). `max_step` bounds how far multiplication can grow the step.
    pub fn push_forward_binary(
        &mut self,
        opc: OpCode,
        in1: &CircleRange,
        in2: &CircleRange,
        in_size: i32,
        out_size: i32,
        max_step: i32,
    ) -> bool {
        let _ = in_size;
        if in1.is_empty || in2.is_empty {
            self.is_empty = true;
            return true;
        }
        match opc {
            OpCode::CpuiPtrsub | OpCode::CpuiIntAdd => {
                self.is_empty = false;
                self.mask = in1.mask | in2.mask;
                if in1.left == in1.right || in2.left == in2.right {
                    self.step = in1.step.min(in2.step); // Smaller step
                    self.left = in1.left.wrapping_add(in2.left) % self.step as u64;
                    self.right = self.left;
                } else if in2.is_single() {
                    self.step = in1.step;
                    self.left = in1.left.wrapping_add(in2.left) & self.mask;
                    self.right = in1.right.wrapping_add(in2.left) & self.mask;
                } else if in1.is_single() {
                    self.step = in2.step;
                    self.left = in2.left.wrapping_add(in1.left) & self.mask;
                    self.right = in2.right.wrapping_add(in1.left) & self.mask;
                } else {
                    self.step = in1.step.min(in2.step); // Smaller step
                    let step = self.step as u64;
                    let size1 = if in1.left < in1.right {
                        in1.right - in1.left
                    } else {
                        in1.mask.wrapping_sub(in1.left.wrapping_sub(in1.right)).wrapping_add(in1.step as u64)
                    };
                    self.left = in1.left.wrapping_add(in2.left) & self.mask;
                    self.right = in1
                        .right
                        .wrapping_sub(in1.step as u64)
                        .wrapping_add(in2.right)
                        .wrapping_sub(in2.step as u64)
                        .wrapping_add(step)
                        & self.mask;
                    let sizenew = if self.left < self.right {
                        self.right - self.left
                    } else {
                        self.mask.wrapping_sub(self.left.wrapping_sub(self.right)).wrapping_add(step)
                    };
                    if sizenew < size1 {
                        self.right = self.left; // Over-flow, we covered everything
                    }
                    self.normalize();
                }
            }
            OpCode::CpuiIntMult => {
                self.is_empty = false;
                self.mask = in1.mask | in2.mask;
                let const_val;
                if in1.is_single() {
                    const_val = in1.get_min();
                    self.step = in2.step;
                } else if in2.is_single() {
                    const_val = in2.get_min();
                    self.step = in1.step;
                } else {
                    return false;
                }
                let mut tmp = const_val as u32;
                while self.step < max_step {
                    if tmp & 1 != 0 {
                        break;
                    }
                    self.step = self.step.wrapping_shl(1);
                    tmp >>= 1;
                }
                let whole_size = 64 - count_leading_zeros(self.mask);
                if in1.get_max_info() + in2.get_max_info() > whole_size {
                    self.left = in1.left.wrapping_mul(in2.left) % self.step as u64;
                    self.right = self.left; // Covered everything
                    self.normalize();
                    return true;
                }
                let step = self.step as u64;
                if const_val & (self.mask ^ (self.mask >> 1)) != 0 {
                    // Multiplying by negative number
                    self.left = in1
                        .right
                        .wrapping_sub(in1.step as u64)
                        .wrapping_mul(in2.right.wrapping_sub(in2.step as u64))
                        & self.mask;
                    self.right = in1.left.wrapping_mul(in2.left).wrapping_add(step) & self.mask;
                } else {
                    self.left = in1.left.wrapping_mul(in2.left) & self.mask;
                    self.right = in1
                        .right
                        .wrapping_sub(in1.step as u64)
                        .wrapping_mul(in2.right.wrapping_sub(in2.step as u64))
                        .wrapping_add(step)
                        & self.mask;
                }
            }
            OpCode::CpuiIntLeft => {
                if !in2.is_single() {
                    return false;
                }
                self.is_empty = false;
                self.mask = in1.mask;
                self.step = in1.step;
                let sa = in2.get_min() as u32;
                let mut tmp = sa;
                while self.step < max_step && tmp > 0 {
                    self.step = self.step.wrapping_shl(1);
                    tmp -= 1;
                }
                self.left = in1.left.wrapping_shl(sa) & self.mask;
                self.right = in1.right.wrapping_shl(sa) & self.mask;
                let whole_size = 64 - count_leading_zeros(self.mask);
                if in1.get_max_info() as i64 + sa as i64 > whole_size as i64 {
                    self.right = self.left; // Covered everything
                    self.normalize();
                    return true;
                }
            }
            OpCode::CpuiSubpiece => {
                if !in2.is_single() {
                    return false;
                }
                self.is_empty = false;
                let sa = (in2.left as i32).wrapping_mul(8);
                self.mask = calc_mask(out_size);
                self.step = if sa == 0 { in1.step } else { 1 };
                let range = if in1.left < in1.right {
                    in1.right - in1.left
                } else {
                    in1.left - in1.right
                };
                if range == 0 || range.wrapping_shr(sa as u32) > self.mask {
                    self.left = 0; // We cover everything
                    self.right = 0;
                } else {
                    self.left = in1.left.wrapping_shr(sa as u32);
                    self.right = in1
                        .right
                        .wrapping_sub(in1.step as u64)
                        .wrapping_shr(sa as u32)
                        .wrapping_add(self.step as u64);
                    self.left &= self.mask;
                    self.right &= self.mask;
                    self.normalize();
                }
            }
            OpCode::CpuiIntRight => {
                if !in2.is_single() {
                    return false;
                }
                self.is_empty = false;
                let sa = in2.left as i32 as u32;
                self.mask = calc_mask(out_size);
                self.step = 1; // Lose any step
                if in1.left < in1.right {
                    self.left = in1.left.wrapping_shr(sa);
                    self.right = in1.right.wrapping_sub(in1.step as u64).wrapping_shr(sa).wrapping_add(1);
                } else {
                    self.left = 0;
                    self.right = in1.mask.wrapping_shr(sa);
                }
                if self.left == self.right {
                    // Don't truncate accidentally to everything
                    self.right = self.left.wrapping_add(1) & self.mask;
                }
            }
            OpCode::CpuiIntSright => {
                if !in2.is_single() {
                    return false;
                }
                self.is_empty = false;
                let sa = in2.left as i32 as u32;
                self.mask = calc_mask(out_size);
                self.step = 1; // Lose any step
                let bit_pos = 8 * in_size - 1;
                let mut val_left = sign_extend(in1.left as i64, bit_pos);
                let mut val_right = sign_extend(in1.right as i64, bit_pos);
                if val_left >= val_right {
                    val_right = (self.mask >> 1) as i64; // Max positive
                    val_left = val_right.wrapping_add(1); // Min negative
                    val_left = sign_extend(val_left, bit_pos);
                }
                self.left = (val_left.wrapping_shr(sa) as u64) & self.mask;
                self.right =
                    ((val_right.wrapping_sub(in1.step as i64).wrapping_shr(sa)).wrapping_add(1) as u64)
                        & self.mask;
                if self.left == self.right {
                    // Don't truncate accidentally to everything
                    self.right = self.left.wrapping_add(1) & self.mask;
                }
            }
            OpCode::CpuiIntEqual
            | OpCode::CpuiIntNotequal
            | OpCode::CpuiIntSless
            | OpCode::CpuiIntSlessequal
            | OpCode::CpuiIntLess
            | OpCode::CpuiIntLessequal
            | OpCode::CpuiIntCarry
            | OpCode::CpuiIntScarry
            | OpCode::CpuiIntSborrow
            | OpCode::CpuiBoolXor
            | OpCode::CpuiBoolAnd
            | OpCode::CpuiBoolOr
            | OpCode::CpuiFloatEqual
            | OpCode::CpuiFloatNotequal
            | OpCode::CpuiFloatLess
            | OpCode::CpuiFloatLessequal => {
                // Ops with boolean outcome. We don't try to eliminate outcomes here.
                self.is_empty = false;
                self.mask = 0xff;
                self.step = 1;
                self.left = 0; // Both true and false are possible
                self.right = 2;
            }
            _ => return false,
        }
        true
    }

    /// Set `self` to the image of three input ranges under a trinary op (currently only
    /// `PTRADD`), if that is a range (`pushForwardTrinary`).
    pub fn push_forward_trinary(
        &mut self,
        opc: OpCode,
        in1: &CircleRange,
        in2: &CircleRange,
        in3: &CircleRange,
        in_size: i32,
        out_size: i32,
        max_step: i32,
    ) -> bool {
        if opc != OpCode::CpuiPtradd {
            return false;
        }
        let mut tmp_range = CircleRange::default();
        if !tmp_range.push_forward_binary(OpCode::CpuiIntMult, in2, in3, in_size, in_size, max_step) {
            return false;
        }
        self.push_forward_binary(OpCode::CpuiIntAdd, in1, &tmp_range, in_size, out_size, max_step)
    }

    /// Widen `self` so that one boundary matches the containing range `op2`: the right boundary
    /// if `left_is_stable`, else the left (`widen`).
    pub fn widen(&mut self, op2: &CircleRange, left_is_stable: bool) {
        if left_is_stable {
            let step = self.step as u64;
            let lmod = self.left % step;
            let modulus = op2.right % step;
            self.right = if modulus <= lmod {
                op2.right.wrapping_add(lmod - modulus)
            } else {
                op2.right.wrapping_sub(modulus - lmod)
            };
            self.right &= self.mask;
        } else {
            self.left = op2.left & self.mask;
        }
        self.normalize();
    }

    /// Express the range as a comparison that is true for exactly the values in the range
    /// (`translate2Op`).
    pub fn translate_to_op(&self) -> RangeComparison {
        if self.is_empty {
            return RangeComparison::None;
        }
        if self.step != 1 {
            return RangeComparison::Impossible;
        }
        let mask = self.mask;
        let (left, right) = (self.left, self.right);
        if right == (left.wrapping_add(1) & mask) {
            // Single value
            return RangeComparison::Op { opcode: OpCode::CpuiIntEqual, constant: left, slot: 0 };
        }
        if left == (right.wrapping_add(1) & mask) {
            // All but one value
            return RangeComparison::Op { opcode: OpCode::CpuiIntNotequal, constant: right, slot: 0 };
        }
        if left == right {
            return RangeComparison::All; // All outputs are possible
        }
        if left == 0 {
            return RangeComparison::Op { opcode: OpCode::CpuiIntLess, constant: right, slot: 1 };
        }
        if right == 0 {
            return RangeComparison::Op {
                opcode: OpCode::CpuiIntLess,
                constant: left.wrapping_sub(1) & mask,
                slot: 0,
            };
        }
        let sign = (mask >> 1).wrapping_add(1);
        if left == sign {
            return RangeComparison::Op { opcode: OpCode::CpuiIntSless, constant: right, slot: 1 };
        }
        if right == sign {
            return RangeComparison::Op {
                opcode: OpCode::CpuiIntSless,
                constant: left.wrapping_sub(1) & mask,
                slot: 0,
            };
        }
        RangeComparison::Impossible // Cannot represent
    }
}

impl fmt::Display for CircleRange {
    /// The text form of `printRaw`: `(empty)`, `(full)`, `[val]`, or `[left,right)` with the
    /// step appended when it is not 1. Numbers are hexadecimal, steps decimal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty {
            return f.write_str("(empty)");
        }
        if self.left == self.right {
            f.write_str("(full")?;
            if self.step != 1 {
                write!(f, ",{}", self.step)?;
            }
            f.write_str(")")
        } else if self.right == (self.left.wrapping_add(1) & self.mask) {
            write!(f, "[{:x}]", self.left)
        } else {
            write!(f, "[{:x},{:x}", self.left, self.right)?;
            if self.step != 1 {
                write!(f, ",{}", self.step)?;
            }
            f.write_str(")")
        }
    }
}
