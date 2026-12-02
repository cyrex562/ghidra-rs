//! The values a switch variable can take (`JumpValues`, `JumpValuesRange`,
//! `JumpValuesRangeDefault` of `jumptable.hh`).
//!
//! The iterator over the values provides the start value for the emulation of a jump-table model.
//! Each value is associated with a starting varnode and p-code op of the function being emulated.
//! `JumpValuesRangeDefault` extends `JumpValuesRange` in C++; here it holds the base
//! ([`JumpValues`] is the closed set of the two).

use crate::decompiler::core::address::count_leading_zeros;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::range::CircleRange;

/// The jump-table label reserved to indicate *no label* (`JumpValues::NO_LABEL`).
pub const NO_LABEL: u64 = 0xBAD1_ABE1_BAD1_ABE1;

/// A single entry switch variable that can take a range of values (`JumpValuesRange`).
#[derive(Clone, Debug, Default)]
pub struct JumpValuesRange {
    range: CircleRange,
    normqvn: Option<VarnodeId>,
    startop: Option<OpId>,
    curval: u64,
}

impl JumpValuesRange {
    /// An empty range with no start (`JumpValuesRange()`).
    pub fn new() -> JumpValuesRange {
        JumpValuesRange::default()
    }

    /// Set the range of values explicitly (`setRange`).
    pub fn set_range(&mut self, rng: CircleRange) {
        self.range = rng;
    }

    /// The range of acceptable values for the normalized switch variable.
    pub fn range(&self) -> &CircleRange {
        &self.range
    }

    /// Set the normalized switch varnode explicitly (`setStartVn`).
    pub fn set_start_vn(&mut self, vn: VarnodeId) {
        self.normqvn = Some(vn);
    }

    /// Set the starting op explicitly (`setStartOp`).
    pub fn set_start_op(&mut self, op: OpId) {
        self.startop = Some(op);
    }

    /// Truncate the number of values to `nm`, keeping the start value and the step
    /// (`truncate`).
    pub fn truncate(&mut self, nm: usize) {
        let mut range_size = 8 * 8 - count_leading_zeros(self.range.get_mask());
        range_size >>= 3;
        let left = self.range.get_min();
        let step = self.range.get_step();
        let right = left.wrapping_add((step as u64).wrapping_mul(nm as u64)) & self.range.get_mask();
        self.range.set_range(left, right, range_size, step);
    }

    /// The number of values the variable can take (`getSize`).
    pub fn size(&self) -> u64 {
        self.range.get_size()
    }

    /// Is `val` in the set of possible values (`contains`)?
    pub fn contains(&self, val: u64) -> bool {
        self.range.contains_val(val)
    }

    /// Initialize for iterating over the possible values; `false` if there are none
    /// (`initializeForReading`).
    pub fn initialize_for_reading(&mut self) -> bool {
        if self.range.get_size() == 0 {
            return false;
        }
        self.curval = self.range.get_min();
        true
    }

    /// Advance the iterator; `true` if there is another value (`next`).
    pub fn next(&mut self) -> bool {
        self.range.get_next(&mut self.curval)
    }

    /// The current value (`getValue`).
    pub fn value(&self) -> u64 {
        self.curval
    }

    /// The varnode associated with the current value (`getStartVarnode`).
    pub fn start_varnode(&self) -> Option<VarnodeId> {
        self.normqvn
    }

    /// The op associated with the current value (`getStartOp`).
    pub fn start_op(&self) -> Option<OpId> {
        self.startop
    }
}

/// A jump-table starting range with two possible execution paths (`JumpValuesRangeDefault`):
/// the basic range plus a second entry point that takes a single value, which comes last in the
/// iteration.
#[derive(Clone, Debug, Default)]
pub struct JumpValuesRangeDefault {
    base: JumpValuesRange,
    extravalue: u64,
    extravn: Option<VarnodeId>,
    extraop: Option<OpId>,
    lastvalue: bool,
}

impl JumpValuesRangeDefault {
    /// A default-range with nothing set.
    pub fn new() -> JumpValuesRangeDefault {
        JumpValuesRangeDefault::default()
    }

    /// Set the extra value explicitly (`setExtraValue`).
    pub fn set_extra_value(&mut self, val: u64) {
        self.extravalue = val;
    }

    /// Set the varnode associated with the extra value (`setDefaultVn`).
    pub fn set_default_vn(&mut self, vn: VarnodeId) {
        self.extravn = Some(vn);
    }

    /// Set the op associated with the extra value (`setDefaultOp`).
    pub fn set_default_op(&mut self, op: OpId) {
        self.extraop = Some(op);
    }
}

/// An iterator over the values a switch variable can take (`JumpValues`): the closed set of the
/// plain range and the range with an extra, last value.
#[derive(Clone, Debug)]
pub enum JumpValues {
    /// A single range (`JumpValuesRange`).
    Range(JumpValuesRange),
    /// A range followed by one more value (`JumpValuesRangeDefault`).
    Default(JumpValuesRangeDefault),
}

impl JumpValues {
    fn base(&self) -> &JumpValuesRange {
        match self {
            JumpValues::Range(r) => r,
            JumpValues::Default(d) => &d.base,
        }
    }

    fn base_mut(&mut self) -> &mut JumpValuesRange {
        match self {
            JumpValues::Range(r) => r,
            JumpValues::Default(d) => &mut d.base,
        }
    }

    /// The range part (the one both kinds have).
    pub fn range(&self) -> &CircleRange {
        &self.base().range
    }

    /// Set the range of values explicitly (`setRange`).
    pub fn set_range(&mut self, rng: CircleRange) {
        self.base_mut().set_range(rng);
    }

    /// Set the normalized switch varnode explicitly (`setStartVn`).
    pub fn set_start_vn(&mut self, vn: VarnodeId) {
        self.base_mut().set_start_vn(vn);
    }

    /// Set the starting op explicitly (`setStartOp`).
    pub fn set_start_op(&mut self, op: OpId) {
        self.base_mut().set_start_op(op);
    }

    /// Truncate the number of values of the range to `nm` (`truncate`; the extra value of a
    /// default-range is not touched, as in C++, which does not override it).
    pub fn truncate(&mut self, nm: usize) {
        self.base_mut().truncate(nm);
    }

    /// The number of values (`getSize`).
    pub fn size(&self) -> u64 {
        match self {
            JumpValues::Range(r) => r.size(),
            JumpValues::Default(d) => d.base.size() + 1,
        }
    }

    /// Is `val` one of the values (`contains`)?
    pub fn contains(&self, val: u64) -> bool {
        match self {
            JumpValues::Range(r) => r.contains(val),
            JumpValues::Default(d) => d.extravalue == val || d.base.contains(val),
        }
    }

    /// Initialize for iterating; `false` if there is nothing to iterate over
    /// (`initializeForReading`).
    pub fn initialize_for_reading(&mut self) -> bool {
        match self {
            JumpValues::Range(r) => r.initialize_for_reading(),
            JumpValues::Default(d) => {
                if d.base.range.get_size() == 0 {
                    d.base.curval = d.extravalue;
                    d.lastvalue = true;
                } else {
                    d.base.curval = d.base.range.get_min();
                    d.lastvalue = false;
                }
                true
            }
        }
    }

    /// Advance the iterator; `true` if there is another value (`next`).
    pub fn next(&mut self) -> bool {
        match self {
            JumpValues::Range(r) => r.next(),
            JumpValues::Default(d) => {
                if d.lastvalue {
                    return false;
                }
                if d.base.next() {
                    return true;
                }
                d.lastvalue = true;
                d.base.curval = d.extravalue;
                true
            }
        }
    }

    /// The current value (`getValue`).
    pub fn value(&self) -> u64 {
        self.base().curval
    }

    /// The varnode associated with the current value (`getStartVarnode`).
    pub fn start_varnode(&self) -> Option<VarnodeId> {
        match self {
            JumpValues::Range(r) => r.normqvn,
            JumpValues::Default(d) => {
                if d.lastvalue {
                    d.extravn
                } else {
                    d.base.normqvn
                }
            }
        }
    }

    /// The op associated with the current value (`getStartOp`).
    pub fn start_op(&self) -> Option<OpId> {
        match self {
            JumpValues::Range(r) => r.startop,
            JumpValues::Default(d) => {
                if d.lastvalue {
                    d.extraop
                } else {
                    d.base.startop
                }
            }
        }
    }

    /// Can the current value be reversed to get a label (`isReversible`)? The extra value of a
    /// default-range is not.
    pub fn is_reversible(&self) -> bool {
        match self {
            JumpValues::Range(_) => true,
            JumpValues::Default(d) => !d.lastvalue,
        }
    }
}
