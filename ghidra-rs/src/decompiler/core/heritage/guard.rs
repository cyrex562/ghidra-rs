//! `LOAD`/`STORE` guards: the record of an indexed access into the stack (`LoadGuard`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::GuardView;
use crate::decompiler::core::ir::{OpId, PcodeOpBank};
use crate::decompiler::core::range::ValueSetRead;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

/// Description of a `LOAD` or `STORE` operation that needs to be guarded (`LoadGuard`).
///
/// Heritage keeps a list of `LOAD` ops, and one of `STORE` ops, that reference the stack through a
/// computed pointer. They can alias stack varnodes, so the (possibly limited) information about
/// the range of stack addresses they can reach is kept here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadGuard {
    pub(super) op: OpId,
    pub(super) spc: SpaceId,
    /// The highest offset of the stack space (`spc->getHighest()`).
    pub(super) highest: u64,
    pub(super) pointer_base: u64,
    pub(super) minimum_offset: u64,
    pub(super) maximum_offset: u64,
    pub(super) step: i32,
    /// 0 = unanalyzed, 1 = analyzed (partial result), 2 = analyzed (full result).
    pub(super) analysis_state: i32,
}

impl LoadGuard {
    /// A new unanalyzed guard that initially guards everything in the space (`set`): `op` is the
    /// `LOAD`/`STORE`, `spc` the (stack) space it accesses, `highest` that space's highest offset
    /// and `off` the base offset that is indexed from.
    pub(super) fn new(op: OpId, spc: SpaceId, highest: u64, off: u64) -> LoadGuard {
        LoadGuard {
            op,
            spc,
            highest,
            pointer_base: off,
            minimum_offset: 0,
            maximum_offset: highest,
            step: 0,
            analysis_state: 0,
        }
    }

    /// The op being guarded (`getOp`).
    pub fn op(&self) -> OpId {
        self.op
    }

    /// The stack space the access is into.
    pub fn space(&self) -> SpaceId {
        self.spc
    }

    /// The minimum offset of the guarded range (`getMinimum`).
    pub fn minimum(&self) -> u64 {
        self.minimum_offset
    }

    /// The maximum offset of the guarded range (`getMaximum`).
    pub fn maximum(&self) -> u64 {
        self.maximum_offset
    }

    /// The calculated step associated with the range, or 0 (`getStep`).
    pub fn step(&self) -> i32 {
        self.step
    }

    /// The analysis state: 0 unanalyzed, 1 partial result, 2 full result.
    pub fn analysis_state(&self) -> i32 {
        self.analysis_state
    }

    /// Does this guard apply to the given address (`isGuarded`)?
    pub fn is_guarded(&self, addr: &Address) -> bool {
        addr.space == self.spc && addr.offset >= self.minimum_offset && addr.offset <= self.maximum_offset
    }

    /// Is the range fully determined (`isRangeLocked`)?
    pub fn is_range_locked(&self) -> bool {
        self.analysis_state == 2
    }

    /// Does this record still describe an active op of the code `opc` (`isValid`)?
    pub fn is_valid(&self, obank: &PcodeOpBank, opc: OpCode) -> bool {
        let o = &obank[self.op];
        !o.is_dead() && o.code() == opc
    }

    /// Convert a partial value set analysis into a guard range (`establishRange`): perhaps a
    /// minimum, the step and direction of the iteration, rarely a maximum.
    pub(super) fn establish_range(&mut self, value_set: &ValueSetRead) {
        let range = value_set.get_range();
        let range_size = range.get_size();
        let mut size: u64;
        if range.is_empty() {
            self.minimum_offset = self.pointer_base;
            size = 0x1000;
        } else if range.is_full() || range_size > 0xff_ffff {
            self.minimum_offset = self.pointer_base;
            size = 0x1000;
            self.analysis_state = 1; // Don't bother doing more analysis
        } else {
            self.step = if range_size == 3 { range.get_step() } else { 0 }; // Check for consistent step
            size = 0x1000;
            if value_set.is_left_stable() {
                self.minimum_offset = range.get_min();
            } else if value_set.is_right_stable() {
                if self.pointer_base < range.get_end() {
                    self.minimum_offset = self.pointer_base;
                    size = range.get_end() - self.pointer_base;
                } else {
                    self.minimum_offset = range.get_min();
                    size = range_size.wrapping_mul(range.get_step() as u64);
                }
            } else {
                self.minimum_offset = self.pointer_base;
            }
        }
        let max = self.highest;
        if self.minimum_offset > max {
            self.minimum_offset = max;
            self.maximum_offset = self.minimum_offset; // Something is seriously wrong
        } else {
            let max_size = (max - self.minimum_offset).wrapping_add(1);
            if size > max_size {
                size = max_size;
            }
            self.maximum_offset = self.minimum_offset.wrapping_add(size).wrapping_sub(1);
        }
    }

    /// Convert the value set analysis to the final guard range (`finalizeRange`).
    pub(super) fn finalize_range(&mut self, value_set: &ValueSetRead) {
        self.analysis_state = 1; // In all cases the settings determined here are final
        let range = value_set.get_range();
        let mut range_size = range.get_size();
        if range_size == 0x100 || range_size == 0x10000 {
            // These sizes likely result from the storage size of the index
            if self.step == 0 {
                // If we didn't see signs of iteration
                range_size = 0; // don't use this range
            }
        }
        if range_size > 1 && range_size < 0xff_ffff {
            // Did we converge to something reasonable
            self.analysis_state = 2; // Mark that we got a definitive result
            if range_size > 2 {
                self.step = range.get_step();
            }
            self.minimum_offset = range.get_min();
            self.maximum_offset = range.get_end().wrapping_sub(1) & range.get_mask(); // Don't subtract a whole step
            if self.maximum_offset < self.minimum_offset {
                // Values extend into what is usually stack parameters
                self.maximum_offset = self.highest;
                self.analysis_state = 1; // Remove the lock as we have likely overflowed
            }
        }
        if self.minimum_offset > self.highest {
            self.minimum_offset = self.highest;
        }
        if self.maximum_offset > self.highest {
            self.maximum_offset = self.highest;
        }
    }
}

/// A [`LoadGuard`] together with what [`MapState::add_guard`](crate::decompiler::core::database::MapState::add_guard)
/// reads of its op, captured at one instant (`GuardView`). Build them with
/// `Funcdata::load_guard_views` / `store_guard_views`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardSnapshot {
    pub(super) opc: OpCode,
    pub(super) dead: bool,
    pub(super) step: i32,
    pub(super) minimum: u64,
    pub(super) maximum: u64,
    pub(super) locked: bool,
    pub(super) pointer_type: TypeId,
    pub(super) accessed_size: i32,
}

impl GuardSnapshot {
    pub(crate) fn new(guard: &LoadGuard, opc: OpCode, dead: bool, pointer_type: TypeId, accessed_size: i32) -> GuardSnapshot {
        GuardSnapshot {
            opc,
            dead,
            step: guard.step,
            minimum: guard.minimum_offset,
            maximum: guard.maximum_offset,
            locked: guard.is_range_locked(),
            pointer_type,
            accessed_size,
        }
    }
}

impl GuardView for GuardSnapshot {
    fn is_valid(&self, opc: OpCode) -> bool {
        !self.dead && self.opc == opc
    }

    fn step(&self) -> i32 {
        self.step
    }

    fn minimum(&self) -> u64 {
        self.minimum
    }

    fn maximum(&self) -> u64 {
        self.maximum
    }

    fn is_range_locked(&self) -> bool {
        self.locked
    }

    fn pointer_type(&self) -> TypeId {
        self.pointer_type
    }

    fn accessed_size(&self, _opc: OpCode) -> i32 {
        self.accessed_size
    }
}
