//! A (putative) switch variable and a constraint imposed by a `CBRANCH` (`GuardRecord`).
//!
//! The record constrains a specific varnode. If the associated `CBRANCH` is followed along the
//! path that reaches the switch's `BRANCHIND`, then there is an explicit description of the
//! possible values the varnode can hold.

use crate::decompiler::core::address::mostsigbit_set;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{IrGraph, OpId, VarnodeId};
use crate::decompiler::core::range::CircleRange;
use crate::decompiler::opcodes::op_code::OpCode;

/// A varnode that a `CBRANCH` guarding a switch restricts (`GuardRecord`).
#[derive(Clone, Debug)]
pub struct GuardRecord {
    /// The `CBRANCH` that branches around the switch; `None` once the guard is marked unused or
    /// folded (`clear`).
    cbranch: Option<OpId>,
    /// The immediate op causing the restriction.
    read_op: OpId,
    /// The varnode being restricted.
    vn: VarnodeId,
    /// The value being (quasi)copied to the varnode.
    base_vn: VarnodeId,
    /// The specific `CBRANCH` path going to the switch.
    indpath: usize,
    /// The number of bits copied (all other bits are zero).
    bits_preserved: i32,
    /// The range of values causing the `CBRANCH` to take the path to the switch.
    range: CircleRange,
    /// Is the guarding `CBRANCH` duplicated across multiple blocks?
    unrolled: bool,
}

fn is_const_offset(ir: &IrGraph, vn: Option<VarnodeId>, val: u64) -> bool {
    vn.is_some_and(|v| ir.vbank[v].is_constant() && ir.vbank[v].offset() == val)
}

/// Are the two varnodes constants with the same value (`matching_constants`)?
fn matching_constants(ir: &IrGraph, vn1: Option<VarnodeId>, vn2: Option<VarnodeId>) -> bool {
    match (vn1, vn2) {
        (Some(a), Some(b)) => {
            ir.vbank[a].is_constant() && ir.vbank[b].is_constant() && ir.vbank[a].offset() == ir.vbank[b].offset()
        }
        _ => false,
    }
}

impl GuardRecord {
    /// Make a guard (`GuardRecord(bOp, rOp, path, rng, v, unr)`): `b_op` is the `CBRANCH`
    /// guarding the switch, `r_op` the op immediately reading the varnode, `path` the branch to
    /// take from the `CBRANCH` to reach the switch, `rng` the range of values causing that, `v` the
    /// varnode holding the value controlling the `CBRANCH`, `unr` whether the guard is duplicated
    /// across multiple blocks.
    pub fn new(
        ir: &IrGraph,
        b_op: OpId,
        r_op: OpId,
        path: usize,
        rng: CircleRange,
        v: VarnodeId,
        unr: bool,
    ) -> GuardRecord {
        let (base_vn, bits_preserved) = GuardRecord::quasi_copy(ir, v);
        GuardRecord { cbranch: Some(b_op), read_op: r_op, vn: v, base_vn, indpath: path, bits_preserved, range: rng, unrolled: unr }
    }

    /// Is this guard duplicated across multiple blocks (`isUnrolled`)?
    pub fn is_unrolled(&self) -> bool {
        self.unrolled
    }

    /// The `CBRANCH` of this guard, or `None` if it is unused (`getBranch`).
    pub fn branch(&self) -> Option<OpId> {
        self.cbranch
    }

    /// The op immediately causing the restriction (`getReadOp`).
    pub fn read_op(&self) -> OpId {
        self.read_op
    }

    /// The specific path index going towards the switch (`getPath`).
    pub fn path(&self) -> usize {
        self.indpath
    }

    /// The range of values causing the switch path to be taken (`getRange`).
    pub fn range(&self) -> &CircleRange {
        &self.range
    }

    /// The restricted varnode.
    pub fn varnode(&self) -> VarnodeId {
        self.vn
    }

    /// Mark this guard as unused (`clear`).
    pub fn clear(&mut self) {
        self.cbranch = None;
    }

    /// Determine if this guard applies to the varnode `vn2`, which is quasi-copied from
    /// `base_vn2` with `bits_preserved2` potentially non-zero bits (`valueMatch`). The guard
    /// applies if the two varnodes hold the same value:
    ///   - 0: the two varnodes do not clearly hold the same value,
    ///   - 1: they clearly hold the same value,
    ///   - 2: they clearly hold the same value, pending no writes between their defining ops.
    pub fn value_match(&self, ir: &IrGraph, vn2: VarnodeId, base_vn2: VarnodeId, bits_preserved2: i32) -> i32 {
        if self.vn == vn2 {
            return 1; // Same varnode, same value
        }
        let (load_op, load_op2) = if self.bits_preserved == bits_preserved2 {
            // Are the same number of bits being copied
            if self.base_vn == base_vn2 {
                return 1; // Bits are copied from the same varnode, so the values are the same
            }
            // Otherwise check if different base varnodes hold the same value
            (ir.vbank[self.base_vn].def(), ir.vbank[base_vn2].def())
        } else {
            // Check if different varnodes hold the same value
            (ir.vbank[self.vn].def(), ir.vbank[vn2].def())
        };
        let (Some(load_op), Some(load_op2)) = (load_op, load_op2) else { return 0 };
        if GuardRecord::one_off_match(ir, load_op, load_op2) == 1 {
            return 1; // Check for simple duplicate calculations
        }
        let (o1, o2) = (&ir.obank[load_op], &ir.obank[load_op2]);
        if o1.code() != OpCode::CpuiLoad || o2.code() != OpCode::CpuiLoad {
            return 0;
        }
        let space_offset = |o: &crate::decompiler::core::ir::PcodeOp| o.input(0).map(|v| ir.vbank[v].offset());
        if space_offset(o1) != space_offset(o2) {
            return 0;
        }
        let (Some(ptr), Some(ptr2)) = (o1.input(1), o2.input(1)) else { return 0 };
        if ptr == ptr2 {
            return 2;
        }
        if !ir.vbank[ptr].is_written() || !ir.vbank[ptr2].is_written() {
            return 0;
        }
        let (Some(addop), Some(addop2)) = (ir.vbank[ptr].def(), ir.vbank[ptr2].def()) else { return 0 };
        let (a1, a2) = (&ir.obank[addop], &ir.obank[addop2]);
        if a1.code() != OpCode::CpuiIntAdd {
            return 0;
        }
        let Some(constvn) = a1.input(1) else { return 0 };
        if !ir.vbank[constvn].is_constant() {
            return 0;
        }
        if a2.code() != OpCode::CpuiIntAdd {
            return 0;
        }
        let Some(constvn2) = a2.input(1) else { return 0 };
        if !ir.vbank[constvn2].is_constant() {
            return 0;
        }
        if a1.input(0) != a2.input(0) {
            return 0;
        }
        if ir.vbank[constvn].offset() != ir.vbank[constvn2].offset() {
            return 0;
        }
        2
    }

    /// Return 1 if the two ops produce exactly the same value, 0 otherwise (`oneOffMatch`). Only
    /// one level of calculation is examined, and only for certain binary ops where the second
    /// parameter is a constant.
    pub fn one_off_match(ir: &IrGraph, op1: OpId, op2: OpId) -> i32 {
        let (o1, o2) = (&ir.obank[op1], &ir.obank[op2]);
        if o1.code() != o2.code() {
            return 0;
        }
        match o1.code() {
            OpCode::CpuiIntAnd
            | OpCode::CpuiIntAdd
            | OpCode::CpuiIntXor
            | OpCode::CpuiIntOr
            | OpCode::CpuiIntLeft
            | OpCode::CpuiIntRight
            | OpCode::CpuiIntSright
            | OpCode::CpuiIntMult
            | OpCode::CpuiSubpiece => {
                if o2.input(0) != o1.input(0) {
                    return 0;
                }
                if matching_constants(ir, o2.input(1), o1.input(1)) {
                    return 1;
                }
            }
            _ => {}
        }
        0
    }

    /// Compute the source of a quasi-copy chain for `vn` (`quasiCopy`). A value is a
    /// *quasi-copy* if a sequence of ops producing it always holds the value as the least
    /// significant bits of their output, but the sequence may put other non-zero values in the
    /// upper bits. Returns the earliest ancestor for which `vn` can be viewed as a quasi-copy
    /// (possibly `vn` itself) and the number of least significant bits preserved by the sequence.
    pub fn quasi_copy(ir: &IrGraph, vn: VarnodeId) -> (VarnodeId, i32) {
        let bits_preserved = mostsigbit_set(ir.vbank[vn].nz_mask()) + 1;
        if bits_preserved == 0 {
            return (vn, bits_preserved);
        }
        let mut mask: u64 = 1 << 1;
        mask = mask.wrapping_shl((bits_preserved - 1) as u32);
        mask = mask.wrapping_sub(1);
        let mut vn = vn;
        let mut op = ir.vbank[vn].def();
        while let Some(o) = op {
            let p = &ir.obank[o];
            let next = match p.code() {
                OpCode::CpuiCopy => p.input(0),
                OpCode::CpuiIntAnd => {
                    if is_const_offset(ir, p.input(1), mask) {
                        p.input(0)
                    } else {
                        None
                    }
                }
                OpCode::CpuiIntOr => match p.input(1) {
                    Some(c) if ir.vbank[c].is_constant() => {
                        let off = ir.vbank[c].offset();
                        if (off | mask) == (off ^ mask) {
                            p.input(0)
                        } else {
                            None
                        }
                    }
                    _ => None,
                },
                OpCode::CpuiIntSext | OpCode::CpuiIntZext => match p.input(0) {
                    Some(i) if ir.vbank[i].size() * 8 >= bits_preserved => Some(i),
                    _ => None,
                },
                OpCode::CpuiPiece => match p.input(1) {
                    Some(i) if ir.vbank[i].size() * 8 >= bits_preserved => Some(i),
                    _ => None,
                },
                OpCode::CpuiSubpiece => {
                    if is_const_offset(ir, p.input(1), 0) {
                        p.input(0)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            match next {
                Some(n) => {
                    vn = n;
                    op = ir.vbank[vn].def();
                }
                None => op = None,
            }
        }
        (vn, bits_preserved)
    }

    /// Bits preserved of the guarded varnode.
    pub fn bits_preserved(&self) -> i32 {
        self.bits_preserved
    }

    /// The earliest varnode the guarded one is quasi-copied from.
    pub fn base_varnode(&self) -> VarnodeId {
        self.base_vn
    }
}

/// Fail with a `LowlevelError` if an op input that C++ dereferences unchecked is a cleared slot.
pub(crate) fn input_of(ir: &IrGraph, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    ir.obank[op]
        .input(slot)
        .ok_or_else(|| CoreError::low(format!("Op has a cleared input slot {slot}")))
}

/// The output of an op, or a `LowlevelError`.
pub(crate) fn output_of(ir: &IrGraph, op: OpId) -> CoreResult<VarnodeId> {
    ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))
}
