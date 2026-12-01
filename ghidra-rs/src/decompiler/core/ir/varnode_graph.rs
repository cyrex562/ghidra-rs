//! Queries relating two varnodes through the ops that define them (`Varnode::copyShadow`,
//! `findSubpieceShadow`, `findPieceShadow`, `partialCopyShadow`, `contiguous_test`,
//! `findContiguousWhole`).
//!
//! In C++ these are `Varnode` methods that follow `getDef()->getIn(i)` pointers. Here they are
//! free functions over a [`VarnodeBank`] and an [`OpView`], both borrowed immutably.

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_view::OpView;
use super::varnode_bank::VarnodeBank;

/// The defining op of `vn` if it is written (`isWritten() ? getDef() : null`).
fn written_def(bank: &VarnodeBank, vn: VarnodeId) -> Option<OpId> {
    let v = &bank[vn];
    if v.is_written() {
        v.def()
    } else {
        None
    }
}

/// If `vn` is written by a `COPY`, the copied varnode.
fn copy_source(bank: &VarnodeBank, ops: &impl OpView, vn: VarnodeId) -> Option<VarnodeId> {
    let def = written_def(bank, vn)?;
    if ops.code(def) == OpCode::CpuiCopy {
        ops.input(def, 0)
    } else {
        None
    }
}

/// Follow a chain of `COPY`s back to its source.
fn copy_root(bank: &VarnodeBank, ops: &impl OpView, mut vn: VarnodeId) -> VarnodeId {
    while let Some(src) = copy_source(bank, ops, vn) {
        vn = src;
    }
    vn
}

/// Do `a` and `op2` hold the same value, being copied from a common ancestor through a direct
/// sequence of `COPY`s (`copyShadow`)? The relation is transitive.
pub fn copy_shadow(bank: &VarnodeBank, ops: &impl OpView, a: VarnodeId, op2: VarnodeId) -> bool {
    if a == op2 {
        return true;
    }
    // Trace `a` to the source of the copy chain
    let mut vn = a;
    while let Some(src) = copy_source(bank, ops, vn) {
        vn = src;
        if vn == op2 {
            return true;
        }
    }
    // Trace op2 to the source of its copy chain
    let mut other = op2;
    while let Some(src) = copy_source(bank, ops, other) {
        other = src;
        if vn == other {
            return true;
        }
    }
    false
}

/// Is `vn` the result of truncating `least_byte` low bytes off `whole` (`findSubpieceShadow`)?
///
/// `COPY`s may lie on the path from `whole` to `vn`, and so may `MULTIEQUAL`s of one block
/// (searched through their branches one level deep; `recurse` is the current depth, start at 0).
pub fn find_subpiece_shadow(
    bank: &VarnodeBank,
    ops: &impl OpView,
    vn: VarnodeId,
    least_byte: i32,
    mut whole: VarnodeId,
    mut recurse: i32,
) -> bool {
    let vn = copy_root(bank, ops, vn);
    let Some(def) = written_def(bank, vn) else {
        if bank[vn].is_constant() {
            whole = copy_root(bank, ops, whole);
            if !bank[whole].is_constant() {
                return false;
            }
            let mut off = bank[whole].offset().checked_shr(least_byte as u32 * 8).unwrap_or(0);
            off &= calc_mask(bank[vn].size());
            return off == bank[vn].offset();
        }
        return false;
    };
    match ops.code(def) {
        OpCode::CpuiSubpiece => {
            let (Some(tmpvn0), Some(in1)) = (ops.input(def, 0), ops.input(def, 1)) else {
                return false;
            };
            let off = bank[in1].offset() as i32;
            if off != least_byte || bank[tmpvn0].size() != bank[whole].size() {
                return false;
            }
            let mut tmpvn = tmpvn0;
            if tmpvn == whole {
                return true;
            }
            while let Some(src) = copy_source(bank, ops, tmpvn) {
                tmpvn = src;
                if tmpvn == whole {
                    return true;
                }
            }
            false
        }
        OpCode::CpuiMultiequal => {
            recurse += 1;
            if recurse > 1 {
                return false; // Truncate the recursion at maximum depth
            }
            whole = copy_root(bank, ops, whole);
            let Some(big_op) = written_def(bank, whole) else {
                return false;
            };
            if ops.code(big_op) != OpCode::CpuiMultiequal {
                return false;
            }
            let small_op = def;
            if ops.parent_index(big_op) != ops.parent_index(small_op) {
                return false;
            }
            // Recurse search through all branches of the two MULTIEQUALs
            for i in 0..ops.num_input(small_op) {
                let (Some(s_in), Some(b_in)) = (ops.input(small_op, i), ops.input(big_op, i)) else {
                    return false;
                };
                if !find_subpiece_shadow(bank, ops, s_in, least_byte, b_in, recurse) {
                    return false;
                }
            }
            true // All branches were copy shadows
        }
        _ => false,
    }
}

/// Is `vn` formed by a `PIECE` that has `piece` at byte `least_byte` (`findPieceShadow`)? Looks
/// through `COPY`s and through nested `PIECE`s.
pub fn find_piece_shadow(
    bank: &VarnodeBank,
    ops: &impl OpView,
    vn: VarnodeId,
    mut least_byte: i32,
    piece: VarnodeId,
) -> bool {
    let vn = copy_root(bank, ops, vn);
    let Some(def) = written_def(bank, vn) else {
        return false;
    };
    if ops.code(def) != OpCode::CpuiPiece {
        return false;
    }
    let (Some(lo), Some(hi)) = (ops.input(def, 1), ops.input(def, 0)) else {
        return false;
    };
    let mut tmpvn = lo; // Least significant part
    if least_byte >= bank[tmpvn].size() {
        least_byte -= bank[tmpvn].size();
        tmpvn = hi;
    } else if bank[piece].size() + least_byte > bank[tmpvn].size() {
        return false;
    }
    if least_byte == 0 && bank[tmpvn].size() == bank[piece].size() {
        if tmpvn == piece {
            return true;
        }
        while let Some(src) = copy_source(bank, ops, tmpvn) {
            tmpvn = src;
            if tmpvn == piece {
                return true;
            }
        }
        return false;
    }
    // PIECE input is too big, recursively search for another PIECE
    find_piece_shadow(bank, ops, tmpvn, least_byte, piece)
}

/// Is one of `a` and `op2` a partial copy of the other, `rel_off` bytes apart (`partialCopyShadow`)?
///
/// Establishes that either `bigger = CONCAT(smaller, ..)` or `smaller = SUBPIECE(bigger)` with the
/// stated relative offset, looking through `COPY`s.
pub fn partial_copy_shadow(
    bank: &VarnodeBank,
    ops: &impl OpView,
    a: VarnodeId,
    op2: VarnodeId,
    mut rel_off: i32,
    mgr: &AddrSpaceManager,
) -> bool {
    let (vn, op2) = if bank[a].size() < bank[op2].size() {
        (a, op2)
    } else if bank[a].size() > bank[op2].size() {
        rel_off = -rel_off;
        (op2, a)
    } else {
        return false;
    };
    if rel_off < 0 {
        return false; // Not proper containment
    }
    if rel_off + bank[vn].size() > bank[op2].size() {
        return false; // Not proper containment
    }
    let big_endian = mgr.space(bank[a].space()).is_big_endian();
    let least_byte = if big_endian {
        (bank[op2].size() - bank[vn].size()) - rel_off
    } else {
        rel_off
    };
    find_subpiece_shadow(bank, ops, vn, least_byte, op2, 0)
        || find_piece_shadow(bank, ops, op2, least_byte, vn)
}

/// Does `vn1` hold the high part and `vn2` the low part of what was a single value
/// (`contiguous_test`)? Only a pair of `SUBPIECE`s of one whole, the low one at offset 0 and the
/// high one starting right after it, qualifies.
pub fn contiguous_test(bank: &VarnodeBank, ops: &impl OpView, vn1: VarnodeId, vn2: VarnodeId) -> bool {
    if bank[vn1].is_input() || bank[vn2].is_input() {
        return false;
    }
    let (Some(op1), Some(op2)) = (written_def(bank, vn1), written_def(bank, vn2)) else {
        return false;
    };
    if ops.code(op1) != OpCode::CpuiSubpiece || ops.code(op2) != OpCode::CpuiSubpiece {
        return false;
    }
    let (Some(whole1), Some(whole2)) = (ops.input(op1, 0), ops.input(op2, 0)) else {
        return false;
    };
    if whole1 != whole2 {
        return false;
    }
    let (Some(off1), Some(off2)) = (ops.input(op1, 1), ops.input(op2, 1)) else {
        return false;
    };
    if bank[off2].offset() != 0 {
        return false; // Must be least sig
    }
    bank[off1].offset() == bank[vn2].size() as u64 // Must be contiguous
}

/// The whole varnode that `vn1`, which passed [`contiguous_test`], is a piece of
/// (`findContiguousWhole`).
pub fn find_contiguous_whole(bank: &VarnodeBank, ops: &impl OpView, vn1: VarnodeId) -> Option<VarnodeId> {
    let def = written_def(bank, vn1)?;
    if ops.code(def) == OpCode::CpuiSubpiece {
        ops.input(def, 0)
    } else {
        None
    }
}
