//! Comparisons against extremal constants: `RuleLess2Zero`, `RuleLessEqual2Zero` and
//! `RuleSLess2Zero`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, po, size_of, vn};

rule_struct!(
    /// Simplify `INT_LESS` applied to extremal constants (`RuleLess2Zero`):
    ///  - `0 < V  =>  0 != V`
    ///  - `V < 0  =>  false`
    ///  - `ffff < V  =>  false`
    ///  - `V < ffff` =>  V != ffff`
    RuleLess2Zero,
    "less2zero"
);

/// Turn `op` into a `COPY` of the one-byte constant `val`.
fn set_bool_constant(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, val: u64) -> CoreResult<()> {
    d.op_set_opcode(op, OpCode::CpuiCopy);
    d.op_remove_input(&env.view(), op, 1);
    let c = d.new_constant(env, 1, val)?;
    d.op_set_input(env, op, c, 0)
}

impl Rule for RuleLess2Zero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLess]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let lvn = inp(d, op, 0)?;
        let rvn = inp(d, op, 1)?;
        if is_const(d, lvn) {
            if off_of(d, lvn) == 0 {
                d.op_set_opcode(op, OpCode::CpuiIntNotequal); // All values except 0 are true   ->  NOT_EQUAL
                return Ok(1);
            } else if off_of(d, lvn) == calc_mask(size_of(d, lvn)) {
                set_bool_constant(d, env, op, 0)?; // Always false
                return Ok(1);
            }
        } else if is_const(d, rvn) {
            if off_of(d, rvn) == 0 {
                set_bool_constant(d, env, op, 0)?; // Always false
                return Ok(1);
            } else if off_of(d, rvn) == calc_mask(size_of(d, rvn)) {
                // All values except -1 are true -> NOT_EQUAL
                d.op_set_opcode(op, OpCode::CpuiIntNotequal);
                return Ok(1);
            }
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify `INT_LESSEQUAL` applied to extremal constants (`RuleLessEqual2Zero`):
    ///  - `0 <= V  =>  true`
    ///  - `V <= 0  =>  V == 0`
    ///  - `ffff <= V  =>  ffff == V`
    ///  - `V <= ffff` =>  true`
    RuleLessEqual2Zero,
    "lessequal2zero"
);

impl Rule for RuleLessEqual2Zero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLessequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let lvn = inp(d, op, 0)?;
        let rvn = inp(d, op, 1)?;
        if is_const(d, lvn) {
            if off_of(d, lvn) == 0 {
                set_bool_constant(d, env, op, 1)?; // All values => true
                return Ok(1);
            } else if off_of(d, lvn) == calc_mask(size_of(d, lvn)) {
                d.op_set_opcode(op, OpCode::CpuiIntEqual); // No value is true except -1
                return Ok(1);
            }
        } else if is_const(d, rvn) {
            if off_of(d, rvn) == 0 {
                d.op_set_opcode(op, OpCode::CpuiIntEqual); // No value is true except 0
                return Ok(1);
            } else if off_of(d, rvn) == calc_mask(size_of(d, rvn)) {
                set_bool_constant(d, env, op, 1)?; // All values => true
                return Ok(1);
            }
        }
        Ok(0)
    }
}

/// Get the piece containing the sign-bit (`getHiBit`): if the given op pieces together two
/// varnodes only one of which is determining the high bit, return that varnode.
fn get_hi_bit(d: &Funcdata, op: OpId) -> CoreResult<Option<VarnodeId>> {
    let opc = code(d, op);
    if opc != OpCode::CpuiIntAdd && opc != OpCode::CpuiIntOr && opc != OpCode::CpuiIntXor {
        return Ok(None);
    }
    let vn1 = inp(d, op, 0)?;
    let vn2 = inp(d, op, 1)?;
    let mut mask = calc_mask(size_of(d, vn1));
    mask ^= mask >> 1; // Only high-bit is set
    let nzmask1 = vn(d, vn1).nz_mask();
    if nzmask1 != mask && (nzmask1 & mask) != 0 {
        return Ok(None); // If high-bit is set AND some other bit
    }
    let nzmask2 = vn(d, vn2).nz_mask();
    if nzmask2 != mask && (nzmask2 & mask) != 0 {
        return Ok(None);
    }
    if nzmask1 == mask {
        return Ok(Some(vn1));
    }
    if nzmask2 == mask {
        return Ok(Some(vn2));
    }
    Ok(None)
}

rule_struct!(
    /// Simplify `INT_SLESS` applied to 0 or -1 (`RuleSLess2Zero`):
    ///  - `-1 s< SUB(V,hi) => -1 s< V`
    ///  - `SUB(V,hi) s< 0  => V s< 0`
    ///  - `-1 s< ~V     => V s< 0`
    ///  - `~V s< 0      => -1 s< V`
    ///  - `(V & 0xf000) s< 0   =>  V s< 0`
    ///  - `-1 s< (V & 0xf000)  =>  -1 s< V`
    ///  - `CONCAT(V,W) s< 0    =>  V s< 0`
    ///  - `-1 s< CONCAT(V,W)   =>  -1 s> V`
    ///  - `-1 s< (bool << #8*sz-1)   => !bool`
    ///
    /// Note that `0 s< -X => X s< 0` is not valid if X is maximally negative. There is a second set
    /// of forms where one side of the comparison is built out of a high and low piece, where the
    /// high piece determines the sign bit:
    ///  - `-1 s< (hi + lo)  =>  -1 s< hi`
    ///  - `(hi + lo) s< 0   =>  hi s< 0`
    RuleSLess2Zero,
    "sless2zero"
);

impl Rule for RuleSLess2Zero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSless]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let lvn = inp(d, op, 0)?;
        let rvn = inp(d, op, 1)?;

        if is_const(d, lvn) {
            let Some(feed_op) = def_of(d, rvn) else { return Ok(0) };
            if off_of(d, lvn) == calc_mask(size_of(d, lvn)) {
                let feed_code = code(d, feed_op);
                if let Some(hibit) = get_hi_bit(d, feed_op)? {
                    // Test for -1 s<  (hi ^ lo)
                    if is_const(d, hibit) {
                        let c = d.new_constant(env, size_of(d, hibit), off_of(d, hibit))?;
                        d.op_set_input(env, op, c, 1)?;
                    } else {
                        d.op_set_input(env, op, hibit, 1)?;
                    }
                    d.op_set_opcode(op, OpCode::CpuiIntEqual);
                    let z = d.new_constant(env, size_of(d, hibit), 0)?;
                    d.op_set_input(env, op, z, 0)?;
                    return Ok(1);
                } else if feed_code == OpCode::CpuiSubpiece {
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) || size_of(d, avn) > 8 {
                        return Ok(0); // Don't create comparison bigger than 8 bytes
                    }
                    if size_of(d, rvn) + off_of(d, inp(d, feed_op, 1)?) as i32 == size_of(d, avn) {
                        // We have -1 s< SUB( avn, #hi )
                        d.op_set_input(env, op, avn, 1)?;
                        let c = d.new_constant(env, size_of(d, avn), calc_mask(size_of(d, avn)))?;
                        d.op_set_input(env, op, c, 0)?;
                        return Ok(1);
                    }
                } else if feed_code == OpCode::CpuiIntNegate {
                    // We have -1 s< ~avn
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) {
                        return Ok(0);
                    }
                    d.op_set_input(env, op, avn, 0)?;
                    let c = d.new_constant(env, size_of(d, avn), 0)?;
                    d.op_set_input(env, op, c, 1)?;
                    return Ok(1);
                } else if feed_code == OpCode::CpuiIntAnd {
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) || vn(d, rvn).lone_descend().is_none() {
                        return Ok(0);
                    }
                    let mask_vn = inp(d, feed_op, 1)?;
                    if is_const(d, mask_vn) {
                        let mask = super::shr(off_of(d, mask_vn), 8 * size_of(d, avn) as i64 - 1); // Fetch sign-bit
                        if (mask & 1) != 0 {
                            // We have -1 s< avn & 0x8...
                            d.op_set_input(env, op, avn, 1)?;
                            return Ok(1);
                        }
                    }
                } else if feed_code == OpCode::CpuiPiece {
                    // We have -1 s< CONCAT(V,W)
                    let avn = inp(d, feed_op, 0)?; // Most significant piece
                    if is_free(d, avn) {
                        return Ok(0);
                    }
                    d.op_set_input(env, op, avn, 1)?;
                    let c = d.new_constant(env, size_of(d, avn), calc_mask(size_of(d, avn)))?;
                    d.op_set_input(env, op, c, 0)?;
                    return Ok(1);
                } else if feed_code == OpCode::CpuiIntLeft {
                    let coeff = inp(d, feed_op, 1)?;
                    if !is_const(d, coeff) || off_of(d, coeff) != (size_of(d, lvn) * 8 - 1) as u64 {
                        return Ok(0);
                    }
                    let avn = inp(d, feed_op, 0)?;
                    let Some(adef) = def_of(d, avn) else { return Ok(0) };
                    if !po(d, adef).is_bool_output() {
                        return Ok(0);
                    }
                    // We have -1 s< (bool << #8*sz-1)
                    d.op_set_opcode(op, OpCode::CpuiBoolNegate);
                    d.op_remove_input(&env.view(), op, 1);
                    d.op_set_input(env, op, avn, 0)?;
                    return Ok(1);
                }
            }
        } else if is_const(d, rvn) {
            let Some(feed_op) = def_of(d, lvn) else { return Ok(0) };
            if off_of(d, rvn) == 0 {
                let feed_code = code(d, feed_op);
                if let Some(hibit) = get_hi_bit(d, feed_op)? {
                    // Test for (hi ^ lo) s< 0
                    if is_const(d, hibit) {
                        let c = d.new_constant(env, size_of(d, hibit), off_of(d, hibit))?;
                        d.op_set_input(env, op, c, 0)?;
                    } else {
                        d.op_set_input(env, op, hibit, 0)?;
                    }
                    d.op_set_opcode(op, OpCode::CpuiIntNotequal);
                    return Ok(1);
                } else if feed_code == OpCode::CpuiSubpiece {
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) || size_of(d, avn) > 8 {
                        return Ok(0); // Don't create comparison greater than 8 bytes
                    }
                    if size_of(d, lvn) + off_of(d, inp(d, feed_op, 1)?) as i32 == size_of(d, avn) {
                        // We have SUB( avn, #hi ) s< 0
                        d.op_set_input(env, op, avn, 0)?;
                        let c = d.new_constant(env, size_of(d, avn), 0)?;
                        d.op_set_input(env, op, c, 1)?;
                        return Ok(1);
                    }
                } else if feed_code == OpCode::CpuiIntNegate {
                    // We have ~avn s< 0
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) {
                        return Ok(0);
                    }
                    d.op_set_input(env, op, avn, 1)?;
                    let c = d.new_constant(env, size_of(d, avn), calc_mask(size_of(d, avn)))?;
                    d.op_set_input(env, op, c, 0)?;
                    return Ok(1);
                } else if feed_code == OpCode::CpuiIntAnd {
                    let avn = inp(d, feed_op, 0)?;
                    if is_free(d, avn) || vn(d, lvn).lone_descend().is_none() {
                        return Ok(0);
                    }
                    let mask_vn = inp(d, feed_op, 1)?;
                    if is_const(d, mask_vn) {
                        let mask = super::shr(off_of(d, mask_vn), 8 * size_of(d, avn) as i64 - 1); // Fetch sign-bit
                        if (mask & 1) != 0 {
                            // We have avn & 0x8... s< 0
                            d.op_set_input(env, op, avn, 0)?;
                            return Ok(1);
                        }
                    }
                } else if feed_code == OpCode::CpuiPiece {
                    // We have CONCAT(V,W) s< 0
                    let avn = inp(d, feed_op, 0)?; // Most significant piece
                    if is_free(d, avn) {
                        return Ok(0);
                    }
                    d.op_set_input(env, op, avn, 0)?;
                    let c = d.new_constant(env, size_of(d, avn), 0)?;
                    d.op_set_input(env, op, c, 1)?;
                    return Ok(1);
                }
            }
        }
        Ok(0)
    }
}
