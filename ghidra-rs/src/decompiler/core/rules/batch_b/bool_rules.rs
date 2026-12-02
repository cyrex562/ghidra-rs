//! Boolean rules of batch b: `RuleBooleanDedup`, `RuleBooleanNegate`, `RuleBoolZext`,
//! `RuleLogic2Bool`, `RuleCondNegate` and `RuleBoolNegate`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::expression::{BooleanMatch, BooleanMatchResult};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_bool_value, is_const, is_free, off_of, outp, po, readers, size_of, vn};

rule_struct!(
    /// Remove duplicate clauses in boolean expressions (`RuleBooleanDedup`):
    ///  - `(A && B) || (A && C)     =>  A && (B || C)`
    ///  - `(A || B) && (A || C)     =>  A || (B && C)`
    ///  - `(A || B) || (!A && C)    =>  A || (B || C)`
    ///  - `(A && B) && (A && C)     =>  A && (B && C)`
    ///  - `(A || B) || (A || C)     =>  A || (B || C)`
    RuleBooleanDedup,
    "booleandedup"
);

/// Determine if the two boolean varnodes always hold matching values (`isMatch`): `Some(false)` if
/// they are always equal, `Some(true)` if always complements, `None` if uncorrelated.
fn is_match(d: &Funcdata, left: VarnodeId, right: VarnodeId) -> Option<bool> {
    match BooleanMatch::evaluate(left, right, 1, &d.graph.ir.vbank, &d.graph.ir.obank) {
        BooleanMatchResult::Same => Some(false),
        BooleanMatchResult::Complementary => Some(true),
        BooleanMatchResult::Uncorrelated => None,
    }
}

impl Rule for RuleBooleanDedup {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolAnd, OpCode::CpuiBoolOr]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn0 = inp(d, op, 0)?;
        let Some(op0) = def_of(d, vn0) else { return Ok(0) };
        let vn1 = inp(d, op, 1)?;
        let Some(op1) = def_of(d, vn1) else { return Ok(0) };
        let opc0 = code(d, op0);
        if opc0 != OpCode::CpuiBoolAnd && opc0 != OpCode::CpuiBoolOr {
            return Ok(0);
        }
        let opc1 = code(d, op1);
        if opc1 != OpCode::CpuiBoolAnd && opc1 != OpCode::CpuiBoolOr {
            return Ok(0);
        }
        let ins = [inp(d, op0, 0)?, inp(d, op0, 1)?, inp(d, op1, 0)?, inp(d, op1, 1)?];
        if ins.iter().any(|&v| is_free(d, v)) {
            return Ok(0);
        }
        let (left_a, right_a, left_o, right_o, isflipped);
        if let Some(f) = is_match(d, ins[0], ins[2]) {
            (left_a, right_a, left_o, right_o, isflipped) = (ins[0], ins[2], ins[1], ins[3], f);
        } else if let Some(f) = is_match(d, ins[0], ins[3]) {
            (left_a, right_a, left_o, right_o, isflipped) = (ins[0], ins[3], ins[1], ins[2], f);
        } else if let Some(f) = is_match(d, ins[1], ins[2]) {
            (left_a, right_a, left_o, right_o, isflipped) = (ins[1], ins[2], ins[0], ins[3], f);
        } else if let Some(f) = is_match(d, ins[1], ins[3]) {
            (left_a, right_a, left_o, right_o, isflipped) = (ins[1], ins[3], ins[0], ins[2], f);
        } else {
            return Ok(0);
        }
        let central = code(d, op);
        let (final_a, final_opc, bc_opc);
        if isflipped {
            if central == OpCode::CpuiBoolAnd && opc0 == OpCode::CpuiBoolAnd && opc1 == OpCode::CpuiBoolAnd {
                // (A && B) && (!A && C): the whole expression is false
                d.op_set_opcode(op, OpCode::CpuiCopy);
                d.op_remove_input(&env.view(), op, 1);
                let c = d.new_constant(env, 1, 0)?;
                d.op_set_input(env, op, c, 0)?;
                return Ok(1);
            }
            if central == OpCode::CpuiBoolOr && opc0 == OpCode::CpuiBoolOr && opc1 == OpCode::CpuiBoolOr {
                // (A || B) || (!A || C): the whole expression is true
                d.op_set_opcode(op, OpCode::CpuiCopy);
                d.op_remove_input(&env.view(), op, 1);
                let c = d.new_constant(env, 1, 1)?;
                d.op_set_input(env, op, c, 0)?;
                return Ok(1);
            }
            if central == OpCode::CpuiBoolOr && opc0 != opc1 {
                // (A || B) || (!A && C)
                final_a = if opc0 == OpCode::CpuiBoolOr { left_a } else { right_a };
                final_opc = OpCode::CpuiBoolOr;
                bc_opc = OpCode::CpuiBoolOr;
            } else {
                return Ok(0);
            }
        } else if central == opc0 && central == opc1 {
            // (A && B) && (A && C)    or   (A || B) || (A || C)
            final_a = left_a;
            final_opc = central;
            bc_opc = central;
        } else if opc0 == opc1 && central != opc0 {
            // (A && B) || (A && C)    or   (A || B) && (A || C)
            final_a = left_a;
            final_opc = opc0;
            bc_opc = central;
        } else {
            return Ok(0);
        }
        let pc = po(d, op).addr();
        let bc_op = d.new_op(2, pc);
        let tmp = d.new_unique_out(env, 1, bc_op)?;
        d.op_set_opcode(bc_op, bc_opc);
        d.op_set_input(env, bc_op, left_o, 0)?;
        d.op_set_input(env, bc_op, right_o, 1)?;
        d.op_insert_before(bc_op, op)?;
        d.op_set_opcode(op, final_opc);
        d.op_set_input(env, op, final_a, 0)?;
        d.op_set_input(env, op, tmp, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify comparisons with boolean values (`RuleBooleanNegate`): `V == false  =>  !V`,
    /// `V == true  =>  V`. Works with both `INT_EQUAL` and `INT_NOTEQUAL`; both sides of the
    /// comparison must be boolean values.
    RuleBooleanNegate,
    "booleannegate"
);

impl Rule for RuleBooleanNegate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntNotequal, OpCode::CpuiIntEqual]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let opc = code(d, op);
        let constvn = inp(d, op, 1)?;
        let subbool = inp(d, op, 0)?;
        if !is_const(d, constvn) {
            return Ok(0);
        }
        let val = off_of(d, constvn);
        if val != 0 && val != 1 {
            return Ok(0);
        }
        let mut negate = opc == OpCode::CpuiIntNotequal;
        if val == 0 {
            negate = !negate;
        }
        if !is_bool_value(d, env, subbool) {
            return Ok(0);
        }
        d.op_remove_input(&env.view(), op, 1); // Remove second parameter
        d.op_set_input(env, op, subbool, 0)?; // Keep original boolean parameter
        d.op_set_opcode(op, if negate { OpCode::CpuiBoolNegate } else { OpCode::CpuiCopy });
        Ok(1)
    }
}

rule_struct!(
    /// Simplify boolean expressions of the form `zext(V) * -1` (`RuleBoolZext`):
    ///   - `(zext(V) * -1) + 1  =>  zext( !V )`
    ///   - `(zext(V) * -1) == -1  =>  V == true`
    ///   - `(zext(V) * -1) != -1  =>  V != true`
    ///   - `(zext(V) * -1) & (zext(W) * -1)  =>  zext(V && W) * -1`
    ///   - `(zext(V) * -1) | (zext(W) * -1)  =>  zext(V || W) * -1`
    RuleBoolZext,
    "boolzext"
);

impl Rule for RuleBoolZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntZext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let bool_vn1 = inp(d, op, 0)?;
        if !is_bool_value(d, env, bool_vn1) {
            return Ok(0);
        }
        let zout = outp(d, op)?;
        let Some(multop1) = vn(d, zout).lone_descend() else { return Ok(0) };
        if code(d, multop1) != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let m1c = inp(d, multop1, 1)?;
        if !is_const(d, m1c) {
            return Ok(0);
        }
        let coeff = off_of(d, m1c);
        if coeff != calc_mask(size_of(d, m1c)) {
            return Ok(0);
        }
        let m1out = outp(d, multop1)?;
        let size = size_of(d, m1out);

        // If we reached here, we are multiplying an extended boolean by -1
        let Some(actionop) = vn(d, m1out).lone_descend() else { return Ok(0) };
        let opc;
        match code(d, actionop) {
            OpCode::CpuiIntAdd => {
                let a1 = inp(d, actionop, 1)?;
                if !is_const(d, a1) {
                    return Ok(0);
                }
                if off_of(d, a1) == 1 {
                    let pc = po(d, op).addr();
                    let newop = d.new_op(1, pc);
                    d.op_set_opcode(newop, OpCode::CpuiBoolNegate); // Negate the boolean
                    let v = d.new_unique_out(env, 1, newop)?;
                    d.op_set_input(env, newop, bool_vn1, 0)?;
                    d.op_insert_before(newop, op)?;
                    d.op_set_input(env, op, v, 0)?;
                    d.op_remove_input(&env.view(), actionop, 1); // eliminate the INT_ADD operator
                    d.op_set_opcode(actionop, OpCode::CpuiCopy);
                    d.op_set_input(env, actionop, zout, 0)?; // propagate past the INT_MULT operator
                    return Ok(1);
                }
                return Ok(0);
            }
            OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => {
                let a1 = inp(d, actionop, 1)?;
                if !is_const(d, a1) {
                    return Ok(0);
                }
                let mut val = off_of(d, a1);
                // Change comparison of extended boolean to 0 or -1
                // to comparison of unextended boolean to 0 or 1
                if val == coeff {
                    val = 1;
                } else if val != 0 {
                    return Ok(0); // Not comparing with 0 or -1
                }
                d.op_set_input(env, actionop, bool_vn1, 0)?;
                let c = d.new_constant(env, 1, val)?;
                d.op_set_input(env, actionop, c, 1)?;
                return Ok(1);
            }
            OpCode::CpuiIntAnd => opc = OpCode::CpuiBoolAnd,
            OpCode::CpuiIntOr => opc = OpCode::CpuiBoolOr,
            OpCode::CpuiIntXor => opc = OpCode::CpuiBoolXor,
            _ => return Ok(0),
        }

        // Apparently doing logical ops with extended boolean.
        // Check that the other side is also an extended boolean
        let (a0, a1) = (inp(d, actionop, 0)?, inp(d, actionop, 1)?);
        let multop2 = if Some(multop1) == vn(d, a0).def() { vn(d, a1).def() } else { vn(d, a0).def() };
        let Some(multop2) = multop2 else { return Ok(0) };
        if code(d, multop2) != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let m2c = inp(d, multop2, 1)?;
        if !is_const(d, m2c) {
            return Ok(0);
        }
        let coeff = off_of(d, m2c);
        if coeff != calc_mask(size) {
            return Ok(0);
        }
        let m2in = inp(d, multop2, 0)?;
        let Some(zextop2) = vn(d, m2in).def() else { return Ok(0) };
        if code(d, zextop2) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let bool_vn2 = inp(d, zextop2, 0)?;
        if !is_bool_value(d, env, bool_vn2) {
            return Ok(0);
        }

        // Do the boolean calculation on unextended boolean values and then extend the result
        let pc = po(d, actionop).addr();
        let newop = d.new_op(2, pc);
        let newres = d.new_unique_out(env, 1, newop)?;
        d.op_set_opcode(newop, opc);
        d.op_set_input(env, newop, bool_vn1, 0)?;
        d.op_set_input(env, newop, bool_vn2, 1)?;
        d.op_insert_before(newop, actionop)?;

        let newzext = d.new_op(1, pc);
        let newzout = d.new_unique_out(env, size, newzext)?;
        d.op_set_opcode(newzext, OpCode::CpuiIntZext);
        d.op_set_input(env, newzext, newres, 0)?;
        d.op_insert_before(newzext, actionop)?;

        d.op_set_opcode(actionop, OpCode::CpuiIntMult);
        d.op_set_input(env, actionop, newzout, 0)?;
        let c = d.new_constant(env, size, coeff)?;
        d.op_set_input(env, actionop, c, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Convert logical to boolean operations (`RuleLogic2Bool`): `V & W  =>  V && W`,
    /// `V | W  =>  V || W`. Verifies that the inputs to the logical operator are booleans.
    RuleLogic2Bool,
    "logic2bool"
);

impl Rule for RuleLogic2Bool {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd, OpCode::CpuiIntOr, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let bool_vn = inp(d, op, 0)?;
        if !is_bool_value(d, env, bool_vn) {
            return Ok(0);
        }
        let in1 = inp(d, op, 1)?;
        if is_const(d, in1) {
            if off_of(d, in1) > 1 {
                // If one side is a constant 0 or 1, this is boolean
                return Ok(0);
            }
        } else if !is_bool_value(d, env, in1) {
            return Ok(0);
        }
        match code(d, op) {
            OpCode::CpuiIntAnd => d.op_set_opcode(op, OpCode::CpuiBoolAnd),
            OpCode::CpuiIntOr => d.op_set_opcode(op, OpCode::CpuiBoolOr),
            OpCode::CpuiIntXor => d.op_set_opcode(op, OpCode::CpuiBoolXor),
            _ => return Ok(0),
        }
        Ok(1)
    }
}

rule_struct!(
    /// Flip conditions to match structuring cues (`RuleCondNegate`).
    ///
    /// Structuring control-flow introduces a preferred meaning to individual branch directions as
    /// *true* or *false*, but this may conflict with the natural meaning of the boolean calculation
    /// feeding into a `CBRANCH`. This rule introduces a `BOOL_NEGATE` op as necessary to get the
    /// meanings to align.
    RuleCondNegate,
    "condnegate"
);

impl Rule for RuleCondNegate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCbranch]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !po(d, op).is_boolean_flip() {
            return Ok(0);
        }
        if d.op_normalize_flip(env, op)? {
            return Ok(1);
        }
        let v = inp(d, op, 1)?;
        let pc = po(d, op).addr();
        let newop = d.new_op(1, pc);
        d.op_set_opcode(newop, OpCode::CpuiBoolNegate);
        let outvn = d.new_unique_out(env, 1, newop)?; // Flipped version of varnode
        d.op_set_input(env, newop, v, 0)?;
        d.op_set_input(env, op, outvn, 1)?;
        d.op_insert_before(newop, op)?;
        d.op_flip_condition(op); // Flip meaning of condition
        // NOTE fallthru block is still same status
        Ok(1)
    }
}

rule_struct!(
    /// Apply a set of identities involving `BOOL_NEGATE` (`RuleBoolNegate`):
    ///  - `!!V  =>  V`
    ///  - `!(V == W)  =>  V != W`
    ///  - `!(V < W)   =>  W <= V`
    ///  - `!(V <= W)  =>  W < V`
    ///  - `!(V != W)  =>  V == W`
    ///
    /// This supports signed and floating-point variants as well.
    RuleBoolNegate,
    "boolnegate"
);

impl Rule for RuleBoolNegate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolNegate]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = inp(d, op, 0)?;
        let Some(flip_op) = def_of(d, v) else { return Ok(0) };
        let negates = readers(d, v);
        // ALL descendants must be negates
        if negates.iter().any(|&o| code(d, o) != OpCode::CpuiBoolNegate) {
            return Ok(0);
        }
        let fcode = code(d, flip_op);
        let opc = fcode.op_code_flip(); // get_booleanflip
        if opc == OpCode::CpuiMax {
            return Ok(0);
        }
        d.op_set_opcode(flip_op, opc); // Set the negated opcode
        if fcode.get_boolean_flip() {
            // Do we need to reverse the two operands
            d.op_swap_input(&env.view(), flip_op, 0, 1);
        }
        for o in negates {
            d.op_set_opcode(o, OpCode::CpuiCopy); // Remove all the negates
        }
        Ok(1)
    }
}
