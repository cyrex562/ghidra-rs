//! Floating-point rules of batch d: `RuleFloatCast`, `RuleIgnoreNan`, `RuleUnsigned2Float`,
//! `RuleInt2FloatCollapse`, `RuleFloatSign` and `RuleFloatSignCleanup`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::functional_equality;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::typeop::TypeOp;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_float_op, is_free, off_of, outp, po, readers, size_of, vn};

rule_struct!(
    /// Replace `(casttosmall)(casttobig)V` with the identity or with a single cast (`RuleFloatCast`).
    RuleFloatCast,
    "floatcast"
);

impl Rule for RuleFloatCast {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiFloatFloat2float, OpCode::CpuiFloatTrunc]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn1 = inp(d, op, 0)?;
        let Some(castop) = def_of(d, vn1) else { return Ok(0) };
        let opc2 = code(d, castop);
        if opc2 != OpCode::CpuiFloatFloat2float && opc2 != OpCode::CpuiFloatInt2float {
            return Ok(0);
        }
        let opc1 = code(d, op);
        let vn2 = inp(d, castop, 0)?;
        let insize1 = size_of(d, vn1);
        let insize2 = size_of(d, vn2);
        let outsize = size_of(d, outp(d, op)?);

        if is_free(d, vn2) {
            return Ok(0); // Don't propagate free
        }

        if opc2 == OpCode::CpuiFloatFloat2float && opc1 == OpCode::CpuiFloatFloat2float {
            if insize1 > outsize {
                // op is superfluous
                d.op_set_input(env, op, vn2, 0)?;
                if outsize == insize2 {
                    d.op_set_opcode(op, OpCode::CpuiCopy); // We really have the identity
                }
                return Ok(1);
            } else if insize2 < insize1 {
                // Convert two increases -> one combined increase
                d.op_set_input(env, op, vn2, 0)?;
                return Ok(1);
            }
        } else if opc2 == OpCode::CpuiFloatInt2float && opc1 == OpCode::CpuiFloatFloat2float {
            // Convert integer straight into final float size
            d.op_set_input(env, op, vn2, 0)?;
            d.op_set_opcode(op, OpCode::CpuiFloatInt2float);
            return Ok(1);
        } else if opc2 == OpCode::CpuiFloatFloat2float && opc1 == OpCode::CpuiFloatTrunc {
            // Convert float straight into final integer
            d.op_set_input(env, op, vn2, 0)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Remove certain NaN operations by assuming their result is always false (`RuleIgnoreNan`).
    ///
    /// This rule can be configured to remove either all `FLOAT_NAN` operations or only those that
    /// protect floating-point comparisons.
    RuleIgnoreNan,
    "ignorenan"
);

/// Check if the boolean `root` incorporates a floating-point comparison with the value
/// `float_var` (`checkBackForCompare`). The boolean can either be the direct output of a
/// comparison, or a `BOOL_OR` or `BOOL_AND` combining output from the comparison.
fn check_back_for_compare(d: &Funcdata, float_var: VarnodeId, root: VarnodeId) -> CoreResult<bool> {
    let eq = |a: VarnodeId, b: VarnodeId| functional_equality(a, b, &d.graph.ir.vbank, &d.graph.ir.obank);
    let Some(mut def1) = def_of(d, root) else { return Ok(false) };
    if !po(d, def1).is_bool_output() {
        return Ok(false);
    }
    if code(d, def1) == OpCode::CpuiBoolNegate {
        let v = inp(d, def1, 0)?;
        let Some(next) = def_of(d, v) else { return Ok(false) };
        def1 = next;
    }
    if is_float_op(code(d, def1)) {
        if po(d, def1).num_input() != 2 {
            return Ok(false);
        }
        return Ok(eq(float_var, inp(d, def1, 0)?) || eq(float_var, inp(d, def1, 1)?));
    }
    let opc = code(d, def1);
    if opc != OpCode::CpuiBoolAnd && opc != OpCode::CpuiBoolOr {
        return Ok(false);
    }
    for i in 0..2 {
        let v = inp(d, def1, i)?;
        let Some(def2) = def_of(d, v) else { continue };
        if !po(d, def2).is_bool_output() {
            continue;
        }
        if !is_float_op(code(d, def2)) {
            continue;
        }
        if po(d, def2).num_input() != 2 {
            continue;
        }
        if eq(float_var, inp(d, def2, 0)?) || eq(float_var, inp(d, def2, 1)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Is `v` produced by a NaN operation, directly or negated (`isAnotherNan`)?
fn is_another_nan(d: &Funcdata, v: VarnodeId) -> CoreResult<bool> {
    let Some(mut op) = def_of(d, v) else { return Ok(false) };
    if code(d, op) == OpCode::CpuiBoolNegate {
        let inner = inp(d, op, 0)?;
        let Some(next) = def_of(d, inner) else { return Ok(false) };
        op = next;
    }
    Ok(code(d, op) == OpCode::CpuiFloatNan)
}

/// Test if a boolean expression incorporates a floating-point comparison, and remove the NaN
/// data-flow if it does (`testForComparison`).
///
/// `op` takes input from a NaN operation through `slot`. We look for a floating-point comparison
/// (`FLOAT_LESS`, `FLOAT_LESSEQUAL`, `FLOAT_EQUAL`, or `FLOAT_NOTEQUAL`) that is combined with `op`
/// and has the same input varnode as the NaN. The data-flow must be combined either through a
/// `BOOL_OR`, `BOOL_AND`, `INT_EQUAL`, or `INT_NOTEQUAL` operation, or `op` must be a `CBRANCH`
/// that protects immediate control-flow to another `CBRANCH` taking the result of the comparison
/// as input. If a matching comparison is found, the NaN input to `op` is removed, assuming the
/// output of the NaN operation is always false. If a NaN result is combined through a `BOOL_OR`,
/// it must be unmodified, but a NaN result combined through a `BOOL_AND` must be negated.
/// `match_code` is `BOOL_AND` if the NaN result has been negated, `BOOL_OR` if not; `count` is
/// incremented if a comparison is found and the NaN input is removed. Returns the output of `op`
/// if it has an op-code matching `match_code`.
fn test_for_comparison(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    float_var: VarnodeId,
    op: OpId,
    slot: usize,
    match_code: OpCode,
    count: &mut i32,
) -> CoreResult<Option<VarnodeId>> {
    let opc = code(d, op);
    if opc == match_code {
        let v = inp(d, op, 1 - slot)?;
        if check_back_for_compare(d, float_var, v)? {
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, v, 0)?;
            *count += 1;
        } else if is_another_nan(d, v)? {
            return Ok(Some(outp(d, op)?));
        }
    } else if opc == OpCode::CpuiIntEqual || opc == OpCode::CpuiIntNotequal {
        let v = inp(d, op, 1 - slot)?;
        if check_back_for_compare(d, float_var, v)? {
            let c = d.new_constant(env, 1, if match_code == OpCode::CpuiBoolOr { 0 } else { 1 })?;
            d.op_set_input(env, op, c, slot)?;
            *count += 1;
        }
    } else if opc == OpCode::CpuiCbranch {
        let parent = po(d, op).parent().ok_or_else(|| CoreError::low("CBRANCH is not in a block"))?;
        let mut out_dir = if match_code == OpCode::CpuiBoolOr { 0 } else { 1 };
        if po(d, op).is_boolean_flip() {
            out_dir = 1 - out_dir;
        }
        let blocks = &d.graph.blocks;
        let out_branch = blocks[parent].out_block(out_dir);
        let Some(last_op) = blocks.last_op_of(out_branch) else { return Ok(None) };
        if code(d, last_op) == OpCode::CpuiCbranch {
            let other_branch = blocks[parent].out_block(1 - out_dir);
            let reaches_other = (0..blocks[out_branch].size_out()).any(|i| blocks[out_branch].out_block(i) == other_branch);
            if reaches_other && check_back_for_compare(d, float_var, inp(d, last_op, 1)?)? {
                let c = d.new_constant(env, 1, if match_code == OpCode::CpuiBoolOr { 0 } else { 1 })?;
                d.op_set_input(env, op, c, 1)?;
                *count += 1;
            }
        }
    }
    Ok(None)
}

impl Rule for RuleIgnoreNan {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiFloatNan]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if env.arch.nan_ignore_all() {
            // Treat these NaN operation as always returning false (0)
            d.op_set_opcode(op, OpCode::CpuiCopy);
            let zero = d.new_constant(env, 1, 0)?;
            d.op_set_input(env, op, zero, 0)?;
            return Ok(1);
        }
        let float_var = inp(d, op, 0)?;
        if is_free(d, float_var) {
            return Ok(0);
        }
        let out1 = outp(d, op)?;
        let mut count = 0;
        // out1 may be truncated from the readers below as they are edited, so the lists are copied
        for bool_read1 in readers(d, out1) {
            let mut match_code = OpCode::CpuiBoolOr;
            let out2 = if code(d, bool_read1) == OpCode::CpuiBoolNegate {
                match_code = OpCode::CpuiBoolAnd;
                Some(outp(d, bool_read1)?)
            } else {
                let Some(slot) = po(d, bool_read1).get_slot(out1) else { continue };
                test_for_comparison(d, env, float_var, bool_read1, slot, match_code, &mut count)?
            };
            let Some(out2) = out2 else { continue };
            for bool_read2 in readers(d, out2) {
                let Some(slot) = po(d, bool_read2).get_slot(out2) else { continue };
                let Some(out3) = test_for_comparison(d, env, float_var, bool_read2, slot, match_code, &mut count)?
                else {
                    continue;
                };
                for bool_read3 in readers(d, out3) {
                    let Some(slot) = po(d, bool_read3).get_slot(out3) else { continue };
                    test_for_comparison(d, env, float_var, bool_read3, slot, match_code, &mut count)?;
                }
            }
        }
        Ok(i32::from(count > 0))
    }
}

rule_struct!(
    /// Simplify the conversion `T = int2float((X >> 1) | X & #1);  T + T   =>  int2float( zext(X) )`
    /// (`RuleUnsigned2Float`).
    ///
    /// Architectures like x86 can use this sequence to simulate an unsigned integer to
    /// floating-point conversion, when they don't have the conversion in hardware.
    RuleUnsigned2Float,
    "unsigned2float"
);

impl Rule for RuleUnsigned2Float {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiFloatInt2float]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let invn = inp(d, op, 0)?;
        let Some(orop) = def_of(d, invn) else { return Ok(0) };
        if code(d, orop) != OpCode::CpuiIntOr {
            return Ok(0);
        }
        let (Some(def0), Some(def1)) = (def_of(d, inp(d, orop, 0)?), def_of(d, inp(d, orop, 1)?)) else {
            return Ok(0);
        };
        let (shiftop, mut andop) =
            if code(d, def0) != OpCode::CpuiIntRight { (def1, def0) } else { (def0, def1) };
        if code(d, shiftop) != OpCode::CpuiIntRight {
            return Ok(0);
        }
        if !vn(d, inp(d, shiftop, 1)?).constant_match(1) {
            return Ok(0); // Shift to right by 1 exactly to clear high-bit
        }
        let basevn = inp(d, shiftop, 0)?;
        if is_free(d, basevn) {
            return Ok(0);
        }
        if code(d, andop) == OpCode::CpuiIntZext {
            let Some(inner) = def_of(d, inp(d, andop, 0)?) else { return Ok(0) };
            andop = inner;
        }
        if code(d, andop) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        if !vn(d, inp(d, andop, 1)?).constant_match(1) {
            return Ok(0); // Mask off least significant bit
        }
        let mut v = inp(d, andop, 0)?;
        if basevn != v {
            let Some(subop) = def_of(d, v) else { return Ok(0) };
            if code(d, subop) != OpCode::CpuiSubpiece {
                return Ok(0);
            }
            if off_of(d, inp(d, subop, 1)?) != 0 {
                return Ok(0);
            }
            v = inp(d, subop, 0)?;
            if basevn != v {
                return Ok(0);
            }
        }
        let outvn = outp(d, op)?;
        for addop in readers(d, outvn) {
            if code(d, addop) != OpCode::CpuiFloatAdd {
                continue;
            }
            if inp(d, addop, 0)? != outvn {
                continue;
            }
            if inp(d, addop, 1)? != outvn {
                continue;
            }
            let pc = po(d, addop).addr();
            let zextop = d.new_op(1, pc);
            d.op_set_opcode(zextop, OpCode::CpuiIntZext);
            let zextout = d.new_unique_out(env, TypeOp::preferred_zext_size(size_of(d, basevn)), zextop)?;
            d.op_set_opcode(addop, OpCode::CpuiFloatInt2float);
            d.op_remove_input(&env.view(), addop, 1);
            d.op_set_input(env, zextop, basevn, 0)?;
            d.op_set_input(env, addop, zextout, 0)?;
            d.op_insert_before(zextop, addop)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Collapse equivalent `FLOAT_INT2FLOAT` computations along converging data-flow paths
    /// (`RuleInt2FloatCollapse`).
    ///
    /// Look for two code paths with different ways of calculating an unsigned integer to
    /// floating-point conversion, one of which is chosen by examining the most significant bit of
    /// the integer. The two paths can be collapsed into a single `FLOAT_INT2FLOAT` operation.
    RuleInt2FloatCollapse,
    "int2floatcollapse"
);

impl Rule for RuleInt2FloatCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiFloatInt2float]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let Some(zextop) = def_of(d, inp(d, op, 0)?) else { return Ok(0) };
        if code(d, zextop) != OpCode::CpuiIntZext {
            return Ok(0); // Original FLOAT_INT2FLOAT must be unsigned form
        }
        let basevn = inp(d, zextop, 0)?;
        if is_free(d, basevn) {
            return Ok(0);
        }
        let out = outp(d, op)?;
        let Some(multiop) = vn(d, out).lone_descend() else { return Ok(0) };
        if code(d, multiop) != OpCode::CpuiMultiequal {
            return Ok(0); // Output comes together with 1 other flow
        }
        if po(d, multiop).num_input() != 2 {
            return Ok(0);
        }
        let Some(slot) = po(d, multiop).get_slot(out) else { return Ok(0) };
        let otherout = inp(d, multiop, 1 - slot)?;
        let Some(op2) = def_of(d, otherout) else { return Ok(0) };
        if code(d, op2) != OpCode::CpuiFloatInt2float {
            return Ok(0); // The other flow must be a signed FLOAT_INT2FLOAT
        }
        if basevn != inp(d, op2, 0)? {
            return Ok(0); // taking the same input
        }
        let outbl = po(d, multiop).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        // Control path to unsigned conversion
        let Some((cond, dir2unsigned)) = d.graph.blocks.find_condition(outbl, slot, outbl, 1 - slot) else {
            return Ok(0);
        };
        let Some(cbranch) = d.graph.blocks.last_op_of(cond) else { return Ok(0) };
        if code(d, cbranch) != OpCode::CpuiCbranch {
            return Ok(0);
        }
        let Some(compare) = def_of(d, inp(d, cbranch, 1)?) else { return Ok(0) };
        if po(d, cbranch).is_boolean_flip() {
            return Ok(0);
        }
        if code(d, compare) != OpCode::CpuiIntSless {
            return Ok(0);
        }
        if vn(d, inp(d, compare, 1)?).constant_match(0) {
            // If condition is (basevn < 0)
            if inp(d, compare, 0)? != basevn {
                return Ok(0);
            }
            if dir2unsigned != 1 {
                return Ok(0); // True branch must be the unsigned FLOAT_INT2FLOAT
            }
        } else if vn(d, inp(d, compare, 0)?).constant_match(calc_mask(size_of(d, basevn))) {
            // If condition is (-1 < basevn)
            if inp(d, compare, 1)? != basevn {
                return Ok(0);
            }
            if dir2unsigned == 1 {
                return Ok(0); // True branch must be to signed FLOAT_INT2FLOAT
            }
        } else {
            return Ok(0);
        }
        d.op_uninsert(multiop)?;
        d.op_set_opcode(multiop, OpCode::CpuiFloatInt2float); // Redefine the MULTIEQUAL as unsigned FLOAT_INT2FLOAT
        d.op_remove_input(&env.view(), multiop, 0);
        let pc = po(d, multiop).addr();
        let newzext = d.new_op(1, pc);
        d.op_set_opcode(newzext, OpCode::CpuiIntZext);
        let newout = d.new_unique_out(env, TypeOp::preferred_zext_size(size_of(d, basevn)), newzext)?;
        d.op_set_input(env, newzext, basevn, 0)?;
        d.op_set_input(env, multiop, newout, 0)?;
        d.op_insert_begin(multiop, outbl)?; // Reinsert modified MULTIEQUAL after any other MULTIEQUAL
        d.op_insert_before(newzext, multiop)?;
        Ok(1)
    }
}

/// The floating-point operation that the sign-bit manipulation `op` is equivalent to
/// (`TypeOp::floatSignManipulation`), `CpuiMax` if it is not one.
fn float_sign(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<OpCode> {
    let cx = d.op_context(env);
    TypeOp::float_sign_manipulation(&cx, op)
}

rule_struct!(
    /// Convert floating-point sign bit manipulation into `FLOAT_ABS` or `FLOAT_NEG` (`RuleFloatSign`):
    /// `x & 0x7fffffff  =>  ABS(f)` and `x ^ 0x80000000  =>  -f`.
    ///
    /// A varnode is determined to be floating-point by participation in other floating-point
    /// operations, not based on the data-type of the varnode.
    RuleFloatSign,
    "floatsign"
);

impl Rule for RuleFloatSign {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![
            OpCode::CpuiFloatEqual,
            OpCode::CpuiFloatNotequal,
            OpCode::CpuiFloatLess,
            OpCode::CpuiFloatLessequal,
            OpCode::CpuiFloatNan,
            OpCode::CpuiFloatAdd,
            OpCode::CpuiFloatDiv,
            OpCode::CpuiFloatMult,
            OpCode::CpuiFloatSub,
            OpCode::CpuiFloatNeg,
            OpCode::CpuiFloatAbs,
            OpCode::CpuiFloatSqrt,
            OpCode::CpuiFloatFloat2float,
            OpCode::CpuiFloatCeil,
            OpCode::CpuiFloatFloor,
            OpCode::CpuiFloatRound,
            OpCode::CpuiFloatInt2float,
            OpCode::CpuiFloatTrunc,
        ]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut res = 0;
        let opc = code(d, op);
        if opc != OpCode::CpuiFloatInt2float {
            for slot in 0..2 {
                if slot == 1 && po(d, op).num_input() != 2 {
                    break;
                }
                let v = inp(d, op, slot)?;
                if let Some(sign_op) = def_of(d, v) {
                    let res_code = float_sign(d, env, sign_op)?;
                    if res_code != OpCode::CpuiMax {
                        d.op_remove_input(&env.view(), sign_op, 1);
                        d.op_set_opcode(sign_op, res_code);
                        res = 1;
                    }
                }
            }
        }
        if po(d, op).is_bool_output() || opc == OpCode::CpuiFloatTrunc {
            return Ok(res);
        }
        let outvn = outp(d, op)?;
        for read_op in readers(d, outvn) {
            let res_code = float_sign(d, env, read_op)?;
            if res_code != OpCode::CpuiMax {
                d.op_remove_input(&env.view(), read_op, 1);
                d.op_set_opcode(read_op, res_code);
                res = 1;
            }
        }
        Ok(res)
    }
}

rule_struct!(
    /// Convert floating-point sign bit manipulation into `FLOAT_ABS` or `FLOAT_NEG`
    /// (`RuleFloatSignCleanup`).
    ///
    /// A varnode is determined to be floating-point by examining its data-type.
    RuleFloatSignCleanup,
    "floatsigncleanup"
);

impl Rule for RuleFloatSignCleanup {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out_ty = vn(d, outp(d, op)?).ty();
        if env.types.get(out_ty).metatype() != Metatype::Float {
            return Ok(0);
        }
        let opc = float_sign(d, env, op)?;
        if opc == OpCode::CpuiMax {
            return Ok(0);
        }
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_opcode(op, opc);
        Ok(1)
    }
}
