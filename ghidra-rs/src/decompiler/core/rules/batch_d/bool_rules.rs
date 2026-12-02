//! Boolean and comparison rules of batch d: `RuleNegateNegate`, `RuleConditionalMove`,
//! `RuleThreeWayCompare`, `RulePopcountBoolXor`, `RuleXorSwap`, `RuleLzcountShiftBool` and
//! `RuleOrCompare`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, leastsigbit_set, mostsigbit_set, popcount};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{CloneBlockOps, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::pcode_op_flags as of;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, shr, size_of, vn};

rule_struct!(
    /// Simplify `INT_NEGATE` chains (`RuleNegateNegate`): `~~V  =>  V`.
    RuleNegateNegate,
    "negatenegate"
);

impl Rule for RuleNegateNegate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntNegate]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn1 = inp(d, op, 0)?;
        let Some(neg2) = def_of(d, vn1) else { return Ok(0) };
        if code(d, neg2) != OpCode::CpuiIntNegate {
            return Ok(0);
        }
        let vn2 = inp(d, neg2, 0)?;
        if is_free(d, vn2) {
            return Ok(0);
        }
        d.op_set_input(env, op, vn2, 0)?;
        d.op_set_opcode(op, OpCode::CpuiCopy);
        Ok(1)
    }
}

rule_struct!(
    /// Simplify various conditional move situations (`RuleConditionalMove`).
    ///
    /// The simplest situation is when the code looks like
    /// ```text
    /// if (boolcond)
    ///   res0 = 1;
    /// else
    ///   res1 = 0;
    /// res = ? res0 : res1
    /// ```
    /// which gets simplified to `res = zext(boolcond)`. The other major variation looks like
    /// ```text
    /// if (boolcond)
    ///    res0 = boolcond;
    /// else
    ///    res1 = differentcond;
    /// res = ? res0 : res1
    /// ```
    /// which gets simplified to `res = boolcond || differentcond`.
    RuleConditionalMove,
    "conditionalmove"
);

/// Check if `v`, an input to a `MULTIEQUAL`, is a boolean value and return the root of the
/// expression (`checkBoolean`).
fn check_boolean(d: &Funcdata, v: VarnodeId) -> CoreResult<Option<VarnodeId>> {
    let Some(op) = def_of(d, v) else { return Ok(None) };
    if po(d, op).is_bool_output() {
        return Ok(Some(v));
    }
    if code(d, op) == OpCode::CpuiCopy {
        let c = inp(d, op, 0)?;
        if is_const(d, c) && (off_of(d, c) & !1u64) == 0 {
            return Ok(Some(c));
        }
    }
    Ok(None)
}

/// Determine if the expression rooted at `v` can be propagated out of the condition
/// (`gatherExpression`). The ops of the expression contained in the conditional branch `branch`
/// are collected in `ops`, to be pulled out later (by duplication).
fn gather_expression(
    d: &Funcdata,
    v: VarnodeId,
    ops: &mut Vec<OpId>,
    root: BlockId,
    branch: BlockId,
) -> CoreResult<bool> {
    if is_const(d, v) {
        return Ok(true); // Constants can always be propagated
    }
    if is_free(d, v) {
        return Ok(false);
    }
    if vn(d, v).is_addr_tied() {
        return Ok(false);
    }
    if root == branch {
        return Ok(true); // Can always propagate if there is no branch
    }
    let Some(def) = def_of(d, v) else { return Ok(true) };
    if po(d, def).parent() != Some(branch) {
        return Ok(true); // Can propagate if value formed before branch
    }
    ops.push(def);
    let mut pos = 0;
    while pos < ops.len() {
        let op = ops[pos];
        pos += 1;
        if po(d, op).eval_type() == of::SPECIAL {
            return Ok(false);
        }
        for i in 0..po(d, op).num_input() {
            let in0 = inp(d, op, i)?;
            if is_free(d, in0) && !is_const(d, in0) {
                return Ok(false);
            }
            if let Some(in_def) = def_of(d, in0) {
                if po(d, in_def).parent() == Some(branch) {
                    if vn(d, in0).is_addr_tied() {
                        return Ok(false); // Don't pull out results that can be indirectly addressed
                    }
                    if vn(d, in0).lone_descend() != Some(op) {
                        return Ok(false); // Don't pull out results with more than one use
                    }
                    if ops.len() >= 4 {
                        return Ok(false);
                    }
                    ops.push(in_def);
                }
            }
        }
    }
    Ok(true)
}

/// Construct the boolean expression after the merge (`constructBool`): reuse `v` or reproduce the
/// expression `ops` before `insertop`, so that it does not depend on data in the branch.
fn construct_bool(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    v: VarnodeId,
    insertop: OpId,
    ops: &mut [OpId],
) -> CoreResult<VarnodeId> {
    if ops.is_empty() {
        return Ok(v);
    }
    ops.sort_by_key(|&o| po(d, o).order());
    let mut cloner = CloneBlockOps::new();
    cloner.clone_expression(d, env, ops, insertop)
}

impl Rule for RuleConditionalMove {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiMultiequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if po(d, op).num_input() != 2 {
            return Ok(0); // MULTIEQUAL must have exactly 2 inputs
        }
        let Some(bool0) = check_boolean(d, inp(d, op, 0)?)? else { return Ok(0) };
        let Some(bool1) = check_boolean(d, inp(d, op, 1)?)? else { return Ok(0) };

        // Look for the situation
        //               inblock0
        //             /         |
        // rootblock ->            bb
        //             |         /
        //               inblock1
        //
        // Either inblock0 or inblock1 can be empty
        let bb = po(d, op).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        let blocks = &d.graph.blocks;
        let inblock0 = blocks[bb].in_block(0);
        let rootblock0 = if blocks[inblock0].size_out() == 1 {
            if blocks[inblock0].size_in() != 1 {
                return Ok(0);
            }
            blocks[inblock0].in_block(0)
        } else {
            inblock0
        };
        let inblock1 = blocks[bb].in_block(1);
        let rootblock1 = if blocks[inblock1].size_out() == 1 {
            if blocks[inblock1].size_in() != 1 {
                return Ok(0);
            }
            blocks[inblock1].in_block(0)
        } else {
            inblock1
        };
        if rootblock0 != rootblock1 {
            return Ok(0);
        }

        // rootblock must end in CBRANCH, which gives the boolean for the conditional move
        let Some(cbranch) = blocks.last_op_of(rootblock0) else { return Ok(0) };
        if code(d, cbranch) != OpCode::CpuiCbranch {
            return Ok(0);
        }

        let mut op_list0 = Vec::new();
        if !gather_expression(d, bool0, &mut op_list0, rootblock0, inblock0)? {
            return Ok(0);
        }
        let mut op_list1 = Vec::new();
        if !gather_expression(d, bool1, &mut op_list1, rootblock0, inblock1)? {
            return Ok(0);
        }

        let mut path0_is_true = if rootblock0 != inblock0 {
            blocks[rootblock0].true_out() == inblock0
        } else {
            blocks[rootblock0].true_out() != inblock1
        };
        if po(d, cbranch).is_boolean_flip() {
            path0_is_true = !path0_is_true;
        }

        if !is_const(d, bool0) && !is_const(d, bool1) {
            if inblock0 == rootblock0 {
                let boolvn = inp(d, cbranch, 1)?;
                let mut andorselect = path0_is_true;
                // Force 0 branch to either be boolvn OR !boolvn
                if boolvn != inp(d, op, 0)? {
                    let Some(negop) = def_of(d, boolvn) else { return Ok(0) };
                    if code(d, negop) != OpCode::CpuiBoolNegate {
                        return Ok(0);
                    }
                    if inp(d, negop, 0)? != inp(d, op, 0)? {
                        return Ok(0);
                    }
                    andorselect = !andorselect;
                }
                let opc = if andorselect { OpCode::CpuiBoolOr } else { OpCode::CpuiBoolAnd };
                d.op_uninsert(op)?;
                d.op_set_opcode(op, opc);
                d.op_insert_begin(op, bb)?;
                let firstvn = construct_bool(d, env, bool0, op, &mut op_list0)?;
                let secondvn = construct_bool(d, env, bool1, op, &mut op_list1)?;
                d.op_set_input(env, op, firstvn, 0)?;
                d.op_set_input(env, op, secondvn, 1)?;
                return Ok(1);
            } else if inblock1 == rootblock0 {
                let boolvn = inp(d, cbranch, 1)?;
                let mut andorselect = !path0_is_true;
                // Force 1 branch to either be boolvn OR !boolvn
                if boolvn != inp(d, op, 1)? {
                    let Some(negop) = def_of(d, boolvn) else { return Ok(0) };
                    if code(d, negop) != OpCode::CpuiBoolNegate {
                        return Ok(0);
                    }
                    if inp(d, negop, 0)? != inp(d, op, 1)? {
                        return Ok(0);
                    }
                    andorselect = !andorselect;
                }
                d.op_uninsert(op)?;
                let opc = if andorselect { OpCode::CpuiBoolOr } else { OpCode::CpuiBoolAnd };
                d.op_set_opcode(op, opc);
                d.op_insert_begin(op, bb)?;
                let firstvn = construct_bool(d, env, bool1, op, &mut op_list1)?;
                let secondvn = construct_bool(d, env, bool0, op, &mut op_list0)?;
                d.op_set_input(env, op, firstvn, 0)?;
                d.op_set_input(env, op, secondvn, 1)?;
                return Ok(1);
            }
            return Ok(0);
        }

        // Below here some change is being made
        d.op_uninsert(op)?; // Changing from MULTIEQUAL, this should be reinserted
        let sz = size_of(d, outp(d, op)?);
        if is_const(d, bool0) && is_const(d, bool1) {
            if off_of(d, bool0) == off_of(d, bool1) {
                d.op_remove_input(&env.view(), op, 1);
                d.op_set_opcode(op, OpCode::CpuiCopy);
                let c = d.new_constant(env, sz, off_of(d, bool0))?;
                d.op_set_input(env, op, c, 0)?;
                d.op_insert_begin(op, bb)?;
            } else {
                d.op_remove_input(&env.view(), op, 1);
                let mut boolvn = inp(d, cbranch, 1)?;
                let needcomplement = (off_of(d, bool0) == 0) == path0_is_true;
                if sz == 1 {
                    if needcomplement {
                        d.op_set_opcode(op, OpCode::CpuiBoolNegate);
                    } else {
                        d.op_set_opcode(op, OpCode::CpuiCopy);
                    }
                    d.op_insert_begin(op, bb)?;
                    d.op_set_input(env, op, boolvn, 0)?;
                } else {
                    d.op_set_opcode(op, OpCode::CpuiIntZext);
                    d.op_insert_begin(op, bb)?;
                    if needcomplement {
                        boolvn = d.op_bool_negate(env, boolvn, op, false)?;
                    }
                    d.op_set_input(env, op, boolvn, 0)?;
                }
            }
        } else if is_const(d, bool0) {
            let needcomplement = path0_is_true != (off_of(d, bool0) != 0);
            let opc = if off_of(d, bool0) != 0 { OpCode::CpuiBoolOr } else { OpCode::CpuiBoolAnd };
            d.op_set_opcode(op, opc);
            d.op_insert_begin(op, bb)?;
            let mut boolvn = inp(d, cbranch, 1)?;
            if needcomplement {
                boolvn = d.op_bool_negate(env, boolvn, op, false)?;
            }
            let body1 = construct_bool(d, env, bool1, op, &mut op_list1)?;
            d.op_set_input(env, op, boolvn, 0)?;
            d.op_set_input(env, op, body1, 1)?;
        } else {
            // bool1 must be constant
            let needcomplement = path0_is_true == (off_of(d, bool1) != 0);
            let opc = if off_of(d, bool1) != 0 { OpCode::CpuiBoolOr } else { OpCode::CpuiBoolAnd };
            d.op_set_opcode(op, opc);
            d.op_insert_begin(op, bb)?;
            let mut boolvn = inp(d, cbranch, 1)?;
            if needcomplement {
                boolvn = d.op_bool_negate(env, boolvn, op, false)?;
            }
            let body0 = construct_bool(d, env, bool0, op, &mut op_list0)?;
            d.op_set_input(env, op, boolvn, 0)?;
            d.op_set_input(env, op, body0, 1)?;
        }
        Ok(1)
    }
}

rule_struct!(
    /// Simplify expressions involving *three-way comparisons* (`RuleThreeWayCompare`).
    ///
    /// A three-way comparison is the expression `X = zext( V < W ) + ZEXT( V <= W ) - 1` in some
    /// permutation. This gives the result (-1, 0, or 1) depending on whether V is less-than,
    /// equal, or greater-than W. This rule looks for secondary comparisons of the three-way, such
    /// as `X < 1`, which simplifies to `V <= W`.
    RuleThreeWayCompare,
    "threewaycompare"
);

/// The `LESSEQUAL` form of the less-than op-code `opc` (`(OpCode)(lessform+1)`).
fn less_equal_form(opc: OpCode) -> CoreResult<OpCode> {
    match opc {
        OpCode::CpuiIntLess => Ok(OpCode::CpuiIntLessequal),
        OpCode::CpuiIntSless => Ok(OpCode::CpuiIntSlessequal),
        OpCode::CpuiFloatLess => Ok(OpCode::CpuiFloatLessequal),
        _ => Err(CoreError::low("Three-way comparison is not a less-than form")),
    }
}

/// Make sure the comparisons of `zext(V < W) + zext(X <= Y)` match, i.e. V matches X and W
/// matches Y, taking into account that the `LESSEQUAL` may have been converted to a `LESS`
/// (`testCompareEquivalence`). Returns 0 if the configuration is correct, 1 if it is correct but
/// the roles of `lessop` and `lessequalop` must be swapped, -1 if it is not a three-way.
fn test_compare_equivalence(d: &Funcdata, lessop: OpId, lessequalop: OpId) -> CoreResult<i32> {
    let mut two_less_than;
    match code(d, lessop) {
        OpCode::CpuiIntLess => {
            // Make sure second zext is matching lessequal
            match code(d, lessequalop) {
                OpCode::CpuiIntLessequal => two_less_than = false,
                OpCode::CpuiIntLess => two_less_than = true,
                _ => return Ok(-1),
            }
        }
        OpCode::CpuiIntSless => match code(d, lessequalop) {
            OpCode::CpuiIntSlessequal => two_less_than = false,
            OpCode::CpuiIntSless => two_less_than = true,
            _ => return Ok(-1),
        },
        OpCode::CpuiFloatLess => {
            if code(d, lessequalop) == OpCode::CpuiFloatLessequal {
                two_less_than = false;
            } else {
                return Ok(-1); // No partial form for floating-point comparison
            }
        }
        _ => return Ok(-1),
    }
    let a1 = inp(d, lessop, 0)?;
    let a2 = inp(d, lessequalop, 0)?;
    let b1 = inp(d, lessop, 1)?;
    let b2 = inp(d, lessequalop, 1)?;
    let mut res = 0;
    if a1 != a2 {
        // Make sure a1 and a2 are equivalent
        if !is_const(d, a1) || !is_const(d, a2) {
            return Ok(-1);
        }
        if off_of(d, a1) != off_of(d, a2) && two_less_than {
            if off_of(d, a2).wrapping_add(1) == off_of(d, a1) {
                two_less_than = false; // lessequalop is LESSTHAN, equivalent to LESSEQUAL
            } else if off_of(d, a1).wrapping_add(1) == off_of(d, a2) {
                two_less_than = false; // lessop is LESSTHAN, equivalent to LESSEQUAL
                res = 1; // we need to swap
            } else {
                return Ok(-1);
            }
        }
    }
    if b1 != b2 {
        // Make sure b1 and b2 are equivalent
        if !is_const(d, b1) || !is_const(d, b2) {
            return Ok(-1);
        }
        // The C++ `else return -1` belongs to this test, not to a test of the constants' being unequal
        if off_of(d, b1) != off_of(d, b2) && two_less_than {
            if off_of(d, b1).wrapping_add(1) == off_of(d, b2) {
                two_less_than = false;
            } else if off_of(d, b2).wrapping_add(1) == off_of(d, b1) {
                two_less_than = false;
                res = 1; // we need to swap
            }
        } else {
            return Ok(-1);
        }
    }
    if two_less_than {
        return Ok(-1); // Did not compensate for two LESSTHANs with differing constants
    }
    Ok(res)
}

/// Is `v` a constant equal to `-1` (the mask of its size)?
fn is_minus_one(d: &Funcdata, v: VarnodeId) -> bool {
    off_of(d, v) == calc_mask(size_of(d, v))
}

/// Detect a three-way calculation rooted at the `INT_ADD` `op` (`detectThreeWay`):
/// `zext( V < W ) + zext( V <= W ) - 1` in some permutation, the comparisons signed, unsigned or
/// floating-point. Returns the less-than op and whether only a partial form was found.
fn detect_three_way(d: &Funcdata, op: OpId) -> CoreResult<Option<(OpId, bool)>> {
    let mut is_partial = false;
    let vn2 = inp(d, op, 1)?;
    let (zext1, zext2);
    if is_const(d, vn2) {
        // Form 1 :  (z + z) - 1
        if !is_minus_one(d, vn2) {
            return Ok(None); // Match the -1
        }
        let Some(addop) = def_of(d, inp(d, op, 0)?) else { return Ok(None) };
        if code(d, addop) != OpCode::CpuiIntAdd {
            return Ok(None); // Match the add
        }
        let Some(z1) = def_of(d, inp(d, addop, 0)?) else { return Ok(None) };
        if code(d, z1) != OpCode::CpuiIntZext {
            return Ok(None); // Match the first zext
        }
        let Some(z2) = def_of(d, inp(d, addop, 1)?) else { return Ok(None) };
        if code(d, z2) != OpCode::CpuiIntZext {
            return Ok(None); // Match the second zext
        }
        (zext1, zext2) = (z1, z2);
    } else if let Some(tmpop) = def_of(d, vn2) {
        if code(d, tmpop) == OpCode::CpuiIntZext {
            // Form 2 : (z - 1) + z
            zext2 = tmpop; // Second zext is already matched
            let Some(addop) = def_of(d, inp(d, op, 0)?) else { return Ok(None) };
            if code(d, addop) != OpCode::CpuiIntAdd {
                // Partial form:  (z + z)
                zext1 = addop;
                if code(d, zext1) != OpCode::CpuiIntZext {
                    return Ok(None); // Match the first zext
                }
                is_partial = true;
            } else {
                let tmpvn = inp(d, addop, 1)?;
                if !is_const(d, tmpvn) || !is_minus_one(d, tmpvn) {
                    return Ok(None); // Match the -1
                }
                let Some(z1) = def_of(d, inp(d, addop, 0)?) else { return Ok(None) };
                if code(d, z1) != OpCode::CpuiIntZext {
                    return Ok(None); // Match the first zext
                }
                zext1 = z1;
            }
        } else if code(d, tmpop) == OpCode::CpuiIntAdd {
            // Form 3 : z + (z - 1)
            let addop = tmpop; // Matched the add
            let Some(z1) = def_of(d, inp(d, op, 0)?) else { return Ok(None) };
            if code(d, z1) != OpCode::CpuiIntZext {
                return Ok(None); // Match the first zext
            }
            let tmpvn = inp(d, addop, 1)?;
            if !is_const(d, tmpvn) || !is_minus_one(d, tmpvn) {
                return Ok(None); // Match the -1
            }
            let Some(z2) = def_of(d, inp(d, addop, 0)?) else { return Ok(None) };
            if code(d, z2) != OpCode::CpuiIntZext {
                return Ok(None); // Match the second zext
            }
            (zext1, zext2) = (z1, z2);
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    }
    let Some(mut lessop) = def_of(d, inp(d, zext1, 0)?) else { return Ok(None) };
    let Some(mut lessequalop) = def_of(d, inp(d, zext2, 0)?) else { return Ok(None) };
    let opc = code(d, lessop);
    if opc != OpCode::CpuiIntLess && opc != OpCode::CpuiIntSless && opc != OpCode::CpuiFloatLess {
        // Make sure first zext is less
        std::mem::swap(&mut lessop, &mut lessequalop);
    }
    let form = test_compare_equivalence(d, lessop, lessequalop)?;
    if form < 0 {
        return Ok(None);
    }
    if form == 1 {
        std::mem::swap(&mut lessop, &mut lessequalop);
    }
    Ok(Some((lessop, is_partial)))
}

impl Rule for RuleThreeWayCompare {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSless, OpCode::CpuiIntSlessequal, OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut const_slot = 0;
        let mut tmpvn = inp(d, op, const_slot)?;
        if !is_const(d, tmpvn) {
            // One of the two inputs must be a constant
            const_slot = 1;
            tmpvn = inp(d, op, const_slot)?;
            if !is_const(d, tmpvn) {
                return Ok(0);
            }
        }
        let val = off_of(d, tmpvn); // Encode const value (-1, 0, 1, 2) as highest 3 bits of form (000, 001, 010, 011)
        let mut form: i32 = if val <= 2 {
            val as i32 + 1
        } else if val == calc_mask(size_of(d, tmpvn)) {
            0
        } else {
            return Ok(0);
        };

        let other = inp(d, op, 1 - const_slot)?;
        let Some(add_op) = def_of(d, other) else { return Ok(0) };
        if code(d, add_op) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let Some((lessop, is_partial)) = detect_three_way(d, add_op)? else { return Ok(0) };
        if is_partial {
            // Only found a partial three-way
            if form == 0 {
                return Ok(0); // -1 const value is now out of range
            }
            form -= 1; // Subtract 1 (from both sides of equation) to complete the three-way form
        }
        form <<= 1;
        if const_slot == 1 {
            // Encode const position (0 or 1) as next bit
            form += 1;
        }
        let mut lessform = code(d, lessop); // Either INT_LESS, INT_SLESS, or FLOAT_LESS
        form <<= 2;
        match code(d, op) {
            OpCode::CpuiIntSlessequal => form += 1,
            OpCode::CpuiIntEqual => form += 2,
            OpCode::CpuiIntNotequal => form += 3,
            _ => {}
        }
        // Encode base op (SLESS, SLESSEQUAL, EQUAL, NOTEQUAL) as final 2 bits

        let bvn = inp(d, lessop, 0)?; // First parameter to LESSTHAN is second parameter to cmp3way function
        let avn = inp(d, lessop, 1)?; // Second parameter to LESSTHAN is first parameter to cmp3way function
        if !is_const(d, avn) && is_free(d, avn) {
            return Ok(0);
        }
        if !is_const(d, bvn) && is_free(d, bvn) {
            return Ok(0);
        }
        match form {
            1 | 21 => {
                // -1  s<= threeway   =>   always true;  threeway  s<=  1   =>   always true
                d.op_set_opcode(op, OpCode::CpuiIntEqual);
                let z = d.new_constant(env, 1, 0)?;
                d.op_set_input(env, op, z, 0)?;
                let z = d.new_constant(env, 1, 0)?;
                d.op_set_input(env, op, z, 1)?;
            }
            4 | 16 => {
                // threeway  s<  -1   =>   always false;  1  s<  threeway   =>   always false
                d.op_set_opcode(op, OpCode::CpuiIntNotequal);
                let z = d.new_constant(env, 1, 0)?;
                d.op_set_input(env, op, z, 0)?;
                let z = d.new_constant(env, 1, 0)?;
                d.op_set_input(env, op, z, 1)?;
            }
            2 | 5 | 6 | 12 => {
                // -1  ==  threeway, threeway  s<= -1, threeway  ==  -1, threeway  s<   0   =>   a < b
                d.op_set_opcode(op, lessform);
                d.op_set_input(env, op, avn, 0)?;
                d.op_set_input(env, op, bvn, 1)?;
            }
            13 | 19 | 20 | 23 => {
                // threeway  s<=  0, 1  !=  threeway, threeway  s<   1, threeway  !=   1   =>   a <= b
                d.op_set_opcode(op, less_equal_form(lessform)?);
                d.op_set_input(env, op, avn, 0)?;
                d.op_set_input(env, op, bvn, 1)?;
            }
            8 | 17 | 18 | 22 => {
                // 0  s<  threeway, 1  s<= threeway, 1  ==  threeway, threeway  ==   1   =>   a > b
                d.op_set_opcode(op, lessform);
                d.op_set_input(env, op, bvn, 0)?;
                d.op_set_input(env, op, avn, 1)?;
            }
            0 | 3 | 7 | 9 => {
                // -1  s<  threeway, -1  !=  threeway, threeway  !=  -1, 0  s<= threeway   =>   a >= b
                d.op_set_opcode(op, less_equal_form(lessform)?);
                d.op_set_input(env, op, bvn, 0)?;
                d.op_set_input(env, op, avn, 1)?;
            }
            10 | 14 => {
                // 0  ==  threeway, threeway  ==   0   =>   a == b
                // Choose the right equal form
                lessform =
                    if lessform == OpCode::CpuiFloatLess { OpCode::CpuiFloatEqual } else { OpCode::CpuiIntEqual };
                d.op_set_opcode(op, lessform);
                d.op_set_input(env, op, avn, 0)?;
                d.op_set_input(env, op, bvn, 1)?;
            }
            11 | 15 => {
                // 0  !=  threeway, threeway  !=   0   =>   a != b
                // Choose the right notequal form
                lessform = if lessform == OpCode::CpuiFloatLess {
                    OpCode::CpuiFloatNotequal
                } else {
                    OpCode::CpuiIntNotequal
                };
                d.op_set_opcode(op, lessform);
                d.op_set_input(env, op, avn, 0)?;
                d.op_set_input(env, op, bvn, 1)?;
            }
            _ => return Ok(0),
        }
        Ok(1)
    }
}

rule_struct!(
    /// Simplify boolean expressions that are combined through `POPCOUNT` (`RulePopcountBoolXor`),
    /// such as `popcount((b1 << 6) | (b2 << 2)) & 1  =>   b1 ^ b2`.
    RulePopcountBoolXor,
    "popcountboolxor"
);

/// What [`get_boolean_result`] found: the boolean varnode, or, if the bit is constant, its value
/// (`constRes`; -1 if no boolean value could be found).
#[derive(Clone, Copy, Debug)]
struct BoolResult {
    vn: Option<VarnodeId>,
    const_res: i32,
}

/// Extract the boolean varnode producing the bit at `bit_pos` of `v` (`getBooleanResult`). The
/// boolean value may be shifted, extended and combined with other booleans through a series of
/// operations; the result is the varnode that is the actual result of the boolean operation.
fn get_boolean_result(d: &Funcdata, mut v: VarnodeId, mut bit_pos: i32) -> CoreResult<BoolResult> {
    let none = |const_res: i32| BoolResult { vn: None, const_res };
    let mut mask = shl(1, i64::from(bit_pos));
    loop {
        if is_const(d, v) {
            return Ok(none((shr(off_of(d, v), i64::from(bit_pos)) & 1) as i32));
        }
        let Some(op) = def_of(d, v) else { return Ok(none(-1)) };
        if bit_pos == 0 && size_of(d, v) == 1 && vn(d, v).nz_mask() == mask {
            return Ok(BoolResult { vn: Some(v), const_res: -1 });
        }
        match code(d, op) {
            OpCode::CpuiIntAnd => {
                if !is_const(d, inp(d, op, 1)?) {
                    return Ok(none(-1));
                }
                v = inp(d, op, 0)?;
            }
            OpCode::CpuiIntXor | OpCode::CpuiIntOr => {
                let vn0 = inp(d, op, 0)?;
                let vn1 = inp(d, op, 1)?;
                if (vn(d, vn0).nz_mask() & mask) != 0 {
                    if (vn(d, vn1).nz_mask() & mask) != 0 {
                        return Ok(none(-1)); // Don't have a unique path
                    }
                    v = vn0;
                } else if (vn(d, vn1).nz_mask() & mask) != 0 {
                    v = vn1;
                } else {
                    return Ok(none(-1));
                }
            }
            OpCode::CpuiIntZext | OpCode::CpuiIntSext => {
                v = inp(d, op, 0)?;
                if bit_pos >= size_of(d, v) * 8 {
                    return Ok(none(-1));
                }
            }
            OpCode::CpuiSubpiece => {
                let sa = off_of(d, inp(d, op, 1)?) as i32 * 8;
                bit_pos += sa;
                mask = shl(mask, i64::from(sa));
                v = inp(d, op, 0)?;
            }
            OpCode::CpuiPiece => {
                let vn0 = inp(d, op, 0)?;
                let vn1 = inp(d, op, 1)?;
                let sa = size_of(d, vn1) * 8;
                if bit_pos >= sa {
                    v = vn0;
                    bit_pos -= sa;
                    mask = shr(mask, i64::from(sa));
                } else {
                    v = vn1;
                }
            }
            OpCode::CpuiIntLeft => {
                let vn1 = inp(d, op, 1)?;
                if !is_const(d, vn1) {
                    return Ok(none(-1));
                }
                let sa = off_of(d, vn1) as i32;
                if sa > bit_pos {
                    return Ok(none(-1));
                }
                bit_pos -= sa;
                mask = shr(mask, i64::from(sa));
                v = inp(d, op, 0)?;
            }
            OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                let vn1 = inp(d, op, 1)?;
                if !is_const(d, vn1) {
                    return Ok(none(-1));
                }
                let sa = off_of(d, vn1) as i32;
                v = inp(d, op, 0)?;
                bit_pos += sa;
                if bit_pos >= size_of(d, v) * 8 {
                    return Ok(none(-1));
                }
                mask = shl(mask, i64::from(sa));
            }
            _ => return Ok(none(-1)),
        }
    }
}

impl Rule for RulePopcountBoolXor {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPopcount]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out_vn = outp(d, op)?;
        for base_op in readers(d, out_vn) {
            if code(d, base_op) != OpCode::CpuiIntAnd {
                continue;
            }
            let tmp_vn = inp(d, base_op, 1)?;
            if !is_const(d, tmp_vn) {
                continue;
            }
            if off_of(d, tmp_vn) != 1 {
                continue; // Masking 1 bit means we are checking parity of POPCOUNT input
            }
            if size_of(d, tmp_vn) != 1 {
                continue; // Must be boolean sized output
            }
            let in_vn = inp(d, op, 0)?;
            if def_of(d, in_vn).is_none() {
                return Ok(0);
            }
            let nz = vn(d, in_vn).nz_mask();
            let count = popcount(nz);
            if count == 1 {
                let least_pos = leastsigbit_set(nz);
                let Some(b1) = get_boolean_result(d, in_vn, least_pos)?.vn else { continue };
                d.op_set_opcode(base_op, OpCode::CpuiCopy); // Recognized  popcount( b1 << #pos ) & 1
                d.op_remove_input(&env.view(), base_op, 1); // Simplify to  COPY(b1)
                d.op_set_input(env, base_op, b1, 0)?;
                return Ok(1);
            }
            if count == 2 {
                let pos0 = leastsigbit_set(nz);
                let pos1 = mostsigbit_set(nz);
                let r0 = get_boolean_result(d, in_vn, pos0)?;
                if r0.vn.is_none() && r0.const_res != 1 {
                    continue;
                }
                let r1 = get_boolean_result(d, in_vn, pos1)?;
                if r1.vn.is_none() && r1.const_res != 1 {
                    continue;
                }
                if r0.vn.is_none() && r1.vn.is_none() {
                    continue;
                }
                let b1 = match r0.vn {
                    Some(v) => v,
                    None => d.new_constant(env, 1, 1)?,
                };
                let b2 = match r1.vn {
                    Some(v) => v,
                    None => d.new_constant(env, 1, 1)?,
                };
                d.op_set_opcode(base_op, OpCode::CpuiIntXor); // Recognized  popcount ( b1 << #pos1 | b2 << #pos2 ) & 1
                d.op_set_input(env, base_op, b1, 0)?;
                d.op_set_input(env, base_op, b2, 1)?;
                return Ok(1);
            }
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify limited chains of `XOR` operations (`RuleXorSwap`): `V = (a ^ b) ^ a => V = b`
    /// and `V = a ^ (b ^ a) => V = b`.
    RuleXorSwap,
    "xorswap"
);

impl Rule for RuleXorSwap {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        for i in 0..2 {
            let v = inp(d, op, i)?;
            let Some(op2) = def_of(d, v) else { continue };
            if code(d, op2) != OpCode::CpuiIntXor {
                continue;
            }
            let othervn = inp(d, op, 1 - i)?;
            let vn0 = inp(d, op2, 0)?;
            let vn1 = inp(d, op2, 1)?;
            let keep = if othervn == vn0 && !is_free(d, vn1) {
                vn1
            } else if othervn == vn1 && !is_free(d, vn0) {
                vn0
            } else {
                continue;
            };
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_set_input(env, op, keep, 0)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify equality checks that use `LZCOUNT` (`RuleLzcountShiftBool`):
    /// `lzcount(X) >> c  =>  X == 0` if X is 2^c bits wide.
    ///
    /// Some compilers check if a value is equal to zero by checking the most significant bit in
    /// lzcount; for instance on a 32-bit system, the result of lzcount on zero would have the 5th
    /// bit set.
    ///  - `lzcount(a ^ 3) >> 5  =>  a ^ 3 == 0  =>  a == 3` (by `RuleXorCollapse`)
    ///  - `lzcount(a - 3) >> 5  =>  a - 3 == 0  =>  a == 3` (by `RuleEqual2Zero`)
    RuleLzcountShiftBool,
    "lzcountshiftbool"
);

impl Rule for RuleLzcountShiftBool {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLzcount]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out_vn = outp(d, op)?;
        let in0 = inp(d, op, 0)?;
        let max_return = 8 * size_of(d, in0) as u64;
        if popcount(max_return) != 1 {
            // This rule only makes sense with sizes that are powers of 2; if the maximum value
            // returned by lzcount was, say, 24, then both 16 >> 4 and 24 >> 4 are 1, and thus the
            // check does not make sense. (Such processors couldn't use lzcount for checking
            // equality in any case.)
            return Ok(0);
        }
        for base_op in readers(d, out_vn) {
            let opc = code(d, base_op);
            if opc != OpCode::CpuiIntRight && opc != OpCode::CpuiIntSright {
                continue;
            }
            let vn1 = inp(d, base_op, 1)?;
            if !is_const(d, vn1) {
                continue;
            }
            let shift = off_of(d, vn1);
            let shifted = i64::try_from(shift).map_or(0, |s| shr(max_return, s));
            if shifted == 1 {
                // Becomes a comparison with zero
                let pc = po(d, base_op).addr();
                let new_op = d.new_op(2, pc);
                d.op_set_opcode(new_op, OpCode::CpuiIntEqual);
                let b = d.new_constant(env, size_of(d, in0), 0)?;
                d.op_set_input(env, new_op, in0, 0)?;
                d.op_set_input(env, new_op, b, 1)?;

                // CPUI_INT_EQUAL must produce a 1-byte boolean result
                let eq_res_vn = d.new_unique_out(env, 1, new_op)?;

                d.op_insert_before(new_op, base_op)?;

                // Because the old output had size op->getIn(0)->getSize(), we have to guarantee
                // that a Varnode of this size gets outputted to the descending PcodeOps. This is
                // handled here with CPUI_INT_ZEXT.
                d.op_remove_input(&env.view(), base_op, 1);
                if size_of(d, outp(d, base_op)?) == 1 {
                    d.op_set_opcode(base_op, OpCode::CpuiCopy);
                } else {
                    d.op_set_opcode(base_op, OpCode::CpuiIntZext);
                }
                d.op_set_input(env, base_op, eq_res_vn, 0)?;
                return Ok(1);
            }
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify `INT_OR` in comparisons with 0 (`RuleOrCompare`):
    /// `(V | W) == 0 => (V == 0) && (W == 0)` and `(V | W) != 0 => (V != 0) || (W != 0)`.
    RuleOrCompare,
    "orcompare"
);

impl Rule for RuleOrCompare {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let outvn = outp(d, op)?;
        let comps = readers(d, outvn);
        let mut has_compares = false;
        for &comp_op in &comps {
            let opc = code(d, comp_op);
            if opc != OpCode::CpuiIntEqual && opc != OpCode::CpuiIntNotequal {
                return Ok(0);
            }
            if !vn(d, inp(d, comp_op, 1)?).constant_match(0) {
                return Ok(0);
            }
            has_compares = true;
        }
        if !has_compares {
            return Ok(0);
        }

        let v = inp(d, op, 0)?;
        let w = inp(d, op, 1)?;

        // make sure V and W are in SSA form
        if is_free(d, v) {
            return Ok(0);
        }
        if is_free(d, w) {
            return Ok(0);
        }

        for equal_op in comps {
            let opc = code(d, equal_op);
            // construct the new segment:
            // if the original condition was INT_EQUAL: BOOL_AND(INT_EQUAL(V, 0:|V|), INT_EQUAL(W, 0:|W|))
            // if the original condition was INT_NOTEQUAL: BOOL_OR(INT_NOTEQUAL(V, 0:|V|), INT_NOTEQUAL(W, 0:|W|))
            let pc = po(d, equal_op).addr();
            let zero_v = d.new_constant(env, size_of(d, v), 0)?;
            let zero_w = d.new_constant(env, size_of(d, w), 0)?;
            let eq_v = d.new_op(2, pc);
            d.op_set_opcode(eq_v, opc);
            d.op_set_input(env, eq_v, v, 0)?;
            d.op_set_input(env, eq_v, zero_v, 1)?;
            let eq_w = d.new_op(2, pc);
            d.op_set_opcode(eq_w, opc);
            d.op_set_input(env, eq_w, w, 0)?;
            d.op_set_input(env, eq_w, zero_w, 1)?;

            let eq_v_out = d.new_unique_out(env, 1, eq_v)?;
            let eq_w_out = d.new_unique_out(env, 1, eq_w)?;

            // make sure the comparisons' output is already defined
            d.op_insert_before(eq_v, equal_op)?;
            d.op_insert_before(eq_w, equal_op)?;

            // change the original INT_EQUAL into a BOOL_AND, and INT_NOTEQUAL becomes BOOL_OR
            d.op_set_opcode(equal_op, if opc == OpCode::CpuiIntEqual { OpCode::CpuiBoolAnd } else { OpCode::CpuiBoolOr });
            d.op_set_input(env, equal_op, eq_v_out, 0)?;
            d.op_set_input(env, equal_op, eq_w_out, 1)?;
        }
        Ok(1)
    }
}
