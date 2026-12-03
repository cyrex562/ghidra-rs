//! Arithmetic and logic rules of batch b: `RuleMultiCollapse`, `RuleSborrow`, `RuleScarry`,
//! `RuleTrivialShift`, `RuleSignShift`, `RuleTestSign`, `RuleIdentityEl`, `RuleShift2Mult`,
//! `RuleShiftPiece`, `RuleCollapseConstants`, `RulePropagateCopy`, `Rule2Comp2Mult`,
//! `RuleCarryElim`, `RuleSub2Add`, `RuleXorCollapse`, `RuleAddMultCollapse` and `RuleShiftAnd`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, leastsigbit_set};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::expression::{functional_equality, AddExpression};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, shr, size_of, vn};

rule_struct!(
    /// Collapse `MULTIEQUAL` whose inputs all trace to the same value (`RuleMultiCollapse`).
    RuleMultiCollapse,
    "multicollapse"
);

impl Rule for RuleMultiCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiMultiequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let num = po(d, op).num_input();
        for i in 0..num {
            // Everything must be heritaged before collapse
            if !vn(d, inp(d, op, i)?).is_heritage_known() {
                return Ok(0);
            }
        }
        let mut func_eq = false; // Start assuming absolute equality of branches
        let mut nofunc = false; // Functional equalities are initially allowed
        let mut defcopyr: Option<VarnodeId> = None;
        let mut matchlist: Vec<VarnodeId> = Vec::new();
        for i in 0..num {
            matchlist.push(inp(d, op, i)?);
        }
        for &copyr in &matchlist {
            // Find base branch to match
            let multi = def_of(d, copyr).is_some_and(|o| code(d, o) == OpCode::CpuiMultiequal);
            if !multi {
                defcopyr = Some(copyr);
                break;
            }
        }

        let mut success = true;
        let opout = outp(d, op)?;
        d.graph.ir.vbank[opout].set_mark();
        let mut skiplist: Vec<VarnodeId> = vec![opout];
        let mut j = 0;
        while j < matchlist.len() {
            let copyr = matchlist[j];
            j += 1;
            if vn(d, copyr).is_mark() {
                // A varnode we have seen before indicates a loop construct, where the value is
                // recurring in the loop without change so we treat this as equal to all other
                // branches. I.e. skip this varnode
                continue;
            }
            match defcopyr {
                None => {
                    // This is now the defining branch, all other branches must match
                    defcopyr = Some(copyr);
                    match def_of(d, copyr) {
                        Some(o) => {
                            if code(d, o) == OpCode::CpuiMultiequal {
                                nofunc = true; // MULTIEQUAL cannot match by functional equal
                            }
                        }
                        None => nofunc = true, // Unwritten cannot match by functional equal
                    }
                }
                Some(dc) if dc == copyr => continue, // A matching branch
                Some(dc) if !nofunc && functional_equality(dc, copyr, &d.graph.ir.vbank, &d.graph.ir.obank) => {
                    // Cannot match MULTIEQUAL by functional equality
                    func_eq = true; // Now matching by functional equality
                }
                Some(_) => {
                    match def_of(d, copyr).filter(|&o| code(d, o) == OpCode::CpuiMultiequal) {
                        Some(newop) => {
                            // If the non-matching branch is a MULTIEQUAL we give the branch one last
                            // chance and add its inputs to the list of things to match
                            skiplist.push(copyr);
                            d.graph.ir.vbank[copyr].set_mark();
                            for i in 0..po(d, newop).num_input() {
                                matchlist.push(inp(d, newop, i)?);
                            }
                        }
                        None => {
                            // A non-matching branch
                            success = false;
                            break;
                        }
                    }
                }
            }
        }
        if !success {
            for v in skiplist {
                d.graph.ir.vbank[v].clear_mark();
            }
            return Ok(0);
        }
        collapse_skiplist(d, env, &skiplist, defcopyr, func_eq)?;
        Ok(1)
    }
}

/// Collapse everything in the skip list of `RuleMultiCollapse` onto `defcopyr`.
fn collapse_skiplist(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    skiplist: &[VarnodeId],
    defcopyr: Option<VarnodeId>,
    func_eq: bool,
) -> CoreResult<()> {
    let defcopyr = defcopyr.ok_or_else(|| CoreError::low("MULTIEQUAL collapse has no defining branch"))?;
    for &copyr in skiplist {
        d.graph.ir.vbank[copyr].clear_mark();
        let op = vn(d, copyr).def().ok_or_else(|| CoreError::low("Collapsing an undefined MULTIEQUAL"))?;
        if func_eq {
            // We have only functional equality
            let bl = po(d, op).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
            let opout = outp(d, op)?;
            let earliest = d.graph.blocks.earliest_use(bl, opout, &d.graph.ir);
            let newop = vn(d, defcopyr).def().ok_or_else(|| CoreError::low("Functional match with no defining op"))?;
            let mut substitute: Option<OpId> = None;
            for i in 0..po(d, newop).num_input() {
                let invn = inp(d, newop, i)?;
                if !is_const(d, invn) {
                    // Has newop already been copied in this block
                    substitute = d.cse_find_in_block(newop, invn, bl, earliest);
                    break;
                }
            }
            if let Some(sub) = substitute {
                // If it has already been copied, just use copy's output as substitute for op
                let subout = outp(d, sub)?;
                d.total_replace(env, copyr, subout)?;
                d.op_destroy(&env.view(), op)?;
            } else {
                // Otherwise, create a copy
                let needsreinsert = code(d, op) == OpCode::CpuiMultiequal;
                let mut parms = Vec::new();
                for i in 0..po(d, newop).num_input() {
                    parms.push(inp(d, newop, i)?); // Copy parameters
                }
                d.op_set_all_input(env, op, &parms)?;
                let nc = code(d, newop);
                d.op_set_opcode(op, nc); // Copy opcode
                if needsreinsert {
                    // If the op is no longer a MULTIEQUAL, insert AFTER any other MULTIEQUAL
                    d.op_uninsert(op)?;
                    d.op_insert_begin(op, bl)?;
                }
            }
        } else {
            // We have absolute equality
            d.total_replace(env, copyr, defcopyr)?; // Replace all refs to copyr with defcopyr
            d.op_destroy(&env.view(), op)?; // Get rid of the MULTIEQUAL
        }
    }
    Ok(())
}

rule_struct!(
    /// Simplify signed comparisons using `INT_SBORROW` (`RuleSborrow`):
    /// - `sborrow(V,0)  =>  false`
    /// - `sborrow(V,W) != (V + (W * -1) s< 0)  =>  V s< W`
    /// - `sborrow(V,W) != (0 s< V + (W * -1))  =>  W s< V`
    /// - `sborrow(V,W) == (0 s< V + (W * -1))  =>  V s<= W`
    /// - `sborrow(V,W) == (V + (W * -1) s< 0)  =>  W s<= V`
    ///
    /// Supports variations where W is constant.
    RuleSborrow,
    "sborrow"
);

/// The comparison `compop` of the carry/borrow output `svn` against `0 s< x` or `x s< 0`: the
/// sign comparison `signop`, the side `zside` the zero is on, and the other side `xvn`.
fn find_sign_compare(d: &Funcdata, compop: OpId, svn: VarnodeId) -> CoreResult<Option<(usize, VarnodeId)>> {
    if code(d, compop) != OpCode::CpuiIntEqual && code(d, compop) != OpCode::CpuiIntNotequal {
        return Ok(None);
    }
    let c0 = inp(d, compop, 0)?;
    let cvn = if c0 == svn { inp(d, compop, 1)? } else { c0 };
    let Some(signop) = def_of(d, cvn) else { return Ok(None) };
    if code(d, signop) != OpCode::CpuiIntSless {
        return Ok(None);
    }
    let zside = if !vn(d, inp(d, signop, 0)?).constant_match(0) {
        if !vn(d, inp(d, signop, 1)?).constant_match(0) {
            return Ok(None);
        }
        1
    } else {
        0
    };
    let xvn = inp(d, signop, 1 - zside)?;
    if !vn(d, xvn).is_written() {
        return Ok(None);
    }
    Ok(Some((zside, xvn)))
}

impl Rule for RuleSborrow {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSborrow]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let svn = outp(d, op)?;
        let avn = inp(d, op, 0)?;
        let bvn = inp(d, op, 1)?;
        // Check for trivial case
        if is_const(d, bvn) && off_of(d, bvn) == 0 {
            d.op_set_opcode(op, OpCode::CpuiCopy);
            let c = d.new_constant(env, 1, 0)?;
            d.op_set_input(env, op, c, 0)?;
            d.op_remove_input(&env.view(), op, 1);
            return Ok(1);
        }
        for compop in readers(d, svn) {
            let Some((zside, xvn)) = find_sign_compare(d, compop, svn)? else { continue };
            let mut expr1 = AddExpression::new();
            expr1.gather_two_terms_subtract(avn, bvn, &d.graph.ir.vbank, &d.graph.ir.obank);
            let mut expr2 = AddExpression::new();
            expr2.gather_two_terms_root(xvn, &d.graph.ir.vbank, &d.graph.ir.obank);
            if !expr1.is_equivalent(&expr2, &d.graph.ir.vbank, &d.graph.ir.obank) {
                continue;
            }
            if code(d, compop) == OpCode::CpuiIntNotequal {
                d.op_set_opcode(compop, OpCode::CpuiIntSless); // Replace all this with simple less than
                d.op_set_input(env, compop, avn, 1 - zside)?;
                d.op_set_input(env, compop, bvn, zside)?;
            } else {
                d.op_set_opcode(compop, OpCode::CpuiIntSlessequal);
                d.op_set_input(env, compop, avn, zside)?;
                d.op_set_input(env, compop, bvn, 1 - zside)?;
            }
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify signed comparisons using `INT_SCARRY` (`RuleScarry`):
    /// - `scarry(V,0)  =>  false`
    /// - `scarry(V,#W) != (V + #W s< 0)  =>  V s< -#W`
    /// - `scarry(V,#W) != (0 s< V + #W)  =>  -#W s< V`
    /// - `scarry(V,#W) == (0 s< V + #W)  =>  V s<= -#W`
    /// - `scarry(V,#W) == (V + #W s< 0)  =>  -#W s<= V`
    ///
    /// Supports variations where W is constant.
    RuleScarry,
    "scarry"
);

impl Rule for RuleScarry {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntScarry]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let svn = outp(d, op)?;
        let mut avn = inp(d, op, 0)?;
        let mut bvn = inp(d, op, 1)?;
        // Check for trivial case
        if (is_const(d, bvn) && off_of(d, bvn) == 0) || (is_const(d, avn) && off_of(d, avn) == 0) {
            d.op_set_opcode(op, OpCode::CpuiCopy);
            let c = d.new_constant(env, 1, 0)?;
            d.op_set_input(env, op, c, 0)?;
            d.op_remove_input(&env.view(), op, 1);
            return Ok(1);
        }
        if !is_const(d, bvn) {
            // One side must be constant
            if !is_const(d, avn) {
                return Ok(0);
            }
            avn = bvn;
            bvn = inp(d, op, 0)?;
            let mut val = calc_mask(size_of(d, bvn));
            val ^= val >> 1; // Calculate integer minimum
            if val == off_of(d, bvn) {
                return Ok(0); // Rule does not work if bvn is the integer minimum
            }
        }
        for compop in readers(d, svn) {
            let Some((zside, xvn)) = find_sign_compare(d, compop, svn)? else { continue };
            let mut expr1 = AddExpression::new();
            expr1.gather_two_terms_add(avn, bvn, &d.graph.ir.vbank, &d.graph.ir.obank);
            let mut expr2 = AddExpression::new();
            expr2.gather_two_terms_root(xvn, &d.graph.ir.vbank, &d.graph.ir.obank);
            if !expr1.is_equivalent(&expr2, &d.graph.ir.vbank, &d.graph.ir.obank) {
                continue;
            }
            let bsize = size_of(d, bvn);
            let newval = off_of(d, bvn).wrapping_neg() & calc_mask(bsize);
            let new_const = d.new_constant(env, bsize, newval)?;
            if code(d, compop) == OpCode::CpuiIntNotequal {
                d.op_set_opcode(compop, OpCode::CpuiIntSless); // Replace all this with simple less than
                d.op_set_input(env, compop, avn, 1 - zside)?;
                d.op_set_input(env, compop, new_const, zside)?;
            } else {
                d.op_set_opcode(compop, OpCode::CpuiIntSlessequal);
                d.op_set_input(env, compop, avn, zside)?;
                d.op_set_input(env, compop, new_const, 1 - zside)?;
            }
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify trivial shifts (`RuleTrivialShift`): `V << 0  =>  V`, `V << #64  =>  0`.
    RuleTrivialShift,
    "trivialshift"
);

impl Rule for RuleTrivialShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLeft, OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let constvn = inp(d, op, 1)?;
        if !is_const(d, constvn) {
            return Ok(0); // Must shift by a constant
        }
        let val = off_of(d, constvn);
        if val != 0 {
            let in0 = inp(d, op, 0)?;
            let insize = size_of(d, in0);
            if val < 8 * insize as u64 {
                return Ok(0); // Non-trivial
            }
            if code(d, op) == OpCode::CpuiIntSright {
                return Ok(0); // Cant predict signbit
            }
            let replace = d.new_constant(env, insize, 0)?;
            d.op_set_input(env, op, replace, 0)?;
        }
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_opcode(op, OpCode::CpuiCopy);
        Ok(1)
    }
}

rule_struct!(
    /// Normalize sign-bit extraction (`RuleSignShift`): `V >> 0x1f   =>  (V s>> 0x1f) * -1`.
    ///
    /// A logical shift of the sign-bit gets converted to an arithmetic shift if it is involved in
    /// an arithmetic expression or a comparison.
    RuleSignShift,
    "signshift"
);

impl Rule for RuleSignShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let const_vn = inp(d, op, 1)?;
        if !is_const(d, const_vn) {
            return Ok(0);
        }
        let val = off_of(d, const_vn);
        let in_vn = inp(d, op, 0)?;
        let insize = size_of(d, in_vn);
        if val != (8 * insize - 1) as u64 {
            return Ok(0);
        }
        if is_free(d, in_vn) {
            return Ok(0);
        }
        let out_vn = outp(d, op)?;
        let mut do_conversion = false;
        for arith_op in readers(d, out_vn) {
            match code(d, arith_op) {
                OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => {
                    if is_const(d, inp(d, arith_op, 1)?) {
                        do_conversion = true;
                    }
                }
                OpCode::CpuiIntAdd | OpCode::CpuiIntMult => do_conversion = true,
                _ => {}
            }
            if do_conversion {
                break;
            }
        }
        if !do_conversion {
            return Ok(0);
        }
        let pc = po(d, op).addr();
        let shift_op = d.new_op(2, pc);
        d.op_set_opcode(shift_op, OpCode::CpuiIntSright);
        let unique_vn = d.new_unique_out(env, insize, shift_op)?;
        d.op_set_input(env, op, unique_vn, 0)?;
        let c = d.new_constant(env, insize, calc_mask(insize))?;
        d.op_set_input(env, op, c, 1)?;
        d.op_set_opcode(op, OpCode::CpuiIntMult);
        d.op_set_input(env, shift_op, in_vn, 0)?;
        d.op_set_input(env, shift_op, const_vn, 1)?;
        d.op_insert_before(shift_op, op)?;
        Ok(1)
    }
}

rule_struct!(
    /// Convert sign-bit test to signed comparison (`RuleTestSign`): `(V s>> 0x1f) != 0   =>  V s< 0`.
    RuleTestSign,
    "testsign"
);

/// Find `INT_EQUAL` or `INT_NOTEQUAL` ops with a constant second input that take the sign-bit
/// varnode `v` as input (`RuleTestSign::findComparisons`).
fn find_comparisons(d: &Funcdata, v: VarnodeId) -> CoreResult<Vec<OpId>> {
    let mut res = Vec::new();
    for op in readers(d, v) {
        let opc = code(d, op);
        if (opc == OpCode::CpuiIntEqual || opc == OpCode::CpuiIntNotequal) && is_const(d, inp(d, op, 1)?) {
            res.push(op);
        }
    }
    Ok(res)
}

impl Rule for RuleTestSign {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let const_vn = inp(d, op, 1)?;
        if !is_const(d, const_vn) {
            return Ok(0);
        }
        let val = off_of(d, const_vn);
        let in_vn = inp(d, op, 0)?;
        let insize = size_of(d, in_vn);
        if val != (8 * insize - 1) as u64 {
            return Ok(0);
        }
        let out_vn = outp(d, op)?;
        if is_free(d, in_vn) {
            return Ok(0);
        }
        let compare_ops = find_comparisons(d, out_vn)?;
        let mut result_code = 0;
        for compare_op in compare_ops {
            let comp_vn = inp(d, compare_op, 0)?;
            let comp_size = size_of(d, comp_vn);
            let offset = off_of(d, inp(d, compare_op, 1)?);
            let mut sgn: i32 = if offset == 0 {
                1
            } else if offset == calc_mask(comp_size) {
                -1
            } else {
                continue;
            };
            if code(d, compare_op) == OpCode::CpuiIntNotequal {
                sgn = -sgn; // Complement the domain
            }
            let zero_vn = d.new_constant(env, insize, 0)?;
            if sgn == 1 {
                d.op_set_input(env, compare_op, in_vn, 1)?;
                d.op_set_input(env, compare_op, zero_vn, 0)?;
                d.op_set_opcode(compare_op, OpCode::CpuiIntSlessequal);
            } else {
                d.op_set_input(env, compare_op, in_vn, 0)?;
                d.op_set_input(env, compare_op, zero_vn, 1)?;
                d.op_set_opcode(compare_op, OpCode::CpuiIntSless);
            }
            result_code = 1;
        }
        Ok(result_code)
    }
}

rule_struct!(
    /// Collapse operations using identity element (`RuleIdentityEl`): `V + 0  =>  V`, and likewise
    /// `V ^ 0  =>  V`, `V | 0  =>  V`, `V || 0 =>  V`, `V ^^ 0 =>  V`, `V * 1  =>  V`.
    RuleIdentityEl,
    "identityel"
);

impl Rule for RuleIdentityEl {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![
            OpCode::CpuiIntAdd,
            OpCode::CpuiIntXor,
            OpCode::CpuiIntOr,
            OpCode::CpuiBoolXor,
            OpCode::CpuiBoolOr,
            OpCode::CpuiIntMult,
        ]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let constvn = inp(d, op, 1)?;
        if !is_const(d, constvn) {
            return Ok(0);
        }
        let val = off_of(d, constvn);
        let opc = code(d, op);
        if val == 0 && opc != OpCode::CpuiIntMult {
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_remove_input(&env.view(), op, 1); // Remove identity from operation
            return Ok(1);
        }
        if opc != OpCode::CpuiIntMult {
            return Ok(0);
        }
        if val == 1 {
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_remove_input(&env.view(), op, 1);
            return Ok(1);
        }
        if val == 0 {
            // Multiply by zero
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_remove_input(&env.view(), op, 0);
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Convert `INT_LEFT` to `INT_MULT` (`RuleShift2Mult`): `V << 2  =>  V * 4`. This only applies
    /// if the result is involved in an arithmetic expression.
    RuleShift2Mult,
    "shift2mult"
);

impl Rule for RuleShift2Mult {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLeft]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = outp(d, op)?;
        let constvn = inp(d, op, 1)?;
        if !is_const(d, constvn) {
            return Ok(0); // Shift amount must be a constant
        }
        let val = off_of(d, constvn) as i32;
        if val >= 32 {
            // FIXME (C++): This is a little arbitrary. Anything this big is probably not an
            // arithmetic multiply
            return Ok(0);
        }
        let in0 = inp(d, op, 0)?;
        let is_arith = |o: OpId| matches!(code(d, o), OpCode::CpuiIntAdd | OpCode::CpuiIntSub | OpCode::CpuiIntMult);
        let flag = def_of(d, in0).is_some_and(is_arith) || readers(d, v).into_iter().any(is_arith);
        if !flag {
            return Ok(0);
        }
        let size = size_of(d, v);
        let c = d.new_constant(env, size, shl(1, val as i64))?;
        d.op_set_input(env, op, c, 1)?;
        d.op_set_opcode(op, OpCode::CpuiIntMult);
        Ok(1)
    }
}

rule_struct!(
    /// Convert "shift and add" to `PIECE` (`RuleShiftPiece`): `(zext(V) << 16) + zext(W)  =>  concat(V,W)`.
    ///
    /// The *add* operation can be `INT_ADD`, `INT_OR`, or `INT_XOR`. If the extension size is bigger
    /// than the concatenation size, the concatenation can be zero extended. This also supports
    /// other special forms where a value gets concatenated with its own sign extension bits.
    ///  - `(zext(V s>> 0x1f) << 0x20) + zext(V)  =>  sext(V)`
    ///  - `(zext(W s>> 0x1f) << 0x20) + X        =>  sext(W) where W = sub(X,0)`
    RuleShiftPiece,
    "shiftpiece"
);

impl RuleShiftPiece {
    /// Check for both `INT_LEFT` and `INT_MULT` forms of multiplying by a constant power of 2
    /// (`RuleShiftPiece::multPowerOf2`): the power (shift amount), or -1 if the op does not match.
    pub fn mult_power_of2(d: &Funcdata, op: OpId) -> i32 {
        let opc = code(d, op);
        if opc != OpCode::CpuiIntLeft && opc != OpCode::CpuiIntMult {
            return -1;
        }
        let Ok(cvn) = inp(d, op, 1) else { return -1 };
        if !is_const(d, cvn) {
            return -1;
        }
        let val = off_of(d, cvn);
        if opc == OpCode::CpuiIntLeft {
            return val as i32;
        }
        let sa = leastsigbit_set(val);
        if sa >= 0 && (val >> sa) == 1 {
            return sa;
        }
        -1
    }
}

impl Rule for RuleShiftPiece {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr, OpCode::CpuiIntXor, OpCode::CpuiIntAdd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut vn1 = inp(d, op, 0)?;
        if !vn(d, vn1).is_written() {
            return Ok(0);
        }
        let mut vn2 = inp(d, op, 1)?;
        if !vn(d, vn2).is_written() {
            return Ok(0);
        }
        let (Some(mut shiftop), Some(mut zextloop)) = (vn(d, vn1).def(), vn(d, vn2).def()) else { return Ok(0) };
        let mut sa = Self::mult_power_of2(d, shiftop);
        if sa < 0 {
            sa = Self::mult_power_of2(d, zextloop);
            if sa < 0 {
                return Ok(0);
            }
            std::mem::swap(&mut shiftop, &mut zextloop);
        }
        vn1 = inp(d, shiftop, 0)?;
        let Some(zexthiop) = def_of(d, vn1) else { return Ok(0) };
        if code(d, zexthiop) != OpCode::CpuiIntZext && code(d, zexthiop) != OpCode::CpuiIntSext {
            return Ok(0);
        }
        vn1 = inp(d, zexthiop, 0)?;
        if is_const(d, vn1) {
            if size_of(d, vn1) < 8 {
                return Ok(0); // Normally we let ZEXT of a constant collapse naturally
            }
            // But if the ZEXTed constant is too big, this won't happen
        } else if is_free(d, vn1) {
            return Ok(0);
        }
        let concatsize = sa + 8 * size_of(d, vn1);
        let out = outp(d, op)?;
        if size_of(d, out) * 8 < concatsize {
            return Ok(0);
        }
        if code(d, zextloop) != OpCode::CpuiIntZext {
            // This is a special case triggered by CDQ: IDIV
            // This would be handled by the base case, but it interacts with RuleSubZext sometimes
            let Some(r_shift_op) = def_of(d, vn1) else { return Ok(0) };
            // Look for s<< #c forming the high piece
            if code(d, r_shift_op) != OpCode::CpuiIntSright {
                return Ok(0);
            }
            let rs_amount = inp(d, r_shift_op, 1)?;
            if !is_const(d, rs_amount) {
                return Ok(0);
            }
            vn2 = inp(d, r_shift_op, 0)?;
            let Some(subop) = def_of(d, vn2) else { return Ok(0) };
            if code(d, subop) != OpCode::CpuiSubpiece {
                return Ok(0); // SUBPIECE connects high and low parts
            }
            if off_of(d, inp(d, subop, 1)?) != 0 {
                return Ok(0); // (must be low part)
            }
            let big_vn = outp(d, zextloop)?;
            if inp(d, subop, 0)? != big_vn {
                return Ok(0); // Verify we have link thru SUBPIECE with low part
            }
            let rsa = off_of(d, rs_amount) as i32;
            if rsa != size_of(d, vn2) * 8 - 1 {
                return Ok(0); // Arithmetic shift must copy sign-bit thru whole high part
            }
            if shr(vn(d, big_vn).nz_mask(), sa as i64) != 0 {
                return Ok(0); // The original most significant bytes must be zero
            }
            if sa != 8 * size_of(d, vn2) {
                return Ok(0);
            }
            d.op_set_opcode(op, OpCode::CpuiIntSext); // Original op is simply a sign extension of low part
            d.op_set_input(env, op, vn2, 0)?;
            d.op_remove_input(&env.view(), op, 1);
            return Ok(1);
        }
        vn2 = inp(d, zextloop, 0)?;
        if is_free(d, vn2) {
            return Ok(0);
        }
        if sa != 8 * size_of(d, vn2) {
            return Ok(0);
        }
        let pc = po(d, op).addr();
        if concatsize == size_of(d, out) * 8 {
            d.op_set_opcode(op, OpCode::CpuiPiece);
            d.op_set_input(env, op, vn1, 0)?;
            d.op_set_input(env, op, vn2, 1)?;
        } else {
            let newop = d.new_op(2, pc);
            let newout = d.new_unique_out(env, concatsize / 8, newop)?;
            d.op_set_opcode(newop, OpCode::CpuiPiece);
            d.op_set_input(env, newop, vn1, 0)?;
            d.op_set_input(env, newop, vn2, 1)?;
            d.op_insert_before(newop, op)?;
            let ext = code(d, zexthiop);
            d.op_set_opcode(op, ext);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, newout, 0)?;
        }
        Ok(1)
    }
}

rule_struct!(
    /// Collapse constant expressions (`RuleCollapseConstants`).
    RuleCollapseConstants,
    "collapseconstants"
);

impl Rule for RuleCollapseConstants {
    rule_base!();

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !po(d, op).is_collapsible(&d.graph.ir.vbank) {
            return Ok(0); // Expression must be collapsible
        }
        let collapsed = {
            let vbank = &d.graph.ir.vbank;
            match env.arch.behavior(code(d, op)) {
                Some(behave) => po(d, op).collapse(vbank, behave, |v| vbank[v].symbol_entry().is_some()),
                None => Err(CoreError::low("Invalid constant collapse")),
            }
        };
        let (val, marked_input) = match collapsed {
            Ok(r) => r,
            Err(_) => {
                d.op_mark_no_collapse(op); // Dont know how or dont want to collapse further
                return Ok(0);
            }
        };
        let newval = env.arch.spaces().get_constant(val);
        let out = outp(d, op)?;
        let osize = size_of(d, out);
        let v = d.new_varnode(env, osize, &newval, None)?; // Create new collapsed constant
        if marked_input {
            d.collapse_constant_symbol(env, op, v)?;
        }
        for i in (1..po(d, op).num_input()).rev() {
            d.op_remove_input(&env.view(), op, i); // unlink old constants
        }
        d.op_set_input(env, op, v, 0)?; // Link in new collapsed constant
        d.op_set_opcode(op, OpCode::CpuiCopy); // Change ourselves to a copy
        Ok(1)
    }
}

rule_struct!(
    /// Propagate the input of a `COPY` to all the places that read the output (`RulePropagateCopy`).
    RulePropagateCopy,
    "propagatecopy"
);

impl Rule for RulePropagateCopy {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCopy]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = outp(d, op)?;
        let invn = inp(d, op, 0)?;
        if invn == v {
            return Err(CoreError::low("Self-defined varnode"));
        }
        if !vn(d, invn).is_heritage_known() {
            return Ok(0); // Don't propagate free's away from their first use
        }
        let mut count = 0;
        let readers_of_copy: Vec<OpId> = vn(d, v).descend().to_vec();
        for other in readers_of_copy {
            if po(d, other).is_return_copy() {
                continue;
            }
            for slot in 0..po(d, other).num_input() {
                if po(d, other).input(slot) != Some(v) {
                    continue;
                }
                if po(d, other).is_marker() {
                    if is_const(d, invn) {
                        continue; // Don't propagate constants into markers
                    }
                    if vn(d, v).is_addr_force() {
                        continue; // Don't propagate if we are keeping the COPY anyway
                    }
                    let out = outp(d, other)?;
                    if vn(d, invn).is_addr_tied()
                        && vn(d, out).is_addr_tied()
                        && vn(d, out).addr() != vn(d, invn).addr()
                    {
                        continue; // We must not allow merging of different addrtieds
                    }
                    if code(d, other) == OpCode::CpuiMultiequal {
                        if let Some(bl) = po(d, other).parent() {
                            if po(d, op).parent() == Some(d.graph.blocks[bl].in_block(slot)) {
                                d.graph.set_copy_immed(other, slot);
                            }
                        }
                    }
                }
                d.op_set_input(env, other, invn, slot)?; // Propagate input of COPY into the reader
                count += 1;
                break; // Allow at most one propagation per descendant
            }
        }
        Ok(count)
    }
}

rule_struct!(
    /// Eliminate `INT_2COMP` (`Rule2Comp2Mult`): `-V  =>  V * -1`.
    Rule2Comp2Mult,
    "2comp2mult"
);

impl Rule for Rule2Comp2Mult {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiInt2comp]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        d.op_set_opcode(op, OpCode::CpuiIntMult);
        let in0 = inp(d, op, 0)?;
        let size = size_of(d, in0);
        let negone = d.new_constant(env, size, calc_mask(size))?;
        d.op_insert_input(env, op, negone, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Transform `INT_CARRY` using a constant (`RuleCarryElim`): `carry(V,c)  =>  -c <= V`.
    /// The special case of a zero constant is `carry(V,0)  => false`.
    RuleCarryElim,
    "carryelim"
);

impl Rule for RuleCarryElim {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntCarry]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn2 = inp(d, op, 1)?;
        if !is_const(d, vn2) {
            return Ok(0);
        }
        let vn1 = inp(d, op, 0)?;
        if is_free(d, vn1) {
            return Ok(0);
        }
        let off = off_of(d, vn2);
        if off == 0 {
            // Trivial case
            d.op_remove_input(&env.view(), op, 1); // Go down to 1 input
            let c = d.new_constant(env, 1, 0)?;
            d.op_set_input(env, op, c, 0)?; // Put a boolean "false" as input to COPY
            d.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        }
        let off = off.wrapping_neg() & calc_mask(size_of(d, vn2)); // Take twos-complement of constant
        d.op_set_opcode(op, OpCode::CpuiIntLessequal);
        d.op_set_input(env, op, vn1, 1)?; // Move other input to second position
        let c = d.new_constant(env, size_of(d, vn1), off)?;
        d.op_set_input(env, op, c, 0)?; // Put the new constant in first position
        Ok(1)
    }
}

rule_struct!(
    /// Eliminate `INT_SUB` (`RuleSub2Add`): `V - W  =>  V + W * -1`.
    RuleSub2Add,
    "sub2add"
);

impl Rule for RuleSub2Add {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSub]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = inp(d, op, 1)?; // Parameter being subtracted
        let size = size_of(d, v);
        let pc = po(d, op).addr();
        let newop = d.new_op(2, pc);
        d.op_set_opcode(newop, OpCode::CpuiIntMult);
        let newvn = d.new_unique_out(env, size, newop)?;
        d.op_set_input(env, op, newvn, 1)?; // Replace vn's reference first
        d.op_set_input(env, newop, v, 0)?;
        let c = d.new_constant(env, size, calc_mask(size))?;
        d.op_set_input(env, newop, c, 1)?;
        d.op_set_opcode(op, OpCode::CpuiIntAdd);
        d.op_insert_before(newop, op)?;
        Ok(1)
    }
}

rule_struct!(
    /// Eliminate `INT_XOR` in comparisons (`RuleXorCollapse`): `(V ^ W) == 0  =>  V == W`. The
    /// comparison can be `INT_EQUAL` or `INT_NOTEQUAL`. This also supports the form
    /// `(V ^ c) == d  => V == (c^d)`.
    RuleXorCollapse,
    "xorcollapse"
);

impl Rule for RuleXorCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let in1 = inp(d, op, 1)?;
        if !is_const(d, in1) {
            return Ok(0);
        }
        let in0 = inp(d, op, 0)?;
        let Some(xorop) = vn(d, in0).def() else { return Ok(0) };
        if code(d, xorop) != OpCode::CpuiIntXor {
            return Ok(0);
        }
        if vn(d, in0).lone_descend().is_none() {
            return Ok(0);
        }
        let coeff1 = off_of(d, in1);
        let xorvn = inp(d, xorop, 1)?;
        let xor0 = inp(d, xorop, 0)?;
        if is_free(d, xor0) {
            return Ok(0); // This will be propagated
        }
        if !is_const(d, xorvn) {
            if coeff1 != 0 {
                return Ok(0);
            }
            if is_free(d, xorvn) {
                return Ok(0);
            }
            d.op_set_input(env, op, xorvn, 1)?; // Move term to other side
            d.op_set_input(env, op, xor0, 0)?;
            return Ok(1);
        }
        let coeff2 = off_of(d, xorvn);
        if coeff2 == 0 {
            return Ok(0);
        }
        let constvn = d.new_constant(env, size_of(d, in1), coeff1 ^ coeff2)?;
        d.copy_symbol_if_valid(env, constvn, xorvn)?;
        d.op_set_input(env, op, constvn, 1)?;
        d.op_set_input(env, op, xor0, 0)?;
        Ok(1)
    }
}

rule_struct!(
    /// Collapse constants in an additive or multiplicative expression (`RuleAddMultCollapse`):
    ///  - `((V + c) + d)  =>  V + (c+d)`
    ///  - `((V * c) * d)  =>  V * (c*d)`
    ///  - `((V + (W + c)) + d)  =>  (W + (c+d)) + V`
    RuleAddMultCollapse,
    "addmultcollapse"
);

/// `op->getOpcode()->evaluateBinary(sz, sz, a, b)`.
fn eval_binary(env: &FuncEnvMut<'_, '_>, opc: OpCode, sz: i32, a: u64, b: u64) -> CoreResult<u64> {
    let behave = env.arch.behavior(opc).ok_or_else(|| CoreError::low("No behavior for op-code"))?;
    Ok(behave.evaluate_binary(sz, sz, a, b)?)
}

impl Rule for RuleAddMultCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAdd, OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let opc = code(d, op);
        // Constant is in c0, other is in sub
        let c0 = inp(d, op, 1)?;
        if !is_const(d, c0) {
            return Ok(0); // Neither input is a constant
        }
        let sub = inp(d, op, 0)?;
        // Find other constant one level down
        let Some(subop) = def_of(d, sub) else { return Ok(0) };
        if code(d, subop) != opc {
            return Ok(0); // Must be same exact operation
        }
        let c1 = inp(d, subop, 1)?;
        let c0size = size_of(d, c0);
        if !is_const(d, c1) {
            // a = ((stackbase + c1) + othervn) + c0  =>       (stackbase + c0 + c1) + othervn
            // This lets two constant offsets get added together even in the case where there is:
            //    another term getting added in AND
            //    the result of the intermediate sum is used more than once  (otherwise collectterms should pick it up)
            if opc != OpCode::CpuiIntAdd {
                return Ok(0);
            }
            for i in 0..2 {
                let othervn = inp(d, subop, i)?;
                if is_const(d, othervn) || is_free(d, othervn) {
                    continue;
                }
                let sub2 = inp(d, subop, 1 - i)?;
                let Some(baseop) = def_of(d, sub2) else { continue };
                if code(d, baseop) != OpCode::CpuiIntAdd {
                    continue;
                }
                let c1 = inp(d, baseop, 1)?;
                if !is_const(d, c1) {
                    continue;
                }
                let basevn = inp(d, baseop, 0)?;
                // Only apply this particular case if we are adding to a base pointer
                // because this adds a new add operation
                if !vn(d, basevn).is_spacebase() || !vn(d, basevn).is_input() {
                    continue;
                }
                let val = eval_binary(env, opc, c0size, off_of(d, c0), off_of(d, c1))?;
                let newvn = d.new_constant(env, c0size, val)?;
                if vn(d, c0).symbol_entry().is_some() {
                    d.copy_symbol_if_valid(env, newvn, c0)?;
                } else if vn(d, c1).symbol_entry().is_some() {
                    d.copy_symbol_if_valid(env, newvn, c1)?;
                }
                let pc = po(d, op).addr();
                let newop = d.new_op(2, pc);
                d.op_set_opcode(newop, OpCode::CpuiIntAdd);
                let newout = d.new_unique_out(env, c0size, newop)?;
                d.op_set_input(env, newop, basevn, 0)?;
                d.op_set_input(env, newop, newvn, 1)?;
                d.op_insert_before(newop, op)?;
                d.op_set_input(env, op, newout, 0)?;
                d.op_set_input(env, op, othervn, 1)?;
                return Ok(1);
            }
            return Ok(0);
        }
        let sub2 = inp(d, subop, 0)?;
        if is_free(d, sub2) {
            return Ok(0);
        }
        let val = eval_binary(env, opc, c0size, off_of(d, c0), off_of(d, c1))?;
        let newvn = d.new_constant(env, c0size, val)?;
        if vn(d, c0).symbol_entry().is_some() {
            d.copy_symbol_if_valid(env, newvn, c0)?;
        } else if vn(d, c1).symbol_entry().is_some() {
            d.copy_symbol_if_valid(env, newvn, c1)?;
        }
        d.op_set_input(env, op, newvn, 1)?; // Replace c0 with c0+c1 or c0*c1
        d.op_set_input(env, op, sub2, 0)?; // Replace sub with sub2
        Ok(1)
    }
}

rule_struct!(
    /// Eliminate any `INT_AND` when the bits it zeroes out are discarded by a shift
    /// (`RuleShiftAnd`). This also allows for bits that aren't discarded but are already zero.
    RuleShiftAnd,
    "shiftand"
);

impl Rule for RuleShiftAnd {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight, OpCode::CpuiIntLeft, OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(0);
        }
        let shiftin = inp(d, op, 0)?;
        let Some(andop) = def_of(d, shiftin) else { return Ok(0) };
        if code(d, andop) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let maskvn = inp(d, andop, 1)?;
        if !is_const(d, maskvn) {
            return Ok(0);
        }
        let mut mask = off_of(d, maskvn);
        let invn = inp(d, andop, 0)?;
        if is_free(d, invn) {
            return Ok(0);
        }
        let mut opc = code(d, op);
        let sa: i64;
        if opc == OpCode::CpuiIntRight || opc == OpCode::CpuiIntLeft {
            sa = off_of(d, cvn) as i32 as i64;
        } else {
            let s = leastsigbit_set(off_of(d, cvn)); // Make sure the multiply is really a shift
            if s <= 0 {
                return Ok(0);
            }
            if shl(1, s as i64) != off_of(d, cvn) {
                return Ok(0);
            }
            sa = s as i64;
            opc = OpCode::CpuiIntLeft; // Treat CPUI_INT_MULT as CPUI_INT_LEFT
        }
        let mut nzm = vn(d, invn).nz_mask();
        let fullmask = calc_mask(size_of(d, invn));
        if opc == OpCode::CpuiIntRight {
            nzm = shr(nzm, sa);
            mask = shr(mask, sa);
        } else {
            nzm = shl(nzm, sa);
            mask = shl(mask, sa);
            nzm &= fullmask;
            mask &= fullmask;
        }
        if (mask & nzm) != nzm {
            return Ok(0);
        }
        d.op_set_input(env, op, invn, 0)?; // Bypass the INT_AND
        Ok(1)
    }
}
