//! Division rules of batch d: `RuleSignDiv2`, `RuleDivChain`, `RuleSignForm`, `RuleSignForm2`,
//! `RuleSignNearMult`, `RuleModOpt`, `RuleSignMod2nOpt`, `RuleSignMod2Opt` and `RuleSignMod2nOpt2`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, mostsigbit_set, popcount, signbit_negative};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, size_of, vn};

rule_struct!(
    /// Convert `INT_SRIGHT` form into `INT_SDIV` (`RuleSignDiv2`): `(V + -1*(V s>> 31)) s>> 1  =>  V s/ 2`.
    RuleSignDiv2,
    "signdiv2"
);

impl Rule for RuleSignDiv2 {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let sa = inp(d, op, 1)?;
        if !is_const(d, sa) || off_of(d, sa) != 1 {
            return Ok(0);
        }
        let addout = inp(d, op, 0)?;
        let Some(addop) = def_of(d, addout) else { return Ok(0) };
        if code(d, addop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let mut found: Option<VarnodeId> = None;
        for i in 0..2 {
            let multout = inp(d, addop, i)?;
            let Some(multop) = def_of(d, multout) else { continue };
            if code(d, multop) != OpCode::CpuiIntMult {
                continue;
            }
            let neg = inp(d, multop, 1)?;
            if !is_const(d, neg) || off_of(d, neg) != calc_mask(size_of(d, neg)) {
                continue;
            }
            let shiftout = inp(d, multop, 0)?;
            let Some(shiftop) = def_of(d, shiftout) else { continue };
            if code(d, shiftop) != OpCode::CpuiIntSright {
                continue;
            }
            let shift = inp(d, shiftop, 1)?;
            if !is_const(d, shift) {
                continue;
            }
            let n = off_of(d, shift) as i32;
            let a = inp(d, shiftop, 0)?;
            if a != inp(d, addop, 1 - i)? {
                continue;
            }
            if n != 8 * size_of(d, a) - 1 {
                continue;
            }
            if is_free(d, a) {
                continue;
            }
            found = Some(a);
            break;
        }
        let Some(a) = found else { return Ok(0) };
        d.op_set_input(env, op, a, 0)?;
        let two = d.new_constant(env, size_of(d, a), 2)?;
        d.op_set_input(env, op, two, 1)?;
        d.op_set_opcode(op, OpCode::CpuiIntSdiv);
        Ok(1)
    }
}

rule_struct!(
    /// Collapse two consecutive divisions (`RuleDivChain`): `(x / c1) / c2  =>  x / (c1*c2)`.
    RuleDivChain,
    "divchain"
);

impl Rule for RuleDivChain {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntDiv, OpCode::CpuiIntSdiv]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let opc2 = code(d, op);
        let const_vn2 = inp(d, op, 1)?;
        if !is_const(d, const_vn2) {
            return Ok(0);
        }
        let v = inp(d, op, 0)?;
        let Some(div_op) = def_of(d, v) else { return Ok(0) };
        let opc1 = code(d, div_op);
        if opc1 != opc2 && (opc2 != OpCode::CpuiIntDiv || opc1 != OpCode::CpuiIntRight) {
            return Ok(0);
        }
        let const_vn1 = inp(d, div_op, 1)?;
        if !is_const(d, const_vn1) {
            return Ok(0);
        }
        // If the intermediate result is being used elsewhere, don't apply: collapsing the
        // divisions would likely interfere with the modulo rules
        if vn(d, v).lone_descend().is_none() {
            return Ok(0);
        }
        let mut val1 = if opc1 == opc2 {
            off_of(d, const_vn1)
        } else {
            // Unsigned case with INT_RIGHT
            shl(1, i64::from(off_of(d, const_vn1) as i32))
        };
        let base_vn = inp(d, div_op, 0)?;
        if is_free(d, base_vn) {
            return Ok(0);
        }
        let sz = size_of(d, v);
        let mut val2 = off_of(d, const_vn2);
        let resval = val1.wrapping_mul(val2) & calc_mask(sz);
        if resval == 0 {
            return Ok(0);
        }
        if signbit_negative(val1, sz) {
            val1 = (!val1).wrapping_add(1) & calc_mask(sz);
        }
        if signbit_negative(val2, sz) {
            val2 = (!val2).wrapping_add(1) & calc_mask(sz);
        }
        let bitcount = mostsigbit_set(val1) + mostsigbit_set(val2) + 2;
        if opc2 == OpCode::CpuiIntDiv && bitcount > sz * 8 {
            return Ok(0); // Unsigned overflow
        }
        if opc2 == OpCode::CpuiIntSdiv && bitcount > sz * 8 - 2 {
            return Ok(0); // Signed overflow
        }
        d.op_set_input(env, op, base_vn, 0)?;
        let c = d.new_constant(env, sz, resval)?;
        d.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Normalize sign extraction (`RuleSignForm`): `sub(sext(V),c)  =>  V s>> 31`.
    RuleSignForm,
    "signform"
);

impl Rule for RuleSignForm {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let sextout = inp(d, op, 0)?;
        let Some(sextop) = def_of(d, sextout) else { return Ok(0) };
        if code(d, sextop) != OpCode::CpuiIntSext {
            return Ok(0);
        }
        let a = inp(d, sextop, 0)?;
        if size_of(d, a) != size_of(d, outp(d, op)?) {
            return Ok(0);
        }
        let c = off_of(d, inp(d, op, 1)?) as i32;
        if c < size_of(d, a) {
            return Ok(0);
        }
        if is_free(d, a) {
            return Ok(0);
        }
        d.op_set_input(env, op, a, 0)?;
        let n = 8 * size_of(d, a) - 1;
        let nvn = d.new_constant(env, 4, n as u64)?;
        d.op_set_input(env, op, nvn, 1)?;
        d.op_set_opcode(op, OpCode::CpuiIntSright);
        Ok(1)
    }
}

rule_struct!(
    /// Normalize sign extraction (`RuleSignForm2`): `sub(sext(V) * small,c) s>> 31  =>  V s>> 31`.
    ///
    /// V and small must be small enough so that there is no overflow in the `INT_MULT`. The
    /// `SUBPIECE` must be extracting the high part of the `INT_MULT`.
    RuleSignForm2,
    "signform2"
);

impl Rule for RuleSignForm2 {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let const_vn = inp(d, op, 1)?;
        if !is_const(d, const_vn) {
            return Ok(0);
        }
        let in_vn = inp(d, op, 0)?;
        let sizeout = size_of(d, in_vn);
        if off_of(d, const_vn) as i32 != sizeout * 8 - 1 {
            return Ok(0);
        }
        let Some(sub_op) = def_of(d, in_vn) else { return Ok(0) };
        if code(d, sub_op) != OpCode::CpuiSubpiece {
            return Ok(0);
        }
        let c = off_of(d, inp(d, sub_op, 1)?) as i32;
        let mult_out = inp(d, sub_op, 0)?;
        let mult_size = size_of(d, mult_out);
        if c + sizeout != mult_size {
            return Ok(0); // Must be extracting high part
        }
        let Some(mult_op) = def_of(d, mult_out) else { return Ok(0) };
        if code(d, mult_op) != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let mut found: Option<(usize, OpId)> = None;
        for slot in 0..2 {
            // Search for the INT_SEXT
            let v = inp(d, mult_op, slot)?;
            let Some(sext_op) = def_of(d, v) else { continue };
            if code(d, sext_op) == OpCode::CpuiIntSext {
                found = Some((slot, sext_op));
                break;
            }
        }
        let Some((slot, sext_op)) = found else { return Ok(0) };
        let a = inp(d, sext_op, 0)?;
        if is_free(d, a) || size_of(d, a) != sizeout {
            return Ok(0);
        }
        let other_vn = inp(d, mult_op, 1 - slot)?;
        // other_vn must be a positive integer and small enough so the INT_MULT can't overflow into the sign-bit
        if is_const(d, other_vn) {
            if off_of(d, other_vn) > calc_mask(sizeout) {
                return Ok(0);
            }
            if 2 * sizeout > mult_size {
                return Ok(0);
            }
        } else if let Some(zext_op) = def_of(d, other_vn) {
            if code(d, zext_op) != OpCode::CpuiIntZext {
                return Ok(0);
            }
            if size_of(d, inp(d, zext_op, 0)?) + sizeout > mult_size {
                return Ok(0);
            }
        } else {
            return Ok(0);
        }
        d.op_set_input(env, op, a, 0)?;
        // The C++ rule ends `return 0` although the input has been replaced
        Ok(0)
    }
}

rule_struct!(
    /// Simplify division form (`RuleSignNearMult`): `(V + (V s>> 0x1f)>>(32-n)) & (-1<<n)  =>  (V s/ 2^n) * 2^n`.
    RuleSignNearMult,
    "signnearmult"
);

impl Rule for RuleSignNearMult {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mask_vn = inp(d, op, 1)?;
        if !is_const(d, mask_vn) {
            return Ok(0);
        }
        let Some(addop) = def_of(d, inp(d, op, 0)?) else { return Ok(0) };
        if code(d, addop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let mut found: Option<(usize, VarnodeId, OpId)> = None;
        for i in 0..2 {
            let shiftvn = inp(d, addop, i)?;
            let Some(unshiftop) = def_of(d, shiftvn) else { continue };
            if code(d, unshiftop) == OpCode::CpuiIntRight && is_const(d, inp(d, unshiftop, 1)?) {
                found = Some((i, shiftvn, unshiftop));
                break;
            }
        }
        let Some((i, shiftvn, unshiftop)) = found else { return Ok(0) };
        let x = inp(d, addop, 1 - i)?;
        if is_free(d, x) {
            return Ok(0);
        }
        let mut n = off_of(d, inp(d, unshiftop, 1)?) as i32;
        if n <= 0 {
            return Ok(0);
        }
        n = size_of(d, shiftvn) * 8 - n;
        if n <= 0 {
            return Ok(0);
        }
        let mut mask = calc_mask(size_of(d, shiftvn));
        mask = shl(mask, i64::from(n)) & mask;
        if mask != off_of(d, mask_vn) {
            return Ok(0);
        }
        let sgnvn = inp(d, unshiftop, 0)?;
        let Some(sshiftop) = def_of(d, sgnvn) else { return Ok(0) };
        if code(d, sshiftop) != OpCode::CpuiIntSright {
            return Ok(0);
        }
        let sshift_sa = inp(d, sshiftop, 1)?;
        if !is_const(d, sshift_sa) {
            return Ok(0);
        }
        if inp(d, sshiftop, 0)? != x {
            return Ok(0);
        }
        let val = off_of(d, sshift_sa) as i32;
        if val != 8 * size_of(d, x) - 1 {
            return Ok(0);
        }
        let pow = shl(1, i64::from(n));
        let xsize = size_of(d, x);
        let pc = po(d, op).addr();
        let newdiv = d.new_op(2, pc);
        d.op_set_opcode(newdiv, OpCode::CpuiIntSdiv);
        let divvn = d.new_unique_out(env, xsize, newdiv)?;
        d.op_set_input(env, newdiv, x, 0)?;
        let c = d.new_constant(env, xsize, pow)?;
        d.op_set_input(env, newdiv, c, 1)?;
        d.op_insert_before(newdiv, op)?;

        d.op_set_opcode(op, OpCode::CpuiIntMult);
        d.op_set_input(env, op, divvn, 0)?;
        let c = d.new_constant(env, xsize, pow)?;
        d.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify expressions that optimize `INT_REM` and `INT_SREM` (`RuleModOpt`).
    RuleModOpt,
    "modopt"
);

impl Rule for RuleModOpt {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntDiv, OpCode::CpuiIntSdiv]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let x = inp(d, op, 0)?;
        let div = inp(d, op, 1)?;
        let outvn = outp(d, op)?;
        for multop in readers(d, outvn) {
            if code(d, multop) != OpCode::CpuiIntMult {
                continue;
            }
            let mut div2 = inp(d, multop, 1)?;
            if div2 == outvn {
                div2 = inp(d, multop, 0)?;
            }
            // Check that div is 2's complement of div2
            if is_const(d, div2) {
                if !is_const(d, div) {
                    continue;
                }
                let mask = calc_mask(size_of(d, div2));
                if ((off_of(d, div2) ^ mask).wrapping_add(1) & mask) != off_of(d, div) {
                    continue;
                }
            } else {
                let Some(negop) = def_of(d, div2) else { continue };
                if code(d, negop) != OpCode::CpuiInt2comp {
                    continue;
                }
                if inp(d, negop, 0)? != div {
                    continue;
                }
            }
            let outvn2 = outp(d, multop)?;
            for addop in readers(d, outvn2) {
                if code(d, addop) != OpCode::CpuiIntAdd {
                    continue;
                }
                let mut lvn = inp(d, addop, 0)?;
                if lvn == outvn2 {
                    lvn = inp(d, addop, 1)?;
                }
                if lvn != x {
                    continue;
                }
                d.op_set_input(env, addop, x, 0)?;
                if is_const(d, div) {
                    let c = d.new_constant(env, size_of(d, div), off_of(d, div))?;
                    d.op_set_input(env, addop, c, 1)?;
                } else {
                    d.op_set_input(env, addop, div, 1)?;
                }
                // Remainder of proper signedness
                let rem = if code(d, op) == OpCode::CpuiIntDiv { OpCode::CpuiIntRem } else { OpCode::CpuiIntSrem };
                d.op_set_opcode(addop, rem);
                return Ok(1);
            }
        }
        Ok(0)
    }
}

/// Verify that `out_vn` is a sign extraction of the form `V s>> 63`
/// (`RuleSignMod2nOpt::checkSignExtraction`). Returns the varnode whose sign is extracted.
fn check_sign_extraction(d: &Funcdata, out_vn: VarnodeId) -> CoreResult<Option<VarnodeId>> {
    let Some(sign_op) = def_of(d, out_vn) else { return Ok(None) };
    if code(d, sign_op) != OpCode::CpuiIntSright {
        return Ok(None);
    }
    let const_vn = inp(d, sign_op, 1)?;
    if !is_const(d, const_vn) {
        return Ok(None);
    }
    let val = off_of(d, const_vn) as i32;
    let res_vn = inp(d, sign_op, 0)?;
    let insize = size_of(d, res_vn);
    if val != insize * 8 - 1 {
        return Ok(None);
    }
    Ok(Some(res_vn))
}

rule_struct!(
    /// Convert `INT_SREM` forms (`RuleSignMod2nOpt`):
    /// `(V + (sign >> (64-n)) & (2^n-1)) - (sign >> (64-n)  =>  V s% 2^n`.
    ///
    /// Note: `sign = V s>> 63`. The `INT_AND` may be performed on a truncated result and then re-extended.
    RuleSignMod2nOpt,
    "signmod2nopt"
);

impl Rule for RuleSignMod2nOpt {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let sa = inp(d, op, 1)?;
        if !is_const(d, sa) {
            return Ok(0);
        }
        let shift_amt = off_of(d, sa) as i32;
        let Some(a) = check_sign_extraction(d, inp(d, op, 0)?)? else { return Ok(0) };
        if is_free(d, a) {
            return Ok(0);
        }
        let correct_vn = outp(d, op)?;
        let n = size_of(d, a) * 8 - shift_amt;
        let mask = shl(1, i64::from(n)).wrapping_sub(1);
        for multop in readers(d, correct_vn) {
            if code(d, multop) != OpCode::CpuiIntMult {
                continue;
            }
            let negone = inp(d, multop, 1)?;
            if !is_const(d, negone) {
                continue;
            }
            if off_of(d, negone) != calc_mask(size_of(d, correct_vn)) {
                continue;
            }
            let mult_out = outp(d, multop)?;
            let Some(base_op) = vn(d, mult_out).lone_descend() else { continue };
            if code(d, base_op) != OpCode::CpuiIntAdd {
                continue;
            }
            let Some(mslot) = po(d, base_op).get_slot(mult_out) else { continue };
            let slot = 1 - mslot;
            let mut and_out = inp(d, base_op, slot)?;
            let Some(mut and_op) = def_of(d, and_out) else { continue };
            let mut trunc_size: i32 = -1;
            if code(d, and_op) == OpCode::CpuiIntZext {
                // Look for intervening extension after INT_AND
                and_out = inp(d, and_op, 0)?;
                let Some(inner) = def_of(d, and_out) else { continue };
                and_op = inner;
                if code(d, and_op) != OpCode::CpuiIntAnd {
                    continue;
                }
                trunc_size = size_of(d, and_out); // If so we have a truncated form
            } else if code(d, and_op) != OpCode::CpuiIntAnd {
                continue;
            }

            let const_vn = inp(d, and_op, 1)?;
            if !is_const(d, const_vn) {
                continue;
            }
            if off_of(d, const_vn) != mask {
                continue;
            }
            let add_out = inp(d, and_op, 0)?;
            let Some(add_op) = def_of(d, add_out) else { continue };
            if code(d, add_op) != OpCode::CpuiIntAdd {
                continue;
            }
            // Search for "a" as one of the inputs to add_op
            let mut a_slot = None;
            for s in 0..2 {
                let mut v = inp(d, add_op, s)?;
                if trunc_size >= 0 {
                    let Some(sub_op) = def_of(d, v) else { continue };
                    if code(d, sub_op) != OpCode::CpuiSubpiece {
                        continue;
                    }
                    if off_of(d, inp(d, sub_op, 1)?) != 0 {
                        continue;
                    }
                    v = inp(d, sub_op, 0)?;
                }
                if a == v {
                    a_slot = Some(s);
                    break;
                }
            }
            let Some(a_slot) = a_slot else { continue };
            // Verify that the other input to add_op is an INT_RIGHT by shift_amt
            let ext_vn = inp(d, add_op, 1 - a_slot)?;
            let Some(shift_op) = def_of(d, ext_vn) else { continue };
            if code(d, shift_op) != OpCode::CpuiIntRight {
                continue;
            }
            let const_vn = inp(d, shift_op, 1)?;
            if !is_const(d, const_vn) {
                continue;
            }
            let mut shiftval = off_of(d, const_vn) as i32;
            if trunc_size >= 0 {
                shiftval += (size_of(d, a) - trunc_size) * 8;
            }
            if shiftval != shift_amt {
                continue;
            }
            // Verify that the input to INT_RIGHT is a sign extraction of "a"
            let Some(mut ext_vn) = check_sign_extraction(d, inp(d, shift_op, 0)?)? else { continue };
            if trunc_size >= 0 {
                let Some(sub_op) = def_of(d, ext_vn) else { continue };
                if code(d, sub_op) != OpCode::CpuiSubpiece {
                    continue;
                }
                if off_of(d, inp(d, sub_op, 1)?) as i32 != trunc_size {
                    continue;
                }
                ext_vn = inp(d, sub_op, 0)?;
            }
            if a != ext_vn {
                continue;
            }

            d.op_set_opcode(base_op, OpCode::CpuiIntSrem);
            d.op_set_input(env, base_op, a, 0)?;
            let c = d.new_constant(env, size_of(d, a), mask.wrapping_add(1))?;
            d.op_set_input(env, base_op, c, 1)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Convert `INT_SREM` form (`RuleSignMod2Opt`): `(V - sign)&1 + sign  =>  V s% 2`.
    ///
    /// Note: `sign = V s>> 63`. The `INT_AND` may be performed on a truncated result and then
    /// re-extended. This is a specialized form of [`RuleSignMod2nOpt`].
    RuleSignMod2Opt,
    "signmod2opt"
);

impl Rule for RuleSignMod2Opt {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let const_vn = inp(d, op, 1)?;
        if !is_const(d, const_vn) || off_of(d, const_vn) != 1 {
            return Ok(0);
        }
        let add_out = inp(d, op, 0)?;
        let Some(add_op) = def_of(d, add_out) else { return Ok(0) };
        if code(d, add_op) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let mut found: Option<(usize, OpId)> = None;
        for mult_slot in 0..2 {
            let v = inp(d, add_op, mult_slot)?;
            let Some(mult_op) = def_of(d, v) else { continue };
            if code(d, mult_op) != OpCode::CpuiIntMult {
                continue;
            }
            let cv = inp(d, mult_op, 1)?;
            if !is_const(d, cv) {
                continue;
            }
            if off_of(d, cv) == calc_mask(size_of(d, cv)) {
                // Check for INT_MULT by -1
                found = Some((mult_slot, mult_op));
                break;
            }
        }
        let Some((mult_slot, mult_op)) = found else { return Ok(0) };
        let Some(mut base) = check_sign_extraction(d, inp(d, mult_op, 0)?)? else { return Ok(0) };
        let mut other_base = inp(d, add_op, 1 - mult_slot)?;
        let mut trunc = false;
        if base != other_base {
            let (Some(sub_op), Some(other_def)) = (def_of(d, base), def_of(d, other_base)) else { return Ok(0) };
            if code(d, sub_op) != OpCode::CpuiSubpiece {
                return Ok(0);
            }
            let trunc_amt = off_of(d, inp(d, sub_op, 1)?) as i32;
            if trunc_amt + size_of(d, base) != size_of(d, inp(d, sub_op, 0)?) {
                return Ok(0); // Must truncate all but high part
            }
            base = inp(d, sub_op, 0)?;
            if code(d, other_def) != OpCode::CpuiSubpiece {
                return Ok(0);
            }
            if off_of(d, inp(d, other_def, 1)?) != 0 {
                return Ok(0);
            }
            other_base = inp(d, other_def, 0)?;
            if other_base != base {
                return Ok(0);
            }
            trunc = true;
        }
        if is_free(d, base) {
            return Ok(0);
        }
        let mut and_out = outp(d, op)?;
        if trunc {
            let Some(ext_op) = vn(d, and_out).lone_descend() else { return Ok(0) };
            if code(d, ext_op) != OpCode::CpuiIntZext {
                return Ok(0);
            }
            and_out = outp(d, ext_op)?;
        }
        for root_op in readers(d, and_out) {
            if code(d, root_op) != OpCode::CpuiIntAdd {
                continue;
            }
            let Some(slot) = po(d, root_op).get_slot(and_out) else { continue };
            let ob = check_sign_extraction(d, inp(d, root_op, 1 - slot)?)?;
            if ob != Some(base) {
                continue;
            }
            d.op_set_opcode(root_op, OpCode::CpuiIntSrem);
            d.op_set_input(env, root_op, base, 0)?;
            let two = d.new_constant(env, size_of(d, base), 2)?;
            d.op_set_input(env, root_op, two, 1)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Convert `INT_SREM` form (`RuleSignMod2nOpt2`): `V - (Vadj & ~(2^n-1)) =>  V s% 2^n`.
    ///
    /// Note: `Vadj = (V<0) ? V + 2^n-1 : V`.
    RuleSignMod2nOpt2,
    "signmod2nopt2"
);

/// Verify a form of `V - (V s>> 0x3f)` rooted at the `INT_ADD` `op` (`checkSignExtForm`).
/// Returns V.
fn check_sign_ext_form(d: &Funcdata, op: OpId) -> CoreResult<Option<VarnodeId>> {
    for slot in 0..2 {
        let minus_vn = inp(d, op, slot)?;
        let Some(mult_op) = def_of(d, minus_vn) else { continue };
        if code(d, mult_op) != OpCode::CpuiIntMult {
            continue;
        }
        let const_vn = inp(d, mult_op, 1)?;
        if !is_const(d, const_vn) {
            continue;
        }
        if off_of(d, const_vn) != calc_mask(size_of(d, const_vn)) {
            continue;
        }
        let base = inp(d, op, 1 - slot)?;
        let sign_ext = inp(d, mult_op, 0)?;
        let Some(shift_op) = def_of(d, sign_ext) else { continue };
        if code(d, shift_op) != OpCode::CpuiIntSright {
            continue;
        }
        if inp(d, shift_op, 0)? != base {
            continue;
        }
        let const_vn = inp(d, shift_op, 1)?;
        if !is_const(d, const_vn) {
            continue;
        }
        if off_of(d, const_vn) as i32 != 8 * size_of(d, base) - 1 {
            continue;
        }
        return Ok(Some(base));
    }
    Ok(None)
}

/// Verify an *if* block like `V = (V s< 0) ? V + 2^n-1 : V`; `op` is the `MULTIEQUAL` and `npow`
/// the constant 2^n (`checkMultiequalForm`). Returns V.
fn check_multiequal_form(d: &Funcdata, op: OpId, npow: u64) -> CoreResult<Option<VarnodeId>> {
    if po(d, op).num_input() != 2 {
        return Ok(None);
    }
    let npow = npow.wrapping_sub(1); // 2^n - 1
    let mut found: Option<(usize, VarnodeId)> = None;
    for slot in 0..2 {
        let add_out = inp(d, op, slot)?;
        let Some(add_op) = def_of(d, add_out) else { continue };
        if code(d, add_op) != OpCode::CpuiIntAdd {
            continue;
        }
        let const_vn = inp(d, add_op, 1)?;
        if !is_const(d, const_vn) {
            continue;
        }
        if off_of(d, const_vn) != npow {
            continue;
        }
        let base = inp(d, add_op, 0)?;
        if inp(d, op, 1 - slot)? == base {
            found = Some((slot, base));
            break;
        }
    }
    let Some((slot, base)) = found else { return Ok(None) };
    let Some(bl) = po(d, op).parent() else { return Ok(None) };
    let blocks = &d.graph.blocks;
    let is_inner = |b: BlockId| blocks[b].size_out() == 1 && blocks[b].size_in() == 1;
    let mut inner_slot = 0;
    let mut inner = blocks[bl].in_block(inner_slot);
    if !is_inner(inner) {
        inner_slot = 1;
        inner = blocks[bl].in_block(inner_slot);
        if !is_inner(inner) {
            return Ok(None);
        }
    }
    let decision = blocks[inner].in_block(0);
    if blocks[bl].in_block(1 - inner_slot) != decision {
        return Ok(None);
    }
    let Some(cbranch) = blocks.last_op_of(decision) else { return Ok(None) };
    if code(d, cbranch) != OpCode::CpuiCbranch {
        return Ok(None);
    }
    let bool_vn = inp(d, cbranch, 1)?;
    let Some(less_op) = def_of(d, bool_vn) else { return Ok(None) };
    if code(d, less_op) != OpCode::CpuiIntSless {
        return Ok(None);
    }
    let zero = inp(d, less_op, 1)?;
    if !is_const(d, zero) || off_of(d, zero) != 0 {
        return Ok(None);
    }
    let neg_block =
        if po(d, cbranch).is_boolean_flip() { blocks[decision].false_out() } else { blocks[decision].true_out() };
    let neg_slot = if neg_block == inner { inner_slot } else { 1 - inner_slot };
    if neg_slot != slot {
        return Ok(None);
    }
    Ok(Some(base))
}

impl Rule for RuleSignMod2nOpt2 {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let const_vn = inp(d, op, 1)?;
        if !is_const(d, const_vn) {
            return Ok(0);
        }
        let mask = calc_mask(size_of(d, const_vn));
        if off_of(d, const_vn) != mask {
            return Ok(0); // Must be INT_MULT by -1
        }
        let and_out = inp(d, op, 0)?;
        let Some(and_op) = def_of(d, and_out) else { return Ok(0) };
        if code(d, and_op) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let const_vn = inp(d, and_op, 1)?;
        if !is_const(d, const_vn) {
            return Ok(0);
        }
        let npow = (!off_of(d, const_vn)).wrapping_add(1) & mask;
        if popcount(npow) != 1 {
            return Ok(0); // const_vn must be of form 11111..000..
        }
        if npow == 1 {
            return Ok(0);
        }
        let adj_vn = inp(d, and_op, 0)?;
        let Some(adj_op) = def_of(d, adj_vn) else { return Ok(0) };
        let base = match code(d, adj_op) {
            OpCode::CpuiIntAdd => {
                if npow != 2 {
                    return Ok(0); // Special mod 2 form
                }
                check_sign_ext_form(d, adj_op)?
            }
            OpCode::CpuiMultiequal => check_multiequal_form(d, adj_op, npow)?,
            _ => return Ok(0),
        };
        let Some(base) = base else { return Ok(0) };
        if is_free(d, base) {
            return Ok(0);
        }
        let mult_out = outp(d, op)?;
        for root_op in readers(d, mult_out) {
            if code(d, root_op) != OpCode::CpuiIntAdd {
                continue;
            }
            let Some(slot) = po(d, root_op).get_slot(mult_out) else { continue };
            if inp(d, root_op, 1 - slot)? != base {
                continue;
            }
            if slot == 0 {
                d.op_set_input(env, root_op, base, 0)?;
            }
            let c = d.new_constant(env, size_of(d, base), npow)?;
            d.op_set_input(env, root_op, c, 1)?;
            d.op_set_opcode(root_op, OpCode::CpuiIntSrem);
            return Ok(1);
        }
        Ok(0)
    }
}
