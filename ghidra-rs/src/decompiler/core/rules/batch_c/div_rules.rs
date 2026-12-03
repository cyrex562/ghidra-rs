//! Rules around optimized division: `RuleSubNormal`, `RulePositiveDiv`, `RuleDivTermAdd`,
//! `RuleDivTermAdd2` and `RuleDivOpt`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, count_leading_zeros, popcount};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, Varnode, VarnodeId};
use crate::decompiler::core::multiprecision::{
    add128, leftshift128, set_u128, subtract128, udiv128, uless128, ulessequal128, U128Words,
};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, size_of, vn};

/// `Varnode::isConstantExtended`: the 128-bit value of `v` if it is a constant or extended from
/// constants.
fn constant_extended(d: &Funcdata, v: VarnodeId) -> Option<U128Words> {
    Varnode::constant_extended(v, &d.graph.ir.vbank, &d.graph.view())
}

// ================================================================================================
// RuleSubNormal
// ================================================================================================

rule_struct!(
    /// Pull-back `SUBPIECE` through `INT_RIGHT` and `INT_SRIGHT` (`RuleSubNormal`).
    ///
    /// The form looks like `sub( V>>n ,c )  =>  sub( V, c+k/8 ) >> (n-k)  where k = (n/8)*8` or
    /// `sub( V>>n, c )  =>  ext( sub( V, c+k/8 ) )  if n is big`.
    RuleSubNormal,
    "subnormal"
);

impl Rule for RuleSubNormal {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let shiftout = inp(d, op, 0)?;
        let Some(shiftop) = def_of(d, shiftout) else { return Ok(0) };
        let mut opc = code(d, shiftop);
        if opc != OpCode::CpuiIntRight && opc != OpCode::CpuiIntSright {
            return Ok(0);
        }
        if !is_const(d, inp(d, shiftop, 1)?) {
            return Ok(0);
        }
        let a = inp(d, shiftop, 0)?;
        if is_free(d, a) {
            return Ok(0);
        }
        let outvn = outp(d, op)?;
        if vn(d, outvn).is_precis_hi() || vn(d, outvn).is_precis_lo() {
            return Ok(0);
        }
        let mut n = off_of(d, inp(d, shiftop, 1)?) as i32;
        let mut c = off_of(d, inp(d, op, 1)?) as i32;
        let mut k = n / 8;
        let insize = size_of(d, a);
        let outsize = size_of(d, outvn);

        // Total shift + outsize must be greater equal to size of input
        if n + 8 * c + 8 * outsize < 8 * insize && n != k * 8 {
            return Ok(0);
        }

        // If totalcut + remain > original input
        if k + c + outsize > insize {
            let trunc_size = insize - c - k;
            if n == k * 8 && trunc_size > 0 && popcount(trunc_size as u64) == 1 {
                // We need an additional extension
                c += k;
                let pc = po(d, op).addr();
                let newop = d.new_op(2, pc);
                opc = if opc == OpCode::CpuiIntSright { OpCode::CpuiIntSext } else { OpCode::CpuiIntZext };
                d.op_set_opcode(newop, OpCode::CpuiSubpiece);
                d.new_unique_out(env, trunc_size, newop)?;
                d.op_set_input(env, newop, a, 0)?;
                let cc = d.new_constant(env, 4, c as u64)?;
                d.op_set_input(env, newop, cc, 1)?;
                d.op_insert_before(newop, op)?;

                let newout = outp(d, newop)?;
                d.op_set_input(env, op, newout, 0)?;
                d.op_remove_input(&env.view(), op, 1);
                d.op_set_opcode(op, opc);
                return Ok(1);
            }
            k = insize - c - outsize; // Or we can shrink the cut
        }

        // if n == k*8, then a shift is unnecessary
        c += k;
        n -= k * 8;
        if n == 0 {
            // Extra shift is unnecessary
            d.op_set_input(env, op, a, 0)?;
            let cc = d.new_constant(env, 4, c as u64)?;
            d.op_set_input(env, op, cc, 1)?;
            return Ok(1);
        } else if n >= outsize * 8 {
            n = outsize * 8; // Can only shift so far
            if opc == OpCode::CpuiIntSright {
                n -= 1;
            }
        }

        let pc = po(d, op).addr();
        let newop = d.new_op(2, pc);
        d.op_set_opcode(newop, OpCode::CpuiSubpiece);
        d.new_unique_out(env, outsize, newop)?;
        d.op_set_input(env, newop, a, 0)?;
        let cc = d.new_constant(env, 4, c as u64)?;
        d.op_set_input(env, newop, cc, 1)?;
        d.op_insert_before(newop, op)?;

        let newout = outp(d, newop)?;
        d.op_set_input(env, op, newout, 0)?;
        let nc = d.new_constant(env, 4, n as u64)?;
        d.op_set_input(env, op, nc, 1)?;
        d.op_set_opcode(op, opc);
        Ok(1)
    }
}

// ================================================================================================
// RulePositiveDiv
// ================================================================================================

rule_struct!(
    /// Signed division of positive values is unsigned division (`RulePositiveDiv`): if the sign bit
    /// of both the numerator and denominator of a signed division (or remainder) are zero, convert
    /// to the unsigned form of the operation.
    RulePositiveDiv,
    "positivediv"
);

impl Rule for RulePositiveDiv {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSdiv, OpCode::CpuiIntSrem]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut sa = size_of(d, outp(d, op)?);
        if sa > 8 {
            return Ok(0);
        }
        sa = sa * 8 - 1;
        if (vn(d, inp(d, op, 0)?).nz_mask() >> sa) & 1 != 0 {
            return Ok(0); // Input 0 may be negative
        }
        if (vn(d, inp(d, op, 1)?).nz_mask() >> sa) & 1 != 0 {
            return Ok(0); // Input 1 may be negative
        }
        let opc = if code(d, op) == OpCode::CpuiIntSdiv { OpCode::CpuiIntDiv } else { OpCode::CpuiIntRem };
        d.op_set_opcode(op, opc);
        Ok(1)
    }
}

// ================================================================================================
// RuleDivTermAdd
// ================================================================================================

rule_struct!(
    /// Simplify expressions associated with optimized division expressions (`RuleDivTermAdd`).
    ///
    /// The form looks like `sub(ext(V)*c,b)>>d + V  ->  sub( (ext(V)*(c+2^n))>>n,0)` where
    /// n = d + b*8, and the right-shift signedness (if it exists) matches the extension
    /// signedness.
    RuleDivTermAdd,
    "divtermadd"
);

/// Check for the shift form of the expression (`RuleDivTermAdd::findSubshift`): `sub(V,c)` or
/// `sub(V,c) >> n`. Returns the `SUBPIECE` op, the total truncation in bits `n+c*8` and the shift
/// op-code used (`None` for `CPUI_MAX`, no shift), or `None` if the form does not match.
fn find_subshift(d: &Funcdata, op: OpId) -> CoreResult<Option<(OpId, i32, Option<OpCode>)>> {
    // SUB( .,#c) or SUB(.,#c)>>n  return baseop and n+c*8
    // make SUB is high
    let shiftopc = code(d, op);
    let (subop, mut n, shift) = if shiftopc != OpCode::CpuiSubpiece {
        // Must be right shift
        let v = inp(d, op, 0)?;
        let Some(subop) = def_of(d, v) else { return Ok(None) };
        if code(d, subop) != OpCode::CpuiSubpiece {
            return Ok(None);
        }
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(None);
        }
        (subop, off_of(d, cvn) as i32, Some(shiftopc))
    } else {
        (op, 0, None) // Indicate there was no shift
    };
    let c = off_of(d, inp(d, subop, 1)?) as i32;
    if size_of(d, outp(d, subop)?) + c != size_of(d, inp(d, subop, 0)?) {
        return Ok(None); // SUB is not high
    }
    n += 8 * c;
    Ok(Some((subop, n, shift)))
}

impl Rule for RuleDivTermAdd {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece, OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let Some((subop, n, shiftopc)) = find_subshift(d, op)? else { return Ok(0) };
        if !(0..=127).contains(&n) {
            return Ok(0); // Up to 128-bits (`n` is unsigned in the released source)
        }

        let multvn = inp(d, subop, 0)?;
        let Some(multop) = def_of(d, multvn) else { return Ok(0) };
        if code(d, multop) != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let Some(mut mult_const) = constant_extended(d, inp(d, multop, 1)?) else { return Ok(0) };

        let extvn = inp(d, multop, 0)?;
        let Some(extop) = def_of(d, extvn) else { return Ok(0) };
        match code(d, extop) {
            OpCode::CpuiIntZext => {
                if code(d, op) == OpCode::CpuiIntSright {
                    return Ok(0);
                }
            }
            OpCode::CpuiIntSext => {
                if code(d, op) == OpCode::CpuiIntRight {
                    return Ok(0);
                }
            }
            _ => {}
        }

        let power = leftshift128(&set_u128(1), n); // power = 2^n
        mult_const = add128(&mult_const, &power); // multConst += 2^n
        let x = inp(d, extop, 0)?;

        let out = outp(d, op)?;
        for addop in readers(d, out) {
            if code(d, addop) != OpCode::CpuiIntAdd {
                continue;
            }
            if inp(d, addop, 0)? != x && inp(d, addop, 1)? != x {
                continue;
            }

            // Construct the new constant
            let ext_size = size_of(d, extvn);
            let new_const_vn = d.new_extended_constant(env, ext_size, mult_const, op)?;

            // Construct the new multiply
            let pc = po(d, op).addr();
            let newmultop = d.new_op(2, pc);
            d.op_set_opcode(newmultop, OpCode::CpuiIntMult);
            let newmultvn = d.new_unique_out(env, ext_size, newmultop)?;
            d.op_set_input(env, newmultop, extvn, 0)?;
            d.op_set_input(env, newmultop, new_const_vn, 1)?;
            d.op_insert_before(newmultop, op)?;

            let newshiftop = d.new_op(2, pc);
            d.op_set_opcode(newshiftop, shiftopc.unwrap_or(OpCode::CpuiIntRight));
            let newshiftvn = d.new_unique_out(env, ext_size, newshiftop)?;
            d.op_set_input(env, newshiftop, newmultvn, 0)?;
            let nc = d.new_constant(env, 4, n as u64)?;
            d.op_set_input(env, newshiftop, nc, 1)?;
            d.op_insert_before(newshiftop, op)?;

            d.op_set_opcode(addop, OpCode::CpuiSubpiece);
            d.op_set_input(env, addop, newshiftvn, 0)?;
            let zero = d.new_constant(env, 4, 0)?;
            d.op_set_input(env, addop, zero, 1)?;
            return Ok(1);
        }
        Ok(0)
    }
}

// ================================================================================================
// RuleDivTermAdd2
// ================================================================================================

rule_struct!(
    /// Simplify another expression associated with optimized division (`RuleDivTermAdd2`).
    ///
    /// With `W = sub( zext(V)*c, d)` the rule is `W+((V-W)>>1)   =>   sub( (zext(V)*(c+2^n))>>(n+1),
    /// 0)` where n = d*8. All extensions and right-shifts must be unsigned and n must be equal to
    /// the size of the `SUBPIECE`'s truncation.
    RuleDivTermAdd2,
    "divtermadd2"
);

impl Rule for RuleDivTermAdd2 {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let c1 = inp(d, op, 1)?;
        if !is_const(d, c1) || off_of(d, c1) != 1 {
            return Ok(0);
        }
        let Some(subop) = def_of(d, inp(d, op, 0)?) else { return Ok(0) };
        if code(d, subop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let mut found: Option<(VarnodeId, VarnodeId)> = None; // (compvn, x)
        for i in 0..2 {
            let compvn = inp(d, subop, i)?;
            let Some(compop) = def_of(d, compvn) else { continue };
            if code(d, compop) == OpCode::CpuiIntMult {
                let invn = inp(d, compop, 1)?;
                if is_const(d, invn) && off_of(d, invn) == calc_mask(size_of(d, invn)) {
                    found = Some((compvn, inp(d, subop, 1 - i)?));
                    break;
                }
            }
        }
        let Some((compvn, x)) = found else { return Ok(0) };
        let compop = vn(d, compvn).def().ok_or_else(|| CoreError::low("Written varnode has no op"))?;
        let z = inp(d, compop, 0)?;
        let Some(subpieceop) = def_of(d, z) else { return Ok(0) };
        if code(d, subpieceop) != OpCode::CpuiSubpiece {
            return Ok(0);
        }
        let n = (off_of(d, inp(d, subpieceop, 1)?) as i32).wrapping_mul(8);
        if !(0..=127).contains(&n) || n != 8 * (size_of(d, inp(d, subpieceop, 0)?) - size_of(d, z)) {
            return Ok(0);
        }
        let multvn = inp(d, subpieceop, 0)?;
        let Some(multop) = def_of(d, multvn) else { return Ok(0) };
        if code(d, multop) != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let Some(mut mult_const) = constant_extended(d, inp(d, multop, 1)?) else { return Ok(0) };
        let zextvn = inp(d, multop, 0)?;
        let Some(zextop) = def_of(d, zextvn) else { return Ok(0) };
        if code(d, zextop) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        if inp(d, zextop, 0)? != x {
            return Ok(0);
        }

        let out = outp(d, op)?;
        for addop in readers(d, out) {
            if code(d, addop) != OpCode::CpuiIntAdd {
                continue;
            }
            if inp(d, addop, 0)? != z && inp(d, addop, 1)? != z {
                continue;
            }

            let pow = leftshift128(&set_u128(1), n); // Calculate 2^n
            mult_const = add128(&mult_const, &pow); // multConst = multConst + 2^n
            let zext_size = size_of(d, zextvn);
            let pc = po(d, op).addr();
            let newmultop = d.new_op(2, pc);
            d.op_set_opcode(newmultop, OpCode::CpuiIntMult);
            let newmultvn = d.new_unique_out(env, zext_size, newmultop)?;
            d.op_set_input(env, newmultop, zextvn, 0)?;
            let new_const_vn = d.new_extended_constant(env, zext_size, mult_const, op)?;
            d.op_set_input(env, newmultop, new_const_vn, 1)?;
            d.op_insert_before(newmultop, op)?;

            let newshiftop = d.new_op(2, pc);
            d.op_set_opcode(newshiftop, OpCode::CpuiIntRight);
            let newshiftvn = d.new_unique_out(env, zext_size, newshiftop)?;
            d.op_set_input(env, newshiftop, newmultvn, 0)?;
            let nc = d.new_constant(env, 4, (n + 1) as u64)?;
            d.op_set_input(env, newshiftop, nc, 1)?;
            d.op_insert_before(newshiftop, op)?;

            d.op_set_opcode(addop, OpCode::CpuiSubpiece);
            d.op_set_input(env, addop, newshiftvn, 0)?;
            let zero = d.new_constant(env, 4, 0)?;
            d.op_set_input(env, addop, zero, 1)?;
            return Ok(1);
        }
        Ok(0)
    }
}

// ================================================================================================
// RuleDivOpt
// ================================================================================================

rule_struct!(
    /// Convert `INT_MULT` and shift forms into `INT_DIV` or `INT_SDIV` (`RuleDivOpt`).
    ///
    /// The unsigned and signed variants are `sub( (zext(V)*c), d) >> e   =>  V / (2^n/(c-1))
    /// where n = d*8 + e` and `sub( (sext(V)*c), d) s>> e =>  V s/ (2^n/(c-1)) where n = d*8 + e`.
    RuleDivOpt,
    "divopt"
);

/// The form `findForm` recognizes.
struct DivForm {
    /// The total number of bits of truncation.
    n: i32,
    /// The multiplicative constant.
    y: U128Words,
    /// The number of (non-zero) bits in the numerand.
    xsize: i32,
    /// The extension, `INT_ZEXT` or `INT_SEXT`.
    extopc: OpCode,
    /// The extended numerand if possible, or the unextended numerand.
    res: VarnodeId,
}

/// Check for `INT_(S)RIGHT` and/or `SUBPIECE` followed by `INT_MULT` (`RuleDivOpt::findForm`).
///
/// Looks for the forms `sub(ext(X) * y,c)`, `sub(ext(X) * y,c) >> n` and `(ext(X) * y) >> n`,
/// truncation/multiplication consistent with an optimized division. The truncation can come as
/// either a `SUBPIECE` operation and/or right shifts. The numerand and the amount it has been
/// extended is discovered; the extension can be, but doesn't have to be, an explicit `INT_ZEXT` or
/// `INT_SEXT`. If the varnode holding the extended numerand matches the final operand size it is
/// returned, otherwise the unextended numerand is.
fn find_form(d: &Funcdata, op: OpId) -> CoreResult<Option<DivForm>> {
    let mut cur_op = op;
    let mut shiftopc = code(d, cur_op);
    let mut n;
    if shiftopc == OpCode::CpuiIntRight || shiftopc == OpCode::CpuiIntSright {
        let v = inp(d, cur_op, 0)?;
        let Some(def) = def_of(d, v) else { return Ok(None) };
        let cvn = inp(d, cur_op, 1)?;
        if !is_const(d, cvn) {
            return Ok(None);
        }
        n = off_of(d, cvn) as i32;
        cur_op = def;
    } else {
        n = 0; // No initial shift
        if shiftopc != OpCode::CpuiSubpiece {
            return Ok(None); // In this case SUBPIECE is not optional
        }
        shiftopc = OpCode::CpuiMax;
    }
    if code(d, cur_op) == OpCode::CpuiSubpiece {
        // Optional SUBPIECE
        let c = off_of(d, inp(d, cur_op, 1)?) as i32;
        let in_vn = inp(d, cur_op, 0)?;
        let Some(def) = def_of(d, in_vn) else { return Ok(None) };
        if size_of(d, outp(d, cur_op)?) + c != size_of(d, in_vn) {
            return Ok(None); // Must keep high bits
        }
        n += 8 * c;
        cur_op = def;
    }
    if code(d, cur_op) != OpCode::CpuiIntMult {
        return Ok(None); // There MUST be an INT_MULT
    }
    let mut in_vn = inp(d, cur_op, 0)?;
    if !vn(d, in_vn).is_written() {
        return Ok(None);
    }
    let y;
    if let Some(yy) = constant_extended(d, in_vn) {
        y = yy;
        in_vn = inp(d, cur_op, 1)?;
        if !vn(d, in_vn).is_written() {
            return Ok(None);
        }
    } else if let Some(yy) = constant_extended(d, inp(d, cur_op, 1)?) {
        y = yy; // There MUST be a constant
    } else {
        return Ok(None);
    }

    let ext_op = def_of(d, in_vn).ok_or_else(|| CoreError::low("Written varnode has no op"))?;
    let mut extopc = code(d, ext_op);
    let xsize;
    if extopc != OpCode::CpuiIntSext {
        let nz_mask = if extopc == OpCode::CpuiIntZext {
            vn(d, inp(d, ext_op, 0)?).nz_mask()
        } else {
            vn(d, in_vn).nz_mask()
        };
        xsize = 64 - count_leading_zeros(nz_mask);
        if xsize == 0 {
            return Ok(None);
        }
        if xsize > 4 * size_of(d, in_vn) {
            return Ok(None);
        }
    } else {
        xsize = size_of(d, inp(d, ext_op, 0)?) * 8;
    }

    let res_vn;
    if extopc == OpCode::CpuiIntZext || extopc == OpCode::CpuiIntSext {
        let ext_vn = inp(d, ext_op, 0)?;
        if is_free(d, ext_vn) {
            return Ok(None);
        }
        res_vn = if size_of(d, in_vn) == size_of(d, outp(d, op)?) { in_vn } else { ext_vn };
    } else {
        extopc = OpCode::CpuiIntZext; // Treat as unsigned extension
        res_vn = in_vn;
    }
    // Check for signed mismatch
    if (extopc == OpCode::CpuiIntZext && shiftopc == OpCode::CpuiIntSright)
        || (extopc == OpCode::CpuiIntSext && shiftopc == OpCode::CpuiIntRight)
    {
        if 8 * size_of(d, outp(d, op)?) - n != xsize {
            return Ok(None);
        }
        // op's signedness does not matter because all the extension bits are truncated
    }
    Ok(Some(DivForm { n, y, xsize, extopc, res: res_vn }))
}

/// Given the multiplicative encoding `y` and `n`, the power of 2, compute `divisor = 2^n / (y-1)`
/// and do some additional checks on the parameters as an optimized encoding of a divisor
/// (`RuleDivOpt::calcDivisor`). `xsize` is the maximum power of 2. Returns the divisor, or 0 if the
/// checks fail.
pub(super) fn calc_divisor(n: i32, y: U128Words, xsize: i32) -> CoreResult<u64> {
    if !(0..=127).contains(&n) || xsize > 64 {
        return Ok(0); // Not enough precision
    }
    let mut power = set_u128(1);
    if ulessequal128(&y, &power) {
        // Boundary cases, y <= 1, are wrong form
        return Ok(0);
    }

    let y = subtract128(&y, &power); // y = y - 1
    power = leftshift128(&power, n); // power = 2^n

    let (mut q, mut r) = udiv128(&power, &y)?;
    if q[1] != 0 {
        return Ok(0); // Result is bigger than 64-bits
    }
    if uless128(&y, &q) {
        return Ok(0); // if y < q
    }
    let mut diff: u64 = 0;
    if !uless128(&r, &q) {
        // if r >= q
        // Its possible y is 1 too big giving us a q that is smaller by 1 than the correct value
        q[0] = q[0].wrapping_add(1); // Adjust to bigger q
        r = subtract128(&r, &y); // and remainder for the smaller y
        r = add128(&r, &q);
        if !uless128(&r, &q) {
            return Ok(0);
        }
        diff = q[0]; // Using y that is off by one adds extra error, affecting allowable maxx
    }
    // The optimization of division to multiplication by the reciprocal holds true, if the maximum
    // value of x times q-r is less than 2^n
    let maxx: u64 = (if xsize == 64 { 0 } else { 1u64 << xsize }).wrapping_sub(1); // Maximum possible x value
    diff = diff.wrapping_add(q[0].wrapping_sub(r[0]));
    let denom = set_u128(diff);
    let (tmp, _) = udiv128(&power, &denom)?;
    if tmp[1] != 0 {
        return Ok(q[0]); // tmp is bigger than 2^64 > maxx
    }
    if tmp[0] <= maxx {
        return Ok(0);
    }
    Ok(q[0])
}

/// Replace sign-bit extractions from `first_vn` with `replace_vn` (`RuleDivOpt::moveSignBitExtraction`).
///
/// Look for either `V >> 0x1f` or `V s>> 0x1f`, allowing for the value to be `COPY`ed around.
fn move_sign_bit_extraction(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    first_vn: VarnodeId,
    replace_vn: VarnodeId,
) -> CoreResult<()> {
    let mut test_list = vec![first_vn];
    if let Some(op) = def_of(d, first_vn) {
        if code(d, op) == OpCode::CpuiIntSright {
            // Same sign bit could be extracted from previous shifted version
            test_list.push(inp(d, op, 0)?);
        }
    }
    let mut i = 0;
    while i < test_list.len() {
        let v = test_list[i];
        i += 1;
        for op in readers(d, v) {
            match code(d, op) {
                OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                    let mut const_vn = inp(d, op, 1)?;
                    if let Some(const_op) = def_of(d, const_vn) {
                        match code(d, const_op) {
                            OpCode::CpuiCopy => const_vn = inp(d, const_op, 0)?,
                            OpCode::CpuiIntAnd => {
                                const_vn = inp(d, const_op, 0)?;
                                let other_vn = inp(d, const_op, 1)?;
                                if !is_const(d, other_vn) {
                                    continue;
                                }
                                if off_of(d, const_vn) != (off_of(d, const_vn) & off_of(d, other_vn)) {
                                    continue;
                                }
                            }
                            _ => {}
                        }
                    }
                    if is_const(d, const_vn) {
                        let sa = size_of(d, first_vn) * 8 - 1;
                        if sa == off_of(d, const_vn) as i32 {
                            d.op_set_input(env, op, replace_vn, 0)?;
                        }
                    }
                }
                OpCode::CpuiCopy => test_list.push(outp(d, op)?),
                _ => {}
            }
        }
    }
    Ok(())
}

/// A form ending in a `SUBPIECE` may be contained in a working form ending at the `SUBPIECE`
/// followed by `INT_SRIGHT`. The containing form would supersede. `true` if the form rooted at `op`
/// is (possibly) contained in a superseding form (`checkFormOverlap`).
fn check_form_overlap(d: &Funcdata, op: OpId) -> CoreResult<bool> {
    if code(d, op) != OpCode::CpuiSubpiece {
        return Ok(false);
    }
    let v = outp(d, op)?;
    for super_op in readers(d, v) {
        let opc = code(d, super_op);
        if opc != OpCode::CpuiIntRight && opc != OpCode::CpuiIntSright {
            continue;
        }
        let cvn = inp(d, super_op, 1)?;
        if !is_const(d, cvn) {
            return Ok(true); // Might be a form where constant has propagated yet
        }
        if find_form(d, super_op)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Rule for RuleDivOpt {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece, OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut op = op;
        let Some(form) = find_form(d, op)? else { return Ok(0) };
        if check_form_overlap(d, op)? {
            return Ok(0);
        }
        let mut xsize = form.xsize;
        let ext_opc = form.extopc;
        if ext_opc == OpCode::CpuiIntSext {
            xsize -= 1; // one less bit for signed, because of signbit
        }
        let divisor = calc_divisor(form.n, form.y, xsize)?;
        if divisor == 0 {
            return Ok(0);
        }
        let mut out_size = size_of(d, outp(d, op)?);
        let mut in_vn = form.res;

        if size_of(d, in_vn) < out_size {
            // Do we need an extension to get to final size
            let pc = po(d, op).addr();
            let in_ext = d.new_op(1, pc);
            d.op_set_opcode(in_ext, ext_opc);
            let ext_out = d.new_unique_out(env, out_size, in_ext)?;
            d.op_set_input(env, in_ext, in_vn, 0)?;
            in_vn = ext_out;
            d.op_insert_before(in_ext, op)?;
        } else if size_of(d, in_vn) > out_size {
            // Do we need a truncation to get to final size
            let pc = po(d, op).addr();
            let newop = d.new_op(2, pc); // Create new op to hold the INT_DIV or INT_SDIV:INT_ADD
            d.op_set_opcode(newop, OpCode::CpuiIntAdd); // This gets changed immediately, but need it for opInsert
            let in_size = size_of(d, in_vn);
            let res_vn = d.new_unique_out(env, in_size, newop)?;
            d.op_insert_before(newop, op)?;
            d.op_set_opcode(op, OpCode::CpuiSubpiece); // Original op becomes a truncation
            d.op_set_input(env, op, res_vn, 0)?;
            let zero = d.new_constant(env, 4, 0)?;
            d.op_set_input(env, op, zero, 1)?;
            op = newop; // Main transform now changes newop
            out_size = in_size;
        }
        if ext_opc == OpCode::CpuiIntZext {
            // Unsigned division
            d.op_set_input(env, op, in_vn, 0)?;
            let dc = d.new_constant(env, out_size, divisor)?;
            d.op_set_input(env, op, dc, 1)?;
            d.op_set_opcode(op, OpCode::CpuiIntDiv);
        } else {
            // Sign division
            let op_out = outp(d, op)?;
            move_sign_bit_extraction(d, env, op_out, in_vn)?;
            let pc = po(d, op).addr();
            let divop = d.new_op(2, pc);
            d.op_set_opcode(divop, OpCode::CpuiIntSdiv);
            let newout = d.new_unique_out(env, out_size, divop)?;
            d.op_set_input(env, divop, in_vn, 0)?;
            let dc = d.new_constant(env, out_size, divisor)?;
            d.op_set_input(env, divop, dc, 1)?;
            d.op_insert_before(divop, op)?;
            // Build the sign value correction
            let sgnop = d.new_op(2, pc);
            d.op_set_opcode(sgnop, OpCode::CpuiIntSright);
            let sgnvn = d.new_unique_out(env, out_size, sgnop)?;
            d.op_set_input(env, sgnop, in_vn, 0)?;
            let sc = d.new_constant(env, out_size, (out_size * 8 - 1) as u64)?;
            d.op_set_input(env, sgnop, sc, 1)?;
            d.op_insert_before(sgnop, op)?;
            // Add the correction into the division op
            d.op_set_input(env, op, newout, 0)?;
            d.op_set_input(env, op, sgnvn, 1)?;
            d.op_set_opcode(op, OpCode::CpuiIntAdd);
        }
        Ok(1)
    }
}
