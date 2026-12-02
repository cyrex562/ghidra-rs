//! `RuleDivOpt`, `RuleDivTermAdd` and `RuleDivTermAdd2`.

use super::super::div_rules::calc_divisor;
use super::*;

// ================================================================================================
// RuleDivOpt: the divisor recovered from the magic number
// ================================================================================================

/// `calc_divisor(n, [y, 0], xsize)`.
fn divisor(n: i32, y: u64, xsize: i32) -> u64 {
    calc_divisor(n, [y, 0], xsize).unwrap()
}

#[test]
fn div_opt_recovers_the_divisor_of_32_bit_unsigned_division() {
    // x / d == (zext(x) * y) >> n, for the usual `ceil(2^n / d)` and the smallest n
    assert_eq!(divisor(33, 0xaaaa_aaab, 32), 3);
    assert_eq!(divisor(34, 0xcccc_cccd, 32), 5);
    assert_eq!(divisor(34, 0xaaaa_aaab, 32), 6);
    assert_eq!(divisor(35, 0xcccc_cccd, 32), 10);
    // dividing by 7 needs a 33 bit multiplier
    assert_eq!(divisor(35, 0x1_2492_4925, 32), 7);
}

#[test]
fn div_opt_recovers_the_divisor_of_16_bit_unsigned_division() {
    assert_eq!(divisor(17, 0xaaab, 16), 3);
    assert_eq!(divisor(18, 0xcccd, 16), 5);
}

#[test]
fn div_opt_recovers_the_divisor_of_signed_division() {
    // the sign bit takes one bit of the numerand: xsize 31
    assert_eq!(divisor(32, 0x5555_5556, 31), 3);
    // the same encoding is not an unsigned division by 3: the numerand could be too big
    assert_eq!(divisor(32, 0x5555_5556, 32), 0);
}

#[test]
fn div_opt_accepts_a_multiplier_that_is_one_too_big() {
    // y = 0x124924926 is one more than the 7 multiplier: the quotient is off by one for the
    // biggest numerands, so only a smaller numerand qualifies
    assert_eq!(divisor(35, 0x1_2492_4926, 31), 7);
    assert_eq!(divisor(35, 0x1_2492_4926, 32), 0);
}

#[test]
fn div_opt_rejects_forms_that_are_not_a_division() {
    assert_eq!(divisor(33, 0xaaaa_aaab, 64), 0, "a 64 bit numerand is too big for the multiplier");
    assert_eq!(divisor(33, 0xaaaa_aaab, 65), 0, "beyond the precision");
    assert_eq!(divisor(128, 0xaaaa_aaab, 32), 0, "a shift beyond 127");
    assert_eq!(calc_divisor(-1, [0xaaaa_aaab, 0], 32).unwrap(), 0, "a negative shift");
    assert_eq!(divisor(33, 1, 32), 0, "y <= 1 is the wrong form");
    assert_eq!(divisor(33, 0, 32), 0);
    assert_eq!(divisor(40, 3, 32), 0, "the quotient is bigger than y");
    assert_eq!(divisor(127, 2, 32), 0, "the quotient needs more than 64 bits");
}

#[test]
fn div_opt_uses_all_128_bits_of_the_multiplier() {
    // y = ceil(2^98 / 3) = 0x1_5555_5555_5555_5555_5555_5556 spans two words
    let y: [u64; 2] = [0x5555_5555_5555_5556, 0x1_5555_5555];
    // 3 * (y - 1) = 2^98 - 1, so 2^98 / (y - 1) is 3 with remainder 1
    assert_eq!(calc_divisor(98, y, 32).unwrap(), 3);
}

// ================================================================================================
// RuleDivOpt: the rewrite
// ================================================================================================

/// `x` (4 bytes), `zx = zext(x)` and `m = zx * y` (8 bytes).
fn mult_form(f: &mut Fx<'_>, xsize: i32, ext: OpCode, y: u64) -> (VarnodeId, VarnodeId, VarnodeId) {
    let x = f.inp(xsize);
    f.fd.graph.ir.vbank[x].set_nz_mask(crate::decompiler::core::address::calc_mask(xsize));
    let (_, zx) = f.op(ext, 8, &[x]);
    let cy = f.c(8, y);
    let (_, m) = f.op(CpuiIntMult, 8, &[zx, cy]);
    (x, zx, m)
}

#[test]
fn div_opt_turns_the_shift_form_into_an_unsigned_division() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, m) = mult_form(&mut f, 4, CpuiIntZext, 0xaaaa_aaab);
    let c4 = f.c(4, 4);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[m, c4]);
    let c1 = f.c(4, 1);
    let (r, _) = f.op(CpuiIntRight, 4, &[hi, c1]);
    // sub(zext(x) * 0xaaaaaaab, 4) >> 1   =>   x / 3
    assert_eq!(f.apply(&mut RuleDivOpt::new("analysis"), r), 1);
    let ins = f.ins(r);
    assert_eq!((f.code(r), ins[0], f.size(ins[1]), f.val(ins[1])), (CpuiIntDiv, x, 4, 3));
}

#[test]
fn div_opt_extends_a_numerand_that_is_narrower_than_the_result() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, m) = mult_form(&mut f, 2, CpuiIntZext, 0x5555_5556);
    let c4 = f.c(4, 4);
    let (hi, _) = f.op(CpuiSubpiece, 4, &[m, c4]);
    // the high part of x * 0x55555556 for a 16 bit x is x / 3, as a 4 byte value
    assert_eq!(f.apply(&mut RuleDivOpt::new("analysis"), hi), 1);
    let ins = f.ins(hi);
    assert_eq!((f.code(hi), f.size(ins[0]), f.val(ins[1])), (CpuiIntDiv, 4, 3));
    let ext = f.def(ins[0]);
    assert_eq!(f.snapshot(ext), (CpuiIntZext, vec![x]));
}

#[test]
fn div_opt_truncates_a_numerand_that_is_wider_than_the_result() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, m) = mult_form(&mut f, 4, CpuiIntZext, 0x5555_5555_5556);
    let c6 = f.c(4, 6);
    let (lo, _) = f.op(CpuiSubpiece, 2, &[m, c6]);
    // the top two bytes of x * ceil(2^48 / 3): x / 3 computed in four bytes, then truncated
    assert_eq!(f.apply(&mut RuleDivOpt::new("analysis"), lo), 1);
    let ins = f.ins(lo);
    assert_eq!((f.code(lo), f.val(ins[1])), (CpuiSubpiece, 0));
    let div = f.def(ins[0]);
    assert_eq!(f.size(f.out(div)), 4);
    let dins = f.ins(div);
    assert_eq!((f.code(div), dins[0], f.size(dins[1]), f.val(dins[1])), (CpuiIntDiv, x, 4, 3));
}

#[test]
fn div_opt_builds_a_signed_division_with_its_sign_correction() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, m) = mult_form(&mut f, 4, CpuiIntSext, 0x5555_5556);
    let c4 = f.c(4, 4);
    let (hi, _) = f.op(CpuiSubpiece, 4, &[m, c4]);
    // sub(sext(x) * 0x55555556, 4)   =>   x s/ 3 + (x s>> 31)
    assert_eq!(f.apply(&mut RuleDivOpt::new("analysis"), hi), 1);
    assert_eq!(f.code(hi), CpuiIntAdd);
    let ins = f.ins(hi);
    let sdiv = f.def(ins[0]);
    let sdins = f.ins(sdiv);
    assert_eq!((f.code(sdiv), sdins[0], f.val(sdins[1])), (CpuiIntSdiv, x, 3));
    let sgn = f.def(ins[1]);
    let sgins = f.ins(sgn);
    assert_eq!((f.code(sgn), sgins[0], f.val(sgins[1])), (CpuiIntSright, x, 31));
}

#[test]
fn div_opt_declines_a_form_that_is_not_a_division() {
    let t = toy();
    let mut f = fx(&t);
    // unsigned high-part multiply by 0x55555556: no division by a constant has this form
    let (_, _, m) = mult_form(&mut f, 4, CpuiIntZext, 0x5555_5556);
    let c4 = f.c(4, 4);
    let (hi, _) = f.op(CpuiSubpiece, 4, &[m, c4]);
    f.assert_no_change(&mut RuleDivOpt::new("analysis"), hi);
    // a SUBPIECE that does not keep the high bytes
    let (_, _, m2) = mult_form(&mut f, 4, CpuiIntZext, 0xaaaa_aaab);
    let c2 = f.c(4, 2);
    let (mid, _) = f.op(CpuiSubpiece, 4, &[m2, c2]);
    f.assert_no_change(&mut RuleDivOpt::new("analysis"), mid);
    // not a multiply
    let (x, y) = (f.inp(8), f.inp(8));
    let (_, s) = f.op(CpuiIntAdd, 8, &[x, y]);
    let c4b = f.c(4, 4);
    let (hi2, _) = f.op(CpuiSubpiece, 4, &[s, c4b]);
    f.assert_no_change(&mut RuleDivOpt::new("analysis"), hi2);
    // a SUBPIECE that is the start of a bigger form is left to that form
    let (_, _, m3) = mult_form(&mut f, 4, CpuiIntSext, 0x5555_5556);
    let c4c = f.c(4, 4);
    let (sub, sv) = f.op(CpuiSubpiece, 4, &[m3, c4c]);
    let c0 = f.c(4, 0);
    f.op(CpuiIntSright, 4, &[sv, c0]);
    f.assert_no_change(&mut RuleDivOpt::new("analysis"), sub);
    // a shift by a variable amount might still become a constant, so the SUBPIECE waits
    let (_, _, m4) = mult_form(&mut f, 4, CpuiIntSext, 0x5555_5556);
    let c4d = f.c(4, 4);
    let (sub2, sv2) = f.op(CpuiSubpiece, 4, &[m4, c4d]);
    let amt = f.inp(4);
    f.op(CpuiIntSright, 4, &[sv2, amt]);
    f.assert_no_change(&mut RuleDivOpt::new("analysis"), sub2);
}

// ================================================================================================
// RuleDivTermAdd
// ================================================================================================

/// `x`, `zx = zext(x)`, `m = zx * 0x55555556` and `s = sub(m, 4)`.
fn term_form(f: &mut Fx<'_>, ext: OpCode) -> (VarnodeId, VarnodeId, VarnodeId) {
    let (x, zx, m) = mult_form(f, 4, ext, 0x5555_5556);
    let c4 = f.c(4, 4);
    let (_, s) = f.op(CpuiSubpiece, 4, &[m, c4]);
    (x, zx, s)
}

#[test]
fn div_term_add_folds_the_added_numerand_into_the_multiplier() {
    let t = toy();
    let mut f = fx(&t);
    let (x, zx, s) = term_form(&mut f, CpuiIntZext);
    let c2 = f.c(4, 2);
    let (r, rv) = f.op(CpuiIntRight, 4, &[s, c2]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[rv, x]);
    // sub(zext(x)*c, 4) >> 2  +  x   =>   sub((zext(x) * (c + 2^34)) >> 34, 0)
    assert_eq!(f.apply(&mut RuleDivTermAdd::new("analysis"), r), 1);
    assert_eq!(f.code(add), CpuiSubpiece);
    let ins = f.ins(add);
    assert_eq!((f.size(ins[1]), f.val(ins[1])), (4, 0));
    let shift = f.def(ins[0]);
    let sins = f.ins(shift);
    assert_eq!((f.code(shift), f.size(sins[1]), f.val(sins[1])), (CpuiIntRight, 4, 34));
    let mult = f.def(sins[0]);
    let mins = f.ins(mult);
    assert_eq!((f.code(mult), mins[0]), (CpuiIntMult, zx));
    assert_eq!((f.size(mins[1]), f.val(mins[1])), (8, 0x5555_5556 + (1u64 << 34)));
}

#[test]
fn div_term_add_works_from_the_subpiece_with_no_shift() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, s) = term_form(&mut f, CpuiIntZext);
    let sub = f.def(s);
    let (add, _) = f.op(CpuiIntAdd, 4, &[x, s]);
    assert_eq!(f.apply(&mut RuleDivTermAdd::new("analysis"), sub), 1);
    assert_eq!(f.code(add), CpuiSubpiece);
    let shift = f.def(f.ins(add)[0]);
    assert_eq!((f.code(shift), f.val(f.ins(shift)[1])), (CpuiIntRight, 32));
    let mult = f.def(f.ins(shift)[0]);
    assert_eq!(f.val(f.ins(mult)[1]), 0x5555_5556 + (1u64 << 32));
}

#[test]
fn div_term_add_declines_a_shift_that_disagrees_with_the_extension() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, s) = term_form(&mut f, CpuiIntZext);
    let c2 = f.c(4, 2);
    let (r, rv) = f.op(CpuiIntSright, 4, &[s, c2]);
    f.op(CpuiIntAdd, 4, &[rv, x]);
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), r);
    let mut g = fx(&t);
    let (x, _, s) = term_form(&mut g, CpuiIntSext);
    let c2 = g.c(4, 2);
    let (r, rv) = g.op(CpuiIntRight, 4, &[s, c2]);
    g.op(CpuiIntAdd, 4, &[rv, x]);
    g.assert_no_change(&mut RuleDivTermAdd::new("analysis"), r);
}

#[test]
fn div_term_add_declines_when_nothing_adds_the_numerand() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, s) = term_form(&mut f, CpuiIntZext);
    let y = f.inp(4);
    let c2 = f.c(4, 2);
    let (r, rv) = f.op(CpuiIntRight, 4, &[s, c2]);
    f.op(CpuiIntAdd, 4, &[rv, y]); // adds something else
    f.op(CpuiIntXor, 4, &[rv, x]); // and an op that is not an add
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), r);
}

#[test]
fn div_term_add_declines_other_forms() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(8);
    // a SUBPIECE that does not keep the high bytes
    let c1 = f.c(4, 1);
    let (low, lv) = f.op(CpuiSubpiece, 4, &[x, c1]);
    f.op(CpuiIntAdd, 4, &[lv, lv]);
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), low);
    // a high SUBPIECE of something that is not a multiply
    let c4 = f.c(4, 4);
    let (hi, hv) = f.op(CpuiSubpiece, 4, &[x, c4]);
    f.op(CpuiIntAdd, 4, &[hv, hv]);
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), hi);
    // a shift that is not of a SUBPIECE
    let y = f.inp(4);
    let c2 = f.c(4, 2);
    let (sh, _) = f.op(CpuiIntRight, 4, &[y, c2]);
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), sh);
    // a multiply by a variable
    let (_, zx) = f.op(CpuiIntZext, 8, &[y]);
    let z = f.inp(8);
    let (_, m) = f.op(CpuiIntMult, 8, &[zx, z]);
    let c4b = f.c(4, 4);
    let (hi2, _) = f.op(CpuiSubpiece, 4, &[m, c4b]);
    f.assert_no_change(&mut RuleDivTermAdd::new("analysis"), hi2);
}

// ================================================================================================
// RuleDivTermAdd2
// ================================================================================================

/// `W + ((V - W) >> 1)` for `W = sub(zext(V) * 0x55555556, 4)`: the extended numerand, the shift
/// and the final sum. With `other` the difference is taken from a numerand that was not extended.
fn add2_form(f: &mut Fx<'_>, shift: u64, other: bool) -> (VarnodeId, OpId, OpId) {
    let (x, zx, m) = mult_form(f, 4, CpuiIntZext, 0x5555_5556);
    let c4 = f.c(4, 4);
    let (_, z) = f.op(CpuiSubpiece, 4, &[m, c4]);
    let m1 = f.c(4, 0xffff_ffff);
    let (_, neg) = f.op(CpuiIntMult, 4, &[z, m1]);
    let v = if other { f.inp(4) } else { x };
    let (_, diff) = f.op(CpuiIntAdd, 4, &[v, neg]);
    let cs = f.c(4, shift);
    let (r, rv) = f.op(CpuiIntRight, 4, &[diff, cs]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[z, rv]);
    (zx, r, add)
}

#[test]
fn div_term_add2_folds_the_halved_difference() {
    let t = toy();
    let mut f = fx(&t);
    let (zx, r, add) = add2_form(&mut f, 1, false);
    // W + ((V - W) >> 1)   =>   sub((zext(V) * (c + 2^32)) >> 33, 0)
    assert_eq!(f.apply(&mut RuleDivTermAdd2::new("analysis"), r), 1);
    assert_eq!(f.code(add), CpuiSubpiece);
    let ins = f.ins(add);
    assert_eq!(f.val(ins[1]), 0);
    let shift = f.def(ins[0]);
    let sins = f.ins(shift);
    assert_eq!((f.code(shift), f.val(sins[1])), (CpuiIntRight, 33));
    let mult = f.def(sins[0]);
    let mins = f.ins(mult);
    assert_eq!((f.code(mult), mins[0]), (CpuiIntMult, zx));
    assert_eq!((f.size(mins[1]), f.val(mins[1])), (8, 0x5555_5556 + (1u64 << 32)));
}

#[test]
fn div_term_add2_declines_a_different_shift_or_numerand() {
    let t = toy();
    let mut f = fx(&t);
    let (_, r, _) = add2_form(&mut f, 2, false);
    f.assert_no_change(&mut RuleDivTermAdd2::new("analysis"), r);
    // the difference is not taken from the numerand that was extended
    let (_, r2, _) = add2_form(&mut f, 1, true);
    f.assert_no_change(&mut RuleDivTermAdd2::new("analysis"), r2);
}

#[test]
fn div_term_add2_declines_a_sum_that_is_not_a_negation() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, s) = f.op(CpuiIntAdd, 4, &[x, y]);
    let c1 = f.c(4, 1);
    let (r, _) = f.op(CpuiIntRight, 4, &[s, c1]);
    f.assert_no_change(&mut RuleDivTermAdd2::new("analysis"), r);
    // not an add at all
    let (_, p) = f.op(CpuiIntXor, 4, &[x, y]);
    let c1b = f.c(4, 1);
    let (r2, _) = f.op(CpuiIntRight, 4, &[p, c1b]);
    f.assert_no_change(&mut RuleDivTermAdd2::new("analysis"), r2);
}
