//! `RuleEqual2Zero`, `RuleEqual2Constant`, `RuleMultNegOne`, `RuleAddUnsigned`, `Rule2Comp2Sub`,
//! `RuleSubRight`, `RuleSubNormal`, `RulePositiveDiv`.

use super::*;
use crate::decompiler::core::fspec::tests::struct_of;

// ================================================================================================
// RuleEqual2Zero
// ================================================================================================

#[test]
fn equal2zero_moves_a_constant_across() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, c5]);
    let c0 = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sum, c0]);
    // x + 5 == 0  =>  x == -5
    assert_eq!(f.apply(&mut RuleEqual2Zero::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!(ins[0], x);
    assert_eq!((f.size(ins[1]), f.val(ins[1])), (4, 0xffff_fffb));
}

#[test]
fn equal2zero_accepts_zero_on_the_left_and_not_equal() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c1 = f.c(4, 1);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, c1]);
    let c0 = f.c(4, 0);
    let (ne, _) = f.op(CpuiIntNotequal, 1, &[c0, sum]);
    assert_eq!(f.apply(&mut RuleEqual2Zero::new("analysis"), ne), 1);
    let ins = f.ins(ne);
    assert_eq!((ins[0], f.val(ins[1])), (x, 0xffff_ffff));
}

#[test]
fn equal2zero_turns_a_difference_into_a_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(4), f.inp(4));
    let m1 = f.c(4, 0xffff_ffff);
    let (_, neg) = f.op(CpuiIntMult, 4, &[w, m1]);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[v, neg]);
    let c0 = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sum, c0]);
    // 0 == V + W * -1  =>  V == W
    assert_eq!(f.apply(&mut RuleEqual2Zero::new("analysis"), eq), 1);
    assert_eq!(f.ins(eq), vec![v, w]);
}

#[test]
fn equal2zero_tries_the_second_input_when_the_first_is_another_multiplication() {
    // Released 12.2: the multiplication must really be by -1 (`verifyMultNegOne`), and a
    // multiplication by something else in the first input does not stop the search
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(4), f.inp(4));
    let c2 = f.c(4, 2);
    let (_, twice) = f.op(CpuiIntMult, 4, &[v, c2]);
    let m1 = f.c(4, 0xffff_ffff);
    let (_, neg) = f.op(CpuiIntMult, 4, &[w, m1]);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[twice, neg]);
    let c0 = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sum, c0]);
    // 0 == V * 2 + W * -1  =>  V * 2 == W
    assert_eq!(f.apply(&mut RuleEqual2Zero::new("analysis"), eq), 1);
    assert_eq!(f.ins(eq), vec![twice, w]);
}

#[test]
fn equal2zero_declines_when_the_sum_is_used_elsewhere() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, c5]);
    let c0 = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sum, c0]);
    f.user(sum); // the sum is not only used in comparisons
    f.assert_no_change(&mut RuleEqual2Zero::new("analysis"), eq);
}

#[test]
fn equal2zero_declines_other_shapes() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    // not compared against zero
    let c3 = f.c(4, 3);
    let (_, s1) = f.op(CpuiIntAdd, 4, &[x, c3]);
    let c7 = f.c(4, 7);
    let (e1, _) = f.op(CpuiIntEqual, 1, &[s1, c7]);
    f.assert_no_change(&mut RuleEqual2Zero::new("analysis"), e1);
    // a sum of two plain values, no multiply
    let (_, s2) = f.op(CpuiIntAdd, 4, &[x, y]);
    let c0 = f.c(4, 0);
    let (e2, _) = f.op(CpuiIntEqual, 1, &[s2, c0]);
    f.assert_no_change(&mut RuleEqual2Zero::new("analysis"), e2);
    // a multiply that is not by -1
    let c2 = f.c(4, 2);
    let (_, m) = f.op(CpuiIntMult, 4, &[y, c2]);
    let (_, s3) = f.op(CpuiIntAdd, 4, &[x, m]);
    let c0b = f.c(4, 0);
    let (e3, _) = f.op(CpuiIntEqual, 1, &[s3, c0b]);
    f.assert_no_change(&mut RuleEqual2Zero::new("analysis"), e3);
    // the compared value is not written
    let c0c = f.c(4, 0);
    let (e4, _) = f.op(CpuiIntEqual, 1, &[x, c0c]);
    f.assert_no_change(&mut RuleEqual2Zero::new("analysis"), e4);
}

// ================================================================================================
// RuleEqual2Constant
// ================================================================================================

#[test]
fn equal2constant_subtracts_the_added_constant() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, c3]);
    let c10 = f.c(4, 10);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sum, c10]);
    // x + 3 == 10  =>  x == 7
    assert_eq!(f.apply(&mut RuleEqual2Constant::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!((ins[0], f.val(ins[1])), (x, 7));
}

#[test]
fn equal2constant_wraps_in_the_size_of_the_constant() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(1);
    let c3 = f.c(1, 3);
    let (_, sum) = f.op(CpuiIntAdd, 1, &[x, c3]);
    let c1 = f.c(1, 1);
    let (ne, _) = f.op(CpuiIntNotequal, 1, &[sum, c1]);
    // x + 3 != 1  =>  x != -2
    assert_eq!(f.apply(&mut RuleEqual2Constant::new("analysis"), ne), 1);
    assert_eq!(f.val(f.ins(ne)[1]), 0xfe);
}

#[test]
fn equal2constant_negates_a_multiply_by_minus_one() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let m1 = f.c(4, 0xffff_ffff);
    let (_, m) = f.op(CpuiIntMult, 4, &[x, m1]);
    let c5 = f.c(4, 5);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[m, c5]);
    assert_eq!(f.apply(&mut RuleEqual2Constant::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!((ins[0], f.val(ins[1])), (x, 0xffff_fffb));
}

#[test]
fn equal2constant_complements_a_negate() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(2);
    let (_, n) = f.op(CpuiIntNegate, 2, &[x]);
    let c5 = f.c(2, 5);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[n, c5]);
    assert_eq!(f.apply(&mut RuleEqual2Constant::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!((ins[0], f.size(ins[1]), f.val(ins[1])), (x, 2, 0xfffa));
}

#[test]
fn equal2constant_declines_other_shapes() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let c3 = f.c(4, 3);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, c3]);
    // compared with a non-constant
    let (e1, _) = f.op(CpuiIntEqual, 1, &[sum, y]);
    f.assert_no_change(&mut RuleEqual2Constant::new("analysis"), e1);
    // a multiply that is not by -1
    let c2 = f.c(4, 2);
    let (_, m) = f.op(CpuiIntMult, 4, &[x, c2]);
    let c4 = f.c(4, 4);
    let (e2, _) = f.op(CpuiIntEqual, 1, &[m, c4]);
    f.assert_no_change(&mut RuleEqual2Constant::new("analysis"), e2);
    // the sum is also read by something that is not a comparison with a constant
    let c9 = f.c(4, 9);
    let (e3, _) = f.op(CpuiIntEqual, 1, &[sum, c9]);
    f.user(sum);
    f.assert_no_change(&mut RuleEqual2Constant::new("analysis"), e3);
    // the left side is not written
    let c1 = f.c(4, 1);
    let (e4, _) = f.op(CpuiIntEqual, 1, &[x, c1]);
    f.assert_no_change(&mut RuleEqual2Constant::new("analysis"), e4);
}

// ================================================================================================
// RuleMultNegOne
// ================================================================================================

#[test]
fn mult_neg_one_becomes_a_negation() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let m1 = f.c(4, 0xffff_ffff);
    let (op, _) = f.op(CpuiIntMult, 4, &[x, m1]);
    assert_eq!(f.apply(&mut RuleMultNegOne::new("cleanup"), op), 1);
    assert_eq!(f.snapshot(op), (CpuiInt2comp, vec![x]));
}

#[test]
fn mult_neg_one_declines_other_multipliers() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let c3 = f.c(4, 3);
    let (o1, _) = f.op(CpuiIntMult, 4, &[x, c3]);
    f.assert_no_change(&mut RuleMultNegOne::new("cleanup"), o1);
    let (o2, _) = f.op(CpuiIntMult, 4, &[x, y]);
    f.assert_no_change(&mut RuleMultNegOne::new("cleanup"), o2);
    // -1 in the wrong width is not all ones
    let c = f.c(4, 0xffff);
    let (o3, _) = f.op(CpuiIntMult, 4, &[x, c]);
    f.assert_no_change(&mut RuleMultNegOne::new("cleanup"), o3);
}

// ================================================================================================
// RuleAddUnsigned
// ================================================================================================

#[test]
fn add_unsigned_becomes_a_subtraction() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c = f.c(4, 0xffff_fff0);
    let uint4 = f.w.t("uint4");
    f.set_type(c, uint4);
    let (op, _) = f.op(CpuiIntAdd, 4, &[x, c]);
    // V + 0xfffffff0  =>  V - 0x10
    assert_eq!(f.apply(&mut RuleAddUnsigned::new("cleanup"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins[0], f.val(ins[1])), (CpuiIntSub, x, 0x10));
    assert_eq!(f.ty(ins[1]), uint4, "the new constant carries the type of the old");
}

#[test]
fn add_unsigned_declines_other_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let uint4 = f.w.t("uint4");
    let int4 = f.w.t("int4");
    // an unsigned constant that is not near the top
    let small = f.c(4, 0x10);
    f.set_type(small, uint4);
    let (o1, _) = f.op(CpuiIntAdd, 4, &[x, small]);
    f.assert_no_change(&mut RuleAddUnsigned::new("cleanup"), o1);
    // a constant near the top that is signed
    let big = f.c(4, 0xffff_fff0);
    f.set_type(big, int4);
    let (o2, _) = f.op(CpuiIntAdd, 4, &[x, big]);
    f.assert_no_change(&mut RuleAddUnsigned::new("cleanup"), o2);
    // an untyped constant
    let plain = f.c(4, 0xffff_fff0);
    let (o3, _) = f.op(CpuiIntAdd, 4, &[x, plain]);
    f.assert_no_change(&mut RuleAddUnsigned::new("cleanup"), o3);
    // not a constant
    let y = f.inp(4);
    let (o4, _) = f.op(CpuiIntAdd, 4, &[x, y]);
    f.assert_no_change(&mut RuleAddUnsigned::new("cleanup"), o4);
}

// ================================================================================================
// Rule2Comp2Sub
// ================================================================================================

#[test]
fn comp2sub_folds_a_negation_into_the_sum() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (neg, nv) = f.op(CpuiInt2comp, 4, &[y]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[x, nv]);
    // x + -y  =>  x - y
    assert_eq!(f.apply(&mut Rule2Comp2Sub::new("cleanup"), neg), 1);
    assert_eq!(f.snapshot(add), (CpuiIntSub, vec![x, y]));
    assert!(f.is_dead(neg));
}

#[test]
fn comp2sub_swaps_when_the_negation_is_first() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (neg, nv) = f.op(CpuiInt2comp, 4, &[y]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[nv, x]);
    assert_eq!(f.apply(&mut Rule2Comp2Sub::new("cleanup"), neg), 1);
    assert_eq!(f.snapshot(add), (CpuiIntSub, vec![x, y]));
}

#[test]
fn comp2sub_declines_other_uses() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    // used by something that is not an add
    let (n1, nv1) = f.op(CpuiInt2comp, 4, &[y]);
    f.op(CpuiIntXor, 4, &[x, nv1]);
    f.assert_no_change(&mut Rule2Comp2Sub::new("cleanup"), n1);
    // used twice
    let (n2, nv2) = f.op(CpuiInt2comp, 4, &[y]);
    f.op(CpuiIntAdd, 4, &[x, nv2]);
    f.op(CpuiIntAdd, 4, &[y, nv2]);
    f.assert_no_change(&mut Rule2Comp2Sub::new("cleanup"), n2);
    // not used
    let (n3, _) = f.op(CpuiInt2comp, 4, &[x]);
    f.assert_no_change(&mut Rule2Comp2Sub::new("cleanup"), n3);
}

// ================================================================================================
// RuleSubRight
// ================================================================================================

#[test]
fn sub_right_makes_the_shift_explicit() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c2 = f.c(4, 2);
    let (op, _) = f.op(CpuiSubpiece, 1, &[x, c2]);
    // sub(x,2)  =>  sub(x >> 16, 0)
    assert_eq!(f.apply(&mut RuleSubRight::new("cleanup"), op), 1);
    let ins = f.ins(op);
    assert_eq!(f.val(ins[1]), 0);
    let shift = f.def(ins[0]);
    assert_eq!(f.code(shift), CpuiIntRight);
    let sins = f.ins(shift);
    assert_eq!((sins[0], f.size(sins[1]), f.val(sins[1])), (x, 4, 16));
    assert_eq!(f.size(ins[0]), 4);
    let uint4 = f.w.t("uint4");
    assert_eq!(f.ty(ins[0]), uint4);
    assert_eq!(f.codes(), vec![CpuiIntRight, CpuiSubpiece]);
}

#[test]
fn sub_right_lumps_a_following_shift() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (sub, sv) = f.op(CpuiSubpiece, 1, &[x, c3]);
    let c2 = f.c(4, 2);
    let (sh, _) = f.op(CpuiIntRight, 1, &[sv, c2]);
    // sub(x,3) >> 2 is the high byte shifted: (x >> 26) as one shift, the shift op becomes the SUBPIECE
    assert_eq!(f.apply(&mut RuleSubRight::new("cleanup"), sub), 1);
    assert_eq!(f.code(sh), CpuiSubpiece);
    let ins = f.ins(sh);
    assert_eq!(f.val(ins[1]), 0);
    let shift = f.def(ins[0]);
    assert_eq!(f.code(shift), CpuiIntRight);
    assert_eq!(f.val(f.ins(shift)[1]), 26);
    assert!(f.is_dead(sub) || f.ops().iter().all(|&o| o != sub), "the first SUBPIECE is unlinked");
}

#[test]
fn sub_right_a_shifted_signed_value_keeps_the_sign() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (sub, sv) = f.op(CpuiSubpiece, 1, &[x, c3]);
    let c8 = f.c(4, 8);
    let (sh, _) = f.op(CpuiIntSright, 1, &[sv, c8]);
    // 24 + 8 reaches the width: a sign extraction, shifting by 31
    assert_eq!(f.apply(&mut RuleSubRight::new("cleanup"), sub), 1);
    let shift = f.def(f.ins(sh)[0]);
    assert_eq!(f.code(shift), CpuiIntSright);
    assert_eq!(f.val(f.ins(shift)[1]), 31);
    let int4 = f.w.t("int4");
    assert_eq!(f.ty(f.out(shift)), int4);
}

#[test]
fn sub_right_declines_least_significant_and_overshifted() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    // the least significant piece
    let c0 = f.c(4, 0);
    let (o1, _) = f.op(CpuiSubpiece, 1, &[x, c0]);
    f.assert_no_change(&mut RuleSubRight::new("cleanup"), o1);
    // an unsigned shift that moves everything out
    let c3 = f.c(4, 3);
    let (sub, sv) = f.op(CpuiSubpiece, 1, &[x, c3]);
    let c9 = f.c(4, 9);
    f.op(CpuiIntRight, 1, &[sv, c9]);
    f.assert_no_change(&mut RuleSubRight::new("cleanup"), sub);
}

#[test]
fn sub_right_marks_a_field_extraction_for_printing() {
    let t = toy();
    let mut f = fx(&t);
    let int2 = f.w.t("int2");
    let s = struct_of(&mut f.w.types, "S4", &[("a", int2), ("b", int2)]);
    let x = f.typed(4, s);
    let c2 = f.c(4, 2);
    let (op, _) = f.op(CpuiSubpiece, 2, &[x, c2]);
    assert!(!f.fd.graph.ir.obank[op].does_special_printing());
    f.assert_no_change(&mut RuleSubRight::new("cleanup"), op);
    assert!(f.fd.graph.ir.obank[op].does_special_printing());
    // once marked, the rule leaves the op alone
    f.assert_no_change(&mut RuleSubRight::new("cleanup"), op);
}

// ================================================================================================
// RuleSubNormal
// ================================================================================================

#[test]
fn sub_normal_drops_a_whole_byte_shift() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntRight, 4, &[x, c8]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 1, &[sh, c0]);
    // sub(x >> 8, 0)  =>  sub(x, 1)
    assert_eq!(f.apply(&mut RuleSubNormal::new("analysis"), sub), 1);
    let ins = f.ins(sub);
    assert_eq!((ins[0], f.size(ins[1]), f.val(ins[1])), (x, 4, 1));
}

#[test]
fn sub_normal_keeps_a_smaller_shift() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(8);
    let c36 = f.c(4, 36);
    let (_, sh) = f.op(CpuiIntRight, 8, &[x, c36]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 4, &[sh, c0]);
    // sub(x >> 36, 0)  =>  sub(x, 4) >> 4
    assert_eq!(f.apply(&mut RuleSubNormal::new("analysis"), sub), 1);
    assert_eq!(f.code(sub), CpuiIntRight);
    let ins = f.ins(sub);
    assert_eq!(f.val(ins[1]), 4);
    let inner = f.def(ins[0]);
    assert_eq!(f.code(inner), CpuiSubpiece);
    let iins = f.ins(inner);
    assert_eq!((iins[0], f.val(iins[1]), f.size(f.out(inner))), (x, 4, 4));
}

#[test]
fn sub_normal_extends_when_the_cut_leaves_less_than_the_output() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c24 = f.c(4, 24);
    let (_, sh) = f.op(CpuiIntRight, 4, &[x, c24]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[sh, c0]);
    // the top byte of x, zero extended to two bytes: ext(sub(x, 3))
    assert_eq!(f.apply(&mut RuleSubNormal::new("analysis"), sub), 1);
    assert_eq!(f.snapshot(sub).0, CpuiIntZext);
    let ins = f.ins(sub);
    assert_eq!(ins.len(), 1);
    let inner = f.def(ins[0]);
    assert_eq!(f.snapshot(inner).0, CpuiSubpiece);
    assert_eq!((f.val(f.ins(inner)[1]), f.size(f.out(inner))), (3, 1));
}

#[test]
fn sub_normal_sign_extends_an_arithmetic_shift() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c24 = f.c(4, 24);
    let (_, sh) = f.op(CpuiIntSright, 4, &[x, c24]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[sh, c0]);
    assert_eq!(f.apply(&mut RuleSubNormal::new("analysis"), sub), 1);
    assert_eq!(f.snapshot(sub).0, CpuiIntSext);
}

#[test]
fn sub_normal_declines_other_shapes() {
    let t = toy();
    let mut f = fx(&t);
    let (x, n) = (f.inp(4), f.inp(4));
    let c0 = f.c(4, 0);
    // not a shift
    let (_, a1) = f.op(CpuiIntAdd, 4, &[x, n]);
    let (o1, _) = f.op(CpuiSubpiece, 1, &[a1, c0]);
    f.assert_no_change(&mut RuleSubNormal::new("analysis"), o1);
    // a shift by a variable amount
    let (_, s2) = f.op(CpuiIntRight, 4, &[x, n]);
    let c0b = f.c(4, 0);
    let (o2, _) = f.op(CpuiSubpiece, 1, &[s2, c0b]);
    f.assert_no_change(&mut RuleSubNormal::new("analysis"), o2);
    // a shift that is not a whole number of bytes and does not reach the output
    let c4 = f.c(4, 4);
    let (_, s3) = f.op(CpuiIntRight, 4, &[x, c4]);
    let c0c = f.c(4, 0);
    let (o3, _) = f.op(CpuiSubpiece, 1, &[s3, c0c]);
    f.assert_no_change(&mut RuleSubNormal::new("analysis"), o3);
}

// ================================================================================================
// RulePositiveDiv
// ================================================================================================

#[test]
fn positive_div_makes_the_division_unsigned() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    f.fd.graph.ir.vbank[x].set_nz_mask(0xff);
    f.fd.graph.ir.vbank[y].set_nz_mask(0x7fff_ffff);
    let (d1, _) = f.op(CpuiIntSdiv, 4, &[x, y]);
    let (d2, _) = f.op(CpuiIntSrem, 4, &[x, y]);
    assert_eq!(f.apply(&mut RulePositiveDiv::new("analysis"), d1), 1);
    assert_eq!(f.snapshot(d1), (CpuiIntDiv, vec![x, y]));
    assert_eq!(f.apply(&mut RulePositiveDiv::new("analysis"), d2), 1);
    assert_eq!(f.snapshot(d2), (CpuiIntRem, vec![x, y]));
}

#[test]
fn positive_div_declines_a_possibly_negative_operand() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    f.fd.graph.ir.vbank[x].set_nz_mask(0xff);
    // y keeps its full mask: its sign bit may be set
    let (d1, _) = f.op(CpuiIntSdiv, 4, &[x, y]);
    f.assert_no_change(&mut RulePositiveDiv::new("analysis"), d1);
    let (d2, _) = f.op(CpuiIntSdiv, 4, &[y, x]);
    f.assert_no_change(&mut RulePositiveDiv::new("analysis"), d2);
}
