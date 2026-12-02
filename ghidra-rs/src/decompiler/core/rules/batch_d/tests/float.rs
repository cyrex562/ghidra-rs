//! Tests of the floating-point rules of batch d.

use super::*;

// ================================================================================================
// RuleFloatCast
// ================================================================================================

#[test]
fn float_cast_drops_a_round_trip() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (_, wide) = f.op(CpuiFloatFloat2float, 8, &[x]);
    let (r, ro) = f.op(CpuiFloatFloat2float, 4, &[wide]); // (float4)(float8)x
    f.user(ro);
    assert_eq!(f.apply(&mut RuleFloatCast::new("floatprecision"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![x]));
    // narrowing to something else than the source keeps one conversion
    let x = f.inp(2);
    let (_, wide) = f.op(CpuiFloatFloat2float, 8, &[x]);
    let (r, ro) = f.op(CpuiFloatFloat2float, 4, &[wide]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleFloatCast::new("floatprecision"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatFloat2float, vec![x]));
}

#[test]
fn float_cast_merges_two_increases() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (_, wide) = f.op(CpuiFloatFloat2float, 8, &[x]);
    let (r, ro) = f.op(CpuiFloatFloat2float, 16, &[wide]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleFloatCast::new("floatprecision"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatFloat2float, vec![x]));
}

#[test]
fn float_cast_converts_an_integer_straight_to_the_final_size() {
    let t = toy();
    let mut f = fx(&t);
    let i = f.inp(4);
    let (_, fl) = f.op(CpuiFloatInt2float, 8, &[i]);
    let (r, ro) = f.op(CpuiFloatFloat2float, 16, &[fl]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleFloatCast::new("floatprecision"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatInt2float, vec![i]));
}

#[test]
fn float_cast_truncates_straight_from_the_original_float() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (_, wide) = f.op(CpuiFloatFloat2float, 8, &[x]);
    let (r, ro) = f.op(CpuiFloatTrunc, 4, &[wide]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleFloatCast::new("floatprecision"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatTrunc, vec![x]));
}

#[test]
fn float_cast_leaves_other_chains_alone() {
    let t = toy();
    let mut f = fx(&t);
    // narrowing then widening loses information
    let x = f.inp(8);
    let (_, narrow) = f.op(CpuiFloatFloat2float, 4, &[x]);
    let (r, _) = f.op(CpuiFloatFloat2float, 8, &[narrow]);
    f.no_change(&mut RuleFloatCast::new("floatprecision"), r);
    // an integer conversion followed by a truncation
    let i = f.inp(4);
    let (_, fl) = f.op(CpuiFloatInt2float, 8, &[i]);
    let (r, _) = f.op(CpuiFloatTrunc, 4, &[fl]);
    f.no_change(&mut RuleFloatCast::new("floatprecision"), r);
    // the source is not a conversion
    let (r, _) = f.op(CpuiFloatFloat2float, 4, &[x]);
    f.no_change(&mut RuleFloatCast::new("floatprecision"), r);
    // a free source is not propagated
    let fr = f.free(4);
    let (_, wide) = f.op(CpuiFloatFloat2float, 8, &[fr]);
    let (r, _) = f.op(CpuiFloatFloat2float, 4, &[wide]);
    f.no_change(&mut RuleFloatCast::new("floatprecision"), r);
}

// ================================================================================================
// RuleIgnoreNan
// ================================================================================================

/// `nan(x)` and `x < y`, and the ops that combine them.
struct NanFx {
    nan: OpId,
    nano: VarnodeId,
    less: VarnodeId,
}

fn nan_fixture(f: &mut Fx<'_>) -> NanFx {
    let (x, y) = (f.inp(8), f.inp(8));
    let (_, less) = f.op(CpuiFloatLess, 1, &[x, y]);
    let (nan, nano) = f.op(CpuiFloatNan, 1, &[x]);
    NanFx { nan, nano, less }
}

#[test]
fn ignore_nan_removes_a_nan_in_front_of_a_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    let (r, ro) = f.op(CpuiBoolOr, 1, &[n.nano, n.less]); // nan(x) || x < y
    f.user(ro);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), n.nan), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![n.less]));
}

#[test]
fn ignore_nan_removes_a_negated_nan_behind_an_and() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    let (_, neg) = f.op(CpuiBoolNegate, 1, &[n.nano]);
    let (r, ro) = f.op(CpuiBoolAnd, 1, &[n.less, neg]); // x < y && !nan(x)
    f.user(ro);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), n.nan), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![n.less]));
}

#[test]
fn ignore_nan_replaces_a_nan_compared_with_a_boolean() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    let (r, ro) = f.op(CpuiIntNotequal, 1, &[n.nano, n.less]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), n.nan), 1);
    let ins = f.ins(r);
    assert_eq!((f.code(r), f.konst(ins[0]), ins[1]), (CpuiIntNotequal, (1, 0), n.less));
}

#[test]
fn ignore_nan_follows_a_chain_of_nan_tests() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    let y2 = f.inp(8);
    let (_, nan2) = f.op(CpuiFloatNan, 1, &[y2]);
    let (_, both) = f.op(CpuiBoolOr, 1, &[n.nano, nan2]); // nan(x) || nan(y)
    let (r, ro) = f.op(CpuiBoolOr, 1, &[both, n.less]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), n.nan), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![n.less]));
}

#[test]
fn ignore_nan_removes_a_branch_that_protects_a_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(8), f.inp(8));
    let a_ = f.bl;
    let (b, taken, other) = (f.block(), f.block(), f.block());
    let (nan, nano) = f.op_in(a_, CpuiFloatNan, 1, &[x]);
    let cb_a = f.cbranch(a_, nano);
    let (_, less) = f.op_in(b, CpuiFloatLess, 1, &[x, y]);
    let cb_b = f.cbranch(b, less);
    f.link(a_, b); // nan is false: test the comparison
    f.link(a_, taken); // nan is true
    f.link(b, taken);
    f.link(b, other);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), nan), 1);
    let cond = f.ins(cb_a)[1];
    assert_eq!(f.konst(cond), (1, 0));
    assert_eq!(f.ins(cb_b)[1], less);
}

#[test]
fn ignore_nan_everywhere_when_the_option_is_set() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    f.user(n.nano);
    f.w.arch.set_nan_ignore_all(true);
    assert_eq!(f.apply(&mut RuleIgnoreNan::new("floatprecision"), n.nan), 1);
    let ins = f.ins(n.nan);
    assert_eq!((f.code(n.nan), f.konst(ins[0])), (CpuiCopy, (1, 0)));
}

#[test]
fn ignore_nan_keeps_a_nan_without_a_matching_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let n = nan_fixture(&mut f);
    // combined with something that is not a comparison of x
    let b = f.boolv();
    let (r, ro) = f.op(CpuiBoolOr, 1, &[n.nano, b]);
    f.user(ro);
    f.no_change(&mut RuleIgnoreNan::new("floatprecision"), n.nan);
    assert_eq!(f.code(r), CpuiBoolOr);
    // a comparison of other values
    let (u, v) = (f.inp(8), f.inp(8));
    let (_, other) = f.op(CpuiFloatLess, 1, &[u, v]);
    let (r, ro) = f.op(CpuiBoolOr, 1, &[n.nano, other]);
    f.user(ro);
    f.no_change(&mut RuleIgnoreNan::new("floatprecision"), n.nan);
    assert_eq!(f.code(r), CpuiBoolOr);
    // a value that is not in SSA form
    let fr = f.free(8);
    let (nan, nano) = f.op(CpuiFloatNan, 1, &[fr]);
    f.user(nano);
    f.no_change(&mut RuleIgnoreNan::new("floatprecision"), nan);
}

// ================================================================================================
// RuleUnsigned2Float, RuleInt2FloatCollapse
// ================================================================================================

/// `T = int2float((X >> 1) | (X & 1)); T + T`.
fn unsigned2float(f: &mut Fx<'_>, shift: u64, same: bool) -> (VarnodeId, OpId, OpId) {
    let x = f.inp(4);
    let c = f.c(4, shift);
    let (_, sh) = f.op(CpuiIntRight, 4, &[x, c]);
    let one = f.c(4, 1);
    let (_, an) = f.op(CpuiIntAnd, 4, &[x, one]);
    let (_, o) = f.op(CpuiIntOr, 4, &[sh, an]);
    let (i2f, t) = f.op(CpuiFloatInt2float, 8, &[o]);
    let other = if same { t } else { f.inp(8) };
    let (add, ao) = f.op(CpuiFloatAdd, 8, &[t, other]);
    f.user(ao);
    (x, i2f, add)
}

#[test]
fn unsigned2float_is_a_conversion_of_the_extended_value() {
    let t = toy();
    let mut f = fx(&t);
    let (x, i2f, add) = unsigned2float(&mut f, 1, true);
    assert_eq!(f.apply(&mut RuleUnsigned2Float::new("analysis"), i2f), 1);
    assert_eq!(f.code(add), CpuiFloatInt2float);
    let ins = f.ins(add);
    assert_eq!(ins.len(), 1);
    assert_eq!(f.size(ins[0]), 8);
    let z = f.def(ins[0]);
    assert_eq!((f.code(z), f.ins(z)), (CpuiIntZext, vec![x]));
}

#[test]
fn unsigned2float_needs_the_halving_and_a_doubling() {
    let t = toy();
    let mut f = fx(&t);
    let (_, i2f, add) = unsigned2float(&mut f, 2, true); // shifted by two
    f.no_change(&mut RuleUnsigned2Float::new("analysis"), i2f);
    assert_eq!(f.code(add), CpuiFloatAdd);
    let (_, i2f, add) = unsigned2float(&mut f, 1, false); // not T + T
    f.no_change(&mut RuleUnsigned2Float::new("analysis"), i2f);
    assert_eq!(f.code(add), CpuiFloatAdd);
}

/// `if (x s< 0) r = int2float(zext(x)) else r = int2float(x)` and the merge of the two.
fn int2float_collapse(f: &mut Fx<'_>, true_is_unsigned: bool) -> (VarnodeId, OpId, BlockId) {
    let d = f.bl;
    let (unsigned_bl, signed_bl, merge) = (f.block(), f.block(), f.block());
    let x = f.inp(4);
    let zero = f.c(4, 0);
    let (_, neg) = f.op_in(d, CpuiIntSless, 1, &[x, zero]);
    f.cbranch(d, neg);
    if true_is_unsigned {
        f.link(d, signed_bl);
        f.link(d, unsigned_bl);
    } else {
        f.link(d, unsigned_bl);
        f.link(d, signed_bl);
    }
    f.link(unsigned_bl, merge);
    f.link(signed_bl, merge);
    let (_, z) = f.op_in(unsigned_bl, CpuiIntZext, 8, &[x]);
    let (fu, fuo) = f.op_in(unsigned_bl, CpuiFloatInt2float, 8, &[z]);
    let (_, fso) = f.op_in(signed_bl, CpuiFloatInt2float, 8, &[x]);
    let (_, mo) = f.multi(merge, 8, &[fuo, fso]);
    f.op_in(merge, CpuiFloatNeg, 8, &[mo]);
    (x, fu, merge)
}

#[test]
fn int2float_collapse_merges_the_two_conversions() {
    let t = toy();
    let mut f = fx(&t);
    let (x, fu, merge) = int2float_collapse(&mut f, true);
    let m = f.ops_of(merge)[0];
    assert_eq!(f.code(m), CpuiMultiequal);
    assert_eq!(f.apply(&mut RuleInt2FloatCollapse::new("analysis"), fu), 1);
    assert_eq!(f.code(m), CpuiFloatInt2float);
    let ins = f.ins(m);
    assert_eq!(ins.len(), 1);
    let z = f.def(ins[0]);
    assert_eq!((f.code(z), f.ins(z), f.size(ins[0])), (CpuiIntZext, vec![x], 8));
    // the extension is placed right in front of the converted MULTIEQUAL
    let ops = f.ops_of(merge);
    assert_eq!(f.code(ops[0]), CpuiIntZext);
    assert_eq!(ops[1], m);
}

#[test]
fn int2float_collapse_needs_the_unsigned_form_on_the_negative_path() {
    let t = toy();
    let mut f = fx(&t);
    let (_, fu, merge) = int2float_collapse(&mut f, false);
    let m = f.ops_of(merge)[0];
    f.no_change(&mut RuleInt2FloatCollapse::new("analysis"), fu);
    assert_eq!(f.code(m), CpuiMultiequal);
}

// ================================================================================================
// RuleFloatSign, RuleFloatSignCleanup
// ================================================================================================

#[test]
fn float_sign_turns_a_mask_of_the_sign_bit_into_abs_and_neg() {
    let t = toy();
    let mut f = fx(&t);
    let (u, w) = (f.inp(4), f.inp(4));
    let m = f.c(4, 0x7fff_ffff);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[u, m]);
    let s = f.c(4, 0x8000_0000);
    let (xor, xo) = f.op(CpuiIntXor, 4, &[w, s]);
    let (add, ado) = f.op(CpuiFloatAdd, 4, &[ao, xo]);
    f.user(ado);
    assert_eq!(f.apply(&mut RuleFloatSign::new("analysis"), add), 1);
    assert_eq!((f.code(and), f.ins(and)), (CpuiFloatAbs, vec![u]));
    assert_eq!((f.code(xor), f.ins(xor)), (CpuiFloatNeg, vec![w]));
}

#[test]
fn float_sign_finds_the_manipulation_after_the_float_operation() {
    let t = toy();
    let mut f = fx(&t);
    let (u, w) = (f.inp(4), f.inp(4));
    let (sq, so) = f.op(CpuiFloatSqrt, 4, &[u]);
    let s = f.c(4, 0x8000_0000);
    let (xor, xo) = f.op(CpuiIntXor, 4, &[so, s]);
    f.user(xo);
    assert_eq!(f.apply(&mut RuleFloatSign::new("analysis"), sq), 1);
    assert_eq!((f.code(xor), f.ins(xor)), (CpuiFloatNeg, vec![so]));
    // the inputs of an integer conversion are integers
    let m = f.c(4, 0x7fff_ffff);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[w, m]);
    let (cv, _) = f.op(CpuiFloatInt2float, 8, &[ao]);
    f.no_change(&mut RuleFloatSign::new("analysis"), cv);
    assert_eq!(f.code(and), CpuiIntAnd);
    // the output of a comparison or a truncation is not a float
    let (cmp, co) = f.op(CpuiFloatLess, 1, &[u, w]);
    let s1 = f.c(1, 0x80);
    let (xor1, xo1) = f.op(CpuiIntXor, 1, &[co, s1]);
    f.user(xo1);
    f.no_change(&mut RuleFloatSign::new("analysis"), cmp);
    assert_eq!(f.code(xor1), CpuiIntXor);
}

#[test]
fn float_sign_needs_the_exact_sign_masks() {
    let t = toy();
    let mut f = fx(&t);
    let (u, w) = (f.inp(4), f.inp(4));
    let m = f.c(4, 0x7fff_fff0);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[u, m]);
    let (add, ado) = f.op(CpuiFloatAdd, 4, &[ao, w]);
    f.user(ado);
    f.no_change(&mut RuleFloatSign::new("analysis"), add);
    assert_eq!(f.code(and), CpuiIntAnd);
}

#[test]
fn float_sign_cleanup_needs_a_float_data_type() {
    let t = toy();
    let mut f = fx(&t);
    let u = f.inp(4);
    let s = f.c(4, 0x8000_0000);
    let (xor, xo) = f.op(CpuiIntXor, 4, &[u, s]);
    f.user(xo);
    f.no_change(&mut RuleFloatSignCleanup::new("cleanup"), xor);
    let float4 = f.w.t("float4");
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, xo, float4);
    assert_eq!(f.apply(&mut RuleFloatSignCleanup::new("cleanup"), xor), 1);
    assert_eq!((f.code(xor), f.ins(xor)), (CpuiFloatNeg, vec![u]));
    // and the mask must be the sign mask
    let m = f.c(4, 0x7fff_ffff);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[u, m]);
    f.user(ao);
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, ao, float4);
    assert_eq!(f.apply(&mut RuleFloatSignCleanup::new("cleanup"), and), 1);
    assert_eq!((f.code(and), f.ins(and)), (CpuiFloatAbs, vec![u]));
    let m = f.c(4, 0x7fff_fff0);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[u, m]);
    f.user(ao);
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, ao, float4);
    f.no_change(&mut RuleFloatSignCleanup::new("cleanup"), and);
}
