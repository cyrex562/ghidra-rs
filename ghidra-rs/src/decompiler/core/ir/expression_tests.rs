//! Tests of `expression.cc`: functional equality, boolean correlation, additive terms and
//! pointer roots, over hand-built graphs.

use crate::decompiler::core::ir::op_flags::{op_addl_flags, op_flags as of};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::expression::*;
use super::union_fixture::*;

// ---- functional equality ---------------------------------------------------------------------

#[test]
fn equality_of_constants_and_identical_varnodes() {
    let mut fx = fx();
    let unk = fx.unk4;
    let r1 = fx.reg(0, 4, unk);
    let (c5, c5b, c6) = (fx.konst(4, 5), fx.konst(4, 5), fx.konst(4, 6));
    let c5_8 = fx.konst(8, 5);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(r1, r1, vb, ob));
    assert!(functional_equality(c5, c5b, vb, ob));
    assert!(!functional_equality(c5, c6, vb, ob));
    assert!(!functional_equality(c5, c5_8, vb, ob)); // sizes differ
    assert!(!functional_equality(r1, c5, vb, ob));
    assert!(!functional_equality(c5, r1, vb, ob));
    // Two different inputs are not provably equal (nothing was written)
    let r2 = fx.reg(8, 4, unk);
    assert!(!functional_equality(r1, r2, &fx.g.vbank, &fx.g.obank));
    assert_eq!(functional_equality_level(r1, r2, &fx.g.vbank, &fx.g.obank).level, -1);
}

#[test]
fn equal_ops_on_equal_inputs_are_equal_and_commutative_ops_may_swap() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let a = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let b = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let c = fx.bin(CpuiIntAdd, r2, r1, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(a, b, vb, ob));
    assert!(functional_equality(a, c, vb, ob)); // commutative: swapped inputs still match
    let lv = functional_equality_level(a, c, vb, ob);
    assert_eq!(lv.level, 0);
}

#[test]
fn non_commutative_swapped_inputs_are_contingent_on_two_pairs() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let d = fx.bin(CpuiIntSub, r1, r2, 4, unk);
    let e = fx.bin(CpuiIntSub, r2, r1, 4, unk);
    let f = fx.bin(CpuiIntSub, r1, r2, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(d, f, vb, ob));
    assert!(!functional_equality(d, e, vb, ob));
    let lv = functional_equality_level(d, e, vb, ob);
    assert_eq!(lv.level, 2);
    assert_eq!(lv.res1, [Some(r1), Some(r2)]);
    assert_eq!(lv.res2, [Some(r2), Some(r1)]);
    // different op-codes never match
    let g = fx.bin(CpuiIntXor, r1, r2, 4, unk);
    assert!(!functional_equality(d, g, &fx.g.vbank, &fx.g.obank));
}

#[test]
fn level_one_names_the_contingent_pair() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk));
    let t1 = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let t2 = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let x = fx.bin(CpuiIntSub, t1, r3, 4, unk);
    let y = fx.bin(CpuiIntSub, t2, r3, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let lv = functional_equality_level(x, y, vb, ob);
    assert_eq!(lv.level, 1);
    assert_eq!((lv.res1[0], lv.res2[0]), (Some(t1), Some(t2)));
    assert!(!functional_equality(x, y, vb, ob)); // only one level deep
    assert!(functional_equality(t1, t2, vb, ob));
}

#[test]
fn commutative_flip_leaves_the_unmatched_pair() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk));
    let t1 = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let t2 = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let x = fx.bin(CpuiIntAdd, t1, r3, 4, unk);
    let y = fx.bin(CpuiIntAdd, r3, t2, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let lv = functional_equality_level(x, y, vb, ob);
    assert_eq!(lv.level, 1);
    assert_eq!((lv.res1[0], lv.res2[0]), (Some(t1), Some(t2)));
}

#[test]
fn a_constant_never_matches_a_written_value() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let c1 = fx.konst(4, 1);
    let c2 = fx.konst(4, 1);
    let a = fx.bin(CpuiIntAdd, r1, c1, 4, unk);
    let b = fx.bin(CpuiIntAdd, r1, c2, 4, unk);
    let c = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(a, b, vb, ob)); // constants compared by value
    assert!(!functional_equality(a, c, vb, ob));
    assert_eq!(functional_equality_level(a, c, vb, ob).level, -1);
}

#[test]
fn loads_match_only_in_the_same_instruction_and_markers_and_calls_never() {
    let mut fx = fx();
    let unk = fx.unk4;
    let r1 = fx.reg(0, 8, unk);
    let space = fx.konst(8, RAM.0 as u64);
    // Two loads of the same pointer at different addresses
    let l1 = fx.wire(CpuiLoad, &[space, r1], Some((4, unk)));
    let l2 = fx.wire(CpuiLoad, &[space, r1], Some((4, unk)));
    // ... and at the same address
    fx.pc -= 8;
    let l3 = fx.wire(CpuiLoad, &[space, r1], Some((4, unk)));
    let (o1, o2, o3) = (fx.out(l1), fx.out(l2), fx.out(l3));
    assert_eq!(fx.g.obank[l1].addr(), fx.g.obank[l3].addr());
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(!functional_equality(o1, o2, vb, ob));
    assert!(functional_equality(o1, o3, vb, ob));
    // MULTIEQUAL (a marker)
    let r2 = fx.reg(8, 4, unk);
    let m1 = fx.wire(CpuiMultiequal, &[r2, r2], Some((4, unk)));
    let m2 = fx.wire(CpuiMultiequal, &[r2, r2], Some((4, unk)));
    let (mo1, mo2) = (fx.out(m1), fx.out(m2));
    assert!(!functional_equality(mo1, mo2, &fx.g.vbank, &fx.g.obank));
    // CALL
    let c1 = fx.wire(CpuiCall, &[r2], Some((4, unk)));
    let c2 = fx.wire(CpuiCall, &[r2], Some((4, unk)));
    let (co1, co2) = (fx.out(c1), fx.out(c2));
    assert!(!functional_equality(co1, co2, &fx.g.vbank, &fx.g.obank));
}

#[test]
fn ptradd_needs_equal_element_sizes() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (p, i) = (fx.reg(0, 8, unk), fx.reg(8, 8, unk));
    let (k4, k4b, k8) = (fx.konst(8, 4), fx.konst(8, 4), fx.konst(8, 8));
    let a = fx.wire(CpuiPtradd, &[p, i, k4], Some((8, unk)));
    let b = fx.wire(CpuiPtradd, &[p, i, k4b], Some((8, unk)));
    let c = fx.wire(CpuiPtradd, &[p, i, k8], Some((8, unk)));
    let (oa, ob_, oc) = (fx.out(a), fx.out(b), fx.out(c));
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(oa, ob_, vb, ob));
    assert!(!functional_equality(oa, oc, vb, ob));
    // Any other 3-input op does not match
    let (x, y, z) = (fx.reg(16, 4, unk), fx.reg(24, 4, unk), fx.reg(32, 4, unk));
    let s1 = fx.wire(CpuiStore, &[x, y, z], Some((4, unk)));
    let s2 = fx.wire(CpuiStore, &[x, y, z], Some((4, unk)));
    let (so1, so2) = (fx.out(s1), fx.out(s2));
    assert!(!functional_equality(so1, so2, &fx.g.vbank, &fx.g.obank));
}

#[test]
fn single_input_ops_and_unary_depth() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let n1 = fx.wire(CpuiIntNegate, &[r1], Some((4, unk)));
    let n2 = fx.wire(CpuiIntNegate, &[r1], Some((4, unk)));
    let n3 = fx.wire(CpuiIntNegate, &[r2], Some((4, unk)));
    let (a, b, c) = (fx.out(n1), fx.out(n2), fx.out(n3));
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_equality(a, b, vb, ob));
    assert!(!functional_equality(a, c, vb, ob));
    // r1 vs r2 inputs: contingent (level 1) even though the inputs are distinct
    assert_eq!(functional_equality_level(a, c, vb, ob).level, 1);
}

// ---- functional difference -------------------------------------------------------------------

#[test]
fn difference_of_leaves_and_depth() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk));
    let (c1, c1b, c2) = (fx.konst(4, 1), fx.konst(4, 1), fx.konst(4, 2));
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(!functional_difference(r1, r1, 3, vb, ob));
    assert!(functional_difference(c1, c2, 3, vb, ob));
    assert!(!functional_difference(c1, c1b, 3, vb, ob));
    assert!(!functional_difference(r1, r2, 3, vb, ob)); // two inputs might be the same
    // a constant is "free" (neither written nor an input) so it might be anything
    assert!(!functional_difference(r1, c1, 3, vb, ob));
    let a = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let b = fx.bin(CpuiIntAdd, r1, r3, 4, unk);
    let m = fx.bin(CpuiIntMult, r1, r2, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(functional_difference(a, r1, 3, vb, ob)); // written against an input
    assert!(functional_difference(a, m, 5, vb, ob)); // different op-codes
    assert!(functional_difference(a, b, 0, vb, ob)); // out of depth: assume different
    assert!(!functional_difference(a, b, 1, vb, ob)); // inputs might be equal
    let c = fx.bin(CpuiIntAdd, r1, c1, 4, unk);
    let d = fx.bin(CpuiIntAdd, r1, c2, 4, unk);
    assert!(functional_difference(c, d, 1, &fx.g.vbank, &fx.g.obank));
}

// ---- root pointers ---------------------------------------------------------------------------

#[test]
fn root_pointer_walks_ptrsub_add_const_and_copy() {
    let mut fx = fx();
    let unk = fx.unk4;
    let r1 = fx.reg(0, 8, unk);
    let (k8, k4, k12) = (fx.konst(8, 8), fx.konst(8, 4), fx.konst(8, 12));
    let ps = fx.bin(CpuiPtrsub, r1, k8, 8, unk);
    let ad = fx.bin(CpuiIntAdd, ps, k4, 8, unk);
    let cp = fx.wire(CpuiCopy, &[ad], Some((8, unk)));
    let cpo = fx.out(cp);
    assert_eq!(root_pointer(cpo, &fx.g.vbank, &fx.g.obank), (r1, 12));
    assert_eq!(root_pointer(r1, &fx.g.vbank, &fx.g.obank), (r1, 0));
    // an INT_ADD of a non-constant stops the walk
    let r2 = fx.reg(8, 8, unk);
    let nad = fx.bin(CpuiIntAdd, ps, r2, 8, unk);
    assert_eq!(root_pointer(nad, &fx.g.vbank, &fx.g.obank), (nad, 0));
    // pointer equality: same root and offset
    let ps2 = fx.bin(CpuiPtrsub, r1, k12, 8, unk);
    assert!(pointer_equality(cpo, ps2, &fx.g.vbank, &fx.g.obank));
    assert!(pointer_equality(cpo, cpo, &fx.g.vbank, &fx.g.obank));
    let ps3 = fx.bin(CpuiPtrsub, r1, k8, 8, unk);
    assert!(!pointer_equality(cpo, ps3, &fx.g.vbank, &fx.g.obank));
    let other = fx.bin(CpuiPtrsub, r2, k12, 8, unk);
    assert!(!pointer_equality(cpo, other, &fx.g.vbank, &fx.g.obank));
}

// ---- boolean matching ------------------------------------------------------------------------

#[test]
fn boolean_match_same_and_complement_of_comparisons() {
    let mut fx = fx();
    let (unk, b1) = (fx.unk4, fx.bool1);
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let lt = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let lt2 = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let le_swapped = fx.bin(CpuiIntLessequal, r2, r1, 1, b1); // !(r2 <= r1) == r1 < r2
    let eq = fx.bin(CpuiIntEqual, r1, r2, 1, b1);
    let ne = fx.bin(CpuiIntNotequal, r1, r2, 1, b1);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    use BooleanMatchResult::*;
    assert_eq!(BooleanMatch::evaluate(lt, lt, 1, vb, ob), Same);
    assert_eq!(BooleanMatch::evaluate(lt, lt2, 1, vb, ob), Same);
    assert_eq!(BooleanMatch::evaluate(lt, le_swapped, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(eq, ne, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(lt, eq, 1, vb, ob), Uncorrelated);
    // a non-boolean-output op is never correlated
    let add = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    assert_eq!(BooleanMatch::evaluate(add, lt, 1, &fx.g.vbank, &fx.g.obank), Uncorrelated);
    assert_eq!(BooleanMatch::evaluate(r1, lt, 1, &fx.g.vbank, &fx.g.obank), Uncorrelated);
}

#[test]
fn boolean_match_flips_through_negation() {
    let mut fx = fx();
    let (unk, b1) = (fx.unk4, fx.bool1);
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let lt = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let lt2 = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let nlt = fx.wire(CpuiBoolNegate, &[lt2], Some((1, b1)));
    let nlt = fx.out(nlt);
    let nnlt = fx.wire(CpuiBoolNegate, &[nlt], Some((1, b1)));
    let nnlt = fx.out(nnlt);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    use BooleanMatchResult::*;
    assert_eq!(BooleanMatch::evaluate(lt, nlt, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(nlt, lt, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(lt, nnlt, 1, vb, ob), Same);
    // A varnode against the negation of itself
    assert_eq!(BooleanMatch::evaluate(lt2, nlt, 1, vb, ob), Complementary);
}

#[test]
fn boolean_match_of_constant_adjacent_compares() {
    let mut fx = fx();
    let (unk, b1) = (fx.unk4, fx.bool1);
    let x = fx.reg(0, 4, unk);
    let (c9, c8, c10) = (fx.konst(4, 9), fx.konst(4, 8), fx.konst(4, 10));
    let a = fx.bin(CpuiIntLess, x, c9, 1, b1); // x < 9
    let b = fx.bin(CpuiIntLess, c8, x, 1, b1); // 8 < x
    let c = fx.bin(CpuiIntLess, c10, x, 1, b1); // 10 < x
    let s1 = fx.bin(CpuiIntSless, x, c9, 1, b1);
    let s2 = fx.bin(CpuiIntSless, c8, x, 1, b1);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    use BooleanMatchResult::*;
    assert_eq!(BooleanMatch::evaluate(a, b, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(b, a, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(a, c, 1, vb, ob), Uncorrelated);
    assert_eq!(BooleanMatch::evaluate(s1, s2, 1, vb, ob), Complementary);
    // constants that do not differ by one: x < 0 vs -1 < x are not complements
    let (c0, cm1) = (fx.konst(4, 0), fx.konst(4, 0xffff_ffff));
    let z = fx.bin(CpuiIntLess, x, c0, 1, b1);
    let w = fx.bin(CpuiIntLess, cm1, x, 1, b1);
    assert_eq!(BooleanMatch::evaluate(z, w, 1, &fx.g.vbank, &fx.g.obank), Uncorrelated);
    // Signed corner: x < 0x7fffffff vs 0x7ffffffe < x are complements, but the sign flips at MAX
    let (cmax, cmaxm1) = (fx.konst(4, 0x7fff_ffff), fx.konst(4, 0x7fff_fffe));
    let p = fx.bin(CpuiIntSless, x, cmax, 1, b1);
    let q = fx.bin(CpuiIntSless, cmaxm1, x, 1, b1);
    assert_eq!(BooleanMatch::evaluate(p, q, 1, &fx.g.vbank, &fx.g.obank), Complementary);
    // val2 is negative and val1 is not: -2^31 follows 0x7fffffff
    let (cmin, cmax2) = (fx.konst(4, 0x8000_0000), fx.konst(4, 0x7fff_ffff));
    let m = fx.bin(CpuiIntSless, x, cmin, 1, b1);
    let n = fx.bin(CpuiIntSless, cmax2, x, 1, b1);
    assert_eq!(BooleanMatch::evaluate(m, n, 1, &fx.g.vbank, &fx.g.obank), Uncorrelated);
}

#[test]
fn boolean_match_through_and_or_xor_is_depth_limited() {
    let mut fx = fx();
    let (unk, b1) = (fx.unk4, fx.bool1);
    let (r1, r2, r3, r4) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk), fx.reg(24, 4, unk));
    let a = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let b = fx.bin(CpuiIntLess, r3, r4, 1, b1);
    let and1 = fx.bin(CpuiBoolAnd, a, b, 1, b1);
    let and2 = fx.bin(CpuiBoolAnd, b, a, 1, b1); // other pairing
    let na = fx.wire(CpuiBoolNegate, &[a], Some((1, b1)));
    let na = fx.out(na);
    let nb = fx.wire(CpuiBoolNegate, &[b], Some((1, b1)));
    let nb = fx.out(nb);
    let or_n = fx.bin(CpuiBoolOr, na, nb, 1, b1); // De Morgan: !a || !b == !(a && b)
    let xor1 = fx.bin(CpuiBoolXor, a, b, 1, b1);
    let xor_n = fx.bin(CpuiBoolXor, na, nb, 1, b1); // !a ^ !b == a ^ b
    let xor_one = fx.bin(CpuiBoolXor, na, b, 1, b1); // !a ^ b == !(a ^ b)
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    use BooleanMatchResult::*;
    assert_eq!(BooleanMatch::evaluate(and1, and1, 1, vb, ob), Same);
    assert_eq!(BooleanMatch::evaluate(and1, and2, 1, vb, ob), Same);
    assert_eq!(BooleanMatch::evaluate(and1, or_n, 1, vb, ob), Complementary);
    assert_eq!(BooleanMatch::evaluate(xor1, xor_n, 1, vb, ob), Same);
    assert_eq!(BooleanMatch::evaluate(xor1, xor_one, 1, vb, ob), Complementary);
    // depth 0 does not look inside AND/OR/XOR: compared directly, they only match when same
    assert_eq!(BooleanMatch::evaluate(and1, and2, 0, vb, ob), Uncorrelated);
    // AND against OR with unrelated terms
    let or_plain = fx.bin(CpuiBoolOr, a, b, 1, b1);
    assert_eq!(BooleanMatch::evaluate(and1, or_plain, 1, &fx.g.vbank, &fx.g.obank), Uncorrelated);
    // one level of nesting is more than the default depth supports
    let nested1 = fx.bin(CpuiBoolAnd, and1, a, 1, b1);
    let nested2 = fx.bin(CpuiBoolAnd, and2, a, 1, b1);
    assert_eq!(
        BooleanMatch::evaluate(nested1, nested2, BooleanExpressionMatch::MAX_DEPTH, &fx.g.vbank, &fx.g.obank),
        Uncorrelated
    );
    assert_eq!(BooleanMatch::evaluate(nested1, nested2, 2, &fx.g.vbank, &fx.g.obank), Same);
}

#[test]
fn boolean_expression_match_tracks_the_flip() {
    let mut fx = fx();
    let (unk, b1) = (fx.unk4, fx.bool1);
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let lt = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let lt2 = fx.bin(CpuiIntLess, r1, r2, 1, b1);
    let nlt = fx.wire(CpuiBoolNegate, &[lt2], Some((1, b1)));
    let nlt = fx.out(nlt);
    let dest = fx.konst(4, 0x2000);
    let dest2 = fx.konst(4, 0x3000);
    let dest3 = fx.konst(4, 0x4000);
    let cb1 = fx.wire(CpuiCbranch, &[dest, lt], None);
    let cb2 = fx.wire(CpuiCbranch, &[dest2, lt2], None);
    let cb3 = fx.wire(CpuiCbranch, &[dest3, nlt], None);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let mut m = BooleanExpressionMatch::new();
    assert!(m.verify_condition(cb1, cb2, vb, ob));
    assert!(!m.flip());
    assert_eq!(m.multi_slot(), -1);
    assert!(m.verify_condition(cb1, cb3, vb, ob));
    assert!(m.flip());
    // a CBRANCH that already keys on the opposite value toggles the flip
    fx.g.obank[cb1].set_flag(of::BOOLEAN_FLIP);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    assert!(m.verify_condition(cb1, cb2, vb, ob));
    assert!(m.flip());
    assert!(m.verify_condition(cb1, cb3, vb, ob));
    assert!(!m.flip());
    // unrelated conditions
    let (r3, r4) = (fx.reg(16, 4, unk), fx.reg(24, 4, unk));
    let other = fx.bin(CpuiIntEqual, r3, r4, 1, b1);
    let dest4 = fx.konst(4, 0x5000);
    let cb4 = fx.wire(CpuiCbranch, &[dest4, other], None);
    assert!(!m.verify_condition(cb1, cb4, &fx.g.vbank, &fx.g.obank));
}

// ---- traversal -------------------------------------------------------------------------------

#[test]
fn alternate_path_validity() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let tn = |fx: &Fx, vn, flags| {
        TraverseNode::is_alternate_path_valid(vn, flags, &fx.g.vbank, &fx.g.obank)
    };
    // The INDIRECT flags decide first
    assert!(tn(&fx, r1, TraverseNode::INDIRECT));
    assert!(!tn(&fx, r1, TraverseNode::INDIRECTALT));
    assert!(tn(&fx, r1, TraverseNode::ACTIONALT));
    // Otherwise the varnode must have exactly one reader
    assert!(!tn(&fx, r1, 0)); // no descendants
    let add = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let _ = fx.wire(CpuiCopy, &[add], Some((4, unk)));
    assert!(tn(&fx, add, 0)); // lone reader, written by a non-marker
    let _ = fx.wire(CpuiCopy, &[add], Some((4, unk)));
    assert!(!tn(&fx, add, 0)); // two readers
    // An input with a lone reader is valid
    let r3 = fx.reg(16, 4, unk);
    let _ = fx.wire(CpuiCopy, &[r3], Some((4, unk)));
    assert!(tn(&fx, r3, 0));
    // Written by a marker is not
    let m = fx.wire(CpuiMultiequal, &[r1, r2], Some((4, unk)));
    let mo = fx.out(m);
    let _ = fx.wire(CpuiCopy, &[mo], Some((4, unk)));
    assert!(!tn(&fx, mo, 0));
    // Skip an incidental COPY: copy of a marker output
    let inc = fx.wire(CpuiCopy, &[mo], Some((4, unk)));
    fx.g.obank[inc].set_additional_flag(op_addl_flags::INCIDENTAL_COPY);
    let inc_out = fx.out(inc);
    let _ = fx.wire(CpuiCopy, &[inc_out], Some((4, unk)));
    assert!(!tn(&fx, inc_out, 0)); // looking through the COPY reaches `mo`, which has two readers now
    // A lone COPY chain ending in a plain op is valid
    let (r4, r5) = (fx.reg(32, 4, unk), fx.reg(40, 4, unk));
    let sum = fx.bin(CpuiIntAdd, r4, r5, 4, unk);
    let c1 = fx.wire(CpuiCopy, &[sum], Some((4, unk)));
    fx.g.obank[c1].set_additional_flag(op_addl_flags::INCIDENTAL_COPY);
    let c1o = fx.out(c1);
    let _ = fx.wire(CpuiCopy, &[c1o], Some((4, unk)));
    assert!(tn(&fx, c1o, 0));
}

#[test]
fn op_node_ordering_is_by_time_then_slot() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let a = fx.wire(CpuiIntAdd, &[r1, r2], Some((4, unk)));
    let b = fx.wire(CpuiIntSub, &[r1, r2], Some((4, unk)));
    let ob = &fx.g.obank;
    assert!(PcodeOpNode::new(a, 1).less(&PcodeOpNode::new(b, 0), ob));
    assert!(!PcodeOpNode::new(b, 0).less(&PcodeOpNode::new(a, 1), ob));
    assert!(PcodeOpNode::new(a, 0).less(&PcodeOpNode::new(a, 1), ob));
    assert!(!PcodeOpNode::new(a, 1).less(&PcodeOpNode::new(a, 1), ob));
    // No high variables yet: all compare as equal
    let (n1, n2) = (PcodeOpNode::new(a, 0), PcodeOpNode::new(b, 1));
    assert!(!PcodeOpNode::compare_by_high(&n1, &n2, &fx.g.vbank, &fx.g.obank));
}

// ---- additive expressions --------------------------------------------------------------------

#[test]
fn add_expression_equivalence() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk));
    let (k3, k5, k8, k2, k2b) = (fx.konst(4, 3), fx.konst(4, 5), fx.konst(4, 8), fx.konst(4, 2), fx.konst(4, 2));
    // (r1 + 3) + 5   vs   r1 + 8
    let t = fx.bin(CpuiIntAdd, r1, k3, 4, unk);
    let a = fx.bin(CpuiIntAdd, t, k5, 4, unk);
    let b = fx.bin(CpuiIntAdd, r1, k8, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let (mut ea, mut eb) = (AddExpression::new(), AddExpression::new());
    ea.gather_two_terms_root(a, vb, ob);
    eb.gather_two_terms_root(b, vb, ob);
    assert_eq!(ea.constant(), 8);
    assert_eq!(ea.num_terms(), 1);
    assert!(ea.is_equivalent(&eb, vb, ob));
    // r1*2 + r2   vs   r2 + r1*2 (terms in the other order)
    let m1 = fx.bin(CpuiIntMult, r1, k2, 4, unk);
    let m2 = fx.bin(CpuiIntMult, r1, k2b, 4, unk);
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let (mut ec, mut ed) = (AddExpression::new(), AddExpression::new());
    ec.gather_two_terms_add(m1, r2, vb, ob);
    ed.gather_two_terms_add(r2, m2, vb, ob);
    assert_eq!(ec.num_terms(), 2);
    assert!(ec.is_equivalent(&ed, vb, ob));
    // different coefficient / different term / different constant
    let mut ee = AddExpression::new();
    ee.gather_two_terms_add(r1, r2, vb, ob);
    assert!(!ec.is_equivalent(&ee, vb, ob));
    let mut ef = AddExpression::new();
    ef.gather_two_terms_add(m1, r3, vb, ob);
    assert!(!ec.is_equivalent(&ef, vb, ob));
    assert!(!ea.is_equivalent(&ee, vb, ob)); // term counts differ
    let mut eg = AddExpression::new();
    eg.gather_two_terms_root(r1, vb, ob);
    assert!(!ea.is_equivalent(&eg, vb, ob)); // constants differ
}

#[test]
fn add_expression_subtraction_negates_the_second_root() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let k1 = fx.konst(4, 1);
    // r1 - 1 collapses to constant 0xffffffff on the second root; r1 - r2 has two terms
    let (vb, ob) = (&fx.g.vbank, &fx.g.obank);
    let mut e = AddExpression::new();
    e.gather_two_terms_subtract(r1, k1, vb, ob);
    assert_eq!(e.constant(), 0xffff_ffff);
    assert_eq!(e.num_terms(), 1);
    let mut f = AddExpression::new();
    f.gather_two_terms_subtract(r1, r2, vb, ob);
    assert_eq!(f.num_terms(), 2);
    // r1 - r2  ==  r1 + r2*(-1)
    let km1 = fx.konst(4, 0xffff_ffff);
    let neg = fx.bin(CpuiIntMult, r2, km1, 4, unk);
    let mut g = AddExpression::new();
    g.gather_two_terms_add(r1, neg, &fx.g.vbank, &fx.g.obank);
    assert!(f.is_equivalent(&g, &fx.g.vbank, &fx.g.obank));
    // more than two terms are dropped (only two are kept)
    let (r3, r4) = (fx.reg(16, 4, unk), fx.reg(24, 4, unk));
    let s1 = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let s2 = fx.bin(CpuiIntAdd, r3, r4, 4, unk);
    let s3 = fx.bin(CpuiIntAdd, s1, s2, 4, unk);
    let mut h = AddExpression::new();
    h.gather_two_terms_root(s3, &fx.g.vbank, &fx.g.obank);
    assert!(h.num_terms() <= 2);
}

#[test]
fn term_order_collects_and_sorts_the_terms_of_a_sum() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0x30, 4, unk), fx.reg(0x10, 4, unk), fx.reg(0x20, 4, unk));
    let k7 = fx.konst(4, 7);
    let k4 = fx.konst(4, 4);
    // ((r1 + 7) + r2) + (r3 * 4)  -- the multiply is a lone-use term
    let m = fx.bin(CpuiIntMult, r3, k4, 4, unk);
    let s1 = fx.bin(CpuiIntAdd, r1, k7, 4, unk);
    let s2 = fx.bin(CpuiIntAdd, s1, r2, 4, unk);
    let root = fx.wire(CpuiIntAdd, &[s2, m], Some((4, unk)));
    let mut to = TermOrder::new(root);
    to.collect(&fx.g.vbank, &fx.g.obank);
    assert_eq!(to.size(), 4); // r1, 7, r2, r3*4
    to.sort_terms(&fx.g.vbank, &fx.g.obank);
    let sorted: Vec<_> = to.sorted().map(|e| e.varnode()).collect();
    assert_eq!(sorted.len(), 4);
    // Non-constants by address (the multiplier is ignored: m sorts as r3), constants last
    assert_eq!(sorted[0], r2);
    assert_eq!(sorted[1], m); // sorts as the register r3 it multiplies
    assert_eq!(sorted[2], r1);
    assert_eq!(sorted[3], k7);
    assert_eq!(to.get_sort().len(), 4);
    // The edges remember where they were read
    let e = to.terms().iter().find(|e| e.varnode() == k7).unwrap();
    assert_eq!(e.op(), fx.g.vbank[s1].def().unwrap());
    assert_eq!(e.slot(), 1);
    assert_eq!(e.multiplier(), None);
}

#[test]
fn term_order_follows_a_lone_multiply_of_a_sum() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (r1, r2, r3) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk), fx.reg(16, 4, unk));
    let k3 = fx.konst(4, 3);
    // (r1 + r2) * 3 + r3: the product of a sum is walked, remembering the multiplier
    let inner = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let mult = fx.wire(CpuiIntMult, &[inner, k3], Some((4, unk)));
    let mo = fx.out(mult);
    let root = fx.wire(CpuiIntAdd, &[mo, r3], Some((4, unk)));
    let mut to = TermOrder::new(root);
    to.collect(&fx.g.vbank, &fx.g.obank);
    assert_eq!(to.size(), 3);
    let with_mult: Vec<_> = to.terms().iter().filter(|e| e.multiplier() == Some(mult)).collect();
    assert_eq!(with_mult.len(), 2); // r1 and r2
    let plain: Vec<_> = to.terms().iter().filter(|e| e.multiplier().is_none()).collect();
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].varnode(), r3);
    // A term read twice is not walked into
    let s = fx.bin(CpuiIntAdd, r1, r2, 4, unk);
    let _ = fx.wire(CpuiCopy, &[s], Some((4, unk)));
    let root2 = fx.wire(CpuiIntAdd, &[s, r3], Some((4, unk)));
    let mut t2 = TermOrder::new(root2);
    t2.collect(&fx.g.vbank, &fx.g.obank);
    assert_eq!(t2.size(), 2);
    assert!(AdditiveEdge::new(&fx.g.obank, root2, 0, None).is_some());
    // r3 (register space) sorts before the unique-space sum
    let e_s = AdditiveEdge::new(&fx.g.obank, root2, 0, None).unwrap();
    let e_r3 = AdditiveEdge::new(&fx.g.obank, root2, 1, None).unwrap();
    assert!(TermOrder::additive_compare(&e_r3, &e_s, &fx.g.vbank, &fx.g.obank));
    assert!(!TermOrder::additive_compare(&e_s, &e_r3, &fx.g.vbank, &fx.g.obank));
}
