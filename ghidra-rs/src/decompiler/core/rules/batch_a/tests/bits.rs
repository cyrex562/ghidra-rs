//! The bitwise rules: `bitops.rs`.

use super::*;

#[test]
fn or_mask_with_a_full_constant_becomes_a_copy_of_it() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xffff_ffff);
    let (op, _) = f.op(OpCode::CpuiIntOr, &[x, c], 4);
    assert_eq!(f.run(&mut RuleOrMask::new("analysis"), op), 1);
    assert_eq!(f.code(op), OpCode::CpuiCopy);
    let ins = f.ins(op);
    assert_eq!((ins.len(), f.val(ins[0])), (1, 0xffff_ffff));
}

#[test]
fn or_mask_ignores_partial_masks() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xff);
    let (op, _) = f.op(OpCode::CpuiIntOr, &[x, c], 4);
    assert_no_change(&mut f, &mut RuleOrMask::new("analysis"), op);
}

#[test]
fn and_mask_with_disjoint_bits_is_zero() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xff00);
    let (op, out) = f.op(OpCode::CpuiIntAnd, &[x, c], 4);
    f.nz();
    f.set_nz(x, 0xff);
    f.set_consume(out, u64::MAX);
    assert_eq!(f.run(&mut RuleAndMask::new("analysis"), op), 1);
    assert_eq!(f.code(op), OpCode::CpuiCopy);
    let ins = f.ins(op);
    assert_eq!((ins.len(), f.val(ins[0]), f.size(ins[0])), (1, 0, 4));
}

#[test]
fn and_mask_with_a_covering_constant_is_the_other_input() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xffff);
    let (op, out) = f.op(OpCode::CpuiIntAnd, &[x, c], 4);
    f.nz();
    f.set_nz(x, 0xff);
    f.set_consume(out, u64::MAX);
    assert_eq!(f.run(&mut RuleAndMask::new("analysis"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (OpCode::CpuiCopy, vec![x]));
}

#[test]
fn and_mask_needs_a_constant_to_forward_the_input() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (op, out) = f.op(OpCode::CpuiIntAnd, &[x, y], 4);
    f.nz();
    f.set_consume(out, u64::MAX);
    assert_no_change(&mut f, &mut RuleAndMask::new("analysis"), op);
}

#[test]
fn or_consume_drops_the_input_whose_bits_are_not_consumed() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (op, out) = f.op(OpCode::CpuiIntOr, &[x, y], 4);
    f.nz();
    f.set_nz(x, 0xff00);
    f.set_consume(out, 0xff);
    assert_eq!(f.run(&mut RuleOrConsume::new("analysis"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (OpCode::CpuiCopy, vec![y]));
}

#[test]
fn or_consume_keeps_an_op_that_consumes_both_inputs() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (op, out) = f.op(OpCode::CpuiIntXor, &[x, y], 4);
    f.nz();
    f.set_consume(out, u64::MAX);
    assert_no_change(&mut f, &mut RuleOrConsume::new("analysis"), op);
}

#[test]
fn or_collapse_replaces_or_by_the_constant_when_it_adds_no_bits() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xff);
    let (op, _) = f.op(OpCode::CpuiIntOr, &[x, c], 4);
    f.nz();
    f.set_nz(x, 0x0f);
    assert_eq!(f.run(&mut RuleOrCollapse::new("analysis"), op), 1);
    assert_eq!(f.code(op), OpCode::CpuiCopy);
    assert_eq!(f.ins(op).len(), 1);
    assert_eq!(f.val(f.ins(op)[0]), 0xff);
}

#[test]
fn or_collapse_needs_the_input_bits_inside_the_constant() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 0xff);
    let (op, _) = f.op(OpCode::CpuiIntOr, &[x, c], 4);
    f.nz();
    f.set_nz(x, 0xf00);
    assert_no_change(&mut f, &mut RuleOrCollapse::new("analysis"), op);
}

#[test]
fn and_or_lump_merges_the_constants() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c1, c2) = (f.c(4, 0xf0), f.c(4, 0x3c));
    let (_, t1) = f.op(OpCode::CpuiIntAnd, &[x, c1], 4);
    let (outer, _) = f.op(OpCode::CpuiIntAnd, &[t1, c2], 4);
    assert_eq!(f.run(&mut RuleAndOrLump::new("analysis"), outer), 1);
    let ins = f.ins(outer);
    assert_eq!(ins[0], x);
    assert_eq!(f.val(ins[1]), 0x30);
    // XOR lumps with xor, OR with or
    let (c3, c4) = (f.c(4, 0x5), f.c(4, 0x3));
    let (_, t2) = f.op(OpCode::CpuiIntXor, &[x, c3], 4);
    let (x2, _) = f.op(OpCode::CpuiIntXor, &[t2, c4], 4);
    assert_eq!(f.run(&mut RuleAndOrLump::new("analysis"), x2), 1);
    assert_eq!(f.val(f.ins(x2)[1]), 0x6);
}

#[test]
fn and_or_lump_needs_the_same_op_twice() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c1, c2) = (f.c(4, 0xf0), f.c(4, 0x3c));
    let (_, t1) = f.op(OpCode::CpuiIntOr, &[x, c1], 4);
    let (outer, _) = f.op(OpCode::CpuiIntAnd, &[t1, c2], 4);
    assert_no_change(&mut f, &mut RuleAndOrLump::new("analysis"), outer);
}

#[test]
fn negate_identity_collapses_and_to_zero_and_or_to_all_ones() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (neg, n) = f.op(OpCode::CpuiIntNegate, &[x], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[n, x], 4);
    let mut r = RuleNegateIdentity::new("analysis");
    assert_eq!(f.run(&mut r, neg), 1);
    assert_eq!(f.code(and), OpCode::CpuiCopy);
    assert_eq!((f.ins(and).len(), f.val(f.ins(and)[0])), (1, 0));

    let (neg2, n2) = f.op(OpCode::CpuiIntNegate, &[x], 4);
    let (or, _) = f.op(OpCode::CpuiIntOr, &[x, n2], 4);
    assert_eq!(f.run(&mut r, neg2), 1);
    assert_eq!(f.code(or), OpCode::CpuiCopy);
    assert_eq!(f.val(f.ins(or)[0]), 0xffff_ffff);
}

#[test]
fn negate_identity_needs_the_negated_value_itself() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (neg, n) = f.op(OpCode::CpuiIntNegate, &[x], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[n, y], 4);
    assert_no_change(&mut f, &mut RuleNegateIdentity::new("analysis"), neg);
    assert_eq!(f.code(and), OpCode::CpuiIntAnd);
}

#[test]
fn high_order_and_pushes_the_mask_into_the_addend() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c4, mask) = (f.c(4, 4), f.c(4, 0xffff_fff0));
    let (_, sum) = f.op(OpCode::CpuiIntAdd, &[x, c4], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[sum, mask], 4);
    f.nz();
    f.set_nz(x, 0xffff_fff0); // x is already aligned
    assert_eq!(f.run(&mut RuleHighOrderAnd::new("analysis"), and), 1);
    assert_eq!(f.code(and), OpCode::CpuiIntAdd);
    let ins = f.ins(and);
    assert_eq!(ins[0], x);
    assert_eq!(f.val(ins[1]), 0); // 4 & 0xfffffff0
}

#[test]
fn high_order_and_needs_an_aligned_input_and_a_high_mask() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c4, mask) = (f.c(4, 4), f.c(4, 0xffff_fff0));
    let (_, sum) = f.op(OpCode::CpuiIntAdd, &[x, c4], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[sum, mask], 4);
    f.nz(); // x can have any bit
    assert_no_change(&mut f, &mut RuleHighOrderAnd::new("analysis"), and);
    // a mask that is not of the form 1..10..0
    let c5 = f.c(4, 4);
    let (_, sum2) = f.op(OpCode::CpuiIntAdd, &[x, c5], 4);
    let odd = f.c(4, 0x00ff_00ff);
    let (and2, _) = f.op(OpCode::CpuiIntAnd, &[sum2, odd], 4);
    f.nz();
    assert_no_change(&mut f, &mut RuleHighOrderAnd::new("analysis"), and2);
}

#[test]
fn and_distribute_through_or_when_the_and_cancels() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_) = (f.input(4), f.input(4));
    let c = f.c(4, 0xff00);
    let (_, or) = f.op(OpCode::CpuiIntOr, &[a_, b_], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[or, c], 4);
    f.nz();
    f.set_nz(a_, 0xff);
    f.set_nz(b_, 0xff_0000);
    assert_eq!(f.run(&mut RuleAndDistribute::new("analysis"), and), 1);
    assert_eq!(f.code(and), OpCode::CpuiIntOr);
    let ins = f.ins(and);
    for (k, base) in [a_, b_].into_iter().enumerate() {
        let d = f.def(ins[k]);
        assert_eq!(f.code(d), OpCode::CpuiIntAnd);
        let di = f.ins(d);
        assert_eq!(di[0], base);
        assert_eq!(f.val(di[1]), 0xff00);
    }
}

#[test]
fn and_distribute_is_pointless_when_the_other_input_is_everything() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_, c) = (f.input(4), f.input(4), f.input(4));
    let (_, or) = f.op(OpCode::CpuiIntOr, &[a_, b_], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[or, c], 4);
    f.nz();
    assert_no_change(&mut f, &mut RuleAndDistribute::new("analysis"), and);
}

#[test]
fn and_commute_moves_a_constant_and_under_a_left_shift() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c8, c) = (f.c(4, 8), f.c(4, 0xff00));
    let (_, s) = f.op(OpCode::CpuiIntLeft, &[x, c8], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[s, c], 4);
    f.nz();
    assert_eq!(f.run(&mut RuleAndCommute::new("analysis"), and), 1);
    // (x & (c >> 8)) << 8
    assert_eq!(f.code(and), OpCode::CpuiIntLeft);
    let ins = f.ins(and);
    assert_eq!(f.val(ins[1]), 8);
    let inner = f.def(ins[0]);
    assert_eq!(f.code(inner), OpCode::CpuiIntAnd);
    assert_eq!(f.ins(inner)[0], x);
    let shr = f.def(f.ins(inner)[1]);
    assert_eq!(f.code(shr), OpCode::CpuiIntRight);
    assert_eq!((f.val(f.ins(shr)[0]), f.val(f.ins(shr)[1])), (0xff00, 8));
}

#[test]
fn and_commute_keeps_a_shift_with_other_uses() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c8, c) = (f.c(4, 8), f.c(4, 0xff00));
    let (_, s) = f.op(OpCode::CpuiIntLeft, &[x, c8], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[s, c], 4);
    f.op(OpCode::CpuiCopy, &[s], 4); // second use of the shift
    f.nz();
    assert_no_change(&mut f, &mut RuleAndCommute::new("analysis"), and);
}

#[test]
fn and_piece_turns_a_piece_into_an_extension() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l) = (f.input(2), f.input(2));
    let c = f.c(4, 0xff);
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[p, c], 4);
    f.nz();
    assert_eq!(f.run(&mut RuleAndPiece::new("analysis"), and), 1);
    let ins = f.ins(and);
    let ext = f.def(ins[0]);
    assert_eq!((f.code(ext), f.ins(ext)), (OpCode::CpuiIntZext, vec![l]));
    assert_eq!(f.size(ins[0]), 4);
    assert_eq!(f.val(ins[1]), 0xff);
}

#[test]
fn and_piece_zeroes_a_low_part_that_the_mask_ignores() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l) = (f.input(2), f.input(2));
    let c = f.c(4, 0xffff_0000);
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[p, c], 4);
    f.nz();
    assert_eq!(f.run(&mut RuleAndPiece::new("analysis"), and), 1);
    let ext = f.def(f.ins(and)[0]);
    assert_eq!(f.code(ext), OpCode::CpuiPiece);
    let pi = f.ins(ext);
    assert_eq!(pi[0], h);
    assert_eq!((f.val(pi[1]), f.size(pi[1])), (0, 2));
}

#[test]
fn and_piece_needs_a_mask_that_fits_one_half() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l, y) = (f.input(2), f.input(2), f.input(4));
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[p, y], 4);
    f.nz();
    assert_no_change(&mut f, &mut RuleAndPiece::new("analysis"), and);
}

#[test]
fn and_zext_turns_a_sext_masked_to_its_size_into_a_zext() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(2);
    let c = f.c(4, 0xffff);
    let (_, s) = f.op(OpCode::CpuiIntSext, &[x], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[s, c], 4);
    assert_eq!(f.run(&mut RuleAndZext::new("analysis"), and), 1);
    assert_eq!((f.code(and), f.ins(and)), (OpCode::CpuiIntZext, vec![x]));
}

#[test]
fn and_zext_needs_the_mask_to_match_the_extended_size() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(2);
    let c = f.c(4, 0xff);
    let (_, s) = f.op(OpCode::CpuiIntSext, &[x], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[s, c], 4);
    assert_no_change(&mut f, &mut RuleAndZext::new("analysis"), and);
}

#[test]
fn and_compare_narrows_a_masked_zero_test() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let (c, z) = (f.c(4, 0xf0), f.c(4, 0));
    let (_, ze) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (_, an) = f.op(OpCode::CpuiIntAnd, &[ze, c], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[an, z], 1);
    assert_eq!(f.run(&mut RuleAndCompare::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    let narrow = f.def(ins[0]);
    assert_eq!(f.code(narrow), OpCode::CpuiIntAnd);
    let ni = f.ins(narrow);
    assert_eq!(ni[0], x);
    assert_eq!((f.val(ni[1]), f.size(ni[1])), (0xf0, 1));
    assert_eq!((f.val(ins[1]), f.size(ins[1])), (0, 1));
}

#[test]
fn and_compare_ignores_a_full_mask() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let (c, z) = (f.c(4, 0xffff_ffff), f.c(4, 0));
    let (_, ze) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (_, an) = f.op(OpCode::CpuiIntAnd, &[ze, c], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[an, z], 1);
    assert_no_change(&mut f, &mut RuleAndCompare::new("analysis"), eq);
}

#[test]
fn bit_undistribute_pulls_a_common_extension_out() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_) = (f.input(2), f.input(2));
    let (_, za) = f.op(OpCode::CpuiIntZext, &[a_], 4);
    let (_, zb) = f.op(OpCode::CpuiIntZext, &[b_], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[za, zb], 4);
    assert_eq!(f.run(&mut RuleBitUndistribute::new("analysis"), and), 1);
    assert_eq!(f.code(and), OpCode::CpuiIntZext);
    let small = f.ins(and)[0];
    assert_eq!(f.size(small), 2);
    let logic = f.def(small);
    assert_eq!((f.code(logic), f.ins(logic)), (OpCode::CpuiIntAnd, vec![a_, b_]));
}

#[test]
fn bit_undistribute_pulls_a_common_shift_out() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_) = (f.input(4), f.input(4));
    let (c1, c2) = (f.c(4, 3), f.c(4, 3));
    let (_, sa) = f.op(OpCode::CpuiIntRight, &[a_, c1], 4);
    let (_, sb) = f.op(OpCode::CpuiIntRight, &[b_, c2], 4);
    let (or, _) = f.op(OpCode::CpuiIntOr, &[sa, sb], 4);
    assert_eq!(f.run(&mut RuleBitUndistribute::new("analysis"), or), 1);
    assert_eq!(f.code(or), OpCode::CpuiIntRight);
    let ins = f.ins(or);
    assert_eq!(f.val(ins[1]), 3);
    let logic = f.def(ins[0]);
    assert_eq!((f.code(logic), f.ins(logic)), (OpCode::CpuiIntOr, vec![a_, b_]));
}

#[test]
fn bit_undistribute_needs_identical_operations() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_) = (f.input(2), f.input(2));
    let (_, za) = f.op(OpCode::CpuiIntZext, &[a_], 4);
    let (_, sb) = f.op(OpCode::CpuiIntSext, &[b_], 4);
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[za, sb], 4);
    assert_no_change(&mut f, &mut RuleBitUndistribute::new("analysis"), and);
    // different shift amounts
    let (c1, c2) = (f.c(4, 3), f.c(4, 4));
    let (x, y) = (f.input(4), f.input(4));
    let (_, s1) = f.op(OpCode::CpuiIntLeft, &[x, c1], 4);
    let (_, s2) = f.op(OpCode::CpuiIntLeft, &[y, c2], 4);
    let (or, _) = f.op(OpCode::CpuiIntOr, &[s1, s2], 4);
    assert_no_change(&mut f, &mut RuleBitUndistribute::new("analysis"), or);
}

#[test]
fn not_distribute_applies_de_morgan() {
    let t0 = toy();
    let mut f = t(&t0);
    let (p, q) = (f.input(1), f.input(1));
    let (_, both) = f.op(OpCode::CpuiBoolAnd, &[p, q], 1);
    let (neg, _) = f.op(OpCode::CpuiBoolNegate, &[both], 1);
    assert_eq!(f.run(&mut RuleNotDistribute::new("analysis"), neg), 1);
    assert_eq!(f.code(neg), OpCode::CpuiBoolOr);
    let ins = f.ins(neg);
    for (k, base) in [p, q].into_iter().enumerate() {
        let d = f.def(ins[k]);
        assert_eq!((f.code(d), f.ins(d)), (OpCode::CpuiBoolNegate, vec![base]));
    }
}

#[test]
fn not_distribute_ignores_xor() {
    let t0 = toy();
    let mut f = t(&t0);
    let (p, q) = (f.input(1), f.input(1));
    let (_, x) = f.op(OpCode::CpuiBoolXor, &[p, q], 1);
    let (neg, _) = f.op(OpCode::CpuiBoolNegate, &[x], 1);
    assert_no_change(&mut f, &mut RuleNotDistribute::new("analysis"), neg);
    // and a negate of an input
    let (neg2, _) = f.op(OpCode::CpuiBoolNegate, &[p], 1);
    assert_no_change(&mut f, &mut RuleNotDistribute::new("analysis"), neg2);
}
