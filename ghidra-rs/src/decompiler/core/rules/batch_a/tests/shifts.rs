//! The shift rules: `shifts.rs`.

use super::*;

#[test]
fn shift_bitops_zeroes_an_and_whose_bits_are_shifted_out() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (m, c4) = (f.c(4, 0xf000_0000), f.c(4, 4));
    let (_, a_) = f.op(OpCode::CpuiIntAnd, &[x, m], 4);
    let (sh, _) = f.op(OpCode::CpuiIntLeft, &[a_, c4], 4);
    f.nz();
    assert_eq!(f.run(&mut RuleShiftBitops::new("analysis"), sh), 1);
    let ins = f.ins(sh);
    assert_eq!((f.val(ins[0]), f.size(ins[0])), (0, 4));
    assert_eq!(f.val(ins[1]), 4);
}

#[test]
fn shift_bitops_drops_an_add_term_whose_bits_are_shifted_out() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (m, c4) = (f.c(4, 0xf000_0000), f.c(4, 4));
    let (_, s) = f.op(OpCode::CpuiIntAdd, &[x, m], 4);
    let (sh, _) = f.op(OpCode::CpuiIntLeft, &[s, c4], 4);
    f.nz();
    assert_eq!(f.run(&mut RuleShiftBitops::new("analysis"), sh), 1);
    assert_eq!(f.ins(sh)[0], x);
}

#[test]
fn shift_bitops_keeps_bits_that_survive_the_shift() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (m, c4) = (f.c(4, 0xf), f.c(4, 4));
    let (_, a_) = f.op(OpCode::CpuiIntAnd, &[x, m], 4);
    let (sh, _) = f.op(OpCode::CpuiIntLeft, &[a_, c4], 4);
    f.nz();
    assert_no_change(&mut f, &mut RuleShiftBitops::new("analysis"), sh);
    // an addition does not lose bits to a right shift
    let (m2, c5) = (f.c(4, 0xf000_0000), f.c(4, 4));
    let (_, s) = f.op(OpCode::CpuiIntAdd, &[x, m2], 4);
    let (sh2, _) = f.op(OpCode::CpuiIntRight, &[s, c5], 4);
    assert_no_change(&mut f, &mut RuleShiftBitops::new("analysis"), sh2);
}

#[test]
fn right_shift_and_bypasses_a_mask_that_covers_what_remains() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (m, c24) = (f.c(4, 0xff00_0000), f.c(4, 24));
    let (_, a_) = f.op(OpCode::CpuiIntAnd, &[x, m], 4);
    let (sh, _) = f.op(OpCode::CpuiIntSright, &[a_, c24], 4);
    assert_eq!(f.run(&mut RuleRightShiftAnd::new("analysis"), sh), 1);
    assert_eq!(f.ins(sh)[0], x);
    assert_eq!(f.code(sh), OpCode::CpuiIntSright);
}

#[test]
fn right_shift_and_keeps_a_mask_that_clears_remaining_bits() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (m, c24) = (f.c(4, 0x0f00_0000), f.c(4, 24));
    let (_, a_) = f.op(OpCode::CpuiIntAnd, &[x, m], 4);
    let (sh, _) = f.op(OpCode::CpuiIntRight, &[a_, c24], 4);
    assert_no_change(&mut f, &mut RuleRightShiftAnd::new("analysis"), sh);
}

#[test]
fn double_shift_adds_shifts_in_the_same_direction() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (_, s1) = f.op(OpCode::CpuiIntLeft, &[x, c3], 4);
    let (s2, _) = f.op(OpCode::CpuiIntLeft, &[s1, c4], 4);
    assert_eq!(f.run(&mut RuleDoubleShift::new("analysis"), s2), 1);
    let ins = f.ins(s2);
    assert_eq!(ins[0], x);
    assert_eq!((f.val(ins[1]), f.size(ins[1])), (7, 4));
}

#[test]
fn double_shift_zeroes_a_shift_that_runs_off_the_end() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c20, c20b) = (f.c(4, 20), f.c(4, 20));
    let (_, s1) = f.op(OpCode::CpuiIntRight, &[x, c20], 4);
    let (s2, _) = f.op(OpCode::CpuiIntRight, &[s1, c20b], 4);
    assert_eq!(f.run(&mut RuleDoubleShift::new("analysis"), s2), 1);
    assert_eq!(f.code(s2), OpCode::CpuiCopy);
    assert_eq!((f.ins(s2).len(), f.val(f.ins(s2)[0])), (1, 0));
}

#[test]
fn double_shift_cancels_opposite_shifts_into_a_mask() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c3b) = (f.c(4, 3), f.c(4, 3));
    let (_, s1) = f.op(OpCode::CpuiIntRight, &[x, c3], 4);
    let (s2, _) = f.op(OpCode::CpuiIntLeft, &[s1, c3b], 4);
    assert_eq!(f.run(&mut RuleDoubleShift::new("analysis"), s2), 1);
    assert_eq!(f.code(s2), OpCode::CpuiIntAnd);
    let ins = f.ins(s2);
    assert_eq!(ins[0], x);
    assert_eq!(f.val(ins[1]), 0xffff_fff8);
}

#[test]
fn double_shift_partly_cancels_opposite_shifts() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (_, s1) = f.op(OpCode::CpuiIntLeft, &[x, c3], 4);
    let (s2, _) = f.op(OpCode::CpuiIntRight, &[s1, c4], 4);
    assert_eq!(f.run(&mut RuleDoubleShift::new("analysis"), s2), 1);
    // (x << 3) >> 4  =>  (x & 0x1fffffff) >> 1
    assert_eq!(f.code(s2), OpCode::CpuiIntRight);
    let ins = f.ins(s2);
    assert_eq!(f.val(ins[1]), 1);
    let and = f.def(ins[0]);
    assert_eq!(f.code(and), OpCode::CpuiIntAnd);
    assert_eq!(f.ins(and)[0], x);
    assert_eq!(f.val(f.ins(and)[1]), 0x1fff_ffff);
}

#[test]
fn double_shift_treats_a_multiply_by_a_power_of_two_as_a_shift() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c8, c2) = (f.c(4, 8), f.c(4, 2));
    let (_, m) = f.op(OpCode::CpuiIntMult, &[x, c8], 4);
    let (s2, _) = f.op(OpCode::CpuiIntLeft, &[m, c2], 4);
    assert_eq!(f.run(&mut RuleDoubleShift::new("analysis"), s2), 1);
    assert_eq!((f.code(s2), f.val(f.ins(s2)[1])), (OpCode::CpuiIntLeft, 5));
}

#[test]
fn double_shift_needs_constant_amounts_and_a_lone_use_for_a_multiply() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let c4 = f.c(4, 4);
    let (_, s1) = f.op(OpCode::CpuiIntLeft, &[x, y], 4);
    let (s2, _) = f.op(OpCode::CpuiIntLeft, &[s1, c4], 4);
    assert_no_change(&mut f, &mut RuleDoubleShift::new("analysis"), s2);
    // `(x >> 3) << 3` with another use of the intermediate value is a likely multiply and is kept
    let (c3, c3b) = (f.c(4, 3), f.c(4, 3));
    let (_, r1) = f.op(OpCode::CpuiIntRight, &[x, c3], 4);
    let (l2, _) = f.op(OpCode::CpuiIntLeft, &[r1, c3b], 4);
    f.op(OpCode::CpuiCopy, &[r1], 4);
    assert_no_change(&mut f, &mut RuleDoubleShift::new("analysis"), l2);
}

#[test]
fn double_arith_shift_adds_and_saturates() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (_, s1) = f.op(OpCode::CpuiIntSright, &[x, c3], 4);
    let (s2, _) = f.op(OpCode::CpuiIntSright, &[s1, c4], 4);
    assert_eq!(f.run(&mut RuleDoubleArithShift::new("analysis"), s2), 1);
    assert_eq!(f.ins(s2)[0], x);
    assert_eq!(f.val(f.ins(s2)[1]), 7);

    let (c20, c20b) = (f.c(4, 20), f.c(4, 20));
    let (_, t1) = f.op(OpCode::CpuiIntSright, &[x, c20], 4);
    let (t2, _) = f.op(OpCode::CpuiIntSright, &[t1, c20b], 4);
    assert_eq!(f.run(&mut RuleDoubleArithShift::new("analysis"), t2), 1);
    assert_eq!(f.val(f.ins(t2)[1]), 31);
}

#[test]
fn double_arith_shift_needs_two_arithmetic_shifts() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (_, s1) = f.op(OpCode::CpuiIntRight, &[x, c3], 4);
    let (s2, _) = f.op(OpCode::CpuiIntSright, &[s1, c4], 4);
    assert_no_change(&mut f, &mut RuleDoubleArithShift::new("analysis"), s2);
}

#[test]
fn concat_shift_that_discards_the_low_part_is_an_extension() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l) = (f.input(2), f.input(2));
    let c16 = f.c(4, 16);
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (sh, _) = f.op(OpCode::CpuiIntRight, &[p, c16], 4);
    assert_eq!(f.run(&mut RuleConcatShift::new("analysis"), sh), 1);
    assert_eq!((f.code(sh), f.ins(sh)), (OpCode::CpuiIntZext, vec![h]));

    let c16b = f.c(4, 16);
    let (_, p2) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (sh2, _) = f.op(OpCode::CpuiIntSright, &[p2, c16b], 4);
    assert_eq!(f.run(&mut RuleConcatShift::new("analysis"), sh2), 1);
    assert_eq!((f.code(sh2), f.ins(sh2)), (OpCode::CpuiIntSext, vec![h]));
}

#[test]
fn concat_shift_keeps_a_remaining_shift_after_the_extension() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l) = (f.input(2), f.input(2));
    let c20 = f.c(4, 20);
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (sh, _) = f.op(OpCode::CpuiIntRight, &[p, c20], 4);
    assert_eq!(f.run(&mut RuleConcatShift::new("analysis"), sh), 1);
    assert_eq!(f.code(sh), OpCode::CpuiIntRight);
    let ins = f.ins(sh);
    assert_eq!(f.val(ins[1]), 4);
    let ext = f.def(ins[0]);
    assert_eq!((f.code(ext), f.ins(ext)), (OpCode::CpuiIntZext, vec![h]));
    assert_eq!(f.size(ins[0]), 4);
}

#[test]
fn concat_shift_must_discard_the_whole_low_part() {
    let t0 = toy();
    let mut f = t(&t0);
    let (h, l) = (f.input(2), f.input(2));
    let c8 = f.c(4, 8);
    let (_, p) = f.op(OpCode::CpuiPiece, &[h, l], 4);
    let (sh, _) = f.op(OpCode::CpuiIntRight, &[p, c8], 4);
    assert_no_change(&mut f, &mut RuleConcatShift::new("analysis"), sh);
}

#[test]
fn left_right_pair_becomes_a_truncation_and_an_extension() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c16, c16b) = (f.c(4, 16), f.c(4, 16));
    let (_, l) = f.op(OpCode::CpuiIntLeft, &[x, c16], 4);
    let (r, _) = f.op(OpCode::CpuiIntRight, &[l, c16b], 4);
    assert_eq!(f.run(&mut RuleLeftRight::new("analysis"), r), 1);
    assert_eq!(f.code(r), OpCode::CpuiIntZext);
    let ins = f.ins(r);
    assert_eq!((ins.len(), f.size(ins[0])), (1, 2));
    let sub = f.def(ins[0]);
    assert_eq!(f.code(sub), OpCode::CpuiSubpiece);
    let si = f.ins(sub);
    assert_eq!(si[0], x);
    assert_eq!((f.val(si[1]), f.size(si[1])), (0, 4));
}

#[test]
fn left_right_arithmetic_pair_becomes_a_sext() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c24, c24b) = (f.c(4, 24), f.c(4, 24));
    let (_, l) = f.op(OpCode::CpuiIntLeft, &[x, c24], 4);
    let (r, _) = f.op(OpCode::CpuiIntSright, &[l, c24b], 4);
    assert_eq!(f.run(&mut RuleLeftRight::new("analysis"), r), 1);
    assert_eq!(f.code(r), OpCode::CpuiIntSext);
    assert_eq!(f.size(f.ins(r)[0]), 1);
}

#[test]
fn left_right_needs_equal_byte_multiple_shifts() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c16, c8) = (f.c(4, 16), f.c(4, 8));
    let (_, l) = f.op(OpCode::CpuiIntLeft, &[x, c16], 4);
    let (r, _) = f.op(OpCode::CpuiIntRight, &[l, c8], 4);
    assert_no_change(&mut f, &mut RuleLeftRight::new("analysis"), r);
    // a shift that is not a multiple of 8
    let (c4a, c4b) = (f.c(4, 4), f.c(4, 4));
    let (_, l2) = f.op(OpCode::CpuiIntLeft, &[x, c4a], 4);
    let (r2, _) = f.op(OpCode::CpuiIntRight, &[l2, c4b], 4);
    assert_no_change(&mut f, &mut RuleLeftRight::new("analysis"), r2);
}

#[test]
fn shift_compare_moves_a_right_shift_to_the_constant() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c4, k) = (f.c(4, 4), f.c(4, 0x10));
    let (_, s) = f.op(OpCode::CpuiIntRight, &[x, c4], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[s, k], 1);
    f.nz();
    f.set_nz(x, 0xffff_fff0);
    assert_eq!(f.run(&mut RuleShiftCompare::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!(ins[0], x);
    assert_eq!((f.val(ins[1]), f.size(ins[1])), (0x100, 4));
}

#[test]
fn shift_compare_replaces_a_left_shift_by_a_mask() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c4, k) = (f.c(4, 4), f.c(4, 0x30));
    let (_, s) = f.op(OpCode::CpuiIntLeft, &[x, c4], 4);
    let (ne, _) = f.op(OpCode::CpuiIntNotequal, &[s, k], 1);
    f.nz();
    assert_eq!(f.run(&mut RuleShiftCompare::new("analysis"), ne), 1);
    let ins = f.ins(ne);
    assert_eq!(f.val(ins[1]), 3);
    let and = f.def(ins[0]);
    assert_eq!(f.code(and), OpCode::CpuiIntAnd);
    assert_eq!(f.ins(and)[0], x);
    assert_eq!(f.val(f.ins(and)[1]), 0x0fff_ffff);
}

#[test]
fn shift_compare_cannot_lose_bits_of_the_input() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c4, k) = (f.c(4, 4), f.c(4, 0x10));
    let (_, s) = f.op(OpCode::CpuiIntRight, &[x, c4], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[s, k], 1);
    f.nz(); // x can have any bit, so `x >> 4` drops information
    assert_no_change(&mut f, &mut RuleShiftCompare::new("analysis"), eq);
    // a right shift that has another use is left for the other users
    let (c4b, k2) = (f.c(4, 4), f.c(4, 0x10));
    let (_, s2) = f.op(OpCode::CpuiIntRight, &[x, c4b], 4);
    let (eq2, _) = f.op(OpCode::CpuiIntEqual, &[s2, k2], 1);
    f.op(OpCode::CpuiCopy, &[s2], 4);
    f.nz();
    f.set_nz(x, 0xffff_fff0);
    assert_no_change(&mut f, &mut RuleShiftCompare::new("analysis"), eq2);
}
