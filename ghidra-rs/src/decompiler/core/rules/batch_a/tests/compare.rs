//! The comparison and boolean rules: `compare.rs`.

use super::*;

#[test]
fn bxor_becomes_not_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (p, q) = (f.input(1), f.input(1));
    let (op, _) = f.op(OpCode::CpuiBoolXor, &[p, q], 1);
    let mut r = RuleBxor2NotEqual::new("analysis");
    assert_eq!(r.op_list(), vec![OpCode::CpuiBoolXor]);
    assert_eq!(f.run(&mut r, op), 1);
    assert_eq!((f.code(op), f.ins(op)), (OpCode::CpuiIntNotequal, vec![p, q]));
}

#[test]
fn int_less_equal_with_a_constant_becomes_less_than_the_next_value() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 5);
    let (op, _) = f.op(OpCode::CpuiIntLessequal, &[x, c], 1);
    assert_eq!(f.run(&mut RuleIntLessEqual::new("analysis"), op), 1);
    assert_eq!(f.code(op), OpCode::CpuiIntLess);
    let ins = f.ins(op);
    assert_eq!((ins[0], f.val(ins[1])), (x, 6));
}

#[test]
fn int_less_equal_needs_a_constant() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (op, _) = f.op(OpCode::CpuiIntLessequal, &[x, y], 1);
    assert_no_change(&mut f, &mut RuleIntLessEqual::new("analysis"), op);
}

#[test]
fn less_one_becomes_equal_zero() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c1 = f.c(4, 1);
    let (lt, _) = f.op(OpCode::CpuiIntLess, &[x, c1], 1);
    let mut r = RuleLessOne::new("analysis");
    assert_eq!(f.run(&mut r, lt), 1);
    assert_eq!(f.code(lt), OpCode::CpuiIntEqual);
    assert_eq!((f.ins(lt)[0], f.val(f.ins(lt)[1])), (x, 0));

    let c0 = f.c(4, 0);
    let (le, _) = f.op(OpCode::CpuiIntLessequal, &[x, c0], 1);
    assert_eq!(f.run(&mut r, le), 1);
    assert_eq!(f.code(le), OpCode::CpuiIntEqual);
}

#[test]
fn less_one_ignores_other_constants() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c2, c1) = (f.c(4, 2), f.c(4, 1));
    let (lt, _) = f.op(OpCode::CpuiIntLess, &[x, c2], 1);
    let (le, _) = f.op(OpCode::CpuiIntLessequal, &[x, c1], 1);
    let mut r = RuleLessOne::new("analysis");
    assert_no_change(&mut f, &mut r, lt);
    assert_no_change(&mut f, &mut r, le);
}

#[test]
fn range_meld_unions_adjacent_ranges() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c5, c5b) = (f.c(4, 5), f.c(4, 5));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, c5], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[x, c5b], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq], 1);
    assert_eq!(f.run(&mut RuleRangeMeld::new("analysis"), or), 1);
    // x < 5 || x == 5   =>   x < 6
    assert_eq!(f.code(or), OpCode::CpuiIntLess);
    let ins = f.ins(or);
    assert_eq!((ins[0], f.val(ins[1]), f.size(ins[1])), (x, 6, 4));
}

#[test]
fn range_meld_intersects_disjoint_ranges_into_false() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c5, c7) = (f.c(4, 5), f.c(4, 7));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, c5], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[x, c7], 1);
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[lt, eq], 1);
    assert_eq!(f.run(&mut RuleRangeMeld::new("analysis"), and), 1);
    assert_eq!(f.code(and), OpCode::CpuiCopy);
    let ins = f.ins(and);
    assert_eq!((ins.len(), f.val(ins[0]), f.size(ins[0])), (1, 0, 1));
}

#[test]
fn range_meld_unions_covering_ranges_into_true() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c5, c5b) = (f.c(4, 5), f.c(4, 5));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, c5], 1);
    let (_, lt2) = f.op(OpCode::CpuiIntLess, &[x, c5b], 1);
    let (_, neg) = f.op(OpCode::CpuiBoolNegate, &[lt2], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, neg], 1);
    // x < 5 || !(x < 5) covers every value
    assert_eq!(f.run(&mut RuleRangeMeld::new("analysis"), or), 1);
    assert_eq!(f.code(or), OpCode::CpuiCopy);
    assert_eq!((f.ins(or).len(), f.val(f.ins(or)[0])), (1, 1));
}

#[test]
fn range_meld_expresses_all_but_one_value_as_not_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c5, c5b) = (f.c(4, 5), f.c(4, 5));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, c5], 1);
    let (_, ne) = f.op(OpCode::CpuiIntNotequal, &[x, c5b], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, ne], 1);
    // [0,5) is inside "everything but 5", so the union is `x != 5` (the constant goes in slot 0)
    assert_eq!(f.run(&mut RuleRangeMeld::new("analysis"), or), 1);
    assert_eq!(f.code(or), OpCode::CpuiIntNotequal);
    let ins = f.ins(or);
    assert_eq!((f.val(ins[0]), ins[1]), (5, x));
}

#[test]
fn range_meld_needs_comparisons_of_the_same_value() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (c5, c5b) = (f.c(4, 5), f.c(4, 5));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, c5], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[y, c5b], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq], 1);
    assert_no_change(&mut f, &mut RuleRangeMeld::new("analysis"), or);
    // a boolean input is not a comparison
    let (p, q) = (f.input(1), f.input(1));
    let (or2, _) = f.op(OpCode::CpuiBoolOr, &[p, q], 1);
    assert_no_change(&mut f, &mut RuleRangeMeld::new("analysis"), or2);
}

#[test]
fn float_range_merges_less_and_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, lt) = f.op(OpCode::CpuiFloatLess, &[x, y], 1);
    let (_, eq) = f.op(OpCode::CpuiFloatEqual, &[x, y], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq], 1);
    assert_eq!(f.run(&mut RuleFloatRange::new("analysis"), or), 1);
    assert_eq!((f.code(or), f.ins(or)), (OpCode::CpuiFloatLessequal, vec![x, y]));
}

#[test]
fn float_range_merges_lessequal_and_notequal_when_the_operands_are_swapped() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, ne) = f.op(OpCode::CpuiFloatNotequal, &[y, x], 1);
    let (_, le) = f.op(OpCode::CpuiFloatLessequal, &[x, y], 1);
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[ne, le], 1);
    assert_eq!(f.run(&mut RuleFloatRange::new("analysis"), and), 1);
    assert_eq!((f.code(and), f.ins(and)), (OpCode::CpuiFloatLess, vec![x, y]));
}

#[test]
fn float_range_rejects_the_wrong_combination() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, lt) = f.op(OpCode::CpuiFloatLess, &[x, y], 1);
    let (_, eq) = f.op(OpCode::CpuiFloatEqual, &[x, y], 1);
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[lt, eq], 1); // less AND equal is not a lessequal
    assert_no_change(&mut f, &mut RuleFloatRange::new("analysis"), and);
    let z = f.input(4);
    let (_, eq2) = f.op(OpCode::CpuiFloatEqual, &[x, z], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq2], 1); // different operands
    assert_no_change(&mut f, &mut RuleFloatRange::new("analysis"), or);
}

#[test]
fn less_equal_merges_less_or_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, y], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[y, x], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq], 1);
    assert_eq!(f.run(&mut RuleLessEqual::new("analysis"), or), 1);
    assert_eq!((f.code(or), f.ins(or)), (OpCode::CpuiIntLessequal, vec![x, y]));
    // signed, with the equality first
    let (_, eq2) = f.op(OpCode::CpuiIntEqual, &[x, y], 1);
    let (_, slt) = f.op(OpCode::CpuiIntSless, &[x, y], 1);
    let (or2, _) = f.op(OpCode::CpuiBoolOr, &[eq2, slt], 1);
    assert_eq!(f.run(&mut RuleLessEqual::new("analysis"), or2), 1);
    assert_eq!(f.code(or2), OpCode::CpuiIntSlessequal);
}

#[test]
fn less_or_not_equal_is_just_not_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, y], 1);
    let (ne_op, ne) = f.op(OpCode::CpuiIntNotequal, &[x, y], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, ne], 1);
    assert_eq!(f.run(&mut RuleLessEqual::new("analysis"), or), 1);
    assert_eq!((f.code(or), f.ins(or)), (OpCode::CpuiCopy, vec![ne]));
    assert_eq!(f.out(ne_op), ne);
}

#[test]
fn less_equal_needs_the_same_operands() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y, z) = (f.input(4), f.input(4), f.input(4));
    let (_, lt) = f.op(OpCode::CpuiIntLess, &[x, y], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[x, z], 1);
    let (or, _) = f.op(OpCode::CpuiBoolOr, &[lt, eq], 1);
    assert_no_change(&mut f, &mut RuleLessEqual::new("analysis"), or);
}

#[test]
fn less_not_equal_merges_lessequal_and_notequal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, le) = f.op(OpCode::CpuiIntLessequal, &[x, y], 1);
    let (_, ne) = f.op(OpCode::CpuiIntNotequal, &[y, x], 1);
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[le, ne], 1);
    assert_eq!(f.run(&mut RuleLessNotEqual::new("analysis"), and), 1);
    assert_eq!((f.code(and), f.ins(and)), (OpCode::CpuiIntLess, vec![x, y]));
    let (_, sle) = f.op(OpCode::CpuiIntSlessequal, &[x, y], 1);
    let (_, ne2) = f.op(OpCode::CpuiIntNotequal, &[x, y], 1);
    let (and2, _) = f.op(OpCode::CpuiBoolAnd, &[ne2, sle], 1);
    assert_eq!(f.run(&mut RuleLessNotEqual::new("analysis"), and2), 1);
    assert_eq!(f.code(and2), OpCode::CpuiIntSless);
}

#[test]
fn less_not_equal_needs_a_not_equal() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, le) = f.op(OpCode::CpuiIntLessequal, &[x, y], 1);
    let (_, eq) = f.op(OpCode::CpuiIntEqual, &[x, y], 1);
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[le, eq], 1);
    assert_no_change(&mut f, &mut RuleLessNotEqual::new("analysis"), and);
}

#[test]
fn trivial_arith_collapses_identical_inputs() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let mut r = RuleTrivialArith::new("analysis");
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[x, x], 1);
    assert_eq!(f.run(&mut r, eq), 1);
    assert_eq!((f.code(eq), f.ins(eq).len(), f.val(f.ins(eq)[0])), (OpCode::CpuiCopy, 1, 1));
    let (lt, _) = f.op(OpCode::CpuiIntLess, &[x, x], 1);
    assert_eq!(f.run(&mut r, lt), 1);
    assert_eq!((f.code(lt), f.val(f.ins(lt)[0]), f.size(f.ins(lt)[0])), (OpCode::CpuiCopy, 0, 1));
    let (xor, _) = f.op(OpCode::CpuiIntXor, &[x, x], 4);
    assert_eq!(f.run(&mut r, xor), 1);
    assert_eq!((f.code(xor), f.val(f.ins(xor)[0]), f.size(f.ins(xor)[0])), (OpCode::CpuiCopy, 0, 4));
    let (and, _) = f.op(OpCode::CpuiIntAnd, &[x, x], 4);
    assert_eq!(f.run(&mut r, and), 1);
    assert_eq!((f.code(and), f.ins(and)), (OpCode::CpuiCopy, vec![x]));
}

#[test]
fn trivial_arith_collapses_inputs_built_the_same_way() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (_, s1) = f.op(OpCode::CpuiIntAdd, &[x, y], 4);
    let (_, s2) = f.op(OpCode::CpuiIntAdd, &[x, y], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[s1, s2], 1);
    assert_eq!(f.run(&mut RuleTrivialArith::new("analysis"), eq), 1);
    assert_eq!(f.code(eq), OpCode::CpuiCopy);
}

#[test]
fn trivial_arith_leaves_different_inputs() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[x, y], 1);
    assert_no_change(&mut f, &mut RuleTrivialArith::new("analysis"), eq);
    let (_, s1) = f.op(OpCode::CpuiIntAdd, &[x, y], 4);
    let (_, s2) = f.op(OpCode::CpuiIntSub, &[x, y], 4);
    let (eq2, _) = f.op(OpCode::CpuiIntEqual, &[s1, s2], 1);
    assert_no_change(&mut f, &mut RuleTrivialArith::new("analysis"), eq2);
    assert_eq!(RuleTrivialArith::new("analysis").op_list().len(), 16);
}

#[test]
fn trivial_bool_simplifies_a_constant_operand() {
    let t0 = toy();
    let mut f = t(&t0);
    let p = f.input(1);
    let mut r = RuleTrivialBool::new("analysis");
    let t1 = f.c(1, 1);
    let (and_t, _) = f.op(OpCode::CpuiBoolAnd, &[p, t1], 1);
    assert_eq!(f.run(&mut r, and_t), 1);
    assert_eq!((f.code(and_t), f.ins(and_t)), (OpCode::CpuiCopy, vec![p]));
    let f0 = f.c(1, 0);
    let (and_f, _) = f.op(OpCode::CpuiBoolAnd, &[p, f0], 1);
    assert_eq!(f.run(&mut r, and_f), 1);
    assert_eq!((f.code(and_f), f.val(f.ins(and_f)[0])), (OpCode::CpuiCopy, 0));
    let t2 = f.c(1, 1);
    let (or_t, _) = f.op(OpCode::CpuiBoolOr, &[p, t2], 1);
    assert_eq!(f.run(&mut r, or_t), 1);
    assert_eq!((f.code(or_t), f.val(f.ins(or_t)[0])), (OpCode::CpuiCopy, 1));
    let f2 = f.c(1, 0);
    let (or_f, _) = f.op(OpCode::CpuiBoolOr, &[p, f2], 1);
    assert_eq!(f.run(&mut r, or_f), 1);
    assert_eq!((f.code(or_f), f.ins(or_f)), (OpCode::CpuiCopy, vec![p]));
    let t3 = f.c(1, 1);
    let (xor_t, _) = f.op(OpCode::CpuiBoolXor, &[p, t3], 1);
    assert_eq!(f.run(&mut r, xor_t), 1);
    assert_eq!((f.code(xor_t), f.ins(xor_t)), (OpCode::CpuiBoolNegate, vec![p]));
    let f3 = f.c(1, 0);
    let (xor_f, _) = f.op(OpCode::CpuiBoolXor, &[p, f3], 1);
    assert_eq!(f.run(&mut r, xor_f), 1);
    assert_eq!((f.code(xor_f), f.ins(xor_f)), (OpCode::CpuiCopy, vec![p]));
}

#[test]
fn trivial_bool_needs_a_constant_second_input() {
    let t0 = toy();
    let mut f = t(&t0);
    let (p, q) = (f.input(1), f.input(1));
    let (and, _) = f.op(OpCode::CpuiBoolAnd, &[p, q], 1);
    assert_no_change(&mut f, &mut RuleTrivialBool::new("analysis"), and);
}

#[test]
fn zext_eliminate_shrinks_the_compared_constant() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let c = f.c(4, 5);
    let (_, z) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[z, c], 1);
    assert_eq!(f.run(&mut RuleZextEliminate::new("analysis"), eq), 1);
    let ins = f.ins(eq);
    assert_eq!((ins[0], f.val(ins[1]), f.size(ins[1])), (x, 5, 1));
    // the extension may also be the second operand
    let c2 = f.c(4, 7);
    let (_, z2) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (lt, _) = f.op(OpCode::CpuiIntLess, &[c2, z2], 1);
    assert_eq!(f.run(&mut RuleZextEliminate::new("analysis"), lt), 1);
    let ins = f.ins(lt);
    assert_eq!((f.val(ins[0]), ins[1]), (7, x));
}

#[test]
fn zext_eliminate_needs_a_constant_that_fits() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let c = f.c(4, 0x1ff);
    let (_, z) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[z, c], 1);
    assert_no_change(&mut f, &mut RuleZextEliminate::new("analysis"), eq);
    // the extension has another use
    let c2 = f.c(4, 5);
    let (_, z2) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (eq2, _) = f.op(OpCode::CpuiIntEqual, &[z2, c2], 1);
    f.op(OpCode::CpuiCopy, &[z2], 4);
    assert_no_change(&mut f, &mut RuleZextEliminate::new("analysis"), eq2);
}

#[test]
fn sless_to_less_when_both_signs_are_clear() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (lt, _) = f.op(OpCode::CpuiIntSless, &[x, y], 1);
    let (le, _) = f.op(OpCode::CpuiIntSlessequal, &[x, y], 1);
    f.nz();
    f.set_nz(x, 0xff);
    f.set_nz(y, 0xffff);
    let mut r = RuleSlessToLess::new("analysis");
    assert_eq!(f.run(&mut r, lt), 1);
    assert_eq!(f.code(lt), OpCode::CpuiIntLess);
    assert_eq!(f.run(&mut r, le), 1);
    assert_eq!(f.code(le), OpCode::CpuiIntLessequal);
}

#[test]
fn sless_to_less_needs_clear_sign_bits() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (lt, _) = f.op(OpCode::CpuiIntSless, &[x, y], 1);
    f.nz();
    f.set_nz(x, 0xff);
    assert_no_change(&mut f, &mut RuleSlessToLess::new("analysis"), lt); // y may be negative
}

#[test]
fn zext_sless_becomes_an_unsigned_comparison_of_the_small_value() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let c = f.c(4, 5);
    let (_, z) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (lt, _) = f.op(OpCode::CpuiIntSless, &[z, c], 1);
    assert_eq!(f.run(&mut RuleZextSless::new("analysis"), lt), 1);
    assert_eq!(f.code(lt), OpCode::CpuiIntLess);
    let ins = f.ins(lt);
    assert_eq!((ins[0], f.val(ins[1]), f.size(ins[1])), (x, 5, 1));
}

#[test]
fn zext_sless_needs_a_constant_with_a_clear_small_sign_bit() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(1);
    let c = f.c(4, 0x80);
    let (_, z) = f.op(OpCode::CpuiIntZext, &[x], 4);
    let (lt, _) = f.op(OpCode::CpuiIntSlessequal, &[z, c], 1);
    assert_no_change(&mut f, &mut RuleZextSless::new("analysis"), lt);
}

/// `(a && b) == (a && c)` => `!a || (b == c)`, and the `!=` form `a && (b != c)`.
#[test]
fn boolean_undistribute_factors_out_the_common_clause() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_, c_) = (f.input(1), f.input(1), f.input(1));
    let (_, l) = f.op(OpCode::CpuiBoolAnd, &[a_, b_], 1);
    let (_, r_) = f.op(OpCode::CpuiBoolAnd, &[a_, c_], 1);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[l, r_], 1);
    assert_eq!(f.run(&mut RuleBooleanUndistribute::new("analysis"), eq), 1);
    assert_eq!(f.code(eq), OpCode::CpuiBoolOr);
    let ins = f.ins(eq);
    let neg = f.def(ins[0]);
    assert_eq!((f.code(neg), f.ins(neg)), (OpCode::CpuiBoolNegate, vec![a_]));
    let inner = f.def(ins[1]);
    assert_eq!((f.code(inner), f.ins(inner)), (OpCode::CpuiIntEqual, vec![b_, c_]));

    let (_, l2) = f.op(OpCode::CpuiBoolAnd, &[a_, b_], 1);
    let (_, r2) = f.op(OpCode::CpuiBoolAnd, &[a_, c_], 1);
    let (ne, _) = f.op(OpCode::CpuiIntNotequal, &[l2, r2], 1);
    assert_eq!(f.run(&mut RuleBooleanUndistribute::new("analysis"), ne), 1);
    assert_eq!(f.code(ne), OpCode::CpuiBoolAnd);
    let ins = f.ins(ne);
    assert_eq!(ins[0], a_);
    let inner = f.def(ins[1]);
    assert_eq!((f.code(inner), f.ins(inner)), (OpCode::CpuiIntNotequal, vec![b_, c_]));
}

#[test]
fn boolean_undistribute_needs_a_shared_clause() {
    let t0 = toy();
    let mut f = t(&t0);
    let (a_, b_, c_, d_) = (f.input(1), f.input(1), f.input(1), f.input(1));
    let (_, l) = f.op(OpCode::CpuiBoolAnd, &[a_, b_], 1);
    let (_, r_) = f.op(OpCode::CpuiBoolAnd, &[d_, c_], 1);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[l, r_], 1);
    assert_no_change(&mut f, &mut RuleBooleanUndistribute::new("analysis"), eq);
    // not boolean combinations at all
    let (x, y) = (f.input(4), f.input(4));
    let (eq2, _) = f.op(OpCode::CpuiIntEqual, &[x, y], 1);
    assert_no_change(&mut f, &mut RuleBooleanUndistribute::new("analysis"), eq2);
}
