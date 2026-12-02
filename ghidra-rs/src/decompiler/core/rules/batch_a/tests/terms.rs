//! `RuleTermOrder`, `RuleCollectTerms`, `RuleEquality`.

use super::*;

#[test]
fn term_order_puts_constants_last() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 7);
    let (add, _) = f.op(OpCode::CpuiIntAdd, &[c, x], 4);
    let mut r = RuleTermOrder::new("analysis");
    assert_eq!(f.run(&mut r, add), 1);
    let ins = f.ins(add);
    assert_eq!(ins[0], x);
    assert_eq!(f.val(ins[1]), 7);
    // and it is stable once ordered
    assert_eq!(f.run(&mut r, add), 0);
}

#[test]
fn term_order_leaves_ordered_and_all_constant_ops_alone() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let c = f.c(4, 7);
    let (ok, _) = f.op(OpCode::CpuiIntMult, &[x, c], 4);
    let (c1, c2) = (f.c(4, 1), f.c(4, 2));
    let (both, _) = f.op(OpCode::CpuiIntAnd, &[c1, c2], 4);
    let mut r = RuleTermOrder::new("analysis");
    assert_no_change(&mut f, &mut r, ok);
    assert_no_change(&mut f, &mut r, both);
    assert_eq!(r.op_list().len(), 16);
    assert_eq!(r.op_list()[0], OpCode::CpuiIntEqual);
    assert_eq!(r.base().name(), "termorder");
}

#[test]
fn equality_of_identical_inputs_collapses_to_a_boolean() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[x, x], 1);
    let (ne, _) = f.op(OpCode::CpuiIntNotequal, &[x, x], 1);
    let mut r = RuleEquality::new("analysis");
    assert_eq!(f.run(&mut r, eq), 1);
    assert_eq!(f.code(eq), OpCode::CpuiCopy);
    let ins = f.ins(eq);
    assert_eq!((ins.len(), f.size(ins[0]), f.val(ins[0])), (1, 1, 1));
    assert_eq!(f.run(&mut r, ne), 1);
    assert_eq!(f.code(ne), OpCode::CpuiCopy);
    assert_eq!(f.val(f.ins(ne)[0]), 0);
}

#[test]
fn equality_of_different_inputs_is_left_alone() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[x, y], 1);
    assert_no_change(&mut f, &mut RuleEquality::new("analysis"), eq);
}

/// `x + x` combines into `0 + x * 2`.
#[test]
fn collect_terms_combines_equal_terms_into_a_product() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (add, _) = f.op(OpCode::CpuiIntAdd, &[x, x], 4);
    let mut r = RuleCollectTerms::new("analysis");
    assert_eq!(f.run(&mut r, add), 1);
    let ins = f.ins(add);
    let (zero, prod) = if f.is_const(ins[0]) { (ins[0], ins[1]) } else { (ins[1], ins[0]) };
    assert_eq!(f.val(zero), 0);
    let mult = f.def(prod);
    assert_eq!(f.code(mult), OpCode::CpuiIntMult);
    let m = f.ins(mult);
    assert_eq!(m[0], x);
    assert_eq!(f.val(m[1]), 2);
}

/// `x*3 + x*4`... is two products of the same base: the coefficients add to 7.
#[test]
fn collect_terms_adds_the_coefficients_of_products() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (_, p3) = f.op(OpCode::CpuiIntMult, &[x, c3], 4);
    let (_, p4) = f.op(OpCode::CpuiIntMult, &[x, c4], 4);
    let (add, _) = f.op(OpCode::CpuiIntAdd, &[p3, p4], 4);
    let mut r = RuleCollectTerms::new("analysis");
    // each product is an `INT_MULT` by a constant whose *input* is the add: here they are plain multiplies,
    // so the terms are the two products, and the rule distributes nothing but combines through getMultCoeff
    assert_eq!(f.run(&mut r, add), 1);
    let ins = f.ins(add);
    let consts: Vec<u64> = ins.iter().filter(|&&v| f.is_const(v)).map(|&v| f.val(v)).collect();
    assert_eq!(consts, vec![0], "one of the products became 0");
    let other = *ins.iter().find(|&&v| !f.is_const(v)).unwrap();
    let mult = f.def(other);
    assert_eq!(f.code(mult), OpCode::CpuiIntMult);
    assert_eq!(f.val(f.ins(mult)[1]), 7);
}

#[test]
fn collect_terms_sums_constants_of_a_tree() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (inner, t1) = f.op(OpCode::CpuiIntAdd, &[x, c3], 4);
    let (outer, _) = f.op(OpCode::CpuiIntAdd, &[t1, c4], 4);
    let mut r = RuleCollectTerms::new("analysis");
    // the inner add is not the root of the tree
    assert_no_change(&mut f, &mut r, inner);
    assert_eq!(f.run(&mut r, outer), 1);
    let mut consts: Vec<u64> = f
        .ins(inner)
        .into_iter()
        .chain(f.ins(outer))
        .filter(|&v| f.is_const(v))
        .map(|v| f.val(v))
        .collect();
    consts.sort_unstable();
    assert_eq!(consts, vec![0, 7]);
    assert_eq!(f.ins(inner)[0], x);
}

#[test]
fn collect_terms_leaves_unrelated_terms_alone() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, y) = (f.input(4), f.input(4));
    let c = f.c(4, 3);
    let (add, _) = f.op(OpCode::CpuiIntAdd, &[x, y], 4);
    let (add2, _) = f.op(OpCode::CpuiIntAdd, &[x, c], 4);
    let mut r = RuleCollectTerms::new("analysis");
    assert_no_change(&mut f, &mut r, add);
    assert_no_change(&mut f, &mut r, add2);
    assert_eq!(r.op_list(), vec![OpCode::CpuiIntAdd]);
}
