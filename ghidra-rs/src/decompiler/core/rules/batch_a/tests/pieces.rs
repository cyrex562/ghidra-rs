//! The `PIECE`/`SUBPIECE` rules and `RulePushMulti`: `pieces.rs`.

use super::*;

#[test]
fn piece2zext_turns_concat_with_zero_into_a_zext() {
    let t0 = toy();
    let mut f = t(&t0);
    let w = f.input(2);
    let z = f.c(2, 0);
    let (op, _) = f.op(OpCode::CpuiPiece, &[z, w], 4);
    assert_eq!(f.run(&mut RulePiece2Zext::new("analysis"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (OpCode::CpuiIntZext, vec![w]));
}

#[test]
fn piece2zext_needs_a_zero_constant_on_top() {
    let t0 = toy();
    let mut f = t(&t0);
    let w = f.input(2);
    let one = f.c(2, 1);
    let (a_, b_) = (f.input(2), f.input(2));
    let (op1, _) = f.op(OpCode::CpuiPiece, &[one, w], 4);
    let (op2, _) = f.op(OpCode::CpuiPiece, &[a_, b_], 4);
    let mut r = RulePiece2Zext::new("analysis");
    assert_no_change(&mut f, &mut r, op1);
    assert_no_change(&mut f, &mut r, op2);
}

#[test]
fn piece2sext_recognises_the_sign_bits_of_the_low_part() {
    let t0 = toy();
    let mut f = t(&t0);
    let v = f.input(4);
    let c31 = f.c(4, 31);
    let (_, hi) = f.op(OpCode::CpuiIntSright, &[v, c31], 4);
    let (op, _) = f.op(OpCode::CpuiPiece, &[hi, v], 8);
    assert_eq!(f.run(&mut RulePiece2Sext::new("analysis"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (OpCode::CpuiIntSext, vec![v]));
}

#[test]
fn piece2sext_needs_the_full_sign_shift_of_the_same_value() {
    let t0 = toy();
    let mut f = t(&t0);
    let (v, w) = (f.input(4), f.input(4));
    let c30 = f.c(4, 30);
    let (_, hi) = f.op(OpCode::CpuiIntSright, &[v, c30], 4);
    let (short, _) = f.op(OpCode::CpuiPiece, &[hi, v], 8);
    let c31 = f.c(4, 31);
    let (_, hi2) = f.op(OpCode::CpuiIntSright, &[v, c31], 4);
    let (other, _) = f.op(OpCode::CpuiPiece, &[hi2, w], 8);
    let mut r = RulePiece2Sext::new("analysis");
    assert_no_change(&mut f, &mut r, short);
    assert_no_change(&mut f, &mut r, other);
}

#[test]
fn double_sub_adds_the_truncations() {
    let t0 = toy();
    let mut f = t(&t0);
    let v = f.input(8);
    let (c2, c1) = (f.c(4, 2), f.c(4, 1));
    let (_, s1) = f.op(OpCode::CpuiSubpiece, &[v, c2], 4);
    let (s2, _) = f.op(OpCode::CpuiSubpiece, &[s1, c1], 2);
    assert_eq!(f.run(&mut RuleDoubleSub::new("analysis"), s2), 1);
    let ins = f.ins(s2);
    assert_eq!(ins[0], v);
    assert_eq!((f.val(ins[1]), f.size(ins[1])), (3, 4));
}

#[test]
fn double_sub_needs_a_subpiece_of_a_non_free_value() {
    let t0 = toy();
    let mut f = t(&t0);
    let v = f.input(8);
    let c1 = f.c(4, 1);
    let (_, s1) = f.op(OpCode::CpuiCopy, &[v], 8);
    let (s2, _) = f.op(OpCode::CpuiSubpiece, &[s1, c1], 4);
    assert_no_change(&mut f, &mut RuleDoubleSub::new("analysis"), s2);
    let c2 = f.c(4, 2);
    let (s3, _) = f.op(OpCode::CpuiSubpiece, &[v, c2], 4); // `v` is not written
    assert_no_change(&mut f, &mut RuleDoubleSub::new("analysis"), s3);
}

/// Has `op` been destroyed (`opDestroy`: dead and out of its block)?
fn gone(f: &T<'_>, op: OpId) -> bool {
    let o = &f.fd.graph.ir.obank[op];
    o.is_dead() && o.parent().is_none()
}

/// `m = MULTIEQUAL(a, b)` in a join block, `s = SUBPIECE(m, 0)` (2 of 4 bytes) and `a`, `b` consumed only
/// in their low 2 bytes.
struct Diamond {
    a: VarnodeId,
    b: VarnodeId,
    m_out: VarnodeId,
    m: OpId,
    s: OpId,
    join: BlockId,
}

fn diamond(f: &mut T<'_>) -> Diamond {
    let (x, y) = (f.input(4), f.input(4));
    let b1 = f.bl;
    let b2 = f.new_block(0x2000);
    let join = f.new_block(0x3000);
    f.link(b1, join);
    f.link(b2, join);
    let (_, a_) = f.op_in(b1, OpCode::CpuiIntAdd, &[x, y], 4);
    let (_, b_) = f.op_in(b2, OpCode::CpuiIntSub, &[x, y], 4);
    let (m, m_out) = f.op_in(join, OpCode::CpuiMultiequal, &[a_, b_], 4);
    let zero = f.c(4, 0);
    let (s, _) = f.op_in(join, OpCode::CpuiSubpiece, &[m_out, zero], 2);
    f.set_consume(a_, 0xffff);
    f.set_consume(b_, 0xffff);
    Diamond { a: a_, b: b_, m_out, m, s, join }
}

#[test]
fn pullsub_multi_narrows_the_multiequal() {
    let t0 = toy();
    let mut f = t(&t0);
    let d = diamond(&mut f);
    f.fd.graph.ir.verify_integrity().unwrap();
    assert_eq!(f.run(&mut RulePullsubMulti::new("analysis"), d.s), 1);
    // s = COPY of a new 2-byte MULTIEQUAL whose inputs are SUBPIECEs of a and b
    assert_eq!(f.code(d.s), OpCode::CpuiCopy);
    let newm = f.def(f.ins(d.s)[0]);
    assert_eq!(f.code(newm), OpCode::CpuiMultiequal);
    assert_eq!(f.fd.graph.ir.obank[newm].parent(), Some(d.join));
    let ins = f.ins(newm);
    assert_eq!(ins.len(), 2);
    for (k, base) in [d.a, d.b].into_iter().enumerate() {
        assert_eq!(f.size(ins[k]), 2);
        let sub = f.def(ins[k]);
        assert_eq!(f.code(sub), OpCode::CpuiSubpiece);
        assert_eq!(f.ins(sub)[0], base);
        assert_eq!(f.val(f.ins(sub)[1]), 0);
    }
    // the old multiequal has no readers left
    assert!(f.fd.graph.ir.vbank[d.m_out].has_no_descend());
    let _ = d.m;
}

#[test]
fn pullsub_multi_needs_every_use_to_be_a_truncation() {
    let t0 = toy();
    let mut f = t(&t0);
    let d = diamond(&mut f);
    f.op_in(d.join, OpCode::CpuiCopy, &[d.m_out], 4); // all four bytes are used
    assert_no_change(&mut f, &mut RulePullsubMulti::new("analysis"), d.s);
}

#[test]
fn pullsub_multi_needs_the_unused_bits_of_the_inputs_to_be_dead() {
    let t0 = toy();
    let mut f = t(&t0);
    let d = diamond(&mut f);
    f.set_consume(d.a, u64::MAX); // the high bytes of `a` are read by someone
    assert_no_change(&mut f, &mut RulePullsubMulti::new("analysis"), d.s);
}

#[test]
fn pullsub_indirect_narrows_the_indirect() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (call, _) = f.op(OpCode::CpuiCopy, &[x], 4); // stands for the op the INDIRECT is indirect for
    let iop = f.fd.new_varnode_iop(&mut f.w.env(), call).unwrap();
    let (_, ind) = f.op(OpCode::CpuiIndirect, &[x, iop], 4);
    let zero = f.c(4, 0);
    let (s, _) = f.op(OpCode::CpuiSubpiece, &[ind, zero], 2);
    f.set_consume(x, 0xffff);
    f.fd.graph.ir.verify_integrity().unwrap();
    assert_eq!(f.run(&mut RulePullsubIndirect::new("analysis"), s), 1);
    assert_eq!(f.code(s), OpCode::CpuiCopy);
    let new_ind = f.def(f.ins(s)[0]);
    assert_eq!(f.code(new_ind), OpCode::CpuiIndirect);
    assert_eq!(f.size(f.ins(s)[0]), 2);
    let ii = f.ins(new_ind);
    let small = f.def(ii[0]);
    assert_eq!(f.code(small), OpCode::CpuiSubpiece);
    assert_eq!((f.ins(small)[0], f.size(ii[0])), (x, 2));
}

#[test]
fn pullsub_indirect_needs_the_high_bytes_of_its_input_to_be_dead() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (call, _) = f.op(OpCode::CpuiCopy, &[x], 4);
    let iop = f.fd.new_varnode_iop(&mut f.w.env(), call).unwrap();
    let (_, ind) = f.op(OpCode::CpuiIndirect, &[x, iop], 4);
    let zero = f.c(4, 0);
    let (s, _) = f.op(OpCode::CpuiSubpiece, &[ind, zero], 2);
    f.set_consume(x, u64::MAX);
    assert_no_change(&mut f, &mut RulePullsubIndirect::new("analysis"), s);
    // and a SUBPIECE of something that is not an INDIRECT
    let c0 = f.c(4, 0);
    let (_, plain) = f.op(OpCode::CpuiIntAdd, &[x, x], 4);
    let (s2, _) = f.op(OpCode::CpuiSubpiece, &[plain, c0], 2);
    assert_no_change(&mut f, &mut RulePullsubIndirect::new("analysis"), s2);
}

/// Two branches that compute `x + 1` the same way are merged into one op in the join block.
#[test]
fn push_multi_moves_the_common_expression_below_the_merge() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (b1, b2) = (f.bl, f.new_block(0x2000));
    let join = f.new_block(0x3000);
    f.link(b1, join);
    f.link(b2, join);
    let (c1, c1b) = (f.c(4, 1), f.c(4, 1));
    let (op1, a_) = f.op_in(b1, OpCode::CpuiIntAdd, &[x, c1], 4);
    let (op2, b_) = f.op_in(b2, OpCode::CpuiIntAdd, &[x, c1b], 4);
    let (m, mo) = f.op_in(join, OpCode::CpuiMultiequal, &[a_, b_], 4);
    f.fd.graph.ir.verify_integrity().unwrap();
    assert_eq!(f.run(&mut RulePushMulti::new("analysis"), m), 1);
    assert_eq!(f.fd.graph.ir.obank[op1].output(), Some(mo));
    assert_eq!(f.fd.graph.ir.obank[op1].parent(), Some(join));
    assert_eq!(f.code(op1), OpCode::CpuiIntAdd);
    assert!(gone(&f, m));
    assert!(gone(&f, op2));
}

/// Branches that differ in one operand put a `MULTIEQUAL` of that operand below the merge.
#[test]
fn push_multi_merges_the_differing_operand() {
    let t0 = toy();
    let mut f = t(&t0);
    let (x, p, q) = (f.input(4), f.input(4), f.input(4));
    let (b1, b2) = (f.bl, f.new_block(0x2000));
    let join = f.new_block(0x3000);
    f.link(b1, join);
    f.link(b2, join);
    let (_, y1) = f.op_in(b1, OpCode::CpuiCopy, &[p], 4);
    let (_, y2) = f.op_in(b2, OpCode::CpuiCopy, &[q], 4);
    let (op1, a_) = f.op_in(b1, OpCode::CpuiIntAdd, &[x, y1], 4);
    let (op2, b_) = f.op_in(b2, OpCode::CpuiIntAdd, &[x, y2], 4);
    let (m, mo) = f.op_in(join, OpCode::CpuiMultiequal, &[a_, b_], 4);
    assert_eq!(f.run(&mut RulePushMulti::new("analysis"), m), 1);
    assert_eq!(f.fd.graph.ir.obank[op1].output(), Some(mo));
    assert_eq!(f.fd.graph.ir.obank[op1].parent(), Some(join));
    let ins = f.ins(op1);
    assert_eq!(ins[0], x);
    let sub = f.def(ins[1]);
    assert_eq!((f.code(sub), f.ins(sub)), (OpCode::CpuiMultiequal, vec![y1, y2]));
    assert_eq!(f.fd.graph.ir.obank[sub].parent(), Some(join));
    assert!(gone(&f, m) && gone(&f, op2));
}

/// Two copies of values that already have a merge: the copies' merge is replaced by that merge.
#[test]
fn push_multi_reuses_an_existing_merge_of_shadowed_values() {
    let t0 = toy();
    let mut f = t(&t0);
    let (p, q) = (f.input(4), f.input(4));
    let (b1, b2) = (f.bl, f.new_block(0x2000));
    let join = f.new_block(0x3000);
    f.link(b1, join);
    f.link(b2, join);
    let (_, a_) = f.op_in(b1, OpCode::CpuiCopy, &[p], 4);
    let (_, b_) = f.op_in(b2, OpCode::CpuiCopy, &[q], 4);
    let (_, existing) = f.op_in(join, OpCode::CpuiMultiequal, &[p, q], 4);
    let (m, mo) = f.op_in(join, OpCode::CpuiMultiequal, &[a_, b_], 4);
    let (user, _) = f.op_in(join, OpCode::CpuiCopy, &[mo], 4);
    assert_eq!(f.run(&mut RulePushMulti::new("analysis"), m), 1);
    assert_eq!(f.ins(user), vec![existing]);
    assert!(gone(&f, m));
}

#[test]
fn push_multi_needs_branches_that_are_used_only_by_the_merge() {
    let t0 = toy();
    let mut f = t(&t0);
    let x = f.input(4);
    let (b1, b2) = (f.bl, f.new_block(0x2000));
    let join = f.new_block(0x3000);
    f.link(b1, join);
    f.link(b2, join);
    let (c1, c1b) = (f.c(4, 1), f.c(4, 1));
    let (_, a_) = f.op_in(b1, OpCode::CpuiIntAdd, &[x, c1], 4);
    let (_, b_) = f.op_in(b2, OpCode::CpuiIntAdd, &[x, c1b], 4);
    let (m, _) = f.op_in(join, OpCode::CpuiMultiequal, &[a_, b_], 4);
    f.op_in(b1, OpCode::CpuiCopy, &[a_], 4); // a second use of a
    assert_no_change(&mut f, &mut RulePushMulti::new("analysis"), m);
    // different computations
    let (c2, y) = (f.c(4, 2), f.input(4));
    let (_, a2) = f.op_in(b1, OpCode::CpuiIntAdd, &[y, c2], 4);
    let (_, b2v) = f.op_in(b2, OpCode::CpuiIntMult, &[y, c2], 4);
    let (m2, _) = f.op_in(join, OpCode::CpuiMultiequal, &[a2, b2v], 4);
    assert_no_change(&mut f, &mut RulePushMulti::new("analysis"), m2);
}
