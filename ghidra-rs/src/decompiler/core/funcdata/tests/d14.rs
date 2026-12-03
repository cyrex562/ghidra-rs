//! Tests of the D14 half of `Funcdata`: the rest of `funcdata_op.cc` and `funcdata_block.cc`.
//!
//! As for D13 the functions are built by hand on the toy machine and the expectations are worked
//! out from the C++ source of the method under test. `verify_integrity` runs after every
//! mutation.

use crate::decompiler::core::address::SeqNum;
use crate::decompiler::core::database::PcodeOverride;
use crate::decompiler::core::fspec::tests::funcproto::spec;
use crate::decompiler::core::fspec::tests::toy::{build, Enc, RAM, REG, UNIQ};
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::ir::{op_addl_flags as oaf, pcode_op_flags as of, varnode_flags as vf};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::userop::{BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;

use super::*;

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

fn link(f: &mut Fx<'_>, a: BlockId, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.add_edge(g, a, b).unwrap();
}

fn start(f: &mut Fx<'_>, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b).unwrap();
}

/// An unconditional `BRANCH` to the code address `target` at the end of `bl`.
fn branch(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiBranch);
    let t = f.code(target);
    let cref = f.fd.new_code_ref(&mut f.w.env(), &t).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, cref, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

/// A `CBRANCH` on `cond` to the code address `target` at the end of `bl`.
fn cbranch(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64, cond: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCbranch);
    let t = f.code(target);
    let cref = f.fd.new_code_ref(&mut f.w.env(), &t).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, cref, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, cond, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

/// A `RETURN` at the end of `bl`.
fn ret(f: &mut Fx<'_>, bl: BlockId, pc: u64) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiReturn);
    let zero = f.constant(4, 0);
    f.fd.op_set_input(&mut f.w.env(), op, zero, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

/// `out = MULTIEQUAL(inputs)` at the beginning of `bl`, `out` in register `r`.
fn multi(f: &mut Fx<'_>, bl: BlockId, pc: u64, r: &str, inputs: &[VarnodeId]) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(inputs.len(), at);
    f.fd.op_set_opcode(op, OpCode::CpuiMultiequal);
    let raddr = rg(&f.w, r);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &raddr, op).unwrap();
    for (i, &vn) in inputs.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, vn, i).unwrap();
    }
    f.fd.op_insert_begin(op, bl).unwrap();
    (op, out)
}

/// The op-codes of the ops of `bl`, in order.
fn codes(f: &Fx<'_>, bl: BlockId) -> Vec<OpCode> {
    f.fd.graph.blocks.iter_ops(bl, &f.fd.graph.ir.obank).map(|op| f.fd.graph.ir.obank[op].code()).collect()
}

fn ops_of(f: &Fx<'_>, bl: BlockId) -> Vec<OpId> {
    f.fd.graph.blocks.iter_ops(bl, &f.fd.graph.ir.obank).collect()
}

fn inputs_of(f: &Fx<'_>, op: OpId) -> Vec<Option<VarnodeId>> {
    f.fd.graph.ir.obank[op].inputs().to_vec()
}

/// The graph of ops and varnodes, and the edges of every block, are consistent.
fn check_all(f: &Fx<'_>) {
    f.check();
    let g = f.fd.graph.bblocks();
    for &bl in f.fd.graph.blocks.components(g) {
        f.fd.graph.blocks.check_edges(bl).unwrap();
    }
}

fn is_gone(f: &Fx<'_>, op: OpId) -> bool {
    f.fd.graph.ir.obank[op].is_dead() && f.fd.graph.ir.obank[op].parent().is_none()
}

// ------------------------------------------------------------------------------------------------
// Op primitives
// ------------------------------------------------------------------------------------------------

#[test]
fn cloning_an_op_copies_its_flow_flags_and_fresh_varnodes() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    f.fd.op_mark_start_instruction(op);
    f.fd.op_mark_no_collapse(op);
    let before = f.fd.num_varnodes();
    let seq = SeqNum::new(f.code(0x2000), 7);
    let clone = f.fd.clone_op(&mut f.w.env(), op, seq).unwrap();
    let c = &f.fd.graph.ir.obank[clone];
    assert_eq!((c.code(), c.addr(), c.time()), (OpCode::CpuiIntAdd, f.code(0x2000), 7));
    assert!(c.is_dead() && c.parent().is_none());
    assert_eq!(c.flags() & of::STARTMARK, of::STARTMARK, "the instruction start is copied");
    assert_eq!(c.flags() & of::NOCOLLAPSE, 0, "the other flags are not");
    // three new varnodes: none is shared with the original, the output has the same storage
    assert_eq!(f.fd.num_varnodes(), before + 3);
    let cout = c.output().unwrap();
    assert_ne!(cout, out);
    assert_eq!(f.fd.graph.ir.vbank[cout].addr(), f.fd.graph.ir.vbank[out].addr());
    assert!(c.inputs().iter().flatten().all(|&v| v != i1 && v != i2));
    check_all(&f);
    // a dead op that nothing else uses goes with all its varnodes
    f.fd.op_destroy_raw(clone).unwrap();
    assert!(f.fd.graph.ir.obank[clone].is_retired());
    assert_eq!(f.fd.num_varnodes(), before);
    // a live op cannot be destroyed raw
    assert!(f.fd.op_destroy_raw(op).unwrap_err().to_string().contains("Deleting integrated op"));
    check_all(&f);
}

#[test]
fn swapping_unlinking_and_reinserting_an_op() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntSub, "r12", i1, i2);
    f.fd.op_swap_input(&f.w.view(), op, 0, 1);
    assert_eq!(inputs_of(&f, op), vec![Some(i2), Some(i1)]);
    check_all(&f);
    // uninsert keeps the links; unlink cuts them
    f.fd.op_uninsert(op).unwrap();
    assert!(f.fd.graph.ir.obank[op].is_dead() && f.fd.graph.blocks.empty_op(bl));
    assert_eq!(f.fd.graph.ir.obank[op].output(), Some(out));
    f.fd.op_insert(op, bl, None).unwrap();
    assert_eq!(ops_of(&f, bl), vec![op]);
    f.fd.op_unlink(&f.w.view(), op).unwrap();
    assert_eq!(f.fd.graph.ir.obank[op].output(), None);
    assert!(f.fd.graph.ir.vbank[out].is_free());
    assert!(f.fd.graph.ir.obank[op].inputs().iter().all(Option::is_none));
    assert!(f.fd.graph.ir.vbank[i1].descend().is_empty());
    check_all(&f);
    // views of the bank
    assert_eq!(f.fd.ops_dead().collect::<Vec<_>>(), vec![op]);
    assert_eq!(f.fd.ops_alive().count(), 0);
    assert_eq!(f.fd.ops_at(f.code(0x1000)).collect::<Vec<_>>(), vec![op]);
    assert_eq!(f.fd.ops_all().count(), 1);
    assert_eq!(f.fd.ops_by_code(OpCode::CpuiIntSub).count(), 0, "the by-code list holds only the ops in blocks");
}

#[test]
fn the_first_return_skips_halts_and_dead_ops() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1) = (f.block(0x1000), f.block(0x1010));
    let halt = ret(&mut f, b0, 0x1004);
    f.fd.op_mark_halt(halt, of::HALT).unwrap();
    assert_eq!(f.fd.get_first_return_op(), None, "the only return is an artificial halt");
    let real = ret(&mut f, b1, 0x1014);
    assert_eq!(f.fd.get_first_return_op(), Some(real));
}

// ------------------------------------------------------------------------------------------------
// Flipping conditions
// ------------------------------------------------------------------------------------------------

#[test]
fn an_equality_flips_in_place_to_an_inequality() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (cmp, cv) = f.binop(bl, 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    let cb = cbranch(&mut f, bl, 0x1004, 0x1100, cv);
    let mut list = Vec::new();
    assert_eq!(f.fd.op_flip_in_place_test(cb, &mut list, true), 1, "an equality denormalizes");
    assert_eq!(list, vec![cmp]);
    f.fd.op_flip_in_place_execute(&mut f.w.env(), &list).unwrap();
    assert_eq!(f.fd.graph.ir.obank[cmp].code(), OpCode::CpuiIntNotequal);
    // a CBRANCH that already has its sense flipped turns the answer around
    f.fd.op_flip_condition(cb);
    let mut list2 = Vec::new();
    // the comparison is a != now, which normalizes (0), and the flipped branch turns that around
    assert_eq!(f.fd.op_flip_in_place_test(cb, &mut list2, true), 1);
    // a condition read elsewhere cannot be flipped in place
    let (_u, _uv) = f.binop(bl, 0x1002, OpCode::CpuiCopy, "r11", cv, cv);
    let mut list3 = Vec::new();
    assert_eq!(f.fd.op_flip_in_place_test(cb, &mut list3, true), 2);
    check_all(&f);
}

#[test]
fn a_less_than_flips_to_less_equal_with_swapped_operands() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (cmp, _cv) = f.binop(bl, 0x1000, OpCode::CpuiIntSless, "r12", i1, i2);
    let mut list = Vec::new();
    // no constant in front: not normalizing
    assert_eq!(f.fd.op_flip_in_place_test(cmp, &mut list, true), 1);
    f.fd.op_flip_in_place_execute(&mut f.w.env(), &list).unwrap();
    // !(a < b) is b <= a
    assert_eq!(f.fd.graph.ir.obank[cmp].code(), OpCode::CpuiIntSlessequal);
    assert_eq!(inputs_of(&f, cmp), vec![Some(i2), Some(i1)]);
    check_all(&f);
}

#[test]
fn a_bool_negate_is_removed_to_flip_and_a_conjunction_becomes_a_disjunction() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (eq1, v1) = f.binop(bl, 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    let (neg, nv) = {
        let at = f.code(0x1002);
        let op = f.fd.new_op(1, at);
        f.fd.op_set_opcode(op, OpCode::CpuiBoolNegate);
        let raddr = rg(&f.w, "r11");
        let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &raddr, op).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, v1, 0).unwrap();
        f.fd.op_insert_end(op, bl).unwrap();
        (op, out)
    };
    let cb = cbranch(&mut f, bl, 0x1004, 0x1100, nv);
    let mut list = Vec::new();
    assert_eq!(f.fd.op_flip_in_place_test(cb, &mut list, false), 2, "removing the negate is not allowed");
    list.clear();
    assert_eq!(f.fd.op_flip_in_place_test(cb, &mut list, true), 0, "dropping a negation normalizes");
    assert_eq!(list, vec![neg]);
    f.fd.op_flip_in_place_execute(&mut f.w.env(), &list).unwrap();
    assert!(is_gone(&f, neg));
    assert_eq!(f.fd.graph.ir.obank[cb].input(1), Some(v1), "the comparison now feeds the branch directly");
    assert_eq!(f.fd.graph.ir.obank[eq1].code(), OpCode::CpuiIntEqual);
    check_all(&f);

    // (a == b) && (c == d)  flips to  (a != b) || (c != d)
    let bl2 = f.block(0x2000);
    let (i3, i4) = (f.input("r3"), f.input("r4"));
    let (ea, av) = f.binop(bl2, 0x2000, OpCode::CpuiIntEqual, "r10", i1, i3);
    let (eb, bv) = f.binop(bl2, 0x2002, OpCode::CpuiIntEqual, "r9", i2, i4);
    let (and, andv) = f.binop(bl2, 0x2004, OpCode::CpuiBoolAnd, "r8", av, bv);
    let cb2 = cbranch(&mut f, bl2, 0x2006, 0x2100, andv);
    let mut list = Vec::new();
    assert_eq!(f.fd.op_flip_in_place_test(cb2, &mut list, true), 1);
    assert_eq!(list, vec![ea, eb, and]);
    f.fd.op_flip_in_place_execute(&mut f.w.env(), &list).unwrap();
    let code = |op| f.fd.graph.ir.obank[op].code();
    assert_eq!((code(ea), code(eb), code(and)), (OpCode::CpuiIntNotequal, OpCode::CpuiIntNotequal, OpCode::CpuiBoolOr));
    check_all(&f);
}

#[test]
fn normalizing_a_flipped_branch_negates_the_comparison() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i1 = f.input("r1");
    let five = f.constant(4, 5);
    // x < 5, with the branch taken when the condition is false
    let (cmp, cv) = f.binop(bl, 0x1000, OpCode::CpuiIntSless, "r12", i1, five);
    let cb = cbranch(&mut f, bl, 0x1004, 0x1100, cv);
    f.fd.op_flip_condition(cb);
    assert!(f.fd.op_normalize_flip(&mut f.w.env(), cb).unwrap());
    assert!(!f.fd.graph.ir.obank[cb].is_boolean_flip());
    // !(x < 5) is 5 <= x, which is written as 4 < x
    let o = &f.fd.graph.ir.obank[cmp];
    assert_eq!(o.code(), OpCode::CpuiIntSless);
    let (a, b) = (o.input(0).unwrap(), o.input(1).unwrap());
    assert!(f.fd.graph.ir.vbank[a].is_constant() && f.fd.graph.ir.vbank[a].offset() == 4);
    assert_eq!(b, i1);
    // a condition that is not a comparison is left alone
    let (_c, v2) = f.binop(bl, 0x1002, OpCode::CpuiIntAdd, "r11", i1, i1);
    let cb2 = cbranch(&mut f, bl, 0x1006, 0x1200, v2);
    assert!(!f.fd.op_normalize_flip(&mut f.w.env(), cb2).unwrap());
    check_all(&f);
}

#[test]
fn less_equal_with_a_constant_becomes_less_unless_it_overflows() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i1 = f.input("r1");
    // x <= 5  ->  x < 6
    let c5 = f.constant(4, 5);
    let (op, _) = f.binop(bl, 0x1000, OpCode::CpuiIntSlessequal, "r12", i1, c5);
    assert!(f.fd.replace_lessequal(&mut f.w.env(), op).unwrap());
    let o = &f.fd.graph.ir.obank[op];
    assert_eq!(o.code(), OpCode::CpuiIntSless);
    assert_eq!(f.fd.graph.ir.vbank[o.input(1).unwrap()].offset(), 6);
    // 0 <= x  would need -1
    let c0 = f.constant(4, 0);
    let (op2, _) = f.binop(bl, 0x1004, OpCode::CpuiIntLessequal, "r11", c0, i1);
    assert!(!f.fd.replace_lessequal(&mut f.w.env(), op2).unwrap());
    assert_eq!(f.fd.graph.ir.obank[op2].code(), OpCode::CpuiIntLessequal, "an overflow changes nothing");
    // x <= INT_MAX  would overflow signed
    let cmax = f.constant(4, 0x7fff_ffff);
    let (op3, _) = f.binop(bl, 0x1008, OpCode::CpuiIntSlessequal, "r10", i1, cmax);
    assert!(!f.fd.replace_lessequal(&mut f.w.env(), op3).unwrap());
    // 3 <= x  ->  2 < x
    let c3 = f.constant(4, 3);
    let (op4, _) = f.binop(bl, 0x100c, OpCode::CpuiIntLessequal, "r9", c3, i1);
    assert!(f.fd.replace_lessequal(&mut f.w.env(), op4).unwrap());
    let o4 = &f.fd.graph.ir.obank[op4];
    assert_eq!((o4.code(), f.fd.graph.ir.vbank[o4.input(0).unwrap()].offset()), (OpCode::CpuiIntLess, 2));
    // no constant, no change
    let (op5, _) = f.binop(bl, 0x1010, OpCode::CpuiIntLessequal, "r8", i1, i1);
    assert!(!f.fd.replace_lessequal(&mut f.w.env(), op5).unwrap());
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// INDIRECT
// ------------------------------------------------------------------------------------------------

#[test]
fn an_indirect_creation_has_no_dataflow_before_it() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (callop, _fc) = call(&mut f, bl, 0x1004, 0x2000);
    let r5 = reg(&toy, "r5");
    let ind = f.fd.new_indirect_creation(&mut f.w.env(), callop, &r5, 4, false).unwrap();
    let o = &f.fd.graph.ir.obank[ind];
    assert_eq!(o.code(), OpCode::CpuiIndirect);
    assert!(o.is_indirect_creation());
    let (in0, in1, out) = (o.input(0).unwrap(), o.input(1).unwrap(), o.output().unwrap());
    assert!(f.fd.graph.ir.vbank[in0].is_constant());
    assert_eq!(f.fd.graph.ir.vbank[in0].flags() & vf::INDIRECT_CREATION, vf::INDIRECT_CREATION);
    assert_eq!(f.fd.graph.ir.vbank[out].flags() & vf::INDIRECT_CREATION, vf::INDIRECT_CREATION);
    assert_eq!(f.fd.graph.ir.vbank[out].addr(), r5);
    assert_eq!(f.fd.graph.ir.vbank[in1].space(), f.w.arch.spaces().iop_space().unwrap());
    assert_eq!(f.fd.graph.ir.obank.indirect_target_of(ind), Some(callop));
    assert_eq!(f.fd.graph.ir.obank.previous_op(callop), Some(ind), "it sits right before the op it belongs to");
    // a possible output leaves the input unmarked
    let r4 = reg(&toy, "r4");
    let ind2 = f.fd.new_indirect_creation(&mut f.w.env(), callop, &r4, 4, true).unwrap();
    let in0b = f.fd.graph.ir.obank[ind2].input(0).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[in0b].flags() & vf::INDIRECT_CREATION, 0);
    // marking is idempotent, and then marks the input unless the output is a possible output
    f.fd.mark_indirect_creation(ind2, false).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[in0b].flags() & vf::INDIRECT_CREATION, vf::INDIRECT_CREATION);
    check_all(&f);
}

#[test]
fn an_indirect_around_a_call_reads_and_writes_the_storage() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (callop, _) = call(&mut f, bl, 0x1004, 0x2000);
    let r4 = reg(&toy, "r4");
    let ind = f.fd.new_indirect_op(&mut f.w.env(), callop, &r4, 4, of::INDIRECT_STORE).unwrap();
    let o = &f.fd.graph.ir.obank[ind];
    assert_eq!(o.code(), OpCode::CpuiIndirect);
    assert!(o.is_indirect_store());
    let (in0, out) = (o.input(0).unwrap(), o.output().unwrap());
    assert_eq!((f.fd.graph.ir.vbank[in0].addr(), f.fd.graph.ir.vbank[out].addr()), (r4, r4));
    assert!(f.fd.graph.ir.vbank[in0].is_free() && !f.fd.graph.ir.vbank[in0].is_constant());
    assert_eq!(f.fd.graph.ir.obank.indirect_target_of(ind), Some(callop));
    // an INDIRECT with a real input is not an indirect creation
    let err = f.fd.mark_indirect_creation(ind, true).unwrap_err();
    assert!(err.to_string().contains("Indirect creation not properly formed"));
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// Building ops
// ------------------------------------------------------------------------------------------------

#[test]
fn a_boolean_negation_is_built_before_or_after_an_op() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (cmp, cv) = f.binop(bl, 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    let (anchor, _) = f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", i1, i2);
    let nv = f.fd.op_bool_negate(&mut f.w.env(), cv, anchor, false).unwrap();
    let neg = f.fd.graph.ir.vbank[nv].def().unwrap();
    assert_eq!(f.fd.graph.ir.vbank[nv].size(), 1);
    assert_eq!(f.fd.graph.ir.obank[neg].code(), OpCode::CpuiBoolNegate);
    assert_eq!(ops_of(&f, bl), vec![cmp, neg, anchor]);
    let nv2 = f.fd.op_bool_negate(&mut f.w.env(), cv, cmp, true).unwrap();
    let neg2 = f.fd.graph.ir.vbank[nv2].def().unwrap();
    assert_eq!(ops_of(&f, bl), vec![cmp, neg2, neg, anchor]);
    check_all(&f);
}

#[test]
fn a_ptradd_goes_back_to_an_add_with_a_multiplier() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let mk = |f: &mut Fx<'_>, pc: u64, reg: &str, off: VarnodeId, size: u64| {
        let at = f.code(pc);
        let op = f.fd.new_op(3, at);
        f.fd.op_set_opcode(op, OpCode::CpuiPtradd);
        let raddr = rg(&f.w, reg);
        f.fd.new_varnode_out(&mut f.w.env(), 4, &raddr, op).unwrap();
        let ptr = f.input("r3");
        let sz = f.constant(4, size);
        f.fd.op_set_input(&mut f.w.env(), op, ptr, 0).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, off, 1).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, sz, 2).unwrap();
        f.fd.op_insert_end(op, bl).unwrap();
        op
    };
    // a variable offset needs an INT_MULT in front
    let p1 = mk(&mut f, 0x1000, "r12", i1, 8);
    f.fd.op_undo_ptradd(&mut f.w.env(), p1, false).unwrap();
    assert_eq!(f.fd.graph.ir.obank[p1].code(), OpCode::CpuiIntAdd);
    assert_eq!(f.fd.graph.ir.obank[p1].num_input(), 2);
    let scaled = f.fd.graph.ir.obank[p1].input(1).unwrap();
    let mult = f.fd.graph.ir.vbank[scaled].def().unwrap();
    assert_eq!(f.fd.graph.ir.obank[mult].code(), OpCode::CpuiIntMult);
    assert_eq!(f.fd.graph.ir.obank[mult].input(0), Some(i1));
    let factor = f.fd.graph.ir.obank[mult].input(1).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[factor].offset(), 8);
    assert_eq!(f.fd.graph.ir.obank.previous_op(p1), Some(mult));
    // a constant offset is multiplied out
    let c3 = f.constant(4, 3);
    let p2 = mk(&mut f, 0x1004, "r11", c3, 8);
    f.fd.op_undo_ptradd(&mut f.w.env(), p2, false).unwrap();
    let off = f.fd.graph.ir.obank[p2].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[off].is_constant() && f.fd.graph.ir.vbank[off].offset() == 24);
    // a size of one needs nothing
    let p3 = mk(&mut f, 0x1008, "r10", i2, 1);
    f.fd.op_undo_ptradd(&mut f.w.env(), p3, false).unwrap();
    assert_eq!(inputs_of(&f, p3).len(), 2);
    assert_eq!(f.fd.graph.ir.obank[p3].input(1), Some(i2));
    // finalizing marks a new product implied
    let p4 = mk(&mut f, 0x100c, "r9", i1, 4);
    f.fd.op_undo_ptradd(&mut f.w.env(), p4, true).unwrap();
    let prod = f.fd.graph.ir.obank[p4].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[prod].is_implied());
    check_all(&f);
}

#[test]
fn a_stack_load_adds_an_offset_to_the_stack_pointer() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (anchor, _) = f.binop(bl, 0x1010, OpCode::CpuiIntAdd, "r12", i1, i2);
    let v = f.fd.op_stack_load(&mut f.w.env(), STACK, 8, 4, anchor, None, false).unwrap();
    // [ptr = sp + 8; v = LOAD(ptr); anchor]
    assert_eq!(codes(&f, bl), vec![OpCode::CpuiIntAdd, OpCode::CpuiLoad, OpCode::CpuiIntAdd]);
    let load = f.fd.graph.ir.vbank[v].def().unwrap();
    let ptr = f.fd.graph.ir.obank[load].input(1).unwrap();
    let add = f.fd.graph.ir.vbank[ptr].def().unwrap();
    let c = f.fd.graph.ir.obank[add].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[c].is_constant() && f.fd.graph.ir.vbank[c].offset() == 8);
    let sp = f.fd.graph.ir.obank[add].input(0).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[sp].addr(), reg(&toy, "sp"));
    let space_vn = f.fd.graph.ir.obank[load].input(0).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[space_vn].space_from_const(), RAM, "the space of the load is the container of the stack");
    // reuse of the stack pointer reference, and a store
    let store = f.fd.op_stack_store(&mut f.w.env(), STACK, 12, anchor, false).unwrap();
    assert_eq!(f.fd.graph.ir.obank[store].num_input(), 3);
    assert_eq!(f.fd.graph.ir.obank[store].input(2), None, "the caller sets the value");
    check_all(&f);
    let before = ops_of(&f, bl).len();
    let spin = f.input("sp");
    let v2 = f.fd.op_stack_load(&mut f.w.env(), STACK, 16, 4, anchor, Some(spin), true).unwrap();
    assert_eq!(ops_of(&f, bl).len(), before + 2, "an add and a load");
    assert_eq!(f.fd.graph.ir.vbank[spin].descend().len(), 1, "the given pointer is read by the new add");
    assert_eq!(f.fd.graph.ir.vbank[v2].size(), 4);
}

// ------------------------------------------------------------------------------------------------
// Copies and common sub-expressions
// ------------------------------------------------------------------------------------------------

#[test]
fn a_copy_temp_is_reused_or_moved_ahead_of_its_use() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (p, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    // a later COPY of r1 into a temporary, which something reads
    let cp = {
        let at = f.code(0x1004);
        let op = f.fd.new_op(1, at);
        f.fd.op_set_opcode(op, OpCode::CpuiCopy);
        f.fd.new_unique_out(&mut f.w.env(), 4, op).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, i1, 0).unwrap();
        f.fd.op_insert_end(op, bl).unwrap();
        op
    };
    let tmp = f.fd.graph.ir.obank[cp].output().unwrap();
    let (reader, _) = f.binop(bl, 0x1008, OpCode::CpuiIntAdd, "r11", tmp, i2);
    // the copy is after `p`, so a new one is made in front of `p` and replaces it
    let res = f.fd.build_copy_temp(&mut f.w.env(), i1, p).unwrap();
    let newcopy = f.fd.graph.ir.vbank[res].def().unwrap();
    assert_ne!(newcopy, cp);
    assert!(is_gone(&f, cp));
    assert_eq!(f.fd.graph.ir.obank.previous_op(p), Some(newcopy));
    assert_eq!(f.fd.graph.ir.obank[reader].input(0), Some(res));
    check_all(&f);
    // a point after the copy reuses it
    let again = f.fd.build_copy_temp(&mut f.w.env(), i1, reader).unwrap();
    assert_eq!(again, res);
    assert_eq!(codes(&f, bl), vec![OpCode::CpuiCopy, OpCode::CpuiIntAdd, OpCode::CpuiIntAdd]);
    // with no copy at all one is created
    let (q, _) = f.binop(bl, 0x100c, OpCode::CpuiIntSub, "r10", i2, i2);
    let fresh = f.fd.build_copy_temp(&mut f.w.env(), i2, q).unwrap();
    let c2 = f.fd.graph.ir.vbank[fresh].def().unwrap();
    assert_eq!((f.fd.graph.ir.obank[c2].code(), f.fd.graph.ir.obank.previous_op(q)), (OpCode::CpuiCopy, Some(c2)));
    check_all(&f);
}

#[test]
fn a_common_subexpression_is_found_and_eliminated() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (a, av) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (b, bv) = f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", i1, i2);
    let (user, _) = f.binop(bl, 0x1008, OpCode::CpuiIntMult, "r10", bv, bv);
    assert_eq!(f.fd.cse_find_in_block(a, i1, bl, None), Some(b));
    assert_eq!(f.fd.cse_find_in_block(a, i1, bl, Some(a)), None, "it must be earlier than the limit");
    let surviving = f.fd.cse_elimination(&mut f.w.env(), b, a).unwrap();
    assert_eq!(surviving, a, "the earlier op in the block survives");
    assert!(is_gone(&f, b));
    assert_eq!(f.fd.graph.ir.obank[user].input(0), Some(av));
    assert_eq!(f.fd.graph.ir.obank[user].input(1), Some(av));
    check_all(&f);
}

#[test]
fn eliminating_a_list_of_hashed_ops_merges_the_matching_pairs() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (a, av) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (b, _) = f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", i1, i2);
    let (other, _) = f.binop(bl, 0x1008, OpCode::CpuiIntSub, "r10", i1, i2);
    let hash = |f: &Fx<'_>, op: OpId| f.fd.graph.ir.obank[op].get_cse_hash(&f.fd.graph.ir.vbank);
    let mut list = vec![(hash(&f, b), b), (hash(&f, other), other), (hash(&f, a), a)];
    assert_eq!(list[0].0, list[2].0);
    let mut out = Vec::new();
    // nothing is heritaged yet: nothing is eliminated
    f.fd.cse_eliminate_list(&mut f.w.env(), &mut list, &mut out, |_| false).unwrap();
    assert!(out.is_empty() && !is_gone(&f, a) && !is_gone(&f, b));
    let mut list = vec![(hash(&f, b), b), (hash(&f, other), other), (hash(&f, a), a)];
    f.fd.cse_eliminate_list(&mut f.w.env(), &mut list, &mut out, |_| true).unwrap();
    assert_eq!(out, vec![av]);
    assert!(is_gone(&f, b) || is_gone(&f, a));
    assert!(!is_gone(&f, other));
    check_all(&f);
}

#[test]
fn a_multiplier_distributes_over_an_addition() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let c10 = f.constant(4, 10);
    let (_add, sum) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, c10);
    let c3 = f.constant(4, 3);
    let (mul, _) = f.binop(bl, 0x1004, OpCode::CpuiIntMult, "r11", sum, c3);
    assert!(f.fd.distribute_int_mult_add(&mut f.w.env(), mul).unwrap());
    // (x + 10) * 3  ->  x*3 + 30
    let o = &f.fd.graph.ir.obank[mul];
    assert_eq!(o.code(), OpCode::CpuiIntAdd);
    let (n0, n1) = (o.input(0).unwrap(), o.input(1).unwrap());
    let m = f.fd.graph.ir.vbank[n0].def().unwrap();
    assert_eq!(f.fd.graph.ir.obank[m].code(), OpCode::CpuiIntMult);
    assert_eq!(f.fd.graph.ir.obank[m].input(0), Some(i1));
    assert!(f.fd.graph.ir.vbank[n1].is_constant() && f.fd.graph.ir.vbank[n1].offset() == 30);
    check_all(&f);
    // a free (undefined) addend refuses
    let free = f.fd.new_varnode(&mut f.w.env(), 4, &reg(&toy, "r5"), None).unwrap();
    let (_add2, sum2) = f.binop(bl, 0x1008, OpCode::CpuiIntAdd, "r10", free, i2);
    let c2 = f.constant(4, 2);
    let (mul2, _) = f.binop(bl, 0x100c, OpCode::CpuiIntMult, "r9", sum2, c2);
    assert!(!f.fd.distribute_int_mult_add(&mut f.w.env(), mul2).unwrap());
    assert_eq!(f.fd.graph.ir.obank[mul2].code(), OpCode::CpuiIntMult);
}

#[test]
fn nested_constant_multiplications_collapse() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i1 = f.input("r1");
    let c3 = f.constant(4, 3);
    let (_m1, v1) = f.binop(bl, 0x1000, OpCode::CpuiIntMult, "r12", i1, c3);
    let c5 = f.constant(4, 5);
    let (m2, v2) = f.binop(bl, 0x1004, OpCode::CpuiIntMult, "r11", v1, c5);
    assert!(f.fd.collapse_int_mult_mult(&mut f.w.env(), v2).unwrap());
    let o = &f.fd.graph.ir.obank[m2];
    assert_eq!(o.input(0), Some(i1));
    assert_eq!(f.fd.graph.ir.vbank[o.input(1).unwrap()].offset(), 15);
    // no longer a nest
    assert!(!f.fd.collapse_int_mult_mult(&mut f.w.env(), v2).unwrap());
    assert!(!f.fd.collapse_int_mult_mult(&mut f.w.env(), i1).unwrap());
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// Block removal
// ------------------------------------------------------------------------------------------------

/// `b0 -> {b1, b2} -> b3`, with a `MULTIEQUAL` in `b3` merging `x` (through `b1`) and `y`.
struct Diamond {
    b: [BlockId; 4],
    br1: OpId,
    m: OpId,
    mv: VarnodeId,
    x: VarnodeId,
    y: VarnodeId,
    user: OpId,
}

fn diamond(f: &mut Fx<'_>) -> Diamond {
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_c, cv) = f.binop(b[0], 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    cbranch(f, b[0], 0x1004, 0x1020, cv);
    let br1 = branch(f, b[1], 0x1010, 0x1030);
    let (_yop, y) = f.binop(b[2], 0x1020, OpCode::CpuiIntAdd, "r11", i1, i2);
    link(f, b[0], b[1]);
    link(f, b[0], b[2]);
    link(f, b[1], b[3]);
    link(f, b[2], b[3]);
    start(f, b[0]);
    let (m, mv) = multi(f, b[3], 0x1030, "r10", &[i1, y]);
    let (user, _) = f.binop(b[3], 0x1034, OpCode::CpuiIntAdd, "r9", mv, i2);
    ret(f, b[3], 0x1038);
    f.fd.structure_reset().unwrap();
    Diamond { b, br1, m, mv, x: i1, y, user }
}

#[test]
fn removing_a_do_nothing_block_reroutes_flow_and_patches_the_multiequal() {
    let toy = toy();
    let mut f = fx(&toy);
    let d = diamond(&mut f);
    assert!(!f.fd.has_unreachable_blocks());
    f.fd.remove_do_nothing_block(&mut f.w.env(), d.b[1]).unwrap();
    assert!(f.fd.graph.blocks.get(d.b[1]).is_none());
    assert!(is_gone(&f, d.br1), "the branch of the block is destroyed");
    // b0 now flows straight to b3, in the slot b1 had; b3's in edges are [b2, b0]
    let (b0, b2, b3) = (d.b[0], d.b[2], d.b[3]);
    assert_eq!((f.fd.graph.blocks[b0].out_block(0), f.fd.graph.blocks[b0].out_block(1)), (b3, b2));
    assert_eq!((f.fd.graph.blocks[b3].in_block(0), f.fd.graph.blocks[b3].in_block(1)), (b2, b0));
    // the input that came through the removed block now comes from its predecessor
    assert_eq!(inputs_of(&f, d.m), vec![Some(d.y), Some(d.x)]);
    assert!(!f.fd.has_unreachable_blocks());
    assert!(f.fd.take_restructure_request());
    assert!(!f.fd.take_restructure_request(), "the request is read once");
    check_all(&f);
}

#[test]
fn a_do_nothing_block_with_two_outputs_cannot_be_removed() {
    let toy = toy();
    let mut f = fx(&toy);
    let d = diamond(&mut f);
    let err = f.fd.remove_do_nothing_block(&mut f.w.env(), d.b[0]).unwrap_err();
    assert!(err.to_string().contains("Cannot delete a reachable block unless it has 1 out or less"));
}

#[test]
fn removing_a_block_that_defines_a_multiequal_pushes_it_to_the_output_block() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -> {b1a, b1b} -> b2 -> b3: b2 holds a MULTIEQUAL whose value b3 reads
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030), f.block(0x1040)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_c, cv) = f.binop(b[0], 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    cbranch(&mut f, b[0], 0x1004, 0x1020, cv);
    let (_xa, xa) = f.binop(b[1], 0x1010, OpCode::CpuiIntAdd, "r4", i1, i2);
    let (_xb, xb) = f.binop(b[2], 0x1020, OpCode::CpuiIntSub, "r5", i1, i2);
    for (a, c) in [(0, 1), (0, 2), (1, 3), (2, 3), (3, 4)] {
        link(&mut f, b[a], b[c]);
    }
    start(&mut f, b[0]);
    let (m1, m1v) = multi(&mut f, b[3], 0x1030, "r11", &[xa, xb]);
    let (user, _) = f.binop(b[4], 0x1040, OpCode::CpuiIntAdd, "r10", m1v, i2);
    ret(&mut f, b[4], 0x1044);
    f.fd.structure_reset().unwrap();

    f.fd.remove_do_nothing_block(&mut f.w.env(), b[3]).unwrap();
    assert!(is_gone(&f, m1));
    // b4 now has the merge, over its new in edges [b1, b2]
    let ops = ops_of(&f, b[4]);
    assert_eq!(f.fd.graph.ir.obank[ops[0]].code(), OpCode::CpuiMultiequal);
    assert_eq!(inputs_of(&f, ops[0]), vec![Some(xa), Some(xb)]);
    assert_eq!((f.fd.graph.blocks[b[4]].in_block(0), f.fd.graph.blocks[b[4]].in_block(1)), (b[1], b[2]));
    let newv = f.fd.graph.ir.obank[ops[0]].output().unwrap();
    assert_eq!(f.fd.graph.ir.vbank[newv].addr(), reg(&toy, "r11"));
    assert_eq!(f.fd.graph.ir.obank[user].input(0), Some(newv));
    check_all(&f);
}

#[test]
fn removing_unreachable_blocks_turns_a_single_input_multiequal_into_a_copy() {
    let toy = toy();
    let mut f = fx(&toy);
    let d = diamond(&mut f);
    // an island b4 that flows into b3 as well; b3's merge gets a third input from it
    let b4 = f.block(0x1050);
    let i2 = f.fd.find_varnode_input(4, &reg(&toy, "r2")).unwrap();
    let (_iop, iv) = f.binop(b4, 0x1050, OpCode::CpuiIntSub, "r8", i2, i2);
    link(&mut f, b4, d.b[3]);
    f.fd.op_insert_input(&mut f.w.env(), d.m, iv, 2).unwrap();
    f.fd.structure_reset().unwrap();
    assert!(f.fd.has_unreachable_blocks());
    assert!(f.fd.remove_unreachable_blocks(&mut f.w.env(), true, false).unwrap());
    assert!(f.fd.graph.blocks.get(b4).is_none());
    assert_eq!(inputs_of(&f, d.m), vec![Some(d.x), Some(d.y)]);
    assert!(f.fd.warnings().iter().any(|w| w.header && w.text.starts_with("WARNING: Removing unreachable block (")));
    assert!(!f.fd.has_unreachable_blocks());
    // a second call finds nothing, with the cheap or the exhaustive check
    assert!(!f.fd.remove_unreachable_blocks(&mut f.w.env(), true, false).unwrap());
    assert!(!f.fd.remove_unreachable_blocks(&mut f.w.env(), true, true).unwrap());
    check_all(&f);
}

#[test]
fn an_island_with_one_input_to_a_merge_leaves_a_copy_of_the_remaining_input() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -> b1; b2 -> b1: b1 merges x (from b0) and y (from the unreachable b2)
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_xop, x) = f.binop(b[0], 0x1000, OpCode::CpuiIntAdd, "r4", i1, i2);
    let (_yop, y) = f.binop(b[2], 0x1020, OpCode::CpuiIntSub, "r5", i1, i2);
    link(&mut f, b[0], b[1]);
    link(&mut f, b[2], b[1]);
    start(&mut f, b[0]);
    let (m, _mv) = multi(&mut f, b[1], 0x1010, "r11", &[x, y]);
    ret(&mut f, b[1], 0x1014);
    f.fd.structure_reset().unwrap();
    assert!(f.fd.remove_unreachable_blocks(&mut f.w.env(), false, true).unwrap());
    assert_eq!(f.fd.graph.ir.obank[m].code(), OpCode::CpuiCopy);
    assert_eq!(inputs_of(&f, m), vec![Some(x)]);
    assert!(f.fd.graph.ir.vbank.get(y).is_none(), "the value computed in the island is gone");
    check_all(&f);
}

#[test]
fn removing_a_branch_patches_the_multiequal_it_fed() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -CBRANCH-> {b1, b2}; b1 -> b2; b2 merges x (from b0) and y (from b1)
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_c, cv) = f.binop(b[0], 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    let (_x, x) = f.binop(b[0], 0x1002, OpCode::CpuiIntAdd, "r4", i1, i2);
    let cb = cbranch(&mut f, b[0], 0x1004, 0x1020, cv);
    let (_y, y) = f.binop(b[1], 0x1010, OpCode::CpuiIntSub, "r5", i1, i2);
    link(&mut f, b[0], b[1]);
    link(&mut f, b[0], b[2]);
    link(&mut f, b[1], b[2]);
    start(&mut f, b[0]);
    let (m, _) = multi(&mut f, b[2], 0x1020, "r11", &[x, y]);
    ret(&mut f, b[2], 0x1024);
    f.fd.structure_reset().unwrap();
    // cut the direct edge b0 -> b2 (out edge 1)
    f.fd.remove_branch(&mut f.w.env(), b[0], 1).unwrap();
    assert!(is_gone(&f, cb), "no decision is left, so the branch goes");
    assert_eq!(f.fd.graph.blocks[b[0]].size_out(), 1);
    assert_eq!(f.fd.graph.blocks[b[2]].size_in(), 1);
    assert_eq!(f.fd.graph.ir.obank[m].code(), OpCode::CpuiCopy);
    assert_eq!(inputs_of(&f, m), vec![Some(y)]);
    check_all(&f);
}

#[test]
fn a_conditional_edge_is_pushed_into_an_indirect_jump_block() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -CBRANCH-> {b1, b2}; b3 ends in BRANCHIND and is reached from b1
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_c, cv) = f.binop(b[0], 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    let cb = cbranch(&mut f, b[0], 0x1004, 0x1020, cv);
    let ind = {
        let at = f.code(0x1030);
        let op = f.fd.new_op(1, at);
        f.fd.op_set_opcode(op, OpCode::CpuiBranchind);
        f.fd.op_set_input(&mut f.w.env(), op, i1, 0).unwrap();
        f.fd.op_insert_end(op, b[3]).unwrap();
        op
    };
    assert!(f.fd.graph.blocks[b[3]].is_switch_out(), "inserting a BRANCHIND marks the block");
    link(&mut f, b[0], b[1]);
    link(&mut f, b[0], b[2]);
    link(&mut f, b[1], b[3]);
    start(&mut f, b[0]);
    f.fd.structure_reset().unwrap();
    // a block that does not end in a CBRANCH, and a target that does not end in a BRANCHIND
    assert!(f.fd.push_branch(&f.w.view(), b[1], 0, b[3]).unwrap_err().to_string().contains("Cannot push non-conditional edge"));
    assert!(f.fd.push_branch(&f.w.view(), b[0], 1, b[1]).unwrap_err().to_string().contains("Can only push branch into indirect jump"));
    f.fd.push_branch(&f.w.view(), b[0], 1, b[3]).unwrap();
    assert_eq!(f.fd.graph.ir.obank[cb].code(), OpCode::CpuiBranch);
    assert_eq!(f.fd.graph.ir.obank[cb].num_input(), 1);
    assert_eq!(f.fd.graph.blocks[b[0]].size_out(), 1);
    assert_eq!(f.fd.graph.blocks[b[3]].out_block(0), b[2], "the edge to b2 now leaves the indirect jump");
    let _ = ind;
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// Splitting, joining, splicing
// ------------------------------------------------------------------------------------------------

#[test]
fn splitting_a_node_duplicates_its_ops_for_one_in_edge() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -> {b1, b2} -> b3(MULTIEQUAL; add; RETURN)
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030)];
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_c, cv) = f.binop(b[0], 0x1000, OpCode::CpuiIntEqual, "r12", i1, i2);
    cbranch(&mut f, b[0], 0x1004, 0x1020, cv);
    let (_xa, xa) = f.binop(b[1], 0x1010, OpCode::CpuiIntAdd, "r4", i1, i2);
    let (_xb, xb) = f.binop(b[2], 0x1020, OpCode::CpuiIntSub, "r5", i1, i2);
    link(&mut f, b[0], b[1]);
    link(&mut f, b[0], b[2]);
    link(&mut f, b[1], b[3]);
    link(&mut f, b[2], b[3]);
    start(&mut f, b[0]);
    let (m, mv) = multi(&mut f, b[3], 0x1030, "r11", &[xa, xb]);
    let (add, _addv) = f.binop(b[3], 0x1034, OpCode::CpuiIntAdd, "r10", mv, i2);
    let rt = ret(&mut f, b[3], 0x1038);
    f.fd.structure_reset().unwrap();

    f.fd.node_split(&mut f.w.env(), b[3], 1).unwrap();
    // the new block takes the edge from b2 and has copies of the ops
    let g = f.fd.graph.bblocks();
    assert_eq!(f.fd.graph.blocks.graph_size(g), 5);
    let bprime = f.fd.graph.blocks[b[2]].out_block(0);
    assert_ne!(bprime, b[3]);
    assert!(f.fd.graph.blocks[bprime].is_duplicated());
    assert_eq!(f.fd.graph.blocks[b[3]].size_in(), 1);
    assert_eq!(f.fd.graph.blocks[b[3]].in_block(0), b[1]);
    assert_eq!(codes(&f, bprime), vec![OpCode::CpuiCopy, OpCode::CpuiIntAdd, OpCode::CpuiReturn]);
    // the original merge lost the split edge and is now a COPY of the other input
    assert_eq!(f.fd.graph.ir.obank[m].code(), OpCode::CpuiCopy);
    assert_eq!(inputs_of(&f, m), vec![Some(xa)]);
    // the clone of the merge copies the split edge's input, and the add reads the clone's output
    let cops = ops_of(&f, bprime);
    assert_eq!(inputs_of(&f, cops[0]), vec![Some(xb)]);
    let cout = f.fd.graph.ir.obank[cops[0]].output().unwrap();
    assert_eq!(f.fd.graph.ir.vbank[cout].addr(), reg(&toy, "r11"));
    let cadd = f.fd.graph.ir.obank[cops[1]].inputs().to_vec();
    assert_eq!(cadd[0], Some(cout));
    assert_eq!(cadd[1], Some(i2));
    // original ops are untouched, the constant of the RETURN was duplicated
    assert_eq!(f.fd.graph.ir.obank[add].input(0), Some(mv));
    let (rc, rcc) = (f.fd.graph.ir.obank[rt].input(0).unwrap(), f.fd.graph.ir.obank[cops[2]].input(0).unwrap());
    assert_ne!(rc, rcc);
    check_all(&f);
}

#[test]
fn a_node_that_cannot_be_split_is_refused() {
    let toy = toy();
    let mut f = fx(&toy);
    let d = diamond(&mut f);
    // a block with out flow
    assert!(f.fd.node_split(&mut f.w.env(), d.b[0], 0).unwrap_err().to_string().contains("nodesplit block with out flow"));
    // a branch that is not an unconditional BRANCH cannot be cloned
    let b5 = f.block(0x1060);
    let cond = f.constant(4, 1);
    cbranch(&mut f, b5, 0x1060, 0x1070, cond);
    link(&mut f, d.b[1], b5);
    link(&mut f, d.b[2], b5);
    f.fd.structure_reset().unwrap();
    let err = f.fd.node_split(&mut f.w.env(), b5, 1).unwrap_err();
    assert!(err.to_string().contains("Cannot duplicate 2-way or n-way branch in nodeplit"), "{err}");
}

#[test]
fn a_cloned_expression_is_inserted_before_an_op() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (e1, v1) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (e2, v2) = f.binop(bl, 0x1004, OpCode::CpuiIntMult, "r11", v1, i2);
    let (follow, _) = f.binop(bl, 0x1008, OpCode::CpuiIntSub, "r10", v2, i1);
    let mut cloner = CloneBlockOps::new();
    let res = cloner.clone_expression(&mut f.fd, &mut f.w.env(), &[e1, e2], follow).unwrap();
    assert_eq!(codes(&f, bl), vec![OpCode::CpuiIntAdd, OpCode::CpuiIntMult, OpCode::CpuiIntAdd, OpCode::CpuiIntMult, OpCode::CpuiIntSub]);
    let ops = ops_of(&f, bl);
    let (c1, c2) = (ops[2], ops[3]);
    assert_eq!(f.fd.graph.ir.vbank[res].def(), Some(c2));
    // the clone of the second op reads the output of the clone of the first
    let c1out = f.fd.graph.ir.obank[c1].output().unwrap();
    assert_eq!(f.fd.graph.ir.obank[c2].input(0), Some(c1out));
    assert_eq!(f.fd.graph.ir.obank[c2].input(1), Some(i2));
    // nothing to clone
    assert!(CloneBlockOps::new()
        .clone_expression(&mut f.fd, &mut f.w.env(), &[], follow)
        .unwrap_err()
        .to_string()
        .contains("No expression to clone"));
    // calls cannot be cloned
    let (callop, _) = call(&mut f, bl, 0x100c, 0x2000);
    let err = CloneBlockOps::new().clone_expression(&mut f.fd, &mut f.w.env(), &[callop], follow).unwrap_err();
    assert!(err.to_string().contains("Can't clone CALLs"), "{err}");
}

#[test]
fn joining_two_conditional_blocks_gives_a_block_with_both_exits() {
    let toy = toy();
    let mut f = fx(&toy);
    // b0 -> {b1, b2}; b1 -> {ea, eb}; b2 -> {ea, eb}
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030), f.block(0x1040)];
    for (a, c) in [(0, 1), (0, 2), (1, 3), (1, 4), (2, 3), (2, 4)] {
        link(&mut f, b[a], b[c]);
    }
    start(&mut f, b[0]);
    let at = f.code(0x1018);
    let n = f.fd.node_join_create_block(b[1], b[2], b[3], b[4], true, false, at).unwrap();
    assert!(f.fd.graph.blocks[n].is_joined());
    // the new block flows to both exits, and both blocks flow only into it
    let outs: Vec<BlockId> = (0..f.fd.graph.blocks[n].size_out()).map(|i| f.fd.graph.blocks[n].out_block(i)).collect();
    assert_eq!(outs.len(), 2);
    assert!(outs.contains(&b[3]) && outs.contains(&b[4]));
    for i in [1, 2] {
        assert_eq!(f.fd.graph.blocks[b[i]].size_out(), 1);
        assert_eq!(f.fd.graph.blocks[b[i]].out_block(0), n);
    }
    assert_eq!(f.fd.graph.blocks[b[3]].size_in(), 1);
    assert_eq!(f.fd.graph.blocks.get_start(n), at);
    check_all(&f);
}

#[test]
fn splicing_a_block_concatenates_its_only_successor() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1) = (f.block(0x1000), f.block(0x1010));
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (a, av) = f.binop(b0, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let br = branch(&mut f, b0, 0x1004, 0x1010);
    let (b, _) = f.binop(b1, 0x1010, OpCode::CpuiIntSub, "r11", av, i2);
    let rt = ret(&mut f, b1, 0x1014);
    f.fd.op_mark_start_basic(b);
    link(&mut f, b0, b1);
    start(&mut f, b0);
    f.fd.structure_reset().unwrap();
    f.fd.splice_block_basic(&f.w.view(), b0).unwrap();
    assert!(f.fd.graph.blocks.get(b1).is_none());
    assert!(is_gone(&f, br));
    assert_eq!(ops_of(&f, b0), vec![a, b, rt]);
    assert_eq!(f.fd.graph.ir.obank[b].flags() & of::STARTBASIC, 0, "the op no longer starts a block");
    for op in [a, b, rt] {
        assert_eq!(f.fd.graph.ir.obank[op].parent(), Some(b0));
    }
    let orders: Vec<u32> = [a, b, rt].iter().map(|&o| f.fd.graph.ir.obank[o].order()).collect();
    assert!(orders[0] < orders[1] && orders[1] < orders[2], "the order numbers follow the list");
    assert_eq!(f.fd.graph.blocks[b0].size_out(), 0);
    check_all(&f);
}

#[test]
fn blocks_that_cannot_be_spliced_are_refused() {
    let toy = toy();
    let mut f = fx(&toy);
    let d = diamond(&mut f);
    // b0 has two outputs; b1's only output b3 has two inputs
    for bl in [d.b[0], d.b[1]] {
        let err = f.fd.splice_block_basic(&f.w.view(), bl).unwrap_err();
        assert!(err.to_string().contains("Cannot splice basic blocks"));
    }
    // a successor that starts with a MULTIEQUAL
    let (b0, b1) = (f.block(0x2000), f.block(0x2010));
    let i1 = f.fd.find_varnode_input(4, &reg(&toy, "r1")).unwrap();
    multi(&mut f, b1, 0x2010, "r8", &[i1]);
    link(&mut f, b0, b1);
    let err = f.fd.splice_block_basic(&f.w.view(), b0).unwrap_err();
    assert!(err.to_string().contains("Splicing block with MULTIEQUAL"));
}

#[test]
fn an_empty_block_is_removed_from_a_two_by_two_flow() {
    let toy = toy();
    let mut f = fx(&toy);
    // p0, p1 -> mid -> s0, s1
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030), f.block(0x1040), f.block(0x1050)];
    for (a, c) in [(0, 1), (0, 2), (1, 3), (2, 3), (3, 4), (3, 5)] {
        link(&mut f, b[a], b[c]);
    }
    start(&mut f, b[0]);
    f.fd.remove_from_flow_split(b[3], false).unwrap();
    assert!(f.fd.graph.blocks.get(b[3]).is_none());
    assert_eq!((f.fd.graph.blocks[b[1]].out_block(0), f.fd.graph.blocks[b[2]].out_block(0)), (b[4], b[5]));
    // a block with ops is refused
    let (x0, x1) = (f.block(0x2000), f.block(0x2010));
    let i1 = f.input("r1");
    f.binop(x1, 0x2010, OpCode::CpuiCopy, "r4", i1, i1);
    link(&mut f, x0, x1);
    assert!(f.fd.remove_from_flow_split(x1, false).unwrap_err().to_string().contains("empty block"));
}

#[test]
fn switching_an_edge_resets_the_structure() {
    let toy = toy();
    let mut f = fx(&toy);
    let b = [f.block(0x1000), f.block(0x1010), f.block(0x1020)];
    link(&mut f, b[0], b[1]);
    start(&mut f, b[0]);
    f.fd.structure_reset().unwrap();
    assert!(f.fd.has_unreachable_blocks(), "b2 is a second root");
    f.fd.switch_edge(b[0], b[1], b[2]).unwrap();
    assert_eq!(f.fd.graph.blocks[b[0]].out_block(0), b[2]);
    assert!(f.fd.has_unreachable_blocks(), "now b1 is");
    f.fd.graph.blocks.remove_block(f.fd.graph.bblocks(), b[1]).unwrap();
    f.fd.structure_reset().unwrap();
    assert!(!f.fd.has_unreachable_blocks());
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// Forced gotos, flow overrides
// ------------------------------------------------------------------------------------------------

#[test]
fn a_forced_goto_marks_the_edge_between_two_instructions() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2) = (f.block(0x1000), f.block(0x1010), f.block(0x1020));
    let cond = f.constant(4, 1);
    cbranch(&mut f, b0, 0x1008, 0x1020, cond);
    branch(&mut f, b1, 0x1018, 0x1030);
    branch(&mut f, b2, 0x1028, 0x1030);
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    start(&mut f, b0);
    let (from, to) = (f.code(0x1008), f.code(0x1028));
    assert!(f.fd.force_goto(&from, &to).unwrap());
    assert!(f.fd.graph.blocks[b0].is_goto_out(1));
    assert!(!f.fd.graph.blocks[b0].is_goto_out(0));
    // no such edge
    let (from2, to2) = (f.code(0x1008), f.code(0x1018 + 0x100));
    assert!(!f.fd.force_goto(&from2, &to2).unwrap());
    // the overrides are applied together
    let (g1, g2) = (f.code(0x1008), f.code(0x1018));
    f.fd.override_mut().insert_force_goto(g1, g2);
    f.fd.apply_force_goto().unwrap();
    assert!(f.fd.graph.blocks[b0].is_goto_out(0));
}

#[test]
fn flow_overrides_rewrite_the_primary_branch_of_a_dead_instruction() {
    let toy = toy();
    let mut f = fx(&toy);
    let at = f.code(0x1000);
    let target = f.code(0x2000);
    let mk = |f: &mut Fx<'_>, opc: OpCode, addr: Address| {
        let op = f.fd.new_op(1, addr);
        f.fd.op_set_opcode(op, opc);
        let cref = f.fd.new_code_ref(&mut f.w.env(), &target).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, cref, 0).unwrap();
        op
    };
    // CALL -> BRANCH
    let call_op = mk(&mut f, OpCode::CpuiCall, at);
    f.fd.perform_pcode_override(&mut f.w.env(), at, &PcodeOverride::Branch).unwrap();
    assert_eq!(f.fd.graph.ir.obank[call_op].code(), OpCode::CpuiBranch);
    // BRANCH -> CALL, and with CALL_RETURN a RETURN follows
    let at2 = f.code(0x1100);
    let br = mk(&mut f, OpCode::CpuiBranch, at2);
    f.fd.perform_pcode_override(&mut f.w.env(), at2, &PcodeOverride::CallReturn).unwrap();
    assert_eq!(f.fd.graph.ir.obank[br].code(), OpCode::CpuiCall);
    let dead: Vec<OpId> = f.fd.ops_dead().collect();
    let last = *dead.last().unwrap();
    assert_eq!(f.fd.graph.ir.obank[last].code(), OpCode::CpuiReturn);
    // BRANCHIND -> RETURN
    let at3 = f.code(0x1200);
    let bi = mk(&mut f, OpCode::CpuiBranchind, at3);
    f.fd.perform_pcode_override(&mut f.w.env(), at3, &PcodeOverride::Return).unwrap();
    assert_eq!(f.fd.graph.ir.obank[bi].code(), OpCode::CpuiReturn);
    // a CBRANCH cannot be made a call, and nothing at an address with no ops can be overridden
    let at4 = f.code(0x1300);
    mk(&mut f, OpCode::CpuiCbranch, at4);
    let err = f.fd.perform_pcode_override(&mut f.w.env(), at4, &PcodeOverride::Call).unwrap_err();
    assert!(err.to_string().contains("Do not currently support CBRANCH overrides"));
    let nowhere = f.code(0x4000);
    let err = f.fd.perform_pcode_override(&mut f.w.env(), nowhere, &PcodeOverride::Branch).unwrap_err();
    assert!(err.to_string().contains("Could not apply BRANCH override"));
    check_all(&f);
}

#[test]
fn destination_overrides_give_a_call_or_callother_a_new_target() {
    let toy = toy();
    let mut f = fx(&toy);
    let target = f.code(0x2000);
    let new_dest = f.code(0x3000);
    let mk = |f: &mut Fx<'_>, opc: OpCode, addr: Address| {
        let op = f.fd.new_op(1, addr);
        f.fd.op_set_opcode(op, opc);
        let cref = f.fd.new_code_ref(&mut f.w.env(), &target).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, cref, 0).unwrap();
        op
    };
    let dest_of = |f: &Fx<'_>, op: OpId| {
        let vn = f.fd.graph.ir.obank[op].input(0).unwrap();
        f.fd.graph.ir.vbank[vn].addr()
    };
    // CALL -> CALL with a new destination
    let at = f.code(0x1000);
    let call_op = mk(&mut f, OpCode::CpuiCall, at);
    let ov = PcodeOverride::allocate_call_dest("call_call", new_dest).unwrap();
    f.fd.perform_pcode_override(&mut f.w.env(), at, &ov).unwrap();
    assert_eq!(f.fd.graph.ir.obank[call_op].code(), OpCode::CpuiCall);
    assert_eq!(dest_of(&f, call_op).offset, 0x3000);
    // CALLOTHER -> CALL, and CALLOTHER -> BRANCH
    let at2 = f.code(0x1100);
    let co = mk(&mut f, OpCode::CpuiCallother, at2);
    let ov = PcodeOverride::allocate_call_dest("callother_call", new_dest).unwrap();
    f.fd.perform_pcode_override(&mut f.w.env(), at2, &ov).unwrap();
    assert_eq!(f.fd.graph.ir.obank[co].code(), OpCode::CpuiCall);
    assert_eq!(dest_of(&f, co).offset, 0x3000);
    let at3 = f.code(0x1200);
    let co2 = mk(&mut f, OpCode::CpuiCallother, at3);
    let ov = PcodeOverride::allocate_call_dest("callother_branch", new_dest).unwrap();
    f.fd.perform_pcode_override(&mut f.w.env(), at3, &ov).unwrap();
    assert_eq!(f.fd.graph.ir.obank[co2].code(), OpCode::CpuiBranch);
    // a destination override of a CALLOTHER finds no CALL, and a CALL override finds no CALLOTHER
    let at4 = f.code(0x1300);
    mk(&mut f, OpCode::CpuiCall, at4);
    let ov = PcodeOverride::allocate_call_dest("callother_call", new_dest).unwrap();
    let err = f.fd.perform_pcode_override(&mut f.w.env(), at4, &ov).unwrap_err();
    assert!(err.to_string().contains("Could not apply CALLOTHER->CALL override"));
    // find_primary_branch finds a CALLOTHER only when asked
    let at5 = f.code(0x1400);
    mk(&mut f, OpCode::CpuiCallother, at5);
    assert!(f.fd.find_primary_branch(at5, false, false, true, false).is_some());
    assert!(f.fd.find_primary_branch(at5, true, true, false, true).is_none());
    check_all(&f);
}

// ------------------------------------------------------------------------------------------------
// Live injection, volatile memory, segment ops
// ------------------------------------------------------------------------------------------------

fn raw(opc: OpCode, out: Option<VarnodeData>, ins: &[VarnodeData], at: Address, i: u32) -> PcodeOpRaw {
    let mut op = PcodeOpRaw::new(OpBehavior::for_opcode(opc, None).unwrap());
    op.set_output(out);
    for v in ins {
        op.add_input(*v);
    }
    op.set_seq_num(at, i);
    op
}

fn konst(v: u64, size: u32) -> VarnodeData {
    VarnodeData::new(SpaceId::CONSTANT, v, size)
}

/// The two payloads of the toy: `d14_fixup` is `r12 = r1; u = r12 + 1`, `d14_bad` calls.
fn injects(name: &str, ctx: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
    let at = ctx.base_addr;
    let r12 = VarnodeData::new(REG, 0x70, 4);
    let r1 = VarnodeData::new(REG, 0x04, 4);
    match name {
        "d14_fixup" => Ok(vec![
            raw(OpCode::CpuiCopy, Some(r12), &[r1], at, 0),
            raw(OpCode::CpuiIntAdd, Some(VarnodeData::new(UNIQ, 0x100, 4)), &[r12, konst(1, 4)], at, 1),
        ]),
        "d14_bad" => Ok(vec![raw(OpCode::CpuiCall, None, &[VarnodeData::new(RAM, 0x4000, 1)], at, 0)]),
        _ => Err(crate::decompiler::core::error::CoreError::low(format!("Could not retrieve injection: {name}"))),
    }
}

fn param(e: &mut Enc, tag: ElementId, name: &str, size: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.close_element(tag).unwrap();
}

fn body(e: &mut Enc) {
    e.open_element(ELEM_BODY).unwrap();
    e.write_string(ATTRIB_CONTENT, "never read").unwrap();
    e.close_element(ELEM_BODY).unwrap();
}

fn callfixup(e: &mut Enc, name: &str, target: &str) {
    e.open_element(ELEM_CALLFIXUP).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.open_element(ELEM_TARGET).unwrap();
    e.write_string(ATTRIB_NAME, target).unwrap();
    e.close_element(ELEM_TARGET).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    body(e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_CALLFIXUP).unwrap();
}

/// The toy machine with two call-fixup payloads and a 16:16 segment op on `ram`.
fn injecting_toy() -> Toy {
    let mut t = build(false, false, |e| {
        spec(e);
        callfixup(e, "d14_fixup", "fixup_target");
        callfixup(e, "d14_bad", "bad_target");
    });
    t.injects = Some(injects);
    t.userops = &["segop"];
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROCESSOR_SPEC).unwrap();
    e.open_element(ELEM_SEGMENTOP).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_USEROP, "segop").unwrap();
    e.write_bool(ATTRIB_FARPOINTER, true).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    param(&mut e, ELEM_INPUT, "base", 2);
    param(&mut e, ELEM_INPUT, "inner", 2);
    param(&mut e, ELEM_OUTPUT, "res", 4);
    body(&mut e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_SEGMENTOP).unwrap();
    e.close_element(ELEM_PROCESSOR_SPEC).unwrap();
    t.pspec = e.into_inner();
    t
}

#[test]
fn a_call_fixup_payload_is_injected_in_front_of_an_op() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (anchor, _) = f.binop(bl, 0x1010, OpCode::CpuiIntAdd, "r11", i1, i2);
    let id = f.w.arch.inject_library().payload_id(InjectKind::CallFixup, "d14_fixup").unwrap();
    let at = f.code(0x1010);
    f.fd.do_live_inject(&mut f.w.env(), id, at, bl, Some(anchor)).unwrap();
    assert_eq!(codes(&f, bl), vec![OpCode::CpuiCopy, OpCode::CpuiIntAdd, OpCode::CpuiIntAdd]);
    let ops = ops_of(&f, bl);
    let (copy, add) = (ops[0], ops[1]);
    assert_eq!(f.fd.graph.ir.obank[copy].addr(), at);
    let (cout, cin) = (f.fd.graph.ir.obank[copy].output().unwrap(), f.fd.graph.ir.obank[copy].input(0).unwrap());
    assert_eq!(f.fd.graph.ir.vbank[cout].addr(), reg(&toy, "r12"));
    assert_eq!(f.fd.graph.ir.vbank[cin].addr(), reg(&toy, "r1"), "the injected input is storage of the register");
    assert!(f.fd.graph.ir.vbank[cin].is_free() && cin != i1, "a new varnode: heritage links it to the input later");
    // the add reads r12, a new varnode that heritage links to the copy's output later, and a constant
    let r12in = f.fd.graph.ir.obank[add].input(0).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[r12in].addr(), reg(&toy, "r12"));
    assert!(f.fd.graph.ir.vbank[r12in].is_free() && r12in != cout);
    let k = f.fd.graph.ir.obank[add].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[k].is_constant() && f.fd.graph.ir.vbank[k].offset() == 1);
    let out = f.fd.graph.ir.obank[add].output().unwrap();
    assert_eq!(f.fd.graph.ir.vbank[out].space(), UNIQ);
    check_all(&f);
    // at the end of a block, after what is there
    let bl2 = f.block(0x2000);
    f.fd.do_live_inject(&mut f.w.env(), id, at, bl2, None).unwrap();
    assert_eq!(codes(&f, bl2), vec![OpCode::CpuiCopy, OpCode::CpuiIntAdd]);
    check_all(&f);
}

#[test]
fn an_injection_that_branches_is_refused() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let id = f.w.arch.inject_library().payload_id(InjectKind::CallFixup, "d14_bad").unwrap();
    let at = f.code(0x1000);
    let err = f.fd.do_live_inject(&mut f.w.env(), id, at, bl, None).unwrap_err();
    assert!(err.to_string().contains("Illegal branching injection"), "{err}");
    assert!(f.fd.do_live_inject(&mut f.w.env(), 99, at, bl, None).is_err(), "no such payload");
}

#[test]
fn a_volatile_read_is_modelled_by_a_userop_that_defines_a_temporary() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i2 = f.input("r2");
    let vaddr = f.ram(0xf000);
    let vol = f.fd.new_varnode(&mut f.w.env(), 4, &vaddr, None).unwrap();
    let (reader, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", vol, i2);
    assert!(f.fd.replace_volatile(&mut f.w.env(), vol).unwrap());
    // CALLOTHER(read_volatile, &vaddr) before the reader, defining the temporary the reader now reads
    let ops = ops_of(&f, bl);
    assert_eq!(ops.len(), 2);
    let co = ops[0];
    assert_eq!(ops[1], reader);
    let o = &f.fd.graph.ir.obank[co];
    assert_eq!((o.code(), o.num_input()), (OpCode::CpuiCallother, 2));
    let id = f.w.arch.userops().op(BUILTIN_VOLATILE_READ).unwrap().index() as u64;
    assert_eq!(f.fd.graph.ir.vbank[o.input(0).unwrap()].offset(), id);
    let annot = o.input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[annot].is_annotation() && f.fd.graph.ir.vbank[annot].is_volatile());
    assert_eq!(f.fd.graph.ir.vbank[annot].addr(), vaddr);
    let tmp = o.output().unwrap();
    assert_eq!(f.fd.graph.ir.vbank[tmp].space(), UNIQ);
    assert_eq!(f.fd.graph.ir.obank[reader].input(0), Some(tmp));
    assert!(o.hold_output(), "the read value is kept even if nothing uses it");
    assert!(f.fd.graph.ir.vbank[vol].has_no_descend());
    check_all(&f);
    // an unread volatile is nothing to model
    let a10 = f.ram(0xf010);
    let unread = f.fd.new_varnode(&mut f.w.env(), 4, &a10, None).unwrap();
    assert!(!f.fd.replace_volatile(&mut f.w.env(), unread).unwrap());
    // one read twice cannot be
    let a20 = f.ram(0xf020);
    let twice = f.fd.new_varnode(&mut f.w.env(), 4, &a20, None).unwrap();
    let twice = f.fd.set_input_varnode(&mut f.w.env(), twice).unwrap(); // a free varnode has only one reader
    f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", twice, i2);
    f.binop(bl, 0x1008, OpCode::CpuiIntAdd, "r10", twice, i2);
    let err = f.fd.replace_volatile(&mut f.w.env(), twice).unwrap_err();
    assert!(err.to_string().contains("Volatile memory value used more than once"));
}

#[test]
fn a_volatile_write_is_modelled_by_a_userop_that_reads_a_temporary() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let vaddr = f.ram(0xf000);
    let defop = f.fd.new_op(2, f.code(0x1000));
    f.fd.op_set_opcode(defop, OpCode::CpuiIntAdd);
    let vol = f.fd.new_varnode_out(&mut f.w.env(), 4, &vaddr, defop).unwrap();
    f.fd.op_set_input(&mut f.w.env(), defop, i1, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), defop, i2, 1).unwrap();
    f.fd.op_insert_end(defop, bl).unwrap();
    assert!(f.fd.replace_volatile(&mut f.w.env(), vol).unwrap());
    // the add now writes a temporary, which the CALLOTHER after it takes as its last input
    let ops = ops_of(&f, bl);
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0], defop);
    let co = ops[1];
    let o = &f.fd.graph.ir.obank[co];
    assert_eq!((o.code(), o.num_input()), (OpCode::CpuiCallother, 3));
    let id = f.w.arch.userops().op(BUILTIN_VOLATILE_WRITE).unwrap().index() as u64;
    assert_eq!(f.fd.graph.ir.vbank[o.input(0).unwrap()].offset(), id);
    assert_eq!(f.fd.graph.ir.vbank[o.input(1).unwrap()].addr(), vaddr);
    let tmp = f.fd.graph.ir.obank[defop].output().unwrap();
    assert_eq!(o.input(2), Some(tmp));
    assert_eq!(f.fd.graph.ir.vbank[tmp].space(), UNIQ);
    assert!(f.fd.graph.ir.vbank[vol].is_free(), "the volatile varnode is no longer written");
    check_all(&f);
}

#[test]
fn a_segment_op_is_unified_with_its_base_and_near_pointer() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let near = f.input("r1");
    let base = f.constant(2, 0x10);
    let id = f.constant(4, 0); // the user op index of "segop"
    let at = f.code(0x1000);
    let op = f.fd.new_op(3, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCallother);
    f.fd.op_set_input(&mut f.w.env(), op, id, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, base, 1).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, near, 2).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    let (b, n) = f.fd.unify_segment_op(&mut f.w.env(), op, RAM).unwrap().unwrap();
    // a constant base is rebuilt at the size of the segment op's base, the pointer is shared
    let b = b.unwrap();
    assert_ne!(b, base);
    assert!(f.fd.graph.ir.vbank[b].is_constant() && f.fd.graph.ir.vbank[b].offset() == 0x10 && f.fd.graph.ir.vbank[b].size() == 2);
    assert_eq!(n, near);
    // another space has no segment op; another user op is not this one
    assert!(f.fd.unify_segment_op(&mut f.w.env(), op, REG).unwrap().is_none());
    let other = f.constant(4, 5);
    f.fd.op_set_input(&mut f.w.env(), op, other, 0).unwrap();
    assert!(f.fd.unify_segment_op(&mut f.w.env(), op, RAM).unwrap().is_none());
    check_all(&f);
}

#[test]
fn a_stack_reference_inside_a_segmented_space_is_segmented() {
    let toy = injecting_toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (anchor, _) = f.binop(bl, 0x1010, OpCode::CpuiIntAdd, "r12", i1, i2);
    let v = f.fd.op_stack_load(&mut f.w.env(), STACK, 8, 4, anchor, None, false).unwrap();
    // [ptr = sp + 8; seg = SEGMENTOP(space, 0, ptr); v = LOAD(seg); anchor]
    assert_eq!(codes(&f, bl), vec![OpCode::CpuiIntAdd, OpCode::CpuiSegmentop, OpCode::CpuiLoad, OpCode::CpuiIntAdd]);
    let ops = ops_of(&f, bl);
    let (add, seg, load) = (ops[0], ops[1], ops[2]);
    assert_eq!(f.fd.graph.ir.vbank[v].def(), Some(load));
    assert_eq!(f.fd.graph.ir.obank[seg].input(2), f.fd.graph.ir.obank[add].output());
    assert_eq!(f.fd.graph.ir.obank[load].input(1), f.fd.graph.ir.obank[seg].output());
    let b = f.fd.graph.ir.obank[seg].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[b].is_constant() && f.fd.graph.ir.vbank[b].size() == 2);
    check_all(&f);
}

#[test]
fn the_marker_flags_cloned_with_an_op_are_the_c_mask() {
    // pinned so that a change of the quirk documented in `clone_ops` is deliberate
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    f.fd.op_mark_non_printing(op);
    f.fd.op_mark_special_print(op);
    f.fd.op_mark_calculated_bool(op);
    f.fd.graph.ir.obank[op].set_additional_flag(oaf::IS_CPOOL_TRANSFORMED);
    let bprime = f.fd.graph.blocks.new_block_basic(f.fd.graph.bblocks()).unwrap();
    let mut cloner = CloneBlockOps::new();
    cloner.clone_block(&mut f.fd, &mut f.w.env(), bl, bprime, 0).unwrap();
    let clone = ops_of(&f, bprime)[0];
    let c = &f.fd.graph.ir.obank[clone];
    assert_eq!(c.flags() & (of::NONPRINTING | of::CALCULATED_BOOL), of::NONPRINTING | of::CALCULATED_BOOL);
    assert!(c.does_special_printing() && c.is_cpool_transformed());
    check_all(&f);
}
