//! Tests of the leftover core actions (D18c): `ActionRestrictLocal`, `ActionSegmentize`,
//! `ActionLaneDivide`, `ActionDynamicMapping`, `ActionConstantPtr`, `ActionConditionalConst` and
//! `ActionConditionalExe` (with `ConditionalExecution`).
//!
//! The C++ has no unit tests of these actions (the data tests exercise them through the whole
//! decompiler, see `tests.rs`), so each test builds a function by hand on the toy machine (the
//! fixture of the rule tests) and states what the C++ prescribes. A positive test checks the new
//! shape, a negative test that the action returns 0 and changes nothing. The graph integrity is
//! verified after each action.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::fspec::tests::funcproto::{reg, spec, toy};
use crate::decompiler::core::fspec::tests::toy::{a, build, Enc, RAM, STACK};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::rules::fixture::{fx, fx_with, Fx};
use crate::decompiler::core::fspec::tests::funcproto::World;
use crate::decompiler::core::transform::LanedRegister;
use crate::decompiler::opcodes::op_code::OpCode::*;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;

use super::*;

fn run(f: &mut Fx<'_>, act: &mut dyn ActionLeaf) -> i32 {
    let n = act.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.fd.graph.ir.verify_integrity().unwrap();
    n
}

fn alive(f: &Fx<'_>, op: OpId) -> bool {
    f.fd.ops_alive().any(|o| o == op)
}

/// Make `start` the entry block, compute dominators, and build the heritage information list
/// (which `ActionConditionalConst` and `ActionConditionalExe` consult).
fn structure(f: &mut Fx<'_>, start: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, start).unwrap();
    f.fd.structure_reset().unwrap();
    f.fd.build_heritage_info_list(&f.w.view());
}

/// The function `bb0 -> (false: bb1, true: bb2)` where `bb0` (the fixture's block) ends in a
/// `CBRANCH` on `cond`.
fn diamond_head(f: &mut Fx<'_>, cond: VarnodeId) -> (BlockId, BlockId, BlockId) {
    let (b1, b2) = (f.block(), f.block());
    let b0 = f.bl;
    f.cbranch(b0, cond);
    f.link(b0, b1);
    f.link(b0, b2);
    (b0, b1, b2)
}

// ================================================================================================
// ActionConditionalConst
// ================================================================================================

/// `c = x <opc> #5; CBRANCH c`, `x` read once in each branch: returns `(x, reader in the false
/// branch, reader in the true branch)`.
fn const_compare(f: &mut Fx<'_>, opc: crate::decompiler::opcodes::op_code::OpCode) -> (VarnodeId, OpId, OpId) {
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(opc, 1, &[x, five]);
    let (b0, b1, b2) = diamond_head(f, c);
    let (k1, k2) = (f.c(4, 1), f.c(4, 2));
    let (r1, _) = f.op_in(b1, CpuiIntAdd, 4, &[x, k1]);
    let (r2, _) = f.op_in(b2, CpuiIntAdd, 4, &[x, k2]);
    structure(f, b0);
    (x, r1, r2)
}

#[test]
fn conditional_const_replaces_reads_of_the_compared_value_down_the_equal_branch() {
    let t = toy();
    let mut f = fx(&t);
    let (x, r1, r2) = const_compare(&mut f, CpuiIntEqual);
    assert_eq!(run(&mut f, &mut ActionConditionalConst::default()), 1);
    // equal: the true branch (out edge 1) knows x == 5; the false branch still reads x
    assert_eq!(f.ins(r1)[0], x);
    assert_eq!(f.konst(f.ins(r2)[0]), (4, 5));
}

#[test]
fn conditional_const_uses_the_false_branch_for_not_equal() {
    let t = toy();
    let mut f = fx(&t);
    let (x, r1, r2) = const_compare(&mut f, CpuiIntNotequal);
    assert_eq!(run(&mut f, &mut ActionConditionalConst::default()), 1);
    assert_eq!(f.konst(f.ins(r1)[0]), (4, 5));
    assert_eq!(f.ins(r2)[0], x);
}

#[test]
fn conditional_const_needs_a_second_reader_of_the_value() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(CpuiIntEqual, 1, &[x, five]);
    let (b0, _b1, b2) = diamond_head(&mut f, c);
    structure(&mut f, b0);
    let k = f.c(4, 2);
    // x has only the comparison as a reader until this op appears in the true branch, so the
    // comparison alone cannot be exploited; with the extra read it is
    let (r2, _) = f.op_in(b2, CpuiIntAdd, 4, &[x, k]);
    let before = f.snapshot(r2);
    // (the extra reader makes x read twice: apply with the reader present)
    assert_eq!(run(&mut f, &mut ActionConditionalConst::default()), 1);
    assert_ne!(f.snapshot(r2), before);
    // a second function: only the comparison reads x
    let mut g = fx(&t);
    let x = g.inp(4);
    let five = g.c(4, 5);
    let (_, c) = g.op(CpuiIntEqual, 1, &[x, five]);
    let (b0, _, _) = diamond_head(&mut g, c);
    structure(&mut g, b0);
    assert_eq!(run(&mut g, &mut ActionConditionalConst::default()), 0);
}

#[test]
fn conditional_const_knows_the_value_of_a_boolean_read_more_than_once() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, c) = f.op(CpuiIntLess, 1, &[x, y]);
    let (b0, b1, b2) = diamond_head(&mut f, c);
    let (z1, _) = f.op_in(b1, CpuiIntZext, 4, &[c]);
    let (z2, _) = f.op_in(b2, CpuiIntZext, 4, &[c]);
    structure(&mut f, b0);
    assert_eq!(run(&mut f, &mut ActionConditionalConst::default()), 2);
    assert_eq!(f.konst(f.ins(z1)[0]), (1, 0)); // false branch
    assert_eq!(f.konst(f.ins(z2)[0]), (1, 1)); // true branch
}

#[test]
fn conditional_const_pushes_the_constant_through_constant_foldable_ops() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(CpuiIntEqual, 1, &[x, five]);
    let (b0, b1, b2) = diamond_head(&mut f, c);
    // x + 1 is computed in the true branch's own block: the constant reaches the reader of the sum
    let one = f.c(4, 1);
    let (_, sum) = f.op_in(b2, CpuiIntAdd, 4, &[x, one]);
    let (user, _) = f.op_in(b2, CpuiIntXor, 4, &[sum, x]);
    let kk = f.c(4, 9);
    f.op_in(b1, CpuiIntAdd, 4, &[x, kk]);
    structure(&mut f, b0);
    assert!(run(&mut f, &mut ActionConditionalConst::default()) >= 2);
    // x itself became #5 in both ops of the true branch
    assert_eq!(f.konst(f.ins(user)[1]), (4, 5));
    let sum_op = f.def(f.ins(user)[0]);
    assert_eq!(f.konst(f.ins(sum_op)[0]), (4, 5));
}

// ================================================================================================
// ActionConditionalExe
// ================================================================================================

/// `bb0: c = x == #5; CBRANCH c -> (F bb1, T bb2); bb1, bb2 -> bb3; bb3: [ops] CBRANCH c2 -> (F bb4, T bb5)`.
struct Join {
    b: [BlockId; 6],
    cbranch3: OpId,
}

fn join(f: &mut Fx<'_>, same_condition: bool) -> Join {
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(CpuiIntEqual, 1, &[x, five]);
    let b0 = f.bl;
    let (b1, b2, b3, b4, b5) = (f.block(), f.block(), f.block(), f.block(), f.block());
    f.cbranch(b0, c);
    f.link(b0, b1);
    f.link(b0, b2);
    f.link(b1, b3);
    f.link(b2, b3);
    let c2 = if same_condition {
        c
    } else {
        let seven = f.c(4, 7);
        f.op_in(b3, CpuiIntLess, 1, &[x, seven]).1
    };
    let cbranch3 = f.cbranch(b3, c2);
    f.link(b3, b4);
    f.link(b3, b5);
    structure(f, b0);
    Join { b: [b0, b1, b2, b3, b4, b5], cbranch3 }
}

#[test]
fn conditional_exe_removes_a_repeated_test_of_the_same_condition() {
    let t = toy();
    let mut f = fx(&t);
    let j = join(&mut f, true);
    assert_eq!(run(&mut f, &mut ActionConditionalExe), 1);
    let blocks = &f.fd.graph.blocks;
    // the join block is gone; the false path leads to bb4 and the true path to bb5
    assert!(!alive(&f, j.cbranch3));
    assert_eq!(blocks[j.b[1]].out_block(0), j.b[4]);
    assert_eq!(blocks[j.b[2]].out_block(0), j.b[5]);
}

#[test]
fn conditional_exe_keeps_a_test_of_a_different_condition() {
    let t = toy();
    let mut f = fx(&t);
    let j = join(&mut f, false);
    assert_eq!(run(&mut f, &mut ActionConditionalExe), 0);
    assert!(alive(&f, j.cbranch3));
    assert_eq!(f.fd.graph.blocks[j.b[1]].out_block(0), j.b[3]);
}

#[test]
fn conditional_exe_keeps_a_join_that_does_something_else() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(CpuiIntEqual, 1, &[x, five]);
    let b0 = f.bl;
    let (b1, b2, b3, b4, b5) = (f.block(), f.block(), f.block(), f.block(), f.block());
    f.cbranch(b0, c);
    f.link(b0, b1);
    f.link(b0, b2);
    f.link(b1, b3);
    f.link(b2, b3);
    // a STORE in the join block cannot be moved out of it
    let (sp, ptr) = (f.c(4, 3), f.inp(4));
    let st = f.op_in(b3, CpuiStore, 0, &[sp, ptr, x]).0;
    f.cbranch(b3, c);
    f.link(b3, b4);
    f.link(b3, b5);
    structure(&mut f, b0);
    assert_eq!(run(&mut f, &mut ActionConditionalExe), 0);
    assert!(alive(&f, st));
}

#[test]
fn conditional_exe_routes_the_join_multiequal_to_the_reads_behind_it() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (_, c) = f.op(CpuiIntEqual, 1, &[x, five]);
    let b0 = f.bl;
    let (b1, b2, b3, b4, b5) = (f.block(), f.block(), f.block(), f.block(), f.block());
    f.cbranch(b0, c);
    f.link(b0, b1);
    f.link(b0, b2);
    f.link(b1, b3);
    f.link(b2, b3);
    let (p, q) = (f.inp(4), f.inp(4));
    let (m, mout) = f.multi(b3, 4, &[p, q]); // p arrives from the false path, q from the true path
    f.cbranch(b3, c);
    f.link(b3, b4);
    f.link(b3, b5);
    let k = f.c(4, 1);
    let (r4, _) = f.op_in(b4, CpuiIntXor, 4, &[mout, k]);
    let (r5, _) = f.op_in(b5, CpuiIntXor, 4, &[mout, k]);
    structure(&mut f, b0);
    assert_eq!(run(&mut f, &mut ActionConditionalExe), 1);
    assert!(!alive(&f, m));
    assert_eq!(f.ins(r4)[0], p, "bb4 is only reached from the false path");
    assert_eq!(f.ins(r5)[0], q, "bb5 is only reached from the true path");
}

// ================================================================================================
// ActionLaneDivide
// ================================================================================================

#[test]
fn lane_divide_splits_a_vector_operation_into_lanes() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.set_laned_registers(vec![LanedRegister::parse_sizes(8, "2,4").unwrap()]);
    let (va, vb) = (f.inp(8), f.inp(8));
    let (xor, x) = f.op(CpuiIntXor, 8, &[va, vb]);
    let k0 = f.c(4, 0);
    let (lo_op, lo) = f.op(CpuiSubpiece, 4, &[x, k0]);
    let k4 = f.c(4, 4);
    let (hi_op, hi) = f.op(CpuiSubpiece, 4, &[x, k4]);
    f.user(lo);
    f.user(hi);
    assert_eq!(run(&mut f, &mut ActionLaneDivide), 1);
    assert!(!alive(&f, xor));
    // each half is now read from its own 4-byte XOR
    for op in [lo_op, hi_op] {
        assert_eq!(f.code(op), CpuiCopy);
        let new_xor = f.def(f.ins(op)[0]);
        assert_eq!(f.code(new_xor), CpuiIntXor);
        assert_eq!(f.size(f.out(new_xor)), 4);
    }
}

#[test]
fn lane_divide_does_nothing_without_a_laned_register() {
    let t = toy();
    let mut f = fx(&t); // the toy architecture has no laned registers
    let (va, vb) = (f.inp(8), f.inp(8));
    let (xor, x) = f.op(CpuiIntXor, 8, &[va, vb]);
    let k4 = f.c(4, 4);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[x, k4]);
    f.user(hi);
    assert_eq!(run(&mut f, &mut ActionLaneDivide), 0);
    assert!(alive(&f, xor));
}

#[test]
fn lane_divide_gives_up_when_the_flow_cannot_be_divided() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.set_laned_registers(vec![LanedRegister::parse_sizes(8, "4").unwrap()]);
    let (va, vb) = (f.inp(8), f.inp(8));
    // an 8-byte multiplication has no lane form
    let (mul, x) = f.op(CpuiIntMult, 8, &[va, vb]);
    let k4 = f.c(4, 4);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[x, k4]);
    f.user(hi);
    assert_eq!(run(&mut f, &mut ActionLaneDivide), 0);
    assert!(alive(&f, mul));
}

// ================================================================================================
// ActionSegmentize
// ================================================================================================

fn segment_param(e: &mut Enc, tag: ElementId, name: &str, size: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.close_element(tag).unwrap();
}

/// The toy machine with a 16:16 segment op named `segop` (user op 0) on `ram`.
fn segmented_toy() -> crate::decompiler::core::fspec::tests::toy::Toy {
    let mut t = build(false, false, spec);
    t.userops = &["segop"];
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROCESSOR_SPEC).unwrap();
    e.open_element(ELEM_SEGMENTOP).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_USEROP, "segop").unwrap();
    e.write_bool(ATTRIB_FARPOINTER, true).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    segment_param(&mut e, ELEM_INPUT, "base", 2);
    segment_param(&mut e, ELEM_INPUT, "inner", 2);
    segment_param(&mut e, ELEM_OUTPUT, "res", 4);
    e.open_element(ELEM_BODY).unwrap();
    e.write_string(ATTRIB_CONTENT, "never read").unwrap();
    e.close_element(ELEM_BODY).unwrap();
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_SEGMENTOP).unwrap();
    e.close_element(ELEM_PROCESSOR_SPEC).unwrap();
    t.pspec = e.into_inner();
    t
}

#[test]
fn segmentize_turns_the_segment_userop_into_segmentop() {
    let t = segmented_toy();
    let mut f = fx_with(World::new(&t));
    let (base, inner) = (f.inp(2), f.inp(2));
    let id = f.c(4, 0); // user op 0
    let (op, _) = f.op(CpuiCallother, 4, &[id, base, inner]);
    let mut act = ActionSegmentize::default();
    assert_eq!(run(&mut f, &mut act), 1);
    assert_eq!(f.code(op), CpuiSegmentop);
    let ins = f.ins(op);
    assert_eq!(ins.len(), 3);
    assert_eq!(f.fd.graph.ir.vbank[ins[0]].space_from_const(), RAM);
    assert_eq!((ins[1], ins[2]), (base, inner));
    // it is done once per function
    let (op2, _) = f.op(CpuiCallother, 4, &[id, base, inner]);
    assert_eq!(run(&mut f, &mut act), 0);
    assert_eq!(f.code(op2), CpuiCallother);
}

#[test]
fn segmentize_sizes_constant_operands_for_the_segment_op() {
    let t = segmented_toy();
    let mut f = fx_with(World::new(&t));
    let id = f.c(4, 0);
    let (base, inner) = (f.c(4, 0x10), f.c(4, 0x20)); // the user op sees the sizes the script declares: 2 bytes
    let (op, _) = f.op(CpuiCallother, 4, &[id, base, inner]);
    assert_eq!(run(&mut f, &mut ActionSegmentize::default()), 1);
    let ins = f.ins(op);
    assert_eq!((f.konst(ins[1]), f.konst(ins[2])), ((2, 0x10), (2, 0x20)));
}

#[test]
fn segmentize_rejects_a_segment_op_in_the_wrong_form_and_ignores_other_userops() {
    let t = segmented_toy();
    let mut f = fx_with(World::new(&t));
    let (base, inner) = (f.inp(2), f.inp(2));
    let other = f.c(4, 7); // another user op: left alone
    let (keep, _) = f.op(CpuiCallother, 4, &[other, base, inner]);
    assert_eq!(run(&mut f, &mut ActionSegmentize::default()), 0);
    assert_eq!(f.code(keep), CpuiCallother);
    // the segment op with the wrong number of inputs
    let mut f = fx_with(World::new(&t));
    let id = f.c(4, 0);
    let only = f.inp(2);
    f.op(CpuiCallother, 4, &[id, only]);
    let err = ActionSegmentize::default().apply(&mut f.fd, &mut f.w.env()).unwrap_err();
    assert!(err.to_string().contains("Segment op in wrong form"), "{err}");
}

#[test]
fn segmentize_does_nothing_on_a_machine_without_segment_ops() {
    let t = toy();
    let mut f = fx(&t);
    let id = f.c(4, 0);
    let (b, i) = (f.inp(2), f.inp(2));
    let (op, _) = f.op(CpuiCallother, 4, &[id, b, i]);
    assert_eq!(run(&mut f, &mut ActionSegmentize::default()), 0);
    assert_eq!(f.code(op), CpuiCallother);
}

// ================================================================================================
// ActionRestrictLocal
// ================================================================================================

#[test]
fn restrict_local_takes_the_storage_of_saved_registers_out_of_the_local_variables() {
    let t = toy();
    let mut f = fx(&t);
    let m = f.w.model("__model1");
    f.fd.set_model(&mut f.w.env(), Some(m)).unwrap();
    // the toy model keeps `sp` unaffected: the input `sp` is flagged unaffected and a COPY of it
    // saves it in the frame
    let sp = f.fd.new_varnode(&mut f.w.env(), 4, &reg(&t, "sp"), None).unwrap();
    let sp = f.fd.set_input_varnode(&mut f.w.env(), sp).unwrap();
    assert!(f.fd.graph.ir.vbank[sp].is_unaffected(), "an input the model leaves unaffected is flagged so");
    let saved = a(STACK, 0x10);
    let at = f.next_addr();
    let copy = f.fd.new_op(1, at);
    f.fd.op_set_opcode(copy, CpuiCopy);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &saved, copy).unwrap();
    f.fd.op_set_input(&mut f.w.env(), copy, sp, 0).unwrap();
    f.fd.op_insert_end(copy, f.bl).unwrap();
    let scope = f.fd.scope_local().unwrap();
    assert!(f.w.db.scope(scope).range_tree().in_range(&saved, 1), "the frame covers the slot to begin with");
    assert_eq!(run(&mut f, &mut ActionRestrictLocal), 0);
    assert!(!f.w.db.scope(scope).range_tree().in_range(&saved, 1), "the saved slot is no longer a local variable");
    assert!(f.w.db.scope(scope).range_tree().in_range(&a(STACK, 0x20), 1), "the rest of the frame stays");
}

#[test]
fn restrict_local_ignores_registers_that_are_not_unaffected_inputs() {
    let t = toy();
    let mut f = fx(&t);
    let m = f.w.model("__model1");
    f.fd.set_model(&mut f.w.env(), Some(m)).unwrap();
    // `r1` is neither unaffected nor saved by the model
    let sp = f.fd.new_varnode(&mut f.w.env(), 4, &reg(&t, "r1"), None).unwrap();
    let sp = f.fd.set_input_varnode(&mut f.w.env(), sp).unwrap();
    let saved = a(STACK, 0x10);
    let at = f.next_addr();
    let copy = f.fd.new_op(1, at);
    f.fd.op_set_opcode(copy, CpuiCopy);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &saved, copy).unwrap();
    f.fd.op_set_input(&mut f.w.env(), copy, sp, 0).unwrap();
    f.fd.op_insert_end(copy, f.bl).unwrap();
    let scope = f.fd.scope_local().unwrap();
    assert_eq!(run(&mut f, &mut ActionRestrictLocal), 0);
    assert!(f.w.db.scope(scope).range_tree().in_range(&saved, 1));
}

// ================================================================================================
// ActionDynamicMapping, ActionDynamicSymbols
// ================================================================================================

#[test]
fn dynamic_actions_do_nothing_without_dynamic_symbols() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let k = f.c(4, 1);
    f.op(CpuiIntAdd, 4, &[x, k]);
    assert_eq!(run(&mut f, &mut ActionDynamicMapping), 0);
    assert_eq!(run(&mut f, &mut ActionDynamicSymbols), 0);
}

// ================================================================================================
// ActionConstantPtr
// ================================================================================================

/// The toy machine whose `ram` is a space constants may be pointers into: `0x1000..=0xffff`.
fn pointer_toy() -> crate::decompiler::core::fspec::tests::toy::Toy {
    build(false, false, |e| {
        spec(e);
        e.open_element(ELEM_INFERPTRBOUNDS).unwrap();
        e.open_element(ELEM_RANGE).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_unsigned_integer(ATTRIB_FIRST, 0x1000).unwrap();
        e.write_unsigned_integer(ATTRIB_LAST, 0xffff).unwrap();
        e.close_element(ELEM_RANGE).unwrap();
        e.close_element(ELEM_INFERPTRBOUNDS).unwrap();
    })
}

/// A global symbol at `ram[0x1234]` and `STORE(ram, ptr, #0x1234)`'s constant: returns the store.
fn pointer_function(f: &mut Fx<'_>, with_symbol: bool) -> (OpId, VarnodeId) {
    if with_symbol {
        let glb = f.w.db.global_scope().unwrap();
        let int4 = f.w.t("int4");
        f.w.db.add_symbol_at(glb, "g_value", int4, &a(RAM, 0x1234), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
    }
    let ptr = f.inp(4);
    let spc = f.c(4, 3);
    let c = f.c(4, 0x1234);
    let op = f.op_noout(CpuiStore, &[spc, ptr, c]);
    (op, c)
}

#[test]
fn constant_ptr_waits_for_type_recovery() {
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    let (store, c) = pointer_function(&mut f, true);
    assert_eq!(run(&mut f, &mut ActionConstantPtr::default()), 0);
    assert_eq!(f.ins(store)[2], c);
}

#[test]
fn constant_ptr_turns_a_stored_address_constant_into_a_symbol_reference() {
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    let (store, c) = pointer_function(&mut f, true);
    f.fd.start_type_recovery();
    let mut act = ActionConstantPtr::default();
    assert_eq!(run(&mut f, &mut act), 1);
    // the stored value is now PTRSUB(spacebase, offset) rather than the plain constant
    let v = f.ins(store)[2];
    assert_ne!(v, c);
    let def = f.def(v);
    assert_eq!(f.code(def), CpuiPtrsub);
}

#[test]
fn constant_ptr_needs_a_symbol_at_the_address() {
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    let (store, c) = pointer_function(&mut f, false);
    f.fd.start_type_recovery();
    assert_eq!(run(&mut f, &mut ActionConstantPtr::default()), 0);
    assert_eq!(f.ins(store)[2], c);
    assert!(f.fd.graph.ir.vbank[c].get_symbol_check() != 0, "the constant is not tried again");
}

#[test]
fn constant_ptr_ignores_constants_that_look_like_masks_and_values_out_of_range() {
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    let glb = f.w.db.global_scope().unwrap();
    let int4 = f.w.t("int4");
    f.w.db.add_symbol_at(glb, "g_mask", int4, &a(RAM, 0x1fff), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
    f.w.db.add_symbol_at(glb, "g_far", int4, &a(RAM, 0x20000), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
    let ptr = f.inp(4);
    let spc = f.c(4, 3);
    let (mask, far) = (f.c(4, 0x1fff), f.c(4, 0x20000)); // a mask (two bit transitions); beyond the bound
    let s1 = f.op_noout(CpuiStore, &[spc, ptr, mask]);
    let spc2 = f.c(4, 3);
    let s2 = f.op_noout(CpuiStore, &[spc2, ptr, far]);
    f.fd.start_type_recovery();
    assert_eq!(run(&mut f, &mut ActionConstantPtr::default()), 0);
    assert_eq!((f.ins(s1)[2], f.ins(s2)[2]), (mask, far));
}

#[test]
fn constant_ptr_makes_at_most_four_passes() {
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    let (_, _) = pointer_function(&mut f, false);
    f.fd.start_type_recovery();
    let mut act = ActionConstantPtr::default();
    for _ in 0..6 {
        run(&mut f, &mut act);
    }
    assert_eq!(act.localcount, 4);
    act.reset(&mut f.fd, &mut f.w.env()).unwrap();
    assert_eq!(act.localcount, 0);
}

#[test]
fn constant_ptr_infers_pointers_from_comparisons_only_when_the_architecture_option_is_on() {
    for infer in [true, false] {
        let t = pointer_toy();
        let mut f = fx_with(World::new(&t));
        let glb = f.w.db.global_scope().unwrap();
        let int4 = f.w.t("int4");
        f.w.db.add_symbol_at(glb, "g_value", int4, &a(RAM, 0x1234), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
        let ptr = f.inp(4);
        let c = f.c(4, 0x1234);
        let (cmp, _) = f.op(CpuiIntEqual, 1, &[ptr, c]);
        f.fd.start_type_recovery();
        f.w.arch.set_infer_pointers(infer);
        let n = run(&mut f, &mut ActionConstantPtr::default());
        assert_eq!(n, i32::from(infer), "infer_pointers = {infer}");
        assert_eq!(f.ins(cmp)[1] != c, infer);
    }
}

// ================================================================================================
// Release (12.2) behavior: lane default, symbol-check retest, extended zero
// ================================================================================================

#[test]
fn lane_divide_default_lane_must_be_an_allowed_size() {
    let t = toy();
    let mut f = fx(&t);
    // only 2 byte lanes are allowed: the default pointer-size lane (4 or 8 bytes) is not tried
    f.fd.set_laned_registers(vec![LanedRegister::parse_sizes(8, "2").unwrap()]);
    let (va, vb) = (f.inp(8), f.inp(8));
    let (xor, x) = f.op(CpuiIntXor, 8, &[va, vb]);
    let k4 = f.c(4, 4);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[x, k4]);
    f.user(hi);
    assert_eq!(run(&mut f, &mut ActionLaneDivide), 0);
    assert!(alive(&f, xor));
}

#[test]
fn constant_ptr_retests_a_constant_that_missed_by_an_offset_once_it_is_a_pointer() {
    use crate::decompiler::core::ir::addl_flags::{SYMCHECK_COMPLETE, SYMCHECK_INCOMPLETE};
    let t = pointer_toy();
    let mut f = fx_with(World::new(&t));
    // a 16 byte array at 0x1230: the constant 0x1234 is inside it, not at its start
    let glb = f.w.db.global_scope().unwrap();
    let int4 = f.w.t("int4");
    let arr = f.w.types.get_type_array(4, int4).unwrap();
    f.w.db.add_symbol_at(glb, "g_arr", arr, &a(RAM, 0x1230), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
    let (store, c) = pointer_function(&mut f, false);
    f.fd.start_type_recovery();
    let mut act = ActionConstantPtr::default();
    assert_eq!(run(&mut f, &mut act), 0, "a plain constant needs an exact hit");
    assert_eq!(f.fd.graph.ir.vbank[c].get_symbol_check(), SYMCHECK_INCOMPLETE);
    assert_eq!(run(&mut f, &mut act), 0, "not tried again while it is no pointer");
    assert_eq!(f.fd.graph.ir.vbank[c].get_symbol_check(), SYMCHECK_INCOMPLETE);
    assert_eq!(f.ins(store)[2], c);
    // once the constant has a pointer data-type, an offset into the symbol is enough
    let ptr = f.w.types.get_type_pointer(4, int4, 1).unwrap();
    f.fd.graph.ir.vbank[c].update_type(ptr);
    assert_eq!(run(&mut f, &mut act), 1);
    let v = f.ins(store)[2];
    assert_ne!(v, c);
    // the symbol's own address plus the offset into it: PTRSUB(spacebase, #0x1230) + #4
    let add = f.def(v);
    assert_eq!(f.code(add), CpuiIntAdd);
    let base = f.ins(add)[0];
    assert_eq!(f.code(f.def(base)), CpuiPtrsub);
    assert_eq!(f.fd.graph.ir.vbank[c].get_symbol_check(), SYMCHECK_COMPLETE);
}

#[test]
fn var_props_simplifies_the_readers_of_a_zero_extended_past_the_constant_size() {
    let t = toy();
    let mut f = fx(&t);
    let z = f.c(8, 0);
    let (_, big) = f.op(CpuiIntZext, 16, &[z]);
    let other = f.inp(16);
    let (add, sum) = f.op(CpuiIntAdd, 16, &[big, other]);
    let k4 = f.c(4, 4);
    let (shift, sh) = f.op(CpuiIntLeft, 16, &[big, k4]);
    let (mult, prod) = f.op(CpuiIntMult, 16, &[other, big]);
    f.user(sum);
    f.user(sh);
    f.user(prod);
    f.fd.graph.ir.vbank[big].set_consume(0); // no bit of it is read
    assert!(run(&mut f, &mut ActionVarnodeProps) >= 3);
    // x + 0 is a copy of x; 0 << k is a copy of the zero; x * 0 is a copy of the zero
    assert_eq!((f.code(add), f.ins(add)), (CpuiCopy, vec![other]));
    assert_eq!((f.code(shift), f.ins(shift)), (CpuiCopy, vec![big]));
    assert_eq!((f.code(mult), f.ins(mult)), (CpuiCopy, vec![big]));
}
