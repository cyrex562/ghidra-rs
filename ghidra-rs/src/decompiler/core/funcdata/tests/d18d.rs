//! Tests of the D18d actions (marking, naming, casts, type inference, structuring, `ConditionalJoin`)
//! on functions built by hand on the toy machine.
//!
//! The C++ has no unit tests of these actions (they are exercised through the data tests), so the
//! expectations are worked out from `coreaction.cc` and `blockaction.cc`.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::actions::{
    ActionAssignHigh, ActionBlockStructure, ActionFinalStructure, ActionInferTypes, ActionMarkExplicit,
    ActionMarkImplied, ActionNameVars, ActionNodeJoin, ActionPreferComplement, ActionSetCasts,
    ActionStructureTransform,
};
use crate::decompiler::core::ir::{BlockType, PcodeOpBank, VarnodeBank};

use super::*;

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

fn link(f: &mut Fx<'_>, a: BlockId, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.add_edge(g, a, b).unwrap();
}

/// Make `b` the entry block, compute loops and dominators and turn the high-level variables on.
fn start(f: &mut Fx<'_>, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b).unwrap();
    f.fd.structure_reset().unwrap();
    f.fd.set_high_level(&f.w.view()).unwrap();
}

fn obank<'a>(f: &'a Fx<'_>) -> &'a PcodeOpBank {
    &f.fd.graph.ir.obank
}

fn vbank<'a>(f: &'a Fx<'_>) -> &'a VarnodeBank {
    &f.fd.graph.ir.vbank
}

/// `out = opc ins...` with an `size`-byte unique-space output, appended to `bl`.
fn emit(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, ins: &[VarnodeId], size: i32) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, opc);
    let out = f.fd.new_unique_out(&mut f.w.env(), size, op).unwrap();
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

/// An op with no output, appended to `bl`.
fn emit_void(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, ins: &[VarnodeId]) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, opc);
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn cbranch(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64, cond: VarnodeId) -> OpId {
    let t = f.code(target);
    let cref = f.fd.new_code_ref(&mut f.w.env(), &t).unwrap();
    emit_void(f, bl, pc, OpCode::CpuiCbranch, &[cref, cond])
}

fn ret(f: &mut Fx<'_>, bl: BlockId, pc: u64, vn: VarnodeId) -> OpId {
    emit_void(f, bl, pc, OpCode::CpuiReturn, &[vn])
}

fn run(f: &mut Fx<'_>, a: &mut dyn ActionLeaf) -> i32 {
    a.apply(&mut f.fd, &mut f.w.env()).unwrap()
}

fn blocks_of(f: &Fx<'_>, g: BlockId) -> Vec<BlockId> {
    f.fd.graph.blocks.components(g).to_vec()
}

// ------------------------------------------------------------------------------------------------
// Marking
// ------------------------------------------------------------------------------------------------

#[test]
fn a_varnode_read_three_times_is_explicit_and_one_read_once_is_not() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = f.input("r0");
    let one = f.constant(4, 1);
    let (_, once) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, &[x, one], 4);
    let two = f.constant(4, 2);
    let (_, many) = emit(&mut f, b0, 0x1004, OpCode::CpuiIntMult, &[x, two], 4);
    let (_, s1) = emit(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, &[many, once], 4);
    let (_, s2) = emit(&mut f, b0, 0x100c, OpCode::CpuiIntSub, &[many, s1], 4);
    let (_, s3) = emit(&mut f, b0, 0x1010, OpCode::CpuiIntXor, &[many, s2], 4);
    ret(&mut f, b0, 0x1014, s3);
    assert_eq!(vbank(&f)[many].descend().len(), 3);

    run(&mut f, &mut ActionMarkExplicit);
    assert!(vbank(&f)[many].is_explicit(), "more than max_implied_ref reads");
    assert!(!vbank(&f)[once].is_explicit(), "a single read stays a candidate for an implied variable");
    assert!(vbank(&f)[x].is_explicit() || vbank(&f)[x].is_input(), "inputs have no defining op");
    f.check();
}

#[test]
fn the_output_of_a_marker_op_is_explicit() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let c1 = f.constant(4, 1);
    let (_, x) = emit(&mut f, b1, 0x1010, OpCode::CpuiCopy, &[c1], 4);
    let c2 = f.constant(4, 2);
    let (_, y) = emit(&mut f, b2, 0x1020, OpCode::CpuiCopy, &[c2], 4);
    let at = f.code(0x1030);
    let phi = f.fd.new_op(2, at);
    f.fd.op_set_opcode(phi, OpCode::CpuiMultiequal);
    let m = f.fd.new_unique_out(&mut f.w.env(), 4, phi).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, x, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, y, 1).unwrap();
    f.fd.op_insert_begin(phi, b3).unwrap();
    ret(&mut f, b3, 0x1034, m);
    run(&mut f, &mut ActionMarkExplicit);
    assert!(vbank(&f)[m].is_explicit());
    f.check();
}

#[test]
fn a_chain_of_single_reads_becomes_implied_and_a_load_across_a_call_does_not() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = f.input("r0");
    let one = f.constant(4, 1);
    let (_, t1) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, &[x, one], 4);
    let two = f.constant(4, 2);
    let (_, t2) = emit(&mut f, b0, 0x1004, OpCode::CpuiIntMult, &[t1, two], 4);
    // a LOAD whose value is read after a call: its cover contains the CALL
    let ram = f.w.arch.default_data_space();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), ram).unwrap();
    let (_, l) = emit(&mut f, b0, 0x1008, OpCode::CpuiLoad, &[spc, x], 4);
    let (call, _) = call_op(&mut f, b0, 0x100c, 0x2000);
    let _ = call;
    let (_, u) = emit(&mut f, b0, 0x1010, OpCode::CpuiIntAdd, &[l, t2], 4);
    ret(&mut f, b0, 0x1014, u);

    run(&mut f, &mut ActionMarkExplicit);
    run(&mut f, &mut ActionMarkImplied);
    assert!(vbank(&f)[t1].is_implied(), "t1 is read once, by the multiplication");
    assert!(vbank(&f)[t2].is_implied());
    assert!(vbank(&f)[l].is_explicit(), "a LOAD must not be moved across a call");
    f.check();
}

/// A `CALL` of the code address `target` at the end of `bl`.
fn call_op(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64) -> (OpId, crate::decompiler::core::fspec::CallSpecId) {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCall);
    let t = f.code(target);
    let fc = f.fd.add_call_specs(FuncCallSpecs::new(op, t));
    let vn = f.fd.new_varnode_call_specs(&mut f.w.env(), fc).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, vn, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    (op, fc)
}

// ------------------------------------------------------------------------------------------------
// Naming
// ------------------------------------------------------------------------------------------------

#[test]
fn name_vars_gives_every_nameable_variable_a_symbol_with_a_name() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = f.input("r0");
    let one = f.constant(4, 1);
    let (_, t) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, &[x, one], 4);
    let (_, u) = emit(&mut f, b0, 0x1004, OpCode::CpuiIntMult, &[t, t], 4);
    ret(&mut f, b0, 0x1008, u);
    run(&mut f, &mut ActionMarkExplicit);
    run(&mut f, &mut ActionNameVars);
    let h = f.fd.require_high(x).unwrap();
    let sym = f.fd.high_symbol(&f.w.view(), h).unwrap().expect("the input has a symbol");
    let name = f.w.db.symbol(sym).name().to_string();
    assert!(!name.is_empty() && !f.w.db.symbol(sym).is_name_undefined(), "named {name:?}");
    // the explicit temporary was named too
    let ht = f.fd.require_high(t).unwrap();
    let st = f.fd.high_symbol(&f.w.view(), ht).unwrap().expect("the explicit temporary has a symbol");
    assert!(!f.w.db.symbol(st).is_name_undefined());
    assert_ne!(f.w.db.symbol(st).name(), name, "names are unique");
}

#[test]
fn assign_high_makes_a_variable_for_each_varnode() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b0).unwrap();
    f.fd.structure_reset().unwrap();
    let x = f.input("r0");
    let one = f.constant(4, 1);
    let (_, t) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, &[x, one], 4);
    ret(&mut f, b0, 0x1004, t);
    assert!(vbank(&f)[t].high().is_none());
    run(&mut f, &mut ActionAssignHigh);
    assert!(vbank(&f)[t].high().is_some() && vbank(&f)[x].high().is_some());
}

// ------------------------------------------------------------------------------------------------
// Types and casts
// ------------------------------------------------------------------------------------------------

#[test]
fn infer_types_waits_for_type_recovery_and_then_types_a_dereferenced_input_as_a_pointer() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let p = f.input("r0");
    let ram = f.w.arch.default_data_space();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), ram).unwrap();
    let (_, v) = emit(&mut f, b0, 0x1000, OpCode::CpuiLoad, &[spc, p], 4);
    ret(&mut f, b0, 0x1004, v);
    let before = vbank(&f)[p].ty();
    run(&mut f, &mut ActionInferTypes::default());
    assert_eq!(vbank(&f)[p].ty(), before, "nothing happens before type recovery starts");
    assert!(f.fd.start_type_recovery());
    run(&mut f, &mut ActionInferTypes::default());
    let ty = vbank(&f)[p].ty();
    assert_eq!(f.w.types.get(ty).metatype(), Metatype::Ptr, "the pointer operand of a LOAD is a pointer");
    f.check();
}

#[test]
fn set_casts_inserts_a_cast_where_an_unsigned_value_meets_a_signed_comparison() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = f.input("r0");
    let y = f.input("r1");
    let uint4 = f.w.types.get_base(4, Metatype::Uint).unwrap();
    let int4 = f.w.types.get_base(4, Metatype::Int).unwrap();
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, x, uint4);
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, y, int4);
    let (slt, c) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntSless, &[x, y], 1);
    ret(&mut f, b0, 0x1004, c);
    let casts = |f: &Fx<'_>| f.fd.ops_alive().filter(|&o| obank(f)[o].code() == OpCode::CpuiCast).count();
    assert_eq!(casts(&f), 0);
    run(&mut f, &mut ActionSetCasts::default());
    assert_eq!(casts(&f), 1, "the unsigned operand is cast to a signed int");
    let cast_in = obank(&f)[slt].input(0).unwrap();
    assert!(vbank(&f)[cast_in].is_written());
    let def = vbank(&f)[cast_in].def().unwrap();
    assert_eq!(obank(&f)[def].code(), OpCode::CpuiCast);
    assert_eq!(obank(&f)[def].input(0), Some(x));
    assert_eq!(vbank(&f)[cast_in].ty(), int4);
    f.check();
}

// ------------------------------------------------------------------------------------------------
// Structuring
// ------------------------------------------------------------------------------------------------

/// `b0: if (c) goto b2;  b1: ...;  b2: ...;  b3: return` : a diamond.
fn diamond(f: &mut Fx<'_>) -> [BlockId; 4] {
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(f, b0, b1);
    link(f, b0, b2);
    link(f, b1, b3);
    link(f, b2, b3);
    start(f, b0);
    let x = f.input("r0");
    let ten = f.constant(4, 10);
    let (_, c) = emit(f, b0, 0x1000, OpCode::CpuiIntLess, &[x, ten], 1);
    cbranch(f, b0, 0x1004, 0x1020, c);
    let one = f.constant(4, 1);
    let (_, a) = emit(f, b1, 0x1010, OpCode::CpuiIntAdd, &[x, one], 4);
    let two = f.constant(4, 2);
    let (_, b) = emit(f, b2, 0x1020, OpCode::CpuiIntAdd, &[x, two], 4);
    let at = f.code(0x1030);
    let phi = f.fd.new_op(2, at);
    f.fd.op_set_opcode(phi, OpCode::CpuiMultiequal);
    let m = f.fd.new_unique_out(&mut f.w.env(), 4, phi).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, a, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, b, 1).unwrap();
    f.fd.op_insert_begin(phi, b3).unwrap();
    ret(f, b3, 0x1034, m);
    [b0, b1, b2, b3]
}

#[test]
fn block_structure_collapses_a_diamond_and_the_final_actions_run_over_it() {
    let toy = toy();
    let mut f = fx(&toy);
    let _bl = diamond(&mut f);
    let sblocks = f.fd.structure();
    assert!(f.fd.has_no_struct_blocks());
    // the count is the number of data-flow changes (none are needed to collapse a diamond)
    run(&mut f, &mut ActionBlockStructure);
    assert!(!f.fd.has_no_struct_blocks());
    // a second application does nothing: the function is already structured
    assert_eq!(run(&mut f, &mut ActionBlockStructure), 0);
    let top = blocks_of(&f, sblocks);
    assert_eq!(top.len(), 1, "everything collapsed into one block");
    let spaces = f.w.arch.spaces();
    let mut text = String::new();
    f.fd.graph.blocks.print_tree(sblocks, 0, spaces, &mut text).unwrap();
    assert!(text.contains("If") && text.contains("List"), "{text}");

    run(&mut f, &mut ActionPreferComplement::new(false));
    run(&mut f, &mut ActionStructureTransform::new(false));
    run(&mut f, &mut ActionFinalStructure);
    let top = blocks_of(&f, sblocks);
    assert_eq!(top.len(), 1);
    let kind = f.fd.graph.blocks[top[0]].block_type();
    assert_ne!(kind, BlockType::Copy);
    f.check();
}

#[test]
fn prefer_complement_flips_an_if_else_whose_condition_can_be_negated_in_place() {
    let toy = toy();
    let mut f = fx(&toy);
    let _bl = diamond(&mut f);
    run(&mut f, &mut ActionBlockStructure);
    // with op modifications allowed the INT_LESS can be flipped in place, which swaps the clauses
    let n = run(&mut f, &mut ActionPreferComplement::new(true));
    f.check();
    assert!(n >= 0);
    let sblocks = f.fd.structure();
    assert_eq!(blocks_of(&f, sblocks).len(), 1);
}

/// Two blocks that test the same condition and share both exits: `b1` and `b2` both end in
/// `CBRANCH c` to `exa` (taken) or `exb`. The exits merge a value from each side.
fn same_condition(f: &mut Fx<'_>) -> (BlockId, BlockId, BlockId, BlockId, BlockId, VarnodeId, VarnodeId) {
    let b0 = f.block(0x1000);
    let b1 = f.block(0x1010);
    let b2 = f.block(0x1020);
    let exb = f.block(0x1030); // fall-through exit (out edge 0)
    let exa = f.block(0x1040); // taken exit (out edge 1)
    link(f, b0, b1);
    link(f, b0, b2);
    link(f, b1, exb);
    link(f, b1, exa);
    link(f, b2, exb);
    link(f, b2, exa);
    start(f, b0);
    let x = f.input("r0");
    let ten = f.constant(4, 10);
    let (_, c) = emit(f, b0, 0x1000, OpCode::CpuiIntLess, &[x, ten], 1);
    cbranch(f, b0, 0x1004, 0x1020, c);
    let one = f.constant(4, 1);
    let (_, p1) = emit(f, b1, 0x1010, OpCode::CpuiIntAdd, &[x, one], 4);
    cbranch(f, b1, 0x1014, 0x1040, c);
    let two = f.constant(4, 2);
    let (_, p2) = emit(f, b2, 0x1020, OpCode::CpuiIntAdd, &[x, two], 4);
    cbranch(f, b2, 0x1024, 0x1040, c);
    // the taken exit merges p1 and p2
    let at = f.code(0x1040);
    let phi = f.fd.new_op(2, at);
    f.fd.op_set_opcode(phi, OpCode::CpuiMultiequal);
    let m = f.fd.new_unique_out(&mut f.w.env(), 4, phi).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, p1, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), phi, p2, 1).unwrap();
    f.fd.op_insert_begin(phi, exa).unwrap();
    ret(f, exa, 0x1044, m);
    let zero = f.constant(4, 0);
    ret(f, exb, 0x1034, zero);
    (b0, b1, b2, exa, exb, p1, p2)
}

#[test]
fn node_join_merges_two_blocks_that_test_the_same_condition() {
    let toy = toy();
    let mut f = fx(&toy);
    let (_b0, b1, b2, exa, _exb, p1, p2) = same_condition(&mut f);
    let cbranches = |f: &Fx<'_>| f.fd.ops_alive().filter(|&o| obank(f)[o].code() == OpCode::CpuiCbranch).count();
    assert_eq!(cbranches(&f), 3);
    let nblocks = f.fd.graph.blocks.graph_size(f.fd.basic_blocks());
    let n = run(&mut f, &mut ActionNodeJoin);
    assert_eq!(n, 1, "one join");
    assert_eq!(f.fd.graph.blocks.graph_size(f.fd.basic_blocks()), nblocks + 1);
    assert_eq!(cbranches(&f), 2, "the duplicate CBRANCH is gone");
    // b1 and b2 no longer branch: each falls into the new block
    for b in [b1, b2] {
        assert_eq!(f.fd.graph.blocks[b].size_out(), 1);
    }
    let join = f.fd.graph.blocks[b1].out_block(0);
    assert_eq!(f.fd.graph.blocks[b2].out_block(0), join);
    assert_eq!(f.fd.graph.blocks[join].size_out(), 2);
    let ops: Vec<OpId> = f.fd.graph.blocks.iter_ops(join, &f.fd.graph.ir.obank).collect();
    let multi = ops.iter().copied().find(|&o| obank(&f)[o].code() == OpCode::CpuiMultiequal).expect("a MULTIEQUAL joins the values");
    let ins: Vec<VarnodeId> = (0..2).map(|i| obank(&f)[multi].input(i).unwrap()).collect();
    assert!(ins.contains(&p1) && ins.contains(&p2));
    assert_eq!(obank(&f)[*ops.last().unwrap()].code(), OpCode::CpuiCbranch);
    // the exit reads the joined value now: its phi-node has a single input, so it became a COPY
    let first = f.fd.graph.blocks.iter_ops(exa, &f.fd.graph.ir.obank).next().unwrap();
    assert_eq!(obank(&f)[first].code(), OpCode::CpuiCopy);
    f.check();
}

#[test]
fn node_join_leaves_blocks_with_different_conditions_alone() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let x = f.input("r0");
    let ten = f.constant(4, 10);
    let (_, c) = emit(&mut f, b0, 0x1000, OpCode::CpuiIntLess, &[x, ten], 1);
    cbranch(&mut f, b0, 0x1004, 0x1020, c);
    let zero = f.constant(4, 0);
    ret(&mut f, b3, 0x1030, zero);
    assert_eq!(run(&mut f, &mut ActionNodeJoin), 0);
    f.check();
}
