//! Tests of merging (DM) on functions built by hand on the toy machine.
//!
//! The C++ has no unit tests of `Merge` (it is exercised through the whole decompiler), so the
//! expectations are worked out from `merge.cc`. Most functions are written directly in SSA form
//! with unique-space temporaries, so the covers are known: a varnode is live from its definition
//! to its last read. Every test that merges also runs `verify_high_covers`, which fails if a
//! variable ended up with two members whose covers intersect and that are not `COPY` shadows.

use crate::decompiler::core::ir::{GraphView, HighId, OpBlocks, PcodeOpBank, VarnodeBank};

use super::*;

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

fn link(f: &mut Fx<'_>, a: BlockId, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.add_edge(g, a, b).unwrap();
}

/// Make `b` the entry block and compute loops and dominators (`structureReset`), and turn the
/// high-level variables on.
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

/// `out = opc ins...` with a 4-byte unique-space output, appended to `bl`.
fn uop(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, opc);
    let out = f.fd.new_unique_out(&mut f.w.env(), 4, op).unwrap();
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

/// `out = COPY #val`.
fn uconst(f: &mut Fx<'_>, bl: BlockId, pc: u64, val: u64) -> (OpId, VarnodeId) {
    let c = f.constant(4, val);
    uop(f, bl, pc, OpCode::CpuiCopy, &[c])
}

/// `out = MULTIEQUAL ins...`, at the start of `bl`.
fn phi(f: &mut Fx<'_>, bl: BlockId, pc: u64, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, OpCode::CpuiMultiequal);
    let out = f.fd.new_unique_out(&mut f.w.env(), 4, op).unwrap();
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_begin(op, bl).unwrap();
    (op, out)
}

fn emit_return(f: &mut Fx<'_>, bl: BlockId, pc: u64) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiReturn);
    let zero = f.constant(4, 0);
    f.fd.op_set_input(&mut f.w.env(), op, zero, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn high(f: &Fx<'_>, vn: VarnodeId) -> HighId {
    f.fd.require_high(vn).unwrap()
}

fn same_high(f: &Fx<'_>, a: VarnodeId, b: VarnodeId) -> bool {
    high(f, a) == high(f, b)
}

/// The alive `COPY` ops that read `vn`.
fn copies_of(f: &Fx<'_>, vn: VarnodeId) -> Vec<OpId> {
    f.fd.ops_alive().filter(|&o| obank(f)[o].code() == OpCode::CpuiCopy && obank(f)[o].input(0) == Some(vn)).collect()
}

fn all_copies(f: &Fx<'_>) -> usize {
    f.fd.ops_alive().filter(|&o| obank(f)[o].code() == OpCode::CpuiCopy).count()
}

fn check(f: &mut Fx<'_>) {
    f.check();
    f.fd.verify_high_covers().unwrap();
}

/// A `CALL` whose call spec uses the model `__model1`.
fn model_call(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64) -> OpId {
    let (op, fc) = call(f, bl, pc, target);
    let model = f.w.model("__model1");
    f.fd.call_spec_mut(fc).unwrap().proto_mut().set_model(Some(model), &f.w.arch);
    op
}

// ------------------------------------------------------------------------------------------------
// Forced merges: MULTIEQUAL
// ------------------------------------------------------------------------------------------------

#[test]
fn the_inputs_and_output_of_a_multiequal_become_one_variable() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let (_, x) = uconst(&mut f, b1, 0x1010, 1);
    let (_, y) = uconst(&mut f, b2, 0x1020, 2);
    let (_, m) = phi(&mut f, b3, 0x1030, &[x, y]);
    let c = f.constant(4, 7);
    uop(&mut f, b3, 0x1034, OpCode::CpuiIntAdd, &[m, c]);
    assert!(!same_high(&f, x, m) && !same_high(&f, y, m) && !same_high(&f, x, y));

    f.fd.merge_marker(&mut f.w.env()).unwrap();
    assert!(same_high(&f, x, m) && same_high(&f, y, m));
    assert_eq!(high(&f, m), high(&f, x));
    assert!(f.fd.merge_state().copy_trims().is_empty(), "the covers do not intersect: nothing is trimmed");
    assert_eq!(all_copies(&f), 2, "no COPY was added");
    check(&mut f);
    // the three varnodes are the members of one variable
    assert_eq!(f.fd.highs[high(&f, m)].num_instances(), 3);
}

/// A loop whose body reads the old value of the induction variable after the new one is written:
/// the covers of the phi-node and its back-edge input intersect.
#[test]
fn a_multiequal_whose_input_cover_intersects_the_output_gets_trimmed_by_copies() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, header, body, exit) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, header);
    link(&mut f, header, body);
    link(&mut f, body, header);
    link(&mut f, header, exit);
    start(&mut f, b0);
    let (_, v1) = uconst(&mut f, b0, 0x1000, 0);
    // the back-edge input does not exist yet: build the phi with a placeholder and fix it below
    let (pop, m) = phi(&mut f, header, 0x1010, &[v1, v1]);
    let one = f.constant(4, 1);
    let (_, v2) = uop(&mut f, body, 0x1020, OpCode::CpuiIntAdd, &[m, one]);
    uop(&mut f, body, 0x1024, OpCode::CpuiIntAdd, &[m, v2]); // reads the old value after v2 is defined
    emit_return(&mut f, exit, 0x1030);
    f.fd.op_set_input(&mut f.w.env(), pop, v2, 1).unwrap();
    assert_eq!(f.fd.graph.blocks[header].in_block(1), body, "slot 1 is the back edge");

    f.fd.merge_marker(&mut f.w.env()).unwrap();
    // both inputs were trimmed by a COPY of the original input at the end of its predecessor
    let trims: Vec<OpId> = f.fd.merge_state().copy_trims().to_vec();
    assert_eq!(trims.len(), 2);
    let (t0, t1) = (input_of(&f, pop, 0), input_of(&f, pop, 1));
    assert!(vbank(&f)[t0].is_written() && vbank(&f)[t1].is_written());
    let (d0, d1) = (vbank(&f)[t0].def().unwrap(), vbank(&f)[t1].def().unwrap());
    assert!(trims.contains(&d0) && trims.contains(&d1));
    assert_eq!(obank(&f)[d0].parent(), Some(b0));
    assert_eq!(obank(&f)[d1].parent(), Some(body));
    assert_eq!(obank(&f)[d0].input(0), Some(v1));
    assert_eq!(obank(&f)[d1].input(0), Some(v2));
    // the phi-node and the trimmed inputs are one variable; the untrimmed varnodes are not in it
    assert!(same_high(&f, m, t0) && same_high(&f, m, t1));
    assert!(!same_high(&f, m, v1) && !same_high(&f, m, v2));
    check(&mut f);
}

fn input_of(f: &Fx<'_>, op: OpId, slot: usize) -> VarnodeId {
    obank(f)[op].input(slot).unwrap()
}

#[test]
fn a_multiequal_input_that_may_not_merge_is_trimmed_before_any_cover_test() {
    // two address-tied variables at different addresses never share a variable (`mergeTestRequired`)
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let (_, x) = uconst(&mut f, b1, 0x1010, 1);
    let (_, y) = uconst(&mut f, b2, 0x1020, 2);
    let (pop, m) = phi(&mut f, b3, 0x1030, &[x, y]);
    tie(&mut f, x);
    tie(&mut f, m);
    f.fd.merge_marker(&mut f.w.env()).unwrap();
    let t0 = input_of(&f, pop, 0);
    assert_ne!(t0, x, "input 0 was trimmed");
    let def = vbank(&f)[t0].def().unwrap();
    assert_eq!((obank(&f)[def].code(), obank(&f)[def].input(0)), (OpCode::CpuiCopy, Some(x)));
    assert_eq!(obank(&f)[def].parent(), Some(b1));
    assert!(!same_high(&f, x, m));
    assert!(same_high(&f, t0, m) && same_high(&f, y, m));
    assert_eq!(f.fd.merge_state().copy_trims().len(), 1);
    check(&mut f);
}

// ------------------------------------------------------------------------------------------------
// Forced merges: address-tied storage
// ------------------------------------------------------------------------------------------------

fn reg_out(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, name: &str, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, opc);
    let addr = rg(&f.w, name);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &addr, op).unwrap();
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

fn tie(f: &mut Fx<'_>, vn: VarnodeId) {
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, vn, vf::ADDRTIED);
}

#[test]
fn address_tied_varnodes_with_disjoint_covers_merge_without_copies() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let c1 = f.constant(4, 1);
    let (_, a) = reg_out(&mut f, b0, 0x1000, OpCode::CpuiCopy, "r1", &[c1]);
    let (_, u) = uop(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, &[a, a]);
    let c2 = f.constant(4, 2);
    let (_, b) = reg_out(&mut f, b0, 0x1008, OpCode::CpuiCopy, "r1", &[c2]);
    uop(&mut f, b0, 0x100c, OpCode::CpuiIntAdd, &[b, u]);
    tie(&mut f, a);
    tie(&mut f, b);
    assert!(!same_high(&f, a, b));

    f.fd.merge_addr_tied(&mut f.w.env()).unwrap();
    assert!(same_high(&f, a, b));
    assert!(f.fd.merge_state().copy_trims().is_empty());
    check(&mut f);
}

#[test]
fn address_tied_varnodes_that_intersect_are_unified_by_snipping_the_read() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (c1, c2) = (f.constant(4, 1), f.constant(4, 2));
    let (_, a) = reg_out(&mut f, b0, 0x1000, OpCode::CpuiCopy, "r1", &[c1]);
    let (_, b) = reg_out(&mut f, b0, 0x1004, OpCode::CpuiCopy, "r1", &[c2]);
    // a is read after b is written
    let (user, _) = uop(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, &[a, b]);
    tie(&mut f, a);
    tie(&mut f, b);
    let copies_before = all_copies(&f);

    f.fd.merge_addr_tied(&mut f.w.env()).unwrap();
    assert!(same_high(&f, a, b));
    assert_eq!(all_copies(&f), copies_before + 1, "one COPY snips the read of a");
    let trim = f.fd.merge_state().copy_trims()[0];
    assert_eq!(obank(&f)[trim].input(0), Some(a));
    let t = obank(&f)[trim].output().unwrap();
    assert!(vbank(&f)[t].space() == f.fd.graph.ir.vbank.uniq_space(), "the snipped value is a temporary");
    assert_eq!(input_of(&f, user, 0), t, "the read now reads the temporary");
    assert_eq!(input_of(&f, user, 1), b);
    // the temporary is placed right after the definition of a
    assert_eq!(obank(&f)[trim].parent(), Some(b0));
    assert_eq!(f.fd.graph.ir.obank.previous_op(trim), vbank(&f)[a].def());
    assert!(!same_high(&f, a, t));
    check(&mut f);
}

#[test]
fn an_input_that_intersects_an_address_tied_write_is_snipped_at_the_start_of_the_function() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let inp = f.input("r1");
    let c = f.constant(4, 5);
    let (_, w) = reg_out(&mut f, b0, 0x1000, OpCode::CpuiCopy, "r1", &[c]);
    let (user, _) = uop(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, &[inp, w]); // the input is read after the write
    tie(&mut f, inp);
    tie(&mut f, w);

    f.fd.merge_addr_tied(&mut f.w.env()).unwrap();
    assert!(same_high(&f, inp, w));
    let trim = f.fd.merge_state().copy_trims()[0];
    assert_eq!(obank(&f)[trim].input(0), Some(inp));
    assert_eq!(f.fd.graph.ir.obank.previous_op(trim), None, "an input is copied at the start of the first block");
    assert_eq!(input_of(&f, user, 0), obank(&f)[trim].output().unwrap());
    check(&mut f);
}

// ------------------------------------------------------------------------------------------------
// INDIRECT
// ------------------------------------------------------------------------------------------------

#[test]
fn an_indirect_and_its_input_merge_into_one_variable() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b0).unwrap();
    f.fd.structure_reset().unwrap();
    let r2 = rg(&f.w, "r2");
    let c7 = f.constant(4, 7);
    let (_, before) = {
        let at = f.code(0x1000);
        let op = f.fd.new_op(1, at);
        f.fd.op_set_opcode(op, OpCode::CpuiCopy);
        let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &r2, op).unwrap();
        f.fd.op_set_input(&mut f.w.env(), op, c7, 0).unwrap();
        f.fd.op_insert_end(op, b0).unwrap();
        (op, out)
    };
    let c = model_call(&mut f, b0, 0x1004, 0x7000);
    let after = f.fd.new_varnode(&mut f.w.env(), 4, &r2, None).unwrap();
    let rd = f.fd.new_op(1, f.code(0x1008));
    f.fd.op_set_opcode(rd, OpCode::CpuiCopy);
    let r3 = rg(&f.w, "r3");
    f.fd.new_varnode_out(&mut f.w.env(), 4, &r3, rd).unwrap();
    f.fd.op_set_input(&mut f.w.env(), rd, after, 0).unwrap();
    f.fd.op_insert_end(rd, b0).unwrap();
    f.fd.build_heritage_info_list(&f.w.view());
    f.fd.op_heritage(&mut f.w.env()).unwrap();
    f.fd.set_high_level(&f.w.view()).unwrap();

    let ind = f
        .fd
        .ops_alive()
        .find(|&o| {
            obank(&f)[o].code() == OpCode::CpuiIndirect
                && !obank(&f)[o].is_indirect_creation()
                && obank(&f)[o].output().is_some_and(|v| vbank(&f)[v].addr() == r2)
        })
        .expect("an INDIRECT of r2 at the call");
    assert_eq!(obank(&f)[ind].input(0), Some(before));
    let out = obank(&f)[ind].output().unwrap();
    assert!(!same_high(&f, before, out));

    f.fd.merge_marker(&mut f.w.env()).unwrap();
    assert!(same_high(&f, before, out), "the input and output of an INDIRECT are one variable");
    let _ = c;
    check(&mut f);
}

/// An address-forced `INDIRECT` output must hold its value *before* the op that causes the effect:
/// an input of that op that is the same variable as the output is snipped.
#[test]
fn an_address_forced_indirect_whose_output_feeds_its_own_call_is_snipped() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let r2 = rg(&f.w, "r2");
    // x = COPY 7 ; call(x) ; y = INDIRECT(x, call) at r2 with addrforce; z = y + x
    let c7 = f.constant(4, 7);
    let (_, x) = uop(&mut f, b0, 0x1000, OpCode::CpuiCopy, &[c7]);
    let cop = model_call(&mut f, b0, 0x1004, 0x7000);
    let iop = f.fd.new_varnode_iop(&mut f.w.env(), cop).unwrap();
    let ind = f.fd.new_op(2, f.code(0x1004));
    f.fd.op_set_opcode(ind, OpCode::CpuiIndirect);
    let y = f.fd.new_varnode_out(&mut f.w.env(), 4, &r2, ind).unwrap();
    f.fd.op_set_input(&mut f.w.env(), ind, x, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), ind, iop, 1).unwrap();
    f.fd.op_insert_before(ind, cop).unwrap();
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, y, vf::ADDRFORCE);
    uop(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, &[y, x]); // x is read after y is defined
    assert!(!same_high(&f, x, y));

    f.fd.merge_marker(&mut f.w.env()).unwrap();
    assert!(same_high(&f, ind_input(&f, ind), y), "the INDIRECT's input and output merged");
    check(&mut f);
}

fn ind_input(f: &Fx<'_>, ind: OpId) -> VarnodeId {
    input_of(f, ind, 0)
}

// ------------------------------------------------------------------------------------------------
// Speculative merges
// ------------------------------------------------------------------------------------------------

#[test]
fn copy_inputs_and_outputs_merge_even_when_the_covers_overlap_if_they_are_shadows() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, t1) = uconst(&mut f, b0, 0x1000, 1);
    let (_, t2) = uop(&mut f, b0, 0x1004, OpCode::CpuiCopy, &[t1]); // t1 dies here
    let (_, s1) = uconst(&mut f, b0, 0x1008, 3);
    let (_, s2) = uop(&mut f, b0, 0x100c, OpCode::CpuiCopy, &[s1]);
    uop(&mut f, b0, 0x1010, OpCode::CpuiIntAdd, &[s1, s2]); // s1 is read after s2 is defined
    f.fd.merge_opcode(&f.w.view(), OpCode::CpuiCopy).unwrap();
    assert!(same_high(&f, t1, t2));
    assert!(same_high(&f, s1, s2), "the covers of s1 and s2 intersect, but s2 is a copy of s1: a shadow");
    assert!(!same_high(&f, t1, s1));
    check(&mut f);
}

#[test]
fn a_copy_between_variables_that_may_not_merge_is_left_alone() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, t1) = uconst(&mut f, b0, 0x1000, 1);
    let (_, t2) = uop(&mut f, b0, 0x1004, OpCode::CpuiCopy, &[t1]);
    uop(&mut f, b0, 0x1008, OpCode::CpuiIntNegate, &[t2]);
    // two address-tied variables of different addresses cannot be one
    tie(&mut f, t1);
    tie(&mut f, t2);
    f.fd.merge_opcode(&f.w.view(), OpCode::CpuiCopy).unwrap();
    assert!(!same_high(&f, t1, t2));
    check(&mut f);
}

#[test]
fn a_speculative_merge_that_is_not_possible_changes_nothing() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 1);
    let (_, b) = uconst(&mut f, b0, 0x1004, 2);
    uop(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, &[a, b]);
    let copies = all_copies(&f);
    f.fd.merge_by_datatype(&f.w.view()).unwrap();
    assert!(!same_high(&f, a, b), "a and b are live at the same time");
    assert_eq!(all_copies(&f), copies);
    check(&mut f);
}

#[test]
fn variables_of_one_data_type_with_disjoint_covers_merge_by_datatype() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, c) = uconst(&mut f, b0, 0x1000, 3); // live across everything below
    let (_, a) = uconst(&mut f, b0, 0x1004, 1);
    let (_, ua) = uop(&mut f, b0, 0x1008, OpCode::CpuiIntNegate, &[a]);
    let (_, b) = uconst(&mut f, b0, 0x100c, 2);
    let (_, ub) = uop(&mut f, b0, 0x1010, OpCode::CpuiIntNegate, &[b]);
    uop(&mut f, b0, 0x1014, OpCode::CpuiIntAdd, &[c, ub]);
    f.fd.merge_by_datatype(&f.w.view()).unwrap();
    // the chain a, ua, b, ub never has two live values at once
    assert!(same_high(&f, a, ua) && same_high(&f, a, b) && same_high(&f, a, ub));
    assert!(!same_high(&f, a, c), "c is live while the others are defined");
    check(&mut f);
}

#[test]
fn adjacent_input_and_output_merge_unless_the_input_lives_on() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let one = f.constant(4, 1);
    let (_, t1) = uconst(&mut f, b0, 0x1000, 1);
    let (_, t2) = uop(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, &[t1, one]); // t1 dies here
    let (_, s1) = uconst(&mut f, b0, 0x1008, 5);
    let (_, s2) = uop(&mut f, b0, 0x100c, OpCode::CpuiIntAdd, &[s1, one]);
    uop(&mut f, b0, 0x1010, OpCode::CpuiIntAdd, &[s1, s2]);
    let ops = f.w.arch.build_type_ops(&f.w.types);
    f.fd.merge_adjacent(&mut f.w.env(), &ops).unwrap();
    assert!(same_high(&f, t1, t2));
    assert!(!same_high(&f, s1, s2));
    check(&mut f);
}

#[test]
fn a_speculative_merge_is_never_made_with_an_input_or_an_address_tied_variable() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let inp = f.input("r1");
    let (_, t) = uop(&mut f, b0, 0x1000, OpCode::CpuiCopy, &[inp]);
    let c = f.constant(4, 1);
    let (_, w) = reg_out(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, "r2", &[t, c]);
    tie(&mut f, w);
    f.fd.merge_opcode(&f.w.view(), OpCode::CpuiCopy).unwrap(); // a COPY is a required merge, the input is merged
    assert!(same_high(&f, inp, t));
    let ops = f.w.arch.build_type_ops(&f.w.types);
    f.fd.merge_adjacent(&mut f.w.env(), &ops).unwrap();
    assert!(!same_high(&f, t, w), "w is address tied");
    check(&mut f);
}

// ------------------------------------------------------------------------------------------------
// inflateTest and mergeTest
// ------------------------------------------------------------------------------------------------

#[test]
fn inflating_a_cover_over_a_member_of_its_variable_is_an_intersection() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, h) = uconst(&mut f, b0, 0x1000, 1); // the variable being propagated
    let (_, b) = uconst(&mut f, b0, 0x1004, 2); // a member of a's variable, inside h's cover
    let (_, ub) = uop(&mut f, b0, 0x1008, OpCode::CpuiIntNegate, &[b]);
    uop(&mut f, b0, 0x100c, OpCode::CpuiIntAdd, &[h, ub]); // last read of h
    let (_, a) = uconst(&mut f, b0, 0x1010, 3); // the expression's output, after h's cover
    uop(&mut f, b0, 0x1014, OpCode::CpuiIntNegate, &[a]);
    let (_, k) = uconst(&mut f, b0, 0x1020, 4); // a variable that is not near
    uop(&mut f, b0, 0x1024, OpCode::CpuiIntNegate, &[k]);
    // put a and b in one variable
    let (ha, hb, hh, hk) = (high(&f, a), high(&f, b), high(&f, h), high(&f, k));
    let view = f.w.view();
    assert!(f.fd.with_merge(|m, fd| m.merge(fd, &view, ha, hb, false)).unwrap());
    assert!(same_high(&f, a, b));
    assert!(f.fd.inflate_test(&f.w.view(), a, hh).unwrap(), "b is inside the cover of h");
    assert!(!f.fd.inflate_test(&f.w.view(), a, hk).unwrap(), "nothing of a's variable is in the cover of k");
    check(&mut f);
}

#[test]
fn merge_test_collects_variables_until_two_intersect() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 1); // a: 1000..1004
    let (_, ua) = uop(&mut f, b0, 0x1004, OpCode::CpuiIntNegate, &[a]); // ua: 1004..1014
    let (_, b) = uconst(&mut f, b0, 0x1008, 2); // b: 1008..100c
    let (_, ub) = uop(&mut f, b0, 0x100c, OpCode::CpuiIntNegate, &[b]); // ub: 100c..1018
    let (_, c) = uconst(&mut f, b0, 0x1010, 3); // c: 1010..1018
    uop(&mut f, b0, 0x1014, OpCode::CpuiIntAdd, &[c, ua]);
    uop(&mut f, b0, 0x1018, OpCode::CpuiIntAdd, &[c, ub]);
    let (ha, hb, hc, hua) = (high(&f, a), high(&f, b), high(&f, c), high(&f, ua));
    let mut list = Vec::new();
    assert!(f.fd.merge_test(&f.w.view(), ha, &mut list).unwrap());
    assert!(f.fd.merge_test(&f.w.view(), hb, &mut list).unwrap(), "a and b are never live together");
    assert_eq!(list, vec![ha, hb]);
    assert!(!f.fd.merge_test(&f.w.view(), hua, &mut list).unwrap(), "ua is live while b is defined");
    assert_eq!(list, vec![ha, hb], "a failed test does not extend the list");
    assert!(f.fd.merge_test(&f.w.view(), hc, &mut list).unwrap());
    assert_eq!(list, vec![ha, hb, hc]);
    assert!(f.fd.merge_state().test_cache().cached_count() > 0, "the tests are cached");
    // a constant has no cover, it never passes
    let k = f.constant(4, 1);
    uop(&mut f, b0, 0x101c, OpCode::CpuiIntNegate, &[k]);
    let hk = high(&f, k);
    assert!(!f.fd.merge_test(&f.w.view(), hk, &mut Vec::new()).unwrap());
    check(&mut f);
}

// ------------------------------------------------------------------------------------------------
// Copy trimming and the clean-up
// ------------------------------------------------------------------------------------------------

/// `phi(a, a)` with `a` read after it: both inputs have to be trimmed by a copy of `a`, and the two
/// copies, being from one source in sibling blocks, are replaced by one dominating copy.
#[test]
fn the_copies_that_trimming_inserts_are_replaced_by_a_dominating_copy() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 5);
    let (pop, m) = phi(&mut f, b3, 0x1030, &[a, a]);
    let (user, _) = uop(&mut f, b3, 0x1034, OpCode::CpuiIntAdd, &[a, m]); // a is live past the phi-node
    f.fd.merge_marker(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.merge_state().copy_trims().len(), 2);
    assert_eq!(copies_of(&f, a).len(), 2);
    let (i0, i1) = (input_of(&f, pop, 0), input_of(&f, pop, 1));
    assert_ne!(i0, i1);
    assert!(same_high(&f, m, i0) && same_high(&f, m, i1) && !same_high(&f, m, a));

    f.fd.process_copy_trims(&mut f.w.env()).unwrap();
    assert!(f.fd.merge_state().copy_trims().is_empty());
    let copies = copies_of(&f, a);
    assert_eq!(copies.len(), 1, "one COPY of a remains");
    assert_eq!(obank(&f)[copies[0]].parent(), Some(b0), "in the block that dominates both branches");
    let dom_out = obank(&f)[copies[0]].output().unwrap();
    assert_eq!(input_of(&f, pop, 0), dom_out);
    assert_eq!(input_of(&f, pop, 1), dom_out);
    assert!(same_high(&f, m, dom_out), "the new copy joins the phi-node's variable");
    assert_eq!(input_of(&f, user, 0), a);
    check(&mut f);
}

#[test]
fn internal_copies_and_copies_that_repeat_an_earlier_one_do_not_print() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // t2 = COPY t1 is internal once the two are merged
    let (_, t1) = uconst(&mut f, b0, 0x1000, 1);
    let (cop, t2) = uop(&mut f, b0, 0x1004, OpCode::CpuiCopy, &[t1]);
    let (_, a) = uconst(&mut f, b0, 0x1008, 4);
    // x1 = COPY a ... x2 = COPY a: the second repeats the first
    let (c1, x1) = uop(&mut f, b0, 0x100c, OpCode::CpuiCopy, &[a]);
    uop(&mut f, b0, 0x1010, OpCode::CpuiIntNegate, &[x1]);
    let (c2, x2) = uop(&mut f, b0, 0x1014, OpCode::CpuiCopy, &[a]);
    uop(&mut f, b0, 0x1018, OpCode::CpuiIntNegate, &[x2]);
    uop(&mut f, b0, 0x101c, OpCode::CpuiIntNegate, &[t2]);
    // t1 and t2 are one variable, and so are x1 and x2 (never live together), apart from a
    let view = f.w.view();
    for (p, q) in [(t1, t2), (x1, x2)] {
        let (hp, hq) = (high(&f, p), high(&f, q));
        assert!(f.fd.with_merge(|m, fd| m.merge(fd, &view, hp, hq, false)).unwrap());
    }
    assert!(same_high(&f, t1, t2) && same_high(&f, x1, x2) && !same_high(&f, x1, a));
    f.fd.mark_internal_copies(&f.w.view()).unwrap();
    assert!(obank(&f)[cop].not_printed(), "a copy between members of one variable is internal");
    assert!(!obank(&f)[c1].not_printed());
    assert!(obank(&f)[c2].not_printed(), "the second copy of a into the variable is redundant");
    check(&mut f);
}

#[test]
fn a_copy_between_shadows_is_hidden_by_chaining_it_through_the_other() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, r) = uconst(&mut f, b0, 0x1000, 1);
    let (c2, v2) = uop(&mut f, b0, 0x1004, OpCode::CpuiCopy, &[r]);
    let (c1, v1) = uop(&mut f, b0, 0x1008, OpCode::CpuiCopy, &[r]);
    uop(&mut f, b0, 0x100c, OpCode::CpuiIntAdd, &[v2, v1]); // v2 is read after v1 is defined
    uop(&mut f, b0, 0x1010, OpCode::CpuiIntNegate, &[r]);
    // shadows (copies of one value) may overlap in a variable, apart from r
    let (h1, h2) = (high(&f, v1), high(&f, v2));
    let view = f.w.view();
    assert!(f.fd.with_merge(|m, fd| m.merge(fd, &view, h1, h2, false)).unwrap());
    assert!(same_high(&f, v1, v2) && !same_high(&f, v1, r));
    let h = high(&f, v1);
    assert!(f.fd.hide_shadows(&mut f.w.env(), h).unwrap());
    assert_eq!(obank(&f)[c1].input(0), Some(v2), "v1 is copied from v2");
    assert_eq!(obank(&f)[c2].input(0), Some(r));
    check(&mut f);
}

// ------------------------------------------------------------------------------------------------
// Partial variables
// ------------------------------------------------------------------------------------------------

#[test]
fn the_nodes_of_a_registered_piece_tree_become_one_variable_group() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, hi) = uconst(&mut f, b0, 0x1000, 1);
    let (_, lo) = uconst(&mut f, b0, 0x1004, 2);
    let at = f.code(0x1008);
    let pop = f.fd.new_op(2, at);
    f.fd.op_set_opcode(pop, OpCode::CpuiPiece);
    let root = f.fd.new_unique_out(&mut f.w.env(), 8, pop).unwrap();
    f.fd.op_set_input(&mut f.w.env(), pop, hi, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), pop, lo, 1).unwrap();
    f.fd.op_insert_end(pop, b0).unwrap();
    f.fd.graph.ir.obank[pop].set_partial_root();
    for v in [hi, lo] {
        f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, v, vf::PROTO_PARTIAL);
    }
    f.fd.register_proto_partial_root(root).unwrap();
    let r = f.constant(4, 0);
    uop(&mut f, b0, 0x100c, OpCode::CpuiSubpiece, &[root, r]);

    f.fd.group_partials(&f.w.view()).unwrap();
    let (hroot, hhi, hlo) = (high(&f, root), high(&f, hi), high(&f, lo));
    assert!(f.fd.highs.is_same_group(hroot, hhi) && f.fd.highs.is_same_group(hroot, hlo));
    let off = |h: HighId| f.fd.highs.piece(f.fd.highs[h].piece().unwrap()).offset();
    assert_eq!((off(hroot), off(hlo), off(hhi)), (0, 0, 4), "little endian: the first input is the high half");
    // pieces of one group are not merged with each other
    let ok = crate::decompiler::core::merge::merge_test_required(&mut f.fd, &f.w.view(), hroot, hhi).unwrap();
    assert!(!ok, "variables of one group never merge");
    check(&mut f);
}

#[test]
fn a_piece_tree_that_was_merged_with_something_else_is_thrown_out() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, hi) = uconst(&mut f, b0, 0x1000, 1);
    let (_, lo) = uconst(&mut f, b0, 0x1004, 2);
    let at = f.code(0x1008);
    let pop = f.fd.new_op(2, at);
    f.fd.op_set_opcode(pop, OpCode::CpuiPiece);
    let root = f.fd.new_unique_out(&mut f.w.env(), 8, pop).unwrap();
    f.fd.op_set_input(&mut f.w.env(), pop, hi, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), pop, lo, 1).unwrap();
    f.fd.op_insert_end(pop, b0).unwrap();
    f.fd.graph.ir.obank[pop].set_partial_root();
    // only one of the nodes is still marked: the tree is abandoned and the mark removed
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, hi, vf::PROTO_PARTIAL);
    f.fd.register_proto_partial_root(root).unwrap();
    f.fd.group_partials(&f.w.view()).unwrap();
    assert!(!vbank(&f)[hi].is_proto_partial());
    assert!(!f.fd.highs.is_same_group(high(&f, root), high(&f, hi)));
    // the registered list is kept until clear
    assert_eq!(f.fd.take_proto_partial_roots(), vec![pop]);
    assert!(f.fd.take_proto_partial_roots().is_empty());
}

// ------------------------------------------------------------------------------------------------
// Bookkeeping
// ------------------------------------------------------------------------------------------------

#[test]
fn mark_implied_sets_the_flag_and_dirties_the_covers_of_the_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 1);
    let one = f.constant(4, 1);
    let (_, s) = uop(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, &[a, one]);
    uop(&mut f, b0, 0x1008, OpCode::CpuiIntNegate, &[s]);
    // bring every cover up to date
    let ha = high(&f, a);
    {
        let bb = f.fd.graph.bblocks();
        let g = &mut f.fd.graph;
        let ir = &mut g.ir;
        let ctx = OpBlocks { ops: &ir.obank, blocks: GraphView::new(&g.blocks, bb) };
        f.fd.highs.update_cover(ha, &mut ir.vbank, &ctx);
    }
    assert!(vbank(&f)[a].flags() & vf::COVERDIRTY == 0);
    f.fd.mark_implied(s);
    assert!(vbank(&f)[s].is_implied());
    assert!(vbank(&f)[a].flags() & vf::COVERDIRTY != 0, "the input's cover is dirty");
    assert!(f.fd.highs.get(ha).is_some());
}

#[test]
fn clear_forgets_the_merge_state() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 5);
    let (_, m) = phi(&mut f, b3, 0x1030, &[a, a]);
    uop(&mut f, b3, 0x1034, OpCode::CpuiIntAdd, &[a, m]);
    f.fd.merge_marker(&mut f.w.env()).unwrap();
    assert!(!f.fd.merge_state().copy_trims().is_empty());
    assert!(f.fd.merge_state().test_cache().cached_count() > 0);
    f.fd.clear_merge();
    assert!(f.fd.merge_state().copy_trims().is_empty());
    assert_eq!(f.fd.merge_state().test_cache().cached_count(), 0);
}

#[test]
fn verify_high_covers_finds_an_intersection_that_is_not_a_shadow() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (_, a) = uconst(&mut f, b0, 0x1000, 1);
    let (_, b) = uconst(&mut f, b0, 0x1004, 2);
    uop(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, &[a, b]);
    f.fd.verify_high_covers().unwrap();
    // force the merge past the cover test
    let (ha, hb) = (high(&f, a), high(&f, b));
    {
        let bb = f.fd.graph.bblocks();
        let g = &mut f.fd.graph;
        let ir = &mut g.ir;
        let ctx = OpBlocks { ops: &ir.obank, blocks: GraphView::new(&g.blocks, bb) };
        f.fd.highs.merge(ha, hb, &mut ir.vbank, &ctx, false, |_, _| {}).unwrap();
    }
    let e = f.fd.verify_high_covers().unwrap_err();
    assert!(e.to_string().contains("internal intersection"), "{e}");
}
