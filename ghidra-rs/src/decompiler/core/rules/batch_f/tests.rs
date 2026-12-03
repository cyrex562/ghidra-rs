//! Tests of the batch-f rules.
//!
//! The C++ has no unit tests of the individual rules, so every test builds a function by hand on
//! the toy machine (the fixture of the batch-d tests) and states the rewrite the C++ source of the
//! rule prescribes. A positive test checks the new shape, a negative test that the rule returns 0
//! and changes nothing. The rules read the state of heritage, so some tests run one heritage pass
//! first (`heritaged`). The integrity of the op/varnode graph is verified after each rule.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError, Rule};
use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, REG};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId, VarnodeId};
use crate::decompiler::core::rules::fixture::{fx, Fx};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::*;

/// Make the block the entry block and run one pass of heritage over the function.
fn heritaged(f: &mut Fx<'_>) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, f.bl).unwrap();
    f.fd.structure_reset().unwrap();
    f.fd.build_heritage_info_list(&f.w.view());
    f.fd.op_heritage(&mut f.w.env()).unwrap();
}

/// `OTHER[off] = opc(ins)`: an op whose output is in a space dead-code removal does not run on.
fn op_to_other(f: &mut Fx<'_>, opc: crate::decompiler::opcodes::op_code::OpCode, off: u64, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
    let at = f.next_addr();
    let op = f.fd.new_op(ins.len(), at);
    f.fd.op_set_opcode(op, opc);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &a(OTHER, off), op).unwrap();
    for (i, &v) in ins.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, v, i).unwrap();
    }
    f.fd.op_insert_end(op, f.bl).unwrap();
    (op, out)
}

/// The `OTHER` space (index 1) does no dead-code removal.
const OTHER: SpaceId = SpaceId(1);

fn alive(f: &Fx<'_>, op: OpId) -> bool {
    f.fd.ops_alive().any(|o| o == op)
}

// ================================================================================================
// RuleEarlyRemoval
// ================================================================================================

#[test]
fn early_removal_destroys_an_op_whose_output_is_never_read() {
    let t = toy();
    let mut f = fx(&t);
    assert!(!f.w.arch.spaces().space(OTHER).does_deadcode(), "the OTHER space is not a dead-code space");
    let (x, y) = (f.inp(4), f.inp(4));
    let (op, _) = op_to_other(&mut f, CpuiIntAdd, 0x500, &[x, y]);
    assert_eq!(f.apply(&mut RuleEarlyRemoval::new("analysis"), op), 1);
    assert!(!alive(&f, op));
}

#[test]
fn early_removal_waits_for_heritage_in_a_dead_code_space() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (op, _) = f.op(CpuiIntAdd, 4, &[x, y]); // unique output, never read
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), op); // no heritage pass has happened
    assert!(alive(&f, op));
    heritaged(&mut f);
    assert_eq!(f.apply(&mut RuleEarlyRemoval::new("analysis"), op), 1);
    assert!(!alive(&f, op));
}

#[test]
fn early_removal_keeps_read_forced_and_call_outputs() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    // read
    let (op, out) = op_to_other(&mut f, CpuiIntAdd, 0x500, &[x, y]);
    f.op(CpuiIntXor, 4, &[out, x]);
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), op);
    // forced into its address
    let (op, out) = op_to_other(&mut f, CpuiIntAdd, 0x510, &[x, y]);
    f.fd.graph.ir.vbank[out].set_flags(vf::ADDRFORCE);
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), op);
    // calls are consumed automatically
    let target = f.c(4, 0x4000);
    let (op, _) = op_to_other(&mut f, CpuiCall, 0x520, &[target]);
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), op);
    // no output at all
    let store = f.op_noout(CpuiBranch, &[target]);
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), store);
}

#[test]
fn early_removal_keeps_the_source_of_an_indirect() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (op, _) = op_to_other(&mut f, CpuiIntAdd, 0x500, &[x, y]);
    f.fd.graph.ir.obank[op].set_flag(of::INDIRECT_SOURCE);
    f.no_change(&mut RuleEarlyRemoval::new("analysis"), op);
}

// ================================================================================================
// RuleSelectCse
// ================================================================================================

/// Two reads of `v` by `opc` with the same second input, each used once; heritage has run.
fn two_equal_ops(f: &mut Fx<'_>, opc: crate::decompiler::opcodes::op_code::OpCode, k1: u64, k2: u64) -> (VarnodeId, OpId, OpId) {
    let v = f.inp(4);
    let (c1, c2) = (f.c(4, k1), f.c(4, k2));
    let size = if opc == CpuiSubpiece { 2 } else { 4 };
    let (o1, r1) = f.op(opc, size, &[v, c1]);
    let (o2, r2) = f.op(opc, size, &[v, c2]);
    f.user(r1);
    f.user(r2);
    (v, o1, o2)
}

#[test]
fn select_cse_merges_equal_subpieces_and_shifts() {
    for opc in [CpuiSubpiece, CpuiIntSright] {
        let t = toy();
        let mut f = fx(&t);
        let (v, o1, o2) = two_equal_ops(&mut f, opc, 1, 1);
        heritaged(&mut f);
        let before = f.fd.graph.ir.vbank[v].descend().len();
        assert_eq!(before, 2);
        assert_eq!(f.apply(&mut RuleSelectCse::new("analysis"), o1), 1);
        // exactly one of the two survives and reads `v`
        assert_eq!(f.fd.graph.ir.vbank[v].descend().len(), 1);
        assert!(alive(&f, o1) != alive(&f, o2));
        let survivor = if alive(&f, o1) { o1 } else { o2 };
        assert_eq!(f.fd.graph.ir.vbank[f.out(survivor)].descend().len(), 2, "both users read the survivor");
    }
}

#[test]
fn select_cse_leaves_different_ops_and_a_single_op_alone() {
    let t = toy();
    let mut f = fx(&t);
    let (_, o1, _) = two_equal_ops(&mut f, CpuiSubpiece, 0, 2); // different truncation
    heritaged(&mut f);
    f.no_change(&mut RuleSelectCse::new("analysis"), o1);

    let mut f = fx(&t);
    let v = f.inp(4);
    let c = f.c(4, 1);
    let (o, r) = f.op(CpuiSubpiece, 2, &[v, c]);
    f.user(r);
    heritaged(&mut f);
    f.no_change(&mut RuleSelectCse::new("analysis"), o); // nothing to compare with
}

#[test]
fn select_cse_needs_the_outputs_to_be_heritaged() {
    let t = toy();
    let mut f = fx(&t);
    let (_, o1, _) = two_equal_ops(&mut f, CpuiSubpiece, 1, 1);
    // no heritage pass yet: `isHeritaged` is false for the outputs, so nothing is merged
    f.no_change(&mut RuleSelectCse::new("analysis"), o1);
}

// ================================================================================================
// INDIRECT collapse: `opCollapseIndirectsForCopy` and `RuleAliasUpdate`
//
// The older source had one rule (`RuleIndirectCollapse`) sweep every INDIRECT; the released 12.2
// source converts the INDIRECTs of a STORE when it becomes a COPY, and revisits the INDIRECTs of
// an op whose alias information changed (`RuleAliasUpdate`).
// ================================================================================================

/// A `STORE` to use as the op an `INDIRECT` is blocked by.
fn store(f: &mut Fx<'_>) -> OpId {
    let spc = f.c(4, 3);
    let ptr = f.inp(4);
    let val = f.inp(4);
    f.op_noout(CpuiStore, &[spc, ptr, val])
}

/// `INDIRECT` of `size` bytes at `REG[off]` around `blocker`, whose output is read once.
fn indirect(f: &mut Fx<'_>, blocker: OpId, off: u64, size: i32) -> (OpId, VarnodeId) {
    let ind = f.fd.new_indirect_op(&mut f.w.env(), blocker, &a(REG, off), size, 0).unwrap();
    // heritage would make the value that flows into the INDIRECT an input (a free varnode cannot
    // have two readers)
    let in0 = f.ins(ind)[0];
    f.fd.set_input_varnode(&mut f.w.env(), in0).unwrap();
    let out = f.out(ind);
    f.user(out);
    (ind, out)
}

/// `REG[off] = COPY x` of `size` bytes.
fn copy_to_reg(f: &mut Fx<'_>, off: u64, size: i32) -> (OpId, VarnodeId) {
    let x = f.inp(size);
    let at = f.next_addr();
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, CpuiCopy);
    let out = f.fd.new_varnode_out(&mut f.w.env(), size, &a(REG, off), op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, x, 0).unwrap();
    f.fd.op_insert_end(op, f.bl).unwrap();
    (op, out)
}

#[test]
fn a_store_that_became_a_copy_turns_its_indirect_into_a_copy() {
    let t = toy();
    let mut f = fx(&t);
    let (copy, cout) = copy_to_reg(&mut f, 0x300, 4); // STORE resolved to a COPY of the same storage
    let (ind, _) = indirect(&mut f, copy, 0x300, 4);
    f.fd.op_collapse_indirects_for_copy(&mut f.w.env(), copy).unwrap();
    assert_eq!((f.code(ind), f.ins(ind)), (CpuiCopy, vec![cout]));
    let order = f.ops_of(f.bl);
    let (ci, ii) = (order.iter().position(|&o| o == copy).unwrap(), order.iter().position(|&o| o == ind).unwrap());
    assert_eq!(ii, ci + 1, "the COPY of the INDIRECT follows the COPY it reads");
}

#[test]
fn a_contained_indirect_becomes_a_subpiece_of_the_copy() {
    let t = toy();
    let mut f = fx(&t);
    let (copy, cout) = copy_to_reg(&mut f, 0x400, 8);
    let (ind, _) = indirect(&mut f, copy, 0x404, 4); // the upper half of the stored value
    f.fd.op_collapse_indirects_for_copy(&mut f.w.env(), copy).unwrap();
    assert_eq!(f.code(ind), CpuiSubpiece);
    let ins = f.ins(ind);
    assert_eq!((ins[0], f.konst(ins[1])), (cout, (4, 4)));
}

#[test]
fn a_partially_overlapped_indirect_becomes_a_piece_of_old_and_new_bytes() {
    // The older source only warned and kept the INDIRECT; the released one builds the PIECE of
    // the bytes the copy does not write and the bytes it does.
    let t = toy();
    let mut f = fx(&t);
    let (copy, cout) = copy_to_reg(&mut f, 0x500, 4); // writes REG[0x500..0x504]
    let (ind, out) = indirect(&mut f, copy, 0x502, 4); // INDIRECT of REG[0x502..0x506]
    let old = f.ins(ind)[0];
    f.fd.op_collapse_indirects_for_copy(&mut f.w.env(), copy).unwrap();
    // little endian: PIECE(high = bytes after the copy, low = the overlapped copy bytes)
    assert_eq!(f.code(ind), CpuiPiece);
    assert_eq!(f.out(ind), out);
    let ins = f.ins(ind);
    assert_eq!((f.size(ins[0]), f.size(ins[1])), (2, 2));
    let back = f.def(ins[0]);
    assert_eq!((f.code(back), f.ins(back)[0], f.konst(f.ins(back)[1])), (CpuiSubpiece, old, (4, 2)));
    let middle = f.def(ins[1]);
    assert_eq!((f.code(middle), f.ins(middle)[0], f.konst(f.ins(middle)[1])), (CpuiSubpiece, cout, (4, 2)));
}

#[test]
fn an_indirect_the_copy_does_not_touch_is_removed_by_the_copy_collapse() {
    let t = toy();
    let mut f = fx(&t);
    let (copy, _) = copy_to_reg(&mut f, 0x600, 4);
    let (ind, out) = indirect(&mut f, copy, 0x700, 4);
    let input = f.ins(ind)[0];
    let user = f.fd.graph.ir.vbank[out].descend()[0];
    f.fd.op_collapse_indirects_for_copy(&mut f.w.env(), copy).unwrap();
    assert!(!alive(&f, ind));
    assert_eq!(f.ins(user)[0], input, "the reader reads the value that went into the INDIRECT");
}

#[test]
fn alias_update_does_nothing_until_the_alias_information_changed() {
    let t = toy();
    let mut f = fx(&t);
    let blocker = store(&mut f);
    let (ind, out) = indirect(&mut f, blocker, 0x200, 4);
    f.fd.graph.ir.vbank[out].set_flags(vf::NOLOCALALIAS);
    // not marked: left alone, even though the output can no longer be aliased
    f.no_change(&mut RuleAliasUpdate::new("analysis"), blocker);
    assert!(alive(&f, ind));
    // marked: the INDIRECT goes, and the mark is cleared
    f.fd.graph.ir.obank[blocker].set_alias_update();
    let input = f.ins(ind)[0];
    let user = f.fd.graph.ir.vbank[out].descend()[0];
    assert_eq!(f.apply(&mut RuleAliasUpdate::new("analysis"), blocker), 1);
    assert!(!alive(&f, ind));
    assert_eq!(f.ins(user)[0], input);
    assert!(!f.fd.graph.ir.obank[blocker].has_alias_update());
}

#[test]
fn alias_update_keeps_the_indirects_that_may_still_matter() {
    let t = toy();
    let mut f = fx(&t);
    let blocker = store(&mut f);
    // a live STORE and the output may be aliased: keep
    let (ind, _) = indirect(&mut f, blocker, 0x200, 4);
    f.fd.graph.ir.obank[blocker].set_alias_update();
    assert_eq!(f.apply(&mut RuleAliasUpdate::new("analysis"), blocker), 1);
    assert!(alive(&f, ind));
    // created by the indirect effect, or marked to be kept: no collapse although it cannot be aliased
    let (ind2, out2) = indirect(&mut f, blocker, 0x210, 4);
    f.fd.graph.ir.vbank[out2].set_flags(vf::NOLOCALALIAS);
    f.fd.graph.ir.obank[ind2].set_flag(of::INDIRECT_CREATION);
    let (ind3, out3) = indirect(&mut f, blocker, 0x220, 4);
    f.fd.graph.ir.vbank[out3].set_flags(vf::NOLOCALALIAS);
    f.fd.graph.ir.obank[ind3].set_no_indirect_collapse();
    f.fd.graph.ir.obank[blocker].set_alias_update();
    assert_eq!(f.apply(&mut RuleAliasUpdate::new("analysis"), blocker), 1);
    assert!(alive(&f, ind2) && alive(&f, ind3));
    // otherwise the INDIRECT goes even though the STORE is alive
    let (ind4, out4) = indirect(&mut f, blocker, 0x230, 4);
    f.fd.graph.ir.vbank[out4].set_flags(vf::NOLOCALALIAS);
    f.fd.graph.ir.obank[blocker].set_alias_update();
    assert_eq!(f.apply(&mut RuleAliasUpdate::new("analysis"), blocker), 1);
    assert!(!alive(&f, ind4));
    assert!(alive(&f, ind2) && alive(&f, ind3));
}

// ================================================================================================
// registration
// ================================================================================================

#[test]
fn the_batch_registers_every_class_under_its_cpp_name() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    register_batch_f(&mut db).unwrap();
    let after = db.unregistered_classes();
    for class in ["RuleEarlyRemoval", "RuleSelectCse", "RuleAliasUpdate"] {
        assert!(before.iter().any(|c| c == class), "{class} is in the universal action");
        assert!(!after.iter().any(|c| c == class), "{class} is registered");
    }
    assert_eq!(before.len() - after.len(), 3);
    assert!(matches!(register_batch_f(&mut db), Err(ActionDbError::DuplicateClass(_))));
}

#[test]
fn rules_list_the_op_codes_the_cpp_get_op_list_pushes() {
    let g = "g";
    assert_eq!(RuleSelectCse::new(g).op_list(), vec![CpuiSubpiece, CpuiIntSright]);
    assert_eq!(RuleAliasUpdate::new(g).op_list(), vec![CpuiStore, CpuiCall, CpuiCallind, CpuiCallother]);
    assert!(RuleEarlyRemoval::new(g).op_list().len() > 50, "applies to every op-code");
    assert_eq!(RuleEarlyRemoval::new(g).base().name(), "earlyremoval");
}
