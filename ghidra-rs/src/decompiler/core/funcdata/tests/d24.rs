//! Tests of jump-table recovery (D24a) on functions built by hand on the toy machine.
//!
//! The C++ has no unit tests of `JumpTable` (it is exercised through the whole decompiler), so the
//! expectations are worked out from `jumptable.cc`. The functions are in SSA form already (every
//! varnode is written once), so the models run on them directly. The ram image holds a table of
//! 4-byte code addresses at 0x2000.
//!
//! The classic switch (`classic`):
//!
//! ```text
//! B0 @1000:  t = INT_LESS #n, idx          idx = r0 (input)
//!            CBRANCH B_default, t          out 0 = B1, out 1 = B_default
//! B1 @1010:  off = INT_MULT idx, #4
//!            ptr = INT_ADD off, #0x2000
//!            v = LOAD ram, ptr
//!            BRANCHIND v                   out i = case block i
//! ```
//!
//! The switch with a default value path (`with_default_path`):
//!
//! ```text
//! A @1000:   t = INT_LESS #n, idx          out 0 = S, out 1 = C
//!            CBRANCH C, t
//! C @1010:   d = COPY #(n+1)               out 0 = S
//!            BRANCH S
//! S @1020:   m = MULTIEQUAL idx, d
//!            off = INT_MULT m, #4 ... BRANCHIND v
//! ```

use crate::decompiler::core::fspec::tests::toy::RAM;
use crate::decompiler::core::jumptable::{JumpError, JumpModel, JumpTable, RecoveryMode, NO_LABEL};
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::*;

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

const TABLE: u64 = 0x2000;

fn table_bytes(entries: &[u32]) -> Vec<u8> {
    entries.iter().flat_map(|e| e.to_le_bytes()).collect()
}

/// A toy machine whose ram holds the given table of code addresses at [`TABLE`].
fn toy_with_table(entries: &[u32]) -> Toy {
    let mut t = toy();
    t.image = vec![(TABLE, table_bytes(entries))];
    t
}

struct Sw {
    /// The block with the guard, the block with the `BRANCHIND` and the case blocks.
    guard: BlockId,
    switch: BlockId,
    cases: Vec<BlockId>,
    /// The block the guard branches to when the index is out of range (the classic switch).
    default: Option<BlockId>,
    idx: VarnodeId,
    cbranch: OpId,
    br: OpId,
}

fn link(f: &mut Fx<'_>, a: BlockId, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.add_edge(g, a, b).unwrap();
}

fn start(f: &mut Fx<'_>, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b).unwrap();
    f.fd.structure_reset().unwrap();
}

fn emit(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, inputs: &[VarnodeId], out_size: Option<i32>) -> (OpId, Option<VarnodeId>) {
    let at = f.code(pc);
    let op = f.fd.new_op(inputs.len(), at);
    f.fd.op_set_opcode(op, opc);
    let out = out_size.map(|s| f.fd.new_unique_out(&mut f.w.env(), s, op).unwrap());
    for (i, &vn) in inputs.iter().enumerate() {
        f.fd.op_set_input(&mut f.w.env(), op, vn, i).unwrap();
    }
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

fn emit_return(f: &mut Fx<'_>, bl: BlockId, pc: u64) {
    let zero = f.constant(4, 0);
    emit(f, bl, pc, OpCode::CpuiReturn, &[zero], None);
}

/// `off = idx * 4; ptr = off + TABLE; v = LOAD ram,ptr; BRANCHIND v` appended to `bl` from `pc`.
fn emit_table_jump(f: &mut Fx<'_>, bl: BlockId, pc: u64, index: VarnodeId) -> OpId {
    let four = f.constant(4, 4);
    let (_, off) = emit(f, bl, pc, OpCode::CpuiIntMult, &[index, four], Some(4));
    let base = f.constant(4, TABLE);
    let (_, ptr) = emit(f, bl, pc + 4, OpCode::CpuiIntAdd, &[off.unwrap(), base], Some(4));
    let spc = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (_, v) = emit(f, bl, pc + 8, OpCode::CpuiLoad, &[spc, ptr.unwrap()], Some(4));
    emit(f, bl, pc + 12, OpCode::CpuiBranchind, &[v.unwrap()], None).0
}

/// The classic guarded switch with cases `0..=n` at 0x1100, 0x1200, ... and a default block.
fn classic(f: &mut Fx<'_>, n: u64) -> Sw {
    let b0 = f.block(0x1000);
    let b1 = f.block(0x1010);
    let cases: Vec<BlockId> = (0..=n).map(|i| f.block(0x1100 + 0x100 * i)).collect();
    let bdef = f.block(0x1400 + 0x100 * n);
    let idx = f.input("r0");
    let cn = f.constant(4, n);
    let (_, t) = emit(f, b0, 0x1000, OpCode::CpuiIntLess, &[cn, idx], Some(1));
    let da = f.code(0x1400 + 0x100 * n);
    let dest = f.fd.new_code_ref(&mut f.w.env(), &da).unwrap();
    let (cbranch, _) = emit(f, b0, 0x1004, OpCode::CpuiCbranch, &[dest, t.unwrap()], None);
    let br = emit_table_jump(f, b1, 0x1010, idx);
    for (i, &c) in cases.iter().enumerate() {
        emit_return(f, c, 0x1100 + 0x100 * i as u64);
    }
    emit_return(f, bdef, 0x1400 + 0x100 * n);
    link(f, b0, b1);
    link(f, b0, bdef);
    for &c in &cases {
        link(f, b1, c);
    }
    start(f, b0);
    Sw { guard: b0, switch: b1, cases, default: Some(bdef), idx, cbranch, br }
}

/// A switch without a guard on `idx % n` (`INT_REM`): cases `0..n`.
fn rem_switch(f: &mut Fx<'_>, n: u64) -> Sw {
    let b1 = f.block(0x1010);
    let cases: Vec<BlockId> = (0..n).map(|i| f.block(0x1100 + 0x100 * i)).collect();
    let idx = f.input("r0");
    let cn = f.constant(4, n);
    let (_, m) = emit(f, b1, 0x1010, OpCode::CpuiIntRem, &[idx, cn], Some(4));
    let br = emit_table_jump(f, b1, 0x1014, m.unwrap());
    for (i, &c) in cases.iter().enumerate() {
        emit_return(f, c, 0x1100 + 0x100 * i as u64);
        link(f, b1, c);
    }
    start(f, b1);
    Sw { guard: b1, switch: b1, cases, default: None, idx, cbranch: br, br }
}

/// The switch whose out-of-range index is replaced by the value `n + 1`: cases `0..=n+1`.
fn with_default_path(f: &mut Fx<'_>, n: u64) -> Sw {
    let a = f.block(0x1000);
    let c = f.block(0x1010);
    let s = f.block(0x1020);
    let cases: Vec<BlockId> = (0..=n + 1).map(|i| f.block(0x1100 + 0x100 * i)).collect();
    let idx = f.input("r0");
    let cn = f.constant(4, n);
    let (_, t) = emit(f, a, 0x1000, OpCode::CpuiIntLess, &[cn, idx], Some(1));
    let da = f.code(0x1010);
    let dest = f.fd.new_code_ref(&mut f.w.env(), &da).unwrap();
    let (cbranch, _) = emit(f, a, 0x1004, OpCode::CpuiCbranch, &[dest, t.unwrap()], None);
    let dval = f.constant(4, n + 1);
    let (_, d) = emit(f, c, 0x1010, OpCode::CpuiCopy, &[dval], Some(4));
    let sa = f.code(0x1020);
    let sdest = f.fd.new_code_ref(&mut f.w.env(), &sa).unwrap();
    emit(f, c, 0x1014, OpCode::CpuiBranch, &[sdest], None);
    // the MULTIEQUAL comes first in S: its inputs follow the in-edges (A, then C)
    let at = f.code(0x1020);
    let multi = f.fd.new_op(2, at);
    f.fd.op_set_opcode(multi, OpCode::CpuiMultiequal);
    let m = f.fd.new_unique_out(&mut f.w.env(), 4, multi).unwrap();
    f.fd.op_set_input(&mut f.w.env(), multi, idx, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), multi, d.unwrap(), 1).unwrap();
    f.fd.op_insert_end(multi, s).unwrap();
    let br = emit_table_jump(f, s, 0x1024, m);
    for (i, &cb) in cases.iter().enumerate() {
        emit_return(f, cb, 0x1100 + 0x100 * i as u64);
    }
    link(f, a, s);
    link(f, a, c);
    link(f, c, s);
    for &cb in &cases {
        link(f, s, cb);
    }
    start(f, a);
    Sw { guard: a, switch: s, cases, default: None, idx, cbranch, br }
}

/// Install a table for the switch's `BRANCHIND` and link it; returns its index.
fn table_for(f: &mut Fx<'_>, s: &Sw) -> usize {
    let addr = f.fd.graph.ir.obank[s.br].addr();
    let i = f.fd.install_jump_table(addr).unwrap();
    assert_eq!(f.fd.link_jump_table(s.br), Some(i));
    i
}

fn recover(f: &mut Fx<'_>, i: usize) -> Result<(), JumpError> {
    let env = f.w.view();
    f.fd.with_jump_table(i, |fd, jt| jt.recover_addresses(fd, &env)).unwrap()
}

/// Convert the addresses to out-edges, as `switchOverJumpTables` does after flow.
fn switch_over(f: &mut Fx<'_>, i: usize) {
    f.fd.with_jump_table(i, |fd, jt| {
        let find = |a: &Address| fd.target(*a).ok_or_else(|| crate::decompiler::core::error::CoreError::low("no op"));
        jt.switch_over(&fd.graph, find).unwrap();
    })
    .unwrap();
}

fn labels(f: &mut Fx<'_>, i: usize) {
    let env = f.w.view();
    f.fd.with_jump_table(i, |fd, jt| jt.recover_labels(fd, &env)).unwrap().unwrap();
}

fn addresses(f: &Fx<'_>, i: usize) -> Vec<u64> {
    let jt = f.fd.jump_table(i).unwrap();
    (0..jt.num_entries()).map(|k| jt.address_by_index(k).offset).collect()
}

fn label_list(f: &Fx<'_>, i: usize) -> Vec<u64> {
    let jt = f.fd.jump_table(i).unwrap();
    (0..jt.num_entries()).map(|k| jt.label_by_index(k)).collect()
}

fn model_kind(f: &Fx<'_>, i: usize) -> &'static str {
    match f.fd.jump_table(i).unwrap().model() {
        None => "none",
        Some(JumpModel::Trivial(_)) => "trivial",
        Some(JumpModel::Basic(_)) => "basic",
        Some(JumpModel::Basic2(_)) => "basic2",
        Some(JumpModel::Override(_)) => "override",
        Some(JumpModel::Assisted(_)) => "assisted",
    }
}

// ------------------------------------------------------------------------------------------------
// JumpBasic
// ------------------------------------------------------------------------------------------------

#[test]
fn jump_basic_recovers_the_normalized_variable_its_range_and_the_addresses() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    f.check();

    assert_eq!(model_kind(&f, i), "basic");
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1200, 0x1300]);
    let jt = f.fd.jump_table(i).unwrap();
    let model = jt.model().unwrap();
    assert_eq!(model.table_size(), 3);
    // the switch variable is the guarded input: the range 0..=2, with the load as its first use
    let rng = model.value_range().unwrap().range();
    assert_eq!((rng.get_min(), rng.get_size()), (0, 3));
    let meld = model.path_meld().unwrap();
    assert_eq!(meld.num_common_varnode(), 4); // v, ptr, off, idx
    assert_eq!(meld.varnode(3), s.idx);
    // the addresses are in the code space of the BRANCHIND
    assert_eq!(jt.address_by_index(0).space, f.w.arch.default_code_space());
    assert!(!jt.is_partial() && jt.is_recovered() && !jt.is_labelled());
}

#[test]
fn a_remainder_by_a_constant_bounds_the_switch_variable_without_a_guard() {
    // Released 12.2 (`getInitialRange`): the range of `x % 5` is 0..5, whatever the non-zero mask says
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300, 0x1400, 0x1500]);
    let mut f = fx(&toy);
    let s = rem_switch(&mut f, 5);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    assert_eq!(model_kind(&f, i), "basic");
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1200, 0x1300, 0x1400, 0x1500]);
    let rng = *f.fd.jump_table(i).unwrap().model().unwrap().value_range().unwrap().range();
    assert_eq!((rng.get_min(), rng.get_size()), (0, 5));
}

#[test]
fn the_size_of_the_range_is_what_the_guard_allows() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 5);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    assert_eq!(f.fd.jump_table(i).unwrap().num_entries(), 6);
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600]);
}

#[test]
fn labels_come_from_walking_the_normalized_values_back_to_the_switch_variable() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    assert_eq!(label_list(&f, i), vec![0, 1, 2]);
    assert!(f.fd.jump_table(i).unwrap().is_labelled());
    // each entry leads to its own case block; no default (every destination is used once)
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.default_block(), None);
    let sj = jt.to_switch_jump(&f.fd.graph).unwrap();
    assert_eq!(sj.block_of_index, s.cases);
    assert_eq!(sj.labels, vec![0, 1, 2]);
    assert_eq!(sj.indirect_op, Some(s.br));
    for (k, &c) in s.cases.iter().enumerate() {
        assert_eq!(jt.num_indices_by_block(&f.fd.graph, c).unwrap(), 1);
        assert_eq!(jt.index_by_block(&f.fd.graph, c, 0).unwrap(), k);
    }
    assert!(jt.index_by_block(&f.fd.graph, s.cases[0], 1).is_err());
    assert!(jt.num_indices_by_block(&f.fd.graph, s.guard).is_err(), "the guard is not a destination");
}

#[test]
fn the_most_common_destination_becomes_the_default_block() {
    // entries 1 and 3 go to the same block as entry 2
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1200, 0x1200]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 3);
    let i = table_for(&mut f, &s);
    // the duplicate destinations make the real flow produce 3 distinct edges; build them
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.remove_edge(g, s.switch, s.cases[3]).unwrap();
    f.fd.graph.blocks.remove_edge(g, s.switch, s.cases[2]).unwrap();
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.default_block(), Some(1), "the out-edge to the case block that three entries share");
    labels(&mut f, i);
    assert_eq!(label_list(&f, i), vec![0, 1, 2, 3]);
    let sj = f.fd.jump_table(i).unwrap().to_switch_jump(&f.fd.graph).unwrap();
    assert_eq!(sj.block_of_index[1], sj.block_of_index[3]);
    assert_eq!(sj.num_indices_by_block(sj.block_of_index[1]), 3);
}

#[test]
fn folding_in_the_normalization_makes_the_branchind_read_the_switch_variable() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    let mut env = f.w.env();
    f.fd.with_jump_table(i, |fd, jt| jt.fold_in_normalization(fd, &mut env)).unwrap().unwrap();
    f.check();
    assert_eq!(f.fd.graph.ir.obank[s.br].input(0), Some(s.idx));
    // the whole mask: no non-zero mask has been computed for the variable
    assert_eq!(f.fd.jump_table(i).unwrap().switch_var_consume(), u64::MAX);
}

#[test]
fn folding_in_the_guard_adds_the_guard_target_as_the_default_case() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    {
        let mut env = f.w.env();
        f.fd.with_jump_table(i, |fd, jt| {
            jt.fold_in_normalization(fd, &mut env).unwrap();
            assert!(jt.fold_in_guards(fd, &mut env).unwrap());
        })
        .unwrap();
    }
    f.check();
    let bdef = s.default.unwrap();
    let jt = f.fd.jump_table(i).unwrap();
    // the guard's destination is a fourth entry, last and unlabelled: the default
    assert_eq!(jt.num_entries(), 4);
    assert_eq!(jt.address_by_index(3).offset, 0x1400 + 0x100 * 2);
    assert_eq!(jt.label_by_index(3), NO_LABEL);
    assert_eq!(jt.default_block(), Some(3));
    assert!(jt.has_folded_default());
    // the CBRANCH became a BRANCH to the switch block; the default block hangs off the switch
    assert_eq!(f.fd.graph.ir.obank[s.cbranch].code(), OpCode::CpuiBranch);
    assert_eq!(f.fd.graph.blocks[s.guard].size_out(), 1);
    assert_eq!(f.fd.graph.blocks[s.switch].size_out(), 4);
    assert_eq!(f.fd.graph.blocks[s.switch].out_block(3), bdef);
    // the structured switch sees the default as one more destination
    let sj = jt.to_switch_jump(&f.fd.graph).unwrap();
    assert_eq!(sj.block_of_index.last().copied(), Some(bdef));
    assert_eq!(sj.labels, vec![0, 1, 2, NO_LABEL]);
    f.fd.install_switch_defaults();
    assert!(f.fd.graph.blocks[s.switch].is_default_branch(3));
    assert!(!f.fd.graph.blocks[s.switch].is_default_branch(0));
    // a second round finds nothing left to fold
    let mut env = f.w.env();
    let again = f.fd.with_jump_table(i, |fd, jt| jt.fold_in_guards(fd, &mut env)).unwrap().unwrap();
    assert!(!again);
}

#[test]
fn a_guard_that_targets_a_case_only_disarms_its_branch() {
    // the guard's out-of-range target is case block 0 itself
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    // retarget the guard at the first case: remove the edge to the default block, add one to case 0
    let g = f.fd.graph.bblocks();
    let bdef = s.default.unwrap();
    f.fd.graph.blocks.remove_edge(g, s.guard, bdef).unwrap();
    link(&mut f, s.guard, s.cases[0]);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    let mut env = f.w.env();
    f.fd.with_jump_table(i, |fd, jt| {
        jt.fold_in_normalization(fd, &mut env).unwrap();
        assert!(jt.fold_in_guards(fd, &mut env).unwrap());
    })
    .unwrap();
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.num_entries(), 3, "no entry was added");
    assert_eq!(jt.default_block(), Some(0), "the case the guard reaches is the default");
    // the condition became the constant that makes the CBRANCH never take that edge
    let cond = f.fd.graph.ir.obank[s.cbranch].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[cond].is_constant());
}

#[test]
fn recovering_with_loads_collected_gives_one_collapsed_table() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    f.fd.jump_table_mut(i).unwrap().set_load_collect(true);
    recover(&mut f, i).unwrap();
    let lps = f.fd.jump_table(i).unwrap().load_points();
    assert_eq!(lps.len(), 1);
    assert_eq!((lps[0].addr, lps[0].size, lps[0].num), (Address::new(RAM, TABLE), 4, 3));
}

#[test]
fn the_sanity_check_cuts_the_table_at_the_first_bad_address() {
    let toy = toy_with_table(&[0x1100, 0, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    assert_eq!(addresses(&f, i), vec![0x1100]);
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.model().unwrap().table_size(), 1, "the model is cut to match");
    assert!(f.fd.warnings().iter().any(|w| w.text.contains("Sanity check requires truncation of jumptable")));
}

/// The partial clone a table is recovered on warns about a truncated table with the
/// `(jumptable)` prefix; the warning belongs to the function (C++ keeps it in the shared comment
/// database under the function's entry address) and is printed with the function.
#[test]
fn the_warnings_of_the_partial_clone_move_to_the_function() {
    // the clone a table is recovered on carries the jump-table recovery flag
    let toy = toy_with_table(&[0x1100, 0, 0x1300]);
    let mut clone = fx(&toy);
    let s = classic(&mut clone, 2);
    let i = table_for(&mut clone, &s);
    clone.fd.set_flag(ff::JUMPTABLERECOVERY_ON, true);
    recover(&mut clone, i).unwrap();
    let text = "WARNING (jumptable): Sanity check requires truncation of jumptable";
    assert!(clone.fd.warnings().iter().any(|w| w.text == text));

    let toy2 = toy_with_table(&[0x1100]);
    let mut function = fx(&toy2);
    assert!(function.fd.warnings().is_empty());
    function.fd.absorb_warnings_of(&mut clone.fd);
    assert!(clone.fd.warnings().is_empty(), "the clone's warnings were taken");
    assert_eq!(function.fd.warnings().iter().filter(|w| w.text == text).count(), 1);
    // the same text again is not a second comment (`addCommentNoDuplicate`)
    let again = function.fd.warnings().to_vec();
    clone.fd.warnings = again;
    let before = function.fd.warnings().len();
    function.fd.absorb_warnings_of(&mut clone.fd);
    assert_eq!(function.fd.warnings().len(), before);
}

#[test]
fn a_table_of_one_null_address_is_a_thunk() {
    let toy = toy_with_table(&[0]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 0);
    let i = table_for(&mut f, &s);
    let err = recover(&mut f, i).unwrap_err();
    assert!(err.is_thunk(), "{err}");
    assert_eq!(err.to_string(), "Likely thunk");
}

#[test]
fn a_switch_variable_with_no_guard_and_no_bound_does_not_make_a_model() {
    // same function, but nothing restricts the index: no model within 1024 entries
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    // the guard compares something unrelated
    let other = f.input("r1");
    let less = f.fd.graph.ir.vbank[f.fd.graph.ir.obank[s.cbranch].input(1).unwrap()].def().unwrap();
    f.fd.op_set_input(&mut f.w.env(), less, other, 1).unwrap();
    let i = table_for(&mut f, &s);
    let err = recover(&mut f, i).unwrap_err();
    assert!(err.to_string().contains("Too many branches"), "{err}");
    assert_eq!(model_kind(&f, i), "none");
}

#[test]
fn a_bigger_table_than_the_architecture_allows_is_not_recovered() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    f.w.arch.set_max_jumptable_size(2);
    let i = table_for(&mut f, &s);
    let err = recover(&mut f, i).unwrap_err();
    assert!(err.to_string().contains("Too many branches"), "{err}");
}

// ------------------------------------------------------------------------------------------------
// JumpBasic2
// ------------------------------------------------------------------------------------------------

#[test]
fn jump_basic2_recovers_a_switch_whose_default_is_a_constant_on_another_path() {
    // idx 0..=2, and the value 3 from the other path: the entries of the table are the targets
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300, 0x1400]);
    let mut f = fx(&toy);
    let s = with_default_path(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    f.check();
    assert_eq!(model_kind(&f, i), "basic2");
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1200, 0x1300, 0x1400]);
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.model().unwrap().table_size(), 4);
    switch_over(&mut f, i);
    labels(&mut f, i);
    // the default value has no label
    assert_eq!(label_list(&f, i), vec![0, 1, 2, NO_LABEL]);
    let mut env = f.w.env();
    f.fd.with_jump_table(i, |fd, jt| {
        jt.fold_in_normalization(fd, &mut env).unwrap();
        // the guard stays (it may be the loop condition); the last entry is the default
        assert!(jt.fold_in_guards(fd, &mut env).unwrap());
    })
    .unwrap();
    let jt = f.fd.jump_table(i).unwrap();
    assert_eq!(jt.default_block(), Some(3));
    assert_eq!(f.fd.graph.ir.obank[s.cbranch].code(), OpCode::CpuiCbranch, "the guard is not removed");
    // the BRANCHIND reads the normalized variable, which dominates the switch
    assert_eq!(f.fd.graph.ir.obank[s.br].input(0), Some(s.idx));
}

// ------------------------------------------------------------------------------------------------
// JumpBasicOverride and the trivial model
// ------------------------------------------------------------------------------------------------

#[test]
fn an_override_finds_the_normalized_variable_that_produces_its_addresses() {
    let toy = toy_with_table(&[0x1200, 0x1100, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let addr = f.fd.graph.ir.obank[s.br].addr();
    let i = f.fd.install_jump_table(addr).unwrap();
    f.fd.link_jump_table(s.br).unwrap();
    // the override lists the addresses in any order, with a duplicate
    let want = [f.code(0x1300), f.code(0x1100), f.code(0x1200), f.code(0x1100)];
    f.fd.jump_table_mut(i).unwrap().set_override(&want, Address::default(), 0, 0);
    assert!(f.fd.jump_table(i).unwrap().is_override());
    recover(&mut f, i).unwrap();
    // the values 0, 1, 2 reach the table entries in the table's order, not the override's
    assert_eq!(addresses(&f, i), vec![0x1200, 0x1100, 0x1300]);
    labels(&mut f, i);
    assert_eq!(label_list(&f, i), vec![0, 1, 2]);
    assert_eq!(model_kind(&f, i), "override");
}

#[test]
fn an_override_that_no_variable_explains_falls_back_to_the_trivial_values() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let addr = f.fd.graph.ir.obank[s.br].addr();
    let i = f.fd.install_jump_table(addr).unwrap();
    f.fd.link_jump_table(s.br).unwrap();
    // 0x1500 is produced by no value
    let want = [f.code(0x1100), f.code(0x1500)];
    f.fd.jump_table_mut(i).unwrap().set_override(&want, Address::default(), 0, 0);
    recover(&mut f, i).unwrap();
    // the addresses are the override's, sorted; the values are the addresses themselves
    assert_eq!(addresses(&f, i), vec![0x1100, 0x1500]);
    labels(&mut f, i);
    // the "switch variable" is the target address, which is its own label
    assert_eq!(label_list(&f, i), vec![0x1100, 0x1500]);
}

#[test]
fn a_table_with_no_model_gets_the_trivial_model_and_labels_from_the_edges() {
    // a decoded table with only addresses: the switch block's out-edges are the destinations
    let toy = toy_with_table(&[]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    // addresses via the decoded element
    let bytes = {
        use crate::decompiler::core::address::Address as A;
        let mut enc = PackedEncode::new(Vec::new());
        use crate::program::model::pcode::encoder::Encoder;
        use crate::program::model::pcode::ids::{ELEM_DEST, ELEM_JUMPTABLE};
        enc.open_element(ELEM_JUMPTABLE).unwrap();
        A::new(f.w.arch.default_code_space(), 0x101c).encode(&mut enc, f.w.arch.spaces()).unwrap();
        for a in [0x1100u64, 0x1200, 0x1300] {
            enc.open_element(ELEM_DEST).unwrap();
            f.w.arch.spaces().encode_attributes(&mut enc, f.w.arch.default_code_space(), a, None).unwrap();
            enc.close_element(ELEM_DEST).unwrap();
        }
        enc.close_element(ELEM_JUMPTABLE).unwrap();
        enc.into_inner()
    };
    let dec = PackedDecode::new(f.w.arch.spaces().marshal_factory(), bytes);
    let regs = f.w.arch.program();
    let mut decoded = JumpTable::new(Address::default());
    decoded.decode(&dec, f.w.arch.spaces_mut(), regs).unwrap();
    assert_eq!(decoded.num_entries(), 3);
    // install it in place of the empty one
    f.fd.remove_jump_table(i);
    let at = decoded.op_address().offset;
    assert_eq!(at, 0x101c);
    let idx = f.fd.install_jump_table(*decoded.op_address()).unwrap();
    *f.fd.jump_table_mut(idx).unwrap() = decoded;
    f.fd.link_jump_table(s.br).unwrap();
    labels(&mut f, idx);
    assert_eq!(model_kind(&f, idx), "trivial");
    assert_eq!(label_list(&f, idx), vec![0x1100, 0x1200, 0x1300]);
    let sj = f.fd.jump_table(idx).unwrap().to_switch_jump(&f.fd.graph).unwrap();
    assert_eq!(sj.block_of_index, s.cases);
    assert_eq!(f.fd.jump_table(idx).unwrap().default_block(), None);
}

// ------------------------------------------------------------------------------------------------
// The list on Funcdata
// ------------------------------------------------------------------------------------------------

#[test]
fn tables_are_installed_linked_found_and_removed() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    assert_eq!(f.fd.num_jump_tables(), 0);
    assert!(f.fd.find_jump_table(s.br).is_none());
    let i = table_for(&mut f, &s);
    assert_eq!(f.fd.num_jump_tables(), 1);
    assert_eq!(f.fd.find_jump_table(s.br).unwrap().indirect_op(), Some(s.br));
    assert_eq!(f.fd.find_jump_table_index(s.br), Some(i));
    // a second table at the same address is refused
    let addr = f.fd.graph.ir.obank[s.br].addr();
    assert!(f.fd.install_jump_table(addr).is_err());
    // a table out of its slot is not seen, and comes back
    let seen = f.fd.with_jump_table(i, |fd, _jt| {
        assert!(fd.jump_table(i).is_none());
        assert_eq!(fd.num_jump_tables(), 1);
        7
    });
    assert_eq!(seen, Some(7));
    assert!(f.fd.jump_table(i).is_some());
    assert!(f.fd.with_jump_table(5, |_, _| ()).is_none());
    // removal clears the switch mark of the block
    assert!(f.fd.graph.blocks[s.switch].is_switch_out());
    f.fd.remove_jump_table(i);
    assert_eq!(f.fd.num_jump_tables(), 0);
    assert!(!f.fd.graph.blocks[s.switch].is_switch_out());
}

#[test]
fn clearing_keeps_only_overrides_and_forgets_what_they_derived() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    let other = f.code(0x5000);
    let j = f.fd.install_jump_table(other).unwrap();
    let a1100 = f.code(0x1100);
    f.fd.jump_table_mut(j).unwrap().set_override(&[a1100], Address::default(), 0, 0);
    f.fd.clear_jump_tables();
    assert_eq!(f.fd.num_jump_tables(), 1);
    let kept = f.fd.jump_table(0).unwrap();
    assert!(kept.is_override() && !kept.is_recovered() && kept.indirect_op().is_none());
    assert_eq!(*kept.op_address(), other);
}

#[test]
fn a_dead_branchind_drops_its_table_at_the_next_structure_reset() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    f.fd.op_destroy(&f.w.view(), s.br).unwrap();
    f.fd.structure_reset().unwrap();
    assert_eq!(f.fd.num_jump_tables(), 0);
    assert!(f.fd.warnings().iter().any(|w| w.header && w.text.contains("Recovered jumptable eliminated as dead code")));
}

#[test]
fn removing_the_block_of_a_branchind_removes_its_table() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let _ = table_for(&mut f, &s);
    // the table goes first; the rest of the removal (which refuses this block, whose cases still
    // read it) is not what is tested
    f.fd.graph.blocks[s.switch].set_dead();
    let _ = f.fd.block_remove_internal(&mut f.w.env(), s.switch, true);
    assert_eq!(f.fd.num_jump_tables(), 0);
}

#[test]
fn switch_jumps_map_the_branchind_to_what_the_structured_switch_reads() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    f.fd.jump_table_mut(i).unwrap().set_display_format(2);
    let m = f.fd.switch_jumps().unwrap();
    assert_eq!(m.len(), 1);
    let sj = &m[&s.br];
    assert_eq!((sj.labels.clone(), sj.display_format), (vec![0, 1, 2], 2));
}

// ------------------------------------------------------------------------------------------------
// earlyJumpTableFail
// ------------------------------------------------------------------------------------------------

/// `B: <prefix ops> ; BRANCHIND r1` where the prefix is built by `f`.
fn early(prefix: impl FnOnce(&mut Fx<'_>, BlockId) -> VarnodeId) -> RecoveryMode {
    let toy = toy();
    let mut f = fx(&toy);
    let b = f.block(0x1000);
    let target = prefix(&mut f, b);
    let (br, _) = emit(&mut f, b, 0x1010, OpCode::CpuiBranchind, &[target], None);
    f.fd.early_jump_table_fail(&f.w.view(), br)
}

#[test]
fn an_address_made_by_an_uninjected_callother_fails_early() {
    let mode = early(|f, b| {
        let id = f.constant(4, 0); // the toy machine has no user-op 0: an unspecialized one
        let (_, out) = emit(f, b, 0x1000, OpCode::CpuiCallother, &[id], Some(4));
        out.unwrap()
    });
    assert_eq!(mode, RecoveryMode::FailCallother);
}

#[test]
fn an_address_through_copies_and_constant_adds_does_not_fail_early() {
    let mode = early(|f, b| {
        let r = f.input("r0");
        let (_, c) = emit(f, b, 0x1000, OpCode::CpuiCopy, &[r], Some(4));
        let k = f.constant(4, 8);
        let (_, a) = emit(f, b, 0x1004, OpCode::CpuiIntAdd, &[c.unwrap(), k], Some(4));
        a.unwrap()
    });
    assert_eq!(mode, RecoveryMode::Success);
}

#[test]
fn an_unrelated_callother_does_not_fail_early() {
    let mode = early(|f, b| {
        let r = f.input("r0");
        let id = f.constant(4, 0);
        emit(f, b, 0x1000, OpCode::CpuiCallother, &[id], Some(4)); // writes a unique, not the address
        r
    });
    assert_eq!(mode, RecoveryMode::Success);
}

#[test]
fn a_load_or_a_call_stops_the_early_search_without_failing() {
    let mode = early(|f, b| {
        let r = f.input("r0");
        let spc = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
        let (_, v) = emit(f, b, 0x1000, OpCode::CpuiLoad, &[spc, r], Some(4));
        v.unwrap()
    });
    assert_eq!(mode, RecoveryMode::Success);
}

// ------------------------------------------------------------------------------------------------
// The <jumptable> element
// ------------------------------------------------------------------------------------------------

fn encode(f: &Fx<'_>, jt: &JumpTable) -> Vec<u8> {
    let mut enc = PackedEncode::new(Vec::new());
    jt.encode(&mut enc, f.w.arch.spaces()).unwrap();
    enc.into_inner()
}

fn decode(f: &mut Fx<'_>, bytes: Vec<u8>) -> Result<JumpTable, JumpError> {
    let dec = PackedDecode::new(f.w.arch.spaces().marshal_factory(), bytes);
    let regs = f.w.arch.program();
    let mut jt = JumpTable::new(Address::default());
    jt.decode(&dec, f.w.arch.spaces_mut(), regs)?;
    Ok(jt)
}

#[test]
fn a_recovered_table_round_trips_with_its_labels_and_load_records() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    f.fd.jump_table_mut(i).unwrap().set_load_collect(true);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    f.fd.jump_table_mut(i).unwrap().set_display_format(3);
    let bytes = encode(&f, f.fd.jump_table(i).unwrap());
    let back = decode(&mut f, bytes.clone()).unwrap();
    assert_eq!(*back.op_address(), f.code(0x101c));
    assert_eq!(back.display_format(), 3);
    assert_eq!(
        (0..back.num_entries()).map(|k| (back.address_by_index(k).offset, back.label_by_index(k))).collect::<Vec<_>>(),
        vec![(0x1100, 0), (0x1200, 1), (0x1300, 2)]
    );
    assert_eq!(back.load_points(), f.fd.jump_table(i).unwrap().load_points());
    assert!(back.model().is_none(), "only an override is stored");
    // and encodes back to the same bytes
    assert_eq!(encode(&f, &back), bytes);
}

#[test]
fn an_override_round_trips_with_its_normalization_hint() {
    let toy = toy_with_table(&[0x1100]);
    let mut f = fx(&toy);
    let code = f.code(0x1000);
    let mut jt = JumpTable::new(f.code(0x101c));
    jt.set_override(&[f.code(0x1300), f.code(0x1100)], code, 0xdead_beef, 5);
    // an override with no address table yet cannot be saved: give it one
    assert!(jt.encode(&mut PackedEncode::new(Vec::new()), f.w.arch.spaces()).is_err());
    let dest = f.code(0x1100);
    // a table with an address and an override
    let ov_bytes = {
        let mut e = PackedEncode::new(Vec::new());
        use crate::program::model::pcode::encoder::Encoder;
        use crate::program::model::pcode::ids::{
            ATTRIB_CONTENT, ELEM_BASICOVERRIDE, ELEM_DEST, ELEM_JUMPTABLE, ELEM_NORMADDR, ELEM_NORMHASH, ELEM_STARTVAL,
        };
        let sp = f.w.arch.spaces();
        e.open_element(ELEM_JUMPTABLE).unwrap();
        f.code(0x101c).encode(&mut e, sp).unwrap();
        e.open_element(ELEM_DEST).unwrap();
        sp.encode_attributes(&mut e, dest.space, dest.offset, None).unwrap();
        e.close_element(ELEM_DEST).unwrap();
        e.open_element(ELEM_BASICOVERRIDE).unwrap();
        for a in [0x1300u64, 0x1100] {
            e.open_element(ELEM_DEST).unwrap();
            sp.encode_attributes(&mut e, dest.space, a, None).unwrap();
            e.close_element(ELEM_DEST).unwrap();
        }
        e.open_element(ELEM_NORMADDR).unwrap();
        sp.encode_attributes(&mut e, code.space, code.offset, None).unwrap();
        e.close_element(ELEM_NORMADDR).unwrap();
        e.open_element(ELEM_NORMHASH).unwrap();
        e.write_unsigned_integer(ATTRIB_CONTENT, 0xdead_beef).unwrap();
        e.close_element(ELEM_NORMHASH).unwrap();
        e.open_element(ELEM_STARTVAL).unwrap();
        e.write_unsigned_integer(ATTRIB_CONTENT, 5).unwrap();
        e.close_element(ELEM_STARTVAL).unwrap();
        e.close_element(ELEM_BASICOVERRIDE).unwrap();
        e.close_element(ELEM_JUMPTABLE).unwrap();
        e.into_inner()
    };
    let mut with_addr = decode(&mut f, ov_bytes)
    .unwrap();
    assert!(with_addr.is_override());
    let bytes = encode(&f, &with_addr);
    let again = decode(&mut f, bytes.clone()).unwrap();
    assert!(again.is_override());
    assert_eq!(encode(&f, &again), bytes);
    // clearing keeps the override but not the address table
    with_addr.clear();
    assert!(with_addr.is_override() && !with_addr.is_recovered());
}

#[test]
fn an_override_with_no_destinations_is_refused() {
    let toy = toy_with_table(&[0x1100]);
    let mut f = fx(&toy);
    let mut e = PackedEncode::new(Vec::new());
    use crate::program::model::pcode::encoder::Encoder;
    use crate::program::model::pcode::ids::{ELEM_BASICOVERRIDE, ELEM_DEST, ELEM_JUMPTABLE};
    let sp = f.w.arch.spaces();
    e.open_element(ELEM_JUMPTABLE).unwrap();
    f.code(0x101c).encode(&mut e, sp).unwrap();
    e.open_element(ELEM_DEST).unwrap();
    sp.encode_attributes(&mut e, f.code(0).space, 0x1100, None).unwrap();
    e.close_element(ELEM_DEST).unwrap();
    e.open_element(ELEM_BASICOVERRIDE).unwrap();
    e.close_element(ELEM_BASICOVERRIDE).unwrap();
    e.close_element(ELEM_JUMPTABLE).unwrap();
    let err = decode(&mut f, e.into_inner()).unwrap_err();
    assert_eq!(err.to_string(), "Empty jumptable override");
}

#[test]
fn labels_must_not_stop_and_restart() {
    let toy = toy_with_table(&[0x1100]);
    let mut f = fx(&toy);
    let mut e = PackedEncode::new(Vec::new());
    use crate::program::model::pcode::encoder::Encoder;
    use crate::program::model::pcode::ids::{ATTRIB_LABEL, ELEM_DEST, ELEM_JUMPTABLE};
    let sp = f.w.arch.spaces();
    let sc = f.code(0).space;
    e.open_element(ELEM_JUMPTABLE).unwrap();
    f.code(0x101c).encode(&mut e, sp).unwrap();
    e.open_element(ELEM_DEST).unwrap();
    sp.encode_attributes(&mut e, sc, 0x1100, None).unwrap(); // no label
    e.close_element(ELEM_DEST).unwrap();
    e.open_element(ELEM_DEST).unwrap();
    sp.encode_attributes(&mut e, sc, 0x1200, None).unwrap();
    e.write_unsigned_integer(ATTRIB_LABEL, 4).unwrap(); // a label after a missing one
    e.close_element(ELEM_DEST).unwrap();
    e.close_element(ELEM_JUMPTABLE).unwrap();
    let err = decode(&mut f, e.into_inner()).unwrap_err();
    assert_eq!(err.to_string(), "Jumptable entries are missing labels");
}

#[test]
fn the_function_encodes_its_jump_table_list() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    // no tables: nothing is written
    let mut enc = PackedEncode::new(Vec::new());
    f.fd.encode_jump_table(&mut enc, f.w.arch.spaces()).unwrap();
    assert!(enc.into_inner().is_empty());
    let i = table_for(&mut f, &s);
    // an unrecovered table cannot be saved
    let mut enc = PackedEncode::new(Vec::new());
    assert!(f.fd.encode_jump_table(&mut enc, f.w.arch.spaces()).is_err());
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    let mut enc = PackedEncode::new(Vec::new());
    f.fd.encode_jump_table(&mut enc, f.w.arch.spaces()).unwrap();
    let bytes = enc.into_inner();
    assert!(!bytes.is_empty());

    let toy2 = toy_with_table(&[]);
    let mut g = fx(&toy2);
    let dec = PackedDecode::new(g.w.arch.spaces().marshal_factory(), bytes);
    let regs = g.w.arch.program();
    g.fd.decode_jump_table(&dec, g.w.arch.spaces_mut(), regs).unwrap();
    assert_eq!(g.fd.num_jump_tables(), 1);
    assert_eq!(addresses(&g, 0), vec![0x1100, 0x1200, 0x1300]);
    assert_eq!(label_list(&g, 0), vec![0, 1, 2]);
}

#[test]
fn a_clone_of_a_table_keeps_the_addresses_and_drops_the_rest() {
    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300]);
    let mut f = fx(&toy);
    let s = classic(&mut f, 2);
    let i = table_for(&mut f, &s);
    f.fd.jump_table_mut(i).unwrap().set_load_collect(true);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    let c = f.fd.jump_table(i).unwrap().partial_clone();
    assert_eq!(c.num_entries(), 3);
    assert_eq!(c.load_points().len(), 1);
    assert!(c.indirect_op().is_none() && !c.is_labelled());
    // the model's permanent part: the value iterator, no variables
    let m = c.model().unwrap();
    assert_eq!(m.table_size(), 3);
    assert!(m.path_meld().unwrap().is_empty() && m.normalized_varnode().is_none());
}

#[test]
fn dead_code_consumes_a_branchind_input_by_the_jump_tables_switch_variable_mask() {
    // `ActionDeadCode::apply` (coreaction.cc): for a BRANCHIND, `jt->getSwitchVarConsume()` is the
    // mask of the switch variable the op consumes, where `foldInNormalization` set it from the
    // variable's non-zero mask; a BRANCHIND with no recovered table consumes the whole variable
    use crate::decompiler::core::action::ActionLeaf;
    use crate::decompiler::core::actions::ActionDeadCode;

    let toy = toy_with_table(&[0x1100, 0x1200, 0x1300, 0x1400, 0x1500]);
    let mut f = fx(&toy);
    let s = rem_switch(&mut f, 5);
    let switch_var = f.fd.graph.ir.obank[s.br].input(0).expect("the BRANCHIND reads the loaded address");
    let i = table_for(&mut f, &s);
    recover(&mut f, i).unwrap();
    switch_over(&mut f, i);
    labels(&mut f, i);
    // the switch variable the BRANCHIND will read is a three-bit quantity (one byte, as `minimalmask` rounds)
    let unnormalized = f.fd.jump_table(i).unwrap().model().unwrap().unnormalized_varnode().expect("a switch variable");
    f.fd.graph.ir.vbank[unnormalized].set_nz_mask(0x7);
    let mut env = f.w.env();
    f.fd.with_jump_table(i, |fd, jt| jt.fold_in_normalization(fd, &mut env)).unwrap().unwrap();
    assert_eq!(f.fd.jump_table(i).unwrap().switch_var_consume(), 0xff, "`minimalmask` of a three-bit non-zero mask is the low byte");
    let switch_var_now = f.fd.graph.ir.obank[s.br].input(0).unwrap();
    assert_ne!(switch_var_now, switch_var, "the BRANCHIND reads the switch variable itself after the fold");

    // one pass of heritage, so dead-code removal is allowed and the consume masks mean something
    f.fd.build_heritage_info_list(&f.w.view());
    f.fd.op_heritage(&mut f.w.env()).unwrap();
    ActionDeadCode.apply(&mut f.fd, &mut f.w.env()).unwrap();
    // the BRANCHIND consumes the low byte of its four-byte switch variable, not all of it
    assert_eq!(f.fd.graph.ir.vbank[switch_var_now].consume(), 0xff);
}

mod assisted;
