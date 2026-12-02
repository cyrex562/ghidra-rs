//! Tests of heritage (D16) on functions built by hand on the toy machine.
//!
//! The C++ has no unit tests of `Heritage` (it is exercised through the whole decompiler), so the
//! expectations are worked out from `heritage.cc`. Every test that builds control flow checks the
//! result as SSA form independently of the algorithm: no reads of heritaged storage are free,
//! every definition dominates its uses, and the blocks with a `MULTIEQUAL` of a storage location
//! are exactly the iterated dominance frontier of the blocks that write it (and the entry block).

use std::collections::{BTreeSet, HashMap};

use crate::decompiler::core::database::GuardView;
use crate::decompiler::core::fspec::tests::toy::{REG, STACK};
use crate::decompiler::core::heritage::LoadGuard;
use crate::decompiler::core::ir::{op_from_iop_offset, pcode_op_flags as of, PcodeOpBank, VarnodeBank};

use super::*;

// ------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------

pub(super) fn link(f: &mut Fx<'_>, a: BlockId, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.add_edge(g, a, b).unwrap();
}

/// Make `b` the entry block and compute loops and dominators (`structureReset`).
pub(super) fn start(f: &mut Fx<'_>, b: BlockId) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b).unwrap();
    f.fd.structure_reset().unwrap();
}

pub(super) fn free(f: &mut Fx<'_>, addr: Address, size: i32) -> VarnodeId {
    f.fd.new_varnode(&mut f.w.env(), size, &addr, None).unwrap()
}

/// `dst = COPY src` appended to `bl` at code address `pc`.
pub(super) fn emit_copy(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: Address, size: i32, src: VarnodeId) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCopy);
    let out = f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, src, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

/// `dst = COPY #val`.
pub(super) fn emit_const(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: Address, size: i32, val: u64) -> (OpId, VarnodeId) {
    let c = f.constant(size, val);
    emit_copy(f, bl, pc, dst, size, c)
}

/// `dst = a <opc> b`.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_bin(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, dst: Address, size: i32, a: VarnodeId, b: VarnodeId) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, opc);
    let out = f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, a, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, b, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

/// `dst = reg + 1` with `reg` a free read of the same size, the typical "read r, write r'" op.
fn emit_inc(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: &str, src: &str) -> (OpId, VarnodeId) {
    let (d, s) = (rg(&f.w, dst), rg(&f.w, src));
    let read = free(f, s, 4);
    let one = f.constant(4, 1);
    emit_bin(f, bl, pc, OpCode::CpuiIntAdd, d, 4, read, one)
}

pub(super) fn emit_return(f: &mut Fx<'_>, bl: BlockId, pc: u64) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiReturn);
    let zero = f.constant(4, 0);
    f.fd.op_set_input(&mut f.w.env(), op, zero, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

/// Run one pass of heritage.
pub(super) fn heritage(f: &mut Fx<'_>) {
    f.fd.build_heritage_info_list(&f.w.view());
    f.fd.op_heritage(&mut f.w.env()).unwrap();
}

pub(super) fn obank<'a>(f: &'a Fx<'_>) -> &'a PcodeOpBank {
    &f.fd.graph.ir.obank
}

pub(super) fn vbank<'a>(f: &'a Fx<'_>) -> &'a VarnodeBank {
    &f.fd.graph.ir.vbank
}

pub(super) fn def_of(f: &Fx<'_>, vn: VarnodeId) -> OpId {
    vbank(f)[vn].def().expect("the varnode is written")
}

pub(super) fn input_of(f: &Fx<'_>, op: OpId, slot: usize) -> VarnodeId {
    obank(f)[op].input(slot).expect("the input is set")
}

/// The varnode that `op` reads in `slot` is the output of `def`.
pub(super) fn assert_reads_output_of(f: &Fx<'_>, op: OpId, slot: usize, def: OpId) {
    let vn = input_of(f, op, slot);
    assert_eq!(vbank(f)[vn].def(), Some(def), "input {slot} of {:?} is defined by the wrong op", obank(f)[op].code());
}

/// The ops of `opc` in the function, alive ones only.
pub(super) fn alive_ops(f: &Fx<'_>, opc: OpCode) -> Vec<OpId> {
    // only STORE, LOAD, RETURN and CALLOTHER have an op-code list
    f.fd.ops_alive().filter(|&o| obank(f)[o].code() == opc).collect()
}

fn block_of(f: &Fx<'_>, op: OpId) -> BlockId {
    obank(f)[op].parent().expect("the op is in a block")
}

fn dominance_frontier(f: &Fx<'_>) -> HashMap<BlockId, BTreeSet<BlockId>> {
    let blocks = &f.fd.graph.blocks;
    let mut df: HashMap<BlockId, BTreeSet<BlockId>> = HashMap::new();
    for &b in blocks.components(f.fd.graph.bblocks()) {
        if blocks[b].size_in() < 2 {
            continue;
        }
        for k in 0..blocks[b].size_in() {
            let mut runner = Some(blocks[b].in_block(k));
            while let Some(rn) = runner {
                if Some(rn) == blocks[b].immed_dom() {
                    break;
                }
                df.entry(rn).or_default().insert(b);
                runner = blocks[rn].immed_dom();
            }
        }
    }
    df
}

/// The blocks that need a phi-node for a variable written in `writers`, plus the entry block.
fn expected_phis(f: &Fx<'_>, writers: &[BlockId]) -> BTreeSet<BlockId> {
    let df = dominance_frontier(f);
    let entry = f.fd.graph.blocks.components(f.fd.graph.bblocks())[0];
    let mut work: Vec<BlockId> = writers.to_vec();
    work.push(entry);
    let mut seen: BTreeSet<BlockId> = work.iter().copied().collect();
    let mut res = BTreeSet::new();
    while let Some(b) = work.pop() {
        for &d in df.get(&b).into_iter().flatten() {
            res.insert(d);
            if seen.insert(d) {
                work.push(d);
            }
        }
    }
    res
}

/// The blocks that hold a `MULTIEQUAL` whose output is the storage `addr`.
fn phi_blocks(f: &Fx<'_>, addr: Address) -> BTreeSet<BlockId> {
    alive_ops(f, OpCode::CpuiMultiequal)
        .into_iter()
        .filter(|&op| obank(f)[op].output().is_some_and(|o| vbank(f)[o].addr() == addr))
        .map(|op| block_of(f, op))
        .collect()
}

/// The blocks with an op that writes the storage `addr` and is not a `MULTIEQUAL`.
fn writer_blocks(f: &Fx<'_>, addr: Address) -> Vec<BlockId> {
    f.fd.ops_alive()
        .filter(|&op| {
            obank(f)[op].code() != OpCode::CpuiMultiequal
                && obank(f)[op].output().is_some_and(|o| vbank(f)[o].addr() == addr)
        })
        .map(|op| block_of(f, op))
        .collect()
}

/// `MULTIEQUAL`s of `addr` are placed exactly where the dominance frontier says.
fn assert_phis_at_frontier(f: &Fx<'_>, addr: Address) {
    let writers = writer_blocks(f, addr);
    assert_eq!(phi_blocks(f, addr), expected_phis(f, &writers), "phi-nodes of {addr:?}");
}

/// The graph is SSA form for every read in `spaces`: no read is free, every definition dominates
/// its uses (for a `MULTIEQUAL`, the end of the matching predecessor), definitions in a block
/// come before their uses and every `MULTIEQUAL` has one input per in-edge.
pub(super) fn check_ssa(f: &Fx<'_>, spaces: &[SpaceId]) {
    f.check();
    let blocks = &f.fd.graph.blocks;
    for op in f.fd.ops_alive() {
        let o = &obank(f)[op];
        let use_block = o.parent().unwrap();
        if o.code() == OpCode::CpuiMultiequal {
            assert_eq!(o.num_input(), blocks[use_block].size_in(), "a MULTIEQUAL has an input for every in-edge");
        }
        for (slot, inp) in o.inputs().iter().enumerate() {
            let Some(vn) = *inp else { continue };
            let v = &vbank(f)[vn];
            if !spaces.contains(&v.space()) {
                continue;
            }
            assert!(v.is_written() || v.is_input(), "free read in slot {slot} of {:?} at {:?}", o.code(), v.addr());
            let Some(def) = v.def() else { continue };
            let def_block = obank(f)[def].parent().expect("a definition is in a block");
            let at = if o.code() == OpCode::CpuiMultiequal { blocks[use_block].in_block(slot) } else { use_block };
            assert!(blocks.dominates(def_block, at), "the definition of {:?} does not dominate its use", v.addr());
            if o.code() != OpCode::CpuiMultiequal && def_block == use_block {
                assert!(obank(f)[def].order() < o.order(), "definition of {:?} after its use", v.addr());
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Straight-line code, inputs and the pass bookkeeping
// ------------------------------------------------------------------------------------------------

#[test]
fn straight_line_reads_link_to_the_last_write_and_unwritten_reads_become_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let r0 = reg(&toy, "r0");
    let r0in = free(&mut f, r0, 4);
    let c5 = f.constant(4, 5);
    let (w1, w1out) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, 5);
    let one = free(&mut f, reg(&toy, "r1"), 4);
    let (a1, a1out) = emit_bin(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, reg(&toy, "r2"), 4, one, r0in);
    let r2read = free(&mut f, reg(&toy, "r2"), 4);
    let (w2, _) = emit_bin(&mut f, b0, 0x1008, OpCode::CpuiIntAdd, reg(&toy, "r1"), 4, r2read, c5);
    let r1read = free(&mut f, reg(&toy, "r1"), 4);
    let (c, _) = emit_copy(&mut f, b0, 0x100c, reg(&toy, "r3"), 4, r1read);
    assert_eq!(f.fd.get_heritage_pass(), 0);
    assert!(!f.fd.is_heritaged(r0in));
    heritage(&mut f);

    assert_eq!(f.fd.get_heritage_pass(), 1);
    check_ssa(&f, &[REG]);
    assert!(vbank(&f)[input_of(&f, a1, 1)].is_input(), "r0 was never written");
    assert_eq!(vbank(&f)[input_of(&f, a1, 1)].addr(), r0);
    assert_reads_output_of(&f, a1, 0, w1);
    assert_reads_output_of(&f, w2, 0, a1);
    assert_reads_output_of(&f, c, 0, w2);
    assert!(f.fd.is_heritaged(a1out) && f.fd.is_heritaged(w1out));
    assert!(alive_ops(&f, OpCode::CpuiMultiequal).is_empty(), "one block needs no phi-nodes");
    // the heritaged ranges of this pass are on record
    assert_eq!(f.fd.heritage_state().heritage_pass(&reg(&toy, "r1")), 0);
    assert_eq!(f.fd.heritage_state().heritage_pass(&f.ram(0x10)), -1);
    // the inputs are exactly the storage that is read before it is written
    let inputs: Vec<Address> = vbank(&f).iter_loc().filter(|&v| vbank(&f)[v].is_input()).map(|v| vbank(&f)[v].addr()).collect();
    assert_eq!(inputs, vec![r0]);
}

#[test]
fn a_second_pass_heritages_only_the_new_storage() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = free(&mut f, reg(&toy, "r0"), 4);
    let (w1, _) = emit_copy(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, x);
    heritage(&mut f);
    let in0 = input_of(&f, w1, 0);
    assert!(vbank(&f)[in0].is_input());

    // new ops after the first pass: a new write+read of r3, and a new read of the old r1
    let (w3, _) = emit_const(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, 9);
    let rd = free(&mut f, reg(&toy, "r3"), 4);
    let (c3, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "r2"), 4, rd);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    assert_eq!(f.fd.get_heritage_pass(), 2);
    assert_reads_output_of(&f, c3, 0, w3);
    assert_eq!(f.fd.heritage_state().heritage_pass(&reg(&toy, "r3")), 1);
    assert_eq!(f.fd.heritage_state().heritage_pass(&reg(&toy, "r1")), 0, "r1 keeps the pass it was linked in");
    assert_eq!(input_of(&f, w1, 0), in0, "the first pass's input is untouched");
}

#[test]
fn clearing_the_function_forgets_all_heritage() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = free(&mut f, reg(&toy, "r0"), 4);
    emit_copy(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, x);
    heritage(&mut f);
    assert_eq!(f.fd.heritage_state().heritage_pass(&reg(&toy, "r0")), 0);
    f.fd.clear(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.get_heritage_pass(), 0);
    assert_eq!(f.fd.heritage_state().heritage_pass(&reg(&toy, "r0")), -1);
    assert!(f.fd.load_guards().is_empty() && f.fd.store_guards().is_empty());
}

// ------------------------------------------------------------------------------------------------
// MULTIEQUAL placement
// ------------------------------------------------------------------------------------------------

#[test]
fn a_diamond_gets_a_multiequal_at_the_join() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1, b2, b3) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, b1);
    link(&mut f, b0, b2);
    link(&mut f, b1, b3);
    link(&mut f, b2, b3);
    start(&mut f, b0);
    emit_const(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, 0);
    let (wl, _) = emit_const(&mut f, b1, 0x1010, reg(&toy, "r1"), 4, 1);
    let (wr, _) = emit_const(&mut f, b2, 0x1020, reg(&toy, "r1"), 4, 2);
    // r2 is written on the left only, r3 only in the entry; both are read at the join
    emit_const(&mut f, b1, 0x1014, reg(&toy, "r2"), 4, 3);
    let (w3, _) = emit_const(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, 4);
    let (r1v, r2v, r3v) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4), free(&mut f, reg(&toy, "r3"), 4));
    let (s1, _) = emit_bin(&mut f, b3, 0x1030, OpCode::CpuiIntAdd, reg(&toy, "r0"), 4, r1v, r2v);
    let (s2, _) = emit_copy(&mut f, b3, 0x1034, reg(&toy, "r4"), 4, r3v);
    heritage(&mut f);
    check_ssa(&f, &[REG]);

    for name in ["r1", "r2", "r3"] {
        assert_phis_at_frontier(&f, reg(&toy, name));
    }
    let join = f.fd.graph.blocks.components(f.fd.graph.bblocks()).iter().copied().find(|&b| f.fd.graph.blocks[b].size_in() == 2).unwrap();
    assert_eq!(phi_blocks(&f, reg(&toy, "r1")), BTreeSet::from([join]));
    assert_eq!(phi_blocks(&f, reg(&toy, "r2")), BTreeSet::from([join]), "r2 is written on one side, so the join needs a phi-node (unpruned)");
    assert!(phi_blocks(&f, reg(&toy, "r3")).is_empty(), "written only in the entry, which dominates the join");
    // the phi-node of r1 takes the right definition from each predecessor
    let phi = alive_ops(&f, OpCode::CpuiMultiequal).into_iter().find(|&m| vbank(&f)[obank(&f)[m].output().unwrap()].addr() == reg(&toy, "r1")).unwrap();
    assert_eq!(obank(&f)[phi].num_input(), 2);
    for slot in 0..2 {
        let pred = f.fd.graph.blocks[join].in_block(slot);
        let def = def_of(&f, input_of(&f, phi, slot));
        assert_eq!(block_of(&f, def), pred);
        assert!(def == wl || def == wr);
    }
    assert_reads_output_of(&f, s1, 0, phi);
    // r2's phi has the entry's value (an input: r2 is not written there) on the other side
    let phi2 = alive_ops(&f, OpCode::CpuiMultiequal).into_iter().find(|&m| vbank(&f)[obank(&f)[m].output().unwrap()].addr() == reg(&toy, "r2")).unwrap();
    let kinds: Vec<bool> = (0..2).map(|s| vbank(&f)[input_of(&f, phi2, s)].is_input()).collect();
    assert_eq!(kinds.iter().filter(|&&k| k).count(), 1);
    assert_reads_output_of(&f, s1, 1, phi2);
    assert_reads_output_of(&f, s2, 0, w3);
    assert!(f.fd.graph.ir.obank[phi].is_marker());
}

#[test]
fn a_loop_gets_a_multiequal_at_the_header_with_a_back_edge_input() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, header, body, exit) = (f.block(0x1000), f.block(0x1010), f.block(0x1020), f.block(0x1030));
    link(&mut f, b0, header);
    link(&mut f, header, body);
    link(&mut f, body, header);
    link(&mut f, header, exit);
    start(&mut f, b0);
    let (init, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, 0);
    let (test, _) = emit_inc(&mut f, header, 0x1010, "r2", "r1");
    let (step, _) = emit_inc(&mut f, body, 0x1020, "r1", "r1");
    let rd = free(&mut f, reg(&toy, "r1"), 4);
    let (after, _) = emit_copy(&mut f, exit, 0x1030, reg(&toy, "r3"), 4, rd);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    assert_phis_at_frontier(&f, reg(&toy, "r1"));

    let header = block_of(&f, test);
    assert_eq!(phi_blocks(&f, reg(&toy, "r1")), BTreeSet::from([header]));
    let phi = alive_ops(&f, OpCode::CpuiMultiequal)[0];
    assert_eq!(block_of(&f, phi), header);
    // the entry edge brings the initialisation, the back edge the increment
    for slot in 0..2 {
        let pred = f.fd.graph.blocks[header].in_block(slot);
        let want = if f.fd.graph.blocks[header].is_back_edge_in(slot) { step } else { init };
        assert_reads_output_of(&f, phi, slot, want);
        assert_eq!(block_of(&f, want), pred);
    }
    assert_reads_output_of(&f, test, 0, phi);
    assert_reads_output_of(&f, step, 0, phi);
    assert_reads_output_of(&f, after, 0, phi);
    // r2 is written in the header, which is in its own dominance frontier through the back edge
    assert_phis_at_frontier(&f, reg(&toy, "r2"));
}

#[test]
fn nested_loops_place_phi_nodes_on_both_headers() {
    let toy = toy();
    let mut f = fx(&toy);
    let b = [0x1000, 0x1010, 0x1020, 0x1030, 0x1040, 0x1050].map(|a| f.block(a));
    let (entry, outer, inner, ibody, olatch, exit) = (b[0], b[1], b[2], b[3], b[4], b[5]);
    link(&mut f, entry, outer);
    link(&mut f, outer, inner);
    link(&mut f, inner, ibody);
    link(&mut f, ibody, inner);
    link(&mut f, inner, olatch);
    link(&mut f, olatch, outer);
    link(&mut f, outer, exit);
    start(&mut f, entry);
    emit_const(&mut f, entry, 0x1000, reg(&toy, "r1"), 4, 0);
    emit_const(&mut f, entry, 0x1004, reg(&toy, "r2"), 4, 0);
    emit_inc(&mut f, outer, 0x1010, "r3", "r1"); // reads r1 in the outer header
    emit_inc(&mut f, inner, 0x1020, "r4", "r2"); // reads r2 in the inner header
    emit_inc(&mut f, ibody, 0x1030, "r2", "r2"); // writes r2 in the inner body
    emit_inc(&mut f, olatch, 0x1040, "r1", "r2"); // writes r1 in the outer latch, reading r2
    let rd = free(&mut f, reg(&toy, "r1"), 4);
    emit_copy(&mut f, exit, 0x1050, reg(&toy, "r0"), 4, rd);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    for name in ["r1", "r2", "r3", "r4", "r0"] {
        assert_phis_at_frontier(&f, reg(&toy, name));
    }
    // r2 is written in the inner body: phi-nodes at the inner header and, since the inner loop
    // is left to the outer latch and back to the outer header, at the outer header too
    let r2_phis = phi_blocks(&f, reg(&toy, "r2"));
    assert!(r2_phis.contains(&inner) && r2_phis.contains(&outer), "{r2_phis:?}");
    assert_eq!(phi_blocks(&f, reg(&toy, "r1")), BTreeSet::from([outer]));
    f.check();
}

// ------------------------------------------------------------------------------------------------
// Partial overlaps: size normalization and refinement
// ------------------------------------------------------------------------------------------------

#[test]
fn a_short_read_of_a_wider_write_becomes_a_subpiece() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (w, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r10"), 4, 0x1234);
    let low = free(&mut f, reg(&toy, "r10l"), 2); // 2 bytes of the same register
    let one = f.constant(2, 1);
    let (add, _) = emit_bin(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, reg(&toy, "r9"), 2, low, one);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    // add reads `r10l`, which is now the output of SUBPIECE(r10, 0), and r10 is the COPY's output
    let low_in = input_of(&f, add, 0);
    let sub = def_of(&f, low_in);
    assert_eq!(obank(&f)[sub].code(), OpCode::CpuiSubpiece);
    assert_eq!(vbank(&f)[low_in].size(), 2);
    assert_reads_output_of(&f, sub, 0, w);
    assert_eq!(vbank(&f)[input_of(&f, sub, 1)].offset(), 0, "the least significant bytes");
    assert!(vbank(&f)[low_in].is_write_mask() || vbank(&f)[low_in].is_written());
}

#[test]
fn a_short_write_is_widened_with_pieces_of_the_old_value() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (w, wout) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r10l"), 2, 0x77); // low 2 bytes only
    let whole = free(&mut f, reg(&toy, "r10"), 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r9"), 4, whole);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    // r10 = PIECE(SUBPIECE(r10_in, 2), r10l): the upper bytes come from the incoming value
    let big = input_of(&f, rd, 0);
    let piece = def_of(&f, big);
    assert_eq!(obank(&f)[piece].code(), OpCode::CpuiPiece);
    assert_eq!(vbank(&f)[big].size(), 4);
    assert_eq!(input_of(&f, piece, 1), wout, "the least significant part is the original write");
    let hi = input_of(&f, piece, 0);
    let sub = def_of(&f, hi);
    assert_eq!(obank(&f)[sub].code(), OpCode::CpuiSubpiece);
    assert_eq!(vbank(&f)[hi].size(), 2);
    assert_eq!(vbank(&f)[input_of(&f, sub, 1)].offset(), 2);
    let incoming = input_of(&f, sub, 0);
    assert!(vbank(&f)[incoming].is_input() && vbank(&f)[incoming].size() == 4);
    assert!(vbank(&f)[wout].is_write_mask(), "the narrow write no longer counts as a write of the range");
    assert_eq!(block_of(&f, sub), b0);
    assert!(obank(&f)[sub].order() < obank(&f)[w].order(), "the upper bytes are read before the narrow write");
}

#[test]
fn a_read_of_two_writes_is_refined_to_a_piece_of_both() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let base = reg(&toy, "f0"); // 8 bytes at 0x20
    let lo_addr = base;
    let hi_addr = base.add(f.w.arch.spaces(), 4);
    let (wl, _) = emit_const(&mut f, b0, 0x1000, lo_addr, 4, 1);
    let (wh, _) = emit_const(&mut f, b0, 0x1004, hi_addr, 4, 2);
    let whole = free(&mut f, base, 8);
    let (rd, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "f1"), 8, whole);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let big = input_of(&f, rd, 0);
    let piece = def_of(&f, big);
    assert_eq!(obank(&f)[piece].code(), OpCode::CpuiPiece);
    assert_eq!(vbank(&f)[big].size(), 8);
    assert_reads_output_of(&f, piece, 0, wh); // little endian: the high part is input 0
    assert_reads_output_of(&f, piece, 1, wl);
    // both halves are on record as heritaged in this pass
    assert_eq!((f.fd.heritage_state().heritage_pass(&base), f.fd.heritage_state().heritage_pass(&hi_addr)), (0, 0));
}

#[test]
fn a_wide_write_with_narrow_reads_is_refined_with_subpieces() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let base = reg(&toy, "f0");
    let hi_addr = base.add(f.w.arch.spaces(), 4);
    let (w, _) = emit_const(&mut f, b0, 0x1000, base, 8, 0x0000_0002_0000_0001);
    let (lo, hi) = (free(&mut f, base, 4), free(&mut f, hi_addr, 4));
    let (rl, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r1"), 4, lo);
    let (rh, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "r2"), 4, hi);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    // SUBPIECEs of the wide write define the two halves that are read
    let lo_in = input_of(&f, rl, 0);
    let hi_in = input_of(&f, rh, 0);
    let (sl, sh) = (def_of(&f, lo_in), def_of(&f, hi_in));
    assert_eq!((obank(&f)[sl].code(), obank(&f)[sh].code()), (OpCode::CpuiSubpiece, OpCode::CpuiSubpiece));
    assert_eq!(vbank(&f)[input_of(&f, sl, 1)].offset(), 0);
    assert_eq!(vbank(&f)[input_of(&f, sh, 1)].offset(), 4);
    let temp = input_of(&f, sl, 0);
    assert_eq!(temp, input_of(&f, sh, 0), "both pieces come from one wide value");
    assert_eq!(def_of(&f, temp), w);
    assert_eq!(vbank(&f)[temp].size(), 8);
    assert_eq!(vbank(&f)[temp].addr(), base, "the write is as wide as the range: no refinement, the reads are SUBPIECEs of it");
}

#[test]
fn a_narrow_split_of_an_input_is_made_by_subpieces_at_the_start_of_the_function() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let base = reg(&toy, "f0");
    let hi_addr = base.add(f.w.arch.spaces(), 4);
    let wide = free(&mut f, base, 8);
    let wide_in = f.fd.set_input_varnode(&mut f.w.env(), wide).unwrap();
    let (use_wide, _) = emit_copy(&mut f, b0, 0x1000, reg(&toy, "f1"), 8, wide_in);
    let hi = free(&mut f, hi_addr, 4);
    let (use_hi, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r2"), 4, hi);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    assert_eq!(input_of(&f, use_wide, 0), wide_in);
    // the read of the upper half is a SUBPIECE of the 8-byte input
    let hi_in = input_of(&f, use_hi, 0);
    let sub = def_of(&f, hi_in);
    assert_eq!(obank(&f)[sub].code(), OpCode::CpuiSubpiece);
    assert!(vbank(&f)[input_of(&f, sub, 0)].is_input());
    assert_eq!(vbank(&f)[input_of(&f, sub, 1)].offset(), 4);
}

#[test]
fn an_input_read_only_through_its_low_four_bytes_stays_a_four_byte_input() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let base = reg(&toy, "f0");
    let low = free(&mut f, base, 4); // like `mov [rbp-4], edi`: only EDI of RDI is read
    let (cp, _) = emit_copy(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, low);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let inputs: Vec<(Address, i32)> =
        vbank(&f).iter_loc().filter(|&v| vbank(&f)[v].is_input()).map(|v| (vbank(&f)[v].addr(), vbank(&f)[v].size())).collect();
    assert_eq!(inputs, vec![(base, 4)], "the input is the four bytes that are read, not the whole register");
    assert!(vbank(&f)[input_of(&f, cp, 0)].is_input());
}

#[test]
fn holes_between_inputs_are_filled_and_the_pieces_joined() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    // two one-byte inputs at offsets 0 and 2 of r1, and a read of all 4 bytes (no refinement:
    // the range is not larger than 4 bytes)
    let r1 = reg(&toy, "r1");
    let r1b = r1.add(f.w.arch.spaces(), 2);
    let (i0, i2) = (free(&mut f, r1, 1), free(&mut f, r1b, 1));
    let (i0, i2) = (f.fd.set_input_varnode(&mut f.w.env(), i0).unwrap(), f.fd.set_input_varnode(&mut f.w.env(), i2).unwrap());
    let whole = free(&mut f, r1, 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, whole);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    // the read is the end of a chain of three PIECEs of four one-byte inputs
    let big = input_of(&f, rd, 0);
    let mut pieces = 0;
    let mut leaves = Vec::new();
    let mut work = vec![big];
    while let Some(v) = work.pop() {
        match vbank(&f)[v].def() {
            Some(op) => {
                assert_eq!(obank(&f)[op].code(), OpCode::CpuiPiece);
                pieces += 1;
                work.push(input_of(&f, op, 0));
                work.push(input_of(&f, op, 1));
            }
            None => leaves.push(v),
        }
    }
    assert_eq!(pieces, 3);
    assert_eq!(leaves.len(), 4);
    assert!(leaves.iter().all(|&l| vbank(&f)[l].is_input() && vbank(&f)[l].size() == 1));
    assert!(leaves.contains(&i0) && leaves.contains(&i2), "the existing inputs are the pieces");
    let mut offs: Vec<u64> = leaves.iter().map(|&l| vbank(&f)[l].offset()).collect();
    offs.sort_unstable();
    assert_eq!(offs, [r1.offset, r1.offset + 1, r1.offset + 2, r1.offset + 3]);
}

// ------------------------------------------------------------------------------------------------
// Delays of address spaces, dead code
// ------------------------------------------------------------------------------------------------

#[test]
fn the_stack_is_heritaged_one_pass_after_the_registers() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = free(&mut f, reg(&toy, "r0"), 4);
    let slot = free(&mut f, a(STACK, 0x10), 4); // a stack location that is read
    let (rd, _) = emit_bin(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, reg(&toy, "r1"), 4, x, slot);
    f.fd.build_heritage_info_list(&f.w.view());
    assert_eq!(f.fd.num_heritage_passes(STACK).unwrap(), -1, "the stack waits one pass");
    assert_eq!(f.fd.num_heritage_passes(REG).unwrap(), 0);
    heritage(&mut f);
    assert!(vbank(&f)[slot].is_free(), "the stack read is not linked in pass 0");
    assert_eq!(obank(&f)[rd].input(1), Some(slot));
    assert_eq!(f.fd.heritage_state().heritage_pass(&a(STACK, 0x10)), -1);
    assert_eq!(f.fd.num_heritage_passes(STACK).unwrap(), 0);
    assert!(f.fd.dead_removal_allowed(REG) && !f.fd.dead_removal_allowed(STACK));
    heritage(&mut f);
    check_ssa(&f, &[REG, STACK]);
    let linked = input_of(&f, rd, 1);
    assert!(vbank(&f)[linked].is_input() && vbank(&f)[linked].addr() == a(STACK, 0x10));
    assert_eq!(f.fd.heritage_state().heritage_pass(&a(STACK, 0x10)), 1);
    assert!(f.fd.dead_removal_allowed(STACK));
}

#[test]
fn new_reads_after_dead_code_removal_warn_and_ask_for_a_restart() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let x = free(&mut f, reg(&toy, "r0"), 4);
    emit_copy(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, x);
    heritage(&mut f);
    assert!(f.fd.warnings().is_empty());
    let regspace = f.w.arch.spaces().space_by_name("register").unwrap();
    assert_eq!(regspace, REG);
    f.fd.seen_deadcode(REG);
    // a new read of the already heritaged r0
    let again = free(&mut f, reg(&toy, "r0"), 4);
    emit_copy(&mut f, b0, 0x1004, reg(&toy, "r2"), 4, again);
    assert!(!f.fd.has_restart_pending());
    heritage(&mut f);
    assert!(f.fd.has_restart_pending(), "bumpDeadcodeDelay asks for a restart");
    assert!(f.fd.override_().has_deadcode_delay(REG, f.w.arch.spaces()));
    let w = f.fd.warnings();
    assert_eq!(w.len(), 1);
    assert!(w[0].header && w[0].text.starts_with("WARNING: Heritage AFTER dead removal. Example location: r0 : "), "{}", w[0].text);
    // it still got linked in
    check_ssa(&f, &[REG]);
}

#[test]
fn dead_code_delay_overrides_reach_the_heritage_state() {
    let toy = toy();
    let mut f = fx(&toy);
    f.fd.override_mut().insert_deadcode_delay(STACK, 3);
    f.fd.build_heritage_info_list(&f.w.view());
    assert_eq!(f.fd.heritage_state().dead_code_delay(STACK), 1);
    f.fd.apply_dead_code_delay().unwrap();
    assert_eq!(f.fd.heritage_state().dead_code_delay(STACK), 3);
    assert!(f.fd.set_dead_code_delay(STACK, 0).is_err());
    f.fd.set_dead_code_delay(REG, 2).unwrap();
    assert!(!f.fd.dead_removal_allowed(REG));
    assert!(!f.fd.dead_removal_allowed_seen(REG));
}

// ------------------------------------------------------------------------------------------------
// CALL guards
// ------------------------------------------------------------------------------------------------

/// A `CALL` whose call spec uses the model `__model1` (a spec made from scratch has none).
pub(super) fn model_call(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64) -> (OpId, CallSpecId) {
    let (op, fc) = call(f, bl, pc, target);
    let model = f.w.model("__model1");
    f.fd.call_spec_mut(fc).unwrap().proto_mut().set_model(Some(model), &f.w.arch);
    (op, fc)
}

pub(super) fn indirect_before(f: &Fx<'_>, call: OpId, addr: Address) -> Option<OpId> {
    alive_ops(f, OpCode::CpuiIndirect).into_iter().find(|&ind| {
        let iop = input_of(f, ind, 1);
        op_from_iop_offset(vbank(f)[iop].offset()) == call && obank(f)[ind].output().is_some_and(|o| vbank(f)[o].addr() == addr)
    })
}

#[test]
fn a_call_with_an_unknown_effect_gets_an_indirect_for_each_heritaged_range() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (before, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r2"), 4, 7);
    let (c, _) = model_call(&mut f, b0, 0x1004, 0x7000);
    let after = free(&mut f, reg(&toy, "r2"), 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "r3"), 4, after);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let ind = indirect_before(&f, c, reg(&toy, "r2")).expect("an INDIRECT for r2 at the call");
    assert_eq!(obank(&f)[ind].parent(), obank(&f)[c].parent());
    assert!(obank(&f)[ind].order() < obank(&f)[c].order(), "before the call");
    assert_reads_output_of(&f, ind, 0, before);
    assert_reads_output_of(&f, rd, 0, ind);
    assert!(!obank(&f)[ind].is_indirect_creation());
    // the other (written, never read) ranges of the block are guarded too: r3 is written after the call
    assert!(indirect_before(&f, c, reg(&toy, "r3")).is_some());
    // sp is "unaffected" by the model, so no INDIRECT for it even though it is heritaged
    let sp_read = free(&mut f, reg(&toy, "sp"), 4);
    emit_copy(&mut f, b0, 0x100c, reg(&toy, "r0"), 4, sp_read);
    heritage(&mut f);
    assert!(indirect_before(&f, c, reg(&toy, "sp")).is_none());
    check_ssa(&f, &[REG]);
}

#[test]
fn a_range_killed_by_the_call_is_created_by_an_indirect_without_a_value_before_it() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (c, _) = model_call(&mut f, b0, 0x1000, 0x7000);
    let r11 = reg(&toy, "r11");
    let after = free(&mut f, r11, 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, after);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let ind = indirect_before(&f, c, r11).expect("r11 is killed by the call");
    assert!(obank(&f)[ind].is_indirect_creation());
    let (in0, out) = (input_of(&f, ind, 0), obank(&f)[ind].output().unwrap());
    assert!(vbank(&f)[in0].is_constant());
    assert!(vbank(&f)[in0].flags() & vf::INDIRECT_CREATION != 0, "not a possible output: the input says it is a creation");
    assert!(vbank(&f)[out].flags() & vf::INDIRECT_CREATION != 0);
    assert_reads_output_of(&f, rd, 0, ind);
    assert!(f.fd.find_varnode_input(4, &r11).is_none(), "r11 is created by the call, not an input");
}

#[test]
fn a_possible_output_of_the_call_is_an_indirect_creation_and_a_trial() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (c, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_output();
    let r12 = reg(&toy, "r12"); // the output register of the model; also killed by the call
    let after = free(&mut f, r12, 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, after);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let spec = f.fd.call_spec(fc).unwrap();
    assert_eq!(spec.active_output().num_trials(), 1);
    assert_eq!(*spec.active_output().trial(0).address(), r12);
    let ind = indirect_before(&f, c, r12).unwrap();
    assert!(obank(&f)[ind].is_indirect_creation());
    assert!(vbank(&f)[input_of(&f, ind, 0)].flags() & vf::INDIRECT_CREATION == 0, "a possible output keeps its input unmarked");
    assert_reads_output_of(&f, rd, 0, ind);
}

#[test]
fn an_input_parameter_register_becomes_an_input_of_the_call() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (w, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 1);
    let (c, fc) = model_call(&mut f, b0, 0x1004, 0x7000);
    f.fd.call_spec_mut(fc).unwrap().init_active_input(&f.w.view());
    assert_eq!(obank(&f)[c].num_input(), 1);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    // r12 is the first parameter register of the model: the call reads it, from the write before it,
    // not from the INDIRECT that the call itself makes (they happen at the same time)
    assert_eq!(obank(&f)[c].num_input(), 2);
    assert_reads_output_of(&f, c, 1, w);
    let spec = f.fd.call_spec(fc).unwrap();
    assert_eq!(spec.active_input().num_trials(), 1);
    assert_eq!(*spec.active_input().trial(0).address(), reg(&toy, "r12"));
    // a register that is no parameter is not added
    assert!((0..obank(&f)[c].num_input()).all(|s| vbank(&f)[input_of(&f, c, s)].addr() != reg(&toy, "r3")));
}

#[test]
fn a_call_that_returns_nothing_into_a_range_does_not_guard_the_stack_placeholder() {
    // the stack placeholder LOAD of a call is removed just before the stack is heritaged
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (c, fc) = model_call(&mut f, b0, 0x1000, 0x7000);
    let slot = obank(&f)[c].num_input();
    let ph = f.fd.op_stack_load(&mut f.w.env(), STACK, 0, 4, c, None, false).unwrap();
    let load = def_of(&f, ph);
    f.fd.op_insert_input(&mut f.w.env(), c, ph, slot).unwrap();
    f.fd.call_spec_mut(fc).unwrap().set_stack_placeholder_slot(slot as i32);
    f.fd.graph.ir.vbank[ph].set_spacebase_placeholder();
    assert_eq!(obank(&f)[c].num_input(), 2);
    heritage(&mut f); // pass 0: registers; the stack waits
    assert_eq!(obank(&f)[c].num_input(), 2, "the placeholder stays until the stack is heritaged");
    assert_eq!(f.fd.call_spec(fc).unwrap().stack_placeholder_slot(), slot as i32);
    heritage(&mut f); // pass 1: the stack
    assert_eq!(obank(&f)[c].num_input(), 1, "the placeholder input is gone");
    assert_eq!(f.fd.call_spec(fc).unwrap().stack_placeholder_slot(), -1);
    assert!(obank(&f)[load].is_dead(), "so is the LOAD that made it");
    f.check();
}

// ------------------------------------------------------------------------------------------------
// STORE and LOAD guards
// ------------------------------------------------------------------------------------------------

fn emit_store(f: &mut Fx<'_>, bl: BlockId, pc: u64, space: SpaceId, ptr: VarnodeId, val: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(3, at);
    f.fd.op_set_opcode(op, OpCode::CpuiStore);
    let spc = f.fd.new_varnode_space(&mut f.w.env(), space).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, spc, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, ptr, 1).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, val, 2).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn emit_load(f: &mut Fx<'_>, bl: BlockId, pc: u64, space: SpaceId, dst: Address, ptr: VarnodeId) -> (OpId, VarnodeId) {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiLoad);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 4, &dst, op).unwrap();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), space).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, spc, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, ptr, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    (op, out)
}

#[test]
fn a_store_is_an_indirect_effect_on_memory_that_is_heritaged_after_it() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (ptr, val) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    let ram = f.w.arch.default_data_space();
    let store = emit_store(&mut f, b0, 0x1000, ram, ptr, val);
    let ram5000 = f.ram(0x5000);
    let mem = free(&mut f, ram5000, 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, mem);
    heritage(&mut f); // the registers
    assert!(vbank(&f)[mem].is_free(), "ram waits one pass");
    heritage(&mut f); // ram
    check_ssa(&f, &[REG, ram]);
    let ind = alive_ops(&f, OpCode::CpuiIndirect).into_iter().find(|&i| vbank(&f)[obank(&f)[i].output().unwrap()].addr() == f.ram(0x5000)).expect("an INDIRECT of the STORE");
    assert!(obank(&f)[ind].is_indirect_store());
    assert_eq!(op_from_iop_offset(vbank(&f)[input_of(&f, ind, 1)].offset()), store);
    assert!(vbank(&f)[input_of(&f, ind, 0)].is_input(), "the value before the store is the function's");
    assert_reads_output_of(&f, rd, 0, ind);
    assert!(obank(&f)[ind].flags() & of::INDIRECT_STORE != 0);
    // a store to a space does not affect the registers
    assert!(alive_ops(&f, OpCode::CpuiIndirect).iter().all(|&i| vbank(&f)[obank(&f)[i].output().unwrap()].space() == ram));
}

/// A function that loads through `sp + r1` and reads the stack word at offset 0x10.
fn indexed_load_function<'a>(toy: &'a crate::decompiler::core::fspec::tests::toy::Toy) -> (Fx<'a>, OpId, OpId, BlockId) {
    let mut f = fx(toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (sp, idx) = (free(&mut f, reg(&toy, "sp"), 4), free(&mut f, reg(&toy, "r1"), 4));
    let (_, ptr) = emit_bin(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, reg(&toy, "r2"), 4, sp, idx);
    let ram = f.w.arch.default_data_space();
    let (load, _) = emit_load(&mut f, b0, 0x1004, ram, reg(&toy, "r3"), ptr);
    let word = free(&mut f, a(STACK, 0x10), 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "r4"), 4, word);
    (f, load, rd, b0)
}

#[test]
fn an_indexed_load_through_the_stack_pointer_is_guarded() {
    let toy = toy();
    let (mut f, load, rd, _) = indexed_load_function(&toy);
    heritage(&mut f);
    assert!(f.fd.load_guards().is_empty(), "the stack has not been looked at yet");
    heritage(&mut f);
    check_ssa(&f, &[REG, STACK]);
    // the LOAD is recorded, marked, and its possible range analysed
    assert_eq!(f.fd.load_guards().len(), 1);
    assert!(f.fd.store_guards().is_empty());
    let guard = f.fd.load_guards()[0].clone();
    assert_eq!((guard.op(), guard.space()), (load, STACK));
    assert!(guard.analysis_state() >= 1, "value set analysis ran");
    assert!(guard.minimum() <= guard.maximum());
    assert!(guard.is_guarded(&a(STACK, 0x10)), "an unconstrained index could reach any word near the base");
    assert!(obank(&f)[load].uses_spacebase_ptr());
    // the COPY that kept the stack word live for the LOAD has been propagated away again
    assert!(alive_ops(&f, OpCode::CpuiCopy).into_iter().all(|c| vbank(&f)[obank(&f)[c].output().unwrap()].addr() != a(STACK, 0x10)
        || c == rd));
    assert!(vbank(&f)[input_of(&f, rd, 0)].is_input());
    // the guard as the local scope sees it
    let views = f.fd.load_guard_views(&mut f.w.env()).unwrap();
    assert_eq!(views.len(), 1);
    let v = &views[0];
    assert!(v.is_valid(OpCode::CpuiLoad) && !v.is_valid(OpCode::CpuiStore));
    assert_eq!((v.minimum(), v.maximum(), v.step()), (guard.minimum(), guard.maximum(), guard.step()));
    assert_eq!(v.is_range_locked(), guard.is_range_locked());
    assert_eq!(v.accessed_size(OpCode::CpuiLoad), 4);
    assert!(f.fd.store_guard_views(&mut f.w.env()).unwrap().is_empty());
    assert!(f.fd.store_guard(load).is_none());
}

#[test]
fn a_guarded_load_keeps_the_stack_words_it_may_read_live() {
    // a write to the stack word before the LOAD must still reach the LOAD's guard COPY
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (sp, idx) = (free(&mut f, reg(&toy, "sp"), 4), free(&mut f, reg(&toy, "r1"), 4));
    let (_, ptr) = emit_bin(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, reg(&toy, "r2"), 4, sp, idx);
    let (w, wout) = emit_const(&mut f, b0, 0x1004, a(STACK, 0x10), 4, 5);
    let ram = f.w.arch.default_data_space();
    let (load, _) = emit_load(&mut f, b0, 0x1008, ram, reg(&toy, "r3"), ptr);
    heritage(&mut f);
    heritage(&mut f);
    check_ssa(&f, &[REG, STACK]);
    // nothing reads the write, but the guard makes it an address-forced value that the dead-code
    // removal must keep, so the write is still there and its output is address forced
    assert!(!obank(&f)[w].is_dead());
    assert!(vbank(&f)[wout].is_addr_force(), "the boundary of the guard COPY is address forced");
    assert_eq!(f.fd.load_guards().len(), 1);
    assert!(f.fd.load_guards()[0].is_valid(obank(&f), OpCode::CpuiLoad));
    assert!(obank(&f)[load].uses_spacebase_ptr());
}

// ------------------------------------------------------------------------------------------------
// RETURN guards
// ------------------------------------------------------------------------------------------------

#[test]
fn a_possible_return_value_becomes_an_input_of_the_return() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    f.fd.init_active_output(&f.w.view());
    let (w, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 3);
    emit_const(&mut f, b0, 0x1004, reg(&toy, "r11"), 4, 4); // not a return register
    let ret = emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    assert_eq!(obank(&f)[ret].num_input(), 2);
    assert_reads_output_of(&f, ret, 1, w);
    let act = f.fd.active_output().unwrap();
    assert_eq!(act.num_trials(), 1);
    assert_eq!(*act.trial(0).address(), reg(&toy, "r12"));
}

#[test]
fn a_wider_range_than_the_return_register_is_truncated_for_the_return() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    f.fd.init_active_output(&f.w.view());
    let (w, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 8, 3); // r12 and the 4 bytes after it
    let ret = emit_return(&mut f, b0, 0x1004);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    assert_eq!(obank(&f)[ret].num_input(), 2);
    let val = input_of(&f, ret, 1);
    assert_eq!((vbank(&f)[val].addr(), vbank(&f)[val].size()), (reg(&toy, "r12"), 4));
    let sub = def_of(&f, val);
    assert_eq!(obank(&f)[sub].code(), OpCode::CpuiSubpiece);
    assert_reads_output_of(&f, sub, 0, w);
    assert_eq!(vbank(&f)[input_of(&f, sub, 1)].offset(), 0);
    assert_eq!(block_of(&f, sub), b0);
    assert!(obank(&f)[sub].order() < obank(&f)[ret].order());
    assert_eq!(f.fd.active_output().unwrap().num_trials(), 1);
}

#[test]
fn halting_returns_take_no_return_value() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    f.fd.init_active_output(&f.w.view());
    emit_const(&mut f, b0, 0x1000, reg(&toy, "r12"), 4, 3);
    let ret = emit_return(&mut f, b0, 0x1004);
    f.fd.op_mark_halt(ret, of::HALT).unwrap();
    heritage(&mut f);
    assert_eq!(obank(&f)[ret].num_input(), 1, "a halt is not a return");
}

// ------------------------------------------------------------------------------------------------
// The join space
// ------------------------------------------------------------------------------------------------

#[test]
fn a_read_of_a_joined_varnode_is_built_with_a_piece_of_its_parts() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (hi, lo) = (VarnodeData::new(REG, reg(&toy, "r10").offset, 4), VarnodeData::new(REG, reg(&toy, "r9").offset, 4));
    let rec = f.w.arch.spaces_mut().find_add_join(&[hi, lo], 0).unwrap().clone();
    let join_addr = Address::new(rec.unified().space, rec.unified().offset);
    let (wh, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "r10"), 4, 1);
    let (wl, _) = emit_const(&mut f, b0, 0x1004, reg(&toy, "r9"), 4, 2);
    let joined = free(&mut f, join_addr, 8);
    let (rd, _) = emit_copy(&mut f, b0, 0x1008, reg(&toy, "f0"), 8, joined);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let jv = input_of(&f, rd, 0);
    assert_eq!(vbank(&f)[jv].space(), rec.unified().space);
    let piece = def_of(&f, jv);
    assert_eq!(obank(&f)[piece].code(), OpCode::CpuiPiece);
    assert_reads_output_of(&f, piece, 0, wh);
    assert_reads_output_of(&f, piece, 1, wl);
    // the join-space varnode is also split again after it, for the registers it is made of
    let subs = alive_ops(&f, OpCode::CpuiSubpiece);
    assert_eq!(subs.len(), 2);
    assert!(subs.iter().all(|&s| input_of(&f, s, 0) == jv));
    let mut offs: Vec<u64> = subs.iter().map(|&s| vbank(&f)[input_of(&f, s, 1)].offset()).collect();
    offs.sort_unstable();
    assert_eq!(offs, [0, 4]);
}

#[test]
fn a_float_extension_is_truncated_to_the_register_it_extends() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let f0 = VarnodeData::new(REG, reg(&toy, "f0").offset, 8);
    let rec = f.w.arch.spaces_mut().find_add_join(&[f0], 4).unwrap().clone();
    assert!(rec.is_float_extension());
    let join_addr = Address::new(rec.unified().space, rec.unified().offset);
    let (w, _) = emit_const(&mut f, b0, 0x1000, reg(&toy, "f0"), 8, 0x4000_0000_0000_0000);
    let joined = free(&mut f, join_addr, 4);
    let (rd, _) = emit_copy(&mut f, b0, 0x1004, reg(&toy, "r1"), 4, joined);
    heritage(&mut f);
    check_ssa(&f, &[REG]);
    let jv = input_of(&f, rd, 0);
    let trunc = def_of(&f, jv);
    assert_eq!(obank(&f)[trunc].code(), OpCode::CpuiFloatFloat2float);
    assert_reads_output_of(&f, trunc, 0, w);
    assert_eq!(vbank(&f)[input_of(&f, trunc, 0)].size(), 8);
}

// ------------------------------------------------------------------------------------------------
// Forwarders
// ------------------------------------------------------------------------------------------------

#[test]
fn common_subexpressions_are_eliminated_only_for_heritaged_storage() {
    let toy = toy();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (a_, b_) = (free(&mut f, reg(&toy, "r0"), 4), free(&mut f, reg(&toy, "r1"), 4));
    let (op1, _) = emit_bin(&mut f, b0, 0x1000, OpCode::CpuiIntAdd, reg(&toy, "r2"), 4, a_, b_);
    let (a2, b2) = (free(&mut f, reg(&toy, "r0"), 4), free(&mut f, reg(&toy, "r1"), 4));
    let (op2, _) = emit_bin(&mut f, b0, 0x1004, OpCode::CpuiIntAdd, reg(&toy, "r3"), 4, a2, b2);
    // nothing is heritaged yet, so nothing is merged
    let mut list: Vec<(u32, OpId)> = [op1, op2].iter().map(|&o| (obank(&f)[o].get_cse_hash(vbank(&f)), o)).collect();
    let mut out = Vec::new();
    f.fd.cse_eliminate_list_heritaged(&mut f.w.env(), &mut list, &mut out).unwrap();
    assert!(out.is_empty());
    heritage(&mut f);
    // r0+r1 read the same two inputs now, and the outputs' storage is heritaged
    let mut list: Vec<(u32, OpId)> = [op1, op2].iter().map(|&o| (obank(&f)[o].get_cse_hash(vbank(&f)), o)).collect();
    f.fd.cse_eliminate_list_heritaged(&mut f.w.env(), &mut list, &mut out).unwrap();
    assert_eq!(out.len(), 1, "one of the two equal ops survives");
    f.check();
}

#[test]
fn guard_records_report_whether_they_still_describe_a_load() {
    let toy = toy();
    let (mut f, load, _, _) = indexed_load_function(&toy);
    heritage(&mut f);
    heritage(&mut f);
    let guard: LoadGuard = f.fd.load_guards()[0].clone();
    assert!(guard.is_valid(obank(&f), OpCode::CpuiLoad));
    assert!(!guard.is_valid(obank(&f), OpCode::CpuiStore));
    f.fd.op_destroy(&f.w.view(), load).unwrap();
    assert!(!guard.is_valid(obank(&f), OpCode::CpuiLoad), "a destroyed op is not valid");
    assert!(f.fd.load_guard_views(&mut f.w.env()).unwrap().is_empty(), "the local scope hears nothing of invalid guards");
}
