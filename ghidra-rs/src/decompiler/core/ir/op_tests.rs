//! Tests of the op arena (`op.cc`) and the graph primitives of `funcdata_op.cc`.
//!
//! `unittests/` has no op test, so these are hand-built cases. Blocks come from a small table
//! implementing [`BlockOps`] and [`BlockView`], the traits the block arena (D7) will implement.

use std::collections::{HashMap, HashSet};

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const IOP: SpaceId = SpaceId(5);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    m.insert_space(AddrSpace::iop(IOP)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}
fn reg(o: u64) -> Address {
    Address::new(REG, o)
}

/// A table of blocks: indexes, edges and the op list of each.
struct Blocks {
    ids: SlotMap<BlockId, ()>,
    list: Vec<BlockId>,
    outs: Vec<Vec<usize>>,
    preds: Vec<Vec<i32>>,
    ops: Vec<OpList>,
    loop_in: HashSet<(usize, usize)>,
}

impl Blocks {
    fn new() -> Blocks {
        Blocks {
            ids: SlotMap::with_key(),
            list: Vec::new(),
            outs: Vec::new(),
            preds: Vec::new(),
            ops: Vec::new(),
            loop_in: HashSet::new(),
        }
    }
    fn add(&mut self, preds: &[i32], outs: &[usize]) -> BlockId {
        let id = self.ids.insert(());
        self.list.push(id);
        self.outs.push(outs.to_vec());
        self.preds.push(preds.to_vec());
        self.ops.push(OpList::new());
        id
    }
    fn idx(&self, b: BlockId) -> usize {
        self.list.iter().position(|&x| x == b).unwrap()
    }
}

impl BlockOps for Blocks {
    fn block_index(&self, blk: BlockId) -> i32 {
        self.idx(blk) as i32
    }
    fn size_out(&self, blk: BlockId) -> usize {
        self.outs[self.idx(blk)].len()
    }
    fn out_block(&self, blk: BlockId, i: usize) -> BlockId {
        self.list[self.outs[self.idx(blk)][i]]
    }
    fn first_op(&self, blk: BlockId) -> Option<OpId> {
        self.ops[self.idx(blk)].first()
    }
    fn is_loop_in(&self, blk: BlockId, slot: usize) -> bool {
        self.loop_in.contains(&(self.idx(blk), slot))
    }
    fn find_common_block(&self, a: BlockId, b: BlockId) -> Option<BlockId> {
        Some(self.list[self.idx(a).min(self.idx(b))])
    }
}

impl BlockView for Blocks {
    fn num_in(&self, blk: i32) -> usize {
        self.preds[blk as usize].len()
    }
    fn in_index(&self, blk: i32, j: usize) -> i32 {
        self.preds[blk as usize][j]
    }
}

struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    g: IrGraph,
    b: Blocks,
}

fn fx() -> Fx {
    let mgr = arch();
    let env = TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    };
    let mut tf = TypeFactory::new(env);
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    Fx { mgr, tf, int4, g: IrGraph::new(UNIQ, 0x1000), b: Blocks::new() }
}

impl Fx {
    /// A new op with `nin` empty slots and op-code `code`, at `pc`.
    fn op(&mut self, code: OpCode, pc: u64, nin: usize) -> OpId {
        let op = self.g.new_op(nin, ram(pc));
        self.g.op_set_opcode(op, code);
        op
    }
    fn vn(&mut self, size: i32, addr: Address) -> VarnodeId {
        self.g.vbank.create(size, addr, self.int4, &self.mgr)
    }
    fn input(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.vn(size, addr);
        let IrGraph { vbank, obank } = &mut self.g;
        vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap()
    }
    fn konst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.g.new_constant(size, val, &mut self.tf, &self.mgr).unwrap()
    }
    fn set_in(&mut self, op: OpId, vn: VarnodeId, slot: usize) {
        self.g.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }
    fn set_out(&mut self, op: OpId, size: i32, addr: Address) -> VarnodeId {
        let v = self.vn(size, addr);
        self.g.op_set_output(op, v, &self.mgr).unwrap()
    }
    fn set_out_unique(&mut self, op: OpId, size: i32) -> VarnodeId {
        let v = self.g.vbank.create_unique(size, self.int4, &self.mgr);
        self.g.op_set_output(op, v, &self.mgr).unwrap()
    }
    /// Put a dead op at the end of block `bi` and make it alive.
    fn place(&mut self, op: OpId, bi: usize) {
        let blk = self.b.list[bi];
        self.g.obank.mark_alive(op).unwrap();
        self.g.obank[op].set_parent(Some(blk));
        let order = self.b.ops[bi].len() as u32 + 1;
        self.g.obank[op].set_order(order);
        self.g.obank.chain_insert(&mut self.b.ops[bi], Chain::Basic, None, op);
    }
    fn ok(&self) {
        self.g.verify_integrity().unwrap();
    }
}

fn ids(it: impl Iterator<Item = OpId>) -> Vec<OpId> {
    it.collect()
}

// ---------------------------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------------------------

#[test]
fn flag_values_match_op_hh() {
    assert_eq!(pcode_op_flags::STARTBASIC, 1);
    assert_eq!(pcode_op_flags::DEAD, 0x20);
    assert_eq!(pcode_op_flags::MARKER, 0x40);
    assert_eq!(pcode_op_flags::UNARY, 0x8000);
    assert_eq!(pcode_op_flags::RETURN_COPY, 0x80000);
    assert_eq!(pcode_op_flags::HAS_CALLSPEC, 0x20000000);
    assert_eq!(pcode_op_flags::INDIRECT_STORE, 0x80000000);
    assert_eq!(op_addl_flags::SPECIAL_PROP, 1);
    assert_eq!(op_addl_flags::IMMED_COPY, 0x800);
    assert_eq!(op_addl_flags::STORE_ALIASUPDATE, 0x1000);
}

#[test]
fn opcode_flag_table_spot_checks() {
    use pcode_op_flags as f;
    use OpCode::*;
    assert_eq!(opcode_flags(CpuiCopy), f::UNARY | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiLoad), f::SPECIAL | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiCbranch), f::SPECIAL | f::BRANCH | f::CODEREF | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiBranchind), f::SPECIAL | f::BRANCH | f::NOCOLLAPSE);
    assert_eq!(
        opcode_flags(CpuiCall),
        f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::CODEREF | f::NOCOLLAPSE
    );
    assert_eq!(opcode_flags(CpuiCallind), f::SPECIAL | f::CALL | f::HAS_CALLSPEC | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiCallother), f::SPECIAL | f::CALL | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiReturn), f::SPECIAL | f::RETURNS | f::NOCOLLAPSE | f::RETURN_COPY);
    assert_eq!(opcode_flags(CpuiIntEqual), f::BINARY | f::BOOLOUTPUT | f::COMMUTATIVE);
    assert_eq!(opcode_flags(CpuiIntSless), f::BINARY | f::BOOLOUTPUT);
    assert_eq!(opcode_flags(CpuiIntAdd), f::BINARY | f::COMMUTATIVE);
    assert_eq!(opcode_flags(CpuiIntSub), f::BINARY);
    assert_eq!(opcode_flags(CpuiIntCarry), f::BINARY | f::COMMUTATIVE | f::BOOLOUTPUT);
    assert_eq!(opcode_flags(CpuiIntSborrow), f::BINARY | f::BOOLOUTPUT);
    assert_eq!(opcode_flags(CpuiBoolNegate), f::UNARY | f::BOOLOUTPUT);
    assert_eq!(opcode_flags(CpuiFloatNan), f::UNARY | f::BOOLOUTPUT);
    assert_eq!(opcode_flags(CpuiMultiequal), f::SPECIAL | f::MARKER | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiIndirect), f::SPECIAL | f::MARKER | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiCast), f::UNARY | f::SPECIAL | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiPtradd), f::TERNARY | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiPtrsub), f::BINARY | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiNew), f::SPECIAL | f::CALL | f::NOCOLLAPSE);
    assert_eq!(opcode_flags(CpuiInsert), f::TERNARY);
    assert_eq!(opcode_flags(CpuiLzcount), f::UNARY);
    assert_eq!(opcode_flags(CpuiUnused1), 0);
}

#[test]
fn every_real_opcode_has_an_evaluation_type() {
    for n in 1..OpCode::CpuiMax.ordinal() {
        let opc = OpCode::from_ordinal(n).unwrap();
        if opc == OpCode::CpuiUnused1 {
            continue;
        }
        let fl = opcode_flags(opc);
        assert_ne!(fl & pcode_op_flags::EVAL_TYPE, 0, "{opc:?}");
        // every op-derived flag is inside the mask setOpcode clears
        assert_eq!(fl & !pcode_op_flags::OPCODE_DERIVED, 0, "{opc:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Creation, the sequence-number tree, alive/dead lists
// ---------------------------------------------------------------------------------------------

#[test]
fn create_orders_by_seqnum_and_starts_dead() {
    let mut f = fx();
    let a = f.g.new_op(2, ram(0x20));
    let b = f.g.new_op(1, ram(0x10));
    let c = f.g.new_op(0, ram(0x10));
    let ob = &f.g.obank;
    assert_eq!((ob[a].time(), ob[b].time(), ob[c].time()), (0, 1, 2));
    assert_eq!(ob.uniq_id(), 3);
    assert_eq!((ob[a].num_input(), ob[b].num_input(), ob[c].num_input()), (2, 1, 0));
    assert!(ob[a].inputs().iter().all(Option::is_none));
    assert!(!ob[a].has_opcode());
    assert_eq!(ids(ob.iter_all()), vec![b, c, a]);
    assert_eq!(ids(ob.iter_addr(ram(0x10))), vec![b, c]);
    assert_eq!(ids(ob.iter_addr(ram(0x20))), vec![a]);
    assert_eq!(ids(ob.iter_addr(ram(0x15))), vec![]);
    assert_eq!(ids(ob.iter_from_addr(ram(0x11))), vec![a]);
    assert_eq!(ob.find_last_op(ram(0x10)), Some(c));
    assert_eq!(ob.find_last_op(ram(0x15)), None);
    assert_eq!(ob.find_op(SeqNum::new(ram(0x20), 0)), Some(a));
    assert_eq!(ob.find_op(SeqNum::new(ram(0x20), 1)), None);
    // dead, in creation order
    assert!(ob[a].is_dead() && ob[b].is_dead() && ob[c].is_dead());
    assert_eq!(ids(ob.iter_dead()), vec![a, b, c]);
    assert_eq!((ob.num_dead(), ob.num_alive()), (3, 0));
    assert_eq!(ob.len(), 3);
    assert!(!ob.is_empty());
}

#[test]
fn create_with_seq_moves_the_counter_and_rejects_duplicates() {
    let mut f = fx();
    let sq = SeqNum::new(ram(0x40), 9);
    let a = f.g.new_op_seq(0, sq).unwrap();
    assert_eq!(f.g.obank.uniq_id(), 10);
    assert_eq!(f.g.obank.find_op(sq), Some(a));
    assert!(f.g.new_op_seq(0, sq).is_err());
    // a smaller time does not move the counter back
    f.g.new_op_seq(0, SeqNum::new(ram(0x40), 2)).unwrap();
    assert_eq!(f.g.obank.uniq_id(), 10);
    let n = f.g.new_op(0, ram(0x40));
    assert_eq!(f.g.obank[n].time(), 10);
}

#[test]
fn changing_opcode_moves_between_opcode_lists_and_refreshes_flags() {
    use pcode_op_flags as fl;
    let mut f = fx();
    let ld = f.op(OpCode::CpuiLoad, 0x10, 3);
    let st1 = f.op(OpCode::CpuiStore, 0x11, 3);
    let st2 = f.op(OpCode::CpuiStore, 0x12, 3);
    let rt = f.op(OpCode::CpuiReturn, 0x13, 1);
    let us = f.op(OpCode::CpuiCallother, 0x14, 1);
    let cp = f.op(OpCode::CpuiCopy, 0x15, 1);
    let ob = &mut f.g.obank;
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiStore)), vec![st1, st2]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiLoad)), vec![ld]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiReturn)), vec![rt]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiCallother)), vec![us]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiCopy)), vec![], "COPY has no dedicated list");

    ob.change_opcode(st1, OpCode::CpuiLoad);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiStore)), vec![st2]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiLoad)), vec![ld, st1]);
    ob.change_opcode(st2, OpCode::CpuiIntAdd);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiStore)), vec![]);
    ob.change_opcode(cp, OpCode::CpuiStore);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiStore)), vec![cp]);

    // derived flags are replaced, the others kept
    ob[st2].set_mark();
    assert_eq!(ob[st2].flags() & fl::EVAL_TYPE, fl::BINARY);
    assert!(ob[st2].is_commutative());
    ob.change_opcode(st2, OpCode::CpuiIntSub);
    assert!(!ob[st2].is_commutative());
    assert!(ob[st2].is_mark() && ob[st2].is_dead(), "non-derived flags survive");
    ob.change_opcode(st2, OpCode::CpuiCall);
    assert!(ob[st2].is_call() && ob[st2].is_code_ref() && !ob[st2].is_call_without_spec());
    ob.change_opcode(st2, OpCode::CpuiCallother);
    assert!(ob[st2].is_call() && ob[st2].is_call_without_spec());
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiCallother)), vec![us, st2]);
}

#[test]
fn alive_dead_transitions() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 1);
    let b = f.op(OpCode::CpuiCopy, 0x11, 1);
    let c = f.op(OpCode::CpuiCopy, 0x12, 1);
    let ob = &mut f.g.obank;
    ob.mark_alive(b).unwrap();
    ob.mark_alive(a).unwrap();
    assert!(!ob[a].is_dead());
    assert_eq!(ids(ob.iter_alive()), vec![b, a], "alive list is in the order made alive");
    assert_eq!(ids(ob.iter_dead()), vec![c]);
    assert!(ob.mark_alive(a).is_err(), "already alive");
    assert!(ob.mark_dead(c).is_err(), "already dead");
    ob.mark_dead(b).unwrap();
    assert!(ob[b].is_dead());
    assert_eq!(ids(ob.iter_alive()), vec![a]);
    assert_eq!(ids(ob.iter_dead()), vec![c, b]);
    assert_eq!(ids(ob.iter_alive().rev()), vec![a]);
    assert_eq!(ids(ob.iter_dead().rev()), vec![b, c]);
}

#[test]
fn destroy_retires_dead_ops_only() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiStore, 0x10, 3);
    let b = f.op(OpCode::CpuiCopy, 0x11, 1);
    let c = f.op(OpCode::CpuiCopy, 0x12, 1);
    let ob = &mut f.g.obank;
    ob.mark_alive(b).unwrap();
    assert!(ob.destroy(b).is_err(), "Deleting integrated op");
    ob.destroy(a).unwrap();
    assert!(ob[a].is_retired() && ob[a].is_dead(), "still marked dead, still in the arena");
    assert!(ob.get(a).is_some());
    assert_eq!(ob.retired(), &[a]);
    assert_eq!(ob.find_op(SeqNum::new(ram(0x10), 0)), None);
    assert_eq!(ids(ob.iter_all()), vec![b, c]);
    assert_eq!(ids(ob.iter_dead()), vec![c]);
    assert_eq!(ids(ob.iter_opcode(OpCode::CpuiStore)), vec![], "left the opcode list");
    assert!(ob.destroy(a).is_err(), "already retired");
    ob.destroy_dead();
    assert_eq!(ob.num_dead(), 0);
    assert_eq!(ob.retired(), &[a, c]);
    assert_eq!(ob.len(), 1);
    ob.clear();
    assert!(ob.is_empty() && ob.uniq_id() == 0 && ob.get(a).is_none());
}

#[test]
fn insert_after_dead_and_move_sequence() {
    let mut f = fx();
    let v: Vec<OpId> = (0..5).map(|i| f.op(OpCode::CpuiCopy, 0x10 + i, 1)).collect();
    let [a, b, c, d, e] = [v[0], v[1], v[2], v[3], v[4]];
    let ob = &mut f.g.obank;
    ob.insert_after_dead(a, d).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![b, c, d, a, e]);
    ob.insert_after_dead(e, b).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![b, e, c, d, a]);
    assert!(ob.insert_after_dead(a, a).is_err());
    ob.mark_alive(c).unwrap();
    assert!(ob.insert_after_dead(a, c).is_err(), "prev is alive");
    ob.mark_dead(c).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![b, e, d, a, c]);

    // move the run [e, d] to after c
    ob.move_sequence_dead(e, d, c).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![b, a, c, e, d]);
    assert_eq!(ids(ob.iter_dead().rev()), vec![d, e, c, a, b]);
    // moving to where it already is changes nothing
    ob.move_sequence_dead(e, d, c).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![b, a, c, e, d]);
    // a run that includes the target point, or does not end, is refused
    assert!(ob.move_sequence_dead(a, e, c).is_err());
    assert!(ob.move_sequence_dead(d, a, b).is_err());
    assert_eq!(ids(ob.iter_dead()), vec![b, a, c, e, d]);
    // to the very front is impossible (needs a prev), to the end works
    ob.move_sequence_dead(b, a, d).unwrap();
    assert_eq!(ids(ob.iter_dead()), vec![c, e, d, b, a]);
    assert_eq!(ob.num_dead(), 5);
}

#[test]
fn incidental_copies_are_marked_in_a_range() {
    let mut f = fx();
    let c1 = f.op(OpCode::CpuiCopy, 0x10, 1);
    let ad = f.op(OpCode::CpuiIntAdd, 0x11, 2);
    let c2 = f.op(OpCode::CpuiCopy, 0x12, 1);
    let c3 = f.op(OpCode::CpuiCopy, 0x13, 1);
    f.g.obank.mark_incidental_copy(c1, c2);
    let ob = &f.g.obank;
    assert!(ob[c1].is_incidental_copy());
    assert!(!ob[ad].is_incidental_copy(), "only COPYs");
    assert!(ob[c2].is_incidental_copy());
    assert!(!ob[c3].is_incidental_copy(), "outside the range");
}

#[test]
fn target_fallthru_and_address_lookup_in_the_dead_list() {
    let mut f = fx();
    let d1 = f.op(OpCode::CpuiCopy, 0x10, 1);
    let d2 = f.op(OpCode::CpuiCopy, 0x10, 1);
    let d3 = f.op(OpCode::CpuiCopy, 0x14, 1);
    let d4 = f.op(OpCode::CpuiCopy, 0x14, 1);
    f.g.obank[d1].set_flag(pcode_op_flags::STARTMARK);
    f.g.obank[d3].set_flag(pcode_op_flags::STARTMARK);
    let ob = &f.g.obank;
    assert_eq!(ob.target(d2), d1);
    assert_eq!(ob.target(d4), d3);
    assert_eq!(ob.target_at(ram(0x10)), Some(d1));
    assert_eq!(ob.target_at(ram(0x11)), Some(d3), "first op at or after the address");
    assert_eq!(ob.target_at(ram(0x15)), None);
    // fall-through: within an instruction it is the next op; at its end it is the next sequence number
    assert_eq!(ob.fallthru(d1, &NoBlocks), Some(d2));
    assert_eq!(ob.fallthru(d2, &NoBlocks), Some(d3));
    assert_eq!(ob.fallthru(d3, &NoBlocks), Some(d4));
    assert_eq!(ob.fallthru(d4, &NoBlocks), None);
}

// ---------------------------------------------------------------------------------------------
// Graph primitives
// ---------------------------------------------------------------------------------------------

#[test]
fn set_input_and_output_keep_descend_lists_and_def_keys_consistent() {
    let mut f = fx();
    let cp = f.op(OpCode::CpuiCopy, 0x10, 1);
    let ad = f.op(OpCode::CpuiIntAdd, 0x20, 2);
    let i0 = f.input(4, reg(0));
    f.set_in(cp, i0, 0);
    let t1 = f.set_out(cp, 4, reg(8));
    let k5 = f.konst(4, 5);
    f.set_in(ad, t1, 0);
    f.set_in(ad, k5, 1);
    let t2 = f.set_out(ad, 4, reg(8)); // same location as t1, different defining op
    f.ok();

    let g = &f.g;
    assert_eq!(g.vbank[i0].descend(), &[cp]);
    assert_eq!(g.vbank[t1].descend(), &[ad]);
    assert_eq!(g.vbank[t1].def(), Some(cp));
    assert_eq!(g.vbank[t2].def(), Some(ad));
    assert_eq!(g.obank[cp].output(), Some(t1));
    assert_eq!(g.vbank[t1].def_seq(), g.obank[cp].seq_num());
    assert!(g.vbank[t1].is_written() && g.vbank[i0].is_input());
    // the def index sorts written varnodes by the SeqNum of their defining op
    assert_eq!(g.vbank.iter_def().filter(|v| g.vbank[*v].is_written()).collect::<Vec<_>>(), vec![t1, t2]);
    assert_eq!(g.obank.num_descend(cp, &g.vbank), 1);
    assert_eq!(g.obank.num_descend(ad, &g.vbank), 0);

    // setting the same varnode again is a no-op
    f.set_in(ad, k5, 1);
    assert_eq!(f.g.vbank[k5].descend(), &[ad]);
    f.ok();
}

#[test]
fn defining_ops_created_in_reverse_still_sort_by_seqnum() {
    let mut f = fx();
    let late = f.op(OpCode::CpuiCopy, 0x30, 0);
    let early = f.op(OpCode::CpuiCopy, 0x10, 0);
    let mid = f.op(OpCode::CpuiCopy, 0x20, 0);
    let vl = f.set_out(late, 4, reg(0));
    let ve = f.set_out(early, 4, reg(0));
    let vm = f.set_out(mid, 4, reg(0));
    assert_eq!(f.g.vbank.iter_def().collect::<Vec<_>>(), vec![ve, vm, vl]);
    assert_eq!(f.g.vbank.iter_loc().collect::<Vec<_>>(), vec![ve, vm, vl]);
    f.ok();
}

#[test]
fn a_constant_that_is_already_read_is_not_shared() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiIntAdd, 0x10, 2);
    let b = f.op(OpCode::CpuiIntSub, 0x11, 2);
    let k = f.konst(4, 7);
    f.set_in(a, k, 1);
    f.set_in(b, k, 1);
    let kb = f.g.obank[b].input(1).unwrap();
    assert_ne!(kb, k, "a fresh constant was made");
    assert_eq!(f.g.vbank[kb].offset(), 7);
    assert_eq!(f.g.vbank[kb].size(), 4);
    assert!(f.g.vbank[kb].is_constant());
    assert_eq!(f.g.vbank[k].descend(), &[a]);
    assert_eq!(f.g.vbank[kb].descend(), &[b]);
    f.ok();
}

#[test]
fn unset_remove_insert_and_swap_inputs() {
    let mut f = fx();
    let ad = f.op(OpCode::CpuiIntAdd, 0x10, 2);
    let x = f.input(4, reg(0));
    let y = f.input(4, reg(4));
    let z = f.input(4, reg(8));
    f.set_in(ad, x, 0);
    f.set_in(ad, y, 1);

    f.g.op_unset_input(ad, 0, &f.mgr);
    assert_eq!(f.g.obank[ad].input(0), None);
    assert!(f.g.vbank[x].descend().is_empty());
    f.g.op_unset_input(ad, 0, &f.mgr); // already empty: nothing to do
    f.ok();

    f.set_in(ad, z, 0);
    f.g.op_swap_input(ad, 0, 1, &f.mgr);
    assert_eq!(f.g.obank[ad].inputs(), &[Some(y), Some(z)]);
    f.ok();

    f.g.op_remove_input(ad, 0, &f.mgr);
    assert_eq!(f.g.obank[ad].inputs(), &[Some(z)]);
    assert!(f.g.vbank[y].descend().is_empty());
    f.ok();

    f.g.op_insert_input(ad, x, 0, &mut f.tf, &f.mgr).unwrap();
    assert_eq!(f.g.obank[ad].inputs(), &[Some(x), Some(z)]);
    f.g.op_insert_input(ad, y, 1, &mut f.tf, &f.mgr).unwrap();
    assert_eq!(f.g.obank[ad].inputs(), &[Some(x), Some(y), Some(z)]);
    f.ok();

    f.g.op_set_all_input(ad, &[z, x], &mut f.tf, &f.mgr).unwrap();
    assert_eq!(f.g.obank[ad].inputs(), &[Some(z), Some(x)]);
    assert!(f.g.vbank[y].descend().is_empty());
    f.ok();

    // reading one varnode in two slots lists the op twice
    let same = f.op(OpCode::CpuiIntAdd, 0x11, 2);
    f.set_in(same, x, 0);
    f.set_in(same, x, 1);
    assert_eq!(f.g.vbank[x].descend().iter().filter(|&&o| o == same).count(), 2);
    f.ok();
}

#[test]
fn get_repeat_slot_walks_a_varnode_read_twice() {
    let mut f = fx();
    let ad = f.op(OpCode::CpuiIntAdd, 0x10, 3);
    let other = f.op(OpCode::CpuiCopy, 0x11, 1);
    let x = f.input(4, reg(0));
    let y = f.input(4, reg(4));
    f.set_in(ad, x, 0);
    f.set_in(other, x, 0);
    f.set_in(ad, y, 1);
    f.set_in(ad, x, 2);
    // x.descend = [ad, other, ad]
    assert_eq!(f.g.vbank[x].descend(), &[ad, other, ad]);
    let (ob, vb) = (&f.g.obank, &f.g.vbank);
    assert_eq!(ob[ad].get_slot(x), Some(0));
    assert_eq!(ob[ad].get_repeat_slot(ad, x, 0, 0, vb), Some(0));
    assert_eq!(ob[ad].get_repeat_slot(ad, x, 0, 2, vb), Some(2));
}

#[test]
fn replacing_an_output_frees_the_old_varnode() {
    let mut f = fx();
    let cp = f.op(OpCode::CpuiCopy, 0x10, 1);
    let ad = f.op(OpCode::CpuiIntAdd, 0x11, 2);
    let t1 = f.set_out(cp, 4, reg(0));
    let t2 = f.set_out(cp, 4, reg(8));
    assert_ne!(t1, t2);
    assert!(f.g.vbank[t1].is_free(), "the old output became free");
    assert_eq!(f.g.vbank[t1].def(), None);
    assert_eq!(f.g.obank[cp].output(), Some(t2));
    f.ok();

    // taking another op's output steals it
    let t3 = f.g.op_set_output(ad, t2, &f.mgr).unwrap();
    assert_eq!(t3, t2);
    assert_eq!(f.g.obank[cp].output(), None);
    assert_eq!(f.g.obank[ad].output(), Some(t2));
    assert_eq!(f.g.vbank[t2].def(), Some(ad));
    assert_eq!(f.g.vbank[t2].def_seq(), f.g.obank[ad].seq_num());
    f.ok();

    f.g.op_unset_output(ad);
    assert!(f.g.vbank[t2].is_free() && f.g.obank[ad].output().is_none());
    f.g.op_unset_output(ad); // nothing to do
    f.ok();
}

#[test]
fn destroying_varnodes_and_ops() {
    let mut f = fx();
    let cp = f.op(OpCode::CpuiCopy, 0x10, 1);
    let ad = f.op(OpCode::CpuiIntAdd, 0x11, 2);
    let i0 = f.input(4, reg(0));
    f.set_in(cp, i0, 0);
    let t = f.set_out(cp, 4, reg(8));
    let k = f.konst(4, 2);
    f.set_in(ad, t, 0);
    f.set_in(ad, k, 1);
    let r = f.set_out(ad, 4, reg(0x10));
    let before = f.g.vbank.num_varnodes();

    // destroying t severs both its reader and its definer
    f.g.destroy_varnode(t).unwrap();
    assert_eq!(f.g.obank[cp].output(), None);
    assert_eq!(f.g.obank[ad].input(0), None);
    assert_eq!(f.g.vbank.num_varnodes(), before - 1);
    f.ok();

    // ad is dead and unlinked from everything but its own varnodes: raw destroy takes them all
    f.g.op_destroy_raw(ad).unwrap();
    assert_eq!(f.g.vbank.num_varnodes(), before - 1 - 2, "the constant and the output went too");
    assert!(f.g.obank[ad].is_retired());
    assert!(f.g.vbank.get(r).is_none());
    f.ok();

    // an op that is not dead cannot be destroyed
    f.g.obank.mark_alive(cp).unwrap();
    assert!(f.g.op_destroy_raw(cp).is_err());
}

#[test]
fn mark_halt_only_applies_to_return() {
    use pcode_op_flags as fl;
    let mut f = fx();
    let rt = f.op(OpCode::CpuiReturn, 0x10, 1);
    let cp = f.op(OpCode::CpuiCopy, 0x11, 1);
    assert!(f.g.op_mark_halt(cp, fl::HALT).is_err());
    assert!(f.g.op_mark_halt(rt, fl::STARTBASIC).is_err(), "not a halt flag");
    f.g.op_mark_halt(rt, fl::NORETURN | fl::STARTBASIC).unwrap();
    assert_eq!(f.g.obank[rt].halt_type(), fl::NORETURN);
    assert!(!f.g.obank[rt].is_block_start(), "other bits are masked off");
}

// ---------------------------------------------------------------------------------------------
// The iop encoding and INDIRECT targets
// ---------------------------------------------------------------------------------------------

#[test]
fn iop_offsets_round_trip_and_are_never_zero() {
    let mut f = fx();
    let ops: Vec<OpId> = (0..20).map(|i| f.g.new_op(0, ram(i))).collect();
    let mut seen = HashSet::new();
    for &op in &ops {
        let off = iop_offset(op);
        assert_ne!(off, 0);
        assert!(seen.insert(off), "offsets are distinct");
        assert_eq!(op_from_iop_offset(off), op);
    }
    // retiring an op does not invalidate its encoding
    let victim = ops[3];
    let old = iop_offset(victim);
    f.g.obank.destroy(victim).unwrap();
    assert_eq!(op_from_iop_offset(old), victim, "retired ops still decode");
    assert!(f.g.obank.get(op_from_iop_offset(old)).unwrap().is_retired());
}

#[test]
fn indirect_target_follows_the_iop_input() {
    let mut f = fx();
    let st = f.op(OpCode::CpuiStore, 0x10, 3);
    let st2 = f.op(OpCode::CpuiStore, 0x14, 3);
    let ind = f.op(OpCode::CpuiIndirect, 0x10, 2);
    let x = f.input(4, reg(0));
    f.set_in(ind, x, 0);
    assert_eq!(f.g.obank.indirect_target_of(ind), None);

    let iv = f.g.new_varnode_iop(st, &mut f.tf, &f.mgr).unwrap();
    assert_eq!(f.g.vbank[iv].offset(), iop_offset(st));
    assert_eq!(f.g.vbank[iv].size(), IOP_SIZE);
    assert!(f.g.vbank[iv].is_annotation());
    f.set_in(ind, iv, 1);
    assert_eq!(f.g.obank.indirect_target_of(ind), Some(st));
    {
        let v = f.g.obank.view(&f.b);
        assert_eq!(v.indirect_target(ind), st);
        assert!(v.is_marker(ind));
    }

    // retargeting
    let iv2 = f.g.new_varnode_iop(st2, &mut f.tf, &f.mgr).unwrap();
    f.set_in(ind, iv2, 1);
    assert_eq!(f.g.obank.indirect_target_of(ind), Some(st2));
    // swapping the slots moves the iop out of slot 1
    f.g.op_swap_input(ind, 0, 1, &f.mgr);
    assert_eq!(f.g.obank.indirect_target_of(ind), None);
    f.g.op_swap_input(ind, 0, 1, &f.mgr);
    assert_eq!(f.g.obank.indirect_target_of(ind), Some(st2));
    f.g.op_unset_input(ind, 1, &f.mgr);
    assert_eq!(f.g.obank.indirect_target_of(ind), None);
    f.ok();
}

#[test]
fn indirect_uindex_uses_the_target_ops_order() {
    let mut f = fx();
    f.b.add(&[], &[]);
    let call = f.op(OpCode::CpuiCall, 0x10, 1);
    let ind = f.op(OpCode::CpuiIndirect, 0x10, 2);
    let filler = f.op(OpCode::CpuiCopy, 0x11, 1);
    f.place(filler, 0);
    f.place(call, 0);
    f.place(ind, 0);
    let iv = f.g.new_varnode_iop(call, &mut f.tf, &f.mgr).unwrap();
    let x = f.input(4, reg(0));
    f.set_in(ind, x, 0);
    f.set_in(ind, iv, 1);
    let v = f.g.obank.view(&f.b);
    assert_eq!(v.order(call), 2);
    assert_eq!(v.order(ind), 3);
    assert_eq!(CoverBlock::uindex(CoverPoint::Op(ind), &v), 2, "INDIRECT sits at its target");
    assert_eq!(v.parent_index(ind), 0);
}

// ---------------------------------------------------------------------------------------------
// OpView over the arena, covers
// ---------------------------------------------------------------------------------------------

#[test]
fn view_reports_block_indexes_and_unplaced_ops() {
    let mut f = fx();
    f.b.add(&[], &[1]);
    f.b.add(&[0], &[]);
    let a = f.op(OpCode::CpuiCopy, 0x10, 1);
    let b = f.op(OpCode::CpuiCopy, 0x11, 1);
    f.place(a, 1);
    let v = f.g.obank.view(&f.b);
    assert_eq!(v.parent_index(a), 1);
    assert_eq!(v.parent_index(b), -1);
    assert_eq!(v.code(a), OpCode::CpuiCopy);
    assert_eq!(v.num_input(a), 1);
    assert_eq!(v.input(a, 0), None);
    assert_eq!(v.order(a), 1);
    assert_eq!(v.num_in(1), 1);
    assert_eq!(v.in_index(1, 0), 0);
}

fn diamond(f: &mut Fx) {
    f.b.add(&[], &[1, 2]);
    f.b.add(&[0], &[3]);
    f.b.add(&[0], &[3]);
    f.b.add(&[1, 2], &[]);
}

fn cb(start: CoverPoint, stop: CoverPoint) -> CoverBlock {
    let mut c = CoverBlock::new();
    c.set_begin(start);
    c.set_end(stop);
    c
}

#[test]
fn cover_over_the_op_arena_matches_the_hand_built_graph() {
    let mut f = fx();
    diamond(&mut f);
    let d = f.op(OpCode::CpuiCopy, 0x10, 1);
    let phi = f.op(OpCode::CpuiMultiequal, 0x40, 2);
    f.place(d, 0);
    f.place(phi, 3);
    let src = f.input(4, reg(0x20));
    f.set_in(d, src, 0);
    let v = f.set_out(d, 4, reg(0));
    let other = f.input(4, reg(8));
    f.set_in(phi, v, 0); // from block 1
    f.set_in(phi, other, 1); // from block 2
    f.ok();

    let IrGraph { vbank, obank } = &mut f.g;
    vbank[v].calc_cover();
    let ctx = obank.view(&f.b);
    let c = vbank.cover(v, &ctx).cloned().unwrap();
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(c.cover_block(0), cb(CoverPoint::Op(d), CoverPoint::End));
    assert_eq!(c.cover_block(1), all);
    assert!(c.cover_block(2).is_empty(), "the other branch is not covered");
    assert_eq!(c.cover_block(3), cb(CoverPoint::Begin, CoverPoint::Op(phi)));

    // an input is covered from the start of block 0 to its last reader
    vbank[src].calc_cover();
    let ci = vbank.cover(src, &ctx).cloned().unwrap();
    assert_eq!(ci.cover_block(0), cb(CoverPoint::Input, CoverPoint::Op(d)));
}

// ---------------------------------------------------------------------------------------------
// CSE
// ---------------------------------------------------------------------------------------------

struct Cse {
    f: Fx,
    a: OpId,
    b: OpId,
}

fn cse_pair(code: OpCode, k1: u64, k2: u64) -> Cse {
    let mut f = fx();
    let x = f.input(4, reg(0));
    let a = f.op(code, 0x10, 2);
    let b = f.op(code, 0x14, 2);
    f.set_in(a, x, 0);
    let ka = f.konst(4, k1);
    f.set_in(a, ka, 1);
    // `x` may have one reader per op only if it is an input; inputs may have many.
    f.set_in(b, x, 0);
    let kb = f.konst(4, k2);
    f.set_in(b, kb, 1);
    f.set_out_unique(a, 4);
    f.set_out_unique(b, 4);
    Cse { f, a, b }
}

#[test]
fn cse_hash_and_match_for_the_same_expression() {
    let c = cse_pair(OpCode::CpuiIntAdd, 5, 5);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert_ne!(ob[c.a].get_cse_hash(vb), 0);
    assert_eq!(ob[c.a].get_cse_hash(vb), ob[c.b].get_cse_hash(vb));
    assert!(ob[c.a].is_cse_match(&ob[c.b], vb));
    assert!(ob[c.b].is_cse_match(&ob[c.a], vb));
}

#[test]
fn cse_differs_for_different_constants_or_opcodes() {
    let c = cse_pair(OpCode::CpuiIntAdd, 5, 6);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert_ne!(ob[c.a].get_cse_hash(vb), ob[c.b].get_cse_hash(vb));
    assert!(!ob[c.a].is_cse_match(&ob[c.b], vb));

    let mut c = cse_pair(OpCode::CpuiIntAdd, 5, 5);
    c.f.g.op_set_opcode(c.b, OpCode::CpuiIntMult);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert_ne!(ob[c.a].get_cse_hash(vb), ob[c.b].get_cse_hash(vb));
    assert!(!ob[c.a].is_cse_match(&ob[c.b], vb));
}

#[test]
fn cse_hash_value_follows_the_c_formula() {
    let c = cse_pair(OpCode::CpuiIntAdd, 5, 5);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    let x = ob[c.a].input(0).unwrap();
    let mut h = (4u32 << 8) | OpCode::CpuiIntAdd as u32;
    h = h.rotate_left(8) ^ vb[x].create_index();
    h = h.rotate_left(8) ^ 5;
    assert_eq!(ob[c.a].get_cse_hash(vb), h);
}

#[test]
fn cse_ignores_copy_special_ops_and_unequal_variables() {
    let c = cse_pair(OpCode::CpuiCopy, 5, 5);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert_eq!(ob[c.a].get_cse_hash(vb), 0, "COPY is left to copy propagation");
    assert!(!ob[c.a].is_cse_match(&ob[c.b], vb));

    let c = cse_pair(OpCode::CpuiLoad, 5, 5);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert_eq!(ob[c.a].get_cse_hash(vb), 0, "special ops are not hashable");
    assert!(!ob[c.a].is_cse_match(&ob[c.b], vb));

    // different non-constant inputs
    let mut c = cse_pair(OpCode::CpuiIntAdd, 5, 5);
    let y = c.f.input(4, reg(4));
    c.f.set_in(c.b, y, 0);
    let (ob, vb) = (&c.f.g.obank, &c.f.g.vbank);
    assert!(!ob[c.a].is_cse_match(&ob[c.b], vb));
}

// ---------------------------------------------------------------------------------------------
// Collapse and evaluation
// ---------------------------------------------------------------------------------------------

#[test]
fn collapsibility_and_collapse() {
    let mut f = fx();
    let ad = f.op(OpCode::CpuiIntAdd, 0x10, 2);
    let k3 = f.konst(4, 3);
    let k4 = f.konst(4, 4);
    f.set_in(ad, k3, 0);
    f.set_in(ad, k4, 1);
    assert!(!f.g.obank[ad].is_collapsible(&f.g.vbank), "no output yet");
    f.set_out_unique(ad, 4);
    assert!(f.g.obank[ad].is_collapsible(&f.g.vbank));
    let behave = OpBehavior::for_opcode(OpCode::CpuiIntAdd, None).unwrap();
    let (val, marked) = f.g.obank[ad].collapse(&f.g.vbank, &behave, |_| false).unwrap();
    assert_eq!((val, marked), (7, false));
    let (_, marked) = f.g.obank[ad].collapse(&f.g.vbank, &behave, |v| v == k4).unwrap();
    assert!(marked, "a symbol on the second input is reported");

    // a non-constant input, a NOCOLLAPSE op-code and an oversized output are not collapsible
    let x = f.input(4, reg(0));
    f.set_in(ad, x, 1);
    assert!(!f.g.obank[ad].is_collapsible(&f.g.vbank));
    let cp = f.op(OpCode::CpuiCopy, 0x11, 1);
    let k = f.konst(4, 1);
    f.set_in(cp, k, 0);
    f.set_out_unique(cp, 4);
    assert!(!f.g.obank[cp].is_collapsible(&f.g.vbank));
    let big = f.op(OpCode::CpuiIntAdd, 0x12, 2);
    let (k1, k2) = (f.konst(9, 1), f.konst(9, 2));
    f.set_in(big, k1, 0);
    f.set_in(big, k2, 1);
    f.set_out_unique(big, 9);
    assert!(!f.g.obank[big].is_collapsible(&f.g.vbank));
}

#[test]
fn collapse_unary_and_errors() {
    let mut f = fx();
    let neg = f.op(OpCode::CpuiInt2comp, 0x10, 1);
    let k = f.konst(4, 1);
    f.set_in(neg, k, 0);
    f.set_out_unique(neg, 4);
    let behave = OpBehavior::for_opcode(OpCode::CpuiInt2comp, None).unwrap();
    assert_eq!(f.g.obank[neg].collapse(&f.g.vbank, &behave, |_| false).unwrap().0, 0xffff_ffff);

    // a special op cannot be collapsed
    let ld = f.op(OpCode::CpuiLoad, 0x11, 1);
    let kk = f.konst(4, 9);
    f.set_in(ld, kk, 0);
    f.set_out_unique(ld, 4);
    assert!(f.g.obank[ld].collapse(&f.g.vbank, &behave, |_| false).is_err());
}

#[test]
fn execute_simple_reports_evaluation_errors_as_none() {
    let mut f = fx();
    let dv = f.op(OpCode::CpuiIntDiv, 0x10, 2);
    let (a, b) = (f.konst(4, 8), f.konst(4, 2));
    f.set_in(dv, a, 0);
    f.set_in(dv, b, 1);
    f.set_out_unique(dv, 4);
    let behave = OpBehavior::for_opcode(OpCode::CpuiIntDiv, None).unwrap();
    assert_eq!(f.g.obank[dv].execute_simple(&f.g.vbank, &behave, &[9, 3]).unwrap(), Some(3));
    assert_eq!(
        f.g.obank[dv].execute_simple(&f.g.vbank, &behave, &[9, 0]).unwrap(),
        None,
        "division by zero is an EvaluationError"
    );
    let st = f.op(OpCode::CpuiStore, 0x11, 1);
    let k = f.konst(4, 1);
    f.set_in(st, k, 0);
    f.set_out_unique(st, 4);
    assert!(f.g.obank[st].execute_simple(&f.g.vbank, &behave, &[1]).is_err());
}

// ---------------------------------------------------------------------------------------------
// Non-zero mask
// ---------------------------------------------------------------------------------------------

/// `code` over inputs of `in_size` bytes with the given masks (constants for `consts`), output of
/// `out_size` bytes. Returns the op.
fn nz_op(f: &mut Fx, code: OpCode, in_size: i32, ins: &[(Option<u64>, u64)], out_size: i32) -> OpId {
    let pc = 0x100 + f.g.obank.len() as u64;
    let op = f.op(code, pc, ins.len());
    for (i, &(konst, mask)) in ins.iter().enumerate() {
        let v = match konst {
            Some(k) => f.konst(in_size, k),
            None => {
                let v = f.input(in_size, reg(0x100 + 0x20 * pc + 8 * i as u64));
                f.g.vbank[v].set_nz_mask(mask);
                v
            }
        };
        f.set_in(op, v, i);
    }
    f.set_out_unique(op, out_size);
    op
}

fn nz(f: &Fx, op: OpId) -> u64 {
    f.g.obank[op].get_nz_mask_local(&f.g.vbank, &NoBlocks, false)
}

#[test]
fn nz_mask_for_logic_arithmetic_and_shifts() {
    let mut f = fx();
    let and = nz_op(&mut f, OpCode::CpuiIntAnd, 4, &[(None, 0xff), (None, 0xf0f)], 4);
    assert_eq!(nz(&f, and), 0x0f);
    let or = nz_op(&mut f, OpCode::CpuiIntOr, 4, &[(None, 0xf0), (None, 0x0f)], 4);
    assert_eq!(nz(&f, or), 0xff);
    let add = nz_op(&mut f, OpCode::CpuiIntAdd, 4, &[(None, 0xf0), (None, 0x0f)], 4);
    assert_eq!(nz(&f, add), 0xff, "disjoint masks cannot carry");
    let add2 = nz_op(&mut f, OpCode::CpuiIntAdd, 4, &[(None, 0xf0), (None, 0xf0)], 4);
    assert_eq!(nz(&f, add2), 0x1f0, "overlapping masks may carry one bit");
    let shl = nz_op(&mut f, OpCode::CpuiIntLeft, 4, &[(None, 0xf), (Some(4), 0)], 4);
    assert_eq!(nz(&f, shl), 0xf0);
    let shl_var = nz_op(&mut f, OpCode::CpuiIntLeft, 4, &[(None, 0xf), (None, 0xf)], 4);
    assert_eq!(nz(&f, shl_var), 0xffff_ffff, "unknown shift amount");
    let shr = nz_op(&mut f, OpCode::CpuiIntRight, 4, &[(None, 0xff00), (Some(8), 0)], 4);
    assert_eq!(nz(&f, shr), 0xff);
    let zext = nz_op(&mut f, OpCode::CpuiIntZext, 1, &[(None, 0x3)], 4);
    assert_eq!(nz(&f, zext), 0x3);
    let sext = nz_op(&mut f, OpCode::CpuiIntSext, 1, &[(None, 0x80)], 4);
    assert_eq!(nz(&f, sext), 0xffff_ff80);
    let copy = nz_op(&mut f, OpCode::CpuiCopy, 4, &[(None, 0x1234)], 4);
    assert_eq!(nz(&f, copy), 0x1234);
}

#[test]
fn nz_mask_for_comparisons_pieces_and_extraction() {
    let mut f = fx();
    let eq = nz_op(&mut f, OpCode::CpuiIntEqual, 4, &[(None, !0), (None, !0)], 1);
    assert_eq!(nz(&f, eq), 1);
    let sub = nz_op(&mut f, OpCode::CpuiSubpiece, 4, &[(None, 0xff00), (Some(1), 0)], 1);
    assert_eq!(nz(&f, sub), 0xff, "bits 8..16 land in the byte");
    let piece = nz_op(&mut f, OpCode::CpuiPiece, 2, &[(None, 0xf), (None, 0xf0)], 4);
    assert_eq!(nz(&f, piece), 0xf00f0);
    let div = nz_op(&mut f, OpCode::CpuiIntDiv, 4, &[(None, 0xff), (Some(4), 0)], 4);
    // 0xff covers 8 bits; the constant 4 has its top bit at 2, so two zero bits come off
    assert_eq!(nz(&f, div), 0x3f);
    let rem = nz_op(&mut f, OpCode::CpuiIntRem, 4, &[(None, !0), (None, 0x10)], 4);
    assert_eq!(nz(&f, rem), 0xf);
    let mult = nz_op(&mut f, OpCode::CpuiIntMult, 4, &[(None, 0xf), (None, 0xf)], 4);
    assert_eq!(nz(&f, mult), 0xff);
    let pop = nz_op(&mut f, OpCode::CpuiPopcount, 4, &[(None, 0xff)], 4);
    assert_eq!(nz(&f, pop), 0xf);
    let lz = nz_op(&mut f, OpCode::CpuiLzcount, 4, &[(None, !0)], 4);
    assert_eq!(nz(&f, lz), 0x3f);
    let other = nz_op(&mut f, OpCode::CpuiIntXor, 4, &[(None, 0xf), (None, 0xf0)], 4);
    assert_eq!(nz(&f, other), 0xff);
    let sright = nz_op(&mut f, OpCode::CpuiIntSright, 4, &[(None, 0x8000_0000), (Some(4), 0)], 4);
    assert_eq!(nz(&f, sright), 0xf800_0000);
    let call = f.op(OpCode::CpuiCall, 0x200, 1);
    f.set_out_unique(call, 4);
    assert_eq!(nz(&f, call), 0xffff_ffff);
    f.g.obank[call].set_flag(pcode_op_flags::CALCULATED_BOOL);
    assert_eq!(nz(&f, call), 1);
}

#[test]
fn nz_mask_of_multiequal_can_skip_loop_edges() {
    let mut f = fx();
    f.b.add(&[], &[1]);
    f.b.add(&[0, 1], &[1]);
    f.b.loop_in.insert((1, 1));
    let phi = nz_op(&mut f, OpCode::CpuiMultiequal, 4, &[(None, 0x1), (None, 0x10)], 4);
    f.place(phi, 1);
    let blocks = &f.b;
    let (ob, vb) = (&f.g.obank, &f.g.vbank);
    assert_eq!(ob[phi].get_nz_mask_local(vb, blocks, false), 0x11);
    assert_eq!(ob[phi].get_nz_mask_local(vb, blocks, true), 0x1);
}

// ---------------------------------------------------------------------------------------------
// Positions within blocks
// ---------------------------------------------------------------------------------------------

struct Chain3 {
    f: Fx,
    a: OpId,
    b: OpId,
    c: OpId,
}

/// Block 0 holds `a`, `b`; it flows to block 1 holding `c`.
fn two_blocks() -> Chain3 {
    let mut f = fx();
    f.b.add(&[], &[1]);
    f.b.add(&[0], &[]);
    let a = f.op(OpCode::CpuiCopy, 0x10, 1);
    let b = f.op(OpCode::CpuiCopy, 0x11, 1);
    let c = f.op(OpCode::CpuiCopy, 0x12, 1);
    f.g.obank[a].set_flag(pcode_op_flags::STARTMARK);
    f.g.obank[c].set_flag(pcode_op_flags::STARTMARK);
    f.place(a, 0);
    f.place(b, 0);
    f.place(c, 1);
    Chain3 { f, a, b, c }
}

#[test]
fn next_previous_and_target_in_blocks() {
    let Chain3 { f, a, b, c } = two_blocks();
    let ob = &f.g.obank;
    assert_eq!(ob.previous_op(b), Some(a));
    assert_eq!(ob.previous_op(a), None);
    assert_eq!(ob.next_op(a, &f.b), Some(b));
    assert_eq!(ob.next_op(b, &f.b), Some(c), "follows the single out-edge");
    assert_eq!(ob.next_op(c, &f.b), None, "no successor block");
    assert_eq!(ob.target(b), a);
    assert_eq!(ob.target(c), c);
    // alive ops: fallthru is the next op in flow
    assert_eq!(ob.fallthru(b, &f.b), Some(c));
    assert_eq!(ids(ob.iter_alive()), vec![a, b, c]);
    assert_eq!(ids(ob.chain_iter(&f.b.ops[0], Chain::Basic)), vec![a, b]);
    assert_eq!(ids(ob.chain_iter(&f.b.ops[0], Chain::Basic).rev()), vec![b, a]);
}

#[test]
fn next_op_skips_empty_blocks() {
    let mut f = fx();
    f.b.add(&[], &[1]);
    f.b.add(&[0], &[2]);
    f.b.add(&[1], &[]);
    let a = f.op(OpCode::CpuiCopy, 0x10, 1);
    let z = f.op(OpCode::CpuiCopy, 0x11, 1);
    f.place(a, 0);
    f.place(z, 2);
    assert_eq!(f.g.obank.next_op(a, &f.b), Some(z));
}

#[test]
fn compare_order_within_and_across_blocks() {
    let Chain3 { f, a, b, c } = two_blocks();
    let ob = &f.g.obank;
    assert_eq!(ob.compare_order(a, b, &f.b), -1);
    assert_eq!(ob.compare_order(b, a, &f.b), 1);
    assert_eq!(ob.compare_order(a, c, &f.b), -1, "block 0 dominates block 1");
    assert_eq!(ob.compare_order(c, a, &f.b), 1);
}

#[test]
fn moveability_within_a_block() {
    let mut f = fx();
    f.b.add(&[], &[1]);
    f.b.add(&[0], &[]);
    let x = f.input(4, reg(0));
    let y = f.input(4, reg(4));
    let p = f.op(OpCode::CpuiIntAdd, 0x10, 2); // t1 = x + y
    let q = f.op(OpCode::CpuiIntSub, 0x11, 2); // t2 = x - y
    let r = f.op(OpCode::CpuiCopy, 0x12, 1); // t3 = t1
    let s = f.op(OpCode::CpuiStore, 0x13, 3);
    let call = f.op(OpCode::CpuiCall, 0x14, 1);
    let tail = f.op(OpCode::CpuiCopy, 0x15, 1);
    let far = f.op(OpCode::CpuiCopy, 0x16, 1);
    f.set_in(p, x, 0);
    f.set_in(p, y, 1);
    f.set_in(q, x, 0);
    f.set_in(q, y, 1);
    let t1 = f.set_out_unique(p, 4);
    f.set_out_unique(q, 4);
    f.set_in(r, t1, 0);
    f.set_out_unique(r, 4);
    for (op, blk) in [(p, 0), (q, 0), (r, 0), (s, 0), (call, 0), (tail, 0), (far, 1)] {
        f.place(op, blk);
    }
    let (ob, vb, m) = (&f.g.obank, &f.g.vbank, &f.mgr);
    assert!(ob.is_moveable(p, p, vb, m), "no movement needed");
    assert!(ob.is_moveable(p, q, vb, m), "q does not read t1");
    assert!(!ob.is_moveable(p, r, vb, m), "r reads t1 and is at the point");
    assert!(!ob.is_moveable(p, far, vb, m), "different block");
    assert!(!ob.is_moveable(s, tail, vb, m), "special ops (STORE) do not move");
    // across a STORE and a CALL: a plain op with no address-tied varnodes may cross both
    assert!(ob.is_moveable(q, tail, vb, m));
    assert!(!ob.is_moveable(q, p, vb, m), "point precedes the op: never reached");
}

#[test]
fn moveability_blocked_by_calls_and_address_tied_values() {
    let mut f = fx();
    f.b.add(&[], &[]);
    let x = f.input(4, reg(0));
    let p = f.op(OpCode::CpuiIntAdd, 0x10, 2);
    let call = f.op(OpCode::CpuiCall, 0x11, 1);
    let end = f.op(OpCode::CpuiCopy, 0x12, 1);
    f.set_in(p, x, 0);
    let k = f.konst(4, 1);
    f.set_in(p, k, 1);
    f.set_out_unique(p, 4);
    for op in [p, call, end] {
        f.place(op, 0);
    }
    {
        let (ob, vb, m) = (&f.g.obank, &f.g.vbank, &f.mgr);
        assert!(ob.is_moveable(p, end, vb, m), "no address-tied varnodes: may cross a CALL");
    }
    f.g.vbank[x].set_flags(varnode_flags::ADDRTIED);
    let (ob, vb, m) = (&f.g.obank, &f.g.vbank, &f.mgr);
    assert!(!ob.is_moveable(p, end, vb, m), "an address-tied input forbids crossing a CALL");
}

#[test]
fn a_load_does_not_move_across_a_store() {
    let mut f = fx();
    f.b.add(&[], &[]);
    let ld = f.op(OpCode::CpuiLoad, 0x10, 2);
    let mid = f.op(OpCode::CpuiCopy, 0x11, 1);
    let st = f.op(OpCode::CpuiStore, 0x12, 3);
    let end = f.op(OpCode::CpuiCopy, 0x13, 1);
    let spc = f.konst(4, 1);
    let ptr = f.input(8, reg(0));
    f.set_in(ld, spc, 0);
    f.set_in(ld, ptr, 1);
    f.set_out_unique(ld, 4);
    for op in [ld, mid, st, end] {
        f.place(op, 0);
    }
    let (ob, vb, m) = (&f.g.obank, &f.g.vbank, &f.mgr);
    assert!(ob.is_moveable(ld, mid, vb, m), "a LOAD may cross a plain op");
    assert!(!ob.is_moveable(ld, st, vb, m), "but not a STORE");
    assert!(!ob.is_moveable(ld, end, vb, m));
}

// ---------------------------------------------------------------------------------------------
// PIECE trees
// ---------------------------------------------------------------------------------------------

struct Pieces {
    f: Fx,
    p1: OpId,
    p2: OpId,
    a: VarnodeId,
    c: VarnodeId,
    t: VarnodeId,
    out: VarnodeId,
}

/// `t(4 @ 0x100) = PIECE(a @ 0x102, b @ 0x100)`; `out(8 @ 0x100) = PIECE(c @ 0x104, t)`.
/// Little endian, so input 0 is the high half. `t` and `c` are address tied.
fn pieces() -> Pieces {
    let mut f = fx();
    let p1 = f.op(OpCode::CpuiPiece, 0x10, 2);
    let p2 = f.op(OpCode::CpuiPiece, 0x11, 2);
    let a = f.input(2, reg(0x102));
    let b = f.input(2, reg(0x100));
    let c = f.input(4, reg(0x104));
    f.set_in(p1, a, 0);
    f.set_in(p1, b, 1);
    let t = f.set_out(p1, 4, reg(0x100));
    f.set_in(p2, c, 0);
    f.set_in(p2, t, 1);
    let out = f.set_out(p2, 8, reg(0x100));
    f.g.vbank[t].set_flags(varnode_flags::ADDRTIED);
    f.g.vbank[c].set_flags(varnode_flags::ADDRTIED);
    f.ok();
    Pieces { f, p1, p2, a, c, t, out }
}

#[test]
fn piece_tree_root_and_gathering() {
    let Pieces { mut f, p1, p2, a, c, t, out } = pieces();
    let none = |_: VarnodeId| None;
    // c is the high half of `out`, t its low half: both lead to `out`
    let root_c = PieceNode::find_root(c, &f.g.vbank, &f.g.obank, &NoBlocks, &mut f.mgr).unwrap();
    assert_eq!(root_c, out);
    let root_t = PieceNode::find_root(t, &f.g.vbank, &f.g.obank, &NoBlocks, &mut f.mgr).unwrap();
    assert_eq!(root_t, out);
    // a varnode that is neither partial nor address tied is its own root
    let root_a = PieceNode::find_root(a, &f.g.vbank, &f.g.obank, &NoBlocks, &mut f.mgr).unwrap();
    assert_eq!(root_a, a);

    let mut stack = Vec::new();
    PieceNode::gather_pieces(&mut stack, out, p2, 0, 0, &f.g.vbank, &f.g.obank, &f.mgr, &none);
    // c is the high half (offset 4, a leaf); t is the low half (offset 0), written by a PIECE with
    // a single reader, so it is expanded: a is its high half (offset 2), b its low half.
    assert_eq!(
        stack,
        vec![
            PieceNode::new(p2, 0, 4, true),
            PieceNode::new(p2, 1, 0, false),
            PieceNode::new(p1, 0, 2, true),
            PieceNode::new(p1, 1, 0, true),
        ]
    );
    assert_eq!(stack[1].varnode(&f.g.obank), Some(t));
    let n = stack[0];
    assert_eq!((n.op(), n.slot(), n.type_offset(), n.is_leaf()), (p2, 0, 4, true));
}

#[test]
fn piece_leaf_rules() {
    let Pieces { mut f, a, t, out, .. } = pieces();
    let none = |_: VarnodeId| None;
    let leaf = |f: &Fx, vn, off, e: &dyn Fn(VarnodeId) -> Option<u64>| {
        PieceNode::is_leaf_vn(out, vn, off, &f.g.vbank, &f.g.obank, &f.mgr, &e)
    };
    assert!(leaf(&f, a, 2, &none), "an input is not written, so it is a leaf");
    assert!(!leaf(&f, t, 0, &none), "written by PIECE, one reader, at its place in the root");
    assert!(leaf(&f, t, 4, &none), "address tied, but not where the root says it should be");
    // a symbol-mapped varnode is a leaf unless it shares the root's symbol entry
    f.g.vbank[t].set_flags(varnode_flags::MAPPED);
    assert!(leaf(&f, t, 0, &|v| if v == t { Some(2) } else { Some(1) }));
    assert!(!leaf(&f, t, 0, &|_| Some(7)));
    // a second reader makes it a leaf
    let sink = f.op(OpCode::CpuiCopy, 0x12, 1);
    f.set_in(sink, t, 0);
    assert!(leaf(&f, t, 0, &|_| Some(7)), "PIECE results with other uses end the tree");
}
