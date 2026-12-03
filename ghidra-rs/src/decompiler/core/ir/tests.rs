//! Tests of the IR core: varnode ordering and the bank (`varnode.cc`) and covers (`cover.cc`).
//!
//! `unittests/` has no varnode or cover test, so these are hand-built cases. The ops and blocks
//! the code under test needs are a small table implementing [`OpView`] / [`OpLinks`] /
//! [`BlockView`], the same traits `Funcdata` will implement.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

#[derive(Clone)]
struct MockOp {
    code: OpCode,
    seq: SeqNum,
    out: Option<VarnodeId>,
    ins: Vec<Option<VarnodeId>>,
    block: i32,
    indirect: Option<OpId>,
    calc_bool: bool,
}

struct Mock {
    ops: SlotMap<OpId, MockOp>,
    preds: Vec<Vec<i32>>,
}

impl OpView for Mock {
    fn code(&self, op: OpId) -> OpCode {
        self.ops[op].code
    }
    fn seq_num(&self, op: OpId) -> SeqNum {
        self.ops[op].seq
    }
    fn output(&self, op: OpId) -> Option<VarnodeId> {
        self.ops[op].out
    }
    fn num_input(&self, op: OpId) -> usize {
        self.ops[op].ins.len()
    }
    fn input(&self, op: OpId, slot: usize) -> Option<VarnodeId> {
        self.ops[op].ins.get(slot).copied().flatten()
    }
    fn parent_index(&self, op: OpId) -> i32 {
        self.ops[op].block
    }
    fn is_marker(&self, op: OpId) -> bool {
        matches!(self.ops[op].code, OpCode::CpuiMultiequal | OpCode::CpuiIndirect)
    }
    fn indirect_target(&self, op: OpId) -> OpId {
        self.ops[op].indirect.unwrap()
    }
    fn is_calculated_bool(&self, op: OpId) -> bool {
        self.ops[op].calc_bool
    }
}

impl OpLinks for Mock {
    fn set_input_raw(&mut self, op: OpId, slot: usize, vn: VarnodeId) {
        self.ops[op].ins[slot] = Some(vn);
    }
}

impl BlockView for Mock {
    fn num_in(&self, blk: i32) -> usize {
        self.preds.get(blk as usize).map_or(0, Vec::len)
    }
    fn in_index(&self, blk: i32, j: usize) -> i32 {
        self.preds[blk as usize][j]
    }
}

struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    bank: VarnodeBank,
    m: Mock,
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
    Fx {
        mgr,
        tf,
        int4,
        bank: VarnodeBank::new(UNIQ, 0x1000),
        m: Mock { ops: SlotMap::with_key(), preds: Vec::new() },
    }
}

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}
fn reg(o: u64) -> Address {
    Address::new(REG, o)
}

impl Fx {
    fn op(&mut self, code: OpCode, pc: u64, uniq: u32, block: i32, order: u32) -> OpId {
        let mut seq = SeqNum::new(ram(pc), uniq);
        seq.set_order(order);
        self.m.ops.insert(MockOp {
            code,
            seq,
            out: None,
            ins: Vec::new(),
            block,
            indirect: None,
            calc_bool: false,
        })
    }
    fn free(&mut self, size: i32, addr: Address) -> VarnodeId {
        self.bank.create(size, addr, self.int4, &self.mgr)
    }
    fn input(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.free(size, addr);
        self.bank.set_input(v, &mut self.m).unwrap()
    }
    fn out(&mut self, op: OpId, size: i32, addr: Address) -> VarnodeId {
        let v = self.bank.create_def(size, addr, self.int4, op, &mut self.m, &self.mgr).unwrap();
        self.m.ops[op].out = Some(v);
        v
    }
    fn read(&mut self, op: OpId, vn: VarnodeId) {
        self.m.ops[op].ins.push(Some(vn));
        self.bank[vn].add_descend(op).unwrap();
    }
    fn konst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.free(size, Address::new(SpaceId::CONSTANT, val))
    }
    fn cover_of(&mut self, v: VarnodeId) -> Cover {
        self.bank[v].calc_cover();
        self.bank.cover(v, &self.m).cloned().unwrap()
    }
    fn locs(&self) -> Vec<VarnodeId> {
        self.bank.iter_loc().collect()
    }
    fn defs(&self) -> Vec<VarnodeId> {
        self.bank.iter_def().collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Ordering of the two indexes
// ---------------------------------------------------------------------------------------------

#[test]
fn loc_order_is_addr_size_class_then_seqnum_then_create_index() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let b = f.op(OpCode::CpuiCopy, 0x20, 0, 0, 2);
    let c = f.op(OpCode::CpuiCopy, 0x15, 0, 0, 3);
    // Created in scrambled order on purpose.
    let wb = f.out(b, 4, reg(0));
    let fr1 = f.free(4, reg(0));
    let big = f.free(8, reg(0));
    let wa = f.out(a, 4, reg(0));
    let other = f.free(4, reg(4));
    let fr2 = f.free(4, reg(0));
    let inp = f.input(4, reg(0));
    let wc = f.out(c, 4, reg(8));
    // Same address and size: input, then written by SeqNum, then free by creation index.
    assert_eq!(f.locs(), vec![inp, wa, wb, fr1, fr2, big, other, wc]);
    f.bank.verify_integrity().unwrap();
}

#[test]
fn def_order_is_class_then_seqnum_then_addr_size_create_index() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let b = f.op(OpCode::CpuiCopy, 0x20, 0, 0, 2);
    let c = f.op(OpCode::CpuiCopy, 0x15, 0, 0, 3);
    let wb = f.out(b, 4, reg(0));
    let fr_hi = f.free(4, reg(4));
    let fr1 = f.free(4, reg(0));
    let big = f.free(8, reg(0));
    let wa = f.out(a, 4, reg(0));
    let fr2 = f.free(4, reg(0));
    let in_hi = f.input(4, reg(8));
    let in_lo = f.input(4, reg(0));
    let wc = f.out(c, 4, reg(8));
    // inputs by address, written by defining op (not by address), frees by address, size, index
    assert_eq!(f.defs(), vec![in_lo, in_hi, wa, wc, wb, fr1, fr2, big, fr_hi]);
    f.bank.verify_integrity().unwrap();
}

#[test]
fn written_order_uses_seqnum_time_after_address() {
    let mut f = fx();
    let late = f.op(OpCode::CpuiCopy, 0x10, 7, 0, 2);
    let early = f.op(OpCode::CpuiCopy, 0x10, 3, 0, 1);
    let earlier_pc = f.op(OpCode::CpuiCopy, 0x08, 99, 0, 0);
    let v_late = f.out(late, 4, reg(0));
    let v_early = f.out(early, 4, reg(0));
    let v_pc = f.out(earlier_pc, 4, reg(0));
    assert_eq!(f.locs(), vec![v_pc, v_early, v_late]);
    assert_eq!(f.defs(), vec![v_pc, v_early, v_late]);
}

#[test]
fn same_location_different_size_orders_by_size() {
    let mut f = fx();
    let big = f.free(8, reg(0));
    let small = f.free(1, reg(0));
    let mid = f.free(4, reg(0));
    assert_eq!(f.locs(), vec![small, mid, big]);
}

#[test]
fn varnode_compare_and_same_value_follow_operator_lt_and_eq() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let b = f.op(OpCode::CpuiCopy, 0x20, 0, 0, 2);
    let inp = f.input(4, reg(0));
    let wa = f.out(a, 4, reg(0));
    let wb = f.out(b, 4, reg(0));
    let fr1 = f.free(4, reg(0));
    let fr2 = f.free(4, reg(0));
    use std::cmp::Ordering::*;
    assert_eq!(f.bank[inp].compare(&f.bank[wa]), Less);
    assert_eq!(f.bank[wa].compare(&f.bank[wb]), Less);
    assert_eq!(f.bank[wb].compare(&f.bank[fr1]), Less);
    // Two frees are equal under operator< / operator== (only the bank splits them).
    assert_eq!(f.bank[fr1].compare(&f.bank[fr2]), Equal);
    assert!(f.bank[fr1].same_value(&f.bank[fr2]));
    assert!(!f.bank[wa].same_value(&f.bank[wb]));
    assert!(f.bank[wa].same_value(&f.bank[wa]));
}

// ---------------------------------------------------------------------------------------------
// Creation, destruction, re-keying
// ---------------------------------------------------------------------------------------------

#[test]
fn creation_flags_follow_the_space() {
    let mut f = fx();
    let c = f.konst(4, 0x1234);
    let r = f.free(4, reg(0));
    let u = f.bank.create_unique(4, f.int4, &f.mgr);
    assert!(f.bank[c].is_constant());
    assert_eq!(f.bank[c].nz_mask(), 0x1234);
    assert!(f.bank[c].is_free());
    assert!(!f.bank[r].is_constant());
    assert!(f.bank[r].flags() & varnode_flags::COVERDIRTY != 0);
    assert_eq!(f.bank[r].nz_mask(), !0);
    assert_eq!(f.bank[r].consume(), !0);
    assert_eq!(f.bank[u].addr(), Address::new(UNIQ, 0x1000));
    let u2 = f.bank.create_unique(8, f.int4, &f.mgr);
    let u3 = f.bank.create_unique(1, f.int4, &f.mgr);
    assert_eq!(f.bank[u2].offset(), 0x1004);
    assert_eq!(f.bank[u3].offset(), 0x100c);
    assert_eq!(f.bank[u3].create_index(), 4);
    assert_eq!(f.bank.create_index(), 5);
    f.bank.clear();
    assert_eq!(f.bank.num_varnodes(), 0);
    assert_eq!(f.bank.create_index(), 0);
    let u4 = f.bank.create_unique(4, f.int4, &f.mgr);
    assert_eq!(f.bank[u4].offset(), 0x1000);
}

#[test]
fn destroy_requires_a_disconnected_varnode() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let r = f.op(OpCode::CpuiCopy, 0x14, 0, 0, 2);
    let wa = f.out(a, 4, reg(0));
    assert!(f.bank.destroy(wa).is_err());
    f.bank.make_free(wa);
    f.m.ops[a].out = None;
    f.read(r, wa);
    assert!(f.bank.destroy(wa).is_err());
    assert!(f.bank[wa].erase_descend(r));
    assert!(!f.bank[wa].erase_descend(r));
    let removed = f.bank.destroy(wa).unwrap();
    assert!(removed.is_free());
    assert_eq!(f.bank.num_varnodes(), 0);
    assert!(f.bank.get(wa).is_none(), "stale ids are detected");
    f.bank.verify_integrity().unwrap();
}

#[test]
fn set_def_and_make_free_move_the_varnode_between_classes() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let first = f.free(4, reg(0));
    let v = f.free(4, reg(0));
    let last = f.free(4, reg(0));
    assert_eq!(f.locs(), vec![first, v, last]);
    let v2 = f.bank.set_def(v, a, &mut f.m, &f.mgr).unwrap();
    assert_eq!(v2, v);
    assert!(f.bank[v].is_written() && !f.bank[v].is_free());
    assert_eq!(f.bank[v].def(), Some(a));
    assert!(f.bank[v].flags() & varnode_flags::INSERT != 0);
    assert_eq!(f.locs(), vec![v, first, last], "written sorts before free");
    f.bank.verify_integrity().unwrap();
    f.bank.make_free(v);
    assert!(f.bank[v].is_free() && f.bank[v].def().is_none());
    assert_eq!(f.bank[v].flags() & varnode_flags::INSERT, 0);
    assert_eq!(f.locs(), vec![first, v, last], "free order is by creation index again");
    f.bank.verify_integrity().unwrap();
}

#[test]
fn set_def_and_set_input_reject_bad_varnodes() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let c = f.konst(4, 1);
    assert!(f.bank.set_input(c, &mut f.m).is_err());
    assert!(f.bank.set_def(c, a, &mut f.m, &f.mgr).is_err());
    let w = f.out(a, 4, reg(0));
    assert!(f.bank.set_input(w, &mut f.m).is_err());
    let b = f.op(OpCode::CpuiCopy, 0x20, 0, 0, 2);
    let err = f.bank.set_def(w, b, &mut f.m, &f.mgr).unwrap_err().to_string();
    assert!(err.starts_with("Defining varnode which is not free at "), "{err}");
}

#[test]
fn set_input_merges_into_an_existing_input_and_moves_readers() {
    let mut f = fx();
    let r1 = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let r2 = f.op(OpCode::CpuiCopy, 0x14, 0, 0, 2);
    let f1 = f.free(4, reg(0));
    let f2 = f.free(4, reg(0));
    f.read(r1, f1);
    f.read(r2, f2);
    let i1 = f.bank.set_input(f1, &mut f.m).unwrap();
    assert_eq!(i1, f1);
    let i2 = f.bank.set_input(f2, &mut f.m).unwrap();
    assert_eq!(i2, f1, "the existing input survives");
    assert!(f.bank.get(f2).is_none());
    assert_eq!(f.bank[f1].descend(), &[r1, r2]);
    assert_eq!(f.m.ops[r2].ins, vec![Some(f1)]);
    assert!(f.bank[f1].flags() & varnode_flags::COVERDIRTY != 0);
    assert_eq!(f.bank.num_varnodes(), 1);
    f.bank.verify_integrity().unwrap();
}

#[test]
fn create_def_merges_an_equal_definition() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let v1 = f.out(a, 4, reg(0));
    let v2 = f.bank.create_def(4, reg(0), f.int4, a, &mut f.m, &f.mgr).unwrap();
    assert_eq!(v1, v2);
    assert_eq!(f.bank.num_varnodes(), 1);
    // A different size is a different varnode.
    let v3 = f.bank.create_def(8, reg(0), f.int4, a, &mut f.m, &f.mgr).unwrap();
    assert_ne!(v1, v3);
    let u = f.bank.create_def_unique(4, f.int4, a, &mut f.m, &f.mgr).unwrap();
    assert_eq!(f.bank[u].space(), UNIQ);
    assert_eq!(f.bank[u].offset(), 0x1000);
}

#[test]
fn replace_skips_the_op_defining_the_replacement() {
    let mut f = fx();
    let r1 = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let def_new = f.op(OpCode::CpuiIntAdd, 0x14, 0, 0, 2);
    let old = f.input(4, reg(0));
    let new = f.out(def_new, 4, reg(8));
    f.read(r1, old);
    f.read(def_new, old);
    f.bank.replace(old, new, &mut f.m).unwrap();
    assert_eq!(f.m.ops[r1].ins, vec![Some(new)]);
    assert_eq!(f.m.ops[def_new].ins, vec![Some(old)], "cannot be input to own definition");
    assert_eq!(f.bank[old].descend(), &[def_new]);
    assert_eq!(f.bank[new].descend(), &[r1]);
}

#[test]
fn rekey_def_follows_a_changed_seqnum() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let b = f.op(OpCode::CpuiCopy, 0x20, 0, 0, 2);
    let wa = f.out(a, 4, reg(0));
    let wb = f.out(b, 4, reg(0));
    assert_eq!(f.locs(), vec![wa, wb]);
    f.m.ops[a].seq = SeqNum::new(ram(0x30), 0);
    // Until re-keyed the bank still sorts by the old value.
    assert_eq!(f.bank[wa].def_seq().addr(), ram(0x10));
    let wa2 = f.bank.rekey_def(wa, &mut f.m).unwrap();
    assert_eq!(wa2, wa);
    assert_eq!(f.locs(), vec![wb, wa]);
    assert_eq!(f.defs(), vec![wb, wa]);
    f.bank.verify_integrity().unwrap();
}

#[test]
fn descend_rules() {
    let mut f = fx();
    let r1 = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let r2 = f.op(OpCode::CpuiCopy, 0x14, 0, 0, 2);
    let free = f.free(4, reg(0));
    f.bank[free].add_descend(r1).unwrap();
    assert!(f.bank[free].add_descend(r2).is_err(), "free varnode: one reader only");
    assert_eq!(f.bank[free].lone_descend(), Some(r1));
    let inp = f.input(4, reg(8));
    f.bank[inp].add_descend(r1).unwrap();
    f.bank[inp].add_descend(r2).unwrap();
    assert_eq!(f.bank[inp].lone_descend(), None);
    assert_eq!(f.bank[inp].descend(), &[r1, r2]);
    f.bank[inp].set_flags(varnode_flags::SPACEBASE);
    assert!(f.bank[inp].is_spacebase());
    f.bank[inp].destroy_descend();
    assert!(f.bank[inp].has_no_descend());
}

// ---------------------------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------------------------

struct Lay {
    f: Fx,
    in0: VarnodeId,
    wa: VarnodeId,
    free0: VarnodeId,
    big: VarnodeId,
    in4: VarnodeId,
    ram_free: VarnodeId,
}

fn layout() -> Lay {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let ram_free = f.free(1, ram(0x100));
    let free0 = f.free(4, reg(0));
    let in0 = f.input(4, reg(0));
    let wa = f.out(a, 4, reg(0));
    let big = f.free(8, reg(0));
    let in4 = f.input(4, reg(4));
    Lay { f, in0, wa, free0, big, in4, ram_free }
}

#[test]
fn range_queries_by_space_address_size_and_class() {
    let l = layout();
    let b = &l.f.bank;
    let m = &l.f.mgr;
    let collect = |from, to| b.loc_iter(from, to).collect::<Vec<_>>();
    assert_eq!(collect(b.begin_loc(), b.end_loc()), l.f.locs());
    assert_eq!(
        collect(b.begin_loc_space(REG), b.end_loc_space(REG, m)),
        vec![l.in0, l.wa, l.free0, l.big, l.in4]
    );
    assert_eq!(collect(b.begin_loc_space(RAM), b.end_loc_space(RAM, m)), vec![l.ram_free]);
    assert_eq!(
        collect(b.begin_loc_addr(&reg(0)), b.end_loc_addr(&reg(0), m)),
        vec![l.in0, l.wa, l.free0, l.big]
    );
    assert_eq!(
        collect(b.begin_loc_size(4, &reg(0)), b.end_loc_size(4, &reg(0))),
        vec![l.in0, l.wa, l.free0]
    );
    for (class, expect) in [
        (DefClass::Input, vec![l.in0]),
        (DefClass::Written, vec![l.wa]),
        (DefClass::Free, vec![l.free0]),
    ] {
        assert_eq!(
            collect(b.begin_loc_class(4, &reg(0), class), b.end_loc_class(4, &reg(0), class)),
            expect,
            "{class:?}"
        );
    }
    // By defining op address, with and without the time field.
    let pc = ram(0x10);
    assert_eq!(
        collect(b.begin_loc_def(4, &reg(0), &pc, None), b.end_loc_def(4, &reg(0), &pc, None)),
        vec![l.wa]
    );
    assert_eq!(
        collect(b.begin_loc_def(4, &reg(0), &pc, Some(0)), b.end_loc_def(4, &reg(0), &pc, Some(0))),
        vec![l.wa]
    );
    assert!(collect(b.begin_loc_def(4, &reg(0), &pc, Some(1)), b.end_loc_def(4, &reg(0), &pc, Some(1)))
        .is_empty());
    // Reverse iteration and stepping.
    let rev: Vec<_> = b.loc_iter(b.begin_loc(), b.end_loc()).rev().collect();
    let mut fwd = l.f.locs();
    fwd.reverse();
    assert_eq!(rev, fwd);
    let first = b.begin_loc();
    assert_eq!(b.loc_prev(first), None);
    assert_eq!(b.loc_prev(b.loc_next(first)), Some(first));
    assert_eq!(b.loc_prev(b.end_loc()).and_then(|p| p.id()), l.f.locs().last().copied());
    assert!(b.loc_next(b.end_loc()).is_end());
}

#[test]
fn def_range_queries() {
    let l = layout();
    let b = &l.f.bank;
    let collect = |from, to| b.def_iter(from, to).collect::<Vec<_>>();
    assert_eq!(collect(b.begin_def_class(DefClass::Input), b.end_def_class(DefClass::Input)), vec![l.in0, l.in4]);
    assert_eq!(collect(b.begin_def_class(DefClass::Written), b.end_def_class(DefClass::Written)), vec![l.wa]);
    assert_eq!(
        collect(b.begin_def_class(DefClass::Free), b.end_def_class(DefClass::Free)),
        vec![l.ram_free, l.free0, l.big]
    );
    assert_eq!(
        collect(
            b.begin_def_class_addr(DefClass::Free, &reg(0)).unwrap(),
            b.end_def_class_addr(DefClass::Free, &reg(0)).unwrap()
        ),
        vec![l.free0, l.big]
    );
    assert_eq!(
        collect(
            b.begin_def_class_addr(DefClass::Input, &reg(4)).unwrap(),
            b.end_def_class_addr(DefClass::Input, &reg(4)).unwrap()
        ),
        vec![l.in4]
    );
    assert!(b.begin_def_class_addr(DefClass::Written, &reg(0)).is_err());
    assert!(b.end_def_class_addr(DefClass::Written, &reg(0)).is_err());
    let rev: Vec<_> = b.def_iter(b.begin_def(), b.end_def()).rev().collect();
    assert_eq!(rev.len(), b.num_varnodes());
    assert_eq!(b.def_prev(b.begin_def()), None);
}

#[test]
fn find_and_find_input() {
    let l = layout();
    let b = &l.f.bank;
    assert_eq!(b.find(4, &reg(0), &ram(0x10), None), Some(l.wa));
    assert_eq!(b.find(4, &reg(0), &ram(0x10), Some(0)), Some(l.wa));
    assert_eq!(b.find(4, &reg(0), &ram(0x10), Some(5)), None);
    assert_eq!(b.find(4, &reg(0), &ram(0x11), None), None);
    assert_eq!(b.find(8, &reg(0), &ram(0x10), None), None);
    assert_eq!(b.find_input(4, &reg(0)), Some(l.in0));
    assert_eq!(b.find_input(4, &reg(4)), Some(l.in4));
    assert_eq!(b.find_input(8, &reg(0)), None, "a free of that size is not an input");
    assert_eq!(b.find_input(4, &reg(1)), None);
}

#[test]
fn covered_and_covering_input_queries() {
    let mut f = fx();
    let i8 = f.input(8, reg(0x10));
    let i2 = f.input(2, reg(0x20));
    let i1 = f.input(1, reg(0x22));
    let _far = f.input(4, reg(0x40));
    let b = &f.bank;
    let m = &f.mgr;
    // covered: the first input entirely inside [loc, loc+s)
    assert_eq!(b.find_covered_input(0x20, &reg(0x10), m), Some(i8));
    assert_eq!(b.find_covered_input(8, &reg(0x10), m), Some(i8));
    assert_eq!(b.find_covered_input(7, &reg(0x10), m), None, "i8 sticks out");
    assert_eq!(b.find_covered_input(8, &reg(0x20), m), Some(i2));
    assert_eq!(b.find_covered_input(3, &reg(0x22), m), Some(i1));
    assert_eq!(b.find_covered_input(1, &reg(0x21), m), None);
    // covering: the input that wholly contains the range
    assert_eq!(b.find_covering_input(4, &reg(0x12)), Some(i8));
    assert_eq!(b.find_covering_input(8, &reg(0x10)), Some(i8));
    assert_eq!(b.find_covering_input(9, &reg(0x10)), None);
    assert_eq!(b.find_covering_input(1, &reg(0x22)), Some(i1));
    assert_eq!(b.find_covering_input(2, &reg(0x20)), Some(i2));
    assert_eq!(b.find_covering_input(1, &reg(0x30)), None);
    // intersection
    assert!(b.has_input_intersection(2, &reg(0x0f), m));
    assert!(!b.has_input_intersection(1, &reg(0x0f), m));
    assert!(b.has_input_intersection(1, &reg(0x17), m));
    assert!(!b.has_input_intersection(8, &reg(0x18), m));
    assert!(b.has_input_intersection(8, &reg(0x1f), m));
    assert!(b.has_input_intersection(0x30, &reg(0), m));
}

#[test]
fn overlap_loc_groups_by_size_and_address() {
    let mut f = fx();
    let a = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let i4 = f.input(4, reg(0)); // 0..3
    let w4 = f.out(a, 4, reg(0));
    let _fr = f.free(4, reg(0));
    let i8 = f.input(8, reg(2)); // 2..9, overlaps the group above
    let free_mid = f.free(2, reg(5)); // free in the middle: skipped
    let i2 = f.input(2, reg(9)); // 9..10 touches 2..9 range end
    let _gap = f.input(2, reg(0x20)); // disjoint
    let b = &f.bank;
    let mut bounds = Vec::new();
    let start = b.begin_loc_size(4, &reg(0));
    assert_eq!(start.id(), Some(i4));
    let flags = b.overlap_loc(start, &mut bounds);
    // pairs: (size 4 at 0: input+written) (size 8 at 2) (size 2 at 9) then the final iterator
    assert_eq!(bounds.len(), 7);
    let ids = |lo: LocPos, hi: LocPos| b.loc_iter(lo, hi).collect::<Vec<_>>();
    assert_eq!(ids(bounds[0], bounds[1]), vec![i4, w4]);
    assert_eq!(ids(bounds[2], bounds[3]), vec![i8]);
    assert_eq!(ids(bounds[4], bounds[5]), vec![i2]);
    assert!(!ids(bounds[0], bounds[6]).is_empty());
    let _ = free_mid;
    assert_ne!(bounds[6].id(), Some(i2));
    // The union covers the first varnode of each group (here all inputs), as in C++.
    assert!(flags & varnode_flags::INPUT != 0);
    assert_eq!(flags & varnode_flags::WRITTEN, 0);
}

// ---------------------------------------------------------------------------------------------
// Varnode geometry
// ---------------------------------------------------------------------------------------------

#[test]
fn contains_intersects_and_overlap() {
    let mut f = fx();
    let big = f.free(8, reg(0x10));
    let inside = f.free(4, reg(0x12));
    let before = f.free(4, reg(0x0e));
    let past = f.free(4, reg(0x16));
    let after = f.free(4, reg(0x18));
    let other_space = f.free(4, ram(0x12));
    let c1 = f.konst(4, 0x12);
    let c2 = f.konst(4, 0x12);
    let m = &f.mgr;
    let v = |id: VarnodeId| &f.bank[id];
    assert_eq!(v(big).contains(v(inside), m), 0);
    assert_eq!(v(big).contains(v(before), m), -1);
    assert_eq!(v(big).contains(v(past), m), 1);
    assert_eq!(v(big).contains(v(after), m), 2);
    assert_eq!(v(big).contains(v(other_space), m), 3);
    assert_eq!(v(c1).contains(v(c2), m), 3);
    assert!(v(big).intersects(v(inside), m));
    assert!(v(big).intersects(v(past), m));
    assert!(v(big).intersects(v(before), m));
    assert!(!v(big).intersects(v(after), m));
    assert!(!v(big).intersects(v(other_space), m));
    assert!(!v(c1).intersects(v(c2), m), "constants never intersect");
    assert!(v(big).intersects_range(&reg(0x17), 1, m));
    assert!(!v(big).intersects_range(&reg(0x18), 4, m));
    assert_eq!(v(big).characterize_overlap(v(big)), 2);
    assert_eq!(v(big).characterize_overlap(v(inside)), 1);
    assert_eq!(v(big).characterize_overlap(v(after)), 0);
    assert_eq!(v(big).characterize_overlap(v(before)), 1);
    assert_eq!(v(big).characterize_overlap(v(other_space)), 0);
    // little endian: where the low byte of `inside` lands in `big`
    assert_eq!(v(inside).overlap(v(big), m), Some(2));
    assert_eq!(v(big).overlap(v(inside), m), None);
    assert_eq!(v(inside).overlap_range(&reg(0x10), 8, m), Some(2));
    assert_eq!(v(inside).overlap_join(v(big), m).unwrap(), Some(2));
}

#[test]
fn update_type_respects_locks() {
    let mut f = fx();
    let unknown = f.tf.get_base(4, Metatype::Unknown).unwrap();
    let int8 = f.tf.get_base(8, Metatype::Int).unwrap();
    let v = f.free(4, reg(0));
    assert!(!f.bank[v].update_type(f.int4), "same type");
    assert!(f.bank[v].update_type(unknown));
    assert!(f.bank[v].update_type_locked(f.int4, true, false, &f.tf));
    assert!(f.bank[v].is_type_lock());
    assert!(!f.bank[v].update_type(unknown), "locked");
    assert!(!f.bank[v].update_type_locked(int8, true, false, &f.tf), "locked without override");
    assert!(!f.bank[v].update_type_locked(f.int4, true, true, &f.tf), "no change");
    assert!(f.bank[v].update_type_locked(unknown, true, true, &f.tf), "override; unknown is never locked");
    assert!(!f.bank[v].is_type_lock());
    assert_eq!(f.bank[v].ty(), unknown);
}

// ---------------------------------------------------------------------------------------------
// Value helpers
// ---------------------------------------------------------------------------------------------

#[test]
fn shadows_and_contiguity() {
    let mut f = fx();
    let whole = f.input(8, reg(0));
    let lo_op = f.op(OpCode::CpuiSubpiece, 0x10, 0, 0, 1);
    let hi_op = f.op(OpCode::CpuiSubpiece, 0x14, 0, 0, 2);
    let zero = f.konst(4, 0);
    let four = f.konst(4, 4);
    f.read(lo_op, whole);
    f.read(lo_op, zero);
    f.read(hi_op, whole);
    f.read(hi_op, four);
    let lo = f.out(lo_op, 4, reg(0x20));
    let hi = f.out(hi_op, 4, reg(0x30));
    let (b, m) = (&f.bank, &f.m);
    assert!(contiguous_test(b, m, hi, lo));
    assert!(!contiguous_test(b, m, lo, hi), "the high piece must read offset size(lo)");
    assert!(!contiguous_test(b, m, whole, lo), "input is not a piece");
    assert_eq!(find_contiguous_whole(b, m, hi), Some(whole));
    assert_eq!(find_contiguous_whole(b, m, whole), None);
    assert!(find_subpiece_shadow(b, m, hi, 4, whole, 0));
    assert!(find_subpiece_shadow(b, m, lo, 0, whole, 0));
    assert!(!find_subpiece_shadow(b, m, lo, 4, whole, 0));

    // COPY chains: copy_shadow is transitive through a common ancestor.
    let c1 = f.op(OpCode::CpuiCopy, 0x40, 0, 0, 3);
    let c2 = f.op(OpCode::CpuiCopy, 0x44, 0, 0, 4);
    f.read(c1, lo);
    f.read(c2, lo);
    let x = f.out(c1, 4, reg(0x40));
    let y = f.out(c2, 4, reg(0x50));
    let (b, m) = (&f.bank, &f.m);
    assert!(copy_shadow(b, m, x, y));
    assert!(copy_shadow(b, m, x, lo));
    assert!(copy_shadow(b, m, x, x));
    assert!(!copy_shadow(b, m, x, hi));
    // a SUBPIECE seen through the copy
    assert!(find_subpiece_shadow(b, m, x, 0, whole, 0));

    // PIECE: whole2 = hi:lo
    let p_op = f.op(OpCode::CpuiPiece, 0x60, 0, 0, 5);
    f.read(p_op, hi);
    f.read(p_op, lo);
    let whole2 = f.out(p_op, 8, reg(0x60));
    let (b, m) = (&f.bank, &f.m);
    assert!(find_piece_shadow(b, m, whole2, 0, lo));
    assert!(find_piece_shadow(b, m, whole2, 4, hi));
    assert!(!find_piece_shadow(b, m, whole2, 4, lo));
    // partial copy: lo is the least significant part of whole at relative offset 0 (and the
    // relation is symmetric in its arguments).
    assert!(partial_copy_shadow(b, m, lo, whole, 0, &f.mgr));
    assert!(partial_copy_shadow(b, m, whole, lo, 0, &f.mgr));
    assert!(partial_copy_shadow(b, m, hi, whole, 4, &f.mgr));
    assert!(!partial_copy_shadow(b, m, hi, whole, 0, &f.mgr));
    assert!(!partial_copy_shadow(b, m, lo, hi, 0, &f.mgr), "same size");
    assert!(partial_copy_shadow(b, m, lo, whole2, 0, &f.mgr));
}

#[test]
fn constants_extended_eventual_zero_extended_and_term_order() {
    let mut f = fx();
    let k = f.konst(4, 5);
    let k_a = f.konst(4, 5);
    let k_b = f.konst(4, 5);
    let ext = f.op(OpCode::CpuiIntSext, 0x10, 0, 0, 1);
    f.read(ext, k_a);
    let wide = f.out(ext, 16, reg(0x100));
    let neg = f.konst(4, 0xffff_fff0);
    let ext2 = f.op(OpCode::CpuiIntSext, 0x14, 0, 0, 2);
    f.read(ext2, neg);
    let wide_neg = f.out(ext2, 16, reg(0x120));
    let zx = f.op(OpCode::CpuiIntZext, 0x18, 0, 0, 3);
    f.read(zx, k_b);
    let wide_z = f.out(zx, 16, reg(0x140));
    let khi = f.konst(8, 0x11);
    let klo = f.konst(8, 0x22);
    let pc = f.op(OpCode::CpuiPiece, 0x1c, 0, 0, 4);
    f.read(pc, khi);
    f.read(pc, klo);
    let pieced = f.out(pc, 16, reg(0x160));
    let reg_in = f.input(4, reg(0));
    let (b, m) = (&f.bank, &f.m);
    assert_eq!(Varnode::constant_extended(k, b, m), Some([5, 0]));
    assert_eq!(Varnode::constant_extended(wide, b, m), Some([5, 0]));
    assert_eq!(Varnode::constant_extended(wide_neg, b, m), Some([0xffff_ffff_ffff_fff0, u64::MAX]));
    assert_eq!(Varnode::constant_extended(wide_z, b, m), Some([5, 0]));
    assert_eq!(Varnode::constant_extended(pieced, b, m), Some([0x22, 0x11]));
    assert_eq!(Varnode::constant_extended(reg_in, b, m), None);

    // eventual constant
    let add = f.op(OpCode::CpuiIntAdd, 0x20, 0, 0, 5);
    let k_c = f.konst(4, 5);
    let k_d = f.konst(4, 5);
    f.read(add, k_c);
    f.read(add, k_d);
    let sum = f.out(add, 4, reg(0x200));
    let add2 = f.op(OpCode::CpuiIntAdd, 0x24, 0, 0, 6);
    f.read(add2, sum);
    f.read(add2, reg_in);
    let mixed = f.out(add2, 4, reg(0x210));
    let ld = f.op(OpCode::CpuiLoad, 0x28, 0, 0, 7);
    let spc = f.konst(4, 2);
    let k_e = f.konst(4, 5);
    f.read(ld, spc);
    f.read(ld, k_e);
    let loaded = f.out(ld, 4, reg(0x220));
    let (b, m) = (&f.bank, &f.m);
    assert!(Varnode::is_eventual_constant(k, 0, 0, b, m));
    assert!(Varnode::is_eventual_constant(sum, 1, 0, b, m));
    assert!(!Varnode::is_eventual_constant(sum, 0, 0, b, m));
    assert!(!Varnode::is_eventual_constant(mixed, 4, 0, b, m));
    assert!(Varnode::is_eventual_constant(loaded, 0, 1, b, m));
    assert!(!Varnode::is_eventual_constant(loaded, 0, 0, b, m));

    // zero extension
    let small = f.free(4, reg(0x300));
    f.bank[small].set_nz_mask(0xff);
    assert!(Varnode::is_zero_extended(small, 1, &f.bank, &f.m));
    assert!(!Varnode::is_zero_extended(small, 0, &f.bank, &f.m));
    f.bank[small].set_nz_mask(0x1ff);
    assert!(!Varnode::is_zero_extended(small, 1, &f.bank, &f.m));
    assert!(!Varnode::is_zero_extended(small, 4, &f.bank, &f.m));
    assert!(Varnode::is_zero_extended(wide_z, 4, &f.bank, &f.m));
    assert!(!Varnode::is_zero_extended(wide, 4, &f.bank, &f.m));
    let tiny = f.bank.create_unique(1, f.int4, &f.mgr);
    assert!(!Varnode::is_zero_extended(tiny, 1, &f.bank, &f.m));

    // term order: constants last, then by address; MULT by a constant looks through to input 0
    let k2 = f.konst(4, 9);
    let a_lo = f.input(4, reg(0x400));
    let a_hi = f.input(4, reg(0x408));
    let mul = f.op(OpCode::CpuiIntMult, 0x2c, 0, 0, 8);
    f.read(mul, a_hi);
    f.read(mul, k2);
    let scaled = f.out(mul, 4, reg(0x420));
    let (b, m) = (&f.bank, &f.m);
    assert_eq!(Varnode::term_order(k, a_lo, b, m), 1);
    assert_eq!(Varnode::term_order(a_lo, k, b, m), -1);
    assert_eq!(Varnode::term_order(k, k2, b, m), 0);
    assert_eq!(Varnode::term_order(a_lo, a_hi, b, m), -1);
    assert_eq!(Varnode::term_order(a_hi, a_lo, b, m), 1);
    assert_eq!(Varnode::term_order(scaled, a_hi, b, m), 0, "looks through the multiply");
    assert_eq!(Varnode::term_order(scaled, a_lo, b, m), 1);
}

#[test]
fn boolean_values() {
    let mut f = fx();
    let op = f.op(OpCode::CpuiIntEqual, 0x10, 0, 0, 1);
    f.m.ops[op].calc_bool = true;
    let w = f.out(op, 1, reg(0));
    let boolean = f.tf.get_base(1, Metatype::Bool).unwrap();
    let inp = f.input(1, reg(8));
    let plain = f.input(1, reg(9));
    f.bank[inp].update_type_locked(boolean, true, false, &f.tf);
    let (b, m, t) = (&f.bank, &f.m, &f.tf);
    assert!(Varnode::is_boolean_value(w, false, b, m, t));
    assert!(!Varnode::is_boolean_value(inp, false, b, m, t));
    assert!(Varnode::is_boolean_value(inp, true, b, m, t));
    assert!(!Varnode::is_boolean_value(plain, true, b, m, t));
}

// ---------------------------------------------------------------------------------------------
// Covers
// ---------------------------------------------------------------------------------------------

/// Four blocks: 0 -> {1,2} -> 3. Returns the fixture with the predecessor table filled in.
fn diamond() -> Fx {
    let mut f = fx();
    f.m.preds = vec![vec![], vec![0], vec![0], vec![1, 2]];
    f
}

#[test]
fn cover_block_uindex_special_points() {
    let mut f = diamond();
    let plain = f.op(OpCode::CpuiCopy, 0x10, 0, 1, 7);
    let phi = f.op(OpCode::CpuiMultiequal, 0x14, 0, 1, 1);
    let target = f.op(OpCode::CpuiCall, 0x18, 0, 1, 9);
    let ind = f.op(OpCode::CpuiIndirect, 0x1c, 0, 1, 2);
    f.m.ops[ind].indirect = Some(target);
    let u = |p| CoverBlock::uindex(p, &f.m);
    assert_eq!(u(CoverPoint::Begin), 0);
    assert_eq!(u(CoverPoint::Input), 0);
    assert_eq!(u(CoverPoint::End), u32::MAX);
    assert_eq!(u(CoverPoint::Op(plain)), 7);
    assert_eq!(u(CoverPoint::Op(phi)), 0, "MULTIEQUAL is the very beginning");
    assert_eq!(u(CoverPoint::Op(ind)), 9, "INDIRECT sits at the op it is indirect for");
}

fn cb(start: CoverPoint, stop: CoverPoint) -> CoverBlock {
    let mut b = CoverBlock::new();
    b.set_begin(start);
    b.set_end(stop);
    b
}

#[test]
fn cover_block_intersect_contain_boundary() {
    let mut f = diamond();
    let ops: Vec<OpId> = (1..=8).map(|i| f.op(OpCode::CpuiCopy, 0x10 + i, 0, 1, i as u32)).collect();
    let p = |i: usize| CoverPoint::Op(ops[i - 1]);
    let m = &f.m;
    let empty = CoverBlock::new();
    assert!(empty.is_empty());
    assert_eq!(empty.intersect(&cb(p(1), p(2)), m), 0);
    assert!(!empty.contain(p(1), m));
    assert_eq!(empty.boundary(p(1), m), 0);

    let a = cb(p(2), p(4));
    // interval overlap, boundary touch, disjoint
    assert_eq!(a.intersect(&cb(p(3), p(6)), m), 2);
    assert_eq!(a.intersect(&cb(p(4), p(6)), m), 1);
    assert_eq!(a.intersect(&cb(p(1), p(2)), m), 1);
    assert_eq!(a.intersect(&cb(p(5), p(6)), m), 0);
    assert_eq!(a.intersect(&cb(p(1), p(8)), m), 2);
    // contain / boundary
    assert!(a.contain(p(2), m) && a.contain(p(3), m) && a.contain(p(4), m));
    assert!(!a.contain(p(1), m) && !a.contain(p(5), m));
    assert_eq!(a.boundary(p(2), m), 2);
    assert_eq!(a.boundary(p(3), m), 0);
    assert_eq!(a.boundary(p(4), m), 1);
    // `Begin` as the start of a block is not a defining boundary
    let from_top = cb(CoverPoint::Begin, p(3));
    assert_eq!(from_top.boundary(CoverPoint::Begin, m), 0, "an open start is not a defining point");
    assert!(from_top.contain(p(1), m));
    assert_eq!(from_top.boundary(p(1), m), 0);
    // a wrapped (two piece) range: 6..end plus begin..2
    let wrapped = cb(p(6), p(2));
    assert!(wrapped.contain(p(7), m) && wrapped.contain(p(1), m) && wrapped.contain(p(2), m));
    assert!(!wrapped.contain(p(4), m));
    assert_eq!(wrapped.intersect(&cb(p(3), p(5)), m), 0);
    assert_eq!(wrapped.intersect(&cb(p(2), p(5)), m), 1);
    assert_eq!(cb(p(3), p(5)).intersect(&wrapped, m), 0);
    assert_eq!(wrapped.intersect(&cb(p(1), p(7)), m), 2);
    // whole block
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(all.start(), CoverPoint::Begin);
    assert_eq!(all.stop(), CoverPoint::End);
    assert!(!all.is_empty());
    assert_eq!(all.intersect(&a, m), 2);
    assert!(all.contain(p(5), m));
    // set_begin makes an open stop the end of the block
    let mut half = CoverBlock::new();
    half.set_begin(p(3));
    assert_eq!(half.stop(), CoverPoint::End);
    half.clear();
    assert!(half.is_empty());
}

#[test]
fn cover_block_merge() {
    let mut f = diamond();
    let ops: Vec<OpId> = (1..=8).map(|i| f.op(OpCode::CpuiCopy, 0x10 + i, 0, 1, i as u32)).collect();
    let p = |i: usize| CoverPoint::Op(ops[i - 1]);
    let m = &f.m;
    let merged = |a: CoverBlock, b: CoverBlock| {
        let mut x = a;
        x.merge(&b, m);
        x
    };
    // empty cases
    assert_eq!(merged(CoverBlock::new(), cb(p(2), p(3))), cb(p(2), p(3)));
    assert_eq!(merged(cb(p(2), p(3)), CoverBlock::new()), cb(p(2), p(3)));
    // overlapping intervals: union
    assert_eq!(merged(cb(p(2), p(4)), cb(p(3), p(6))), cb(p(2), p(6)));
    assert_eq!(merged(cb(p(3), p(6)), cb(p(2), p(4))), cb(p(2), p(6)));
    // contained
    assert_eq!(merged(cb(p(2), p(6)), cb(p(3), p(4))), cb(p(2), p(6)));
    assert_eq!(merged(cb(p(3), p(4)), cb(p(2), p(6))), cb(p(2), p(6)));
    // disjoint: earliest start, other stop
    assert_eq!(merged(cb(p(2), p(3)), cb(p(5), p(7))), cb(p(2), p(7)));
    assert_eq!(merged(cb(p(5), p(7)), cb(p(2), p(3))), cb(p(2), p(7)));
    // together they wrap the whole block
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(merged(cb(p(1), p(5)), cb(p(4), CoverPoint::End)), cb(p(1), CoverPoint::End));
    assert_eq!(merged(cb(CoverPoint::Begin, p(5)), cb(p(4), CoverPoint::End)), all);
    assert_eq!(merged(all, cb(p(2), p(3))), all);
    assert_eq!(merged(cb(p(2), p(3)), all), all);
}

/// v is defined in block 0 (order 1) and read in block 3 (order 1) of the diamond.
struct Diamond {
    f: Fx,
    d: OpId,
    r: OpId,
    v: VarnodeId,
}

fn diamond_read() -> Diamond {
    let mut f = diamond();
    let d = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let r = f.op(OpCode::CpuiCopy, 0x40, 0, 3, 1);
    let v = f.out(d, 4, reg(0));
    f.read(r, v);
    Diamond { f, d, r, v }
}

#[test]
fn rebuild_fills_in_the_paths_between_def_and_use() {
    let mut x = diamond_read();
    let cover = x.f.cover_of(x.v);
    assert_eq!(cover.cover_block(0), cb(CoverPoint::Op(x.d), CoverPoint::End));
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(cover.cover_block(1), all);
    assert_eq!(cover.cover_block(2), all);
    assert_eq!(cover.cover_block(3), cb(CoverPoint::Begin, CoverPoint::Op(x.r)));
    assert!(cover.cover_block(4).is_empty());
    assert_eq!(cover.iter().map(|(i, _)| i).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    assert_eq!(x.f.bank[x.v].flags() & varnode_flags::COVERDIRTY, 0, "cover refreshed");
    // contain / containVarnodeDef
    assert!(cover.contain(x.r, 1, &x.f.m));
    assert!(!cover.contain(x.r, 2, &x.f.m), "the read is on the boundary");
    assert!(cover.contain(x.d, 1, &x.f.m));
    assert_eq!(cover.contain_varnode_def(x.v, &x.f.bank, &x.f.m), 2, "the def is the cover's start");
}

#[test]
fn rebuild_through_multiequal_follows_only_the_matching_branch() {
    let mut f = diamond();
    let d = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 1);
    let phi = f.op(OpCode::CpuiMultiequal, 0x40, 0, 3, 1);
    let v = f.out(d, 4, reg(0));
    let other = f.input(4, reg(8));
    f.read(phi, v); // from block 1
    f.read(phi, other); // from block 2
    let c = f.cover_of(v);
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(c.cover_block(0), cb(CoverPoint::Op(d), CoverPoint::End));
    assert_eq!(c.cover_block(1), all);
    assert!(c.cover_block(2).is_empty(), "the other branch is not covered");
    assert_eq!(c.cover_block(3), cb(CoverPoint::Begin, CoverPoint::Op(phi)));
}

#[test]
fn input_cover_starts_at_block_zero() {
    let mut f = diamond();
    let r = f.op(OpCode::CpuiCopy, 0x10, 0, 0, 4);
    let i = f.input(4, reg(0));
    f.read(r, i);
    let c = f.cover_of(i);
    assert_eq!(c.cover_block(0), cb(CoverPoint::Input, CoverPoint::Op(r)));
    assert_eq!(c.contain_varnode_def(i, &f.bank, &f.m), 2);
}

#[test]
fn constants_and_unlinked_varnodes_have_no_cover() {
    let mut f = diamond();
    let k = f.konst(4, 1);
    assert!(!f.bank[k].has_cover());
    assert!(f.bank.cover(k, &f.m).is_none());
    let fr = f.free(4, reg(0));
    assert!(!f.bank[fr].has_cover(), "not inserted yet");
    f.bank[fr].calc_cover();
    assert!(f.bank[fr].cover_raw().is_none());
    let i = f.input(4, reg(8));
    assert!(f.bank[i].has_cover());
    f.bank[i].calc_cover();
    assert!(f.bank[i].cover_raw().is_some());
    f.bank[i].clear_cover();
    assert!(f.bank[i].cover_raw().is_none());
}

#[test]
fn cover_intersect_merge_and_lists() {
    let mut x = diamond_read();
    // w: defined in block 3 at order 1 (same point v's read), read in block 3 at order 4.
    let d2 = x.f.op(OpCode::CpuiCopy, 0x44, 0, 3, 1);
    let r2 = x.f.op(OpCode::CpuiCopy, 0x48, 0, 3, 4);
    let w = x.f.out(d2, 4, reg(8));
    x.f.read(r2, w);
    // u: defined in block 3 at order 2, read at order 3: strictly after v's read
    let d3 = x.f.op(OpCode::CpuiCopy, 0x4c, 0, 3, 2);
    let r3 = x.f.op(OpCode::CpuiCopy, 0x50, 0, 3, 3);
    let u = x.f.out(d3, 4, reg(0x10));
    x.f.read(r3, u);
    let cv = x.f.cover_of(x.v);
    let cw = x.f.cover_of(w);
    let cu = x.f.cover_of(u);
    let m = &x.f.m;
    // v ends (order 1) exactly where w starts (order 1): touch only.
    assert_eq!(cv.intersect(&cw, m), 1);
    assert_eq!(cw.intersect(&cv, m), 1);
    assert_eq!(cv.intersect_by_block(3, &cw, m), 1);
    assert_eq!(cv.intersect_by_block(2, &cw, m), 0, "w has nothing in block 2");
    assert_eq!(cv.intersect_list(&cw, 1, m), vec![3]);
    assert!(cv.intersect_list(&cw, 2, m).is_empty());
    // u starts at order 2 > v's end 1: disjoint
    assert_eq!(cv.intersect(&cu, m), 0);
    assert!(cv.intersect_list(&cu, 1, m).is_empty());
    // w and u overlap (2..3 inside 1..4)
    assert_eq!(cw.intersect(&cu, m), 2);
    assert_eq!(cw.intersect_list(&cu, 2, m), vec![3]);
    // ordering by first covered block
    assert_eq!(cv.compare_to(&cw), -1);
    assert_eq!(cw.compare_to(&cv), 1);
    assert_eq!(cw.compare_to(&cu), 0);
    assert_eq!(cv.compare_to(&Cover::new()), -1);
    assert_eq!(Cover::new().compare_to(&Cover::new()), 0);
    // merge: v + w gives block 3 = begin..order 4 and keeps the others
    let mut merged = cv.clone();
    merged.merge(&cw, m);
    assert_eq!(merged.cover_block(3), cb(CoverPoint::Begin, CoverPoint::Op(r2)));
    assert_eq!(merged.cover_block(0), cv.cover_block(0));
    let mut cleared = merged.clone();
    cleared.clear();
    assert_eq!(cleared, Cover::new());
}

#[test]
fn cover_intersect_with_op_set() {
    let mut x = diamond_read();
    // ops in block 0 (order 5, after the def), block 1 (order 3), block 3 (order 1 == the read:
    // boundary) and block 3 (order 0: before the read, interior)
    let in0 = x.f.op(OpCode::CpuiCall, 0x20, 0, 0, 5);
    let in1 = x.f.op(OpCode::CpuiCall, 0x24, 0, 1, 3);
    let in3_boundary = x.f.op(OpCode::CpuiCall, 0x28, 0, 3, 1);
    let in3_inside = x.f.op(OpCode::CpuiCall, 0x2c, 0, 3, 0);
    let cover = x.f.cover_of(x.v);
    let m = &x.f.m;

    let make = |ops: &[OpId]| {
        let mut s = PcodeOpSet::new();
        assert!(!s.is_populated());
        for &o in ops {
            s.add_op(o);
        }
        s.finalize(m);
        assert!(s.is_populated());
        s
    };
    // sorted by block then order
    let set = make(&[in3_inside, in1, in0, in3_boundary]);
    assert_eq!(set.ops(), &[in0, in1, in3_inside, in3_boundary]);

    // a lone op in the interior of the cover affects it iff the secondary test says so
    let mut seen = Vec::new();
    assert!(!cover.intersect_op_set(&make(&[in0]), x.v, m, |o, v| {
        seen.push((o, v));
        false
    }));
    assert_eq!(seen, vec![(in0, x.v)]);
    assert!(cover.intersect_op_set(&make(&[in0]), x.v, m, |_, _| true));
    assert!(cover.intersect_op_set(&make(&[in1]), x.v, m, |_, _| true));
    assert!(cover.intersect_op_set(&make(&[in3_inside]), x.v, m, |_, _| true));
    // the read itself is on the boundary of the cover: never counted
    assert!(!cover.intersect_op_set(&make(&[in3_boundary]), x.v, m, |_, _| true));
    // empty set
    assert!(!cover.intersect_op_set(&PcodeOpSet::new(), x.v, m, |_, _| true));

    // C++ traversal quirk, preserved: after a matched block the set index is not refreshed, so
    // with ops in blocks 0 and 1 and a test that only accepts the block 1 op, the block 1 op is
    // skipped.
    let two = make(&[in0, in1]);
    assert!(!cover.intersect_op_set(&two, x.v, m, |o, _| o == in1));
    assert!(cover.intersect_op_set(&two, x.v, m, |o, _| o == in0));

    let mut cleared = two.clone();
    cleared.clear();
    assert!(!cleared.is_populated());
    assert!(cleared.ops().is_empty());
}

#[test]
fn print_covers() {
    let x = diamond_read();
    let mut f = x.f;
    let c = f.cover_of(x.v);
    let mut s = String::new();
    c.print(&f.m, &f.mgr, &mut s).unwrap();
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].starts_with("0: ") && lines[0].ends_with("-end"), "{s}");
    assert_eq!(lines[1], "1: begin-end");
    assert_eq!(lines[2], "2: begin-end");
    assert!(lines[3].starts_with("3: begin-"), "{s}");
    let mut e = String::new();
    CoverBlock::new().print(&f.m, &f.mgr, &mut e).unwrap();
    assert_eq!(e, "empty");
}

#[test]
fn flag_helpers_match_their_cpp_combinations() {
    let mut f = fx();
    let v = f.input(4, reg(0));
    let n = &mut f.bank[v];
    assert!(n.is_input() && !n.is_free() && n.is_illegal_input());
    n.set_direct_write();
    assert!(!n.is_illegal_input());
    assert!(!n.is_addr_tied());
    n.set_flags(varnode_flags::ADDRTIED);
    assert!(n.is_addr_tied(), "addrtied and inserted");
    n.set_flags(varnode_flags::INDIRECT_CREATION);
    assert!(!n.is_extra_out(), "addrtied masks it");
    n.clear_flags(varnode_flags::ADDRTIED);
    assert!(n.is_extra_out());
    n.set_auto_live_hold();
    assert!(n.is_auto_live() && n.is_auto_live_hold());
    assert_eq!(n.get_symbol_check(), 0);
    n.set_symbol_check(addl_flags::SYMCHECK_INCOMPLETE);
    assert_eq!(n.get_symbol_check(), addl_flags::SYMCHECK_INCOMPLETE);
    n.set_symbol_check(addl_flags::SYMCHECK_COMPLETE | addl_flags::PTRFLOW);
    assert_eq!(n.get_symbol_check(), addl_flags::SYMCHECK_COMPLETE, "only the symbol-check bits are taken");
    assert!(!n.is_ptr_flow(), "and the neighbouring flag is untouched");
    n.set_symbol_check(0);
    assert_eq!(n.get_symbol_check(), 0);
    assert_eq!(addl_flags::PTRFLOW, 0x40);
    assert_eq!(addl_flags::HAS_IMPLIED_FIELD, 0x2000);
    n.set_consume_list();
    n.set_consume_vacuous();
    assert!(n.is_consume_list() && n.is_consume_vacuous());
    n.clear_consume_list();
    assert!(!n.is_consume_list() && n.is_consume_vacuous());
    assert!(!n.constant_match(0));
    assert_eq!(n.addl_flags() & addl_flags::VACCONSUME, addl_flags::VACCONSUME);
    n.set_temp_type(Some(f.int4));
    assert_eq!(n.temp_type(), Some(f.int4));
}
