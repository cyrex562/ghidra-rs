//! Tests of the high-level variables (`variable.cc`): membership, inherited properties, covers,
//! merging, symbols and overlap groups, over a hand-built IR (`unittests/` has none for these).

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::database::{Database, Scope};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::high_variable::{highflags as hf, HighBank, HighEnv};
use super::varnode::varnode_flags as vf;
use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0)).unwrap();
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
        op
    }
    fn is_calculated_bool(&self, _op: OpId) -> bool {
        false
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
    unk4: TypeId,
    bank: VarnodeBank,
    m: Mock,
    db: Database,
    highs: HighBank,
}

fn fx() -> Fx {
    let mgr = arch();
    let mut tf = TypeFactory::new(TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    });
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    let unk4 = tf.get_base(4, Metatype::Unknown).unwrap();
    let mut db = Database::new(false);
    db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let mut m = Mock { ops: SlotMap::with_key(), preds: vec![vec![], vec![0], vec![0], vec![1, 2]] };
    m.ops.clear();
    Fx { mgr, tf, int4, unk4, bank: VarnodeBank::new(UNIQ, 0x1000), m, db, highs: HighBank::new() }
}

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}
fn reg(o: u64) -> Address {
    Address::new(REG, o)
}

macro_rules! henv {
    ($f:expr) => {
        HighEnv { db: &$f.db, types: &$f.tf, spaces: &$f.mgr }
    };
}

impl Fx {
    fn op(&mut self, code: OpCode, pc: u64, block: i32, order: u32) -> OpId {
        let mut seq = SeqNum::new(ram(pc), order); // the time follows the order, so ops compare by it
        seq.set_order(order);
        self.m.ops.insert(MockOp { code, seq, out: None, ins: Vec::new(), block })
    }
    /// A varnode written by a fresh op in `block`.
    fn written(&mut self, size: i32, addr: Address, pc: u64, block: i32, order: u32) -> (VarnodeId, OpId) {
        let op = self.op(OpCode::CpuiCopy, pc, block, order);
        let v = self.bank.create_def(size, addr, self.int4, op, &mut self.m, &self.mgr).unwrap();
        self.m.ops[op].out = Some(v);
        self.bank[v].calc_cover(); // as the merge does before it asks for covers
        (v, op)
    }
    fn input(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.bank.create(size, addr, self.int4, &self.mgr);
        let v = self.bank.set_input(v, &mut self.m).unwrap();
        self.bank[v].calc_cover();
        v
    }
    fn read(&mut self, op: OpId, vn: VarnodeId) {
        self.m.ops[op].ins.push(Some(vn));
        self.bank[vn].add_descend(op).unwrap();
    }
    fn high(&mut self, vn: VarnodeId) -> HighId {
        let env = HighEnv { db: &self.db, types: &self.tf, spaces: &self.mgr };
        self.highs.create(&mut self.bank, env, vn).unwrap()
    }
    fn update_cover(&mut self, h: HighId) {
        self.highs.update_cover(h, &mut self.bank, &self.m);
    }
}

#[test]
fn a_new_variable_has_one_member_and_everything_dirty() {
    let mut f = fx();
    let v = f.input(4, reg(0));
    let h = f.high(v);
    assert_eq!(f.highs[h].instances(), [v]);
    assert_eq!(f.bank[v].high(), Some(h));
    assert_eq!(f.bank[v].merge_group(), 0);
    assert_eq!(f.highs[h].num_merge_classes(), 1);
    let dirty = hf::FLAGSDIRTY | hf::NAMEREPDIRTY | hf::TYPEDIRTY | hf::COVERDIRTY;
    assert_eq!(f.highs[h].highflags() & dirty, dirty);
    assert_eq!(f.highs[h].symbol_offset(), -1);
    assert!(!f.highs[h].is_unattached());
}

#[test]
fn properties_are_inherited_from_the_members_but_not_mark_directwrite_or_typelock() {
    let mut f = fx();
    let a = f.input(4, reg(0));
    let (b, _) = f.written(4, reg(0), 0x10, 0, 1);
    let h = f.high(a);
    f.highs.insert(h, &mut f.bank, b, 1);
    assert_eq!(f.bank[b].high(), Some(h));
    assert_eq!(f.bank[b].merge_group(), 1);
    assert!(f.highs.is_input(h, &f.bank));
    assert!(!f.highs.is_addr_tied(h, &f.bank));
    f.highs.set_varnode_flags(&mut f.bank, b, vf::ADDRTIED | vf::DIRECTWRITE | vf::TYPELOCK);
    assert!(f.highs.is_addr_tied(h, &f.bank));
    let fl = f.highs.flags(h, &f.bank);
    assert_eq!(fl & (vf::DIRECTWRITE | vf::TYPELOCK), 0, "not inherited through flags");
    f.highs.clear_varnode_flags(&mut f.bank, b, vf::ADDRTIED);
    assert!(!f.highs.is_addr_tied(h, &f.bank));
    // the mark is the variable's own
    f.highs.get_mut(h).unwrap().set_mark();
    f.highs.flags_dirty(h);
    assert_ne!(f.highs.flags(h, &f.bank) & vf::MARK, 0, "the mark survives a refresh");
    assert!(f.highs[h].is_mark());
    f.highs.get_mut(h).unwrap().clear_mark();
    assert!(!f.highs[h].is_mark());
}

#[test]
fn the_type_is_the_most_specific_of_the_members_and_a_lock_wins() {
    let mut f = fx();
    let uint4 = f.tf.get_base(4, Metatype::Uint).unwrap();
    let (a, _) = f.written(4, reg(0), 0x10, 0, 1);
    let (b, _) = f.written(4, reg(0), 0x20, 0, 2);
    f.bank[a].update_type(uint4);
    let h = f.high(a);
    f.highs.insert(h, &mut f.bank, b, 0);
    // `b` is an int, `a` a uint: the uint is the more specialised data-type
    assert_eq!(f.highs.get_type(h, &f.bank, henv!(f)).unwrap(), uint4);
    assert!(!f.highs.is_type_lock(h, &f.bank, henv!(f)).unwrap());
    // a type-locked member decides, even if less specific
    f.bank[b].update_type_locked(f.int4, true, true, &f.tf);
    f.highs.type_dirty(h);
    assert_eq!(f.highs.get_type(h, &f.bank, henv!(f)).unwrap(), f.int4);
    assert!(f.highs.is_type_lock(h, &f.bank, henv!(f)).unwrap());
    // a type change through the helper notifies the variable
    let (c, _) = f.written(4, reg(8), 0x30, 0, 3);
    let hc = f.high(c);
    assert_eq!(f.highs.get_type(hc, &f.bank, henv!(f)).unwrap(), f.int4);
    assert!(f.highs.set_varnode_type(&mut f.bank, c, f.unk4));
    assert_ne!(f.highs[hc].highflags() & hf::TYPEDIRTY, 0);
    assert_eq!(f.highs.get_type(hc, &f.bank, henv!(f)).unwrap(), f.unk4);
    // a locked type cannot be changed, and does not dirty anything
    f.bank[c].update_type_locked(f.int4, true, true, &f.tf);
    assert!(!f.highs.set_varnode_type(&mut f.bank, c, f.unk4));
}

#[test]
fn members_are_kept_in_address_order_and_removal_dirties() {
    let mut f = fx();
    let (a, _) = f.written(4, reg(0x10), 0x10, 0, 1);
    let (b, _) = f.written(4, reg(0x00), 0x20, 0, 2);
    let (c, _) = f.written(4, reg(0x20), 0x30, 0, 3);
    let (d, _) = f.written(4, reg(0x10), 0x40, 0, 4);
    let h = f.high(a);
    for (vn, g) in [(b, 0), (c, 0), (d, 0)] {
        f.highs.insert(h, &mut f.bank, vn, g);
    }
    let order = f.highs[h].instances().to_vec();
    assert_eq!(order[0], b);
    assert_eq!(order[3], c);
    assert!(order[1..3].contains(&a) && order[1..3].contains(&d));
    assert_eq!(f.highs.instance_index(h, c), Some(3));
    // clean the properties, then remove
    f.highs.get_type(h, &f.bank, henv!(f)).unwrap();
    f.highs.is_input(h, &f.bank);
    f.highs.remove(h, &f.bank, d);
    assert_eq!(f.highs[h].num_instances(), 3);
    assert_eq!(f.highs.instance_index(h, d), None);
    let dirty = hf::FLAGSDIRTY | hf::NAMEREPDIRTY | hf::COVERDIRTY | hf::TYPEDIRTY;
    assert_eq!(f.highs[h].highflags() & dirty, dirty);
}

#[test]
fn the_cover_is_the_union_of_the_member_covers() {
    let mut f = fx();
    // block 0 -> {1, 2} -> 3; one value lives in block 1, the other in block 2
    let (a, _) = f.written(4, reg(0), 0x10, 1, 1);
    let r1 = f.op(OpCode::CpuiCopy, 0x14, 1, 5);
    f.read(r1, a);
    let (b, _) = f.written(4, reg(0), 0x20, 2, 1);
    let r2 = f.op(OpCode::CpuiCopy, 0x24, 2, 5);
    f.read(r2, b);
    let ha = f.high(a);
    f.update_cover(ha);
    let only_a = f.highs.cover(ha).clone();
    assert!(!only_a.cover_block(1).is_empty());
    assert!(only_a.cover_block(2).is_empty());
    assert_eq!(f.highs[ha].highflags() & hf::COVERDIRTY, 0);

    f.highs.insert(ha, &mut f.bank, b, 0);
    f.highs.cover_dirty(ha);
    f.update_cover(ha);
    let both = f.highs.cover(ha);
    assert!(!both.cover_block(1).is_empty());
    assert!(!both.cover_block(2).is_empty());
    assert!(both.cover_block(0).is_empty());
}

#[test]
fn a_variable_without_a_coverable_member_has_an_empty_cover() {
    let mut f = fx();
    let k = f.bank.create(4, Address::new(SpaceId::CONSTANT, 5), f.int4, &f.mgr);
    let h = f.high(k);
    f.update_cover(h);
    assert!(f.highs.cover(h).iter().next().is_none());
    assert!(!f.highs.has_cover(h, &f.bank));
    assert!(f.highs.is_constant(h, &f.bank));
    assert!(!f.highs.has_name(h, &f.bank).unwrap());
}

#[test]
fn merging_moves_the_members_and_frees_the_other_variable() {
    let mut f = fx();
    let (a, _) = f.written(4, reg(0), 0x10, 1, 1);
    let r1 = f.op(OpCode::CpuiCopy, 0x14, 1, 5);
    f.read(r1, a);
    let (b, _) = f.written(4, reg(0), 0x20, 2, 1);
    let r2 = f.op(OpCode::CpuiCopy, 0x24, 2, 5);
    f.read(r2, b);
    let ha = f.high(a);
    let hb = f.high(b);
    f.update_cover(ha);
    f.update_cover(hb);
    let mut moved = Vec::new();
    f.highs.merge(ha, hb, &mut f.bank, &f.m, false, |x, y| moved.push((x, y))).unwrap();
    assert_eq!(moved, [(ha, hb)]);
    assert!(f.highs.get(hb).is_none());
    assert_eq!(f.highs[ha].num_instances(), 2);
    assert_eq!(f.bank[b].high(), Some(ha));
    // both covers were clean, so the covers were merged, not marked dirty
    assert_eq!(f.highs[ha].highflags() & hf::COVERDIRTY, 0);
    assert!(!f.highs.cover(ha).cover_block(1).is_empty());
    assert!(!f.highs.cover(ha).cover_block(2).is_empty());
    // merging with itself is nothing
    f.highs.merge(ha, ha, &mut f.bank, &f.m, false, |_, _| panic!("no move")).unwrap();
    assert_eq!(f.highs[ha].num_instances(), 2);
}

#[test]
fn a_speculative_merge_keeps_merge_classes_and_forbids_a_later_plain_merge() {
    let mut f = fx();
    let (a, _) = f.written(4, reg(0), 0x10, 1, 1);
    let (b, _) = f.written(4, reg(0), 0x20, 2, 1);
    let (c, _) = f.written(4, reg(0), 0x30, 2, 2);
    let (ha, hb, hc) = (f.high(a), f.high(b), f.high(c));
    f.highs.merge(ha, hb, &mut f.bank, &f.m, true, |_, _| {}).unwrap();
    assert_eq!(f.highs[ha].num_merge_classes(), 2);
    assert_eq!(f.bank[a].merge_group(), 0);
    assert_eq!(f.bank[b].merge_group(), 1);
    let err = f.highs.merge(ha, hc, &mut f.bank, &f.m, false, |_, _| {}).unwrap_err();
    assert!(err.to_string().contains("non-speculative"), "{err}");
}

#[test]
fn the_name_representative_follows_the_naming_preferences() {
    let mut f = fx();
    let tmp_op = f.op(OpCode::CpuiCopy, 0x10, 0, 1);
    let tmp = f.bank.create_def_unique(4, f.int4, tmp_op, &mut f.m, &f.mgr).unwrap();
    f.m.ops[tmp_op].out = Some(tmp);
    let (early, _) = f.written(4, reg(0), 0x20, 0, 2);
    let (late, _) = f.written(4, reg(0), 0x40, 0, 3);
    let input = f.input(4, reg(0x40));
    let mgr = arch();
    // not internal beats internal; earlier beats later; input beats written
    assert!(HighBank::compare_name(&f.bank, &mgr, tmp, early));
    assert!(!HighBank::compare_name(&f.bank, &mgr, early, tmp));
    assert!(HighBank::compare_name(&f.bank, &mgr, late, early));
    assert!(!HighBank::compare_name(&f.bank, &mgr, early, late));
    assert!(HighBank::compare_name(&f.bank, &mgr, early, input));
    // a name-locked varnode keeps the name
    f.bank[late].set_flags(vf::NAMELOCK);
    assert!(!HighBank::compare_name(&f.bank, &mgr, late, input));
    assert!(HighBank::compare_name(&f.bank, &mgr, input, late));

    let h = f.high(early);
    f.highs.insert(h, &mut f.bank, late, 0);
    f.highs.insert(h, &mut f.bank, input, 0);
    let rep = f.highs.name_representative(h, &f.bank, &mgr).unwrap();
    assert_eq!(rep, late, "the name-locked member");
    // cached until a flag changes
    f.highs.clear_varnode_flags(&mut f.bank, late, vf::NAMELOCK);
    assert_eq!(f.highs.name_representative(h, &f.bank, &mgr).unwrap(), input);
}

#[test]
fn naming_rules_reject_merged_implied_and_uncoverable_members() {
    let mut f = fx();
    let (a, _) = f.written(4, reg(0), 0x10, 0, 1);
    let h = f.high(a);
    assert!(f.highs.has_name(h, &f.bank).unwrap());
    f.highs.set_varnode_flags(&mut f.bank, a, vf::IMPLIED);
    assert!(!f.highs.has_name(h, &f.bank).unwrap(), "an implied variable has no name");
    let (b, _) = f.written(4, reg(8), 0x20, 0, 2);
    f.highs.insert(h, &mut f.bank, b, 0);
    assert!(f.highs.has_name(h, &f.bank).unwrap_err().to_string().contains("Implied"));
    // an input that is unaffected is not named (except illegal ones)
    let i = f.input(4, reg(0x30));
    f.bank[i].set_flags(vf::UNAFFECTED | vf::SPACEBASE | vf::DIRECTWRITE);
    let hi = f.high(i);
    assert!(!f.highs.has_name(hi, &f.bank).unwrap());
    assert_eq!(f.highs.input_varnode(hi, &f.bank).unwrap(), i);
    assert!(f.highs.tied_varnode(hi, &f.bank).is_err());
    f.highs.set_varnode_flags(&mut f.bank, i, vf::ADDRTIED);
    assert_eq!(f.highs.tied_varnode(hi, &f.bank).unwrap(), i);
}

#[test]
fn a_symbol_entry_attaches_a_symbol_with_its_offset() {
    let mut f = fx();
    let glb = f.db.global_scope().unwrap();
    let int8 = f.tf.get_base(8, Metatype::Int).unwrap();
    let entry = f.db.add_symbol_at(glb, "big", int8, &reg(0x100), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let sym = f.db.entry(entry).symbol();

    // a varnode that is exactly the symbol: perfect match
    let whole = f.input(8, reg(0x100));
    f.bank[whole].set_symbol_entry(Some(entry));
    let h = f.high(whole);
    assert_eq!(f.highs.symbol(h, &f.bank, henv!(f)).unwrap(), Some(sym));
    assert_eq!(f.highs[h].symbol_offset(), -1);
    assert_eq!(f.highs.symbol_entry(h, &f.bank, henv!(f)), Some(entry));

    // a smaller varnode inside it is a partial, at its byte offset
    let (part, _) = f.written(4, reg(0x104), 0x10, 0, 1);
    f.bank[part].set_symbol_entry(Some(entry));
    let hp = f.high(part);
    assert_eq!(f.highs.symbol(hp, &f.bank, henv!(f)).unwrap(), Some(sym));
    assert_eq!(f.highs[hp].symbol_offset(), 4);

    // merging inherits the symbol; a reference attaches one by hand
    let (k, _) = f.written(4, reg(0x200), 0x20, 0, 2);
    let hk = f.high(k);
    f.highs.set_symbol_reference(hk, sym, 8);
    assert_eq!(f.highs.symbol(hk, &f.bank, henv!(f)).unwrap(), Some(sym));
    assert_eq!(f.highs[hk].symbol_offset(), 8);
    let (m, _) = f.written(4, reg(0x204), 0x30, 0, 3);
    let hm = f.high(m);
    f.highs.merge(hm, hk, &mut f.bank, &f.m, false, |_, _| {}).unwrap();
    assert_eq!(f.highs.symbol(hm, &f.bank, henv!(f)).unwrap(), Some(sym));
    assert_eq!(f.highs[hm].symbol_offset(), 8);
}

#[test]
fn two_symbols_on_one_variable_are_an_error_unless_the_symbol_is_dirty() {
    let mut f = fx();
    let glb = f.db.global_scope().unwrap();
    let e1 = f.db.add_symbol_at(glb, "one", f.int4, &reg(0x100), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let e2 = f.db.add_symbol_at(glb, "two", f.int4, &reg(0x104), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let a = f.input(4, reg(0x100));
    let (b, _) = f.written(4, reg(0x104), 0x10, 0, 1);
    f.bank[a].set_symbol_entry(Some(e1));
    f.bank[b].set_symbol_entry(Some(e2));
    let h = f.high(a);
    f.highs.insert(h, &mut f.bank, b, 0);
    let err = f.highs.set_symbol(h, &f.bank, henv!(f), b).unwrap_err();
    assert!(err.to_string().contains("assigned to the same variable"), "{err}");
    // once the symbol is dirty the new one is taken
    f.highs.symbol_dirty(h);
    f.highs.set_symbol(h, &f.bank, henv!(f), b).unwrap();
    assert_eq!(f.highs.symbol(h, &f.bank, henv!(f)).unwrap(), Some(f.db.entry(e2).symbol()));
}

#[test]
fn symbol_dirty_rederives_from_the_members() {
    let mut f = fx();
    let glb = f.db.global_scope().unwrap();
    let e = f.db.add_symbol_at(glb, "g", f.int4, &reg(0x100), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let a = f.input(4, reg(0x100));
    let h = f.high(a);
    assert_eq!(f.highs.symbol(h, &f.bank, henv!(f)).unwrap(), None);
    f.highs.set_varnode_symbol_entry(&mut f.bank, a, Some(e));
    assert_eq!(f.highs.symbol(h, &f.bank, henv!(f)).unwrap(), Some(f.db.entry(e).symbol()));
    f.highs.set_varnode_symbol_entry(&mut f.bank, a, None);
    assert_eq!(f.highs.symbol(h, &f.bank, henv!(f)).unwrap(), None);
}

/// Two variables of 4 bytes, the second 2 bytes after the first: they overlap.
fn overlapping() -> (Fx, HighId, HighId) {
    let mut f = fx();
    let (a, _) = f.written(4, reg(0), 0x10, 1, 1);
    let ra = f.op(OpCode::CpuiCopy, 0x14, 1, 5);
    f.read(ra, a);
    let (b, _) = f.written(4, reg(2), 0x20, 2, 1);
    let rb = f.op(OpCode::CpuiCopy, 0x24, 2, 5);
    f.read(rb, b);
    let (ha, hb) = (f.high(a), f.high(b));
    f.highs.group_with(hb, 2, ha, &f.bank).unwrap();
    (f, ha, hb)
}

#[test]
fn grouped_variables_intersect_and_extend_their_covers() {
    let (mut f, ha, hb) = overlapping();
    let (pa, pb) = (f.highs[ha].piece().unwrap(), f.highs[hb].piece().unwrap());
    assert!(f.highs.is_same_group(ha, hb));
    assert_eq!((f.highs.piece(pa).offset(), f.highs.piece(pb).offset()), (0, 2));
    assert_eq!(f.highs.group(f.highs.piece(pa).group()).size(), 6);
    assert_eq!(f.highs.piece(pa).high(), ha);

    f.update_cover(ha);
    f.update_cover(hb);
    assert_eq!(f.highs.piece(pa).intersections(), [pb]);
    assert_eq!(f.highs.piece(pb).intersections(), [pa]);
    // each cover now includes the other's blocks
    for h in [ha, hb] {
        let c = f.highs.cover(h);
        assert!(!c.cover_block(1).is_empty() && !c.cover_block(2).is_empty());
    }
    assert_eq!(f.highs[ha].highflags() & (hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY), 0);

    // a change in one's cover dirties the other's extended cover
    f.highs.cover_dirty(ha);
    assert_ne!(f.highs[hb].highflags() & hf::EXTENDCOVERDIRTY, 0);
}

#[test]
fn a_third_variable_joins_the_existing_group() {
    let (mut f, ha, hb) = overlapping();
    let (c, _) = f.written(2, reg(6), 0x30, 3, 1);
    let hc = f.high(c);
    f.highs.group_with(hc, 6, ha, &f.bank).unwrap();
    assert!(f.highs.is_same_group(hc, ha) && f.highs.is_same_group(hc, hb));
    let pc = f.highs[hc].piece().unwrap();
    assert_eq!(f.highs.piece(pc).offset(), 6);
    f.update_cover(hc);
    assert!(f.highs.piece(pc).intersections().is_empty(), "bytes 6..8 touch neither 0..4 nor 2..6");
    let order: Vec<i32> =
        f.highs.group(f.highs.piece(pc).group()).pieces().iter().map(|&p| f.highs.piece(p).offset()).collect();
    assert_eq!(order, [0, 2, 6]);
    // a variable placed before the group's start shifts the offsets
    let (d, _) = f.written(2, reg(0x20), 0x40, 3, 2);
    let hd = f.high(d);
    f.highs.group_with(ha, 2, hd, &f.bank).unwrap(); // ha is 2 bytes after hd
    let pd = f.highs[hd].piece().unwrap();
    let pa = f.highs[ha].piece().unwrap();
    assert_eq!(f.highs.piece(pa).offset() - f.highs.piece(pd).offset(), 2);
}

#[test]
fn two_groups_combine_and_the_symbol_offset_is_shared() {
    let mut f = fx();
    let mut highs = Vec::new();
    for i in 0..4u64 {
        let (v, _) = f.written(2, reg(0x10 * (i + 1)), 0x10 + i, 1, i as u32 + 1);
        highs.push(f.high(v));
    }
    let [a, b, c, d] = [highs[0], highs[1], highs[2], highs[3]];
    f.highs.group_with(b, 2, a, &f.bank).unwrap();
    f.highs.group_with(d, 2, c, &f.bank).unwrap();
    assert!(!f.highs.is_same_group(a, c));
    // c is 4 bytes after a: the groups combine with offsets 0,2,4,6
    f.highs.group_with(c, 4, a, &f.bank).unwrap();
    for h in [b, c, d] {
        assert!(f.highs.is_same_group(a, h));
    }
    let offs: Vec<i32> = {
        let g = f.highs.piece(f.highs[a].piece().unwrap()).group();
        f.highs.group(g).pieces().iter().map(|&p| f.highs.piece(p).offset()).collect()
    };
    assert_eq!(offs, [0, 2, 4, 6]);

    // the symbol offset of one member is the group's offset in the symbol
    let glb = f.db.global_scope().unwrap();
    let e = f.db.add_symbol_at(glb, "s", f.int4, &reg(0x300), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let sym = f.db.entry(e).symbol();
    f.highs.set_symbol_reference(c, sym, 6);
    f.highs.establish_group_symbol_offset(c).unwrap();
    let g = f.highs.piece(f.highs[a].piece().unwrap()).group();
    assert_eq!(f.highs.group(g).symbol_offset(), 2, "6 - the offset 4 of c in the group");
    assert!(f.highs.establish_group_symbol_offset(highs[0]).is_ok());
}

#[test]
fn merging_variables_of_two_groups_merges_the_pieces_that_coincide() {
    let mut f = fx();
    // group 1: x@0 (2 bytes), y@2; group 2: x2@0, z@2: x/x2 and y/z coincide once aligned
    let mut hs = Vec::new();
    for i in 0..4u64 {
        let (v, _) = f.written(2, reg(0x10 * (i + 1)), 0x10 + i, 1, i as u32 + 1);
        hs.push(f.high(v));
    }
    let [x, y, x2, z] = [hs[0], hs[1], hs[2], hs[3]];
    f.highs.group_with(y, 2, x, &f.bank).unwrap();
    f.highs.group_with(z, 2, x2, &f.bank).unwrap();
    let mut moved = Vec::new();
    f.highs.merge(x, x2, &mut f.bank, &f.m, false, |a, b| moved.push((a, b))).unwrap();
    // the call itself, then each pair the alignment forced (which includes `x`/`x2` again)
    assert_eq!(moved, [(x, x2), (x, x2), (y, z)]);
    assert!(f.highs.get(x2).is_none() && f.highs.get(z).is_none());
    assert_eq!(f.highs[x].num_instances(), 2);
    assert_eq!(f.highs[y].num_instances(), 2);
    assert!(f.highs.is_same_group(x, y));
    // and speculative merging across groups is refused
    let (v, _) = f.written(2, reg(0x100), 0x50, 1, 9);
    let (w, _) = f.written(2, reg(0x110), 0x51, 1, 10);
    let (hv, hw) = (f.high(v), f.high(w));
    f.highs.group_with(hv, 8, x, &f.bank).unwrap();
    let (u, _) = f.written(2, reg(0x120), 0x52, 1, 11);
    let hu = f.high(u);
    f.highs.group_with(hw, 2, hu, &f.bank).unwrap();
    assert!(f.highs.merge(hv, hw, &mut f.bank, &f.m, true, |_, _| {}).is_err());
}

#[test]
fn destroying_a_variable_frees_its_piece_and_dirties_the_rest_of_the_group() {
    let (mut f, ha, hb) = overlapping();
    f.update_cover(ha);
    f.update_cover(hb);
    assert_eq!(f.highs[hb].highflags() & hf::INTERSECTDIRTY, 0);
    f.highs.destroy(ha);
    assert!(f.highs.get(ha).is_none());
    assert_ne!(f.highs[hb].highflags() & hf::INTERSECTDIRTY, 0);
    let pb = f.highs[hb].piece().unwrap();
    assert_eq!(f.highs.group(f.highs.piece(pb).group()).pieces().len(), 1);
    f.highs.destroy(hb);
    assert!(f.highs.is_empty());
}

#[test]
fn a_piece_of_an_array_symbol_keeps_its_partial_data_type() {
    // 12.2 `stripType` leaves a partial data-type alone when the backing symbol is an array, as it
    // already did for a structure or a union
    let mut f = fx();
    let glb = f.db.global_scope().unwrap();
    let arr = f.tf.get_type_array(4, f.int4).unwrap();
    let e = f.db.add_symbol_at(glb, "tbl", arr, &reg(0x100), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let (part, _) = f.written(8, reg(0x104), 0x10, 0, 1);
    f.bank[part].set_symbol_entry(Some(e));
    let h = f.high(part);
    f.highs.symbol(h, &f.bank, henv!(f)).unwrap();
    assert_eq!(f.highs[h].symbol_offset(), 4);
    f.highs.finalize_datatype(h, &f.bank, &f.db, &mut f.tf).unwrap();
    let ty = f.highs.get_type(h, &f.bank, henv!(f)).unwrap();
    assert_eq!(f.tf.get(ty).metatype(), Metatype::PartialStruct);
    assert_ne!(f.highs[h].highflags() & hf::TYPE_FINALIZED, 0);
}

#[test]
fn finalizing_the_datatype_takes_the_symbols_type() {
    let mut f = fx();
    let glb = f.db.global_scope().unwrap();
    let e = f.db.add_symbol_at(glb, "g", f.int4, &reg(0x100), &Address::invalid(), &f.mgr, &f.tf).unwrap();
    let a = f.input(4, reg(0x100));
    f.bank[a].set_symbol_entry(Some(e));
    let h = f.high(a);
    f.highs.symbol(h, &f.bank, henv!(f)).unwrap();
    f.bank[a].update_type(f.unk4);
    f.highs.finalize_datatype(h, &f.bank, &f.db, &mut f.tf).unwrap();
    let env = henv!(f);
    assert_eq!(f.highs.get_type(h, &f.bank, env).unwrap(), f.int4);
    assert_ne!(f.highs[h].highflags() & hf::TYPE_FINALIZED, 0);
    // a finalized type does not change when a member's type does
    f.highs.set_varnode_type(&mut f.bank, a, f.unk4);
    let env = henv!(f);
    assert_eq!(f.highs.get_type(h, &f.bank, env).unwrap(), f.int4);
}
