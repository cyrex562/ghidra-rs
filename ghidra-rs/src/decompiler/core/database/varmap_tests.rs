//! Tests of the local-variable scope, range hints, the alias checker, map state and overrides
//! (`varmap.cc`, `override.cc`), over a hand-built symbol table and IR.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, RangeList, VarnodeData};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{IrGraph, NoBlocks, OpId, VarnodeId};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, NoRegisters};
use crate::decompiler::core::types::datatype::TypeField;
use crate::decompiler::core::types::{
    CoreTypeSet, Metatype, NoPrototypes, TypeEnvironment, TypeFactory, TypeId,
};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{ATTRIB_DELAY, ATTRIB_SPACE, ELEM_OVERRIDE, ELEM_PROTOOVERRIDE};
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::codec::{DbDecodeContext, DbEncodeContext, NoFunctions};
use super::ids::{FuncId, ScopeId};
use super::overrides::{FlowOverride, Override};
use super::symbol::category;
use super::varmap::{
    find_spacebase_input, range_hint_flags as rf, AliasChecker, GuardView, LocalLayout, MapState,
    RangeHint, RangeType,
};
use super::{Database, RestructureInput, Scope};

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const STACK: SpaceId = SpaceId(5);

fn spaces() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0)).unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    let ram = m.space(RAM).clone();
    m.insert_space(AddrSpace::space_base("stack", STACK, 8, &ram, 0, true, false)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m.add_spacebase_pointer(STACK, VarnodeData::new(REG, 0x20, 8), 8, true).unwrap();
    m
}

fn stk(off: i64) -> Address {
    Address::new(STACK, off as u64)
}

fn none() -> Address {
    Address::invalid()
}

struct Fx {
    spaces: AddrSpaceManager,
    types: TypeFactory,
    db: Database,
    glb: ScopeId,
    int1: TypeId,
    int4: TypeId,
    int8: TypeId,
    unk1: TypeId,
    unk4: TypeId,
    float4: TypeId,
    funcs: SlotMap<FuncId, ()>,
    local_range: RangeList,
    param_range: RangeList,
}

fn fx() -> Fx {
    let spaces = spaces();
    let mut types = TypeFactory::new(TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    });
    types.setup_sizes();
    types.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    db.add_range(glb, RAM, 0, u64::MAX);
    let int1 = types.get_base(1, Metatype::Int).unwrap();
    let int4 = types.get_base(4, Metatype::Int).unwrap();
    let int8 = types.get_base(8, Metatype::Int).unwrap();
    let unk1 = types.get_base(1, Metatype::Unknown).unwrap();
    let unk4 = types.get_base(4, Metatype::Unknown).unwrap();
    let float4 = types.get_base(4, Metatype::Float).unwrap();
    // locals live at the negative offsets [-0x100,-1], parameters at [0, 0x7f]
    let mut local_range = RangeList::new();
    local_range.insert_range(STACK, 0xffff_ffff_ffff_ff00, u64::MAX);
    let mut param_range = RangeList::new();
    param_range.insert_range(STACK, 0, 0x7f);
    Fx { spaces, types, db, glb, int1, int4, int8, unk1, unk4, float4, funcs: SlotMap::with_key(), local_range, param_range }
}

impl Fx {
    fn layout(&self) -> LocalLayout<'_> {
        LocalLayout {
            has_model: true,
            stack_grows_negative: true,
            local_range: &self.local_range,
            param_range: &self.param_range,
        }
    }

    /// A local scope of a new function, with its window reset to the prototype's ranges.
    fn local(&mut self) -> ScopeId {
        let fid = self.funcs.insert(());
        let scope = self.db.attach_scope(Scope::new_local(0x55, "fn", STACK, fid), Some(self.glb)).unwrap();
        let layout = LocalLayout {
            has_model: true,
            stack_grows_negative: true,
            local_range: &self.local_range,
            param_range: &self.param_range,
        };
        self.db.reset_local_window(scope, &layout).unwrap();
        scope
    }

    fn sym(&mut self, scope: ScopeId, name: &str, ct: TypeId, off: i64) -> super::SymbolId {
        let e = self.db.add_symbol_at(scope, name, ct, &stk(off), &none(), &self.spaces, &self.types).unwrap();
        self.db.entry(e).symbol()
    }

    fn entry_at(&self, scope: ScopeId, off: i64) -> Option<super::EntryId> {
        self.db.find_addr(scope, &stk(off), &none())
    }
}

fn hint(start: i64, size: i32, ty: TypeId, flags: u32, rt: RangeType, hi: i32) -> RangeHint {
    RangeHint::new(start as u64, size, start, ty, flags, rt, hi)
}

// ---------------------------------------------------------------------------------------------
// RangeHint
// ---------------------------------------------------------------------------------------------

#[test]
fn compare_orders_by_offset_size_type_flags_and_index() {
    let f = fx();
    let a = hint(-8, 4, f.int4, 0, RangeType::Fixed, -1);
    let b = hint(0, 1, f.int4, 0, RangeType::Fixed, -1);
    assert_eq!(a.compare(&b), -1); // signed offset first, so negative sorts first
    assert_eq!(b.compare(&a), 1);
    let big = hint(-8, 8, f.int4, 0, RangeType::Fixed, -1);
    assert_eq!(a.compare(&big), -1); // small sizes first
    let open = hint(-8, 4, f.int4, 0, RangeType::Open, -1);
    assert_eq!(a.compare(&open), -1);
    let end = hint(-8, 4, f.int4, 0, RangeType::Endpoint, -1);
    assert_eq!(open.compare(&end), -1);
    let flagged = hint(-8, 4, f.int4, rf::COPY_CONSTANT, RangeType::Fixed, -1);
    assert_eq!(a.compare(&flagged), -1);
    let hi = hint(-8, 4, f.int4, 0, RangeType::Fixed, 3);
    assert_eq!(a.compare(&hi), -1);
    // the data-type is not compared
    let other_type = hint(-8, 4, f.unk4, 0, RangeType::Fixed, -1);
    assert_eq!(a.compare(&other_type), 0);
}

#[test]
fn merge_same_start_keeps_the_larger_fixed_size() {
    let mut f = fx();
    let mut cur = hint(-8, 8, f.int8, 0, RangeType::Fixed, -1);
    let next = hint(-8, 4, f.int4, 0, RangeType::Fixed, -1);
    // not reconcilable (an int8 has no 4-byte component), start equal, sizes differ: larger wins
    assert!(!cur.merge(&next, &mut f.types).unwrap());
    assert_eq!((cur.size, cur.ty), (8, f.int8));

    // the other order: the smaller one is `cur`, and gives way
    let mut cur = hint(-8, 4, f.int4, 0, RangeType::Fixed, -1);
    let next = hint(-8, 8, f.int8, 0, RangeType::Fixed, -1);
    assert!(!cur.merge(&next, &mut f.types).unwrap());
    assert_eq!((cur.size, cur.ty, cur.range_type), (8, f.int8, RangeType::Fixed));
}

#[test]
fn merge_of_partial_overlap_concedes_to_unknown() {
    let mut f = fx();
    let mut cur = hint(0, 4, f.int4, 0, RangeType::Fixed, -1);
    let next = hint(2, 4, f.int4, rf::COPY_CONSTANT, RangeType::Fixed, -1);
    // [0,4) and [2,6) overlap but neither contains the other: the union is 6 bytes, which is not a
    // primitive size, so it becomes one open unknown byte
    assert!(!cur.merge(&next, &mut f.types).unwrap());
    assert_eq!((cur.size, cur.ty, cur.range_type, cur.flags, cur.highind), (1, f.unk1, RangeType::Open, 0, -1));

    // a 4-byte union is a primitive: fixed unknown
    let mut cur = hint(0, 2, f.int4, 0, RangeType::Fixed, -1);
    let next = hint(1, 3, f.int4, 0, RangeType::Fixed, -1);
    cur.merge(&next, &mut f.types).unwrap();
    assert_eq!((cur.size, cur.ty, cur.range_type), (4, f.unk4, RangeType::Fixed));
}

#[test]
fn merge_of_locked_hints() {
    let mut f = fx();
    // two locked, unreconcilable types are an error
    let mut cur = hint(0, 8, f.int8, rf::TYPELOCK, RangeType::Fixed, -1);
    let next = hint(0, 4, f.int4, rf::TYPELOCK, RangeType::Fixed, -1);
    let err = cur.merge(&next, &mut f.types).unwrap_err();
    assert!(err.to_string().contains("Overlapping forced variable types"));

    // a locked hint discards an unlocked one that starts later
    let mut cur = hint(0, 8, f.int8, rf::TYPELOCK, RangeType::Fixed, -1);
    let before = cur;
    let next = hint(4, 4, f.int4, 0, RangeType::Fixed, -1);
    assert!(!cur.merge(&next, &mut f.types).unwrap());
    assert_eq!(cur, before);

    // and wins over an unlocked one at the same start
    let mut cur = hint(0, 4, f.int4, 0, RangeType::Fixed, -1);
    let next = hint(0, 4, f.unk4, rf::TYPELOCK, RangeType::Fixed, -1);
    cur.merge(&next, &mut f.types).unwrap();
    assert!(cur.is_type_lock());
    assert_eq!(cur.ty, f.unk4);
}

#[test]
fn attempt_join_extends_arrays_in_step() {
    let f = fx();
    let types = &f.types;
    let mut arr = hint(0, 4, f.int4, 0, RangeType::Open, 3);
    // the element at index 2 is within the known bound: absorbed
    assert!(arr.attempt_join(&mut hint(8, 4, f.int4, 0, RangeType::Fixed, -1), types).unwrap());
    assert_eq!(arr.range_type, RangeType::Open);
    // index 5 is beyond highind 3
    let mut arr = hint(0, 4, f.int4, 0, RangeType::Open, 3);
    assert!(!arr.attempt_join(&mut hint(20, 4, f.int4, 0, RangeType::Fixed, -1), types).unwrap());
    // not on the element step
    assert!(!arr.attempt_join(&mut hint(6, 4, f.int4, 0, RangeType::Fixed, -1), types).unwrap());
    // a different element size
    assert!(!arr.attempt_join(&mut hint(8, 8, f.int8, 0, RangeType::Fixed, -1), types).unwrap());
    // a locked data-type is not absorbed, and neither is an endpoint
    assert!(!arr.attempt_join(&mut hint(8, 4, f.int4, rf::TYPELOCK, RangeType::Fixed, -1), types).unwrap());
    assert!(!arr.attempt_join(&mut hint(8, 4, f.int4, 0, RangeType::Endpoint, -2), types).unwrap());
    // a fixed hint cannot absorb
    let mut fixed = hint(0, 4, f.int4, 0, RangeType::Fixed, -1);
    assert!(!fixed.attempt_join(&mut hint(4, 4, f.int4, 0, RangeType::Fixed, -1), types).unwrap());
    // an unknown element type takes the type of the one joined
    let mut arr = hint(0, 4, f.unk4, 0, RangeType::Open, 3);
    assert!(arr.attempt_join(&mut hint(4, 4, f.int4, 0, RangeType::Fixed, -1), types).unwrap());
    assert_eq!(arr.ty, f.int4);
    // but two different known types are not joined
    let mut arr = hint(0, 4, f.int4, 0, RangeType::Open, 3);
    let mut float4 = hint(4, 4, f.float4, 0, RangeType::Fixed, -1);
    assert!(!arr.attempt_join(&mut float4, types).unwrap());
}

#[test]
fn a_constant_copy_is_absorbed_into_a_primitive_array() {
    let f = fx();
    let mut arr = hint(0, 4, f.int4, 0, RangeType::Open, -1);
    let mut konst = hint(0, 8, f.unk4, rf::COPY_CONSTANT, RangeType::Fixed, -1);
    assert!(arr.is_const_absorbable(&konst, &f.types));
    assert!(arr.attempt_join(&mut konst, &f.types).unwrap());
    // the constant is wider than one element: the index bound grows to cover it
    assert_eq!(arr.highind, 2);
    // a locked constant, a smaller one, or one that starts past the end is not absorbed
    assert!(!arr.is_const_absorbable(&hint(0, 8, f.unk4, rf::COPY_CONSTANT | rf::TYPELOCK, RangeType::Fixed, -1), &f.types));
    assert!(!arr.is_const_absorbable(&hint(0, 2, f.unk4, rf::COPY_CONSTANT, RangeType::Fixed, -1), &f.types));
    let fresh = hint(0, 4, f.int4, 0, RangeType::Open, -1);
    assert!(!fresh.is_const_absorbable(&hint(8, 4, f.unk4, rf::COPY_CONSTANT, RangeType::Fixed, -1), &f.types));
    assert!(!fresh.is_const_absorbable(&hint(0, 4, f.unk4, 0, RangeType::Fixed, -1), &f.types));
}

// ---------------------------------------------------------------------------------------------
// MapState
// ---------------------------------------------------------------------------------------------

fn local_state(f: &Fx) -> MapState {
    MapState::new(STACK, &f.local_range, &f.param_range, f.unk1)
}

#[test]
fn map_state_drops_hints_outside_the_range_and_defaults_the_type() {
    let f = fx();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, 0xffff_ffff_ffff_fff0, Some(f.int4), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, 0x10, Some(f.int4), 0, RangeType::Fixed, -1); // parameter area
    st.add_range(&f.spaces, &f.types, 0x1000, Some(f.int4), 0, RangeType::Fixed, -1); // unowned
    st.add_range(&f.spaces, &f.types, 0xffff_ffff_ffff_fff8, None, 0, RangeType::Fixed, -1);
    assert_eq!(st.hints().len(), 2);
    assert_eq!(st.hints()[0].size, 4);
    assert_eq!(st.hints()[0].sstart, -16);
    assert_eq!((st.hints()[1].ty, st.hints()[1].size), (f.unk1, 1)); // the default type
}

#[test]
fn map_state_sorts_adds_the_endpoint_and_reconciles_types() {
    let mut f = fx();
    let mut st = local_state(&f);
    assert!(!st.initialize(&f.spaces, &f.types)); // nothing collected
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int4), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, (-0x20i64) as u64, Some(f.int8), 0, RangeType::Fixed, -1);
    // two hints at the same place, one more specific than the other
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.unk4), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int4), 0, RangeType::Fixed, -1);
    assert!(st.initialize(&f.spaces, &f.types));
    // sorted by signed offset; the duplicate hints at -8 merged into one with the more specific type
    let mut seen = Vec::new();
    seen.push(*st.next());
    while st.get_next() {
        seen.push(*st.next());
    }
    assert_eq!(seen.len(), 3);
    assert_eq!((seen[0].sstart, seen[0].size, seen[0].ty), (-0x20, 8, f.int8));
    assert_eq!((seen[1].sstart, seen[1].size), (-8, 4));
    assert_eq!(f.types.type_order(seen[1].ty, f.unk4) <= 0, true);
    assert_eq!(f.types.get(seen[1].ty).metatype(), Metatype::Int);
    // the endpoint sits one past the end of the last local range
    assert_eq!((seen[2].start, seen[2].range_type, seen[2].highind), (0, RangeType::Endpoint, -2));
    let _ = &mut f;
}

#[test]
fn map_state_reads_the_symbols_of_the_scope() {
    let mut f = fx();
    let sc = f.local();
    let a = f.sym(sc, "locked", f.int8, -0x10);
    f.db.set_attribute(a, vf::TYPELOCK, &f.types);
    f.sym(sc, "plain", f.int4, -0x20);
    let mut st = local_state(&f);
    st.gather_symbols(&f.db, &f.spaces, &f.types, f.db.scope(sc).entry_map(STACK.index()));
    assert_eq!(st.hints().len(), 2);
    let locked: Vec<bool> = st.hints().iter().map(|h| h.is_type_lock()).collect();
    assert_eq!(locked.iter().filter(|&&l| l).count(), 1);
    assert!(st.hints().iter().all(|h| h.range_type == RangeType::Fixed));
}

struct Guard {
    valid: bool,
    step: i32,
    min: u64,
    max: u64,
    locked: bool,
    ptr: TypeId,
    size: i32,
}

impl GuardView for Guard {
    fn is_valid(&self, _opc: OpCode) -> bool {
        self.valid
    }
    fn step(&self) -> i32 {
        self.step
    }
    fn minimum(&self) -> u64 {
        self.min
    }
    fn maximum(&self) -> u64 {
        self.max
    }
    fn is_range_locked(&self) -> bool {
        self.locked
    }
    fn pointer_type(&self) -> TypeId {
        self.ptr
    }
    fn accessed_size(&self, _opc: OpCode) -> i32 {
        self.size
    }
}

#[test]
fn guards_become_open_hints() {
    let mut f = fx();
    let ptr4 = f.types.get_type_pointer(8, f.int4, 1).unwrap();
    let min = (-0x40i64) as u64;
    let g = |step, size, locked, max_off: i64, ptr| Guard {
        valid: true,
        step,
        min,
        max: max_off as u64,
        locked,
        ptr,
        size,
    };
    let mut st = local_state(&f);
    // locked to [-0x40, -0x21]: 32 bytes of 4-byte elements is 8 items, so the last index is 7
    st.add_guard(&f.spaces, &mut f.types, &g(4, 4, true, -0x21, ptr4), OpCode::CpuiLoad).unwrap();
    assert_eq!(st.hints().len(), 1);
    let h = st.hints()[0];
    assert_eq!((h.sstart, h.size, h.ty, h.range_type, h.highind), (-0x40, 4, f.int4, RangeType::Open, 7));
    // an unlocked range assumes four items
    st.add_guard(&f.spaces, &mut f.types, &g(4, 4, false, 0, ptr4), OpCode::CpuiStore).unwrap();
    assert_eq!(st.hints()[1].highind, 3);
    // an access wider than the step, no sign of an array, or an invalid guard: nothing
    st.add_guard(&f.spaces, &mut f.types, &g(4, 8, true, -0x21, ptr4), OpCode::CpuiLoad).unwrap();
    st.add_guard(&f.spaces, &mut f.types, &g(0, 4, true, -0x21, ptr4), OpCode::CpuiLoad).unwrap();
    let mut bad = g(4, 4, true, -0x21, ptr4);
    bad.valid = false;
    st.add_guard(&f.spaces, &mut f.types, &bad, OpCode::CpuiLoad).unwrap();
    assert_eq!(st.hints().len(), 2);
    // a narrower access that divides the step makes an array of the access size, with an unknown type
    st.add_guard(&f.spaces, &mut f.types, &g(4, 2, false, 0, ptr4), OpCode::CpuiLoad).unwrap();
    let h = st.hints()[2];
    assert_eq!((h.size, f.types.get(h.ty).metatype()), (2, Metatype::Unknown));
    // a step that is not a primitive size is not manufactured
    st.add_guard(&f.spaces, &mut f.types, &g(12, 12, false, 0, ptr4), OpCode::CpuiLoad).unwrap();
    assert_eq!(st.hints().len(), 3);
}

// ---------------------------------------------------------------------------------------------
// The local scope
// ---------------------------------------------------------------------------------------------

#[test]
fn a_local_scope_maps_the_prototype_ranges() {
    let mut f = fx();
    let sc = f.local();
    let l = f.db.local_scope(sc).unwrap();
    assert_eq!(l.space(), STACK);
    assert!(!l.has_overlap_problems());
    assert!(l.stack_grows_negative());
    assert!(f.db.scope(sc).function().is_some());
    assert!(!f.db.scope(sc).is_global());
    let ranges: Vec<_> = f.db.scope(sc).range_tree().iter().map(|r| (r.first, r.last)).collect();
    assert_eq!(ranges, vec![(0, 0x7f), (0xffff_ffff_ffff_ff00, u64::MAX)]);
    // a locked range is not replaced
    f.db.local_scope_mut(sc).unwrap().set_range_locked(true);
    let mut other = RangeList::new();
    other.insert_range(STACK, 0xffff_ffff_ffff_fe00, u64::MAX);
    let layout = LocalLayout { has_model: true, stack_grows_negative: false, local_range: &other, param_range: &f.param_range };
    f.db.reset_local_window(sc, &layout).unwrap();
    assert_eq!(f.db.scope(sc).range_tree().num_ranges(), 2);
    assert!(!f.db.local_scope(sc).unwrap().stack_grows_negative());
    // other scopes are not local scopes
    assert!(f.db.local_scope(f.glb).is_none());
    assert!(f.db.reset_local_window(f.glb, &layout).is_err());
}

#[test]
fn mark_not_mapped_removes_symbols_and_range() {
    let mut f = fx();
    let sc = f.local();
    f.sym(sc, "tmp", f.int4, -0x20);
    let locked = f.sym(sc, "keep", f.int4, -0x40);
    f.db.set_attribute(locked, vf::TYPELOCK, &f.types);
    // a symbol under the range is removed, and the range leaves the scope
    assert_eq!(f.db.mark_not_mapped(sc, STACK, (-0x20i64) as u64, 4, false, &f.spaces).unwrap(), None);
    assert!(f.entry_at(sc, -0x20).is_none());
    assert!(!f.db.scope(sc).range_tree().in_range(&stk(-0x20), 1));
    assert!(f.db.scope(sc).range_tree().in_range(&stk(-0x1c), 1));
    // a type-locked symbol stays, with a warning, and the range stays
    let w = f.db.mark_not_mapped(sc, STACK, (-0x40i64) as u64, 4, false, &f.spaces).unwrap();
    assert_eq!(w.as_deref(), Some("Variable defined which should be unmapped: keep"));
    assert!(f.entry_at(sc, -0x40).is_some());
    assert!(f.db.scope(sc).range_tree().in_range(&stk(-0x40), 1));
    // another space is ignored
    assert_eq!(f.db.mark_not_mapped(sc, RAM, 0, 4, false, &f.spaces).unwrap(), None);
    // an overflowing range is cut at the end of the space
    f.db.mark_not_mapped(sc, STACK, 0xffff_ffff_ffff_fffe, 8, false, &f.spaces).unwrap();
    assert!(!f.db.scope(sc).range_tree().in_range(&stk(-1), 1));
    assert!(f.db.mark_not_mapped(f.glb, STACK, 0, 4, false, &f.spaces).is_err());
}

#[test]
fn parameter_marks_track_the_window_and_unaliased_test() {
    let mut f = fx();
    let sc = f.local();
    let layout = LocalLayout {
        has_model: true,
        stack_grows_negative: true,
        local_range: &f.local_range,
        param_range: &f.param_range,
    };
    let mut ir = IrGraph::new(UNIQ, 0x1000);
    let mk = |ir: &mut IrGraph, off: i64| ir.vbank.create(4, stk(off), f.int4, &f.spaces);
    let (near, far, other) = (mk(&mut ir, 0x10), mk(&mut ir, 0x60), ir.vbank.create(4, Address::new(REG, 0), f.int4, &f.spaces));
    // with no outgoing parameters recorded every stack varnode is unaliased
    assert!(f.db.is_unmapped_unaliased(sc, &ir.vbank[near]).unwrap());
    assert!(!f.db.is_unmapped_unaliased(sc, &ir.vbank[other]).unwrap());
    assert!(f.db.is_unaffected_storage(sc, &ir.vbank[near]).unwrap());
    assert!(!f.db.is_unaffected_storage(sc, &ir.vbank[other]).unwrap());
    f.db.mark_not_mapped(sc, STACK, 0x40, 8, true, &f.spaces).unwrap();
    f.db.mark_not_mapped(sc, STACK, 0x50, 4, true, &f.spaces).unwrap();
    let l = f.db.local_scope(sc).unwrap();
    assert_eq!((l.min_param_offset(), l.max_param_offset()), (0x40, 0x53));
    assert!(f.db.is_unmapped_unaliased(sc, &ir.vbank[near]).unwrap()); // below the parameters
    assert!(f.db.is_unmapped_unaliased(sc, &ir.vbank[far]).unwrap()); // above
    let mid = mk(&mut ir, 0x48);
    assert!(!f.db.is_unmapped_unaliased(sc, &ir.vbank[mid]).unwrap());
    // resetting the window clears the marks
    f.db.reset_local_window(sc, &layout).unwrap();
    let l = f.db.local_scope(sc).unwrap();
    assert!(l.max_param_offset() < l.min_param_offset());
    assert!(f.db.scope(sc).range_tree().in_range(&stk(0x40), 8));
}

#[test]
fn variable_names_for_stack_storage() {
    let mut f = fx();
    let sc = f.local();
    let regs = NoRegisters;
    let name = |f: &Fx, addr: Address, flags: u32| {
        let env = super::NameEnv { spaces: &f.spaces, regs: &regs, types: &f.types };
        let mut idx = 0;
        f.db.build_variable_name(sc, &addr, &none(), Some(f.int4), &mut idx, flags, &env).unwrap()
    };
    // a local at a negative offset, as the stack grows down
    assert_eq!(name(&f, stk(-8), vf::ADDRTIED), "iStack_8");
    // a name already taken is made unique
    f.sym(sc, "iStack_8", f.int4, -0x80);
    assert_eq!(name(&f, stk(-8), vf::ADDRTIED), "iStack_8_00");
    // space the caller allocated (a non-negative offset on a down-growing stack) gets an X, if the
    // prototype lets locals live there
    let mut wide = f.local_range.clone();
    wide.insert_range(STACK, 0, 0xff);
    f.db.set_local_range(sc, &wide).unwrap();
    assert_eq!(name(&f, stk(0x10), vf::ADDRTIED), "iStackX_10");
    // persistent or not address-tied storage, or storage outside the local range, is named as usual
    assert_ne!(name(&f, stk(-8), vf::ADDRTIED | vf::PERSIST), "iStack_8");
    assert_ne!(name(&f, stk(-0x400), vf::ADDRTIED), "iStack_400");
    // a global scope does not use the local naming
    let env = super::NameEnv { spaces: &f.spaces, regs: &regs, types: &f.types };
    let mut idx = 0;
    let g = f.db.build_variable_name(f.glb, &stk(-8), &none(), Some(f.int4), &mut idx, vf::ADDRTIED, &env).unwrap();
    assert_ne!(g, "iStack_8");
}

#[test]
fn variable_names_mark_unusual_stack_regions() {
    let mut f = fx();
    let sc = f.local();
    let mut lr = RangeList::new();
    lr.insert_range(STACK, 0, 0xff);
    let layout = LocalLayout { has_model: true, stack_grows_negative: false, local_range: &lr, param_range: &f.param_range };
    f.db.reset_local_window(sc, &layout).unwrap();
    f.db.mark_not_mapped(sc, STACK, 0x20, 4, true, &f.spaces).unwrap();
    let regs = NoRegisters;
    let env = super::NameEnv { spaces: &f.spaces, regs: &regs, types: &f.types };
    let mut idx = 0;
    let n = f.db.build_variable_name(sc, &stk(0x80), &none(), Some(f.int4), &mut idx, vf::ADDRTIED, &env).unwrap();
    assert_eq!(n, "iStackY_80"); // positive, beyond the stack parameters
    let n = f.db.build_variable_name(sc, &stk(0x10), &none(), Some(f.int4), &mut idx, vf::ADDRTIED, &env).unwrap();
    assert_eq!(n, "iStack_10");
    f.db.set_local_range(sc, &RangeList::new()).unwrap();
    let n = f.db.build_variable_name(sc, &stk(0x10), &none(), Some(f.int4), &mut idx, vf::ADDRTIED, &env).unwrap();
    assert_ne!(n, "iStack_10");
}

#[test]
fn name_locked_symbols_become_recommendations() {
    let mut f = fx();
    let sc = f.local();
    // name locked only: becomes a recommendation and is removed
    let a = f.sym(sc, "counter", f.int4, -8);
    f.db.set_attribute(a, vf::NAMELOCK, &f.types);
    let a_id = f.db.symbol(a).id();
    // name and type locked: stays
    let b = f.sym(sc, "buffer", f.int8, -0x20);
    f.db.set_attribute(b, vf::NAMELOCK | vf::TYPELOCK, &f.types);
    // unlocked: stays until restructured away
    f.sym(sc, "other", f.int4, -0x30);
    // name locked with a use point: keeps the first use address; the symbol goes
    let c = f.db.add_symbol_at(sc, "scoped", f.int4, &stk(-0x40), &Address::new(RAM, 0x1000), &f.spaces, &f.types).unwrap();
    let c = f.db.entry(c).symbol();
    f.db.set_attribute(c, vf::NAMELOCK, &f.types);
    // a dynamic symbol
    let d = f.db.add_dynamic_symbol(sc, "dyn", f.int4, &Address::new(RAM, 0x2000), 0xabc, &f.types).unwrap();
    f.db.set_attribute(d, vf::NAMELOCK, &f.types);
    // a `this` pointer to a structure keeps its data-type
    let st = f.types.get_type_struct("Cls").unwrap();
    f.types.set_fields_struct(vec![TypeField::new(0, 0, "a", f.int4)], vec![], st, 4, 4, 0).unwrap();
    let ptr = f.types.get_type_pointer(8, st, 1).unwrap();
    let t = f.sym(sc, "this", ptr, -0x50);
    f.db.set_attribute(t, vf::NAMELOCK, &f.types);
    f.db.set_this_pointer(t, true);

    f.db.collect_name_recs(sc, &f.types).unwrap();
    let l = f.db.local_scope(sc).unwrap();
    let names: Vec<(&str, i64, i32)> =
        l.name_recommendations().iter().map(|r| (r.name(), r.addr().offset as i64, r.size())).collect();
    assert_eq!(names.len(), 3);
    assert!(names.contains(&("counter", -8, 4)));
    assert!(names.contains(&("this", -0x50, 8)));
    let scoped = l.name_recommendations().iter().find(|r| r.name() == "scoped").unwrap();
    assert_eq!(*scoped.use_addr(), Address::new(RAM, 0x1000));
    let counter = l.name_recommendations().iter().find(|r| r.name() == "counter").unwrap();
    assert!(counter.use_addr().is_invalid());
    assert_eq!(counter.symbol_id(), a_id);
    assert_eq!(l.dynamic_recommendations().len(), 1);
    assert_eq!(l.dynamic_recommendations()[0].name(), "dyn");
    assert_eq!(l.dynamic_recommendations()[0].hash(), 0xabc);
    assert_eq!(*l.dynamic_recommendations()[0].address(), Address::new(RAM, 0x2000));
    assert!(l.has_type_recommendations());
    assert_eq!(l.type_recommendations().len(), 1);
    assert_eq!(l.type_recommendations()[0].data_type(), ptr);
    assert_eq!(l.type_recommendations()[0].address().offset as i64, -0x50);
    // the symbols that became recommendations are gone; the others stay
    assert!(f.entry_at(sc, -8).is_none());
    assert!(f.entry_at(sc, -0x40).is_none());
    assert!(f.entry_at(sc, -0x50).is_none());
    assert!(f.entry_at(sc, -0x20).is_some());
    assert!(f.entry_at(sc, -0x30).is_some());
    assert_eq!(f.db.find_by_name(sc, "dyn").len(), 0);
    // collecting again starts over
    f.db.collect_name_recs(sc, &f.types).unwrap();
    assert!(f.db.local_scope(sc).unwrap().name_recommendations().is_empty());
    assert!(f.db.local_scope(sc).unwrap().dynamic_recommendations().is_empty());
}

#[test]
fn type_recommendations_accumulate() {
    let mut f = fx();
    let sc = f.local();
    assert!(!f.db.local_scope(sc).unwrap().has_type_recommendations());
    f.db.add_type_recommendation(sc, stk(8), f.int8).unwrap();
    assert!(f.db.local_scope(sc).unwrap().has_type_recommendations());
    assert!(f.db.add_type_recommendation(f.glb, stk(8), f.int8).is_err());
}

#[test]
fn remapping_a_symbol_replaces_its_mapping() {
    let mut f = fx();
    let sc = f.local();
    let sym = f.sym(sc, "x", f.int4, -8);
    let e0 = f.entry_at(sc, -8).unwrap();
    // the same mapping is returned as is
    assert_eq!(f.db.remap_symbol(sc, sym, &stk(-8), &none(), &f.spaces, &f.types).unwrap(), e0);
    // a new address, with a use point
    let up = Address::new(RAM, 0x4000);
    let e1 = f.db.remap_symbol(sc, sym, &stk(-0x18), &up, &f.spaces, &f.types).unwrap();
    assert_ne!(e1, e0);
    assert!(f.entry_at(sc, -8).is_none());
    assert_eq!(f.db.entry(e1).first_use_address(), up);
    assert_eq!(f.db.entry(e1).size(), 4);
    assert_eq!(f.db.symbol(sym).entries().len(), 1);
    // asking again for the same address and use point is a no-op
    assert_eq!(f.db.remap_symbol(sc, sym, &stk(-0x18), &up, &f.spaces, &f.types).unwrap(), e1);
    // dynamic
    let e2 = f.db.remap_symbol_dynamic(sc, sym, 0x77, &up, &f.types).unwrap();
    assert!(f.db.entry(e2).is_dynamic());
    assert_eq!(f.db.entry(e2).hash(), 0x77);
    assert!(f.entry_at(sc, -0x18).is_none());
    assert_eq!(f.db.remap_symbol_dynamic(sc, sym, 0x77, &up, &f.types).unwrap(), e2);
    let e3 = f.db.remap_symbol_dynamic(sc, sym, 0x78, &up, &f.types).unwrap();
    assert_ne!(e3, e2);
    // and back to an address
    let e4 = f.db.remap_symbol(sc, sym, &stk(-0x28), &none(), &f.spaces, &f.types).unwrap();
    assert!(!f.db.entry(e4).is_dynamic());
    assert_eq!(f.db.symbol(sym).entries().len(), 1);
}

fn run_restructure(f: &mut Fx, sc: ScopeId, st: &mut MapState) -> bool {
    f.db.restructure(sc, st, &f.spaces, &mut f.types).unwrap()
}

#[test]
fn restructure_makes_symbols_from_hints() {
    let mut f = fx();
    let sc = f.local();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, (-0x20i64) as u64, Some(f.int8), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int4), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, (-0x30i64) as u64, Some(f.int1), 0, RangeType::Fixed, -1);
    assert!(!run_restructure(&mut f, sc, &mut st));
    let e = f.entry_at(sc, -0x20).unwrap();
    assert_eq!((f.db.entry(e).size(), f.db.symbol(f.db.entry(e).symbol()).type_id()), (8, f.int8));
    let e = f.entry_at(sc, -8).unwrap();
    assert_eq!(f.db.entry(e).size(), 4);
    let e = f.entry_at(sc, -0x30).unwrap();
    assert_eq!(f.db.entry(e).size(), 1);
    assert_eq!(f.db.scope(sc).symbols().count(), 3);
    // the symbols are unnamed
    assert!(f.db.scope(sc).symbols().all(|s| f.db.symbol(s).is_name_undefined()));
}

#[test]
fn restructure_merges_overlapping_hints() {
    let mut f = fx();
    let sc = f.local();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int4), 0, RangeType::Fixed, -1);
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int8), 0, RangeType::Fixed, -1);
    run_restructure(&mut f, sc, &mut st);
    assert_eq!(f.db.scope(sc).symbols().count(), 1);
    let e = f.entry_at(sc, -8).unwrap();
    assert_eq!(f.db.entry(e).size(), 8);
    assert_eq!(f.db.symbol(f.db.entry(e).symbol()).type_id(), f.int8);
}

#[test]
fn restructure_closes_an_open_hint_at_the_next_one_and_makes_an_array() {
    let mut f = fx();
    let sc = f.local();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, (-0x20i64) as u64, Some(f.int4), 0, RangeType::Open, -1);
    st.add_range(&f.spaces, &f.types, (-8i64) as u64, Some(f.int8), 0, RangeType::Fixed, -1);
    run_restructure(&mut f, sc, &mut st);
    let e = f.entry_at(sc, -0x20).unwrap();
    // the open array stops where the next variable starts: 0x18 bytes of 4-byte elements
    assert_eq!(f.db.entry(e).size(), 0x18);
    let t = f.db.symbol(f.db.entry(e).symbol()).type_id();
    assert_eq!(f.types.get(t).metatype(), Metatype::Array);
    assert_eq!(f.types.get(t).as_array().unwrap().arraysize, 6);
    assert!(f.entry_at(sc, -8).is_some());
}

#[test]
fn restructure_does_not_overlap_existing_symbols() {
    let mut f = fx();
    let sc = f.local();
    let locked = f.sym(sc, "pinned", f.int4, -0x10);
    f.db.set_attribute(locked, vf::TYPELOCK, &f.types);
    let mut st = local_state(&f);
    // an 8-byte hint that runs into the locked symbol is cut back, or dropped if it cannot be
    st.add_range(&f.spaces, &f.types, (-0x18i64) as u64, Some(f.unk1), 0, RangeType::Open, -1);
    st.add_range(&f.spaces, &f.types, (-0x10i64) as u64, Some(f.int4), rf::TYPELOCK, RangeType::Fixed, -1);
    run_restructure(&mut f, sc, &mut st);
    let e = f.entry_at(sc, -0x18).unwrap();
    assert_eq!(f.db.entry(e).size(), 8);
    assert!(f.db.symbol(f.db.entry(e).symbol()).is_name_undefined());
    assert_eq!(f.db.symbol(f.db.entry(f.entry_at(sc, -0x10).unwrap()).symbol()).name(), "pinned");
}

#[test]
fn restructure_with_no_hints_does_nothing() {
    let mut f = fx();
    let sc = f.local();
    let mut st = local_state(&f);
    assert!(!run_restructure(&mut f, sc, &mut st));
    assert_eq!(f.db.scope(sc).symbols().count(), 0);
}

#[test]
fn mark_unaliased_flags_symbols_before_the_first_alias() {
    let mut f = fx();
    let sc = f.local();
    let s1 = f.sym(sc, "a", f.int4, -0x40);
    let s2 = f.sym(sc, "b", f.int4, -0x20);
    let s3 = f.sym(sc, "c", f.int4, -0x10);
    let alias = [(-0x20i64) as u64];
    f.db.mark_unaliased(sc, &alias, 0, &f.types).unwrap();
    let flag = |f: &Fx, s| f.db.symbol(s).flags() & vf::NOLOCALALIAS != 0;
    assert!(flag(&f, s1)); // below the alias: unaliased
    assert!(!flag(&f, s2)); // at the alias
    assert!(!flag(&f, s3)); // above it
    // a locked data-type blocks the alias at level 3
    let mut g = fx();
    let sc = g.local();
    g.sym(sc, "a", g.int4, -0x40);
    let b = g.sym(sc, "b", g.int4, -0x20);
    let c = g.sym(sc, "c", g.int4, -0x10);
    g.db.set_attribute(b, vf::TYPELOCK, &g.types);
    g.db.mark_unaliased(sc, &alias, 3, &g.types).unwrap();
    assert_eq!(g.db.symbol(b).flags() & vf::NOLOCALALIAS, 0);
    assert!(g.db.symbol(c).flags() & vf::NOLOCALALIAS != 0);
    // with no aliases at all everything is unaliased
    let mut h = fx();
    let sc = h.local();
    let a = h.sym(sc, "a", h.int4, -0x10);
    h.db.mark_unaliased(sc, &[], 0, &h.types).unwrap();
    assert!(h.db.symbol(a).flags() & vf::NOLOCALALIAS != 0);
}

// ---- IR-backed analyses -----------------------------------------------------------------------

struct Ir {
    g: IrGraph,
}

impl Ir {
    fn new() -> Self {
        Ir { g: IrGraph::new(UNIQ, 0x1000) }
    }
    fn input(&mut self, f: &Fx, addr: Address, size: i32) -> VarnodeId {
        let v = self.g.vbank.create(size, addr, f.int4, &f.spaces);
        let IrGraph { vbank, obank } = &mut self.g;
        vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap()
    }
    fn konst(&mut self, f: &mut Fx, size: i32, val: u64) -> VarnodeId {
        self.g.new_constant(size, val, &mut f.types, &f.spaces).unwrap()
    }
    /// A live op writing `out` (or a new temporary) from `ins`.
    fn op(
        &mut self,
        f: &mut Fx,
        code: OpCode,
        pc: u64,
        ins: &[VarnodeId],
        out: Option<(Address, i32)>,
    ) -> (OpId, Option<VarnodeId>) {
        let op = self.g.new_op(ins.len(), Address::new(RAM, pc));
        self.g.op_set_opcode(op, code);
        for (i, &v) in ins.iter().enumerate() {
            self.g.op_set_input(op, v, i, &mut f.types, &f.spaces).unwrap();
        }
        let o = out.map(|(a, s)| {
            let v = self.g.vbank.create(s, a, f.int4, &f.spaces);
            self.g.op_set_output(op, v, &f.spaces).unwrap()
        });
        self.g.obank.mark_alive(op).unwrap();
        (op, o)
    }
}

#[test]
fn alias_checker_finds_pointers_into_the_stack() {
    let mut f = fx();
    let mut ir = Ir::new();
    let sp = ir.input(&f, Address::new(REG, 0x20), 8);
    let m20 = ir.konst(&mut f, 8, (-0x20i64) as u64);
    let m10 = ir.konst(&mut f, 8, (-0x10i64) as u64);
    // t1 = sp + -0x20 ; t2 = t1 + -0x10 (not a final sum) ; STORE through t2 ; t3 = sp - -0x10 used by a COPY
    let (_, t1) = ir.op(&mut f, OpCode::CpuiIntAdd, 0x100, &[sp, m20], Some((Address::new(UNIQ, 0x2000), 8)));
    let (_, t2) = ir.op(&mut f, OpCode::CpuiIntAdd, 0x104, &[t1.unwrap(), m10], Some((Address::new(UNIQ, 0x2008), 8)));
    let data = ir.input(&f, Address::new(REG, 0), 4);
    ir.op(&mut f, OpCode::CpuiStore, 0x108, &[data, t2.unwrap(), data], None);
    let ops = ir.g.obank.view(NoBlocks);

    let bases = AliasChecker::gather_additive_base(&ir.g.vbank, &ops, sp);
    assert_eq!(bases.iter().map(|b| b.base).collect::<Vec<_>>(), vec![t2.unwrap()]);
    assert!(bases[0].index.is_none());
    assert_eq!(AliasChecker::gather_offset(&ir.g.vbank, &ops, t2.unwrap()), (-0x30i64) as u64);
    assert_eq!(AliasChecker::gather_offset(&ir.g.vbank, &ops, t1.unwrap()), (-0x20i64) as u64);
    assert_eq!(AliasChecker::gather_offset(&ir.g.vbank, &ops, m10), (-0x10i64) as u64);
    assert_eq!(AliasChecker::gather_offset(&ir.g.vbank, &ops, data), 0);

    let sb = find_spacebase_input(&ir.g.vbank, &f.spaces, STACK).unwrap();
    assert_eq!(sb, Some(sp));
    assert_eq!(find_spacebase_input(&ir.g.vbank, &f.spaces, RAM).is_err(), true);

    // the stack grows down: everything from the lowest alias up may be aliased
    let layout = f.layout();
    let mut chk = AliasChecker::new();
    chk.gather(&f.spaces, STACK, sb, &layout, true, &ir.g.vbank, &ops);
    assert!(chk.alias().is_empty()); // deferred
    let below = ir.g.vbank.create(4, stk(-0x40), f.int4, &f.spaces);
    let above = ir.g.vbank.create(4, stk(-0x20), f.int4, &f.spaces);
    let ops = ir.g.obank.view(NoBlocks);
    assert!(!chk.has_local_alias(&ir.g.vbank, &ops, below));
    assert!(chk.has_local_alias(&ir.g.vbank, &ops, above));
    assert_eq!(chk.alias(), &[(-0x30i64) as u64]);
    assert_eq!(chk.add_base().len(), 1);
    // a varnode in another space is never aliased
    assert!(!chk.has_local_alias(&ir.g.vbank, &ops, data));
}

#[test]
fn additive_base_tracks_the_index_and_copies() {
    let mut f = fx();
    let mut ir = Ir::new();
    let sp = ir.input(&f, Address::new(REG, 0x20), 8);
    let idx = ir.input(&f, Address::new(REG, 0), 8);
    let m8 = ir.konst(&mut f, 8, (-8i64) as u64);
    // t1 = sp + -8 ; t2 = t1 + idx ; t3 = COPY t2 ; and sp read by an INT_SUB as the subtrahend
    let (_, t1) = ir.op(&mut f, OpCode::CpuiIntAdd, 0x100, &[sp, m8], Some((Address::new(UNIQ, 0x2000), 8)));
    let (_, t2) = ir.op(&mut f, OpCode::CpuiIntAdd, 0x104, &[t1.unwrap(), idx], Some((Address::new(UNIQ, 0x2008), 8)));
    let (_, t3) = ir.op(&mut f, OpCode::CpuiCopy, 0x108, &[t2.unwrap()], Some((Address::new(UNIQ, 0x2010), 8)));
    let other = ir.input(&f, Address::new(REG, 8), 8);
    let (_, _) = ir.op(&mut f, OpCode::CpuiIntSub, 0x10c, &[other, sp], Some((Address::new(UNIQ, 0x2018), 8)));
    let ops = ir.g.obank.view(NoBlocks);
    let bases = AliasChecker::gather_additive_base(&ir.g.vbank, &ops, sp);
    // sp itself is a non-additive use (subtracted); t2 is (COPY); t3 is not read
    let got: Vec<(VarnodeId, Option<VarnodeId>)> = bases.iter().map(|b| (b.base, b.index)).collect();
    assert_eq!(got, vec![(sp, None), (t2.unwrap(), Some(idx))]);
    let _ = t3;
}

fn stack_ir(f: &mut Fx) -> (Ir, VarnodeId) {
    // STACK[-8:4] = COPY #5 ; t = sp + -0x20 ; t2 = COPY t   (so t is a pointer into the stack)
    let mut ir = Ir::new();
    let sp = ir.input(f, Address::new(REG, 0x20), 8);
    let c5 = ir.konst(f, 4, 5);
    ir.op(f, OpCode::CpuiCopy, 0x100, &[c5], Some((stk(-8), 4)));
    let m20 = ir.konst(f, 8, (-0x20i64) as u64);
    let (_, t) = ir.op(f, OpCode::CpuiIntAdd, 0x104, &[sp, m20], Some((Address::new(UNIQ, 0x2000), 8)));
    ir.op(f, OpCode::CpuiCopy, 0x108, &[t.unwrap()], Some((Address::new(UNIQ, 0x2008), 8)));
    (ir, sp)
}

#[test]
fn restructure_varnode_builds_the_local_layout_from_the_ir() {
    let mut f = fx();
    let sc = f.local();
    let (mut ir, _sp) = stack_ir(&mut f);
    // overlapping inputs in the parameter area become one fake input symbol
    ir.input(&f, stk(8), 4);
    ir.input(&f, stk(0xa), 4);
    let ops = ir.g.obank.view(NoBlocks);
    let (lr, pr) = (f.local_range.clone(), f.param_range.clone());
    let input = RestructureInput::<_, Guard> {
        layout: LocalLayout { has_model: true, stack_grows_negative: true, local_range: &lr, param_range: &pr },
        alias_block_level: 0,
        vbank: &ir.g.vbank,
        ops: &ops,
        load_guards: &[],
        store_guards: &[],
        first_return_op: None,
    };
    let out = f.db.restructure_varnode(sc, true, &input, &f.spaces, &mut f.types).unwrap();
    assert_eq!(out.alias, vec![(-0x20i64) as u64]);
    assert!(out.warnings.is_empty());
    // the pointer made an open hint at -0x20, closed at the 4-byte variable at -8
    let e = f.entry_at(sc, -0x20).unwrap();
    assert_eq!(f.db.entry(e).size(), 0x18);
    let e8 = f.entry_at(sc, -8).unwrap();
    assert_eq!(f.db.entry(e8).size(), 4);
    // both are aliased by the pointer
    for e in [e, e8] {
        assert_eq!(f.db.symbol(f.db.entry(e).symbol()).flags() & vf::NOLOCALALIAS, 0);
    }
    // the two overlapping inputs are one fake input symbol covering both
    let fake = f.db.entry(f.entry_at(sc, 8).unwrap());
    assert_eq!(fake.size(), 6);
    assert_eq!(f.db.symbol(fake.symbol()).category(), category::FAKE_INPUT);
    assert_eq!(f.db.scope(sc).category_size(category::FAKE_INPUT as i32), 1);
    assert!(!f.db.local_scope(sc).unwrap().has_overlap_problems());

    // restructuring again replaces the unlocked symbols rather than adding to them
    let n = f.db.scope(sc).symbols().count();
    let out2 = f.db.restructure_varnode(sc, false, &input, &f.spaces, &mut f.types).unwrap();
    assert_eq!(out2.alias, out.alias);
    assert_eq!(f.db.scope(sc).symbols().count(), n);
}

#[test]
fn restructure_varnode_marks_unaliased_symbols_and_the_return_location() {
    let mut f = fx();
    let sc = f.local();
    // two stack variables, no pointers: STACK[-0x10:4] = COPY #1 ; STACK[-0x30:4] = COPY #2
    let mut ir = Ir::new();
    let _sp = ir.input(&f, Address::new(REG, 0x20), 8);
    let c1 = ir.konst(&mut f, 4, 1);
    ir.op(&mut f, OpCode::CpuiCopy, 0x100, &[c1], Some((stk(-0x10), 4)));
    let c2 = ir.konst(&mut f, 4, 2);
    ir.op(&mut f, OpCode::CpuiCopy, 0x104, &[c2], Some((stk(-0x30), 4)));
    // RETURN reads a value held in the stack
    let ret_val = ir.input(&f, stk(-0x50), 4);
    let (ret, _) = ir.op(&mut f, OpCode::CpuiReturn, 0x108, &[c1, ret_val], None);
    let ops = ir.g.obank.view(NoBlocks);
    let (lr, pr) = (f.local_range.clone(), f.param_range.clone());
    let input = RestructureInput::<_, Guard> {
        layout: LocalLayout { has_model: true, stack_grows_negative: true, local_range: &lr, param_range: &pr },
        alias_block_level: 0,
        vbank: &ir.g.vbank,
        ops: &ops,
        load_guards: &[],
        store_guards: &[],
        first_return_op: Some(ret),
    };
    let out = f.db.restructure_varnode(sc, true, &input, &f.spaces, &mut f.types).unwrap();
    assert!(out.alias.is_empty());
    for off in [-0x10, -0x30] {
        let e = f.entry_at(sc, off).unwrap();
        assert_ne!(f.db.symbol(f.db.entry(e).symbol()).flags() & vf::NOLOCALALIAS, 0, "{off}");
    }
    // the returned location is no longer mapped
    assert!(!f.db.scope(sc).range_tree().in_range(&stk(-0x50), 4));
    assert!(f.db.scope(sc).range_tree().in_range(&stk(-0x10), 4));

    // with an alias reaching the return storage it is left mapped
    let mut f = fx();
    let sc = f.local();
    let ops = ir.g.obank.view(NoBlocks);
    let w = f.db.check_unaliased_return(sc, &[(-0x50i64) as u64], Some(ret), &ir.g.vbank, &ops, &f.spaces).unwrap();
    assert_eq!(w, None);
    assert!(f.db.scope(sc).range_tree().in_range(&stk(-0x50), 4));
    f.db.check_unaliased_return(sc, &[], Some(ret), &ir.g.vbank, &ops, &f.spaces).unwrap();
    assert!(!f.db.scope(sc).range_tree().in_range(&stk(-0x50), 4));
    // no return op, or one with no value
    assert_eq!(f.db.check_unaliased_return(sc, &[], None, &ir.g.vbank, &ops, &f.spaces).unwrap(), None);
}

#[test]
fn fake_input_symbols_respect_the_parameter_range_and_locks() {
    let mut f = fx();
    let sc = f.local();
    let mut ir = Ir::new();
    ir.input(&f, stk(0x8), 4);
    ir.input(&f, stk(0xa), 4); // overlapping: merged
    ir.input(&f, stk(0x14), 4); // merely adjacent to nothing: separate
    ir.input(&f, stk(0x20), 2); // separate
    ir.input(&f, stk(0x100), 4); // outside the parameter range
    ir.input(&f, Address::new(REG, 0x50), 4); // another space
    let warnings = f.db.fake_input_symbols(sc, &f.param_range, &ir.g.vbank, &f.spaces, &mut f.types).unwrap();
    assert!(warnings.is_empty());
    let sizes: Vec<(u64, i32)> = f
        .db
        .scope(sc)
        .symbols()
        .map(|s| {
            let e = f.db.entry(f.db.symbol(s).entries()[0]);
            (e.addr().offset, e.size())
        })
        .collect();
    let mut sizes = sizes;
    sizes.sort();
    assert_eq!(sizes, vec![(8, 6), (0x14, 4), (0x20, 2)]);
    assert_eq!(f.db.scope(sc).category_size(category::FAKE_INPUT as i32), 3);

    // a type-locked input gets no fake symbol
    let mut g = fx();
    let sc = g.local();
    let v = ir.g.vbank.create(4, stk(0x40), g.int4, &g.spaces);
    let IrGraph { vbank, obank } = &mut ir.g;
    let v = vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap();
    ir.g.vbank[v].set_flags(vf::TYPELOCK);
    g.db.fake_input_symbols(sc, &g.param_range, &ir.g.vbank, &g.spaces, &mut g.types).unwrap();
    assert!(g.entry_at(sc, 0x40).is_none());
}

// ---------------------------------------------------------------------------------------------
// Marshalling
// ---------------------------------------------------------------------------------------------

#[test]
fn a_local_scope_round_trips_through_localdb() {
    let mut f = fx();
    let sc = f.local();
    f.db.local_scope_mut(sc).unwrap().set_range_locked(true);
    let a = f.sym(sc, "counter", f.int4, -8);
    f.db.set_attribute(a, vf::NAMELOCK, &f.types);
    f.sym(sc, "buf", f.int8, -0x20);
    let b = f.sym(sc, "named_and_typed", f.int8, -0x30);
    f.db.set_attribute(b, vf::NAMELOCK | vf::TYPELOCK, &f.types);
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    {
        let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
        f.db.encode_local_scope(sc, &mut enc, &ctx).unwrap();
        assert!(f.db.encode_local_scope(f.glb, &mut PackedEncode::new(Vec::<u8>::new()), &ctx).is_err());
    }
    let bytes = enc.into_inner();

    // decode into a fresh database; the wrapper tells the scope its space and lock
    let mut g = fx();
    let fid = g.funcs.insert(());
    let dec = PackedDecode::new(g.spaces.marshal_factory(), bytes);
    let mut ctx = DbDecodeContext { spaces: &mut g.spaces, regs: &NoRegisters, types: &mut g.types, protos: &mut NoPrototypes };
    let new_id = g.db.decode_scope(&dec, Scope::new_local(0x55, "fn", RAM, fid), &mut ctx).unwrap();
    let l = g.db.local_scope(new_id).unwrap();
    assert_eq!(l.space(), STACK);
    assert!(l.is_range_locked());
    // the name-locked symbol became a recommendation, as `ScopeLocal::decode` does
    assert_eq!(l.name_recommendations().len(), 1);
    assert_eq!(l.name_recommendations()[0].name(), "counter");
    assert_eq!(l.name_recommendations()[0].addr().offset as i64, -8);
    assert!(g.db.find_by_name(new_id, "counter").is_empty());
    assert_eq!(g.db.find_by_name(new_id, "buf").len(), 1);
    assert_eq!(g.db.find_by_name(new_id, "named_and_typed").len(), 1);
    assert_eq!(g.db.scope(new_id).parent(), Some(g.glb));
}

// ---------------------------------------------------------------------------------------------
// Override
// ---------------------------------------------------------------------------------------------

fn ov_fixture() -> Override {
    let mut o = Override::new();
    o.insert_force_goto(Address::new(RAM, 0x1000), Address::new(RAM, 0x1100));
    o.insert_force_goto(Address::new(RAM, 0x900), Address::new(RAM, 0x980));
    o.insert_deadcode_delay(REG, 3);
    o.insert_indirect_override(Address::new(RAM, 0x2000), Address::new(RAM, 0x3000));
    o.insert_multistage_jump(Address::new(RAM, 0x4000));
    o.insert_multistage_jump(Address::new(RAM, 0x4004));
    o.insert_flow_override(Address::new(RAM, 0x5000), FlowOverride::Call);
    o.insert_flow_override(Address::new(RAM, 0x5004), FlowOverride::CallReturn);
    o
}

#[test]
fn override_queries() {
    let f = fx();
    let mut o = Override::new();
    assert!(o.is_empty());
    assert!(!o.has_flow_override());
    o = ov_fixture();
    assert!(!o.is_empty());
    assert!(o.has_flow_override());
    // forced gotos come out in address order
    let g: Vec<_> = o.force_gotos().map(|(a, b)| (a.offset, b.offset)).collect();
    assert_eq!(g, vec![(0x900, 0x980), (0x1000, 0x1100)]);
    assert_eq!(o.indirect_override(&Address::new(RAM, 0x2000)), Some(Address::new(RAM, 0x3000)));
    assert_eq!(o.indirect_override(&Address::new(RAM, 0x2004)), None);
    assert!(o.query_multistage_jumptable(&Address::new(RAM, 0x4004)));
    assert!(!o.query_multistage_jumptable(&Address::new(RAM, 0x4008)));
    assert_eq!(o.flow_override(&Address::new(RAM, 0x5000)), FlowOverride::Call);
    assert_eq!(o.flow_override(&Address::new(RAM, 0x5004)), FlowOverride::CallReturn);
    assert_eq!(o.flow_override(&Address::new(RAM, 0x5008)), FlowOverride::None);
    // the delay table grows by space index with -1 holes
    assert_eq!(o.dead_code_delays().collect::<Vec<_>>(), vec![(REG, 3)]);
    assert!(o.has_deadcode_delay(REG, &f.spaces)); // differs from the space's own delay (0)
    assert!(!o.has_deadcode_delay(RAM, &f.spaces)); // no override
    o.insert_deadcode_delay(RAM, 1);
    assert!(!o.has_deadcode_delay(RAM, &f.spaces)); // same as the space's own delay (1)
    o.insert_deadcode_delay(RAM, 2);
    assert!(o.has_deadcode_delay(RAM, &f.spaces));
    assert_eq!(o.dead_code_delays().collect::<Vec<_>>(), vec![(RAM, 2), (REG, 3)]);
    let msgs = o.generate_override_messages(&f.spaces);
    assert_eq!(
        msgs,
        vec![
            "Restarted to delay deadcode elimination for space: ram".to_string(),
            "Restarted to delay deadcode elimination for space: register".to_string()
        ]
    );
    let mut s = String::new();
    o.print_raw(&mut s, &f.spaces).unwrap();
    let d = |off: u64| Address::new(RAM, off).display(&f.spaces).to_string();
    assert!(s.contains(&format!("force goto at {} jumping to {}\n", d(0x900), d(0x980))));
    assert!(s.contains("dead code delay on register set to 3\n"));
    assert!(s.contains(&format!("override indirect at {} to call directly to {}\n", d(0x2000), d(0x3000))));
    // replacing and clearing
    o.insert_flow_override(Address::new(RAM, 0x5000), FlowOverride::Return);
    assert_eq!(o.flow_override(&Address::new(RAM, 0x5000)), FlowOverride::Return);
    o.clear();
    assert!(o.is_empty());
}

#[test]
fn flow_override_names() {
    for t in [FlowOverride::Branch, FlowOverride::Call, FlowOverride::CallReturn, FlowOverride::Return] {
        assert_eq!(FlowOverride::from_name(t.to_str()), t);
    }
    assert_eq!(FlowOverride::None.to_str(), "none");
    assert_eq!(FlowOverride::from_name("none"), FlowOverride::None);
    assert_eq!(FlowOverride::from_name("jump"), FlowOverride::None);
    assert_eq!(FlowOverride::Branch as u32, 1);
    assert_eq!(FlowOverride::Return as u32, 4);
}

fn encode_override(f: &Fx, o: &Override) -> Vec<u8> {
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    o.encode(&mut enc, &f.spaces).unwrap();
    enc.into_inner()
}

#[test]
fn override_round_trip() {
    let mut f = fx();
    let o = ov_fixture();
    let bytes = encode_override(&f, &o);
    assert!(!bytes.is_empty());
    let dec = PackedDecode::new(f.spaces.marshal_factory(), bytes);
    let mut back = Override::new();
    back.decode(&dec, &mut f.spaces, &NoRegisters).unwrap();
    assert_eq!(encode_override(&f, &back), encode_override(&f, &o));
    // an empty set of overrides encodes as nothing at all
    assert!(encode_override(&f, &Override::new()).is_empty());
}

fn manual(build: impl FnOnce(&mut PackedEncode<Vec<u8>>)) -> Vec<u8> {
    let mut e = PackedEncode::new(Vec::<u8>::new());
    build(&mut e);
    e.into_inner()
}

fn decode_manual(f: &mut Fx, bytes: Vec<u8>) -> crate::decompiler::core::error::CoreResult<Override> {
    let dec = PackedDecode::new(f.spaces.marshal_factory(), bytes);
    let mut o = Override::new();
    o.decode(&dec, &mut f.spaces, &NoRegisters)?;
    Ok(o)
}

#[test]
fn override_decode_rejects_bad_elements() {
    use crate::program::model::pcode::ids::{ATTRIB_TYPE, ELEM_DEADCODEDELAY, ELEM_FLOW};
    let mut f = fx();
    // a negative delay
    let bytes = manual(|e| {
        e.open_element(ELEM_OVERRIDE).unwrap();
        e.open_element(ELEM_DEADCODEDELAY).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_signed_integer(ATTRIB_DELAY, -1).unwrap();
        e.close_element(ELEM_DEADCODEDELAY).unwrap();
        e.close_element(ELEM_OVERRIDE).unwrap();
    });
    assert!(decode_manual(&mut f, bytes).unwrap_err().to_string().contains("Bad deadcodedelay tag"));
    // a flow override of an unknown type
    let bytes = manual(|e| {
        e.open_element(ELEM_OVERRIDE).unwrap();
        e.open_element(ELEM_FLOW).unwrap();
        e.write_string(ATTRIB_TYPE, "teleport").unwrap();
        Address::new(RAM, 0x10).encode(e, &f.spaces).unwrap();
        e.close_element(ELEM_FLOW).unwrap();
        e.close_element(ELEM_OVERRIDE).unwrap();
    });
    assert!(decode_manual(&mut f, bytes).unwrap_err().to_string().contains("Bad flowoverride tag"));
    // a prototype override cannot be decoded without the prototype environment (see `funcdata` for the full form)
    let bytes = manual(|e| {
        e.open_element(ELEM_OVERRIDE).unwrap();
        e.open_element(ELEM_PROTOOVERRIDE).unwrap();
        Address::new(RAM, 0x10).encode(e, &f.spaces).unwrap();
        e.close_element(ELEM_PROTOOVERRIDE).unwrap();
        e.close_element(ELEM_OVERRIDE).unwrap();
    });
    assert!(decode_manual(&mut f, bytes).unwrap_err().to_string().contains("prototype environment"));
}

#[test]
fn an_open_reference_into_the_parameter_area_is_noted_and_not_mapped() {
    // `MapState::adjustOutOfRange`: the hint is in the region reserved for parameters
    let f = fx();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, 0x10, Some(f.int4), 0, RangeType::Open, -1);
    assert!(st.has_param_range_hit());
    assert!(st.hints().is_empty());
    // a fixed hint out of range is simply dropped and is not a parameter reference
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, 0x10, Some(f.int4), 0, RangeType::Fixed, -1);
    assert!(!st.has_param_range_hit());
}

#[test]
fn an_open_reference_past_the_edge_of_the_locals_is_shifted_into_range() {
    // array slack: the reference starts below the locals, a multiple of the element size shifts it in
    let f = fx();
    let mut st = local_state(&f);
    st.add_range(&f.spaces, &f.types, (-0x108i64) as u64, Some(f.int4), 0, RangeType::Open, -1);
    assert_eq!(st.hints().len(), 1);
    assert_eq!(st.hints()[0].sstart, -0xfc);
    assert!(!st.hints()[0].is_backfill());
}

#[test]
fn a_backfill_hint_is_moved_back_into_the_space_after_an_array() {
    let f = fx();
    let types = &f.types;
    // after an open array, the backfill goes half way into the open space and the join succeeds
    let mut arr = hint(0, 4, f.int4, 0, RangeType::Open, -1);
    let mut b = hint(40, 4, f.int4, rf::BACKFILL, RangeType::Open, -1);
    assert!(arr.attempt_join(&mut b, types).unwrap());
    assert_eq!(b.sstart, 20);
    // after a fixed range it goes all the way to the right edge, and is not joined
    let mut fixed = hint(0, 4, f.int4, 0, RangeType::Fixed, -1);
    let mut b = hint(40, 4, f.int4, rf::BACKFILL, RangeType::Open, -1);
    assert!(!fixed.attempt_join(&mut b, types).unwrap());
    assert_eq!(b.sstart, 4);
}

#[test]
fn the_nearest_range_is_the_one_holding_the_offset_else_the_closer_boundary() {
    let mut list = RangeList::new();
    list.insert_range(STACK, 0x10, 0x1f);
    list.insert_range(STACK, 0x40, 0x4f);
    let near = |off: u64| list.get_nearest_range(STACK, off).map(|r| (r.first, r.last));
    assert_eq!(near(0x18), Some((0x10, 0x1f))); // contained
    assert_eq!(near(0x05), Some((0x10, 0x1f))); // before everything
    assert_eq!(near(0x60), Some((0x40, 0x4f))); // after everything
    assert_eq!(near(0x22), Some((0x10, 0x1f))); // closer to the end of the first
    assert_eq!(near(0x3e), Some((0x40, 0x4f))); // closer to the start of the second
    assert_eq!(near(0x2f), Some((0x10, 0x1f))); // 0x10 from the first, 0x11 from the second
    assert_eq!(RangeList::new().get_nearest_range(STACK, 0), None);
    assert_eq!(list.get_nearest_range(RAM, 0x18), None); // another space has none
}
