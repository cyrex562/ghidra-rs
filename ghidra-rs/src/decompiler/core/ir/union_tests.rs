//! Tests of `unionresolve.cc` and the union entry points of `type.cc`: the resolution record and
//! edge, the cache and its `Funcdata` methods, the scoring of fields against data-flow, and the
//! bitfield expressions. Graphs are built by hand over the [`Fx`] fixture.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::varnode_flags;
use crate::decompiler::core::types::{Metatype, TypeBitField, TypeField, TypeId};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::bitfield_expression::*;
use super::ids::{OpId, VarnodeId};
use super::union_fixture::*;
use super::union_flow::*;
use super::union_resolve::*;
use super::union_score::ScoreUnionFields;

/// `union u { int4 a; float4 f; }` and an input varnode of that type.
fn u_and_var(fx: &mut Fx) -> (TypeId, VarnodeId) {
    let (i4, f4) = (fx.int4, fx.float4);
    let u = fx.union_of("u", &[("a", i4), ("f", f4)]);
    let x = fx.reg(0, 4, u);
    (u, x)
}

// ---- ResolvedUnion and ResolveEdge -----------------------------------------------------------

#[test]
fn resolved_union_constructors() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let (i4, f4) = (fx.int4, fx.float4);
    // Resolve to itself
    let r = ResolvedUnion::new(&fx.tf, u);
    assert_eq!((r.datatype(), r.base(), r.field_num(), r.is_locked()), (u, u, -1, false));
    // A specific field
    let r = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    assert_eq!((r.datatype(), r.base(), r.field_num()), (f4, u, 1));
    let r = ResolvedUnion::with_field(&mut fx.tf, u, -1).unwrap();
    assert_eq!((r.datatype(), r.field_num()), (u, -1));
    assert!(ResolvedUnion::with_field(&mut fx.tf, u, 2).is_err());
    // A pointer to the union resolves to a pointer to the field
    let pu = fx.ptr(u);
    let r = ResolvedUnion::new(&fx.tf, pu);
    assert_eq!((r.base(), r.field_num()), (u, -1));
    let r = ResolvedUnion::with_field(&mut fx.tf, pu, 0).unwrap();
    let pi4 = fx.ptr(i4);
    assert_eq!((r.datatype(), r.base(), r.field_num()), (pi4, u, 0));
    let r = ResolvedUnion::with_field(&mut fx.tf, pu, -1).unwrap();
    assert_eq!(r.datatype(), pu);
    // A partial union strips to the parent and defaults to its stripped form
    let i8 = fx.tf.get_base(8, Metatype::Int).unwrap();
    let f8 = fx.tf.get_base(8, Metatype::Float).unwrap();
    let u8_ = fx.union_of("u8", &[("a", i8), ("d", f8)]);
    let part = fx.tf.get_type_partial_union(u8_, 0, 4).unwrap();
    let stripped = fx.tf.stripped(part).unwrap();
    let r = ResolvedUnion::new(&fx.tf, part);
    assert_eq!((r.base(), r.datatype()), (u8_, part));
    let r = ResolvedUnion::with_field(&mut fx.tf, part, -1).unwrap();
    assert_eq!(r.datatype(), stripped);
    let r = ResolvedUnion::with_field(&mut fx.tf, part, 0).unwrap();
    assert_eq!((r.base(), r.field_num()), (u8_, 0));
    // the 8 byte field has no exact 4 byte piece: the stripped form
    assert_eq!(r.datatype(), stripped);
}

#[test]
fn resolved_union_update_respects_the_lock() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let mut a = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    let b = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    assert!(!a.update(&a.clone())); // no change
    a.set_lock(true);
    assert!(!a.update(&b)); // locked against a different field
    assert_eq!(a.field_num(), 0);
    // the lock only protects the field number, not the resolved data-type
    let c = ResolvedUnion::with_resolve(&a, fx.uint4);
    assert!(a.update(&c));
    assert_eq!((a.field_num(), a.datatype()), (0, fx.uint4));
    a.set_lock(false);
    assert!(a.update(&b));
    assert_eq!(a.field_num(), 1);
    a.set_resolve(fx.int4);
    assert_eq!(a.datatype(), fx.int4);
}

#[test]
fn resolve_edges_collapse_pointers_to_one_base() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let pu = fx.ptr(u);
    let pu_other = fx.tf.get_type_pointer(8, u, 4).unwrap(); // a different pointer to the same union
    let e = |tf: &_, t, time, slot| ResolveEdge::new(tf, t, time, slot);
    // pointer-ness is part of the encoding, the pointer type itself is not
    assert_eq!(e(&fx.tf, pu, 10, 0), e(&fx.tf, pu_other, 10, 0));
    assert_ne!(e(&fx.tf, pu, 10, 0), e(&fx.tf, u, 10, 0));
    assert_ne!(e(&fx.tf, u, 10, 0), e(&fx.tf, u, 10, 1));
    assert_ne!(e(&fx.tf, u, 10, 0), e(&fx.tf, u, 11, 0));
    // order: type id, then encoding (slot), then op time
    assert!(e(&fx.tf, u, 99, 0) < e(&fx.tf, u, 1, 1));
    assert!(e(&fx.tf, u, 1, 1) < e(&fx.tf, u, 2, 1));
    // address based edges ignore the slot and truncate the offset to 32 bits
    let a1 = ResolveEdge::new_addr(&fx.tf, u, &Address::new(RAM, 0x1_0000_0010));
    let a2 = ResolveEdge::new_addr(&fx.tf, u, &Address::new(RAM, 0x10));
    assert_eq!(a1, a2);
    assert_ne!(a1, e(&fx.tf, u, 0x10, 0));
}

// ---- the cache (the Funcdata methods) --------------------------------------------------------

#[test]
fn set_and_get_union_field_check_sizes() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let op = fx.wire(CpuiCopy, &[x], Some((4, fx.unk4)));
    assert!(fx.get_union_field(u, op, 0).is_none());
    let r = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    assert!(fx.set_union_field(u, op, 0, r));
    assert_eq!(fx.get_union_field(u, op, 0), Some(r));
    assert_eq!(fx.get_union_resolution(u, op, 0), Some(r));
    assert!(fx.get_union_field(u, op, 1).is_none()); // another slot
    assert!(fx.get_union_field(u, op, -1).is_none());
    assert_eq!(fx.cache.len(), 1);
    // A resolution of a different size is only visible through `get_union_resolution`
    let i8 = fx.tf.get_base(8, Metatype::Int).unwrap();
    let i4 = fx.int4;
    let v = fx.union_of("v", &[("big", i8), ("small", i4)]);
    let wide = fx.reg(8, 8, v);
    let op2 = fx.wire(CpuiCopy, &[wide], Some((8, i8)));
    let small = ResolvedUnion::with_field(&mut fx.tf, v, 1).unwrap();
    assert!(fx.set_union_field(v, op2, 0, small));
    assert!(fx.get_union_field(v, op2, 0).is_none());
    assert_eq!(fx.get_union_resolution(v, op2, 0), Some(small));
    fx.cache.clear();
    assert!(fx.cache.is_empty());
}

#[test]
fn set_union_field_updates_unless_locked() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let op = fx.wire(CpuiCopy, &[x], Some((4, fx.unk4)));
    let a = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    let f = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    assert!(fx.set_union_field(u, op, 0, a));
    assert!(fx.set_union_field(u, op, 0, f)); // overwritten
    assert_eq!(fx.get_union_field(u, op, 0).unwrap().field_num(), 1);
    assert!(fx.set_union_field(u, op, 0, f)); // no change: not locked, so true
    let mut locked = f;
    locked.set_lock(true);
    let op_locked = fx.wire(CpuiCopy, &[x], Some((4, fx.unk4)));
    assert!(fx.set_union_field(u, op_locked, 0, locked));
    assert!(!fx.set_union_field(u, op_locked, 0, a)); // a locked resolution resists a different field
    assert_eq!(fx.get_union_field(u, op_locked, 0).unwrap().field_num(), 1);
}

#[test]
fn multiequal_resolution_is_copied_to_slots_holding_the_same_varnode() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let y = fx.reg(8, 4, u);
    let mop = fx.wire(CpuiMultiequal, &[x, y, x], Some((4, u)));
    let f = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    assert!(fx.set_union_field(u, mop, 0, f));
    assert_eq!(fx.get_union_field(u, mop, 0), Some(f));
    assert_eq!(fx.get_union_field(u, mop, 2), Some(f)); // same varnode as slot 0
    assert!(fx.get_union_field(u, mop, 1).is_none()); // another varnode
    // Not for an ordinary op
    let add = fx.wire(CpuiIntAdd, &[x, x], Some((4, fx.unk4)));
    assert!(fx.set_union_field(u, add, 0, f));
    assert!(fx.get_union_field(u, add, 1).is_none());
    // An existing (different) resolution in the duplicate slot is updated
    let a = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    assert!(fx.set_union_field(u, mop, 2, a));
    assert_eq!(fx.get_union_field(u, mop, 0).unwrap().field_num(), 0);
}

#[test]
fn address_based_resolutions_are_separate_and_lockable() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let addr = Address::new(RAM, 0x1234);
    assert!(fx.get_address_based_union_field(u, &addr).is_none());
    let mut r = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    r.set_lock(true);
    assert!(fx.set_address_based_union_field(u, &addr, r));
    assert_eq!(fx.get_address_based_union_field(u, &addr), Some(r));
    let other = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    assert!(!fx.set_address_based_union_field(u, &addr, other)); // locked: refuse
    assert_eq!(fx.get_address_based_union_field(u, &addr).unwrap().field_num(), 1);
    // An unlocked one is replaced outright
    let a2 = Address::new(RAM, 0x2000);
    assert!(fx.set_address_based_union_field(u, &a2, other));
    assert!(fx.set_address_based_union_field(u, &a2, r));
    assert_eq!(fx.get_address_based_union_field(u, &a2).unwrap().field_num(), 1);
}

#[test]
fn update_force_and_inherit() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (i4, f4) = (fx.int4, fx.float4);
    let op = fx.wire(CpuiCopy, &[x], Some((4, u)));
    let op2 = fx.wire(CpuiIntAdd, &[x, x], Some((4, u)));
    // update before there is a record does nothing
    assert!(!fx.update_union_field(u, op, 0, i4));
    // forceFacingType creates one
    fx.force_facing_type(u, 1, op, 0).unwrap();
    assert_eq!(fx.get_union_field(u, op, 0).unwrap().datatype(), f4);
    assert!(fx.update_union_field(u, op, 0, i4));
    assert_eq!(fx.get_union_resolution(u, op, 0).unwrap().datatype(), i4);
    assert_eq!(fx.get_union_resolution(u, op, 0).unwrap().field_num(), 1);
    // inherit: copies the record to another op/slot and reports its field
    assert_eq!(fx.inherit_union_field(u, op2, 1, op, 0), 1);
    assert_eq!(fx.get_union_resolution(u, op2, 1).unwrap().field_num(), 1);
    assert_eq!(fx.inherit_union_field(u, op2, 0, op2, 5), -1); // nothing to inherit
    // reading a marker's write facing resolution: slot -1 becomes 0
    let m = fx.wire(CpuiMultiequal, &[x, x], Some((4, u)));
    fx.force_facing_type(u, 0, m, 0).unwrap();
    assert_eq!(fx.inherit_union_field(u, op, -1, m, 5), -1);
    fx.force_facing_type(u, 0, m, -1).unwrap(); // the write edge of the marker
    assert_eq!(fx.inherit_union_field(u, op, -1, m, -1), 0);
    assert!(fx.get_union_resolution(u, op, 0).is_some());
    // the pointer version keys off the pointed-to union
    let pu = fx.ptr(u);
    fx.force_facing_type(u, 1, op, 2).unwrap();
    assert_eq!(fx.inherit_union_field_ptr(pu, op2, 0, op, 2).unwrap(), 1);
    let pf4 = fx.ptr(f4);
    assert_eq!(fx.get_union_resolution(pu, op2, 0).unwrap().datatype(), pf4);
    assert_eq!(fx.inherit_union_field_ptr(pu, op2, 0, op, 9).unwrap(), -1);
}

#[test]
fn force_facing_type_on_a_pointer_to_a_union() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let pu = fx.ptr(u);
    let op = fx.wire(CpuiCopy, &[x], Some((8, pu)));
    fx.force_facing_type(pu, 0, op, -1).unwrap();
    let res = fx.get_union_field(pu, op, -1).unwrap();
    let pi4 = fx.ptr(fx.int4);
    assert_eq!((res.datatype(), res.field_num(), res.base()), (pi4, 0, u));
}

#[test]
fn resolve_cache_replays_a_resolution_onto_new_varnodes() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (i4, f4) = (fx.int4, fx.float4);
    let rd = fx.wire(CpuiCopy, &[x], Some((4, u)));
    let f = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    fx.set_union_field(u, rd, 0, f);
    let mut rc = ResolveCache::new();
    rc.add_resolution(&fx, 7, u, rd, 0);
    // A data-type that needs no resolution is not added
    rc.add_resolution(&fx, 7, i4, rd, 0);
    // An edge without a resolution is not added
    rc.add_resolution(&fx, 8, u, rd, 3);
    assert_eq!(rc.resolve(&fx.tf, 7, u).unwrap(), f4);
    assert_eq!(rc.resolve(&fx.tf, 8, u).unwrap(), u); // other context
    assert_eq!(rc.resolve(&fx.tf, 7, i4).unwrap(), i4);
    // inherit onto a new varnode read by a new op
    let y = fx.reg(8, 4, u);
    let nop = fx.wire(CpuiCopy, &[y], Some((4, fx.unk4)));
    rc.inherit_resolution_vn(&mut fx, 7, y, nop, 0).unwrap();
    assert_eq!(fx.get_union_field(u, nop, 0).unwrap().field_num(), 1);
    // the exact piece of the whole union is the union itself: the varnode keeps its type and the
    // field choice lives in the cache
    assert_eq!(fx.type_updates, vec![(y, u)]);
    assert_eq!(fx.g.vbank[y].ty(), u);
    assert_eq!(fx.get_union_field(u, nop, 0).unwrap().datatype(), f4);
    // Another context key or a data-type without a record changes nothing
    let z = fx.reg(16, 4, u);
    let nop2 = fx.wire(CpuiCopy, &[z], Some((4, fx.unk4)));
    rc.inherit_resolution_vn(&mut fx, 9, z, nop2, 0).unwrap();
    assert!(fx.get_union_field(u, nop2, 0).is_none());
    assert_eq!(fx.type_updates.len(), 1);
}

// ---- find_resolve / resolve_in_flow ----------------------------------------------------------

#[test]
fn find_resolve_defaults_by_kind() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (i4, unk) = (fx.int4, fx.unk4);
    let op = fx.wire(CpuiCopy, &[x], Some((4, unk)));
    assert_eq!(find_resolve(&fx, u, op, 0).unwrap(), u);
    assert_eq!(find_resolve(&fx, i4, op, 0).unwrap(), i4);
    // a single-field structure defaults to its field, an array to its element
    let s1 = fx.struct_of("s1", &[("only", i4)]);
    assert_eq!(find_resolve(&fx, s1, op, 0).unwrap(), i4);
    let arr = fx.tf.get_type_array(1, i4).unwrap();
    assert_eq!(find_resolve(&fx, arr, op, 0).unwrap(), i4);
    // a partial union defaults to its stripped form
    let i8 = fx.tf.get_base(8, Metatype::Int).unwrap();
    let f8 = fx.tf.get_base(8, Metatype::Float).unwrap();
    let u8_ = fx.union_of("u8", &[("a", i8), ("d", f8)]);
    let part = fx.tf.get_type_partial_union(u8_, 0, 4).unwrap();
    let stripped = fx.tf.stripped(part).unwrap();
    assert_eq!(find_resolve(&fx, part, op, 0).unwrap(), stripped);
    // a pointer to a union looks in the cache, other pointers do not
    let pu = fx.ptr(u);
    assert_eq!(find_resolve(&fx, pu, op, 0).unwrap(), pu);
    let pi = fx.ptr(i4);
    assert_eq!(find_resolve(&fx, pi, op, 0).unwrap(), pi);
    // and a cached record wins
    let r = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    fx.set_union_field(u, op, 0, r);
    assert_eq!(find_resolve(&fx, u, op, 0).unwrap(), fx.float4);
    assert_eq!(fx.read_facing(x, op).unwrap(), fx.float4);
    let w = fx.out(op);
    assert_eq!(fx.def_facing(w).unwrap(), fx.unk4); // not a union
    // a union-typed varnode read by an op that does not read it is an error
    let other = fx.wire(CpuiCopy, &[x], Some((4, unk)));
    let y = fx.reg(8, 4, u);
    assert!(fx.read_facing(y, other).is_err());
}

#[test]
fn varnode_facing_types_follow_the_cache() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let unk = fx.unk4;
    let src = fx.reg(8, 4, unk);
    let def = fx.wire(CpuiCopy, &[src], Some((4, u)));
    let v = fx.out(def);
    let rd = fx.wire(CpuiCopy, &[v], Some((4, unk)));
    // not cached: the union itself
    assert_eq!(fx.def_facing(v).unwrap(), u);
    assert_eq!(fx.read_facing(v, rd).unwrap(), u);
    let r = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    fx.set_union_field(u, def, -1, r);
    assert_eq!(fx.def_facing(v).unwrap(), fx.int4);
    assert_eq!(fx.read_facing(v, rd).unwrap(), u); // the read edge is separate
}

#[test]
fn resolve_in_flow_scores_then_caches() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (f4, unk) = (fx.float4, fx.unk4);
    let y = fx.reg(8, 4, f4);
    let fadd = fx.wire(CpuiFloatAdd, &[x, y], Some((4, f4)));
    assert_eq!(resolve_in_flow(&mut fx, u, fadd, 0).unwrap(), f4);
    assert_eq!(fx.get_union_field(u, fadd, 0).unwrap().field_num(), 1);
    // a second call returns the cached record even if the answer would now differ
    fx.cache.clear();
    let r = ResolvedUnion::with_field(&mut fx.tf, u, 0).unwrap();
    fx.set_union_field(u, fadd, 0, r);
    assert_eq!(resolve_in_flow(&mut fx, u, fadd, 0).unwrap(), fx.int4);
    // address based record seeds the cache for a new op at that address
    let z = fx.reg(16, 4, u);
    let cp = fx.wire(CpuiCopy, &[z], Some((4, unk)));
    let addr = fx.g.obank[cp].addr();
    let mut locked = ResolvedUnion::with_field(&mut fx.tf, u, 1).unwrap();
    locked.set_lock(true);
    fx.set_address_based_union_field(u, &addr, locked);
    assert_eq!(resolve_in_flow(&mut fx, u, cp, 0).unwrap(), f4);
    assert!(fx.get_union_field(u, cp, 0).is_some());
}

#[test]
fn single_component_structures_resolve_to_the_component_unless_locked() {
    let mut fx = fx();
    let (i4, unk) = (fx.int4, fx.unk4);
    let s1 = fx.struct_of("s1", &[("only", i4)]);
    assert!(fx.tf.get(s1).needs_resolution());
    let x = fx.reg(0, 4, s1);
    // An ordinary use resolves to the component
    let add = fx.wire(CpuiIntAdd, &[x, x], Some((4, unk)));
    assert_eq!(score_single_component(&fx, s1, add, 0).unwrap(), 0);
    assert_eq!(resolve_in_flow(&mut fx, s1, add, 0).unwrap(), i4);
    // A COPY of a type locked structure resolves to the structure
    let src = fx.reg(8, 4, s1);
    fx.g.vbank[src].set_flags(varnode_flags::TYPELOCK);
    let cp = fx.wire(CpuiCopy, &[src], Some((4, s1)));
    assert_eq!(score_single_component(&fx, s1, cp, -1).unwrap(), -1); // the locked input
    assert_eq!(score_single_component(&fx, s1, cp, 0).unwrap(), 0); // the output is not locked
    let cpo = fx.out(cp);
    fx.g.vbank[cpo].set_flags(varnode_flags::TYPELOCK);
    assert_eq!(score_single_component(&fx, s1, cp, 0).unwrap(), -1); // read slot: the output decides
    assert_eq!(resolve_in_flow(&mut fx, s1, cp, 0).unwrap(), s1);
    // A call whose locked parameter names the structure
    let callee = fx.reg(16, 8, unk);
    let w = fx.reg(24, 4, s1);
    let call = fx.wire(CpuiCall, &[callee, w], None);
    assert_eq!(score_single_component(&fx, s1, call, 1).unwrap(), 0);
    fx.protos.insert(
        call,
        ProtoFacts { input_locked: true, output_locked: false, param_types: vec![s1], output_type: None },
    );
    assert_eq!(score_single_component(&fx, s1, call, 1).unwrap(), -1);
    assert_eq!(score_single_component(&fx, s1, call, 2).unwrap(), 0);
    // a locked output
    fx.protos.insert(
        call,
        ProtoFacts { input_locked: false, output_locked: true, param_types: vec![], output_type: Some(s1) },
    );
    assert_eq!(score_single_component(&fx, s1, call, -1).unwrap(), -1);
    // LOAD of a locked pointer to the structure
    let ps = fx.ptr(s1);
    let p = fx.reg(32, 8, ps);
    fx.g.vbank[p].set_flags(varnode_flags::TYPELOCK);
    let sp = fx.konst(8, RAM.0 as u64);
    let ld = fx.wire(CpuiLoad, &[sp, p], Some((4, s1)));
    assert_eq!(score_single_component(&fx, s1, ld, -1).unwrap(), -1);
    assert_eq!(score_single_component(&fx, s1, ld, 1).unwrap(), 0);
    // Arrays with one element take the same path
    let arr = fx.tf.get_type_array(1, i4).unwrap();
    let a = fx.reg(40, 4, arr);
    let aop = fx.wire(CpuiIntAdd, &[a, a], Some((4, unk)));
    assert_eq!(resolve_in_flow(&mut fx, arr, aop, 0).unwrap(), i4);
}

// ---- scoring ---------------------------------------------------------------------------------

/// The field `ScoreUnionFields::for_edge` picks for `u` at (`op`, `slot`).
fn pick(fx: &mut Fx, u: TypeId, op: OpId, slot: i32) -> i32 {
    ScoreUnionFields::for_edge(fx, u, op, slot).unwrap().result().field_num()
}

#[test]
fn a_float_operation_picks_the_float_field_and_an_integer_one_the_integer_field() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (f4, i4) = (fx.float4, fx.int4);
    let y = fx.reg(8, 4, f4);
    let fadd = fx.wire(CpuiFloatAdd, &[x, y], Some((4, f4)));
    let sc = ScoreUnionFields::for_edge(&mut fx, u, fadd, 0).unwrap();
    assert_eq!((sc.result().field_num(), sc.result().datatype(), sc.result().base()), (1, f4, u));
    // integer multiply
    let z = fx.reg(16, 4, i4);
    let mul = fx.wire(CpuiIntMult, &[x, z], Some((4, i4)));
    assert_eq!(pick(&mut fx, u, mul, 0), 0);
    // signed comparison: Int +5 against Float -5
    let slt = fx.wire(CpuiIntSless, &[x, z], Some((1, fx.bool1)));
    assert_eq!(pick(&mut fx, u, slt, 0), 0);
    // float comparison
    let fl = fx.wire(CpuiFloatLess, &[x, y], Some((1, fx.bool1)));
    assert_eq!(pick(&mut fx, u, fl, 0), 1);
    // CBRANCH of a union: nothing is a bool: all fields tie and the first wins over the
    // whole-union (which gets a -1 handicap)
    let dest = fx.konst(4, 0x4000);
    let cb = fx.wire(CpuiCbranch, &[dest, x], None);
    assert_eq!(pick(&mut fx, u, cb, 1), 0);
}

#[test]
fn a_write_by_a_float_op_picks_the_float_field() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let f4 = fx.float4;
    let (a, b) = (fx.reg(8, 4, f4), fx.reg(16, 4, f4));
    let fmul = fx.wire(CpuiFloatMult, &[a, b], Some((4, u)));
    assert_eq!(pick(&mut fx, u, fmul, -1), 1);
    let (c, d) = (fx.reg(24, 4, fx.int4), fx.reg(32, 4, fx.int4));
    let imul = fx.wire(CpuiIntMult, &[c, d], Some((4, u)));
    assert_eq!(pick(&mut fx, u, imul, -1), 0);
    // a comparison writes a bool of size 1: it never fits a 4 byte union field, nothing is scored
    // for a copy from a marker
    let m = fx.wire(CpuiMultiequal, &[a, b], Some((4, u)));
    assert_eq!(pick(&mut fx, u, m, -1), -1); // MULTIEQUAL writes propagate the union itself
    assert_eq!(fx.type_updates.len(), 0);
}

#[test]
fn constants_are_scored_by_what_they_look_like() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    // A NaN pattern is not a plausible float, an integer is
    let nan = fx.konst(4, 0x7fc0_0000);
    let cp = fx.wire(CpuiCopy, &[nan], Some((4, u)));
    assert_eq!(pick(&mut fx, u, cp, -1), 0);
    // Zero fits both equally: the first field wins ties
    let zero = fx.konst(4, 0);
    let cp0 = fx.wire(CpuiCopy, &[zero], Some((4, u)));
    assert_eq!(pick(&mut fx, u, cp0, -1), 0);
    // A union of float and a pointer: a plausible float constant picks the float
    let i4 = fx.int4;
    let b1 = fx.bool1;
    let f4 = fx.float4;
    let w = fx.union_of("w", &[("flag", b1), ("f", f4)]);
    let _ = i4;
    let one = fx.konst(4, 0x3f80_0000); // 1.0f
    let cp1 = fx.wire(CpuiCopy, &[one], Some((4, w)));
    // `flag` is 1 byte so it does not fit the 4 byte varnode; the float does
    assert_eq!(pick(&mut fx, w, cp1, -1), 1);
}

#[test]
fn locked_parameters_decide_the_call_argument() {
    let mut fx = fx();
    let (u, x) = u_and_var(&mut fx);
    let (f4, i4, unk) = (fx.float4, fx.int4, fx.unk4);
    let callee = fx.reg(16, 8, unk);
    let call = fx.wire(CpuiCall, &[callee, x], None);
    // No prototype information: all fit equally poorly except the union itself (-1 for a
    // composite) and the first field wins
    assert_eq!(pick(&mut fx, u, call, 1), 0);
    fx.protos.insert(
        call,
        ProtoFacts { input_locked: true, output_locked: false, param_types: vec![f4], output_type: None },
    );
    assert_eq!(pick(&mut fx, u, call, 1), 1);
    fx.protos.insert(
        call,
        ProtoFacts { input_locked: true, output_locked: false, param_types: vec![i4], output_type: None },
    );
    assert_eq!(pick(&mut fx, u, call, 1), 0);
    // The whole union as a locked parameter keeps the union
    fx.protos.insert(
        call,
        ProtoFacts { input_locked: true, output_locked: false, param_types: vec![u], output_type: None },
    );
    assert_eq!(pick(&mut fx, u, call, 1), -1);
    // Return value: a RETURN of the union against a locked float return type
    let retaddr = fx.konst(4, 0);
    let ret = fx.wire(CpuiReturn, &[retaddr, x], None);
    fx.func_proto = ProtoFacts { input_locked: false, output_locked: true, param_types: vec![], output_type: Some(f4) };
    assert_eq!(pick(&mut fx, u, ret, 1), 1);
    // A call's output (write edge) scored against its locked output type
    let outcall = fx.wire(CpuiCall, &[callee], Some((4, u)));
    fx.protos.insert(
        outcall,
        ProtoFacts { input_locked: false, output_locked: true, param_types: vec![], output_type: Some(i4) },
    );
    assert_eq!(pick(&mut fx, u, outcall, -1), 0);
}

#[test]
fn a_pointer_to_a_union_is_scored_through_load_and_store() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let (f4, unk) = (fx.float4, fx.unk4);
    let pu = fx.ptr(u);
    let p = fx.reg(0, 8, pu);
    let space = fx.konst(8, RAM.0 as u64);
    // value = *p;  value + 1.0   -> float
    let ld = fx.wire(CpuiLoad, &[space, p], Some((4, unk)));
    let v = fx.out(ld);
    let y = fx.reg(8, 4, f4);
    let _ = fx.wire(CpuiFloatAdd, &[v, y], Some((4, f4)));
    let sc = ScoreUnionFields::for_edge(&mut fx, pu, ld, 1).unwrap();
    assert_eq!(sc.result().field_num(), 1);
    let pf4 = fx.ptr(f4);
    assert_eq!(sc.result().datatype(), pf4);
    // *p = (int)q  -> integer
    let q = fx.reg(16, 4, fx.int4);
    let q2 = fx.reg(24, 4, fx.int4);
    let sum = fx.bin(CpuiIntMult, q, q2, 4, fx.int4);
    let space2 = fx.konst(8, RAM.0 as u64);
    let p2 = fx.reg(32, 8, pu);
    let st = fx.wire(CpuiStore, &[space2, p2, sum], None);
    assert_eq!(pick(&mut fx, pu, st, 1), 0);
    // A pointer is never resolved "up" and a MULTIEQUAL write is never resolved
    let pcopy = fx.wire(CpuiCopy, &[p], Some((8, pu)));
    assert_eq!(pick(&mut fx, pu, pcopy, -1), -1);
}

#[test]
fn pointer_arithmetic_on_arrays_of_unions_is_left_alone() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    let pu = fx.ptr(u);
    let p = fx.reg(0, 8, pu);
    // p + 4 steps over whole unions (the size of the union is 4): an array of unions
    let four = fx.konst(8, 4);
    let add = fx.wire(CpuiIntAdd, &[p, four], Some((8, pu)));
    assert_eq!(pick(&mut fx, pu, add, 0), -1);
    // so does p + i*8
    let i = fx.reg(8, 8, fx.int4);
    let k8 = fx.konst(8, 8);
    let scaled = fx.bin(CpuiIntMult, i, k8, 8, fx.int4);
    let add2 = fx.wire(CpuiIntAdd, &[p, scaled], Some((8, pu)));
    assert_eq!(pick(&mut fx, pu, add2, 0), -1);
    // and PTRADD with a large enough element size
    let idx = fx.reg(16, 8, fx.int4);
    let k4 = fx.konst(8, 4);
    let pa = fx.wire(CpuiPtradd, &[p, idx, k4], Some((8, pu)));
    assert_eq!(pick(&mut fx, pu, pa, 0), -1);
}

#[test]
fn ptrsub_into_a_union_of_structures_picks_the_structure() {
    let mut fx = fx();
    let (i4, unk) = (fx.int4, fx.unk4);
    let s = fx.struct_of("s", &[("x", i4), ("y", i4)]);
    let i8 = fx.tf.get_base(8, Metatype::Int).unwrap();
    let u2 = fx.union_of("u2", &[("s", s), ("raw", i8)]);
    let pu2 = fx.ptr(u2);
    let p = fx.reg(0, 8, pu2);
    let four = fx.konst(8, 4);
    let ps = fx.wire(CpuiPtrsub, &[p, four], Some((8, unk)));
    let sc = ScoreUnionFields::for_edge(&mut fx, pu2, ps, 0).unwrap();
    assert_eq!(sc.result().field_num(), 0);
    let ps_s = fx.ptr(s);
    assert_eq!(sc.result().datatype(), ps_s);
}

#[test]
fn a_union_varnode_of_the_wrong_size_is_penalised() {
    let mut fx = fx();
    let (u, _) = u_and_var(&mut fx);
    // The edge's varnode is 8 bytes but the union is 4: no trial is created for any of them and
    // each scores -10; the whole union also carries the -1 handicap for a non-pointer, so the
    // first field wins
    let wide = fx.reg(8, 8, fx.unk4);
    let op = fx.wire(CpuiCopy, &[wide], Some((8, fx.unk4)));
    let sc = ScoreUnionFields::for_edge(&mut fx, u, op, 0).unwrap();
    assert_eq!(sc.result().field_num(), 0);
}

// ---- truncation ------------------------------------------------------------------------------

#[test]
fn subpiece_of_a_union_resolves_a_matching_field() {
    let mut fx = fx();
    let (i4, i8, unk) = (fx.int4, fx.tf.get_base(8, Metatype::Int).unwrap(), fx.unk4);
    let f4 = fx.float4;
    let u8_ = fx.union_of("u8", &[("whole", i8), ("lo", i4), ("flt", f4)]);
    let x = fx.reg(0, 8, u8_);
    let zero = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[x, zero], Some((4, unk)));
    // the SUBPIECE result is added to a float: the float field wins over the int field of the
    // same size and offset
    let y = fx.reg(16, 4, f4);
    let so = fx.out(sub);
    let _ = fx.wire(CpuiFloatAdd, &[so, y], Some((4, f4)));
    let sc = ScoreUnionFields::for_subpiece(&mut fx, u8_, 0, sub).unwrap();
    assert_eq!(sc.result().field_num(), 2);
    assert_eq!(sc.result().datatype(), f4);
    // via the cache-aware entry point
    let got = resolve_truncation(&mut fx, u8_, 0, sub, 1).unwrap();
    assert_eq!(got, Some((2, 0)));
    assert_eq!(fx.get_union_resolution(u8_, sub, 1).unwrap().field_num(), 2);
    // and the cached value is what find_truncation reports for it
    assert_eq!(find_truncation(&fx, u8_, 0, 4, sub, 1).unwrap(), Some((2, 0)));
    // spanning more than the field is not found
    assert_eq!(find_truncation(&fx, u8_, 2, 4, sub, 1).unwrap(), None);
    // no scoring is done by find_truncation
    let sub2 = fx.wire(CpuiSubpiece, &[x, zero], Some((4, unk)));
    assert_eq!(find_truncation(&fx, u8_, 0, 4, sub2, 1).unwrap(), None);
    // the context entry points the TypeOps use give the same answer
    use crate::decompiler::core::typeop::TypeOpContext;
    assert_eq!(fx.union_find_truncation(u8_, 0, 4, sub, 1).unwrap(), Some((f4, 0)));
    assert_eq!(fx.union_resolve_truncation(u8_, 0, sub, 1).unwrap(), Some((f4, 0)));
}

#[test]
fn implied_truncation_of_a_union_symbol() {
    let mut fx = fx();
    let (i4, i8, unk) = (fx.int4, fx.tf.get_base(8, Metatype::Int).unwrap(), fx.unk4);
    let s = fx.struct_of("s", &[("x", i4), ("y", fx.float4)]);
    let u8_ = fx.union_of("u8", &[("raw", i8), ("s", s)]);
    // a 4 byte varnode at offset 4 of an 8 byte union symbol, read as a float
    let v = fx.reg(4, 4, unk);
    let f = fx.reg(16, 4, fx.float4);
    let fadd = fx.wire(CpuiFloatAdd, &[v, f], Some((4, fx.float4)));
    let got = resolve_truncation(&mut fx, u8_, 4, fadd, 0).unwrap();
    // the structure's second field matches the float add: the field index and the offset
    // that is left to resolve inside it
    assert_eq!(got, Some((1, 4)));
    let cached = fx.get_union_resolution(u8_, fadd, 0).unwrap();
    assert_eq!(cached.field_num(), 1);
    assert_eq!(cached.datatype(), fx.float4); // narrowed to the exact piece
    // asking again reads the cache
    assert_eq!(resolve_truncation(&mut fx, u8_, 4, fadd, 0).unwrap(), Some((1, 4)));
    // through a partial union the offset is added
    let part = fx.tf.get_type_partial_union(u8_, 4, 4).unwrap();
    assert_eq!(resolve_truncation(&mut fx, part, 0, fadd, 0).unwrap(), Some((1, 4)));
    // other data-types have no field to give
    assert_eq!(resolve_truncation(&mut fx, i4, 0, fadd, 0).unwrap(), None);
    assert_eq!(find_truncation(&fx, i4, 0, 4, fadd, 0).unwrap(), None);
    // structures answer through the factory
    assert_eq!(find_truncation(&fx, s, 4, 4, fadd, 0).unwrap(), Some((1, 0)));
}

#[test]
fn partial_union_resolves_to_a_matching_piece_and_updates_the_cache() {
    let mut fx = fx();
    let (i4, i8, f4) = (fx.int4, fx.tf.get_base(8, Metatype::Int).unwrap(), fx.float4);
    let u8_ = fx.union_of("u8", &[("a", i8), ("b", i4), ("c", f4)]);
    let x = fx.reg(0, 8, u8_);
    let zero = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[x, zero], Some((4, fx.unk4)));
    let part = fx.tf.get_type_partial_union(u8_, 0, 4).unwrap();
    // read as a float by FLOAT_ADD
    let y = fx.reg(16, 4, f4);
    let w = fx.reg(24, 4, part);
    let fadd = fx.wire(CpuiFloatAdd, &[w, y], Some((4, f4)));
    let res = resolve_in_flow(&mut fx, part, fadd, 0).unwrap();
    assert_eq!(res, f4);
    // a partial that nothing can narrow falls back to its stripped form
    let part_odd = fx.tf.get_type_partial_union(u8_, 2, 4).unwrap();
    let z = fx.reg(32, 4, part_odd);
    let cp = fx.wire(CpuiCopy, &[z], Some((4, fx.unk4)));
    let stripped = fx.tf.stripped(part_odd).unwrap();
    assert_eq!(resolve_in_flow(&mut fx, part_odd, cp, 0).unwrap(), stripped);
    // (and it is cached)
    assert_eq!(fx.get_union_resolution(part_odd, cp, 0).unwrap().datatype(), stripped);
    let _ = sub;
}

// ---- bitfield expressions --------------------------------------------------------------------

/// `struct bits { int4 pad; u1 lo:4; u1 hi:4; }`: a structure (size 8) with two bitfields in the byte
/// at offset 4, `lo` in its low nibble and `hi` in its high one.
fn bitfield_struct(fx: &mut Fx) -> TypeId {
    let i4 = fx.int4;
    let st = fx.tf.get_type_struct("bits").unwrap();
    let mut fd = vec![TypeField::new(-1, -1, "pad", i4)];
    let u1 = fx.tf.get_base(1, Metatype::Uint).unwrap();
    let mut bf = vec![
        TypeBitField::new(1, 4, false, "lo", u1), // placed after the first (and only) field
        TypeBitField::new(1, 4, false, "hi", u1),
    ];
    fx.tf.assign_raw_struct_fields(st, &mut fd, &mut bf).unwrap();
    st
}

#[test]
fn pull_and_insert_expressions_recover_the_bitfield() {
    let mut fx = fx();
    let st = bitfield_struct(&mut fx);
    let size = fx.tf.get(st).size();
    assert_eq!(size, 8);
    let hi = Some(BitFieldRef { container: st, index: 1 });
    let lo = Some(BitFieldRef { container: st, index: 0 });
    assert_eq!(fx.tf.get(st).as_struct().unwrap().bitfields[1].name, "hi");
    let unk = fx.unk4;
    // A symbol-backed varnode of the structure's type: pull bits 36..40 (`hi`) out of it
    let x = fx.reg(0, size, st);
    let (least, width) = (fx.konst(4, 36), fx.konst(4, 4));
    let pull = fx.wire(CpuiZpull, &[x, least, width], Some((1, unk)));
    fx.hsyms.insert(x, HighSymbol { symbol: Default::default(), ty: st, offset: 0 });
    assert_eq!(BitFieldExpression::get_pull_field(&mut fx, pull).unwrap(), hi);
    let pe = PullExpression::new(&mut fx, pull).unwrap();
    assert_eq!(pe.pull_op, pull);
    assert_eq!(pe.expr.bitfield, hi);
    assert!(pe.expr.is_valid());
    assert_eq!((pe.expr.the_struct, pe.expr.byte_range_offset, pe.expr.offset_to_bit_struct), (Some(st), 0, 0));
    assert!(pe.symbol.is_some());
    assert!(pe.load_op.is_none());
    // the low nibble
    let (least0, width0) = (fx.konst(4, 32), fx.konst(4, 4));
    let pull_lo = fx.wire(CpuiSpull, &[x, least0, width0], Some((1, unk)));
    assert_eq!(BitFieldExpression::get_pull_field(&mut fx, pull_lo).unwrap(), lo);
    // bits straddling two bitfields do not name one
    let (least2, width2) = (fx.konst(4, 34), fx.konst(4, 4));
    let pull_bad = fx.wire(CpuiZpull, &[x, least2, width2], Some((1, unk)));
    assert_eq!(BitFieldExpression::get_pull_field(&mut fx, pull_bad).unwrap(), None);
    assert!(!PullExpression::new(&mut fx, pull_bad).unwrap().expr.is_valid());
    // A varnode without a symbol: nothing is recovered
    let y = fx.reg(64, size, st);
    let (l3, w3) = (fx.konst(4, 36), fx.konst(4, 4));
    let pull2 = fx.wire(CpuiZpull, &[y, l3, w3], Some((1, unk)));
    let none = PullExpression::new(&mut fx, pull2).unwrap();
    assert!(!none.expr.is_valid());
    assert!(none.symbol.is_none());
    // The input is written by a LOAD of a pointer to the structure
    let ptr = fx.reg(128, 8, unk);
    let sp = fx.konst(8, RAM.0 as u64);
    let ld = fx.wire(CpuiLoad, &[sp, ptr], Some((size, st)));
    let loaded = fx.out(ld);
    let (l4, w4) = (fx.konst(4, 36), fx.konst(4, 4));
    let pull3 = fx.wire(CpuiZpull, &[loaded, l4, w4], Some((1, unk)));
    let pl = PullExpression::new(&mut fx, pull3).unwrap();
    assert_eq!(pl.expr.bitfield, hi);
    assert_eq!(pl.load_op, Some(ld));
    assert_eq!(pl.struct_ptr, Some(ptr));
    assert!(pl.symbol.is_none());
    // Not a structure at all
    let plain = fx.reg(256, 4, fx.int4);
    fx.hsyms.insert(plain, HighSymbol { symbol: Default::default(), ty: fx.int4, offset: 0 });
    let (l5, w5) = (fx.konst(4, 4), fx.konst(4, 4));
    let pull4 = fx.wire(CpuiZpull, &[plain, l5, w5], Some((1, unk)));
    assert!(!PullExpression::new(&mut fx, pull4).unwrap().expr.is_valid());

    // INSERT into a symbol-backed varnode
    let dest = fx.reg(300, size, st);
    let val = fx.reg(320, 1, unk);
    let (pos, sz) = (fx.konst(4, 36), fx.konst(4, 4));
    let ins = fx.wire(CpuiInsert, &[dest, val, pos, sz], Some((size, st)));
    let out = fx.out(ins);
    fx.hsyms.insert(out, HighSymbol { symbol: Default::default(), ty: st, offset: 0 });
    let ie = InsertExpression::new(&mut fx, ins).unwrap();
    assert_eq!(ie.insert_op, ins);
    assert_eq!(ie.expr.bitfield, hi);
    assert!(ie.symbol.is_some());

    // INSERT whose result is STOREd through a pointer to the structure
    let dest2 = fx.konst(size, 0); // a constant destination: nothing is preserved
    let (pos2, sz2) = (fx.konst(4, 32), fx.konst(4, 4));
    let val2 = fx.reg(340, 1, unk);
    let ins2 = fx.wire(CpuiInsert, &[dest2, val2, pos2, sz2], Some((size, st)));
    let o2 = fx.out(ins2);
    let (sp2, p2) = (fx.konst(8, RAM.0 as u64), fx.reg(360, 8, unk));
    let store = fx.wire(CpuiStore, &[sp2, p2, o2], None);
    let se = InsertStoreExpression::new(&mut fx, store).unwrap();
    assert_eq!(se.insert_op, Some(ins2));
    assert!(se.load_op.is_none());
    assert_eq!(se.struct_ptr, Some(p2));
    assert_eq!(se.expr.bitfield, lo);
    // ... with a LOAD of the surrounding structure as the destination
    let (sp3, p3) = (fx.konst(8, RAM.0 as u64), fx.reg(380, 8, unk));
    let ld3 = fx.wire(CpuiLoad, &[sp3, p3], Some((size, st)));
    let d3 = fx.out(ld3);
    let (pos3, sz3) = (fx.konst(4, 36), fx.konst(4, 4));
    let val3 = fx.reg(400, 1, unk);
    let ins3 = fx.wire(CpuiInsert, &[d3, val3, pos3, sz3], Some((size, st)));
    let o3 = fx.out(ins3);
    let (sp4, p4) = (fx.konst(8, RAM.0 as u64), fx.reg(420, 8, unk));
    let store3 = fx.wire(CpuiStore, &[sp4, p4, o3], None);
    let se3 = InsertStoreExpression::new(&mut fx, store3).unwrap();
    assert_eq!(se3.load_op, Some(ld3));
    assert_eq!(se3.expr.bitfield, hi);
}

#[test]
fn insert_masks() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (dest, val) = (fx.reg(0, 4, unk), fx.reg(8, 4, unk));
    let (pos, sz) = (fx.konst(4, 4), fx.konst(4, 8));
    let ins = fx.wire(CpuiInsert, &[dest, val, pos, sz], Some((4, unk)));
    assert_eq!(InsertExpression::get_lsb_mask(&fx, ins).unwrap(), 0xff);
    assert_eq!(InsertExpression::get_range_mask(&fx, ins).unwrap(), 0xff0);
    // a 64 bit insert covers every bit
    let (pos2, sz2) = (fx.konst(4, 0), fx.konst(4, 64));
    let ins2 = fx.wire(CpuiInsert, &[dest, val, pos2, sz2], Some((8, unk)));
    assert_eq!(InsertExpression::get_lsb_mask(&fx, ins2).unwrap(), u64::MAX);
    assert_eq!(InsertExpression::get_range_mask(&fx, ins2).unwrap(), u64::MAX);
}

#[test]
fn insert_expressions_that_do_not_fit_the_pattern_are_invalid() {
    let mut fx = fx();
    let unk = fx.unk4;
    let (sp, ptr) = (fx.konst(8, RAM.0 as u64), fx.reg(0, 8, unk));
    // STORE of a value not written by an INSERT
    let v = fx.reg(8, 4, unk);
    let st = fx.wire(CpuiStore, &[sp, ptr, v], None);
    let e = InsertStoreExpression::new(&mut fx, st).unwrap();
    assert!(!e.expr.is_valid());
    assert!(e.insert_op.is_none());
    // STORE of a value written by something else
    let add = fx.bin(CpuiIntAdd, v, v, 4, unk);
    let sp2 = fx.konst(8, RAM.0 as u64);
    let st2 = fx.wire(CpuiStore, &[sp2, ptr, add], None);
    let e2 = InsertStoreExpression::new(&mut fx, st2).unwrap();
    assert!(!e2.expr.is_valid());
    assert!(e2.insert_op.is_some());
    // INSERT whose destination is neither a constant nor a LOAD
    let (pos, sz) = (fx.konst(4, 0), fx.konst(4, 4));
    let dest = fx.reg(16, 4, unk);
    let insop = fx.wire(CpuiInsert, &[dest, v, pos, sz], Some((4, unk)));
    let insout = fx.out(insop);
    let sp3 = fx.konst(8, RAM.0 as u64);
    let st3 = fx.wire(CpuiStore, &[sp3, ptr, insout], None);
    let e3 = InsertStoreExpression::new(&mut fx, st3).unwrap();
    assert!(!e3.expr.is_valid());
    assert!(e3.load_op.is_none());
    // InsertExpression without a symbol
    let ie = InsertExpression::new(&mut fx, insop).unwrap();
    assert!(!ie.expr.is_valid());
    assert!(ie.symbol.is_none());
}

#[test]
fn recover_structure_pointer_looks_through_a_ptrsub() {
    let mut fx = fx();
    let st = bitfield_struct(&mut fx);
    let size = fx.tf.get(st).size();
    let unk = fx.unk4;
    let base = fx.reg(0, 8, unk);
    let k4 = fx.konst(8, 4);
    let ptrsub = fx.bin(CpuiPtrsub, base, k4, 8, unk);
    let mut e = BitFieldExpression::default();
    e.the_struct = Some(st);
    // offset 0 and an exactly struct-sized varnode: the varnode itself
    let whole = fx.reg(32, size, st);
    assert_eq!(e.recover_structure_pointer(&fx, whole, 0), Some(whole));
    // a PTRSUB with the same offset is looked through
    assert_eq!(e.recover_structure_pointer(&fx, ptrsub, 4), Some(base));
    // a PTRSUB with another offset, or a non-zero offset on a plain varnode, is not recoverable
    assert_eq!(e.recover_structure_pointer(&fx, ptrsub, 8), None);
    assert_eq!(e.recover_structure_pointer(&fx, base, 4), None);
    // offset 0 on a pointer not sized like the struct: the varnode itself
    assert_eq!(e.recover_structure_pointer(&fx, base, 0), Some(base));
}

#[test]
fn get_structures_walks_nested_structures_and_partials() {
    let mut fx = fx();
    let (i4, u1) = (fx.int4, fx.tf.get_base(1, Metatype::Uint).unwrap());
    // inner { u1 a; u1 b; u1 c; u1 d } nested at offset 4 of outer { i4 pad; inner in; }
    let inner = fx.struct_of("inner", &[("a", u1), ("b", u1), ("c", u1), ("d", u1)]);
    let outer = fx.struct_of("outer", &[("pad", i4), ("in", inner)]);
    let mut e = BitFieldExpression::default();
    // bit 8 is byte 1 of the range starting at byte 4: inner.b, whose structure is `inner`
    e.get_structures(&mut fx, outer, 4, 8, false).unwrap();
    assert_eq!(e.the_struct, Some(inner));
    assert_eq!(e.byte_range_offset, 4);
    assert_eq!(e.offset_to_bit_struct, 4);
    // a partial structure adds its offset
    let part = fx.tf.get_type_partial_struct(outer, 4, 4).unwrap();
    let mut e2 = BitFieldExpression::default();
    e2.get_structures(&mut fx, part, 0, 0, false).unwrap();
    assert_eq!(e2.the_struct, Some(inner));
    assert_eq!(e2.byte_range_offset, 4);
    // big endian counts bytes from the other end
    let mut e3 = BitFieldExpression::default();
    e3.get_structures(&mut fx, outer, 0, 0, true).unwrap();
    assert_eq!(e3.the_struct, Some(inner)); // offset = 0 + (8 - 0 - 1) = 7: inner.d
    assert_eq!(e3.offset_to_bit_struct, 4);
    // beyond the end there is no nested structure: the outer one stays
    let mut e3b = BitFieldExpression::default();
    e3b.get_structures(&mut fx, outer, 4, 0, true).unwrap();
    assert_eq!(e3b.the_struct, Some(outer));
    // a negative initial offset is zero; anything else is not a structure
    let mut e4 = BitFieldExpression::default();
    e4.get_structures(&mut fx, i4, -1, 0, false).unwrap();
    assert_eq!(e4.the_struct, None);
    assert_eq!(e4.byte_range_offset, 0);
}

