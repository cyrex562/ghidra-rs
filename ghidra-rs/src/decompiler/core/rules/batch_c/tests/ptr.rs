//! `RulePtrArith` (with `AddTreeState`), `RuleStructOffset0`, `RulePushPtr`, `RulePtraddUndo`,
//! `RulePtrsubUndo` and `RuleExtensionPush`.

use super::*;
use crate::decompiler::core::fspec::tests::struct_of;
use crate::decompiler::core::fspec::tests::toy::RAM;

/// `struct S { int4 a @0; int4 b @4 }` and a pointer to it.
fn struct_ptr(f: &mut Fx<'_>) -> (TypeId, TypeId) {
    let int4 = f.w.t("int4");
    let s = struct_of(&mut f.w.types, "S", &[("a", int4), ("b", int4)]);
    let ps = f.w.ptr(s);
    (s, ps)
}

/// A pointer to `int4`.
fn int_ptr(f: &mut Fx<'_>) -> TypeId {
    let int4 = f.w.t("int4");
    f.w.ptr(int4)
}

// ================================================================================================
// RulePtrArith
// ================================================================================================

#[test]
fn ptr_arith_turns_a_scaled_index_into_a_ptradd() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c4 = f.c(4, 4);
    let (_, m) = f.op(CpuiIntMult, 4, &[i, c4]);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, m]);
    f.user(out);
    // p + i*4  =>  PTRADD(p, i, 4)
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    assert!(f.is_dead(add));
    let ptradd = f.def(out);
    let ins = f.ins(ptradd);
    assert_eq!((f.code(ptradd), ins[0], ins[1]), (CpuiPtradd, p, i));
    assert_eq!((f.size(ins[2]), f.val(ins[2])), (4, 4));
}

#[test]
fn ptr_arith_scales_a_constant_that_is_a_multiple_into_the_index() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c4 = f.c(4, 4);
    let (_, m) = f.op(CpuiIntMult, 4, &[i, c4]);
    let c8 = f.c(4, 8);
    let (_, t1) = f.op(CpuiIntAdd, 4, &[m, c8]);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, t1]);
    f.user(out);
    // p + (i*4 + 8)  =>  PTRADD(p, i + 2, 4)
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let ptradd = f.def(out);
    let ins = f.ins(ptradd);
    assert_eq!((f.code(ptradd), ins[0], f.val(ins[2])), (CpuiPtradd, p, 4));
    let index = f.def(ins[1]);
    let iins = f.ins(index);
    assert_eq!((f.code(index), iins[0], f.val(iins[1])), (CpuiIntAdd, i, 2));
}

#[test]
fn ptr_arith_turns_a_constant_offset_into_a_field_access() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let c4 = f.c(4, 4);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, c4]);
    f.user(out);
    // p + 4  =>  PTRSUB(p, 4)  (the field b)
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let sub = f.def(out);
    let ins = f.ins(sub);
    assert_eq!((f.code(sub), ins[0], f.size(ins[1]), f.val(ins[1])), (CpuiPtrsub, p, 4, 4));
    assert!(f.fd.graph.ir.obank[sub].stops_type_propagation());
}

#[test]
fn ptr_arith_keeps_the_remainder_inside_a_field() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let c5 = f.c(4, 5);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, c5]);
    f.user(out);
    // p + 5 reaches one byte into the field b: PTRSUB(p, 4) + 1
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let sum = f.def(out);
    assert_eq!(f.code(sum), CpuiIntAdd);
    let ins = f.ins(sum);
    assert_eq!(f.val(ins[1]), 1);
    let sub = f.def(ins[0]);
    assert_eq!((f.code(sub), f.val(f.ins(sub)[1])), (CpuiPtrsub, 4));
}

#[test]
fn ptr_arith_converts_a_pointer_to_a_unit_into_a_ptradd() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let ch = f.w.t("int1");
    let pt = f.w.ptr(ch);
    let (p, j) = (f.typed(4, pt), f.inp(4));
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, j]);
    f.set_type(out, pt);
    f.user(out);
    // a pointer to single bytes: every added term is a multiple
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let ins = f.ins(add);
    assert_eq!((f.code(add), ins[0], ins[1]), (CpuiPtradd, p, j));
    assert_eq!((f.size(ins[2]), f.val(ins[2])), (4, 1));
}

#[test]
fn ptr_arith_declines_before_type_recovery_and_without_a_pointer() {
    let t = toy();
    let mut f = fx(&t);
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c4 = f.c(4, 4);
    let (_, m) = f.op(CpuiIntMult, 4, &[i, c4]);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, m]);
    f.user(out);
    f.assert_no_change(&mut RulePtrArith::new("analysis"), add);
    f.fd.start_type_recovery();
    // plain integers
    let (x, y) = (f.inp(4), f.inp(4));
    let (add2, out2) = f.op(CpuiIntAdd, 4, &[x, y]);
    f.user(out2);
    f.assert_no_change(&mut RulePtrArith::new("analysis"), add2);
}

#[test]
fn ptr_arith_waits_for_the_pointer_to_be_pushed_to_the_bottom() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, a_, b) = (f.typed(4, pt), f.inp(4), f.inp(4));
    let (t1, v1) = f.op(CpuiIntAdd, 4, &[p, a_]);
    let (_, v2) = f.op(CpuiIntAdd, 4, &[v1, b]);
    f.user(v2);
    // p + a is only read by another add: RulePushPtr goes first
    f.assert_no_change(&mut RulePtrArith::new("analysis"), t1);
}

#[test]
fn ptr_arith_declines_a_term_that_is_not_a_multiple_of_the_element() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c2 = f.c(4, 2);
    let (_, m) = f.op(CpuiIntMult, 4, &[i, c2]);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, m]);
    f.user(out);
    // an int4 has no component at an odd index scale
    f.assert_no_change(&mut RulePtrArith::new("analysis"), add);
}

#[test]
fn ptr_arith_distributes_a_scale_over_a_sum_inside_a_structure() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let (p, i) = (f.typed(4, ps), f.inp(4));
    let c1 = f.c(4, 1);
    let (_, s) = f.op(CpuiIntAdd, 4, &[i, c1]);
    let c2 = f.c(4, 2);
    let (scaled, sv) = f.op(CpuiIntMult, 4, &[s, c2]);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, sv]);
    f.user(out);
    // p + (i + 1) * 2 inside a structure: the multiply is distributed, (i + 1) * 2 = i*2 + 2, then
    // the pointer is rebuilt as PTRSUB(p, 0) + (i*2 + 2)
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    assert_eq!(f.code(scaled), CpuiIntAdd, "the multiply became the distributed sum");
    let sum = f.def(out);
    assert_eq!(f.code(sum), CpuiIntAdd);
    let ins = f.ins(sum);
    let sub = f.def(ins[0]);
    assert_eq!((f.code(sub), f.ins(sub)[0], f.val(f.ins(sub)[1])), (CpuiPtrsub, p, 0));
    assert_eq!(ins[1], sv);
    let dist = f.ins(scaled);
    assert_eq!(f.val(dist[1]), 2);
    let times = f.def(dist[0]);
    assert_eq!((f.code(times), f.ins(times)[0]), (CpuiIntMult, i));
}

#[test]
fn ptr_arith_uses_the_other_form_of_a_relative_pointer() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (s, _) = struct_ptr(&mut f);
    let int4 = f.w.t("int4");
    // a pointer to the int4 b that is 4 bytes into S
    let rel = f.w.types.get_type_pointer_rel_named(4, s, int4, 1, 4, "relptr").unwrap();
    let p = f.typed(4, rel);
    let c4 = f.c(4, 4);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, c4]);
    f.user(out);
    // reading it as a pointer into S puts p + 4 at the end of S, so the pointer to int4 is used:
    // p + 4 is the next element, PTRADD(p, 1, 4)
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let ptradd = f.def(out);
    let ins = f.ins(ptradd);
    assert_eq!((f.code(ptradd), ins[0], f.val(ins[1]), f.val(ins[2])), (CpuiPtradd, p, 1, 4));
}

#[test]
fn ptr_arith_rebases_a_relative_pointer_on_its_parent() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (s, _) = struct_ptr(&mut f);
    let int4 = f.w.t("int4");
    let rel = f.w.types.get_type_pointer_rel_named(4, s, int4, 1, 4, "relptr").unwrap();
    let p = f.typed(4, rel);
    let c1 = f.c(4, 1);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, c1]);
    f.user(out);
    // p + 1 is one byte into the field b: PTRSUB(p, 0) + 1
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let sum = f.def(out);
    let ins = f.ins(sum);
    assert_eq!((f.code(sum), f.val(ins[1])), (CpuiIntAdd, 1));
    let sub = f.def(ins[0]);
    assert_eq!((f.code(sub), f.ins(sub)[0], f.val(f.ins(sub)[1])), (CpuiPtrsub, p, 0));
}

// ================================================================================================
// Pointers into the symbols of a space (TypeSpacebase)
// ================================================================================================

/// A global symbol `S g` at `RAM:0x1000` and a pointer into the space; returns the pointer type.
fn global_struct(f: &mut Fx<'_>) -> TypeId {
    let (s, _) = struct_ptr(f);
    let glb = f.w.db.global_scope().unwrap();
    f.w.db
        .add_symbol_at(glb, "g", s, &a(RAM, 0x1000), &Address::invalid(), f.w.arch.spaces(), &f.w.types)
        .unwrap();
    let sb = f.w.types.get_type_spacebase(RAM, Address::invalid()).unwrap();
    f.w.ptr(sb)
}

#[test]
fn ptr_arith_finds_the_symbol_a_constant_address_falls_in() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let spb = global_struct(&mut f);
    let p = f.typed(4, spb);
    let addr = f.c(4, 0x1004);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, addr]);
    f.user(out);
    // spacebase + 0x1004 is the field b of the symbol g at 0x1000: PTRSUB(spacebase, 0x1000) + 4
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let sum = f.def(out);
    assert_eq!(f.code(sum), CpuiIntAdd);
    let ins = f.ins(sum);
    assert_eq!(f.val(ins[1]), 4);
    let sub = f.def(ins[0]);
    let sins = f.ins(sub);
    assert_eq!((f.code(sub), sins[0], f.val(sins[1])), (CpuiPtrsub, p, 0x1000));
}

#[test]
fn ptr_arith_pretends_there_is_something_where_no_symbol_is_mapped() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let spb = global_struct(&mut f);
    // the global scope owns the address, as `Architecture::buildGlobalScope` makes it own all of ram
    let glb = f.w.db.global_scope().unwrap();
    f.w.db.add_range(glb, RAM, 0, 0xffff);
    let p = f.typed(4, spb);
    let addr = f.c(4, 0x5000);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, addr]);
    f.user(out);
    // no symbol there: getSubType answers an unknown byte at offset 0, so the whole address is
    // the offset of the PTRSUB
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 1);
    let sub = f.def(out);
    let ins = f.ins(sub);
    assert_eq!((f.code(sub), ins[0], f.val(ins[1])), (CpuiPtrsub, p, 0x5000));
}

#[test]
fn ptr_arith_finds_no_component_where_the_scope_does_not_own_the_address() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let spb = global_struct(&mut f);
    let p = f.typed(4, spb);
    let addr = f.c(4, 0x5000);
    let (add, out) = f.op(CpuiIntAdd, 4, &[p, addr]);
    f.user(out);
    // 12.2 `TypeSpacebase::getSubType` answers null for an address outside the scope: no symbol and
    // not even an unknown byte, so there is nothing to build a PTRSUB on
    assert_eq!(f.apply(&mut RulePtrArith::new("analysis"), add), 0);
}

// ================================================================================================
// RuleStructOffset0
// ================================================================================================

/// A `LOAD` of `size` bytes through `ptr`.
fn load_of(f: &mut Fx<'_>, ptr: VarnodeId, size: i32) -> OpId {
    let space = f.c(4, 0);
    f.op(CpuiLoad, size, &[space, ptr]).0
}

#[test]
fn struct_offset0_drills_into_the_first_field() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let load = load_of(&mut f, p, 4);
    // a 4 byte load through a pointer to {int4, int4} reads the first field
    assert_eq!(f.apply(&mut RuleStructOffset0::new("analysis"), load), 1);
    let sub = f.def(f.ins(load)[1]);
    let ins = f.ins(sub);
    assert_eq!((f.code(sub), ins[0], f.size(ins[1]), f.val(ins[1])), (CpuiPtrsub, p, 4, 0));
    assert!(f.fd.graph.ir.obank[sub].stops_type_propagation());
}

#[test]
fn struct_offset0_works_for_a_store_and_for_an_array() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let v = f.inp(4);
    let space = f.c(4, 0);
    let store = f.op_noout(CpuiStore, &[space, p, v]);
    assert_eq!(f.apply(&mut RuleStructOffset0::new("analysis"), store), 1);
    assert_eq!(f.code(f.def(f.ins(store)[1])), CpuiPtrsub);

    let int4 = f.w.t("int4");
    let arr = f.w.types.get_type_array(4, int4).unwrap();
    let pa = f.w.ptr(arr);
    let q = f.typed(4, pa);
    let load = load_of(&mut f, q, 4);
    assert_eq!(f.apply(&mut RuleStructOffset0::new("analysis"), load), 1);
    assert_eq!(f.code(f.def(f.ins(load)[1])), CpuiPtrsub);
}

#[test]
fn struct_offset0_drills_through_the_parent_of_a_relative_pointer() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (s, _) = struct_ptr(&mut f);
    let int4 = f.w.t("int4");
    // a pointer to the field b, relative to the structure that contains it
    let rel = f.w.types.get_type_pointer_rel_named(4, s, int4, 1, 4, "relptr").unwrap();
    let p = f.typed(4, rel);
    let load = load_of(&mut f, p, 4);
    assert_eq!(f.apply(&mut RuleStructOffset0::new("analysis"), load), 1);
    let sub = f.def(f.ins(load)[1]);
    let ins = f.ins(sub);
    assert_eq!((f.code(sub), ins[0], f.val(ins[1])), (CpuiPtrsub, p, 0));
}

#[test]
fn struct_offset0_declines_what_does_not_fit_the_first_element() {
    let t = toy();
    let mut f = fx(&t);
    // before type recovery
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let early = load_of(&mut f, p, 4);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), early);
    f.fd.start_type_recovery();
    // the load is bigger than the first field
    let big = load_of(&mut f, p, 8);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), big);
    // and bigger than the whole structure
    let bigger = load_of(&mut f, p, 16);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), bigger);
    // a pointer to a plain integer
    let pi = int_ptr(&mut f);
    let q = f.typed(4, pi);
    let plain = load_of(&mut f, q, 4);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), plain);
    // a load of a whole array of more than one element
    let int4 = f.w.t("int4");
    let arr = f.w.types.get_type_array(2, int4).unwrap();
    let pa = f.w.ptr(arr);
    let r = f.typed(4, pa);
    let whole = load_of(&mut f, r, 8);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), whole);
    // not a pointer at all
    let x = f.inp(4);
    let none = load_of(&mut f, x, 4);
    f.assert_no_change(&mut RuleStructOffset0::new("analysis"), none);
}

// ================================================================================================
// RulePushPtr
// ================================================================================================

#[test]
fn push_ptr_moves_the_pointer_to_the_bottom_of_the_sum() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, a_, b) = (f.typed(4, pt), f.inp(4), f.inp(4));
    let (first, v1) = f.op(CpuiIntAdd, 4, &[p, a_]);
    let (second, v2) = f.op(CpuiIntAdd, 4, &[v1, b]);
    f.user(v2);
    // (p + a) + b  =>  p + (b + a)
    assert_eq!(f.apply(&mut RulePushPtr::new("analysis"), first), 1);
    assert!(f.is_dead(first));
    let ins = f.ins(second);
    assert_eq!(ins[0], p);
    let inner = f.def(ins[1]);
    assert_eq!(f.snapshot(inner), (CpuiIntAdd, vec![b, a_]));
}

#[test]
fn push_ptr_duplicates_the_offset_calculation_for_each_use() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, i, b, c) = (f.typed(4, pt), f.inp(4), f.inp(4), f.inp(4));
    let c4 = f.c(4, 4);
    let (_, off) = f.op(CpuiIntMult, 4, &[i, c4]);
    let (first, v1) = f.op(CpuiIntAdd, 4, &[p, off]);
    let (u1, o1) = f.op(CpuiIntAdd, 4, &[v1, b]);
    let (u2, o2) = f.op(CpuiIntAdd, 4, &[v1, c]);
    f.user(o1);
    f.user(o2);
    let mults_before = f.codes().iter().filter(|&&c| c == CpuiIntMult).count();
    assert_eq!(f.apply(&mut RulePushPtr::new("analysis"), first), 1);
    // each of the two sums now has its own copy of i * 4
    let mults_after = f.codes().iter().filter(|&&c| c == CpuiIntMult).count();
    assert_eq!((mults_before, mults_after), (1, 2));
    for u in [u1, u2] {
        let ins = f.ins(u);
        assert_eq!(ins[0], p);
        let inner = f.def(ins[1]);
        assert_eq!(f.code(inner), CpuiIntAdd);
        let mult = f.def(f.ins(inner)[1]);
        assert_eq!((f.code(mult), f.ins(mult)[0]), (CpuiIntMult, i));
    }
}

#[test]
fn push_ptr_declines_when_the_sum_is_used_as_an_address() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, a_) = (f.typed(4, pt), f.inp(4));
    let (first, v1) = f.op(CpuiIntAdd, 4, &[p, a_]);
    load_of(&mut f, v1, 4);
    f.assert_no_change(&mut RulePushPtr::new("analysis"), first);
    // a sum that is only read by an add of another pointer is complete
    let (q, r) = (f.typed(4, pt), f.typed(4, pt));
    let (second, v2) = f.op(CpuiIntAdd, 4, &[q, a_]);
    f.op(CpuiIntAdd, 4, &[v2, r]);
    f.assert_no_change(&mut RulePushPtr::new("analysis"), second);
    // nothing reads the sum
    let (third, _) = f.op(CpuiIntAdd, 4, &[p, a_]);
    f.assert_no_change(&mut RulePushPtr::new("analysis"), third);
}

#[test]
fn push_ptr_declines_before_type_recovery() {
    let t = toy();
    let mut f = fx(&t);
    let pt = int_ptr(&mut f);
    let (p, a_, b) = (f.typed(4, pt), f.inp(4), f.inp(4));
    let (first, v1) = f.op(CpuiIntAdd, 4, &[p, a_]);
    f.op(CpuiIntAdd, 4, &[v1, b]);
    f.assert_no_change(&mut RulePushPtr::new("analysis"), first);
}

// ================================================================================================
// RulePtraddUndo
// ================================================================================================

#[test]
fn ptradd_undo_restores_the_sum_when_the_element_size_is_wrong() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c8 = f.c(4, 8);
    let (op, _) = f.op(CpuiPtradd, 4, &[p, i, c8]);
    // PTRADD(p, i, 8) on a pointer to int4  =>  p + i*8
    assert_eq!(f.apply(&mut RulePtraddUndo::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins[0]), (CpuiIntAdd, p));
    let mult = f.def(ins[1]);
    let mins = f.ins(mult);
    assert_eq!((f.code(mult), mins[0], f.val(mins[1])), (CpuiIntMult, i, 8));
}

#[test]
fn ptradd_undo_restores_the_sum_when_the_base_is_not_a_pointer() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (p, i) = (f.inp(4), f.inp(4));
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtradd, 4, &[p, i, c4]);
    assert_eq!(f.apply(&mut RulePtraddUndo::new("analysis"), op), 1);
    assert_eq!(f.code(op), CpuiIntAdd);
}

#[test]
fn ptradd_undo_restores_the_sum_when_the_index_is_zero() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let p = f.typed(4, pt);
    let c0 = f.c(4, 0);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtradd, 4, &[p, c0, c4]);
    assert_eq!(f.apply(&mut RulePtraddUndo::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins[0], f.val(ins[1])), (CpuiIntAdd, p, 0));
}

#[test]
fn ptradd_undo_keeps_a_ptradd_of_the_right_size() {
    let t = toy();
    let mut f = fx(&t);
    let pt = int_ptr(&mut f);
    let (p, i) = (f.typed(4, pt), f.inp(4));
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtradd, 4, &[p, i, c4]);
    // before type recovery
    f.assert_no_change(&mut RulePtraddUndo::new("analysis"), op);
    f.fd.start_type_recovery();
    f.assert_no_change(&mut RulePtraddUndo::new("analysis"), op);
}

// ================================================================================================
// RulePtrsubUndo
// ================================================================================================

#[test]
fn ptrsub_undo_restores_the_sum_for_a_pointer_to_a_plain_type() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let p = f.typed(4, pt);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtrsub, 4, &[p, c4]);
    f.fd.graph.ir.obank[op].set_stop_type_propagation();
    assert_eq!(f.apply(&mut RulePtrsubUndo::new("analysis"), op), 1);
    assert_eq!(f.snapshot(op), (CpuiIntAdd, vec![p, c4]));
    assert!(!f.fd.graph.ir.obank[op].stops_type_propagation());
}

#[test]
fn ptrsub_undo_lumps_the_constants_added_afterwards() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let pt = int_ptr(&mut f);
    let p = f.typed(4, pt);
    let c4 = f.c(4, 4);
    let (op, v) = f.op(CpuiPtrsub, 4, &[p, c4]);
    let c8 = f.c(4, 8);
    let (add, av) = f.op(CpuiIntAdd, 4, &[v, c8]);
    f.user(av);
    // PTRSUB(p, 4) + 8  =>  p + 12, the second add becoming a copy
    assert_eq!(f.apply(&mut RulePtrsubUndo::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins[0], f.val(ins[1])), (CpuiIntAdd, p, 12));
    assert_eq!(f.snapshot(add), (CpuiCopy, vec![v]));
}

#[test]
fn ptrsub_undo_keeps_a_ptrsub_that_names_a_field() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let (_, ps) = struct_ptr(&mut f);
    let p = f.typed(4, ps);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtrsub, 4, &[p, c4]);
    f.assert_no_change(&mut RulePtrsubUndo::new("analysis"), op);
    // an offset that falls in no field is not a PTRSUB any more
    let c3 = f.c(4, 3);
    let (bad, _) = f.op(CpuiPtrsub, 4, &[p, c3]);
    assert_eq!(f.apply(&mut RulePtrsubUndo::new("analysis"), bad), 1);
    assert_eq!(f.code(bad), CpuiIntAdd);
}

#[test]
fn ptrsub_undo_declines_before_type_recovery() {
    let t = toy();
    let mut f = fx(&t);
    let pt = int_ptr(&mut f);
    let p = f.typed(4, pt);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiPtrsub, 4, &[p, c4]);
    f.assert_no_change(&mut RulePtrsubUndo::new("analysis"), op);
}

#[test]
fn ptrsub_undo_asks_the_symbol_table_about_a_pointer_into_a_space() {
    let t = toy();
    let mut f = fx(&t);
    f.fd.start_type_recovery();
    let spb = global_struct(&mut f);
    let p = f.typed(4, spb);
    // the start of the symbol g: a valid PTRSUB
    let c0 = f.c(4, 0x1000);
    let (ok, _) = f.op(CpuiPtrsub, 4, &[p, c0]);
    f.assert_no_change(&mut RulePtrsubUndo::new("analysis"), ok);
    // inside the symbol, not at its start: not a valid PTRSUB
    let c4 = f.c(4, 0x1004);
    let (bad, _) = f.op(CpuiPtrsub, 4, &[p, c4]);
    assert_eq!(f.apply(&mut RulePtrsubUndo::new("analysis"), bad), 1);
    assert_eq!(f.code(bad), CpuiIntAdd);
    // the start of g, with more than the size of g added afterwards
    let q = f.typed(4, spb);
    let c1000 = f.c(4, 0x1000);
    let (far, fv) = f.op(CpuiPtrsub, 4, &[q, c1000]);
    let c40 = f.c(4, 0x40);
    let (_, fa) = f.op(CpuiIntAdd, 4, &[fv, c40]);
    f.user(fa);
    assert_eq!(f.apply(&mut RulePtrsubUndo::new("analysis"), far), 1);
    assert_eq!(f.code(far), CpuiIntAdd);
    assert_eq!(f.val(f.ins(far)[1]), 0x1040);
}

// ================================================================================================
// RuleExtensionPush
// ================================================================================================

#[test]
fn extension_push_duplicates_an_extension_used_by_two_ptradds() {
    let t = toy();
    let mut f = fx(&t);
    let (x, p1, p2) = (f.inp(4), f.inp(8), f.inp(8));
    let (ext, e) = f.op(CpuiIntZext, 8, &[x]);
    let c4 = f.c(8, 4);
    let (pa, _) = f.op(CpuiPtradd, 8, &[p1, e, c4]);
    let c4b = f.c(8, 4);
    let (pb, _) = f.op(CpuiPtradd, 8, &[p2, e, c4b]);
    assert_eq!(f.apply(&mut RuleExtensionPush::new("analysis"), ext), 1);
    assert!(f.is_dead(ext));
    // each PTRADD reads an extension of its own, right before it
    let (ea, eb) = (f.def(f.ins(pa)[1]), f.def(f.ins(pb)[1]));
    assert_ne!(ea, eb);
    for ext_op in [ea, eb] {
        assert_eq!(f.snapshot(ext_op), (CpuiIntZext, vec![x]));
    }
    assert_eq!(f.codes(), vec![CpuiIntZext, CpuiPtradd, CpuiIntZext, CpuiPtradd]);
}

#[test]
fn extension_push_duplicates_through_adds_that_feed_a_ptradd() {
    let t = toy();
    let mut f = fx(&t);
    let (x, k, p1, p2) = (f.inp(4), f.inp(8), f.inp(8), f.inp(8));
    f.user(x); // the numerand has another use, so the copy of the extension pays off
    let (ext, e) = f.op(CpuiIntSext, 8, &[x]);
    let (_, s1) = f.op(CpuiIntAdd, 8, &[e, k]);
    let (_, s2) = f.op(CpuiIntAdd, 8, &[e, p2]);
    let c = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, s1, c]);
    let c2 = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, s2, c2]);
    assert_eq!(f.apply(&mut RuleExtensionPush::new("analysis"), ext), 1);
    assert!(f.is_dead(ext));
    let exts = f.codes().iter().filter(|&&c| c == CpuiIntSext).count();
    assert_eq!(exts, 2);
}

#[test]
fn extension_push_keeps_an_extension_whose_numerand_has_no_other_use() {
    let t = toy();
    let mut f = fx(&t);
    let (x, k, p1, p2) = (f.inp(4), f.inp(8), f.inp(8), f.inp(8));
    let (ext, e) = f.op(CpuiIntSext, 8, &[x]);
    let (_, s1) = f.op(CpuiIntAdd, 8, &[e, k]);
    let (_, s2) = f.op(CpuiIntAdd, 8, &[e, p2]);
    let c = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, s1, c]);
    let c2 = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, s2, c2]);
    // the numerand is read only by the extension: copying the extension would double the work
    f.assert_no_change(&mut RuleExtensionPush::new("analysis"), ext);
}

#[test]
fn extension_push_declines_other_uses() {
    let t = toy();
    let mut f = fx(&t);
    let (x, p1) = (f.inp(4), f.inp(8));
    // a single use
    let (ext, e) = f.op(CpuiIntZext, 8, &[x]);
    let c = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, e, c]);
    f.assert_no_change(&mut RuleExtensionPush::new("analysis"), ext);
    // a use that is not an address calculation
    let (ext2, e2) = f.op(CpuiIntZext, 8, &[x]);
    let c2 = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, e2, c2]);
    f.op(CpuiIntXor, 8, &[e2, p1]);
    f.assert_no_change(&mut RuleExtensionPush::new("analysis"), ext2);
    // a constant is extended by folding, not by this rule
    let k = f.c(4, 5);
    let (ext3, e3) = f.op(CpuiIntZext, 8, &[k]);
    let c3 = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, e3, c3]);
    let c4 = f.c(8, 4);
    f.op(CpuiPtradd, 8, &[p1, e3, c4]);
    f.assert_no_change(&mut RuleExtensionPush::new("analysis"), ext3);
}
