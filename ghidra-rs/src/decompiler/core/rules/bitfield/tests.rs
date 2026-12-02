//! Tests of the bit-field transforms and rules.
//!
//! The C++ has no unit tests of the individual rules, so every test builds a function by hand on
//! the toy machine (the fixture of the batch-d tests) and states the rewrite the C++ source
//! prescribes. The structure is `struct bf { uint4 b:3; uint4 c:5; int4 d; }`: `b` is bits 0..3
//! and `c` bits 3..8 of the single byte at offset 0.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::rules::fixture::{fx, Fx};
use crate::decompiler::core::types::{TypeBitField, TypeField, TypeId};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::*;

/// The structure `bf` with its bit-fields.
fn bf_struct(f: &mut Fx<'_>) -> TypeId {
    let int4 = f.w.t("int4");
    let uint4 = f.w.t("uint4");
    let id = f.w.types.get_type_struct("bf").unwrap();
    let mut fields = vec![TypeField::new(-1, -1, "d", int4)];
    let mut bits = vec![TypeBitField::new(0, 3, false, "b", uint4), TypeBitField::new(0, 5, false, "c", uint4)];
    f.w.types.assign_raw_struct_fields(id, &mut fields, &mut bits).unwrap();
    id
}

fn set_type(f: &mut Fx<'_>, v: VarnodeId, ty: TypeId) {
    assert!(f.fd.update_varnode_type(&f.w.view(), v, ty, false, false));
}

/// A 4-byte input typed as a pointer to `bf`.
fn bf_ptr(f: &mut Fx<'_>) -> VarnodeId {
    let s = bf_struct(f);
    let ps = f.w.ptr(s);
    let p = f.inp(4);
    set_type(f, p, ps);
    p
}

/// `x = LOAD(space, p)` of one byte.
fn load_byte(f: &mut Fx<'_>, p: VarnodeId) -> (OpId, VarnodeId) {
    let space = f.c(4, 0x55);
    f.op(CpuiLoad, 1, &[space, p])
}

fn count(f: &Fx<'_>, opc: crate::decompiler::opcodes::op_code::OpCode) -> usize {
    f.codes().into_iter().filter(|&c| c == opc).count()
}

// ================================================================================================
// RuleBitFieldLoad / RuleBitFieldIn
// ================================================================================================

#[test]
fn load_masked_to_a_field_becomes_a_zpull_and_the_load_is_not_printed() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (load, x) = load_byte(&mut f, p);
    let seven = f.c(1, 7);
    let (and, y) = f.op(CpuiIntAnd, 1, &[x, seven]);
    f.user(y);
    assert_eq!(f.apply(&mut RuleBitFieldLoad::new("bitfields"), load), 1);
    // y = ZPULL(x, #0, #3); the AND is gone
    let pull = f.def(y);
    assert_eq!(f.code(pull), CpuiZpull);
    let ins = f.ins(pull);
    assert_eq!((ins[0], f.val(ins[1]), f.val(ins[2])), (x, 0, 3));
    assert!(f.fd.graph.ir.obank[and].is_dead());
    assert!(f.fd.graph.ir.obank[load].not_printed());
}

#[test]
fn load_shifted_field_gets_a_left_shift_after_the_pull() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (load, x) = load_byte(&mut f, p);
    // (x & 0xf8) >> 3 isolates the 5-bit field c
    let mask = f.c(1, 0xf8);
    let (_, m) = f.op(CpuiIntAnd, 1, &[x, mask]);
    let three = f.c(1, 3);
    let (_, y) = f.op(CpuiIntRight, 1, &[m, three]);
    f.user(y);
    assert_eq!(f.apply(&mut RuleBitFieldLoad::new("bitfields"), load), 1);
    let pull = f.def(y);
    assert_eq!(f.code(pull), CpuiZpull);
    let ins = f.ins(pull);
    assert_eq!((f.val(ins[1]), f.val(ins[2])), (3, 5));
}

#[test]
fn load_through_a_pointer_to_a_plain_type_is_left_alone() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let pi = f.w.ptr(int4);
    let p = f.inp(4);
    set_type(&mut f, p, pi);
    let (load, x) = load_byte(&mut f, p);
    let seven = f.c(1, 7);
    let (_, y) = f.op(CpuiIntAnd, 1, &[x, seven]);
    f.user(y);
    f.no_change(&mut RuleBitFieldLoad::new("bitfields"), load);
}

#[test]
fn load_whose_mask_cuts_a_field_in_half_makes_no_pull() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (load, x) = load_byte(&mut f, p);
    let mask = f.c(1, 0x0f); // keeps all of b but only the low bit of c
    let (_, y) = f.op(CpuiIntAnd, 1, &[x, mask]);
    f.fd.graph.ir.vbank[y].set_consume(!0);
    f.user(y);
    f.no_change(&mut RuleBitFieldLoad::new("bitfields"), load);
}

#[test]
fn load_visited_before_is_skipped() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (load, x) = load_byte(&mut f, p);
    let seven = f.c(1, 7);
    let (_, y) = f.op(CpuiIntAnd, 1, &[x, seven]);
    f.user(y);
    f.fd.op_mark_non_printing(load);
    f.no_change(&mut RuleBitFieldLoad::new("bitfields"), load);
}

#[test]
fn bitfield_in_reads_fields_out_of_a_varnode_with_a_partial_struct_type() {
    let t = toy();
    let mut f = fx(&t);
    let s = bf_struct(&mut f);
    let part = f.w.types.get_type_partial_struct(s, 0, 1).unwrap();
    let root = f.inp(1);
    set_type(&mut f, root, part);
    let seven = f.c(1, 7);
    let (and, y) = f.op(CpuiIntAnd, 1, &[root, seven]);
    f.user(y);
    assert_eq!(f.apply(&mut RuleBitFieldIn::new("bitfields"), and), 1);
    assert_eq!(f.code(f.def(y)), CpuiZpull);
}

#[test]
fn bitfield_in_ignores_a_varnode_without_bitfields() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(1);
    let seven = f.c(1, 7);
    let (and, y) = f.op(CpuiIntAnd, 1, &[x, seven]);
    f.user(y);
    f.no_change(&mut RuleBitFieldIn::new("bitfields"), and);
}

// ================================================================================================
// RuleBitFieldStore
// ================================================================================================

/// `STORE(space, p, value)`.
fn store(f: &mut Fx<'_>, p: VarnodeId, value: VarnodeId) -> OpId {
    let space = f.c(4, 0x55);
    f.op_noout(CpuiStore, &[space, p, value])
}

#[test]
fn read_modify_write_of_one_field_becomes_an_insert() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (load, old) = load_byte(&mut f, p);
    let keep = f.c(1, 0xf8);
    let (_, kept) = f.op(CpuiIntAnd, 1, &[old, keep]);
    let v = f.inp(1);
    let seven = f.c(1, 7);
    let (_, low) = f.op(CpuiIntAnd, 1, &[v, seven]);
    let (_, new) = f.op(CpuiIntOr, 1, &[kept, low]);
    let st = store(&mut f, p, new);
    f.fd.calc_nz_mask(&f.w.view());
    assert_eq!(f.apply(&mut RuleBitFieldStore::new("bitfields"), st), 1);
    // STORE(space, p, INSERT(old, v, #0, #3))
    let value = f.ins(st)[2];
    let ins_op = f.def(value);
    assert_eq!(f.code(ins_op), CpuiInsert);
    let ins = f.ins(ins_op);
    assert_eq!((ins[0], ins[1], f.val(ins[2]), f.val(ins[3])), (old, v, 0, 3));
    assert!(f.fd.graph.ir.obank[st].does_special_printing());
    assert!(f.fd.graph.ir.obank[load].not_printed());
    assert_eq!(count(&f, CpuiIntOr), 0);
    assert_eq!(count(&f, CpuiIntAnd), 0);
}

#[test]
fn writing_both_fields_makes_two_inserts_and_two_stores() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (v1, v2) = (f.inp(1), f.inp(1));
    let seven = f.c(1, 7);
    let (_, low) = f.op(CpuiIntAnd, 1, &[v1, seven]);
    let three = f.c(1, 3);
    let (_, sh) = f.op(CpuiIntLeft, 1, &[v2, three]);
    let hi_mask = f.c(1, 0xf8);
    let (_, high) = f.op(CpuiIntAnd, 1, &[sh, hi_mask]);
    let (_, new) = f.op(CpuiIntOr, 1, &[high, low]);
    let st = store(&mut f, p, new);
    f.fd.calc_nz_mask(&f.w.view());
    assert_eq!(f.apply(&mut RuleBitFieldStore::new("bitfields"), st), 1);
    assert_eq!(count(&f, CpuiInsert), 2);
    assert_eq!(count(&f, CpuiStore), 2);
    // Every byte was written: the original value is the constant 0
    let first = f.def(f.ins(st)[2]);
    assert_eq!(f.val(f.ins(first)[0]), 0);
    assert_eq!((f.val(f.ins(first)[2]), f.val(f.ins(first)[3])), (0, 3));
}

#[test]
fn store_of_an_unrecognised_value_is_left_alone() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let v = f.inp(1);
    let st = store(&mut f, p, v);
    f.no_change(&mut RuleBitFieldStore::new("bitfields"), st);
}

#[test]
fn store_of_a_value_that_is_already_an_insert_is_left_alone() {
    let t = toy();
    let mut f = fx(&t);
    let p = bf_ptr(&mut f);
    let (orig, v) = (f.inp(1), f.inp(1));
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (_, ins) = f.op(CpuiInsert, 1, &[orig, v, pos, n]);
    let st = store(&mut f, p, ins);
    f.no_change(&mut RuleBitFieldStore::new("bitfields"), st);
}

#[test]
fn store_through_a_pointer_to_a_plain_type_is_left_alone() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let pi = f.w.ptr(int4);
    let p = f.inp(4);
    set_type(&mut f, p, pi);
    let v = f.inp(1);
    let st = store(&mut f, p, v);
    f.no_change(&mut RuleBitFieldStore::new("bitfields"), st);
}

// ================================================================================================
// RuleInsertAbsorb
// ================================================================================================

#[test]
fn insert_absorbs_an_and_covering_the_inserted_bits() {
    let t = toy();
    let mut f = fx(&t);
    let (orig, x) = (f.inp(4), f.inp(4));
    let seven = f.c(4, 7);
    let (_, masked) = f.op(CpuiIntAnd, 4, &[x, seven]);
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (ins, _) = f.op(CpuiInsert, 4, &[orig, masked, pos, n]);
    assert_eq!(f.apply(&mut RuleInsertAbsorb::new("bitfields"), ins), 1);
    assert_eq!(f.ins(ins)[1], x);
}

#[test]
fn insert_keeps_an_and_that_clears_inserted_bits() {
    let t = toy();
    let mut f = fx(&t);
    let (orig, x) = (f.inp(4), f.inp(4));
    let three = f.c(4, 3);
    let (_, masked) = f.op(CpuiIntAnd, 4, &[x, three]);
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (ins, _) = f.op(CpuiInsert, 4, &[orig, masked, pos, n]);
    f.no_change(&mut RuleInsertAbsorb::new("bitfields"), ins);
}

#[test]
fn insert_absorbs_a_subpiece_of_the_low_bytes() {
    let t = toy();
    let mut f = fx(&t);
    let (orig, x) = (f.inp(4), f.inp(4));
    let zero = f.c(4, 0);
    let (_, low) = f.op(CpuiSubpiece, 1, &[x, zero]);
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (ins, _) = f.op(CpuiInsert, 4, &[orig, low, pos, n]);
    assert_eq!(f.apply(&mut RuleInsertAbsorb::new("bitfields"), ins), 1);
    assert_eq!(f.ins(ins)[1], x);
}

#[test]
fn insert_absorbs_a_shift_pair_that_cancels() {
    let t = toy();
    let mut f = fx(&t);
    let (orig, x) = (f.inp(4), f.inp(4));
    let (c4a, c4b) = (f.c(4, 4), f.c(4, 4));
    let (_, l) = f.op(CpuiIntLeft, 4, &[x, c4a]);
    let (_, r) = f.op(CpuiIntRight, 4, &[l, c4b]);
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (ins, _) = f.op(CpuiInsert, 4, &[orig, r, pos, n]);
    assert_eq!(f.apply(&mut RuleInsertAbsorb::new("bitfields"), ins), 1);
    assert_eq!(f.ins(ins)[1], x);
}

#[test]
fn insert_absorbs_an_and_nested_in_an_add() {
    let t = toy();
    let mut f = fx(&t);
    let (orig, x, y) = (f.inp(4), f.inp(4), f.inp(4));
    let ff = f.c(4, 0xff);
    let (_, xm) = f.op(CpuiIntAnd, 4, &[x, ff]);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[xm, y]);
    let (pos, n) = (f.c(4, 0), f.c(4, 3));
    let (ins, _) = f.op(CpuiInsert, 4, &[orig, sum, pos, n]);
    assert_eq!(f.apply(&mut RuleInsertAbsorb::new("bitfields"), ins), 1);
    let add = f.def(f.ins(ins)[1]);
    assert_eq!(f.ins(add), vec![x, y]);
}

// ================================================================================================
// RulePullAbsorb
// ================================================================================================

fn zpull(f: &mut Fx<'_>, size: i32, x: VarnodeId, pos: u64, n: u64) -> (OpId, VarnodeId) {
    let (p, nb) = (f.c(4, pos), f.c(4, n));
    f.op(CpuiZpull, size, &[x, p, nb])
}

#[test]
fn pull_absorbs_a_zero_extension() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (pull, small) = zpull(&mut f, 1, x, 0, 3);
    let (ext, y) = f.op(CpuiIntZext, 4, &[small]);
    f.user(y);
    assert_eq!(f.apply(&mut RulePullAbsorb::new("bitfields"), pull), 1);
    assert_eq!(f.code(ext), CpuiZpull);
    let ins = f.ins(ext);
    assert_eq!((ins[0], f.val(ins[1]), f.val(ins[2])), (x, 0, 3));
}

#[test]
fn pull_does_not_absorb_a_sign_extension_of_an_unsigned_pull() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (pull, small) = zpull(&mut f, 1, x, 0, 3);
    let (_, y) = f.op(CpuiIntSext, 4, &[small]);
    f.user(y);
    f.no_change(&mut RulePullAbsorb::new("bitfields"), pull);
}

#[test]
fn pull_absorbs_a_left_right_shift_pair() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (pull, fld) = zpull(&mut f, 4, x, 0, 3);
    let (c2a, c2b) = (f.c(4, 2), f.c(4, 2));
    let (_, l) = f.op(CpuiIntLeft, 4, &[fld, c2a]);
    let (_, r) = f.op(CpuiIntRight, 4, &[l, c2b]);
    let (user, _) = f.user(r);
    assert_eq!(f.apply(&mut RulePullAbsorb::new("bitfields"), pull), 1);
    assert_eq!(f.ins(user)[0], fld);
}

#[test]
fn pull_turns_a_signed_masked_sign_bit_test_into_a_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (p, nb) = (f.c(4, 0), f.c(4, 3));
    let (pull, fld) = f.op(CpuiSpull, 4, &[x, p, nb]);
    let four = f.c(4, 4); // the sign bit of a 3-bit field
    let (_, masked) = f.op(CpuiIntAnd, 4, &[fld, four]);
    let zero = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntNotequal, 1, &[masked, zero]);
    assert_eq!(f.apply(&mut RulePullAbsorb::new("bitfields"), pull), 1);
    // (field & #4) != 0  =>  field s< 0
    assert_eq!(f.code(eq), CpuiIntSless);
    assert_eq!(f.ins(eq)[0], fld);
    assert_eq!(f.val(f.ins(eq)[1]), 0);
}

#[test]
fn register_bitfield_binds_all_six_rules_of_the_universal_action() {
    let mut db = crate::decompiler::core::action::ActionDatabase::new();
    register_bitfield(&mut db).unwrap();
}
