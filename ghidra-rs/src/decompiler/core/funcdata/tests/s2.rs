//! Tests of `PreferSplitManager` (S2) on functions built by hand on the toy machine.
//!
//! The toy machine declares `<prefersplit style="inhalf">` for its two 8-byte registers `f0`
//! (`register:0x20`) and `f1` (`register:0x28`). A little-endian `f0` is split into the low half at
//! `0x20` and the high half at `0x24`; a big-endian one has the high half first. The C++ has no unit
//! tests of the manager (the datatests `ccmp`, `condconstsub` and `retspecial` reach it through the
//! AARCH64 language), so the expectations are worked out from `prefersplit.cc`.

use super::d16::{emit_copy, emit_return, free, heritage, input_of, start};
use super::*;
use crate::decompiler::core::fspec::tests::funcproto::spec;
use crate::decompiler::core::fspec::tests::toy::build;
use crate::decompiler::core::heritage::PreferSplitManager;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{ATTRIB_NAME, ATTRIB_STYLE, ELEM_PREFERSPLIT, ELEM_REGISTER};

fn split_toy(be: bool, registers: &[&str]) -> Toy {
    build(be, false, |e| {
        spec(e);
        e.open_element(ELEM_PREFERSPLIT).unwrap();
        e.write_string(ATTRIB_STYLE, "inhalf").unwrap();
        for r in registers {
            e.open_element(ELEM_REGISTER).unwrap();
            e.write_string(ATTRIB_NAME, r).unwrap();
            e.close_element(ELEM_REGISTER).unwrap();
        }
        e.close_element(ELEM_PREFERSPLIT).unwrap();
    })
}

fn little() -> Toy {
    split_toy(false, &["f0", "f1"])
}

/// Run `PreferSplitManager::split` as pass 0 of heritage does.
fn run_split(f: &mut Fx<'_>) -> PreferSplitManager {
    let mut manager = PreferSplitManager::new(f.w.arch.split_records().to_vec());
    manager.split(&mut f.fd, &mut f.w.env()).unwrap();
    manager
}

fn alive(f: &Fx<'_>, opc: OpCode) -> Vec<OpId> {
    f.fd.ops_alive().filter(|&o| f.fd.graph.ir.obank[o].code() == opc).collect()
}

/// The storage of a varnode.
fn storage(f: &Fx<'_>, vn: VarnodeId) -> (Address, i32) {
    let v = &f.fd.graph.ir.vbank[vn];
    (v.addr(), v.size())
}

/// The one live op of `opc` that writes `size` bytes at `addr`.
fn writer(f: &Fx<'_>, opc: OpCode, addr: Address, size: i32) -> OpId {
    let found: Vec<OpId> = alive(f, opc)
        .into_iter()
        .filter(|&o| f.fd.graph.ir.obank[o].output().is_some_and(|out| storage(f, out) == (addr, size)))
        .collect();
    assert_eq!(found.len(), 1, "expected exactly one {opc:?} writing {size} bytes at {addr:?}");
    found[0]
}

fn const_value(f: &Fx<'_>, vn: VarnodeId) -> (u64, i32) {
    let v = &f.fd.graph.ir.vbank[vn];
    assert!(v.is_constant());
    (v.offset(), v.size())
}

fn ins(f: &Fx<'_>, op: OpId, slot: usize) -> VarnodeId {
    input_of(f, op, slot)
}

fn unique(f: &Fx<'_>, off: u64) -> Address {
    a(f.w.arch.spaces().unique_space().unwrap(), off)
}

fn half(f: &Fx<'_>, addr: Address, off: i64) -> Address {
    addr.add(f.w.arch.spaces(), off)
}

fn emit_sub(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: Address, size: i32, src: VarnodeId, off: u64) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiSubpiece);
    f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, src, 0).unwrap();
    let c = f.constant(4, off);
    f.fd.op_set_input(&mut f.w.env(), op, c, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn emit_unary(f: &mut Fx<'_>, bl: BlockId, pc: u64, opc: OpCode, dst: Address, size: i32, src: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, opc);
    f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, src, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn emit_piece(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: Address, size: i32, hi: VarnodeId, lo: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiPiece);
    f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, hi, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, lo, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn emit_load(f: &mut Fx<'_>, bl: BlockId, pc: u64, dst: Address, size: i32, ptr: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiLoad);
    f.fd.new_varnode_out(&mut f.w.env(), size, &dst, op).unwrap();
    let ram = f.w.arch.default_data_space();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), ram).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, spc, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, ptr, 1).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn emit_store(f: &mut Fx<'_>, bl: BlockId, pc: u64, ptr: VarnodeId, val: VarnodeId) -> OpId {
    let at = f.code(pc);
    let op = f.fd.new_op(3, at);
    f.fd.op_set_opcode(op, OpCode::CpuiStore);
    let ram = f.w.arch.default_data_space();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), ram).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, spc, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, ptr, 1).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, val, 2).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    op
}

fn f0(toy: &Toy) -> Address {
    reg(toy, "f0")
}

// ------------------------------------------------------------------------------------------------
// Records
// ------------------------------------------------------------------------------------------------

#[test]
fn find_record_matches_exact_storage_only() {
    let toy = little();
    let f = fx(&toy);
    let manager = PreferSplitManager::new(f.w.arch.split_records().to_vec());
    let a0 = f0(&toy);
    let rec = manager.find_record(a0.space, a0.offset, 8).expect("f0 is a preferred split");
    assert_eq!((rec.storage.offset, rec.storage.size, rec.splitoffset), (0x20, 8, 4));
    assert!(manager.find_record(a0.space, a0.offset, 4).is_none(), "a different size is another varnode");
    assert!(manager.find_record(a0.space, a0.offset + 4, 8).is_none());
    assert!(manager.find_record(a0.space, 0x28, 8).is_some(), "f1");
}

// ------------------------------------------------------------------------------------------------
// COPY
// ------------------------------------------------------------------------------------------------

#[test]
fn a_defining_copy_of_a_constant_becomes_two_copies_of_constant_halves() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let c = f.constant(8, 0x1122_3344_5566_7788);
    let (op, _) = emit_copy(&mut f, b0, 0x1000, f0(&toy), 8, c);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead(), "the original COPY is destroyed");
    assert_eq!(alive(&f, OpCode::CpuiCopy).len(), 2);
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(const_value(&f, ins(&f, lo, 0)), (0x5566_7788, 4));
    assert_eq!(const_value(&f, ins(&f, hi, 0)), (0x1122_3344, 4));
    f.check();
}

#[test]
fn a_defining_copy_from_a_temporary_copies_the_halves_of_the_temporary() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let tmp = unique(&f, 0x10);
    let src = free(&mut f, tmp, 8);
    emit_copy(&mut f, b0, 0x1000, f0(&toy), 8, src);
    let mut manager = run_split(&mut f);

    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(storage(&f, ins(&f, lo, 0)), (tmp, 4));
    assert_eq!(storage(&f, ins(&f, hi, 0)), (half(&f, tmp, 4), 4));
    // nothing further to split: no SUBPIECE or PIECE touches the new COPYs
    manager.split_additional(&mut f.fd, &mut f.w.env()).unwrap();
    assert_eq!(alive(&f, OpCode::CpuiCopy).len(), 2);
    f.check();
}

#[test]
fn a_defining_copy_from_another_split_register_is_split_when_the_offsets_agree() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let f1 = reg(&toy, "f1");
    let src = free(&mut f, f1, 8);
    emit_copy(&mut f, b0, 0x1000, f0(&toy), 8, src);
    run_split(&mut f);
    // f1 is itself a record, so the free read of it is a reading COPY too: each is split once
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    assert_eq!(storage(&f, ins(&f, lo, 0)), (f1, 4));
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(storage(&f, ins(&f, hi, 0)), (half(&f, f1, 4), 4));
    f.check();
}

#[test]
fn a_defining_copy_from_an_unrelated_register_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let elsewhere = half(&f, f0(&toy), 0x100);
    let src = free(&mut f, elsewhere, 8);
    let (op, _) = emit_copy(&mut f, b0, 0x1000, f0(&toy), 8, src);
    run_split(&mut f);
    assert!(!f.fd.graph.ir.obank[op].is_dead());
    assert_eq!(storage(&f, f.fd.graph.ir.obank[op].output().unwrap()), (f0(&toy), 8));
}

#[test]
fn a_reading_copy_to_a_temporary_copies_the_halves_into_the_temporary() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let src = free(&mut f, f0(&toy), 8);
    let tmp = unique(&f, 0x40);
    let (op, _) = emit_copy(&mut f, b0, 0x1000, tmp, 8, src);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead());
    let lo = writer(&f, OpCode::CpuiCopy, tmp, 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, tmp, 4), 4);
    assert_eq!(storage(&f, ins(&f, lo, 0)), (f0(&toy), 4));
    assert_eq!(storage(&f, ins(&f, hi, 0)), (half(&f, f0(&toy), 4), 4));
    f.check();
}

#[test]
fn a_reading_copy_into_ordinary_storage_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let src = free(&mut f, f0(&toy), 8);
    let elsewhere = half(&f, reg(&toy, "f1"), 0x100);
    let (op, _) = emit_copy(&mut f, b0, 0x1000, elsewhere, 8, src);
    run_split(&mut f);
    assert!(!f.fd.graph.ir.obank[op].is_dead());
    assert!(f.fd.graph.ir.vbank[src].is_free() && f.fd.graph.ir.vbank[src].size() == 8);
}

#[test]
fn a_varnode_read_by_an_unsplittable_op_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let src = free(&mut f, f0(&toy), 8);
    let at = f.code(0x1000);
    let op = f.fd.new_op(2, at);
    f.fd.op_set_opcode(op, OpCode::CpuiIntAdd);
    let out = unique(&f, 0x40);
    f.fd.new_varnode_out(&mut f.w.env(), 8, &out, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, src, 0).unwrap();
    let other = f.constant(8, 1);
    f.fd.op_set_input(&mut f.w.env(), op, other, 1).unwrap();
    f.fd.op_insert_end(op, b0).unwrap();
    run_split(&mut f);
    assert!(!f.fd.graph.ir.obank[op].is_dead(), "an INT_ADD is not one of the splittable readers");
    assert_eq!(alive(&f, OpCode::CpuiIntAdd).len(), 1);
}

// ------------------------------------------------------------------------------------------------
// INT_ZEXT, PIECE, SUBPIECE
// ------------------------------------------------------------------------------------------------

#[test]
fn a_zext_of_the_low_half_becomes_a_copy_and_a_zero() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let x = free(&mut f, reg(&toy, "r0"), 4);
    let op = emit_unary(&mut f, b0, 0x1000, OpCode::CpuiIntZext, f0(&toy), 8, x);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead());
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(storage(&f, ins(&f, lo, 0)), (reg(&toy, "r0"), 4));
    assert_eq!(const_value(&f, ins(&f, hi, 0)), (0, 4));
    f.check();
}

#[test]
fn a_zext_of_a_constant_is_split_into_constant_halves() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let c = f.constant(4, 0xdead_beef);
    emit_unary(&mut f, b0, 0x1000, OpCode::CpuiIntZext, f0(&toy), 8, c);
    run_split(&mut f);
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(const_value(&f, ins(&f, lo, 0)), (0xdead_beef, 4));
    assert_eq!(const_value(&f, ins(&f, hi, 0)), (0, 4));
}

#[test]
fn a_zext_from_the_wrong_size_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let x = free(&mut f, reg(&toy, "r10l"), 2);
    let op = emit_unary(&mut f, b0, 0x1000, OpCode::CpuiIntZext, f0(&toy), 8, x);
    run_split(&mut f);
    assert!(!f.fd.graph.ir.obank[op].is_dead());
    assert!(alive(&f, OpCode::CpuiCopy).is_empty());
}

#[test]
fn a_piece_becomes_a_copy_of_each_half() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    let op = emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead());
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(ins(&f, lo, 0), l);
    assert_eq!(ins(&f, hi, 0), h);
    f.check();
}

#[test]
fn a_piece_of_constants_copies_fresh_constants() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let (h, l) = (f.constant(4, 7), f.constant(4, 9));
    emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    run_split(&mut f);
    let lo = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(const_value(&f, ins(&f, lo, 0)), (9, 4));
    assert_eq!(const_value(&f, ins(&f, hi, 0)), (7, 4));
    f.check();
}

#[test]
fn a_piece_that_does_not_cut_at_the_split_offset_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r10l"), 2));
    // 4 + 2 bytes written to an 8-byte register: not the half the record names
    let op = emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    run_split(&mut f);
    assert!(!f.fd.graph.ir.obank[op].is_dead());
}

#[test]
fn a_subpiece_of_the_low_half_becomes_a_copy_of_it() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let src = free(&mut f, f0(&toy), 8);
    let op = emit_sub(&mut f, b0, 0x1000, reg(&toy, "r3"), 4, src, 0);
    run_split(&mut f);

    // the op is transformed, not destroyed
    assert!(!f.fd.graph.ir.obank[op].is_dead());
    assert_eq!(f.fd.graph.ir.obank[op].code(), OpCode::CpuiCopy);
    assert_eq!(f.fd.graph.ir.obank[op].num_input(), 1);
    assert_eq!(storage(&f, ins(&f, op, 0)), (f0(&toy), 4));
    f.check();
}

#[test]
fn a_subpiece_of_the_high_half_becomes_a_copy_of_it() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let f1 = reg(&toy, "f1");
    let src = free(&mut f, f1, 8);
    let op = emit_sub(&mut f, b0, 0x1000, reg(&toy, "r3"), 4, src, 4);
    run_split(&mut f);
    assert_eq!(f.fd.graph.ir.obank[op].code(), OpCode::CpuiCopy);
    assert_eq!(storage(&f, ins(&f, op, 0)), (half(&f, f1, 4), 4));
    f.check();
}

#[test]
fn a_subpiece_that_is_not_a_half_is_left_alone() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let src = free(&mut f, f0(&toy), 8);
    let op = emit_sub(&mut f, b0, 0x1000, reg(&toy, "r10l"), 2, src, 0); // 2 of the low 4 bytes
    run_split(&mut f);
    assert_eq!(f.fd.graph.ir.obank[op].code(), OpCode::CpuiSubpiece);
}

// ------------------------------------------------------------------------------------------------
// LOAD and STORE
// ------------------------------------------------------------------------------------------------

/// The input of `op` in `slot` is the output of the `INT_ADD ptr + 4` that the split made.
fn assert_offset_pointer(f: &Fx<'_>, op: OpId, ptr_storage: (Address, i32)) {
    let addvn = ins(f, op, 1);
    let add = f.fd.graph.ir.vbank[addvn].def().expect("the pointer is computed");
    assert_eq!(f.fd.graph.ir.obank[add].code(), OpCode::CpuiIntAdd);
    assert_eq!(storage(f, ins(f, add, 0)), ptr_storage);
    assert_eq!(const_value(f, ins(f, add, 1)), (4, ptr_storage.1));
}

#[test]
fn a_load_becomes_a_load_of_each_half() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let ptr = free(&mut f, reg(&toy, "r1"), 4);
    let op = emit_load(&mut f, b0, 0x1000, f0(&toy), 8, ptr);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead());
    assert_eq!(alive(&f, OpCode::CpuiLoad).len(), 2);
    assert_eq!(alive(&f, OpCode::CpuiIntAdd).len(), 1);
    let lo = writer(&f, OpCode::CpuiLoad, f0(&toy), 4);
    let hi = writer(&f, OpCode::CpuiLoad, half(&f, f0(&toy), 4), 4);
    // little endian: the low half is at the pointer, the high half at pointer + 4
    assert_eq!(storage(&f, ins(&f, lo, 1)), (reg(&toy, "r1"), 4));
    assert_offset_pointer(&f, hi, (reg(&toy, "r1"), 4));
    // each LOAD has its own copy of the space id
    let ram = f.w.arch.default_data_space();
    for ld in [lo, hi] {
        assert_eq!(f.fd.graph.ir.vbank[ins(&f, ld, 0)].space_from_const(), ram);
    }
    assert_ne!(ins(&f, lo, 0), ins(&f, hi, 0));
    f.check();
}

#[test]
fn a_load_through_a_written_pointer_shares_the_pointer() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let c = f.constant(4, 0x4000);
    let (_, ptr) = emit_copy(&mut f, b0, 0x1000, reg(&toy, "r1"), 4, c);
    let op = emit_load(&mut f, b0, 0x1004, f0(&toy), 8, ptr);
    run_split(&mut f);
    assert!(f.fd.graph.ir.obank[op].is_dead());
    let lo = writer(&f, OpCode::CpuiLoad, f0(&toy), 4);
    assert_eq!(ins(&f, lo, 1), ptr, "a written pointer can be read twice");
    f.check();
}

#[test]
fn a_store_becomes_a_store_of_each_half() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let ptr = free(&mut f, reg(&toy, "r1"), 4);
    let val = free(&mut f, f0(&toy), 8);
    let op = emit_store(&mut f, b0, 0x1000, ptr, val);
    run_split(&mut f);

    assert!(f.fd.graph.ir.obank[op].is_dead());
    let stores = alive(&f, OpCode::CpuiStore);
    assert_eq!(stores.len(), 2);
    assert_eq!(alive(&f, OpCode::CpuiIntAdd).len(), 1);
    let by_value = |addr: Address| -> OpId {
        *stores.iter().find(|&&s| storage(&f, ins(&f, s, 2)) == (addr, 4)).expect("a STORE of the half")
    };
    let lo = by_value(f0(&toy));
    let hi = by_value(half(&f, f0(&toy), 4));
    assert_eq!(storage(&f, ins(&f, lo, 1)), (reg(&toy, "r1"), 4));
    assert_offset_pointer(&f, hi, (reg(&toy, "r1"), 4));
    f.check();
}

// ------------------------------------------------------------------------------------------------
// Big endian
// ------------------------------------------------------------------------------------------------

#[test]
fn a_big_endian_register_has_its_high_half_first() {
    let toy = split_toy(true, &["f0"]);
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let c = f.constant(8, 0x1122_3344_5566_7788);
    emit_copy(&mut f, b0, 0x1000, f0(&toy), 8, c);
    run_split(&mut f);
    let hi = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let lo = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!(const_value(&f, ins(&f, hi, 0)), (0x1122_3344, 4));
    assert_eq!(const_value(&f, ins(&f, lo, 0)), (0x5566_7788, 4));
}

#[test]
fn a_big_endian_piece_subpiece_and_load_follow_the_byte_order() {
    let toy = split_toy(true, &["f0", "f1"]);
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    let f1 = reg(&toy, "f1");
    let src = free(&mut f, f1, 8);
    let sub = emit_sub(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, src, 0);
    run_split(&mut f);

    let hi = writer(&f, OpCode::CpuiCopy, f0(&toy), 4);
    let lo = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    assert_eq!((ins(&f, hi, 0), ins(&f, lo, 0)), (h, l));
    // the low half of a big-endian value is at the higher address
    assert_eq!(f.fd.graph.ir.obank[sub].code(), OpCode::CpuiCopy);
    assert_eq!(storage(&f, ins(&f, sub, 0)), (half(&f, f1, 4), 4));

    let b1 = f.block(0x1010);
    let ptr = free(&mut f, reg(&toy, "r4"), 4);
    let dst = reg(&toy, "f1");
    let ld = emit_load(&mut f, b1, 0x1010, dst, 8, ptr);
    // f1 already has a SUBPIECE reader, which does not matter to a written f1: split again
    run_split(&mut f);
    assert!(f.fd.graph.ir.obank[ld].is_dead());
    let hi_ld = writer(&f, OpCode::CpuiLoad, f1, 4);
    let lo_ld = writer(&f, OpCode::CpuiLoad, half(&f, f1, 4), 4);
    // big endian: the high half is at the pointer, the low half at pointer + 4
    assert_eq!(storage(&f, ins(&f, hi_ld, 1)), (reg(&toy, "r4"), 4));
    assert_offset_pointer(&f, lo_ld, (reg(&toy, "r4"), 4));
}

// ------------------------------------------------------------------------------------------------
// Temporaries (splitAdditional)
// ------------------------------------------------------------------------------------------------

/// Follow `COPY`s back from `vn` to the varnode that is not written by one.
fn origin(f: &Fx<'_>, mut vn: VarnodeId) -> VarnodeId {
    while let Some(def) = f.fd.graph.ir.vbank[vn].def() {
        if f.fd.graph.ir.obank[def].code() != OpCode::CpuiCopy {
            break;
        }
        vn = ins(f, def, 0);
    }
    vn
}

#[test]
fn a_temporary_built_by_piece_is_split_after_heritage_has_read_its_halves() {
    // tmp(8) = PIECE hi, lo ; f0 = COPY tmp. The COPY into f0 is split first, so it reads the two
    // halves of tmp; heritage reads those out of the 8-byte tmp with SUBPIECEs, which is what
    // `splitAdditional` finds and removes by splitting the PIECE as well.
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    let tmp = unique(&f, 0x80);
    emit_piece(&mut f, b0, 0x1000, tmp, 8, h, l);
    let tmp_read = free(&mut f, tmp, 8);
    emit_copy(&mut f, b0, 0x1004, f0(&toy), 8, tmp_read);
    let rd = free(&mut f, f0(&toy), 8);
    let sub_lo = emit_sub(&mut f, b0, 0x1008, reg(&toy, "r3"), 4, rd, 0);
    emit_return(&mut f, b0, 0x100c);
    heritage(&mut f);

    assert!(alive(&f, OpCode::CpuiPiece).is_empty(), "the PIECE that defines the temporary was split");
    assert!(alive(&f, OpCode::CpuiSubpiece).is_empty(), "so were the SUBPIECEs that read it");
    assert_eq!(f.fd.graph.ir.obank[sub_lo].code(), OpCode::CpuiCopy);
    let lo = origin(&f, ins(&f, sub_lo, 0));
    assert_eq!(storage(&f, lo), (reg(&toy, "r2"), 4), "the low half of f0 comes from the low half of the PIECE");
    let hi_def = writer(&f, OpCode::CpuiCopy, half(&f, f0(&toy), 4), 4);
    let hi = origin(&f, ins(&f, hi_def, 0));
    assert_eq!(storage(&f, hi), (reg(&toy, "r1"), 4));
    f.check();
}

// ------------------------------------------------------------------------------------------------
// Heritage
// ------------------------------------------------------------------------------------------------

#[test]
fn heritage_splits_on_pass_zero_and_links_the_halves() {
    let toy = little();
    let mut f = fx(&toy);
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    let rd = free(&mut f, f0(&toy), 8);
    let sub = emit_sub(&mut f, b0, 0x1004, reg(&toy, "r3"), 4, rd, 0);
    emit_return(&mut f, b0, 0x1008);
    heritage(&mut f);

    // nothing of the 8-byte register is linked into the function any more (the free read that
    // the SUBPIECE used to have is left in the bank, unread, until dead varnodes are cleared)
    let bank = &f.fd.graph.ir.vbank;
    let linked = bank
        .loc_iter(bank.begin_loc_size(8, &f0(&toy)), bank.end_loc_size(8, &f0(&toy)))
        .filter(|&vn| bank[vn].is_written() || !bank[vn].has_no_descend())
        .count();
    assert_eq!(linked, 0, "no 8-byte varnode of f0 is written or read");
    // the SUBPIECE is a COPY whose input is the low half, written by the COPY of `lo`
    assert_eq!(f.fd.graph.ir.obank[sub].code(), OpCode::CpuiCopy);
    let half_vn = ins(&f, sub, 0);
    assert_eq!(storage(&f, half_vn), (f0(&toy), 4));
    let def = f.fd.graph.ir.vbank[half_vn].def().expect("the half is written, so heritage linked it");
    assert_eq!(f.fd.graph.ir.obank[def].code(), OpCode::CpuiCopy);
    let src = ins(&f, def, 0);
    assert_eq!(storage(&f, src), (reg(&toy, "r2"), 4));
    assert!(f.fd.graph.ir.vbank[src].is_input(), "r2 is a function input");
}

#[test]
fn heritage_does_nothing_without_records() {
    let toy = crate::decompiler::core::fspec::tests::funcproto::toy();
    let mut f = fx(&toy);
    assert!(f.w.arch.split_records().is_empty());
    let b0 = f.block(0x1000);
    start(&mut f, b0);
    let (h, l) = (free(&mut f, reg(&toy, "r1"), 4), free(&mut f, reg(&toy, "r2"), 4));
    let piece = emit_piece(&mut f, b0, 0x1000, f0(&toy), 8, h, l);
    emit_return(&mut f, b0, 0x1004);
    heritage(&mut f);
    assert!(!f.fd.graph.ir.obank[piece].is_dead());
    assert_eq!(alive(&f, OpCode::CpuiPiece).len(), 1);
}
