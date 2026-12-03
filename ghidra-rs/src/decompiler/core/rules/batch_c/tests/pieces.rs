//! `RulePieceStructure`.

use super::*;
use crate::decompiler::core::fspec::tests::struct_of;

/// `struct P { int4 a @0; int4 b @4 }`.
fn pair(f: &mut Fx<'_>) -> TypeId {
    let int4 = f.w.t("int4");
    struct_of(&mut f.w.types, "P", &[("a", int4), ("b", int4)])
}

#[test]
fn piece_structure_splits_a_concatenation_into_field_writes() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let (a_, b) = (f.inp(4), f.inp(4));
    // little endian: the high piece is the field b
    let (piece, v) = f.op(CpuiPiece, 8, &[b, a_]);
    f.set_type(v, p);
    f.user(v);
    assert_eq!(f.apply(&mut RulePieceStructure::new("analysis"), piece), 1);
    assert!(f.fd.graph.ir.obank[piece].is_partial_root());
    // a COPY of each piece into the storage of its field, right before the PIECE
    let ops = f.ops();
    assert_eq!(f.codes(), vec![CpuiCopy, CpuiCopy, CpuiPiece, CpuiCopy]);
    let (copy_hi, copy_lo) = (ops[0], ops[1]);
    assert_eq!(f.ins(copy_hi), vec![b]);
    assert_eq!(f.ins(copy_lo), vec![a_]);
    let ins = f.ins(piece);
    assert_eq!((ins[0], ins[1]), (f.out(copy_hi), f.out(copy_lo)));
    let base = f.fd.graph.ir.vbank[v].addr();
    let spaces = f.w.arch.spaces();
    for (copy, off) in [(copy_hi, 4), (copy_lo, 0)] {
        let nv = f.out(copy);
        assert_eq!(f.fd.graph.ir.vbank[nv].addr(), base.add(spaces, off));
        assert!(f.fd.graph.ir.vbank[nv].is_proto_partial());
        assert_eq!(f.size(nv), 4);
        let int4 = f.w.t("int4");
        assert_eq!(f.ty(nv), int4, "the piece takes the type of its field");
    }
    // the root is registered for the merge of the structure
    assert_eq!(f.fd.take_proto_partial_roots(), vec![piece]);
    // a tree that was visited is left alone
    f.assert_no_change(&mut RulePieceStructure::new("analysis"), piece);
}

#[test]
fn piece_structure_turns_a_zero_extension_of_a_field_into_a_piece() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let x = f.inp(4);
    let (zext, v) = f.op(CpuiIntZext, 8, &[x]);
    f.set_type(v, p);
    f.user(v);
    // zext(a) of a structure {a, b}: the missing high piece b is a zero
    assert_eq!(f.apply(&mut RulePieceStructure::new("analysis"), zext), 1);
    let ins = f.ins(zext);
    assert_eq!((f.code(zext), ins.len(), ins[1]), (CpuiPiece, 2, x));
    assert_eq!((f.size(ins[0]), f.val(ins[0])), (4, 0));
    let int4 = f.w.t("int4");
    assert_eq!(f.ty(ins[0]), int4);
}

#[test]
fn piece_structure_converts_the_extension_under_a_piece_root_first() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let (x, y) = (f.inp(4), f.inp(4));
    let (piece, v) = f.op(CpuiPiece, 8, &[x, y]);
    f.set_type(v, p);
    let (zext, zv) = f.op(CpuiIntZext, 16, &[v]);
    f.user(zv);
    // the PIECE is not the root: it is extended, and the extension is converted first
    let r = f.apply(&mut RulePieceStructure::new("analysis"), piece);
    assert_eq!((r, f.code(zext)), (1, CpuiPiece));
}

#[test]
fn piece_structure_declines_what_is_not_the_root_of_a_structure() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let (a_, b) = (f.inp(4), f.inp(4));
    // a concatenation that is not typed as a structure
    let (plain, pv) = f.op(CpuiPiece, 8, &[b, a_]);
    f.user(pv);
    f.assert_no_change(&mut RulePieceStructure::new("analysis"), plain);
    // a piece that is the input of a bigger concatenation is not the root
    let (c, d) = (f.inp(4), f.inp(4));
    let (inner, iv) = f.op(CpuiPiece, 8, &[c, d]);
    f.set_type(iv, p);
    let e = f.inp(8);
    let (_, ov) = f.op(CpuiPiece, 16, &[e, iv]);
    f.user(ov);
    f.assert_no_change(&mut RulePieceStructure::new("analysis"), inner);
    // an extension of a constant
    let k = f.c(4, 1);
    let (z, zv) = f.op(CpuiIntZext, 8, &[k]);
    f.set_type(zv, p);
    f.user(zv);
    f.assert_no_change(&mut RulePieceStructure::new("analysis"), z);
}

// ================================================================================================
// RuleAndStructure (released 12.2)
// ================================================================================================

/// `struct S { int1 a @0; int1 b @1; int2 c @2; int4 d @4 }`.
fn small_fields(f: &mut Fx<'_>) -> TypeId {
    let (i1, i2, i4) = (f.w.t("int1"), f.w.t("int2"), f.w.t("int4"));
    struct_of(&mut f.w.types, "S", &[("a", i1), ("b", i1), ("c", i2), ("d", i4)])
}

#[test]
fn and_structure_turns_a_mask_of_the_first_field_into_an_extension_of_a_field_extraction() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let x = f.inp(8);
    f.set_type(x, p);
    let mask = f.c(8, 0xffff_ffff);
    let (and, out) = f.op(CpuiIntAnd, 8, &[x, mask]);
    f.user(out);
    // x & 0xffffffff on {int4 a; int4 b}  =>  zext( SUBPIECE(x,0) ) where the SUBPIECE reads the field a
    assert_eq!(f.apply(&mut RuleAndStructure::new("analysis"), and), 1);
    assert_eq!(f.code(and), CpuiIntZext);
    let ins = f.ins(and);
    assert_eq!(ins.len(), 1);
    let sub = f.def(ins[0]);
    let int4 = f.w.t("int4");
    assert_eq!((f.code(sub), f.size(ins[0]), f.ty(ins[0])), (CpuiSubpiece, 4, int4));
    let sins = f.ins(sub);
    assert_eq!((sins[0], f.size(sins[1]), f.val(sins[1])), (x, 4, 0));
    assert!(f.fd.graph.ir.obank[sub].does_special_printing(), "the SUBPIECE prints as a field");
    assert_eq!(f.codes(), vec![CpuiSubpiece, CpuiIntZext, CpuiCopy]);
}

#[test]
fn and_structure_keeps_the_and_for_a_mask_that_is_not_whole_bytes() {
    let t = toy();
    let mut f = fx(&t);
    let s = small_fields(&mut f);
    let x = f.inp(8);
    f.set_type(x, s);
    let mask = f.c(8, 0x7f);
    let (and, out) = f.op(CpuiIntAnd, 8, &[x, mask]);
    f.user(out);
    // x & 0x7f on the structure: the one-byte field a is extracted and extended, then masked
    assert_eq!(f.apply(&mut RuleAndStructure::new("analysis"), and), 1);
    assert_eq!(f.code(and), CpuiIntAnd);
    let ins = f.ins(and);
    assert_eq!(ins[1], mask);
    let ext = f.def(ins[0]);
    assert_eq!((f.code(ext), f.size(ins[0])), (CpuiIntZext, 8));
    let sub = f.def(f.ins(ext)[0]);
    let int1 = f.w.t("int1");
    assert_eq!((f.code(sub), f.size(f.out(sub)), f.ty(f.out(sub))), (CpuiSubpiece, 1, int1));
    assert_eq!(f.ins(sub)[0], x);
    assert_eq!(f.codes(), vec![CpuiSubpiece, CpuiIntZext, CpuiIntAnd, CpuiCopy]);
}

#[test]
fn and_structure_declines_other_shapes() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    // the input is not a structure
    let y = f.inp(8);
    let m = f.c(8, 0xffff_ffff);
    let (plain, _) = f.op(CpuiIntAnd, 8, &[y, m]);
    f.assert_no_change(&mut RuleAndStructure::new("analysis"), plain);
    // the mask is not a constant
    let x = f.inp(8);
    f.set_type(x, p);
    let z = f.inp(8);
    let (var, _) = f.op(CpuiIntAnd, 8, &[x, z]);
    f.assert_no_change(&mut RuleAndStructure::new("analysis"), var);
    // the mask covers the whole structure: no component is smaller
    let x2 = f.inp(8);
    f.set_type(x2, p);
    let big = f.c(8, u64::MAX);
    let (whole, _) = f.op(CpuiIntAnd, 8, &[x2, big]);
    f.assert_no_change(&mut RuleAndStructure::new("analysis"), whole);
    // a mask over bytes that no field contains
    let s = small_fields(&mut f);
    let x3 = f.inp(8);
    f.set_type(x3, s);
    let wide = f.c(8, 0xff_ffff);
    let (spans, _) = f.op(CpuiIntAnd, 8, &[x3, wide]);
    f.assert_no_change(&mut RuleAndStructure::new("analysis"), spans);
}
