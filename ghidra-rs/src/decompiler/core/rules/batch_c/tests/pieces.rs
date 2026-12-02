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
