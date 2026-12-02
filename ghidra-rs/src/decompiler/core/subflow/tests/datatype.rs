//! `SplitDatatype`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::struct_of;
use crate::decompiler::core::fspec::tests::toy::RAM;
use crate::decompiler::core::subflow::split_datatype::is_arithmetic_op;
use crate::decompiler::core::subflow::SplitDatatype;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::{fx, Fx};

/// Give `v` the data-type `ty`.
fn set_type(f: &mut Fx<'_>, v: crate::decompiler::core::ir::VarnodeId, ty: crate::decompiler::core::types::TypeId) {
    let env = f.w.env();
    f.fd.update_varnode_type(&env.view(), v, ty, false, false);
}

#[test]
fn arithmetic_flag_matches_the_op_table() {
    let t = toy();
    let f = fx(&t);
    let table = f.w.arch.build_type_ops(&f.w.types);
    assert!(table.iter().count() > 50);
    for top in table.iter() {
        assert_eq!(is_arithmetic_op(top.opcode()), top.is_arithmetic_op(), "{:?}", top.opcode());
    }
}

/// `x` is a structure `{int4 a; int4 b}` copied into `y` of unknown type: the copy is made of its two
/// members.
#[test]
fn structure_copy_is_split_into_member_copies() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let unk8 = f.w.types.get_base(8, Metatype::Unknown).unwrap();
    let (a8, b8) = (f.inp(8), f.inp(8));
    let (_, x) = f.op(CpuiIntAnd, 8, &[a8, b8]);
    set_type(&mut f, x, st);
    let (cop, y) = f.op(CpuiCopy, 8, &[x]);
    f.user(y);

    // with the option off nothing happens
    let mut off = SplitDatatype::new(false, false);
    let (codes, nvn) = (f.codes(), f.num_varnodes());
    assert!(!off.split_copy(&mut f.fd, &mut f.w.env(), cop, st, unk8).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn));

    let mut sp = SplitDatatype::new(true, true);
    assert!(sp.split_copy(&mut f.fd, &mut f.w.env(), cop, st, unk8).unwrap());
    f.verify();
    assert!(f.is_dead(cop));
    let ops = f.ops();
    let of = |c| ops.iter().copied().filter(|&o| f.code(o) == c).collect::<Vec<_>>();
    let (subs, copies, pieces) = (of(CpuiSubpiece), of(CpuiCopy), of(CpuiPiece));
    assert_eq!((subs.len(), copies.len(), pieces.len()), (2, 2, 1));
    // the members are pulled out of x with SUBPIECEs of the member data-types
    for (s, off) in subs.iter().zip([0u64, 4]) {
        assert_eq!(f.ins(*s)[0], x);
        assert_eq!(f.val(f.ins(*s)[1]), off);
        assert_eq!(f.size(f.out(*s)), 4);
        assert_eq!(f.fd.graph.ir.vbank[f.out(*s)].ty(), int4);
    }
    // each member copy reads its SUBPIECE and writes a 4-byte piece of y's storage
    for (c, s) in copies.iter().zip(&subs) {
        assert_eq!(f.ins(*c)[0], f.out(*s));
        assert_eq!(f.size(f.out(*c)), 4);
    }
    // y is the PIECE of the two members (high first), and a root of the concatenation stack
    assert_eq!(f.out(pieces[0]), y);
    assert_eq!(f.ins(pieces[0]), [f.out(copies[1]), f.out(copies[0])]);
    assert!(f.fd.graph.ir.obank[pieces[0]].is_partial_root());
    assert_eq!(sp.take_proto_partial_roots(), [y]);
    assert!(sp.take_proto_partial_roots().is_empty());
}

#[test]
fn constant_into_structure_is_split_into_constant_copies() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let k = f.c(8, 0x1111_2222_3333_4444);
    let (cop, y) = f.op(CpuiCopy, 8, &[k]);
    set_type(&mut f, y, st);
    f.user(y);
    let unknown8 = unknown8_type(&mut f);
    let mut sp = SplitDatatype::new(true, true);
    assert!(sp.split_copy(&mut f.fd, &mut f.w.env(), cop, unknown8, st).unwrap());
    f.verify();
    let ops = f.ops();
    let copies: Vec<_> = ops.iter().copied().filter(|&o| f.code(o) == CpuiCopy).collect();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies.iter().map(|&c| f.val(f.ins(c)[0])).collect::<Vec<_>>(), [0x3333_4444, 0x1111_2222]);
    assert_eq!(f.fd.graph.ir.vbank[f.ins(copies[0])[0]].ty(), int4);
}

/// The 8-byte unknown type used as the other side of the constant copy.
fn unknown8_type(f: &mut Fx<'_>) -> crate::decompiler::core::types::TypeId {
    f.w.types.get_base(8, Metatype::Unknown).unwrap()
}

/// `x = LOAD(p)` where `p` points to a structure of two ints: loads of the members through `PTRSUB`s.
#[test]
fn load_of_a_structure_is_split_into_member_loads() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let pst = f.w.types.get_type_pointer(4, st, 1).unwrap();
    let p = f.inp(4);
    set_type(&mut f, p, pst);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 8, &[space, p]);
    let (_, n) = f.op(CpuiIntNegate, 8, &[x]);
    f.user(n);

    let in_type = SplitDatatype::get_value_datatype(&mut f.fd, &mut f.w.env(), ld, 8).unwrap().unwrap();
    assert_eq!(in_type, st);
    let mut sp = SplitDatatype::new(true, true);
    assert!(sp.split_load(&mut f.fd, &mut f.w.env(), ld, in_type).unwrap());
    f.verify();
    assert!(f.is_dead(ld));
    let ops = f.ops();
    let of = |c| ops.iter().copied().filter(|&o| f.code(o) == c).collect::<Vec<_>>();
    let (loads, subs, pieces) = (of(CpuiLoad), of(CpuiPtrsub), of(CpuiPiece));
    assert_eq!((loads.len(), subs.len(), pieces.len()), (2, 2, 1));
    assert_eq!(subs.iter().map(|&s| f.val(f.ins(s)[1])).collect::<Vec<_>>(), [0, 4]);
    for (l, s) in loads.iter().zip(&subs) {
        assert_eq!(f.ins(*l)[1], f.out(*s));
        assert_eq!(f.size(f.out(*l)), 4);
        assert_eq!(f.ins(*s)[0], p);
    }
    assert_eq!(f.out(pieces[0]), x);
}

#[test]
fn value_datatype_of_a_pointer_to_a_primitive_is_an_array() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let pint = f.w.types.get_type_pointer(4, int4, 1).unwrap();
    let p = f.inp(4);
    set_type(&mut f, p, pint);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 8, &[space, p]);
    f.user(x);
    let arr = SplitDatatype::get_value_datatype(&mut f.fd, &mut f.w.env(), ld, 8).unwrap().unwrap();
    let dt = f.w.types.get(arr);
    assert_eq!((dt.metatype(), dt.size()), (Metatype::Array, 8));
    // one int is exactly the pointed-to type: nothing to split
    let (ld4, x4) = f.op(CpuiLoad, 4, &[space, p]);
    f.user(x4);
    assert!(SplitDatatype::get_value_datatype(&mut f.fd, &mut f.w.env(), ld4, 4).unwrap().is_none());
}
