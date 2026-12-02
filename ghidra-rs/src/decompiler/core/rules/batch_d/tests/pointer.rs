//! Tests of the pointer, call and segment rules of batch d.

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::tests::funcproto::spec;
use crate::decompiler::core::fspec::tests::toy::{build, Enc, RAM, UNIQ};
use crate::decompiler::core::inject::InjectContext;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedEncode;

use super::*;

// ================================================================================================
// RuleSegment
// ================================================================================================

fn raw(opc: OpCode, out: Option<VarnodeData>, ins: &[VarnodeData]) -> PcodeOpRaw {
    let mut op = PcodeOpRaw::new(OpBehavior::for_opcode(opc, None).unwrap());
    op.set_output(out);
    for v in ins {
        op.add_input(*v);
    }
    op
}

fn tmp(off: u64, size: u32) -> VarnodeData {
    VarnodeData::new(UNIQ, off, size)
}

fn konst(v: u64, size: u32) -> VarnodeData {
    VarnodeData::new(crate::decompiler::core::space::SpaceId::CONSTANT, v, size)
}

/// The script of the 16:16 segment op: `res = (zext(base) << 16) + zext(inner)`.
fn seg_injects(name: &str, ctx: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
    if name != "segop_pcode" {
        return Err(crate::decompiler::core::error::CoreError::low(format!("Could not retrieve injection: {name}")));
    }
    let (base, inner, res) = (ctx.input_list[0], ctx.input_list[1], ctx.output[0]);
    let mut ops = vec![
        raw(OpCode::CpuiIntZext, Some(tmp(0x100, 4)), &[base]),
        raw(OpCode::CpuiIntLeft, Some(tmp(0x120, 4)), &[tmp(0x100, 4), konst(16, 4)]),
        raw(OpCode::CpuiIntZext, Some(tmp(0x140, 4)), &[inner]),
        raw(OpCode::CpuiIntAdd, Some(res), &[tmp(0x120, 4), tmp(0x140, 4)]),
    ];
    for (i, op) in ops.iter_mut().enumerate() {
        op.set_seq_num(ctx.base_addr, i as u32);
    }
    Ok(ops)
}

fn param(e: &mut Enc, tag: ElementId, name: &str, size: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.close_element(tag).unwrap();
}

/// The toy machine with a 16:16 segment op on `ram` that supports far pointers.
fn seg_toy(far: bool) -> Toy {
    let mut t = build(false, false, spec);
    t.injects = Some(seg_injects);
    t.userops = &["segop"];
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROCESSOR_SPEC).unwrap();
    e.open_element(ELEM_SEGMENTOP).unwrap();
    e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
    e.write_string(ATTRIB_USEROP, "segop").unwrap();
    if far {
        // the attribute's presence is the flag
        e.write_bool(ATTRIB_FARPOINTER, true).unwrap();
    }
    e.open_element(ELEM_PCODE).unwrap();
    param(&mut e, ELEM_INPUT, "base", 2);
    param(&mut e, ELEM_INPUT, "inner", 2);
    param(&mut e, ELEM_OUTPUT, "res", 4);
    e.open_element(ELEM_BODY).unwrap();
    e.write_string(ATTRIB_CONTENT, "never read").unwrap();
    e.close_element(ELEM_BODY).unwrap();
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_SEGMENTOP).unwrap();
    e.close_element(ELEM_PROCESSOR_SPEC).unwrap();
    t.pspec = e.into_inner();
    t
}

/// `out = SEGMENTOP(space, base, inner)`, the space constant naming `space`.
fn segment_op(f: &mut Fx<'_>, space: crate::decompiler::core::space::SpaceId, base: VarnodeId, inner: VarnodeId) -> OpId {
    let spc = f.fd.new_varnode_space(&mut f.w.env(), space).unwrap();
    f.op(CpuiSegmentop, 4, &[spc, base, inner]).0
}

#[test]
fn segment_of_constants_is_the_constant_address() {
    let t = seg_toy(true);
    let mut f = fx(&t);
    let (base, inner) = (f.c(2, 0x10), f.c(2, 0x20));
    let op = segment_op(&mut f, RAM, base, inner);
    f.user(f.out(op));
    assert_eq!(f.apply(&mut RuleSegment::new("segment"), op), 1);
    assert_eq!(f.code(op), CpuiCopy);
    let ins = f.ins(op);
    assert_eq!(ins.len(), 1);
    assert_eq!(f.konst(ins[0]), (4, 0x10_0020));
}

#[test]
fn segment_of_the_pieces_of_a_value_is_the_value() {
    let t = seg_toy(true);
    let mut f = fx(&t);
    let whole = f.inp(4);
    let (c2, c0) = (f.c(4, 2), f.c(4, 0));
    let (_, hi) = f.op(CpuiSubpiece, 2, &[whole, c2]);
    let (_, lo) = f.op(CpuiSubpiece, 2, &[whole, c0]);
    let op = segment_op(&mut f, RAM, hi, lo);
    f.user(f.out(op));
    assert_eq!(f.apply(&mut RuleSegment::new("segment"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (CpuiCopy, vec![whole]));
}

#[test]
fn segment_of_unrelated_pieces_is_kept() {
    let t = seg_toy(true);
    let mut f = fx(&t);
    let whole = f.inp(4);
    let (c3, c0) = (f.c(4, 3), f.c(4, 0));
    let (_, hi) = f.op(CpuiSubpiece, 2, &[whole, c3]); // not right after the low part
    let (_, lo) = f.op(CpuiSubpiece, 2, &[whole, c0]);
    let op = segment_op(&mut f, RAM, hi, lo);
    f.no_change(&mut RuleSegment::new("segment"), op);
    // a constant and a variable
    let (v, k) = (f.inp(2), f.c(2, 7));
    let op = segment_op(&mut f, RAM, k, v);
    f.no_change(&mut RuleSegment::new("segment"), op);
    // a machine whose segment op does not support far pointers
    let t = seg_toy(false);
    let mut f = fx(&t);
    let whole = f.inp(4);
    let (c2, c0) = (f.c(4, 2), f.c(4, 0));
    let (_, hi) = f.op(CpuiSubpiece, 2, &[whole, c2]);
    let (_, lo) = f.op(CpuiSubpiece, 2, &[whole, c0]);
    let op = segment_op(&mut f, RAM, hi, lo);
    f.no_change(&mut RuleSegment::new("segment"), op);
}

#[test]
fn segment_of_a_space_without_a_definition_is_an_error() {
    let t = seg_toy(true);
    let mut f = fx(&t);
    let (base, inner) = (f.c(2, 1), f.c(2, 2));
    let op = segment_op(&mut f, REG, base, inner);
    let err = RuleSegment::new("segment").apply_op(op, &mut f.fd, &mut f.w.env()).unwrap_err();
    assert!(err.to_string().contains("Segment operand missing definition"), "{err}");
}

// ================================================================================================
// RulePtrFlow
// ================================================================================================

#[test]
fn ptr_flow_only_enters_the_pool_for_truncated_pointers() {
    assert!(RulePtrFlow::new("subvar", false).op_list().is_empty());
    assert_eq!(
        RulePtrFlow::new("subvar", true).op_list(),
        vec![CpuiStore, CpuiLoad, CpuiCopy, CpuiMultiequal, CpuiIndirect, CpuiIntAdd, CpuiCallind, CpuiBranchind, CpuiPtrsub, CpuiPtradd]
    );
    assert_eq!(RulePtrFlow::new("subvar", true).base().name(), "ptrflow");
}

#[test]
fn ptr_flow_truncates_a_pointer_that_is_too_big() {
    let t = toy();
    let mut f = fx(&t);
    let spc = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    // a pointer in a register
    let p = f.inp(8);
    let (ld, _) = f.op(CpuiLoad, 4, &[spc, p]);
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), ld), 1);
    let np = f.ins(ld)[1];
    assert_ne!(np, p);
    assert_eq!(f.size(np), 4);
    assert!(f.fd.graph.ir.vbank[np].is_ptr_flow());
    let sub = f.def(np);
    let sins = f.ins(sub);
    assert_eq!((f.code(sub), sins[0], f.konst(sins[1])), (CpuiSubpiece, p, (8, 0)));
    // the SUBPIECE is right before the LOAD, and the register keeps its place
    let ops = f.ops_of(f.bl);
    let (ps, pl) = (ops.iter().position(|&o| o == sub).unwrap(), ops.iter().position(|&o| o == ld).unwrap());
    assert_eq!(ps + 1, pl);
    assert_eq!(f.fd.graph.ir.vbank[np].addr(), f.fd.graph.ir.vbank[p].addr());
    // a pointer in a temporary stays in a temporary
    let (_, q) = f.op(CpuiCopy, 8, &[p]);
    let st = f.op_noout(CpuiStore, &[spc, q, p]);
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), st), 1);
    let nq = f.ins(st)[1];
    assert_eq!(f.size(nq), 4);
    assert_eq!(f.fd.graph.ir.vbank[nq].space(), UNIQ);
    // and a pointer of the right size is only marked
    let r = f.inp(4);
    let (ld, _) = f.op(CpuiLoad, 4, &[spc, r]);
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), ld), 1);
    assert_eq!(f.ins(ld)[1], r);
    assert!(f.fd.graph.ir.vbank[r].is_ptr_flow());
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), ld), 0, "nothing is newly marked");
}

#[test]
fn ptr_flow_truncates_the_target_of_an_indirect_call() {
    let t = toy();
    let mut f = fx(&t);
    let p = f.inp(8);
    let call = f.op_noout(CpuiCallind, &[p]);
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), call), 1);
    let np = f.ins(call)[0];
    assert_eq!(f.size(np), 4);
    assert_eq!(f.code(f.def(np)), CpuiSubpiece);
}

#[test]
fn ptr_flow_pushes_the_property_along_marked_copies_and_sums() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cp, cpo) = f.op(CpuiCopy, 4, &[x]);
    let (add, ado) = f.op(CpuiIntAdd, 4, &[cpo, y]);
    let (_, rd) = f.op(CpuiCopy, 4, &[ado]);
    // nothing is marked yet
    f.no_change(&mut RulePtrFlow::new("subvar", true), add);
    f.fd.graph.ir.obank[add].set_ptr_flow();
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), add), 1);
    // the sum's output, its reader, its inputs and the op defining the first input are marked
    for v in [ado, cpo, y] {
        assert!(f.fd.graph.ir.vbank[v].is_ptr_flow());
    }
    assert!(f.fd.graph.ir.obank[f.def(rd)].is_ptr_flow());
    assert!(f.fd.graph.ir.obank[cp].is_ptr_flow());
    assert!(!f.fd.graph.ir.vbank[x].is_ptr_flow(), "the marking of the copy has not been applied yet");
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), cp), 1);
    assert!(f.fd.graph.ir.vbank[x].is_ptr_flow());
    assert_eq!(f.apply(&mut RulePtrFlow::new("subvar", true), cp), 0);
}

// ================================================================================================
// RuleFuncPtrEncoding
// ================================================================================================

fn funcptr_toy(align: i64) -> Toy {
    build(false, false, |e| {
        spec(e);
        if align >= 0 {
            e.open_element(ELEM_FUNCPTR).unwrap();
            e.write_signed_integer(ATTRIB_ALIGN, align).unwrap();
            e.close_element(ELEM_FUNCPTR).unwrap();
        }
    })
}

/// `CALLIND(p & mask)`.
fn masked_call(f: &mut Fx<'_>, mask: u64) -> (VarnodeId, OpId, OpId) {
    let p = f.inp(4);
    let m = f.c(4, mask);
    let (and, ao) = f.op(CpuiIntAnd, 4, &[p, m]);
    let call = f.op_noout(CpuiCallind, &[ao]);
    (p, and, call)
}

#[test]
fn func_ptr_encoding_is_read_from_the_compiler_specification() {
    let t = funcptr_toy(2);
    let w = World::new(&t);
    assert_eq!(w.arch.funcptr_align(), 1);
    let t = funcptr_toy(8);
    assert_eq!(World::new(&t).arch.funcptr_align(), 3);
    let t = funcptr_toy(0);
    assert_eq!(World::new(&t).arch.funcptr_align(), 0);
    let t = funcptr_toy(-1);
    assert_eq!(World::new(&t).arch.funcptr_align(), 0);
}

#[test]
fn func_ptr_encoding_removes_the_mask_of_the_low_bit() {
    let t = funcptr_toy(2);
    let mut f = fx(&t);
    let (p, and, call) = masked_call(&mut f, 0xffff_fffe);
    assert_eq!(f.apply(&mut RuleFuncPtrEncoding::new("analysis"), call), 1);
    assert_eq!((f.code(and), f.ins(and)), (CpuiCopy, vec![p]));
}

#[test]
fn func_ptr_encoding_needs_the_mask_of_the_alignment() {
    let t = funcptr_toy(4);
    let mut f = fx(&t);
    let (_, and, call) = masked_call(&mut f, 0xffff_fffe); // 4 byte alignment masks two bits
    f.no_change(&mut RuleFuncPtrEncoding::new("analysis"), call);
    assert_eq!(f.code(and), CpuiIntAnd);
    let (p, and, call) = masked_call(&mut f, 0xffff_fffc);
    assert_eq!(f.apply(&mut RuleFuncPtrEncoding::new("analysis"), call), 1);
    assert_eq!((f.code(and), f.ins(and)), (CpuiCopy, vec![p]));
    // no alignment at all
    let t = funcptr_toy(-1);
    let mut f = fx(&t);
    let (_, and, call) = masked_call(&mut f, 0xffff_fffe);
    f.no_change(&mut RuleFuncPtrEncoding::new("analysis"), call);
    assert_eq!(f.code(and), CpuiIntAnd);
    // the target is not a masked value
    let t = funcptr_toy(2);
    let mut f = fx(&t);
    let p = f.inp(4);
    let call = f.op_noout(CpuiCallind, &[p]);
    f.no_change(&mut RuleFuncPtrEncoding::new("analysis"), call);
}

// ================================================================================================
// RulePiecePathology
// ================================================================================================

/// `PIECE(SUBPIECE(src, 4), lo)` and the `RETURN` of it.
fn pathology(f: &mut Fx<'_>, src: VarnodeId, off: u64) -> (OpId, OpId) {
    let c = f.c(4, off);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[src, c]);
    let lo = f.inp(4);
    let (piece, po_) = f.op(CpuiPiece, 8, &[hi, lo]);
    let zero = f.c(4, 0);
    let ret = f.op_noout(CpuiReturn, &[zero, po_]);
    (piece, ret)
}

#[test]
fn piece_pathology_limits_the_bytes_of_the_return_value() {
    let t = toy();
    let mut f = fx(&t);
    let src = f.inp(8);
    let (piece, ret) = pathology(&mut f, src, 4);
    assert_eq!(f.fd.func_proto().return_bytes_consumed(), 0);
    assert_eq!(f.apply(&mut RulePiecePathology::new("protorecovery"), piece), 1);
    assert_eq!(f.fd.func_proto().return_bytes_consumed(), 4);
    // the mark that follows the data-flow is removed again, and the second time nothing is new
    assert!(!f.fd.graph.ir.obank[piece].is_mark());
    assert_eq!(f.apply(&mut RulePiecePathology::new("protorecovery"), piece), 0);
    assert_eq!(f.code(ret), CpuiReturn);
}

#[test]
fn piece_pathology_needs_the_high_bytes_of_a_value_nobody_wrote() {
    let t = toy();
    let mut f = fx(&t);
    // the low bytes are not a truncation
    let src = f.inp(8);
    let (piece, _) = pathology(&mut f, src, 0);
    f.no_change(&mut RulePiecePathology::new("protorecovery"), piece);
    // the source is the result of an ordinary operation
    let (a1, a2) = (f.inp(8), f.inp(8));
    let (_, sum) = f.op(CpuiIntAdd, 8, &[a1, a2]);
    let (piece, _) = pathology(&mut f, sum, 4);
    f.no_change(&mut RulePiecePathology::new("protorecovery"), piece);
    // the first piece is not a truncation at all
    let (lo, hi) = (f.inp(4), f.inp(4));
    let (piece, _) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.no_change(&mut RulePiecePathology::new("protorecovery"), piece);
    assert_eq!(f.fd.func_proto().return_bytes_consumed(), 0);
}

#[test]
fn piece_pathology_follows_copies_and_merges_back_to_an_input() {
    let t = toy();
    let mut f = fx(&t);
    let (a1, a2) = (f.inp(8), f.inp(8));
    let (_, c1) = f.op(CpuiCopy, 8, &[a1]);
    let (_, m) = f.multi(f.bl, 8, &[c1, a2]);
    let (piece, _) = pathology(&mut f, m, 4);
    assert_eq!(f.apply(&mut RulePiecePathology::new("protorecovery"), piece), 1);
    let mark_left = f.ops_of(f.bl).iter().any(|&o| f.fd.graph.ir.obank[o].is_mark());
    assert!(!mark_left, "every mark is cleared");
}

// ================================================================================================
// RuleExpandLoad
// ================================================================================================

/// A 4-byte pointer to `int8` read by a 4-byte `LOAD`; the pointer is `p + off` if `off` is given.
fn expand_load(f: &mut Fx<'_>, off: Option<u64>) -> (VarnodeId, OpId, VarnodeId, Option<OpId>) {
    let spc = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let p = f.inp(4);
    let int8 = f.w.t("int8");
    let pt = f.w.ptr(int8);
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, p, pt);
    let (addr, add) = match off {
        Some(o) => {
            let c = f.c(4, o);
            let (add, ao) = f.op(CpuiIntAdd, 4, &[p, c]);
            (ao, Some(add))
        }
        None => (p, None),
    };
    let (ld, lo) = f.op(CpuiLoad, 4, &[spc, addr]);
    (p, ld, lo, add)
}

#[test]
fn expand_load_widens_a_load_that_is_a_natural_truncation() {
    let t = toy();
    let mut f = fx(&t);
    let (p, ld, lo, _) = expand_load(&mut f, None);
    f.user(lo);
    assert_eq!(f.apply(&mut RuleExpandLoad::new("cleanup"), ld), 1);
    let new_out = f.out(ld);
    assert_ne!(new_out, lo);
    assert_eq!(f.size(new_out), 8);
    assert_eq!(f.ins(ld)[1], p);
    // the old output is now a truncation of the wide one
    let ops = f.ops_of(f.bl);
    let pos = ops.iter().position(|&o| o == ld).unwrap();
    let sub = ops[pos + 1];
    let sins = f.ins(sub);
    assert_eq!((f.code(sub), sins[0], f.konst(sins[1]), f.out(sub)), (CpuiSubpiece, new_out, (4, 0), lo));
}

#[test]
fn expand_load_widens_a_load_compared_through_a_mask() {
    let t = toy();
    let mut f = fx(&t);
    let (p, ld, lo, add) = expand_load(&mut f, Some(4)); // reads the high half of the 8 bytes
    let (k1, k2) = (f.c(4, 0xff), f.c(4, 0x12));
    let (and, ao) = f.op(CpuiIntAnd, 4, &[lo, k1]);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[ao, k2]);
    assert_eq!(f.apply(&mut RuleExpandLoad::new("cleanup"), ld), 1);
    let new_out = f.out(ld);
    assert_eq!(f.size(new_out), 8);
    assert_eq!(f.ins(ld)[1], p, "the offset moved into the constants");
    assert!(f.fd.graph.ir.obank[add.unwrap()].is_dead());
    let ains = f.ins(and);
    assert_eq!((ains[0], f.konst(ains[1])), (new_out, (8, 0xff << 32)));
    assert_eq!(f.konst(f.ins(eq)[1]), (8, 0x12 << 32));
    // no truncation is needed
    assert_eq!(f.codes().iter().filter(|&&c| c == CpuiSubpiece).count(), 0);
}

#[test]
fn expand_load_needs_a_pointer_to_something_bigger() {
    let t = toy();
    let mut f = fx(&t);
    // a pointer that has no type
    let spc = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let p = f.inp(4);
    let (ld, lo) = f.op(CpuiLoad, 4, &[spc, p]);
    f.user(lo);
    f.no_change(&mut RuleExpandLoad::new("cleanup"), ld);
    // the element is as big as the loaded value
    let int4 = f.w.t("int4");
    let pt = f.w.ptr(int4);
    let q = f.inp(4);
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, q, pt);
    let (ld, lo) = f.op(CpuiLoad, 4, &[spc, q]);
    f.user(lo);
    f.no_change(&mut RuleExpandLoad::new("cleanup"), ld);
    // the offset is out of the element, or not at the start of a little endian value
    let (_, ld, lo, _) = expand_load(&mut f, Some(8));
    f.user(lo);
    f.no_change(&mut RuleExpandLoad::new("cleanup"), ld);
    let (_, ld, lo, add) = expand_load(&mut f, Some(4));
    f.user(lo);
    f.no_change(&mut RuleExpandLoad::new("cleanup"), ld);
    assert!(!f.fd.graph.ir.obank[add.unwrap()].is_dead());
    // the value is used as a float
    let (_, ld, lo, _) = expand_load(&mut f, None);
    let float4 = f.w.t("float4");
    f.fd.highs.set_varnode_type(&mut f.fd.graph.ir.vbank, lo, float4);
    f.user(lo);
    f.no_change(&mut RuleExpandLoad::new("cleanup"), ld);
}
