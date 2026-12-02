//! `SplitFlow`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::subflow::SplitFlow;
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::fx;

/// `w = PIECE(hi, lo); w2 = COPY(w); lo2 = SUBPIECE(w2, 0); hi2 = SUBPIECE(w2, 4)`: a 64-bit value that
/// is two independent 32-bit values.
#[test]
fn piece_copy_and_subpieces_split_into_two_halves() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (copy, w2) = f.op(CpuiCopy, 8, &[w]);
    let (sp_lo, lo2) = f.subpiece(4, w2, 0);
    let (sp_hi, hi2) = f.subpiece(4, w2, 4);
    f.user(lo2);
    f.user(hi2);
    let (codes, nvn) = (f.codes(), f.num_varnodes());

    let mut flow = f.trace(|fd, env| SplitFlow::new(fd, env, w2, 4)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn)); // tracing changes nothing
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // the 8-byte ops are gone
    assert!(f.is_dead(piece) && f.is_dead(copy));
    // each half is a chain of 4-byte copies from the matching original input
    for (sp, half) in [(sp_lo, lo), (sp_hi, hi)] {
        assert_eq!(f.code(sp), CpuiCopy);
        let c2 = f.def(f.ins(sp)[0]); // the split COPY
        assert_eq!((f.code(c2), f.size(f.out(c2))), (CpuiCopy, 4));
        let c1 = f.def(f.ins(c2)[0]); // the split PIECE
        assert_eq!((f.code(c1), f.size(f.out(c1))), (CpuiCopy, 4));
        assert_eq!(f.ins(c1)[0], half);
    }
}

#[test]
fn shifts_and_zext_through_a_split_value() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    // w >> 32 selects the high half; w >> 40 selects part of it
    let c32 = f.c(4, 32);
    let (shr, s1) = f.op(CpuiIntRight, 8, &[w, c32]);
    let c40 = f.c(4, 40);
    let (sar, s2) = f.op(CpuiIntSright, 8, &[w, c40]);
    let (sp, s3) = f.subpiece(4, w, 0);
    f.user(s1);
    f.user(s2);
    f.user(s3);

    let mut flow = f.trace(|fd, env| SplitFlow::new(fd, env, w, 4)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // an exact shift by the low size becomes a ZEXT of the high half
    assert_eq!(f.code(shr), CpuiIntZext);
    assert_eq!(f.ins(shr).len(), 1);
    assert_eq!(f.size(f.ins(shr)[0]), 4);
    // a longer one keeps the shift, of the sign-extended high half, by the remaining 8 bits
    assert_eq!(f.code(sar), CpuiIntSright);
    let ins = f.ins(sar);
    assert_eq!(f.code(f.def(ins[0])), CpuiIntSext);
    assert_eq!((f.size(ins[0]), f.val(ins[1])), (8, 8));
    // the low SUBPIECE is a plain copy of the low half
    assert_eq!(f.code(sp), CpuiCopy);
}

#[test]
fn indirect_is_split_with_a_shared_iop() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (fx_op, fxv) = f.op(CpuiCopy, 4, &[lo]); // the op the INDIRECT is a side effect of
    f.user(fxv);
    let iop = f.fd.new_varnode_iop(&mut f.w.env(), fx_op).unwrap();
    let (ind, w2) = f.op(CpuiIndirect, 8, &[w, iop]);
    let (sp_lo, lo2) = f.subpiece(4, w2, 0);
    let (sp_hi, hi2) = f.subpiece(4, w2, 4);
    f.user(lo2);
    f.user(hi2);

    let mut flow = f.trace(|fd, env| SplitFlow::new(fd, env, w2, 4)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    assert!(f.is_dead(ind));
    let iop_space = f.w.arch.spaces().iop_space().unwrap();
    for sp in [sp_lo, sp_hi] {
        let new_ind = f.def(f.ins(sp)[0]);
        assert_eq!(f.code(new_ind), CpuiIndirect);
        let ins = f.ins(new_ind);
        assert_eq!(f.size(ins[0]), 4);
        assert_eq!(f.fd.graph.ir.vbank[ins[1]].space(), iop_space);
    }
}

/// Inputs cannot be split, and a use the split cannot follow aborts the trace.
#[test]
fn unsplittable_flow_fails_without_changes() {
    let t = toy();
    let mut f = fx(&t);
    // the root itself is an input
    let big = f.inp(8);
    let mut flow = f.trace(|fd, env| SplitFlow::new(fd, env, big, 4)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());

    // an arithmetic use of the whole value
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (_, sum) = f.op(CpuiIntAdd, 8, &[w, big]);
    f.user(sum);
    let (codes, nvn) = (f.codes(), f.num_varnodes());
    let mut flow = f.trace(|fd, env| SplitFlow::new(fd, env, w, 4)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn));
    f.verify();
}
