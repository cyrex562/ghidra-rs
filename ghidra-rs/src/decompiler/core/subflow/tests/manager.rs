//! `LaneDescription` and `TransformManager`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, REG};
use crate::decompiler::core::transform::{AddressPolicy, LaneDescription, TransformManager, TvKind};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::fx;

#[test]
fn uniform_lanes_and_boundaries() {
    let d = LaneDescription::uniform(8, 2);
    assert_eq!((d.num_lanes(), d.whole_size()), (4, 8));
    assert_eq!((0..4).map(|i| d.position(i)).collect::<Vec<_>>(), [0, 2, 4, 6]);
    assert_eq!((0..4).map(|i| d.size(i)).collect::<Vec<_>>(), [2, 2, 2, 2]);
    assert_eq!([0, 2, 6, 8].map(|p| d.boundary(p)), [0, 1, 3, 4]); // the whole size maps to the lane count
    assert_eq!([-1, 1, 3, 9].map(|p| d.boundary(p)), [-1, -1, -1, -1]);
    let two = LaneDescription::two_lanes(8, 3, 5);
    assert_eq!((two.size(0), two.size(1), two.position(1)), (3, 5, 3));
    assert_eq!(two.boundary(3), 1);
    // a lane that does not exist reads as 0
    assert_eq!((d.size(9), d.position(-1)), (0, 0));
}

#[test]
fn subset_trims_to_a_range_of_whole_lanes() {
    let mut d = LaneDescription::uniform(8, 2);
    assert!(d.subset(0, 8)); // the whole range: nothing changes
    assert_eq!(d.num_lanes(), 4);
    assert!(!d.subset(1, 4)); // cuts through a lane
    assert!(!d.subset(2, 5));
    assert_eq!((d.num_lanes(), d.whole_size()), (4, 8)); // unchanged by the failures
    assert!(d.subset(2, 4));
    assert_eq!((d.num_lanes(), d.whole_size()), (2, 4));
    assert_eq!((d.position(0), d.position(1)), (0, 2));
}

#[test]
fn restriction_and_extension() {
    let d = LaneDescription::uniform(8, 2);
    // truncating 4 bytes off the lowest lane of a 4-lane subset starting at lane 0, dropping 2 bytes
    assert_eq!(d.restriction(4, 0, 2, 4), Some((2, 1)));
    assert_eq!(d.restriction(4, 1, 2, 2), Some((1, 2))); // relative to the subset start at lane 1
    assert_eq!(d.restriction(4, 0, 1, 2), None); // not on a lane boundary
    assert_eq!(d.restriction(4, 0, 2, 0), None); // no lane in it
    assert_eq!(d.restriction(4, 0, 6, 4), None); // beyond the description
    // a subset starting at lane 1 sits 2 bytes into an extension of 8 bytes
    assert_eq!(d.extension(2, 1, 2, 8), Some((4, 0)));
    assert_eq!(d.extension(2, 1, 4, 8), None); // it would start before the description
    assert_eq!(d.extension(2, 1, 1, 8), None);
}

/// Replace `t = COPY a` with two 2-byte COPYs of the lanes of the input, make the consumer a `PIECE` of
/// the lanes, and put a new op in front of the low copy. The input is split into two new inputs.
#[test]
fn apply_splits_an_input_and_its_copy() {
    let tc = toy();
    let mut f = fx(&tc);
    let va = f.inp(4);
    let (copy_op, t) = f.op(CpuiCopy, 4, &[va]);
    let (neg, u) = f.op(CpuiIntNegate, 4, &[t]);
    f.user(u);

    let mut tm = TransformManager::new(AddressPolicy::Default);
    let desc = LaneDescription::uniform(4, 2);
    let (rv_a, rv_t) = f.trace(|fd, env| {
        (tm.new_split(fd, env, va, &desc).unwrap(), tm.new_split(fd, env, t, &desc).unwrap())
    });
    assert_eq!(tm.var(rv_a).kind(), TvKind::Piece); // the register keeps its storage
    assert_eq!(tm.var(rv_a.lane(1)).value(), 16); // bit position of the high lane
    assert_eq!(tm.var(rv_t).kind(), TvKind::PieceTemp); // a temporary has no storage to keep
    assert_eq!((tm.var(rv_t.lane(1)).byte_size(), tm.var(rv_t.lane(1)).bit_size()), (2, 16));
    let lo = tm.new_op_replace(1, CpuiCopy, copy_op);
    tm.op_set_input(lo, rv_a, 0);
    tm.op_set_output(lo, rv_t);
    assert_eq!(tm.var(rv_t).def(), Some(lo));
    let hi = tm.new_op_replace(1, CpuiCopy, copy_op);
    tm.op_set_input(hi, rv_a.lane(1), 0);
    tm.op_set_output(hi, rv_t.lane(1));
    let extra = tm.new_op(1, CpuiIntNegate, lo);
    tm.op_set_input(extra, rv_a, 0);
    let extra_out = tm.new_unique(2);
    tm.op_set_output(extra, extra_out);
    let join = tm.new_preexisting_op(2, CpuiPiece, neg);
    tm.op_set_input(join, rv_t.lane(1), 0);
    tm.op_set_input(join, rv_t, 1);

    tm.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    // the original copy is gone, the new ops sit where it was, `extra` in front of the low copy
    assert!(f.is_dead(copy_op));
    let codes = f.codes();
    assert_eq!(codes[..4], [CpuiIntNegate, CpuiCopy, CpuiCopy, CpuiPiece]);
    let ops = f.ops();
    let (extra_new, lo_new, hi_new) = (ops[0], ops[1], ops[2]);
    assert_eq!(tm.op(extra).replacement(), Some(extra_new));
    assert_eq!(tm.op(lo).replacement(), Some(lo_new));
    assert_eq!(f.size(f.out(extra_new)), 2);
    // the input was split into two 2-byte inputs at the old storage
    let (in_lo, in_hi) = (f.ins(lo_new)[0], f.ins(hi_new)[0]);
    assert!(f.is_input(in_lo) && f.is_input(in_hi));
    assert_eq!((f.addr(in_lo), f.size(in_lo)), (a(REG, 0x1000), 2));
    assert_eq!((f.addr(in_hi), f.size(in_hi)), (a(REG, 0x1002), 2));
    assert_eq!(f.ins(extra_new)[0], in_lo);
    // the old input is gone: nothing reads it, and it is not an input any more
    assert!(f.fd.graph.ir.vbank.iter_loc().all(|v| v != va));
    // the consumer is a PIECE of the two temporaries
    assert_eq!(neg, ops[3]);
    assert_eq!(f.ins(neg), [f.out(hi_new), f.out(lo_new)]);
    assert_eq!(f.size(f.out(neg)), 4);
}

#[test]
fn placeholders_for_constants_pieces_and_guards() {
    let tc = toy();
    let mut f = fx(&tc);
    let k = f.c(4, 0x1234_5678);
    let big = f.inp(4);
    let mut tm = TransformManager::new(AddressPolicy::Default);
    let desc = LaneDescription::uniform(4, 2);
    f.trace(|fd, env| {
        // a constant splits into constant lanes
        let rv = tm.new_split(fd, env, k, &desc).unwrap();
        assert_eq!((tm.var(rv).kind(), tm.var(rv).value()), (TvKind::Constant, 0x5678));
        assert_eq!(tm.var(rv.lane(1)).value(), 0x1234);
        // the getters find what exists and refuse a piece of another size
        let p = tm.new_piece(fd, env, big, 16, 0);
        assert_eq!(tm.get_piece(fd, env, big, 16, 0).unwrap(), p);
        assert!(tm.get_piece(fd, env, big, 8, 0).is_err());
        assert_eq!(tm.get_split(fd, env, big, &desc).unwrap(), p);
        // a preexisting varnode is a piece of itself
        let other = tm.get_preexisting_varnode(fd, big);
        assert_eq!(other, p); // the map has it already
        // an unaligned bit offset cannot keep its address
        let q = tm.new_piece(fd, env, k, 8, 3);
        assert_eq!(tm.var(q).kind(), TvKind::PieceTemp);
        // a constant is a fresh placeholder each time
        let c1 = tm.get_preexisting_varnode(fd, k);
        let c2 = tm.get_preexisting_varnode(fd, k);
        assert_ne!(c1, c2);
        assert_eq!(tm.var(c1).value(), 0x1234_5678);
        // a piece of a constant
        let c3 = tm.new_constant(2, 16, 0x1234_5678);
        assert_eq!(tm.var(c3).value(), 0x1234);
        // the guard: slot 0 always builds; a piece reached on a later slot waits for slot 0
        assert!(tm.preexisting_guard(0, p));
        assert!(!tm.preexisting_guard(1, p));
        assert!(tm.preexisting_guard(1, c1));
        assert!(!tm.preexisting_guard(1, q));
    });
    // marks
    assert!(!tm.is_marked(big));
    tm.set_mark(big);
    assert!(tm.is_marked(big));
    tm.clear_varnode_marks();
    assert!(!tm.is_marked(big));
    // an empty description cannot split anything
    let empty = LaneDescription::uniform(0, 4);
    let r = f.trace(|fd, env| tm.new_split(fd, env, big, &empty));
    assert!(r.is_err());
}

#[test]
fn incomplete_placeholders_are_errors_not_panics() {
    let tc = toy();
    let mut f = fx(&tc);
    let va = f.inp(4);
    let (copy_op, t) = f.op(CpuiCopy, 4, &[va]);
    f.user(t);
    let mut tm = TransformManager::new(AddressPolicy::Default);
    let rop = tm.new_op_replace(1, CpuiCopy, copy_op);
    let out = tm.new_unique(4);
    tm.op_set_output(rop, out);
    // input 0 of the new op was never set
    assert!(tm.apply(&mut f.fd, &mut f.w.env()).is_err());
}
