//! `LaneDivide`.

use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, RAM, REG};
use crate::decompiler::core::subflow::LaneDivide;
use crate::decompiler::core::transform::{LaneDescription, LanedRegister};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::fx::fx;

/// The description of an 8-byte register split into the 4-byte lanes its laned-register record allows.
fn two_lanes() -> LaneDescription {
    let reg = LanedRegister::parse_sizes(8, "2,4").unwrap();
    assert_eq!(reg.iter().collect::<Vec<_>>(), [2, 4]);
    assert!(reg.allowed_lane(4));
    LaneDescription::uniform(reg.whole_size(), 4)
}

/// `x = a ^ b` on two vector inputs, each lane then read by a `SUBPIECE`.
#[test]
fn bitwise_op_on_vector_inputs_splits_into_lanes() {
    let t = toy();
    let mut f = fx(&t);
    let (va, vb) = (f.inp(8), f.inp(8));
    let (xor, x) = f.op(CpuiIntXor, 8, &[va, vb]);
    let (sp_lo, lo) = f.subpiece(4, x, 0);
    let (sp_hi, hi) = f.subpiece(4, x, 4);
    f.user(lo);
    f.user(hi);
    let (codes, nvn) = (f.codes(), f.num_varnodes());

    let desc = two_lanes();
    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn)); // tracing changes nothing
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    assert!(f.is_dead(xor));
    for (sp, lane) in [(sp_lo, 0u64), (sp_hi, 4)] {
        assert_eq!(f.code(sp), CpuiCopy);
        let new_xor = f.def(f.ins(sp)[0]);
        assert_eq!(f.code(new_xor), CpuiIntXor);
        assert_eq!(f.size(f.out(new_xor)), 4);
        // both operands are new 4-byte inputs of the register storage of the old ones
        let ins = f.ins(new_xor);
        assert!(f.is_input(ins[0]) && f.is_input(ins[1]));
        assert_eq!((f.size(ins[0]), f.size(ins[1])), (4, 4));
        assert_eq!(f.addr(ins[0]), a(REG, 0x1000 + lane));
        assert_eq!(f.addr(ins[1]), a(REG, 0x1010 + lane));
    }
    // the 8-byte inputs are replaced
    assert!(f.fd.graph.ir.vbank.iter_loc().all(|v| v != va && v != vb));
}

/// `x = LOAD(ptr); y = ~x; STORE(ptr2, y)`: loads and stores of each lane at consecutive offsets.
#[test]
fn load_not_and_store_split_with_lane_pointers() {
    let t = toy();
    let mut f = fx(&t);
    let (ptr, ptr2) = (f.inp(4), f.inp(4));
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 8, &[space, ptr]);
    let (_, y) = f.op(CpuiIntNegate, 8, &[x]);
    let space2 = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let st = f.op_noout(CpuiStore, &[space2, ptr2, y]);

    let desc = two_lanes();
    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();

    assert!(f.is_dead(ld) && f.is_dead(st));
    let ops = f.ops();
    let of = |c| ops.iter().copied().filter(|&o| f.code(o) == c).collect::<Vec<_>>();
    let (loads, stores, negs, adds) = (of(CpuiLoad), of(CpuiStore), of(CpuiIntNegate), of(CpuiIntAdd));
    assert_eq!((loads.len(), stores.len(), negs.len(), adds.len()), (2, 2, 2, 2));
    // lane 0 loads from the pointer, lane 1 from ptr + 4
    assert_eq!(f.ins(loads[0])[1], ptr);
    let p1 = f.def(f.ins(loads[1])[1]);
    assert_eq!(f.code(p1), CpuiIntAdd);
    assert_eq!((f.ins(p1)[0], f.val(f.ins(p1)[1])), (ptr, 4));
    assert!(loads.iter().all(|&l| f.size(f.out(l)) == 4));
    // the stores write the negated lanes
    assert_eq!(f.ins(stores[0])[1], ptr2);
    let p2 = f.def(f.ins(stores[1])[1]);
    assert_eq!((f.ins(p2)[0], f.val(f.ins(p2)[1])), (ptr2, 4));
    for (st, neg) in stores.iter().zip(&negs) {
        assert_eq!(f.ins(*st)[2], f.out(*neg));
        assert_eq!(f.size(f.ins(*st)[2]), 4);
    }
    // each negate reads the lane its load produced
    for (neg, ld) in negs.iter().zip(&loads) {
        assert_eq!(f.ins(*neg)[0], f.out(*ld));
    }
}

/// `x = PIECE(h, l)` and `z = ZEXT(l)` model into plain copies of lanes, and zeros for the rest.
#[test]
fn piece_and_zext_become_lane_copies() {
    let t = toy();
    let mut f = fx(&t);
    let (h, l) = (f.inp(4), f.inp(4));
    let (_, x) = f.op(CpuiPiece, 8, &[h, l]);
    let (sp_x_hi, xh) = f.subpiece(4, x, 4);
    let (sp_x_lo, xl) = f.subpiece(4, x, 0);
    f.user(xh);
    f.user(xl);

    let desc = two_lanes();
    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, false)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    // high lane: h -> COPY -> COPY(sub); low lane: l -> COPY -> COPY(sub)
    for (sp, src) in [(sp_x_hi, h), (sp_x_lo, l)] {
        assert_eq!(f.code(sp), CpuiCopy);
        let c = f.def(f.ins(sp)[0]);
        assert_eq!(f.code(c), CpuiCopy);
        assert_eq!(f.ins(c)[0], src);
    }

    // the zero extension
    let mut g = fx(&t);
    let l2 = g.inp(4);
    let (_, z) = g.op(CpuiIntZext, 8, &[l2]);
    let (sp_hi, zh) = g.subpiece(4, z, 4);
    let (sp_lo, zl) = g.subpiece(4, z, 0);
    g.user(zh);
    g.user(zl);
    let mut flow = g.trace(|fd, env| LaneDivide::new(fd, env, z, &desc, false)).unwrap();
    assert!(g.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut g.fd, &mut g.w.env()).unwrap();
    g.verify();
    let zero_copy = g.def(g.ins(sp_hi)[0]);
    assert_eq!(g.code(zero_copy), CpuiCopy);
    let k = g.ins(zero_copy)[0];
    assert_eq!((g.size(k), g.val(k)), (4, 0));
    assert_eq!(g.ins(g.def(g.ins(sp_lo)[0]))[0], l2);
}

/// Released 12.2: `z = ZEXT(#0)` needs no lanes for the input, so every lane of `z` is a zero.
#[test]
fn zext_of_a_zero_constant_writes_zero_to_every_lane() {
    let t = toy();
    let desc = two_lanes();
    let mut g = fx(&t);
    let zero = g.c(4, 0);
    let (_, z) = g.op(CpuiIntZext, 8, &[zero]);
    let (sp_hi, zh) = g.subpiece(4, z, 4);
    let (sp_lo, zl) = g.subpiece(4, z, 0);
    g.user(zh);
    g.user(zl);
    let mut flow = g.trace(|fd, env| LaneDivide::new(fd, env, z, &desc, false)).unwrap();
    assert!(g.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut g.fd, &mut g.w.env()).unwrap();
    g.verify();
    for sp in [sp_hi, sp_lo] {
        let lane_copy = g.def(g.ins(sp)[0]);
        assert_eq!(g.code(lane_copy), CpuiCopy);
        let k = g.ins(lane_copy)[0];
        assert_eq!((g.size(k), g.val(k)), (4, 0));
    }
}

/// A `SUBPIECE` smaller than a lane ends the flow only if downcasts are allowed.
#[test]
fn subpiece_smaller_than_a_lane_is_a_terminator_only_when_allowed() {
    let t = toy();
    let mut f = fx(&t);
    let (va, vb) = (f.inp(8), f.inp(8));
    let (_, x) = f.op(CpuiIntOr, 8, &[va, vb]);
    let (sp, small) = f.subpiece(2, x, 4);
    f.user(small);
    let desc = two_lanes();

    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, false)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());

    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, true)).unwrap();
    assert!(f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    flow.apply(&mut f.fd, &mut f.w.env()).unwrap();
    f.verify();
    // the SUBPIECE is kept, on the high lane, from its start
    assert_eq!(f.code(sp), CpuiSubpiece);
    let ins = f.ins(sp);
    assert_eq!((f.size(ins[0]), f.val(ins[1])), (4, 0));
    assert_eq!(f.code(f.def(ins[0])), CpuiIntOr);
}

/// An arithmetic use of the whole vector makes the lanes inconsistent.
#[test]
fn arithmetic_use_stops_the_lane_split_unchanged() {
    let t = toy();
    let mut f = fx(&t);
    let (va, vb) = (f.inp(8), f.inp(8));
    let (_, x) = f.op(CpuiIntAnd, 8, &[va, vb]);
    let (_, sum) = f.op(CpuiIntAdd, 8, &[x, vb]);
    f.user(sum);
    let (codes, nvn) = (f.codes(), f.num_varnodes());
    let desc = two_lanes();
    let mut flow = f.trace(|fd, env| LaneDivide::new(fd, env, x, &desc, false)).unwrap();
    assert!(!f.trace(|fd, env| flow.do_trace(fd, env)).unwrap());
    assert_eq!((f.codes(), f.num_varnodes()), (codes, nvn));
    f.verify();
}
