//! Tests of the double precision forms and rules.
//!
//! The C++ has no unit tests of `double.cc` (it is exercised through the whole decompiler), so each
//! test builds a function by hand on the toy machine (32-bit registers, 8-byte values in two
//! pieces) and states the rewrite the C++ source prescribes: the op that built the output whole
//! becomes one operation on the wholes of the inputs. A negative test checks the rule returns 0 and
//! changes nothing. The integrity of the op/varnode graph is verified after each application.

use crate::decompiler::core::action::{ActionDatabase, ActionDbError, Rule};
use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, REG};
use crate::decompiler::core::ir::{varnode_flags, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::super::fixture::{fx, Fx};
use super::*;

/// A known double precision value: an 8-byte input `w` and its two marked `SUBPIECE` halves.
struct Pair {
    w: VarnodeId,
    lo: VarnodeId,
    hi: VarnodeId,
}

/// Make the first block the start block of the graph (the forms may create an op at its start).
fn start(f: &mut Fx<'_>) {
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, f.bl).unwrap();
}

/// `w` input of 8 bytes, `lo = SUBPIECE(w,0)`, `hi = SUBPIECE(w,4)`, both marked as precision pieces.
fn pair(f: &mut Fx<'_>) -> Pair {
    let w = f.inp(8);
    let (c0, c4) = (f.c(4, 0), f.c(4, 4));
    let (_, lo) = f.op(CpuiSubpiece, 4, &[w, c0]);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.fd.graph.ir.vbank[lo].set_precis_lo();
    f.fd.graph.ir.vbank[hi].set_precis_hi();
    Pair { w, lo, hi }
}

/// `PIECE(hi, lo)` that gives the output of a double precision operation its whole, with a reader.
fn out_whole(f: &mut Fx<'_>, hi: VarnodeId, lo: VarnodeId) -> OpId {
    let (op, res) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.user(res);
    op
}

/// Run `RuleDoubleIn` on the `SUBPIECE` that makes the low piece of `p`.
fn run_in(f: &mut Fx<'_>, p: &Pair) -> i32 {
    let sub = f.def(p.lo);
    f.apply(&mut RuleDoubleIn::new("doubleprecis"), sub)
}

/// The op that defines the whole `v` is a `PIECE` of `(hi, lo)`.
fn assert_piece_of(f: &Fx<'_>, v: VarnodeId, hi: VarnodeId, lo: VarnodeId) {
    let op = f.def(v);
    assert_eq!(f.code(op), CpuiPiece);
    assert_eq!(f.ins(op), vec![hi, lo]);
}

// ================================================================================================
// AddForm, SubForm
// ================================================================================================

#[test]
fn add_form_carry_chain_becomes_a_64_bit_add() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (_, reslo) = f.op(CpuiIntAdd, 4, &[p.lo, lo2]);
    let (_, carry) = f.op(CpuiIntCarry, 1, &[p.lo, lo2]);
    let (_, z) = f.op(CpuiIntZext, 4, &[carry]);
    let (_, t1) = f.op(CpuiIntAdd, 4, &[p.hi, hi2]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[t1, z]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntAdd);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi2, lo2); // the second operand's whole was created
    assert_eq!(f.size(ins[1]), 8);
}

#[test]
fn add_form_with_a_constant_second_operand() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    // x + 0x1_0000_0005: reslo = lo + 5, carry = (-5 u<= lo) written as `#0xfffffffa < lo`, reshi = hi + 1 + zext(carry)
    let c5 = f.c(4, 5);
    let (_, reslo) = f.op(CpuiIntAdd, 4, &[p.lo, c5]);
    let neg = f.c(4, 0xffff_fffa);
    let (_, carry) = f.op(CpuiIntLess, 1, &[neg, p.lo]);
    let (_, z) = f.op(CpuiIntZext, 4, &[carry]);
    let c1 = f.c(4, 1);
    let (_, t1) = f.op(CpuiIntAdd, 4, &[p.hi, c1]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[t1, z]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntAdd);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (8, 0x1_0000_0005));
}

#[test]
fn add_form_needs_the_carry() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (_, reslo) = f.op(CpuiIntAdd, 4, &[p.lo, lo2]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[p.hi, hi2]); // no carry into the high half
    out_whole(&mut f, reshi, reslo);
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

#[test]
fn sub_form_borrow_chain_becomes_a_64_bit_sub() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let m1 = f.c(4, 0xffff_ffff);
    // reslo = lo1 + -lo2
    let (_, nlo2) = f.op(CpuiIntMult, 4, &[lo2, m1]);
    let (_, reslo) = f.op(CpuiIntAdd, 4, &[p.lo, nlo2]);
    // reshi = hi1 + -hi2 + -zext(lo1 < lo2)
    let (_, less) = f.op(CpuiIntLess, 1, &[p.lo, lo2]);
    let (_, z) = f.op(CpuiIntZext, 4, &[less]);
    let (_, nz) = f.op(CpuiIntMult, 4, &[z, m1]);
    let (_, nhi2) = f.op(CpuiIntMult, 4, &[hi2, m1]);
    let (_, t1) = f.op(CpuiIntAdd, 4, &[p.hi, nhi2]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[t1, nz]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntSub);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi2, lo2);
}

// ================================================================================================
// LogicalForm
// ================================================================================================

#[test]
fn logical_form_and_or_xor_of_the_pieces() {
    for opc in [CpuiIntAnd, CpuiIntOr, CpuiIntXor] {
        let t = toy();
        let mut f = fx(&t);
        start(&mut f);
        let p = pair(&mut f);
        let q = pair(&mut f); // the other operand is a known pair too
        let (_, reslo) = f.op(opc, 4, &[p.lo, q.lo]);
        let (_, reshi) = f.op(opc, 4, &[p.hi, q.hi]);
        let piece = out_whole(&mut f, reshi, reslo);
        assert_eq!(run_in(&mut f, &p), 1, "{opc:?}");
        assert_eq!(f.code(piece), opc);
        assert_eq!(f.ins(piece), vec![p.w, q.w]);
    }
}

#[test]
fn logical_form_with_a_constant_operand() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (clo, chi) = (f.c(4, 0xff), f.c(4, 0xf0));
    let (_, reslo) = f.op(CpuiIntAnd, 4, &[p.lo, clo]);
    let (_, reshi) = f.op(CpuiIntAnd, 4, &[p.hi, chi]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntAnd);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (8, 0xf0_0000_00ff));
}

#[test]
fn logical_form_does_not_pair_a_piece_with_itself() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (_, reslo) = f.op(CpuiIntXor, 4, &[p.lo, p.lo]);
    let (_, reshi) = f.op(CpuiIntXor, 4, &[p.hi, p.hi]);
    out_whole(&mut f, reshi, reslo);
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

// ================================================================================================
// Equal1Form, Equal2Form, Equal3Form
// ================================================================================================

#[test]
fn equal3_form_and_of_the_pieces_compared_with_minus_one() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (_, both) = f.op(CpuiIntAnd, 4, &[p.hi, p.lo]);
    let k = f.c(4, 0xffff_ffff);
    let (cmp, res) = f.op(CpuiIntEqual, 1, &[both, k]);
    f.user(res);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(cmp), CpuiIntEqual);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (8, u64::MAX));
}

#[test]
fn equal3_form_needs_all_ones() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (_, both) = f.op(CpuiIntAnd, 4, &[p.hi, p.lo]);
    let k = f.c(4, 0xffff_fffe);
    let (_, res) = f.op(CpuiIntEqual, 1, &[both, k]);
    f.user(res);
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

#[test]
fn equal2_form_and_of_two_equalities_and_or_of_two_inequalities() {
    for (eq, join) in [(CpuiIntEqual, CpuiBoolAnd), (CpuiIntNotequal, CpuiBoolOr)] {
        let t = toy();
        let mut f = fx(&t);
        start(&mut f);
        let p = pair(&mut f);
        let (lo2, hi2) = (f.inp(4), f.inp(4));
        let (_, e_hi) = f.op(eq, 1, &[p.hi, hi2]);
        let (_, e_lo) = f.op(eq, 1, &[p.lo, lo2]);
        let (j, res) = f.op(join, 1, &[e_hi, e_lo]);
        f.user(res);
        assert_eq!(run_in(&mut f, &p), 1, "{eq:?}");
        assert_eq!(f.code(j), eq);
        let ins = f.ins(j);
        assert_eq!(ins[0], p.w);
        assert_piece_of(&f, ins[1], hi2, lo2);
    }
}

#[test]
fn equal2_form_with_two_constant_halves() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (clo, chi) = (f.c(4, 0x11), f.c(4, 0x22));
    let (_, e_hi) = f.op(CpuiIntEqual, 1, &[p.hi, chi]);
    let (_, e_lo) = f.op(CpuiIntEqual, 1, &[p.lo, clo]);
    let (j, res) = f.op(CpuiBoolAnd, 1, &[e_hi, e_lo]);
    f.user(res);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(j), CpuiIntEqual);
    assert_eq!(f.konst(f.ins(j)[1]), (8, 0x22_0000_0011));
}

/// Blocks of a branching equality test: `hi == hi2` in `b0`, then `lo == lo2` in `b1`; both fall
/// to `f_` when the test fails and to `t_` when both match.
fn equal1_blocks(f: &mut Fx<'_>, p: &Pair, lo2: VarnodeId, hi2: VarnodeId) -> (OpId, OpId, OpId, crate::decompiler::core::ir::BlockId) {
    let b0 = f.bl;
    let (b1, t_, f_) = (f.block(), f.block(), f.block());
    f.link(b0, f_);
    f.link(b0, b1);
    f.link(b1, f_);
    f.link(b1, t_);
    let (_, e_hi) = f.op_in(b0, CpuiIntEqual, 1, &[p.hi, hi2]);
    let hibool = f.cbranch(b0, e_hi);
    let (eqlo, e_lo) = f.op_in(b1, CpuiIntEqual, 1, &[p.lo, lo2]);
    let lobool = f.cbranch(b1, e_lo);
    let _ = eqlo;
    (hibool, lobool, f.def(e_hi), b1)
}

#[test]
fn equal1_form_two_branches_become_one_compare() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (hibool, lobool, _, _) = equal1_blocks(&mut f, &p, lo2, hi2);
    assert_eq!(run_in(&mut f, &p), 1);
    // the high branch now tests the whole compare
    let cond = f.ins(hibool)[1];
    let cmp = f.def(cond);
    assert_eq!(f.code(cmp), CpuiIntEqual);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi2, lo2);
    // the low branch always goes to the original true block
    assert_eq!(f.konst(f.ins(lobool)[1]), (1, 1));
}

// ================================================================================================
// LessThreeWay, LessConstForm
// ================================================================================================

/// The three way unsigned less-than in three blocks: `hi < hi2` (true: `t_`), else `hi == hi2` (false: `f_`),
/// else `lo < lo2` (true: `t_`, false: `f_`).
fn three_way(f: &mut Fx<'_>, p: &Pair, lo2: VarnodeId, hi2: VarnodeId) -> (OpId, OpId, OpId) {
    let bh = f.bl;
    let (be, bl, t_, f_) = (f.block(), f.block(), f.block(), f.block());
    f.link(bh, be);
    f.link(bh, t_);
    f.link(be, f_);
    f.link(be, bl);
    f.link(bl, f_);
    f.link(bl, t_);
    let (_, c_hi) = f.op_in(bh, CpuiIntLess, 1, &[p.hi, hi2]);
    let hiless = f.cbranch(bh, c_hi);
    let (_, c_eq) = f.op_in(be, CpuiIntEqual, 1, &[p.hi, hi2]);
    let hieq = f.cbranch(be, c_eq);
    let (_, c_lo) = f.op_in(bl, CpuiIntLess, 1, &[p.lo, lo2]);
    let loless = f.cbranch(bl, c_lo);
    (hiless, hieq, loless)
}

#[test]
fn less_three_way_becomes_one_compare_on_the_wholes() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (hiless, hieq, _) = three_way(&mut f, &p, lo2, hi2);
    assert_eq!(run_in(&mut f, &p), 1);
    let cmp = f.def(f.ins(hiless)[1]);
    assert_eq!(f.code(cmp), CpuiIntLess);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi2, lo2);
    // the middle branch now always goes to its false block
    assert_eq!(f.konst(f.ins(hieq)[1]), (1, 0));
}

#[test]
fn less_three_way_needs_the_blocks_to_be_empty_but_for_the_compare() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (_, _, loless) = three_way(&mut f, &p, lo2, hi2);
    // an extra statement in the low block
    let lb = f.ins(loless);
    let _ = lb;
    let blk = f.fd.graph.ir.obank[loless].parent().unwrap();
    let x = f.inp(4);
    f.op_in(blk, CpuiIntNegate, 4, &[x]);
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

#[test]
fn less_const_form_compare_of_the_high_half_with_a_constant() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let c5 = f.c(4, 5);
    let (cmp, res) = f.op(CpuiIntLess, 1, &[p.hi, c5]);
    f.cbranch(f.bl, res);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(cmp), CpuiIntLess);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (8, 5 << 32));
}

#[test]
fn less_const_form_less_equal_fills_the_low_half_with_ones() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let c5 = f.c(4, 5);
    let (cmp, res) = f.op(CpuiIntSlessequal, 1, &[p.hi, c5]);
    f.cbranch(f.bl, res);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(cmp), CpuiIntSlessequal);
    assert_eq!(f.konst(f.ins(cmp)[1]), (8, (5 << 32) | 0xffff_ffff));
}

#[test]
fn less_const_form_only_applies_to_a_branch() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let c5 = f.c(4, 5);
    let (_, res) = f.op(CpuiIntLess, 1, &[p.hi, c5]);
    f.user(res); // not a CBRANCH
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

// ================================================================================================
// ShiftForm
// ================================================================================================

#[test]
fn shift_form_left() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (c8, c24) = (f.c(4, 8), f.c(4, 24));
    let (_, reslo) = f.op(CpuiIntLeft, 4, &[p.lo, c8]);
    let (_, midlo) = f.op(CpuiIntRight, 4, &[p.lo, c24]);
    let c8b = f.c(4, 8);
    let (_, hishift) = f.op(CpuiIntLeft, 4, &[p.hi, c8b]);
    let (_, reshi) = f.op(CpuiIntOr, 4, &[midlo, hishift]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntLeft);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (4, 8));
}

#[test]
fn shift_form_right_unsigned_and_signed() {
    for opc in [CpuiIntRight, CpuiIntSright] {
        let t = toy();
        let mut f = fx(&t);
        start(&mut f);
        let p = pair(&mut f);
        let (c8, c24) = (f.c(4, 8), f.c(4, 24));
        let (_, hishift) = f.op(opc, 4, &[p.hi, c8]);
        let (_, midhi) = f.op(CpuiIntLeft, 4, &[p.hi, c24]);
        let c8b = f.c(4, 8);
        let (_, midlo) = f.op(CpuiIntRight, 4, &[p.lo, c8b]);
        let (_, reslo) = f.op(CpuiIntOr, 4, &[midlo, midhi]);
        let piece = out_whole(&mut f, hishift, reslo);
        assert_eq!(run_in(&mut f, &p), 1, "{opc:?}");
        assert_eq!(f.code(piece), opc);
        let ins = f.ins(piece);
        assert_eq!(ins[0], p.w);
        assert_eq!(f.konst(ins[1]), (4, 8));
    }
}

#[test]
fn shift_form_needs_the_shift_amounts_to_add_up() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (c8, c23) = (f.c(4, 8), f.c(4, 23)); // 8 + 23 != 32
    let (_, reslo) = f.op(CpuiIntLeft, 4, &[p.lo, c8]);
    let (_, midlo) = f.op(CpuiIntRight, 4, &[p.lo, c23]);
    let c8b = f.c(4, 8);
    let (_, hishift) = f.op(CpuiIntLeft, 4, &[p.hi, c8b]);
    let (_, reshi) = f.op(CpuiIntOr, 4, &[midlo, hishift]);
    out_whole(&mut f, reshi, reslo);
    let sub = f.def(p.lo);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), sub);
}

// ================================================================================================
// MultForm
// ================================================================================================

#[test]
fn mult_form_schoolbook_multiply_becomes_a_64_bit_mult() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (lo2, hi2) = (f.inp(4), f.inp(4));
    let (_, z1) = f.op(CpuiIntZext, 8, &[p.lo]);
    let (_, z2) = f.op(CpuiIntZext, 8, &[lo2]);
    let (_, tmp) = f.op(CpuiIntMult, 8, &[z1, z2]);
    let (c0, c4) = (f.c(4, 0), f.c(4, 4));
    let (_, reslo) = f.op(CpuiSubpiece, 4, &[tmp, c0]);
    let (_, subhi) = f.op(CpuiSubpiece, 4, &[tmp, c4]);
    let (_, m1) = f.op(CpuiIntMult, 4, &[p.hi, lo2]);
    let (_, m2) = f.op(CpuiIntMult, 4, &[hi2, p.lo]);
    let (_, s1) = f.op(CpuiIntAdd, 4, &[m1, m2]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[s1, subhi]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntMult);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi2, lo2);
}

#[test]
fn mult_form_small_constant_multiplier() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let k = f.c(4, 10);
    let (_, z1) = f.op(CpuiIntZext, 8, &[p.lo]);
    let kz = f.c(8, 10);
    let (_, tmp) = f.op(CpuiIntMult, 8, &[z1, kz]);
    let (c0, c4) = (f.c(4, 0), f.c(4, 4));
    let (_, reslo) = f.op(CpuiSubpiece, 4, &[tmp, c0]);
    let (_, subhi) = f.op(CpuiSubpiece, 4, &[tmp, c4]);
    let (_, m1) = f.op(CpuiIntMult, 4, &[p.hi, k]);
    let (_, reshi) = f.op(CpuiIntAdd, 4, &[m1, subhi]);
    let piece = out_whole(&mut f, reshi, reslo);
    assert_eq!(run_in(&mut f, &p), 1);
    assert_eq!(f.code(piece), CpuiIntMult);
    let ins = f.ins(piece);
    assert_eq!(ins[0], p.w);
    assert_eq!(f.konst(ins[1]), (8, 10));
}

// ================================================================================================
// PhiForm
// ================================================================================================

#[test]
fn phi_form_two_phi_nodes_become_one_double_precision_phi() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let b0 = f.bl;
    let (b1, b2) = (f.block(), f.block());
    f.link(b0, b2);
    f.link(b1, b2);
    let p = pair(&mut f); // defined in b0
    let (lo_b, hi_b) = (f.inp(4), f.inp(4));
    let (hiphi, hi_out) = f.multi(b2, 4, &[p.hi, hi_b]);
    let (lophi, lo_out) = f.multi(b2, 4, &[p.lo, lo_b]);
    f.user(hi_out);
    f.user(lo_out);
    assert_eq!(run_in(&mut f, &p), 1);
    let ops = f.ops_of(b2);
    assert_eq!(f.code(ops[0]), CpuiMultiequal);
    assert_eq!(f.size(f.out(ops[0])), 8);
    // the old phi-nodes are now pieces of the new one
    for old in [hiphi, lophi] {
        assert_eq!(f.code(old), CpuiSubpiece);
        assert_eq!(f.ins(old)[0], f.out(ops[0]));
    }
    // inputs: the known whole, and a PIECE of the other pair
    let ins = f.ins(ops[0]);
    assert_eq!(ins[0], p.w);
    assert_piece_of(&f, ins[1], hi_b, lo_b);
}

// ================================================================================================
// IndirectForm, CopyForceForm
// ================================================================================================

/// A register varnode of `size` bytes written by `op`, address tied.
fn reg_out(f: &mut Fx<'_>, op: OpId, size: i32, off: u64) -> VarnodeId {
    let v = f.fd.new_varnode_out(&mut f.w.env(), size, &a(REG, off), op).unwrap();
    f.fd.graph.ir.vbank[v].set_flags(varnode_flags::ADDRTIED);
    v
}

#[test]
fn indirect_form_two_partial_indirects_become_one() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let (aff, _) = f.op(CpuiCopy, 4, &[p.lo]); // the op with the indirect effect
    let mk = |f: &mut Fx<'_>, input: VarnodeId, off: u64| -> (OpId, VarnodeId) {
        let at = f.next_addr();
        let ind = f.fd.new_op(2, at);
        f.fd.op_set_opcode(ind, CpuiIndirect);
        let out = reg_out(f, ind, 4, off);
        f.fd.op_set_input(&mut f.w.env(), ind, input, 0).unwrap();
        let iop = f.fd.new_varnode_iop(&mut f.w.env(), aff).unwrap();
        f.fd.op_set_input(&mut f.w.env(), ind, iop, 1).unwrap();
        f.fd.op_insert_after(ind, aff).unwrap();
        (ind, out)
    };
    let (indlo, lo_out) = mk(&mut f, p.lo, 0x500);
    let (indhi, hi_out) = mk(&mut f, p.hi, 0x504);
    f.user(lo_out);
    f.user(hi_out);
    let r = f.apply(&mut RuleDoubleIn::new("doubleprecis"), f.def(p.lo));
    assert_eq!(r, 1);
    // a new INDIRECT of the whole sits before the affector, and the old ones became SUBPIECEs of its output
    let newind = f
        .ops_of(f.bl)
        .into_iter()
        .find(|&o| f.code(o) == CpuiIndirect)
        .expect("a double precision INDIRECT");
    assert_eq!(f.size(f.out(newind)), 8);
    assert_eq!(f.ins(newind)[0], p.w);
    assert_eq!(f.code(indlo), CpuiSubpiece);
    assert_eq!(f.code(indhi), CpuiSubpiece);
    assert_eq!(f.ins(indhi)[0], f.out(newind));
}

#[test]
fn copy_force_form_two_forced_copies_become_one() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let p = pair(&mut f);
    let mk = |f: &mut Fx<'_>, input: VarnodeId, off: u64| -> (OpId, VarnodeId) {
        let at = f.next_addr();
        let cp = f.fd.new_op(1, at);
        f.fd.op_set_opcode(cp, CpuiCopy);
        let out = reg_out(f, cp, 4, off);
        f.fd.graph.ir.vbank[out].set_addr_force();
        f.fd.op_set_input(&mut f.w.env(), cp, input, 0).unwrap();
        f.fd.op_insert_end(cp, f.bl).unwrap();
        (cp, out)
    };
    let (copylo, lo_out) = mk(&mut f, p.lo, 0x600);
    let (copyhi, hi_out) = mk(&mut f, p.hi, 0x604);
    assert_eq!(run_in(&mut f, &p), 1);
    // the two partial COPYs are gone, a COPY of the whole writes the 8 bytes at 0x600
    assert!(f.fd.graph.ir.obank[copylo].is_dead() && f.fd.graph.ir.obank[copyhi].is_dead());
    let _ = (lo_out, hi_out);
    let whole = f
        .ops_of(f.bl)
        .into_iter()
        .find(|&o| f.code(o) == CpuiCopy && f.size(f.out(o)) == 8)
        .expect("a COPY of the whole");
    assert_eq!(f.ins(whole), vec![p.w]);
    let out = &f.fd.graph.ir.vbank[f.out(whole)];
    assert_eq!(out.addr(), a(REG, 0x600));
    assert!(out.is_addr_force());
}

// ================================================================================================
// RuleDoubleIn, RuleDoubleOut: marking and the input collapse
// ================================================================================================

#[test]
fn double_in_marks_the_pieces_of_an_arithmetic_whole() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (x, y) = (f.inp(8), f.inp(8));
    let (_, w) = f.op(CpuiIntAdd, 8, &[x, y]);
    let (c0, c4) = (f.c(4, 0), f.c(4, 4));
    let (_, lo) = f.op(CpuiSubpiece, 4, &[w, c0]);
    let (hisub, hi) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.user(lo);
    f.user(hi);
    assert_eq!(f.apply(&mut RuleDoubleIn::new("doubleprecis"), hisub), 1);
    assert!(f.fd.graph.ir.vbank[hi].is_precis_hi());
    assert!(f.fd.graph.ir.vbank[lo].is_precis_lo());
}

#[test]
fn double_in_does_not_mark_the_pieces_of_a_load() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let ptr = f.inp(4);
    let spc = f.w.arch.default_code_space();
    let sv = f.fd.new_varnode_space(&mut f.w.env(), spc).unwrap();
    let (_, w) = f.op(CpuiLoad, 8, &[sv, ptr]);
    let (c0, c4) = (f.c(4, 0), f.c(4, 4));
    let (_, lo) = f.op(CpuiSubpiece, 4, &[w, c0]);
    let (hisub, hi) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.user(lo);
    f.user(hi);
    f.no_change(&mut RuleDoubleIn::new("doubleprecis"), hisub);
    assert!(!f.fd.graph.ir.vbank[hi].is_precis_hi());
}

#[test]
fn double_in_reset_turns_double_precision_recovery_on() {
    let t = toy();
    let mut f = fx(&t);
    assert!(!f.fd.is_double_precis_on());
    RuleDoubleIn::new("doubleprecis").reset(&mut f.fd, &mut f.w.env()).unwrap();
    assert!(f.fd.is_double_precis_on());
}

#[test]
fn double_out_marks_then_collapses_contiguous_global_inputs() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    // two persistent, address tied inputs next to each other
    let mk = |f: &mut Fx<'_>, off: u64| -> VarnodeId {
        let v = f.fd.new_varnode(&mut f.w.env(), 4, &a(REG, off), None).unwrap();
        let v = f.fd.set_input_varnode(&mut f.w.env(), v).unwrap();
        f.fd.graph.ir.vbank[v].set_flags(varnode_flags::PERSIST | varnode_flags::ADDRTIED);
        v
    };
    let (lo, hi) = (mk(&mut f, 0x700), mk(&mut f, 0x704));
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let k = f.inp(8);
    let (_, sum) = f.op(CpuiIntAdd, 8, &[w, k]); // the whole is used arithmetically
    f.user(sum);
    // first application marks the pieces
    assert_eq!(f.apply(&mut RuleDoubleOut::new("doubleprecis"), piece), 1);
    assert!(f.fd.graph.ir.vbank[hi].is_precis_hi() && f.fd.graph.ir.vbank[lo].is_precis_lo());
    // second application joins the two inputs
    assert_eq!(f.apply(&mut RuleDoubleOut::new("doubleprecis"), piece), 1);
    let joined = f.fd.find_varnode_input(8, &a(REG, 0x700));
    assert!(joined.is_some(), "an 8-byte input at the low address");
}

#[test]
fn double_out_ignores_pieces_that_are_not_persistent_inputs() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (lo, hi) = (f.inp(4), f.inp(4));
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let k = f.inp(8);
    let (_, sum) = f.op(CpuiIntAdd, 8, &[w, k]);
    f.user(sum);
    f.no_change(&mut RuleDoubleOut::new("doubleprecis"), piece);
}

// ================================================================================================
// RuleDoubleLoad, RuleDoubleStore
// ================================================================================================

/// A constant naming the code space, the first input of `LOAD`/`STORE`.
fn space_vn(f: &mut Fx<'_>) -> VarnodeId {
    let spc = f.w.arch.default_code_space();
    f.fd.new_varnode_space(&mut f.w.env(), spc).unwrap()
}

/// `ptr` and `ptr + 4` as pointers into the address space of `RuleDoubleLoad`/`Store` tests.
fn pointers(f: &mut Fx<'_>) -> (VarnodeId, VarnodeId, VarnodeId) {
    let spc = f.w.arch.default_code_space();
    let sv = f.fd.new_varnode_space(&mut f.w.env(), spc).unwrap();
    let ptr = f.inp(4);
    let c4 = f.c(4, 4);
    let (_, p4) = f.op(CpuiIntAdd, 4, &[ptr, c4]);
    (sv, ptr, p4)
}

#[test]
fn double_load_two_adjacent_loads_become_one() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (sv, ptr, p4) = pointers(&mut f);
    let sv2 = space_vn(&mut f);
    let (_, lo) = f.op(CpuiLoad, 4, &[sv, ptr]);
    let (_, hi) = f.op(CpuiLoad, 4, &[sv2, p4]);
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.user(w);
    assert_eq!(f.apply(&mut RuleDoubleLoad::new("doubleload"), piece), 1);
    assert_eq!(f.code(piece), CpuiCopy);
    let load = f.def(f.ins(piece)[0]);
    assert_eq!(f.code(load), CpuiLoad);
    assert_eq!(f.size(f.out(load)), 8);
    assert_eq!(f.ins(load)[1], ptr);
}

#[test]
fn double_load_a_store_to_the_same_space_in_between_blocks_it() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (sv, ptr, p4) = pointers(&mut f);
    let sv2 = space_vn(&mut f);
    let (_, lo) = f.op(CpuiLoad, 4, &[sv, ptr]);
    let other = f.inp(4);
    let sv3 = space_vn(&mut f);
    let v = f.inp(4);
    f.op_noout(CpuiStore, &[sv3, other, v]);
    let (_, hi) = f.op(CpuiLoad, 4, &[sv2, p4]);
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.user(w);
    f.no_change(&mut RuleDoubleLoad::new("doubleload"), piece);
}

#[test]
fn double_load_needs_adjacent_pointers() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (sv, ptr, _) = pointers(&mut f);
    let sv2 = space_vn(&mut f);
    let c8 = f.c(4, 8);
    let (_, p8) = f.op(CpuiIntAdd, 4, &[ptr, c8]);
    let (_, lo) = f.op(CpuiLoad, 4, &[sv, ptr]);
    let (_, hi) = f.op(CpuiLoad, 4, &[sv2, p8]);
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.user(w);
    f.no_change(&mut RuleDoubleLoad::new("doubleload"), piece);
}

#[test]
fn double_store_two_adjacent_stores_become_one() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (sv, ptr, p4) = pointers(&mut f);
    let sv2 = space_vn(&mut f);
    let p = pair(&mut f);
    let store_lo = f.op_noout(CpuiStore, &[sv, ptr, p.lo]);
    let store_hi = f.op_noout(CpuiStore, &[sv2, p4, p.hi]);
    assert_eq!(f.apply(&mut RuleDoubleStore::new("doubleprecis"), store_lo), 1);
    assert!(f.fd.graph.ir.obank[store_lo].is_dead() && f.fd.graph.ir.obank[store_hi].is_dead());
    let newstore = f
        .ops_of(f.bl)
        .into_iter()
        .find(|&o| f.code(o) == CpuiStore)
        .expect("one STORE of the whole");
    let ins = f.ins(newstore);
    assert_eq!((ins[1], ins[2]), (ptr, p.w));
}

#[test]
fn double_store_needs_marked_pieces() {
    let t = toy();
    let mut f = fx(&t);
    start(&mut f);
    let (sv, ptr, p4) = pointers(&mut f);
    let sv2 = space_vn(&mut f);
    let p = pair(&mut f);
    f.fd.graph.ir.vbank[p.lo].clear_flags(varnode_flags::PRECISLO);
    let store_lo = f.op_noout(CpuiStore, &[sv, ptr, p.lo]);
    f.op_noout(CpuiStore, &[sv2, p4, p.hi]);
    f.no_change(&mut RuleDoubleStore::new("doubleprecis"), store_lo);
}

// ================================================================================================
// SplitVarnode and registration
// ================================================================================================

#[test]
fn split_varnode_constants_and_pieces() {
    let t = toy();
    let mut f = fx(&t);
    let mut s = SplitVarnode::new();
    let (c1, c2) = (f.c(4, 0x1234), f.c(4, 0x5678));
    s.init_partial(&f.fd, 8, c1, Some(c2));
    assert!(s.is_constant());
    assert_eq!(s.value(), 0x5678_0000_1234);
    assert!(!s.exceeds_const_precision());
    s.init_partial_const(16, 3);
    assert!(s.exceeds_const_precision());
    // an implied zero high piece
    let l = f.inp(4);
    s.init_partial(&f.fd, 8, l, None);
    assert!(!s.is_constant() && !s.has_both_pieces() && s.lo() == Some(l));
}

#[test]
fn split_varnode_in_hand_finds_the_companion_piece() {
    let t = toy();
    let mut f = fx(&t);
    let p = pair(&mut f);
    let mut s = SplitVarnode::new();
    assert!(s.in_hand_hi(&f.fd, p.hi).unwrap());
    assert_eq!((s.lo(), s.hi(), s.whole()), (Some(p.lo), Some(p.hi), Some(p.w)));
    let mut s = SplitVarnode::new();
    assert!(s.in_hand_lo(&f.fd, p.lo).unwrap());
    assert_eq!((s.lo(), s.hi(), s.whole()), (Some(p.lo), Some(p.hi), Some(p.w)));
    let mut s = SplitVarnode::new();
    assert!(s.in_hand_lo_no_hi(&f.fd, p.lo).unwrap());
    assert_eq!(s.hi(), Some(p.hi));
    // an unmarked piece is not in hand
    let other = f.inp(4);
    assert!(!SplitVarnode::new().in_hand_hi(&f.fd, other).unwrap());
    // a concatenation gives the pieces and the whole back
    let (_, w2) = f.op(CpuiPiece, 8, &[p.hi, p.lo]);
    let mut s = SplitVarnode::new();
    assert!(s.in_hand_hi_out(&f.fd, p.hi).unwrap());
    assert_eq!(s.whole(), Some(w2));
    let mut s = SplitVarnode::new();
    assert!(s.in_hand_lo_out(&f.fd, p.lo).unwrap());
    assert_eq!(s.whole(), Some(w2));
}

#[test]
fn split_varnode_adjacent_offsets() {
    let t = toy();
    let mut f = fx(&t);
    let (c4, c8) = (f.c(4, 4), f.c(4, 8));
    assert!(SplitVarnode::adjacent_offsets(&f.fd, c4, c8, 4).unwrap());
    assert!(!SplitVarnode::adjacent_offsets(&f.fd, c4, c8, 8).unwrap());
    let ptr = f.inp(4);
    let (_, p4) = f.op(CpuiIntAdd, 4, &[ptr, c4]);
    assert!(SplitVarnode::adjacent_offsets(&f.fd, ptr, p4, 4).unwrap());
    assert!(!SplitVarnode::adjacent_offsets(&f.fd, ptr, p4, 2).unwrap());
    let (_, p8) = f.op(CpuiIntAdd, 4, &[ptr, c8]);
    assert!(SplitVarnode::adjacent_offsets(&f.fd, p4, p8, 4).unwrap());
}

#[test]
fn the_four_rules_register_under_their_cpp_names() {
    let mut db = ActionDatabase::new();
    register_double(&mut db).unwrap();
    assert!(matches!(register_double(&mut db), Err(ActionDbError::DuplicateClass(_))));
    assert_eq!(RuleDoubleIn::new("g").base().name(), "doublein");
    assert_eq!(RuleDoubleOut::new("g").base().name(), "doubleout");
    assert_eq!(RuleDoubleLoad::new("g").base().name(), "doubleload");
    assert_eq!(RuleDoubleStore::new("g").base().name(), "doublestore");
    assert_eq!(RuleDoubleIn::new("g").op_list(), vec![CpuiSubpiece]);
    assert_eq!(RuleDoubleOut::new("g").op_list(), vec![CpuiPiece]);
    assert_eq!(RuleDoubleLoad::new("g").op_list(), vec![CpuiPiece]);
    assert_eq!(RuleDoubleStore::new("g").op_list(), vec![CpuiStore]);
}
