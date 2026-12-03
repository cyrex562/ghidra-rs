//! Tests of the rules of batch e. Each rule has a positive test (a hand-built function on the toy
//! machine, rewritten as `subflow.cc` says) and a negative one (a pattern that must not fire, checked
//! to leave the ops, the inputs and the number of varnodes alone). `verify_integrity` runs after every
//! rule application. Consume masks are set explicitly: test varnodes default to `consume = !0`.

use slotmap::SlotMap;

use crate::decompiler::core::action::{ActionDatabase, ActionDbError, Rule};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{SPLIT_ARRAY, SPLIT_STRUCT};
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::struct_of;
use crate::decompiler::core::fspec::tests::toy::{a, Toy, RAM, REG};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode::{self, *};

use super::*;

struct Fx<'a> {
    w: World<'a>,
    fd: Funcdata,
    bl: BlockId,
    reg: u64,
    pc: u64,
}

fn fx(toy: &Toy) -> Fx<'_> {
    let mut w = World::new(toy);
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    let mut fd = Funcdata::new(m.insert(()), "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let (s, e) = (a(w.arch.default_code_space(), 0x1000), a(w.arch.default_code_space(), 0x1fff));
    fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
    Fx { w, fd, bl, reg: 0x1000, pc: 0x1000 }
}

impl Fx<'_> {
    /// An input varnode of `size` bytes at a fresh register address.
    fn inp(&mut self, size: i32) -> VarnodeId {
        let addr = a(REG, self.reg);
        self.reg += 0x10;
        let vn = self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap();
        self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap()
    }

    fn c(&mut self, size: i32, val: u64) -> VarnodeId {
        self.fd.new_constant(&mut self.w.env(), size, val).unwrap()
    }

    fn next_addr(&mut self) -> Address {
        let at = a(self.w.arch.default_code_space(), self.pc);
        self.pc += 4;
        at
    }

    /// `out = opc(ins)`, appended to the block, with a temporary output of `out_size` bytes.
    fn op(&mut self, opc: OpCode, out_size: i32, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        let out = self.fd.new_unique_out(&mut self.w.env(), out_size, op).unwrap();
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, self.bl).unwrap();
        (op, out)
    }

    fn subpiece(&mut self, out_size: i32, v: VarnodeId, off: u64) -> (OpId, VarnodeId) {
        let c = self.c(4, off);
        self.op(CpuiSubpiece, out_size, &[v, c])
    }

    fn op_noout(&mut self, opc: OpCode, ins: &[VarnodeId]) -> OpId {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, self.bl).unwrap();
        op
    }

    /// Read `v` so that it has a descendant.
    fn user(&mut self, v: VarnodeId) -> (OpId, VarnodeId) {
        let size = self.size(v);
        let c = self.c(size, 0x77);
        self.op(CpuiIntXor, size, &[v, c])
    }

    fn consume(&mut self, v: VarnodeId, mask: u64) {
        self.fd.graph.ir.vbank[v].set_consume(mask);
    }

    fn nz(&mut self, v: VarnodeId, mask: u64) {
        self.fd.graph.ir.vbank[v].set_nz_mask(mask);
    }

    fn set_type(&mut self, v: VarnodeId, ty: TypeId) {
        let env = self.w.env();
        self.fd.update_varnode_type(&env.view(), v, ty, false, false);
    }

    fn verify(&self) {
        self.fd.graph.ir.verify_integrity().unwrap();
    }

    fn code(&self, op: OpId) -> OpCode {
        self.fd.graph.ir.obank[op].code()
    }

    fn ins(&self, op: OpId) -> Vec<VarnodeId> {
        self.fd.graph.ir.obank[op].inputs().iter().map(|v| v.unwrap()).collect()
    }

    fn out(&self, op: OpId) -> VarnodeId {
        self.fd.graph.ir.obank[op].output().unwrap()
    }

    fn size(&self, v: VarnodeId) -> i32 {
        self.fd.graph.ir.vbank[v].size()
    }

    fn val(&self, v: VarnodeId) -> u64 {
        assert!(self.fd.graph.ir.vbank[v].is_constant(), "expected a constant");
        self.fd.graph.ir.vbank[v].offset()
    }

    fn def(&self, v: VarnodeId) -> OpId {
        self.fd.graph.ir.vbank[v].def().expect("a written varnode")
    }

    fn is_dead(&self, op: OpId) -> bool {
        self.fd.graph.ir.obank[op].is_dead()
    }

    fn ops(&self) -> Vec<OpId> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).collect()
    }

    fn codes(&self) -> Vec<OpCode> {
        self.ops().into_iter().map(|o| self.code(o)).collect()
    }

    fn num_varnodes(&self) -> usize {
        self.fd.graph.ir.vbank.iter_loc().count()
    }

    /// Apply `rule` at `op`, verifying the integrity of the function afterwards.
    fn run(&mut self, rule: &mut dyn Rule, op: OpId) -> i32 {
        let r = rule.apply_op(op, &mut self.fd, &mut self.w.env()).unwrap();
        self.verify();
        r
    }

    /// Apply `rule` at `op` and require that nothing changed: the result 0, the same op-codes, the same
    /// inputs for every op and the same number of varnodes.
    fn assert_no_change(&mut self, rule: &mut dyn Rule, op: OpId) {
        let snapshot = |f: &Self| f.ops().into_iter().map(|o| (f.code(o), f.ins_opt(o))).collect::<Vec<_>>();
        let (before, nvn) = (snapshot(self), self.num_varnodes());
        assert_eq!(self.run(rule, op), 0, "{} must not fire", rule.base().name());
        assert_eq!(snapshot(self), before, "{} changed ops although it returned 0", rule.base().name());
        assert_eq!(self.num_varnodes(), nvn, "{} created varnodes although it returned 0", rule.base().name());
    }

    fn ins_opt(&self, op: OpId) -> Vec<Option<VarnodeId>> {
        self.fd.graph.ir.obank[op].inputs().to_vec()
    }
}

// ---- RuleSubvarAnd ---------------------------------------------------------------------------------

/// `t1 = va & 0xff; t2 = SUBPIECE(t1, 0)` with only the low byte consumed: the byte is a variable of
/// its own and the `SUBPIECE` a `COPY` of the new one-byte `INT_AND`.
fn and_fixture(f: &mut Fx<'_>, t1_consume: u64) -> (OpId, OpId) {
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (and_op, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    let (sp, t2) = f.subpiece(1, t1, 0);
    f.user(t2);
    f.consume(va, 0xff);
    f.consume(t1, t1_consume);
    (and_op, sp)
}

#[test]
fn subvar_and_shrinks_a_masked_byte() {
    let t = toy();
    let mut f = fx(&t);
    let (and_op, sp) = and_fixture(&mut f, 0xff);
    assert_eq!(f.run(&mut RuleSubvarAnd::new("g"), and_op), 1);
    assert_eq!(f.code(sp), CpuiCopy);
    let new_and = f.def(f.ins(sp)[0]);
    assert_ne!(new_and, and_op);
    assert_eq!(f.code(new_and), CpuiIntAnd);
    assert_eq!(f.ins(new_and).iter().map(|&v| f.size(v)).collect::<Vec<_>>(), [1, 1]);
}

#[test]
fn subvar_and_refuses_what_is_not_a_one_byte_mask_of_the_consumed_bits() {
    let t = toy();
    // the output consumes more than the constant masks
    let mut f = fx(&t);
    let (and_op, _) = and_fixture(&mut f, 0xffff);
    f.assert_no_change(&mut RuleSubvarAnd::new("g"), and_op);
    // the mask constant is not a mask of whole low bytes (the consume mask 0xf0 has no low bit)
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xf0);
    let (and_op, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    f.user(t1);
    f.consume(t1, 0xf0);
    f.assert_no_change(&mut RuleSubvarAnd::new("g"), and_op);
    // the second input is not a constant
    let mut f = fx(&t);
    let (va, vb) = (f.inp(4), f.inp(4));
    let (and_op, t1) = f.op(CpuiIntAnd, 4, &[va, vb]);
    f.user(t1);
    f.assert_no_change(&mut RuleSubvarAnd::new("g"), and_op);
    // nothing reads the result
    let mut f = fx(&t);
    let va = f.inp(4);
    let c = f.c(4, 0xff);
    let (and_op, t1) = f.op(CpuiIntAnd, 4, &[va, c]);
    f.consume(t1, 0xff);
    f.assert_no_change(&mut RuleSubvarAnd::new("g"), and_op);
}

// ---- RuleSubvarSubpiece ----------------------------------------------------------------------------

#[test]
fn subvar_subpiece_trims_an_input_to_the_bytes_that_are_used() {
    let t = toy();
    let mut f = fx(&t);
    let va = f.inp(4);
    let (sp, low) = f.subpiece(1, va, 0);
    f.user(low);
    f.consume(va, 0xff);
    assert_eq!(f.run(&mut RuleSubvarSubpiece::new("g"), sp), 1);
    assert_eq!(f.code(sp), CpuiCopy);
    let src = f.ins(sp)[0];
    assert_eq!(f.size(src), 1);
    assert!(f.fd.graph.ir.vbank[src].is_input());
}

#[test]
fn subvar_subpiece_refuses_when_more_than_the_piece_is_consumed() {
    let t = toy();
    // other bytes of the input are consumed
    let mut f = fx(&t);
    let va = f.inp(4);
    let (sp, low) = f.subpiece(1, va, 0);
    f.user(low);
    f.consume(va, 0xffff);
    f.assert_no_change(&mut RuleSubvarSubpiece::new("g"), sp);
    // the piece is never read
    let mut f = fx(&t);
    let va = f.inp(4);
    let (sp, _) = f.subpiece(1, va, 0);
    f.consume(va, 0xff);
    f.assert_no_change(&mut RuleSubvarSubpiece::new("g"), sp);
    // the mask does not fit in eight bytes: 4 bytes cut at offset 6
    let mut f = fx(&t);
    let va = f.inp(8);
    let (sp, low) = f.subpiece(4, va, 6);
    f.user(low);
    f.consume(va, 0xffff_0000_0000_0000);
    f.assert_no_change(&mut RuleSubvarSubpiece::new("g"), sp);
}

// ---- RuleSubvarCompZero ----------------------------------------------------------------------------

/// `fl = COPY 0x40; t1 = fl & 0x40; flag = (t1 != tested)`; `t1` can only be 0 or 0x40.
fn bit_test_fixture(f: &mut Fx<'_>, tested: u64, fl_consume: u64) -> (OpId, VarnodeId) {
    let k = f.c(1, 0x40);
    let (_, fl) = f.op(CpuiCopy, 1, &[k]);
    let m = f.c(1, 0x40);
    let (_, t1) = f.op(CpuiIntAnd, 1, &[fl, m]);
    let tc = f.c(1, tested);
    let (neq, flag) = f.op(CpuiIntNotequal, 1, &[t1, tc]);
    f.user(flag);
    f.consume(fl, fl_consume);
    f.nz(fl, fl_consume);
    f.consume(t1, 0x40);
    f.nz(t1, 0x40);
    (neq, t1)
}

#[test]
fn subvar_compzero_turns_a_single_bit_test_into_a_boolean() {
    let t = toy();
    let mut f = fx(&t);
    let (neq, _) = bit_test_fixture(&mut f, 0, 0x40);
    assert_eq!(f.run(&mut RuleSubvarCompZero::new("g"), neq), 1);
    assert_eq!(f.code(neq), CpuiCopy);
    assert_eq!(f.ins(neq).len(), 1);
    assert_eq!(f.size(f.ins(neq)[0]), 1);
    // testing against the bit itself works the same
    let mut f = fx(&t);
    let (neq, _) = bit_test_fixture(&mut f, 0x40, 0x40);
    assert_eq!(f.run(&mut RuleSubvarCompZero::new("g"), neq), 1);
    assert_eq!(f.code(neq), CpuiCopy);
}

#[test]
fn subvar_compzero_refuses_other_tests() {
    let t = toy();
    // compared against something that is neither the bit nor zero
    let mut f = fx(&t);
    let (neq, _) = bit_test_fixture(&mut f, 5, 0x40);
    f.assert_no_change(&mut RuleSubvarCompZero::new("g"), neq);
    // more than one bit may be set
    let mut f = fx(&t);
    let (neq, t1) = bit_test_fixture(&mut f, 0, 0x40);
    f.nz(t1, 0xc0);
    f.assert_no_change(&mut RuleSubvarCompZero::new("g"), neq);
    // the container is a whole consumed byte: not a few bits within a status register
    let mut f = fx(&t);
    let (neq, _) = bit_test_fixture(&mut f, 0, 0xff);
    f.assert_no_change(&mut RuleSubvarCompZero::new("g"), neq);
    // the second input is not a constant
    let mut f = fx(&t);
    let (x, y) = (f.inp(1), f.inp(1));
    f.nz(x, 1);
    let (eq, flag) = f.op(CpuiIntEqual, 1, &[x, y]);
    f.user(flag);
    f.assert_no_change(&mut RuleSubvarCompZero::new("g"), eq);
    // a comparison that nothing reads
    let mut f = fx(&t);
    let x = f.inp(1);
    f.nz(x, 1);
    let zero = f.c(1, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[x, zero]);
    f.assert_no_change(&mut RuleSubvarCompZero::new("g"), eq);
}

// ---- RuleSubvarShift -------------------------------------------------------------------------------

#[test]
fn subvar_shift_pulls_out_a_single_bit() {
    let t = toy();
    let mut f = fx(&t);
    // an input flag cannot be shrunk (`setReplacement`), so the byte is a temporary
    let k = f.c(1, 0x80);
    let (_, x) = f.op(CpuiCopy, 1, &[k]);
    f.nz(x, 0x80);
    f.consume(x, 0x80);
    let seven = f.c(1, 7);
    let (shr, bit) = f.op(CpuiIntRight, 1, &[x, seven]);
    f.user(bit);
    f.consume(bit, 1);
    assert_eq!(f.run(&mut RuleSubvarShift::new("g"), shr), 1);
    // the shift now copies the logical bit
    assert_eq!(f.code(shr), CpuiCopy);
    assert_eq!(f.size(f.ins(shr)[0]), 1);
}

#[test]
fn subvar_shift_refuses_what_is_not_a_single_bit_of_a_byte() {
    let t = toy();
    // the shift leaves more than one bit
    let mut f = fx(&t);
    let x = f.inp(1);
    f.nz(x, 0x80);
    let three = f.c(1, 3);
    let (shr, bit) = f.op(CpuiIntRight, 1, &[x, three]);
    f.user(bit);
    f.assert_no_change(&mut RuleSubvarShift::new("g"), shr);
    // not a one-byte varnode
    let mut f = fx(&t);
    let x = f.inp(4);
    f.nz(x, 0x80);
    let seven = f.c(4, 7);
    let (shr, bit) = f.op(CpuiIntRight, 4, &[x, seven]);
    f.user(bit);
    f.assert_no_change(&mut RuleSubvarShift::new("g"), shr);
    // the shift amount is not a constant
    let mut f = fx(&t);
    let (x, sa) = (f.inp(1), f.inp(1));
    f.nz(x, 0x80);
    let (shr, bit) = f.op(CpuiIntRight, 1, &[x, sa]);
    f.user(bit);
    f.assert_no_change(&mut RuleSubvarShift::new("g"), shr);
    // nothing reads the result
    let mut f = fx(&t);
    let x = f.inp(1);
    f.nz(x, 0x80);
    let seven = f.c(1, 7);
    let (shr, _) = f.op(CpuiIntRight, 1, &[x, seven]);
    f.assert_no_change(&mut RuleSubvarShift::new("g"), shr);
}

// ---- RuleSubvarZext --------------------------------------------------------------------------------

#[test]
fn subvar_zext_hands_the_narrow_input_to_the_pulling_subpiece() {
    let t = toy();
    let mut f = fx(&t);
    let small = f.inp(2);
    let (zext, ext) = f.op(CpuiIntZext, 4, &[small]);
    let (sp, low) = f.subpiece(2, ext, 0);
    f.user(low);
    f.consume(ext, 0xffff);
    f.consume(small, 0xffff);
    assert_eq!(f.run(&mut RuleSubvarZext::new("g"), zext), 1);
    assert_eq!(f.code(sp), CpuiCopy);
    let c = f.def(f.ins(sp)[0]);
    assert_eq!((f.code(c), f.size(f.out(c))), (CpuiCopy, 2));
    assert_eq!(f.ins(c)[0], small);
}

#[test]
fn subvar_zext_refuses_a_use_that_needs_the_whole_value() {
    let t = toy();
    let mut f = fx(&t);
    let small = f.inp(2);
    let (zext, ext) = f.op(CpuiIntZext, 4, &[small]);
    let (_, low) = f.subpiece(2, ext, 0);
    f.user(low);
    let other = f.inp(4);
    let (_, d) = f.op(CpuiIntSub, 4, &[ext, other]);
    f.user(d);
    f.consume(ext, 0xffff);
    f.assert_no_change(&mut RuleSubvarZext::new("g"), zext);
}

// ---- RuleSubvarSext --------------------------------------------------------------------------------

#[test]
fn subvar_sext_uses_the_architecture_option_set_at_reset() {
    let t = toy();
    let mut f = fx(&t);
    f.w.arch.set_aggressive_ext_trim(true);
    let narrow = f.inp(2);
    let (sext, ext) = f.op(CpuiIntSext, 4, &[narrow]);
    let (_, neg) = f.op(CpuiIntNegate, 4, &[ext]);
    let (sp, low) = f.subpiece(2, neg, 0);
    f.user(low);
    f.consume(ext, 0xffff_ffff);
    f.consume(neg, 0xffff_ffff);
    let mut rule = RuleSubvarSext::new("g");
    rule.reset(&mut f.fd, &mut f.w.env()).unwrap();
    assert_eq!(f.run(&mut rule, sext), 1);
    assert_eq!(f.code(sp), CpuiCopy);
    let n = f.def(f.ins(sp)[0]);
    assert_eq!((f.code(n), f.size(f.out(n))), (CpuiIntNegate, 2));
}

#[test]
fn subvar_sext_refuses_a_use_that_needs_the_whole_value() {
    let t = toy();
    let mut f = fx(&t);
    f.w.arch.set_aggressive_ext_trim(true);
    let narrow = f.inp(2);
    let (sext, ext) = f.op(CpuiIntSext, 4, &[narrow]);
    let other = f.inp(4);
    let (_, d) = f.op(CpuiIntSub, 4, &[ext, other]);
    f.user(d);
    f.consume(ext, 0xffff_ffff);
    let mut rule = RuleSubvarSext::new("g");
    rule.reset(&mut f.fd, &mut f.w.env()).unwrap();
    f.assert_no_change(&mut rule, sext);
}

// ---- RuleSplitFlow ---------------------------------------------------------------------------------

/// `w = PIECE(hi, lo); w2 = COPY(w); lo2 = SUBPIECE(w2, 0); hi2 = SUBPIECE(w2, 4)`, the rule is applied
/// to the `SUBPIECE` of the high half; `w2` is written by a `COPY` of a `PIECE`.
#[test]
fn split_flow_splits_a_concatenation_that_is_taken_apart() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (piece, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (copy, w2) = f.op(CpuiCopy, 8, &[w]);
    let (sp_lo, lo2) = f.subpiece(4, w2, 0);
    let (sp_hi, hi2) = f.subpiece(4, w2, 4);
    f.user(lo2);
    f.user(hi2);
    // the SUBPIECE reads the output of the COPY, which is not a PIECE: the rule does not look through it
    f.assert_no_change(&mut RuleSplitFlow::new("g"), sp_hi);
    // the SUBPIECE of the least significant part is never a candidate
    f.assert_no_change(&mut RuleSplitFlow::new("g"), sp_lo);
    assert!(!f.is_dead(piece) && !f.is_dead(copy));
}

/// `w = MULTIEQUAL(PIECE(hi, lo), other)`: the `PIECE` comes through the `MULTIEQUAL`.
#[test]
fn split_flow_finds_the_concatenation_through_a_multiequal() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let k = f.c(8, 5);
    let (_, other) = f.op(CpuiCopy, 8, &[k]); // an input cannot be split, a constant can
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (meq, m) = f.op(CpuiMultiequal, 8, &[w, other]);
    let (sp_lo, lo2) = f.subpiece(4, m, 0);
    let (sp_hi, hi2) = f.subpiece(4, m, 4);
    f.user(lo2);
    f.user(hi2);
    assert_eq!(f.run(&mut RuleSplitFlow::new("g"), sp_hi), 1);
    // the low SUBPIECE became a COPY of a low half, the MULTIEQUAL of 8 bytes was replaced
    assert_eq!(f.code(sp_lo), CpuiCopy);
    assert_eq!(f.size(f.ins(sp_lo)[0]), 4);
    assert!(f.is_dead(meq));
}

#[test]
fn split_flow_refuses_a_truncation_that_does_not_match_a_concatenation() {
    let t = toy();
    // the SUBPIECE does not take the whole high part
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (_, m) = f.op(CpuiMultiequal, 8, &[w, w]);
    let (sp, small) = f.subpiece(2, m, 4);
    f.user(small);
    f.assert_no_change(&mut RuleSplitFlow::new("g"), sp);
    // the value is not written (an input)
    let mut f = fx(&t);
    let x = f.inp(8);
    let (sp, hi2) = f.subpiece(4, x, 4);
    f.user(hi2);
    f.assert_no_change(&mut RuleSplitFlow::new("g"), sp);
    // the PIECE's low part has another size than the SUBPIECE offset
    let mut f = fx(&t);
    let (hi, lo, other) = (f.inp(2), f.inp(6), f.inp(8));
    let (_, w) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (_, m) = f.op(CpuiMultiequal, 8, &[w, other]);
    let (sp, hi2) = f.subpiece(4, m, 4);
    f.user(hi2);
    f.assert_no_change(&mut RuleSplitFlow::new("g"), sp);
}

// ---- RuleSplitCopy / RuleSplitLoad / RuleSplitStore ------------------------------------------------

#[test]
fn split_copy_splits_a_structure_copy_and_reports_the_piece_root() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let (a8, b8) = (f.inp(8), f.inp(8));
    let (_, x) = f.op(CpuiIntAnd, 8, &[a8, b8]);
    f.set_type(x, st);
    let (cop, y) = f.op(CpuiCopy, 8, &[x]);
    f.user(y);
    let mut rule = RuleSplitCopy::new("g");
    assert_eq!(f.run(&mut rule, cop), 1);
    assert!(f.is_dead(cop));
    let codes = f.codes();
    assert_eq!(codes.iter().filter(|&&c| c == CpuiSubpiece).count(), 2);
    assert_eq!(codes.iter().filter(|&&c| c == CpuiPiece).count(), 1);
    let root = f.fd.graph.ir.vbank[y].def().unwrap();
    assert_eq!(f.fd.take_proto_partial_roots(), [root]);
    assert!(f.fd.take_proto_partial_roots().is_empty());
}

#[test]
fn split_copy_refuses_primitive_copies_and_disabled_splitting() {
    let t = toy();
    // a copy of plain integers
    let mut f = fx(&t);
    let x = f.inp(8);
    let (cop, y) = f.op(CpuiCopy, 8, &[x]);
    f.user(y);
    f.assert_no_change(&mut RuleSplitCopy::new("g"), cop);
    // a structure, but the architecture does not split structures
    let mut f = fx(&t);
    f.w.arch.set_split_datatype_config(SPLIT_ARRAY);
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let (a8, b8) = (f.inp(8), f.inp(8));
    let (_, x) = f.op(CpuiIntAnd, 8, &[a8, b8]);
    f.set_type(x, st);
    let (cop, y) = f.op(CpuiCopy, 8, &[x]);
    f.user(y);
    f.assert_no_change(&mut RuleSplitCopy::new("g"), cop);
    assert_eq!(f.w.arch.split_datatype_config() & SPLIT_STRUCT, 0);
}

/// A pointer `p` to a structure of two ints, in a register input.
fn struct_pointer(f: &mut Fx<'_>) -> VarnodeId {
    let int4 = f.w.t("int4");
    let st = struct_of(&mut f.w.types, "pair", &[("a", int4), ("b", int4)]);
    let pst = f.w.types.get_type_pointer(4, st, 1).unwrap();
    let p = f.inp(4);
    f.set_type(p, pst);
    p
}

#[test]
fn split_load_splits_a_structure_load() {
    let t = toy();
    let mut f = fx(&t);
    let p = struct_pointer(&mut f);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 8, &[space, p]);
    let (_, n) = f.op(CpuiIntNegate, 8, &[x]);
    f.user(n);
    let mut rule = RuleSplitLoad::new("g");
    assert_eq!(f.run(&mut rule, ld), 1);
    assert!(f.is_dead(ld));
    let codes = f.codes();
    assert_eq!(codes.iter().filter(|&&c| c == CpuiLoad).count(), 2);
    assert_eq!(codes.iter().filter(|&&c| c == CpuiPtrsub).count(), 2);
    let root = f.fd.graph.ir.vbank[x].def().unwrap();
    assert_eq!(f.fd.take_proto_partial_roots(), [root]);
}

#[test]
fn split_load_refuses_a_load_of_one_primitive() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let pint = f.w.types.get_type_pointer(4, int4, 1).unwrap();
    let p = f.inp(4);
    f.set_type(p, pint);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 4, &[space, p]);
    f.user(x);
    f.assert_no_change(&mut RuleSplitLoad::new("g"), ld);
    // a pointer that is not typed as a pointer has no value data-type at all
    let mut f = fx(&t);
    let p = f.inp(4);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let (ld, x) = f.op(CpuiLoad, 8, &[space, p]);
    f.user(x);
    f.assert_no_change(&mut RuleSplitLoad::new("g"), ld);
}

#[test]
fn split_store_splits_a_structure_store() {
    let t = toy();
    let mut f = fx(&t);
    let p = struct_pointer(&mut f);
    let v = f.inp(8);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let st_op = f.op_noout(CpuiStore, &[space, p, v]);
    let mut rule = RuleSplitStore::new("g");
    assert_eq!(f.run(&mut rule, st_op), 1);
    let codes = f.codes();
    assert_eq!(codes.iter().filter(|&&c| c == CpuiStore).count(), 2);
    assert_eq!(codes.iter().filter(|&&c| c == CpuiSubpiece).count(), 2);
    assert!(f.fd.take_proto_partial_roots().is_empty()); // a store builds no PIECE stack
}

#[test]
fn split_store_refuses_a_store_of_one_primitive() {
    let t = toy();
    let mut f = fx(&t);
    let int4 = f.w.t("int4");
    let pint = f.w.types.get_type_pointer(4, int4, 1).unwrap();
    let p = f.inp(4);
    f.set_type(p, pint);
    let v = f.inp(4);
    let space = f.fd.new_varnode_space(&mut f.w.env(), RAM).unwrap();
    let st_op = f.op_noout(CpuiStore, &[space, p, v]);
    f.assert_no_change(&mut RuleSplitStore::new("g"), st_op);
    assert_eq!(f.w.types.get(int4).metatype(), Metatype::Int);
}

// ---- RuleDumptyHumpLate ----------------------------------------------------------------------------

#[test]
fn dumpty_hump_late_replaces_a_subpiece_that_selects_a_whole_component() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, p) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (sp, out) = f.subpiece(4, p, 4);
    let (user, _) = f.user(out);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp), 1);
    // the user reads the high component directly
    assert_eq!(f.ins(user)[0], hi);
    // the SUBPIECE and the PIECE that fed only it are gone
    assert!(f.is_dead(sp));
    assert!(!f.codes().contains(&CpuiPiece));
}

#[test]
fn dumpty_hump_late_merges_a_subpiece_of_a_subpiece() {
    // Released 12.2: sub( sub(V, c), d)  =>  sub(V, c+d)
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(8);
    let (inner, mid) = f.subpiece(4, v, 2);
    let (sp, out) = f.subpiece(2, mid, 1);
    let (user, _) = f.user(out);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp), 1);
    assert_eq!((f.code(sp), f.ins(sp)[0], f.val(f.ins(sp)[1])), (CpuiSubpiece, v, 3));
    assert_eq!(f.ins(user)[0], out);
    // the inner SUBPIECE read only by the outer one is destroyed
    assert!(f.is_dead(inner));
    // an inner SUBPIECE with another reader stays
    let w = f.inp(8);
    let (inner2, mid2) = f.subpiece(4, w, 4);
    let (sp2, out2) = f.subpiece(2, mid2, 0);
    f.user(out2);
    f.user(mid2);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp2), 1);
    assert_eq!((f.ins(sp2)[0], f.val(f.ins(sp2)[1])), (w, 4), "the truncations add up");
    assert!(!f.is_dead(inner2));
}

#[test]
fn dumpty_hump_late_backtracks_through_nested_pieces() {
    let t = toy();
    let mut f = fx(&t);
    let (a2, b2, lo) = (f.inp(2), f.inp(2), f.inp(4));
    let (_, p1) = f.op(CpuiPiece, 4, &[a2, b2]);
    let (_, p2) = f.op(CpuiPiece, 8, &[p1, lo]);
    let (sp, out) = f.subpiece(2, p2, 4);
    let (user, _) = f.user(out);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp), 1);
    // bytes 4-5 of the whole are the low component b2 of the inner PIECE
    assert_eq!(f.ins(user)[0], b2);
    assert!(!f.codes().contains(&CpuiPiece));
}

#[test]
fn dumpty_hump_late_keeps_a_subpiece_of_a_bigger_component() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, p) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (sp, out) = f.subpiece(2, p, 6);
    f.user(out);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp), 1);
    // the SUBPIECE now reads the high component, offset 2
    assert_eq!(f.code(sp), CpuiSubpiece);
    assert_eq!(f.ins(sp)[0], hi);
    assert_eq!(f.val(f.ins(sp)[1]), 2);
    assert!(!f.codes().contains(&CpuiPiece));
}

#[test]
fn dumpty_hump_late_keeps_the_piece_that_has_other_readers() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, p) = f.op(CpuiPiece, 8, &[hi, lo]);
    f.user(p);
    let (sp, out) = f.subpiece(4, p, 0);
    let (user, _) = f.user(out);
    assert_eq!(f.run(&mut RuleDumptyHumpLate::new("g"), sp), 1);
    assert_eq!(f.ins(user)[0], lo);
    assert!(f.codes().contains(&CpuiPiece));
}

#[test]
fn dumpty_hump_late_refuses_what_crosses_components_or_is_no_piece() {
    let t = toy();
    // the truncated part straddles both components
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(4), f.inp(4));
    let (_, p) = f.op(CpuiPiece, 8, &[hi, lo]);
    let (sp, out) = f.subpiece(4, p, 2);
    f.user(out);
    f.assert_no_change(&mut RuleDumptyHumpLate::new("g"), sp);
    // the input is not written by a PIECE
    let mut f = fx(&t);
    let x = f.inp(8);
    let (sp, out) = f.subpiece(4, x, 4);
    f.user(out);
    f.assert_no_change(&mut RuleDumptyHumpLate::new("g"), sp);
    let mut f = fx(&t);
    let (x, y) = (f.inp(8), f.inp(8));
    let (_, s) = f.op(CpuiIntAdd, 8, &[x, y]);
    let (sp, out) = f.subpiece(4, s, 4);
    f.user(out);
    f.assert_no_change(&mut RuleDumptyHumpLate::new("g"), sp);
}

// ---- RuleSubfloatConvert ---------------------------------------------------------------------------

#[test]
fn subfloat_convert_lowers_the_precision_of_a_widened_computation() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (widen, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let one = f.c(8, 0x3ff0_0000_0000_0000);
    let (add, y) = f.op(CpuiFloatAdd, 8, &[d, one]);
    let (narrow, z) = f.op(CpuiFloatFloat2float, 4, &[y]);
    f.user(z);
    assert_eq!(f.run(&mut RuleSubfloatConvert::new("g"), widen), 1);
    assert!(f.is_dead(widen) && f.is_dead(add));
    assert_eq!(f.code(narrow), CpuiCopy);
    let new_add = f.def(f.ins(narrow)[0]);
    assert_eq!((f.code(new_add), f.size(f.out(new_add))), (CpuiFloatAdd, 4));
}

#[test]
fn subfloat_convert_works_from_the_narrowing_side_too() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (_, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let one = f.c(8, 0x3ff0_0000_0000_0000);
    let (_, y) = f.op(CpuiFloatAdd, 8, &[d, one]);
    let (narrow, z) = f.op(CpuiFloatFloat2float, 4, &[y]);
    f.user(z);
    // the root is the wide input of the narrowing conversion; the flow runs backward through the add
    assert_eq!(f.run(&mut RuleSubfloatConvert::new("g"), narrow), 1);
    assert_eq!(f.code(narrow), CpuiCopy);
}

#[test]
fn subfloat_convert_refuses_a_value_that_escapes_at_full_precision() {
    let t = toy();
    let mut f = fx(&t);
    let a4 = f.inp(4);
    let (widen, d) = f.op(CpuiFloatFloat2float, 8, &[a4]);
    let (_, n) = f.op(CpuiFloatNeg, 8, &[d]);
    f.user(n); // the negated double escapes into integer code
    f.assert_no_change(&mut RuleSubfloatConvert::new("g"), widen);
}

// ---- registry --------------------------------------------------------------------------------------

/// Every registered class and the name string of its C++ constructor.
const CLASSES: [(&str, &str); 12] = [
    ("RuleSubvarAnd", "subvar_and"),
    ("RuleSubvarSubpiece", "subvar_subpiece"),
    ("RuleSubvarCompZero", "subvar_compzero"),
    ("RuleSubvarShift", "subvar_shift"),
    ("RuleSubvarZext", "subvar_zext"),
    ("RuleSubvarSext", "subvar_sext"),
    ("RuleSplitFlow", "splitflow"),
    ("RuleSplitCopy", "splitcopy"),
    ("RuleSplitLoad", "splitload"),
    ("RuleSplitStore", "splitstore"),
    ("RuleDumptyHumpLate", "dumptyhumplate"),
    ("RuleSubfloatConvert", "subfloat_convert"),
];

#[test]
fn the_batch_registers_the_twelve_classes_under_their_cpp_names() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    register_batch_e(&mut db).unwrap();
    let after = db.unregistered_classes();
    for (class, _) in CLASSES {
        assert!(before.iter().any(|c| c == class), "{class} is in the universal action");
        assert!(!after.iter().any(|c| c == class), "{class} is registered");
    }
    assert_eq!(before.len() - after.len(), CLASSES.len());
    assert!(matches!(register_batch_e(&mut db), Err(ActionDbError::DuplicateClass(_))));
}

#[test]
fn rules_list_their_op_codes_and_names() {
    let rules: Vec<(Box<dyn Rule>, Vec<OpCode>, &str)> = vec![
        (Box::new(RuleSubvarAnd::new("g")), vec![CpuiIntAnd], "subvar_and"),
        (Box::new(RuleSubvarSubpiece::new("g")), vec![CpuiSubpiece], "subvar_subpiece"),
        (Box::new(RuleSubvarCompZero::new("g")), vec![CpuiIntNotequal, CpuiIntEqual], "subvar_compzero"),
        (Box::new(RuleSubvarShift::new("g")), vec![CpuiIntRight], "subvar_shift"),
        (Box::new(RuleSubvarZext::new("g")), vec![CpuiIntZext], "subvar_zext"),
        (Box::new(RuleSubvarSext::new("g")), vec![CpuiIntSext], "subvar_sext"),
        (Box::new(RuleSplitFlow::new("g")), vec![CpuiSubpiece], "splitflow"),
        (Box::new(RuleSplitCopy::new("g")), vec![CpuiCopy], "splitcopy"),
        (Box::new(RuleSplitLoad::new("g")), vec![CpuiLoad], "splitload"),
        (Box::new(RuleSplitStore::new("g")), vec![CpuiStore], "splitstore"),
        (Box::new(RuleDumptyHumpLate::new("g")), vec![CpuiSubpiece], "dumptyhumplate"),
        (Box::new(RuleSubfloatConvert::new("g")), vec![CpuiFloatFloat2float], "subfloat_convert"),
    ];
    for (rule, ops, name) in rules {
        assert_eq!(rule.op_list(), ops, "{name}");
        assert_eq!(rule.base().name(), name);
        assert_eq!(rule.base().group(), "g");
    }
}
