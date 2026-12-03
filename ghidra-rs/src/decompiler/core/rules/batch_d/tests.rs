//! Tests of the batch-d rules.
//!
//! The C++ has no unit tests of the individual rules (they are exercised through the whole
//! decompiler), so every test builds a function by hand on the toy machine of the prototype tests
//! and states the rewrite the C++ source of the rule prescribes. A positive test checks the new
//! shape of the ops, a negative test that the rule returns 0 and changes nothing. The integrity of
//! the op/varnode graph is verified after each one.

use slotmap::SlotMap;

use crate::decompiler::core::action::{ActionDatabase, Rule};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, Toy, REG};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

mod float;
mod pointer;
mod registry;

pub(crate) struct Fx<'a> {
    pub(crate) w: World<'a>,
    pub(crate) fd: Funcdata,
    pub(crate) bl: BlockId,
    reg: u64,
    pc: u64,
    next_block: u64,
}

pub(crate) fn fx(toy: &Toy) -> Fx<'_> {
    fx_with(World::new(toy))
}

pub(crate) fn fx_with(mut w: World<'_>) -> Fx<'_> {
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    let mut fd = Funcdata::new(m.insert(()), "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let (s, e) = (a(w.arch.default_code_space(), 0x1000), a(w.arch.default_code_space(), 0x1fff));
    fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
    Fx { w, fd, bl, reg: 0x1000, pc: 0x1000, next_block: 0x2000 }
}

impl Fx<'_> {
    /// An input varnode of `size` bytes at a fresh register address.
    pub(crate) fn inp(&mut self, size: i32) -> VarnodeId {
        let addr = a(REG, self.reg);
        self.reg += 0x10;
        let vn = self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap();
        self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap()
    }

    /// A free varnode (neither written nor an input) of `size` bytes at a fresh register address.
    pub(crate) fn free(&mut self, size: i32) -> VarnodeId {
        let addr = a(REG, self.reg);
        self.reg += 0x10;
        self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap()
    }

    pub(crate) fn c(&mut self, size: i32, val: u64) -> VarnodeId {
        self.fd.new_constant(&mut self.w.env(), size, val).unwrap()
    }

    pub(crate) fn next_addr(&mut self) -> Address {
        let at = a(self.w.arch.default_code_space(), self.pc);
        self.pc += 4;
        at
    }

    /// `out = opc(ins)`, appended to `bl`, with a temporary output of `out_size` bytes.
    pub(crate) fn op_in(&mut self, bl: BlockId, opc: OpCode, out_size: i32, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        let out = self.fd.new_unique_out(&mut self.w.env(), out_size, op).unwrap();
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, bl).unwrap();
        (op, out)
    }

    /// `out = opc(ins)`, appended to the first block.
    pub(crate) fn op(&mut self, opc: OpCode, out_size: i32, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
        self.op_in(self.bl, opc, out_size, ins)
    }

    /// An op with no output, appended to the first block.
    pub(crate) fn op_noout(&mut self, opc: OpCode, ins: &[VarnodeId]) -> OpId {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, self.bl).unwrap();
        op
    }

    /// `out = MULTIEQUAL(ins)` at the beginning of `bl`, with a 4-byte temporary output.
    pub(crate) fn multi(&mut self, bl: BlockId, out_size: i32, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, OpCode::CpuiMultiequal);
        let out = self.fd.new_unique_out(&mut self.w.env(), out_size, op).unwrap();
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_begin(op, bl).unwrap();
        (op, out)
    }

    /// A new basic block with its own code range.
    pub(crate) fn block(&mut self) -> BlockId {
        let g = self.fd.graph.bblocks();
        let bl = self.fd.graph.blocks.new_block_basic(g).unwrap();
        let start = self.next_block;
        self.next_block += 0x100;
        let (s, e) = (a(self.w.arch.default_code_space(), start), a(self.w.arch.default_code_space(), start + 0xff));
        self.fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
        bl
    }

    /// A control-flow edge. The first edge out of a conditional block is its false branch.
    pub(crate) fn link(&mut self, from: BlockId, to: BlockId) {
        let g = self.fd.graph.bblocks();
        self.fd.graph.blocks.add_edge(g, from, to).unwrap();
    }

    /// A `CBRANCH` on `cond` at the end of `bl`.
    pub(crate) fn cbranch(&mut self, bl: BlockId, cond: VarnodeId) -> OpId {
        let at = self.next_addr();
        let op = self.fd.new_op(2, at);
        self.fd.op_set_opcode(op, OpCode::CpuiCbranch);
        let target = a(self.w.arch.default_code_space(), 0x9000);
        let cref = self.fd.new_code_ref(&mut self.w.env(), &target).unwrap();
        self.fd.op_set_input(&mut self.w.env(), op, cref, 0).unwrap();
        self.fd.op_set_input(&mut self.w.env(), op, cond, 1).unwrap();
        self.fd.op_insert_end(op, bl).unwrap();
        op
    }

    /// A one-byte boolean value: the output of `INT_EQUAL` of two fresh inputs.
    pub(crate) fn boolv(&mut self) -> VarnodeId {
        let (x, y) = (self.inp(4), self.inp(4));
        self.op(OpCode::CpuiIntEqual, 1, &[x, y]).1
    }

    /// Use the output `v` so that it is not a dangling temporary.
    pub(crate) fn user(&mut self, v: VarnodeId) -> (OpId, VarnodeId) {
        let size = self.size(v);
        let c = self.c(size, 0x77);
        self.op(OpCode::CpuiIntXor, size, &[v, c])
    }

    pub(crate) fn apply(&mut self, rule: &mut dyn Rule, op: OpId) -> i32 {
        let r = rule.apply_op(op, &mut self.fd, &mut self.w.env()).unwrap();
        self.fd.graph.ir.verify_integrity().unwrap();
        r
    }

    /// The rule returns 0 and leaves the op as it was.
    pub(crate) fn no_change(&mut self, rule: &mut dyn Rule, op: OpId) {
        let before = self.snapshot(op);
        assert_eq!(self.apply(rule, op), 0);
        assert_eq!(self.snapshot(op), before);
    }

    pub(crate) fn code(&self, op: OpId) -> OpCode {
        self.fd.graph.ir.obank[op].code()
    }

    pub(crate) fn ins(&self, op: OpId) -> Vec<VarnodeId> {
        self.fd.graph.ir.obank[op].inputs().iter().map(|v| v.unwrap()).collect()
    }

    pub(crate) fn out(&self, op: OpId) -> VarnodeId {
        self.fd.graph.ir.obank[op].output().unwrap()
    }

    pub(crate) fn size(&self, v: VarnodeId) -> i32 {
        self.fd.graph.ir.vbank[v].size()
    }

    pub(crate) fn val(&self, v: VarnodeId) -> u64 {
        assert!(self.fd.graph.ir.vbank[v].is_constant(), "expected a constant");
        self.fd.graph.ir.vbank[v].offset()
    }

    pub(crate) fn def(&self, v: VarnodeId) -> OpId {
        self.fd.graph.ir.vbank[v].def().expect("a written varnode")
    }

    /// The ops of the first block, in order.
    pub(crate) fn codes(&self) -> Vec<OpCode> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).map(|o| self.code(o)).collect()
    }

    /// The ops of `bl`, in order.
    pub(crate) fn ops_of(&self, bl: BlockId) -> Vec<OpId> {
        self.fd.graph.blocks.iter_ops(bl, &self.fd.graph.ir.obank).collect()
    }

    /// The shape of `op`: its op-code and inputs.
    pub(crate) fn snapshot(&self, op: OpId) -> (OpCode, Vec<VarnodeId>) {
        (self.code(op), self.ins(op))
    }

    /// `(size, value)` of a constant input.
    pub(crate) fn konst(&self, v: VarnodeId) -> (i32, u64) {
        (self.size(v), self.val(v))
    }
}

use OpCode::*;

// ================================================================================================
// RuleSignDiv2
// ================================================================================================

/// `V + -1*(V s>> 31)` and its `s>> shift`.
fn sign_div2_idiom(f: &mut Fx<'_>, sa: u64, n: u64) -> (VarnodeId, OpId) {
    let v = f.inp(4);
    let c31 = f.c(4, n);
    let (_, s) = f.op(CpuiIntSright, 4, &[v, c31]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (_, m) = f.op(CpuiIntMult, 4, &[s, neg1]);
    let (_, ad) = f.op(CpuiIntAdd, 4, &[v, m]);
    let one = f.c(4, sa);
    let (r, ro) = f.op(CpuiIntSright, 4, &[ad, one]);
    f.user(ro);
    (v, r)
}

#[test]
fn sign_div2_turns_the_rounding_idiom_into_sdiv() {
    let t = toy();
    let mut f = fx(&t);
    let (v, r) = sign_div2_idiom(&mut f, 1, 31);
    assert_eq!(f.apply(&mut RuleSignDiv2::new("analysis"), r), 1);
    assert_eq!(f.code(r), CpuiIntSdiv);
    let ins = f.ins(r);
    assert_eq!(ins[0], v);
    assert_eq!(f.konst(ins[1]), (4, 2));
}

#[test]
fn sign_div2_needs_the_sign_shift_and_a_shift_by_one() {
    let t = toy();
    let mut f = fx(&t);
    let (_, r) = sign_div2_idiom(&mut f, 1, 30); // not the sign bit
    f.no_change(&mut RuleSignDiv2::new("analysis"), r);
    let (_, r) = sign_div2_idiom(&mut f, 2, 31); // shifted by two
    f.no_change(&mut RuleSignDiv2::new("analysis"), r);
}

// ================================================================================================
// RuleDivChain
// ================================================================================================

fn div_chain(f: &mut Fx<'_>, first: OpCode, c1: u64, second: OpCode, c2: u64) -> (VarnodeId, VarnodeId, OpId) {
    let x = f.inp(4);
    let k1 = f.c(4, c1);
    let (_, q) = f.op(first, 4, &[x, k1]);
    let k2 = f.c(4, c2);
    let (d2, o) = f.op(second, 4, &[q, k2]);
    f.user(o);
    (x, q, d2)
}

#[test]
fn div_chain_multiplies_the_divisors() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, d2) = div_chain(&mut f, CpuiIntDiv, 3, CpuiIntDiv, 5);
    assert_eq!(f.apply(&mut RuleDivChain::new("analysis"), d2), 1);
    let ins = f.ins(d2);
    assert_eq!((f.code(d2), ins[0], f.konst(ins[1])), (CpuiIntDiv, x, (4, 15)));
    let (x, _, d2) = div_chain(&mut f, CpuiIntSdiv, 3, CpuiIntSdiv, 5);
    assert_eq!(f.apply(&mut RuleDivChain::new("analysis"), d2), 1);
    let ins = f.ins(d2);
    assert_eq!((f.code(d2), ins[0], f.konst(ins[1])), (CpuiIntSdiv, x, (4, 15)));
}

#[test]
fn div_chain_takes_an_unsigned_shift_as_a_division() {
    let t = toy();
    let mut f = fx(&t);
    let (x, _, d2) = div_chain(&mut f, CpuiIntRight, 2, CpuiIntDiv, 3); // (x >> 2) / 3
    assert_eq!(f.apply(&mut RuleDivChain::new("analysis"), d2), 1);
    let ins = f.ins(d2);
    assert_eq!((f.code(d2), ins[0], f.konst(ins[1])), (CpuiIntDiv, x, (4, 12)));
    // but a signed division after a shift is not a chain
    let (_, _, d2) = div_chain(&mut f, CpuiIntRight, 2, CpuiIntSdiv, 3);
    f.no_change(&mut RuleDivChain::new("analysis"), d2);
}

#[test]
fn div_chain_leaves_shared_results_and_overflows_alone() {
    let t = toy();
    let mut f = fx(&t);
    let (_, q, d2) = div_chain(&mut f, CpuiIntDiv, 3, CpuiIntDiv, 5);
    f.user(q); // the intermediate result has a second use
    f.no_change(&mut RuleDivChain::new("analysis"), d2);
    let (_, _, d2) = div_chain(&mut f, CpuiIntDiv, 0x10001, CpuiIntDiv, 0x10001); // product does not fit
    f.no_change(&mut RuleDivChain::new("analysis"), d2);
    let (_, _, d2) = div_chain(&mut f, CpuiIntDiv, 0x10000, CpuiIntDiv, 0x10000); // product is zero
    f.no_change(&mut RuleDivChain::new("analysis"), d2);
    let (_, _, d2) = div_chain(&mut f, CpuiIntDiv, 3, CpuiIntSdiv, 5); // different signedness
    f.no_change(&mut RuleDivChain::new("analysis"), d2);
}

// ================================================================================================
// RuleSignForm, RuleSignForm2
// ================================================================================================

#[test]
fn sign_form_extracts_the_sign_of_the_small_value() {
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(4);
    let (_, w) = f.op(CpuiIntSext, 8, &[av]);
    let c4 = f.c(4, 4);
    let (s, so) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.user(so);
    assert_eq!(f.apply(&mut RuleSignForm::new("analysis"), s), 1);
    let ins = f.ins(s);
    assert_eq!((f.code(s), ins[0], f.konst(ins[1])), (CpuiIntSright, av, (4, 31)));
}

#[test]
fn sign_form_refuses_a_truncation_into_the_value() {
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(4);
    let (_, w) = f.op(CpuiIntSext, 8, &[av]);
    let c0 = f.c(4, 0);
    let (s, so) = f.op(CpuiSubpiece, 4, &[w, c0]); // the low part, not the sign
    f.user(so);
    f.no_change(&mut RuleSignForm::new("analysis"), s);
    // a free source is not propagated
    let fr = f.free(4);
    let (_, w) = f.op(CpuiIntSext, 8, &[fr]);
    let c4 = f.c(4, 4);
    let (s, _) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.no_change(&mut RuleSignForm::new("analysis"), s);
}

#[test]
fn sign_form_refuses_a_value_of_another_size_than_the_result() {
    // Released 12.2: the extracted sign must have the size of the SUBPIECE
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(2);
    let (_, w) = f.op(CpuiIntSext, 8, &[av]);
    let c4 = f.c(4, 4);
    let (s, so) = f.op(CpuiSubpiece, 4, &[w, c4]);
    f.user(so);
    f.no_change(&mut RuleSignForm::new("analysis"), s);
}

fn sign_form2(f: &mut Fx<'_>, k: u64, ksize: i32, c: u64) -> (VarnodeId, OpId) {
    let av = f.inp(4);
    let (_, w) = f.op(CpuiIntSext, 8, &[av]);
    let kv = f.c(ksize, k);
    let (_, m) = f.op(CpuiIntMult, 8, &[w, kv]);
    let cc = f.c(4, c);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[m, cc]);
    let c31 = f.c(4, 31);
    let (r, ro) = f.op(CpuiIntSright, 4, &[hi, c31]);
    f.user(ro);
    (av, r)
}

#[test]
fn sign_form2_reads_the_sign_of_the_source_but_reports_no_change() {
    let t = toy();
    let mut f = fx(&t);
    let (av, r) = sign_form2(&mut f, 3, 8, 4);
    // the C++ rule ends `return 0` after it has replaced the input
    assert_eq!(f.apply(&mut RuleSignForm2::new("analysis"), r), 0);
    assert_eq!(f.code(r), CpuiIntSright);
    assert_eq!(f.ins(r)[0], av);
}

#[test]
fn sign_form2_needs_the_high_part_and_a_small_multiplier() {
    let t = toy();
    let mut f = fx(&t);
    let (_, r) = sign_form2(&mut f, 3, 8, 0); // the low part of the product
    f.no_change(&mut RuleSignForm2::new("analysis"), r);
    let (_, r) = sign_form2(&mut f, 0x1_0000_0000, 8, 4); // multiplier does not fit the source
    f.no_change(&mut RuleSignForm2::new("analysis"), r);
}

// ================================================================================================
// RuleSignNearMult
// ================================================================================================

fn sign_near_mult(f: &mut Fx<'_>, mask: u64) -> (VarnodeId, OpId) {
    let x = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s) = f.op(CpuiIntSright, 4, &[x, c31]);
    let c28 = f.c(4, 28);
    let (_, u) = f.op(CpuiIntRight, 4, &[s, c28]);
    let (_, ad) = f.op(CpuiIntAdd, 4, &[x, u]);
    let m = f.c(4, mask);
    let (r, ro) = f.op(CpuiIntAnd, 4, &[ad, m]);
    f.user(ro);
    (x, r)
}

#[test]
fn sign_near_mult_becomes_a_division_and_a_multiplication() {
    let t = toy();
    let mut f = fx(&t);
    let (x, r) = sign_near_mult(&mut f, 0xffff_fff0);
    assert_eq!(f.apply(&mut RuleSignNearMult::new("analysis"), r), 1);
    assert_eq!(f.code(r), CpuiIntMult);
    let ins = f.ins(r);
    assert_eq!(f.konst(ins[1]), (4, 16));
    let div = f.def(ins[0]);
    let dins = f.ins(div);
    assert_eq!((f.code(div), dins[0], f.konst(dins[1])), (CpuiIntSdiv, x, (4, 16)));
    // the division is right before the multiplication
    let order = f.ops_of(f.bl);
    let (pd, pr) = (order.iter().position(|&o| o == div).unwrap(), order.iter().position(|&o| o == r).unwrap());
    assert_eq!(pd + 1, pr);
}

#[test]
fn sign_near_mult_needs_the_matching_mask() {
    let t = toy();
    let mut f = fx(&t);
    let (_, r) = sign_near_mult(&mut f, 0xffff_ff00);
    f.no_change(&mut RuleSignNearMult::new("analysis"), r);
}

// ================================================================================================
// RuleModOpt
// ================================================================================================

#[test]
fn mod_opt_recovers_a_constant_remainder() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (dv, q) = f.op(CpuiIntDiv, 4, &[x, c5]);
    let m5 = f.c(4, 0xffff_fffb); // -5
    let (_, m) = f.op(CpuiIntMult, 4, &[q, m5]);
    let (add, ao) = f.op(CpuiIntAdd, 4, &[x, m]);
    f.user(ao);
    assert_eq!(f.apply(&mut RuleModOpt::new("analysis"), dv), 1);
    let ins = f.ins(add);
    assert_eq!((f.code(add), ins[0], f.konst(ins[1])), (CpuiIntRem, x, (4, 5)));
}

#[test]
fn mod_opt_recovers_a_signed_remainder_by_a_variable() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (dv, q) = f.op(CpuiIntSdiv, 4, &[x, y]);
    let (_, ny) = f.op(CpuiInt2comp, 4, &[y]);
    let (_, m) = f.op(CpuiIntMult, 4, &[q, ny]);
    let (add, ao) = f.op(CpuiIntAdd, 4, &[m, x]);
    f.user(ao);
    assert_eq!(f.apply(&mut RuleModOpt::new("analysis"), dv), 1);
    let ins = f.ins(add);
    assert_eq!((f.code(add), ins[0], ins[1]), (CpuiIntSrem, x, y));
}

#[test]
fn mod_opt_needs_the_negated_divisor() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (dv, q) = f.op(CpuiIntDiv, 4, &[x, c5]);
    let m = f.c(4, 0xffff_fffa); // -6
    let (_, mo) = f.op(CpuiIntMult, 4, &[q, m]);
    let (add, ao) = f.op(CpuiIntAdd, 4, &[x, mo]);
    f.user(ao);
    f.no_change(&mut RuleModOpt::new("analysis"), dv);
    assert_eq!(f.code(add), CpuiIntAdd);
    // the sum must add the dividend
    let other = f.inp(4);
    let c5 = f.c(4, 5);
    let (dv, q) = f.op(CpuiIntDiv, 4, &[x, c5]);
    let m5 = f.c(4, 0xffff_fffb);
    let (_, mo) = f.op(CpuiIntMult, 4, &[q, m5]);
    let (add, ao) = f.op(CpuiIntAdd, 4, &[other, mo]);
    f.user(ao);
    f.no_change(&mut RuleModOpt::new("analysis"), dv);
    assert_eq!(f.code(add), CpuiIntAdd);
}

// ================================================================================================
// RuleSignMod2nOpt, RuleSignMod2Opt, RuleSignMod2nOpt2
// ================================================================================================

/// `(a + (sign >> 28)) & mask) + (sign >> 28) * -1`, returns `a`, the shift op and the final add.
fn sign_mod2n(f: &mut Fx<'_>, mask: u64) -> (VarnodeId, OpId, OpId) {
    let av = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s) = f.op(CpuiIntSright, 4, &[av, c31]);
    let c28 = f.c(4, 28);
    let (sh, sho) = f.op(CpuiIntRight, 4, &[s, c28]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (_, mu) = f.op(CpuiIntMult, 4, &[sho, neg1]);
    let (_, ad) = f.op(CpuiIntAdd, 4, &[av, sho]);
    let m = f.c(4, mask);
    let (_, an) = f.op(CpuiIntAnd, 4, &[ad, m]);
    let (base, bo) = f.op(CpuiIntAdd, 4, &[mu, an]);
    f.user(bo);
    (av, sh, base)
}

#[test]
fn sign_mod2n_opt_recognizes_a_signed_remainder_by_a_power_of_two() {
    let t = toy();
    let mut f = fx(&t);
    let (av, sh, base) = sign_mod2n(&mut f, 15);
    assert_eq!(f.apply(&mut RuleSignMod2nOpt::new("analysis"), sh), 1);
    let ins = f.ins(base);
    assert_eq!((f.code(base), ins[0], f.konst(ins[1])), (CpuiIntSrem, av, (4, 16)));
}

#[test]
fn sign_mod2n_opt_needs_the_mask_of_the_shift() {
    let t = toy();
    let mut f = fx(&t);
    let (_, sh, base) = sign_mod2n(&mut f, 7);
    f.no_change(&mut RuleSignMod2nOpt::new("analysis"), sh);
    assert_eq!(f.code(base), CpuiIntAdd);
}

#[test]
fn sign_mod2n_opt_reads_the_form_with_a_truncated_mask() {
    // The AND is done on the low 4 bytes of an 8 byte value and then extended again.
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(8);
    let c63 = f.c(8, 63);
    let (_, s) = f.op(CpuiIntSright, 8, &[av, c63]);
    let c60 = f.c(8, 60);
    let (sh, sho) = f.op(CpuiIntRight, 8, &[s, c60]); // the correction, n = 4
    let neg1 = f.c(8, u64::MAX);
    let (_, mu) = f.op(CpuiIntMult, 8, &[sho, neg1]);
    let c0 = f.c(4, 0);
    let (_, lo_a) = f.op(CpuiSubpiece, 4, &[av, c0]);
    let c4 = f.c(4, 4);
    let (_, hi) = f.op(CpuiSubpiece, 4, &[av, c4]);
    let c31 = f.c(4, 31);
    let (_, sg4) = f.op(CpuiIntSright, 4, &[hi, c31]);
    let c28 = f.c(4, 28);
    let (_, x) = f.op(CpuiIntRight, 4, &[sg4, c28]); // 28 + (8 - 4) * 8 == 60
    let (_, ad) = f.op(CpuiIntAdd, 4, &[lo_a, x]);
    let m = f.c(4, 15);
    let (_, an) = f.op(CpuiIntAnd, 4, &[ad, m]);
    let (_, ext) = f.op(CpuiIntZext, 8, &[an]);
    let (base, bo) = f.op(CpuiIntAdd, 8, &[mu, ext]);
    f.user(bo);
    assert_eq!(f.apply(&mut RuleSignMod2nOpt::new("analysis"), sh), 1);
    let ins = f.ins(base);
    assert_eq!((f.code(base), ins[0], f.konst(ins[1])), (CpuiIntSrem, av, (8, 16)));
}

#[test]
fn sign_mod2_opt_recognizes_the_remainder_by_two() {
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s) = f.op(CpuiIntSright, 4, &[av, c31]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (_, m) = f.op(CpuiIntMult, 4, &[s, neg1]);
    let (_, ad) = f.op(CpuiIntAdd, 4, &[av, m]);
    let one = f.c(4, 1);
    let (an, ao) = f.op(CpuiIntAnd, 4, &[ad, one]);
    let (root, ro) = f.op(CpuiIntAdd, 4, &[ao, s]);
    f.user(ro);
    assert_eq!(f.apply(&mut RuleSignMod2Opt::new("analysis"), an), 1);
    let ins = f.ins(root);
    assert_eq!((f.code(root), ins[0], f.konst(ins[1])), (CpuiIntSrem, av, (4, 2)));
}

#[test]
fn sign_mod2_opt_needs_a_mask_of_one_and_the_same_sign() {
    let t = toy();
    let mut f = fx(&t);
    let av = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s) = f.op(CpuiIntSright, 4, &[av, c31]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (_, m) = f.op(CpuiIntMult, 4, &[s, neg1]);
    let (_, ad) = f.op(CpuiIntAdd, 4, &[av, m]);
    let three = f.c(4, 3);
    let (an, ao) = f.op(CpuiIntAnd, 4, &[ad, three]);
    let (root, ro) = f.op(CpuiIntAdd, 4, &[ao, s]);
    f.user(ro);
    f.no_change(&mut RuleSignMod2Opt::new("analysis"), an);
    assert_eq!(f.code(root), CpuiIntAdd);
    // the added sign is the sign of another value
    let bv = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s2) = f.op(CpuiIntSright, 4, &[bv, c31]);
    let one = f.c(4, 1);
    let (an, ao) = f.op(CpuiIntAnd, 4, &[ad, one]);
    let (root, ro) = f.op(CpuiIntAdd, 4, &[ao, s2]);
    f.user(ro);
    f.no_change(&mut RuleSignMod2Opt::new("analysis"), an);
    assert_eq!(f.code(root), CpuiIntAdd);
}

/// `V - (((V + (V s>> 31 * -1)) & mask) * -1)`; returns V, the multiplication by -1 and the add.
fn sign_mod2n2(f: &mut Fx<'_>, mask: u64, v_first: bool) -> (VarnodeId, OpId, OpId) {
    let v = f.inp(4);
    let c31 = f.c(4, 31);
    let (_, s) = f.op(CpuiIntSright, 4, &[v, c31]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (_, m) = f.op(CpuiIntMult, 4, &[s, neg1]);
    let (_, adj) = f.op(CpuiIntAdd, 4, &[v, m]);
    let mk = f.c(4, mask);
    let (_, an) = f.op(CpuiIntAnd, 4, &[adj, mk]);
    let neg1b = f.c(4, 0xffff_ffff);
    let (op, mo) = f.op(CpuiIntMult, 4, &[an, neg1b]);
    let (root, ro) = if v_first { f.op(CpuiIntAdd, 4, &[v, mo]) } else { f.op(CpuiIntAdd, 4, &[mo, v]) };
    f.user(ro);
    (v, op, root)
}

#[test]
fn sign_mod2n_opt2_recognizes_the_remainder_by_two_in_both_slots() {
    let t = toy();
    let mut f = fx(&t);
    for v_first in [true, false] {
        let (v, op, root) = sign_mod2n2(&mut f, 0xffff_fffe, v_first);
        assert_eq!(f.apply(&mut RuleSignMod2nOpt2::new("analysis"), op), 1);
        let ins = f.ins(root);
        assert_eq!((f.code(root), ins[0], f.konst(ins[1])), (CpuiIntSrem, v, (4, 2)));
    }
}

#[test]
fn sign_mod2n_opt2_refuses_other_masks_with_the_sign_form() {
    let t = toy();
    let mut f = fx(&t);
    // the sign form is only the remainder by 2
    let (_, op, root) = sign_mod2n2(&mut f, 0xffff_fffc, true);
    f.no_change(&mut RuleSignMod2nOpt2::new("analysis"), op);
    assert_eq!(f.code(root), CpuiIntAdd);
    // a mask that is not a run of high bits
    let (_, op, _) = sign_mod2n2(&mut f, 0xffff_fffd, true);
    f.no_change(&mut RuleSignMod2nOpt2::new("analysis"), op);
    // a mask of all bits is the remainder by 1
    let (_, op, _) = sign_mod2n2(&mut f, 0xffff_ffff, true);
    f.no_change(&mut RuleSignMod2nOpt2::new("analysis"), op);
}

/// `if (V s< 0) V = V + 3; V - ((V & ~3))`: the decision, the inner block and the merge.
fn sign_mod2n2_blocks(f: &mut Fx<'_>, add_const: u64, negative_goes_inner: bool) -> (VarnodeId, OpId, OpId) {
    let d = f.bl;
    let (inner, merge) = (f.block(), f.block());
    let v = f.inp(4);
    let zero = f.c(4, 0);
    let (_, b) = f.op_in(d, CpuiIntSless, 1, &[v, zero]);
    f.cbranch(d, b);
    if negative_goes_inner {
        f.link(d, merge); // false: not negative
        f.link(d, inner); // true: negative
    } else {
        f.link(d, inner);
        f.link(d, merge);
    }
    f.link(inner, merge);
    let ck = f.c(4, add_const);
    let (_, t3) = f.op_in(inner, CpuiIntAdd, 4, &[v, ck]);
    // merge in-edges: the decision block first, then the inner block
    let (_, adj) = f.multi(merge, 4, &[v, t3]);
    let mask = f.c(4, 0xffff_fffc);
    let (_, an) = f.op_in(merge, CpuiIntAnd, 4, &[adj, mask]);
    let neg1 = f.c(4, 0xffff_ffff);
    let (op, mo) = f.op_in(merge, CpuiIntMult, 4, &[an, neg1]);
    let (root, ro) = f.op_in(merge, CpuiIntAdd, 4, &[v, mo]);
    let sz = f.size(ro);
    let k = f.c(sz, 1);
    f.op_in(merge, CpuiIntXor, sz, &[ro, k]);
    (v, op, root)
}

#[test]
fn sign_mod2n_opt2_recognizes_a_conditional_adjustment() {
    let t = toy();
    let mut f = fx(&t);
    let (v, op, root) = sign_mod2n2_blocks(&mut f, 3, true);
    assert_eq!(f.apply(&mut RuleSignMod2nOpt2::new("analysis"), op), 1);
    let ins = f.ins(root);
    assert_eq!((f.code(root), ins[0], f.konst(ins[1])), (CpuiIntSrem, v, (4, 4)));
}

#[test]
fn sign_mod2n_opt2_needs_the_adjustment_on_the_negative_path() {
    let t = toy();
    let mut f = fx(&t);
    // the adjusted value arrives along the edge that is not the negative one
    let (_, op, root) = sign_mod2n2_blocks(&mut f, 3, false);
    f.no_change(&mut RuleSignMod2nOpt2::new("analysis"), op);
    assert_eq!(f.code(root), CpuiIntAdd);
    // the added constant is not 2^n - 1
    let mut f = fx(&t);
    let (_, op, root) = sign_mod2n2_blocks(&mut f, 2, true);
    f.no_change(&mut RuleSignMod2nOpt2::new("analysis"), op);
    assert_eq!(f.code(root), CpuiIntAdd);
}

// ================================================================================================
// RuleNegateNegate
// ================================================================================================

#[test]
fn negate_negate_cancels() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let (_, n1) = f.op(CpuiIntNegate, 4, &[v]);
    let (n2, n2o) = f.op(CpuiIntNegate, 4, &[n1]);
    f.user(n2o);
    assert_eq!(f.apply(&mut RuleNegateNegate::new("analysis"), n2), 1);
    assert_eq!((f.code(n2), f.ins(n2)), (CpuiCopy, vec![v]));
}

#[test]
fn negate_negate_needs_two_negations_of_a_bound_value() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let (_, n1) = f.op(CpuiInt2comp, 4, &[v]);
    let (n2, n2o) = f.op(CpuiIntNegate, 4, &[n1]);
    f.user(n2o);
    f.no_change(&mut RuleNegateNegate::new("analysis"), n2);
    let fr = f.free(4);
    let (_, n1) = f.op(CpuiIntNegate, 4, &[fr]);
    let (n2, _) = f.op(CpuiIntNegate, 4, &[n1]);
    f.no_change(&mut RuleNegateNegate::new("analysis"), n2);
}

// ================================================================================================
// RuleConditionalMove
// ================================================================================================

/// `if (c) res = 1 else res = 0` with the merge op of output size `size`.
fn cond_move_consts(f: &mut Fx<'_>, size: i32, first: u64, second: u64) -> (OpId, VarnodeId) {
    let root = f.bl;
    let (on_true, on_false, merge) = (f.block(), f.block(), f.block());
    let c = f.boolv();
    f.cbranch(root, c);
    f.link(root, on_false);
    f.link(root, on_true);
    f.link(on_true, merge);
    f.link(on_false, merge);
    let (k1, k0) = (f.c(1, first), f.c(1, second));
    let (_, r1) = f.op_in(on_true, CpuiCopy, 1, &[k1]);
    let (_, r0) = f.op_in(on_false, CpuiCopy, 1, &[k0]);
    let (m, _) = f.multi(merge, size, &[r1, r0]);
    (m, c)
}

#[test]
fn conditional_move_of_constants_is_the_condition_itself() {
    let t = toy();
    let mut f = fx(&t);
    let (m, c) = cond_move_consts(&mut f, 1, 1, 0);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!((f.code(m), f.ins(m)), (CpuiCopy, vec![c]));
}

#[test]
fn conditional_move_of_swapped_constants_negates_and_extends() {
    let t = toy();
    let mut f = fx(&t);
    let (m, c) = cond_move_consts(&mut f, 1, 0, 1);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!((f.code(m), f.ins(m)), (CpuiBoolNegate, vec![c]));
    // a larger result is the zero extension of the condition
    let mut f = fx(&t);
    let (m, c) = cond_move_consts(&mut f, 4, 1, 0);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!((f.code(m), f.ins(m)), (CpuiIntZext, vec![c]));
    // and its complement for swapped constants
    let mut f = fx(&t);
    let (m, c) = cond_move_consts(&mut f, 4, 0, 1);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!(f.code(m), CpuiIntZext);
    let neg = f.def(f.ins(m)[0]);
    assert_eq!(f.snapshot(neg), (CpuiBoolNegate, vec![c]));
}

#[test]
fn conditional_move_of_equal_constants_is_a_constant() {
    let t = toy();
    let mut f = fx(&t);
    let (m, _) = cond_move_consts(&mut f, 4, 1, 1);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!(f.code(m), CpuiCopy);
    assert_eq!(f.konst(f.ins(m)[0]), (4, 1));
}

#[test]
fn conditional_move_with_one_constant_is_a_boolean_combination() {
    let t = toy();
    let mut f = fx(&t);
    // if (c) res = 1 else res = d   =>  c || d
    let root = f.bl;
    let (on_true, on_false, merge) = (f.block(), f.block(), f.block());
    let c = f.boolv();
    f.cbranch(root, c);
    f.link(root, on_false);
    f.link(root, on_true);
    f.link(on_true, merge);
    f.link(on_false, merge);
    let k1 = f.c(1, 1);
    let (_, r1) = f.op_in(on_true, CpuiCopy, 1, &[k1]);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, dcmp) = f.op_in(on_false, CpuiIntEqual, 1, &[x, y]);
    let (m, _) = f.multi(merge, 1, &[r1, dcmp]);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!(f.code(m), CpuiBoolOr);
    let ins = f.ins(m);
    assert_eq!(ins[0], c);
    // the comparison inside the branch was rebuilt in front of the merge
    let rebuilt = f.def(ins[1]);
    assert_eq!((f.code(rebuilt), f.ins(rebuilt)), (CpuiIntEqual, vec![x, y]));
    assert_ne!(rebuilt, f.def(dcmp));
}

#[test]
fn conditional_move_of_two_conditions_is_and_or_or() {
    let t = toy();
    let mut f = fx(&t);
    // if (c) res = d else res = c   with d computed in the branch    =>  c && d
    let root = f.bl;
    let (inner, merge) = (f.block(), f.block());
    let c = f.boolv();
    f.cbranch(root, c);
    f.link(root, merge); // false: the condition itself, c, reaches the merge
    f.link(root, inner); // true
    f.link(inner, merge);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, d) = f.op_in(inner, CpuiIntLess, 1, &[x, y]);
    let (m, _) = f.multi(merge, 1, &[c, d]);
    assert_eq!(f.apply(&mut RuleConditionalMove::new("conditionalexe"), m), 1);
    assert_eq!(f.code(m), CpuiBoolAnd);
    let ins = f.ins(m);
    assert_eq!(ins[0], c);
    let rebuilt = f.def(ins[1]);
    assert_eq!((f.code(rebuilt), f.ins(rebuilt)), (CpuiIntLess, vec![x, y]));
}

#[test]
fn conditional_move_needs_two_boolean_inputs_arising_from_one_condition() {
    let t = toy();
    let mut f = fx(&t);
    // a MULTIEQUAL of three inputs
    let (a1, a2, a3) = (f.boolv(), f.boolv(), f.boolv());
    let (m, _) = f.multi(f.bl, 1, &[a1, a2, a3]);
    f.no_change(&mut RuleConditionalMove::new("conditionalexe"), m);
    // inputs that are not boolean
    let root = f.block();
    let (b0, b1, merge) = (f.block(), f.block(), f.block());
    let c = f.boolv();
    f.cbranch(root, c);
    f.link(root, b1);
    f.link(root, b0);
    f.link(b0, merge);
    f.link(b1, merge);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, s0) = f.op_in(b0, CpuiIntAdd, 4, &[x, y]);
    let (_, s1) = f.op_in(b1, CpuiIntSub, 4, &[x, y]);
    let (m, _) = f.multi(merge, 4, &[s0, s1]);
    f.no_change(&mut RuleConditionalMove::new("conditionalexe"), m);
    // a diamond whose two sides do not come from one conditional block
    let (p, q, merge2) = (f.block(), f.block(), f.block());
    f.link(p, merge2);
    f.link(q, merge2);
    let (k1, k0) = (f.c(1, 1), f.c(1, 0));
    let (_, r1) = f.op_in(p, CpuiCopy, 1, &[k1]);
    let (_, r0) = f.op_in(q, CpuiCopy, 1, &[k0]);
    let (m, _) = f.multi(merge2, 1, &[r1, r0]);
    f.no_change(&mut RuleConditionalMove::new("conditionalexe"), m);
}

// ================================================================================================
// RuleThreeWayCompare
// ================================================================================================

/// `zext(a < b) + zext(a <= b) + -1` with the given comparisons, of one byte results.
fn three_way(f: &mut Fx<'_>, less: OpCode, lesseq: OpCode, a_: VarnodeId, b: VarnodeId) -> VarnodeId {
    let (_, l) = f.op(less, 1, &[a_, b]);
    let (_, le) = f.op(lesseq, 1, &[a_, b]);
    let (_, z1) = f.op(CpuiIntZext, 4, &[l]);
    let (_, z2) = f.op(CpuiIntZext, 4, &[le]);
    let (_, s) = f.op(CpuiIntAdd, 4, &[z1, z2]);
    let m1 = f.c(4, 0xffff_ffff);
    f.op(CpuiIntAdd, 4, &[s, m1]).1
}

#[test]
fn three_way_compare_simplifies_the_secondary_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let tw = three_way(&mut f, CpuiIntLess, CpuiIntLessequal, x, y);
    // tw s< 0   =>   y < x
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntSless, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntLess, vec![y, x]));
    // tw == 0   =>   y == x
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntEqual, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntEqual, vec![y, x]));
    // tw != 0   =>   y != x
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntNotequal, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntNotequal, vec![y, x]));
    // tw s<= 0   =>   y <= x
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntSlessequal, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntLessequal, vec![y, x]));
    // 0 s< tw   =>   x < y
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntSless, 1, &[zero, tw]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntLess, vec![x, y]));
    // tw == 1   =>   x < y
    let one = f.c(4, 1);
    let (r, _) = f.op(CpuiIntEqual, 1, &[tw, one]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntLess, vec![x, y]));
    // tw != -1   =>   x >= y
    let m1 = f.c(4, 0xffff_ffff);
    let (r, _) = f.op(CpuiIntNotequal, 1, &[tw, m1]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntLessequal, vec![x, y]));
}

#[test]
fn three_way_compare_decides_out_of_range_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let tw = three_way(&mut f, CpuiIntLess, CpuiIntLessequal, x, y);
    // -1 s<= tw is always true
    let m1 = f.c(4, 0xffff_ffff);
    let (r, _) = f.op(CpuiIntSlessequal, 1, &[m1, tw]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    let ins = f.ins(r);
    assert_eq!((f.code(r), f.konst(ins[0]), f.konst(ins[1])), (CpuiIntEqual, (1, 0), (1, 0)));
    // tw s< -1 is always false
    let m1 = f.c(4, 0xffff_ffff);
    let (r, _) = f.op(CpuiIntSless, 1, &[tw, m1]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    let ins = f.ins(r);
    assert_eq!((f.code(r), f.konst(ins[0]), f.konst(ins[1])), (CpuiIntNotequal, (1, 0), (1, 0)));
}

#[test]
fn three_way_compare_works_on_signed_and_floating_point_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let tw = three_way(&mut f, CpuiIntSless, CpuiIntSlessequal, x, y);
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntSless, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntSless, vec![y, x]));
    let (fx_, fy) = (f.inp(8), f.inp(8));
    let tw = three_way(&mut f, CpuiFloatLess, CpuiFloatLessequal, fx_, fy);
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntEqual, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatEqual, vec![fy, fx_]));
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntNotequal, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatNotequal, vec![fy, fx_]));
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntSlessequal, 1, &[tw, zero]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiFloatLessequal, vec![fy, fx_]));
}

#[test]
fn three_way_compare_reads_the_partial_form() {
    // zext(x < y) + zext(x <= y) is the three-way plus one: == 1 is the three-way == 0
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, l) = f.op(CpuiIntLess, 1, &[x, y]);
    let (_, le) = f.op(CpuiIntLessequal, 1, &[x, y]);
    let (_, z1) = f.op(CpuiIntZext, 4, &[l]);
    let (_, z2) = f.op(CpuiIntZext, 4, &[le]);
    let (_, s) = f.op(CpuiIntAdd, 4, &[z1, z2]);
    let one = f.c(4, 1);
    let (r, _) = f.op(CpuiIntEqual, 1, &[s, one]);
    assert_eq!(f.apply(&mut RuleThreeWayCompare::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiIntEqual, vec![y, x]));
    // the partial form has no -1 value to compare with
    let m1 = f.c(4, 0xffff_ffff);
    let (r, _) = f.op(CpuiIntEqual, 1, &[s, m1]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
}

#[test]
fn three_way_compare_needs_a_matching_three_way() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y, z) = (f.inp(4), f.inp(4), f.inp(4));
    // a constant that is not -1, 0, 1 or 2
    let tw = three_way(&mut f, CpuiIntLess, CpuiIntLessequal, x, y);
    let five = f.c(4, 5);
    let (r, _) = f.op(CpuiIntEqual, 1, &[tw, five]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
    // two comparisons of different operands
    let (_, l) = f.op(CpuiIntLess, 1, &[x, y]);
    let (_, le) = f.op(CpuiIntLessequal, 1, &[x, z]);
    let (_, z1) = f.op(CpuiIntZext, 4, &[l]);
    let (_, z2) = f.op(CpuiIntZext, 4, &[le]);
    let (_, s) = f.op(CpuiIntAdd, 4, &[z1, z2]);
    let m1 = f.c(4, 0xffff_ffff);
    let (_, bad) = f.op(CpuiIntAdd, 4, &[s, m1]);
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntEqual, 1, &[bad, zero]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
    // two LESS comparisons with equal operands
    let tw = three_way(&mut f, CpuiIntLess, CpuiIntLess, x, y);
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntEqual, 1, &[tw, zero]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
    // a comparison against something that is not an addition
    let zero = f.c(4, 0);
    let (r, _) = f.op(CpuiIntEqual, 1, &[x, zero]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
    // no constant at all
    let (r, _) = f.op(CpuiIntEqual, 1, &[x, y]);
    f.no_change(&mut RuleThreeWayCompare::new("analysis"), r);
}

// ================================================================================================
// RulePopcountBoolXor
// ================================================================================================

/// `zext(b) << pos`, with the non-zero masks a `ActionNonzeroMask` pass would have found.
fn shifted_bool(f: &mut Fx<'_>, pos: u64) -> (VarnodeId, VarnodeId) {
    let b = f.boolv();
    f.fd.graph.ir.vbank[b].set_nz_mask(1);
    let (_, z) = f.op(CpuiIntZext, 4, &[b]);
    f.fd.graph.ir.vbank[z].set_nz_mask(1);
    let c = f.c(4, pos);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[z, c]);
    f.fd.graph.ir.vbank[sh].set_nz_mask(1 << pos);
    (b, sh)
}

fn popcount_and(f: &mut Fx<'_>, v: VarnodeId, mask_val: u64) -> (OpId, OpId) {
    let (pc, po_) = f.op(CpuiPopcount, 1, &[v]);
    let k = f.c(1, mask_val);
    let (an, ao) = f.op(CpuiIntAnd, 1, &[po_, k]);
    f.user(ao);
    (pc, an)
}

#[test]
fn popcount_bool_xor_of_one_bit_is_the_boolean() {
    let t = toy();
    let mut f = fx(&t);
    let (b, sh) = shifted_bool(&mut f, 6);
    let (pc, an) = popcount_and(&mut f, sh, 1);
    assert_eq!(f.apply(&mut RulePopcountBoolXor::new("analysis"), pc), 1);
    assert_eq!((f.code(an), f.ins(an)), (CpuiCopy, vec![b]));
}

#[test]
fn popcount_bool_xor_of_two_bits_is_the_xor_of_the_booleans() {
    let t = toy();
    let mut f = fx(&t);
    let (b1, sh1) = shifted_bool(&mut f, 6);
    let (b2, sh2) = shifted_bool(&mut f, 2);
    let (_, both) = f.op(CpuiIntOr, 4, &[sh1, sh2]);
    f.fd.graph.ir.vbank[both].set_nz_mask(0x44);
    let (pc, an) = popcount_and(&mut f, both, 1);
    assert_eq!(f.apply(&mut RulePopcountBoolXor::new("analysis"), pc), 1);
    // the bit at the lower position is the first operand
    assert_eq!((f.code(an), f.ins(an)), (CpuiIntXor, vec![b2, b1]));
}

#[test]
fn popcount_bool_xor_takes_a_constant_one_as_the_negation() {
    let t = toy();
    let mut f = fx(&t);
    let (b1, sh1) = shifted_bool(&mut f, 6);
    let k = f.c(4, 4);
    let (_, both) = f.op(CpuiIntOr, 4, &[sh1, k]);
    f.fd.graph.ir.vbank[both].set_nz_mask(0x44);
    let (pc, an) = popcount_and(&mut f, both, 1);
    assert_eq!(f.apply(&mut RulePopcountBoolXor::new("analysis"), pc), 1);
    let ins = f.ins(an);
    assert_eq!((f.code(an), f.konst(ins[0]), ins[1]), (CpuiIntXor, (1, 1), b1));
}

#[test]
fn popcount_bool_xor_needs_a_parity_test_of_booleans() {
    let t = toy();
    let mut f = fx(&t);
    let (_, sh) = shifted_bool(&mut f, 6);
    let (pc, an) = popcount_and(&mut f, sh, 3); // not the parity
    f.no_change(&mut RulePopcountBoolXor::new("analysis"), pc);
    assert_eq!(f.code(an), CpuiIntAnd);
    // three bits that may be set
    let v = f.inp(4);
    f.fd.graph.ir.vbank[v].set_nz_mask(0x1c);
    let (_, w) = f.op(CpuiIntAnd, 4, &[v, v]);
    f.fd.graph.ir.vbank[w].set_nz_mask(0x1c);
    let (pc, _) = popcount_and(&mut f, w, 1);
    f.no_change(&mut RulePopcountBoolXor::new("analysis"), pc);
    // one bit that is not the result of a boolean operation
    let (_, w) = f.op(CpuiIntAnd, 4, &[v, v]);
    f.fd.graph.ir.vbank[w].set_nz_mask(0x10);
    let (pc, _) = popcount_and(&mut f, w, 1);
    f.no_change(&mut RulePopcountBoolXor::new("analysis"), pc);
}

// ================================================================================================
// RuleXorSwap, RuleLzcountShiftBool, RuleOrCompare
// ================================================================================================

#[test]
fn xor_swap_removes_the_repeated_operand() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, ab) = f.op(CpuiIntXor, 4, &[x, y]);
    let (r, ro) = f.op(CpuiIntXor, 4, &[ab, x]); // (a ^ b) ^ a
    f.user(ro);
    assert_eq!(f.apply(&mut RuleXorSwap::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![y]));
    let (_, ba) = f.op(CpuiIntXor, 4, &[y, x]);
    let (r, ro) = f.op(CpuiIntXor, 4, &[x, ba]); // a ^ (b ^ a)
    f.user(ro);
    assert_eq!(f.apply(&mut RuleXorSwap::new("analysis"), r), 1);
    assert_eq!((f.code(r), f.ins(r)), (CpuiCopy, vec![y]));
}

#[test]
fn xor_swap_needs_the_same_operand_twice() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y, z) = (f.inp(4), f.inp(4), f.inp(4));
    let (_, ab) = f.op(CpuiIntXor, 4, &[x, y]);
    let (r, _) = f.op(CpuiIntXor, 4, &[ab, z]);
    f.no_change(&mut RuleXorSwap::new("analysis"), r);
    // the surviving operand must not be free
    let fr = f.free(4);
    let (_, ab) = f.op(CpuiIntXor, 4, &[x, fr]);
    let (r, _) = f.op(CpuiIntXor, 4, &[ab, x]);
    f.no_change(&mut RuleXorSwap::new("analysis"), r);
}

#[test]
fn lzcount_shift_bool_is_a_comparison_with_zero() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (lz, lo) = f.op(CpuiLzcount, 4, &[x]);
    let c5 = f.c(4, 5);
    let (sh, sho) = f.op(CpuiIntRight, 4, &[lo, c5]);
    f.user(sho);
    assert_eq!(f.apply(&mut RuleLzcountShiftBool::new("analysis"), lz), 1);
    assert_eq!((f.code(sh), f.ins(sh).len()), (CpuiIntZext, 1));
    let eq = f.def(f.ins(sh)[0]);
    let ins = f.ins(eq);
    assert_eq!((f.code(eq), ins[0], f.konst(ins[1])), (CpuiIntEqual, x, (4, 0)));
    assert_eq!(f.size(f.out(eq)), 1);
    // a one-byte result needs no extension
    let (lz, lo) = f.op(CpuiLzcount, 1, &[x]);
    let c5 = f.c(4, 5);
    let (sh, sho) = f.op(CpuiIntRight, 1, &[lo, c5]);
    f.user(sho);
    assert_eq!(f.apply(&mut RuleLzcountShiftBool::new("analysis"), lz), 1);
    assert_eq!(f.code(sh), CpuiCopy);
}

#[test]
fn lzcount_shift_bool_needs_the_shift_of_the_width() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (lz, lo) = f.op(CpuiLzcount, 4, &[x]);
    let c4 = f.c(4, 4); // 32 >> 4 is 2
    let (sh, sho) = f.op(CpuiIntRight, 4, &[lo, c4]);
    f.user(sho);
    f.no_change(&mut RuleLzcountShiftBool::new("analysis"), lz);
    assert_eq!(f.code(sh), CpuiIntRight);
    // a width that is not a power of two: 24 >> 4 and 16 >> 4 agree
    let y = f.inp(3);
    let (lz, lo) = f.op(CpuiLzcount, 4, &[y]);
    let c4 = f.c(4, 4);
    let (sh, sho) = f.op(CpuiIntRight, 4, &[lo, c4]);
    f.user(sho);
    f.no_change(&mut RuleLzcountShiftBool::new("analysis"), lz);
    assert_eq!(f.code(sh), CpuiIntRight);
}

#[test]
fn or_compare_splits_the_comparison_with_zero() {
    let t = toy();
    let mut f = fx(&t);
    for (cmp, joined, part) in [(CpuiIntEqual, CpuiBoolAnd, CpuiIntEqual), (CpuiIntNotequal, CpuiBoolOr, CpuiIntNotequal)] {
        let (v, w) = (f.inp(4), f.inp(2));
        let (or, oo) = f.op(CpuiIntOr, 4, &[v, w]);
        let zero = f.c(4, 0);
        let (c, _) = f.op(cmp, 1, &[oo, zero]);
        assert_eq!(f.apply(&mut RuleOrCompare::new("analysis"), or), 1);
        assert_eq!(f.code(c), joined);
        let ins = f.ins(c);
        let (cv, cw) = (f.def(ins[0]), f.def(ins[1]));
        let (iv, iw) = (f.ins(cv), f.ins(cw));
        assert_eq!((f.code(cv), iv[0], f.konst(iv[1])), (part, v, (4, 0)));
        assert_eq!((f.code(cw), iw[0], f.konst(iw[1])), (part, w, (2, 0)));
    }
}

#[test]
fn or_compare_needs_every_use_to_be_a_comparison_with_zero() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(4), f.inp(4));
    let (or, oo) = f.op(CpuiIntOr, 4, &[v, w]);
    let zero = f.c(4, 0);
    let (c, _) = f.op(CpuiIntEqual, 1, &[oo, zero]);
    f.user(oo); // a second use that is not a comparison
    f.no_change(&mut RuleOrCompare::new("analysis"), or);
    assert_eq!(f.code(c), CpuiIntEqual);
    // a comparison with something other than zero
    let (or, oo) = f.op(CpuiIntOr, 4, &[v, w]);
    let one = f.c(4, 1);
    f.op(CpuiIntEqual, 1, &[oo, one]);
    f.no_change(&mut RuleOrCompare::new("analysis"), or);
    // no use at all
    let (or, _) = f.op(CpuiIntOr, 4, &[v, w]);
    f.no_change(&mut RuleOrCompare::new("analysis"), or);
    // an operand that is not in SSA form
    let fr = f.free(4);
    let (or, oo) = f.op(CpuiIntOr, 4, &[fr, w]);
    let zero = f.c(4, 0);
    f.op(CpuiIntEqual, 1, &[oo, zero]);
    f.no_change(&mut RuleOrCompare::new("analysis"), or);
}
