//! Tests of the batch-b rules.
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
use crate::decompiler::core::fspec::tests::toy::{a, Toy, RAM, REG, STACK};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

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

    /// An op with no output.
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

    /// A one-byte boolean value: the output of `INT_EQUAL` of two fresh inputs.
    fn boolv(&mut self) -> VarnodeId {
        let (x, y) = (self.inp(4), self.inp(4));
        self.op(OpCode::CpuiIntEqual, 1, &[x, y]).1
    }

    /// Use the output `v` so that it is not a dangling temporary.
    fn user(&mut self, v: VarnodeId) -> (OpId, VarnodeId) {
        let c = self.c(self.size(v), 0x77);
        self.op(OpCode::CpuiIntXor, self.size(v), &[v, c])
    }

    fn apply(&mut self, rule: &mut dyn Rule, op: OpId) -> i32 {
        let r = rule.apply_op(op, &mut self.fd, &mut self.w.env()).unwrap();
        self.fd.graph.ir.verify_integrity().unwrap();
        r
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

    fn codes(&self) -> Vec<OpCode> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).map(|o| self.code(o)).collect()
    }

    /// Every op of the block, in order.
    fn ops(&self) -> Vec<OpId> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).collect()
    }

    /// The shape of `op`: its op-code and inputs as `(size, const value)` or the varnode.
    fn snapshot(&self, op: OpId) -> (OpCode, Vec<VarnodeId>) {
        (self.code(op), self.ins(op))
    }
}

use OpCode::*;

// ================================================================================================
// RuleBooleanDedup
// ================================================================================================

#[test]
fn boolean_dedup_factors_a_common_clause() {
    let t = toy();
    let mut f = fx(&t);
    let (a_, b, c) = (f.boolv(), f.boolv(), f.boolv());
    let (_, x) = f.op(CpuiBoolAnd, 1, &[a_, b]);
    let (_, y) = f.op(CpuiBoolAnd, 1, &[a_, c]);
    let (z, zo) = f.op(CpuiBoolOr, 1, &[x, y]);
    f.user(zo);
    // (A && B) || (A && C)  =>  A && (B || C)
    assert_eq!(f.apply(&mut RuleBooleanDedup::new("analysis"), z), 1);
    assert_eq!(f.code(z), CpuiBoolAnd);
    let ins = f.ins(z);
    assert_eq!(ins[0], a_);
    let tmp = f.def(ins[1]);
    assert_eq!(f.snapshot(tmp), (CpuiBoolOr, vec![b, c]));
    assert_eq!(f.size(ins[1]), 1);
}

#[test]
fn boolean_dedup_complement_in_or_of_ors_is_true() {
    let t = toy();
    let mut f = fx(&t);
    let (a_, b, c) = (f.boolv(), f.boolv(), f.boolv());
    let (_, na) = f.op(CpuiBoolNegate, 1, &[a_]);
    let (_, x) = f.op(CpuiBoolOr, 1, &[a_, b]);
    let (_, y) = f.op(CpuiBoolOr, 1, &[na, c]);
    let (z, zo) = f.op(CpuiBoolOr, 1, &[x, y]);
    f.user(zo);
    // (A || B) || (!A || C): the whole expression is true
    assert_eq!(f.apply(&mut RuleBooleanDedup::new("analysis"), z), 1);
    assert_eq!(f.code(z), CpuiCopy);
    let ins = f.ins(z);
    assert_eq!((ins.len(), f.size(ins[0]), f.val(ins[0])), (1, 1, 1));
}

#[test]
fn boolean_dedup_complement_in_and_of_ands_is_false() {
    let t = toy();
    let mut f = fx(&t);
    let (a_, b, c) = (f.boolv(), f.boolv(), f.boolv());
    let (_, na) = f.op(CpuiBoolNegate, 1, &[a_]);
    let (_, x) = f.op(CpuiBoolAnd, 1, &[a_, b]);
    let (_, y) = f.op(CpuiBoolAnd, 1, &[na, c]);
    let (z, zo) = f.op(CpuiBoolAnd, 1, &[x, y]);
    f.user(zo);
    assert_eq!(f.apply(&mut RuleBooleanDedup::new("analysis"), z), 1);
    assert_eq!(f.code(z), CpuiCopy);
    let ins = f.ins(z);
    assert_eq!((ins.len(), f.val(ins[0])), (1, 0));
}

#[test]
fn boolean_dedup_ignores_clauses_with_nothing_in_common() {
    let t = toy();
    let mut f = fx(&t);
    let (a_, b, c, e) = (f.boolv(), f.boolv(), f.boolv(), f.boolv());
    let (_, x) = f.op(CpuiBoolAnd, 1, &[a_, b]);
    let (_, y) = f.op(CpuiBoolAnd, 1, &[c, e]);
    let (z, zo) = f.op(CpuiBoolOr, 1, &[x, y]);
    f.user(zo);
    let before = f.snapshot(z);
    assert_eq!(f.apply(&mut RuleBooleanDedup::new("analysis"), z), 0);
    assert_eq!(f.snapshot(z), before);
}

// ================================================================================================
// RuleBooleanNegate
// ================================================================================================

#[test]
fn boolean_negate_turns_comparisons_with_false_and_true_into_not_and_copy() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let zero = f.c(1, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[b, zero]);
    let one = f.c(1, 1);
    let (ne, _) = f.op(CpuiIntNotequal, 1, &[b, one]);
    let zero2 = f.c(1, 0);
    let (ne0, _) = f.op(CpuiIntNotequal, 1, &[b, zero2]);
    let mut r = RuleBooleanNegate::new("analysis");
    // V == false  =>  !V
    assert_eq!(f.apply(&mut r, eq), 1);
    assert_eq!((f.code(eq), f.ins(eq)), (CpuiBoolNegate, vec![b]));
    // V != true  =>  !V
    assert_eq!(f.apply(&mut r, ne), 1);
    assert_eq!((f.code(ne), f.ins(ne)), (CpuiBoolNegate, vec![b]));
    // V != false  =>  V
    assert_eq!(f.apply(&mut r, ne0), 1);
    assert_eq!((f.code(ne0), f.ins(ne0)), (CpuiCopy, vec![b]));
}

#[test]
fn boolean_negate_needs_a_boolean_and_a_zero_or_one() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let two = f.c(1, 2);
    let (e1, _) = f.op(CpuiIntEqual, 1, &[b, two]);
    let x = f.inp(1);
    let zero = f.c(1, 0);
    let (e2, _) = f.op(CpuiIntEqual, 1, &[x, zero]);
    let mut r = RuleBooleanNegate::new("analysis");
    assert_eq!(f.apply(&mut r, e1), 0);
    assert_eq!(f.apply(&mut r, e2), 0);
    assert_eq!((f.code(e1), f.code(e2)), (CpuiIntEqual, CpuiIntEqual));
}

// ================================================================================================
// RuleBoolZext
// ================================================================================================

/// `zext(b) * -1`, returning `(zext op, zext out, mult op, mult out)`.
fn ext_bool(f: &mut Fx<'_>, b: VarnodeId, coeff: u64) -> (OpId, VarnodeId, OpId, VarnodeId) {
    let (z, zo) = f.op(CpuiIntZext, 4, &[b]);
    let cv = f.c(4, coeff);
    let (m, mo) = f.op(CpuiIntMult, 4, &[zo, cv]);
    (z, zo, m, mo)
}

#[test]
fn bool_zext_negates_through_the_multiply_for_add_one() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let (z, zo, _, mo) = ext_bool(&mut f, b, 0xffff_ffff);
    let one = f.c(4, 1);
    let (add, _) = f.op(CpuiIntAdd, 4, &[mo, one]);
    // (zext(V) * -1) + 1  =>  zext(!V) * -1 (the add becomes a copy)
    assert_eq!(f.apply(&mut RuleBoolZext::new("analysis"), z), 1);
    let neg = f.def(f.ins(z)[0]);
    assert_eq!(f.snapshot(neg), (CpuiBoolNegate, vec![b]));
    assert_eq!((f.code(add), f.ins(add)), (CpuiCopy, vec![zo]));
}

#[test]
fn bool_zext_rewrites_the_comparison_with_minus_one() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let (z, _, _, mo) = ext_bool(&mut f, b, 0xffff_ffff);
    let m1 = f.c(4, 0xffff_ffff);
    let (cmp, _) = f.op(CpuiIntEqual, 1, &[mo, m1]);
    assert_eq!(f.apply(&mut RuleBoolZext::new("analysis"), z), 1);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], b);
    assert_eq!((f.size(ins[1]), f.val(ins[1])), (1, 1));
}

#[test]
fn bool_zext_combines_two_extended_booleans_in_a_logical_op() {
    let t = toy();
    let mut f = fx(&t);
    let (b1, b2) = (f.boolv(), f.boolv());
    let (z1, _, _, m1o) = ext_bool(&mut f, b1, 0xffff_ffff);
    let (_, _, _, m2o) = ext_bool(&mut f, b2, 0xffff_ffff);
    let (and, _) = f.op(CpuiIntAnd, 4, &[m1o, m2o]);
    // (zext(V) * -1) & (zext(W) * -1)  =>  zext(V && W) * -1
    assert_eq!(f.apply(&mut RuleBoolZext::new("analysis"), z1), 1);
    assert_eq!(f.code(and), CpuiIntMult);
    let ins = f.ins(and);
    assert_eq!(f.val(ins[1]), 0xffff_ffff);
    let zext = f.def(ins[0]);
    assert_eq!(f.code(zext), CpuiIntZext);
    let bop = f.def(f.ins(zext)[0]);
    assert_eq!(f.snapshot(bop), (CpuiBoolAnd, vec![b1, b2]));
}

#[test]
fn bool_zext_requires_the_minus_one_coefficient() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let (z, _, _, mo) = ext_bool(&mut f, b, 3);
    let one = f.c(4, 1);
    let (add, _) = f.op(CpuiIntAdd, 4, &[mo, one]);
    assert_eq!(f.apply(&mut RuleBoolZext::new("analysis"), z), 0);
    assert_eq!(f.code(add), CpuiIntAdd);
}

// ================================================================================================
// RuleLogic2Bool
// ================================================================================================

#[test]
fn logic2bool_converts_logic_of_booleans() {
    let t = toy();
    let mut f = fx(&t);
    let (b1, b2) = (f.boolv(), f.boolv());
    let (and, _) = f.op(CpuiIntAnd, 1, &[b1, b2]);
    let one = f.c(1, 1);
    let (or, _) = f.op(CpuiIntOr, 1, &[b1, one]);
    let (xor, _) = f.op(CpuiIntXor, 1, &[b1, b2]);
    let mut r = RuleLogic2Bool::new("analysis");
    assert_eq!(f.apply(&mut r, and), 1);
    assert_eq!(f.apply(&mut r, or), 1);
    assert_eq!(f.apply(&mut r, xor), 1);
    assert_eq!((f.code(and), f.code(or), f.code(xor)), (CpuiBoolAnd, CpuiBoolOr, CpuiBoolXor));
}

#[test]
fn logic2bool_leaves_non_boolean_operands_alone() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let x = f.inp(1);
    let (e1, _) = f.op(CpuiIntAnd, 1, &[b, x]);
    let five = f.c(1, 5);
    let (e2, _) = f.op(CpuiIntOr, 1, &[b, five]);
    let mut r = RuleLogic2Bool::new("analysis");
    assert_eq!(f.apply(&mut r, e1), 0);
    assert_eq!(f.apply(&mut r, e2), 0);
    assert_eq!((f.code(e1), f.code(e2)), (CpuiIntAnd, CpuiIntOr));
}

// ================================================================================================
// RuleMultiCollapse
// ================================================================================================

#[test]
fn multi_collapse_replaces_a_multiequal_of_one_value() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (m, mo) = f.op(CpuiMultiequal, 4, &[x, x]);
    let (u, _) = f.user(mo);
    assert_eq!(f.apply(&mut RuleMultiCollapse::new("analysis"), m), 1);
    assert!(f.is_dead(m));
    assert_eq!(f.ins(u)[0], x);
}

#[test]
fn multi_collapse_follows_a_nested_multiequal() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (inner, io) = f.op(CpuiMultiequal, 4, &[x, x]);
    let (outer, oo) = f.op(CpuiMultiequal, 4, &[io, x]);
    let (u, _) = f.user(oo);
    assert_eq!(f.apply(&mut RuleMultiCollapse::new("analysis"), outer), 1);
    assert!(f.is_dead(outer));
    assert_eq!(f.ins(u)[0], x);
    assert!(f.is_dead(inner), "every MULTIEQUAL of the skip list is collapsed");
}

#[test]
fn multi_collapse_by_functional_equality_reuses_a_copy() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, t1) = f.op(CpuiIntAdd, 4, &[x, y]);
    let (_, t2) = f.op(CpuiIntAdd, 4, &[x, y]);
    let (m, mo) = f.op(CpuiMultiequal, 4, &[t1, t2]);
    let (u, _) = f.user(mo);
    assert_eq!(f.apply(&mut RuleMultiCollapse::new("analysis"), m), 1);
    // the reader now uses an INT_ADD of x and y
    let src = f.def(f.ins(u)[0]);
    assert_eq!(f.snapshot(src), (CpuiIntAdd, vec![x, y]));
}

#[test]
fn multi_collapse_rejects_different_values_and_clears_its_marks() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (m, mo) = f.op(CpuiMultiequal, 4, &[x, y]);
    f.user(mo);
    assert_eq!(f.apply(&mut RuleMultiCollapse::new("analysis"), m), 0);
    assert!(!f.is_dead(m));
    assert!(!f.fd.graph.ir.vbank[mo].is_mark());
}

// ================================================================================================
// RuleSborrow, RuleScarry
// ================================================================================================

#[test]
fn sborrow_of_zero_is_false() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let zero = f.c(4, 0);
    let (op, _) = f.op(CpuiIntSborrow, 1, &[x, zero]);
    assert_eq!(f.apply(&mut RuleSborrow::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 1, 0));
}

#[test]
fn sborrow_with_a_subtraction_sign_test_is_a_signed_less_than() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, s) = f.op(CpuiIntSborrow, 1, &[x, y]);
    let m1 = f.c(4, 0xffff_ffff);
    let (_, ny) = f.op(CpuiIntMult, 4, &[y, m1]);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[x, ny]);
    let zero = f.c(4, 0);
    let (_, neg) = f.op(CpuiIntSless, 1, &[sum, zero]);
    let (cmp, _) = f.op(CpuiIntNotequal, 1, &[s, neg]);
    let sb = f.def(s);
    // sborrow(V,W) != (V + (W * -1) s< 0)  =>  V s< W
    assert_eq!(f.apply(&mut RuleSborrow::new("analysis"), sb), 1);
    assert_eq!((f.code(cmp), f.ins(cmp)), (CpuiIntSless, vec![x, y]));
}

#[test]
fn sborrow_with_an_unrelated_comparison_does_nothing() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y, z) = (f.inp(4), f.inp(4), f.inp(4));
    let (sb, s) = f.op(CpuiIntSborrow, 1, &[x, y]);
    let zero = f.c(4, 0);
    let (_, neg) = f.op(CpuiIntSless, 1, &[z, zero]);
    let (cmp, _) = f.op(CpuiIntNotequal, 1, &[s, neg]);
    assert_eq!(f.apply(&mut RuleSborrow::new("analysis"), sb), 0);
    assert_eq!(f.code(cmp), CpuiIntNotequal);
}

#[test]
fn scarry_with_a_constant_is_a_signed_comparison_with_the_negated_constant() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let five = f.c(4, 5);
    let (sc, s) = f.op(CpuiIntScarry, 1, &[v, five]);
    let five2 = f.c(4, 5);
    let (_, sum) = f.op(CpuiIntAdd, 4, &[v, five2]);
    let zero = f.c(4, 0);
    let (_, neg) = f.op(CpuiIntSless, 1, &[sum, zero]);
    let (cmp, _) = f.op(CpuiIntNotequal, 1, &[s, neg]);
    // scarry(V,#W) != (V + #W s< 0)  =>  V s< -#W
    assert_eq!(f.apply(&mut RuleScarry::new("analysis"), sc), 1);
    assert_eq!(f.code(cmp), CpuiIntSless);
    let ins = f.ins(cmp);
    assert_eq!(ins[0], v);
    assert_eq!((f.size(ins[1]), f.val(ins[1])), (4, 0xffff_fffb));
}

#[test]
fn scarry_of_zero_is_false_and_two_variables_do_nothing() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let zero = f.c(4, 0);
    let (sc0, _) = f.op(CpuiIntScarry, 1, &[x, zero]);
    let (sc, _) = f.op(CpuiIntScarry, 1, &[x, y]);
    let mut r = RuleScarry::new("analysis");
    assert_eq!(f.apply(&mut r, sc0), 1);
    assert_eq!(f.code(sc0), CpuiCopy);
    assert_eq!(f.apply(&mut r, sc), 0);
    assert_eq!(f.code(sc), CpuiIntScarry);
}

// ================================================================================================
// RuleTrivialShift, RuleSignShift, RuleTestSign
// ================================================================================================

#[test]
fn trivial_shift_removes_zero_and_overlong_shifts() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let zero = f.c(4, 0);
    let (s0, _) = f.op(CpuiIntLeft, 4, &[x, zero]);
    let big = f.c(4, 32);
    let (s1, _) = f.op(CpuiIntRight, 4, &[x, big]);
    let mut r = RuleTrivialShift::new("analysis");
    assert_eq!(f.apply(&mut r, s0), 1);
    assert_eq!((f.code(s0), f.ins(s0)), (CpuiCopy, vec![x]));
    assert_eq!(f.apply(&mut r, s1), 1);
    let ins = f.ins(s1);
    assert_eq!((f.code(s1), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 4, 0));
}

#[test]
fn trivial_shift_keeps_real_shifts_and_cannot_predict_the_sign_bit() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let eight = f.c(4, 8);
    let (s0, _) = f.op(CpuiIntLeft, 4, &[x, eight]);
    let big = f.c(4, 40);
    let (s1, _) = f.op(CpuiIntSright, 4, &[x, big]);
    let mut r = RuleTrivialShift::new("analysis");
    assert_eq!(f.apply(&mut r, s0), 0);
    assert_eq!(f.apply(&mut r, s1), 0);
}

#[test]
fn sign_shift_becomes_arithmetic_shift_times_minus_one() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let c31 = f.c(4, 31);
    let (sh, sho) = f.op(CpuiIntRight, 4, &[x, c31]);
    f.op(CpuiIntAdd, 4, &[sho, y]);
    // V >> 0x1f   =>  (V s>> 0x1f) * -1
    assert_eq!(f.apply(&mut RuleSignShift::new("analysis"), sh), 1);
    assert_eq!(f.code(sh), CpuiIntMult);
    let ins = f.ins(sh);
    assert_eq!(f.val(ins[1]), 0xffff_ffff);
    let s = f.def(ins[0]);
    assert_eq!(f.code(s), CpuiIntSright);
    assert_eq!(f.ins(s)[0], x);
    assert_eq!(f.val(f.ins(s)[1]), 31);
}

#[test]
fn sign_shift_needs_arithmetic_use_and_the_sign_bit() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let c31 = f.c(4, 31);
    let (sh, sho) = f.op(CpuiIntRight, 4, &[x, c31]);
    f.op(CpuiIntAnd, 4, &[sho, y]); // not arithmetic
    let c8 = f.c(4, 8);
    let (sh2, sho2) = f.op(CpuiIntRight, 4, &[x, c8]);
    f.op(CpuiIntAdd, 4, &[sho2, y]);
    let mut r = RuleSignShift::new("analysis");
    assert_eq!(f.apply(&mut r, sh), 0);
    assert_eq!(f.apply(&mut r, sh2), 0);
}

#[test]
fn test_sign_turns_sign_bit_comparisons_into_signed_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c31 = f.c(4, 31);
    let (sh, sho) = f.op(CpuiIntSright, 4, &[x, c31]);
    let zero = f.c(4, 0);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sho, zero]);
    let zero2 = f.c(4, 0);
    let (ne, _) = f.op(CpuiIntNotequal, 1, &[sho, zero2]);
    assert_eq!(f.apply(&mut RuleTestSign::new("analysis"), sh), 1);
    // (V s>> 0x1f) == 0   =>  0 s<= V
    assert_eq!(f.code(eq), CpuiIntSlessequal);
    let ins = f.ins(eq);
    assert_eq!((f.val(ins[0]), ins[1]), (0, x));
    // (V s>> 0x1f) != 0   =>  V s< 0
    assert_eq!(f.code(ne), CpuiIntSless);
    let ins = f.ins(ne);
    assert_eq!((ins[0], f.val(ins[1])), (x, 0));
}

#[test]
fn test_sign_ignores_other_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c31 = f.c(4, 31);
    let (sh, sho) = f.op(CpuiIntSright, 4, &[x, c31]);
    let five = f.c(4, 5);
    let (eq, _) = f.op(CpuiIntEqual, 1, &[sho, five]);
    assert_eq!(f.apply(&mut RuleTestSign::new("analysis"), sh), 0);
    assert_eq!(f.code(eq), CpuiIntEqual);
}

// ================================================================================================
// RuleIdentityEl, RuleShift2Mult
// ================================================================================================

#[test]
fn identity_element_collapses_to_copy() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let zero = f.c(4, 0);
    let (add, _) = f.op(CpuiIntAdd, 4, &[x, zero]);
    let one = f.c(4, 1);
    let (mul1, _) = f.op(CpuiIntMult, 4, &[x, one]);
    let zero2 = f.c(4, 0);
    let (mul0, _) = f.op(CpuiIntMult, 4, &[x, zero2]);
    let mut r = RuleIdentityEl::new("analysis");
    assert_eq!(f.apply(&mut r, add), 1);
    assert_eq!((f.code(add), f.ins(add)), (CpuiCopy, vec![x]));
    assert_eq!(f.apply(&mut r, mul1), 1);
    assert_eq!((f.code(mul1), f.ins(mul1)), (CpuiCopy, vec![x]));
    assert_eq!(f.apply(&mut r, mul0), 1);
    let ins = f.ins(mul0);
    assert_eq!((f.code(mul0), ins.len(), f.val(ins[0])), (CpuiCopy, 1, 0));
}

#[test]
fn identity_element_ignores_other_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let five = f.c(4, 5);
    let (add, _) = f.op(CpuiIntAdd, 4, &[x, five]);
    let two = f.c(4, 2);
    let (mul, _) = f.op(CpuiIntMult, 4, &[x, two]);
    let mut r = RuleIdentityEl::new("analysis");
    assert_eq!(f.apply(&mut r, add), 0);
    assert_eq!(f.apply(&mut r, mul), 0);
}

#[test]
fn shift2mult_converts_shifts_used_in_arithmetic() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let two = f.c(4, 2);
    let (sh, sho) = f.op(CpuiIntLeft, 4, &[x, two]);
    f.op(CpuiIntAdd, 4, &[sho, y]);
    assert_eq!(f.apply(&mut RuleShift2Mult::new("analysis"), sh), 1);
    assert_eq!(f.code(sh), CpuiIntMult);
    assert_eq!(f.val(f.ins(sh)[1]), 4);
}

#[test]
fn shift2mult_leaves_big_shifts_and_non_arithmetic_uses() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let big = f.c(4, 40);
    let (sh, sho) = f.op(CpuiIntLeft, 4, &[x, big]);
    f.op(CpuiIntAdd, 4, &[sho, y]);
    let two = f.c(4, 2);
    let (sh2, sho2) = f.op(CpuiIntLeft, 4, &[x, two]);
    f.op(CpuiIntAnd, 4, &[sho2, y]);
    let mut r = RuleShift2Mult::new("analysis");
    assert_eq!(f.apply(&mut r, sh), 0);
    assert_eq!(f.apply(&mut r, sh2), 0);
}

// ================================================================================================
// RuleShiftPiece
// ================================================================================================

#[test]
fn shift_piece_builds_a_concatenation() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(2), f.inp(2));
    let (_, zh) = f.op(CpuiIntZext, 4, &[v]);
    let c16 = f.c(4, 16);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[zh, c16]);
    let (_, zl) = f.op(CpuiIntZext, 4, &[w]);
    let (add, _) = f.op(CpuiIntOr, 4, &[sh, zl]);
    // (zext(V) << 16) | zext(W)  =>  concat(V,W)
    assert_eq!(f.apply(&mut RuleShiftPiece::new("analysis"), add), 1);
    assert_eq!((f.code(add), f.ins(add)), (CpuiPiece, vec![v, w]));
}

#[test]
fn shift_piece_with_a_bigger_extension_zero_extends_the_concatenation() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(1), f.inp(1));
    let (_, zh) = f.op(CpuiIntZext, 4, &[v]);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[zh, c8]);
    let (_, zl) = f.op(CpuiIntZext, 4, &[w]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[sh, zl]);
    assert_eq!(f.apply(&mut RuleShiftPiece::new("analysis"), add), 1);
    assert_eq!(f.code(add), CpuiIntZext);
    let piece = f.def(f.ins(add)[0]);
    assert_eq!(f.snapshot(piece), (CpuiPiece, vec![v, w]));
    assert_eq!(f.size(f.out(piece)), 2);
}

#[test]
fn shift_piece_requires_the_shift_to_equal_the_low_size() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(2), f.inp(2));
    let (_, zh) = f.op(CpuiIntZext, 4, &[v]);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[zh, c8]);
    let (_, zl) = f.op(CpuiIntZext, 4, &[w]);
    let (add, _) = f.op(CpuiIntOr, 4, &[sh, zl]);
    assert_eq!(f.apply(&mut RuleShiftPiece::new("analysis"), add), 0);
    assert_eq!(f.code(add), CpuiIntOr);
}

#[test]
fn shift_piece_also_accepts_a_multiplication_by_a_power_of_two() {
    // Released 12.2: `(zext(V) * 0x10000) | zext(W)` is the same concatenation as with INT_LEFT.
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(2), f.inp(2));
    let (_, zh) = f.op(CpuiIntZext, 4, &[v]);
    let c = f.c(4, 0x10000);
    let (_, sh) = f.op(CpuiIntMult, 4, &[zh, c]);
    let (_, zl) = f.op(CpuiIntZext, 4, &[w]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[zl, sh]);
    assert_eq!(f.apply(&mut RuleShiftPiece::new("analysis"), add), 1);
    assert_eq!((f.code(add), f.ins(add)), (CpuiPiece, vec![v, w]));
    // not a power of two: nothing
    let (u, z) = (f.inp(2), f.inp(2));
    let (_, zh2) = f.op(CpuiIntZext, 4, &[u]);
    let c3 = f.c(4, 0x30000);
    let (_, sh2) = f.op(CpuiIntMult, 4, &[zh2, c3]);
    let (_, zl2) = f.op(CpuiIntZext, 4, &[z]);
    let (add2, _) = f.op(CpuiIntAdd, 4, &[sh2, zl2]);
    assert_eq!(f.apply(&mut RuleShiftPiece::new("analysis"), add2), 0);
}

// ================================================================================================
// RuleCollapseConstants, RulePropagateCopy
// ================================================================================================

#[test]
fn collapse_constants_folds_constant_expressions() {
    let t = toy();
    let mut f = fx(&t);
    let (c3, c4) = (f.c(4, 3), f.c(4, 4));
    let (add, _) = f.op(CpuiIntAdd, 4, &[c3, c4]);
    let (c1, c2) = (f.c(2, 0xff), f.c(2, 1));
    let (sub, _) = f.op(CpuiIntSub, 2, &[c1, c2]);
    let mut r = RuleCollapseConstants::new("analysis");
    assert_eq!(f.apply(&mut r, add), 1);
    let ins = f.ins(add);
    assert_eq!((f.code(add), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 4, 7));
    assert_eq!(f.apply(&mut r, sub), 1);
    assert_eq!((f.code(sub), f.val(f.ins(sub)[0])), (CpuiCopy, 0xfe));
}

#[test]
fn collapse_constants_needs_all_inputs_constant_and_no_nocollapse_mark() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (add, _) = f.op(CpuiIntAdd, 4, &[x, c3]);
    let (c1, c2) = (f.c(4, 1), f.c(4, 2));
    let (add2, _) = f.op(CpuiIntAdd, 4, &[c1, c2]);
    f.fd.op_mark_no_collapse(add2);
    let mut r = RuleCollapseConstants::new("analysis");
    assert_eq!(f.apply(&mut r, add), 0);
    assert_eq!(f.apply(&mut r, add2), 0);
    assert_eq!(f.code(add2), CpuiIntAdd);
}

#[test]
fn propagate_copy_reads_the_copy_input_instead() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cop, co) = f.op(CpuiCopy, 4, &[x]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[y, co]);
    assert_eq!(f.apply(&mut RulePropagateCopy::new("analysis"), cop), 1);
    assert_eq!(f.ins(add), vec![y, x]);
}

#[test]
fn propagate_copy_reaches_every_reader_in_one_application() {
    // The released rule is attached to the COPY and rewrites all the ops that read its output
    // (it used to be attached to every op and rewrote one input of one op at a time).
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cop, co) = f.op(CpuiCopy, 4, &[x]);
    let (add1, _) = f.op(CpuiIntAdd, 4, &[y, co]);
    let (add2, _) = f.op(CpuiIntSub, 4, &[co, y]);
    let (twice, _) = f.op(CpuiIntMult, 4, &[co, co]);
    // an op that reads the output twice is on the list of readers twice, each visit takes one slot
    assert_eq!(f.apply(&mut RulePropagateCopy::new("analysis"), cop), 4);
    assert_eq!(f.ins(add1), vec![y, x]);
    assert_eq!(f.ins(add2), vec![x, y]);
    assert_eq!(f.ins(twice), vec![x, x]);
    assert!(f.fd.graph.ir.vbank[co].descend().is_empty());
}

#[test]
fn propagate_copy_skips_return_copies_constants_into_markers_and_free_inputs() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cop, co) = f.op(CpuiCopy, 4, &[x]);
    let (add, _) = f.op(CpuiIntAdd, 4, &[y, co]);
    f.fd.mark_return_copy(add);
    let mut r = RulePropagateCopy::new("analysis");
    assert_eq!(f.apply(&mut r, cop), 0);
    assert_eq!(f.ins(add), vec![y, co]);
    // a constant is not propagated into a MULTIEQUAL
    let c5 = f.c(4, 5);
    let (ccop, cc) = f.op(CpuiCopy, 4, &[c5]);
    let (m, _) = f.op(CpuiMultiequal, 4, &[cc, y]);
    assert_eq!(f.apply(&mut r, ccop), 0);
    assert_eq!(f.ins(m)[0], cc);
}

// ================================================================================================
// Rule2Comp2Mult, RuleCarryElim, RuleSub2Add
// ================================================================================================

#[test]
fn comp2mult_multiplies_by_minus_one() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (op, _) = f.op(CpuiInt2comp, 4, &[x]);
    let mut r = Rule2Comp2Mult::new("analysis");
    assert_eq!(r.op_list(), vec![CpuiInt2comp]);
    assert_eq!(f.apply(&mut r, op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins[0], f.val(ins[1])), (CpuiIntMult, x, 0xffff_ffff));
}

#[test]
fn carry_elim_with_a_constant_becomes_less_equal() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (op, _) = f.op(CpuiIntCarry, 1, &[x, c5]);
    // carry(V,c)  =>  -c <= V
    assert_eq!(f.apply(&mut RuleCarryElim::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), f.val(ins[0]), ins[1]), (CpuiIntLessequal, 0xffff_fffb, x));
}

#[test]
fn carry_elim_of_zero_is_false_and_two_variables_do_nothing() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let zero = f.c(4, 0);
    let (op0, _) = f.op(CpuiIntCarry, 1, &[x, zero]);
    let (op1, _) = f.op(CpuiIntCarry, 1, &[x, y]);
    let mut r = RuleCarryElim::new("analysis");
    assert_eq!(f.apply(&mut r, op0), 1);
    let ins = f.ins(op0);
    assert_eq!((f.code(op0), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 1, 0));
    assert_eq!(f.apply(&mut r, op1), 0);
}

#[test]
fn sub2add_adds_the_negated_operand() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (op, _) = f.op(CpuiIntSub, 4, &[x, y]);
    let mut r = RuleSub2Add::new("analysis");
    assert_eq!(r.op_list(), vec![CpuiIntSub]);
    assert_eq!(f.apply(&mut r, op), 1);
    assert_eq!(f.code(op), CpuiIntAdd);
    let ins = f.ins(op);
    assert_eq!(ins[0], x);
    let m = f.def(ins[1]);
    let mins = f.ins(m);
    assert_eq!((f.code(m), mins[0], f.val(mins[1])), (CpuiIntMult, y, 0xffff_ffff));
}

// ================================================================================================
// RuleXorCollapse, RuleAddMultCollapse
// ================================================================================================

#[test]
fn xor_collapse_compares_the_operands_directly() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, xo) = f.op(CpuiIntXor, 4, &[x, y]);
    let zero = f.c(4, 0);
    let (cmp, _) = f.op(CpuiIntEqual, 1, &[xo, zero]);
    // (V ^ W) == 0  =>  V == W
    assert_eq!(f.apply(&mut RuleXorCollapse::new("analysis"), cmp), 1);
    assert_eq!(f.ins(cmp), vec![x, y]);
}

#[test]
fn xor_collapse_folds_two_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c5 = f.c(4, 5);
    let (_, xo) = f.op(CpuiIntXor, 4, &[x, c5]);
    let c3 = f.c(4, 3);
    let (cmp, _) = f.op(CpuiIntNotequal, 1, &[xo, c3]);
    // (V ^ c) != d  =>  V != (c^d)
    assert_eq!(f.apply(&mut RuleXorCollapse::new("analysis"), cmp), 1);
    let ins = f.ins(cmp);
    assert_eq!((ins[0], f.val(ins[1])), (x, 6));
}

#[test]
fn xor_collapse_needs_a_single_reader_and_a_zero_for_variable_xors() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, xo) = f.op(CpuiIntXor, 4, &[x, y]);
    let c3 = f.c(4, 3);
    let (cmp, _) = f.op(CpuiIntEqual, 1, &[xo, c3]);
    let mut r = RuleXorCollapse::new("analysis");
    assert_eq!(f.apply(&mut r, cmp), 0); // compared with a non-zero, xor of variables
    let zero = f.c(4, 0);
    let (cmp2, _) = f.op(CpuiIntEqual, 1, &[xo, zero]);
    assert_eq!(f.apply(&mut r, cmp2), 0); // two readers of the xor
}

#[test]
fn add_mult_collapse_folds_nested_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (_, a1) = f.op(CpuiIntAdd, 4, &[x, c3]);
    let c4 = f.c(4, 4);
    let (a2, _) = f.op(CpuiIntAdd, 4, &[a1, c4]);
    let c3b = f.c(4, 3);
    let (_, m1) = f.op(CpuiIntMult, 4, &[x, c3b]);
    let c4b = f.c(4, 4);
    let (m2, _) = f.op(CpuiIntMult, 4, &[m1, c4b]);
    let mut r = RuleAddMultCollapse::new("analysis");
    assert_eq!(f.apply(&mut r, a2), 1);
    let ins = f.ins(a2);
    assert_eq!((ins[0], f.val(ins[1])), (x, 7));
    assert_eq!(f.apply(&mut r, m2), 1);
    let ins = f.ins(m2);
    assert_eq!((ins[0], f.val(ins[1])), (x, 12));
}

#[test]
fn add_mult_collapse_adds_constants_below_a_stack_base() {
    let t = toy();
    let mut f = fx(&t);
    let sp = f.inp(4);
    f.fd.graph.ir.vbank[sp].set_flags(vf::SPACEBASE);
    let other = f.inp(4);
    let c8 = f.c(4, 8);
    let (_, base) = f.op(CpuiIntAdd, 4, &[sp, c8]);
    let (_, inner) = f.op(CpuiIntAdd, 4, &[base, other]);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiIntAdd, 4, &[inner, c4]);
    // ((sp + 8) + other) + 4  =>  (sp + 12) + other
    assert_eq!(f.apply(&mut RuleAddMultCollapse::new("analysis"), op), 1);
    let ins = f.ins(op);
    assert_eq!(ins[1], other);
    let newadd = f.def(ins[0]);
    let nins = f.ins(newadd);
    assert_eq!((f.code(newadd), nins[0], f.val(nins[1])), (CpuiIntAdd, sp, 12));
}

#[test]
fn add_mult_collapse_needs_the_same_operation_below() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c3 = f.c(4, 3);
    let (_, m1) = f.op(CpuiIntMult, 4, &[x, c3]);
    let c4 = f.c(4, 4);
    let (op, _) = f.op(CpuiIntAdd, 4, &[m1, c4]);
    assert_eq!(f.apply(&mut RuleAddMultCollapse::new("analysis"), op), 0);
    let ins = f.ins(op);
    assert_eq!((ins[0], f.val(ins[1])), (m1, 4));
}

// ================================================================================================
// RuleLoadVarnode, RuleStoreVarnode
// ================================================================================================

#[test]
fn load_varnode_at_a_constant_address_is_a_copy() {
    let t = toy();
    let mut f = fx(&t);
    let space = f.c(4, RAM.0 as u64);
    let ptr = f.c(4, 0x2000);
    let (op, out) = f.op(CpuiLoad, 4, &[space, ptr]);
    assert_eq!(f.apply(&mut RuleLoadVarnode::new("stackvars"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins.len()), (CpuiCopy, 1));
    let src = &f.fd.graph.ir.vbank[ins[0]];
    assert_eq!((src.addr(), src.size()), (a(RAM, 0x2000), 4));
    assert_eq!(f.out(op), out);
}

#[test]
fn load_varnode_off_the_stack_pointer_reads_the_stack_space() {
    let t = toy();
    let mut f = fx(&t);
    let sp_addr = a(REG, 0x40); // the register `sp` of the toy machine
    let sp = f.fd.new_varnode(&mut f.w.env(), 4, &sp_addr, None).unwrap();
    let sp = f.fd.set_input_varnode(&mut f.w.env(), sp).unwrap();
    f.fd.graph.ir.vbank[sp].set_flags(vf::SPACEBASE);
    let c10 = f.c(4, 0x10);
    let (_, ptr) = f.op(CpuiIntAdd, 4, &[sp, c10]);
    let space = f.c(4, RAM.0 as u64);
    let (op, _) = f.op(CpuiLoad, 4, &[space, ptr]);
    assert_eq!(f.apply(&mut RuleLoadVarnode::new("stackvars"), op), 1);
    let src = &f.fd.graph.ir.vbank[f.ins(op)[0]];
    assert_eq!((f.code(op), src.addr()), (CpuiCopy, a(STACK, 0x10)));
}

#[test]
fn load_varnode_through_an_unknown_pointer_is_unchanged() {
    let t = toy();
    let mut f = fx(&t);
    let space = f.c(4, RAM.0 as u64);
    let p = f.inp(4);
    let (op, _) = f.op(CpuiLoad, 4, &[space, p]);
    assert_eq!(f.apply(&mut RuleLoadVarnode::new("stackvars"), op), 0);
    assert_eq!(f.code(op), CpuiLoad);
}

#[test]
fn store_varnode_at_a_constant_address_defines_that_storage() {
    let t = toy();
    let mut f = fx(&t);
    let space = f.c(4, RAM.0 as u64);
    let ptr = f.c(4, 0x2000);
    let val = f.inp(4);
    let op = f.op_noout(CpuiStore, &[space, ptr, val]);
    assert_eq!(f.apply(&mut RuleStoreVarnode::new("stackvars"), op), 1);
    assert_eq!((f.code(op), f.ins(op)), (CpuiCopy, vec![val]));
    let out = &f.fd.graph.ir.vbank[f.out(op)];
    assert_eq!((out.addr(), out.size()), (a(RAM, 0x2000), 4));
    assert!(out.is_stack_store());
}

#[test]
fn store_varnode_through_an_unknown_pointer_is_unchanged() {
    let t = toy();
    let mut f = fx(&t);
    let space = f.c(4, RAM.0 as u64);
    let (p, val) = (f.inp(4), f.inp(4));
    let op = f.op_noout(CpuiStore, &[space, p, val]);
    assert_eq!(f.apply(&mut RuleStoreVarnode::new("stackvars"), op), 0);
    assert_eq!(f.code(op), CpuiStore);
}

// ================================================================================================
// RuleSubExtComm, RuleSubCommute
// ================================================================================================

#[test]
fn sub_ext_comm_pushes_the_subpiece_below_the_extension() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntZext, 4, &[v]);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[z, c1]);
    // sub(zext(V),1)  =>  zext(sub(V,1))
    assert_eq!(f.apply(&mut RuleSubExtComm::new("analysis"), sub), 1);
    assert_eq!(f.code(sub), CpuiIntZext);
    let ins = f.ins(sub);
    assert_eq!(ins.len(), 1);
    let newsub = f.def(ins[0]);
    let nins = f.ins(newsub);
    assert_eq!((f.code(newsub), nins[0], f.val(nins[1]), f.size(ins[0])), (CpuiSubpiece, v, 1, 1));
}

#[test]
fn sub_ext_comm_drops_an_extension_that_is_not_hit() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntSext, 4, &[v]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[z, c0]);
    assert_eq!(f.apply(&mut RuleSubExtComm::new("analysis"), sub), 1);
    assert_eq!((f.code(sub), f.ins(sub)), (CpuiCopy, vec![v]));
}

#[test]
fn sub_ext_comm_ignores_other_bases_and_cuts_beyond_the_input() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[x, c1]);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntZext, 4, &[v]);
    let c3 = f.c(4, 3);
    let (sub2, _) = f.op(CpuiSubpiece, 1, &[z, c3]);
    let mut r = RuleSubExtComm::new("analysis");
    assert_eq!(f.apply(&mut r, sub), 0);
    assert_eq!(f.apply(&mut r, sub2), 0);
}

#[test]
fn sub_commute_pushes_the_subpiece_into_a_logic_op() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (and, ao) = f.op(CpuiIntAnd, 4, &[x, y]);
    let c1 = f.c(4, 1);
    let (sub, so) = f.op(CpuiSubpiece, 2, &[ao, c1]);
    let (u, _) = f.user(so);
    // sub(x & y, 1)  =>  sub(x,1) & sub(y,1)
    assert_eq!(f.apply(&mut RuleSubCommute::new("analysis"), sub), 1);
    assert!(f.is_dead(sub));
    assert_eq!((f.code(and), f.out(and), f.size(so)), (CpuiIntAnd, so, 2));
    assert_eq!(f.ins(u)[0], so);
    let ins = f.ins(and);
    let (s0, s1) = (f.def(ins[0]), f.def(ins[1]));
    assert_eq!((f.code(s0), f.ins(s0)[0], f.val(f.ins(s0)[1])), (CpuiSubpiece, x, 1));
    assert_eq!((f.code(s1), f.ins(s1)[0], f.val(f.ins(s1)[1])), (CpuiSubpiece, y, 1));
}

#[test]
fn sub_commute_cancels_extensions_of_a_division_and_keeps_the_subpiece() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(2), f.inp(2));
    let (_, zx) = f.op(CpuiIntZext, 4, &[x]);
    let (_, zy) = f.op(CpuiIntZext, 4, &[y]);
    let (div, dout) = f.op(CpuiIntDiv, 4, &[zx, zy]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 1, &[dout, c0]);
    assert_eq!(f.apply(&mut RuleSubCommute::new("analysis"), sub), 1);
    assert_eq!(f.ins(div), vec![x, y]);
    assert_eq!(f.size(f.out(div)), 2);
    assert_eq!((f.code(sub), f.ins(sub)[0]), (CpuiSubpiece, f.out(div)));
}

#[test]
fn sub_commute_only_commutes_a_low_subpiece_with_add_and_needs_one_reader() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, ao) = f.op(CpuiIntAdd, 4, &[x, y]);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[ao, c1]);
    let (_, so2) = f.op(CpuiIntSub, 4, &[x, y]);
    let c0 = f.c(4, 0);
    let (sub2, _) = f.op(CpuiSubpiece, 2, &[so2, c0]);
    let (_, mo) = f.op(CpuiIntXor, 4, &[x, y]);
    let c0b = f.c(4, 0);
    let (sub3, _) = f.op(CpuiSubpiece, 2, &[mo, c0b]);
    f.user(mo); // a second reader of the xor
    let mut r = RuleSubCommute::new("analysis");
    assert_eq!(f.apply(&mut r, sub), 0);
    assert_eq!(f.apply(&mut r, sub2), 0);
    assert_eq!(f.apply(&mut r, sub3), 0);
}

// ================================================================================================
// RuleConcatCommute, RuleConcatZext, RuleZextCommute, RuleZextShiftZext
// ================================================================================================

#[test]
fn concat_commute_hoists_a_logic_constant_above_the_concatenation() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(2), f.inp(2));
    let c = f.c(2, 0x00ff);
    let (_, oo) = f.op(CpuiIntOr, 2, &[hi, c]);
    let (p, _) = f.op(CpuiPiece, 4, &[oo, lo]);
    // concat(V | c, W)  =>  concat(V,W) | (c << 16)
    assert_eq!(f.apply(&mut RuleConcatCommute::new("analysis"), p), 1);
    assert_eq!(f.code(p), CpuiIntOr);
    let ins = f.ins(p);
    assert_eq!(f.val(ins[1]), 0x00ff_0000);
    let newp = f.def(ins[0]);
    assert_eq!(f.snapshot(newp), (CpuiPiece, vec![hi, lo]));
}

#[test]
fn concat_commute_extends_an_and_mask_with_ones() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo) = (f.inp(2), f.inp(2));
    let c = f.c(2, 0x0ff0);
    let (_, ao) = f.op(CpuiIntAnd, 2, &[lo, c]);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, ao]);
    // concat(V, W & c)  =>  concat(V,W) & (c | 0xffff0000)
    assert_eq!(f.apply(&mut RuleConcatCommute::new("analysis"), p), 1);
    assert_eq!((f.code(p), f.val(f.ins(p)[1])), (CpuiIntAnd, 0xffff_0ff0));
}

#[test]
fn concat_commute_needs_a_constant_logic_operand() {
    let t = toy();
    let mut f = fx(&t);
    let (hi, lo, w) = (f.inp(2), f.inp(2), f.inp(2));
    let (_, oo) = f.op(CpuiIntOr, 2, &[hi, w]);
    let (p, _) = f.op(CpuiPiece, 4, &[oo, lo]);
    let (p2, _) = f.op(CpuiPiece, 4, &[hi, lo]);
    let mut r = RuleConcatCommute::new("analysis");
    assert_eq!(f.apply(&mut r, p), 0);
    assert_eq!(f.apply(&mut r, p2), 0);
}

#[test]
fn concat_zext_moves_the_extension_outside() {
    let t = toy();
    let mut f = fx(&t);
    let (h, lo) = (f.inp(1), f.inp(2));
    let (_, z) = f.op(CpuiIntZext, 2, &[h]);
    let (p, _) = f.op(CpuiPiece, 4, &[z, lo]);
    // concat(zext(V),W)  =>  zext(concat(V,W))
    assert_eq!(f.apply(&mut RuleConcatZext::new("analysis"), p), 1);
    assert_eq!(f.code(p), CpuiIntZext);
    let ins = f.ins(p);
    assert_eq!(ins.len(), 1);
    let newp = f.def(ins[0]);
    assert_eq!((f.snapshot(newp), f.size(ins[0])), ((CpuiPiece, vec![h, lo]), 3));
}

#[test]
fn concat_zext_needs_a_zext_high_piece() {
    let t = toy();
    let mut f = fx(&t);
    let (h, lo) = (f.inp(2), f.inp(2));
    let (p, _) = f.op(CpuiPiece, 4, &[h, lo]);
    assert_eq!(f.apply(&mut RuleConcatZext::new("analysis"), p), 0);
    assert_eq!(f.code(p), CpuiPiece);
}

#[test]
fn zext_commute_shifts_before_extending() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntZext, 4, &[v]);
    let c8 = f.c(4, 8);
    let (r, _) = f.op(CpuiIntRight, 4, &[z, c8]);
    // zext(V) >> 8  =>  zext(V >> 8)
    assert_eq!(f.apply(&mut RuleZextCommute::new("analysis"), r), 1);
    assert_eq!(f.code(r), CpuiIntZext);
    let ins = f.ins(r);
    assert_eq!(ins.len(), 1);
    let sh = f.def(ins[0]);
    let sins = f.ins(sh);
    assert_eq!((f.code(sh), sins[0], f.val(sins[1]), f.size(ins[0])), (CpuiIntRight, v, 8, 2));
}

#[test]
fn zext_commute_needs_an_extension() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let c8 = f.c(4, 8);
    let (r, _) = f.op(CpuiIntRight, 4, &[x, c8]);
    assert_eq!(f.apply(&mut RuleZextCommute::new("analysis"), r), 0);
}

#[test]
fn zext_shift_zext_collapses_double_extension() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z1) = f.op(CpuiIntZext, 4, &[v]);
    let (z2, _) = f.op(CpuiIntZext, 8, &[z1]);
    assert_eq!(f.apply(&mut RuleZextShiftZext::new("analysis"), z2), 1);
    assert_eq!(f.ins(z2), vec![v]);
}

#[test]
fn zext_shift_zext_collapses_a_double_extension_of_a_constant() {
    // Released 12.2: a constant is not a free varnode that cannot be propagated
    let t = toy();
    let mut f = fx(&t);
    let c = f.c(2, 7);
    let (_, z1) = f.op(CpuiIntZext, 4, &[c]);
    let (z2, _) = f.op(CpuiIntZext, 8, &[z1]);
    assert_eq!(f.apply(&mut RuleZextShiftZext::new("analysis"), z2), 1);
    let ins = f.ins(z2);
    assert_eq!((ins.len(), f.size(ins[0]), f.val(ins[0])), (1, 2, 7), "a constant already read is copied");
}

#[test]
fn zext_shift_zext_moves_the_shift_outside() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z1) = f.op(CpuiIntZext, 4, &[v]);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[z1, c8]);
    let (z2, _) = f.op(CpuiIntZext, 8, &[sh]);
    // zext( zext(V) << 8 )  =>  zext(V) << 8
    assert_eq!(f.apply(&mut RuleZextShiftZext::new("analysis"), z2), 1);
    assert_eq!(f.code(z2), CpuiIntLeft);
    let ins = f.ins(z2);
    assert_eq!(f.val(ins[1]), 8);
    let zz = f.def(ins[0]);
    assert_eq!((f.code(zz), f.ins(zz), f.size(ins[0])), (CpuiIntZext, vec![v], 8));
}

#[test]
fn zext_shift_zext_keeps_a_shift_that_loses_bits() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z1) = f.op(CpuiIntZext, 4, &[v]);
    let c24 = f.c(4, 24);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[z1, c24]);
    let (z2, _) = f.op(CpuiIntZext, 8, &[sh]);
    assert_eq!(f.apply(&mut RuleZextShiftZext::new("analysis"), z2), 0);
    assert_eq!(f.code(z2), CpuiIntZext);
}

// ================================================================================================
// RuleShiftAnd
// ================================================================================================

#[test]
fn shift_and_drops_a_mask_that_the_shift_discards() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    f.fd.graph.ir.vbank[x].set_nz_mask(0xffff_ffff); // what the non-zero mask action computes
    let mask = f.c(4, 0xffff_ff00);
    let (_, ao) = f.op(CpuiIntAnd, 4, &[x, mask]);
    let c8 = f.c(4, 8);
    let (sh, _) = f.op(CpuiIntRight, 4, &[ao, c8]);
    // (V & 0xffffff00) >> 8  =>  V >> 8
    assert_eq!(f.apply(&mut RuleShiftAnd::new("analysis"), sh), 1);
    assert_eq!(f.ins(sh)[0], x);
}

#[test]
fn shift_and_treats_a_power_of_two_multiply_as_a_left_shift() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let mask = f.c(4, 0x00ff_ffff);
    let (_, ao) = f.op(CpuiIntAnd, 4, &[x, mask]);
    let c256 = f.c(4, 256);
    let (m, _) = f.op(CpuiIntMult, 4, &[ao, c256]);
    assert_eq!(f.apply(&mut RuleShiftAnd::new("analysis"), m), 1);
    assert_eq!(f.ins(m)[0], x);
}

#[test]
fn shift_and_keeps_a_mask_that_still_matters() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let mask = f.c(4, 0xffff);
    let (_, ao) = f.op(CpuiIntAnd, 4, &[x, mask]);
    let c8 = f.c(4, 8);
    let (sh, _) = f.op(CpuiIntRight, 4, &[ao, c8]);
    let c3 = f.c(4, 3); // not a power of two
    let (m, _) = f.op(CpuiIntMult, 4, &[ao, c3]);
    let mut r = RuleShiftAnd::new("analysis");
    assert_eq!(f.apply(&mut r, sh), 0);
    assert_eq!(f.apply(&mut r, m), 0);
}

// ================================================================================================
// RuleConcatZero, RuleConcatLeftShift
// ================================================================================================

#[test]
fn concat_zero_is_a_shifted_extension() {
    let t = toy();
    let mut f = fx(&t);
    let hi = f.inp(2);
    let zero = f.c(2, 0);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, zero]);
    assert_eq!(f.apply(&mut RuleConcatZero::new("analysis"), p), 1);
    assert_eq!(f.code(p), CpuiIntLeft);
    let ins = f.ins(p);
    assert_eq!(f.val(ins[1]), 16);
    let z = f.def(ins[0]);
    assert_eq!((f.snapshot(z), f.size(ins[0])), ((CpuiIntZext, vec![hi]), 4));
}

#[test]
fn concat_zero_needs_a_zero_low_piece() {
    let t = toy();
    let mut f = fx(&t);
    let hi = f.inp(2);
    let one = f.c(2, 1);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, one]);
    assert_eq!(f.apply(&mut RuleConcatZero::new("analysis"), p), 0);
}

#[test]
fn concat_zero_declines_a_high_piece_that_is_zero_too() {
    // Released 12.2: concat(#0,#0) is a constant for the collapse of constants, not a shift
    let t = toy();
    let mut f = fx(&t);
    let hi = f.c(2, 0);
    let zero = f.c(2, 0);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, zero]);
    assert_eq!(f.apply(&mut RuleConcatZero::new("analysis"), p), 0);
    assert_eq!(f.code(p), CpuiPiece);
}

#[test]
fn concat_left_shift_merges_the_shifted_extension() {
    let t = toy();
    let mut f = fx(&t);
    let (v, b) = (f.inp(2), f.inp(1));
    let (_, z) = f.op(CpuiIntZext, 2, &[b]);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 2, &[z, c8]);
    let (p, _) = f.op(CpuiPiece, 4, &[v, sh]);
    // concat(V, zext(W) << 8)  =>  concat( concat(V,W), 0)
    assert_eq!(f.apply(&mut RuleConcatLeftShift::new("analysis"), p), 1);
    assert_eq!(f.code(p), CpuiPiece);
    let ins = f.ins(p);
    let inner = f.def(ins[0]);
    assert_eq!((f.snapshot(inner), f.size(ins[0])), ((CpuiPiece, vec![v, b]), 3));
    assert_eq!((f.size(ins[1]), f.val(ins[1])), (1, 0));
}

#[test]
fn concat_left_shift_needs_the_shift_to_reach_the_top_byte() {
    let t = toy();
    let mut f = fx(&t);
    let (v, b) = (f.inp(2), f.inp(1));
    let (_, z) = f.op(CpuiIntZext, 2, &[b]);
    let c0 = f.c(4, 0);
    let (_, sh) = f.op(CpuiIntLeft, 2, &[z, c0]);
    let (p, _) = f.op(CpuiPiece, 4, &[v, sh]);
    assert_eq!(f.apply(&mut RuleConcatLeftShift::new("analysis"), p), 0);
}

// ================================================================================================
// RuleSubZext, RuleSubCancel, RuleShiftSub
// ================================================================================================

#[test]
fn sub_zext_masks_instead_of_truncating_and_extending() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c0 = f.c(4, 0);
    let (_, s) = f.op(CpuiSubpiece, 2, &[v, c0]);
    let (z, _) = f.op(CpuiIntZext, 4, &[s]);
    // zext( sub( V, 0) )  =>  V & mask
    assert_eq!(f.apply(&mut RuleSubZext::new("analysis"), z), 1);
    assert_eq!(f.code(z), CpuiIntAnd);
    let ins = f.ins(z);
    assert_eq!((ins[0], f.val(ins[1])), (v, 0xffff));
}

#[test]
fn sub_zext_with_an_offset_shifts_first() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c1 = f.c(4, 1);
    let (sub, s) = f.op(CpuiSubpiece, 2, &[v, c1]);
    let (z, _) = f.op(CpuiIntZext, 4, &[s]);
    // zext( sub( V, 1) )  =>  (V >> 8) & mask
    assert_eq!(f.apply(&mut RuleSubZext::new("analysis"), z), 1);
    assert_eq!(f.code(sub), CpuiIntRight);
    let sins = f.ins(sub);
    assert_eq!((sins[0], f.val(sins[1])), (v, 8));
    assert_eq!(f.code(z), CpuiIntAnd);
    let ins = f.ins(z);
    assert_eq!((ins[0], f.val(ins[1])), (f.out(sub), 0xffff));
}

#[test]
fn sub_zext_with_a_shift_folds_the_shift_amounts() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c1 = f.c(4, 1);
    let (_, s) = f.op(CpuiSubpiece, 2, &[v, c1]);
    let c4 = f.c(4, 4);
    let (shift, sh) = f.op(CpuiIntRight, 2, &[s, c4]);
    let (z, _) = f.op(CpuiIntZext, 4, &[sh]);
    // zext( sub( V, 1) >> 4 )  =>  (V >> 12) & 0x0fff
    assert_eq!(f.apply(&mut RuleSubZext::new("analysis"), z), 1);
    let sins = f.ins(shift);
    assert_eq!((sins[0], f.val(sins[1])), (v, 12));
    assert_eq!(f.code(z), CpuiIntAnd);
    assert_eq!(f.val(f.ins(z)[1]), 0x0fff);
}

#[test]
fn sub_zext_needs_the_same_size_after_extension() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c0 = f.c(4, 0);
    let (_, s) = f.op(CpuiSubpiece, 2, &[v, c0]);
    let (z, _) = f.op(CpuiIntZext, 8, &[s]);
    assert_eq!(f.apply(&mut RuleSubZext::new("analysis"), z), 0);
    assert_eq!(f.code(z), CpuiIntZext);
}

#[test]
fn sub_cancel_removes_a_matching_extension() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntZext, 4, &[v]);
    let c0 = f.c(4, 0);
    let (full, _) = f.op(CpuiSubpiece, 2, &[z, c0]);
    let c0b = f.c(4, 0);
    let (part, _) = f.op(CpuiSubpiece, 1, &[z, c0b]);
    let c2 = f.c(4, 2);
    let (high, _) = f.op(CpuiSubpiece, 2, &[z, c2]);
    let mut r = RuleSubCancel::new("analysis");
    // sub(zext(V),0)  =>  V
    assert_eq!(f.apply(&mut r, full), 1);
    assert_eq!((f.code(full), f.ins(full)), (CpuiCopy, vec![v]));
    // sub(zext(V),0)  =>  sub(V,0)
    assert_eq!(f.apply(&mut r, part), 1);
    let pins = f.ins(part);
    assert_eq!((f.code(part), pins[0], f.val(pins[1])), (CpuiSubpiece, v, 0));
    // sub(zext(V),2)  =>  0
    assert_eq!(f.apply(&mut r, high), 1);
    let hins = f.ins(high);
    assert_eq!((f.code(high), hins.len(), f.size(hins[0]), f.val(hins[0])), (CpuiCopy, 1, 2, 0));
}

#[test]
fn sub_cancel_skips_an_and_with_a_mask_into_the_subpiece() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let mask = f.c(4, 0xffff);
    let (_, ao) = f.op(CpuiIntAnd, 4, &[x, mask]);
    let c0 = f.c(4, 0);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[ao, c0]);
    // sub(V & 0xffff, 0)  =>  sub(V, 0)
    assert_eq!(f.apply(&mut RuleSubCancel::new("analysis"), sub), 1);
    assert_eq!(f.ins(sub)[0], x);
}

#[test]
fn sub_cancel_ignores_a_sign_extension_cut_and_other_bases() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(2);
    let (_, z) = f.op(CpuiIntSext, 4, &[v]);
    let c2 = f.c(4, 2);
    let (high, _) = f.op(CpuiSubpiece, 2, &[z, c2]);
    let x = f.inp(4);
    let c0 = f.c(4, 0);
    let (plain, _) = f.op(CpuiSubpiece, 2, &[x, c0]);
    let mut r = RuleSubCancel::new("analysis");
    assert_eq!(f.apply(&mut r, high), 0);
    assert_eq!(f.apply(&mut r, plain), 0);
}

#[test]
fn shift_sub_reduces_the_truncation_offset() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c8 = f.c(4, 8);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[v, c8]);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[sh, c1]);
    // sub( V << 8, 1)  =>  sub(V, 0)
    assert_eq!(f.apply(&mut RuleShiftSub::new("analysis"), sub), 1);
    let ins = f.ins(sub);
    assert_eq!((ins[0], f.val(ins[1])), (v, 0));
}

#[test]
fn shift_sub_needs_a_whole_byte_shift_and_a_natural_truncation() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c4 = f.c(4, 4);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[v, c4]);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[sh, c1]);
    let c16 = f.c(4, 16);
    let (_, sh2) = f.op(CpuiIntLeft, 4, &[v, c16]);
    let c0 = f.c(4, 0);
    let (sub2, _) = f.op(CpuiSubpiece, 2, &[sh2, c0]);
    let mut r = RuleShiftSub::new("analysis");
    assert_eq!(f.apply(&mut r, sub), 0);
    assert_eq!(f.apply(&mut r, sub2), 0); // c - 2 < 0
}

// ================================================================================================
// RuleHumptyDumpty, RuleDumptyHump, RuleHumptyOr
// ================================================================================================

#[test]
fn humpty_dumpty_rejoins_the_whole() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c2 = f.c(4, 2);
    let (_, hi) = f.op(CpuiSubpiece, 2, &[v, c2]);
    let c0 = f.c(4, 0);
    let (_, lo) = f.op(CpuiSubpiece, 2, &[v, c0]);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, lo]);
    assert_eq!(f.apply(&mut RuleHumptyDumpty::new("analysis"), p), 1);
    assert_eq!((f.code(p), f.ins(p)), (CpuiCopy, vec![v]));
}

#[test]
fn humpty_dumpty_rejoins_a_larger_part() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(8);
    let c3 = f.c(4, 3);
    let (_, hi) = f.op(CpuiSubpiece, 2, &[v, c3]);
    let c1 = f.c(4, 1);
    let (_, lo) = f.op(CpuiSubpiece, 2, &[v, c1]);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, lo]);
    // concat( sub(V,3), sub(V,1) )  =>  sub(V,1)
    assert_eq!(f.apply(&mut RuleHumptyDumpty::new("analysis"), p), 1);
    assert_eq!(f.code(p), CpuiSubpiece);
    let ins = f.ins(p);
    assert_eq!((ins[0], f.val(ins[1])), (v, 1));
}

#[test]
fn humpty_dumpty_needs_pieces_of_one_value_that_line_up() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(4), f.inp(4));
    let c2 = f.c(4, 2);
    let (_, hi) = f.op(CpuiSubpiece, 2, &[v, c2]);
    let c0 = f.c(4, 0);
    let (_, lo) = f.op(CpuiSubpiece, 2, &[w, c0]);
    let (p, _) = f.op(CpuiPiece, 4, &[hi, lo]);
    let c1 = f.c(4, 1);
    let (_, lo2) = f.op(CpuiSubpiece, 2, &[v, c1]);
    let (p2, _) = f.op(CpuiPiece, 4, &[hi, lo2]);
    let mut r = RuleHumptyDumpty::new("analysis");
    assert_eq!(f.apply(&mut r, p), 0);
    assert_eq!(f.apply(&mut r, p2), 0);
}

#[test]
fn dumpty_hump_picks_the_piece_the_subpiece_cuts_out() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(2), f.inp(2));
    let (_, p) = f.op(CpuiPiece, 4, &[v, w]);
    let c0 = f.c(4, 0);
    let (low, _) = f.op(CpuiSubpiece, 2, &[p, c0]);
    let c2 = f.c(4, 2);
    let (high, _) = f.op(CpuiSubpiece, 2, &[p, c2]);
    let c1 = f.c(4, 1);
    let (part, _) = f.op(CpuiSubpiece, 1, &[p, c1]);
    let mut r = RuleDumptyHump::new("analysis");
    assert_eq!(f.apply(&mut r, low), 1);
    assert_eq!((f.code(low), f.ins(low)), (CpuiCopy, vec![w]));
    assert_eq!(f.apply(&mut r, high), 1);
    assert_eq!((f.code(high), f.ins(high)), (CpuiCopy, vec![v]));
    // sub(concat(V,W), 1) of one byte stays a SUBPIECE, of W
    assert_eq!(f.apply(&mut r, part), 1);
    let ins = f.ins(part);
    assert_eq!((f.code(part), ins[0], f.val(ins[1])), (CpuiSubpiece, w, 1));
}

#[test]
fn dumpty_hump_ignores_a_subpiece_across_both_pieces() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w) = (f.inp(2), f.inp(2));
    let (_, p) = f.op(CpuiPiece, 4, &[v, w]);
    let c1 = f.c(4, 1);
    let (sub, _) = f.op(CpuiSubpiece, 2, &[p, c1]);
    assert_eq!(f.apply(&mut RuleDumptyHump::new("analysis"), sub), 0);
    assert_eq!(f.code(sub), CpuiSubpiece);
}

#[test]
fn humpty_or_merges_complementary_masks() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let (m1, m2, m3, m4) = (f.c(4, 0xffff_0000), f.c(4, 0x0000_ffff), f.c(4, 0xff00), f.c(4, 0x00f0));
    let (_, a1) = f.op(CpuiIntAnd, 4, &[v, m1]);
    let (_, a2) = f.op(CpuiIntAnd, 4, &[v, m2]);
    let (all, _) = f.op(CpuiIntOr, 4, &[a1, a2]);
    let (_, b1) = f.op(CpuiIntAnd, 4, &[v, m3]);
    let (_, b2) = f.op(CpuiIntAnd, 4, &[m4, v]);
    let (some, _) = f.op(CpuiIntOr, 4, &[b1, b2]);
    let mut r = RuleHumptyOr::new("analysis");
    // (V & ffff0000) | (V & 0000ffff)  =>  V
    assert_eq!(f.apply(&mut r, all), 1);
    assert_eq!((f.code(all), f.ins(all)), (CpuiCopy, vec![v]));
    // (V & ff00) | (V & 00f0)  =>  V & ff f0
    assert_eq!(f.apply(&mut r, some), 1);
    let ins = f.ins(some);
    assert_eq!((f.code(some), ins[0], f.val(ins[1])), (CpuiIntAnd, v, 0xfff0));
}

#[test]
fn humpty_or_factors_a_variable_mask() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w, x) = (f.inp(4), f.inp(4), f.inp(4));
    let (_, a1) = f.op(CpuiIntAnd, 4, &[v, w]);
    let (_, a2) = f.op(CpuiIntAnd, 4, &[v, x]);
    let (or, _) = f.op(CpuiIntOr, 4, &[a1, a2]);
    // (V & W) | (V & X)  =>  V & (W | X)
    assert_eq!(f.apply(&mut RuleHumptyOr::new("analysis"), or), 1);
    assert_eq!(f.code(or), CpuiIntAnd);
    let ins = f.ins(or);
    assert_eq!(ins[0], v);
    let inner = f.def(ins[1]);
    assert_eq!(f.snapshot(inner), (CpuiIntOr, vec![w, x]));
}

#[test]
fn humpty_or_needs_a_shared_operand() {
    let t = toy();
    let mut f = fx(&t);
    let (v, w, x, y) = (f.inp(4), f.inp(4), f.inp(4), f.inp(4));
    let (_, a1) = f.op(CpuiIntAnd, 4, &[v, w]);
    let (_, a2) = f.op(CpuiIntAnd, 4, &[x, y]);
    let (or, _) = f.op(CpuiIntOr, 4, &[a1, a2]);
    assert_eq!(f.apply(&mut RuleHumptyOr::new("analysis"), or), 0);
    assert_eq!(f.code(or), CpuiIntOr);
}

// ================================================================================================
// RuleCondNegate, RuleBoolNegate
// ================================================================================================

/// A `CBRANCH` on `cond`, with the target in a code reference.
fn cbranch(f: &mut Fx<'_>, cond: VarnodeId) -> OpId {
    let target = a(f.w.arch.default_code_space(), 0x1800);
    let cref = f.fd.new_code_ref(&mut f.w.env(), &target).unwrap();
    f.op_noout(CpuiCbranch, &[cref, cond])
}

#[test]
fn cond_negate_flips_the_comparison_when_it_can() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cmp, co) = f.op(CpuiIntEqual, 1, &[x, y]);
    let cb = cbranch(&mut f, co);
    f.fd.op_flip_condition(cb);
    assert_eq!(f.apply(&mut RuleCondNegate::new("analysis"), cb), 1);
    assert_eq!(f.code(cmp), CpuiIntNotequal);
    assert!(!f.fd.graph.ir.obank[cb].is_boolean_flip());
}

#[test]
fn cond_negate_inserts_a_negation_when_the_condition_cannot_be_flipped() {
    let t = toy();
    let mut f = fx(&t);
    let (b1, b2) = (f.boolv(), f.boolv());
    let (_, co) = f.op(CpuiBoolAnd, 1, &[b1, b2]);
    let cb = cbranch(&mut f, co);
    f.fd.op_flip_condition(cb);
    assert_eq!(f.apply(&mut RuleCondNegate::new("analysis"), cb), 1);
    let neg = f.def(f.ins(cb)[1]);
    assert_eq!(f.snapshot(neg), (CpuiBoolNegate, vec![co]));
    assert!(!f.fd.graph.ir.obank[cb].is_boolean_flip());
}

#[test]
fn cond_negate_ignores_an_unflipped_branch() {
    let t = toy();
    let mut f = fx(&t);
    let b = f.boolv();
    let cb = cbranch(&mut f, b);
    assert_eq!(f.apply(&mut RuleCondNegate::new("analysis"), cb), 0);
    assert_eq!(f.ins(cb)[1], b);
}

#[test]
fn bool_negate_flips_the_negated_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (eq, eo) = f.op(CpuiIntEqual, 1, &[x, y]);
    let (n1, _) = f.op(CpuiBoolNegate, 1, &[eo]);
    let (lt, lo) = f.op(CpuiIntLess, 1, &[x, y]);
    let (n2, _) = f.op(CpuiBoolNegate, 1, &[lo]);
    let mut r = RuleBoolNegate::new("analysis");
    // !(V == W)  =>  V != W
    assert_eq!(f.apply(&mut r, n1), 1);
    assert_eq!((f.code(eq), f.ins(eq), f.code(n1)), (CpuiIntNotequal, vec![x, y], CpuiCopy));
    // !(V < W)  =>  W <= V
    assert_eq!(f.apply(&mut r, n2), 1);
    assert_eq!((f.code(lt), f.ins(lt), f.code(n2)), (CpuiIntLessequal, vec![y, x], CpuiCopy));
}

#[test]
fn bool_negate_needs_every_reader_to_be_a_negation_of_a_comparison() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (eq, eo) = f.op(CpuiIntEqual, 1, &[x, y]);
    let (n1, _) = f.op(CpuiBoolNegate, 1, &[eo]);
    f.user(eo); // another reader that is not a negation
    let b = f.inp(1);
    let (n2, _) = f.op(CpuiBoolNegate, 1, &[b]); // of an input
    let (and, ao) = f.op(CpuiIntAnd, 1, &[b, b]);
    let (n3, _) = f.op(CpuiBoolNegate, 1, &[ao]); // of a non-comparison
    let mut r = RuleBoolNegate::new("analysis");
    assert_eq!(f.apply(&mut r, n1), 0);
    assert_eq!(f.apply(&mut r, n2), 0);
    assert_eq!(f.apply(&mut r, n3), 0);
    assert_eq!((f.code(eq), f.code(and)), (CpuiIntEqual, CpuiIntAnd));
}

// ================================================================================================
// RuleLess2Zero, RuleLessEqual2Zero, RuleSLess2Zero
// ================================================================================================

#[test]
fn less2zero_handles_the_extremal_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (zero, ones) = (f.c(4, 0), f.c(4, 0xffff_ffff));
    let (z_lt_x, _) = f.op(CpuiIntLess, 1, &[zero, x]);
    let (zero2, ones2) = (f.c(4, 0), f.c(4, 0xffff_ffff));
    let (x_lt_z, _) = f.op(CpuiIntLess, 1, &[x, zero2]);
    let (x_lt_m, _) = f.op(CpuiIntLess, 1, &[x, ones]);
    let (m_lt_x, _) = f.op(CpuiIntLess, 1, &[ones2, x]);
    let mut r = RuleLess2Zero::new("analysis");
    // 0 < V  =>  0 != V
    assert_eq!(f.apply(&mut r, z_lt_x), 1);
    assert_eq!(f.code(z_lt_x), CpuiIntNotequal);
    // V < 0  =>  false
    assert_eq!(f.apply(&mut r, x_lt_z), 1);
    let ins = f.ins(x_lt_z);
    assert_eq!((f.code(x_lt_z), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 1, 0));
    // V < ffff  =>  V != ffff
    assert_eq!(f.apply(&mut r, x_lt_m), 1);
    assert_eq!(f.code(x_lt_m), CpuiIntNotequal);
    // ffff < V  =>  false
    assert_eq!(f.apply(&mut r, m_lt_x), 1);
    assert_eq!((f.code(m_lt_x), f.val(f.ins(m_lt_x)[0])), (CpuiCopy, 0));
}

#[test]
fn less2zero_leaves_ordinary_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cmp, _) = f.op(CpuiIntLess, 1, &[x, y]);
    let c5 = f.c(4, 5);
    let (cmp2, _) = f.op(CpuiIntLess, 1, &[x, c5]);
    let mut r = RuleLess2Zero::new("analysis");
    assert_eq!(f.apply(&mut r, cmp), 0);
    assert_eq!(f.apply(&mut r, cmp2), 0);
}

#[test]
fn less_equal2zero_handles_the_extremal_constants() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(4);
    let (z1, z2, m1, m2) = (f.c(4, 0), f.c(4, 0), f.c(4, 0xffff_ffff), f.c(4, 0xffff_ffff));
    let (z_le_x, _) = f.op(CpuiIntLessequal, 1, &[z1, x]);
    let (x_le_z, _) = f.op(CpuiIntLessequal, 1, &[x, z2]);
    let (m_le_x, _) = f.op(CpuiIntLessequal, 1, &[m1, x]);
    let (x_le_m, _) = f.op(CpuiIntLessequal, 1, &[x, m2]);
    let mut r = RuleLessEqual2Zero::new("analysis");
    // 0 <= V  =>  true
    assert_eq!(f.apply(&mut r, z_le_x), 1);
    let ins = f.ins(z_le_x);
    assert_eq!((f.code(z_le_x), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 1, 1));
    // V <= 0  =>  V == 0
    assert_eq!(f.apply(&mut r, x_le_z), 1);
    assert_eq!(f.code(x_le_z), CpuiIntEqual);
    // ffff <= V  =>  ffff == V
    assert_eq!(f.apply(&mut r, m_le_x), 1);
    assert_eq!(f.code(m_le_x), CpuiIntEqual);
    // V <= ffff  =>  true
    assert_eq!(f.apply(&mut r, x_le_m), 1);
    assert_eq!((f.code(x_le_m), f.val(f.ins(x_le_m)[0])), (CpuiCopy, 1));
}

#[test]
fn less_equal2zero_leaves_ordinary_comparisons() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (cmp, _) = f.op(CpuiIntLessequal, 1, &[x, y]);
    let c5 = f.c(4, 5);
    let (cmp2, _) = f.op(CpuiIntLessequal, 1, &[c5, x]);
    let mut r = RuleLessEqual2Zero::new("analysis");
    assert_eq!(f.apply(&mut r, cmp), 0);
    assert_eq!(f.apply(&mut r, cmp2), 0);
}

#[test]
fn sless2zero_looks_through_subpiece_negate_and_piece() {
    let t = toy();
    let mut f = fx(&t);
    let v = f.inp(4);
    let c2 = f.c(4, 2);
    let (_, hi) = f.op(CpuiSubpiece, 2, &[v, c2]);
    let minus1 = f.c(2, 0xffff);
    let (c1, _) = f.op(CpuiIntSless, 1, &[minus1, hi]);
    let (_, nv) = f.op(CpuiIntNegate, 4, &[v]);
    let zero = f.c(4, 0);
    let (c2op, _) = f.op(CpuiIntSless, 1, &[nv, zero]);
    let (w, z) = (f.inp(2), f.inp(2));
    let (_, pc) = f.op(CpuiPiece, 4, &[w, z]);
    let zero2 = f.c(4, 0);
    let (c3, _) = f.op(CpuiIntSless, 1, &[pc, zero2]);
    let mut r = RuleSLess2Zero::new("analysis");
    // -1 s< SUB(V,hi)  =>  -1 s< V
    assert_eq!(f.apply(&mut r, c1), 1);
    let ins = f.ins(c1);
    assert_eq!((f.val(ins[0]), f.size(ins[0]), ins[1]), (0xffff_ffff, 4, v));
    // ~V s< 0  =>  -1 s< V
    assert_eq!(f.apply(&mut r, c2op), 1);
    let ins = f.ins(c2op);
    assert_eq!((f.val(ins[0]), ins[1]), (0xffff_ffff, v));
    // CONCAT(V,W) s< 0  =>  V s< 0
    assert_eq!(f.apply(&mut r, c3), 1);
    let ins = f.ins(c3);
    assert_eq!((ins[0], f.size(ins[1]), f.val(ins[1])), (w, 2, 0));
}

#[test]
fn sless2zero_turns_a_shifted_boolean_into_its_negation() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (_, bz) = f.op(CpuiIntEqual, 4, &[x, y]); // a boolean-valued op, four bytes wide
    let c31 = f.c(4, 31);
    let (_, sh) = f.op(CpuiIntLeft, 4, &[bz, c31]);
    let m1 = f.c(4, 0xffff_ffff);
    let (cmp, _) = f.op(CpuiIntSless, 1, &[m1, sh]);
    // -1 s< (bool << #31)   =>  !bool
    assert_eq!(f.apply(&mut RuleSLess2Zero::new("analysis"), cmp), 1);
    assert_eq!((f.code(cmp), f.ins(cmp)), (CpuiBoolNegate, vec![bz]));
}

#[test]
fn sless2zero_needs_zero_or_minus_one_and_a_written_other_side() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (c1, _) = f.op(CpuiIntSless, 1, &[x, y]);
    let m1 = f.c(4, 0xffff_ffff);
    let (c2, _) = f.op(CpuiIntSless, 1, &[m1, x]); // x is an input
    let c5 = f.c(4, 5);
    let (_, ao) = f.op(CpuiIntAdd, 4, &[x, y]);
    let (c3, _) = f.op(CpuiIntSless, 1, &[ao, c5]);
    let mut r = RuleSLess2Zero::new("analysis");
    assert_eq!(f.apply(&mut r, c1), 0);
    assert_eq!(f.apply(&mut r, c2), 0);
    assert_eq!(f.apply(&mut r, c3), 0);
}

// ================================================================================================
// Registration
// ================================================================================================

const BATCH_B: [&str; 42] = [
    "RuleBooleanDedup",
    "RuleBooleanNegate",
    "RuleBoolZext",
    "RuleLogic2Bool",
    "RuleMultiCollapse",
    "RuleSborrow",
    "RuleScarry",
    "RuleTrivialShift",
    "RuleSignShift",
    "RuleTestSign",
    "RuleIdentityEl",
    "RuleShift2Mult",
    "RuleShiftPiece",
    "RuleCollapseConstants",
    "RulePropagateCopy",
    "Rule2Comp2Mult",
    "RuleCarryElim",
    "RuleSub2Add",
    "RuleXorCollapse",
    "RuleAddMultCollapse",
    "RuleLoadVarnode",
    "RuleStoreVarnode",
    "RuleSubExtComm",
    "RuleSubCommute",
    "RuleConcatCommute",
    "RuleConcatZext",
    "RuleZextCommute",
    "RuleZextShiftZext",
    "RuleShiftAnd",
    "RuleConcatZero",
    "RuleConcatLeftShift",
    "RuleSubZext",
    "RuleSubCancel",
    "RuleShiftSub",
    "RuleHumptyDumpty",
    "RuleDumptyHump",
    "RuleHumptyOr",
    "RuleCondNegate",
    "RuleBoolNegate",
    "RuleLess2Zero",
    "RuleLessEqual2Zero",
    "RuleSLess2Zero",
];

#[test]
fn registering_batch_b_resolves_exactly_its_class_names() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    for name in BATCH_B {
        assert!(before.iter().any(|c| c == name), "{name} must be a class of the universal action");
    }
    register_batch_b(&mut db).unwrap();
    let after = db.unregistered_classes();
    for name in BATCH_B {
        assert!(!after.iter().any(|c| c == name), "{name} must now resolve");
    }
    assert_eq!(before.len() - after.len(), BATCH_B.len());
    // the rules left out stay unresolved, by name (`RuleIndirectCollapse` is no longer part of the
    // released decompiler: `RuleAliasUpdate` is registered in its place, by batch f)
    for name in ["RuleAliasUpdate", "RuleSwitchSingle", "RuleTransformCpool"] {
        assert!(after.iter().any(|c| c == name), "{name} is not part of batch b");
    }
    assert!(register_batch_b(&mut db).is_err(), "a second registration is a duplicate");
}

#[test]
fn rules_carry_the_group_of_the_spec_and_their_c_plus_plus_names() {
    let r = RuleBooleanDedup::new("analysis");
    assert_eq!((r.base().name(), r.base().group()), ("booleandedup", "analysis"));
    let r = RuleLoadVarnode::new("stackvars");
    assert_eq!((r.base().name(), r.base().group()), ("loadvarnode", "stackvars"));
    assert_eq!(Rule2Comp2Mult::new("analysis").base().name(), "2comp2mult");
    // the rules that apply to every op-code keep the default list
    assert_eq!(RuleCollapseConstants::new("analysis").op_list().len(), OpCode::CpuiMax.ordinal());
    assert_eq!(RulePropagateCopy::new("analysis").op_list(), vec![CpuiCopy], "attached to the COPY since 12.2");
    assert_eq!(RuleBooleanDedup::new("analysis").op_list(), vec![CpuiBoolAnd, CpuiBoolOr]);
    assert_eq!(
        RuleIdentityEl::new("analysis").op_list(),
        vec![CpuiIntAdd, CpuiIntXor, CpuiIntOr, CpuiBoolXor, CpuiBoolOr, CpuiIntMult]
    );
}
