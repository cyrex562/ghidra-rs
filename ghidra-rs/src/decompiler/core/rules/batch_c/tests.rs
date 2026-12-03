//! Tests of the batch-c rules.
//!
//! The C++ has no unit tests of the individual rules (they are exercised through the whole
//! decompiler), so every test builds a function by hand on the toy machine of the prototype tests
//! and states the rewrite the C++ source of the rule prescribes. A positive test checks the new
//! shape of the ops, a negative test that the rule returns 0 and changes nothing. The integrity of
//! the op/varnode graph is verified after each application.

use slotmap::SlotMap;

use crate::decompiler::core::action::{ActionDatabase, Rule};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, Toy, REG};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

mod charconst;
mod div;
mod misc;
mod pieces;
mod ptr;

/// A function on the toy machine with one basic block, and the helpers to fill it.
struct Fx<'a> {
    w: World<'a>,
    fd: Funcdata,
    bl: BlockId,
    reg: u64,
    pc: u64,
}

fn fx(toy: &Toy) -> Fx<'_> {
    fx_with(World::new(toy))
}

/// A function in the given world.
fn fx_with(mut w: World<'_>) -> Fx<'_> {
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

    /// An input varnode of the data-type `ty`.
    fn typed(&mut self, size: i32, ty: TypeId) -> VarnodeId {
        let v = self.inp(size);
        self.set_type(v, ty);
        v
    }

    fn set_type(&mut self, v: VarnodeId, ty: TypeId) {
        assert!(self.fd.update_varnode_type(&self.w.view(), v, ty, false, false));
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

    /// Read `v` through a `COPY`, so that it is not a dangling temporary.
    fn user(&mut self, v: VarnodeId) -> (OpId, VarnodeId) {
        self.op(OpCode::CpuiCopy, self.size(v), &[v])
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

    fn ty(&self, v: VarnodeId) -> TypeId {
        self.fd.graph.ir.vbank[v].ty()
    }

    /// Every op of the block, in order.
    fn ops(&self) -> Vec<OpId> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).collect()
    }

    fn codes(&self) -> Vec<OpCode> {
        self.ops().into_iter().map(|o| self.code(o)).collect()
    }

    /// The shape of `op`: its op-code and inputs.
    fn snapshot(&self, op: OpId) -> (OpCode, Vec<VarnodeId>) {
        (self.code(op), self.ins(op))
    }

    /// Apply `rule` at `op` and check that it declined and left the op as it was.
    fn assert_no_change(&mut self, rule: &mut dyn Rule, op: OpId) {
        let before = self.snapshot(op);
        let count = self.ops().len();
        assert_eq!(self.apply(rule, op), 0);
        assert_eq!(self.snapshot(op), before);
        assert_eq!(self.ops().len(), count);
    }
}

use OpCode::*;

// ================================================================================================
// Registration
// ================================================================================================

const BATCH_C: [&str; 20] = [
    "RuleEqual2Zero",
    "RuleEqual2Constant",
    "RulePtrArith",
    "RuleStructOffset0",
    "RulePushPtr",
    "RulePtraddUndo",
    "RulePtrsubUndo",
    "RuleMultNegOne",
    "RuleAddUnsigned",
    "Rule2Comp2Sub",
    "RuleSubRight",
    "RulePtrsubCharConstant",
    "RuleExtensionPush",
    "RulePieceStructure",
    "RuleAndStructure",
    "RuleSubNormal",
    "RulePositiveDiv",
    "RuleDivTermAdd",
    "RuleDivTermAdd2",
    "RuleDivOpt",
];

#[test]
fn registering_batch_c_resolves_exactly_its_class_names() {
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    for name in BATCH_C {
        assert!(before.iter().any(|c| c == name), "{name} must be a class of the universal action");
    }
    register_batch_c(&mut db).unwrap();
    let after = db.unregistered_classes();
    for name in BATCH_C {
        assert!(!after.iter().any(|c| c == name), "{name} must now resolve");
    }
    assert_eq!(before.len() - after.len(), BATCH_C.len());
    // the first rule of the next batch is not part of this one
    assert!(after.iter().any(|c| c == "RuleSignDiv2"));
    assert!(register_batch_c(&mut db).is_err(), "a second registration is a duplicate");
}

#[test]
fn rules_carry_the_group_of_the_spec_and_their_c_plus_plus_names() {
    let r = RuleEqual2Zero::new("analysis");
    assert_eq!((r.base().name(), r.base().group()), ("equal2zero", "analysis"));
    let r = RulePtrArith::new("analysis");
    assert_eq!((r.base().name(), r.base().group()), ("ptrarith", "analysis"));
    assert_eq!(RulePtrsubCharConstant::new("cleanup").base().name(), "ptrsubcharconstant");
    assert_eq!(Rule2Comp2Sub::new("cleanup").base().name(), "2comp2sub");
    assert_eq!(RuleDivTermAdd2::new("analysis").base().name(), "divtermadd2");
    assert_eq!(RuleEqual2Zero::new("analysis").op_list(), vec![CpuiIntEqual, CpuiIntNotequal]);
    assert_eq!(RuleStructOffset0::new("analysis").op_list(), vec![CpuiLoad, CpuiStore]);
    assert_eq!(RuleDivTermAdd::new("analysis").op_list(), vec![CpuiSubpiece, CpuiIntRight, CpuiIntSright]);
    assert_eq!(RuleExtensionPush::new("analysis").op_list(), vec![CpuiIntZext, CpuiIntSext]);
    assert_eq!(RulePieceStructure::new("analysis").op_list(), vec![CpuiPiece, CpuiIntZext]);
}
