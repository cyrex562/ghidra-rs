//! Tests of the rules of batch a. Each rule has a positive test (a hand-built op pattern on the toy
//! machine, rewritten as `ruleaction.cc` says) and a negative one (a pattern that must not fire).
//! The expectations are worked out from the C++ source of each rule.

use slotmap::SlotMap;

use crate::decompiler::core::action::{Action, ActionControl, ActionDatabase, ActionDbError, Rule};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, Toy};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

mod bits;
mod compare;
mod pieces;
mod registry;
mod shifts;
mod terms;

pub(super) struct T<'a> {
    pub w: World<'a>,
    pub fd: Funcdata,
    pub bl: BlockId,
    pc: u64,
    ram: u64,
}

pub(super) fn t(toy: &Toy) -> T<'_> {
    let mut w = World::new(toy);
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    let id = m.insert(());
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut fd = Funcdata::new(id, "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    let bl = block(&mut w, &mut fd, 0x1000);
    T { w, fd, bl, pc: 0x1000, ram: 0x8000 }
}

fn block(w: &mut World<'_>, fd: &mut Funcdata, start: u64) -> BlockId {
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let (s, e) = (a(w.arch.default_code_space(), start), a(w.arch.default_code_space(), start + 0xff));
    fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
    bl
}

impl T<'_> {
    /// Apply `rule` at `op`, returning its result.
    pub fn run(&mut self, rule: &mut dyn Rule, op: OpId) -> i32 {
        let r = rule.apply_op(op, &mut self.fd, &mut self.w.env()).unwrap();
        self.fd.graph.ir.verify_integrity().unwrap();
        r
    }

    pub fn new_block(&mut self, start: u64) -> BlockId {
        block(&mut self.w, &mut self.fd, start)
    }

    pub fn link(&mut self, from: BlockId, to: BlockId) {
        let g = self.fd.graph.bblocks();
        self.fd.graph.blocks.add_edge(g, from, to).unwrap();
    }

    fn code_addr(&mut self) -> Address {
        self.pc += 4;
        a(self.w.arch.default_code_space(), self.pc)
    }

    /// An input varnode of `size` bytes in `ram`.
    pub fn input(&mut self, size: i32) -> VarnodeId {
        self.ram += 0x10;
        let addr = a(self.w.arch.default_data_space(), self.ram);
        let vn = self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap();
        self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap()
    }

    pub fn c(&mut self, size: i32, val: u64) -> VarnodeId {
        self.fd.new_constant(&mut self.w.env(), size, val).unwrap()
    }

    /// An op `opc(inputs)` with a new unique output of `outsize` bytes, appended to block `bl`.
    pub fn op_in(&mut self, bl: BlockId, opc: OpCode, inputs: &[VarnodeId], outsize: i32) -> (OpId, VarnodeId) {
        let at = self.code_addr();
        let op = self.fd.new_op(inputs.len(), at);
        self.fd.op_set_opcode(op, opc);
        let out = self.fd.new_unique_out(&mut self.w.env(), outsize, op).unwrap();
        for (i, &v) in inputs.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, bl).unwrap();
        (op, out)
    }

    pub fn op(&mut self, opc: OpCode, inputs: &[VarnodeId], outsize: i32) -> (OpId, VarnodeId) {
        let bl = self.bl;
        self.op_in(bl, opc, inputs, outsize)
    }

    pub fn code(&self, op: OpId) -> OpCode {
        self.fd.graph.ir.obank[op].code()
    }

    pub fn ins(&self, op: OpId) -> Vec<VarnodeId> {
        self.fd.graph.ir.obank[op].inputs().iter().map(|v| v.expect("input")).collect()
    }

    pub fn out(&self, op: OpId) -> VarnodeId {
        self.fd.graph.ir.obank[op].output().unwrap()
    }

    pub fn val(&self, vn: VarnodeId) -> u64 {
        assert!(self.fd.graph.ir.vbank[vn].is_constant(), "not a constant");
        self.fd.graph.ir.vbank[vn].offset()
    }

    pub fn size(&self, vn: VarnodeId) -> i32 {
        self.fd.graph.ir.vbank[vn].size()
    }

    pub fn is_const(&self, vn: VarnodeId) -> bool {
        self.fd.graph.ir.vbank[vn].is_constant()
    }

    /// The op that defines `vn`.
    pub fn def(&self, vn: VarnodeId) -> OpId {
        self.fd.graph.ir.vbank[vn].def().expect("written")
    }

    /// `ActionNonzeroMask`: calculate every non-zero mask.
    pub fn nz(&mut self) {
        let env = self.w.env();
        self.fd.calc_nz_mask(&env.view());
    }

    pub fn set_nz(&mut self, vn: VarnodeId, mask: u64) {
        self.fd.graph.ir.vbank[vn].set_nz_mask(mask);
    }

    pub fn set_consume(&mut self, vn: VarnodeId, mask: u64) {
        self.fd.graph.ir.vbank[vn].set_consume(mask);
    }
}

/// Run `rule` at `op` and require that it did not change anything: the same op-code and inputs.
pub(super) fn assert_no_change(f: &mut T<'_>, rule: &mut dyn Rule, op: OpId) {
    let (opc, ins) = (f.code(op), f.ins(op));
    assert_eq!(f.run(rule, op), 0, "{} must not fire", rule.base().name());
    assert_eq!((f.code(op), f.ins(op)), (opc, ins), "{} changed the op although it returned 0", rule.base().name());
}

/// A pool of rules run on the whole function, as `ActionPool` does.
#[test]
fn rules_work_inside_an_action_pool() {
    let t0 = toy();
    let mut f = t(&t0);
    // c + x, then (c + x) == (c + x) is trivially true; the pool orders the first and collapses the second
    let x = f.input(4);
    let c1 = f.c(4, 5);
    let (add, _) = f.op(OpCode::CpuiIntAdd, &[c1, x], 4);
    let (eq, _) = f.op(OpCode::CpuiIntEqual, &[x, x], 1);
    let mut pool = Action::pool(0, "pool");
    pool.add_rule(Box::new(RuleTermOrder::new("analysis"))).unwrap();
    pool.add_rule(Box::new(RuleTrivialArith::new("analysis"))).unwrap();
    let mut ctl = ActionControl::new();
    let n = pool.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap();
    assert_eq!(n, 2);
    assert_eq!(f.ins(add), vec![x, c1]);
    assert_eq!(f.code(eq), OpCode::CpuiCopy);
    assert_eq!(f.val(f.ins(eq)[0]), 1);
    f.fd.graph.ir.verify_integrity().unwrap();
    // a second pass changes nothing
    assert_eq!(pool.perform(&mut f.fd, &mut f.w.env(), &mut ctl).unwrap(), 0);
}
