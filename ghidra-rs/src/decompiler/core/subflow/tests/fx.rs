//! The fixture: a function on the toy machine, built by hand.

use slotmap::SlotMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{FuncId, Scope};
use crate::decompiler::core::fspec::tests::funcproto::World;
use crate::decompiler::core::fspec::tests::toy::{a, Toy, REG};
use crate::decompiler::core::funcdata::{FuncEnv, Funcdata};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

pub(super) struct Fx<'a> {
    pub w: World<'a>,
    pub fd: Funcdata,
    pub bl: BlockId,
    reg: u64,
    pc: u64,
}

pub(super) fn fx(toy: &Toy) -> Fx<'_> {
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
    /// An input varnode of `size` bytes at a fresh register address (the address is returned too).
    pub fn inp(&mut self, size: i32) -> VarnodeId {
        let addr = a(REG, self.reg);
        self.reg += 0x10;
        let vn = self.fd.new_varnode(&mut self.w.env(), size, &addr, None).unwrap();
        self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap()
    }

    pub fn c(&mut self, size: i32, val: u64) -> VarnodeId {
        self.fd.new_constant(&mut self.w.env(), size, val).unwrap()
    }

    fn next_addr(&mut self) -> Address {
        let at = a(self.w.arch.default_code_space(), self.pc);
        self.pc += 4;
        at
    }

    /// `out = opc(ins)`, appended to the block, with a temporary output of `out_size` bytes.
    pub fn op(&mut self, opc: OpCode, out_size: i32, ins: &[VarnodeId]) -> (OpId, VarnodeId) {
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

    /// `out = SUBPIECE(v, off)` with an `out_size`-byte output.
    pub fn subpiece(&mut self, out_size: i32, v: VarnodeId, off: u64) -> (OpId, VarnodeId) {
        let c = self.c(4, off);
        self.op(OpCode::CpuiSubpiece, out_size, &[v, c])
    }

    /// An op with no output.
    pub fn op_noout(&mut self, opc: OpCode, ins: &[VarnodeId]) -> OpId {
        let at = self.next_addr();
        let op = self.fd.new_op(ins.len(), at);
        self.fd.op_set_opcode(op, opc);
        for (i, &v) in ins.iter().enumerate() {
            self.fd.op_set_input(&mut self.w.env(), op, v, i).unwrap();
        }
        self.fd.op_insert_end(op, self.bl).unwrap();
        op
    }

    /// Use `v` so that it is not a dangling temporary (and has a descendant).
    pub fn user(&mut self, v: VarnodeId) -> (OpId, VarnodeId) {
        let size = self.size(v);
        let c = self.c(size, 0x77);
        self.op(OpCode::CpuiIntXor, size, &[v, c])
    }

    /// Say that only the bits of `mask` of `v` are consumed (what dead-code analysis would find).
    pub fn consume(&mut self, v: VarnodeId, mask: u64) {
        self.fd.graph.ir.vbank[v].set_consume(mask);
    }

    pub fn verify(&self) {
        self.fd.graph.ir.verify_integrity().unwrap();
    }

    pub fn code(&self, op: OpId) -> OpCode {
        self.fd.graph.ir.obank[op].code()
    }

    pub fn ins(&self, op: OpId) -> Vec<VarnodeId> {
        self.fd.graph.ir.obank[op].inputs().iter().map(|v| v.unwrap()).collect()
    }

    pub fn out(&self, op: OpId) -> VarnodeId {
        self.fd.graph.ir.obank[op].output().unwrap()
    }

    pub fn size(&self, v: VarnodeId) -> i32 {
        self.fd.graph.ir.vbank[v].size()
    }

    pub fn addr(&self, v: VarnodeId) -> Address {
        self.fd.graph.ir.vbank[v].addr()
    }

    pub fn val(&self, v: VarnodeId) -> u64 {
        assert!(self.fd.graph.ir.vbank[v].is_constant(), "expected a constant");
        self.fd.graph.ir.vbank[v].offset()
    }

    pub fn def(&self, v: VarnodeId) -> OpId {
        self.fd.graph.ir.vbank[v].def().expect("a written varnode")
    }

    pub fn is_input(&self, v: VarnodeId) -> bool {
        self.fd.graph.ir.vbank[v].is_input()
    }

    pub fn is_dead(&self, op: OpId) -> bool {
        self.fd.graph.ir.obank[op].is_dead()
    }

    /// The op-codes of the ops of the block, in order.
    pub fn codes(&self) -> Vec<OpCode> {
        self.ops().into_iter().map(|o| self.code(o)).collect()
    }

    /// Every op of the block, in order.
    pub fn ops(&self) -> Vec<OpId> {
        self.fd.graph.blocks.iter_ops(self.bl, &self.fd.graph.ir.obank).collect()
    }

    /// The number of varnodes in the function.
    pub fn num_varnodes(&self) -> usize {
        self.fd.graph.ir.vbank.iter_loc().count()
    }

    /// Run a read-only trace with the function and its environment.
    pub fn trace<R>(&mut self, f: impl FnOnce(&Funcdata, &FuncEnv<'_, '_>) -> R) -> R {
        let env = self.w.env();
        let view = env.view();
        f(&self.fd, &view)
    }
}
