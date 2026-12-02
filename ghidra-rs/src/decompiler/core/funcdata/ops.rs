//! The op and block primitives of `funcdata_op.cc` that the varnode, symbol and prototype code
//! of `Funcdata` calls (task D13). They add to the arena-level [`IrGraph`](crate::decompiler::core::ir::IrGraph)
//! primitives what only the function can do: assigning high-level variables to new varnodes,
//! looking up symbol properties of a new output, copying a symbol onto a replacement constant.
//! The remaining ops of `funcdata_op.cc` are task D14.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::ir::{op_addl_flags as oaf, pcode_op_flags as of, BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// Allocate a new op at `pc` with `inputs` empty slots (`newOp(inputs, pc)`).
    pub fn new_op(&mut self, inputs: usize, pc: Address) -> OpId {
        self.graph.ir.new_op(inputs, pc)
    }

    /// Allocate a new op with a given sequence number (`newOp(inputs, sq)`).
    ///
    /// # Errors
    /// An op with that sequence number exists.
    pub fn new_op_seq(&mut self, inputs: usize, sq: crate::decompiler::core::address::SeqNum) -> CoreResult<OpId> {
        self.graph.ir.new_op_seq(inputs, sq)
    }

    /// Set the op-code of `op` (`opSetOpcode`).
    pub fn op_set_opcode(&mut self, op: OpId, opc: OpCode) {
        self.graph.ir.op_set_opcode(op, opc);
    }

    /// Mark a `RETURN` as a special halt (`opMarkHalt`).
    ///
    /// # Errors
    /// The op is not a `RETURN` or the flag is bad.
    pub fn op_mark_halt(&mut self, op: OpId, flag: u32) -> CoreResult<()> {
        self.graph.ir.op_mark_halt(op, flag)
    }

    /// Remove the output varnode of `op`, leaving it free (`opUnsetOutput`).
    pub fn op_unset_output(&mut self, op: OpId) {
        self.graph.ir.op_unset_output(op);
    }

    /// Set the output varnode of `op` (`opSetOutput`) and look up the symbol properties of the
    /// storage. Returns the varnode that is now the output, which differs from `vn` if an equal
    /// varnode already existed.
    ///
    /// # Errors
    /// The varnode is not free or is constant, or its symbol cannot be attached.
    pub fn op_set_output(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId, vn: VarnodeId) -> CoreResult<VarnodeId> {
        if Some(vn) == self.graph.ir.obank[op].output() {
            return Ok(vn);
        }
        let vn = self.graph.ir.op_set_output(op, vn, env.arch.spaces())?;
        self.set_varnode_properties(env, vn)?;
        Ok(vn)
    }

    /// Clear an input slot of `op` (`opUnsetInput`).
    pub fn op_unset_input(&mut self, env: &FuncEnv<'_, '_>, op: OpId, slot: usize) {
        self.graph.ir.op_unset_input(op, slot, env.arch.spaces());
    }

    /// Set an input slot of `op` (`opSetInput`). A constant that already has a reader is replaced
    /// by a fresh constant of the same value that carries the same symbol markup.
    ///
    /// # Errors
    /// A free varnode that already has a reader is being added a second one.
    pub fn op_set_input(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        vn: VarnodeId,
        slot: usize,
    ) -> CoreResult<()> {
        if Some(vn) == self.graph.ir.obank[op].input(slot) {
            return Ok(());
        }
        let mut vn = vn;
        let v = &self.graph.ir.vbank[vn];
        if v.is_constant() && !v.has_no_descend() && !v.is_spacebase() {
            // Constants should have only one descendant, unless they are a spacebase
            let (size, off) = (v.size(), v.offset());
            let cvn = self.new_constant(env, size, off)?;
            self.copy_symbol(env, cvn, vn)?;
            vn = cvn;
        }
        self.graph.ir.op_set_input(op, vn, slot, env.types, env.arch.spaces())
    }

    /// Set all the inputs of `op` at once (`opSetAllInput`).
    ///
    /// # Errors
    /// As [`op_set_input`](Self::op_set_input).
    pub fn op_set_all_input(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId, vvec: &[VarnodeId]) -> CoreResult<()> {
        for i in 0..self.graph.ir.obank[op].num_input() {
            if self.graph.ir.obank[op].input(i).is_some() {
                self.op_unset_input(&env.view(), op, i);
            }
        }
        self.graph.ir.obank[op].set_num_inputs(vvec.len());
        for (i, &vn) in vvec.iter().enumerate() {
            self.op_set_input(env, op, vn, i)?;
        }
        Ok(())
    }

    /// Remove an input slot of `op`, shifting the later ones down (`opRemoveInput`).
    pub fn op_remove_input(&mut self, env: &FuncEnv<'_, '_>, op: OpId, slot: usize) {
        self.graph.ir.op_remove_input(op, slot, env.arch.spaces());
    }

    /// Insert `vn` as a new input at `slot` (`opInsertInput`).
    ///
    /// # Errors
    /// As [`op_set_input`](Self::op_set_input).
    pub fn op_insert_input(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        vn: VarnodeId,
        slot: usize,
    ) -> CoreResult<()> {
        // Make the empty slot first, so that `op_set_input` sees the new slot
        let ir = &mut self.graph.ir;
        ir.obank[op].insert_input(slot);
        self.op_set_input(env, op, vn, slot)
    }

    /// Insert `op` before `follow` in its block (`opInsertBefore`).
    ///
    /// # Errors
    /// `follow` is not in a block, or `op` is not dead.
    pub fn op_insert_before(&mut self, op: OpId, follow: OpId) -> CoreResult<()> {
        self.graph.op_insert_before(op, follow)
    }

    /// Insert `op` after `prev` in its block (`opInsertAfter`).
    ///
    /// # Errors
    /// `prev` is not in a block, or `op` is not dead.
    pub fn op_insert_after(&mut self, op: OpId, prev: OpId) -> CoreResult<()> {
        self.graph.op_insert_after(op, prev)
    }

    /// Insert `op` at the beginning of block `bl` (`opInsertBegin`).
    ///
    /// # Errors
    /// `op` is not dead.
    pub fn op_insert_begin(&mut self, op: OpId, bl: BlockId) -> CoreResult<()> {
        self.graph.op_insert_begin(op, bl)
    }

    /// Insert `op` at the end of block `bl` (`opInsertEnd`).
    ///
    /// # Errors
    /// `op` is not dead.
    pub fn op_insert_end(&mut self, op: OpId, bl: BlockId) -> CoreResult<()> {
        self.graph.op_insert_end(op, bl)
    }

    /// Remove `op` from its block and destroy its output varnode, unlinking its inputs
    /// (`opDestroy`).
    ///
    /// # Errors
    /// A varnode cannot be destroyed.
    pub fn op_destroy(&mut self, env: &FuncEnv<'_, '_>, op: OpId) -> CoreResult<()> {
        if let Some(out) = self.graph.ir.obank[op].output() {
            self.destroy_varnode(out)?;
        }
        for i in 0..self.graph.ir.obank[op].num_input() {
            if self.graph.ir.obank[op].input(i).is_some() {
                self.graph.ir.op_unset_input(op, i, env.arch.spaces());
            }
        }
        if let Some(parent) = self.graph.ir.obank[op].parent() {
            self.graph.ir.obank.mark_dead(op)?;
            let crate::decompiler::core::ir::FuncGraph { ir, blocks, .. } = &mut self.graph;
            blocks.remove_op(parent, op, &mut ir.obank)?;
        }
        Ok(())
    }

    /// Remove `op` and, recursively, the ops that produce only its inputs (`opDestroyRecursive`).
    ///
    /// # Errors
    /// A varnode cannot be destroyed.
    pub fn op_destroy_recursive(&mut self, env: &FuncEnv<'_, '_>, op: OpId) -> CoreResult<()> {
        let mut scratch = vec![op];
        let mut pos = 0;
        while pos < scratch.len() {
            let cur = scratch[pos];
            pos += 1;
            for i in 0..self.graph.ir.obank[cur].num_input() {
                let Some(vn) = self.graph.ir.obank[cur].input(i) else { continue };
                let v = &self.graph.ir.vbank[vn];
                if !v.is_written() || v.is_auto_live() {
                    continue;
                }
                if v.lone_descend().is_none() {
                    continue;
                }
                let Some(def_op) = v.def() else { continue };
                let d = &self.graph.ir.obank[def_op];
                if d.is_call() || d.is_indirect_source() {
                    continue;
                }
                scratch.push(def_op);
            }
            self.op_destroy(env, cur)?;
        }
        Ok(())
    }

    /// Create a new op at the address of `follow`, with the given op-code and inputs, inserted
    /// before `follow` (`newOpBefore`). The op has a new unique output of the size of `in1`.
    ///
    /// # Errors
    /// A varnode cannot be created or attached.
    pub fn new_op_before(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        follow: OpId,
        opc: OpCode,
        in1: VarnodeId,
        in2: VarnodeId,
        in3: Option<VarnodeId>,
    ) -> CoreResult<OpId> {
        let pc = self.graph.ir.obank[follow].addr();
        let ninputs = if in3.is_some() { 3 } else { 2 };
        let op = self.new_op(ninputs, pc);
        self.op_set_opcode(op, opc);
        let size = self.graph.ir.vbank[in1].size();
        self.new_unique_out(env, size, op)?;
        self.op_set_input(env, op, in1, 0)?;
        self.op_set_input(env, op, in2, 1)?;
        if let Some(in3) = in3 {
            self.op_set_input(env, op, in3, 2)?;
        }
        self.op_insert_before(op, follow)?;
        Ok(op)
    }

    /// Find a representative `RETURN` op of the function that is not dead or an artificial halt
    /// (`getFirstReturnOp`).
    pub fn get_first_return_op(&self) -> Option<OpId> {
        self.graph
            .ir
            .obank
            .iter_opcode(OpCode::CpuiReturn)
            .find(|&r| !self.graph.ir.obank[r].is_dead() && self.graph.ir.obank[r].halt_type() == 0)
    }

    /// Mark a `COPY` as returning a global value (`markReturnCopy`).
    pub fn mark_return_copy(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::RETURN_COPY);
    }

    /// Mark an op as starting a basic block (`opMarkStartBasic`).
    pub fn op_mark_start_basic(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::STARTBASIC);
    }

    /// Mark an op as starting its instruction (`opMarkStartInstruction`).
    pub fn op_mark_start_instruction(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::STARTMARK);
    }

    /// Mark an op as not being printed (`opMarkNonPrinting`).
    pub fn op_mark_non_printing(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::NONPRINTING);
    }

    /// Mark an op as needing special printing (`opMarkSpecialPrint`).
    pub fn op_mark_special_print(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_additional_flag(oaf::SPECIAL_PRINT);
    }

    /// Mark an op as not collapsible (`opMarkNoCollapse`).
    pub fn op_mark_no_collapse(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::NOCOLLAPSE);
    }

    /// Mark that the constant-pool record of an op was visited (`opMarkCpoolTransformed`).
    pub fn op_mark_cpool_transformed(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_additional_flag(oaf::IS_CPOOL_TRANSFORMED);
    }

    /// Mark an op as having a boolean output (`opMarkCalculatedBool`).
    pub fn op_mark_calculated_bool(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::CALCULATED_BOOL);
    }

    /// Mark an op as a `LOAD`/`STORE` from a spacebase pointer (`opMarkSpacebasePtr`).
    pub fn op_mark_spacebase_ptr(&mut self, op: OpId) {
        self.graph.ir.obank[op].set_flag(of::SPACEBASE_PTR);
    }

    /// Unmark an op as using a spacebase pointer (`opClearSpacebasePtr`).
    pub fn op_clear_spacebase_ptr(&mut self, op: OpId) {
        self.graph.ir.obank[op].clear_flag(of::SPACEBASE_PTR);
    }

    /// Flip the output condition of a `CBRANCH` (`opFlipCondition`).
    pub fn op_flip_condition(&mut self, op: OpId) {
        self.graph.ir.obank[op].flip_flag(of::BOOLEAN_FLIP);
    }

    /// Insert a dead op after another dead op (`opDeadInsertAfter`).
    ///
    /// # Errors
    /// Either op is not dead.
    pub fn op_dead_insert_after(&mut self, op: OpId, prev: OpId) -> CoreResult<()> {
        self.graph.ir.obank.insert_after_dead(op, prev)
    }

    /// Free the resources of a dead op (`opDeadAndGone`).
    ///
    /// # Errors
    /// The op is not dead.
    pub fn op_dead_and_gone(&mut self, op: OpId) -> CoreResult<()> {
        self.graph.ir.obank.destroy(op)
    }

    /// Delete every dead op (`clearDeadOps`).
    pub fn clear_dead_ops(&mut self) {
        self.graph.ir.obank.destroy_dead();
    }

    /// Look up an op by an instruction address (`target`): the first op of the instruction there.
    pub fn target(&self, addr: crate::decompiler::core::address::Address) -> Option<OpId> {
        self.graph.ir.obank.target_at(addr)
    }

    /// Find the op with the given sequence number (`findOp`).
    pub fn find_op(&self, sq: crate::decompiler::core::address::SeqNum) -> Option<OpId> {
        self.graph.ir.obank.find_op(sq)
    }
}
