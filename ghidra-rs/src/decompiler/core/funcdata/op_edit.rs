//! The rest of `funcdata_op.cc` that builds and edits ops (task D14): the primitives D13 did not
//! need, stack references, boolean negation, `PTRADD` undoing, op cloning, `INDIRECT` creation,
//! flow overrides and the iteration views of the op bank (`beginOp`/`endOp`).
//!
//! Everything here follows the convention of D13: `env` is the first parameter after the
//! receiver, ids are copied out before a mutation, and an op that C++ addresses by a
//! `list<PcodeOp *>::iterator` is addressed by the op it goes *before* (`Option<OpId>`).

use crate::decompiler::core::address::{calc_mask, Address};
use crate::decompiler::core::database::PcodeOverride;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{
    pcode_op_flags as of, varnode_flags as vf, BlockId, OpId, VarnodeId,
};
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    // ---- the op bank views (`beginOp`/`endOp`) ----------------------------------------------------

    /// The live ops with the given op-code, in creation order (`beginOp(opc)`..`endOp(opc)`).
    pub fn ops_by_code(&self, opc: OpCode) -> impl Iterator<Item = OpId> + '_ {
        self.graph.ir.obank.iter_opcode(opc)
    }

    /// The ops that are in basic blocks (`beginOpAlive`..`endOpAlive`).
    pub fn ops_alive(&self) -> impl Iterator<Item = OpId> + '_ {
        self.graph.ir.obank.iter_alive()
    }

    /// The ops that have been created but are not in a block (`beginOpDead`..`endOpDead`).
    pub fn ops_dead(&self) -> impl Iterator<Item = OpId> + '_ {
        self.graph.ir.obank.iter_dead()
    }

    /// Every op, by sequence number (`beginOpAll`..`endOpAll`).
    pub fn ops_all(&self) -> impl DoubleEndedIterator<Item = OpId> + '_ {
        self.graph.ir.obank.iter_all()
    }

    /// The ops of the instruction at an address, by sequence number (`beginOp(addr)`..`endOp(addr)`).
    pub fn ops_at(&self, addr: Address) -> impl DoubleEndedIterator<Item = OpId> + '_ {
        self.graph.ir.obank.iter_addr(addr)
    }

    // ---- primitives -------------------------------------------------------------------------------

    /// Swap two input slots of `op` (`opSwapInput`).
    pub fn op_swap_input(&mut self, env: &FuncEnv<'_, '_>, op: OpId, slot1: usize, slot2: usize) {
        self.graph.ir.op_swap_input(op, slot1, slot2, env.arch.spaces());
    }

    /// Insert the dead `op` into block `bl` immediately before `before` (at the end if `None`)
    /// (`opInsert`).
    ///
    /// # Errors
    /// The op is not dead, or `bl` is not a basic block.
    pub fn op_insert(&mut self, op: OpId, bl: BlockId, before: Option<OpId>) -> CoreResult<()> {
        self.graph.op_insert(op, bl, before)
    }

    /// Take `op` out of its basic block and put it in the dead list (`opUninsert`).
    ///
    /// # Errors
    /// The op is not in a block.
    pub fn op_uninsert(&mut self, op: OpId) -> CoreResult<()> {
        self.graph.op_uninsert(op)
    }

    /// Extricate `op` from all its varnodes and from its basic block, leaving it dead
    /// (`opUnlink`). Block connections are not changed.
    ///
    /// # Errors
    /// As [`op_uninsert`](Self::op_uninsert).
    pub fn op_unlink(&mut self, env: &FuncEnv<'_, '_>, op: OpId) -> CoreResult<()> {
        self.graph.op_unlink(op, env.arch.spaces())
    }

    /// Destroy a dead op that is unlinked from everything else, together with its input and
    /// output varnodes (`opDestroyRaw`).
    ///
    /// # Errors
    /// The op is not dead, or a varnode cannot be destroyed.
    pub fn op_destroy_raw(&mut self, op: OpId) -> CoreResult<()> {
        if !self.graph.ir.obank[op].is_dead() {
            return Err(CoreError::low("Deleting integrated op"));
        }
        let inputs: Vec<VarnodeId> = self.graph.ir.obank[op].inputs().iter().flatten().copied().collect();
        for vn in inputs {
            if self.graph.ir.vbank.get(vn).is_some() {
                self.destroy_varnode(vn)?;
            }
        }
        if let Some(out) = self.graph.ir.obank[op].output() {
            if self.graph.ir.vbank.get(out).is_some() {
                self.destroy_varnode(out)?;
            }
        }
        self.graph.ir.obank.destroy(op)
    }

    // ---- stack references -------------------------------------------------------------------------

    /// Create an `INT_ADD` that calculates an offset to the spacebase register of `spc`
    /// (`createStackRef`). `stackptr` is a previously made reference to the register; if `None` a
    /// new one is created. `op` is the insertion point, and the new ops come after it if
    /// `insertafter`. If the container of `spc` has a segment op, a `SEGMENTOP` is appended.
    /// Returns the unique varnode holding the calculated pointer.
    ///
    /// # Errors
    /// `spc` has no base register or no container, or a varnode or op cannot be created.
    pub fn create_stack_ref(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        off: u64,
        op: OpId,
        stackptr: Option<VarnodeId>,
        insertafter: bool,
    ) -> CoreResult<VarnodeId> {
        // Calculate CURRENT stackpointer as base for relative offset
        let stackptr = match stackptr {
            Some(sp) => sp, // Reusing an old reference to the stack pointer
            None => self.new_spacebase_ptr(env, spc)?,
        };
        let addrsize = self.graph.ir.vbank[stackptr].size();
        let pc = self.graph.ir.obank[op].addr();
        let addop = self.new_op(2, pc);
        self.op_set_opcode(addop, OpCode::CpuiIntAdd);
        let mut addout = self.new_unique_out(env, addrsize, addop)?;
        self.op_set_input(env, addop, stackptr, 0)?;
        let word_size = env.arch.spaces().space(spc).word_size();
        let off = AddrSpace::byte_to_address(off, word_size);
        let offvn = self.new_constant(env, addrsize, off)?;
        self.op_set_input(env, addop, offvn, 1)?;
        if insertafter {
            self.op_insert_after(addop, op)?;
        } else {
            self.op_insert_before(addop, op)?;
        }

        let containerid = env
            .arch
            .spaces()
            .space(spc)
            .contain()
            .ok_or_else(|| CoreError::low("Stack space has no container"))?;
        let base_size = env.arch.userops().segment_op(containerid.index()).map(|(_, seg)| seg.base_size());
        if let Some(base_size) = base_size {
            let segop = self.new_op(3, pc);
            self.op_set_opcode(segop, OpCode::CpuiSegmentop);
            let container_addr_size = env.arch.spaces().space(containerid).addr_size() as i32;
            let segout = self.new_unique_out(env, container_addr_size, segop)?;
            let spacevn = self.new_varnode_space(env, containerid)?;
            self.op_set_input(env, segop, spacevn, 0)?;
            let basevn = self.new_constant(env, base_size, 0)?;
            self.op_set_input(env, segop, basevn, 1)?;
            self.op_set_input(env, segop, addout, 2)?;
            // Make sure -segop- comes after -addop- regardless if before/after -op-
            self.op_insert_after(segop, addop)?;
            addout = segout;
        }
        Ok(addout)
    }

    /// Create a `STORE` at an offset relative to the spacebase register of `spc`
    /// (`opStackStore`). The value being stored must still be set (input 2) by the caller.
    ///
    /// # Errors
    /// As [`create_stack_ref`](Self::create_stack_ref).
    pub fn op_stack_store(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        off: u64,
        op: OpId,
        insertafter: bool,
    ) -> CoreResult<OpId> {
        // Calculate CURRENT stackpointer as base for relative offset
        let addout = self.create_stack_ref(env, spc, off, op, None, insertafter)?;
        let pc = self.graph.ir.obank[op].addr();
        let storeop = self.new_op(3, pc);
        self.op_set_opcode(storeop, OpCode::CpuiStore);
        let container = Self::container_of(env, spc)?;
        let spacevn = self.new_varnode_space(env, container)?;
        self.op_set_input(env, storeop, spacevn, 0)?;
        self.op_set_input(env, storeop, addout, 1)?;
        let after = self.def_of(addout)?;
        // STORE comes after stack building op, regardless of -insertafter-
        self.op_insert_after(storeop, after)?;
        Ok(storeop)
    }

    /// Create a `LOAD` of `sz` bytes at an offset relative to the spacebase register of `spc`
    /// (`opStackLoad`). `stackref` is a previously made reference to the register, if any.
    /// Returns the unique varnode holding the loaded value.
    ///
    /// # Errors
    /// As [`create_stack_ref`](Self::create_stack_ref).
    pub fn op_stack_load(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        off: u64,
        sz: i32,
        op: OpId,
        stackref: Option<VarnodeId>,
        insertafter: bool,
    ) -> CoreResult<VarnodeId> {
        let addout = self.create_stack_ref(env, spc, off, op, stackref, insertafter)?;
        let pc = self.graph.ir.obank[op].addr();
        let loadop = self.new_op(2, pc);
        self.op_set_opcode(loadop, OpCode::CpuiLoad);
        let container = Self::container_of(env, spc)?;
        let spacevn = self.new_varnode_space(env, container)?;
        self.op_set_input(env, loadop, spacevn, 0)?;
        self.op_set_input(env, loadop, addout, 1)?;
        let res = self.new_unique_out(env, sz, loadop)?;
        let after = self.def_of(addout)?;
        // LOAD comes after stack building op, regardless of -insertafter-
        self.op_insert_after(loadop, after)?;
        Ok(res)
    }

    fn container_of(env: &FuncEnvMut<'_, '_>, spc: SpaceId) -> CoreResult<SpaceId> {
        env.arch
            .spaces()
            .space(spc)
            .contain()
            .ok_or_else(|| CoreError::low("Stack space has no container"))
    }

    fn def_of(&self, vn: VarnodeId) -> CoreResult<OpId> {
        self.graph.ir.vbank[vn]
            .def()
            .ok_or_else(|| CoreError::low("Stack reference is not defined by an op"))
    }

    // ---- boolean negation, PTRADD ------------------------------------------------------------------

    /// Construct the boolean negation of `vn` in a temporary register (`opBoolNegate`), inserted
    /// before (or, with `insertafter`, after) `op`. Returns the result varnode.
    ///
    /// # Errors
    /// A varnode or op cannot be created.
    pub fn op_bool_negate(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        op: OpId,
        insertafter: bool,
    ) -> CoreResult<VarnodeId> {
        let pc = self.graph.ir.obank[op].addr();
        let negateop = self.new_op(1, pc);
        self.op_set_opcode(negateop, OpCode::CpuiBoolNegate);
        let resvn = self.new_unique_out(env, 1, negateop)?;
        self.op_set_input(env, negateop, vn, 0)?;
        if insertafter {
            self.op_insert_after(negateop, op)?;
        } else {
            self.op_insert_before(negateop, op)?;
        }
        Ok(resvn)
    }

    /// Convert a `PTRADD` back into the equivalent `INT_ADD`, which may need an `INT_MULT`
    /// (`opUndoPtradd`). With `finalize`, a new op's output is marked implicit and typed, and a
    /// new constant gets the read-facing type of the one it replaces.
    ///
    /// # Errors
    /// A varnode or op cannot be created, or `op` is not a `PTRADD`.
    pub fn op_undo_ptradd(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId, finalize: bool) -> CoreResult<()> {
        let multvn = self.graph.ir.obank[op]
            .input(2)
            .ok_or_else(|| CoreError::low("PTRADD without a size input"))?;
        let mult_size = self.graph.ir.vbank[multvn].offset(); // Size the PTRADD thinks we are pointing

        self.op_remove_input(&env.view(), op, 2);
        self.op_set_opcode(op, OpCode::CpuiIntAdd);
        if mult_size == 1 {
            return Ok(()); // If no multiplier, we are done
        }
        let offvn = self.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("PTRADD without an offset"))?;
        if self.graph.ir.vbank[offvn].is_constant() {
            let size = self.graph.ir.vbank[offvn].size();
            let newval = mult_size.wrapping_mul(self.graph.ir.vbank[offvn].offset()) & calc_mask(size);
            let newoffvn = self.new_constant(env, size, newval)?;
            if finalize {
                let ty = self.op_context(env).type_read_facing(offvn, op)?;
                self.highs.set_varnode_type(&mut self.graph.ir.vbank, newoffvn, ty);
            }
            return self.op_set_input(env, op, newoffvn, 1);
        }
        let pc = self.graph.ir.obank[op].addr();
        let multop = self.new_op(2, pc);
        self.op_set_opcode(multop, OpCode::CpuiIntMult);
        let size = self.graph.ir.vbank[offvn].size();
        let addvn = self.new_unique_out(env, size, multop)?;
        if finalize {
            let ty = self.graph.ir.vbank[multvn].ty();
            self.highs.set_varnode_type(&mut self.graph.ir.vbank, addvn, ty);
            self.highs.set_varnode_flags(&mut self.graph.ir.vbank, addvn, vf::IMPLIED);
        }
        self.op_set_input(env, multop, offvn, 0)?;
        self.op_set_input(env, multop, multvn, 1)?;
        self.op_set_input(env, op, addvn, 1)?;
        self.op_insert_before(multop, op)
    }

    /// Make a clone of `op`, copying its control-flow properties but not its data-type
    /// (`cloneOp`). `seq` is the (possibly custom) sequence number of the clone.
    ///
    /// # Errors
    /// An op with that sequence number exists, or a varnode cannot be attached.
    pub fn clone_op(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId, seq: crate::decompiler::core::address::SeqNum) -> CoreResult<OpId> {
        let ninputs = self.graph.ir.obank[op].num_input();
        let newop = self.new_op_seq(ninputs, seq)?;
        let code = self.graph.ir.obank[op].code();
        self.op_set_opcode(newop, code);
        let fl = self.graph.ir.obank[op].flags() & (of::STARTMARK | of::STARTBASIC);
        self.graph.ir.obank[newop].set_flag(fl);
        if let Some(out) = self.graph.ir.obank[op].output() {
            let cloned = self.clone_varnode(&env.view(), out);
            self.op_set_output(env, newop, cloned)?;
        }
        for i in 0..ninputs {
            let Some(vn) = self.graph.ir.obank[op].input(i) else { continue };
            let cloned = self.clone_varnode(&env.view(), vn);
            self.op_set_input(env, newop, cloned, i)?;
        }
        Ok(newop)
    }

    // ---- INDIRECT ---------------------------------------------------------------------------------

    /// Create an `INDIRECT` around `indeffect`, an op with an indirect effect on the storage
    /// `addr`/`sz` (`newIndirectOp`). An output is created automatically; `extra_flags` are extra
    /// `PcodeOp` flags put on the `INDIRECT`.
    ///
    /// # Errors
    /// A varnode or op cannot be created.
    pub fn new_indirect_op(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        indeffect: OpId,
        addr: &Address,
        sz: i32,
        extra_flags: u32,
    ) -> CoreResult<OpId> {
        let newin = self.new_varnode(env, sz, addr, None)?;
        let pc = self.graph.ir.obank[indeffect].addr();
        let newop = self.new_op(2, pc);
        self.graph.ir.obank[newop].set_flag(extra_flags);
        self.new_varnode_out(env, sz, addr, newop)?;
        self.op_set_opcode(newop, OpCode::CpuiIndirect);
        self.op_set_input(env, newop, newin, 0)?;
        let iop = self.new_varnode_iop(env, indeffect)?;
        self.op_set_input(env, newop, iop, 1)?;
        self.op_insert_before(newop, indeffect)?;
        Ok(newop)
    }

    /// Create an `INDIRECT` that *indirectly creates* a varnode (`newIndirectCreation`): there is
    /// no data-flow before it and the value is not explicitly calculable. `possibleout` is `true`
    /// if the output should be treated as a direct write.
    ///
    /// # Errors
    /// A varnode or op cannot be created.
    pub fn new_indirect_creation(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        indeffect: OpId,
        addr: &Address,
        sz: i32,
        possibleout: bool,
    ) -> CoreResult<OpId> {
        let newin = self.new_constant(env, sz, 0)?;
        let pc = self.graph.ir.obank[indeffect].addr();
        let newop = self.new_op(2, pc);
        self.graph.ir.obank[newop].set_flag(of::INDIRECT_CREATION);
        let newout = self.new_varnode_out(env, sz, addr, newop)?;
        if !possibleout {
            self.graph.ir.vbank[newin].set_flags(vf::INDIRECT_CREATION);
        }
        self.graph.ir.vbank[newout].set_flags(vf::INDIRECT_CREATION);
        self.op_set_opcode(newop, OpCode::CpuiIndirect);
        self.op_set_input(env, newop, newin, 0)?;
        let iop = self.new_varnode_iop(env, indeffect)?;
        self.op_set_input(env, newop, iop, 1)?;
        self.op_insert_before(newop, indeffect)?;
        Ok(newop)
    }

    /// Mark the data-flow through an existing `INDIRECT` as indirectly created
    /// (`markIndirectCreation`). `possible_output` is `true` if it is a possible call output.
    ///
    /// # Errors
    /// The `INDIRECT` is not well formed: it has no output, or input 0 is not a constant.
    pub fn mark_indirect_creation(&mut self, indop: OpId, possible_output: bool) -> CoreResult<()> {
        let outvn = self.graph.ir.obank[indop]
            .output()
            .ok_or_else(|| CoreError::low("Indirect creation not properly formed"))?;
        let in0 = self.graph.ir.obank[indop]
            .input(0)
            .ok_or_else(|| CoreError::low("Indirect creation not properly formed"))?;
        self.graph.ir.obank[indop].set_flag(of::INDIRECT_CREATION);
        if !self.graph.ir.vbank[in0].is_constant() {
            return Err(CoreError::low("Indirect creation not properly formed"));
        }
        if !possible_output {
            self.graph.ir.vbank[in0].set_flags(vf::INDIRECT_CREATION);
        }
        self.graph.ir.vbank[outvn].set_flags(vf::INDIRECT_CREATION);
        Ok(())
    }

    // ---- flow overrides ---------------------------------------------------------------------------

    /// Find the primary branch operation of the instruction at `addr` (`findPrimaryBranch`). The
    /// caller says whether to expect a branch, a call, a `CALLOTHER` or a return.
    pub fn find_primary_branch(
        &self,
        addr: Address,
        find_branch: bool,
        find_call: bool,
        find_callother: bool,
        find_return: bool,
    ) -> Option<OpId> {
        for op in self.ops_at(addr) {
            let o = &self.graph.ir.obank[op];
            if !(o.is_call_or_branch() || o.is_flow_break()) {
                continue;
            }
            let opc = o.code();
            if find_branch && matches!(opc, OpCode::CpuiBranch | OpCode::CpuiCbranch) {
                let internal = o.input(0).is_some_and(|vn| self.graph.ir.vbank[vn].is_constant());
                if !internal {
                    return Some(op); // Make sure this is not an internal branch
                }
            }
            if find_branch && opc == OpCode::CpuiBranchind {
                return Some(op);
            }
            if find_call && matches!(opc, OpCode::CpuiCall | OpCode::CpuiCallind) {
                return Some(op);
            }
            if find_return && opc == OpCode::CpuiReturn {
                return Some(op);
            }
            if find_callother && opc == OpCode::CpuiCallother {
                return Some(op);
            }
        }
        None
    }

    /// Override the raw p-code of the instruction at `addr` (`Override::Record::performOverride`):
    /// the (still dead) primary branch op is rewritten according to the override.
    ///
    /// # Errors
    /// No suitable dead op was found, or the override is not supported for that op.
    pub fn perform_pcode_override(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        addr: Address,
        ov: &PcodeOverride,
    ) -> CoreResult<()> {
        let (what, found) = match ov {
            PcodeOverride::Branch => ("BRANCH override", self.find_primary_branch(addr, false, true, false, true)),
            PcodeOverride::Call => ("CALL override", self.find_primary_branch(addr, true, false, false, true)),
            PcodeOverride::CallReturn => ("CALL_RETURN override", self.find_primary_branch(addr, true, true, false, true)),
            PcodeOverride::Return => ("RETURN override", self.find_primary_branch(addr, true, true, false, false)),
            PcodeOverride::CallotherCall(_) => {
                ("CALLOTHER->CALL override", self.find_primary_branch(addr, false, false, true, false))
            }
            PcodeOverride::CallotherBranch(_) => {
                ("CALLOTHER->BRANCH override", self.find_primary_branch(addr, false, false, true, false))
            }
            PcodeOverride::CallCall(_) => {
                ("CALL destination override", self.find_primary_branch(addr, false, true, false, false))
            }
        };
        let op = match found {
            Some(op) if self.graph.ir.obank[op].is_dead() => op,
            _ => return Err(CoreError::low(format!("Could not apply {what}"))),
        };
        let opc = self.graph.ir.obank[op].code();
        match ov {
            PcodeOverride::Branch => match opc {
                OpCode::CpuiCall => self.op_set_opcode(op, OpCode::CpuiBranch),
                OpCode::CpuiCallind | OpCode::CpuiReturn => self.op_set_opcode(op, OpCode::CpuiBranchind),
                _ => {}
            },
            PcodeOverride::Call | PcodeOverride::CallReturn => {
                match opc {
                    OpCode::CpuiBranch => self.op_set_opcode(op, OpCode::CpuiCall),
                    OpCode::CpuiBranchind | OpCode::CpuiReturn => self.op_set_opcode(op, OpCode::CpuiCallind),
                    OpCode::CpuiCbranch => {
                        return Err(CoreError::low("Do not currently support CBRANCH overrides"));
                    }
                    _ => {}
                }
                if *ov == PcodeOverride::CallReturn {
                    // Insert a new return op after call
                    let new_return = self.new_op(1, addr);
                    self.op_set_opcode(new_return, OpCode::CpuiReturn);
                    let zero = self.new_constant(env, 1, 0)?;
                    self.op_set_input(env, new_return, zero, 0)?;
                    self.op_dead_insert_after(new_return, op)?;
                }
            }
            PcodeOverride::Return => match opc {
                OpCode::CpuiBranch | OpCode::CpuiCbranch | OpCode::CpuiCall => {
                    return Err(CoreError::low("Do not currently support complex overrides"));
                }
                OpCode::CpuiBranchind | OpCode::CpuiCallind => self.op_set_opcode(op, OpCode::CpuiReturn),
                _ => {}
            },
            PcodeOverride::CallotherCall(dest) | PcodeOverride::CallCall(dest) => {
                self.op_set_opcode(op, OpCode::CpuiCall);
                let code_ref = self.new_code_ref(env, dest)?;
                self.op_set_input(env, op, code_ref, 0)?;
            }
            PcodeOverride::CallotherBranch(dest) => {
                self.op_set_opcode(op, OpCode::CpuiBranch);
                let code_ref = self.new_code_ref(env, dest)?;
                self.op_set_input(env, op, code_ref, 0)?;
            }
        }
        Ok(())
    }

    /// Push every force-goto override of the function into the block graph
    /// (`Override::applyForceGoto`). An override whose edge is not found is ignored.
    ///
    /// # Errors
    /// An edge cannot be marked.
    pub fn apply_force_goto(&mut self) -> CoreResult<()> {
        let gotos: Vec<(Address, Address)> = self.override_().force_gotos().collect();
        for (pcop, pcdest) in gotos {
            self.force_goto(&pcop, &pcdest)?;
        }
        Ok(())
    }
}
