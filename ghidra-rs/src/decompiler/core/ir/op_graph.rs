//! The varnode and op arenas together, with the low-level graph-editing primitives of
//! `funcdata_op.cc` / `funcdata_varnode.cc`.
//!
//! [`IrGraph`] is the part of `Funcdata` that the data-flow graph is made of: a [`VarnodeBank`]
//! and a [`PcodeOpBank`]. `Funcdata` (D13) embeds it and adds the symbol table, the block graph
//! and the rest. Every method here keeps the two arenas consistent with each other, which is what
//! the banks cannot do alone: a varnode's `descend` list and `def`, an op's `output` and inputs,
//! the varnode indexes' keys (the defining op's `SeqNum`), and the op's `INDIRECT` target.
//!
//! Only the primitives that need no block graph are here. Inserting an op into a basic block,
//! removing it, destroying it with its block links (`opInsert`, `opUninsert`, `opUnlink`,
//! `opDestroy`, ...) belong to D7/D14, which own the block arena.
//!
//! Bank calls that need an [`OpLinks`](super::op_view::OpLinks) pass the op arena with
//! [`NoBlocks`]: they read sequence numbers, outputs and input slots, never block indexes.
//!
//! # What the C++ does here that this port leaves to later tasks
//!
//! `Funcdata::opSetOutput` calls `setVarnodeProperties` (symbol-table flags, D11/D13);
//! `opSetInput` copies the symbol of a replaced constant (`copySymbol`, D11); `newConstant` and
//! `newVarnodeIop` call `assignHigh` (D11b).

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory};
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::op_bank::{iop_offset, op_from_iop_offset, PcodeOpBank};
use super::op_flags::op_flags as of;
use super::pcode_op::NoBlocks;
use super::varnode_bank::VarnodeBank;

/// Size of an `iop` varnode: `sizeof(PcodeOp *)` in the C++ build this port matches.
pub const IOP_SIZE: i32 = 8;

/// A function's varnode and op arenas, plus the edits that touch both.
#[derive(Debug)]
pub struct IrGraph {
    /// The varnodes and their sorted indexes (`vbank`).
    pub vbank: VarnodeBank,
    /// The ops and their indexes (`obank`).
    pub obank: PcodeOpBank,
}

impl IrGraph {
    /// An empty graph. Temporaries are allocated in `uniq_space` from `uniq_base`
    /// (see [`VarnodeBank::new`]).
    pub fn new(uniq_space: SpaceId, uniq_base: u64) -> IrGraph {
        IrGraph { vbank: VarnodeBank::new(uniq_space, uniq_base), obank: PcodeOpBank::new() }
    }

    // ---- creation --------------------------------------------------------------------------

    /// Allocate an op with `inputs` empty slots at address `pc` (`newOp(inputs, pc)`).
    pub fn new_op(&mut self, inputs: usize, pc: Address) -> OpId {
        self.obank.create(inputs, pc)
    }

    /// Allocate an op with a specific sequence number, typically for cloning
    /// (`newOp(inputs, sq)`).
    ///
    /// # Errors
    /// An op with that sequence number already exists.
    pub fn new_op_seq(&mut self, inputs: usize, sq: SeqNum) -> CoreResult<OpId> {
        self.obank.create_with_seq(inputs, sq)
    }

    /// Allocate a constant varnode (`newConstant`).
    pub fn new_constant(
        &mut self,
        size: i32,
        val: u64,
        types: &mut TypeFactory,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let ct = types.get_base(size, Metatype::Unknown)?;
        Ok(self.vbank.create(size, Address::new(SpaceId::CONSTANT, val), ct, mgr))
    }

    /// Allocate the `iop` varnode that refers to `op` (`newVarnodeIop`).
    ///
    /// # Errors
    /// The manager has no `iop` space.
    pub fn new_varnode_iop(
        &mut self,
        op: OpId,
        types: &mut TypeFactory,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let iop = mgr.iop_space().ok_or_else(|| CoreError::low("No iop space is defined"))?;
        let ct = types.get_base(IOP_SIZE, Metatype::Unknown)?;
        Ok(self.vbank.create(IOP_SIZE, Address::new(iop, iop_offset(op)), ct, mgr))
    }

    // ---- op-codes ---------------------------------------------------------------------------

    /// Set the op-code of an op (`opSetOpcode`).
    pub fn op_set_opcode(&mut self, op: OpId, opc: OpCode) {
        self.obank.change_opcode(op, opc);
    }

    /// Mark a `RETURN` as a halt of one of the given kinds (`opMarkHalt`).
    ///
    /// # Errors
    /// The op is not a `RETURN`, or `flag` holds none of `halt`, `badinstruction`,
    /// `unimplemented`, `noreturn`, `missing`.
    pub fn op_mark_halt(&mut self, op: OpId, flag: u32) -> CoreResult<()> {
        if self.obank[op].code() != OpCode::CpuiReturn {
            return Err(CoreError::low("Only RETURN pcode ops can be marked as halt"));
        }
        let flag = flag & of::HALT_TYPE;
        if flag == 0 {
            return Err(CoreError::low("Bad halt flag"));
        }
        self.obank[op].set_flag(flag);
        Ok(())
    }

    // ---- outputs ----------------------------------------------------------------------------

    /// Make the output of `op` free without deleting it (`opUnsetOutput`).
    pub fn op_unset_output(&mut self, op: OpId) {
        let Some(vn) = self.obank[op].output() else {
            return; // Nothing to do
        };
        self.obank[op].set_output(None); // This must come before make_free
        self.vbank.make_free(vn);
        self.vbank[vn].clear_cover();
    }

    /// Set the output of `op` (`opSetOutput`). Returns the varnode that now is the output, which
    /// differs from `vn` if an equal varnode (same location, size and defining `SeqNum`) already
    /// existed and absorbed it.
    ///
    /// # Errors
    /// The varnode is not free or is constant.
    pub fn op_set_output(
        &mut self,
        op: OpId,
        vn: VarnodeId,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        if Some(vn) == self.obank[op].output() {
            return Ok(vn); // Already set to this vn
        }
        if self.obank[op].output().is_some() {
            self.op_unset_output(op);
        }
        if let Some(def) = self.vbank[vn].def() {
            // This varnode is already an output
            self.op_unset_output(def);
        }
        let IrGraph { vbank, obank } = self;
        let vn = vbank.set_def(vn, op, &mut obank.view_mut(NoBlocks), mgr)?;
        obank[op].set_output(Some(vn));
        Ok(vn)
    }

    // ---- inputs -----------------------------------------------------------------------------

    /// Keep the cached `INDIRECT` target current after input 1 changed: the op that the `iop`
    /// varnode in input 1 refers to, if it is one.
    fn refresh_iop_target(&mut self, op: OpId, mgr: &AddrSpaceManager) {
        let target = self.obank[op].inputs().get(1).copied().flatten().and_then(|vn| {
            let v = &self.vbank[vn];
            let is_iop = mgr.get_space(v.space()).is_some_and(|s| s.space_type() == SpaceType::Iop);
            is_iop.then(|| op_from_iop_offset(v.offset()))
        });
        self.obank.set_indirect_target(op, target);
    }

    /// Unlink the varnode in an input slot from the op (`opUnsetInput`). The slot stays, empty.
    pub fn op_unset_input(&mut self, op: OpId, slot: usize, mgr: &AddrSpaceManager) {
        let Some(vn) = self.obank[op].input(slot) else {
            return;
        };
        self.vbank[vn].erase_descend(op);
        self.obank[op].clear_input(slot); // Must be called AFTER erase_descend
        if slot == 1 {
            self.refresh_iop_target(op, mgr);
        }
    }

    /// Set an input slot of `op` (`opSetInput`). A constant that already has a reader is not
    /// shared: a fresh constant of the same value is created and used instead, so every constant
    /// has exactly one descendant (a spacebase constant excepted).
    ///
    /// The fresh constant takes `types.get_base(size, Unknown)`, as `newConstant` does; the
    /// symbol of the replaced constant is not copied (D11).
    ///
    /// # Errors
    /// Adding the reader to a free varnode that already has one (`Free varnode has multiple
    /// descendants`).
    pub fn op_set_input(
        &mut self,
        op: OpId,
        vn: VarnodeId,
        slot: usize,
        types: &mut TypeFactory,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<()> {
        if Some(vn) == self.obank[op].input(slot) {
            return Ok(()); // Already set to this vn
        }
        let mut vn = vn;
        let v = &self.vbank[vn];
        if v.is_constant() && !v.has_no_descend() && !v.is_spacebase() {
            // Constants should have only one descendant, unless they are a spacebase
            let (size, off) = (v.size(), v.offset());
            vn = self.new_constant(size, off, types, mgr)?;
        }
        if self.obank[op].input(slot).is_some() {
            self.op_unset_input(op, slot, mgr);
        }
        self.vbank[vn].add_descend(op)?; // Add this op to the list of vn's descendants
        self.obank[op].set_input(vn, slot); // op must be up to date AFTER add_descend
        if slot == 1 {
            self.refresh_iop_target(op, mgr);
        }
        Ok(())
    }

    /// Swap two input slots (`opSwapInput`).
    pub fn op_swap_input(&mut self, op: OpId, slot1: usize, slot2: usize, mgr: &AddrSpaceManager) {
        self.obank[op].swap_inputs(slot1, slot2);
        if slot1 == 1 || slot2 == 1 {
            self.refresh_iop_target(op, mgr);
        }
    }

    /// Replace all the inputs of `op` with `vvec` (`opSetAllInput`): the old inputs are unlinked,
    /// the slots resized, the new ones linked.
    ///
    /// # Errors
    /// As [`op_set_input`](Self::op_set_input).
    pub fn op_set_all_input(
        &mut self,
        op: OpId,
        vvec: &[VarnodeId],
        types: &mut TypeFactory,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<()> {
        for i in 0..self.obank[op].num_input() {
            if self.obank[op].input(i).is_some() {
                self.op_unset_input(op, i, mgr);
            }
        }
        self.obank[op].set_num_inputs(vvec.len());
        self.refresh_iop_target(op, mgr);
        for (i, &vn) in vvec.iter().enumerate() {
            self.op_set_input(op, vn, i, types, mgr)?;
        }
        Ok(())
    }

    /// Unlink and remove an input slot; later slots move down by one (`opRemoveInput`).
    pub fn op_remove_input(&mut self, op: OpId, slot: usize, mgr: &AddrSpaceManager) {
        self.op_unset_input(op, slot, mgr);
        self.obank[op].remove_input(slot);
        self.refresh_iop_target(op, mgr);
    }

    /// Insert `vn` as a new input at `slot`; the slots from `slot` on move up by one
    /// (`opInsertInput`).
    ///
    /// # Errors
    /// As [`op_set_input`](Self::op_set_input).
    pub fn op_insert_input(
        &mut self,
        op: OpId,
        vn: VarnodeId,
        slot: usize,
        types: &mut TypeFactory,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<()> {
        self.obank[op].insert_input(slot);
        self.refresh_iop_target(op, mgr);
        self.op_set_input(op, vn, slot, types, mgr)
    }

    // ---- destruction ----------------------------------------------------------------------------

    /// Delete a varnode, severing it from the ops that read or define it
    /// (`Funcdata::destroyVarnode`).
    pub fn destroy_varnode(&mut self, vn: VarnodeId) -> CoreResult<()> {
        let readers: Vec<OpId> = self.vbank[vn].descend().to_vec();
        for op in readers {
            if let Some(slot) = self.obank[op].get_slot(vn) {
                self.obank[op].clear_input(slot);
            }
        }
        if let Some(def) = self.vbank[vn].def() {
            self.obank[def].set_output(None);
        }
        // The bank's indexes are keyed on the varnode's state, so it must be made free (which
        // removes it from the indexes under its current key) before it can be destroyed.
        self.vbank.make_free(vn);
        self.vbank[vn].destroy_descend();
        self.vbank.destroy(vn)?;
        Ok(())
    }

    /// Destroy a dead op that is unlinked from everything else, with all its input and output
    /// varnodes (`opDestroyRaw`).
    ///
    /// # Errors
    /// The op is not dead.
    pub fn op_destroy_raw(&mut self, op: OpId) -> CoreResult<()> {
        if !self.obank[op].is_dead() {
            return Err(CoreError::low("Deleting integrated op"));
        }
        let inputs: Vec<VarnodeId> = self.obank[op].inputs().iter().flatten().copied().collect();
        for vn in inputs {
            if self.vbank.get(vn).is_some() {
                self.destroy_varnode(vn)?;
            }
        }
        if let Some(out) = self.obank[op].output() {
            if self.vbank.get(out).is_some() {
                self.destroy_varnode(out)?;
            }
        }
        self.obank.destroy(op)
    }

    /// Check the consistency of the two arenas against each other and of the varnode indexes:
    /// every reader recorded in a varnode's `descend` reads it in some slot, every op input is
    /// listed in the varnode's `descend` the right number of times, and `def` and `output` agree.
    ///
    /// # Errors
    /// The first inconsistency found.
    pub fn verify_integrity(&self) -> CoreResult<()> {
        self.vbank.verify_integrity()?;
        for op in self.obank.iter_all() {
            let o = &self.obank[op];
            if let Some(out) = o.output() {
                if self.vbank[out].def() != Some(op) {
                    return Err(CoreError::low("Op output varnode does not name the op as its def"));
                }
            }
            for vn in o.inputs().iter().flatten() {
                let reads = o.inputs().iter().filter(|i| **i == Some(*vn)).count();
                let listed = self.vbank[*vn].descend().iter().filter(|&&d| d == op).count();
                if reads != listed {
                    return Err(CoreError::low("Op input and varnode descend lists disagree"));
                }
            }
        }
        for vn in self.vbank.iter_loc() {
            let v = &self.vbank[vn];
            if let Some(def) = v.def() {
                if self.obank[def].output() != Some(vn) {
                    return Err(CoreError::low("Varnode def does not name the varnode as output"));
                }
            }
            for &d in v.descend() {
                if self.obank[d].get_slot(vn).is_none() {
                    return Err(CoreError::low("Varnode descendant does not read the varnode"));
                }
            }
        }
        Ok(())
    }
}
