//! The collapse of `INDIRECT` ops when the effect they model is gone, as the released 12.2
//! decompiler does it (`funcdata_op.cc`: `opCollapseIndirectsForCopy`, `opCollapseIndirectsForAlias`;
//! `funcdata_varnode.cc`: `markIndirectAliasUpdate`).
//!
//! The older source swept every `INDIRECT` on every pass (`RuleIndirectCollapse`). The release
//! instead acts on the two events that can make an `INDIRECT` collapsible: a `STORE` that has
//! become a `COPY` (the `INDIRECT`s it caused are converted at once), and a change in what may alias
//! the output of an `INDIRECT` (the op causing the effect is marked, and `RuleAliasUpdate`
//! revisits only that op).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnvMut, Funcdata};

impl Funcdata {
    /// If `vn` is defined by an `INDIRECT`, mark the op that causes the effect as having updated
    /// alias information (`markIndirectAliasUpdate`).
    pub(crate) fn mark_indirect_alias_update(&mut self, env_spaces: &crate::decompiler::core::space_manager::AddrSpaceManager, vn: VarnodeId) {
        let Some(indop) = self.graph.ir.vbank[vn].def() else { return };
        if self.graph.ir.obank[indop].code() != OpCode::CpuiIndirect {
            return;
        }
        let Some(iopvn) = self.graph.ir.obank[indop].input(1) else { return };
        let v = &self.graph.ir.vbank[iopvn];
        if env_spaces.space(v.space()).space_type() != SpaceType::Iop {
            return;
        }
        let effect_op = op_from_iop_offset(v.offset());
        self.graph.ir.obank[effect_op].set_alias_update();
    }

    /// Convert the `INDIRECT`s associated with a `STORE` that has just become a `COPY`
    /// (`opCollapseIndirectsForCopy`).
    ///
    /// The `INDIRECT`s sit right before the op. Each becomes a `COPY` (same storage), a `SUBPIECE`
    /// of the copied value (its output is properly contained in the copy's output), a `PIECE` of
    /// the copied value and the old value (partial overlap), or vanishes (no overlap).
    ///
    /// # Errors
    /// An op or varnode cannot be built.
    pub fn op_collapse_indirects_for_copy(&mut self, env: &mut FuncEnvMut<'_, '_>, copy_op: OpId) -> CoreResult<()> {
        loop {
            let Some(op) = self.graph.ir.obank.previous_op(copy_op) else { break };
            if self.graph.ir.obank[op].code() != OpCode::CpuiIndirect {
                break;
            }
            let (Some(vn1), Some(vn2)) = (self.graph.ir.obank[copy_op].output(), self.graph.ir.obank[op].output()) else {
                break;
            };
            let res = self.graph.ir.vbank[vn1].characterize_overlap(&self.graph.ir.vbank[vn2]);
            if res <= 0 {
                // No overlap with the copy: the INDIRECT is not needed
                let inv = self.input_of(op, 0)?;
                self.total_replace(env, vn2, inv)?;
                self.op_destroy(&env.view(), op)?; // Get rid of the INDIRECT
                continue;
            }
            let (size1, size2) = (self.graph.ir.vbank[vn1].size(), self.graph.ir.vbank[vn2].size());
            let (off1, off2) = (self.graph.ir.vbank[vn1].offset(), self.graph.ir.vbank[vn2].offset());
            let big = env.arch.spaces().space(self.graph.ir.vbank[vn1].space()).is_big_endian();
            if res != 2 && self.graph.ir.vbank[vn1].contains(&self.graph.ir.vbank[vn2], env.arch.spaces()) == 0 {
                // INDIRECT output is properly contained in COPY output: convert INDIRECT to a SUBPIECE
                let trunc = if big {
                    off1.wrapping_add(size1 as u64).wrapping_sub(off2.wrapping_add(size2 as u64))
                } else {
                    off2.wrapping_sub(off1)
                };
                self.op_uninsert(op)?;
                self.op_set_input(env, op, vn1, 0)?;
                let c = self.new_constant(env, 4, trunc)?;
                self.op_set_input(env, op, c, 1)?;
                self.op_set_opcode(op, OpCode::CpuiSubpiece);
                self.op_insert_after(op, copy_op)?;
                continue;
            }
            if res != 2 {
                self.indirect_partial_overlap(env, copy_op, op, vn1, vn2)?;
                continue;
            }
            // Convert INDIRECT to COPY
            self.op_uninsert(op)?;
            self.op_set_input(env, op, vn1, 0)?;
            self.op_remove_input(&env.view(), op, 1);
            self.op_set_opcode(op, OpCode::CpuiCopy);
            self.op_insert_after(op, copy_op)?;
        }
        Ok(())
    }

    /// The `INDIRECT` `op` and the output `vn1` of the `COPY` `copy_op` overlap partially: `op`
    /// becomes the `PIECE` of the part of its input that the copy does not write and the part of
    /// the copied value that overlaps its output (the middle of `opCollapseIndirectsForCopy`).
    ///
    /// The front piece is `bytes_before` long. (The released source gives it the size of the back
    /// piece, which is zero when there is no back piece: a typing slip in the source, not behavior
    /// to keep.)
    fn indirect_partial_overlap(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        copy_op: OpId,
        op: OpId,
        vn1: VarnodeId,
        vn2: VarnodeId,
    ) -> CoreResult<()> {
        let invn = self.input_of(op, 0)?;
        let mut insert_point = copy_op;
        let (size1, size2) = (self.graph.ir.vbank[vn1].size(), self.graph.ir.vbank[vn2].size());
        let (off1, off2) = (self.graph.ir.vbank[vn1].offset(), self.graph.ir.vbank[vn2].offset());
        let addr2: Address = self.graph.ir.vbank[vn2].addr();
        let big2 = env.arch.spaces().space(self.graph.ir.vbank[vn2].space()).is_big_endian();
        let big1 = env.arch.spaces().space(self.graph.ir.vbank[vn1].space()).is_big_endian();
        let bytes_before = if off2 < off1 { (off1 - off2) as i32 } else { 0 };
        let vn2end = off2.wrapping_add(size2 as u64).wrapping_sub(1);
        let vn1end = off1.wrapping_add(size1 as u64).wrapping_sub(1);
        let bytes_after = if vn2end > vn1end { (vn2end - vn1end) as i32 } else { 0 };
        let overlap = size2 - bytes_before - bytes_after;
        let mut front_vn: Option<VarnodeId> = None;
        let mut back_vn: Option<VarnodeId> = None;
        let front_slot: usize = if big2 { 0 } else { 1 };
        let pc = self.graph.ir.obank[op].addr();
        if bytes_before != 0 {
            let byte_off = if big2 { size2 - bytes_before } else { 0 };
            let sub_before = self.new_op(2, pc);
            self.op_set_opcode(sub_before, OpCode::CpuiSubpiece);
            front_vn = Some(self.new_varnode_out(env, bytes_before, &addr2, sub_before)?);
            self.op_set_input(env, sub_before, invn, 0)?;
            let c = self.new_constant(env, 4, byte_off as u64)?;
            self.op_set_input(env, sub_before, c, 1)?;
            self.op_insert_after(sub_before, insert_point)?;
            insert_point = sub_before;
        }
        if bytes_after != 0 {
            let byte_off = if big2 { 0 } else { size2 - bytes_after };
            let sub_after = self.new_op(2, pc);
            self.op_set_opcode(sub_after, OpCode::CpuiSubpiece);
            let addr = addr2.add(env.arch.spaces(), i64::from(size2 - bytes_after));
            back_vn = Some(self.new_varnode_out(env, bytes_after, &addr, sub_after)?);
            self.op_set_input(env, sub_after, invn, 0)?;
            let c = self.new_constant(env, 4, byte_off as u64)?;
            self.op_set_input(env, sub_after, c, 1)?;
            self.op_insert_after(sub_after, insert_point)?;
            insert_point = sub_after;
        }
        let other_piece = if overlap != size1 {
            let byte_off = if bytes_after == 0 {
                if big1 { size1 - overlap } else { 0 }
            } else if big1 {
                0
            } else {
                size1 - overlap
            };
            let sub_middle = self.new_op(2, pc);
            self.op_set_opcode(sub_middle, OpCode::CpuiSubpiece);
            let addr = addr2.add(env.arch.spaces(), i64::from(bytes_before));
            let piece = self.new_varnode_out(env, overlap, &addr, sub_middle)?;
            self.op_set_input(env, sub_middle, vn1, 0)?;
            let c = self.new_constant(env, 4, byte_off as u64)?;
            self.op_set_input(env, sub_middle, c, 1)?;
            self.op_insert_after(sub_middle, insert_point)?;
            insert_point = sub_middle;
            piece
        } else {
            vn1
        };
        if bytes_before == 0 {
            front_vn = Some(other_piece);
        } else if bytes_after == 0 {
            back_vn = Some(other_piece);
        } else {
            let (Some(front), Some(_)) = (front_vn, back_vn) else { unreachable!("both outer pieces exist") };
            let concat = self.new_op(2, pc);
            self.op_set_opcode(concat, OpCode::CpuiPiece);
            let new_size = self.graph.ir.vbank[front].size() + self.graph.ir.vbank[other_piece].size();
            let new_vn = self.new_varnode_out(env, new_size, &addr2, concat)?;
            self.op_set_input(env, concat, front, front_slot)?;
            self.op_set_input(env, concat, other_piece, 1 - front_slot)?;
            self.op_insert_after(concat, insert_point)?;
            front_vn = Some(new_vn);
        }
        self.op_uninsert(op)?;
        self.op_set_opcode(op, OpCode::CpuiPiece);
        if let Some(front) = front_vn {
            self.op_set_input(env, op, front, front_slot)?;
        }
        if let Some(back) = back_vn {
            self.op_set_input(env, op, back, 1 - front_slot)?;
        }
        self.op_insert_after(op, insert_point)
    }

    /// For the op with indirect effects (a `STORE` or a call), run through its `INDIRECT`s and
    /// remove those whose address can no longer be aliased (`opCollapseIndirectsForAlias`).
    ///
    /// # Errors
    /// A varnode cannot be destroyed.
    pub fn op_collapse_indirects_for_alias(&mut self, env: &mut FuncEnvMut<'_, '_>, effect_op: OpId) -> CoreResult<()> {
        self.graph.ir.obank[effect_op].clear_additional_flag(crate::decompiler::core::ir::op_addl_flags::STORE_ALIASUPDATE);
        let uses_stack_guard = self.graph.ir.obank[effect_op].uses_spacebase_ptr() && self.graph.ir.obank[effect_op].code() == OpCode::CpuiStore;
        let guard = if uses_stack_guard { self.store_guard(effect_op).cloned() } else { None };
        let mut cur = self.graph.ir.obank.previous_op(effect_op);
        while let Some(op) = cur {
            if self.graph.ir.obank[op].code() != OpCode::CpuiIndirect {
                break;
            }
            let next = self.graph.ir.obank.previous_op(op);
            let Some(out) = self.graph.ir.obank[op].output() else { break };
            let should_destroy = (self.graph.ir.vbank[out].has_no_local_alias()
                && !self.graph.ir.obank[op].is_indirect_creation()
                && !self.graph.ir.obank[op].no_indirect_collapse())
                || guard.as_ref().is_some_and(|g| !g.is_guarded(&self.graph.ir.vbank[out].addr()));
            if should_destroy {
                let inv = self.input_of(op, 0)?;
                self.total_replace(env, out, inv)?;
                self.op_destroy(&env.view(), op)?; // Get rid of the INDIRECT
            }
            cur = next;
        }
        Ok(())
    }

    /// The varnode in slot `slot` of `op`.
    fn input_of(&self, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
        self.graph.ir.obank[op]
            .input(slot)
            .ok_or_else(|| crate::decompiler::core::error::CoreError::low("Op is missing an input"))
    }
}
