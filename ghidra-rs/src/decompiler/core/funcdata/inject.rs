//! The members of `Funcdata` that need the user-defined ops and the injection library of D15a:
//! live injection (`doLiveInject`), the volatile-memory model (`replaceVolatile`) and the
//! unification of a segment op (`SegmentOp::unify`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::inject::InjectContext;
use crate::decompiler::core::ir::{op_addl_flags as oaf, varnode_flags as vf, BlockId, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::userop::{BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnvMut, Funcdata};

impl Funcdata {
    /// Inject the p-code of the payload `payload` into this live function (`doLiveInject`): the
    /// ops are generated as if at `addr` and inserted into block `bl` before `before` (at the end
    /// if `None`), in order.
    ///
    /// # Errors
    /// There is no such payload or the program cannot produce its p-code, the p-code branches or
    /// calls, or an op or varnode cannot be created.
    pub fn do_live_inject(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        payload: i32,
        addr: Address,
        bl: BlockId,
        before: Option<OpId>,
    ) -> CoreResult<()> {
        let mut context = InjectContext::new();
        context.base_addr = addr; // Shouldn't be using inst_next, inst_next2 or inst_start here
        context.next_addr = addr;
        let raws = env.arch.inject(payload, &context)?;
        let mut ops = Vec::with_capacity(raws.len());
        for raw in &raws {
            // Convert template data into a real PcodeOp (PcodeEmitFd::dump)
            let pc = raw.addr();
            let op = self.new_op(raw.num_input(), pc);
            if let Some(outvar) = raw.output() {
                let oaddr = Address::new(outvar.space, outvar.offset);
                self.new_varnode_out(env, outvar.size as i32, &oaddr, op)?;
            }
            self.op_set_opcode(op, raw.opcode());
            let mut i = 0;
            if self.graph.ir.obank[op].is_code_ref() {
                // Is the first input parameter a code reference
                let first = raw.input(0);
                let addrcode = Address::new(first.space, first.offset);
                let cref = self.new_code_ref(env, &addrcode)?;
                self.op_set_input(env, op, cref, 0)?;
                i += 1;
            }
            while i < raw.num_input() {
                let v = raw.input(i);
                let vn = self.new_varnode_at(env, v.size as i32, v.space, v.offset)?;
                self.op_set_input(env, op, vn, i)?;
                i += 1;
            }
            ops.push(op);
        }
        for op in ops {
            if self.graph.ir.obank[op].is_call_or_branch() {
                return Err(CoreError::low("Illegal branching injection"));
            }
            self.op_insert(op, bl, before)?;
        }
        Ok(())
    }

    /// Model a volatile varnode, which is not fully linked into the data-flow, by a `CALLOTHER`
    /// of the built-in volatile read or write user op (`replaceVolatile`): the original address
    /// becomes a parameter of the user op and the varnode is replaced by a temporary. Returns
    /// `true` if a change was made.
    ///
    /// # Errors
    /// A written varnode has readers, or a read one has more than one ("Volatile memory was
    /// propagated", "Volatile memory value used more than once").
    pub fn replace_volatile(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        let newop;
        if self.graph.ir.vbank[vn].is_written() {
            // A written value
            let (index, _) = self.builtin_userop(env, BUILTIN_VOLATILE_WRITE)?;
            if !self.graph.ir.vbank[vn].has_no_descend() {
                return Err(CoreError::low("Volatile memory was propagated"));
            }
            let defop = self.graph.ir.vbank[vn]
                .def()
                .ok_or_else(|| CoreError::low("Written varnode has no defining op"))?;
            let pc = self.graph.ir.obank[defop].addr();
            newop = self.new_op(3, pc);
            self.op_set_opcode(newop, OpCode::CpuiCallother);
            // Create a userop of type specified by vw_op
            let idvn = self.new_constant(env, 4, index as u64)?;
            self.op_set_input(env, newop, idvn, 0)?;
            // The first parameter is the offset of volatile memory location
            let vaddr = self.graph.ir.vbank[vn].addr();
            let annote = self.new_code_ref(env, &vaddr)?;
            self.highs.set_varnode_flags(&mut self.graph.ir.vbank, annote, vf::VOLATIL);
            self.op_set_input(env, newop, annote, 1)?;
            // Replace the volatile variable with a temp
            let size = self.graph.ir.vbank[vn].size();
            let tmp = self.new_unique(env, size, None)?;
            self.op_set_output(env, defop, tmp)?;
            // The temp is the second parameter to the userop
            self.op_set_input(env, newop, tmp, 2)?;
            self.op_insert_after(newop, defop)?; // Insert after defining op
        } else {
            // A read value
            let (index, display) = self.builtin_userop(env, BUILTIN_VOLATILE_READ)?;
            if self.graph.ir.vbank[vn].has_no_descend() {
                return Ok(false); // Dead
            }
            let readop = self.graph.ir.vbank[vn]
                .lone_descend()
                .ok_or_else(|| CoreError::low("Volatile memory value used more than once"))?;
            let pc = self.graph.ir.obank[readop].addr();
            newop = self.new_op(2, pc);
            self.op_set_opcode(newop, OpCode::CpuiCallother);
            // Create a temp to replace the volatile variable
            let size = self.graph.ir.vbank[vn].size();
            let tmp = self.new_unique_out(env, size, newop)?;
            // Create a userop of type specified by vr_op
            let idvn = self.new_constant(env, 4, index as u64)?;
            self.op_set_input(env, newop, idvn, 0)?;
            // The first parameter is the offset of the volatile memory loc
            let vaddr = self.graph.ir.vbank[vn].addr();
            let annote = self.new_code_ref(env, &vaddr)?;
            self.highs.set_varnode_flags(&mut self.graph.ir.vbank, annote, vf::VOLATIL);
            self.op_set_input(env, newop, annote, 1)?;
            let slot = self.graph.ir.obank[readop]
                .get_slot(vn)
                .ok_or_else(|| CoreError::low("Volatile varnode is not read by its descendant"))?;
            self.op_set_input(env, readop, tmp, slot)?;
            self.op_insert_before(newop, readop)?; // Insert before read
            if display != 0 {
                // Unless the display is functional, read value may not be used. Keep it around anyway.
                self.graph.ir.obank[newop].set_hold_output();
            }
        }
        if self.graph.ir.vbank[vn].is_type_lock() {
            // If the original varnode had a type locked on it
            self.graph.ir.obank[newop].set_additional_flag(oaf::SPECIAL_PROP); // Mark this op as doing special propagation
        }
        Ok(true)
    }

    /// The index and display type of a built-in user op, registering it if need be.
    fn builtin_userop(&mut self, env: &mut FuncEnvMut<'_, '_>, id: u32) -> CoreResult<(i32, u32)> {
        let uop = env.arch.register_builtin_userop(id, env.types)?;
        Ok((uop.index(), uop.display()))
    }

    /// Match the `CALLOTHER` `op` against the segment op of space `space` (`SegmentOp::unify`).
    /// If it is that op, returns the base (absent if the segment op has none) and the near
    /// pointer it is applied to; a constant is replaced by one of the size the segment op wants.
    /// Returns `None` if `op` is not an application of the segment op.
    ///
    /// # Errors
    /// A constant cannot be created.
    pub fn unify_segment_op(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        space: SpaceId,
    ) -> CoreResult<Option<(Option<VarnodeId>, VarnodeId)>> {
        let Some((index, seg)) = env.arch.userops().segment_op(space.index()).map(|(u, s)| (u.index(), s.clone()))
        else {
            return Ok(None);
        };
        // Segmenting is done by a user defined p-code op, so this is what we look for
        // The op must have innervn and basevn (if base is present) as inputs
        // so there isn't much to follow.
        let o = &self.graph.ir.obank[op];
        let is_callother = o.code() == OpCode::CpuiCallother;
        let id_in_slot0 = o.input(0).map_or(0, |vn| self.graph.ir.vbank[vn].offset());
        let Some((base_slot, inner_slot)) = seg.unify_slots(is_callother, index, id_in_slot0, o.num_input()) else {
            return Ok(None);
        };
        let mut basevn = None;
        if let Some(slot) = base_slot {
            let b = self.graph.ir.obank[op]
                .input(slot)
                .ok_or_else(|| CoreError::low("Segment op with an empty input"))?;
            basevn = Some(if self.graph.ir.vbank[b].is_constant() {
                let off = self.graph.ir.vbank[b].offset();
                self.new_constant(env, seg.base_size(), off)?
            } else {
                b
            });
        }
        let inner = self.graph.ir.obank[op]
            .input(inner_slot)
            .ok_or_else(|| CoreError::low("Segment op with an empty input"))?;
        let innervn = if self.graph.ir.vbank[inner].is_constant() {
            let off = self.graph.ir.vbank[inner].offset();
            self.new_constant(env, seg.inner_size(), off)?
        } else {
            inner
        };
        Ok(Some((basevn, innervn)))
    }
}
