//! The `guard*` routines of heritage: prepopulating data-flow across `CALL`, `STORE`, `LOAD` and
//! `RETURN` ops for an address range, before the renaming algorithm runs (`heritage.cc`).

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CallSpecId, Containment, EffectKind, OFFSET_UNKNOWN};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{pcode_op_flags as of, varnode_flags as vf, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Heritage;

fn call_spec_err() -> CoreError {
    CoreError::low("Call has no specification")
}

impl Heritage {
    /// The size of the truncation from `addr` (of `size` bytes) to `part`, as `justifiedContain`
    /// measures it (C++ passes the result on unchecked, `-1` when `part` is not contained).
    fn truncate_amount(env: &FuncEnvMut<'_, '_>, addr: &Address, size: i32, part: &Address, part_size: i32) -> u64 {
        addr.justified_contain(env.arch.spaces(), size, part, part_size, false).unwrap_or(-1) as i64 as u64
    }

    /// Guard an address range that is larger than any single parameter of a call
    /// (`guardCallOverlappingInput`): a `SUBPIECE` pulls out the potential parameter.
    ///
    /// `trans_addr` is the start of the range from the callee's stack perspective.
    fn guard_call_overlapping_input(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        addr: Address,
        trans_addr: Address,
        size: i32,
    ) -> CoreResult<()> {
        let spaces = env.arch.spaces();
        let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
        let Some(vdata) = spec.proto().biggest_contained_input_param(&trans_addr, size, &env.view()) else {
            return Ok(());
        };
        let mut trunc_addr = Address::new(vdata.space, vdata.offset);
        let diff = trunc_addr.offset.wrapping_sub(trans_addr.offset) as i32;
        trunc_addr = addr.add(spaces, i64::from(diff)); // Convert truncated Address to caller's perspective
        if spec.active_input().which_trial(spaces, &trunc_addr, size).is_some() {
            return Ok(()); // Already a trial
        }
        let op = spec.op();
        let truncate_amount = Self::truncate_amount(env, &addr, size, &trunc_addr, vdata.size as i32);
        let pc = fd.graph.ir.obank[op].addr();
        let subpiece_op = fd.new_op(2, pc);
        fd.op_set_opcode(subpiece_op, OpCode::CpuiSubpiece);
        let whole_vn = fd.new_varnode(env, size, &addr, None)?;
        fd.graph.ir.vbank[whole_vn].set_active_heritage();
        fd.op_set_input(env, subpiece_op, whole_vn, 0)?;
        let c = fd.new_constant(env, 4, truncate_amount)?;
        fd.op_set_input(env, subpiece_op, c, 1)?;
        let vn = fd.new_varnode_out(env, vdata.size as i32, &trunc_addr, subpiece_op)?;
        fd.op_insert_before(subpiece_op, op)?;
        let spaces = env.arch.spaces();
        fd.call_spec_mut(fc).ok_or_else(call_spec_err)?.active_input_mut().register_trial(spaces, trunc_addr, vdata.size as i32);
        let n = fd.graph.ir.obank[op].num_input();
        fd.op_insert_input(env, op, vn, n)
    }

    /// Insert *created* `INDIRECT` ops to guard the output of a call (`guardOutputOverlap`).
    ///
    /// The potential return storage is an indirect creation at this stage and the guarded range
    /// properly contains it. The range is split into two or three varnodes, each made by an
    /// `INDIRECT`, and the pieces are concatenated into a varnode of the whole range.
    fn guard_output_overlap(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        call_op: OpId,
        addr: Address,
        size: i32,
        ret_addr: Address,
        ret_size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let size_front = ret_addr.offset.wrapping_sub(addr.offset) as i32;
        let size_back = size - ret_size - size_front;
        let ind_op = fd.new_indirect_creation(env, call_op, &ret_addr, ret_size, true)?;
        let mut vn_collect = fd.graph.ir.obank[ind_op].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
        let mut insert_point = call_op;
        let big_endian = ret_addr.is_big_endian(env.arch.spaces());
        let ind_pc = fd.graph.ir.obank[ind_op].addr();
        if size_front != 0 {
            let ind_op_front = fd.new_indirect_creation(env, ind_op, &addr, size_front, false)?;
            let new_front = fd.graph.ir.obank[ind_op_front].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
            let concat_front = fd.new_op(2, ind_pc);
            let slot_new = usize::from(!big_endian);
            fd.op_set_opcode(concat_front, OpCode::CpuiPiece);
            fd.op_set_input(env, concat_front, new_front, slot_new)?;
            fd.op_set_input(env, concat_front, vn_collect, 1 - slot_new)?;
            vn_collect = fd.new_varnode_out(env, size_front + ret_size, &addr, concat_front)?;
            fd.op_insert_after(concat_front, insert_point)?;
            insert_point = concat_front;
        }
        if size_back != 0 {
            let addr_back = ret_addr.add(env.arch.spaces(), i64::from(ret_size));
            let ind_op_back = fd.new_indirect_creation(env, call_op, &addr_back, size_back, false)?;
            let new_back = fd.graph.ir.obank[ind_op_back].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
            let concat_back = fd.new_op(2, ind_pc);
            let slot_new = usize::from(big_endian);
            fd.op_set_opcode(concat_back, OpCode::CpuiPiece);
            fd.op_set_input(env, concat_back, new_back, slot_new)?;
            fd.op_set_input(env, concat_back, vn_collect, 1 - slot_new)?;
            vn_collect = fd.new_varnode_out(env, size, &addr, concat_back)?;
            fd.op_insert_after(concat_back, insert_point)?;
        }
        fd.graph.ir.vbank[vn_collect].set_active_heritage();
        write.push(vn_collect);
        Ok(())
    }

    /// Try to guard an address range that is larger than the possible output storage of a call
    /// (`tryOutputOverlapGuard`). `true` if the `INDIRECT`s were created.
    fn try_output_overlap_guard(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        addr: Address,
        trans_addr: Address,
        size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<bool> {
        let spaces = env.arch.spaces();
        let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
        let Some(vdata) = spec.proto().biggest_contained_output(&trans_addr, size, &env.view()) else {
            return Ok(false);
        };
        let mut trunc_addr = Address::new(vdata.space, vdata.offset);
        let diff = trunc_addr.offset.wrapping_sub(trans_addr.offset) as i32;
        trunc_addr = addr.add(spaces, i64::from(diff)); // Convert truncated Address to caller's perspective
        if spec.active_output().which_trial(spaces, &trunc_addr, size).is_some() {
            return Ok(false); // Trial already exists
        }
        let op = spec.op();
        Self::guard_output_overlap(fd, env, op, addr, size, trunc_addr, vdata.size as i32, write)?;
        let spaces = env.arch.spaces();
        fd.call_spec_mut(fc).ok_or_else(call_spec_err)?.active_output_mut().register_trial(spaces, trunc_addr, vdata.size as i32);
        Ok(true)
    }

    /// Guard a stack range that properly contains the return value storage of a call
    /// (`guardOutputOverlapStack`).
    ///
    /// The full range is assumed to have a related value *before* the call. The pieces on either
    /// side of the return storage are extracted with `SUBPIECE`, flow through the call via
    /// `INDIRECT`, then rejoin with the return storage via one or more `PIECE` ops.
    fn guard_output_overlap_stack(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        call_op: OpId,
        addr: Address,
        size: i32,
        ret_addr: Address,
        ret_size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let size_front = ret_addr.offset.wrapping_sub(addr.offset) as i32;
        let size_back = size - ret_size - size_front;
        let mut insert_point = call_op;
        let mut vn_collect = match fd.graph.ir.obank[call_op].output() {
            Some(vn) => vn,
            None => fd.new_varnode_out(env, ret_size, &ret_addr, call_op)?,
        };
        let big_endian = ret_addr.is_big_endian(env.arch.spaces());
        let call_pc = fd.graph.ir.obank[call_op].addr();
        if size_front != 0 {
            let new_input = fd.new_varnode(env, size, &addr, None)?;
            fd.graph.ir.vbank[new_input].set_active_heritage();
            let sub_piece = fd.new_op(2, call_pc);
            fd.op_set_opcode(sub_piece, OpCode::CpuiSubpiece);
            let truncate_amount = Self::truncate_amount(env, &addr, size, &addr, size_front);
            let c = fd.new_constant(env, 4, truncate_amount)?;
            fd.op_set_input(env, sub_piece, c, 1)?;
            fd.op_set_input(env, sub_piece, new_input, 0)?;
            let ind_op_front = fd.new_indirect_op(env, call_op, &addr, size_front, 0)?;
            let ind_in = fd.graph.ir.obank[ind_op_front].input(0).ok_or_else(|| CoreError::low("INDIRECT has no input"))?;
            fd.op_set_output(env, sub_piece, ind_in)?;
            fd.op_insert_before(sub_piece, call_op)?;
            let new_front = fd.graph.ir.obank[ind_op_front].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
            let concat_front = fd.new_op(2, call_pc);
            let slot_new = usize::from(!big_endian);
            fd.op_set_opcode(concat_front, OpCode::CpuiPiece);
            fd.op_set_input(env, concat_front, new_front, slot_new)?;
            fd.op_set_input(env, concat_front, vn_collect, 1 - slot_new)?;
            vn_collect = fd.new_varnode_out(env, size_front + ret_size, &addr, concat_front)?;
            fd.op_insert_after(concat_front, insert_point)?;
            insert_point = concat_front;
        }
        if size_back != 0 {
            let new_input = fd.new_varnode(env, size, &addr, None)?;
            fd.graph.ir.vbank[new_input].set_active_heritage();
            let addr_back = ret_addr.add(env.arch.spaces(), i64::from(ret_size));
            let sub_piece = fd.new_op(2, call_pc);
            fd.op_set_opcode(sub_piece, OpCode::CpuiSubpiece);
            let truncate_amount = Self::truncate_amount(env, &addr, size, &addr_back, size_back);
            let c = fd.new_constant(env, 4, truncate_amount)?;
            fd.op_set_input(env, sub_piece, c, 1)?;
            fd.op_set_input(env, sub_piece, new_input, 0)?;
            let ind_op_back = fd.new_indirect_op(env, call_op, &addr_back, size_back, 0)?;
            let ind_in = fd.graph.ir.obank[ind_op_back].input(0).ok_or_else(|| CoreError::low("INDIRECT has no input"))?;
            fd.op_set_output(env, sub_piece, ind_in)?;
            fd.op_insert_before(sub_piece, call_op)?;
            let new_back = fd.graph.ir.obank[ind_op_back].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
            let concat_back = fd.new_op(2, call_pc);
            let slot_new = usize::from(big_endian);
            fd.op_set_opcode(concat_back, OpCode::CpuiPiece);
            fd.op_set_input(env, concat_back, new_back, slot_new)?;
            fd.op_set_input(env, concat_back, vn_collect, 1 - slot_new)?;
            vn_collect = fd.new_varnode_out(env, size, &addr, concat_back)?;
            fd.op_insert_after(concat_back, insert_point)?;
        }
        fd.graph.ir.vbank[vn_collect].set_active_heritage();
        write.push(vn_collect);
        Ok(())
    }

    /// Attempt to guard a stack range against a call that returns a value overlapping that range
    /// (`tryOutputStackGuard`).
    ///
    /// The call is assumed to have a locked output stored on the stack. This creates the actual
    /// output varnode of the call op (its creation was deliberately delayed until now by
    /// `ActionFuncLink`). If the return storage contains the guard range, the guard range varnode
    /// is pulled off the return with a `SUBPIECE`. If the guard range contains the return storage,
    /// the final guard range varnode is pieced together from the return storage and other stack
    /// varnodes that flow through the call by `INDIRECT`. `true` if the range was guarded.
    #[allow(clippy::too_many_arguments)]
    fn try_output_stack_guard(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        addr: Address,
        trans_addr: Address,
        size: i32,
        output_character: Containment,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<bool> {
        let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
        let call_op = spec.op();
        if output_character == Containment::ContainedBy {
            let spaces = env.arch.spaces();
            let Some(vdata) = spec.proto().biggest_contained_output(&trans_addr, size, &env.view()) else {
                return Ok(false);
            };
            let trunc_addr = Address::new(vdata.space, vdata.offset);
            let diff = trunc_addr.offset.wrapping_sub(trans_addr.offset) as i32;
            let trunc_addr = addr.add(spaces, i64::from(diff)); // Convert truncated Address to caller's perspective
            Self::guard_output_overlap_stack(fd, env, call_op, addr, size, trunc_addr, vdata.size as i32, write)?;
            return Ok(true);
        }
        // Reaching here, output exists and contains the heritage range
        let (out_addr, ret_size) = {
            let pe = env.view();
            let pe = pe.params();
            let out = spec.proto().output().ok_or_else(|| CoreError::low("Call has no output"))?;
            (out.address(pe), out.size(pe))
        };
        let diff = addr.offset.wrapping_sub(trans_addr.offset) as i32;
        let ret_addr = out_addr.add(env.arch.spaces(), i64::from(diff)); // Translate output address to caller perspective
        let mut outvn = fd.graph.ir.obank[call_op].output();
        let mut vn_final: Option<VarnodeId> = None;
        if outvn.is_none() {
            let n = fd.new_varnode_out(env, ret_size, &ret_addr, call_op)?;
            outvn = Some(n);
            vn_final = Some(n);
        }
        if size < ret_size {
            let call_pc = fd.graph.ir.obank[call_op].addr();
            let sub_piece = fd.new_op(2, call_pc);
            fd.op_set_opcode(sub_piece, OpCode::CpuiSubpiece);
            let truncate_amount = Self::truncate_amount(env, &ret_addr, ret_size, &addr, size);
            let c = fd.new_constant(env, 4, truncate_amount)?;
            fd.op_set_input(env, sub_piece, c, 1)?;
            let ov = outvn.ok_or_else(|| CoreError::low("Call has no output"))?;
            fd.op_set_input(env, sub_piece, ov, 0)?;
            vn_final = Some(fd.new_varnode_out(env, size, &addr, sub_piece)?);
            fd.op_insert_after(sub_piece, call_op)?;
        }
        if let Some(vn) = vn_final {
            fd.graph.ir.vbank[vn].set_active_heritage();
            write.push(vn);
        }
        Ok(true)
    }

    /// Guard `CALL`/`CALLIND` ops in preparation for the renaming algorithm (`guardCalls`).
    ///
    /// For the range, decide what the data-flow effect is across each call site. If the effect is
    /// unknown an `INDIRECT` op prepopulates data-flow through the call. Any new `INDIRECT` adds
    /// its output to `write`. `fl` are the boolean properties of the range.
    pub(super) fn guard_calls(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fl: u32,
        addr: Address,
        size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let holdind = fl & vf::ADDRTIED != 0;
        for i in 0..fd.num_calls() {
            let fc = fd.call_specs_at(i);
            let (op, spacebase_offset) = {
                let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
                (spec.op(), spec.spacebase_offset())
            };
            if fd.graph.ir.obank[op].is_assignment() {
                if let Some(vn) = fd.graph.ir.obank[op].output() {
                    let v = &fd.graph.ir.vbank[vn];
                    if v.addr() == addr && v.size() == size {
                        continue;
                    }
                }
            }
            let spc = addr.space;
            let mut off = addr.offset;
            let mut tryregister = true;
            if env.arch.spaces().space(spc).space_type() == SpaceType::SpaceBase {
                if spacebase_offset != OFFSET_UNKNOWN {
                    off = env.arch.spaces().space(spc).wrap_offset(off.wrapping_sub(spacebase_offset));
                } else {
                    tryregister = false; // Do not attempt to register this stack loc as a trial
                }
            }
            let trans_addr = Address::new(spc, off); // Address relative to callee's stack
            let mut effecttype = fd.call_spec(fc).ok_or_else(call_spec_err)?.proto().has_effect(&trans_addr, size, &env.view());
            let mut possibleoutput = false;
            let (is_output_active, is_stack_output_lock, is_input_active) = {
                let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
                (spec.is_output_active(), spec.is_stack_output_lock(), spec.is_input_active())
            };
            if is_output_active && tryregister {
                let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
                let output_character = spec.proto().characterize_as_output(&trans_addr, size, &env.view());
                if output_character != Containment::None {
                    if effecttype != EffectKind::KilledByCall && spec.proto().is_auto_killed_by_call(&env.view()) {
                        effecttype = EffectKind::KilledByCall;
                    }
                    if output_character == Containment::ContainedBy {
                        if Self::try_output_overlap_guard(fd, env, fc, addr, trans_addr, size, write)? {
                            effecttype = EffectKind::Unaffected; // Range is handled, don't do additional guarding
                        }
                    } else {
                        let spaces = env.arch.spaces();
                        let active = fd.call_spec_mut(fc).ok_or_else(call_spec_err)?.active_output_mut();
                        if active.which_trial(spaces, &trans_addr, size).is_none() {
                            // If not already a trial
                            active.register_trial(spaces, trans_addr, size);
                            possibleoutput = true;
                        }
                    }
                }
            } else if is_stack_output_lock && tryregister {
                let spec = fd.call_spec(fc).ok_or_else(call_spec_err)?;
                let output_character = spec.proto().characterize_as_output(&trans_addr, size, &env.view());
                if output_character != Containment::None {
                    effecttype = EffectKind::Unknown;
                    if Self::try_output_stack_guard(fd, env, fc, addr, trans_addr, size, output_character, write)? {
                        effecttype = EffectKind::Unaffected; // Range is handled
                    }
                }
            }
            if is_input_active && tryregister {
                let input_character = fd
                    .call_spec(fc)
                    .ok_or_else(call_spec_err)?
                    .proto()
                    .characterize_as_input_param(&trans_addr, size, &env.view());
                if input_character == Containment::ContainsJustified {
                    // Call could be using this range as an input parameter
                    let spaces = env.arch.spaces();
                    let active = fd.call_spec_mut(fc).ok_or_else(call_spec_err)?.active_input_mut();
                    if active.which_trial(spaces, &trans_addr, size).is_none() {
                        // If not already a trial
                        active.register_trial(spaces, trans_addr, size);
                        let vn = fd.new_varnode(env, size, &addr, None)?;
                        fd.graph.ir.vbank[vn].set_active_heritage();
                        let n = fd.graph.ir.obank[op].num_input();
                        fd.op_insert_input(env, op, vn, n)?;
                    }
                } else if input_character == Containment::ContainedBy {
                    // Call may be using part of this range as an input parameter
                    Self::guard_call_overlapping_input(fd, env, fc, addr, trans_addr, size)?;
                }
            }
            // We do not guard the call if the effect is "unaffected" or "reload"
            if effecttype == EffectKind::Unknown || effecttype == EffectKind::ReturnAddress {
                let indop = fd.new_indirect_op(env, op, &addr, size, 0)?;
                let in0 = fd.graph.ir.obank[indop].input(0).ok_or_else(|| CoreError::low("INDIRECT has no input"))?;
                let out = fd.graph.ir.obank[indop].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
                fd.graph.ir.vbank[in0].set_active_heritage();
                fd.graph.ir.vbank[out].set_active_heritage();
                write.push(out);
                if holdind {
                    fd.graph.ir.vbank[out].set_addr_force();
                }
                if effecttype == EffectKind::ReturnAddress {
                    fd.graph.ir.vbank[out].set_return_address();
                }
            } else if effecttype == EffectKind::KilledByCall {
                let indop = fd.new_indirect_creation(env, op, &addr, size, possibleoutput)?;
                let out = fd.graph.ir.obank[indop].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
                fd.graph.ir.vbank[out].set_active_heritage();
                write.push(out);
            }
        }
        Ok(())
    }

    /// Guard `STORE` ops in preparation for the renaming algorithm (`guardStores`).
    ///
    /// Depending on the pointer, a `STORE` may affect data-flow across the range. An `INDIRECT`
    /// op prepopulates the data-flow across the `STORE` and its output is added to `write`.
    pub(super) fn guard_stores(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        addr: Address,
        size: i32,
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let spc = addr.space;
        let container = env.arch.spaces().space(spc).contain();
        let stores: Vec<OpId> = fd.ops_by_code(OpCode::CpuiStore).collect();
        for op in stores {
            let o = &fd.graph.ir.obank[op];
            if o.is_dead() {
                continue;
            }
            let in0 = o.input(0).ok_or_else(|| CoreError::low("STORE has no space input"))?;
            let store_space = fd.graph.ir.vbank[in0].space_from_const();
            if (container == Some(store_space) && o.uses_spacebase_ptr()) || spc == store_space {
                let indop = fd.new_indirect_op(env, op, &addr, size, of::INDIRECT_STORE)?;
                let in0 = fd.graph.ir.obank[indop].input(0).ok_or_else(|| CoreError::low("INDIRECT has no input"))?;
                let out = fd.graph.ir.obank[indop].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
                fd.graph.ir.vbank[in0].set_active_heritage();
                fd.graph.ir.vbank[out].set_active_heritage();
                write.push(out);
            }
        }
        Ok(())
    }

    /// Guard `LOAD` ops in preparation for the renaming algorithm (`guardLoads`).
    ///
    /// The op must be in the load-guard list, which means it may pull values from an indexed range
    /// on the stack. A `COPY` guard is placed for the range on any `LOAD` whose indexed range it
    /// intersects. `fl` are the boolean properties of the address.
    pub(super) fn guard_loads(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fl: u32,
        addr: Address,
        size: i32,
    ) -> CoreResult<()> {
        if fl & vf::ADDRTIED == 0 {
            return Ok(()); // If not address tied, don't consider for index alias
        }
        let mut i = 0;
        while i < self.load_guard.len() {
            if !self.load_guard[i].is_valid(&fd.graph.ir.obank, OpCode::CpuiLoad) {
                self.load_guard.remove(i);
                continue;
            }
            let rec = &self.load_guard[i];
            i += 1;
            if rec.spc != addr.space {
                continue;
            }
            if addr.offset < rec.minimum_offset {
                continue;
            }
            if addr.offset > rec.maximum_offset {
                continue;
            }
            let load_op = rec.op;
            let pc = fd.graph.ir.obank[load_op].addr();
            let copyop = fd.new_op(1, pc);
            let vn = fd.new_varnode_out(env, size, &addr, copyop)?;
            fd.graph.ir.vbank[vn].set_active_heritage();
            fd.graph.ir.vbank[vn].set_addr_force();
            fd.op_set_opcode(copyop, OpCode::CpuiCopy);
            let invn = fd.new_varnode(env, size, &addr, None)?;
            fd.graph.ir.vbank[invn].set_active_heritage();
            fd.op_set_input(env, copyop, invn, 0)?;
            fd.op_insert_before(copyop, load_op)?;
            self.load_copy_ops.push(copyop);
        }
        Ok(())
    }

    /// The `RETURN` ops that can take a return value: not dead and not an artificial halt.
    fn live_returns(fd: &Funcdata, halts_allowed: bool) -> Vec<OpId> {
        fd.ops_by_code(OpCode::CpuiReturn)
            .filter(|&op| {
                let o = &fd.graph.ir.obank[op];
                !o.is_dead() && (halts_allowed || o.halt_type() == 0) // Special halt points cannot take return values
            })
            .collect()
    }

    /// Guard data-flow at `RETURN` ops where the range properly contains potential return storage
    /// (`guardReturnsOverlapping`): the `RETURN`s take a new input, truncated to fit.
    fn guard_returns_overlapping(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, addr: Address, size: i32) -> CoreResult<()> {
        let Some(vdata): Option<VarnodeData> = fd.func_proto().biggest_contained_output(&addr, size, &env.view()) else {
            return Ok(());
        };
        let trunc_addr = Address::new(vdata.space, vdata.offset);
        let spaces = env.arch.spaces();
        let active = fd.active_output_mut().ok_or_else(|| CoreError::low("Function has no active output"))?;
        active.register_trial(spaces, trunc_addr, vdata.size as i32);
        let mut offset = vdata.offset.wrapping_sub(addr.offset) as i32; // Number of least significant bytes to truncate
        if spaces.space(vdata.space).is_big_endian() {
            offset = (size - vdata.size as i32) - offset;
        }
        for op in Self::live_returns(fd, false) {
            let invn = fd.new_varnode(env, size, &addr, None)?;
            let pc = fd.graph.ir.obank[op].addr();
            let sub_op = fd.new_op(2, pc);
            fd.op_set_opcode(sub_op, OpCode::CpuiSubpiece);
            fd.op_set_input(env, sub_op, invn, 0)?;
            let c = fd.new_constant(env, 4, offset as i64 as u64)?;
            fd.op_set_input(env, sub_op, c, 1)?;
            fd.op_insert_before(sub_op, op)?;
            let ret_val = fd.new_varnode_out(env, vdata.size as i32, &trunc_addr, sub_op)?;
            fd.graph.ir.vbank[invn].set_active_heritage();
            let n = fd.graph.ir.obank[op].num_input();
            fd.op_insert_input(env, op, ret_val, n)?;
        }
        Ok(())
    }

    /// Guard global data-flow at `RETURN` ops in preparation for renaming (`guardReturns`).
    ///
    /// For a global (persistent) range, data-flow must persist up to the end of the function.
    /// Either a varnode is added as input to the `RETURN` (a possible return value) or a `COPY`
    /// whose output is *address forced* is inserted right before it.
    pub(super) fn guard_returns(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fl: u32,
        addr: Address,
        size: i32,
    ) -> CoreResult<()> {
        if fd.active_output().is_some() {
            let output_character = fd.func_proto().characterize_as_output(&addr, size, &env.view());
            if output_character == Containment::ContainedBy {
                Self::guard_returns_overlapping(fd, env, addr, size)?;
            } else if output_character != Containment::None {
                let spaces = env.arch.spaces();
                if let Some(active) = fd.active_output_mut() {
                    active.register_trial(spaces, addr, size);
                }
                for op in Self::live_returns(fd, false) {
                    let invn = fd.new_varnode(env, size, &addr, None)?;
                    fd.graph.ir.vbank[invn].set_active_heritage();
                    let n = fd.graph.ir.obank[op].num_input();
                    fd.op_insert_input(env, op, invn, n)?;
                }
            }
        }
        if fl & vf::PERSIST == 0 {
            return Ok(());
        }
        for op in Self::live_returns(fd, true) {
            let pc = fd.graph.ir.obank[op].addr();
            let copyop = fd.new_op(1, pc);
            let vn = fd.new_varnode_out(env, size, &addr, copyop)?;
            fd.graph.ir.vbank[vn].set_addr_force();
            fd.graph.ir.vbank[vn].set_active_heritage();
            fd.op_set_opcode(copyop, OpCode::CpuiCopy);
            fd.mark_return_copy(copyop);
            let invn = fd.new_varnode(env, size, &addr, None)?;
            fd.graph.ir.vbank[invn].set_active_heritage();
            fd.op_set_input(env, copyop, invn, 0)?;
            fd.op_insert_before(copyop, op)?;
        }
        Ok(())
    }
}
