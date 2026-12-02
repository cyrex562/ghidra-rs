//! The half of `FuncCallSpecs` (`fspec.cc`) that edits the calling function: the stack-pointer
//! placeholder, transferring a locked prototype onto the ops of a call, and turning the input and
//! output *trials* of `ParamActive` into the final inputs and output of a `CALL` (task D18b).
//!
//! `Funcdata` owns the call specs, so each method here is a `Funcdata` method that names its call
//! by [`CallSpecId`] (the convention D16 set for `abortSpacebaseRelative`). The state-only half is
//! `fspec/call_trials.rs`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{AliasChecker, LocalLayout};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CallSpecId, CalleeInfo, FuncProto, ParamTrial};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{AncestorRealistic, FuncEnv, FuncEnvMut, Funcdata};

/// `Architecture::trim_recurse_max`: how far back `ancestorOpUse` looks. The C++ constructor sets it
/// to 5 and no configuration element changes it.
pub const TRIM_RECURSE_MAX: i32 = 5;

/// The inputs a locked prototype asks for, in call order: the call destination first, then one
/// entry per parameter. `None` is a stack parameter that has to be built from the stack
/// placeholder.
pub type NewInputs = Vec<Option<VarnodeId>>;

fn no_spec() -> CoreError {
    CoreError::low("Unknown call specification")
}

/// The storage and data-type of input parameter `i` of `proto`.
fn input_param(proto: &FuncProto, i: usize, env: &FuncEnv<'_, '_>) -> CoreResult<(Address, i32, TypeId)> {
    let pe = env.params();
    let p = proto.param(i, env).ok_or_else(|| CoreError::low("Missing parameter"))?;
    Ok((p.address(pe), p.size(pe), p.ty(pe)))
}

/// The storage and data-type of the return value of `proto`.
fn output_param(proto: &FuncProto, env: &FuncEnv<'_, '_>) -> CoreResult<(Address, i32, TypeId)> {
    let pe = env.params();
    let p = proto.output().ok_or_else(|| CoreError::low("Prototype has no output"))?;
    Ok((p.address(pe), p.size(pe), p.ty(pe)))
}

impl Funcdata {
    fn spec(&self, fc: CallSpecId) -> CoreResult<&crate::decompiler::core::fspec::FuncCallSpecs> {
        self.calls.get(fc).ok_or_else(no_spec)
    }

    fn spec_mut(&mut self, fc: CallSpecId) -> CoreResult<&mut crate::decompiler::core::fspec::FuncCallSpecs> {
        self.calls.get_mut(fc).ok_or_else(no_spec)
    }

    // ---- the stack-pointer placeholder ---------------------------------------------------------

    /// Find an instance of the stack pointer (spacebase register) that is active at the point of
    /// the call, by examining the *stack-pointer placeholder* slot (`getSpacebaseRelative`).
    ///
    /// # Errors
    /// The call has no specification.
    pub fn get_spacebase_relative(&self, fc: CallSpecId) -> CoreResult<Option<VarnodeId>> {
        let spec = self.spec(fc)?;
        let slot = spec.stack_placeholder_slot();
        if slot < 0 {
            return Ok(None);
        }
        let (obank, vbank) = (&self.graph.ir.obank, &self.graph.ir.vbank);
        let Some(tmpvn) = obank[spec.op()].input(slot as usize) else { return Ok(None) };
        let v = &vbank[tmpvn];
        if !v.is_spacebase_placeholder() || !v.is_written() {
            return Ok(None);
        }
        let Some(loadop) = v.def() else { return Ok(None) };
        if obank[loadop].code() != OpCode::CpuiLoad {
            return Ok(None);
        }
        Ok(obank[loadop].input(1)) // The load input (ptr) is the reference we want
    }

    /// Create a stack-pointer placeholder for the call: a `LOAD` from the base of `spacebase`,
    /// added as the last input of the call (`createPlaceholder`).
    ///
    /// # Errors
    /// The call has no specification, or the ops cannot be built.
    pub fn create_placeholder(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId, spacebase: SpaceId) -> CoreResult<()> {
        let op = self.spec(fc)?.op();
        let slot = self.graph.ir.obank[op].num_input();
        let loadval = self.op_stack_load(env, spacebase, 0, 1, op, None, false)?;
        self.op_insert_input(env, op, loadval, slot)?;
        self.spec_mut(fc)?.set_stack_placeholder_slot(slot as i32);
        self.graph.ir.vbank[loadval].set_spacebase_placeholder();
        Ok(())
    }

    // ---- transferring a locked prototype ---------------------------------------------------------

    /// Build a varnode representing a specific parameter of the call (`buildParam`).
    ///
    /// If the varnode that holds the parameter directly as input to the call is available it is
    /// given as `vn`. If not (`None`) a stack varnode is built from `stackref`. A holding varnode of
    /// the right size is returned as is, otherwise a truncated one is constructed.
    ///
    /// # Errors
    /// The call has no specification, or an op cannot be built.
    pub fn build_param(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        vn: Option<VarnodeId>,
        addr: Address,
        sz: i32,
        stackref: Option<VarnodeId>,
    ) -> CoreResult<VarnodeId> {
        let op = self.spec(fc)?.op();
        let Some(mut vn) = vn else {
            // Need to build a spacebase relative varnode
            return self.op_stack_load(env, addr.space, addr.offset, sz, op, stackref, false);
        };
        if self.graph.ir.vbank[vn].size() == sz {
            return Ok(vn);
        }
        let pc = self.graph.ir.obank[op].addr();
        let newop = self.new_op(2, pc);
        self.op_set_opcode(newop, OpCode::CpuiSubpiece);
        let newout = self.new_unique_out(env, sz, newop)?;
        // Its possible vn is free, in which case the SetInput would give it multiple descendants
        // See we construct a new version
        let v = &self.graph.ir.vbank[vn];
        if v.is_free() && !v.is_constant() && !v.has_no_descend() {
            let (vsz, vaddr) = (v.size(), v.addr());
            vn = self.new_varnode(env, vsz, &vaddr, None)?;
        }
        self.op_set_input(env, newop, vn, 0)?;
        let zero = self.new_constant(env, 4, 0)?;
        self.op_set_input(env, newop, zero, 1)?;
        self.op_insert_before(newop, op)?;
        Ok(newout)
    }

    /// The outputs of the call that contain or are contained by a return value of storage
    /// `(paddr, psize)` (`transferLockedOutputParam`). The output varnodes may be attached to the
    /// call itself, but also to an `INDIRECT` preceding it.
    ///
    /// # Errors
    /// The call has no specification.
    pub fn transfer_locked_output_param(
        &self,
        env: &FuncEnv<'_, '_>,
        fc: CallSpecId,
        paddr: &Address,
        psize: i32,
    ) -> CoreResult<Vec<VarnodeId>> {
        let spaces = env.arch.spaces();
        let op = self.spec(fc)?.op();
        let (obank, vbank) = (&self.graph.ir.obank, &self.graph.ir.vbank);
        let mut newoutput = Vec::new();
        let overlaps = |vn: VarnodeId| {
            let v = &vbank[vn];
            paddr.justified_contain(spaces, psize, &v.addr(), v.size(), false).is_some()
                || v.addr().justified_contain(spaces, v.size(), paddr, psize, false).is_some()
        };
        if let Some(vn) = obank[op].output() {
            if overlaps(vn) {
                newoutput.push(vn);
            }
        }
        let mut indop = obank.previous_op(op);
        while let Some(ind) = indop {
            if obank[ind].code() != OpCode::CpuiIndirect {
                break;
            }
            if obank[ind].is_indirect_creation() {
                if let Some(vn) = obank[ind].output() {
                    if overlaps(vn) {
                        newoutput.push(vn);
                    }
                }
            }
            indop = obank.previous_op(ind);
        }
        Ok(newoutput)
    }

    /// List the input varnodes for each parameter of the source prototype (`transferLockedInput`):
    /// the call's current trial varnodes, in the order they match the source parameters, after the
    /// call destination. A `None` stack parameter has to be built. Returns `None` if the list
    /// needs stack parameters but the call has no stack-pointer placeholder, or a parameter has no
    /// varnode.
    ///
    /// # Errors
    /// The call has no specification.
    pub fn transfer_locked_input(&self, env: &FuncEnv<'_, '_>, fc: CallSpecId, source: &FuncProto) -> CoreResult<Option<NewInputs>> {
        let spec = self.spec(fc)?;
        let op = spec.op();
        let obank = &self.graph.ir.obank;
        let mut newinput: NewInputs = vec![obank[op].input(0)]; // Always keep the call destination address
        let mut stackref: Option<VarnodeId> = None;
        for i in 0..source.num_params(env.db) {
            let (addr, sz, _) = input_param(source, i, env)?;
            let reuse = spec.transfer_locked_input_param(env.arch.spaces(), &addr, sz);
            if reuse == 0 {
                return Ok(None);
            }
            if reuse > 0 {
                newinput.push(obank[op].input(reuse as usize));
            } else {
                if stackref.is_none() {
                    stackref = self.get_spacebase_relative(fc)?;
                }
                if stackref.is_none() {
                    return Ok(None);
                }
                newinput.push(None);
            }
        }
        Ok(Some(newinput))
    }

    /// The varnodes of the call that match the return value of the source prototype
    /// (`transferLockedOutput`); none if it returns `void`.
    ///
    /// # Errors
    /// The call has no specification, or the source has no output.
    pub fn transfer_locked_output(&self, env: &FuncEnv<'_, '_>, fc: CallSpecId, source: &FuncProto) -> CoreResult<Vec<VarnodeId>> {
        let (addr, sz, ty) = output_param(source, env)?;
        if env.types.get(ty).metatype() == Metatype::Void {
            return Ok(Vec::new());
        }
        self.transfer_locked_output_param(env, fc, &addr, sz)
    }

    /// Update the input varnodes of the call to reflect its (locked) formal input parameters
    /// (`commitNewInputs`). The old input varnodes are given in `newinput`, as passed back by
    /// [`late_restriction`](Self::late_restriction); each is extended or truncated to its
    /// parameter, the active trials and the placeholder are rebuilt and the result becomes the
    /// input of the call.
    ///
    /// # Errors
    /// The call has no specification, `newinput` does not cover the parameters, or an op cannot be
    /// built.
    pub fn commit_new_inputs(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId, mut newinput: NewInputs) -> CoreResult<()> {
        if !self.spec(fc)?.proto().is_input_locked(&env.view()) {
            return Ok(());
        }
        let stackref = self.get_spacebase_relative(fc)?;
        let op = self.spec(fc)?.op();
        let slot = self.spec(fc)?.stack_placeholder_slot();
        let mut placeholder = if slot >= 0 { self.graph.ir.obank[op].input(slot as usize) } else { None };
        let mut noplacehold = true;
        let numparams = self.spec(fc)?.proto().num_params(env.db);
        if newinput.len() < 1 + numparams {
            return Err(CoreError::low("Input varnodes of the call do not cover the locked parameters"));
        }

        // Clear activeinput and old placeholder
        let num_passes = self.spec_mut(fc)?.clear_inputs_for_commit();
        for i in 0..numparams {
            let (addr, sz, _) = input_param(self.spec(fc)?.proto(), i, &env.view())?;
            let vn = self.build_param(env, fc, newinput[1 + i], addr, sz, stackref)?;
            newinput[1 + i] = Some(vn);
            {
                let spaces = env.arch.spaces();
                let active = self.spec_mut(fc)?.active_input_mut();
                active.register_trial(spaces, addr, sz);
                active.trial_mut(i).mark_active(); // Parameter is not optional
            }
            if noplacehold && env.arch.spaces().space(addr.space).space_type() == SpaceType::SpaceBase {
                // We have a locked stack parameter, use it to recover the stack offset
                self.graph.ir.vbank[vn].set_spacebase_placeholder();
                noplacehold = false; // Only set this on the first parameter
                placeholder = None; // With a locked stack param, we don't need a placeholder
            }
        }
        let mut all: Vec<VarnodeId> =
            newinput.into_iter().collect::<Option<Vec<_>>>().ok_or_else(|| CoreError::low("Call input was not built"))?;
        if let Some(ph) = placeholder {
            // If we still need a placeholder
            all.push(ph); // Add it at end of parameters
            self.spec_mut(fc)?.set_stack_placeholder_slot((all.len() - 1) as i32);
        }
        self.op_set_all_input(env, op, &all)?;
        self.spec_mut(fc)?.finish_commit_inputs(num_passes);
        Ok(())
    }

    /// Update the output varnode of the call to reflect its (locked) formal return value
    /// (`commitNewOutputs`). `newoutput` are the varnodes that intersect the return value, as
    /// passed back by [`late_restriction`](Self::late_restriction). A varnode of exactly the
    /// return value's size becomes the output of the call (or one is created), and every other
    /// intersecting output becomes a truncation or extension of it.
    ///
    /// # Errors
    /// The call has no specification, or an op cannot be built.
    pub fn commit_new_outputs(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId, newoutput: &[VarnodeId]) -> CoreResult<()> {
        if !self.spec(fc)?.proto().is_output_locked(&env.view()) {
            return Ok(());
        }
        self.spec_mut(fc)?.active_output_mut().clear();
        if !newoutput.is_empty() {
            let op = self.spec(fc)?.op();
            let (paddr, psize, pty) = output_param(self.spec(fc)?.proto(), &env.view())?;
            let pmeta = env.types.get(pty).metatype();
            // We could conceivably truncate the output to the correct size to match the parameter
            {
                let spaces = env.arch.spaces();
                self.spec_mut(fc)?.active_output_mut().register_trial(spaces, paddr, psize);
            }
            if psize == 1 && pmeta == Metatype::Bool && self.is_type_recovery_on() {
                self.op_mark_calculated_bool(op);
            }
            let exact_match = newoutput.iter().copied().find(|&v| self.graph.ir.vbank[v].size() == psize);
            let real_out = if let Some(em) = exact_match {
                // If we have a Varnode that exactly matches param, make sure it is the output of the CALL
                let ind_op = self.graph.ir.vbank[em].def();
                let mut real = em;
                if ind_op != Some(op) {
                    // If we reach here, we know -op- must have no output
                    real = self.op_set_output(env, op, em)?;
                    if let Some(ind) = ind_op {
                        self.op_unlink(&env.view(), ind)?; // We know this is an indirect creation which is no longer used
                    }
                }
                real
            } else {
                // Otherwise, we create a Varnode matching param
                self.op_unset_output(op);
                self.new_varnode_out(env, psize, &paddr, op)?
            };

            for &old_out in newoutput {
                if Some(old_out) == exact_match {
                    continue;
                }
                let mut ind_op = self.graph.ir.vbank[old_out].def();
                if ind_op == Some(op) {
                    ind_op = None;
                }
                let (old_size, old_addr) = {
                    let v = &self.graph.ir.vbank[old_out];
                    (v.size(), v.addr())
                };
                let pc = self.graph.ir.obank[op].addr();
                if old_size < psize {
                    let sub = match ind_op {
                        Some(ind) => {
                            self.op_uninsert(ind)?;
                            self.op_set_opcode(ind, OpCode::CpuiSubpiece);
                            ind
                        }
                        None => {
                            let sub = self.new_op(2, pc);
                            self.op_set_opcode(sub, OpCode::CpuiSubpiece);
                            self.op_set_output(env, sub, old_out)?; // Move oldOut from op to indOp
                            sub
                        }
                    };
                    let (real_addr, real_size) = {
                        let r = &self.graph.ir.vbank[real_out];
                        (r.addr(), r.size())
                    };
                    let overlap = self.graph.ir.vbank[old_out]
                        .overlap_range(&real_addr, real_size, env.arch.spaces())
                        .ok_or_else(|| CoreError::low("Output of the call does not overlap the return value"))?;
                    self.op_set_input(env, sub, real_out, 0)?;
                    let c = self.new_constant(env, 4, overlap as u64)?;
                    self.op_set_input(env, sub, c, 1)?;
                    self.op_insert_after(sub, op)?;
                } else if psize < old_size {
                    let overlap = old_addr
                        .justified_contain(env.arch.spaces(), old_size, &paddr, psize, false)
                        .ok_or_else(|| CoreError::low("Return value is not contained in the output of the call"))?;
                    // Test whether the new prototype naturally extends its output
                    let (mut opc, _) = self
                        .spec(fc)?
                        .proto()
                        .assumed_output_extension(&paddr, psize, &env.view());
                    if opc != OpCode::CpuiCopy && overlap == 0 {
                        // If oldOut looks like a natural extension of the true output type, create the extension op
                        if opc == OpCode::CpuiPiece {
                            // Extend based on the data-type
                            opc = if pmeta == Metatype::Int { OpCode::CpuiIntSext } else { OpCode::CpuiIntZext };
                        }
                        if let Some(ind) = ind_op {
                            self.op_uninsert(ind)?;
                            self.op_remove_input(&env.view(), ind, 1);
                            self.op_set_opcode(ind, opc);
                            self.op_set_input(env, ind, real_out, 0)?;
                            self.op_insert_after(ind, op)?;
                        } else {
                            let extop = self.new_op(1, pc);
                            self.op_set_opcode(extop, opc);
                            self.op_set_output(env, extop, old_out)?; // Move newout from -op- to -extop-
                            self.op_set_input(env, extop, real_out, 0)?;
                            self.op_insert_after(extop, op)?;
                        }
                    } else {
                        // If all else fails, concatenate in extra byte from something "indirectly created" by -op-
                        if let Some(ind) = ind_op {
                            self.op_unlink(&env.view(), ind)?;
                        }
                        let (real_addr, real_size) = {
                            let r = &self.graph.ir.vbank[real_out];
                            (r.addr(), r.size())
                        };
                        let most_sig_size = old_size - overlap - real_size;
                        let big = old_addr.is_big_endian(env.arch.spaces());
                        let mut last_op = op;
                        if overlap != 0 {
                            // We need to append less significant bytes to realOut for this oldOut
                            let mut lo_addr = old_addr;
                            if big {
                                lo_addr = lo_addr.add(env.arch.spaces(), i64::from(old_size - overlap));
                            }
                            let new_ind = self.new_indirect_creation(env, op, &lo_addr, overlap, true)?;
                            let concat = self.new_op(2, pc);
                            self.op_set_opcode(concat, OpCode::CpuiPiece);
                            self.op_set_input(env, concat, real_out, 0)?; // Most significant part
                            let lo_out = self.graph.ir.obank[new_ind].output().ok_or_else(|| CoreError::low("Indirect creation has no output"))?;
                            self.op_set_input(env, concat, lo_out, 1)?; // Least sig
                            self.op_insert_after(concat, op)?;
                            if most_sig_size != 0 {
                                let at = if big { real_addr } else { lo_addr };
                                self.new_varnode_out(env, overlap + real_size, &at, concat)?;
                            }
                            last_op = concat;
                        }
                        if most_sig_size != 0 {
                            // We need to append more significant bytes to realOut for this oldOut
                            let mut hi_addr = old_addr;
                            if !big {
                                hi_addr = hi_addr.add(env.arch.spaces(), i64::from(real_size + overlap));
                            }
                            let new_ind = self.new_indirect_creation(env, op, &hi_addr, most_sig_size, true)?;
                            let concat = self.new_op(2, pc);
                            self.op_set_opcode(concat, OpCode::CpuiPiece);
                            let hi_out = self.graph.ir.obank[new_ind].output().ok_or_else(|| CoreError::low("Indirect creation has no output"))?;
                            self.op_set_input(env, concat, hi_out, 0)?;
                            let last_out = self.graph.ir.obank[last_op].output().ok_or_else(|| CoreError::low("Concatenation has no output"))?;
                            self.op_set_input(env, concat, last_out, 1)?;
                            self.op_insert_after(concat, last_op)?;
                            last_op = concat;
                        }
                        self.op_set_output(env, last_op, old_out)?; // We have completed the redefinition of this oldOut
                    }
                }
            }
        }
        self.spec_mut(fc)?.clear_active_output();
        Ok(())
    }

    /// Check whether the call can be converted to a new, locked prototype without missing any
    /// data-flow (`lateRestriction`), once parameter recovery has discovered the definitive
    /// prototype. If so the call's prototype is replaced, and the new input varnodes and the
    /// varnodes that intersect the new output are passed back (to
    /// [`commit_new_inputs`](Self::commit_new_inputs) and
    /// [`commit_new_outputs`](Self::commit_new_outputs)). `None` means the call cannot be fully
    /// converted.
    ///
    /// # Errors
    /// The call has no specification, or the restricted prototype has no output.
    pub fn late_restriction(
        &mut self,
        env: &FuncEnv<'_, '_>,
        fc: CallSpecId,
        restricted: &FuncProto,
    ) -> CoreResult<Option<(NewInputs, Vec<VarnodeId>)>> {
        if !self.spec(fc)?.proto().has_model() {
            self.spec_mut(fc)?.proto_mut().copy_from(restricted);
            return Ok(Some((Vec::new(), Vec::new())));
        }
        if !self.spec(fc)?.proto().is_compatible(restricted, env) {
            return Ok(None);
        }
        if restricted.is_dotdotdot() && !self.spec(fc)?.is_input_active() {
            return Ok(None);
        }
        let mut newinput = Vec::new();
        if restricted.is_input_locked(env) {
            match self.transfer_locked_input(env, fc, restricted)? {
                Some(v) => newinput = v, // Redo all the varnode inputs (if possible)
                None => return Ok(None),
            }
        }
        let mut newoutput = Vec::new();
        if restricted.is_output_locked(env) {
            newoutput = self.transfer_locked_output(env, fc, restricted)?; // Redo all the varnode outputs
        }
        self.spec_mut(fc)?.proto_mut().copy_from(restricted); // Convert ourselves to restrictedProto
        Ok(Some((newinput, newoutput)))
    }

    /// Convert the call from indirect to direct (`deindirect`). The call must be a `CALLIND` and
    /// `callee` the function it actually calls, whose prototype is `newproto`. If the current state
    /// of the data-flow allows converting to the prototype of the callee without dropping
    /// information the conversion is done now, otherwise a restart is requested so decompilation
    /// starts over with the direct call in hand.
    ///
    /// # Errors
    /// The call has no specification, or an op or varnode cannot be built.
    pub fn deindirect(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        callee: CalleeInfo<'_>,
        newproto: &FuncProto,
    ) -> CoreResult<()> {
        self.spec_mut(fc)?.set_deindirect_callee(&callee);
        let op = self.spec(fc)?.op();
        let vn = self.new_varnode_call_specs(env, fc)?;
        self.op_set_input(env, op, vn, 0)?;
        self.op_set_opcode(op, OpCode::CpuiCall);
        let at = self.graph.ir.obank[op].addr();
        self.localoverride.insert_indirect_override(at, callee.address);

        // Try our best to merge existing prototype with the one we have just been handed
        if !newproto.is_no_return() && !newproto.is_inline() {
            if self.spec(fc)?.proto().is_override() {
                // If we are overridden at the call-site
                return Ok(()); // Don't use the discovered function prototype
            }
            if let Some((newinput, newoutput)) = self.late_restriction(&env.view(), fc, newproto)? {
                self.commit_new_inputs(env, fc, newinput)?;
                self.commit_new_outputs(env, fc, &newoutput)?;
                return Ok(()); // We have successfully updated the prototype, don't restart
            }
        }
        self.set_restart_pending(true);
        Ok(())
    }

    /// Force a more restrictive prototype on the call (`forceSet`), typically recovered from a
    /// function pointer data-type that was propagated to it. As for
    /// [`deindirect`](Self::deindirect) the conversion is made now if no data-flow is lost, else a
    /// restart is requested. The prototype is remembered as an override so the restart finds it.
    ///
    /// # Errors
    /// The call has no specification, or an op or varnode cannot be built.
    pub fn force_set(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId, fp: &FuncProto) -> CoreResult<()> {
        let op = self.spec(fc)?.op();
        // Copy the recovered prototype into the override manager so that future restarts don't
        // have to rediscover it
        let mut newproto = FuncProto::new();
        newproto.copy_from(fp);
        let at = self.graph.ir.obank[op].addr();
        self.localoverride.insert_proto_override(at, newproto);
        if let Some((newinput, newoutput)) = self.late_restriction(&env.view(), fc, fp)? {
            self.commit_new_inputs(env, fc, newinput)?;
            self.commit_new_outputs(env, fc, &newoutput)?;
        } else {
            // Too late to make restrictions to correct prototype: force a restart
            self.set_restart_pending(true);
        }
        // Regardless of what happened, lock the prototype so it doesn't happen again
        let proto = self.spec_mut(fc)?.proto_mut();
        proto.set_input_lock(true, env);
        proto.set_input_errors(fp.has_input_errors());
        proto.set_output_errors(fp.has_output_errors());
        Ok(())
    }

    /// Throw out any parameter-shift parameters of the call (`paramshiftModifyStop`). Returns
    /// `true` if a change was made.
    ///
    /// # Errors
    /// The call has fewer inputs than it has shifted parameters.
    pub fn paramshift_modify_stop(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId) -> CoreResult<bool> {
        let (op, shift) = {
            let spec = self.spec(fc)?;
            (spec.op(), spec.paramshift())
        };
        if !self.spec_mut(fc)?.begin_paramshift_removal() {
            return Ok(false);
        }
        if (self.graph.ir.obank[op].num_input() as i64) < i64::from(shift) + 1 {
            return Err(CoreError::low("Paramshift mechanism is confused"));
        }
        for _ in 0..shift {
            // ProtoStore should have been converted to ProtoStoreInternal by paramshiftModifyStart
            self.op_remove_input(&env.view(), op, 1);
            self.spec_mut(fc)?.proto_mut().remove_param(0, env)?;
        }
        Ok(true)
    }

    // ---- ParamActive: trials to final inputs and outputs -------------------------------------------

    /// Collect the varnode of each output trial of the call (`collectOutputTrialVarnodes`). They
    /// are attached to the `INDIRECT`s that precede the call, and are passed back in the order of
    /// the trials. The trial of a varnode is reset to the varnode's exact storage.
    ///
    /// # Errors
    /// The call has no specification, or the call has an output already.
    pub fn collect_output_trial_varnodes(&mut self, env: &FuncEnv<'_, '_>, fc: CallSpecId) -> CoreResult<Vec<Option<VarnodeId>>> {
        let op = self.spec(fc)?.op();
        if self.graph.ir.obank[op].output().is_some() {
            return Err(CoreError::low("Output of call was determined prematurely"));
        }
        let spaces = env.arch.spaces();
        let ntrials = self.spec(fc)?.active_output().num_trials();
        let mut trialvn: Vec<Option<VarnodeId>> = vec![None; ntrials]; // Size of array should match number of trials
        let mut indop = self.graph.ir.obank.previous_op(op);
        while let Some(ind) = indop {
            if self.graph.ir.obank[ind].code() != OpCode::CpuiIndirect {
                break;
            }
            if self.graph.ir.obank[ind].is_indirect_creation() {
                if let Some(vn) = self.graph.ir.obank[ind].output() {
                    let (addr, size) = {
                        let v = &self.graph.ir.vbank[vn];
                        (v.addr(), v.size())
                    };
                    let active = self.spec_mut(fc)?.active_output_mut();
                    if let Some(index) = active.which_trial(spaces, &addr, size) {
                        trialvn[index] = Some(vn);
                        // the exact varnode may have changed, so we reset the trial
                        active.trial_mut(index).set_address(addr, size);
                    }
                }
            }
            indop = self.graph.ir.obank.previous_op(ind);
        }
        Ok(trialvn)
    }

    /// Make a final activity check on the input trials that might have been affected by
    /// conditional execution (`finalInputCheck`): such a trial that no longer has a realistic
    /// ancestor is converted to *not used*.
    ///
    /// # Errors
    /// The call has no specification, or the data-flow is malformed.
    pub fn final_input_check(&mut self, env: &FuncEnv<'_, '_>, fc: CallSpecId) -> CoreResult<()> {
        let spaces = env.arch.spaces();
        let op = self.spec(fc)?.op();
        let mut ancestor_real = AncestorRealistic::new();
        for i in 0..self.spec(fc)?.active_input().num_trials() {
            let mut trial: ParamTrial = self.spec(fc)?.active_input().trial(i).clone();
            if !trial.is_active() || !trial.has_cond_exe_effect() {
                continue;
            }
            let slot = trial.slot() as usize;
            if !ancestor_real.execute(&self.graph, spaces, op, slot, &mut trial, false)? {
                trial.mark_no_use();
            }
            *self.spec_mut(fc)?.active_input_mut().trial_mut(i) = trial;
        }
        Ok(())
    }

    /// An [`AliasChecker`] for the local variables of the function (`AliasChecker::gather` with
    /// the deferred calculation): which stack locations might be reached through a pointer.
    ///
    /// # Errors
    /// The stack pointer input cannot be searched for.
    pub fn new_alias_checker(&self, env: &FuncEnv<'_, '_>, space: SpaceId) -> CoreResult<AliasChecker> {
        let empty = crate::decompiler::core::address::RangeList::new();
        let model = self.funcp.model().map(|m| env.arch.model(m));
        let layout = LocalLayout {
            has_model: model.is_some(),
            stack_grows_negative: model.is_none_or(|m| m.is_stack_grows_negative()),
            local_range: model.map_or(&empty, |m| m.local_range()),
            param_range: model.map_or(&empty, |m| m.param_range()),
        };
        let spacebase = self.find_spacebase_input(env, space)?;
        let view = self.graph.view();
        let mut checker = AliasChecker::new();
        checker.gather(env.arch.spaces(), space, spacebase, &layout, true, &self.graph.ir.vbank, &view);
        Ok(checker)
    }

    /// Mark whether the input trials of the call are being actively used (`checkInputTrialUse`):
    /// a trial is *active* if a write to it reaches the call with no read in between. Trials that
    /// are definitely not parameters have their data-flow into the call replaced by a zero.
    ///
    /// # Errors
    /// The call has no specification, is in dead code, or the data-flow is malformed.
    pub fn check_input_trial_use(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        aliascheck: &mut AliasChecker,
    ) -> CoreResult<()> {
        let op = self.spec(fc)?.op();
        if self.graph.ir.obank[op].is_dead() {
            return Err(CoreError::low("Function call in dead code"));
        }
        let maxancestor = TRIM_RECURSE_MAX;
        let mut callee_pop = false;
        let mut expop = 0;
        {
            let view = env.view();
            let proto = self.spec(fc)?.proto();
            if proto.has_model() {
                callee_pop = proto.model_extra_pop(&view) == crate::decompiler::core::fspec::EXTRAPOP_UNKNOWN;
                if callee_pop {
                    expop = proto.extra_pop();
                    // Tried to use getEffectiveExtraPop at one point, but it is too unreliable
                    if expop == crate::decompiler::core::fspec::EXTRAPOP_UNKNOWN || expop <= 4 {
                        callee_pop = false;
                    }
                    // If the subfunctions do their own parameter popping and if the extrapop is
                    // successfully recovered this is hard evidence about which trials are active.
                    // If the extrapop is 4, this might be a _cdecl convention, and doesn't
                    // necessarily mean that there are no parameters
                }
            }
        }
        let mut ancestor_real = AncestorRealistic::new();
        for i in 0..self.spec(fc)?.active_input().num_trials() {
            let mut trial: ParamTrial = self.spec(fc)?.active_input().trial(i).clone();
            if trial.is_checked() {
                continue;
            }
            let slot = trial.slot() as usize;
            let vn = self.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Call input slot is empty"))?;
            let (vspace, vaddr, vsize) = {
                let v = &self.graph.ir.vbank[vn];
                (v.space(), v.addr(), v.size())
            };
            if env.arch.spaces().space(vspace).space_type() == SpaceType::SpaceBase {
                let aliased = {
                    let view = self.graph.view();
                    aliascheck.has_local_alias(&self.graph.ir.vbank, &view, vn)
                };
                let in_local = self.funcp.local_range(&env.view()).is_some_and(|r| r.in_range(&vaddr, 1));
                if aliased {
                    trial.mark_no_use();
                } else if !in_local {
                    trial.mark_no_use();
                } else if callee_pop {
                    let last = trial.address().offset.wrapping_add((trial.size() - 1) as u64);
                    if (last as i32) < expop {
                        trial.mark_active();
                    } else {
                        trial.mark_no_use();
                    }
                } else if ancestor_real.execute(&self.graph, env.arch.spaces(), op, slot, &mut trial, false)? {
                    if self.ancestor_op_use(env.arch.spaces(), maxancestor, vn, op, &mut trial, 0, 0)? {
                        trial.mark_active();
                    } else {
                        trial.mark_inactive();
                    }
                } else {
                    trial.mark_no_use(); // Stackvar for unrealistic ancestor is definitely not a parameter
                }
            } else if ancestor_real.execute(&self.graph, env.arch.spaces(), op, slot, &mut trial, true)? {
                if self.ancestor_op_use(env.arch.spaces(), maxancestor, vn, op, &mut trial, 0, 0)? {
                    trial.mark_active();
                    if trial.has_cond_exe_effect() {
                        self.spec_mut(fc)?.active_input_mut().mark_needs_final_check();
                    }
                } else {
                    trial.mark_inactive();
                }
            } else if self.graph.ir.vbank[vn].is_input() {
                // Not likely a parameter but maybe
                trial.mark_inactive();
            } else {
                trial.mark_no_use(); // An ancestor is unaffected, an unusual input, or killed by a call
            }
            let notused = trial.is_definitely_not_used();
            *self.spec_mut(fc)?.active_input_mut().trial_mut(i) = trial;
            if notused {
                // If definitely not used, free up the dataflow
                let zero = self.new_constant(env, vsize, 0)?;
                self.op_set_input(env, op, zero, slot)?;
            }
        }
        Ok(())
    }

    /// Mark whether the output trials of the call are being actively used (`checkOutputTrialUse`):
    /// a trial is active if the first occurrence of its storage after the call is a read, which is
    /// to say that data-flow and dead-code analysis kept a varnode for it. Passes back the varnode
    /// of each trial.
    ///
    /// # Errors
    /// The call has no specification, has an output already, or a trial was checked already.
    pub fn check_output_trial_use(&mut self, env: &FuncEnv<'_, '_>, fc: CallSpecId) -> CoreResult<Vec<Option<VarnodeId>>> {
        let trialvn = self.collect_output_trial_varnodes(env, fc)?;
        // The location is either used or not. If it is used it can either be the official output
        // or a killedbycall, so whether the trial is present as a varnode (as determined by
        // dataflow and deadcode analysis) determines whether we consider the trial active or not
        for (i, vn) in trialvn.iter().enumerate() {
            let curtrial = self.spec_mut(fc)?.active_output_mut().trial_mut(i);
            if curtrial.is_checked() {
                return Err(CoreError::low("Output trial has been checked prematurely"));
            }
            if vn.is_some() {
                curtrial.mark_active();
            } else {
                curtrial.mark_inactive(); // don't call markNoUse, the value may be returned but not used
            }
        }
        Ok(trialvn)
    }

    /// Set the final input varnodes of the call from the `ParamActive` analysis
    /// (`buildInputFromTrials`): varnodes that don't look like parameters are removed, unreferenced
    /// parameters are filled in and the other inputs are truncated if they are too big. The
    /// prototype itself is unchanged.
    ///
    /// # Errors
    /// The call has no specification, or an op or varnode cannot be built.
    pub fn build_input_from_trials(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId) -> CoreResult<()> {
        let op = self.spec(fc)?.op();
        let first = self.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("Call has no destination"))?;
        let mut newparam: Vec<VarnodeId> = vec![first]; // Preserve the fspec parameter
        if self.spec(fc)?.proto().is_dotdotdot() && self.spec(fc)?.proto().is_input_locked(&env.view()) {
            // if varargs, move the fixed args to the beginning of the list in order to preserve
            // relative order of variable args
            self.spec_mut(fc)?.sort_fixed_position_trials(&env.view())?;
        }
        let stackoffset = self.spec(fc)?.spacebase_offset();
        let scope = self.scope_local();
        for i in 0..self.spec(fc)?.active_input().num_trials() {
            let paramtrial: ParamTrial = self.spec(fc)?.active_input().trial(i).clone();
            if !paramtrial.is_used() {
                continue; // Don't keep unused parameters
            }
            let sz = paramtrial.size();
            let spc = paramtrial.address().space;
            let mut off = paramtrial.address().offset;
            let isspacebase = env.arch.spaces().space(spc).space_type() == SpaceType::SpaceBase;
            if isspacebase {
                off = env.arch.spaces().space(spc).wrap_offset(stackoffset.wrapping_add(off)); // Translate the parameter address relative to caller's spacebase
            }
            let vn = if paramtrial.is_unref() {
                // recovered unreferenced address as part of prototype
                self.new_varnode(env, sz, &Address::new(spc, off), None)? // We need to create the varnode
            } else {
                let vn = self.graph.ir.obank[op]
                    .input(paramtrial.slot() as usize)
                    .ok_or_else(|| CoreError::low("Call input slot is empty"))?; // Where parameter is currently
                let (vsize, vaddr) = {
                    let v = &self.graph.ir.vbank[vn];
                    (v.size(), v.addr())
                };
                if vsize > sz {
                    // Varnode is bigger than type: create truncate op
                    let pc = self.graph.ir.obank[op].addr();
                    let newop = self.new_op(2, pc);
                    let at = if env.arch.is_big_endian() { vaddr.add(env.arch.spaces(), i64::from(vsize - sz)) } else { vaddr };
                    let outvn = self.new_varnode_out(env, sz, &at, newop)?;
                    self.op_set_opcode(newop, OpCode::CpuiSubpiece);
                    self.op_set_input(env, newop, vn, 0)?;
                    let zero = self.new_constant(env, 1, 0)?;
                    self.op_set_input(env, newop, zero, 1)?;
                    self.op_insert_before(newop, op)?;
                    outvn
                } else {
                    vn
                }
            };
            newparam.push(vn);
            // Mark the stack range used to pass this parameter as unmapped
            if isspacebase {
                if let Some(scope) = scope {
                    let spaces = env.arch.spaces();
                    if let Some(w) = env.db.mark_not_mapped(scope, spc, off, sz, true, spaces)? {
                        self.warning_header(&w);
                    }
                }
            }
        }
        self.op_set_all_input(env, op, &newparam)?; // Set final parameter list
        self.spec_mut(fc)?.active_input_mut().delete_unused_trials();
        Ok(())
    }

    /// Check whether the two varnodes are merged into a whole (`findPreexistingWhole`): if they are
    /// immediately merged by a `PIECE` and aren't used for anything else, return the whole.
    pub fn find_preexisting_whole(&self, vn1: VarnodeId, vn2: VarnodeId) -> Option<VarnodeId> {
        let vbank = &self.graph.ir.vbank;
        let op1 = vbank[vn1].lone_descend()?;
        let op2 = vbank[vn2].lone_descend()?;
        if op1 != op2 {
            return None;
        }
        if self.graph.ir.obank[op1].code() != OpCode::CpuiPiece {
            return None;
        }
        self.graph.ir.obank[op1].output()
    }

    /// Set the final output varnode of the call from the `ParamActive` analysis of its trials
    /// (`buildOutputFromTrials`). The active output trial becomes the output of the call; two
    /// active trials are merged into a single output; the `INDIRECT`s that held the trials are
    /// removed. The prototype itself is unchanged. `trialvn` is the list passed back by
    /// [`check_output_trial_use`](Self::check_output_trial_use).
    ///
    /// # Errors
    /// The call has no specification, a used trial has no varnode, or an op cannot be built.
    pub fn build_output_from_trials(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        trialvn: &[Option<VarnodeId>],
    ) -> CoreResult<()> {
        let op = self.spec(fc)?.op();
        let mut finalvn: Vec<VarnodeId> = Vec::new();
        for i in 0..self.spec(fc)?.active_output().num_trials() {
            // Reorder the varnodes
            let curtrial = self.spec(fc)?.active_output().trial(i);
            if !curtrial.is_used() {
                break;
            }
            let vn = usize::try_from(curtrial.slot() - 1)
                .ok()
                .and_then(|s| trialvn.get(s).copied().flatten())
                .ok_or_else(|| CoreError::low("Used output trial has no varnode"))?;
            finalvn.push(vn);
        }
        self.spec_mut(fc)?.active_output_mut().delete_unused_trials(); // This deletes unused, and renumbers used (matches finalvn)
        let ntrials = self.spec(fc)?.active_output().num_trials();
        if ntrials == 0 {
            return Ok(()); // Nothing is a formal output
        }
        let mut deletedops: Vec<OpId> = Vec::new();
        let def_of = |f: &Funcdata, vn: VarnodeId| f.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Output trial varnode is not written"));
        if ntrials == 1 {
            // We have a single, properly justified output
            let finaloutvn = finalvn[0];
            deletedops.push(def_of(self, finaloutvn)?);
            self.op_set_output(env, op, finaloutvn)?; // Move varnode to its new position as output of call
        } else if ntrials == 2 {
            let (hivn, lovn) = if self.spec(fc)?.active_output().is_join_reverse() {
                (finalvn[0], finalvn[1])
            } else {
                (finalvn[1], finalvn[0])
            };
            if self.is_double_precis_on() {
                self.graph.ir.vbank[lovn].set_precis_lo(); // Mark that these varnodes are part of a larger precision whole
                self.graph.ir.vbank[hivn].set_precis_hi();
            }
            deletedops.push(def_of(self, hivn)?);
            deletedops.push(def_of(self, lovn)?);
            match self.find_preexisting_whole(hivn, lovn) {
                None => {
                    let (hiaddr, hisize, loaddr, losize) = {
                        let (h, l) = (&self.graph.ir.vbank[hivn], &self.graph.ir.vbank[lovn]);
                        (h.addr(), h.size(), l.addr(), l.size())
                    };
                    let regs = env.arch.program();
                    let joinaddr = env.arch.spaces_mut().construct_join_address(regs, &hiaddr, hisize, &loaddr, losize)?;
                    let finaloutvn = self.new_varnode(env, hisize + losize, &joinaddr, None)?;
                    let finaloutvn = self.op_set_output(env, op, finaloutvn)?;
                    let pc = self.graph.ir.obank[op].addr();
                    let sublo = self.new_op(2, pc);
                    self.op_set_opcode(sublo, OpCode::CpuiSubpiece);
                    self.op_set_input(env, sublo, finaloutvn, 0)?;
                    let zero = self.new_constant(env, 4, 0)?;
                    self.op_set_input(env, sublo, zero, 1)?;
                    self.op_set_output(env, sublo, lovn)?;
                    self.op_insert_after(sublo, op)?;
                    let subhi = self.new_op(2, pc);
                    self.op_set_opcode(subhi, OpCode::CpuiSubpiece);
                    self.op_set_input(env, subhi, finaloutvn, 0)?;
                    let shift = self.new_constant(env, 4, losize as u64)?;
                    self.op_set_input(env, subhi, shift, 1)?;
                    self.op_set_output(env, subhi, hivn)?;
                    self.op_insert_after(subhi, op)?;
                }
                Some(whole) => {
                    // Preexisting whole
                    deletedops.push(def_of(self, whole)?); // Its inputs are used only in this op
                    self.op_set_output(env, op, whole)?;
                }
            }
        } else {
            return Ok(());
        }
        for dop in deletedops {
            // Destroy the original INDIRECT ops
            let in0 = self.graph.ir.obank[dop].input(0);
            let in1 = self.graph.ir.obank[dop].input(1);
            self.op_destroy(&env.view(), dop)?;
            if let Some(v) = in0 {
                self.delete_varnode(v)?;
            }
            if let Some(v) = in1 {
                self.delete_varnode(v)?;
            }
        }
        Ok(())
    }
}
