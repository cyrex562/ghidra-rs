//! Where the function prototype, the local scope and the overrides meet the data-flow graph:
//! the *extrapop* of the function, the trial loop of `FuncProto::updateInput*`, the prototype
//! model and the local scope window, and the `ScopeLocal`/`Override` pieces that D12 left for
//! `Funcdata` (`annotateRawStackPtr`, the recommendations, `applyPrototype`, `applyIndirect`).

use std::collections::HashSet;

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::database::{GuardView, LocalLayout, RestructureInput};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{
    CallSpecId, ModelId, ParamActive, ParameterPieces, EXTRAPOP_UNKNOWN,
};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{DynamicHash, OpId, VarnodeId};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// Recover and return the *extrapop* of this function (`fillinExtrapop`): the number of bytes
    /// popped from the stack by the return, learned from the first `RETURN` of the body (a `ret n`
    /// of x86) and saved in the prototype.
    ///
    /// # Errors
    /// The bytes of the return instruction cannot be read.
    pub fn fillin_extrapop(&mut self, env: &FuncEnv<'_, '_>) -> CoreResult<i32> {
        if self.has_no_code() {
            // If no code to make a decision on either we already know it or we don't
            return Ok(self.funcp.extra_pop());
        }
        if self.funcp.extra_pop() != EXTRAPOP_UNKNOWN {
            return Ok(self.funcp.extra_pop()); // If we already know it, just return it
        }
        let Some(retop) = self.graph.ir.obank.iter_opcode(OpCode::CpuiReturn).next() else {
            return Ok(0); // If no return statements, answer is irrelevant
        };
        let mut buffer = [0u8; 4];
        let at = self.graph.ir.obank[retop].addr();
        env.arch.loader().load_fill(&mut buffer, &at).map_err(|e| CoreError::low(e.to_string()))?;
        let mut extrapop = 4; // The default case
        if buffer[0] == 0xc2 {
            extrapop = i32::from(buffer[2]); // Pull out immediate 16-bits
            extrapop <<= 8;
            extrapop += i32::from(buffer[1]);
            extrapop += 4; // extra 4 for the return address
        }
        self.funcp.set_extra_pop(extrapop); // Save what we have learned on the prototype
        Ok(extrapop)
    }

    /// Establish the prototype model and refresh the local scope's window of stack addresses from
    /// it. Call this instead of `func_proto_mut().set_model(..)` so the scope tracks the model.
    ///
    /// # Errors
    /// The local scope is not a local scope.
    pub fn set_model(&mut self, env: &mut FuncEnvMut<'_, '_>, m: Option<ModelId>) -> CoreResult<()> {
        self.funcp.set_model(m, env.arch);
        self.reset_local_window(env)
    }

    /// Build the input parameters of the prototype from the trial varnodes the input
    /// trial loop selected (`FuncProto::updateInputTypes`): a used trial becomes a parameter
    /// whose data-type is that of its varnode's high variable. `triallist[slot - 1]` is the
    /// varnode of a trial. Nothing changes if the input is locked.
    ///
    /// # Errors
    /// A parameter cannot be stored, or a varnode has no high variable.
    pub fn update_input_types(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        triallist: &[VarnodeId],
        activeinput: &ParamActive,
    ) -> CoreResult<()> {
        self.update_input_from_trials(env, triallist, activeinput, true)
    }

    /// Build the input parameters of the prototype from the used trials and a data-type per trial
    /// (`FuncProto::updateInputTypes(Funcdata &, const vector<Datatype *> &, ParamActive *)`):
    /// `type_list[slot - 1]` is the data-type of a trial.
    ///
    /// # Errors
    /// A parameter cannot be stored, or a trial's slot is outside the list.
    pub fn update_input_type_list(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        type_list: &[crate::decompiler::core::types::TypeId],
        activeinput: &ParamActive,
    ) -> CoreResult<()> {
        let mut pieces: Vec<ParameterPieces> = Vec::new();
        for i in 0..activeinput.num_trials() {
            let trial = activeinput.trial(i);
            if !trial.is_used() {
                continue;
            }
            let ty = *type_list
                .get((trial.slot() - 1) as usize)
                .ok_or_else(|| CoreError::low("Trial slot is outside the data-type list"))?;
            pieces.push(ParameterPieces { addr: *trial.address(), ty: Some(ty), flags: 0 });
        }
        self.funcp.update_input_from_pieces(&pieces, env)
    }

    /// As [`update_input_types`](Self::update_input_types) but every parameter gets the unknown
    /// data-type of its size (`FuncProto::updateInputNoTypes`).
    ///
    /// # Errors
    /// A parameter cannot be stored.
    pub fn update_input_no_types(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        triallist: &[VarnodeId],
        activeinput: &ParamActive,
    ) -> CoreResult<()> {
        self.update_input_from_trials(env, triallist, activeinput, false)
    }

    fn update_input_from_trials(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        triallist: &[VarnodeId],
        activeinput: &ParamActive,
        use_types: bool,
    ) -> CoreResult<()> {
        if self.funcp.is_input_locked(&env.view()) {
            return Ok(()); // Input is locked, do no updating
        }
        let mut pieces: Vec<ParameterPieces> = Vec::new();
        let mut used: HashSet<VarnodeId> = HashSet::new();
        for i in 0..activeinput.num_trials() {
            let trial = activeinput.trial(i);
            if !trial.is_used() {
                continue;
            }
            let vn = *triallist
                .get((trial.slot() - 1) as usize)
                .ok_or_else(|| CoreError::low("Trial slot is outside the trial varnode list"))?;
            if used.contains(&vn) {
                continue; // Make sure vn is used only once
            }
            let v = &self.graph.ir.vbank[vn];
            let (persist, vsize) = (v.is_persist(), v.size());
            let piece = if persist {
                let (addr, sz) = self.find_disjoint_cover(&env.view(), vn);
                let ty = if use_types && sz == vsize {
                    let h = self.require_high(vn)?;
                    self.high_type_of(&env.view(), h)?
                } else {
                    env.types.get_base(sz, Metatype::Unknown)?
                };
                ParameterPieces { addr, ty: Some(ty), flags: 0 }
            } else {
                let ty = if use_types {
                    let h = self.require_high(vn)?;
                    self.high_type_of(&env.view(), h)?
                } else {
                    env.types.get_base(vsize, Metatype::Unknown)?
                };
                ParameterPieces { addr: *trial.address(), ty: Some(ty), flags: 0 }
            };
            pieces.push(piece);
            used.insert(vn);
        }
        self.funcp.update_input_from_pieces(&pieces, env)
    }

    // ---- overrides -----------------------------------------------------------------------------------

    /// Apply a prototype override at the call's address to a call specification
    /// (`Override::applyPrototype`).
    pub fn apply_proto_override(&mut self, fc: CallSpecId) {
        let Some(spec) = self.calls.get(fc) else { return };
        let addr = self.graph.ir.obank[spec.op()].addr();
        if let Some(p) = self.localoverride.proto_override(&addr).cloned() {
            self.calls[fc].proto_mut().copy_from(&p);
        }
    }

    /// Apply an indirect-call override at the call's address to a call specification
    /// (`Override::applyIndirect`): the call gets the overriding target address.
    pub fn apply_indirect_override(&mut self, fc: CallSpecId) {
        let Some(spec) = self.calls.get(fc) else { return };
        let addr = self.graph.ir.obank[spec.op()].addr();
        if let Some(target) = self.localoverride.indirect_override(&addr) {
            self.calls[fc].set_address(target);
        }
    }

    // ---- the local scope --------------------------------------------------------------------------------

    /// Define stack symbols from the varnodes (`ScopeLocal::restructureVarnode`): gathers the
    /// ranges the function accesses, merges them into symbols, defines fake input symbols and
    /// optionally marks the unaliased ones. If the stack pointer is used at zero offset a
    /// `PTRSUB` placeholder is annotated afterwards.
    ///
    /// `alias_block_level` is `Architecture::alias_block_level`; the guards are those of heritage
    /// (not ported: the caller passes what it has).
    ///
    /// # Errors
    /// The scope is not local, a symbol cannot be created, or locked data-types overlap.
    pub fn restructure_local<G: GuardView>(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        aliasyes: bool,
        alias_block_level: i32,
        load_guards: &[G],
        store_guards: &[G],
    ) -> CoreResult<()> {
        let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?;
        let empty = crate::decompiler::core::address::RangeList::new();
        let first_return_op = self.get_first_return_op();
        let out = {
            let model = self.funcp.model().map(|m| env.arch.model(m));
            let layout = LocalLayout {
                has_model: model.is_some(),
                stack_grows_negative: model.is_none_or(|m| m.is_stack_grows_negative()),
                local_range: model.map_or(&empty, |m| m.local_range()),
                param_range: model.map_or(&empty, |m| m.param_range()),
            };
            let view = self.graph.view();
            let input = RestructureInput {
                layout,
                alias_block_level,
                vbank: &self.graph.ir.vbank,
                ops: &view,
                load_guards,
                store_guards,
                first_return_op,
            };
            env.db.restructure_varnode(scope, aliasyes, &input, env.arch.spaces(), env.types)?
        };
        for w in &out.warnings {
            self.warning_header(w);
        }
        if out.alias.first() == Some(&0) {
            // If a zero offset use of the stack pointer exists
            self.annotate_raw_stack_ptr(env)?; // Add a special placeholder PTRSUB
        }
        Ok(())
    }

    /// Replace each read of the input stack pointer by a non-additive op with the placeholder
    /// `PTRSUB(sp, #0)`, so the data-type system treats it as a zero-offset reference into the
    /// frame (`ScopeLocal::annotateRawStackPtr`). Only after data-type recovery has started.
    ///
    /// # Errors
    /// An op or varnode cannot be created.
    pub fn annotate_raw_stack_ptr(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        if !self.has_type_recovery_started() {
            return Ok(());
        }
        let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?;
        let space = env
            .db
            .local_scope(scope)
            .ok_or_else(|| CoreError::low("Scope is not a local scope"))?
            .space();
        let Some(sp_vn) = self.find_spacebase_input(&env.view(), space)? else { return Ok(()) };
        let obank = &self.graph.ir.obank;
        let mut ref_ops: Vec<OpId> = Vec::new();
        for &op in self.graph.ir.vbank[sp_vn].descend() {
            let o = &obank[op];
            if o.eval_type() == crate::decompiler::core::ir::pcode_op_flags::SPECIAL && !o.is_call() {
                continue;
            }
            if matches!(o.code(), OpCode::CpuiIntAdd | OpCode::CpuiPtrsub | OpCode::CpuiPtradd) {
                continue;
            }
            ref_ops.push(op);
        }
        for op in ref_ops {
            let Some(slot) = self.graph.ir.obank[op].get_slot(sp_vn) else { continue };
            let size = self.graph.ir.vbank[sp_vn].size();
            let zero = self.new_constant(env, size, 0)?;
            let ptrsub = self.new_op_before(env, op, OpCode::CpuiPtrsub, sp_vn, zero, None)?;
            let out = self.graph.ir.obank[ptrsub].output().ok_or_else(|| CoreError::low("PTRSUB has no output"))?;
            self.op_set_input(env, op, out, slot)?;
        }
        Ok(())
    }

    /// Run through the name recommendations of the local scope, attaching each to the symbol (or
    /// variable) it matches, if that is still unnamed
    /// (`ScopeLocal::recoverNameRecommendationsForSymbols`).
    ///
    /// # Errors
    /// A symbol cannot be renamed or a varnode remapped.
    pub fn recover_name_recommendations_for_symbols(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?;
        let param_usepoint = self.baseaddr.add(env.arch.spaces(), -1);
        let recs = env.db.local_scope(scope).ok_or_else(|| CoreError::low("Scope is not a local scope"))?.name_recommendations().to_vec();
        for rec in &recs {
            let (addr, usepoint, size) = (*rec.addr(), *rec.use_addr(), rec.size());
            let (sym, vn);
            if usepoint.is_invalid() {
                let Some(entry) = env.db.find_overlap(scope, &addr, size) else { continue }; // Recover any Symbol regardless of usepoint
                if *env.db.entry(entry).addr() != addr {
                    continue; // Make sure Symbol has matching address
                }
                let s = env.db.entry(entry).symbol();
                if env.db.symbol(s).flags() & vf::ADDRTIED == 0 {
                    continue; // Symbol must be address tied to match this name recommendation
                }
                sym = s;
                vn = self.find_linked_varnode(&env.view(), entry)?;
            } else {
                let found = if usepoint == param_usepoint {
                    self.find_varnode_input(size, &addr)
                } else {
                    self.find_varnode_written(size, &addr, &usepoint, None)
                };
                let Some(v) = found else { continue };
                let Some(h) = self.graph.ir.vbank[v].high() else { continue };
                let Some(s) = self.high_symbol(&env.view(), h)? else { continue };
                if env.db.symbol(s).flags() & vf::ADDRTIED != 0 {
                    continue; // Cannot use untied varnode as primary map for address tied symbol
                }
                let entry = env.db.first_whole_map(s)?;
                // entry->getAddr() does not need to match address of the recommendation
                if env.db.entry(entry).size() != size {
                    continue;
                }
                sym = s;
                vn = Some(v);
            }
            if !env.db.symbol(sym).is_name_undefined() {
                continue;
            }
            let unique = env.db.make_name_unique(scope, rec.name())?;
            env.db.rename_symbol(scope, sym, &unique)?;
            env.db.set_symbol_id(sym, rec.symbol_id());
            env.db.set_attribute(sym, vf::NAMELOCK, env.types);
            if let Some(vn) = vn {
                self.remap_varnode(env, vn, sym, &usepoint)?;
            }
        }
        let dyns = env.db.local_scope(scope).ok_or_else(|| CoreError::low("Scope is not a local scope"))?.dynamic_recommendations().to_vec();
        for dynrec in &dyns {
            let mut dhash = DynamicHash::new();
            let Some(vn) = dhash.find_varnode(&self.graph.ir, env.arch.spaces(), dynrec.address(), dynrec.hash()) else {
                continue;
            };
            if self.graph.ir.vbank[vn].is_annotation() {
                continue;
            }
            let Some(h) = self.graph.ir.vbank[vn].high() else { continue };
            let Some(sym) = self.high_symbol(&env.view(), h)? else { continue };
            if env.db.symbol(sym).scope() != scope {
                continue;
            }
            if !env.db.symbol(sym).is_name_undefined() {
                continue;
            }
            let unique = env.db.make_name_unique(scope, dynrec.name())?;
            env.db.rename_symbol(scope, sym, &unique)?;
            env.db.set_attribute(sym, vf::NAMELOCK, env.types);
            env.db.set_symbol_id(sym, dynrec.symbol_id());
            self.remap_dynamic_varnode(env, vn, sym, dynrec.address(), dynrec.hash())?;
        }
        Ok(())
    }

    /// Search the type recommendations for an input varnode at the recommended storage and apply
    /// the data-type to it, without overriding an existing type lock
    /// (`ScopeLocal::applyTypeRecommendations`).
    ///
    /// # Errors
    /// The function has no local scope.
    pub fn apply_type_recommendations(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let scope = self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))?;
        let recs: Vec<(crate::decompiler::core::address::Address, crate::decompiler::core::types::TypeId)> = env
            .db
            .local_scope(scope)
            .ok_or_else(|| CoreError::low("Scope is not a local scope"))?
            .type_recommendations()
            .iter()
            .map(|r| (*r.address(), r.data_type()))
            .collect();
        for (addr, dt) in recs {
            let size = env.types.get(dt).size();
            if let Some(vn) = self.find_varnode_input(size, &addr) {
                self.update_varnode_type(&env.view(), vn, dt, true, false);
            }
        }
        Ok(())
    }

    /// The prototype's storage as `VarnodeData` ranges the function treats as likely trash
    /// (`FuncProto::trashBegin`..`trashEnd`); a convenience over the environment.
    pub fn likely_trash(&self, env: &FuncEnv<'_, '_>) -> Vec<VarnodeData> {
        self.funcp.likely_trash(env).to_vec()
    }
}
