//! `ActionNameVars` (`coreaction.cc`): choose names for all high-level variables.

use std::collections::HashMap;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::database::{NameEnv, VarnodeNameInfo};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{HighId, VarnodeId};
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// A name recommended for a variable because it is passed to a sub-function parameter of that
/// name (`OpRecommend`).
struct OpRecommend {
    /// The data-type of the parameter, `None` if the variable is passed through a cast.
    ct: Option<TypeId>,
    /// The recommended name.
    namerec: String,
}

/// Choose names for all high-level variables (`ActionNameVars`).
pub struct ActionNameVars;

impl ActionNameVars {
    /// Name the varnode that seems to be the putative switch variable of an unrecovered jump-table
    /// with a special name (`lookForBadJumpTables`).
    fn look_for_bad_jump_tables(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let localmap = data.local_scope_id()?;
        for i in 0..data.num_calls() {
            let Some(fc) = data.call_spec(data.call_specs_at(i)) else { continue };
            if !fc.is_bad_jump_table() {
                continue;
            }
            let op = fc.op();
            let mut vn = data.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("Call without a target"))?;
            let v = &data.graph.ir.vbank[vn];
            if v.is_implied() && v.is_written() {
                // Skip any cast into the function
                if let Some(castop) = v.def() {
                    if data.graph.ir.obank[castop].code() == OpCode::CpuiCast {
                        if let Some(i0) = data.graph.ir.obank[castop].input(0) {
                            vn = i0;
                        }
                    }
                }
            }
            if data.graph.ir.vbank[vn].is_free() {
                continue;
            }
            let high = data.require_high(vn)?;
            let Some(sym) = data.high_symbol(&env.view(), high)? else { continue };
            let s = env.db.symbol(sym);
            if s.is_name_locked() {
                continue; // Override any unlocked name
            }
            let scope = s.scope();
            if env.db.owner_of(scope) != localmap {
                continue; // Only name this in the local scope
            }
            let newname = env.db.make_name_unique(localmap, "UNRECOVERED_JUMPTABLE")?;
            env.db.rename_symbol(scope, sym, &newname)?;
        }
        Ok(())
    }

    /// Add a recommendation to the map based on a particular sub-function parameter: we know `vn`
    /// holds the data-flow for the parameter `j` of the call `i`, so try to attach its name to
    /// `vn`'s variable. If `vn` is input to multiple functions, the one whose parameter has the
    /// most specified type is preferred. If `vn` is passed via a cast, the name is only used if no
    /// other function takes `vn` as a parameter (`makeRec`).
    fn make_rec(
        data: &mut Funcdata,
        env: &FuncEnvMut<'_, '_>,
        call: usize,
        j: usize,
        mut vn: VarnodeId,
        recmap: &mut HashMap<HighId, OpRecommend>,
    ) -> CoreResult<()> {
        let view = env.view();
        let pe = view.params();
        let Some(fc) = data.call_spec(data.call_specs_at(call)) else { return Ok(()) };
        let Some(param) = fc.proto().param(j, &view) else { return Ok(()) };
        if !param.is_name_locked(pe) || param.is_name_undefined(pe) {
            return Ok(());
        }
        if data.graph.ir.vbank[vn].size() != param.size(pe) {
            return Ok(());
        }
        let mut ct = Some(param.ty(pe));
        let name = param.name(pe).to_string();
        let v = &data.graph.ir.vbank[vn];
        if v.is_implied() && v.is_written() {
            // Skip any cast into the function
            if let Some(castop) = v.def() {
                if data.graph.ir.obank[castop].code() == OpCode::CpuiCast {
                    if let Some(i0) = data.graph.ir.obank[castop].input(0) {
                        vn = i0;
                        ct = None; // Indicate that this is a less preferred name
                    }
                }
            }
        }
        let high = data.require_high(vn)?;
        if data.highs.is_addr_tied(high, &data.graph.ir.vbank) {
            return Ok(()); // Don't propagate parameter name to address tied variable
        }
        if name.starts_with("param_") {
            return Ok(());
        }
        if let Some(old) = recmap.get_mut(&high) {
            // We have seen this varnode before
            let Some(newct) = ct else { return Ok(()) }; // Cannot override with null (casted) type
            if let Some(oldtype) = old.ct {
                if env.types.type_order(oldtype, newct) <= 0 {
                    return Ok(()); // oldtype is more specified
                }
            }
            old.ct = Some(newct);
            old.namerec = name;
        } else {
            recmap.insert(high, OpRecommend { ct, namerec: name });
        }
        Ok(())
    }

    /// Collect potential variable names from sub-function parameters: run through all
    /// sub-functions with a known prototype and collect potential names for the varnodes that
    /// pass the parameters. For these varnodes, select from among these names
    /// (`lookForFuncParamNames`).
    fn look_for_func_param_names(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        varlist: &[VarnodeId],
    ) -> CoreResult<()> {
        let numfunc = data.num_calls();
        if numfunc == 0 {
            return Ok(());
        }
        let mut recmap: HashMap<HighId, OpRecommend> = HashMap::new();
        let localmap = data.local_scope_id()?;
        for i in 0..numfunc {
            // Run through all calls to functions
            let Some(fc) = data.call_spec(data.call_specs_at(i)) else { continue };
            let view = env.view();
            if !fc.proto().is_input_locked(&view) {
                continue;
            }
            let op = fc.op();
            let mut numparam = fc.proto().num_params(&*env.db);
            let numinput = data.graph.ir.obank[op].num_input();
            if numparam >= numinput {
                numparam = numinput.saturating_sub(1);
            }
            for j in 0..numparam {
                // Looking for a parameter
                let Some(vn) = data.graph.ir.obank[op].input(j + 1) else { continue };
                Self::make_rec(data, env, i, j, vn, &mut recmap)?;
            }
        }
        if recmap.is_empty() {
            return Ok(());
        }
        for &vn in varlist {
            // Do the actual naming in the original (address based) order
            let v = &data.graph.ir.vbank[vn];
            if v.is_free() || v.is_input() {
                continue; // Don't override unaffected or input naming strategy
            }
            let high = data.require_high(vn)?;
            if data.highs[high].num_merge_classes() > 1 {
                continue; // Don't inherit a name if speculatively merged
            }
            let Some(sym) = data.high_symbol(&env.view(), high)? else { continue };
            if !env.db.symbol(sym).is_name_undefined() {
                continue;
            }
            if let Some(rec) = recmap.get(&high) {
                let newname = env.db.make_name_unique(localmap, &rec.namerec)?;
                let scope = env.db.symbol(sym).scope();
                env.db.rename_symbol(scope, sym, &newname)?;
            }
        }
        Ok(())
    }

    /// Link symbols associated with a given spacebase varnode: look for `PTRSUB` ops which
    /// indicate a symbol reference within the address space referred to by the spacebase varnode,
    /// decode any symbol reference and link it to the appropriate high-level variable
    /// (`linkSpacebaseSymbol`).
    fn link_spacebase_symbol(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        namerec: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let v = &data.graph.ir.vbank[vn];
        if !v.is_constant() && !v.is_input() {
            return Ok(());
        }
        let readers: Vec<_> = v.descend().to_vec();
        for op in readers {
            if data.graph.ir.obank[op].code() != OpCode::CpuiPtrsub {
                continue;
            }
            let Some(off_vn) = data.graph.ir.obank[op].input(1) else { continue };
            if let Some(sym) = data.link_symbol_reference(env, off_vn)? {
                if env.db.symbol(sym).is_name_undefined() {
                    namerec.push(off_vn);
                }
            }
        }
        Ok(())
    }

    /// Link formal symbols to their high-level variable in the function: run through all
    /// variables and set up the explicit mapping with existing symbols. If there is no matching
    /// symbol for a variable, a new one is created. Any symbol without a name is added to
    /// `namerec` for further name resolution (`linkSymbols`).
    fn link_symbols(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, namerec: &mut Vec<VarnodeId>) -> CoreResult<()> {
        let const_space = env.arch.spaces().constant_space();
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        for &curvn in &all {
            let v = &data.graph.ir.vbank[curvn];
            if v.space() != const_space {
                continue;
            }
            if v.symbol_entry().is_some() {
                data.link_symbol(env, curvn)?; // Special equate symbol
            } else if v.is_spacebase() {
                Self::link_spacebase_symbol(data, env, curvn, namerec)?;
            }
        }
        for &curvn in &all {
            let Some(v) = data.graph.ir.vbank.get(curvn) else { continue };
            let spc = v.space();
            if spc == const_space {
                continue;
            }
            if v.is_free() {
                continue;
            }
            if v.is_spacebase() {
                Self::link_spacebase_symbol(data, env, curvn, namerec)?;
            }
            let high = data.require_high(curvn)?;
            let vn = data.highs.name_representative(high, &data.graph.ir.vbank, env.arch.spaces())?;
            if vn != curvn {
                continue; // Hit each high only once
            }
            let high = data.require_high(vn)?;
            if !data.highs.has_name(high, &data.graph.ir.vbank)? {
                continue;
            }
            let Some(sym) = data.link_symbol(env, vn)? else { continue };
            // Can we associate high with a nameable symbol
            let s = env.db.symbol(sym);
            if s.is_name_undefined() && data.highs[high].symbol_offset() < 0 {
                namerec.push(vn); // Add if no name, and we have a high representing the whole
            }
            if env.db.symbol(sym).is_size_type_locked() {
                let (vsize, symsize) = (data.graph.ir.vbank[vn].size(), env.types.get(env.db.symbol(sym).type_id()).size());
                if vsize == symsize {
                    let ct = data.high_type_of(&env.view(), high)?;
                    env.db.override_size_lock_type(sym, ct, &*env.types)?;
                }
            }
            let scope = env.db.symbol(sym).scope();
            if data.graph.ir.vbank[vn].is_addr_tied() && !env.db.scope(scope).is_global() {
                data.highs.finalize_datatype(high, &data.graph.ir.vbank, &*env.db, &mut *env.types)?;
            }
        }
        Ok(())
    }
}

impl ActionLeaf for ActionNameVars {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut namerec: Vec<VarnodeId> = Vec::new();
        Self::link_symbols(data, env, &mut namerec)?;
        data.recover_name_recommendations_for_symbols(env)?; // Make sure recommended names hit before subfunc
        Self::look_for_bad_jump_tables(data, env)?;
        Self::look_for_func_param_names(data, env, &namerec)?;

        let mut base = 1;
        let localmap = data.local_scope_id()?;
        for &vn in &namerec {
            let high = data.require_high(vn)?;
            let Some(sym) = data.high_symbol(&env.view(), high)? else { continue };
            if env.db.symbol(sym).is_name_undefined() {
                let scope = env.db.symbol(sym).scope();
                // `Scope::buildDefaultName` only names after the Varnode when it is not a constant: the
                // representative of a symbol reached through a spacebase `PTRSUB` is the constant offset
                // (`linkSpacebaseSymbol`), and such a symbol is named from its own map entry
                let info = if data.graph.ir.vbank[vn].is_constant() {
                    None
                } else {
                    let v = &data.graph.ir.vbank[vn];
                    let (addr, flags) = (v.addr(), v.flags());
                    Some(VarnodeNameInfo {
                        addr,
                        flags,
                        use_point: data.use_point(vn, env.arch.spaces()),
                        is_input: data.highs.is_input(high, &data.graph.ir.vbank),
                    })
                };
                let nenv = NameEnv { spaces: env.arch.spaces(), regs: env.arch.program(), types: &*env.types };
                let newname = env.db.build_default_name(scope, sym, &mut base, info.as_ref(), &nenv)?;
                env.db.rename_symbol(scope, sym, &newname)?;
            }
        }
        let nenv = NameEnv { spaces: env.arch.spaces(), regs: env.arch.program(), types: &*env.types };
        env.db.assign_default_names(localmap, &mut base, &nenv)?;
        Ok(0)
    }
}
