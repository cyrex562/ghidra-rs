//! The actions that set up the sub-function calls of a function: `ActionDefaultParams`,
//! `ActionFuncLink` and `ActionFuncLinkOutOnly`.

use std::sync::Arc;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::flow::FlowFunctions;
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Give every call without a prototype model a default one, and insert the p-code that a model's
/// "inject upon return" asks for (`ActionDefaultParams`).
pub struct ActionDefaultParams {
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
}

impl ActionDefaultParams {
    /// An action that looks callees up through `funcs`.
    pub fn new(funcs: Arc<dyn FlowFunctions + Send + Sync>) -> Self {
        ActionDefaultParams { funcs }
    }
}

impl ActionLeaf for ActionDefaultParams {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        // Special model used when evaluating called functions, else the default model
        let evalfp = env.arch.eval_called_model().or(env.arch.default_model());
        let calls: Vec<CallSpecId> = data.call_spec_ids().to_vec();
        for fcid in calls {
            let Some(fc) = data.call_spec(fcid) else { continue };
            if !fc.proto().has_model() {
                let entry = *fc.entry_address();
                // A recursive call finds the function being decompiled itself (`Scope::queryFunction`
                // returns this very `Funcdata`), whose symbol-backed prototype is copied by sharing its
                // local scope, so the call's parameters follow the types the symbols are given.
                let own = (!entry.is_invalid() && entry == data.address()).then(|| data.func_proto().clone());
                let callee = if own.is_some() || entry.is_invalid() { None } else { self.funcs.query_function(env, &entry)? };
                let Some(fc) = data.call_spec_mut(fcid) else { continue };
                if let Some(own) = own {
                    fc.proto_mut().copy_from(&own);
                    if !fc.proto().is_model_locked() && !fc.proto().has_matching_model(evalfp) {
                        fc.proto_mut().set_model(evalfp, env.arch);
                    }
                    insert_pcode(data, env, fcid)?;
                    continue;
                }
                match callee {
                    Some(other) => {
                        fc.proto_mut().copy_from(&other.proto);
                        if !fc.proto().is_model_locked() && !fc.proto().has_matching_model(evalfp) {
                            fc.proto_mut().set_model(evalfp, env.arch);
                        }
                    }
                    None => {
                        let model = evalfp.ok_or_else(|| CoreError::low("Architecture has no default prototype"))?;
                        let void = env.types.get_type_void()?;
                        fc.proto_mut().set_internal(model, void, env.arch);
                    }
                }
            }
            insert_pcode(data, env, fcid)?; // Insert any necessary pcode
        }
        Ok(0)
    }
}

/// Inject the p-code the call's model wants right after the call (`FuncCallSpecs::insertPcode`).
fn insert_pcode(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, fcid: CallSpecId) -> CoreResult<()> {
    let Some(fc) = data.call_spec(fcid) else { return Ok(()) };
    let Some(id) = fc.proto().inject_upon_return(&env.view()) else { return Ok(()) };
    if id < 0 {
        return Ok(()); // Nothing to inject
    }
    let op = fc.op();
    let (pc, bl) = {
        let o = &data.graph.ir.obank[op];
        (o.addr(), o.parent().ok_or_else(|| CoreError::low("Call is not in a block"))?)
    };
    // do the insertion right after the callpoint
    let after = data.graph.ir.obank.chain_next(op, crate::decompiler::core::ir::Chain::Basic);
    let after = after.filter(|&n| data.graph.ir.obank[n].parent() == Some(bl));
    data.do_live_inject(env, id, pc, bl, after)
}

/// Set up the parameter recovery for a single call (`ActionFuncLink::funcLinkInput`): if the
/// prototype is locked, insert varnodes for the parameters; if it is varargs, set up recovery of
/// the variable ones.
fn func_link_input(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, fcid: CallSpecId) -> CoreResult<()> {
    let fc = data.call_spec(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?;
    let inputlocked = fc.proto().is_input_locked(&env.view());
    let varargs = fc.proto().is_dotdotdot();
    let mut spacebase = fc.proto().spacebase(&env.view()); // A spacebase indicates we need a stack placeholder
    let op = fc.op();
    if !inputlocked || varargs {
        data.call_spec_mut(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?.init_active_input(&env.view());
    }
    if inputlocked {
        let numparam = data.call_spec(fcid).map_or(0, |fc| fc.proto().num_params(env.db));
        let mut setplaceholder = varargs;
        for i in 0..numparam {
            let (addr, sz) = {
                let fc = data.call_spec(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?;
                let pe = env.view().params();
                let p = fc.proto().param(i, &env.view()).ok_or_else(|| CoreError::low("Missing parameter"))?;
                (p.address(pe), p.size(pe))
            };
            {
                let spaces = env.arch.spaces();
                let fc = data.call_spec_mut(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?;
                let active = fc.active_input_mut();
                active.register_trial(spaces, addr, sz);
                active.trial_mut(i).mark_active(); // Parameter is not optional
                if varargs {
                    active.trial_mut(i).set_fixed_position(i as i32);
                }
            }
            let (spc, off) = (addr.space, addr.offset);
            let numin = data.graph.ir.obank[op].num_input();
            match env.arch.spaces().space(spc).space_type() {
                SpaceType::SpaceBase => {
                    // Param is stack relative
                    let loadval = data.op_stack_load(env, spc, off, sz, op, None, false)?;
                    data.op_insert_input(env, op, loadval, numin)?;
                    if !setplaceholder {
                        setplaceholder = true;
                        data.graph.ir.vbank[loadval].set_spacebase_placeholder();
                        spacebase = None; // With a locked stack parameter, we don't need a stackplaceholder
                    }
                    continue;
                }
                SpaceType::Join => {
                    let (index, stack, remain) = {
                        let join = env.arch.spaces().find_join(off)?;
                        let n = join.num_pieces();
                        let is_sb = |k: usize| env.arch.spaces().space(join.piece(k).space).space_type() == SpaceType::SpaceBase;
                        let index = if is_sb(0) {
                            Some(0)
                        } else if is_sb(n - 1) {
                            Some(n - 1)
                        } else {
                            None
                        };
                        (index, index.map(|k| *join.piece(k)), ())
                    };
                    let _ = remain;
                    if let (Some(index), Some(stack)) = (index, stack) {
                        let remain = env.arch.spaces_mut().strip_join_piece(off, index)?;
                        let loadval = data.op_stack_load(env, stack.space, stack.offset, stack.size as i32, op, None, false)?;
                        let remainval = data.new_varnode_at(env, remain.size as i32, remain.space, remain.offset)?;
                        let pc = data.graph.ir.obank[op].addr();
                        let concat = data.new_op(2, pc);
                        data.op_set_opcode(concat, OpCode::CpuiPiece);
                        if index == 0 {
                            data.op_set_input(env, concat, loadval, 0)?;
                            data.op_set_input(env, concat, remainval, 1)?;
                        } else {
                            data.op_set_input(env, concat, remainval, 0)?;
                            data.op_set_input(env, concat, loadval, 1)?;
                        }
                        let outvn = data.new_unique_out(env, sz, concat)?;
                        data.op_insert_before(concat, op)?;
                        let n = data.graph.ir.obank[op].num_input();
                        data.op_insert_input(env, op, outvn, n)?;
                        continue;
                    }
                }
                _ => {}
            }
            let vn = data.new_varnode(env, sz, &addr, None)?;
            data.op_insert_input(env, op, vn, numin)?;
        }
    }
    if let Some(sb) = spacebase {
        // If we need it, create the stackplaceholder
        let slot = data.graph.ir.obank[op].num_input();
        let loadval = data.op_stack_load(env, sb, 0, 1, op, None, false)?;
        data.op_insert_input(env, op, loadval, slot)?;
        if let Some(fc) = data.call_spec_mut(fcid) {
            fc.set_stack_placeholder_slot(slot as i32);
        }
        data.graph.ir.vbank[loadval].set_spacebase_placeholder();
    }
    Ok(())
}

/// Set up the return value recovery for a single call (`ActionFuncLink::funcLinkOutput`): if the
/// prototype is locked, insert an output varnode on the call; otherwise set up the `ParamActive`
/// so that outputs will be "gathered".
fn func_link_output(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, fcid: CallSpecId) -> CoreResult<()> {
    let callop: OpId = data.call_spec(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?.op();
    if let Some(out) = data.graph.ir.obank[callop].output() {
        // CALL ops are expected to have no output, but it is possible an override has produced one
        if env.arch.spaces().space(data.graph.ir.vbank[out].space()).space_type() == SpaceType::Internal {
            // Removing a varnode in the unique space will likely produce an input varnode in the unique space
            let mut at = String::new();
            let _ = data.graph.ir.obank[callop].addr().print_raw(env.arch.spaces(), &mut at);
            return Err(CoreError::low(format!("CALL op at {at} has an unexpected output varnode")));
        }
        // Otherwise just remove the varnode and assume return recovery will reintroduce it if necessary
        data.op_unset_output(callop);
    }
    let view = env.view();
    let fc = data.call_spec(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?;
    if !fc.proto().is_output_locked(&view) {
        data.call_spec_mut(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?.init_active_output();
        return Ok(());
    }
    let pe = view.params();
    let outparam = fc.proto().output().ok_or_else(|| CoreError::low("Prototype has no output"))?;
    let (outtype, sz, addr) = (outparam.ty(pe), outparam.size(pe), outparam.address(pe));
    let meta = view.types.get(outtype).metatype();
    if meta == Metatype::Void {
        return Ok(());
    }
    if meta == Metatype::Bool && data.is_type_recovery_on() {
        data.op_mark_calculated_bool(callop);
    }
    if env.arch.spaces().space(addr.space).space_type() == SpaceType::SpaceBase {
        // Delay creating output varnode until heritage of the stack, when we know relative value of the stack pointer
        if let Some(fc) = data.call_spec_mut(fcid) {
            fc.set_stack_output_lock(true);
        }
        return Ok(());
    }
    data.new_varnode_out(env, sz, &addr, callop)?;
    let (mut res, vdata) = data
        .call_spec(fcid)
        .ok_or_else(|| CoreError::low("Unknown call specification"))?
        .proto()
        .assumed_output_extension(&addr, sz, &env.view());
    if res == OpCode::CpuiPiece {
        // Pick an extension based on type
        res = if meta == Metatype::Int { OpCode::CpuiIntSext } else { OpCode::CpuiIntZext };
    }
    if res != OpCode::CpuiCopy {
        // We assume the (smallsize) output is extended to a full register: create the extension
        // operation to eliminate artifact
        let vdata = vdata.ok_or_else(|| CoreError::low("Output extension without a location"))?;
        let pc = data.graph.ir.obank[callop].addr();
        let op = data.new_op(1, pc);
        data.new_varnode_out(env, vdata.size as i32, &Address::new(vdata.space, vdata.offset), op)?;
        let invn: VarnodeId = data.new_varnode(env, sz, &addr, None)?;
        data.op_set_input(env, op, invn, 0)?;
        data.op_set_opcode(op, res);
        data.op_insert_after(op, callop)?; // Insert immediately after the call
    }
    Ok(())
}

/// Set up the parameter and return value recovery of every call (`ActionFuncLink`).
pub struct ActionFuncLink;

impl ActionLeaf for ActionFuncLink {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let calls: Vec<CallSpecId> = data.call_spec_ids().to_vec();
        for fc in calls {
            func_link_input(data, env, fc)?;
            func_link_output(data, env, fc)?;
        }
        Ok(0)
    }
}

/// Set up only the return value recovery of every call (`ActionFuncLinkOutOnly`).
pub struct ActionFuncLinkOutOnly;

impl ActionLeaf for ActionFuncLinkOutOnly {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let calls: Vec<CallSpecId> = data.call_spec_ids().to_vec();
        for fc in calls {
            func_link_output(data, env, fc)?;
        }
        Ok(0)
    }
}
