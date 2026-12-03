//! The actions of `coreaction.cc` that recover the parameters and return values of the function
//! and of the calls it makes (task D18b): `ActionPrototypeTypes`, `ActionInputPrototype`,
//! `ActionUnjustifiedParams`, `ActionLikelyTrash`, `ActionActiveParam`, `ActionActiveReturn`,
//! `ActionReturnRecovery`, `ActionParamDouble`, `ActionDeindirect` and `ActionPrototypeWarnings`.

use std::collections::HashSet;
use std::sync::Arc;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::{calc_mask, Address};
use crate::decompiler::core::database::AliasChecker;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::flow::FlowFunctions;
use crate::decompiler::core::fspec::{CallSpecId, CalleeInfo, ParamActive, ParamTrial};
use crate::decompiler::core::funcdata::{AncestorRealistic, FuncEnvMut, Funcdata};
use crate::decompiler::core::rules::double::SplitVarnode;
use crate::decompiler::core::ir::{BlockId, DefClass, OpId, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceType};
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeId};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Action applied to an op with a missing input"))
}

/// The live `RETURN` ops of the function.
fn return_ops(d: &Funcdata) -> Vec<OpId> {
    d.graph.ir.obank.iter_opcode(OpCode::CpuiReturn).filter(|&op| !d.graph.ir.obank[op].is_dead()).collect()
}

/// The first basic block of the function, if it has any (`getBasicBlocks().getBlock(0)`).
fn top_block(d: &Funcdata) -> Option<BlockId> {
    let g = d.basic_blocks();
    (d.graph.blocks.graph_size(g) > 0).then(|| d.graph.blocks.graph_block(g, 0))
}

// ---- ActionPrototypeTypes ---------------------------------------------------------------------------

/// Extend an input varnode to match the prototype model (`ActionPrototypeTypes::extendInput`). For
/// models that assume small input variables are already extended in some way, insert the
/// extension operation so a small-size input varnode can exist.
fn extend_input(
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    invn: VarnodeId,
    param_type: TypeId,
    topbl: BlockId,
) -> CoreResult<()> {
    let (addr, size) = {
        let v = &data.graph.ir.vbank[invn];
        (v.addr(), v.size())
    };
    let (mut res, vdata) = data.func_proto().assumed_input_extension(&addr, size, &env.view());
    if res == OpCode::CpuiCopy {
        return Ok(()); // no extension
    }
    if res == OpCode::CpuiPiece {
        // Do an extension based on type of parameter
        res = if env.types.get(param_type).metatype() == Metatype::Int { OpCode::CpuiIntSext } else { OpCode::CpuiIntZext };
    }
    let vdata = vdata.ok_or_else(|| CoreError::low("Input extension without a location"))?;
    let start = data.graph.blocks.get_start(topbl);
    let op = data.new_op(1, start);
    data.new_varnode_out(env, vdata.size as i32, &Address::new(vdata.space, vdata.offset), op)?;
    data.op_set_opcode(op, res);
    data.op_set_input(env, op, invn, 0)?;
    data.op_insert_begin(op, topbl)
}

/// Establish the prototype model of the function and make the return values and the locked inputs
/// exist as varnodes (`ActionPrototypeTypes`).
///
/// C++ calls `FuncProto::setModel` here, as the local scope's window of stack addresses was reset
/// when the function was decoded, with the model in hand. A function built from nothing has no
/// model then, so [`Funcdata::set_model`] refreshes the window.
pub struct ActionPrototypeTypes;

impl ActionLeaf for ActionPrototypeTypes {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        // Set the evaluation prototype if we are not already locked
        let evalfp = env.arch.eval_current_model().or(env.arch.default_model());
        if !data.func_proto().is_model_locked() && !data.func_proto().has_matching_model(evalfp) {
            data.set_model(env, evalfp)?;
        }
        if data.func_proto().has_this_pointer() {
            data.prepare_this_pointer(env)?;
        }
        let rets = return_ops(data);

        // Strip the indirect register from all RETURN ops (Because we don't want to see this
        // compiler mechanism in the high-level C output)
        for &op in &rets {
            let in0 = inp(data, op, 0)?;
            if !data.graph.ir.vbank[in0].is_constant() {
                let sz = data.graph.ir.vbank[in0].size();
                let vn = data.new_constant(env, sz, 0)?;
                data.op_set_input(env, op, vn, 0)?;
            }
        }

        if data.func_proto().is_output_locked(&env.view()) {
            let (addr, sz, ty) = {
                let view = env.view();
                let pe = view.params();
                let out = data.func_proto().output().ok_or_else(|| CoreError::low("Prototype has no output"))?;
                (out.address(pe), out.size(pe), out.ty(pe))
            };
            if env.types.get(ty).metatype() != Metatype::Void {
                for &op in &rets {
                    if data.graph.ir.obank[op].halt_type() != 0 {
                        continue;
                    }
                    let vn = data.new_varnode(env, sz, &addr, None)?;
                    let n = data.graph.ir.obank[op].num_input();
                    data.op_insert_input(env, op, vn, n)?;
                    data.update_varnode_type(&env.view(), vn, ty, true, true);
                }
            }
        } else {
            data.init_active_output(&env.view()); // Initiate gathering potential return values
        }

        let spc = env.arch.default_code_space();
        let truncated = env.arch.spaces().space(spc).is_truncated();
        if truncated {
            // For truncated spaces we need a zext op, from the truncated stack pointer into the
            // full stack pointer
            let stackspc = env.arch.stack_space();
            if let (Some(stackspc), Some(topbl)) = (stackspc, top_block(data)) {
                let n = env.arch.spaces().space(stackspc).num_spacebase();
                for i in 0..n {
                    let (full, trunc) = {
                        let s = env.arch.spaces().space(stackspc);
                        (*s.spacebase_full(i)?, *s.spacebase(i)?)
                    };
                    let invn = data.new_varnode(env, trunc.size as i32, &Address::new(trunc.space, trunc.offset), None)?;
                    let invn = data.set_input_varnode(env, invn)?;
                    let start = data.graph.blocks.get_start(topbl);
                    let extop = data.new_op(1, start);
                    data.new_varnode_out(env, full.size as i32, &Address::new(full.space, full.offset), extop)?;
                    data.op_set_opcode(extop, OpCode::CpuiIntZext);
                    data.op_set_input(env, extop, invn, 0)?;
                    data.op_insert_begin(extop, topbl)?;
                }
            }
        }

        // Force locked inputs to exist as varnodes. This is needed if we want to force a big input
        // to exist but only part of it is getting used. This is allows a SUBPIECE instruction to
        // get built with the big variable as input and the part getting used as output.
        if data.func_proto().is_input_locked(&env.view()) {
            let ptr_size = if truncated { env.arch.spaces().space(spc).addr_size() as i32 } else { 0 }; // Check if we need to do pointer trimming
            let topbl = top_block(data);
            let numparams = data.func_proto().num_params(env.db);
            for i in 0..numparams {
                let (addr, sz, ty) = {
                    let view = env.view();
                    let pe = view.params();
                    let p = data.func_proto().param(i, &view).ok_or_else(|| CoreError::low("Missing parameter"))?;
                    (p.address(pe), p.size(pe), p.ty(pe))
                };
                let vn = data.new_varnode(env, sz, &addr, None)?;
                let vn = data.set_input_varnode(env, vn)?;
                data.graph.ir.vbank[vn].set_locked_input();
                if let Some(topbl) = topbl {
                    extend_input(data, env, vn, ty, topbl)?;
                }
                if ptr_size > 0 {
                    let ct = env.types.get(ty);
                    if ct.metatype() == Metatype::Ptr && ct.size() == ptr_size {
                        data.graph.ir.vbank[vn].set_ptr_flow();
                    }
                }
            }
        }
        Ok(0)
    }
}

// ---- ActionInputPrototype -----------------------------------------------------------------------------

/// The input varnodes of the function, in definition order.
fn input_varnodes(data: &Funcdata) -> Vec<VarnodeId> {
    let vb = &data.graph.ir.vbank;
    vb.def_iter(vb.begin_def_class(DefClass::Input), vb.end_def_class(DefClass::Input)).collect()
}

/// A reference into the stack region reserved for parameters (`ActionInputPrototype::InputRef`): the
/// address of the region referenced and the data-type associated with it.
#[derive(Clone, Copy)]
struct InputRef {
    addr: Address,
    data_type: TypeId,
}

/// Sort by address, then by data-type size (bigger first), then by data-type ordering
/// (`InputRef::operator<`).
fn compare_input_refs(a: &InputRef, b: &InputRef, env: &FuncEnvMut<'_, '_>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a.addr != b.addr {
        return a.addr.cmp(&b.addr);
    }
    if a.data_type == b.data_type {
        return Ordering::Equal;
    }
    let (sa, sb) = (env.types.get(a.data_type).size(), env.types.get(b.data_type).size());
    if sa != sb {
        return sb.cmp(&sa); // Bigger data-types first
    }
    if env.types.type_order(a.data_type, b.data_type) <= 0 {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

/// Gather references into the region of the stack reserved for parameters (`gatherParamSpacebaseRefs`):
/// look for `PTRSUB`s and `PTRADD`s off of the spacebase pointer of the local scope, calculate the base
/// address being referenced and, if it is a possible parameter, store the address and the data-type
/// associated with the reference. The references are sorted and deduplicated.
fn gather_param_spacebase_refs(data: &Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Vec<InputRef>> {
    let mut refs: Vec<InputRef> = Vec::new();
    let Some(scope) = data.scope_local() else { return Ok(refs) };
    let Some(spcid) = env.db.local_scope(scope).map(|l| l.space()) else { return Ok(refs) };
    let Some(spcvn) = data.find_spacebase_input(&env.view(), spcid)? else { return Ok(refs) };
    let spctype = data.graph.ir.vbank[spcvn].ty();
    let Some(ptr) = env.types.get(spctype).as_pointer().filter(|_| env.types.get(spctype).metatype() == Metatype::Ptr) else {
        return Ok(refs);
    };
    let sbtype = ptr.ptrto;
    let Some(sbdata) = env.types.get(sbtype).as_spacebase().filter(|_| env.types.get(sbtype).metatype() == Metatype::Spacebase)
    else {
        return Ok(refs);
    };
    let (sbspace, localframe) = (sbdata.space, sbdata.localframe);
    let param_range = match data.func_proto().param_range(&env.view()) {
        Some(r) => r.clone(),
        None => return Ok(refs),
    };
    let (vbank, obank) = (&data.graph.ir.vbank, &data.graph.ir.obank);
    for &op in vbank[spcvn].descend() {
        let opc = obank[op].code();
        let (off, sz) = if opc == OpCode::CpuiPtrsub {
            let Some(vn) = obank[op].input(1) else { continue };
            (vbank[vn].offset(), vbank[vn].size())
        } else if opc == OpCode::CpuiPtradd {
            let (Some(vn), Some(mult)) = (obank[op].input(1), obank[op].input(2)) else { continue };
            if !vbank[vn].is_constant() {
                continue;
            }
            (vbank[vn].offset().wrapping_mul(vbank[mult].offset()), vbank[vn].size())
        } else {
            continue;
        };
        // `TypeSpacebase::getAddress`: a global spacebase constant is a full pointer encoding
        let size = if localframe.is_invalid() { -1 } else { sz };
        let point = obank[op].addr();
        let addr = env.arch.resolve_constant(sbspace, off, size, &point)?.address;
        if !param_range.in_range(&addr, 1) {
            continue;
        }
        let Some(out) = obank[op].output() else { continue };
        let out_ty = vbank[out].ty();
        let unknown1 = env.types.get_base(1, Metatype::Unknown)?;
        let mut dt = if env.types.get(out_ty).metatype() == Metatype::Ptr {
            let pointee = env.types.get(out_ty).as_pointer().map(|p| p.ptrto).unwrap_or(unknown1);
            if env.types.get(pointee).size() == 0 {
                unknown1
            } else {
                pointee
            }
        } else {
            unknown1
        };
        let dt_size = env.types.get(dt).size();
        if !data.func_proto().possible_input_param(&addr, dt_size, &env.view()) {
            if let Some(vdata) = data.func_proto().unjustified_input_param(&addr, dt_size, &env.view()) {
                if Address::new(vdata.space, vdata.offset) == addr && vdata.size as i32 > dt_size {
                    // If the address range is unjustified but can be justified by just changing the size (big endian case)
                    // Change the data-type to be the justified size
                    dt = env.types.get_base(vdata.size as i32, Metatype::Unknown)?;
                }
            }
        }
        refs.push(InputRef { addr, data_type: dt });
    }
    {
        let env_ref: &FuncEnvMut<'_, '_> = env;
        refs.sort_by(|a, b| compare_input_refs(a, b, env_ref));
    }
    // `InputRef::dedup`: remove the later reference of any pairs that overlap
    let mut deduped: Vec<InputRef> = Vec::with_capacity(refs.len());
    let spaces = env.arch.spaces();
    for r in refs {
        if let Some(last) = deduped.last() {
            let size = env.types.get(last.data_type).size();
            if r.addr.overlap(spaces, 0, &last.addr, size).is_some() {
                continue;
            }
        }
        deduped.push(r);
    }
    Ok(deduped)
}

/// Add an active parameter trial for any reference that is a possible input and does not intersect an
/// input varnode (`markActiveInputRefs`).
fn mark_active_input_refs(
    active: &mut ParamActive,
    refs: &[InputRef],
    type_list: &mut Vec<TypeId>,
    data: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
) {
    for r in refs {
        let size = env.types.get(r.data_type).size();
        if data.has_input_intersection(&env.view(), size, &r.addr) {
            continue;
        }
        if !data.func_proto().possible_input_param(&r.addr, size, &env.view()) {
            continue;
        }
        let slot = active.num_trials();
        active.register_trial(env.arch.spaces(), r.addr, size);
        type_list.push(r.data_type);
        active.trial_mut(slot).mark_active();
    }
}

/// Add a symbol for any reference that does not intersect an existing symbol (`addRefOnlySymbols`).
fn add_ref_only_symbols(refs: &[InputRef], data: &Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
    let Some(scope) = data.scope_local() else { return Ok(()) };
    for r in refs {
        let size = env.types.get(r.data_type).size();
        if env.db.find_overlap(scope, &r.addr, size).is_some() {
            continue;
        }
        env.db.add_symbol_at(scope, "", r.data_type, &r.addr, &Address::invalid(), env.arch.spaces(), env.types)?;
    }
    Ok(())
}

/// Derive the input parameters of the function from the input varnodes (`ActionInputPrototype`).
pub struct ActionInputPrototype;

impl ActionLeaf for ActionInputPrototype {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut type_list: Vec<TypeId> = Vec::new();
        let mut active = ParamActive::new(false);
        let mut input_refs: Vec<InputRef> = Vec::new();
        if let Some(scope) = data.scope_local() {
            env.db.clear_category(scope, crate::decompiler::core::database::category::FAKE_INPUT as i32);
        }
        data.func_proto_mut().clear_unlocked_input(env);
        let open_refs = data
            .scope_local()
            .and_then(|scope| env.db.local_scope(scope))
            .is_some_and(|l| l.has_open_param_refs());
        if open_refs {
            input_refs = gather_param_spacebase_refs(data, env)?;
        }
        if !data.func_proto().is_input_locked(&env.view()) {
            let use_high = data.is_high_on();
            for vn in input_varnodes(data) {
                let (addr, size, nodescend, persist) = {
                    let v = &data.graph.ir.vbank[vn];
                    (v.addr(), v.size(), v.has_no_descend(), v.is_persist())
                };
                if !data.func_proto().possible_input_param(&addr, size, &env.view()) {
                    continue;
                }
                let slot = active.num_trials();
                let own_type = |data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>| -> CoreResult<TypeId> {
                    if use_high {
                        let h = data.require_high(vn)?;
                        data.high_type_of(&env.view(), h)
                    } else {
                        Ok(data.graph.ir.vbank[vn].ty())
                    }
                };
                if persist {
                    let (cover, sz) = data.find_disjoint_cover(&env.view(), vn);
                    let ct = if sz == size { own_type(data, env)? } else { env.types.get_base(sz, Metatype::Unknown)? };
                    active.register_trial(env.arch.spaces(), cover, sz);
                    type_list.push(ct);
                } else {
                    active.register_trial(env.arch.spaces(), addr, size);
                    let ct = own_type(data, env)?;
                    type_list.push(ct);
                }
                if !nodescend {
                    active.trial_mut(slot).mark_active(); // Mark as active if it has descendants
                }
            }
            mark_active_input_refs(&mut active, &input_refs, &mut type_list, data, env);
            data.func_proto_mut().resolve_model(&active, env.arch)?;
            data.func_proto().derive_input_map(&mut active, &env.view())?; // Derive the correct prototype from trials
            // Create any unreferenced input varnodes
            for i in 0..active.num_trials() {
                let (unref_used, size, addr) = {
                    let t = active.trial(i);
                    (t.is_unref() && t.is_used(), t.size(), *t.address())
                };
                if !unref_used {
                    continue;
                }
                if data.has_input_intersection(&env.view(), size, &addr) {
                    // There is something in the way of the unreferenced parameter, don't create it
                    active.trial_mut(i).mark_no_use();
                } else {
                    let slot = type_list.len();
                    let unknown = env.types.get_base(size, Metatype::Unknown)?;
                    type_list.push(unknown);
                    active.trial_mut(i).set_slot(slot as i32 + 1);
                }
            }
            data.update_input_type_list(env, &type_list, &active)?;
        }
        add_ref_only_symbols(&input_refs, data, env)?;
        data.clear_dead_varnodes()?;
        Ok(0)
    }
}

// ---- ActionUnjustifiedParams --------------------------------------------------------------------------

/// Widen input varnodes that are unjustified within the storage of a parameter to the whole
/// parameter (`ActionUnjustifiedParams`).
pub struct ActionUnjustifiedParams;

impl ActionLeaf for ActionUnjustifiedParams {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        let (mut iter, mut enditer) = {
            let vb = &data.graph.ir.vbank;
            (vb.begin_def_class(DefClass::Input), vb.end_def_class(DefClass::Input))
        };
        while iter != enditer {
            let vdata_final = {
                let vb = &data.graph.ir.vbank;
                let vn = iter.id().ok_or_else(|| CoreError::low("Input iteration ran off the end"))?;
                iter = vb.def_next(iter);
                let (vaddr, vsize) = (vb.get(vn).map(|v| v.addr()), vb.get(vn).map_or(0, |v| v.size()));
                let Some(vaddr) = vaddr else { continue };
                let Some(mut vdata) = data.func_proto().unjustified_input_param(&vaddr, vsize, &env.view()) else {
                    continue;
                };
                loop {
                    let begiter = vb.begin_def_class(DefClass::Input);
                    let mut iter2 = iter;
                    let mut overlaps = false;
                    while iter2 != begiter {
                        let Some(prev) = vb.def_prev(iter2) else { break };
                        iter2 = prev;
                        let Some(other) = iter2.id() else { break };
                        let o = &vb[other];
                        if o.space() != vdata.space {
                            continue;
                        }
                        let offset = o.offset().wrapping_add((o.size() - 1) as u64); // Last offset in varnode
                        if offset >= vdata.offset && o.offset() < vdata.offset {
                            // If there is overlap that extends size
                            overlaps = true;
                            let endpoint = vdata.offset.wrapping_add(vdata.size as u64);
                            vdata.offset = o.offset();
                            vdata.size = endpoint.wrapping_sub(vdata.offset) as u32;
                        }
                    }
                    if !overlaps {
                        break; // Found no additional overlaps, go with current justified container
                    }
                    // If there were overlaps, container may no longer be justified
                    let at = Address::new(vdata.space, vdata.offset);
                    match data.func_proto().unjustified_input_param(&at, vdata.size as i32, &env.view()) {
                        Some(v) => vdata = v,
                        None => break,
                    }
                }
                vdata
            };
            let at = Address::new(vdata_final.space, vdata_final.offset);
            data.adjust_input_varnodes(env, &at, vdata_final.size as i32)?;
            // Reset iterator because of additions and deletions
            let vb = &data.graph.ir.vbank;
            iter = vb.begin_def_class_addr(DefClass::Input, &at)?;
            enditer = vb.end_def_class(DefClass::Input);
            count += 1;
        }
        Ok(count)
    }
}

// ---- ActionLikelyTrash --------------------------------------------------------------------------------

/// Count the inputs of `op` that have their mark set (`ActionLikelyTrash::countMarks`).
fn count_marks(data: &Funcdata, op: OpId, marked: &HashSet<VarnodeId>) -> usize {
    let (vbank, obank) = (&data.graph.ir.vbank, &data.graph.ir.obank);
    let mut res = 0;
    for i in 0..obank[op].num_input() {
        let Some(mut vn) = obank[op].input(i) else { continue };
        loop {
            if marked.contains(&vn) {
                res += 1;
                break;
            }
            if !vbank[vn].is_written() {
                break;
            }
            let Some(def_op) = vbank[vn].def() else { break };
            if def_op == op {
                // We have looped all the way around
                res += 1;
                break;
            } else if obank[def_op].code() != OpCode::CpuiIndirect {
                // Chain up through INDIRECTs
                break;
            }
            match obank[def_op].input(0) {
                Some(next) => vn = next,
                None => break,
            }
        }
    }
    res
}

/// Decide if the given varnode only ever flows into `INDIRECT` (`ActionLikelyTrash::traceTrash`).
///
/// Trace forward down all paths from `vn`; if the trace hits
/// - `INDIRECT`: trim that path and store that op in the result,
/// - `SUBPIECE`, `MULTIEQUAL`, `PIECE`: follow through to the output,
/// - `INT_AND` of the top bytes: store the op in the result,
/// - anything else: `vn` is considered *not* to be trash.
///
/// For any `MULTIEQUAL` and `PIECE` that are hit, all the other inputs must be hit as well. Returns
/// the ops if all flows look like trash.
fn trace_trash(data: &Funcdata, vn: VarnodeId) -> CoreResult<Option<Vec<OpId>>> {
    let (vbank, obank) = (&data.graph.ir.vbank, &data.graph.ir.obank);
    let mut indlist: Vec<OpId> = Vec::new();
    let mut allroutes: Vec<OpId> = Vec::new(); // Keep track of merging ops (with more than 1 input)
    let mut marked_ops: HashSet<OpId> = HashSet::new();
    let mut marked: HashSet<VarnodeId> = HashSet::new();
    let mut markedlist: Vec<VarnodeId> = Vec::new(); // All varnodes we have visited on paths from vn
    let mut traced = 0;
    marked.insert(vn);
    markedlist.push(vn);
    let mut istrash = true;
    let out_of = |op: OpId| obank[op].output().ok_or_else(|| CoreError::low("Op has no output"));

    'outer: while traced < markedlist.len() {
        let curvn = markedlist[traced];
        traced += 1;
        for &op in vbank[curvn].descend() {
            let outvn = out_of(op);
            match obank[op].code() {
                OpCode::CpuiIndirect => {
                    let outvn = outvn?;
                    if vbank[outvn].is_persist() {
                        istrash = false;
                    } else if obank[op].is_indirect_store() {
                        if marked.insert(outvn) {
                            markedlist.push(outvn);
                        }
                    } else {
                        indlist.push(op);
                    }
                }
                OpCode::CpuiSubpiece => {
                    let outvn = outvn?;
                    if vbank[outvn].is_persist() {
                        istrash = false;
                    } else if marked.insert(outvn) {
                        markedlist.push(outvn);
                    }
                }
                OpCode::CpuiMultiequal | OpCode::CpuiPiece => {
                    let outvn = outvn?;
                    if vbank[outvn].is_persist() {
                        istrash = false;
                    } else {
                        if marked_ops.insert(op) {
                            allroutes.push(op);
                        }
                        let nummark = count_marks(data, op, &marked);
                        if nummark == obank[op].num_input() && marked.insert(outvn) {
                            markedlist.push(outvn);
                        }
                    }
                }
                OpCode::CpuiIntAnd => {
                    // If the AND is using only the topmost significant bytes then it is likely trash
                    let mut likely = false;
                    if let Some(in1) = obank[op].input(1) {
                        let c = &vbank[in1];
                        if c.is_constant() {
                            let val = c.offset();
                            let mask = calc_mask(c.size());
                            if val == ((mask << 8) & mask) || val == ((mask << 16) & mask) || val == ((mask << 32) & mask) {
                                indlist.push(op);
                                likely = true;
                            }
                        }
                    }
                    if !likely {
                        istrash = false;
                    }
                }
                _ => istrash = false,
            }
            if !istrash {
                break;
            }
        }
        if !istrash {
            break 'outer;
        }
    }

    for &route in &allroutes {
        if !marked.contains(&out_of(route)?) {
            istrash = false; // Didn't see all inputs
        }
    }
    Ok(istrash.then_some(indlist))
}

/// Mark the registers a prototype model says are likely trash (killed by the call) and cut the
/// data-flow through `INDIRECT`s that only carry such a value (`ActionLikelyTrash`).
pub struct ActionLikelyTrash;

impl ActionLeaf for ActionLikelyTrash {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        for vdata in data.likely_trash(&env.view()) {
            let at = Address::new(vdata.space, vdata.offset);
            let Some(vn) = data.find_covered_input(&env.view(), vdata.size as i32, &at) else { continue };
            {
                let v = &data.graph.ir.vbank[vn];
                if v.is_type_lock() || v.is_name_lock() {
                    continue;
                }
            }
            let Some(indlist) = trace_trash(data, vn)? else { continue };
            for op in indlist {
                match data.graph.ir.obank[op].code() {
                    OpCode::CpuiIndirect => {
                        // Truncate data-flow through INDIRECT, turning it into indirect creation
                        let out = data.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("INDIRECT has no output"))?;
                        let sz = data.graph.ir.vbank[out].size();
                        let zero = data.new_constant(env, sz, 0)?;
                        data.op_set_input(env, op, zero, 0)?;
                        data.mark_indirect_creation(op, false)?;
                    }
                    OpCode::CpuiIntAnd => {
                        let sz = data.graph.ir.vbank[inp(data, op, 1)?].size();
                        let zero = data.new_constant(env, sz, 0)?;
                        data.op_set_input(env, op, zero, 1)?;
                    }
                    _ => {}
                }
                count += 1; // Indicate we made a change
            }
        }
        Ok(count)
    }
}

// ---- ActionActiveParam, ActionActiveReturn --------------------------------------------------------------

/// Describe a call for an error message: `name called at <sequence number>`.
fn describe_call(data: &Funcdata, env: &FuncEnvMut<'_, '_>, fc: CallSpecId) -> String {
    let Some(spec) = data.call_spec(fc) else { return String::new() };
    let mut s = format!("Error processing {}", spec.name());
    let op = spec.op();
    if let Some(o) = data.graph.ir.obank.get(op) {
        use std::fmt::Write;
        let _ = write!(s, " called at {}", o.seq_num().display(env.arch.spaces()));
    }
    s
}

/// Analyse the input trials of each call whose parameters are still being recovered, and, once
/// the analysis is final, rebuild the inputs of the call from the trials (`ActionActiveParam`).
pub struct ActionActiveParam;

impl ActionActiveParam {
    fn process_call(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        aliascheck: &mut AliasChecker,
    ) -> CoreResult<i32> {
        let mut count = 0;
        // An indirect function is not trimmable until there has been at least one simplification
        // pass there has been a change to deindirect
        let spec = data.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
        if !spec.is_input_active() {
            return Ok(0);
        }
        let op = spec.op();
        let trimmable = spec.active_input().num_passes() > 0 || data.graph.ir.obank[op].code() != OpCode::CpuiCallind;
        if !spec.active_input().is_fully_checked() {
            data.check_input_trial_use(env, fc, aliascheck)?;
        }
        let spec = data.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
        let activeinput = spec.active_input_mut();
        activeinput.finish_pass();
        if activeinput.num_passes() > activeinput.max_pass() {
            activeinput.mark_fully_checked();
        } else {
            count += 1; // Count a change, to indicate we still have work to do
        }
        let (fully, needs_final) = (activeinput.is_fully_checked(), activeinput.needs_final_check());
        if trimmable && fully {
            if needs_final {
                data.final_input_check(&env.view(), fc)?;
            }
            let spec = data.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
            spec.resolve_model_from_trials(env.arch)?;
            spec.derive_input_map_from_trials(&env.view())?;
            data.build_input_from_trials(env, fc)?;
            data.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?.clear_active_input();
            count += 1;
        }
        Ok(count)
    }
}

impl ActionLeaf for ActionActiveParam {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut aliascheck = match env.arch.stack_space() {
            Some(space) => data.new_alias_checker(&env.view(), space)?,
            None => AliasChecker::new(),
        };
        let mut count = 0;
        for fc in data.call_spec_ids().to_vec() {
            match Self::process_call(data, env, fc, &mut aliascheck) {
                Ok(n) => count += n,
                Err(e) => return Err(CoreError::low(format!("{}: {e}", describe_call(data, env, fc)))),
            }
        }
        Ok(count)
    }
}

/// Analyse the output trials of each call whose return value is still being recovered, and give
/// the call its output (`ActionActiveReturn`).
pub struct ActionActiveReturn;

impl ActionLeaf for ActionActiveReturn {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        for fc in data.call_spec_ids().to_vec() {
            if !data.call_spec(fc).is_some_and(|s| s.is_output_active()) {
                continue;
            }
            let trialvn = data.check_output_trial_use(&env.view(), fc)?;
            data.call_spec_mut(fc)
                .ok_or_else(|| CoreError::low("Unknown call specification"))?
                .derive_output_map_from_trials(&env.view())?;
            data.build_output_from_trials(env, fc, &trialvn)?;
            data.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?.clear_active_output();
            count += 1;
        }
        Ok(count)
    }
}

// ---- ActionReturnRecovery -------------------------------------------------------------------------------

/// Rewrite a `RETURN` to reflect a recovered output parameter (`ActionReturnRecovery::buildReturnOutput`):
/// add a second input holding the return value for the function at that point, with
/// concatenations if there are multiple pieces.
fn build_return_output(
    active: &ParamActive,
    retop: OpId,
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
) -> CoreResult<()> {
    let first = inp(data, retop, 0)?; // Keep the first param (the return indirect reference)
    let mut newparam: Vec<VarnodeId> = vec![first];
    for i in 0..active.num_trials() {
        // Gather all the used varnodes to this return in proper order
        let curtrial = active.trial(i);
        if !curtrial.is_used() {
            break;
        }
        if curtrial.slot() as usize >= data.graph.ir.obank[retop].num_input() {
            break;
        }
        newparam.push(inp(data, retop, curtrial.slot() as usize)?);
    }
    let pc = data.graph.ir.obank[retop].addr();
    if newparam.len() <= 2 {
        // Easy zero or one return varnode case
        return data.op_set_all_input(env, retop, &newparam);
    }
    if newparam.len() == 3 {
        // Two piece concatenation case
        let lovn = newparam[1];
        let hivn = newparam[2];
        let (triallo, trialhi) = (active.trial(0), active.trial(1));
        let regs = env.arch.program();
        let joinaddr = env.arch.spaces_mut().construct_join_address(
            regs,
            trialhi.address(),
            trialhi.size(),
            triallo.address(),
            triallo.size(),
        )?;
        let newop = data.new_op(2, pc);
        data.op_set_opcode(newop, OpCode::CpuiPiece);
        let newwhole = data.new_varnode_out(env, trialhi.size() + triallo.size(), &joinaddr, newop)?;
        data.graph.ir.vbank[newwhole].set_write_mask(); // Don't let new Varnode cause additional heritage
        data.op_insert_before(newop, retop)?;
        newparam.pop();
        *newparam.last_mut().ok_or_else(|| CoreError::low("Empty return list"))? = newwhole;
        data.op_set_all_input(env, retop, &newparam)?;
        data.op_set_input(env, newop, hivn, 0)?;
        data.op_set_input(env, newop, lovn, 1)?;
        return Ok(());
    }
    // We may have several varnodes from a single container: concatenate them into a single result
    newparam.clear();
    newparam.push(first);
    let mut offmatch = 0;
    let mut preexist: Option<VarnodeId> = None;
    for i in 0..active.num_trials() {
        let curtrial = active.trial(i);
        if !curtrial.is_used() {
            break;
        }
        if curtrial.slot() as usize >= data.graph.ir.obank[retop].num_input() {
            break;
        }
        match preexist {
            None => {
                preexist = Some(inp(data, retop, curtrial.slot() as usize)?);
                offmatch = curtrial.offset() + curtrial.size();
            }
            Some(pre) if offmatch == curtrial.offset() => {
                offmatch += curtrial.size();
                let vn = inp(data, retop, curtrial.slot() as usize)?;
                // Concatenate the preexisting pieces with this new piece
                let newop = data.new_op(2, pc);
                data.op_set_opcode(newop, OpCode::CpuiPiece);
                let mut addr = data.graph.ir.vbank[pre].addr();
                if data.graph.ir.vbank[vn].addr() < addr {
                    addr = data.graph.ir.vbank[vn].addr();
                }
                let size = data.graph.ir.vbank[pre].size() + data.graph.ir.vbank[vn].size();
                let newout = data.new_varnode_out(env, size, &addr, newop)?;
                data.graph.ir.vbank[newout].set_write_mask(); // Don't let new Varnode cause additional heritage
                data.op_set_input(env, newop, vn, 0)?; // Most sig part
                data.op_set_input(env, newop, pre, 1)?;
                data.op_insert_before(newop, retop)?;
                preexist = Some(newout);
            }
            Some(_) => break,
        }
    }
    if let Some(pre) = preexist {
        newparam.push(pre);
    }
    data.op_set_all_input(env, retop, &newparam)
}

/// Gather the return value of the function from the trials at each `RETURN` (`ActionReturnRecovery`).
pub struct ActionReturnRecovery;

impl ActionLeaf for ActionReturnRecovery {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let Some(mut active) = data.active_output().cloned() else { return Ok(0) };
        let mut count = 0;
        let maxancestor = env.arch.trim_recurse_max();
        let mut ancestor_real = AncestorRealistic::new();
        for op in return_ops(data) {
            if data.graph.ir.obank[op].halt_type() != 0 {
                continue; // Don't evaluate special halts
            }
            for i in 0..active.num_trials() {
                let mut trial: ParamTrial = active.trial(i).clone();
                if trial.is_checked() {
                    continue; // Already checked
                }
                let slot = trial.slot() as usize;
                let vn = inp(data, op, slot)?;
                let spaces = env.arch.spaces();
                if ancestor_real.execute(&data.graph, spaces, op, slot, &mut trial, false)?
                    && data.ancestor_op_use(spaces, maxancestor, vn, op, &mut trial, 0, 0)?
                {
                    trial.mark_active(); // This varnode sees active use as a parameter
                }
                *active.trial_mut(i) = trial;
                count += 1;
            }
        }
        active.finish_pass();
        if active.num_passes() > active.max_pass() {
            active.mark_fully_checked();
        }
        if active.is_fully_checked() {
            data.func_proto().derive_output_map(&mut active, &env.view())?;
            for op in return_ops(data) {
                if data.graph.ir.obank[op].halt_type() != 0 {
                    continue;
                }
                build_return_output(&active, op, data, env)?;
            }
            data.clear_active_output();
            count += 1;
        } else if let Some(stored) = data.active_output_mut() {
            *stored = active;
        }
        Ok(count)
    }
}

// ---- ActionParamDouble ----------------------------------------------------------------------------------

/// Look for adjacent input slots of the call `op` that are the pieces of a double precision whole
/// and join them into one input (the `else if` branch of `ActionParamDouble::apply`). Returns the
/// number of joins made.
fn join_double_inputs(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId, op: OpId) -> CoreResult<i32> {
    let mut count = 0;
    let mut max = data.graph.ir.obank[op].num_input().saturating_sub(1);
    // Look for adjacent slots that form pieces of a double precision whole
    let mut j = 1usize;
    while j < max {
        let vn1 = inp(data, op, j)?;
        let vn2 = inp(data, op, j + 1)?;
        let mut whole = SplitVarnode::default();
        let isslothi = if whole.in_hand_hi(data, vn1)? {
            if whole.lo() != Some(vn2) {
                j += 1;
                continue;
            }
            true
        } else if whole.in_hand_lo(data, vn1)? {
            if whole.hi() != Some(vn2) {
                j += 1;
                continue;
            }
            false
        } else {
            j += 1;
            continue;
        };
        let (size1, size2) = (data.graph.ir.vbank[vn1].size(), data.graph.ir.vbank[vn2].size());
        let joinable =
            data.call_spec(fc).is_some_and(|s| s.check_input_join(j as i32, isslothi, size1, size2, &env.view()));
        if joinable {
            let Some(w) = whole.whole() else { return Err(CoreError::low("Split varnode without a whole")) };
            data.op_set_input(env, op, w, j)?;
            data.op_remove_input(&env.view(), op, j + 1);
            let spec = data.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
            spec.do_input_join(j as i32, isslothi, env)?;
            max = data.graph.ir.obank[op].num_input().saturating_sub(1);
            count += 1;
        }
        j += 1;
    }
    Ok(count)
}

/// Deal with the pieces of double precision parameters (`ActionParamDouble`): split a stack
/// parameter trial that is a `PIECE` into the two pieces when the model says it can be two
/// parameters, and mark the halves of a locked parameter that is only used as halves.
///
/// For a call whose input is neither active nor locked, while double precision recovery is on,
/// adjacent input slots that are the two halves of one `SplitVarnode` are joined into one input
/// (`SplitVarnode::inHandHi`/`inHandLo`, `FuncCallSpecs::checkInputJoin`/`doInputJoin`).
pub struct ActionParamDouble;

impl ActionLeaf for ActionParamDouble {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        for fc in data.call_spec_ids().to_vec() {
            let (op, active) = {
                let spec = data.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
                (spec.op(), spec.is_input_active())
            };
            if !active {
                let unlocked = data.call_spec(fc).is_some_and(|s| !s.proto().is_input_locked(&env.view()));
                if unlocked && data.is_double_precis_on() {
                    count += join_double_inputs(data, env, fc, op)?;
                }
                continue;
            }
            let mut j = 0usize;
            while j < data.call_spec(fc).map_or(0, |s| s.active_input().num_trials()) {
                let (checked, unref, taddr, tsize, slot) = {
                    let t = data.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?.active_input().trial(j);
                    (t.is_checked(), t.is_unref(), *t.address(), t.size(), t.slot() as usize)
                };
                let spc = taddr.space;
                if checked || unref || env.arch.spaces().space(spc).space_type() != SpaceType::SpaceBase {
                    j += 1;
                    continue;
                }
                let vn = inp(data, op, slot)?;
                let v = &data.graph.ir.vbank[vn];
                let concatop = match v.def() {
                    Some(d) if v.is_written() && data.graph.ir.obank[d].code() == OpCode::CpuiPiece => d,
                    _ => {
                        j += 1;
                        continue;
                    }
                };
                if !data.call_spec(fc).is_some_and(|s| s.proto().has_model()) {
                    j += 1;
                    continue;
                }
                let mostvn = inp(data, concatop, 0)?;
                let leastvn = inp(data, concatop, 1)?;
                let big = env.arch.spaces().space(spc).is_big_endian();
                let splitsize = if big { data.graph.ir.vbank[mostvn].size() } else { data.graph.ir.vbank[leastvn].size() };
                let can_split = data
                    .call_spec(fc)
                    .is_some_and(|s| s.proto().check_input_split(&taddr, tsize, splitsize, &env.view()));
                if can_split {
                    let spaces = env.arch.spaces();
                    data.call_spec_mut(fc)
                        .ok_or_else(|| CoreError::low("Unknown call specification"))?
                        .active_input_mut()
                        .split_trial(spaces, j, splitsize)?;
                    if big {
                        data.op_insert_input(env, op, mostvn, slot)?;
                        data.op_set_input(env, op, leastvn, slot + 1)?;
                    } else {
                        data.op_insert_input(env, op, leastvn, slot)?;
                        data.op_set_input(env, op, mostvn, slot + 1)?;
                    }
                    count += 1; // Indicate that a change was made
                    // Note we do not advance j here, so that we can check nested CONCATs
                } else {
                    j += 1;
                }
            }
        }

        if data.func_proto().is_input_locked(&env.view()) && data.is_double_precis_on() {
            // Search for locked parameters that are being split into hi and lo components
            let min_double_size = env.arch.spaces().space(env.arch.default_code_space()).addr_size() as i32;
            let numparams = data.func_proto().num_params(env.db);
            for i in 0..numparams {
                let (addr, tp) = {
                    let view = env.view();
                    let pe = view.params();
                    let p = data.func_proto().param(i, &view).ok_or_else(|| CoreError::low("Missing parameter"))?;
                    (p.address(pe), p.ty(pe))
                };
                if !env.types.is_primitive_whole(tp) {
                    continue; // Not double precision objects
                }
                let tsize = env.types.get(tp).size();
                let Some(vn) = data.find_varnode_input(tsize, &addr) else { continue };
                let vsize = data.graph.ir.vbank[vn].size();
                if vsize < min_double_size {
                    continue;
                }
                let half = vsize / 2;
                let (mut lovec, mut hivec) = (Vec::new(), Vec::new());
                let mut other_use = false; // Have we seen use other than splitting into hi and lo
                for &subop in data.graph.ir.vbank[vn].descend() {
                    let o = &data.graph.ir.obank[subop];
                    if o.code() != OpCode::CpuiSubpiece {
                        continue;
                    }
                    let Some(outvn) = o.output() else { continue };
                    if data.graph.ir.vbank[outvn].size() != half {
                        continue;
                    }
                    let shift = o.input(1).map(|s| data.graph.ir.vbank[s].offset()).unwrap_or(u64::MAX);
                    if shift == 0 {
                        lovec.push(outvn); // Possible lo precision piece
                    } else if shift == half as u64 {
                        hivec.push(outvn); // Possible hi precision piece
                    } else {
                        other_use = true;
                        break;
                    }
                }
                if !other_use && !lovec.is_empty() && !hivec.is_empty() {
                    // Seen (only) hi and lo uses
                    for piecevn in lovec {
                        if !data.graph.ir.vbank[piecevn].is_precis_lo() {
                            data.graph.ir.vbank[piecevn].set_precis_lo();
                            count += 1; // Indicate we made change
                        }
                    }
                    for piecevn in hivec {
                        if !data.graph.ir.vbank[piecevn].is_precis_hi() {
                            data.graph.ir.vbank[piecevn].set_precis_hi();
                            count += 1;
                        }
                    }
                }
            }
        }
        Ok(count)
    }
}

// ---- ActionDeindirect -----------------------------------------------------------------------------------

/// Convert indirect calls to direct calls when the target is known, and apply the prototype of a
/// function pointer data-type to an indirect call (`ActionDeindirect`).
pub struct ActionDeindirect {
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
}

impl ActionDeindirect {
    /// An action that looks the called functions up through `funcs`.
    pub fn new(funcs: Arc<dyn FlowFunctions + Send + Sync>) -> Self {
        ActionDeindirect { funcs }
    }
}

impl ActionLeaf for ActionDeindirect {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        for fc in data.call_spec_ids().to_vec() {
            let op = data.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?.op();
            if data.graph.ir.obank[op].code() != OpCode::CpuiCallind {
                continue;
            }
            let mut vn = inp(data, op, 0)?;
            loop {
                let v = &data.graph.ir.vbank[vn];
                let Some(def) = v.def().filter(|_| v.is_written()) else { break };
                if data.graph.ir.obank[def].code() != OpCode::CpuiCopy {
                    break;
                }
                vn = inp(data, def, 0)?;
            }
            let (persist, extref, constant, vaddr, voffset) = {
                let v = &data.graph.ir.vbank[vn];
                (v.is_persist(), v.is_external_ref(), v.is_constant(), v.addr(), v.offset())
            };
            if persist && extref {
                // Check for possible external reference
                if let Some(callee) = self.funcs.query_external_ref_function(env, &vaddr)? {
                    let info = CalleeInfo { id: callee.id, address: callee.address, display_name: &callee.display_name };
                    data.deindirect(env, fc, info, &callee.proto)?;
                    count += 1;
                    continue;
                }
            } else if constant {
                let sp = data.address().space; // Assume function is in same space as calling function
                // Convert constant to a byte address in this space
                let mut offset = AddrSpace::address_to_byte(voffset, env.arch.spaces().space(sp).word_size());
                let align = env.arch.funcptr_align();
                if align != 0 {
                    // If we know function pointer should be aligned
                    offset >>= align; // Remove any encoding bits before querying for the function
                    offset <<= align;
                }
                let codeaddr = Address::new(sp, offset);
                if let Some(callee) = self.funcs.query_function(env, &codeaddr)? {
                    let info = CalleeInfo { id: callee.id, address: callee.address, display_name: &callee.display_name };
                    data.deindirect(env, fc, info, &callee.proto)?;
                    count += 1;
                    continue;
                }
            }
            if data.has_type_recovery_started() {
                // Check for a function pointer that has an attached prototype
                let target = inp(data, op, 0)?;
                let ct = data.op_context(env).type_read_facing(target, op)?;
                let proto_id = {
                    let t = env.types.get(ct);
                    match t.as_pointer() {
                        Some(p) => match env.types.get(p.ptrto).kind() {
                            DatatypeKind::Code(c) => c.proto.as_ref().map(|r| r.id),
                            _ => None,
                        },
                        None => None,
                    }
                };
                if let Some(id) = proto_id {
                    if let Some(fp) = self.funcs.query_pointer_prototype(id) {
                        let locked = data
                            .call_spec(fc)
                            .ok_or_else(|| CoreError::low("Unknown call specification"))?
                            .proto()
                            .is_input_locked(&env.view());
                        if !locked {
                            // We use isInputLocked as a test of whether the function pointer
                            // prototype has been applied before
                            data.force_set(env, fc, &fp)?;
                            count += 1;
                        }
                    }
                    // If fc's input IS locked presumably this means that this prototype is already
                    // set, but it MIGHT mean we have conflicting locked prototypes
                }
            }
        }
        Ok(count)
    }
}

// ---- ActionPrototypeWarnings ----------------------------------------------------------------------------

/// Put the warnings about the recovered prototypes in the header of the function
/// (`ActionPrototypeWarnings`).
pub struct ActionPrototypeWarnings;

impl ActionLeaf for ActionPrototypeWarnings {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        for msg in data.override_().generate_override_messages(env.arch.spaces()) {
            data.warning_header(&msg);
        }
        let (input_errors, output_errors, unknown, text) = {
            let view = env.view();
            let ourproto = data.func_proto();
            let mut text = String::new();
            let unknown = ourproto.is_model_unknown(&view);
            if unknown {
                text.push_str("Unknown calling convention");
                if ourproto.print_model_in_decl(&view) {
                    text.push_str(": ");
                    text.push_str(ourproto.model_name(&view).unwrap_or(""));
                }
                if !ourproto.has_custom_storage() && (ourproto.is_input_locked(&view) || ourproto.is_output_locked(&view)) {
                    text.push_str(" -- yet parameter storage is locked");
                }
            }
            (ourproto.has_input_errors(), ourproto.has_output_errors(), unknown, text)
        };
        if input_errors {
            data.warning_header("Cannot assign parameter locations for this function: Prototype may be inaccurate");
        }
        if output_errors {
            data.warning_header("Cannot assign location of return value for this function: Return value may be inaccurate");
        }
        if unknown {
            data.warning_header(&text);
        }
        let mut warnings: Vec<(String, Address)> = Vec::new();
        for fc in data.call_spec_ids() {
            let Some(spec) = data.call_spec(*fc) else { continue };
            let callee = if spec.funcdata().is_some() { spec.name() } else { "<indirect>" };
            if spec.proto().has_input_errors() {
                warnings.push((
                    format!("Cannot assign parameter location for function {callee}: Prototype may be inaccurate"),
                    *spec.entry_address(),
                ));
            }
            if spec.proto().has_output_errors() {
                warnings.push((
                    format!("Cannot assign location of return value for function {callee}: Return value may be inaccurate"),
                    *spec.entry_address(),
                ));
            }
        }
        for (text, addr) in warnings {
            data.warning(&text, addr);
        }
        Ok(0)
    }
}
