//! `ActionVarnodeProps`, `ActionDirectWrite`, `ActionInternalStorage`, `ActionMultiCse`,
//! `ActionShadowVar` and `ActionRestructureVarnode` (`coreaction.cc`).

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality_level, pcode_op_flags as of, BlockId, OpId, Varnode, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Action applied to an op with a missing input"))
}

fn alive(d: &Funcdata, vn: VarnodeId) -> bool {
    d.graph.ir.vbank.get(vn).is_some()
}

/// Perform the per-varnode property actions: read-only replacement, volatile replacement, and
/// replacing never-consumed values with zero (`ActionVarnodeProps`).
///
/// Read-only varnodes are replaced by their load-image value only when
/// `Architecture::readonly_propagate` (`readonlypropagate`, the `readonly` option) is set.
pub struct ActionVarnodeProps;

impl ActionVarnodeProps {
    /// Try to eliminate a constant extended to be larger than the constant encoding (`handleExtendedZero`).
    ///
    /// If the big varnode `vn` is defined as `zext(#0)` (by `zext_op`), simplify the operations that read
    /// it. Returns the number of changes made.
    fn handle_extended_zero(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        zext_op: OpId,
    ) -> CoreResult<i32> {
        if data.graph.ir.obank[zext_op].code() != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let zin = inp(data, zext_op, 0)?;
        if !data.graph.ir.vbank[zin].constant_match(0) {
            return Ok(0);
        }
        let mut count = 0;
        let readers: Vec<OpId> = data.graph.ir.vbank[vn].descend().to_vec();
        for subop in readers {
            let Some(slot) = data.graph.ir.obank[subop].get_slot(vn) else { continue };
            match data.graph.ir.obank[subop].code() {
                OpCode::CpuiIntAdd | OpCode::CpuiIntOr | OpCode::CpuiIntXor => {
                    data.op_remove_input(&env.view(), subop, slot); // Convert to COPY of other slot
                    data.op_set_opcode(subop, OpCode::CpuiCopy);
                    count += 1;
                }
                OpCode::CpuiInt2comp => {
                    data.op_set_opcode(subop, OpCode::CpuiCopy);
                    count += 1;
                }
                OpCode::CpuiIntLeft
                | OpCode::CpuiIntRight
                | OpCode::CpuiIntSright
                | OpCode::CpuiIntDiv
                | OpCode::CpuiIntSdiv
                | OpCode::CpuiIntRem
                | OpCode::CpuiIntSrem => {
                    if inp(data, subop, 0)? != vn {
                        continue; // Check if zero is first input
                    }
                    data.op_remove_input(&env.view(), subop, 1); // Convert to COPY of zero
                    data.op_set_opcode(subop, OpCode::CpuiCopy);
                    count += 1;
                }
                OpCode::CpuiIntMult | OpCode::CpuiIntAnd => {
                    data.op_remove_input(&env.view(), subop, 1 - slot); // Convert to COPY of zero
                    data.op_set_opcode(subop, OpCode::CpuiCopy);
                    count += 1;
                }
                _ => {}
            }
        }
        Ok(count)
    }
}

impl ActionLeaf for ActionVarnodeProps {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let cachereadonly = env.arch.readonly_propagate();
        let pass = data.get_heritage_pass();
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        let mut count = 0;
        for vn in all {
            if !alive(data, vn) {
                continue;
            }
            let v = &data.graph.ir.vbank[vn];
            if v.is_annotation() {
                continue;
            }
            let vn_size = v.size();
            if v.is_auto_live_hold() {
                if pass > 0 {
                    if v.is_written() {
                        let load_op = v.def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                        if data.graph.ir.obank[load_op].code() == OpCode::CpuiLoad {
                            let mut ptr = inp(data, load_op, 1)?;
                            let pv = &data.graph.ir.vbank[ptr];
                            if pv.is_constant() || pv.is_read_only() {
                                continue;
                            }
                            if pv.is_written() {
                                let copy_op = pv.def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                                if data.graph.ir.obank[copy_op].code() == OpCode::CpuiCopy {
                                    ptr = inp(data, copy_op, 0)?;
                                    let pv = &data.graph.ir.vbank[ptr];
                                    if pv.is_constant() || pv.is_read_only() {
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    data.graph.ir.vbank[vn].clear_auto_live_hold();
                    count += 1;
                }
            } else if v.has_action_property() {
                if cachereadonly && v.is_read_only() {
                    if data.fillin_read_only(env, vn)? {
                        count += 1;
                    }
                } else if v.is_volatile() && data.replace_volatile(env, vn)? {
                    count += 1; // Try to replace vn with pcode op
                }
            } else if (v.nz_mask() & v.consume()) == 0 {
                if v.is_constant() {
                    continue; // Don't replace a constant
                }
                if v.is_written() {
                    let d = v.def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                    if vn_size > 8 {
                        // The constant would be larger than the constant encoding can hold
                        count += Self::handle_extended_zero(data, env, vn, d)?;
                        continue;
                    }
                    if data.graph.ir.obank[d].code() == OpCode::CpuiCopy {
                        let c = inp(data, d, 0)?;
                        let cv = &data.graph.ir.vbank[c];
                        // Don't replace a COPY 0, with a zero, let constant propagation do that.
                        // This prevents an infinite recursion
                        if cv.is_constant() && cv.offset() == 0 {
                            continue;
                        }
                    }
                }
                if !data.graph.ir.vbank[vn].has_no_descend() {
                    data.total_replace_constant(env, vn, 0)?;
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}

/// Mark varnodes that are directly written, and everything they taint (`ActionDirectWrite`).
pub struct ActionDirectWrite {
    propagate_indirect: bool,
}

impl ActionDirectWrite {
    /// An action whose `INDIRECT`s propagate the direct-write mark if `propagate_indirect`.
    pub fn new(propagate_indirect: bool) -> Self {
        ActionDirectWrite { propagate_indirect }
    }
}

impl ActionLeaf for ActionDirectWrite {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut worklist: Vec<VarnodeId> = Vec::new();
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        // Collect legal inputs and other auto direct writes
        for vn in all {
            data.graph.ir.vbank[vn].clear_direct_write();
            let v = &data.graph.ir.vbank[vn];
            if v.is_input() {
                let ok = v.is_persist()
                    || v.is_spacebase()
                    || data.func_proto().possible_input_param(&v.addr(), v.size(), &env.view());
                if ok {
                    data.graph.ir.vbank[vn].set_direct_write();
                    worklist.push(vn);
                }
            } else if v.is_written() {
                let Some(op) = v.def() else { continue };
                let (opc, is_marker) = {
                    let o = &data.graph.ir.obank[op];
                    (o.code(), o.is_marker())
                };
                if !is_marker {
                    if v.is_persist() {
                        // Anything that writes to a global variable (in a real way) is a direct write
                        data.graph.ir.vbank[vn].set_direct_write();
                        worklist.push(vn);
                    } else if opc == OpCode::CpuiCopy {
                        // For most COPYs, do not consider it a direct write
                        if v.is_stack_store() {
                            // But, if the original operation was really a STORE, trace the COPY source
                            let mut invn = inp(data, op, 0)?;
                            if data.graph.ir.vbank[invn].is_written() {
                                if let Some(curop) = data.graph.ir.vbank[invn].def() {
                                    if data.graph.ir.obank[curop].code() == OpCode::CpuiCopy {
                                        invn = inp(data, curop, 0)?;
                                    }
                                }
                            }
                            let from_indirect = data.graph.ir.vbank[invn]
                                .def()
                                .is_some_and(|d| data.graph.ir.vbank[invn].is_written() && data.graph.ir.obank[d].is_marker());
                            if from_indirect {
                                data.graph.ir.vbank[vn].set_direct_write();
                                worklist.push(vn);
                            }
                        }
                    } else if opc != OpCode::CpuiPiece && opc != OpCode::CpuiSubpiece {
                        // Anything that writes in a way that isn't some form of COPY is a direct write
                        data.graph.ir.vbank[vn].set_direct_write();
                        worklist.push(vn);
                    }
                } else if !self.propagate_indirect && opc == OpCode::CpuiIndirect {
                    let in0 = inp(data, op, 0)?;
                    // Storage address changes from input to output: an active COPY, a direct write
                    if data.graph.ir.vbank[in0].addr() != v.addr() || v.is_persist() {
                        data.graph.ir.vbank[vn].set_direct_write(); // (or value must be present at global storage)
                    }
                    // We do NOT add vn to worklist as INDIRECT otherwise does not propagate
                }
            } else if v.is_constant() && !v.is_indirect_zero() {
                data.graph.ir.vbank[vn].set_direct_write();
                worklist.push(vn);
            }
        }
        // Let legalness taint
        while let Some(vn) = worklist.pop() {
            let readers: Vec<OpId> = data.graph.ir.vbank[vn].descend().to_vec();
            for op in readers {
                let o = &data.graph.ir.obank[op];
                if !o.is_assignment() {
                    continue;
                }
                let Some(dvn) = o.output() else { continue };
                if !data.graph.ir.vbank[dvn].is_direct_write() {
                    data.graph.ir.vbank[dvn].set_direct_write();
                    // For call based INDIRECTs, output is marked, but does not propagate depending on setting
                    if self.propagate_indirect || o.code() != OpCode::CpuiIndirect || o.is_indirect_store() {
                        worklist.push(dvn);
                    }
                }
            }
        }
        Ok(0)
    }
}

/// Mark stores through varnodes that are the internal storage of the model as unmapped
/// (`ActionInternalStorage`).
pub struct ActionInternalStorage;

impl ActionLeaf for ActionInternalStorage {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let storage = data.func_proto().internal_storage(&env.view()).to_vec();
        for vd in storage {
            let addr = crate::decompiler::core::address::Address::new(vd.space, vd.offset);
            let sz = vd.size as i32;
            let ids: Vec<VarnodeId> = {
                let bank = &data.graph.ir.vbank;
                bank.loc_iter(bank.begin_loc_size(sz, &addr), bank.end_loc_size(sz, &addr)).collect()
            };
            for vn in ids {
                let readers: Vec<OpId> = data.graph.ir.vbank[vn].descend().to_vec();
                for op in readers {
                    if data.graph.ir.obank[op].code() == OpCode::CpuiStore
                        && Varnode::is_eventual_constant(vn, 3, 0, &data.graph.ir.vbank, &data.graph.view())
                    {
                        data.graph.ir.obank[op].set_store_unmapped();
                    }
                }
            }
        }
        Ok(0)
    }
}

/// Look for `MULTIEQUAL`s of a block that are functionally the same, and merge them (`ActionMultiCse`).
pub struct ActionMultiCse;

impl ActionMultiCse {
    /// Prefer substituting `out2` for `out1`? (`preferredOutput`)
    fn preferred_output(d: &Funcdata, env: &FuncEnvMut<'_, '_>, out1: VarnodeId, out2: VarnodeId) -> bool {
        // Prefer the output that is used in a CPUI_RETURN
        let reads_return = |v: VarnodeId| {
            d.graph.ir.vbank[v].descend().iter().any(|&op| d.graph.ir.obank[op].code() == OpCode::CpuiReturn)
        };
        if reads_return(out1) {
            return false;
        }
        if reads_return(out2) {
            return true;
        }
        // Prefer addrtied over register over unique
        let (v1, v2) = (&d.graph.ir.vbank[out1], &d.graph.ir.vbank[out2]);
        if !v1.is_addr_tied() {
            if v2.is_addr_tied() {
                return true;
            }
            let internal = |v: &Varnode| env.arch.spaces().space(v.space()).space_type() == SpaceType::Internal;
            if internal(v1) && !internal(v2) {
                return true;
            }
        }
        false
    }

    /// Resolve a copy of `vn`'s source, "allowing for differences in copy propagation".
    fn through_copy(d: &Funcdata, vn: VarnodeId) -> VarnodeId {
        let v = &d.graph.ir.vbank[vn];
        if v.is_written() {
            if let Some(def) = v.def() {
                if d.graph.ir.obank[def].code() == OpCode::CpuiCopy {
                    return d.graph.ir.obank[def].input(0).unwrap_or(vn);
                }
            }
        }
        vn
    }

    /// Find a `MULTIEQUAL` before `target` in the block that has `in_vn` as an input and is
    /// functionally equivalent to `target` (`findMatch`).
    fn find_match(d: &Funcdata, bl: BlockId, target: OpId, in_vn: VarnodeId) -> Option<OpId> {
        for op in d.graph.blocks.iter_ops(bl, &d.graph.ir.obank) {
            if op == target {
                break; // Caught up with target, nothing else before it
            }
            let o = &d.graph.ir.obank[op];
            let numinput = o.num_input();
            let hit = (0..numinput).any(|i| o.input(i).is_some_and(|v| Self::through_copy(d, v) == in_vn));
            if !hit {
                continue;
            }
            let t = &d.graph.ir.obank[target];
            let same = (0..numinput).all(|j| {
                let (Some(a), Some(b)) = (o.input(j), t.input(j)) else { return false };
                let (in1, in2) = (Self::through_copy(d, a), Self::through_copy(d, b));
                in1 == in2 || functional_equality_level(in1, in2, &d.graph.ir.vbank, &d.graph.ir.obank).level == 0
            });
            if same {
                return Some(op); // We have found a redundancy
            }
        }
        None
    }

    /// Search for pairs of `MULTIEQUAL`s in `bl` that share an input and delete one if equivalent
    /// (`processBlock`). Returns true if one was deleted.
    fn process_block(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, bl: BlockId) -> CoreResult<bool> {
        let mut vnlist: Vec<VarnodeId> = Vec::new();
        let mut found: Option<(OpId, OpId)> = None; // (targetop, pairop)
        let ops: Vec<OpId> = d.graph.blocks.iter_ops(bl, &d.graph.ir.obank).collect();
        for op in ops {
            let opc = d.graph.ir.obank[op].code();
            if opc == OpCode::CpuiCopy {
                continue;
            }
            if opc != OpCode::CpuiMultiequal {
                break;
            }
            let vnpos = vnlist.len();
            let numinput = d.graph.ir.obank[op].num_input();
            let mut matched = None;
            for i in 0..numinput {
                // Some copies may not propagate into MULTIEQUAL
                let vn = Self::through_copy(d, inp(d, op, i)?);
                vnlist.push(vn);
                if d.graph.ir.vbank[vn].is_mark() {
                    // If we've seen this varnode before
                    if let Some(pair) = Self::find_match(d, bl, op, vn) {
                        matched = Some(pair);
                        break;
                    }
                }
            }
            if let Some(pair) = matched {
                found = Some((op, pair));
                break;
            }
            for &v in &vnlist[vnpos..] {
                d.graph.ir.vbank[v].set_mark(); // Mark that we have seen this varnode
            }
        }
        // Clear out any of the marks we put down
        for v in vnlist {
            d.graph.ir.vbank[v].clear_mark();
        }
        let Some((targetop, pairop)) = found else { return Ok(false) };
        let out1 = d.graph.ir.obank[pairop].output().ok_or_else(|| CoreError::low("MULTIEQUAL without output"))?;
        let out2 = d.graph.ir.obank[targetop].output().ok_or_else(|| CoreError::low("MULTIEQUAL without output"))?;
        if Self::preferred_output(d, env, out1, out2) {
            d.total_replace(env, out1, out2)?; // Replace pairop and out1 in favor of targetop and out2
            d.op_destroy(&env.view(), pairop)?;
        } else {
            d.total_replace(env, out2, out1)?;
            d.op_destroy(&env.view(), targetop)?;
        }
        Ok(true)
    }
}

impl ActionLeaf for ActionMultiCse {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let sz = data.graph.blocks.graph_size(g);
        let mut count = 0;
        for i in 0..sz {
            let bl = data.graph.blocks.graph_block(g, i);
            while Self::process_block(data, env, bl)? {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Turn a `MULTIEQUAL` that duplicates an earlier one at the same address into a `COPY`
/// (`ActionShadowVar`).
pub struct ActionShadowVar;

impl ActionLeaf for ActionShadowVar {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let mut oplist: Vec<OpId> = Vec::new();
        for i in 0..data.graph.blocks.graph_size(g) {
            let bl = data.graph.blocks.graph_block(g, i);
            let mut vnlist: Vec<VarnodeId> = Vec::new();
            // We have to check all ops in the first address: we cannot stop at the first
            // non-MULTIEQUAL because other ops creep in because of multi_collapse
            let startoffset = data.graph.blocks.get_start(bl).offset;
            let ops: Vec<OpId> = data.graph.blocks.iter_ops(bl, &data.graph.ir.obank).collect();
            for op in ops {
                let o = &data.graph.ir.obank[op];
                if o.addr().offset != startoffset {
                    break;
                }
                if o.code() != OpCode::CpuiMultiequal {
                    continue;
                }
                let vn = inp(data, op, 0)?;
                if data.graph.ir.vbank[vn].is_mark() {
                    oplist.push(op);
                } else {
                    data.graph.ir.vbank[vn].set_mark();
                    vnlist.push(vn);
                }
            }
            for v in vnlist {
                data.graph.ir.vbank[v].clear_mark();
            }
        }
        let mut count = 0;
        for op in oplist {
            let mut op2 = data.graph.ir.obank.previous_op(op);
            while let Some(p) = op2 {
                op2 = data.graph.ir.obank.previous_op(p);
                if data.graph.ir.obank[p].code() != OpCode::CpuiMultiequal {
                    continue;
                }
                let n = data.graph.ir.obank[op].num_input();
                if n != data.graph.ir.obank[p].num_input() {
                    continue;
                }
                // Check for match in each branch
                if (0..n).any(|i| data.graph.ir.obank[op].input(i) != data.graph.ir.obank[p].input(i)) {
                    continue; // All branches did not match
                }
                let Some(out) = data.graph.ir.obank[p].output() else { continue };
                data.op_set_opcode(op, OpCode::CpuiCopy);
                data.op_set_all_input(env, op, &[out])?;
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Is the varnode a constant or a COPY of a constant (`isCopyConstant`)?
fn is_copy_constant(d: &Funcdata, vn: VarnodeId) -> bool {
    let v = &d.graph.ir.vbank[vn];
    if v.is_constant() {
        return true;
    }
    let Some(def) = v.def().filter(|_| v.is_written()) else { return false };
    let o = &d.graph.ir.obank[def];
    o.code() == OpCode::CpuiCopy && o.input(0).is_some_and(|c| d.graph.ir.vbank[c].is_constant())
}

/// Is the varnode a constant, or the not yet simplified COPY or INT_ADD of constants
/// (`isDelayedConstant`)?
fn is_delayed_constant(d: &Funcdata, vn: VarnodeId) -> bool {
    let v = &d.graph.ir.vbank[vn];
    if v.is_constant() {
        return true;
    }
    let Some(def) = v.def().filter(|_| v.is_written()) else { return false };
    let o = &d.graph.ir.obank[def];
    match o.code() {
        OpCode::CpuiCopy => o.input(0).is_some_and(|c| d.graph.ir.vbank[c].is_constant()),
        OpCode::CpuiIntAdd => match (o.input(0), o.input(1)) {
            (Some(a), Some(b)) => is_copy_constant(d, b) && is_copy_constant(d, a),
            _ => false,
        },
        _ => false,
    }
}

/// Re-derive the local symbol mappings of the function (`ActionRestructureVarnode`).
#[derive(Default)]
pub struct ActionRestructureVarnode {
    numpass: i32,
}

impl ActionRestructureVarnode {
    /// Protect the path to the `BRANCHIND` from `INDIRECT` collapse (`protectSwitchPathIndirects`).
    fn protect_switch_path_indirects(d: &mut Funcdata, op: OpId) -> CoreResult<()> {
        let mut last_indirect: Option<OpId> = None;
        let mut cur_vn = inp(d, op, 0)?;
        while d.graph.ir.vbank[cur_vn].is_written() {
            let Some(cur_op) = d.graph.ir.vbank[cur_vn].def() else { break };
            let (eval, nin, opc) = {
                let o = &d.graph.ir.obank[cur_op];
                (o.eval_type(), o.num_input(), o.code())
            };
            if eval & (of::BINARY | of::TERNARY) != 0 {
                if nin > 1 {
                    if is_delayed_constant(d, inp(d, cur_op, 1)?) {
                        cur_vn = inp(d, cur_op, 0)?;
                    } else if is_delayed_constant(d, inp(d, cur_op, 0)?) {
                        cur_vn = inp(d, cur_op, 1)?;
                    } else {
                        return Ok(()); // Multiple paths
                    }
                } else {
                    cur_vn = inp(d, cur_op, 0)?;
                }
            } else if eval & of::UNARY != 0 {
                cur_vn = inp(d, cur_op, 0)?;
            } else if opc == OpCode::CpuiIndirect {
                last_indirect = Some(cur_op);
                cur_vn = inp(d, cur_op, 0)?;
            } else if opc == OpCode::CpuiLoad {
                cur_vn = inp(d, cur_op, 1)?;
            } else if opc == OpCode::CpuiMultiequal {
                // A path from a constant may split and rejoin. Prevent an INDIRECT coming into the
                // MULTIEQUAL from collapsing; otherwise assume the MULTIEQUAL itself is unlikely to
                for i in 0..nin {
                    let v = inp(d, cur_op, i)?;
                    if !d.graph.ir.vbank[v].is_written() {
                        continue;
                    }
                    if let Some(in_op) = d.graph.ir.vbank[v].def() {
                        if d.graph.ir.obank[in_op].code() == OpCode::CpuiIndirect {
                            d.graph.ir.obank[in_op].set_no_indirect_collapse();
                            break;
                        }
                    }
                }
                return Ok(()); // In any case, we don't try to backtrack further
            } else {
                return Ok(());
            }
        }
        if !d.graph.ir.vbank[cur_vn].is_constant() {
            return Ok(());
        }
        // Exactly one path, from a constant to a switch
        if let Some(ind) = last_indirect {
            d.graph.ir.obank[ind].set_no_indirect_collapse();
        }
        Ok(())
    }
}

impl ActionLeaf for ActionRestructureVarnode {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let Some(l1) = data.scope_local() else { return Ok(0) };
        let aliasyes = self.numpass != 0; // Alias calculations are not reliable on the first pass
        data.restructure_local_from_heritage(env, aliasyes, env.arch.alias_block_level())?;
        let mut count = 0;
        if data.sync_varnodes_with_symbols(env, l1, false, aliasyes)? {
            count += 1;
        }
        if data.is_jumptable_recovery_on() {
            let g = data.basic_blocks();
            for i in 0..data.graph.blocks.graph_size(g) {
                let bl = data.graph.blocks.graph_block(g, i);
                let Some(op) = data.graph.blocks.last_op_of(bl) else { continue };
                if data.graph.ir.obank[op].code() == OpCode::CpuiBranchind {
                    Self::protect_switch_path_indirects(data, op)?;
                }
            }
        }
        self.numpass += 1;
        Ok(count)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.numpass = 0;
        Ok(())
    }
}
