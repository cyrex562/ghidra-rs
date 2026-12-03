//! `ActionRestrictLocal`, `ActionSegmentize`, `ActionLaneDivide`, `ActionDynamicMapping`,
//! `ActionDynamicSymbols` and `ActionConstantPtr` (`coreaction.cc`).

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::{bit_transitions, Address, VarnodeData};
use crate::decompiler::core::database::{EntryId, ScopeId};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{EffectKind, OFFSET_UNKNOWN};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::subflow::LaneDivide;
use crate::decompiler::core::transform::{LaneDescription, LanedRegister};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Action applied to an op with a missing input"))
}

fn alive(d: &Funcdata, vn: VarnodeId) -> bool {
    d.graph.ir.vbank.get(vn).is_some()
}

fn local_scope(d: &Funcdata) -> CoreResult<ScopeId> {
    d.scope_local().ok_or_else(|| CoreError::low("Function has no local scope"))
}

/// Mark a range of a stack-like space as not mapped by the local scope, issuing the header
/// warning the scope may ask for (`ScopeLocal::markNotMapped`).
fn mark_not_mapped(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    spc: SpaceId,
    first: u64,
    sz: i32,
    parameter: bool,
) -> CoreResult<()> {
    let scope = local_scope(d)?;
    if let Some(w) = env.db.mark_not_mapped(scope, spc, first, sz, parameter, env.arch.spaces())? {
        d.warning_header(&w);
    }
    Ok(())
}

/// Restrict the possible range of local variables (`ActionRestrictLocal`): mark what we know of
/// parameters and unaffected stores so that they cannot be treated as local variables.
pub struct ActionRestrictLocal;

impl ActionLeaf for ActionRestrictLocal {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        for i in 0..data.num_calls() {
            let fcid = data.call_specs_at(i);
            // (spacebase offset, [(address, size)]) of a call with locked input
            let (sb_offset, params) = {
                let fc = data.call_spec(fcid).ok_or_else(|| CoreError::low("Unknown call specification"))?;
                if !fc.proto().is_input_locked(&env.view()) {
                    continue;
                }
                if fc.spacebase_offset() == OFFSET_UNKNOWN {
                    continue;
                }
                let pe = env.view().params();
                let mut params = Vec::new();
                for j in 0..fc.proto().num_params(env.db) {
                    let p = fc.proto().param(j, &env.view()).ok_or_else(|| CoreError::low("Missing parameter"))?;
                    params.push((p.address(pe), p.size(pe)));
                }
                (fc.spacebase_offset(), params)
            };
            for (addr, size) in params {
                match env.arch.spaces().space(addr.space).space_type() {
                    SpaceType::SpaceBase => {
                        let off = env.arch.spaces().space(addr.space).wrap_offset(sb_offset.wrapping_add(addr.offset));
                        mark_not_mapped(data, env, addr.space, off, size, true)?;
                    }
                    SpaceType::Join => {
                        let pieces: Vec<VarnodeData> = {
                            let rec = env.arch.spaces().find_join(addr.offset)?;
                            (0..rec.num_pieces()).map(|k| *rec.piece(k)).collect()
                        };
                        for vdata in pieces {
                            if env.arch.spaces().space(vdata.space).space_type() == SpaceType::SpaceBase {
                                let off =
                                    env.arch.spaces().space(vdata.space).wrap_offset(sb_offset.wrapping_add(vdata.offset));
                                mark_not_mapped(data, env, vdata.space, off, vdata.size as i32, true)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let effects = data.func_proto().effects(&env.view()).to_vec();
        for eff in effects {
            // Iterate through saved registers
            if eff.kind() == EffectKind::KilledByCall {
                continue; // Not saved
            }
            let Some(vn) = data.find_varnode_input(eff.size(), &eff.address()) else { continue };
            if !data.graph.ir.vbank[vn].is_unaffected() {
                continue;
            }
            // Mark storage locations for saved registers as not mapped. This should pickup
            // unaffected, reload, and return_address effecttypes
            let readers: Vec<OpId> = data.graph.ir.vbank[vn].descend().to_vec();
            for op in readers {
                if data.graph.ir.obank[op].code() != OpCode::CpuiCopy {
                    continue;
                }
                let Some(outvn) = data.graph.ir.obank[op].output() else { continue };
                let scope = local_scope(data)?;
                if !env.db.is_unaffected_storage(scope, &data.graph.ir.vbank[outvn])? {
                    continue; // Is this where unaffected values get saved
                }
                let o = &data.graph.ir.vbank[outvn];
                let (spc, off, sz) = (o.space(), o.offset(), o.size());
                mark_not_mapped(data, env, spc, off, sz, false)?;
            }
        }
        Ok(0)
    }
}

/// Make sure pointers into segmented spaces have the correct form (`ActionSegmentize`): convert
/// the user-defined ops that a `<segmentop>` tag names into the internal `SEGMENTOP`.
#[derive(Default)]
pub struct ActionSegmentize {
    /// Number of times this action has been performed on the function.
    localcount: i32,
}

impl ActionLeaf for ActionSegmentize {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let numops = env.arch.userops().num_segment_ops();
        if numops == 0 {
            return Ok(0);
        }
        if self.localcount > 0 {
            return Ok(0); // Only perform once
        }
        self.localcount = 1; // Mark as having performed once
        let mut count = 0;
        for i in 0..numops {
            let Some((spc, uindex)) = env.arch.userops().segment_op(i).map(|(u, s)| (s.space(), u.index())) else {
                continue;
            };
            let roots: Vec<OpId> = data.ops_by_code(OpCode::CpuiCallother).collect();
            for segroot in roots {
                if data.graph.ir.obank[segroot].is_dead() {
                    continue;
                }
                let in0 = inp(data, segroot, 0)?;
                if data.graph.ir.vbank[in0].offset() != uindex as u64 {
                    continue;
                }
                let Some((basevn, innervn)) = data.unify_segment_op(env, segroot, spc)? else {
                    let at = data.graph.ir.obank[segroot].addr();
                    return Err(CoreError::low(format!("Segment op in wrong form at {}", at.display(env.arch.spaces()))));
                };
                let basevn = match basevn {
                    Some(b) => b,
                    None => data.new_constant(env, 4, 0)?, // one variable term: no base
                };
                // Redefine the op as a segmentop
                data.op_set_opcode(segroot, OpCode::CpuiSegmentop);
                let spcvn = data.new_varnode_space(env, spc)?;
                data.op_set_input(env, segroot, spcvn, 0)?;
                data.op_set_input(env, segroot, basevn, 1)?;
                data.op_set_input(env, segroot, innervn, 2)?;
                for j in (3..data.graph.ir.obank[segroot].num_input()).rev() {
                    data.op_remove_input(&env.view(), segroot, j); // Remove anything else
                }
                count += 1;
            }
        }
        Ok(count)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.localcount = 0;
        Ok(())
    }
}

/// Find varnodes with a vectorized lane scheme and attempt to split the lanes
/// (`ActionLaneDivide`).
///
/// The architecture lists (vector) registers that may be used to perform parallelized operations
/// on *lanes* within the register. This action looks for these registers as varnodes, determines
/// if a particular lane scheme makes sense in terms of the function's data-flow, and then
/// rewrites the data-flow so that the lanes become explicit varnodes.
pub struct ActionLaneDivide;

impl ActionLaneDivide {
    /// Examine the ops using the given varnode to determine possible lane sizes
    /// (`collectLaneSizes`): run through the descendant `SUBPIECE`s and the defining `PIECE` and
    /// register the sizes they suggest, if `allowed` allows them.
    fn collect_lane_sizes(d: &Funcdata, vn: VarnodeId, allowed: &LanedRegister, check: &mut LanedRegister) {
        let bank = &d.graph.ir;
        let v = &bank.vbank[vn];
        let mut sizes: Vec<i32> = Vec::new();
        for &op in v.descend() {
            let o = &bank.obank[op];
            if o.code() != OpCode::CpuiSubpiece {
                continue; // Is the big register split into pieces
            }
            if let Some(out) = o.output() {
                sizes.push(bank.vbank[out].size());
            }
        }
        if v.is_written() {
            if let Some(op) = v.def() {
                let o = &bank.obank[op];
                if o.code() == OpCode::CpuiPiece {
                    // Is the big register formed from smaller pieces
                    if let (Some(a), Some(b)) = (o.input(0), o.input(1)) {
                        sizes.push(bank.vbank[a].size().min(bank.vbank[b].size()));
                    }
                }
            }
        }
        for sz in sizes {
            if allowed.allowed_lane(sz) {
                check.add_lane_size(sz); // Register this possible size
            }
        }
    }

    /// Search for a likely lane size and try to divide a single varnode into these lanes
    /// (`processVarnode`).
    ///
    /// Mode 0 collects putative lane sizes from the local ops using the varnode and tries each.
    /// Mode 1 is the same but allows `SUBPIECE`s that truncate to variables smaller than the lane
    /// size. Mode 2 tries a default lane size. Returns `true` if the varnode (and its data-flow)
    /// was split.
    fn process_varnode(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        laned: &LanedRegister,
        mode: i32,
    ) -> CoreResult<bool> {
        let mut check = LanedRegister::default(); // Lanes we are going to try, initialized to no lanes
        let allow_downcast = mode > 0;
        if mode < 2 {
            Self::collect_lane_sizes(data, vn, laned, &mut check);
        } else {
            let default_size = env.types.size_of_pointer(); // Default lane size
            if default_size == 4 && laned.allowed_lane(4) {
                check.add_lane_size(4);
            } else if laned.allowed_lane(8) {
                check.add_lane_size(8);
            } else if laned.allowed_lane(4) {
                check.add_lane_size(4);
            }
        }
        for cur_size in check.iter() {
            let description = LaneDescription::uniform(laned.whole_size(), cur_size); // Lane scheme dictated by curSize
            let mut divide = LaneDivide::new(data, &env.view(), vn, &description, allow_downcast)?;
            if divide.do_trace(data, &env.view())? {
                divide.apply(data, env)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl ActionLeaf for ActionLaneDivide {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.set_laned_reg_generated();
        let accesses: Vec<(VarnodeData, LanedRegister)> = data.lane_accesses().map(|(v, r)| (*v, *r)).collect();
        let mut count = 0;
        for mode in 0..3 {
            let mut all_storage_processed = true;
            for (vdata, laned) in &accesses {
                let addr = vdata.addr();
                let sz = vdata.size as i32;
                let mut all_varnodes_processed = true;
                let mut pos = 0usize;
                let mut list = locations(data, sz, &addr);
                while pos < list.len() {
                    let vn = list[pos];
                    if !alive(data, vn) || data.graph.ir.vbank[vn].has_no_descend() {
                        pos += 1;
                        continue;
                    }
                    if Self::process_varnode(data, env, vn, laned, mode)? {
                        count += 1; // Indicate a change was made
                        list = locations(data, sz, &addr); // Recalculate bounds
                        pos = 0;
                        all_varnodes_processed = true;
                    } else {
                        pos += 1;
                        all_varnodes_processed = false;
                    }
                }
                if !all_varnodes_processed {
                    all_storage_processed = false;
                }
            }
            if all_storage_processed {
                break;
            }
        }
        data.clear_laned_access_map();
        Ok(count)
    }
}

/// The varnodes of `size` bytes at `addr` (`beginLoc(size, addr)`..`endLoc(size, addr)`).
fn locations(d: &Funcdata, size: i32, addr: &Address) -> Vec<VarnodeId> {
    let bank = &d.graph.ir.vbank;
    bank.loc_iter(bank.begin_loc_size(size, addr), bank.end_loc_size(size, addr)).collect()
}

/// Attach *dynamically* mapped symbols to varnodes in time for data-type propagation
/// (`ActionDynamicMapping`).
pub struct ActionDynamicMapping;

impl ActionLeaf for ActionDynamicMapping {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let scope = local_scope(data)?;
        let entries: Vec<EntryId> = env.db.scope(scope).dynamic_entries().to_vec();
        let mut count = 0;
        for entry in entries {
            if data.attempt_dynamic_mapping(env, entry)? {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Make final attachments of *dynamically* mapped symbols to varnodes (`ActionDynamicSymbols`).
pub struct ActionDynamicSymbols;

impl ActionLeaf for ActionDynamicSymbols {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let scope = local_scope(data)?;
        let entries: Vec<EntryId> = env.db.scope(scope).dynamic_entries().to_vec();
        let mut count = 0;
        for entry in entries {
            if data.attempt_dynamic_mapping_late(env, entry)? {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Check for constants, with pointer type, that correspond to global symbols
/// (`ActionConstantPtr`).
#[derive(Default)]
pub struct ActionConstantPtr {
    /// Number of passes made for this function.
    pub(super) localcount: i32,
}

/// The metatype of `Varnode::getTypeReadFacing(op)`.
fn meta_read(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId, op: OpId) -> CoreResult<Metatype> {
    let ty = d.graph.ir.vbank[v].ty();
    let ty = if env.types.get(ty).needs_resolution() { d.op_context(env).read_facing(v, op)? } else { ty };
    Ok(env.types.get(ty).metatype())
}

/// The metatype of `Varnode::getTypeDefFacing()`.
fn meta_def(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId) -> CoreResult<Metatype> {
    let ty = d.graph.ir.vbank[v].ty();
    let ty = if env.types.get(ty).needs_resolution() { d.op_context(env).def_facing(v)? } else { ty };
    Ok(env.types.get(ty).metatype())
}

impl ActionConstantPtr {
    /// The address space a pointer data-type of `vn` names, if it matches the size of `vn`.
    fn pointer_space(d: &Funcdata, env: &FuncEnvMut<'_, '_>, vn: VarnodeId) -> Option<SpaceId> {
        let v = &d.graph.ir.vbank[vn];
        let dt = env.types.get(v.ty());
        if dt.metatype() != Metatype::Ptr {
            return None;
        }
        let spc = dt.as_pointer()?.space?;
        (env.arch.spaces().space(spc).addr_size() as i32 == v.size()).then_some(spc)
    }

    /// Search for address space annotations in the path of a pointer constant
    /// (`searchForSpaceAttribute`).
    ///
    /// From a constant, search forward in its data-flow either for a `LOAD` or `STORE` operation
    /// where we can see the address space being accessed, or search for a pointer data-type with
    /// an address space attribute. We make a limited traversal through the op reading the
    /// constant, through `INT_ADD`, `INDIRECT`, `COPY`, and `MULTIEQUAL` until we hit a `LOAD` or
    /// `STORE`.
    fn search_for_space_attribute(d: &Funcdata, env: &FuncEnvMut<'_, '_>, mut vn: VarnodeId, op: OpId) -> CoreResult<Option<SpaceId>> {
        let mut op = Some(op);
        for _ in 0..3 {
            let Some(cur) = op else { break };
            if let Some(spc) = Self::pointer_space(d, env, vn) {
                return Ok(Some(spc)); // If provided a pointer with space attribute use that
            }
            let o = &d.graph.ir.obank[cur];
            match o.code() {
                OpCode::CpuiIntAdd | OpCode::CpuiCopy | OpCode::CpuiIndirect | OpCode::CpuiMultiequal => {
                    let Some(out) = o.output() else { return Ok(None) };
                    vn = out;
                    op = d.graph.ir.vbank[vn].lone_descend();
                }
                OpCode::CpuiLoad => return Ok(Some(d.graph.ir.vbank[inp(d, cur, 0)?].space_from_const())),
                OpCode::CpuiStore => {
                    if o.input(1) == Some(vn) {
                        return Ok(Some(d.graph.ir.vbank[inp(d, cur, 0)?].space_from_const()));
                    }
                    return Ok(None);
                }
                _ => return Ok(None),
            }
        }
        for &rd in d.graph.ir.vbank[vn].descend() {
            let o = &d.graph.ir.obank[rd];
            match o.code() {
                OpCode::CpuiLoad => return Ok(Some(d.graph.ir.vbank[inp(d, rd, 0)?].space_from_const())),
                OpCode::CpuiStore if o.input(1) == Some(vn) => {
                    return Ok(Some(d.graph.ir.vbank[inp(d, rd, 0)?].space_from_const()));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Select the address space in which we infer that the given constant is a pointer
    /// (`selectInferSpace`). The constant must match the space's address size. If there is more
    /// than one possible match, search for more information in the syntax tree.
    fn select_infer_space(
        d: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        op: OpId,
        space_list: &[SpaceId],
    ) -> CoreResult<Option<SpaceId>> {
        if let Some(spc) = Self::pointer_space(d, env, vn) {
            return Ok(Some(spc));
        }
        let size = d.graph.ir.vbank[vn].size();
        let mut res: Option<SpaceId> = None;
        for &spc in space_list {
            let s = env.arch.spaces().space(spc);
            let min_size = s.minimum_pointer_size();
            if min_size == 0 {
                if size != s.addr_size() as i32 {
                    continue;
                }
            } else if size < min_size {
                continue;
            }
            if res.is_some() {
                if let Some(search) = Self::search_for_space_attribute(d, env, vn, op)? {
                    res = Some(search);
                }
                break;
            }
            res = Some(spc);
        }
        Ok(res)
    }

    /// Check if we need to try to infer a constant pointer from the input of the given `COPY`
    /// (`checkCopy`). In general we do want to try, but there is a special case where the `COPY`
    /// feeds into a `RETURN` and the function does *not* return a pointer.
    fn check_copy(d: &Funcdata, env: &FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<bool> {
        let out = d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("COPY without an output"))?;
        if let Some(ret) = d.graph.ir.vbank[out].lone_descend() {
            if d.graph.ir.obank[ret].code() == OpCode::CpuiReturn && d.func_proto().is_output_locked(&env.view()) {
                let ty = d.func_proto().output_type().ok_or_else(|| CoreError::low("No output parameter"))?;
                let meta = env.types.get(ty).metatype();
                // Do NOT infer if we know the constant can't be a pointer; otherwise try to infer,
                // regardless of infer_pointers, because we KNOW it is a pointer
                return Ok(meta == Metatype::Ptr || meta == Metatype::Unknown);
            }
        }
        Ok(env.arch.infer_pointers())
    }

    /// Determine if the given constant might be a pointer (`isPointer`). If it is, return the
    /// symbol entry it points to, the address of the resolved symbol and the full encoding of the
    /// pointer; usually the encoding is just the constant value, but for partial pointers (like
    /// *near* pointers) it may contain more.
    fn is_pointer(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        vn: VarnodeId,
        op: OpId,
        slot: usize,
    ) -> CoreResult<Option<(EntryId, Address, u64)>> {
        let (voff, vsize, typelock) = {
            let v = &d.graph.ir.vbank[vn];
            (v.offset(), v.size(), v.is_type_lock())
        };
        let opaddr = d.graph.ir.obank[op].addr();
        let mut needexacthit;
        let resolved;
        // Checked once; `symcheck_incomplete` below asks for a retest if the constant later turns out to be a pointer
        d.graph.ir.vbank[vn].set_symbol_check(crate::decompiler::core::ir::addl_flags::SYMCHECK_COMPLETE);
        if meta_read(d, env, vn, op)? == Metatype::Ptr {
            // Are we explicitly marked as a pointer
            resolved = env.arch.resolve_constant(spc, voff, vsize, &opaddr)?;
            needexacthit = false;
        } else {
            if typelock {
                return Ok(None); // Locked as NOT a pointer
            }
            needexacthit = true;
            // Check if the constant is involved in a potential pointer expression as the base
            match d.graph.ir.obank[op].code() {
                OpCode::CpuiCall | OpCode::CpuiCallind => {
                    if slot == 0 {
                        return Ok(None);
                    }
                    // A constant parameter could be a pointer
                    let mut locked_not_ptr = None;
                    if let Some(fcid) = d.get_call_specs(op, env.arch.spaces()) {
                        if let Some(fc) = d.call_spec(fcid) {
                            if fc.proto().is_input_locked(&env.view()) && fc.proto().num_params(env.db) > slot - 1 {
                                let pe = env.view().params();
                                let p = fc
                                    .proto()
                                    .param(slot - 1, &env.view())
                                    .ok_or_else(|| CoreError::low("Missing parameter"))?;
                                locked_not_ptr = Some(env.types.get(p.ty(pe)).metatype());
                            }
                        }
                    }
                    match locked_not_ptr {
                        Some(meta) => {
                            if meta != Metatype::Ptr && meta != Metatype::Unknown {
                                return Ok(None); // Definitely not passing a pointer
                            }
                        }
                        None => {
                            if !env.arch.infer_pointers() {
                                return Ok(None);
                            }
                        }
                    }
                }
                OpCode::CpuiCopy => {
                    if !Self::check_copy(d, env, op)? {
                        return Ok(None);
                    }
                }
                // Pointers get concatenated in structures; a comparison with a constant could be a pointer
                OpCode::CpuiPiece
                | OpCode::CpuiIntEqual
                | OpCode::CpuiIntNotequal
                | OpCode::CpuiIntLess
                | OpCode::CpuiIntLessequal => {
                    if !env.arch.infer_pointers() {
                        return Ok(None);
                    }
                }
                OpCode::CpuiIntAdd => {
                    let outvn = d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("INT_ADD without an output"))?;
                    if meta_def(d, env, outvn)? == Metatype::Ptr {
                        // Is there another pointer base in this expression
                        let other = inp(d, op, 1 - slot)?;
                        if meta_read(d, env, other, op)? == Metatype::Ptr {
                            return Ok(None); // If so, we are not a pointer
                        }
                        // FIXME: need to fully explore additive tree (as in the C++)
                        needexacthit = false;
                    } else if !env.arch.infer_pointers() {
                        return Ok(None);
                    }
                }
                OpCode::CpuiStore => {
                    if slot != 2 {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
            // Make sure the constant is in the expected range for a pointer
            let s = env.arch.spaces().space(spc);
            if s.pointer_lower_bound() > voff || s.pointer_upper_bound() < voff {
                return Ok(None);
            }
            // Check if the constant looks like a single bit or mask
            if bit_transitions(voff, vsize) < 3 {
                return Ok(None);
            }
            resolved = env.arch.resolve_constant(spc, voff, vsize, &opaddr)?;
        }
        let rampoint = resolved.address;
        if rampoint.is_invalid() {
            return Ok(None);
        }
        if !env.arch.high_ptr_possible(&rampoint, 1) {
            return Ok(None);
        }
        // Since we are looking for a global address assume it is address tied and use empty usepoint
        let local = local_scope(d)?;
        let Some(parent) = env.db.scope(local).parent() else { return Ok(None) };
        let Some(entry) = env.query_container(parent, &rampoint, 1, &Address::invalid())? else {
            return Ok(None);
        };
        let ptr_type: TypeId = env.db.symbol(env.db.entry(entry).symbol()).type_id();
        let dt = env.types.get(ptr_type);
        if dt.metatype() == Metatype::Array {
            if let Some(arr) = dt.as_array() {
                // In the special case of strings (character arrays) we allow the constant pointer
                // to refer to the middle of the string
                if env.types.get(arr.arrayof).is_char_print() {
                    needexacthit = false;
                }
            }
        }
        if needexacthit && *env.db.entry(entry).addr() != rampoint {
            // May need to retest if we later discover vn is a pointer
            d.graph.ir.vbank[vn].set_symbol_check(crate::decompiler::core::ir::addl_flags::SYMCHECK_INCOMPLETE);
            return Ok(None);
        }
        Ok(Some((entry, rampoint, resolved.full_encoding)))
    }
}

impl ActionLeaf for ActionConstantPtr {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        if !data.has_type_recovery_started() {
            return Ok(0);
        }
        if self.localcount >= 4 {
            return Ok(0); // At most 4 passes (once type recovery starts)
        }
        self.localcount += 1;
        let space_list: Vec<SpaceId> = env.arch.infer_ptr_spaces().to_vec();
        let all: Vec<VarnodeId> = {
            let bank = &data.graph.ir.vbank;
            bank.loc_iter(bank.begin_loc_space(SpaceId::CONSTANT), bank.end_loc_space(SpaceId::CONSTANT, env.arch.spaces()))
                .collect()
        };
        let mut count = 0;
        for vn in all {
            if !alive(data, vn) {
                continue;
            }
            let v = &data.graph.ir.vbank[vn];
            if !v.is_constant() {
                break; // New varnodes may get inserted between begiter and enditer
            }
            if v.offset() == 0 {
                continue; // Never make constant 0 into spacebase
            }
            let check = v.get_symbol_check();
            if check == crate::decompiler::core::ir::addl_flags::SYMCHECK_COMPLETE {
                continue; // Have we checked this variable before
            }
            if check == crate::decompiler::core::ir::addl_flags::SYMCHECK_INCOMPLETE
                && env.types.get(v.ty()).metatype() != Metatype::Ptr
            {
                continue;
            }
            if v.has_no_descend() {
                continue;
            }
            if v.is_spacebase() {
                continue; // Don't use constant 0 which is already spacebase
            }
            let Some(op) = v.lone_descend() else { continue };
            let Some(rspc) = Self::select_infer_space(data, env, vn, op, &space_list)? else { continue };
            let slot = data.graph.ir.obank[op]
                .get_slot(vn)
                .ok_or_else(|| CoreError::low("Constant is not read by its descendant"))?;
            let opc = data.graph.ir.obank[op].code();
            if opc == OpCode::CpuiIntAdd {
                let other = inp(data, op, 1 - slot)?;
                if data.graph.ir.vbank[other].is_spacebase() {
                    continue; // Make sure other side is not a spacebase already
                }
            } else if opc == OpCode::CpuiPtrsub || opc == OpCode::CpuiPtradd {
                continue;
            }
            let found = Self::is_pointer(data, env, rspc, vn, op, slot)?;
            if let Some((entry, rampoint, full_encoding)) = found {
                let size = data.graph.ir.vbank[vn].size();
                data.spacebase_constant(env, op, slot, entry, &rampoint, full_encoding, size)?;
                if opc == OpCode::CpuiIntAdd && slot == 1 {
                    data.op_swap_input(&env.view(), op, 0, 1);
                }
                count += 1;
            }
        }
        Ok(count)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.localcount = 0;
        Ok(())
    }
}
