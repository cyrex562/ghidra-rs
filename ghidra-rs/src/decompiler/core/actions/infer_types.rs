//! `ActionInferTypes` (`coreaction.cc`): propagate data-types through the data-flow graph.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{resolve_in_flow, OpId, VarnodeId};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::typeop::TypeOpTable;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;
use super::TypeOpCache;

/// The number of propagation passes after which the algorithm gives up ("arrived at empirically").
const MAX_PASSES: i32 = 7;

fn temp_of(d: &Funcdata, vn: VarnodeId) -> CoreResult<TypeId> {
    d.graph.ir.vbank[vn].temp_type().ok_or_else(|| CoreError::low("Varnode has no temporary data-type"))
}

fn input(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op is missing an input"))
}

/// Does the varnode take part in type propagation? Annotations and varnodes that are neither
/// written nor read do not.
fn participates(d: &Funcdata, vn: VarnodeId) -> bool {
    let v = &d.graph.ir.vbank[vn];
    !(v.is_annotation() || (!v.is_written() && v.has_no_descend()))
}

/// The position of the traversal of the edges around a varnode (`PropagationState`): first through
/// all the ops that read the varnode, then through the op that defines it. At the high level this
/// iterates over those ops; at the low level, over the output and then the inputs of the current op.
struct PropagationState {
    vn: VarnodeId,
    /// The reading ops, in order.
    descend: Vec<OpId>,
    /// The index of the next reading op.
    next: usize,
    /// The current op, `None` when the traversal is finished.
    op: Option<OpId>,
    /// The slot of the current op that is the edge's input varnode.
    inslot: i32,
    /// The slot of the current op that is the edge's output varnode (-1 for the op's output).
    slot: i32,
}

impl PropagationState {
    fn new(d: &Funcdata, vn: VarnodeId) -> Self {
        let descend: Vec<OpId> = d.graph.ir.vbank[vn].descend().to_vec();
        let mut st = PropagationState { vn, descend, next: 0, op: None, inslot: -1, slot: 0 };
        if let Some(&op) = st.descend.first() {
            st.next = 1;
            st.enter(d, op);
        } else {
            st.op = d.graph.ir.vbank[vn].def();
            st.inslot = -1;
            st.slot = 0;
        }
        st
    }

    /// Begin the traversal of a reading op.
    fn enter(&mut self, d: &Funcdata, op: OpId) {
        self.op = Some(op);
        self.slot = if d.graph.ir.obank[op].output().is_some() { -1 } else { 0 };
        self.inslot = d.graph.ir.obank[op].get_slot(self.vn).map_or(-1, |s| s as i32);
    }

    /// Move to the next edge.
    fn step(&mut self, d: &Funcdata) {
        self.slot += 1;
        if let Some(op) = self.op {
            if (self.slot as usize) < d.graph.ir.obank[op].num_input() {
                return;
            }
        }
        if self.next < self.descend.len() {
            let op = self.descend[self.next];
            self.next += 1;
            self.enter(d, op);
            return;
        }
        self.op = if self.inslot == -1 { None } else { d.graph.ir.vbank[self.vn].def() };
        self.inslot = -1;
        self.slot = 0;
    }

    /// Is there an edge left to try?
    fn valid(&self) -> bool {
        self.op.is_some()
    }
}

/// Propagate data-types through the function (`ActionInferTypes`).
#[derive(Default)]
pub struct ActionInferTypes {
    /// Number of passes performed for this function.
    localcount: i32,
    ops: TypeOpCache,
}

impl ActionInferTypes {
    /// The minimal data-type of a varnode as seen from the ops that read and write it
    /// (`Varnode::getLocalType`), and whether propagation must stop upward.
    fn local_type(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        vn: VarnodeId,
    ) -> CoreResult<(TypeId, bool)> {
        let v = &d.graph.ir.vbank[vn];
        if v.is_type_lock() {
            return Ok((v.ty(), false)); // Our type is locked, don't change
        }
        let def = v.def();
        let readers: Vec<OpId> = v.descend().to_vec();
        let mut ct: Option<TypeId> = None;
        let mut cx = d.op_context(env);
        if let Some(def) = def {
            ct = Some(ops.output_type_local(&mut cx, def)?);
            if cx.fd.graph.ir.obank[def].stops_type_propagation() {
                return Ok((ct.ok_or_else(|| CoreError::low("NULL local type"))?, true));
            }
        }
        for op in readers {
            let slot = cx.fd.graph.ir.obank[op].get_slot(vn).ok_or_else(|| CoreError::low("Reader without a slot"))?;
            let newct = ops.input_type_local(&mut cx, op, slot)?;
            ct = match ct {
                None => Some(newct),
                Some(c) if cx.env.types.type_order(newct, c) < 0 => Some(newct),
                other => other,
            };
        }
        Ok((ct.ok_or_else(|| CoreError::low("NULL local type"))?, false))
    }

    /// Collect *local* data-type information on each varnode, inferred from the ops that read
    /// and write it (`buildLocaltypes`).
    fn build_localtypes(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ops: &TypeOpTable) -> CoreResult<()> {
        let all: Vec<VarnodeId> = d.graph.ir.vbank.iter_loc().collect();
        for vn in all {
            if !participates(d, vn) {
                continue;
            }
            let mut needs_block = false;
            let mut ct: Option<TypeId> = None;
            let v = &d.graph.ir.vbank[vn];
            let entry = v.symbol_entry();
            let mut resolved = false;
            if let Some(entry) = entry {
                let sym = env.db.entry(entry).symbol();
                if !v.is_type_lock() && env.db.symbol(sym).is_type_locked() {
                    let e = env.db.entry(entry);
                    let mut cur_off = e.offset();
                    if !e.is_dynamic() {
                        cur_off = cur_off.wrapping_add(v.addr().offset.wrapping_sub(e.addr().offset) as i32);
                    }
                    let symtype = env.db.symbol(sym).type_id();
                    let size = v.size();
                    let piece = env.types.get_exact_piece(symtype, cur_off, size)?;
                    match piece {
                        Some(p) if env.types.get(p).metatype() != Metatype::Unknown => {
                            ct = Some(p);
                            resolved = true;
                        }
                        // If we can't resolve, or resolve to UNKNOWN, let the data-type float,
                        // even though the parent symbol is type-locked
                        _ => {}
                    }
                }
            }
            if !resolved {
                let (t, nb) = Self::local_type(d, env, ops, vn)?;
                ct = Some(t);
                needs_block = nb;
            }
            let vnm = &mut d.graph.ir.vbank[vn];
            if needs_block {
                vnm.set_stop_up_propagation();
            }
            vnm.set_temp_type(ct);
        }
        Ok(())
    }

    /// Copy the temporary data-type of each varnode to the permanent field, taking previous
    /// locks into account. Returns `true` if any varnode's data-type changed (`writeBack`).
    fn write_back(d: &mut Funcdata) -> CoreResult<bool> {
        let mut change = false;
        let all: Vec<VarnodeId> = d.graph.ir.vbank.iter_loc().collect();
        for vn in all {
            if !participates(d, vn) {
                continue;
            }
            let ct = temp_of(d, vn)?;
            if d.highs.set_varnode_type(&mut d.graph.ir.vbank, vn, ct) {
                change = true;
            }
        }
        Ok(change)
    }

    /// Attempt to propagate a data-type across a single op edge: given an input varnode and an
    /// output varnode defining a directed edge through an op, determine if and how the input
    /// data-type propagates to the output, and update the output's temporary data-type. A slot of
    /// -1 indicates the op's output, a non-negative value an input of the op
    /// (`propagateTypeEdge`). Returns `true` if the data-type propagates.
    fn propagate_type_edge(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        op: OpId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<bool> {
        if inslot == outslot {
            return Ok(false); // don't backtrack
        }
        let invn = if inslot == -1 {
            d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Edge from a missing output"))?
        } else {
            input(d, op, inslot as usize)?
        };
        let mut alttype = temp_of(d, invn)?;
        if env.types.get(alttype).needs_resolution() {
            // Always give incoming data-type a chance to resolve, even if it would not otherwise propagate
            let mut cx = d.op_context(env);
            let res_type = resolve_in_flow(&mut cx, alttype, op, inslot)?;
            if !cx.fd.graph.ir.obank[op].is_marker() {
                alttype = res_type;
            }
        }
        let outvn = if outslot < 0 {
            d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Edge to a missing output"))?
        } else {
            let o = input(d, op, outslot as usize)?;
            if d.graph.ir.vbank[o].is_annotation() {
                return Ok(false);
            }
            o
        };
        let ov = &d.graph.ir.vbank[outvn];
        if ov.is_type_lock() {
            return Ok(false); // Can't propagate through typelock
        }
        if ov.stops_up_propagation() && outslot >= 0 {
            return Ok(false); // Propagation is blocked
        }
        if env.types.get(alttype).metatype() == Metatype::Bool && ov.nz_mask() > 1 {
            // Only propagate boolean, if we know the output can only take boolean values
            return Ok(false);
        }
        let newtype = {
            let mut cx = d.op_context(env);
            ops.of(&cx, op)?.propagate_type(&mut cx, alttype, op, invn, outvn, inslot, outslot)?
        };
        let Some(newtype) = newtype else { return Ok(false) };
        let outtemp = temp_of(d, outvn)?;
        if env.types.type_order(newtype, outtemp) < 0 {
            let ov = &mut d.graph.ir.vbank[outvn];
            ov.set_temp_type(Some(newtype));
            return Ok(!ov.is_mark());
        }
        Ok(false)
    }

    /// Propagate a data-type starting from one varnode across the function: push it through all
    /// possible propagating edges, transforming it through ops as necessary, visiting each varnode
    /// at most once. Propagation is trimmed along a path if the pushed data-type is not more
    /// specific than the current one under the data-type ordering (`propagateOneType`).
    fn propagate_one_type(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        vn: VarnodeId,
    ) -> CoreResult<()> {
        let mut state: Vec<PropagationState> = vec![PropagationState::new(d, vn)];
        d.graph.ir.vbank[vn].set_mark();
        while let Some(ptr) = state.last() {
            if !ptr.valid() {
                // If we are out of edges to traverse
                let v = ptr.vn;
                d.graph.ir.vbank[v].clear_mark();
                state.pop();
                continue;
            }
            let (op, inslot, slot) = (ptr.op.ok_or_else(|| CoreError::low("Edge without an op"))?, ptr.inslot, ptr.slot);
            if slot >= 0 && (slot as usize) >= d.graph.ir.obank[op].num_input() {
                if let Some(p) = state.last_mut() {
                    p.step(d);
                }
                continue; // An op with no input at the slot has no edge to follow
            }
            if Self::propagate_type_edge(d, env, ops, op, inslot, slot)? {
                let next = if slot == -1 {
                    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Edge to a missing output"))?
                } else {
                    input(d, op, slot as usize)?
                };
                if let Some(p) = state.last_mut() {
                    p.step(d); // Make sure to step before push
                }
                state.push(PropagationState::new(d, next));
                d.graph.ir.vbank[next].set_mark();
            } else if let Some(p) = state.last_mut() {
                p.step(d);
            }
        }
        Ok(())
    }

    /// Try to propagate a pointer data-type to known aliases: given a varnode that is a likely
    /// pointer and an address that is a known alias of the pointer, attempt to propagate the
    /// varnode's data-type to varnodes at that address (`propagateRef`).
    fn propagate_ref(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        vn: VarnodeId,
        addr: Address,
    ) -> CoreResult<()> {
        let ptr = temp_of(d, vn)?;
        let Some(ptrto) = env.types.get(ptr).as_pointer().map(|p| p.ptrto) else { return Ok(()) };
        let meta = env.types.get(ptrto).metatype();
        if meta == Metatype::Spacebase || meta == Metatype::Unknown {
            return Ok(()); // Don't bother propagating this
        }
        let ct = ptrto;
        let ct_size = env.types.get(ct).size();
        let off = addr.offset;
        let spaces = env.arch.spaces();
        let endaddr = addr.add(spaces, i64::from(ct_size));
        let vbank = &d.graph.ir.vbank;
        let to = if endaddr.offset < off {
            // If the address wrapped, go to the end of the space
            vbank.end_loc_space(addr.space, spaces)
        } else {
            vbank.end_loc_addr(&endaddr, spaces)
        };
        let candidates: Vec<VarnodeId> = vbank.loc_iter(vbank.begin_loc_addr(&addr), to).collect();
        let (mut lastoff, mut lastsize, mut lastct) = (0u64, ct_size, Some(ct));
        for curvn in candidates {
            if !participates(d, curvn) {
                continue;
            }
            let v = &d.graph.ir.vbank[curvn];
            if v.is_type_lock() || v.symbol_entry().is_some() {
                continue;
            }
            let curoff = v.offset().wrapping_sub(off);
            let cursize = v.size();
            if curoff.wrapping_add(cursize as u64) > ct_size as u64 {
                continue;
            }
            if cursize != lastsize || curoff != lastoff {
                lastoff = curoff;
                lastsize = cursize;
                lastct = env.types.get_exact_piece(ct, curoff as i32, cursize)?;
            }
            let Some(lct) = lastct else { continue };
            // Try to propagate the reference type into a varnode that is pointed to by that reference
            let cur_temp = temp_of(d, curvn)?;
            if env.types.type_order(lct, cur_temp) < 0 {
                d.graph.ir.vbank[curvn].set_temp_type(Some(lct));
                Self::propagate_one_type(d, env, ops, curvn)?; // Try to propagate the new type as far as possible
            }
        }
        Ok(())
    }

    /// Search for pointers off of a specific spacebase register and propagate their data-type to
    /// known aliases: look for `ADD` operations off of the register that produce output varnodes
    /// with a known data-type, calculate the offset into the corresponding address space, and
    /// try to propagate the data-type to other varnodes at that offset (`propagateSpacebaseRef`).
    fn propagate_spacebase_ref(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ops: &TypeOpTable,
        spcvn: VarnodeId,
    ) -> CoreResult<()> {
        // This is an absolute property of the varnode, so not the temporary type
        let spctype = d.graph.ir.vbank[spcvn].ty();
        let Some(ptrto) = env.types.get(spctype).as_pointer().map(|p| p.ptrto) else { return Ok(()) };
        let Some(sb) = env.types.get(ptrto).as_spacebase().cloned() else { return Ok(()) };
        let readers: Vec<OpId> = d.graph.ir.vbank[spcvn].descend().to_vec();
        for op in readers {
            let opc = d.graph.ir.obank[op].code();
            let pc = d.graph.ir.obank[op].addr();
            let out = d.graph.ir.obank[op].output();
            let mut target: Option<(u64, i32)> = None; // (offset, size) of the resolved constant
            match opc {
                OpCode::CpuiCopy => {
                    let vn = input(d, op, 0)?;
                    target = Some((0, d.graph.ir.vbank[vn].size()));
                }
                OpCode::CpuiIntAdd | OpCode::CpuiPtrsub => {
                    let vn = input(d, op, 1)?;
                    let v = &d.graph.ir.vbank[vn];
                    if v.is_constant() {
                        target = Some((v.offset(), v.size()));
                    }
                }
                OpCode::CpuiPtradd => {
                    let vn = input(d, op, 1)?;
                    let v = &d.graph.ir.vbank[vn];
                    if v.is_constant() {
                        let mult = d.graph.ir.vbank[input(d, op, 2)?].offset();
                        target = Some((v.offset().wrapping_mul(mult), v.size()));
                    }
                }
                _ => {}
            }
            let (Some((off, size)), Some(out)) = (target, out) else { continue };
            // Currently a constant off of a global spacebase must be a full pointer encoding
            let sz = if sb.localframe.is_invalid() { -1 } else { size };
            let addr = env.arch.resolve_constant(sb.space, off, sz, &pc)?.address;
            Self::propagate_ref(d, env, ops, out, addr)?;
        }
        Ok(())
    }

    /// The `RETURN` op with the most specialized data-type, which is not dead and not a special
    /// halt (`canonicalReturnOp`).
    fn canonical_return_op(d: &Funcdata, env: &FuncEnvMut<'_, '_>) -> CoreResult<Option<OpId>> {
        let mut res: Option<OpId> = None;
        let mut bestdt: Option<TypeId> = None;
        for retop in d.ops_by_code(OpCode::CpuiReturn) {
            let o = &d.graph.ir.obank[retop];
            if o.is_dead() || o.halt_type() != 0 {
                continue;
            }
            if o.num_input() > 1 {
                let ct = temp_of(d, input(d, retop, 1)?)?;
                match bestdt {
                    None => {
                        res = Some(retop);
                        bestdt = Some(ct);
                    }
                    Some(best) if env.types.type_order(ct, best) < 0 => {
                        res = Some(retop);
                        bestdt = Some(ct);
                    }
                    _ => {}
                }
            }
        }
        Ok(res)
    }

    /// Give data-types a chance to propagate between `RETURN` ops: a function returns a single
    /// data-type, so types effectively propagate between the inputs of its `RETURN`s
    /// (`propagateAcrossReturns`).
    fn propagate_across_returns(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ops: &TypeOpTable) -> CoreResult<()> {
        if d.func_proto().is_output_locked(&env.view()) {
            return Ok(());
        }
        let Some(op) = Self::canonical_return_op(d, env)? else { return Ok(()) };
        let base_vn = input(d, op, 1)?;
        let ct = temp_of(d, base_vn)?;
        let base_size = d.graph.ir.vbank[base_vn].size();
        let is_bool = env.types.get(ct).metatype() == Metatype::Bool;
        let returns: Vec<OpId> = d.ops_by_code(OpCode::CpuiReturn).collect();
        for retop in returns {
            if retop == op {
                continue;
            }
            let o = &d.graph.ir.obank[retop];
            if o.is_dead() || o.halt_type() != 0 {
                continue;
            }
            if o.num_input() > 1 {
                let vn = input(d, retop, 1)?;
                let v = &d.graph.ir.vbank[vn];
                if v.size() != base_size {
                    continue;
                }
                if is_bool && v.nz_mask() > 1 {
                    continue; // Don't propagate bool if value is not necessarily 0 or 1
                }
                if v.temp_type() == Some(ct) {
                    continue; // Already propagated
                }
                d.graph.ir.vbank[vn].set_temp_type(Some(ct));
                Self::propagate_one_type(d, env, ops, vn)?;
            }
        }
        Ok(())
    }
}

impl ActionLeaf for ActionInferTypes {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        // Make sure spacebase is accurate or bases could get typed and then ptrarithed
        if !data.has_type_recovery_started() {
            return Ok(0);
        }
        if self.localcount >= MAX_PASSES {
            if self.localcount == MAX_PASSES {
                data.warning_header("Type propagation algorithm not settling");
                data.set_type_recovery_exceeded();
                self.localcount += 1;
            }
            return Ok(0);
        }
        let ops = self.ops.get(env);
        data.apply_type_recommendations(env)?;
        Self::build_localtypes(data, env, &ops)?; // Set up initial types (based on local info)
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        for vn in all {
            if !participates(data, vn) {
                continue;
            }
            Self::propagate_one_type(data, env, &ops, vn)?;
        }
        Self::propagate_across_returns(data, env, &ops)?;
        let scope = data.local_scope_id()?;
        let spcid = env
            .db
            .local_scope(scope)
            .ok_or_else(|| CoreError::low("Scope is not a local scope"))?
            .space();
        if let Some(spcvn) = data.find_spacebase_input(&env.view(), spcid)? {
            Self::propagate_spacebase_ref(data, env, &ops, spcvn)?;
        }
        if Self::write_back(data)? {
            // Do not consider this a data-flow change
            self.localcount += 1;
        }
        Ok(0)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.localcount = 0;
        Ok(())
    }
}
