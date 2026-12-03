//! Indexed accesses into the stack: discovering the `LOAD`/`STORE` ops that reach the stack
//! through a computed pointer, guarding them, analysing the range they reach with value sets and
//! the `COPY` ops that keep the guarded locations live (`heritage.cc`).

use crate::decompiler::core::address::RangeList;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::range::{ValueSetSolver, WidenerFull, WidenerNone};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::guard::LoadGuard;
use super::Heritage;

/// Node of the depth-first traversal of stack references (`StackNode`).
#[derive(Clone, Copy, Debug)]
struct StackNode {
    /// The varnode being traversed.
    vn: VarnodeId,
    /// The offset relative to the base.
    offset: u64,
    /// What kind of operations the pointer has accumulated.
    traversals: u32,
    /// Index of the next op of `vn.descend()` to follow.
    iter: usize,
}

impl StackNode {
    /// The pointer path passed a non-constant `INT_ADD` index.
    const NONCONSTANT_INDEX: u32 = 1;
    /// The pointer path passed a `MULTIEQUAL`.
    const MULTIEQUAL: u32 = 2;

    fn new(vn: VarnodeId, offset: u64, traversals: u32) -> StackNode {
        StackNode { vn, offset, traversals, iter: 0 }
    }
}

/// The state of the walk of `discoverIndexedStackPointers`.
struct Walk {
    path: Vec<StackNode>,
    marked: Vec<VarnodeId>,
    unknown_stack_storage: bool,
}

impl Walk {
    /// Continue the walk to `out` (the output of the op just followed) if anything reads it;
    /// a result that nothing reads but that is in a spacebase space is *unknown stack storage*.
    fn push(&mut self, fd: &mut Funcdata, spaces: &AddrSpaceManager, out: VarnodeId, offset: u64, traversals: u32) {
        let v = &fd.graph.ir.vbank[out];
        if !v.descend().is_empty() {
            fd.graph.ir.vbank[out].set_mark();
            self.path.push(StackNode::new(out, offset, traversals));
            self.marked.push(out);
        } else if spaces.space(v.space()).space_type() == SpaceType::SpaceBase {
            self.unknown_stack_storage = true;
        }
    }
}

impl Heritage {
    /// Clear the remaining stack placeholder `LOAD`s on every call, just before heritage of the
    /// space whose info is at `info_index` (`clearStackPlaceholders`).
    pub(super) fn clear_stack_placeholders(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        info_index: usize,
    ) -> CoreResult<()> {
        for i in 0..fd.num_calls() {
            let fc = fd.call_specs_at(i);
            fd.abort_spacebase_relative(env, fc)?;
        }
        self.infolist[info_index].has_call_placeholders = false; // Mark that clear has taken place
        Ok(())
    }

    /// Find the last ops that write to specific addresses that flow to specific sites
    /// (`findAddressForces`).
    ///
    /// The sites are given as artificial `COPY` ops. The *last* ops that write to the address,
    /// such that data flows to the site only through artificial `COPY`s and `MULTIEQUAL`s, are
    /// put in `forces`; each has an output that matches the address of a `COPY` sink and needs to
    /// be marked address forced. An op is artificial if all its inputs and its output have the
    /// same storage address. `copy_sinks` is extended with every artificial op encountered, and
    /// every op encountered has its mark set.
    pub(super) fn find_address_forces(fd: &mut Funcdata, copy_sinks: &mut Vec<OpId>, forces: &mut Vec<OpId>) {
        // Mark the sinks
        for &op in copy_sinks.iter() {
            fd.graph.ir.obank[op].set_mark();
        }

        // Mark everything back-reachable from a sink, trimming at non-artificial ops
        let mut pos = 0;
        while pos < copy_sinks.len() {
            let op = copy_sinks[pos];
            let Some(out) = fd.graph.ir.obank[op].output() else {
                pos += 1;
                continue;
            };
            let addr = fd.graph.ir.vbank[out].addr(); // Address being flowed to
            pos += 1;
            let max_in = fd.graph.ir.obank[op].num_input();
            for i in 0..max_in {
                let Some(vn) = fd.graph.ir.obank[op].input(i) else { continue };
                let v = &fd.graph.ir.vbank[vn];
                if !v.is_written() {
                    continue;
                }
                if v.is_addr_force() {
                    continue; // Already marked address forced
                }
                let Some(new_op) = v.def() else { continue };
                if fd.graph.ir.obank[new_op].is_mark() {
                    continue; // Already visited this op
                }
                fd.graph.ir.obank[new_op].set_mark();
                let opc = fd.graph.ir.obank[new_op].code();
                let mut is_artificial = false;
                if opc == OpCode::CpuiCopy || opc == OpCode::CpuiMultiequal {
                    is_artificial = true;
                    for j in 0..fd.graph.ir.obank[new_op].num_input() {
                        let in_vn = fd.graph.ir.obank[new_op].input(j);
                        if in_vn.map(|v| fd.graph.ir.vbank[v].addr()) != Some(addr) {
                            is_artificial = false;
                            break;
                        }
                    }
                } else if opc == OpCode::CpuiIndirect && fd.graph.ir.obank[new_op].is_indirect_store() {
                    // An INDIRECT can be considered artificial if it is caused by a STORE
                    if let Some(in_vn) = fd.graph.ir.obank[new_op].input(0) {
                        if addr == fd.graph.ir.vbank[in_vn].addr() {
                            is_artificial = true;
                        }
                    }
                }
                if is_artificial {
                    copy_sinks.push(new_op);
                } else {
                    forces.push(new_op);
                }
            }
        }
    }

    /// Eliminate a `COPY` sink preserving its data-flow (`propagateCopyAway`): given a `COPY` from
    /// a storage location to itself, the input version of the location is propagated to every op
    /// reading the output, so the output has no descendants, and the `COPY` is eliminated.
    pub(super) fn propagate_copy_away(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
        let mut in_vn = fd.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("COPY has no input"))?;
        while let Some(next_op) = fd.graph.ir.vbank[in_vn].def() {
            // Follow any COPY chain to earliest input
            if fd.graph.ir.obank[next_op].code() != OpCode::CpuiCopy {
                break;
            }
            let Some(next_in) = fd.graph.ir.obank[next_op].input(0) else { break };
            if fd.graph.ir.vbank[next_in].addr() != fd.graph.ir.vbank[in_vn].addr() {
                break;
            }
            in_vn = next_in;
        }
        let out = fd.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("COPY has no output"))?;
        fd.total_replace(env, out, in_vn)?;
        fd.op_destroy(&env.view(), op)
    }

    /// Mark the boundary of artificial ops introduced by load guards (`handleNewLoadCopies`).
    ///
    /// Having just completed renaming, run through all the new `COPY` sinks from load guards and
    /// mark the boundary varnodes: those whose data-flow along all paths traverses only
    /// `COPY`/`INDIRECT`/`MULTIEQUAL` ops and hits a load guard. Dead-code removal can then run
    /// forward from the boundary while the address force on the load guard is preserved.
    pub(super) fn handle_new_load_copies(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        if self.load_copy_ops.is_empty() {
            return Ok(());
        }
        let mut sinks = std::mem::take(&mut self.load_copy_ops);
        let mut forces: Vec<OpId> = Vec::new();
        let copy_sink_size = sinks.len();
        Self::find_address_forces(fd, &mut sinks, &mut forces);

        if !forces.is_empty() {
            let mut load_ranges = RangeList::new();
            for guard in &self.load_guard {
                load_ranges.insert_range(guard.spc, guard.minimum_offset, guard.maximum_offset);
            }
            // Mark everything on the boundary as address forced to prevent dead-code removal
            for &op in &forces {
                if let Some(vn) = fd.graph.ir.obank[op].output() {
                    if load_ranges.in_range(&fd.graph.ir.vbank[vn].addr(), 1) {
                        // If we are within one of the guarded ranges then consider the output address forced
                        fd.graph.ir.vbank[vn].set_addr_force();
                    }
                }
                fd.graph.ir.obank[op].clear_mark();
            }
        }

        // Eliminate or propagate away original COPY sinks
        for &op in &sinks[..copy_sink_size] {
            Self::propagate_copy_away(fd, env, op)?; // Make sure load guard COPYs no longer exist
        }
        // Clear marks on remaining artificial COPYs
        for &op in &sinks[copy_sink_size..] {
            fd.graph.ir.obank[op].clear_mark();
        }
        Ok(())
    }

    /// Make the final determination of what range the new `LoadGuard`s protect
    /// (`analyzeNewLoadGuards`).
    ///
    /// The `LOAD`/`STORE` ops were guarded with an initial record. Now that heritage has
    /// completed, value set analysis of each one reaches a conclusion about the range of stack
    /// values it might alias. All new records are updated, which then informs the handling of the
    /// `LOAD` `COPY`s and possible later heritage passes.
    ///
    /// The guards that were already analysed (those before the unanalysed tail of each list) are
    /// left alone.
    pub(super) fn analyze_new_load_guards(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let unanalysed = |g: &[LoadGuard]| g.last().is_some_and(|g| g.analysis_state == 0);
        if !unanalysed(&self.load_guard) && !unanalysed(&self.store_guard) {
            return Ok(());
        }
        let mut sinks: Vec<VarnodeId> = Vec::new();
        let mut reads: Vec<OpId> = Vec::new();
        let mut collect = |list: &[LoadGuard]| -> CoreResult<usize> {
            let mut start = list.len();
            while start > 0 {
                let guard = &list[start - 1];
                if guard.analysis_state != 0 {
                    break;
                }
                reads.push(guard.op);
                // The LOAD or STORE pointer
                sinks.push(fd.graph.ir.obank[guard.op].input(1).ok_or_else(|| CoreError::low("Guarded op has no pointer"))?);
                start -= 1;
            }
            Ok(start)
        };
        let load_start = collect(&self.load_guard)?;
        let store_start = collect(&self.store_guard)?;
        let stack_spc = env.arch.stack_space();
        let mut stack_reg: Option<VarnodeId> = None;
        if let Some(spc) = stack_spc {
            if env.arch.spaces().space(spc).num_spacebase() > 0 {
                stack_reg = fd.find_spacebase_input(&env.view(), spc)?;
            }
        }
        let mut vs_solver = ValueSetSolver::new();
        vs_solver.establish_value_sets(&fd.graph, &sinks, &reads, stack_reg, false);
        vs_solver.solve(&fd.graph.ir, 10000, &WidenerNone::new());
        let no_read = || CoreError::low("Guard has no value set");
        let mut run_full_analysis = false;
        for guard in self.load_guard[load_start..].iter_mut() {
            let seq = fd.graph.ir.obank[guard.op].seq_num();
            guard.establish_range(vs_solver.value_set_read(&seq).ok_or_else(no_read)?);
            if guard.analysis_state == 0 {
                run_full_analysis = true;
            }
        }
        for guard in self.store_guard[store_start..].iter_mut() {
            let seq = fd.graph.ir.obank[guard.op].seq_num();
            guard.establish_range(vs_solver.value_set_read(&seq).ok_or_else(no_read)?);
            fd.graph.ir.obank[guard.op].set_alias_update(); // Mark that alias information for the STORE has been changed
            if guard.analysis_state == 0 {
                run_full_analysis = true;
            }
        }
        if run_full_analysis {
            vs_solver.solve(&fd.graph.ir, 10000, &WidenerFull::new());
            for guard in self.load_guard[load_start..].iter_mut().chain(self.store_guard[store_start..].iter_mut()) {
                let seq = fd.graph.ir.obank[guard.op].seq_num();
                guard.finalize_range(vs_solver.value_set_read(&seq).ok_or_else(no_read)?);
            }
        }
        Ok(())
    }

    /// Record a guard for an indexed `LOAD` into a stack space (`generateLoadGuard`): the op and
    /// the (likely) range of addresses it might load from. `offset` is the constant base the
    /// pointer was built from.
    fn generate_load_guard(&mut self, fd: &mut Funcdata, env: &FuncEnvMut<'_, '_>, offset: u64, op: OpId, spc: SpaceId) {
        if !fd.graph.ir.obank[op].uses_spacebase_ptr() {
            let highest = env.arch.spaces().space(spc).highest();
            self.load_guard.push(LoadGuard::new(op, spc, highest, offset));
            fd.op_mark_spacebase_ptr(op);
        }
    }

    /// Record a guard for an indexed `STORE` into a stack space (`generateStoreGuard`).
    fn generate_store_guard(&mut self, fd: &mut Funcdata, env: &FuncEnvMut<'_, '_>, offset: u64, op: OpId, spc: SpaceId) {
        if !fd.graph.ir.obank[op].uses_spacebase_ptr() {
            let highest = env.arch.spaces().space(spc).highest();
            self.store_guard.push(LoadGuard::new(op, spc, highest, offset));
            fd.op_mark_spacebase_ptr(op);
        }
    }

    /// Identify any `STORE` ops that use a free pointer from the given address space
    /// (`protectFreeStores`).
    ///
    /// When stack varnodes are heritaged, data-flow around a `STORE` with a free pointer must be
    /// guarded with an `INDIRECT` to be safe. This collects and marks the `STORE`s that trigger
    /// the guard. `true` if there are any new ones.
    fn protect_free_stores(fd: &mut Funcdata, spc: SpaceId, free_stores: &mut Vec<OpId>) -> CoreResult<bool> {
        let stores: Vec<OpId> = fd.ops_by_code(OpCode::CpuiStore).collect();
        let mut has_new = false;
        for op in stores {
            if fd.graph.ir.obank[op].is_dead() {
                continue;
            }
            let mut vn = fd.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("STORE has no pointer"))?;
            while let Some(def_op) = fd.graph.ir.vbank[vn].def() {
                let d = &fd.graph.ir.obank[def_op];
                let next = match d.code() {
                    OpCode::CpuiCopy => d.input(0),
                    OpCode::CpuiIntAdd if d.input(1).is_some_and(|c| fd.graph.ir.vbank[c].is_constant()) => d.input(0),
                    _ => None,
                };
                match next {
                    Some(n) => vn = n,
                    None => break,
                }
            }
            if fd.graph.ir.vbank[vn].is_free() && fd.graph.ir.vbank[vn].space() == spc {
                fd.op_mark_spacebase_ptr(op); // Mark op as spacebase STORE, even though we're not sure
                free_stores.push(op);
                has_new = true;
            }
        }
        Ok(has_new)
    }

    /// Trace the input stack pointer to any indexed loads and stores
    /// (`discoverIndexedStackPointers`).
    ///
    /// Looks for expressions of the form `val = *(SP(i) + vn + #c)`: the base stack pointer with
    /// an optional constant added to it and a non-constant index, then a value loaded from the
    /// resulting address. The `LOAD`s and `STORE`s are added to the guard lists. If
    /// `check_free_stores` the routine also looks for `STORE`s whose data-flow path is not complete
    /// yet and returns `true` if there are any, with `free_stores` listing those that might use a
    /// pointer to the stack.
    pub(super) fn discover_indexed_stack_pointers(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        free_stores: &mut Vec<OpId>,
        check_free_stores: bool,
    ) -> CoreResult<bool> {
        // We need to be careful of exponential ladders, so we mark varnodes independently of the
        // depth first path we are traversing.
        let mut walk = Walk { path: Vec::new(), marked: Vec::new(), unknown_stack_storage: false };
        let num_spacebase = env.arch.spaces().space(spc).num_spacebase();
        for i in 0..num_spacebase {
            let stack_pointer = *env.arch.spaces().space(spc).spacebase(i)?;
            let Some(sp_input) = fd.find_varnode_input(stack_pointer.size as i32, &stack_pointer.addr()) else {
                continue;
            };
            walk.path.push(StackNode::new(sp_input, 0, 0));
            while let Some(cur) = walk.path.last_mut() {
                let cur_node = *cur;
                let descend = fd.graph.ir.vbank[cur_node.vn].descend();
                if cur_node.iter >= descend.len() {
                    walk.path.pop();
                    continue;
                }
                let op = descend[cur_node.iter];
                cur.iter += 1;
                let out_vn = fd.graph.ir.obank[op].output();
                if out_vn.is_some_and(|o| fd.graph.ir.vbank[o].is_mark()) {
                    continue; // Don't revisit varnodes
                }
                let spaces = env.arch.spaces();
                let out = || out_vn.ok_or_else(|| CoreError::low("Op has no output"));
                match fd.graph.ir.obank[op].code() {
                    OpCode::CpuiIntAdd => {
                        let slot = fd.graph.ir.obank[op].get_slot(cur_node.vn).unwrap_or(0);
                        let other = fd.graph.ir.obank[op]
                            .input(1 - slot)
                            .ok_or_else(|| CoreError::low("INT_ADD has an empty input"))?;
                        if fd.graph.ir.vbank[other].is_constant() {
                            let new_offset = spaces
                                .space(spc)
                                .wrap_offset(cur_node.offset.wrapping_add(fd.graph.ir.vbank[other].offset()));
                            walk.push(fd, spaces, out()?, new_offset, cur_node.traversals);
                        } else {
                            walk.push(fd, spaces, out()?, cur_node.offset, cur_node.traversals | StackNode::NONCONSTANT_INDEX);
                        }
                    }
                    OpCode::CpuiSegmentop if fd.graph.ir.obank[op].input(2) != Some(cur_node.vn) => {
                        // Check that stackpointer comes in as inner pointer
                    }
                    OpCode::CpuiSegmentop | OpCode::CpuiIndirect | OpCode::CpuiCopy => {
                        // Treat output of a SEGMENTOP as having the same offset
                        walk.push(fd, spaces, out()?, cur_node.offset, cur_node.traversals);
                    }
                    OpCode::CpuiMultiequal => {
                        walk.push(fd, spaces, out()?, cur_node.offset, cur_node.traversals | StackNode::MULTIEQUAL);
                    }
                    OpCode::CpuiLoad => {
                        // Note that if ANY path has one of the traversals (non-constant ADD or
                        // MULTIEQUAL), then THIS path must have one of the traversals, because the
                        // only other acceptable path elements (INDIRECT/COPY/constant ADD) have
                        // only one path through.
                        if cur_node.traversals != 0 {
                            self.generate_load_guard(fd, env, cur_node.offset, op, spc);
                        }
                    }
                    OpCode::CpuiStore => {
                        if fd.graph.ir.obank[op].input(1) == Some(cur_node.vn) {
                            // Make sure the STORE pointer comes from our path
                            if cur_node.traversals != 0 {
                                self.generate_store_guard(fd, env, cur_node.offset, op, spc);
                            } else {
                                // If there were no traversals (of non-constant ADD or MULTIEQUAL)
                                // then the pointer is equal to the stackpointer plus a constant
                                // (through an indirect is possible). This will likely get resolved
                                // in the next heritage pass, but we leave the spacebaseptr mark on,
                                // so the indirects don't get removed
                                fd.op_mark_spacebase_ptr(op);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for &vn in &walk.marked {
            fd.graph.ir.vbank[vn].clear_mark();
        }
        if walk.unknown_stack_storage && check_free_stores {
            return Self::protect_free_stores(fd, spc, free_stores);
        }
        Ok(false)
    }

    /// Revisit `STORE`s with free pointers now that a heritage pass has completed
    /// (`reprocessFreeStores`).
    ///
    /// The `STORE` guard records are regenerated and cross-referenced with the `STORE`s that were
    /// originally free to see if they needed a guard. If not, the `STORE` is unmarked and the
    /// `INDIRECT`s it caused are removed.
    pub(super) fn reprocess_free_stores(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        spc: SpaceId,
        free_stores: &mut Vec<OpId>,
    ) -> CoreResult<()> {
        for &op in free_stores.iter() {
            fd.op_clear_spacebase_ptr(op);
        }

        self.discover_indexed_stack_pointers(fd, env, spc, free_stores, false)?;

        for &op in free_stores.iter() {
            // If the STORE now is marked as using a spacebase ptr, then it was appropriately
            // marked to begin with, and we don't need to clean anything up
            if fd.graph.ir.obank[op].uses_spacebase_ptr() {
                continue;
            }

            // If not the STORE may have triggered INDIRECTs that are unnecessary
            let mut ind_op = fd.graph.ir.obank.previous_op(op);
            while let Some(ind) = ind_op {
                if fd.graph.ir.obank[ind].code() != OpCode::CpuiIndirect {
                    break;
                }
                let Some(iop_vn) = fd.graph.ir.obank[ind].input(1) else { break };
                let iop = &fd.graph.ir.vbank[iop_vn];
                if env.arch.spaces().space(iop.space()).space_type() != SpaceType::Iop {
                    break;
                }
                if op != op_from_iop_offset(iop.offset()) {
                    break;
                }
                let next_op = fd.graph.ir.obank.previous_op(ind);
                let (out, in0) = (fd.graph.ir.obank[ind].output(), fd.graph.ir.obank[ind].input(0));
                if let (Some(out), Some(in0)) = (out, in0) {
                    if fd.graph.ir.vbank[out].space() == spc {
                        fd.total_replace(env, out, in0)?;
                        fd.op_destroy(&env.view(), ind)?; // Get rid of the INDIRECT
                    }
                }
                ind_op = next_op;
            }
        }
        Ok(())
    }
}
