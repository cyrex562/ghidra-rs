//! Cleaning up after the merges: the `COPY` ops that trimming inserted, the `COPY`, `PIECE` and
//! `SUBPIECE` ops that no longer need printing, shadows, and the groups of `CONCAT` trees
//! (`merge.cc`).

use std::cmp::Ordering;
use std::collections::HashSet;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::union_resolve::UnionContext;
use crate::decompiler::core::ir::varnode_graph::copy_shadow;
use crate::decompiler::core::ir::{varnode_flags as vf, Cover, HighId, OpId, PieceNode, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{cover_of, Merge};

/// Bring the covers of the members of `h` (and of the variables of its group) up to date so
/// that [`cover_of`] can be read.
fn refresh(fd: &mut Funcdata, h: HighId) {
    let (highs, vbank, ctx) = parts!(fd);
    highs.sync_cover_dirty(h, vbank);
    for x in highs.group_highs(h) {
        for &vn in highs[x].instances() {
            vbank.update_cover(vn, &ctx);
        }
    }
}

fn input_of(fd: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    fd.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op has an empty input slot"))
}

fn output_of(fd: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    fd.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))
}

impl Merge {
    /// Find the instances of a variable that are copied from outside it (`findSingleCopy`): the
    /// members defined by a `COPY` from a varnode that is not part of the same variable.
    pub fn find_single_copy(fd: &Funcdata, high: HighId) -> Vec<VarnodeId> {
        let mut singlelist = Vec::new();
        for &vn in fd.highs[high].instances() {
            let v = &fd.graph.ir.vbank[vn];
            if !v.is_written() {
                continue;
            }
            let Some(op) = v.def() else { continue };
            let o = &fd.graph.ir.obank[op];
            if o.code() != OpCode::CpuiCopy {
                continue; // vn must be defined by copy
            }
            let from_same = o.input(0).and_then(|i| fd.graph.ir.vbank[i].high()) == Some(high);
            if from_same {
                continue; // From something NOT in same high
            }
            singlelist.push(vn);
        }
        singlelist
    }

    /// Hide the *shadow* varnodes related to a variable by consolidating chains of `COPY`s
    /// (`hideShadows`).
    ///
    /// If two varnodes are copied from a common ancestor they always contain the same value and
    /// can be considered shadows of one variable. If the paths from the ancestor to the two are
    /// not properly nested, the two still look like distinct variables. This searches for the
    /// situation, relative to one variable, and alters the data-flow so that copying from the
    /// ancestor to the first varnode to the second becomes a single path. Both varnodes then
    /// become instances of the same variable. Returns `true` if the data-flow changed.
    ///
    /// # Errors
    /// An op input cannot be changed.
    pub fn hide_shadows(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, high: HighId) -> CoreResult<bool> {
        let mut res = false;
        let mut singlelist: Vec<Option<VarnodeId>> =
            Self::find_single_copy(fd, high).into_iter().map(Some).collect(); // Find all things copied into this high
        if singlelist.len() <= 1 {
            return Ok(false);
        }
        for i in 0..singlelist.len() - 1 {
            let Some(vn1) = singlelist[i] else { continue };
            for j in i + 1..singlelist.len() {
                let Some(vn2) = singlelist[j] else { continue };
                let shadows = {
                    let ctx = fd.graph.view();
                    copy_shadow(&fd.graph.ir.vbank, &ctx, vn1, vn2)
                };
                if !shadows {
                    continue;
                }
                refresh(fd, high);
                let (one_in_two, two_in_one) = {
                    let ctx = fd.graph.view();
                    let vbank = &fd.graph.ir.vbank;
                    (
                        cover_of(vbank, vn2).contain_varnode_def(vn1, vbank, &ctx) == 1,
                        cover_of(vbank, vn1).contain_varnode_def(vn2, vbank, &ctx) == 1,
                    )
                };
                if one_in_two {
                    let def = fd.graph.ir.vbank[vn1].def().ok_or_else(|| CoreError::low("Varnode has no defining op"))?;
                    fd.op_set_input(env, def, vn2, 0)?;
                    res = true;
                    break;
                } else if two_in_one {
                    let def = fd.graph.ir.vbank[vn2].def().ok_or_else(|| CoreError::low("Varnode has no defining op"))?;
                    fd.op_set_input(env, def, vn1, 0)?;
                    singlelist[j] = None;
                    res = true;
                }
            }
        }
        Ok(res)
    }

    /// Is the second of two `COPY`s into a variable redundant (`checkCopyPair`)?
    ///
    /// Both assign to the same variable. The second is redundant if there is no other assignment
    /// to the variable between the first and the second. The first must come from a block with a
    /// smaller or equal index than the second; if they are equal, the first must come first.
    pub fn check_copy_pair(fd: &mut Funcdata, high: HighId, dom_op: OpId, sub_op: OpId) -> CoreResult<bool> {
        let (dom_block, sub_block) = (
            fd.graph.ir.obank[dom_op].parent().ok_or_else(|| CoreError::low("COPY is not in a block"))?,
            fd.graph.ir.obank[sub_op].parent().ok_or_else(|| CoreError::low("COPY is not in a block"))?,
        );
        if !fd.graph.blocks.dominates(dom_block, sub_block) {
            return Ok(false);
        }
        let in_vn = input_of(fd, dom_op, 0)?;
        let dom_out = output_of(fd, dom_op)?;
        let sub_in = input_of(fd, sub_op, 0)?;
        let ctx = fd.graph.view();
        let vbank = &fd.graph.ir.vbank;
        let mut range = Cover::new();
        range.add_def_point(dom_out, vbank, &ctx);
        range.add_ref_point(sub_op, sub_in, &ctx);
        // Look for high varnodes in the range
        for &vn in fd.highs[high].instances() {
            if !vbank[vn].is_written() {
                continue;
            }
            let Some(op) = vbank[vn].def() else { continue };
            if fd.graph.ir.obank[op].code() == OpCode::CpuiCopy {
                // If the write is not a COPY
                if fd.graph.ir.obank[op].input(0) == Some(in_vn) {
                    continue; // from the same varnode as dom_op and sub_op
                }
            }
            if range.contain(op, 1, &ctx) {
                // and if write is contained in range between dom_op and sub_op
                return Ok(false); // it is intervening and sub_op is not redundant
            }
        }
        Ok(true)
    }

    /// Try to replace a set of `COPY`s from the same varnode with a single dominant `COPY`
    /// (`buildDominantCopy`).
    ///
    /// All the `COPY` outputs are instances of the same variable (not the same varnode). Either an
    /// existing `COPY` dominates all the others, or a new dominating `COPY` is made. The reads of
    /// the other `COPY` outputs are replaced by reads of the dominating one if that causes no
    /// intersection in the variable's cover, so the replacement can fail or partly succeed. Only
    /// `COPY`s with a temporary output are replaced. The cover of the variable may be extended by
    /// the new output. `copy[pos..pos+size]` are the `COPY`s from the one source.
    ///
    /// # Errors
    /// An op cannot be created, inserted or destroyed.
    pub fn build_dominant_copy(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        high: HighId,
        copy: &[OpId],
        pos: usize,
        size: usize,
    ) -> CoreResult<()> {
        let mut block_set = Vec::with_capacity(size);
        for &op in &copy[pos..pos + size] {
            block_set.push(fd.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("COPY is not in a block"))?);
        }
        let dom_bl = fd.graph.blocks.find_common_block_of(&block_set);
        let mut dom_copy = copy[pos];
        let root_vn = input_of(fd, dom_copy, 0)?;
        let mut dom_vn = output_of(fd, dom_copy)?;
        let dom_copy_is_new;
        if fd.graph.ir.obank[dom_copy].parent() == Some(dom_bl) {
            dom_copy_is_new = false;
        } else {
            dom_copy_is_new = true;
            let old_copy = dom_copy;
            let stop = fd.graph.blocks.get_stop(dom_bl);
            dom_copy = fd.new_op(1, stop);
            fd.op_set_opcode(dom_copy, OpCode::CpuiCopy);
            let mut ct = fd.graph.ir.vbank[root_vn].ty();
            if env.types.get(ct).needs_resolution() {
                let mut cx = fd.op_context(env);
                let field_num = cx.get_union_field(ct, old_copy, 0).map_or(-1, |r| r.field_num());
                cx.force_facing_type(ct, field_num, dom_copy, 0)?;
                cx.force_facing_type(ct, field_num, dom_copy, -1)?;
                if cx.env.types.get(ct).metatype() == Metatype::PartialUnion {
                    ct = cx.read_facing(root_vn, old_copy)?;
                }
            }
            let sz = fd.graph.ir.vbank[root_vn].size();
            dom_vn = fd.new_unique(env, sz, Some(ct))?;
            dom_vn = fd.op_set_output(env, dom_copy, dom_vn)?;
            fd.op_set_input(env, dom_copy, root_vn, 0)?;
            fd.op_insert_end(dom_copy, dom_bl)?;
        }
        // Cover created by removing all the COPYs from root_vn
        refresh(fd, high);
        let mut b_cover = Cover::new();
        {
            let ctx = fd.graph.view();
            let vbank = &fd.graph.ir.vbank;
            for &vn in fd.highs[high].instances() {
                if vbank[vn].is_written() {
                    if let Some(op) = vbank[vn].def() {
                        if fd.graph.ir.obank[op].code() == OpCode::CpuiCopy {
                            if let Some(src) = fd.graph.ir.obank[op].input(0) {
                                if copy_shadow(vbank, &ctx, src, root_vn) {
                                    continue;
                                }
                            }
                        }
                    }
                }
                b_cover.merge(cover_of(vbank, vn), &ctx);
            }
        }

        let mut count = size as i32;
        for i in 0..size {
            let op = copy[pos + i];
            if op == dom_copy {
                continue; // No intersections from dom_vn already proven
            }
            let out_vn = output_of(fd, op)?;
            let intersects = {
                let ctx = fd.graph.view();
                let vbank = &fd.graph.ir.vbank;
                let mut a_cover = Cover::new();
                a_cover.add_def_point(dom_vn, vbank, &ctx);
                for &reader in vbank[out_vn].descend() {
                    a_cover.add_ref_point(reader, out_vn, &ctx);
                }
                b_cover.intersect(&a_cover, &ctx) > 1
            };
            if intersects {
                count -= 1;
                fd.graph.ir.obank[op].set_mark();
            }
        }

        if count <= 1 {
            // Don't bother if we only replace one COPY with another
            for i in 0..size {
                fd.graph.ir.obank[copy[pos + i]].set_mark();
            }
            count = 0;
            if dom_copy_is_new {
                fd.op_destroy(&env.view(), dom_copy)?;
            }
        }
        // Replace all non-intersecting COPYs with read of dominating varnode
        for i in 0..size {
            let op = copy[pos + i];
            if fd.graph.ir.obank[op].is_mark() {
                fd.graph.ir.obank[op].clear_mark();
            } else {
                let out_vn = output_of(fd, op)?;
                if out_vn != dom_vn {
                    if let Some(h) = fd.graph.ir.vbank[out_vn].high() {
                        fd.highs.remove(h, &fd.graph.ir.vbank, out_vn);
                    }
                    fd.total_replace(env, out_vn, dom_vn)?;
                    fd.op_destroy(&env.view(), op)?;
                }
            }
        }
        if count > 0 && dom_copy_is_new {
            let dom_high = fd.require_high(dom_vn)?;
            let (highs, vbank, ctx) = parts!(fd);
            highs.merge(high, dom_high, vbank, &ctx, true, |_, _| {})?;
        }
        Ok(())
    }

    /// Search for redundant `COPY`s into a variable and mark them as non-printing
    /// (`markRedundantCopies`).
    ///
    /// Trimming during the merge can insert several `COPY`s from the same source, some of which
    /// can be redundant. `copy[pos..pos+size]` are the `COPY`s that come from one varnode.
    ///
    /// # Errors
    /// A `COPY` is not in a block.
    pub fn mark_redundant_copies(&mut self, fd: &mut Funcdata, high: HighId, copy: &[OpId], pos: usize, size: usize) -> CoreResult<()> {
        for i in (1..size).rev() {
            let sub_op = copy[pos + i];
            if fd.graph.ir.obank[sub_op].is_dead() {
                continue;
            }
            for j in (0..i).rev() {
                // Make sure earlier index provides dominant op
                let dom_op = copy[pos + j];
                if fd.graph.ir.obank[dom_op].is_dead() {
                    continue;
                }
                refresh(fd, high);
                if Self::check_copy_pair(fd, high, dom_op, sub_op)? {
                    fd.op_mark_non_printing(sub_op);
                    break;
                }
            }
        }
        Ok(())
    }

    /// Is the varnode shadowed by another member of its variable (`shadowedVarnode`)?
    pub fn shadowed_varnode(fd: &mut Funcdata, vn: VarnodeId) -> CoreResult<bool> {
        let high = fd.require_high(vn)?;
        refresh(fd, high);
        let ctx = fd.graph.view();
        let vbank = &fd.graph.ir.vbank;
        for &other in fd.highs[high].instances() {
            if other == vn {
                continue;
            }
            if cover_of(vbank, vn).intersect(cover_of(vbank, other), &ctx) == 2 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Find all the `COPY`s into a variable (`findAllIntoCopies`): those whose output is in the
    /// variable and whose input is in another. The result is sorted first by the input varnode,
    /// then by block order. With `filter_temps` only a `COPY` with a temporary output counts.
    pub fn find_all_into_copies(fd: &Funcdata, env: &FuncEnv<'_, '_>, high: HighId, filter_temps: bool) -> Vec<OpId> {
        let mut copy_ins = Vec::new();
        let (vbank, obank) = (&fd.graph.ir.vbank, &fd.graph.ir.obank);
        for &vn in fd.highs[high].instances() {
            if !vbank[vn].is_written() {
                continue;
            }
            let Some(op) = vbank[vn].def() else { continue };
            if obank[op].code() != OpCode::CpuiCopy {
                continue;
            }
            if obank[op].input(0).and_then(|i| vbank[i].high()) == Some(high) {
                continue;
            }
            if filter_temps {
                let spc = vbank[vn].space();
                if env.arch.spaces().space(spc).space_type() != SpaceType::Internal {
                    continue;
                }
            }
            copy_ins.push(op);
        }
        // Group COPYs based on the incoming varnode then block order
        copy_ins.sort_by(|&op1, &op2| Self::compare_copy_by_in_varnode(fd, op1, op2));
        copy_ins
    }

    /// Compare `COPY` ops first by their input varnode, then by the containing block
    /// (`compareCopyByInVarnode`): a sort that groups the `COPY`s of one varnode, dominating ones
    /// first.
    fn compare_copy_by_in_varnode(fd: &Funcdata, op1: OpId, op2: OpId) -> Ordering {
        let (vbank, obank) = (&fd.graph.ir.vbank, &fd.graph.ir.obank);
        let in1 = obank[op1].input(0);
        let in2 = obank[op2].input(0);
        if in1 != in2 {
            // First compare by varnode inputs
            let key = |v: Option<VarnodeId>| v.map(|v| vbank[v].create_index());
            return key(in1).cmp(&key(in2));
        }
        let index = |op: OpId| obank[op].parent().map(|b| fd.graph.blocks[b].index());
        let (index1, index2) = (index(op1), index(op2));
        if index1 != index2 {
            return index1.cmp(&index2);
        }
        obank[op1].order().cmp(&obank[op2].order())
    }

    /// Split a sorted list of `COPY`s into the runs that read the same varnode, as `(pos, size)`.
    fn same_source_runs(fd: &Funcdata, copy_ins: &[OpId]) -> Vec<(usize, usize)> {
        let mut runs = Vec::new();
        let mut pos = 0;
        while pos < copy_ins.len() {
            // Find a group of COPYs coming from the same varnode
            let in_vn = fd.graph.ir.obank[copy_ins[pos]].input(0);
            let mut sz = 1;
            while pos + sz < copy_ins.len() {
                if fd.graph.ir.obank[copy_ins[pos + sz]].input(0) != in_vn {
                    break;
                }
                sz += 1;
            }
            runs.push((pos, sz));
            pos += sz;
        }
        runs
    }

    /// Try to replace `COPY`s into a variable with a single dominant `COPY`
    /// (`processHighDominantCopy`): finds the groups of `COPY`s into the variable that come from
    /// a single source varnode and tries to build a dominant `COPY` for each.
    ///
    /// # Errors
    /// See [`build_dominant_copy`](Self::build_dominant_copy).
    pub fn process_high_dominant_copy(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, high: HighId) -> CoreResult<()> {
        let copy_ins = Self::find_all_into_copies(fd, &env.view(), high, true); // Get all COPYs into this with temporary output
        if copy_ins.len() < 2 {
            return Ok(());
        }
        for (pos, sz) in Self::same_source_runs(fd, &copy_ins) {
            if sz > 1 {
                // If there is more than one COPY in a group
                self.build_dominant_copy(fd, env, high, &copy_ins, pos, sz)?; // Try to construct a dominant COPY
            }
        }
        Ok(())
    }

    /// Mark the `COPY`s into a variable that are redundant (`processHighRedundantCopy`).
    ///
    /// A `COPY` is redundant if another does the same and has dominant control flow. The
    /// redundant one is not removed but marked so that it does not print.
    ///
    /// # Errors
    /// A `COPY` is not in a block.
    pub fn process_high_redundant_copy(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, high: HighId) -> CoreResult<()> {
        let copy_ins = Self::find_all_into_copies(fd, env, high, false);
        if copy_ins.len() < 2 {
            return Ok(());
        }
        for (pos, sz) in Self::same_source_runs(fd, &copy_ins) {
            if sz > 1 {
                self.mark_redundant_copies(fd, high, &copy_ins, pos, sz)?;
            }
        }
        Ok(())
    }

    /// Group the nodes of a `CONCAT` tree into a `VariableGroup` (`groupPartialRoot`): formally
    /// labels all the varnodes of the tree, rebuilt from the root varnode, as overlapping pieces
    /// of one variable.
    fn group_partial_root(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        let high = fd.require_high(vn)?;
        if fd.highs[high].num_instances() != 1 {
            return Ok(());
        }
        let mut base_offset = 0;
        if let Some(entry) = fd.graph.ir.vbank[vn].symbol_entry() {
            base_offset = env.db.entry(entry).offset();
        }
        let def = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Root of a CONCAT tree is not written"))?;
        let mut pieces: Vec<PieceNode> = Vec::new();
        {
            let vbank = &fd.graph.ir.vbank;
            let entry_of = |v: VarnodeId| vbank[v].symbol_entry().map(|e| slotmap::Key::data(&e).as_ffi());
            PieceNode::gather_pieces(
                &mut pieces,
                vn,
                def,
                base_offset,
                base_offset,
                vbank,
                &fd.graph.ir.obank,
                env.arch.spaces(),
                &entry_of,
            );
        }
        let mut nodes = Vec::with_capacity(pieces.len());
        for p in &pieces {
            nodes.push(p.varnode(&fd.graph.ir.obank).ok_or_else(|| CoreError::low("PIECE has an empty input"))?);
        }
        let mut throw_out = false;
        for &node_vn in &nodes {
            // Make sure each node is still marked and hasn't merged with anything else
            let node_high = fd.require_high(node_vn)?;
            if !fd.graph.ir.vbank[node_vn].is_proto_partial() || fd.highs[node_high].num_instances() != 1 {
                throw_out = true;
                break;
            }
        }
        if throw_out {
            for &node_vn in &nodes {
                fd.highs.clear_varnode_flags(&mut fd.graph.ir.vbank, node_vn, vf::PROTO_PARTIAL);
            }
        } else {
            for (p, &node_vn) in pieces.iter().zip(&nodes) {
                let node_high = fd.require_high(node_vn)?;
                fd.highs.group_with(node_high, p.type_offset() - base_offset, high, &fd.graph.ir.vbank)?;
            }
        }
        Ok(())
    }

    /// Group each of the registered trees of `CONCAT` ops into a `VariableGroup`
    /// (`groupPartials`).
    ///
    /// # Errors
    /// A group cannot be built.
    pub fn group_partials(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        let roots = fd.proto_partial_roots.clone();
        for op in roots {
            let Some(o) = fd.graph.ir.obank.get(op) else { continue };
            if o.is_dead() || !o.is_partial_root() {
                continue;
            }
            let out = output_of(fd, op)?;
            self.group_partial_root(fd, env, out)?;
        }
        Ok(())
    }

    /// Try to reduce or eliminate the `COPY`s that the trimming inserted (`processCopyTrims`).
    ///
    /// Several `COPY`s from the same varnode can be created to force merging. This collects the
    /// sets of them that come from one varnode and tries to replace each set by fewer, or a
    /// single, `COPY`.
    ///
    /// # Errors
    /// See [`build_dominant_copy`](Self::build_dominant_copy).
    pub fn process_copy_trims(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut multi_copy: Vec<HighId> = Vec::new();
        let trims = std::mem::take(&mut self.copy_trims);
        for op in trims {
            let out = output_of(fd, op)?;
            let high = fd.require_high(out)?;
            let h = &mut fd.highs;
            if !h[high].has_copy_in1() {
                multi_copy.push(high);
                if let Some(x) = h.get_mut(high) {
                    x.set_copy_in1();
                }
            } else if let Some(x) = h.get_mut(high) {
                x.set_copy_in2();
            }
        }
        for high in multi_copy {
            if fd.highs.get(high).is_none() {
                continue;
            }
            if fd.highs[high].has_copy_in2() {
                // If the high has at least 2 COPYs into it
                self.process_high_dominant_copy(fd, env, high)?; // Try to replace with a dominant copy
            }
            if let Some(x) = fd.highs.get_mut(high) {
                x.clear_copy_ins();
            }
        }
        Ok(())
    }

    /// Mark the redundant and internal ops that copy data (`markInternalCopies`).
    ///
    /// Runs through all the `COPY`, `SUBPIECE` and `PIECE` ops and characterizes those that are
    /// *internal* (copy data between storage locations of the same variable) or *redundant*
    /// (perform the same copy as an earlier op). They are not printed in the final source code.
    ///
    /// # Errors
    /// A varnode has no variable.
    pub fn mark_internal_copies(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<()> {
        let mut multi_copy: Vec<HighId> = Vec::new();
        let alive: Vec<OpId> = fd.ops_alive().collect();
        for op in alive {
            match fd.graph.ir.obank[op].code() {
                OpCode::CpuiCopy => {
                    let v1 = output_of(fd, op)?;
                    let h1 = fd.require_high(v1)?;
                    let in_high = fd.require_high(input_of(fd, op, 0)?)?;
                    if h1 == in_high {
                        fd.op_mark_non_printing(op);
                    } else {
                        // COPY between different HighVariables
                        if !fd.highs[h1].has_copy_in1() {
                            // If this is the first COPY we've seen for this high
                            if let Some(x) = fd.highs.get_mut(h1) {
                                x.set_copy_in1(); // Mark it
                            }
                            multi_copy.push(h1);
                        } else if let Some(x) = fd.highs.get_mut(h1) {
                            x.set_copy_in2(); // This is at least the second COPY we've seen
                        }
                        if fd.graph.ir.vbank[v1].has_no_descend() && Self::shadowed_varnode(fd, v1)? {
                            // Don't print shadow assignments
                            fd.op_mark_non_printing(op);
                        }
                    }
                }
                OpCode::CpuiPiece => {
                    // Check if output is built out of pieces of itself
                    let (v1, v2, v3) = (output_of(fd, op)?, input_of(fd, op, 0)?, input_of(fd, op, 1)?);
                    let piece_of = |fd: &Funcdata, vn: VarnodeId| fd.require_high(vn).map(|h| fd.highs[h].piece());
                    let (Some(p1), Some(p2), Some(p3)) = (piece_of(fd, v1)?, piece_of(fd, v2)?, piece_of(fd, v3)?) else {
                        continue;
                    };
                    let highs = &fd.highs;
                    let g1 = highs.piece(p1).group();
                    if g1 != highs.piece(p2).group() || g1 != highs.piece(p3).group() {
                        continue;
                    }
                    let vbank = &fd.graph.ir.vbank;
                    let (o1, o2, o3) = (highs.piece(p1).offset(), highs.piece(p2).offset(), highs.piece(p3).offset());
                    if env.arch.spaces().space(vbank[v1].space()).is_big_endian() {
                        if o2 != o1 || o3 != o1 + vbank[v2].size() {
                            continue;
                        }
                    } else if o3 != o1 || o2 != o1 + vbank[v3].size() {
                        continue;
                    }
                    fd.op_mark_non_printing(op);
                    for v in [v2, v3] {
                        if fd.graph.ir.vbank[v].is_implied() {
                            fd.highs.clear_varnode_flags(&mut fd.graph.ir.vbank, v, vf::IMPLIED);
                            fd.highs.set_varnode_flags(&mut fd.graph.ir.vbank, v, vf::EXPLICIT);
                        }
                    }
                }
                OpCode::CpuiSubpiece => {
                    let (v1, v2) = (output_of(fd, op)?, input_of(fd, op, 0)?);
                    let piece_of = |fd: &Funcdata, vn: VarnodeId| fd.require_high(vn).map(|h| fd.highs[h].piece());
                    let (Some(p1), Some(p2)) = (piece_of(fd, v1)?, piece_of(fd, v2)?) else {
                        continue;
                    };
                    let highs = &fd.highs;
                    if highs.piece(p1).group() != highs.piece(p2).group() {
                        continue;
                    }
                    let vbank = &fd.graph.ir.vbank;
                    let val = input_of(fd, op, 1).map(|c| vbank[c].offset() as i32)?;
                    let (o1, o2) = (highs.piece(p1).offset(), highs.piece(p2).offset());
                    if env.arch.spaces().space(vbank[v1].space()).is_big_endian() {
                        if o2 + (vbank[v2].size() - vbank[v1].size() - val) != o1 {
                            continue;
                        }
                    } else if o2 + val != o1 {
                        continue;
                    }
                    fd.op_mark_non_printing(op);
                    if fd.graph.ir.vbank[v2].is_implied() {
                        fd.highs.clear_varnode_flags(&mut fd.graph.ir.vbank, v2, vf::IMPLIED);
                        fd.highs.set_varnode_flags(&mut fd.graph.ir.vbank, v2, vf::EXPLICIT);
                    }
                }
                _ => {}
            }
        }
        for high in multi_copy {
            if fd.highs.get(high).is_none() {
                continue;
            }
            if fd.highs[high].has_copy_in2() {
                self.process_high_redundant_copy(fd, env, high)?;
            }
            if let Some(x) = fd.highs.get_mut(high) {
                x.clear_copy_ins();
            }
        }
        Ok(())
    }

    /// Check that there are no internal cover intersections in a variable (`verifyCover`): no
    /// two members have intersecting covers unless one is a `COPY` shadow of the other.
    ///
    /// # Errors
    /// There is an intersection that is not a shadow.
    pub fn verify_cover(fd: &mut Funcdata, high: HighId) -> CoreResult<()> {
        refresh(fd, high);
        let ctx = fd.graph.view();
        let vbank = &fd.graph.ir.vbank;
        let inst = fd.highs[high].instances();
        let mut accum = Cover::new();
        for (i, &vn) in inst.iter().enumerate() {
            if accum.intersect(cover_of(vbank, vn), &ctx) == 2 {
                for &other in &inst[..i] {
                    if cover_of(vbank, other).intersect(cover_of(vbank, vn), &ctx) == 2 && !copy_shadow(vbank, &ctx, other, vn) {
                        return Err(CoreError::low("HighVariable has internal intersection"));
                    }
                }
            }
            accum.merge(cover_of(vbank, vn), &ctx);
        }
        Ok(())
    }

    /// Check that all the variable covers are consistent (`verifyHighCovers`): for each variable
    /// with a cover, no two members intersect unless one is a `COPY` shadow of the other.
    ///
    /// # Errors
    /// A variable has an internal intersection.
    pub fn verify_high_covers(fd: &mut Funcdata) -> CoreResult<()> {
        let mut seen: HashSet<HighId> = HashSet::new();
        let all: Vec<VarnodeId> = fd.graph.ir.vbank.iter_loc().collect();
        for vn in all {
            if !fd.graph.ir.vbank[vn].has_cover() {
                continue;
            }
            let Some(high) = fd.graph.ir.vbank[vn].high() else { continue };
            if seen.insert(high) {
                Self::verify_cover(fd, high)?;
            }
        }
        Ok(())
    }
}
