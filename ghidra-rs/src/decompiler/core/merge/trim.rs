//! The forced merges that change the data-flow: snipping reads and trimming covers by new
//! `COPY` ops so that the varnodes of a `MULTIEQUAL`, an `INDIRECT` or an address-tied storage
//! location can be merged (`merge.cc`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::varnode_graph::{copy_shadow, partial_copy_shadow};
use crate::decompiler::core::ir::union_resolve::UnionContext;
use crate::decompiler::core::ir::{BlockId, Cover, HighId, OpId, VarnodeId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::block_varnode::BlockVarnode;
use super::predicates::merge_test_required;
use super::Merge;

/// The op an `INDIRECT` is indirect for (`PcodeOp::getOpFromConst(getIn(1)->getAddr())`).
fn indirect_target(fd: &Funcdata, indop: OpId) -> CoreResult<OpId> {
    fd.graph
        .ir
        .obank
        .indirect_target_of(indop)
        .ok_or_else(|| CoreError::low("INDIRECT op has no target"))
}

fn input_of(fd: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    fd.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op has an empty input slot"))
}

fn output_of(fd: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    fd.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))
}

impl Merge {
    /// Allocate a `COPY` designed to trim an overextended cover (`allocateCopyTrim`).
    ///
    /// The `COPY` has the given input and data-type, and a unique-space output. `trim_op` is the
    /// op whose read is being trimmed. The op is not inserted into a block.
    ///
    /// # Errors
    /// A data-type or varnode cannot be created.
    pub fn allocate_copy_trim(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        in_vn: VarnodeId,
        addr: Address,
        trim_op: OpId,
    ) -> CoreResult<OpId> {
        let copyop = fd.new_op(1, addr);
        fd.op_set_opcode(copyop, OpCode::CpuiCopy);
        let ct = fd.graph.ir.vbank[in_vn].ty();
        if env.types.get(ct).needs_resolution() {
            // If the data-type needs resolution
            let mut cx = fd.op_context(env);
            if cx.fd.graph.ir.vbank[in_vn].is_written() {
                let def = cx.fd.graph.ir.vbank[in_vn].def().ok_or_else(|| CoreError::low("Written varnode has no op"))?;
                let field_num = cx.inherit_union_field(ct, copyop, -1, def, -1);
                cx.force_facing_type(ct, field_num, copyop, 0)?;
            } else {
                let slot = cx.fd.graph.ir.obank[trim_op].get_slot(in_vn).map_or(-1, |s| s as i32);
                let field_num = cx.get_union_field(ct, trim_op, slot).map_or(-1, |r| r.field_num());
                cx.force_facing_type(ct, field_num, copyop, 0)?;
            }
        }
        let size = fd.graph.ir.vbank[in_vn].size();
        let out_vn = fd.new_unique(env, size, Some(ct))?;
        fd.op_set_output(env, copyop, out_vn)?;
        fd.op_set_input(env, copyop, in_vn, 0)?;
        self.copy_trims.push(copyop);
        Ok(copyop)
    }

    /// Snip off a set of *read* ops of a varnode (`snipReads`).
    ///
    /// The data-flow of `vn` is truncated by creating a `COPY` of it into a new temporary, then
    /// making each of the ops in `markedop` read the temporary instead.
    ///
    /// # Errors
    /// The new ops cannot be inserted.
    pub fn snip_reads(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        markedop: &[OpId],
    ) -> CoreResult<()> {
        let Some(&first) = markedop.first() else { return Ok(()) };

        // Figure out where copy is inserted
        let (bl, pc, afterop): (BlockId, Address, Option<OpId>);
        if fd.graph.ir.vbank[vn].is_input() {
            bl = fd.graph.basic_block(0);
            pc = fd.graph.blocks.get_start(bl);
            afterop = None;
        } else {
            let def = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Varnode has no defining op"))?;
            bl = fd.graph.ir.obank[def].parent().ok_or_else(|| CoreError::low("Defining op is not in a block"))?;
            pc = fd.graph.ir.obank[def].addr();
            afterop = Some(if fd.graph.ir.obank[def].code() == OpCode::CpuiIndirect {
                // snip must come after OP CAUSING EFFECT, not the indirect op itself
                indirect_target(fd, def)?
            } else {
                def
            });
        }
        let copyop = self.allocate_copy_trim(fd, env, vn, pc, first)?;
        match afterop {
            None => fd.op_insert_begin(copyop, bl)?,
            Some(after) => fd.op_insert_after(copyop, after)?,
        }
        let copy_out = output_of(fd, copyop)?;
        for &op in markedop {
            let slot = fd.graph.ir.obank[op].get_slot(vn).ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
            fd.op_set_input(env, op, copy_out, slot)?;
        }
        Ok(())
    }

    /// Eliminate the intersections of a varnode with the other varnodes of a list
    /// (`eliminateIntersect`).
    ///
    /// The varnode and those in the list are all at the same storage address. For any
    /// intersection, the op reading `vn` that causes it is found and the read is *snipped* by
    /// inserting a `COPY`. `blocksort` is the list of the varnodes sorted by their defining block.
    ///
    /// # Errors
    /// The new ops cannot be inserted.
    pub fn eliminate_intersect(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        blocksort: &[BlockVarnode],
    ) -> CoreResult<()> {
        let mut markedop: Vec<OpId> = Vec::new();
        let readers: Vec<OpId> = fd.graph.ir.vbank[vn].descend().to_vec();
        for op in readers {
            let mut insertop = false;
            let single = {
                let ctx = fd.graph.view();
                let mut single = Cover::new();
                single.add_def_point(vn, &fd.graph.ir.vbank, &ctx);
                single.add_ref_point(op, vn, &ctx); // Build range for a single read
                single
            };
            let blocks_of_read: Vec<i32> = single.iter().map(|(blk, _)| blk).collect();
            for blocknum in blocks_of_read {
                let Some(mut slot) = BlockVarnode::find_front(blocknum, blocksort) else { continue };
                while slot < blocksort.len() {
                    if blocksort[slot].index() != blocknum {
                        break;
                    }
                    let vn2 = blocksort[slot].varnode();
                    slot += 1;
                    if vn2 == vn {
                        continue;
                    }
                    {
                        let ctx = fd.graph.view();
                        let vbank = &fd.graph.ir.vbank;
                        let boundtype = single.contain_varnode_def(vn2, vbank, &ctx);
                        if boundtype == 0 {
                            continue;
                        }
                        let overlaptype = vbank[vn].characterize_overlap(&vbank[vn2]);
                        if overlaptype == 0 {
                            continue; // No overlap in storage
                        }
                        if overlaptype == 1 {
                            // Partial overlap
                            let off = vbank[vn].offset().wrapping_sub(vbank[vn2].offset()) as i32;
                            if partial_copy_shadow(vbank, &ctx, vn, vn2, off, env.arch.spaces()) {
                                continue; // SUBPIECE shadow, not a new value
                            }
                        }
                        if boundtype == 2 {
                            // We have to resolve things defined at same place
                            match vbank[vn2].def() {
                                None => {
                                    if vbank[vn].def().is_none() {
                                        if vn < vn2 {
                                            continue; // Choose an arbitrary order if both are inputs
                                        }
                                    } else {
                                        continue;
                                    }
                                }
                                Some(def2) => {
                                    if let Some(def) = vbank[vn].def() {
                                        if fd.graph.ir.obank[def2].order() < fd.graph.ir.obank[def].order() {
                                            continue;
                                        }
                                    }
                                }
                            }
                        } else if boundtype == 3 {
                            // intersection on the tail of the range
                            // For most operations if the READ and WRITE happen on the same op, there is really no cover
                            // intersection because the READ happens before the op and the WRITE happens after, but
                            // if the WRITE is for an INDIRECT that is marking the READING (call) op, and the WRITE is to
                            // an address forced varnode, then because the write varnode must exist just before the op
                            // there really is an intersection.
                            if !vbank[vn2].is_addr_force() || !vbank[vn2].is_written() {
                                continue;
                            }
                            let Some(indop) = vbank[vn2].def() else { continue };
                            if fd.graph.ir.obank[indop].code() != OpCode::CpuiIndirect {
                                continue;
                            }
                            // The vn2 INDIRECT must be linked to the read op
                            if fd.graph.ir.obank.indirect_target_of(indop) != Some(op) {
                                continue;
                            }
                            let in0 = input_of(fd, indop, 0)?;
                            if overlaptype != 1 {
                                if copy_shadow(vbank, &ctx, vn, in0) {
                                    continue; // If INDIRECT input shadows vn, don't consider as intersection
                                }
                            } else {
                                let off = vbank[vn].offset().wrapping_sub(vbank[vn2].offset()) as i32;
                                if partial_copy_shadow(vbank, &ctx, vn, in0, off, env.arch.spaces()) {
                                    continue;
                                }
                            }
                        }
                    }
                    insertop = true;
                    break; // No need to continue iterating through varnodes in block
                }
                if insertop {
                    break; // No need to continue iterating through blocks
                }
            }
            if insertop {
                markedop.push(op);
            }
        }
        self.snip_reads(fd, env, vn, &markedop)
    }

    /// Make sure all varnodes with the same storage address and size can be merged
    /// (`unifyAddress`).
    ///
    /// The varnodes to be merged are given as a range of the location index. Any discovered
    /// intersection is *snipped* by splitting the data-flow of one of the varnodes into two or
    /// more flows, which involves inserting new `COPY` ops and temporaries.
    ///
    /// # Errors
    /// The new ops cannot be inserted.
    pub fn unify_address(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        startiter: crate::decompiler::core::ir::LocPos,
        enditer: crate::decompiler::core::ir::LocPos,
    ) -> CoreResult<()> {
        let isectlist: Vec<VarnodeId> =
            fd.graph.ir.vbank.loc_iter(startiter, enditer).filter(|&vn| !fd.graph.ir.vbank[vn].is_free()).collect();
        let mut blocksort: Vec<BlockVarnode> = {
            let ctx = fd.graph.view();
            isectlist.iter().map(|&vn| BlockVarnode::new(vn, &fd.graph.ir.vbank, &ctx)).collect()
        };
        blocksort.sort_by_key(BlockVarnode::index); // stable
        for vn in isectlist {
            self.eliminate_intersect(fd, env, vn, &blocksort)?;
        }
        Ok(())
    }

    /// Trim the output variable of an op so its cover is tiny (`trimOpOutput`).
    ///
    /// The op is assumed to force merging so that input and output covers should not intersect.
    /// The original output is *moved* to become the output of a new `COPY`, disassociating it
    /// from the inputs.
    ///
    /// # Errors
    /// The new op cannot be inserted.
    pub fn trim_op_output(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
        let afterop = if fd.graph.ir.obank[op].code() == OpCode::CpuiIndirect {
            indirect_target(fd, op)? // Insert copyop AFTER source of indirect
        } else {
            op
        };
        let vn = output_of(fd, op)?;
        let mut ct = fd.graph.ir.vbank[vn].ty();
        let copyop = fd.new_op(1, fd.graph.ir.obank[op].addr());
        fd.op_set_opcode(copyop, OpCode::CpuiCopy);
        if env.types.get(ct).needs_resolution() {
            let mut cx = fd.op_context(env);
            let field_num = cx.inherit_union_field(ct, copyop, -1, op, -1);
            cx.force_facing_type(ct, field_num, copyop, 0)?;
            if cx.env.types.get(ct).metatype() == Metatype::PartialUnion {
                ct = cx.def_facing(vn)?;
            }
        }
        let size = fd.graph.ir.vbank[vn].size();
        let uniq = fd.new_unique(env, size, Some(ct))?;
        let uniq = fd.op_set_output(env, op, uniq)?; // Output of op is now stubby uniq
        fd.op_set_output(env, copyop, vn)?; // Original output is bumped forward slightly
        fd.op_set_input(env, copyop, uniq, 0)?;
        fd.op_insert_after(copyop, afterop)
    }

    /// Trim the input variable of an op so its cover is tiny (`trimOpInput`).
    ///
    /// A new `COPY` is inserted right before the op (at the end of the matching predecessor for
    /// a `MULTIEQUAL`) with a new unique output that replaces the input in `slot`, disassociating
    /// it from the other inputs and the output.
    ///
    /// # Errors
    /// The new op cannot be inserted.
    pub fn trim_op_input(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, slot: usize) -> CoreResult<()> {
        let is_multi = fd.graph.ir.obank[op].code() == OpCode::CpuiMultiequal;
        let pred = if is_multi {
            let parent = fd.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Op is not in a block"))?;
            Some(fd.graph.blocks[parent].in_block(slot))
        } else {
            None
        };
        let pc = match pred {
            Some(bb) => fd.graph.blocks.get_stop(bb),
            None => fd.graph.ir.obank[op].addr(),
        };
        let vn = input_of(fd, op, slot)?;
        let copyop = self.allocate_copy_trim(fd, env, vn, pc, op)?;
        let out = output_of(fd, copyop)?;
        fd.op_set_input(env, op, out, slot)?;
        match pred {
            Some(bb) => fd.op_insert_end(copyop, bb),
            None => fd.op_insert_before(copyop, op),
        }
    }

    /// Force the merge of all the input and output varnodes of an op (`mergeOp`).
    ///
    /// The data-flow of the varnodes is *snipped* until everything can be merged.
    ///
    /// # Errors
    /// A forced merge is not possible.
    pub fn merge_op(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
        let mut testlist: Vec<HighId> = Vec::new();
        let max = if fd.graph.ir.obank[op].code() == OpCode::CpuiIndirect { 1 } else { fd.graph.ir.obank[op].num_input() };
        let high_out = fd.require_high(output_of(fd, op)?)?;
        // First try to deal with non-cover related merge restrictions
        for i in 0..max {
            let high_in = fd.require_high(input_of(fd, op, i)?)?;
            if !merge_test_required(fd, &env.view(), high_out, high_in)? {
                self.trim_op_input(fd, env, op, i)?;
                continue;
            }
            for j in 0..i {
                let other = fd.require_high(input_of(fd, op, j)?)?;
                if !merge_test_required(fd, &env.view(), other, high_in)? {
                    self.trim_op_input(fd, env, op, i)?;
                    break;
                }
            }
        }
        // Now test if a merge violates cover restrictions
        self.merge_test(fd, &env.view(), high_out, &mut testlist)?;
        let mut i = 0;
        while i < max {
            let h = fd.require_high(input_of(fd, op, i)?)?;
            if !self.merge_test(fd, &env.view(), h, &mut testlist)? {
                break;
            }
            i += 1;
        }

        if i != max {
            // If there are cover restrictions
            let mut nexttrim = 0;
            while nexttrim < max {
                self.trim_op_input(fd, env, op, nexttrim)?; // Trim one of the branches
                testlist.clear();
                // Try the merge restriction test again
                self.merge_test(fd, &env.view(), high_out, &mut testlist)?;
                i = 0;
                while i < max {
                    let h = fd.require_high(input_of(fd, op, i)?)?;
                    if !self.merge_test(fd, &env.view(), h, &mut testlist)? {
                        break;
                    }
                    i += 1;
                }
                if i == max {
                    break; // We successfully test merged everything
                }
                nexttrim += 1;
            }
            if nexttrim == max {
                // One last trim we can try
                self.trim_op_output(fd, env, op)?;
            }
        }

        for i in 0..max {
            // Try to merge everything for real now
            let out = fd.require_high(output_of(fd, op)?)?;
            let inn = fd.require_high(input_of(fd, op, i)?)?;
            if !merge_test_required(fd, &env.view(), out, inn)? {
                return Err(CoreError::low("Non-cover related merge restriction violated, despite trims"));
            }
            if !self.merge(fd, &env.view(), out, inn, false)? {
                let seq = fd.graph.ir.obank[op].seq_num();
                return Err(CoreError::low(format!("Unable to force merge of op at {}", seq.display(env.arch.spaces()))));
            }
        }
        Ok(())
    }

    /// Collect the instances of a variable that are inputs to an op (`collectInputs`).
    ///
    /// A varnode counts if it is a direct input of the op or is indirectly affected by it. The
    /// read is passed back as an `(op, slot)` pair; the op is either the given op or an `INDIRECT`
    /// caused by it.
    pub fn collect_inputs(fd: &Funcdata, high: HighId, op: OpId) -> Vec<(OpId, usize)> {
        let group = fd.highs[high].piece().map(|p| fd.highs.piece(p).group());
        let mut oplist = Vec::new();
        let mut op = op;
        loop {
            for i in 0..fd.graph.ir.obank[op].num_input() {
                let Some(vn) = fd.graph.ir.obank[op].input(i) else { continue };
                if fd.graph.ir.vbank[vn].is_annotation() {
                    continue;
                }
                let Some(test_high) = fd.graph.ir.vbank[vn].high() else { continue };
                let same_group = match (fd.highs[test_high].piece(), group) {
                    (Some(p), Some(g)) => fd.highs.piece(p).group() == g,
                    _ => false,
                };
                if test_high == high || same_group {
                    oplist.push((op, i));
                }
            }
            match fd.graph.ir.obank.previous_op(op) {
                Some(prev) if fd.graph.ir.obank[prev].code() == OpCode::CpuiIndirect => op = prev,
                _ => break,
            }
        }
        oplist
    }

    /// Snip the instances of the output of an `INDIRECT` that are also inputs to the op causing
    /// it (`snipOutputInterference`).
    ///
    /// The instances (or pieces) of the output variable that are read by the underlying op are
    /// snipped by creating a `COPY` of the varnode into a new temporary and having the read use
    /// the temporary. Returns `true` if something was snipped.
    ///
    /// # Errors
    /// The new ops cannot be inserted.
    pub fn snip_output_interference(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, indop: OpId) -> CoreResult<bool> {
        let op = indirect_target(fd, indop)?; // Indirect effect op
        // Collect instances of output->high that are defined before (and right up to) op.
        // These need to be snipped.
        let out_high = fd.require_high(output_of(fd, indop)?)?;
        let mut correctable = Self::collect_inputs(fd, out_high, op);
        if correctable.is_empty() {
            return Ok(false);
        }
        let high_of = |fd: &Funcdata, (o, slot): (OpId, usize)| {
            fd.graph.ir.obank[o].input(slot).and_then(|vn| fd.graph.ir.vbank[vn].high())
        };
        // `std::sort` with `PcodeOpNode::compareByHigh`: nodes of one high tie, and the first of a group decides
        // where its snip copy goes, so the library's tie order matters (see `stl_sort`)
        crate::decompiler::core::stl_sort::stl_sort_by(&mut correctable, |&a, &b| high_of(fd, a) < high_of(fd, b));
        let mut snipop: Option<OpId> = None;
        let mut cur_high: Option<HighId> = None;
        for (insertop, slot) in correctable {
            let vn = input_of(fd, insertop, slot)?;
            let vn_high = fd.graph.ir.vbank[vn].high();
            if snipop.is_none() || vn_high != cur_high {
                // NOTE: the covers for any input to op which is an instance of the output high must
                // all intersect so the varnodes must all be traceable via COPY to the same root
                let addr = fd.graph.ir.obank[insertop].addr();
                let s = self.allocate_copy_trim(fd, env, vn, addr, insertop)?;
                fd.op_insert_before(s, insertop)?;
                snipop = Some(s);
                cur_high = vn_high;
            }
            if let Some(s) = snipop {
                let out = output_of(fd, s)?;
                fd.op_set_input(env, insertop, out, slot)?;
            }
        }
        Ok(true)
    }

    /// Force the merge of all the input and output varnodes of an `INDIRECT` (`mergeIndirect`).
    ///
    /// Merging an `INDIRECT` takes a little care if its output is address forced, because by
    /// convention the value must be present at the address BEFORE the indirect effect.
    ///
    /// # Errors
    /// The merge is not possible.
    pub fn merge_indirect(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, indop: OpId) -> CoreResult<()> {
        let outvn = output_of(fd, indop)?;
        if !fd.graph.ir.vbank[outvn].is_addr_force() {
            // If the output is NOT address forced
            return self.merge_op(fd, env, indop); // We can merge in the same way as a MULTIEQUAL
        }

        let invn0 = input_of(fd, indop, 0)?;
        let (hout, hin) = (fd.require_high(outvn)?, fd.require_high(invn0)?);
        if merge_test_required(fd, &env.view(), hout, hin)? && self.merge(fd, &env.view(), hin, hout, false)? {
            return Ok(());
        }
        // If we cannot merge, the only thing that can go wrong with an input trim, is if the output of
        // indop is involved in the input to the op causing the indirect effect. So test for this.
        if self.snip_output_interference(fd, env, indop)? {
            // If we found (and snipped) something related to the output, try merging again before snipping the INDIRECT
            let (hout, hin) = (fd.require_high(outvn)?, fd.require_high(invn0)?);
            if merge_test_required(fd, &env.view(), hout, hin)? && self.merge(fd, &env.view(), hin, hout, false)? {
                return Ok(());
            }
        }

        // Snip the INDIRECT itself
        let addr = fd.graph.ir.obank[indop].addr();
        let newop = self.allocate_copy_trim(fd, env, invn0, addr, indop)?;
        if let Some(entry) = fd.graph.ir.vbank[outvn].symbol_entry() {
            let sym_type = env.db.symbol(env.db.entry(entry).symbol()).type_id();
            if env.types.get(sym_type).needs_resolution() {
                fd.op_context(env).inherit_union_field(sym_type, newop, -1, indop, -1);
            }
        }
        let new_out = output_of(fd, newop)?;
        fd.op_set_input(env, indop, new_out, 0)?;
        fd.op_insert_before(newop, indop)?;
        let hout = fd.require_high(outvn)?;
        let hin = fd.require_high(input_of(fd, indop, 0)?)?;
        if !merge_test_required(fd, &env.view(), hout, hin)? || !self.merge(fd, &env.view(), hin, hout, false)? {
            // Try merge again
            return Err(CoreError::low("Unable to merge address forced indirect"));
        }
        Ok(())
    }

    /// Force the merge of the input and output varnodes of the `MULTIEQUAL` and `INDIRECT` ops
    /// (`mergeMarker`).
    ///
    /// Runs through all the marker ops of the function and forces the merge of each input with
    /// the output, modifying the data-flow if necessary to resolve cover intersections.
    ///
    /// # Errors
    /// A forced merge is not possible.
    pub fn merge_marker(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let markers: Vec<OpId> = fd
            .ops_alive()
            .filter(|&op| {
                let o = &fd.graph.ir.obank[op];
                o.is_marker() && !o.is_indirect_creation()
            })
            .collect();
        for op in markers {
            if fd.graph.ir.obank[op].code() == OpCode::CpuiIndirect {
                self.merge_indirect(fd, env, op)?;
            } else {
                self.merge_op(fd, env, op)?;
            }
        }
        Ok(())
    }
}
