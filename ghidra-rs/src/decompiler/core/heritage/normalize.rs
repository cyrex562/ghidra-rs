//! Making the free varnodes of an address range uniform before phi-node placement: collecting
//! the reads, writes and inputs, size normalization with `PIECE`/`SUBPIECE`, refinement of the
//! range, and the `guard` entry point (`heritage.cc`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::EffectKind;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, Chain, OpId, VarnodeId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::location_map::{mem_range_flags, MemRange};
use super::Heritage;

/// What [`Heritage::collect`] found in an address range.
#[derive(Debug, Default)]
pub(super) struct Collected {
    /// The maximum size of a write.
    pub(super) maxsize: i32,
    /// The free varnodes that are read.
    pub(super) read: Vec<VarnodeId>,
    /// The written varnodes.
    pub(super) write: Vec<VarnodeId>,
    /// The input varnodes.
    pub(super) input: Vec<VarnodeId>,
    /// The varnodes written by `MULTIEQUAL`, `INDIRECT` or a return-form `COPY` of an earlier
    /// pass that are too small for the range and must be removed.
    pub(super) remove: Vec<VarnodeId>,
}

/// The index of `diff` into a refinement array of `len` entries.
fn refine_index(diff: u64, len: usize) -> CoreResult<usize> {
    if diff as usize >= len {
        return Err(CoreError::low("Varnode lies outside the range being refined"));
    }
    Ok(diff as usize)
}

impl Heritage {
    /// Remove the deprecated `MULTIEQUAL`, `INDIRECT` or `COPY` ops, preparing to re-heritage
    /// (`removeRevisitedMarkers`).
    ///
    /// If a varnode was heritaged through a `MULTIEQUAL` or `INDIRECT` but a larger range
    /// containing it is now being heritaged, the op is thrown away and the data-flow of the new
    /// range defines the old varnode, which becomes the output of a `SUBPIECE` of a larger free
    /// varnode. Return form `COPY`s are simply removed.
    pub(super) fn remove_revisited_markers(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        remove: &[VarnodeId],
        addr: Address,
        size: i32,
    ) -> CoreResult<()> {
        let spc = addr.space;
        if self.infolist[spc.index()].deadremoved > 0 {
            self.bump_deadcode_delay(fd, env.arch.spaces(), spc);
            if !self.infolist[spc.index()].warningissued {
                self.infolist[spc.index()].warningissued = true;
                let mut msg = String::from("Heritage AFTER dead removal. Revisit: ");
                addr.print_raw(env.arch.spaces(), &mut msg).map_err(|_| CoreError::low("Failed to write a warning"))?;
                fd.warning_header(&msg);
            }
        }

        for &vn in remove {
            let op = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Removed varnode is not written"))?;
            let bl = fd.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Removed op is not in a block"))?;
            let pos: Option<OpId>; // The op the SUBPIECE goes before
            match fd.graph.ir.obank[op].code() {
                OpCode::CpuiIndirect => {
                    let iop_vn = fd.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("INDIRECT has no target"))?;
                    let target = op_from_iop_offset(fd.graph.ir.vbank[iop_vn].offset());
                    let anchor = if fd.graph.ir.obank[target].is_dead() { op } else { target };
                    pos = fd.graph.ir.obank.chain_next(anchor, Chain::Basic); // Insert SUBPIECE after target of INDIRECT
                    fd.graph.ir.vbank[vn].clear_addr_force(); // Replacement INDIRECT will hold the address
                }
                OpCode::CpuiMultiequal => {
                    // Insert SUBPIECE after all MULTIEQUALs in block
                    let mut p = fd.graph.ir.obank.chain_next(op, Chain::Basic);
                    while let Some(o) = p {
                        if fd.graph.ir.obank[o].code() != OpCode::CpuiMultiequal {
                            break;
                        }
                        p = fd.graph.ir.obank.chain_next(o, Chain::Basic);
                    }
                    pos = p;
                }
                _ => {
                    // Remove return form COPY
                    fd.op_unlink(&env.view(), op)?;
                    continue;
                }
            }
            let offset = fd.graph.ir.vbank[vn].overlap_range(&addr, size, env.arch.spaces()).unwrap_or(-1);
            fd.op_uninsert(op)?;
            let big = fd.new_varnode(env, size, &addr, None)?;
            fd.graph.ir.vbank[big].set_active_heritage();
            let off = fd.new_constant(env, 4, offset as i64 as u64)?;
            fd.op_set_opcode(op, OpCode::CpuiSubpiece);
            fd.op_set_all_input(env, op, &[big, off])?;
            fd.op_insert(op, bl, pos)?;
            fd.graph.ir.vbank[vn].set_write_mask();
        }
        Ok(())
    }

    /// Collect the free reads, writes and inputs in the given address range (`collect`).
    ///
    /// `memrange` loses its `new_addresses` property if a previous pass covered the whole range.
    pub(super) fn collect(fd: &Funcdata, spaces: &AddrSpaceManager, memrange: &mut MemRange) -> CoreResult<Collected> {
        let mut res = Collected::default();
        let vb = &fd.graph.ir.vbank;
        let start = memrange.addr.offset;
        let endaddr = memrange.addr.add(spaces, i64::from(memrange.size));
        let enditer = if endaddr.offset < start {
            // Wraparound
            let tmp = Address::new(endaddr.space, spaces.space(endaddr.space).highest());
            vb.end_loc_addr(&tmp, spaces)
        } else {
            vb.begin_loc_addr(&endaddr)
        };
        for vn in vb.loc_iter(vb.begin_loc_addr(&memrange.addr), enditer) {
            let v = &vb[vn];
            if v.is_write_mask() {
                continue;
            }
            if v.is_written() {
                let op = &fd.graph.ir.obank[v.def().ok_or_else(|| CoreError::low("Written varnode has no op"))?];
                if op.is_marker() || op.is_return_copy() {
                    // Evidence of previous heritage in this range
                    if v.size() < memrange.size {
                        res.remove.push(vn);
                        continue;
                    }
                    memrange.clear_property(mem_range_flags::NEW_ADDRESSES); // Previous pass covered everything
                }
                if v.size() > res.maxsize {
                    // Look for maximum write size
                    res.maxsize = v.size();
                }
                res.write.push(vn);
            } else if !v.is_heritage_known() && !v.has_no_descend() {
                res.read.push(vn);
            } else if v.is_input() {
                res.input.push(vn);
            }
        }
        Ok(res)
    }

    /// Is the address range affected by the given call op (`callOpIndirectEffect`)? The op is a
    /// `CALL`, `CALLIND`, `CALLOTHER` or `NEW` whose output overlaps the range. `true`, unless the
    /// range is unaffected by the op.
    pub(super) fn call_op_indirect_effect(
        fd: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        addr: &Address,
        size: i32,
        op: OpId,
    ) -> bool {
        if matches!(fd.graph.ir.obank[op].code(), OpCode::CpuiCall | OpCode::CpuiCallind) {
            // We should be able to get the callspec
            let Some(fc) = fd.get_call_specs(op, env.arch.spaces()).and_then(|id| fd.call_spec(id)) else {
                return true; // Assume indirect effect
            };
            return fc.has_effect_translate(addr, size, &env.view()) != EffectKind::Unaffected;
        }
        // If we reach here, this is a CALLOTHER, NEW. We assume these do not have effects on
        // variables except for op->getOut().
        false
    }

    /// Normalize the size of a read varnode, prior to heritage (`normalizeReadSize`): a varnode of
    /// the right size is created for the (larger) range and the original varnode is defined as a
    /// `SUBPIECE` of it. Returns the new, larger free varnode.
    pub(super) fn normalize_read_size(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        op: OpId,
        addr: &Address,
        size: i32,
    ) -> CoreResult<VarnodeId> {
        let pc = fd.graph.ir.obank[op].addr();
        let newop = fd.new_op(2, pc);
        fd.op_set_opcode(newop, OpCode::CpuiSubpiece);
        let vn1 = fd.new_varnode(env, size, addr, None)?;
        let overlap = fd.graph.ir.vbank[vn].overlap_range(addr, size, env.arch.spaces()).unwrap_or(-1);
        let vn2 = fd.new_constant(env, addr.addr_size(env.arch.spaces()) as i32, overlap as i64 as u64)?;
        fd.op_set_input(env, newop, vn1, 0)?;
        fd.op_set_input(env, newop, vn2, 1)?;
        let out = fd.op_set_output(env, newop, vn)?; // Old vn is no longer a free read
        fd.graph.ir.vbank[out].set_write_mask();
        fd.op_insert_before(newop, op)?;
        Ok(vn1) // But we have new free read of uniform size
    }

    /// Normalize the size of a written varnode, prior to heritage (`normalizeWriteSize`): the
    /// missing pieces of the (larger) range are created and everything is concatenated, with
    /// `PIECE` ops, into a new varnode of the right size. Returns the final varnode.
    pub(super) fn normalize_write_size(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        size: i32,
    ) -> CoreResult<VarnodeId> {
        let op = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Normalized write has no op"))?;
        let overlap = fd.graph.ir.vbank[vn].overlap_range(addr, size, env.arch.spaces()).unwrap_or(-1);
        let vnsize = fd.graph.ir.vbank[vn].size();
        let mostsigsize = size - (overlap + vnsize);
        let be = addr.is_big_endian(env.arch.spaces());
        let asize = addr.addr_size(env.arch.spaces()) as i32;
        let is_call = fd.graph.ir.obank[op].is_call();
        let op_addr = fd.graph.ir.obank[op].addr();
        let mut mostvn = None;
        if mostsigsize != 0 {
            let pieceaddr = if be { *addr } else { addr.add(env.arch.spaces(), i64::from(overlap + vnsize)) };
            if is_call && Self::call_op_indirect_effect(fd, env, &pieceaddr, mostsigsize, op) {
                // Does CALL have an effect on piece
                let newop = fd.new_indirect_creation(env, op, &pieceaddr, mostsigsize, false)?; // Don't create a new big read if write is from a CALL
                mostvn = fd.graph.ir.obank[newop].output();
            } else {
                let newop = fd.new_op(2, op_addr);
                mostvn = Some(fd.new_varnode_out(env, mostsigsize, &pieceaddr, newop)?);
                let big = fd.new_varnode(env, size, addr, None)?; // The new read
                fd.graph.ir.vbank[big].set_active_heritage();
                fd.op_set_opcode(newop, OpCode::CpuiSubpiece);
                fd.op_set_input(env, newop, big, 0)?;
                let c = fd.new_constant(env, asize, (overlap + vnsize) as i64 as u64)?;
                fd.op_set_input(env, newop, c, 1)?;
                fd.op_insert_before(newop, op)?;
            }
        }
        let mut leastvn = None;
        if overlap != 0 {
            let pieceaddr = if be { addr.add(env.arch.spaces(), i64::from(size - overlap)) } else { *addr };
            if is_call && Self::call_op_indirect_effect(fd, env, &pieceaddr, overlap, op) {
                // Unless CALL definitely has no effect on piece
                let newop = fd.new_indirect_creation(env, op, &pieceaddr, overlap, false)?; // Don't create a new big read if write is from a CALL
                leastvn = fd.graph.ir.obank[newop].output();
            } else {
                let newop = fd.new_op(2, op_addr);
                leastvn = Some(fd.new_varnode_out(env, overlap, &pieceaddr, newop)?);
                let big = fd.new_varnode(env, size, addr, None)?; // The new read
                fd.graph.ir.vbank[big].set_active_heritage();
                fd.op_set_opcode(newop, OpCode::CpuiSubpiece);
                fd.op_set_input(env, newop, big, 0)?;
                let c = fd.new_constant(env, asize, 0)?;
                fd.op_set_input(env, newop, c, 1)?;
                fd.op_insert_before(newop, op)?;
            }
        }
        let midvn;
        if overlap != 0 {
            let newop = fd.new_op(2, op_addr);
            let mid_addr = if be { fd.graph.ir.vbank[vn].addr() } else { *addr };
            midvn = fd.new_varnode_out(env, overlap + vnsize, &mid_addr, newop)?;
            fd.op_set_opcode(newop, OpCode::CpuiPiece);
            fd.op_set_input(env, newop, vn, 0)?; // Most significant part
            let least = leastvn.ok_or_else(|| CoreError::low("Missing least significant piece"))?;
            fd.op_set_input(env, newop, least, 1)?; // Least sig
            fd.op_insert_after(newop, op)?;
        } else {
            midvn = vn;
        }
        let bigout;
        if mostsigsize != 0 {
            let newop = fd.new_op(2, op_addr);
            bigout = fd.new_varnode_out(env, size, addr, newop)?;
            fd.op_set_opcode(newop, OpCode::CpuiPiece);
            let most = mostvn.ok_or_else(|| CoreError::low("Missing most significant piece"))?;
            fd.op_set_input(env, newop, most, 0)?;
            fd.op_set_input(env, newop, midvn, 1)?;
            let mid_def = fd.graph.ir.vbank[midvn].def().ok_or_else(|| CoreError::low("Middle piece has no op"))?;
            fd.op_insert_after(newop, mid_def)?;
        } else {
            bigout = midvn;
        }
        fd.graph.ir.vbank[vn].set_write_mask();
        Ok(bigout) // Replace small write with big write
    }

    /// The block and the op a new op goes *before*, for an expression inserted before `insertop`,
    /// or at the beginning of the function if there is none.
    fn insert_point(fd: &Funcdata, insertop: Option<OpId>) -> CoreResult<(crate::decompiler::core::ir::BlockId, Option<OpId>, Address)> {
        match insertop {
            None => {
                // Insert at the beginning
                let bl = fd.graph.blocks.get_start_block(fd.graph.bblocks())?;
                let first = fd.graph.blocks.iter_ops(bl, &fd.graph.ir.obank).next();
                Ok((bl, first, fd.address()))
            }
            Some(op) => {
                let bl = fd.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Insertion point is not in a block"))?;
                Ok((bl, Some(op), fd.graph.ir.obank[op].addr()))
            }
        }
    }

    /// Concatenate a list of varnodes at the given location (`concatPieces`). There must be at
    /// least two, ordered from most to least significant. They become inputs of one expression of
    /// `PIECE` ops, inserted before `insertop` (or at the start of the function), whose result is
    /// `finalvn`. Returns the final varnode.
    pub(super) fn concat_pieces(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vnlist: &[VarnodeId],
        insertop: Option<OpId>,
        finalvn: VarnodeId,
    ) -> CoreResult<VarnodeId> {
        let mut preexist = vnlist[0];
        let isbigendian = fd.graph.ir.vbank[preexist].addr().is_big_endian(env.arch.spaces());
        let (bl, before, opaddress) = Self::insert_point(fd, insertop)?;
        for (i, &vn) in vnlist.iter().enumerate().skip(1) {
            let newop = fd.new_op(2, opaddress);
            fd.op_set_opcode(newop, OpCode::CpuiPiece);
            let newvn;
            if i == vnlist.len() - 1 {
                newvn = finalvn;
                fd.op_set_output(env, newop, newvn)?;
            } else {
                let sz = fd.graph.ir.vbank[preexist].size() + fd.graph.ir.vbank[vn].size();
                newvn = fd.new_unique_out(env, sz, newop)?;
            }
            if isbigendian {
                fd.op_set_input(env, newop, preexist, 0)?; // Most sig part
                fd.op_set_input(env, newop, vn, 1)?; // Least sig part
            } else {
                fd.op_set_input(env, newop, vn, 0)?;
                fd.op_set_input(env, newop, preexist, 1)?;
            }
            fd.op_insert(newop, bl, before)?;
            preexist = newvn;
        }
        Ok(preexist)
    }

    /// Build a set of varnode piece expressions at the given location (`splitPieces`): given the
    /// small varnodes and the address range they are pieces of, a `SUBPIECE` of `startvn` defines
    /// each piece. The expressions go after `insertop`, or at the start of the function.
    pub(super) fn split_pieces(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vnlist: &[VarnodeId],
        insertop: Option<OpId>,
        addr: &Address,
        size: i32,
        startvn: VarnodeId,
    ) -> CoreResult<()> {
        let isbigendian = addr.is_big_endian(env.arch.spaces());
        let baseoff = if isbigendian { addr.offset.wrapping_add(size as u64) } else { addr.offset };
        let (bl, before, opaddress) = match insertop {
            None => Self::insert_point(fd, None)?,
            Some(op) => {
                let bl = fd.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Insertion point is not in a block"))?;
                // Insert AFTER the write
                (bl, fd.graph.ir.obank.chain_next(op, Chain::Basic), fd.graph.ir.obank[op].addr())
            }
        };
        for &vn in vnlist {
            let newop = fd.new_op(2, opaddress);
            fd.op_set_opcode(newop, OpCode::CpuiSubpiece);
            let (voff, vsize) = (fd.graph.ir.vbank[vn].offset(), fd.graph.ir.vbank[vn].size());
            let diff = if isbigendian {
                baseoff.wrapping_sub(voff.wrapping_add(vsize as u64))
            } else {
                voff.wrapping_sub(baseoff)
            };
            fd.op_set_input(env, newop, startvn, 0)?;
            let c = fd.new_constant(env, 4, diff)?;
            fd.op_set_input(env, newop, c, 1)?;
            fd.op_set_output(env, newop, vn)?;
            fd.op_insert(newop, bl, before)?;
        }
        Ok(())
    }

    /// Make sure the existing inputs for the range fill it entirely (`guardInput`). New input
    /// varnodes fill any holes and a final varnode covering the whole range is built from the
    /// pieces, so the renaming algorithm sees a single varnode. `input` is in address order.
    pub(super) fn guard_input(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        addr: Address,
        size: i32,
        input: &[VarnodeId],
    ) -> CoreResult<()> {
        if input.is_empty() {
            return Ok(());
        }
        // If there is only one input and it fills everything it will get linked in automatically
        if input.len() == 1 && fd.graph.ir.vbank[input[0]].size() == size {
            return Ok(());
        }

        // Otherwise we need to make sure there are no holes
        let mut i = 0;
        let mut cur = addr.offset; // Range that needs to be covered
        let end = cur.wrapping_add(size as u64);
        let mut newinput: Vec<VarnodeId> = Vec::new();

        // Make sure the input range is filled
        while cur < end {
            let mut vn;
            if i < input.len() {
                vn = input[i];
                if fd.graph.ir.vbank[vn].offset() > cur {
                    let sz = (fd.graph.ir.vbank[vn].offset() - cur) as i32;
                    vn = fd.new_varnode(env, sz, &Address::new(addr.space, cur), None)?;
                    vn = fd.set_input_varnode(env, vn)?;
                } else {
                    i += 1;
                }
            } else {
                let sz = (end - cur) as i32;
                vn = fd.new_varnode(env, sz, &Address::new(addr.space, cur), None)?;
                vn = fd.set_input_varnode(env, vn)?;
            }
            newinput.push(vn);
            cur += fd.graph.ir.vbank[vn].size() as u64;
        }

        // Now we need to make sure that all the inputs get linked together into a single input
        if newinput.len() == 1 {
            return Ok(()); // Will get linked in automatically
        }
        for &vn in &newinput {
            fd.graph.ir.vbank[vn].set_write_mask();
        }
        let newout = fd.new_varnode(env, size, &addr, None)?;
        let last = Self::concat_pieces(fd, env, &newinput, None, newout)?;
        fd.graph.ir.vbank[last].set_active_heritage();
        Ok(())
    }

    /// Normalize p-code ops so that phi-node placement and renaming work (`guard`).
    ///
    /// The traditional algorithms don't expect variables that partially overlap. For the range,
    /// the sizes of all the free varnodes are made uniform with `PIECE` and `SUBPIECE` ops. If
    /// `add_indirects` is set (no guard was performed on the range before) `INDIRECT` ops are
    /// added so that renaming sees the indirect effects of `LOAD`/`STORE`/`CALL` ops.
    ///
    /// `read` and `write` are updated in place: a normalized varnode replaces its original, and
    /// guards add written varnodes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn guard(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        addr: Address,
        size: i32,
        add_indirects: bool,
        read: &mut [VarnodeId],
        write: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        for slot in read.iter_mut() {
            let mut vn = *slot;
            let descend = fd.graph.ir.vbank[vn].descend();
            let Some(&op) = descend.first() else {
                continue; // removeRevisitedMarkers may have eliminated descendant
            };
            if descend.len() > 1 {
                return Err(CoreError::low("Free varnode with multiple reads"));
            }
            if fd.graph.ir.vbank[vn].size() < size {
                vn = Self::normalize_read_size(fd, env, vn, op, &addr, size)?;
                *slot = vn;
            }
            fd.graph.ir.vbank[vn].set_active_heritage();
        }

        for slot in write.iter_mut() {
            let mut vn = *slot;
            if fd.graph.ir.vbank[vn].size() < size {
                vn = Self::normalize_write_size(fd, env, vn, &addr, size)?;
                *slot = vn;
            }
            fd.graph.ir.vbank[vn].set_active_heritage();
        }

        // The full syntax tree may form over several stages, so we see a new free for an address
        // that has already been guarded before. Because INDIRECTs for a single CALL or STORE really
        // issue simultaneously, having multiple INDIRECT guards for the same address confuses the
        // renaming algorithm, so we don't add guards if we've added them before.
        if add_indirects {
            // Query for generic properties of address (use empty usepoint)
            let fl = match fd.scope_local() {
                Some(scope) => env.db.query_properties(scope, &addr, size, &Address::invalid()).1,
                None => 0,
            };
            Self::guard_calls(fd, env, fl, addr, size, write)?;
            Self::guard_returns(fd, env, fl, addr, size)?;
            if Self::high_ptr_possible(env, &addr, size) {
                Self::guard_stores(fd, env, addr, size, write)?;
                self.guard_loads(fd, env, fl, addr, size)?;
            }
        }
        Ok(())
    }

    /// Are pointers possible to the range (`Architecture::highPtrPossible`)? Not for an internal
    /// space; not for a `<nohighptr>` range.
    fn high_ptr_possible(env: &FuncEnvMut<'_, '_>, addr: &Address, size: i32) -> bool {
        use crate::decompiler::core::space::SpaceType;
        if env.arch.spaces().space(addr.space).space_type() == SpaceType::Internal {
            return false;
        }
        !env.arch.no_high_ptr().in_range(addr, size)
    }

    /// Build a refinement array from an address range and a list of varnodes (`buildRefinement`).
    /// The array has one entry for each byte of the range (plus one for the end); every varnode
    /// of the list puts a 1 at the position of its first byte and at the position after its last.
    pub(super) fn build_refinement(refine: &mut [i32], addr: &Address, vnlist: &[VarnodeId], fd: &Funcdata) -> CoreResult<()> {
        for &vn in vnlist {
            let v = &fd.graph.ir.vbank[vn];
            let diff = (v.offset().wrapping_sub(addr.offset)) as u32 as u64;
            let sz = v.size() as u64;
            let a = refine_index(diff, refine.len())?;
            let b = refine_index(diff + sz, refine.len())?;
            refine[a] = 1;
            refine[b] = 1;
        }
        Ok(())
    }

    /// Split up a varnode by the refinement (`splitByRefinement`).
    ///
    /// The refinement array holds, for each byte of the range, the size of the element that starts
    /// there (0 inside an element): `[4,0,0,0,4,0,0,0]` is eight bytes covered by two elements of
    /// four. The varnode must lie in the range. The pieces form a disjoint cover of the varnode
    /// with boundaries on the refinement; they are new free varnodes appended to `split`.
    pub(super) fn split_by_refinement(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        refine: &[i32],
        split: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let mut curaddr = fd.graph.ir.vbank[vn].addr();
        let mut sz = fd.graph.ir.vbank[vn].size();
        let spc = curaddr.space;
        let wrap = |off: u64, env: &FuncEnvMut<'_, '_>| env.arch.spaces().space(spc).wrap_offset(off);
        let mut diff = wrap(curaddr.offset.wrapping_sub(addr.offset), env) as u32 as u64;
        let mut cutsz = refine[refine_index(diff, refine.len())?];
        if sz <= cutsz {
            return Ok(()); // Already refined
        }
        if cutsz <= 0 {
            return Err(CoreError::low("Bad refinement of a varnode"));
        }
        split.push(fd.new_varnode(env, cutsz, &curaddr, None)?);
        sz -= cutsz;
        while sz > 0 {
            curaddr = curaddr.add(env.arch.spaces(), i64::from(cutsz));
            diff = wrap(curaddr.offset.wrapping_sub(addr.offset), env) as u32 as u64;
            cutsz = refine[refine_index(diff, refine.len())?];
            if cutsz <= 0 {
                return Err(CoreError::low("Bad refinement of a varnode"));
            }
            if cutsz > sz {
                cutsz = sz; // Final piece
            }
            split.push(fd.new_varnode(env, cutsz, &curaddr, None)?);
            sz -= cutsz;
        }
        Ok(())
    }

    /// Split up a free varnode based on the refinement (`refineRead`). If the varnode overlaps the
    /// refinement it is replaced, in the op that reads it, by a temporary that is the result of a
    /// concatenation of the covering pieces.
    pub(super) fn refine_read(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        refine: &[i32],
    ) -> CoreResult<()> {
        let mut newvn = Vec::new();
        Self::split_by_refinement(fd, env, vn, addr, refine, &mut newvn)?;
        if newvn.is_empty() {
            return Ok(());
        }
        let size = fd.graph.ir.vbank[vn].size();
        let replacevn = fd.new_unique(env, size, None)?;
        let op = fd.graph.ir.vbank[vn].lone_descend().ok_or_else(|| CoreError::low("Free varnode does not have one read"))?; // Read is free so has 1 and only 1 descend
        let slot = fd.graph.ir.obank[op].get_slot(vn).ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
        Self::concat_pieces(fd, env, &newvn, Some(op), replacevn)?;
        fd.op_set_input(env, op, replacevn, slot)?;
        if fd.graph.ir.vbank[vn].has_no_descend() {
            fd.delete_varnode(vn)?;
        } else {
            return Err(CoreError::low("Refining non-free varnode"));
        }
        Ok(())
    }

    /// Split up an output varnode based on the refinement (`refineWrite`). The original is
    /// replaced with a temporary, and a defining `SUBPIECE` is generated for each piece.
    pub(super) fn refine_write(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        refine: &[i32],
    ) -> CoreResult<()> {
        let mut newvn = Vec::new();
        Self::split_by_refinement(fd, env, vn, addr, refine, &mut newvn)?;
        if newvn.is_empty() {
            return Ok(());
        }
        let (size, vaddr) = (fd.graph.ir.vbank[vn].size(), fd.graph.ir.vbank[vn].addr());
        let replacevn = fd.new_unique(env, size, None)?;
        let def = fd.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Written varnode has no op"))?;
        fd.op_set_output(env, def, replacevn)?;
        Self::split_pieces(fd, env, &newvn, Some(def), &vaddr, size, replacevn)?;
        fd.total_replace(env, vn, replacevn)?;
        fd.delete_varnode(vn)?;
        Ok(())
    }

    /// Split up a known input varnode based on the refinement (`refineInput`): `SUBPIECE` ops at
    /// the start of the function define the covering pieces.
    pub(super) fn refine_input(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        addr: &Address,
        refine: &[i32],
    ) -> CoreResult<()> {
        let mut newvn = Vec::new();
        Self::split_by_refinement(fd, env, vn, addr, refine, &mut newvn)?;
        if newvn.is_empty() {
            return Ok(());
        }
        let (size, vaddr) = (fd.graph.ir.vbank[vn].size(), fd.graph.ir.vbank[vn].addr());
        Self::split_pieces(fd, env, &newvn, None, &vaddr, size, vn)?;
        fd.graph.ir.vbank[vn].set_write_mask();
        Ok(())
    }

    /// If a 1-3 or 3-1 piece pair is in the partition, replace it with a 4 (`remove13Refinement`):
    /// a refinement of four bytes into one and three is very likely artificial.
    pub(super) fn remove13_refinement(refine: &mut [i32]) {
        if refine.is_empty() {
            return;
        }
        let mut pos = 0usize;
        let mut lastsize = refine[pos];
        pos += lastsize as usize;
        while pos < refine.len() {
            let cursize = refine[pos];
            if cursize == 0 {
                break;
            }
            if (lastsize == 1 && cursize == 3) || (lastsize == 3 && cursize == 1) {
                refine[pos - lastsize as usize] = 4;
                lastsize = 4;
                pos += cursize as usize;
            } else {
                lastsize = cursize;
                pos += lastsize as usize;
            }
        }
    }

    /// Find the common refinement of all the reads and writes in the range at `memiter` and split
    /// them to match (`refinement`). Returns the position of the first piece of the range that
    /// replaced it, `None` if there is no non-trivial refinement.
    pub(super) fn refinement(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        memiter: usize,
        readvars: &[VarnodeId],
        writevars: &[VarnodeId],
        inputvars: &[VarnodeId],
    ) -> CoreResult<Option<usize>> {
        let range = self.disjoint.get(memiter);
        let size = range.size;
        if size > 1024 {
            return Ok(None);
        }
        let mut addr = range.addr;
        let mut refine = vec![0i32; size as usize + 1]; // Add "fencepost" for size position
        Self::build_refinement(&mut refine, &addr, readvars, fd)?;
        Self::build_refinement(&mut refine, &addr, writevars, fd)?;
        Self::build_refinement(&mut refine, &addr, inputvars, fd)?;
        refine.pop(); // Remove the fencepost
        let mut lastpos = 0usize;
        for curpos in 1..size as usize {
            // Convert boundary points to partition sizes
            if refine[curpos] != 0 {
                refine[lastpos] = (curpos - lastpos) as i32;
                lastpos = curpos;
            }
        }
        if lastpos == 0 {
            return Ok(None); // No non-trivial refinements
        }
        refine[lastpos] = size - lastpos as i32;
        Self::remove13_refinement(&mut refine);
        for &vn in readvars {
            Self::refine_read(fd, env, vn, &addr, &refine)?;
        }
        for &vn in writevars {
            Self::refine_write(fd, env, vn, &addr, &refine)?;
        }
        for &vn in inputvars {
            Self::refine_input(fd, env, vn, &addr, &refine)?;
        }

        // Alter the disjoint cover (both locally and globally) to reflect our refinement
        let flags = range.flags;
        self.disjoint.erase(memiter);
        let key = self
            .globaldisjoint
            .find(&addr)
            .ok_or_else(|| CoreError::low("Refined range was not heritaged"))?;
        let cur_pass = self.globaldisjoint.get(&key).map_or(0, |sp| sp.pass);
        self.globaldisjoint.erase(&key);
        let spaces = env.arch.spaces();
        let mut cut = 0usize;
        let mut sz = refine[cut];
        let mut pos = memiter;
        let resiter = self.disjoint.insert(pos, addr, sz, flags);
        self.globaldisjoint.add(spaces, addr, sz, cur_pass);
        cut += sz as usize;
        addr = addr.add(spaces, i64::from(sz));
        while cut < size as usize {
            sz = refine[cut];
            if sz <= 0 {
                return Err(CoreError::low("Bad refinement of a range"));
            }
            pos += 1;
            self.disjoint.insert(pos, addr, sz, flags);
            self.globaldisjoint.add(spaces, addr, sz, cur_pass);
            cut += sz as usize;
            addr = addr.add(spaces, i64::from(sz));
        }
        Ok(Some(resiter))
    }
}
