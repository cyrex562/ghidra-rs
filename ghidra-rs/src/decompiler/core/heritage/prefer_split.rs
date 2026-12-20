//! Splitting of registers the processor prefers to see in two halves (`prefersplit.hh`,
//! `prefersplit.cc`).
//!
//! A compiler specification can name registers (`<prefersplit style="inhalf">`) that are really
//! a pair of independent values, such as the 16-byte AARCH64 `q` registers that hold two 8-byte
//! pieces. Before the first pass of heritage, [`PreferSplitManager::split`] rewrites the ops that
//! read or write such a register as a whole (a `COPY`, `INT_ZEXT`, `PIECE`, `SUBPIECE`, `LOAD` or
//! `STORE`) into ops on the two halves, so that SSA form is built for each half on its own.
//! After the pass, [`PreferSplitManager::split_additional`] splits the temporaries the first
//! rewrite left connected to the new `COPY`s. See the S2 section of `docs/decompiler-shapes.md`.

use std::cmp::Ordering;

use crate::decompiler::core::address::{calc_mask, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::opcodes::op_code::OpCode;

/// A register to split, and where (`PreferSplitRecord`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreferSplitRecord {
    /// The storage to split.
    pub storage: VarnodeData,
    /// The number of initial bytes (in address order) that make the first piece.
    pub splitoffset: i32,
}

impl PreferSplitRecord {
    /// A record that splits `storage` in half (what `Architecture::decodePreferSplit` builds).
    pub fn in_half(storage: VarnodeData) -> Self {
        PreferSplitRecord { storage, splitoffset: (storage.size / 2) as i32 }
    }

    /// The order of the records (`operator<`): by space, then bigger sizes first, then offset.
    pub fn order(&self, other: &PreferSplitRecord) -> Ordering {
        order_storage(&self.storage, &other.storage)
    }
}

fn order_storage(a: &VarnodeData, b: &VarnodeData) -> Ordering {
    a.space.0.cmp(&b.space.0).then(b.size.cmp(&a.size)).then(a.offset.cmp(&b.offset))
}

/// The varnode being split, and the two pieces made of it (`SplitInstance`).
struct SplitInstance {
    splitoffset: i32,
    vn: VarnodeId,
    /// The most significant piece.
    hi: Option<VarnodeId>,
    /// The least significant piece.
    lo: Option<VarnodeId>,
}

impl SplitInstance {
    fn new(vn: VarnodeId, splitoffset: i32) -> Self {
        SplitInstance { splitoffset, vn, hi: None, lo: None }
    }

    fn pieces(&self) -> CoreResult<(VarnodeId, VarnodeId)> {
        match (self.hi, self.lo) {
            (Some(hi), Some(lo)) => Ok((hi, lo)),
            _ => Err(CoreError::low("Preferred split is missing a piece")),
        }
    }
}

/// Splits the varnodes of one function that the architecture prefers to see in pieces
/// (`PreferSplitManager`).
#[derive(Debug, Default)]
pub struct PreferSplitManager {
    /// The architecture's records, sorted by [`initialize`](Self::initialize).
    records: Vec<PreferSplitRecord>,
    /// Copies of temporaries that need additional splitting.
    tempsplits: Vec<OpId>,
}

fn no_op_input() -> CoreError {
    CoreError::low("Preferred split op is missing an input")
}

/// `value >> shift`, where a shift of the whole width leaves nothing.
fn shr(value: u64, shift: i32) -> u64 {
    if shift >= 64 {
        0
    } else {
        value >> shift
    }
}

impl PreferSplitManager {
    /// A manager for `records` (`init`), which must have been through
    /// [`initialize`](Self::initialize).
    pub fn new(records: Vec<PreferSplitRecord>) -> Self {
        PreferSplitManager { records, tempsplits: Vec::new() }
    }

    /// Put the records in the order [`find_record`](Self::find_record) needs (`initialize`).
    pub fn initialize(records: &mut [PreferSplitRecord]) {
        // `std::sort`; records of one storage tie (see `stl_sort`)
        let mut sorted = records.to_vec();
        crate::decompiler::core::stl_sort::stl_sort_vec_by(&mut sorted, |a, b| PreferSplitRecord::order(a, b) == std::cmp::Ordering::Less);
        records.clone_from_slice(&sorted);
    }

    /// The record that applies to the storage `(space, offset, size)`, if any (`findRecord`).
    pub fn find_record(&self, space: SpaceId, offset: u64, size: i32) -> Option<&PreferSplitRecord> {
        let templ = VarnodeData::new(space, offset, size as u32);
        let at = self.records.partition_point(|r| order_storage(&r.storage, &templ) == Ordering::Less);
        self.records.get(at).filter(|r| order_storage(&r.storage, &templ) == Ordering::Equal)
    }

    fn find_record_of(&self, fd: &Funcdata, vn: VarnodeId) -> Option<&PreferSplitRecord> {
        let v = &fd.graph.ir.vbank[vn];
        self.find_record(v.space(), v.offset(), v.size())
    }

    // ---- the pieces of a varnode ---------------------------------------------------------------

    /// Define the pieces of `inst` that are asked for (`fillinInstance`).
    fn fillin_instance(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        bigendian: bool,
        sethi: bool,
        setlo: bool,
    ) -> CoreResult<()> {
        let (vsize, vaddr, is_const, voff) = {
            let v = &fd.graph.ir.vbank[inst.vn];
            (v.size(), v.addr(), v.is_constant(), v.offset())
        };
        let losize = if bigendian { vsize - inst.splitoffset } else { inst.splitoffset };
        let hisize = vsize - losize;
        if is_const {
            let loval = voff & calc_mask(losize); // Split the constant into two pieces
            let hival = shr(voff, 8 * losize) & calc_mask(hisize);
            if setlo && inst.lo.is_none() {
                inst.lo = Some(fd.new_constant(env, losize, loval)?);
            }
            if sethi && inst.hi.is_none() {
                inst.hi = Some(fd.new_constant(env, hisize, hival)?);
            }
        } else {
            let split_addr = vaddr.add(env.arch.spaces(), inst.splitoffset as i64);
            let (loaddr, hiaddr) = if bigendian { (split_addr, vaddr) } else { (vaddr, split_addr) };
            if setlo && inst.lo.is_none() {
                inst.lo = Some(fd.new_varnode(env, losize, &loaddr, None)?);
            }
            if sethi && inst.hi.is_none() {
                inst.hi = Some(fd.new_varnode(env, hisize, &hiaddr, None)?);
            }
        }
        Ok(())
    }

    /// Replace `op` with two `COPY`s from the pieces of `ininst` to the pieces of `outinst`
    /// (`createCopyOps`; the `istemp` argument of the C++ is not used there and is left out).
    fn create_copy_ops(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ininst: &SplitInstance,
        outinst: &SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let (inhi, inlo) = ininst.pieces()?;
        let (outhi, outlo) = outinst.pieces()?;
        let at = fd.graph.ir.obank[op].addr();
        let hiop = fd.new_op(1, at); // Create two new COPYs
        let loop_ = fd.new_op(1, at);
        fd.op_set_opcode(hiop, OpCode::CpuiCopy);
        fd.op_set_opcode(loop_, OpCode::CpuiCopy);

        fd.op_insert_after(loop_, op)?; // Insert new COPYs at same position as original operation
        fd.op_insert_after(hiop, op)?;
        fd.op_unset_input(&env.view(), op, 0); // Unset input so we can reassign free inputs to new ops

        fd.op_set_output(env, hiop, outhi)?; // Outputs
        fd.op_set_output(env, loop_, outlo)?;
        fd.op_set_input(env, hiop, inhi, 0)?;
        fd.op_set_input(env, loop_, inlo, 0)?;
        self.tempsplits.push(hiop);
        self.tempsplits.push(loop_);
        Ok(())
    }

    fn is_big_endian(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, vn: VarnodeId) -> bool {
        env.arch.spaces().space(fd.graph.ir.vbank[vn].space()).is_big_endian()
    }

    fn is_internal(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, vn: VarnodeId) -> bool {
        env.arch.spaces().space(fd.graph.ir.vbank[vn].space()).space_type() == SpaceType::Internal
    }

    // ---- a COPY ---------------------------------------------------------------------------------

    /// Check that `inst`, defined by the `COPY` `def`, is really splittable (`testDefiningCopy`).
    fn test_defining_copy(&self, fd: &Funcdata, env: &FuncEnvMut<'_, '_>, inst: &SplitInstance, def: OpId) -> bool {
        let Some(invn) = fd.graph.ir.obank[def].input(0) else { return false };
        if !fd.graph.ir.vbank[invn].is_constant() && !Self::is_internal(fd, env, invn) {
            let Some(inrec) = self.find_record_of(fd, invn) else { return false };
            if inrec.splitoffset != inst.splitoffset {
                return false;
            }
            if !fd.graph.ir.vbank[invn].is_free() {
                return false;
            }
        }
        true
    }

    /// Split a preferred varnode that is defined by a `COPY` (`splitDefiningCopy`).
    fn split_defining_copy(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        def: OpId,
    ) -> CoreResult<()> {
        let invn = fd.graph.ir.obank[def].input(0).ok_or_else(no_op_input)?;
        let mut ininst = SplitInstance::new(invn, inst.splitoffset);
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        Self::fillin_instance(fd, env, &mut ininst, bigendian, true, true)?;
        self.create_copy_ops(fd, env, &ininst, inst, def)
    }

    /// Check that `inst`, read by the `COPY` `readop`, is really splittable (`testReadingCopy`).
    fn test_reading_copy(&self, fd: &Funcdata, env: &FuncEnvMut<'_, '_>, inst: &SplitInstance, readop: OpId) -> bool {
        let Some(outvn) = fd.graph.ir.obank[readop].output() else { return false };
        if !Self::is_internal(fd, env, outvn) {
            let Some(outrec) = self.find_record_of(fd, outvn) else { return false };
            if outrec.splitoffset != inst.splitoffset {
                return false;
            }
        }
        true
    }

    /// Split a varnode that is read by a `COPY` (`splitReadingCopy`).
    fn split_reading_copy(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        readop: OpId,
    ) -> CoreResult<()> {
        let outvn = fd.graph.ir.obank[readop].output().ok_or_else(no_op_input)?;
        let mut outinst = SplitInstance::new(outvn, inst.splitoffset);
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        Self::fillin_instance(fd, env, &mut outinst, bigendian, true, true)?;
        self.create_copy_ops(fd, env, inst, &outinst, readop)
    }

    // ---- INT_ZEXT, PIECE, SUBPIECE ---------------------------------------------------------------

    /// Check that `inst`, defined by an `INT_ZEXT`, is really splittable (`testZext`).
    fn test_zext(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, inst: &SplitInstance, op: OpId) -> bool {
        let Some(invn) = fd.graph.ir.obank[op].input(0) else { return false };
        if fd.graph.ir.vbank[invn].is_constant() {
            return true;
        }
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        let vsize = fd.graph.ir.vbank[inst.vn].size();
        let losize = if bigendian { vsize - inst.splitoffset } else { inst.splitoffset };
        fd.graph.ir.vbank[invn].size() == losize
    }

    /// Split a varnode defined by an `INT_ZEXT` (`splitZext`).
    fn split_zext(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let invn = fd.graph.ir.obank[op].input(0).ok_or_else(no_op_input)?;
        let mut ininst = SplitInstance::new(invn, inst.splitoffset);
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        let vsize = fd.graph.ir.vbank[inst.vn].size();
        let (losize, hisize) = if bigendian {
            (vsize - inst.splitoffset, inst.splitoffset)
        } else {
            (inst.splitoffset, vsize - inst.splitoffset)
        };
        let (in_is_const, in_off) = {
            let v = &fd.graph.ir.vbank[ininst.vn];
            (v.is_constant(), v.offset())
        };
        if in_is_const {
            let loval = in_off & calc_mask(losize); // Split the constant into two pieces
            let hival = shr(in_off, 8 * losize) & calc_mask(hisize);
            ininst.lo = Some(fd.new_constant(env, losize, loval)?);
            ininst.hi = Some(fd.new_constant(env, hisize, hival)?);
        } else {
            ininst.lo = Some(ininst.vn);
            ininst.hi = Some(fd.new_constant(env, hisize, 0)?);
        }

        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        self.create_copy_ops(fd, env, &ininst, inst, op)
    }

    /// Check that `inst`, defined by a `PIECE`, is really splittable (`testPiece`).
    fn test_piece(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, inst: &SplitInstance, op: OpId) -> bool {
        let slot = if Self::is_big_endian(fd, env, inst.vn) { 0 } else { 1 };
        match fd.graph.ir.obank[op].input(slot) {
            Some(vn) => fd.graph.ir.vbank[vn].size() == inst.splitoffset,
            None => false,
        }
    }

    /// Split a varnode defined by a `PIECE` (`splitPiece`).
    fn split_piece(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let mut loin = fd.graph.ir.obank[op].input(1).ok_or_else(no_op_input)?;
        let mut hiin = fd.graph.ir.obank[op].input(0).ok_or_else(no_op_input)?;
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        let (inst_hi, inst_lo) = inst.pieces()?;
        let at = fd.graph.ir.obank[op].addr();
        let hiop = fd.new_op(1, at);
        let loop_ = fd.new_op(1, at);
        fd.op_set_opcode(hiop, OpCode::CpuiCopy);
        fd.op_set_opcode(loop_, OpCode::CpuiCopy);
        fd.op_set_output(env, hiop, inst_hi)?; // Outputs are the pieces of the original
        fd.op_set_output(env, loop_, inst_lo)?;

        fd.op_insert_after(loop_, op)?;
        fd.op_insert_after(hiop, op)?;
        fd.op_unset_input(&env.view(), op, 0);
        fd.op_unset_input(&env.view(), op, 1);

        if fd.graph.ir.vbank[hiin].is_constant() {
            let (size, off) = (fd.graph.ir.vbank[hiin].size(), fd.graph.ir.vbank[hiin].offset());
            hiin = fd.new_constant(env, size, off)?;
        }
        fd.op_set_input(env, hiop, hiin, 0)?; // The COPY of the most significant part reads the high part of the PIECE
        if fd.graph.ir.vbank[loin].is_constant() {
            let (size, off) = (fd.graph.ir.vbank[loin].size(), fd.graph.ir.vbank[loin].offset());
            loin = fd.new_constant(env, size, off)?;
        }
        fd.op_set_input(env, loop_, loin, 0)?; // The COPY of the least significant part reads the low part of the PIECE
        Ok(())
    }

    /// Check that `inst`, read by a `SUBPIECE`, is really splittable (`testSubpiece`).
    fn test_subpiece(fd: &Funcdata, inst: &SplitInstance, op: OpId) -> bool {
        let vsize = fd.graph.ir.vbank[inst.vn].size();
        let (Some(outvn), Some(offvn)) = (fd.graph.ir.obank[op].output(), fd.graph.ir.obank[op].input(1)) else {
            return false;
        };
        let outsize = fd.graph.ir.vbank[outvn].size();
        let suboff = fd.graph.ir.vbank[offvn].offset() as i32;
        if suboff == 0 {
            vsize - inst.splitoffset == outsize
        } else {
            vsize - suboff == inst.splitoffset && outsize == inst.splitoffset
        }
    }

    /// Rewrite the `SUBPIECE` `op`, which extracts a logical piece of `inst`, as a `COPY`
    /// (`splitSubpiece`).
    fn split_subpiece(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let offvn = fd.graph.ir.obank[op].input(1).ok_or_else(no_op_input)?;
        let suboff = fd.graph.ir.vbank[offvn].offset() as i32;
        let grabbinglo = suboff == 0;

        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, !grabbinglo, grabbinglo)?;
        fd.op_set_opcode(op, OpCode::CpuiCopy); // Change SUBPIECE to a copy
        fd.op_remove_input(&env.view(), op, 1);

        // Input is most/least significant piece, depending on which the SUBPIECE extracts
        let invn = if grabbinglo { inst.lo } else { inst.hi }.ok_or_else(no_op_input)?;
        fd.op_set_input(env, op, invn, 0)
    }

    // ---- LOAD and STORE --------------------------------------------------------------------------

    /// Split the `LOAD` `op` that defines `inst` into two `LOAD`s (`splitLoad`; `testLoad` is
    /// always true).
    fn split_load(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        let (inst_hi, inst_lo) = inst.pieces()?;
        let at = fd.graph.ir.obank[op].addr();
        let hiop = fd.new_op(2, at); // Create two new LOAD ops
        let loop_ = fd.new_op(2, at);
        let addop = fd.new_op(2, at);
        let mut ptrvn = fd.graph.ir.obank[op].input(1).ok_or_else(no_op_input)?;
        let spaceid = fd.graph.ir.obank[op].input(0).ok_or_else(no_op_input)?;

        fd.op_set_opcode(hiop, OpCode::CpuiLoad);
        fd.op_set_opcode(loop_, OpCode::CpuiLoad);

        fd.op_set_opcode(addop, OpCode::CpuiIntAdd); // A new ADD op calculates and holds the second pointer

        fd.op_insert_after(loop_, op)?;
        fd.op_insert_after(hiop, op)?;
        fd.op_insert_after(addop, op)?;
        fd.op_unset_input(&env.view(), op, 1); // Free up ptrvn

        let ptrsize = fd.graph.ir.vbank[ptrvn].size();
        let addvn = fd.new_unique_out(env, ptrsize, addop)?;
        fd.op_set_input(env, addop, ptrvn, 0)?;
        let offset = fd.new_constant(env, ptrsize, inst.splitoffset as u64)?;
        fd.op_set_input(env, addop, offset, 1)?;

        fd.op_set_output(env, hiop, inst_hi)?; // Outputs are the pieces of the original
        fd.op_set_output(env, loop_, inst_lo)?;
        let (spsize, spoff, spc) = {
            let v = &fd.graph.ir.vbank[spaceid];
            (v.size(), v.offset(), v.space_from_const())
        };
        let hispace = fd.new_constant(env, spsize, spoff)?; // Duplicate original spaceid into new LOADs
        fd.op_set_input(env, hiop, hispace, 0)?;
        let lospace = fd.new_constant(env, spsize, spoff)?;
        fd.op_set_input(env, loop_, lospace, 0)?;
        ptrvn = Self::ptr_for_second_read(fd, env, ptrvn)?;

        let (hiptr, loptr) = if env.arch.spaces().space(spc).is_big_endian() { (ptrvn, addvn) } else { (addvn, ptrvn) };
        fd.op_set_input(env, hiop, hiptr, 1)?;
        fd.op_set_input(env, loop_, loptr, 1)
    }

    /// A free varnode is not read twice: `ptrvn` itself if it is not free, else a new varnode of
    /// the same storage.
    fn ptr_for_second_read(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ptrvn: VarnodeId) -> CoreResult<VarnodeId> {
        let v = &fd.graph.ir.vbank[ptrvn];
        if v.is_free() {
            let (size, space, off) = (v.size(), v.space(), v.offset());
            fd.new_varnode_at(env, size, space, off)
        } else {
            Ok(ptrvn)
        }
    }

    /// Split the `STORE` `op` of the value `inst` into two `STORE`s (`splitStore`; `testStore` is
    /// always true).
    fn split_store(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
        op: OpId,
    ) -> CoreResult<()> {
        let bigendian = Self::is_big_endian(fd, env, inst.vn);
        Self::fillin_instance(fd, env, inst, bigendian, true, true)?;
        let (inst_hi, inst_lo) = inst.pieces()?;
        let at = fd.graph.ir.obank[op].addr();
        let hiop = fd.new_op(3, at); // Create 2 new STOREs
        let loop_ = fd.new_op(3, at);
        let addop = fd.new_op(2, at);
        let mut ptrvn = fd.graph.ir.obank[op].input(1).ok_or_else(no_op_input)?;
        let spaceid = fd.graph.ir.obank[op].input(0).ok_or_else(no_op_input)?;

        fd.op_set_opcode(hiop, OpCode::CpuiStore);
        fd.op_set_opcode(loop_, OpCode::CpuiStore);

        fd.op_set_opcode(addop, OpCode::CpuiIntAdd); // A new ADD op calculates and holds the second pointer

        fd.op_insert_after(loop_, op)?;
        fd.op_insert_after(hiop, op)?;
        fd.op_insert_after(addop, op)?;
        fd.op_unset_input(&env.view(), op, 1); // Free up ptrvn
        fd.op_unset_input(&env.view(), op, 2); // Free up inst

        let ptrsize = fd.graph.ir.vbank[ptrvn].size();
        let addvn = fd.new_unique_out(env, ptrsize, addop)?;
        fd.op_set_input(env, addop, ptrvn, 0)?;
        let offset = fd.new_constant(env, ptrsize, inst.splitoffset as u64)?;
        fd.op_set_input(env, addop, offset, 1)?;

        fd.op_set_input(env, hiop, inst_hi, 2)?; // The values being stored are the pieces of the original
        fd.op_set_input(env, loop_, inst_lo, 2)?;
        let (spsize, spoff, spc) = {
            let v = &fd.graph.ir.vbank[spaceid];
            (v.size(), v.offset(), v.space_from_const())
        };
        let hispace = fd.new_constant(env, spsize, spoff)?; // Duplicate original spaceid into new STOREs
        fd.op_set_input(env, hiop, hispace, 0)?;
        let lospace = fd.new_constant(env, spsize, spoff)?;
        fd.op_set_input(env, loop_, lospace, 0)?;

        ptrvn = Self::ptr_for_second_read(fd, env, ptrvn)?;
        let (hiptr, loptr) = if env.arch.spaces().space(spc).is_big_endian() { (ptrvn, addvn) } else { (addvn, ptrvn) };
        fd.op_set_input(env, hiop, hiptr, 1)?;
        fd.op_set_input(env, loop_, loptr, 1)
    }

    // ---- the varnodes of a record ----------------------------------------------------------------

    /// Test if `inst` can be readily split, and if so do the split (`splitVarnode`). Returns
    /// `true` if the function changed.
    fn split_varnode(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        inst: &mut SplitInstance,
    ) -> CoreResult<bool> {
        let (written, no_descend, free, def, lone) = {
            let v = &fd.graph.ir.vbank[inst.vn];
            (v.is_written(), v.has_no_descend(), v.is_free(), v.def(), v.lone_descend())
        };
        let op = if written {
            if !no_descend {
                return Ok(false); // Already linked in
            }
            let op = def.ok_or_else(no_op_input)?;
            match fd.graph.ir.obank[op].code() {
                OpCode::CpuiCopy => {
                    if !self.test_defining_copy(fd, env, inst, op) {
                        return Ok(false);
                    }
                    self.split_defining_copy(fd, env, inst, op)?;
                }
                OpCode::CpuiPiece => {
                    if !Self::test_piece(fd, env, inst, op) {
                        return Ok(false);
                    }
                    Self::split_piece(fd, env, inst, op)?;
                }
                OpCode::CpuiLoad => Self::split_load(fd, env, inst, op)?,
                OpCode::CpuiIntZext => {
                    if !Self::test_zext(fd, env, inst, op) {
                        return Ok(false);
                    }
                    self.split_zext(fd, env, inst, op)?;
                }
                _ => return Ok(false),
            }
            op
        } else {
            if !free {
                return Ok(false); // Make sure vn is not already a marked input
            }
            let Some(op) = lone else { return Ok(false) }; // vn must be read exactly once
            match fd.graph.ir.obank[op].code() {
                OpCode::CpuiCopy => {
                    if !self.test_reading_copy(fd, env, inst, op) {
                        return Ok(false);
                    }
                    self.split_reading_copy(fd, env, inst, op)?;
                }
                OpCode::CpuiSubpiece => {
                    if !Self::test_subpiece(fd, inst, op) {
                        return Ok(false);
                    }
                    Self::split_subpiece(fd, env, inst, op)?;
                    return Ok(true); // Do not destroy op, it has been transformed
                }
                OpCode::CpuiStore => Self::split_store(fd, env, inst, op)?,
                _ => return Ok(false),
            }
            op
        };
        fd.op_destroy(&env.view(), op)?; // Original op is now dead
        Ok(true)
    }

    /// Split every varnode that has the storage of `rec` (`splitRecord`).
    fn split_record(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, rec: &PreferSplitRecord) -> CoreResult<()> {
        let addr = rec.storage.addr();
        let size = rec.storage.size as i32;
        let mut pos = fd.graph.ir.vbank.begin_loc_size(size, &addr);
        let mut end = fd.graph.ir.vbank.end_loc_size(size, &addr);
        loop {
            let bank = &fd.graph.ir.vbank;
            let Some(vn) = bank.loc_iter(pos, end).next() else { break };
            let next = bank.loc_next(bank.loc_pos(vn));
            let mut inst = SplitInstance::new(vn, rec.splitoffset);
            if self.split_varnode(fd, env, &mut inst)? {
                // If we found something, regenerate iterators, as they may be stale
                let bank = &fd.graph.ir.vbank;
                pos = bank.begin_loc_size(size, &addr);
                end = bank.end_loc_size(size, &addr);
            } else {
                pos = next;
            }
        }
        Ok(())
    }

    /// Split every varnode with the storage of a record (`split`).
    ///
    /// # Errors
    /// An op or varnode of the function cannot be rewritten.
    pub fn split(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        for i in 0..self.records.len() {
            let rec = self.records[i];
            self.split_record(fd, env, &rec)?;
        }
        Ok(())
    }

    // ---- temporaries -----------------------------------------------------------------------------

    /// Check that the temporary `inst` is defined by one splittable op and read only by
    /// splittable ops (`testTemporary`).
    fn test_temporary(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, inst: &SplitInstance) -> bool {
        let Some(op) = fd.graph.ir.vbank[inst.vn].def() else { return false };
        match fd.graph.ir.obank[op].code() {
            OpCode::CpuiPiece => {
                if !Self::test_piece(fd, env, inst, op) {
                    return false;
                }
            }
            OpCode::CpuiLoad => {}
            OpCode::CpuiIntZext => {
                if !Self::test_zext(fd, env, inst, op) {
                    return false;
                }
            }
            _ => return false,
        }
        for &readop in fd.graph.ir.vbank[inst.vn].descend() {
            match fd.graph.ir.obank[readop].code() {
                OpCode::CpuiSubpiece => {
                    if !Self::test_subpiece(fd, inst, readop) {
                        return false;
                    }
                }
                OpCode::CpuiStore => {}
                _ => return false,
            }
        }
        true
    }

    /// Split the temporary `inst`, defined and read by ops `test_temporary` approved
    /// (`splitTemporary`).
    fn split_temporary(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, inst: &mut SplitInstance) -> CoreResult<()> {
        let vn = inst.vn;
        let op = fd.graph.ir.vbank[vn].def().ok_or_else(no_op_input)?;
        match fd.graph.ir.obank[op].code() {
            OpCode::CpuiPiece => Self::split_piece(fd, env, inst, op)?,
            OpCode::CpuiLoad => Self::split_load(fd, env, inst, op)?,
            OpCode::CpuiIntZext => self.split_zext(fd, env, inst, op)?,
            _ => {}
        }

        while let Some(&readop) = fd.graph.ir.vbank[vn].descend().first() {
            match fd.graph.ir.obank[readop].code() {
                OpCode::CpuiSubpiece => Self::split_subpiece(fd, env, inst, readop)?,
                OpCode::CpuiStore => {
                    Self::split_store(fd, env, inst, readop)?;
                    fd.op_destroy(&env.view(), readop)?;
                }
                // `test_temporary` allowed no other reader; stop rather than spin on it
                _ => return Err(CoreError::low("Preferred split temporary has an unexpected reader")),
            }
        }
        fd.op_destroy(&env.view(), op)
    }

    /// Split the temporaries connected to the `COPY`s that [`split`](Self::split) made
    /// (`splitAdditional`).
    ///
    /// # Errors
    /// An op or varnode of the function cannot be rewritten.
    pub fn split_additional(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut defops: Vec<OpId> = Vec::new();
        for &op in &self.tempsplits {
            // Look at everything connected to COPYs in `tempsplits`
            if fd.graph.ir.obank[op].is_dead() {
                continue;
            }
            let (Some(vn), Some(out)) = (fd.graph.ir.obank[op].input(0), fd.graph.ir.obank[op].output()) else {
                continue;
            };
            if let Some(defop) = fd.graph.ir.vbank[vn].def().filter(|_| fd.graph.ir.vbank[vn].is_written()) {
                if fd.graph.ir.obank[defop].code() == OpCode::CpuiSubpiece {
                    // SUBPIECEs flowing into the COPY
                    if let Some(invn) = fd.graph.ir.obank[defop].input(0) {
                        if Self::is_internal(fd, env, invn) {
                            defops.push(defop); // Might be from a temporary that needs further splitting
                        }
                    }
                }
            }
            for &defop in fd.graph.ir.vbank[out].descend() {
                if fd.graph.ir.obank[defop].code() == OpCode::CpuiPiece {
                    // COPY flowing into PIECEs
                    if let Some(outvn) = fd.graph.ir.obank[defop].output() {
                        if Self::is_internal(fd, env, outvn) {
                            defops.push(defop); // Might be to a temporary that needs further splitting
                        }
                    }
                }
            }
        }
        for op in defops {
            if fd.graph.ir.obank[op].is_dead() {
                continue;
            }
            match fd.graph.ir.obank[op].code() {
                OpCode::CpuiPiece => {
                    let Some(vn) = fd.graph.ir.obank[op].output() else { continue };
                    let slot = if Self::is_big_endian(fd, env, vn) { 0 } else { 1 };
                    let in_vn = fd.graph.ir.obank[op].input(slot).ok_or_else(no_op_input)?;
                    let splitoff = fd.graph.ir.vbank[in_vn].size();
                    let mut inst = SplitInstance::new(vn, splitoff);
                    if Self::test_temporary(fd, env, &inst) {
                        self.split_temporary(fd, env, &mut inst)?;
                    }
                }
                OpCode::CpuiSubpiece => {
                    let vn = fd.graph.ir.obank[op].input(0).ok_or_else(no_op_input)?;
                    let offvn = fd.graph.ir.obank[op].input(1).ok_or_else(no_op_input)?;
                    let outvn = fd.graph.ir.obank[op].output().ok_or_else(no_op_input)?;
                    let suboff = fd.graph.ir.vbank[offvn].offset() as i32;
                    let vsize = fd.graph.ir.vbank[vn].size();
                    let outsize = fd.graph.ir.vbank[outvn].size();
                    let splitoff = if Self::is_big_endian(fd, env, vn) {
                        if suboff == 0 {
                            vsize - outsize
                        } else {
                            vsize - suboff
                        }
                    } else if suboff == 0 {
                        outsize
                    } else {
                        suboff
                    };
                    let mut inst = SplitInstance::new(vn, splitoff);
                    if Self::test_temporary(fd, env, &inst) {
                        self.split_temporary(fd, env, &mut inst)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
