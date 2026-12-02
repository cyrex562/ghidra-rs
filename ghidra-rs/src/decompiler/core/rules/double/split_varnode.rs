//! `SplitVarnode` (`double.hh`/`double.cc`): a logical value whose storage is split between two
//! varnodes, and the helpers every double precision form uses. See `docs/decompiler-shapes.md`, S1.

use crate::decompiler::core::address::{calc_mask, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, BlockId, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, outp, po, vn};

/// A logical value whose storage is split between two varnodes.
///
/// This is usually a pair of varnodes `lo` and `hi` holding the least and most significant part of
/// the logical value. It is possible for the value to be a constant, in which case `lo` and `hi`
/// are `None` and `val` holds the constant. It is also possible for `hi` to be `None` by itself,
/// indicating that the most significant part is zero and the value is the zero extension of `lo`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SplitVarnode {
    lo: Option<VarnodeId>,
    hi: Option<VarnodeId>,
    whole: Option<VarnodeId>,
    defpoint: Option<OpId>,
    defblock: Option<BlockId>,
    val: u64,
    wholesize: i32,
}

/// Where in `bl`'s dominator chain does `target` appear (not counting `bl` itself)?
fn dominated_by(d: &Funcdata, mut bl: Option<BlockId>, target: Option<BlockId>) -> bool {
    while let Some(cur) = bl {
        bl = d.graph.blocks[cur].immed_dom();
        if bl.is_some() && bl == target {
            return true;
        }
    }
    false
}

impl SplitVarnode {
    /// An uninitialized `SplitVarnode`.
    pub fn new() -> Self {
        SplitVarnode::default()
    }

    /// A double precision constant of `sz` bytes (`SplitVarnode(int4,uintb)`).
    pub fn new_const(sz: i32, v: u64) -> Self {
        SplitVarnode { val: v, wholesize: sz, ..SplitVarnode::default() }
    }

    /// Construct from the `lo` and `hi` pieces (`SplitVarnode(Varnode *,Varnode *)`).
    pub fn from_pieces(d: &Funcdata, l: VarnodeId, h: VarnodeId) -> Self {
        let mut s = SplitVarnode::default();
        s.init_partial(d, vn(d, l).size() + vn(d, h).size(), l, Some(h));
        s
    }

    /// (Re)initialize `self` as a constant of `sz` bytes (`initPartial(int4,uintb)`).
    pub fn init_partial_const(&mut self, sz: i32, v: u64) {
        self.val = v;
        self.wholesize = sz;
        self.lo = None;
        self.hi = None;
        self.whole = None;
        self.defpoint = None;
        self.defblock = None;
    }

    /// (Re)initialize given varnode pieces (`initPartial(int4,Varnode *,Varnode *)`).
    ///
    /// The pieces can be constant, in which case a constant `SplitVarnode` is built from them. The
    /// most significant piece can be `None`, an implied zero.
    pub fn init_partial(&mut self, d: &Funcdata, sz: i32, l: VarnodeId, h: Option<VarnodeId>) {
        match h {
            None => {
                // hi is an implied zero
                self.hi = None;
                if vn(d, l).is_constant() {
                    self.val = vn(d, l).offset(); // Assume l is a constant
                    self.lo = None;
                } else {
                    self.lo = Some(l);
                }
            }
            Some(h) => {
                if vn(d, l).is_constant() && vn(d, h).is_constant() {
                    let mut val = vn(d, h).offset();
                    val = val.checked_shl((vn(d, l).size() * 8) as u32).unwrap_or(0);
                    val |= vn(d, l).offset();
                    self.val = val;
                    self.lo = None;
                    self.hi = None;
                } else {
                    self.lo = Some(l);
                    self.hi = Some(h);
                }
            }
        }
        self.wholesize = sz;
        self.whole = None;
        self.defpoint = None;
        self.defblock = None;
    }

    /// Fill in `lo`, `hi` and `whole`; the definition point remains uninitialized (`initAll`).
    pub fn init_all(&mut self, d: &Funcdata, w: VarnodeId, l: VarnodeId, h: Option<VarnodeId>) {
        self.wholesize = vn(d, w).size();
        self.lo = Some(l);
        self.hi = h;
        self.whole = Some(w);
        self.defpoint = None;
        self.defblock = None;
    }

    /// The first `SUBPIECE` of `w`'s readers that cuts a precision piece satisfying `want`.
    fn find_sibling_piece(d: &Funcdata, w: VarnodeId, mut want: impl FnMut(&Funcdata, OpId, VarnodeId) -> bool) -> Option<VarnodeId> {
        for &tmpop in vn(d, w).descend() {
            if code(d, tmpop) != OpCode::CpuiSubpiece {
                continue;
            }
            let Some(tmp) = po(d, tmpop).output() else { continue };
            if want(d, tmpop, tmp) {
                return Some(tmp);
            }
        }
        None
    }

    /// Verify that the given most significant piece is formed via `SUBPIECE` and search for the
    /// least significant piece being formed as a `SUBPIECE` of the same whole (`inHandHi`).
    pub fn in_hand_hi(&mut self, d: &Funcdata, h: VarnodeId) -> CoreResult<bool> {
        if !vn(d, h).is_precis_hi() {
            return Ok(false); // Check for mark, in order to have quick -false- in most cases
        }
        let Some(op) = def_of(d, h) else { return Ok(false) };
        if code(d, op) != OpCode::CpuiSubpiece {
            return Ok(false);
        }
        let w = inp(d, op, 0)?;
        if vn(d, inp(d, op, 1)?).offset() != (vn(d, w).size() - vn(d, h).size()) as u64 {
            return Ok(false);
        }
        let (wsize, hsize) = (vn(d, w).size(), vn(d, h).size());
        let found = Self::find_sibling_piece(d, w, |d, tmpop, tmplo| {
            vn(d, tmplo).is_precis_lo()
                && vn(d, tmplo).size() + hsize == wsize
                && po(d, tmpop).input(1).is_some_and(|c| vn(d, c).offset() == 0)
        });
        if let Some(lo) = found {
            // There could conceivably be more than one, but this shouldn't happen with CSE
            self.init_all(d, w, lo, Some(h));
            return Ok(true);
        }
        Ok(false)
    }

    /// Verify that the given least significant piece is formed via `SUBPIECE` and search for the
    /// most significant piece being formed as a `SUBPIECE` of the same whole (`inHandLo`).
    pub fn in_hand_lo(&mut self, d: &Funcdata, l: VarnodeId) -> CoreResult<bool> {
        if !vn(d, l).is_precis_lo() {
            return Ok(false);
        }
        let Some(op) = def_of(d, l) else { return Ok(false) };
        if code(d, op) != OpCode::CpuiSubpiece {
            return Ok(false);
        }
        let w = inp(d, op, 0)?;
        if vn(d, inp(d, op, 1)?).offset() != 0 {
            return Ok(false);
        }
        let (wsize, lsize) = (vn(d, w).size(), vn(d, l).size());
        let found = Self::find_sibling_piece(d, w, |d, tmpop, tmphi| {
            vn(d, tmphi).is_precis_hi()
                && vn(d, tmphi).size() + lsize == wsize
                && po(d, tmpop).input(1).is_some_and(|c| vn(d, c).offset() == lsize as u64)
        });
        if let Some(hi) = found {
            self.init_all(d, w, l, Some(hi));
            return Ok(true);
        }
        Ok(false)
    }

    /// Initialize given just the least significant piece, already marked as a piece: the `whole`
    /// it came from is found and the most significant piece is filled in if it can be found, else
    /// left `None` (`inHandLoNoHi`).
    pub fn in_hand_lo_no_hi(&mut self, d: &Funcdata, l: VarnodeId) -> CoreResult<bool> {
        if !vn(d, l).is_precis_lo() {
            return Ok(false);
        }
        let Some(op) = def_of(d, l) else { return Ok(false) };
        if code(d, op) != OpCode::CpuiSubpiece {
            return Ok(false);
        }
        if vn(d, inp(d, op, 1)?).offset() != 0 {
            return Ok(false);
        }
        let w = inp(d, op, 0)?;
        let (wsize, lsize) = (vn(d, w).size(), vn(d, l).size());
        let found = Self::find_sibling_piece(d, w, |d, tmpop, tmphi| {
            vn(d, tmphi).is_precis_hi()
                && vn(d, tmphi).size() + lsize == wsize
                && po(d, tmpop).input(1).is_some_and(|c| vn(d, c).offset() == lsize as u64)
        });
        self.init_all(d, w, l, found);
        Ok(true)
    }

    /// Initialize given the most significant piece, if it is concatenated immediately with its
    /// least significant piece. The `PIECE` and the matching least significant piece must be
    /// unique (`inHandHiOut`).
    pub fn in_hand_hi_out(&mut self, d: &Funcdata, h: VarnodeId) -> CoreResult<bool> {
        let mut found: Option<(VarnodeId, VarnodeId)> = None;
        for &pieceop in vn(d, h).descend() {
            if code(d, pieceop) != OpCode::CpuiPiece {
                continue;
            }
            if inp(d, pieceop, 0)? != h {
                continue;
            }
            let l = inp(d, pieceop, 1)?;
            if !vn(d, l).is_precis_lo() {
                continue;
            }
            if found.is_some() {
                return Ok(false); // Whole is not unique
            }
            found = Some((l, outp(d, pieceop)?));
        }
        match found {
            Some((lo, outvn)) => {
                self.init_all(d, outvn, lo, Some(h));
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Initialize given the least significant piece, if it is concatenated immediately with its
    /// most significant piece (`inHandLoOut`).
    pub fn in_hand_lo_out(&mut self, d: &Funcdata, l: VarnodeId) -> CoreResult<bool> {
        let mut found: Option<(VarnodeId, VarnodeId)> = None;
        for &pieceop in vn(d, l).descend() {
            if code(d, pieceop) != OpCode::CpuiPiece {
                continue;
            }
            if inp(d, pieceop, 1)? != l {
                continue;
            }
            let h = inp(d, pieceop, 0)?;
            if !vn(d, h).is_precis_hi() {
                continue;
            }
            if found.is_some() {
                return Ok(false); // Whole is not unique
            }
            found = Some((h, outp(d, pieceop)?));
        }
        match found {
            Some((hi, outvn)) => {
                self.init_all(d, outvn, l, Some(hi));
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Is `self` a constant (`isConstant`)?
    pub fn is_constant(&self) -> bool {
        self.lo.is_none()
    }

    /// Are both pieces initialized (`hasBothPieces`)?
    pub fn has_both_pieces(&self) -> bool {
        self.hi.is_some() && self.lo.is_some()
    }

    /// The size in bytes of the (virtual) whole (`getSize`).
    pub fn size(&self) -> i32 {
        self.wholesize
    }

    /// The least significant piece (`getLo`).
    pub fn lo(&self) -> Option<VarnodeId> {
        self.lo
    }

    /// The most significant piece (`getHi`).
    pub fn hi(&self) -> Option<VarnodeId> {
        self.hi
    }

    /// The varnode representing `self` as a whole (`getWhole`).
    pub fn whole(&self) -> Option<VarnodeId> {
        self.whole
    }

    /// The (final) defining op (`getDefPoint`).
    pub fn def_point(&self) -> Option<OpId> {
        self.defpoint
    }

    /// The defining basic block (`getDefBlock`).
    pub fn def_block(&self) -> Option<BlockId> {
        self.defblock
    }

    /// The value, assuming `self` is a constant (`getValue`).
    pub fn value(&self) -> u64 {
        self.val
    }

    /// Find the whole out of which `hi` and `lo` are split (`findWholeSplitToPieces`).
    fn find_whole_split_to_pieces(&mut self, d: &Funcdata) -> CoreResult<bool> {
        if self.whole.is_none() {
            let (Some(hi), Some(lo)) = (self.hi, self.lo) else { return Ok(false) };
            let Some(mut subhi) = def_of(d, hi) else { return Ok(false) };
            if code(d, subhi) == OpCode::CpuiCopy {
                // Go thru one level of copy, if the piece is addrtied
                let otherhi = inp(d, subhi, 0)?;
                let Some(o) = def_of(d, otherhi) else { return Ok(false) };
                subhi = o;
            }
            if code(d, subhi) != OpCode::CpuiSubpiece {
                return Ok(false);
            }
            if vn(d, inp(d, subhi, 1)?).offset() != (self.wholesize - vn(d, hi).size()) as u64 {
                return Ok(false);
            }
            let putative_whole = inp(d, subhi, 0)?;
            if vn(d, putative_whole).size() != self.wholesize {
                return Ok(false);
            }
            let Some(mut sublo) = def_of(d, lo) else { return Ok(false) };
            if code(d, sublo) == OpCode::CpuiCopy {
                let otherlo = inp(d, sublo, 0)?;
                let Some(o) = def_of(d, otherlo) else { return Ok(false) };
                sublo = o;
            }
            if code(d, sublo) != OpCode::CpuiSubpiece {
                return Ok(false);
            }
            if putative_whole != inp(d, sublo, 0)? {
                return Ok(false); // Doesn't match between pieces
            }
            if vn(d, inp(d, sublo, 1)?).offset() != 0 {
                return Ok(false);
            }
            self.whole = Some(putative_whole);
        }
        let Some(whole) = self.whole else { return Ok(false) };
        if vn(d, whole).is_written() {
            self.defpoint = vn(d, whole).def();
            self.defblock = self.defpoint.and_then(|o| po(d, o).parent());
        } else if vn(d, whole).is_input() {
            self.defpoint = None;
            self.defblock = None;
        }
        Ok(true)
    }

    /// Find the earliest op where both `lo` and `hi` are defined (`findDefinitionPoint`).
    ///
    /// `lo` and `hi` may be inputs with no defining op, in which case `defpoint` and `defblock` are
    /// `None`. Returns `false` if the `SplitVarnode` is only half constant or half input.
    fn find_definition_point(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let lo = self.lo.ok_or_else(|| CoreError::low("Split varnode has no low piece"))?;
        if let Some(hi) = self.hi {
            if vn(d, hi).is_constant() {
                return Ok(false); // If one but not both is constant
            }
        }
        if vn(d, lo).is_constant() {
            return Ok(false);
        }
        match self.hi {
            None => {
                // Implied zero extension
                if vn(d, lo).is_input() {
                    self.defblock = None;
                    self.defpoint = None;
                } else if let Some(op) = def_of(d, lo) {
                    self.defpoint = Some(op);
                    self.defblock = po(d, op).parent();
                } else {
                    return Ok(false);
                }
            }
            Some(hi) if vn(d, hi).is_written() => {
                let Some(lastop2) = def_of(d, lo) else { return Ok(false) }; // Do not allow mixed input/non-input pairs
                let mut lastop = def_of(d, hi).ok_or_else(|| CoreError::low("Written varnode without a definition"))?;
                self.defblock = po(d, lastop).parent();
                let otherblock = po(d, lastop2).parent();
                if self.defblock != otherblock {
                    self.defpoint = Some(lastop);
                    if dominated_by(d, self.defblock, otherblock) {
                        return Ok(true);
                    }
                    self.defblock = otherblock; // Try lo as final defining location
                    let otherblock = po(d, lastop).parent();
                    self.defpoint = Some(lastop2);
                    if dominated_by(d, self.defblock, otherblock) {
                        return Ok(true);
                    }
                    self.defblock = None;
                    return Ok(false); // Not defined in same basic block
                }
                if po(d, lastop2).order() > po(d, lastop).order() {
                    lastop = lastop2;
                }
                self.defpoint = Some(lastop);
            }
            Some(hi) if vn(d, hi).is_input() => {
                if !vn(d, lo).is_input() {
                    return Ok(false); // Do not allow mixed input/non-input pairs
                }
                self.defblock = None;
                self.defpoint = None;
            }
            Some(_) => {}
        }
        Ok(true)
    }

    /// If both pieces are written in the same block, the earlier of the two defining ops
    /// (`findEarliestSplitPoint`).
    pub fn find_earliest_split_point(&self, d: &Funcdata) -> Option<OpId> {
        let hiop = def_of(d, self.hi?)?;
        let loop_ = def_of(d, self.lo?)?;
        if po(d, loop_).parent() != po(d, hiop).parent() {
            return None;
        }
        Some(if po(d, loop_).order() < po(d, hiop).order() { loop_ } else { hiop })
    }

    /// Scan for a concatenation of `hi` and `lo`, in the correct significance order, in the block
    /// that defines them (`findWholeBuiltFromPieces`).
    fn find_whole_built_from_pieces(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let (Some(hi), Some(lo)) = (self.hi, self.lo) else { return Ok(false) };
        let bb: Option<BlockId> = if let Some(def) = def_of(d, lo) {
            po(d, def).parent()
        } else if vn(d, lo).is_input() {
            None
        } else {
            return Err(CoreError::low("Trying to find whole on free varnode"));
        };
        let mut res: Option<OpId> = None;
        for &op in vn(d, lo).descend() {
            if code(d, op) != OpCode::CpuiPiece {
                continue;
            }
            if inp(d, op, 0)? != hi {
                continue;
            }
            let parent = po(d, op).parent();
            match bb {
                Some(b) => {
                    if parent != Some(b) {
                        continue; // Not defined in earliest block
                    }
                }
                None => {
                    let is_entry = parent.is_some_and(|p| d.graph.blocks[p].is_entry_point());
                    if !is_entry {
                        continue;
                    }
                }
            }
            res = match res {
                None => Some(op),
                Some(r) => Some(if po(d, op).order() < po(d, r).order() { op } else { r }), // Find "earliest" whole
            };
        }
        match res {
            None => {
                self.whole = None;
                Ok(false)
            }
            Some(r) => {
                self.defpoint = Some(r);
                self.defblock = po(d, r).parent();
                self.whole = po(d, r).output();
                Ok(self.whole.is_some())
            }
        }
    }

    /// Does a whole varnode exist, or can one be created, before `existop` (`isWholeFeasible`)?
    pub fn is_whole_feasible(&mut self, d: &Funcdata, existop: OpId) -> CoreResult<bool> {
        if self.is_constant() {
            return Ok(true);
        }
        if let (Some(lo), Some(hi)) = (self.lo, self.hi) {
            if vn(d, lo).is_constant() != vn(d, hi).is_constant() {
                return Ok(false); // Mixed constant/non-constant
            }
        }
        if !self.find_whole_split_to_pieces(d)? && !self.find_whole_built_from_pieces(d)? && !self.find_definition_point(d)? {
            return Ok(false);
        }
        let Some(defblock) = self.defblock else { return Ok(true) };
        let curbl = po(d, existop).parent();
        if curbl == Some(defblock) {
            // If defined in same block as -existop- check PcodeOp ordering
            let defpoint = self.defpoint.ok_or_else(|| CoreError::low("Definition block without a definition point"))?;
            return Ok(po(d, defpoint).order() <= po(d, existop).order());
        }
        // Make sure defblock dominates the block containing -existop-
        Ok(dominated_by(d, curbl, Some(defblock)))
    }

    /// Like [`is_whole_feasible`](Self::is_whole_feasible), but the whole must be defined before
    /// the end of the basic block `bl` (`isWholePhiFeasible`).
    pub fn is_whole_phi_feasible(&mut self, d: &Funcdata, bl: BlockId) -> CoreResult<bool> {
        if self.is_constant() {
            return Ok(false);
        }
        if !self.find_whole_split_to_pieces(d)? && !self.find_whole_built_from_pieces(d)? && !self.find_definition_point(d)? {
            return Ok(false);
        }
        let Some(defblock) = self.defblock else { return Ok(true) };
        if bl == defblock {
            return Ok(true); // If defined in same block
        }
        Ok(dominated_by(d, Some(bl), Some(defblock)))
    }

    /// Create the `whole` varnode if it doesn't already exist (`findCreateWhole`): a constant, a
    /// `PIECE` of the two pieces, or an `INT_ZEXT` of `lo` if `hi` is `None`.
    ///
    /// Assumes [`is_whole_feasible`](Self::is_whole_feasible) returned `true`.
    pub fn find_create_whole(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        if self.is_constant() {
            self.whole = Some(d.new_constant(env, self.wholesize, self.val)?);
            return Ok(());
        }
        if let Some(lo) = self.lo {
            d.graph.ir.vbank[lo].set_precis_lo(); // Mark the pieces
        }
        if let Some(hi) = self.hi {
            d.graph.ir.vbank[hi].set_precis_hi();
        }
        if self.whole.is_some() {
            return Ok(()); // Already found the whole
        }
        let lo = self.lo.ok_or_else(|| CoreError::low("Split varnode has no low piece"))?;
        let mut topblock: Option<BlockId> = None;
        let addr = match self.defblock {
            Some(_) => {
                let dp = self.defpoint.ok_or_else(|| CoreError::low("Definition block without a definition point"))?;
                po(d, dp).addr()
            }
            None => {
                let top = d.graph.blocks.get_start_block(d.basic_blocks())?;
                topblock = Some(top);
                d.graph.blocks.get_start(top)
            }
        };
        let concatop;
        let whole;
        if let Some(hi) = self.hi {
            concatop = d.new_op(2, addr);
            whole = d.new_unique_out(env, self.wholesize, concatop)?; // Do we need to pick something other than a unique????
            d.op_set_opcode(concatop, OpCode::CpuiPiece);
            d.op_set_output(env, concatop, whole)?;
            d.op_set_input(env, concatop, hi, 0)?;
            d.op_set_input(env, concatop, lo, 1)?;
        } else {
            concatop = d.new_op(1, addr);
            whole = d.new_unique_out(env, self.wholesize, concatop)?;
            d.op_set_opcode(concatop, OpCode::CpuiIntZext);
            d.op_set_output(env, concatop, whole)?;
            d.op_set_input(env, concatop, lo, 0)?;
        }
        self.whole = Some(whole);
        match (self.defblock, topblock) {
            (Some(_), _) => {
                let dp = self.defpoint.ok_or_else(|| CoreError::low("Definition block without a definition point"))?;
                d.op_insert_after(concatop, dp)?;
            }
            (None, Some(top)) => d.op_insert_begin(concatop, top)?,
            (None, None) => {}
        }
        self.defpoint = Some(concatop);
        self.defblock = po(d, concatop).parent();
        Ok(())
    }

    /// Create a `whole` varnode that will be an op output (`findCreateOutputWhole`).
    pub fn find_create_output_whole(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let (lo, hi) = (self.lo.ok_or_else(|| CoreError::low("No low piece"))?, self.hi.ok_or_else(|| CoreError::low("No high piece"))?);
        d.graph.ir.vbank[lo].set_precis_lo(); // Mark the pieces
        d.graph.ir.vbank[hi].set_precis_hi();
        if self.whole.is_some() {
            return Ok(());
        }
        self.whole = Some(d.new_unique(env, self.wholesize, None)?);
        Ok(())
    }

    /// Create a `whole` from the pieces, respecting piece storage (`createJoinedWhole`): the same
    /// storage if the pieces are contiguous, otherwise a join address.
    pub fn create_joined_whole(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let (lo, hi) = (self.lo.ok_or_else(|| CoreError::low("No low piece"))?, self.hi.ok_or_else(|| CoreError::low("No high piece"))?);
        d.graph.ir.vbank[lo].set_precis_lo();
        d.graph.ir.vbank[hi].set_precis_hi();
        if self.whole.is_some() {
            return Ok(());
        }
        let newaddr = match Self::is_addr_tied_contiguous(d, &env.view(), lo, hi) {
            Some(a) => a,
            None => {
                let (hiaddr, hisz) = (vn(d, hi).addr(), vn(d, hi).size());
                let (loaddr, losz) = (vn(d, lo).addr(), vn(d, lo).size());
                let regs = env.arch.program();
                env.arch.spaces_mut().construct_join_address(regs, &hiaddr, hisz, &loaddr, losz)?
            }
        };
        let w = d.new_varnode(env, self.wholesize, &newaddr, None)?;
        d.graph.ir.vbank[w].set_write_mask();
        self.whole = Some(w);
        Ok(())
    }

    /// The `SUBPIECE` rebuild shared by [`build_lo_from_whole`](Self::build_lo_from_whole) and
    /// [`build_hi_from_whole`](Self::build_hi_from_whole): convert the op that defined a piece
    /// into a `SUBPIECE` of `whole` at byte `offset`.
    fn build_piece_from_whole(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        piece: VarnodeId,
        offset: u64,
        which: &str,
    ) -> CoreResult<()> {
        let pop = vn(d, piece).def().ok_or_else(|| CoreError::low(format!("Building {which} piece that was originally undefined")))?;
        let whole = self.whole.ok_or_else(|| CoreError::low("Building a piece of a whole that does not exist"))?;
        let c = d.new_constant(env, 4, offset)?;
        let inlist = [whole, c];
        match code(d, pop) {
            OpCode::CpuiMultiequal => {
                // When converting the MULTIEQUAL to a SUBPIECE, we need to reinsert the op so that we don't
                // get a break in the sequence of MULTIEQUALs at the beginning of the block
                let bl = po(d, pop).parent().ok_or_else(|| CoreError::low("MULTIEQUAL outside a block"))?;
                d.op_uninsert(pop)?;
                d.op_set_opcode(pop, OpCode::CpuiSubpiece);
                d.op_set_all_input(env, pop, &inlist)?;
                d.op_insert_begin(pop, bl)?;
            }
            OpCode::CpuiIndirect => {
                // When converting an INDIRECT to a SUBPIECE, we need to reinsert the op AFTER the affector
                let affector = op_from_iop_offset(vn(d, inp(d, pop, 1)?).offset());
                let alive = !po(d, affector).is_dead();
                if alive {
                    d.op_uninsert(pop)?;
                }
                d.op_set_opcode(pop, OpCode::CpuiSubpiece);
                d.op_set_all_input(env, pop, &inlist)?;
                if alive {
                    d.op_insert_after(pop, affector)?;
                }
            }
            _ => {
                d.op_set_opcode(pop, OpCode::CpuiSubpiece);
                d.op_set_all_input(env, pop, &inlist)?;
            }
        }
        Ok(())
    }

    /// Rebuild the least significant piece as a `SUBPIECE` of the `whole` (`buildLoFromWhole`).
    ///
    /// [`find_create_output_whole`](Self::find_create_output_whole) must already have been called.
    pub fn build_lo_from_whole(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let lo = self.lo.ok_or_else(|| CoreError::low("No low piece"))?;
        self.build_piece_from_whole(d, env, lo, 0, "low")
    }

    /// Rebuild the most significant piece as a `SUBPIECE` of the `whole` (`buildHiFromWhole`).
    pub fn build_hi_from_whole(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let (lo, hi) = (self.lo.ok_or_else(|| CoreError::low("No low piece"))?, self.hi.ok_or_else(|| CoreError::low("No high piece"))?);
        let off = vn(d, lo).size() as u64;
        self.build_piece_from_whole(d, env, hi, off, "low")
    }

    /// The point at which the output `whole` must exist (`findOutExist`).
    pub fn find_out_exist(&mut self, d: &Funcdata) -> CoreResult<Option<OpId>> {
        if self.find_whole_built_from_pieces(d)? {
            return Ok(self.defpoint);
        }
        Ok(self.find_earliest_split_point(d))
    }

    /// Is `self` a constant too big to be represented internally (`exceedsConstPrecision`)?
    pub fn exceeds_const_precision(&self) -> bool {
        self.is_constant() && self.wholesize as usize > std::mem::size_of::<u64>()
    }

    /// Do the (possibly dynamic) values of `vn1` plus `size1` and `vn2` agree
    /// (`adjacentOffsets`)? Constants compare directly; otherwise both must be `INT_ADD`s from a
    /// common ancestor.
    pub fn adjacent_offsets(d: &Funcdata, vn1: VarnodeId, vn2: VarnodeId, size1: u64) -> CoreResult<bool> {
        if vn(d, vn1).is_constant() {
            if !vn(d, vn2).is_constant() {
                return Ok(false);
            }
            return Ok(vn(d, vn1).offset().wrapping_add(size1) == vn(d, vn2).offset());
        }
        let Some(op2) = def_of(d, vn2) else { return Ok(false) };
        if code(d, op2) != OpCode::CpuiIntAdd {
            return Ok(false);
        }
        let op2c = inp(d, op2, 1)?;
        if !vn(d, op2c).is_constant() {
            return Ok(false);
        }
        let c2 = vn(d, op2c).offset();
        if inp(d, op2, 0)? == vn1 {
            return Ok(size1 == c2);
        }
        let Some(op1) = def_of(d, vn1) else { return Ok(false) };
        if code(d, op1) != OpCode::CpuiIntAdd {
            return Ok(false);
        }
        let op1c = inp(d, op1, 1)?;
        if !vn(d, op1c).is_constant() {
            return Ok(false);
        }
        let c1 = vn(d, op1c).offset();
        if inp(d, op1, 0)? != inp(d, op2, 0)? {
            return Ok(false);
        }
        Ok(c1.wrapping_add(size1) == c2)
    }

    /// Verify that the pointers of two `LOAD`s or two `STORE`s address contiguous memory
    /// (`testContiguousPointers`). `most` refers to the most significant region, `least` to the
    /// least. On success the ops are returned sorted by address as `(first, second, space)`.
    pub fn test_contiguous_pointers(
        d: &Funcdata,
        spaces: &AddrSpaceManager,
        most: OpId,
        least: OpId,
    ) -> CoreResult<Option<(OpId, OpId, crate::decompiler::core::space::SpaceId)>> {
        let spc = vn(d, inp(d, least, 0)?).space_from_const();
        if vn(d, inp(d, most, 0)?).space_from_const() != spc {
            return Ok(None);
        }
        let (first, second) = if spaces.space(spc).is_big_endian() { (most, least) } else { (least, most) }; // Convert significance order to address order
        let firstptr = inp(d, first, 1)?;
        if vn(d, firstptr).is_free() {
            return Ok(None);
        }
        let sizeres = if code(d, first) == OpCode::CpuiLoad {
            vn(d, outp(d, first)?).size() // # of bytes read by lowest address load
        } else {
            vn(d, inp(d, first, 2)?).size() // STORE
        };
        // Check if the loads are adjacent to each other
        if Self::adjacent_offsets(d, firstptr, inp(d, second, 1)?, sizeres as u64)? {
            Ok(Some((first, second, spc)))
        } else {
            Ok(None)
        }
    }

    /// Can the two address tied pieces be melded into a contiguous storage location? Returns the
    /// start of the range (`isAddrTiedContiguous`).
    pub fn is_addr_tied_contiguous(d: &Funcdata, env: &FuncEnv<'_, '_>, lo: VarnodeId, hi: VarnodeId) -> Option<Address> {
        let (l, h) = (vn(d, lo), vn(d, hi));
        if !l.is_addr_tied() || !h.is_addr_tied() {
            return None;
        }
        // Make sure there is no explicit symbol that would prevent the pieces from being joined
        match (l.symbol_entry(), h.symbol_entry()) {
            (None, None) => {}
            (Some(el), Some(eh)) => {
                if env.db.entry(el).symbol() != env.db.entry(eh).symbol() {
                    return None; // They are part of different symbols
                }
            }
            _ => return None, // One is marked with a symbol, the other is not
        }
        let spc = l.space();
        if spc != h.space() {
            return None;
        }
        let (looffset, hioffset) = (l.offset(), h.offset());
        if env.arch.spaces().space(spc).is_big_endian() {
            if hioffset >= looffset || hioffset.wrapping_add(h.size() as u64) != looffset {
                return None;
            }
            Some(h.addr())
        } else {
            if looffset >= hioffset || looffset.wrapping_add(l.size() as u64) != hioffset {
                return None;
            }
            Some(l.addr())
        }
    }

    /// All the possible pairs that contain the same logical value as the whole `w`
    /// (`wholeList`). At least one piece must be a `SUBPIECE` of `w` marked as a precision piece.
    pub fn whole_list(d: &Funcdata, env: &FuncEnv<'_, '_>, w: VarnodeId) -> CoreResult<Vec<SplitVarnode>> {
        let mut basic = SplitVarnode { whole: Some(w), wholesize: vn(d, w).size(), ..SplitVarnode::default() };
        let mut res = 0;
        for &subop in vn(d, w).descend() {
            if code(d, subop) != OpCode::CpuiSubpiece {
                continue;
            }
            let v = outp(d, subop)?;
            if vn(d, v).is_precis_hi() {
                if vn(d, inp(d, subop, 1)?).offset() != (basic.wholesize - vn(d, v).size()) as u64 {
                    continue;
                }
                basic.hi = Some(v);
                res |= 2;
            } else if vn(d, v).is_precis_lo() {
                if vn(d, inp(d, subop, 1)?).offset() != 0 {
                    continue;
                }
                basic.lo = Some(v);
                res |= 1;
            }
        }
        let mut splitvec = Vec::new();
        if res == 0 {
            return Ok(splitvec);
        }
        if let (3, Some(lo), Some(hi)) = (res, basic.lo, basic.hi) {
            if vn(d, lo).size() + vn(d, hi).size() != basic.wholesize {
                return Ok(splitvec);
            }
        }
        splitvec.push(basic);
        Self::find_copies(d, env, &basic, &mut splitvec)?;
        Ok(splitvec)
    }

    /// Find copies of the pieces of `in_`: each piece `COPY`ed within one basic block to contiguous
    /// storage makes a new `SplitVarnode` out of the `COPY` outputs (`findCopies`).
    pub fn find_copies(d: &Funcdata, env: &FuncEnv<'_, '_>, in_: &SplitVarnode, splitvec: &mut Vec<SplitVarnode>) -> CoreResult<()> {
        let (Some(lo), Some(hi)) = (in_.lo, in_.hi) else { return Ok(()) };
        for &loop_ in vn(d, lo).descend() {
            if code(d, loop_) != OpCode::CpuiCopy {
                continue;
            }
            let locpy = outp(d, loop_)?;
            let spaces = env.arch.spaces();
            let lov = vn(d, locpy);
            let addr = if lov.addr().is_big_endian(spaces) {
                // Calculate address of hi part
                lov.addr().sub(spaces, vn(d, hi).size() as i64)
            } else {
                lov.addr().add(spaces, lov.size() as i64)
            };
            for &hiop in vn(d, hi).descend() {
                if code(d, hiop) != OpCode::CpuiCopy {
                    continue;
                }
                let hicpy = outp(d, hiop)?;
                if vn(d, hicpy).addr() != addr {
                    continue;
                }
                if po(d, hiop).parent() != po(d, loop_).parent() {
                    continue;
                }
                let mut newsplit = SplitVarnode::default();
                let whole = in_.whole.ok_or_else(|| CoreError::low("Split varnode list without a whole"))?;
                newsplit.init_all(d, whole, locpy, Some(hicpy));
                splitvec.push(newsplit);
            }
        }
        Ok(())
    }

    /// For the `CBRANCH` `boolop`, the `(true, false)` fall-through blocks, taking the boolean
    /// flip of the op and the caller's `flip` into account (`getTrueFalse`).
    pub fn get_true_false(d: &Funcdata, boolop: OpId, flip: bool) -> CoreResult<(BlockId, BlockId)> {
        let parent = po(d, boolop).parent().ok_or_else(|| CoreError::low("CBRANCH outside a block"))?;
        let b = &d.graph.blocks[parent];
        if b.size_out() != 2 {
            return Err(CoreError::low("CBRANCH block does not have two exits"));
        }
        let (trueblock, falseblock) = (b.true_out(), b.false_out());
        if po(d, boolop).is_boolean_flip() != flip {
            Ok((falseblock, trueblock))
        } else {
            Ok((trueblock, falseblock))
        }
    }

    /// Does the block containing `branchop` perform no other operation than the branch and the
    /// op producing its boolean (`otherwiseEmpty`)?
    pub fn otherwise_empty(d: &Funcdata, branchop: OpId) -> CoreResult<bool> {
        let bl = po(d, branchop).parent().ok_or_else(|| CoreError::low("CBRANCH outside a block"))?;
        if d.graph.blocks[bl].size_in() != 1 {
            return Ok(false);
        }
        let otherop = def_of(d, inp(d, branchop, 1)?);
        for op in d.graph.blocks.iter_ops(bl, &d.graph.ir.obank) {
            if Some(op) == otherop || op == branchop {
                continue;
            }
            return Ok(false);
        }
        Ok(true)
    }

    /// Is `op` an `INT_MULT` by the constant -1 (`verifyMultNegOne`)?
    pub fn verify_mult_neg_one(d: &Funcdata, op: OpId) -> CoreResult<bool> {
        if code(d, op) != OpCode::CpuiIntMult {
            return Ok(false);
        }
        let in1 = inp(d, op, 1)?;
        if !vn(d, in1).is_constant() {
            return Ok(false);
        }
        Ok(vn(d, in1).offset() == calc_mask(vn(d, in1).size()))
    }

    /// Generic checks that the logical version of a binary double precision op can be created:
    /// the input and output wholes must exist or be creatable. Returns the first op where the
    /// output whole must exist (`prepareBinaryOp`).
    pub fn prepare_binary_op(
        d: &Funcdata,
        out: &mut SplitVarnode,
        in1: &mut SplitVarnode,
        in2: &mut SplitVarnode,
    ) -> CoreResult<Option<OpId>> {
        let Some(existop) = out.find_out_exist(d)? else { return Ok(None) }; // Find point where output whole needs to exist
        if !in1.is_whole_feasible(d, existop)? || !in2.is_whole_feasible(d, existop)? {
            return Ok(None);
        }
        Ok(Some(existop))
    }

    /// Rewrite a double precision binary operation, replacing the pieces with unified varnodes
    /// (`createBinaryOp`). The checks of [`prepare_binary_op`](Self::prepare_binary_op) must have
    /// passed.
    pub fn create_binary_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        out: &mut SplitVarnode,
        in1: &mut SplitVarnode,
        in2: &mut SplitVarnode,
        existop: OpId,
        opc: OpCode,
    ) -> CoreResult<()> {
        out.find_create_output_whole(d, env)?;
        in1.find_create_whole(d, env)?;
        in2.find_create_whole(d, env)?;
        let (outw, w1, w2) = (whole_of(out)?, whole_of(in1)?, whole_of(in2)?);
        if code(d, existop) != OpCode::CpuiPiece {
            // If the output whole didn't previously exist
            let newop = d.new_op(2, po(d, existop).addr()); // new op which creates the output whole
            d.op_set_opcode(newop, opc);
            d.op_set_output(env, newop, outw)?;
            d.op_set_input(env, newop, w1, 0)?;
            d.op_set_input(env, newop, w2, 1)?;
            d.op_insert_before(newop, existop)?;
            out.build_lo_from_whole(d, env)?;
            out.build_hi_from_whole(d, env)?;
        } else {
            // The whole previously existed
            d.op_set_opcode(existop, opc); // our new op replaces the op previously defining the output whole
            d.op_set_input(env, existop, w1, 0)?;
            d.op_set_input(env, existop, w2, 1)?;
        }
        Ok(())
    }

    /// Generic checks for a double precision shift: the whole of the (first) input must be
    /// creatable. Returns the op where the output whole must exist (`prepareShiftOp`).
    pub fn prepare_shift_op(d: &Funcdata, out: &mut SplitVarnode, in_: &mut SplitVarnode) -> CoreResult<Option<OpId>> {
        let Some(existop) = out.find_out_exist(d)? else { return Ok(None) };
        if !in_.is_whole_feasible(d, existop)? {
            return Ok(None);
        }
        Ok(Some(existop))
    }

    /// Rewrite a double precision shift, replacing the pieces with unified varnodes
    /// (`createShiftOp`). The shift amount is not treated as a double precision variable.
    pub fn create_shift_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        out: &mut SplitVarnode,
        in_: &mut SplitVarnode,
        sa: VarnodeId,
        existop: OpId,
        opc: OpCode,
    ) -> CoreResult<()> {
        out.find_create_output_whole(d, env)?;
        in_.find_create_whole(d, env)?;
        let mut sa = sa;
        if vn(d, sa).is_constant() {
            let (s, o) = (vn(d, sa).size(), vn(d, sa).offset());
            sa = d.new_constant(env, s, o)?;
        }
        let (outw, inw) = (whole_of(out)?, whole_of(in_)?);
        if code(d, existop) != OpCode::CpuiPiece {
            // If the output whole didn't previously exist
            let newop = d.new_op(2, po(d, existop).addr());
            d.op_set_opcode(newop, opc);
            d.op_set_output(env, newop, outw)?;
            d.op_set_input(env, newop, inw, 0)?;
            d.op_set_input(env, newop, sa, 1)?;
            d.op_insert_before(newop, existop)?;
            out.build_lo_from_whole(d, env)?;
            out.build_hi_from_whole(d, env)?;
        } else {
            // The whole previously existed, we remake the defining op
            d.op_set_opcode(existop, opc);
            d.op_set_input(env, existop, inw, 0)?;
            d.op_set_input(env, existop, sa, 1)?;
        }
        Ok(())
    }

    /// Rewrite a double precision boolean op, replacing the input pieces with unified varnodes
    /// and updating the op-code; the output is not affected (`replaceBoolOp`).
    pub fn replace_bool_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        boolop: OpId,
        in1: &mut SplitVarnode,
        in2: &mut SplitVarnode,
        opc: OpCode,
    ) -> CoreResult<()> {
        in1.find_create_whole(d, env)?;
        in2.find_create_whole(d, env)?;
        d.op_set_opcode(boolop, opc);
        d.op_set_input(env, boolop, whole_of(in1)?, 0)?;
        d.op_set_input(env, boolop, whole_of(in2)?, 1)?;
        Ok(())
    }

    /// Can the whole varnodes of a double precision compare be created before `testop`
    /// (`prepareBoolOp`)?
    pub fn prepare_bool_op(d: &Funcdata, in1: &mut SplitVarnode, in2: &mut SplitVarnode, testop: OpId) -> CoreResult<bool> {
        Ok(in1.is_whole_feasible(d, testop)? && in2.is_whole_feasible(d, testop)?)
    }

    /// Create a new compare op on the wholes of `in1` and `in2`, replacing the boolean input of
    /// `cbranch` (`createBoolOp`).
    pub fn create_bool_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        cbranch: OpId,
        in1: &mut SplitVarnode,
        in2: &mut SplitVarnode,
        opc: OpCode,
    ) -> CoreResult<()> {
        let mut addrop = cbranch;
        let boolvn = inp(d, cbranch, 1)?;
        if let Some(def) = def_of(d, boolvn) {
            addrop = def; // Use the address of the comparison operator
        }
        in1.find_create_whole(d, env)?;
        in2.find_create_whole(d, env)?;
        let newop = d.new_op(2, po(d, addrop).addr());
        d.op_set_opcode(newop, opc);
        let newbool = d.new_unique_out(env, 1, newop)?;
        d.op_set_input(env, newop, whole_of(in1)?, 0)?;
        d.op_set_input(env, newop, whole_of(in2)?, 1)?;
        d.op_insert_before(newop, cbranch)?;
        d.op_set_input(env, cbranch, newbool, 1)?; // CBRANCH now determined by new compare
        Ok(())
    }

    /// Can the logical version of a `MULTIEQUAL` be created? Returns the first op where the
    /// output whole must exist (`preparePhiOp`).
    pub fn prepare_phi_op(d: &Funcdata, out: &mut SplitVarnode, inlist: &mut [SplitVarnode]) -> CoreResult<Option<OpId>> {
        let Some(existop) = out.find_earliest_split_point(d) else { return Ok(None) }; // Point where output whole needs to exist
        // existop should always be a MULTIEQUAL defining one of the pieces
        if code(d, existop) != OpCode::CpuiMultiequal {
            return Err(CoreError::low("Trying to create phi-node double precision op with phi-node pieces"));
        }
        let bl = po(d, existop).parent().ok_or_else(|| CoreError::low("MULTIEQUAL outside a block"))?;
        for (i, sv) in inlist.iter_mut().enumerate() {
            let inbl = d.graph.blocks[bl].in_block(i);
            if !sv.is_whole_phi_feasible(d, inbl)? {
                return Ok(None);
            }
        }
        Ok(Some(existop))
    }

    /// Rewrite a double precision `MULTIEQUAL`, replacing the pieces with unified varnodes
    /// (`createPhiOp`). A new op is made even if the output whole already exists, because the
    /// `MULTIEQUAL` has many placement constraints.
    pub fn create_phi_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        out: &mut SplitVarnode,
        inlist: &mut [SplitVarnode],
        existop: OpId,
    ) -> CoreResult<()> {
        out.find_create_output_whole(d, env)?;
        for sv in inlist.iter_mut() {
            sv.find_create_whole(d, env)?;
        }
        let newop = d.new_op(inlist.len(), po(d, existop).addr());
        d.op_set_opcode(newop, OpCode::CpuiMultiequal);
        d.op_set_output(env, newop, whole_of(out)?)?;
        for (i, sv) in inlist.iter().enumerate() {
            d.op_set_input(env, newop, whole_of(sv)?, i)?;
        }
        d.op_insert_before(newop, existop)?;
        out.build_lo_from_whole(d, env)?;
        out.build_hi_from_whole(d, env)?;
        Ok(())
    }

    /// Can the whole input of a double precision `INDIRECT` be created before `affector`
    /// (`prepareIndirectOp`)?
    pub fn prepare_indirect_op(d: &Funcdata, in_: &mut SplitVarnode, affector: OpId) -> CoreResult<bool> {
        in_.is_whole_feasible(d, affector)
    }

    /// Rewrite a double precision `INDIRECT`, replacing the pieces with unified varnodes
    /// (`replaceIndirectOp`).
    pub fn replace_indirect_op(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        out: &mut SplitVarnode,
        in_: &mut SplitVarnode,
        affector: OpId,
    ) -> CoreResult<()> {
        out.create_joined_whole(d, env)?;
        in_.find_create_whole(d, env)?;
        let newop = d.new_op(2, po(d, affector).addr());
        d.op_set_opcode(newop, OpCode::CpuiIndirect);
        d.op_set_output(env, newop, whole_of(out)?)?;
        d.op_set_input(env, newop, whole_of(in_)?, 0)?;
        let iop = d.new_varnode_iop(env, affector)?;
        d.op_set_input(env, newop, iop, 1)?;
        d.op_insert_before(newop, affector)?;
        out.build_lo_from_whole(d, env)?;
        out.build_hi_from_whole(d, env)?;
        Ok(())
    }

    /// Rewrite the double precision version of a `COPY` to an address forced varnode
    /// (`replaceCopyForce`). The logical input must already exist; the original `COPY` pieces are
    /// destroyed.
    pub fn replace_copy_force(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        addr: &Address,
        in_: &SplitVarnode,
        copylo: OpId,
        copyhi: OpId,
    ) -> CoreResult<()> {
        let mut in_vn = whole_of(in_)?;
        let return_form = po(d, copyhi).is_return_copy();
        if return_form && vn(d, in_vn).addr() != *addr {
            // Placeholder for global propagation past a RETURN needs an additional COPY
            let mut other_point1 = def_of(d, inp(d, copyhi, 0)?).ok_or_else(|| CoreError::low("Return COPY input is not written"))?;
            let other_point2 = def_of(d, inp(d, copylo, 0)?).ok_or_else(|| CoreError::low("Return COPY input is not written"))?;
            // We know these are COPYs in the same basic block. Compute the later one.
            if po(d, other_point1).order() < po(d, other_point2).order() {
                other_point1 = other_point2;
            }
            let other_copy = d.new_op(1, po(d, other_point1).addr());
            d.op_set_opcode(other_copy, OpCode::CpuiCopy);
            let v = d.new_varnode_out(env, in_.size(), addr, other_copy)?;
            d.op_set_input(env, other_copy, in_vn, 0)?;
            d.op_insert_before(other_copy, other_point1)?;
            in_vn = v;
        }
        let whole_copy = d.new_op(1, po(d, copyhi).addr());
        d.op_set_opcode(whole_copy, OpCode::CpuiCopy);
        let out_vn = d.new_varnode_out(env, in_.size(), addr, whole_copy)?;
        d.graph.ir.vbank[out_vn].set_addr_force();
        if return_form {
            d.mark_return_copy(whole_copy);
        }
        d.op_set_input(env, whole_copy, in_vn, 0)?;
        d.op_insert_before(whole_copy, copyhi)?;
        d.op_destroy(&env.view(), copyhi)?; // Destroy the original COPYs. Outputs have no descendants.
        d.op_destroy(&env.view(), copylo)?;
        Ok(())
    }

    /// Try to perform one transform on a logical double precision operation, given the specific
    /// input `in_`: every form is lined up against the input and the first that matches has its
    /// transform performed. Returns the number of transforms applied, 0 or 1 (`applyRuleIn`).
    pub fn apply_rule_in(in_: &SplitVarnode, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        use super::arith_forms::{AddForm, LogicalForm, MultForm, ShiftForm, SubForm};
        use super::compare_forms::{Equal1Form, Equal2Form, Equal3Form, LessConstForm, LessThreeWay};
        use super::flow_forms::{CopyForceForm, IndirectForm, PhiForm};
        for i in 0..2 {
            let Some(v) = (if i == 0 { in_.hi } else { in_.lo }) else { continue };
            let workishi = i == 0;
            let readers: Vec<OpId> = vn(d, v).descend().to_vec();
            for workop in readers {
                let matched = match code(d, workop) {
                    OpCode::CpuiIntAdd => {
                        AddForm::default().apply_rule(in_, workop, workishi, d, env)?
                            || SubForm::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntAnd => {
                        Equal3Form::default().apply_rule(in_, workop, workishi, d, env)?
                            || LogicalForm::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntOr | OpCode::CpuiIntXor => LogicalForm::default().apply_rule(in_, workop, workishi, d, env)?,
                    OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => {
                        LessThreeWay::default().apply_rule(in_, workop, workishi, d, env)?
                            || Equal1Form::default().apply_rule(in_, workop, workishi, d, env)?
                            || Equal2Form::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntLess | OpCode::CpuiIntLessequal => {
                        LessThreeWay::default().apply_rule(in_, workop, workishi, d, env)?
                            || LessConstForm::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntSless | OpCode::CpuiIntSlessequal => {
                        LessConstForm::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntLeft => ShiftForm::default().apply_rule_left(in_, workop, workishi, d, env)?,
                    OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                        ShiftForm::default().apply_rule_right(in_, workop, workishi, d, env)?
                    }
                    OpCode::CpuiIntMult => MultForm::default().apply_rule(in_, workop, workishi, d, env)?,
                    OpCode::CpuiMultiequal => PhiForm::default().apply_rule(in_, workop, workishi, d, env)?,
                    OpCode::CpuiIndirect => IndirectForm::default().apply_rule(in_, workop, workishi, d, env)?,
                    OpCode::CpuiCopy => {
                        let force = po(d, workop).output().is_some_and(|o| vn(d, o).is_addr_force());
                        force && CopyForceForm::default().apply_rule(in_, workop, workishi, d, env)?
                    }
                    _ => false,
                };
                if matched {
                    return Ok(1);
                }
            }
        }
        Ok(0)
    }
}

/// The `whole` of `s`, which every builder has already created.
fn whole_of(s: &SplitVarnode) -> CoreResult<VarnodeId> {
    s.whole.ok_or_else(|| CoreError::low("Split varnode has no whole"))
}

/// The type of the storage space of a varnode, for the forms that test `IPTR_IOP`/`IPTR_INTERNAL`.
pub(super) fn space_type_of(d: &Funcdata, env: &FuncEnv<'_, '_>, v: VarnodeId) -> SpaceType {
    env.arch.spaces().space(vn(d, v).space()).space_type()
}
