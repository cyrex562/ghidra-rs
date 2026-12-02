//! Basic blocks of p-code ops (`block.cc`: `BlockBasic`).
//!
//! The data of a basic block is a [`BlockBasic`](super::flow_block::BlockBasic): the ends of the
//! op list and the original address range. The methods are on [`BlockArena`], taking the block's
//! [`BlockId`] first. Those that look at ops take the op arena
//! ([`PcodeOpBank`]); those that also look at varnodes take the [`IrGraph`]. The ops hold the
//! list links, so inserting into or removing from a block's list also needs the op arena mutably.
//!
//! Not ported here: `flipInPlaceTest` and `finalTransform`, which call
//! `Funcdata::opFlipInPlaceTest` and `opNormalizeFlip` (D14/D20); `printRaw` and
//! `printRawImpliedGoto` (print layer); `encodeBody`/`decodeBody` (marshalling).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::opcodes::op_code::OpCode;

use super::block_arena::BlockArena;
use super::flow_block::{block_flags as bf, BlockBasic, BlockKind};
use super::ids::{BlockId, OpId, VarnodeId};
use super::op_bank::{ChainIter, OpList, PcodeOpBank};
use super::op_flags::{op_addl_flags as af, op_flags as of};
use super::op_graph::IrGraph;
use super::pcode_op::Chain;

impl BlockArena {
    fn basic_ref(&self, blk: BlockId) -> CoreResult<&BlockBasic> {
        self[blk].as_basic().ok_or_else(|| CoreError::low("Block is not a basic block"))
    }

    fn basic_mut(&mut self, blk: BlockId) -> CoreResult<&mut BlockBasic> {
        self[blk].as_basic_mut().ok_or_else(|| CoreError::low("Block is not a basic block"))
    }

    /// The ends of the op list of a basic block (`op`); an empty list for any other block.
    pub fn op_list(&self, blk: BlockId) -> OpList {
        self[blk].as_basic().map(|b| b.ops).unwrap_or_default()
    }

    /// Iterate the ops of a basic block in order (`beginOp`/`endOp`).
    pub fn iter_ops<'a>(&self, blk: BlockId, obank: &'a PcodeOpBank) -> ChainIter<'a> {
        obank.chain_iter(&self.op_list(blk), Chain::Basic)
    }

    /// Does the block contain no ops (`emptyOp`)?
    pub fn empty_op(&self, blk: BlockId) -> bool {
        self.op_list(blk).is_empty()
    }

    // ---- editing ------------------------------------------------------------------------------

    /// Insert `op` into basic block `blk` immediately before `before` (at the end if `None`)
    /// (`BlockBasic::insert`). The op's parent is set, and its `SeqNum::order` is chosen to sit
    /// between its neighbours; if there is no room the order of every op in the block is
    /// recalculated ([`set_order`](Self::set_order)). Inserting a `BRANCHIND` marks the block as a
    /// switch.
    ///
    /// The caller moves the op from the dead list ([`PcodeOpBank::mark_alive`]).
    ///
    /// # Errors
    /// `blk` is not a basic block.
    pub fn insert_op(
        &mut self,
        blk: BlockId,
        before: Option<OpId>,
        op: OpId,
        obank: &mut PcodeOpBank,
    ) -> CoreResult<()> {
        obank[op].set_parent(Some(blk));
        let list = &mut self.basic_mut(blk)?.ops;
        obank.chain_insert(list, Chain::Basic, before, op);
        let ordbefore = match obank.chain_prev(op, Chain::Basic) {
            None => 2, // This is minimum possible order val
            Some(prev) => obank[prev].order(),
        };
        let ordafter = match before {
            None => {
                let after = ordbefore.wrapping_add(0x100_0000);
                if after <= ordbefore {
                    u32::MAX
                } else {
                    after
                }
            }
            Some(b) => obank[b].order(),
        };
        if ordafter.wrapping_sub(ordbefore) <= 1 {
            self.set_order(blk, obank)?;
        } else {
            obank[op].set_order(ordafter / 2 + ordbefore / 2); // Beware overflow
        }
        if obank[op].is_branch() && obank[op].code() == OpCode::CpuiBranchind {
            self[blk].flags |= bf::SWITCH_OUT;
        }
        Ok(())
    }

    /// Remove `op`, which must be in the block, from the block's op list (`removeOp`). The op's
    /// parent is cleared; the caller moves it to the dead list.
    ///
    /// # Errors
    /// `blk` is not a basic block.
    pub fn remove_op(&mut self, blk: BlockId, op: OpId, obank: &mut PcodeOpBank) -> CoreResult<()> {
        obank[op].set_parent(None);
        let list = &mut self.basic_mut(blk)?.ops;
        obank.chain_remove(list, Chain::Basic, op);
        Ok(())
    }

    /// Move every op of basic block `src` to the end of basic block `blk`, resetting their
    /// parent, then respace the order numbers of `blk` (the op-list splice of
    /// `Funcdata::spliceBlockBasic`). `src` is left empty.
    ///
    /// # Errors
    /// Either block is not a basic block.
    pub fn splice_ops(&mut self, blk: BlockId, src: BlockId, obank: &mut PcodeOpBank) -> CoreResult<()> {
        self.basic_ref(blk)?;
        let ops: Vec<OpId> = obank.chain_iter(&self.basic_ref(src)?.ops, Chain::Basic).collect();
        for op in ops {
            self.remove_op(src, op, obank)?;
            obank[op].set_parent(Some(blk)); // Reset ops parent to -blk-
            let list = &mut self.basic_mut(blk)?.ops;
            obank.chain_insert(list, Chain::Basic, None, op);
        }
        self.set_order(blk, obank) // Reset the seqnum ordering on all the ops
    }

    /// Reset the `SeqNum::order` of every op in the block so they are evenly spread over the
    /// range of `u32`, mirroring the order of the list (`setOrder`). Called when an insertion
    /// finds no room between two orders.
    ///
    /// # Errors
    /// `blk` is not a basic block.
    pub fn set_order(&self, blk: BlockId, obank: &mut PcodeOpBank) -> CoreResult<()> {
        let list = self.basic_ref(blk)?.ops;
        let ops: Vec<OpId> = obank.chain_iter(&list, Chain::Basic).collect();
        if ops.is_empty() {
            return Ok(());
        }
        let step = u32::MAX / ops.len() as u32 - 1;
        let mut count = 0u32;
        for op in ops {
            count += step;
            obank[op].set_order(count);
        }
        Ok(())
    }

    /// Set the original address range of the block, from the first to the last instruction
    /// (`setInitialRange`).
    ///
    /// # Errors
    /// `blk` is not a basic block.
    pub fn set_initial_range(&mut self, blk: BlockId, beg: Address, end: Address) -> CoreResult<()> {
        let cover = &mut self.basic_mut(blk)?.cover;
        cover.clear();
        cover.insert_range(beg.space, beg.offset, end.offset);
        Ok(())
    }

    /// Copy the address ranges of basic block `src` into `blk` (`copyRange`).
    ///
    /// # Errors
    /// Either block is not a basic block.
    pub fn copy_range(&mut self, blk: BlockId, src: BlockId) -> CoreResult<()> {
        let cover = self.basic_ref(src)?.cover.clone();
        self.basic_mut(blk)?.cover = cover;
        Ok(())
    }

    /// Merge the address ranges of basic block `src` into `blk` (`mergeRange`).
    ///
    /// # Errors
    /// Either block is not a basic block.
    pub fn merge_range(&mut self, blk: BlockId, src: BlockId) -> CoreResult<()> {
        let cover = self.basic_ref(src)?.cover.clone();
        self.basic_mut(blk)?.cover.merge(&cover);
        Ok(())
    }

    // ---- address queries ----------------------------------------------------------------------

    /// Is the address in the original range of basic block `blk` (`contains`)?
    pub fn contains_addr(&self, blk: BlockId, addr: Address) -> bool {
        self[blk].as_basic().is_some_and(|b| b.cover.in_range(&addr, 1))
    }

    /// The address of the (original) first operation to execute (`getEntryAddr`). Relies slightly
    /// on normal semantics: when instructions fall through, the address increases. An invalid
    /// address if the block is not a basic block or is empty with several ranges.
    pub fn entry_addr(&self, blk: BlockId, obank: &PcodeOpBank) -> Address {
        let Some(b) = self[blk].as_basic() else {
            return Address::invalid();
        };
        let range = if b.cover.num_ranges() == 1 {
            b.cover.first_range() // If block consists of 1 range, the start of range
        } else {
            let Some(front) = b.ops.first() else {
                return Address::invalid();
            };
            let addr = obank[front].addr(); // Find range of first op
            match b.cover.get_range(addr.space, addr.offset) {
                Some(r) => Some(r),
                None => return addr,
            }
        };
        range.map_or_else(Address::invalid, |r| r.first_addr())
    }

    /// The starting address of the code in the block (`getStart`): the first address of the first
    /// range of a basic block, otherwise invalid.
    pub fn get_start(&self, blk: BlockId) -> Address {
        self[blk]
            .as_basic()
            .and_then(|b| b.cover.first_range())
            .map_or_else(Address::invalid, |r| r.first_addr())
    }

    /// The ending address of the code in the block (`getStop`): the last address of the last
    /// range of a basic block, otherwise invalid.
    pub fn get_stop(&self, blk: BlockId) -> Address {
        self[blk]
            .as_basic()
            .and_then(|b| b.cover.last_range())
            .map_or_else(Address::invalid, |r| r.last_addr())
    }

    // ---- queries over ops ---------------------------------------------------------------------

    /// Is the block too complicated to be a condition (`isComplex`)? Counts the statements in the
    /// block: a branch, a call, an op without output, or an op whose output must be an explicit
    /// variable (it has no reader, is address-tied, is read by a marker or outside the block, or
    /// is read more than `max_implied_ref` times). More than two statements is complex.
    /// `max_implied_ref` is `Architecture::max_implied_ref`. A condition block is as complex as
    /// its first component; the other non-basic blocks (but a copy) are always complex.
    pub fn is_complex(&self, blk: BlockId, ir: &IrGraph, max_implied_ref: i32) -> bool {
        let b = match &self[blk].kind {
            BlockKind::Basic(b) => b,
            BlockKind::Copy(c) => return self.is_complex(*c, ir, max_implied_ref),
            // A condition is as complex as its first condition
            BlockKind::Condition { list, .. } => {
                return self.is_complex(list[0], ir, max_implied_ref)
            }
            _ => return true,
        };
        let mut statement = 0;
        if self[blk].size_out() >= 2 {
            statement = 1; // Consider the branch as a statement
        }
        for op in ir.obank.chain_iter(&b.ops, Chain::Basic) {
            let inst = &ir.obank[op];
            if inst.is_marker() {
                continue;
            }
            match inst.output() {
                _ if inst.is_call() => statement += 1,
                None => {
                    if inst.is_flow_break() {
                        continue;
                    }
                    statement += 1;
                }
                Some(vn) => {
                    // The operation is a calculation with output: a conservative version of
                    // Varnode::calc_explicit
                    let v = &ir.vbank[vn];
                    let mut yesstatement = false;
                    if v.has_no_descend() || v.is_addr_tied() {
                        yesstatement = true;
                    } else {
                        let mut totalref = 0;
                        for &d in v.descend() {
                            let d_op = &ir.obank[d];
                            if d_op.is_marker() || d_op.parent() != Some(blk) {
                                // Variable used outside of block
                                yesstatement = true;
                                break;
                            }
                            totalref += 1;
                            if totalref > max_implied_ref {
                                // Used too many times: consider the defining op a statement
                                yesstatement = true;
                                break;
                            }
                        }
                    }
                    if yesstatement {
                        statement += 1;
                    }
                }
            }
            if statement > 2 {
                return true;
            }
        }
        false
    }

    /// Does the block contain only `MULTIEQUAL`, `INDIRECT` and branch ops (`hasOnlyMarkers`)?
    pub fn has_only_markers(&self, blk: BlockId, obank: &PcodeOpBank) -> bool {
        self.iter_ops(blk, obank).all(|op| obank[op].is_marker() || obank[op].is_branch())
    }

    /// Should the block be removed (`isDoNothing`)? Even a block that does nothing has some kind
    /// of branch and placeholder ops for the data flowing through it; this tests there is nothing
    /// else, and that removing it cannot lose a switch edge's unique value or an indirect jump.
    pub fn is_do_nothing(&self, blk: BlockId, obank: &PcodeOpBank) -> bool {
        let b = &self[blk];
        if b.size_out() != 1 {
            return false; // Nothing useful has exactly one out (no return or cbranch)
        }
        if b.size_in() == 0 {
            return false; // A starting block may be a placeholder for global variables
        }
        for e in b.in_edges() {
            let switchbl = &self[e.point];
            if !switchbl.is_switch_out() {
                continue;
            }
            if switchbl.size_out() > 1 {
                // This block is a switch target
                if self[b.out_block(0)].size_in() > 1 {
                    // Multiple edges coming together: the switch edge may still be propagating a
                    // unique value
                    return false;
                }
            }
        }
        if let Some(lastop) = self.last_op_of(blk) {
            if obank[lastop].code() == OpCode::CpuiBranchind {
                return false; // Don't remove single-out indirect jumps
            }
        }
        self.has_only_markers(blk, obank)
    }

    /// Does removing the block lead to redundant `MULTIEQUAL` entries that are inconsistent
    /// (`unblockedMulti`)? A `MULTIEQUAL` can hide an implied copy, in which case the block does
    /// something and must not be removed. `outslot` is the out edge it is collapsed to. Returns
    /// `true` if there is no implied copy.
    pub fn unblocked_multi(&self, blk: BlockId, outslot: usize, ir: &IrGraph) -> bool {
        let blout = self[blk].out_block(outslot);
        // First we build the list of blocks which would have redundant branches into blout
        let mut redundlist: Vec<BlockId> = Vec::new();
        for e in self[blk].in_edges() {
            let bl = e.point;
            for j in 0..self[bl].size_out() {
                if self[bl].out_block(j) == blout {
                    redundlist.push(bl);
                }
            }
            // We assume blout appears only once in bl's and this's outlists
        }
        if redundlist.is_empty() {
            return true;
        }
        let Some(in_index_to_this) = self[blout].in_index_of(blk) else {
            return true;
        };
        for multiop in self.iter_ops(blout, &ir.obank) {
            if ir.obank[multiop].code() != OpCode::CpuiMultiequal {
                continue;
            }
            for &bl in &redundlist {
                let Some(redund_slot) = self[blout].in_index_of(bl) else {
                    continue;
                };
                let vnredund = ir.obank[multiop].input(redund_slot); // One of the redundant varnodes
                let mut vnremove = ir.obank[multiop].input(in_index_to_this);
                if let Some(rm) = vnremove {
                    if let Some(def) = ir.vbank[rm].def() {
                        let othermulti = &ir.obank[def];
                        if othermulti.code() == OpCode::CpuiMultiequal
                            && othermulti.parent() == Some(blk)
                        {
                            if let Some(slot) = self[blk].in_index_of(bl) {
                                vnremove = othermulti.input(slot);
                            }
                        }
                    }
                }
                if vnremove != vnredund {
                    return false; // Redundant branches must be identical
                }
            }
        }
        true
    }

    /// Was there copy propagation directly out of the block into a `MULTIEQUAL` of the block at
    /// the end of out edge `outslot` (`hasNoImmediateCopy`)? If so the block should not be
    /// removed, as the COPY may need to be put back during merge. Returns `true` if there was no
    /// such propagation.
    pub fn has_no_immediate_copy(&self, blk: BlockId, outslot: usize, obank: &PcodeOpBank) -> bool {
        if !self[blk].has_immed_copy_edge(outslot) {
            return true;
        }
        let blout = self[blk].out_block(outslot);
        let Some(in_index_to_this) = self[blout].in_index_of(blk) else {
            return true;
        };
        for multiop in self.iter_ops(blout, obank) {
            if obank[multiop].code() != OpCode::CpuiMultiequal {
                continue;
            }
            if self.has_copy_immed(multiop, in_index_to_this, obank) {
                return false;
            }
        }
        true
    }

    /// Does the block compute any value usable outside it (`noInterveningStatement`)? Calculating
    /// a value for a `BRANCHIND` or `CBRANCH` and copying values is allowed; calculating any value
    /// used outside the block, writing an addressable location, or performing a `CALL`, `STORE`
    /// or `NEW` is not. Returns `true` if there is no such statement.
    pub fn no_intervening_statement(&self, blk: BlockId, ir: &IrGraph) -> bool {
        for bop in self.iter_ops(blk, &ir.obank) {
            let o = &ir.obank[bop];
            if o.is_marker() || o.is_branch() {
                continue;
            }
            let opc = o.code();
            if o.eval_type() == of::SPECIAL {
                if o.is_call() || opc == OpCode::CpuiStore || opc == OpCode::CpuiNew {
                    return false;
                }
            } else if opc == OpCode::CpuiCopy || opc == OpCode::CpuiSubpiece {
                continue;
            }
            let Some(outvn) = o.output() else {
                // An op that is no statement but has no value either; the C++ reads through it.
                return false;
            };
            let v = &ir.vbank[outvn];
            if v.is_addr_tied() {
                return false;
            }
            if v.descend().iter().any(|&d| ir.obank[d].parent() != Some(blk)) {
                return false;
            }
        }
        true
    }

    /// If a `MULTIEQUAL` in the block takes exactly the given list of varnodes as its inputs,
    /// return it (`findMultiequal`). Only the first `MULTIEQUAL` of the block reading the first
    /// varnode is considered, as in the C++.
    ///
    /// # Panics
    /// If `var_array` is empty.
    pub fn find_multiequal(&self, blk: BlockId, var_array: &[VarnodeId], ir: &IrGraph) -> Option<OpId> {
        let vn = var_array[0];
        let op = ir.vbank[vn].descend().iter().copied().find(|&d| {
            ir.obank[d].code() == OpCode::CpuiMultiequal && ir.obank[d].parent() == Some(blk)
        })?;
        for i in 0..ir.obank[op].num_input() {
            if ir.obank[op].input(i) != var_array.get(i).copied() {
                return None;
            }
        }
        Some(op)
    }

    /// The earliest op of the block that reads `vn` (`earliestUse`).
    pub fn earliest_use(&self, blk: BlockId, vn: VarnodeId, ir: &IrGraph) -> Option<OpId> {
        let mut res: Option<OpId> = None;
        for &op in ir.vbank[vn].descend() {
            if ir.obank[op].parent() != Some(blk) {
                continue;
            }
            match res {
                None => res = Some(op),
                Some(r) => {
                    if ir.obank[op].order() < ir.obank[r].order() {
                        res = Some(op);
                    }
                }
            }
        }
        res
    }

    /// Verify that every varnode of the array is defined by an op of the same op-code and, for
    /// binary ops, with the same constant in the other slot; each varnode is replaced by the
    /// input in `slot` of its defining op (`liftVerifyUnroll`). Returns `false` as soon as one
    /// does not fit; the array is then partly replaced, as in the C++.
    ///
    /// # Panics
    /// If `var_array` is empty.
    pub fn lift_verify_unroll(var_array: &mut [VarnodeId], slot: usize, ir: &IrGraph) -> bool {
        let vn = var_array[0];
        let Some(def) = ir.vbank[vn].def() else {
            return false;
        };
        let op = &ir.obank[def];
        let opc = op.code();
        let cvn = if op.num_input() == 2 {
            let Some(c) = op.input(1 - slot) else {
                return false;
            };
            if !ir.vbank[c].is_constant() {
                return false;
            }
            Some(c)
        } else {
            None
        };
        let Some(first) = op.input(slot) else {
            return false;
        };
        var_array[0] = first;
        for i in 1..var_array.len() {
            let vn = var_array[i];
            let Some(def) = ir.vbank[vn].def() else {
                return false;
            };
            let op = &ir.obank[def];
            if op.code() != opc {
                return false;
            }
            if let Some(c) = cvn {
                let Some(c2) = op.input(1 - slot) else {
                    return false;
                };
                let (v2, v) = (&ir.vbank[c2], &ir.vbank[c]);
                if !v2.is_constant() {
                    return false;
                }
                if v.size() != v2.size() {
                    return false;
                }
                if v.offset() != v2.offset() {
                    return false;
                }
            }
            let Some(next) = op.input(slot) else {
                return false;
            };
            var_array[i] = next;
        }
        true
    }

    // ---- immediate copies ----------------------------------------------------------------------

    /// Record that a COPY was propagated into input `slot` of `op` (a `MULTIEQUAL`), marking the
    /// block edge the input comes along (`PcodeOp::setCopyImmed`).
    ///
    /// # Panics
    /// If the op has no parent block or `slot` is not an in edge of it.
    pub fn set_copy_immed(&mut self, op: OpId, slot: usize, obank: &mut PcodeOpBank) {
        let parent = obank[op].parent().expect("op has no parent block");
        let inbl = self[parent].in_block(slot);
        let outedge = self[parent].in_rev_index(slot);
        self.set_immed_copy_edge(inbl, outedge);
        obank[op].set_additional_flag(af::IMMED_COPY);
    }

    /// Has an immediate COPY been propagated along the edge of input `slot` of `op`
    /// (`PcodeOp::hasCopyImmed`)?
    pub fn has_copy_immed(&self, op: OpId, slot: usize, obank: &PcodeOpBank) -> bool {
        if obank[op].addl_flags() & af::IMMED_COPY == 0 {
            return false;
        }
        let Some(parent) = obank[op].parent() else {
            return false;
        };
        let inbl = self[parent].in_block(slot);
        let outedge = self[parent].in_rev_index(slot);
        self[inbl].has_immed_copy_edge(outedge)
    }
}
