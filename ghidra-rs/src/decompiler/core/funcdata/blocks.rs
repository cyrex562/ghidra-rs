//! `Funcdata` members of `funcdata_block.cc` that change the block graph (task D14): removing
//! blocks and branches while patching `MULTIEQUAL` data-flow, node splitting and joining,
//! splicing, forced gotos and the recalculation of loop structure and dominators.
//!
//! The jump-table members of the same file (`linkJumpTable`, `findJumpTable`, `stageJumpTable`,
//! ...) wait for `JumpTable` (D24). `Funcdata` has no jump-table list yet, so
//! [`block_remove_internal`](Funcdata::block_remove_internal) and
//! [`structure_reset`](Funcdata::structure_reset) skip the steps that would consult it; see the
//! D14 section of `docs/decompiler-shapes.md`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::flow_block::block_flags as bf;
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{func_flags as ff, FuncEnv, FuncEnvMut, Funcdata};

impl Funcdata {
    /// Delete every block of the basic-block graph and of the structured graph (`clearBlocks`).
    /// The ops are not touched.
    pub fn clear_blocks(&mut self) {
        let bblocks = self.graph.bblocks();
        self.graph.blocks.clear(bblocks);
        self.graph.blocks.clear(self.sblocks);
    }

    /// The ops of block `bb`, by value, for a loop that changes the list.
    fn block_ops(&self, bb: BlockId) -> Vec<OpId> {
        self.graph.blocks.iter_ops(bb, &self.graph.ir.obank).collect()
    }

    /// Make a replacement for `origvn`, which is about to be destroyed (`createReplaceVarnode`):
    /// same address and size, or a new unique with `make_unique`. If variables are on, the
    /// replacement takes the original's place in its high-level variable.
    ///
    /// # Errors
    /// A varnode cannot be created.
    pub fn create_replace_varnode(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        origvn: VarnodeId,
        make_unique: bool,
    ) -> CoreResult<VarnodeId> {
        let (size, addr, ty): (i32, Address, TypeId) = {
            let v = &self.graph.ir.vbank[origvn];
            (v.size(), v.addr(), v.ty())
        };
        let replacevn = if make_unique {
            self.new_unique(env, size, Some(ty))?
        } else {
            self.new_varnode(env, size, &addr, Some(ty))?
        };
        if self.is_high_on() {
            self.highs.replace_in_high(&mut self.graph.ir.vbank, origvn, replacevn)?;
            self.graph.ir.vbank[replacevn].set_explicit();
        }
        Ok(replacevn)
    }

    /// Assuming `bb` is being removed, force any varnode defined by a `MULTIEQUAL` in it to be
    /// defined in its output block instead (`pushMultiequals`).
    ///
    /// # Errors
    /// A varnode or op cannot be created or attached.
    pub fn push_multiequals(&mut self, env: &mut FuncEnvMut<'_, '_>, bb: BlockId) -> CoreResult<()> {
        if self.graph.blocks[bb].size_out() == 0 {
            return Ok(());
        }
        if self.graph.blocks[bb].size_out() > 1 {
            self.warning_header("push_multiequal on block with multiple outputs");
        }
        // Take first output block. If this is a donothing block, it is the only output block
        let outblock = self.graph.blocks[bb].out_block(0);
        let outblock_ind = self.graph.blocks[bb].out_rev_index(0);
        for origop in self.block_ops(bb) {
            if self.graph.ir.obank[origop].code() != OpCode::CpuiMultiequal {
                continue;
            }
            let Some(origvn) = self.graph.ir.obank[origop].output() else { continue };
            if self.graph.ir.vbank[origvn].has_no_descend() {
                continue;
            }
            let mut needreplace = false;
            let mut neednewunique = false;
            let readers: Vec<OpId> = self.graph.ir.vbank[origvn].descend().to_vec();
            for op in readers {
                let o = &self.graph.ir.obank[op];
                if o.code() == OpCode::CpuiMultiequal && o.parent() == Some(outblock) {
                    // Check for reference to origvn NOT thru the dead edge
                    let dead_edge = (0..o.num_input()).all(|i| i == outblock_ind || o.input(i) != Some(origvn));
                    if dead_edge {
                        let same_addr = o
                            .output()
                            .is_some_and(|out| self.graph.ir.vbank[out].addr() == self.graph.ir.vbank[origvn].addr());
                        if same_addr && self.graph.ir.vbank[origvn].is_addr_tied() {
                            // If origvn is addrtied and feeds into a MULTIEQUAL at same address in outblock
                            // Then any use of origvn beyond outblock that did not go thru this MULTIEQUAL must have
                            // propagated through some other register.  So we make the new MULTIEQUAL write to a unique register
                            neednewunique = true;
                        }
                        continue;
                    }
                }
                needreplace = true;
                break;
            }
            if !needreplace {
                continue;
            }
            // Construct artificial MULTIEQUAL
            let replacevn = self.create_replace_varnode(env, origvn, neednewunique)?;
            // In this situation there are other blocks "beyond" outblock which read
            // origvn defined in bb, but there are other blocks falling into outblock
            // Assuming the only out of bb is outblock, all heritages of origvn must
            // come through outblock.  Thus any alternate ins to outblock must be
            // dominated by bb.  So the artificial MULTIEQUAL we construct must have
            // all inputs be origvn
            let branches: Vec<VarnodeId> = (0..self.graph.blocks[outblock].size_in())
                .map(|i| if self.graph.blocks[outblock].in_block(i) == bb { origvn } else { replacevn })
                .collect();
            let start = self.graph.blocks.get_start(outblock);
            let replaceop = self.new_op(branches.len(), start);
            self.op_set_opcode(replaceop, OpCode::CpuiMultiequal);
            self.op_set_output(env, replaceop, replacevn)?;
            self.op_set_all_input(env, replaceop, &branches)?;
            self.op_insert_begin(replaceop, outblock)?;

            // Replace obsolete origvn with replacevn
            let readers: Vec<OpId> = self.graph.ir.vbank[origvn].descend().to_vec();
            for op in readers {
                for i in 0..self.graph.ir.obank[op].num_input() {
                    if self.graph.ir.obank[op].input(i) != Some(origvn) {
                        continue;
                    }
                    let o = &self.graph.ir.obank[op];
                    if i == outblock_ind && o.parent() == Some(outblock) && o.code() == OpCode::CpuiMultiequal {
                        continue;
                    }
                    self.op_set_input(env, op, replacevn, i)?;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Transform a trivial `MULTIEQUAL` into a `COPY` (`opZeroMulti`). With no inputs the block is
    /// presumably unreachable, so the op becomes a `COPY` from a new input varnode; with one
    /// input it becomes a `COPY` directly.
    ///
    /// # Errors
    /// A varnode cannot be created or attached.
    pub fn op_zero_multi(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
        match self.graph.ir.obank[op].num_input() {
            0 => {
                // If no branches left
                let out = self.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("MULTIEQUAL without output"))?;
                let (size, addr) = (self.graph.ir.vbank[out].size(), self.graph.ir.vbank[out].addr());
                let vn = self.new_varnode(env, size, &addr, None)?;
                self.op_insert_input(env, op, vn, 0)?;
                let input = self.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("MULTIEQUAL lost its input"))?;
                self.set_input_varnode(env, input)?; // Then this is an input
                self.op_set_opcode(op, OpCode::CpuiCopy);
            }
            1 => self.op_set_opcode(op, OpCode::CpuiCopy),
            _ => {}
        }
        Ok(())
    }

    /// Remove out edge `num` of `bb`, patching the `MULTIEQUAL`s of the block it led to
    /// (`branchRemoveInternal`). The control-flow structure is not recalculated.
    ///
    /// # Errors
    /// The edge does not exist, or a varnode cannot be created.
    pub fn branch_remove_internal(&mut self, env: &mut FuncEnvMut<'_, '_>, bb: BlockId, num: usize) -> CoreResult<()> {
        if self.graph.blocks[bb].size_out() == 2 {
            // If there is no decision left
            let last = self
                .graph
                .blocks
                .last_op_of(bb)
                .ok_or_else(|| CoreError::low("Block with a decision has no branch"))?;
            self.op_destroy(&env.view(), last)?; // Remove the branch instruction
        }
        let bbout = self.graph.blocks[bb].out_block(num);
        let blocknum = self.graph.blocks[bbout]
            .in_index_of(bb)
            .ok_or_else(|| CoreError::low("Bad branch removal"))?;
        let bblocks = self.graph.bblocks();
        self.graph.blocks.remove_edge(bblocks, bb, bbout)?; // Sever (one) connection between bb and bbout
        for op in self.block_ops(bbout) {
            if self.graph.ir.obank[op].code() != OpCode::CpuiMultiequal {
                break;
            }
            self.op_remove_input(&env.view(), op, blocknum);
            self.op_zero_multi(env, op)?;
        }
        Ok(())
    }

    /// Remove out edge `num` of `bb` from control flow, adjusting the affected `MULTIEQUAL`s, and
    /// recalculate the structure (`removeBranch`).
    ///
    /// # Errors
    /// As [`branch_remove_internal`](Self::branch_remove_internal) and
    /// [`structure_reset`](Self::structure_reset).
    pub fn remove_branch(&mut self, env: &mut FuncEnvMut<'_, '_>, bb: BlockId, num: usize) -> CoreResult<()> {
        self.branch_remove_internal(env, bb, num)?;
        self.structure_reset()
    }

    /// Is `vn` read in a block that is not dead (`descendantsOutside`)? Assumes the dead block is
    /// marked dead.
    fn descendants_outside(&self, vn: VarnodeId) -> bool {
        self.graph.ir.vbank[vn].descend().iter().any(|&op| {
            self.graph.ir.obank[op]
                .parent()
                .is_none_or(|bl| !self.graph.blocks[bl].is_dead())
        })
    }

    /// Remove the active basic block `bb`, which has been marked dead, from the function
    /// (`blockRemoveInternal`). Its ops are destroyed; data-flow and control-flow are patched,
    /// mostly the `MULTIEQUAL`s and other references to varnodes flowing through the block. If
    /// `unreachable` is set the stranded descendants are replaced with undefined constants and a
    /// warning is issued, otherwise they are an error.
    ///
    /// # Errors
    /// An op of the block still has descendants outside it, or a varnode cannot be created.
    pub fn block_remove_internal(&mut self, env: &mut FuncEnvMut<'_, '_>, bb: BlockId, unreachable: bool) -> CoreResult<()> {
        if let Some(op) = self.graph.blocks.last_op_of(bb) {
            if self.graph.ir.obank[op].code() == OpCode::CpuiBranchind {
                if let Some(jt) = self.find_jump_table_index(op) {
                    self.remove_jump_table(jt);
                }
            }
        }
        let bblocks = self.graph.bblocks();
        if !unreachable {
            self.push_multiequals(env, bb)?; // Make sure data flow is preserved

            for i in 0..self.graph.blocks[bb].size_out() {
                let bbout = self.graph.blocks[bb].out_block(i);
                if self.graph.blocks[bbout].is_dead() {
                    continue;
                }
                let blocknum = self.graph.blocks[bbout]
                    .in_index_of(bb)
                    .ok_or_else(|| CoreError::low("Block is not an input of its output"))?; // Get index of bb into bbout
                for op in self.block_ops(bbout) {
                    if self.graph.ir.obank[op].code() != OpCode::CpuiMultiequal {
                        continue;
                    }
                    let deadvn = self.graph.ir.obank[op]
                        .input(blocknum)
                        .ok_or_else(|| CoreError::low("MULTIEQUAL with an empty input"))?;
                    self.op_remove_input(&env.view(), op, blocknum); // Remove the deleted blocks branch
                    let deadop = self.graph.ir.vbank[deadvn].def();
                    let through_multi = match deadop {
                        Some(d) => {
                            self.graph.ir.vbank[deadvn].is_written()
                                && self.graph.ir.obank[d].code() == OpCode::CpuiMultiequal
                                && self.graph.ir.obank[d].parent() == Some(bb)
                        }
                        None => false,
                    };
                    for j in 0..self.graph.blocks[bb].size_in() {
                        let newin = match deadop {
                            Some(d) if through_multi => self.graph.ir.obank[d]
                                .input(j)
                                .ok_or_else(|| CoreError::low("MULTIEQUAL with an empty input"))?, // Append new branches
                            _ => deadvn, // Otherwise make copies
                        };
                        let at = self.graph.ir.obank[op].num_input();
                        self.op_insert_input(env, op, newin, at)?;
                    }
                    self.op_zero_multi(env, op)?;
                }
            }
        }
        self.graph.blocks.remove_from_flow(bblocks, bb)?;

        let mut desc_warning = false;
        for op in self.block_ops(bb) {
            // Finally remove all the ops
            if let Some(deadvn) = self.graph.ir.obank[op].output() {
                // op still has some descendants
                if unreachable {
                    let undef = self.descend2_undef(env, deadvn)?;
                    if undef && !desc_warning {
                        // Mark descendants as undefined
                        self.warning_header("Creating undefined varnodes in (possibly) reachable block");
                        desc_warning = true; // Print the warning only once
                    }
                }
                if self.descendants_outside(deadvn) {
                    // If any descendants outside of bb
                    return Err(CoreError::low("Deleting op with descendants\n"));
                }
            }
            if self.graph.ir.obank[op].is_call() {
                self.delete_call_specs(op);
            }
            self.op_destroy(&env.view(), op)?; // No longer has descendants
        }
        self.graph.blocks.remove_block(bblocks, bb)?; // Remove the block altogether
        Ok(())
    }

    /// Remove a block that contains only marker ops and possibly one unconditional branch from the
    /// control flow and data-flow, then reset the structure (`removeDoNothingBlock`).
    ///
    /// # Errors
    /// The block has more than one out edge, or as for
    /// [`block_remove_internal`](Self::block_remove_internal).
    pub fn remove_do_nothing_block(&mut self, env: &mut FuncEnvMut<'_, '_>, bb: BlockId) -> CoreResult<()> {
        if self.graph.blocks[bb].size_out() > 1 {
            return Err(CoreError::low("Cannot delete a reachable block unless it has 1 out or less"));
        }
        self.graph.blocks[bb].set_dead();
        self.block_remove_internal(env, bb, false)?;
        self.structure_reset() // Delete any structure we had before
    }

    /// Remove every unreachable basic block (`removeUnreachableBlocks`). With `checkexistence` the
    /// graph is searched for unreachable blocks; otherwise the flag cached by
    /// [`structure_reset`](Self::structure_reset) is trusted. Returns `true` if blocks were found
    /// and removed.
    ///
    /// # Errors
    /// There is no entry block, or as for [`block_remove_internal`](Self::block_remove_internal).
    pub fn remove_unreachable_blocks(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        issuewarning: bool,
        checkexistence: bool,
    ) -> CoreResult<bool> {
        let bblocks = self.graph.bblocks();
        let comps: Vec<BlockId> = self.graph.blocks.components(bblocks).to_vec();
        if checkexistence {
            // Quick check for the existence of unreachable blocks
            let found = comps.iter().any(|&blk| {
                !self.graph.blocks[blk].is_entry_point() && self.graph.blocks[blk].immed_dom().is_none()
            });
            if !found {
                return Ok(false);
            }
        } else if !self.has_unreachable_blocks() {
            // Use cached check
            return Ok(false);
        }
        // There must be at least one unreachable block if we reach here
        let entry = comps
            .iter()
            .copied()
            .find(|&b| self.graph.blocks[b].is_entry_point())
            .ok_or_else(|| CoreError::low("Function has no entry block"))?; // Find entry point
        let list = self.graph.blocks.collect_reachable(bblocks, entry, true); // Collect (un)reachable blocks

        for &bl in &list {
            self.graph.blocks[bl].set_dead();
            if issuewarning {
                let start = self.graph.blocks.get_start(bl);
                let mut raw = String::new();
                start
                    .print_raw(env.arch.spaces(), &mut raw)
                    .map_err(|_| CoreError::low("Cannot print block address"))?;
                let spc = env.arch.spaces().space(start.space).name().to_string();
                self.warning_header(&format!("Removing unreachable block ({spc},{raw})"));
            }
        }
        for &bb in &list {
            while self.graph.blocks[bb].size_out() > 0 {
                self.branch_remove_internal(env, bb, 0)?;
            }
        }
        for &bb in &list {
            self.block_remove_internal(env, bb, true)?;
        }
        self.structure_reset()?;
        Ok(true)
    }

    /// Move conditional out edge `slot` of `bb` to flow out of `bbnew`, which ends in a
    /// `BRANCHIND` (`pushBranch`): this eliminates switch-guard artifacts. `bb` is left with an
    /// unconditional branch.
    ///
    /// # Errors
    /// `bb` does not end in a two-way `CBRANCH`, or `bbnew` does not end in a `BRANCHIND`.
    pub fn push_branch(&mut self, env: &FuncEnv<'_, '_>, bb: BlockId, slot: usize, bbnew: BlockId) -> CoreResult<()> {
        let cbranch = self.graph.blocks.last_op_of(bb);
        let cbranch = match cbranch {
            Some(c) if self.graph.ir.obank[c].code() == OpCode::CpuiCbranch && self.graph.blocks[bb].size_out() == 2 => c,
            _ => return Err(CoreError::low("Cannot push non-conditional edge")),
        };
        match self.graph.blocks.last_op_of(bbnew) {
            Some(ind) if self.graph.ir.obank[ind].code() == OpCode::CpuiBranchind => {}
            _ => return Err(CoreError::low("Can only push branch into indirect jump")),
        }
        // Turn the conditional branch into a branch
        self.op_remove_input(env, cbranch, 1); // Remove the conditional variable
        self.op_set_opcode(cbranch, OpCode::CpuiBranch);
        let bblocks = self.graph.bblocks();
        self.graph.blocks.move_out_edge(bblocks, bb, slot, bbnew)?;
        // No change needs to be made to the indirect branch
        // we assume it handles its new branch implicitly
        self.structure_reset()
    }

    /// Recalculate the loop structure and the forward dominators of the basic-block graph and
    /// throw away the structured hierarchy (`structureReset`). Call after every change to
    /// control flow.
    ///
    /// Jump tables whose `BRANCHIND` is dead are discarded with a header warning, and the request that
    /// `heritage.forceRestructure()` makes is recorded for D16's heritage to read through
    /// [`take_restructure_request`](Self::take_restructure_request).
    ///
    /// # Errors
    /// The graph cannot be analysed (no entry block, or an inconsistent graph).
    pub fn structure_reset(&mut self) -> CoreResult<()> {
        self.set_blocks_unreachable(false); // Clear any old blocks flag
        let bblocks = self.graph.bblocks();
        let mut rootlist: Vec<BlockId> = Vec::new();
        self.graph.blocks.structure_loops(bblocks, &mut rootlist)?;
        self.graph.blocks.calc_forward_dominator(bblocks, &rootlist)?;
        if rootlist.len() > 1 {
            self.set_blocks_unreachable(true);
        }
        self.drop_dead_jump_tables(); // Check for dead jumptables
        self.graph.blocks.clear(self.sblocks); // Force structuring algorithm to start over
        self.restructure_request = true;
        Ok(())
    }

    /// Has a change of control flow asked the heritage algorithm to restructure
    /// (`Heritage::forceRestructure`)? Reading the request clears it.
    pub fn take_restructure_request(&mut self) -> bool {
        std::mem::take(&mut self.restructure_request)
    }

    pub(super) fn set_blocks_unreachable(&mut self, val: bool) {
        if val {
            self.flags |= ff::BLOCKS_UNREACHABLE;
        } else {
            self.flags &= !ff::BLOCKS_UNREACHABLE;
        }
    }

    /// Mark the control-flow edge that leaves the block ending at `pcop` and enters the block
    /// ending at `pcdest` as unstructured (`forceGoto`): the output will print it as a `goto`.
    /// Returns `true` if such an edge was found.
    ///
    /// # Errors
    /// The edge cannot be marked.
    pub fn force_goto(&mut self, pcop: &Address, pcdest: &Address) -> CoreResult<bool> {
        let bblocks = self.graph.bblocks();
        let comps: Vec<BlockId> = self.graph.blocks.components(bblocks).to_vec();
        for bl in comps {
            let Some(op) = self.graph.blocks.last_op_of(bl) else { continue };
            if self.graph.ir.obank[op].addr() != *pcop {
                continue; // Find op to mark unstructured
            }
            for j in 0..self.graph.blocks[bl].size_out() {
                let bl2 = self.graph.blocks[bl].out_block(j);
                let Some(op2) = self.graph.blocks.last_op_of(bl2) else { continue };
                if self.graph.ir.obank[op2].addr() != *pcdest {
                    continue; // Find particular branch
                }
                self.graph.blocks.set_goto_branch(bl, j)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Create the block that holds a merged `CBRANCH` (`nodeJoinCreateBlock`), for
    /// `ConditionalJoin`. The new block takes one out edge of each of `block1` and `block2`; the
    /// other two out edges are redirected into it. `fora_block1ishigh` and `forb_block1ishigh`
    /// say from which block the edges to `exita` and `exitb` are moved.
    ///
    /// # Errors
    /// The edges do not exist.
    #[allow(clippy::too_many_arguments)]
    pub fn node_join_create_block(
        &mut self,
        block1: BlockId,
        block2: BlockId,
        exita: BlockId,
        exitb: BlockId,
        fora_block1ishigh: bool,
        forb_block1ishigh: bool,
        addr: Address,
    ) -> CoreResult<BlockId> {
        let bblocks = self.graph.bblocks();
        let newblock = self.graph.blocks.new_block_basic(bblocks)?;
        self.graph.blocks[newblock].set_flag(bf::JOINED_BLOCK);
        self.graph.blocks.set_initial_range(newblock, addr, addr)?;

        // Delete 2 of the original edges into exita and exitb
        let swapa = if fora_block1ishigh {
            // Remove the edge from block1
            self.graph.blocks.remove_edge(bblocks, block1, exita)?;
            block2
        } else {
            self.graph.blocks.remove_edge(bblocks, block2, exita)?;
            block1
        };
        let swapb = if forb_block1ishigh {
            self.graph.blocks.remove_edge(bblocks, block1, exitb)?;
            block2
        } else {
            self.graph.blocks.remove_edge(bblocks, block2, exitb)?;
            block1
        };

        // Move the remaining two from block1,block2 to newblock
        let slota = self.graph.blocks[swapa]
            .out_index_of(exita)
            .ok_or_else(|| CoreError::low("Bad edge in node join"))?;
        self.graph.blocks.move_out_edge(bblocks, swapa, slota, newblock)?;
        let slotb = self.graph.blocks[swapb]
            .out_index_of(exitb)
            .ok_or_else(|| CoreError::low("Bad edge in node join"))?;
        self.graph.blocks.move_out_edge(bblocks, swapb, slotb, newblock)?;

        self.graph.blocks.add_edge(bblocks, block1, newblock)?;
        self.graph.blocks.add_edge(bblocks, block2, newblock)?;
        self.structure_reset()?;
        Ok(newblock)
    }

    /// Split block `b` along in edge `inedge` (`nodeSplitBlockEdge`): a duplicate block takes the
    /// edge and has the same out edges. Other data-flow is not affected.
    ///
    /// # Errors
    /// The edge does not exist.
    pub fn node_split_block_edge(&mut self, b: BlockId, inedge: usize) -> CoreResult<BlockId> {
        let bblocks = self.graph.bblocks();
        let a = self.graph.blocks[b].in_block(inedge);
        let bprime = self.graph.blocks.new_block_basic(bblocks)?;
        self.graph.blocks[bprime].set_flag(bf::DUPLICATE_BLOCK);
        self.graph.blocks.copy_range(bprime, b)?;
        self.graph.blocks.switch_edge(a, b, bprime);
        for i in 0..self.graph.blocks[b].size_out() {
            let out = self.graph.blocks[b].out_block(i);
            self.graph.blocks.add_edge(bblocks, bprime, out)?;
        }
        Ok(bprime)
    }

    /// Split control flow into `b`, duplicating its p-code into a new block that takes over the
    /// flow of in edge `inedge` (`nodeSplit`).
    ///
    /// # Errors
    /// `b` has out edges, fewer than two in edges, or a redundant in edge, or the p-code cannot
    /// be cloned (a branch other than `BRANCH`, an `INDIRECT`, a call or a free varnode).
    pub fn node_split(&mut self, env: &mut FuncEnvMut<'_, '_>, b: BlockId, inedge: usize) -> CoreResult<()> {
        if self.graph.blocks[b].size_out() != 0 {
            return Err(CoreError::low("Cannot (currently) nodesplit block with out flow"));
        }
        if self.graph.blocks[b].size_in() <= 1 {
            return Err(CoreError::low("Cannot nodesplit block with only 1 in edge"));
        }
        // The C++ marks -b- while testing the mark of each in block, so only a self loop after the
        // first in edge is reported as redundant.
        for i in 0..self.graph.blocks[b].size_in() {
            let inb = self.graph.blocks[b].in_block(i);
            if self.graph.blocks[inb].is_mark() {
                return Err(CoreError::low("Cannot nodesplit block with redundant in edges"));
            }
            self.graph.blocks[b].set_mark();
        }
        self.graph.blocks[b].clear_mark();

        // Create duplicate block
        let bprime = self.node_split_block_edge(b, inedge)?;
        let mut cloner = super::CloneBlockOps::new();
        cloner.clone_block(self, env, b, bprime, inedge)?; // Copy b's ops into bprime

        // We would need to patch outputs here for the more general
        // case when b has out edges
        // any references not in b to varnodes defined in b
        // need to have MULTIEQUALs defined in b's out blocks
        //   with edges coming from b and bprime
        self.structure_reset()
    }

    /// Remove the empty block `bl`, which has two inputs and two outputs, so that `In(0)` flows to
    /// `Out(0)` and `In(1)` to `Out(1)` (or crossed, with `swap`) (`removeFromFlowSplit`), for
    /// `ConditionalExecution`.
    ///
    /// # Errors
    /// The block has ops or the wrong number of edges.
    pub fn remove_from_flow_split(&mut self, bl: BlockId, swap: bool) -> CoreResult<()> {
        if !self.graph.blocks.empty_op(bl) {
            return Err(CoreError::low("Can only split the flow for an empty block"));
        }
        let bblocks = self.graph.bblocks();
        self.graph.blocks.remove_from_flow_split(bblocks, bl, swap)?;
        self.graph.blocks.remove_block(bblocks, bl)?;
        self.structure_reset()
    }

    /// Make an out edge of `inblock` flow into `outafter` instead of `outbefore`
    /// (`switchEdge`). `MULTIEQUAL` data-flow is not adjusted.
    ///
    /// # Errors
    /// As [`structure_reset`](Self::structure_reset).
    pub fn switch_edge(&mut self, inblock: BlockId, outbefore: BlockId, outafter: BlockId) -> CoreResult<()> {
        self.graph.blocks.switch_edge(inblock, outbefore, outafter);
        self.structure_reset()
    }

    /// Concatenate the single output block of `bl` onto it (`spliceBlockBasic`): `bl` takes the
    /// p-code and the out edges of the block it flows into, which is removed.
    ///
    /// # Errors
    /// `bl` does not have exactly one out edge into a block with exactly one in edge, or that block
    /// starts with a `MULTIEQUAL`.
    pub fn splice_block_basic(&mut self, env: &FuncEnv<'_, '_>, bl: BlockId) -> CoreResult<()> {
        let outbl = if self.graph.blocks[bl].size_out() == 1 {
            let o = self.graph.blocks[bl].out_block(0);
            (self.graph.blocks[o].size_in() == 1).then_some(o)
        } else {
            None
        };
        let Some(outbl) = outbl else {
            return Err(CoreError::low("Cannot splice basic blocks"));
        };
        // Remove any jump op at the end of -bl-
        if let Some(jumpop) = self.graph.blocks.last_op_of(bl) {
            if self.graph.ir.obank[jumpop].is_branch() {
                self.op_destroy(env, jumpop)?;
            }
        }
        if let Some(firstop) = self.graph.blocks.first_op_of(outbl) {
            // Check for MULTIEQUALs
            if self.graph.ir.obank[firstop].code() == OpCode::CpuiMultiequal {
                return Err(CoreError::low("Splicing block with MULTIEQUAL"));
            }
            self.graph.ir.obank[firstop].clear_flag(crate::decompiler::core::ir::pcode_op_flags::STARTBASIC);
            // Move all ops from -outbl- to end of -bl- and reset the seqnum ordering
            let crate::decompiler::core::ir::FuncGraph { ir, blocks, .. } = &mut self.graph;
            blocks.splice_ops(bl, outbl, &mut ir.obank)?;
        }
        self.graph.blocks.merge_range(bl, outbl)?; // Update the address cover
        let bblocks = self.graph.bblocks();
        self.graph.blocks.splice_block(bblocks, bl)?;
        self.structure_reset()
    }
}
