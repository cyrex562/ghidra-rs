//! Basic-block generation from the raw ops (`FlowInfo::generateBlocks` and its helpers).

use std::collections::HashSet;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::info::FlowInfo;
use super::FlowCx;

impl FlowInfo {
    /// Organize the raw ops into basic blocks and join them by control-flow edges
    /// (`generateBlocks`).
    ///
    /// # Errors
    /// Basic blocks already exist, or the flow is malformed (an op falls off the end).
    pub fn generate_blocks(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        self.fill_in_branch_stubs(cx)?;
        self.collect_edges(cx)?;
        self.split_basic(cx)?;
        self.connect_basic(cx)?;
        let g = cx.fd.basic_blocks();
        if cx.fd.graph.blocks.graph_size(g) != 0 {
            let startblock = cx.fd.graph.blocks.graph_block(g, 0);
            if cx.fd.graph.blocks[startblock].size_in() != 0 {
                // Make sure the entry block has no incoming edges. If it does we create a new
                // entry block that flows into the old entry block
                let newfront = cx.fd.graph.blocks.new_block_basic(g)?;
                cx.fd.graph.blocks.add_edge(g, newfront, startblock)?;
                cx.fd.graph.blocks.set_start_block(g, newfront)?;
                let entry = cx.fd.address();
                cx.fd.graph.blocks.set_initial_range(newfront, entry, entry)?;
            }
        }
        if self.has_possible_unreachable() {
            cx.fd.remove_unreachable_blocks(cx.env, false, true)?;
        }
        Ok(())
    }

    /// In case additional flow was truncated, add every pending address with no op to the
    /// `unprocessed` list (`findUnprocessed`).
    fn find_unprocessed(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let pending = self.addrlist.clone();
        for addr in pending {
            if self.visited.contains_key(&addr) {
                let op = self.target(cx, &addr)?;
                cx.fd.op_mark_start_basic(op);
            } else {
                self.unprocessed.push(addr);
            }
        }
        Ok(())
    }

    /// Fill in a special `RETURN` for every address of the `unprocessed` list
    /// (`fillinBranchStubs`).
    fn fill_in_branch_stubs(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        self.find_unprocessed(cx)?;
        self.unprocessed.sort(); // dedupUnprocessed
        self.unprocessed.dedup();
        let stubs = self.unprocessed.clone();
        for addr in stubs {
            let op = cx.artificial_halt(addr, of::MISSING)?;
            cx.fd.op_mark_start_basic(op);
            cx.fd.op_mark_start_instruction(op);
        }
        Ok(())
    }

    /// Collect the edges between basic blocks as pairs of ops (`collectEdges`): a fall-through
    /// to an op that starts a block, or an explicit branch.
    ///
    /// A `BRANCHIND` makes an edge to each distinct destination of its jump table, if it has one.
    fn collect_edges(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        if cx.fd.graph.blocks.graph_size(cx.fd.basic_blocks()) != 0 {
            return Err(CoreError::low("Basic blocks already calculated\n"));
        }
        let ops: Vec<OpId> = cx.fd.graph.ir.obank.iter_dead().collect();
        let falls_off = || CoreError::low("Flow falls through the end of the function");
        for (i, &op) in ops.iter().enumerate() {
            let nextstart = match ops.get(i + 1) {
                None => true,
                Some(&n) => cx.fd.graph.ir.obank[n].is_block_start(),
            };
            match cx.fd.graph.ir.obank[op].code() {
                OpCode::CpuiBranch => {
                    let targ_op = self.branch_target(cx, op)?;
                    self.block_edge1.push(op);
                    self.block_edge2.push(targ_op);
                }
                OpCode::CpuiBranchind => {
                    // If we are in this routine and there is no table then we must be doing
                    // partial flow analysis, so assume there are no branches out
                    let dests: Vec<Address> = match cx.fd.find_jump_table(op) {
                        Some(jt) => (0..jt.num_entries()).map(|i| jt.address_by_index(i)).collect(),
                        None => continue,
                    };
                    let mut seen: HashSet<OpId> = HashSet::new();
                    for dest in dests {
                        let targ_op = self.target(cx, &dest)?;
                        if !seen.insert(targ_op) {
                            continue; // Already a link between these blocks
                        }
                        self.block_edge1.push(op);
                        self.block_edge2.push(targ_op);
                    }
                }
                OpCode::CpuiReturn => {}
                OpCode::CpuiCbranch => {
                    let targ_op = self.fallthru_op(cx, op)?.ok_or_else(falls_off)?; // Put in fallthru edge
                    self.block_edge1.push(op);
                    self.block_edge2.push(targ_op);
                    let targ_op = self.branch_target(cx, op)?;
                    self.block_edge1.push(op);
                    self.block_edge2.push(targ_op);
                }
                _ => {
                    if nextstart {
                        // Put in fallthru edge if new basic block
                        let targ_op = self.fallthru_op(cx, op)?.ok_or_else(falls_off)?;
                        self.block_edge1.push(op);
                        self.block_edge2.push(targ_op);
                    }
                }
            }
        }
        Ok(())
    }

    /// Move the raw ops from the dead list into basic blocks, creating a block at every op marked
    /// as a block start, and record the initial address range of each (`splitBasic`).
    fn split_basic(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let ops: Vec<OpId> = cx.fd.graph.ir.obank.iter_dead().collect();
        let Some((&first, rest)) = ops.split_first() else { return Ok(()) };
        if !cx.fd.graph.ir.obank[first].is_block_start() {
            return Err(CoreError::low("First op not marked as entry point"));
        }
        let g = cx.fd.basic_blocks();
        let mut cur = cx.fd.graph.blocks.new_block_basic(g)?;
        cx.fd.graph.op_insert(first, cur, None)?;
        cx.fd.graph.blocks.set_start_block(g, cur)?;
        let mut start = cx.fd.graph.ir.obank[first].addr();
        let mut stop = start;
        for &op in rest {
            if cx.fd.graph.ir.obank[op].is_block_start() {
                cx.fd.graph.blocks.set_initial_range(cur, start, stop)?;
                cur = cx.fd.graph.blocks.new_block_basic(g)?; // Set up the next basic block
                start = cx.fd.graph.ir.obank[op].seq_num().addr();
                stop = start;
            } else {
                let next_addr = cx.fd.graph.ir.obank[op].addr();
                if stop < next_addr {
                    stop = next_addr;
                }
            }
            cx.fd.graph.op_insert(op, cur, None)?;
        }
        cx.fd.graph.blocks.set_initial_range(cur, start, stop)
    }

    /// Create the edges between the basic blocks from the collected op pairs (`connectBasic`).
    fn connect_basic(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let g = cx.fd.basic_blocks();
        for (&op, &targ_op) in self.block_edge1.iter().zip(&self.block_edge2) {
            let obank = &cx.fd.graph.ir.obank;
            let (Some(bs), Some(targ_bs)) = (obank[op].parent(), obank[targ_op].parent()) else {
                return Err(CoreError::low("Edge between ops that are not in blocks"));
            };
            cx.fd.graph.blocks.add_edge(g, bs, targ_bs)?;
        }
        Ok(())
    }
}
