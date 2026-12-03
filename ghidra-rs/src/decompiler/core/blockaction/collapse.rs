//! Building a code structure from a control-flow graph (`blockaction.hh/.cc`:
//! `CollapseStructure`).
//!
//! The algorithm: start with a control-flow graph of basic blocks (as [`Copy`](BlockKind::Copy)
//! blocks mirroring the permanent graph) and repeatedly search for sub-graphs that match a code
//! structure element (sequence, `if`, `if/else`, `while`, `do/while`, infinite loop, `switch`, ...),
//! noting the element and collapsing its component nodes into a single node. When no rule applies,
//! pick an edge (guided by the loops and by [`TraceDAG`]), mark it as an unstructured `goto` and
//! go on, until everything is collapsed to isolated blocks with no edges.

use std::collections::HashMap;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{BlockId, BlockKind, FuncGraph, OpId, SwitchJump};

use super::loop_body::{FloatingEdge, LoopBody};
use super::trace_dag::TraceDAG;

/// Build a code structure from a control-flow graph (`CollapseStructure`).
///
/// `graph` is the block graph being collapsed: the initial graph should be a copy of the permanent
/// control-flow graph, so its nodes are [`BlockKind::Copy`] blocks. See
/// [`BlockArena::build_copy`](crate::decompiler::core::ir::BlockArena::build_copy).
#[derive(Debug)]
pub struct CollapseStructure {
    finaltrace: bool,
    likelylistfull: bool,
    likelygoto: Vec<FloatingEdge>,
    likelyiter: usize,
    /// All the loops ever made, never reordered: a loop is named by its position here.
    loopbody: Vec<LoopBody>,
    /// The C++ `list<LoopBody>` order of the loops that are still in the list.
    loop_order: Vec<usize>,
    /// Position in `loop_order` of the current (innermost) loop.
    loopbodyiter: usize,
    graph: BlockId,
    dataflow_changecount: i32,
    max_implied_ref: i32,
    jump_tables: HashMap<OpId, SwitchJump>,
}

impl CollapseStructure {
    /// Prepare to collapse the control-flow graph `graph`. `max_implied_ref` is the architecture
    /// property of that name (the largest number of reads of a varnode that still lets it be an
    /// implied expression), which decides what a *complex* condition block is.
    pub fn new(graph: BlockId, max_implied_ref: i32) -> CollapseStructure {
        CollapseStructure {
            finaltrace: false,
            likelylistfull: false,
            likelygoto: Vec::new(),
            likelyiter: 0,
            loopbody: Vec::new(),
            loop_order: Vec::new(),
            loopbodyiter: 0,
            graph,
            dataflow_changecount: 0,
            max_implied_ref,
            jump_tables: HashMap::new(),
        }
    }

    /// Supply the jump tables of the function, keyed by the `BRANCHIND` op, for the switch blocks
    /// to read their case labels from (`Funcdata::findJumpTable`).
    pub fn with_jump_tables(mut self, tables: HashMap<OpId, SwitchJump>) -> CollapseStructure {
        self.jump_tables = tables;
        self
    }

    /// The number of data-flow changes made during structuring (`getChangeCount`).
    pub fn change_count(&self) -> i32 {
        self.dataflow_changecount
    }

    /// The loops that were found, in the order of the C++ `loopbody` list (innermost first once
    /// [`collapse_all`](Self::collapse_all) has run).
    pub fn loop_bodies(&self) -> impl Iterator<Item = &LoopBody> {
        self.loop_order.iter().map(|&i| &self.loopbody[i])
    }

    // =========================================================================================
    // Unstructured edge selection
    // =========================================================================================

    /// Mark the blocks that can *only* be reached from `root`, put them in `body` and mark them
    /// (`onlyReachableFromRoot`).
    fn only_reachable_from_root(&self, fg: &mut FuncGraph, root: BlockId, body: &mut Vec<BlockId>) {
        let a = &mut fg.blocks;
        let mut trial: Vec<BlockId> = Vec::new();
        let mut i = 0;
        a[root].set_mark();
        body.push(root);
        while i < body.len() {
            let bl = body[i];
            i += 1;
            for j in 0..a[bl].size_out() {
                let curbl = a[bl].out_block(j);
                if a[curbl].is_mark() {
                    continue;
                }
                let mut count = a[curbl].visit_count();
                if count == 0 {
                    trial.push(curbl); // New possible extension
                }
                count += 1;
                a[curbl].set_visit_count(count);
                if count as usize == a[curbl].size_in() {
                    a[curbl].set_mark();
                    body.push(curbl);
                }
            }
        }
        for t in trial {
            a[t].set_visit_count(0); // Make sure to clear the count
        }
    }

    /// Mark the edges exiting `body` (whose blocks are all marked) as unstructured gotos and count
    /// them (`markExitsAsGotos`).
    fn mark_exits_as_gotos(&self, fg: &mut FuncGraph, body: &[BlockId]) -> CoreResult<i32> {
        let a = &mut fg.blocks;
        let mut changecount = 0;
        for &bl in body {
            for j in 0..a[bl].size_out() {
                let curbl = a[bl].out_block(j);
                if !a[curbl].is_mark() {
                    a.set_goto_branch(bl, j)?; // mark edge as goto
                    changecount += 1;
                }
            }
        }
        Ok(changecount)
    }

    /// Find distinct control-flow roots (having no incoming edges) other than the first block. They
    /// delimit disjoint subsets of the graph (the blocks only reachable from the root). Search for
    /// one subset with cross-over edges, edges from it into another, mark its exiting edges as
    /// unstructured gotos and return `true` (`clipExtraRoots`).
    fn clip_extra_roots(&self, fg: &mut FuncGraph) -> CoreResult<bool> {
        let mut i = 1; // Skip the canonical root
        while i < fg.blocks.graph_size(self.graph) {
            let bl = fg.blocks.graph_block(self.graph, i);
            i += 1;
            if fg.blocks[bl].size_in() != 0 {
                continue;
            }
            let mut body = Vec::new();
            self.only_reachable_from_root(fg, bl, &mut body);
            let count = self.mark_exits_as_gotos(fg, &body)?;
            LoopBody::clear_marks(&mut fg.blocks, &body);
            if count != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Identify all the distinct loops in the graph by their back edge and create a [`LoopBody`]
    /// for each; `looporder` gets them sorted by head and first tail (`labelLoops`).
    fn label_loops(&mut self, fg: &FuncGraph, looporder: &mut Vec<usize>) {
        let a = &fg.blocks;
        for i in 0..a.graph_size(self.graph) {
            let bl = a.graph_block(self.graph, i);
            for j in 0..a[bl].size_in() {
                if a[bl].is_back_edge_in(j) {
                    // back-edge coming in must be from the bottom of a loop
                    let loopbottom = a[bl].in_block(j);
                    let mut lb = LoopBody::new(bl);
                    lb.add_tail(loopbottom);
                    self.loopbody.push(lb);
                    looporder.push(self.loopbody.len() - 1);
                }
            }
        }
        let bodies = &self.loopbody;
        looporder.sort_by(|&x, &y| LoopBody::compare_ends(&bodies[x], &bodies[y], a));
    }

    /// Find the loop bodies, then label all edges which exit their loops and generate a partial
    /// order on the loop bodies (`orderLoopBodies`).
    fn order_loop_bodies(&mut self, fg: &mut FuncGraph) {
        let mut looporder: Vec<usize> = Vec::new();
        self.label_loops(fg, &mut looporder);
        self.loop_order = (0..self.loopbody.len()).collect();
        if !self.loopbody.is_empty() {
            let oldsize = looporder.len();
            LoopBody::merge_identical_heads(&mut self.loopbody, &mut looporder);
            if oldsize != looporder.len() {
                // If there was merging, delete the subsumed loopbodies
                let bodies = &self.loopbody;
                self.loop_order.retain(|&i| bodies[i].head().is_some());
            }
            for k in 0..self.loop_order.len() {
                let me = self.loop_order[k];
                let mut body = Vec::new();
                self.loopbody[me].find_base(&mut fg.blocks, &mut body);
                LoopBody::label_containments(&mut self.loopbody, me, &fg.blocks, &body, &looporder);
                LoopBody::clear_marks(&mut fg.blocks, &body);
            }
            // Sort based on nesting depth (deepest come first); the sort is stable
            let bodies = &self.loopbody;
            self.loop_order.sort_by(|&x, &y| bodies[y].depth().cmp(&bodies[x].depth()));
            for k in 0..self.loop_order.len() {
                let me = self.loop_order[k];
                let mut body = Vec::new();
                self.loopbody[me].find_base(&mut fg.blocks, &mut body);
                let container = self.loopbody[me].immediate_container().map(|c| self.loopbody[c].clone());
                self.loopbody[me].find_exit(&mut fg.blocks, &body, container.as_ref());
                self.loopbody[me].order_tails(&fg.blocks);
                self.loopbody[me].extend(&mut fg.blocks, &mut body);
                self.loopbody[me].label_exit_edges(&fg.blocks, &body);
                LoopBody::clear_marks(&mut fg.blocks, &body);
            }
        }
        self.likelylistfull = false;
        self.loopbodyiter = 0;
    }

    /// Find the current innermost loop and make sure its likely-goto edges are calculated. If there
    /// are no loops, make sure the likely-goto edges are calculated for the final DAG. Returns
    /// `true` if there are likely unstructured edges left to provide (`updateLoopBody`).
    fn update_loop_body(&mut self, fg: &mut FuncGraph) -> CoreResult<bool> {
        if self.finaltrace {
            // If we've already performed trace on DAG with no likely goto edges, don't repeat it
            return Ok(false);
        }
        let mut loopbottom: Option<BlockId> = None;
        let mut looptop: Option<BlockId> = None;
        while self.loopbodyiter < self.loop_order.len() {
            // Last innermost loop
            let cur = self.loop_order[self.loopbodyiter];
            loopbottom = self.loopbody[cur].update(&fg.blocks, self.graph);
            if let Some(lb) = loopbottom {
                looptop = self.loopbody[cur].head();
                if Some(lb) == looptop {
                    // Check for single node looping back to itself. If sizeout is 1 or 2, the loop
                    // would have collapsed, so the node is likely a switch.
                    self.likelygoto.clear();
                    self.likelygoto.push(FloatingEdge::new(lb, lb)); // Mark the loop edge as a goto
                    self.likelyiter = 0;
                    self.likelylistfull = true;
                    return Ok(true);
                }
                if !self.likelylistfull || self.likelyiter != self.likelygoto.len() {
                    break; // Loop still exists
                }
            }
            self.loopbodyiter += 1;
            self.likelylistfull = false; // Need to generate likely list for new loopbody (or no loopbody)
            loopbottom = None;
        }
        if self.likelylistfull && self.likelyiter != self.likelygoto.len() {
            return Ok(true);
        }

        // If we reach here, need to generate likely gotos for a new inner loop or DAG
        self.likelygoto.clear(); // Clear out any old likely gotos from last inner loop
        let graph = self.graph;
        {
            let mut tracer = TraceDAG::new(&mut self.likelygoto);
            if let Some(lbot) = loopbottom {
                tracer.add_root(looptop.expect("loop has a head")); // Trace from the top of the loop
                tracer.set_finish_block(lbot);
                let cur = self.loop_order[self.loopbodyiter];
                self.loopbody[cur].set_exit_marks(&mut fg.blocks, graph); // Set the bounds of the TraceDAG
            } else {
                for i in 0..fg.blocks.graph_size(graph) {
                    let bl = fg.blocks.graph_block(graph, i);
                    if fg.blocks[bl].size_in() == 0 {
                        tracer.add_root(bl);
                    }
                }
            }
            tracer.initialize();
            tracer.push_branches(&mut fg.blocks)?;
        }
        self.likelylistfull = true; // Mark likelygoto generation complete for current loop or DAG
        if loopbottom.is_some() {
            let cur = self.loop_order[self.loopbodyiter];
            self.loopbody[cur].emit_likely_edges(&fg.blocks, &mut self.likelygoto, graph);
            self.loopbody[cur].clear_exit_marks(&mut fg.blocks, graph);
        } else if self.likelygoto.is_empty() {
            self.finaltrace = true; // No loops left and trace didn't find gotos
            return Ok(false);
        }
        self.likelyiter = 0;
        Ok(true)
    }

    /// Pick an edge from among the likely-goto list generated by a trace of the current innermost
    /// loop and mark it unstructured (`selectGoto`). Given ongoing collapsing, this may involve
    /// updating which loop is currently innermost and throwing out potential edges whose end
    /// points have already been collapsed. Returns the block whose outgoing edge was marked, or
    /// `None` if the extra roots were clipped instead.
    ///
    /// # Errors
    /// There is nothing left to mark: the structure cannot be finished.
    fn select_goto(&mut self, fg: &mut FuncGraph) -> CoreResult<Option<BlockId>> {
        while self.update_loop_body(fg)? {
            while self.likelyiter < self.likelygoto.len() {
                let i = self.likelyiter;
                let cur = self.likelygoto[i].get_current_edge(&fg.blocks, self.graph);
                self.likelyiter += 1;
                if let Some((startbl, outedge)) = cur {
                    fg.blocks.set_goto_branch(startbl, outedge)?; // Mark the selected branch as goto
                    return Ok(Some(startbl));
                }
            }
        }
        if !self.clip_extra_roots(fg)? {
            return Err(CoreError::low("Could not finish collapsing block structure"));
        }
        Ok(None)
    }

    // =========================================================================================
    // The rules
    // =========================================================================================

    fn negate(&mut self, fg: &mut FuncGraph, bl: BlockId) {
        if fg.blocks.negate_condition(bl, true, &mut fg.ir.obank) {
            self.dataflow_changecount += 1;
        }
    }

    /// Try to concatenate a straight sequence of blocks starting with `bl` (`ruleBlockCat`). All
    /// of the internal edges should be DAG edges (no exit, goto or loop back); the final edge can
    /// be an exit or a loop back.
    fn rule_block_cat(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 1 {
            return Ok(false);
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if a[bl].size_in() == 1 && a[a[bl].in_block(0)].size_out() == 1 {
            return Ok(false); // Must be start of chain
        }
        let mut outblock = a[bl].out_block(0);
        if outblock == bl {
            return Ok(false); // No looping
        }
        if a[outblock].size_in() != 1 {
            return Ok(false); // Nothing else can hit outblock
        }
        if !a[bl].is_decision_out(0) {
            return Ok(false); // Not a goto or a loopbottom
        }
        if a[outblock].is_switch_out() {
            return Ok(false); // Switch must be resolved first
        }
        let mut nodes = vec![bl, outblock]; // The first two blocks being concatenated
        while a[outblock].size_out() == 1 {
            let outbl2 = a[outblock].out_block(0);
            if outbl2 == bl {
                break; // No looping
            }
            if a[outbl2].size_in() != 1 {
                break; // Nothing else can hit outblock
            }
            if !a[outblock].is_decision_out(0) {
                break; // Don't use loop bottom
            }
            if a[outbl2].is_switch_out() {
                break; // Switch must be resolved first
            }
            outblock = outbl2;
            nodes.push(outblock); // Extend the cat chain
        }
        fg.blocks.new_block_list(self.graph, &nodes)?; // Concatenate the nodes into a single block
        Ok(true)
    }

    /// Try to find an OR condition (finding ANDs by duality) starting with `bl` (`ruleBlockOr`).
    /// The top of the OR should not perform gotos, and the edge to the `orblock` should not be an
    /// exit or a loop back.
    fn rule_block_or(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false);
        }
        if a[bl].is_goto_out(0) || a[bl].is_goto_out(1) {
            return Ok(false);
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        // NOTE: complex behavior can happen in the first block because we (may) only print the
        // branch
        for i in 0..2 {
            let a = &fg.blocks;
            let orblock = a[bl].out_block(i); // False out is other part of OR
            if orblock == bl {
                continue; // orblock cannot be same block
            }
            if a[orblock].size_in() != 1 {
                continue; // Nothing else can hit orblock
            }
            if a[orblock].size_out() != 2 {
                continue; // orblock must also be binary condition
            }
            if a[orblock].is_interior_goto_target() {
                continue; // No unstructured jumps into or
            }
            if a[orblock].is_switch_out() {
                continue;
            }
            if a[bl].is_back_edge_out(i) {
                continue; // Don't use loop branch to get to orblock
            }
            if a.is_complex(orblock, &fg.ir, self.max_implied_ref) {
                continue;
            }
            let clauseblock = a[bl].out_block(1 - i);
            if clauseblock == bl {
                continue; // No looping
            }
            if clauseblock == orblock {
                continue;
            }
            let Some(j) = (0..2).find(|&j| clauseblock == a[orblock].out_block(j)) else {
                continue; // Clauses don't match
            };
            if a[orblock].out_block(1 - j) == bl {
                continue; // No looping
            }
            // Do we need to check that bl.isBackEdgeOut(i) => orblock.isBackEdgeOut(j) and
            // bl.isLoopExitOut(i) => orblock.isLoopExitOut(j)?
            if i == 1 {
                // orblock needs to be false out of bl
                self.negate(fg, bl);
            }
            if j == 0 {
                // clauseblock needs to be true out of orblock
                self.negate(fg, orblock);
            }
            fg.blocks.new_block_condition(self.graph, bl, orblock)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Try to structure a *proper* if (no `else` clause) starting from `bl` (`ruleBlockProperIf`).
    /// The edge to the clause should not be an exit or loop bottom; the outgoing edges can be.
    fn rule_block_proper_if(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false); // Must be binary condition
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if a[bl].out_block(0) == bl || a[bl].out_block(1) == bl {
            return Ok(false); // No loops
        }
        if a[bl].is_goto_out(0) || a[bl].is_goto_out(1) {
            return Ok(false); // Neither branch must be unstructured
        }
        for i in 0..2 {
            let a = &fg.blocks;
            let clauseblock = a[bl].out_block(i);
            if a[clauseblock].size_in() != 1 {
                continue; // Nothing else can hit clauseblock
            }
            if a[clauseblock].size_out() != 1 {
                continue; // Only one way out of clause
            }
            if a[clauseblock].is_switch_out() {
                continue; // Don't use switch (possibly with goto edges)
            }
            if !a[bl].is_decision_out(i) {
                continue; // Don't use loopbottom or exit
            }
            if a[clauseblock].is_goto_out(0) {
                continue; // No unstructured jumps out of clause
            }
            let outblock = a[clauseblock].out_block(0);
            if outblock != a[bl].out_block(1 - i) {
                continue; // Path after clause must be the same
            }
            if i == 0 {
                // Clause must be true
                self.negate(fg, bl);
            }
            fg.blocks.new_block_if(self.graph, bl, clauseblock)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Try to find an if/else structure starting with `bl` (`ruleBlockIfElse`). Edges into the
    /// clauses cannot be goto, exit or loop back; the returning edges can be exit or loop back.
    fn rule_block_if_else(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false); // Must be binary condition
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if !a[bl].is_decision_out(0) || !a[bl].is_decision_out(1) {
            return Ok(false);
        }
        let tc = a[bl].true_out();
        let fc = a[bl].false_out();
        if a[tc].size_in() != 1 {
            return Ok(false); // Nothing else must hit true clause
        }
        if a[fc].size_in() != 1 {
            return Ok(false); // Nothing else must hit false clause
        }
        if a[tc].size_out() != 1 {
            return Ok(false); // Only one exit from clause
        }
        if a[fc].size_out() != 1 {
            return Ok(false);
        }
        let outblock = a[tc].out_block(0);
        if outblock == bl {
            return Ok(false); // No loops
        }
        if outblock != a[fc].out_block(0) {
            return Ok(false); // Clauses must exit to same place
        }
        if a[tc].is_switch_out() || a[fc].is_switch_out() {
            return Ok(false);
        }
        if a[tc].is_goto_out(0) || a[fc].is_goto_out(0) {
            return Ok(false);
        }
        fg.blocks.new_block_if_else(self.graph, bl, tc, fc)?;
        Ok(true)
    }

    /// For `bl`, look for an outgoing edge marked as unstructured and create or update the goto or
    /// multi-goto structure (`ruleBlockGoto`).
    fn rule_block_goto(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let sizeout = fg.blocks[bl].size_out();
        for i in 0..sizeout {
            if fg.blocks[bl].is_goto_out(i) {
                if fg.blocks[bl].is_switch_out() {
                    fg.blocks.new_block_multi_goto(self.graph, bl, i)?;
                    return Ok(true);
                }
                if sizeout == 2 {
                    if !fg.blocks[bl].is_goto_out(1) {
                        // True branch must be goto
                        self.negate(fg, bl);
                    }
                    fg.blocks.new_block_if_goto(self.graph, bl)?;
                    return Ok(true);
                }
                if sizeout == 1 {
                    fg.blocks.new_block_goto(self.graph, bl)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Try to find an if structure, where the condition clause does not exit, starting with `bl`
    /// (`ruleBlockIfNoExit`). If the other out edge also leads to a block with no way out, both go
    /// into one if with two bodies, and `ActionPreferComplement` chooses their order.
    fn rule_block_if_no_exit(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false); // Must be binary condition
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if a[bl].out_block(0) == bl || a[bl].out_block(1) == bl {
            return Ok(false); // No loops
        }
        if a[bl].is_goto_out(0) || a[bl].is_goto_out(1) {
            return Ok(false);
        }
        for i in 0..2 {
            let a = &fg.blocks;
            let clauseblock = a[bl].out_block(i);
            if a[clauseblock].size_in() != 1 {
                continue; // Nothing else must hit clause
            }
            if a[clauseblock].size_out() != 0 {
                continue; // Must be no way out of clause
            }
            if a[clauseblock].is_switch_out() {
                continue;
            }
            if !a[bl].is_decision_out(i) {
                continue;
            }
            if i == 0 {
                let otherblock = a[bl].out_block(1);
                if a[otherblock].size_in() == 1
                    && a[otherblock].size_out() == 0
                    && !a[otherblock].is_switch_out()
                    && a[bl].is_decision_out(1)
                {
                    // Both out edges go to "no exit" blocks
                    self.negate(fg, bl);
                    fg.blocks.new_block_if_no_exit(self.graph, bl, clauseblock, otherblock)?;
                    return Ok(true);
                }
                // clause must be true out of bl
                self.negate(fg, bl);
            }
            fg.blocks.new_block_if(self.graph, bl, clauseblock)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Try to find a while/do structure starting with `bl` (`ruleBlockWhileDo`). Any `break` or
    /// `continue` must already have been collapsed as some form of goto.
    fn rule_block_while_do(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false); // Must be binary condition
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if a[bl].out_block(0) == bl || a[bl].out_block(1) == bl {
            return Ok(false); // No loops at this point
        }
        if a[bl].is_interior_goto_target() {
            return Ok(false);
        }
        if a[bl].is_goto_out(0) || a[bl].is_goto_out(1) {
            return Ok(false);
        }
        for i in 0..2 {
            let a = &fg.blocks;
            let clauseblock = a[bl].out_block(i);
            if a[clauseblock].size_in() != 1 {
                continue; // Nothing else must hit clause
            }
            if a[clauseblock].size_out() != 1 {
                continue; // Only one way out of clause
            }
            if a[clauseblock].is_switch_out() {
                continue;
            }
            if a[clauseblock].out_block(0) != bl {
                continue; // Clause must loop back to bl
            }
            let overflow = a.is_complex(bl, &fg.ir, self.max_implied_ref); // Check if we need overflow syntax
            if (i == 0) != overflow {
                // clause must be true out of bl unless we use overflow syntax
                self.negate(fg, bl);
            }
            let newbl = fg.blocks.new_block_while_do(self.graph, bl, clauseblock)?;
            if overflow {
                fg.blocks.set_overflow_syntax(newbl);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Try to find a do/while structure starting with `bl` (`ruleBlockDoWhile`). Any `break` and
    /// `continue` must already have been collapsed as some form of goto.
    fn rule_block_do_while(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 2 {
            return Ok(false); // Must be binary condition
        }
        if a[bl].is_switch_out() {
            return Ok(false);
        }
        if a[bl].is_goto_out(0) || a[bl].is_goto_out(1) {
            return Ok(false);
        }
        for i in 0..2 {
            if fg.blocks[bl].out_block(i) != bl {
                continue; // Must loop back on itself
            }
            if i == 0 {
                // must loop on true condition
                self.negate(fg, bl);
            }
            fg.blocks.new_block_do_while(self.graph, bl)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Try to find a loop with no exits, starting at `bl` (`ruleBlockInfLoop`).
    fn rule_block_inf_loop(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if a[bl].size_out() != 1 {
            return Ok(false); // Must only be one way out
        }
        // If the single out edge is from a switch (BRANCHIND) and also forms an infinite loop, the
        // switch rule will not hit because the switch won't have a proper exit block. So this rule
        // collapses it by NOT checking for switch.
        if a[bl].is_goto_out(0) {
            return Ok(false);
        }
        if a[bl].out_block(0) != bl {
            return Ok(false); // Must fall into itself
        }
        fg.blocks.new_block_inf_loop(self.graph, bl)?;
        Ok(true)
    }

    /// Check for switch edges that go straight to the exit block (`checkSwitchSkips`).
    ///
    /// Many jump table schemes have a *default* (i.e. if nothing else matches) edge. This edge
    /// cannot be a normal `case`, as there would be too many labels. The edge must either be
    /// labeled as the default or it must go straight to the exit block. If there is a default
    /// edge, and it does not go straight to the exit, there can be no other edge that skips
    /// straight to the exit. If such skip edges exist they are converted to gotos and `false` is
    /// returned.
    fn check_switch_skips(&self, fg: &mut FuncGraph, switchbl: BlockId, exitblock: Option<BlockId>) -> CoreResult<bool> {
        let Some(exitblock) = exitblock else { return Ok(true) };
        // Is there a "default" edge that goes straight to the exitblock
        let a = &fg.blocks;
        let sizeout = a[switchbl].size_out();
        let mut defaultnottoexit = false;
        let mut anyskiptoexit = false;
        for edgenum in 0..sizeout {
            if a[switchbl].out_block(edgenum) == exitblock {
                if !a[switchbl].is_default_branch(edgenum) {
                    anyskiptoexit = true;
                }
            } else if a[switchbl].is_default_branch(edgenum) {
                defaultnottoexit = true;
            }
        }
        if !anyskiptoexit {
            return Ok(true);
        }
        if !defaultnottoexit && matches!(a[switchbl].kind(), BlockKind::MultiGoto { .. }) && a.has_default_goto(switchbl) {
            defaultnottoexit = true;
        }
        if !defaultnottoexit {
            return Ok(true);
        }
        for edgenum in 0..sizeout {
            if fg.blocks[switchbl].out_block(edgenum) == exitblock && !fg.blocks[switchbl].is_default_branch(edgenum) {
                fg.blocks.set_goto_branch(switchbl, edgenum)?;
            }
        }
        Ok(false)
    }

    /// Try to find a switch structure starting with `bl` (`ruleBlockSwitch`).
    fn rule_block_switch(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if !a[bl].is_switch_out() {
            return Ok(false);
        }
        let mut exitblock: Option<BlockId> = None;
        let sizeout = a[bl].size_out();

        // Find "obvious" exitblock, is sizeIn>1 or sizeOut>1
        for i in 0..sizeout {
            let curbl = a[bl].out_block(i);
            if curbl == bl {
                exitblock = Some(curbl); // Exit back to top of switch (loop)
                break;
            }
            if a[curbl].size_out() > 1 {
                exitblock = Some(curbl);
                break;
            }
            if a[curbl].size_in() > 1 {
                exitblock = Some(curbl);
                break;
            }
        }
        match exitblock {
            None => {
                // Every immediate block out of switch must have sizeIn==1 and sizeOut<=1. Any
                // immediate block that was an "exitblock" would have no cases exiting to it
                // (because sizeIn==1). If that block had an output, that output can also viably be
                // an output. So as soon as we see an immediate block with an output, we make the
                // output the exit
                for i in 0..sizeout {
                    let curbl = a[bl].out_block(i);
                    if a[curbl].is_goto_in(0) {
                        return Ok(false); // In cannot be a goto
                    }
                    if a[curbl].is_switch_out() {
                        return Ok(false); // Must resolve nested switch first
                    }
                    if a[curbl].size_out() == 1 {
                        if a[curbl].is_goto_out(0) {
                            return Ok(false); // Out cannot be goto
                        }
                        match exitblock {
                            Some(ex) => {
                                if ex != a[curbl].out_block(0) {
                                    return Ok(false);
                                }
                            }
                            None => exitblock = Some(a[curbl].out_block(0)),
                        }
                    }
                }
            }
            Some(ex) => {
                // From here we have a determined exitblock
                if (0..a[ex].size_in()).any(|i| a[ex].is_goto_in(i)) {
                    return Ok(false); // No in gotos to exitblock
                }
                if (0..a[ex].size_out()).any(|i| a[ex].is_goto_out(i)) {
                    return Ok(false); // No out gotos from exitblock
                }
                for i in 0..sizeout {
                    let curbl = a[bl].out_block(i);
                    if curbl == ex {
                        continue; // The switch can go straight to the exit block
                    }
                    if a[curbl].size_in() > 1 {
                        return Ok(false); // A case can only have the switch fall into it
                    }
                    if a[curbl].is_goto_in(0) {
                        return Ok(false); // In cannot be a goto
                    }
                    if a[curbl].size_out() > 1 {
                        return Ok(false); // There can be at most 1 exit from a case
                    }
                    if a[curbl].size_out() == 1 {
                        if a[curbl].is_goto_out(0) {
                            return Ok(false); // Out cannot be goto
                        }
                        if a[curbl].out_block(0) != ex {
                            return Ok(false); // which must be to the exitblock
                        }
                    }
                    if a[curbl].is_switch_out() {
                        return Ok(false); // Nested switch must be resolved first
                    }
                }
            }
        }

        if !self.check_switch_skips(fg, bl, exitblock)? {
            return Ok(true); // We match, but have special condition that adds gotos
        }

        let mut cases = vec![bl];
        for i in 0..sizeout {
            let curbl = fg.blocks[bl].out_block(i);
            if Some(curbl) == exitblock {
                continue; // Don't include exit as a case
            }
            cases.push(curbl);
        }
        let jump = fg.blocks.last_op_of(bl).and_then(|op| self.jump_tables.get(&op).cloned());
        fg.blocks.new_block_switch(self.graph, &cases, exitblock.is_some(), jump)?;
        Ok(true)
    }

    /// Look for a switch case that falls through to another switch case, starting with the switch
    /// block `bl` (`ruleCaseFallthru`).
    fn rule_case_fallthru(&mut self, fg: &mut FuncGraph, bl: BlockId) -> CoreResult<bool> {
        let a = &fg.blocks;
        if !a[bl].is_switch_out() {
            return Ok(false);
        }
        let sizeout = a[bl].size_out();
        let mut nonfallthru = 0; // Count of exits that are not fallthru
        let mut fallthru: Vec<BlockId> = Vec::new();
        for i in 0..sizeout {
            let curbl = a[bl].out_block(i);
            if curbl == bl {
                return Ok(false); // Cannot exit to itself
            }
            if a[curbl].size_in() > 2 || a[curbl].size_out() > 1 {
                nonfallthru += 1;
            } else if a[curbl].size_out() == 1 {
                let target = a[curbl].out_block(0);
                if a[target].size_in() == 2 && a[target].size_out() <= 1 {
                    let inslot = a[curbl].out_rev_index(0);
                    if a[target].in_block(1 - inslot) == bl {
                        fallthru.push(curbl);
                    }
                }
            }
            if nonfallthru > 1 {
                return Ok(false); // Can have at most 1 other exit block
            }
        }
        if fallthru.is_empty() {
            return Ok(false); // No fall thru candidates
        }
        // Mark the fallthru edges as gotos
        for curbl in fallthru {
            fg.blocks.set_goto_branch(curbl, 0)?;
        }
        Ok(true)
    }

    // =========================================================================================
    // The main loop
    // =========================================================================================

    /// Collapse everything until no additional rules apply (`collapseInternal`). If handed a
    /// particular block, try simplifying from that block first. Returns the count of *isolated*
    /// blocks (with no incoming or outgoing edges).
    fn collapse_internal(&mut self, fg: &mut FuncGraph, mut targetbl: Option<BlockId>) -> CoreResult<usize> {
        let g = self.graph;
        let mut isolated_count;
        loop {
            loop {
                let mut change = false;
                let mut index = 0;
                isolated_count = 0;
                while index < fg.blocks.graph_size(g) {
                    let bl = match targetbl.take() {
                        None => {
                            index += 1;
                            fg.blocks.graph_block(g, index - 1)
                        }
                        Some(t) => {
                            change = true; // but force a change so we still go through all blocks
                            index = fg.blocks.graph_size(g); // Only target the block once
                            t
                        }
                    };
                    if fg.blocks[bl].size_in() == 0 && fg.blocks[bl].size_out() == 0 {
                        // A completely collapsed block: this does not constitute a change
                        isolated_count += 1;
                        continue;
                    }
                    // Try each rule on the block
                    if self.rule_block_goto(fg, bl)?
                        || self.rule_block_cat(fg, bl)?
                        || self.rule_block_proper_if(fg, bl)?
                        || self.rule_block_if_else(fg, bl)?
                        || self.rule_block_while_do(fg, bl)?
                        || self.rule_block_do_while(fg, bl)?
                        || self.rule_block_inf_loop(fg, bl)?
                        || self.rule_block_switch(fg, bl)?
                    {
                        change = true;
                    }
                    // (ruleBlockOr is deliberately not tried here: collapseConditions does it)
                }
                if !change {
                    break;
                }
            }
            // Applying IfNoExit rule too early can cause other (preferable) rules to miss. Only
            // apply the rule if nothing else can apply
            let mut fullchange = false;
            for index in 0..fg.blocks.graph_size(g) {
                let bl = fg.blocks.graph_block(g, index);
                if self.rule_block_if_no_exit(fg, bl)? {
                    // If no other change is possible but still blocks left, try ifnoexit
                    fullchange = true;
                    break;
                }
                if self.rule_case_fallthru(fg, bl)? {
                    // Check for fallthru cases in a switch
                    fullchange = true;
                    break;
                }
            }
            if !fullchange {
                break;
            }
        }
        Ok(isolated_count)
    }

    /// Simplify just the conditional AND/OR constructions (`collapseConditions`).
    fn collapse_conditions(&mut self, fg: &mut FuncGraph) -> CoreResult<()> {
        loop {
            let mut change = false;
            let mut i = 0;
            while i < fg.blocks.graph_size(self.graph) {
                let bl = fg.blocks.graph_block(self.graph, i);
                if self.rule_block_or(fg, bl)? {
                    change = true;
                }
                i += 1;
            }
            if !change {
                return Ok(());
            }
        }
    }

    /// Collapse everything in the control-flow graph to isolated blocks with no inputs and outputs
    /// (`collapseAll`).
    ///
    /// # Errors
    /// The graph cannot be collapsed (no unstructured edge can be found to break a deadlock), or a
    /// block is not as the rules expect.
    pub fn collapse_all(&mut self, fg: &mut FuncGraph) -> CoreResult<()> {
        self.finaltrace = false;
        fg.blocks.clear_visit_count(self.graph);
        self.order_loop_bodies(fg);

        self.collapse_conditions(fg)?;

        let mut isolated_count = self.collapse_internal(fg, None)?;
        while isolated_count < fg.blocks.graph_size(self.graph) {
            let targetbl = self.select_goto(fg)?;
            isolated_count = self.collapse_internal(fg, targetbl)?;
        }
        Ok(())
    }
}
