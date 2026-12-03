//! The arena of flow blocks and the graph algorithms over it (`block.cc`: `FlowBlock` edge
//! editing and `BlockGraph`).
//!
//! [`BlockArena`] owns every [`FlowBlock`] of one function, the control-flow graph of basic blocks
//! and the hierarchy of structured blocks alike, and is the only thing that touches two blocks at
//! once. C++ `BlockGraph::list` is the component list inside a block of [`BlockKind::Graph`]; each
//! component names that block as its parent. A C++ method of `FlowBlock` or `BlockGraph` becomes a
//! method here taking the receiver's [`BlockId`] first (for `BlockGraph` methods that is the
//! graph `g`).
//!
//! Ops and varnodes are not owned by the arena. The operations that read them take the op arena
//! or an [`IrGraph`](super::op_graph::IrGraph) as an explicit parameter; the editing operations
//! that must keep both arenas in step are on [`FuncGraph`](super::func_graph::FuncGraph).
//!
//! # Differences from the C++ that are not signature changes
//!
//! * `FlowBlock::findCommonBlock` marks blocks with `f_mark` while it climbs the dominator tree
//!   and clears the marks afterwards. Here the marks are a local set: the answer is the same, and
//!   the function can take `&self` (which [`BlockOps`] needs).
//! * `FlowBlock::dedup` uses `f_mark`/`f_mark2` the same way and is likewise local.
//! * Cases where C++ dereferences a null pointer (an empty basic block's `back()`, a block that is
//!   not in its parent's list) are either errors or answer `None`; each is noted at the method.

use std::collections::HashSet;
use std::ops::{Index, IndexMut};

use slotmap::SlotMap;

use crate::decompiler::core::error::{CoreError, CoreResult};

use super::flow_block::{block_flags as bf, edge_flags as ef, BlockEdge, BlockKind, FlowBlock};
use super::ids::{BlockId, OpId};
use super::op_bank::PcodeOpBank;
use super::op_flags::op_flags as of;
use super::pcode_op::BlockOps;
use crate::decompiler::opcodes::op_code::OpCode;

/// All the flow blocks of one function (`FlowBlock` and its subclasses).
#[derive(Clone, Debug, Default)]
pub struct BlockArena {
    blocks: SlotMap<BlockId, FlowBlock>,
}

impl Index<BlockId> for BlockArena {
    type Output = FlowBlock;
    fn index(&self, id: BlockId) -> &FlowBlock {
        &self.blocks[id]
    }
}

impl IndexMut<BlockId> for BlockArena {
    fn index_mut(&mut self, id: BlockId) -> &mut FlowBlock {
        &mut self.blocks[id]
    }
}

impl BlockArena {
    /// An empty arena.
    pub fn new() -> BlockArena {
        BlockArena { blocks: SlotMap::with_key() }
    }

    /// Number of blocks of every kind in the arena.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Is the arena empty?
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// The block, or `None` if the id is stale.
    pub fn get(&self, id: BlockId) -> Option<&FlowBlock> {
        self.blocks.get(id)
    }

    /// Give every structured switch block the case labels of its (now recovered) jump table,
    /// keyed by the `BRANCHIND` (`BlockSwitch::jump` is the live `JumpTable` in C++, so labels
    /// recovered after the switch was structured are seen at once). Returns whether any switch
    /// block changed.
    pub fn refresh_switch_labels(&mut self, tables: &std::collections::HashMap<crate::decompiler::core::ir::OpId, super::SwitchJump>) -> bool {
        let mut changed = false;
        for block in self.blocks.values_mut() {
            let BlockKind::Switch { data, .. } = &mut block.kind else { continue };
            let Some(jump) = data.jump.as_mut() else { continue };
            let Some(table) = jump.indirect_op.and_then(|op| tables.get(&op)) else { continue };
            if jump.labels != table.labels {
                jump.labels.clone_from(&table.labels);
                changed = true;
            }
        }
        changed
    }

    /// Allocate a block of the given kind that belongs to no graph yet. Components are added to a
    /// graph with [`add_block`](Self::add_block) or the `new_block*` factories.
    pub fn alloc(&mut self, kind: BlockKind) -> BlockId {
        self.blocks.insert(FlowBlock::new(kind))
    }

    /// The component list of graph `g` (`BlockGraph::getList`); empty if `g` is not a graph.
    pub fn components(&self, g: BlockId) -> &[BlockId] {
        self.blocks[g].components().unwrap_or(&[])
    }

    /// Number of components (`BlockGraph::getSize`).
    pub fn graph_size(&self, g: BlockId) -> usize {
        self.components(g).len()
    }

    /// The `i`-th component (`BlockGraph::getBlock`).
    pub fn graph_block(&self, g: BlockId, i: usize) -> BlockId {
        self.components(g)[i]
    }

    fn graph_list_mut(&mut self, g: BlockId) -> CoreResult<&mut Vec<BlockId>> {
        self.blocks[g].components_mut().ok_or_else(|| CoreError::low("Block is not a block graph"))
    }

    // =========================================================================================
    // FlowBlock: edge editing
    // =========================================================================================

    /// Add an edge coming into `this` from `b` (`addInEdge`).
    pub fn add_in_edge(&mut self, this: BlockId, b: BlockId, lab: u32) {
        let ourrev = self.blocks[b].outofthis.len();
        let brev = self.blocks[this].intothis.len();
        self.blocks[this].intothis.push(BlockEdge { label: lab, point: b, reverse_index: ourrev });
        self.blocks[b].outofthis.push(BlockEdge { label: lab, point: this, reverse_index: brev });
    }

    /// Delete the *in* half of an edge, correcting the reverse indexes of the edges that slide
    /// down (`halfDeleteInEdge`). The other half must be deleted by the caller.
    pub fn half_delete_in_edge(&mut self, this: BlockId, mut slot: usize) {
        let n = self.blocks[this].intothis.len();
        while slot + 1 < n {
            let edge = self.blocks[this].intothis[slot + 1];
            self.blocks[this].intothis[slot] = edge;
            // Correct the index coming the other way
            self.blocks[edge.point].outofthis[edge.reverse_index].reverse_index -= 1;
            slot += 1;
        }
        self.blocks[this].intothis.pop();
    }

    /// Delete the *out* half of an edge, correcting the reverse indexes of the edges that slide
    /// down (`halfDeleteOutEdge`). The other half must be deleted by the caller.
    pub fn half_delete_out_edge(&mut self, this: BlockId, mut slot: usize) {
        let n = self.blocks[this].outofthis.len();
        while slot + 1 < n {
            let edge = self.blocks[this].outofthis[slot + 1];
            self.blocks[this].outofthis[slot] = edge;
            self.blocks[edge.point].intothis[edge.reverse_index].reverse_index -= 1;
            slot += 1;
        }
        self.blocks[this].outofthis.pop();
    }

    /// Remove an incoming edge, both halves (`removeInEdge`).
    pub fn remove_in_edge(&mut self, this: BlockId, slot: usize) {
        let BlockEdge { point: b, reverse_index: rev, .. } = self.blocks[this].intothis[slot];
        self.half_delete_in_edge(this, slot);
        self.half_delete_out_edge(b, rev);
    }

    /// Remove an outgoing edge, both halves (`removeOutEdge`).
    pub fn remove_out_edge(&mut self, this: BlockId, slot: usize) {
        let BlockEdge { point: b, reverse_index: rev, .. } = self.blocks[this].outofthis[slot];
        self.half_delete_out_edge(this, slot);
        self.half_delete_in_edge(b, rev);
    }

    /// Make the incoming edge `num` flow from `b` instead; the label is kept (`replaceInEdge`).
    pub fn replace_in_edge(&mut self, this: BlockId, num: usize, b: BlockId) {
        let old = self.blocks[this].intothis[num];
        self.half_delete_out_edge(old.point, old.reverse_index);
        let newrev = self.blocks[b].outofthis.len();
        let edge = &mut self.blocks[this].intothis[num];
        edge.point = b;
        edge.reverse_index = newrev;
        let label = edge.label;
        self.blocks[b].outofthis.push(BlockEdge { label, point: this, reverse_index: num });
    }

    /// Make the outgoing edge `num` flow to `b` instead; the label is kept (`replaceOutEdge`).
    pub fn replace_out_edge(&mut self, this: BlockId, num: usize, b: BlockId) {
        let old = self.blocks[this].outofthis[num];
        self.half_delete_in_edge(old.point, old.reverse_index);
        let newrev = self.blocks[b].intothis.len();
        let edge = &mut self.blocks[this].outofthis[num];
        edge.point = b;
        edge.reverse_index = newrev;
        let label = edge.label;
        self.blocks[b].intothis.push(BlockEdge { label, point: this, reverse_index: num });
    }

    /// Remove edges `in_slot` and `out_slot` from `this`, but create a new edge between the
    /// in-block and the out-block, preserving position in their edge lists (`replaceEdgesThru`).
    pub fn replace_edges_thru(&mut self, this: BlockId, in_slot: usize, out_slot: usize) {
        let inedge = self.blocks[this].intothis[in_slot];
        let outedge = self.blocks[this].outofthis[out_slot];
        let (inb, inblock_outslot) = (inedge.point, inedge.reverse_index);
        let (outb, outblock_inslot) = (outedge.point, outedge.reverse_index);
        {
            let e = &mut self.blocks[inb].outofthis[inblock_outslot];
            e.point = outb;
            e.reverse_index = outblock_inslot;
        }
        {
            let e = &mut self.blocks[outb].intothis[outblock_inslot];
            e.point = inb;
            e.reverse_index = inblock_outslot;
        }
        self.half_delete_in_edge(this, in_slot);
        self.half_delete_out_edge(this, out_slot);
    }

    /// Swap the first and second out edges (`swapEdges`) and toggle `f_flip_path`.
    ///
    /// # Panics
    /// If the block has fewer than two out edges.
    pub fn swap_edges(&mut self, this: BlockId) {
        self.blocks[this].outofthis.swap(0, 1);
        for k in 0..2 {
            let e = self.blocks[this].outofthis[k];
            self.blocks[e.point].intothis[e.reverse_index].reverse_index = k;
        }
        self.blocks[this].flags ^= bf::FLIP_PATH;
    }

    /// Apply an edge label to out edge `i`, on both halves (`setOutEdgeFlag`).
    pub fn set_out_edge_flag(&mut self, this: BlockId, i: usize, lab: u32) {
        let e = self.blocks[this].outofthis[i];
        self.blocks[this].outofthis[i].label |= lab;
        self.blocks[e.point].intothis[e.reverse_index].label |= lab;
    }

    /// Remove an edge label from out edge `i`, on both halves (`clearOutEdgeFlag`).
    pub fn clear_out_edge_flag(&mut self, this: BlockId, i: usize, lab: u32) {
        let e = self.blocks[this].outofthis[i];
        self.blocks[this].outofthis[i].label &= !lab;
        self.blocks[e.point].intothis[e.reverse_index].label &= !lab;
    }

    /// Label out edge `i` as a loop exit (`setLoopExit`).
    pub fn set_loop_exit(&mut self, this: BlockId, i: usize) {
        self.set_out_edge_flag(this, i, ef::LOOP_EXIT_EDGE);
    }

    /// Clear the loop-exit label of out edge `i` (`clearLoopExit`).
    pub fn clear_loop_exit(&mut self, this: BlockId, i: usize) {
        self.clear_out_edge_flag(this, i, ef::LOOP_EXIT_EDGE);
    }

    /// Label out edge `i` as the back edge of a loop (`setBackEdge`).
    pub fn set_back_edge(&mut self, this: BlockId, i: usize) {
        self.set_out_edge_flag(this, i, ef::BACK_EDGE);
    }

    /// Mark that an immediate COPY has propagated across out edge `i` (`setImmedCopyEdge`).
    pub fn set_immed_copy_edge(&mut self, this: BlockId, i: usize) {
        self.set_out_edge_flag(this, i, ef::IMMED_COPY);
    }

    /// Mark out edge `i` as an unstructured branch (`setGotoBranch`).
    ///
    /// # Errors
    /// `i` is not an out edge.
    pub fn set_goto_branch(&mut self, this: BlockId, i: usize) -> CoreResult<()> {
        if i >= self.blocks[this].outofthis.len() {
            return Err(CoreError::low("Could not find block edge to mark unstructured"));
        }
        self.set_out_edge_flag(this, i, ef::GOTO_EDGE);
        self.blocks[this].flags |= bf::INTERIOR_GOTOOUT;
        let out = self.blocks[this].outofthis[i].point;
        self.blocks[out].flags |= bf::INTERIOR_GOTOIN;
        Ok(())
    }

    /// Make out edge `pos` the switch default; any previous default mark is cleared
    /// (`setDefaultSwitch`).
    pub fn set_default_switch(&mut self, this: BlockId, pos: usize) {
        for i in 0..self.blocks[this].outofthis.len() {
            if self.blocks[this].is_default_branch(i) {
                self.clear_out_edge_flag(this, i, ef::DEFAULTSWITCH_EDGE);
            }
        }
        self.set_out_edge_flag(this, pos, ef::DEFAULTSWITCH_EDGE);
    }

    fn eliminate_in_dups(&mut self, this: BlockId, bl: BlockId) {
        let mut indval: Option<usize> = None;
        let mut i = 0;
        while i < self.blocks[this].intothis.len() {
            if self.blocks[this].intothis[i].point == bl {
                match indval {
                    None => {
                        indval = Some(i); // The first instance of bl: keep it
                        i += 1;
                    }
                    Some(keep) => {
                        let e = self.blocks[this].intothis[i];
                        self.blocks[this].intothis[keep].label |= e.label;
                        self.half_delete_in_edge(this, i);
                        self.half_delete_out_edge(bl, e.reverse_index);
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    fn eliminate_out_dups(&mut self, this: BlockId, bl: BlockId) {
        let mut indval: Option<usize> = None;
        let mut i = 0;
        while i < self.blocks[this].outofthis.len() {
            if self.blocks[this].outofthis[i].point == bl {
                match indval {
                    None => {
                        indval = Some(i);
                        i += 1;
                    }
                    Some(keep) => {
                        let e = self.blocks[this].outofthis[i];
                        self.blocks[this].outofthis[keep].label |= e.label;
                        self.half_delete_out_edge(this, i);
                        self.half_delete_in_edge(bl, e.reverse_index);
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    /// Blocks at the end of more than one edge of `edges`, in order of their second appearance
    /// (`findDups`).
    fn find_dups(edges: &[BlockEdge]) -> Vec<BlockId> {
        let mut seen = HashSet::new();
        let mut marked_dup = HashSet::new();
        let mut dups = Vec::new();
        for e in edges {
            if marked_dup.contains(&e.point) {
                continue; // Already marked as a duplicate
            }
            if !seen.insert(e.point) {
                dups.push(e.point);
                marked_dup.insert(e.point);
            }
        }
        dups
    }

    /// Eliminate duplicate edges to the same block, OR-ing their labels into the first (`dedup`).
    pub fn dedup(&mut self, this: BlockId) {
        let dups = Self::find_dups(&self.blocks[this].intothis);
        for bl in dups {
            self.eliminate_in_dups(this, bl);
        }
        let dups = Self::find_dups(&self.blocks[this].outofthis);
        for bl in dups {
            self.eliminate_out_dups(this, bl);
        }
    }

    /// Check that both halves of every edge of `this` and of its neighbours agree
    /// (`checkEdges`).
    ///
    /// # Errors
    /// The first inconsistency found.
    pub fn check_edges(&self, this: BlockId) -> CoreResult<()> {
        let b = &self.blocks[this];
        for (i, edge) in b.intothis.iter().enumerate() {
            let other = &self.blocks[edge.point];
            let Some(edger) = other.outofthis.get(edge.reverse_index) else {
                return Err(CoreError::low("Not enough outofthis blocks"));
            };
            if edger.point != this {
                return Err(CoreError::low("Intothis edge mismatch"));
            }
            if edger.reverse_index != i {
                return Err(CoreError::low("Intothis index mismatch"));
            }
        }
        for (i, edge) in b.outofthis.iter().enumerate() {
            let other = &self.blocks[edge.point];
            let Some(edger) = other.intothis.get(edge.reverse_index) else {
                return Err(CoreError::low("Not enough intothis blocks"));
            };
            if edger.point != this {
                return Err(CoreError::low("Outofthis edge mismatch"));
            }
            if edger.reverse_index != i {
                return Err(CoreError::low("Outofthis index mismatch"));
            }
        }
        Ok(())
    }

    // =========================================================================================
    // FlowBlock: queries
    // =========================================================================================

    /// Return the incoming edge index of block `bl` into `this`, or `None` (`getInIndex`).
    pub fn in_index_of(&self, this: BlockId, bl: BlockId) -> Option<usize> {
        self.blocks[this].in_index_of(bl)
    }

    /// Return the outgoing edge index of `this` to block `bl`, or `None` (`getOutIndex`).
    pub fn out_index_of(&self, this: BlockId, bl: BlockId) -> Option<usize> {
        self.blocks[this].out_index_of(bl)
    }

    /// Is `this` the target of a non-fall-through jump (`isJumpTarget`)?
    pub fn is_jump_target(&self, this: BlockId) -> bool {
        let b = &self.blocks[this];
        b.intothis.iter().any(|e| self.blocks[e.point].index != b.index - 1)
    }

    /// The `i`-th component block (`subBlock`): a graph's component, a copy's original, nothing
    /// for a plain or basic block.
    pub fn sub_block(&self, this: BlockId, i: usize) -> Option<BlockId> {
        match &self.blocks[this].kind {
            BlockKind::Copy(c) => Some(*c),
            BlockKind::Plain | BlockKind::Basic(_) => None,
            k => k.list().and_then(|list| list.get(i).copied()),
        }
    }

    /// Keep descending the hierarchy, taking the front block, until a copy block is reached
    /// (`getFrontLeaf`). `None` if the descent runs out of components first (a basic block has
    /// none).
    pub fn get_front_leaf(&self, this: BlockId) -> Option<BlockId> {
        let mut bl = this;
        while !matches!(self.blocks[bl].kind, BlockKind::Copy(_)) {
            bl = self.sub_block(bl, 0)?;
        }
        Some(bl)
    }

    /// How many `getParent()` calls it takes to get from `leaf` to `this` (`calcDepth`), or `-1`
    /// if `leaf` is not below `this`.
    pub fn calc_depth(&self, this: BlockId, leaf: BlockId) -> i32 {
        let mut depth = 0;
        let mut cur = Some(leaf);
        while cur != Some(this) {
            match cur {
                None => return -1,
                Some(b) => {
                    cur = self.blocks[b].parent;
                    depth += 1;
                }
            }
        }
        depth
    }

    /// Does `this` dominate `sub` (or equal it) (`dominates`)? Assumes the indexes are in reverse
    /// post order, so that a smaller index is necessary for dominance.
    pub fn dominates(&self, this: BlockId, sub: BlockId) -> bool {
        let index = self.blocks[this].index;
        let mut cur = Some(sub);
        while let Some(b) = cur {
            if index > self.blocks[b].index {
                break;
            }
            if b == this {
                return true;
            }
            cur = self.blocks[b].immed_dom;
        }
        false
    }

    /// Check if the condition of the 2-out block `cond` holds for all of `this`
    /// (`restrictedByConditional`): `this` is reached by one out edge of `cond`, and there is no
    /// path to it through the sibling edge, unless the path loops back through `cond`.
    pub fn restricted_by_conditional(&self, this: BlockId, cond: BlockId) -> bool {
        let b = &self.blocks[this];
        if b.size_in() == 1 {
            return true; // Its impossible for any path to come through sibling to this
        }
        if b.immed_dom != Some(cond) {
            return false; // This is not dominated by conditional block at all
        }
        let mut seen_cond = false;
        for e in &b.intothis {
            let mut in_block = e.point;
            if in_block == cond {
                if seen_cond {
                    return false; // Coming in from cond block on multiple direct edges
                }
                seen_cond = true;
                continue;
            }
            while in_block != this {
                if in_block == cond {
                    return false; // Must have come through sibling
                }
                match self.blocks[in_block].immed_dom {
                    Some(d) => in_block = d,
                    None => return false,
                }
            }
        }
        true
    }

    /// Get the leaf block from which `this` exits (`getExitLeaf`): the only block with
    /// (structured) edges out of it. Basic and copy blocks answer themselves; a goto or multi-goto
    /// block answers for its component, a list for its last component, an if only when it is an
    /// if-goto (one component). Everything else has no unique exit.
    pub fn get_exit_leaf(&self, this: BlockId) -> Option<BlockId> {
        match &self.blocks[this].kind {
            BlockKind::Basic(_) | BlockKind::Copy(_) => Some(this),
            BlockKind::Goto { list, .. } | BlockKind::MultiGoto { list, .. } => {
                list.first().and_then(|&c| self.get_exit_leaf(c))
            }
            BlockKind::List(list) => list.last().and_then(|&c| self.get_exit_leaf(c)),
            BlockKind::If { list, .. } if list.len() == 1 => self.get_exit_leaf(list[0]),
            _ => None,
        }
    }

    /// The first op executed by the block (`firstOp`): the first op of a basic block, of the
    /// first component of a graph (every structured kind), of the original of a copy.
    pub fn first_op_of(&self, this: BlockId) -> Option<OpId> {
        match &self.blocks[this].kind {
            BlockKind::Basic(b) => b.ops.first(),
            BlockKind::Copy(c) => self.first_op_of(*c),
            BlockKind::Plain => None,
            k => k.list().and_then(|list| list.first()).and_then(|&c| self.first_op_of(c)),
        }
    }

    /// The last op executed by the block (`lastOp`): the last op of a basic block, of the
    /// original of a copy, of the component of a goto or multi-goto, of the last component of a
    /// list, of the second component of a condition, and of the only component of an if-goto.
    /// Everything else has no unique last op.
    pub fn last_op_of(&self, this: BlockId) -> Option<OpId> {
        match &self.blocks[this].kind {
            BlockKind::Basic(b) => b.ops.last(),
            BlockKind::Copy(c) => self.last_op_of(*c),
            BlockKind::Goto { list, .. } | BlockKind::MultiGoto { list, .. } => {
                list.first().and_then(|&c| self.last_op_of(c))
            }
            BlockKind::List(list) => list.last().and_then(|&c| self.last_op_of(c)),
            BlockKind::Condition { list, .. } => list.get(1).and_then(|&c| self.last_op_of(c)),
            BlockKind::If { list, .. } if list.len() == 1 => self.last_op_of(list[0]),
            BlockKind::IfNoExit(list) => list.get(2).and_then(|&c| self.last_op_of(c)),
            _ => None,
        }
    }

    /// Get the next block to be executed after `this` in flow (`nextInFlow`): the sole out block,
    /// or the fall-through of a `CBRANCH`.
    pub fn next_in_flow(&self, this: BlockId, obank: &PcodeOpBank) -> Option<BlockId> {
        let b = &self.blocks[this];
        match b.size_out() {
            1 => Some(b.out_block(0)),
            2 => {
                let op = self.last_op_of(this)?;
                if obank[op].code() != OpCode::CpuiCbranch {
                    return None;
                }
                Some(if obank[op].is_fallthru_true() { b.out_block(1) } else { b.out_block(0) })
            }
            _ => None,
        }
    }

    /// The block to be executed after `bl` within the hierarchy rooted at `this`
    /// (`nextFlowAfter`): for a graph, the front leaf of the next component, or whatever follows
    /// the graph itself in its parent. `None` at the end of the function, and for kinds that are
    /// not graphs or when `bl` is not a component.
    pub fn next_flow_after(&self, this: BlockId, bl: BlockId) -> Option<BlockId> {
        let b = &self.blocks[this];
        match &b.kind {
            BlockKind::Plain | BlockKind::Basic(_) | BlockKind::Copy(_) => None,
            // The target of the goto is what executes next
            BlockKind::Goto { data, .. } => self.get_front_leaf(data.target),
            // The child of a multi-goto can never be a goto; and a condition or do-while does not
            // know where flow goes
            BlockKind::MultiGoto { .. } | BlockKind::Condition { .. } | BlockKind::DoWhile(_) => None,
            BlockKind::If { list, .. } | BlockKind::IfNoExit(list) => {
                if list.first() == Some(&bl) {
                    return None; // Do not know where flow goes
                }
                let parent = b.parent?;
                self.next_flow_after(parent, this)
            }
            BlockKind::WhileDo { list, .. } => {
                if list.first() == Some(&bl) {
                    return None; // Don't know what will execute next
                }
                list.first().and_then(|&c| self.get_front_leaf(c)) // The first block of the while executes
            }
            BlockKind::InfLoop(list) => list.first().and_then(|&c| self.get_front_leaf(c)),
            BlockKind::Switch { data, .. } => {
                if b.components().and_then(|l| l.first()) == Some(&bl) {
                    return None; // Don't know what will execute
                }
                // Can only evaluate this if bl is a case block that falls through to another case
                // block. Otherwise there is a break statement in the flow
                if !matches!(self.blocks[bl].kind, BlockKind::Goto { .. }) {
                    return None; // Fallthru must be a goto block
                }
                let i = data.caseblocks.iter().position(|c| c.block == bl)?; // Didn't find block
                // Blocks are printed in fallthru order, "flow" is to next block in this order
                if let Some(next) = data.caseblocks.get(i + 1) {
                    return self.get_front_leaf(next.block);
                }
                // Otherwise we are at last block of switch, flow is to exit of switch
                let parent = b.parent?;
                self.next_flow_after(parent, this)
            }
            BlockKind::Graph(list) | BlockKind::List(list) => {
                let pos = list.iter().position(|&c| c == bl)?;
                match list.get(pos + 1) {
                    None => {
                        let parent = b.parent?;
                        self.next_flow_after(parent, this)
                    }
                    Some(&next) => self.get_front_leaf(next),
                }
            }
        }
    }

    /// Flip the condition computed by the block (`negateCondition`). Returns `true` if the
    /// data-flow was changed, which only a basic block (flipping the flags of its branch op) does.
    ///
    /// `toporbottom` is `true` if the block is the top outermost block of the hierarchy being
    /// negated; only then are the out edges swapped. A copy negates its original and itself.
    pub fn negate_condition(
        &mut self,
        this: BlockId,
        toporbottom: bool,
        obank: &mut PcodeOpBank,
    ) -> bool {
        match &self.blocks[this].kind {
            BlockKind::Basic(b) => {
                if let Some(lastop) = b.ops.last() {
                    obank[lastop].flip_flag(of::BOOLEAN_FLIP); // Flip the meaning of condition
                    obank[lastop].flip_flag(of::FALLTHRU_TRUE); // Flip fall-thru true/false
                }
                self.negate_edges(this, true); // Flip the order of outgoing edges
                true
            }
            BlockKind::Copy(c) => {
                let c = *c;
                let res = self.negate_condition(c, true, obank);
                self.negate_edges(this, toporbottom);
                res
            }
            BlockKind::List(list) => {
                // Negate the condition of the last block, then flip the order of outgoing edges
                let last = *list.last().expect("negating the condition of an empty list block");
                let res = self.negate_condition(last, false, obank);
                self.negate_edges(this, toporbottom);
                res
            }
            BlockKind::Condition { list, data } => {
                // Distribute the NOT to each side of the condition
                let (b0, b1) = (list[0], list[1]);
                let opc = data.opc;
                let res1 = self.negate_condition(b0, false, obank);
                let res2 = self.negate_condition(b1, false, obank);
                if let BlockKind::Condition { data, .. } = &mut self.blocks[this].kind {
                    data.opc = flip_bool_opc(opc);
                }
                self.negate_edges(this, toporbottom); // Flip order of outofthis
                res1 || res2
            }
            _ => {
                self.negate_edges(this, toporbottom);
                false
            }
        }
    }

    /// `FlowBlock::negateCondition`: swap the out edges at the top or bottom of the hierarchy.
    fn negate_edges(&mut self, this: BlockId, toporbottom: bool) {
        if toporbottom && self.blocks[this].size_out() >= 2 {
            self.swap_edges(this);
        }
    }

    /// The block at which the condition is evaluated (`getSplitPoint`): a basic block with two
    /// out edges, the split point of the original of a copy or of the last component of a list,
    /// and a condition block itself.
    pub fn get_split_point(&self, this: BlockId) -> Option<BlockId> {
        match &self.blocks[this].kind {
            BlockKind::Basic(_) => (self.blocks[this].size_out() == 2).then_some(this),
            BlockKind::Copy(c) => self.get_split_point(*c),
            BlockKind::List(list) => list.last().and_then(|&c| self.get_split_point(c)),
            BlockKind::Condition { .. } => Some(this),
            _ => None,
        }
    }

    /// Execute an in-place flip of a block's condition that [`flip_in_place_test`] has already
    /// approved, with `Funcdata::opFlipInPlaceExecute` already carried out on the condition
    /// (`flipInPlaceExecute`). A basic block flips which successor is the fall-through and swaps
    /// its out edges; a condition block flips its operator and executes its two split points.
    /// Every other kind does nothing.
    ///
    /// [`flip_in_place_test`]: Self::flip_in_place_test
    pub fn flip_in_place_execute(&mut self, this: BlockId, obank: &mut PcodeOpBank) {
        match &self.blocks[this].kind {
            BlockKind::Basic(_) => {
                if let Some(lastop) = self.last_op_of(this) {
                    obank[lastop].flip_flag(of::FALLTHRU_TRUE);
                    if obank[lastop].is_boolean_flip() {
                        obank[lastop].flip_flag(of::BOOLEAN_FLIP); // unflip it (instead of flipping ops)
                    }
                }
                self.negate_edges(this, true);
            }
            BlockKind::Condition { list, data } => {
                let (b0, b1) = (list[0], list[1]);
                let opc = data.opc;
                if let BlockKind::Condition { data, .. } = &mut self.blocks[this].kind {
                    data.opc = flip_bool_opc(opc);
                }
                if let Some(s) = self.get_split_point(b0) {
                    self.flip_in_place_execute(s, obank);
                }
                if let Some(s) = self.get_split_point(b1) {
                    self.flip_in_place_execute(s, obank);
                }
            }
            _ => {}
        }
    }

    /// The nearest common dominator of two blocks, or `None` (`findCommonBlock`).
    pub fn find_common_block(&self, bl1: BlockId, bl2: BlockId) -> Option<BlockId> {
        let mut marked: HashSet<BlockId> = HashSet::new();
        let (mut b1, mut b2) = (Some(bl1), Some(bl2));
        loop {
            let Some(x2) = b2 else {
                while let Some(x1) = b1 {
                    if marked.contains(&x1) {
                        return Some(x1);
                    }
                    b1 = self.blocks[x1].immed_dom;
                }
                return None;
            };
            let Some(x1) = b1 else {
                let mut cur = Some(x2);
                while let Some(x) = cur {
                    if marked.contains(&x) {
                        return Some(x);
                    }
                    cur = self.blocks[x].immed_dom;
                }
                return None;
            };
            if marked.contains(&x1) {
                return Some(x1);
            }
            marked.insert(x1);
            if marked.contains(&x2) {
                return Some(x2);
            }
            marked.insert(x2);
            b1 = self.blocks[x1].immed_dom;
            b2 = self.blocks[x2].immed_dom;
        }
    }

    /// The most immediate dominating block of every block in a non-empty set
    /// (`findCommonBlock(const vector<FlowBlock *> &)`).
    ///
    /// # Panics
    /// If `block_set` is empty.
    pub fn find_common_block_of(&self, block_set: &[BlockId]) -> BlockId {
        let mut marked: HashSet<BlockId> = HashSet::new();
        let mut res = block_set[0];
        let mut best_index = self.blocks[res].index;
        let mut bl = Some(res);
        while let Some(b) = bl {
            marked.insert(b);
            bl = self.blocks[b].immed_dom;
        }
        for &start in &block_set[1..] {
            if best_index == 0 {
                break;
            }
            let mut b = start;
            while !marked.contains(&b) {
                marked.insert(b);
                // A block outside the dominator tree of the first has no dominator to meet.
                match self.blocks[b].immed_dom {
                    Some(d) => b = d,
                    None => break,
                }
            }
            if marked.contains(&b) && self.blocks[b].index < best_index {
                // First meeting with the old paths is higher than ever before: a new best
                res = b;
                best_index = self.blocks[res].index;
            }
        }
        res
    }

    /// Find the conditional block that decides between two control-flow edges (`findCondition`):
    /// `edge1` is the in slot of `bl1` and `edge2` the in slot of `bl2`. There must be a unique
    /// path from the conditional through each edge. Returns the conditional block and the out
    /// slot of it that leads to the first edge.
    pub fn find_condition(
        &self,
        mut bl1: BlockId,
        mut edge1: usize,
        mut bl2: BlockId,
        edge2: usize,
    ) -> Option<(BlockId, usize)> {
        let mut edge2 = edge2;
        let mut cond = self.blocks[bl1].in_block(edge1);
        while self.blocks[cond].size_out() != 2 {
            if self.blocks[cond].size_out() != 1 {
                return None;
            }
            bl1 = cond;
            edge1 = 0;
            cond = self.blocks[bl1].in_block(0);
        }
        while cond != self.blocks[bl2].in_block(edge2) {
            bl2 = self.blocks[bl2].in_block(edge2);
            if self.blocks[bl2].size_out() != 1 {
                return None;
            }
            edge2 = 0;
        }
        Some((cond, self.blocks[bl1].in_rev_index(edge1)))
    }

    /// Final ordering of 0-exit blocks (`compareFinalOrder`): `true` if `bl1` comes before `bl2`.
    /// The entry block (index 0) is first, blocks ending in `RETURN` are last, the rest go by
    /// index.
    pub fn compare_final_order(&self, bl1: BlockId, bl2: BlockId, obank: &PcodeOpBank) -> bool {
        if self.blocks[bl1].index == 0 {
            return true; // Make sure the entry point comes first
        }
        if self.blocks[bl2].index == 0 {
            return false;
        }
        let ret = |bl| self.last_op_of(bl).map(|op| obank[op].code() == OpCode::CpuiReturn);
        match (ret(bl1), ret(bl2)) {
            (Some(true), Some(false)) => return false, // Make sure return blocks come last
            (Some(false), Some(true)) => return true,
            (Some(true), _) => return false,
            (None, Some(true)) => return true,
            _ => {}
        }
        self.blocks[bl1].index < self.blocks[bl2].index
    }

    // =========================================================================================
    // BlockGraph: building
    // =========================================================================================

    /// Add `bl` to the component list of graph `g` and make `g` its parent; the index of `g`
    /// becomes the minimum over all components (`addBlock`).
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn add_block(&mut self, g: BlockId, bl: BlockId) -> CoreResult<()> {
        let min = self.blocks[bl].index;
        let was_empty = self.graph_list_mut(g)?.is_empty();
        if was_empty || min < self.blocks[g].index {
            self.blocks[g].index = min;
        }
        self.blocks[bl].parent = Some(g);
        self.graph_list_mut(g)?.push(bl);
        self.blocks[g].leaf_count += self.blocks[bl].leaf_count;
        let depth = self.blocks[bl].structure_depth + 1;
        if depth > self.blocks[g].structure_depth {
            self.blocks[g].structure_depth = depth;
        }
        Ok(())
    }

    /// Build a new plain block in `g` (`newBlock`).
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn new_block(&mut self, g: BlockId) -> CoreResult<BlockId> {
        let bl = self.alloc(BlockKind::Plain);
        self.add_block(g, bl)?;
        Ok(bl)
    }

    /// Build a new basic block in `g` (`newBlockBasic`).
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn new_block_basic(&mut self, g: BlockId) -> CoreResult<BlockId> {
        let bl = self.alloc(BlockKind::Basic(super::flow_block::BlockBasic::new()));
        self.add_block(g, bl)?;
        Ok(bl)
    }

    /// Build a new copy block in `g` that mirrors `bl`, taking over its edges and dominator
    /// (`newBlockCopy`). The neighbours still refer to `bl`; [`build_copy`](Self::build_copy)
    /// redirects them.
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn new_block_copy(&mut self, g: BlockId, bl: BlockId) -> CoreResult<BlockId> {
        let src = &self.blocks[bl];
        let mut copy = FlowBlock::new(BlockKind::Copy(bl));
        copy.intothis = src.intothis.clone();
        copy.outofthis = src.outofthis.clone();
        copy.immed_dom = src.immed_dom;
        copy.index = src.index;
        copy.numdesc = src.numdesc;
        copy.flags |= src.flags;
        if copy.outofthis.len() > 2 {
            copy.flags |= bf::SWITCH_OUT; // Make sure switch is marked, as structuring needs it
        }
        let id = self.blocks.insert(copy);
        self.add_block(g, id)?;
        Ok(id)
    }

    /// Build a copy of graph `graph` as new copy blocks in `g` (`buildCopy`). Each original's
    /// `copymap` is set to its copy, and every edge and dominator link of the copies is redirected
    /// to the copies.
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn build_copy(&mut self, g: BlockId, graph: BlockId) -> CoreResult<()> {
        let startsize = self.components(g).len();
        for bl in self.components(graph).to_vec() {
            let copy = self.new_block_copy(g, bl)?;
            self.blocks[bl].copymap = Some(copy); // Store map basic->copy
        }
        for copy in self.components(g)[startsize..].to_vec() {
            self.replace_using_map(copy);
        }
        Ok(())
    }

    /// Redirect the edges and dominator link of `this` through the `copymap` of their targets
    /// (`replaceUsingMap`).
    fn replace_using_map(&mut self, this: BlockId) {
        for i in 0..self.blocks[this].intothis.len() {
            let p = self.blocks[this].intothis[i].point;
            self.blocks[this].intothis[i].point = self.blocks[p].copymap.expect("block has no copy");
        }
        for i in 0..self.blocks[this].outofthis.len() {
            let p = self.blocks[this].outofthis[i].point;
            self.blocks[this].outofthis[i].point =
                self.blocks[p].copymap.expect("block has no copy");
        }
        if let Some(d) = self.blocks[this].immed_dom {
            self.blocks[this].immed_dom = self.blocks[d].copymap;
        }
    }

    /// Delete every component of graph `g`, recursively, and clear its flags (`clear`).
    pub fn clear(&mut self, g: BlockId) {
        let list = self.components(g).to_vec();
        for bl in list {
            self.free_block(bl);
        }
        if let Some(l) = self.blocks[g].components_mut() {
            l.clear();
        }
        self.blocks[g].clear_all_flags();
    }

    /// Drop a block and, if it is a graph, everything below it.
    fn free_block(&mut self, bl: BlockId) {
        if self.blocks[bl].components().is_some() {
            self.clear(bl);
        }
        self.blocks.remove(bl);
    }

    /// Force `this` to have `i` outputs by adding loop edges back to itself (`forceOutputNum`).
    ///
    /// # Errors
    /// It already has more.
    pub fn force_output_num(&mut self, this: BlockId, i: usize) -> CoreResult<()> {
        if self.blocks[this].size_out() > i {
            return Err(CoreError::low("Bad block output force"));
        }
        while self.blocks[this].size_out() < i {
            self.add_in_edge(this, this, ef::LOOP_EDGE | ef::BACK_EDGE);
        }
        Ok(())
    }

    /// Make graph `this` inherit the edges that its components have to blocks outside it
    /// (`selfIdentify`): each such edge is redirected to `this`, and the edges are deduplicated.
    pub fn self_identify(&mut self, this: BlockId) {
        let list = self.components(this).to_vec();
        if list.is_empty() {
            return;
        }
        for mybl in list {
            let mut i = 0;
            while i < self.blocks[mybl].intothis.len() {
                let otherbl = self.blocks[mybl].intothis[i].point;
                if self.blocks[otherbl].parent == Some(this) {
                    i += 1;
                } else {
                    for j in 0..self.blocks[otherbl].outofthis.len() {
                        if self.blocks[otherbl].outofthis[j].point == mybl {
                            self.replace_out_edge(otherbl, j, this);
                        }
                    }
                    // Dont increment i
                }
            }
            i = 0;
            while i < self.blocks[mybl].outofthis.len() {
                let otherbl = self.blocks[mybl].outofthis[i].point;
                if self.blocks[otherbl].parent == Some(this) {
                    i += 1;
                } else {
                    for j in 0..self.blocks[otherbl].intothis.len() {
                        if self.blocks[otherbl].intothis[j].point == mybl {
                            self.replace_in_edge(otherbl, j, this);
                        }
                    }
                    if self.blocks[mybl].is_switch_out() {
                        // Check for indirect branch out
                        self.blocks[this].set_flag(bf::SWITCH_OUT);
                    }
                }
            }
        }
        self.dedup(this);
    }

    /// Move `nodes` out of graph `this` into the new graph `ident`, which must then be added back
    /// into `this` by the caller (`identifyInternal`). This does most of the work of collapsing a
    /// set of components into one node.
    ///
    /// # Errors
    /// A node is not a component of `this`, or `ident` is not a graph.
    pub fn identify_internal(&mut self, this: BlockId, ident: BlockId, nodes: &[BlockId]) -> CoreResult<()> {
        for &n in nodes {
            if self.blocks[n].parent != Some(this) {
                return Err(CoreError::low("Bad block identify"));
            }
            self.blocks[n].set_mark();
            self.add_block(ident, n)?; // Maintain order of blocks
            let fl = self.blocks[n].flags & (bf::INTERIOR_GOTOOUT | bf::INTERIOR_GOTOIN);
            self.blocks[ident].flags |= fl;
        }
        let list = self.components(this).to_vec();
        let mut newlist = Vec::with_capacity(list.len());
        for bl in list {
            // Remove -nodes- from our list
            if !self.blocks[bl].is_mark() {
                newlist.push(bl);
            } else {
                self.blocks[bl].clear_mark();
            }
        }
        *self.graph_list_mut(this)? = newlist;
        self.self_identify(ident);
        Ok(())
    }

    /// Clear a set of edge labels from every edge of the components of `g` (`clearEdgeFlags`).
    pub fn clear_edge_flags(&mut self, g: BlockId, fl: u32) {
        for bl in self.components(g).to_vec() {
            let b = &mut self.blocks[bl];
            for e in &mut b.intothis {
                e.label &= !fl;
            }
            for e in &mut b.outofthis {
                e.label &= !fl;
            }
        }
    }

    /// Clear the visit count of every component (`clearVisitCount`).
    pub fn clear_visit_count(&mut self, g: BlockId) {
        for bl in self.components(g).to_vec() {
            self.blocks[bl].visitcount = 0;
        }
    }

    /// Mark the first leaf of a structured block with a property (`markCopyBlock`).
    pub fn mark_copy_block(&mut self, bl: BlockId, fl: u32) {
        if let Some(leaf) = self.get_front_leaf(bl) {
            self.blocks[leaf].flags |= fl;
        }
    }

    /// Swap the positions of two components (`swapBlocks`).
    ///
    /// # Errors
    /// `g` is not a graph.
    pub fn swap_blocks(&mut self, g: BlockId, i: usize, j: usize) -> CoreResult<()> {
        self.graph_list_mut(g)?.swap(i, j);
        Ok(())
    }

    // =========================================================================================
    // BlockGraph: editing components and edges
    // =========================================================================================

    /// Add a directed edge between two components of `g` (`addEdge`).
    ///
    /// # Errors
    /// Either block is not a component of `g`.
    pub fn add_edge(&mut self, g: BlockId, begin: BlockId, end: BlockId) -> CoreResult<()> {
        if self.blocks[begin].parent != Some(g) || self.blocks[end].parent != Some(g) {
            return Err(CoreError::low("Bad edge create"));
        }
        self.add_in_edge(end, begin, 0);
        Ok(())
    }

    /// Mark out edge `outindex` of component `begin` as a loop edge (`addLoopEdge`).
    ///
    /// # Errors
    /// `begin` is not a component of `g`.
    pub fn add_loop_edge(&mut self, g: BlockId, begin: BlockId, outindex: usize) -> CoreResult<()> {
        if self.blocks[begin].parent != Some(g) {
            return Err(CoreError::low("Bad loopedge create"));
        }
        self.set_out_edge_flag(begin, outindex, ef::LOOP_EDGE);
        Ok(())
    }

    /// Remove the first edge from `begin` to `end`, which must exist (`removeEdge`).
    ///
    /// # Errors
    /// Either block is not a component of `g`, or there is no such edge.
    pub fn remove_edge(&mut self, g: BlockId, begin: BlockId, end: BlockId) -> CoreResult<()> {
        if self.blocks[begin].parent != Some(g) || self.blocks[end].parent != Some(g) {
            return Err(CoreError::low("Bad edge remove"));
        }
        let i = self.blocks[end]
            .in_index_of(begin)
            .ok_or_else(|| CoreError::low("Bad edge remove"))?;
        self.remove_in_edge(end, i);
        Ok(())
    }

    /// Replace every edge from `in_` to `outbefore` by an edge to `outafter`, keeping its out
    /// index and all other edge ordering (`switchEdge`).
    pub fn switch_edge(&mut self, in_: BlockId, outbefore: BlockId, outafter: BlockId) {
        for i in 0..self.blocks[in_].outofthis.len() {
            if self.blocks[in_].outofthis[i].point == outbefore {
                self.replace_out_edge(in_, i, outafter);
            }
        }
    }

    /// Make out edge `slot` of `blold` flow out of `blnew` instead (`moveOutEdge`).
    ///
    /// # Errors
    /// Either block is not a component of `g`.
    pub fn move_out_edge(&mut self, g: BlockId, blold: BlockId, slot: usize, blnew: BlockId) -> CoreResult<()> {
        if self.blocks[blold].parent != Some(g) || self.blocks[blnew].parent != Some(g) {
            return Err(CoreError::low("Bad edge move"));
        }
        let outbl = self.blocks[blold].out_block(slot);
        let i = self.blocks[blold].out_rev_index(slot);
        self.replace_in_edge(outbl, i, blnew);
        Ok(())
    }

    /// Pull `bl` out of the component list of `g` and delete it; every edge between it and the
    /// rest of the graph is removed (`removeBlock`). The ops of a basic block are not touched.
    ///
    /// # Errors
    /// `bl` is not a component of `g`.
    pub fn remove_block(&mut self, g: BlockId, bl: BlockId) -> CoreResult<()> {
        if self.blocks[bl].parent != Some(g) {
            return Err(CoreError::low("Bad block remove"));
        }
        while self.blocks[bl].size_in() > 0 {
            // Rip the block out of the graph
            let b = self.blocks[bl].in_block(0);
            self.remove_edge(g, b, bl)?;
        }
        while self.blocks[bl].size_out() > 0 {
            let b = self.blocks[bl].out_block(0);
            self.remove_edge(g, bl, b)?;
        }
        let list = self.graph_list_mut(g)?;
        if let Some(pos) = list.iter().position(|&c| c == bl) {
            list.remove(pos);
        }
        self.free_block(bl);
        Ok(())
    }

    /// Remove `bl` from the flow of `g`, which must have 0 or 1 outputs: all its incoming edges
    /// are redirected to its output, then its remaining edges are removed. `bl` stays a component.
    /// Loop-edge information is not preserved (`removeFromFlow`).
    ///
    /// # Errors
    /// `bl` is not a component, or it has inputs and more than one output.
    pub fn remove_from_flow(&mut self, g: BlockId, bl: BlockId) -> CoreResult<()> {
        if self.blocks[bl].parent != Some(g) {
            return Err(CoreError::low("Bad remove from flow"));
        }
        if self.blocks[bl].size_in() > 0 && self.blocks[bl].size_out() > 1 {
            return Err(CoreError::low("Illegal remove from flow"));
        }
        while self.blocks[bl].size_out() > 0 {
            let last = self.blocks[bl].size_out() - 1;
            let bbout = self.blocks[bl].out_block(last);
            self.remove_out_edge(bl, last);
            while self.blocks[bl].size_in() > 0 {
                let bbin = self.blocks[bl].in_block(0);
                let rev = self.blocks[bl].in_rev_index(0);
                self.replace_out_edge(bbin, rev, bbout);
            }
        }
        Ok(())
    }

    /// Remove `bl`, which has two inputs and two outputs, from the flow of `g`: `In(0) -> Out(0)`
    /// and `In(1) -> Out(1)`, or with `flipflow` `In(0) -> Out(1)` and `In(1) -> Out(0)`
    /// (`removeFromFlowSplit`).
    ///
    /// # Errors
    /// `bl` is not a component, or has neither two inputs nor two outputs.
    pub fn remove_from_flow_split(&mut self, g: BlockId, bl: BlockId, flipflow: bool) -> CoreResult<()> {
        if self.blocks[bl].parent != Some(g) {
            return Err(CoreError::low("Bad remove from flow split"));
        }
        if self.blocks[bl].size_in() != 2 && self.blocks[bl].size_out() != 2 {
            return Err(CoreError::low("Illegal remove from flow split"));
        }
        if flipflow {
            self.replace_edges_thru(bl, 0, 1); // Replace edge slot from 0 -> 1
        } else {
            self.replace_edges_thru(bl, 1, 1); // Replace edge slot from 1 -> 1
        }
        // Removing the first edge
        self.replace_edges_thru(bl, 0, 0); // Replace remaining edge
        Ok(())
    }

    /// Splice `bl`, which has exactly one output, together with that output, which must have
    /// exactly one input (`spliceBlock`). The output block is deleted and its out edges become
    /// out edges of `bl`; `bl` keeps its `unstructured_targ` and `entry_point` flags and the
    /// output's `switch_out`.
    ///
    /// # Errors
    /// The blocks do not have that shape.
    pub fn splice_block(&mut self, g: BlockId, bl: BlockId) -> CoreResult<()> {
        let outbl = if self.blocks[bl].size_out() == 1 {
            let o = self.blocks[bl].out_block(0);
            (self.blocks[o].size_in() == 1).then_some(o)
        } else {
            None
        };
        let Some(outbl) = outbl else {
            return Err(CoreError::low(
                "Can only splice a block with 1 output to a block with 1 input",
            ));
        };
        // Flags from the input block that we keep
        let fl1 = self.blocks[bl].flags & (bf::UNSTRUCTURED_TARG | bf::ENTRY_POINT);
        // Flags from the output block that we keep
        let fl2 = self.blocks[outbl].flags & bf::SWITCH_OUT;
        self.remove_out_edge(bl, 0);
        // Move every out edge of -outbl- to -bl-
        let szout = self.blocks[outbl].size_out();
        for _ in 0..szout {
            self.move_out_edge(g, outbl, 0, bl)?;
        }
        self.remove_block(g, outbl)?;
        self.blocks[bl].flags = fl1 | fl2;
        Ok(())
    }

    /// Make `bl` the first component and the entry point of `g` (`setStartBlock`).
    ///
    /// # Errors
    /// `bl` is not a component of `g`.
    pub fn set_start_block(&mut self, g: BlockId, bl: BlockId) -> CoreResult<()> {
        if self.blocks[bl].parent != Some(g) {
            return Err(CoreError::low("Bad set start"));
        }
        let list = self.graph_list_mut(g)?;
        let Some(&first) = list.first() else {
            return Err(CoreError::low("Bad set start"));
        };
        if self.blocks[first].flags & bf::ENTRY_POINT != 0 {
            if bl == first {
                return Ok(()); // Already set as start block
            }
            self.blocks[first].flags &= !bf::ENTRY_POINT; // Remove old entry point
        }
        let list = self.graph_list_mut(g)?;
        let i = list.iter().position(|&c| c == bl).ok_or_else(|| CoreError::low("Bad set start"))?;
        list.remove(i);
        list.insert(0, bl);
        self.blocks[bl].flags |= bf::ENTRY_POINT;
        Ok(())
    }

    /// The entry point of `g` (`getStartBlock`).
    ///
    /// # Errors
    /// No entry point is registered.
    pub fn get_start_block(&self, g: BlockId) -> CoreResult<BlockId> {
        match self.components(g).first() {
            Some(&first) if self.blocks[first].flags & bf::ENTRY_POINT != 0 => Ok(first),
            _ => Err(CoreError::low("No start block registered")),
        }
    }

    /// Make sure `this` has exactly two out edges and the first flows to `out0` (or, for a loop
    /// to itself, to a component of `this`), swapping the edges if needed (`forceFalseEdge`).
    ///
    /// # Errors
    /// The block cannot be arranged that way.
    pub fn force_false_edge(&mut self, this: BlockId, out0: BlockId) -> CoreResult<()> {
        if self.blocks[this].size_out() != 2 {
            return Err(CoreError::low("Can only preserve binary condition"));
        }
        let out0 = if self.blocks[out0].parent == Some(this) { this } else { out0 }; // loops to self
        if self.blocks[this].outofthis[0].point != out0 {
            self.swap_edges(this);
        }
        if self.blocks[this].outofthis[0].point != out0 {
            return Err(CoreError::low("Unable to preserve condition"));
        }
        Ok(())
    }

    /// Mark the targets of any unstructured edges below `this` (`markUnstructured`): recurse into
    /// the components, then a goto block marks its target (if the goto formally prints), an if-goto
    /// its target, and a switch the targets of its unstructured cases, as the first leaf of each
    /// being the destination of an unstructured branch.
    pub fn mark_unstructured(&mut self, this: BlockId) {
        for bl in self.components(this).to_vec() {
            self.mark_unstructured(bl);
        }
        match &self.blocks[this].kind {
            BlockKind::Goto { data, .. } => {
                let (target, gototype) = (data.target, data.gototype);
                if gototype == bf::GOTO_GOTO && self.goto_prints(this) {
                    self.mark_copy_block(target, bf::UNSTRUCTURED_TARG);
                }
            }
            BlockKind::If { data, .. } => {
                if let Some(target) = data.gototarget {
                    if data.gototype == bf::GOTO_GOTO {
                        self.mark_copy_block(target, bf::UNSTRUCTURED_TARG);
                    }
                }
            }
            BlockKind::Switch { data, .. } => {
                let targets: Vec<BlockId> = data
                    .caseblocks
                    .iter()
                    .filter(|c| c.gototype == bf::GOTO_GOTO)
                    .map(|c| c.block)
                    .collect();
                for t in targets {
                    self.mark_copy_block(t, bf::UNSTRUCTURED_TARG);
                }
            }
            _ => {}
        }
    }

    /// Let hierarchical blocks steal labels of their first components (`markLabelBumpUp`). The
    /// loops (`while`, `do-while`, infinite) steal the labels of the blocks below, so they pass
    /// `true` to their own marking and clear it again if they were not asked to bump.
    pub fn mark_label_bump_up(&mut self, this: BlockId, bump: bool) {
        let loop_kind = matches!(
            self.blocks[this].kind,
            BlockKind::WhileDo { .. } | BlockKind::DoWhile(_) | BlockKind::InfLoop(_)
        );
        if bump || loop_kind {
            self.blocks[this].flags |= bf::LABEL_BUMPUP;
        }
        let list = self.components(this).to_vec();
        for (i, bl) in list.into_iter().enumerate() {
            // Only pass true down to the first subblock
            self.mark_label_bump_up(bl, (bump || loop_kind) && i == 0);
        }
        if loop_kind && !bump {
            self.blocks[this].flags &= !bf::LABEL_BUMPUP;
        }
    }

    /// Mark unstructured edges that should be breaks (`scopeBreak`). `curexit` is the index of
    /// the fall-thru exit block of `this`, or `-1`; `curloopexit` the exit of the containing loop,
    /// or `-1`. A graph or list passes the right exit index to each component; the structured
    /// kinds override it as the C++ classes do (a loop opens a new loop scope, an if lets its
    /// clauses share one exit, a goto that hits the loop exit becomes a `break`).
    pub fn scope_break(&mut self, this: BlockId, curexit: i32, curloopexit: i32) {
        let list = self.components(this).to_vec();
        match &self.blocks[this].kind {
            BlockKind::Plain | BlockKind::Basic(_) | BlockKind::Copy(_) => {}
            BlockKind::Graph(_) | BlockKind::List(_) => {
                for (i, &bl) in list.iter().enumerate() {
                    let ind = match list.get(i + 1) {
                        None => curexit,
                        Some(&next) => self.blocks[next].index,
                    };
                    self.scope_break(bl, ind, curloopexit);
                }
            }
            BlockKind::Goto { data, .. } => {
                let target_index = self.blocks[data.target].index;
                self.scope_break(list[0], target_index, curloopexit); // Recurse
                // Check if our goto hits the current loop exit
                if curloopexit == target_index {
                    if let BlockKind::Goto { data, .. } = &mut self.blocks[this].kind {
                        data.gototype = bf::BREAK_GOTO; // If so, our goto is a break
                    }
                }
            }
            BlockKind::MultiGoto { .. } => self.scope_break(list[0], -1, curloopexit),
            BlockKind::Condition { .. } => {
                self.scope_break(list[0], -1, curloopexit); // No fixed exit
                self.scope_break(list[1], -1, curloopexit);
            }
            BlockKind::If { data, .. } => {
                let gototarget = data.gototarget;
                self.scope_break(list[0], -1, curloopexit); // Condition block has multiple exits
                // Blocks don't flow into one another, but share same exit block
                for &bl in &list[1..] {
                    self.scope_break(bl, curexit, curloopexit);
                }
                if let Some(t) = gototarget {
                    if self.blocks[t].index == curloopexit {
                        if let BlockKind::If { data, .. } = &mut self.blocks[this].kind {
                            data.gototype = bf::BREAK_GOTO;
                        }
                    }
                }
            }
            BlockKind::IfNoExit(_) => {
                self.scope_break(list[0], -1, curloopexit); // No fixed exit for condition block
                let follow = list[2];
                let follow_index = self.blocks[follow].index;
                self.scope_break(list[1], follow_index, curloopexit); // First body: followBlock acts as "exit"
                self.scope_break(follow, curexit, curloopexit);
            }
            BlockKind::WhileDo { .. } => {
                // A new loop scope (current loop exit becomes curexit)
                self.scope_break(list[0], -1, curexit); // Top block has multiple exits
                let top = self.blocks[list[0]].index;
                self.scope_break(list[1], top, curexit); // Exits into topblock
            }
            BlockKind::DoWhile(_) => self.scope_break(list[0], -1, curexit), // Multiple exits
            BlockKind::InfLoop(_) => {
                let top = self.blocks[list[0]].index;
                self.scope_break(list[0], top, curexit); // Exits into itself
            }
            BlockKind::Switch { .. } => {
                // New scope, current loop exit = curexit
                self.scope_break(list[0], -1, curexit); // Top block has multiple exits
                let ncase = match &self.blocks[this].kind {
                    BlockKind::Switch { data, .. } => data.caseblocks.len(),
                    _ => 0,
                };
                for i in 0..ncase {
                    let (bl, gt) = match &self.blocks[this].kind {
                        BlockKind::Switch { data, .. } => {
                            (data.caseblocks[i].block, data.caseblocks[i].gototype)
                        }
                        _ => continue,
                    };
                    if gt != 0 {
                        if self.blocks[bl].index == curexit {
                            // A goto that goes straight to exit, print is (empty) break
                            if let BlockKind::Switch { data, .. } = &mut self.blocks[this].kind {
                                data.caseblocks[i].gototype = bf::BREAK_GOTO;
                            }
                        }
                    } else {
                        // All case blocks are either plaingotos (curexit doesn't matter) or
                        // exitpoints (exit to switches exit, curexit = curexit)
                        self.scope_break(bl, curexit, curexit);
                    }
                }
            }
        }
    }

    /// Should the goto of goto block `this` be emitted as a formal goto statement
    /// (`BlockGoto::gotoPrints`)? Under rare circumstances the emitter places the target block
    /// right after the goto; the control flow is then a fall-through and nothing is printed.
    /// `false` for a block that is not a goto block.
    pub fn goto_prints(&self, this: BlockId) -> bool {
        let BlockKind::Goto { data, .. } = &self.blocks[this].kind else {
            return false;
        };
        let Some(parent) = self.blocks[this].parent else {
            return false;
        };
        let nextbl = self.next_flow_after(parent, this);
        let gotobl = self.get_front_leaf(data.target);
        gotobl != nextbl
    }

    /// Sort the components of `g` into their final order (`orderBlocks`): entry block first,
    /// blocks ending in a `RETURN` last, the rest by index. Blocks that tie (several return
    /// blocks) keep their relative order.
    pub fn order_blocks(&mut self, g: BlockId, obank: &PcodeOpBank) {
        let mut list = self.components(g).to_vec();
        if list.len() == 1 {
            return;
        }
        // `compare_final_order` as a sort key: the entry block first, return blocks last (they tie
        // among themselves), everything else by index.
        list.sort_by_key(|&bl| {
            let index = self.blocks[bl].index;
            let is_ret =
                self.last_op_of(bl).is_some_and(|op| obank[op].code() == OpCode::CpuiReturn);
            if index == 0 {
                (0, 0)
            } else if is_ret {
                (2, 0)
            } else {
                (1, index)
            }
        });
        if let Some(l) = self.blocks[g].components_mut() {
            *l = list;
        }
    }

    /// Check that every edge between components of `g` is mirrored as often as it occurs
    /// (`isConsistent`).
    pub fn is_consistent(&self, g: BlockId) -> bool {
        for &bl1 in self.components(g) {
            let b1 = &self.blocks[bl1];
            for e in &b1.intothis {
                let count1 = b1.intothis.iter().filter(|x| x.point == e.point).count();
                let count2 =
                    self.blocks[e.point].outofthis.iter().filter(|x| x.point == bl1).count();
                if count1 != count2 {
                    return false;
                }
            }
            for e in &b1.outofthis {
                let count1 = b1.outofthis.iter().filter(|x| x.point == e.point).count();
                let count2 =
                    self.blocks[e.point].intothis.iter().filter(|x| x.point == bl1).count();
                if count1 != count2 {
                    return false;
                }
            }
        }
        true
    }

    // =========================================================================================
    // BlockGraph: dominators, spanning tree, loops
    // =========================================================================================

    /// Create a single root with an edge to each block of `rootlist` and no in edges
    /// (`createVirtualRoot`). The block belongs to no graph; the caller removes it.
    fn create_virtual_root(&mut self, rootlist: &[BlockId]) -> BlockId {
        let newroot = self.alloc(BlockKind::Plain);
        for &r in rootlist {
            self.add_in_edge(r, newroot, 0);
        }
        newroot
    }

    /// Calculate the immediate dominator of every component of `g`, for forward control-flow
    /// (`calcForwardDominator`). `rootlist` holds the entry points; the components must be in
    /// reverse post order with `index` set to the position (see
    /// [`structure_loops`](Self::structure_loops)). Uses the algorithm of Cooper, Harvey and
    /// Kennedy.
    ///
    /// With more than one root, a virtual root is made the dominator of all of them and removed
    /// again. As in the C++, the virtual root has index `0`, which the intersection step reads;
    /// this reproduces the C++ result for such graphs.
    ///
    /// # Errors
    /// The graph has no usable root.
    pub fn calc_forward_dominator(&mut self, g: BlockId, rootlist: &[BlockId]) -> CoreResult<()> {
        let list = self.components(g).to_vec();
        if list.is_empty() {
            return Ok(());
        }
        let numnodes = list.len() as isize - 1;
        let mut postorder: Vec<BlockId> = list.clone();
        for (i, &bl) in list.iter().enumerate() {
            self.blocks[bl].immed_dom = None; // Clear the dominator field
            postorder[(numnodes - i as isize) as usize] = bl; // Construct a forward post order list
        }
        let mut virtualroot = None;
        if rootlist.len() > 1 {
            let v = self.create_virtual_root(rootlist);
            postorder.push(v);
            virtualroot = Some(v);
        }
        let mut b = *postorder.last().expect("non-empty");
        if self.blocks[b].size_in() != 0 {
            // Root node must have no in edges
            if rootlist.len() != 1 || rootlist[0] != b {
                return Err(CoreError::low("Problems finding root node of graph"));
            }
            let v = self.create_virtual_root(rootlist); // Create virtual root with no in edges
            postorder.push(v);
            virtualroot = Some(v);
            b = v;
        }
        let top = b;
        self.blocks[b].immed_dom = Some(b);
        for i in 0..self.blocks[b].size_out() {
            // Fill in dom of nodes which start immediately
            let o = self.blocks[b].out_block(i); // connects to (to deal with possible artificial edge)
            self.blocks[o].immed_dom = Some(b);
        }
        let mut changed = true;
        let mut new_idom: Option<BlockId> = None;
        while changed {
            changed = false;
            let mut i = postorder.len() as isize - 2;
            while i >= 0 {
                // For all nodes, in reverse post-order, except root
                let b = postorder[i as usize];
                i -= 1;
                if self.blocks[b].immed_dom == Some(top) {
                    continue;
                }
                let sizein = self.blocks[b].size_in();
                let mut j = 0;
                while j < sizein {
                    // Find first processed node
                    new_idom = Some(self.blocks[b].in_block(j));
                    if self.blocks[new_idom.expect("set")].immed_dom.is_some() {
                        break;
                    }
                    j += 1;
                }
                j += 1;
                while j < sizein {
                    let rho = self.blocks[b].in_block(j);
                    j += 1;
                    if self.blocks[rho].immed_dom.is_some() {
                        // Here is the intersection routine
                        let mut finger1 = numnodes - self.blocks[rho].index as isize;
                        let mut finger2 =
                            numnodes - self.blocks[new_idom.expect("set")].index as isize;
                        while finger1 != finger2 {
                            while finger1 < finger2 {
                                finger1 = numnodes - self.idom_index(postorder[finger1 as usize]);
                            }
                            while finger2 < finger1 {
                                finger2 = numnodes - self.idom_index(postorder[finger2 as usize]);
                            }
                        }
                        new_idom = Some(postorder[finger1 as usize]);
                    }
                }
                if self.blocks[b].immed_dom != new_idom {
                    self.blocks[b].immed_dom = new_idom;
                    changed = true;
                }
            }
        }
        if let Some(v) = virtualroot {
            // If there was a virtual root, excise it from the dominator tree
            for &bl in postorder.iter().take(list.len()) {
                if self.blocks[bl].immed_dom == Some(v) {
                    self.blocks[bl].immed_dom = None; // Remove the dominator link to virtualroot
                }
            }
            while self.blocks[v].size_out() > 0 {
                let last = self.blocks[v].size_out() - 1;
                self.remove_out_edge(v, last); // Remove any edges from virtualroot
            }
            self.blocks.remove(v);
        } else {
            self.blocks[top].immed_dom = None;
        }
        Ok(())
    }

    fn idom_index(&self, bl: BlockId) -> isize {
        let d = self.blocks[bl].immed_dom.expect("processed block has a dominator");
        self.blocks[d].index as isize
    }

    /// Associate dominator children with each node: `child[i]` lists the components whose
    /// immediate dominator has index `i`; the extra last entry lists those with no dominator
    /// (`buildDomTree`).
    pub fn build_dom_tree(&self, g: BlockId) -> Vec<Vec<BlockId>> {
        let list = self.components(g);
        let mut child: Vec<Vec<BlockId>> = vec![Vec::new(); list.len() + 1];
        for &bl in list {
            match self.blocks[bl].immed_dom {
                Some(d) => child[self.blocks[d].index as usize].push(bl),
                None => child[list.len()].push(bl),
            }
        }
        child
    }

    /// Associate every component with its depth in the dominator tree: the root has depth 1, the
    /// nodes it immediately dominates 2, and so on. The extra last entry is `0`. Returns the
    /// depths and the maximum depth (`buildDomDepth`).
    pub fn build_dom_depth(&self, g: BlockId) -> (Vec<i32>, i32) {
        let list = self.components(g);
        let mut depth = vec![0i32; list.len() + 1];
        let mut max = 0;
        for (i, &bl) in list.iter().enumerate() {
            depth[i] = match self.blocks[bl].immed_dom {
                Some(d) => depth[self.blocks[d].index as usize] + 1,
                None => 1,
            };
            max = max.max(depth[i]);
        }
        depth[list.len()] = 0;
        (depth, max)
    }

    /// Collect the nodes of the dominator sub-tree under `root`; the components must be in reverse
    /// post order (`buildDomSubTree`).
    pub fn build_dom_sub_tree(&self, g: BlockId, root: BlockId) -> Vec<BlockId> {
        let list = self.components(g);
        let rootindex = self.blocks[root].index;
        let mut res = vec![root];
        for &bl in list.iter().skip((rootindex + 1) as usize) {
            let Some(dombl) = self.blocks[bl].immed_dom else {
                break;
            };
            if self.blocks[dombl].index > rootindex {
                break;
            }
            res.push(bl);
        }
        res
    }

    /// Find a spanning tree, skipping irreducible edges (`findSpanningTree`).
    ///
    /// Labels the tree, forward, cross and back edges (back edges also as loop edges); computes
    /// the number of descendants of every block; sets every block's `index` and puts the
    /// components of `g` in reverse post order, with the entry first. `preorder` receives the
    /// components in pre-order and `rootlist` the entry points (blocks with no in edges, the real
    /// entry last visited so that it comes first in reverse post order; plus extra roots made of
    /// unreachable cycles). The first component is assumed to be the entry block. Algorithm
    /// originally due to Tarjan.
    ///
    /// # Errors
    /// A spanning tree could not be produced.
    pub fn find_spanning_tree(
        &mut self,
        g: BlockId,
        preorder: &mut Vec<BlockId>,
        rootlist: &mut Vec<BlockId>,
    ) -> CoreResult<()> {
        let list = self.components(g).to_vec();
        if list.is_empty() {
            return Ok(());
        }
        let mut rpostorder: Vec<Option<BlockId>> = vec![None; list.len()];
        let mut state: Vec<BlockId> = Vec::with_capacity(list.len());
        let mut istate: Vec<usize> = Vec::with_capacity(list.len());
        for &tmpbl in &list {
            let b = &mut self.blocks[tmpbl];
            b.index = -1; // reverse post-order starts at 0
            b.visitcount = -1;
            b.copymap = Some(tmpbl);
            if b.size_in() == 0 {
                rootlist.push(tmpbl); // Keep track of all potential roots of the tree
            }
        }
        if rootlist.len() > 1 {
            // Make sure orighead is visited last, (so it is first in the reverse post order)
            let n = rootlist.len();
            rootlist.swap(0, n - 1);
        } else if rootlist.is_empty() {
            rootlist.push(list[0]); // If there's no obvious starting block, assume first block
        }
        let origrootpos = rootlist.len() - 1; // Position of original head in rootlist
        for repeat in 0..2 {
            let mut extraroots = false;
            let mut rpostcount = list.len();
            let mut rootindex = 0;
            self.clear_edge_flags(
                g,
                ef::IRREDUCIBLE
                    | ef::TREE_EDGE
                    | ef::FORWARD_EDGE
                    | ef::CROSS_EDGE
                    | ef::BACK_EDGE
                    | ef::LOOP_EDGE
                    | ef::LOOP_EXIT_EDGE,
            ); // Clear spanning tree
            while preorder.len() < list.len() {
                let mut startbl: Option<BlockId> = None;
                while rootindex < rootlist.len() {
                    // Go thru blocks with no in edges
                    let s = rootlist[rootindex];
                    rootindex += 1;
                    if self.blocks[s].visitcount == -1 {
                        startbl = Some(s);
                        break;
                    }
                    // If we reach here, startbl isn't really a root (root from previous pass)
                    rootlist.remove(rootindex - 1); // Remove it
                    rootindex -= 1;
                }
                let startbl = match startbl {
                    Some(s) => s,
                    None => {
                        // If we didn't find one, just take next unvisited
                        extraroots = true;
                        let s = list
                            .iter()
                            .copied()
                            .find(|&c| self.blocks[c].visitcount == -1)
                            .unwrap_or(list[list.len() - 1]);
                        rootlist.push(s); // We have to treat this block as another root
                        rootindex += 1; // Update root traversal state
                        s
                    }
                };
                state.push(startbl);
                istate.push(0);
                self.blocks[startbl].visitcount = preorder.len() as i32;
                preorder.push(startbl);
                self.blocks[startbl].numdesc = 1;
                while let Some(&curbl) = state.last() {
                    let edgenum = *istate.last().expect("parallel stacks");
                    if self.blocks[curbl].size_out() <= edgenum {
                        // We've visited all children of this node
                        state.pop();
                        istate.pop();
                        rpostcount -= 1;
                        self.blocks[curbl].index = rpostcount as i32;
                        rpostorder[rpostcount] = Some(curbl);
                        if let Some(&parent) = state.last() {
                            let d = self.blocks[curbl].numdesc;
                            self.blocks[parent].numdesc += d;
                        }
                    } else {
                        *istate.last_mut().expect("parallel stacks") += 1; // Next visit tries next child
                        if self.blocks[curbl].is_irreducible_out(edgenum) {
                            continue; // Pretend irreducible edges don't exist
                        }
                        let childbl = self.blocks[curbl].out_block(edgenum); // New child to try
                        if self.blocks[childbl].visitcount == -1 {
                            // If we haven't visited this node before
                            self.set_out_edge_flag(curbl, edgenum, ef::TREE_EDGE);
                            state.push(childbl);
                            istate.push(0);
                            self.blocks[childbl].visitcount = preorder.len() as i32;
                            preorder.push(childbl);
                            self.blocks[childbl].numdesc = 1;
                        } else if self.blocks[childbl].index == -1 {
                            // childbl is already on stack
                            self.set_out_edge_flag(curbl, edgenum, ef::BACK_EDGE | ef::LOOP_EDGE);
                        } else if self.blocks[curbl].visitcount < self.blocks[childbl].visitcount {
                            // childbl processing is already done
                            self.set_out_edge_flag(curbl, edgenum, ef::FORWARD_EDGE);
                        } else {
                            self.set_out_edge_flag(curbl, edgenum, ef::CROSS_EDGE);
                        }
                    }
                }
            }
            if !extraroots {
                break;
            }
            if repeat == 1 {
                return Err(CoreError::low("Could not generate spanning tree"));
            }
            // We had extra roots we did not know about so we have to regenerate the post order so
            // entry block comes first
            let n = rootlist.len();
            rootlist.swap(n - 1, origrootpos); // Move entry block to last position in rootlist
            for &tmpbl in &list {
                let b = &mut self.blocks[tmpbl];
                b.index = -1; // reverse post-order starts at 0
                b.visitcount = -1;
                b.copymap = Some(tmpbl);
            }
            preorder.clear();
            state.clear();
            istate.clear();
        }
        if rootlist.len() > 1 {
            // Make sure orighead is at the front of the rootlist as well
            let n = rootlist.len();
            rootlist.swap(0, n - 1);
        }
        let rpost: Vec<BlockId> = rpostorder.into_iter().flatten().collect();
        *self.graph_list_mut(g)? = rpost;
        Ok(())
    }

    /// Identify irreducible edges (`findIrreducible`), given a spanning tree labelled by
    /// [`find_spanning_tree`](Self::find_spanning_tree). Edges already labelled irreducible are
    /// ignored. Returns `true` if the spanning tree must be rebuilt because one of its tree edges
    /// is irreducible, and adds the number of irreducible edges to `irreduciblecount`. Original
    /// algorithm due to Tarjan.
    pub fn find_irreducible(&mut self, preorder: &[BlockId], irreduciblecount: &mut i32) -> bool {
        let mut reachunder: Vec<BlockId> = Vec::new(); // reachunder set being built, marks set
        let mut needrebuild = false;
        for &x in preorder.iter().rev() {
            // For each vertex in reverse pre-order
            for i in 0..self.blocks[x].size_in() {
                if !self.blocks[x].is_back_edge_in(i) {
                    continue; // For each back-edge into x
                }
                let y = self.blocks[x].in_block(i);
                if y == x {
                    continue; // Reachunder set does not include the loop head
                }
                let cm = self.blocks[y].copymap.expect("spanning tree sets copymap");
                reachunder.push(cm); // Add FIND(y) to reachunder
                self.blocks[cm].set_mark();
            }
            let mut q = 0;
            while q < reachunder.len() {
                let t = reachunder[q];
                q += 1;
                for i in 0..self.blocks[t].size_in() {
                    if self.blocks[t].is_irreducible_in(i) {
                        continue; // Pretend irreducible edges don't exist
                    }
                    // All back-edges into t have already been collapsed
                    let y = self.blocks[t].in_block(i); // For each forward, tree, or cross edge
                    let yprime = self.blocks[y].copymap.expect("spanning tree sets copymap");
                    let xb = &self.blocks[x];
                    let yp_visit = self.blocks[yprime].visitcount;
                    if xb.visitcount > yp_visit || xb.visitcount + xb.numdesc <= yp_visit {
                        // The original Tarjan algorithm reports reducibility failure at this point
                        *irreduciblecount += 1;
                        let edgeout = self.blocks[t].in_rev_index(i);
                        self.set_out_edge_flag(y, edgeout, ef::IRREDUCIBLE);
                        if self.blocks[t].is_tree_edge_in(i) {
                            needrebuild = true; // If a tree edge is irreducible, rebuild the tree
                        } else {
                            // Otherwise we can pretend the edge was already marked irreducible
                            self.clear_out_edge_flag(y, edgeout, ef::CROSS_EDGE | ef::FORWARD_EDGE);
                        }
                    } else if !self.blocks[yprime].is_mark() && yprime != x {
                        // yprime is not in reachunder and not equal to x
                        reachunder.push(yprime);
                        self.blocks[yprime].set_mark();
                    }
                }
            }
            // Collapse reachunder into a single node, labeled as x
            for &s in &reachunder {
                self.blocks[s].clear_mark();
                self.blocks[s].copymap = Some(x);
            }
            reachunder.clear();
        }
        needrebuild
    }

    /// Mark a set of edges whose removal leaves no directed cycle (`calcLoop`): depth-first search
    /// from the first component; an edge to a block already on the current path is a loop edge.
    /// Edges already marked as loop edges are treated as absent. Applied as a failsafe when the
    /// graph has irreducible edges.
    pub fn calc_loop(&mut self, g: BlockId) {
        let list = self.components(g).to_vec();
        let Some(&first) = list.first() else {
            return; // Nothing to do
        };
        let mut path = vec![first];
        let mut state = vec![0usize]; // No children visited yet
        self.blocks[first].flags |= bf::MARK | bf::MARK2; // Visited and on path
        while let Some(&bl) = path.last() {
            let i = *state.last().expect("parallel stacks");
            if i >= self.blocks[bl].size_out() {
                // Visited everything below this node, POP
                self.blocks[bl].clear_flag(bf::MARK2); // No longer on the path
                path.pop();
                state.pop();
            } else {
                *state.last_mut().expect("parallel stacks") += 1;
                if self.blocks[bl].is_loop_out(i) {
                    continue; // Previously marked loop-edge (act as if it doesn't exist)
                }
                let nextbl = self.blocks[bl].out_block(i);
                let nf = self.blocks[nextbl].flags;
                if nf & bf::MARK2 != 0 {
                    // We found a cycle! We should never get here if the reducibility algorithms work
                    self.set_out_edge_flag(bl, i, ef::LOOP_EDGE);
                } else if nf & bf::MARK == 0 {
                    // Fresh node
                    self.blocks[nextbl].flags |= bf::MARK | bf::MARK2;
                    path.push(nextbl);
                    state.push(0);
                }
            }
        }
        for bl in list {
            self.blocks[bl].clear_flag(bf::MARK | bf::MARK2); // Clear our marks
        }
    }

    /// Collect the blocks reachable from `bl` (`un` false) or, if `un` is true, the components of
    /// `g` that are not reachable from it (`collectReachable`).
    pub fn collect_reachable(&mut self, g: BlockId, bl: BlockId, un: bool) -> Vec<BlockId> {
        let mut res = vec![bl];
        self.blocks[bl].set_mark();
        let mut total = 0;
        // Propagate forward to find all reach blocks from entry point
        while total < res.len() {
            let blk = res[total];
            total += 1;
            for j in 0..self.blocks[blk].size_out() {
                let blk2 = self.blocks[blk].out_block(j);
                if self.blocks[blk2].is_mark() {
                    continue;
                }
                self.blocks[blk2].set_mark();
                res.push(blk2);
            }
        }
        if un {
            res.clear(); // Anything not marked is unreachable
            for blk in self.components(g).to_vec() {
                if self.blocks[blk].is_mark() {
                    self.blocks[blk].clear_mark();
                } else {
                    res.push(blk);
                }
            }
        } else {
            for &b in &res {
                self.blocks[b].clear_mark();
            }
        }
        res
    }

    /// Label loop edges (`structureLoops`): find a spanning tree, find irreducible edges, set the
    /// block indexes in reverse post order, label tree, forward, cross and back edges. `rootlist`
    /// receives the entry points. If the tree has to be rebuilt it is, until it is stable; if any
    /// edge is irreducible, [`calc_loop`](Self::calc_loop) is run as a final check.
    ///
    /// # Errors
    /// As [`find_spanning_tree`](Self::find_spanning_tree).
    pub fn structure_loops(&mut self, g: BlockId, rootlist: &mut Vec<BlockId>) -> CoreResult<()> {
        let mut preorder: Vec<BlockId> = Vec::new();
        let mut irreduciblecount = 0;
        loop {
            self.find_spanning_tree(g, &mut preorder, rootlist)?;
            let needrebuild = self.find_irreducible(&preorder, &mut irreduciblecount);
            if !needrebuild {
                break;
            }
            // Clear the spanning tree
            self.clear_edge_flags(
                g,
                ef::TREE_EDGE | ef::FORWARD_EDGE | ef::CROSS_EDGE | ef::BACK_EDGE | ef::LOOP_EDGE,
            );
            preorder.clear();
            rootlist.clear();
        }
        if irreduciblecount > 0 {
            // We need some kind of check here, like calcLoop, to make sure removing the loop
            // edges makes a DAG
            self.calc_loop(g);
        }
        Ok(())
    }
}

/// `BlockOps` over the arena: what the op code needs of the block graph. Block indexes are the
/// blocks' own `index`.
/// The other boolean operator of a condition block, as `BlockCondition::negateCondition` and
/// `flipInPlaceExecute` pick it: `BOOL_OR` for `BOOL_AND`, and `BOOL_AND` for anything else
/// (including the `INT_OR`/`INT_AND` that `newBlockCondition` starts with).
fn flip_bool_opc(opc: OpCode) -> OpCode {
    if opc == OpCode::CpuiBoolAnd {
        OpCode::CpuiBoolOr
    } else {
        OpCode::CpuiBoolAnd
    }
}

impl BlockOps for BlockArena {
    fn block_index(&self, blk: BlockId) -> i32 {
        self.blocks[blk].index
    }
    fn size_out(&self, blk: BlockId) -> usize {
        self.blocks[blk].size_out()
    }
    fn out_block(&self, blk: BlockId, i: usize) -> BlockId {
        self.blocks[blk].out_block(i)
    }
    fn first_op(&self, blk: BlockId) -> Option<OpId> {
        self.first_op_of(blk)
    }
    fn is_loop_in(&self, blk: BlockId, slot: usize) -> bool {
        self.blocks[blk].is_loop_in(slot)
    }
    fn find_common_block(&self, a: BlockId, b: BlockId) -> Option<BlockId> {
        BlockArena::find_common_block(self, a, b)
    }
}
