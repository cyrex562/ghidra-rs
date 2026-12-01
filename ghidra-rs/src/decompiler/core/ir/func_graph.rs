//! The IR of one function with its blocks: [`FuncGraph`], and the op-to-block primitives of
//! `funcdata_op.cc` (`opInsert` and friends).
//!
//! [`IrGraph`] (D6a) holds the varnode and op arenas and the edits that need no block graph.
//! [`FuncGraph`] adds the [`BlockArena`] and the root block graph `bblocks`, and with it the edits
//! that move ops in and out of basic blocks. `Funcdata` (D13) embeds it and adds the rest of the
//! function (symbols, prototype, flow analysis state, the structured-block graph `sblocks`, which
//! is another graph block in the same arena).
//!
//! # Block indexes
//!
//! A [`Cover`](super::cover::Cover) refers to blocks by index, and
//! [`OpView::parent_index`](super::op_view::OpView::parent_index) answers an index. The index of a
//! block of `bblocks` is its position in the component list; [`BlockArena::structure_loops`]
//! establishes that, and anything that reorders or removes components renumbers (`index` is
//! public through [`FlowBlock::set_index`]). [`GraphView`] resolves an index to a block through
//! the component list of one graph.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::block_arena::BlockArena;
use super::flow_block::{BlockKind, FlowBlock};
use super::ids::{BlockId, OpId};
use super::op_bank::{OpBlocks, PcodeOpBank};
use super::op_graph::IrGraph;
use super::op_view::BlockView;
use super::pcode_op::BlockOps;
use super::varnode_bank::VarnodeBank;

/// A read-only view of one block graph as the structure a cover sees: blocks addressed by index
/// (their position in the graph's component list). Implements [`BlockOps`] and [`BlockView`], so
/// `bank.view(GraphView::new(..))` is an [`OpView`](super::op_view::OpView) and
/// [`CoverContext`](super::op_view::CoverContext).
#[derive(Clone, Copy, Debug)]
pub struct GraphView<'a> {
    arena: &'a BlockArena,
    graph: BlockId,
}

impl<'a> GraphView<'a> {
    /// A view of the components of `graph` as blocks `0..n`.
    pub fn new(arena: &'a BlockArena, graph: BlockId) -> GraphView<'a> {
        GraphView { arena, graph }
    }

    fn block(&self, index: i32) -> BlockId {
        self.arena.components(self.graph)[index as usize]
    }
}

impl BlockOps for GraphView<'_> {
    fn block_index(&self, blk: BlockId) -> i32 {
        self.arena.block_index(blk)
    }
    fn size_out(&self, blk: BlockId) -> usize {
        BlockOps::size_out(self.arena, blk)
    }
    fn out_block(&self, blk: BlockId, i: usize) -> BlockId {
        BlockOps::out_block(self.arena, blk, i)
    }
    fn first_op(&self, blk: BlockId) -> Option<OpId> {
        self.arena.first_op_of(blk)
    }
    fn is_loop_in(&self, blk: BlockId, slot: usize) -> bool {
        BlockOps::is_loop_in(self.arena, blk, slot)
    }
    fn find_common_block(&self, a: BlockId, b: BlockId) -> Option<BlockId> {
        self.arena.find_common_block(a, b)
    }
}

impl BlockView for GraphView<'_> {
    fn num_in(&self, blk: i32) -> usize {
        self.arena[self.block(blk)].size_in()
    }
    fn in_index(&self, blk: i32, j: usize) -> i32 {
        let b = &self.arena[self.block(blk)];
        self.arena[b.in_block(j)].index()
    }
}

/// The varnodes, ops and blocks of one function.
#[derive(Debug)]
pub struct FuncGraph {
    /// The varnode and op arenas.
    pub ir: IrGraph,
    /// Every flow block: the basic blocks of `bblocks` and any structured blocks.
    pub blocks: BlockArena,
    bblocks: BlockId,
}

impl FuncGraph {
    /// An empty function. Temporaries are allocated in `uniq_space` from `uniq_base` (see
    /// [`VarnodeBank::new`]). `bblocks` starts as an empty graph block.
    pub fn new(uniq_space: SpaceId, uniq_base: u64) -> FuncGraph {
        let mut blocks = BlockArena::new();
        let bblocks = blocks.alloc(BlockKind::Graph(Vec::new()));
        FuncGraph { ir: IrGraph::new(uniq_space, uniq_base), blocks, bblocks }
    }

    /// The graph of the function's basic blocks (`bblocks`).
    pub fn bblocks(&self) -> BlockId {
        self.bblocks
    }

    /// The basic block with the given index (`bblocks.getBlock(i)`).
    ///
    /// # Panics
    /// If `i` is not a position in the block list.
    pub fn basic_block(&self, i: usize) -> BlockId {
        self.blocks.graph_block(self.bblocks, i)
    }

    /// The op arena resolving block indexes through `bblocks`: an
    /// [`OpView`](super::op_view::OpView) and [`CoverContext`](super::op_view::CoverContext).
    pub fn view(&self) -> OpBlocks<&PcodeOpBank, GraphView<'_>> {
        self.ir.obank.view(GraphView::new(&self.blocks, self.bblocks))
    }

    /// The varnode bank together with a mutable op view resolving block indexes through
    /// `bblocks`: what the bank operations that rewrite op inputs
    /// ([`VarnodeBank::replace`] and friends) take.
    pub fn split_mut(&mut self) -> (&mut VarnodeBank, OpBlocks<&mut PcodeOpBank, GraphView<'_>>) {
        let FuncGraph { ir, blocks, bblocks } = self;
        (&mut ir.vbank, ir.obank.view_mut(GraphView::new(blocks, *bblocks)))
    }

    // ---- inserting and removing ops ----------------------------------------------------------------

    /// Insert `op` into basic block `bl` immediately before `before` (at the end if `None`), moving
    /// it from the dead list to the alive list (`opInsert`). Sets the op's parent and order.
    ///
    /// # Errors
    /// The op is not dead, or `bl` is not a basic block.
    pub fn op_insert(&mut self, op: OpId, bl: BlockId, before: Option<OpId>) -> CoreResult<()> {
        self.ir.obank.mark_alive(op)?;
        self.blocks.insert_op(bl, before, op, &mut self.ir.obank)
    }

    /// Take `op` out of its basic block and put it on the dead list (`opUninsert`). If the
    /// removal is permanent the input and output varnodes should be unset.
    ///
    /// # Errors
    /// The op is not in a block, or is already dead.
    pub fn op_uninsert(&mut self, op: OpId) -> CoreResult<()> {
        let parent = self
            .ir
            .obank[op]
            .parent()
            .ok_or_else(|| CoreError::low("Uninserting an op that is not in a block"))?;
        self.ir.obank.mark_dead(op)?;
        self.blocks.remove_op(parent, op, &mut self.ir.obank)
    }

    /// Extricate `op` from all its varnode connections and from its basic block, leaving it on
    /// the dead list (`opUnlink`). Block connections are not changed.
    ///
    /// # Errors
    /// As [`op_uninsert`](Self::op_uninsert).
    pub fn op_unlink(&mut self, op: OpId, mgr: &AddrSpaceManager) -> CoreResult<()> {
        // Unlink input and output varnodes
        self.ir.op_unset_output(op);
        for i in 0..self.ir.obank[op].num_input() {
            self.ir.op_unset_input(op, i, mgr);
        }
        if self.ir.obank[op].parent().is_some() {
            // Remove us from basic block
            self.op_uninsert(op)?;
        }
        Ok(())
    }

    /// Destroy the input and output varnodes of `op` and move it permanently to the dead list
    /// (`opDestroy`). Either the op has no output, its output has no readers, or all readers of
    /// the output are also being destroyed.
    ///
    /// # Errors
    /// A varnode could not be destroyed.
    pub fn op_destroy(&mut self, op: OpId, mgr: &AddrSpaceManager) -> CoreResult<()> {
        if let Some(out) = self.ir.obank[op].output() {
            self.ir.destroy_varnode(out)?;
        }
        for i in 0..self.ir.obank[op].num_input() {
            if self.ir.obank[op].input(i).is_some() {
                self.ir.op_unset_input(op, i, mgr);
            }
        }
        if let Some(parent) = self.ir.obank[op].parent() {
            self.ir.obank.mark_dead(op)?;
            self.blocks.remove_op(parent, op, &mut self.ir.obank)?;
        }
        Ok(())
    }

    /// Insert `op` immediately before `follow` (`opInsertBefore`), except that `INDIRECT`s stay
    /// immediately before the op they belong to: a non-`INDIRECT` is put before any `INDIRECT`s
    /// that precede `follow`.
    ///
    /// # Errors
    /// As [`op_insert`](Self::op_insert); `follow` must be in a block.
    pub fn op_insert_before(&mut self, op: OpId, follow: OpId) -> CoreResult<()> {
        let parent = self.ir.obank[follow]
            .parent()
            .ok_or_else(|| CoreError::low("Inserting before an op that is not in a block"))?;
        let mut pos = follow;
        if self.ir.obank[op].code() != OpCode::CpuiIndirect {
            // There should not be an INDIRECT immediately preceding op
            while let Some(prev) = self.ir.obank.previous_op(pos) {
                if self.ir.obank[prev].code() != OpCode::CpuiIndirect {
                    break;
                }
                pos = prev;
            }
        }
        self.op_insert(op, parent, Some(pos))
    }

    /// Insert `op` immediately after `prev` (`opInsertAfter`), except that the op stays after any
    /// `MULTIEQUAL`s that follow `prev` (they all come first in a block), and an `INDIRECT`
    /// `prev` is replaced by the live op it is indirect for.
    ///
    /// # Errors
    /// As [`op_insert`](Self::op_insert); `prev` must be in a block.
    pub fn op_insert_after(&mut self, op: OpId, prev: OpId) -> CoreResult<()> {
        let mut prev = prev;
        if self.ir.obank[prev].is_marker() && self.ir.obank[prev].code() == OpCode::CpuiIndirect {
            // Input 1 is an iop: the store or call the INDIRECT is for
            if let Some(targ) = self.ir.obank.indirect_target_of(prev) {
                if !self.ir.obank[targ].is_dead() {
                    prev = targ;
                }
            }
        }
        let parent = self.ir.obank[prev]
            .parent()
            .ok_or_else(|| CoreError::low("Inserting after an op that is not in a block"))?;
        let mut pos = self.ir.obank.chain_next(prev, super::pcode_op::Chain::Basic);
        if self.ir.obank[op].code() != OpCode::CpuiMultiequal {
            // There should not be a MULTIEQUAL immediately after op
            while let Some(p) = pos {
                if self.ir.obank[p].code() != OpCode::CpuiMultiequal {
                    break;
                }
                pos = self.ir.obank.chain_next(p, super::pcode_op::Chain::Basic);
            }
        }
        self.op_insert(op, parent, pos)
    }

    /// Insert `op` as the first op of `bl`, after any `MULTIEQUAL`s unless `op` is one
    /// (`opInsertBegin`).
    ///
    /// # Errors
    /// As [`op_insert`](Self::op_insert).
    pub fn op_insert_begin(&mut self, op: OpId, bl: BlockId) -> CoreResult<()> {
        let mut pos = self.blocks.op_list(bl).first();
        if self.ir.obank[op].code() != OpCode::CpuiMultiequal {
            while let Some(p) = pos {
                if self.ir.obank[p].code() != OpCode::CpuiMultiequal {
                    break;
                }
                pos = self.ir.obank.chain_next(p, super::pcode_op::Chain::Basic);
            }
        }
        self.op_insert(op, bl, pos)
    }

    /// Insert `op` as the last op of `bl`, but before a final flow-breaking op such as a branch
    /// (`opInsertEnd`).
    ///
    /// # Errors
    /// As [`op_insert`](Self::op_insert).
    pub fn op_insert_end(&mut self, op: OpId, bl: BlockId) -> CoreResult<()> {
        let pos = self
            .blocks
            .op_list(bl)
            .last()
            .filter(|&last| self.ir.obank[last].is_flow_break());
        self.op_insert(op, bl, pos)
    }

    // ---- immediate copies ----------------------------------------------------------------------

    /// Record that a COPY was propagated into input `slot` of the `MULTIEQUAL` `op`
    /// (`PcodeOp::setCopyImmed`): marks the block edge and the op.
    ///
    /// # Panics
    /// If the op is not in a block or `slot` is not an in edge of it.
    pub fn set_copy_immed(&mut self, op: OpId, slot: usize) {
        self.blocks.set_copy_immed(op, slot, &mut self.ir.obank);
    }

    /// Has an immediate COPY been propagated along the edge of input `slot` of `op`
    /// (`PcodeOp::hasCopyImmed`)?
    pub fn has_copy_immed(&self, op: OpId, slot: usize) -> bool {
        self.blocks.has_copy_immed(op, slot, &self.ir.obank)
    }

    /// The block of `op`, if it is in one (`getParent`).
    pub fn parent_of(&self, op: OpId) -> Option<&FlowBlock> {
        self.ir.obank[op].parent().map(|b| &self.blocks[b])
    }
}
