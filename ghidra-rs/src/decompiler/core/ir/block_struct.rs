//! The structured block kinds (`block.cc`: `BlockGoto`, `BlockMultiGoto`, `BlockList`,
//! `BlockCondition`, `BlockIf`, `BlockWhileDo`, `BlockDoWhile`, `BlockInfLoop`, `BlockSwitch`) and
//! the `BlockGraph::newBlock*` factories that build them.
//!
//! The data of each kind is in [`BlockKind`]; this module holds
//!
//! * the accessors (`getGotoTarget`, `getNumCaseBlocks`, ...) as [`BlockArena`] methods,
//! * the factories (`newBlockGoto`, `newBlockIf`, `newBlockSwitch`, ...): each allocates the new
//!   structured block, moves the given components into it with
//!   [`identify_internal`](BlockArena::identify_internal), fixes up its out edges and adds it to the
//!   graph,
//! * the operations that reach into the rest of the function, as [`FuncGraph`] methods:
//!   [`flip_in_place_test`](FuncGraph::flip_in_place_test),
//!   [`prefer_complement`](FuncGraph::prefer_complement),
//!   [`final_transform`](FuncGraph::final_transform) (which sets up `for` loops) and
//!   [`finalize_printing`](FuncGraph::finalize_printing). The parts of these that C++ delegates to
//!   `Funcdata` functions not yet ported (D14) go through [`StructureEdits`].

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::block_arena::BlockArena;
use super::flow_block::{
    block_flags as bf, BlockKind, CaseOrder, ConditionData, GotoData, IfData, MultiGotoData,
    SwitchData, SwitchJump, WhileDoData,
};
use super::func_graph::FuncGraph;
use super::ids::{BlockId, OpId};
use super::op_flags::op_flags as of;

/// The `Funcdata` functions that the structured blocks call (`funcdata_op.cc`,
/// `funcdata_block.cc`) and the architecture facts they read.
///
/// An implementor does not contain the [`FuncGraph`]: every method is handed it, so that
/// `Funcdata` can lend its graph and itself at the same time.
pub trait StructureEdits {
    /// `Architecture::analyze_for_loops`: should `for` loops be recognized?
    fn analyze_for_loops(&self) -> bool;

    /// The address spaces (`PcodeOp::isMoveable` reads the properties of the spaces).
    fn spaces(&self) -> &AddrSpaceManager;

    /// Test whether the condition computed for the `CBRANCH` can be flipped without changing the
    /// meaning of the branch, by changing ops in place (`Funcdata::opFlipInPlaceTest`). Returns 0
    /// if it can be done, 1 if the ops must be negated by a `BOOL_NEGATE`, 2 if it cannot be done.
    /// Ops that need to be changed are added to `fliplist`.
    fn op_flip_in_place_test(
        &mut self,
        graph: &FuncGraph,
        cbranch: OpId,
        fliplist: &mut Vec<OpId>,
        allow_op_removal: bool,
    ) -> i32;

    /// Carry out the flips found by [`op_flip_in_place_test`](Self::op_flip_in_place_test)
    /// (`Funcdata::opFlipInPlaceExecute`).
    fn op_flip_in_place_execute(&mut self, graph: &mut FuncGraph, fliplist: &[OpId]);

    /// Make the `CBRANCH` have its natural form when its boolean-flip flag is set
    /// (`Funcdata::opNormalizeFlip`).
    fn op_normalize_flip(&mut self, graph: &mut FuncGraph, cbranch: OpId);

    /// Move `op` to just after `last_op` if its output cover allows it, reporting whether it is
    /// there now (`Funcdata::moveRespectingCover`).
    fn move_respecting_cover(&mut self, graph: &mut FuncGraph, op: OpId, last_op: OpId) -> bool;
}

fn kind_err(what: &str) -> CoreError {
    CoreError::low(what)
}

// =============================================================================================
// Accessors
// =============================================================================================

impl BlockArena {
    /// The target of the unstructured branch of a goto block (`BlockGoto::getGotoTarget`).
    pub fn goto_target(&self, this: BlockId) -> Option<BlockId> {
        match &self[this].kind {
            BlockKind::Goto { data, .. } => Some(data.target),
            _ => None,
        }
    }

    /// The type of the unstructured branch of a goto block (`BlockGoto::getGotoType`).
    pub fn goto_type(&self, this: BlockId) -> Option<u32> {
        match &self[this].kind {
            BlockKind::Goto { data, .. } => Some(data.gototype),
            _ => None,
        }
    }

    /// The target of the unstructured edge of an if-goto block (`BlockIf::getGotoTarget`).
    pub fn if_goto_target(&self, this: BlockId) -> Option<BlockId> {
        match &self[this].kind {
            BlockKind::If { data, .. } => data.gototarget,
            _ => None,
        }
    }

    /// The type of the unstructured edge of an if block (`BlockIf::getGotoType`).
    pub fn if_goto_type(&self, this: BlockId) -> Option<u32> {
        match &self[this].kind {
            BlockKind::If { data, .. } => Some(data.gototype),
            _ => None,
        }
    }

    /// The boolean operation of a condition block (`BlockCondition::getOpcode`).
    pub fn condition_opcode(&self, this: BlockId) -> Option<OpCode> {
        match &self[this].kind {
            BlockKind::Condition { data, .. } => Some(data.opc),
            _ => None,
        }
    }

    /// The unstructured edges of a multi-goto block (`BlockMultiGoto::numGotos`/`getGoto`).
    pub fn multi_goto_edges(&self, this: BlockId) -> &[BlockId] {
        match &self[this].kind {
            BlockKind::MultiGoto { data, .. } => &data.gotoedges,
            _ => &[],
        }
    }

    /// Does a multi-goto block hold an unstructured switch default edge
    /// (`BlockMultiGoto::hasDefaultGoto`)?
    pub fn has_default_goto(&self, this: BlockId) -> bool {
        matches!(&self[this].kind, BlockKind::MultiGoto { data, .. } if data.defaultswitch)
    }

    /// The `for` loop candidates of a while-do block.
    pub fn while_do_data(&self, this: BlockId) -> Option<&WhileDoData> {
        match &self[this].kind {
            BlockKind::WhileDo { data, .. } => Some(data),
            _ => None,
        }
    }

    /// Does a while-do block require overflow syntax (`BlockWhileDo::hasOverflowSyntax`)?
    pub fn has_overflow_syntax(&self, this: BlockId) -> bool {
        self[this].flags() & bf::WHILEDO_OVERFLOW != 0
    }

    /// Set that a while-do block requires overflow syntax (`BlockWhileDo::setOverflowSyntax`).
    pub fn set_overflow_syntax(&mut self, this: BlockId) {
        self[this].set_flag(bf::WHILEDO_OVERFLOW);
    }

    /// The switch data of a switch block.
    pub fn switch_data(&self, this: BlockId) -> Option<&SwitchData> {
        match &self[this].kind {
            BlockKind::Switch { data, .. } => Some(data),
            _ => None,
        }
    }

    /// The number of cases of a switch block (`BlockSwitch::getNumCaseBlocks`).
    pub fn num_case_blocks(&self, this: BlockId) -> usize {
        self.switch_data(this).map_or(0, |d| d.caseblocks.len())
    }

    /// The `i`-th case block (`BlockSwitch::getCaseBlock`).
    pub fn case_block(&self, this: BlockId, i: usize) -> Option<BlockId> {
        self.switch_data(this)?.caseblocks.get(i).map(|c| c.block)
    }

    /// The number of labels of the `i`-th case (`BlockSwitch::getNumLabels`); 0 if the switch has
    /// no jump table.
    pub fn num_case_labels(&self, this: BlockId, i: usize) -> usize {
        let Some(d) = self.switch_data(this) else { return 0 };
        match (&d.jump, d.caseblocks.get(i)) {
            (Some(j), Some(c)) => j.num_indices_by_block(c.basicblock),
            _ => 0,
        }
    }

    /// The `j`-th label of the `i`-th case (`BlockSwitch::getLabel`).
    pub fn case_label(&self, this: BlockId, i: usize, j: usize) -> Option<u64> {
        let d = self.switch_data(this)?;
        let jump = d.jump.as_ref()?;
        let c = d.caseblocks.get(i)?;
        let ind = jump.index_by_block(c.basicblock, j)?;
        Some(jump.label_by_index(ind))
    }

    /// Is the `i`-th case the `default` case (`BlockSwitch::isDefaultCase`)?
    pub fn is_default_case(&self, this: BlockId, i: usize) -> bool {
        self.switch_data(this).and_then(|d| d.caseblocks.get(i)).is_some_and(|c| c.isdefault)
    }

    /// The edge type of the `i`-th case block (`BlockSwitch::getGotoType`).
    pub fn case_goto_type(&self, this: BlockId, i: usize) -> u32 {
        self.switch_data(this).and_then(|d| d.caseblocks.get(i)).map_or(0, |c| c.gototype)
    }

    /// Does the `i`-th case block exit the switch (`BlockSwitch::isExit`)?
    pub fn is_case_exit(&self, this: BlockId, i: usize) -> bool {
        self.switch_data(this).and_then(|d| d.caseblocks.get(i)).is_some_and(|c| c.isexit)
    }

    /// The integer display format for the case labels (`BlockSwitch::getDisplayFormat`).
    pub fn switch_display_format(&self, this: BlockId) -> u32 {
        self.switch_data(this).and_then(|d| d.jump.as_ref()).map_or(0, |j| j.display_format)
    }

    /// Mark that a multi-goto block holds an unstructured switch default (`setDefaultGoto`).
    fn set_default_goto(&mut self, this: BlockId) {
        if let BlockKind::MultiGoto { data, .. } = &mut self[this].kind {
            data.defaultswitch = true;
        }
    }

    /// Mark the edge from a multi-goto block to `bl` as unstructured (`BlockMultiGoto::addEdge`).
    fn add_goto_edge(&mut self, this: BlockId, bl: BlockId) {
        if let BlockKind::MultiGoto { data, .. } = &mut self[this].kind {
            data.gotoedges.push(bl);
        }
    }

    // =========================================================================================
    // BlockGraph::newBlock*
    // =========================================================================================

    fn first_out(&self, bl: BlockId) -> CoreResult<BlockId> {
        self[bl]
            .out_edges()
            .first()
            .map(|e| e.point)
            .ok_or_else(|| kind_err("Block has no out edge"))
    }

    /// Build a new goto block in `g` collapsing `bl`, whose single out edge is the goto
    /// (`newBlockGoto`). The edge leaves the graph: the new block has one out edge that is then
    /// removed, as if it did not exist.
    ///
    /// # Errors
    /// `bl` has no out edge or is not a component of `g`.
    pub fn new_block_goto(&mut self, g: BlockId, bl: BlockId) -> CoreResult<BlockId> {
        let target = self.first_out(bl)?;
        let ret = self.alloc(BlockKind::Goto {
            list: Vec::new(),
            data: GotoData { target, gototype: bf::GOTO_GOTO },
        });
        self.identify_internal(g, ret, &[bl])?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 1)?;
        let out0 = self[ret].out_block(0);
        self.remove_edge(g, ret, out0)?; // Treat out edge as if it didn't exist
        Ok(ret)
    }

    /// Build or extend a multi-goto block for out edge `outedge` of `bl` (`newBlockMultiGoto`).
    /// `bl` may already be a multi-goto block, in which case the edge is added to it; otherwise a
    /// new block collapsing `bl` is built in `g`.
    ///
    /// # Errors
    /// `outedge` does not exist or `bl` is not a component of `g`.
    pub fn new_block_multi_goto(&mut self, g: BlockId, bl: BlockId, outedge: usize) -> CoreResult<BlockId> {
        if outedge >= self[bl].size_out() {
            return Err(kind_err("Bad multi-goto edge"));
        }
        let targetbl = self[bl].out_block(outedge);
        let isdefaultedge = self[bl].is_default_branch(outedge);
        if matches!(self[bl].kind, BlockKind::MultiGoto { .. }) {
            // Already one goto edge from this same block, we add to existing structure
            self.add_goto_edge(bl, targetbl);
            self.remove_edge(g, bl, targetbl)?;
            if isdefaultedge {
                self.set_default_goto(bl);
            }
            return Ok(bl);
        }
        let ret = self.alloc(BlockKind::MultiGoto { list: Vec::new(), data: MultiGotoData::default() });
        let orig_size_out = self[bl].size_out();
        self.identify_internal(g, ret, &[bl])?;
        self.add_block(g, ret)?;
        self.add_goto_edge(ret, targetbl);
        if targetbl != bl {
            if self[ret].size_out() != orig_size_out {
                // If there are less out edges after identifyInternal it must have collapsed a self
                // edge (switch out edges are already deduped)
                let n = self[ret].size_out() + 1;
                self.force_output_num(ret, n)?; // preserve the self edge (it is not the goto edge)
            }
            self.remove_edge(g, ret, targetbl)?; // Remove the edge to the goto target
        }
        // else -- the goto edge is a self edge and will get removed by identifyInternal
        if isdefaultedge {
            self.set_default_goto(ret);
        }
        Ok(ret)
    }

    /// Build a new list block in `g` collapsing the sequence `nodes` (`newBlockList`). The out
    /// edges are those of the last node, with the condition preserved.
    ///
    /// # Errors
    /// `nodes` is empty or not a set of components of `g`.
    pub fn new_block_list(&mut self, g: BlockId, nodes: &[BlockId]) -> CoreResult<BlockId> {
        let last = *nodes.last().ok_or_else(|| kind_err("Empty list block"))?;
        let outforce = self[last].size_out();
        let out0 = if outforce == 2 { Some(self[last].out_block(0)) } else { None };
        let ret = self.alloc(BlockKind::List(Vec::new()));
        self.identify_internal(g, ret, nodes)?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, outforce)?;
        if self[ret].size_out() == 2 {
            if let Some(out0) = out0 {
                self.force_false_edge(ret, out0)?; // Preserve the condition
            }
        }
        Ok(ret)
    }

    /// Build a new condition block in `g` collapsing `b1` and `b2` (`newBlockCondition`). The
    /// operation recorded is `INT_OR` if `b2` is the false out of `b1`, else `INT_AND` (as C++
    /// does; see the C2 notes in `docs/decompiler-shapes.md`).
    ///
    /// # Errors
    /// The blocks are not components of `g`, or `b2` has no out edge.
    pub fn new_block_condition(&mut self, g: BlockId, b1: BlockId, b2: BlockId) -> CoreResult<BlockId> {
        if self[b2].size_out() == 0 || self[b1].size_out() == 0 {
            return Err(kind_err("Building a condition from a block with no out edge"));
        }
        let out0 = self[b2].out_block(0);
        let opc = if self[b1].false_out() == b2 { OpCode::CpuiIntOr } else { OpCode::CpuiIntAnd };
        let ret = self.alloc(BlockKind::Condition { list: Vec::new(), data: ConditionData { opc } });
        self.identify_internal(g, ret, &[b1, b2])?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 2)?; // All conditions must have two outputs
        self.force_false_edge(ret, out0)?; // Preserve the condition
        Ok(ret)
    }

    /// Build a new if-goto block in `g` collapsing the condition block `cond`, whose true branch
    /// is the goto (`newBlockIfGoto`).
    ///
    /// # Errors
    /// The true branch of `cond` is not an unstructured edge.
    pub fn new_block_if_goto(&mut self, g: BlockId, cond: BlockId) -> CoreResult<BlockId> {
        if self[cond].size_out() < 2 || !self[cond].is_goto_out(1) {
            // True branch must be a goto branch
            return Err(kind_err("Building ifgoto where true branch is not the goto"));
        }
        let out0 = self[cond].out_block(0);
        let target = self[cond].out_block(1); // Store the target
        let ret = self.alloc(BlockKind::If {
            list: Vec::new(),
            data: IfData { gototype: bf::GOTO_GOTO, gototarget: Some(target) },
        });
        self.identify_internal(g, ret, &[cond])?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 2)?;
        self.force_false_edge(ret, out0)?; // Preserve the condition
        let t = self[ret].true_out();
        self.remove_edge(g, ret, t)?; // Treat the true edge as if it didn't exist
        Ok(ret)
    }

    fn new_block_if_parts(&mut self, g: BlockId, nodes: &[BlockId]) -> CoreResult<BlockId> {
        let ret = self.alloc(BlockKind::If {
            list: Vec::new(),
            data: IfData { gototype: bf::GOTO_GOTO, gototarget: None },
        });
        self.identify_internal(g, ret, nodes)?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 1)?;
        Ok(ret)
    }

    /// Build a new if block in `g` collapsing the condition `cond` and the body `tc`
    /// (`newBlockIf`).
    ///
    /// # Errors
    /// The blocks are not components of `g`.
    pub fn new_block_if(&mut self, g: BlockId, cond: BlockId, tc: BlockId) -> CoreResult<BlockId> {
        self.new_block_if_parts(g, &[cond, tc])
    }

    /// Build a new if/else block in `g` collapsing the condition and its true and false clauses
    /// (`newBlockIfElse`).
    ///
    /// # Errors
    /// The blocks are not components of `g`.
    pub fn new_block_if_else(&mut self, g: BlockId, cond: BlockId, tc: BlockId, fc: BlockId) -> CoreResult<BlockId> {
        self.new_block_if_parts(g, &[cond, tc, fc])
    }

    /// Build a new if block in `g` collapsing the condition `cond` and its two bodies `tc` and
    /// `fc`, neither of which has an exit (`newBlockIfNoExit`).
    ///
    /// # Errors
    /// The blocks are not components of `g`.
    pub fn new_block_if_no_exit(&mut self, g: BlockId, cond: BlockId, tc: BlockId, fc: BlockId) -> CoreResult<BlockId> {
        let ret = self.alloc(BlockKind::IfNoExit(Vec::new()));
        self.identify_internal(g, ret, &[cond, tc, fc])?;
        self.add_block(g, ret)?;
        Ok(ret)
    }

    /// Build a new while-do block in `g` collapsing the condition and the loop body
    /// (`newBlockWhileDo`).
    ///
    /// # Errors
    /// The blocks are not components of `g`.
    pub fn new_block_while_do(&mut self, g: BlockId, cond: BlockId, cl: BlockId) -> CoreResult<BlockId> {
        let ret = self.alloc(BlockKind::WhileDo { list: Vec::new(), data: WhileDoData::default() });
        self.identify_internal(g, ret, &[cond, cl])?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 1)?;
        Ok(ret)
    }

    /// Build a new do-while block in `g` collapsing the condition clause `condcl`
    /// (`newBlockDoWhile`).
    ///
    /// # Errors
    /// The block is not a component of `g`.
    pub fn new_block_do_while(&mut self, g: BlockId, condcl: BlockId) -> CoreResult<BlockId> {
        let ret = self.alloc(BlockKind::DoWhile(Vec::new()));
        self.identify_internal(g, ret, &[condcl])?;
        self.add_block(g, ret)?;
        self.force_output_num(ret, 1)?;
        Ok(ret)
    }

    /// Build a new infinite-loop block in `g` collapsing the body (`newBlockInfLoop`).
    ///
    /// # Errors
    /// The block is not a component of `g`.
    pub fn new_block_inf_loop(&mut self, g: BlockId, body: BlockId) -> CoreResult<BlockId> {
        let ret = self.alloc(BlockKind::InfLoop(Vec::new()));
        self.identify_internal(g, ret, &[body])?;
        self.add_block(g, ret)?;
        Ok(ret)
    }

    /// Build a new switch block in `g` collapsing the switch block `cs[0]` and its case blocks
    /// `cs[1..]` (`newBlockSwitch`). `has_exit` is `true` if the switch has a formal exit.
    /// `jump` is what the switch reads of the jump table of its `BRANCHIND`
    /// (`FlowBlock::getJumptable`).
    ///
    /// # Errors
    /// `cs[0]` has no copy block as its exit leaf, or a case has become detached from the switch.
    pub fn new_block_switch(
        &mut self,
        g: BlockId,
        cs: &[BlockId],
        has_exit: bool,
        jump: Option<SwitchJump>,
    ) -> CoreResult<BlockId> {
        let rootbl = *cs.first().ok_or_else(|| kind_err("Could not get switch leaf"))?;
        let leafbl = self.get_exit_leaf(rootbl);
        let leafbl = match leafbl {
            Some(l) if matches!(self[l].kind, BlockKind::Copy(_)) => l,
            _ => return Err(kind_err("Could not get switch leaf")),
        };
        let switchbl = self.sub_block(leafbl, 0).ok_or_else(|| kind_err("Could not get switch leaf"))?;
        // Must be called before the identifyInternal
        let caseblocks = self.grab_case_basic(switchbl, cs)?;
        let ret = self.alloc(BlockKind::Switch {
            list: Vec::new(),
            data: Box::new(SwitchData { jump, caseblocks }),
        });
        self.identify_internal(g, ret, cs)?;
        self.add_block(g, ret)?;
        if has_exit {
            self.force_output_num(ret, 1)?; // If there is an exit, there should be exactly 1 out edge
        }
        self[ret].clear_flag(bf::SWITCH_OUT); // Don't consider this as being a switch "out"
        Ok(ret)
    }

    /// Associate a structured block as a full `case` of a switch (`BlockSwitch::addCase`):
    /// `switchbl` is the underlying switch basic block, `bl` the new case, `gt` the unstructured
    /// branch type if the switch edge to the case was unstructured (zero otherwise).
    fn make_case(&self, switchbl: BlockId, bl: BlockId, gt: u32) -> CoreResult<CaseOrder> {
        let basicbl = self
            .get_front_leaf(bl)
            .and_then(|l| self.sub_block(l, 0))
            .ok_or_else(|| kind_err("Case block has become detached from switch"))?;
        let inindex = self[basicbl]
            .in_index_of(switchbl)
            .ok_or_else(|| kind_err("Case block has become detached from switch"))?;
        let outindex = self[basicbl].in_rev_index(inindex);
        Ok(CaseOrder {
            block: bl,
            basicblock: basicbl,
            label: 0,
            depth: 0,
            chain: None,
            outindex,
            gototype: gt,
            isexit: gt == 0 && self[bl].size_out() == 1,
            isdefault: self[switchbl].is_default_branch(outindex),
        })
    }

    /// Given the components of a switch structure (the switch component first, then the cases),
    /// build the annotated descriptions of the cases and work out the flow between them
    /// (`BlockSwitch::grabCaseBasic`).
    fn grab_case_basic(&self, switchbl: BlockId, cs: &[BlockId]) -> CoreResult<Vec<CaseOrder>> {
        // Map from switchtarget's outindex to position in caseblocks
        let mut casemap: Vec<Option<usize>> = vec![None; self[switchbl].size_out()];
        let mut caseblocks: Vec<CaseOrder> = Vec::new();
        for (i, &casebl) in cs.iter().enumerate().skip(1) {
            let c = self.make_case(switchbl, casebl, 0)?;
            if let Some(slot) = casemap.get_mut(c.outindex) {
                *slot = Some(i - 1); // Build map from outindex to caseblocks index
            }
            caseblocks.push(c);
        }
        // Fill in fallthru chaining
        for i in 0..caseblocks.len() {
            let casebl = caseblocks[i].block;
            // All fall-thru blocks are plain gotos
            let Some(targetbl) = self.goto_target(casebl) else { continue };
            let Some(basicbl) = self.get_front_leaf(targetbl).and_then(|l| self.sub_block(l, 0)) else {
                continue;
            };
            let Some(inindex) = self[basicbl].in_index_of(switchbl) else {
                continue; // Goto target is not another switch case
            };
            let rev = self[basicbl].in_rev_index(inindex);
            caseblocks[i].chain = casemap.get(rev).copied().flatten();
        }
        // Check if some of the main switch edges were marked as goto
        if matches!(self[cs[0]].kind, BlockKind::MultiGoto { .. }) {
            for &t in self.multi_goto_edges(cs[0]) {
                caseblocks.push(self.make_case(switchbl, t, bf::GOTO_GOTO)?);
            }
        }
        Ok(caseblocks)
    }
}

// =============================================================================================
// Operations that reach into the function
// =============================================================================================

impl FuncGraph {
    /// Test whether the condition at the end of block `bl` can be flipped in place
    /// (`flipInPlaceTest`): 0 if it can, 1 if it needs a `BOOL_NEGATE`, 2 if it cannot. The ops to
    /// change are added to `fliplist`.
    ///
    /// A basic block asks [`StructureEdits::op_flip_in_place_test`] about its `CBRANCH` (using a
    /// scratch list if the branch is already flagged as flipped, so no op is changed); a condition
    /// block needs both of its split points to pass; every other kind answers 2.
    pub fn flip_in_place_test<E: StructureEdits>(
        &self,
        bl: BlockId,
        fliplist: &mut Vec<OpId>,
        allow_op_removal: bool,
        edits: &mut E,
    ) -> i32 {
        match &self.blocks[bl].kind {
            BlockKind::Basic(b) => {
                let Some(lastop) = b.ops().last() else { return 2 };
                if self.ir.obank[lastop].code() != OpCode::CpuiCbranch {
                    return 2;
                }
                if self.ir.obank[lastop].is_boolean_flip() {
                    // If the flip bit is set, don't change any ops to accomplish flip
                    let mut unused = Vec::new();
                    edits.op_flip_in_place_test(self, lastop, &mut unused, allow_op_removal)
                } else {
                    edits.op_flip_in_place_test(self, lastop, fliplist, allow_op_removal)
                }
            }
            BlockKind::Condition { list, .. } => {
                let Some(split1) = self.blocks.get_split_point(list[0]) else { return 2 };
                let Some(split2) = self.blocks.get_split_point(list[1]) else { return 2 };
                let subtest1 = self.flip_in_place_test(split1, fliplist, allow_op_removal, edits);
                if subtest1 == 2 {
                    return 2;
                }
                let subtest2 = self.flip_in_place_test(split2, fliplist, allow_op_removal, edits);
                if subtest2 == 2 {
                    return 2;
                }
                subtest1
            }
            _ => 2, // By default a block will not normalize
        }
    }

    /// The halt code of the last op of block `bl` (`FlowBlock::getHaltType`): `halt`, `noreturn`,
    /// `badinstruction` and the like, or 0 if the block has no last op or it is not a halt.
    pub fn halt_type_of(&self, bl: BlockId) -> u32 {
        self.blocks.last_op_of(bl).map_or(0, |op| self.ir.obank[op].halt_type())
    }

    /// If `bl` is an if/else or an if with two bodies that do not exit, make the choice between
    /// the symmetric structurings that flips the condition when that can be done in place
    /// (`BlockIfElse::preferComplement`, `BlockIfNoExit::preferComplement`): the condition is
    /// negated in place and the two clauses are swapped. Returns `true` if it did so.
    ///
    /// For an if/else the flip is made whenever the condition allows it. For two bodies without an
    /// exit the body with the deeper structure goes first, then the one with more basic blocks, then
    /// the one that halts the function with the lesser kind of halt; when the bodies are equal the
    /// flip is made only if it costs no `BOOL_NEGATE`.
    pub fn prefer_complement<E: StructureEdits>(
        &mut self,
        bl: BlockId,
        allow_op_removal: bool,
        edits: &mut E,
    ) -> bool {
        let (cond, diff) = match &self.blocks[bl].kind {
            BlockKind::If { list, .. } if list.len() == 3 => (list[0], None),
            BlockKind::IfNoExit(list) => {
                let (body1, body2) = (list[1], list[2]);
                let mut diff = self.blocks[body1].structure_depth() - self.blocks[body2].structure_depth();
                if diff < 0 {
                    return false;
                }
                if diff == 0 {
                    diff = self.blocks[body1].basic_count() - self.blocks[body2].basic_count();
                    if diff < 0 {
                        return false;
                    }
                    if diff == 0 {
                        let halt1 = self.halt_type_of(body1);
                        let halt2 = self.halt_type_of(body2);
                        if halt1 > halt2 {
                            return false;
                        }
                        if halt1 < halt2 {
                            diff = 1;
                        }
                    }
                }
                (list[0], Some(diff))
            }
            _ => return false, // Only if we are an if/else
        };
        let Some(split) = self.blocks.get_split_point(cond) else { return false };
        let mut fliplist = Vec::new();
        let test_result = self.flip_in_place_test(split, &mut fliplist, allow_op_removal, edits);
        match diff {
            None if test_result != 0 => return false,
            Some(_) if test_result == 2 => return false,
            Some(0) if test_result != 0 => return false,
            _ => {}
        }
        self.blocks.flip_in_place_execute(split, &mut self.ir.obank);
        edits.op_flip_in_place_execute(self, &fliplist);
        let _ = self.blocks.swap_blocks(bl, 1, 2);
        true
    }

    /// Give each block of the hierarchy below `bl` the chance to make a final transform
    /// (`finalTransform`): a basic block normalizes a flipped `CBRANCH`, a graph recurses (once),
    /// and a while-do block additionally tries to set up a `for` loop.
    pub fn final_transform<E: StructureEdits>(&mut self, bl: BlockId, allow_op_moves: bool, edits: &mut E) {
        match &self.blocks[bl].kind {
            BlockKind::Plain => {}
            BlockKind::Basic(b) => {
                if self.blocks[bl].size_out() != 2 {
                    return;
                }
                let Some(cbranch) = b.ops().last() else { return };
                if self.ir.obank[cbranch].code() != OpCode::CpuiCbranch {
                    return;
                }
                if !self.ir.obank[cbranch].is_boolean_flip() {
                    return;
                }
                edits.op_normalize_flip(self, cbranch);
            }
            BlockKind::Copy(c) => {
                let c = *c;
                self.final_transform(c, allow_op_moves, edits);
            }
            _ => {
                self.graph_final_transform(bl, allow_op_moves, edits);
                if matches!(self.blocks[bl].kind, BlockKind::WhileDo { .. }) {
                    self.while_do_final_transform(bl, allow_op_moves, edits);
                }
            }
        }
    }

    /// `BlockGraph::finalTransform`: recurse into the components, once.
    fn graph_final_transform<E: StructureEdits>(&mut self, bl: BlockId, allow_op_moves: bool, edits: &mut E) {
        if self.blocks[bl].has_final_transform() {
            return; // Already performed
        }
        // Recurse into all the substructures
        for c in self.blocks.components(bl).to_vec() {
            self.final_transform(c, allow_op_moves, edits);
        }
        self.blocks[bl].set_flag(bf::FINAL_TRANSFORM); // Mark that transform has been performed
    }

    /// Determine if the while-do block can be printed as a `for` loop, with an initializer
    /// statement extracted from the previous block and an iterator statement extracted from the
    /// body (`BlockWhileDo::finalTransform`, after the base-class recursion).
    fn while_do_final_transform<E: StructureEdits>(&mut self, bl: BlockId, allow_op_moves: bool, edits: &mut E) {
        if !edits.analyze_for_loops() {
            return;
        }
        if self.blocks.has_overflow_syntax(bl) {
            return;
        }
        let list = self.blocks.components(bl).to_vec();
        let Some(copy_bl) = self.blocks.get_front_leaf(bl) else { return };
        let Some(head) = self.blocks.sub_block(copy_bl, 0) else { return };
        if !matches!(self.blocks[head].kind, BlockKind::Basic(_)) {
            return;
        }
        // There must be a last op in body, for there to be an iterator statement
        let Some(mut last_op) = self.blocks.last_op_of(list[1]) else { return };
        let Some(tail) = self.ir.obank[last_op].parent() else { return };
        if self.blocks[tail].size_out() != 1 {
            return;
        }
        if self.blocks[tail].out_block(0) != head {
            return;
        }
        let Some(cbranch) = self.blocks.last_op_of(list[0]) else { return };
        if self.ir.obank[cbranch].code() != OpCode::CpuiCbranch {
            return;
        }
        if self.ir.obank[last_op].is_branch() {
            // Convert lastOp to -point- iterateOp must appear after
            let Some(prev) = self.ir.obank.previous_op(last_op) else { return };
            last_op = prev;
        }

        self.find_loop_variable(bl, cbranch, head, tail, last_op, edits.spaces());
        let Some(iterate_op) = self.blocks.while_do_data(bl).and_then(|d| d.iterate_op) else {
            return;
        };

        if iterate_op != last_op {
            if !allow_op_moves {
                return;
            }
            if self.op_uninsert(iterate_op).is_err() || self.op_insert_after(iterate_op, last_op).is_err() {
                return;
            }
        }

        // Try to set up initializer statement
        let rev = self.blocks[tail].out_rev_index(0);
        let Some(last_op) = self.find_initializer(bl, head, rev) else { return };
        let Some(initialize_op) = self.blocks.while_do_data(bl).and_then(|d| d.initialize_op) else {
            return;
        };
        if !self.ir.obank.is_moveable(initialize_op, last_op, &self.ir.vbank, edits.spaces()) {
            self.while_do_data_mut(bl).initialize_op = None; // Turn it off
            return;
        }
        if initialize_op != last_op {
            if !allow_op_moves {
                return;
            }
            if self.op_uninsert(initialize_op).is_ok() {
                let _ = self.op_insert_after(initialize_op, last_op);
            }
        }
    }

    fn while_do_data_mut(&mut self, bl: BlockId) -> &mut WhileDoData {
        match &mut self.blocks[bl].kind {
            BlockKind::WhileDo { data, .. } => data,
            _ => unreachable!("while-do accessor on another kind"),
        }
    }

    /// Try to find a Varnode that represents the controlling loop variable of the while-do `bl`
    /// (`BlockWhileDo::findLoopVariable`). The varnode must be tested by the exit condition, have
    /// a `MULTIEQUAL` in the head block, have a modification coming in from the tail block, and
    /// the modification must be the last op or movable to it. If found, sets the iterate op and
    /// the loop definition.
    fn find_loop_variable(
        &mut self,
        bl: BlockId,
        cbranch: OpId,
        head: BlockId,
        tail: BlockId,
        last_op: OpId,
        spaces: &AddrSpaceManager,
    ) {
        let obank = &self.ir.obank;
        let vbank = &self.ir.vbank;
        let Some(vn) = obank[cbranch].input(1) else { return };
        if !vbank[vn].is_written() {
            return; // No loop variable found
        }
        let Some(op) = vbank[vn].def() else { return };
        let slot = self.blocks[tail].out_rev_index(0);

        let mut path: [(Option<OpId>, usize); 4] = [(None, 0); 4];
        let mut count: isize = 0;
        if obank[op].is_call() || obank[op].is_marker() {
            return;
        }
        path[0] = (Some(op), 0);
        let mut found: Option<(OpId, OpId)> = None;
        while count >= 0 {
            let (cur, ind) = path[count as usize];
            let cur_op = cur.expect("path entry");
            path[count as usize].1 += 1;
            if ind >= obank[cur_op].num_input() {
                count -= 1;
                continue;
            }
            let Some(next_vn) = obank[cur_op].input(ind) else { continue };
            if !vbank[next_vn].is_written() {
                continue;
            }
            let Some(def_op) = vbank[next_vn].def() else { continue };
            if obank[def_op].code() == OpCode::CpuiMultiequal {
                if obank[def_op].parent() != Some(head) {
                    continue;
                }
                let Some(itvn) = obank[def_op].input(slot) else { continue };
                if !vbank[itvn].is_written() {
                    continue;
                }
                let Some(possible_iterate) = vbank[itvn].def() else { continue };
                if obank[possible_iterate].parent() == Some(tail) {
                    // Found proper head/tail configuration
                    if obank[possible_iterate].is_marker() {
                        continue; // No iteration in tail
                    }
                    if !obank.is_moveable(possible_iterate, last_op, vbank, spaces) {
                        continue; // Not the final statement
                    }
                    found = Some((def_op, possible_iterate));
                    break; // Found the loop variable
                }
            } else {
                if count == 3 {
                    continue;
                }
                if obank[def_op].is_call() || obank[def_op].is_marker() {
                    continue;
                }
                count += 1;
                path[count as usize] = (Some(def_op), 0);
            }
        }
        if let Some((loop_def, iterate)) = found {
            let d = self.while_do_data_mut(bl);
            d.loop_def = Some(loop_def);
            d.iterate_op = Some(iterate);
        }
    }

    /// Given a control-flow loop, try to find a putative initializer op for the loop variable
    /// (`BlockWhileDo::findInitializer`). The initializer must be read by the loop definition and
    /// sit in a block that flows only into the loop. If found, sets the initialize op and returns
    /// the last op (not including a branch) of the initializer block.
    fn find_initializer(&mut self, bl: BlockId, head: BlockId, slot: usize) -> Option<OpId> {
        if self.blocks[head].size_in() != 2 {
            return None;
        }
        let slot = 1 - slot;
        let loop_def = self.blocks.while_do_data(bl)?.loop_def?;
        let init_vn = self.ir.obank[loop_def].input(slot)?;
        if !self.ir.vbank[init_vn].is_written() {
            return None;
        }
        let res = self.ir.vbank[init_vn].def()?;
        if self.ir.obank[res].is_marker() {
            return None;
        }
        let initial_block = self.ir.obank[res].parent()?;
        if initial_block != self.blocks[head].in_block(slot) {
            return None; // Statement must terminate in block flowing to head
        }
        let mut last_op = self.blocks.last_op_of(initial_block)?;
        if self.blocks[initial_block].size_out() != 1 {
            return None; // Initializer block must flow only to for loop
        }
        if self.ir.obank[last_op].is_branch() {
            last_op = self.ir.obank.previous_op(last_op)?;
        }
        self.while_do_data_mut(bl).initialize_op = Some(res);
        Some(last_op)
    }

    /// Test that the statement read by the loop definition through `slot` is terminal and explicit
    /// (`BlockWhileDo::testTerminal`): the root output must be an explicit variable, and if the
    /// root is not the last op of its block an attempt is made to move it. Returns the root op if
    /// all that holds.
    fn test_terminal<E: StructureEdits>(&mut self, bl: BlockId, slot: usize, edits: &mut E) -> Option<OpId> {
        let loop_def = self.blocks.while_do_data(bl)?.loop_def?;
        let mut vn = self.ir.obank[loop_def].input(slot)?;
        if !self.ir.vbank[vn].is_written() {
            return None;
        }
        let final_op = self.ir.vbank[vn].def()?;
        let loop_block = self.ir.obank[loop_def].parent()?;
        let parent_block = self.blocks[loop_block].in_block(slot);
        let mut res_op = final_op;
        if self.ir.obank[final_op].code() == OpCode::CpuiCopy && self.ir.obank[final_op].not_printed() {
            vn = self.ir.obank[final_op].input(0)?;
            if !self.ir.vbank[vn].is_written() {
                return None;
            }
            res_op = self.ir.vbank[vn].def()?;
            if self.ir.obank[res_op].parent() != Some(parent_block) {
                return None;
            }
        }
        if !self.ir.vbank[vn].is_explicit() {
            return None;
        }
        if self.ir.obank[res_op].not_printed() {
            return None; // Statement MUST be printed
        }
        // finalOp MUST be the last op in the basic block (except for the branch)
        let final_block = self.ir.obank[final_op].parent()?;
        let mut last_op = self.blocks.last_op_of(final_block)?;
        if self.ir.obank[last_op].is_branch() {
            last_op = self.ir.obank.previous_op(last_op)?;
        }
        if !edits.move_respecting_cover(self, final_op, last_op) {
            return None;
        }
        Some(res_op)
    }

    /// Make sure the loop variable is involved as input in the iterator statement
    /// (`BlockWhileDo::testIterateForm`).
    fn test_iterate_form(&self, bl: BlockId) -> bool {
        let Some(d) = self.blocks.while_do_data(bl) else { return false };
        let (Some(loop_def), Some(iterate_op)) = (d.loop_def, d.iterate_op) else {
            return false;
        };
        let Some(target_vn) = self.ir.obank[loop_def].output() else { return false };
        let high = self.ir.vbank[target_vn].high();
        let mut path: Vec<(OpId, usize)> = vec![(iterate_op, 0)];
        while let Some(&(op, slot)) = path.last() {
            if self.ir.obank[op].num_input() <= slot {
                path.pop();
                continue;
            }
            let vn = self.ir.obank[op].input(slot);
            path.last_mut().expect("non-empty path").1 += 1;
            let Some(vn) = vn else { continue };
            let v = &self.ir.vbank[vn];
            if v.is_annotation() {
                continue;
            }
            if v.high().is_some() && v.high() == high {
                return true;
            }
            if v.is_explicit() {
                continue; // Truncate at explicit
            }
            if !v.is_written() {
                continue;
            }
            if let Some(def) = v.def() {
                path.push((def, 0));
            }
        }
        false
    }

    /// Final steps before printing the hierarchy below `bl` (`finalizePrinting`): a graph recurses;
    /// a while-do block checks and extracts its `for` loop statements; a switch orders its cases
    /// by label.
    ///
    /// Assumes [`final_transform`](Self::final_transform) has run and that all `HighVariable`
    /// merging has occurred.
    pub fn finalize_printing<E: StructureEdits>(&mut self, bl: BlockId, edits: &mut E) {
        for c in self.blocks.components(bl).to_vec() {
            self.finalize_printing(c, edits); // Recurse into all the substructures
        }
        match &self.blocks[bl].kind {
            BlockKind::WhileDo { .. } => self.while_do_finalize_printing(bl, edits),
            BlockKind::Switch { .. } => self.switch_finalize_printing(bl),
            _ => {}
        }
    }

    /// Do any final tests checking that the initialization and iteration statements of a while-do
    /// are good, and extract them from their basic blocks (`BlockWhileDo::finalizePrinting`).
    fn while_do_finalize_printing<E: StructureEdits>(&mut self, bl: BlockId, edits: &mut E) {
        let Some(iterate_op) = self.blocks.while_do_data(bl).and_then(|d| d.iterate_op) else {
            return; // For-loop printing not enabled
        };
        let Some(iter_block) = self.ir.obank[iterate_op].parent() else { return };
        let slot = self.blocks[iter_block].out_rev_index(0);
        let it = self.test_terminal(bl, slot, edits); // Make sure iterator statement is explicit
        self.while_do_data_mut(bl).iterate_op = it;
        if it.is_none() {
            return;
        }
        if !self.test_iterate_form(bl) {
            self.while_do_data_mut(bl).iterate_op = None;
            return;
        }
        if self.blocks.while_do_data(bl).and_then(|d| d.initialize_op).is_none() {
            // Last chance initializer
            if let Some(loop_block) =
                self.blocks.while_do_data(bl).and_then(|d| d.loop_def).and_then(|ld| self.ir.obank[ld].parent())
            {
                self.find_initializer(bl, loop_block, slot);
            }
        }
        if self.blocks.while_do_data(bl).and_then(|d| d.initialize_op).is_some() {
            let init = self.test_terminal(bl, 1 - slot, edits); // Make sure initializer statement is explicit
            self.while_do_data_mut(bl).initialize_op = init;
        }
        let d = *self.blocks.while_do_data(bl).expect("while-do data");
        if let Some(op) = d.iterate_op {
            self.ir.obank[op].set_flag(of::NONPRINTING);
        }
        if let Some(op) = d.initialize_op {
            self.ir.obank[op].set_flag(of::NONPRINTING);
        }
    }

    /// Order the cases of a switch by label (`BlockSwitch::finalizePrinting`): first the depth of
    /// each case in a fall-thru chain, then the label of each chain root (shared by the rest of the
    /// chain), then a stable sort by label and depth.
    fn switch_finalize_printing(&mut self, bl: BlockId) {
        let BlockKind::Switch { data, .. } = &mut self.blocks[bl].kind else { return };
        let jump = data.jump.clone();
        let cases = &mut data.caseblocks;
        // Construct the depth parameter, to sort fall-thru cases
        for i in 0..cases.len() {
            let mut j = cases[i].chain;
            while let Some(jj) = j {
                // Run through the fall-thru chain
                if cases[jj].depth != 0 {
                    break; // Break any possible loops (already visited this node)
                }
                cases[jj].depth = -1; // Mark non-roots of chains
                j = cases[jj].chain;
            }
        }
        for i in 0..cases.len() {
            let basic = cases[i].basicblock;
            let nlabels = jump.as_ref().map_or(0, |jt| jt.num_indices_by_block(basic));
            if let (Some(jt), true) = (jump.as_ref(), nlabels > 0) {
                if cases[i].depth == 0 {
                    // Only set label on chain roots
                    let ind = jt.index_by_block(basic, 0).expect("a block with labels has an index");
                    let label = jt.label_by_index(ind);
                    cases[i].label = label;
                    let mut j = cases[i].chain;
                    let mut depthcount = 1;
                    while let Some(jj) = j {
                        if cases[jj].depth > 0 {
                            break; // Has this node had its depth set. Break any possible loops.
                        }
                        cases[jj].depth = depthcount;
                        depthcount += 1;
                        cases[jj].label = label;
                        j = cases[jj].chain;
                    }
                }
            } else {
                cases[i].label = 0; // Should never happen
            }
        }
        // Do actual sort of the cases based on label
        cases.sort_by(CaseOrder::compare);
    }
}
