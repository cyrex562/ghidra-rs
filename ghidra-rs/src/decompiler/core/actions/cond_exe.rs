//! `ConditionalExecution` and `ActionConditionalExe` (`condexe.cc`, task D21): simplify a series
//! of conditionally executed statements that branch on the same condition.
//!
//! The transformation looks like
//! ```text
//!    if (a) {           if (a) {
//!       BODY1
//!    }          ==>       BODY1
//!    if (a) {             BODY2
//!       BODY2
//!    }                  }
//! ```
//! Other similar configurations where two `CBRANCH`s are based on the same condition are
//! handled. The block where two flows come together but need not, as the evaluation of the
//! boolean is redundant, is the *iblock*. The original evaluation of the boolean occurs in the
//! *initblock*; two paths lead from there to the iblock (*prea* and *preb*), and two paths lead
//! out (*posta*, *postb*). If the `CBRANCH` of the iblock is redundant the iblock is removed,
//! linking prea to posta and preb to postb (or crossed, if the booleans are complements).
//! Modifications of data-flow the iblock made are preserved: reads of its `MULTIEQUAL`s are
//! attributed to the path they came through, and `MULTIEQUAL`s are pushed into join blocks when
//! the reads cannot be attributed.

use std::collections::BTreeMap;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, BooleanExpressionMatch, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Conditional execution: op with a missing input"))
}

fn outp(d: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Conditional execution: op with no output"))
}

fn code(d: &Funcdata, op: OpId) -> OpCode {
    d.graph.ir.obank[op].code()
}

fn parent(d: &Funcdata, op: OpId) -> CoreResult<BlockId> {
    d.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Conditional execution: op is not in a block"))
}

/// A class for simplifying a series of conditionally executed statements
/// (`ConditionalExecution`).
pub struct ConditionalExecution {
    /// `CBRANCH` in the iblock.
    cbranch: Option<OpId>,
    /// The initial block computing the boolean value.
    initblock: Option<BlockId>,
    /// The block where flow is (unnecessarily) coming together.
    iblock: Option<BlockId>,
    /// `iblock.getIn(prea_inslot)` is the *pre a* path.
    prea_inslot: usize,
    /// Does the `true` branch (in terms of the iblock) go to path pre a?
    init2a_true: bool,
    /// Does the `true` branch go to path post a?
    iblock2posta_true: bool,
    /// The init or pre slot to use for data-flow through post.
    camethruposta_slot: usize,
    /// The out edge from the iblock to posta.
    posta_outslot: usize,
    /// The first block in the posta path.
    posta_block: Option<BlockId>,
    /// The first block in the postb path.
    postb_block: Option<BlockId>,
    /// Map from block index to replacement varnode for the current varnode.
    replacement: BTreeMap<i32, VarnodeId>,
    /// Outputs of ops that have been pulled back from the iblock for the current varnode.
    pullback: Vec<Option<VarnodeId>>,
    /// Is the address space (by index) heritaged, with at least one pass performed?
    heritageyes: Vec<bool>,
}

impl ConditionalExecution {
    /// Set up for testing `ConditionalExecution` on multiple iblocks: cache an array depending on
    /// the particular heritage pass (`buildHeritageArray`).
    ///
    /// # Errors
    /// The heritage state of a space cannot be read.
    pub fn new(d: &Funcdata, env: &FuncEnvMut<'_, '_>) -> CoreResult<ConditionalExecution> {
        let spaces = env.arch.spaces();
        let mut heritageyes = vec![false; spaces.num_spaces()];
        for i in 0..spaces.num_spaces() {
            let id = SpaceId(i as _);
            let Some(spc) = spaces.get_space(id) else { continue };
            if !spc.is_heritaged() {
                continue;
            }
            if d.num_heritage_passes(id)? > 0 {
                heritageyes[spc.index().index()] = true; // At least one pass has been performed on the space
            }
        }
        Ok(ConditionalExecution {
            cbranch: None,
            initblock: None,
            iblock: None,
            prea_inslot: 0,
            init2a_true: false,
            iblock2posta_true: false,
            camethruposta_slot: 0,
            posta_outslot: 0,
            posta_block: None,
            postb_block: None,
            replacement: BTreeMap::new(),
            pullback: Vec::new(),
            heritageyes,
        })
    }

    fn iblock(&self) -> CoreResult<BlockId> {
        self.iblock.ok_or_else(|| CoreError::low("Conditional execution: no iblock"))
    }

    /// Test the most basic requirements on the iblock (`testIBlock`): two in edges, two out edges
    /// and a final `CBRANCH`.
    fn test_iblock(&mut self, d: &Funcdata, iblock: BlockId) -> bool {
        let b = &d.graph.blocks[iblock];
        if b.size_in() != 2 || b.size_out() != 2 {
            return false;
        }
        let Some(cb) = d.graph.blocks.last_op_of(iblock) else { return false };
        self.cbranch = Some(cb);
        code(d, cb) == OpCode::CpuiCbranch
    }

    /// Is the configuration between the initblock and the iblock correct (`findInitPre`)?
    fn find_init_pre(&mut self, d: &Funcdata, iblock: BlockId) -> bool {
        let blocks = &d.graph.blocks;
        let mut tmp = blocks[iblock].in_block(self.prea_inslot);
        let mut last = iblock;
        while blocks[tmp].size_out() == 1 && blocks[tmp].size_in() == 1 {
            last = tmp;
            tmp = blocks[tmp].in_block(0);
        }
        if blocks[tmp].size_out() != 2 {
            return false;
        }
        let initblock = tmp;
        self.initblock = Some(initblock);
        let mut tmp = blocks[iblock].in_block(1 - self.prea_inslot);
        while blocks[tmp].size_out() == 1 && blocks[tmp].size_in() == 1 {
            tmp = blocks[tmp].in_block(0);
        }
        if tmp != initblock {
            return false;
        }
        if initblock == iblock {
            return false;
        }
        self.init2a_true = blocks[initblock].true_out() == last;
        true
    }

    /// The conditions must always have the same value or always have complementary values
    /// (`verifySameCondition`).
    fn verify_same_condition(&mut self, d: &Funcdata) -> bool {
        let (Some(initblock), Some(cbranch)) = (self.initblock, self.cbranch) else { return false };
        let Some(init_cbranch) = d.graph.blocks.last_op_of(initblock) else { return false };
        if code(d, init_cbranch) != OpCode::CpuiCbranch {
            return false;
        }
        let mut tester = BooleanExpressionMatch::new();
        if !tester.verify_condition(cbranch, init_cbranch, &d.graph.ir.vbank, &d.graph.ir.obank) {
            return false;
        }
        if tester.flip() {
            self.init2a_true = !self.init2a_true;
        }
        true
    }

    /// The varnode is defined by a `MULTIEQUAL` in the iblock, which must be removed. Test if this
    /// is possible given a specific op that reads the varnode (`testMultiRead`).
    fn test_multi_read(&self, d: &Funcdata, vn: VarnodeId, op: OpId) -> CoreResult<bool> {
        if Some(parent(d, op)?) == self.iblock {
            let opc = code(d, op);
            // The copy-like are tested separately: if the COPY's output reads can be altered,
            // then -vn- can be altered
            return Ok(opc == OpCode::CpuiCopy || opc == OpCode::CpuiSubpiece);
        }
        if code(d, op) == OpCode::CpuiReturn && (d.graph.ir.obank[op].num_input() < 2 || inp(d, op, 1)? != vn) {
            return Ok(false); // Only test for flow thru to return value
        }
        Ok(true)
    }

    /// The varnode is defined by an operation in the iblock which must be removed. Test if this is
    /// possible given a specific op that reads the varnode (`testOpRead`).
    fn test_op_read(&self, d: &Funcdata, vn: VarnodeId, op: OpId) -> CoreResult<bool> {
        if Some(parent(d, op)?) == self.iblock {
            return Ok(true);
        }
        let Some(write_op) = d.graph.ir.vbank[vn].def() else { return Ok(false) };
        let opc = code(d, write_op);
        if matches!(opc, OpCode::CpuiCopy | OpCode::CpuiSubpiece | OpCode::CpuiIntAdd | OpCode::CpuiPtrsub) {
            if opc == OpCode::CpuiIntAdd || opc == OpCode::CpuiPtrsub {
                if !d.graph.ir.vbank[inp(d, write_op, 1)?].is_constant() {
                    return Ok(false);
                }
            }
            let invn = inp(d, write_op, 0)?;
            let v = &d.graph.ir.vbank[invn];
            if v.is_written() {
                if let Some(upop) = v.def() {
                    if Some(parent(d, upop)?) == self.iblock && code(d, upop) != OpCode::CpuiMultiequal {
                        return Ok(false);
                    }
                }
            } else if v.is_free() {
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Find a previously constructed pull-back for the branch of the iblock (`findPullback`).
    fn find_pullback(&mut self, inbranch: usize) -> Option<VarnodeId> {
        while self.pullback.len() <= inbranch {
            self.pullback.push(None);
        }
        self.pullback[inbranch]
    }

    /// Create a duplicate op outside the iblock (`pullbackOp`). The first input of the op can be
    /// defined by a `MULTIEQUAL` in the iblock, in which case the duplicate's input is selected
    /// from the `MULTIEQUAL` input. Any other inputs must be constants. Returns the output of the
    /// new op.
    fn pullback_op(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, inbranch: usize) -> CoreResult<VarnodeId> {
        if let Some(v) = self.find_pullback(inbranch) {
            return Ok(v); // Look for pullback constructed for a previous read
        }
        let iblock = self.iblock()?;
        let mut invn = inp(d, op, 0)?;
        let bl: BlockId;
        let mut from_dom = true;
        if d.graph.ir.vbank[invn].is_written() {
            let def_op = d.graph.ir.vbank[invn].def().ok_or_else(|| CoreError::low("Written varnode without a def"))?;
            if parent(d, def_op)? == iblock {
                from_dom = false;
                invn = inp(d, def_op, inbranch)?; // def_op must by MULTIEQUAL
            }
        }
        if from_dom {
            bl = d.graph.blocks[iblock].immed_dom().ok_or_else(|| CoreError::low("Conditional execution: no dominator"))?;
        } else {
            bl = d.graph.blocks[iblock].in_block(inbranch);
        }
        let num = d.graph.ir.obank[op].num_input();
        let at = d.graph.ir.obank[op].addr();
        let new_op = d.new_op(num, at);
        let orig_out = outp(d, op)?;
        let (size, addr) = {
            let v = &d.graph.ir.vbank[orig_out];
            (v.size(), v.addr())
        };
        let out_vn = d.new_varnode_out(env, size, &addr, new_op)?;
        d.op_set_opcode(new_op, code(d, op));
        d.op_set_input(env, new_op, invn, 0)?;
        for i in 1..num {
            let v = inp(d, op, i)?;
            d.op_set_input(env, new_op, v, i)?;
        }
        d.op_insert_end(new_op, bl)?;
        self.pullback[inbranch] = Some(out_vn); // Cache pullback in case there are other reads
        Ok(out_vn)
    }

    /// Create a `MULTIEQUAL` in the given block that will hold data-flow from the given op
    /// (`getNewMulti`). Returns its output varnode.
    fn get_new_multi(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, bl: BlockId) -> CoreResult<VarnodeId> {
        let size_in = d.graph.blocks[bl].size_in();
        let start = d.graph.blocks.get_start(bl);
        let new_op = d.new_op(size_in, start);
        let outvn = outp(d, op)?;
        let size = d.graph.ir.vbank[outvn].size();
        // Using the original outvn address may cause merge conflicts
        let new_out = d.new_unique_out(env, size, new_op)?;
        d.op_set_opcode(new_op, OpCode::CpuiMultiequal);
        // We create NEW references to outvn, these refs will get put at the end of the dependency
        // list and will get handled in due course
        for i in 0..size_in {
            d.op_set_input(env, new_op, outvn, i)?;
        }
        d.op_insert_begin(new_op, bl)?;
        Ok(new_out)
    }

    /// Given an op in the iblock and the basic block of another op that reads the output
    /// varnode, calculate the replacement varnode for the read (`resolveRead`).
    fn resolve_read(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, bl: BlockId) -> CoreResult<VarnodeId> {
        if d.graph.blocks[bl].size_in() == 1 {
            // Since dominator is iblock, In(0) must be iblock. Figure what side of the iblock we
            // came through
            let slot = if d.graph.blocks[bl].in_rev_index(0) == self.posta_outslot {
                self.camethruposta_slot
            } else {
                1 - self.camethruposta_slot
            };
            self.resolve_iblock_read(d, env, op, slot)
        } else {
            self.get_new_multi(d, env, op, bl)
        }
    }

    /// Replacement varnode for a read of the output of `op` in the iblock, whose direction is
    /// known (`resolveIblockRead`).
    fn resolve_iblock_read(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, mut op: OpId, inbranch: usize) -> CoreResult<VarnodeId> {
        let iblock = self.iblock()?;
        if code(d, op) == OpCode::CpuiCopy {
            let vn = inp(d, op, 0)?;
            let Some(def_op) = d.graph.ir.vbank[vn].def().filter(|_| d.graph.ir.vbank[vn].is_written()) else {
                return Ok(vn);
            };
            if code(d, def_op) == OpCode::CpuiMultiequal && parent(d, def_op)? == iblock {
                op = def_op;
            } else {
                return Ok(vn); // We know def_op is not in the iblock
            }
        }
        match code(d, op) {
            OpCode::CpuiMultiequal => inp(d, op, inbranch),
            OpCode::CpuiSubpiece | OpCode::CpuiIntAdd | OpCode::CpuiPtrsub => self.pullback_op(d, env, op, inbranch),
            _ => Err(CoreError::low("Conditional execution: Illegal op in iblock")),
        }
    }

    /// The replacement varnode for the output of a `MULTIEQUAL` in the iblock, given the op
    /// reading it (`getMultiequalRead`).
    fn get_multiequal_read(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, readop: OpId, slot: usize) -> CoreResult<VarnodeId> {
        let bl = parent(d, readop)?;
        let inbl = d.graph.blocks[bl].in_block(slot);
        if Some(inbl) != self.iblock {
            return self.get_replacement_read(d, env, op, inbl);
        }
        let s = if d.graph.blocks[bl].in_rev_index(slot) == self.posta_outslot {
            self.camethruposta_slot
        } else {
            1 - self.camethruposta_slot
        };
        self.resolve_iblock_read(d, env, op, s)
    }

    /// Find a replacement varnode for the output of the given op that is read in the given block
    /// (`getReplacementRead`). The replacement must be valid for everything below (dominated by)
    /// the block. If we can't find one, create one (as a `MULTIEQUAL`) in the given block
    /// (creating recursion through input blocks). Any new varnode is cached in `replacement`.
    fn get_replacement_read(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, bl: BlockId) -> CoreResult<VarnodeId> {
        let iblock = self.iblock()?;
        let bl_index = d.graph.blocks[bl].index();
        if let Some(&v) = self.replacement.get(&bl_index) {
            return Ok(v);
        }
        let mut curbl = bl;
        // Flow must eventually come through the iblock
        while d.graph.blocks[curbl].immed_dom() != Some(iblock) {
            curbl = d.graph.blocks[curbl]
                .immed_dom()
                .ok_or_else(|| CoreError::low("Conditional execution: Could not find dominator"))?; // Get immediate dominator
        }
        let cur_index = d.graph.blocks[curbl].index();
        if let Some(&v) = self.replacement.get(&cur_index) {
            self.replacement.insert(bl_index, v);
            return Ok(v);
        }
        let res = self.resolve_read(d, env, op, curbl)?;
        self.replacement.insert(cur_index, res);
        if curbl != bl {
            self.replacement.insert(bl_index, res);
        }
        Ok(res)
    }

    /// The data-flow for the given op is reproduced in the new control-flow configuration
    /// (`doReplacement`). After completion of this method, the op can be removed.
    fn do_replacement(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
        let iblock = self.iblock()?;
        self.replacement.clear();
        self.pullback.clear();
        let vn = outp(d, op)?;
        while let Some(&readop) = d.graph.ir.vbank[vn].descend().first() {
            let mut readop = readop;
            let mut slot = d.graph.ir.obank[readop]
                .get_slot(vn)
                .ok_or_else(|| CoreError::low("Conditional execution: read without a slot"))?;
            let bl = parent(d, readop)?;
            if bl == iblock {
                d.op_unset_input(&env.view(), readop, slot);
                continue; // The last descendant is now gone
            }
            let rvn;
            if code(d, readop) == OpCode::CpuiMultiequal {
                rvn = self.get_multiequal_read(d, env, op, readop, slot)?;
            } else if code(d, readop) == OpCode::CpuiReturn && slot > 0 {
                // Cannot replace input of RETURN directly, create COPY to hold input
                let at = d.graph.ir.obank[readop].addr();
                let newcopyop = d.new_op(1, at);
                d.op_set_opcode(newcopyop, OpCode::CpuiCopy);
                let (size, addr) = {
                    let v = &d.graph.ir.vbank[vn];
                    (v.size(), v.addr())
                };
                let outvn = d.new_varnode_out(env, size, &addr, newcopyop)?; // Preserve the varnode's storage address
                d.op_set_input(env, readop, outvn, slot)?;
                d.op_insert_before(newcopyop, readop)?;
                readop = newcopyop;
                slot = 0;
                rvn = self.get_replacement_read(d, env, op, bl)?; // COPY gets the replacement read
            } else {
                rvn = self.get_replacement_read(d, env, op, bl)?;
            }
            d.op_set_input(env, readop, rvn, slot)?;
        }
        Ok(())
    }

    /// Test if the given op in the iblock is removable (`testRemovability`).
    fn test_removability(&self, d: &Funcdata, op: OpId) -> CoreResult<bool> {
        if code(d, op) == OpCode::CpuiMultiequal {
            let vn = outp(d, op)?;
            for &readop in d.graph.ir.vbank[vn].descend() {
                if !self.test_multi_read(d, vn, readop)? {
                    return Ok(false);
                }
            }
        } else {
            let o = &d.graph.ir.obank[op];
            if o.is_flow_break() || o.is_call() {
                return Ok(false);
            }
            if matches!(o.code(), OpCode::CpuiLoad | OpCode::CpuiStore | OpCode::CpuiIndirect) {
                return Ok(false);
            }
            let Some(vn) = o.output() else { return Ok(false) };
            let v = &d.graph.ir.vbank[vn];
            if v.is_addr_tied() {
                return Ok(false);
            }
            let mut hasnodescend = true;
            for &readop in v.descend() {
                if !self.test_op_read(d, vn, readop)? {
                    return Ok(false);
                }
                hasnodescend = false;
            }
            // Check if heritage is performed for this varnode's space
            if hasnodescend && !self.heritageyes[v.space().index()] {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The iblock has been fixed. Test all control-flow conditions, and test removability of all
    /// ops in the iblock (`verify`). Returns `true` if the configuration can be modified.
    fn verify(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.prea_inslot = 0;
        self.posta_outslot = 0;
        let iblock = self.iblock()?;
        if !self.test_iblock(d, iblock) {
            return Ok(false);
        }
        if !self.find_init_pre(d, iblock) {
            return Ok(false);
        }
        if !self.verify_same_condition(d) {
            return Ok(false);
        }
        // Cache some useful values
        self.iblock2posta_true = self.posta_outslot == 1;
        self.camethruposta_slot = if self.init2a_true == self.iblock2posta_true { self.prea_inslot } else { 1 - self.prea_inslot };
        self.posta_block = Some(d.graph.blocks[iblock].out_block(self.posta_outslot));
        self.postb_block = Some(d.graph.blocks[iblock].out_block(1 - self.posta_outslot));

        let ops: Vec<OpId> = d.graph.blocks.iter_ops(iblock, &d.graph.ir.obank).collect();
        // Skip the branch, then walk the rest backwards
        for &op in ops.iter().rev().skip(1) {
            if !self.test_removability(d, op)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Test for a modifiable configuration around the given block (`trial`): `true` if the block
    /// works as an iblock and can be modified.
    ///
    /// # Errors
    /// The function is malformed.
    pub fn trial(&mut self, d: &Funcdata, ib: BlockId) -> CoreResult<bool> {
        self.iblock = Some(ib);
        self.verify(d)
    }

    /// Eliminate the unnecessary path join at the iblock (`execute`). The last call to
    /// [`trial`](Self::trial) must have returned `true`.
    ///
    /// # Errors
    /// The configuration is not the one the trial verified.
    pub fn execute(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let iblock = self.iblock()?;
        let ops: Vec<OpId> = d.graph.blocks.iter_ops(iblock, &d.graph.ir.obank).collect();
        for &op in ops.iter().rev() {
            // Remove ops in reverse order
            if !d.graph.ir.obank[op].is_branch() {
                self.do_replacement(d, env, op)?; // Remove all read refs of op
            }
            d.op_destroy(&env.view(), op)?; // Then destroy op
        }
        d.remove_from_flow_split(iblock, self.posta_outslot != self.camethruposta_slot)
    }
}

/// Search for and remove various forms of redundant `CBRANCH` operations
/// (`ActionConditionalExe`).
pub struct ActionConditionalExe;

impl ActionLeaf for ActionConditionalExe {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        if data.has_unreachable_blocks() {
            // Conditional execution elimination logic may not work with unreachable blocks
            return Ok(0);
        }
        let mut condexe = ConditionalExecution::new(data, env)?;
        let g = data.basic_blocks();
        let mut numhits = 0;
        loop {
            let mut changethisround = false;
            let mut i = 0;
            while i < data.graph.blocks.graph_size(g) {
                let bb = data.graph.blocks.graph_block(g, i);
                i += 1;
                if condexe.trial(data, bb)? {
                    condexe.execute(data, env)?; // Adjust dataflow
                    numhits += 1;
                    changethisround = true;
                }
            }
            if !changethisround {
                break;
            }
        }
        Ok(numhits) // Number of changes
    }
}
