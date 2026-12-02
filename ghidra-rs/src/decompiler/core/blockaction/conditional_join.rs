//! `ConditionalJoin` (`blockaction.cc`): merge two conditional blocks that test the same
//! condition and share their two exits into one block with a single `CBRANCH`.

use std::collections::BTreeMap;

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality_level, BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

/// A pair of varnodes that have been split (and should be merged), and the merged varnode once
/// it exists. The key of the map is the lexicographic order of the creation indices of the pair
/// (`MergePair::operator<`).
#[derive(Clone, Copy, Debug)]
struct MergeNeed {
    side1: VarnodeId,
    side2: VarnodeId,
    merged: Option<VarnodeId>,
}

/// The state of a test for, and the execution of, the join of two conditional blocks.
#[derive(Debug, Default)]
pub struct ConditionalJoin {
    block1: Option<BlockId>,
    block2: Option<BlockId>,
    exita: Option<BlockId>,
    exitb: Option<BlockId>,
    a_in1: usize,
    a_in2: usize,
    b_in1: usize,
    b_in2: usize,
    cbranch1: Option<OpId>,
    cbranch2: Option<OpId>,
    joinblock: Option<BlockId>,
    mergeneed: BTreeMap<(u32, u32), MergeNeed>,
}

fn need<T>(v: Option<T>, what: &str) -> CoreResult<T> {
    v.ok_or_else(|| CoreError::low(format!("ConditionalJoin used without {what}")))
}

impl ConditionalJoin {
    /// A join with nothing to do yet.
    pub fn new() -> Self {
        Self::default()
    }

    fn note(&mut self, data: &Funcdata, vn1: VarnodeId, vn2: VarnodeId) {
        let vbank = &data.graph.ir.vbank;
        let key = (vbank[vn1].create_index(), vbank[vn2].create_index());
        self.mergeneed.insert(key, MergeNeed { side1: vn1, side2: vn2, merged: None });
    }

    fn lookup(&self, data: &Funcdata, vn1: VarnodeId, vn2: VarnodeId) -> CoreResult<VarnodeId> {
        let vbank = &data.graph.ir.vbank;
        let key = (vbank[vn1].create_index(), vbank[vn2].create_index());
        self.mergeneed
            .get(&key)
            .and_then(|m| m.merged)
            .ok_or_else(|| CoreError::low("Missing merged varnode in conditional join"))
    }

    /// Given two conditional blocks, determine if the corresponding conditional expressions are
    /// equivalent, up to varnodes that need to be merged (`findDups`).
    fn find_dups(&mut self, data: &Funcdata) -> CoreResult<bool> {
        let (block1, block2) = (need(self.block1, "block1")?, need(self.block2, "block2")?);
        let Some(cbranch1) = data.graph.blocks.last_op_of(block1) else { return Ok(false) };
        self.cbranch1 = Some(cbranch1);
        let obank = &data.graph.ir.obank;
        if obank[cbranch1].code() != OpCode::CpuiCbranch {
            return Ok(false);
        }
        let Some(cbranch2) = data.graph.blocks.last_op_of(block2) else { return Ok(false) };
        self.cbranch2 = Some(cbranch2);
        if obank[cbranch2].code() != OpCode::CpuiCbranch {
            return Ok(false);
        }
        if obank[cbranch1].is_boolean_flip() || obank[cbranch2].is_boolean_flip() {
            return Ok(false); // flip hasn't propagated through yet
        }
        let vn1 = need(obank[cbranch1].input(1), "a condition")?;
        let vn2 = need(obank[cbranch2].input(1), "a condition")?;
        if vn1 == vn2 {
            return Ok(true);
        }
        // Parallel RulePushMulti, so we know it will apply if we do the join
        let vbank = &data.graph.ir.vbank;
        if !vbank[vn1].is_written() || !vbank[vn2].is_written() {
            return Ok(false);
        }
        if vbank[vn1].is_spacebase() || vbank[vn2].is_spacebase() {
            return Ok(false);
        }
        let res = functional_equality_level(vn1, vn2, vbank, obank);
        if res.level < 0 || res.level > 1 {
            return Ok(false);
        }
        let op1 = need(vbank[vn1].def(), "a definition")?;
        if matches!(obank[op1].code(), OpCode::CpuiSubpiece | OpCode::CpuiCopy) {
            return Ok(false);
        }
        self.note(data, vn1, vn2);
        Ok(true)
    }

    /// Look for additional varnode pairs in an exit block that need to be merged: varnodes merged
    /// in the exit block flowing from `block1` and `block2` must be merged in the new block
    /// (`checkExitBlock`).
    fn check_exit_block(&mut self, data: &Funcdata, exit: BlockId, in1: usize, in2: usize) {
        let ops: Vec<OpId> = data.graph.blocks.iter_ops(exit, &data.graph.ir.obank).collect();
        for op in ops {
            let o = &data.graph.ir.obank[op];
            if o.code() == OpCode::CpuiMultiequal {
                // Anything merging from our two root blocks -block1- and -block2-
                if let (Some(vn1), Some(vn2)) = (o.input(in1), o.input(in2)) {
                    if vn1 != vn2 {
                        self.note(data, vn1, vn2);
                    }
                }
            } else if o.code() != OpCode::CpuiCopy {
                break;
            }
        }
    }

    /// For any `MULTIEQUAL` in `exit`, given two input slots, remove one varnode and substitute
    /// the other with the corresponding merged varnode (`cutDownMultiequals`).
    fn cut_down_multiequals(
        &self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        exit: BlockId,
        in1: usize,
        in2: usize,
    ) -> CoreResult<()> {
        let (lo, hi) = if in1 > in2 { (in2, in1) } else { (in1, in2) };
        let ops: Vec<OpId> = data.graph.blocks.iter_ops(exit, &data.graph.ir.obank).collect();
        for op in ops {
            let code = data.graph.ir.obank[op].code();
            if code == OpCode::CpuiMultiequal {
                let (vn1, vn2) = {
                    let o = &data.graph.ir.obank[op];
                    (need(o.input(in1), "an input")?, need(o.input(in2), "an input")?)
                };
                if vn1 == vn2 {
                    data.op_remove_input(&env.view(), op, hi);
                } else {
                    let subvn = self.lookup(data, vn1, vn2)?;
                    data.op_remove_input(&env.view(), op, hi);
                    data.op_set_input(env, op, subvn, lo)?;
                }
                if data.graph.ir.obank[op].num_input() == 1 {
                    data.op_uninsert(op)?;
                    data.op_set_opcode(op, OpCode::CpuiCopy);
                    data.op_insert_begin(op, exit)?;
                }
            } else if code != OpCode::CpuiCopy {
                break;
            }
        }
        Ok(())
    }

    /// Create a new varnode and its defining `MULTIEQUAL` for each pair in the map
    /// (`setupMultiequals`).
    fn setup_multiequals(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let cbranch1 = need(self.cbranch1, "cbranch1")?;
        let joinblock = need(self.joinblock, "the joined block")?;
        let keys: Vec<(u32, u32)> = self.mergeneed.keys().copied().collect();
        for key in keys {
            let m = self.mergeneed[&key];
            if m.merged.is_some() {
                continue;
            }
            let addr = data.graph.ir.obank[cbranch1].addr();
            let multi = data.new_op(2, addr);
            data.op_set_opcode(multi, OpCode::CpuiMultiequal);
            let size = data.graph.ir.vbank[m.side1].size();
            let outvn = data.new_unique_out(env, size, multi)?;
            data.op_set_input(env, multi, m.side1, 0)?;
            data.op_set_input(env, multi, m.side2, 1)?;
            if let Some(slot) = self.mergeneed.get_mut(&key) {
                slot.merged = Some(outvn);
            }
            data.op_insert_end(multi, joinblock)?;
        }
        Ok(())
    }

    /// Move one of the duplicated `CBRANCH`s into the new block and remove the other
    /// (`moveCbranch`).
    fn move_cbranch(&self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let cbranch1 = need(self.cbranch1, "cbranch1")?;
        let cbranch2 = need(self.cbranch2, "cbranch2")?;
        let joinblock = need(self.joinblock, "the joined block")?;
        let vn1 = need(data.graph.ir.obank[cbranch1].input(1), "a condition")?;
        let vn2 = need(data.graph.ir.obank[cbranch2].input(1), "a condition")?;
        data.op_uninsert(cbranch1)?;
        data.op_insert_end(cbranch1, joinblock)?;
        let vn = if vn1 != vn2 { self.lookup(data, vn1, vn2)? } else { vn1 };
        data.op_set_input(env, cbranch1, vn, 1)?;
        data.op_destroy(&env.view(), cbranch2)
    }

    /// Given a pair of conditional blocks, make sure that they match the split conditions
    /// necessary for merging and set up to do the merge (`match`). If the conditions are not met,
    /// this cleans up so that additional calls can be made.
    ///
    /// # Errors
    /// A block of the pair is not as a conditional block must be.
    pub fn matches(
        &mut self,
        data: &Funcdata,
        b1: BlockId,
        b2: BlockId,
    ) -> CoreResult<bool> {
        self.block1 = Some(b1);
        self.block2 = Some(b2);
        // Check for the ConditionalJoin block pattern
        if b2 == b1 {
            return Ok(false);
        }
        let blocks = &data.graph.blocks;
        if blocks[b1].size_out() != 2 || blocks[b2].size_out() != 2 {
            return Ok(false);
        }
        let exita = blocks[b1].out_block(0);
        let exitb = blocks[b1].out_block(1);
        if exita == exitb {
            return Ok(false);
        }
        if blocks[b2].out_block(0) != exita {
            return Ok(false); // False exits must match
        }
        if blocks[b2].out_block(1) != exitb {
            return Ok(false); // True exits must match
        }
        self.exita = Some(exita);
        self.exitb = Some(exitb);
        self.a_in2 = blocks[b2].out_rev_index(0);
        self.b_in2 = blocks[b2].out_rev_index(1);
        self.a_in1 = blocks[b1].out_rev_index(0);
        self.b_in1 = blocks[b1].out_rev_index(1);

        if !self.find_dups(data)? {
            self.clear();
            return Ok(false);
        }
        let (a1, a2, b1i, b2i) = (self.a_in1, self.a_in2, self.b_in1, self.b_in2);
        self.check_exit_block(data, exita, a1, a2);
        self.check_exit_block(data, exitb, b1i, b2i);
        Ok(true)
    }

    /// All the conditions have been met: go ahead and do the join (`execute`).
    ///
    /// # Errors
    /// The blocks or ops are not as [`matches`](Self::matches) found them.
    pub fn execute(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let (block1, block2) = (need(self.block1, "block1")?, need(self.block2, "block2")?);
        let (exita, exitb) = (need(self.exita, "exita")?, need(self.exitb, "exitb")?);
        let cbranch1 = need(self.cbranch1, "cbranch1")?;
        let addr = data.graph.ir.obank[cbranch1].addr();
        let joinblock = data.node_join_create_block(
            block1,
            block2,
            exita,
            exitb,
            self.a_in1 > self.a_in2,
            self.b_in1 > self.b_in2,
            addr,
        )?;
        self.joinblock = Some(joinblock);
        self.setup_multiequals(data, env)?;
        self.move_cbranch(data, env)?;
        self.cut_down_multiequals(data, env, exita, self.a_in1, self.a_in2)?;
        self.cut_down_multiequals(data, env, exitb, self.b_in1, self.b_in2)
    }

    /// Clear out the data of the previous join (`clear`).
    pub fn clear(&mut self) {
        self.mergeneed.clear();
    }
}
