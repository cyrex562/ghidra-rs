//! The basic switch model (`JumpBasic` of `jumptable.hh/.cc`).
//!
//! This is the most common model:
//!   - a straight-line calculation from the switch variable to the `BRANCHIND`,
//!   - the switch variable is bounded by one or more *guards* that branch around the `BRANCHIND`,
//!   - the unnormalized switch variable is recovered from the normalized variable through some
//!     basic transforms.

use std::collections::HashSet;

use crate::decompiler::core::address::{signbit_negative, uintb_negate, Address};
use crate::decompiler::core::emulate::{EmulateFunction, LoadTable, PcodeOpEnv};
use crate::decompiler::core::emulate::MemoryBank;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockArena, BlockId, IrGraph, OpId, PcodeOpNode, VarnodeId};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::op_behavior::EvaluationError;
use crate::decompiler::core::range::CircleRange;
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::error::{JumpError, JumpResult};
use super::guard::{input_of, output_of, GuardRecord};
use super::model::JumpModel;
use super::path_meld::PathMeld;
use super::table::JumpTable;
use super::values::{JumpValues, JumpValuesRange, NO_LABEL};

/// How `backup2Switch` fails: an `EvaluationError` (the value cannot be reversed, which callers
/// answer with *no label*) or any other `LowlevelError`.
#[derive(Debug)]
pub(super) enum BackupError {
    Evaluation,
    Low(JumpError),
}

impl From<JumpError> for BackupError {
    fn from(e: JumpError) -> Self {
        BackupError::Low(e)
    }
}

impl From<CoreError> for BackupError {
    fn from(e: CoreError) -> Self {
        BackupError::Low(e.into())
    }
}

/// Read the `size` byte value at `(spc, offset)` of the load image (`MemoryImage::getValue`):
/// bytes the image does not hold read as zero, in the endianness of the space.
pub(super) fn image_value(env: &FuncEnv<'_, '_>, spc: SpaceId, offset: u64, size: i32) -> JumpResult<u64> {
    let loader: &dyn LoadImage = env.arch.loader();
    let space: &AddrSpace = env.arch.spaces().space(spc);
    let bank = MemoryBank::image(space, 8, 4096, loader)?;
    Ok(bank.get_value(offset, size as u32)?)
}

/// An emulator over the ops of `fd` (`EmulateFunction(fd)`), handed to `f` together with the
/// space manager.
pub(super) fn with_emulator<R>(
    fd: &Funcdata,
    env: &FuncEnv<'_, '_>,
    f: impl FnOnce(&mut EmulateFunction<'_>) -> R,
) -> R {
    let seg = env.arch.segment_executor();
    let pe = PcodeOpEnv {
        graph: &fd.graph,
        mgr: env.arch.spaces(),
        loader: env.arch.loader(),
        behaviors: env.arch.behaviors(),
        segment_ops: Some(&seg),
    };
    let mut emul = EmulateFunction::new(pe);
    f(&mut emul)
}

/// The basic switch model (`JumpBasic`).
#[derive(Clone, Debug, Default)]
pub struct JumpBasic {
    /// Range of values for the (normalized) switch variable.
    pub(super) jrange: Option<JumpValues>,
    /// Set of ops and varnodes producing the final target addresses.
    pub(super) path_meld: PathMeld,
    /// Any guards associated with the model.
    pub(super) selectguards: Vec<GuardRecord>,
    /// Position of the normalized switch varnode within the path meld.
    pub(super) varnode_index: usize,
    /// Normalized switch varnode.
    pub(super) normalvn: Option<VarnodeId>,
    /// Unnormalized switch varnode.
    pub(super) switchvn: Option<VarnodeId>,
}

impl JumpBasic {
    /// A fresh model (`JumpBasic(jt)`).
    pub fn new() -> JumpBasic {
        JumpBasic::default()
    }

    /// The paths to the switch (`getPathMeld`).
    pub fn path_meld(&self) -> &PathMeld {
        &self.path_meld
    }

    /// The normalized value iterator (`getValueRange`).
    pub fn value_range(&self) -> Option<&JumpValues> {
        self.jrange.as_ref()
    }

    /// The number of entries in the address table (`getTableSize`).
    pub fn table_size(&self) -> usize {
        self.jrange.as_ref().map_or(0, |j| j.size() as usize)
    }

    /// The normalized switch variable, once recovered.
    pub fn normalized_varnode(&self) -> Option<VarnodeId> {
        self.normalvn
    }

    /// The unnormalized switch variable, once recovered.
    pub fn unnormalized_varnode(&self) -> Option<VarnodeId> {
        self.switchvn
    }

    /// Do we prune here in the depth-first search for the normalized switch variable
    /// (`isprune`)?
    fn is_prune(ir: &IrGraph, vn: VarnodeId) -> bool {
        let v = &ir.vbank[vn];
        if !v.is_written() {
            return true;
        }
        let Some(def) = v.def() else { return true };
        let op = &ir.obank[def];
        if op.is_call() || op.is_marker() {
            return true;
        }
        op.num_input() == 0
    }

    /// Is it possible for the varnode to be a switch variable (`ispoint`)?
    fn is_point(ir: &IrGraph, vn: VarnodeId) -> bool {
        let v = &ir.vbank[vn];
        !(v.is_constant() || v.is_annotation() || v.is_read_only())
    }

    /// The step/stride associated with a varnode, from the low bits known to be zero
    /// (`getStride`).
    fn stride(ir: &IrGraph, vn: VarnodeId) -> i32 {
        let mut mask = ir.vbank[vn].nz_mask();
        if mask & 0x3f == 0 {
            return 32; // Limit the maximum stride we can return
        }
        let mut stride = 1;
        while mask & 1 == 0 {
            mask >>= 1;
            stride <<= 1;
        }
        stride
    }

    /// Back up the constant value of the output varnode to the value of the input varnode: the
    /// work of going from a normalized switch value to the unnormalized value. The ops between
    /// must be reversible (`backup2Switch`).
    pub(super) fn backup2_switch(
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        mut output: u64,
        outvn: VarnodeId,
        invn: VarnodeId,
    ) -> Result<u64, BackupError> {
        let ir = &fd.graph.ir;
        let mut curvn = outvn;
        while curvn != invn {
            let def = ir.vbank[curvn].def().ok_or_else(|| BackupError::Low(JumpError::low("Bad switch normalization op")))?;
            let op = &ir.obank[def];
            let opc = op.code();
            let behave = env
                .arch
                .behavior(opc)
                .ok_or_else(|| BackupError::Low(JumpError::low("Bad switch normalization op")))?;
            let mut slot = 0usize; // Find the first non-constant input
            while slot < op.num_input() {
                match op.input(slot) {
                    Some(i) if ir.vbank[i].is_constant() => slot += 1,
                    _ => break,
                }
            }
            let eval = op.eval_type();
            let out_size = ir.vbank[output_of(ir, def)?].size();
            if eval & crate::decompiler::core::ir::pcode_op_flags::BINARY != 0 {
                let other = input_of(ir, def, 1 - slot)?;
                let addr = ir.vbank[other].addr();
                let otherval = if !addr.is_constant(env.arch.spaces()) {
                    image_value(env, addr.space, addr.offset, ir.vbank[other].size())?
                } else {
                    addr.offset
                };
                let inslot = input_of(ir, def, slot)?;
                output = behave
                    .recover_input_binary(slot as i32, out_size, output, ir.vbank[inslot].size(), otherval)
                    .map_err(|_: EvaluationError| BackupError::Evaluation)?;
                curvn = inslot;
            } else if eval & crate::decompiler::core::ir::pcode_op_flags::UNARY != 0 {
                let inslot = input_of(ir, def, slot)?;
                output = behave
                    .recover_input_unary(out_size, output, ir.vbank[inslot].size())
                    .map_err(|_: EvaluationError| BackupError::Evaluation)?;
                curvn = inslot;
            } else {
                return Err(BackupError::Low(JumpError::low("Bad switch normalization op")));
            }
        }
        Ok(output)
    }

    /// The initial range of values of a varnode, from its size, its type of definition and its
    /// non-zero mask (`getInitialRange`). A partially recovered table does not restrict a range
    /// with the non-zero mask: it may have been restricted too far previously.
    fn get_initial_range(ir: &IrGraph, vn: VarnodeId, partial: bool) -> CircleRange {
        let v = &ir.vbank[vn];
        if v.is_constant() {
            return CircleRange::single(v.offset(), v.size());
        }
        if v.is_written() && v.def().is_some_and(|d| ir.obank[d].is_bool_output()) {
            return CircleRange::new(0, 2, 1, 1); // Only 0 or 1 possible
        }
        let step = Self::stride(ir, vn);
        let Some(def) = v.def().filter(|_| v.is_written()) else {
            return CircleRange::new(0, 0, v.size(), step);
        };
        let mut rng = if partial {
            CircleRange::new(0, 0, v.size(), step) // Don't restrict with non-zero mask if we restricted too far previously
        } else {
            CircleRange::new(0, v.nz_mask().wrapping_add(step as u64), v.size(), step)
        };
        let op = &ir.obank[def];
        if op.num_input() < 2 {
            return rng;
        }
        let Some(cvn) = op.input(1).filter(|&c| ir.vbank[c].is_constant()) else { return rng };
        let cval = ir.vbank[cvn].offset();
        let tmprange = match op.code() {
            OpCode::CpuiIntAnd => CircleRange::new(0, cval.wrapping_add(step as u64), v.size(), step),
            OpCode::CpuiIntRem => CircleRange::new(0, cval, v.size(), step),
            OpCode::CpuiIntSrem => {
                let mut val = cval;
                let csize = ir.vbank[cvn].size();
                if signbit_negative(val, csize) {
                    val = uintb_negate(val, csize);
                    val = val.wrapping_add(1);
                }
                CircleRange::new(val.wrapping_neg().wrapping_add(step as u64), val, v.size(), step)
            }
            _ => return rng,
        };
        if tmprange.get_size() < rng.get_size() {
            rng = tmprange;
        }
        rng
    }

    /// Return `true` if all the array elements are the same varnode (`duplicateVarnodes`).
    fn duplicate_varnodes(arr: &[VarnodeId]) -> bool {
        arr.iter().all(|&v| v == arr[0])
    }

    /// Calculate the initial set of varnodes that might be switch variables: the paths that
    /// terminate at slot `slot` of `op` are organized in the path meld, which determines the
    /// varnodes common to all of them (`findDeterminingVarnodes`).
    pub(super) fn find_determining_varnodes(&mut self, ir: &IrGraph, op: OpId, slot: usize) -> JumpResult<()> {
        let mut path: Vec<PcodeOpNode> = vec![PcodeOpNode::new(op, slot)];
        let mut firstpoint = false; // Have not seen a likely switch variable yet
        loop {
            // Traverse through the tree of inputs to the final address
            let node = *path.last().ok_or_else(|| JumpError::low("Empty switch path"))?;
            let curvn = input_of(ir, node.op, node.slot)?;
            if JumpBasic::is_prune(ir, curvn) {
                // Here is a node of the tree
                if JumpBasic::is_point(ir, curvn) {
                    // Is it a possible switch variable
                    if !firstpoint {
                        // If it is the first possible
                        self.path_meld.set_path(ir, &path)?; // Take the current path as the result
                        firstpoint = true;
                    } else {
                        // If we have already seen at least one possible
                        self.path_meld.meld(ir, &mut path)?;
                    }
                }
                if let Some(last) = path.last_mut() {
                    last.slot += 1;
                }
                while path.last().is_some_and(|l| l.slot >= ir.obank[l.op].num_input()) {
                    path.pop();
                    match path.last_mut() {
                        Some(l) => l.slot += 1,
                        None => break,
                    }
                }
            } else {
                // This varnode is not pruned
                let def = ir.vbank[curvn].def().ok_or_else(|| JumpError::low("Written varnode has no defining op"))?;
                path.push(PcodeOpNode::new(def, 0));
            }
            if path.len() <= 1 {
                break;
            }
        }
        if self.path_meld.is_empty() {
            // Never found a likely point, which means that it looks like the address is uniquely
            // determined but the constants/readonlys haven't been collapsed
            self.path_meld.set_single(op, input_of(ir, op, slot)?);
        }
        Ok(())
    }

    /// Analyze the `CBRANCH`s leading up to the basic block `bl` as potential switch guards
    /// (`analyzeGuards`). In general there is one path to the switch and `bl` holds the
    /// `BRANCHIND`; in some models there is more than one path to the switch block and `pathout`
    /// says which out-edge of `bl` leads to it. `partial` is `JumpTable::isPartial`, `indop` the
    /// table's `BRANCHIND`.
    pub(super) fn analyze_guards(
        &mut self,
        fd: &Funcdata,
        mut bl: BlockId,
        mut pathout: Option<usize>,
        partial: bool,
        indop: OpId,
    ) -> JumpResult<()> {
        let ir = &fd.graph.ir;
        let blocks = &fd.graph.blocks;
        let maxbranch = 2;
        let maxpullback = 2;
        let usenzmask = !partial;
        self.selectguards.clear();
        for i in 0..maxbranch {
            let (prevbl, indpath);
            if pathout.is_some() && blocks[bl].size_out() == 2 {
                prevbl = bl;
                indpath = pathout.unwrap_or(0);
                pathout = None;
            } else {
                pathout = None; // Make sure not to use pathout next time around
                loop {
                    if blocks[bl].size_in() != 1 {
                        if blocks[bl].size_in() > 1 {
                            self.check_unrolled_guard(fd, bl, maxpullback, usenzmask)?;
                        }
                        return Ok(());
                    }
                    // Only 1 flow path to the switch
                    let p = blocks[bl].in_block(0);
                    if blocks[p].size_out() != 1 {
                        prevbl = p; // Is it possible to deviate from the switch path in this block
                        break;
                    }
                    bl = p; // If not, back up to the next block
                }
                indpath = blocks[bl].in_rev_index(0);
            }
            let cbranch = match blocks.last_op_of(prevbl) {
                Some(c) if ir.obank[c].code() == OpCode::CpuiCbranch => c,
                _ => break,
            };
            if i != 0 {
                // Check that this CBRANCH isn't protecting some other switch
                let otherbl = blocks[prevbl].out_block(1 - indpath);
                if let Some(otherop) = blocks.last_op_of(otherbl) {
                    if ir.obank[otherop].code() == OpCode::CpuiBranchind && otherop != indop {
                        break;
                    }
                }
            }
            let mut toswitchval = indpath == 1;
            if ir.obank[cbranch].is_boolean_flip() {
                toswitchval = !toswitchval;
            }
            bl = prevbl;
            let mut vn = input_of(ir, cbranch, 1)?;
            let mut rng = CircleRange::from_bool(toswitchval);

            // The boolean variable could conceivably be the switch variable
            let indpathstore = if blocks[prevbl].flip_path() { 1 - indpath } else { indpath };
            self.selectguards.push(GuardRecord::new(ir, cbranch, cbranch, indpathstore, rng, vn, false));
            for _ in 0..maxpullback {
                if !ir.vbank[vn].is_written() {
                    break;
                }
                let Some(read_op) = ir.vbank[vn].def() else { break };
                // Throw away markup information
                let Some(pb) = rng.pull_back(ir, read_op, usenzmask) else { break };
                vn = pb.vn;
                if rng.is_empty() {
                    break;
                }
                self.selectguards.push(GuardRecord::new(ir, cbranch, read_op, indpathstore, rng, vn, false));
            }
        }
        Ok(())
    }

    /// Calculate the range of values of `vn` that direct control-flow to the switch: the
    /// varnode is evaluated against each guard to see if its range can be restricted
    /// (`calcRange`).
    fn calc_range(&self, ir: &IrGraph, vn: VarnodeId, partial: bool) -> CircleRange {
        // Get an initial range, based on the size/type of vn
        let v = &ir.vbank[vn];
        let mut rng = Self::get_initial_range(ir, vn, partial);

        // Intersect any guard ranges which apply to vn
        let (base_vn, bits_preserved) = GuardRecord::quasi_copy(ir, vn);
        for guard in &self.selectguards {
            let matchval = guard.value_match(ir, vn, base_vn, bits_preserved);
            // if (matchval == 2)   TODO: we need to check for aliases (as in C++)
            if matchval == 0 {
                continue;
            }
            rng.intersect(guard.range());
        }

        // It may be an assumption that the switch value is positive, in which case the guard
        // might not check for it. If the size is too big, we try only positive values
        if rng.get_size() > 0x10000 {
            let mut positive = CircleRange::new(0, (rng.get_mask() >> 1).wrapping_add(1), v.size(), rng.get_step());
            positive.intersect(&rng);
            if !positive.is_empty() {
                rng = positive;
            }
        }
        rng
    }

    /// Is the `new_range` of the varnode at position `pos` of the path meld preferred over the
    /// current range (`isPreferredRange`)? Equal ranges keep the old one; a smaller step, minimum
    /// or varnode size is preferred, in that order.
    fn is_preferred_range(&self, ir: &IrGraph, pos: usize, new_range: &CircleRange) -> bool {
        let Some(old_range) = self.jrange.as_ref().map(JumpValues::range) else { return true };
        if old_range.get_step() != new_range.get_step() {
            return new_range.get_step() < old_range.get_step();
        }
        if old_range.get_min() != new_range.get_min() {
            return new_range.get_min() < old_range.get_min();
        }
        let old_size = ir.vbank[self.path_meld.varnode(self.varnode_index)].size();
        let new_size = ir.vbank[self.path_meld.varnode(pos)].size();
        new_size < old_size
    }

    /// Find the putative switch variable with the smallest range of values reaching the switch:
    /// the varnode with the smallest range and closest to the `BRANCHIND` is assumed to be the
    /// normalized switch variable. If a previously recovered model of the same switch is given,
    /// the varnode whose range equals the range of that model is preferred. Whatever varnode is
    /// selected, the value iterator is set up for its range (`findSmallestNormal`).
    fn find_smallest_normal(&mut self, ir: &IrGraph, previous: Option<&JumpBasic>, partial: bool) -> JumpResult<()> {
        let expected_range = previous.and_then(|p| p.jrange.as_ref()).map_or_else(CircleRange::empty, |j| *j.range());
        self.varnode_index = 0;
        let vn0 = self.path_meld.varnode(0);
        let mut rng = self.calc_range(ir, vn0, partial);
        let op0 = self.path_meld.op(0);
        self.jrange.as_mut().ok_or_else(|| JumpError::low("Jump model has no value range"))?.set_range(rng, vn0, op0);
        let mut maxsize = rng.get_size();
        for i in 1..self.path_meld.num_common_varnode() {
            if rng == expected_range {
                return Ok(()); // Found a variable that gives the (already recovered) range
            }
            let vn = self.path_meld.varnode(i);
            rng = self.calc_range(ir, vn, partial);
            let sz = rng.get_size();
            if sz > maxsize {
                continue;
            }
            if sz == maxsize && !self.is_preferred_range(ir, i, &rng) {
                continue; // The sizes are the same: prefer a smaller step, minimum or varnode size
            }
            self.varnode_index = i;
            maxsize = sz;
            if let Some(op) = self.path_meld.earliest_op(i) {
                self.jrange.as_mut().ok_or_else(|| JumpError::low("Jump model has no value range"))?.set_range(rng, vn, op);
            }
        }
        if maxsize == 256
            && ir.vbank[self.path_meld.varnode(self.varnode_index)].size() == 1
            && !self.path_meld.is_load_in_path(ir, self.varnode_index)
        {
            // Don't accept a 1-byte switch variable unless there is an explicit guard or a table
            // lookup between the byte and the indirect jump.
            // "goto *(#const + byteVar)" should not be interpreted as a 256 case switch
            rng.set_full(ir.vbank[vn0].size());
            self.jrange.as_mut().ok_or_else(|| JumpError::low("Jump model has no value range"))?.set_range(rng, vn0, op0);
        }
        Ok(())
    }

    /// Do all the work necessary to recover the normalized switch variable. The switch is
    /// specified as the basic block with the `BRANCHIND`, or a block that flows to it by following
    /// the out-edge `pathout` (`findNormalized`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn find_normalized(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        rootbl: BlockId,
        pathout: Option<usize>,
        previous: Option<&JumpModel>,
        maxtablesize: u64,
        partial: bool,
        indop: OpId,
    ) -> JumpResult<()> {
        self.analyze_guards(fd, rootbl, pathout, partial, indop)?;
        let ir = &fd.graph.ir;
        self.find_smallest_normal(ir, previous.and_then(JumpModel::as_basic), partial)?;
        let sz = self.jrange.as_ref().map_or(0, JumpValues::size);
        if sz > maxtablesize && self.path_meld.num_common_varnode() == 1 {
            // Check for a jump through a readonly variable. Note the normal jumptable algorithms
            // are cavalier about the jumptable being in readonly memory or not because a
            // jumptable construction almost always implies that the entries are readonly even
            // if they aren't labelled properly. The exception is if the jumptable has only one
            // branch as it very common to have semi-dynamic vectors that are set up by the
            // system. But the original LoadImage values are likely incorrect. So for 1 branch,
            // we insist on readonly
            let vn = self.path_meld.varnode(0);
            let v = &ir.vbank[vn];
            if v.is_read_only() {
                let val = image_value(env, v.space(), v.offset(), v.size())?;
                self.varnode_index = 0;
                let size = v.size();
                let op0 = self.path_meld.op(0);
                let jrange = self.jrange.as_mut().ok_or_else(|| JumpError::low("Jump model has no value range"))?;
                jrange.set_range(CircleRange::single(val, size), vn, op0);
            }
        }
        Ok(())
    }

    /// Mark the guard `CBRANCH`s that are truly part of the model: these will be removed from the
    /// active control-flow graph, their function *folded* into the action of the model, as
    /// represented by the `BRANCHIND` (`markFoldableGuards`).
    pub(super) fn mark_foldable_guards(&mut self, ir: &IrGraph) {
        let vn = self.path_meld.varnode(self.varnode_index);
        let (base_vn, bits_preserved) = GuardRecord::quasi_copy(ir, vn);
        for guard in &mut self.selectguards {
            if guard.value_match(ir, vn, base_vn, bits_preserved) == 0 || guard.is_unrolled() {
                guard.clear(); // Indicate this guard was not used or should not be folded
            }
        }
    }

    /// The ops of this model, as `markModel(true)` marks them: the ops of the path up to the
    /// normalized variable and the read ops of the guards still in use.
    fn model_ops(&self) -> HashSet<OpId> {
        let mut marks: HashSet<OpId> = self.path_meld.path_ops(self.varnode_index).into_iter().collect();
        for g in &self.selectguards {
            if g.branch().is_some() {
                marks.insert(g.read_op());
            }
        }
        marks
    }

    /// Check that all the incoming blocks of `bl` end with a `CBRANCH` that, besides flowing to
    /// `bl`, also flows to another common block, and that each boolean value selects between `bl`
    /// and the common block the same way. On success the boolean inputs of the `CBRANCH`s are
    /// returned (`checkCommonCbranch`).
    fn check_common_cbranch(fd: &Funcdata, bl: BlockId) -> Option<Vec<VarnodeId>> {
        let ir = &fd.graph.ir;
        let blocks = &fd.graph.blocks;
        let cur_block = blocks[bl].in_block(0);
        let op = blocks.last_op_of(cur_block)?;
        if ir.obank[op].code() != OpCode::CpuiCbranch {
            return None;
        }
        let outslot = blocks[bl].in_rev_index(0);
        let is_op_flip = ir.obank[op].is_boolean_flip();
        let mut var_array = vec![ir.obank[op].input(1)?]; // Pass back the boolean input to the CBRANCH
        for i in 1..blocks[bl].size_in() {
            let cur_block = blocks[bl].in_block(i);
            let op = blocks.last_op_of(cur_block)?;
            if ir.obank[op].code() != OpCode::CpuiCbranch {
                return None; // All blocks must end with CBRANCH
            }
            if ir.obank[op].is_boolean_flip() != is_op_flip {
                return None;
            }
            if outslot != blocks[bl].in_rev_index(i) {
                return None; // Boolean value must have some meaning
            }
            var_array.push(ir.obank[op].input(1)?); // Pass back the boolean input to the CBRANCH
        }
        Some(var_array)
    }

    /// Check for a guard that has been unrolled across multiple blocks: the guard calculation is
    /// duplicated across blocks that all branch to the block `bl` performing the final
    /// `BRANCHIND`, and the switch variable is also duplicated across varnodes that are all inputs
    /// to a `MULTIEQUAL`. A `GuardRecord` for the `MULTIEQUAL` output is created
    /// (`checkUnrolledGuard`).
    fn check_unrolled_guard(&mut self, fd: &Funcdata, bl: BlockId, maxpullback: usize, usenzmask: bool) -> JumpResult<()> {
        let ir = &fd.graph.ir;
        let blocks = &fd.graph.blocks;
        let Some(mut var_array) = JumpBasic::check_common_cbranch(fd, bl) else { return Ok(()) };
        let indpath = blocks[bl].in_rev_index(0);
        let mut toswitchval = indpath == 1;
        let in0 = blocks[bl].in_block(0);
        let cbranch = blocks.last_op_of(in0).ok_or_else(|| JumpError::low("Guard block has no CBRANCH"))?;
        if ir.obank[cbranch].is_boolean_flip() {
            toswitchval = !toswitchval;
        }
        let mut rng = CircleRange::from_bool(toswitchval);
        let indpathstore = if blocks[in0].flip_path() { 1 - indpath } else { indpath };
        // C++ pushes with the CBRANCH as the read op on every iteration: the `readOp` declared in
        // the loop body comes after the pushes (see docs/decompiler-shapes.md, D24a)
        let read_op = cbranch;
        for _ in 0..maxpullback {
            if JumpBasic::duplicate_varnodes(&var_array) {
                self.selectguards.push(GuardRecord::new(ir, cbranch, read_op, indpathstore, rng, var_array[0], true));
            } else if let Some(multi_op) = blocks.find_multiequal(bl, &var_array, ir) {
                let out = output_of(ir, multi_op)?;
                self.selectguards.push(GuardRecord::new(ir, cbranch, read_op, indpathstore, rng, out, true));
            }
            let vn = var_array[0];
            if !ir.vbank[vn].is_written() {
                break;
            }
            let Some(inner_read_op) = ir.vbank[vn].def() else { break };
            let Some(pb) = rng.pull_back(ir, inner_read_op, usenzmask) else { break };
            if rng.is_empty() {
                break;
            }
            let Some(slot) = ir.obank[inner_read_op].get_slot(pb.vn) else { break };
            if !BlockArena::lift_verify_unroll(&mut var_array, slot, ir) {
                break;
            }
        }
        Ok(())
    }

    /// Eliminate the guard `guard` of this switch by making its condition always false: if the
    /// simplification removes the unusable branches, only one path through the switch remains
    /// (`foldInOneGuard`). Returns `true` if a change was made to data-flow.
    pub(super) fn fold_in_one_guard(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        gi: usize,
        jump: &mut JumpTable,
    ) -> JumpResult<bool> {
        let (cbranch, mut indpath) = match &self.selectguards[gi] {
            g => (g.branch(), g.path()),
        };
        let Some(cbranch) = cbranch else { return Ok(false) };
        let cbranchblock = fd.graph.ir.obank[cbranch]
            .parent()
            .ok_or_else(|| JumpError::low("Guard CBRANCH is not in a block"))?;
        // Its possible the guard branch has been converted between the switch recovery and now
        if fd.graph.blocks[cbranchblock].size_out() != 2 {
            return Ok(false); // In which case, we can't fold it in
        }
        if fd.graph.blocks[cbranchblock].flip_path() {
            // Based on whether out branches have been flipped
            indpath = 1 - indpath; // get actual path to indirect block
        }
        let indop = jump.indirect_op().ok_or_else(|| JumpError::low("Jump table has no BRANCHIND"))?;
        let switchbl = fd.graph.ir.obank[indop]
            .parent()
            .ok_or_else(|| JumpError::low("BRANCHIND is not in a block"))?;
        if fd.graph.blocks[cbranchblock].out_block(indpath) != switchbl {
            return Ok(false); // Guard must go directly into the switch block
        }
        let guardtarget = fd.graph.blocks[cbranchblock].out_block(1 - indpath);
        let size_out = fd.graph.blocks[switchbl].size_out();
        let pos = (0..size_out).find(|&p| fd.graph.blocks[switchbl].out_block(p) == guardtarget).unwrap_or(size_out);
        if jump.has_folded_default() && jump.default_block() != Some(pos) {
            return Ok(false); // There can be only one folded target
        }
        if !fd.graph.blocks.no_intervening_statement(switchbl, &fd.graph.ir) {
            return Ok(false);
        }
        if pos == size_out {
            jump.add_block_to_switch(&fd.graph, guardtarget, NO_LABEL)?; // Add new destination to table without a label
            jump.set_last_as_default(); // treating it as either the default case or an exit
            fd.push_branch(&env.view(), cbranchblock, 1 - indpath, switchbl)?; // Turn branch target into target of the switch instead
        } else {
            let flip = fd.graph.ir.obank[cbranch].is_boolean_flip();
            let val: u64 = if (indpath == 0) != flip { 0 } else { 1 };
            let size0 = fd.graph.ir.vbank[input_of(&fd.graph.ir, cbranch, 0)?].size();
            let cv = fd.new_constant(env, size0, val)?;
            fd.op_set_input(env, cbranch, cv, 1)?;
            jump.set_default_block(Some(pos)); // A guard branch generally targets the default case
        }
        jump.set_folded_default(); // Mark that the default branch has been folded (and cannot take a label)
        self.selectguards[gi].clear();
        Ok(true)
    }

    // ---- the `JumpModel` interface ------------------------------------------------------------

    /// Recover the model (`recoverModel`): a straight-line calculation from a switch variable to
    /// the final address of the `BRANCHIND`, the switch variable restricted to a small range by
    /// one or more guards.
    pub(super) fn recover_model(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        previous: Option<&JumpModel>,
        maxtablesize: u64,
        partial: bool,
    ) -> JumpResult<bool> {
        self.jrange = Some(JumpValues::Range(JumpValuesRange::new()));
        self.find_determining_varnodes(&fd.graph.ir, indop, 0)?;
        let rootbl = fd.graph.ir.obank[indop].parent().ok_or_else(|| JumpError::low("BRANCHIND is not in a block"))?;
        self.find_normalized(fd, env, rootbl, None, previous, maxtablesize, partial, indop)?;
        if self.jrange.as_ref().map_or(0, JumpValues::size) > maxtablesize {
            return Ok(false);
        }
        self.mark_foldable_guards(&fd.graph.ir);
        Ok(true)
    }

    /// Construct the explicit list of target addresses from the model (`buildAddresses`).
    pub(super) fn build_addresses(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        addresstable: &mut Vec<Address>,
        mut loadpoints: Option<&mut Vec<LoadTable>>,
        mut loadcounts: Option<&mut Vec<usize>>,
    ) -> JumpResult<()> {
        addresstable.clear(); // Clear out any partial recoveries
        let bit = env.arch.funcptr_align();
        let mut mask = !0u64;
        if bit != 0 {
            mask = (mask >> bit).wrapping_shl(bit as u32);
        }
        let spc = fd.graph.ir.obank[indop].addr().space;
        let word_size = env.arch.spaces().space(spc).word_size();
        let path = self.path_meld.ops();
        let base = loadpoints.as_ref().map_or(0, |l| l.len());
        let jrange = self.jrange.as_mut().ok_or_else(|| JumpError::low("Jump model has no value range"))?;
        let collect = loadpoints.is_some();
        let result = with_emulator(fd, env, |emul| -> JumpResult<Vec<LoadTable>> {
            emul.set_load_collect(collect);
            let mut notdone = jrange.initialize_for_reading();
            while notdone {
                let val = jrange.value();
                let startop = jrange.start_op().ok_or_else(|| JumpError::low("Jump model has no start op"))?;
                let startvn = jrange.start_varnode().ok_or_else(|| JumpError::low("Jump model has no start varnode"))?;
                let mut addr = emul.emulate_path(val, &path, startop, startvn)?;
                addr = AddrSpace::address_to_byte(addr, word_size);
                addr &= mask;
                addresstable.push(Address::new(spc, addr));
                if let Some(lc) = loadcounts.as_deref_mut() {
                    lc.push(base + emul.num_load_points());
                }
                notdone = jrange.next();
            }
            Ok(emul.take_load_points())
        })?;
        if let Some(lp) = loadpoints.as_deref_mut() {
            lp.extend(result);
        }
        Ok(())
    }

    /// Recover the unnormalized switch variable from the normalized one, limiting the arithmetic,
    /// shift and extension operations walked back over (`findUnnormalized`).
    pub(super) fn find_unnormalized(&mut self, fd: &Funcdata, maxaddsub: u32, _maxleftright: u32, maxext: u32) -> JumpResult<()> {
        let ir = &fd.graph.ir;
        let mut i = self.varnode_index;
        let normalvn = self.path_meld.varnode(i);
        i += 1;
        self.normalvn = Some(normalvn);
        let mut switchvn = normalvn;
        let marks = self.model_ops();

        let mut countaddsub = 0;
        let mut countext = 0;
        let mut normop: Option<OpId> = None;
        while i < self.path_meld.num_common_varnode() {
            // The switch variable should only flow into the model
            if !ir.vbank[switchvn]
                .descend()
                .iter()
                .all(|&op| Some(op) == normop || marks.contains(&op))
            {
                break;
            }
            let testvn = self.path_meld.varnode(i);
            if !ir.vbank[switchvn].is_written() {
                break;
            }
            let Some(def) = ir.vbank[switchvn].def() else { break };
            normop = Some(def);
            let op = &ir.obank[def];
            let Some(j) = (0..op.num_input()).find(|&j| op.input(j) == Some(testvn)) else { break };
            match op.code() {
                OpCode::CpuiIntAdd | OpCode::CpuiIntSub => {
                    countaddsub += 1;
                    if countaddsub <= maxaddsub {
                        let other_const = op.input(1 - j).is_some_and(|o| ir.vbank[o].is_constant());
                        if other_const {
                            switchvn = testvn;
                        }
                    }
                }
                OpCode::CpuiIntZext | OpCode::CpuiIntSext => {
                    countext += 1;
                    if countext <= maxext {
                        switchvn = testvn;
                    }
                }
                _ => {}
            }
            if switchvn != testvn {
                break;
            }
            i += 1;
        }
        self.switchvn = Some(switchvn);
        Ok(())
    }

    /// Recover the *case labels* associated with the address table, in the order of the original
    /// model's value iterator (`buildLabels`).
    pub(super) fn build_labels(
        &self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        addresstable: &[Address],
        label: &mut Vec<u64>,
        orig: &JumpModel,
    ) -> JumpResult<()> {
        let mut origrange = orig
            .value_range()
            .ok_or_else(|| JumpError::low("Original jump model has no value range"))?
            .clone();
        let normalvn = self.normalvn.ok_or_else(|| JumpError::low("Normalized switch variable not recovered"))?;
        let switchvn = self.switchvn.ok_or_else(|| JumpError::low("Unnormalized switch variable not recovered"))?;
        let mut notdone = origrange.initialize_for_reading();
        while notdone {
            let val = origrange.value();
            let mut needswarning = 0; // 0=nowarning, 1=this code block may not be properly labeled, 2=calculation failed
            let switchval;
            if origrange.is_reversible() {
                // If the current value is reversible
                if !self.jrange.as_ref().is_some_and(|j| j.contains(val)) {
                    needswarning = 1;
                }
                match JumpBasic::backup2_switch(fd, env, val, normalvn, switchvn) {
                    Ok(v) => switchval = v, // Do reverse emulation to get the original switch value
                    Err(BackupError::Evaluation) => {
                        switchval = NO_LABEL;
                        needswarning = 2;
                    }
                    Err(BackupError::Low(e)) => return Err(e),
                }
            } else {
                switchval = NO_LABEL; // If can't reverse, hopefully this is the default or exit
            }
            if needswarning == 1 {
                fd.warning("This code block may not be properly labeled as switch case", addresstable[label.len()]);
            } else if needswarning == 2 {
                fd.warning("Calculation of case label failed", addresstable[label.len()]);
            }
            label.push(switchval);

            // Take into account the fact that the address table may have been truncated (via the
            // sanity check)
            if label.len() >= addresstable.len() {
                break;
            }
            notdone = origrange.next();
        }

        while label.len() < addresstable.len() {
            fd.warning("Bad switch case", addresstable[label.len()]);
            label.push(NO_LABEL);
        }
        Ok(())
    }

    /// Set the `BRANCHIND` input to the unnormalized switch variable, so all the intervening code
    /// that calculates the final address is eliminated as dead (`foldInNormalization`).
    pub(super) fn fold_in_normalization(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        indop: OpId,
    ) -> JumpResult<Option<VarnodeId>> {
        let switchvn = self.switchvn.ok_or_else(|| JumpError::low("Unnormalized switch variable not recovered"))?;
        fd.op_set_input(env, indop, switchvn, 0)?;
        Ok(Some(switchvn))
    }

    /// Eliminate the guard code involved in computing the switch destination (`foldInGuards`).
    pub(super) fn fold_in_guards(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        jump: &mut JumpTable,
        basic2: bool,
    ) -> JumpResult<bool> {
        let mut change = false;
        for i in 0..self.selectguards.len() {
            let Some(cbranch) = self.selectguards[i].branch() else { continue }; // Already normalized
            if fd.graph.ir.obank[cbranch].is_dead() {
                self.selectguards[i].clear();
                continue;
            }
            let folded = if basic2 {
                self.fold_in_one_guard_basic2(i, jump)
            } else {
                self.fold_in_one_guard(fd, env, i, jump)?
            };
            if folded {
                change = true;
            }
        }
        Ok(change)
    }

    /// `JumpBasic2::foldInOneGuard`: there are two main cases. If we recovered a switch in a loop
    /// the guard is also the loop condition, so we don't want to remove it. If the guard is just
    /// deciding whether or not to use a default switch value, the guard disappears anyway because
    /// the normalization fold-in makes all its blocks do-nothings. So no special changes are made,
    /// in case there are extra statements in these blocks.
    fn fold_in_one_guard_basic2(&mut self, gi: usize, jump: &mut JumpTable) -> bool {
        // The final block in the table is the single value produced by the model2 guard
        jump.set_last_as_default(); // It should be the default block
        self.selectguards[gi].clear(); // Mark that we are folded
        true
    }

    /// Check the recovered addresses are reasonable, cutting the table off at the first
    /// unreasonable one (`sanityCheck`).
    pub(super) fn sanity_check(
        &mut self,
        env: &FuncEnv<'_, '_>,
        addresstable: &mut Vec<Address>,
        loadpoints: &mut Vec<LoadTable>,
        loadcounts: Option<&[usize]>,
    ) -> bool {
        if addresstable.is_empty() {
            return true;
        }
        let addr = addresstable[0];
        let mut i = 0usize;
        if addr.offset != 0 {
            i = 1;
            while i < addresstable.len() {
                if addresstable[i].offset == 0 {
                    break;
                }
                let diff = addr.offset.abs_diff(addresstable[i].offset);
                if diff > 0xffff {
                    let mut buffer = [0u8; 8];
                    let loader: &dyn LoadImage = env.arch.loader();
                    if loader.load_fill(&mut buffer[..4], &addresstable[i]).is_err() {
                        break; // The data is not available
                    }
                }
                i += 1;
            }
        }
        if i == 0 {
            return false;
        }
        if i != addresstable.len() {
            addresstable.truncate(i);
            if let Some(j) = self.jrange.as_mut() {
                j.truncate(i);
            }
            if let Some(lc) = loadcounts {
                loadpoints.truncate(lc[i - 1]);
            }
        }
        true
    }

    /// Clear the instance-specific parts of the model (`clear`).
    pub(super) fn clear(&mut self) {
        self.jrange = None;
        self.path_meld.clear();
        self.selectguards.clear();
        self.normalvn = None;
        self.switchvn = None;
    }

    /// The permanent part of the model, for the copy of a jump table (`clone`): the value
    /// iterator only.
    pub(super) fn clone_model(&self) -> JumpBasic {
        JumpBasic { jrange: self.jrange.clone(), ..JumpBasic::default() }
    }
}
