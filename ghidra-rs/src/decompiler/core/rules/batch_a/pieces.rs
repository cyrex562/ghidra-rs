//! Rules about `PIECE`, `SUBPIECE`, extensions and the pulling of `SUBPIECE` through
//! `MULTIEQUAL` / `INDIRECT`, plus `RulePushMulti`.

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::{calc_mask, pcode_left, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality_level, op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::util::{code, def, inp, op_addr, outp, po, size, vn, RuleResult};

simple_rule! {
    /// Concatenation with 0 becomes an extension: `V = concat(#0,W)  =>  V = zext(W)`
    RulePiece2Zext, "piece2zext"
}

impl Rule for RulePiece2Zext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let constvn = inp(data, op, 0)?; // Constant must be most significant bits
        if !vn(data, constvn).is_constant() {
            return Ok(0); // Must append with constant
        }
        if vn(data, constvn).offset() != 0 {
            return Ok(0); // of value 0
        }
        data.op_remove_input(&env.view(), op, 0); // Remove the constant
        data.op_set_opcode(op, OpCode::CpuiIntZext);
        Ok(1)
    }
}

simple_rule! {
    /// Concatenation with sign bits becomes an extension: `concat( V s>> #0x1f , V)  => sext(V)`
    RulePiece2Sext, "piece2sext"
}

impl Rule for RulePiece2Sext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let shiftout = inp(data, op, 0)?;
        if !vn(data, shiftout).is_written() {
            return Ok(0);
        }
        let Some(shiftop) = def(data, shiftout) else { return Ok(0) };
        if code(data, shiftop) != OpCode::CpuiIntSright {
            return Ok(0);
        }
        let sa = inp(data, shiftop, 1)?;
        if !vn(data, sa).is_constant() {
            return Ok(0);
        }
        let n = vn(data, sa).offset() as i32;
        let x = inp(data, shiftop, 0)?;
        if x != inp(data, op, 1)? {
            return Ok(0);
        }
        if n != 8 * size(data, x) - 1 {
            return Ok(0);
        }
        data.op_remove_input(&env.view(), op, 0);
        data.op_set_opcode(op, OpCode::CpuiIntSext);
        Ok(1)
    }
}

simple_rule! {
    /// Simplify chained `SUBPIECE`: `sub( sub(V,c), d)  =>  sub(V, c+d)`
    RuleDoubleSub, "doublesub"
}

impl Rule for RuleDoubleSub {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let v = inp(data, op, 0)?;
        if !vn(data, v).is_written() {
            return Ok(0);
        }
        let Some(op2) = def(data, v) else { return Ok(0) };
        if code(data, op2) != OpCode::CpuiSubpiece {
            return Ok(0);
        }
        let in_vn = inp(data, op2, 0)?;
        if vn(data, in_vn).is_free() {
            return Ok(0);
        }
        let offset1 = vn(data, inp(data, op, 1)?).offset() as i32;
        let offset2 = vn(data, inp(data, op2, 1)?).offset() as i32;
        data.op_set_input(env, op, in_vn, 0)?; // Skip middleman
        let c = data.new_constant(env, 4, offset1.wrapping_add(offset2) as u32 as u64)?;
        data.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

simple_rule! {
    /// Pull `SUBPIECE` back through `MULTIEQUAL`.
    RulePullsubMulti, "pullsub_multi"
}

impl RulePullsubMulti {
    /// Compute the minimum and maximum bytes being used: for the bytes in `v`, the largest and
    /// smallest index (lsb=0) consumed by an immediate descendant. Returns `(max_byte, min_byte)`
    /// (`minMaxUse`).
    pub fn min_max_use(data: &Funcdata, v: VarnodeId) -> CoreResult<(i32, i32)> {
        let in_size = size(data, v);
        let mut max_byte = -1;
        let mut min_byte = in_size;
        for &op in vn(data, v).descend() {
            if code(data, op) == OpCode::CpuiSubpiece {
                let min = vn(data, inp(data, op, 1)?).offset() as i32;
                let max = min + size(data, outp(data, op)?) - 1;
                if min < min_byte {
                    min_byte = min;
                }
                if max > max_byte {
                    max_byte = max;
                }
            } else {
                // By default assume all bytes are used
                return Ok((in_size - 1, 0));
            }
        }
        Ok((max_byte, min_byte))
    }

    /// Replace `orig_vn` with the (smaller) `new_vn` in all descendants. If
    /// [`min_max_use`](Self::min_max_use) indicates not all bytes are used, this should always
    /// succeed (`replaceDescendants`).
    ///
    /// # Errors
    /// A descendant is not a `SUBPIECE` that can be re-based on `new_vn`.
    pub fn replace_descendants(
        orig_vn: VarnodeId,
        new_vn: VarnodeId,
        min_byte: i32,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<()> {
        let fail = || CoreError::low("Could not perform -replaceDescendants-");
        let descend: Vec<OpId> = vn(data, orig_vn).descend().to_vec();
        for op in descend {
            if code(data, op) != OpCode::CpuiSubpiece {
                return Err(fail());
            }
            let trunc_amount = vn(data, inp(data, op, 1)?).offset() as i32;
            let out_size = size(data, outp(data, op)?);
            data.op_set_input(env, op, new_vn, 0)?;
            let new_size = size(data, new_vn);
            if new_size == out_size {
                if trunc_amount != min_byte {
                    return Err(fail());
                }
                data.op_set_opcode(op, OpCode::CpuiCopy);
                data.op_remove_input(&env.view(), op, 1);
            } else if new_size > out_size {
                let new_trunc = trunc_amount - min_byte;
                if new_trunc < 0 {
                    return Err(fail());
                }
                if new_trunc != trunc_amount {
                    let c = data.new_constant(env, 4, new_trunc as u32 as u64)?;
                    data.op_set_input(env, op, c, 1)?;
                }
            } else {
                return Err(fail());
            }
        }
        Ok(())
    }

    /// Is `size` a suitable truncated size (`acceptableSize`)?
    pub fn acceptable_size(size: i32) -> bool {
        if size == 0 {
            return false;
        }
        if size >= 8 {
            return true;
        }
        matches!(size, 1 | 2 | 4 | 8)
    }

    /// Build a `SUBPIECE` of the base varnode, near its definition (`buildSubpiece`): the op
    /// truncates `shift` least significant bytes and keeps `outsize` bytes. Returns the output.
    ///
    /// # Errors
    /// The base varnode is neither an input nor written, or a varnode/op cannot be created.
    pub fn build_subpiece(
        basevn: VarnodeId,
        outsize: u32,
        shift: u32,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<VarnodeId> {
        let is_input = vn(data, basevn).is_input();
        let bb0 = data.graph.basic_block(0);
        let newaddr = if is_input {
            data.graph.blocks.get_start(bb0)
        } else {
            let d = def(data, basevn).ok_or_else(|| CoreError::low("Undefined pullsub"))?;
            op_addr(data, d)
        };
        let mgr = env.arch.spaces();
        let base_addr = vn(data, basevn).addr();
        let bsize = size(data, basevn);
        let mut smalladdr1 = Address::invalid();
        let mut usetmp = false;
        if base_addr.is_join(mgr) {
            usetmp = true;
            let joinrec = mgr.find_join(vn(data, basevn).offset())?;
            if joinrec.num_pieces() > 1 {
                // If only 1 piece (float extension) automatically use unique
                let mut skipleft = shift;
                for i in (0..joinrec.num_pieces()).rev() {
                    // Move from least significant to most
                    let vdata = joinrec.piece(i);
                    if skipleft >= vdata.size {
                        skipleft -= vdata.size;
                    } else {
                        if skipleft + outsize > vdata.size {
                            break;
                        }
                        let piece_addr = Address::new(vdata.space, vdata.offset);
                        smalladdr1 = if mgr.space(vdata.space).is_big_endian() {
                            piece_addr.add(mgr, i64::from(vdata.size - (outsize + skipleft)))
                        } else {
                            piece_addr.add(mgr, i64::from(skipleft))
                        };
                        usetmp = false;
                        break;
                    }
                }
            }
        } else if !mgr.space(vn(data, basevn).space()).is_big_endian() {
            smalladdr1 = base_addr.add(mgr, i64::from(shift));
        } else {
            smalladdr1 = base_addr.add(mgr, i64::from(bsize) - i64::from(shift + outsize));
        }
        // Build new subpiece near definition of basevn
        let new_op = data.new_op(2, newaddr);
        data.op_set_opcode(new_op, OpCode::CpuiSubpiece);
        let outvn = if usetmp {
            data.new_unique_out(env, outsize as i32, new_op)?
        } else {
            smalladdr1.renormalize(env.arch.spaces_mut(), outsize as i32)?;
            data.new_varnode_out(env, outsize as i32, &smalladdr1, new_op)?
        };
        data.op_set_input(env, new_op, basevn, 0)?;
        let c = data.new_constant(env, 4, u64::from(shift))?;
        data.op_set_input(env, new_op, c, 1)?;

        if is_input {
            data.op_insert_begin(new_op, bb0)?;
        } else if let Some(d) = def(data, basevn) {
            data.op_insert_after(new_op, d)?;
        }
        Ok(outvn)
    }

    /// Find a predefined `SUBPIECE` of a base varnode: given the desired dimensions, search for
    /// a preexisting truncation defined in the same block as the original varnode
    /// (`findSubpiece`).
    pub fn find_subpiece(data: &Funcdata, basevn: VarnodeId, outsize: u32, shift: u32) -> CoreResult<Option<VarnodeId>> {
        for &prevop in vn(data, basevn).descend() {
            if code(data, prevop) != OpCode::CpuiSubpiece {
                continue; // Find previous SUBPIECE
            }
            // Make sure output is defined in same block as vn_piece
            let parent = po(data, prevop).parent();
            if vn(data, basevn).is_input() {
                let idx = parent.map(|p| data.graph.blocks[p].index());
                if idx != Some(0) {
                    continue;
                }
            }
            if !vn(data, basevn).is_written() {
                continue;
            }
            let Some(basedef) = def(data, basevn) else { continue };
            if po(data, basedef).parent() != parent {
                continue;
            }
            // Make sure subpiece matches form
            let out = outp(data, prevop)?;
            if po(data, prevop).input(0) == Some(basevn)
                && size(data, out) == outsize as i32
                && vn(data, inp(data, prevop, 1)?).offset() == u64::from(shift)
            {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}

/// The address of the part of `v` that bytes `[min_byte, max_byte]` occupy
/// (`vn->getAddr()+minByte`, or counted from the other end in a big-endian space).
fn sub_address(data: &Funcdata, env: &FuncEnvMut<'_, '_>, v: VarnodeId, max_byte: i32, min_byte: i32) -> Address {
    let mgr = env.arch.spaces();
    let a = vn(data, v).addr();
    if !mgr.space(vn(data, v).space()).is_big_endian() {
        a.add(mgr, i64::from(min_byte))
    } else {
        a.add(mgr, i64::from(size(data, v) - max_byte - 1))
    }
}

impl Rule for RulePullsubMulti {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let v = inp(data, op, 0)?;
        if !vn(data, v).is_written() {
            return Ok(0);
        }
        let Some(mult) = def(data, v) else { return Ok(0) };
        if code(data, mult) != OpCode::CpuiMultiequal {
            return Ok(0);
        }
        // We only pull up, do not pull "down" to bottom of loop
        let Some(mult_block) = po(data, mult).parent() else { return Ok(0) };
        if data.graph.blocks[mult_block].has_loop_in() {
            return Ok(0);
        }
        let (max_byte, min_byte) = Self::min_max_use(data, v)?; // Figure out what part of -vn- is used
        let new_size = max_byte - min_byte + 1;
        if max_byte < min_byte || new_size >= size(data, v) {
            return Ok(0); // If all or none is getting used, nothing to do
        }
        if !Self::acceptable_size(new_size) {
            return Ok(0);
        }
        let outvn = outp(data, op)?;
        if vn(data, outvn).is_precis_lo() || vn(data, outvn).is_precis_hi() {
            return Ok(0); // Don't pull apart a double precision object
        }

        // Make sure we don't add new SUBPIECE ops that aren't going to cancel in some way
        if min_byte > 8 {
            return Ok(0);
        }
        let consume = if min_byte < 8 { pcode_left(calc_mask(new_size), 8 * min_byte) } else { 0 };
        let consume = !consume; // Check for use of bits outside of what gets truncated later
        let branches = po(data, mult).num_input();
        for i in 0..branches {
            let in_vn = inp(data, mult, i)?;
            if (consume & vn(data, in_vn).consume()) != 0 {
                // Check if bits not truncated are still used
                // Check if there's an extension that matches the truncation
                if min_byte == 0 && vn(data, in_vn).is_written() {
                    if let Some(def_op) = def(data, in_vn) {
                        let opc = code(data, def_op);
                        if (opc == OpCode::CpuiIntZext || opc == OpCode::CpuiIntSext)
                            && new_size == size(data, inp(data, def_op, 0)?)
                        {
                            continue; // We have matching extension, so new SUBPIECE will cancel anyway
                        }
                    }
                }
                return Ok(0);
            }
        }

        let mut smalladdr2 = sub_address(data, env, v, max_byte, min_byte);

        let mut params: Vec<VarnodeId> = Vec::with_capacity(branches);
        for i in 0..branches {
            let vn_piece = inp(data, mult, i)?;
            // We have to be wary of exponential splittings here, do not pull the SUBPIECE
            // up the MULTIEQUAL if another related SUBPIECE has already been pulled
            // Search for a previous SUBPIECE
            let vn_sub = match Self::find_subpiece(data, vn_piece, new_size as u32, min_byte as u32)? {
                Some(s) => s,
                None => Self::build_subpiece(vn_piece, new_size as u32, min_byte as u32, data, env)?, // Couldn't find previous subpieceing
            };
            params.push(vn_sub);
        }
        // Build new multiequal near original multiequal
        let mult_addr = op_addr(data, mult);
        let new_multi = data.new_op(params.len(), mult_addr);
        smalladdr2.renormalize(env.arch.spaces_mut(), new_size)?;
        let new_vn = data.new_varnode_out(env, new_size, &smalladdr2, new_multi)?;
        data.op_set_opcode(new_multi, OpCode::CpuiMultiequal);
        data.op_set_all_input(env, new_multi, &params)?;
        data.op_insert_begin(new_multi, mult_block)?;

        Self::replace_descendants(v, new_vn, min_byte, data, env)?;
        Ok(1)
    }
}

simple_rule! {
    /// Pull-back `SUBPIECE` through `INDIRECT`.
    RulePullsubIndirect, "pullsub_indirect"
}

impl Rule for RulePullsubIndirect {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let v = inp(data, op, 0)?;
        if !vn(data, v).is_written() {
            return Ok(0);
        }
        if size(data, v) > 8 {
            return Ok(0);
        }
        let Some(indir) = def(data, v) else { return Ok(0) };
        if code(data, indir) != OpCode::CpuiIndirect {
            return Ok(0);
        }
        let iop = inp(data, indir, 1)?;
        if env.arch.spaces().space(vn(data, iop).space()).space_type() != SpaceType::Iop {
            return Ok(0);
        }
        let targ_op = op_from_iop_offset(vn(data, iop).offset());
        if po(data, targ_op).is_dead() {
            return Ok(0);
        }
        if vn(data, v).is_addr_force() {
            return Ok(0);
        }
        let (max_byte, min_byte) = RulePullsubMulti::min_max_use(data, v)?;
        let new_size = max_byte - min_byte + 1;
        if max_byte < min_byte || new_size >= size(data, v) {
            return Ok(0);
        }
        if !RulePullsubMulti::acceptable_size(new_size) {
            return Ok(0);
        }
        let outvn = outp(data, op)?;
        if vn(data, outvn).is_precis_lo() || vn(data, outvn).is_precis_hi() {
            return Ok(0); // Don't pull apart double precision object
        }

        let consume = !pcode_left(calc_mask(new_size), 8 * min_byte);
        let indir_in0 = inp(data, indir, 0)?;
        if (consume & vn(data, indir_in0).consume()) != 0 {
            return Ok(0);
        }

        let smalladdr2 = sub_address(data, env, v, max_byte, min_byte);
        let small2;
        if po(data, indir).is_indirect_creation() {
            let possibleout = !vn(data, indir_in0).is_indirect_zero();
            let new_ind = data.new_indirect_creation(env, targ_op, &smalladdr2, new_size, possibleout)?;
            small2 = outp(data, new_ind)?;
        } else {
            let basevn = indir_in0;
            let shift = vn(data, inp(data, op, 1)?).offset() as u32;
            let small1 = match RulePullsubMulti::find_subpiece(data, basevn, new_size as u32, shift)? {
                Some(s) => s,
                None => RulePullsubMulti::build_subpiece(basevn, new_size as u32, shift, data, env)?,
            };
            // Create new indirect near original indirect
            let pc = op_addr(data, indir);
            let new_ind = data.new_op(2, pc);
            data.op_set_opcode(new_ind, OpCode::CpuiIndirect);
            small2 = data.new_varnode_out(env, new_size, &smalladdr2, new_ind)?;
            data.op_set_input(env, new_ind, small1, 0)?;
            let iopvn = data.new_varnode_iop(env, targ_op)?;
            data.op_set_input(env, new_ind, iopvn, 1)?;
            data.op_insert_before(new_ind, indir)?;
        }

        RulePullsubMulti::replace_descendants(v, small2, min_byte, data, env)?;
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `MULTIEQUAL` operations where the branches hold the same value. Look for a
    /// two-branch `MULTIEQUAL` where both inputs are constructed in functionally equivalent ways.
    /// Remove (the reference to) one construction and move the other into the merge block.
    RulePushMulti, "push_multi"
}

impl RulePushMulti {
    /// Find a previously existing `MULTIEQUAL` taking the given inputs in block `bb`. If it does
    /// not exist, check if the inputs have level 1 functional equality and if a common
    /// sub-expression is present in the block. `earliest` is the earliest use of the output
    /// (`findSubstitute`).
    fn find_substitute(
        data: &Funcdata,
        in1: VarnodeId,
        in2: VarnodeId,
        bb: crate::decompiler::core::ir::BlockId,
        earliest: Option<OpId>,
    ) -> CoreResult<Option<OpId>> {
        for &op in vn(data, in1).descend() {
            if po(data, op).parent() != Some(bb) {
                continue;
            }
            if code(data, op) != OpCode::CpuiMultiequal {
                continue;
            }
            if po(data, op).input(0) != Some(in1) {
                continue;
            }
            if po(data, op).input(1) != Some(in2) {
                continue;
            }
            return Ok(Some(op));
        }
        if in1 == in2 {
            return Ok(None);
        }
        let ir = &data.graph.ir;
        if functional_equality_level(in1, in2, &ir.vbank, &ir.obank).level != 0 {
            return Ok(None);
        }
        // in1 and in2 must be written to not be equal and pass functional equality test
        let (Some(op1), Some(op2)) = (def(data, in1), def(data, in2)) else { return Ok(None) };
        for i in 0..po(data, op1).num_input() {
            let v = inp(data, op1, i)?;
            if vn(data, v).is_constant() {
                continue;
            }
            if po(data, op2).input(i) == Some(v) {
                // Find matching inputs to op1 and op2, search for cse of op1 in bb
                return Ok(data.cse_find_in_block(op1, v, bb, earliest));
            }
        }
        Ok(None)
    }
}

impl Rule for RulePushMulti {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiMultiequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        if po(data, op).num_input() != 2 {
            return Ok(0);
        }
        let in1 = inp(data, op, 0)?;
        let in2 = inp(data, op, 1)?;
        if !vn(data, in1).is_written() || !vn(data, in2).is_written() {
            return Ok(0);
        }
        if vn(data, in1).is_spacebase() || vn(data, in2).is_spacebase() {
            return Ok(0);
        }
        let eq = {
            let ir = &data.graph.ir;
            functional_equality_level(in1, in2, &ir.vbank, &ir.obank)
        };
        let res = eq.level;
        if res < 0 || res > 1 {
            return Ok(0);
        }
        let (buf1, buf2) = (eq.res1, eq.res2);
        let (Some(op1), Some(op2)) = (def(data, in1), def(data, in2)) else { return Ok(0) };
        if code(data, op1) == OpCode::CpuiSubpiece {
            return Ok(0); // SUBPIECE is pulled not pushed
        }

        let bl = po(data, op).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        let outvn = outp(data, op)?;
        let earliest = data.graph.blocks.earliest_use(bl, outvn, &data.graph.ir);
        if code(data, op1) == OpCode::CpuiCopy {
            // Special case of MERGE of 2 shadowing varnodes
            if res == 0 {
                return Ok(0);
            }
            let (Some(b1), Some(b2)) = (buf1[0], buf2[0]) else { return Ok(0) };
            let Some(substitute) = Self::find_substitute(data, b1, b2, bl, earliest)? else { return Ok(0) };
            // Eliminate this op in favor of the shadowed merge
            let sub_out = outp(data, substitute)?;
            data.total_replace(env, outvn, sub_out)?;
            data.op_destroy(&env.view(), op)?;
            return Ok(1);
        }
        if vn(data, in1).lone_descend() != Some(op) {
            return Ok(0);
        }
        if vn(data, in2).lone_descend() != Some(op) {
            return Ok(0);
        }

        data.op_set_output(env, op1, outvn)?; // Move MULTIEQUAL output to op1, which will be new unified op
        data.op_uninsert(op1)?; // Move the unified op
        if res == 1 {
            let (Some(b1), Some(b2)) = (buf1[0], buf2[0]) else {
                return Err(CoreError::low("level 1 functional equality without a contingent pair"));
            };
            let slot1 = po(data, op1).get_slot(b1).ok_or_else(|| CoreError::low("push_multi: input not found"))?;
            let substitute = match Self::find_substitute(data, b1, b2, bl, earliest)? {
                Some(s) => s,
                None => {
                    let pc = op_addr(data, op);
                    let substitute = data.new_op(2, pc);
                    data.op_set_opcode(substitute, OpCode::CpuiMultiequal);
                    // Try to preserve the storage location if the input varnodes share it
                    // But don't propagate addrtied varnode (thru MULTIEQUAL)
                    let (a1, a2) = (vn(data, b1).addr(), vn(data, b2).addr());
                    let sz = size(data, b1);
                    if a1 == a2 && !vn(data, b1).is_addr_tied() {
                        data.new_varnode_out(env, sz, &a1, substitute)?;
                    } else {
                        data.new_unique_out(env, sz, substitute)?;
                    }
                    data.op_set_input(env, substitute, b1, 0)?;
                    data.op_set_input(env, substitute, b2, 1)?;
                    data.op_insert_begin(substitute, bl)?;
                    substitute
                }
            };
            let sub_out = outp(data, substitute)?;
            data.op_set_input(env, op1, sub_out, slot1)?; // Replace input to the unified op with the unified varnode
            data.op_insert_after(op1, substitute)?; // Complete move of unified op into merge block
        } else {
            data.op_insert_begin(op1, bl)?; // Complete move of unified op into merge block
        }
        data.op_destroy(&env.view(), op)?; // Destroy the MULTIEQUAL
        data.op_destroy(&env.view(), op2)?; // Remove the duplicate (in favor of the unified)
        Ok(1)
    }
}
