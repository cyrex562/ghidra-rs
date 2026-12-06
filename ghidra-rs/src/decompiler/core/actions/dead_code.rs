//! `ActionDeadCode`: remove ops whose results are never consumed, through the "consume" masks
//! (`coreaction.cc`).

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::{calc_mask, coveringmask, leastsigbit_set, minimalmask};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, Varnode, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Size of `uintb`, the width of the consume and non-zero masks.
const UINTB_BYTES: i32 = 8;

/// Remove dead code (`ActionDeadCode`).
#[derive(Default)]
pub struct ActionDeadCode;

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Dead code applied to an op with a missing input"))
}

fn vnode(d: &Funcdata, v: VarnodeId) -> &Varnode {
    &d.graph.ir.vbank[v]
}

/// Given a new consume value to push to a varnode, determine if this changes the varnode's consume
/// value and whether to push the varnode onto the work-list (`pushConsumed`).
fn push_consumed(d: &mut Funcdata, val: u64, vn: VarnodeId, worklist: &mut Vec<VarnodeId>) {
    let v = &mut d.graph.ir.vbank[vn];
    let newval = (val | v.consume()) & calc_mask(v.size());
    if newval == v.consume() && v.is_consume_vacuous() {
        return;
    }
    v.set_consume_vacuous();
    if !v.is_consume_list() {
        // Check if already in list
        v.set_consume_list(); // Mark as in the list
        if v.is_written() {
            worklist.push(vn); // add to list
        }
    }
    v.set_consume(newval);
}

/// `(outc == 0) ? 0 : ~0` of the C++.
fn all_or_nothing(outc: u64) -> u64 {
    if outc == 0 {
        0
    } else {
        u64::MAX
    }
}

impl ActionDeadCode {
    /// Propagate the consumed value of one varnode backward to the inputs of the op that produced it
    /// (`propagateConsumed`).
    fn propagate_consumed(
        d: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        worklist: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let Some(vn) = worklist.pop() else { return Ok(()) };
        let outc = vnode(d, vn).consume();
        d.graph.ir.vbank[vn].clear_consume_list();
        let vsize = vnode(d, vn).size();
        let op = vnode(d, vn).def().ok_or_else(|| CoreError::low("Consume worklist holds an unwritten varnode"))?;
        let (opc, nin) = {
            let o = &d.graph.ir.obank[op];
            (o.code(), o.num_input())
        };
        let konst = |d: &Funcdata, slot: usize| -> CoreResult<Option<u64>> {
            let v = inp(d, op, slot)?;
            Ok(vnode(d, v).is_constant().then(|| vnode(d, v).offset()))
        };
        let (a, b);
        match opc {
            OpCode::CpuiIntMult => {
                let bm = coveringmask(outc);
                let a_ = match konst(d, 1)? {
                    Some(c) => {
                        let least = leastsigbit_set(c);
                        if least >= 0 {
                            (calc_mask(vsize) >> least) & bm
                        } else {
                            0
                        }
                    }
                    None => bm,
                };
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                push_consumed(d, a_, i0, worklist);
                push_consumed(d, bm, i1, worklist);
            }
            OpCode::CpuiIntAdd | OpCode::CpuiIntSub => {
                let a_ = coveringmask(outc); // Make sure value is filled out as a contiguous mask
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                push_consumed(d, a_, i0, worklist);
                push_consumed(d, a_, i1, worklist);
            }
            OpCode::CpuiSubpiece => {
                let sz = vnode(d, inp(d, op, 1)?).offset() as i64;
                let in0 = inp(d, op, 0)?;
                let mut a_ = if sz >= i64::from(UINTB_BYTES) {
                    0 // truncating beyond the precision of the consume field tells us nothing
                } else {
                    outc << (sz * 8)
                };
                if a_ == 0 && outc != 0 && vnode(d, in0).size() > UINTB_BYTES {
                    // The consumed mask is zero because it isn't big enough to cover the whole
                    // varnode and there are still upper bits that are consumed
                    a_ = u64::MAX;
                    a_ ^= a_ >> 1; // Set the highest bit possible in the mask to indicate some consumption
                }
                let b_ = all_or_nothing(outc);
                let i1 = inp(d, op, 1)?;
                push_consumed(d, a_, in0, worklist);
                push_consumed(d, b_, i1, worklist);
            }
            OpCode::CpuiPiece => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                let sz = vnode(d, i1).size();
                if vsize > UINTB_BYTES {
                    // The concatenation goes beyond the consume precision
                    if sz >= UINTB_BYTES {
                        a = u64::MAX; // Assume the bits not in the consume field are consumed
                        b = outc;
                    } else {
                        a = (outc >> (sz * 8)) ^ (u64::MAX << (8 * (UINTB_BYTES - sz)));
                        b = outc ^ (a << (sz * 8));
                    }
                } else {
                    a = outc >> (sz * 8);
                    b = outc ^ (a << (sz * 8));
                }
                push_consumed(d, a, i0, worklist);
                push_consumed(d, b, i1, worklist);
            }
            OpCode::CpuiIndirect => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                push_consumed(d, outc, i0, worklist);
                let iv = vnode(d, i1);
                if env.arch.spaces().space(iv.space()).space_type() == SpaceType::Iop {
                    let indop = op_from_iop_offset(iv.offset());
                    if !d.graph.ir.obank[indop].is_dead() {
                        if d.graph.ir.obank[indop].code() == OpCode::CpuiCopy {
                            let indout = d.graph.ir.obank[indop].output();
                            let myout = d.graph.ir.obank[op].output();
                            if let (Some(io), Some(mo)) = (indout, myout) {
                                if vnode(d, io).characterize_overlap(vnode(d, mo)) > 0 {
                                    push_consumed(d, u64::MAX, io, worklist); // Mark the copy as consumed
                                    d.graph.ir.obank[indop].set_indirect_source();
                                }
                            }
                            // If we reach here, there isn't a true block of INDIRECT
                            // (opCollapseIndirectsForCopy will convert it to COPY)
                        } else {
                            d.graph.ir.obank[indop].set_indirect_source();
                        }
                    }
                }
            }
            OpCode::CpuiCopy | OpCode::CpuiIntNegate | OpCode::CpuiIntZext => {
                let i0 = inp(d, op, 0)?;
                push_consumed(d, outc, i0, worklist);
            }
            OpCode::CpuiIntXor | OpCode::CpuiIntOr => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                push_consumed(d, outc, i0, worklist);
                push_consumed(d, outc, i1, worklist);
            }
            OpCode::CpuiIntAnd => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                if vnode(d, i1).is_constant() {
                    let val = vnode(d, i1).offset();
                    push_consumed(d, outc & val, i0, worklist);
                } else {
                    push_consumed(d, outc, i0, worklist);
                }
                push_consumed(d, outc, i1, worklist);
            }
            OpCode::CpuiMultiequal => {
                for i in 0..nin {
                    let v = inp(d, op, i)?;
                    push_consumed(d, outc, v, worklist);
                }
            }
            OpCode::CpuiIntSext => {
                let i0 = inp(d, op, 0)?;
                let bm = calc_mask(vnode(d, i0).size());
                let mut a_ = outc & bm;
                if outc > bm {
                    a_ |= bm ^ (bm >> 1); // Make sure signbit is marked used
                }
                push_consumed(d, a_, i0, worklist);
            }
            OpCode::CpuiIntLeft => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                if vnode(d, i1).is_constant() {
                    let mut sz = vsize;
                    let sa = vnode(d, i1).offset() as i64;
                    let mut a_;
                    if sz > UINTB_BYTES {
                        // There exist bits beyond the precision of the consume field
                        if sa >= 8 * i64::from(UINTB_BYTES) {
                            a_ = u64::MAX; // Assume one bits where we shift in unrepresented bits
                        } else if sa == 0 {
                            a_ = outc;
                        } else {
                            a_ = (outc >> sa) ^ (u64::MAX << (8 * i64::from(UINTB_BYTES) - sa));
                        }
                        let bits = 8 * i64::from(sz) - sa;
                        sz = bits as i32;
                        if bits < 8 * i64::from(UINTB_BYTES) {
                            let mask = u64::MAX << bits;
                            a_ &= !mask; // High bits that are left shifted out are not consumed
                        }
                    } else {
                        a_ = if sa >= 64 { 0 } else { outc >> sa }; // Most cases just do this
                    }
                    let _ = sz;
                    let b_ = all_or_nothing(outc);
                    push_consumed(d, a_, i0, worklist);
                    push_consumed(d, b_, i1, worklist);
                } else {
                    let a_ = all_or_nothing(outc);
                    push_consumed(d, a_, i0, worklist);
                    push_consumed(d, a_, i1, worklist);
                }
            }
            OpCode::CpuiIntRight => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                if vnode(d, i1).is_constant() {
                    let sa = vnode(d, i1).offset() as i64;
                    let a_ = if sa >= 8 * i64::from(UINTB_BYTES) {
                        0 // Nothing known about the low order consumption of the input bits
                    } else {
                        outc << sa
                    };
                    let b_ = all_or_nothing(outc);
                    push_consumed(d, a_, i0, worklist);
                    push_consumed(d, b_, i1, worklist);
                } else {
                    let a_ = all_or_nothing(outc);
                    push_consumed(d, a_, i0, worklist);
                    push_consumed(d, a_, i1, worklist);
                }
            }
            OpCode::CpuiIntLess | OpCode::CpuiIntLessequal | OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => {
                let (i0, i1) = (inp(d, op, 0)?, inp(d, op, 1)?);
                // Anywhere we know is zero, is not getting "consumed"
                let a_ = if outc == 0 { 0 } else { vnode(d, i0).nz_mask() | vnode(d, i1).nz_mask() };
                push_consumed(d, a_, i0, worklist);
                push_consumed(d, a_, i1, worklist);
            }
            OpCode::CpuiInsert => {
                let ins = [inp(d, op, 0)?, inp(d, op, 1)?, inp(d, op, 2)?, inp(d, op, 3)?];
                let mut a_: u64 = 1;
                a_ = a_.wrapping_shl(vnode(d, ins[3]).offset() as u32);
                a_ = a_.wrapping_sub(1); // Insert mask
                push_consumed(d, a_, ins[1], worklist);
                a_ = a_.wrapping_shl(vnode(d, ins[2]).offset() as u32);
                push_consumed(d, outc & !a_, ins[0], worklist);
                let b_ = all_or_nothing(outc);
                push_consumed(d, b_, ins[2], worklist);
                push_consumed(d, b_, ins[3], worklist);
            }
            OpCode::CpuiZpull | OpCode::CpuiSpull => {
                let ins = [inp(d, op, 0)?, inp(d, op, 1)?, inp(d, op, 2)?];
                let mut a_: u64 = 1;
                a_ = a_.wrapping_shl(vnode(d, ins[2]).offset() as u32);
                a_ = a_.wrapping_sub(1); // Pull mask
                a_ &= outc; // Consumed bits of mask
                a_ = a_.wrapping_shl(vnode(d, ins[1]).offset() as u32);
                push_consumed(d, a_, ins[0], worklist);
                let b_ = all_or_nothing(outc);
                push_consumed(d, b_, ins[1], worklist);
                push_consumed(d, b_, ins[2], worklist);
            }
            OpCode::CpuiPopcount | OpCode::CpuiLzcount => {
                let i0 = inp(d, op, 0)?;
                let mut a_ = (16 * vnode(d, i0).size() as u64).wrapping_sub(1); // Bits that could be set
                a_ &= outc; // Of the bits that could be set, which are consumed
                let b_ = all_or_nothing(a_); // if any consumed, treat all input bits as consumed
                push_consumed(d, b_, i0, worklist);
            }
            OpCode::CpuiCall | OpCode::CpuiCallind => {} // Call output doesn't indicate consumption of inputs
            OpCode::CpuiFloatInt2float => {
                let i0 = inp(d, op, 0)?;
                let a_ = if outc != 0 { coveringmask(vnode(d, i0).nz_mask()) } else { 0 };
                push_consumed(d, a_, i0, worklist);
            }
            _ => {
                let a_ = all_or_nothing(outc); // all or nothing
                for i in 0..nin {
                    let v = inp(d, op, i)?;
                    push_consumed(d, a_, v, worklist);
                }
            }
        }
        Ok(())
    }

    /// For a varnode, none of whose bits are consumed, eliminate the op defining it and replace
    /// varnode inputs to ops that officially read it with zero constants (`neverConsumed`).
    fn never_consumed(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        if vnode(d, vn).size() > UINTB_BYTES {
            return Ok(false); // Not enough precision to really tell
        }
        let size = vnode(d, vn).size();
        let readers: Vec<OpId> = vnode(d, vn).descend().to_vec();
        for op in readers {
            let Some(slot) = d.graph.ir.obank[op].get_slot(vn) else { continue };
            // Replace vn with 0 wherever it is read. A constant in a marker is harmless: if vn is
            // not consumed and is input to a marker then the output is also not consumed and the
            // marker op is about to be deleted anyway
            let zero = d.new_constant(env, size, 0)?;
            d.op_set_input(env, op, zero, slot)?;
        }
        let op = vnode(d, vn).def().ok_or_else(|| CoreError::low("Unconsumed varnode is not written"))?;
        if d.graph.ir.obank[op].is_call() {
            d.op_unset_output(op); // For calls just get rid of output
        } else {
            d.op_destroy(&env.view(), op)?; // Otherwise completely remove the op
        }
        Ok(true)
    }

    /// Determine how the given sub-function's parameters are consumed (`markConsumedParameters`).
    fn mark_consumed_parameters(
        d: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        fc: CallSpecId,
        worklist: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let Some(spec) = d.call_spec(fc) else { return Ok(()) };
        let call_op = spec.op();
        let locked_or_active = spec.proto().is_input_locked(env) || spec.is_input_active();
        let nin = d.graph.ir.obank[call_op].num_input();
        let i0 = inp(d, call_op, 0)?;
        push_consumed(d, u64::MAX, i0, worklist); // In all cases the first operand is fully consumed
        if locked_or_active {
            // Prototype is locked in, or in active recovery: all parameters are fully consumed
            for i in 1..nin {
                let v = inp(d, call_op, i)?;
                push_consumed(d, u64::MAX, v, worklist);
            }
            return Ok(());
        }
        for i in 1..nin {
            let v = inp(d, call_op, i)?;
            let mut consume_val =
                if vnode(d, v).is_auto_live() { u64::MAX } else { minimalmask(vnode(d, v).nz_mask()) };
            let bytes_consumed = d.call_spec(fc).map_or(0, |s| s.input_bytes_consumed(i));
            if bytes_consumed != 0 {
                consume_val &= calc_mask(bytes_consumed);
            }
            push_consumed(d, consume_val, v, worklist);
        }
        Ok(())
    }

    /// Determine how the return values of the function are consumed (`gatherConsumedReturn`).
    fn gather_consumed_return(d: &Funcdata, env: &FuncEnv<'_, '_>) -> u64 {
        if d.func_proto().is_output_locked(env) || d.active_output().is_some() {
            return u64::MAX;
        }
        let mut consume_val = 0;
        for op in d.ops_by_code(OpCode::CpuiReturn) {
            let o = &d.graph.ir.obank[op];
            if o.is_dead() {
                continue;
            }
            if o.num_input() > 1 {
                if let Some(vn) = o.input(1) {
                    consume_val |= minimalmask(vnode(d, vn).nz_mask());
                }
            }
        }
        let val = d.func_proto().return_bytes_consumed();
        if val != 0 {
            consume_val &= calc_mask(val);
        }
        consume_val
    }

    /// Check if there are any unconsumed LOADs that may be from volatile addresses; if so they are
    /// added to the worklist (`lastChanceLoad`).
    fn last_chance_load(d: &mut Funcdata, worklist: &mut Vec<VarnodeId>) -> CoreResult<bool> {
        if d.get_heritage_pass() > 1 || d.is_jumptable_recovery_on() {
            return Ok(false);
        }
        let loads: Vec<OpId> = d.ops_by_code(OpCode::CpuiLoad).collect();
        let mut res = false;
        for op in loads {
            if d.graph.ir.obank[op].is_dead() {
                continue;
            }
            let Some(vn) = d.graph.ir.obank[op].output() else { continue };
            if vnode(d, vn).is_consume_vacuous() {
                continue;
            }
            let ptr = inp(d, op, 1)?;
            if Varnode::is_eventual_constant(ptr, 3, 1, &d.graph.ir.vbank, &d.graph.view()) {
                push_consumed(d, u64::MAX, vn, worklist);
                d.graph.ir.vbank[vn].set_auto_live_hold();
                res = true;
            }
        }
        Ok(res)
    }
}

impl ActionLeaf for ActionDeadCode {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut worklist: Vec<VarnodeId> = Vec::new();

        // Clear consume flags
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        for &vn in &all {
            let v = &mut data.graph.ir.vbank[vn];
            v.clear_consume_list();
            v.clear_consume_vacuous();
            v.set_consume(0);
            if v.is_addr_force() && !v.is_direct_write() {
                v.clear_addr_force();
            }
        }

        // Set pre-live registers
        let spaces: Vec<SpaceId> = env.arch.spaces().spaces().filter(|s| s.does_deadcode()).map(|s| s.index()).collect();
        for &spc in &spaces {
            if data.dead_removal_allowed(spc) {
                continue; // Mark consumed if we have NOT heritaged
            }
            for vn in space_varnodes(data, env, spc) {
                push_consumed(data, u64::MAX, vn, &mut worklist);
            }
        }

        let return_consume = Self::gather_consumed_return(data, &env.view());
        let alive: Vec<OpId> = data.ops_alive().collect();
        for op in alive {
            data.graph.ir.obank[op].clear_indirect_source();
            let (is_call, is_assign, opc, nin) = {
                let o = &data.graph.ir.obank[op];
                (o.is_call(), o.is_assignment(), o.code(), o.num_input())
            };
            if is_call {
                // Postpone setting consumption on CALL and CALLIND inputs
                if data.graph.ir.obank[op].is_call_without_spec() {
                    for i in 0..nin {
                        let v = inp(data, op, i)?;
                        push_consumed(data, u64::MAX, v, &mut worklist);
                    }
                }
                if !is_assign {
                    continue;
                }
                if data.graph.ir.obank[op].hold_output() {
                    if let Some(out) = data.graph.ir.obank[op].output() {
                        push_consumed(data, u64::MAX, out, &mut worklist);
                    }
                }
            } else if !is_assign {
                if opc == OpCode::CpuiReturn {
                    let v0 = inp(data, op, 0)?;
                    push_consumed(data, u64::MAX, v0, &mut worklist);
                    for i in 1..nin {
                        let v = inp(data, op, i)?;
                        push_consumed(data, return_consume, v, &mut worklist);
                    }
                } else if opc == OpCode::CpuiBranchind {
                    // A recovered jump table says which bits of its switch variable it consumes
                    let mask = data
                        .find_jump_table_index(op)
                        .and_then(|i| data.jump_table(i))
                        .map_or(u64::MAX, |jt| jt.switch_var_consume());
                    let v0 = inp(data, op, 0)?;
                    push_consumed(data, mask, v0, &mut worklist);
                } else {
                    for i in 0..nin {
                        let v = inp(data, op, i)?;
                        push_consumed(data, u64::MAX, v, &mut worklist);
                    }
                }
                // Postpone setting consumption on RETURN input
                continue;
            } else {
                for i in 0..nin {
                    let v = inp(data, op, i)?;
                    if vnode(data, v).is_auto_live() {
                        push_consumed(data, u64::MAX, v, &mut worklist);
                    }
                }
            }
            if let Some(out) = data.graph.ir.obank[op].output() {
                if vnode(data, out).is_auto_live() {
                    push_consumed(data, u64::MAX, out, &mut worklist);
                }
            }
        }

        // Mark consumption of call parameters
        let calls: Vec<CallSpecId> = data.call_spec_ids().to_vec();
        for fc in calls {
            Self::mark_consumed_parameters(data, &env.view(), fc, &mut worklist)?;
        }

        // Propagate the consume flags
        {
            let view = env.view();
            while !worklist.is_empty() {
                Self::propagate_consumed(data, &view, &mut worklist)?;
            }
            if Self::last_chance_load(data, &mut worklist)? {
                while !worklist.is_empty() {
                    Self::propagate_consumed(data, &view, &mut worklist)?;
                }
            }
        }

        for &spc in &spaces {
            if !data.dead_removal_allowed(spc) {
                continue; // Don't eliminate if we haven't heritaged
            }
            let mut changecount = 0;
            for vn in space_varnodes(data, env, spc) {
                if data.graph.ir.vbank.get(vn).is_none() {
                    continue; // Destroyed by an earlier removal
                }
                if !vnode(data, vn).is_written() {
                    continue;
                }
                let vacflag = vnode(data, vn).is_consume_vacuous();
                data.graph.ir.vbank[vn].clear_consume_list();
                data.graph.ir.vbank[vn].clear_consume_vacuous();
                if !vacflag {
                    // Not even vacuously consumed
                    let Some(op) = vnode(data, vn).def() else { continue };
                    changecount += 1;
                    if data.graph.ir.obank[op].is_call() {
                        data.op_unset_output(op); // For calls just get rid of output
                    } else {
                        data.op_destroy(&env.view(), op)?; // Otherwise completely remove the op
                    }
                } else if vnode(data, vn).consume() == 0 {
                    // Values that are never used, but bang around for a while
                    if Self::never_consumed(data, env, vn)? {
                        changecount += 1;
                    }
                }
            }
            if changecount != 0 {
                data.seen_deadcode(spc); // Record that we have seen dead code for this space
            }
        }
        data.clear_dead_varnodes()?;
        data.clear_dead_ops();
        Ok(0)
    }
}

/// The varnodes in space `spc`, as of now (the C++ iterator range of `beginLoc(spc)`).
fn space_varnodes(d: &Funcdata, env: &FuncEnvMut<'_, '_>, spc: SpaceId) -> Vec<VarnodeId> {
    let bank = &d.graph.ir.vbank;
    let from = bank.begin_loc_space(spc);
    let to = bank.end_loc_space(spc, env.arch.spaces());
    bank.loc_iter(from, to).collect()
}
