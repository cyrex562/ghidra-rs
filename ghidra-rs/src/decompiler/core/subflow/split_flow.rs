//! `SplitFlow`: splitting up varnodes that hold two logical variables.
//!
//! Starting from a *root* varnode, the trace looks for data-flow that consistently holds two
//! logical values in one varnode. If [`do_trace`](SplitFlow::do_trace) succeeds, a consistent view
//! exists and [`apply`](SplitFlow::apply) splits every varnode and op involved into its logical
//! pieces.

use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::transform::{AddressPolicy, LaneDescription, TransformManager, TvId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Cx;

/// Splits data-flow of 2-lane values into its two logical pieces (`SplitFlow`).
#[derive(Clone, Debug)]
pub struct SplitFlow {
    /// The placeholders and the machinery that applies them (the C++ base class).
    pub tm: TransformManager,
    /// How varnodes are split.
    lane_description: LaneDescription,
    /// Pending varnodes to push the split through.
    worklist: Vec<TvId>,
}

impl SplitFlow {
    /// Start a trace of the split of `root` into a least significant piece of `low_size` bytes and a
    /// most significant piece of the remaining bytes (`SplitFlow` constructor).
    ///
    /// # Errors
    /// `low_size` is not inside the varnode.
    pub fn new(fd: &Funcdata, env: &FuncEnv<'_, '_>, root: VarnodeId, low_size: i32) -> CoreResult<SplitFlow> {
        let size = fd.graph.ir.vbank[root].size();
        let mut flow = SplitFlow {
            tm: TransformManager::new(AddressPolicy::Default),
            lane_description: LaneDescription::two_lanes(size, low_size, size - low_size),
            worklist: Vec::new(),
        };
        flow.set_replacement(&Cx::new(fd, env), root)?;
        Ok(flow)
    }

    /// Find or build the placeholders for a varnode that needs to be split (`setReplacement`),
    /// and put it on the worklist if it must be traced. `None` if it cannot be split.
    fn set_replacement(&mut self, cx: &Cx<'_, '_, '_>, vn: VarnodeId) -> CoreResult<Option<TvId>> {
        if self.tm.is_marked(vn) {
            // already seen before
            return Ok(Some(self.tm.get_split(cx.fd, &cx.env, vn, &self.lane_description)?));
        }
        let v = cx.vn(vn);
        if v.is_type_lock() && cx.metatype(vn) != Metatype::PartialStruct {
            return Ok(None);
        }
        if v.is_input() {
            return Ok(None); // right now we can't split inputs
        }
        if v.is_free() && !v.is_constant() {
            return Ok(None); // abort
        }
        let res = self.tm.new_split(cx.fd, &cx.env, vn, &self.lane_description)?; // create the new nodes and put them in the map
        self.tm.set_mark(vn);
        if !v.is_constant() {
            self.worklist.push(res);
        }
        Ok(Some(res))
    }

    /// Split the op into its lanes (`addOp`). The op is a logical operation, a `COPY` or an
    /// `INDIRECT`, and has an output. All inputs and the output get placeholders, which join the
    /// worklist if needed. `slot` is the incoming slot of the known parameter `rvn`; -1 means the
    /// parameter is the output.
    fn add_op(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: TvId, slot: i32) -> CoreResult<bool> {
        let outvn = if slot == -1 {
            rvn
        } else {
            match self.set_replacement(cx, cx.out(op)?)? {
                Some(o) => o,
                None => return Ok(false),
            }
        };
        if self.tm.var(outvn).def().is_some() {
            return Ok(true); // already traversed
        }
        let code = cx.op(op).code();
        let n = cx.op(op).num_input();
        let lo_op = self.tm.new_op_replace(n, code, op);
        let hi_op = self.tm.new_op_replace(n, code, op);
        let mut num_param = n;
        if code == OpCode::CpuiIndirect {
            let iop = cx.inp(op, 1)?;
            let lo_iop = self.tm.new_iop(cx.fd, iop);
            self.tm.op_set_input(lo_op, lo_iop, 1);
            let hi_iop = self.tm.new_iop(cx.fd, iop);
            self.tm.op_set_input(hi_op, hi_iop, 1);
            self.tm.inherit_indirect(cx.fd, lo_op, op);
            self.tm.inherit_indirect(cx.fd, hi_op, op);
            num_param = 1;
        }
        for i in 0..num_param {
            let invn = if i as i32 == slot {
                rvn
            } else {
                match self.set_replacement(cx, cx.inp(op, i)?)? {
                    Some(v) => v,
                    None => return Ok(false),
                }
            };
            self.tm.op_set_input(lo_op, invn, i); // low piece with low op
            self.tm.op_set_input(hi_op, invn.lane(1), i); // high piece with high op
        }
        self.tm.op_set_output(lo_op, outvn);
        self.tm.op_set_output(hi_op, outvn.lane(1));
        Ok(true)
    }

    /// Trace the pair of logical values forward through the ops that read them (`traceForward`),
    /// updating the worklist.
    fn trace_forward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId) -> CoreResult<bool> {
        use OpCode::*;
        let origvn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| crate::decompiler::core::error::CoreError::low("split placeholder has no varnode"))?;
        let lo_size = self.lane_description.size(0);
        let hi_size = self.lane_description.size(1);
        let whole = self.lane_description.whole_size();
        for op in cx.descend(origvn) {
            let outvn = cx.op(op).output();
            if outvn.is_some_and(|o| self.tm.is_marked(o)) {
                continue;
            }
            match cx.op(op).code() {
                CpuiCopy | CpuiMultiequal | CpuiIndirect | CpuiIntAnd | CpuiIntOr | CpuiIntXor => {
                    if !self.add_op(cx, op, rvn, cx.slot(op, origvn)? as i32)? {
                        return Ok(false);
                    }
                }
                CpuiSubpiece => {
                    let out = cx.out(op)?;
                    if cx.vn(out).is_precis_lo() || cx.vn(out).is_precis_hi() {
                        return Ok(false); // do not split if we know the value comes from double precision pieces
                    }
                    let val = cx.vn(cx.inp(op, 1)?).offset();
                    if val == 0 && cx.vn(out).size() == lo_size {
                        let rop = self.tm.new_preexisting_op(1, CpuiCopy, op); // grabs the low piece
                        self.tm.op_set_input(rop, rvn, 0);
                    } else if val == lo_size as u64 && cx.vn(out).size() == hi_size {
                        let rop = self.tm.new_preexisting_op(1, CpuiCopy, op); // grabs the high piece
                        self.tm.op_set_input(rop, rvn.lane(1), 0);
                    } else {
                        return Ok(false);
                    }
                }
                CpuiIntLeft => {
                    let tmpvn = cx.inp(op, 1)?;
                    if !cx.vn(tmpvn).is_constant() {
                        return Ok(false);
                    }
                    let val = cx.vn(tmpvn).offset();
                    if val < (hi_size as u64).wrapping_mul(8) {
                        return Ok(false); // must obliterate all high bits
                    }
                    let rop = self.tm.new_preexisting_op(2, CpuiIntLeft, op); // keep the original shift
                    let zextrop = self.tm.new_op(1, CpuiIntZext, rop);
                    self.tm.op_set_input(zextrop, rvn, 0); // input is just the low piece
                    let tmp = self.tm.new_unique(whole);
                    self.tm.op_set_output(zextrop, tmp);
                    self.tm.op_set_input(rop, tmp, 0);
                    let c = self.tm.new_constant(cx.vn(tmpvn).size(), 0, val); // original shift amount
                    self.tm.op_set_input(rop, c, 1);
                }
                CpuiIntSright | CpuiIntRight => {
                    let code = cx.op(op).code();
                    let tmpvn = cx.inp(op, 1)?;
                    if !cx.vn(tmpvn).is_constant() {
                        return Ok(false);
                    }
                    let val = cx.vn(tmpvn).offset();
                    if val < (lo_size as u64).wrapping_mul(8) {
                        return Ok(false);
                    }
                    let ext_opc = if code == CpuiIntRight { CpuiIntZext } else { CpuiIntSext };
                    if val == (lo_size as u64) * 8 {
                        // shift of exactly lo_size bytes
                        let rop = self.tm.new_preexisting_op(1, ext_opc, op);
                        self.tm.op_set_input(rop, rvn.lane(1), 0); // input is the high piece
                    } else {
                        let remain_shift = val - (lo_size as u64) * 8;
                        let rop = self.tm.new_preexisting_op(2, code, op);
                        let extrop = self.tm.new_op(1, ext_opc, rop);
                        self.tm.op_set_input(extrop, rvn.lane(1), 0); // input is the high piece
                        let tmp = self.tm.new_unique(whole);
                        self.tm.op_set_output(extrop, tmp);
                        self.tm.op_set_input(rop, tmp, 0);
                        let c = self.tm.new_constant(cx.vn(tmpvn).size(), 0, remain_shift); // shift any remaining bits
                        self.tm.op_set_input(rop, c, 1);
                    }
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Trace the pair of logical values backward through the defining op (`traceBackward`).
    fn trace_backward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId) -> CoreResult<bool> {
        use OpCode::*;
        let origvn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| crate::decompiler::core::error::CoreError::low("split placeholder has no varnode"))?;
        let Some(op) = cx.vn(origvn).def() else { return Ok(true) }; // if vn is an input
        let lo_size = self.lane_description.size(0);
        let hi_size = self.lane_description.size(1);
        match cx.op(op).code() {
            CpuiCopy | CpuiMultiequal | CpuiIntAnd | CpuiIntOr | CpuiIntXor | CpuiIndirect => {
                if !self.add_op(cx, op, rvn, -1)? {
                    return Ok(false);
                }
            }
            CpuiPiece => {
                let (in0, in1) = (cx.inp(op, 0)?, cx.inp(op, 1)?);
                if cx.vn(in0).size() != hi_size {
                    return Ok(false);
                }
                if cx.vn(in1).size() != lo_size {
                    return Ok(false);
                }
                let lo_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let hi_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let lo_in = self.tm.get_preexisting_varnode(cx.fd, in1);
                self.tm.op_set_input(lo_op, lo_in, 0);
                self.tm.op_set_output(lo_op, rvn); // least significant -> low
                let hi_in = self.tm.get_preexisting_varnode(cx.fd, in0);
                self.tm.op_set_input(hi_op, hi_in, 0);
                self.tm.op_set_output(hi_op, rvn.lane(1)); // most significant -> high
            }
            CpuiIntZext => {
                let in0 = cx.inp(op, 0)?;
                if cx.vn(in0).size() != lo_size {
                    return Ok(false);
                }
                if cx.vn(cx.out(op)?).size() != self.lane_description.whole_size() {
                    return Ok(false);
                }
                let lo_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let hi_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let lo_in = self.tm.get_preexisting_varnode(cx.fd, in0);
                self.tm.op_set_input(lo_op, lo_in, 0);
                self.tm.op_set_output(lo_op, rvn); // ZEXT input -> low
                let zero = self.tm.new_constant(hi_size, 0, 0);
                self.tm.op_set_input(hi_op, zero, 0);
                self.tm.op_set_output(hi_op, rvn.lane(1)); // zero -> high
            }
            CpuiIntLeft => {
                let cvn = cx.inp(op, 1)?;
                if !cx.vn(cvn).is_constant() {
                    return Ok(false);
                }
                if cx.vn(cvn).offset() != (lo_size as u64).wrapping_mul(8) {
                    return Ok(false);
                }
                let invn = cx.inp(op, 0)?;
                if !cx.vn(invn).is_written() {
                    return Ok(false);
                }
                let Some(zext_op) = cx.vn(invn).def() else { return Ok(false) };
                if cx.op(zext_op).code() != CpuiIntZext {
                    return Ok(false);
                }
                let invn = cx.inp(zext_op, 0)?;
                if cx.vn(invn).size() != hi_size {
                    return Ok(false);
                }
                if cx.vn(invn).is_free() {
                    return Ok(false);
                }
                let lo_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let hi_op = self.tm.new_op_replace(1, CpuiCopy, op);
                let zero = self.tm.new_constant(lo_size, 0, 0);
                self.tm.op_set_input(lo_op, zero, 0);
                self.tm.op_set_output(lo_op, rvn); // zero -> low
                let hi_in = self.tm.get_preexisting_varnode(cx.fd, invn);
                self.tm.op_set_input(hi_op, hi_in, 0);
                self.tm.op_set_output(hi_op, rvn.lane(1)); // invn -> high
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Push the logical split one hop from the top of the worklist (`processNextWork`).
    fn process_next_work(&mut self, cx: &Cx<'_, '_, '_>) -> CoreResult<bool> {
        let Some(rvn) = self.worklist.pop() else { return Ok(true) };
        if !self.trace_backward(cx, rvn)? {
            return Ok(false);
        }
        self.trace_forward(cx, rvn)
    }

    /// Push the logical split around the data-flow, setting up the explicit transforms as it goes.
    /// Returns `true` if a full transform that can perform the split has been built, `false` if the
    /// split cannot be naturally pushed at some point. The function is not modified.
    ///
    /// # Errors
    /// The function is in an inconsistent state.
    pub fn do_trace(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<bool> {
        if self.worklist.is_empty() {
            return Ok(false); // nothing to do
        }
        let cx = Cx::new(fd, env);
        let mut retval = true;
        while !self.worklist.is_empty() {
            if !self.process_next_work(&cx)? {
                retval = false;
                break;
            }
        }
        self.tm.clear_varnode_marks();
        Ok(retval)
    }

    /// Apply the full transform to the function (`apply`). Only call after a successful
    /// [`do_trace`](Self::do_trace).
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn apply(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.tm.apply(fd, env)
    }
}
