//! `SubfloatFlow`: tracing changes of precision in floating-point variables.
//!
//! The trace follows a logical value of lower precision that is stored in a higher precision
//! location, then rewrites the data-flow in terms of the lower precision, which eliminates the
//! precision conversions.

use std::collections::{HashMap, HashSet};

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::transform::{AddressPolicy, TransformManager, TvId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Cx;

/// Internal state for walking floating-point data-flow and computing precision (`State`).
struct State {
    /// The operation being traversed.
    op: OpId,
    /// The input edge being traversed.
    slot: usize,
    /// The maximum precision traversed through inputs so far.
    max_precision: i32,
}

impl State {
    /// Accumulate the precision coming in from an input of `sz` bytes (`incorporateInputSize`).
    fn incorporate_input_size(&mut self, sz: i32) {
        self.max_precision = self.max_precision.max(sz);
    }
}

/// Lowers the precision of a flow of floating-point values (`SubfloatFlow`).
#[derive(Clone, Debug)]
pub struct SubfloatFlow {
    /// The placeholders and the machinery that applies them (the C++ base class), which keeps the
    /// address of input varnodes only ([`AddressPolicy::InputOnly`]).
    pub tm: TransformManager,
    /// Number of bytes of precision in the logical flow.
    precision: i32,
    /// Number of terminating nodes reachable via the root.
    terminator_count: i32,
    /// Does the architecture have a floating-point format of the precision?
    has_format: bool,
    /// Placeholders that still need to be traced.
    worklist: Vec<TvId>,
    /// Maximum precision flowing into a particular floating-point op.
    max_precision_map: HashMap<OpId, i32>,
}

impl SubfloatFlow {
    /// Start a trace of the logical value of `prec` bytes held in `root` (`SubfloatFlow`
    /// constructor). With no floating-point format of that size the trace is empty and
    /// [`do_trace`](Self::do_trace) returns `false`.
    ///
    /// # Errors
    /// The function is in an inconsistent state.
    pub fn new(fd: &Funcdata, env: &FuncEnv<'_, '_>, root: VarnodeId, prec: i32) -> CoreResult<SubfloatFlow> {
        let mut flow = SubfloatFlow {
            tm: TransformManager::new(AddressPolicy::InputOnly),
            precision: prec,
            terminator_count: 0,
            has_format: env.arch.float_formats().get(prec).is_some(),
            worklist: Vec::new(),
            max_precision_map: HashMap::new(),
        };
        if flow.has_format {
            flow.set_replacement(&Cx::new(fd, env), root)?;
        }
        Ok(flow)
    }

    /// Calculate the maximum floating-point precision reaching `vn` (`maxPrecision`).
    ///
    /// This distinguishes a variable of *full* precision, where all the storage can vary (or is
    /// unknown), from a value extended from a floating-point variable of smaller storage. Within the
    /// data-flow above `vn` the search finds the maximum precision coming through `MULTIEQUAL`,
    /// `COPY` and unary floating-point operations. Binary operations are not traversed and are
    /// assumed to produce a smaller precision, so the result may under report the precision.
    fn max_precision(&mut self, cx: &Cx<'_, '_, '_>, vn: VarnodeId) -> CoreResult<i32> {
        use OpCode::*;
        let v = cx.vn(vn);
        if !v.is_written() {
            return Ok(v.size());
        }
        let Some(op) = v.def() else { return Ok(v.size()) };
        match cx.op(op).code() {
            CpuiMultiequal | CpuiFloatNeg | CpuiFloatAbs | CpuiFloatSqrt | CpuiFloatCeil | CpuiFloatFloor
            | CpuiFloatRound | CpuiCopy => {}
            CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv => return Ok(0), // delay checking other binary ops
            CpuiFloatFloat2float | CpuiFloatInt2float => {
                // treat an integer as having a precision matching its size
                let insize = cx.vn(cx.inp(op, 0)?).size();
                return Ok(if insize > v.size() { v.size() } else { insize });
            }
            _ => return Ok(v.size()),
        }
        if let Some(&cached) = self.max_precision_map.get(&op) {
            return Ok(cached);
        }
        let mut op_stack = vec![State { op, slot: 0, max_precision: 0 }];
        let mut op_marks: HashSet<OpId> = HashSet::new();
        op_marks.insert(op);
        let mut max = 0;
        while let Some(top) = op_stack.last() {
            let (cur_op, cur_slot) = (top.op, top.slot);
            if cur_slot >= cx.op(cur_op).num_input() {
                max = top.max_precision;
                op_marks.remove(&cur_op);
                self.max_precision_map.insert(cur_op, max);
                op_stack.pop();
                if let Some(parent) = op_stack.last_mut() {
                    parent.incorporate_input_size(max);
                }
                continue;
            }
            let next_vn = cx.inp(cur_op, cur_slot)?;
            let state = op_stack.last_mut().ok_or_else(|| CoreError::low("empty precision stack"))?;
            state.slot += 1;
            let nv = cx.vn(next_vn);
            let Some(next_op) = nv.def().filter(|_| nv.is_written()) else {
                state.incorporate_input_size(nv.size());
                continue;
            };
            if op_marks.contains(&next_op) {
                continue; // truncate the cycle edge
            }
            match cx.op(next_op).code() {
                CpuiMultiequal | CpuiFloatNeg | CpuiFloatAbs | CpuiFloatSqrt | CpuiFloatCeil | CpuiFloatFloor
                | CpuiFloatRound | CpuiCopy => {
                    if let Some(&seen) = self.max_precision_map.get(&next_op) {
                        // seen the op before, incorporate its cached precision information
                        state.incorporate_input_size(seen);
                        continue;
                    }
                    op_marks.insert(next_op);
                    op_stack.push(State { op: next_op, slot: 0, max_precision: 0 }); // recursively push into the new op
                }
                CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv => {}
                CpuiFloatFloat2float | CpuiFloatInt2float => {
                    let insize = cx.vn(cx.inp(next_op, 0)?).size();
                    state.incorporate_input_size(if insize > nv.size() { nv.size() } else { insize });
                }
                _ => state.incorporate_input_size(nv.size()),
            }
        }
        Ok(max)
    }

    /// Does the binary floating-point `op` exceed the established precision (`exceedsPrecision`)?
    /// `true` if the maximum precision reaching both operands exceeds it, so the op cannot be
    /// truncated without losing precision. The test is applied to every binary operation the trace
    /// meets: it is right for the earliest operations whose inputs exceed the precision, but, because
    /// of how [`max_precision`](Self::max_precision) is calculated, may wrongly say `false` for later ones.
    fn exceeds_precision(&mut self, cx: &Cx<'_, '_, '_>, op: OpId) -> CoreResult<bool> {
        let val1 = self.max_precision(cx, cx.inp(op, 0)?)?;
        let val2 = self.max_precision(cx, cx.inp(op, 1)?)?;
        Ok(val1.min(val2) > self.precision)
    }

    /// Create and return the placeholder for `vn`, which joins the worklist if it has not been
    /// visited before (`setReplacement`). `None` if the varnode cannot be replaced.
    fn set_replacement(&mut self, cx: &Cx<'_, '_, '_>, vn: VarnodeId) -> CoreResult<Option<TvId>> {
        if self.tm.is_marked(vn) {
            // already seen before
            return Ok(Some(self.tm.get_piece(cx.fd, &cx.env, vn, self.precision * 8, 0)?));
        }
        let v = cx.vn(vn);
        if v.is_constant() {
            let formats = cx.env.arch.float_formats();
            let (Some(format), Some(form2)) = (formats.get(self.precision), formats.get(v.size())) else {
                return Ok(None); // unsupported constant format
            };
            // return the converted form of the constant
            let val = format.convert_encoding(v.offset(), form2);
            return Ok(Some(self.tm.new_constant(self.precision, 0, val)));
        }
        if v.is_free() {
            return Ok(None); // abort
        }
        if v.is_addr_force() && v.size() != self.precision {
            return Ok(None);
        }
        if v.is_type_lock() && cx.metatype(vn) != Metatype::PartialStruct && cx.type_size(vn) != self.precision {
            return Ok(None);
        }
        if v.is_input() && v.size() != self.precision {
            return Ok(None); // must be careful with inputs
        }
        self.tm.set_mark(vn);
        // check if vn already represents the logical variable being traced
        let res = if v.size() == self.precision {
            self.tm.new_preexisting_varnode(cx.fd, vn)
        } else {
            let r = self.tm.new_piece(cx.fd, &cx.env, vn, self.precision * 8, 0);
            self.worklist.push(r);
            r
        };
        Ok(Some(res))
    }

    /// Trace the logical variable forward through the descendants of `rvn` (`traceForward`),
    /// making placeholders for each op and its output.
    fn trace_forward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId) -> CoreResult<bool> {
        use OpCode::*;
        let vn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| CoreError::low("float placeholder has no varnode"))?;
        for (pos, op) in cx.descend(vn).into_iter().enumerate() {
            let outvn = cx.op(op).output();
            if outvn.is_some_and(|o| self.tm.is_marked(o)) {
                continue;
            }
            let code = cx.op(op).code();
            match code {
                CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv | CpuiMultiequal | CpuiCopy
                | CpuiFloatCeil | CpuiFloatFloor | CpuiFloatRound | CpuiFloatNeg | CpuiFloatAbs | CpuiFloatSqrt => {
                    if matches!(code, CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv)
                        && self.exceeds_precision(cx, op)?
                    {
                        return Ok(false);
                    }
                    let rop = self.tm.new_op_replace(cx.op(op).num_input(), code, op);
                    let Some(outrvn) = self.set_replacement(cx, outvn.ok_or_else(no_out)?)? else {
                        return Ok(false);
                    };
                    self.tm.op_set_input(rop, rvn, cx.slot(op, vn)?);
                    self.tm.op_set_output(rop, outrvn);
                }
                CpuiFloatFloat2float => {
                    let out = outvn.ok_or_else(no_out)?;
                    if cx.vn(out).size() < self.precision {
                        return Ok(false);
                    }
                    let opc = if cx.vn(out).size() == self.precision { CpuiCopy } else { CpuiFloatFloat2float };
                    let rop = self.tm.new_preexisting_op(1, opc, op);
                    self.tm.op_set_input(rop, rvn, 0);
                    self.terminator_count += 1;
                }
                CpuiFloatEqual | CpuiFloatNotequal | CpuiFloatLess | CpuiFloatLessequal => {
                    if self.exceeds_precision(cx, op)? {
                        return Ok(false);
                    }
                    let mut slot = cx.slot(op, vn)?;
                    let Some(rvn2) = self.set_replacement(cx, cx.inp(op, 1 - slot)?)? else {
                        return Ok(false);
                    };
                    if rvn == rvn2 {
                        slot = cx
                            .op(op)
                            .get_repeat_slot(op, vn, slot, pos, &cx.fd.graph.ir.vbank)
                            .ok_or_else(|| CoreError::low("repeated comparison input has no slot"))?;
                    }
                    if self.tm.preexisting_guard(slot as i32, rvn2) {
                        let rop = self.tm.new_preexisting_op(2, code, op);
                        self.tm.op_set_input(rop, rvn, slot);
                        self.tm.op_set_input(rop, rvn2, 1 - slot);
                        self.terminator_count += 1;
                    }
                }
                CpuiFloatTrunc | CpuiFloatNan => {
                    let rop = self.tm.new_preexisting_op(1, code, op);
                    self.tm.op_set_input(rop, rvn, 0);
                    self.terminator_count += 1;
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Trace the logical value backward through the defining op of `rvn` one level, making
    /// placeholders for its inputs (`traceBackward`).
    fn trace_backward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId) -> CoreResult<bool> {
        use OpCode::*;
        let vn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| CoreError::low("float placeholder has no varnode"))?;
        let Some(op) = cx.vn(vn).def() else { return Ok(true) }; // if vn is an input
        let code = cx.op(op).code();
        match code {
            CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv | CpuiCopy | CpuiFloatCeil | CpuiFloatFloor
            | CpuiFloatRound | CpuiFloatNeg | CpuiFloatAbs | CpuiFloatSqrt | CpuiMultiequal => {
                if matches!(code, CpuiFloatAdd | CpuiFloatSub | CpuiFloatMult | CpuiFloatDiv)
                    && self.exceeds_precision(cx, op)?
                {
                    return Ok(false);
                }
                let rop = match self.tm.var(rvn).def() {
                    Some(r) => r,
                    None => {
                        let r = self.tm.new_op_replace(cx.op(op).num_input(), code, op);
                        self.tm.op_set_output(r, rvn);
                        r
                    }
                };
                for i in 0..cx.op(op).num_input() {
                    if self.tm.op(rop).input(i).is_none() {
                        let Some(newvar) = self.set_replacement(cx, cx.inp(op, i)?)? else {
                            return Ok(false);
                        };
                        self.tm.op_set_input(rop, newvar, i);
                    }
                }
                Ok(true)
            }
            CpuiFloatInt2float => {
                let in0 = cx.inp(op, 0)?;
                if !cx.vn(in0).is_constant() && cx.vn(in0).is_free() {
                    return Ok(false);
                }
                let rop = self.tm.new_op_replace(1, CpuiFloatInt2float, op);
                self.tm.op_set_output(rop, rvn);
                let newvar = self.tm.get_preexisting_varnode(cx.fd, in0);
                self.tm.op_set_input(rop, newvar, 0);
                Ok(true)
            }
            CpuiFloatFloat2float => {
                let in0 = cx.inp(op, 0)?;
                let (newvar, opc);
                if cx.vn(in0).is_constant() {
                    opc = CpuiCopy;
                    if cx.vn(in0).size() == self.precision {
                        newvar = self.tm.new_constant(self.precision, 0, cx.vn(in0).offset());
                    } else {
                        let Some(v) = self.set_replacement(cx, in0)? else {
                            return Ok(false); // unsupported float format
                        };
                        newvar = v; // converted the constant to the precision size
                    }
                } else {
                    if cx.vn(in0).is_free() {
                        return Ok(false);
                    }
                    opc = if cx.vn(in0).size() == self.precision { CpuiCopy } else { CpuiFloatFloat2float };
                    newvar = self.tm.get_preexisting_varnode(cx.fd, in0);
                }
                let rop = self.tm.new_op_replace(1, opc, op);
                self.tm.op_set_output(rop, rvn);
                self.tm.op_set_input(rop, newvar, 0);
                Ok(true)
            }
            _ => Ok(false), // everything else we abort
        }
    }

    /// Push the trace one hop from the placeholder on top of the worklist (`processNextWork`):
    /// back to the inputs of its defining op, then forward through the ops that read it.
    fn process_next_work(&mut self, cx: &Cx<'_, '_, '_>) -> CoreResult<bool> {
        let Some(rvn) = self.worklist.pop() else { return Ok(true) };
        if !self.trace_backward(cx, rvn)? {
            return Ok(false);
        }
        self.trace_forward(cx, rvn)
    }

    /// Trace the logical value as far as possible. The interpretation that the root holds a value of
    /// smaller precision is pushed through the data-flow; if it is inconsistent, or no terminating
    /// op is reached, `false` is returned. Otherwise the transform that makes the smaller precision
    /// the explicit size of the varnodes in the flow is ready for [`apply`](Self::apply). The
    /// function is not modified.
    ///
    /// # Errors
    /// The function is in an inconsistent state.
    pub fn do_trace(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<bool> {
        if !self.has_format {
            return Ok(false);
        }
        self.terminator_count = 0; // have seen no terminators
        let cx = Cx::new(fd, env);
        let mut retval = true;
        while !self.worklist.is_empty() {
            if !self.process_next_work(&cx)? {
                retval = false;
                break;
            }
        }
        self.tm.clear_varnode_marks();
        if !retval {
            return Ok(false);
        }
        Ok(self.terminator_count != 0) // must see at least one terminator
    }

    /// Apply the full transform to the function. Only call after a successful
    /// [`do_trace`](Self::do_trace).
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn apply(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.tm.apply(fd, env)
    }

    /// The number of bytes of precision of the logical flow.
    pub fn precision(&self) -> i32 {
        self.precision
    }
}

fn no_out() -> CoreError {
    CoreError::low("transform traced an op with no output")
}
