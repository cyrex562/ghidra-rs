//! `SubvariableFlow`: shrinking big varnodes that carry smaller logical values.
//!
//! Given a root varnode and the dimensions of a logical variable (a mask of bits within the root),
//! the trace follows the flow of the logical variable through its containing varnodes and builds a
//! subgraph of placeholders that parallels the original data-flow. [`do_replacement`] then
//! duplicates the subgraph as a new, separate piece of the function: ops are rewritten to
//! manipulate the logical value rather than its container, and the operations that pluck the logical
//! value out of the container become copies from the new subgraph, which frequently leaves the
//! operations on the containers as dead code.
//!
//! [`do_replacement`]: SubvariableFlow::do_replacement

use std::collections::{HashMap, VecDeque};

use crate::decompiler::core::address::{
    calc_mask, leastsigbit_set, mostsigbit_set, pcode_left, pcode_right, sign_extend_sized, Address,
};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::core::typeop::TypeOp;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Cx;

/// Placeholder node for a varnode holding a smaller logical value (`ReplaceVarnode`).
#[derive(Clone, Debug)]
struct ReplaceVarnode {
    /// The varnode being shrunk (`None` for a constant that did not come from a varnode).
    vn: Option<VarnodeId>,
    /// The new smaller varnode.
    replacement: Option<VarnodeId>,
    /// The bits making up the logical sub-variable.
    mask: u64,
    /// The value of a constant (when `vn` is `None` or constant).
    val: u64,
    /// The defining op of the new varnode.
    def: Option<usize>,
}

/// Placeholder node for an op operating on smaller logical values (`ReplaceOp`).
#[derive(Clone, Debug)]
struct ReplaceOp {
    /// The op being paralleled.
    op: OpId,
    /// The new op.
    replacement: Option<OpId>,
    opc: OpCode,
    numparams: usize,
    output: Option<usize>,
    input: Vec<Option<usize>>,
}

/// The possible kinds of patches on ops (`PatchRecord::patchtype`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PatchType {
    /// Turn the op into a `COPY` of the logical value.
    Copy,
    /// Turn the inputs of a compare op into logical values.
    Compare,
    /// Convert a `CALL`/`CALLIND`/`RETURN`/`BRANCHIND` parameter into the logical value.
    Parameter,
    /// Convert the op into something that copies/extends the logical value, adding zero bits.
    Extension,
    /// Convert an operator output to the logical value.
    Push,
    /// Zero extend the logical value into a `FLOAT_INT2FLOAT`.
    Int2Float,
}

/// An operation with a new logical value as (part of) its input, but whose output varnode is
/// unchanged (`PatchRecord`).
#[derive(Clone, Copy, Debug)]
struct PatchRecord {
    kind: PatchType,
    /// The op being affected.
    patch_op: OpId,
    /// The logical variable input.
    in1: usize,
    /// The optional second logical input.
    in2: usize,
    /// The slot being affected, or another parameter.
    slot: i32,
}

/// Shrinks big varnodes carrying smaller logical values (`SubvariableFlow`).
///
/// Build it with [`new`](Self::new), run [`do_trace`](Self::do_trace); if that returns `true`,
/// [`do_replacement`](Self::do_replacement) performs the transform.
#[derive(Clone, Debug)]
pub struct SubvariableFlow {
    /// Size of the logical data-flow in bytes.
    flowsize: i32,
    /// Number of bits in the logical variable.
    bitsize: i32,
    /// Have we tried to flow the logical value across `RETURN`s?
    returns_traversed: bool,
    /// Do we "know" the initial seed point must be a sub-variable?
    aggressive: bool,
    /// Check for logical variables that are always sign extended into their container.
    sextrestrictions: bool,
    /// `false` when the constructor rejected the request (C++ nulls `fd`).
    valid: bool,
    /// Map from original varnodes to the overlaying subgraph nodes.
    varmap: HashMap<VarnodeId, usize>,
    /// Storage for subgraph variable nodes (both the mapped ones and `newvarlist`).
    rvs: Vec<ReplaceVarnode>,
    /// Storage for subgraph op nodes.
    rops: Vec<ReplaceOp>,
    /// Operations getting patched (but with no flow through).
    patches: VecDeque<PatchRecord>,
    /// Subgraph variable nodes still needing to be traced.
    worklist: Vec<usize>,
    /// Number of instructions pulling out the logical value.
    pullcount: i32,
}

/// `Some((node, in_worklist))`, or `None` if the varnode cannot be made part of the subgraph.
type Replacement = Option<(usize, bool)>;

impl SubvariableFlow {
    /// Start a trace of the logical value in `root` (`SubvariableFlow` constructor).
    ///
    /// `mask` has a 1 bit for every bit of `root` that holds the logical value; `aggressive` is true
    /// to use less restrictive tests during the trace; `sext` assumes the logical value is sign
    /// extended into its container; `big` allows logical values of 8 bytes. A request that cannot
    /// give a logical variable (empty mask, more than 8 bytes, 8 bytes without `big`) is remembered
    /// and makes [`do_trace`](Self::do_trace) return `false`.
    ///
    /// # Errors
    /// The data-types of the function cannot be read.
    pub fn new(
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        root: VarnodeId,
        mask: u64,
        aggressive: bool,
        sext: bool,
        big: bool,
    ) -> CoreResult<SubvariableFlow> {
        let mut flow = SubvariableFlow {
            flowsize: 0,
            bitsize: 0,
            returns_traversed: false,
            aggressive,
            sextrestrictions: sext,
            valid: false,
            varmap: HashMap::new(),
            rvs: Vec::new(),
            rops: Vec::new(),
            patches: VecDeque::new(),
            worklist: Vec::new(),
            pullcount: 0,
        };
        if mask == 0 {
            return Ok(flow);
        }
        flow.bitsize = (mostsigbit_set(mask) - leastsigbit_set(mask)) + 1;
        flow.flowsize = match flow.bitsize {
            ..=8 => 1,
            9..=16 => 2,
            17..=24 => 3,
            25..=32 => 4,
            33..=64 if big => 8,
            _ => return Ok(flow),
        };
        flow.valid = true;
        flow.create_link(&Cx::new(fd, env), None, mask, 0, root)?;
        Ok(flow)
    }

    // ---- placeholders --------------------------------------------------------------------------

    /// `doesOrSet`: the slot of the constant if the `INT_OR` sets all bits in `mask`, else -1.
    fn does_or_set(cx: &Cx<'_, '_, '_>, orop: OpId, mask: u64) -> CoreResult<i32> {
        let index = if cx.vn(cx.inp(orop, 1)?).is_constant() { 1 } else { 0 };
        let c = cx.inp(orop, index)?;
        if !cx.vn(c).is_constant() {
            return Ok(-1);
        }
        let orval = cx.vn(c).offset();
        Ok(if mask & !orval == 0 { index as i32 } else { -1 }) // are all masked bits one
    }

    /// `doesAndClear`: the slot of the constant if the `INT_AND` clears all bits in `mask`, else -1.
    fn does_and_clear(cx: &Cx<'_, '_, '_>, andop: OpId, mask: u64) -> CoreResult<i32> {
        let index = if cx.vn(cx.inp(andop, 1)?).is_constant() { 1 } else { 0 };
        let c = cx.inp(andop, index)?;
        if !cx.vn(c).is_constant() {
            return Ok(-1);
        }
        let andval = cx.vn(c).offset();
        Ok(if mask & andval == 0 { index as i32 } else { -1 }) // are all masked bits zero
    }

    fn push_rv(&mut self, rv: ReplaceVarnode) -> usize {
        self.rvs.push(rv);
        self.rvs.len() - 1
    }

    /// Add `vn` as a node of the logical subgraph (`setReplacement`). Returns the node, which
    /// already existed if the varnode was seen before, and whether it must be traced further. `None`
    /// means the varnode cannot hold the logical value.
    fn set_replacement(&mut self, cx: &Cx<'_, '_, '_>, vn: VarnodeId, mask: u64) -> CoreResult<Replacement> {
        if let Some(&res) = self.varmap.get(&vn) {
            // already seen before
            if self.rvs[res].mask != mask {
                return Ok(None);
            }
            return Ok(Some((res, false)));
        }
        let v = cx.vn(vn);
        if v.is_constant() {
            if self.sextrestrictions {
                // check that vn is a sign extension
                let cval = v.offset();
                let smallval = cval & mask; // from its logical size
                let sextval = sign_extend_sized(smallval, self.flowsize, v.size()); // to its full size
                if sextval != cval {
                    return Ok(None);
                }
            }
            return Ok(Some((self.add_constant(None, mask, 0, cx, vn)?, false)));
        }
        if v.is_free() {
            return Ok(None); // abort
        }
        if v.is_addr_force() && v.size() != self.flowsize {
            return Ok(None);
        }
        if self.sextrestrictions {
            if v.size() != self.flowsize {
                if !self.aggressive && v.is_input() {
                    return Ok(None); // cannot assume input is sign extended
                }
                if v.is_persist() {
                    return Ok(None);
                }
            }
            if v.is_type_lock() && cx.metatype(vn) != Metatype::PartialStruct && cx.type_size(vn) != self.flowsize {
                return Ok(None);
            }
        } else {
            if self.bitsize >= 8 {
                // not a flag. If the logical variable is not a flag, don't consider the case where
                // multiple variables are packed into one location: always consider it one variable
                if !self.aggressive && (v.consume() & !mask) != 0 {
                    return Ok(None); // a use of the value outside the logical variable: the whole thing is a variable
                }
                if v.is_type_lock() && cx.metatype(vn) != Metatype::PartialStruct && cx.type_size(vn) != self.flowsize {
                    return Ok(None);
                }
            }
            if v.is_input() {
                // inputs must come in from the right register/memory
                if self.bitsize < 8 {
                    return Ok(None); // don't create an input flag
                }
                if mask & 1 == 0 {
                    return Ok(None); // don't create a unique input
                }
                // The check above that disallows packed variables must be applied, or the mechanism
                // used for inputs would give spurious temporary inputs
            }
        }
        let mut res = ReplaceVarnode { vn: Some(vn), replacement: None, mask, val: 0, def: None };
        let mut inworklist = true;
        // check if vn already represents the logical variable being traced
        if v.size() == self.flowsize {
            if mask == calc_mask(self.flowsize) {
                inworklist = false;
                res.replacement = Some(vn);
            } else if mask == 1 && v.is_written() && v.def().is_some_and(|d| cx.op(d).is_bool_output()) {
                inworklist = false;
                res.replacement = Some(vn);
            }
        }
        let id = self.push_rv(res);
        self.varmap.insert(vn, id);
        Ok(Some((id, inworklist)))
    }

    /// Create the op node that defines `outrvn` (`createOp`); the existing one if there is one.
    fn create_op(&mut self, cx: &Cx<'_, '_, '_>, opc: OpCode, numparam: usize, outrvn: usize) -> CoreResult<usize> {
        if let Some(def) = self.rvs[outrvn].def {
            return Ok(def);
        }
        let vn = self.rvs[outrvn].vn.ok_or_else(|| CoreError::low("subflow output node has no varnode"))?;
        let op = cx.vn(vn).def().ok_or_else(|| CoreError::low("subflow output node is not written"))?;
        self.rops.push(ReplaceOp { op, replacement: None, opc, numparams: numparam, output: Some(outrvn), input: Vec::new() });
        let id = self.rops.len() - 1;
        self.rvs[outrvn].def = Some(id);
        Ok(id)
    }

    /// Create an op node given one of its input nodes (`createOpDown`).
    fn create_op_down(&mut self, opc: OpCode, numparam: usize, op: OpId, inrvn: usize, slot: usize) -> usize {
        let mut input = vec![None; slot + 1];
        input[slot] = Some(inrvn);
        self.rops.push(ReplaceOp { op, replacement: None, opc, numparams: numparam, output: None, input });
        self.rops.len() - 1
    }

    /// Set input `slot` of the op node `rop`, growing its input list as needed.
    fn set_rop_input(&mut self, rop: usize, slot: usize, rvn: usize) {
        let input = &mut self.rops[rop].input;
        if input.len() <= slot {
            input.resize(slot + 1, None);
        }
        input[slot] = Some(rvn);
    }

    fn push_patch(&mut self, kind: PatchType, patch_op: OpId, in1: usize, in2: usize, slot: i32) {
        self.patches.push_back(PatchRecord { kind, patch_op, in1, in2, slot });
    }

    // ---- terminal tests ------------------------------------------------------------------------

    /// Can `rvn` act as a parameter of the `CALL` `op` (`tryCallPull`)? If the call does not lock the
    /// parameter size, a patch lets the call take the smaller logical value.
    fn try_call_pull(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: usize, slot: usize) -> CoreResult<bool> {
        if slot == 0 {
            return Ok(false);
        }
        let rv = &self.rvs[rvn];
        let vn = rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?;
        if !self.aggressive && (cx.vn(vn).consume() & !rv.mask) != 0 {
            return Ok(false); // something outside the mask is consumed: don't truncate
        }
        let Some(fc) = cx.fd.get_call_specs(op, cx.env.arch.spaces()) else { return Ok(false) };
        let Some(spec) = cx.fd.call_spec(fc) else { return Ok(false) };
        if spec.is_input_active() {
            return Ok(false); // don't trim while in the middle of figuring out params
        }
        if spec.proto().is_input_locked(&cx.env) && !spec.proto().is_dotdotdot() {
            return Ok(false);
        }
        self.push_patch(PatchType::Parameter, op, rvn, 0, slot as i32);
        self.pullcount += 1; // a true terminal modification
        Ok(true)
    }

    /// Can `rvn` act as the return value of the `RETURN` `op` (`tryReturnPull`)?
    fn try_return_pull(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: usize, slot: usize) -> CoreResult<bool> {
        if slot == 0 {
            return Ok(false); // don't deal with the actual return address container
        }
        if cx.fd.func_proto().is_output_locked(&cx.env) {
            return Ok(false);
        }
        let (vn, mask) = (self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?, self.rvs[rvn].mask);
        if !self.aggressive && (cx.vn(vn).consume() & !mask) != 0 {
            return Ok(false); // something outside the mask is consumed: don't truncate
        }
        if !self.returns_traversed {
            // To truncate a return variable we must propagate the logical size to every other
            // return variable, so there is still a single return value type
            let returns: Vec<OpId> = cx.fd.graph.ir.obank.iter_opcode(OpCode::CpuiReturn).collect();
            for retop in returns {
                if cx.op(retop).halt_type() != 0 {
                    continue; // artificial halt
                }
                let retvn = cx.inp(retop, slot)?;
                let Some((rep, inworklist)) = self.set_replacement(cx, retvn, mask)? else {
                    return Ok(false);
                };
                if inworklist {
                    self.worklist.push(rep);
                } else if cx.vn(retvn).is_constant() && retop != op {
                    // the trace won't revisit this RETURN, so the patch is generated now
                    self.push_patch(PatchType::Parameter, retop, rep, 0, slot as i32);
                    self.pullcount += 1;
                }
            }
            self.returns_traversed = true;
        }
        self.push_patch(PatchType::Parameter, op, rvn, 0, slot as i32);
        self.pullcount += 1; // a true terminal modification
        Ok(true)
    }

    /// Can `rvn` act as the created value of the `INDIRECT`/call output `op` (`tryCallReturnPush`)?
    fn try_call_return_push(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: usize) -> CoreResult<bool> {
        let rv = &self.rvs[rvn];
        let vn = rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?;
        if !self.aggressive && (cx.vn(vn).consume() & !rv.mask) != 0 {
            return Ok(false);
        }
        if rv.mask & 1 == 0 {
            return Ok(false); // the logical value must be the least significant part
        }
        if self.bitsize < 8 {
            return Ok(false); // the logical value must be at least a byte
        }
        let Some(fc) = cx.fd.get_call_specs(op, cx.env.arch.spaces()) else { return Ok(false) };
        let Some(spec) = cx.fd.call_spec(fc) else { return Ok(false) };
        if spec.proto().is_output_locked(&cx.env) {
            return Ok(false);
        }
        if spec.is_output_active() {
            return Ok(false); // don't trim while in the middle of figuring out the return value
        }
        self.add_push(op, rvn);
        Ok(true) // this is a push, not a pull: pullcount is unchanged
    }

    /// Can `rvn` act as the switch variable of the `BRANCHIND` `op` (`trySwitchPull`)?
    fn try_switch_pull(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: usize) -> CoreResult<bool> {
        let rv = &self.rvs[rvn];
        let vn = rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?;
        if rv.mask & 1 == 0 {
            return Ok(false); // the logical value must be justified
        }
        if (cx.vn(vn).consume() & !rv.mask) != 0 {
            return Ok(false); // something outside the mask is consumed: we can't trim
        }
        self.push_patch(PatchType::Parameter, op, rvn, 0, 0);
        self.pullcount += 1; // a true terminal modification
        Ok(true)
    }

    /// Does `rvn` flow naturally into the terminal `FLOAT_INT2FLOAT` `op` (`tryInt2FloatPull`)? The
    /// original flow must pad the logical value with zero bits so the conversion is unsigned.
    fn try_int2float_pull(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, rvn: usize) -> CoreResult<bool> {
        let rv = &self.rvs[rvn];
        let vn = rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?;
        let v = cx.vn(vn);
        if rv.mask & 1 == 0 {
            return Ok(false); // the logical value must be justified
        }
        if (v.nz_mask() & !rv.mask) != 0 {
            return Ok(false); // everything outside the logical value must be zero
        }
        if v.size() == self.flowsize {
            return Ok(false); // there must be some (zero) extension
        }
        let mut pull_modification = true;
        if let Some(def) = v.def().filter(|_| v.is_written()) {
            if cx.op(def).code() == OpCode::CpuiIntZext
                && v.size() == TypeOp::preferred_zext_size(self.flowsize)
                && v.lone_descend() == Some(op)
            {
                // The INT_ZEXT -> FLOAT_INT2FLOAT already has the correct form, so this patch does not
                // count as a modification: another terminal patch is needed for do_trace to succeed
                pull_modification = false;
            }
        }
        self.push_patch(PatchType::Int2Float, op, rvn, 0, 0);
        if pull_modification {
            self.pullcount += 1;
        }
        Ok(true)
    }

    // ---- tracing -------------------------------------------------------------------------------

    /// Trace the logical value forward through the descendants of `rvn` (`traceForward`).
    fn trace_forward(&mut self, cx: &Cx<'_, '_, '_>, rvn: usize) -> CoreResult<bool> {
        use OpCode::*;
        let (vn, mask) = (self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?, self.rvs[rvn].mask);
        let (mut dcount, mut hcount, mut callcount) = (0, 0, 0);
        let descend = cx.descend(vn);
        for (pos, &op) in descend.iter().enumerate() {
            let outvn = cx.op(op).output();
            if let Some(o) = outvn {
                if self.varmap.contains_key(&o) && !cx.op(op).is_call() {
                    continue;
                }
            }
            dcount += 1; // count this descendant
            let mut slot = cx.slot(op, vn)?;
            let code = cx.op(op).code();
            match code {
                CpuiCopy | CpuiMultiequal | CpuiIntNegate | CpuiIntXor => {
                    let rop = self.create_op_down(code, cx.op(op).num_input(), op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntOr => {
                    if Self::does_or_set(cx, op, mask)? != -1 {
                        continue; // subvar set to 1s, truncate flow
                    }
                    let rop = self.create_op_down(CpuiIntOr, 2, op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntAnd => {
                    let c = cx.inp(op, 1)?;
                    let out = outvn.ok_or_else(no_out)?;
                    if cx.vn(c).is_constant() && cx.vn(c).offset() == mask {
                        if cx.vn(out).size() == self.flowsize && (mask & 1) != 0 {
                            self.add_terminal_patch(op, rvn);
                            hcount += 1;
                            continue;
                        }
                        // is the small variable getting zero padded into something that is fully consumed?
                        let consume = cx.vn(out).consume();
                        if !self.aggressive && (consume & mask) != consume {
                            self.add_extension_patch(cx, rvn, op, -1);
                            hcount += 1;
                            continue;
                        }
                    }
                    if Self::does_and_clear(cx, op, mask)? != -1 {
                        continue; // subvar set to zero, truncate flow
                    }
                    let rop = self.create_op_down(CpuiIntAnd, 2, op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, out)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntZext | CpuiIntSext => {
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntMult => {
                    if mask & 1 == 0 {
                        return Ok(false); // cannot account for carry
                    }
                    let other = cx.inp(op, 1 - slot)?;
                    let mut sa = leastsigbit_set(cx.vn(other).nz_mask());
                    if sa < 0 {
                        return Ok(false); // the other factor is known to be zero: leave it to the simplification rules
                    }
                    sa &= !7; // should be the nearest multiple of 8
                    if self.bitsize + sa > 8 * cx.vn(vn).size() {
                        return Ok(false);
                    }
                    let rop = self.create_op_down(CpuiIntMult, 2, op, rvn, slot);
                    if !self.create_link(cx, Some(rop), pcode_left(mask, sa), -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntDiv | CpuiIntRem => {
                    if mask & 1 == 0 {
                        return Ok(false); // the logical value must be the least significant bits
                    }
                    if self.bitsize & 7 != 0 {
                        return Ok(false); // must be a whole number of bytes
                    }
                    if !cx.is_zero_extended(cx.inp(op, 0)?, self.flowsize) {
                        return Ok(false);
                    }
                    if !cx.is_zero_extended(cx.inp(op, 1)?, self.flowsize) {
                        return Ok(false);
                    }
                    let rop = self.create_op_down(code, 2, op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntAdd => {
                    if mask & 1 == 0 {
                        return Ok(false); // cannot account for carry
                    }
                    let rop = self.create_op_down(CpuiIntAdd, 2, op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntLeft => {
                    if slot == 1 {
                        // the logical flow is into the shift amount
                        if mask & 1 == 0 {
                            return Ok(false); // cannot account for the effect of extraneous bits
                        }
                        if self.bitsize < 8 {
                            return Ok(false);
                        }
                        // Truncating to the logical value could have an effect if non-zero bits were
                        // dropped, but then the shift amount was > 255 and the result undefined
                        self.add_terminal_patch_same_op(op, rvn, slot as i32);
                        hcount += 1;
                        continue;
                    }
                    let shift = cx.inp(op, 1)?;
                    if !cx.vn(shift).is_constant() {
                        return Ok(false); // dynamic shift
                    }
                    let sa = cx.vn(shift).offset() as i32;
                    if sa >= 64 {
                        return Ok(false); // beyond the precision of the mask
                    }
                    let out = outvn.ok_or_else(no_out)?;
                    let newmask = pcode_left(mask, sa) & calc_mask(cx.vn(out).size());
                    if newmask == 0 {
                        continue; // subvar is cleared, truncate flow
                    }
                    if mask != pcode_right(newmask, sa) {
                        return Ok(false); // subvar is clipped
                    }
                    // is the small variable getting zero padded into something consumed beyond the variable?
                    if (mask & 1) != 0
                        && sa + self.bitsize == 8 * cx.vn(out).size()
                        && (cx.vn(out).consume() & !newmask) != 0
                    {
                        self.add_extension_patch(cx, rvn, op, sa);
                        hcount += 1;
                        continue;
                    }
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), newmask, -1, out)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntRight | CpuiIntSright => {
                    if slot == 1 {
                        // the logical flow is into the shift amount
                        if mask & 1 == 0 {
                            return Ok(false);
                        }
                        if self.bitsize < 8 {
                            return Ok(false);
                        }
                        self.add_terminal_patch_same_op(op, rvn, slot as i32);
                        hcount += 1;
                        continue;
                    }
                    let shift = cx.inp(op, 1)?;
                    if !cx.vn(shift).is_constant() {
                        return Ok(false);
                    }
                    let sa = cx.vn(shift).offset() as i32;
                    let newmask = if sa >= 64 { 0 } else { mask >> sa };
                    if newmask == 0 {
                        if code == CpuiIntRight {
                            continue; // subvar does not pass through, truncate flow
                        }
                        return Ok(false);
                    }
                    if mask != pcode_left(newmask, sa) {
                        return Ok(false);
                    }
                    let out = outvn.ok_or_else(no_out)?;
                    if cx.vn(out).size() == self.flowsize
                        && (newmask & 1) == 1
                        && cx.vn(cx.inp(op, 0)?).nz_mask() == mask
                    {
                        self.add_terminal_patch(op, rvn);
                        hcount += 1;
                        continue;
                    }
                    // is the small variable getting zero padded into something consumed beyond the variable?
                    if (newmask & 1) == 1
                        && sa + self.bitsize == 8 * cx.vn(out).size()
                        && (cx.vn(out).consume() & !newmask) != 0
                    {
                        self.add_extension_patch(cx, rvn, op, 0);
                        hcount += 1;
                        continue;
                    }
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), newmask, -1, out)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiSubpiece => {
                    let sa = (cx.vn(cx.inp(op, 1)?).offset() as i32).wrapping_mul(8);
                    if sa >= 64 {
                        continue;
                    }
                    let out = outvn.ok_or_else(no_out)?;
                    let newmask = pcode_right(mask, sa) & calc_mask(cx.vn(out).size());
                    if newmask == 0 {
                        continue; // subvar is set to zero, truncate flow
                    }
                    if mask != pcode_left(newmask, sa) {
                        // some kind of truncation of the logical value
                        if self.flowsize > (sa / 8) + cx.vn(out).size() && (mask & 1) != 0 {
                            // only a piece of the logical value remains
                            self.add_terminal_patch_same_op(op, rvn, 0);
                            hcount += 1;
                            continue;
                        }
                        return Ok(false);
                    }
                    if (newmask & 1) != 0 && cx.vn(out).size() == self.flowsize {
                        self.add_terminal_patch(op, rvn);
                        hcount += 1;
                        continue;
                    }
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), newmask, -1, out)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiPiece => {
                    let newmask = if vn == cx.inp(op, 0)? {
                        pcode_left(mask, 8 * cx.vn(cx.inp(op, 1)?).size())
                    } else {
                        mask
                    };
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), newmask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntLess | CpuiIntLessequal => {
                    let other = cx.inp(op, 1 - slot)?; // the OTHER side of the comparison
                    let nz = cx.vn(vn).nz_mask();
                    if !self.aggressive && (nz | mask) != mask {
                        return Ok(false); // everything but the logical variable must be zero (unless aggressive)
                    }
                    if cx.vn(other).is_constant() {
                        if (mask | cx.vn(other).offset()) != mask {
                            return Ok(false); // must compare only bits of the logical variable
                        }
                    } else if !self.aggressive && (mask | cx.vn(other).nz_mask()) != mask {
                        return Ok(false); // unused bits of the other side must be zero
                    }
                    if !self.create_compare_bridge(cx, op, rvn, slot, other)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntNotequal | CpuiIntEqual => {
                    let other = cx.inp(op, 1 - slot)?; // the OTHER side of the comparison
                    if self.bitsize != 1 {
                        let nz = cx.vn(vn).nz_mask();
                        if !self.aggressive && (nz | mask) != mask {
                            return Ok(false);
                        }
                        if cx.vn(other).is_constant() {
                            if (mask | cx.vn(other).offset()) != mask {
                                return Ok(false); // not comparing to just bits of the logical variable
                            }
                        } else if !self.aggressive && (mask | cx.vn(other).nz_mask()) != mask {
                            return Ok(false); // unused bits must be zero
                        }
                        if !self.create_compare_bridge(cx, op, rvn, slot, other)? {
                            return Ok(false);
                        }
                    } else {
                        // movement of boolean variables
                        if !cx.vn(other).is_constant() {
                            return Ok(false);
                        }
                        let newmask = cx.vn(vn).nz_mask();
                        if newmask != mask {
                            return Ok(false);
                        }
                        let cval = cx.vn(cx.inp(op, 1 - slot)?).offset();
                        let mut booldir = if cval == 0 {
                            true
                        } else if cval == newmask {
                            false
                        } else {
                            return Ok(false);
                        };
                        if code == CpuiIntEqual {
                            booldir = !booldir;
                        }
                        if booldir {
                            self.add_terminal_patch(op, rvn);
                        } else {
                            let rop = self.create_op_down(CpuiBoolNegate, 1, op, rvn, 0);
                            let newout = self.create_new_out(rop, 1);
                            self.add_terminal_patch(op, newout);
                        }
                    }
                    hcount += 1;
                }
                CpuiCall | CpuiCallind => {
                    callcount += 1;
                    if callcount > 1 {
                        slot = cx
                            .op(op)
                            .get_repeat_slot(op, vn, slot, pos, &cx.fd.graph.ir.vbank)
                            .ok_or_else(|| CoreError::low("repeated call parameter has no slot"))?;
                    }
                    if !self.try_call_pull(cx, op, rvn, slot)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiReturn => {
                    if !self.try_return_pull(cx, op, rvn, slot)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiBranchind => {
                    if !self.try_switch_pull(cx, op, rvn)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiBoolNegate | CpuiBoolAnd | CpuiBoolOr | CpuiBoolXor => {
                    if self.bitsize != 1 {
                        return Ok(false);
                    }
                    if mask != 1 {
                        return Ok(false);
                    }
                    self.add_boolean_patch(op, rvn, slot as i32);
                }
                CpuiFloatInt2float => {
                    if !self.try_int2float_pull(cx, op, rvn)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiCbranch => {
                    if self.bitsize != 1 || slot != 1 {
                        return Ok(false);
                    }
                    if mask != 1 {
                        return Ok(false);
                    }
                    self.add_boolean_patch(op, rvn, 1);
                    hcount += 1;
                }
                _ => return Ok(false),
            }
        }
        if dcount != hcount {
            // must account for all descendants of an input
            if cx.vn(vn).is_input() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Trace the logical value backward through the defining op of `rvn` (`traceBackward`).
    fn trace_backward(&mut self, cx: &Cx<'_, '_, '_>, rvn: usize) -> CoreResult<bool> {
        use OpCode::*;
        let (vn, mask) = (self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?, self.rvs[rvn].mask);
        let Some(op) = cx.vn(vn).def() else { return Ok(true) }; // if vn is an input
        let code = cx.op(op).code();
        match code {
            CpuiCopy | CpuiMultiequal | CpuiIntNegate | CpuiIntXor => {
                let n = cx.op(op).num_input();
                let rop = self.create_op(cx, code, n, rvn)?;
                for i in 0..n {
                    // same inputs and mask
                    if !self.create_link(cx, Some(rop), mask, i as i32, cx.inp(op, i)?)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            CpuiIntAnd | CpuiIntOr => {
                let sa = if code == CpuiIntAnd {
                    Self::does_and_clear(cx, op, mask)?
                } else {
                    Self::does_or_set(cx, op, mask)?
                };
                if sa != -1 {
                    let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                    self.add_constant(Some(rop), mask, 0, cx, cx.inp(op, sa as usize)?)?;
                } else {
                    let rop = self.create_op(cx, code, 2, rvn)?;
                    if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    if !self.create_link(cx, Some(rop), mask, 1, cx.inp(op, 1)?)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            CpuiIntZext | CpuiIntSext => {
                let in0 = cx.inp(op, 0)?;
                if (mask & calc_mask(cx.vn(in0).size())) != mask {
                    if (mask & 1) != 0 && self.flowsize > cx.vn(in0).size() {
                        self.add_push(op, rvn);
                        return Ok(true);
                    }
                    // otherwise check if the subvariable comes through the extension: fall out
                } else {
                    let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                    if !self.create_link(cx, Some(rop), mask, 0, in0)? {
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }
            CpuiIntAdd => {
                if mask & 1 != 0 {
                    // (without bit 0 the carry cannot be accounted for)
                    let rop = if mask == 1 {
                        self.create_op(cx, CpuiIntXor, 2, rvn)? // single bit add
                    } else {
                        self.create_op(cx, CpuiIntAdd, 2, rvn)?
                    };
                    if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    if !self.create_link(cx, Some(rop), mask, 1, cx.inp(op, 1)?)? {
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }
            CpuiIntLeft => {
                let shift = cx.inp(op, 1)?;
                if cx.vn(shift).is_constant() {
                    let sa = cx.vn(shift).offset() as i32;
                    let newmask = if sa >= 64 { 0 } else { mask >> sa }; // what the mask looks like before the shift
                    if newmask == 0 {
                        // the subvariable is filled with a shifted zero
                        let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                        self.add_new_constant(Some(rop), 0, 0);
                        return Ok(true);
                    }
                    if pcode_left(newmask, sa) == mask {
                        let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                        if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                    if mask & 1 == 0 {
                        return Ok(false); // can't assume zeroes are shifted into the least significant bits
                    }
                    let rop = self.create_op(cx, CpuiIntLeft, 2, rvn)?;
                    if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    // preserve the shift amount
                    self.add_constant(Some(rop), calc_mask(cx.vn(shift).size()), 1, cx, shift)?;
                    return Ok(true);
                }
            }
            CpuiIntRight => {
                let shift = cx.inp(op, 1)?;
                if cx.vn(shift).is_constant() {
                    let sa = cx.vn(shift).offset() as i32;
                    if sa < 64 {
                        let newmask = pcode_left(mask, sa) & calc_mask(cx.vn(cx.inp(op, 0)?).size());
                        if newmask == 0 {
                            // the subvariable is filled with a shifted zero
                            let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                            self.add_new_constant(Some(rop), 0, 0);
                            return Ok(true);
                        }
                        if pcode_right(newmask, sa) == mask {
                            let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                            if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                                return Ok(false);
                            }
                            return Ok(true);
                        } // otherwise the subvariable is truncated by the shift
                    }
                }
            }
            CpuiIntSright => {
                let shift = cx.inp(op, 1)?;
                if cx.vn(shift).is_constant() {
                    let sa = cx.vn(shift).offset() as i32;
                    if sa < 64 {
                        let newmask = pcode_left(mask, sa) & calc_mask(cx.vn(cx.inp(op, 0)?).size());
                        if pcode_right(newmask, sa) == mask {
                            let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                            if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                                return Ok(false);
                            }
                            return Ok(true);
                        } // otherwise the subvariable is truncated by the shift
                    }
                }
            }
            CpuiIntMult => {
                let sa = leastsigbit_set(mask);
                if sa != 0 {
                    let sa2 = leastsigbit_set(cx.vn(cx.inp(op, 1)?).nz_mask());
                    if sa2 < sa {
                        return Ok(false); // cannot deal with carries into the logical multiply
                    }
                    let newmask = pcode_right(mask, sa);
                    let rop = self.create_op(cx, CpuiIntMult, 2, rvn)?;
                    if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    if !self.create_link(cx, Some(rop), mask, 1, cx.inp(op, 1)?)? {
                        return Ok(false);
                    }
                } else {
                    let rop = if mask == 1 {
                        self.create_op(cx, CpuiIntAnd, 2, rvn)? // single bit multiply
                    } else {
                        self.create_op(cx, CpuiIntMult, 2, rvn)?
                    };
                    if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    if !self.create_link(cx, Some(rop), mask, 1, cx.inp(op, 1)?)? {
                        return Ok(false);
                    }
                }
                return Ok(true);
            }
            CpuiIntDiv | CpuiIntRem => {
                if mask & 1 == 0 {
                    return Ok(false);
                }
                if self.bitsize & 7 != 0 {
                    return Ok(false); // must be a whole number of bytes
                }
                if !cx.is_zero_extended(cx.inp(op, 0)?, self.flowsize) {
                    return Ok(false);
                }
                if !cx.is_zero_extended(cx.inp(op, 1)?, self.flowsize) {
                    return Ok(false);
                }
                let rop = self.create_op(cx, code, 2, rvn)?;
                if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                    return Ok(false);
                }
                if !self.create_link(cx, Some(rop), mask, 1, cx.inp(op, 1)?)? {
                    return Ok(false);
                }
                return Ok(true);
            }
            CpuiSubpiece => {
                let sa = (cx.vn(cx.inp(op, 1)?).offset() as i32).wrapping_mul(8);
                let newmask = pcode_left(mask, sa);
                let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                    return Ok(false);
                }
                return Ok(true);
            }
            CpuiPiece => {
                let in1 = cx.inp(op, 1)?;
                if (mask & calc_mask(cx.vn(in1).size())) == mask {
                    let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                    if !self.create_link(cx, Some(rop), mask, 0, in1)? {
                        return Ok(false);
                    }
                    return Ok(true);
                }
                let sa = cx.vn(in1).size() * 8;
                let newmask = pcode_right(mask, sa);
                if pcode_left(newmask, sa) == mask {
                    let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                    if !self.create_link(cx, Some(rop), newmask, 0, cx.inp(op, 0)?)? {
                        return Ok(false);
                    }
                    return Ok(true);
                }
            }
            CpuiCall | CpuiCallind => {
                if self.try_call_return_push(cx, op, rvn)? {
                    return Ok(true);
                }
            }
            CpuiIntEqual | CpuiIntNotequal | CpuiIntSless | CpuiIntSlessequal | CpuiIntLess | CpuiIntLessequal
            | CpuiIntCarry | CpuiIntScarry | CpuiIntSborrow | CpuiBoolNegate | CpuiBoolXor | CpuiBoolAnd
            | CpuiBoolOr | CpuiFloatEqual | CpuiFloatNotequal | CpuiFloatLessequal | CpuiFloatNan => {
                // The mask won't be 1, because set_replacement takes care of it
                if mask & 1 == 0 {
                    // the variable is filled with zero
                    let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                    self.add_new_constant(Some(rop), 0, 0);
                    return Ok(true);
                } // otherwise not normal variable flow
            }
            _ => {} // everything else we abort
        }
        Ok(false)
    }

    /// Trace the logical value forward assuming it is always sign extended into its container
    /// (`traceForwardSext`).
    fn trace_forward_sext(&mut self, cx: &Cx<'_, '_, '_>, rvn: usize) -> CoreResult<bool> {
        use OpCode::*;
        let (vn, mask) = (self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?, self.rvs[rvn].mask);
        let (mut dcount, mut hcount, mut callcount) = (0, 0, 0);
        let descend = cx.descend(vn);
        for (pos, &op) in descend.iter().enumerate() {
            let outvn = cx.op(op).output();
            if let Some(o) = outvn {
                if self.varmap.contains_key(&o) && !cx.op(op).is_call() {
                    continue;
                }
            }
            dcount += 1;
            let mut slot = cx.slot(op, vn)?;
            let code = cx.op(op).code();
            match code {
                CpuiCopy | CpuiMultiequal | CpuiIntNegate | CpuiIntXor | CpuiIntOr | CpuiIntAnd => {
                    let rop = self.create_op_down(code, cx.op(op).num_input(), op, rvn, slot);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntSext => {
                    // the extended logical variable goes into an even larger container
                    let rop = self.create_op_down(CpuiCopy, 1, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiIntSright => {
                    let shift = cx.inp(op, 1)?;
                    if !cx.vn(shift).is_constant() {
                        return Ok(false); // right now we only deal with constant shifts
                    }
                    let rop = self.create_op_down(CpuiIntSright, 2, op, rvn, 0);
                    if !self.create_link(cx, Some(rop), mask, -1, outvn.ok_or_else(no_out)?)? {
                        return Ok(false); // keep the same mask size
                    }
                    self.add_constant(Some(rop), calc_mask(cx.vn(shift).size()), 1, cx, shift)?; // preserve the shift amount
                    hcount += 1;
                }
                CpuiSubpiece => {
                    if cx.vn(cx.inp(op, 1)?).offset() != 0 {
                        return Ok(false); // only allow proper truncation
                    }
                    let out = outvn.ok_or_else(no_out)?;
                    if cx.vn(out).size() > self.flowsize {
                        return Ok(false);
                    }
                    if cx.vn(out).size() == self.flowsize {
                        self.add_terminal_patch(op, rvn); // termination of flow, convert the SUBPIECE to a COPY
                    } else {
                        self.add_terminal_patch_same_op(op, rvn, 0); // termination of flow, the SUBPIECE truncates even more
                    }
                    hcount += 1;
                }
                CpuiIntLess | CpuiIntLessequal | CpuiIntSless | CpuiIntSlessequal | CpuiIntEqual | CpuiIntNotequal => {
                    // unsigned comparisons are equivalent at the two sizes on sign extended values, and
                    // everything works if both sides are sign extended
                    let other = cx.inp(op, 1 - slot)?; // the OTHER side of the comparison
                    if !self.create_compare_bridge(cx, op, rvn, slot, other)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiCall | CpuiCallind => {
                    callcount += 1;
                    if callcount > 1 {
                        slot = cx
                            .op(op)
                            .get_repeat_slot(op, vn, slot, pos, &cx.fd.graph.ir.vbank)
                            .ok_or_else(|| CoreError::low("repeated call parameter has no slot"))?;
                    }
                    if !self.try_call_pull(cx, op, rvn, slot)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiReturn => {
                    if !self.try_return_pull(cx, op, rvn, slot)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                CpuiBranchind => {
                    if !self.try_switch_pull(cx, op, rvn)? {
                        return Ok(false);
                    }
                    hcount += 1;
                }
                _ => return Ok(false),
            }
        }
        if dcount != hcount && cx.vn(vn).is_input() {
            return Ok(false); // must account for all descendants of an input
        }
        Ok(true)
    }

    /// Trace the logical value backward through its defining op, assuming sign extension
    /// (`traceBackwardSext`).
    fn trace_backward_sext(&mut self, cx: &Cx<'_, '_, '_>, rvn: usize) -> CoreResult<bool> {
        use OpCode::*;
        let (vn, mask) = (self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?, self.rvs[rvn].mask);
        let Some(op) = cx.vn(vn).def() else { return Ok(true) }; // if vn is an input
        let code = cx.op(op).code();
        match code {
            CpuiCopy | CpuiMultiequal | CpuiIntNegate | CpuiIntXor | CpuiIntAnd | CpuiIntOr => {
                let n = cx.op(op).num_input();
                let rop = self.create_op(cx, code, n, rvn)?;
                for i in 0..n {
                    // same inputs and mask
                    if !self.create_link(cx, Some(rop), mask, i as i32, cx.inp(op, i)?)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            CpuiIntZext => {
                if cx.vn(cx.inp(op, 0)?).size() < self.flowsize {
                    // zero extension from a smaller size still acts as a signed extension
                    self.add_push(op, rvn);
                    return Ok(true);
                }
                Ok(false)
            }
            CpuiIntSext => {
                if self.flowsize != cx.vn(cx.inp(op, 0)?).size() {
                    return Ok(false);
                }
                let rop = self.create_op(cx, CpuiCopy, 1, rvn)?;
                Ok(self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)?)
            }
            CpuiIntSright => {
                // A sign-extended logical value is arithmetically right-shifted: replace it with the
                // logical value, keeping the same shift amount
                let shift = cx.inp(op, 1)?;
                if !cx.vn(shift).is_constant() {
                    return Ok(false);
                }
                let rop = self.create_op(cx, CpuiIntSright, 2, rvn)?;
                if !self.create_link(cx, Some(rop), mask, 0, cx.inp(op, 0)?)? {
                    return Ok(false); // keep the same mask
                }
                if self.rops[rop].input.len() == 1 {
                    self.add_constant(Some(rop), calc_mask(cx.vn(shift).size()), 1, cx, shift)?; // preserve the shift amount
                }
                Ok(true)
            }
            CpuiCall | CpuiCallind => Ok(self.try_call_return_push(cx, op, rvn)?),
            _ => Ok(false),
        }
    }

    /// Add `vn` to the subgraph as input `slot` of the op node `rop` (`createLink`); `slot` -1 makes it
    /// the output. Returns `false` if the logical value cannot be lined up with a node.
    fn create_link(&mut self, cx: &Cx<'_, '_, '_>, rop: Option<usize>, mask: u64, slot: i32, vn: VarnodeId) -> CoreResult<bool> {
        let Some((rep, inworklist)) = self.set_replacement(cx, vn, mask)? else { return Ok(false) };
        if let Some(rop) = rop {
            if slot == -1 {
                self.rops[rop].output = Some(rep);
                self.rvs[rep].def = Some(rop);
            } else {
                self.set_rop_input(rop, slot as usize, rep);
            }
        }
        if inworklist {
            self.worklist.push(rep);
        }
        Ok(true)
    }

    /// Extend the subgraph through the comparison `op` (`createCompareBridge`): the other side
    /// `othervn` becomes a logical value and a patch is made for the comparison.
    fn create_compare_bridge(
        &mut self,
        cx: &Cx<'_, '_, '_>,
        op: OpId,
        inrvn: usize,
        slot: usize,
        othervn: VarnodeId,
    ) -> CoreResult<bool> {
        let Some((rep, inworklist)) = self.set_replacement(cx, othervn, self.rvs[inrvn].mask)? else {
            return Ok(false);
        };
        if slot == 0 {
            self.add_compare_patch(inrvn, rep, op);
        } else {
            self.add_compare_patch(rep, inrvn, op);
        }
        if inworklist {
            self.worklist.push(rep);
        }
        Ok(true)
    }

    /// Add a constant node to the subgraph (`addConstant`): `constvn` as input `slot` of `rop`.
    fn add_constant(
        &mut self,
        rop: Option<usize>,
        mask: u64,
        slot: usize,
        cx: &Cx<'_, '_, '_>,
        constvn: VarnodeId,
    ) -> CoreResult<usize> {
        // calculate the actual constant value
        let sa = leastsigbit_set(mask);
        let val = pcode_right(mask & cx.vn(constvn).offset(), sa);
        let res = self.push_rv(ReplaceVarnode { vn: Some(constvn), replacement: None, mask, val, def: None });
        if let Some(rop) = rop {
            self.set_rop_input(rop, slot, res);
        }
        Ok(res)
    }

    /// Add a new constant node that is not a constant of the original graph (`addNewConstant`).
    fn add_new_constant(&mut self, rop: Option<usize>, slot: usize, val: u64) -> usize {
        let res = self.push_rv(ReplaceVarnode { vn: None, replacement: None, mask: 0, val, def: None });
        if let Some(rop) = rop {
            self.set_rop_input(rop, slot, res);
        }
        res
    }

    /// Create a new, non-shadowing node as the output of `rop` (`createNewOut`).
    fn create_new_out(&mut self, rop: usize, mask: u64) -> usize {
        let res = self.push_rv(ReplaceVarnode { vn: None, replacement: None, mask, val: 0, def: Some(rop) });
        self.rops[rop].output = Some(res);
        res
    }

    /// Mark an op whose output is a new smaller logical value (`addPush`). Pushes go first.
    fn add_push(&mut self, push_op: OpId, rvn: usize) {
        self.patches.push_front(PatchRecord { kind: PatchType::Push, patch_op: push_op, in1: rvn, in2: 0, slot: 0 });
    }

    /// An op naturally takes the logical value as input and its output need not be traced: it will be
    /// converted to a `COPY` (`addTerminalPatch`).
    fn add_terminal_patch(&mut self, pullop: OpId, rvn: usize) {
        self.push_patch(PatchType::Copy, pullop, rvn, 0, 0);
        self.pullcount += 1; // a true terminal modification
    }

    /// As [`add_terminal_patch`](Self::add_terminal_patch), but the op-code does not change
    /// (`addTerminalPatchSameOp`).
    fn add_terminal_patch_same_op(&mut self, pullop: OpId, rvn: usize, slot: i32) {
        self.push_patch(PatchType::Parameter, pullop, rvn, 0, slot);
        self.pullcount += 1; // a true terminal modification
    }

    /// The logical bit flows into an op taking a boolean input (`addBooleanPatch`); not a true
    /// modification by itself.
    fn add_boolean_patch(&mut self, pullop: OpId, rvn: usize, slot: i32) {
        self.push_patch(PatchType::Parameter, pullop, rvn, 0, slot);
    }

    /// The logical value flows into an op that pads it with zero bits (`addExtensionPatch`); not a
    /// true modification, the output is still the expanded size. `sa` -1 means the least significant
    /// set bit of the mask.
    fn add_extension_patch(&mut self, cx: &Cx<'_, '_, '_>, rvn: usize, pushop: OpId, sa: i32) {
        let _ = cx;
        let sa = if sa == -1 { leastsigbit_set(self.rvs[rvn].mask) } else { sa };
        self.push_patch(PatchType::Extension, pushop, rvn, 0, sa);
    }

    /// The logical values flow into a comparison of the containers (`addComparePatch`).
    fn add_compare_patch(&mut self, in1: usize, in2: usize, op: OpId) {
        self.push_patch(PatchType::Compare, op, in1, in2, 0);
        self.pullcount += 1;
    }

    /// Extend the subgraph from the node at the top of the worklist (`processNextWork`): trace
    /// backward and forward one level.
    fn process_next_work(&mut self, cx: &Cx<'_, '_, '_>) -> CoreResult<bool> {
        let Some(rvn) = self.worklist.pop() else { return Ok(true) };
        if self.sextrestrictions {
            if !self.trace_backward_sext(cx, rvn)? {
                return Ok(false);
            }
            return self.trace_forward_sext(cx, rvn);
        }
        if !self.trace_backward(cx, rvn)? {
            return Ok(false);
        }
        self.trace_forward(cx, rvn)
    }

    /// Trace the logical value through the data-flow, constructing the transform. Returns `false` if
    /// the flow of the logical value cannot be naturally interpreted at some point, or if the
    /// transform would change nothing. The function is not modified.
    ///
    /// # Errors
    /// The function is in an inconsistent state (a traced op has a cleared input).
    pub fn do_trace(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<bool> {
        self.pullcount = 0;
        let mut retval = false;
        if self.valid {
            let cx = Cx::new(fd, env);
            retval = true;
            while !self.worklist.is_empty() {
                if !self.process_next_work(&cx)? {
                    retval = false;
                    break;
                }
            }
        }
        // the C++ clears the varnode marks here; the marks are the keys of `varmap`, which stays
        // for do_replacement to read, but nothing else sees them
        if !retval {
            return Ok(false);
        }
        Ok(self.pullcount != 0)
    }

    // ---- replacement ---------------------------------------------------------------------------

    /// Replace the input varnode of `rvn` with a temporary register, to avoid overlapping input
    /// varnodes (`replaceInput`).
    fn replace_input(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, rvn: usize) -> CoreResult<()> {
        let old = self.rvs[rvn].vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?;
        let size = fd.graph.ir.vbank[old].size();
        let newvn = fd.new_unique(env, size, None)?;
        let newvn = fd.set_input_varnode(env, newvn)?;
        fd.total_replace(env, old, newvn)?;
        fd.delete_varnode(old)?;
        self.rvs[rvn].vn = Some(newvn);
        Ok(())
    }

    /// Can the logical replacement use the same storage as the original varnode
    /// (`useSameAddress`)?
    fn use_same_address(&self, fd: &Funcdata, rvn: usize) -> CoreResult<bool> {
        let rv = &self.rvs[rvn];
        let v = &fd.graph.ir.vbank[rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?];
        if v.is_input() {
            return Ok(true);
        }
        // trimming an addrtied varnode increases the chance of conflicting forms of one variable
        if v.is_addr_tied() {
            return Ok(false);
        }
        if rv.mask & 1 == 0 {
            return Ok(false); // not aligned
        }
        if self.bitsize >= 8 || self.aggressive {
            return Ok(true);
        }
        // try to decide if this is the ONLY subvariable passing through this container
        let bitmask = (1u64 << self.bitsize) - 1;
        let mask = v.consume() | bitmask;
        Ok(mask == rv.mask)
    }

    /// The address of the replacement varnode of `rvn` (`getReplacementAddress`).
    fn replacement_address(&self, fd: &Funcdata, env: &mut FuncEnvMut<'_, '_>, rvn: usize) -> CoreResult<Address> {
        let rv = &self.rvs[rvn];
        let v = &fd.graph.ir.vbank[rv.vn.ok_or_else(|| CoreError::low("subflow node has no varnode"))?];
        let mut addr = v.addr();
        let sa = leastsigbit_set(rv.mask) / 8; // number of bytes the value is shifted into the container
        addr = if addr.is_big_endian(env.arch.spaces()) {
            addr.add(env.arch.spaces(), i64::from(v.size() - self.flowsize - sa))
        } else {
            addr.add(env.arch.spaces(), i64::from(sa))
        };
        addr.renormalize(env.arch.spaces_mut(), self.flowsize)?;
        Ok(addr)
    }

    /// Build the logical varnode that replaces the container varnode of `rvn`
    /// (`getReplaceVarnode`); the existing replacement if there is one.
    fn get_replace_varnode(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        rvn: usize,
    ) -> CoreResult<VarnodeId> {
        if let Some(r) = self.rvs[rvn].replacement {
            return Ok(r);
        }
        let Some(vn) = self.rvs[rvn].vn else {
            if self.rvs[rvn].def.is_none() {
                // a constant that did not come from an original varnode
                return fd.new_constant(env, self.flowsize, self.rvs[rvn].val);
            }
            let r = fd.new_unique(env, self.flowsize, None)?;
            self.rvs[rvn].replacement = Some(r);
            return Ok(r);
        };
        if fd.graph.ir.vbank[vn].is_constant() {
            let new_vn = fd.new_constant(env, self.flowsize, self.rvs[rvn].val)?;
            fd.copy_symbol_if_valid(env, new_vn, vn)?;
            return Ok(new_vn);
        }
        let isinput = fd.graph.ir.vbank[vn].is_input();
        let mut replacement = if self.use_same_address(fd, rvn)? {
            let addr = self.replacement_address(fd, env, rvn)?;
            if isinput {
                self.replace_input(fd, env, rvn)?; // replace the input to avoid overlap errors
            }
            fd.new_varnode(env, self.flowsize, &addr, None)?
        } else {
            fd.new_unique(env, self.flowsize, None)?
        };
        if isinput {
            replacement = fd.set_input_varnode(env, replacement)?;
        }
        self.rvs[rvn].replacement = Some(replacement);
        Ok(replacement)
    }

    /// Perform the discovered transform, making the logical values explicit varnodes
    /// (`doReplacement`). Only call after [`do_trace`](Self::do_trace) returned `true`.
    ///
    /// # Errors
    /// An edit of the function fails, or the subgraph is incomplete (an op node with an unset input).
    pub fn do_replacement(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let patches: Vec<PatchRecord> = self.patches.iter().copied().collect();
        // up front processing of the call return patches, which are at the front of the list
        let mut next = 0;
        while next < patches.len() && patches[next].kind == PatchType::Push {
            let p = patches[next];
            next += 1;
            let new_vn = self.get_replace_varnode(fd, env, p.in1)?;
            let old_vn = fd.graph.ir.obank[p.patch_op].output().ok_or_else(|| CoreError::low("push op has no output"))?;
            fd.op_set_output(env, p.patch_op, new_vn)?;
            // create a placeholder defining op for the old varnode, until dead code cleans it up
            let addr = fd.graph.ir.obank[p.patch_op].addr();
            let new_zext = fd.new_op(1, addr);
            fd.op_set_opcode(new_zext, OpCode::CpuiIntZext);
            fd.op_set_input(env, new_zext, new_vn, 0)?;
            fd.op_set_output(env, new_zext, old_vn)?;
            fd.op_insert_after(new_zext, p.patch_op)?;
        }

        // define all the outputs first
        for r in 0..self.rops.len() {
            let (orig, opc, numparams, output) = {
                let rop = &self.rops[r];
                (rop.op, rop.opc, rop.numparams, rop.output)
            };
            let addr = fd.graph.ir.obank[orig].addr();
            let newop = fd.new_op(numparams, addr);
            self.rops[r].replacement = Some(newop);
            fd.op_set_opcode(newop, opc);
            let rout = output.ok_or_else(|| CoreError::low("subflow op node has no output"))?;
            let out = self.get_replace_varnode(fd, env, rout)?;
            fd.op_set_output(env, newop, out)?;
            fd.op_insert_after(newop, orig)?;
        }

        // set all the inputs
        for r in 0..self.rops.len() {
            let newop = self.rops[r].replacement.ok_or_else(|| CoreError::low("subflow op was not created"))?;
            for i in 0..self.rops[r].input.len() {
                let rin = self.rops[r].input[i].ok_or_else(|| CoreError::low("subflow op node has an unset input"))?;
                let vn = self.get_replace_varnode(fd, env, rin)?;
                fd.op_set_input(env, newop, vn, i)?;
            }
        }

        // these are the operations that carry flow from the small variable into an existing variable
        // of the correct size
        for p in &patches[next..] {
            let pullop = p.patch_op;
            match p.kind {
                PatchType::Copy => {
                    while fd.graph.ir.obank[pullop].num_input() > 1 {
                        let last = fd.graph.ir.obank[pullop].num_input() - 1;
                        fd.op_remove_input(&env.view(), pullop, last);
                    }
                    let vn = self.get_replace_varnode(fd, env, p.in1)?;
                    fd.op_set_input(env, pullop, vn, 0)?;
                    fd.op_set_opcode(pullop, OpCode::CpuiCopy);
                }
                PatchType::Compare => {
                    let vn1 = self.get_replace_varnode(fd, env, p.in1)?;
                    fd.op_set_input(env, pullop, vn1, 0)?;
                    let vn2 = self.get_replace_varnode(fd, env, p.in2)?;
                    fd.op_set_input(env, pullop, vn2, 1)?;
                }
                PatchType::Parameter => {
                    let vn = self.get_replace_varnode(fd, env, p.in1)?;
                    fd.op_set_input(env, pullop, vn, p.slot as usize)?;
                }
                PatchType::Extension => {
                    // these are operations that flow the small variable into a bigger variable where all
                    // the remaining bits are zero
                    let sa = p.slot;
                    let in_vn = self.get_replace_varnode(fd, env, p.in1)?;
                    let out_size = fd
                        .graph
                        .ir
                        .obank[pullop]
                        .output()
                        .map(|o| fd.graph.ir.vbank[o].size())
                        .ok_or_else(|| CoreError::low("extension patch op has no output"))?;
                    let in_size = fd.graph.ir.vbank[in_vn].size();
                    if sa == 0 {
                        let opc = if in_size == out_size { OpCode::CpuiCopy } else { OpCode::CpuiIntZext };
                        fd.op_set_opcode(pullop, opc);
                        fd.op_set_all_input(env, pullop, &[in_vn])?;
                    } else {
                        let first = if in_size != out_size {
                            let addr = fd.graph.ir.obank[pullop].addr();
                            let zextop = fd.new_op(1, addr);
                            fd.op_set_opcode(zextop, OpCode::CpuiIntZext);
                            let zextout = fd.new_unique_out(env, out_size, zextop)?;
                            fd.op_set_input(env, zextop, in_vn, 0)?;
                            fd.op_insert_before(zextop, pullop)?;
                            zextout
                        } else {
                            in_vn
                        };
                        let shift = fd.new_constant(env, 4, sa as u64)?;
                        fd.op_set_all_input(env, pullop, &[first, shift])?;
                        fd.op_set_opcode(pullop, OpCode::CpuiIntLeft);
                    }
                }
                PatchType::Push => {} // shouldn't see these here, handled earlier
                PatchType::Int2Float => {
                    let addr = fd.graph.ir.obank[pullop].addr();
                    let zext_op = fd.new_op(1, addr);
                    fd.op_set_opcode(zext_op, OpCode::CpuiIntZext);
                    let invn = self.get_replace_varnode(fd, env, p.in1)?;
                    fd.op_set_input(env, zext_op, invn, 0)?;
                    let sizeout = TypeOp::preferred_zext_size(fd.graph.ir.vbank[invn].size());
                    let outvn = fd.new_unique_out(env, sizeout, zext_op)?;
                    fd.op_insert_before(zext_op, pullop)?;
                    fd.op_set_input(env, pullop, outvn, 0)?;
                }
            }
        }
        Ok(())
    }

    /// The size in bytes of the logical variable being traced.
    pub fn flow_size(&self) -> i32 {
        self.flowsize
    }

    /// The number of bits of the logical variable being traced.
    pub fn bit_size(&self) -> i32 {
        self.bitsize
    }
}

fn no_out() -> CoreError {
    CoreError::low("transform traced an op with no output")
}
