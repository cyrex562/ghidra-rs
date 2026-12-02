//! Pointer and call rules of batch d: `RuleSegment`, `RulePtrFlow`, `RuleFuncPtrEncoding`,
//! `RulePiecePathology` and `RuleExpandLoad`.

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{contiguous_test, find_contiguous_whole, op_from_iop_offset, pcode_op_flags as of};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::ir::UnionContext;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, shl, size_of, vn};

rule_struct!(
    /// Propagate constants through a `SEGMENTOP` (`RuleSegment`).
    RuleSegment,
    "segment"
);

impl Rule for RuleSegment {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSegmentop]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let spc = vn(d, inp(d, op, 0)?).space_from_const();
        let Some((_, segdef)) = env.arch.userops().segment_op(spc.index()) else {
            return Err(CoreError::low("Segment operand missing definition"));
        };
        let far_support = segdef.has_far_pointer_support();
        let vn1 = inp(d, op, 1)?;
        let vn2 = inp(d, op, 2)?;

        if is_const(d, vn1) && is_const(d, vn2) {
            let bindlist = [off_of(d, vn1), off_of(d, vn2)];
            let val = segdef.execute(&bindlist, env.arch.inject_library(), &env.arch.executable_env())?;
            d.op_remove_input(&env.view(), op, 2);
            d.op_remove_input(&env.view(), op, 1);
            let c = d.new_constant(env, size_of(d, outp(d, op)?), val)?;
            d.op_set_input(env, op, c, 0)?;
            d.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        }
        if far_support {
            // If the hi and lo pieces come from a contiguous source
            if !contiguous_test(&d.graph.ir.vbank, &d.graph.view(), vn1, vn2) {
                return Ok(0);
            }
            let Some(whole) = find_contiguous_whole(&d.graph.ir.vbank, &d.graph.view(), vn1) else { return Ok(0) };
            if is_free(d, whole) {
                return Ok(0);
            }
            // Use the contiguous source as the whole pointer
            d.op_remove_input(&env.view(), op, 2);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, whole, 0)?;
            d.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        }
        Ok(0)
    }
}

/// Mark varnodes and ops that are carrying or operating on pointers (`RulePtrFlow`).
///
/// This is used on architectures where the data-flow for pointer values needs to be truncated.
/// This marks the places where the truncation needs to happen. Then the subvariable flow actions
/// do the actual truncation.
#[derive(Clone, Debug)]
pub struct RulePtrFlow {
    base: RuleBase,
    /// Does the default data space have truncated pointers (`hasTruncations`)? If not, the rule
    /// does not enter the pool.
    has_truncations: bool,
}

impl RulePtrFlow {
    /// Construct the rule in the given group; `has_truncations` is
    /// `getDefaultDataSpace()->isTruncated()` of the architecture.
    pub fn new(group: &str, has_truncations: bool) -> Self {
        RulePtrFlow { base: RuleBase::new(group, 0, "ptrflow"), has_truncations }
    }
}

/// Set the *ptrflow* property on `op` only if it is propagating (`trialSetPtrFlow`). Returns
/// `true` if the property is newly set.
fn trial_set_ptr_flow(d: &mut Funcdata, op: OpId) -> bool {
    match code(d, op) {
        OpCode::CpuiCopy
        | OpCode::CpuiMultiequal
        | OpCode::CpuiIntAdd
        | OpCode::CpuiIndirect
        | OpCode::CpuiPtrsub
        | OpCode::CpuiPtradd => {
            if !po(d, op).is_ptr_flow() {
                d.graph.ir.obank[op].set_ptr_flow();
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Propagate the *ptrflow* property to `v` and the op defining it (`propagateFlowToDef`).
fn propagate_flow_to_def(d: &mut Funcdata, v: VarnodeId) -> bool {
    let mut made_change = false;
    if !vn(d, v).is_ptr_flow() {
        d.graph.ir.vbank[v].set_ptr_flow();
        made_change = true;
    }
    let Some(def) = def_of(d, v) else { return made_change };
    if trial_set_ptr_flow(d, def) {
        made_change = true;
    }
    made_change
}

/// Propagate the *ptrflow* property to `v` and the ops reading it (`propagateFlowToReads`).
fn propagate_flow_to_reads(d: &mut Funcdata, v: VarnodeId) -> bool {
    let mut made_change = false;
    if !vn(d, v).is_ptr_flow() {
        d.graph.ir.vbank[v].set_ptr_flow();
        made_change = true;
    }
    for op in readers(d, v) {
        if trial_set_ptr_flow(d, op) {
            made_change = true;
        }
    }
    made_change
}

/// Truncate the pointer `v` read by `op` in `slot`: insert a `SUBPIECE` truncating it to the size
/// of a pointer into `spc` and make `op` read the result (`truncatePointer`).
fn truncate_pointer(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    spc: SpaceId,
    op: OpId,
    v: VarnodeId,
    slot: usize,
) -> CoreResult<VarnodeId> {
    let pc = po(d, op).addr();
    let truncop = d.new_op(2, pc);
    d.op_set_opcode(truncop, OpCode::CpuiSubpiece);
    let vsize = size_of(d, v);
    let zero = d.new_constant(env, vsize, 0)?;
    d.op_set_input(env, truncop, zero, 1)?;
    let addr_size = env.arch.spaces().space(spc).addr_size() as i32;
    let newvn = if env.arch.spaces().space(vn(d, v).space()).space_type() == SpaceType::Internal {
        d.new_unique_out(env, addr_size, truncop)?
    } else {
        let mut addr = vn(d, v).addr();
        if addr.is_big_endian(env.arch.spaces()) {
            addr = addr.add(env.arch.spaces(), i64::from(vsize - addr_size));
        }
        addr.renormalize(env.arch.spaces_mut(), addr_size)?;
        d.new_varnode_out(env, addr_size, &addr, truncop)?
    };
    d.op_set_input(env, op, newvn, slot)?;
    d.op_set_input(env, truncop, v, 0)?;
    d.op_insert_before(truncop, op)?;
    Ok(newvn)
}

impl Rule for RulePtrFlow {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        if !self.has_truncations {
            return Vec::new(); // Only stick ourselves into pool if aggressiveness is turned on
        }
        vec![
            OpCode::CpuiStore,
            OpCode::CpuiLoad,
            OpCode::CpuiCopy,
            OpCode::CpuiMultiequal,
            OpCode::CpuiIndirect,
            OpCode::CpuiIntAdd,
            OpCode::CpuiCallind,
            OpCode::CpuiBranchind,
            OpCode::CpuiPtrsub,
            OpCode::CpuiPtradd,
        ]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        // Push pointer-ness
        let mut made_change = 0;
        match code(d, op) {
            OpCode::CpuiLoad | OpCode::CpuiStore => {
                let mut v = inp(d, op, 1)?;
                let spc = vn(d, inp(d, op, 0)?).space_from_const();
                if size_of(d, v) > env.arch.spaces().space(spc).addr_size() as i32 {
                    v = truncate_pointer(d, env, spc, op, v, 1)?;
                    made_change = 1;
                }
                if propagate_flow_to_def(d, v) {
                    made_change = 1;
                }
            }
            OpCode::CpuiCallind | OpCode::CpuiBranchind => {
                let mut v = inp(d, op, 0)?;
                let spc = env.arch.default_code_space();
                if size_of(d, v) > env.arch.spaces().space(spc).addr_size() as i32 {
                    v = truncate_pointer(d, env, spc, op, v, 0)?;
                    made_change = 1;
                }
                if propagate_flow_to_def(d, v) {
                    made_change = 1;
                }
            }
            OpCode::CpuiNew => {
                if propagate_flow_to_reads(d, outp(d, op)?) {
                    made_change = 1;
                }
            }
            OpCode::CpuiIndirect => {
                if !po(d, op).is_ptr_flow() {
                    return Ok(0);
                }
                if propagate_flow_to_reads(d, outp(d, op)?) {
                    made_change = 1;
                }
                if propagate_flow_to_def(d, inp(d, op, 0)?) {
                    made_change = 1;
                }
            }
            OpCode::CpuiCopy | OpCode::CpuiPtrsub | OpCode::CpuiPtradd => {
                if !po(d, op).is_ptr_flow() {
                    return Ok(0);
                }
                if propagate_flow_to_reads(d, outp(d, op)?) {
                    made_change = 1;
                }
                if propagate_flow_to_def(d, inp(d, op, 0)?) {
                    made_change = 1;
                }
            }
            OpCode::CpuiMultiequal | OpCode::CpuiIntAdd => {
                if !po(d, op).is_ptr_flow() {
                    return Ok(0);
                }
                if propagate_flow_to_reads(d, outp(d, op)?) {
                    made_change = 1;
                }
                for i in 0..po(d, op).num_input() {
                    if propagate_flow_to_def(d, inp(d, op, i)?) {
                        made_change = 1;
                    }
                }
            }
            _ => {}
        }
        Ok(made_change)
    }
}

rule_struct!(
    /// Eliminate ARM/THUMB style masking of the low order bits on function pointers
    /// (`RuleFuncPtrEncoding`).
    ///
    /// The emulation philosophy is that it really isn't eliminated but the `CALLIND` is now dealing
    /// with it. Hence actions like `ActionDeindirect` that are modeling a `CALLIND`'s behavior need
    /// to take this into account.
    RuleFuncPtrEncoding,
    "funcptrencoding"
);

impl Rule for RuleFuncPtrEncoding {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCallind]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let align = env.arch.funcptr_align();
        if align == 0 {
            return Ok(0);
        }
        let v = inp(d, op, 0)?;
        let Some(andop) = def_of(d, v) else { return Ok(0) };
        if code(d, andop) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let maskvn = inp(d, andop, 1)?;
        if !is_const(d, maskvn) {
            return Ok(0);
        }
        let val = off_of(d, maskvn);
        let testmask = calc_mask(size_of(d, maskvn));
        let slide = shl(!0u64, i64::from(align));
        if (testmask & slide) == val {
            // 1-bit encoding
            d.op_remove_input(&env.view(), andop, 1); // Eliminate the mask
            d.op_set_opcode(andop, OpCode::CpuiCopy);
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Search for concatenations with unlikely things to inform return/parameter consumption
    /// calculation (`RulePiecePathology`).
    ///
    /// For a processor that can read/write part of a general purpose register, a small return value
    /// can get concatenated with unrelated data when the function writes directly to part of the
    /// return register. This searches for a characteristic pathology:
    /// ```text
    ///     retreg = CALL();
    ///     ...
    ///     retreg = CONCAT(SUBPIECE(retreg,#4),smallval);
    /// ```
    RulePiecePathology,
    "piecepathology"
);

/// Is concatenating with a `SUBPIECE` of `start` unusual (`isPathology`)? Ops that are marked
/// while walking are collected in `worklist`; the caller clears the marks.
fn is_pathology(
    d: &mut Funcdata,
    env: &FuncEnvMut<'_, '_>,
    start: VarnodeId,
    worklist: &mut Vec<OpId>,
) -> CoreResult<bool> {
    let mut v = start;
    let mut pos = 0usize;
    let mut slot = 0usize;
    let mut res = false;
    loop {
        if vn(d, v).is_input() && !vn(d, v).is_persist() {
            res = true;
            break;
        }
        let mut cur = def_of(d, v);
        while !res {
            let Some(c) = cur else { break };
            match code(d, c) {
                OpCode::CpuiCopy => {
                    v = inp(d, c, 0)?;
                    cur = def_of(d, v);
                }
                OpCode::CpuiMultiequal => {
                    if !po(d, c).is_mark() {
                        d.graph.ir.obank[c].set_mark();
                        worklist.push(c);
                    }
                    cur = None;
                }
                OpCode::CpuiIndirect => {
                    let iop = vn(d, inp(d, c, 1)?);
                    if env.arch.spaces().space(iop.space()).space_type() == SpaceType::Iop {
                        let call_op = op_from_iop_offset(iop.offset());
                        if po(d, call_op).is_call() {
                            if let Some(fc) = d.get_call_specs(call_op, env.arch.spaces()) {
                                if d.call_spec(fc).is_some_and(|s| !s.is_output_active()) {
                                    res = true;
                                }
                            }
                        }
                    }
                    cur = None;
                }
                OpCode::CpuiCall | OpCode::CpuiCallind => {
                    if let Some(fc) = d.get_call_specs(c, env.arch.spaces()) {
                        if d.call_spec(fc).is_some_and(|s| !s.is_output_active()) {
                            res = true;
                        }
                    }
                    // The C++ `break`s out of its `switch` here and so never leaves the loop when
                    // the output is active: a CALL ends the backward walk
                    cur = None;
                }
                _ => cur = None,
            }
        }
        if res {
            break;
        }
        if pos >= worklist.len() {
            break;
        }
        let w = worklist[pos];
        if slot < po(d, w).num_input() {
            v = inp(d, w, slot)?;
            slot += 1;
        } else {
            pos += 1;
            if pos >= worklist.len() {
                break;
            }
            v = inp(d, worklist[pos], 0)?;
            slot = 1;
        }
    }
    Ok(res)
}

/// Trace the pathological concatenation `op` forward to `CALL`s and `RETURN`s
/// (`tracePathologyForward`). If the pathology reaches one, the prototype is told that the
/// parameter or return value is only partially consumed. Returns the number of new bytes labeled
/// as unconsumed.
fn trace_pathology_forward(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, marked: &mut Vec<OpId>) -> CoreResult<i32> {
    let mut count = 0;
    let mut pos = 0usize;
    d.graph.ir.obank[op].set_mark();
    marked.push(op);
    while pos < marked.len() {
        let cur = marked[pos];
        pos += 1;
        let out_vn = outp(d, cur)?;
        for cur_op in readers(d, out_vn) {
            match code(d, cur_op) {
                OpCode::CpuiCopy | OpCode::CpuiIndirect | OpCode::CpuiMultiequal => {
                    if !po(d, cur_op).is_mark() {
                        d.graph.ir.obank[cur_op].set_mark();
                        marked.push(cur_op);
                    }
                }
                OpCode::CpuiCall | OpCode::CpuiCallind => {
                    let Some(fc) = d.get_call_specs(cur_op, env.arch.spaces()) else { continue };
                    let usable = {
                        let view = env.view();
                        d.call_spec(fc).is_some_and(|s| !s.is_input_active() && !s.proto().is_input_locked(&view))
                    };
                    if usable {
                        let bytes_consumed = size_of(d, inp(d, op, 1)?);
                        for i in 1..po(d, cur_op).num_input() {
                            if inp(d, cur_op, i)? == out_vn {
                                if let Some(spec) = d.call_spec_mut(fc) {
                                    if spec.set_input_bytes_consumed(i, bytes_consumed) {
                                        count += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                OpCode::CpuiReturn => {
                    let locked = d.func_proto().is_output_locked(&env.view());
                    if !locked {
                        let bytes_consumed = size_of(d, inp(d, op, 1)?);
                        if d.func_proto_mut().set_return_bytes_consumed(bytes_consumed) {
                            count += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(count)
}

impl Rule for RulePiecePathology {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let v = inp(d, op, 0)?;
        let Some(sub_op) = def_of(d, v) else { return Ok(0) };

        // Make sure we are concatenating the most significant bytes of a truncation
        match code(d, sub_op) {
            OpCode::CpuiSubpiece => {
                if off_of(d, inp(d, sub_op, 1)?) == 0 {
                    return Ok(0);
                }
                let mut worklist = Vec::new();
                let src = inp(d, sub_op, 0)?;
                let found = is_pathology(d, env, src, &mut worklist);
                for w in worklist {
                    d.graph.ir.obank[w].clear_mark();
                }
                if !found? {
                    return Ok(0);
                }
            }
            OpCode::CpuiIndirect => {
                if !po(d, sub_op).is_indirect_creation() {
                    return Ok(0); // Indirect concatenation
                }
                let lsb_vn = inp(d, op, 1)?;
                let Some(lsb_op) = def_of(d, lsb_vn) else { return Ok(0) };
                if (po(d, lsb_op).eval_type() & (of::BINARY | of::UNARY)) == 0 {
                    // from either a unary/binary operation or a CALL
                    if !po(d, lsb_op).is_call() {
                        return Ok(0);
                    }
                    let Some(fc) = d.get_call_specs(lsb_op, env.arch.spaces()) else { return Ok(0) };
                    let locked = d.call_spec(fc).is_some_and(|s| s.proto().is_output_locked(&env.view()));
                    if !locked {
                        return Ok(0); // with a locked output
                    }
                }
                let spaces = env.arch.spaces();
                let mut addr = vn(d, lsb_vn).addr();
                if addr.is_big_endian(spaces) {
                    addr = addr.sub(spaces, i64::from(size_of(d, v)));
                } else {
                    addr = addr.add(spaces, i64::from(size_of(d, lsb_vn)));
                }
                if addr != vn(d, v).addr() {
                    return Ok(0); // into a contiguous register
                }
            }
            _ => return Ok(0),
        }
        let mut marked = Vec::new();
        let res = trace_pathology_forward(d, env, op, &mut marked);
        for w in marked {
            d.graph.ir.obank[w].clear_mark();
        }
        res
    }
}

rule_struct!(
    /// Convert `LOAD` size to match the pointer data-type (`RuleExpandLoad`): change the `LOAD`
    /// output to a larger size if used for `INT_AND` comparisons or if a truncation is natural.
    RuleExpandLoad,
    "expandload"
);

/// Do all uses of `v` have the form `(V & C) == D` (`checkAndComparison`)?
fn check_and_comparison(d: &Funcdata, v: VarnodeId) -> CoreResult<bool> {
    for op in readers(d, v) {
        if code(d, op) != OpCode::CpuiIntAnd {
            return Ok(false);
        }
        if !is_const(d, inp(d, op, 1)?) {
            return Ok(false);
        }
        let Some(comp_op) = vn(d, outp(d, op)?).lone_descend() else { return Ok(false) };
        let opc = code(d, comp_op);
        if opc != OpCode::CpuiIntEqual && opc != OpCode::CpuiIntNotequal {
            return Ok(false);
        }
        if !is_const(d, inp(d, comp_op, 1)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Expand the constants in the forms `(V & C) == D` read from `old_vn` (`modifyAndComparison`):
/// change the size and data-type of all the constants. `check_and_comparison` must have returned
/// `true` for `old_vn`; `offset` is the number of least significant (zero) bytes to add to each
/// constant.
fn modify_and_comparison(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    old_vn: VarnodeId,
    new_vn: VarnodeId,
    dt: TypeId,
    offset: i32,
) -> CoreResult<()> {
    let shift = i64::from(8 * offset); // Convert to shift amount
    let dt_size = env.types.get(dt).size();
    for and_op in readers(d, old_vn) {
        let comp_op = vn(d, outp(d, and_op)?)
            .lone_descend()
            .ok_or_else(|| CoreError::low("Comparison of an expanded LOAD has vanished"))?;
        let new_off = shl(off_of(d, inp(d, and_op, 1)?), shift);
        let c = d.new_constant(env, dt_size, new_off)?;
        d.highs.set_varnode_type(&mut d.graph.ir.vbank, c, dt);
        d.op_set_input(env, and_op, new_vn, 0)?;
        d.op_set_input(env, and_op, c, 1)?;
        let new_off = shl(off_of(d, inp(d, comp_op, 1)?), shift);
        let c = d.new_constant(env, dt_size, new_off)?;
        d.highs.set_varnode_type(&mut d.graph.ir.vbank, c, dt);
        d.op_set_input(env, comp_op, c, 1)?;
    }
    Ok(())
}

impl Rule for RuleExpandLoad {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLoad]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out_vn = outp(d, op)?;
        let out_size = size_of(d, out_vn);
        let mut root_ptr = inp(d, op, 1)?;
        let mut add_op: Option<OpId> = None;
        let mut offset = 0i32;
        let mut el_type: TypeId;
        match def_of(d, root_ptr) {
            Some(def_op) if code(d, def_op) == OpCode::CpuiIntAdd && is_const(d, inp(d, def_op, 1)?) => {
                add_op = Some(def_op);
                root_ptr = inp(d, def_op, 0)?;
                let off = off_of(d, inp(d, def_op, 1)?);
                if off > 16 {
                    return Ok(0); // INT_ADD offset must be small
                }
                offset = off as i32;
                if vn(d, outp(d, def_op)?).lone_descend().is_none() {
                    return Ok(0); // INT_ADD must be used only once
                }
                el_type = d.op_context(env).type_read_facing(root_ptr, def_op)?;
            }
            _ => el_type = d.op_context(env).type_read_facing(root_ptr, op)?,
        }
        if env.types.get(el_type).metatype() != Metatype::Ptr {
            return Ok(0);
        }
        el_type = match env.types.get(el_type).as_pointer() {
            Some(p) => p.ptrto,
            None => return Ok(0),
        };
        let el_size = env.types.get(el_type).size();
        if el_size <= out_size {
            return Ok(0); // Pointer data-type must be bigger than LOAD
        }
        if el_size < out_size + offset {
            return Ok(0);
        }

        let meta = env.types.get(el_type).metatype();
        if matches!(
            meta,
            Metatype::Unknown
                | Metatype::Struct
                | Metatype::Array
                | Metatype::Union
                | Metatype::PartialStruct
                | Metatype::PartialUnion
        ) {
            return Ok(0);
        }
        let add_form = check_and_comparison(d, out_vn)?;
        let spc = vn(d, inp(d, op, 0)?).space_from_const();
        let big_endian = env.arch.spaces().space(spc).is_big_endian();
        let mut lsb_cut = 0;
        if add_form {
            lsb_cut = if big_endian { el_size - out_size - offset } else { offset };
        } else {
            // Check for natural integer truncation
            if meta != Metatype::Int && meta != Metatype::Uint {
                return Ok(0);
            }
            let out_ty = d.op_context(env).def_facing(out_vn)?;
            let out_meta = env.types.get(out_ty).metatype();
            if out_meta != Metatype::Int
                && out_meta != Metatype::Uint
                && out_meta != Metatype::Unknown
                && out_meta != Metatype::Bool
            {
                return Ok(0);
            }
            // Check that LOAD is grabbing least significant bytes
            if big_endian {
                if out_size + offset != el_size {
                    return Ok(0);
                }
            } else if offset != 0 {
                return Ok(0);
            }
        }
        // Modify the LOAD
        let new_out = d.new_unique(env, el_size, Some(el_type))?;
        d.op_set_output(env, op, new_out)?;
        if let Some(add) = add_op {
            d.op_set_input(env, op, root_ptr, 1)?;
            d.op_destroy(&env.view(), add)?;
        }
        if add_form {
            if meta != Metatype::Int && meta != Metatype::Uint {
                el_type = env.types.get_base(el_size, Metatype::Uint)?;
            }
            modify_and_comparison(d, env, out_vn, new_out, el_type, lsb_cut)?;
        } else {
            let pc = po(d, op).addr();
            let sub_op = d.new_op(2, pc);
            d.op_set_opcode(sub_op, OpCode::CpuiSubpiece);
            d.op_set_input(env, sub_op, new_out, 0)?; // Truncate new bigger LOAD output
            let zero = d.new_constant(env, 4, 0)?;
            d.op_set_input(env, sub_op, zero, 1)?;
            d.op_set_output(env, sub_op, out_vn)?; // Original LOAD output is now defined by SUBPIECE
            d.op_insert_after(sub_op, op)?;
        }
        Ok(1)
    }
}
