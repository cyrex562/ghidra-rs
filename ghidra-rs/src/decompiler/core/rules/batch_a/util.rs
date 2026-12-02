//! Accessors shared by the rules of this batch. A cleared slot or a missing output, where the C++
//! dereferences a null pointer, is a [`CoreError`].

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, PcodeOp, Varnode, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

/// The result of a rule application (`int4 applyOp`).
pub(super) type RuleResult = CoreResult<i32>;

/// The varnode in input `slot` of `op` (`op->getIn(slot)`).
pub(super) fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("rule applied to an op with a cleared input"))
}

/// The output varnode of `op` (`op->getOut()`).
pub(super) fn outp(d: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("rule applied to an op with no output"))
}

/// The varnode `v`.
pub(super) fn vn(d: &Funcdata, v: VarnodeId) -> &Varnode {
    &d.graph.ir.vbank[v]
}

/// The op `op`.
pub(super) fn po(d: &Funcdata, op: OpId) -> &PcodeOp {
    &d.graph.ir.obank[op]
}

/// The op-code of `op`.
pub(super) fn code(d: &Funcdata, op: OpId) -> OpCode {
    d.graph.ir.obank[op].code()
}

/// The defining op of `v` if it is written (`vn->getDef()`).
pub(super) fn def(d: &Funcdata, v: VarnodeId) -> Option<OpId> {
    d.graph.ir.vbank[v].def()
}

/// The size of `v` in bytes.
pub(super) fn size(d: &Funcdata, v: VarnodeId) -> i32 {
    d.graph.ir.vbank[v].size()
}

/// The address of `op`.
pub(super) fn op_addr(d: &Funcdata, op: OpId) -> Address {
    d.graph.ir.obank[op].addr()
}

/// A new op at the address of `follow` with op-code `opc`, a new unique output of `outsize`
/// bytes and the given inputs, inserted before `follow` (the `newOp` ... `opInsertBefore` run
/// that most rules write out by hand). Returns the op and its output.
pub(super) fn build_before(
    data: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    follow: OpId,
    opc: OpCode,
    outsize: i32,
    inputs: &[VarnodeId],
) -> CoreResult<(OpId, VarnodeId)> {
    let pc = op_addr(data, follow);
    let newop = data.new_op(inputs.len(), pc);
    let out = data.new_unique_out(env, outsize, newop)?;
    data.op_set_opcode(newop, opc);
    for (i, &v) in inputs.iter().enumerate() {
        data.op_set_input(env, newop, v, i)?;
    }
    data.op_insert_before(newop, follow)?;
    Ok((newop, out))
}
