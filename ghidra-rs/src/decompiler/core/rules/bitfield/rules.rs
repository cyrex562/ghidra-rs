//! The four rules that drive the bit-field transforms: `RuleBitFieldStore`, `RuleBitFieldOut`,
//! `RuleBitFieldLoad` and `RuleBitFieldIn`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::types::TypeId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, outp, po};
use super::insert::BitFieldInsertTransform;
use super::pull::BitFieldPullTransform;

/// The data-type of `v` as read by `op` (`Varnode::getTypeReadFacing`).
fn type_read(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId, op: OpId) -> CoreResult<TypeId> {
    d.op_context(env).read_facing(v, op)
}

/// The structure with bit-fields a pointer points into, and the offset into it
/// (`ptr->getPtrInto(off)` followed by the `hasBitfields` test); `None` if there is none.
fn bitfield_target(env: &FuncEnvMut<'_, '_>, ptr: TypeId) -> Option<(TypeId, i32)> {
    let (dt, off) = env.types.get_ptr_into(ptr)?;
    env.types.get(dt).has_bitfields().then_some((dt, off))
}

rule_struct!(
    /// Collapse bit-field insertion ending in a `STORE` (`RuleBitFieldStore`).
    RuleBitFieldStore,
    "bitfield_store"
);

impl Rule for RuleBitFieldStore {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let ptr_vn = inp(d, op, 1)?;
        let ptr = type_read(d, env, ptr_vn, op)?;
        let Some((dt, off)) = bitfield_target(env, ptr) else { return Ok(0) };
        let value = inp(d, op, 2)?;
        if def_of(d, value).is_some_and(|def| code(d, def) == OpCode::CpuiInsert) {
            return Ok(0);
        }
        let mut transform = BitFieldInsertTransform::new(d, env, op, dt, off)?;
        if !transform.do_trace(d, env)? {
            return Ok(0);
        }
        transform.apply(d, env)?;
        Ok(1)
    }
}

rule_struct!(
    /// Collapse bit-field insertion ending in an op writing a mapped storage location
    /// (`RuleBitFieldOut`).
    RuleBitFieldOut,
    "bitfield_out"
);

impl Rule for RuleBitFieldOut {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        let mut list = BitFieldInsertTransform::ALLOWED_FINAL_WRITES.to_vec();
        list.push(OpCode::CpuiIndirect);
        list
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let outvn = outp(d, op)?;
        let dt = d.op_context(env).def_facing(outvn)?;
        if !env.types.get(dt).has_bitfields() {
            return Ok(0);
        }
        let mut transform = BitFieldInsertTransform::new(d, env, op, dt, 0)?;
        if !transform.do_trace(d, env)? {
            return Ok(0);
        }
        transform.apply(d, env)?;
        Ok(1)
    }
}

rule_struct!(
    /// Convert a `LOAD` of bit-fields, and the expressions pulling the fields out of it, into
    /// `ZPULL` and `SPULL` ops (`RuleBitFieldLoad`).
    RuleBitFieldLoad,
    "bitfield_load"
);

impl Rule for RuleBitFieldLoad {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLoad]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let ptr_vn = inp(d, op, 1)?;
        let ptr = type_read(d, env, ptr_vn, op)?;
        let Some((dt, off)) = bitfield_target(env, ptr) else { return Ok(0) };
        if po(d, op).not_printed() {
            return Ok(0); // LOAD visited before
        }
        let root = outp(d, op)?;
        let mut transform = BitFieldPullTransform::new(d, env, root, dt, off);
        if !transform.do_trace(d)? {
            return Ok(0);
        }
        transform.apply(d, env)?;
        Ok(1)
    }
}

rule_struct!(
    /// Convert expressions pulling bit-fields out of a varnode with a bit-field data-type into
    /// `ZPULL` and `SPULL` ops (`RuleBitFieldIn`).
    RuleBitFieldIn,
    "bitfield_in"
);

impl Rule for RuleBitFieldIn {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        use OpCode::*;
        vec![
            CpuiCopy,
            CpuiIntEqual,
            CpuiIntNotequal,
            CpuiIntSless,
            CpuiIntSlessequal,
            CpuiIntLess,
            CpuiIntLessequal,
            CpuiIntZext,
            CpuiIntSext,
            CpuiIntAdd,
            CpuiIntNegate,
            CpuiIntAnd,
            CpuiIntLeft,
            CpuiIntRight,
            CpuiIntSright,
            CpuiIntMult,
            CpuiSubpiece,
        ]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let invn = inp(d, op, 0)?;
        let dt = type_read(d, env, invn, op)?;
        if !env.types.get(dt).has_bitfields() {
            return Ok(0);
        }
        let mut transform = BitFieldPullTransform::new(d, env, invn, dt, 0);
        if !transform.do_trace(d)? {
            return Ok(0);
        }
        transform.apply(d, env)?;
        Ok(1)
    }
}
