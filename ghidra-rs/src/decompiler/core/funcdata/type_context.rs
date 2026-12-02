//! The [`TypeOpContext`] of a function: what op-code information reads of the function it works on.

use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::ir::{OpId, PcodeOpBank, VarnodeBank, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::typeop::{CPoolInfo, CallParam, TypeOpContext};
use crate::decompiler::core::types::{TypeFactory, TypeId};

use super::{FuncEnvMut, Funcdata};

/// A function together with the architecture, symbol table and data-types it is analysed in: the
/// implementer of [`TypeOpContext`] (the `Funcdata` of the C++ `TypeOp` methods, which reach the
/// rest through it).
pub struct FuncOpContext<'x, 'e, 'a> {
    /// The function.
    pub fd: &'x mut Funcdata,
    /// The environment.
    pub env: &'x mut FuncEnvMut<'e, 'a>,
}

impl Funcdata {
    /// Bundle this function with its environment as a [`TypeOpContext`].
    pub fn op_context<'x, 'e, 'a>(&'x mut self, env: &'x mut FuncEnvMut<'e, 'a>) -> FuncOpContext<'x, 'e, 'a> {
        FuncOpContext { fd: self, env }
    }
}

impl FuncOpContext<'_, '_, '_> {
    /// The data-type of the high-level variable of `vn`, resolved at the edge (`op`, `slot`) if it
    /// needs resolution.
    fn resolved(&self, ty: TypeId, op: Option<OpId>, slot: i32) -> TypeId {
        if !self.env.types.get(ty).needs_resolution() {
            return ty;
        }
        match op {
            Some(op) => self.fd.find_resolve(self.env.types, ty, op, slot),
            None => ty,
        }
    }
}

impl TypeOpContext for FuncOpContext<'_, '_, '_> {
    fn types(&self) -> &TypeFactory {
        self.env.types
    }

    fn types_mut(&mut self) -> &mut TypeFactory {
        self.env.types
    }

    fn spaces(&self) -> &AddrSpaceManager {
        self.env.arch.spaces()
    }

    fn registers(&self) -> &dyn RegisterLookup {
        self.env.arch.program()
    }

    fn vbank(&self) -> &VarnodeBank {
        &self.fd.graph.ir.vbank
    }

    fn vbank_mut(&mut self) -> &mut VarnodeBank {
        &mut self.fd.graph.ir.vbank
    }

    fn obank(&self) -> &PcodeOpBank {
        &self.fd.graph.ir.obank
    }

    fn default_data_space(&self) -> SpaceId {
        self.env.arch.default_data_space()
    }

    fn type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        let ty = self.fd.graph.ir.vbank[vn].ty();
        let slot = self.fd.graph.ir.obank[op].get_slot(vn).map_or(-1, |s| s as i32);
        Ok(self.resolved(ty, Some(op), slot))
    }

    fn high_type(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        let h = self.fd.require_high(vn)?;
        self.fd.high_type_of(&self.env.view(), h)
    }

    fn high_type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        let ty = self.high_type(vn)?;
        let slot = self.fd.graph.ir.obank[op].get_slot(vn).map_or(-1, |s| s as i32);
        Ok(self.resolved(ty, Some(op), slot))
    }

    fn high_type_def_facing(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        let ty = self.high_type(vn)?;
        let def = self.fd.graph.ir.vbank[vn].def();
        Ok(self.resolved(ty, def, -1))
    }

    fn union_find_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        sz: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        let types = &*self.env.types;
        let Some(res) = self.fd.union_field(types, union_ty, op, slot) else { return Ok(None) };
        if res.field_num() < 0 {
            return Ok(None);
        }
        let Some(field) = types.get(union_ty).as_union().and_then(|u| u.fields.get(res.field_num() as usize)) else {
            return Ok(None);
        };
        let newoff = off - i64::from(field.offset);
        if newoff + i64::from(sz) > i64::from(types.get(field.ty).size()) {
            return Ok(None); // Truncation spans more than one field
        }
        Ok(Some((field.ty, newoff)))
    }

    fn union_resolve_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        let types = &*self.env.types;
        let mut res = self.fd.union_resolution(types, union_ty, op, slot).copied();
        if res.is_none() {
            let addr = self.fd.graph.ir.obank[op].addr();
            if let Some(r) = self.fd.address_based_union_field(types, union_ty, &addr, slot).copied() {
                self.fd.set_union_field(types, union_ty, op, slot, &r);
                res = Some(r);
            }
        }
        // With no recorded resolution C++ scores the fields (`ScoreUnionFields`, task D19), which
        // is not ported; the truncation is then unresolved.
        let Some(res) = res else { return Ok(None) };
        if res.field_num() < 0 {
            return Ok(None);
        }
        let Some(field) = types.get(union_ty).as_union().and_then(|u| u.fields.get(res.field_num() as usize)) else {
            return Ok(None);
        };
        Ok(Some((field.ty, off - i64::from(field.offset))))
    }

    fn call_param(&self, op: OpId, index: usize) -> Option<CallParam> {
        let spaces = self.env.arch.spaces();
        let fc = self.fd.get_call_specs(op, spaces)?;
        let view = self.env.view();
        let p = self.fd.calls[fc].proto().param(index, &view)?;
        let pe = view.params();
        Some(CallParam { ty: p.ty(pe), type_locked: p.is_type_locked(pe), this_pointer: p.is_this_pointer(pe) })
    }

    fn call_output_type(&self, op: OpId) -> Option<TypeId> {
        let fc = self.fd.get_call_specs(op, self.env.arch.spaces())?;
        let proto = self.fd.calls[fc].proto();
        if !proto.is_output_locked(&self.env.view()) {
            return None;
        }
        proto.output_type()
    }

    fn return_output_type(&self, op: OpId) -> Option<TypeId> {
        self.fd.graph.ir.obank[op].parent()?; // The op must be in a block
        self.fd.funcp.output_type()
    }

    fn userop_input_local(&mut self, _op: OpId, _slot: usize) -> CoreResult<Option<TypeId>> {
        Ok(None)
    }

    fn userop_output_local(&mut self, _op: OpId) -> CoreResult<Option<TypeId>> {
        Ok(None)
    }

    fn userop_operator_name(&self, _op: OpId) -> Option<String> {
        None
    }

    fn cpool_record(&self, _refs: &[u64]) -> Option<CPoolInfo> {
        None
    }

    fn parent_out_headers(&self, op: OpId) -> Option<Vec<String>> {
        let parent = self.fd.graph.ir.obank[op].parent()?;
        let view = self.env.view();
        let b = &self.fd.graph.blocks[parent];
        Some((0..b.size_out()).map(|i| self.fd.block_short_header(&view, b.out_block(i))).collect())
    }
}

