//! The [`TypeOpContext`] of a function: what op-code information reads of the function it works on.

use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::float_format::FloatFormat;
use crate::decompiler::core::ir::{
    find_resolve, find_truncation, resolve_truncation, BitFieldContext, HighSymbol, ProtoFacts, UnionContext,
    UnionResolutionCache,
};
use crate::decompiler::core::userop::{SiteOutput, UserOpEnv, UserOpSite};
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
    /// `ty` resolved at the edge (`op`, `slot`) if it needs resolution.
    fn resolved(&self, ty: TypeId, op: Option<OpId>, slot: i32) -> CoreResult<TypeId> {
        if !self.env.types.get(ty).needs_resolution() {
            return Ok(ty);
        }
        match op {
            Some(op) => find_resolve(self, ty, op, slot),
            None => Ok(ty),
        }
    }

    /// The data-type of field `index` of the union (or structure) `ty`.
    fn union_field_type(&self, ty: TypeId, index: usize) -> Option<TypeId> {
        let dt = self.env.types.get(ty);
        dt.as_union().map(|u| &u.fields).or_else(|| dt.as_struct().map(|s| &s.fields)).and_then(|f| f.get(index)).map(|f| f.ty)
    }

    /// The `CALLOTHER` facts a user-op description reads, and its user-op id.
    pub(crate) fn userop_site(&self, op: OpId) -> Option<(u32, UserOpSite)> {
        let (vbank, obank) = (&self.fd.graph.ir.vbank, &self.fd.graph.ir.obank);
        let o = &obank[op];
        if o.code() != crate::decompiler::opcodes::op_code::OpCode::CpuiCallother {
            return None;
        }
        let slot = |i: usize| o.inputs().get(i).copied().flatten();
        let id = vbank[slot(0)?].offset() as u32;
        let site = UserOpSite {
            op_addr: o.addr(),
            num_input: o.num_input(),
            output: o.output().map(|v| SiteOutput { size: vbank[v].size() as u32, ty: vbank[v].ty() }),
            input1_addr: slot(1).map(|v| vbank[v].addr()),
            input2_size: slot(2).map(|v| vbank[v].size() as u32),
            special_propagation: o.does_special_propagation(),
        };
        Some((id, site))
    }

    fn proto_facts(&self, proto: &crate::decompiler::core::fspec::FuncProto) -> ProtoFacts {
        let view = self.env.view();
        let pe = view.params();
        ProtoFacts {
            input_locked: proto.is_input_locked(&view),
            output_locked: proto.is_output_locked(&view),
            param_types: (0..proto.num_params(self.env.db))
                .filter_map(|i| proto.param(i, &view).map(|p| p.ty(pe)))
                .collect(),
            output_type: proto.output_type(),
        }
    }
}

impl UnionContext for FuncOpContext<'_, '_, '_> {
    fn float_format(&self, size: i32) -> Option<&FloatFormat> {
        self.env.arch.float_formats().get(size)
    }

    fn union_cache(&self) -> &UnionResolutionCache {
        &self.fd.union_cache
    }

    fn union_cache_mut(&mut self) -> &mut UnionResolutionCache {
        &mut self.fd.union_cache
    }

    fn call_proto(&self, op: OpId) -> Option<ProtoFacts> {
        let fc = self.fd.get_call_specs(op, self.env.arch.spaces())?;
        Some(self.proto_facts(self.fd.calls[fc].proto()))
    }

    fn function_proto(&self) -> ProtoFacts {
        self.proto_facts(&self.fd.funcp)
    }

    fn set_varnode_type(&mut self, vn: VarnodeId, ty: TypeId) -> bool {
        self.fd.highs.set_varnode_type(&mut self.fd.graph.ir.vbank, vn, ty)
    }
}

impl BitFieldContext for FuncOpContext<'_, '_, '_> {
    fn high_symbol(&mut self, vn: VarnodeId) -> CoreResult<Option<HighSymbol>> {
        let h = self.fd.require_high(vn)?;
        let Some(symbol) = self.fd.high_symbol(&self.env.view(), h)? else { return Ok(None) };
        Ok(Some(HighSymbol {
            symbol,
            ty: self.env.db.symbol(symbol).type_id(),
            offset: self.fd.highs[h].symbol_offset(),
        }))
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
        self.read_facing(vn, op)
    }

    fn spacebase_sub_type(&mut self, sb: TypeId, off: i64) -> CoreResult<Option<(TypeId, i64)>> {
        crate::decompiler::core::rules::batch_c::support::spacebase_sub_type(self.fd, &mut *self.env, sb, off)
    }

    fn high_type(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        let h = self.fd.require_high(vn)?;
        self.fd.high_type_of(&self.env.view(), h)
    }

    fn high_type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        let ty = self.high_type(vn)?;
        let slot = self.fd.graph.ir.obank[op].get_slot(vn).map_or(-1, |s| s as i32);
        self.resolved(ty, Some(op), slot)
    }

    fn high_type_def_facing(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        let ty = self.high_type(vn)?;
        let def = self.fd.graph.ir.vbank[vn].def();
        self.resolved(ty, def, -1)
    }

    fn union_find_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        sz: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        let found = find_truncation(&*self, union_ty, off, sz, op, slot)?;
        Ok(found.and_then(|(i, newoff)| self.union_field_type(union_ty, i).map(|t| (t, newoff))))
    }

    fn union_resolve_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        let found = resolve_truncation(self, union_ty, off, op, slot)?;
        Ok(found.and_then(|(i, newoff)| self.union_field_type(union_ty, i).map(|t| (t, newoff))))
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

    fn userop_input_local(&mut self, op: OpId, slot: usize) -> CoreResult<Option<TypeId>> {
        let Some((id, site)) = self.userop_site(op) else { return Ok(None) };
        let Some(uop) = self.env.arch.userops().op(id) else { return Ok(None) };
        uop.input_local(&site, slot, &mut UserOpEnv { db: &*self.env.db, types: &mut *self.env.types })
    }

    fn userop_output_local(&mut self, op: OpId) -> CoreResult<Option<TypeId>> {
        let Some((id, site)) = self.userop_site(op) else { return Ok(None) };
        let Some(uop) = self.env.arch.userops().op(id) else { return Ok(None) };
        uop.output_local(&site, &mut UserOpEnv { db: &*self.env.db, types: &mut *self.env.types })
    }

    fn userop_operator_name(&self, op: OpId) -> Option<String> {
        let (id, site) = self.userop_site(op)?;
        Some(self.env.arch.userops().op(id)?.operator_name(&site))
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

