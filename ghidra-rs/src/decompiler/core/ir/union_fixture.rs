//! A hand-built function for the expression and union-resolution tests: a real [`IrGraph`] and
//! [`TypeFactory`], the union cache, and the queries `Funcdata` will answer (prototypes, high
//! symbols) held in tables each test fills.

use std::collections::HashMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::float_format::{FloatFormat, FloatFormatSet};
use crate::decompiler::core::ir::{
    IrGraph, NoBlocks, OpId, PcodeOpBank, VarnodeBank, VarnodeId,
};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, NoRegisters, RegisterLookup};
use crate::decompiler::core::types::{
    CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeField, TypeId,
};
use crate::decompiler::core::typeop::{CPoolInfo, CallParam, TypeOpContext};
use crate::decompiler::opcodes::op_code::OpCode;

use super::bitfield_expression::{BitFieldContext, HighSymbol};
use super::union_flow::{find_truncation, resolve_truncation};
use super::union_resolve::{ProtoFacts, UnionContext, UnionResolutionCache};

pub(super) const RAM: SpaceId = SpaceId(2);
pub(super) const REG: SpaceId = SpaceId(3);
pub(super) const UNIQ: SpaceId = SpaceId(4);
pub(super) const BRAM: SpaceId = SpaceId(5);

pub(super) struct Fx {
    pub mgr: AddrSpaceManager,
    pub tf: TypeFactory,
    pub g: IrGraph,
    pub regs: NoRegisters,
    pub floats: FloatFormatSet,
    pub cache: UnionResolutionCache,
    pub protos: HashMap<OpId, ProtoFacts>,
    pub func_proto: ProtoFacts,
    pub hsyms: HashMap<VarnodeId, HighSymbol>,
    /// Calls to `set_varnode_type`, as (varnode, data-type).
    pub type_updates: Vec<(VarnodeId, TypeId)>,
    pub pc: u64,
    pub int4: TypeId,
    pub uint4: TypeId,
    pub unk4: TypeId,
    pub float4: TypeId,
    pub bool1: TypeId,
}

pub(super) fn fx() -> Fx {
    let mut mgr = AddrSpaceManager::new();
    mgr.insert_space(AddrSpace::constant()).unwrap();
    mgr.insert_space(AddrSpace::other()).unwrap();
    mgr.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    mgr.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0)).unwrap();
    mgr.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    mgr.insert_space(AddrSpace::processor("bram", true, 8, 1, BRAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    mgr.set_default_code_space(RAM).unwrap();
    mgr.set_default_data_space(RAM).unwrap();
    let mut tf = TypeFactory::new(TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    });
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    let uint4 = tf.get_base(4, Metatype::Uint).unwrap();
    let unk4 = tf.get_base(4, Metatype::Unknown).unwrap();
    let float4 = tf.get_base(4, Metatype::Float).unwrap();
    let bool1 = tf.get_base(1, Metatype::Bool).unwrap();
    Fx {
        mgr,
        tf,
        g: IrGraph::new(UNIQ, 0x1000_0000),
        regs: NoRegisters,
        floats: FloatFormatSet::with_defaults(),
        cache: UnionResolutionCache::new(),
        protos: HashMap::new(),
        func_proto: ProtoFacts::default(),
        hsyms: HashMap::new(),
        type_updates: Vec::new(),
        pc: 0x1000,
        int4,
        uint4,
        unk4,
        float4,
        bool1,
    }
}

impl TypeOpContext for Fx {
    fn types(&self) -> &TypeFactory {
        &self.tf
    }
    fn types_mut(&mut self) -> &mut TypeFactory {
        &mut self.tf
    }
    fn spaces(&self) -> &AddrSpaceManager {
        &self.mgr
    }
    fn registers(&self) -> &dyn RegisterLookup {
        &self.regs
    }
    fn vbank(&self) -> &VarnodeBank {
        &self.g.vbank
    }
    fn vbank_mut(&mut self) -> &mut VarnodeBank {
        &mut self.g.vbank
    }
    fn obank(&self) -> &PcodeOpBank {
        &self.g.obank
    }
    fn default_data_space(&self) -> SpaceId {
        RAM
    }
    fn type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        self.read_facing(vn, op)
    }
    fn high_type(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        Ok(self.g.vbank[vn].ty())
    }
    fn high_type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        self.read_facing(vn, op)
    }
    fn high_type_def_facing(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        self.def_facing(vn)
    }
    fn union_find_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        sz: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        Ok(match find_truncation(&*self, union_ty, off, sz, op, slot)? {
            Some((i, n)) => Some((self.tf.get(union_ty).as_union().unwrap().fields[i].ty, n)),
            None => None,
        })
    }
    fn union_resolve_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        Ok(match resolve_truncation(self, union_ty, off, op, slot)? {
            Some((i, n)) => Some((self.tf.get(union_ty).as_union().unwrap().fields[i].ty, n)),
            None => None,
        })
    }
    fn call_param(&self, _op: OpId, _index: usize) -> Option<CallParam> {
        None
    }
    fn call_output_type(&self, _op: OpId) -> Option<TypeId> {
        None
    }
    fn return_output_type(&self, _op: OpId) -> Option<TypeId> {
        None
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
    fn parent_out_headers(&self, _op: OpId) -> Option<Vec<String>> {
        None
    }
}

impl UnionContext for Fx {
    fn float_format(&self, size: i32) -> Option<&FloatFormat> {
        self.floats.get(size)
    }
    fn union_cache(&self) -> &UnionResolutionCache {
        &self.cache
    }
    fn union_cache_mut(&mut self) -> &mut UnionResolutionCache {
        &mut self.cache
    }
    fn call_proto(&self, op: OpId) -> Option<ProtoFacts> {
        self.protos.get(&op).cloned()
    }
    fn function_proto(&self) -> ProtoFacts {
        self.func_proto.clone()
    }
    fn set_varnode_type(&mut self, vn: VarnodeId, ty: TypeId) -> bool {
        self.type_updates.push((vn, ty));
        self.g.vbank[vn].update_type(ty)
    }
}

impl BitFieldContext for Fx {
    fn high_symbol(&mut self, vn: VarnodeId) -> CoreResult<Option<HighSymbol>> {
        Ok(self.hsyms.get(&vn).copied())
    }
}

impl Fx {
    /// A new op with `nin` empty slots.
    pub fn new_op(&mut self, code: OpCode, nin: usize) -> OpId {
        self.pc += 4;
        let op = self.g.new_op(nin, Address::new(RAM, self.pc));
        self.g.op_set_opcode(op, code);
        op
    }

    /// An input register varnode.
    pub fn reg(&mut self, off: u64, size: i32, ty: TypeId) -> VarnodeId {
        let v = self.g.vbank.create(size, Address::new(REG, off), ty, &self.mgr);
        let IrGraph { vbank, obank } = &mut self.g;
        vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap()
    }

    /// A constant.
    pub fn konst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.g.new_constant(size, val, &mut self.tf, &self.mgr).unwrap()
    }

    pub fn set_in(&mut self, op: OpId, slot: usize, vn: VarnodeId) {
        self.g.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }

    /// An op with the given inputs and (optionally) an output of `out` = (size, data-type).
    pub fn wire(&mut self, code: OpCode, ins: &[VarnodeId], out: Option<(i32, TypeId)>) -> OpId {
        let op = self.new_op(code, ins.len());
        for (i, &v) in ins.iter().enumerate() {
            self.set_in(op, i, v);
        }
        if let Some((size, ty)) = out {
            let v = self.g.vbank.create_unique(size, ty, &self.mgr);
            self.g.op_set_output(op, v, &self.mgr).unwrap();
        }
        op
    }

    /// The output of an op.
    pub fn out(&self, op: OpId) -> VarnodeId {
        self.g.obank[op].output().unwrap()
    }

    /// A register-pair operation `code(a, b)` with a unique output of `size`/`ty`; returns the output.
    pub fn bin(&mut self, code: OpCode, a: VarnodeId, b: VarnodeId, size: i32, ty: TypeId) -> VarnodeId {
        let op = self.wire(code, &[a, b], Some((size, ty)));
        self.out(op)
    }

    /// A union `name` with the given (name, data-type) fields, all at offset 0.
    pub fn union_of(&mut self, name: &str, list: &[(&str, TypeId)]) -> TypeId {
        let id = self.tf.get_type_union(name).unwrap();
        let mut fd: Vec<TypeField> = list.iter().map(|&(n, t)| TypeField::new(-1, -1, n, t)).collect();
        self.tf.assign_raw_union_fields(id, &mut fd).unwrap();
        id
    }

    /// A structure `name` with the given fields.
    pub fn struct_of(&mut self, name: &str, list: &[(&str, TypeId)]) -> TypeId {
        let id = self.tf.get_type_struct(name).unwrap();
        let mut fd: Vec<TypeField> = list.iter().map(|&(n, t)| TypeField::new(-1, -1, n, t)).collect();
        self.tf.assign_raw_struct_fields(id, &mut fd, &mut Vec::new()).unwrap();
        id
    }

    /// A pointer of the default size to `to`.
    pub fn ptr(&mut self, to: TypeId) -> TypeId {
        self.tf.get_type_pointer(8, to, 1).unwrap()
    }
}
