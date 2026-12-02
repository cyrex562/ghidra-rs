//! Tests of the op-code information (`typeop.cc`).
//!
//! `unittests/` has no test of `TypeOp`, so these are hand-built cases. The context is the
//! [`Fx`] fixture: a real [`IrGraph`] and [`TypeFactory`], with the queries that `Funcdata`
//! will answer (high types, union resolution, call prototypes, user ops, constant pool) held in
//! tables that each test fills.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::ir::op_flags::{op_addl_flags, op_flags as f};
use crate::decompiler::core::ir::{
    opcode_flags, varnode_flags, IrGraph, OpId, PcodeOp, PcodeOpBank, VarnodeBank, VarnodeId,
};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{
    CastLanguage, CastStrategy, CoreTypeSet, FarPointer, IntPromotionCode, Metatype, TypeEnvironment,
    TypeFactory, TypeField, TypeId,
};
use crate::decompiler::opcodes::op_code::OpCode;

use super::typeop_flags as t;
use super::*;
use OpCode::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const IOP: SpaceId = SpaceId(5);
const FSPEC: SpaceId = SpaceId(6);
const BRAM: SpaceId = SpaceId(7);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    m.insert_space(AddrSpace::iop(IOP)).unwrap();
    m.insert_space(AddrSpace::fspec(FSPEC)).unwrap();
    m.insert_space(AddrSpace::processor("bram", true, 8, 1, BRAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

fn env(far: Option<FarPointer>) -> TypeEnvironment {
    TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: far,
        max_basetype_size: 10,
    }
}

fn types(far: Option<FarPointer>) -> TypeFactory {
    let mut tf = TypeFactory::new(env(far));
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    tf
}

/// A register file of two registers: `RAX` (8 bytes at 0) and `EAX` (its low 4 bytes).
struct Regs;

impl RegisterLookup for Regs {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        match name {
            "RAX" => Some(VarnodeData::new(REG, 0, 8)),
            "EAX" => Some(VarnodeData::new(REG, 0, 4)),
            "RBX" => Some(VarnodeData::new(REG, 8, 8)),
            "EBX" => Some(VarnodeData::new(REG, 8, 4)),
            "EDX" => Some(VarnodeData::new(REG, 0x300, 4)),
            _ => None,
        }
    }
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        match (space, offset, size) {
            (REG, 0, 8) => Some("RAX".into()),
            (REG, 0, 1..=4) => Some("EAX".into()),
            (REG, 8, 8) => Some("RBX".into()),
            (REG, 8, 1..=4) => Some("EBX".into()),
            (REG, 0x300..=0x303, 1..=4) => Some("EDX".into()),
            _ => None,
        }
    }
    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        match (space, offset, size) {
            (REG, 0, 8) => Some("RAX".into()),
            (REG, 0, 4) => Some("EAX".into()),
            (REG, 8, 8) => Some("RBX".into()),
            (REG, 8, 4) => Some("EBX".into()),
            _ => None,
        }
    }
}

/// The test double for everything a `TypeOp` reads of a function.
struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    g: IrGraph,
    regs: Regs,
    table: TypeOpTable,
    cast: CastStrategy,
    pc: u64,
    /// The data-type of a varnode's high-level variable, where it differs from the varnode's own.
    high: HashMap<VarnodeId, TypeId>,
    params: HashMap<(OpId, usize), CallParam>,
    call_out: HashMap<OpId, TypeId>,
    ret_out: Option<TypeId>,
    userop_in: Option<TypeId>,
    userop_out: Option<TypeId>,
    userop_name: Option<String>,
    cpool: Option<CPoolInfo>,
    headers: Option<Vec<String>>,
    union_field: Option<(TypeId, i64)>,
    // frequently used data-types
    int4: TypeId,
    uint4: TypeId,
    unk4: TypeId,
}

fn fx() -> Fx {
    fx_with(None)
}

fn fx_with(far: Option<FarPointer>) -> Fx {
    let mgr = arch();
    let mut tf = types(far);
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    let uint4 = tf.get_base(4, Metatype::Uint).unwrap();
    let unk4 = tf.get_base(4, Metatype::Unknown).unwrap();
    let table = TypeOpTable::register_instructions(&tf, Some(Arc::new(FloatFormatSet::with_defaults())));
    let cast = CastStrategy::new(CastLanguage::C, &tf);
    Fx {
        mgr,
        tf,
        g: IrGraph::new(UNIQ, 0x1000_0000),
        regs: Regs,
        table,
        cast,
        pc: 0x1000,
        high: HashMap::new(),
        params: HashMap::new(),
        call_out: HashMap::new(),
        ret_out: None,
        userop_in: None,
        userop_out: None,
        userop_name: None,
        cpool: None,
        headers: None,
        union_field: None,
        int4,
        uint4,
        unk4,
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
    fn type_read_facing(&mut self, vn: VarnodeId, _op: OpId) -> CoreResult<TypeId> {
        Ok(self.g.vbank[vn].ty())
    }
    fn high_type(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        Ok(self.high.get(&vn).copied().unwrap_or_else(|| self.g.vbank[vn].ty()))
    }
    fn high_type_read_facing(&mut self, vn: VarnodeId, _op: OpId) -> CoreResult<TypeId> {
        self.high_type(vn)
    }
    fn high_type_def_facing(&mut self, vn: VarnodeId) -> CoreResult<TypeId> {
        self.high_type(vn)
    }
    fn union_find_truncation(
        &mut self,
        _union_ty: TypeId,
        _off: i64,
        _sz: i32,
        _op: OpId,
        _slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        Ok(self.union_field)
    }
    fn union_resolve_truncation(
        &mut self,
        _union_ty: TypeId,
        _off: i64,
        _op: OpId,
        _slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        Ok(self.union_field)
    }
    fn call_param(&self, op: OpId, index: usize) -> Option<CallParam> {
        self.params.get(&(op, index)).copied()
    }
    fn call_output_type(&self, op: OpId) -> Option<TypeId> {
        self.call_out.get(&op).copied()
    }
    fn return_output_type(&self, _op: OpId) -> Option<TypeId> {
        self.ret_out
    }
    fn userop_input_local(&mut self, _op: OpId, _slot: usize) -> CoreResult<Option<TypeId>> {
        Ok(self.userop_in)
    }
    fn userop_output_local(&mut self, _op: OpId) -> CoreResult<Option<TypeId>> {
        Ok(self.userop_out)
    }
    fn userop_operator_name(&self, _op: OpId) -> Option<String> {
        self.userop_name.clone()
    }
    fn cpool_record(&self, _refs: &[u64]) -> Option<CPoolInfo> {
        self.cpool.clone()
    }
    fn parent_out_headers(&self, _op: OpId) -> Option<Vec<String>> {
        self.headers.clone()
    }
}

impl Fx {
    fn top(&self, opc: OpCode) -> TypeOp {
        self.table.get(opc).unwrap().clone()
    }
    fn base(&mut self, size: i32, m: Metatype) -> TypeId {
        self.tf.get_base(size, m).unwrap()
    }
    fn ptr(&mut self, to: TypeId) -> TypeId {
        self.tf.get_type_pointer(8, to, 1).unwrap()
    }
    /// How an unnamed varnode of `size` at register offset `off` prints (a `size` that differs
    /// from the default address size is marked).
    fn rv(&self, off: u64, size: i32) -> String {
        let sc = self.mgr.space(REG).shortcut();
        let mark = if size == 8 { String::new() } else { format!(":{size}") };
        format!("{sc}0x{off:08x}{mark}")
    }
    /// A new op with `nin` empty slots.
    fn new_op(&mut self, code: OpCode, nin: usize) -> OpId {
        self.pc += 4;
        let op = self.g.new_op(nin, Address::new(RAM, self.pc));
        self.g.op_set_opcode(op, code);
        op
    }
    /// An input register varnode.
    fn reg(&mut self, off: u64, size: i32, ty: TypeId) -> VarnodeId {
        let v = self.g.vbank.create(size, Address::new(REG, off), ty, &self.mgr);
        let IrGraph { vbank, obank } = &mut self.g;
        vbank.set_input(v, &mut obank.view_mut(crate::decompiler::core::ir::NoBlocks)).unwrap()
    }
    fn konst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.g.new_constant(size, val, &mut self.tf, &self.mgr).unwrap()
    }
    fn set_in(&mut self, op: OpId, slot: usize, vn: VarnodeId) {
        self.g.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }
    fn set_out(&mut self, op: OpId, size: i32, ty: TypeId) -> VarnodeId {
        let v = self.g.vbank.create_unique(size, ty, &self.mgr);
        self.g.op_set_output(op, v, &self.mgr).unwrap()
    }
    /// An op with the given inputs and (optionally) an output of `out` = (size, data-type).
    fn wire(&mut self, code: OpCode, ins: &[VarnodeId], out: Option<(i32, TypeId)>) -> OpId {
        let op = self.new_op(code, ins.len());
        for (i, &v) in ins.iter().enumerate() {
            self.set_in(op, i, v);
        }
        if let Some((size, ty)) = out {
            self.set_out(op, size, ty);
        }
        op
    }
    fn out(&self, op: OpId) -> VarnodeId {
        self.g.obank[op].output().unwrap()
    }
    fn inp(&self, op: OpId, slot: usize) -> VarnodeId {
        self.g.obank[op].input(slot).unwrap()
    }
    fn dt(&self, id: TypeId) -> &crate::decompiler::core::types::Datatype {
        self.tf.get(id)
    }
    fn raw(&self, op: OpId) -> String {
        let opc = self.g.obank[op].code();
        self.table.get(opc).unwrap().raw_string(self, op).unwrap()
    }
    fn out_local(&mut self, op: OpId) -> TypeId {
        let tbl = self.table.clone();
        tbl.output_type_local(self, op).unwrap()
    }
    fn in_local(&mut self, op: OpId, slot: usize) -> TypeId {
        let tbl = self.table.clone();
        tbl.input_type_local(self, op, slot).unwrap()
    }
    fn token(&mut self, op: OpId) -> TypeId {
        let (top, cast) = (self.top(self.g.obank[op].code()), self.cast.clone());
        top.get_output_token(self, op, &cast).unwrap()
    }
    fn input_cast(&mut self, op: OpId, slot: usize) -> Option<TypeId> {
        let (top, cast) = (self.top(self.g.obank[op].code()), self.cast.clone());
        top.get_input_cast(self, op, slot, &cast).unwrap()
    }
    fn propagate(
        &mut self,
        op: OpId,
        alttype: TypeId,
        inslot: i32,
        outslot: i32,
    ) -> Option<TypeId> {
        let top = self.top(self.g.obank[op].code());
        let slot_vn = |fx: &Fx, s: i32| {
            if s < 0 {
                fx.out(op)
            } else {
                fx.inp(op, s as usize)
            }
        };
        let (invn, outvn) = (slot_vn(self, inslot), slot_vn(self, outslot));
        top.propagate_type(self, alttype, op, invn, outvn, inslot, outslot).unwrap()
    }
    fn struct_of(&mut self, name: &str, list: &[(&str, TypeId)]) -> TypeId {
        let id = self.tf.get_type_struct(name).unwrap();
        let mut fd: Vec<TypeField> =
            list.iter().map(|&(n, t)| TypeField::new(-1, -1, n, t)).collect();
        self.tf.assign_raw_struct_fields(id, &mut fd, &mut Vec::new()).unwrap();
        id
    }
}

// ---------------------------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------------------------

/// The display symbol each `TypeOp*` constructor passes to `TypeOp::TypeOp`, transcribed from the
/// constructors in `typeop.cc` (a second, independent copy of `type_op::spec`).
const NAMES: &[(OpCode, &str)] = &[
    (CpuiCopy, "copy"),
    (CpuiLoad, "load"),
    (CpuiStore, "store"),
    (CpuiBranch, "goto"),
    (CpuiCbranch, "goto"),
    (CpuiBranchind, "switch"),
    (CpuiCall, "call"),
    (CpuiCallind, "callind"),
    (CpuiCallother, "syscall"),
    (CpuiReturn, "return"),
    (CpuiIntEqual, "=="),
    (CpuiIntNotequal, "!="),
    (CpuiIntSless, "<"),
    (CpuiIntSlessequal, "<="),
    (CpuiIntLess, "<"),
    (CpuiIntLessequal, "<="),
    (CpuiIntZext, "ZEXT"),
    (CpuiIntSext, "SEXT"),
    (CpuiIntAdd, "+"),
    (CpuiIntSub, "-"),
    (CpuiIntCarry, "CARRY"),
    (CpuiIntScarry, "SCARRY"),
    (CpuiIntSborrow, "SBORROW"),
    (CpuiInt2comp, "-"),
    (CpuiIntNegate, "~"),
    (CpuiIntXor, "^"),
    (CpuiIntAnd, "&"),
    (CpuiIntOr, "|"),
    (CpuiIntLeft, "<<"),
    (CpuiIntRight, ">>"),
    (CpuiIntSright, ">>"),
    (CpuiIntMult, "*"),
    (CpuiIntDiv, "/"),
    (CpuiIntSdiv, "/"),
    (CpuiIntRem, "%"),
    (CpuiIntSrem, "%"),
    (CpuiBoolNegate, "!"),
    (CpuiBoolXor, "^^"),
    (CpuiBoolAnd, "&&"),
    (CpuiBoolOr, "||"),
    (CpuiFloatEqual, "=="),
    (CpuiFloatNotequal, "!="),
    (CpuiFloatLess, "<"),
    (CpuiFloatLessequal, "<="),
    (CpuiFloatNan, "NAN"),
    (CpuiFloatAdd, "+"),
    (CpuiFloatDiv, "/"),
    (CpuiFloatMult, "*"),
    (CpuiFloatSub, "-"),
    (CpuiFloatNeg, "-"),
    (CpuiFloatAbs, "ABS"),
    (CpuiFloatSqrt, "SQRT"),
    (CpuiFloatInt2float, "INT2FLOAT"),
    (CpuiFloatFloat2float, "FLOAT2FLOAT"),
    (CpuiFloatTrunc, "TRUNC"),
    (CpuiFloatCeil, "CEIL"),
    (CpuiFloatFloor, "FLOOR"),
    (CpuiFloatRound, "ROUND"),
    (CpuiMultiequal, "?"),
    (CpuiIndirect, "[]"),
    (CpuiPiece, "CONCAT"),
    (CpuiSubpiece, "SUB"),
    (CpuiCast, "(cast)"),
    (CpuiPtradd, "+"),
    (CpuiPtrsub, "->"),
    (CpuiSegmentop, "segmentop"),
    (CpuiCpoolref, "cpoolref"),
    (CpuiNew, "new"),
    (CpuiInsert, "INSERT"),
    (CpuiZpull, "ZPULL"),
    (CpuiPopcount, "POPCOUNT"),
    (CpuiLzcount, "LZCOUNT"),
    (CpuiSpull, "SPULL"),
];

#[test]
fn every_opcode_is_registered_with_its_name() {
    let fx = fx();
    // the registered set is exactly the op-codes `registerInstructions` assigns
    let registered: Vec<OpCode> = fx.table.iter().map(|o| o.opcode()).collect();
    let mut expected: Vec<OpCode> = NAMES.iter().map(|&(o, _)| o).collect();
    expected.sort_by_key(|o| o.ordinal());
    assert_eq!(registered, expected);
    for &(opc, name) in NAMES {
        let top = fx.table.get(opc).unwrap();
        assert_eq!(top.name(), name, "{opc:?}");
        assert_eq!(top.opcode(), opc);
    }
    // every op-code of the enumeration except the blank one and UNUSED1 has one
    for i in 1..CpuiMax.ordinal() {
        let opc = OpCode::from_ordinal(i).unwrap();
        assert_eq!(fx.table.get(opc).is_some(), opc != CpuiUnused1, "{opc:?}");
    }
    assert!(fx.table.get(DoNotUseMeIAmEnumElementZero).is_none());
    assert!(fx.table.get(CpuiMax).is_none());
    assert!(fx.table.get(CpuiUnused1).is_none());
}

#[test]
fn flags_match_the_op_flag_table_of_d6a() {
    let fx = fx();
    for top in fx.table.iter() {
        assert_eq!(top.flags(), opcode_flags(top.opcode()), "{:?}", top.opcode());
    }
    assert!(fx.top(CpuiIntAdd).is_commutative());
    assert!(!fx.top(CpuiIntSub).is_commutative());
    assert!(fx.top(CpuiFloatEqual).is_commutative());
}

#[test]
fn every_opcode_has_a_matching_behavior() {
    let fx = fx();
    for top in fx.table.iter() {
        let b = top.behavior().unwrap_or_else(|| panic!("{:?} has no behavior", top.opcode()));
        assert_eq!(b.opcode(), top.opcode());
    }
    // LOAD, STORE and the other special ops have the "dummy" behavior of the base class
    assert!(fx.top(CpuiLoad).evaluate_unary(4, 4, 1).is_err());
    assert!(fx.top(CpuiInsert).evaluate_ternary(4, 4, 1, 2, 3).is_err());
    // the behaviors of real arithmetic
    assert_eq!(fx.top(CpuiIntAdd).evaluate_binary(4, 4, 0xffff_ffff, 1).unwrap(), 0);
    assert_eq!(fx.top(CpuiIntSub).evaluate_binary(4, 4, 1, 2).unwrap(), 0xffff_ffff);
    assert_eq!(fx.top(CpuiIntNegate).evaluate_unary(4, 4, 0).unwrap(), 0xffff_ffff);
    assert_eq!(fx.top(CpuiIntAdd).recover_input_binary(0, 4, 5, 4, 2).unwrap(), 3);
    assert_eq!(fx.top(CpuiInt2comp).recover_input_unary(4, 0xffff_fffe, 4).unwrap(), 2);
    // float formats were handed down from the table's `Translate`
    let two = 2.0f32.to_bits() as u64;
    let three = 3.0f32.to_bits() as u64;
    let five = fx.top(CpuiFloatAdd).evaluate_binary(4, 4, two, three).unwrap();
    assert_eq!(f32::from_bits(five as u32), 5.0);
}

#[test]
fn additional_flags_follow_the_constructors() {
    let fx = fx();
    let expect: &[(OpCode, u32)] = &[
        (CpuiIntEqual, t::INHERITS_SIGN),
        (CpuiIntNotequal, t::INHERITS_SIGN),
        (CpuiIntSless, t::INHERITS_SIGN),
        (CpuiIntSlessequal, t::INHERITS_SIGN),
        (CpuiIntLess, t::INHERITS_SIGN),
        (CpuiIntLessequal, t::INHERITS_SIGN),
        (CpuiIntAdd, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntSub, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntCarry, t::ARITHMETIC_OP),
        (CpuiIntScarry, t::ARITHMETIC_OP),
        (CpuiIntSborrow, t::ARITHMETIC_OP),
        (CpuiInt2comp, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntNegate, t::LOGICAL_OP | t::INHERITS_SIGN),
        (CpuiIntXor, t::LOGICAL_OP | t::INHERITS_SIGN),
        (CpuiIntAnd, t::LOGICAL_OP | t::INHERITS_SIGN),
        (CpuiIntOr, t::LOGICAL_OP | t::INHERITS_SIGN),
        (CpuiIntLeft, t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP),
        (CpuiIntRight, t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP),
        (CpuiIntSright, t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO | t::SHIFT_OP),
        (CpuiIntMult, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntDiv, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntSdiv, t::ARITHMETIC_OP | t::INHERITS_SIGN),
        (CpuiIntRem, t::ARITHMETIC_OP | t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO),
        (CpuiIntSrem, t::ARITHMETIC_OP | t::INHERITS_SIGN | t::INHERITS_SIGN_ZERO),
        (CpuiBoolNegate, t::LOGICAL_OP),
        (CpuiBoolXor, t::LOGICAL_OP),
        (CpuiBoolAnd, t::LOGICAL_OP),
        (CpuiBoolOr, t::LOGICAL_OP),
        (CpuiPtradd, t::ARITHMETIC_OP),
        (CpuiPtrsub, t::ARITHMETIC_OP),
    ];
    for top in fx.table.iter() {
        let opc = top.opcode();
        let want = match expect.iter().find(|&&(o, _)| o == opc) {
            Some(&(_, w)) => w,
            None if opc.ordinal() >= CpuiFloatEqual.ordinal()
                && opc.ordinal() <= CpuiFloatRound.ordinal()
                && opc != CpuiUnused1 =>
            {
                t::FLOATINGPOINT_OP
            }
            None => 0,
        };
        assert_eq!(top.addl_flags(), want, "{opc:?}");
    }
    let r = fx.top(CpuiIntRight);
    assert!(r.inherits_sign() && r.inherits_sign_first_param_only() && r.is_shift_op());
    assert!(!r.is_arithmetic_op() && !r.is_logical_op() && !r.is_floating_point_op());
    assert!(fx.top(CpuiFloatSqrt).is_floating_point_op());
    assert!(fx.top(CpuiIntXor).is_logical_op());
    assert!(fx.top(CpuiIntDiv).is_arithmetic_op());
}

#[test]
fn generic_classes_and_meta_types() {
    let fx = fx();
    let cases: &[(OpCode, TypeOpClass, Metatype, Metatype)] = &[
        (CpuiIntEqual, TypeOpClass::Binary, Metatype::Bool, Metatype::Int),
        (CpuiIntLess, TypeOpClass::Binary, Metatype::Bool, Metatype::Uint),
        (CpuiIntZext, TypeOpClass::Func, Metatype::Uint, Metatype::Uint),
        (CpuiIntSext, TypeOpClass::Func, Metatype::Int, Metatype::Int),
        (CpuiIntCarry, TypeOpClass::Func, Metatype::Bool, Metatype::Uint),
        (CpuiIntScarry, TypeOpClass::Func, Metatype::Bool, Metatype::Int),
        (CpuiInt2comp, TypeOpClass::Unary, Metatype::Int, Metatype::Int),
        (CpuiIntNegate, TypeOpClass::Unary, Metatype::Uint, Metatype::Uint),
        (CpuiBoolNegate, TypeOpClass::Unary, Metatype::Bool, Metatype::Bool),
        (CpuiFloatNan, TypeOpClass::Func, Metatype::Bool, Metatype::Float),
        (CpuiFloatNeg, TypeOpClass::Unary, Metatype::Float, Metatype::Float),
        (CpuiFloatInt2float, TypeOpClass::Func, Metatype::Float, Metatype::Int),
        (CpuiFloatTrunc, TypeOpClass::Func, Metatype::Int, Metatype::Float),
        (CpuiPiece, TypeOpClass::Func, Metatype::Unknown, Metatype::Unknown),
        (CpuiInsert, TypeOpClass::Func, Metatype::Unknown, Metatype::Int),
        (CpuiZpull, TypeOpClass::Func, Metatype::Uint, Metatype::Int),
        (CpuiSpull, TypeOpClass::Func, Metatype::Int, Metatype::Int),
        (CpuiPopcount, TypeOpClass::Func, Metatype::Int, Metatype::Unknown),
        (CpuiCopy, TypeOpClass::Plain, Metatype::Unknown, Metatype::Unknown),
        (CpuiPtradd, TypeOpClass::Plain, Metatype::Unknown, Metatype::Unknown),
    ];
    for &(opc, class, out, inp) in cases {
        let top = fx.top(opc);
        assert_eq!(top.class(), class, "{opc:?}");
        assert_eq!((top.metatype_out(), top.metatype_in()), (out, inp), "{opc:?}");
    }
}

#[test]
fn select_java_operators_toggles_the_unsigned_ops_and_the_shift_symbol() {
    let mut fx = fx();
    let ops = [CpuiIntNegate, CpuiIntXor, CpuiIntOr, CpuiIntAnd, CpuiIntRight];
    fx.table.select_java_operators(true);
    for opc in ops {
        let top = fx.top(opc);
        assert_eq!((top.metatype_in(), top.metatype_out()), (Metatype::Int, Metatype::Int), "{opc:?}");
    }
    let zext = fx.top(CpuiIntZext);
    assert_eq!((zext.metatype_in(), zext.metatype_out()), (Metatype::Unknown, Metatype::Int));
    assert_eq!(fx.top(CpuiIntRight).name(), ">>>");
    assert_eq!(fx.top(CpuiIntSright).name(), ">>"); // arithmetic shift is unchanged
    // a Java ZEXT input is an untyped value
    let a = fx.reg(0, 2, fx.unk4);
    let op = fx.wire(CpuiIntZext, &[a], Some((4, fx.uint4)));
    let local = fx.in_local(op, 0);
    assert_eq!(fx.dt(local).metatype(), Metatype::Unknown);
    fx.table.select_java_operators(false);
    for opc in ops {
        let top = fx.top(opc);
        assert_eq!((top.metatype_in(), top.metatype_out()), (Metatype::Uint, Metatype::Uint), "{opc:?}");
    }
    let zext = fx.top(CpuiIntZext);
    assert_eq!((zext.metatype_in(), zext.metatype_out()), (Metatype::Uint, Metatype::Uint));
    assert_eq!(fx.top(CpuiIntRight).name(), ">>");
    // plain op-codes ignore the metatype setters
    let mut copy = fx.top(CpuiCopy);
    copy.set_metatype_in(Metatype::Int);
    copy.set_metatype_out(Metatype::Int);
    assert_eq!((copy.metatype_in(), copy.metatype_out()), (Metatype::Unknown, Metatype::Unknown));
}

#[test]
fn near_and_far_pointer_sizes_come_from_the_factory() {
    let plain = fx();
    assert_eq!(plain.top(CpuiPiece).near_pointer_size, 0);
    assert_eq!(plain.top(CpuiSubpiece).far_pointer_size, 0);
    let far = fx_with(Some(FarPointer { inner_size: 2, base_size: 2 }));
    for opc in [CpuiPiece, CpuiSubpiece] {
        let top = far.top(opc);
        assert_eq!((top.near_pointer_size, top.far_pointer_size), (2, 4), "{opc:?}");
    }
    assert_eq!(far.top(CpuiIntAdd).near_pointer_size, 0);
}

#[test]
fn architecture_builds_the_table() {
    // `Architecture::build_type_ops` is `register_instructions` with the architecture's floats
    let tf = types(None);
    let floats = Arc::new(FloatFormatSet::with_defaults());
    let table = TypeOpTable::register_instructions(&tf, Some(floats));
    assert_eq!(table.iter().count(), NAMES.len());
}

// ---------------------------------------------------------------------------------------------
// getOutputLocal / getInputLocal
// ---------------------------------------------------------------------------------------------

#[test]
fn generic_classes_type_inputs_and_outputs_by_metatype_and_size() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    let int4 = fx.int4;
    let cases: &[(OpCode, Metatype, Metatype)] = &[
        (CpuiIntAdd, Metatype::Int, Metatype::Int),
        (CpuiIntSub, Metatype::Int, Metatype::Int),
        (CpuiIntXor, Metatype::Uint, Metatype::Uint),
        (CpuiIntAnd, Metatype::Uint, Metatype::Uint),
        (CpuiIntMult, Metatype::Int, Metatype::Int),
        (CpuiIntDiv, Metatype::Uint, Metatype::Uint),
        (CpuiIntSdiv, Metatype::Int, Metatype::Int),
        (CpuiIntSless, Metatype::Bool, Metatype::Int),
        (CpuiIntLess, Metatype::Bool, Metatype::Uint),
        (CpuiIntEqual, Metatype::Bool, Metatype::Int),
        (CpuiIntCarry, Metatype::Bool, Metatype::Uint),
        (CpuiIntSborrow, Metatype::Bool, Metatype::Int),
        (CpuiBoolAnd, Metatype::Bool, Metatype::Bool),
        (CpuiFloatEqual, Metatype::Bool, Metatype::Float),
        (CpuiFloatAdd, Metatype::Float, Metatype::Float),
        (CpuiPiece, Metatype::Unknown, Metatype::Unknown),
    ];
    for &(opc, mout, min) in cases {
        let osize = if mout == Metatype::Bool { 1 } else { 4 };
        let op = fx.wire(opc, &[a, b], Some((osize, int4)));
        let (lo, li0, li1) = (fx.out_local(op), fx.in_local(op, 0), fx.in_local(op, 1));
        assert_eq!((fx.dt(lo).metatype(), fx.dt(lo).size()), (mout, osize), "{opc:?} out");
        for l in [li0, li1] {
            assert_eq!((fx.dt(l).metatype(), fx.dt(l).size()), (min, 4), "{opc:?} in");
        }
    }
}

#[test]
fn plain_op_codes_use_the_unknown_type_of_the_varnode_size() {
    let mut fx = fx();
    let a = fx.reg(0, 8, fx.unk4);
    let op = fx.wire(CpuiCopy, &[a], Some((8, fx.int4)));
    let (lo, li) = (fx.out_local(op), fx.in_local(op, 0));
    assert_eq!(lo, fx.base(8, Metatype::Unknown));
    assert_eq!(li, lo);
    // MULTIEQUAL, CAST, SEGMENTOP, NEW take the default too
    for opc in [CpuiMultiequal, CpuiCast, CpuiSegmentop, CpuiNew, CpuiLoad] {
        let op = fx.wire(opc, &[a], Some((2, fx.int4)));
        let (lo, li) = (fx.out_local(op), fx.in_local(op, 0));
        assert_eq!(lo, fx.base(2, Metatype::Unknown), "{opc:?}");
        assert_eq!(li, fx.base(8, Metatype::Unknown), "{opc:?}");
    }
}

#[test]
fn shifts_type_their_amount_as_a_plain_int() {
    let mut fx = fx();
    let (a, n) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 1, fx.unk4));
    for (opc, m) in [(CpuiIntLeft, Metatype::Int), (CpuiIntRight, Metatype::Uint), (CpuiIntSright, Metatype::Int)] {
        let op = fx.wire(opc, &[a, n], Some((4, fx.int4)));
        let (l0, l1) = (fx.in_local(op, 0), fx.in_local(op, 1));
        assert_eq!(fx.dt(l0).metatype(), m, "{opc:?}");
        // `getBaseNoChar(1, TYPE_INT)`, not the char-like int1
        let no_char = fx.tf.get_base_no_char(1, Metatype::Int).unwrap();
        assert_eq!(l1, no_char, "{opc:?}");
    }
}

#[test]
fn specific_input_and_output_types() {
    let mut fx = fx();
    let (a, b, c) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4), fx.reg(16, 8, fx.unk4));
    // PTRADD/PTRSUB are typed as INT_ADD
    let op = fx.wire(CpuiPtradd, &[c, b, a], Some((8, fx.int4)));
    for slot in 0..3 {
        let l = fx.in_local(op, slot);
        assert_eq!(fx.dt(l).metatype(), Metatype::Int);
    }
    let l = fx.out_local(op);
    assert_eq!((fx.dt(l).metatype(), fx.dt(l).size()), (Metatype::Int, 8));
    let op = fx.wire(CpuiPtrsub, &[c, b], Some((8, fx.int4)));
    let l = fx.out_local(op);
    assert_eq!(fx.dt(l).metatype(), Metatype::Int);
    // INSERT: the first two inputs are untyped
    let op = fx.wire(CpuiInsert, &[a, b, a, b], Some((4, fx.int4)));
    for (slot, m) in [(0, Metatype::Unknown), (1, Metatype::Unknown), (2, Metatype::Int), (3, Metatype::Int)] {
        let l = fx.in_local(op, slot);
        assert_eq!(fx.dt(l).metatype(), m, "INSERT {slot}");
    }
    // ZPULL/SPULL: only the first input is untyped
    for opc in [CpuiZpull, CpuiSpull] {
        let op = fx.wire(opc, &[a, b, a], Some((4, fx.int4)));
        let (l0, l1) = (fx.in_local(op, 0), fx.in_local(op, 1));
        assert_eq!(fx.dt(l0).metatype(), Metatype::Unknown, "{opc:?}");
        assert_eq!(fx.dt(l1).metatype(), Metatype::Int, "{opc:?}");
    }
    let op = fx.wire(CpuiZpull, &[a, b, a], Some((4, fx.int4)));
    let lo = fx.out_local(op);
    assert_eq!(fx.dt(lo).metatype(), Metatype::Uint);
    // POPCOUNT: unknown in, int out
    let op = fx.wire(CpuiPopcount, &[a], Some((1, fx.int4)));
    let (li, lo) = (fx.in_local(op, 0), fx.out_local(op));
    assert_eq!((fx.dt(li).metatype(), fx.dt(lo).metatype()), (Metatype::Unknown, Metatype::Int));
}

#[test]
fn cbranch_inputs_are_a_code_pointer_and_a_bool() {
    let mut fx = fx();
    let dest = fx.reg(0, 8, fx.unk4);
    let cond = fx.reg(8, 1, fx.unk4);
    let op = fx.wire(CpuiCbranch, &[dest, cond], None);
    let l1 = fx.in_local(op, 1);
    assert_eq!((fx.dt(l1).metatype(), fx.dt(l1).size()), (Metatype::Bool, 1));
    let l0 = fx.in_local(op, 0);
    let code = fx.tf.get_type_code().unwrap();
    assert_eq!(l0, fx.tf.get_type_pointer(8, code, 1).unwrap());
}

#[test]
fn indirect_second_input_is_a_code_pointer_in_the_space_of_the_indirect_target() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.unk4);
    let target = fx.wire(CpuiCall, &[a], None);
    let iop = fx.g.new_varnode_iop(target, &mut fx.tf, &fx.mgr).unwrap();
    let op = fx.wire(CpuiIndirect, &[a, iop], Some((4, fx.int4)));
    let l0 = fx.in_local(op, 0);
    assert_eq!(l0, fx.base(4, Metatype::Unknown));
    let l1 = fx.in_local(op, 1);
    let code = fx.tf.get_type_code().unwrap();
    assert_eq!(l1, fx.tf.get_type_pointer(4, code, 1).unwrap());
}

#[test]
fn callind_target_is_a_code_pointer_of_the_ops_space() {
    let mut fx = fx();
    let target = fx.reg(0, 8, fx.unk4);
    let arg = fx.reg(8, 4, fx.unk4);
    let op = fx.wire(CpuiCallind, &[target, arg], None);
    let l0 = fx.in_local(op, 0);
    let code = fx.tf.get_type_code().unwrap();
    assert_eq!(l0, fx.tf.get_type_pointer(8, code, 1).unwrap());
    // no call specification: the size-based default
    let l1 = fx.in_local(op, 1);
    assert_eq!(l1, fx.base(4, Metatype::Unknown));
    // typelocked parameter
    fx.params.insert((op, 0), CallParam { ty: fx.int4, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), fx.int4);
    // CALLIND (unlike CALL) does not compare the parameter size to the varnode's
    let int8 = fx.base(8, Metatype::Int);
    fx.params.insert((op, 0), CallParam { ty: int8, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), int8);
    // a void parameter is ignored
    let void = fx.tf.get_type_void().unwrap();
    fx.params.insert((op, 0), CallParam { ty: void, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
    // output: only if the specification locks it, and not void
    let out = fx.set_out(op, 4, fx.int4);
    let _ = out;
    assert_eq!(fx.out_local(op), fx.base(4, Metatype::Unknown));
    fx.call_out.insert(op, fx.uint4);
    assert_eq!(fx.out_local(op), fx.uint4);
    fx.call_out.insert(op, void);
    assert_eq!(fx.out_local(op), fx.base(4, Metatype::Unknown));
}

#[test]
fn this_pointer_parameters_are_typelocked_when_they_point_to_a_structure() {
    let mut fx = fx();
    let target = fx.reg(0, 8, fx.unk4);
    let arg = fx.reg(8, 8, fx.unk4);
    let op = fx.wire(CpuiCallind, &[target, arg], None);
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let st = fx.struct_of("obj", &[("a", int4), ("b", int4)]);
    let pst = fx.ptr(st);
    let pint = fx.ptr(int4);
    fx.params.insert((op, 0), CallParam { ty: pst, type_locked: false, this_pointer: true });
    assert_eq!(fx.in_local(op, 1), pst);
    // a `this` pointer to a non-structure is not
    fx.params.insert((op, 0), CallParam { ty: pint, type_locked: false, this_pointer: true });
    assert_eq!(fx.in_local(op, 1), fx.base(8, Metatype::Unknown));
    // neither is a plain unlocked parameter
    fx.params.insert((op, 0), CallParam { ty: int8, type_locked: false, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), fx.base(8, Metatype::Unknown));
}

#[test]
fn call_uses_the_fspec_varnode_and_checks_the_parameter_size() {
    let mut fx = fx();
    let fspec = fx.g.vbank.create(8, Address::new(FSPEC, 0x100), fx.unk4, &fx.mgr);
    let arg = fx.reg(0, 4, fx.unk4);
    let op = fx.wire(CpuiCall, &[fspec, arg], None);
    // not locked: default
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
    fx.params.insert((op, 0), CallParam { ty: fx.int4, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), fx.int4);
    // a locked parameter bigger than the varnode does not match
    let int8 = fx.base(8, Metatype::Int);
    fx.params.insert((op, 0), CallParam { ty: int8, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
    // a smaller one does
    let int2 = fx.base(2, Metatype::Int);
    fx.params.insert((op, 0), CallParam { ty: int2, type_locked: true, this_pointer: false });
    assert_eq!(fx.in_local(op, 1), int2);
    // slot 0 is the call target
    assert_eq!(fx.in_local(op, 0), fx.base(8, Metatype::Unknown));
    // output
    fx.set_out(op, 4, fx.int4);
    fx.call_out.insert(op, fx.uint4);
    assert_eq!(fx.out_local(op), fx.uint4);

    // a CALL whose first input is not an fspec reference ignores the specification
    let direct = fx.reg(32, 8, fx.unk4);
    let op2 = fx.wire(CpuiCall, &[direct, arg], Some((4, fx.int4)));
    fx.params.insert((op2, 0), CallParam { ty: fx.int4, type_locked: true, this_pointer: false });
    fx.call_out.insert(op2, fx.uint4);
    assert_eq!(fx.in_local(op2, 1), fx.base(4, Metatype::Unknown));
    assert_eq!(fx.out_local(op2), fx.base(4, Metatype::Unknown));
}

#[test]
fn return_values_take_the_function_output_type_if_the_size_matches() {
    let mut fx = fx();
    let (target, val) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    let op = fx.wire(CpuiReturn, &[target, val], None);
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown)); // no enclosing function
    fx.ret_out = Some(fx.uint4);
    assert_eq!(fx.in_local(op, 1), fx.uint4);
    assert_eq!(fx.in_local(op, 0), fx.base(4, Metatype::Unknown)); // slot 0 is the return address
    let int8 = fx.base(8, Metatype::Int);
    fx.ret_out = Some(int8); // size mismatch
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
    let void = fx.tf.get_type_void().unwrap();
    fx.ret_out = Some(void);
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
}

#[test]
fn callother_asks_the_user_op() {
    let mut fx = fx();
    let (idx, a) = (fx.konst(4, 7), fx.reg(0, 4, fx.unk4));
    let op = fx.wire(CpuiCallother, &[idx, a], Some((4, fx.int4)));
    assert_eq!(fx.in_local(op, 1), fx.base(4, Metatype::Unknown));
    assert_eq!(fx.out_local(op), fx.base(4, Metatype::Unknown));
    fx.userop_in = Some(fx.uint4);
    fx.userop_out = Some(fx.int4);
    assert_eq!(fx.in_local(op, 1), fx.uint4);
    assert_eq!(fx.out_local(op), fx.int4);
}

#[test]
fn cpoolref_output_comes_from_the_record() {
    let mut fx = fx();
    let (a, b, c) = (fx.reg(0, 4, fx.unk4), fx.konst(8, 0x10), fx.konst(8, 0x20));
    let op = fx.wire(CpuiCpoolref, &[a, b, c], Some((4, fx.int4)));
    assert_eq!(fx.out_local(op), fx.base(4, Metatype::Unknown));
    let l = fx.in_local(op, 1);
    assert_eq!((fx.dt(l).metatype(), fx.dt(l).size()), (Metatype::Int, 8));
    fx.cpool = Some(CPoolInfo { tag: CPoolTag::PointerField, byte_data: Vec::new(), instance_of: false, ty: fx.uint4, token: "Foo".into() });
    assert_eq!(fx.out_local(op), fx.uint4);
    fx.cpool = Some(CPoolInfo { tag: CPoolTag::InstanceOf, byte_data: Vec::new(), instance_of: true, ty: fx.uint4, token: "Foo".into() });
    let l = fx.out_local(op);
    assert_eq!((fx.dt(l).metatype(), fx.dt(l).size()), (Metatype::Bool, 1));
    assert_eq!(fx.cast.promote_size(), 4);
}

// ---------------------------------------------------------------------------------------------
// getOutputToken
// ---------------------------------------------------------------------------------------------

#[test]
fn default_output_token_is_the_local_output_type() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    let op = fx.wire(CpuiIntEqual, &[a, b], Some((1, fx.unk4)));
    let (tok, local) = (fx.token(op), fx.out_local(op));
    assert_eq!(tok, local);
    assert_eq!(fx.dt(tok).metatype(), Metatype::Bool);
}

#[test]
fn copy_token_is_the_high_type_of_the_input() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.int4);
    let op = fx.wire(CpuiCopy, &[a], Some((4, fx.int4)));
    assert_eq!(fx.token(op), fx.int4);
    fx.high.insert(a, fx.uint4);
    assert_eq!(fx.token(op), fx.uint4);
}

#[test]
fn arithmetic_tokens_pick_the_most_specific_input_type() {
    let mut fx = fx();
    let (i, u) = (fx.reg(0, 4, fx.int4), fx.reg(8, 4, fx.unk4));
    for opc in [CpuiIntAdd, CpuiIntSub, CpuiIntMult, CpuiIntAnd, CpuiIntOr, CpuiIntXor] {
        let op = fx.wire(opc, &[i, u], Some((4, fx.unk4)));
        assert_eq!(fx.token(op), fx.int4, "{opc:?}");
        let op = fx.wire(opc, &[u, i], Some((4, fx.unk4)));
        assert_eq!(fx.token(op), fx.int4, "{opc:?} swapped");
    }
    for opc in [CpuiInt2comp, CpuiIntNegate] {
        let op = fx.wire(opc, &[i], Some((4, fx.unk4)));
        assert_eq!(fx.token(op), fx.int4, "{opc:?}");
    }
    // a boolean operand counts as an integer of its size
    let b = fx.reg(16, 1, fx.int4);
    let bt = fx.base(1, Metatype::Bool);
    fx.high.insert(b, bt);
    let op = fx.wire(CpuiIntAdd, &[b, b], Some((1, fx.unk4)));
    let tok = fx.token(op);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Int, 1));
}

#[test]
fn shift_tokens_take_the_type_of_the_shifted_value() {
    let mut fx = fx();
    let (a, n) = (fx.reg(0, 4, fx.uint4), fx.reg(8, 1, fx.unk4));
    for opc in [CpuiIntLeft, CpuiIntRight, CpuiIntSright] {
        let op = fx.wire(opc, &[a, n], Some((4, fx.int4)));
        assert_eq!(fx.token(op), fx.uint4, "{opc:?}");
    }
    let b = fx.reg(16, 1, fx.unk4);
    let bt = fx.base(1, Metatype::Bool);
    fx.high.insert(b, bt);
    let op = fx.wire(CpuiIntLeft, &[b, n], Some((1, fx.int4)));
    let tok = fx.token(op);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Int, 1));
}

#[test]
fn load_token_is_the_pointed_to_type_if_sizes_agree() {
    let mut fx = fx();
    let p = fx.reg(0, 8, fx.unk4);
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let op = fx.wire(CpuiLoad, &[sp, p], Some((4, fx.unk4)));
    let pint = fx.ptr(fx.int4);
    fx.high.insert(p, pint);
    assert_eq!(fx.token(op), fx.int4);
    // a pointer to something of another size: the output's own type
    let int2 = fx.base(2, Metatype::Int);
    let pint2 = fx.ptr(int2);
    fx.high.insert(p, pint2);
    let out = fx.out(op);
    fx.high.insert(out, fx.uint4);
    assert_eq!(fx.token(op), fx.uint4);
    // not a pointer at all
    fx.high.insert(p, fx.int4);
    assert_eq!(fx.token(op), fx.uint4);
}

#[test]
fn ptradd_token_is_the_pointer_type_and_ptrsub_goes_down_one_level() {
    let mut fx = fx();
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let outer = fx.struct_of("outer", &[("head", int8), ("x", int4)]);
    let p = fx.reg(0, 8, fx.unk4);
    let pouter = fx.ptr(outer);
    fx.high.insert(p, pouter);
    let (idx, size) = (fx.konst(8, 1), fx.konst(8, 16));
    let op = fx.wire(CpuiPtradd, &[p, idx, size], Some((8, fx.unk4)));
    assert_eq!(fx.token(op), pouter);
    // PTRSUB(p, 8): a pointer to the field at offset 8
    let c8 = fx.konst(8, 8);
    let sub = fx.wire(CpuiPtrsub, &[p, c8], Some((8, fx.unk4)));
    assert_eq!(fx.token(sub), fx.ptr(int4));
    // PTRSUB(p, 4) lands in the middle of `head`: a pointer to an unknown byte
    let c4 = fx.konst(8, 4);
    let sub = fx.wire(CpuiPtrsub, &[p, c4], Some((8, fx.unk4)));
    let unk1 = fx.base(1, Metatype::Unknown);
    let want = fx.ptr(unk1);
    assert_eq!(fx.token(sub), want);
    // a non-pointer input: the default
    let q = fx.reg(16, 8, fx.int4);
    let sub = fx.wire(CpuiPtrsub, &[q, c8], Some((8, fx.unk4)));
    let (tok, local) = (fx.token(sub), fx.out_local(sub));
    assert_eq!(tok, local);
}

#[test]
fn piece_and_subpiece_tokens() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    // PIECE: the integer type of the output, else uint
    let piece = fx.wire(CpuiPiece, &[a, b], Some((8, fx.unk4)));
    let tok = fx.token(piece);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Uint, 8));
    let int8 = fx.base(8, Metatype::Int);
    let out = fx.out(piece);
    fx.high.insert(out, int8);
    assert_eq!(fx.token(piece), int8);
    // SUBPIECE of an integer: a cast to the output type, or int if that is unknown
    let big = fx.reg(16, 8, int8);
    let lsb = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[big, lsb], Some((4, fx.unk4)));
    let tok = fx.token(sub);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Int, 4));
    let out = fx.out(sub);
    fx.high.insert(out, fx.uint4);
    assert_eq!(fx.token(sub), fx.uint4);
    // SUBPIECE out of a structure takes the field type when the sizes agree
    let flt4 = fx.base(4, Metatype::Float);
    let st = fx.struct_of("pair", &[("x", fx.int4), ("y", flt4)]);
    let s = fx.reg(32, 8, st);
    let four = fx.konst(4, 4);
    let sub = fx.wire(CpuiSubpiece, &[s, four], Some((4, fx.unk4)));
    assert_eq!(fx.token(sub), flt4);
    // a field of a different size than the output does not
    let two = fx.konst(4, 2);
    let sub = fx.wire(CpuiSubpiece, &[s, two], Some((2, fx.unk4)));
    let tok = fx.token(sub);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Int, 2));
}

#[test]
fn segmentop_insert_zpull_spull_tokens() {
    let mut fx = fx();
    let (sp, seg, off) = (fx.konst(4, 0), fx.reg(0, 2, fx.unk4), fx.reg(8, 2, fx.unk4));
    let pint = fx.ptr(fx.int4);
    let p = fx.reg(16, 8, fx.unk4);
    fx.high.insert(p, pint);
    let op = fx.wire(CpuiSegmentop, &[sp, seg, p], Some((8, fx.unk4)));
    let _ = off;
    assert_eq!(fx.token(op), pint);
    let (a, b) = (fx.reg(24, 4, fx.unk4), fx.reg(32, 4, fx.unk4));
    for (opc, ins) in [(CpuiInsert, vec![a, b, a, b]), (CpuiZpull, vec![a, b, a]), (CpuiSpull, vec![a, b, a])] {
        let op = fx.wire(opc, &ins, Some((4, fx.unk4)));
        let out = fx.out(op);
        fx.high.insert(out, fx.uint4);
        assert_eq!(fx.token(op), fx.uint4, "{opc:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// getInputCast
// ---------------------------------------------------------------------------------------------

#[test]
fn default_input_cast_compares_the_local_type_with_the_high_type() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    // INT_ADD wants int4 inputs; a float input needs a cast to int4
    let op = fx.wire(CpuiIntAdd, &[a, b], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(op, 0), None);
    fx.high.insert(a, flt4);
    assert_eq!(fx.input_cast(op, 0), Some(fx.int4));
    assert_eq!(fx.input_cast(op, 1), None);
    // an annotation never needs a cast
    let fspec = fx.g.vbank.create(8, Address::new(FSPEC, 0x100), fx.unk4, &fx.mgr);
    let call = fx.wire(CpuiCall, &[fspec, a], None);
    assert_eq!(fx.input_cast(call, 0), None);
}

#[test]
fn copy_input_cast_matches_the_output_type() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let a = fx.reg(0, 4, fx.int4);
    let op = fx.wire(CpuiCopy, &[a], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(op, 0), None);
    let out = fx.out(op);
    fx.high.insert(out, flt4);
    assert_eq!(fx.input_cast(op, 0), Some(flt4));
}

#[test]
fn no_cast_is_ever_needed_into_piece_subpiece_segment_and_friends() {
    let mut fx = fx();
    let (a, b, c) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4), fx.reg(16, 4, fx.unk4));
    let flt4 = fx.base(4, Metatype::Float);
    for v in [a, b, c] {
        fx.high.insert(v, flt4);
    }
    for (opc, ins) in [
        (CpuiPiece, vec![a, b]),
        (CpuiSubpiece, vec![a, b]),
        (CpuiSegmentop, vec![a, b, c]),
        (CpuiCpoolref, vec![a, b, c]),
        (CpuiNew, vec![a, b]),
        (CpuiInsert, vec![a, b, c, a]),
        (CpuiZpull, vec![a, b, c]),
        (CpuiSpull, vec![a, b, c]),
    ] {
        let op = fx.wire(opc, &ins, Some((4, fx.int4)));
        for slot in 0..ins.len() {
            assert_eq!(fx.input_cast(op, slot), None, "{opc:?} {slot}");
        }
    }
}

#[test]
fn load_input_cast_casts_the_pointer_to_match_the_output() {
    let mut fx = fx();
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let p = fx.reg(0, 8, fx.unk4);
    let op = fx.wire(CpuiLoad, &[sp, p], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(op, 0), None); // only the pointer is cast
    // pointer to something of the same type: no cast
    let pint = fx.ptr(fx.int4);
    fx.high.insert(p, pint);
    assert_eq!(fx.input_cast(op, 1), None);
    // not a pointer: cast to a pointer to the output type
    fx.high.insert(p, fx.int4);
    assert_eq!(fx.input_cast(op, 1), Some(pint));
    // a pointer to another type of the same size: postpone the cast to after the load
    let pflt = {
        let flt4 = fx.base(4, Metatype::Float);
        fx.ptr(flt4)
    };
    fx.high.insert(p, pflt);
    assert_eq!(fx.input_cast(op, 1), None);
    // ... unless the pointer is an implied CAST, which has to be redone
    let q = fx.reg(8, 8, fx.unk4);
    let cast_op = fx.wire(CpuiCast, &[q], Some((8, fx.unk4)));
    let cp = fx.out(cast_op);
    fx.g.vbank[cp].set_implied();
    let op2 = fx.wire(CpuiLoad, &[sp, cp], Some((4, fx.int4)));
    fx.high.insert(cp, pflt);
    assert_eq!(fx.input_cast(op2, 1), Some(pint));
    // a structure pointer is not "primitive": the usual rule applies
    let st = fx.struct_of("s", &[("a", fx.int4)]);
    let pst = fx.ptr(st);
    fx.high.insert(p, pst);
    assert_eq!(fx.input_cast(op, 1), Some(pint));
}

#[test]
fn store_input_cast() {
    let mut fx = fx();
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let (p, v) = (fx.reg(0, 8, fx.unk4), fx.reg(8, 4, fx.int4));
    let op = fx.wire(CpuiStore, &[sp, p, v], None);
    assert_eq!(fx.input_cast(op, 0), None);
    let (pint, flt4) = (fx.ptr(fx.int4), fx.base(4, Metatype::Float));
    // pointer and value agree
    fx.high.insert(p, pint);
    assert_eq!(fx.input_cast(op, 1), None);
    assert_eq!(fx.input_cast(op, 2), None);
    // the value is a float, the pointer points to an int of the same size: cast the value
    fx.high.insert(v, flt4);
    assert_eq!(fx.input_cast(op, 1), None);
    assert_eq!(fx.input_cast(op, 2), Some(fx.int4));
    // sizes disagree: cast the pointer
    let int8 = fx.base(8, Metatype::Int);
    let v8 = fx.reg(16, 8, int8);
    let op8 = fx.wire(CpuiStore, &[sp, p, v8], None);
    let pint8 = fx.ptr(int8);
    assert_eq!(fx.input_cast(op8, 1), Some(pint8));
    assert_eq!(fx.input_cast(op8, 2), None);
    // a pointer that is not a pointer
    fx.high.insert(p, fx.int4);
    assert_eq!(fx.input_cast(op, 1), Some(fx.ptr(flt4)));
    // special printing: no casts
    fx.g.obank[op].set_additional_flag(op_addl_flags::SPECIAL_PRINT);
    assert_eq!(fx.input_cast(op, 1), None);
    assert_eq!(fx.input_cast(op, 2), None);
}

#[test]
fn comparison_input_casts() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let (a, b) = (fx.reg(0, 4, fx.int4), fx.reg(8, 4, fx.unk4));
    // INT_EQUAL: both sides take the more specific type of the two
    let op = fx.wire(CpuiIntEqual, &[a, b], Some((1, fx.unk4)));
    assert_eq!(fx.input_cast(op, 0), None);
    assert_eq!(fx.input_cast(op, 1), None);
    fx.high.insert(b, flt4);
    // `float` is more specific than `int`: the int side is cast to float
    assert_eq!(fx.input_cast(op, 0), Some(flt4));
    assert_eq!(fx.input_cast(op, 1), None);
    // INT_SLESS needs int inputs: a uint input is cast (care_uint_int)
    let u = fx.reg(16, 4, fx.uint4);
    let sless = fx.wire(CpuiIntSless, &[a, u], Some((1, fx.unk4)));
    assert_eq!(fx.input_cast(sless, 0), None);
    assert_eq!(fx.input_cast(sless, 1), Some(fx.int4));
    // INT_LESS needs uint inputs
    let less = fx.wire(CpuiIntLess, &[a, u], Some((1, fx.unk4)));
    assert_eq!(fx.input_cast(less, 0), Some(fx.uint4));
    assert_eq!(fx.input_cast(less, 1), None);
    // a constant input of a small size is given the other side's type by integer promotion
    let c2 = fx.konst(2, 5);
    let int2 = fx.base(2, Metatype::Int);
    let r2 = fx.reg(24, 2, int2);
    let eq2 = fx.wire(CpuiIntEqual, &[r2, c2], Some((1, fx.unk4)));
    // r2 is an input that may be promoted in a way we cannot see: cast it to the common type
    assert_eq!(fx.input_cast(eq2, 0), Some(int2));
    // once it is explicit it is not promoted, and the types agree
    fx.g.vbank[r2].set_explicit();
    assert_eq!(fx.input_cast(eq2, 0), None);
}

#[test]
fn extension_input_casts() {
    let mut fx = fx();
    let int2 = fx.base(2, Metatype::Int);
    let uint2 = fx.base(2, Metatype::Uint);
    let a = fx.reg(0, 2, int2);
    // an input that is not explicit may be promoted in a way we cannot see: always cast it
    let sext_unknown = fx.wire(CpuiIntSext, &[a], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(sext_unknown, 0), Some(int2));
    fx.g.vbank[a].set_explicit();
    // zero-extending a signed 2-byte variable: cast it to unsigned first
    let zext = fx.wire(CpuiIntZext, &[a], Some((4, fx.uint4)));
    assert_eq!(fx.input_cast(zext, 0), Some(uint2));
    // sign-extending it needs no cast
    let sext = fx.wire(CpuiIntSext, &[a], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(sext, 0), None);
    // an unsigned one the other way round
    let b = fx.reg(8, 2, uint2);
    fx.g.vbank[b].set_explicit();
    let sext2 = fx.wire(CpuiIntSext, &[b], Some((4, fx.int4)));
    assert_eq!(fx.input_cast(sext2, 0), Some(int2));
}

#[test]
fn division_shift_and_remainder_casts_follow_integer_promotion() {
    let mut fx = fx();
    let int2 = fx.base(2, Metatype::Int);
    let uint2 = fx.base(2, Metatype::Uint);
    let n = fx.reg(32, 1, fx.unk4);
    let (a, b) = (fx.reg(0, 2, int2), fx.reg(8, 2, uint2));
    // an explicit variable is not promoted: only the signedness cast applies
    fx.g.vbank[a].set_explicit();
    fx.g.vbank[b].set_explicit();
    let div = fx.wire(CpuiIntDiv, &[a, b], Some((2, uint2)));
    assert_eq!(fx.input_cast(div, 0), Some(uint2));
    assert_eq!(fx.input_cast(div, 1), None);
    let sdiv = fx.wire(CpuiIntSdiv, &[a, b], Some((2, int2)));
    assert_eq!(fx.input_cast(sdiv, 0), None);
    assert_eq!(fx.input_cast(sdiv, 1), Some(int2));
    let rem = fx.wire(CpuiIntRem, &[a, b], Some((2, uint2)));
    assert_eq!(fx.input_cast(rem, 0), Some(uint2));
    let srem = fx.wire(CpuiIntSrem, &[a, b], Some((2, int2)));
    assert_eq!(fx.input_cast(srem, 1), Some(int2));
    // right shifts cast only the shifted value
    let shr = fx.wire(CpuiIntRight, &[a, n], Some((2, uint2)));
    assert_eq!(fx.input_cast(shr, 0), Some(uint2));
    let sar = fx.wire(CpuiIntSright, &[b, n], Some((2, int2)));
    assert_eq!(fx.input_cast(sar, 0), Some(int2));
    // an implied (promoted) zero-extension: INT_DIV needs no cast, INT_SDIV does not match it
    let z = fx.reg(40, 1, fx.unk4);
    let zx = fx.wire(CpuiIntZext, &[z], Some((2, uint2)));
    let zo = fx.out(zx);
    let w = fx.reg(48, 2, uint2);
    let sdiv2 = fx.wire(CpuiIntSdiv, &[zo, w], Some((2, int2)));
    let cast = fx.cast.clone();
    // the output of an INT_ZEXT is not an op that integer promotion applies to
    assert_eq!(cast.int_promotion_type(&mut fx, zo).unwrap(), IntPromotionCode::NoPromotion);
    let _ = sdiv2;
}

#[test]
fn int2float_casts_unless_it_absorbs_a_zext() {
    let mut fx = fx();
    let (flt4, int2) = (fx.base(4, Metatype::Float), fx.base(2, Metatype::Int));
    let a = fx.reg(0, 4, fx.unk4);
    fx.high.insert(a, flt4);
    let op = fx.wire(CpuiFloatInt2float, &[a], Some((4, flt4)));
    // an unknown non-zero-high-bit value: the signedness matters
    assert_eq!(TypeOp::absorb_zext(&fx, op).unwrap(), None);
    let c = fx.reg(8, 4, fx.int4);
    let op = fx.wire(CpuiFloatInt2float, &[c], Some((4, flt4)));
    assert_eq!(fx.input_cast(op, 0), None);
    // the input is the (implied) output of an INT_ZEXT: absorbed, never cast
    let z = fx.reg(16, 2, int2);
    let zx = fx.wire(CpuiIntZext, &[z], Some((4, fx.uint4)));
    let zo = fx.out(zx);
    fx.g.vbank[zo].set_implied();
    fx.high.insert(zo, flt4);
    let op = fx.wire(CpuiFloatInt2float, &[zo], Some((4, flt4)));
    assert_eq!(TypeOp::absorb_zext(&fx, op).unwrap(), Some(zx));
    assert_eq!(fx.input_cast(op, 0), None);
    assert_eq!(TypeOp::preferred_zext_size(1), 4);
    assert_eq!(TypeOp::preferred_zext_size(3), 4);
    assert_eq!(TypeOp::preferred_zext_size(4), 8);
    assert_eq!(TypeOp::preferred_zext_size(7), 8);
    assert_eq!(TypeOp::preferred_zext_size(8), 9);
}

#[test]
fn int2float_does_not_care_about_sign_when_the_high_bit_is_clear() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    // a uint input where an int is wanted: a cast only if the high bit may be set
    let a = fx.reg(0, 4, fx.uint4);
    let op = fx.wire(CpuiFloatInt2float, &[a], Some((4, flt4)));
    assert_eq!(fx.input_cast(op, 0), Some(fx.int4));
    fx.g.vbank[a].set_nz_mask(0x7fff_ffff);
    assert_eq!(fx.input_cast(op, 0), None);
}

#[test]
fn ptradd_and_ptrsub_cast_the_pointer_only_if_the_base_differs() {
    let mut fx = fx();
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let (pint4, pint8) = (fx.ptr(int4), fx.ptr(int8));
    let p = fx.reg(0, 8, pint4);
    let (idx, size) = (fx.konst(8, 1), fx.konst(8, 4));
    let op = fx.wire(CpuiPtradd, &[p, idx, size], Some((8, pint4)));
    assert_eq!(fx.input_cast(op, 0), None);
    // the high variable has a pointer to an element of another alignment: cast to the varnode's type
    fx.high.insert(p, pint8);
    assert_eq!(fx.input_cast(op, 0), Some(pint4));
    // same alignment size: no cast
    let uint4 = fx.uint4;
    let puint4 = fx.ptr(uint4);
    fx.high.insert(p, puint4);
    assert_eq!(fx.input_cast(op, 0), None);
    // not a pointer: the varnode's type
    fx.high.insert(p, int4);
    assert_eq!(fx.input_cast(op, 0), Some(pint4));
    // other slots use the generic rule
    assert_eq!(fx.input_cast(op, 1), None);

    // PTRSUB: casts only if the pointed-to types differ, after unwrapping arrays and typedefs
    let c = fx.konst(8, 0);
    let sub = fx.wire(CpuiPtrsub, &[p, c], Some((8, pint4)));
    fx.high.insert(p, pint4);
    assert_eq!(fx.input_cast(sub, 0), None);
    fx.high.insert(p, pint8);
    assert_eq!(fx.input_cast(sub, 0), Some(pint4));
    let arr4 = fx.tf.get_type_array(4, int4).unwrap();
    let parr = fx.ptr(arr4);
    fx.g.vbank[p].update_type(parr);
    fx.high.insert(p, pint4);
    // varnode type: pointer to int4[4]; high: pointer to int4 - not both arrays, so they differ
    assert_eq!(fx.input_cast(sub, 0), Some(parr));
    let arr2 = fx.tf.get_type_array(2, int4).unwrap();
    let parr2 = fx.ptr(arr2);
    fx.high.insert(p, parr2);
    // both arrays of int4: compared by element type
    assert_eq!(fx.input_cast(sub, 0), None);
}

// ---------------------------------------------------------------------------------------------
// propagateType
// ---------------------------------------------------------------------------------------------

#[test]
fn copy_propagates_between_input_and_output_only() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.unk4);
    let op = fx.wire(CpuiCopy, &[a], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(op, fx.int4, 0, -1), Some(fx.int4));
    assert_eq!(fx.propagate(op, fx.int4, -1, 0), Some(fx.int4));
    // two inputs would be input <-> input
    let b = fx.reg(8, 4, fx.unk4);
    let op2 = fx.wire(CpuiMultiequal, &[a, b], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(op2, fx.int4, 0, 1), None);
    assert_eq!(fx.propagate(op2, fx.int4, 1, -1), Some(fx.int4));
    assert_eq!(fx.propagate(op2, fx.int4, -1, 0), Some(fx.int4));
}

#[test]
fn a_spacebase_register_propagates_as_a_pointer() {
    let mut fx = fx();
    let sp = fx.reg(0, 8, fx.unk4);
    fx.g.vbank[sp].set_flags(varnode_flags::SPACEBASE);
    let op = fx.wire(CpuiCopy, &[sp], Some((8, fx.unk4)));
    let unk8 = fx.base(8, Metatype::Unknown);
    let unk1 = fx.base(1, Metatype::Unknown);
    let want = fx.ptr(unk1);
    assert_eq!(fx.propagate(op, unk8, 0, -1), Some(want));
    for opc in [CpuiMultiequal, CpuiIndirect] {
        let op = fx.wire(opc, &[sp, sp], Some((8, fx.unk4)));
        let r = fx.propagate(op, unk8, 0, -1);
        if opc == CpuiMultiequal {
            assert_eq!(r, Some(want), "{opc:?}");
        } else {
            // slot 1 of an INDIRECT is the iop, and slot 0 -> output is allowed
            assert_eq!(r, Some(want), "{opc:?}");
        }
    }
}

#[test]
fn indirect_propagation_skips_the_iop_and_creations() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.unk4);
    let target = fx.wire(CpuiCall, &[a], None);
    let iop = fx.g.new_varnode_iop(target, &mut fx.tf, &fx.mgr).unwrap();
    let op = fx.wire(CpuiIndirect, &[a, iop], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(op, fx.int4, 0, -1), Some(fx.int4));
    assert_eq!(fx.propagate(op, fx.int4, -1, 0), Some(fx.int4));
    assert_eq!(fx.propagate(op, fx.int4, 1, -1), None);
    assert_eq!(fx.propagate(op, fx.int4, -1, 1), None);
    fx.g.obank[op].set_flag(f::INDIRECT_CREATION);
    assert_eq!(fx.propagate(op, fx.int4, 0, -1), None);
}

#[test]
fn load_and_store_propagate_between_value_and_pointer() {
    let mut fx = fx();
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let (p, v) = (fx.reg(0, 8, fx.unk4), fx.reg(8, 4, fx.unk4));
    let pint = fx.ptr(fx.int4);
    let load = fx.wire(CpuiLoad, &[sp, p], Some((4, fx.unk4)));
    // value -> pointer
    assert_eq!(fx.propagate(load, fx.int4, -1, 1), Some(pint));
    // a pointer value is not nested: a pointer to a pointer becomes a pointer to an unknown
    let unk8 = fx.base(8, Metatype::Unknown);
    let ppint = fx.ptr(pint);
    let _ = ppint;
    let pp = fx.propagate(load, pint, -1, 1).unwrap();
    assert_eq!(fx.dt(pp).as_pointer().unwrap().ptrto, unk8);
    // pointer -> value
    assert_eq!(fx.propagate(load, pint, 1, -1), Some(fx.int4));
    // not a pointer, or a pointer to something of another size
    assert_eq!(fx.propagate(load, fx.int4, 1, -1), None);
    let int2 = fx.base(2, Metatype::Int);
    let pint2 = fx.ptr(int2);
    assert_eq!(fx.propagate(load, pint2, 1, -1), None);
    // the space-id edge never propagates
    assert_eq!(fx.propagate(load, fx.int4, 0, -1), None);
    assert_eq!(fx.propagate(load, fx.int4, -1, 0), None);

    let store = fx.wire(CpuiStore, &[sp, p, v], None);
    assert_eq!(fx.propagate(store, fx.int4, 2, 1), Some(pint));
    assert_eq!(fx.propagate(store, pint, 1, 2), Some(fx.int4));
    assert_eq!(fx.propagate(store, fx.int4, 0, 1), None);
    // a spacebase register is not a pointer to propagate
    fx.g.vbank[p].set_flags(varnode_flags::SPACEBASE);
    assert_eq!(fx.propagate(store, pint, 1, 2), None);
}

#[test]
fn a_pointer_to_an_enum_propagates_a_partial_enum_on_a_size_mismatch() {
    let mut fx = fx();
    let e = fx.tf.get_type_enum("flags").unwrap();
    let mut vals = BTreeMap::new();
    vals.insert(1u64, "A".to_string());
    vals.insert(2u64, "B".to_string());
    fx.tf.set_enum_values(e, vals).unwrap();
    let esize = fx.dt(e).size();
    let pe = fx.ptr(e);
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let p = fx.reg(0, 8, fx.unk4);
    let load = fx.wire(CpuiLoad, &[sp, p], Some((esize, fx.unk4)));
    assert_eq!(fx.propagate(load, pe, 1, -1), Some(e));
    let load1 = fx.wire(CpuiLoad, &[sp, p], Some((1, fx.unk4)));
    let part = fx.propagate(load1, pe, 1, -1).unwrap();
    assert_eq!(fx.dt(part).size(), 1);
    assert!(fx.dt(part).is_enum_type());
    assert_eq!(fx.dt(part).as_partial_enum().unwrap().parent, e);
}

#[test]
fn comparisons_propagate_between_their_inputs() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    for opc in [CpuiIntEqual, CpuiIntNotequal, CpuiIntLess, CpuiIntLessequal] {
        let op = fx.wire(opc, &[a, b], Some((1, fx.unk4)));
        assert_eq!(fx.propagate(op, fx.uint4, 0, 1), Some(fx.uint4), "{opc:?}");
        assert_eq!(fx.propagate(op, fx.uint4, -1, 0), None, "{opc:?}");
        assert_eq!(fx.propagate(op, fx.uint4, 0, -1), None, "{opc:?}");
    }
    // signed comparisons propagate only signed types
    for opc in [CpuiIntSless, CpuiIntSlessequal] {
        let op = fx.wire(opc, &[a, b], Some((1, fx.unk4)));
        assert_eq!(fx.propagate(op, fx.int4, 1, 0), Some(fx.int4), "{opc:?}");
        assert_eq!(fx.propagate(op, fx.uint4, 1, 0), None, "{opc:?}");
        assert_eq!(fx.propagate(op, fx.int4, -1, 0), None, "{opc:?}");
    }
    // a spacebase register compares as a pointer
    fx.g.vbank[a].set_flags(varnode_flags::SPACEBASE);
    let op = fx.wire(CpuiIntEqual, &[a, b], Some((1, fx.unk4)));
    let unk1 = fx.base(1, Metatype::Unknown);
    let want = fx.tf.get_type_pointer(4, unk1, 1).unwrap();
    assert_eq!(fx.propagate(op, fx.unk4, 0, 1), Some(want));
}

#[test]
fn relative_pointers_into_structures_do_not_cross_comparisons() {
    let mut fx = fx();
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let outer = fx.struct_of("outer", &[("head", int8), ("x", int4), ("y", int4)]);
    let pouter = fx.ptr(outer);
    let rel = fx.tf.get_type_pointer_rel(pouter, int4, 8).unwrap();
    let (a, b) = (fx.reg(0, 8, fx.unk4), fx.reg(8, 8, fx.unk4));
    let op = fx.wire(CpuiIntEqual, &[a, b], Some((1, fx.unk4)));
    let unk1 = fx.base(1, Metatype::Unknown);
    let want = fx.ptr(unk1);
    assert_eq!(fx.propagate(op, rel, 0, 1), Some(want));
    // ... but towards a constant it is kept
    let c = fx.konst(8, 0x10);
    let op2 = fx.wire(CpuiIntEqual, &[a, c], Some((1, fx.unk4)));
    assert_eq!(fx.propagate(op2, rel, 0, 1), Some(rel));
    // a relative pointer with a negative offset is kept as well
    let neg = fx.tf.get_type_pointer_rel(pouter, int4, -8).unwrap();
    assert_eq!(fx.propagate(op, neg, 0, 1), Some(neg));
}

#[test]
fn int_add_propagates_pointers_down_into_structures() {
    let mut fx = fx();
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let inner = fx.struct_of("inner", &[("a", int4), ("b", int4)]);
    let outer = fx.struct_of("outer", &[("head", int8), ("in", inner)]);
    let pouter = fx.ptr(outer);
    let p = fx.reg(0, 8, fx.unk4);
    let c8 = fx.konst(8, 8);
    let add = fx.wire(CpuiIntAdd, &[p, c8], Some((8, fx.unk4)));
    // p + 8 points at `in`: a pointer to `inner` relative to `outer`
    let res = fx.propagate(add, pouter, 0, -1).unwrap();
    let rel = fx.dt(res).as_pointer_rel().expect("a relative pointer");
    assert_eq!((rel.ptr.ptrto, rel.parent, rel.offset), (inner, outer, 8));
    // + 0 keeps the pointer
    let c0 = fx.konst(8, 0);
    let add0 = fx.wire(CpuiIntAdd, &[p, c0], Some((8, fx.unk4)));
    // (the pointer may point at the first field: `downChain` goes down one level at offset 0)
    let res0 = fx.propagate(add0, pouter, 0, -1).unwrap();
    let rel0 = fx.dt(res0).as_pointer_rel().expect("a relative pointer");
    assert_eq!((rel0.ptr.ptrto, rel0.parent, rel0.offset), (int8, outer, 0));
    // output -> input is never propagated for a pointer
    assert_eq!(fx.propagate(add, pouter, -1, 0), None);
    // an input <-> input propagation of a pointer is not allowed
    let q = fx.reg(16, 8, fx.unk4);
    let addpp = fx.wire(CpuiIntAdd, &[p, q], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(addpp, pouter, 0, 1), None);
}

#[test]
fn int_add_does_not_propagate_across_pointer_differences_or_marked_pointers() {
    let mut fx = fx();
    let int4 = fx.int4;
    let pint = fx.ptr(int4);
    let (p, q) = (fx.reg(0, 8, fx.unk4), fx.reg(8, 8, fx.unk4));
    // p + (q * -1) looks like a pointer difference
    let m1 = fx.konst(8, u64::MAX);
    let neg = fx.wire(CpuiIntMult, &[q, m1], Some((8, fx.unk4)));
    let nv = fx.out(neg);
    let diff = fx.wire(CpuiIntAdd, &[p, nv], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(diff, pint, 0, -1), None);
    // p + (q * 4): an array index (command 3): the pointer survives, unchanged
    let c4 = fx.konst(8, 4);
    let mul = fx.wire(CpuiIntMult, &[q, c4], Some((8, fx.unk4)));
    let mv = fx.out(mul);
    let idx = fx.wire(CpuiIntAdd, &[p, mv], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(idx, pint, 0, -1), Some(pint));
    // p + (q * 3): not a multiple of the element size
    let c3 = fx.konst(8, 3);
    let mul3 = fx.wire(CpuiIntMult, &[q, c3], Some((8, fx.unk4)));
    let m3 = fx.out(mul3);
    let odd = fx.wire(CpuiIntAdd, &[p, m3], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(odd, pint, 0, -1), None);
    // p + q where the element size is not 1: not an offset
    let plain = fx.wire(CpuiIntAdd, &[p, q], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(plain, pint, 0, -1), None);
    // ... but a pointer to bytes can be indexed by anything
    let unk1 = fx.base(1, Metatype::Unknown);
    let pbyte = fx.ptr(unk1);
    assert_eq!(fx.propagate(plain, pbyte, 0, -1), Some(pbyte));
    // p + c where c was marked as a pointer is not an offset
    let c = fx.konst(8, 8);
    let marked = fx.wire(CpuiIntAdd, &[p, c], Some((8, fx.unk4)));
    fx.g.vbank[c].set_temp_type(Some(pint));
    assert_eq!(fx.propagate(marked, pint, 0, -1), None);
}

#[test]
fn int_add_propagates_a_plain_integer_only_into_a_constant() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.unk4);
    let c = fx.konst(4, 4);
    let add = fx.wire(CpuiIntAdd, &[a, c], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(add, fx.int4, 0, 1), Some(fx.int4));
    assert_eq!(fx.propagate(add, fx.uint4, 0, 1), Some(fx.uint4));
    assert_eq!(fx.propagate(add, fx.int4, 0, -1), None);
    let flt4 = fx.base(4, Metatype::Float);
    assert_eq!(fx.propagate(add, flt4, 0, 1), None);
    let b = fx.reg(8, 4, fx.unk4);
    let add2 = fx.wire(CpuiIntAdd, &[a, b], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(add2, fx.int4, 0, 1), None);
}

#[test]
fn ptradd_and_ptrsub_propagate_pointers_from_input_to_output() {
    let mut fx = fx();
    let (int4, int8) = (fx.int4, fx.base(8, Metatype::Int));
    let pint = fx.ptr(int4);
    let p = fx.reg(0, 8, fx.unk4);
    let (zero, four) = (fx.konst(8, 0), fx.konst(8, 4));
    let ptradd = fx.wire(CpuiPtradd, &[p, zero, four], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(ptradd, pint, 0, -1), Some(pint));
    assert_eq!(fx.propagate(ptradd, pint, -1, 0), None);
    assert_eq!(fx.propagate(ptradd, pint, 2, -1), None);
    assert_eq!(fx.propagate(ptradd, pint, -1, 2), None);
    assert_eq!(fx.propagate(ptradd, pint, 0, 1), None);
    assert_eq!(fx.propagate(ptradd, int4, 0, -1), None);
    // an index that is not constant: only a multiple of the element size is acceptable
    let q = fx.reg(8, 8, fx.unk4);
    let var = fx.wire(CpuiPtradd, &[p, q, four], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(var, pint, 0, -1), Some(pint));
    let six = fx.konst(8, 6);
    let bad = fx.wire(CpuiPtradd, &[p, q, six], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(bad, pint, 0, -1), None);
    // slot 1 and 2 are never the source
    assert_eq!(fx.propagate(var, pint, 1, -1), None);

    // PTRSUB into a structure
    let outer = fx.struct_of("outer", &[("head", int8), ("x", int4)]);
    let pouter = fx.ptr(outer);
    let c8 = fx.konst(8, 8);
    let sub = fx.wire(CpuiPtrsub, &[p, c8], Some((8, fx.unk4)));
    let res = fx.propagate(sub, pouter, 0, -1).unwrap();
    let rel = fx.dt(res).as_pointer_rel().expect("a relative pointer");
    assert_eq!((rel.ptr.ptrto, rel.parent, rel.offset), (int4, outer, 8));
    // PTRSUB with offset 0 keeps the pointer
    let sub0 = fx.wire(CpuiPtrsub, &[p, zero], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(sub0, pint, 0, -1), Some(pint));
    assert_eq!(fx.propagate(sub, pouter, -1, 0), None);
    assert_eq!(fx.propagate(sub, int4, 0, -1), None);
    assert_eq!(fx.propagate(sub, pouter, 0, 1), None);
}

#[test]
fn float_sign_manipulation_lets_enums_and_floats_through_xor_and_and() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let a = fx.reg(0, 4, fx.unk4);
    let sign = fx.konst(4, 0x8000_0000);
    let mask = fx.konst(4, 0x7fff_ffff);
    let other = fx.konst(4, 0xff);
    let xor = fx.wire(CpuiIntXor, &[a, sign], Some((4, fx.unk4)));
    let and = fx.wire(CpuiIntAnd, &[a, mask], Some((4, fx.unk4)));
    let xor_bad = fx.wire(CpuiIntXor, &[a, other], Some((4, fx.unk4)));
    let and_bad = fx.wire(CpuiIntAnd, &[a, sign], Some((4, fx.unk4)));
    assert_eq!(TypeOp::float_sign_manipulation(&fx, xor).unwrap(), CpuiFloatNeg);
    assert_eq!(TypeOp::float_sign_manipulation(&fx, and).unwrap(), CpuiFloatAbs);
    assert_eq!(TypeOp::float_sign_manipulation(&fx, xor_bad).unwrap(), CpuiMax);
    assert_eq!(TypeOp::float_sign_manipulation(&fx, and_bad).unwrap(), CpuiMax);
    let add = fx.wire(CpuiIntAdd, &[a, sign], Some((4, fx.unk4)));
    assert_eq!(TypeOp::float_sign_manipulation(&fx, add).unwrap(), CpuiMax);
    assert_eq!(fx.propagate(xor, flt4, 0, -1), Some(flt4));
    assert_eq!(fx.propagate(and, flt4, 0, -1), Some(flt4));
    assert_eq!(fx.propagate(xor_bad, flt4, 0, -1), None);
    assert_eq!(fx.propagate(and_bad, flt4, 0, -1), None);
    assert_eq!(fx.propagate(xor, fx.int4, 0, -1), None); // not float, not an enum
}

#[test]
fn enums_propagate_through_or_xor_and() {
    let mut fx = fx();
    let e = fx.tf.get_type_enum("flags").unwrap();
    let mut vals = BTreeMap::new();
    vals.insert(1u64, "A".to_string());
    fx.tf.set_enum_values(e, vals).unwrap();
    let esize = fx.dt(e).size();
    let (a, b) = (fx.reg(0, esize, fx.unk4), fx.reg(16, esize, fx.unk4));
    for opc in [CpuiIntOr, CpuiIntAnd, CpuiIntXor] {
        let op = fx.wire(opc, &[a, b], Some((esize, fx.unk4)));
        assert_eq!(fx.propagate(op, e, 0, 1), Some(e), "{opc:?}");
    }
    let or = fx.wire(CpuiIntOr, &[a, b], Some((esize, fx.unk4)));
    let flt4 = fx.base(4, Metatype::Float);
    assert_eq!(fx.propagate(or, flt4, 0, -1), None); // OR is enum-only
    assert_eq!(fx.propagate(or, fx.uint4, 0, -1), None);
}

#[test]
fn piece_propagates_the_components_of_a_structure_to_its_inputs() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let st = fx.struct_of("pair", &[("x", fx.int4), ("y", flt4)]);
    let (hi, lo) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    let piece = fx.wire(CpuiPiece, &[hi, lo], Some((8, fx.unk4)));
    // little endian: the low input is at offset 0, the high input at offset 4
    assert_eq!(fx.propagate(piece, st, -1, 1), Some(fx.int4));
    assert_eq!(fx.propagate(piece, st, -1, 0), Some(flt4));
    // only output -> input propagates
    assert_eq!(fx.propagate(piece, fx.int4, 0, -1), None);
    assert_eq!(fx.propagate(piece, st, 0, 1), None);
    // an output with no component of the right size
    let two = fx.reg(24, 2, fx.unk4);
    let narrow = fx.wire(CpuiPiece, &[two, lo], Some((6, fx.unk4)));
    assert_eq!(fx.propagate(narrow, st, -1, 0), None);

    // big endian: swapped
    let bhi = fx.g.vbank.create(4, Address::new(BRAM, 0x100), fx.unk4, &fx.mgr);
    let bout = fx.g.vbank.create(8, Address::new(BRAM, 0x200), fx.unk4, &fx.mgr);
    let bop = fx.new_op(CpuiPiece, 2);
    fx.set_in(bop, 0, bhi);
    fx.set_in(bop, 1, lo);
    fx.g.op_set_output(bop, bout, &fx.mgr).unwrap();
    assert_eq!(TypeOp::compute_piece_byte_offset(&fx, bop, 0).unwrap(), 0);
    assert_eq!(TypeOp::compute_piece_byte_offset(&fx, bop, 1).unwrap(), 4);
    assert_eq!(TypeOp::compute_piece_byte_offset(&fx, piece, 0).unwrap(), 4);
    assert_eq!(TypeOp::compute_piece_byte_offset(&fx, piece, 1).unwrap(), 0);
    assert_eq!(fx.propagate(bop, st, -1, 0), Some(fx.int4));
    assert_eq!(fx.propagate(bop, st, -1, 1), Some(flt4));
}

#[test]
fn piece_resizes_near_and_far_pointers() {
    let mut fx = fx_with(Some(FarPointer { inner_size: 2, base_size: 2 }));
    let int4 = fx.int4;
    let near = fx.tf.get_type_pointer(2, int4, 1).unwrap();
    let far = fx.tf.get_type_pointer(4, int4, 1).unwrap();
    let (base, off) = (fx.reg(0, 2, fx.unk4), fx.reg(8, 2, fx.unk4));
    let piece = fx.wire(CpuiPiece, &[base, off], Some((4, fx.unk4)));
    // near (input 1) -> far (output)
    assert_eq!(fx.propagate(piece, near, 1, -1), Some(far));
    // far (output) -> near (input 1)
    assert_eq!(fx.propagate(piece, far, -1, 1), Some(near));
    // anything else about pointers does not propagate
    assert_eq!(fx.propagate(piece, near, 0, -1), None);
    assert_eq!(fx.propagate(piece, far, -1, 0), None);
    // SUBPIECE: far (input 0) -> near (output) is handled by getSubType; near -> far goes up
    let big = fx.reg(16, 4, fx.unk4);
    let zero = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[big, zero], Some((2, fx.unk4)));
    assert_eq!(fx.propagate(sub, near, -1, 0), Some(far));
    let one = fx.konst(4, 1);
    let sub1 = fx.wire(CpuiSubpiece, &[big, one], Some((2, fx.unk4)));
    assert_eq!(fx.propagate(sub1, near, -1, 0), None);
    let via_subtype = fx.propagate(sub, far, 0, -1);
    assert_eq!(via_subtype, Some(near));
}

#[test]
fn subpiece_propagates_the_field_it_extracts() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let st = fx.struct_of("pair", &[("x", fx.int4), ("y", flt4)]);
    let s = fx.reg(0, 8, fx.unk4);
    let (zero, four) = (fx.konst(4, 0), fx.konst(4, 4));
    let low = fx.wire(CpuiSubpiece, &[s, zero], Some((4, fx.unk4)));
    let high = fx.wire(CpuiSubpiece, &[s, four], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(low, st, 0, -1), Some(fx.int4));
    assert_eq!(fx.propagate(high, st, 0, -1), Some(flt4));
    // the whole size: the data-type itself
    let whole = fx.wire(CpuiSubpiece, &[s, zero], Some((8, fx.unk4)));
    assert_eq!(fx.propagate(whole, st, 0, -1), Some(st));
    // only input 0 -> output
    assert_eq!(fx.propagate(low, fx.int4, -1, 0), None);
    assert_eq!(fx.propagate(low, st, 1, -1), None);
    // big endian: the offset counts from the other end
    let bs = fx.g.vbank.create(8, Address::new(BRAM, 0x100), fx.unk4, &fx.mgr);
    let bop = fx.wire(CpuiSubpiece, &[bs, four], Some((4, fx.unk4)));
    assert_eq!(TypeOp::compute_subpiece_byte_offset(&fx, bop).unwrap(), 0);
    assert_eq!(TypeOp::compute_subpiece_byte_offset(&fx, high).unwrap(), 4);
    assert_eq!(fx.propagate(bop, st, 0, -1), Some(fx.int4));
}

#[test]
fn subpiece_of_a_union_asks_for_the_resolved_field() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let u = fx.tf.get_type_union("u").unwrap();
    let mut fd = vec![TypeField::new(0, -1, "i", fx.int4), TypeField::new(1, -1, "f", flt4)];
    fx.tf.assign_raw_union_fields(u, &mut fd).unwrap();
    let s = fx.reg(0, 4, fx.unk4);
    let zero = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[s, zero], Some((4, fx.unk4)));
    fx.union_field = None;
    assert_eq!(fx.propagate(sub, u, 0, -1), None);
    fx.union_field = Some((flt4, 0));
    assert_eq!(fx.propagate(sub, u, 0, -1), Some(flt4));
    // the output token sees the cached field too
    let ins = fx.inp(sub, 0);
    fx.high.insert(ins, u);
    assert_eq!(fx.token(sub), flt4);
    fx.union_field = None;
    let tok = fx.token(sub);
    assert_eq!((fx.dt(tok).metatype(), fx.dt(tok).size()), (Metatype::Int, 4));
}

#[test]
fn segmentop_propagates_the_pointer_part_with_a_resized_pointer() {
    let mut fx = fx();
    let (sp, seg, p) = (fx.konst(4, 0), fx.reg(0, 2, fx.unk4), fx.reg(8, 2, fx.unk4));
    let op = fx.wire(CpuiSegmentop, &[sp, seg, p], Some((4, fx.unk4)));
    let pint2 = fx.tf.get_type_pointer(2, fx.int4, 1).unwrap();
    let pint4 = fx.tf.get_type_pointer(4, fx.int4, 1).unwrap();
    assert_eq!(fx.propagate(op, pint2, 2, -1), Some(pint4));
    assert_eq!(fx.propagate(op, pint4, -1, 2), Some(pint2));
    assert_eq!(fx.propagate(op, pint2, 1, -1), None);
    assert_eq!(fx.propagate(op, pint2, 0, -1), None);
    assert_eq!(fx.propagate(op, pint2, -1, 1), None);
    assert_eq!(fx.propagate(op, fx.int4, 2, -1), None);
    fx.g.vbank[p].set_flags(varnode_flags::SPACEBASE);
    assert_eq!(fx.propagate(op, pint2, 2, -1), None);
}

#[test]
fn new_propagates_the_cpoolref_result() {
    let mut fx = fx();
    let (a, b) = (fx.konst(4, 1), fx.konst(4, 2));
    let cp = fx.wire(CpuiCpoolref, &[a, b], Some((4, fx.unk4)));
    let cpv = fx.out(cp);
    let new = fx.wire(CpuiNew, &[cpv], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(new, fx.int4, 0, -1), Some(fx.int4));
    assert_eq!(fx.propagate(new, fx.int4, -1, 0), None);
    let plain = fx.reg(0, 4, fx.unk4);
    let new2 = fx.wire(CpuiNew, &[plain], Some((4, fx.unk4)));
    assert_eq!(fx.propagate(new2, fx.int4, 0, -1), None);
}

#[test]
fn other_op_codes_do_not_propagate() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 4, fx.unk4), fx.reg(8, 4, fx.unk4));
    for opc in [CpuiIntSub, CpuiIntMult, CpuiIntLeft, CpuiFloatAdd, CpuiBoolAnd, CpuiCast, CpuiCall] {
        let op = fx.wire(opc, &[a, b], Some((4, fx.unk4)));
        assert_eq!(fx.propagate(op, fx.int4, 0, -1), None, "{opc:?}");
    }
}

#[test]
fn propagate_helpers_on_pointers() {
    let mut fx = fx();
    let flt4 = fx.base(4, Metatype::Float);
    let int4 = fx.int4;
    // a pointer value becomes a pointer to an unknown of its size
    let pint = fx.ptr(int4);
    let ptr_to_ptr = TypeOp::propagate_to_pointer(&mut fx.tf, pint, 8, 1).unwrap();
    let unk8 = fx.base(8, Metatype::Unknown);
    assert_eq!(fx.dt(ptr_to_ptr).as_pointer().unwrap().ptrto, unk8);
    // a variable-length target never propagates down
    assert_eq!(TypeOp::propagate_from_pointer(&mut fx.tf, flt4, 4).unwrap(), None);
    // a partial structure goes up as the component of its array
    let arr = fx.tf.get_type_array(4, int4).unwrap();
    let part = fx.tf.get_type_partial_struct(arr, 4, 4).unwrap();
    let up = TypeOp::propagate_to_pointer(&mut fx.tf, part, 8, 1).unwrap();
    assert_eq!(fx.dt(up).as_pointer().unwrap().ptrto, int4);
    // ... or as its stripped type when the offset is not element-aligned
    let part2 = fx.tf.get_type_partial_struct(arr, 2, 4).unwrap();
    let up2 = TypeOp::propagate_to_pointer(&mut fx.tf, part2, 8, 1).unwrap();
    let stripped = fx.tf.get(part2).as_partial_struct().unwrap().stripped;
    assert_eq!(fx.dt(up2).as_pointer().unwrap().ptrto, stripped);
}

// ---------------------------------------------------------------------------------------------
// Names and printing
// ---------------------------------------------------------------------------------------------

#[test]
fn operator_names_carry_sizes() {
    let mut fx = fx();
    let (a, b) = (fx.reg(0, 2, fx.unk4), fx.reg(8, 4, fx.unk4));
    let name = |fx: &Fx, op: OpId| {
        let opc = fx.g.obank[op].code();
        fx.table.get(opc).unwrap().get_operator_name(fx, op).unwrap()
    };
    let zext = fx.wire(CpuiIntZext, &[a], Some((4, fx.unk4)));
    assert_eq!(name(&fx, zext), "ZEXT24");
    let sext = fx.wire(CpuiIntSext, &[a], Some((8, fx.unk4)));
    assert_eq!(name(&fx, sext), "SEXT28");
    let carry = fx.wire(CpuiIntCarry, &[b, b], Some((1, fx.unk4)));
    assert_eq!(name(&fx, carry), "CARRY4");
    let scarry = fx.wire(CpuiIntScarry, &[a, a], Some((1, fx.unk4)));
    assert_eq!(name(&fx, scarry), "SCARRY2");
    let sborrow = fx.wire(CpuiIntSborrow, &[b, b], Some((1, fx.unk4)));
    assert_eq!(name(&fx, sborrow), "SBORROW4");
    let piece = fx.wire(CpuiPiece, &[a, b], Some((6, fx.unk4)));
    assert_eq!(name(&fx, piece), "CONCAT24");
    let zero = fx.konst(4, 0);
    let sub = fx.wire(CpuiSubpiece, &[b, zero], Some((2, fx.unk4)));
    assert_eq!(name(&fx, sub), "SUB42");
    let add = fx.wire(CpuiIntAdd, &[b, b], Some((4, fx.unk4)));
    assert_eq!(name(&fx, add), "+");
}

#[test]
fn callother_name_is_the_user_op_or_a_bracketed_index() {
    let mut fx = fx();
    let (idx, a) = (fx.konst(4, 0x12), fx.reg(0, 4, fx.unk4));
    let op = fx.wire(CpuiCallother, &[idx, a], Some((4, fx.unk4)));
    let top = fx.top(CpuiCallother);
    // the constant prints as `#0x12`, with its size because it differs from the address size
    assert_eq!(top.get_operator_name(&fx, op).unwrap(), "syscall[#0x12:4]");
    fx.userop_name = Some("cpuid".into());
    assert_eq!(top.get_operator_name(&fx, op).unwrap(), "cpuid");
    let raw = fx.raw(op);
    assert!(raw.ends_with(" = cpuid(EAX(i))"), "{raw}");
}

#[test]
fn raw_forms_of_the_generic_classes() {
    let mut fx = fx();
    let a = fx.reg(0, 8, fx.unk4);
    let b = fx.reg(8, 4, fx.unk4);
    let e = fx.reg(0x100, 4, fx.unk4);
    // register names and `+offset`, with the size when it differs from the register's
    let op = fx.wire(CpuiIntAdd, &[a, a], Some((8, fx.unk4)));
    let s = fx.raw(op);
    assert!(s.starts_with("u"), "{s}"); // unique temporary (shortcut `u`)
    assert!(s.contains(" = RAX(i) + RAX(i)"), "{s}");
    let op = fx.wire(CpuiIntSless, &[b, e], Some((1, fx.unk4)));
    let s = fx.raw(op);
    assert!(s.contains(&format!(" = EBX(i) s< {}(i)", fx.rv(0x100, 4))), "{s}");
    // unary, function and spelled forms
    let op = fx.wire(CpuiInt2comp, &[b], Some((4, fx.unk4)));
    assert!(fx.raw(op).contains(" = - EBX(i)"));
    let op = fx.wire(CpuiFloatNeg, &[b], Some((4, fx.unk4)));
    assert!(fx.raw(op).contains(" = f- EBX(i)"));
    let op = fx.wire(CpuiFloatAbs, &[b], Some((4, fx.unk4)));
    assert!(fx.raw(op).contains(" = ABS(EBX(i))"));
    let op = fx.wire(CpuiIntZext, &[b], Some((8, fx.unk4)));
    assert!(fx.raw(op).contains(" = ZEXT48(EBX(i))"));
    for (opc, sp) in [
        (CpuiIntSlessequal, " s<= "),
        (CpuiIntSright, " s>> "),
        (CpuiIntSdiv, " s/ "),
        (CpuiIntSrem, " s% "),
        (CpuiFloatEqual, " f== "),
        (CpuiFloatNotequal, " f!= "),
        (CpuiFloatLess, " f< "),
        (CpuiFloatLessequal, " f<= "),
        (CpuiFloatAdd, " f+ "),
        (CpuiFloatDiv, " f/ "),
        (CpuiFloatMult, " f* "),
        (CpuiFloatSub, " f- "),
        (CpuiIntLess, " < "),
        (CpuiIntRight, " >> "),
    ] {
        let op = fx.wire(opc, &[b, b], Some((4, fx.unk4)));
        assert!(fx.raw(op).contains(&format!("EBX(i){sp}EBX(i)")), "{opc:?}: {}", fx.raw(op));
    }
}

#[test]
fn raw_forms_of_the_special_ops() {
    let mut fx = fx();
    let a = fx.reg(0, 8, fx.unk4);
    let b = fx.reg(8, 4, fx.unk4);
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let pn = |fx: &Fx, op: OpId| fx.raw(op);
    let op = fx.wire(CpuiCopy, &[b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).ends_with(" = EBX(i)"));
    let op = fx.wire(CpuiLoad, &[sp, a], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = *(ram,RAX(i))"), "{}", pn(&fx, op));
    let op = fx.wire(CpuiStore, &[sp, a, b], None);
    assert_eq!(pn(&fx, op), "*(ram,RAX(i)) = EBX(i)");
    let op = fx.wire(CpuiCast, &[b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = (cast) EBX(i)"));
    let c = fx.konst(8, 2);
    let op = fx.wire(CpuiPtradd, &[a, b, c], Some((8, fx.unk4)));
    assert!(pn(&fx, op).contains(" = RAX(i) + EBX(i)(*#0x2)") || pn(&fx, op).contains("(*"), "{}", pn(&fx, op));
    let op = fx.wire(CpuiPtrsub, &[a, c], Some((8, fx.unk4)));
    assert!(pn(&fx, op).contains(" = RAX(i) -> "), "{}", pn(&fx, op));
    let op = fx.wire(CpuiBranchind, &[a], None);
    assert_eq!(pn(&fx, op), "switch RAX(i)");
    // calls
    let op = fx.wire(CpuiCall, &[a, b, b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = call RAX(i)(EBX(i),EBX(i))"), "{}", pn(&fx, op));
    let op = fx.wire(CpuiCall, &[a], None);
    assert_eq!(pn(&fx, op), "call RAX(i)");
    let op = fx.wire(CpuiCallind, &[a, b], None);
    assert_eq!(pn(&fx, op), "callindRAX(i)(EBX(i))");
    let idx = fx.konst(4, 5);
    let op = fx.wire(CpuiCallother, &[idx, b], None);
    assert_eq!(pn(&fx, op), "syscall[#0x5:4](EBX(i))");
    let op = fx.wire(CpuiReturn, &[a], None);
    assert_eq!(pn(&fx, op), "return(RAX(i))");
    let op = fx.wire(CpuiReturn, &[a, b, b], None);
    assert_eq!(pn(&fx, op), "return(RAX(i)) EBX(i),EBX(i)");
    // markers
    let op = fx.wire(CpuiMultiequal, &[b, b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = EBX(i) ? EBX(i)"), "{}", pn(&fx, op));
    let op1 = fx.wire(CpuiMultiequal, &[b], Some((4, fx.unk4)));
    assert!(pn(&fx, op1).ends_with(" = EBX(i) ?"), "{}", pn(&fx, op1));
    let target = fx.wire(CpuiCall, &[a], None);
    let iop = fx.g.new_varnode_iop(target, &mut fx.tf, &fx.mgr).unwrap();
    let ind = fx.wire(CpuiIndirect, &[b, iop], Some((4, fx.unk4)));
    assert!(pn(&fx, ind).contains(" = EBX(i) [] "), "{}", pn(&fx, ind));
    fx.g.obank[ind].set_flag(f::INDIRECT_CREATION);
    assert!(pn(&fx, ind).contains(" = [create] "), "{}", pn(&fx, ind));
    // segmentop, cpoolref, new
    let op = fx.wire(CpuiSegmentop, &[sp, b, b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = segmentop(ram,EBX(i),EBX(i))"), "{}", pn(&fx, op));
    let (r1, r2) = (fx.konst(8, 1), fx.konst(8, 2));
    let op = fx.wire(CpuiCpoolref, &[a, r1, r2, b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = cpoolref(RAX(i),#0x2,EBX(i))"), "{}", pn(&fx, op));
    fx.cpool = Some(CPoolInfo { tag: CPoolTag::PointerField, byte_data: Vec::new(), instance_of: false, ty: fx.int4, token: "Foo".into() });
    assert!(pn(&fx, op).contains(" = cpoolref_Foo(RAX(i),#0x2,EBX(i))"), "{}", pn(&fx, op));
    let op = fx.wire(CpuiNew, &[a, b], Some((4, fx.unk4)));
    assert!(pn(&fx, op).contains(" = new(RAX(i),EBX(i))"), "{}", pn(&fx, op));
}

#[test]
fn branches_print_their_destination_blocks() {
    let mut fx = fx();
    let dest = fx.reg(0, 8, fx.unk4);
    let cond = fx.reg(8, 1, fx.unk4);
    let br = fx.wire(CpuiBranch, &[dest], None);
    assert_eq!(fx.raw(br), "goto RAX(i)");
    fx.headers = Some(vec!["Block_3:0x1000".into()]);
    assert_eq!(fx.raw(br), "goto Block_3:0x1000");
    let cb = fx.wire(CpuiCbranch, &[dest, cond], None);
    fx.headers = None;
    assert_eq!(fx.raw(cb), "goto RAX(i) if (EBX:1(i) != 0)");
    fx.headers = Some(vec!["Block_1:0x10".into(), "Block_2:0x20".into()]);
    // out-edge 1 is the true branch, out-edge 0 the fall-through
    let s = fx.raw(cb);
    assert!(s.starts_with("goto Block_2:0x20 if ("), "{s}");
    assert!(s.ends_with(" != 0) else Block_1:0x10"), "{s}");
    fx.g.obank[cb].set_flag(f::BOOLEAN_FLIP);
    assert!(fx.raw(cb).contains(" == 0) else Block_1:0x10"), "{}", fx.raw(cb));
}

#[test]
fn varnode_raw_form() {
    let mut fx = fx();
    let a = fx.reg(0, 8, fx.unk4);
    let print = |fx: &Fx, vn: VarnodeId| {
        let mut s = String::new();
        fx.g.vbank[vn].print_raw(&fx.mgr, &fx.regs, &mut s).unwrap();
        s
    };
    assert_eq!(print(&fx, a), "RAX(i)");
    // an unnamed register range: shortcut character and offset; the size is marked if unexpected
    let c = fx.konst(4, 0x10);
    assert_eq!(print(&fx, c), "#0x10:4");
    let free = fx.g.vbank.create(4, Address::new(REG, 0x40), fx.unk4, &fx.mgr);
    assert_eq!(print(&fx, free), format!("{}(free)", fx.rv(0x40, 4)));
    // a register offset inside a larger register
    let inner = fx.g.vbank.create(1, Address::new(REG, 0), fx.unk4, &fx.mgr);
    assert_eq!(print(&fx, inner), "EAX:1(free)");
    let w = fx.g.vbank.create(4, Address::new(REG, 0x30), fx.unk4, &fx.mgr);
    let mut s = String::new();
    let expect = fx.g.vbank[w].print_raw_no_markup(&fx.mgr, &fx.regs, &mut s).unwrap();
    // the identifier is the unnamed location, whose expected size is the address size
    assert_eq!((s, expect), (fx.rv(0x30, 8), 8));
    // a byte inside EDX: the register containing it, plus the offset from its start
    let inner = fx.g.vbank.create(1, Address::new(REG, 0x302), fx.unk4, &fx.mgr);
    assert_eq!(print(&fx, inner), "EDX+2:1(free)");
}

// ---------------------------------------------------------------------------------------------
// The IR half of cast.cc
// ---------------------------------------------------------------------------------------------

#[test]
fn integer_promotion_types() {
    let mut fx = fx();
    let (int2, uint2) = (fx.base(2, Metatype::Int), fx.base(2, Metatype::Uint));
    let cast = fx.cast.clone();
    let promo = |fx: &mut Fx, vn| cast.int_promotion_type(fx, vn).unwrap();
    // big enough, or an explicit variable: no promotion
    let big = fx.reg(0, 4, fx.int4);
    assert_eq!(promo(&mut fx, big), IntPromotionCode::NoPromotion);
    let small = fx.reg(8, 2, int2);
    fx.g.vbank[small].set_explicit();
    assert_eq!(promo(&mut fx, small), IntPromotionCode::NoPromotion);
    // an input that is not explicit: unknown
    let inp = fx.reg(16, 2, int2);
    assert_eq!(promo(&mut fx, inp), IntPromotionCode::UnknownPromotion);
    // a constant with a clear high bit: either; one with a set high bit: its natural extension
    let k = fx.konst(2, 5);
    let kn = fx.konst(2, 0x8000);
    let unk2 = fx.base(2, Metatype::Unknown);
    let user = fx.wire(CpuiIntAdd, &[k, kn], Some((2, unk2)));
    let _ = user;
    assert_eq!(promo(&mut fx, k), IntPromotionCode::EitherExtension);
    assert_eq!(promo(&mut fx, kn), IntPromotionCode::UnsignedExtension); // unknown is unsigned
    fx.high.insert(kn, int2);
    assert_eq!(promo(&mut fx, kn), IntPromotionCode::SignedExtension);
    // values computed by ops
    let (a, b) = (fx.reg(24, 2, uint2), fx.reg(32, 2, uint2));
    for v in [a, b] {
        fx.g.vbank[v].set_explicit();
    }
    let mk = |fx: &mut Fx, opc: OpCode, ins: &[VarnodeId]| {
        let op = fx.wire(opc, ins, Some((2, uint2)));
        let o = fx.out(op);
        let _ = fx.wire(CpuiCopy, &[o], Some((2, uint2)));
        o
    };
    let and = mk(&mut fx, CpuiIntAnd, &[a, b]);
    assert_eq!(promo(&mut fx, and), IntPromotionCode::UnsignedExtension);
    let (sa, sb) = (fx.reg(40, 2, int2), fx.reg(48, 2, int2));
    for v in [sa, sb] {
        fx.g.vbank[v].set_explicit();
    }
    let and_s = mk(&mut fx, CpuiIntAnd, &[sa, sb]);
    assert_eq!(promo(&mut fx, and_s), IntPromotionCode::UnknownPromotion);
    let xor = mk(&mut fx, CpuiIntXor, &[a, b]);
    assert_eq!(promo(&mut fx, xor), IntPromotionCode::UnsignedExtension);
    let xor_s = mk(&mut fx, CpuiIntXor, &[a, sa]);
    assert_eq!(promo(&mut fx, xor_s), IntPromotionCode::UnknownPromotion);
    let sdiv = mk(&mut fx, CpuiIntSdiv, &[sa, sb]);
    assert_eq!(promo(&mut fx, sdiv), IntPromotionCode::SignedExtension);
    let neg = mk(&mut fx, CpuiInt2comp, &[sa]);
    assert_eq!(promo(&mut fx, neg), IntPromotionCode::SignedExtension);
    let shr = mk(&mut fx, CpuiIntRight, &[a, b]);
    assert_eq!(promo(&mut fx, shr), IntPromotionCode::UnsignedExtension);
    let sar = mk(&mut fx, CpuiIntSright, &[sa, b]);
    assert_eq!(promo(&mut fx, sar), IntPromotionCode::SignedExtension);
    let add = mk(&mut fx, CpuiIntAdd, &[a, b]);
    assert_eq!(promo(&mut fx, add), IntPromotionCode::UnknownPromotion);
    let eq = mk(&mut fx, CpuiIntEqual, &[a, b]);
    assert_eq!(promo(&mut fx, eq), IntPromotionCode::NoPromotion);
    // a boolean output extends either way
    let one = fx.base(1, Metatype::Bool);
    let bop = fx.wire(CpuiIntLess, &[a, b], Some((1, one)));
    let bv = fx.out(bop);
    let ext = fx.wire(CpuiCopy, &[bv], Some((1, one)));
    let _ = ext;
    assert_eq!(cast.local_extension_type(&mut fx, bv, None).unwrap(), IntPromotionCode::EitherExtension);
    // a LOAD's value takes its natural extension
    let sp = fx.g.vbank.create(8, Address::new(SpaceId::CONSTANT, RAM.0 as u64), fx.unk4, &fx.mgr);
    let ptr = fx.reg(56, 8, fx.unk4);
    let load = fx.wire(CpuiLoad, &[sp, ptr], Some((2, int2)));
    let lv = fx.out(load);
    assert_eq!(cast.local_extension_type(&mut fx, lv, None).unwrap(), IntPromotionCode::SignedExtension);
    // AND with a constant mask: either, if the mask has a clear high bit
    let mask = fx.konst(2, 0xff);
    let masked = fx.wire(CpuiIntAnd, &[inp, mask], Some((2, int2)));
    let mv = fx.out(masked);
    assert_eq!(cast.local_extension_type(&mut fx, mv, None).unwrap(), IntPromotionCode::EitherExtension);
    // a float or pointer has no extension type
    let flt2 = fx.base(2, Metatype::Float);
    let fv = fx.reg(64, 2, flt2);
    assert_eq!(cast.local_extension_type(&mut fx, fv, None).unwrap(), IntPromotionCode::UnknownPromotion);
}

#[test]
fn compare_and_extension_promotion_checks() {
    let mut fx = fx();
    let (int2, uint2) = (fx.base(2, Metatype::Int), fx.base(2, Metatype::Uint));
    let cast = fx.cast.clone();
    let (a, b) = (fx.reg(0, 2, int2), fx.reg(8, 2, uint2));
    for v in [a, b] {
        fx.g.vbank[v].set_explicit();
    }
    let big = fx.reg(16, 4, fx.int4);
    // no promotion on our side: no cast needed
    let cmp = fx.wire(CpuiIntEqual, &[big, a], Some((1, fx.unk4)));
    assert!(!cast.check_int_promotion_for_compare(&mut fx, cmp, 0).unwrap());
    // our side is promoted, the other side is a bigger, unpromoted value: they are extended the same way
    let in_prom = fx.reg(24, 2, int2);
    let cmp = fx.wire(CpuiIntEqual, &[in_prom, big], Some((1, fx.unk4)));
    // `in_prom` is an input (not explicit): promotion unknown -> cast
    assert!(cast.check_int_promotion_for_compare(&mut fx, cmp, 0).unwrap());
    // two explicit values of the same size are never promoted
    let cmp = fx.wire(CpuiIntEqual, &[a, b], Some((1, fx.unk4)));
    assert!(!cast.check_int_promotion_for_compare(&mut fx, cmp, 0).unwrap());

    // extensions
    let z = fx.wire(CpuiIntZext, &[in_prom], Some((4, fx.uint4)));
    assert!(cast.check_int_promotion_for_extension(&mut fx, z).unwrap());
    let z2 = fx.wire(CpuiIntZext, &[a], Some((4, fx.uint4)));
    assert!(!cast.check_int_promotion_for_extension(&mut fx, z2).unwrap());
    // a constant 0x80: it can be zero-extended or sign-extended depending on the type read as
    // (each op gets its own copy of a constant, so each copy is given the type)
    let k = fx.konst(2, 0x8000);
    let sx = fx.wire(CpuiIntSext, &[k], Some((4, fx.int4)));
    let kv = fx.inp(sx, 0);
    fx.high.insert(kv, int2);
    assert!(!cast.check_int_promotion_for_extension(&mut fx, sx).unwrap());
    let k = fx.konst(2, 0x8000);
    let zx = fx.wire(CpuiIntZext, &[k], Some((4, fx.uint4)));
    let kv = fx.inp(zx, 0);
    fx.high.insert(kv, int2);
    assert!(cast.check_int_promotion_for_extension(&mut fx, zx).unwrap());
}

#[test]
fn extension_casts_implied_by_their_reader() {
    let mut fx = fx();
    let uint2 = fx.base(2, Metatype::Uint);
    let cast = fx.cast.clone();
    let a = fx.reg(0, 2, uint2);
    let zx = fx.wire(CpuiIntZext, &[a], Some((4, fx.uint4)));
    let zv = fx.out(zx);
    let other = fx.reg(8, 4, fx.uint4);
    fx.g.vbank[other].set_explicit();
    let add = fx.wire(CpuiIntAdd, &[zv, other], Some((4, fx.uint4)));
    assert!(cast.is_extension_cast_implied(&mut fx, zx, Some(add)).unwrap());
    // no reader
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, None).unwrap());
    // the other side has another type
    fx.high.insert(other, fx.int4);
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(add)).unwrap());
    fx.high.insert(other, fx.uint4);
    // the other side is not explicit
    let loose = fx.reg(16, 4, fx.uint4);
    let add2 = fx.wire(CpuiIntAdd, &[zv, loose], Some((4, fx.uint4)));
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(add2)).unwrap());
    // a constant bigger than the promotion size cannot be relied on
    let big = fx.konst(8, 1);
    let add3 = fx.wire(CpuiIntAdd, &[zv, big], Some((4, fx.uint4)));
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(add3)).unwrap());
    let small = fx.konst(4, 1);
    let add4 = fx.wire(CpuiIntAdd, &[zv, small], Some((4, fx.uint4)));
    // the constant is an unsigned 4-byte value like the extension's output
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(add4)).unwrap()); // its type is unknown
    let sv = fx.inp(add4, 1);
    fx.high.insert(sv, fx.uint4);
    assert!(cast.is_extension_cast_implied(&mut fx, zx, Some(add4)).unwrap());
    // an unrelated reader
    let copy = fx.wire(CpuiCopy, &[zv], Some((4, fx.uint4)));
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(copy)).unwrap());
    // an explicit output never needs the implication
    fx.g.vbank[zv].set_explicit();
    assert!(!cast.is_extension_cast_implied(&mut fx, zx, Some(add4)).unwrap());
}

#[test]
fn explicit_unsigned_constants() {
    let mut fx = fx();
    let cast = fx.cast.clone();
    let table = fx.table.clone();
    let a = fx.reg(0, 4, fx.int4);
    let c = fx.konst(4, 5);
    let add = fx.wire(CpuiIntAdd, &[a, c], Some((4, fx.unk4)));
    // the other side is signed, the constant is of unknown type: it must be marked
    assert!(cast.mark_explicit_unsigned(&mut fx, &table, add, 1).unwrap());
    assert!(fx.g.vbank[c].is_unsigned_print());
    // an op that does not inherit its sign, or a non-constant input, never is
    let nand = fx.wire(CpuiBoolAnd, &[a, c], Some((4, fx.unk4)));
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, nand, 1).unwrap());
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, add, 0).unwrap());
    // the other side is unsigned: it forces the type anyway
    let u = fx.reg(8, 4, fx.uint4);
    let c2 = fx.konst(4, 6);
    let add2 = fx.wire(CpuiIntAdd, &[u, c2], Some((4, fx.unk4)));
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, add2, 1).unwrap());
    // a shift's second operand inherits nothing
    let c3 = fx.konst(4, 3);
    let shl = fx.wire(CpuiIntLeft, &[a, c3], Some((4, fx.unk4)));
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, shl, 1).unwrap());
    // a signed constant is left alone
    let c4 = fx.konst(4, 7);
    fx.high.insert(c4, fx.int4);
    let add4 = fx.wire(CpuiIntAdd, &[a, c4], Some((4, fx.unk4)));
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, add4, 1).unwrap());
    // an output that is read by something that does not inherit the sign: not forced
    let c5 = fx.konst(4, 9);
    let add5 = fx.wire(CpuiIntAdd, &[a, c5], Some((4, fx.unk4)));
    let o5 = fx.out(add5);
    let _ = fx.wire(CpuiCopy, &[o5], Some((4, fx.unk4)));
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, add5, 1).unwrap());
    // an explicit output: not forced either
    let c6 = fx.konst(4, 10);
    let add6 = fx.wire(CpuiIntAdd, &[a, c6], Some((4, fx.unk4)));
    let o6 = fx.out(add6);
    fx.g.vbank[o6].set_explicit();
    assert!(!cast.mark_explicit_unsigned(&mut fx, &table, add6, 1).unwrap());
}

#[test]
fn explicit_long_size_constants() {
    let mut fx = fx();
    let cast = fx.cast.clone();
    let table = fx.table.clone();
    let int8 = fx.base(8, Metatype::Int);
    let a = fx.reg(0, 8, int8);
    let n = fx.reg(8, 1, fx.unk4);
    // a small value in an 8-byte constant would read as an `int`: mark it long
    let k = fx.konst(8, 1);
    let shl = fx.wire(CpuiIntLeft, &[k, n], Some((8, int8)));
    assert!(cast.mark_explicit_long_size(&mut fx, &table, shl, 0).unwrap());
    assert!(fx.g.vbank[k].is_long_print());
    // one that needs more than 32 bits is a long anyway
    let big = fx.konst(8, 0x1_0000_0000);
    let shl2 = fx.wire(CpuiIntLeft, &[big, n], Some((8, int8)));
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, shl2, 0).unwrap());
    // not a shift, not slot 0, not a constant, not wide enough
    let add = fx.wire(CpuiIntAdd, &[k, a], Some((8, int8)));
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, add, 0).unwrap());
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, shl, 1).unwrap());
    let shl3 = fx.wire(CpuiIntLeft, &[a, n], Some((8, int8)));
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, shl3, 0).unwrap());
    let k4 = fx.konst(4, 1);
    let shl4 = fx.wire(CpuiIntLeft, &[k4, n], Some((4, fx.int4)));
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, shl4, 0).unwrap());
    // a negative signed constant that fits an int
    let neg = fx.konst(8, u64::MAX);
    fx.high.insert(neg, int8);
    let shl5 = fx.wire(CpuiIntLeft, &[neg, n], Some((8, int8)));
    assert!(cast.mark_explicit_long_size(&mut fx, &table, shl5, 0).unwrap());
    // a float constant is not an integer
    let flt8 = fx.base(8, Metatype::Float);
    let fk = fx.konst(8, 1);
    fx.high.insert(fk, flt8);
    let shl6 = fx.wire(CpuiIntLeft, &[fk, n], Some((8, int8)));
    assert!(!cast.mark_explicit_long_size(&mut fx, &table, shl6, 0).unwrap());
}

#[test]
fn missing_operands_are_errors_not_panics() {
    let mut fx = fx();
    let a = fx.reg(0, 4, fx.unk4);
    let op = fx.new_op(CpuiIntAdd, 2);
    fx.set_in(op, 0, a);
    let top = fx.top(CpuiIntAdd);
    assert!(top.get_output_local(&mut fx, op).is_err()); // no output
    assert!(top.get_input_local(&mut fx, op, 1).is_err()); // empty slot
    assert!(top.raw_string(&fx, op).is_ok()); // prints `<null>`
    assert!(top.raw_string(&fx, op).unwrap().starts_with("<null> = "));
    let _: &PcodeOp = &fx.g.obank[op];
}
