//! What a [`TypeOp`](super::TypeOp) method reads of the function it works on.
//!
//! The C++ `TypeOp` methods take a `PcodeOp *` and reach everything through it: the input and output
//! varnodes, the enclosing `Funcdata` (call specifications, the function prototype, the union
//! resolution cache), the architecture (user ops, the constant pool, the default data space) and the
//! data-type factory (`tlst`). Here ops and varnodes are ids into two arenas and the factory is a
//! separate object, so [`TypeOpContext`] is the set of those reachable things. `Funcdata` (task D13)
//! implements it; the tests implement it over an [`IrGraph`](crate::decompiler::core::ir::IrGraph).
//!
//! It is a generic bound, never a trait object: there is one real implementer. See the D6b section of
//! `docs/decompiler-shapes.md` for why each query exists.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{OpId, PcodeOp, PcodeOpBank, Varnode, VarnodeBank, VarnodeId};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

/// What a function prototype says of one parameter of a call (`ProtoParameter`): the three facts the
/// `getInputLocal` of `CALL` and `CALLIND` consult.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallParam {
    /// The parameter's data-type (`getType`).
    pub ty: TypeId,
    /// Is the data-type locked (`isTypeLocked`)?
    pub type_locked: bool,
    /// Is this a known `this` pointer (`isThisPointer`)?
    pub this_pointer: bool,
}

/// The kind of a constant-pool record (`CPoolRecord::tag`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CPoolTag {
    /// A string literal (`string_literal`).
    StringLiteral,
    /// A reference to a class (`class_reference`).
    ClassReference,
    /// An `instanceof` test (`instance_of`).
    InstanceOf,
    /// A primitive data-type (`primitive`).
    Primitive,
    /// A reference to a method (`pointer_method`).
    PointerMethod,
    /// A reference to a field (`pointer_field`).
    PointerField,
    /// The length of an array (`array_length`).
    ArrayLength,
    /// A checked cast (`check_cast`).
    CheckCast,
}

/// A constant-pool record, as `TypeOpCpoolref` and the printer use it (`CPoolRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CPoolInfo {
    /// The kind of the record (`getTag`); `instance_of` is `tag == CPoolTag::InstanceOf`.
    pub tag: CPoolTag,
    /// The raw bytes of a string literal (`getByteData`).
    pub byte_data: Vec<u8>,
    /// Is the record of tag `instance_of` (`getTag() == CPoolRecord::instance_of`)?
    pub instance_of: bool,
    /// The data-type of the referenced object (`getType`).
    pub ty: TypeId,
    /// The record's printable token (`getToken`).
    pub token: String,
}

/// The function, architecture and data-types that op-code information is evaluated against.
pub trait TypeOpContext {
    /// The data-types (`tlst`).
    fn types(&self) -> &TypeFactory;

    /// The data-types, for the lookups that intern a new pointer or base type.
    fn types_mut(&mut self) -> &mut TypeFactory;

    /// The address spaces.
    fn spaces(&self) -> &AddrSpaceManager;

    /// The register names (`Translate::getRegisterName`/`getRegister`), used when printing varnodes.
    fn registers(&self) -> &dyn RegisterLookup;

    /// The function's varnodes.
    fn vbank(&self) -> &VarnodeBank;

    /// The function's varnodes, for the print-attribute setters of `markExplicit*`.
    fn vbank_mut(&mut self) -> &mut VarnodeBank;

    /// The function's ops.
    fn obank(&self) -> &PcodeOpBank;

    /// The default data space (`Architecture::getDefaultDataSpace`).
    fn default_data_space(&self) -> SpaceId;

    /// `Varnode::getTypeReadFacing(op)`: the varnode's own data-type, resolved for the read by `op`
    /// if it is a union.
    fn type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId>;

    /// `Varnode::getHigh()->getType()`: the data-type of the varnode's high-level variable.
    fn high_type(&mut self, vn: VarnodeId) -> CoreResult<TypeId>;

    /// `Varnode::getHighTypeReadFacing(op)`.
    fn high_type_read_facing(&mut self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId>;

    /// `Varnode::getHighTypeDefFacing()`.
    fn high_type_def_facing(&mut self, vn: VarnodeId) -> CoreResult<TypeId>;

    /// `TypeUnion::findTruncation`: the field of union `union_ty` that the cached resolution of
    /// (`op`, `slot`) selects, as `(field data-type, remaining offset)`; `None` if there is no cached
    /// resolution or the truncation of `sz` bytes at `off` spans more than one field.
    fn union_find_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        sz: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>>;

    /// `TypeUnion::resolveTruncation`: like [`union_find_truncation`](Self::union_find_truncation)
    /// but scoring the fields and caching the result if none is cached.
    fn union_resolve_truncation(
        &mut self,
        union_ty: TypeId,
        off: i64,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>>;

    /// Parameter `index` (0-based) of the call `op`, from its call specification
    /// (`FuncCallSpecs::getParam`); `None` if the call has no specification or no such parameter.
    fn call_param(&self, op: OpId, index: usize) -> Option<CallParam>;

    /// The output data-type of the call `op` if its call specification locks it
    /// (`FuncCallSpecs::isOutputLocked` and `getOutputType`); `None` if there is no specification or
    /// the output is not locked.
    fn call_output_type(&self, op: OpId) -> Option<TypeId>;

    /// The output data-type of the prototype of the function containing the `RETURN` op
    /// (`getFuncdata()->getFuncProto().getOutputType()`); `None` if the op is in no block.
    fn return_output_type(&self, op: OpId) -> Option<TypeId>;

    /// `UserPcodeOp::getInputLocal` of the user op that `CALLOTHER` `op` invokes; `None` if the user
    /// op does not care.
    fn userop_input_local(&mut self, op: OpId, slot: usize) -> CoreResult<Option<TypeId>>;

    /// `UserPcodeOp::getOutputLocal` of the user op that `CALLOTHER` `op` invokes.
    fn userop_output_local(&mut self, op: OpId) -> CoreResult<Option<TypeId>>;

    /// `UserPcodeOp::getOperatorName` of the user op that `CALLOTHER` `op` invokes; `None` if the op
    /// is in no block or the index names no user op.
    fn userop_operator_name(&self, op: OpId) -> Option<String>;

    /// `ConstantPool::getRecord(refs)`.
    fn cpool_record(&self, refs: &[u64]) -> Option<CPoolInfo>;

    /// The `FlowBlock::printShortHeader` text of each out-block of the block containing `op`, in
    /// out-edge order; `None` if `op` is in no block.
    fn parent_out_headers(&self, op: OpId) -> Option<Vec<String>>;

    /// `TypeSpacebase::getSubType`: the data-type of the symbol containing byte offset `off` of the
    /// spacebase data-type `sb`, and the offset into it (an `unknown` byte at 0 if no symbol is
    /// there, `None` if the scope does not own the address). The answer comes from the symbol table, so a context without one cannot give it and
    /// reports an error.
    ///
    /// # Errors
    /// The context has no symbol table, or `sb` is not a spacebase data-type.
    fn spacebase_sub_type(&mut self, _sb: TypeId, _off: i64) -> CoreResult<Option<(TypeId, i64)>> {
        Err(CoreError::low("Sub-type of a spacebase data-type requires the symbol table"))
    }

    // ---- provided helpers ------------------------------------------------------------------------

    /// `TypePointer::downChain`: as [`TypeFactory::down_chain`], with the component of a spacebase
    /// found through [`spacebase_sub_type`](Self::spacebase_sub_type).
    ///
    /// # Errors
    /// As [`TypeFactory::down_chain_with`].
    fn down_chain(
        &mut self,
        ptr: TypeId,
        off: &mut i64,
        par: &mut Option<TypeId>,
        par_off: &mut i64,
        allow_array_wrap: bool,
    ) -> CoreResult<Option<TypeId>> {
        let target = self.types().get(ptr).as_pointer().map(|p| p.ptrto);
        let sub = match target.filter(|&t| self.types().get(t).metatype() == Metatype::Spacebase) {
            Some(sb) => Some(self.spacebase_sub_type(sb, *off)?),
            None => None,
        };
        self.types_mut().down_chain_with(ptr, off, par, par_off, allow_array_wrap, sub)
    }


    /// The varnode `vn`.
    fn vn(&self, vn: VarnodeId) -> &Varnode {
        &self.vbank()[vn]
    }

    /// The op `op`.
    fn op(&self, op: OpId) -> &PcodeOp {
        &self.obank()[op]
    }

    /// The varnode in input slot `slot` of `op` (`getIn`).
    ///
    /// # Errors
    /// The slot does not exist or has been cleared (a null dereference in C++).
    fn input(&self, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
        self.op(op)
            .input(slot)
            .ok_or_else(|| CoreError::low(format!("Op has no varnode in input slot {slot}")))
    }

    /// The output varnode of `op` (`getOut`).
    ///
    /// # Errors
    /// The op has no output.
    fn output(&self, op: OpId) -> CoreResult<VarnodeId> {
        self.op(op).output().ok_or_else(|| CoreError::low("Op has no output varnode"))
    }

    /// The size of the varnode in input slot `slot` of `op`.
    fn input_size(&self, op: OpId, slot: usize) -> CoreResult<i32> {
        Ok(self.vn(self.input(op, slot)?).size())
    }

    /// The word size of space `space` (`AddrSpace::getWordSize`).
    fn word_size(&self, space: SpaceId) -> u32 {
        self.spaces().space(space).word_size()
    }

    /// The word size of the default data space.
    fn default_word_size(&self) -> u32 {
        self.word_size(self.default_data_space())
    }
}
