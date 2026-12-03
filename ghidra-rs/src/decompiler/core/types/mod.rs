//! Data-types of the decompiler core (`type.hh` / `type.cc`): the type algebra
//! ([`Metatype`], [`SubMetatype`]), the [`Datatype`] value, and the [`TypeFactory`] that interns
//! and orders them.
//!
//! This module is the *core* half of `type.cc`: atomic types, characters, `void`, pointers,
//! arrays, enumerations, code and spacebase types, typedefs, and the factory. Composite
//! data-types (`struct`, `union`, the partial types, relative pointers), their `getSubType`
//! chains and cast logic are task D3b and extend [`DatatypeKind`] without restructuring it.
//!
//! # Layout
//!
//! | module | contents |
//! |---|---|
//! | [`metatype`] | `type_metatype`, `sub_metatype`, `type_class` |
//! | [`datatype`] | [`Datatype`], [`DatatypeKind`], [`TypeId`], flags, `hashName`/`hashSize`, [`compare_dependency`] |
//! | [`enumtype`] | `TypeEnum` behaviour: [`Representation`], `getMatches`, `assignValues` |
//! | [`factory`] | [`TypeFactory`]: interning, ordering, creation, core types |
//! | [`codec`] | `encode`/`decode` of data-types and of the factory |
//! | [`program_core`] | the core types a Ghidra program names (`PcodeDataTypeManager.generateCoreTypes`) |
//!
//! # Shapes
//!
//! See `docs/decompiler-shapes.md` (D3a). In short: a data-type is a plain value; components are
//! [`TypeId`] indices into the owning factory; the C++ `std::set<Datatype *, DatatypeCompare>` is
//! a sorted index over the arena.

pub mod cast;
pub mod codec;
pub mod composite;
pub mod datatype;
pub mod enumtype;
pub mod factory;
pub mod ids;
pub mod metatype;
pub mod program_core;

#[cfg(test)]
mod tests;

pub use cast::{CastLanguage, CastStrategy, IntPromotionCode};
pub use codec::{DecodeContext, EncodeContext, NoPrototypes, PrototypeCodec};
pub use composite::BitFieldTriple;
pub use datatype::{
    calc_align_size, compare_dependency, decode_integer_format, encode_integer_format, hash_name,
    hash_size, name_order, tree_order, type_flags, ArrayData, CodeData, Datatype, DatatypeKind,
    EnumData, Nearest, PartialEnumData, PartialStructData, PartialUnionData, PointerData, PointerRelData,
    ProtoId, ProtoRef, ProtoSummary, SpacebaseData, StructData, TypeBitField, TypeField, TypeId,
    UnionData,
};
pub use enumtype::{assign_enum_values, Representation};
pub use factory::{CoreTypeSet, FarPointer, TypeEnvironment, TypeFactory};
pub use metatype::{Metatype, SubMetatype, TypeClass};
pub use program_core::{BuiltinKind, BuiltinType, FieldDesc, ProgramDataOrganization, TypeDesc};
