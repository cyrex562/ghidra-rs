//! The type algebra's meta-types (`type_metatype`), their specialisations (`sub_metatype`) and
//! the storage-assignment classes (`type_class`) of `type.hh` / `type.cc`.

use std::fmt;

use crate::decompiler::core::error::{CoreError, CoreResult};

/// The core meta-types supported by the decompiler (C++ `type_metatype`): sizeless templates for
/// the elements making up the type algebra.
///
/// The numeric order is significant and is the derived [`Ord`]: it indexes
/// [`Metatype::base_submeta`] and `isPieceStructured` is `metatype <= TYPE_ARRAY`.
/// Composite kinds (`Struct`, `Union`, the partials, `PtrRel`) belong to task D3b but are part of
/// the metatype so the numeric layout never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Metatype {
    /// Part of a union (`TYPE_PARTIALUNION`).
    PartialUnion = 0,
    /// Part of a structure, stored separately from the whole (`TYPE_PARTIALSTRUCT`).
    PartialStruct = 1,
    /// Part of an enumerated value, a specialisation of `Uint` (`TYPE_PARTIALENUM`).
    PartialEnum = 2,
    /// An overlapping union of multiple data-types (`TYPE_UNION`).
    Union = 3,
    /// Structure made up of component data-types (`TYPE_STRUCT`).
    Struct = 4,
    /// Signed enumeration, a specialisation of `Int` (`TYPE_ENUM_INT`). Only used while
    /// marshalling and as a constructor argument: a built enumeration has metatype `Int`.
    EnumInt = 5,
    /// Unsigned enumeration, a specialisation of `Uint` (`TYPE_ENUM_UINT`).
    EnumUint = 6,
    /// Array of an element data-type (`TYPE_ARRAY`).
    Array = 7,
    /// Pointer relative to another data-type, a specialisation of `Ptr` (`TYPE_PTRREL`).
    PtrRel = 8,
    /// Pointer data-type (`TYPE_PTR`).
    Ptr = 9,
    /// Floating-point (`TYPE_FLOAT`).
    Float = 10,
    /// Data is actual executable code (`TYPE_CODE`).
    Code = 11,
    /// Boolean (`TYPE_BOOL`).
    Bool = 12,
    /// Unsigned integer (`TYPE_UINT`).
    Uint = 13,
    /// Signed integer; considered less specific than unsigned in C (`TYPE_INT`).
    Int = 14,
    /// An unknown low-level type, treated as an unsigned integer (`TYPE_UNKNOWN`).
    Unknown = 15,
    /// Placeholder for symbol/type look-up calculations (`TYPE_SPACEBASE`).
    Spacebase = 16,
    /// Standard "void" type, absence of type (`TYPE_VOID`).
    Void = 17,
}

impl Metatype {
    /// Every metatype in numeric order.
    pub const ALL: [Metatype; 18] = [
        Metatype::PartialUnion,
        Metatype::PartialStruct,
        Metatype::PartialEnum,
        Metatype::Union,
        Metatype::Struct,
        Metatype::EnumInt,
        Metatype::EnumUint,
        Metatype::Array,
        Metatype::PtrRel,
        Metatype::Ptr,
        Metatype::Float,
        Metatype::Code,
        Metatype::Bool,
        Metatype::Uint,
        Metatype::Int,
        Metatype::Unknown,
        Metatype::Spacebase,
        Metatype::Void,
    ];

    /// The numeric value of the C++ enumerator.
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The default propagation ordering of the metatype (`Datatype::base2sub`).
    pub const fn base_submeta(self) -> SubMetatype {
        match self {
            Metatype::PartialUnion => SubMetatype::PartialUnion,
            Metatype::PartialStruct => SubMetatype::PartialStruct,
            Metatype::PartialEnum => SubMetatype::UintPartialEnum,
            Metatype::Union => SubMetatype::Union,
            Metatype::Struct => SubMetatype::Struct,
            Metatype::EnumInt => SubMetatype::IntEnum,
            Metatype::EnumUint => SubMetatype::UintEnum,
            Metatype::Array => SubMetatype::Array,
            Metatype::PtrRel => SubMetatype::PtrRel,
            Metatype::Ptr => SubMetatype::Ptr,
            Metatype::Float => SubMetatype::Float,
            Metatype::Code => SubMetatype::Code,
            Metatype::Bool => SubMetatype::Bool,
            Metatype::Uint => SubMetatype::UintPlain,
            Metatype::Int => SubMetatype::IntPlain,
            Metatype::Unknown => SubMetatype::Unknown,
            Metatype::Spacebase => SubMetatype::Spacebase,
            Metatype::Void => SubMetatype::Void,
        }
    }

    /// The name used in marshalled data (`metatype2string`).
    pub const fn name(self) -> &'static str {
        match self {
            Metatype::Void => "void",
            Metatype::Ptr => "ptr",
            Metatype::PtrRel => "ptrrel",
            Metatype::Array => "array",
            Metatype::PartialEnum => "partenum",
            Metatype::PartialStruct => "partstruct",
            Metatype::PartialUnion => "partunion",
            Metatype::EnumInt => "enum_int",
            Metatype::EnumUint => "enum_uint",
            Metatype::Struct => "struct",
            Metatype::Union => "union",
            Metatype::Spacebase => "spacebase",
            Metatype::Unknown => "unknown",
            Metatype::Uint => "uint",
            Metatype::Int => "int",
            Metatype::Bool => "bool",
            Metatype::Code => "code",
            Metatype::Float => "float",
        }
    }

    /// Parse a marshalled metatype name (`string2metatype`).
    ///
    /// `partenum` is written by `metatype2string` but not recognised by `string2metatype`; that
    /// asymmetry is preserved (the partial enumeration is never decoded).
    ///
    /// # Errors
    /// An unrecognised name is a `LowlevelError("Unknown metatype: ...")`.
    pub fn from_name(name: &str) -> CoreResult<Metatype> {
        Ok(match name {
            "ptr" => Metatype::Ptr,
            "ptrrel" => Metatype::PtrRel,
            "partunion" => Metatype::PartialUnion,
            "partstruct" => Metatype::PartialStruct,
            "array" => Metatype::Array,
            "enum_int" => Metatype::EnumInt,
            "enum_uint" => Metatype::EnumUint,
            "struct" => Metatype::Struct,
            "spacebase" => Metatype::Spacebase,
            "unknown" => Metatype::Unknown,
            "uint" => Metatype::Uint,
            "union" => Metatype::Union,
            "int" => Metatype::Int,
            "float" => Metatype::Float,
            "bool" => Metatype::Bool,
            "code" => Metatype::Code,
            "void" => Metatype::Void,
            _ => return Err(CoreError::low(format!("Unknown metatype: {name}"))),
        })
    }

    /// The storage-assignment class implied by the metatype (`metatype2typeclass`).
    pub const fn type_class(self) -> TypeClass {
        match self {
            Metatype::Float => TypeClass::Float,
            Metatype::Ptr => TypeClass::Ptr,
            _ => TypeClass::General,
        }
    }
}

impl fmt::Display for Metatype {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Specialisations of the core meta-types (C++ `sub_metatype`). The lower the number, the more
/// *specific* the data-type, which affects propagation. The derived [`Ord`] is the C++ numeric
/// order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SubMetatype {
    /// Compare as a `PartialUnion` (`SUB_PARTIALUNION`).
    PartialUnion = 0,
    /// Compare as a `Union` (`SUB_UNION`).
    Union = 1,
    /// Compare as a `Struct` (`SUB_STRUCT`).
    Struct = 2,
    /// Compare as an `Array` (`SUB_ARRAY`).
    Array = 3,
    /// Pointer into a struct, sub-type of `Ptr` (`SUB_PTR_STRUCT`).
    PtrStruct = 4,
    /// Pointer relative to another data-type, sub-type of `Ptr` (`SUB_PTRREL`).
    PtrRel = 5,
    /// Compare as a `Ptr` (`SUB_PTR`).
    Ptr = 6,
    /// Pointer to unknown field of a struct, sub-type of `Ptr` (`SUB_PTRREL_UNK`).
    PtrRelUnknown = 7,
    /// Compare as a `Float` (`SUB_FLOAT`).
    Float = 8,
    /// Compare as a `Code` (`SUB_CODE`).
    Code = 9,
    /// Compare as a `Bool` (`SUB_BOOL`).
    Bool = 10,
    /// Unsigned wide character, sub-type of `Uint` (`SUB_UINT_UNICODE`).
    UintUnicode = 11,
    /// Signed wide character, sub-type of `Int` (`SUB_INT_UNICODE`).
    IntUnicode = 12,
    /// Unsigned enum, sub-type of `Uint` (`SUB_UINT_ENUM`).
    UintEnum = 13,
    /// Unsigned partial enum, sub-type of `Uint` (`SUB_UINT_PARTIALENUM`).
    UintPartialEnum = 14,
    /// Signed enum, sub-type of `Int` (`SUB_INT_ENUM`).
    IntEnum = 15,
    /// Compare as a plain `Uint` (`SUB_UINT_PLAIN`).
    UintPlain = 16,
    /// Compare as a plain `Int` (`SUB_INT_PLAIN`).
    IntPlain = 17,
    /// Unsigned 1-byte character, sub-type of `Uint` (`SUB_UINT_CHAR`).
    UintChar = 18,
    /// Signed 1-byte character, sub-type of `Int` (`SUB_INT_CHAR`).
    IntChar = 19,
    /// Compare as a `PartialStruct` (`SUB_PARTIALSTRUCT`).
    PartialStruct = 20,
    /// Compare as an `Unknown` (`SUB_UNKNOWN`).
    Unknown = 21,
    /// Compare as a `Spacebase` (`SUB_SPACEBASE`).
    Spacebase = 22,
    /// Compare as a `Void` (`SUB_VOID`).
    Void = 23,
}

/// Data-type classes for the purpose of assigning storage (C++ `type_class`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeClass {
    /// General purpose (`TYPECLASS_GENERAL`, 0).
    General,
    /// Floating-point data-types (`TYPECLASS_FLOAT`, 1).
    Float,
    /// Pointer data-types (`TYPECLASS_PTR`, 2).
    Ptr,
    /// Class for hidden return values (`TYPECLASS_HIDDENRET`, 3).
    HiddenRet,
    /// Vector data-types (`TYPECLASS_VECTOR`, 4).
    Vector,
    /// Architecture specific class 1 (`TYPECLASS_CLASS1`, 100).
    Class1,
    /// Architecture specific class 2 (`TYPECLASS_CLASS2`, 101).
    Class2,
    /// Architecture specific class 3 (`TYPECLASS_CLASS3`, 102).
    Class3,
    /// Architecture specific class 4 (`TYPECLASS_CLASS4`, 103).
    Class4,
}

impl TypeClass {
    /// The numeric value of the C++ enumerator.
    pub const fn value(self) -> i32 {
        match self {
            TypeClass::General => 0,
            TypeClass::Float => 1,
            TypeClass::Ptr => 2,
            TypeClass::HiddenRet => 3,
            TypeClass::Vector => 4,
            TypeClass::Class1 => 100,
            TypeClass::Class2 => 101,
            TypeClass::Class3 => 102,
            TypeClass::Class4 => 103,
        }
    }

    /// Parse a data-type class description (`string2typeclass`).
    ///
    /// # Errors
    /// An unrecognised name is a `LowlevelError("Unknown data-type class: ...")`.
    pub fn from_name(name: &str) -> CoreResult<TypeClass> {
        Ok(match name {
            "class1" => TypeClass::Class1,
            "class2" => TypeClass::Class2,
            "class3" => TypeClass::Class3,
            "class4" => TypeClass::Class4,
            "general" => TypeClass::General,
            "hiddenret" => TypeClass::HiddenRet,
            "float" => TypeClass::Float,
            "ptr" | "pointer" => TypeClass::Ptr,
            "vector" => TypeClass::Vector,
            "unknown" => TypeClass::General,
            _ => return Err(CoreError::low(format!("Unknown data-type class: {name}"))),
        })
    }
}
