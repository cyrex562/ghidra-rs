//! The `Datatype` value and the data each concrete C++ subclass adds to it.
//!
//! A [`Datatype`] is the common state of the C++ `Datatype` base class (`id`, `size`, `flags`,
//! `name`, metatype/sub-metatype, `typedefImm`, alignment) plus a [`DatatypeKind`] carrying the
//! per-subclass fields. Data-types never reference one another directly: components are
//! [`TypeId`] indices into the owning [`TypeFactory`](super::factory::TypeFactory), so anything
//! that has to look *through* a component (recursive `compare`, `printRaw`, `getSubType`) is a
//! method on the factory.
//!
//! [`compare_dependency`] needs no factory: like C++ it only looks one level down and compares
//! component identities, so it is a pure function of two values.

use std::collections::BTreeMap;

use crate::decompiler::core::address::{Address, BitRange};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ALIGNMENT, ATTRIB_FORMAT, ATTRIB_ID, ATTRIB_INCOMPLETE, ATTRIB_LABEL, ATTRIB_METATYPE,
    ATTRIB_NAME, ATTRIB_OPAQUESTRING, ATTRIB_SIZE, ATTRIB_VARLENGTH,
};

use super::ids::ATTRIB_CORE;
use super::metatype::{Metatype, SubMetatype};

/// Handle to a data-type owned by a [`TypeFactory`](super::factory::TypeFactory) (the C++
/// `Datatype *`).
///
/// It is the index of the type in the factory's arena, so it is `Copy`, cheap to hash, and its
/// ordering stands in for the C++ pointer ordering that `compareDependency` falls back on to
/// order components (creation order rather than allocation address). A `TypeId` is only
/// meaningful for the factory that produced it and is invalidated by
/// [`TypeFactory::clear`](super::factory::TypeFactory::clear).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeId(pub u32);

impl TypeId {
    /// Arena index.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// The boolean properties of a data-type (the protected `Datatype` flag enumeration).
pub mod type_flags {
    /// A basic type which will never be redefined (`coretype`).
    pub const CORETYPE: u32 = 1;
    /// ASCII character data (`chartype`).
    pub const CHARTYPE: u32 = 2;
    /// An enumeration type, as well as an integer (`enumtype`).
    pub const ENUMTYPE: u32 = 4;
    /// An enumeration where all values are of 2^n form (`poweroftwo`).
    pub const POWEROFTWO: u32 = 8;
    /// 16-bit wide chars in unicode UTF16 (`utf16`).
    pub const UTF16: u32 = 16;
    /// 32-bit wide chars in unicode UTF32 (`utf32`).
    pub const UTF32: u32 = 32;
    /// Structure that should be treated as a string (`opaque_string`).
    pub const OPAQUE_STRING: u32 = 64;
    /// May be other structures with the same name but different lengths (`variable_length`).
    pub const VARIABLE_LENGTH: u32 = 128;
    /// Has a stripped form for formal declarations (`has_stripped`).
    pub const HAS_STRIPPED: u32 = 0x100;
    /// Is a relative pointer (`is_ptrrel`).
    pub const IS_PTRREL: u32 = 0x200;
    /// This (recursive) data-type has not been fully defined yet (`type_incomplete`).
    pub const TYPE_INCOMPLETE: u32 = 0x400;
    /// A union, or a pointer to one, needs resolution before propagation (`needs_resolution`).
    pub const NEEDS_RESOLUTION: u32 = 0x800;
    /// 3 bits encoding the display format: 0=none, 1=hex, 2=dec, 3=oct, 4=bin, 5=char
    /// (`force_format`).
    pub const FORCE_FORMAT: u32 = 0x7000;
    /// A pointer that can be truncated and is big endian (`truncate_bigendian`).
    pub const TRUNCATE_BIGENDIAN: u32 = 0x8000;
    /// A pointer to an array (`pointer_to_array`).
    pub const POINTER_TO_ARRAY: u32 = 0x10000;
    /// Has an associated warning string (`warning_issued`).
    pub const WARNING_ISSUED: u32 = 0x20000;
    /// Contains bitfields (`has_bitfields`).
    pub const HAS_BITFIELDS: u32 = 0x40000;
}

use type_flags as fl;

/// Opaque identity of a function prototype (`FuncProto`) owned by the later fspec port (task D10).
///
/// `TypeCode::proto` is a `FuncProto *` in C++. The type system only ever *compares* prototypes
/// and asks a [`PrototypeCodec`](super::codec::PrototypeCodec) to marshal them, so the data-type
/// layer holds just this handle plus the [`ProtoSummary`] those comparisons read. The owner of
/// the `FuncProto` arena allocates the ids; a `TypeCode` clone (typedefs, factory interning)
/// shares its id with the original, so the owner must treat the id as an immutable value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtoId(pub u32);

/// The facts about a prototype that `TypeCode::compareBasic`, `compare` and `compareDependency`
/// read, captured when the prototype is attached.
///
/// This is a value snapshot: [`TypeFactory::set_prototype`](super::factory::TypeFactory::set_prototype)
/// must be called again if the prototype changes in a way these fields would notice (which, as in
/// C++, never happens once a `TypeCode` is in the factory's tree).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProtoSummary {
    /// Name of the prototype model, or `None` if the prototype has no model (`hasModel`).
    pub model_name: Option<String>,
    /// `FuncProto::getComparableFlags`.
    pub comparable_flags: u32,
    /// Data-type of each input parameter, in order (`getParam(i)->getType()`); its length is
    /// `numParams`.
    pub params: Vec<TypeId>,
    /// Data-type of the return value, or `None` if there is no output (`getOutputType`).
    pub output: Option<TypeId>,
}

/// A prototype attached to a [`DatatypeKind::Code`]: the owner's handle and the comparison
/// summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtoRef {
    /// Identity of the prototype in its owner's arena.
    pub id: ProtoId,
    /// What the type system needs to know about it.
    pub summary: ProtoSummary,
}

/// Fields of `TypePointer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerData {
    /// Type being pointed to.
    pub ptrto: TypeId,
    /// If present, the address space this pointer is intended to point into.
    pub space: Option<SpaceId>,
    /// Truncated form of the pointer (if any), for pointers of the architecture's alternate size.
    pub truncate: Option<TypeId>,
    /// What size unit the pointer addresses.
    pub wordsize: u32,
}

/// Fields of `TypeArray`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrayData {
    /// Element type.
    pub arrayof: TypeId,
    /// Number of elements.
    pub arraysize: i32,
}

/// Fields of `TypeEnum`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EnumData {
    /// Map from integer value to name.
    pub namemap: BTreeMap<u64, String>,
}

/// Fields of `TypeCode`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CodeData {
    /// The prototype of the underlying function, if one has been described.
    pub proto: Option<ProtoRef>,
}

/// The answer to a sub-component query (`Datatype::Nearest`): the array component found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nearest {
    /// Distance in bytes of the sub-component to the query point.
    pub distance: i64,
    /// Offset from the query point to the start of the sub-component.
    pub offset: i64,
    /// Element size responsive to the query.
    pub el_size: i32,
}

/// Fields of `TypeSpacebase`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacebaseData {
    /// The address space being treated as a structure.
    pub space: SpaceId,
    /// Address of the function whose symbol table is indexed, or the invalid address for global.
    pub localframe: Address,
}

/// A field within a structure or union (`TypeField`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeField {
    /// Identifier of the field within its containing structure or union.
    pub ident: i32,
    /// Offset (into the containing structure or union) of the subfield.
    pub offset: i32,
    /// Name of the subfield.
    pub name: String,
    /// Data-type of the subfield.
    pub ty: TypeId,
}

impl TypeField {
    /// Construct from components (`TypeField(id,off,nm,ct)`).
    pub fn new(ident: i32, offset: i32, name: &str, ty: TypeId) -> TypeField {
        TypeField { ident, offset, name: name.to_string(), ty }
    }

    /// Compare structure of the two fields for use with the structure and union
    /// `compareDependency` (`TypeField::compareDependency`): -1, 0 or 1. Data-types are compared
    /// by identity.
    pub fn compare_dependency(&self, op2: &TypeField) -> i32 {
        if self.offset != op2.offset {
            return cmp3(self.offset, op2.offset);
        }
        if self.name != op2.name {
            return cmp3(&self.name, &op2.name);
        }
        if self.ty != op2.ty {
            return cmp3(self.ty, op2.ty); // compare the pointers directly
        }
        0
    }
}

/// A field within a structure that is not aligned or sized on byte boundaries (`TypeBitField`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeBitField {
    /// Name of the bitfield.
    pub name: String,
    /// Underlying (integer) data-type.
    pub ty: TypeId,
    /// Description of the bitfield within its structure.
    pub bits: BitRange,
    /// Identifier of the bitfield within its containing structure.
    pub ident: i32,
}

impl TypeBitField {
    /// Create the bitfield knowing only the number of bits and the position of the field within
    /// the declaration (`TypeBitField(id,numBits,isBigEndian,nm,ct)`). The bit offset and byte
    /// offset are calculated later by [`TypeFactory::assign_raw_struct_fields`].
    ///
    /// [`TypeFactory::assign_raw_struct_fields`]: super::factory::TypeFactory::assign_raw_struct_fields
    pub fn new(ident: i32, num_bits: i32, is_big_endian: bool, name: &str, ty: TypeId) -> TypeBitField {
        TypeBitField {
            name: name.to_string(),
            ty,
            bits: BitRange::new(0, (num_bits + 7) / 8, 0, num_bits, is_big_endian),
            ident,
        }
    }

    /// Compare structure of the two bit-fields for use with the structure `compareDependency`
    /// (`TypeBitField::compareDependency`): -1, 0 or 1.
    pub fn compare_dependency(&self, op2: &TypeBitField) -> i32 {
        let res = self.bits.compare(&op2.bits);
        if res != 0 {
            return res;
        }
        if self.name != op2.name {
            return cmp3(&self.name, &op2.name);
        }
        if self.ty != op2.ty {
            return cmp3(self.ty, op2.ty); // compare the pointers directly
        }
        0
    }
}

/// Fields of `TypeStruct`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct StructData {
    /// The fields, sorted by offset.
    pub fields: Vec<TypeField>,
    /// Fields that are not aligned or sized on byte boundaries, in order.
    pub bitfields: Vec<TypeBitField>,
}

/// Fields of `TypeUnion`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UnionData {
    /// The fields; all overlap at offset 0.
    pub fields: Vec<TypeField>,
}

/// Fields of `TypePartialStruct`: part of a structure or array stored separately from the whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialStructData {
    /// The `undefined` data-type to use if a formal data-type is required.
    pub stripped: TypeId,
    /// Parent structure or array of which this is a part.
    pub container: TypeId,
    /// Byte offset within the parent where this starts.
    pub offset: i32,
}

/// Fields of `TypePartialUnion`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialUnionData {
    /// The `undefined` data-type to use if a formal data-type is required.
    pub stripped: TypeId,
    /// Union data-type containing this partial data-type.
    pub container: TypeId,
    /// Offset (in bytes) into the container union.
    pub offset: i32,
}

/// Fields of `TypePartialEnum`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialEnumData {
    /// The `undefined` data-type to use if a formal data-type is required.
    pub stripped: TypeId,
    /// The enumeration data-type this is based on.
    pub parent: TypeId,
    /// Byte offset within the parent enumeration where this starts.
    pub offset: i32,
}

/// Fields of `TypePointerRel`: a pointer with a fixed offset into a specific structure or other
/// data-type. The base pointer state is `ptr`, as `TypePointerRel` extends `TypePointer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerRelData {
    /// The `TypePointer` part.
    pub ptr: PointerData,
    /// The same pointer with the container information stripped, for ephemeral relative pointers.
    pub stripped: Option<TypeId>,
    /// Parent structure or array which this is pointing into.
    pub parent: TypeId,
    /// Byte offset within the parent where this points to.
    pub offset: i32,
}

/// What a data-type is, beyond its common state. Replaces the C++ subclass hierarchy: the set of
/// subclasses is closed and constructed only by the type factory.
///
/// Every `match` over a kind in this module tree lists the variants explicitly so the compiler
/// points at each site that needs a new arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatatypeKind {
    /// `TypeBase`: an atomic type known only by name, size and metatype.
    Base,
    /// `TypeChar`: a 1-byte character, presumed UTF-8.
    Char,
    /// `TypeUnicode`: a wide character.
    Unicode,
    /// `TypeVoid`.
    Void,
    /// `TypePointer`.
    Pointer(PointerData),
    /// `TypeArray`.
    Array(ArrayData),
    /// `TypeEnum`.
    Enum(EnumData),
    /// `TypeCode`.
    Code(CodeData),
    /// `TypeSpacebase`.
    Spacebase(SpacebaseData),
    /// `TypeStruct`.
    Struct(StructData),
    /// `TypeUnion`.
    Union(UnionData),
    /// `TypePartialStruct`.
    PartialStruct(PartialStructData),
    /// `TypePartialUnion`.
    PartialUnion(PartialUnionData),
    /// `TypePartialEnum`.
    PartialEnum(PartialEnumData),
    /// `TypePointerRel`.
    PointerRel(PointerRelData),
}

/// A data-type: common state plus the kind-specific data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datatype {
    pub(super) id: u64,
    pub(super) size: i32,
    pub(super) flags: u32,
    pub(super) name: String,
    pub(super) display_name: String,
    pub(super) metatype: Metatype,
    pub(super) submeta: SubMetatype,
    pub(super) typedef_imm: Option<TypeId>,
    pub(super) alignment: i32,
    pub(super) align_size: i32,
    pub(super) kind: DatatypeKind,
}

impl Datatype {
    // ---- construction -------------------------------------------------------------------

    /// Common constructor (`Datatype::Datatype(int4 s,int4 align,type_metatype m)`): provides just
    /// the size, alignment and metatype.
    ///
    /// # Errors
    /// A negative size is a `LowlevelError("Bad data-type size")`.
    pub(super) fn raw(
        size: i32,
        align: i32,
        meta: Metatype,
        kind: DatatypeKind,
    ) -> CoreResult<Datatype> {
        if size < 0 {
            return Err(CoreError::low("Bad data-type size"));
        }
        Ok(Datatype {
            id: 0,
            size,
            flags: 0,
            name: String::new(),
            display_name: String::new(),
            metatype: meta,
            submeta: meta.base_submeta(),
            typedef_imm: None,
            alignment: align,
            align_size: size,
            kind,
        })
    }

    /// An unnamed atomic type (`TypeBase(int4 s,type_metatype m)`).
    ///
    /// # Errors
    /// A negative size.
    pub fn new_base(size: i32, meta: Metatype) -> CoreResult<Datatype> {
        Datatype::raw(size, -1, meta, DatatypeKind::Base)
    }

    /// A named atomic type (`TypeBase(s,m,n)`). The id is left at 0; the factory entry points
    /// that take a name assign `hash_name(name)`.
    ///
    /// # Errors
    /// A negative size.
    pub fn new_base_named(size: i32, meta: Metatype, name: &str) -> CoreResult<Datatype> {
        let mut dt = Datatype::new_base(size, meta)?;
        dt.name = name.to_string();
        dt.display_name = name.to_string();
        Ok(dt)
    }

    /// A 1-byte character type (`TypeChar(const string &n)`).
    pub fn new_char(name: &str) -> Datatype {
        let mut dt = Datatype::raw(1, -1, Metatype::Int, DatatypeKind::Char)
            .expect("size 1 is a valid size");
        dt.name = name.to_string();
        dt.display_name = name.to_string();
        dt.flags |= fl::CHARTYPE;
        dt.submeta = SubMetatype::IntChar;
        dt
    }

    /// A 1-byte character type whose metatype is the one a `<type char="true">` element gives
    /// (`TypeChar::decode`: `decodeBasic` reads the metatype, then
    /// `submeta = (metatype == TYPE_INT) ? SUB_INT_CHAR : SUB_UINT_CHAR`). `meta` is `Int` or `Uint`.
    pub fn new_char_of(name: &str, meta: Metatype) -> Datatype {
        let mut dt = Datatype::new_char(name);
        dt.metatype = meta;
        dt.submeta = if meta == Metatype::Int { SubMetatype::IntChar } else { SubMetatype::UintChar };
        dt
    }

    /// A wide-character type (`TypeUnicode(nm,sz,m)`): `meta` is `Int` or `Uint`.
    ///
    /// # Errors
    /// A negative size.
    pub fn new_unicode(name: &str, size: i32, meta: Metatype) -> CoreResult<Datatype> {
        let mut dt = Datatype::raw(size, -1, meta, DatatypeKind::Unicode)?;
        dt.name = name.to_string();
        dt.display_name = name.to_string();
        dt.set_unicode_flags();
        dt.submeta = if meta == Metatype::Int {
            SubMetatype::IntUnicode
        } else {
            SubMetatype::UintUnicode
        };
        Ok(dt)
    }

    /// The formal `void` type (`TypeVoid()`); a core type.
    pub fn new_void() -> Datatype {
        let mut dt = Datatype::raw(0, 1, Metatype::Void, DatatypeKind::Void)
            .expect("size 0 is a valid size");
        dt.name = "void".to_string();
        dt.display_name = "void".to_string();
        dt.flags |= fl::CORETYPE;
        dt
    }

    /// A pointer to `ptrto` (`TypePointer(s,pt,ws)`).
    ///
    /// `target` is the data-type `ptrto` identifies: the constructor inherits properties from it
    /// and derives the pointer's sub-metatype.
    ///
    /// # Errors
    /// A negative size.
    pub fn new_pointer(
        size: i32,
        ptrto: TypeId,
        target: &Datatype,
        wordsize: u32,
    ) -> CoreResult<Datatype> {
        let mut dt = Datatype::raw(
            size,
            -1,
            Metatype::Ptr,
            DatatypeKind::Pointer(PointerData { ptrto, space: None, truncate: None, wordsize }),
        )?;
        dt.flags = target.inherit_for_pointer();
        dt.calc_pointer_submeta(target);
        Ok(dt)
    }

    /// A pointer into a specific address space (`TypePointer(pt,spc)`): the size and word size
    /// come from the space.
    ///
    /// # Errors
    /// Never in practice (an address size cannot be negative); kept fallible with the other
    /// constructors.
    pub fn new_pointer_with_space(
        ptrto: TypeId,
        target: &Datatype,
        space: &AddrSpace,
    ) -> CoreResult<Datatype> {
        let mut dt = Datatype::raw(
            space.addr_size() as i32,
            -1,
            Metatype::Ptr,
            DatatypeKind::Pointer(PointerData {
                ptrto,
                space: Some(space.index()),
                truncate: None,
                wordsize: space.word_size(),
            }),
        )?;
        dt.flags = target.inherit_for_pointer();
        dt.calc_pointer_submeta(target);
        Ok(dt)
    }

    /// An array of `n` elements of data-type `ao` (`TypeArray(n,ao)`); `element` is the type `ao`
    /// identifies.
    ///
    /// An array of one element is flagged `needs_resolution`: a varnode that is an array of size
    /// 1 should generally be treated as the element data-type.
    ///
    /// # Errors
    /// A negative total size.
    pub fn new_array(n: i32, ao: TypeId, element: &Datatype) -> CoreResult<Datatype> {
        let mut dt = Datatype::raw(
            n.wrapping_mul(element.align_size),
            element.alignment,
            Metatype::Array,
            DatatypeKind::Array(ArrayData { arrayof: ao, arraysize: n }),
        )?;
        if n == 1 {
            dt.flags |= fl::NEEDS_RESOLUTION;
        }
        Ok(dt)
    }

    /// An enumeration (`TypeEnum(s,m)` / `TypeEnum(s,m,nm)`): `meta` is `EnumInt` or `EnumUint`;
    /// an empty `name` makes an unnamed type. The resulting metatype is `Int` or `Uint`, the
    /// sub-metatype stays the enumeration one.
    ///
    /// # Errors
    /// A negative size.
    pub fn new_enum(size: i32, meta: Metatype, name: &str) -> CoreResult<Datatype> {
        let mut dt = Datatype::raw(size, -1, meta, DatatypeKind::Enum(EnumData::default()))?;
        dt.name = name.to_string();
        dt.display_name = name.to_string();
        dt.flags |= fl::ENUMTYPE;
        dt.metatype = if meta == Metatype::EnumInt { Metatype::Int } else { Metatype::Uint };
        Ok(dt)
    }

    /// An incomplete, anonymous code object with no prototype (`TypeCode()`).
    pub fn new_code() -> Datatype {
        let mut dt = Datatype::raw(1, 1, Metatype::Code, DatatypeKind::Code(CodeData::default()))
            .expect("size 1 is a valid size");
        dt.flags |= fl::TYPE_INCOMPLETE;
        dt
    }

    /// A spacebase placeholder (`TypeSpacebase(id,frame,glb)`).
    pub fn new_spacebase(space: SpaceId, localframe: Address) -> Datatype {
        Datatype::raw(
            0,
            1,
            Metatype::Spacebase,
            DatatypeKind::Spacebase(SpacebaseData { space, localframe }),
        )
        .expect("size 0 is a valid size")
    }

    /// An incomplete, empty structure (`TypeStruct()`).
    pub fn new_struct() -> Datatype {
        let mut dt = Datatype::raw(0, -1, Metatype::Struct, DatatypeKind::Struct(StructData::default()))
            .expect("size 0 is a valid size");
        dt.flags |= fl::TYPE_INCOMPLETE;
        dt
    }

    /// An incomplete, empty union (`TypeUnion()`).
    pub fn new_union() -> Datatype {
        let mut dt = Datatype::raw(0, -1, Metatype::Union, DatatypeKind::Union(UnionData::default()))
            .expect("size 0 is a valid size");
        dt.flags |= fl::TYPE_INCOMPLETE | fl::NEEDS_RESOLUTION;
        dt
    }

    /// A relative pointer (`TypePointerRel(sz,pt,ws,par,off)`): a pointer of `size` bytes to
    /// `ptrto`, where the pointed-to object lives `off` bytes into the data-type `parent`.
    /// `target` is the data-type `ptrto` identifies.
    ///
    /// # Errors
    /// A negative size.
    pub fn new_pointer_rel(
        size: i32,
        ptrto: TypeId,
        target: &Datatype,
        wordsize: u32,
        parent: TypeId,
        off: i32,
    ) -> CoreResult<Datatype> {
        let mut dt = Datatype::new_pointer(size, ptrto, target, wordsize)?;
        let DatatypeKind::Pointer(ptr) = std::mem::replace(&mut dt.kind, DatatypeKind::Base) else {
            unreachable!("new_pointer builds a pointer");
        };
        dt.kind = DatatypeKind::PointerRel(PointerRelData { ptr, stripped: None, parent, offset: off });
        dt.flags |= fl::IS_PTRREL;
        dt.submeta = SubMetatype::PtrRel;
        Ok(dt)
    }

    /// Set the UTF flags implied by the size of a wide character (`TypeUnicode::setflags`).
    pub(super) fn set_unicode_flags(&mut self) {
        match self.size {
            2 => self.flags |= fl::UTF16,
            4 => self.flags |= fl::UTF32,
            1 => self.flags |= fl::CHARTYPE,
            _ => {}
        }
    }

    /// Pointers to structures may require a specific sub-metatype (`TypePointer::calcSubmeta`).
    ///
    /// `target` is the pointed-to data-type.
    pub(super) fn calc_pointer_submeta(&mut self, target: &Datatype) {
        match target.metatype {
            Metatype::Struct => {
                self.submeta = if target.needs_resolution() {
                    // Treat as a more generic pointer, allowing pointer to the component to
                    // take precedence
                    SubMetatype::Ptr
                } else {
                    SubMetatype::PtrStruct
                };
            }
            Metatype::Union => self.submeta = SubMetatype::PtrStruct,
            Metatype::Array => self.flags |= fl::POINTER_TO_ARRAY,
            _ => {}
        }
        if target.needs_resolution() && target.metatype != Metatype::Ptr {
            // Inherit needs_resolution, but only if not a pointer
            self.flags |= fl::NEEDS_RESOLUTION;
        }
    }

    // ---- common accessors ---------------------------------------------------------------

    /// The kind-specific data.
    #[inline]
    pub fn kind(&self) -> &DatatypeKind {
        &self.kind
    }
    /// The type id (`getId`), or 0 if none is assigned.
    #[inline]
    pub fn id(&self) -> u64 {
        self.id
    }
    /// The type size in bytes (`getSize`).
    #[inline]
    pub fn size(&self) -> i32 {
        self.size
    }
    /// The raw property flags (see [`type_flags`]).
    #[inline]
    pub fn flags(&self) -> u32 {
        self.flags
    }
    /// The type name (`getName`).
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// The name to use in display (`getDisplayName`).
    #[inline]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
    /// The meta-type (`getMetatype`).
    #[inline]
    pub fn metatype(&self) -> Metatype {
        self.metatype
    }
    /// The sub-metatype (`getSubMeta`).
    #[inline]
    pub fn submeta(&self) -> SubMetatype {
        self.submeta
    }
    /// The data-type immediately typedefed by this one, if it is a typedef (`getTypedef`).
    #[inline]
    pub fn typedef(&self) -> Option<TypeId> {
        self.typedef_imm
    }
    /// The expected byte alignment (`getAlignment`).
    #[inline]
    pub fn alignment(&self) -> i32 {
        self.alignment
    }
    /// Size rounded up to a multiple of the alignment (`getAlignSize`).
    #[inline]
    pub fn align_size(&self) -> i32 {
        self.align_size
    }

    /// Is this a core data-type (`isCoreType`).
    #[inline]
    pub fn is_core_type(&self) -> bool {
        self.flags & fl::CORETYPE != 0
    }
    /// Does this print as a `char` (`isCharPrint`).
    #[inline]
    pub fn is_char_print(&self) -> bool {
        self.flags & (fl::CHARTYPE | fl::UTF16 | fl::UTF32 | fl::OPAQUE_STRING) != 0
    }
    /// Is this an enumerated type (`isEnumType`).
    #[inline]
    pub fn is_enum_type(&self) -> bool {
        self.flags & fl::ENUMTYPE != 0
    }
    /// Does this print as an ASCII `char` (`isASCII`).
    #[inline]
    pub fn is_ascii(&self) -> bool {
        self.flags & fl::CHARTYPE != 0
    }
    /// Does this print as a UTF16 `wchar` (`isUTF16`).
    #[inline]
    pub fn is_utf16(&self) -> bool {
        self.flags & fl::UTF16 != 0
    }
    /// Does this print as a UTF32 `wchar` (`isUTF32`).
    #[inline]
    pub fn is_utf32(&self) -> bool {
        self.flags & fl::UTF32 != 0
    }
    /// Is this a variable length structure (`isVariableLength`).
    #[inline]
    pub fn is_variable_length(&self) -> bool {
        self.flags & fl::VARIABLE_LENGTH != 0
    }
    /// Are these the same variable length data-type (`hasSameVariableBase`).
    pub fn has_same_variable_base(&self, other: &Datatype) -> bool {
        if !self.is_variable_length() || !other.is_variable_length() {
            return false;
        }
        hash_size(self.id, self.size) == hash_size(other.id, other.size)
    }
    /// Is this an opaquely encoded string (`isOpaqueString`).
    #[inline]
    pub fn is_opaque_string(&self) -> bool {
        self.flags & fl::OPAQUE_STRING != 0
    }
    /// Is this a pointer to an array (`isPointerToArray`).
    #[inline]
    pub fn is_pointer_to_array(&self) -> bool {
        self.flags & fl::POINTER_TO_ARRAY != 0
    }
    /// Is this a relative pointer (`isPointerRel`).
    #[inline]
    pub fn is_pointer_rel(&self) -> bool {
        self.flags & fl::IS_PTRREL != 0
    }
    /// Is this a non-ephemeral relative pointer (`isFormalPointerRel`).
    #[inline]
    pub fn is_formal_pointer_rel(&self) -> bool {
        self.flags & (fl::IS_PTRREL | fl::HAS_STRIPPED) == fl::IS_PTRREL
    }
    /// Does this have a stripped form (`hasStripped`).
    #[inline]
    pub fn has_stripped(&self) -> bool {
        self.flags & fl::HAS_STRIPPED != 0
    }
    /// Is this an incompletely defined data-type (`isIncomplete`).
    #[inline]
    pub fn is_incomplete(&self) -> bool {
        self.flags & fl::TYPE_INCOMPLETE != 0
    }
    /// Is this a union or a pointer to union (`needsResolution`).
    #[inline]
    pub fn needs_resolution(&self) -> bool {
        self.flags & fl::NEEDS_RESOLUTION != 0
    }
    /// Has a warning been issued about this data-type (`hasWarning`).
    #[inline]
    pub fn has_warning(&self) -> bool {
        self.flags & fl::WARNING_ISSUED != 0
    }
    /// Does this contain/overlap bitfields (`hasBitfields`).
    #[inline]
    pub fn has_bitfields(&self) -> bool {
        self.flags & fl::HAS_BITFIELDS != 0
    }
    /// Properties pointers inherit (`inheritForPointer`).
    #[inline]
    pub fn inherit_for_pointer(&self) -> u32 {
        self.flags & (fl::CORETYPE | fl::WARNING_ISSUED)
    }
    /// Properties partial data-types inherit (`inheritForPartial`).
    #[inline]
    pub fn inherit_for_partial(&self) -> u32 {
        self.flags & fl::WARNING_ISSUED
    }
    /// The display format for constants with this data-type (`getDisplayFormat`): 0 for none,
    /// 1 hexadecimal, 2 decimal, 3 octal, 4 binary, 5 char.
    #[inline]
    pub fn display_format(&self) -> u32 {
        (self.flags & fl::FORCE_FORMAT) >> 12
    }
    /// Set a specific display format (`setDisplayFormat`); 0 clears any preexisting format.
    #[inline]
    pub fn set_display_format(&mut self, format: u32) {
        self.flags &= !fl::FORCE_FORMAT;
        self.flags |= format << 12;
    }
    /// Mark this data-type as completely defined (`markComplete`).
    #[inline]
    pub(super) fn mark_complete(&mut self) {
        self.flags &= !fl::TYPE_INCOMPLETE;
    }
    /// The type id with any variable length size adjustment removed (`getUnsizedId`).
    pub fn unsized_id(&self) -> u64 {
        if self.is_variable_length() {
            hash_size(self.id, self.size)
        } else {
            self.id
        }
    }
    /// Does this data-type consist of separate pieces (`isPieceStructured`)? Generally a struct
    /// or array is put together with separate assignments rather than one concatenation.
    #[inline]
    pub fn is_piece_structured(&self) -> bool {
        self.metatype <= Metatype::Array
    }

    /// The pointer data, if this is a pointer (a plain pointer or a relative pointer, which
    /// extends it).
    pub fn as_pointer(&self) -> Option<&PointerData> {
        match &self.kind {
            DatatypeKind::Pointer(p) => Some(p),
            DatatypeKind::PointerRel(r) => Some(&r.ptr),
            _ => None,
        }
    }
    /// The relative pointer data, if this is a relative pointer.
    pub fn as_pointer_rel(&self) -> Option<&PointerRelData> {
        match &self.kind {
            DatatypeKind::PointerRel(r) => Some(r),
            _ => None,
        }
    }
    /// The array data, if this is an array.
    pub fn as_array(&self) -> Option<&ArrayData> {
        match &self.kind {
            DatatypeKind::Array(a) => Some(a),
            _ => None,
        }
    }
    /// The enumeration data, if this is an enumeration (not a partial enumeration).
    pub fn as_enum(&self) -> Option<&EnumData> {
        match &self.kind {
            DatatypeKind::Enum(e) => Some(e),
            _ => None,
        }
    }
    /// The code data, if this is a code object.
    pub fn as_code(&self) -> Option<&CodeData> {
        match &self.kind {
            DatatypeKind::Code(c) => Some(c),
            _ => None,
        }
    }
    /// The spacebase data, if this is a spacebase.
    pub fn as_spacebase(&self) -> Option<&SpacebaseData> {
        match &self.kind {
            DatatypeKind::Spacebase(s) => Some(s),
            _ => None,
        }
    }
    /// The structure data, if this is a structure.
    pub fn as_struct(&self) -> Option<&StructData> {
        match &self.kind {
            DatatypeKind::Struct(s) => Some(s),
            _ => None,
        }
    }
    /// The union data, if this is a union.
    pub fn as_union(&self) -> Option<&UnionData> {
        match &self.kind {
            DatatypeKind::Union(u) => Some(u),
            _ => None,
        }
    }
    /// The partial structure data, if this is a partial structure.
    pub fn as_partial_struct(&self) -> Option<&PartialStructData> {
        match &self.kind {
            DatatypeKind::PartialStruct(p) => Some(p),
            _ => None,
        }
    }
    /// The partial union data, if this is a partial union.
    pub fn as_partial_union(&self) -> Option<&PartialUnionData> {
        match &self.kind {
            DatatypeKind::PartialUnion(p) => Some(p),
            _ => None,
        }
    }
    /// The partial enumeration data, if this is a partial enumeration.
    pub fn as_partial_enum(&self) -> Option<&PartialEnumData> {
        match &self.kind {
            DatatypeKind::PartialEnum(p) => Some(p),
            _ => None,
        }
    }

    /// If this is a partial data-type, the whole data-type (`getPartialBase`).
    pub fn partial_base(&self) -> Option<TypeId> {
        match &self.kind {
            DatatypeKind::PartialStruct(p) => Some(p.container),
            DatatypeKind::PartialUnion(p) => Some(p.container),
            DatatypeKind::PartialEnum(p) => Some(p.parent),
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Pointer(_)
            | DatatypeKind::PointerRel(_)
            | DatatypeKind::Array(_)
            | DatatypeKind::Enum(_)
            | DatatypeKind::Code(_)
            | DatatypeKind::Spacebase(_)
            | DatatypeKind::Struct(_)
            | DatatypeKind::Union(_) => None,
        }
    }

    // ---- marshalling --------------------------------------------------------------------

    /// Recover the basic properties (name, size, id, ...) of a data-type from the attributes of
    /// the open element (`Datatype::decodeBasic`).
    ///
    /// The metatype read may be `EnumInt`/`EnumUint`; the caller adjusts it.
    ///
    /// # Errors
    /// A missing/negative size, an unknown metatype or format string, or a decoder failure.
    pub(super) fn decode_basic(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        self.size = -1;
        self.metatype = Metatype::Void;
        self.id = 0;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                self.name = decoder.read_string()?;
            } else if attrib == ATTRIB_SIZE.id {
                self.size = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_METATYPE.id {
                self.metatype = Metatype::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_CORE.id {
                if decoder.read_bool()? {
                    self.flags |= fl::CORETYPE;
                }
            } else if attrib == ATTRIB_ID.id {
                self.id = decoder.read_unsigned_integer()?;
            } else if attrib == ATTRIB_VARLENGTH.id {
                if decoder.read_bool()? {
                    self.flags |= fl::VARIABLE_LENGTH;
                }
            } else if attrib == ATTRIB_ALIGNMENT.id {
                self.alignment = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_OPAQUESTRING.id {
                if decoder.read_bool()? {
                    self.flags |= fl::OPAQUE_STRING;
                }
            } else if attrib == ATTRIB_FORMAT.id {
                let val = encode_integer_format(&decoder.read_string()?)?;
                self.set_display_format(val);
            } else if attrib == ATTRIB_LABEL.id {
                self.display_name = decoder.read_string()?;
            } else if attrib == ATTRIB_INCOMPLETE.id && decoder.read_bool()? {
                self.flags |= fl::TYPE_INCOMPLETE;
            }
        }
        if self.size < 0 {
            return Err(CoreError::low(format!("Bad size for type {}", self.name)));
        }
        self.align_size = self.size;
        self.submeta = self.metatype.base_submeta();
        if self.id == 0 && !self.name.is_empty() {
            // If there is a type name there must be some kind of id
            self.id = hash_name(&self.name);
        }
        if self.is_variable_length() {
            // Id needs to be unique compared to another data-type with the same name
            self.id = hash_size(self.id, self.size);
        }
        if self.display_name.is_empty() {
            self.display_name = self.name.clone();
        }
        Ok(())
    }
}

/// Produce a data-type id by hashing the type name (`Datatype::hashName`). Ids produced this way
/// have the top two bits set to distinguish them from other ids.
///
/// C++ adds each `char` of the name sign-extended, so a byte at or above `0x80` subtracts; that
/// is reproduced.
pub fn hash_name(name: &str) -> u64 {
    let mut res: u64 = 123;
    for &b in name.as_bytes() {
        res = (res << 8) | (res >> 56);
        res = res.wrapping_add(b as i8 as i64 as u64);
        if res & 1 == 0 {
            res ^= 0xfeab_feab; // Some kind of feedback
        }
    }
    res | 0xC000_0000_0000_0000 // Add header bits indicating a name hash
}

/// The id of a database data type the program holds, from the data type path (category path and
/// name) that identifies it: stock Ghidra gives each data type of the manager an id of its own
/// (`PcodeDataTypeManager.getDataTypeId`), so two typedefs of one name in different categories
/// (`/DWARF/size_t`, `/stddef.h/size_t`) are two types of the decompiler, which does not merge
/// variables of different types.
pub fn hash_data_type_path(category: &str, name: &str) -> u64 {
    let path = if category.is_empty() || category == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", category.trim_end_matches('/'))
    };
    hash_name(&path)
}

/// Reversibly hash a size into an id (`Datatype::hashSize`), so that the ids of variable length
/// structures are unique per size. Applying it twice with the same size restores the id.
pub fn hash_size(id: u64, size: i32) -> u64 {
    let mut size_hash = size as i64 as u64;
    size_hash = size_hash.wrapping_mul(0x9825_1033_aecb_abaf); // Hash the size
    id ^ size_hash
}

/// Encode a `format` attribute value (`Datatype::encodeIntegerFormat`): `hex`=1, `dec`=2,
/// `oct`=3, `bin`=4, `char`=5.
///
/// # Errors
/// An unrecognised string.
pub fn encode_integer_format(val: &str) -> CoreResult<u32> {
    match val {
        "hex" => Ok(1),
        "dec" => Ok(2),
        "oct" => Ok(3),
        "bin" => Ok(4),
        "char" => Ok(5),
        _ => Err(CoreError::low(format!("Unrecognized integer format: {val}"))),
    }
}

/// Decode a display format value into its attribute string (`Datatype::decodeIntegerFormat`).
///
/// # Errors
/// A value outside 1..=5.
pub fn decode_integer_format(val: u32) -> CoreResult<&'static str> {
    match val {
        1 => Ok("hex"),
        2 => Ok("dec"),
        3 => Ok("oct"),
        4 => Ok("bin"),
        5 => Ok("char"),
        _ => Err(CoreError::low("Unrecognized integer format encoding")),
    }
}

/// Size rounded up to a multiple of `align` (`Datatype::calcAlignSize`).
pub fn calc_align_size(sz: i32, align: i32) -> i32 {
    let m = sz % align;
    if m != 0 {
        sz + (align - m)
    } else {
        sz
    }
}

#[inline]
fn cmp3<T: Ord>(a: T, b: T) -> i32 {
    match a.cmp(&b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

/// `Datatype::compareDependency`: sub-metatype, then bigger sizes first.
fn compare_dependency_base(a: &Datatype, b: &Datatype) -> i32 {
    if a.submeta != b.submeta {
        return cmp3(a.submeta, b.submeta);
    }
    if a.size != b.size {
        return b.size.wrapping_sub(a.size);
    }
    0
}

/// Compare the surface characteristics of two prototypes (`TypeCode::compareBasic`):
/// -1 or 1 if they differ on the surface, 0 if equal with no parameters, 2 if equal on the
/// surface but the parameters must be compared too.
pub(super) fn compare_proto_basic(a: Option<&ProtoRef>, b: Option<&ProtoRef>) -> i32 {
    let (pa, pb) = match (a, b) {
        (None, None) => return 0,
        (None, Some(_)) => return 1,
        (Some(_), None) => return -1,
        (Some(pa), Some(pb)) => (&pa.summary, &pb.summary),
    };
    match (&pa.model_name, &pb.model_name) {
        (None, Some(_)) => return 1,
        (Some(_), None) => return -1,
        (Some(m1), Some(m2)) if m1 != m2 => return cmp3(m1, m2),
        _ => {}
    }
    let nump = pa.params.len();
    let opnump = pb.params.len();
    if nump != opnump {
        return if opnump < nump { -1 } else { 1 };
    }
    if pa.comparable_flags != pb.comparable_flags {
        return cmp3(pa.comparable_flags, pb.comparable_flags);
    }
    2 // Carry on with comparison of parameters
}

/// Order two data-types structurally (`Datatype::compareDependency`), for storage in the
/// factory's tree: how the factory decides two types are "the same".
///
/// Like C++ it descends one level only, comparing component identities ([`TypeId`]s) rather than
/// the components themselves, so it needs no factory. The id tie-break of `DatatypeCompare` is
/// *not* included here. Returns a negative, zero or positive value; the magnitude is as in C++
/// (size differences are returned as the difference).
pub fn compare_dependency(a: &Datatype, b: &Datatype) -> i32 {
    match (&a.kind, &b.kind) {
        (DatatypeKind::Pointer(p), DatatypeKind::Pointer(q)) => {
            if a.submeta != b.submeta {
                return cmp3(a.submeta, b.submeta);
            }
            if p.ptrto != q.ptrto {
                return cmp3(p.ptrto, q.ptrto); // Compare absolute pointers
            }
            if p.wordsize != q.wordsize {
                return cmp3(p.wordsize, q.wordsize);
            }
            if p.space != q.space {
                return compare_pointer_space(p.space, q.space);
            }
            b.size.wrapping_sub(a.size)
        }
        (DatatypeKind::Array(x), DatatypeKind::Array(y)) => {
            if a.submeta != b.submeta {
                return cmp3(a.submeta, b.submeta);
            }
            if x.arrayof != y.arrayof {
                return cmp3(x.arrayof, y.arrayof); // Compare absolute pointers
            }
            b.size.wrapping_sub(a.size)
        }
        (DatatypeKind::Enum(x), DatatypeKind::Enum(y)) => {
            let res = compare_dependency_base(a, b); // Compare as basic types first
            if res != 0 {
                return res;
            }
            if x.namemap.len() != y.namemap.len() {
                return cmp3(x.namemap.len(), y.namemap.len());
            }
            for ((k1, v1), (k2, v2)) in x.namemap.iter().zip(y.namemap.iter()) {
                if k1 != k2 {
                    return cmp3(k1, k2);
                }
                if v1 != v2 {
                    return cmp3(v1, v2);
                }
            }
            0
        }
        (DatatypeKind::Code(x), DatatypeKind::Code(y)) => {
            let res = compare_dependency_base(a, b);
            if res != 0 {
                return res;
            }
            let res = compare_proto_basic(x.proto.as_ref(), y.proto.as_ref());
            if res != 2 {
                return res;
            }
            let (pa, pb) = match (&x.proto, &y.proto) {
                (Some(pa), Some(pb)) => (&pa.summary, &pb.summary),
                _ => return 0,
            };
            for (p1, p2) in pa.params.iter().zip(pb.params.iter()) {
                if p1 != p2 {
                    return cmp3(p1, p2); // Compare pointers directly
                }
            }
            match (pa.output, pb.output) {
                (None, None) => 0,
                (None, Some(_)) => 1,
                (Some(_), None) => -1,
                (Some(o1), Some(o2)) => {
                    if o1 != o2 {
                        cmp3(o1, o2)
                    } else {
                        0
                    }
                }
            }
        }
        (DatatypeKind::PointerRel(x), DatatypeKind::PointerRel(y)) => {
            if a.submeta != b.submeta {
                return cmp3(a.submeta, b.submeta);
            }
            if x.ptr.ptrto != y.ptr.ptrto {
                return cmp3(x.ptr.ptrto, y.ptr.ptrto); // Compare absolute pointers
            }
            if x.offset != y.offset {
                return cmp3(x.offset, y.offset);
            }
            if x.parent != y.parent {
                return cmp3(x.parent, y.parent);
            }
            if x.ptr.wordsize != y.ptr.wordsize {
                return cmp3(x.ptr.wordsize, y.ptr.wordsize);
            }
            b.size.wrapping_sub(a.size)
        }
        (DatatypeKind::Struct(x), DatatypeKind::Struct(y)) => {
            let res = compare_dependency_base(a, b);
            if res != 0 {
                return res;
            }
            if x.fields.len() != y.fields.len() {
                return (y.fields.len() as i32).wrapping_sub(x.fields.len() as i32);
            }
            // Test only the name and first level metatype first
            for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                let cmp = f1.compare_dependency(f2);
                if cmp != 0 {
                    return cmp;
                }
            }
            if x.bitfields.len() != y.bitfields.len() {
                return (y.bitfields.len() as i32).wrapping_sub(x.bitfields.len() as i32);
            }
            for (b1, b2) in x.bitfields.iter().zip(y.bitfields.iter()) {
                let cmp = b1.compare_dependency(b2);
                if cmp != 0 {
                    return cmp;
                }
            }
            0
        }
        (DatatypeKind::Union(x), DatatypeKind::Union(y)) => {
            let res = compare_dependency_base(a, b);
            if res != 0 {
                return res;
            }
            if x.fields.len() != y.fields.len() {
                return (y.fields.len() as i32).wrapping_sub(x.fields.len() as i32);
            }
            for (f1, f2) in x.fields.iter().zip(y.fields.iter()) {
                if f1.name != f2.name {
                    return cmp3(&f1.name, &f2.name);
                }
                if f1.ty != f2.ty {
                    return cmp3(f1.ty, f2.ty); // compare the pointers directly
                }
            }
            0
        }
        (DatatypeKind::PartialStruct(x), DatatypeKind::PartialStruct(y)) => {
            compare_partial_dependency(a, b, x.container, y.container, x.offset, y.offset)
        }
        (DatatypeKind::PartialUnion(x), DatatypeKind::PartialUnion(y)) => {
            compare_partial_dependency(a, b, x.container, y.container, x.offset, y.offset)
        }
        (DatatypeKind::PartialEnum(x), DatatypeKind::PartialEnum(y)) => {
            compare_partial_dependency(a, b, x.parent, y.parent, x.offset, y.offset)
        }
        (DatatypeKind::Spacebase(x), DatatypeKind::Spacebase(y)) => {
            let res = compare_dependency_base(a, b);
            if res != 0 {
                return res;
            }
            if x.space != y.space {
                return cmp3(x.space, y.space);
            }
            // 12.2 orders by the id of the scope, the global scope first; here the frame of the
            // function stands for it (the invalid address, which sorts first, for the global scope)
            if x.localframe != y.localframe {
                return cmp3(x.localframe, y.localframe);
            }
            0
        }
        _ => compare_dependency_base(a, b),
    }
}

/// `compareDependency` of the three partial data-types: sub-metatype, container identity, offset,
/// then bigger sizes first.
fn compare_partial_dependency(
    a: &Datatype,
    b: &Datatype,
    cont_a: TypeId,
    cont_b: TypeId,
    off_a: i32,
    off_b: i32,
) -> i32 {
    if a.submeta != b.submeta {
        return cmp3(a.submeta, b.submeta);
    }
    if cont_a != cont_b {
        return cmp3(cont_a, cont_b); // Compare absolute pointers
    }
    if off_a != off_b {
        return cmp3(off_a, off_b);
    }
    b.size.wrapping_sub(a.size)
}

/// Pointers with an address space come earlier than those without; otherwise by space index.
pub(super) fn compare_pointer_space(a: Option<SpaceId>, b: Option<SpaceId>) -> i32 {
    match (a, b) {
        (None, _) => 1,
        (_, None) => -1,
        (Some(x), Some(y)) => cmp3(x, y),
    }
}

/// `DatatypeCompare`: the structural order of [`compare_dependency`] with the type id breaking
/// ties. This is the order of the factory's tree.
pub fn tree_order(a: &Datatype, b: &Datatype) -> std::cmp::Ordering {
    let res = compare_dependency(a, b);
    if res != 0 {
        return res.cmp(&0);
    }
    a.id.cmp(&b.id)
}

/// `DatatypeNameCompare`: by name, then by id. The order of the factory's name index.
pub fn name_order(a: &Datatype, b: &Datatype) -> std::cmp::Ordering {
    a.name.cmp(&b.name).then(a.id.cmp(&b.id))
}
