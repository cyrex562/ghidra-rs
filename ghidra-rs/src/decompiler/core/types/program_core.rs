//! The core data-types of a program-driven decompiler, named the way Ghidra's Java side names them.
//!
//! In Ghidra the decompiler's type factory is `TypeFactoryGhidra`: its core types are not the
//! standalone `int4` / `xunknown8` list of `SleighArchitecture::buildCoreTypes` but the
//! `<coretypes>` document that `PcodeDataTypeManager.encodeCoreTypes` sends, built by
//! `PcodeDataTypeManager.generateCoreTypes` from the program's data organization: `int`, `uint`,
//! `long`, `char`, `undefined4`, `float`, `double`, `bool`, `code`, `void`, ... with the sizes the
//! compiler specification's `<data_organization>` gives them. Every other type the decompiler needs
//! is asked of Java by name on demand (`TypeFactoryGhidra::findById`, answered by
//! `PcodeDataTypeManager.encodeType`).
//!
//! [`ProgramDataOrganization`] holds the sizes `generateCoreTypes` and the integer/float encoders of
//! `encodeType` read; [`ProgramDataOrganization::core_types`] is the list of core types and
//! [`ProgramDataOrganization::builtin`] is what `encodeType` produces for a built-in data-type of
//! the program, by its name. [`TypeFactory::setup_program_core_types`] installs the list.

use super::factory::TypeFactory;
use super::metatype::Metatype;
use crate::decompiler::core::error::CoreResult;

/// How a built-in type of the program is realised in the decompiler's type factory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinKind {
    /// The `void` type.
    Void,
    /// The anonymous `code` type (a function body; the pointee of a function pointer).
    Code,
    /// An atomic type of a size and metatype.
    Base,
    /// A 1-byte character type (`<type ... char="true">`).
    Char,
    /// A multi-byte character type (`<type ... utf="true">`).
    Utf,
}

/// A built-in data-type of the program as the decompiler sees it: a name, a size and a metatype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltinType {
    /// The name the decompiler prints (`BuiltIn.getDecompilerDisplayName`).
    pub name: String,
    /// The size in bytes.
    pub size: i32,
    /// The metatype.
    pub meta: Metatype,
    /// The way the factory builds it.
    pub kind: BuiltinKind,
}

impl BuiltinType {
    fn base(name: &str, size: i32, meta: Metatype) -> BuiltinType {
        BuiltinType { name: name.to_string(), size, meta, kind: BuiltinKind::Base }
    }
}

/// The part of the program's `DataOrganization` that names and sizes the core types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramDataOrganization {
    /// `getCharSize`.
    pub char_size: i32,
    /// `isSignedChar`.
    pub char_signed: bool,
    /// `getWideCharSize`.
    pub wide_char_size: i32,
    /// `getShortSize`.
    pub short_size: i32,
    /// `getIntegerSize`.
    pub int_size: i32,
    /// `getLongSize`.
    pub long_size: i32,
    /// `getLongLongSize`.
    pub long_long_size: i32,
    /// `getFloatSize`.
    pub float_size: i32,
    /// `getDoubleSize`.
    pub double_size: i32,
    /// `getLongDoubleSize`.
    pub long_double_size: i32,
    /// `getPointerSize`.
    pub pointer_size: i32,
    /// The `<size_alignment_map>` of `DataOrganizationImpl.encode`: `(size, alignment)` of the
    /// primitives the data organization lists, ascending by size; empty when it lists none (the
    /// decompiler then uses its default map).
    pub size_alignment: Vec<(i32, i32)>,
}

/// `AbstractIntegerDataType.getSignedTypes`: the names of the signed integers of 1 to 8 bytes.
const SIGNED_NAMES: [&str; 8] = ["sbyte", "sword", "int3", "sdword", "int5", "int6", "int7", "sqword"];
/// `AbstractIntegerDataType.getUnsignedTypes`.
const UNSIGNED_NAMES: [&str; 8] = ["byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"];

impl ProgramDataOrganization {
    /// The names of the signed integer types of 1 to 8 bytes, then the 16 byte one
    /// (`getSignedDataTypes(dtm)`): the fixed-size names, with `longlong`, `long`, `short` and `int`
    /// taking the slot of their size from the data organization, later ones replacing earlier.
    fn integer_names(&self, signed: bool) -> [&'static str; 9] {
        let (base, extra, overrides): (&[&'static str; 8], &'static str, [(&'static str, i32); 4]) = if signed {
            (
                &SIGNED_NAMES,
                "int16",
                [
                    ("longlong", self.long_long_size),
                    ("long", self.long_size),
                    ("short", self.short_size),
                    ("int", self.int_size),
                ],
            )
        } else {
            (
                &UNSIGNED_NAMES,
                "uint16",
                [
                    ("ulonglong", self.long_long_size),
                    ("ulong", self.long_size),
                    ("ushort", self.short_size),
                    ("uint", self.int_size),
                ],
            )
        };
        let mut names = [""; 9];
        names[..8].copy_from_slice(base);
        names[8] = extra;
        for (name, size) in overrides {
            if (1..=8).contains(&size) {
                names[(size - 1) as usize] = name;
            }
        }
        names
    }

    /// The core data-types, as `PcodeDataTypeManager.generateCoreTypes` builds them, in its order.
    pub fn core_types(&self) -> Vec<BuiltinType> {
        let mut list = vec![BuiltinType { name: "void".into(), size: 1, meta: Metatype::Void, kind: BuiltinKind::Void }];
        for n in 1..=8 {
            // `Undefined1DataType` is named "undefined1"; "undefined" is `DataType.DEFAULT`
            let name = format!("undefined{n}");
            list.push(BuiltinType { name, size: n, meta: Metatype::Unknown, kind: BuiltinKind::Base });
        }
        for (signed, meta) in [(true, Metatype::Int), (false, Metatype::Uint)] {
            let names = self.integer_names(signed);
            for (i, name) in names.iter().enumerate() {
                let size = if i == 8 { 16 } else { i as i32 + 1 };
                list.push(BuiltinType::base(name, size, meta));
            }
        }
        // `getFloatDataTypes(dtm)`: float, double and long double by the data organization's
        // sizes, then the fixed-size ones for sizes not yet taken
        let mut floats: Vec<(i32, &str)> = vec![(self.float_size, "float")];
        for (size, name) in [
            (self.double_size, "double"),
            (self.long_double_size, "longdouble"),
            (2, "float2"),
            (4, "float4"),
            (8, "float8"),
            (10, "float10"),
            (16, "float16"),
        ] {
            if !floats.iter().any(|&(s, _)| s == size) {
                floats.push((size, name));
            }
        }
        floats.sort_by_key(|&(s, _)| s);
        for (size, name) in floats {
            list.push(BuiltinType::base(name, size, Metatype::Float));
        }
        list.push(BuiltinType { name: "code".into(), size: 1, meta: Metatype::Code, kind: BuiltinKind::Code });
        list.push(self.char_type("char", self.char_signed));
        let wide = self.wide_char_size;
        list.push(BuiltinType { name: "wchar_t".into(), size: wide, meta: Metatype::Int, kind: BuiltinKind::Utf });
        if wide != 2 {
            list.push(BuiltinType { name: "wchar16".into(), size: 2, meta: Metatype::Int, kind: BuiltinKind::Utf });
        }
        if wide != 4 {
            list.push(BuiltinType { name: "wchar32".into(), size: 4, meta: Metatype::Int, kind: BuiltinKind::Utf });
        }
        list.push(BuiltinType::base("bool", 1, Metatype::Bool));
        list
    }

    fn char_type(&self, name: &str, signed: bool) -> BuiltinType {
        BuiltinType {
            name: name.to_string(),
            size: self.char_size,
            meta: if signed { Metatype::Int } else { Metatype::Uint },
            kind: if self.char_size == 1 { BuiltinKind::Char } else { BuiltinKind::Utf },
        }
    }

    /// `DataType.DEFAULT` (`DefaultDataType`, displayed `undefined`): not a core type but a
    /// one-byte unknown of its own name, which `encodeType` describes as an opaque type.
    pub fn default_type(&self) -> BuiltinType {
        BuiltinType::base("undefined", 1, Metatype::Unknown)
    }

    /// What `PcodeDataTypeManager.encodeType` makes of the built-in data-type with this name, for
    /// the names whose size is fixed by the type itself or by the data organization: the integers,
    /// floats, characters, booleans and `undefined` types. `None` for any other built-in (strings,
    /// dynamic types, ...), whose size depends on the use.
    pub fn builtin(&self, name: &str) -> Option<BuiltinType> {
        if name == "undefined" {
            return Some(self.default_type());
        }
        if let Some(core) = self.core_types().into_iter().find(|t| t.name == name) {
            return Some(core);
        }
        let int_like = |signed: bool| -> Option<BuiltinType> {
            let meta = if signed { Metatype::Int } else { Metatype::Uint };
            // a name that is not in the core table: one whose slot another type took
            let sizes: [(&str, i32); 4] = if signed {
                [("longlong", self.long_long_size), ("long", self.long_size), ("short", self.short_size), ("int", self.int_size)]
            } else {
                [("ulonglong", self.long_long_size), ("ulong", self.long_size), ("ushort", self.short_size), ("uint", self.int_size)]
            };
            sizes.iter().find(|(n, _)| *n == name).map(|&(n, s)| BuiltinType::base(n, s, meta))
        };
        if let Some(t) = int_like(true).or_else(|| int_like(false)) {
            return Some(t);
        }
        let fixed = |names: &[&str], meta: Metatype| {
            names.iter().position(|n| *n == name).map(|i| BuiltinType::base(name, i as i32 + 1, meta))
        };
        if let Some(t) = fixed(&SIGNED_NAMES, Metatype::Int).or_else(|| fixed(&UNSIGNED_NAMES, Metatype::Uint)) {
            return Some(t);
        }
        match name {
            // `Int8TDataType`..`UInt64TDataType` (C99 `int8_t`..`uint64_t`): integer built-ins of a fixed size, which
            // `DemangledDataType` makes the base of its `__int8`..`__uint64` typedefs
            "int8_t" => Some(BuiltinType::base(name, 1, Metatype::Int)),
            "uint8_t" => Some(BuiltinType::base(name, 1, Metatype::Uint)),
            "int16_t" => Some(BuiltinType::base(name, 2, Metatype::Int)),
            "uint16_t" => Some(BuiltinType::base(name, 2, Metatype::Uint)),
            "int32_t" => Some(BuiltinType::base(name, 4, Metatype::Int)),
            "uint32_t" => Some(BuiltinType::base(name, 4, Metatype::Uint)),
            "int64_t" => Some(BuiltinType::base(name, 8, Metatype::Int)),
            "uint64_t" => Some(BuiltinType::base(name, 8, Metatype::Uint)),
            // `PointerSizedIntegerDataType` and `UnsignedPointerSizedIntegerDataType` (C99 `intptr_t`, `uintptr_t`), which
            // `DataTypeUtilities.getTypedefReplacement` makes of the DWARF typedefs of those names
            "intptr_t" => Some(BuiltinType::base(name, self.pointer_size, Metatype::Int)),
            "uintptr_t" => Some(BuiltinType::base(name, self.pointer_size, Metatype::Uint)),
            "int16" => Some(BuiltinType::base(name, 16, Metatype::Int)),
            "uint16" => Some(BuiltinType::base(name, 16, Metatype::Uint)),
            "float2" => Some(BuiltinType::base(name, 2, Metatype::Float)),
            "float4" => Some(BuiltinType::base(name, 4, Metatype::Float)),
            "float8" => Some(BuiltinType::base(name, 8, Metatype::Float)),
            "float10" => Some(BuiltinType::base(name, 10, Metatype::Float)),
            "float16" => Some(BuiltinType::base(name, 16, Metatype::Float)),
            "float" => Some(BuiltinType::base(name, self.float_size, Metatype::Float)),
            "double" => Some(BuiltinType::base(name, self.double_size, Metatype::Float)),
            "longdouble" => Some(BuiltinType::base(name, self.long_double_size, Metatype::Float)),
            // `UnsignedCharDataType` and `SignedCharDataType` are `CharDataType`s
            "uchar" | "unsigned char" => Some(self.char_type(name, false)),
            "schar" | "signed char" => Some(self.char_type(name, true)),
            _ => None,
        }
    }
}

/// `DataOrganization.DEFAULT_INT_SIZE`: a data organization with this `int` size does not send it.
const DEFAULT_INT_SIZE: i32 = 4;
/// `DataOrganization.DEFAULT_LONG_SIZE`.
const DEFAULT_LONG_SIZE: i32 = 4;
/// `DataOrganization.DEFAULT_CHAR_SIZE`.
const DEFAULT_CHAR_SIZE: i32 = 1;
/// `DataOrganization.DEFAULT_WIDE_CHAR_SIZE`.
const DEFAULT_WIDE_CHAR_SIZE: i32 = 2;
/// `DataOrganization.DEFAULT_POINTER_SIZE`.
const DEFAULT_POINTER_SIZE: i32 = 4;

impl TypeFactory {
    /// Install the core data-types a Ghidra program sends (`PcodeDataTypeManager.encodeCoreTypes`,
    /// received by `TypeFactory::decodeCoreTypes`) and the sizes of its data organization
    /// (`decodeDataOrganization`), then cache the common types.
    ///
    /// # Errors
    /// The alignment map is not initialised ([`TypeFactory::setup_sizes`]), or two core types clash.
    pub fn setup_program_core_types(&mut self, org: &ProgramDataOrganization) -> CoreResult<()> {
        // `DataOrganizationImpl.encode` writes a size only when it differs from the Java default
        // (`DEFAULT_INT_SIZE` ...); one it leaves out the factory defaults as `setupSizes` does, so a
        // Windows program (4-byte `int` and `long`) has a `long` of 8 bytes here, as in stock, which
        // is what makes `PrintC` write `L` and not `LL` after a large constant
        if org.int_size != DEFAULT_INT_SIZE {
            self.set_size_of_int(org.int_size);
        }
        if org.long_size != DEFAULT_LONG_SIZE {
            self.set_size_of_long(org.long_size);
        }
        if org.char_size != DEFAULT_CHAR_SIZE {
            self.set_size_of_char(org.char_size);
        }
        if org.wide_char_size != DEFAULT_WIDE_CHAR_SIZE {
            self.set_size_of_wchar(org.wide_char_size);
        }
        if org.pointer_size != DEFAULT_POINTER_SIZE {
            self.set_size_of_pointer(org.pointer_size);
        }
        for t in org.core_types() {
            self.set_core_type(&t.name, t.size, t.meta, matches!(t.kind, BuiltinKind::Char | BuiltinKind::Utf))?;
        }
        self.cache_core_types();
        Ok(())
    }

    /// The factory's data-type for a built-in of the program (`TypeFactoryGhidra::findById` of a
    /// built-in the core list does not hold, answered by `encodeType`): an existing one of the name,
    /// else a new one built from `t`.
    ///
    /// # Errors
    /// The type clashes with one of the same name and a different definition.
    pub fn get_program_builtin(&mut self, t: &BuiltinType) -> CoreResult<super::datatype::TypeId> {
        if let Some(found) = self.find_by_name(&t.name) {
            return Ok(found);
        }
        match t.kind {
            BuiltinKind::Void => self.get_type_void(),
            BuiltinKind::Code => self.get_type_code_named(&t.name),
            BuiltinKind::Char => self.get_type_char_of(&t.name, t.meta),
            BuiltinKind::Utf => self.get_type_unicode(&t.name, t.size, t.meta),
            BuiltinKind::Base => self.get_base_named(t.size, t.meta, &t.name),
        }
    }
}

/// A field of a [`TypeDesc::Struct`] or [`TypeDesc::Union`] (`<field>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDesc {
    /// The field's name.
    pub name: String,
    /// The offset in bytes from the start of the composite.
    pub offset: i32,
    /// The field's data-type.
    pub ty: TypeDesc,
}

/// A data-type of the program as `PcodeDataTypeManager.encodeType` describes it to the
/// decompiler: the `<type>`, `<typeref>` and `<def>` elements, as a value. A program describes its
/// data-types this way (see `DecompilerProgram::mapped_symbols`) and
/// [`TypeFactory::get_program_type`] builds the decompiler's data-type from the description, as
/// `TypeFactoryGhidra::findById` builds one from what Ghidra answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeDesc {
    /// `<void>`.
    Void,
    /// An atomic type: an integer, float, boolean, character, or an opaque (`unknown`) type of a
    /// size.
    Base(BuiltinType),
    /// `<type metatype="ptr">`: `target` is what it points to.
    Pointer {
        /// The size in bytes.
        size: i32,
        /// The pointed-to type.
        target: Box<TypeDesc>,
    },
    /// `<type metatype="array">`.
    Array {
        /// The number of elements.
        count: i32,
        /// The element type.
        element: Box<TypeDesc>,
    },
    /// `<type metatype="struct">` with its fields.
    Struct {
        /// The structure's name.
        name: String,
        /// The category path that identifies the structure when the program holds others of its name in other
        /// categories (their database ids differ, so the decompiler tells them apart); `None` identifies it by name.
        category: Option<String>,
        /// The size in bytes.
        size: i32,
        /// The alignment in bytes.
        align: i32,
        /// The fields in offset order.
        fields: Vec<FieldDesc>,
    },
    /// `<type metatype="union">` with its fields.
    Union {
        /// The union's name.
        name: String,
        /// The category path that identifies the union when the program holds others of its name elsewhere; `None`
        /// identifies it by name.
        category: Option<String>,
        /// The size in bytes.
        size: i32,
        /// The alignment in bytes.
        align: i32,
        /// The fields.
        fields: Vec<FieldDesc>,
    },
    /// `<type metatype="enum_int|enum_uint">` with its named values.
    Enum {
        /// The enumeration's name.
        name: String,
        /// The size in bytes.
        size: i32,
        /// Is it `enum_int` rather than `enum_uint`?
        signed: bool,
        /// The values, by name.
        values: Vec<(String, u64)>,
    },
    /// `<def>`: a typedef of `target`.
    Typedef {
        /// The typedef's name.
        name: String,
        /// The path of the category the typedef is filed under (`/` for the root): with the name it
        /// is the typedef's identity, as the id of a database data type is in stock Ghidra, so
        /// `/DWARF/size_t` and `/stddef.h/size_t` are two types of the decompiler.
        category: String,
        /// The type it names.
        target: Box<TypeDesc>,
    },
    /// `<type metatype="code">`: a function definition, which the decompiler holds as code.
    Code {
        /// The definition's name; `None` for an anonymous function pointee.
        name: Option<String>,
    },
    /// A structure or union named but not described (`encodeCompositePlaceholder`, or a
    /// `<typeref>` to one the program does not describe further).
    Incomplete {
        /// The name.
        name: String,
        /// The category path that identifies the composite (see [`TypeDesc::Struct`]); `None` identifies it by name.
        category: Option<String>,
        /// A union rather than a structure?
        is_union: bool,
    },
}

impl TypeFactory {
    /// The structure or union of the name, created empty and incomplete if there is none yet (the
    /// by-name lookup of `TypeFactoryGhidra::findById`: `getTypeStruct` alone would refuse a name
    /// that is already complete).
    fn get_program_composite(&mut self, name: &str, category: Option<&str>, is_union: bool) -> CoreResult<super::datatype::TypeId> {
        if let Some(category) = category {
            // a name the program's store holds in several categories: the type is told by its path, as a database
            // data type is by its own id
            let id = super::datatype::hash_data_type_path(category, name);
            let wanted = if is_union { Metatype::Union } else { Metatype::Struct };
            if let Some(found) = self.find_by_id(name, id, 0).filter(|&t| self.get(t).metatype() == wanted && self.get(t).typedef().is_none()) {
                return Ok(found);
            }
            return if is_union { self.get_type_union_with_id(name, id) } else { self.get_type_struct_with_id(name, id) };
        }
        if let Some(id) = self.find_by_name(name) {
            return Ok(id);
        }
        if is_union {
            self.get_type_union(name)
        } else {
            self.get_type_struct(name)
        }
    }


    /// The data-type of a program's description of one (`decodeType` of what `encodeType` wrote):
    /// each composite, enumeration and typedef is created once by name, and a composite that is
    /// still incomplete when its description arrives is completed.
    ///
    /// `ws` is the word size of the pointers (`ATTRIB_WORDSIZE`).
    ///
    /// # Errors
    /// The description clashes with a data-type of the same name, or a size does not fit.
    pub fn get_program_type(&mut self, desc: &TypeDesc, ws: u32) -> CoreResult<super::datatype::TypeId> {
        use super::datatype::{hash_name, Datatype, TypeField};
        Ok(match desc {
            TypeDesc::Void => self.get_type_void()?,
            TypeDesc::Base(t) => self.get_program_builtin(t)?,
            TypeDesc::Pointer { size, target } => {
                let pointee = self.get_program_type(target, ws)?;
                self.get_type_pointer(*size, pointee, ws)?
            }
            TypeDesc::Array { count, element } => {
                let el = self.get_program_type(element, ws)?;
                self.get_type_array(*count, el)?
            }
            // a function definition the decompiler already holds under that name (with the prototype a signature
            // gave it) is that type: `TypeFactoryGhidra::findById` has nothing further to decode
            TypeDesc::Code { name: Some(n) } => match self.find_by_id_local(n, hash_name(n)) {
                Some(existing) if self.get(existing).metatype() == Metatype::Code => existing,
                _ => self.get_type_code_named(n)?,
            },
            TypeDesc::Code { name: None } => self.get_type_code()?,
            TypeDesc::Incomplete { name, category, is_union } => self.get_program_composite(name, category.as_deref(), *is_union)?,
            TypeDesc::Typedef { name, category, target } => {
                let t = self.get_program_type(target, ws)?;
                self.get_typedef(t, name, super::datatype::hash_data_type_path(category, name), 0)?
            }
            TypeDesc::Enum { name, size, signed, values } => match self.find_by_name(name) {
                Some(id) => id,
                None => {
                    let meta = if *signed { Metatype::EnumInt } else { Metatype::EnumUint };
                    let mut tmp = Datatype::new_enum(*size, meta, name)?;
                    tmp.id = hash_name(name);
                    let id = self.find_add(tmp)?;
                    // `TypeEnum::decode`: the value is masked to the size of the enumeration, the first
                    // name of a value keeps it, and a later name of the same value only raises the
                    // warning that is printed in the header of a function using the type
                    let mask = crate::decompiler::core::address::calc_mask(*size);
                    let mut nmap = std::collections::BTreeMap::new();
                    let mut warning = String::new();
                    for (n, v) in values {
                        let v = *v & mask;
                        if nmap.contains_key(&v) {
                            if warning.is_empty() {
                                warning = format!("Enum \"{name}\": Some values do not have unique names");
                            }
                        } else {
                            nmap.insert(v, n.clone());
                        }
                    }
                    self.set_enum_values(id, nmap)?;
                    if !warning.is_empty() {
                        self.insert_warning(id, warning)?;
                    }
                    id
                }
            },
            TypeDesc::Struct { name, category, size, align, fields } | TypeDesc::Union { name, category, size, align, fields } => {
                let is_union = matches!(desc, TypeDesc::Union { .. });
                let id = self.get_program_composite(name, category.as_deref(), is_union)?;
                if self.get(id).is_incomplete() {
                    let mut fd: Vec<TypeField> = Vec::with_capacity(fields.len());
                    let mut end = 0;
                    for f in fields {
                        let ty = self.get_program_type(&f.ty, ws)?;
                        let fsize = self.get(ty).size();
                        if fsize <= 0 || self.get(ty).metatype() == Metatype::Void {
                            continue;
                        }
                        // a structure's fields are in order and do not overlap, and a field that
                        // does not fit is dropped, as a decoder drops it
                        if !is_union && (f.offset < end || f.offset + fsize > *size) {
                            continue;
                        }
                        if is_union && fsize > *size {
                            continue;
                        }
                        end = f.offset + fsize;
                        fd.push(TypeField::new(f.offset, f.offset, &f.name, ty));
                    }
                    let size = (*size).max(1);
                    let align = (*align).max(1);
                    if is_union {
                        self.set_fields_union(fd, id, size, align, 0)?;
                    } else {
                        self.set_fields_struct(fd, Vec::new(), id, size, align, 0)?;
                    }
                    // `decodeStruct`/`decodeUnion`: a typedef made while the composite was an incomplete
                    // stub (a member points back to the typedef) takes the completed fields and size
                    self.resolve_incomplete_typedefs()?;
                }
                id
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::types::TypeEnvironment;

    fn linux_x86_64() -> ProgramDataOrganization {
        ProgramDataOrganization {
            char_size: 1,
            char_signed: true,
            wide_char_size: 4,
            short_size: 2,
            int_size: 4,
            long_size: 8,
            long_long_size: 8,
            float_size: 4,
            double_size: 8,
            long_double_size: 16,
            pointer_size: 8,
            size_alignment: Vec::new(),
        }
    }

    fn windows_x86_64() -> ProgramDataOrganization {
        ProgramDataOrganization { wide_char_size: 2, long_size: 4, long_double_size: 8, ..linux_x86_64() }
    }

    fn names(org: &ProgramDataOrganization) -> Vec<String> {
        org.core_types().into_iter().map(|t| t.name).collect()
    }

    #[test]
    fn the_core_names_follow_the_data_organization() {
        let linux = names(&linux_x86_64());
        for n in [
            "void", "undefined1", "undefined4", "undefined8", "sbyte", "short", "int3", "int", "long", "int16", "byte", "ushort",
            "uint", "ulong", "uint16", "float2", "float", "double", "float10", "longdouble", "code", "char", "wchar_t",
            "wchar16", "bool",
        ] {
            assert!(linux.iter().any(|x| x == n), "{n} is a core type on Linux x86-64: {linux:?}");
        }
        // `long` took the slot of `longlong` (8 bytes), and no 4-byte `sdword`
        assert!(!linux.iter().any(|x| x == "longlong" || x == "sdword" || x == "sqword" || x == "wchar32"));
        let win = names(&windows_x86_64());
        // on Windows `long` is 4 bytes and `int` replaces it; `longlong` holds the 8-byte slot
        assert!(win.iter().any(|x| x == "longlong") && win.iter().any(|x| x == "ulonglong"));
        assert!(!win.iter().any(|x| x == "long" || x == "sdword" || x == "wchar16" || x == "longdouble"));
        assert!(win.iter().any(|x| x == "wchar32"));
        assert!(win.iter().any(|x| x == "double"));
    }

    #[test]
    fn a_builtin_that_is_not_core_is_sized_by_the_organization() {
        let win = windows_x86_64();
        let long = win.builtin("long").unwrap();
        assert_eq!((long.size, long.meta), (4, Metatype::Int));
        let ulong = win.builtin("ulong").unwrap();
        assert_eq!((ulong.size, ulong.meta), (4, Metatype::Uint));
        assert_eq!(win.builtin("sdword").unwrap().size, 4);
        assert_eq!(linux_x86_64().builtin("long").unwrap().size, 8);
        assert!(linux_x86_64().builtin("nonsense").is_none());
        let uchar = linux_x86_64().builtin("uchar").unwrap();
        assert_eq!((uchar.size, uchar.meta, uchar.kind), (1, Metatype::Uint, BuiltinKind::Char));
    }

    /// `UnsignedCharDataType` is sent as `<type name="uchar" metatype="uint" size="1" char="true">`, which
    /// `TypeChar::decode` makes a `TYPE_UINT` character (`SUB_UINT_CHAR`), so a pointer to it passed where
    /// a `char *` is expected needs the visible cast stock prints (`(char *)param_2` for a `value_type *`
    /// that is a typedef of `uchar`). `getTypeChar(name)` alone would make it `TYPE_INT` and hide the cast.
    #[test]
    fn an_unsigned_char_builtin_is_a_uint_character_and_a_pointer_to_it_needs_a_cast_to_char_pointer() {
        use crate::decompiler::core::types::cast::{CastLanguage, CastStrategy};
        let mut f = program_factory();
        let org = linux_x86_64();
        let uchar = f.get_program_builtin(&org.builtin("uchar").unwrap()).unwrap();
        let chr = f.find_by_name("char").unwrap();
        assert_eq!(f.get(uchar).metatype(), Metatype::Uint);
        assert_eq!(f.get(chr).metatype(), Metatype::Int);
        let pu = f.get_type_pointer(8, uchar, 1).unwrap();
        let pc = f.get_type_pointer(8, chr, 1).unwrap();
        let cast = CastStrategy::new(CastLanguage::C, &f);
        assert_eq!(cast.cast_standard(&f, pc, pu, false, false), Some(pc));
        // a program whose `char` is unsigned has a `TYPE_UINT` core `char`
        let mut g = TypeFactory::new(TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        });
        g.setup_sizes();
        g.setup_program_core_types(&ProgramDataOrganization { char_signed: false, ..linux_x86_64() }).unwrap();
        let uchr = g.find_by_name("char").unwrap();
        assert_eq!(g.get(uchr).metatype(), Metatype::Uint);
    }

    #[test]
    fn the_c99_fixed_size_integers_are_built_ins_of_their_size() {
        let org = linux_x86_64();
        for (name, size, meta) in [
            ("int8_t", 1, Metatype::Int),
            ("uint8_t", 1, Metatype::Uint),
            ("int16_t", 2, Metatype::Int),
            ("uint16_t", 2, Metatype::Uint),
            ("int32_t", 4, Metatype::Int),
            ("uint32_t", 4, Metatype::Uint),
            ("int64_t", 8, Metatype::Int),
            ("uint64_t", 8, Metatype::Uint),
        ] {
            let t = org.builtin(name).unwrap_or_else(|| panic!("{name} is a built-in"));
            assert_eq!((t.name.as_str(), t.size, t.meta), (name, size, meta));
        }
    }

    fn program_factory() -> TypeFactory {
        let env = TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        };
        let mut f = TypeFactory::new(env);
        f.setup_sizes();
        f.setup_program_core_types(&linux_x86_64()).unwrap();
        f
    }

    fn base(name: &str, size: i32, meta: Metatype) -> TypeDesc {
        TypeDesc::Base(BuiltinType { name: name.into(), size, meta, kind: BuiltinKind::Base })
    }

    #[test]
    fn composites_of_one_name_in_two_categories_are_two_types() {
        let mut f = program_factory();
        let made = |category: Option<&str>| TypeDesc::Struct {
            name: "CS".into(),
            category: category.map(str::to_string),
            size: 4,
            align: 4,
            fields: vec![FieldDesc { name: "x".into(), offset: 0, ty: base("int", 4, Metatype::Int) }],
        };
        let pdb = f.get_program_type(&made(Some("/a.pdb")), 1).unwrap();
        let header = f.get_program_type(&made(Some("/winnt.h")), 1).unwrap();
        assert_ne!(pdb, header);
        // the same category is the same type; a name held in one category is told by its name, which finds the
        // first type of the name (`findById` of the bare name)
        assert_eq!(f.get_program_type(&made(Some("/a.pdb")), 1).unwrap(), pdb);
        assert_eq!(f.get_program_type(&made(None), 1).unwrap(), pdb);
    }

    #[test]
    fn a_described_structure_is_built_with_its_fields_and_a_self_pointer_is_a_placeholder() {
        let mut f = program_factory();
        let node = |name: &str| TypeDesc::Struct {
            name: name.into(),
            category: None,
            size: 16,
            align: 8,
            fields: vec![
                FieldDesc { name: "value".into(), offset: 0, ty: base("int", 4, Metatype::Int) },
                FieldDesc {
                    name: "next".into(),
                    offset: 8,
                    ty: TypeDesc::Pointer {
                        size: 8,
                        target: Box::new(TypeDesc::Incomplete { name: name.into(), category: None, is_union: false }),
                    },
                },
            ],
        };
        let id = f.get_program_type(&node("node"), 1).unwrap();
        let t = f.get(id);
        assert_eq!((t.name(), t.size(), t.metatype()), ("node", 16, Metatype::Struct));
        assert!(!t.is_incomplete());
        let fields = &t.as_struct().unwrap().fields;
        assert_eq!(fields.len(), 2);
        assert_eq!(f.get(fields[0].ty).name(), "int");
        let ptr = f.get(fields[1].ty);
        assert_eq!(ptr.metatype(), Metatype::Ptr);
        // the pointer's target is the structure itself
        assert_eq!(ptr.as_pointer().unwrap().ptrto, id);
        // describing it again finds it
        assert_eq!(f.get_program_type(&node("node"), 1).unwrap(), id);
    }

    /// A size the data organization has at Java's default is not sent to the decompiler (`encode` writes
    /// only the others), which then defaults it as `setupSizes` does: a Windows program's `long` (4 bytes
    /// as its `int`) is 8 bytes to the factory, which is why `PrintC` ends a large constant in `L`.
    #[test]
    fn sizes_at_the_java_default_are_left_to_the_factory() {
        let env = || TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        };
        let mut win = TypeFactory::new(env());
        win.setup_sizes();
        win.setup_program_core_types(&windows_x86_64()).unwrap();
        assert_eq!((win.size_of_int(), win.size_of_long()), (4, 8));
        assert_eq!(win.size_of_pointer(), 8);
        let mut linux = TypeFactory::new(env());
        linux.setup_sizes();
        linux.setup_program_core_types(&linux_x86_64()).unwrap();
        assert_eq!((linux.size_of_int(), linux.size_of_long()), (4, 8));
        // a 32-bit organization with 4-byte pointers and `long` sends none of them, and the factory
        // takes the address size of the default data space
        let mut x86 = TypeFactory::new(TypeEnvironment { default_data_addr_size: 4, stack_pointer_size: Some(4), ..env() });
        x86.setup_sizes();
        let org = ProgramDataOrganization { pointer_size: 4, long_size: 4, wide_char_size: 2, ..linux_x86_64() };
        x86.setup_program_core_types(&org).unwrap();
        assert_eq!((x86.size_of_int(), x86.size_of_pointer()), (4, 4));
    }

    #[test]
    fn described_enums_typedefs_arrays_and_code_are_built() {
        let mut f = program_factory();
        let color = TypeDesc::Enum {
            name: "color".into(),
            size: 4,
            signed: false,
            values: vec![("RED".into(), 0), ("GREEN".into(), 1)],
        };
        let e = f.get_program_type(&color, 1).unwrap();
        assert_eq!(f.get(e).name(), "color");
        assert_eq!(f.get(e).size(), 4);
        let td = TypeDesc::Typedef { name: "color_t".into(), category: "/".into(), target: Box::new(color) };
        let t = f.get_program_type(&td, 1).unwrap();
        assert_eq!(f.get(t).name(), "color_t");
        let arr = TypeDesc::Array { count: 5, element: Box::new(TypeDesc::Base(linux_x86_64().builtin("char").unwrap())) };
        let a = f.get_program_type(&arr, 1).unwrap();
        assert_eq!((f.get(a).metatype(), f.get(a).size()), (Metatype::Array, 5));
        let code = f.get_program_type(&TypeDesc::Code { name: Some("handler".into()) }, 1).unwrap();
        assert_eq!(f.get(code).metatype(), Metatype::Code);
        // a placeholder is completed when the description arrives
        let ph = f.get_program_type(&TypeDesc::Incomplete { name: "pt".into(), category: None, is_union: false }, 1).unwrap();
        assert!(f.get(ph).is_incomplete());
        let full = TypeDesc::Struct {
            name: "pt".into(),
            category: None,
            size: 8,
            align: 4,
            fields: vec![
                FieldDesc { name: "x".into(), offset: 0, ty: base("int", 4, Metatype::Int) },
                FieldDesc { name: "y".into(), offset: 4, ty: base("int", 4, Metatype::Int) },
            ],
        };
        assert_eq!(f.get_program_type(&full, 1).unwrap(), ph);
        assert!(!f.get(ph).is_incomplete());
        assert_eq!(f.get(ph).as_struct().unwrap().fields.len(), 2);
    }

    #[test]
    fn typedefs_of_one_name_in_two_categories_are_two_types() {
        // `/DWARF/size_t` and `/stddef.h/size_t`, both typedefs of `ulong`, are two data types of the
        // program, each with an id of its own; the decompiler merges no variable of one into the other
        let mut f = program_factory();
        let ulong = TypeDesc::Base(linux_x86_64().builtin("ulong").unwrap());
        let typedef = |category: &str| TypeDesc::Typedef { name: "size_t".into(), category: category.into(), target: Box::new(ulong.clone()) };
        let dwarf = f.get_program_type(&typedef("/DWARF"), 1).unwrap();
        let header = f.get_program_type(&typedef("/stddef.h"), 1).unwrap();
        assert_ne!(dwarf, header);
        assert_eq!((f.get(dwarf).name(), f.get(header).name()), ("size_t", "size_t"));
        assert_ne!(f.get(dwarf).id(), f.get(header).id());
        // the same category and name is one type, however often it is described
        assert_eq!(f.get_program_type(&typedef("/stddef.h"), 1).unwrap(), header);
        assert_eq!(f.get_program_type(&typedef("/DWARF"), 1).unwrap(), dwarf);
        // the root category is `/`, or the empty path
        let root = f.get_program_type(&typedef("/"), 1).unwrap();
        assert_eq!(f.get_program_type(&typedef(""), 1).unwrap(), root);
        assert_ne!(root, dwarf);
    }

    #[test]
    fn an_enum_with_two_names_for_a_value_keeps_the_first_and_warns() {
        // `TypeEnum::decode`: the first name of a value wins and the type carries the warning
        // that the header of a function using it prints
        let mut f = program_factory();
        let flags = TypeDesc::Enum {
            name: "SectionFlags".into(),
            size: 4,
            signed: false,
            values: vec![("A".into(), 1), ("B".into(), 2), ("A_ALIAS".into(), 1)],
        };
        let e = f.get_program_type(&flags, 1).unwrap();
        assert_eq!(f.find_warning(e), "Enum \"SectionFlags\": Some values do not have unique names");
        let map = &f.get(e).as_enum().unwrap().namemap;
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        assert_eq!(map.len(), 2);
        let unique = TypeDesc::Enum { name: "Plain".into(), size: 4, signed: false, values: vec![("X".into(), 0)] };
        let p = f.get_program_type(&unique, 1).unwrap();
        assert_eq!(f.find_warning(p), "");
    }

    #[test]
    fn a_factory_set_up_from_the_program_names_its_types_like_ghidra() {
        let env = TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        };
        let mut f = TypeFactory::new(env);
        f.setup_sizes();
        f.setup_program_core_types(&linux_x86_64()).unwrap();
        let int = f.get_base(4, Metatype::Int).unwrap();
        assert_eq!(f.get(int).name(), "int");
        let uint = f.get_base(4, Metatype::Uint).unwrap();
        assert_eq!(f.get(uint).name(), "uint");
        let unk = f.get_base(8, Metatype::Unknown).unwrap();
        assert_eq!(f.get(unk).name(), "undefined8");
        let one = f.get_base(1, Metatype::Unknown).unwrap();
        assert_eq!(f.get(one).name(), "undefined1");
        // `DataType.DEFAULT` is a type of its own, not the core `undefined1`
        let default = f.get_program_builtin(&linux_x86_64().default_type()).unwrap();
        assert_eq!(f.get(default).name(), "undefined");
        assert_ne!(default, one);
        assert_eq!(f.get_base(1, Metatype::Unknown).unwrap(), one);
        let long = f.get_base(8, Metatype::Int).unwrap();
        assert_eq!(f.get(long).name(), "long");
        let float = f.get_base(4, Metatype::Float).unwrap();
        assert_eq!(f.get(float).name(), "float");
        let boolean = f.get_base(1, Metatype::Bool).unwrap();
        assert_eq!(f.get(boolean).name(), "bool");
        let code = f.get_type_code().unwrap();
        assert_eq!(f.get(code).name(), "code");
        assert_eq!(f.size_of_long(), 8);
        assert_eq!(f.size_of_pointer(), 8);
        assert_eq!(f.find_by_name("char").map(|c| f.get(c).size()), Some(1));
    }
}
