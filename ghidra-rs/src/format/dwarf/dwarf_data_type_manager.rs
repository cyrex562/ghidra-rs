//! Port of `ghidra.app.util.bin.format.dwarf.DWARFDataTypeManager`: the mappings between DWARF
//! DIEs and data types, and the base data types DWARF names (`int`, `long unsigned int`, ...) map
//! to.
//!
//! # Rust shape
//!
//! A [`DWARFType`] stands for the Ghidra `DataType` a DIE converts to: the type as a
//! [`SignatureDataType`] -- the value a function's signature holds for a parameter or return type
//! -- and its length in bytes. The program's data type manager does not hold composite types, so
//! this manager keeps no `DataType` objects of its own: it caches the [`DWARFType`] of each DIE
//! by offset, and the base types by name.
//!
//! Java's `DWARFDataTypeManager` borrows the program's data organization for the sizes of
//! `int`, `long`, `float`, ...: here they are read once, when the program's DWARF data is set up,
//! into [`DataSizes`].
//!
//! # Not ported
//!
//! * `importAllDataTypes` and the committing of types to the program's data type manager
//!   (`doGetDataType`'s `resolve`, the source info and category bookkeeping): there is no data
//!   type manager here to commit to.
//! * `getUnspecifiedArrayType` (a structure) and `getOffsetType`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_data_type_realizer::DataTypeRealizer;
use crate::format::dwarf::dwarf_encoding::DWARFEncoding;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_source_info::DWARFSourceInfo;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::function_definition_value::{NamedTypeDefinition, NamedTypeKind, SignatureDataType};
use crate::program::model::data::named_type_conflict::{is_provisional, plain_category, PendingTypes, ResolveDecision};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const BASETYPE_MANGLE_PREFIX: &str = "__MANGLE__";

/// The data type a DWARF DIE converts to. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DWARFType {
    /// The type, as a function signature holds it.
    pub data_type: SignatureDataType,
    /// The type's length in bytes (`DataType.getLength()`): 0 for `void`.
    pub length: i32,
}

impl DWARFType {
    /// A type of the given length.
    pub fn new(data_type: SignatureDataType, length: i32) -> Self {
        DWARFType { data_type, length }
    }

    /// The built-in type of that name and length.
    pub fn built_in(name: &str, length: i32) -> Self {
        DWARFType::new(SignatureDataType::BuiltIn(name.to_string()), length)
    }

    /// `void`.
    pub fn void() -> Self {
        DWARFType::built_in("void", 0)
    }

    /// `DWARFUtil.isVoid(DataType)`.
    pub fn is_void(&self) -> bool {
        self.data_type.is_void()
    }

    /// `DWARFUtil.isZeroByteDataType(DataType)`: `void`, or a type with no bytes (a zero length
    /// type, or an array of them).
    pub fn is_zero_byte(&self) -> bool {
        self.is_void() || self.length <= 0
    }

    /// `DWARFUtil.isEmptyArray(DataType)`.
    pub fn is_empty_array(&self) -> bool {
        matches!(self.data_type, SignatureDataType::Array { count: 0, .. })
    }

    /// Whether this is a function definition (what a subroutine type is), which a variable of is
    /// a pointer to.
    pub fn is_function_definition(&self) -> bool {
        matches!(&self.data_type, SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, .. })
    }

    /// `DataType.getDisplayName()`.
    pub fn display_name(&self) -> String {
        self.data_type.display_name()
    }

    /// [`SignatureDataType::path_name`] of the type.
    pub fn path_name(&self) -> String {
        self.data_type.path_name()
    }
}

/// The sizes the program's data organization gives the C types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSizes {
    /// `getPointerSize()`.
    pub pointer: i32,
    /// `getCharSize()`.
    pub char_size: i32,
    /// `getWideCharSize()`.
    pub wide_char: i32,
    /// `getShortSize()`.
    pub short: i32,
    /// `getIntegerSize()`.
    pub int: i32,
    /// `getLongSize()`.
    pub long: i32,
    /// `getLongLongSize()`.
    pub long_long: i32,
    /// `getFloatSize()`.
    pub float: i32,
    /// `getDoubleSize()`.
    pub double: i32,
    /// `getLongDoubleSize()`.
    pub long_double: i32,
    /// `isSignedChar()`.
    pub signed_char: bool,
}

impl DataSizes {
    /// The sizes of a data organization.
    pub fn of(organization: &DataOrganizationImpl) -> Self {
        DataSizes {
            pointer: organization.get_pointer_size(),
            char_size: organization.get_char_size(),
            wide_char: organization.get_wide_char_size(),
            short: organization.get_short_size(),
            int: organization.get_integer_size(),
            long: organization.get_long_size(),
            long_long: organization.get_long_long_size(),
            float: organization.get_float_size(),
            double: organization.get_double_size(),
            long_double: organization.get_long_double_size(),
            signed_char: organization.is_signed_char(),
        }
    }

    /// The sizes used when a program has no compiler spec: those of a 32 bit ILP32 target, or
    /// LP64 for 8 byte pointers.
    pub fn defaults(pointer_size: i32) -> Self {
        DataSizes {
            pointer: pointer_size,
            char_size: 1,
            wide_char: 2,
            short: 2,
            int: 4,
            long: if pointer_size == 8 { 8 } else { 4 },
            long_long: 8,
            float: 4,
            double: 8,
            long_double: 8,
            signed_char: true,
        }
    }
}

/// The base type table entry: the type, and whether it is a signed (`Some(true)`) or unsigned
/// integer, `None` for the types that are not `AbstractIntegerDataType`s.
#[derive(Debug, Clone)]
struct BaseType {
    data_type: DWARFType,
    signed: Option<bool>,
}

#[derive(Debug, Default)]
struct State {
    offset_to_type: HashMap<u64, DWARFType>,
    base_data_types: HashMap<String, BaseType>,
    /// What each named type this manager made stands for, by category path and name (see
    /// [`record_named_type`](DWARFDataTypeManager::record_named_type)).
    named_types: NamedTypeStore,
    /// The source file and line the DIE of each named type, by category path and name, was declared at
    /// (`dtpToSourceInfo`); only good ones (`isGoodDWARFSourceInfo`) are kept.
    source_info: HashMap<(String, String), DWARFSourceInfo>,
}

/// Manages mappings between DWARF DIEs and data types. See the module docs.
pub struct DWARFDataTypeManager {
    sizes: DataSizes,
    organization: Arc<DataOrganizationImpl>,
    big_endian: bool,
    state: Mutex<State>,
}

/// `\D+(8|16|32|64|128)\D*`: the bit size embedded in a fixed-size type name such as `int64_t`.
fn explicit_size_from_type_name(name: Option<&str>) -> Option<i32> {
    let name = name?;
    let chars: Vec<char> = name.chars().collect();
    // \D+ : one or more non-digits first
    let first_digit = chars.iter().position(|c| c.is_ascii_digit())?;
    if first_digit == 0 {
        return None;
    }
    let digits_end = chars[first_digit..]
        .iter()
        .position(|c| !c.is_ascii_digit())
        .map_or(chars.len(), |i| first_digit + i);
    // \D* : the rest must be free of digits
    if chars[digits_end..].iter().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let size: String = chars[first_digit..digits_end].iter().collect();
    match size.as_str() {
        "8" | "16" | "32" | "64" | "128" => size.parse().ok(),
        _ => None,
    }
}

impl DWARFDataTypeManager {
    /// `DWARFDataTypeManager(DWARFProgram, DataTypeManager)`: a manager over a program whose
    /// compiler spec has the given data organization (if it has one).
    pub fn new(organization: Option<&DataOrganizationImpl>, pointer_size: i32, big_endian: bool) -> Self {
        let sizes = organization.map_or_else(|| DataSizes::defaults(pointer_size), DataSizes::of);
        let organization = Arc::new(organization.cloned().unwrap_or_else(|| {
            let mut organization = DataOrganizationImpl::get_default_organization(None);
            organization.set_pointer_size(sizes.pointer);
            organization.set_long_size(sizes.long);
            organization
        }));
        let manager = DWARFDataTypeManager { sizes, organization, big_endian, state: Mutex::new(State::default()) };
        manager.init_base_data_types();
        manager
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The data organization the C type sizes came from (a 32 or 64 bit default when the program has
    /// no compiler spec).
    pub fn organization(&self) -> &Arc<DataOrganizationImpl> {
        &self.organization
    }

    /// A [`DataTypeRealizer`] over the named types recorded so far, to build the `DataType` objects
    /// of this manager's types.
    pub fn realizer(&self) -> DataTypeRealizer {
        DataTypeRealizer::new(self.named_types(), Arc::clone(&self.organization))
    }

    /// The sizes of the C types in this program.
    pub fn sizes(&self) -> &DataSizes {
        &self.sizes
    }

    /// Whether the program is big endian.
    pub fn is_big_endian(&self) -> bool {
        self.big_endian
    }

    fn init_base_data_types(&self) {
        let s = self.sizes;
        let mut state = self.lock();
        let mut put = |names: &[&str], builtin: &str, length: i32, signed: Option<bool>| {
            for name in names {
                state.base_data_types.insert(
                    name.to_string(),
                    BaseType { data_type: DWARFType::built_in(builtin, length), signed },
                );
            }
        };
        put(&["void"], "void", 0, None);
        put(&["undefined1"], "undefined1", 1, None);
        put(&["char", "signed char"], "char", s.char_size, Some(s.signed_char));
        put(&["unsigned char"], "uchar", s.char_size, Some(false));
        put(&["short", "short int", "signed short int"], "short", s.short, Some(true));
        put(&["unsigned short int", "short unsigned int"], "ushort", s.short, Some(false));
        put(&["int", "signed int"], "int", s.int, Some(true));
        put(&["unsigned int"], "uint", s.int, Some(false));
        put(&["long", "long int", "signed long int"], "long", s.long, Some(true));
        put(&["unsigned long int", "long unsigned int"], "ulong", s.long, Some(false));
        put(&["long long", "long long int", "signed long long int"], "longlong", s.long_long, Some(true));
        put(&["unsigned long long int", "long long unsigned int"], "ulonglong", s.long_long, Some(false));
        put(&["double"], "double", s.double, None);
        put(&["long double"], "longdouble", s.long_double, None);
        put(&["float"], "float", s.float, None);
        put(&["bool"], "bool", 1, Some(false));
        put(&["wchar_t"], "wchar_t", s.wide_char, None);
        let nullptr = BaseType {
            data_type: DWARFType::new(
                SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("void".into()))), length: s.pointer },
                s.pointer,
            ),
            signed: None,
        };
        state.base_data_types.insert("nullptr".to_string(), nullptr.clone());
        state.base_data_types.insert("decltype(nullptr)".to_string(), nullptr);
    }

    /// `getVoidType()`.
    pub fn get_void_type(&self) -> DWARFType {
        DWARFType::void()
    }

    /// `getPtrTo(DataType)` / `getPtrTo(DataType, int)`: a pointer to the type, of the given
    /// length (`-1` or the program's pointer size for the default).
    pub fn get_ptr_to(&self, target: &DWARFType, ptr_size: i32) -> DWARFType {
        let length = if ptr_size <= 0 { self.sizes.pointer } else { ptr_size };
        DWARFType::new(SignatureDataType::Pointer { target: Some(Box::new(target.data_type.clone())), length }, length)
    }

    /// `getBaseType(String)`: the base type with the name, `None` if there is none.
    pub fn get_base_type_by_name(&self, name: &str) -> Option<DWARFType> {
        self.lock().base_data_types.get(name).map(|b| b.data_type.clone())
    }

    fn is_encoding_compatible(requested_dwarf_encoding: i32, signed: Option<bool>) -> bool {
        match requested_dwarf_encoding {
            e if e == DWARFEncoding::Signed.value() as i32 => signed.is_none_or(|s| s),
            e if e == DWARFEncoding::Unsigned.value() as i32 => signed.is_none_or(|s| !s),
            _ => true,
        }
    }

    fn signed_integer(&self, size: i32, fixed_size: bool) -> DWARFType {
        if size < 1 {
            return DWARFType::new(SignatureDataType::Default, 0);
        }
        if size == 16 {
            return DWARFType::built_in("int16", 16);
        }
        if size > 8 {
            return DWARFType::new(
                SignatureDataType::Array { element: Box::new(SignatureDataType::BuiltIn("sbyte".into())), count: size },
                size,
            );
        }
        if !fixed_size {
            let s = &self.sizes;
            for (n, name) in [(s.int, "int"), (s.short, "short"), (s.long, "long"), (s.long_long, "longlong")] {
                if size == n {
                    return DWARFType::built_in(name, size);
                }
            }
        }
        DWARFType::built_in(["sbyte", "sword", "int3", "sdword", "int5", "int6", "int7", "sqword"][size as usize - 1], size)
    }

    fn unsigned_integer(&self, size: i32, fixed_size: bool) -> DWARFType {
        if size < 1 {
            return DWARFType::new(SignatureDataType::Default, 0);
        }
        if size == 16 {
            return DWARFType::built_in("uint16", 16);
        }
        if size > 8 {
            return DWARFType::built_in(&format!("undefined{size}"), size);
        }
        if !fixed_size {
            let s = &self.sizes;
            for (n, name) in [(s.int, "uint"), (s.short, "ushort"), (s.long, "ulong"), (s.long_long, "ulonglong")] {
                if size == n {
                    return DWARFType::built_in(name, size);
                }
            }
        }
        DWARFType::built_in(["byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"][size as usize - 1], size)
    }

    fn float_type(&self, raw_format_byte_size: i32, fixed_size: bool) -> DWARFType {
        if raw_format_byte_size < 1 {
            return DWARFType::new(SignatureDataType::Default, 0);
        }
        if !fixed_size {
            let s = &self.sizes;
            for (n, name) in [(s.float, "float"), (s.double, "double"), (s.long_double, "longdouble")] {
                if raw_format_byte_size == n {
                    return DWARFType::built_in(name, n);
                }
            }
        }
        // `getFloatTypes().get(size)`: the fixed-size float types (`Float2DataType` .. `Float16DataType`,
        // named `float2`, `float4`, `float8`, `float10`, `float16`), else `Undefined.getUndefinedDataType`.
        // These are not `float` and `double`: a typedef of `f64` (fixed size) is a typedef of `float8`, a
        // type of its own to the decompiler, so a `double` argument is cast to it.
        match raw_format_byte_size {
            n @ (2 | 4 | 8 | 10 | 16) => DWARFType::built_in(&format!("float{n}"), n),
            n => DWARFType::built_in(&format!("undefined{n}"), n),
        }
    }

    /// `getOffsetType(int)`: the untyped type of that size, which an offset is held in.
    pub fn get_offset_type(&self, size: i32) -> Option<DWARFType> {
        self.untyped_of_size(size)
    }

    fn untyped_of_size(&self, size: i32) -> Option<DWARFType> {
        match size {
            0 => Some(DWARFType::void()),
            1 => Some(DWARFType::built_in("byte", 1)),
            2 => Some(DWARFType::built_in("word", 2)),
            4 => Some(DWARFType::built_in("dword", 4)),
            8 => Some(DWARFType::built_in("qword", 8)),
            _ => None,
        }
    }

    /// `getBaseType(String name, int dwarfSize, int dwarfEncoding, boolean isBigEndian, boolean
    /// isExplictSize)`: the data type that corresponds to the DWARF named base type.
    ///
    /// If there is no matching named type, a generic type of matching size is returned for the
    /// integer, floating point, boolean and character encodings, failing that a generic storage
    /// type of matching size (`word`, `dword`, ...), and failing that an array of `undefined`
    /// bytes. A type that is not a direct named match is wrapped in a typedef carrying the DWARF
    /// type's name; the result is cached, so the same DWARF named base type is the same type.
    pub fn get_base_type(
        &self,
        name: Option<&str>,
        dwarf_size: i32,
        dwarf_encoding: i32,
        _is_big_endian: bool,
        is_explicit_size: bool,
        special_case_sized_base_types: bool,
    ) -> DWARFType {
        let mangled_name = name.map(|n| format!("{n}{}", Self::mangle_data_type_info(dwarf_size, dwarf_encoding)));
        if let Some(name) = name {
            let state = self.lock();
            if let Some(found) = state.base_data_types.get(name) {
                if found.data_type.length == dwarf_size && Self::is_encoding_compatible(dwarf_encoding, found.signed) {
                    return found.data_type.clone();
                }
            }
            if let Some(found) = state.base_data_types.get(mangled_name.as_deref().unwrap_or_default()) {
                return found.data_type.clone();
            }
        }

        // names with a bitsize in them give compiler independent (fixed size) types
        let fixed_size = is_explicit_size
            || (special_case_sized_base_types
                && explicit_size_from_type_name(name).is_some_and(|bits| bits / 8 == dwarf_size));
        let encoding = u32::try_from(dwarf_encoding).ok().and_then(|e| DWARFEncoding::find(e).ok());
        let mut data_type = match encoding {
            Some(DWARFEncoding::Address) => Some(DWARFType::void()),
            Some(DWARFEncoding::Boolean) => (dwarf_size == 1).then(|| DWARFType::built_in("bool", 1)),
            Some(DWARFEncoding::Float) => Some(self.float_type(dwarf_size, fixed_size)),
            Some(DWARFEncoding::Signed) => Some(self.signed_integer(dwarf_size, fixed_size)),
            Some(DWARFEncoding::Unsigned) => Some(self.unsigned_integer(dwarf_size, fixed_size)),
            Some(DWARFEncoding::SignedChar) => Some(DWARFType::built_in("char", self.sizes.char_size)),
            Some(DWARFEncoding::UnsignedChar) => Some(DWARFType::built_in("uchar", self.sizes.char_size)),
            Some(DWARFEncoding::Utf) => [
                DWARFType::built_in("char", self.sizes.char_size),
                DWARFType::built_in("wchar16", 2),
                DWARFType::built_in("wchar32", 4),
            ]
            .into_iter()
            .find(|t| t.length == dwarf_size),
            _ => None,
        };
        if data_type.is_none() {
            data_type = self.untyped_of_size(dwarf_size);
        }
        let mut data_type = data_type.unwrap_or_else(|| {
            DWARFType::new(
                SignatureDataType::Array { element: Box::new(SignatureDataType::Default), count: dwarf_size },
                dwarf_size,
            )
        });

        if let Some(name) = name {
            let signed = match encoding {
                Some(DWARFEncoding::Signed) | Some(DWARFEncoding::SignedChar) => Some(true),
                Some(DWARFEncoding::Unsigned) | Some(DWARFEncoding::UnsignedChar) => Some(false),
                _ => None,
            };
            // `DataTypeUtilities.getTypedefReplacement`: a typedef that a built-in of the same name
            // replaces is that built-in, not a typedef of its own: a type that differs from it
            // (`uint`, for a `uintptr_t` member) when the two are compared
            if let Some(built_in) = self.builtin_typedef_replacement(name, &data_type, signed) {
                self.lock()
                    .base_data_types
                    .insert(mangled_name.unwrap_or_default(), BaseType { data_type: built_in.clone(), signed });
                return built_in;
            }
            // a typedef named for the DWARF type, under the name the data type manager gives it
            let resolved_name = self.resolve_named_type(
                "/DWARF",
                name,
                NamedTypeDefinition::Typedef { target: data_type.data_type.clone(), length: data_type.length },
            );
            data_type = DWARFType::new(
                SignatureDataType::Named {
                    kind: NamedTypeKind::Typedef,
                    category: "/DWARF".to_string(),
                    name: resolved_name,
                },
                data_type.length,
            );
            self.lock().base_data_types.insert(
                mangled_name.unwrap_or_default(),
                BaseType { data_type: data_type.clone(), signed },
            );
        }
        data_type
    }

    /// `DataTypeUtilities.getTypedefReplacement(typedef, true)` of the typedef `name` of `target`, for
    /// the typedefs a built-in of the same name replaces (`int32_t`, `uintptr_t`, ...): the built-in
    /// when it has the typedef's length and, being an integer, the signedness of the DWARF type.
    fn builtin_typedef_replacement(&self, name: &str, target: &DWARFType, signed: Option<bool>) -> Option<DWARFType> {
        let (length, replacement_signed) = match name {
            "int8_t" => (1, true),
            "uint8_t" => (1, false),
            "int16_t" => (2, true),
            "uint16_t" => (2, false),
            "int32_t" => (4, true),
            "uint32_t" => (4, false),
            "int64_t" => (8, true),
            "uint64_t" => (8, false),
            "intptr_t" => (self.sizes.pointer, true),
            "uintptr_t" => (self.sizes.pointer, false),
            _ => return None,
        };
        (target.length == length && signed == Some(replacement_signed)).then(|| DWARFType::built_in(name, length))
    }

    /// Creates a string with the data type's size and type info so that the data type can be
    /// stored in the same map as the regular named base types without conflicting.
    fn mangle_data_type_info(dwarf_length: i32, dwarf_encoding: i32) -> String {
        format!("{BASETYPE_MANGLE_PREFIX}_{dwarf_length}_{dwarf_encoding}")
    }

    /// Records what the named type `name` of category path `category` is: the data type manager
    /// Java commits the types to holds each type's body, where a [`SignatureDataType`] only names
    /// it. The first definition recorded for a category and name stays.
    pub fn record_named_type(&self, category: &str, name: &str, definition: NamedTypeDefinition) {
        self.lock().named_types.insert_if_absent(category, name, definition);
    }

    /// The type the typedef `name` of category path `category` stands for, when the store holds it.
    pub fn typedef_target(&self, category: &str, name: &str) -> Option<SignatureDataType> {
        match self.lock().named_types.get(category, name) {
            Some(NamedTypeDefinition::Typedef { target, .. }) => Some(target.clone()),
            _ => None,
        }
    }

    /// The length of the structure or union `name` of category path `category` the store holds,
    /// when it holds one with a body: what `DataTypeManagerDB.resolve` gives a size-0 declaration of
    /// it (`DW_AT_declaration`, which the DWARF handler resolves to the defined type of the name).
    pub fn defined_composite_length(&self, category: &str, name: &str) -> Option<i32> {
        match self.lock().named_types.get(category, name) {
            Some(NamedTypeDefinition::Structure(body)) | Some(NamedTypeDefinition::Union(body)) if body.length > 0 => Some(body.length),
            _ => None,
        }
    }

    /// The body of the structure `name` of category path `category` the store holds, when it holds one.
    pub fn defined_structure_body(&self, category: &str, name: &str) -> Option<crate::program::model::data::function_definition_value::CompositeValue> {
        match self.lock().named_types.get(category, name) {
            Some(NamedTypeDefinition::Structure(body)) => Some(body.clone()),
            _ => None,
        }
    }

    /// `DataTypeManagerDB.resolve(dataType, DWARFDataTypeConflictHandler.INSTANCE)`: files the
    /// named type of category path `category` and `name`, and answers the name it is filed
    /// under: an equivalent type already there is reused, and a type that conflicts with one of
    /// the name is renamed `<name>.conflict`, `<name>.conflict1`, ... (see
    /// [`NamedTypeStore::resolve`]).
    pub fn resolve_named_type(&self, category: &str, name: &str, definition: NamedTypeDefinition) -> String {
        self.lock().named_types.resolve(category, name, definition)
    }

    /// Every named type recorded, for the program's data type store.
    pub fn named_types(&self) -> NamedTypeStore {
        self.lock().named_types.clone()
    }

    /// Whether the structure or union `name` of category path `category` is held with no size and no
    /// components (`isNotYetDefined`): a declaration, whose definition a later import may bring.
    pub fn is_not_yet_defined(&self, category: &str, name: &str) -> bool {
        match self.lock().named_types.get(category, name) {
            Some(NamedTypeDefinition::Structure(body)) | Some(NamedTypeDefinition::Union(body)) => {
                body.length == 0 && body.components.is_empty()
            }
            _ => false,
        }
    }

    /// `DataTypeManagerDB.resolve(dataType, DWARFDataTypeConflictHandler.INSTANCE)` of the types a
    /// [`DWARFDataTypeImporter`](crate::format::dwarf::dwarf_data_type_importer::DWARFDataTypeImporter)
    /// made for one root DIE, followed by `DataTypeGraphComparator.compare` that records what each DIE
    /// converted to: answers `root` with the names the data type manager gave its types.
    ///
    /// `pending` holds the structures, unions, typedefs and function definitions of the session,
    /// each named by a provisional category path, and `entries` the type of each DIE of the session
    /// with the source info of the DIE. The graph of types `root` names is resolved from the root, each
    /// type before the types its definition names: a type is filed under its own name, under the
    /// name of an equivalent type already there or one the DWARF conflict handler chooses to use or
    /// replace, or under a `.conflict` name. The types a used type would have named are not filed:
    /// Java discards them as well.
    pub fn commit_import_session(&self, pending: PendingTypes, entries: Vec<(u64, DWARFType, Option<DWARFSourceInfo>)>, root: DWARFType) -> DWARFType {
        let mut state = self.lock();
        let mut resolver = SessionResolver { pending: &pending, resolved: HashMap::new(), created: Vec::new() };
        resolver.visit(&mut state.named_types, &root.data_type);
        // the types filed so far name provisional types: now they have their final names
        for key in std::mem::take(&mut resolver.created) {
            let Some(definition) = pending.get(&key) else { continue };
            let Some(final_name) = resolver.resolved.get(&key).cloned() else { continue };
            let mut definition = definition.clone();
            resolver.remap_definition(&mut definition, &final_name);
            state.named_types.insert(plain_category(&key.0), &final_name, definition);
        }
        let finish = |named_types: &NamedTypeStore, data_type: &DWARFType| -> Option<DWARFType> {
            let mut data_type = resolver.remap_type(data_type)?;
            if let (SignatureDataType::Named { category, name, .. }, 0) = (&data_type.data_type, data_type.length) {
                // a declaration has the size of the definition it was resolved to
                if let Some(NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body)) = named_types.get(category, name) {
                    data_type.length = body.length;
                }
            }
            Some(data_type)
        };
        let mut entries = entries;
        entries.sort_by_key(|(offset, _, _)| *offset);
        // `DataTypeGraphComparator.compare(pre, post, ...)`: the types of the positions the root's graph and the
        // resolved graph share, which can differ from the type a DIE converted to
        let paired = Lockstep::pair(&pending, &resolver, &state.named_types, &entries, &root.data_type);
        for (offset, data_type, dsi) in entries {
            let data_type = match paired.get(&offset) {
                Some(post) => finish(&state.named_types, &DWARFType::new(post.clone(), data_type.length)),
                None => finish(&state.named_types, &data_type),
            };
            let Some(data_type) = data_type else { continue };
            if let (Some(dsi), SignatureDataType::Named { category, name, .. }) = (dsi, &data_type.data_type) {
                if Self::is_good_dwarf_source_info(&dsi) {
                    state.source_info.entry((category.clone(), name.clone())).or_insert(dsi);
                }
            }
            state.offset_to_type.insert(offset, data_type);
        }
        finish(&state.named_types, &root).unwrap_or(root)
    }

    /// `importAllDataTypes(TaskMonitor)`: converts every type DIE of the program, in the order of
    /// the DIE container, so every type is in the store (and named, `.conflict` suffixes included,
    /// by the order of the DWARF) before the functions are imported.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled.
    pub fn import_all_data_types(&self, prog: &DWARFProgram, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let container = prog.get_die_container();
        monitor.initialize(container.get_total_aggregate_count() as i64);
        monitor.set_message("DWARF Import Types");
        for diea in container.all_aggregates() {
            monitor.increment_progress(1);
            monitor.check_cancelled()?;
            if diea.get_tag().is_some_and(|tag| tag.is_type()) {
                self.get_data_type(prog, Some(&diea), None);
            }
        }
        Ok(())
    }

    /// `addDataType(long, DataType, DWARFSourceInfo)` without source info: records the type a DIE
    /// converted to.
    pub fn add_data_type(&self, offset: u64, data_type: DWARFType) {
        self.add_data_type_with_source_info(offset, data_type, None);
    }

    /// `addDataType(long, DataType, DWARFSourceInfo)`: records the type a DIE converted to, and the
    /// source file and line of its DIE (`saveDWARFSourceInfo`): the first good one recorded for a
    /// named type stays.
    pub fn add_data_type_with_source_info(&self, offset: u64, data_type: DWARFType, dsi: Option<DWARFSourceInfo>) {
        let mut state = self.lock();
        if let (Some(dsi), SignatureDataType::Named { category, name, .. }) = (dsi, &data_type.data_type) {
            if Self::is_good_dwarf_source_info(&dsi) {
                state.source_info.entry((category.clone(), name.clone())).or_insert(dsi);
            }
        }
        state.offset_to_type.insert(offset, data_type);
    }

    /// `isGoodDWARFSourceInfo`: a file name that is not empty and not the compiler's `<built-in>`.
    fn is_good_dwarf_source_info(dsi: &DWARFSourceInfo) -> bool {
        !dsi.filename.is_empty() && !dsi.filename.contains("built-in")
    }

    /// `getSourceInfo(DataType)`: the source file and line the named type of this category path and
    /// name was declared at, when it was recorded with that.
    pub fn get_source_info(&self, category: &str, name: &str) -> Option<DWARFSourceInfo> {
        self.lock().source_info.get(&(category.to_string(), name.to_string())).cloned()
    }

    /// `DWARFImporter.moveTypesIntoSourceFolders`: moves each named type that was declared in a
    /// source file (and is filed under `/DWARF/_UNCATEGORIZED_`) into the category of that file,
    /// `/DWARF/<file>/...` with the rest of its category path kept, so same-named types of different
    /// headers are different types. A type whose new place already holds a type of its name stays
    /// where it is (`DuplicateNameException`). The members of a structure or union that are
    /// anonymous types filed under it and have no source info of their own follow it.
    ///
    /// Java moves the `DataType` objects, so every signature that names one follows it; here the
    /// signatures name types by category path and name, so the moved paths are rewritten in the
    /// store, in the types recorded for each DIE and in the definitions of the types. This is called
    /// once, after the types are imported and before anything takes a signature from them.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled.
    pub fn move_types_into_source_folders(&self, uncategorized_root: &CategoryPath, root: &CategoryPath, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let mut state = self.lock();
        // Java sorts the imported types by category path; the order within one is not significant
        let mut imported: Vec<(String, String)> = state.source_info.keys().cloned().collect();
        imported.sort();
        monitor.initialize(imported.len() as i64);
        monitor.set_message("DWARF Move Types");
        let mut moves: HashMap<(String, String), String> = HashMap::new();
        let mut taken: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
        for (category, name) in &imported {
            monitor.check_cancelled()?;
            monitor.increment_progress(1);
            let Some(definition) = state.named_types.get(category, name) else { continue };
            let Some(filename) = state.source_info.get(&(category.clone(), name.clone())).map(|dsi| dsi.filename.clone()) else { continue };
            let Ok(original) = CategoryPath::parse(category) else { continue };
            let new_root = root.extend(&[filename.as_str()]);
            let Some(new_category) = Self::rehome_category_path_subtree(uncategorized_root, &new_root, &original) else { continue };
            let new_path = new_category.get_path();
            if !Self::claim(&state.named_types, &mut taken, &new_path, name) {
                continue;
            }
            moves.insert((category.clone(), name.clone()), new_path.clone());
            // `fixupAnonStructMembers`
            if let NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body) = definition {
                let from = original.extend(&[name.as_str()]).get_path();
                let to = new_category.extend(&[name.as_str()]).get_path();
                for component in &body.components {
                    let Some((member_category, member_name)) = Self::named_base(&component.data_type) else { continue };
                    if member_category != from || state.source_info.contains_key(&(member_category.to_string(), member_name.to_string())) {
                        continue;
                    }
                    if !state.named_types.contains(member_category, member_name) {
                        continue;
                    }
                    let key = (member_category.to_string(), member_name.to_string());
                    if moves.contains_key(&key) || !Self::claim(&state.named_types, &mut taken, &to, member_name) {
                        continue;
                    }
                    moves.insert(key, to.clone());
                }
            }
        }
        if moves.is_empty() {
            return Ok(());
        }
        // file every type under its new path, and have every signature that names a moved type name it there
        let old = std::mem::take(&mut state.named_types);
        for (category, name, definition) in old.iter() {
            let mut definition = definition.clone();
            Self::remap_definition(&mut definition, &moves);
            let category = moves.get(&(category.to_string(), name.to_string())).map_or(category, String::as_str);
            state.named_types.insert(category, name, definition);
        }
        for ty in state.offset_to_type.values_mut() {
            Self::remap_signature(&mut ty.data_type, &moves);
        }
        for base in state.base_data_types.values_mut() {
            Self::remap_signature(&mut base.data_type.data_type, &moves);
        }
        monitor.set_message("DWARF Move Types - Done");
        Ok(())
    }

    /// Whether a type can be filed under `category` and `name`: nothing is filed there, and no other
    /// moved type has taken the place.
    fn claim(store: &NamedTypeStore, taken: &mut std::collections::HashSet<(String, String)>, category: &str, name: &str) -> bool {
        if store.contains(category, name) {
            return false;
        }
        taken.insert((category.to_string(), name.to_string()))
    }

    /// The category and name of the named type under any pointers and arrays
    /// (`DataTypeUtils.getNamedBaseDataType`).
    fn named_base(data_type: &SignatureDataType) -> Option<(&str, &str)> {
        match data_type {
            SignatureDataType::Named { category, name, .. } => Some((category, name)),
            SignatureDataType::Pointer { target: Some(target), .. } => Self::named_base(target),
            SignatureDataType::Array { element, .. } => Self::named_base(element),
            _ => None,
        }
    }

    /// `rehomeCategoryPathSubTree`: `cp` under `new_root` in place of `orig_root`, or `None` when it is not
    /// under `orig_root`.
    fn rehome_category_path_subtree(orig_root: &CategoryPath, new_root: &CategoryPath, cp: &CategoryPath) -> Option<CategoryPath> {
        if orig_root == cp {
            return Some(new_root.clone());
        }
        let orig_parts = orig_root.as_list();
        let cp_parts = cp.as_list();
        if cp_parts.len() < orig_parts.len() || orig_parts[..] != cp_parts[..orig_parts.len()] {
            return None;
        }
        let rest: Vec<&str> = cp_parts[orig_parts.len()..].iter().map(String::as_str).collect();
        Some(new_root.extend(&rest))
    }

    fn remap_signature(data_type: &mut SignatureDataType, moves: &HashMap<(String, String), String>) {
        match data_type {
            SignatureDataType::Named { category, name, .. } => {
                if let Some(new_category) = moves.get(&(category.clone(), name.clone())) {
                    *category = new_category.clone();
                }
            }
            SignatureDataType::Pointer { target: Some(target), .. } => Self::remap_signature(target, moves),
            SignatureDataType::Array { element, .. } => Self::remap_signature(element, moves),
            _ => {}
        }
    }

    fn remap_definition(definition: &mut NamedTypeDefinition, moves: &HashMap<(String, String), String>) {
        match definition {
            NamedTypeDefinition::Typedef { target, .. } => Self::remap_signature(target, moves),
            NamedTypeDefinition::FunctionDefinition(value) => {
                if let Some(new_category) = moves.get(&(value.category.clone(), value.name.clone())) {
                    value.category = new_category.clone();
                }
                Self::remap_signature(&mut value.return_type, moves);
                for parameter in &mut value.parameters {
                    Self::remap_signature(&mut parameter.data_type, moves);
                }
            }
            NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body) => {
                for component in &mut body.components {
                    Self::remap_signature(&mut component.data_type, moves);
                }
            }
            NamedTypeDefinition::Enum { .. } => {}
        }
    }

    /// `getDataType(long, DataType)`: the type a DIE offset was recorded to convert to.
    pub fn get_cached_data_type(&self, offset: u64) -> Option<DWARFType> {
        self.lock().offset_to_type.get(&offset).cloned()
    }

    /// `getDataType(DIEAggregate, DataType)`: the type the aggregate converts to, or `default`
    /// if the aggregate is `None` or cannot be converted.
    pub fn get_data_type(
        &self,
        prog: &DWARFProgram,
        diea: Option<&DIEAggregate<'_>>,
        default: Option<DWARFType>,
    ) -> Option<DWARFType> {
        let Some(diea) = diea else { return default };
        if let Some(cached) = self.get_cached_data_type(diea.get_offset()) {
            return Some(cached);
        }
        crate::format::dwarf::dwarf_data_type_importer::DWARFDataTypeImporter::new(prog, self)
            .import_data_type(diea)
            .or(default)
    }

    /// `getDataTypeForVariable(DIEAggregate)`: the type of a variable declared with the
    /// aggregate's type: `void` when there is none, and a pointer to a function definition for a
    /// function definition.
    pub fn get_data_type_for_variable(&self, prog: &DWARFProgram, diea: Option<&DIEAggregate<'_>>) -> DWARFType {
        let data_type = self.get_data_type(prog, diea, Some(self.get_void_type())).unwrap_or_else(DWARFType::void);
        if data_type.is_function_definition() {
            self.get_ptr_to(&data_type, -1)
        } else {
            data_type
        }
    }
}

/// `DataTypeGraphComparator`: the graph of the types an import session made (the `pre` graph, with
/// provisional names) walked in lockstep with the graph the data type manager resolved it to (`post`),
/// pairing the types that occupy equivalent positions. The `DWARFDataTypeManager.doGetDataType` observer
/// caches the DIE offsets of each `pre` type against the `post` type of its position, so a plain `char *`
/// member of a structure the manager already holds, whose member there is a typedef `pointer` of
/// `char *`, converts to that typedef from then on.
struct Lockstep<'a> {
    pending: &'a PendingTypes,
    store: &'a NamedTypeStore,
    /// The entries of the session by the type they converted to: a type found in the `pre` graph is the
    /// type of these DIEs.
    offsets_of: HashMap<&'a SignatureDataType, Vec<u64>>,
    /// `visitedTypes`: the provisional types compared (a loop can only go through a named type).
    visited: std::collections::HashSet<(String, String)>,
    /// What each DIE offset of a type found in both graphs converted to, the last position found winning.
    paired: HashMap<u64, SignatureDataType>,
}

impl<'a> Lockstep<'a> {
    /// The `post` type of every DIE offset found in the graph of `root`.
    fn pair(
        pending: &'a PendingTypes,
        resolver: &SessionResolver<'_>,
        store: &'a NamedTypeStore,
        entries: &'a [(u64, DWARFType, Option<DWARFSourceInfo>)],
        root: &SignatureDataType,
    ) -> HashMap<u64, SignatureDataType> {
        let mut offsets_of: HashMap<&SignatureDataType, Vec<u64>> = HashMap::new();
        for (offset, data_type, _) in entries {
            offsets_of.entry(&data_type.data_type).or_default().push(*offset);
        }
        let mut lockstep = Lockstep { pending, store, offsets_of, visited: Default::default(), paired: HashMap::new() };
        if let Some(post) = resolver.remap_signature(root) {
            lockstep.compare(root, &post);
        }
        lockstep.paired
    }

    /// `observe`: the DIEs that converted to `pre` convert to `post`.
    fn observe(&mut self, pre: &SignatureDataType, post: &SignatureDataType) {
        if let Some(offsets) = self.offsets_of.get(pre) {
            for offset in offsets {
                self.paired.insert(*offset, post.clone());
            }
        }
    }

    fn compare(&mut self, pre: &SignatureDataType, post: &SignatureDataType) {
        match (pre, post) {
            (SignatureDataType::Named { category, name, .. }, _) if is_provisional(category) => {
                let key = (category.clone(), name.clone());
                if !self.visited.insert(key.clone()) {
                    return;
                }
                self.observe(pre, post);
                let (pending, store) = (self.pending, self.store);
                let (Some(pre_definition), SignatureDataType::Named { category: post_category, name: post_name, .. }) = (pending.get(&key), post) else { return };
                let Some(post_definition) = store.get(post_category, post_name) else { return };
                self.compare_definitions(pre_definition, post_definition);
            }
            (SignatureDataType::Pointer { target: pre_target, length: pre_length }, SignatureDataType::Pointer { target: post_target, length: post_length }) => {
                self.observe(pre, post);
                if pre_length != post_length {
                    return;
                }
                if let (Some(pre_target), Some(post_target)) = (pre_target, post_target) {
                    self.compare(pre_target, post_target);
                }
            }
            (SignatureDataType::Array { element: pre_element, .. }, SignatureDataType::Array { element: post_element, .. }) => {
                self.observe(pre, post);
                self.compare(pre_element, post_element);
            }
            // a pointer or array against a type of another kind (the typedef of the pointer the manager holds)
            (SignatureDataType::Pointer { .. } | SignatureDataType::Array { .. }, _) => self.observe(pre, post),
            // a type the data type manager already held has no `DWARFDataType` of this session behind it
            (SignatureDataType::Named { .. }, _) => {}
            // a leaf: the built-in types are shared by every DIE of their kind, so no DIE is theirs alone
            _ => {}
        }
    }

    fn compare_definitions(&mut self, pre: &NamedTypeDefinition, post: &NamedTypeDefinition) {
        match (pre, post) {
            (NamedTypeDefinition::Typedef { target: pre, .. }, NamedTypeDefinition::Typedef { target: post, .. }) => self.compare(pre, post),
            (NamedTypeDefinition::FunctionDefinition(pre), NamedTypeDefinition::FunctionDefinition(post)) => {
                self.compare(&pre.return_type, &post.return_type);
                if pre.parameters.len() != post.parameters.len() {
                    return;
                }
                for (pre, post) in pre.parameters.iter().zip(&post.parameters) {
                    self.compare(&pre.data_type, &post.data_type);
                }
            }
            (NamedTypeDefinition::Structure(pre), NamedTypeDefinition::Structure(post)) => {
                for component in &pre.components {
                    // `getComponentAt(offset)`, taken when both name the field alike
                    let at = post.components.iter().find(|c| c.offset <= component.offset && component.offset < c.offset + c.length.max(1));
                    if let Some(at) = at {
                        if at.field_name.is_some() && at.field_name == component.field_name {
                            self.compare(&component.data_type, &at.data_type);
                        }
                    }
                }
            }
            (NamedTypeDefinition::Union(pre), NamedTypeDefinition::Union(post)) => {
                for component in &pre.components {
                    let named = post.components.iter().find(|c| c.field_name.is_some() && c.field_name == component.field_name);
                    if let Some(named) = named {
                        self.compare(&component.data_type, &named.data_type);
                    }
                }
            }
            _ => {}
        }
    }
}

/// The resolution of the provisional types of one import session against the named types of the
/// data type manager (see [`DWARFDataTypeManager::commit_import_session`]).
struct SessionResolver<'a> {
    pending: &'a PendingTypes,
    /// The final name of each provisional type decided so far.
    resolved: HashMap<(String, String), String>,
    /// The provisional types filed (new or replacing), whose definitions are filed again with final names.
    created: Vec<(String, String)>,
}

impl SessionResolver<'_> {
    /// Resolves the types `data_type` names: a provisional type is decided and, when it is filed, so
    /// are the types its definition names.
    fn visit(&mut self, store: &mut NamedTypeStore, data_type: &SignatureDataType) {
        match data_type {
            SignatureDataType::Named { category, name, .. } if is_provisional(category) => {
                let key = (category.clone(), name.clone());
                if self.resolved.contains_key(&key) {
                    return;
                }
                let Some(definition) = self.pending.get(&key) else { return };
                let plain = plain_category(category);
                let final_name = match store.decide_as(self.pending, category, name, definition) {
                    ResolveDecision::UseExisting(existing) => {
                        self.resolved.insert(key, existing);
                        return;
                    }
                    ResolveDecision::ReplaceExisting(existing) | ResolveDecision::Create(existing) => existing,
                };
                // filed now, with the names of the session in it, so that the types resolved next
                // are compared with it; filed again once every name is final
                store.insert(plain, &final_name, definition.clone());
                self.resolved.insert(key.clone(), final_name);
                self.created.push(key);
                for named in Self::named_by(definition) {
                    self.visit(store, &named);
                }
            }
            SignatureDataType::Pointer { target: Some(target), .. } => self.visit(store, target),
            SignatureDataType::Array { element, .. } => self.visit(store, element),
            _ => {}
        }
    }

    /// The types a definition names, in the order the definition holds them.
    fn named_by(definition: &NamedTypeDefinition) -> Vec<SignatureDataType> {
        match definition {
            NamedTypeDefinition::Typedef { target, .. } => vec![target.clone()],
            NamedTypeDefinition::FunctionDefinition(value) => {
                std::iter::once(value.return_type.clone()).chain(value.parameters.iter().map(|p| p.data_type.clone())).collect()
            }
            NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body) => {
                body.components.iter().map(|c| c.data_type.clone()).collect()
            }
            NamedTypeDefinition::Enum { .. } => Vec::new(),
        }
    }

    /// The type with the final names, `None` when it names a provisional type that was not resolved.
    fn remap_signature(&self, data_type: &SignatureDataType) -> Option<SignatureDataType> {
        Some(match data_type {
            SignatureDataType::Named { kind, category, name } if is_provisional(category) => {
                let final_name = self.resolved.get(&(category.clone(), name.clone()))?;
                SignatureDataType::Named { kind: *kind, category: plain_category(category).to_string(), name: final_name.clone() }
            }
            SignatureDataType::Pointer { target: Some(target), length } => {
                SignatureDataType::Pointer { target: Some(Box::new(self.remap_signature(target)?)), length: *length }
            }
            SignatureDataType::Array { element, count } => {
                SignatureDataType::Array { element: Box::new(self.remap_signature(element)?), count: *count }
            }
            other => other.clone(),
        })
    }

    fn remap_type(&self, data_type: &DWARFType) -> Option<DWARFType> {
        Some(DWARFType::new(self.remap_signature(&data_type.data_type)?, data_type.length))
    }

    /// Gives the definition the final names of the types it names, and its own name.
    fn remap_definition(&self, definition: &mut NamedTypeDefinition, final_name: &str) {
        let remap = |data_type: &mut SignatureDataType| {
            if let Some(remapped) = self.remap_signature(data_type) {
                *data_type = remapped;
            }
        };
        match definition {
            NamedTypeDefinition::Typedef { target, .. } => remap(target),
            NamedTypeDefinition::FunctionDefinition(value) => {
                value.name = final_name.to_string();
                remap(&mut value.return_type);
                for parameter in &mut value.parameters {
                    remap(&mut parameter.data_type);
                }
            }
            NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body) => {
                for component in &mut body.components {
                    remap(&mut component.data_type);
                }
            }
            NamedTypeDefinition::Enum { .. } => {}
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn lp64() -> DWARFDataTypeManager {
        DWARFDataTypeManager::new(None, 8, false)
    }

    #[test]
    fn the_named_c_base_types_map_to_the_programs_sized_built_ins() {
        let dtm = lp64();
        let int = dtm.get_base_type(Some("int"), 4, DWARFEncoding::Signed.value() as i32, false, false, true);
        assert_eq!(int, DWARFType::built_in("int", 4));
        let ulong = dtm.get_base_type(Some("long unsigned int"), 8, DWARFEncoding::Unsigned.value() as i32, false, false, true);
        assert_eq!(ulong, DWARFType::built_in("ulong", 8));
        let char_t = dtm.get_base_type(Some("char"), 1, DWARFEncoding::SignedChar.value() as i32, false, false, true);
        assert_eq!(char_t.display_name(), "char");
        let uchar = dtm.get_base_type(Some("unsigned char"), 1, DWARFEncoding::UnsignedChar.value() as i32, false, false, true);
        assert_eq!(uchar.display_name(), "uchar");
        assert_eq!(dtm.get_base_type_by_name("double"), Some(DWARFType::built_in("double", 8)));
        assert_eq!(dtm.get_base_type_by_name("nope"), None);
    }

    /// `DataTypeUtilities.getTypedefReplacement`: a typedef named as a built-in of the same name, of a type of its
    /// length and signedness, is that built-in (which is not the type underneath it when two types are compared).
    #[test]
    fn a_typedef_named_as_a_builtin_of_its_length_and_signedness_is_the_builtin() {
        let dtm = lp64();
        let unsigned = DWARFEncoding::Unsigned.value() as i32;
        let signed = DWARFEncoding::Signed.value() as i32;
        let uintptr = dtm.get_base_type(Some("uintptr_t"), 8, unsigned, false, false, true);
        assert_eq!(uintptr, DWARFType::built_in("uintptr_t", 8));
        // found again by its name
        assert_eq!(dtm.get_base_type(Some("uintptr_t"), 8, unsigned, false, false, true), uintptr);
        assert_eq!(dtm.get_base_type(Some("intptr_t"), 8, signed, false, false, true), DWARFType::built_in("intptr_t", 8));
        assert_eq!(dtm.get_base_type(Some("int32_t"), 4, signed, false, false, true), DWARFType::built_in("int32_t", 4));
        assert_eq!(dtm.get_base_type(Some("uint8_t"), 1, DWARFEncoding::UnsignedChar.value() as i32, false, false, true), DWARFType::built_in("uint8_t", 1));
        // another signedness or length is a typedef of the type, as is another name
        assert!(matches!(
            dtm.get_base_type(Some("uintptr_t"), 8, signed, false, false, true).data_type,
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }
        ));
        assert!(matches!(
            dtm.get_base_type(Some("int32_t"), 8, signed, false, false, true).data_type,
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }
        ));
        assert!(matches!(
            dtm.get_base_type(Some("size_type"), 8, unsigned, false, false, true).data_type,
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }
        ));
    }

    #[test]
    fn a_name_that_does_not_match_the_size_or_signedness_makes_a_typedef() {
        let dtm = lp64();
        // "int" with the wrong encoding is not the built-in int
        let odd = dtm.get_base_type(Some("int"), 4, DWARFEncoding::Unsigned.value() as i32, false, false, true);
        assert_eq!(odd.display_name(), "int");
        assert!(matches!(odd.data_type, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }));
        assert_eq!(odd.length, 4);
        // and the result is cached under the mangled name
        let again = dtm.get_base_type(Some("int"), 4, DWARFEncoding::Unsigned.value() as i32, false, false, true);
        assert_eq!(again, odd);
        let bool_t = dtm.get_base_type(Some("_Bool"), 1, DWARFEncoding::Boolean.value() as i32, false, false, true);
        assert_eq!(bool_t.display_name(), "_Bool");
        assert_eq!(bool_t.length, 1);
    }

    #[test]
    fn unnamed_base_types_pick_a_generic_type_by_encoding_and_size() {
        let dtm = lp64();
        let signed = |size| dtm.get_base_type(None, size, DWARFEncoding::Signed.value() as i32, false, false, true).display_name();
        assert_eq!(signed(4), "int");
        assert_eq!(signed(8), "long");
        assert_eq!(signed(2), "short");
        assert_eq!(signed(3), "int3");
        assert_eq!(signed(16), "int16");
        let unsigned = |size| dtm.get_base_type(None, size, DWARFEncoding::Unsigned.value() as i32, false, false, true).display_name();
        assert_eq!(unsigned(4), "uint");
        assert_eq!(unsigned(1), "byte");
        let float = |size| dtm.get_base_type(None, size, DWARFEncoding::Float.value() as i32, false, false, true).display_name();
        assert_eq!(float(4), "float");
        assert_eq!(float(8), "double");
        let by_size = |size| dtm.get_base_type(None, size, 0x80, false, false, true).display_name();
        assert_eq!(by_size(4), "dword");
        assert_eq!(by_size(3), "undefined[3]");
    }

    #[test]
    fn fixed_size_type_names_give_compiler_independent_types() {
        let dtm = lp64();
        // `int32_t`-style names embed their size, so the type does not follow the data organization
        let t = dtm.get_base_type(Some("__int64"), 8, DWARFEncoding::Signed.value() as i32, false, false, true);
        assert_eq!(t.display_name(), "__int64");
        assert_eq!(explicit_size_from_type_name(Some("int64_t")), Some(64));
        assert_eq!(explicit_size_from_type_name(Some("uint8")), Some(8));
        assert_eq!(explicit_size_from_type_name(Some("int")), None);
        assert_eq!(explicit_size_from_type_name(Some("int24")), None);
        assert_eq!(explicit_size_from_type_name(Some("64int")), None);
        assert_eq!(explicit_size_from_type_name(Some("int8_t2")), None);
        let fixed = dtm.get_base_type(Some("uint32_t"), 4, DWARFEncoding::Unsigned.value() as i32, false, false, true);
        assert_eq!(fixed.display_name(), "uint32_t");
        // without the special casing, a generic type is wrapped just the same, but not a fixed one
        assert_eq!(dtm.unsigned_integer(4, true).display_name(), "dword");
        assert_eq!(dtm.signed_integer(4, true).display_name(), "sdword");
        // a fixed-size float is `Float4DataType` .. `Float16DataType` (`getFloatTypes().get(size)`), not
        // `float`/`double`: those are what the data organization's sizes give
        assert_eq!(dtm.float_type(4, true).display_name(), "float4");
        assert_eq!(dtm.float_type(8, true).display_name(), "float8");
        assert_eq!(dtm.float_type(10, true).display_name(), "float10");
        assert_eq!(dtm.float_type(16, true).display_name(), "float16");
        assert_eq!(dtm.float_type(3, true).display_name(), "undefined3");
        assert_eq!(dtm.float_type(8, false).display_name(), "double");
    }

    /// Zig's `f64` and `c_longdouble` (the thumb `sincosl`): both are 8-byte floats, but `f64` has a bit size in its
    /// name, so its typedef is over the fixed-size `float8`, where `c_longdouble`'s is over `double` (the data
    /// organization's 8-byte float). They are different types to the decompiler, so `sincos_f64((f64)x)` casts.
    #[test]
    fn a_float_with_a_bit_size_in_its_name_is_a_typedef_of_the_fixed_size_float() {
        let float = DWARFEncoding::Float.value() as i32;
        let target = |dtm: &DWARFDataTypeManager, name: &str| match dtm.named_types().get("/DWARF", name) {
            Some(NamedTypeDefinition::Typedef { target, .. }) => target.clone(),
            other => panic!("{name} is not a recorded typedef: {other:?}"),
        };
        let dtm = lp64();
        let f64_t = dtm.get_base_type(Some("f64"), 8, float, false, false, true);
        assert_eq!(f64_t.display_name(), "f64");
        assert_eq!(target(&dtm, "f64"), SignatureDataType::BuiltIn("float8".into()));
        let long_double = dtm.get_base_type(Some("c_longdouble"), 8, float, false, false, true);
        assert_eq!(long_double.display_name(), "c_longdouble");
        assert_eq!(target(&dtm, "c_longdouble"), SignatureDataType::BuiltIn("double".into()));
        // `f32` the same, 4 bytes: `float4`; `f16` has no data organization type: `float2`
        dtm.get_base_type(Some("f32"), 4, float, false, false, true);
        assert_eq!(target(&dtm, "f32"), SignatureDataType::BuiltIn("float4".into()));
        dtm.get_base_type(Some("f16"), 2, float, false, false, true);
        assert_eq!(target(&dtm, "f16"), SignatureDataType::BuiltIn("float2".into()));
        // with the special casing of sized names off, `f64` follows the data organization like any name
        let dtm = lp64();
        dtm.get_base_type(Some("f64"), 8, float, false, false, false);
        assert_eq!(target(&dtm, "f64"), SignatureDataType::BuiltIn("double".into()));
        // `long double` itself (size 8 here) is the program's `longdouble`
        let ld = dtm.get_base_type(Some("long double"), 8, float, false, false, true);
        assert_eq!(ld, DWARFType::built_in("longdouble", 8));
    }

    #[test]
    fn pointers_and_function_definitions_follow_the_variable_rules() {
        let dtm = lp64();
        let int = DWARFType::built_in("int", 4);
        let pointer = dtm.get_ptr_to(&int, -1);
        assert_eq!(pointer.display_name(), "int *");
        assert_eq!(pointer.length, 8);
        assert_eq!(dtm.get_ptr_to(&int, 4).length, 4);
        let funcdef = DWARFType::new(
            SignatureDataType::Named {
                kind: NamedTypeKind::FunctionDefinition,
                category: "/DWARF/_UNCATEGORIZED_".into(),
                name: "_func_int_int".into(),
            },
            1,
        );
        assert!(funcdef.is_function_definition());
        assert!(!pointer.is_function_definition());
        assert_eq!(dtm.get_ptr_to(&funcdef, -1).display_name(), "_func_int_int *");
        assert!(DWARFType::void().is_void());
        assert!(DWARFType::new(SignatureDataType::Array { element: Box::new(SignatureDataType::Default), count: 0 }, 0).is_empty_array());
    }

    #[test]
    fn recorded_types_are_found_by_offset() {
        let dtm = lp64();
        assert_eq!(dtm.get_cached_data_type(0x2d), None);
        dtm.add_data_type(0x2d, DWARFType::built_in("int", 4));
        assert_eq!(dtm.get_cached_data_type(0x2d), Some(DWARFType::built_in("int", 4)));
    }

    /// `DataTypeGraphComparator` in `doGetDataType`: the DIEs of the types of a session convert to the types at the
    /// same positions of the graph the manager resolved it to.
    mod lockstep {
        use super::*;
        use crate::program::model::data::function_definition_value::{ComponentValue, CompositeValue};
        use crate::program::model::data::named_type_conflict::PROVISIONAL_MARK;

        fn pointer_to_char() -> SignatureDataType {
            SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("char".into()))), length: 8 }
        }

        fn holder(member: SignatureDataType) -> NamedTypeDefinition {
            NamedTypeDefinition::Structure(CompositeValue {
                length: 8,
                alignment: 8,
                components: vec![ComponentValue { ordinal: 0, offset: 0, field_name: Some("data".into()), data_type: member, length: 8, bit_field: None }],
            })
        }

        fn typedef_pointer() -> SignatureDataType {
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/DWARF".into(), name: "pointer".into() }
        }

        /// A plain `char *` member of a structure the manager already holds with a `pointer` typedef member (the
        /// relaxed compare skips the typedef, so the structure is the same): the DIE of the `char *` converts to
        /// the typedef, as Java's observer caches it.
        #[test]
        fn a_pointer_converts_to_the_typedef_at_its_position_of_an_equivalent_structure() {
            let dtm = lp64();
            dtm.record_named_type("/DWARF", "pointer", NamedTypeDefinition::Typedef { target: pointer_to_char(), length: 8 });
            dtm.record_named_type("/DWARF", "Holder", holder(typedef_pointer()));

            let category = format!("/DWARF{PROVISIONAL_MARK}1");
            let mut pending = PendingTypes::new();
            pending.insert((category.clone(), "Holder".to_string()), holder(pointer_to_char()));
            let pre_holder = SignatureDataType::Named { kind: NamedTypeKind::Structure, category: category.clone(), name: "Holder".into() };
            let entries = vec![
                (0x10, DWARFType::new(pre_holder.clone(), 8), None),
                (0x20, DWARFType::new(pointer_to_char(), 8), None),
            ];
            let root = dtm.commit_import_session(pending, entries, DWARFType::new(pre_holder, 8));

            let SignatureDataType::Named { name, .. } = &root.data_type else { panic!("the root is a structure") };
            assert_eq!(name, "Holder");
            assert_eq!(dtm.get_cached_data_type(0x20).unwrap().data_type, typedef_pointer());
            assert_eq!(dtm.get_cached_data_type(0x10).unwrap().data_type, root.data_type);
        }

        /// A `char *` that is not at a position the resolved graph pairs with a typedef stays a `char *`.
        #[test]
        fn a_pointer_of_a_structure_that_is_new_stays_a_pointer() {
            let dtm = lp64();
            let category = format!("/DWARF{PROVISIONAL_MARK}1");
            let mut pending = PendingTypes::new();
            pending.insert((category.clone(), "Holder".to_string()), holder(pointer_to_char()));
            let pre_holder = SignatureDataType::Named { kind: NamedTypeKind::Structure, category, name: "Holder".into() };
            let entries = vec![(0x10, DWARFType::new(pre_holder.clone(), 8), None), (0x20, DWARFType::new(pointer_to_char(), 8), None)];
            dtm.commit_import_session(pending, entries, DWARFType::new(pre_holder, 8));
            assert_eq!(dtm.get_cached_data_type(0x20).unwrap().data_type, pointer_to_char());
        }
    }

    mod source_folders {
        use super::*;
        use crate::program::model::data::function_definition_value::{CompositeValue, ComponentValue};
        use crate::util::task::DummyMonitor;

        const UNCATEGORIZED: &str = "/DWARF/_UNCATEGORIZED_";

        fn typedef_ulong() -> NamedTypeDefinition {
            NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("ulong".into()), length: 8 }
        }

        fn named(kind: NamedTypeKind, category: &str, name: &str) -> SignatureDataType {
            SignatureDataType::Named { kind, category: category.into(), name: name.into() }
        }

        fn structure(members: &[(&str, SignatureDataType)]) -> NamedTypeDefinition {
            NamedTypeDefinition::Structure(CompositeValue {
                length: 8 * members.len() as i32,
                alignment: 8,
                components: members
                    .iter()
                    .enumerate()
                    .map(|(i, (field, data_type))| ComponentValue {
                        ordinal: i as i32,
                        offset: 8 * i as i32,
                        field_name: Some((*field).into()),
                        data_type: data_type.clone(),
                        length: 8,
                        bit_field: None,
                    })
                    .collect(),
            })
        }

        /// Records a type as the importer does: its body, and the DIE it was converted from with the
        /// file it was declared in.
        fn record(dtm: &DWARFDataTypeManager, offset: u64, kind: NamedTypeKind, category: &str, name: &str, body: NamedTypeDefinition, file: Option<&str>) {
            dtm.record_named_type(category, name, body);
            let dsi = file.map(|f| DWARFSourceInfo::new(f.into(), 12));
            dtm.add_data_type_with_source_info(offset, DWARFType::new(named(kind, category, name), 8), dsi);
        }

        fn run_move(dtm: &DWARFDataTypeManager) {
            let uncategorized = CategoryPath::parse(UNCATEGORIZED).unwrap();
            let root = CategoryPath::parse("/DWARF").unwrap();
            dtm.move_types_into_source_folders(&uncategorized, &root, &DummyMonitor).unwrap();
        }

        #[test]
        fn a_type_moves_into_the_folder_of_its_source_file_keeping_the_rest_of_its_path() {
            let dtm = lp64();
            let ns = format!("{UNCATEGORIZED}/std/__1");
            record(&dtm, 0x10, NamedTypeKind::Typedef, &ns, "size_type", typedef_ulong(), Some("string"));
            record(&dtm, 0x20, NamedTypeKind::Typedef, UNCATEGORIZED, "mode_t", typedef_ulong(), Some("types.h"));
            run_move(&dtm);
            let store = dtm.named_types();
            assert!(store.contains("/DWARF/string/std/__1", "size_type"));
            assert!(store.contains("/DWARF/types.h", "mode_t"));
            assert!(!store.contains(&ns, "size_type"));
            assert!(!store.contains(UNCATEGORIZED, "mode_t"));
            // the DIE converts to the type at its new place
            assert_eq!(dtm.get_cached_data_type(0x10).unwrap().data_type, named(NamedTypeKind::Typedef, "/DWARF/string/std/__1", "size_type"));
            assert_eq!(dtm.get_cached_data_type(0x20).unwrap().data_type, named(NamedTypeKind::Typedef, "/DWARF/types.h", "mode_t"));
        }

        #[test]
        fn a_signature_that_names_a_moved_type_follows_it() {
            let dtm = lp64();
            record(&dtm, 0x10, NamedTypeKind::Typedef, UNCATEGORIZED, "word", typedef_ulong(), Some("a.h"));
            let pointer_to_word = SignatureDataType::Pointer { target: Some(Box::new(named(NamedTypeKind::Typedef, UNCATEGORIZED, "word"))), length: 8 };
            record(
                &dtm,
                0x20,
                NamedTypeKind::Structure,
                UNCATEGORIZED,
                "Holder",
                structure(&[("w", named(NamedTypeKind::Typedef, UNCATEGORIZED, "word")), ("p", pointer_to_word)]),
                Some("b.h"),
            );
            record(
                &dtm,
                0x30,
                NamedTypeKind::Typedef,
                UNCATEGORIZED,
                "word2",
                NamedTypeDefinition::Typedef { target: named(NamedTypeKind::Typedef, UNCATEGORIZED, "word"), length: 8 },
                Some("c.h"),
            );
            run_move(&dtm);
            let store = dtm.named_types();
            let Some(NamedTypeDefinition::Structure(body)) = store.get("/DWARF/b.h", "Holder") else { panic!("Holder was not moved") };
            assert_eq!(body.components[0].data_type, named(NamedTypeKind::Typedef, "/DWARF/a.h", "word"));
            assert_eq!(
                body.components[1].data_type,
                SignatureDataType::Pointer { target: Some(Box::new(named(NamedTypeKind::Typedef, "/DWARF/a.h", "word"))), length: 8 }
            );
            let Some(NamedTypeDefinition::Typedef { target, .. }) = store.get("/DWARF/c.h", "word2") else { panic!("word2 was not moved") };
            assert_eq!(target, &named(NamedTypeKind::Typedef, "/DWARF/a.h", "word"));
        }

        #[test]
        fn same_named_types_of_two_headers_stay_two_types() {
            let dtm = lp64();
            // the conflict handler names the second of two different `Handle`s `Handle.conflict`
            record(&dtm, 0x10, NamedTypeKind::Typedef, UNCATEGORIZED, "Handle", typedef_ulong(), Some("a.h"));
            record(
                &dtm,
                0x20,
                NamedTypeKind::Typedef,
                &format!("{UNCATEGORIZED}/ns"),
                "Handle",
                NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int".into()), length: 4 },
                Some("b.h"),
            );
            run_move(&dtm);
            let store = dtm.named_types();
            assert_eq!(store.find_data_types("Handle").len(), 2);
            assert!(store.contains("/DWARF/a.h", "Handle"));
            assert!(store.contains("/DWARF/b.h/ns", "Handle"));
        }

        #[test]
        fn a_type_with_no_good_source_info_or_outside_the_uncategorized_folder_stays() {
            let dtm = lp64();
            record(&dtm, 0x10, NamedTypeKind::Typedef, UNCATEGORIZED, "nowhere", typedef_ulong(), None);
            record(&dtm, 0x20, NamedTypeKind::Typedef, UNCATEGORIZED, "builtin", typedef_ulong(), Some("<built-in>"));
            record(&dtm, 0x30, NamedTypeKind::Typedef, UNCATEGORIZED, "empty", typedef_ulong(), Some(""));
            // a base type's typedef is filed under the DWARF root, which is not under the uncategorized folder
            record(&dtm, 0x40, NamedTypeKind::Typedef, "/DWARF", "size_t", typedef_ulong(), Some("stddef.h"));
            run_move(&dtm);
            let store = dtm.named_types();
            for name in ["nowhere", "builtin", "empty"] {
                assert!(store.contains(UNCATEGORIZED, name), "{name} moved");
            }
            assert!(store.contains("/DWARF", "size_t"));
            assert_eq!(dtm.get_cached_data_type(0x40).unwrap().data_type, named(NamedTypeKind::Typedef, "/DWARF", "size_t"));
        }

        #[test]
        fn the_first_source_info_of_a_type_is_the_one_kept() {
            let dtm = lp64();
            record(&dtm, 0x10, NamedTypeKind::Typedef, UNCATEGORIZED, "word", typedef_ulong(), Some("first.h"));
            dtm.add_data_type_with_source_info(0x18, DWARFType::new(named(NamedTypeKind::Typedef, UNCATEGORIZED, "word"), 8), Some(DWARFSourceInfo::new("second.h".into(), 3)));
            assert_eq!(dtm.get_source_info(UNCATEGORIZED, "word").unwrap().filename, "first.h");
            run_move(&dtm);
            assert!(dtm.named_types().contains("/DWARF/first.h", "word"));
        }

        #[test]
        fn a_type_whose_new_place_is_taken_stays() {
            let dtm = lp64();
            record(&dtm, 0x10, NamedTypeKind::Typedef, UNCATEGORIZED, "word", typedef_ulong(), Some("a.h"));
            // a different type already filed at `/DWARF/a.h/word` (`DuplicateNameException`)
            dtm.record_named_type("/DWARF/a.h", "word", NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int".into()), length: 4 });
            run_move(&dtm);
            let store = dtm.named_types();
            assert!(store.contains(UNCATEGORIZED, "word"));
            assert_eq!(dtm.get_cached_data_type(0x10).unwrap().data_type, named(NamedTypeKind::Typedef, UNCATEGORIZED, "word"));
        }

        #[test]
        fn the_anonymous_members_of_a_moved_structure_without_source_info_follow_it() {
            let dtm = lp64();
            let anon_ns = format!("{UNCATEGORIZED}/Outer");
            record(&dtm, 0x20, NamedTypeKind::Structure, &anon_ns, "anon_struct_8", structure(&[("x", SignatureDataType::BuiltIn("long".into()))]), None);
            record(&dtm, 0x30, NamedTypeKind::Typedef, &anon_ns, "Own", typedef_ulong(), Some("own.h"));
            let members = [
                ("a", named(NamedTypeKind::Structure, &anon_ns, "anon_struct_8")),
                ("o", named(NamedTypeKind::Typedef, &anon_ns, "Own")),
                ("arr", SignatureDataType::Array { element: Box::new(named(NamedTypeKind::Structure, &anon_ns, "anon_struct_8")), count: 2 }),
            ];
            record(&dtm, 0x10, NamedTypeKind::Structure, UNCATEGORIZED, "Outer", structure(&members), Some("outer.h"));
            run_move(&dtm);
            let store = dtm.named_types();
            assert!(store.contains("/DWARF/outer.h", "Outer"));
            assert!(store.contains("/DWARF/outer.h/Outer", "anon_struct_8"), "the anonymous member follows its parent");
            // a member with a source file of its own goes to the folder of that file instead
            assert!(store.contains("/DWARF/own.h/Outer", "Own"));
            let Some(NamedTypeDefinition::Structure(body)) = store.get("/DWARF/outer.h", "Outer") else { panic!("Outer was not moved") };
            assert_eq!(body.components[0].data_type, named(NamedTypeKind::Structure, "/DWARF/outer.h/Outer", "anon_struct_8"));
            assert_eq!(body.components[1].data_type, named(NamedTypeKind::Typedef, "/DWARF/own.h/Outer", "Own"));
            let SignatureDataType::Array { element, .. } = &body.components[2].data_type else { panic!("not an array") };
            assert_eq!(**element, named(NamedTypeKind::Structure, "/DWARF/outer.h/Outer", "anon_struct_8"));
        }
    }
}
