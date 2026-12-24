//! The data types of a PDB's type stream (`DefaultPdbApplicator.processTypes` with `PrimitiveTypeApplier`,
//! `ModifierTypeApplier`, `PointerTypeApplier`, `ArrayTypeApplier`, `CompositeTypeApplier`,
//! `EnumTypeApplier`, `AbstractFunctionTypeApplier`, `BitfieldTypeApplier` and `ComplexTypeMapper`).
//!
//! # Rust shape
//!
//! Java converts each type record to a `DataType` object it commits to the program's data type manager, in a
//! category tree named for the PDB. Here a record becomes a [`SignatureDataType`] value (what a function
//! signature or data holds) over named definitions ([`NamedTypeDefinition`]) the program records; see
//! [`DataTypeRealizer`](crate::format::dwarf::dwarf_data_type_realizer::DataTypeRealizer) for the objects built
//! from them. A forward reference is mapped to its definition by name, as `ComplexTypeMapper` does, so a record
//! and the definition it stands for convert to the same type.
//!
//! # Not ported
//!
//! * C++ class layout (`CppCompositeType`, `ClassTypeUtils`, base classes, virtual function tables, methods,
//!   nested types): a structure holds its data members at their offsets (`MEMBERS_ONLY`, the applicator's
//!   default layout), laid out as `DefaultCompositeMember` does (anonymous nested structures and unions for
//!   members that overlap, padding, alignment; see `composite_layout`).
//! * The `LF_*` records for modules' types the reader does not parse.
//!
//! Member function types (`LF_MFUNCTION`) become `__thiscall` function definitions filed under their class, and the
//! classes the types make are recorded for the applicator to create as class namespaces
//! ([`PdbTypeConverter::classes`]).
//! * Mangled type names (`getSymbolPathFromMangledTypeName`): a type is named by its plain name.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::app::util::data_type_naming_util::set_mangled_anonymous_function_name;
use crate::app::util::symbol_path_parser::SymbolPathParser;
use crate::format::pdb2::pdbreader::abstract_pdb::AbstractPdb;
use crate::format::pdb2::pdbreader::pdb_type_records::{property, CompositeKind, FieldListEntry, MsType, PointerAttributes, FIRST_RECORD_NUMBER};
use crate::format::pdb2::pdbreader::r#type::ms_type_emit::{java_string_hash_code, pointer_mode_label, pointer_type_label, primitive_type_string, type_text};
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::function_definition_value::{
    CompositeValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, ParameterValue,
    SignatureDataType,
};
use crate::program::model::symbol::{DefaultSymbolUtilities, SymbolUtilities};

mod composite_layout;

/// The name of the category of the anonymous function definitions (`PdbCategories`).
const ANONYMOUS_FUNCTIONS_CATEGORY: &str = "!_anon_funcs_";
/// The name of the category of the anonymous types (`PdbCategories`).
const ANONYMOUS_TYPES_CATEGORY: &str = "!_anon_types_";
/// The name of the category of a class's internals (`ClassTypeUtils.INTERNALS`).
const INTERNALS_CATEGORY: &str = "!internals";

/// A converted type: the value, its length in bytes and whether it is a signed integer (what an enum over it
/// takes its signedness from).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedType {
    /// The type.
    pub data_type: SignatureDataType,
    /// Its length in bytes.
    pub length: i32,
    /// Whether it is a signed integer type.
    pub signed: bool,
}

impl ConvertedType {
    fn built_in(name: &str, length: i32, signed: bool) -> Self {
        ConvertedType { data_type: SignatureDataType::BuiltIn(name.to_string()), length, signed }
    }
}

/// A type definition recorded for the program: its category path, name and what it is.
pub type TypeDefinitionRow = (String, String, NamedTypeDefinition);

/// Converts the type records of a PDB. See the module docs.
pub struct PdbTypeConverter<'a> {
    pdb: &'a AbstractPdb,
    /// The PDB's category, `/<file name>`.
    root: String,
    organization: Arc<DataOrganizationImpl>,
    /// What each record converted to; `None` for a record that cannot be.
    converted: HashMap<u32, Option<ConvertedType>>,
    /// The definition each forward reference stands for (`ComplexTypeMapper`).
    mapped: HashMap<u32, u32>,
    /// The typedefs of the primitives, by name (`PdbPrimitiveTypeApplicator.otherPrimitives`).
    other_primitives: HashMap<String, ConvertedType>,
    definitions: Vec<TypeDefinitionRow>,
    defined: HashSet<(String, String)>,
    /// The symbol paths the PDB makes classes (`true`) or plain namespaces (`false`, the enclosing paths of a
    /// class) of (`DefaultPdbApplicator.isClassByNamespace`).
    classes: BTreeMap<Vec<String>, bool>,
    log: Vec<String>,
}

/// `PdbNamespaceUtils.fixUnnamed`.
fn fix_unnamed(name: &str, index: u32) -> String {
    match name {
        "<unnamed-tag>" => format!("<unnamed-tag_{index:08X}>"),
        "<anonymous-tag>" => format!("<anonymous-tag_{index:08X}>"),
        "<unnamed-type>" => format!("<unnamed-type_{index:08X}>"),
        "__unnamed" => format!("__unnamed_{index:08X}"),
        _ => name.to_string(),
    }
}

impl<'a> PdbTypeConverter<'a> {
    /// A converter of the types of `pdb`, filed under the category named for `pdb_file_name`, with the sizes of
    /// `organization`.
    pub fn new(pdb: &'a AbstractPdb, pdb_file_name: &str, organization: Arc<DataOrganizationImpl>) -> Self {
        let mut converter = PdbTypeConverter {
            pdb,
            root: format!("/{pdb_file_name}"),
            organization,
            converted: HashMap::new(),
            mapped: HashMap::new(),
            other_primitives: HashMap::new(),
            definitions: Vec::new(),
            defined: HashSet::new(),
            classes: BTreeMap::new(),
            log: Vec::new(),
        };
        converter.map_complex_types();
        converter
    }

    /// The definitions made so far, in the order they were made.
    pub fn definitions(&self) -> &[TypeDefinitionRow] {
        &self.definitions
    }

    /// Takes the definitions made so far.
    pub fn take_definitions(&mut self) -> Vec<TypeDefinitionRow> {
        std::mem::take(&mut self.definitions)
    }

    /// The symbol paths of the classes (`true`) and of the plain namespaces enclosing them (`false`) the types
    /// made (`DefaultPdbApplicator.isClassByNamespace`), in the order `defineClasses` creates them.
    pub fn classes(&self) -> &BTreeMap<Vec<String>, bool> {
        &self.classes
    }

    /// `DefaultPdbApplicator.predefineClass`: the path is a class, and its enclosing paths are namespaces unless
    /// something made them classes already.
    pub fn predefine_class(&mut self, path: Vec<String>) {
        if path.is_empty() {
            return;
        }
        for length in 1..path.len() {
            self.classes.entry(path[..length].to_vec()).or_insert(false);
        }
        self.classes.insert(path, true);
    }

    /// The symbol path of the aggregate the record `index` is (or the definition it stands for): its name's
    /// parts, as the types are filed by. `None` when the record is not an aggregate.
    pub fn class_path(&self, index: u32) -> Option<Vec<String>> {
        let index = self.mapped_number(index);
        let Some(MsType::Composite { name, .. }) = self.pdb.types.record(index) else { return None };
        let mut parts: Vec<String> = SymbolPathParser::parse(name)
            .into_iter()
            .map(|part| DefaultSymbolUtilities.replace_invalid_chars(Some(&part), true).unwrap_or_default())
            .collect();
        let last = parts.pop().unwrap_or_default();
        parts.push(fix_unnamed(&last, index));
        Some(parts)
    }

    /// The messages for the applicator's log.
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// The number of the first type record and the number after the last.
    pub fn index_range(&self) -> (u32, u32) {
        (self.pdb.types.type_index_min, self.pdb.types.type_index_max_exclusive)
    }

    /// `ComplexTypeMapper.mapTypes`: pairs each forward reference with the definition of its name, first come,
    /// first served, structures and unions apart from enums.
    fn map_complex_types(&mut self) {
        let (min, max) = self.index_range();
        let mut composites: HashMap<Vec<String>, VecDeque<(u32, bool)>> = HashMap::new();
        let mut enums: HashMap<Vec<String>, VecDeque<(u32, bool)>> = HashMap::new();
        for number in min..max {
            let (fifos, name, property) = match self.pdb.types.record(number) {
                Some(MsType::Composite { name, property, .. }) => (&mut composites, name, *property),
                Some(MsType::Enum { name, property, .. }) => (&mut enums, name, *property),
                _ => continue,
            };
            let is_forward = property & property::FORWARD_REFERENCE != 0;
            let key = SymbolPathParser::parse(name);
            match fifos.get_mut(&key) {
                None => {
                    fifos.insert(key, VecDeque::from([(number, is_forward)]));
                }
                Some(queue) => {
                    let first = queue.front().copied().expect("a queue in the map is not empty");
                    if first.1 == is_forward {
                        queue.push_back((number, is_forward));
                    } else {
                        queue.pop_front();
                        if is_forward {
                            self.mapped.insert(number, first.0);
                        } else {
                            self.mapped.insert(first.0, number);
                        }
                        if queue.is_empty() {
                            fifos.remove(&key);
                        }
                    }
                }
            }
        }
    }

    /// `getMappedRecordNumber`: the definition a forward reference stands for, or the record itself.
    fn mapped_number(&self, number: u32) -> u32 {
        self.mapped.get(&number).copied().unwrap_or(number)
    }

    fn record_definition(&mut self, category: &str, name: &str, definition: NamedTypeDefinition) {
        if self.defined.insert((category.to_string(), name.to_string())) {
            self.definitions.push((category.to_string(), name.to_string(), definition));
        } else if let Some(row) = self.definitions.iter_mut().find(|(c, n, _)| c == category && n == name) {
            row.2 = definition;
        }
    }

    fn pointer_size(&self) -> i32 {
        self.organization.get_pointer_size()
    }

    /// `AbstractIntegerDataType.getSignedDataType(size, dtm)`.
    fn signed_integral(&self, size: i32) -> ConvertedType {
        let o = &self.organization;
        let name = if size < 1 {
            return ConvertedType { data_type: SignatureDataType::Default, length: 1, signed: false };
        } else if size == 16 {
            "int16"
        } else if size > 8 {
            return ConvertedType { data_type: SignatureDataType::Default, length: size, signed: false };
        } else if size == o.get_integer_size() {
            "int"
        } else if size == o.get_short_size() {
            "short"
        } else if size == o.get_long_size() {
            "long"
        } else if size == o.get_long_long_size() {
            "longlong"
        } else if size == 1 {
            "sbyte"
        } else {
            return ConvertedType { data_type: SignatureDataType::Default, length: size, signed: true };
        };
        ConvertedType::built_in(name, size, true)
    }

    /// `AbstractIntegerDataType.getUnsignedDataType(size, dtm)`.
    fn unsigned_integral(&self, size: i32) -> ConvertedType {
        let o = &self.organization;
        let name = if size < 1 {
            return ConvertedType { data_type: SignatureDataType::Default, length: 1, signed: false };
        } else if size == 16 {
            "uint16"
        } else if size > 8 {
            return ConvertedType { data_type: SignatureDataType::Default, length: size, signed: false };
        } else if size == o.get_integer_size() {
            "uint"
        } else if size == o.get_short_size() {
            "ushort"
        } else if size == o.get_long_size() {
            "ulong"
        } else if size == o.get_long_long_size() {
            "ulonglong"
        } else if size == 1 {
            "byte"
        } else {
            return ConvertedType { data_type: SignatureDataType::Default, length: size, signed: false };
        };
        ConvertedType::built_in(name, size, false)
    }

    /// `AbstractFloatDataType.getFloatDataType(size, dtm)`.
    fn float_of(&self, size: i32) -> ConvertedType {
        let o = &self.organization;
        let name = if size == o.get_float_size() {
            "float".to_string()
        } else if size == o.get_double_size() {
            "double".to_string()
        } else if size == o.get_long_double_size() {
            "longdouble".to_string()
        } else {
            match size {
                2 | 4 | 8 | 10 | 16 => format!("float{size}"),
                _ => return ConvertedType { data_type: SignatureDataType::Default, length: size, signed: false },
            }
        };
        ConvertedType::built_in(&name, size, false)
    }

    /// `createTypedef`/`createTypedefNamedSizedType` with the cache `otherPrimitives` is: the typedef `name` of
    /// `target`, made once.
    fn typedef_of(&mut self, name: &str, target: ConvertedType) -> ConvertedType {
        if let Some(found) = self.other_primitives.get(name) {
            return found.clone();
        }
        let signed = target.signed;
        let length = target.length;
        self.record_definition("/", name, NamedTypeDefinition::Typedef { target: target.data_type, length });
        let made = ConvertedType {
            data_type: SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/".into(), name: name.to_string() },
            length,
            signed,
        };
        self.other_primitives.insert(name.to_string(), made.clone());
        made
    }

    fn undefined_sized(&self, size: i32) -> ConvertedType {
        let name = if size == 1 { "undefined".to_string() } else { format!("undefined{size}") };
        let data_type = if size == 1 { SignatureDataType::Default } else { SignatureDataType::BuiltIn(name) };
        ConvertedType { data_type, length: size, signed: false }
    }

    /// A typedef of the undefined type of `size` bytes. The one byte target is `Undefined1DataType` (the program's
    /// `undefined1`, which has storage), not `DataType.DEFAULT` that [`undefined_sized`](Self::undefined_sized) shows
    /// as `undefined`, which a function return or parameter has none for.
    fn named_sized(&mut self, name: &str, size: i32) -> ConvertedType {
        let target = if size == 1 {
            ConvertedType { data_type: SignatureDataType::BuiltIn("undefined1".into()), length: 1, signed: false }
        } else {
            self.undefined_sized(size)
        };
        self.typedef_of(name, target)
    }

    /// The type of a primitive record number (`PrimitiveTypeApplier` with `PdbPrimitiveTypeApplicator`): the base
    /// by the low byte, a pointer to it by the mode in the next.
    fn primitive(&mut self, index: u32) -> Option<ConvertedType> {
        let mode = (index >> 8) & 0xf;
        let base_index = index & 0xff;
        let o = Arc::clone(&self.organization);
        let base = match base_index {
            0x00..=0x02 => {
                self.named_sized("<NoType>", 1)
            }
            0x03 => ConvertedType { data_type: SignatureDataType::BuiltIn("void".into()), length: 0, signed: false },
            0x04 => self.named_sized("T_CURRENCY", 8),
            0x08 => self.named_sized("T_HRESULT", 4),
            0x62 => self.named_sized("T_BOOL32FF", 4),
            0x05..=0x07 | 0x60 | 0x61 => self.named_sized(&format!("UnmappedPdbType{index:04X}"), 1),
            0x10 => ConvertedType::built_in("schar", 1, true),
            0x20 => ConvertedType::built_in("uchar", 1, false),
            0x70 => ConvertedType::built_in("char", 1, true),
            0x71 => ConvertedType::built_in("wchar_t", o.get_wide_char_size(), false),
            0x7a => ConvertedType::built_in("wchar16", 2, false),
            0x7b => ConvertedType::built_in("wchar32", 4, false),
            0x7c => ConvertedType::built_in("uchar", 1, false),
            0x68 => {
                let target = self.signed_integral(1);
                self.sized_typedef("int8", 1, target)
            }
            0x69 => {
                let target = self.unsigned_integral(1);
                self.sized_typedef("uint8", 1, target)
            }
            0x11 => {
                let target = self.signed_integral(2);
                self.sized_typedef("short16", o.get_short_size(), target)
            }
            0x21 => {
                let target = self.unsigned_integral(2);
                self.sized_typedef("ushort16", o.get_short_size(), target)
            }
            0x72 => {
                let target = self.signed_integral(2);
                self.sized_typedef("int16", o.get_integer_size(), target)
            }
            0x73 => {
                let target = self.unsigned_integral(2);
                self.sized_typedef("uint16", o.get_integer_size(), target)
            }
            0x12 => {
                let target = self.signed_integral(4);
                self.sized_typedef("long32", o.get_long_size(), target)
            }
            0x22 => {
                let target = self.unsigned_integral(4);
                self.sized_typedef("ulong32", o.get_long_size(), target)
            }
            0x74 => {
                let target = self.signed_integral(4);
                self.sized_typedef("int32", o.get_integer_size(), target)
            }
            0x75 => {
                let target = self.unsigned_integral(4);
                self.sized_typedef("uint32", o.get_integer_size(), target)
            }
            0x13 => {
                let target = self.signed_integral(8);
                self.sized_typedef("long64", o.get_long_size(), target)
            }
            0x23 => {
                let target = self.unsigned_integral(8);
                self.sized_typedef("ulong64", o.get_long_size(), target)
            }
            0x76 => {
                let target = self.signed_integral(8);
                self.sized_typedef("int64", o.get_integer_size(), target)
            }
            0x77 => {
                let target = self.unsigned_integral(8);
                self.sized_typedef("uint64", o.get_integer_size(), target)
            }
            0x14 => {
                let target = self.signed_integral(16);
                self.sized_typedef("ulong128", o.get_long_size(), target)
            }
            0x24 => {
                let target = self.unsigned_integral(16);
                self.sized_typedef("ulong128", o.get_long_size(), target)
            }
            0x78 => {
                let target = self.signed_integral(16);
                self.sized_typedef("int128", o.get_integer_size(), target)
            }
            0x79 => {
                let target = self.unsigned_integral(16);
                self.sized_typedef("uint128", o.get_integer_size(), target)
            }
            0x30 => self.boolean("T_BOOL08", 1),
            0x31 => self.boolean("T_BOOL16", 2),
            0x32 => self.boolean("T_BOOL32", 4),
            0x33 => self.boolean("T_BOOL64", 8),
            0x40 => self.float_of(4),
            0x41 => self.float_of(8),
            0x42 => self.float_of(10),
            0x43 => self.float_of(16),
            0x44 => self.float_of(6),
            0x46 => self.float_of(2),
            _ => return None,
        };
        if mode == 0 {
            return Some(base);
        }
        let size = match mode {
            1 => 2,
            2 | 3 | 4 => 4,
            5 => 6,
            6 => 8,
            _ => 16,
        };
        Some(ConvertedType {
            data_type: SignatureDataType::Pointer { target: Some(Box::new(base.data_type)), length: size },
            length: size,
            signed: false,
        })
    }

    /// A fixed size integer type of the primitives (`get32BitIntegerType` and the like): the C type of the data
    /// organization of that size when it is that of `native_size`, otherwise a typedef of the integral type.
    fn sized_typedef(&mut self, name: &str, native_size: i32, target: ConvertedType) -> ConvertedType {
        if native_size == target.length {
            // the data organization's own type of that size (`IntegerDataType.dataType` and the like)
            let signed = target.signed;
            let family = match name {
                "short16" | "ushort16" => "short",
                "long32" | "ulong32" | "long64" | "ulong64" | "ulong128" => "long",
                _ => "int",
            };
            let built_in = if signed { family.to_string() } else { format!("u{family}") };
            return ConvertedType::built_in(&built_in, target.length, signed);
        }
        self.typedef_of(name, target)
    }

    fn boolean(&mut self, name: &str, size: i32) -> ConvertedType {
        if let Some(found) = self.other_primitives.get(name) {
            return found.clone();
        }
        let made = if size == 1 { ConvertedType::built_in("bool", 1, false) } else { self.signed_integral(size) };
        self.other_primitives.insert(name.to_string(), made.clone());
        made
    }

    /// The type of the record `index`, `None` when it cannot be converted.
    pub fn convert(&mut self, index: u32) -> Option<ConvertedType> {
        if index < FIRST_RECORD_NUMBER {
            return self.primitive(index);
        }
        let index = self.mapped_number(index);
        if let Some(found) = self.converted.get(&index) {
            return found.clone();
        }
        let record = self.pdb.types.record(index)?.clone();
        let converted = match record {
            MsType::Modifier { underlying, .. } => self.convert(underlying),
            MsType::Pointer { underlying, attributes } => self.convert_pointer(index, underlying, attributes),
            MsType::Array { element, size, .. } => self.convert_array(element, size),
            MsType::Procedure { return_type, calling_convention, argument_list, .. } => {
                self.convert_procedure(return_type, calling_convention, argument_list)
            }
            MsType::MemberFunction { return_type, containing_class, this_pointer, calling_convention, attributes, argument_list, .. } => {
                self.convert_member_function(return_type, containing_class, this_pointer, calling_convention, attributes, argument_list)
            }
            MsType::Composite { kind, property, field_list, size, name, .. } => {
                self.convert_composite(index, kind, property, field_list, size, &name)
            }
            MsType::Enum { property, underlying, field_list, name, .. } => {
                self.convert_enum(index, property, underlying, field_list, &name)
            }
            MsType::BitField { base, .. } => self.convert(base),
            _ => None,
        };
        // an in-progress composite recorded itself already; do not replace it
        self.converted.entry(index).or_insert_with(|| converted.clone());
        converted
    }

    /// `PointerTypeApplier.apply`: the pointer record `index`.
    fn convert_pointer(&mut self, index: u32, underlying: u32, attributes: PointerAttributes) -> Option<ConvertedType> {
        let target = self.convert(underlying)?;
        let size = u32::from(attributes.size);
        if attributes.mode == 2 || attributes.mode == 3 {
            return Some(self.member_pointer(index, &attributes));
        }
        let size = if size == 0 { self.pointer_size() } else { size as i32 };
        if size > 8 {
            return Some(self.stub_pointer(size, underlying, &attributes));
        }
        Some(ConvertedType {
            data_type: SignatureDataType::Pointer { target: Some(Box::new(target.data_type)), length: size },
            length: size,
            signed: false,
        })
    }

    /// `PointerTypeApplier.processMemberPointer`: a structure of the pointer's size named `pmf_` (a pointer to a member
    /// function) or `pdm_` (to a data member) and the hash code of the record's text, filed in the "internals" of
    /// the class containing the member (`getCategoryPathForMemberPointer`), or among the anonymous types when that
    /// is no composite.
    fn member_pointer(&mut self, index: u32, attributes: &PointerAttributes) -> ConvertedType {
        let prefix = if attributes.mode == 3 { "pmf" } else { "pdm" };
        let name = format!("{prefix}_{:08x}", java_string_hash_code(&type_text(&self.pdb.types, index)));
        let category = match self.pdb.types.record(attributes.containing_class) {
            Some(MsType::Composite { name: class_name, .. }) => {
                let class_name = class_name.clone();
                let mapped = self.mapped_number(attributes.containing_class);
                let (parent, type_name) = self.type_path(mapped, &class_name);
                format!("{parent}/{type_name}/{INTERNALS_CATEGORY}")
            }
            _ => format!("{}/{ANONYMOUS_TYPES_CATEGORY}", self.root),
        };
        self.sized_structure(category, name, i32::from(attributes.size))
    }

    /// `PointerTypeApplier.getStubPointer`: a pointer wider than 8 bytes is a structure of its size named for what it
    /// points to, among the anonymous types.
    fn stub_pointer(&mut self, size: i32, underlying: u32, attributes: &PointerAttributes) -> ConvertedType {
        let under_name = match self.pdb.types.record(underlying) {
            Some(MsType::Composite { name, .. } | MsType::Enum { name, .. }) => name.clone(),
            Some(_) => String::new(),
            None => primitive_type_string(underlying),
        };
        let name = format!(
            "StubPtr{}_{}{}_To_{under_name}",
            8 * size,
            pointer_type_label(attributes.kind),
            pointer_mode_label(attributes.mode)
        );
        let category = format!("{}/{ANONYMOUS_TYPES_CATEGORY}", self.root);
        self.sized_structure(category, name, size)
    }

    /// `new StructureDataType(category, name, size)` resolved by the program: a structure of `size` bytes with no
    /// component defined.
    fn sized_structure(&mut self, category: String, name: String, size: i32) -> ConvertedType {
        let value = CompositeValue { length: size, alignment: 1, components: Vec::new() };
        let this = ConvertedType {
            data_type: SignatureDataType::Named { kind: NamedTypeKind::Structure, category, name },
            length: size,
            signed: false,
        };
        let this = self.resolve_conflict(this, CompositeKind::Structure, &value);
        self.record_composite(&this, CompositeKind::Structure, value);
        this
    }

    /// `ArrayTypeApplier`: the number of elements is the array's size over the element's.
    fn convert_array(&mut self, element: u32, size: u64) -> Option<ConvertedType> {
        let element = self.convert(element)?;
        let size = i32::try_from(size).ok()?;
        if element.length > 0 && size % element.length == 0 {
            return Some(ConvertedType {
                data_type: SignatureDataType::Array { element: Box::new(element.data_type), count: size / element.length },
                length: size,
                signed: false,
            });
        }
        if element.length == 0 && size == 0 {
            return Some(ConvertedType {
                data_type: SignatureDataType::Array { element: Box::new(element.data_type), count: 0 },
                length: 0,
                signed: false,
            });
        }
        Some(ConvertedType {
            data_type: SignatureDataType::Array { element: Box::new(SignatureDataType::Default), count: size },
            length: size,
            signed: false,
        })
    }

    /// The parameters of the argument list record `argument_list` (`AbstractFunctionTypeApplier.setArguments`): the
    /// list ends at a `T_NOTYPE` entry, and a parameter with no conversion is left out.
    fn function_parameters(&mut self, argument_list: u32) -> Vec<ParameterValue> {
        let arguments = match self.pdb.types.record(argument_list) {
            Some(MsType::ArgumentList { arguments }) => arguments.clone(),
            _ => Vec::new(),
        };
        let mut parameters = Vec::new();
        for argument in arguments {
            if argument == 0 {
                break;
            }
            match self.convert(argument) {
                Some(argument) => {
                    parameters.push(ParameterValue { name: String::new(), data_type: argument.data_type, comment: None })
                }
                None => self.log.push(format!("PDB Warning: No type conversion for parameter type {argument:#x}")),
            }
        }
        parameters
    }

    /// The anonymous function definition of `category` named for its signature (`DataTypeNamingUtil.
    /// setMangledAnonymousFunctionName`), recorded as a definition.
    fn anonymous_function(&mut self, category: String, return_type: SignatureDataType, parameters: Vec<ParameterValue>, convention: &str) -> ConvertedType {
        let mut definition = FunctionDefinitionValue {
            name: "_func".to_string(),
            category: category.clone(),
            comment: None,
            return_type,
            parameters,
            has_var_args: false,
            has_no_return: false,
            calling_convention: convention.to_string(),
        };
        let name = set_mangled_anonymous_function_name(&mut definition);
        self.record_definition(&category, &name, NamedTypeDefinition::FunctionDefinition(definition));
        ConvertedType {
            data_type: SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category, name },
            length: 1,
            signed: false,
        }
    }

    /// `AbstractFunctionTypeApplier.apply` for a procedure: an anonymous function definition named for its signature.
    fn convert_procedure(&mut self, return_type: u32, calling_convention: u8, argument_list: u32) -> Option<ConvertedType> {
        let return_type = self.convert(return_type)?;
        let parameters = self.function_parameters(argument_list);
        let convention = match calling_convention {
            0x0b => "__thiscall",
            0x18 => "__vectorcall",
            _ => "__cdecl",
        };
        let category = format!("{}/{ANONYMOUS_FUNCTIONS_CATEGORY}", self.root);
        Some(self.anonymous_function(category, return_type.data_type, parameters, convention))
    }

    /// `MemberFunctionTypeApplier` with `AbstractFunctionTypeApplier.apply`: a member function's definition, filed
    /// under the category of its class. The class and the class the `this` pointer points to become classes of the
    /// program; a function with a `this` pointer is `__thiscall` and one that is a constructor returns it.
    fn convert_member_function(
        &mut self,
        return_type: u32,
        containing_class: u32,
        this_pointer: u32,
        calling_convention: u8,
        attributes: u8,
        argument_list: u32,
    ) -> Option<ConvertedType> {
        const CONSTRUCTOR: u8 = 0x02;
        let container = self.class_path(containing_class);
        if let Some(path) = &container {
            self.predefine_class(path.clone());
        }
        // `getThisPointer`: none for `T_NOTYPE`; the class the pointer is to is a class
        let this = if this_pointer == 0 {
            None
        } else {
            if let Some(MsType::Pointer { underlying, .. }) = self.pdb.types.record(this_pointer) {
                if let Some(path) = self.class_path(*underlying) {
                    self.predefine_class(path);
                }
            }
            self.convert(this_pointer).filter(|t| matches!(t.data_type, SignatureDataType::Pointer { .. }))
        };
        let return_type = if attributes & CONSTRUCTOR != 0 {
            this.clone()?
        } else {
            self.convert(return_type)?
        };
        let parameters = self.function_parameters(argument_list);
        let convention = if this.is_some() {
            "__thiscall"
        } else {
            match calling_convention {
                0x0b => "__thiscall",
                0x18 => "__vectorcall",
                _ => "__cdecl",
            }
        };
        let mut category = self.root.clone();
        for part in container.iter().flatten() {
            category.push('/');
            category.push_str(part);
        }
        category.push('/');
        category.push_str(ANONYMOUS_FUNCTIONS_CATEGORY);
        Some(self.anonymous_function(category, return_type.data_type, parameters, convention))
    }

    /// `PdbNamespaceUtils.convertToGhidraPathName` for the type the record `index` defines: its category and name.
    fn type_path(&self, index: u32, name: &str) -> (String, String) {
        let mut parts: Vec<String> = SymbolPathParser::parse(name)
            .into_iter()
            .map(|part| DefaultSymbolUtilities.replace_invalid_chars(Some(&part), true).unwrap_or_default())
            .collect();
        let last = parts.pop().unwrap_or_default();
        let mut category = self.root.clone();
        for parent in parts {
            category.push('/');
            category.push_str(&parent);
        }
        (category, fix_unnamed(&last, index))
    }

    /// `CompositeTypeApplier.apply`.
    fn convert_composite(
        &mut self,
        index: u32,
        kind: CompositeKind,
        record_property: u16,
        field_list: u32,
        size: u64,
        name: &str,
    ) -> Option<ConvertedType> {
        let is_forward = record_property & property::FORWARD_REFERENCE != 0;
        if is_forward && self.mapped_number(index) == index {
            // a declaration nothing defines: an empty structure of its name
            return Some(self.declare_composite(index, kind, 0, name, CompositeValue { length: 0, alignment: 1, components: Vec::new() }));
        }
        let length = i32::try_from(size).ok()?;
        self.predefine_composite(index, kind, field_list);
        let named_kind = if kind == CompositeKind::Union { NamedTypeKind::Union } else { NamedTypeKind::Structure };
        let (category, type_name) = self.type_path(index, name);
        let this = ConvertedType {
            data_type: SignatureDataType::Named { kind: named_kind, category, name: type_name },
            length,
            signed: false,
        };
        // a pointer in a member of its own type names it
        self.converted.insert(index, Some(this.clone()));
        let (value, nested) = {
            let SignatureDataType::Named { category, name, .. } = &this.data_type else { return None };
            let (category, name) = (category.clone(), name.clone());
            self.composite_value(kind, field_list, length, &category, &name)
        };
        for (category, name, definition) in nested {
            self.record_definition(&category, &name, definition);
        }
        let this = self.resolve_conflict(this, kind, &value);
        self.record_composite(&this, kind, value);
        // a pointer in a member of its own type named the type before its definition was known
        self.converted.insert(index, Some(this.clone()));
        Some(this)
    }

    /// `DefaultPdbApplicator.resolve` (`DataTypeManager.resolve(dataType, null)`, so
    /// `DataTypeConflictHandler.DEFAULT_HANDLER`): a type equivalent to the one of its name the program's categories
    /// hold is that one, and any other is added under the name with `.conflict` (and a number) after it -- an empty
    /// structure (a forward reference nothing defines) of a name a defined structure holds included, which is why
    /// the signatures of such a class's methods name `X.conflict` (only the primitives are resolved with
    /// `REPLACE_EMPTY_STRUCTS_OR_RENAME_AND_ADD_HANDLER`, `PdbPrimitiveTypeApplicator.resolve`). Returns the type to use.
    fn resolve_conflict(&self, this: ConvertedType, kind: CompositeKind, value: &CompositeValue) -> ConvertedType {
        let SignatureDataType::Named { kind: named_kind, category, name } = &this.data_type else { return this };
        let new = if kind == CompositeKind::Union { NamedTypeDefinition::Union(value.clone()) } else { NamedTypeDefinition::Structure(value.clone()) };
        let find = |candidate: &str| self.definitions.iter().find(|(c, n, _)| c == category && n == candidate).map(|(_, _, d)| d);
        let mut candidate = name.clone();
        let mut number = 0;
        loop {
            match find(&candidate) {
                None => break,
                Some(existing) if *existing == new => break,
                Some(_) => {
                    candidate = if number == 0 { format!("{name}.conflict") } else { format!("{name}.conflict{number}") };
                    number += 1;
                }
            }
        }
        if candidate == *name {
            return this;
        }
        ConvertedType { data_type: SignatureDataType::Named { kind: *named_kind, category: category.clone(), name: candidate }, ..this }
    }

    /// `CompositeTypeApplier.createComposite`/`applyCpp`/`applyBasic`: a class, and a structure or union that has
    /// base classes or methods, is a class of the program.
    fn predefine_composite(&mut self, index: u32, kind: CompositeKind, field_list: u32) {
        let has_bases_or_methods = match self.pdb.types.record(field_list) {
            Some(MsType::FieldList { entries }) => {
                entries.iter().any(|e| matches!(e, FieldListEntry::Method { .. } | FieldListEntry::BaseClass { .. }))
            }
            _ => false,
        };
        if kind == CompositeKind::Class || has_bases_or_methods {
            if let Some(path) = self.class_path(index) {
                self.predefine_class(path);
            }
        }
    }

    fn declare_composite(&mut self, index: u32, kind: CompositeKind, length: i32, name: &str, value: CompositeValue) -> ConvertedType {
        if kind == CompositeKind::Class {
            if let Some(path) = self.class_path(index) {
                self.predefine_class(path);
            }
        }
        let named_kind = if kind == CompositeKind::Union { NamedTypeKind::Union } else { NamedTypeKind::Structure };
        let (category, type_name) = self.type_path(index, name);
        let this = ConvertedType {
            data_type: SignatureDataType::Named { kind: named_kind, category, name: type_name },
            length,
            signed: false,
        };
        let this = self.resolve_conflict(this, kind, &value);
        self.record_composite(&this, kind, value);
        this
    }

    fn record_composite(&mut self, this: &ConvertedType, kind: CompositeKind, value: CompositeValue) {
        let SignatureDataType::Named { category, name, .. } = &this.data_type else { return };
        let definition = if kind == CompositeKind::Union { NamedTypeDefinition::Union(value) } else { NamedTypeDefinition::Structure(value) };
        let (category, name) = (category.clone(), name.clone());
        self.record_definition(&category, &name, definition);
    }

    /// `EnumTypeApplier.apply`.
    fn convert_enum(&mut self, index: u32, record_property: u16, underlying: u32, field_list: u32, name: &str) -> Option<ConvertedType> {
        let underlying = self.convert(underlying);
        let length = underlying.as_ref().map_or(1, |u| u.length.max(1));
        let (category, type_name) = self.type_path(index, name);
        let mut values: Vec<(String, i64)> = Vec::new();
        if record_property & property::FORWARD_REFERENCE == 0 {
            if let Some(MsType::FieldList { entries }) = self.pdb.types.record(field_list) {
                let mask: u64 = match length {
                    1 => 0xff,
                    2 => 0xffff,
                    4 => 0xffff_ffff,
                    _ => u64::MAX,
                };
                for entry in entries {
                    if let FieldListEntry::Enumerate { value, name, .. } = entry {
                        values.push((name.clone(), ((*value as u64) & mask) as i64));
                    }
                }
            }
        }
        values.sort();
        let signed = enum_is_signed(length, values.iter().map(|(_, v)| *v));
        self.record_definition(&category, &type_name, NamedTypeDefinition::Enum { length, signed, values });
        Some(ConvertedType {
            data_type: SignatureDataType::Named { kind: NamedTypeKind::Enum, category, name: type_name },
            length,
            signed: false,
        })
    }

    /// Converts every record, in order (`processTypes`), so the definitions the program records are all there.
    pub fn convert_all(&mut self) {
        let (min, max) = self.index_range();
        for number in min..max {
            self.convert(number);
        }
    }
}

/// `Enum.isSigned` of an `EnumDataType` (`computeSignedness`): the signedness comes from the values, not from the
/// underlying type. The applicator stores each value masked to the enum's length, so a PDB enum has a negative value
/// only when it is eight bytes wide; a narrower one whose values pass the signed maximum is unsigned and the rest
/// have no signedness, which the decompiler is sent as `enum_uint`.
fn enum_is_signed(length: i32, values: impl Iterator<Item = i64> + Clone) -> bool {
    let Some(min) = values.clone().min() else { return false };
    let Some(max) = values.max() else { return false };
    let max_signed = if length >= 8 { i64::MAX } else { (1i64 << (length.max(1) * 8 - 1)) - 1 };
    max <= max_signed && min < 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::pdb2::pdbreader::pdb_type_records::TypeTable;

    fn organization() -> Arc<DataOrganizationImpl> {
        let mut o = DataOrganizationImpl::get_default_organization(None);
        o.set_pointer_size(8);
        o.set_long_size(4);
        Arc::new(o)
    }

    fn pdb_with(types: TypeTable) -> AbstractPdb {
        AbstractPdb::for_tests(types)
    }

    fn record(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(((body.len() + 2) as u16).to_le_bytes());
        out.extend(kind.to_le_bytes());
        out.extend(body);
        out
    }

    fn stream(records: &[Vec<u8>]) -> Vec<u8> {
        let bytes: Vec<u8> = records.concat();
        let mut out = Vec::new();
        out.extend(20040203u32.to_le_bytes());
        out.extend(56u32.to_le_bytes());
        out.extend(0x1000u32.to_le_bytes());
        out.extend((0x1000 + records.len() as u32).to_le_bytes());
        out.extend((bytes.len() as u32).to_le_bytes());
        out.resize(56, 0);
        out.extend(bytes);
        out
    }

    #[test]
    fn an_enum_is_signed_only_by_a_negative_value() {
        // the applicator masks each value to the enum's length: a one-byte enum of -1, 0, 1 is 255, 0, 1 and unsigned
        assert!(!enum_is_signed(1, [255, 0, 1].into_iter()));
        assert!(!enum_is_signed(4, [0, 1, 2].into_iter()));
        assert!(!enum_is_signed(4, std::iter::empty()));
        // only a value that stays negative (an eight-byte enum) makes it signed
        assert!(enum_is_signed(8, [-1, 0, 1].into_iter()));
    }

    #[test]
    fn the_primitives_take_the_names_of_the_applicator() {
        let pdb = pdb_with(TypeTable::parse(&stream(&[])).unwrap());
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let name = |c: &mut PdbTypeConverter, i: u32| c.convert(i).unwrap().data_type.display_name();
        assert_eq!(name(&mut c, 0x74), "int");
        assert_eq!(name(&mut c, 0x75), "uint");
        assert_eq!(name(&mut c, 0x22), "ulong");
        assert_eq!(name(&mut c, 0x23), "ulong64");
        assert_eq!(name(&mut c, 0x13), "long64");
        assert_eq!(name(&mut c, 0x24), "ulong128");
        assert_eq!(name(&mut c, 0x42), "float10");
        assert_eq!(name(&mut c, 0x43), "float16");
        assert_eq!(name(&mut c, 0x46), "float2");
        assert_eq!(name(&mut c, 0x40), "float");
        assert_eq!(name(&mut c, 0x41), "double");
        assert_eq!(name(&mut c, 0x0), "<NoType>");
        assert_eq!(name(&mut c, 0x603), "void *");
        assert_eq!(name(&mut c, 0x620), "uchar *");
        assert_eq!(c.convert(0x674).unwrap().length, 8);
    }

    #[test]
    fn a_procedure_is_an_anonymous_function_definition_named_for_its_signature() {
        // arglist(int, void*) ; procedure(void, cdecl, arglist)
        let mut arglist = Vec::new();
        arglist.extend(2u32.to_le_bytes());
        arglist.extend(0x74u32.to_le_bytes());
        arglist.extend(0x603u32.to_le_bytes());
        let mut procedure = Vec::new();
        procedure.extend(3u32.to_le_bytes());
        procedure.push(0);
        procedure.push(0);
        procedure.extend(2u16.to_le_bytes());
        procedure.extend(0x1000u32.to_le_bytes());
        let types = TypeTable::parse(&stream(&[record(0x1201, &arglist), record(0x1008, &procedure)])).unwrap();
        let pdb = pdb_with(types);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1001).unwrap();
        assert_eq!(converted.data_type.display_name(), "_func___cdecl_void_int_void_ptr");
        let (category, name, definition) = &c.definitions()[0];
        assert_eq!((category.as_str(), name.as_str()), ("/t.pdb/!_anon_funcs_", "_func___cdecl_void_int_void_ptr"));
        assert!(matches!(definition, NamedTypeDefinition::FunctionDefinition(d) if d.parameters.len() == 2));
    }

    #[test]
    fn a_forward_reference_converts_to_its_definition() {
        // fieldlist(member a:int @0, member b:int @4) ; struct S fwd ; struct S size 8 ; pointer to the forward reference
        let member = |offset: u16, name: &str| {
            let mut m = Vec::new();
            m.extend(0x150du16.to_le_bytes());
            m.extend(0u16.to_le_bytes());
            m.extend(0x74u32.to_le_bytes());
            m.extend(offset.to_le_bytes());
            m.extend(name.as_bytes());
            m.push(0);
            m
        };
        let mut fields = member(0, "a");
        fields.extend(member(4, "b"));
        let composite = |property: u16, field_list: u32, size: u16| {
            let mut b = Vec::new();
            b.extend(0u16.to_le_bytes());
            b.extend(property.to_le_bytes());
            b.extend(field_list.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(size.to_le_bytes());
            b.extend(b"S\0");
            b
        };
        let mut pointer = Vec::new();
        pointer.extend(0x1001u32.to_le_bytes());
        pointer.extend((0x0cu32 | (8 << 13)).to_le_bytes());
        let types = TypeTable::parse(&stream(&[
            record(0x1203, &fields),
            record(0x1505, &composite(0x80, 0, 0)),
            record(0x1505, &composite(0, 0x1000, 8)),
            record(0x1002, &pointer),
        ]))
        .unwrap();
        let pdb = pdb_with(types);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let pointer = c.convert(0x1003).unwrap();
        assert_eq!(pointer.data_type.display_name(), "S *");
        let (_, name, definition) = c.definitions().iter().find(|(_, n, _)| n == "S").unwrap();
        assert_eq!(name, "S");
        let NamedTypeDefinition::Structure(value) = definition else { panic!("not a structure") };
        assert_eq!((value.length, value.components.len()), (8, 2));
        assert_eq!(value.components[1].offset, 4);
    }

    /// `class N::R {}` (record 0x1000, no members), a pointer to it (0x1001), an argument list of one `int` (0x1002), and
    /// an `LF_MFUNCTION` (0x1003) of `class R` returning `int`, `this_pointer` and `attributes` as given.
    fn member_function_types(this_pointer: u32, attributes: u8, convention: u8) -> TypeTable {
        let mut class = Vec::new();
        class.extend(0u16.to_le_bytes());
        class.extend(0u16.to_le_bytes());
        class.extend(0u32.to_le_bytes());
        class.extend(0u32.to_le_bytes());
        class.extend(0u32.to_le_bytes());
        class.extend(4u16.to_le_bytes());
        class.extend(b"N::R\0");
        let mut pointer = Vec::new();
        pointer.extend(0x1000u32.to_le_bytes());
        pointer.extend((0x0cu32 | (8 << 13)).to_le_bytes());
        let mut arglist = Vec::new();
        arglist.extend(1u32.to_le_bytes());
        arglist.extend(0x74u32.to_le_bytes());
        let mut member_function = Vec::new();
        member_function.extend(0x74u32.to_le_bytes());
        member_function.extend(0x1000u32.to_le_bytes());
        member_function.extend(this_pointer.to_le_bytes());
        member_function.push(convention);
        member_function.push(attributes);
        member_function.extend(1u16.to_le_bytes());
        member_function.extend(0x1002u32.to_le_bytes());
        member_function.extend(0u32.to_le_bytes());
        TypeTable::parse(&stream(&[
            record(0x1504, &class),
            record(0x1002, &pointer),
            record(0x1201, &arglist),
            record(0x1009, &member_function),
        ]))
        .unwrap()
    }

    #[test]
    fn a_member_function_is_a_thiscall_definition_filed_under_its_class_which_becomes_a_class() {
        let pdb = pdb_with(member_function_types(0x1001, 0, 0x0b));
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1003).unwrap();
        assert_eq!(converted.data_type.display_name(), "_func___thiscall_int_int");
        let (category, _, definition) = c.definitions().iter().find(|(_, n, _)| n == "_func___thiscall_int_int").unwrap();
        assert_eq!(category, "/t.pdb/N/R/!_anon_funcs_");
        let NamedTypeDefinition::FunctionDefinition(definition) = definition else { panic!("not a function definition") };
        assert_eq!((definition.calling_convention.as_str(), definition.parameters.len()), ("__thiscall", 1));
        // the class and the namespace around it, in the order they are created
        let classes: Vec<_> = c.classes().iter().map(|(path, is_class)| (path.join("::"), *is_class)).collect();
        assert_eq!(classes, vec![("N".to_string(), false), ("N::R".to_string(), true)]);
    }

    #[test]
    fn a_constructor_returns_its_this_pointer_and_a_static_member_function_is_not_a_thiscall() {
        let pdb = pdb_with(member_function_types(0x1001, 0x02, 0x0b));
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1003).unwrap();
        assert_eq!(converted.data_type.display_name(), "_func___thiscall_R_ptr_int");
        // `T_NOTYPE` for the `this` pointer: a static member function, which takes its convention from the record
        let pdb = pdb_with(member_function_types(0, 0, 0));
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1003).unwrap();
        let (_, _, definition) = c.definitions().iter().find(|(_, n, _)| *n == converted.data_type.display_name()).unwrap();
        let NamedTypeDefinition::FunctionDefinition(definition) = definition else { panic!("not a function definition") };
        assert_eq!(definition.calling_convention, "__cdecl");
    }

    /// `struct S { <8 bytes the PDB does not list> int a @8; }` of `size` bytes: field list 0x1000, structure 0x1001.
    fn hole_before_a_member(size: u16, offset: u16) -> TypeTable {
        let mut member = Vec::new();
        member.extend(0x150du16.to_le_bytes());
        member.extend(0u16.to_le_bytes());
        member.extend(0x74u32.to_le_bytes());
        member.extend(offset.to_le_bytes());
        member.extend(b"a\0");
        let mut composite = Vec::new();
        composite.extend(1u16.to_le_bytes());
        composite.extend(0u16.to_le_bytes());
        composite.extend(0x1000u32.to_le_bytes());
        composite.extend(0u32.to_le_bytes());
        composite.extend(0u32.to_le_bytes());
        composite.extend(size.to_le_bytes());
        composite.extend(b"S\0");
        TypeTable::parse(&stream(&[record(0x1203, &member), record(0x1505, &composite)])).unwrap()
    }

    #[test]
    fn a_hole_the_members_leave_is_a_padding_component_when_packing_cannot_make_it() {
        // the vftable pointer's place: a pointer-sized hole before an `int`, in a 16-byte structure
        let pdb = pdb_with(hole_before_a_member(16, 8));
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        c.convert(0x1001).unwrap();
        let (_, _, definition) = c.definitions().iter().find(|(_, n, _)| n == "S").unwrap();
        let NamedTypeDefinition::Structure(value) = definition else { panic!("not a structure") };
        let names: Vec<_> = value.components.iter().map(|c| (c.field_name.clone().unwrap(), c.offset, c.length)).collect();
        assert_eq!(names, vec![("_padding_".to_string(), 0, 8), ("a".to_string(), 8, 4)]);
        assert_eq!(value.components[0].data_type.display_name(), "longlong");
    }

    #[test]
    fn padding_the_default_packing_supplies_is_not_kept() {
        // an `int` at 4 of an 8-byte structure after a hole the alignment of... nothing: the hole is the first four
        // bytes and `int` would sit at 0 packed, so the padding stays; at offset 0 there is no hole at all
        let pdb = pdb_with(hole_before_a_member(4, 0));
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        c.convert(0x1001).unwrap();
        let (_, _, definition) = c.definitions().iter().find(|(_, n, _)| n == "S").unwrap();
        let NamedTypeDefinition::Structure(value) = definition else { panic!("not a structure") };
        assert_eq!(value.components.len(), 1);
    }

    #[test]
    fn a_second_structure_of_a_name_that_differs_is_added_as_a_conflict() {
        let member = |name: &str| {
            let mut m = Vec::new();
            m.extend(0x150du16.to_le_bytes());
            m.extend(0u16.to_le_bytes());
            m.extend(0x74u32.to_le_bytes());
            m.extend(0u16.to_le_bytes());
            m.extend(name.as_bytes());
            m.push(0);
            m
        };
        let composite = |field_list: u32| {
            let mut b = Vec::new();
            b.extend(1u16.to_le_bytes());
            b.extend(0u16.to_le_bytes());
            b.extend(field_list.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(4u16.to_le_bytes());
            b.extend(b"S\0");
            b
        };
        let types = TypeTable::parse(&stream(&[
            record(0x1203, &member("a")),
            record(0x1203, &member("b")),
            record(0x1505, &composite(0x1000)),
            record(0x1505, &composite(0x1001)),
            record(0x1505, &composite(0x1000)),
        ]))
        .unwrap();
        let pdb = pdb_with(types);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        assert_eq!(c.convert(0x1002).unwrap().data_type.display_name(), "S");
        assert_eq!(c.convert(0x1003).unwrap().data_type.display_name(), "S.conflict");
        // the same as the first: the first
        assert_eq!(c.convert(0x1004).unwrap().data_type.display_name(), "S");
        assert_eq!(c.definitions().iter().filter(|(_, n, _)| n.starts_with("S")).count(), 2);
    }

    #[test]
    fn a_forward_reference_nothing_defines_is_added_as_a_conflict_of_the_defined_structure_of_its_name() {
        let mut member = Vec::new();
        member.extend(0x150du16.to_le_bytes());
        member.extend(0u16.to_le_bytes());
        member.extend(0x74u32.to_le_bytes());
        member.extend(0u16.to_le_bytes());
        member.extend(b"a\0");
        let composite = |property: u16, field_list: u32, size: u16| {
            let mut b = Vec::new();
            b.extend(0u16.to_le_bytes());
            b.extend(property.to_le_bytes());
            b.extend(field_list.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b.extend(size.to_le_bytes());
            b.extend(b"S\0");
            b
        };
        // fieldlist, forward S, S, forward S (the second declaration pairs with nothing)
        let types = TypeTable::parse(&stream(&[
            record(0x1203, &member),
            record(0x1505, &composite(0x80, 0, 0)),
            record(0x1505, &composite(0, 0x1000, 4)),
            record(0x1505, &composite(0x80, 0, 0)),
        ]))
        .unwrap();
        let pdb = pdb_with(types);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        c.convert_all();
        // DEFAULT_HANDLER: the declaration is an empty `S.conflict`, the defined `S` stays as it is
        let rows: Vec<_> = c.definitions().iter().filter(|(_, n, _)| n == "S").collect();
        assert_eq!(rows.len(), 1);
        let NamedTypeDefinition::Structure(value) = &rows[0].2 else { panic!("not a structure") };
        assert_eq!((value.length, value.components.len()), (4, 1));
        let rows: Vec<_> = c.definitions().iter().filter(|(_, n, _)| n == "S.conflict").collect();
        assert_eq!(rows.len(), 1);
        let NamedTypeDefinition::Structure(value) = &rows[0].2 else { panic!("not a structure") };
        assert_eq!((value.length, value.components.len()), (0, 0));
    }

    /// A forward-referenced struct `N` (record 0x1000, scoped, with a unique name) and the pointer record 0x1001 of
    /// `mode` to `target` with `size` bytes, `attributes` and, for a member pointer, the class 0x1000.
    fn pointer_types(mode: u32, size: u32, target: u32, member_pointer_type: u16) -> AbstractPdb {
        let mut composite = Vec::new();
        composite.extend(0u16.to_le_bytes());
        composite.extend(0x0380u16.to_le_bytes());
        composite.extend(0u32.to_le_bytes());
        composite.extend(0u32.to_le_bytes());
        composite.extend(0u32.to_le_bytes());
        composite.extend(0u16.to_le_bytes());
        composite.extend(b"ns::N\0_ZTSN2ns1NE\0");
        let mut pointer = Vec::new();
        pointer.extend(target.to_le_bytes());
        // const (bit 10), the mode (bits 5..8), the size (bits 13..19) and `ptr64` (12)
        pointer.extend((12 | (mode << 5) | (1 << 10) | (size << 13)).to_le_bytes());
        if mode == 2 || mode == 3 {
            pointer.extend(0x1000u32.to_le_bytes());
            pointer.extend(member_pointer_type.to_le_bytes());
        }
        pdb_with(TypeTable::parse(&stream(&[record(0x1505, &composite), record(0x1002, &pointer)])).unwrap())
    }

    #[test]
    fn a_pointer_to_a_data_member_is_a_structure_named_for_the_hash_of_its_text() {
        // the text is `int ::* <pdm32_vbase>const  struct ns::N<0,fwdref scoped hasuniquename>{}  `
        let hash = java_string_hash_code("int ::* <pdm32_vbase>const  struct ns::N<0,fwdref scoped hasuniquename>{}  ");
        let pdb = pointer_types(2, 8, 0x74, 4);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1001).unwrap();
        assert_eq!(converted.data_type.display_name(), format!("pdm_{hash:08x}"));
        assert_eq!(converted.length, 8);
        let (category, name, definition) = c.definitions().iter().find(|(_, n, _)| n.starts_with("pdm_")).unwrap();
        // filed in the internals of the class containing the member
        assert_eq!((category.as_str(), name.as_str()), ("/t.pdb/ns/N/!internals", format!("pdm_{hash:08x}").as_str()));
        assert!(matches!(definition, NamedTypeDefinition::Structure(v) if v.length == 8 && v.components.is_empty()));
    }

    #[test]
    fn a_pointer_to_a_member_function_is_named_pmf() {
        let pdb = pointer_types(3, 16, 0x74, 8);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1001).unwrap();
        assert!(converted.data_type.display_name().starts_with("pmf_"));
        assert_eq!(converted.length, 16);
    }

    #[test]
    fn a_pointer_wider_than_eight_bytes_is_a_stub_structure_among_the_anonymous_types() {
        let pdb = pointer_types(0, 16, 0x1000, 0);
        let mut c = PdbTypeConverter::new(&pdb, "t.pdb", organization());
        let converted = c.convert(0x1001).unwrap();
        assert_eq!(converted.data_type.display_name(), "StubPtr128_far64*_To_ns::N");
        assert_eq!(converted.length, 16);
        let (category, ..) = c.definitions().iter().find(|(_, n, _)| n.starts_with("StubPtr")).unwrap();
        assert_eq!(category, "/t.pdb/!_anon_types_");
    }
}
