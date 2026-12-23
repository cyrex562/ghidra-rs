//! Port of `ghidra.app.util.bin.format.dwarf.DWARFDataTypeImporter`: converts DWARF debug entries
//! to data types.
//!
//! The result of a conversion is a [`DWARFType`]: the type as a function signature holds it (see
//! [`DWARFDataTypeManager`]'s docs) and its length. A new importer is made for each type the
//! manager is asked for; the types it converts on the way are recorded in the manager, so a
//! DIE converts once.
//!
//! # Supported DIEs
//!
//! Pointers and references, base types, typedefs (including the elision of a typedef that has the
//! name of its target, and the folding of a typedef of a base type into the base type's
//! conversion), the `const`/`volatile`/`restrict`/`shared`/`atomic` qualifiers (which convert
//! to the type they qualify), unspecified types, arrays (a nested array per dimension), and
//! subroutine types (function definitions, named `_func_<return>_<parameters>` when anonymous).
//!
//! # Not ported
//!
//! Structures (members, bit-fields, base classes), unions (their members at offset 0) and enumerations (with
//! their enumerators, without Java's merging of same-named enums) are recorded with their bodies; a declaration,
//! packing and `mergeEnumValues` are not ported. The same
//! goes for pointers to members' offset typedefs' targets and the `DW_LANG_Go` function pointer
//! special cases.

use std::cell::RefCell;
use std::collections::HashMap;

use crate::app::util::data_type_naming_util::generate_mangled_signature;
use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::attribs::dwarf_numeric_attribute::DWARFNumericAttribute;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_data_type_manager::{DWARFDataTypeManager, DWARFType};
use crate::format::dwarf::dwarf_encoding::DWARFEncoding;
use crate::format::dwarf::dwarf_name::DWARFName;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_source_info::DWARFSourceInfo;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_util;
use crate::program::model::data::function_definition_value::{
    BitFieldValue, ComponentValue, CompositeValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind,
    ParameterValue, SignatureDataType,
};
use crate::program::model::data::named_type_conflict::{is_provisional, plain_category, PendingTypes, PROVISIONAL_MARK};
use crate::util::msg::Msg;

/// `CompilerSpec.CALLING_CONVENTION_thiscall`.
const CALLING_CONVENTION_THISCALL: &str = "__thiscall";

/// `fixupDataTypeInconsistencies`: a function definition as a parameter type is a pointer to it.
fn fixup_data_type_inconsistencies(dwarf_dtm: &DWARFDataTypeManager, data_type: Option<DWARFType>) -> Option<DWARFType> {
    let data_type = data_type?;
    Some(if data_type.is_function_definition() { dwarf_dtm.get_ptr_to(&data_type, -1) } else { data_type })
}

/// `BitFieldDataType.isValidBaseDataType`: an integer, boolean or enumeration type.
fn is_valid_bit_field_base(data_type: &SignatureDataType) -> bool {
    match data_type {
        SignatureDataType::BuiltIn(name) => {
            let name = name.as_str();
            matches!(
                name,
                "char" | "uchar" | "schar" | "wchar_t" | "wchar16" | "wchar32" | "short" | "ushort" | "int" | "uint" | "long"
                    | "ulong" | "longlong" | "ulonglong" | "bool" | "sbyte" | "byte" | "word" | "sword" | "dword" | "sdword"
                    | "qword" | "sqword"
            ) || name.starts_with("int") && name.ends_with("_t")
                || name.starts_with("uint") && name.ends_with("_t")
        }
        SignatureDataType::Named { kind, .. } => *kind == NamedTypeKind::Enum,
        _ => false,
    }
}

/// `BitFieldDataType.isValidBaseDataType`: a typedef is looked through to its base type first, so a bit-field of
/// libc++'s `size_type` (a typedef of `unsigned long`) is valid.
fn is_valid_bit_field_base_through_typedefs(
    typedef_target: &dyn Fn(&str, &str) -> Option<SignatureDataType>,
    data_type: &SignatureDataType,
) -> bool {
    let mut current = data_type.clone();
    for _ in 0..64 {
        let SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } = &current else { break };
        let Some(target) = typedef_target(category, name) else { return false };
        current = target;
    }
    is_valid_bit_field_base(&current)
}

/// Converts DWARF debug entries to data types. See the module docs.
pub struct DWARFDataTypeImporter<'p> {
    prog: &'p DWARFProgram,
    dwarf_dtm: &'p DWARFDataTypeManager,
    /// Offsets of the DIEs being converted, to stop loops in the types.
    recursion_tracking_offset_to_loop_count: RefCell<HashMap<u64, i32>>,
    /// The types made in this session, which are committed to the data type manager together.
    session: RefCell<Session>,
}

/// The types a [`DWARFDataTypeImporter`] has made and not committed: Java's `impl` data types
/// (`DWARFDataType`, `dieOffsetToDataTypeMap`), which `DataTypeManagerDB.resolve` turns into the
/// manager's types all at once, in a graph. See [`DWARFDataTypeManager::commit_import_session`].
#[derive(Default)]
struct Session {
    next_id: u32,
    /// The structures, unions, typedefs and function definitions made, by provisional category path
    /// and name.
    pending: PendingTypes,
    /// `dieOffsetToDataTypeMap`: the type each DIE converted to in this session, and the source
    /// file and line of the DIE.
    by_offset: HashMap<u64, (DWARFType, Option<DWARFSourceInfo>)>,
}

impl<'p> DWARFDataTypeImporter<'p> {
    /// `DWARFDataTypeImporter(DWARFProgram, DWARFDataTypeManager)`.
    pub fn new(prog: &'p DWARFProgram, dwarf_dtm: &'p DWARFDataTypeManager) -> Self {
        DWARFDataTypeImporter {
            prog,
            dwarf_dtm,
            recursion_tracking_offset_to_loop_count: RefCell::new(HashMap::new()),
            session: RefCell::new(Session::default()),
        }
    }

    fn track_recursion(&self, id: u64, delta: i32) -> bool {
        let mut counts = self.recursion_tracking_offset_to_loop_count.borrow_mut();
        let count = counts.get(&id).copied().unwrap_or(0) + delta;
        if count == 3 {
            Msg::error("DWARFDataTypeImporter", &format!("Recursive loop in datatype detected at {id:x}"));
            return false;
        }
        counts.insert(id, count);
        true
    }

    /// `DWARFDataTypeManager.doGetDataType`: converts the DIE to a type and commits the types made
    /// on the way to the data type manager (`DataTypeManagerDB.resolve` with the DWARF conflict
    /// handler), `None` if there is a problem with the DWARF data. The type has the names the
    /// manager gave the types it holds.
    pub fn import_data_type(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let root = self.get_data_type(diea)?;
        let session = self.session.take();
        let entries = session.by_offset.into_iter().map(|(offset, (data_type, dsi))| (offset, data_type, dsi)).collect();
        Some(self.dwarf_dtm.commit_import_session(session.pending, entries, root))
    }

    /// The type a DIE converted to in this session (`dieOffsetToDataTypeMap`).
    fn session_type(&self, offset: u64) -> Option<DWARFType> {
        self.session.borrow().by_offset.get(&offset).map(|(data_type, _)| data_type.clone())
    }

    /// `recordTempDataType`: records the type a DIE converted to in this session.
    fn record(&self, offset: u64, data_type: DWARFType, dsi: Option<DWARFSourceInfo>) {
        self.session.borrow_mut().by_offset.insert(offset, (data_type, dsi));
    }

    /// A named type of this session: its definition is held until the session is committed, and the
    /// type is named by a provisional category path (see [`PROVISIONAL_MARK`]).
    fn new_pending(&self, kind: NamedTypeKind, dni: &DWARFName, length: i32, definition: NamedTypeDefinition) -> DWARFType {
        let named = Self::named(kind, dni, length);
        let SignatureDataType::Named { category, name, .. } = &named.data_type else { return named };
        self.new_pending_in(kind, category, name, length, definition)
    }

    /// [`new_pending`](Self::new_pending) of the type of this category path and name.
    fn new_pending_in(&self, kind: NamedTypeKind, category: &str, name: &str, length: i32, definition: NamedTypeDefinition) -> DWARFType {
        let mut session = self.session.borrow_mut();
        session.next_id += 1;
        let category = format!("{category}{PROVISIONAL_MARK}{}", session.next_id);
        session.pending.insert((category.clone(), name.to_string()), definition);
        DWARFType::new(SignatureDataType::Named { kind, category, name: name.to_string() }, length)
    }

    /// Gives the pending type its definition (the stub of a structure is made first, then filled in).
    fn set_pending(&self, data_type: &DWARFType, definition: NamedTypeDefinition) {
        if let SignatureDataType::Named { category, name, .. } = &data_type.data_type {
            self.session.borrow_mut().pending.insert((category.clone(), name.clone()), definition);
        }
    }

    /// The type the typedef `name` of `category` stands for, in this session or in the manager.
    fn typedef_target(&self, category: &str, name: &str) -> Option<SignatureDataType> {
        if is_provisional(category) {
            return match self.session.borrow().pending.get(&(category.to_string(), name.to_string())) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => Some(target.clone()),
                _ => None,
            };
        }
        self.dwarf_dtm.typedef_target(category, name)
    }

    /// The length of the defined structure or union `name` of `category`, in this session or in the manager.
    fn defined_composite_length(&self, category: &str, name: &str) -> Option<i32> {
        let in_session = self.session.borrow().pending.iter().find_map(|((c, n), definition)| match definition {
            NamedTypeDefinition::Structure(body) | NamedTypeDefinition::Union(body)
                if n == name && plain_category(c) == category && body.length > 0 =>
            {
                Some(body.length)
            }
            _ => None,
        });
        in_session.or_else(|| self.dwarf_dtm.defined_composite_length(category, name))
    }

    /// `getUnpaddedDataTypeLength`: the real length of a type, without the trailing padding of a structure
    /// (the end of its last defined component), so that a derived class's members may sit in the padding of its
    /// base class.
    fn unpadded_data_type_length(&self, data_type: &DWARFType) -> i32 {
        let mut target = data_type.data_type.clone();
        for _ in 0..16 {
            match &target {
                SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => {
                    match self.typedef_target(category, name) {
                        Some(next) => target = next,
                        None => break,
                    }
                }
                _ => break,
            }
        }
        if let SignatureDataType::Named { kind: NamedTypeKind::Structure, category, name } = &target {
            let in_session = self.session.borrow().pending.iter().find_map(|((c, n), definition)| match definition {
                NamedTypeDefinition::Structure(body) if n == name && plain_category(c) == plain_category(category) => {
                    Some(body.clone())
                }
                _ => None,
            });
            let body = in_session.or_else(|| self.dwarf_dtm.defined_structure_body(category, name));
            if let Some(last) = body.and_then(|body| body.components.iter().max_by_key(|c| c.offset).cloned()) {
                return last.offset + last.length;
            }
        }
        data_type.length.max(0)
    }

    /// `shouldReuseAlreadyImportedDT`: a type the manager holds from another session is reused unless it
    /// is a structure or union with no definition, so a later definition of it gets a chance.
    fn should_reuse_already_imported(&self, data_type: &DWARFType) -> bool {
        match &data_type.data_type {
            SignatureDataType::Named { kind: NamedTypeKind::Structure | NamedTypeKind::Union, category, name } => {
                !self.dwarf_dtm.is_not_yet_defined(category, name)
            }
            _ => true,
        }
    }

    /// `getDataType(DIEAggregate, DWARFDataType)`: converts the DIE to a type, `None` (the
    /// caller's default) if there is a problem with the DWARF data. A DIE already converted by
    /// this program converts to the same type.
    pub fn get_data_type(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        // a datatype that has already been constructed for this DIEA is reused: first one of this
        // session, then one imported in a different session
        if let Some(result) = self.session_type(diea.get_offset()) {
            return Some(result);
        }
        if let Some(result) = self.dwarf_dtm.get_cached_data_type(diea.get_offset()) {
            if self.should_reuse_already_imported(&result) {
                return Some(result);
            }
        }
        if !self.track_recursion(diea.get_offset(), 1) {
            return None;
        }
        let tag = diea.get_tag().unwrap_or(DWARFTag::DwTagUnknown);
        let result = match tag {
            DWARFTag::DwTagPointerType | DWARFTag::DwTagReferenceType | DWARFTag::DwTagRvalueReferenceType => {
                self.make_data_type_for_pointer(diea)
            }
            DWARFTag::DwTagPtrToMemberType => self.make_data_type_for_ptr_to_member_type(diea),
            DWARFTag::DwTagBaseType => self.make_data_type_for_base_type(diea),
            DWARFTag::DwTagTypedef => self.make_data_type_for_typedef(diea),
            DWARFTag::DwTagUnspecifiedType => Some(self.make_data_type_for_unspecified_type(diea)),
            DWARFTag::DwTagConstType
            | DWARFTag::DwTagVolatileType
            | DWARFTag::DwTagRestrictType
            | DWARFTag::DwTagSharedType
            | DWARFTag::DwTagApplePtrauthType
            | DWARFTag::DwTagAtomicType => self.make_data_type_for_const(diea),
            DWARFTag::DwTagEnumerationType => Some(self.make_data_type_for_enum(diea)),
            DWARFTag::DwTagArrayType => self.make_data_type_for_array(diea),
            DWARFTag::DwTagStructureType | DWARFTag::DwTagClassType | DWARFTag::DwTagUnionType => {
                Some(self.make_data_type_for_struct(diea))
            }
            DWARFTag::DwTagSubroutineType => self.make_data_type_for_function_definition(diea),
            _ => {
                Msg::warn("DWARFDataTypeImporter", &format!("Unsupported datatype in die: {diea}"));
                None
            }
        };
        self.track_recursion(diea.get_offset(), -1);
        if let Some(result) = &result {
            // store mapping info for this datatype
            self.record(diea.get_offset(), result.clone(), DWARFSourceInfo::create(diea));
        }
        result
    }

    fn get_type_or_void(&self, diea: Option<DIEAggregate<'_>>) -> DWARFType {
        diea.and_then(|d| self.get_data_type(&d)).unwrap_or_else(|| self.dwarf_dtm.get_void_type())
    }

    /// A named type of the category the DWARF name files it under.
    fn named(kind: NamedTypeKind, dni: &DWARFName, length: i32) -> DWARFType {
        let category = dni
            .as_data_type_path()
            .map(|(category, _)| category.get_path())
            .unwrap_or_else(|| dni.as_category_path().get_path());
        DWARFType::new(SignatureDataType::Named { kind, category, name: dni.get_name() }, length)
    }

    /// `makeDataTypeForFunctionDefinition`: a function definition built from a
    /// `DW_TAG_subroutine_type`; an anonymous one is named for its signature.
    fn make_data_type_for_function_definition(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let mut dni = self.prog.get_name(diea);
        let return_type = self.get_type_or_void(diea.get_type_ref());
        let mut found_this_param = false;
        let mut params = Vec::new();
        for param_diea in diea.get_function_param_list() {
            let param_dt = self.get_data_type_opt(param_diea.get_type_ref());
            let dt = fixup_data_type_inconsistencies(self.dwarf_dtm, param_dt);
            let Some(dt) = dt.filter(|dt| dt.length > 0) else {
                Msg::error(
                    "DWARFDataTypeImporter",
                    &format!("Bad function parameter type for {}", dni.as_category_path().get_path()),
                );
                return None;
            };
            params.push(dt.data_type);
            found_this_param |= dwarf_util::is_this_param(&param_diea);
        }
        let has_no_return = diea.get_bool(DWARFAttributeId::DwAtNoreturn, false);
        let has_var_args = !diea.get_children(DWARFTag::DwTagUnspecifiedParameters).is_empty();
        let calling_convention = found_this_param.then_some(CALLING_CONVENTION_THISCALL);
        if dni.is_anon() {
            let mangled_name = generate_mangled_signature(&return_type.data_type, &params, has_no_return, calling_convention, has_var_args);
            dni = dni.replace_name(&mangled_name, dni.get_original_name());
        }
        // a function definition has no length of its own: a pointer to one is what is used
        let plain = Self::named(NamedTypeKind::FunctionDefinition, &dni, 1);
        let SignatureDataType::Named { category, name, .. } = &plain.data_type else { return None };
        let definition = NamedTypeDefinition::FunctionDefinition(FunctionDefinitionValue {
            name: name.clone(),
            category: category.clone(),
            comment: None,
            return_type: return_type.data_type.clone(),
            parameters: params
                .iter()
                .map(|p| ParameterValue { name: String::new(), data_type: p.clone(), comment: None })
                .collect(),
            has_var_args,
            has_no_return,
            calling_convention: calling_convention.unwrap_or("default").to_string(),
        });
        let result = self.new_pending(NamedTypeKind::FunctionDefinition, &dni, 1, definition);
        Some(result)
    }

    fn get_data_type_opt(&self, diea: Option<DIEAggregate<'_>>) -> Option<DWARFType> {
        diea.and_then(|d| self.get_data_type(&d))
    }

    /// `makeDataTypeForBaseType`.
    fn make_data_type_for_base_type(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let dni = self.prog.get_name(diea);
        self.make_named_base_type(&dni, diea)
    }

    fn make_named_base_type(&self, dni: &DWARFName, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let dwarf_size = diea.parse_int(DWARFAttributeId::DwAtByteSize, 0).ok()?;
        let dwarf_encoding = diea.get_unsigned_long(DWARFAttributeId::DwAtEncoding, -1) as i32;
        let is_big_endian = self.prog.is_big_endian();
        if diea.has_attribute(DWARFAttributeId::DwAtBitSize) {
            Msg::warn(
                "DWARFDataTypeImporter",
                &format!(
                    "Warning: Base type bit size and bit offset not currently handled for data type {dni}, DIE {}",
                    diea.get_hex_offset()
                ),
            );
        }
        let explicit_size = false;
        Some(self.dwarf_dtm.get_base_type(
            dni.get_original_name(),
            dwarf_size,
            dwarf_encoding,
            is_big_endian,
            explicit_size,
            self.prog.get_import_options().special_case_sized_base_types,
        ))
    }

    /// The side effect of `DWARFDataTypeManager.doGetDataType` for a typedef of a base type that
    /// `DataTypeUtilities.getTypedefReplacement` replaces with a BuiltIn (a typedef named as the
    /// builtin is: `intptr_t`, `uintptr_t`, `int32_t`, ...). The result is not a database object,
    /// so the `DataTypeGraphComparator` callback caches every offset of the `DWARFDataType`, and
    /// that is the offset of the *base type* DIE: from here on the base type (`long`) converts to
    /// the builtin (`intptr_t`), overwriting what it converted to before. A typedef that stays a
    /// typedef (`size_t`, `__int64_t`) is a database object and is not remapped.
    fn remap_base_type_to_builtin_typedef(&self, typedef_dni: &DWARFName, base: &DIEAggregate<'_>, result: &DWARFType) {
        let Some(name) = typedef_dni.get_original_name() else { return };
        let sizes = self.dwarf_dtm.sizes();
        // (length of the builtin, whether it is signed; `None` for a character type of either)
        let (length, signed) = match name {
            "int8_t" => (1, Some(true)),
            "uint8_t" => (1, Some(false)),
            "int16_t" => (2, Some(true)),
            "uint16_t" => (2, Some(false)),
            "int32_t" => (4, Some(true)),
            "uint32_t" => (4, Some(false)),
            "int64_t" => (8, Some(true)),
            "uint64_t" => (8, Some(false)),
            "intptr_t" => (sizes.pointer, Some(true)),
            "uintptr_t" => (sizes.pointer, Some(false)),
            "wchar_t" => (sizes.wide_char, None),
            "char16_t" => (2, None),
            "char32_t" => (4, None),
            _ => return,
        };
        if result.length != length {
            return;
        }
        if let Some(signed) = signed {
            // `getValidReplacement`: an integer builtin replaces a typedef of an integer of its signedness
            let encoding = base.get_unsigned_long(DWARFAttributeId::DwAtEncoding, -1) as i32;
            let base_signed = if encoding == DWARFEncoding::Signed.value() as i32 || encoding == DWARFEncoding::SignedChar.value() as i32 {
                true
            } else if encoding == DWARFEncoding::Unsigned.value() as i32 || encoding == DWARFEncoding::UnsignedChar.value() as i32 {
                false
            } else {
                return;
            };
            if base_signed != signed {
                return;
            }
        }
        self.record(base.get_offset(), result.clone(), None);
    }

    /// `makeDataTypeForConst`: a simple passthru; the type this qualifier applies to.
    fn make_data_type_for_const(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        Some(self.get_type_or_void(diea.get_type_ref()))
    }

    /// `makeDataTypeForEnum`: the named enum type (see the module docs).
    fn make_data_type_for_enum(&self, diea: &DIEAggregate<'_>) -> DWARFType {
        let dni = self.prog.get_name(diea);
        let mut enum_size = diea.get_unsigned_long(DWARFAttributeId::DwAtByteSize, -1);
        if enum_size == 0 {
            Msg::warn(
                "DWARFDataTypeImporter",
                &format!("Enum {}[DWARF DIE {}] has a size of 0, forcing to 1", dni.get_namespace_path(), diea.get_hex_offset()),
            );
            enum_size = 1;
        }
        if enum_size == -1 {
            Msg::warn(
                "DWARFDataTypeImporter",
                &format!(
                    "Enum {}[DWARF DIE {}] does not have a size specified, forcing to 1",
                    dni.get_namespace_path(),
                    diea.get_hex_offset()
                ),
            );
            enum_size = 1;
        }
        let result = Self::named(NamedTypeKind::Enum, &dni, enum_size as i32);
        if let SignatureDataType::Named { category, name, .. } = &result.data_type {
            // `populateStubEnum`: the enumerators with a value (signedness hint: unsigned); a name
            // added a second time with another value is refused
            let mut values: Vec<(String, i64)> = Vec::new();
            for child_entry in diea.get_children(DWARFTag::DwTagEnumerator) {
                let Some(child) = self.prog.get_die_container().get_aggregate_at(child_entry.get_offset()) else { continue };
                let Some(value_name) = child.get_name() else { continue };
                let Some(value) = child.find_value::<DWARFNumericAttribute>(DWARFAttributeId::DwAtConstValue) else { continue };
                let value = value.get_value_with_signedness_hint(false);
                match values.iter().find(|(n, _)| *n == value_name) {
                    Some(_) => {}
                    None => values.push((value_name, value)),
                }
            }
            values.sort();
            let signed = values.iter().any(|(_, v)| *v < 0);
            self.dwarf_dtm.record_named_type(
                category,
                name,
                NamedTypeDefinition::Enum { length: enum_size as i32, signed, values },
            );
        }
        result
    }

    /// `makeDataTypeForStruct`: the named structure or union type (see the module docs).
    fn make_data_type_for_struct(&self, diea: &DIEAggregate<'_>) -> DWARFType {
        let dni = self.prog.get_name(diea);
        let mut struct_size = diea.get_unsigned_long(DWARFAttributeId::DwAtByteSize, 0);
        if struct_size > i32::MAX as i64 || struct_size < 0 {
            Msg::error(
                "DWARFDataTypeImporter",
                &format!(
                    "Large DWARF structure encountered, substituting empty struct for {dni}, size: {struct_size} at DIE {}",
                    diea.get_hex_offset()
                ),
            );
            struct_size = 0;
        }
        let kind = if diea.get_tag() == Some(DWARFTag::DwTagUnionType) { NamedTypeKind::Union } else { NamedTypeKind::Structure };
        let is_declaration = diea.get_bool(DWARFAttributeId::DwAtDeclaration, false);
        let mut length = struct_size as i32;
        if struct_size == 0 && is_declaration {
            // a declaration is resolved to the defined type of its name (the DWARF conflict handler uses the
            // existing type for an empty one), so a member of this type has that type's size
            if let SignatureDataType::Named { category, name, .. } = &Self::named(kind, &dni, 0).data_type {
                if let Some(defined) = self.defined_composite_length(category, name) {
                    length = defined;
                }
            }
        }
        // the stub is made first, empty, so a member that points back to the structure finds it
        // (`dieOffsetToDataTypeMap`); the fields are filled in after (`finishStruct`)
        let empty = CompositeValue { length: struct_size as i32, alignment: 1, components: Vec::new() };
        let stub = if kind == NamedTypeKind::Union { NamedTypeDefinition::Union(empty) } else { NamedTypeDefinition::Structure(empty) };
        let result = self.new_pending(kind, &dni, length, stub);
        if kind == NamedTypeKind::Union && !is_declaration {
            self.record(diea.get_offset(), result.clone(), DWARFSourceInfo::create(diea));
            let body = self.populate_stub_union(diea);
            self.set_pending(&result, NamedTypeDefinition::Union(body));
        }
        if kind == NamedTypeKind::Structure && struct_size > 0 {
            self.record(diea.get_offset(), result.clone(), DWARFSourceInfo::create(diea));
            if let Some(body) = self.populate_stub_struct(diea, struct_size as i32) {
                self.set_pending(&result, NamedTypeDefinition::Structure(body));
            }
        }
        result
    }

    /// `populateStubStruct`: the fields of a structure. The members that have storage
    /// (`DW_TAG_member` without `DW_AT_external`) go in first, then the base classes
    /// (`DW_TAG_inheritance`, named `super_<type name>` when the DIE has no name), because an empty
    /// base class's offset can conflict with the first member's and the member wins. Each is
    /// placed at its `DW_AT_data_member_location`, named `field_<n>` when it has no name. A member
    /// whose type cannot be converted or whose location cannot be read is left out, as is one that
    /// does not fit in the structure or overlaps one placed before it, as Java leaves them out.
    /// A bit-field becomes a bit-field component in the minimal bytes holding its bits; `None` for a
    /// declaration, which keeps no body.
    fn populate_stub_struct(&self, diea: &DIEAggregate<'_>, struct_size: i32) -> Option<CompositeValue> {
        if diea.get_bool(DWARFAttributeId::DwAtDeclaration, false) {
            return None;
        }
        let mut components: Vec<ComponentValue> = Vec::new();
        // the full length of the type of each component (by offset), when it was placed shorter
        let mut full_lengths: std::collections::HashMap<i32, i32> = std::collections::HashMap::new();
        for tag in [DWARFTag::DwTagMember, DWARFTag::DwTagInheritance] {
            for child_entry in diea.get_children(tag) {
                let child = self.prog.get_die_container().get_aggregate_at(child_entry.get_offset())?;
                // skip static member vars as they do not have storage in the structure
                if child.has_attribute(DWARFAttributeId::DwAtExternal) {
                    continue;
                }
                let Some(member_type) = self.get_data_type_opt(child.get_type_ref()) else {
                    Msg::error(
                        "DWARFDataTypeImporter",
                        &format!("Failed to get data type for struct field: {}", child.get_hex_offset()),
                    );
                    continue;
                };
                let Some(member_type) = fixup_data_type_inconsistencies(self.dwarf_dtm, Some(member_type)) else { continue };
                let member_name = child.get_name().unwrap_or_else(|| {
                    if tag == DWARFTag::DwTagInheritance {
                        match &member_type.data_type {
                            SignatureDataType::Named { name, .. } | SignatureDataType::BuiltIn(name) => format!("super_{name}"),
                            _ => format!("field_{}", components.len()),
                        }
                    } else {
                        format!("field_{}", components.len())
                    }
                });
                let has_member_offset = child.has_attribute(DWARFAttributeId::DwAtDataMemberLocation);
                let mut offset = 0;
                if has_member_offset {
                    let Ok(parsed) = child.parse_data_member_offset(DWARFAttributeId::DwAtDataMemberLocation, 0) else { continue };
                    offset = parsed;
                }
                if child.has_attribute(DWARFAttributeId::DwAtBitSize) {
                    let big_endian = self.dwarf_dtm.is_big_endian();
                    let bit_size = child.parse_int(DWARFAttributeId::DwAtBitSize, -1).ok()?;
                    if !is_valid_bit_field_base_through_typedefs(&|category, name| self.typedef_target(category, name), &member_type.data_type) {
                        continue;
                    }
                    let container_len = if has_member_offset {
                        let byte_size = child.parse_int(DWARFAttributeId::DwAtByteSize, -1).ok()?;
                        if byte_size <= 0 { member_type.length } else { byte_size }
                    } else {
                        struct_size
                    };
                    let container_bit_len = container_len * 8;
                    let data_bit_offset = child.parse_int(DWARFAttributeId::DwAtDataBitOffset, -1).ok()?;
                    let (bit_offset, ghidra_bit_offset) = if data_bit_offset == -1 {
                        // the previous DWARF version's `DW_AT_bit_offset`, counted from the most significant bit
                        let bit_offset = child.parse_int(DWARFAttributeId::DwAtBitOffset, -1).ok()?;
                        (bit_offset, container_bit_len - bit_offset - bit_size)
                    } else {
                        // the bit offset counted from the container's first byte, as Ghidra counts it from the
                        // least significant bit: a big endian container's first byte is its most significant
                        let from_start = data_bit_offset - offset * 8;
                        (data_bit_offset, if big_endian { container_bit_len - from_start - bit_size } else { from_start })
                    };
                    if bit_offset < 0 || ghidra_bit_offset < 0 || ghidra_bit_offset >= container_bit_len || bit_size <= 0 {
                        continue;
                    }
                    // the component sits in the minimal storage holding the field's bits
                    // (`StructureDataType.insertBitFieldAt`: the byte of the least significant bit counted from the
                    // container's start, or from its end for a big endian one)
                    let in_byte_offset = ghidra_bit_offset % 8;
                    let storage = (in_byte_offset + bit_size + 7) / 8;
                    let component_offset = if big_endian {
                        offset + container_len - (bit_size + ghidra_bit_offset + 7) / 8
                    } else {
                        offset + ghidra_bit_offset / 8
                    };
                    if component_offset + storage > struct_size {
                        continue;
                    }
                    // a bit-field overlaps only another bit-field's bytes
                    if components
                        .iter()
                        .any(|c| c.bit_field.is_none() && component_offset < c.offset + c.length && c.offset < component_offset + storage)
                    {
                        continue;
                    }
                    components.push(ComponentValue {
                        ordinal: 0,
                        offset: component_offset,
                        field_name: Some(member_name),
                        data_type: member_type.data_type,
                        length: storage,
                        bit_field: Some(BitFieldValue { bit_offset: in_byte_offset, bit_size }),
                    });
                    continue;
                }
                let full_length = member_type.length;
                let length = self.unpadded_data_type_length(&member_type);
                if length <= 0 || offset + length > struct_size {
                    continue;
                }
                if components.iter().any(|c| offset < c.offset + c.length && c.offset < offset + length) {
                    continue;
                }
                full_lengths.insert(offset, full_length);
                components.push(ComponentValue {
                    ordinal: 0,
                    offset,
                    field_name: Some(member_name),
                    data_type: member_type.data_type,
                    length,
                    bit_field: None,
                });
            }
        }
        components.sort_by_key(|c| c.offset);
        // `removeUneededStructMemberShrinkage`: a component placed shorter than its type gets its full length back
        // when there is room before the next component (or the end of the structure)
        let next_offsets: Vec<i32> =
            (0..components.len()).map(|i| components.get(i + 1).map_or(struct_size, |next| next.offset)).collect();
        for (component, next_offset) in components.iter_mut().zip(next_offsets) {
            if component.bit_field.is_some() {
                continue;
            }
            let Some(&full) = full_lengths.get(&component.offset) else { continue };
            let empty_space_between = next_offset - (component.offset + component.length);
            if component.length < full && empty_space_between > 0 {
                component.length = (next_offset - component.offset).min(full);
            }
        }
        for (i, component) in components.iter_mut().enumerate() {
            component.ordinal = i as i32;
        }
        Some(CompositeValue { length: struct_size, alignment: 1, components })
    }

    /// `populateStubUnion`: every member (without `DW_AT_external`) at offset 0, named `field_<n>` when
    /// it has no name. A member that is bigger than the union's declared size is replaced by a
    /// one-byte `undefined` (and left out when it is already one byte), a member whose type cannot be
    /// converted is left out, and so is a bit-field (Java adds the bits to the union without
    /// keeping where they are). The union is as long as its longest member, and at least its
    /// declared size.
    fn populate_stub_union(&self, diea: &DIEAggregate<'_>) -> CompositeValue {
        let union_size = diea.get_unsigned_long(DWARFAttributeId::DwAtByteSize, -1);
        let mut components: Vec<ComponentValue> = Vec::new();
        for child_entry in diea.get_children(DWARFTag::DwTagMember) {
            let Some(child) = self.prog.get_die_container().get_aggregate_at(child_entry.get_offset()) else { continue };
            // C does not allow static member vars in unions
            if child.has_attribute(DWARFAttributeId::DwAtExternal) {
                continue;
            }
            let is_bit_field = child.has_attribute(DWARFAttributeId::DwAtBitSize);
            let member_name = child.get_name().unwrap_or_else(|| format!("field_{}", components.len()));
            let Some(member_type) = self.get_data_type_opt(child.get_type_ref()) else {
                Msg::warn(
                    "DWARFDataTypeImporter",
                    &format!("Bad union member data type for {member_name} in a union[DWARF DIE {}], skipping", diea.get_hex_offset()),
                );
                continue;
            };
            let Some(mut member_type) = fixup_data_type_inconsistencies(self.dwarf_dtm, Some(member_type)) else { continue };
            if is_bit_field {
                continue;
            }
            if union_size != -1 && i64::from(member_type.length) > union_size {
                if member_type.length > 1 {
                    member_type = DWARFType::built_in("undefined1", 1);
                } else {
                    continue;
                }
            }
            if member_type.length <= 0 {
                continue;
            }
            components.push(ComponentValue {
                ordinal: components.len() as i32,
                offset: 0,
                field_name: Some(member_name),
                length: member_type.length,
                data_type: member_type.data_type,
                bit_field: None,
            });
        }
        let longest = components.iter().map(|c| c.length).max().unwrap_or(0);
        let length = if union_size > i64::from(longest) { union_size as i32 } else { longest };
        CompositeValue { length, alignment: 1, components }
    }

    /// `makeDataTypeForArray`: an array type; a multi-dimension DWARF array is nested arrays.
    fn make_data_type_for_array(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let element_diea = diea.get_type_ref();
        let had_element_type = element_diea.is_some();
        let element_type = self.get_type_or_void(element_diea);
        if let Some(cached) = self.session_type(diea.get_offset()) {
            return Some(cached);
        }
        if !had_element_type || element_type.is_void() {
            // there was no info about the array's element: a zero length array of undefined
            return Some(DWARFType::new(
                SignatureDataType::Array { element: Box::new(SignatureDataType::Default), count: 0 },
                0,
            ));
        }
        let element = fixup_data_type_inconsistencies(self.dwarf_dtm, Some(element_type))?;
        let explicit_array_size = diea.get_unsigned_long(DWARFAttributeId::DwAtByteSize, -1);
        if element.is_zero_byte() || explicit_array_size == 0 {
            // don't bother checking range info, force a zero-element array
            return Some(DWARFType::new(SignatureDataType::Array { element: Box::new(element.data_type), count: 0 }, 0));
        }

        // Build a list of the defined dimensions for this array type.
        let mut dimensions: Vec<i32> = Vec::new();
        for subrange_die in diea.get_children(DWARFTag::DwTagSubrangeType) {
            let subrange = self.prog.get_die_container().get_aggregate_at(subrange_die.get_offset())?;
            let mut num_elements: i64 = -1;
            if subrange.has_attribute(DWARFAttributeId::DwAtCount) {
                num_elements = subrange.parse_unsigned_long(DWARFAttributeId::DwAtCount, 0xbadbeef).unwrap_or(-1);
            } else if subrange.has_attribute(DWARFAttributeId::DwAtUpperBound) {
                // special flag values used by DWARF to indicate that the array dimension is unknown
                // (64bit 0xffffff...s and 32bit 0xffff..s) are forced to 0.
                if let Ok(upper_bound) = subrange.parse_unsigned_long(DWARFAttributeId::DwAtUpperBound, 0xbadbeef) {
                    if upper_bound != 0xFFFF_FFFF && upper_bound != -1 {
                        num_elements = upper_bound + 1;
                    }
                }
            }
            if num_elements == -1 {
                num_elements = 0;
            } else if num_elements > i32::MAX as i64 {
                Msg::error(
                    "DWARFDataTypeImporter",
                    &format!("Bad value [{num_elements}] for array's size in DIE: {}, forcing to 1", diea.get_hex_offset()),
                );
                num_elements = 1;
            }
            dimensions.push(num_elements as i32);
        }
        let mut data_type = element;
        for num_elements in dimensions.iter().rev() {
            let length = data_type.length.saturating_mul(*num_elements);
            data_type = DWARFType::new(
                SignatureDataType::Array { element: Box::new(data_type.data_type), count: *num_elements },
                length,
            );
        }
        Some(data_type)
    }

    /// `makeDataTypeForPointer`: a pointer, of the DIE's byte size (the unit's pointer size if it
    /// has none; a size equal to the program's default pointer size is the default).
    fn make_data_type_for_pointer(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let refd = self.get_type_or_void(diea.get_type_ref());
        let byte_size = diea.parse_int(DWARFAttributeId::DwAtByteSize, diea.get_compilation_unit().get_pointer_size() as i32).ok()?;
        if let Some(cached) = self.session_type(diea.get_offset()) {
            return Some(cached);
        }
        let byte_size = if byte_size == self.dwarf_dtm.sizes().pointer { -1 } else { byte_size };
        Some(self.dwarf_dtm.get_ptr_to(&refd, byte_size))
    }

    /// `makeDataTypeForPtrToMemberType`: a typedef that names the containing type and the member
    /// type, over the offset type of the pointer's size.
    fn make_data_type_for_ptr_to_member_type(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let dni = self.prog.get_name(diea);
        let type_diea = diea.get_type_ref();
        let containing_type = diea.get_containing_type_ref();
        let (Some(type_diea), Some(containing_type)) = (type_diea, containing_type) else {
            Msg::error("DWARFDataTypeImporter", &format!("No type info for ptr_to_member: {diea}"));
            return None;
        };
        let byte_size = diea.parse_int(DWARFAttributeId::DwAtByteSize, diea.get_compilation_unit().get_pointer_size() as i32).ok()?;
        let target_name = type_diea
            .get_name()
            .unwrap_or_else(|| type_diea.get_tag().map_or("unknown", |t| t.get_container_type_name()).to_string());
        let name = format!("offset_in_{}_to_{}", containing_type.get_name().unwrap_or_default(), target_name);
        let category = dni.as_data_type_path().map(|(c, _)| c.get_path()).unwrap_or_default();
        // a typedef of the offset type that names the containing and member types, and for a named
        // DIE a second typedef of that one with the DIE's own name
        let offset_type = self.dwarf_dtm.get_offset_type(byte_size)?;
        let inner = self.new_pending_in(
            NamedTypeKind::Typedef,
            &category,
            &name,
            offset_type.length,
            NamedTypeDefinition::Typedef { target: offset_type.data_type.clone(), length: offset_type.length },
        );
        if dni.is_anon() {
            return Some(inner);
        }
        Some(self.new_pending_in(
            NamedTypeKind::Typedef,
            &category,
            &dni.get_name(),
            byte_size,
            NamedTypeDefinition::Typedef { target: inner.data_type, length: byte_size },
        ))
    }

    /// `makeDataTypeForTypedef`: a typedef. A typedef of a base type is the base type converted
    /// under the typedef's name; one that has the name of its target is that target.
    fn make_data_type_for_typedef(&self, diea: &DIEAggregate<'_>) -> Option<DWARFType> {
        let mut typedef_dni = self.prog.get_name(diea);
        let refd_diea = diea.get_type_ref();
        if let Some(refd) = &refd_diea {
            if refd.get_tag() == Some(DWARFTag::DwTagBaseType) {
                // a typedef to a base type: the base type factory can create a better typedef
                // than we can
                let result = self.make_named_base_type(&typedef_dni, refd);
                if let Some(result) = &result {
                    self.remap_base_type_to_builtin_typedef(&typedef_dni, refd, result);
                }
                return result;
            }
        }
        let refd_dt = self.get_type_or_void(refd_diea);
        if let Some(cached) = self.session_type(diea.get_offset()) {
            return Some(cached);
        }

        let typedef_path = typedef_dni.as_data_type_path().map(|(category, name)| format!("{}/{}", category.get_path().trim_end_matches('/'), name));
        let path_of = |data_type: &SignatureDataType| match data_type {
            SignatureDataType::Named { category, name, .. } => Some(format!("{}/{}", plain_category(category).trim_end_matches('/'), name)),
            SignatureDataType::BuiltIn(name) => Some(format!("/{name}")),
            _ => None,
        };
        let mut typedef_with_same_name = typedef_path.is_some() && typedef_path == path_of(&refd_dt.data_type);
        if !typedef_with_same_name {
            // a function definition pointed to has a name to compare, which is the typedef's when
            // the typedef gives a function pointer type its name
            if let SignatureDataType::Pointer { target: Some(target), .. } = &refd_dt.data_type {
                let target = match target.as_ref() {
                    SignatureDataType::Pointer { target: Some(inner), .. } => inner.as_ref(),
                    other => other,
                };
                if let SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, .. } = target {
                    typedef_with_same_name = typedef_path.is_some() && typedef_path == path_of(target);
                }
            }
        }
        if typedef_with_same_name {
            if self.prog.get_import_options().elide_typedefs_with_same_name {
                // this typedef points to something that has the exact same name: skip it
                return Some(refd_dt);
            }
            // tweak the typedef's name so there isn't a gratuitous conflict
            let new_name = format!("{}_typedef", typedef_dni.get_name());
            typedef_dni = typedef_dni.replace_name(&new_name, Some(&new_name));
        }
        // the typedef is resolved against the types of its category when the session is committed:
        // it keeps its name, takes the name of an equivalent typedef there, or is a `.conflict` of
        // one that differs
        Some(self.new_pending(
            NamedTypeKind::Typedef,
            &typedef_dni,
            refd_dt.length,
            NamedTypeDefinition::Typedef { target: refd_dt.data_type.clone(), length: refd_dt.length },
        ))
    }

    /// `makeDataTypeForUnspecifiedType`: the base type the unspecified type is named for, most
    /// likely `void`.
    fn make_data_type_for_unspecified_type(&self, diea: &DIEAggregate<'_>) -> DWARFType {
        let dni = self.prog.get_name(diea);
        dni.get_original_name()
            .and_then(|name| self.dwarf_dtm.get_base_type_by_name(name))
            .unwrap_or_else(|| self.dwarf_dtm.get_void_type())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_function_definitions_are_named_for_their_signature() {
        let int = SignatureDataType::BuiltIn("int".into());
        assert_eq!(generate_mangled_signature(&int, &[int.clone()], false, None, false), "_func_int_int");
        let char_ptr_ptr = SignatureDataType::Pointer {
            target: Some(Box::new(SignatureDataType::Pointer {
                target: Some(Box::new(SignatureDataType::BuiltIn("char".into()))),
                length: 8,
            })),
            length: 8,
        };
        let void = SignatureDataType::BuiltIn("void".into());
        assert_eq!(
            generate_mangled_signature(&void, &[int.clone(), char_ptr_ptr], true, Some("__stdcall"), true),
            "_func_noreturn___stdcall_void_int_char_ptr_ptr_varargs"
        );
        assert_eq!(generate_mangled_signature(&void, &[], false, Some("unknown"), false), "_func_void");
    }

    #[test]
    fn a_function_definition_parameter_becomes_a_pointer_to_it() {
        let dtm = DWARFDataTypeManager::new(None, 8, false);
        let funcdef = DWARFType::new(
            SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category: "/".into(), name: "_func_int_int".into() },
            1,
        );
        let fixed = fixup_data_type_inconsistencies(&dtm, Some(funcdef)).unwrap();
        assert_eq!(fixed.display_name(), "_func_int_int *");
        assert_eq!(fixed.length, 8);
        assert!(fixup_data_type_inconsistencies(&dtm, None).is_none());
        let int = fixup_data_type_inconsistencies(&dtm, Some(DWARFType::built_in("int", 4))).unwrap();
        assert_eq!(int.display_name(), "int");
    }
}
