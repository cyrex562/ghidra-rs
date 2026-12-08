//! Port of `ghidra.app.util.demangler.microsoft.MicrosoftDemanglerUtil`: the conversion of the
//! Microsoft demangler's parse tree (`MDParsableItem`) into Ghidra's `Demangled*` objects.
//!
//! The Java class has only a private constructor and static methods (rule R7), so this is a plain
//! module with no type of that name. The parse tree lives in an [`MdMang`] arena, so every
//! function takes the demangler and the [`ItemId`] of the item to convert.
//!
//! # Deviations from Java
//!
//! * Java's `processDataType` returns either the `DemangledDataType` it was given or a new one (a
//!   function pointer, reference or indirect), and a caller may use the first even when a deeper
//!   call returned the second. [`Processed`] carries both so every call site keeps its Java
//!   meaning.
//! * The three function-definition subclasses are one [`DemangledFunctionPointer`] with a
//!   [`FunctionDefinitionKind`]; a function-like data type is a [`DemangledDataType`] holding it.
//! * Java's unchecked exceptions (`IllegalArgumentException` for a blank type or namespace name,
//!   `NullPointerException` for a missing calling convention or referenced type) are
//!   [`DemangledException`]s; the code-view and bracket prefixes are skipped when the object they
//!   would be set on is `null` (Java throws).

use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_data_type::DemangledDataType;
use crate::demangler::demangled_function::{DemangledFunction, THIS_CALL};
use crate::demangler::demangled_function_pointer::{DemangledFunctionPointer, FunctionDefinitionKind};
use crate::demangler::demangled_namespace_node::DemangledNamespaceNode;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangled_parameter::DemangledParameter;
use crate::demangler::demangled_string::DemangledString;
use crate::demangler::demangled_type::DemangledType;
use crate::demangler::demangled_unknown::DemangledUnknown;
use crate::demangler::demangled_variable::DemangledVariable;
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_mang_utils::create_standard_local_namespace_node;
use crate::demangler::md_parsable_item::{
    Access, ComplexTag, DataKind, Item, ItemId, ModifierTag, ReservedKind, Sign, Storage, TypeInfoKind,
};
use crate::program::model::symbol::SourceType;

type Res<T> = Result<T, DemangledException>;

/// Mirrors `MicrosoftDemanglerUtil.convertToDemangledObject`.
pub fn convert_to_demangled_object(
    mdm: &mut MdMang,
    item: ItemId,
    mangled: &str,
    original_demangled: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    process_item(mdm, item, mangled, original_demangled)
}

/// Mirrors `MicrosoftDemanglerUtil.convertToDemangledDataType`.
pub fn convert_to_demangled_data_type(
    mdm: &mut MdMang,
    data_type: ItemId,
    mangled: &str,
    original_demangled: &str,
) -> Res<DemangledDataType> {
    Ok(process_data_type(mdm, None, data_type, mangled, original_demangled)?.returned())
}

/// A type or namespace name must not be blank (`IllegalArgumentException` in Java).
fn checked_name(name: &str) -> Res<&str> {
    if name.trim().is_empty() {
        Err(DemangledException::from_message("Name cannot be blank"))
    } else {
        Ok(name)
    }
}

fn missing(what: &str) -> DemangledException {
    DemangledException::from_message(format!("Missing {what} in the Microsoft demangler parse tree"))
}

/// `processNamespace(MDQualification, ...)`: the chain of namespaces, innermost first, each the
/// child of the next.
fn process_namespace(
    mdm: &mut MdMang,
    qualification: Option<ItemId>,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn Demangled>>> {
    let Some(qualification) = qualification else {
        return Ok(None);
    };
    let quals = mdm.qualification_quals(qualification);
    let mut chain = Vec::with_capacity(quals.len());
    for qual in quals {
        chain.push(get_demangled(mdm, qual, mangled, demangled_source)?);
    }
    let mut parent: Option<Box<dyn Demangled>> = None;
    for mut node in chain.into_iter().rev() {
        node.set_namespace(parent.take());
        parent = Some(node);
    }
    Ok(parent)
}

fn namespace_node(mangled: &str, original: &str, name: &str) -> Res<Box<dyn Demangled>> {
    Ok(Box::new(DemangledNamespaceNode::new(mangled, original, checked_name(name)?)))
}

fn type_node(mangled: &str, original: &str, name: &str) -> Res<Box<dyn Demangled>> {
    Ok(Box::new(DemangledType::new(mangled, original, checked_name(name)?)))
}

/// `getDemangled(MDQualifier, ...)`.
fn get_demangled(mdm: &mut MdMang, qual: ItemId, mangled: &str, _demangled_source: &str) -> Res<Box<dyn Demangled>> {
    let q = mdm.qualifier(qual).clone();
    if let Some(nested) = q.name_nested {
        let sub_mangled = mdm.nested_name_mangled(nested);
        let text = mdm.to_string_of(qual);
        let mut demangled: Option<Box<dyn Demangled>> = None;
        if let Some(obj) = mdm.nested_name_object(nested) {
            if !mdm.object_cpp_is_hash_object(obj) {
                if let Some(type_info) = mdm.object_cpp(obj).type_info {
                    if let Some(md_type) = mdm.type_info_md_type(type_info) {
                        if matches!(mdm.item_of(md_type), Item::Data(_)) {
                            demangled = Some(type_node(&sub_mangled, &text, &text)?);
                        } else if mdm.is_function_type(md_type) {
                            demangled = Some(namespace_node(&sub_mangled, &text, &text)?);
                        }
                    }
                }
            }
        }
        return match demangled {
            Some(d) => Ok(d),
            None => namespace_node(&sub_mangled, &text, &text),
        };
    }
    let text = mdm.to_string_of(qual);
    if q.name_anonymous.is_some() {
        let orig = mdm.qualifier_anonymous_name(qual);
        namespace_node(mangled, &orig, &text)
    } else if q.name_interface.is_some() || q.name_q.is_some() {
        namespace_node(mangled, &text, &text)
    } else if q.name_c.is_some() {
        type_node(mangled, &text, &text)
    } else if q.name_numbered.is_some() {
        let number = mdm.qualifier_local_namespace_number(qual);
        let local = create_standard_local_namespace_node(&number);
        namespace_node(mangled, &text, &local)
    } else {
        namespace_node(mangled, &text, &text)
    }
}

#[derive(Clone, Copy)]
enum ItemKind {
    Reserved,
    CodeView,
    Cpp,
    C,
    Data,
    Template,
    Other,
}

/// `processItem`.
fn process_item(
    mdm: &mut MdMang,
    item: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    let kind = match mdm.item_of(item) {
        Item::Reserved(_) => ItemKind::Reserved,
        Item::ObjectCpp(o) if o.code_view => ItemKind::CodeView,
        Item::ObjectCpp(_) => ItemKind::Cpp,
        Item::ObjectC(_) => ItemKind::C,
        Item::Data(_) => ItemKind::Data,
        Item::TemplateNameAndArguments(_) => ItemKind::Template,
        _ => ItemKind::Other,
    };
    match kind {
        ItemKind::Reserved => process_object_reserved(mdm, item, mangled, demangled_source),
        ItemKind::CodeView => {
            let mut result = process_object_cpp(mdm, item, mangled, demangled_source)?;
            if let Some(result) = result.as_mut() {
                result.base_mut().special_prefix = Some("CV:".to_string());
            }
            Ok(result)
        }
        ItemKind::Cpp => process_object_cpp(mdm, item, mangled, demangled_source),
        ItemKind::C => process_object_c(mdm, item, mangled, demangled_source),
        ItemKind::Data => Err(DemangledException::from_message("DemangledDataType instead of DemangledObject")),
        ItemKind::Template => {
            let name = mdm.to_string_of(item);
            Ok(Some(Box::new(DemangledVariable::new(mangled, demangled_source, Some(&name)))))
        }
        ItemKind::Other => Ok(None),
    }
}

/// `processObjectReserved`.
fn process_object_reserved(
    mdm: &mut MdMang,
    item: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    let reserved = mdm.reserved(item).clone();
    match reserved.kind {
        ReservedKind::UnknownReserved => Ok(None),
        ReservedKind::Bracket => {
            let Some(object_cpp) = reserved.object_cpp else {
                return Ok(None);
            };
            let mut object = process_object_cpp(mdm, object_cpp, mangled, demangled_source)?;
            if let Some(object) = object.as_mut() {
                object.base_mut().special_prefix = Some(mdm.bracket_prefix(item));
            }
            Ok(object)
        }
        _ => {
            let text = mdm.to_string_of(item);
            Ok(Some(Box::new(DemangledUnknown::new(mangled, Some(demangled_source.to_string()), Some(&text)))))
        }
    }
}

/// `processObjectC` and `processObjectCFunction`.
fn process_object_c(
    mdm: &mut MdMang,
    object_c: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    let Some(calling_convention) = mdm.object_c_calling_convention(object_c) else {
        return Ok(None);
    };
    let name = mdm.object_c_name(object_c);
    let mut function = DemangledFunction::new(mangled, demangled_source, Some(&name));
    function.set_signature_source_type(SourceType::Default);
    function.set_calling_convention(Some(calling_convention.to_string()));
    Ok(Some(Box::new(function)))
}

/// Whether the `MDTypeInfo` is an `MDVariableInfo` and its type is `cv_mod`.
fn new_variable(
    mdm: &mut MdMang,
    object_cpp: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<DemangledVariable> {
    let name = mdm.object_cpp_name(object_cpp);
    let mut variable = DemangledVariable::new(mangled, demangled_source, Some(&name));
    let qualification = mdm.object_cpp_qualification(object_cpp);
    variable.set_namespace(process_namespace(mdm, qualification, mangled, demangled_source)?);
    Ok(variable)
}

/// `processObjectCPP`.
fn process_object_cpp(
    mdm: &mut MdMang,
    object_cpp: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    let Some(type_info_id) = mdm.object_cpp(object_cpp).type_info else {
        return process_object_without_type_info(mdm, object_cpp, mangled, demangled_source);
    };
    let info = mdm.type_info(type_info_id).clone();
    let mut result: Box<dyn DemangledObject> = match &info.kind {
        TypeInfoKind::Variable { cv_mod } => {
            let md_type = info.md_type.ok_or_else(|| missing("variable type"))?;
            let data_type = process_data_type(mdm, None, md_type, mangled, demangled_source)?.returned();
            let mut variable = if data_type.get_name() == "std::nullptr_t" {
                DemangledVariable::new(mangled, demangled_source, Some(""))
            } else {
                new_variable(mdm, object_cpp, mangled, demangled_source)?
            };
            variable.set_datatype(Some(data_type));
            let cv = mdm.cv(*cv_mod).clone();
            let based_name = mdm.cv_based_name(*cv_mod);
            let member_scope = if info.is_member { mdm.cv_member_scope(*cv_mod) } else { None };
            let base = variable.base_mut();
            base.is_const = cv.is_const;
            base.is_volatile = cv.is_volatile;
            base.is_pointer64 = cv.is_pointer64;
            if cv.is_restricted {
                base.is_restrict = true;
            }
            if cv.is_unaligned {
                base.is_unaligned = true;
            }
            base.based_name = based_name;
            if info.is_member {
                base.member_scope = member_scope;
            }
            Box::new(variable)
        }
        _ if mdm.type_info_is_function_info(type_info_id) => {
            if info.special_handling_code == 'F' {
                Box::new(DemangledUnknown::new(mangled, Some(demangled_source.to_string()), None))
            } else {
                let name = mdm.object_cpp_name(object_cpp);
                let mut function = DemangledFunction::new(mangled, demangled_source, Some(&name));
                function.set_signature_source_type(SourceType::Imported);
                let qualification = mdm.object_cpp_qualification(object_cpp);
                function.set_namespace(process_namespace(mdm, qualification, mangled, demangled_source)?);
                process_function(mdm, type_info_id, &mut function, mangled, demangled_source)?;
                Box::new(function)
            }
        }
        TypeInfoKind::VxTable { cv_mod, .. } => {
            // Includes VFTable, VBTable, and RTTI4.
            let mut variable = new_variable(mdm, object_cpp, mangled, demangled_source)?;
            let cv = mdm.cv(*cv_mod).clone();
            let base = variable.base_mut();
            base.is_const = cv.is_const;
            base.is_volatile = cv.is_volatile;
            base.is_pointer64 = cv.is_pointer64;
            Box::new(variable)
        }
        // The meta classes (all RTTI except RTTI4), the guards and everything else.
        _ => Box::new(new_variable(mdm, object_cpp, mangled, demangled_source)?),
    };

    let base = result.base_mut();
    match info.access {
        Access::Private => base.visibility = Some("private".to_string()),
        Access::Protected => base.visibility = Some("protected".to_string()),
        Access::Public => base.visibility = Some("public".to_string()),
        Access::NotSpecified => {}
    }
    base.is_static = info.storage == Storage::Static;
    base.is_virtual = info.storage == Storage::Virtual;
    base.is_thunk = info.is_thunk;
    if info.is_extern_c {
        base.special_prefix = Some("extern \"C\"".to_string());
    }
    Ok(Some(result))
}

/// The `typeinfo == null` branch of `processObjectCPP`: a string or a plain named variable.
fn process_object_without_type_info(
    mdm: &mut MdMang,
    object_cpp: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Option<Box<dyn DemangledObject>>> {
    let base_name = mdm.object_cpp_name(object_cpp);
    if mdm.object_cpp_is_string(object_cpp) {
        let mstring_id = mdm.object_cpp_md_string(object_cpp).ok_or_else(|| missing("string"))?;
        let (name, length, unicode) = match mdm.item_of(mstring_id) {
            Item::MdString(s) => (s.name.clone(), s.len_val, s.char_type == '1'),
            _ => return Err(missing("string")),
        };
        let text = mdm.to_string_of(mstring_id);
        return Ok(Some(Box::new(DemangledString::new(
            mangled,
            demangled_source,
            &name,
            Some(&text),
            length,
            unicode,
        ))));
    }
    if !base_name.is_empty() {
        let variable = new_variable(mdm, object_cpp, mangled, demangled_source)?;
        return Ok(Some(Box::new(variable)));
    }
    Ok(None)
}

/// `processFunction`.
fn process_function(
    mdm: &mut MdMang,
    function_info: ItemId,
    function: &mut DemangledFunction,
    mangled: &str,
    demangled_source: &str,
) -> Res<()> {
    let info = mdm.type_info(function_info).clone();
    let function_type = info.md_type.ok_or_else(|| missing("function type"))?;
    let parts = function_parts(mdm, function_type)?;
    let mut convention = parts.convention.clone();
    if convention == "__cdecl" && info.is_member && info.storage != Storage::Static {
        convention = THIS_CALL.to_string();
    }
    function.set_calling_convention(Some(convention));

    if let Some(return_type) = parts.return_type {
        if !mdm.to_string_of(return_type).is_empty() {
            let return_type = process_data_type(mdm, None, return_type, mangled, demangled_source)?.returned();
            function.set_return_type(return_type);
        }
    }
    for arg in &parts.args {
        let arg = process_data_type(mdm, None, *arg, mangled, demangled_source)?.returned();
        function.add_parameter(DemangledParameter::new(arg));
    }
    if parts.is_type_cast {
        function.set_type_cast();
    }
    if let Some(this_cv) = parts.this_pointer_cv_mod {
        let cv = mdm.cv(this_cv).clone();
        if cv.is_const {
            function.set_trailing_const();
        }
        if cv.is_volatile {
            function.set_trailing_volatile();
        }
        if cv.is_pointer64 {
            function.set_trailing_pointer64();
        }
        if cv.is_restricted {
            function.set_trailing_restrict();
        }
        if cv.is_unaligned {
            function.set_trailing_unaligned();
        }
    }
    if let Some(throw_attribute) = parts.throw_attribute {
        let text = mdm.to_string_of(throw_attribute);
        function.set_throw_attribute(Some(text));
    }
    Ok(())
}

/// What the converter reads of an `MDFunctionType`.
struct FunctionParts {
    convention: String,
    return_type: Option<ItemId>,
    args: Vec<ItemId>,
    this_pointer_cv_mod: Option<ItemId>,
    throw_attribute: Option<ItemId>,
    is_type_cast: bool,
}

fn function_parts(mdm: &mut MdMang, function_type: ItemId) -> Res<FunctionParts> {
    let f = mdm.function(function_type).clone();
    let convention = match f.convention {
        Some(c) => mdm.to_string_of(c),
        None => return Err(missing("calling convention")),
    };
    let return_type = if f.has_return { f.ret_type } else { None };
    let mut args = Vec::new();
    if f.has_args {
        if let Some(list) = f.args_list {
            for index in 0..mdm.arguments_list_num_args(list) {
                if let Some(arg) = mdm.arguments_list_arg(list, index) {
                    args.push(arg);
                }
            }
        }
    }
    Ok(FunctionParts {
        convention,
        return_type,
        args,
        this_pointer_cv_mod: f.this_pointer_cv_mod,
        throw_attribute: f.throw_attribute,
        is_type_cast: f.is_type_cast,
    })
}

/// `processDemangledFunctionPointer`, `processDemangledFunctionReference`,
/// `processDemangledFunctionIndirect` and `processDemangledFunctionQuestion`: the four builders
/// differ in the class they create, whether the referenced function's `this` pointer modifiers
/// are copied (only for a pointer) and whether the pointer level is incremented (only for the
/// indirect and the question).
fn process_function_definition(
    mdm: &mut MdMang,
    kind: FunctionDefinitionKind,
    modifier: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<DemangledFunctionPointer> {
    let (cv_mod, referenced) = match mdm.item_of(modifier) {
        Item::Data(d) => match &d.kind {
            DataKind::Modifier(m) => (m.cv_mod, m.ref_type),
            _ => return Err(missing("modifier type")),
        },
        _ => return Err(missing("modifier type")),
    };
    let function_type = referenced.ok_or_else(|| missing("referenced function type"))?;
    let mut function_pointer = match kind {
        FunctionDefinitionKind::Pointer => DemangledFunctionPointer::new(mangled, demangled_source),
        FunctionDefinitionKind::Reference => DemangledFunctionPointer::new_reference(mangled, demangled_source),
        FunctionDefinitionKind::Indirect => DemangledFunctionPointer::new_indirect(mangled, demangled_source),
    };
    let parts = function_parts(mdm, function_type)?;
    function_pointer.set_calling_convention(parts.convention.clone());
    let modifier_text = mdm.to_string_of(cv_mod);
    function_pointer.set_modifier(modifier_text);
    if kind == FunctionDefinitionKind::Indirect {
        function_pointer.increment_pointer_levels();
    }
    if let Some(return_type) = parts.return_type {
        let return_type = process_data_type(mdm, None, return_type, mangled, demangled_source)?.returned();
        function_pointer.set_return_type(Box::new(return_type));
    }
    for arg in &parts.args {
        let arg = process_data_type(mdm, None, *arg, mangled, demangled_source)?.returned();
        function_pointer.add_parameter(Box::new(arg));
    }
    if kind == FunctionDefinitionKind::Pointer {
        if let Some(this_cv) = parts.this_pointer_cv_mod {
            let cv = mdm.cv(this_cv).clone();
            if cv.is_const {
                function_pointer.set_const();
            }
            if cv.is_volatile {
                function_pointer.set_volatile();
            }
            if cv.is_pointer64 {
                function_pointer.set_trailing_pointer64();
            }
            if cv.is_restricted {
                function_pointer.set_trailing_restrict();
            }
            if cv.is_unaligned {
                function_pointer.set_trailing_unaligned();
            }
        }
    }
    Ok(function_pointer)
}

/// The result of `processDataType`.
///
/// `result` is the `DemangledDataType` that was passed in (mutated); `other` is a different
/// object when Java returned one (a function pointer, reference or indirect, or the result of a
/// deeper call whose return value the caller used).
struct Processed {
    result: DemangledDataType,
    other: Option<DemangledDataType>,
}

impl Processed {
    fn same(result: DemangledDataType) -> Self {
        Processed { result, other: None }
    }

    fn other(result: DemangledDataType, other: DemangledDataType) -> Self {
        Processed { result, other: Some(other) }
    }

    /// The object Java's `processDataType` returned.
    fn returned(self) -> DemangledDataType {
        self.other.unwrap_or(self.result)
    }

    /// The object Java's `processDataType` returned, for update.
    fn returned_mut(&mut self) -> &mut DemangledDataType {
        match self.other.as_mut() {
            Some(other) => other,
            None => &mut self.result,
        }
    }

    /// The object the caller passed in (Java callers that ignore the return value).
    fn passed_in(self) -> DemangledDataType {
        self.result
    }
}

/// `getDataTypeName`.
fn get_data_type_name(mdm: &mut MdMang, data_type: ItemId) -> String {
    let name = mdm.data(data_type).name.clone();
    if !name.trim().is_empty() {
        return name;
    }
    let name = mdm.data_type_name(data_type);
    if !name.trim().is_empty() {
        return name;
    }
    mdm.to_string_of(data_type)
}

fn new_demangled_data_type(mangled: &str, demangled_source: &str, name: &str) -> Res<DemangledDataType> {
    Ok(DemangledDataType::new(mangled, demangled_source, checked_name(name)?))
}

fn set_name(result: &mut DemangledDataType, name: &str) -> Res<()> {
    Demangled::set_name(result, checked_name(name)?);
    Ok(())
}

/// `processDataType`.
fn process_data_type(
    mdm: &mut MdMang,
    result: Option<DemangledDataType>,
    data_type: ItemId,
    mangled: &str,
    demangled_source: &str,
) -> Res<Processed> {
    let mut result = match result {
        Some(result) => result,
        None => {
            let name = get_data_type_name(mdm, data_type);
            new_demangled_data_type(mangled, demangled_source, &name)?
        }
    };
    let data = mdm.data(data_type).clone();
    if data.sign == Sign::SpecifiedSigned {
        result.set_signed();
    }
    if data.sign == Sign::Unsigned {
        result.set_unsigned();
    }

    match &data.kind {
        DataKind::Modifier(modifier) => {
            process_modifier(mdm, result, data_type, modifier.tag, modifier.cv_mod, modifier.ref_type, modifier.is_const, modifier.is_volatile, mangled, demangled_source)
        }
        DataKind::Complex(complex) => {
            let name = mdm.qualified_name_get_name(complex.qualified_name);
            set_name(&mut result, &name)?;
            let (_, qualification) = mdm.qualified_name_parts(complex.qualified_name);
            result.set_namespace(process_namespace(mdm, Some(qualification), mangled, demangled_source)?);
            match complex.tag {
                ComplexTag::Enum => {
                    result.set_enum();
                    let full = mdm.enum_underlying_type_names(data_type).map(|(_, full)| full);
                    result.set_enum_type(full);
                }
                ComplexTag::Class => result.set_class(),
                ComplexTag::Struct => result.set_struct(),
                ComplexTag::Union => result.set_union(),
                ComplexTag::Coclass => result.set_coclass(),
                ComplexTag::Cointerface => result.set_cointerface(),
                ComplexTag::Plain => {}
            }
            Ok(Processed::same(result))
        }
        DataKind::ArrayReferenced { .. } => {
            let referenced = mdm.array_referenced_type(data_type).ok_or_else(|| missing("array element type"))?;
            process_data_type(mdm, Some(result), referenced, mangled, demangled_source)
        }
        _ => {
            match mdm.class_name(data_type) {
                "MDVarArgsType" => result.set_var_args(),
                "MDStdNullPtrType" => {
                    let text = mdm.to_string_of(data_type);
                    set_name(&mut result, &text)?;
                }
                _ => {
                    let name = get_data_type_name(mdm, data_type);
                    set_name(&mut result, &name)?;
                }
            }
            Ok(Processed::same(result))
        }
    }
}

/// The `datatype instanceof MDModifierType` branch of `processDataType`.
#[allow(clippy::too_many_arguments)]
fn process_modifier(
    mdm: &mut MdMang,
    mut result: DemangledDataType,
    data_type: ItemId,
    tag: ModifierTag,
    cv_mod: ItemId,
    ref_type: Option<ItemId>,
    is_const: bool,
    is_volatile: bool,
    mangled: &str,
    demangled_source: &str,
) -> Res<Processed> {
    if is_const {
        result.set_const();
    }
    if is_volatile {
        result.set_volatile();
    }
    let cv = mdm.cv(cv_mod).clone();
    if cv.is_pointer64 {
        result.set_pointer64();
    }
    if cv.is_restricted {
        result.set_restrict();
    }
    if cv.is_unaligned {
        result.set_unaligned();
    }
    result.set_based_name(mdm.cv_based_name(cv_mod));
    result.set_member_scope(mdm.cv_member_scope(cv_mod));

    let referenced = ref_type;
    let referenced_is_function = referenced.is_some_and(|r| mdm.is_function_type(r));
    let data_referenced = || referenced.ok_or_else(|| missing("referenced type"));

    match tag {
        ModifierTag::Array => {
            result.set_array(1);
            if !referenced_is_function {
                if let Some(r) = referenced.filter(|r| matches!(mdm.item_of(*r), Item::Data(_))) {
                    return process_data_type(mdm, Some(result), r, mangled, demangled_source);
                }
            }
            Ok(Processed::same(result))
        }
        ModifierTag::Pointer => {
            if referenced_is_function {
                let mut function_pointer = process_function_definition(
                    mdm,
                    FunctionDefinitionKind::Pointer,
                    data_type,
                    mangled,
                    demangled_source,
                )?;
                carry_over(&result, &mut function_pointer);
                return Ok(Processed::other(result, DemangledDataType::from_function_pointer(function_pointer)));
            }
            let mut inner = process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)?;
            // `newResult` is the object the deeper call returned.
            let new_result = inner.returned_mut();
            new_result.increment_pointer_levels();
            apply_cv(new_result, cv.is_const, cv.is_volatile, cv.is_pointer64);
            Ok(inner)
        }
        ModifierTag::Reference => {
            if referenced_is_function {
                let mut function_reference = process_function_definition(
                    mdm,
                    FunctionDefinitionKind::Reference,
                    data_type,
                    mangled,
                    demangled_source,
                )?;
                carry_over(&result, &mut function_reference);
                return Ok(Processed::other(result, DemangledDataType::from_function_pointer(function_reference)));
            }
            let mut inner = process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)?;
            let new_result = inner.returned_mut();
            new_result.set_l_value_reference();
            apply_cv(new_result, cv.is_const, cv.is_volatile, cv.is_pointer64);
            Ok(inner)
        }
        ModifierTag::FunctionIndirect => {
            let mut function_indirect = process_function_definition(
                mdm,
                FunctionDefinitionKind::Indirect,
                data_type,
                mangled,
                demangled_source,
            )?;
            carry_over(&result, &mut function_indirect);
            Ok(Processed::other(result, DemangledDataType::from_function_pointer(function_indirect)))
        }
        ModifierTag::PointerRef => {
            let name = get_data_type_name(mdm, data_type);
            set_name(&mut result, &name)?;
            process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)
        }
        ModifierTag::DataReference => {
            let mut result = process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)?
                .passed_in();
            if cv.is_const {
                result.set_const();
            }
            if cv.is_volatile {
                result.set_volatile();
            }
            Ok(Processed::same(result))
        }
        ModifierTag::DataRightReference => {
            if referenced_is_function {
                let name = get_data_type_name(mdm, data_type);
                set_name(&mut result, &name)?;
                let mut function_reference = process_function_definition(
                    mdm,
                    FunctionDefinitionKind::Reference,
                    data_type,
                    mangled,
                    demangled_source,
                )?;
                carry_over(&result, &mut function_reference);
                return Ok(Processed::other(result, DemangledDataType::from_function_pointer(function_reference)));
            }
            let mut result = process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)?
                .passed_in();
            result.set_r_value_reference();
            apply_cv(&mut result, cv.is_const, cv.is_volatile, cv.is_pointer64);
            Ok(Processed::same(result))
        }
        ModifierTag::Question => {
            if referenced_is_function {
                let mut function_question = process_function_definition(
                    mdm,
                    FunctionDefinitionKind::Indirect,
                    data_type,
                    mangled,
                    demangled_source,
                )?;
                // Java's `fx` takes only the flags of the passed-in type, not its pointer levels.
                if result.is_const() {
                    function_question.set_const();
                }
                if result.is_volatile() {
                    function_question.set_volatile();
                }
                if result.is_pointer64() {
                    function_question.set_pointer64();
                }
                return Ok(Processed::other(result, DemangledDataType::from_function_pointer(function_question)));
            }
            let mut inner = process_data_type(mdm, Some(result), data_referenced()?, mangled, demangled_source)?;
            // Java sets the cv flags on `resultDataType` (the passed-in object), and returns the
            // object the deeper call returned.
            if cv.is_const {
                inner.result.set_const();
            }
            if cv.is_volatile {
                inner.result.set_volatile();
            }
            if cv.is_pointer64 {
                inner.result.set_pointer64();
            }
            Ok(inner)
        }
    }
}

/// `if (cvMod.isConst()) x.setConst(); if (cvMod.isVolatile()) ...; if (cvMod.isPointer64()) ...`.
fn apply_cv(target: &mut DemangledDataType, is_const: bool, is_volatile: bool, is_pointer64: bool) {
    if is_const {
        target.set_const();
    }
    if is_volatile {
        target.set_volatile();
    }
    if is_pointer64 {
        target.set_pointer64();
    }
}

/// `for (i < resultDataType.getPointerLevels()) fp.incrementPointerLevels(); if (isConst) ...`.
fn carry_over(from: &DemangledDataType, to: &mut DemangledFunctionPointer) {
    for _ in 0..from.get_pointer_levels() {
        to.increment_pointer_levels();
    }
    if from.is_const() {
        to.set_const();
    }
    if from.is_volatile() {
        to.set_volatile();
    }
    if from.is_pointer64() {
        to.set_pointer64();
    }
}
